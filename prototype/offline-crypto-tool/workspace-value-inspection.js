/* Counts source text and decoded data separately. This is not a key/ASN.1 validator. */
(() => {
  "use strict";
  const root = typeof globalThis !== "undefined" ? globalThis : self;
  const MAX_INSPECT_CHARACTERS = 2_000_000;
  const encoder = new TextEncoder();
  function taskError(message, code = "INSPECTION_ERROR") {
    const error = new Error(message); error.code = code; return error;
  }
  function codePointLength(value) {
    let count = 0;
    for (const unused of String(value)) { void unused; count++; }
    return count;
  }
  function formatKind(format) {
    const normalized = String(format || "").trim().toLowerCase();
    if (normalized.startsWith("representation:")) return "representation";
    if (/^hex-whitespace(?:-prefix)?$/.test(normalized)) return normalized;
    if (/^integer-(?:auto|decimal|hex)(?:-signed)?$/.test(normalized) || ["integer-sequence", "certificate-auto"].includes(normalized) || /^sec1-(?:sm2|ec)$/.test(normalized)) return normalized;
    if (/^(?:auto|自动|自动识别)$/.test(normalized)) return "auto";
    if (/十六|\bhex\b|^base16$/.test(normalized)) return "hex";
    if (/base\s*64|base64url/.test(normalized)) return "base64";
    if (/\bpem\b/.test(normalized)) return "pem";
    if (/\bjson\b/.test(normalized)) return "json";
    if (/^(?:二进制|binary|bits?)$/.test(normalized)) return "bits";
    return "text";
  }
  function decodeBase64(value) {
    const source=String(value),compact=source.replace(/\s+/g,''),standard=compact.replace(/-/g,'+').replace(/_/g,'/'),body=standard.replace(/=+$/,'');
    if(!body||!/^[A-Za-z0-9+/]+$/.test(body)||body.length%4===1)throw taskError('Base64存在非法字符、内部填充或不完整字节。','INVALID_BASE64');
    const padding=(4-body.length%4)%4,explicit=standard.length-body.length;
    let binary;try{binary=atob(body+'='.repeat(padding));}catch{throw taskError('Base64解码失败。','INVALID_BASE64');}
    const tail='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'.indexOf(body.at(-1));
    const canonical=(body.length%4===2?(tail&15)===0:body.length%4===3?(tail&3)===0:true)&&explicit===padding;
    // Same effective bytes as the material decoder. A non-canonical spelling
    // is a note, never a fabricated length or a reason to block computation.
    return {bytes:binary.length,encodedCharacters:compact.length,ignoredCharacters:source.length-compact.length,
      normalizedCharacters:body.length,urlSafe:/[-_]/.test(compact),canonical,firstByte:binary.charCodeAt(0)};
  }
  const pemBoundary=/-----BEGIN [A-Za-z0-9][A-Za-z0-9 .#/_+-]*-----/i;
  function inspectPem(value) {
    const source=String(value),re=/-----BEGIN ([A-Za-z0-9][A-Za-z0-9 .#/_+-]*?)-----([\s\S]*?)-----END ([A-Za-z0-9][A-Za-z0-9 .#/_+-]*?)-----/gi;
    let end=0,bytes=0,normalizedCharacters=0,ignoredCharacters=0;const labels=[],blocks=[],notes=[];let match;
    function annotation(text){
      if(/-----\s*(?:BEGIN|END)\b/i.test(text))throw taskError('PEM包含未闭合或额外边界，未漏计对象。','INVALID_PEM');
      if(text.trim())notes.push('附带说明不计入对象字节');ignoredCharacters+=text.length;
    }
    while((match=re.exec(source))){
      annotation(source.slice(end,match.index));let body=match[2];
      if(/^[ \t]*(?:Proc-Type|DEK-Info):/mi.test(body))throw taskError('传统加密 PEM 含保护头；请在格式转换中读取，未按普通 PEM 统计。','UNSUPPORTED_PEM_HEADERS');
      const decoded=decodeBase64(body),label=match[1].toUpperCase();
      if(match[1]!==match[3])notes.push('首尾标签不同，长度按完整正文统计');
      if(!decoded.canonical)notes.push('非规范Base64按有效字节统计');
      labels.push(label);blocks.push({label,endLabel:match[3],bytes:decoded.bytes,firstByte:decoded.firstByte});
      bytes+=decoded.bytes;normalizedCharacters+=decoded.normalizedCharacters;ignoredCharacters+=decoded.ignoredCharacters;end=re.lastIndex;
      if(blocks.length>512)throw taskError('PEM最多统计512个块，未截断输入。','PEM_TOO_MANY_BLOCKS');
    }
    if(!blocks.length)throw taskError('没有完整PEM对象。','INVALID_PEM');annotation(source.slice(end));
    return {label:labels.length===1?labels[0]:`${labels.length} 个块`,labels,blocks,bytes,normalizedCharacters,ignoredCharacters,note:[...new Set(notes)].join('；')};
  }
  function inspectInteger(text, selected) {
    const signed = selected.endsWith("-signed"), source = text.trim(), negative = source.startsWith("-");
    if (negative && !signed) throw taskError("此字段需要非负整数。", "INVALID_INTEGER");
    const value = negative ? source.slice(1) : source;
    const hex = selected.includes("-hex") || (!selected.includes("-decimal") && /^0x/i.test(value));
    const digits = hex ? value.replace(/^0x/i, "") : value;
    if (!(hex ? /^[0-9a-f]+$/i : /^[0-9]+$/).test(digits)) throw taskError(hex ? "需要十六进制整数，可带 0x；不按完整字节解析。" : "需要十进制整数；自动进制字段也接受 0x 十六进制。", "INVALID_INTEGER");
    if (digits.length > 16384) throw taskError("整数超过 16,384 位源数字，未执行位数统计。", "INTEGER_TOO_LARGE");
    const number = BigInt((hex ? "0x" : "") + digits), bits = number === 0n ? 0 : number.toString(2).length;
    return { empty: false, valid: true, kind: "integer", label: `${hex ? "十六进制" : "十进制"}整数${negative ? "（负数）" : ""}`,
      bytes: null, bits, magnitudeBytes: Math.max(1, Math.ceil(bits / 8)), digits: digits.length, ignoredCharacters: text.length - source.length, normalizedCharacters: digits.length };
  }
  function byteMetrics(bytes) {
    if (!Number.isSafeInteger(bytes) || bytes < 0) throw taskError("字节长度无效。", "INVALID_LENGTH");
    return { bytes, bits: bytes * 8, hexCharacters: bytes * 2, base64Characters: Math.ceil(bytes / 3) * 4, base64Padding: (3 - bytes % 3) % 3 };
  }
  function inspectValue(value, format = "字符串") {
    const text = String(value ?? "");
    if (text.length > MAX_INSPECT_CHARACTERS) throw taskError(`单个字段最多统计 ${MAX_INSPECT_CHARACTERS.toLocaleString("zh-CN")} 个源代码单元。`, "INPUT_TOO_LARGE");
    const source = { lengthSchema: 2, characters: codePointLength(text), sourceCodeUnits: text.length, sourceUtf8Bytes: encoder.encode(text).length };
    const selected = formatKind(format);
    const finish = result => ({ ...source, ...result, ...(Number.isSafeInteger(result.bytes) ? byteMetrics(result.bytes) : {}) });
    if (!text.length || (!["text", "json"].includes(selected) && !text.trim())) return finish({ empty: true, valid: true, kind: "empty", label: "等待输入", bytes: 0, ignoredCharacters: 0, normalizedCharacters: 0 });
    try {
      if (selected === "representation") return finish({ empty: false, valid: true, kind: "representation", label: String(format).slice("representation:".length), bytes: null, normalizedCharacters: source.characters, ignoredCharacters: 0 });
      if (selected === "certificate-auto") {
        const compact=text.replace(/\s/g,'');let result,firstByte;
        if(pemBoundary.test(text)){
          const pem=inspectPem(text);
          if(pem.blocks.some(b=>b.firstByte!==48))throw taskError('证书候选正文应为ASN.1 SEQUENCE。','INVALID_CERTIFICATE');
          result=inspectValue(text,'PEM');firstByte=48;
        }else if(/^(?:0x)?[0-9a-f]+$/i.test(compact)&&compact.replace(/^0x/i,'').length%2===0){
          result=inspectValue(text,'十六进制');firstByte=parseInt(compact.replace(/^0x/i,'').slice(0,2),16);
        }else{const decoded=decodeBase64(text);result=inspectValue(text,'Base64');firstByte=decoded.firstByte;}
        if(!result.valid||firstByte!==48)throw taskError('编码内容不是以ASN.1 SEQUENCE开始的证书候选。','INVALID_CERTIFICATE');
        return {...result,kind:'certificate',label:`${result.label} 证书候选`,note:[result.note,'仅统计有效字节；实际对象类型、结构和签名待核验'].filter(Boolean).join('；')};
      }
      if (selected === "integer-sequence") {
        const values = text.trim().split(/[\s,;，；]+/);
        if (values.length > 10000 || text.length > 65536) throw taskError("整数序列最多统计 10,000 项、65,536 个源字符；未截断输入。", "INTEGER_TOO_LARGE");
        let maxBits = 0;
        for (const value of values) maxBits = Math.max(maxBits, inspectInteger(value, "integer-auto").bits);
        return finish({ empty: false, valid: true, kind: "integer-sequence", label: "整数序列（十进制 / 0x）", bytes: null, count: values.length, maxBits, ignoredCharacters: 0, normalizedCharacters: text.length });
      }
      if (selected.startsWith("integer-")) return finish(inspectInteger(text, selected));
      if (selected.startsWith("sec1-")) {
        const compact=text.replace(/\s/g,'').replace(/^0x/i,'');
        const raw=/^[0-9a-f]{128}$/i.test(compact),uncompressed=/^04[0-9a-f]{128}$/i.test(compact),compressed=/^0[23][0-9a-f]{64}$/i.test(compact);
        if(!raw&&!uncompressed&&!compressed)throw taskError('需要64字节X||Y、33字节压缩点或65字节未压缩点；此字段不接收DER/SPKI。','INVALID_SEC1');
        return finish({empty:false,valid:true,kind:'sec1',label:`${selected==='sec1-sm2'?'SM2':'EC'} ${raw?'裸X||Y':compressed?'压缩':'未压缩'} Hex 公钥`,
          bytes:compact.length/2,calculationPointBytes:65,ignoredCharacters:Math.max(0,text.replace(/^\s*0x/i,'').length-compact.length),normalizedCharacters:compact.length,
          note:(raw?'原输入64字节；补点编码前缀后的计算副本65字节。':compressed?'原输入33字节；解压计算点65字节。':'')+'曲线点有效性由分析时核验'});
      }
      if (selected === 'hex-whitespace' || selected === 'hex-whitespace-prefix') {
        const body = selected.endsWith('-prefix') ? text.trim().replace(/^0x/i, '') : text;
        const normalized = body.replace(/\s/g, '');
        if (!/^(?:[0-9a-f]{2})*$/i.test(normalized)) throw taskError('十六进制须为完整字节，只允许数字、a-f 和空白' + (selected.endsWith('-prefix') ? '，可带 0x 前缀。' : '；不接受 0x 前缀或分隔符。'), 'INVALID_HEX');
        return finish({ empty: false, valid: true, kind: 'hex', label: '十六进制', bytes: normalized.length / 2, ignoredCharacters: body.length - normalized.length, normalizedCharacters: normalized.length });
      }
      if (selected === "hex") {
        const withoutPrefix = text.replace(/^\s*0x/i, ""), normalized = withoutPrefix.replace(/[\s:_-]+/g, "");
        if (!normalized || normalized.length % 2 || !/^[0-9a-f]+$/i.test(normalized)) throw taskError("十六进制必须由完整字节组成，只接受 0-9、a-f 和常见分隔符。", "INVALID_HEX");
        return finish({ empty: false, valid: true, kind: "hex", label: "十六进制", bytes: normalized.length / 2, ignoredCharacters: Math.max(0, withoutPrefix.length - normalized.length), normalizedCharacters: normalized.length });
      }
      if (selected === "base64") {
        const decoded = decodeBase64(text);
        return finish({ empty: false, valid: true, kind: decoded.urlSafe ? "base64url" : "base64", label: decoded.urlSafe ? "Base64url" : "Base64", ...decoded, note: decoded.canonical ? "" : "存在非规范填充或尾部位；长度按实际解码字节统计" });
      }
      if (selected === "pem" || (selected === "auto" && pemBoundary.test(text))) {
        const pem = inspectPem(text);
        return finish({ empty: false, valid: true, kind: "pem", label: `PEM ${pem.label}`, pemLabel: pem.label, note: pem.note, blockCount: pem.blocks.length, blocks: pem.blocks.map(({ label, bytes }) => ({ label, bytes })), bytes: pem.bytes, ignoredCharacters: pem.ignoredCharacters, normalizedCharacters: pem.normalizedCharacters });
      }
      if (selected === "bits") {
        const compact = text.replace(/\s/g, "");
        if (!/^[01]+$/.test(compact)) throw taskError("二进制位串只接受 0、1 和空白。", "INVALID_BITS");
        if (compact.length % 8) return finish({ empty: false, valid: true, kind: "bits", label: "二进制位串", bytes: null, bits: compact.length, normalizedCharacters: compact.length, ignoredCharacters: text.length - compact.length, note: "不是完整字节；未补零" });
        return finish({ empty: false, valid: true, kind: "bits", label: "二进制位串", bytes: compact.length / 8, normalizedCharacters: compact.length, ignoredCharacters: text.length - compact.length });
      }
      if (selected === "json") {
        try { JSON.parse(text); } catch { throw taskError("JSON 语法不正确。", "INVALID_JSON"); }
      }
      // Explicit text means the UTF-8 bytes actually passed to a byte-oriented
      // tool, even when the text looks like PEM, JSON, Hex or Base64.
      return finish({ empty: false, valid: true, kind: selected === "json" ? "json" : "text", label: selected === "json" ? "JSON 文本" : "UTF-8 文本", bytes: source.sourceUtf8Bytes, ignoredCharacters: 0, normalizedCharacters: text.length });
    } catch (error) {
      return { ...source, empty: false, valid: false, kind: selected, label: "格式错误", bytes: null, bits: null, hexCharacters: null, base64Characters: null, ignoredCharacters: 0, normalizedCharacters: 0, error: error?.message || String(error), code: error?.code || "INSPECTION_ERROR" };
    }
  }
  function describeInspection(result) {
    if (!result || result.empty) return "等待输入";
    const count = value => Number(value || 0).toLocaleString("zh-CN");
    if (!result.valid) return `格式错误：${result.error}；数据长度未确定`;
    const parts = [result.label];
    if (result.kind === "integer") parts.push(`${count(result.bits)} 位（绝对值）`, "参数范围由分析时核验");
    else if (result.kind === "integer-sequence") parts.push(`${count(result.count)} 项`, `最大 ${count(result.maxBits)} 位`);
    else if (result.kind === "representation") parts.push(`${count(result.characters)} 字符`);
    else if (result.kind === "bits" || result.bytes == null) parts.push(`${count(result.bits)} 位`);
    else if (["hex", "sec1", "base64", "base64url"].includes(result.kind)) parts.push(`${count(["hex", "sec1"].includes(result.kind) ? result.normalizedCharacters : result.encodedCharacters)} 字符（${count(result.bytes)} 字节）`);
    else if (["text", "json"].includes(result.kind)) parts.push(`${count(result.characters)} 字符`);
    else parts.push(`${count(result.bytes)} 字节`);
    if (result.note) parts.push(result.note);
    if (result.ignoredCharacters > 0) parts.push(`忽略 ${count(result.ignoredCharacters)} 个分隔/空白字符`);
    if (result.execution === "worker") parts.push("后台统计");
    return parts.join(" · ");
  }
  root.WorkspaceValueInspection = Object.freeze({ MAX_INSPECT_CHARACTERS, codePointLength, formatKind, inspectValue, describeInspection, byteMetrics });
})();
