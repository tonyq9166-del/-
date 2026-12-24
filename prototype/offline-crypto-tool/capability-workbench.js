/* Offline batch checks only. No official competition or certification claims.
 * Adapters are trusted application functions, never loaded from sample JSON.
 */
(function (scope) {
  "use strict";
  const FORMAT = "offline-crypto-tool.capability-workbench.v1";
  const LIMITS = Object.freeze({ totalBytes: 1024 * 1024, cases: 100, caseBytes: 64 * 1024 });
  const HASH_LENGTHS = Object.freeze({ SM3: 32, "SHA-1": 20, "SHA-256": 32, "SHA-384": 48, "SHA-512": 64 });
  const OPERATIONS = Object.freeze({digest:["inputHex"],hmac:["inputHex","keyHex"],cipher:["inputHex","keyHex","mode","direction","padding","ivHex"],sm2verify:["inputHex","publicKeyHex","signatureHex","signatureFormat","userIdHex"],aead:["inputHex","keyHex","mode","direction","nonceHex","aadHex","tagHex","tagLength"],rsaverify:["inputHex","publicKeyHex","signatureHex","profile"],sm9verify:["inputHex","masterPublicHex","identityHex","signatureHex"]});
  const verification = operation => ["sm2verify", "rsaverify", "sm9verify"].includes(operation);
  const own=(o,k)=>Object.prototype.hasOwnProperty.call(o,k),bytes=t=>new TextEncoder().encode(t).length,objectLike=v=>v!==null&&typeof v==="object"&&!Array.isArray(v),isCancellation=e=>e?.name==="AbortError";
  class InputError extends Error{constructor(code,message){super(message);this.name="CapabilityInputError";this.code=code;}}
  const reject=(c,m)=>{throw new InputError(c,m)},requireThat=(v,c,m)=>{if(!v)reject(c,m)};
  function uniqueJsonMembers(text){let at=0,nodes=0;const ws=()=>{while(/[\x20\t\r\n]/.test(text[at]||'X'))at++;};function string(){const start=at++;while(at<text.length){const ch=text[at++];if(ch==='\\'){at++;continue;}if(ch==='"')return JSON.parse(text.slice(start,at));}reject('INVALID_JSON','JSON字符串未闭合。');}function value(depth){ws();requireThat(depth<=16&&++nodes<=20000,'JSON_COMPLEXITY','样本JSON嵌套或字段数量超过预算。');if(text[at]==='"'){string();return;}if(text[at]==='{'){at++;ws();const names=new Set();if(text[at]==='}'){at++;return;}for(;;){ws();const position=at,key=string();requireThat(!names.has(key),'DUPLICATE_JSON_FIELD',`JSON第${position+1}个字符附近存在重复字段：${key.slice(0,64)}；未执行样本。`);names.add(key);ws();requireThat(text[at++]===':','INVALID_JSON','JSON缺少冒号。');value(depth+1);ws();const ch=text[at++];if(ch==='}')return;requireThat(ch===',','INVALID_JSON','JSON分隔符错误。');}}if(text[at]==='['){at++;ws();if(text[at]===']'){at++;return;}for(;;){value(depth+1);ws();const ch=text[at++];if(ch===']')return;requireThat(ch===',','INVALID_JSON','JSON分隔符错误。');}}const literal=/^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(text.slice(at));requireThat(literal,'INVALID_JSON','JSON值无效。');at+=literal[0].length;}value(0);ws();requireThat(at===text.length,'INVALID_JSON','JSON存在多余尾部。');}
  const CSV_COLUMNS = Object.freeze(["id","operation","algorithm","inputHex","expected","source",...new Set(Object.values(OPERATIONS).flat().filter(name=>name!=="inputHex"))]);
  // CSV is only an import format. Canonical JSON remains the retry/session source;
  // its csvSource retains every original character, including BOM and newlines.
  function parseCsv(text) {
    requireThat(typeof text === "string", "INVALID_INPUT", "请提供 CSV 文本。");
    requireThat(bytes(text) <= LIMITS.totalBytes, "INPUT_TOO_LARGE", "CSV 超过 1 MiB UTF-8。");
    let at = text.charCodeAt(0) === 0xfeff ? 1 : 0, line = 1;
    const rows = [];
    while (at < text.length) {
      const startLine = line, cells = [];
      for (;;) {
        let value = "";
        if (text[at] === '"') {
          at++; let closed = false;
          while (at < text.length) {
            const ch = text[at++];
            if (ch === '"') { if (text[at] === '"') { value += '"'; at++; } else { closed = true; break; } }
            else { value += ch; if (ch === '\n' || ch === '\r' && text[at] !== '\n') line++; }
          }
          requireThat(closed, "INVALID_CSV", `CSV 第 ${startLine} 行的引号未闭合。`);
          requireThat(at === text.length || /[,\r\n]/.test(text[at]), "INVALID_CSV", `CSV 第 ${line} 行引号闭合后出现多余字符。`);
        } else {
          while (at < text.length && !/[,\r\n]/.test(text[at])) { requireThat(text[at] !== '"', "INVALID_CSV", `CSV 第 ${line} 行的引号必须位于单元格开头。`); value += text[at++]; }
        }
        cells.push(value);
        requireThat(cells.length <= CSV_COLUMNS.length + 1, "INVALID_CSV", `CSV 第 ${startLine} 行列数超过模板预算。`);
        if (text[at] === ',') { at++; continue; }
        if (text[at] === '\r') { at++; if (text[at] === '\n') at++; line++; }
        else if (text[at] === '\n') { at++; line++; }
        break;
      }
      if (cells.length === 1 && cells[0] === "") continue; // physically blank lines only
      rows.push({ line: startLine, cells });
      requireThat(rows.length <= LIMITS.cases + 1, "INVALID_CASE_COUNT", "CSV 最多包含 100 例（不含表头）。");
    }
    requireThat(rows.length >= 2, "INVALID_CASE_COUNT", "CSV 需要表头及 1–100 例。");
    const header = rows.shift().cells.map(name => name.trim());
    requireThat(new Set(header).size === header.length, "DUPLICATE_CSV_COLUMN", "CSV 表头存在重复列；未执行任何样本。");
    requireThat(header.every(name => CSV_COLUMNS.includes(name)), "UNKNOWN_CSV_COLUMN", "CSV 表头存在空列名或未知列；请使用模板列名。");
    requireThat(["id","operation","algorithm","inputHex"].every(name => header.includes(name)), "MISSING_CSV_COLUMN", "CSV 必须有 id、operation、algorithm、inputHex 四列。");
    return rows.map(row => {
      if (row.cells.length !== header.length) return { id: `csv-row-${row.line}`, operation: "invalid", algorithm: "invalid", csvRow: row.line, csvError: `CSV 第 ${row.line} 行有 ${row.cells.length} 列，表头为 ${header.length} 列；未执行该行。` };
      const item = {};
      header.forEach((key,index) => { const value = row.cells[index]; if (value !== "" || ["id","operation","algorithm","inputHex"].includes(key)) item[key] = value; });
      // Blank optional cells mean absent. An explicit hex: cell means present
      // bytes (including zero bytes), just as the JSON value "" does.
      for (const key of header) if (key.endsWith("Hex") && typeof item[key] === "string" && /^hex:/i.test(item[key])) item[key] = item[key].slice(4);
      if (own(item,"expected")) {
        if (verification(item.operation)) { if (/^true$/i.test(item.expected)) item.expected = true; else if (/^false$/i.test(item.expected)) item.expected = false; }
        else if (item.expected.startsWith("hex:")) item.expected = item.expected.slice(4);
      }
      if (own(item,"tagLength") && /^\d+$/.test(item.tagLength)) item.tagLength = Number(item.tagLength);
      item.csvRow = row.line;
      return item;
    });
  }
  function importCsv(text) {
    const cases = parseCsv(text);
    const source = JSON.stringify({ format: FORMAT, label: "TEST ONLY — CSV 导入", csvSource: { text }, cases }, null, 2);
    requireThat(bytes(source) <= LIMITS.totalBytes, "INPUT_TOO_LARGE", "CSV 连同完整原文转换成 JSON 后超过 1 MiB；请减少样本后导入。");
    return source;
  }
  function csvTemplate() {
    const quote = value => '"' + String(value ?? "").replaceAll('"', '""') + '"';
    const cases = JSON.parse(example()).cases;
    cases[0].source += "；CSV：Hex 列显式空字节填 hex:（含 HMAC 空密钥），空单元格表示未提供。";
    const cell = (item, key) => own(item, key) && item[key] === "" && (key.endsWith("Hex") || key === "expected" && !verification(item.operation)) ? "hex:" : item[key];
    return "\ufeff" + [CSV_COLUMNS.join(','), ...cases.map(item => CSV_COLUMNS.map(key => quote(cell(item, key))).join(','))].join('\r\n') + '\r\n';
  }
  function validateCsvSource(input) {
    if (!own(input,"csvSource")) {
      requireThat(!input.cases.some(item => objectLike(item) && (own(item,"csvRow") || own(item,"csvError"))), "INVALID_CSV_SOURCE", "CSV 行号必须关联完整 CSV 原文。");
      return;
    }
    requireThat(objectLike(input.csvSource) && Object.keys(input.csvSource).length === 1 && typeof input.csvSource.text === "string", "INVALID_CSV_SOURCE", "CSV 来源须包含完整 text 原文。");
    const original = new Map(parseCsv(input.csvSource.text).map(item => [item.csvRow,item]));
    const stable = item => JSON.stringify(Object.entries(item).sort(([a],[b])=>a.localeCompare(b)));
    for (const item of input.cases) requireThat(objectLike(item) && original.has(item.csvRow) && stable(item) === stable(original.get(item.csvRow)), "INVALID_CSV_SOURCE", "CSV 转换样本与原始行不一致；请重新导入 CSV，或删除 csvSource/csvRow 后作为独立 JSON 样本编辑。");
  }
  function fields(v,a){requireThat(Object.keys(v).every(k=>a.includes(k)),"UNKNOWN_FIELD","含未支持字段；请按示例格式填写。");}
  function hex(v,n,m=LIMITS.caseBytes){requireThat(typeof v==="string","INVALID_HEX",`${n}必须是十六进制字符串。`);requireThat(v.length<=m*3&&/^[\da-f\s]*$/i.test(v),"INVALID_HEX",`${n}不是有效十六进制。`);const x=v.replace(/\s/g,"").toLowerCase();requireThat(x.length%2===0&&x.length<=m*2,"INVALID_HEX",`${n}字节长度不合法。`);return x;}
  function textMetadata(v,m,s){requireThat(typeof v==="string"&&v.length<=m,"INVALID_METADATA",s);}
  function normalizeAdditionalCase(v, item) {
    if (item.operation === "aead") {
      requireThat(["AES","SM4"].includes(item.algorithm), "UNSUPPORTED_ALGORITHM", "aead 仅支持 AES 或 SM4。");
      item.keyHex = hex(v.keyHex,"keyHex",32);
      requireThat((item.algorithm === "SM4" ? [16] : [16,24,32]).includes(item.keyHex.length / 2), "INVALID_KEY_LENGTH", "密钥长度与算法不符。");
      requireThat(["GCM","CCM"].includes(v.mode), "UNSUPPORTED_MODE", "aead 的 mode 必须为 GCM 或 CCM。");
      requireThat(["encrypt","decrypt"].includes(v.direction), "INVALID_DIRECTION", "direction 必须是 encrypt 或 decrypt。");
      item.mode = v.mode; item.direction = v.direction;
      item.nonceHex = hex(v.nonceHex,"nonceHex"); item.aadHex = hex(own(v,"aadHex") ? v.aadHex : "","aadHex");
      const nonceLength = item.nonceHex.length / 2;
      requireThat(item.mode === "CCM" ? nonceLength >= 7 && nonceLength <= 13 : nonceLength >= 1, "INVALID_NONCE_LENGTH", "CCM Nonce 须为 7–13 字节；GCM Nonce 不可为空（建议 12 字节）。");
      item.tagLength = own(v,"tagLength") ? v.tagLength : 16;
      requireThat((item.mode === "CCM" ? [4,6,8,10,12,14,16] : [4,8,16]).includes(item.tagLength), "INVALID_TAG_LENGTH", "Tag 字节数不受当前模式支持。");
      if (item.direction === "decrypt") {
        item.tagHex = hex(v.tagHex,"tagHex",16);
        requireThat(item.tagHex.length === item.tagLength * 2, "INVALID_TAG_LENGTH", "tagHex 长度必须与 tagLength 一致。");
      } else requireThat(!own(v,"tagHex"), "UNEXPECTED_TAG", "加密会生成 Tag，不接受输入 tagHex。");
    } else if (item.operation === "rsaverify") {
      requireThat(item.algorithm === "RSA", "UNSUPPORTED_ALGORITHM", "rsaverify 的 algorithm 必须为 RSA；当前摘要为 SHA-256。");
      requireThat(["rsa-pkcs1","rsa-pss"].includes(v.profile), "INVALID_PROFILE", "RSA profile 必须明确为 rsa-pkcs1 或 rsa-pss（PSS salt 为 32 字节）。");
      item.profile = v.profile;
      item.publicKeyHex = hex(v.publicKeyHex,"publicKeyHex");
      requireThat(item.publicKeyHex.startsWith("30"), "INVALID_PUBLIC_KEY", "RSA 公钥须为完整 DER 公钥或证书 Hex。");
      item.signatureHex = hex(v.signatureHex,"signatureHex",1024);
      requireThat(item.signatureHex.length >= 128, "INVALID_SIGNATURE", "RSA 签名须为完整签名字节（至少 64 字节）。");
    } else {
      requireThat(item.algorithm === "SM9", "UNSUPPORTED_ALGORITHM", "sm9verify 的 algorithm 必须为 SM9。");
      item.masterPublicHex = hex(v.masterPublicHex,"masterPublicHex");
      item.signatureHex = hex(v.signatureHex,"signatureHex",1024);
      item.identityHex = hex(v.identityHex,"identityHex",8191);
      requireThat(item.masterPublicHex.startsWith("03") && item.signatureHex.startsWith("30"), "INVALID_SIGNATURE_MATERIAL", "SM9 签名主公钥须为 DER BIT STRING，签名须为 DER SEQUENCE Hex；不猜测容器或参数集。");
      requireThat(item.identityHex.length > 0, "INVALID_IDENTITY", "SM9 必须明确填写非空 identityHex，按原字节验证。");
    }
  }
  function normalizeCase(v,seen){requireThat(objectLike(v),"INVALID_CASE","每例必须是 JSON 对象。");if(own(v,"csvError"))reject("INVALID_CSV_ROW",v.csvError);requireThat(bytes(JSON.stringify(v))<=LIMITS.caseBytes,"CASE_TOO_LARGE","单例 JSON 超过 64 KiB。");requireThat(typeof v.id==="string"&&/^[A-Za-z0-9._:-]{1,64}$/.test(v.id),"INVALID_ID","id 应为 1–64 位字母、数字、点、下划线、冒号或短横线。");requireThat(!seen.has(v.id),"DUPLICATE_ID","样本 id 重复。");seen.add(v.id);requireThat(typeof v.operation==="string"&&own(OPERATIONS,v.operation),"UNSUPPORTED_OPERATION","操作不受支持；仅允许 digest、hmac、cipher、aead、sm2verify、rsaverify、sm9verify。");fields(v,["id","operation","algorithm","expected","source","csvRow",...OPERATIONS[v.operation]]);if(own(v,"source"))textMetadata(v.source,1024,"source 必须是至多 1024 字的来源说明。");const item={id:v.id,operation:v.operation,algorithm:v.algorithm,inputHex:hex(v.inputHex,"inputHex")};if(item.operation==="digest"||item.operation==="hmac"){requireThat(typeof item.algorithm==="string"&&own(HASH_LENGTHS,item.algorithm),"UNSUPPORTED_ALGORITHM","杂凑算法不受支持；请使用 SM3 或列明的 SHA 算法。");if(item.operation==="hmac")item.keyHex=hex(v.keyHex,"keyHex");}else if(item.operation==="cipher"){requireThat(["SM4","AES"].includes(item.algorithm),"UNSUPPORTED_ALGORITHM","cipher 仅支持 SM4 或 AES。");item.keyHex=hex(v.keyHex,"keyHex",32);requireThat((item.algorithm==="SM4"?[16]:[16,24,32]).includes(item.keyHex.length/2),"INVALID_KEY_LENGTH","密钥长度与算法不符。");requireThat(["ECB","CBC","CTR"].includes(v.mode),"UNSUPPORTED_MODE","mode 仅支持 ECB、CBC、CTR。");requireThat(["encrypt","decrypt"].includes(v.direction),"INVALID_DIRECTION","direction 必须是 encrypt 或 decrypt。");item.mode=v.mode;item.direction=v.direction;item.padding=own(v,"padding")?v.padding:"NONE";requireThat(["NONE","PKCS7"].includes(item.padding),"INVALID_PADDING","padding 仅支持 NONE 或 PKCS7。");requireThat(item.mode!=="CTR"||item.padding==="NONE","INVALID_PADDING","CTR 不允许添加分组填充。");if(item.mode==="ECB")requireThat(!own(v,"ivHex"),"UNEXPECTED_IV","ECB 不接受 ivHex，避免误以为 IV 参与计算。");else{item.ivHex=hex(v.ivHex,"ivHex",16);requireThat(item.ivHex.length===32,"INVALID_IV_LENGTH","CBC／CTR 的 ivHex 必须为 16 字节。");}if(item.mode!=="CTR"&&(item.direction==="decrypt"||item.padding==="NONE")){requireThat(item.inputHex.length%32===0,"INVALID_BLOCK_LENGTH","未填充分组数据或待解密密文必须按 16 字节对齐。");requireThat(!(item.direction==="decrypt"&&item.padding==="PKCS7"&&!item.inputHex),"INVALID_BLOCK_LENGTH","PKCS7 解密必须至少包含一个分组。");}}else if(item.operation==="sm2verify"){requireThat(item.algorithm==="SM2","UNSUPPORTED_ALGORITHM","sm2verify 的 algorithm 必须为 SM2。");item.publicKeyHex=hex(v.publicKeyHex,"publicKeyHex",65);requireThat(item.publicKeyHex.length===128||(item.publicKeyHex.length===130&&item.publicKeyHex.startsWith("04")),"INVALID_PUBLIC_KEY","SM2 公钥应为 64 字节 XY 或带 04 前缀的 65 字节非压缩点。");item.signatureFormat=own(v,"signatureFormat")?v.signatureFormat:"DER";requireThat(["DER","RAW"].includes(item.signatureFormat),"INVALID_SIGNATURE_FORMAT","signatureFormat 必须是 DER 或 RAW。");item.signatureHex=hex(v.signatureHex,"signatureHex",72);requireThat(item.signatureFormat==="RAW"?item.signatureHex.length===128:item.signatureHex.length>=16&&item.signatureHex.startsWith("30"),"INVALID_SIGNATURE","签名字节与所选格式不符。");item.userIdHex=own(v,"userIdHex")?hex(v.userIdHex,"userIdHex",8191):"31323334353637383132333435363738";}else normalizeAdditionalCase(v,item);const hasExpected=own(v,"expected");let expected=null;if(hasExpected){if(verification(item.operation)){requireThat(typeof v.expected==="boolean","INVALID_EXPECTED","验签 expected 必须是布尔值；不会按随机签名字节是否相同判定。");expected=v.expected;}else{expected=hex(v.expected,"expected");if(item.operation!=="cipher"&&item.operation!=="aead")requireThat(expected.length===HASH_LENGTHS[item.algorithm]*2,"INVALID_EXPECTED","预期摘要长度与算法不符。");}}return{item:Object.freeze(item),hasExpected,expected};}
  function safeIdentifier(v,f){return typeof v==="string"&&/^[A-Za-z0-9._:-]{1,64}$/.test(v)?v:f;}
  function normalizeActual(actual,item){if(verification(item.operation)){requireThat(typeof actual==="boolean","INVALID_ADAPTER_RESULT","验签适配器未返回布尔值。");return actual;}requireThat(typeof actual==="string"&&actual.length<=LIMITS.caseBytes*2+32&&/^(?:[\da-f]{2})*$/i.test(actual),"INVALID_ADAPTER_RESULT","算法适配器未返回有效、长度受限的十六进制结果。");if(item.operation!=="cipher"&&item.operation!=="aead")requireThat(actual.length===HASH_LENGTHS[item.algorithm]*2,"INVALID_ADAPTER_RESULT","算法适配器返回的摘要长度不正确。");if(item.operation==='aead')requireThat(actual.length===item.inputHex.length+(item.direction==='encrypt'?item.tagLength*2:0),'INVALID_ADAPTER_RESULT','AEAD 结果长度不符；加密结果须为密文||Tag，认证解密结果须为明文。');if(item.operation==='cipher'){const inputLength=item.inputHex.length/2,actualLength=actual.length/2;const valid=item.mode==='CTR'||item.padding==='NONE'?actualLength===inputLength:item.direction==='encrypt'?actualLength===(Math.floor(inputLength/16)+1)*16:actualLength>=inputLength-16&&actualLength<inputLength;requireThat(valid,'INVALID_ADAPTER_RESULT','算法适配器返回长度与本例模式、方向和填充不符；未作通过判定。');}return actual.toLowerCase();}
  async function run(inputString,adapters){requireThat(typeof inputString==="string","INVALID_INPUT","请提供 JSON 文本。");requireThat(inputString.length<=LIMITS.totalBytes&&bytes(inputString)<=LIMITS.totalBytes,"INPUT_TOO_LARGE","样本 JSON 超过 1 MiB UTF-8。");let input;try{input=JSON.parse(inputString);}catch{reject("INVALID_JSON","样本不是有效 JSON。");}uniqueJsonMembers(inputString);requireThat(objectLike(input),"INVALID_INPUT","顶层必须是 JSON 对象。");fields(input,["format","label","notice","cases","csvSource"]);requireThat(input.format===FORMAT,"INVALID_FORMAT","样本 format 不受支持；请使用当前示例格式。");if(own(input,"label"))textMetadata(input.label,256,"label 不能超过 256 字。");if(own(input,"notice"))textMetadata(input.notice,2048,"notice 不能超过 2048 字。");requireThat(Array.isArray(input.cases)&&input.cases.length>=1&&input.cases.length<=LIMITS.cases,"INVALID_CASE_COUNT","cases 必须包含 1–100 例。");validateCsvSource(input);requireThat(objectLike(adapters),"INVALID_ADAPTERS","缺少应用算法适配器。");if(own(adapters,"checkCancelled"))requireThat(typeof adapters.checkCancelled==="function","INVALID_ADAPTERS","checkCancelled 必须是应用提供的取消检查函数。");const checkCancelled=()=>{if(own(adapters,'checkCancelled')&&adapters.checkCancelled()===true)throw Object.assign(new Error('批量验证已取消。'),{name:'AbortError'});};const report={format:`${FORMAT}.report`,notice:"TEST ONLY / 自有样本计算核验；非官方赛题、非官方能力验证合格证明。报告包含完整原始样本，可用于复现计算。",sourceText:inputString,summary:{total:input.cases.length,passed:0,failed:0,errors:0,unverified:0,allPassed:false},cases:[]},seen=new Set();for(let index=0;index<input.cases.length;index++){checkCancelled();await new Promise(resolve=>setTimeout(resolve,0));checkCancelled();const value=input.cases[index],row={id:safeIdentifier(value?.id,`case-${index+1}`),operation:safeIdentifier(value?.operation,"invalid"),algorithm:safeIdentifier(value?.algorithm,"invalid"),...(value?.csvRow?{csvRow:value.csvRow}:{}),actual:null,expected:null,status:"ERROR",error:null};try{const{item,hasExpected,expected}=normalizeCase(value,seen);row.expected=expected;requireThat(own(adapters,item.operation)&&typeof adapters[item.operation]==="function","ADAPTER_UNAVAILABLE","当前应用未提供该操作的计算适配器。");let actual;try{actual=await adapters[item.operation](item);}catch(error){checkCancelled();if(isCancellation(error))throw error;reject("ADAPTER_ERROR",`算法执行失败：${String(error?.message??error)}；未作通过判定。`);}checkCancelled();row.actual=normalizeActual(actual,item);row.status=!hasExpected?"UNVERIFIED":row.actual===expected?"PASS":"FAIL";}catch(error){if(isCancellation(error))throw error;row.error=error instanceof InputError?{code:error.code,message:error.message}:{code:"CASE_ERROR",message:"样本无法处理；未作通过判定。"};}report.cases.push(row);const counter={PASS:"passed",FAIL:"failed",ERROR:"errors",UNVERIFIED:"unverified"}[row.status];report.summary[counter]++;}checkCancelled();report.summary.allPassed=report.summary.passed===report.summary.total;return report;}
  function example(){return JSON.stringify({format:FORMAT,label:"TEST ONLY — 公开已知向量演示",notice:"仅作本地正确性核验；不是熵密杯官方赛题，也不代表通过官方能力验证。请仅导入获准使用的自有样本。",cases:[{id:"sha256-abc",operation:"digest",algorithm:"SHA-256",inputHex:"616263",expected:"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",source:"RFC 6234 (2011-05), SHA-256 abc: https://www.rfc-editor.org/rfc/rfc6234.html"},{id:"hmac-sha256-rfc4231-1",operation:"hmac",algorithm:"SHA-256",keyHex:"0b".repeat(20),inputHex:"4869205468657265",expected:"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",source:"RFC 4231 (2005-12), Test Case 1: https://www.rfc-editor.org/rfc/rfc4231.html#section-4.2"}]},null,2);}
  scope.CapabilityWorkbench=Object.freeze({example,run,importCsv,csvTemplate,limits:LIMITS});
})(typeof window==="object"?window:globalThis);
