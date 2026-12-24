/* SES v1/v4/v5 structural compatibility. A recognized wire structure is not a
 * full standard-conformance, seal-maker, timestamp, or certificate trust verdict.
 * Layout reference: OFDRW ofdrw-gm ses/v1, v4, v5 (sources in delivery document). */
((scope) => {
  'use strict';
  const V = scope.WorkspaceSignatureVerifier; if (!V) return;
  // Rewrap unchanged DER children; no signed child is normalized or rewritten.
  function sequenceBytes(parts) {
    const size = parts.reduce((n, p) => n + p.length, 0), length = [];
    for (let n = size; n; n = Math.floor(n / 256)) length.unshift(n & 255);
    const prefix = size < 128 ? [48, size] : [48, 128 + length.length, ...length];
    const out = new Uint8Array(prefix.length + size); out.set(prefix); let offset = prefix.length;
    for (const part of parts) { out.set(part, offset); offset += part.length; } return out;
  }
  const need = (v, m) => { if (!v) throw Error(m); };
  const seq = (n, min, max = min) => { need(n?.tag === 48 && n.children.length >= min && n.children.length <= max, 'SEQUENCE字段数量错误'); return n.children; };
  function integer(n) { need(n?.tag === 2 && n.value.length >= 1 && n.value.length <= 4 && !(n.value[0] & 128) && !(n.value.length > 1 && n.value[0] === 0 && !(n.value[1] & 128)), '版本/整数非规范或越界'); return Array.from(n.value).reduce((a, b) => a * 256 + b, 0); }
  const text = (n, warnings) => { need([12, 19, 22].includes(n?.tag), '字符串类型错误'); const decoded = new TextDecoder('utf-8', { fatal: true }).decode(n.value); if (n.tag !== 12 && n.value.some(b => b >= 128)) { need(warnings, 'IA5/Printable字段存在非ASCII字符'); warnings.push('IA5/Printable描述字段包含非ASCII UTF-8；保留原始签名字节，字段编码检查不通过。'); } return decoded; };
  function bit(n) { need(n?.tag === 3 && n.value.length >= 1 && n.value[0] === 0, 'BIT STRING必须为完整字节且未使用位为0'); return new Uint8Array(n.value.subarray(1)); }
  function signatureBits(n, warnings) {
    need(n?.tag === 3 && n.value.length > 1 && n.value[0] <= 7, '签名BIT STRING为空或填充位越界');
    if (n.value[0] !== 0) warnings.push('签名BIT STRING声明非零填充位，字节型签名编码检查不通过；使用完整原始内容字节独立验签，不移位或清除末位。');
    return new Uint8Array(n.value.subarray(1));
  }
  function cert(n) { need(n?.tag === 4 && n.value.length, '缺少OCTET STRING证书'); need(V.publicKey(n.value).origin === 'certificate', '证书字段不是X.509证书'); return new Uint8Array(n.value); }
  function time(n, legacy = false) {
    let value = n?.value;
    if (legacy && n?.tag === 3 && value?.length > 1 && value[0] > 0 && value[0] <= 7) return { rawTimeHex: V.hex(value.subarray(1)), verified:false, encodingWarning:'旧结构timeInfo声明非零填充位；保留原始内容用于独立验签，时间编码检查不通过。' };
    if (legacy && n?.tag === 3) value = bit(n);
    else need(n?.tag === 24 || legacy && n?.tag === 23, '时间类型与版本不匹配');
    const s = new TextDecoder().decode(value || new Uint8Array());
    // v1 timeInfo can be a timestamp token. Preserve it, without interpreting it
    // as a date or claiming that timestamp token verification has run.
    if (legacy && n.tag === 3 && value[0] === 48) { V.der(value); return { timestampHex: V.hex(value), verified: false }; }
    if (legacy && n.tag === 3 && !/^(?:\d{12}|\d{14})(?:\.\d+)?Z?$/.test(s)) return { rawTimeHex: V.hex(value), verified:false, encodingWarning:'旧结构timeInfo不是可解析的时间文本；保留完整签名字节，时间编码检查不通过。' };
    // Some deployed SES files contain local GeneralizedTime. Preserve signed
    // bytes and allow independent signature checks, but never call this DER/UTC.
    need(/^(?:\d{12}|\d{14})(?:\.\d+)?Z?$/.test(s), '时间表示无法解析');
    const zoned = s.endsWith('Z');
    const date = s.replace(/Z$/, '').replace(/\.\d+$/, ''), utc = date.length === 12;
    need(legacy || !utc, 'GeneralizedTime需要四位年份');
    const y = utc ? Number(date.slice(0, 2)) + (Number(date.slice(0, 2)) >= 50 ? 1900 : 2000) : Number(date.slice(0, 4)), p = utc ? 2 : 4;
    const [m, d, h, minute, second] = [0, 2, 4, 6, 8].map(i => Number(date.slice(p + i, p + i + 2)));
    const when = new Date(0); when.setUTCFullYear(y, m - 1, d); when.setUTCHours(h, minute, second, 0);
    need(when.getUTCFullYear() === y && when.getUTCMonth() === m - 1 && when.getUTCDate() === d && when.getUTCHours() === h && when.getUTCMinutes() === minute && when.getUTCSeconds() === second, '时间日期无效');
    const warnings = [];
    if (!zoned) warnings.push('时间缺少时区：保留原值用于验签，但不认定为规范DER/UTC时间或可信签章时间。');
    const fraction = /\.(\d+)/.exec(s)?.[1];
    if (fraction?.endsWith('0')) warnings.push('时间小数秒含DER不允许的尾零；保留原始时间文本与签名字节，不自动规范化。');
    if (n.tag === 23 && (!utc || fraction)) warnings.push('UTCTime应使用两位年份且不带小数秒；按旧结构兼容读取，不认定其时间编码符合。');
    if (n.tag === 24 && utc) warnings.push('GeneralizedTime应使用四位年份；按旧结构兼容读取，不认定其时间编码符合。');
    return { text: s, verified: false, timezone: zoned ? 'UTC' : 'unspecified', encodingWarning: warnings.join('；') };
  }
  function optional(n, innerTag, label, warnings) {
    if (!n) return null;
    need(n.tag === 160 && n.children.length === 1, `${label}须为[0] EXPLICIT`);
    const child = n.children[0];
    if (innerTag === 3 && child.tag === 48 && warnings) {
      // Observed in real OFD samples. Do not rewrite this into a standard token,
      // nor prevent an independent signature check over the original TBS.
      warnings.push(`${label}直接封装SEQUENCE，未使用规定的BIT STRING；仅保留兼容材料，不认定其时间戳格式或验证通过。`);
      return new Uint8Array(child.raw);
    }
    need(child.tag === innerTag, `${label}内部类型错误`);
    return innerTag === 3 ? bit(child) : new Uint8Array(child.raw);
  }
  function inspect(input) {
    let version = null, sealVersion = null;
    const encodingWarnings = []; let timeEncodingConformant = true;
    const inspectTime = (node, legacy) => { const result = time(node, legacy); if (result.encodingWarning) { encodingWarnings.push(result.encodingWarning); timeEncodingConformant = false; } return result; };
    try {
      const root = V.der(input, 16 * 1048576), outer = seq(root, 2, 5), fields = seq(outer[0], 5, 7); version = integer(fields[0]);
      const legacy = version === 1 || version === 2; need([1, 2, 4, 5].includes(version), `未支持的SES版本v${version}`);
      const seal = seq(fields[1], legacy ? 2 : 4, legacy ? 2 : version === 5 ? 5 : 4), info = seq(seal[0], 4, 5), header = seq(info[0], 3);
      need(text(header[0]) === 'ES', '电子印章标识不是ES'); sealVersion = integer(header[1]);
      if (legacy) { need([1,2].includes(sealVersion), '旧结构的印章版本不支持'); if(version===2||sealVersion!==version) encodingWarnings.push(`文件声明签章v${version}/印章v${sealVersion}，按已识别的旧版两层结构兼容提取；不认定版本声明符合标准。`); }
      else need(sealVersion === version, '签章与印章版本不一致'); text(header[2]); text(info[1]);
      const property = seq(info[2], legacy ? 6 : 7), certListIndex = legacy ? 2 : 3;
      integer(property[0]); text(property[1]);
      if (!legacy) need([1, 2].includes(integer(property[2])), 'certListType只支持1/2');
      need(property[certListIndex].tag === 48, '证书/摘要列表须为SEQUENCE');
      for (let i = certListIndex + 1; i < property.length; i++) inspectTime(property[i], legacy);
      const picture = seq(info[3], 4); text(picture[0]); need(picture[1].tag === 4, '图像数据须为OCTET STRING'); integer(picture[2]); integer(picture[3]);
      if (info[4]) need(info[4].tag === 48, '印章扩展须为SEQUENCE');
      const declaredTime = inspectTime(fields[2], legacy), dataHash = bit(fields[3]); need(dataHash.length > 0, '原文摘要为空'); text(fields[4], encodingWarnings);
      let signature, signerCertificate, signatureOid, extension = null, signatureTimestamp = null, makerCertificate, makerSignature, makerOid, makerTbs, sealTimestamp = null;
      if (legacy) {
        need(outer.length === 2 && fields.length === 7, 'v1封装必须为2字段/TBS7字段');
        signerCertificate = cert(fields[5]); signatureOid = V.oid(fields[6]); signature = signatureBits(outer[1], encodingWarnings);
        const signInfo = seq(seal[1], 3); makerCertificate = cert(signInfo[0]); makerOid = V.oid(signInfo[1]); makerSignature = signatureBits(signInfo[2], encodingWarnings);
        makerTbs = sequenceBytes([seal[0].raw, signInfo[0].raw, signInfo[1].raw]);
      } else {
        need([4, 5].includes(outer.length) && [5, 6].includes(fields.length), 'v4/v5封装或TBS字段错误');
        signerCertificate = cert(outer[1]); signatureOid = V.oid(outer[2]); signature = signatureBits(outer[3], encodingWarnings);
        extension = optional(fields[5], 48, 'TBS扩展'); signatureTimestamp = optional(outer[4], 3, '签章时间戳', encodingWarnings);
        makerCertificate = cert(seal[1]); makerOid = V.oid(seal[2]); makerSignature = signatureBits(seal[3], encodingWarnings);
        // GB/T 38540-2020 6.1.5: unlike the legacy v1 envelope, v4
        // signs SES_SealInfo itself, not cert/signAlgID wrapped with it.
        // The pinned OFDRW v5 author implementation independently signs the
        // same exact SealInfo DER. This is not a claim of 0031 full-text audit.
        makerTbs = new Uint8Array(seal[0].raw);
        if (version === 5) sealTimestamp = optional(seal[4], 3, '印章时间戳', encodingWarnings);
      }
      // PrintableString has a narrower alphabet than ASCII (for example '@'
      // and '_' are not members). These observations stay parser metadata:
      // never rewrite a signed child or disable independent signature checks.
      // OCTET STRING certificate/image/timestamp payloads remain opaque here.
      const pending = [root];
      while (pending.length) {
        const node = pending.pop();
        if (node.tag === 19 && node.value.some(b => !((b >= 65 && b <= 90) || (b >= 97 && b <= 122) || (b >= 48 && b <= 57) || [32,39,40,41,43,44,45,46,47,58,61,63].includes(b))))
          encodingWarnings.push(`PrintableString在字节偏移${node.start}含不属于规定字符集的内容；保留原始签名字节，仅记录编码元数据。`);
        for (const child of node.children) pending.push(child);
      }
      need(signature.length > 0 && makerSignature.length > 0, '签名值为空');
      for (const [label,ts] of [['签章时间戳',signatureTimestamp],['印章时间戳',sealTimestamp]]) if (ts) {
        try{const t=V.der(ts);need(t.tag===48,'时间戳内容不是DER SEQUENCE');}
        catch{encodingWarnings.push(`${label}内容不是完整DER时间戳材料；独立签名保留原始字节核对，时间戳格式检查不通过。`);}
      }
      return { supported: true, version, sealVersion, profile: `SES-v${version}`, note: `已识别v${version}结构并保留精确TBS；不表示全标准符合性、制章签名、时间戳或信任链已验证。`,
        encodingWarnings: [...new Set(encodingWarnings)], timeEncodingConformant, encodingConformant: encodingWarnings.length === 0,
        tbsDer: new Uint8Array(outer[0].raw), signatureValueBytes: signature, signerCertificateBytes: signerCertificate, signatureAlgorithmOid: signatureOid,
        dataHashBytes: dataHash, sealMakerCertificateBytes: makerCertificate, sealMakerSignatureBytes: makerSignature, sealMakerAlgorithmOid: makerOid,
        sealInfoDer: new Uint8Array(seal[0].raw), sealMakerTbsDer: makerTbs, extensionHex: extension ? V.hex(extension) : '', declaredTime,
        signatureTimestampHex: signatureTimestamp ? V.hex(signatureTimestamp) : '', sealTimestampHex: sealTimestamp ? V.hex(sealTimestamp) : '', timestampVerification: 'not-executed' };
    } catch (error) { return { supported: false, version, sealVersion, profile: version == null ? 'unrecognized' : `SES-v${version}`, note: error.message }; }
  }
  async function verifyMaker(profile, adapters = {}) {
    const pending = { executed: false, verified: null, trust: 'not-evaluated', note: '制章签名尚未验证。' };
    if (!profile?.supported || ![1,2,4,5].includes(profile.version)) return { ...pending, note: '该版本的制章签名输入尚未核实，未执行验证。' };
    if (profile.sealMakerAlgorithmOid !== '1.2.156.10197.1.501') return { ...pending, note: '制章签名算法尚未适配；不依据证书算法推测签名算法。' };
    // Raw and DER are representation alternatives, never alternate signed inputs.
    const sig = profile.sealMakerSignatureBytes;
    const formats = sig?.length === 64 ? ['raw', 'der'] : ['der']; let failed;
    for (const signatureFormat of formats) {
      const result = await V.verify({ algorithm: 'SM2-SM3', message: profile.sealMakerTbsDer, signature: sig,
        publicKey: profile.sealMakerCertificateBytes, signatureFormat, inputMode: 'message' }, adapters);
      if (result.verified === true) return { ...result, note: profile.version <= 2 ? '制章人SM2签名值通过：绑定印章信息、制章人证书及算法标识的SEQUENCE。' : '制章人SM2签名值通过：绑定完整印章信息SES_SealInfo。' };
      if (!failed || result.executed) failed = result;
    }
    return failed || pending;
  }
  async function verifyTimestamps(profile,dependencies={},options={}) {
    const output={schema:'oct.ses-timestamps.v1',trusted:null,entries:[]};
    const items=[['signature','签章时间戳',profile?.signatureTimestampHex,profile?.signatureValueBytes],['seal','印章时间戳',profile?.sealTimestampHex,profile?.sealMakerSignatureBytes]];
    for(const [kind,label,hex,signature] of items){
      const entry={kind,label,present:!!hex,checks:[],trusted:null};output.entries.push(entry);
      if(!hex)continue;
      if(options.cancelled?.())throw Object.assign(Error('SES时间戳核验已取消。'),{name:'AbortError'});
      if(!profile?.supported||!(signature instanceof Uint8Array)||!signature.length){entry.checks.push({id:'signatureMaterial',status:'not-executed',detail:'签章结构或原始签名值缺失，未推测时间戳绑定数据。'});continue;}
      if(!scope.WorkspaceTimestampVerification?.verify){entry.checks.push({id:'tokenStructure',status:'not-executed',detail:'时间戳核验模块未加载。'});continue;}
      if(typeof hex!=='string'||hex.length>8*1048576||hex.length%2||!/^[0-9a-f]+$/i.test(hex)){entry.checks.push({id:'tokenStructure',status:'failed',detail:'时间戳材料编码错误或超过4MiB，未分配超限内容。'});continue;}
      const bytes=Uint8Array.from(hex.match(/../g),b=>parseInt(b,16));
      const result=await scope.WorkspaceTimestampVerification.verify(bytes,dependencies,{...options,original:new Uint8Array(signature)});
      Object.assign(entry,{profile:result.profile,checks:result.checks,genTime:result.genTime,overall:result.overall});
      if(kind==='signature'){
        const declared=profile.declaredTime;
        if(!declared?.text||declared.timezone!=='UTC'||declared.encodingWarning||!result.genTime){
          entry.checks.push({id:'signatureTimeOrder',status:'not-executed',detail:'缺少可明确解释的UTC签章时间或时间戳genTime，未推断先后关系。'});
        }else{
          // Compare exact seconds and fractional digits. Date.parse would
          // round fractional precision and must not decide a boundary case.
          const clock=text=>{const m=/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$/.exec(text);need(m,'时间不是完整GeneralizedTime UTC');const d=new Date(0);d.setUTCFullYear(+m[1],+m[2]-1,+m[3]);d.setUTCHours(+m[4],+m[5],+m[6],0);return {seconds:BigInt(d.getTime()/1000),fraction:m[7]||''};};
          try{const a=clock(declared.text),b=clock(result.genTime),digits=Math.max(a.fraction.length,b.fraction.length),ok=a.seconds<b.seconds||a.seconds===b.seconds&&a.fraction.padEnd(digits,'0')<=b.fraction.padEnd(digits,'0');
            entry.checks.push({id:'signatureTimeOrder',status:ok?'passed':'failed',detail:`签章时间${declared.text}${ok?'不晚于':'晚于'}时间戳genTime ${result.genTime}；仅核对已解析的时刻顺序，不据此建立可信时间源。`});
            if(!ok)entry.overall='failed';
          }catch{entry.checks.push({id:'signatureTimeOrder',status:'not-executed',detail:'时间未满足精确UTC比较条件，未推断先后关系。'});}
        }
      }
      entry.bindingTarget='original-signature-value-bytes';
      entry.scopeNote=kind==='signature'?'摘要绑定对象为签章原始签名值字节；GB/T38540-2020 §7.1.6、§7.2 b5。':'摘要绑定对象明确为本次提取的制章签名值字节；不据此宣称GM/T0031-2025全文符合性或可信制章时间。';
    }
    return output;
  }
  scope.WorkspaceSesProfiles = Object.freeze({ inspect, verifyMaker,verifyTimestamps });
  if (typeof parseGmEsignature === 'function') {
    const original = parseGmEsignature;
    parseGmEsignature = function(input) {
      const result = original.apply(this, arguments); if (!result?.isGmSes) return result;
      const profile = inspect(input);
      const common = { ...result, profileSupported: profile.supported, profileNote: profile.note, sesProfile: { ...profile, tbsDer: undefined, signatureValueBytes: undefined, signerCertificateBytes: undefined, dataHashBytes: undefined, sealMakerCertificateBytes: undefined, sealMakerSignatureBytes: undefined, sealInfoDer: undefined, sealMakerTbsDer: undefined } };
      if (!profile.supported) return common;
      return { ...common, standard: `SES v${profile.version}结构（结构兼容，不是符合性认证）`, signatureVersion: `v${profile.version}`, sealVersion: `v${profile.sealVersion}`,
        tbsDer: profile.tbsDer, signatureValueBytes: profile.signatureValueBytes, signatureValueHex: V.hex(profile.signatureValueBytes).toUpperCase(),
        signerCertificateBytes: profile.signerCertificateBytes, signatureAlgorithmOid: profile.signatureAlgorithmOid, dataHashBytes: profile.dataHashBytes, dataHashHex: V.hex(profile.dataHashBytes).toUpperCase(), sealMakerCertificateBytes: profile.sealMakerCertificateBytes,
        sealMakerTbsDer: profile.sealMakerTbsDer, sealMakerSignatureBytes: profile.sealMakerSignatureBytes, sealMakerAlgorithmOid: profile.sealMakerAlgorithmOid };
    };
  }
  if (typeof verifyGmEsignature === 'function') {
    const original = verifyGmEsignature;
    verifyGmEsignature = async function(gm) {
      const result = await original.apply(this, arguments);
      if (!gm?.isGmSes) return result;
      const sealMaker = await verifyMaker({ ...gm.sesProfile, sealMakerTbsDer: gm.sealMakerTbsDer,
        sealMakerSignatureBytes: gm.sealMakerSignatureBytes, sealMakerAlgorithmOid: gm.sealMakerAlgorithmOid,
        sealMakerCertificateBytes: gm.sealMakerCertificateBytes }, {
        async sm2Verify({ message, signature, key, userId }) {
          const curve = EC_CURVES.SM2P256V1, point = parsePoint(V.hex(key), '十六进制', curve);
          const pair = { r: BigInt('0x' + V.hex(signature.subarray(0,32))), s: BigInt('0x' + V.hex(signature.subarray(32))) };
          const digest = sm3Digest(concatByteArrays([sm2Za(point, userId, curve), message]));
          return { verified: await sm2VerifyDigest(digest, pair, point, curve) };
        }
      });
      const timestampVerification=await verifyTimestamps({...gm.sesProfile,signatureValueBytes:gm.signatureValueBytes,sealMakerSignatureBytes:gm.sealMakerSignatureBytes},{
        hash:async(name,bytes)=>new Uint8Array(await computeHashDigestBytes(name,bytes)),
        verifyCms:async(bytes,context={})=>{
          const r=await nativeCryptoEngineRequest(context.family==='SM2'?{command:'timestampVerify2025',parameterSet:'SM2',signature:cryptoEngineBase64(bytes)}:{command:'pkcs7Verify',signature:cryptoEngineBase64(bytes),detached:false});
          if(typeof r?.verified!=='boolean')throw Error('时间戳原生引擎未返回布尔verified。');
          if(!r.verified)return {verified:false,detail:r.detail||'TSA签名不匹配。'};
          if(typeof r.content!=='string')throw Error('时间戳原生引擎未返回实际已验签TSTInfo。');
          return {verified:true,signers:r.signers,content:new Uint8Array(cryptoEngineBytes(r.content,'已验签TSTInfo'))};
        }
      });
      return { ...result, sealMaker,timestampVerification };
    };
  }
  if (typeof esignValidationRows === 'function') {
    const original = esignValidationRows;
    esignValidationRows = function(signature) {
      const rows = original.apply(this, arguments), gm = signature?.gmSignature;
      if (!gm?.isGmSes || !gm.sesProfile) return rows;
      const index = rows.findIndex(r => r[0] === '标准版本与符合性');
      const maker = signature.gmVerification?.sealMaker;
      rows.push(['制章人签名值正确性', maker?.verified === true ? '通过' : maker?.executed ? '未通过' : '未验证', maker?.note || '未执行制章人签名验证。', maker?.executed ? maker.verified : null]);
      const sealIndex = rows.findIndex(r => r[0] === '电子印章有效性');
      if (sealIndex >= 0) rows[sealIndex][2] = '制章签名值见独立验证项；印章授权、制章人证书信任与撤销状态尚未验证。';
      // Compatible legacy encodings are parser metadata, not failed checks.
      // Keep the original structure/signature/digest results and signed bytes;
      // do not turn timezone or encoding differences into verification failures.
      if (index >= 0) rows[index] = ['标准版本与符合性', gm.standard || gm.sesProfile.profile, gm.profileNote + ' 结构支持v1/v4/v5及相应可选字段，业务规范逐条符合性尚未验证。', null];
      const timestamps=signature.gmVerification?.timestampVerification;
      rows.push(['SES时间戳材料', gm.sesProfile.signatureTimestampHex || gm.sesProfile.sealTimestampHex ? '已提取' : '未携带', timestamps?'密码学签名、签名值摘要绑定见独立分项；TSA信任、撤销与可信时间源尚未建立。':'尚未执行时间戳分项核验。', null]);
      const names={tokenStructure:'结构',signedContentDigest:'签名内容摘要',messageImprintBinding:'对原始签名值的摘要绑定',signatureTimeOrder:'签章与时间戳时间顺序',tsaSignature:'TSA签名值',signerCertificateBinding:'签名证书绑定',tsaCertificatePurpose:'TSA证书用途与有效期',certificateTrust:'信任链',revocation:'撤销状态'};
      for(const entry of timestamps?.entries||[])if(entry.present)for(const check of entry.checks)if(names[check.id])rows.push([`${entry.label}：${names[check.id]}`,({passed:'通过',failed:'未通过','execution-error':'执行异常',unsupported:'未支持','not-executed':'未验证','not-provided':'未提供'})[check.status]||check.status,check.detail,check.status==='passed'?true:check.status==='failed'?false:null]);
      return rows;
    };
  }
})(globalThis);
