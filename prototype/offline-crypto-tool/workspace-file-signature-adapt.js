/* Bounded representation/profile adaptation. All mathematical verification is
 * delegated to the production file-signature core; text restoration uses the
 * production byte-conversion core. No inferred digest or guessed SM2 ID. */
(() => {
  'use strict';
  const scope = globalThis, MiB = 1048576, DEFAULT_ID = '1234567812345678';
  const limits = Object.freeze({ sourceBytes: 256 * MiB, signatureInputBytes: 36 * MiB, materialInputBytes: 262144, maxAttempts: 192, learningSteps: 160 });
  const profiles = ['sm2', 'sm9', 'ecdsa', 'rsa-pkcs1', 'rsa-pss', 'cms-detached', 'cms-attached'];
  const encoder = new TextEncoder(), asciiWhitespace = /^[\t\n\v\f\r ]*$/;
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const metadata = file => file ? { name: file.name, size: file.size, type: file.type, lastModified: file.lastModified } : null;
  const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  function cancelled(options) { if (options.signal?.aborted) throw new DOMException('自动适配已取消，未发布本次结果。', 'AbortError'); }
  function observe(options, name, value) { try { options[name]?.(value); } catch { /* Observers never control verification. */ } }
  function emptyChecks() {
    return Object.fromEntries(['structure', 'contentDigest', 'signatureMath', 'certificateTime', 'certificateUsage', 'chain', 'trust'].map(name => [name, { status: 'not-performed', detail: name === 'trust' ? '未验证身份、证书链或信任；数学验签通过不等于可信。' : '尚未执行此项检查。' }]));
  }
  function textEncoding(bytes) {
    if (bytes[0] === 0 && bytes[1] === 0 && bytes[2] === 254 && bytes[3] === 255 || bytes[0] === 255 && bytes[1] === 254 && bytes[2] === 0 && bytes[3] === 0) throw new Error('UTF-32 不在自动适配支持范围。');
    return bytes[0] === 255 && bytes[1] === 254 ? 'utf-16le' : bytes[0] === 254 && bytes[1] === 255 ? 'utf-16be' : 'utf-8';
  }
  function text(bytes) { return new TextDecoder(textEncoding(bytes), { fatal: true }).decode(bytes); }
  function isEncoded(value, format) { return format === 'hex' ? /^[\da-fA-F\t\n\v\f\r ]*$/.test(value) : /^[A-Za-z\d+/=\t\n\v\f\r ]*$/.test(value); }
  function description(encoding, status, bytes, detail, extra = {}) { return { encoding, status, bytes, detail: String(detail), ...extra }; }
  async function sameFiles(a, b, options) {
    if (a === b) return true;
    if (a.size !== b.size) return false;
    for (let offset = 0; offset < a.size; offset += MiB) {
      cancelled(options);
      const length = Math.min(MiB, a.size - offset);
      const x = new Uint8Array(await a.slice(offset, offset + length).arrayBuffer()), y = new Uint8Array(await b.slice(offset, offset + length).arrayBuffer());
      check(x.length === length && y.length === length, '候选原文去重读取不完整。');
      if (!equal(x, y)) return false;
      await new Promise(resolve => setTimeout(resolve, 0));
    }
    cancelled(options); return true;
  }
  function pemBody(value) {
    const match = /^[\t\n\v\f\r ]*-----BEGIN ([A-Za-z\d .#/_+-]+)-----([\s\S]*?)-----END \1-----[\t\n\v\f\r ]*$/.exec(value);
    check(match && !/-----/.test(match[2]), 'PEM 必须为一个首尾匹配的完整对象，不能遗漏其他材料。');
    return { label: match[1], body: match[2] };
  }
  async function decode(input, format, encoding, options) {
    const output = await scope.WorkspaceFileEncodingCore.convert({ file: input, action: 'decode', format, textEncoding: encoding, whitespace: 'ignore' }, options);
    return output;
  }
  async function messages(args, adaptation, options) {
    if (args.file == null) return [];
    check(typeof File === 'function' && args.file instanceof File, '自动适配需要完整 File 原文件。');
    check(args.file.size <= limits.sourceBytes, '自动适配原文件最多 256 MiB，未截取文件。');
    const result = [{ encoding: 'original', textEncoding: null, file: args.file }];
    adaptation.messageCandidates.push(description('original', 'available', args.file.size, '完整原文件原字节；保留 BOM、换行和零字节。'));
    const prefix = new Uint8Array(await args.file.slice(0, 4096).arrayBuffer()); cancelled(options);
    let charset, sample;
    try { charset = textEncoding(prefix); sample = new TextDecoder(charset, { fatal: true }).decode(prefix); }
    catch (error) {
      for (const encoding of ['hex', 'base64']) adaptation.messageCandidates.push(description(encoding, 'skipped', null, '有界前缀不是支持的编码文本：' + error.message));
      return result;
    }
    for (const format of ['hex', 'base64']) {
      if (!isEncoded(sample, format)) { adaptation.messageCandidates.push(description(format, 'skipped', null, `前缀包含 ${format === 'hex' ? 'Hex' : '标准 Base64'} 字符表之外的字符；未改动原文件。`, { textEncoding: charset })); continue; }
      try {
        const converted = await decode(args.file, format, charset, options); cancelled(options);
        const file = new File([converted.output], args.file.name + '.' + format + '.restored.bin', { type: 'application/octet-stream', lastModified: args.file.lastModified });
        let duplicate;
        for (const candidate of result) if (await sameFiles(candidate.file, file, options)) { duplicate = candidate; break; }
        adaptation.messageCandidates.push(description(format, duplicate ? 'duplicate' : 'available', file.size, duplicate ? '完整字节与已有候选相同，数学验签只执行一次。' : '完整严格还原；字符、尾部和非零填充位均经现有转换核心验证。', { textEncoding: charset, ...(duplicate ? { aliasOf: duplicate.encoding } : {}) }));
        if (!duplicate) result.push({ encoding: format, textEncoding: charset, file });
      } catch (error) {
        if (error.name === 'AbortError') throw error;
        adaptation.messageCandidates.push(description(format, 'failed', null, error.message, { textEncoding: charset, code: error.code || null, characterIndex: error.characterIndex ?? null, byteOffset: error.byteOffset ?? null }));
      }
    }
    return result;
  }
  async function representations(value, label, maximum, descriptions, options) {
    const binary = value instanceof Uint8Array;
    check(binary || typeof value === 'string', `${label}须为原始字节或文本。`);
    const input = binary ? new Uint8Array(value) : encoder.encode(value);
    check(input.length > 0 && input.length <= maximum, `${label}输入超出容量预算或为空。`);
    const result = [];
    const add = (encoding, bytes, detail) => {
      const duplicate = result.find(item => equal(item.bytes, bytes));
      descriptions.push(description(encoding, duplicate ? 'duplicate' : 'available', bytes.length, duplicate ? '与已有表示还原为相同字节。' : detail, duplicate ? { aliasOf: duplicate.encoding } : {}));
      if (!duplicate) result.push({ encoding, bytes: new Uint8Array(bytes) });
    };
    if (binary) add('original', input, '按原始二进制字节检查结构。');
    let decoded;
    try { decoded = binary ? text(input) : value.replace(/^\ufeff/, ''); }
    catch (error) { descriptions.push(description('text', 'skipped', null, error.message)); return result; }
    const trimmed = decoded.replace(/^[\t\n\v\f\r ]+|[\t\n\v\f\r ]+$/g, '');
    if(scope.WorkspaceTextMaterial&&(/[\\%"']/.test(decoded)||/^data:/i.test(trimmed))){
      try{const restored=scope.WorkspaceTextMaterial.inspect(decoded,{maxBytes:Math.min(maximum,16*MiB),maxCharacters:maximum});if(restored.recognized&&restored.bytes)add(restored.format,restored.bytes,restored.notes.join(' ')||'使用共享材料适配器还原复制表示，保留原来源字节。');}
      catch(error){descriptions.push(description('clipboard-text','failed',null,error.message));}
    }
    if (/^-----BEGIN /.test(trimmed)) {
      try {
        const pem = pemBody(decoded), file = new File([pem.body], 'material-base64.txt');
        const converted = await decode(file, 'base64', 'utf-8', options);
        add('pem', new Uint8Array(await converted.output.arrayBuffer()), `完整匹配的 PEM 装甲 ${pem.label}；标签不作为算法证据。`);
      } catch (error) { if (error.name === 'AbortError') throw error; descriptions.push(description('pem', 'failed', null, error.message)); }
    } else if (trimmed.startsWith('{') && label !== '签名') {
      try { add('jwk', new Uint8Array(await scope.WorkspaceStandardKeyFormats.importJwk(scope.WorkspaceStandardKeyFormats.parseJson(trimmed))), '使用现有 JWK 解析与标准密钥转换。'); }
      catch (error) { descriptions.push(description('jwk', 'failed', null, error.message)); }
    } else {
      const tagged = /^(hex:|base64:|0x)/i.exec(trimmed), body = tagged ? trimmed.slice(tagged[0].length) : decoded;
      for (const format of ['hex', 'base64']) {
        if (tagged && (tagged[0].toLowerCase() === 'base64:' ? format !== 'base64' : format !== 'hex')) continue;
        if (!isEncoded(body, format) || asciiWhitespace.test(body)) { descriptions.push(description(format, 'skipped', null, '不是非空的该编码字符表文本。')); continue; }
        try {
          const file = new File([body], 'material.txt'), converted = await decode(file, format, 'utf-8', options);
          add(format, new Uint8Array(await converted.output.arrayBuffer()), '现有转换核心严格还原全部编码文本。');
        } catch (error) { if (error.name === 'AbortError') throw error; descriptions.push(description(format, 'failed', null, error.message)); }
      }
    }
    cancelled(options); return result;
  }
  async function keyCandidates(value, role, adaptation, options, allowSm9 = false) {
    if (value == null || value === '') return [];
    const { WorkspaceCertificateConversion: C, WorkspaceStandardKeyFormats: K } = scope;
    const descriptions = adaptation.materialCandidates[role], representationsList = await representations(value, role === 'certificate' ? '证书' : '公钥', limits.materialInputBytes, descriptions, options);
    const result = [];
    const append = (representation, bytes, spki, candidateProfiles, detail, extra = {}) => {
      const existing = result.find(candidate => candidate.profiles.includes('sm9') || candidateProfiles.includes('sm9') ? candidate.profiles.includes('sm9') && candidateProfiles.includes('sm9') && equal(candidate.spki, spki) : K.samePublic(candidate.spki, spki));
      if (existing) { descriptions.push(description(representation.encoding, 'duplicate', bytes.length, '公钥值与已有材料相同；不重复数学验签。')); return; }
      result.push({ encoding: representation.encoding, bytes, spki, profiles: candidateProfiles, ...extra });
      descriptions.push(description(representation.encoding, 'parsed', bytes.length, detail, { profiles: candidateProfiles }));
    };
    for (const representation of representationsList) {
      const bytes = representation.bytes;
      if (bytes.length > scope.WorkspaceFileSignatureCore.limits.materialBytes) { descriptions.push(description(representation.encoding, 'skipped', bytes.length, '还原材料超过 64 KiB。')); continue; }
      if (allowSm9 && role === 'publicKey') {
        if (bytes.length === 128 || bytes.length === 129 && bytes[0] === 4) {
          append(representation, bytes, bytes, ['sm9'], 'SM9 裸主公钥候选；保留坐标顺序，由本地引擎核验曲线点与签名。');
          continue;
        }
        try {
          let node = C.materialParse(bytes);
          if (node.tag === 48 && node.children?.length === 1) node = node.children[0];
          if (node.tag === 3 && node.value.length === 130 && node.value[0] === 0 && node.value[1] === 4) {
            append(representation, bytes, bytes, ['sm9'], 'SM9 签名主公钥编码候选；曲线点和实际角色仍须真实本地引擎核验。');
            continue;
          }
        } catch { /* Complete ASN.1 parsing only; never repair candidate bytes. */ }
      }
      if (role !== 'certificate' && [33, 64, 65].includes(bytes.length)) {
        let accepted = false;
        for (const [curve, profile] of [['SM2', 'sm2'], ['P-256', 'ecdsa']]) {
          try {
            const point = K.normalizeEcPoint(curve, bytes.length === 64 ? Uint8Array.from([4, ...bytes]) : bytes);
            // The existing standard-key module intentionally does not map SM2
            // to a JWK curve. Reuse the app's DER encoders for the same-value
            // id-ecPublicKey + SM2 named-curve SPKI; do not relabel it P-256.
            const spki = curve === 'SM2'
              ? derSequence([derSequence([derOid(C.O.ec), derOid(C.O.sm2)]), derBitString(point)])
              : new Uint8Array(await K.importJwk({ kty: 'EC', crv: curve, x: K.b64u(point.subarray(1, 33)), y: K.b64u(point.subarray(33)) }));
            append(representation, spki, spki, [profile], `${curve} 原始公钥点经现有曲线校验并规范化为同值 SPKI。`); accepted = true;
          } catch { /* A raw compressed point may be viable on one or both supported curves. */ }
        }
        if (accepted) continue;
      }
      try {
        const info = C.describe(bytes);
        check(role === 'certificate' ? info.kind === 'certificate' : ['certificate', 'public-key', 'rsa-public-key'].includes(info.kind), role === 'certificate' ? '证书槽需要 X.509 证书。' : '需要公钥或证书，不能使用私钥或未识别对象。');
        const spki = C.publicKey(bytes), pub = C.describe(spki), algorithm = pub.algorithm;
        let possible, modulusBytes;
        if (algorithm.oid === C.O.ec && algorithm.curve === C.O.sm2) possible = ['sm2'];
        else if (algorithm.oid === C.O.ec && algorithm.curve === '1.2.840.10045.3.1.7') possible = ['ecdsa'];
        else if ([C.O.rsa, C.O.pss].includes(algorithm.oid)) {
          possible = algorithm.oid === C.O.pss ? ['rsa-pss'] : ['rsa-pkcs1', 'rsa-pss'];
          const jwk = await K.exportJwk(bytes); modulusBytes = K.unb64u(jwk.n).length;
        } else throw new Error('材料算法不属于当前支持的 SM2、P-256 或 RSA。');
        append(representation, bytes, spki, possible, `解析为 ${info.kind}；这里只识别公钥算法，不验证证书身份或信任。`, { modulusBytes });
      } catch (error) { descriptions.push(description(representation.encoding, 'failed', bytes.length, error.message)); }
    }
    cancelled(options); return result;
  }
  function signatureKind(bytes) {
    const C = scope.WorkspaceCertificateConversion, result = { ec: [], cms: null, sm9: false, sm9Raw: bytes.length === 96 || bytes.length === 97 || bytes.length === 65 && [2, 3].includes(bytes[32]) };
    if (bytes.length === 64) result.ec.push('raw');
    try {
      const root = C.materialParse(bytes);
      if (root.tag === 48 && root.children.length === 2 && root.children.every(child => child.tag === 2)) result.ec.push('der');
      if (root.tag === 48 && root.children.length === 2 && root.children[0].tag === 4 && root.children[1].tag === 3) result.sm9 = true;
      if (root.tag === 48 && root.children.length === 2 && root.children[0].tag === 6 && [C.O.signed, '1.2.156.10197.6.1.4.2.2'].includes(C.oidValue(root.children[0]))) {
        const body = root.children[1]?.children?.[0], content = body?.children?.[2];
        check(body?.tag === 48 && content?.tag === 48, 'SignedData 内容结构无效。');
        result.cms = content.children.length > 1 ? 'cms-attached' : 'cms-detached';
      }
    } catch { /* Parsing does not authenticate; impossible structures are not tried as CMS. */ }
    return result;
  }
  function needsSm9Identity(bytes){try{const r=scope.WorkspaceCertificateConversion.materialParse(bytes),h=r.children?.[0],point=r.children?.[1];return r.tag===48&&r.children.length===2&&h?.tag===4&&h.value.length>0&&h.value.length<=32&&point?.tag===3&&point.value.length===66&&point.value[0]===0&&point.value[1]===4;}catch{return false;}}
  function cmsSignerKeys(bytes) {
    const C = scope.WorkspaceCertificateConversion, root = C.materialParse(bytes), body = root.children[1]?.children?.[0];
    const signers = body?.children?.at(-1), certificates = body?.children?.find(node => node.tag === 160)?.children || [];
    check(signers?.tag === 49 && signers.children.length > 0, 'CMS 缺少实际签名者，不能绑定外部公钥。');
    return signers.children.map(signer => {
      const sid = signer.children[1];
      check(sid?.tag === 48 && sid.children.length === 2, 'CMS 外部公钥绑定仅支持现有核心的 issuerAndSerialNumber 标识。');
      const matching = certificates.filter(node => {
        try {
          if (C.describe(node.raw).kind !== 'certificate') return false;
          const tbs = node.children[0].children, offset = tbs[0]?.tag === 160 ? 1 : 0;
          return equal(C.canonicalize(tbs[offset + 2].raw), C.canonicalize(sid.children[0].raw)) && equal(C.canonicalize(tbs[offset].raw), C.canonicalize(sid.children[1].raw));
        } catch { return false; }
      });
      check(matching.length === 1, 'CMS 签名者标识无法唯一关联到内嵌证书；没有任选第一张证书。');
      return C.publicKey(matching[0].raw);
    });
  }
  function attemptMetadata(message, signature, profile, encoding, pair, id, index, mode) {
    return { index, messageEncoding: message.encoding, messageTextEncoding: message.textEncoding, profile, signatureEncoding: encoding, signatureWrapping: signature.encoding, keyEncoding: pair?.publicKey?.encoding ?? null, certificateEncoding: pair?.certificate?.encoding ?? null, keyBinding: profile.startsWith('cms-') ? pair ? 'external-key-match-required' : 'embedded-cms-signer' : 'provided-public-material', sm2Id: profile === 'sm2' ? id : null, ...(profile === 'sm2' ? { sm2VerifyMode: mode, eHex: null } : {}), ...(profile === 'sm9' ? { sm9Identity: id } : {}), messageBytes: message.file?.size ?? null, verified: false, status: 'skipped', detail: '', error: null, equivalentTo: null };
  }
  function normalizedSignature(entry) {
    if (!['sm2', 'ecdsa'].includes(entry.profile) || entry.encoding === 'raw') return entry.signature.bytes;
    const root = scope.WorkspaceCertificateConversion.materialParse(entry.signature.bytes), result = new Uint8Array(64);
    root.children.forEach((integer, index) => {
      let bytes = integer.value;
      while (bytes.length > 32 && bytes[0] === 0) bytes = bytes.subarray(1);
      check(index < 2 && bytes.length <= 32, '已经通过的 EC 签名整数宽度不一致。'); result.set(bytes, index * 32 + 32 - bytes.length);
    });
    return result;
  }
  async function equivalentMatch(a, entry, file, options) {
    if (a.entry.profile !== entry.profile || a.entry.id !== entry.id || a.entry.mode !== entry.mode || !equal(a.signature, normalizedSignature(entry))) return false;
    const left = a.entry.pair?.publicKey || a.entry.pair?.certificate, right = entry.pair?.publicKey || entry.pair?.certificate;
    if (!!left !== !!right || left && !(entry.profile === 'sm9' ? equal(left.spki, right.spki) : scope.WorkspaceStandardKeyFormats.samePublic(left.spki, right.spki))) return false;
    return sameFiles(a.file, file, options);
  }
  async function containerObservation(file, options) {
    const bytes = new Uint8Array(await file.slice(0, 65536).arrayBuffer()); cancelled(options);
    const lf = bytes.indexOf(10);
    if (lf <= 0 || lf + 1 >= file.size) return null;
    try {
      const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, lf)));
      if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
      if (!bytes.subarray(lf + 1).some(byte => byte < 9 || byte > 13 && byte < 32 || byte >= 127)) return null;
      const declaredAlgorithms = {};
      for (const name of ['authAlg', 'vekEncAlg', 'videoEncAlg']) if (typeof value[name] === 'string') declaredAlgorithms[name] = value[name].slice(0, 128);
      return { type: 'json-header-with-binary', headerBytes: lf, separatorBytes: 1, payloadOffset: lf + 1, payloadBytes: file.size - lf - 1, declaredAlgorithms, notes: ['仅观察 JSON 首行及其后字节；LF 的正式分隔语义待格式说明确认。', '只说明头部声明，不等于已解密或标准符合性；未剥离头部参与验签。', 'LF 后所有字节完整保留，包括首个零字节；没有认定具体视频或媒体格式。'] };
    } catch { return null; }
  }
  async function verify(args, options = {}) {
    check(args && typeof args === 'object', '自动适配参数无效。');
    check(options && typeof options === 'object', '自动适配选项无效。');
    const core = scope.WorkspaceFileSignatureCore;
    check(core?.verify && scope.WorkspaceFileEncodingCore?.convert && scope.WorkspaceCertificateConversion && scope.WorkspaceStandardKeyFormats, '自动适配所需的现有签验或文件转换组件未加载。');
    check(args.profile === undefined || args.profile === 'auto' || profiles.includes(args.profile), '自动适配签名配置无效。');
    const id = args.sm2Id ?? DEFAULT_ID;
    check(typeof id === 'string' && encoder.encode(id).length <= 8191, 'SM2 ID 须为最多 8191 字节的 UTF-8 文本。');
    const sm9Id = args.sm9Identity;
    check(sm9Id == null || typeof sm9Id === 'string' && encoder.encode(sm9Id).length <= 8191, 'SM9 用户标识须为最多8191字节的UTF-8文本。');
    check(args.profile !== 'sm9' || typeof sm9Id === 'string' && encoder.encode(sm9Id).length > 0, 'SM9 文件验签须明确填写用户标识；未猜测。');
    check(args.signatureBytes instanceof Uint8Array && args.signatureBytes.length > 0, '请提供非空签名原始材料。');
    cancelled(options);
    const adaptation = { version: 1, source: metadata(args.file), attempts: [], matches: [], selected: null, ambiguous: false, notices: [], messageCandidates: [], signatureCandidates: [], materialCandidates: { publicKey: [], certificate: [] }, learningStepsOmitted: 0 };
    let emitted = 0, currentAttempt = null;
    const hooks = {
      signal: options.signal,
      onProgress: value => observe(options, 'onProgress', { ...value, phase: 'adaptation:' + (value.phase || 'verify'), attempt: currentAttempt?.index ?? null, attemptCount: adaptation.attempts.length }),
      onStep: value => {
        if (emitted >= limits.learningSteps) { adaptation.learningStepsOmitted++; return; }
        emitted++;
        const safe = structuredClone(value);
        if (currentAttempt) safe.values = [{ label: '自动适配候选', text: `${currentAttempt.index + 1}: ${currentAttempt.messageEncoding}/${currentAttempt.profile}/${currentAttempt.signatureWrapping}/${currentAttempt.signatureEncoding}${currentAttempt.sm2VerifyMode ? '/' + currentAttempt.sm2VerifyMode : ''}${currentAttempt.sm2Id === null ? '' : '/ID=' + JSON.stringify(currentAttempt.sm2Id)}` }, ...(safe.values || [])];
        observe(options, 'onStep', safe);
      }
    };
    const result = { profile: args.profile ?? 'auto', source: metadata(args.file), parameters: { automaticAdaptation: true }, checks: emptyChecks(), verified: false, verifiedContent: null, verifiedFile: null, verifiedInputFile: null, warnings: [], adaptation };
    const messageList = await messages(args, adaptation, hooks), signatureList = await representations(args.signatureBytes, '签名', limits.signatureInputBytes, adaptation.signatureCandidates, hooks);
    if((sm9Id==null||sm9Id==='')&&signatureList.some(item=>needsSm9Identity(item.bytes))){result.requiresSm9Identity=true;adaptation.notices.push('已识别 SM9 签名结构，需提供签发时的签名者标识；未猜测标识或认定通过。');}
    const pub = await keyCandidates(args.publicKey, 'publicKey', adaptation, hooks, typeof sm9Id === 'string' && sm9Id.length > 0), cert = await keyCandidates(args.certificate, 'certificate', adaptation, hooks);
    const suppliedPub = args.publicKey != null && args.publicKey !== '', suppliedCert = args.certificate != null && args.certificate !== '';
    const failMaterial = suppliedPub && !pub.length || suppliedCert && !cert.length;
    let pairs = [];
    if (pub.length && cert.length) {
      for (const publicKey of pub) for (const certificate of cert) if (!publicKey.profiles.includes('sm9') && scope.WorkspaceStandardKeyFormats.samePublic(publicKey.spki, certificate.spki)) pairs.push({ publicKey, certificate, profiles: publicKey.profiles.filter(profile => certificate.profiles.includes(profile)) });
      if (!pairs.length) adaptation.notices.push('所填公钥与证书公钥不匹配；没有忽略任何一份材料，也没有继续输出验签通过。');
    } else pairs = (pub.length ? pub.map(publicKey => ({ publicKey, profiles: publicKey.profiles })) : cert.map(certificate => ({ certificate, profiles: certificate.profiles })));
    const blocked = failMaterial || suppliedPub && suppliedCert && !pairs.length;
    if (failMaterial) adaptation.notices.push('至少一份明确提供的公钥或证书未能解析为支持的公开材料；请查看材料候选失败原因。');
    if (!messageList.length) adaptation.messageCandidates.push(description('embedded', 'available', null, '未选择外部文件；可完整验证明确含内嵌内容的 CMS。分离 CMS 保留结构与缺少原文的逐项结果，不视为验签通过。'));
    const plan = [];
    for (const signature of signatureList) {
      if (signature.bytes.length > core.limits.signatureBytes) { adaptation.signatureCandidates.push(description(signature.encoding, 'skipped', signature.bytes.length, '还原签名超过现有 9 MiB 签名容量。')); continue; }
      const kind = signatureKind(signature.bytes);
      if (kind.cms && (args.profile === undefined || args.profile === 'auto' || args.profile === kind.cms)) {
        let cmsPairs = [{ pair: null, skipReason: null }];
        if (suppliedPub || suppliedCert) {
          cmsPairs = [];
          try {
            const signers = cmsSignerKeys(signature.bytes);
            for (const pair of pairs) {
              const spki = (pair.publicKey || pair.certificate).spki;
              const matching = signers.filter(key => scope.WorkspaceStandardKeyFormats.samePublic(key, spki));
              cmsPairs.push({ pair, skipReason: matching.length === 1 ? null : matching.length ? '外部公钥匹配多个 CMS 签名者，无法唯一关联；未执行该候选。' : '外部公钥/证书与 CMS 实际签名者公钥不符；未忽略所提供材料。' });
            }
            if (!cmsPairs.length) cmsPairs.push({ pair: null, skipReason: '外部公钥或证书不可用，不能约束 CMS 签名者。' });
          } catch (error) { cmsPairs.push({ pair: pairs[0] || null, skipReason: error.message }); }
        }
        for (const { pair, skipReason } of cmsPairs) for (const message of messageList.length ? messageList : [{ encoding: 'embedded', textEncoding: null, file: null }]) plan.push({ message, signature, profile: kind.cms, encoding: 'der', pair, id: null, skipReason });
      }
      for (const pair of pairs) for (const profile of pair.profiles) {
        if (args.profile !== undefined && args.profile !== 'auto' && args.profile !== profile) continue;
        // SM9 raw length is only a representation candidate after an explicit
        // identity and SM9 master-public material have formed this pair.
        const encodings = profile === 'sm2' || profile === 'ecdsa' ? kind.ec : profile === 'sm9' ? kind.sm9 ? ['der'] : kind.sm9Raw ? ['raw'] : [] : signature.bytes.length === (pair.publicKey || pair.certificate).modulusBytes ? ['raw'] : [];
        for (const encoding of encodings) for (const message of messageList) {
          for (const sm2Id of profile === 'sm2' ? id === DEFAULT_ID ? [DEFAULT_ID, ''] : [id] : profile === 'sm9' ? [sm9Id] : [null]) plan.push({ message, signature, profile, encoding, pair, id: sm2Id, ...(profile === 'sm2' ? { mode: 'message' } : {}) });
          if (profile === 'sm2' && message.file?.size === 32) plan.push({ message, signature, profile, encoding, pair, id: null, mode: 'digest' });
        }
      }
    }
    check(plan.length <= limits.maxAttempts, `可行组合超过 ${limits.maxAttempts} 项容量，未执行部分穷举并冒充完整适配。请明确算法或材料编码。`);
    if (!plan.length) adaptation.notices.push('没有同时满足原文、签名结构和公钥算法的可行组合；未把解析成功当作验签通过。');
    if (blocked) adaptation.notices.push('全部可行组合因公钥/证书材料错误或冲突跳过。');
    let selectedResult = null, selectedFile = null, soleCmsInspection = null, soleCmsSource = null, differentCmsSources = false;
    const matchClasses = [];
    for (const entry of plan) {
      cancelled(options);
      const attempt = attemptMetadata(entry.message, entry.signature, entry.profile, entry.encoding, entry.pair, entry.id, adaptation.attempts.length, entry.mode);
      adaptation.attempts.push(attempt); currentAttempt = attempt;
      const ec = ['sm2', 'ecdsa'].includes(entry.profile), budget = ec ? core.limits.ecFileBytes ?? core.limits.fileBytes : core.limits.fileBytes;
      if (blocked) attempt.detail = '公钥或证书材料无效/冲突；未执行数学验签。';
      else if (entry.skipReason) attempt.detail = entry.skipReason;
      else if (!entry.message.file && !entry.profile.startsWith('cms-')) attempt.detail = '当前组合需要完整外部原文件；未猜测或省略原文。';
      else if (entry.message.file && entry.message.file.size > budget) attempt.detail = `完整原文 ${entry.message.file.size} 字节超过该算法现有 ${budget} 字节容量，未截取或改作摘要验签。`;
      else {
        try {
          if (entry.profile.startsWith('cms-') && entry.pair) attempt.keyBinding = 'external-key-matched-to-one-cms-signer';
          const payload = { profile: entry.profile, signatureBytes: entry.signature.bytes, signatureEncoding: entry.encoding, sm2Id: entry.id ?? id, ...(entry.message.file ? { file: entry.message.file } : {}), ...(entry.pair?.publicKey ? { publicKey: entry.pair.publicKey.bytes } : {}), ...(entry.pair?.certificate ? { certificate: entry.pair.certificate.bytes } : {}) };
          if (entry.profile === 'sm2') payload.sm2VerifyMode = entry.mode;
          if (entry.profile === 'sm9') payload.sm9Identity = sm9Id;
          const computed = await core.verify(payload, hooks); cancelled(options);
          if (computed.cmsInspection) {
            if (!soleCmsSource) { soleCmsSource = { signature: entry.signature.bytes, file: entry.message.file }; soleCmsInspection = computed.cmsInspection; }
            else if (soleCmsSource.signature !== entry.signature.bytes || soleCmsSource.file !== entry.message.file) differentCmsSources = true;
          }
          attempt.verified = computed.verified === true;
          if (entry.profile === 'sm2') {
            const executed = computed.sm2Verification?.attempts;
            if (executed?.length === 1) {
              check(executed[0].mode === entry.mode && executed[0].e instanceof Uint8Array && executed[0].e.length === 32, 'SM2 实际执行模式或 e 记录不符。');
              attempt.eHex = Array.from(executed[0].e, byte => byte.toString(16).padStart(2, '0')).join('');
            }
          }
          attempt.status = attempt.verified ? 'verified' : 'failed';
          attempt.detail = computed.checks.signatureMath.detail;
          if (!attempt.verified && computed.checks.structure.status === 'failed') attempt.detail = computed.checks.structure.detail;
          if (!attempt.verified && computed.checks.contentDigest.status === 'failed') attempt.detail = computed.checks.contentDigest.detail;
          if (attempt.verified && entry.profile === 'cms-attached' && !entry.message.file) {
            check(computed.verifiedContent instanceof Uint8Array, '本地引擎没有返回已经验证的完整内嵌原文。');
            attempt.messageBytes = computed.verifiedContent.length;
          }
          if (attempt.verified) {
            const verifiedFile = entry.message.file || new File([computed.verifiedContent], 'cms-verified-content.bin', { type: 'application/octet-stream' });
            let equivalent;
            for (const prior of matchClasses) if (await equivalentMatch(prior, entry, verifiedFile, options)) { equivalent = prior; break; }
            if (equivalent) attempt.equivalentTo = equivalent.attempt.index;
            else matchClasses.push({ attempt, entry, file: verifiedFile, signature: normalizedSignature(entry) });
            adaptation.matches.push(attempt);
            if (!selectedResult) {
              selectedResult = computed;
              selectedFile = verifiedFile;
            }
          }
        } catch (error) {
          if (error.name === 'AbortError') throw error;
          attempt.verified = false; attempt.status = 'error'; attempt.error = error.message; attempt.detail = error.message;
        }
      }
      hooks.onStep({ title: '记录自动适配组合的实际结果', formula: '通过 = 现有验签核心返回 verified === true', principle: '分别记录编码、算法、完整输入字节数、SM2 输入模式、ID 与实际失败/容量原因；32 字节输入分别实测原文和给定 e，未知 ID 不猜测。', values: [{ label: '状态', text: attempt.status }, { label: '完整输入字节数', text: String(attempt.messageBytes ?? '内嵌内容尚未取得') }, ...(attempt.sm2VerifyMode ? [{ label: 'SM2 输入模式', text: attempt.sm2VerifyMode }, { label: '实际 e（十六进制）', text: attempt.eHex ?? '未取得' }] : []), { label: '结果依据', text: attempt.detail }] });
      observe(options, 'onProgress', { phase: 'adaptation:combinations', loadedBytes: attempt.index + 1, totalBytes: plan.length, progress: (attempt.index + 1) / plan.length, attempt: attempt.index, attemptCount: plan.length });
      await new Promise(resolve => setTimeout(resolve, 0));
    }
    currentAttempt = null; cancelled(options);
    adaptation.selected = adaptation.matches[0] || null;
    adaptation.ambiguous = matchClasses.length > 1;
    if (selectedResult) {
      result.profile = selectedResult.profile; result.parameters = { ...selectedResult.parameters, automaticAdaptation: true };
      result.checks = structuredClone(selectedResult.checks); result.verified = true;
      result.warnings.push(...selectedResult.warnings);
      if (!adaptation.ambiguous && selectedResult.cmsInspection) result.cmsInspection = selectedResult.cmsInspection;
      if (!adaptation.ambiguous) {
        if (adaptation.selected.sm2VerifyMode === 'digest') result.verifiedInputFile = selectedFile;
        else { result.verifiedFile = selectedFile; result.verifiedContent = selectedResult.verifiedContent; adaptation.container = await containerObservation(selectedFile, options); }
      }
      else adaptation.notices.push('有多个不同候选组合数学验签成功；完整记录全部匹配，第一项仅为展示候选，未自动选定可导入原文。');
    } else {
      result.checks.structure = { status: blocked || !plan.length ? 'failed' : 'not-reported', detail: adaptation.notices.join(' ') || '候选结构已交由现有核心逐项检查，详见每项结果。' };
      result.checks.signatureMath = { status: adaptation.attempts.some(attempt => attempt.status === 'failed') ? 'failed' : 'not-performed', detail: '没有任何候选得到数学验签成功；错误、跳过与容量限制均不作为通过。' };
      if (soleCmsInspection && !differentCmsSources) result.cmsInspection = soleCmsInspection;
      else if (differentCmsSources) adaptation.notices.push('多个不同 CMS/原文候选产生不同检查记录，未猜测或合并成单一签名者表格；请在组合记录中核对后明确材料。');
    }
    result.checks.chain = { status: 'not-performed', detail: '自动适配未构建或验证证书链。' };
    result.checks.trust = { status: 'not-performed', detail: '自动适配不认定身份或信任；数学验签成功不等于签名者可信。' };
    if (adaptation.learningStepsOmitted) observe(options, 'onStep', { title: '自动适配学习预览容量', formula: `省略步骤数 = ${adaptation.learningStepsOmitted}`, principle: '学习预览有界；组合元数据保留全部结果，不把省略预览当作未执行。', values: [{ label: '省略的学习步骤数', text: String(adaptation.learningStepsOmitted) }] });
    validateResult(result); cancelled(options); return result;
  }
  function validateResult(result) {
    check(result && typeof result === 'object' && typeof result.verified === 'boolean', '自动适配结果无效。');
    const a = result.adaptation;
    check(a && a.version === 1 && Array.isArray(a.attempts) && a.attempts.length <= limits.maxAttempts && Array.isArray(a.matches), '自动适配组合记录无效。');
    check(JSON.stringify(result.source) === JSON.stringify(a.source), '自动适配原文件元数据与结果来源不符。');
    if (a.source !== null) check(a.source && typeof a.source.name === 'string' && Number.isSafeInteger(a.source.size) && a.source.size >= 0 && a.source.size <= limits.sourceBytes && Number.isSafeInteger(a.source.lastModified), '自动适配原文件元数据无效。');
    check(typeof a.ambiguous === 'boolean' && a.ambiguous === (a.matches.filter(attempt => attempt.equivalentTo === null).length > 1), '自动适配歧义标记与不同匹配组合数量不符。');
    check(Array.isArray(a.notices) && a.notices.every(value => typeof value === 'string') && Array.isArray(a.messageCandidates) && a.messageCandidates.length <= 4 && Array.isArray(a.signatureCandidates) && a.signatureCandidates.length <= 16, '自动适配候选说明无效。');
    check(a.materialCandidates && ['publicKey', 'certificate'].every(name => Array.isArray(a.materialCandidates[name]) && a.materialCandidates[name].length <= 32), '自动适配公开材料记录无效。');
    check(Number.isSafeInteger(a.learningStepsOmitted) && a.learningStepsOmitted >= 0, '自动适配省略步骤计数无效。');
    for (const [index, attempt] of a.attempts.entries()) {
      check(attempt.index === index && profiles.includes(attempt.profile) && ['original', 'hex', 'base64', 'embedded'].includes(attempt.messageEncoding) && ['raw', 'der'].includes(attempt.signatureEncoding) && ['original', 'hex', 'base64', 'pem'].includes(attempt.signatureWrapping), '自动适配单项组合参数无效。');
      check(['verified', 'failed', 'skipped', 'error'].includes(attempt.status) && attempt.verified === (attempt.status === 'verified') && typeof attempt.detail === 'string' && (attempt.error === null || typeof attempt.error === 'string'), '自动适配单项结果无效。');
      check(attempt.messageBytes === null || Number.isSafeInteger(attempt.messageBytes) && attempt.messageBytes >= 0 && attempt.messageBytes <= limits.sourceBytes, '自动适配原文字节数无效。');
      const sm2Mode = attempt.sm2VerifyMode ?? 'message';
      if (attempt.profile === 'sm2') {
        check(['message', 'digest'].includes(sm2Mode), '自动适配 SM2 输入模式无效。');
        check(sm2Mode === 'digest' ? attempt.sm2Id === null && attempt.messageBytes === 32 : typeof attempt.sm2Id === 'string' && encoder.encode(attempt.sm2Id).length <= 8191, '自动适配 SM2 ID 或给定 e 长度记录无效。');
        if (attempt.sm2VerifyMode !== undefined) check(attempt.eHex === null && !attempt.verified || typeof attempt.eHex === 'string' && /^[0-9a-f]{64}$/i.test(attempt.eHex), '自动适配实际 SM2 e 记录无效。');
      } else check(attempt.sm2Id === null && attempt.sm2VerifyMode === undefined && attempt.eHex === undefined, '非 SM2 组合不能携带 SM2 输入模式。');
      if (attempt.profile === 'sm9') check(typeof attempt.sm9Identity === 'string' && encoder.encode(attempt.sm9Identity).length > 0 && encoder.encode(attempt.sm9Identity).length <= 8191 && ['der', 'raw'].includes(attempt.signatureEncoding), '自动适配 SM9 用户标识或签名编码无效。');
      check(attempt.equivalentTo === null || Number.isSafeInteger(attempt.equivalentTo) && attempt.verified && attempt.equivalentTo >= 0 && attempt.equivalentTo < index && a.attempts[attempt.equivalentTo]?.verified && a.attempts[attempt.equivalentTo].equivalentTo === null && a.attempts[attempt.equivalentTo].profile === attempt.profile && a.attempts[attempt.equivalentTo].sm2Id === attempt.sm2Id && (a.attempts[attempt.equivalentTo].sm2VerifyMode ?? 'message') === sm2Mode && a.attempts[attempt.equivalentTo].sm9Identity === attempt.sm9Identity && a.attempts[attempt.equivalentTo].messageBytes === attempt.messageBytes, '自动适配等价匹配关联无效。');
    }
    const passed = a.attempts.filter(attempt => attempt.verified);
    check(a.matches.length === passed.length && a.matches.every((attempt, index) => attempt.index === passed[index].index && JSON.stringify(attempt) === JSON.stringify(passed[index])), '自动适配匹配列表与数学结果不符。');
    check(result.verified === (passed.length > 0) && (passed.length ? a.selected && JSON.stringify(a.selected) === JSON.stringify(passed[0]) : a.selected === null), '自动适配选定组合与通过结果不符。');
    if (result.verified) {
      check(result.profile === a.selected.profile && result.checks?.signatureMath?.status === 'passed', '自动适配报告算法或数学状态与成功组合不符。');
      if (result.parameters.signatureEncoding !== undefined) check(result.parameters.signatureEncoding === a.selected.signatureEncoding, '自动适配签名表示与成功组合不符。');
      if (a.selected.profile === 'sm2') {
        check(result.parameters.sm2Id === a.selected.sm2Id, '自动适配 SM2 ID 与成功组合不符。');
        if (a.selected.sm2VerifyMode !== undefined) check(result.parameters.sm2MatchedMode === a.selected.sm2VerifyMode && result.parameters.eHex?.toLowerCase() === a.selected.eHex?.toLowerCase(), '自动适配 SM2 实际输入模式或 e 与成功组合不符。');
      }
      if (a.selected.profile === 'sm9') check(result.parameters.sm9Identity === a.selected.sm9Identity, '自动适配 SM9 用户标识与成功组合不符。');
    }
    for (const attempt of passed) {
      const candidate = a.messageCandidates.find(item => item.encoding === attempt.messageEncoding && item.status === 'available');
      check(candidate && (attempt.messageEncoding === 'embedded' ? candidate.bytes === null : candidate.bytes === attempt.messageBytes), '成功组合的原文字节数与候选记录不符。');
      if (attempt.messageEncoding === 'original') check(a.source && a.source.size === attempt.messageBytes, '原字节成功组合与源文件长度不符。');
    }
    const digestSelected = a.selected?.profile === 'sm2' && a.selected.sm2VerifyMode === 'digest';
    check(result.verifiedFile === null || typeof File === 'function' && result.verifiedFile instanceof File && result.verified && !a.ambiguous && !digestSelected && result.verifiedFile.size === a.selected.messageBytes, '自动适配完整原文附件无效。');
    check(result.verifiedInputFile == null || typeof File === 'function' && result.verifiedInputFile instanceof File && result.verified && !a.ambiguous && digestSelected && result.verifiedInputFile.size === 32 && result.verifiedContent === null, '自动适配给定 e 输入附件无效。');
    check(!result.verified || a.ambiguous || (digestSelected ? result.verifiedFile === null && result.verifiedInputFile instanceof File : result.verifiedFile instanceof File && result.verifiedInputFile == null), '唯一成功组合缺少相应完整输入附件。');
    if (a.container != null) {
      const c = a.container;
      check(result.verifiedFile instanceof File && c.type === 'json-header-with-binary' && Number.isSafeInteger(c.headerBytes) && c.headerBytes > 0 && c.headerBytes < 65536 && c.separatorBytes === 1 && c.payloadOffset === c.headerBytes + c.separatorBytes && c.payloadBytes === result.verifiedFile.size - c.payloadOffset && c.payloadBytes > 0 && c.declaredAlgorithms && Object.values(c.declaredAlgorithms).every(value => typeof value === 'string' && value.length <= 128) && Array.isArray(c.notes), '自动适配封装观察元数据无效。');
    }
    check(result.checks?.trust?.status === 'not-performed' && result.checks?.chain?.status === 'not-performed', '自动适配不能恢复为证书链或身份可信。');
    return true;
  }
  function reportToJson(result) {
    validateResult(result);
    return JSON.stringify({ version: 1, profile: result.profile, source: result.source, parameters: result.parameters, verified: result.verified, verifiedFile: metadata(result.verifiedFile), verifiedInputFile: metadata(result.verifiedInputFile), verifiedContent: result.verifiedContent instanceof Uint8Array ? { bytes: result.verifiedContent.length, included: false } : null, checks: result.checks, warnings: result.warnings, adaptation: result.adaptation }, (_key, value) => value instanceof Uint8Array ? { bytes: value.length, hex: Array.from(value.slice(0, 128), byte => byte.toString(16).padStart(2, '0')).join(''), previewTruncated: value.length > 128 } : value, 2);
  }
  scope.WorkspaceFileSignatureAdapt = Object.freeze({ version: 1, limits, verify, validateResult, reportToJson, materialRepresentations: representations });
})();
