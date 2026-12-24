/* Exact-material verification. Parsing, signature mathematics and trust stay separate.
 * RFC 8017, 5480, 8032, 7296 §2.15, 8446 §4.4.3. No algorithm guessing. */
((scope) => {
  'use strict';
  const MAX = 1024 * 1024, enc = new TextEncoder();
  // These limits apply only to explicitly selected TLS source files. Ordinary
  // messages, keys, signatures and verifier inputs retain their existing MAX.
  const TLS_FILE_LIMITS = Object.freeze({ json: 24 * MAX, keylog: MAX });
  const need = (ok, message) => { if (!ok) throw Error(message); };
  const hex = a => Array.from(a, b => b.toString(16).padStart(2, '0')).join('');
  const cat = (...parts) => { const n = parts.reduce((n, a) => n + a.length, 0); need(n <= MAX, '组合原文超过1 MiB'); const out = new Uint8Array(n); let at = 0; for (const a of parts) { out.set(a, at); at += a.length; } return out; };
  function bytes(a, label, max = MAX, empty = false) { need(a instanceof Uint8Array && a.length <= max && (empty || a.length), label + '缺失、类型错误或超过上限'); return a; }
  function base64(a) { let s = ''; for (let i = 0; i < a.length; i += 8192) s += String.fromCharCode(...a.subarray(i, i + 8192)); return btoa(s); }
  function base64Text(text, max) {
    const s = text.replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/'), body = s.replace(/=+$/, '');
    need(/^[A-Za-z0-9+/]*={0,2}$/.test(s) && body.length % 4 !== 1, 'Base64编码错误');
    const pad = (4 - body.length % 4) % 4;
    need(s.length === body.length || s.length === body.length + pad, 'Base64填充错误');
    const length = Math.floor(body.length * 6 / 8), last = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'.indexOf(body.at(-1));
    need(length <= max, 'Base64解码数据超过上限');
    need(!(body.length % 4 === 2 && (last & 15)) && !(body.length % 4 === 3 && (last & 3)), 'Base64含非零填充位');
    return { body, pad, length };
  }
  function decodeBounded(value, format, max) {
    const text = String(value ?? ''); need(text.length <= max * 2 + 4096, '源文本过大');
    if (format === 'utf8') {
      for (let i = 0; i < text.length; i++) {
        const c = text.charCodeAt(i);
        if (c >= 0xd800 && c <= 0xdbff) { const next = text.charCodeAt(++i); need(next >= 0xdc00 && next <= 0xdfff, '原文含未配对Unicode代理项，未替换为其他字节'); }
        else need(c < 0xdc00 || c > 0xdfff, '原文含未配对Unicode代理项，未替换为其他字节');
      }
      return bytes(enc.encode(text), 'UTF-8原文', max, true);
    }
    if (format === 'hex') { const s = text.trim().replace(/^0x/i, '').replace(/\s/g, ''); need(s.length % 2 === 0 && /^[a-f0-9]*$/i.test(s), 'Hex需要完整字节'); return bytes(Uint8Array.from(s.match(/../g) || [], b => parseInt(b, 16)), 'Hex', max, true); }
    if (format === 'pem') { const m = text.trim().match(/^-----BEGIN ([A-Z0-9 #_-]+)-----\s*([A-Za-z0-9+/=\s]+)\s*-----END \1-----$/); need(m, '需要单个头尾匹配的PEM'); return decodeBounded(m[2], 'base64', max); }
    need(format === 'base64', '需要明确选择数据表示');
    const { body, pad } = base64Text(text, max);
    let raw; try { raw = atob(body + '='.repeat(pad)); } catch { throw Error('Base64解码失败'); }
    return bytes(Uint8Array.from(raw, b => b.charCodeAt(0)), 'Base64', max, true);
  }
  function decode(value, format) { return decodeBounded(value, format, MAX); }
  function tlsFileSize(value, kind) {
    need(Object.hasOwn(TLS_FILE_LIMITS, kind) && typeof value === 'string', 'TLS文件类型或Base64无效');
    need(value.length <= TLS_FILE_LIMITS[kind] * 2 + 4096, 'TLS文件源文本过大');
    return base64Text(value, TLS_FILE_LIMITS[kind]).length;
  }
  function decodeTlsFile(value, kind, format = 'base64') {
    need(Object.hasOwn(TLS_FILE_LIMITS, kind) && ['base64', 'utf8'].includes(format), 'TLS文件类型或表示无效');
    return decodeBounded(value, format, TLS_FILE_LIMITS[kind]);
  }
  function node(a, start = 0, end = a.length) {
    let p = start; need(p + 2 <= end, 'DER头截断'); const tag = a[p++]; need((tag & 31) !== 31, '此材料不支持高标签号'); let n = a[p++];
    if (n & 128) { const c = n & 127; need(c && c <= 4 && p + c <= end && a[p], 'DER长度错误'); n = 0; for (let i = 0; i < c; i++) n = n * 256 + a[p++]; need(n >= 128, 'DER长度非最简'); }
    need(p + n <= end, 'DER内容截断'); return { tag, start, end: p + n, value: a.subarray(p, p + n), raw: a.subarray(start, p + n), valueStart: p };
  }
  function children(a, n) { need(n.tag & 32, '需要构造类型'); const out = []; for (let p = n.valueStart; p < n.end;) { need(out.length < 256, '字段过多'); const c = node(a, p, n.end); out.push(c); p = c.end; } return out; }
  function root(a) { const n = node(a); need(n.tag === 48 && n.end === a.length, '需要完整SEQUENCE，不接受尾部数据'); return children(a, n); }
  function sm9MasterPublic(a) {
    // The caller has explicitly selected SM9 and supplied its identity. These
    // are representation candidates; the real native G2 decoder validates them.
    if (a.length === 128) return 'raw-g2';
    if (a.length === 129 && a[0] === 4) return 'point-g2';
    let n = node(a); need(n.end === a.length, 'SM9主公钥存在尾部数据');
    if (n.tag === 48) { const fields = children(a, n); need(fields.length === 1, 'SM9主公钥SEQUENCE须只含BIT STRING'); n = fields[0]; }
    need(n.tag === 3 && n.value.length > 1 && n.value[0] === 0, 'SM9主公钥需要完整字节的BIT STRING');
    // Curve point validation belongs to the real native SM9 engine. Preserve
    // both gmsm BIT STRING and its supported single-SEQUENCE wrapper verbatim.
    return 'der';
  }
  function sm9SignatureFormat(a) {
    let fields;
    try { fields = root(a); } catch { /* Raw h can start with DER tag 30. */ }
    if (fields?.length === 2 && fields[0].tag === 4 && fields[1].tag === 3) return 'der';
    if (a.length === 96) return 'h-xy';
    if (a.length === 97) return 'h-point';
    if (a.length === 65 && [2, 3].includes(a[32])) return 'h-compressed-point';
    // Preserve complete legacy DER negative controls such as 30 00; native
    // verification, not a frontend framing guess, determines their outcome.
    root(a); return 'der';
  }
  function oid(n) { need(n?.tag === 6 && n.value.length, '需要OID'); const arcs = []; let v = 0n, initial = true; for (const b of n.value) { need(!(initial && b === 128), 'OID非最简'); v = v * 128n + BigInt(b & 127); need(v < 1n << 128n, 'OID过长'); initial = !(b & 128); if (initial) { arcs.push(v); v = 0n; } } need(initial, 'OID截断'); const h = arcs.shift(), first = h < 40n ? 0n : h < 80n ? 1n : 2n; return [first, h - 40n * first, ...arcs].join('.'); }
  function publicMaterial(input) {
    bytes(input, '证书/SPKI', 65536); let der = input, parts = root(der), certificate = false;
    if (parts.length === 3 && parts[0].tag === 48 && parts[1].tag === 48 && parts[2].tag === 3) {
      const tbs = children(der, parts[0]), shift = tbs[0]?.tag === 160 ? 1 : 0;
      need(tbs.length >= shift + 6 && tbs[shift].tag === 2 && tbs.slice(shift + 1, shift + 6).every(n => n.tag === 48), '证书TBS结构错误');
      der = tbs[shift + 5].raw; parts = root(der); certificate = true;
    }
    need(parts.length === 2 && parts[0].tag === 48 && parts[1].tag === 3 && parts[1].value[0] === 0, '需要SPKI或X.509证书；不接受私钥');
    const alg = children(der, parts[0]); need(alg.length >= 1 && alg.length <= 2, 'SPKI算法标识错误');
    return { spki: new Uint8Array(der), publicBytes: parts[1].value.subarray(1), algorithmOid: oid(alg[0]), curveOid: alg[1]?.tag === 6 ? oid(alg[1]) : '', parameters: alg[1]?.raw || new Uint8Array(), certificate };
  }
  const curves = { 'P-256': ['1.2.840.10045.3.1.7', 32], 'P-384': ['1.3.132.0.34', 48], 'P-521': ['1.3.132.0.35', 66] };
  function signatureRaw(a, width, format) {
    bytes(a, '签名', 16384);
    if (format === 'raw') { need(a.length === width * 2, 'r||s签名长度与曲线不符'); need(a.subarray(0, width).some(Boolean) && a.subarray(width).some(Boolean), 'r/s不能为0'); return new Uint8Array(a); }
    need(format === 'der', '需要选择DER或r||s签名格式'); const ns = root(a); need(ns.length === 2, '签名需要两个INTEGER'); const out = new Uint8Array(width * 2);
    ns.forEach((n, i) => { need(n.tag === 2 && n.value.length && !(n.value[0] & 128), '签名INTEGER必须为正数'); need(n.value.length === 1 || n.value[0] || n.value[1] & 128, '签名INTEGER非最简'); const v = n.value[0] === 0 ? n.value.subarray(1) : n.value; need(v.length <= width && v.some(Boolean), 'r/s为0或超出宽度'); out.set(v, (i + 1) * width - v.length); }); return out;
  }
  const algorithms = Object.freeze(['SM2', 'SM9', 'RSASSA-PKCS1-v1_5', 'RSA-PSS', 'ECDSA', 'Ed25519']);
  const hashes = ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'];
  const bufferLength = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'byteLength').get;
  function engineBytes(value, hash, label) {
    const size = { 'SHA-1': 20, 'SHA-256': 32, 'SHA-384': 48, 'SHA-512': 64 }[hash];
    let length = -1;
    if (value instanceof Uint8Array) length = value.byteLength;
    else { try { length = bufferLength.call(value); } catch {} }
    need(size && length === size, label + '返回值类型或长度无效，未强制转换或继续比较');
    return value instanceof Uint8Array ? new Uint8Array(value) : new Uint8Array(new Uint8Array(value));
  }
  // Own SM3 results exactly as engineBytes owns WebCrypto results. A reused
  // backend buffer must not alias the next PRF result or be cleared with its key.
  async function digest(hash, a, backend = {}) { if (hash === 'SM3') { need(backend.digest, 'SM3摘要引擎不可用'); const result = await backend.digest(hash, a); need(result instanceof Uint8Array && result.length === 32, 'SM3摘要结果错误'); return new Uint8Array(result); } need(hashes.includes(hash) && scope.crypto?.subtle, '摘要算法或WebCrypto不可用'); return engineBytes(await scope.crypto.subtle.digest(hash, a), hash, '摘要引擎'); }
  async function hmac(hash, key, a, backend = {}) {
    bytes(key, 'HMAC密钥', 65536);
    if (hash === 'SM3') { need(backend.hmac, 'HMAC-SM3引擎不可用'); const r = await backend.hmac(hash, key, a); need(r instanceof Uint8Array && r.length === 32, 'HMAC-SM3结果错误'); return new Uint8Array(r); }
    need(hashes.includes(hash) && scope.crypto?.subtle, 'PRF或WebCrypto不可用'); const k = await scope.crypto.subtle.importKey('raw', key, { name: 'HMAC', hash }, false, ['sign']); return engineBytes(await scope.crypto.subtle.sign('HMAC', k, a), hash, 'HMAC引擎');
  }
  function active(backend) { if (backend.cancelled?.()) throw new DOMException('操作已取消，结果未应用', 'AbortError'); }
  async function verify(request, backend = {}) {
    let executed = false, attempted = false; const result = { schema: 'oct.evidence-verification.v1', status: 'not-executed', verified: null, executed: false, trust: 'not-evaluated', loginResult: 'not-inferred' };
    try {
      need(request && algorithms.includes(request.algorithm), '必须明确选择支持的签名算法'); active(backend);
      // Snapshot parameters and byte material before the first asynchronous step.
      // The receipt must describe the same bytes that the primitive verifies.
      request = { ...request };
      const message = new Uint8Array(bytes(request.message, '原文', MAX, true)), signature = new Uint8Array(bytes(request.signature, '签名', 16384)), keyBytes = new Uint8Array(bytes(request.key, '公钥材料', 65536));
      if (['SM2', 'SM9'].includes(request.algorithm) && request.identity instanceof Uint8Array) request.identity = new Uint8Array(bytes(request.identity, '用户标识', 8191, true));
      const kind = request.messageKind || (request.algorithm === 'SM2' ? 'auto' : 'message'); need(['auto', 'message', 'sm2-e'].includes(kind), '输入语义无效'); need(kind === 'message' || request.algorithm === 'SM2', '仅SM2支持消息/e自动识别');
      result.algorithm = request.algorithm; result.messageKind = kind; result.parameters = { hash: request.hash ?? null, curve: request.curve ?? null, signatureFormat: request.signatureFormat || 'der', saltLength: request.saltLength ?? null }; result.messageHex = hex(message); result.signatureHex = hex(signature); result.keyHex = hex(keyBytes);
      if (request.algorithm === 'SM9') {
        need(kind === 'message' && message.length > 0 && message.length <= 196608, 'SM9原文需要1字节至192 KiB'); bytes(request.identity, 'SM9用户标识', 8191); result.parameters.masterPublicFormat = sm9MasterPublic(keyBytes); result.parameters.signatureFormat = sm9SignatureFormat(signature);
        need(typeof backend.sm9Verify === 'function', '真实SM9引擎未加载'); attempted = true; const r = await backend.sm9Verify({ message, signature, masterPublic: keyBytes, identity: request.identity });
        need(typeof r === 'boolean', 'SM9引擎未返回明确验签结果'); executed = true; result.identityHex = hex(request.identity); result.verified = r;
      } else if (request.algorithm === 'SM2') {
        const rawPoint = keyBytes[0] === 4 && keyBytes.length === 65 || [2, 3].includes(keyBytes[0]) && keyBytes.length === 33;
        const key = rawPoint ? { publicBytes: keyBytes, algorithmOid: '1.2.840.10045.2.1', curveOid: '1.2.156.10197.1.301' } : publicMaterial(keyBytes);
        need(key.algorithmOid === '1.2.840.10045.2.1' && key.curveOid === '1.2.156.10197.1.301' || key.algorithmOid === '1.2.156.10197.1.301', '所选公钥算法或曲线不是SM2');
        if (key.publicBytes.length === 33 && [2, 3].includes(key.publicBytes[0])) {
          const normalize = scope.WorkspaceStandardKeyFormats?.normalizeEcPoint;
          need(typeof normalize === 'function', 'SM2压缩公钥解码模块未加载，未执行验签');
          // Keep keyHex/SPKI evidence unchanged; only normalize the primitive input.
          key.publicBytes = normalize('SM2', key.publicBytes);
          need(key.publicBytes instanceof Uint8Array, 'SM2点解码模块必须返回字节数组');
          key.publicBytes = new Uint8Array(key.publicBytes);
        }
        need(key.publicBytes.length === 65 && key.publicBytes[0] === 4, 'SM2需完整33字节压缩点或65字节非压缩点');
        const raw = signatureRaw(signature, 32, request.signatureFormat || 'der');
        if (kind === 'sm2-e') need(message.length === 32, 'SM2 e必须为32字节，且应为实际ZA||M摘要'); else bytes(request.identity, 'SM2 ID（可显式为空）', 8191, true);
        need(typeof backend.sm2Verify === 'function', '真实SM2原语未加载');
        const kinds = kind === 'auto' ? ['message', ...(message.length === 32 ? ['sm2-e'] : [])] : [kind], attempts = [];
        for (const actualKind of kinds) {
          active(backend); let eHex;
          attempted = true;
          const r = await backend.sm2Verify({ message: new Uint8Array(message), rawSignature: new Uint8Array(raw), publicKey: new Uint8Array(key.publicBytes), identity: new Uint8Array(request.identity || []), prehashed: actualKind === 'sm2-e',
            onDigest(e){need(e instanceof Uint8Array && e.length === 32, 'SM2原语返回e长度或类型无效');eHex=hex(e);} });
          active(backend);need(typeof r === 'boolean', 'SM2原语未返回明确结果');
          attempts.push({messageKind:actualKind,verified:r,identityHex:actualKind==='message'?hex(request.identity):null,...(eHex?{eHex}:{})});
        }
        const matches = attempts.filter(item => item.verified), selected = matches.length === 1 ? matches[0] : null;
        executed = true; result.verified = matches.length > 0;
        result.requestedMessageKind = kind; result.messageKind = selected?.messageKind || (matches.length > 1 ? 'ambiguous' : kind);
        result.modeAmbiguous = matches.length > 1; result.modeAttempts = attempts;
        result.identityHex = selected?.identityHex ?? null;
        if(selected?.eHex)result.eHex=selected.eHex;
      } else {
        need(scope.crypto?.subtle, '当前环境没有WebCrypto；未使用替代算法'); const key = publicMaterial(keyBytes), hash = request.hash || 'SHA-256'; let importAlgorithm, verificationAlgorithm, sig = signature;
        if (request.algorithm.startsWith('RSA') || request.algorithm === 'RSASSA-PKCS1-v1_5') {
          need(key.algorithmOid === '1.2.840.113549.1.1.1', '此入口需rsaEncryption SPKI；受限RSA-PSS密钥不降级'); need(hashes.includes(hash), 'RSA摘要算法未支持');
          importAlgorithm = { name: request.algorithm, hash }; verificationAlgorithm = { name: request.algorithm };
          if (request.algorithm === 'RSA-PSS') { need(Number.isSafeInteger(request.saltLength) && request.saltLength >= 0 && request.saltLength <= 1024, '需要准确的PSS盐长度'); verificationAlgorithm.saltLength = request.saltLength; result.saltLength = request.saltLength; }
        } else if (request.algorithm === 'ECDSA') {
          const c = curves[request.curve]; need(key.algorithmOid === '1.2.840.10045.2.1' && c && c[0] === key.curveOid, 'ECDSA所选曲线与SPKI不符'); need(hashes.includes(hash), 'ECDSA摘要算法未支持');
          importAlgorithm = { name: 'ECDSA', namedCurve: request.curve }; verificationAlgorithm = { name: 'ECDSA', hash }; sig = signatureRaw(signature, c[1], request.signatureFormat || 'der'); result.curve = request.curve;
        } else { need(key.algorithmOid === '1.3.101.112' && !key.parameters.length && signature.length === 64, 'Ed25519公钥/参数/签名长度不符'); importAlgorithm = { name: 'Ed25519' }; verificationAlgorithm = { name: 'Ed25519' }; }
        const imported = await scope.crypto.subtle.importKey('spki', key.spki, importAlgorithm, false, ['verify']); active(backend);
        attempted = true; const ok = await scope.crypto.subtle.verify(verificationAlgorithm, imported, sig, message); need(typeof ok === 'boolean', '验签引擎未返回明确结果'); executed = true; result.verified = ok; result.spkiHex = hex(key.spki); if (request.algorithm !== 'Ed25519') result.hash = hash;
      }
      active(backend); return { ...result, attempted, executed, status: result.verified ? 'passed' : 'failed', note: '仅核验所列精确材料的数学签名；不替代证书链、吊销、协议身份绑定或服务端接受登录的判定。' };
    } catch (error) { if (error?.name === 'AbortError') throw error; return { ...result, attempted, executed: false, verified: null, status: attempted ? 'error' : 'not-executed', error: error?.message || String(error) }; }
  }
  async function ikeSignedOctets(request, backend = {}) {
    active(backend); request = { ...request }; need(['initiator', 'responder'].includes(request.role), '需要明确IKE发送方');
    const message = new Uint8Array(bytes(request.initialMessage, 'IKE_SA_INIT完整报文')), nonce = new Uint8Array(bytes(request.peerNonce, '对方Nonce', 256)), id = new Uint8Array(bytes(request.idBody, 'ID载荷内容', 65536)), skp = new Uint8Array(bytes(request.skp, 'SK_p', 65536));
    need(message.length >= 28 && message[17] === 0x20 && message[18] === 34, '需要不含Non-ESP Marker的IKEv2 IKE_SA_INIT报文');
    const n = new DataView(message.buffer, message.byteOffset, message.byteLength).getUint32(24);
    need(n === message.length && message.slice(20, 24).every(b => b === 0), 'IKE初始报文长度或Message ID不符');
    need(request.role === 'initiator' ? !!(message[19] & 8) && !(message[19] & 32) : !(message[19] & 8) && !!(message[19] & 32), '初始报文方向与所验AUTH不符');
    need(nonce.length >= 16 && id.length >= 4, 'Nonce至少16字节，ID须包含类型和3字节保留字段');
    let macedId; try { macedId = await hmac(request.prf, skp, id, backend); active(backend); } finally { skp.fill(0); }
    return { bytes: cat(message, nonce, macedId), macedId, formula: 'RealMessage | PeerNonce | prf(SK_p, ID-body)', standard: 'RFC7296 §2.15' };
  }
  async function verifyIkePsk(request, backend = {}) {
    // Keep all AUTH inputs and exported evidence stable across PRF awaits.
    active(backend); request = { ...request };
    for (const [name, label, max] of [['initialMessage','IKE_SA_INIT完整报文',MAX], ['peerNonce','对方Nonce',256], ['idBody','ID载荷内容',65536], ['skp','SK_p',65536], ['psk','PSK',65536], ['auth','AUTH',MAX]]) request[name] = new Uint8Array(bytes(request[name], label, max));
    let key;
    try {
      const constructed = await ikeSignedOctets(request, backend), pad = enc.encode('Key Pad for IKEv2');
      key = await hmac(request.prf, request.psk, pad, backend);
      const expected = await hmac(request.prf, key, constructed.bytes, backend); key.fill(0); active(backend);
      bytes(request.auth, 'AUTH'); let different = request.auth.length ^ expected.length; for (let i = 0; i < expected.length; i++) different |= expected[i] ^ (request.auth[i] || 0);
      return { schema: 'oct.ike-auth.v1', algorithm: 'IKEv2-PSK', prf: request.prf, role: request.role, verified: different === 0, executed: true, authHex: hex(request.auth), initialMessageHex: hex(request.initialMessage), peerNonceHex: hex(request.peerNonce), idBodyHex: hex(request.idBody), skpHex: hex(request.skp), pskHex: hex(request.psk), expectedAuthHex: hex(expected), signedOctetsHex: hex(constructed.bytes), macedIdHex: hex(constructed.macedId), trust: 'not-evaluated', loginResult: 'not-inferred' };
    } finally { key?.fill(0); request.skp.fill(0); request.psk.fill(0); }
  }
  async function tls13SignedBytes(role, transcriptHash, hash, backend = {}) {
    bytes(transcriptHash, 'TLS1.3转录摘要', 48);
    need(['client', 'server'].includes(role), '需要明确TLS签名方'); const lengths = { 'SHA-256': 32, 'SHA-384': 48, SM3: 32 }; need(lengths[hash] === transcriptHash?.length, 'TLS1.3转录摘要长度/算法错误'); active(backend);
    return cat(new Uint8Array(64).fill(32), enc.encode(`TLS 1.3, ${role} CertificateVerify`), Uint8Array.of(0), transcriptHash);
  }
  async function verifyTlsFinished(request, backend = {}) {
    active(backend);
    const {version,role,hash}=request, lengths={'SHA-256':32,'SHA-384':48,SM3:32},size=lengths[hash];
    need(['TLS 1.2','TLS 1.3'].includes(version)&&['client','server'].includes(role),'需要明确TLS版本及Finished发送方');
    need(size&&!(version==='TLS 1.2'&&hash==='SM3'),'Finished摘要算法不支持');
    const secret=new Uint8Array(bytes(request.secret,'TLS密钥',64)),transcript=new Uint8Array(bytes(request.transcriptHash,'转录摘要',64)),actual=new Uint8Array(bytes(request.verifyData,'Finished verify_data',64));
    need(secret.length===(version==='TLS 1.3'?size:48)&&transcript.length===size&&actual.length===(version==='TLS 1.3'?size:12),'TLS密钥、转录摘要或verify_data长度错误');
    let expected,key,info;
    try {
      if(version==='TLS 1.3'){
        const label=enc.encode('tls13 finished');info=cat(Uint8Array.of(0,size,label.length),label,Uint8Array.of(0));
        // HKDF-Expand to Hash.length needs exactly one block, with empty context.
        key=await hmac(hash,secret,cat(info,Uint8Array.of(1)),backend);active(backend);
        expected=await hmac(hash,key,transcript,backend);
      }else{
        info=cat(enc.encode(`${role} finished`),transcript);
        const a1=await hmac(hash,secret,info,backend);active(backend);
        expected=(await hmac(hash,secret,cat(a1,info),backend)).slice(0,12);
      }
      active(backend);need(expected.length === actual.length, 'Finished计算结果长度错误，未比较部分结果');
      let difference=0;for(let i=0;i<expected.length;i++)difference|=expected[i]^actual[i];
      return {schema:'oct.tls-finished.v1',algorithm:'TLS Finished',version,role,hash,executed:true,verified:difference===0,status:difference===0?'passed':'failed',secretHex:hex(secret),transcriptHashHex:hex(transcript),verifyDataHex:hex(actual),expectedVerifyDataHex:hex(expected),...(key?{finishedKeyHex:hex(key)}:{}),derivationInfoHex:hex(info),standard:version==='TLS 1.3'?'RFC8446 §4.4.4/7.1':'RFC5246 §7.4.9',note:'已核对所提供转录摘要和密钥对应的Finished值。'};
    } finally {secret.fill(0);key?.fill(0);}
  }
  scope.WorkspaceEvidenceVerify = Object.freeze({ algorithms, curves, MAX, TLS_FILE_LIMITS, hex, base64, decode, decodeTlsFile, tlsFileSize, publicMaterial, signatureRaw, verify, digest, hmac, ikeSignedOctets, verifyIkePsk, tls13SignedBytes, verifyTlsFinished });
})(globalThis);
