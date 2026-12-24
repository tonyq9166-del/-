/* Explicit signature verification over exact bytes. No trust or login inference.
 * RSA: RFC8017; ECDSA/EdDSA: WebCrypto; SM2: the existing application adapter. */
((scope) => {
  'use strict';
  const MAX = 16 * 1048576, enc = new TextEncoder();
  const check = (ok, message) => { if (!ok) throw Error(message); };
  const bytes = a => { check(a instanceof Uint8Array, '材料必须为字节数组'); return a; };
  const hex = a => Array.from(a, b => b.toString(16).padStart(2, '0')).join('');
  function decode(value, format = 'Hex') {
    const text = String(value ?? ''); check(text.length <= MAX * 2, '文本超过32 MiB');
    if (format === '字符串') {
      for (let i = 0; i < text.length; i++) {
        const c = text.charCodeAt(i);
        if (c >= 0xd800 && c <= 0xdbff) { const next = text.charCodeAt(++i); check(next >= 0xdc00 && next <= 0xdfff, '原文含未配对Unicode代理项，未替换为其他字节'); }
        else check(c < 0xdc00 || c > 0xdfff, '原文含未配对Unicode代理项，未替换为其他字节');
      }
      const a = enc.encode(text); check(a.length <= MAX, 'UTF-8数据超过16 MiB'); return a;
    }
    if (format === 'PEM') {
      const match = /^\s*-----BEGIN ([A-Z0-9 ]+)-----\s*([A-Za-z0-9+/=\s]+)-----END \1-----\s*$/.exec(text);
      check(match, '需要唯一、头尾匹配的PEM块'); return decode(match[2], 'Base64');
    }
    const compact = text.replace(/\s/g, '');
    if (format === 'Hex' || format === '十六进制') {
      const s = compact.replace(/^0x/i, ''); check(/^(?:[0-9a-f]{2})*$/i.test(s), 'Hex需要完整字节');
      return Uint8Array.from(s.match(/../g) || [], v => parseInt(v, 16));
    }
    check(['Base64', 'Base64url'].includes(format), '未支持的材料表示');
    const normalized = compact.replace(/-/g, '+').replace(/_/g, '/'), body = normalized.replace(/=+$/, '');
    const padding = (4 - body.length % 4) % 4;
    check(/^[A-Za-z0-9+/]*={0,2}$/.test(normalized) && body.length % 4 !== 1, 'Base64字符或长度错误');
    check(!normalized.includes('=') || normalized === body + '='.repeat(padding), 'Base64填充错误');
    const binary = atob(body + '='.repeat(padding)); check(binary.length <= MAX, '数据超过16 MiB');
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    if (body.length % 4 === 2) check((alphabet.indexOf(body.at(-1)) & 15) === 0, 'Base64存在非零填充位');
    if (body.length % 4 === 3) check((alphabet.indexOf(body.at(-1)) & 3) === 0, 'Base64存在非零填充位');
    return Uint8Array.from(binary, c => c.charCodeAt(0));
  }
  function der(input, maximum = 1048576) {
    bytes(input); check(input.length > 0 && input.length <= maximum, 'ASN.1材料为空或超限'); let count = 0;
    function read(offset, limit, depth) {
      check(depth <= 32 && ++count <= 8192 && offset + 2 <= limit, 'ASN.1截断或超出节点预算');
      const start = offset, tag = input[offset++]; check((tag & 31) !== 31, '当前容器不接受高标签号');
      let length = input[offset++];
      if (length & 128) {
        const n = length & 127; check(n > 0 && n <= 4 && offset + n <= limit && input[offset] !== 0, 'DER长度错误');
        length = 0; for (let i = 0; i < n; i++) length = length * 256 + input[offset++]; check(length >= 128, 'DER长度非最简');
      }
      const end = offset + length; check(end <= limit, 'ASN.1内容截断');
      const node = { tag, start, end, valueStart: offset, value: input.subarray(offset, end), raw: input.subarray(start, end), children: [] };
      if (tag & 32) while (offset < end) { const child = read(offset, end, depth + 1); node.children.push(child); offset = child.end; }
      return node;
    }
    const root = read(0, input.length, 0); check(root.end === input.length, 'DER有多余尾部'); return root;
  }
  function oid(node) {
    check(node?.tag === 6 && node.value.length, '缺少OID'); const arcs = []; let n = 0n, start = true;
    for (const b of node.value) { check(!(start && b === 128), 'OID非最简'); n = n * 128n + BigInt(b & 127); check(n < 1n << 128n, 'OID过长'); start = !(b & 128); if (start) { arcs.push(n); n = 0n; } }
    check(start, 'OID截断'); const h = arcs.shift(), first = h < 40n ? 0n : h < 80n ? 1n : 2n; return [first, h - first * 40n, ...arcs].join('.');
  }
  const CURVES = Object.freeze({ '1.2.840.10045.3.1.7': ['P-256', 32], '1.3.132.0.34': ['P-384', 48], '1.3.132.0.35': ['P-521', 66], '1.2.156.10197.1.301': ['SM2P256V1', 32] });
  function publicKey(input) {
    const root = der(input), c = root.children; let spki = root, origin = 'spki';
    if (root.tag === 48 && c.length === 3 && c[0].tag === 48 && c[1].tag === 48 && c[2].tag === 3) {
      const tbs = c[0].children, offset = tbs[0]?.tag === 160 ? 1 : 0;
      check(tbs.length >= offset + 6 && tbs[offset].tag === 2 && tbs.slice(offset + 1, offset + 6).every(n => n.tag === 48), '证书TBS结构错误');
      spki = tbs[offset + 5]; origin = 'certificate';
    }
    check(spki?.tag === 48 && spki.children.length === 2, '需要X.509证书或SPKI公钥');
    const [algorithm, key] = spki.children;
    check(algorithm.tag === 48 && [1, 2].includes(algorithm.children.length) && key.tag === 3 && key.value.length > 1 && key.value[0] === 0, 'SPKI字段或未使用位错误');
    const algorithmOid = oid(algorithm.children[0]), parameter = algorithm.children[1];
    const curveOid = parameter?.tag === 6 ? oid(parameter) : '';
    const family = algorithmOid === '1.2.840.10045.2.1' ? (curveOid === '1.2.156.10197.1.301' ? 'SM2' : 'ECDSA') : algorithmOid === '1.2.840.113549.1.1.1' ? 'RSA' : algorithmOid === '1.2.840.113549.1.1.10' ? 'RSA-PSS-restricted' : algorithmOid === '1.3.101.112' ? 'Ed25519' : 'unknown';
    if (family === 'RSA') check(!parameter || parameter.tag === 5 && !parameter.value.length, 'RSA公钥参数错误');
    if (family === 'Ed25519') check(!parameter && key.value.length === 33, 'Ed25519参数必须缺省，公钥须32字节');
    let keyBytes = new Uint8Array(key.value.subarray(1));
    if (family === 'SM2') {
      const compressed = keyBytes.length === 33 && (keyBytes[0] === 2 || keyBytes[0] === 3);
      check(compressed || keyBytes.length === 65 && keyBytes[0] === 4,
        'SM2公钥须为完整33字节压缩点或65字节非压缩点；不接受混合点或无穷远点');
      if (compressed) {
        const normalize = scope.WorkspaceStandardKeyFormats?.normalizeEcPoint;
        check(typeof normalize === 'function', 'SM2压缩公钥解码模块未加载，未执行验签');
        // Reuse the shared prime-field/curve checks; never change the retained
        // SPKI or certificate bytes. Only the primitive receives the full point.
        keyBytes = normalize('SM2', keyBytes);
        check(keyBytes instanceof Uint8Array && keyBytes.length === 65 && keyBytes[0] === 4,
          'SM2点解码模块返回值类型或长度无效，未执行验签');
        keyBytes = new Uint8Array(keyBytes);
      }
    }
    return { spki: new Uint8Array(spki.raw), keyBytes, family, algorithmOid, curveOid, curve: CURVES[curveOid], origin };
  }
  function signaturePair(signature, width, format) {
    if (format === 'raw') {
      check(signature.length === 2 * width, `r||s须为${2 * width}字节`);
      check(signature.subarray(0, width).some(b => b) && signature.subarray(width).some(b => b), 'r和s必须为正数'); return new Uint8Array(signature);
    }
    check(format === 'der', '请选择DER或r||s签名格式'); const root = der(signature, 16384);
    check(root.tag === 48 && root.children.length === 2, '签名须为两个INTEGER的SEQUENCE'); const out = new Uint8Array(2 * width);
    root.children.forEach((n, i) => {
      check(n.tag === 2 && n.value.length && !(n.value[0] & 128), '签名INTEGER须为正数');
      check(n.value.length < 2 || n.value[0] !== 0 || n.value[1] & 128, '签名INTEGER非最简');
      const value = n.value.subarray(n.value[0] === 0 ? 1 : 0); check(value.length > 0 && value.length <= width && value.some(b => b), '签名整数为空、零或超出曲线宽度'); out.set(value, (i + 1) * width - value.length);
    }); return out;
  }
  const algorithms = Object.freeze(Object.fromEntries([
    ['SM2-SM3', 'SM2 / SM3'], ['Ed25519', 'Ed25519'],
    ...['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'].flatMap(h => [[`RSA-${h}`, `RSA PKCS#1 v1.5 / ${h}`], [`ECDSA-${h}`, `ECDSA / ${h}`]]),
    ...['SHA-256', 'SHA-384', 'SHA-512'].map(h => [`PSS-${h}`, `RSA-PSS / ${h}`])
  ]));
  const cancelled = signal => { if (signal?.aborted) { const e = Error('验签已取消'); e.name = 'AbortError'; throw e; } };
  async function verify(input, adapters = {}) {
    cancelled(input?.signal);
    const base = { schema: 'oct.signature-verification.v1', status: 'not-executed', executed: false, verified: null, trust: 'not-evaluated', loginResult: 'not-inferred' };
    let evidence = {};
    try {
      input = { ...input }; // Pin scalar options and the original cancellation signal.
      const messageInput = bytes(input.message), signatureInput = bytes(input.signature), keyInput = bytes(input.publicKey);
      check(messageInput.length <= MAX && signatureInput.length > 0 && signatureInput.length <= 16384 && keyInput.length <= 1048576, '验签材料为空或超限');
      const message = new Uint8Array(messageInput), signature = new Uint8Array(signatureInput);
      const id = input.algorithm; check(Object.hasOwn(algorithms, id), '需要明确选择支持的签名算法');
      const key = publicKey(keyInput), mode = input.inputMode || (id === 'SM2-SM3' ? 'auto' : 'message');
      check(mode === 'message' || ['auto','sm2-digest'].includes(mode) && id === 'SM2-SM3', '仅SM2支持自动识别消息/e或直接核验完整32字节e值；其他算法必须输入原文');
      evidence = { algorithm: id, inputMode: mode, messageHex: hex(message), signatureHex: hex(signature), publicKeySpkiHex: hex(key.spki), publicKeyFamily: key.family, publicKeyOrigin: key.origin, source: input.source || null };
      let ok;
      if (id === 'SM2-SM3') {
        check(key.family === 'SM2', '所选SM2算法与公钥不匹配');
        const raw = signaturePair(signature, 32, input.signatureFormat || 'der');
        const userId = new Uint8Array(input.userId === undefined ? enc.encode('1234567812345678') : bytes(input.userId));
        check(userId.length <= 8191, 'SM2用户标识超过ENTL的16位长度范围');
        check(mode !== 'sm2-digest' || message.length === 32, '直接SM2摘要e必须为32字节');
        check(typeof adapters.sm2Verify === 'function', 'SM2原有验签引擎未加载');
        evidence.signatureFormat = input.signatureFormat || 'der';
        evidence.requestedInputMode = mode;
        const modes = mode === 'auto' ? ['message', ...(message.length === 32 ? ['sm2-digest'] : [])] : [mode];
        const attempts = [];
        for (const inputMode of modes) {
          cancelled(input.signal);
          // Adapters receive an explicit interpretation. A protocol caller that
          // specifies message/e is never silently retried under another rule.
          const result = await adapters.sm2Verify({ message: new Uint8Array(message), signature: new Uint8Array(raw), key: new Uint8Array(key.keyBytes), userId: new Uint8Array(userId), inputMode, signal: input.signal });
          cancelled(input.signal);
          check(typeof result?.verified === 'boolean', 'SM2引擎未返回明确验签结果');
          const attempt = { inputMode, verified: result.verified, userIdHex: inputMode === 'message' ? hex(userId) : null };
          if (result.digest) { check(result.digest instanceof Uint8Array && result.digest.length === 32, 'SM2引擎返回e值类型或长度无效'); attempt.digestHex = hex(result.digest); }
          attempts.push(attempt);
        }
        const matches = attempts.filter(item => item.verified), selected = matches.length === 1 ? matches[0] : null;
        ok = matches.length > 0;
        evidence.inputMode = selected?.inputMode || (matches.length > 1 ? 'ambiguous' : mode);
        evidence.userIdHex = selected?.userIdHex ?? null;
        evidence.modeAttempts = attempts;
        evidence.modeAmbiguous = matches.length > 1;
        if (selected?.digestHex) evidence.digestHex = selected.digestHex;
      } else {
        const subtle = adapters.subtle || scope.crypto?.subtle; check(subtle, '当前环境缺少WebCrypto验签能力');
        let importAlgorithm, verifyAlgorithm, actualSignature = signature;
        if (id.startsWith('RSA-') || id.startsWith('PSS-')) {
          check(key.family === 'RSA', 'RSA公钥不匹配；受限RSA-PSS SPKI需要按其参数单独适配，不忽略限制');
          const hash = id.slice(4), name = id.startsWith('PSS-') ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5';
          importAlgorithm = { name, hash }; verifyAlgorithm = { name };
          if (name === 'RSA-PSS') { const saltLength = input.saltLength ?? Number(hash.slice(4)) / 8; check(Number.isSafeInteger(saltLength) && saltLength >= 0 && saltLength <= 1024, 'PSS盐长度须为0至1024字节整数'); verifyAlgorithm.saltLength = saltLength; evidence.saltLength = saltLength; }
        } else if (id.startsWith('ECDSA-')) {
          check(key.family === 'ECDSA' && key.curve, 'ECDSA公钥曲线未支持或不匹配');
          importAlgorithm = { name: 'ECDSA', namedCurve: key.curve[0] }; verifyAlgorithm = { name: 'ECDSA', hash: id.slice(6) };
          actualSignature = signaturePair(signature, key.curve[1], input.signatureFormat || 'der'); evidence.signatureFormat = input.signatureFormat || 'der';
        } else { check(key.family === 'Ed25519', 'Ed25519公钥不匹配'); importAlgorithm = verifyAlgorithm = { name: 'Ed25519' }; }
        const publicCryptoKey = await subtle.importKey('spki', key.spki, importAlgorithm, false, ['verify']); cancelled(input.signal);
        ok = await subtle.verify(verifyAlgorithm, publicCryptoKey, actualSignature, message);
      }
      cancelled(input.signal);
      check(typeof ok === 'boolean', '验签引擎未返回布尔结果，未得出签名结论');
      return { ...base, ...evidence, status: ok ? 'verified' : 'failed', executed: true, verified: ok, note: ok ? '所选公钥、算法与精确输入的签名值验证通过；不代表证书链可信或服务端登录成功。' : '已执行密码学验签，签名值验证失败。' };
    } catch (error) {
      if (error?.name === 'AbortError' || input?.signal?.aborted) { cancelled(input?.signal); throw error; }
      return { ...base, ...evidence, note: error?.message || String(error) };
    }
  }
  scope.WorkspaceSignatureVerifier = Object.freeze({ verify, algorithms, decode, hex, der, oid, publicKey, signaturePair, maxMessageBytes: MAX });
})(globalThis);
