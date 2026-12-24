/* File adapter for the existing GCM and PBKDF2 implementations; no new cipher.
 * OCTENC v1 is this toolbox's format, NOT CMS/PKCS#7 or a standard envelope.
 * Layout (big endian): magic[8], version:u16, flags:u16(0), jsonBytes:u32,
 * ciphertextBytes:u32, UTF-8 JSON, ciphertext, tag[16]. AAD is the EXACT first
 * 20+jsonBytes bytes. The JSON includes user AAD; raw mode uses only user AAD.
 * File/Blob input is immutable; scalar options are captured before the first
 * await. A 16 MiB bound is deliberate: the existing GCM owns in-memory copies.
 * Load after workspace-crypto-contracts.js and workspace-private-key-protection.js.
 */
(function (scope) {
  'use strict';
  const MAX_BYTES = 16 * 1024 * 1024, MAX_METADATA_BYTES = 65536, MAX_AAD_BYTES = 16384;
  const HEADER_BYTES = 20, TAG_BYTES = 16, NONCE_BYTES = 12, SALT_BYTES = 16;
  const DEFAULT_ITERATIONS = 200000, MAX_ITERATIONS = 1000000, MAX_STEPS = 192;
  const MAGIC = Uint8Array.of(0x4f, 0x43, 0x54, 0x45, 0x4e, 0x43, 0x0d, 0x0a);
  const KEY_BYTES = Object.freeze({ SM4: 16, 'AES-128': 16, 'AES-192': 24, 'AES-256': 32 });
  const enc = new TextEncoder(), dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  const fail = (message, fieldId) => Object.assign(Error(message), { fieldId });
  function check(ok, message, fieldId) { if (!ok) throw fail(message, fieldId); }
  function active(signal) { if (signal?.aborted) { const e = Error('文件加解密已取消，未返回输出文件。'); e.name = 'AbortError'; throw e; } }
  function passive(callback, value) { try { callback?.(value); } catch { /* Observers cannot change computation. */ } }
  const hex = bytes => Array.from(bytes, n => n.toString(16).padStart(2, '0')).join('');
  function unhex(value, label, maximum, exact) {
    check(typeof value === 'string', `${label}须提供十六进制文本。`, label);
    check(value.length <= maximum * 3 + 4096, `${label}文本超过长度预算。`, label);
    const clean = value.replace(/\s/g, '');
    check(/^(?:[0-9a-f]{2})*$/i.test(clean), `${label}必须为完整字节的十六进制，不补零或截断。`, label);
    check(clean.length / 2 <= maximum && (exact === undefined || clean.length / 2 === exact), `${label}须为${exact === undefined ? '不超过' + maximum : exact}字节。`, label);
    return Uint8Array.from(clean.match(/../g) || [], s => Number.parseInt(s, 16));
  }
  function utf8(value, label, maxChars) {
    check(typeof value === 'string' && value.length <= maxChars, `${label}须为最多${maxChars}个UTF-16码元的文本。`, label);
    for (let i = 0; i < value.length; i++) {
      const n = value.charCodeAt(i);
      if (n >= 0xd800 && n <= 0xdbff) { const next = value.charCodeAt(++i); check(next >= 0xdc00 && next <= 0xdfff, `${label}包含未配对Unicode代理项，未替换原文。`, label); }
      else check(n < 0xdc00 || n > 0xdfff, `${label}包含未配对Unicode代理项，未替换原文。`, label);
    }
    return enc.encode(value);
  }
  function rounds(value, fallback) {
    if ((value === undefined || value === '') && fallback !== undefined) return fallback;
    check((typeof value === 'number' && Number.isSafeInteger(value)) || (typeof value === 'string' && /^[0-9]{1,7}$/.test(value)), 'iterations须为明确的十进制整数。', 'iterations');
    const n = Number(value); check(n >= 1 && n <= MAX_ITERATIONS, 'PBKDF2迭代次数须为1至1000000。', 'iterations'); return n;
  }
  function random(length) {
    check(typeof scope.crypto?.getRandomValues === 'function', '安全随机数模块不可用，未生成Nonce或Salt。');
    return scope.crypto.getRandomValues(new Uint8Array(length));
  }
  function filename(value, fallback = 'file') {
    const base = String(value || '').split(/[\\/]/).pop().replace(/[\x00-\x1f\x7f<>:"|?*]/g, '_').replace(/[. ]+$/g, '').slice(0, 200);
    return base && !/^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(base) ? base : fallback;
  }
  function capture(request, decrypting) {
    check(request && typeof request === 'object', '缺少文件加解密参数。');
    const q = Object.fromEntries(['file', 'algorithm', 'keyMode', 'keyHex', 'password', 'format', 'nonceHex', 'aadHex', 'iterations', 'saltHex', 'tagHex'].map(k => [k, request[k]]));
    check(q.file instanceof Blob, '请选择真实文件或Blob。', 'file');
    check(q.format === 'container' || q.format === 'raw', '请选择本工具容器或裸GCM密文。', 'format');
    check(q.file.size <= MAX_BYTES + (decrypting && q.format === 'container' ? HEADER_BYTES + MAX_METADATA_BYTES + TAG_BYTES : 0), '本批文件加解密支持最多16 MiB消息；容器头和Tag另计。', 'file');
    q.name = typeof q.file.name === 'string' ? q.file.name : 'file'; utf8(q.name, '原文件名', 1024);
    // Container parameters will be read and authenticated from its header. Do
    // not validate or use stale algorithm/nonce/password-mode fields from UI.
    if (!(decrypting && q.format === 'container')) {
      check(Object.hasOwn(KEY_BYTES, q.algorithm), '仅支持SM4、AES-128、AES-192、AES-256的GCM模式。', 'algorithm');
      check(q.keyMode === 'raw' || q.keyMode === 'password', '请选择原始密钥或PBKDF2口令。', 'keyMode');
      q.nonce = q.nonceHex === undefined || q.nonceHex === '' ? (decrypting ? unhex('', 'nonceHex', NONCE_BYTES, NONCE_BYTES) : random(NONCE_BYTES)) : unhex(q.nonceHex, 'nonceHex', NONCE_BYTES, NONCE_BYTES);
      q.aad = unhex(q.aadHex ?? '', 'aadHex', MAX_AAD_BYTES);
      if (q.keyMode === 'password') {
        q.iterations = rounds(q.iterations, decrypting ? undefined : DEFAULT_ITERATIONS);
        q.salt = q.saltHex === undefined || q.saltHex === '' ? (decrypting ? unhex('', 'saltHex', SALT_BYTES, SALT_BYTES) : random(SALT_BYTES)) : unhex(q.saltHex, 'saltHex', SALT_BYTES, SALT_BYTES);
      }
      if (decrypting) q.tag = unhex(q.tagHex, 'tagHex', TAG_BYTES, TAG_BYTES);
    }
    return q;
  }
  function ownStep(step) {
    return { title: String(step.title), formula: String(step.formula || ''), principle: String(step.principle || ''), values: (step.values || []).map(v => v.bytes instanceof Uint8Array ? { label: String(v.label), bytes: new Uint8Array(v.bytes) } : { label: String(v.label), text: String(v.text ?? '') }) };
  }
  function observer(options) {
    const steps = [], reasons = []; let omitted = 0;
    const progress = (phase, completed, total, percent) => { active(options.signal); passive(options.onProgress, { phase, completed, total, percent }); active(options.signal); };
    const omit = (count, reason) => {
      if (!Number.isSafeInteger(count) || count <= 0) return;
      omitted = Math.min(Number.MAX_SAFE_INTEGER, omitted + count);
      const label = String(reason || '后续实际步骤按采集预算省略；计算仍完整执行。').slice(0, 200);
      if (reasons.length < 4 && !reasons.includes(label)) reasons.push(label);
    };
    const wantsStep = important => {
      if (steps.length >= (important ? MAX_STEPS : MAX_STEPS - 16)) return false;
      try { return typeof options.onStep?.wantsStep !== 'function' || options.onStep.wantsStep(important) !== false; }
      catch { return false; }
    };
    const step = (value, important = false) => {
      if (value && Object.hasOwn(value, 'omittedSteps')) { omit(value.omittedSteps, value.omissionReason); return; }
      if (wantsStep(important)) { const copy = ownStep(value); steps.push(copy); passive(options.onStep, ownStep(copy)); }
      else omit(1);
    };
    return { steps, progress, step, wantsStep, get omitted() { return omitted; },
      publishOmissions() { if (omitted) passive(options.onStep, { omittedSteps: omitted, omissionReason: reasons.join('；') }); } };
  }
  async function read(blob, signal, notify) {
    active(signal); const out = new Uint8Array(blob.size), chunk = 1024 * 1024;
    try {
      for (let at = 0; at < blob.size; at += chunk) {
        active(signal); const piece = new Uint8Array(await blob.slice(at, Math.min(at + chunk, blob.size)).arrayBuffer()); active(signal);
        check(piece.length === Math.min(chunk, blob.size - at), '文件读取截断，未开始加解密。', 'file'); out.set(piece, at); piece.fill(0); notify?.(at + Math.min(chunk, blob.size - at));
      }
      active(signal); return out;
    } catch (e) { out.fill(0); throw e; }
  }
  function metadata(q) {
    return { format: 'OCTENC', version: 1, algorithm: q.algorithm, mode: 'GCM', keyMode: q.keyMode,
      kdf: q.keyMode === 'password' ? { name: 'PBKDF2', prf: 'HMAC-SHA256', saltHex: hex(q.salt), iterations: q.iterations, keyBytes: KEY_BYTES[q.algorithm] } : null,
      nonceHex: hex(q.nonce), tagBytes: TAG_BYTES, aadHex: hex(q.aad), originalName: q.name, originalBytes: q.file.size };
  }
  function packHeader(meta) {
    const json = enc.encode(JSON.stringify(meta)); check(json.length <= MAX_METADATA_BYTES, '容器元数据超过64 KiB。');
    const out = new Uint8Array(HEADER_BYTES + json.length), v = new DataView(out.buffer); out.set(MAGIC); v.setUint16(8, 1); v.setUint16(10, 0); v.setUint32(12, json.length); v.setUint32(16, meta.originalBytes); out.set(json, HEADER_BYTES); return out;
  }
  function fields(value, expected, label) {
    check(value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === expected.length && expected.every(k => Object.hasOwn(value, k)), `${label}字段不完整或包含未知字段。`, 'file');
  }
  async function openHeader(file, signal) {
    check(file.size >= HEADER_BYTES + TAG_BYTES, '容器被截断。', 'file');
    const fixed = await read(file.slice(0, HEADER_BYTES), signal), v = new DataView(fixed.buffer);
    check(MAGIC.every((x, i) => fixed[i] === x), '不是本工具OCTENC容器；外部GCM请选裸密文并填写参数。', 'file');
    check(v.getUint16(8) === 1 && v.getUint16(10) === 0, '不支持的OCTENC版本或标志，未猜测解密。', 'file');
    const jsonSize = v.getUint32(12), bytes = v.getUint32(16);
    check(jsonSize > 0 && jsonSize <= MAX_METADATA_BYTES && bytes <= MAX_BYTES, '容器声明长度超过预算。', 'file');
    const offset = HEADER_BYTES + jsonSize;
    check(file.size === offset + bytes + TAG_BYTES, '容器长度与声明不符：可能截断、追加或损坏。', 'file');
    const header = await read(file.slice(0, offset), signal); let meta, text;
    try { text = dec.decode(header.subarray(HEADER_BYTES)); meta = JSON.parse(text); } catch { throw fail('容器元数据不是完整的UTF-8 JSON。', 'file'); }
    // Exact serialized bytes remain AAD; this equality also rejects duplicate
    // JSON keys and noncanonical numbers rather than silently replacing them.
    check(JSON.stringify(meta) === text, '容器JSON非规范或含重复字段，未改写认证头。', 'file');
    fields(meta, ['format', 'version', 'algorithm', 'mode', 'keyMode', 'kdf', 'nonceHex', 'tagBytes', 'aadHex', 'originalName', 'originalBytes'], '容器');
    check(meta.format === 'OCTENC' && meta.version === 1 && meta.mode === 'GCM' && meta.tagBytes === TAG_BYTES, '容器格式、版本、模式或Tag长度未支持。', 'file');
    check(Object.hasOwn(KEY_BYTES, meta.algorithm) && ['raw', 'password'].includes(meta.keyMode), '容器算法或密钥方式未支持。', 'file');
    check(Number.isSafeInteger(meta.originalBytes) && meta.originalBytes === bytes, '原始长度与容器密文长度不一致。', 'file'); utf8(meta.originalName, '原文件名', 1024);
    const nonce = unhex(meta.nonceHex, 'nonceHex', NONCE_BYTES, NONCE_BYTES), userAad = unhex(meta.aadHex, 'aadHex', MAX_AAD_BYTES); let salt, iterations;
    if (meta.keyMode === 'password') {
      fields(meta.kdf, ['name', 'prf', 'saltHex', 'iterations', 'keyBytes'], 'KDF');
      check(meta.kdf.name === 'PBKDF2' && meta.kdf.prf === 'HMAC-SHA256' && meta.kdf.keyBytes === KEY_BYTES[meta.algorithm], '容器KDF或派生长度未支持。', 'file');
      check(typeof meta.kdf.iterations === 'number', '容器迭代次数类型错误。', 'file'); iterations = rounds(meta.kdf.iterations); salt = unhex(meta.kdf.saltHex, 'saltHex', SALT_BYTES, SALT_BYTES);
    } else check(meta.kdf === null, '原始密钥容器不应声明KDF。', 'file');
    const tag = await read(file.slice(-TAG_BYTES), signal);
    return { header, meta, nonce, userAad, salt, iterations, tag, offset, bytes };
  }
  async function key(q, signal, o) {
    active(signal);
    if (q.keyMode === 'raw') {
      const result = unhex(q.keyHex, 'keyHex', KEY_BYTES[q.algorithm], KEY_BYTES[q.algorithm]);
      o.step({ title: '读取原始密钥', formula: 'K = HexDecode(keyHex)', principle: '直接使用所选算法要求的完整密钥字节，不补齐、截断或另做摘要。', values: [{ label: '算法', text: q.algorithm }, { label: '密钥字节数', text: String(result.length) }] }); return result;
    }
    const passwordBytes = utf8(q.password, 'password', 1024), p = scope.WorkspacePrivateKeyProtection;
    try {
      check(p?.derive && p?.runtime && p?.control, '既有PBKDF2模块未加载，未使用替代派生算法。');
      o.progress('derive', 0, q.iterations, 10);
      const result = await p.derive(passwordBytes, q.salt, q.iterations, KEY_BYTES[q.algorithm], 'SHA-256', p.runtime({}), p.control({ cancelled: () => !!signal?.aborted }), { onStep: step => o.step(step) }); active(signal);
      o.step({ title: 'PBKDF2-HMAC-SHA256派生文件密钥', formula: 'U₁ = HMAC(P, S || INT32_BE(1)); Uⱼ = HMAC(P, Uⱼ₋₁); K = (U₁ XOR … XOR U_c)[0..dkLen)', principle: 'P为保留空格的UTF-8口令；S为16字节Salt；c为迭代次数。此处最多派生32字节，因此使用一个SHA-256输出块。U值、累计异或值和最终密钥来自上面同一次完整派生；只对界面重复步骤采样。', values: [{ label: '口令UTF-8字节数', text: String(passwordBytes.length) }, { label: 'Salt', bytes: q.salt }, { label: '迭代次数 c', text: String(q.iterations) }, { label: '派生长度 dkLen（字节）', text: String(result.length) }] }); return result;
    } finally { passwordBytes.fill(0); }
  }
  async function run(request, options = {}, decrypting) {
    active(options.signal); const q = capture(request, decrypting), o = observer(options);
    const c = scope.WorkspaceCryptoContracts; check(typeof c?.gcm === 'function', '既有GCM模块未加载，未返回文件。');
    let header, meta, input, secret, transformed, tag, aad;
    try {
      o.progress('read', 0, q.file.size, 0);
      if (decrypting && q.format === 'container') {
        const parsed = await openHeader(q.file, options.signal); header = parsed.header; meta = parsed.meta;
        Object.assign(q, { algorithm: meta.algorithm, keyMode: meta.keyMode, nonce: parsed.nonce, salt: parsed.salt, iterations: parsed.iterations, aad: parsed.userAad }); tag = parsed.tag;
        input = await read(q.file.slice(parsed.offset, parsed.offset + parsed.bytes), options.signal, n => o.progress('read', n, parsed.bytes, 10 * n / Math.max(1, parsed.bytes))); aad = header;
      } else {
        input = await read(q.file, options.signal, n => o.progress('read', n, q.file.size, 10 * n / Math.max(1, q.file.size)));
        tag = q.tag; meta = metadata(q);
        if (q.format === 'container') { header = packHeader(meta); aad = header; } else aad = q.aad;
      }
      o.step({ title: q.format === 'container' ? '确定完整容器认证头' : '确定外部裸GCM参数', formula: q.format === 'container' ? 'AAD = 固定头20字节 || 原始UTF-8 JSON字节；文件 = AAD || C || Tag' : 'C与Tag分开保存；AAD = 用户提供的确切字节', principle: q.format === 'container' ? '本工具OCTENC v1容器。头中的算法、KDF、Nonce、用户AAD、文件名和长度一起认证；头可解析尚不代表认证通过。' : '裸密文不是自描述格式。必须另外保存算法、Nonce、AAD、Tag及口令派生参数。', values: [{ label: 'GCM输入字节数', text: String(input.length) }, { label: '实际AAD字节数', text: String(aad.length) }, { label: 'Nonce', bytes: q.nonce }, { label: '用户AAD', bytes: q.aad }, ...(header ? [{ label: '实际认证头', bytes: header }] : [])] });
      secret = await key(q, options.signal, o); active(options.signal);
      let count = 0; const estimated = 2 * Math.ceil(input.length / 16) + Math.ceil(aad.length / 16) + 6;
      o.progress('gcm', 0, estimated, 15);
      const collect = s => {
        count++; o.step(s, /标签|长度块/.test(s.title));
        if (count % 256 === 0) o.progress('gcm', count, estimated, Math.min(98, 15 + 83 * count / estimated));
      };
      collect.wantsStep = o.wantsStep;
      const result = await c.gcm(q.algorithm, { key: secret, iv: q.nonce, input, aad, tagLength: TAG_BYTES, ...(decrypting ? { tag } : {}) }, decrypting ? 'decrypt' : 'encrypt', () => active(options.signal), collect);
      if (decrypting) { check(result instanceof Uint8Array && result.length === input.length, 'GCM未返回预期的完整明文。'); transformed = result; }
      else { check(result?.ciphertext instanceof Uint8Array && result.ciphertext.length === input.length && result.tag instanceof Uint8Array && result.tag.length === TAG_BYTES, 'GCM未返回完整密文和Tag。'); transformed = result.ciphertext; tag = result.tag; }
      active(options.signal);
      const output = new Blob(decrypting || q.format === 'raw' ? [transformed] : [header, transformed, tag], { type: 'application/octet-stream' });
      const originalName = decrypting && q.format === 'container' ? meta.originalName : q.name;
      let name = decrypting ? (q.format === 'container' ? filename(originalName) : filename(q.name.replace(/\.(?:gcm|enc)$/i, ''))) + '.decrypted' : filename(q.name) + (q.format === 'container' ? '.octenc' : '.gcm');
      // Keep the authenticated original name as metadata, but default to a
      // separate output name, even if somebody renamed the selected container.
      if (decrypting && name === q.name) name += '.decrypted';
      const parameters = { format: q.format, algorithm: q.algorithm, mode: 'GCM', keyMode: q.keyMode, nonceHex: hex(q.nonce), aadHex: hex(q.aad), tagHex: hex(tag), saltHex: q.salt ? hex(q.salt) : '', iterations: q.keyMode === 'password' ? q.iterations : null, keyBytes: KEY_BYTES[q.algorithm], tagBytes: TAG_BYTES, originalName, originalBytes: transformed.length };
      o.step({ title: decrypting ? '认证通过，生成明文文件' : '生成密文文件和认证标签', formula: decrypting ? 'computedTag = suppliedTag，才返回 P' : '输出 = C（裸密文）或 header || C || Tag（容器）', principle: decrypting ? '只表明在本次密钥和参数下GCM完整性认证通过，不表示证书信任、签名者身份或文件内容安全。' : '本次实际生成GCM标签；尚未执行单独解密验证。原始文件未被改写。', values: [{ label: 'Tag', bytes: tag }, { label: '输出文件字节数', text: String(output.size) }, { label: '省略的中间步骤数', text: String(o.omitted) }] }, true);
      o.progress('done', output.size, output.size, 100); active(options.signal);
      return { output, name, parameters, tagHex: parameters.tagHex, steps: o.steps, omittedSteps: o.omitted, inputBytes: q.file.size, outputBytes: output.size, authenticated: decrypting, authentication: decrypting ? 'verified' : 'created' };
    } finally { o.publishOmissions(); input?.fill(0); secret?.fill(0); transformed?.fill(0); }
  }
  // Read-only structural inspection for representation adaptation. The exact
  // header is parsed by the SAME routine used by decrypt; this is not a tag
  // check, and no key is requested or derived by inspection.
  async function inspectContainer(file, options = {}) {
    active(options.signal);
    check(file instanceof Blob && file.size <= MAX_BYTES + HEADER_BYTES + MAX_METADATA_BYTES + TAG_BYTES, '容器超过16 MiB消息及认证头容量预算。', 'file');
    const p = await openHeader(file, options.signal), m = p.meta;
    active(options.signal);
    return { authenticated: false, authentication: 'not-performed',
      parameters: { format: 'container', algorithm: m.algorithm, mode: 'GCM', keyMode: m.keyMode, nonceHex: hex(p.nonce), aadHex: hex(p.userAad), tagHex: hex(p.tag), saltHex: p.salt ? hex(p.salt) : '', iterations: m.keyMode === 'password' ? p.iterations : null, keyBytes: KEY_BYTES[m.algorithm], tagBytes: TAG_BYTES, originalName: m.originalName, originalBytes: p.bytes },
      range: { headerBytes: p.offset, ciphertextOffset: p.offset, ciphertextBytes: p.bytes, tagOffset: p.offset + p.bytes, tagBytes: TAG_BYTES, containerBytes: file.size } };
  }
  scope.WorkspaceFileCipherCore = Object.freeze({ encrypt: (request, options) => run(request, options, false), decrypt: (request, options) => run(request, options, true), inspectContainer, MAX_BYTES, MAX_METADATA_BYTES, MAX_AAD_BYTES, HEADER_BYTES, DEFAULT_ITERATIONS, MAX_ITERATIONS, MAX_STEPS });
})(globalThis);
