/* File signatures consume original bytes. Existing primitives remain authoritative. */
(() => {
  'use strict';
  const scope = globalThis, MiB = 1048576;
  const limits = Object.freeze({ fileBytes: 8 * MiB, ecFileBytes: 256 * MiB, signatureBytes: 9 * MiB, materialBytes: 65536, requestBytes: 16 * MiB });
  const profiles = Object.freeze(['sm2', 'sm9', 'rsa-pkcs1', 'rsa-pss', 'ecdsa', 'cms-detached', 'cms-attached']);
  const encoder = new TextEncoder();
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const resultCheck = (status, detail) => ({ status, detail });
  const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  function cancelled(options) { if (options.signal?.aborted) throw new DOMException('文件签验已取消，未发布本次结果。', 'AbortError'); }
  function observe(options, name, value) { try { options[name]?.(value); } catch { /* Observation cannot change cryptographic results. */ } }
  function step(options, title, formula, principle, values) { observe(options, 'onStep', { title, formula, principle, values: values.map(v => v.bytes instanceof Uint8Array ? { ...v, bytes: new Uint8Array(v.bytes) } : { ...v }) }); }
  function checks() {
    return {
      structure: resultCheck('not-performed', '尚未检查签名结构。'),
      contentDigest: resultCheck('not-performed', '尚未处理文件原字节。'),
      signatureMath: resultCheck('not-performed', '尚未执行签名计算或验签。'),
      certificateTime: resultCheck('not-performed', '未检查证书有效期。'),
      certificateUsage: resultCheck('not-performed', '未检查证书用途。'),
      chain: resultCheck('not-performed', '未构建或验证证书链。'),
      trust: resultCheck('not-performed', '密码学验证不等于签名者可信。')
    };
  }
  function settings(args, options) {
    check(args && profiles.includes(args.profile), '请选择支持的文件签名配置。');
    check(options && typeof options === 'object', '文件签验操作选项无效。');
    const encoding = args.signatureEncoding ?? 'der';
    check(['der', 'raw'].includes(encoding), '签名编码须为 DER 或固定宽度 r||s。');
    const sm2Id = args.sm2Id ?? '1234567812345678';
    check(typeof sm2Id === 'string', 'SM2 ID 须为 UTF-8 文本。');
    const idBytes = encoder.encode(sm2Id);
    check(idBytes.length <= 8191, 'SM2 ID 的字节长度不能超过 8191。');
    cancelled(options);
    return { encoding, sm2Id, idBytes };
  }
  async function readFile(file, options) {
    check(typeof File === 'function' && file instanceof File, '请选择原文件；零字节文件也须明确选择。');
    check(file.size <= limits.fileBytes, '本批文件签验最多 8 MiB；未截取文件或将大文件塞入当前 JSON 通道。');
    cancelled(options);
    observe(options, 'onProgress', { loadedBytes: 0, totalBytes: file.size, phase: 'read' });
    const bytes = new Uint8Array(await file.arrayBuffer());
    cancelled(options); check(bytes.length === file.size, '文件读取长度不一致，未执行签名。');
    observe(options, 'onProgress', { loadedBytes: bytes.length, totalBytes: file.size, phase: 'read' });
    step(options, '读取文件原字节', 'M = File[0 .. size)', '不解码文本，不修改 BOM、换行、空格或零字节。学习预览不代替完整附件。', [
      { label: '原文件名', text: file.name }, { label: '实际范围', text: `[0, ${bytes.length})，共 ${bytes.length} 字节` },
      { label: bytes.length > 128 ? '原字节前 128 字节预览' : '原字节', bytes: bytes.slice(0, 128) }
    ]);
    return bytes;
  }
  function source(file) { return file ? { name: file.name, size: file.size, lastModified: file.lastModified } : null; }
  function foundations() {
    const C = scope.WorkspaceCertificateConversion, K = scope.WorkspaceStandardKeyFormats;
    check(C && K, '密钥材料解析模块未加载。'); return { C, K };
  }
  async function material(value, label) {
    const { C, K } = foundations();
    check(value instanceof Uint8Array || typeof value === 'string', `请提供${label}材料。`);
    if (typeof value === 'string') {
      check(encoder.encode(value).length <= limits.materialBytes * 4, `${label}文本过大。`);
      const text = value.trim(); check(text, `请提供${label}材料。`);
      if (text.startsWith('{')) return new Uint8Array(await K.importJwk(K.parseJson(text)));
      if (/-----BEGIN /.test(text)) {
        const objects = C.importData(text, 'pem'); check(objects.length === 1, `${label}须明确提供单个对象。`);
        check(objects[0].der.length <= limits.materialBytes, `${label}最多 64 KiB。`); return new Uint8Array(objects[0].der);
      }
      const format = /^hex:/i.test(text) ? 'hex' : /^base64:/i.test(text) ? 'base64' : /^(?:0x)?[\da-f\s]+$/i.test(text) ? 'hex' : 'base64';
      const body = text.replace(/^(?:hex:|base64:|0x)/i, '');
      const bytes = format === 'hex' ? C.unhex(body) : C.unbase64(body);
      check(bytes.length && bytes.length <= limits.materialBytes, `${label}须为 1 至 65536 字节。`); return new Uint8Array(bytes);
    }
    check(value.length && value.length <= limits.materialBytes, `${label}须为 1 至 65536 字节。`);
    if (value[0] !== 48) {
      try {
        const text = new TextDecoder('utf-8', { fatal: true }).decode(value);
        if (/-----BEGIN /.test(text) || text.trim().startsWith('{')) return material(text, label);
      } catch (error) { if (error instanceof TypeError) { /* Binary key material is not text. */ } else throw error; }
    }
    return new Uint8Array(value);
  }
  async function normalizeMaterial(value, role, profile, options) {
    const { C } = foundations(), label = { privateKey: '签名私钥', publicKey: '验签公钥', certificate: '证书' }[role];
    const inputBytes = value instanceof Uint8Array ? value.length : typeof value === 'string' ? encoder.encode(value).length : 0;
    check(inputBytes > 0 && inputBytes <= limits.materialBytes * 4, `${label}输入须为 1 至 262144 字节；还原材料最多 64 KiB。`);
    const descriptions = [], candidates = [], add = (encoding, bytes) => {
      if (!candidates.some(item => equal(item.bytes, bytes))) candidates.push({ encoding, bytes: new Uint8Array(bytes) });
    };
    // Share the exact bounded candidates used by automatic verification. Keep
    // the established manual parser as a compatibility candidate: its PEM,
    // JWK and material Base64 rules must not silently become stricter.
    if (scope.WorkspaceFileSignatureAdapt?.materialRepresentations) {
      for (const item of await scope.WorkspaceFileSignatureAdapt.materialRepresentations(value, label, limits.materialBytes * 4, descriptions, options)) add(item.encoding, item.bytes);
    }
    let legacyError;
    try {
      let text = value;
      if (value instanceof Uint8Array) {
        const utf16 = value[0] === 255 && value[1] === 254 ? 'utf-16le' : value[0] === 254 && value[1] === 255 ? 'utf-16be' : 'utf-8';
        try { text = new TextDecoder(utf16, { fatal: true }).decode(value).replace(/^\ufeff/, ''); } catch { text = value; }
        // Binary material always retains its original interpretation.
        if (value.length <= limits.materialBytes) add('original', value);
      }
      const bytes = await material(text, label);
      const trimmed = typeof text === 'string' ? text.trim() : '';
      const encoding = /^-----BEGIN /.test(trimmed) ? 'pem' : trimmed.startsWith('{') ? 'jwk' : /^base64:/i.test(trimmed) ? 'base64' : /^(?:hex:|0x)/i.test(trimmed) || /^(?:0x)?[\da-f\s]+$/i.test(trimmed) ? 'hex' : typeof text === 'string' ? 'base64' : 'original';
      add(encoding, bytes);
    } catch (error) { legacyError = error; }
    cancelled(options);
    const accepted = [];
    for (const item of candidates) {
      if (!item.bytes.length || item.bytes.length > limits.materialBytes) continue;
      try {
        let kind;
        if (profile === 'sm2' && role === 'privateKey' && item.bytes.length === 32) kind = 'raw-scalar';
        else if (['sm2', 'ecdsa'].includes(profile) && role === 'publicKey' && [33, 64, 65].includes(item.bytes.length)) {
          const curve = profile === 'sm2' ? EC_CURVES.SM2P256V1 : EC_CURVES['P-256'];
          pointFromBytes(item.bytes.length === 64 ? concatByteArrays([Uint8Array.of(4), item.bytes]) : item.bytes, curve); kind = 'raw-point';
        } else {
          const root = C.materialParse(item.bytes), children = root.children || [];
          const pfx = root.tag === 48 && [2, 3].includes(children.length) && children[0]?.tag === 2 && C.number(children[0]) === 3 && children[1]?.tag === 48 && children[1].children[0]?.tag === 6 && C.oidValue(children[1].children[0]) === C.O.data;
          kind = pfx ? 'PKCS#12' : C.describe(item.bytes).kind;
        }
        check(role === 'privateKey' ? ['raw-scalar', 'private-key', 'rsa-private-key', 'ec-private-key', 'encrypted-private-key', 'PKCS#12'].includes(kind) : role === 'certificate' ? kind === 'certificate' : ['raw-point', 'public-key', 'rsa-public-key', 'certificate'].includes(kind), `${label}的材料角色不匹配。`);
        accepted.push({ ...item, kind });
      } catch (error) { descriptions.push({ encoding: item.encoding, status: 'rejected', bytes: item.bytes.length, detail: error.message }); }
    }
    check(accepted.length <= 1, `${label}存在多个不同且结构有效的编码解释；请用 hex: 或 base64: 明确编码，或使用自动适配核对实际签名。`);
    if (!accepted.length) throw legacyError || new Error(`${label}未识别到完整、角色匹配的密钥或证书；未修改材料或执行签验。`);
    const selected = accepted[0];
    return { bytes: selected.bytes, metadata: { inputKind: value instanceof Uint8Array ? 'bytes' : 'text', inputBytes, encoding: selected.encoding, decodedBytes: selected.bytes.length, kind: selected.kind, candidates: descriptions } };
  }
  function pointFromBytes(bytes, curve) { return parsePoint(bytesToHex(bytes), '十六进制', curve); }
  async function signingMaterial(args, options) {
    const { C, K } = foundations(), bytes = await material(args.privateKey, '签名私钥');
    const pass = args.privateKeyPassword ?? '', privacy = args.privateKeyPrivacyPassword ?? pass;
    check(typeof pass === 'string' && typeof privacy === 'string', '私钥口令须为文本。');
    const control = { cancelled: () => !!options.signal?.aborted, onProgress: value => observe(options, 'onProgress', { phase: 'private-key', detail: value }) };
    cancelled(options);
    if (bytes.length === 32 && args.profile === 'sm2') return { der: bytes, metadata: { format: 'raw-scalar', encrypted: false } };
    try {
      const root = C.materialParse(bytes), children = root.children || [];
      const pfx = root.tag === 48 && [2, 3].includes(children.length) && children[0]?.tag === 2 && C.number(children[0]) === 3 && children[1]?.tag === 48 && children[1].children[0]?.tag === 6 && C.oidValue(children[1].children[0]) === C.O.data;
      if (pfx) {
        const P = scope.WorkspacePfx; check(P?.open, 'PKCS#12 解析组件未加载。');
        const opened = await P.open(bytes, pass, { ...control, privacyPassword: privacy, allowNoMac: false });
        try {
          cancelled(options);
          const keys = opened.entries.filter(entry => entry.kind === 'private-key');
          check(keys.length, 'PKCS#12 未包含签名私钥。');
          const selected = args.privateKeyEntry == null || args.privateKeyEntry === '' ? keys.length === 1 ? keys[0] : null : keys.find(entry => entry.path === args.privateKeyEntry);
          check(selected, `PKCS#12 私钥条目须明确选择；可用路径：${keys.map(entry => entry.path).join('、')}。`);
          const keyInfo = C.describe(selected.der), protection = scope.WorkspacePrivateKeyProtection;
          const sm2 = keyInfo.algorithm?.oid === C.O.ec && keyInfo.algorithm?.curve === C.O.sm2;
          if (sm2) check(protection?.publicKey && protection.runtime, 'SM2 容器公钥核对组件未加载。');
          const derived = sm2 ? await protection.publicKey(selected.der, protection.runtime()) : await K.derivePublic(new Uint8Array(selected.der)); cancelled(options);
          const certificates = opened.entries.filter(entry => entry.kind === 'certificate' && K.samePublic(derived, C.publicKey(entry.der)));
          const explicit = args.certificate ? await material(args.certificate, '指定签名证书') : null;
          if (explicit) check(C.describe(explicit).kind === 'certificate' && K.samePublic(derived, C.publicKey(explicit)), '指定证书与 PKCS#12 所选私钥不匹配。');
          check(!args.profile.startsWith('cms-') || explicit || certificates.length === 1, 'CMS 签名需要唯一匹配的证书；请另选与私钥匹配的签名证书。');
          return { der: new Uint8Array(selected.der), certificate: explicit || (certificates.length === 1 ? new Uint8Array(certificates[0].der) : null), metadata: { format: 'PKCS#12', entryPath: selected.path, integrity: opened.integrity.status, encrypted: !!selected.protected, certificateIncluded: !!explicit || certificates.length === 1 } };
        } finally { opened.entries.forEach(entry => entry.der.fill(0)); }
      }
      const description = C.describe(bytes), kind = description.kind;
      if (kind === 'encrypted-private-key') {
        const P = scope.WorkspacePrivateKeyProtection; check(P?.openProtected && P.runtime, '加密 PKCS#8 私钥解封组件未加载。');
        const backend = P.runtime(), scrypt = scope.WorkspaceScryptKeyProtection, legacy = scope.WorkspaceLegacyKeyProtection;
        const der = scrypt?.matches(bytes) ? await scrypt.open(bytes, pass, backend, control)
          : legacy?.profiles[description.algorithm?.oid] ? await legacy.decrypt(description.root.children[0], description.root.children[1].value, pass, backend, { ...control, validatePlaintext: value => C.describe(value).kind === 'private-key' })
          : await P.openProtected(bytes, pass, backend, P.control(control));
        try { cancelled(options); return { der, metadata: { format: 'EncryptedPrivateKeyInfo', encrypted: true, integrity: 'container-parameters-and-key-structure-checked' } }; }
        catch (error) { der.fill(0); throw error; }
      }
      check(['private-key', 'rsa-private-key', 'ec-private-key'].includes(kind), '需要明文私钥、加密 PKCS#8 或带完整性校验的 PKCS#12。');
      return { der: new Uint8Array(bytes), metadata: { format: kind, encrypted: false } };
    } finally { bytes.fill(0); }
  }
  async function ecKey(value, privateKey, sm2) {
    const { C, K } = foundations(), bytes = await material(value, privateKey ? '私钥' : '公钥或证书');
    const curve = sm2 ? EC_CURVES.SM2P256V1 : EC_CURVES['P-256'];
    let d, point;
    if (privateKey && bytes.length === 32) d = scalarFromBytes(bytes);
    else if (!privateKey && [33, 64, 65].includes(bytes.length)) point = pointFromBytes(bytes.length === 64 ? concatByteArrays([Uint8Array.of(4), bytes]) : bytes, curve);
    else if (sm2) {
      if (privateKey) {
        d = scalarFromBytes(C.sm2Scalar(bytes));
        const outer = C.describe(bytes), inner = outer.kind === 'private-key' ? C.materialParse(outer.privateBytes) : outer.root;
        const declared = [...inner.children.filter(n => n.tag === 161).map(n => n.children[0]), ...(outer.kind === 'private-key' ? outer.root.children.filter(n => n.tag === 129) : [])];
        point = pointMultiply(curve.g, d, curve);
        for (const node of declared) {
          check(node && [3, 129].includes(node.tag) && node.value[0] === 0, 'SM2 私钥附带公钥结构无效。');
          const supplied = pointFromBytes(K.normalizeEcPoint('SM2', node.value.subarray(1)), curve);
          check(point.x === supplied.x && point.y === supplied.y, 'SM2 私钥与所带公钥不匹配。');
        }
      } else point = pointFromBytes(C.sm2Public(bytes), curve);
    } else {
      const kind = C.describe(bytes).kind;
      check(privateKey ? ['private-key', 'ec-private-key'].includes(kind) : ['public-key', 'certificate'].includes(kind), privateKey ? '此处需要 P-256 私钥。' : '此处需要 P-256 公钥或证书，不能以私钥代替。');
      const jwk = await K.exportJwk(bytes);
      check(jwk.kty === 'EC' && jwk.crv === 'P-256', '首批 ECDSA 文件签验只支持 P-256。');
      if (privateKey) { check(jwk.d, '此处需要私钥。'); d = scalarFromBytes(K.unb64u(jwk.d)); }
      point = pointFromBytes(concatByteArrays([Uint8Array.of(4), K.unb64u(jwk.x), K.unb64u(jwk.y)]), curve);
    }
    if (privateKey) { check(d > 0n && d < curveOrder(curve) - (sm2 ? 1n : 0n), '私钥标量超出所选签名算法范围。'); point ||= pointMultiply(curve.g, d, curve); }
    return { curve, d, point, bytes };
  }
  async function rsaKey(value, privateKey, profile) {
    const { C, K } = foundations(), bytes = await material(value, privateKey ? 'RSA 私钥' : 'RSA 公钥或证书');
    const kind = C.describe(bytes).kind;
    check(privateKey ? ['private-key', 'rsa-private-key'].includes(kind) : ['public-key', 'rsa-public-key', 'certificate'].includes(kind), privateKey ? '此处需要 RSA 私钥。' : '此处需要 RSA 公钥或证书。');
    const jwk = await K.exportJwk(bytes); check(jwk.kty === 'RSA' && (!!jwk.d === privateKey), '密钥类型与 RSA 文件签验用途不符。');
    const name = profile === 'rsa-pss' ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5', algorithm = { name, hash: 'SHA-256' };
    const key = await crypto.subtle.importKey('jwk', jwk, algorithm, true, [privateKey ? 'sign' : 'verify']);
    return { key, jwk, algorithm, params: name === 'RSA-PSS' ? { name, saltLength: 32 } : { name } };
  }
  async function publicMaterial(args) {
    check(args.publicKey || args.certificate, '请提供验签公钥或证书。');
    if (args.publicKey && args.certificate) {
      const { C, K } = foundations(), a = await material(args.publicKey, '公钥'), b = await material(args.certificate, '证书');
      check(K.samePublic(C.publicKey(a), C.publicKey(b)), '所填公钥与证书公钥不匹配。');
    }
    return args.publicKey || args.certificate;
  }
  function baseResult(args, options) {
    return { profile: args.profile, source: source(args.file), parameters: {}, checks: checks(), verifiedContent: null, warnings: [] };
  }
  async function ecDigest(file, key, sm2, config, options) {
    check(typeof File === 'function' && file instanceof File, '请选择原文件；零字节文件也须明确选择。');
    check(Number.isSafeInteger(file.size) && file.size >= 0 && file.size <= limits.ecFileBytes, 'SM2 / P-256 文件签验最多 256 MiB；未截取文件或忽略尾部。');
    check(typeof scope.WorkspaceFileDigestCore?.digestFile === 'function', '文件分块摘要模块未加载；未退回整文件读取。');
    cancelled(options);
    let material = file, za, prefixBytes = 0;
    if (sm2) {
      za = sm2Za(key.point, config.idBytes, key.curve, options.learningContext);
      check(za instanceof Uint8Array && za.length === 32, 'SM2 ZA 长度无效，未执行文件摘要。');
      prefixBytes = za.length;
      material = new File([za, file], `SM2-ZA-and-${file.name}`, { lastModified: file.lastModified });
      step(options, 'SM2 用户标识摘要 ZA', 'ZA = SM3(ENTLA || IDA || a || b || xG || yG || xA || yA)', 'ENTLA 为 ID UTF-8 原字节的位数，以两字节大端编码；ID、曲线和公钥共同参与身份绑定。', [{ label: 'IDA', bytes: config.idBytes }, { label: 'ENTLA（位）', text: String(config.idBytes.length * 8) }, { label: '公钥 Q', bytes: hexToBytes(pointToUncompressed(key.point, key.curve)) }, { label: 'ZA', bytes: za }]);
    }
    const algorithm = sm2 ? 'SM3' : 'SHA-256';
    const response = await scope.WorkspaceFileDigestCore.digestFile(material, {
      algorithm, mode: 'digest', signal: options.signal,
      onProgress: progress => observe(options, 'onProgress', { loadedBytes: Math.max(0, Math.min(file.size, Math.floor(material.size * progress) - prefixBytes)), totalBytes: file.size, phase: 'hash' }),
      onStep: entry => {
        const values = (entry.values || []).map(value => ({ ...value }));
        if (sm2 && entry.title?.startsWith('读取并吸收文件第')) {
          const start = Number(values.find(value => value.label === '起始偏移（含）')?.text);
          const end = Number(values.find(value => value.label === '结束偏移（不含）')?.text);
          if (Number.isSafeInteger(start) && Number.isSafeInteger(end)) values.push({ label: '对应原文件 M 范围', text: `[${Math.max(0, start - prefixBytes)}, ${Math.max(0, end - prefixBytes)})` });
        }
        step(options, `${sm2 ? 'SM2 组合输入' : 'P-256 原文件'}：${entry.title}`, entry.formula, `${sm2 ? '本步骤 FileBytes 指 ZA || M，前 32 字节为 ZA；原文件范围另列。' : '本步骤 FileBytes 指完整原文件 M。'}${entry.principle}`, values);
      }
    });
    cancelled(options);
    check(response.execution === 'worker-stream' && Number.isSafeInteger(response.chunks) && response.chunks >= 0 && (material.size === 0 ? response.chunks === 0 : response.chunks > 0), '文件摘要未返回完整分块执行证据，未生成签名结果。');
    const digest = hexToBytes(response.digestHex);
    check(digest.length === 32, '文件签名摘要长度无效。');
    step(options, '读取文件原字节', 'M = File[0 .. size)；HashState ← 连续 update，最后一次 finalize', '现有摘要工作线程已完整按序吸收文件，没有整文件 arrayBuffer、文本解码或独立分片摘要拼接；SM2 的组合输入前缀仅为本次真实 ZA。', [{ label: '原文件名', text: file.name }, { label: '实际原文件范围', text: `[0, ${file.size})，共 ${file.size} 字节` }, { label: '摘要组合输入字节数', text: String(material.size) }, { label: '实际读取分块数', text: String(response.chunks) }]);
    step(options, '计算文件签名摘要', sm2 ? 'e = SM3(ZA || M)' : 'e = SHA-256(M)', 'M 是完整文件原字节；摘要只传给明确接受摘要的既有椭圆曲线原语，不再作为原文重复摘要。', [{ label: 'M 字节数', text: String(file.size) }, { label: '摘要 e', bytes: digest }]);
    cancelled(options);
    return digest;
  }
  async function verifySm2File(args, key, signature, config, result, options) {
    const modes = scope.WorkspaceSm2VerifyMode;
    check(typeof modes?.verify === 'function', 'SM2 原文 / e 自动验签组件未加载。');
    check(typeof File === 'function' && args.file instanceof File, '请选择验签输入文件；零字节文件也须明确选择。');
    check(Number.isSafeInteger(args.file.size) && args.file.size >= 0 && args.file.size <= limits.ecFileBytes, 'SM2 文件签验最多 256 MiB；未截取文件或忽略尾部。');
    const mode = args.sm2VerifyMode ?? 'auto';
    check(['auto', 'message', 'digest'].includes(mode), 'SM2 验签输入模式无效。');
    const record = await modes.verify({
      inputBytesLength: args.file.size, mode,
      userIds: [{ bytes: config.idBytes, label: config.sm2Id, source: 'provided-sm2-id' }], signal: options.signal
    }, {
      check: () => cancelled(options),
      digestMessage: (_input, idBytes) => ecDigest(args.file, key, true, { ...config, idBytes }, options),
      readDigestInput: async () => {
        cancelled(options);
        check(args.file.size === 32, '给定 e 必须恰好 32 字节。');
        const e = new Uint8Array(await args.file.slice(0, 32).arrayBuffer()); cancelled(options);
        check(e.length === 32, '给定 e 的实际读取长度不符。');
        step(options, '读取给定 SM2 e', 'e = File[0 .. 32)', '本次只读取明确的 32 字节验签输入，不重新计算 ZA 或消息摘要；成功仅说明签名与给定 e、公钥匹配。', [{ label: '输入文件', text: args.file.name }, { label: '给定 e', bytes: e }]);
        return e;
      },
      verifyDigest: async (e, attempt) => {
        cancelled(options);
        const verified = await sm2VerifyDigest(e, signature, key.point, key.curve, options.learningContext); cancelled(options);
        step(options, '文件签名数学验证', 't=(r+s) mod n；R=[s]G+[t]Q；比较(e+xR) mod n与r', '本次结果来自实际验签原语；原文候选实际计算 SM3(ZA || M)，给定 e 候选直接使用输入的 32 字节；不依据长度认定其含义。', [{ label: '输入模式', text: attempt.mode }, { label: '摘要 e', bytes: e }, { label: 'r', text: signature.r.toString(16) }, { label: 's', text: signature.s.toString(16) }, { label: '验证结果', text: String(verified) }]);
        return verified;
      }
    });
    cancelled(options);
    result.sm2Verification = record;
    result.verified = record.verified;
    const selected = record.selected;
    result.parameters.sm2VerifyMode = mode;
    result.parameters.sm2MatchedMode = selected?.mode ?? null;
    result.parameters.eHex = selected ? bytesToHex(selected.e) : null;
    if (selected?.mode === 'digest' || mode === 'digest') {
      result.parameters.sm2Id = null; result.parameters.sm2IdBytes = null;
      result.parameters.digest = 'provided-e';
      result.checks.contentDigest = resultCheck('not-performed', '直接使用给定 e；没有取得其对应原文或计算 ZA。');
    } else result.checks.contentDigest = resultCheck('computed', '原文候选已实际计算 SM3(ZA || 文件原字节)。');
    result.checks.signatureMath = resultCheck(record.verified ? 'passed' : 'failed', record.verified ? selected?.mode === 'digest' ? '签名与给定 e 及公钥匹配。' : '签名与文件原字节、所选公钥及参数匹配。' : '全部实际候选均未通过签名数学验证。');
    if (record.ambiguous) result.warnings.push('原文和给定 e 存在多个验签匹配，详见实际候选记录。');
  }
  function cmsStructure(bytes, strictProfile = true) {
    const { C } = foundations(), outer = C.materialParse(bytes);
    check(outer.tag === 48 && outer.children.length === 2 && [C.O.signed, '1.2.156.10197.6.1.4.2.2'].includes(C.oidValue(outer.children[0])), '只支持 CMS/PKCS#7 SignedData 或对应国密签名容器。');
    const body = outer.children[1]?.children?.[0], signers = body?.children?.at(-1), content = body?.children?.[2];
    check(body?.tag === 48 && signers?.tag === 49 && (!strictProfile || signers.children.length > 0) && content?.tag === 48, 'SignedData 缺少签名者集合或内容描述。');
    if (strictProfile) check(C.oidValue(content.children[0]) === C.O.data, '签名生成使用 CMS data 内容类型。');
    const certificates = (body.children.find(n => n.tag === 160)?.children || []).map(node => ({ node, info: C.describe(node.raw) })).filter(x => x.info.kind === 'certificate');
    const algorithms = signers.children.map(signer => {
      const parts = signer.children, sid = parts[1], algorithmIndex = parts[3]?.tag === 160 ? 4 : 3;
      check(signer.tag === 48 && sid && parts[2]?.tag === 48 && parts[algorithmIndex]?.tag === 48, 'CMS 签名者结构不完整。');
      const digest = C.oidValue(parts[2]?.children?.[0]), signature = C.oidValue(parts[algorithmIndex]?.children?.[0]);
      // Verification algorithms and signer identifiers are decided by the
      // actual native verifier. This structural preflight must not reject
      // common SM2, SHA-1, RSA-PSS, or subjectKeyIdentifier containers first.
      if (!strictProfile) return { digestOid: digest, signatureOid: signature };
      check(sid.tag === 48 && sid.children.length === 2, '当前 CMS 签名生成需要 issuerAndSerialNumber 签名者标识。');
      check(digest === '2.16.840.1.101.3.4.2.1' && ['1.2.840.113549.1.1.1', '1.2.840.113549.1.1.11', '1.2.840.10045.4.3.2'].includes(signature), '首批通用 CMS 仅支持 RSA/SHA-256 与 P-256 ECDSA/SHA-256；SM2 请选独立 SM2 分离签名。');
      const matching = certificates.filter(({ node }) => { const tbs = node.children[0].children, offset = tbs[0]?.tag === 160 ? 1 : 0;const issuerMatches = typeof scope.x509NamesEqual === 'function' ? scope.x509NamesEqual(tbs[offset + 2].raw, sid.children[0].raw) : equal(C.canonicalize(tbs[offset + 2].raw), C.canonicalize(sid.children[0].raw));return issuerMatches && equal(C.canonicalize(tbs[offset].raw), C.canonicalize(sid.children[1].raw)); });
      check(matching.length === 1, 'CMS 需要能唯一匹配签名者的内嵌证书。');
      const key = matching[0].info.algorithm;
      check(key.oid === C.O.rsa || key.oid === C.O.ec && key.curve === '1.2.840.10045.3.1.7', '首批 CMS 签名者证书须为 RSA 或 P-256 ECDSA。');
      return { digestOid: digest, signatureOid: signature, key: key.oid === C.O.rsa ? 'RSA' : 'ECDSA P-256' };
    });
    return { signers: signers.children.length, embedded: content.children.length > 1, algorithms };
  }
  async function native(payload, options) {
    if (options.learningContext) payload = { ...payload, learningTrace: true };
    const size = encoder.encode(JSON.stringify(payload)).length;
    check(size <= limits.requestBytes, '编码后完整请求超过 16 MiB 预算，未发送请求。');
    cancelled(options);
    step(options, '本地引擎请求范围', 'JSON_bytes = UTF8(JSON.stringify(request))', 'CMS / SM9 使用现有本地密码引擎。取消会中止本次请求并阻断旧结果发布，不会取消其他页面的任务。', [{ label: '完整请求字节数', text: String(size) }, { label: '命令', text: payload.command }]);
    cancelled(options); const response = await nativeCryptoEngineRequest(payload, 60000, { ...options.learningContext, task: null, signal: options.signal }); cancelled(options); return response;
  }
  async function cms(args, bytes, result, options, signing) {
    const { C } = foundations(), detached = args.profile === 'cms-detached';
    let observed=false;
    result.parameters = { container: 'CMS/PKCS#7 SignedData', detached, contentType: 'data', contentSource: detached ? 'external-file' : signing ? 'file-to-embedded' : 'embedded-container' };
    result.checks.certificateTime = resultCheck('not-reported', '未执行独立的当前证书有效期检查；原生 CMS 库会检查存在的 signingTime 是否位于签名证书有效期内，但不返回单独分项结果。');
    if (signing) {
      const certificate = await material(args.certificate, '签名证书'), privateKey = await material(args.privateKey, '签名私钥');
      check(C.describe(certificate).kind === 'certificate', 'CMS 签名需要单个 X.509 签名证书。');
      const pub = C.describe(C.publicKey(certificate)), algorithm = pub.algorithm;
      check(algorithm.oid === C.O.rsa || algorithm.oid === C.O.ec && algorithm.curve === '1.2.840.10045.3.1.7', '首批通用 CMS 签名支持 RSA、P-256 ECDSA 证书；SM2 请选独立 SM2 分离签名。');
      const normalized = C.toPkcs8(privateKey);
      result.parameters.digest = algorithm.curve === C.O.sm2 ? 'SM3' : 'SHA-256';
      result.parameters.signingKeyAlgorithm = algorithm.curve === C.O.sm2 ? 'SM2' : algorithm.oid === C.O.rsa ? 'RSA' : 'ECDSA P-256';
      const data = await native({ command: 'pkcs7Sign', input: cryptoEngineBase64(bytes), certificate: cryptoEngineBase64(certificate), privateKey: cryptoEngineBase64(normalized), detached }, options);
      observed=Array.isArray(data.learningSteps)&&data.learningSteps.length>0;
      const signature = cryptoEngineBytes(data.signature, 'CMS 签名'); check(signature.length <= limits.signatureBytes, '签名容器超过 9 MiB 输出预算。');
      const structure = cmsStructure(signature); check(structure.embedded !== detached, '引擎返回的 CMS 原文来源与所选模式不一致。');
      result.signatureBytes = signature; result.checks.structure = resultCheck('passed', `${structure.signers} 个签名者，${detached ? '分离' : '内嵌'} SignedData。`);
      if (scope.WorkspaceCmsMaterial?.inspect) {
        try { result.cmsInspection = scope.WorkspaceCmsMaterial.inspect(signature); }
        catch (error) { result.warnings.push(`完整签名文件已保留；逐项结构展示未完成：${error.message}`); }
      }
      result.checks.contentDigest = resultCheck('computed', '本地引擎以完整文件原字节计算 CMS 内容摘要。');
      result.checks.signatureMath = resultCheck('passed', '本地引擎完成签名，并验证所生成容器；这不是独立互操作或信任结论。');
    } else {
      const structure = cmsStructure(args.signatureBytes, false);
      result.parameters.signerAlgorithms = structure.algorithms;
      if (args.publicKey || args.certificate) result.warnings.push('CMS 验签使用容器内嵌且与签名者标识匹配的证书；外部公钥/证书不作为信任锚。');
      if (!detached && !structure.embedded && structure.signers) result.warnings.push('容器不含内嵌原文；本次只保留实际可执行的结构与签名检查，完整校验需要提供原文件并选择分离模式。');
      result.checks.structure = resultCheck('passed', `${structure.signers} 个签名者；${structure.embedded ? '容器含内嵌原文' : '容器不含内嵌原文'}。`);
      const payload = { command: 'pkcs7Verify', signature: cryptoEngineBase64(args.signatureBytes), detached };
      if (detached && bytes) payload.input = cryptoEngineBase64(bytes);
      if (!structure.signers || !structure.embedded && (!detached || bytes === null)) payload.parameterSet = 'inspect';
      const data = await native(payload, options); result.verified = data.verified === true;
      // Store one complete inspection. Do not duplicate content or certificate
      // DER in each signer row; the UI follows certificateIndex and content.
      if (data.parsed === true && Array.isArray(data.signerDetails) && Array.isArray(data.certificates)) {
        result.cmsInspection = { ...data }; delete result.cmsInspection.learningSteps;
      }
      observed=Array.isArray(data.learningSteps)&&data.learningSteps.length>0;
      result.checks.signatureMath = resultCheck(result.verified ? 'passed' : 'not-reported', result.verified ? `本地引擎验证 ${data.signers || structure.signers} 个签名者的密码学签名。` : `CMS 整体校验未通过；引擎未单独报告数学验签是否执行：${String(data.detail || '摘要、签名或 signingTime 检查失败。')}`);
      result.checks.contentDigest = resultCheck(result.verified ? 'passed' : 'not-reported', result.verified ? 'CMS 内容摘要与签名覆盖内容一致。' : '引擎只返回整体失败，未单独返回内容摘要比较结果。');
      if (result.cmsInspection) {
        const aggregate = (key, label) => {
          const values = data.signerDetails.map(item => item[key]);
          if (!values.length) return resultCheck('not-applicable', '该容器没有签名者，未执行签名验证。');
          const passed = values.filter(item => item?.status === 'valid').length;
          const failed = values.some(item => item?.status === 'invalid');
          return resultCheck(failed ? 'failed' : passed === values.length ? 'passed' : 'not-reported', `${label}：${passed}/${values.length} 项通过；缺材料、未执行和不支持均单独保留在签名者表格中。`);
        };
        result.checks.signatureMath = aggregate('mathematicalSignature', '数学验签');
        result.checks.contentDigest = aggregate('digest', '内容摘要');
        result.checks.certificateTime = resultCheck('not-reported', '逐签名者 signingTime 检查见表格；未独立检查证书当前有效期。');
      }
      if (result.verified && !detached) {
        check(typeof data.content === 'string', '引擎未返回已验证内嵌原文。');
        const content = data.content === '' ? new Uint8Array() : cryptoEngineBytes(data.content, '已验证内嵌原文');
        check(content.length <= limits.fileBytes, '内嵌原文超过 8 MiB 预算。');
        if (bytes && !equal(bytes, content)) {
          result.verified = false; result.checks.contentDigest = resultCheck('failed', '容器签名数学验证通过，但内嵌原文与另选外部文件不同。');
          if (result.cmsInspection) result.cmsInspection = { ...result.cmsInspection, verified: false, contentSelection: { status: 'invalid', detail: '完整原文件与容器内嵌原文逐字节比较不一致；容器自身的数学验签结果另列。' } };
        }
        else result.verifiedContent = content;
      }
    }
    step(options, signing ? 'CMS 文件签名封装' : 'CMS 文件签名验证', 'messageDigest = H(M)；signature = Sign(signedAttrs)（存在签名属性时）', `使用容器实际签名者和内容来源。${observed?'本次已返回原生观察步骤，已取得的摘要、签名属性与编码以这些步骤为准；未返回或超过预算的内部量不补造。':'本次引擎未返回内部观察步骤，未虚构摘要、随机数或其他中间量。'}当前证书有效期、用途、链与信任未独立检查。`, [{ label: '内容来源', text: result.parameters.contentSource }, { label: '签名容器字节数', text: String((result.signatureBytes || args.signatureBytes).length) }, { label: '密码学结果', text: result.checks.signatureMath.detail }]);
    cancelled(options); return result;
  }
  async function sm9Material(value, label) {
    let text = typeof value === 'string' ? value.trim() : null;
    if (value instanceof Uint8Array && value[0] === 45) text = new TextDecoder('utf-8', { fatal: true }).decode(value).trim();
    if (text?.startsWith('-----BEGIN ')) {
      check(encoder.encode(text).length <= limits.materialBytes * 4, `${label}文本过大。`);
      const match = /^-----BEGIN ([A-Z0-9][A-Z0-9 #/-]*)-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END \1-----$/.exec(text);
      check(match, `${label}需要完整、单一的 PEM 装甲。`);
      const bytes = foundations().C.unbase64(match[2]);
      check(bytes.length > 0 && bytes.length <= limits.materialBytes, `${label}容量无效。`);
      return new Uint8Array(bytes);
    }
    return material(value, label);
  }
  async function sm9(args, bytes, result, options, signing) {
    check(typeof args.sm9Identity === 'string' && encoder.encode(args.sm9Identity).length > 0 && encoder.encode(args.sm9Identity).length <= 8191, 'SM9 须明确填写 1 至 8191 字节的 UTF-8 用户标识；未猜测标识。');
    check(!args.certificate, 'SM9 使用签名主公钥与用户标识；证书不能替代签名主公钥。');
    if (signing) check((args.signatureEncoding ?? 'der') === 'der', 'SM9 签名生成使用 ASN.1 DER 编码。');
    const identity = encoder.encode(args.sm9Identity), master = await sm9Material(args.publicKey, 'SM9 签名主公钥');
    let user,observed=false,h2Observed=false;
    const observation=data=>{const steps=Array.isArray(data.learningSteps)?data.learningSteps:[];observed=observed||steps.length>0;h2Observed=h2Observed||steps.some(item=>/H2/.test(item.title||''));};
    try {
      if (typeof sm9AssertPurpose === 'function') sm9AssertPurpose(master, ['signMasterPublic'], 'SM9 签名主公钥');
      result.parameters = { algorithm: 'SM9', signatureEncoding: 'der', sm9Identity: args.sm9Identity, sm9IdentityBytes: new Uint8Array(identity), hid: 1, contentSource: 'complete-original-file', engine: 'local-native' };
      const input = cryptoEngineBase64(bytes), publicArgs = { masterPublic: cryptoEngineBase64(master), identity: cryptoEngineBase64(identity), input, messageConfirmed: true };
      if (signing) {
        user = await sm9Material(args.privateKey, 'SM9 用户签名私钥');
        if (typeof sm9AssertPurpose === 'function') sm9AssertPurpose(user, ['userSignPrivate'], 'SM9 用户签名私钥');
        const data = await native({ command: 'sm9Sign', userPrivate: cryptoEngineBase64(user), input, messageConfirmed: true }, options);
        observation(data);
        const signature = cryptoEngineBytes(data.signature, 'SM9 文件签名');
        check(signature.length > 0 && signature.length <= limits.signatureBytes, 'SM9 引擎返回签名长度无效。');
        const binding = await native({ command: 'sm9Verify', ...publicArgs, signature: cryptoEngineBase64(signature) }, options);
        observation(binding);
        check(binding.verified === true, 'SM9 用户签名私钥与所填主公钥或用户标识不匹配；未发布签名。');
        result.signatureBytes = new Uint8Array(signature);
        result.checks.signatureMath = resultCheck('computed', '真实本地引擎已签名，并核对私钥与所填主公钥、标识相符；此内部检查不作为独立互操作验收。');
      } else {
        const data = await native({ command: 'sm9Verify', ...publicArgs, signature: cryptoEngineBase64(args.signatureBytes) }, options);
        observation(data);
        check(typeof data.verified === 'boolean', 'SM9 引擎未返回明确的验签结果。');
        // The selected DER/raw tab does not alter supplied signature bytes.
        // The actual native envelope records what was verified, retaining
        // compatibility with older engines which returned only the boolean.
        const nativeFormat = data.signatureFormat;
        let format = nativeFormat === 'asn1-der' ? 'der' : ['h-point', 'h-xy', 'h-compressed-point'].includes(nativeFormat) ? nativeFormat : null;
        if (!format) {
          let parts;
          try { parts = foundations().C.materialParse(args.signatureBytes); } catch { /* Native already produced the outcome. */ }
          format = parts?.tag === 48 && parts.children?.length === 2 && parts.children[0].tag === 4 && parts.children[1].tag === 3 ? 'der' : args.signatureBytes.length === 96 ? 'h-xy' : args.signatureBytes.length === 97 ? 'h-point' : args.signatureBytes.length === 65 && [2, 3].includes(args.signatureBytes[32]) ? 'h-compressed-point' : 'der';
        }
        result.parameters.signatureFormat = format;
        result.parameters.signatureEncoding = format === 'der' ? 'der' : 'raw';
        result.verified = data.verified;
        result.checks.signatureMath = resultCheck(result.verified ? 'passed' : 'failed', result.verified ? 'SM9 签名与完整原文件、签名主公钥及用户标识匹配。' : 'SM9 签名与原文件、主公钥或用户标识不匹配。');
      }
      result.checks.structure = resultCheck(signing || result.verified ? 'passed' : 'not-reported', signing || result.verified ? '本地 SM9 引擎接受此签名和密钥编码。' : '引擎返回验签失败，不能据此单独判断结构或数学原因。');
      result.checks.contentDigest = resultCheck('not-reported', `完整文件原字节直接交给 SM9 本地引擎；未在前端预摘要后冒充原文。${h2Observed?'本次已返回实际 H2 展开与约简步骤；H2 是签名计算的一部分，不等于另做的文件摘要一致性检查。':'本次未返回实际 H2 内部值，未作推算。'}`);
      step(options, signing ? 'SM9 文件签名' : 'SM9 文件验签', signing ? 'h=H2(M||g^r,N)；S=[r−h]ds' : 'w=e(S,P)·g^h；核对H2(M||w,N)=h', `真实本地引擎处理完整原字节；${observed?'本次已返回原生观察步骤，实际随机数、H2 与配对等量以已记录的具体步骤为准，未取得或超过预算的内部量不补造。':'本次只取得签名或验签结论，内部步骤未返回。'}不重算随机数或配对。主公钥、用户标识的信任来源仍需另行确认。`, [{ label: '原文字节数', text: String(bytes.length) }, { label: '用户标识原字节', bytes: identity }, { label: '签名', bytes: result.signatureBytes || args.signatureBytes }, { label: '结果', text: result.checks.signatureMath.detail }]);
      cancelled(options); return result;
    } finally { user?.fill(0); }
  }
  async function execute(args, options, signing) {
    args = { ...args };
    for (const name of ['privateKey', 'publicKey', 'certificate', 'signatureBytes']) if (args[name] instanceof Uint8Array) {
      check(args[name].length <= (name === 'signatureBytes' ? limits.signatureBytes : limits.materialBytes * 4), `${name}材料超过容量预算。`);
      args[name] = new Uint8Array(args[name]);
    }
    const config = settings(args, options), result = baseResult(args, options);
    let opened, normalizedPrivate;
    try {
    if (args.profile !== 'sm9') {
      const materials = {};
      for (const name of ['privateKey', 'publicKey', 'certificate']) if (args[name] != null && args[name] !== '' && (name !== 'privateKey' || signing) && (signing || !args.profile.startsWith('cms-'))) {
        const normalized = await normalizeMaterial(args[name], name, args.profile, options); cancelled(options);
        args[name] = normalized.bytes; materials[name] = normalized.metadata;
        if (name === 'privateKey') normalizedPrivate = normalized.bytes;
      }
      result.materialNormalization = { version: 1, materials };
    }
    if (signing && args.profile !== 'sm9') {
      opened = await signingMaterial(args, options); cancelled(options);
      args.privateKey = opened.der;
      if (!args.certificate && opened.certificate) args.certificate = opened.certificate;
      result.keyMaterial = opened.metadata;
      step(options, '读取签名私钥材料', '容器解封 → 实际私钥 → 原签名算法', '复用现有容器解封与密钥解析；口令、解封私钥不写入结果。PFX须先通过实际MAC，证书匹配不等于证书链可信。', [{ label: '材料类型', text: opened.metadata.format }, { label: '容器完整性', text: opened.metadata.integrity || '未使用容器完整性校验' }]);
    }
    const cmsProfile = args.profile.startsWith('cms-');
    if (!signing) { check(args.signatureBytes instanceof Uint8Array && args.signatureBytes.length > 0 && args.signatureBytes.length <= limits.signatureBytes, '请提供 1 字节至 9 MiB 的签名材料。'); args = { ...args, signatureBytes: new Uint8Array(args.signatureBytes) }; }
    const ecProfile = args.profile === 'sm2' || args.profile === 'ecdsa';
    const bytes = ecProfile || !signing && cmsProfile && args.file == null ? null : await readFile(args.file, options);
    if (args.profile === 'sm9') return sm9(args, bytes, result, options, signing);
    if (cmsProfile) return await cms(args, bytes, result, options, signing);
    if (args.profile === 'sm2' || args.profile === 'ecdsa') {
      const sm2 = args.profile === 'sm2', key = await ecKey(signing ? args.privateKey : await publicMaterial(args), signing, sm2); cancelled(options);
      result.parameters = { algorithm: sm2 ? 'SM2' : 'ECDSA', curve: sm2 ? 'SM2P256V1' : 'P-256', digest: sm2 ? 'SM3' : 'SHA-256', signatureEncoding: config.encoding, ...(sm2 ? { sm2Id: config.sm2Id, sm2IdBytes: new Uint8Array(config.idBytes) } : {}) };
      if (signing) {
        const digest = await ecDigest(args.file, key, sm2, config, options);
        result.checks.contentDigest = resultCheck('computed', sm2 ? '已计算 SM3(ZA || 文件原字节)。' : '已计算 SHA-256(文件原字节)。');
        if (args.publicKey || args.certificate) { const supplied = await ecKey(await publicMaterial(args), false, sm2); check(key.point.x === supplied.point.x && key.point.y === supplied.point.y, '所填公钥或证书与签名私钥不匹配。'); cancelled(options); }
        cancelled(options);const signature = sm2 ? await sm2SignDigest(digest, key.d, key.curve, options.learningContext) : ecdsaSignDigest(digest, key.d, key.curve, options.learningContext); cancelled(options);
        result.signatureBytes = config.encoding === 'raw' ? encodeSignatureRaw(signature, key.curve) : encodeSignatureDer(signature);
        result.publicKeyBytes = hexToBytes(pointToUncompressed(key.point, key.curve));
        result.checks.structure = resultCheck('passed', config.encoding === 'raw' ? '64 字节 r||s，每个整数固定 32 字节。' : 'DER SEQUENCE(INTEGER r, INTEGER s)。');
        result.checks.signatureMath = resultCheck('computed', '已使用现有签名原语生成签名；未将内部往返当作独立验收。');
        step(options, '产生文件签名值', sm2 ? 'r=(e+x([k]G)) mod n；s=(1+d)⁻¹(k-rd) mod n' : 'r=x([k]G) mod n；s=k⁻¹(e+rd) mod n', '复用现有签名原语；以下 k、r、s 为本次实际返回值，没有重新生成随机数。整数以十六进制显示。', [{ label: '摘要 e', bytes: digest }, { label: '本次 k', text: signature.k.toString(16) }, { label: 'r', text: signature.r.toString(16) }, { label: 's', text: signature.s.toString(16) }, { label: '签名编码', bytes: result.signatureBytes }]);
      } else {
        let signature;
        try { signature = parseSignatureMaterialWithFormat(bytesToHex(args.signatureBytes), '十六进制', key.curve, config.encoding); }
        catch (error) { result.verified = false; result.checks.structure = resultCheck('failed', error.message); return result; }
        result.checks.structure = resultCheck('passed', '签名编码及 r/s 范围有效。');
        if (sm2) { await verifySm2File(args, key, signature, config, result, options); cancelled(options); return result; }
        const digest = await ecDigest(args.file, key, false, config, options);
        result.checks.contentDigest = resultCheck('computed', '已计算 SHA-256(文件原字节)。');
        result.verified = ecdsaVerifyDigest(digest, signature, key.point, key.curve, options.learningContext); cancelled(options);
        result.checks.signatureMath = resultCheck(result.verified ? 'passed' : 'failed', result.verified ? '签名与文件原字节、所选公钥及参数匹配。' : '签名与文件、公钥或参数不匹配。');
        step(options, '文件签名数学验证', sm2 ? 't=(r+s) mod n；R=[s]G+[t]Q；比较(e+xR) mod n与r' : 'w=s⁻¹ mod n；R=[ew]G+[rw]Q；比较xR mod n与r', '结果来自现有验签原语；未把摘要一致或结构可解析当作签名可信。', [{ label: '摘要 e', bytes: digest }, { label: 'r', text: signature.r.toString(16) }, { label: 's', text: signature.s.toString(16) }, { label: '验证结果', text: String(result.verified) }]);
      }
    } else {
      const key = await rsaKey(signing ? args.privateKey : await publicMaterial(args), signing, args.profile); cancelled(options);
      result.parameters = { algorithm: key.params.name, digest: 'SHA-256', modulusBits: key.key.algorithm.modulusLength, ...(args.profile === 'rsa-pss' ? { saltLength: 32, mgfDigest: 'SHA-256' } : {}), signatureEncoding: 'raw' };
      if (signing && (args.publicKey || args.certificate)) { const supplied = await rsaKey(await publicMaterial(args), false, args.profile); check(key.jwk.n === supplied.jwk.n && key.jwk.e === supplied.jwk.e, '所填公钥或证书与 RSA 私钥不匹配。'); cancelled(options); }
      if (!signing && args.signatureBytes.length !== Math.ceil(key.key.algorithm.modulusLength / 8)) { result.verified = false; result.checks.structure = resultCheck('failed', 'RSA 签名长度与公钥模数宽度不一致。'); return result; }
      const observed = Boolean(options.learningContext);
      if (observed) {
        check(scope.WorkspaceRsaExecution?.sign && scope.WorkspaceRsaExecution?.verify, '本次RSA真实执行观察模块未加载，未改用另一遍计算填充学习记录。');
        const request = { key: key.key, input: bytes, hash: 'SHA-256', ...key.params, ...(signing ? {} : { signature: args.signatureBytes }) };
        const hooks = { checkCancelled: () => cancelled(options), yield: () => scope.WorkspaceFileBytes.yield(options.signal), step: entry => step(options, entry.title, entry.formula, entry.principle, entry.values || []) };
        if (signing) result.signatureBytes = await scope.WorkspaceRsaExecution.sign(request, hooks);
        else result.verified = await scope.WorkspaceRsaExecution.verify(request, hooks);
      } else if (signing) result.signatureBytes = new Uint8Array(await crypto.subtle.sign(key.params, key.key, bytes));
      else result.verified = await crypto.subtle.verify(key.params, key.key, args.signatureBytes, bytes);
      cancelled(options);
      result.checks.structure = resultCheck('passed', '已导入有效 RSA 密钥；签名按固定宽度模数整数解释。');
      result.checks.contentDigest = resultCheck(observed ? 'computed' : 'not-reported', observed ? '本次实际标准签验路径以完整原文件计算SHA-256；实际摘要和编码见本次步骤。' : '完整文件原字节直接进入 WebCrypto；内部 SHA-256 由 WebCrypto 执行，未返回其实际中间量。');
      result.checks.signatureMath = resultCheck(signing ? 'computed' : result.verified ? 'passed' : 'failed', signing ? '实际标准RSA签名路径已返回文件签名。' : result.verified ? '签名与文件原字节、公钥和参数匹配。' : '签名与文件、公钥或参数不匹配。');
      step(options, signing ? 'RSA 文件签名' : 'RSA 文件验签', 'mHash=SHA-256(M)；EM=EMSA(mHash)；s=EM^d mod n / EM=s^e mod n', observed ? 'M直接使用完整文件原字节；内部摘要、编码及PSS salt来自本次真正返回结果的实际签验，不重复运算生成展示值。' : 'M 直接使用原文件字节，未把预计算摘要当作原文。WebCrypto 未返回内部编码块、摘要或 PSS salt，未虚构其数值。', [{ label: '原文字节数', text: String(bytes.length) }, { label: '参数', text: JSON.stringify(result.parameters) }, { label: '签名字节', bytes: result.signatureBytes || args.signatureBytes }, { label: '结果', text: result.checks.signatureMath.detail }]);
    }
    cancelled(options); return result;
    } finally { opened?.der.fill(0); normalizedPrivate?.fill(0); }
  }
  scope.WorkspaceFileSignatureCore = Object.freeze({ version: 1, limits, profiles, sign: (args, options = {}) => execute(args, options, true), verify: (args, options = {}) => execute(args, options, false) });
})();
