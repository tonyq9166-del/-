/* File adapter for the existing native SM2 AuthEnvelopedData 2026 profile.
 * No content cipher or key wrapping is implemented here. OCTENC stays separate.
 * The 8 MiB content bound includes Base64/JSON headroom under the Web bridge's
 * default 16 MiB request limit as well as the desktop/native channel limits.
 */
((scope) => {
  'use strict';
  const PROFILE = 'sm2-auth-2026';
  const limits = Object.freeze({ fileBytes: 8 * 1048576, envelopeBytes: 8 * 1048576 + 131072, materialBytes: 131072, certificateBytes: 65536, requestBytes: 16 * 1048576 });
  const OID = Object.freeze({ envelope: '1.2.156.10197.6.1.4.2.11', data: '1.2.156.10197.6.1.4.2.1', gcm: '1.2.156.10197.1.104.10', ccm: '1.2.156.10197.1.104.11' });
  const enc = new TextEncoder();
  const fail = (message, fieldId) => Object.assign(Error(message), { fieldId });
  function check(ok, message, fieldId) { if (!ok) throw fail(message, fieldId); }
  function active(options) { if (options.signal?.aborted) throw new DOMException('文件信封操作已取消，未发布输出文件。', 'AbortError'); }
  function passive(callback, value) { try { callback?.(value); } catch { /* Observers cannot change authentication or bytes. */ } }
  function foundations() {
    const C = scope.WorkspaceCertificateConversion, F = scope.WorkspaceFileBytes;
    check(C?.importData && C?.parse && F?.read, '文件或证书解析模块未加载，未使用替代实现。');
    check(typeof scope.nativeCryptoEngineRequest === 'function', '本地密码引擎入口未加载，未使用替代算法。');
    return { C, F };
  }
  function filename(value) {
    const base = String(value || '').split(/[\\/]/).pop().replace(/[\x00-\x1f\x7f<>:"|?*]/g, '_').replace(/[. ]+$/g, '').slice(0, 180);
    return base && !/^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(base) ? base : 'file';
  }
  function material(value, label) {
    if (value instanceof Blob) { check(value.size > 0 && value.size <= limits.materialBytes, `${label}须为不超过128 KiB的完整材料。`, label); return value; }
    if (typeof value === 'string') { check(value.length > 0 && enc.encode(value).length <= limits.materialBytes, `${label}文本为空或超过128 KiB。`, label); return value; }
    check(value instanceof Uint8Array && value.buffer instanceof ArrayBuffer, `${label}需要文件、文本或有效字节。`, label);
    let owned; try { owned = Uint8Array.prototype.slice.call(value); } catch { throw fail(`${label}数据视图已失效。`, label); }
    check(owned.length > 0 && owned.length <= limits.materialBytes, `${label}为空或超过128 KiB。`, label); return owned;
  }
  function capture(request, options, opening, F) {
    check(request && typeof request === 'object' && !Array.isArray(request), '缺少文件信封参数。');
    check(options && typeof options === 'object' && !Array.isArray(options), '文件信封选项无效。');
    const q = Object.fromEntries(['file', 'certificateFormat', 'privateKeyFormat', 'password', 'mode'].map(name => [name, request[name]]));
    F.file(q.file, { maxBytes: opening ? limits.envelopeBytes : limits.fileBytes, label: opening ? '完整DER信封文件' : '原文件' });
    q.name = filename(q.file.name);
    q.certificateFormat ??= 'auto'; q.privateKeyFormat ??= 'auto';
    for (const name of ['certificateFormat', ...(opening ? ['privateKeyFormat'] : [])]) check(['auto', 'der', 'pem', 'hex', 'base64'].includes(q[name]), '材料格式须为自动PEM/DER或明确的PEM、DER、Hex、Base64。', name);
    if (!opening) { q.mode ??= 'GCM'; check(['GCM', 'CCM'].includes(q.mode), '文件标准信封仅支持SM2+SM4-GCM或SM2+SM4-CCM。', 'mode'); }
    else { q.mode = null; q.password ??= ''; check(typeof q.password === 'string' && enc.encode(q.password).length <= 4096, '私钥口令须为不超过4096字节的文本。', 'password'); }
    q.certificate = material(request.certificate, 'certificate');
    try { if (opening) q.privateKey = material(request.privateKey, 'privateKey'); }
    catch (error) { if (q.certificate instanceof Uint8Array) q.certificate.fill(0); throw error; }
    q.sources = { file: F.source(q.file), certificate: request.certificate instanceof Blob ? F.source(request.certificate) : { kind: typeof request.certificate === 'string' ? 'text' : 'bytes' }, ...(opening ? { privateKey: request.privateKey instanceof Blob ? F.source(request.privateKey) : { kind: typeof request.privateKey === 'string' ? 'text' : 'bytes' } } : {}) };
    return q;
  }
  function copyStep(entry) { return { ...entry, values: entry.values.map(item => item.bytes instanceof Uint8Array ? { ...item, bytes: new Uint8Array(item.bytes) } : { ...item }) }; }
  function observer(options) {
    const steps = [];
    return { steps, step(entry) { const own = copyStep(entry); steps.push(own); passive(options.onStep, copyStep(own)); }, progress(phase, completed, total, percent) { active(options); passive(options.onProgress, { phase, completed, total, percent }); active(options); } };
  }
  async function readFile(file, options, F, progress) {
    const result = new Uint8Array(file.size);
    try {
      for (let at = 0; at < file.size; at += F.CHUNK_BYTES) {
        const length = Math.min(F.CHUNK_BYTES, file.size - at), bytes = await F.read(file, at, length, options);
        try { result.set(bytes, at); } finally { bytes.fill(0); }
        progress?.(at + length); await F.yield(options.signal);
      }
      active(options); return result;
    } catch (error) { result.fill(0); throw error; }
  }
  async function readMaterial(input, options, F) { return input instanceof Blob ? readFile(input, options, F) : input; }
  function decodeResponse(text, maximum, label, C) {
    check(typeof text === 'string' && text.length <= 4 * Math.ceil(maximum / 3) && text.length % 4 === 0 && /^[A-Za-z0-9+/]*={0,2}$/.test(text), `本地引擎未返回完整的${label}Base64数据。`);
    const bytes = text === '' ? new Uint8Array() : C.unbase64(text);
    if (bytes.length > maximum || C.base64(bytes) !== text) { bytes.fill(0); throw fail(`本地引擎${label}超过预算或Base64非规范，未采用结果。`); }
    return bytes;
  }
  function inspect(bytes, C) {
    check(bytes.length > 0 && bytes.length <= limits.envelopeBytes, '信封为空或超过8 MiB消息及容器预算。', 'file');
    const root = C.parse(bytes), nodes = [root];
    for (let index = 0; index < nodes.length; index++) {
      check(nodes.length <= 1024 && !nodes[index].indefinite && !nodes[index].compatibility.length, '文件信封仅接受规范DER，未重写认证覆盖的原字节。', 'file');
      nodes.push(...nodes[index].children);
    }
    const seq = (node, length) => node?.tag === 48 && (length === undefined || node.children.length === length);
    check(seq(root, 2) && C.oidValue(root.children[0]) === OID.envelope && root.children[1].tag === 160 && root.children[1].children.length === 1, '不是本入口支持的SM2鉴别数字信封（2026）DER。', 'file');
    const body = root.children[1].children[0], children = body.children;
    check(seq(body) && C.number(children[0]) === 1 && children[1]?.tag === 49 && children[1].children.length >= 1 && children[1].children.length <= 64, '信封版本或收件人集合无效。', 'file');
    const content = children[2];
    check(seq(content) && C.oidValue(content.children[0]) === OID.data && seq(content.children[1], 2), '信封内容类型或算法参数无效。', 'file');
    const algorithm = content.children[1].children, algorithmOid = C.oidValue(algorithm[0]), parameters = algorithm[1];
    check([OID.gcm, OID.ccm].includes(algorithmOid) && seq(parameters, 2) && parameters.children[0].tag === 4, '信封不是受支持的SM4-GCM/CCM配置。', 'file');
    const nonce = parameters.children[0].value, tagBytes = C.number(parameters.children[1]);
    const ciphertext = content.children.find(node => node.tag === 128);
    check(content.children.slice(2).every(node => [128, 129, 130].includes(node.tag)) && content.children.filter(node => node.tag === 128).length <= 1, '信封密文或可选字段重复/无效。', 'file');
    let at = 3; if (children[at]?.tag === 160) at++;
    const tag = children[at++]; if (children[at]?.tag === 161) at++;
    check(at === children.length && tag?.tag === 4 && tag.value.length === tagBytes && nonce.length > 0 && nonce.length <= 65536 && tagBytes >= 4 && tagBytes <= 16, '信封鉴别码或Nonce结构不完整。', 'file');
    const contentBytes = ciphertext?.value.length || 0;
    check(contentBytes <= limits.fileBytes, '信封消息超过8 MiB上限，未截断解密。', 'file');
    return { format: PROFILE, container: 'SM2鉴别数字信封（GB/T 35275-2026）', algorithm: 'SM2 + SM4', mode: algorithmOid === OID.gcm ? 'GCM' : 'CCM', keyMode: 'certificate', containerOid: OID.envelope, contentAlgorithmOid: algorithmOid, recipients: children[1].children.length, nonceHex: C.hex(nonce), tagHex: C.hex(tag.value), tagBytes, contentBytes };
  }
  // Restored records are historical evidence, not a new authentication result.
  // This checks the complete record contract without reading/recalculating files.
  function validateResult(r) {
    const keys = (value, expected, label) => check(value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === expected.length && expected.every(key => Object.hasOwn(value, key)), `${label}字段不完整或含未知字段。`);
    const text = (value, maximum = 4096) => typeof value === 'string' && value.length <= maximum;
    const integer = (value, maximum) => Number.isSafeInteger(value) && value >= 0 && value <= maximum;
    keys(r, ['version', 'profile', 'output', 'name', 'parameters', 'checks', 'sources', 'coverage', 'steps', 'omittedSteps', 'inputBytes', 'outputBytes', 'tagHex', 'authenticated', 'authentication'], '信封结果');
    check(r.version === 1 && r.profile === PROFILE && ['created', 'verified'].includes(r.authentication), '信封结果版本、类型或状态无效。');
    const opening = r.authentication === 'verified';
    check(r.authenticated === opening && r.output instanceof Blob && r.output.type === 'application/octet-stream' && r.output.size === r.outputBytes && integer(r.outputBytes, opening ? limits.fileBytes : limits.envelopeBytes) && integer(r.inputBytes, opening ? limits.envelopeBytes : limits.fileBytes), '信封结果附件、长度或认证状态不一致。');
    const suffix = opening ? '.decrypted' : '.sm2env';
    check(text(r.name, 200) && r.name.endsWith(suffix) && filename(r.name.slice(0, -suffix.length)) === r.name.slice(0, -suffix.length), '信封输出文件名无效。');
    const p = r.parameters;
    keys(p, ['format', 'container', 'algorithm', 'mode', 'keyMode', 'containerOid', 'contentAlgorithmOid', 'recipients', 'nonceHex', 'tagHex', 'tagBytes', 'contentBytes', 'originalBytes'], '信封参数');
    check(p.format === PROFILE && p.container === 'SM2鉴别数字信封（GB/T 35275-2026）' && p.algorithm === 'SM2 + SM4' && ['GCM', 'CCM'].includes(p.mode) && p.keyMode === 'certificate' && p.containerOid === OID.envelope && p.contentAlgorithmOid === (p.mode === 'GCM' ? OID.gcm : OID.ccm) && integer(p.recipients, 64) && p.recipients > 0, '信封算法、容器或收件人数无效。');
    check(text(p.nonceHex, 131072) && p.nonceHex.length > 0 && p.nonceHex.length % 2 === 0 && /^[0-9a-f]+$/.test(p.nonceHex) && integer(p.tagBytes, 16) && p.tagBytes >= 4 && text(p.tagHex, 32) && p.tagHex.length === p.tagBytes * 2 && /^[0-9a-f]+$/.test(p.tagHex) && r.tagHex === p.tagHex, '信封Nonce或Tag记录无效。');
    const nonceBytes = p.nonceHex.length / 2;
    check(p.mode === 'GCM' ? (nonceBytes === 12 ? p.tagBytes >= 12 : p.tagBytes === 16) : nonceBytes >= 7 && nonceBytes <= 13 && [4, 6, 8, 10, 12, 14, 16].includes(p.tagBytes), '信封Nonce/Tag组合不在现有引擎支持范围。');
    check(integer(p.contentBytes, limits.fileBytes) && p.originalBytes === p.contentBytes && p.contentBytes === (opening ? r.outputBytes : r.inputBytes), '信封原文长度不一致。');
    const envelopeBytes = opening ? r.inputBytes : r.outputBytes;
    check(envelopeBytes > p.contentBytes && envelopeBytes <= p.contentBytes + 131072, '信封容器与消息长度不一致。');
    keys(r.coverage, ['start', 'endExclusive', 'bytes', 'complete'], '信封输入范围');
    check(r.coverage.start === 0 && r.coverage.endExclusive === r.inputBytes && r.coverage.bytes === r.inputBytes && r.coverage.complete === true, '信封输入不是完整原文件范围。');
    keys(r.sources, opening ? ['file', 'certificate', 'privateKey'] : ['file', 'certificate'], '信封来源');
    const meta = (value, maximum) => {
      keys(value, ['name', 'size', 'type', 'lastModified'], '信封来源文件');
      check(text(value.name) && text(value.type, 1024) && integer(value.size, maximum) && (value.lastModified === null || Number.isSafeInteger(value.lastModified)), '信封来源文件属性无效。');
    };
    meta(r.sources.file, opening ? limits.envelopeBytes : limits.fileBytes);
    check(r.sources.file.size === r.inputBytes, '信封来源文件大小与完整输入不一致。');
    for (const name of ['certificate', ...(opening ? ['privateKey'] : [])]) {
      const source = r.sources[name];
      if (source?.kind !== undefined) { keys(source, ['kind'], '信封材料来源'); check(['text', 'bytes'].includes(source.kind), '信封材料来源类型无效。'); }
      else { meta(source, limits.materialBytes); check(source.size > 0, '信封材料来源不能为空。'); }
    }
    const statuses = { structure: 'passed', contentAuthentication: opening ? 'passed' : 'created', keyMatch: opening ? 'passed' : 'not-performed', signatureMath: 'not-performed', certificateTime: 'not-performed', certificateUsage: 'not-performed', chain: 'not-performed', trust: 'not-performed' };
    keys(r.checks, Object.keys(statuses), '信封分项结果');
    for (const [name, status] of Object.entries(statuses)) { keys(r.checks[name], ['status', 'detail'], '信封分项'); check(r.checks[name].status === status && text(r.checks[name].detail, 2000), '信封认证、签名或信任分项不一致。'); }
    check(Array.isArray(r.steps) && r.steps.length >= 4 && r.steps.length <= 16 && r.omittedSteps === 0, '信封学习步骤数量无效。');
    let cost = 0;
    for (const step of r.steps) {
      keys(step, ['title', 'formula', 'principle', 'values'], '信封学习步骤');
      check(text(step.title, 200) && text(step.formula) && text(step.principle) && Array.isArray(step.values) && step.values.length <= 16, '信封学习步骤格式无效。');
      cost += step.title.length + step.formula.length + step.principle.length;
      for (const item of step.values) {
        const binary = item?.bytes instanceof Uint8Array;
        keys(item, binary ? ['label', 'bytes'] : ['label', 'text'], '信封学习数据');
        check(text(item.label, 200) && (binary ? item.bytes.length <= 65536 : text(item.text, 131072)), '信封学习数据无效。');
        cost += item.label.length + (binary ? item.bytes.length * 2 : item.text.length);
      }
    }
    check(cost <= 2 * 1048576, '信封学习记录超过预算。'); return true;
  }
  async function execute(request, options = {}, opening) {
    active(options); const { C, F } = foundations(), q = capture(request, options, opening, F), o = observer(options);
    let certificateSource, keySource, certificate, privateKey, input, transformed;
    try {
      certificateSource = await readMaterial(q.certificate, options, F); active(options);
      const certificates = C.importData(certificateSource, q.certificateFormat);
      check(certificates.length === 1 && certificates[0].kind === 'certificate', '请选择恰好一张接收者X.509证书，不猜测证书链中的接收者。', 'certificate');
      certificate = certificates[0].der;
      check(certificate.length <= limits.certificateBytes && certificates[0].algorithm?.curve === C.O.sm2, '接收者证书须使用SM2公钥，DER不超过64 KiB。', 'certificate');
      o.step({ title: '读取接收者证书', formula: 'recipient = X509.certificate(SM2 public key)', principle: '证书只用于接收者匹配与SM2密钥封装；结构可解析不表示证书身份、用途、有效期、链或信任已验证。', values: [{ label: '证书DER字节数', text: String(certificate.length) }, { label: '证书DER（本次原始签名对象）', bytes: certificate }] });
      if (opening) {
        const P = scope.WorkspacePrivateKeyProtection;
        check(P?.convert, '现有私钥解析/口令解封模块未加载。', 'privateKey');
        keySource = await readMaterial(q.privateKey, options, F); active(options);
        const converted = await P.convert({ source: keySource, inputFormat: q.privateKeyFormat, sourcePassword: q.password, target: 'pkcs8', outputFormat: 'der', expectedCertificate: certificate, expectedFormat: 'der' }, undefined, { cancelled: () => options.signal?.aborted === true });
        const result = converted?.files;
        check(result?.length === 1 && result[0].data instanceof Uint8Array, '私钥解析没有返回唯一完整PKCS#8对象。', 'privateKey');
        privateKey = result[0].data;
        active(options);
        check(C.describe(privateKey).algorithm?.curve === C.O.sm2, '解封私钥必须为SM2。', 'privateKey');
        o.step({ title: '解析并匹配接收者私钥', formula: 'Q = [d]G；Q = certificate.subjectPublicKey', principle: '复用已有私钥格式与口令保护实现；公私钥匹配已完成，尚未认证信封。私钥和口令不写入学习步骤。', values: [{ label: 'PKCS#8字节数', text: String(privateKey.length) }, { label: '公私钥匹配', text: converted.validation }] });
      }
      o.progress('read', 0, q.file.size, 0);
      input = await readFile(q.file, options, F, done => o.progress('read', done, q.file.size, 25 * done / Math.max(1, q.file.size)));
      o.step({ title: opening ? '读取完整DER信封原字节' : '读取完整原文件字节', formula: `input = FileBytes[0:${input.length}]`, principle: '完整文件按连续片段读取一次，保留零字节、BOM和换行；以下前缀仅用于查看，未代替参与计算的完整文件。', values: [{ label: '实际文件范围', text: `[0, ${input.length}) 字节` }, { label: '实际文件总字节数', text: String(input.length) }, { label: '原文件前64字节（仅预览）', bytes: input.subarray(0, 64) }] });
      let parameters = opening ? inspect(input, C) : null;
      const payload = opening ? { command: 'sm2AuthOpen', certificate: C.base64(certificate), privateKey: C.base64(privateKey), ciphertext: C.base64(input) } : { command: 'sm2AuthSeal', certificate: C.base64(certificate), input: C.base64(input), parameterSet: q.mode };
      if (options.learningContext) payload.learningTrace = true;
      const requestBytes = enc.encode(JSON.stringify(payload)).length;
      check(requestBytes <= limits.requestBytes, '完整Base64/JSON请求超过16 MiB通道预算，未发送或截断。', 'file');
      o.step({ title: '交给现有本地密码引擎', formula: opening ? 'CEK = SM2Decrypt(d, wrappedKey)；P = AEAD.Open(CEK, Nonce, C, AAD, Tag)' : 'CEK,Nonce = 安全随机生成；wrappedKey = SM2Encrypt(Q, CEK)；C,Tag = SM4-AEAD(CEK,Nonce,P,AAD)', principle: '本次使用现有原生2026鉴别信封命令，前端不另算密码算法。引擎只返回容器或认证后的原文，未返回CEK及内部轮次；不以教学重算冒充采集。取消会中止本次请求并阻断旧结果发布，不会取消其他页面的任务。', values: [{ label: '原生命令', text: payload.command }, { label: '完整请求字节数', text: String(requestBytes) }] });
      o.progress('native', 0, 1, 30); active(options);
      let response;
      try { response = await scope.nativeCryptoEngineRequest(payload, 60000, { ...options.learningContext, task: null, signal: options.signal }); }
      finally { payload.privateKey = ''; payload.input = ''; payload.ciphertext = ''; }
      active(options);
      if (opening) {
        check(response?.authenticated === true, '本地引擎未明确返回鉴别通过，未生成明文文件。', 'file');
        transformed = decodeResponse(response.content, limits.fileBytes, '完整明文', C);
        check(transformed.length === parameters.contentBytes, '认证返回明文长度与信封实际密文长度不一致，未生成文件。', 'file');
      } else {
        transformed = decodeResponse(response?.ciphertext, limits.envelopeBytes, '完整信封', C);
        parameters = inspect(transformed, C);
        check(parameters.contentBytes === input.length && parameters.mode === q.mode, '本地引擎容器的算法或消息长度与本次请求不一致，未生成文件。');
      }
      parameters = { ...parameters, originalBytes: opening ? transformed.length : input.length };
      const checks = {
        structure: { status: 'passed', detail: '完整DER符合本入口支持的SM2鉴别信封结构；原生引擎接受了本次操作。' },
        contentAuthentication: { status: opening ? 'passed' : 'created', detail: opening ? '本地引擎明确鉴别通过后才发布完整明文。' : '本地引擎已生成密文与鉴别码；未额外解密自证。' },
        keyMatch: { status: opening ? 'passed' : 'not-performed', detail: opening ? '私钥推导公钥与指定接收者证书匹配。' : '封装不需要接收者私钥。' },
        signatureMath: { status: 'not-performed', detail: '此操作是鉴别加解密，不是数字签名验签。' },
        certificateTime: { status: 'not-performed', detail: '未核验当前证书有效期。' },
        certificateUsage: { status: 'not-performed', detail: '未核验证书用途策略。' },
        chain: { status: 'not-performed', detail: '未构建或验证证书链。' },
        trust: { status: 'not-performed', detail: '未验证接收者身份或信任；鉴别通过不等于证书可信。' },
      };
      o.step({ title: opening ? '鉴别通过后生成完整明文文件' : '生成标准DER鉴别信封文件', formula: opening ? 'authenticated = true 才允许输出 P' : 'DER = AuthEnvelopedData(SM2 recipients, SM4 ciphertext, authenticated attributes, Tag)', principle: 'Nonce和Tag取自本次实际DER容器。原文件名未写入此标准容器；输出使用独立名称，原文件不会被覆盖。密码运算结果与签名、证书链及信任结论分开。', values: [{ label: '实际模式', text: parameters.mode }, { label: 'Nonce', text: parameters.nonceHex }, { label: '实际Tag', text: parameters.tagHex }, { label: '输出总字节数', text: String(transformed.length) }] });
      o.progress('done', transformed.length, transformed.length, 100); active(options);
      const name = opening ? filename(q.name.replace(/\.sm2env$/i, '')) + '.decrypted' : q.name + '.sm2env';
      const output = new Blob([transformed], { type: 'application/octet-stream' });
      const result = { version: 1, profile: PROFILE, output, name, parameters, checks, sources: q.sources, coverage: { start: 0, endExclusive: input.length, bytes: input.length, complete: true }, steps: o.steps, omittedSteps: 0, inputBytes: input.length, outputBytes: output.size, tagHex: parameters.tagHex, authenticated: opening, authentication: opening ? 'verified' : 'created' };
      validateResult(result); return result;
    } finally {
      for (const bytes of [q.certificate, q.privateKey, certificateSource, keySource, certificate, privateKey, input, transformed]) if (bytes instanceof Uint8Array) bytes.fill(0);
    }
  }
  scope.WorkspaceFileEnvelopeCore = Object.freeze({ profile: PROFILE, limits, seal: (request, options) => execute(request, options, false), open: (request, options) => execute(request, options, true), validateResult });
})(globalThis);
