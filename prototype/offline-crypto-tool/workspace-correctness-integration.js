/* Bind shared contracts to the existing pages. Loaded once after page modules
 * and before release-integrity.js; no duplicated page, crypto or worker engine.
 */
(() => {
  'use strict';
  const C = globalThis.WorkspaceCorrectness;
  if (!C) throw Error('正确性检查模块未加载。');
  deriveLength = (defaultValue = 32, max = 4096) => C.integer(fieldValue('length'), { defaultValue, max, fieldId: 'length', label: '输出长度' });
  deriveIterations = (defaultValue = 10000) => C.integer(fieldValue('iterations'), { defaultValue, max: 1000000, fieldId: 'iterations', label: '迭代次数' });
  modPow = C.modPow;
  const originalEncode = encodeBytes;
  encodeBytes = (bytes, format) => format.includes('字符串') ? C.utf8(bytes) : format.includes('URL') ? encodeURIComponent(C.utf8(bytes)) : originalEncode(bytes, format);
  parseAsn1RootsSmart = bytes => C.parseAsn1(bytes);
  parseAsn1NodeSmart = (bytes, offset, depth = 0, limit = bytes.length) => {
    const result = C.parseAsn1(bytes, offset, limit, depth, true);
    if (!result.roots.length) throw Error('ASN.1节点缺失。');
    return { node: result.roots[0], next: result.offset };
  };
  const originalDetect = detectNonAsn1Format;
  detectNonAsn1Format = normalized => {
    const result = originalDetect(normalized);
    if (result?.objectType !== 'cose_cbor') return result;
    try { if (C.parseAsn1(normalized.bytes).roots.length) return null; }
    catch (e) { if (e.code === 'ASN1_BUDGET') throw e; }
    if (!C.completeCbor(normalized.bytes)) return null;
    return { ...result, nameZh: 'CBOR完整项候选（未验证COSE语义）', evidence: ['输入可完整消费为单个CBOR项；不是仅凭首字节判断。'] };
  };
  const originalRecognition = buildAsn1RecognitionResult;
  buildAsn1RecognitionResult = async function () {
    const result = await originalRecognition();
    if (!result.parse.asn1Parsed) return result;
    const reports = result.tree.map(node => C.derStatus(hexToBytes(node.rawTlvHex), globalThis.WorkspaceAsn1Builder?.inspect));
    const issues = reports.flatMap(r => r.issues);
    if (result.tree.length !== 1) issues.push('多个顶层TLV不是单一DER对象。');
    result.parse.strictDer = result.tree.length === 1 && reports.every(r => r.strictDer);
    result.parse.derValidation = { scope: '基本类型编码检查；完整结构符合性需要对应ASN.1模式', reports };
    result.parse.encodingRule = result.parse.strictDer ? 'DER' : result.parse.encodingRule === 'BER' ? 'BER' : 'TLV（严格DER未确认）';
    result.parse.warnings.push(...[...new Set(issues)].map(message => asn1Issue('warning', 'der_not_confirmed', message)));
    return result;
  };

  const split = original => frames => original(frames).flatMap(group => {
    const parts = C.groupTcp(group.frames);
    return parts.map(part => ({ ...group, frames: part.frames, key: parts.length > 1 ? `${group.key} [连接${part.instance}]` : group.key,
      connectionInstance: part.instance, incompleteStart: part.incompleteStart,
      boundaryScope: '按已捕获SYN划分；无SYN时不能确认重连或同连接内重协商阶段' }));
  });
  sshSessionGroups = split(sshSessionGroups);
  tcpSessionGroups = split(tcpSessionGroups);
  tlsSessionGroups = split(tlsSessionGroups);

  function currentOption(id) { return activeOption(id) || ''; }
  function presence(mode, bytes, hasFile = false) {
    if (mode.startsWith('未')) return false;
    if (mode.startsWith('已')) return true;
    return hasFile || bytes.length > 0;
  }
  const originalConfig = toolConfigFor;
  toolConfigFor = id => {
    const config = originalConfig(id);
    if (!config) return config;
    if (id === 'tls-key') return { ...config, fields: [
      ...config.fields.map(f => f.id === 'context' ? { ...f, segments: ['十六进制', 'Base64', '字符串'], active: '十六进制', required: false } : f),
      specField('exporterLabel', 'Exporter Label', 'exporter', '使用协议指定的ASCII标签；TLS内部保留标签不可用于导出。', { control: 'input', defaultValue: 'exporter', simple: true, required: false }),
      selectField('exporterContextMode', 'Exporter Context状态', ['按输入自动判断', '已提供（允许0字节）', '未提供'], '按输入自动判断', 'TLS 1.2区分未提供与显式空Context；TLS 1.3二者等价。')
    ] };
    if (id === 'timestamp') return { ...config, fields: [...config.fields,
      selectField('originalPresence', '原文提供状态', ['按输入自动判断', '已提供（允许0字节）', '未提供'], '按输入自动判断', '零字节文件或显式空原文也可执行摘要比对；不把空白字符当成未提供。')
    ] };
    return config;
  };
  computeTlsKeyResult = async function () {
    const trace = typeof cryptoLearningContext === "function" ? cryptoLearningContext(["tls-key"]) : null;
    const kind = currentOption('deriveType') || '生成主密钥', protocol = currentOption('protocolVersion') || 'TLS 1.2', suite = currentOption('cipherSuite');
    const secret = new Uint8Array(bytesFromField('secret')), hash = tlsPrfHash(protocol, suite);
    const is13 = protocol === 'TLS 1.3', master = kind === '生成主密钥', block = kind === '生成Key Block';
    // A later parameter change must not reinterpret a typed material already
    // transferred to this page. Validate producer roles again at computation.
    const M = globalThis.WorkspaceMaterialContext;
    if (M && typeof document !== 'undefined') {
      const options = { protocolVersion: protocol, cipherSuite: suite, deriveType: kind };
      let connectionId = '';
      for (const id of ['secret', ...(is13 ? [] : ['clientRandom', 'serverRandom'])]) {
        const field = fieldById(id), record = M.bound(field, fieldValue(id), getActiveSegment(field) || '十六进制');
        if (!record) continue;
        M.transferCheck(record, { fieldId: id, contract: M.fieldContract('tls-key', id, options) });
        const current = record.provenance.connectionId;
        if (current && connectionId && current !== connectionId) throw Error('TLS输入来自不同连接，未混合计算。');
        if (current) connectionId = current;
      }
    }
    const context = !master && !block ? new Uint8Array(bytesFromField('context')) : new Uint8Array();
    const labelInput = fieldValue('exporterLabel');
    const length = C.integer(fieldValue('length'), { defaultValue: lengthStore()?.origin === 'manual' ? undefined : master ? 48 : block ? 104 : 32, max: 4096, fieldId: 'length', label: '输出长度' });
    const useContext = presence(currentOption('exporterContextMode'), context);
    if (!master && !block && !useContext && context.length) throw Error('已选择未提供Context，但输入框仍有数据；请清空或更改提供状态。');
    if (!secret.length) throw Error('请输入当前派生阶段的密钥材料。');
    if (is13) {
      const emptyHash = await computeHashDigestBytes(hash, new Uint8Array());
      try { cryptoLearningStep(trace,"TLS 1.3 派生上下文","emptyHash = Hash(空消息)","派生标签的 context 使用空消息摘要或明确的上下文摘要。",[{label:"摘要算法",text:hash},{label:"空消息摘要",bytes:emptyHash}]); } catch {}
      if (secret.length !== emptyHash.length) throw Error(`TLS 1.3当前阶段Secret必须为${emptyHash.length}字节。`);
      if (master) {
        if (length !== emptyHash.length) throw Error(`TLS 1.3 Master Secret固定为${emptyHash.length}字节，不能截断。`);
        const derived = await tls13HkdfExpandLabel(hash, secret, 'derived', emptyHash, emptyHash.length, trace);
        return await hmacDigestBytes(hash, derived, new Uint8Array(emptyHash.length), trace);
      }
      if (block) {
        const keyLength = /AES_256|CHACHA20/.test(suite) ? 32 : 16;
        if (length !== keyLength + 12) throw Error(`此套件输出为${keyLength}字节Key与12字节IV，共${keyLength + 12}字节。`);
        const key = await tls13HkdfExpandLabel(hash, secret, 'key', new Uint8Array(), keyLength, trace);
        const iv = await tls13HkdfExpandLabel(hash, secret, 'iv', new Uint8Array(), 12, trace);
        return concatByteArrays([key, iv]);
      }
      const label = C.exporterLabel(labelInput, true);
      const derived = await tls13HkdfExpandLabel(hash, secret, label, emptyHash, emptyHash.length, trace);
      const contextHash = await computeHashDigestBytes(hash, context);
      return await tls13HkdfExpandLabel(hash, derived, 'exporter', contextHash, length, trace);
    }
    const client = new Uint8Array(bytesFromField('clientRandom')), server = new Uint8Array(bytesFromField('serverRandom'));
    // This validates both Random lengths even outside the exporter operation.
    const randoms = C.exporterSeed(client, server, new Uint8Array(), false);
    if (master && length !== 48) throw Error('TLS/TLCP Master Secret固定为48字节，不能修改或截断。');
    if (!master && secret.length !== 48) throw Error('TLS/TLCP Key Block及Exporter输入必须为48字节Master Secret。');
    const label = master ? 'master secret' : block ? 'key expansion' : C.exporterLabel(labelInput);
    const seed = master ? randoms : block ? concatByteArrays([server, client]) : C.exporterSeed(client, server, context, useContext);
    try { cryptoLearningStep(trace,"TLS/TLCP PRF 输入","输出 = PRF(secret, label, seed)[0:L]","主密钥使用 client_random||server_random；Key Block 顺序相反；Exporter 按提供状态加入长度编码后的 context。",[{label:"标签",text:label},{label:"seed",bytes:seed},{label:"输出字节数",text:String(length)}]); } catch {}
    return hash === 'MD5-SHA1' ? await tlsLegacyPrfBytes(secret, label, seed, length, trace) : await hmacPrfBytes(hash, secret, seed, label, length, trace);
  };

  timestampParseAsn1Single = bytes => {
    if (!bytes.length) return null;
    const parsed = C.parseAsn1(bytes);
    if (parsed.roots.length !== 1) throw Error('时间戳必须为单个ASN.1对象。');
    const stack = [parsed.roots[0]];
    while (stack.length) {
      const node = stack.pop(); node.value = bytes.subarray(node.valueStart, node.valueEnd);
      for (const child of node.children) stack.push(child);
    }
    return parsed.roots[0];
  };
  timestampAccuracyText = C.accuracy;
  const oldTstInfo = timestampParseTstInfoNode, oldRequest = timestampAnalyzeRequest, oldResponse = timestampAnalyzeResponse;
  const isVersion1 = node => { try { return node?.tagClass === 0 && node.tagNumber === 2 && C.signedInteger(node.value) === 1n; } catch { return false; } };
  timestampParseTstInfoNode = (node, kb) => {
    const r = oldTstInfo(node, kb); r.checks.push(timestampCheck('TSTInfo支持的版本', isVersion1(node?.children?.[0]), '仅支持version=1。')); return r;
  };
  timestampAnalyzeRequest = (node, kb) => {
    const r = oldRequest(node, kb); r.checks.push(timestampCheck('TimeStampReq支持的版本', isVersion1(node?.children?.[0]), '仅支持version=1。')); return r;
  };
  timestampAnalyzeResponse = (node, kb) => {
    const r = oldResponse(node, kb), status = r.response.statusNumber;
    r.checks.push(timestampCheck('PKIStatus枚举', Number.isInteger(status) && status >= 0 && status <= 5, '仅接受已定义的0至5。'));
    const granted = status === 0 || status === 1;
    r.checks.push(timestampCheck('响应状态与令牌绑定', granted ? !!r.tstInfo : node.children.length === 1, '成功响应必须带令牌，其他状态不得带令牌。'));
    return r;
  };
  const oldTimestamp = timestampAnalyzeBytes;
  timestampAnalyzeBytes = (bytes, kb) => {
    // Enforce resource limits before entering the legacy schema readers.
    const parsed = C.parseAsn1(bytes);
    if (parsed.roots.length !== 1) throw Error('时间戳必须为单个ASN.1对象。');
    const r = oldTimestamp(bytes, kb);
    const der = C.derStatus(bytes, globalThis.WorkspaceAsn1Builder?.inspect);
    if (der.status === 'invalid') r.checks.push(timestampCheck('DER基本编码规则', false, der.issues.join('；')));
    r.verification = { structure: r.checks.some(x => x.status === '不通过') ? 'failed' : 'checked-subset', messageImprint: 'not-executed',
      tsaSignature: 'not-executed', certificateTrust: 'not-executed', requestBinding: 'not-executed', trusted: null };
    r.checks.push(timestampReview('核验范围', '本页核对结构及可选原文摘要；TSA签名、证书信任与请求nonce/策略绑定未执行，不能给出整体可信结论。'));
    timestampRefreshOverall(r); return r;
  };
  timestampApplyOriginalVerification = async (analysis, originalBytes, provided = originalBytes.length > 0) => {
    const bytes = new Uint8Array(originalBytes), imprint = timestampVerificationImprint(analysis);
    const v = analysis.originalVerification = { provided, byteLength: bytes.length, hashAlgorithm: '', digestHex: '', expectedHex: imprint?.digestHex || '', status: '未提供', detail: '未提供原文，未执行摘要比对。' };
    if (!provided) analysis.checks.push(timestampReview('原始数据摘要比对', v.detail));
    else if (!imprint?.present || !TIMESTAMP_DIGEST_ALGORITHMS[imprint.algorithm.oid]) {
      v.status = '需复核'; v.detail = '未取得可计算的MessageImprint算法或摘要。'; analysis.checks.push(timestampReview('原始数据摘要比对', v.detail));
    } else {
      v.hashAlgorithm = TIMESTAMP_DIGEST_ALGORITHMS[imprint.algorithm.oid];
      v.digestHex = bytesToHex(await computeHashDigestBytes(v.hashAlgorithm, bytes));
      const equal = v.digestHex.toLowerCase() === imprint.digestHex.toLowerCase();
      v.status = equal ? '一致' : '不一致'; v.detail = `原文${bytes.length}字节；计算${v.digestHex}，期望${imprint.digestHex}。`;
      analysis.checks.push(timestampCheck('原始数据摘要比对', equal, v.detail));
      if (analysis.verification) analysis.verification.messageImprint = equal ? 'matched' : 'mismatched';
    }
    timestampRefreshOverall(analysis); return analysis;
  };
  const oldTimestampFormat = timestampFormatAnalysis;
  timestampFormatAnalysis = r => oldTimestampFormat(r).replace(/^时间戳合规验证：/, '时间戳结构与摘要核对：');
  timestampOriginalBytes = () => {
    const value = fieldValue('original');
    return value === '' ? new Uint8Array() : bytesFromValue(value, getActiveSegment(fieldById('original')) || '字符串');
  };
  computeTimestampResult = async () => {
    const input = new Uint8Array(timestampInputBytes()); if (!input.length) throw Error('请提供时间戳数据。');
    const originalMode = currentOption('originalPresence');
    const file = globalThis.WorkspaceProductivity?.getInputFile?.('timestamp', 'original')?.file;
    const original = file ? new Uint8Array(await file.arrayBuffer()) : timestampOriginalBytes();
    const provided = presence(originalMode, original, !!file);
    if (!provided && (original.length || file)) throw Error('已选择未提供原文，但仍存在原文材料；请清空或更改提供状态。');
    const r = timestampAnalyzeBytes(input, await loadAsn1KnowledgeBase());
    await timestampApplyOriginalVerification(r, original, provided);
    return { timestampAnalysis: r, statusType: r.overall === '不通过' ? 'error' : 'warn', statusMessage: '时间戳结构/摘要核对已完成；TSA签名、信任及请求绑定未形成结论。' };
  };

  // Each started operation owns a sequence number as well as its input
  // revision. Equal final strings do not revive an older operation (A -> B -> A).
  const managedPages = new Set(['tls-key', 'timestamp']);
  const jobs = new Map(), pageModels = new WeakMap();
  let currentModel = null, hostObserver = null, synchronizing = false;
  const abortOld = () => { const e = Error('输入、编码或页面已变化，本次旧任务未采用。'); e.name = 'AbortError'; return e; };
  const pageFor = id => typeof document === 'undefined' ? null : document.querySelector(`.tool-page[data-tool-id="${id}"]`);
  const fieldFor = (page, id) => page?.querySelector(`[data-field-id="${id}"]`);
  const inputFor = (page, id) => fieldFor(page, id)?.querySelector('textarea, input:not([type=file]), select');
  // Optional comparison/file-analysis controls do not change the operation's
  // inputs. Their insertion or edits must not clear a restored primary result.
  const isOutput = element => !!element?.closest?.('[data-field-id="result"], .timestamp-analysis-panel, [data-derivation-input-stage], .wp-compare-panel, .wp-file-hash-panel, .wp-heavy-panel');

  function saveField(field, pageId) {
    if (!field) return;
    if (typeof updateByteCount === 'function') updateByteCount(field);
    if (typeof rememberFieldState === 'function') rememberFieldState(field, pageId);
  }
  function clearResult(model) {
    model.rawOutput = null;
    if (!model.page.isConnected || pageFor(model.id) !== model.page) return;
    const field = fieldFor(model.page, 'result'), input = inputFor(model.page, 'result');
    globalThis.WorkspaceMaterialContext?.clearBinding(field);
    if (input?.value) { input.value = ''; saveField(field, model.id); }
    if (model.id === 'timestamp' && typeof setTimestampAnalysis === 'function') setTimestampAnalysis(null);
    const status = model.page.querySelector('.operation-status');
    if (status && ['success', 'error', 'warn'].includes(status.dataset.state)) {
      status.dataset.state = 'idle'; status.textContent = '输入或参数已变化，请重新执行。';
    }
  }
  function touch(model) {
    if (!model || model.disposed) return;
    model.revision++;
    clearResult(model);
  }
  function captureInputs(page, pageId) {
    // Include encoding selectors and material identity, not just the visible text.
    const controls = [...page.querySelectorAll('input,select,textarea')].filter(e => !isOutput(e));
    const values = controls.map(e => ({ element: e, value: e.value, checked: e.checked, files: [...(e.files || [])] }));
    const segments = [...(page.querySelectorAll('.segment') || [])].filter(e => !isOutput(e));
    const formats = segments.map(e => ({ element: e, active: e.classList?.contains('active'), selected: e.getAttribute?.('aria-selected'), text: e.textContent }));
    const sourceFields = [...page.querySelectorAll('.field[data-field-id]')].filter(e => !isOutput(e));
    const sourceOf = f => {
      const source = globalThis.WorkspaceProductivity?.getInputFile?.(pageId, f.dataset.fieldId);
      return source?.file || null;
    };
    const sources = sourceFields.map(f => sourceOf(f));
    return () => {
      if (!page.isConnected || pageFor(pageId) !== page) return false;
      const now = [...page.querySelectorAll('input,select,textarea')].filter(e => !isOutput(e));
      if (now.length !== values.length || now.some((e, i) => e !== values[i].element)) return false;
      if (!values.every(({ element: e, value, checked, files }) => e.isConnected && e.value === value && e.checked === checked && [...(e.files || [])].length === files.length && files.every((f, i) => e.files[i] === f))) return false;
      const actualSegments = [...page.querySelectorAll('.segment')].filter(e => !isOutput(e));
      return actualSegments.length === formats.length && formats.every((v, i) => actualSegments[i] === v.element && v.element.classList?.contains('active') === v.active && v.element.getAttribute?.('aria-selected') === v.selected && v.element.textContent === v.text)
        && sourceFields.every((f, i) => sourceOf(f) === sources[i]);
    };
  }
  function readMutations(model, records) {
    if (!model || model.disposed) return;
    const meaningful = records.some(record => {
      if (isOutput(record.target)) return false;
      if (record.type === 'attributes') {
        if (!record.target.matches?.('.segment')) return false;
        // Restoring an unchanged tab rewrites segment classes. Only an actual
        // encoding selection change invalidates results/feedback; retain A-B-A
        // detection by comparing every mutation's old value with current state.
        if (record.attributeName === 'class') return String(record.oldValue || '').split(/\s+/).includes('active') !== record.target.classList.contains('active');
        return record.oldValue !== record.target.getAttribute(record.attributeName);
      }
      // Replacing a control, format selector or selected option changes input identity.
      return [...record.addedNodes, ...record.removedNodes].some(node => node.nodeType === 1 && !isOutput(node) && (node.matches?.('input,select,textarea,.segment,option') || node.querySelector?.('input,select,textarea,.segment,option')));
    });
    if (meaningful) touch(model);
  }
  function modelFor(pageId) {
    const page = pageFor(pageId); if (!page) return null;
    let model = pageModels.get(page);
    if (!model || model.disposed) {
      model = { id: pageId, page, revision: 0, disposed: false, observer: null };
      if (typeof MutationObserver === 'function') {
        model.observer = new MutationObserver(records => readMutations(model, records));
        model.observer.observe(page, { subtree: true, childList: true, attributes: true, attributeOldValue: true, attributeFilter: ['class', 'aria-selected', 'data-format'] });
      }
      pageModels.set(page, model);
    }
    return model;
  }
  function disposeModel(model) {
    if (!model || model.disposed) return;
    model.revision++; model.disposed = true; model.rawOutput = null;
    model.observer?.disconnect();
  }
  function readHostMutations(records) {
    if (currentModel && records.some(r => [...r.removedNodes].some(node => node === currentModel.page || node.contains?.(currentModel.page)))) disposeModel(currentModel);
    mount();
  }
  function flush(model) {
    // A format can switch twice or a page can be detached and reattached before
    // the observer callback runs. Flush pending records before accepting results.
    if (hostObserver) readHostMutations(hostObserver.takeRecords());
    if (model?.observer) readMutations(model, model.observer.takeRecords());
  }
  function snapshot(pageId) {
    if (typeof document === 'undefined') return () => true;
    const model = modelFor(pageId);
    if (!model) return () => false;
    flush(model);
    const revision = model.revision, same = captureInputs(model.page, pageId);
    return () => { flush(model); return !model.disposed && model.revision === revision && same(); };
  }
  function scoped(compute, pageId, project = value => value) {
    return async function (...args) {
      // Synchronize fixed fields *before* snapshotting, including immediate runs
      // after a tab is mounted and before MutationObserver has delivered events.
      if (typeof document !== 'undefined') mount();
      const sequence = (jobs.get(pageId) || 0) + 1; jobs.set(pageId, sequence);
      const model = modelFor(pageId); if (model) clearResult(model);
      const current = snapshot(pageId), active = () => jobs.get(pageId) === sequence && current();
      try {
        const result = await compute(...args);
        if (!active()) throw abortOld();
        return project(result);
      } catch (error) {
        // Late failures are just as stale as late successes.
        if (!active()) throw abortOld();
        throw error;
      }
    };
  }
  function publishTlsBytes(value) {
    if (!(value instanceof Uint8Array)) throw Error('TLS派生未返回字节数据。');
    const bytes = new Uint8Array(value), format = getActiveSegment(fieldById('result')) || '十六进制';
    const text = encodeBytes(bytes, format); // Read the selected view after awaiting computation.
    const model = modelFor('tls-key');
    if (model) model.rawOutput = { bytes, text, format };
    const M = globalThis.WorkspaceMaterialContext;
    if (model && M) {
      const options = Object.fromEntries(['protocolVersion','cipherSuite','deriveType'].map(k => [k, currentOption(k)]));
      const source = fieldFor(model.page, 'secret'), sourceInput = inputFor(model.page, 'secret');
      const inherited = M.bound(source, sourceInput?.value || '', getActiveSegment(source) || '十六进制')?.provenance || {};
      const provenance = M.context({...inherited, protocol:options.protocolVersion || 'TLS 1.2', suite:options.cipherSuite});
      const record = M.create({value:text,format,raw:bytes,role:M.tlsRole('result',options,true),provenance});
      M.bind(fieldFor(model.page, 'result'),record,text,format);
    }
    return text;
  }
  computeTlsKeyResult = scoped(computeTlsKeyResult, 'tls-key', publishTlsBytes);
  computeTimestampResult = scoped(computeTimestampResult, 'timestamp');

  let fallbackLengthMemory = null;
  function lengthStore(value) {
    if (typeof formStateFor === 'function') {
      const form = formStateFor('tls-key');
      if (value !== undefined) form.tlsLengthState = value;
      return form.tlsLengthState || null;
    }
    if (value !== undefined) fallbackLengthMemory = value;
    return fallbackLengthMemory;
  }
  function syncTls({ edited = false, reset = false } = {}) {
    if (synchronizing) return;
    const page = pageFor('tls-key'); if (!page) return;
    synchronizing = true;
    try {
      const kind = currentOption('deriveType') || '生成主密钥', is13 = currentOption('protocolVersion') === 'TLS 1.3', suite = currentOption('cipherSuite');
      const master = kind === '生成主密钥', block = kind === '生成Key Block', exporter = !master && !block;
      const hashLength = /SHA384/.test(suite) ? 48 : 32;
      for (const id of ['exporterLabel', 'exporterContextMode', 'context']) { const field = fieldFor(page, id); if (field) field.hidden = !exporter; }
      for (const id of ['clientRandom', 'serverRandom']) { const field = fieldFor(page, id); if (field) field.hidden = is13; }
      const length = inputFor(page, 'length');
      if (length) {
        const previous = lengthStore();
        const mode = exporter ? 'exporter' : block && !is13 ? 'key-block' : 'fixed';
        const fixedValue = master ? is13 ? hashLength : 48 : (/AES_256|CHACHA20/.test(suite) ? 32 : 16) + 12;
        const saved = typeof savedFieldState === 'function' ? savedFieldState({ id: 'length' }, 'tls-key') : null;
        const next = C.lengthState(previous, { mode, defaultValue: block ? 104 : 32, fixedValue, value: length.value, edited, reset,
          restored: !previous && saved != null && String(saved.value ?? '') === length.value });
        lengthStore(next);
        length.readOnly = mode === 'fixed';
        if (length.value !== next.value) { length.value = next.value; touch(modelFor('tls-key')); }
        length.dataset.parameterOrigin = next.origin;
        saveField(fieldFor(page, 'length'), 'tls-key');
      }
      let note = page.querySelector('[data-derivation-input-stage]');
      if (!note) { note = document.createElement('p'); note.dataset.derivationInputStage = ''; note.className = 'field-help'; page.prepend(note); }
      const message = is13 ? master ? 'TLS 1.3：输入Handshake Secret，输出完整Master Secret。' : block ? 'TLS 1.3：输入一个方向、一个时期的Traffic Secret，输出Key || IV，不是双向Key Block。' : 'TLS 1.3：输入Exporter Master Secret；Label使用协议指定值，Context按原始字节计算。' : master ? 'TLS/TLCP：输入Pre-Master Secret；输出固定48字节Master Secret。' : 'TLS/TLCP：输入48字节Master Secret；Exporter区分未提供Context和显式空Context。';
      const origin = lengthStore()?.origin;
      const text = message + (origin === 'manual' ? ' 输出长度保留手工值，切换套件不会覆盖。' : origin === 'fixed' ? ' 输出长度由算法固定；手工可变长度另行保留。' : ' 输出长度使用建议值，可自行修改。');
      if (note.textContent !== text) note.textContent = text;
    } finally { synchronizing = false; }
  }
  function mount() {
    if (typeof document === 'undefined') return;
    const page = document.querySelector('.tool-page[data-tool-id]');
    const id = page?.dataset?.toolId;
    if (currentModel?.page === page && !currentModel.disposed) return;
    disposeModel(currentModel); currentModel = null;
    if (!managedPages.has(id)) return;
    currentModel = modelFor(id);
    if (id === 'tls-key') syncTls();
  }
  if (typeof document === 'undefined') return;
  const onEdit = event => {
    if (synchronizing || isOutput(event.target)) return;
    const page = event.target.closest?.('.tool-page[data-tool-id]'), id = page?.dataset.toolId;
    if (!managedPages.has(id)) return;
    mount(); touch(modelFor(id));
    if (id === 'tls-key') syncTls({ edited: !!event.target.closest('[data-field-id="length"]') });
  };
  document.addEventListener('input', onEdit, true);
  document.addEventListener('change', onEdit, true);
  // Run after the application's own change handlers, which can rebuild fields.
  document.addEventListener('change', event => {
    if (event.target.closest?.('.tool-page[data-tool-id="tls-key"]')) queueMicrotask(() => { mount(); syncTls(); });
  });
  document.addEventListener('click', event => {
    const segment = event.target.closest?.('.segment'), field = segment?.closest('[data-field-id="result"]');
    const page = field?.closest('.tool-page[data-tool-id="tls-key"]');
    if (!page) return;
    const input = inputFor(page, 'result'), model = modelFor('tls-key');
    if (!input?.value) return;
    const currentFormat = getActiveSegment(field), nextFormat = segment.textContent.trim();
    // A restored or manually replaced result is decoded once from its current
    // declared representation; cached bytes are never substituted for edits.
    event.preventDefault(); event.stopImmediatePropagation();
    try {
      const saved = model.rawOutput;
      const bytes = saved && saved.text === input.value && saved.format === currentFormat ? new Uint8Array(saved.bytes) : new Uint8Array(bytesFromValue(input.value, currentFormat));
      const text = encodeBytes(bytes, nextFormat); // Reject invalid UTF-8 before changing the UI.
      setFieldSegmentActive(field, nextFormat); input.value = text;
      model.rawOutput = { bytes, text, format: nextFormat }; saveField(field, 'tls-key');
    } catch (error) {
      const status = page.querySelector('.operation-status');
      if (status) { status.dataset.state = 'warn'; status.textContent = `未切换结果编码：${error.message} 原结果及原始字节已保留。`; }
    }
  }, true);
  document.addEventListener('click', event => {
    const page = event.target.closest?.('.tool-page[data-tool-id]'), id = page?.dataset.toolId;
    if (!managedPages.has(id)) return;
    const action = event.target.closest?.('[data-run], [data-action]');
    const name = action?.dataset.run || action?.dataset.action;
    const segment = event.target.closest?.('.segment');
    if (segment && !isOutput(segment) && !segment.classList.contains('active')) touch(modelFor(id));
    if (['clear', 'clean'].includes(name)) {
      // Generic Clear also blanks SELECT controls. Keep the selected TLS
      // operation/profile, as the original state contract does; reset only
      // material inputs and remembered variable lengths.
      const selectedOptions = id === 'tls-key' ? [...page.querySelectorAll('[data-option-id] select')].map(control => ({ control, value: control.value })) : [];
      touch(modelFor(id)); jobs.set(id, (jobs.get(id) || 0) + 1);
      if (id === 'tls-key') lengthStore(null);
      // Native event callbacks may run microtasks between capture and bubble.
      // Reset defaults after the application's own Clear has emptied its fields.
      setTimeout(() => {
        if (pageFor(id) !== page) return;
        mount();
        if (id === 'tls-key') {
          for (const { control, value } of selectedOptions) if (control.isConnected && [...control.options].some(option => option.value === value)) {
            control.value = value; saveField(control.closest('.field'), id);
          }
          syncTls({ reset: true });
        }
      }, 0);
    }
  }, true);
  // Supported programmatic writes (upload, sample and cross-page transfer)
  // do not emit native input events. Observe the existing setters only for
  // these pages; never intercept DOM prototypes or treat Copy as an edit.
  if (typeof setFieldValue === 'function') {
    const writeValue = setFieldValue;
    setFieldValue = function (id, value) {
      const page = document.querySelector('.tool-page[data-tool-id]'), pageId = page?.dataset.toolId;
      const control = inputFor(page, id);
      const changed = managedPages.has(pageId) && id !== 'result' && control && control.value !== String(value ?? '');
      if (changed) touch(modelFor(pageId));
      const result = writeValue.apply(this, arguments);
      if (changed && pageId === 'tls-key' && id === 'length') syncTls({ edited: true });
      return result;
    };
  }
  if (typeof setFieldSegmentActive === 'function') {
    const writeFormat = setFieldSegmentActive;
    setFieldSegmentActive = function (field, format) {
      const pageId = field?.closest?.('.tool-page[data-tool-id]')?.dataset.toolId;
      if (managedPages.has(pageId) && !isOutput(field) && getActiveSegment(field) !== format) touch(modelFor(pageId));
      return writeFormat.apply(this, arguments);
    };
  }
  const host = document.getElementById('content');
  if (host && typeof MutationObserver === 'function') {
    hostObserver = new MutationObserver(readHostMutations);
    hostObserver.observe(host, { childList: true, subtree: true });
  }
  mount();
})();
