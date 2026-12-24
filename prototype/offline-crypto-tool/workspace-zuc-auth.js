/* GM/T 0001.4-2024 byte-aligned ZUC-128 operations on the existing stream page. */
(() => {
  'use strict';
  const contract = 'zuc-128-gxm-mur-byte-aligned-v1';
  const maxMessageBytes = 16 * 1024 * 1024;
  const tagSizes = Object.freeze([8, 9, 10, 11, 12, 13, 14, 15, 16]);
  const samples = Object.freeze({
    GXM: Object.freeze({ name: 'C.2.3', key: '56131c03e457f6226b5477633b873984', hashKey: '9d6cb51623fd847f2e45d7f52f900db8', tagKey: '', iv: '2d2086832cc2fe3fd18cb51d6c5e99a5', aad: '', input: 'ffffffffffffffffffffffffffffff', ciphertext: 'b78e2f30cf70252d58767997f1b086', tag: 'efb30febbfe0c88a1e77b1dde9d45525' }),
    MUR: Object.freeze({ name: 'C.3.3', key: '56131c03e457f6226b5477633b873984', hashKey: '9d6cb51623fd847f2e45d7f52f900db8', tagKey: 'a88981534db331a386de3e52fb46029b', iv: '2d2086832cc2fe3fd18cb51d6c5e99a5', aad: '', input: 'ffffffffffffffffffffffffffffff', ciphertext: '234c2d51eaa582da9be3cc3828aa67', tag: '0a7afb7d817efa0777826f1e33a53cf3' }),
  });
  function assertCapability(data, mode, size) {
    const c = data?.zucAuthenticated;
    if (!c || c.contract !== contract || c.gxm !== true || c.mur !== true || c.byteAlignedOnly !== true || c.tamperRejection !== true || c.keyBytes !== 16 || c.hashKeyBytes !== 16 || c.ivBytes !== 16 || !Array.isArray(c.tagSizesBytes) || !tagSizes.every(n => c.tagSizesBytes.includes(n))) {
      throw Error('当前密码引擎未通过 ZUC-GXM/MUR 能力自检。请使用包含此能力的配套引擎，不能以旧版 ZUC 自检代替。');
    }
    if (!['GXM', 'MUR'].includes(mode) || !tagSizes.includes(size)) throw Error('鉴别加密模式或标签长度无效。');
  }
  function base64(bytes) {
    let value = '';
    for (let i = 0; i < bytes.length; i += 32768) value += String.fromCharCode(...bytes.subarray(i, i + 32768));
    return btoa(value);
  }
  function decodeOutput(value, maximum = maxMessageBytes + 16) {
    if (!Number.isSafeInteger(maximum) || maximum < 0 || maximum > maxMessageBytes + 16 || typeof value !== 'string' || value.length > 4 * Math.ceil(maximum / 3)) throw Error('密码引擎返回长度超过本次任务范围，未解码输出。');
    if (typeof value !== 'string' || value.length % 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) throw Error('密码引擎返回的 Base64 结果无效。');
    let binary;
    try { binary = atob(value); } catch { throw Error('密码引擎返回的 Base64 结果无效。'); }
    if (binary.length > maximum) throw Error('密码引擎返回的实际字节数超过本次任务范围。');
    if (btoa(binary) !== value) throw Error('密码引擎返回的 Base64 不是规范编码。');
    return Uint8Array.from(binary, c => c.charCodeAt(0));
  }
  function fieldError(message, fieldId) { const error = Error(message); error.fieldId = fieldId; return error; }
  function makeRequest(mode, action, values, size) {
    if (!['GXM', 'MUR'].includes(mode)) throw Error('鉴别加密模式必须为 GXM 或 MUR。');
    if (!['encrypt', 'decrypt'].includes(action)) throw Error('鉴别加密仅支持加密或解密鉴别；不是独立 MAC 操作。');
    if (!Number.isInteger(size) || !tagSizes.includes(size)) throw Error('标签长度必须为 8 至 16 字节。');
    for (const [id, label] of [['key', '工作密钥 K/K1'], ['hashKey', '杂凑密钥 H'], ['iv', 'IV']]) {
      if (!(values[id] instanceof Uint8Array) || values[id].length !== 16) throw fieldError(`${label}必须为 16 字节。`, id);
    }
    if (!(values.tagKey instanceof Uint8Array) || values.tagKey.length !== (mode === 'MUR' ? 16 : 0)) throw fieldError(mode === 'MUR' ? 'MUR 第二工作密钥 K2 必须为 16 字节。' : 'GXM 不使用第二工作密钥 K2。', 'tagKey');
    if (!(values.input instanceof Uint8Array) || !(values.aad instanceof Uint8Array)) throw Error('消息与 AAD 必须是字节数据。');
    if (values.input.length > maxMessageBytes + (action === 'decrypt' ? size : 0)) throw fieldError('消息超过16 MiB上限，未截取输入。', 'input');
    if (values.aad.length > maxMessageBytes) throw fieldError('AAD超过16 MiB上限，未截取输入。', 'aad');
    if (action === 'decrypt' && values.input.length < size) throw fieldError(`解密输入必须包含密文与末尾 ${size} 字节标签；当前长度不足。`, 'input');
    return { command: action === 'decrypt' ? 'zucAuthOpen' : 'zucAuthSeal', purpose: mode, key: base64(values.key), hashKey: base64(values.hashKey), tagKey: base64(values.tagKey), iv: base64(values.iv), input: base64(values.input), aad: base64(values.aad), tagSize: size };
  }
  async function execute(send, mode, action, values, size, active = () => true) {
    const request = makeRequest(mode, action, values, size);
    const inputLength = request.input.length / 4 * 3 - (request.input.endsWith('==') ? 2 : request.input.endsWith('=') ? 1 : 0);
    const expectedLength = inputLength + (action === 'encrypt' ? size : -size);
    if (!active()) return null;
    const info = await send({ command: 'selfTest' });
    if (!active()) return null;
    assertCapability(info, mode, size);
    const result = await send(request);
    if (!active()) return null;
    const output = decodeOutput(result?.output, expectedLength);
    if (output.length !== expectedLength) throw Error('密码引擎返回的数据长度与消息及标签边界不一致。');
    return { output, ciphertext: action === 'encrypt' ? output.slice(0, -size) : null, tag: action === 'encrypt' ? output.slice(-size) : null };
  }
  const api = Object.freeze({ contract, maxMessageBytes, tagSizes, samples, assertCapability, makeRequest, execute, decodeOutput });
  globalThis.WorkspaceZucAuthenticated = api;
  if (typeof document === 'undefined') return;

  const pageId = 'stream-cipher', originalConfig = toolConfigFor;
  toolConfigFor = function(id) {
    const config = originalConfig(id);
    if (id !== pageId || !config) return config;
    const extra = (id, label, help) => specField(id, label, '支持十六进制、Base64 或字符串', help, { segments: keyFormats, active: '十六进制', required: false });
    return { ...config,
      options: [...config.options, selectOptionGroup('zucAuthMode', 'ZUC-128 工作模式', ['普通序列 / MAC', 'GXM', 'MUR'], '普通序列 / MAC'), selectOptionGroup('zucAuthTagSize', '鉴别标签长度（字节）', tagSizes.map(String), '16')],
      fields: [...config.fields, extra('zucHashKey', '杂凑密钥 H', 'GXM / MUR 必须填写 16 字节 H。'), extra('zucTagKey', '第二工作密钥 K2', '仅 MUR 使用，必须为 16 字节；GXM 不读取此字段。'), extra('zucAAD', '附加鉴别数据 AAD', '可以为空；加密与解密鉴别时必须使用相同的字节。')],
      actions: [...config.actions, ['zuc-generate-parameters', '生成随机参数'], ['zuc-standard-example', '载入标准示例'], ['zuc-use-output', '将密文与标签带入消息']],
    };
  };
  let mounted = null, revision = 0, sealed = null, running = false, ownsControls = false;
  const current = () => document.querySelector(`.tool-page[data-tool-id="${pageId}"]`);
  const option = id => mounted?.querySelector(`[data-option-id="${id}"] select`);
  const field = id => mounted?.querySelector(`[data-field-id="${id}"]`);
  const control = id => field(id)?.querySelector('textarea, input:not([type=file])');
  const mode = () => option('algorithm')?.value === 'ZUC-128' ? option('zucAuthMode')?.value : '普通序列 / MAC';
  const authenticated = () => ['GXM', 'MUR'].includes(mode());
  function setStatus(text, state = 'idle') {
    const status = mounted?.querySelector('.operation-status');
    if (status) { status.textContent = text; status.dataset.state = state; }
  }
  function write(id, bytes) {
    const target = field(id), input = control(id);
    if (!target || !input) return;
    let value = '', format = getActiveSegment(target) || '十六进制', fallback = false;
    if (bytes !== null) {
      try { value = encodeBytes(bytes, format); }
      catch (error) {
        if (error.code !== 'LOSSY_TEXT') throw error;
        format = '十六进制'; value = encodeBytes(bytes, format); fallback = true;
      }
    }
    if (fallback) setFieldSegmentActive(target, format);
    input.value = value;
    updateByteCount(target); rememberFieldState(target, pageId);
    return fallback;
  }
  function buttons() {
    if (!authenticated() && !ownsControls) return;
    for (const action of ['encrypt', 'decrypt']) {
      const button = mounted?.querySelector(`[data-run="${action}"]`);
      if (button) {
        if (button.dataset.releaseIntegrityDisabled) { button.dataset.releaseIntegrityWasDisabled = running ? '1' : '0'; button.disabled = true; }
        else button.disabled = running;
      }
    }
    const use = mounted?.querySelector('[data-run="zuc-use-output"]');
    if (use) use.disabled = !sealed || running;
    if (!running && !authenticated()) ownsControls = false;
  }
  function invalidate(message = '输入或参数已修改，请重新运算。') {
    revision++; running = false; sealed = null; write('result', null);
    for (const input of mounted?.querySelectorAll('[data-zuc-error]') || []) { input.removeAttribute('aria-invalid'); delete input.dataset.zucError; }
    buttons(); setStatus(message);
  }
  function sync() {
    if (!mounted) return;
    const is128 = option('algorithm')?.value === 'ZUC-128';
    if (!is128 && option('zucAuthMode')) option('zucAuthMode').value = '普通序列 / MAC';
    const auth = authenticated();
    const visible = (element, value) => { if (element) element.hidden = !value; };
    visible(option('zucAuthMode')?.closest('[data-option-id]'), is128);
    visible(option('zucAuthTagSize')?.closest('[data-option-id]'), auth);
    visible(field('zucHashKey'), auth); visible(field('zucAAD'), auth); visible(field('zucTagKey'), auth && mode() === 'MUR');
    visible(mounted.querySelector('[data-run="mac"]'), !auth);
    visible(mounted.querySelector('[data-run="zuc-standard-example"]'), auth);
    visible(mounted.querySelector('[data-run="zuc-generate-parameters"]'), auth);
    visible(mounted.querySelector('[data-run="zuc-use-output"]'), auth);
    visible(mounted.querySelector('[data-zuc-auth-note]'), auth);
    const note = mounted.querySelector('[data-zuc-auth-note]');
    if (note && auth) note.textContent = `GM/T 0001.4-2024 · ZUC-128 · 仅支持整字节数据。加密读取消息，输出 C || T；解密读取消息框中的 C || T，末尾所选字节数为标签。H、K/K1、IV 均为 16 字节${mode() === 'MUR' ? '，K2 也为 16 字节。MUR 允许 IV 重用。' : '。GXM 同一组密钥下不能重用 IV。'}`;
    buttons();
  }
  function mount() {
    const next = current();
    if (next === mounted) return;
    if (mounted) { revision++; running = false; sealed = null; }
    mounted = next;
    if (!mounted) return;
    const note = document.createElement('p'); note.className = 'field-help'; note.dataset.zucAuthNote = '';
    mounted.querySelector('.command-bar')?.parentElement?.before(note);
    sync();
  }
  function source(id) { try { return bytesFromField(id); } catch (error) { throw fieldError(error.message || '字段格式无效。', id); } }
  const auxiliary = element => !!element?.closest?.('.wp-compare-panel,.wp-file-hash-panel,.wp-heavy-panel');
  const outputOnly = element => !!element?.closest?.('[data-field-id="result"]');
  function inputSnapshot(owner) {
    const relevant = element => !auxiliary(element) && !outputOnly(element);
    const list = selector => [...owner.querySelectorAll(selector)].filter(relevant);
    const controls = list('input,select,textarea'), segments = list('.segment');
    const values = controls.map(element => [element.value, element.checked, [...(element.files || [])]]);
    const formats = segments.map(element => element.classList.contains('active'));
    return () => list('input,select,textarea').length === controls.length && list('.segment').length === segments.length &&
      controls.every((element, i) => element.isConnected && owner.contains(element) && element.value === values[i][0] && element.checked === values[i][1] &&
        [...(element.files || [])].length === values[i][2].length && values[i][2].every((file, j) => element.files[j] === file)) &&
      segments.every((element, i) => element.isConnected && owner.contains(element) && element.classList.contains('active') === formats[i]);
  }
  function sealedMatchesDisplay() {
    if (!sealed) return false;
    try { const shown = source('result'); return shown.length === sealed.length && shown.every((byte, i) => byte === sealed[i]); }
    catch { return false; }
  }
  function revokeChangedOutput() {
    if (!sealed || sealedMatchesDisplay()) return;
    sealed = null; buttons();
    setStatus('结果内容已改变，未将内部旧密文带入消息。当前编辑内容已保留。', 'warn');
  }
  let observer;
  function inspectMutations(records) {
    if (!mounted || (!authenticated() && !running)) return;
    for (const record of records) for (const node of record.removedNodes) {
      if (node.nodeType !== 1 || auxiliary(record.target) || auxiliary(node) || outputOnly(record.target) || outputOnly(node)) continue;
      if (node === mounted || node.contains(mounted) || (mounted.contains(record.target) &&
        (node.matches('input,select,textarea,.segment') || node.querySelector('input,select,textarea,.segment')))) {
        invalidate('输入控件或页面已替换，旧鉴别加密任务已取消。'); return;
      }
    }
  }
  async function run(action) {
    const owner = mounted;
    invalidate('正在执行配套引擎自检及鉴别加密运算…'); running = true; ownsControls = true; buttons();
    const runId = revision, sameInputs = inputSnapshot(owner);
    const active = () => {
      if (observer) inspectMutations(observer.takeRecords());
      if (revision !== runId || mounted !== owner || !owner.isConnected || current() !== owner) return false;
      if (!sameInputs()) { invalidate('输入或参数已改变，旧鉴别加密任务已取消。'); return false; }
      return true;
    };
    const lesson=globalThis.WorkspaceLearning,lessonToken=lesson?.start(pageId,action);
    const learningContext=lessonToken?{pageId,token:lessonToken,task:typeof activeOperation==='undefined'?null:activeOperation}:null;
    try {
      const m = mode(), size = Number(option('zucAuthTagSize')?.value);
      const values = { key: source('key'), hashKey: source('zucHashKey'), tagKey: m === 'MUR' ? source('zucTagKey') : new Uint8Array(), iv: source('iv'), input: source('input'), aad: source('zucAAD') };
      try{for(const [name,bytes]of Object.entries(values))lesson?.input(pageId,({hashKey:'zucHashKey',tagKey:'zucTagKey',aad:'zucAAD'})[name]||name,bytes,lessonToken);
        lesson?.step(pageId,{title:`读取ZUC-${m}鉴别加密材料`,principle:'AAD参与鉴别；密文与标签按C || T拼接。解密鉴别失败时不记录或返回明文。',values:Object.entries(values).map(([label,bytes])=>({label,bytes}))},lessonToken);}catch{}
      let nativeSteps=0;
      const send=async payload=>{const response=await nativeCryptoEngineRequest(payload,60000,payload.command==='selfTest'?null:learningContext);if(payload.command!=='selfTest')nativeSteps+=response?.learningSteps?.length||0;return response;};
      const result = await execute(send, m, action, values, size, active);
      if (!active() || !result) {lesson?.complete(pageId,lessonToken,null,Object.assign(Error('输入或页面已变化。'),{name:'AbortError'}));return;}
      const fallback = write('result', result.output);
      sealed = action === 'encrypt' ? result.output.slice() : null;
      const message = action === 'encrypt' ? `加密完成：密文 ${result.ciphertext.length} 字节 + 标签 ${size} 字节，结果为 C || T。` : `鉴别通过：明文 ${result.output.length} 字节。`;
      setStatus(message + (fallback ? ' 输出不能无损显示为字符串，已按十六进制保留。' : ''), fallback ? 'warn' : 'success');
      try{lesson?.step(pageId,{title:action==='encrypt'?'拼接密文与鉴别标签':'鉴别通过，返回明文',formula:action==='encrypt'?'输出 = C || T':'先验证T；通过后才输出M',principle:nativeSteps?'以下输出及有界内部观察来自本次配套原生运算；鉴别失败不会发布候选明文或秘密中间值。':'以下数据由配套原生引擎实际返回；本次未取得内部观察记录，未另算示例。',values:action==='encrypt'?[{label:'C',bytes:result.ciphertext},{label:'T',bytes:result.tag}]:[{label:'M',bytes:result.output}]},lessonToken);
        if(lesson?.activeId(pageId)===lessonToken){lesson.outputs(pageId,{result:result.output});if(action==='decrypt')lesson.verification(pageId,{authentication:true});}
        lesson?.complete(pageId,lessonToken,{fieldId:'result',value:control('result')?.value});}catch{}
    } catch (error) {
      lesson?.complete(pageId,lessonToken,null,error);
      if (active()) {
        write('result', null); sealed = null;
        const bad = control(({ hashKey: 'zucHashKey', tagKey: 'zucTagKey', aad: 'zucAAD' })[error.fieldId] || error.fieldId);
        if (bad) { bad.setAttribute('aria-invalid', 'true'); bad.dataset.zucError = ''; bad.focus(); }
        setStatus(`操作失败：${error.message || '密码引擎未返回有效结果'}。未输出明文。`, 'error');
      }
    } finally { if (active()) { running = false; buttons(); } }
  }
  function loadExample() {
    invalidate();
    const s = samples[mode()];
    if (!s) return;
    option('zucAuthTagSize').value = '16';
    for (const [id, name] of [['key', 'key'], ['zucHashKey', 'hashKey'], ['zucTagKey', 'tagKey'], ['iv', 'iv'], ['input', 'input'], ['zucAAD', 'aad']]) {
      const f = field(id), c = control(id);
      if (!f || !c) continue;
      setFieldSegmentActive(f, '十六进制'); c.value = s[name]; updateByteCount(f); rememberFieldState(f, pageId);
    }
    rememberToolOptionState(option('zucAuthTagSize').closest('[data-option-id]'), pageId);
    setStatus(`已载入标准附录 ${s.name}。预期密文：${s.ciphertext}；标签：${s.tag}。固定密钥和 IV 仅用于此示例。`);
  }
  window.addEventListener('click', event => {
    mount();
    if (!mounted || !mounted.contains(event.target)) return;
    const actionButton = event.target.closest('[data-run]'), action = actionButton?.dataset.run;
    if (authenticated() && event.target.closest('button')?.disabled) { event.preventDefault(); event.stopImmediatePropagation(); return; }
    if (authenticated() && ['encrypt', 'decrypt', 'mac', 'zuc-generate-parameters', 'zuc-standard-example', 'zuc-use-output'].includes(action)) {
      event.preventDefault(); event.stopImmediatePropagation();
      if (running || actionButton.disabled) return;
      if (action === 'zuc-generate-parameters') {
        invalidate();
        try {
          for (const id of ['key', 'zucHashKey', 'iv', ...(mode() === 'MUR' ? ['zucTagKey'] : [])]) write(id, crypto.getRandomValues(new Uint8Array(16)));
          setStatus('已独立生成各 16 字节的随机密钥分量和 IV。');
        } catch { setStatus('当前环境无法提供密码学随机数，未完成参数生成。', 'error'); }
      }
      else if (action === 'zuc-standard-example') loadExample();
      else if (action === 'zuc-use-output' && sealed) { if (!sealedMatchesDisplay()) { revokeChangedOutput(); return; } const value = sealed.slice(); invalidate(); setFieldSegmentActive(field('input'), '十六进制'); write('input', value); setStatus('已带入 C || T，点击“解密”进行鉴别。'); }
      else if (action === 'mac') { invalidate(); setStatus('GXM/MUR 是鉴别加密模式，请选择加密或解密。', 'error'); }
      else if (action === 'encrypt' || action === 'decrypt') void run(action);
      return;
    }
    if (!authenticated() || auxiliary(event.target)) return;
    const owner = mounted, version = revision, unchanged = inputSnapshot(owner);
    if (event.target.closest('.field button') || ['clean', 'clear'].includes(action)) queueMicrotask(() => {
      if (current() !== owner || mounted !== owner || revision !== version) return;
      if (['clean', 'clear'].includes(action) || !unchanged()) { invalidate(); sync(); }
      else revokeChangedOutput();
    });
  }, true);
  for (const type of ['input', 'change']) document.addEventListener(type, event => {
    mount();
    if (!mounted || !mounted.contains(event.target) || auxiliary(event.target)) return;
    if (outputOnly(event.target)) { if (authenticated()) revokeChangedOutput(); return; }
    const wasAuth = authenticated(), changedMode = !!event.target.closest('[data-option-id="zucAuthMode"], [data-option-id="algorithm"]');
    if (wasAuth || changedMode) invalidate();
    sync();
  });
  const host = document.getElementById('content');
  if (host) { observer = new MutationObserver(records => { inspectMutations(records); mount(); }); observer.observe(host, { childList: true, subtree: true }); }
  mount();
})();
