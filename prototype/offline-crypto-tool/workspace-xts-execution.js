/* Cooperative execution for the existing XTS page and helpers. Reuses the
 * installed block primitives, tweak multiplication and profile validation. */
(() => {
  'use strict';
  const P = globalThis.WorkspaceBlockCipher;
  if (!P) throw Error('XTS配置模块未加载。');
  const MAX_BYTES = 16 * 1024 * 1024, YIELD_BLOCKS = 256;
  const revisions = new WeakMap(), ownedChecks = new WeakSet(), cipherJobs = new WeakMap(); let generation = 0;
  const pageNow = () => typeof document === 'undefined' ? null : document.querySelector('.tool-page[data-tool-id="block-cipher"]');
  const invalid = message => { throw Error(message); };
  function observe(cipher, payload) {
    if (typeof cipher.learningStep !== 'function') return;
    try { cipher.learningStep({...payload,values:(payload.values||[]).map(value=>value.bytes instanceof Uint8Array?{...value,bytes:new Uint8Array(value.bytes)}:{...value})}); } catch { /* Observation must not affect the real operation. */ }
  }
  const bytes = (value, label, length) => {
    if (!(value instanceof Uint8Array) || (length !== undefined && value.length !== length)) invalid(`${label}必须是${length === undefined ? '完整' : length}字节Uint8Array，未采用缺失或畸形结果。`);
    return new Uint8Array(value);
  };
  function makeCheck(extra, interactive = false) {
    if (extra !== undefined && typeof extra !== 'function') invalid('XTS检查回调必须为函数。');
    if (extra && ownedChecks.has(extra)) return extra;
    const page = interactive ? pageNow() : null, revision = page ? revisions.get(page) || 0 : 0;
    // Direct helper calls do not cancel each other; only the interactive page
    // has a single result owner. The original page guard still runs afterwards.
    const job = page ? ++generation : null;
    const controls = page ? [...page.querySelectorAll('input,textarea,select')].map(e => [e, e.value]) : [];
    const operation = !interactive || typeof activeOperation === 'undefined' ? null : activeOperation;
    const check = () => {
      extra?.();
      if (page && (job !== generation || !page.isConnected || pageNow() !== page || (revisions.get(page) || 0) !== revision || controls.some(([e, value]) => !e.isConnected || e.value !== value)))
        throw Object.assign(Error('XTS输入、参数或页面已变化，已停止计算，未采用旧结果。'), { name: 'AbortError', code: 'ABORT_ERR' });
      if (operation && typeof activeOperation !== 'undefined' && operation !== activeOperation)
        throw Object.assign(Error('XTS所属任务已结束或更换，未采用旧结果。'), { name: 'AbortError', code: 'ABORT_ERR' });
      if (operation && typeof checkOperationCancellation === 'function') checkOperationCancellation();
    };
    ownedChecks.add(check); return check;
  }
  function runner(check) {
    let blocks = 0;
    return async () => {
      check();
      if (++blocks % YIELD_BLOCKS === 0) { await new Promise(resolve => setTimeout(resolve, 0)); check(); }
    };
  }
  function checkedCipher(cipher, size, check) {
    if (!cipher || cipher.blockSize !== size || typeof cipher.encryptBlock !== 'function' || typeof cipher.decryptBlock !== 'function') invalid('XTS分组密码接口不完整。');
    const invoke = async (method, input, label) => {
      check(); const block = bytes(input, '分组输入', size);
      // Different wrappers may share the same primitive and its result buffer.
      // Own sync output before yielding; serialize async calls until the prior
      // output is copied. A rejected/cancelled call must release its successor.
      const previous = cipherJobs.get(cipher);
      let release;
      const finished = new Promise(resolve => { release = resolve; });
      cipherJobs.set(cipher, finished);
      try {
        if (previous) await previous;
        check();
        const pending = cipher[method](block);
        const out = bytes(pending instanceof Uint8Array ? pending : await pending, label, size);
        check(); return out;
      } finally {
        release();
        if (cipherJobs.get(cipher) === finished) cipherJobs.delete(cipher);
      }
    };
    return {
      blockSize: size,
      get learningStep() { return cipher.learningStep; },
      encryptBlock: input => invoke('encryptBlock', input, '分组加密结果'),
      decryptBlock: input => invoke('decryptBlock', input, '分组解密结果')
    };
  }
  function configuration(cipher, data, action, standard) {
    if (![P.GB, P.IEEE, P.EXP].includes(standard)) invalid('XTS配置未明确选择。');
    if (!['encrypt', 'decrypt'].includes(action)) invalid('XTS操作无效。');
    const size = cipher?.blockSize;
    if (![8, 16].includes(size) || (standard !== P.EXP && size !== 16)) invalid('XTS分组长度与所选配置不一致。');
    if (!(data instanceof Uint8Array) || data.length < size || data.length > MAX_BYTES) invalid(`XTS数据单元须为${size}字节至16 MiB的完整字节数组。`);
    return size;
  }
  async function whole(cipher, initial, input, action, standard, check, step) {
    const out = new Uint8Array(input.length); let tweak = initial;
    for (let offset = 0; offset < input.length; offset += cipher.blockSize) {
      check();
      const block = await cryptXtsBlock(cipher, input.slice(offset, offset + cipher.blockSize), tweak, action);
      check(); out.set(bytes(block, 'XTS分组结果', cipher.blockSize), offset);
      observe(cipher,{title:`XTS第${offset/cipher.blockSize+1}块`,formula:action==='encrypt'?'Cᵢ = E_K₁(Pᵢ XOR Tᵢ) XOR Tᵢ':'Pᵢ = D_K₁(Cᵢ XOR Tᵢ) XOR Tᵢ',principle:'数据分组在真实调用路径处理；下一块按所选配置更新Tweak。',values:[{label:'本块Tweak',bytes:tweak},{label:'输入分组',bytes:input.subarray(offset,offset+cipher.blockSize)},{label:'输出分组',bytes:block}]});
      tweak = bytes(multiplyXtsTweak(tweak, standard), '下一Tweak', cipher.blockSize);
      await step();
    }
    check(); return out;
  }
  cryptXtsWholeBlocks = async (cipher, initial, data, action, standard = P.IEEE, current) => {
    const size = configuration(cipher, data, action, standard);
    if (data.length % size) invalid('XTS整块入口不能丢弃或补齐尾部字节。');
    const input = bytes(data, 'XTS数据'), tweak = bytes(initial, 'Tweak', size), check = makeCheck(current);
    check(); return whole(checkedCipher(cipher, size, check), tweak, input, action, standard, check, runner(check));
  };
  cryptXtsDataUnit = async (cipher, tweakCipher, data, tweakInput, action, label, standard = P.IEEE, current) => {
    const size = configuration(cipher, data, action, standard), check = makeCheck(current), step = runner(check);
    const input = bytes(data, 'XTS数据'), iv = bytes(tweakInput, 'Tweak输入', size);
    const c = checkedCipher(cipher, size, check), t = checkedCipher(tweakCipher, size, check);
    check(); let tweak = await t.encryptBlock(iv); check();
    observe(c,{title:'生成XTS首块Tweak',formula:'T₀ = E_K₂(TweakInput)',principle:'K₂仅用于生成Tweak，K₁处理数据分组。',values:[{label:'Tweak输入',bytes:iv},{label:'T₀',bytes:tweak}]});
    const tail = input.length % size;
    if (!tail) return whole(c, tweak, input, action, standard, check, step);
    const out = new Uint8Array(input.length), last = input.length - tail - size;
    for (let offset = 0; offset < last; offset += size) {
      const block = await cryptXtsBlock(c, input.slice(offset, offset + size), tweak, action);
      check(); out.set(bytes(block, 'XTS分组结果', size), offset);
      observe(c,{title:`XTS第${offset/size+1}块`,formula:action==='encrypt'?'Cᵢ = E_K₁(Pᵢ XOR Tᵢ) XOR Tᵢ':'Pᵢ = D_K₁(Cᵢ XOR Tᵢ) XOR Tᵢ',principle:'末尾不完整块之前的普通数据分组。',values:[{label:'本块Tweak',bytes:tweak},{label:'输入分组',bytes:input.subarray(offset,offset+size)},{label:'输出分组',bytes:block}]});
      tweak = bytes(multiplyXtsTweak(tweak, standard), '下一Tweak', size); await step();
    }
    const next = bytes(multiplyXtsTweak(tweak, standard), '下一Tweak', size);
    if (action === 'encrypt') {
      const temporary = bytes(await cryptXtsBlock(c, input.slice(last, last + size), tweak, action), 'XTS窃取分组', size); check();
      const stolen = new Uint8Array(size); stolen.set(input.slice(last + size)); stolen.set(temporary.slice(tail), tail);
      out.set(bytes(await cryptXtsBlock(c, stolen, next, action), 'XTS末分组', size), last); check();
      out.set(temporary.slice(0, tail), last + size);
      observe(c,{title:'XTS末尾密文窃取',formula:'CC=XTS(P_last,T)；C_tail=MSB_tail(CC)；PP=P_tail || CC[tail:]；C_last=XTS(PP,αT)',principle:'不足一整块的尾部借用前一块密文字节；完整结果等长且不填充。',values:[{label:'末整块Tweak',bytes:tweak},{label:'尾部Tweak',bytes:next},{label:'临时密文CC',bytes:temporary},{label:'重组分组PP',bytes:stolen},{label:'末两段输出',bytes:out.subarray(last)}]});
    } else {
      const stolen = bytes(await cryptXtsBlock(c, input.slice(last, last + size), next, action), 'XTS窃取分组', size); check();
      const temporary = new Uint8Array(size); temporary.set(input.slice(last + size)); temporary.set(stolen.slice(tail), tail);
      out.set(bytes(await cryptXtsBlock(c, temporary, tweak, action), 'XTS末分组', size), last); check();
      out.set(stolen.slice(0, tail), last + size);
      observe(c,{title:'XTS逆向恢复窃取尾部',formula:'PP=XTS⁻¹(C_last,αT)；P_tail=MSB_tail(PP)；CC=C_tail || PP[tail:]；P_last=XTS⁻¹(CC,T)',principle:'先还原重组分组，再恢复原末尾整块及尾部字节。',values:[{label:'末整块Tweak',bytes:tweak},{label:'尾部Tweak',bytes:next},{label:'重组分组PP',bytes:stolen},{label:'临时密文CC',bytes:temporary},{label:'末两段明文',bytes:out.subarray(last)}]});
    }
    check(); return out;
  };
  computeXtsCipherResult = async (algorithm, key, data, iv, action, standard = P.profiles(algorithm)[0], current, learningStep) => {
    // Snapshot BEFORE the first asynchronous primitive is created.
    if (!(data instanceof Uint8Array) || data.length > MAX_BYTES) invalid('XTS数据单元超过16 MiB或不是完整字节数组。');
    const keys = bytes(key, 'XTS双密钥'), input = bytes(data, 'XTS数据'), tweakInput = bytes(iv, 'Tweak输入');
    const check = makeCheck(current, true); check();
    const { dataKey, tweakKey } = P.profile(algorithm, keys, standard);
    const cipher = await createBlockCipher(algorithm, dataKey); check();
    const tweakCipher = await createBlockCipher(algorithm, tweakKey); check();
    if(typeof learningStep==='function'){
      cipher.learningStep=payload=>{try{learningStep(payload);}catch{}};
      tweakCipher.learningStep=payload=>{try{learningStep(payload.title?{...payload,title:`XTS Tweak · ${payload.title}`}:payload);}catch{}};
      observe(cipher,{title:'拆分XTS双密钥',formula:'Key = K₁ || K₂',principle:'K₁用于数据分组，K₂用于Tweak，两半长度相同且值不同。',values:[{label:'数据密钥K₁',bytes:dataKey},{label:'Tweak密钥K₂',bytes:tweakKey}]});
    }
    // Pass the same task check without creating a second interactive owner.
    return cryptXtsDataUnit(cipher, tweakCipher, input, tweakInput, action, `${algorithm}-XTS ${standard}`, standard, check);
  };
  if (typeof document !== 'undefined') {
    const changed = event => {
      const page = event.target.closest?.('.tool-page[data-tool-id="block-cipher"]');
      if (page) revisions.set(page, (revisions.get(page) || 0) + 1);
    };
    for (const name of ['input', 'change']) document.addEventListener(name, changed, true);
    document.addEventListener('click', event => {
      const segment = event.target.closest?.('.segment');
      // Selecting the already active encoding does not change the message.
      if (segment?.classList.contains('active') || segment?.disabled) return;
      if (segment || event.target.closest?.('[data-run="clear"],[data-run="clean"]')) changed(event);
    }, true);
  }
  globalThis.WorkspaceXtsExecution = Object.freeze({ MAX_BYTES, YIELD_BLOCKS });
})();
