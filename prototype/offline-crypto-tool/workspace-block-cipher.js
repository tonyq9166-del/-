/* Focused repairs for the existing block-cipher page. Load after correctness
 * integration, before release-integrity. Reuses the existing cipher primitives.
 * GB multiplication reference: OpenSSL 3.5 EVP_EncryptInit xts_standard.
 */
(() => {
  'use strict';
  const GB = 'GB/T 17964-2021', IEEE = 'IEEE 1619', EXP = '实验扩展（非标准XTS）';
  const KEEP = '保留原始解密字节', STRIP = '按填充规则移除';
  const FULL = '已对齐仍追加整块', SKIP = '已对齐不追加';
  const streamModes = new Set(['CTR', 'OFB', 'CFB']);
  const fail = (message, fieldId) => Object.assign(Error(message), { fieldId });
  const learning=(method,...args)=>{try{return globalThis.WorkspaceLearning?.[method]?.(...args);}catch{return null;}};
  const passive=callback=>payload=>{try{callback?.(payload);}catch{/* Learning is a passive observer. */}};
  const blockSizeFor = algorithm => algorithm === 'SM4' || isAesAlgorithm(algorithm) ? 16 : 8;
  function profiles(algorithm) {
    if (algorithm === 'SM4') return [GB, IEEE];
    if (['AES', 'AES-128', 'AES-256'].includes(algorithm)) return [IEEE, EXP];
    return [EXP];
  }
  function profile(algorithm, key, selected) {
    if (![GB, IEEE, EXP].includes(selected)) throw fail('请选择明确的XTS配置。', 'padding');
    if (!profiles(algorithm).includes(selected)) throw fail('当前算法不在此XTS配置的已核验范围内，请选择实验扩展。', 'padding');
    const parts = splitXtsKeyMaterial(algorithm, key);
    if (selected === IEEE && isAesAlgorithm(algorithm) && ![16, 32].includes(parts.dataKey.length)) {
      throw fail('IEEE XTS-AES配置需要32或64字节双密钥；AES-192请显式选择实验扩展。', 'key');
    }
    if (parts.dataKey.every((byte, index) => byte === parts.tweakKey[index])) throw fail('XTS的K1与K2不能完全相同。', 'key');
    return parts;
  }
  const oldMultiply = multiplyXtsTweak;
  multiplyXtsTweak = (tweak, standard = IEEE) => {
    if (standard !== GB) {
      if (![IEEE, EXP].includes(standard)) throw fail('未知XTS配置。', 'padding');
      return oldMultiply(tweak);
    }
    if (tweak.length !== 16) throw fail('当前GB XTS配置需要16字节Tweak。', 'iv');
    const out = new Uint8Array(tweak.length);
    let carry = 0;
    for (let i = 0; i < tweak.length; i++) {
      out[i] = (tweak[i] >>> 1) | carry;
      carry = (tweak[i] & 1) << 7;
    }
    if (carry) out[0] ^= 0xe1;
    return out;
  };
  cryptXtsWholeBlocks = async (cipher, initial, data, action, standard = IEEE) => {
    const out = new Uint8Array(data.length);
    let tweak = initial;
    for (let offset = 0; offset < data.length; offset += cipher.blockSize) {
      out.set(await cryptXtsBlock(cipher, data.slice(offset, offset + cipher.blockSize), tweak, action), offset);
      cipher.learningStep?.({title:`XTS第${offset/cipher.blockSize+1}块`,formula:action==='encrypt'?'Cᵢ = E_K₁(Pᵢ XOR Tᵢ) XOR Tᵢ':'Pᵢ = D_K₁(Cᵢ XOR Tᵢ) XOR Tᵢ',principle:'两次异或使用同一Tweak，下一块按所选标准乘α。',values:[{label:'本块Tweak',bytes:tweak},{label:'输入块',bytes:data.subarray(offset,offset+cipher.blockSize)},{label:'输出块',bytes:out.subarray(offset,offset+cipher.blockSize)}]});
      tweak = multiplyXtsTweak(tweak, standard);
    }
    return out;
  };
  cryptXtsDataUnit = async (cipher, tweakCipher, data, tweakInput, action, label, standard = IEEE) => {
    const size = cipher.blockSize;
    if (!['encrypt', 'decrypt'].includes(action)) throw fail('XTS操作无效。', 'input');
    if (size !== tweakCipher.blockSize) throw fail('XTS两把密钥的分组长度不一致。', 'key');
    if (tweakInput.length !== size) throw fail(`${label}需要${size}字节Tweak，实际${tweakInput.length}字节。`, 'iv');
    if (data.length < size) throw fail(`${label}数据单元至少${size}字节，实际${data.length}字节。`, action === 'encrypt' ? 'plaintext' : 'ciphertext');
    // Engineering cap for this single-data-unit UI, not a claim about all XTS standards.
    if (data.length > 16 * 1024 * 1024) throw fail('本页单个XTS数据单元上限为16 MiB；请按实际扇区/数据单元分别处理。', action === 'encrypt' ? 'plaintext' : 'ciphertext');
    const tail = data.length % size;
    let tweak = await tweakCipher.encryptBlock(tweakInput);
    cipher.learningStep?.({title:'生成XTS首块Tweak',formula:'T₀ = E_K₂(TweakInput)',principle:`K₂用于产生Tweak，后续乘α采用${standard}约定。`,values:[{label:'Tweak输入',bytes:tweakInput},{label:'T₀',bytes:tweak}]});
    if (!tail) return cryptXtsWholeBlocks(cipher, tweak, data, action, standard);
    const out = new Uint8Array(data.length), last = data.length - tail - size;
    for (let offset = 0; offset < last; offset += size) {
      out.set(await cryptXtsBlock(cipher, data.slice(offset, offset + size), tweak, action), offset);
      cipher.learningStep?.({title:`XTS第${offset/size+1}块`,formula:action==='encrypt'?'Cᵢ = E_K₁(Pᵢ XOR Tᵢ) XOR Tᵢ':'Pᵢ = D_K₁(Cᵢ XOR Tᵢ) XOR Tᵢ',principle:'本块完成后按所选标准更新Tweak。',values:[{label:'本块Tweak',bytes:tweak},{label:'输入块',bytes:data.subarray(offset,offset+size)},{label:'输出块',bytes:out.subarray(offset,offset+size)}]});
      tweak = multiplyXtsTweak(tweak, standard);
    }
    const next = multiplyXtsTweak(tweak, standard);
    if (action === 'encrypt') {
      const temporary = await cryptXtsBlock(cipher, data.slice(last, last + size), tweak, action);
      const stolen = new Uint8Array(size);
      stolen.set(data.slice(last + size)); stolen.set(temporary.slice(tail), tail);
      out.set(await cryptXtsBlock(cipher, stolen, next, action), last);
      out.set(temporary.slice(0, tail), last + size);
      cipher.learningStep?.({title:'XTS末尾密文窃取',formula:'CC=XTS(P_last,T)；C_tail=MSB_tail(CC)；PP=P_tail || CC[tail:]；C_last=XTS(PP,αT)',principle:'不足一整块的尾部借用前一块密文，最终输出与原数据单元等长，不追加填充。',values:[{label:'末整块Tweak',bytes:tweak},{label:'尾部Tweak',bytes:next},{label:'临时密文CC',bytes:temporary},{label:'重组分组PP',bytes:stolen},{label:'末两段输出',bytes:out.subarray(last)}]});
    } else {
      const stolen = await cryptXtsBlock(cipher, data.slice(last, last + size), next, action);
      const temporary = new Uint8Array(size);
      temporary.set(data.slice(last + size)); temporary.set(stolen.slice(tail), tail);
      out.set(await cryptXtsBlock(cipher, temporary, tweak, action), last);
      out.set(stolen.slice(0, tail), last + size);
      cipher.learningStep?.({title:'XTS逆向恢复窃取尾部',formula:'PP=XTS⁻¹(C_last,αT)；P_tail=MSB_tail(PP)；CC=C_tail || PP[tail:]；P_last=XTS⁻¹(CC,T)',principle:'先还原重组块，再恢复被窃取的字节和原来的末尾整块。',values:[{label:'末整块Tweak',bytes:tweak},{label:'尾部Tweak',bytes:next},{label:'恢复重组块PP',bytes:stolen},{label:'恢复临时密文CC',bytes:temporary},{label:'末两段明文',bytes:out.subarray(last)}]});
    }
    return out;
  };
  computeXtsCipherResult = async (algorithm, key, data, iv, action, standard = profiles(algorithm)[0], current, learningStep) => {
    const { dataKey, tweakKey } = profile(algorithm, key, standard);
    const cipher = await createBlockCipher(algorithm, dataKey), tweak = await createBlockCipher(algorithm, tweakKey);
    if(typeof learningStep==='function'){
      cipher.learningStep=passive(learningStep);
      tweak.learningStep=passive(payload=>learningStep(payload.title?{...payload,title:`XTS Tweak · ${payload.title}`}:payload));
    }
    cipher.learningStep?.({title:'拆分XTS双密钥',formula:'Key = K₁ || K₂',principle:'K₁负责数据分组，K₂负责Tweak，二者长度相同且不可完全相同。',values:[{label:'数据密钥K₁',bytes:dataKey},{label:'Tweak密钥K₂',bytes:tweakKey}]});
    return cryptXtsDataUnit(cipher, tweak, data, iv, action, `${algorithm}-XTS ${standard} `, standard);
  };
  const oldRemove = removeBlockPadding;
  removeBlockPadding = (bytes, padding, size = 16) => {
    if (padding !== 'ISO7816-4') return oldRemove(bytes, padding, size);
    if (!bytes.length || bytes.length % size) throw Error('ISO7816-4填充数据长度不合法。');
    const lower = bytes.length - size;
    let end = bytes.length - 1;
    while (end >= lower && bytes[end] === 0) end--;
    if (end < lower || bytes[end] !== 0x80) throw Error('ISO7816-4填充标记必须位于最后一个分组内。');
    return bytes.slice(0, end);
  };
  async function classic(algorithm, mode, key, data, iv, action, padding, unpad = STRIP, aligned = FULL, learningStep) {
    const step=passive(learningStep);
    if (streamModes.has(mode)) {
      const cipher=await createBlockCipher(algorithm,key);if(typeof learningStep==='function')cipher.learningStep=step;
      return mode==='CTR'?cryptCtr(cipher,data,iv):mode==='OFB'?cryptOfb(cipher,data,iv):cryptCfb(cipher,data,iv,action);
    }
    if (!['ECB', 'CBC'].includes(mode)) throw fail('分组模式无效。', 'mode');
    if (!blockCipherPaddingOptions.includes(padding)) throw fail('填充方式无效。', 'padding');
    if (![KEEP, STRIP].includes(unpad) || ![FULL, SKIP].includes(aligned)) throw fail('填充处理选项无效。', 'padding');
    const cipher = await createBlockCipher(algorithm, key), size = cipher.blockSize;
    if(typeof learningStep==='function')cipher.learningStep=step;
    const ambiguous = ['ZeroPadding', 'SpacePadding'].includes(padding);
    let input = data;
    if (action === 'encrypt') input = ambiguous && aligned === SKIP && data.length % size === 0 ? data : applyBlockPadding(data, padding, size);
    if(action==='encrypt')step({title:'准备分组输入与填充',formula:'分组输入 = 原文 || 填充字节',principle:`本次${padding}；${aligned}。模式按${size}字节分组处理。`,values:[{label:'原文长度（字节）',text:String(data.length)},{label:'实际追加字节',bytes:input.subarray(data.length)},{label:'填充后输入',bytes:input}]});
    const raw = mode === 'ECB' ? await cryptEcb(cipher, input, action, 'NoPadding') : await cryptCbc(cipher, input, iv, action, 'NoPadding');
    if (action === 'encrypt' || unpad === KEEP || (ambiguous && aligned === SKIP && !raw.length)) return raw;
    const result=removeBlockPadding(raw, padding, size);
    step({title:'校验并移除填充',formula:'明文 = 原始解密字节[0 : 去填充后的长度]',principle:`按${padding}检查末尾；零/空格填充无法区分原文尾部与填充。`,values:[{label:'原始解密结果',bytes:raw},{label:'移除的尾部',bytes:raw.subarray(result.length)},{label:'最终明文',bytes:result}]});
    return result;
  }
  const currentPage = () => typeof document === 'undefined' ? null : document.querySelector('.tool-page[data-tool-id="block-cipher"]');
  const revisions = new WeakMap();
  let sequence = 0;
  const oldCompute = computeBlockCipherResult;
  computeBlockCipherResult = async (pageId, action, config) => {
    if (pageId !== 'block-cipher') return oldCompute(pageId, action, config);
    if (!['encrypt', 'decrypt'].includes(action)) throw Error('分组密码操作无效。');
    const token=learning('activeId',pageId),step=payload=>learning('step',pageId,payload,token);
    const page = currentPage(), version = page ? revisions.get(page) || 0 : 0, job = ++sequence;
    const algorithm = activeOption('algorithm') || 'SM4', mode = activeOption('mode') || 'ECB';
    const padding = activeOption('padding') || 'PKCS7';
    const unpad = activeOption('bcUnpad') || STRIP, aligned = activeOption('bcAligned') || FULL;
    const source = action === 'encrypt' ? 'plaintext' : 'ciphertext', target = action === 'encrypt' ? 'ciphertext' : 'plaintext';
    const controls = page ? [...page.querySelectorAll('input,textarea,select')].map(e => [e, e.value]) : [];
    const check = () => {
      if (sequence !== job || (page && (!page.isConnected || currentPage() !== page || (revisions.get(page) || 0) !== version || controls.some(([e, v]) => !e.isConnected || e.value !== v)))) {
        throw Object.assign(Error('输入、参数或页面已变化，未采用旧计算结果。'), { name: 'AbortError' });
      }
    };
    const read = id => { try { return new Uint8Array(bytesFromField(id)); } catch (e) { e.fieldId = id; throw e; } };
    const key = read('key'), data = read(source), iv = mode === 'ECB' ? new Uint8Array() : read('iv');
    for(const [name,bytes] of Object.entries({key,[source]:data,...(mode==='ECB'?{}:{iv})}))learning('input',pageId,name,bytes,token);
    try { mode === 'XTS' ? profile(algorithm, key, padding) : validateAlgorithmKeyLength(algorithm, key); }
    catch (e) { e.fieldId ||= 'key'; throw e; }
    if (mode !== 'ECB' && iv.length !== blockSizeFor(algorithm)) throw fail(`需要${blockSizeFor(algorithm)}字节${mode === 'XTS' ? 'Tweak' : 'IV/计数块'}，实际${iv.length}字节。`, 'iv');
    let result;
    try {
      result = mode === 'XTS' ? await computeXtsCipherResult(algorithm, key, data, iv, action, padding, undefined, step) : await classic(algorithm, mode, key, data, iv, action, padding, unpad, aligned, step);
    } catch (e) { check(); e.fieldId ||= source; throw e; }
    check();
    learning('outputs',pageId,{[target]:result});
    let format = getActiveSegment(fieldById(target)) || '十六进制', value, fallback = false;
    try { value = encodeBytes(result, format); }
    catch (e) {
      if (e.code !== 'LOSSY_TEXT') throw e;
      format = '十六进制'; value = encodeBytes(result, format); fallback = true;
    }
    check();
    if (typeof clearStoredUploadForField === 'function') clearStoredUploadForField(pageId, target);
    else globalThis.WorkspaceProductivity?.clearInputFile?.(pageId, target);
    if (fallback && typeof setFieldSegmentActive === 'function') setFieldSegmentActive(fieldById(target), format);
    if (page) {
      const field = page.querySelector(`[data-field-id="${target}"]`);
      let note = field?.querySelector('.bc-result-note');
      if (field && !note) { note = document.createElement('p'); note.className = 'bc-result-note'; note.setAttribute('role', 'status'); field.append(note); }
      const treatment = mode === 'XTS' ? padding : streamModes.has(mode) ? '无填充' : action === 'decrypt' && unpad === KEEP ? '原始字节，未校验/移除填充' : padding;
      if (note) { note.textContent = `${algorithm}/${mode} · ${data.length} → ${result.length} 字节 · ${treatment}${fallback ? ' · 非UTF-8结果已保留为Hex' : ''}`; note.title = note.textContent; }
    }
    return { fieldId: target, value };
  };
  globalThis.WorkspaceBlockCipher = Object.freeze({ profiles, profile, classic, GB, IEEE, EXP, KEEP, STRIP, FULL, SKIP });
  if (typeof document === 'undefined') return;

  // Keep additional options in one collapsed row; no global banner or modal.
  const oldConfig = toolConfigFor;
  toolConfigFor = id => {
    const config = oldConfig(id);
    if (id !== 'block-cipher' || !config) return config;
    return { ...config, options: [...config.options.map(o => o.id === 'padding' ? { ...o, values: [...blockCipherPaddingOptions, GB, IEEE, EXP] } : o),
      selectOptionGroup('bcUnpad', '解密输出', [STRIP, KEEP], STRIP),
      selectOptionGroup('bcAligned', '零/空格填充对齐策略', [FULL, SKIP], FULL)],
      fields: config.fields.map(f => f.id === 'iv' ? { ...f, required: false } : f) };
  };
  const mounted = new WeakMap();
  const prefs = () => typeof formStateFor === 'function' ? (formStateFor('block-cipher').blockCipherPreferences ||= {}) : fallbackPrefs;
  const fallbackPrefs = {};
  function text(element, value) { if (element && element.textContent !== value) element.textContent = value; }
  function help(field, value) {
    const element = field?.querySelector('.field-help');
    if (!element) return;
    element.dataset.defaultHelp = value;
    if (!element.classList.contains('error')) text(element, value);
  }
  syncBlockCipherXtsUi = () => {
    const page = currentPage(); if (!page) return;
    const memory = prefs(), previous = mounted.get(page);
    const mode = activeOption('mode') || 'ECB', algorithm = activeOption('algorithm') || 'SM4', size = blockSizeFor(algorithm);
    const group = id => page.querySelector(`.tool-option[data-option-id="${id}"]`);
    const padding = group('padding'), select = padding?.querySelector('select');
    if (select) {
      memory.xts ||= {};
      if (!previous && mode === 'XTS' && profiles(algorithm).includes(select.value) && !memory.xts[algorithm]) memory.xts[algorithm] = select.value;
      if (previous?.kind === 'normal' && blockCipherPaddingOptions.includes(select.value)) memory.padding = select.value;
      if (previous?.kind === 'xts' && profiles(previous.algorithm).includes(select.value)) memory.xts[previous.algorithm] = select.value;
      if (!previous && !memory.padding && blockCipherPaddingOptions.includes(select.value)) memory.padding = select.value;
      const kind = mode === 'XTS' ? 'xts' : streamModes.has(mode) ? 'stream' : 'normal';
      const options = kind === 'xts' ? profiles(algorithm) : kind === 'stream' ? ['NoPadding'] : blockCipherPaddingOptions;
      const desired = kind === 'xts' ? memory.xts[algorithm] || options[0] : kind === 'normal' ? memory.padding || options[0] : 'NoPadding';
      // setSelectValues preserves a valid current value, so explicitly select the
      // remembered value on mode/algorithm transitions, then save the new state.
      setSelectValues(select, options, desired);
      if (!previous || previous.kind !== kind || previous.algorithm !== algorithm) select.value = options.includes(desired) ? desired : options[0];
      select.disabled = kind === 'stream';
      text(padding.querySelector('span'), kind === 'xts' ? 'XTS配置' : '填充');
      select.setAttribute('aria-label', kind === 'xts' ? 'XTS配置' : '填充');
      if (kind === 'stream') text(select.options[0], '无填充（按字节处理）');
      if (kind === 'normal') memory.padding = select.value;
      if (kind === 'xts') memory.xts[algorithm] = select.value;
      mounted.set(page, { kind, algorithm });
      if (typeof rememberToolOptionState === 'function') rememberToolOptionState(padding, 'block-cipher');
    }
    const cfb = group('mode')?.querySelector('option[value="CFB"]'); text(cfb, `CFB${size * 8}`);
    const iv = page.querySelector('[data-field-id="iv"]');
    if (iv) {
      iv.hidden = mode === 'ECB';
      if (iv.hidden && typeof clearFieldError === 'function') clearFieldError(iv);
      const label = mode === 'XTS' ? 'Tweak' : mode === 'CTR' ? '初始计数块' : '初始向量（IV）';
      text(iv.querySelector('.field-label span'), label);
      const control = getFieldControl(iv); if (control) control.placeholder = `${size}字节${label}`;
      const generator = iv.querySelector('[data-action="generate-iv"]'); text(generator, mode === 'XTS' ? '生成Tweak' : mode === 'CTR' ? '生成计数块' : '生成IV');
      help(iv, mode === 'CTR' ? `${size}字节完整计数块；末字节起大端递增，不另拆Nonce。` : mode === 'CFB' ? `${size}字节IV；使用CFB${size * 8}全分组反馈，不是CFB8。` : `${size}字节；按当前输入编码解析。`);
    }
    const keyField = page.querySelector('[data-field-id="key"]');
    const lengths = allowedKeyLengthsForAlgorithm(algorithm).map(n => mode === 'XTS' ? n * 2 : n)
      .filter(n => mode !== 'XTS' || select?.value !== IEEE || !isAesAlgorithm(algorithm) || [32, 64].includes(n));
    help(keyField, mode === 'XTS' ? `K1 || K2，合计${lengths.join('/')}字节；两半必须不同。范围见“参数说明”。` : `密钥${lengths.join('/')}字节${algorithm === 'RC2' ? '；有效密钥位数固定为输入字节数×8' : ''}。`);
    let detail = page.querySelector('.bc-details');
    if (!detail) {
      const anchor = page.querySelector('.tool-options');
      if (!anchor) return;
      detail = document.createElement('details'); detail.className = 'bc-details';
      const summary = document.createElement('summary'); summary.textContent = '参数说明与去填充设置'; detail.append(summary);
      const body = document.createElement('div'); body.className = 'bc-detail-body'; detail.append(body);
      const rule = document.createElement('p'); rule.className = 'bc-rule'; body.append(rule);
      anchor.after(detail);
    }
    const body = detail.querySelector('.bc-detail-body');
    for (const id of ['bcUnpad', 'bcAligned']) {
      const option = group(id); if (!option) continue;
      if (option.parentNode !== body) body.append(option);
      option.hidden = !['ECB', 'CBC'].includes(mode) || (id === 'bcAligned' && !['ZeroPadding', 'SpacePadding'].includes(select?.value));
    }
    const rule = mode === 'XTS' ? `${select?.value === EXP ? '实验扩展沿用历史IEEE式乘α；不声称符合XTS标准。' : select?.value === IEEE && algorithm === 'SM4' ? 'SM4使用IEEE 1619-2007乘α约定，仅表示互操作配置。' : '按所选配置执行乘α和尾部窃取，不使用分组填充。'} 一次输入是一个数据单元，上限16 MiB；不是自动分扇区的整个磁盘/文件。` : streamModes.has(mode) ? `${mode === 'CFB' ? `CFB${size * 8}全分组反馈` : mode === 'CTR' ? `${size * 8}位完整计数块，大端递增` : 'OFB按字节处理'}；不使用填充。` : ['ZeroPadding', 'SpacePadding'].includes(select?.value) ? `自动去填充会移除全部尾部${select.value === 'ZeroPadding' ? '00' : '20'}，无法区分原文尾部与填充；需要保留时选择“${KEEP}”。对齐策略仅用于这两种填充。` : '保留原始解密字节时不验证或移除填充；PKCS5在16字节分组上沿用历史PKCS7式兼容行为。';
    text(detail.querySelector('.bc-rule'), rule);
  };
  const changed = event => {
    const page = event.target.closest?.('.tool-page[data-tool-id="block-cipher"]'); if (!page) return;
    revisions.set(page, (revisions.get(page) || 0) + 1);
    for (const note of page.querySelectorAll('.bc-result-note')) { note.textContent = '输入或参数已变化，请重新执行。'; note.title = note.textContent; }
  };
  document.addEventListener('input', changed, true);
  document.addEventListener('change', changed, true);
  document.addEventListener('click', e => {
    const segment = e.target.closest?.('.segment');
    // Keep the page guard consistent with the cooperative XTS guard.
    if (segment?.classList.contains('active') || segment?.disabled) return;
    if (segment || e.target.closest?.('[data-run="clear"],[data-run="clean"]')) changed(e);
  }, true);
  syncBlockCipherXtsUi();
})();
