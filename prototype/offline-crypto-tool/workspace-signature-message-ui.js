/* Message presence on the existing CMS/SM9 signing pages. All cryptography
 * remains in nativeCryptoEngineRequest; no local signature substitute. */
(() => {
  'use strict';
  const presenceId = 'messagePresence';
  const modes = ['按输入自动判断', '已提供（允许0字节）', '未提供'];
  const pages = new Set(['attach-detach', 'sm9']);
  const revisions = new WeakMap(), sequences = new Map();
  const isResult = e => !!e?.closest?.('[data-field-id="result"]');
  const pageFor = id => typeof document === 'undefined' ? null : document.querySelector(`.tool-page[data-tool-id="${id}"]`);
  const error = (message, id = 'input') => Object.assign(Error(message), { fieldId: id });
  const bytes = value => {
    if (!(value instanceof Uint8Array)) throw error('消息读取未返回字节数据。');
    return new Uint8Array(value);
  };
  const fileFor = id => globalThis.WorkspaceProductivity?.getInputFile?.(id, 'input')?.file ||
    fieldById('input')?.querySelector?.('input[type=file]')?.files?.[0] || null;
  const storedFor = id => typeof storedUploadForField === 'function' ? storedUploadForField(id, 'input') : null;
  function begin(id) {
    const sequence = (sequences.get(id) || 0) + 1; sequences.set(id, sequence);
    const page = pageFor(id), revision = page ? revisions.get(page) || 0 : 0;
    const controls = page ? [...page.querySelectorAll('input,select,textarea')].filter(e => !isResult(e)) : [];
    const values = controls.map(e => [e.value, e.checked, [...(e.files || [])]]);
    const segments = page ? [...page.querySelectorAll('.segment')].filter(e => !isResult(e)) : [];
    const active = segments.map(e => e.classList.contains('active'));
    const file = page ? fileFor(id) : null, stored = page ? storedFor(id) : null;
    return () => {
      const stale = sequences.get(id) !== sequence || (page && (!page.isConnected || pageFor(id) !== page ||
        (revisions.get(page) || 0) !== revision || fileFor(id) !== file || storedFor(id) !== stored ||
        !controls.every((e, i) => e.isConnected && e.value === values[i][0] && e.checked === values[i][1] &&
          [...(e.files || [])].length === values[i][2].length && values[i][2].every((f, j) => e.files[j] === f)) ||
        !segments.every((e, i) => e.isConnected && e.classList.contains('active') === active[i])));
      if (stale) throw Object.assign(Error('消息、参数或页面已变化，未采用旧签名任务结果。'), { name: 'AbortError' });
    };
  }
  async function message(id) {
    const selected = activeOption(presenceId) || modes[0];
    if (!modes.includes(selected)) throw error('原文提供状态无效。', presenceId);
    const file = fileFor(id), stored = storedFor(id);
    // Read the exact source once; an empty File is still an explicit source.
    const data = file ? bytes(new Uint8Array(await file.arrayBuffer())) : stored?.bytes instanceof Uint8Array ?
      bytes(stored.bytes) : bytes(bytesFromField('input'));
    const supplied = !!file || !!(stored?.bytes instanceof Uint8Array) || data.length > 0;
    if (selected === modes[2] && supplied) throw error('已选择未提供原文，但仍有消息材料；请清空或更改提供状态。');
    if (selected === modes[2] || (!supplied && selected !== modes[1])) {
      throw error('请提供原文；零字节消息可选择“已提供（允许0字节）”或上传空文件。');
    }
    return data;
  }
  function output(data, key, label, allowEmpty = false) {
    if (typeof data?.[key] !== 'string') throw error(`${label}返回字段无效，未采用结果。`, key);
    if (data[key] === '' && allowEmpty) return new Uint8Array();
    return bytes(cryptoEngineBytes(data[key], label));
  }
  function publish(fieldId, value, pageId) {
    const field = fieldById(fieldId);
    let text, fallback = false;
    try { text = sm9EncodeForField(fieldId, value); }
    catch (e) {
      if (e.code !== 'LOSSY_TEXT') throw e;
      text = encodeBytes(value, '十六进制'); fallback = true;
    }
    // A recovered message/new signature replaces that field's source, not just
    // its text preview. Otherwise an older uploaded File can win the next read.
    if (typeof clearStoredUploadForField === 'function') clearStoredUploadForField(pageId, fieldId);
    else globalThis.WorkspaceProductivity?.clearInputFile?.(pageId, fieldId);
    for (const input of field?.querySelectorAll?.('input[type=file]') || []) input.value = '';
    if (fallback) setFieldSegmentActive(field, '十六进制');
    setFieldValue(fieldId, text);
    // This is a real output of this guarded native operation, including an
    // attached message written into a field that is also an optional input.
    try { globalThis.WorkspaceLearning?.outputs?.(pageId,{[fieldId]:value},globalThis.WorkspaceLearning?.activeId?.(pageId)); } catch {}
  }
  function verified(data, countField) {
    if (typeof data?.verified !== 'boolean') throw error('引擎没有返回明确的验签结果，未采用结果。', 'signature');
    if (data.verified && countField && (!Number.isSafeInteger(data[countField]) || data[countField] < 1)) {
      throw error('引擎返回的签名者数量无效，未采用结果。', 'signature');
    }
    return data.verified;
  }
  function checked(compute, id) {
    return async action => {
      const trace = typeof cryptoLearningContext === "function" ? cryptoLearningContext([id]) : null;
      const task = typeof activeOperation === 'undefined' ? null : activeOperation;
      const checkMaterials = begin(id);
      const current = () => {
        if (task?.cancelled || task !== (typeof activeOperation === 'undefined' ? null : activeOperation)) {
          throw Object.assign(Error('签名任务已取消或已被替换，未采用旧计算结果。'), { name: 'AbortError' });
        }
        checkMaterials();
      };
      const send = async payload => {
        current();
        try { const data = await nativeCryptoEngineRequest(payload, 60000, trace); current(); try { cryptoLearningNative(trace,payload,data); } catch {} return data; }
        catch (e) { current(); throw e; }
      };
      try { return await compute(action, current, send); }
      catch (e) { current(); throw e; }
    };
  }
  const oldConfig = toolConfigFor;
  toolConfigFor = id => {
    const config = oldConfig(id);
    if (!pages.has(id) || !config?.fields?.some(f => f.id === 'input') || !config.actions?.some(a => a[0] === 'sign')) return config;
    return { ...config, fields: [...config.fields.map(f => f.id === 'input' ? { ...f, required: false } : f),
      selectField(presenceId, '原文提供状态', modes, modes[0],
        '签名/裸签名验签/分离验签使用此状态；内嵌验签从容器取原文，不读取此输入。空格和换行是实际消息字节。')] };
  };
  const oldCms = computeAttachDetachResult;
  const cms = checked(async (action, current, send) => {
    const mode = activeOption('mode') || 'Attach';
    if (!['Attach', 'Detach'].includes(mode)) throw error('请选择Attach或Detach。', 'mode');
    const detached = mode === 'Detach', profile = activeOption('signatureProfile') || 'CMS/PKCS#7';
    if (action === 'sign') {
      const certificate = bytes(certificateBytesForInput(bytesFromFieldDetailed('cert',{includePem:true}).bytes)), privateKey = bytes(bytesFromField('privateKey'));
      if (!certificate.length) throw error('请输入签名证书。', 'cert');
      if (!privateKey.length) throw error('请输入签名私钥。', 'privateKey');
      if (!['CMS/PKCS#7', 'GB/T 35275-2026'].includes(profile)) throw error('签名格式无效。', 'signatureProfile');
      const input = await message('attach-detach'); current();
      const data = await send({ command: 'pkcs7Sign', parameterSet: profile === 'GB/T 35275-2026' ? 'sm2-2026' : '',
        input: cryptoEngineBase64(input), messageConfirmed: true, certificate: cryptoEngineBase64(certificate),
        privateKey: cryptoEngineBase64(privateKey), detached });
      const signature = output(data, 'signature', 'PKCS#7签名'); current();
      publish('signature', signature, 'attach-detach');
      const inspection=WorkspaceCmsMaterial.inspect(signature);
      inspection.detail=`已生成 ${signature.length} 字节SignedData，尚未执行独立验签。`;
      return cmsOperationResult(inspection,'sign');
    }
    const signature = bytes(bytesFromFieldDetailed('signature',{includePem:true}).bytes);
    if (!signature.length) throw error('请输入PKCS#7签名值。', 'signature');
    const structure=WorkspaceCmsMaterial.inspect(signature);
    const payload = { command: 'pkcs7Verify', parameterSet:'inspect', signature: cryptoEngineBase64(signature), detached:!structure.contentPresent };
    const presence=activeOption(presenceId)||modes[0];
    const supplied=fileFor('attach-detach')||storedFor('attach-detach')?.bytes instanceof Uint8Array||fieldValue('input')!==''||presence===modes[1];
    if (supplied) { const input=await message('attach-detach');current();payload.input=cryptoEngineBase64(input);payload.messageConfirmed=true;payload.detached=true; }
    const data = await send(payload), ok = verified(data, 'signers');
    const result=cmsOperationResult(data,'verify');
    if (ok && structure.contentPresent && !supplied) {
      const content = output(data, 'content', 'PKCS#7封装原文', true); current();
      let value,format=getActiveSegment(fieldById('input'));
      try {value=sm9EncodeForField('input',content);}
      catch(error){if(error.code!=='LOSSY_TEXT')throw error;format='十六进制';value=encodeBytes(content,format);}
      // HTML textareas normalize CR/CRLF to LF. Use a lossless byte view for
      // such messages rather than changing the recovered signed original.
      if(value.includes('\r')){format='十六进制';value=encodeBytes(content,format);}
      // Publish through the dispatcher's guarded return boundary. It also
      // handles a field which was an optional input before this operation.
      try {globalThis.WorkspaceLearning?.outputs?.('attach-detach',{input:content},globalThis.WorkspaceLearning?.activeId?.('attach-detach'));}catch{}
      result.fieldValues=[{fieldId:'input',value,format}];
    }
    return result;
  }, 'attach-detach');
  computeAttachDetachResult = action => !['sign', 'verify'].includes(action) || normalizedAttachTab() === 'envelope' ? oldCms(action) : cms(action);

  const oldSm9 = computeSm9Result;
  // Use framing only to distinguish text encodings. Curve membership, h range
  // and the signature equation are checked by the real native SM9 engine.
  function sm9MaterialShape(value, role, container) {
    if (!(value instanceof Uint8Array) || !value.length) return false;
    if (role === 'signature' && !container && (value.length === 96 || value.length === 97 && value[32] === 4 || value.length === 65 && [2, 3].includes(value[32]))) return true;
    if (role === 'key' && (value.length === 128 || value.length === 129 && value[0] === 4)) return true;
    if (![3, 48].includes(value[0]) || role === 'signature' && value[0] !== 48 || value.length < 2) return false;
    let length = value[1], offset = 2;
    if (length & 128) {
      const count = length & 127;
      if (!count || count > 4 || offset + count > value.length) return false;
      length = 0;
      for (let i = 0; i < count; i++) length = length * 256 + value[offset++];
    }
    return offset + length === value.length;
  }
  function sm9VerificationMaterial(id, label, container, formats) {
    const original = fieldValue(id), preferred = getActiveSegment(fieldById(id));
    if (!String(original).trim()) throw error(`请输入${label}。`, id);
    const candidates = bytesFromFieldCandidates(id, { includePem: true });
    const matches = candidates.filter(item => sm9MaterialShape(item.bytes, id === 'signature' ? 'signature' : 'key', container));
    const selected = matches.find(item => item.format === preferred);
    const representations = new Map();
    for (const item of matches) {
      const key = cryptoEngineBase64(item.bytes);
      if (!representations.has(key)) representations.set(key, item);
    }
    const unique = [...representations.values()];
    if (!selected && unique.length > 1) throw error(`${label}有多种编码解释，请选择实际编码。`, id);
    const match = selected || unique[0];
    if (!match) throw error(id === 'signature'
      ? container ? '签名容器无法识别，请提供完整 SignedData。' : '签名格式无法识别，请提供 ASN.1 DER 或完整的 h 与 S 值（65/96/97 字节）。'
      : '签名主公钥格式无法识别，请提供完整的 SM9 主公钥。', id);
    if (id === 'signMasterPublic') sm9AssertPurpose(match.bytes, ['signMasterPublic'], label);
    if (match.format !== preferred) formats[id] = match.format;
    return bytes(match.bytes);
  }
  const sm9 = checked(async (action, current, send) => {
    const format = activeOption('sm9SignatureFormat') || '裸签名';
    if (!['裸签名', '内嵌原文', '分离原文'].includes(format)) throw error('SM9签名封装无效。', 'sm9SignatureFormat');
    const container = format !== '裸签名';
    const fieldFormats = {};
    const master = action === 'verify' ? sm9VerificationMaterial('signMasterPublic', '签名主公钥', container, fieldFormats)
      : container ? bytes(sm9ReadKeyBytes(['signMasterPublic'], '签名主公钥', ['signMasterPublic'])) : null;
    const user = action === 'sign' ? bytes(sm9ReadKeyBytes(['userSignPrivate', 'userPrivate'], '用户签名私钥', ['userSignPrivate'])) : null;
    const identity = (action === 'verify' && !container) || (action === 'sign' && container) ? bytes(sm9IdentityBytes()) : null;
    const signature = action === 'verify' ? sm9VerificationMaterial('signature', '签名值', container, fieldFormats) : null;
    const payload = { command: action === 'sign' ? 'sm9Sign' : 'sm9Verify' };
    if (container) payload.parameterSet = 'sm9-signed-2026';
    if (master) payload.masterPublic = cryptoEngineBase64(master);
    if (user) payload.userPrivate = cryptoEngineBase64(user);
    if (identity) payload.identity = cryptoEngineBase64(identity);
    if (signature) payload.signature = cryptoEngineBase64(signature);
    const needsMessage = action === 'sign' || format !== '内嵌原文';
    let input = null;
    if (needsMessage) { input = await message('sm9'); current(); payload.input = cryptoEngineBase64(input); payload.messageConfirmed = true; }
    if (action === 'sign') payload.detached = format === '分离原文';
    if (action === 'verify') {
      // Record bytes actually sent, even when the old encoding label decoded
      // different bytes. Never reconstruct a learning trace after the request.
      try {
        const learning = globalThis.WorkspaceLearning, token = learning?.activeId?.('sm9');
        for (const [id, value] of Object.entries({signMasterPublic:master, signature, identity, input}))
          if (value instanceof Uint8Array) learning?.input?.('sm9', id, value, token);
      } catch {}
    }
    const data = await send(payload);
    if (action === 'sign') {
      const result = output(data, 'signature', 'SM9签名'); current(); publish('signature', result, 'sm9');
      return { statusType: 'success', statusMessage: 'SM9签名完成。', text: `${format}；原文 ${input.length} 字节；签名 ${result.length} 字节。` };
    }
    const ok = verified(data, container ? 'signerCount' : null);
    const encoding = { 'asn1-der': 'ASN.1 DER', 'h-point': 'h || 04 || X || Y', 'h-xy': 'h || X || Y', 'h-compressed-point': 'h || 02/03 || X（压缩点）' }[data.signatureFormat];
    const adapted = Object.keys(fieldFormats).length > 0;
    return { fieldFormats, verified: ok, statusType: ok ? 'success' : 'error',
      statusMessage: ok ? `SM9${container ? '签名容器' : '裸签名'}验签通过。${adapted ? '已自动识别输入编码。' : ''}`
        : 'SM9验签失败：材料已解析，请核对消息、用户标识和签名主公钥。',
      text: [`数学签名验证：${ok ? '通过' : '不通过'}`, encoding ? `签名格式：${encoding}；${signature.length} 字节` : '',
        container ? `签名者：${data.signerCount || 0} 个；使用容器内标识` : `消息：${input.length} 字节；用户标识：${identity.length} 字节`,
        ...Object.entries(fieldFormats).map(([id, value]) => `${id === 'signature' ? '签名值' : '签名主公钥'}编码：已识别为 ${value}`), data.detail || ''].filter(Boolean).join('\n') };
  }, 'sm9');
  computeSm9Result = action => ['sign', 'verify'].includes(action) ? sm9(action) : oldSm9(action);

  if (typeof document === 'undefined') return;
  const changed = e => {
    const page = e.target.closest?.('.tool-page[data-tool-id]');
    if (!pages.has(page?.dataset.toolId) || isResult(e.target)) return;
    revisions.set(page, (revisions.get(page) || 0) + 1);
  };
  document.addEventListener('input', changed, true);
  document.addEventListener('change', changed, true);
  document.addEventListener('click', e => {
    const segment = e.target.closest?.('.segment'), action = e.target.closest?.('[data-run]')?.dataset.run;
    if ((segment && !segment.classList.contains('active')) || ['clear', 'clean'].includes(action)) changed(e);
  }, true);
})();
