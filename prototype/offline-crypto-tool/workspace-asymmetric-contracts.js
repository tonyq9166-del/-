/* Follow-up exact contracts for RSA, SM9, ECDSA and OFD. Loaded after the
 * existing crypto-contract layer so it only tightens the affected paths.
 */
(() => {
  'use strict';
  const fail = (message, fieldId) => Object.assign(Error(message), { fieldId });
  const strictInteger = (value, min, max, fieldId, label) => {
    if (value != null && !['string', 'number'].includes(typeof value)) throw fail(`${label}必须是十进制文本或安全整数，未隐式转换数组或对象。`, fieldId);
    const text = String(value ?? '').trim();
    if (!/^(?:0|[1-9][0-9]*)$/.test(text) || text.length > 10) throw fail(`${label}必须是${min}至${max}之间的十进制整数。`, fieldId);
    const number = Number(text);
    if (!Number.isSafeInteger(number) || number < min || number > max) throw fail(`${label}必须在${min}至${max}之间；未截断或改写。`, fieldId);
    return number;
  };

  const oldPkcs1Decrypt = rsaPkcs1DecryptBytes;
  rsaPkcs1DecryptBytes = (ciphertext, privateJwk, trace = null) => {
    const k = rsaKeySizeBytesFromJwk(privateJwk);
    if (!(ciphertext instanceof Uint8Array) || ciphertext.length !== k) throw fail(`RSA 密文必须恰好为 ${k} 字节；未左补零或截断。`, 'result');
    const n = bytesToBigInt(base64UrlToBytes(privateJwk.n));
    if (bytesToBigInt(ciphertext) >= n) throw fail('RSA 密文代表整数必须小于模数 n。', 'result');
    return oldPkcs1Decrypt(ciphertext, privateJwk, trace);
  };

  const oldToolConfigFor = toolConfigFor;
  toolConfigFor = id => {
    const config = oldToolConfigFor(id);
    if (id !== 'rsa' || !config) return config;
    return { ...config, options: (config.options || []).filter(option => option.id !== 'rsaDecryptSource') };
  };
  const rsaRevisions = new WeakMap(),rsaRoles = new WeakMap(); let rsaSequence = 0;
  const learning=(method,...args)=>{try{return globalThis.WorkspaceLearning?.[method]?.(...args);}catch{return null;}};
  const rsaPage = () => typeof document === 'undefined' ? null : document.querySelector('.tool-page[data-tool-id="rsa"]');
  function rsaOwner(sequence, action) {
    const page = rsaPage(), revision = page ? rsaRevisions.get(page) || 0 : 0;
    const contract=globalThis.WorkspaceActionContracts?.resolve('rsa',action,{});
    const ids=contract?[...contract.input,...contract.optional]:['input','publicKey','privateKey','result'];
    if(page&&contract)rsaRoles.set(page,contract);
    const fields = ids.map(id => [fieldValue(id), getActiveSegment(fieldById(id))]);
    const padding = activeOption('padding');
    const existing = globalThis.WorkspaceCryptoContractUi?.begin?.('rsa', ids, contract?.output||[], contract?.parameters||null) || (() => {});
    return () => {
      existing();
      if (typeof checkOperationCancellation === 'function') checkOperationCancellation();
      if (sequence !== rsaSequence || page && (!page.isConnected || rsaPage() !== page || (rsaRevisions.get(page) || 0) !== revision) ||
          ((!contract||contract.parameters.includes('padding'))&&padding !== activeOption('padding')) ||
          ids.some((id, i) => fieldValue(id) !== fields[i][0] || getActiveSegment(fieldById(id)) !== fields[i][1]))
        throw Object.assign(Error('RSA输入、参数或页面已变化，未采用旧结果。'), { name: 'AbortError' });
    };
  }
  function publishRsa(bytes, current, destination = 'result') {
    let format = getActiveSegment(fieldById(destination)) || '十六进制', value, fallback = false;
    try { value = encodeBytes(bytes, format);if(format.includes('字符串')&&value.includes('\r')){format='十六进制';value=encodeBytes(bytes,format);fallback=true;} }
    catch (error) {
      if (error?.code !== 'LOSSY_TEXT') throw error;
      format = '十六进制'; value = encodeBytes(bytes, format); fallback = true;
    }
    current();
    if (fallback && typeof setFieldSegmentActive === 'function') setFieldSegmentActive(fieldById(destination), format);
    setFieldValue(destination, value);
    learning('outputs','rsa',{[destination]:bytes});
    return fallback;
  }
  if (typeof document !== 'undefined') {
    const edited = event => {
      const page = event.target.closest?.('.tool-page[data-tool-id="rsa"]');
      const id=event.target.closest?.('[data-field-id]')?.dataset.fieldId||event.target.closest?.('[data-option-id]')?.dataset.optionId;
      const contract=rsaRoles.get(page);if(contract&&id&&!Object.hasOwn(contract.roles,id))return;
      if (page) rsaRevisions.set(page, (rsaRevisions.get(page) || 0) + 1);
    };
    document.addEventListener('input', edited, true); document.addEventListener('change', edited, true);
    document.addEventListener('click', event => { if (event.target.closest?.('.segment')) edited(event); }, true);
  }
  const oldRsa = computeRsaResult;
  computeRsaResult = async action => {
    const trace = typeof cryptoLearningContext === "function" ? cryptoLearningContext(["rsa"]) : null;
    const sequence = ++rsaSequence;
    if (action === 'encrypt') {
      const current = rsaOwner(sequence,action); current();
      // All plaintexts use the same ownership boundary, not only empty input.
      // Snapshot before key import and reject obsolete work before publishing.
      let message;
      try { message = new Uint8Array(bytesFromField('input')); }
      catch (error) { error.fieldId = 'input'; throw error; }
      learning('input','rsa','input',message,learning('activeId','rsa'));
      const padding = activeOption('padding') || rsaPaddingOptions[0]; let ciphertext;
      if (padding.includes('OAEP')) {
        const publicKey = await importAsymmetricKey('publicKey', 'public', { name: 'RSA-OAEP', hash: 'SHA-256' }, ['encrypt']);
        current();
        learning('fact','rsa','modulusBits',publicKey.algorithm?.modulusLength);
        ciphertext = trace && globalThis.WorkspaceRsaExecution
          ? await WorkspaceRsaExecution.encrypt({key:publicKey,input:message,hash:'SHA-256'},cryptoRsaExecutionHooks(trace,current))
          : new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, message));
        if(!globalThis.WorkspaceRsaExecution)try { cryptoLearningStep(trace,"RSA-OAEP 公钥加密","lHash = SHA-256(空标签)；EM = OAEPEncode(M)；c = EM^e mod n","OAEP 随机种子、MGF1 掩码及编码块由 WebCrypto 内部生成，接口未返回，不能展示其实际数值。",[{label:"原文 M",bytes:message},{label:"模数位数",text:String(publicKey.algorithm.modulusLength)},{label:"密文 c",bytes:ciphertext}]); } catch {}
      } else {
        const publicJwk = await rsaJwkFromField('publicKey', 'public', '公钥'); current();
        learning('fact','rsa','modulusBits',bytesToBigInt(base64UrlToBytes(publicJwk.n)).toString(2).length);
        ciphertext = rsaPkcs1EncryptBytes(message, publicJwk, trace);
      }
      const fallback = publishRsa(ciphertext, current);
      return { statusMessage: `RSA 加密完成，${message.length}字节明文已按所选填充处理。` + (fallback ? ' 二进制密文已按Hex保留。' : '') };
    }
    if (action === 'decrypt') {
      const current = rsaOwner(sequence,action); current();
      const source = 'result', destination = 'input';
      // Preserve the ciphertext. RSA plaintext can be arbitrary binary,
      // including a session key, even when the destination defaults to text.
      let ciphertext;
      try { ciphertext = new Uint8Array(bytesFromField(source)); }
      catch (error) { error.fieldId = source; throw error; }
      if (!ciphertext.length) throw fail('请在密文框输入RSA密文。', source);
      learning('input','rsa',source,ciphertext,learning('activeId','rsa'));
      const padding = activeOption('padding') || rsaPaddingOptions[0]; let plaintext;
      if (padding.includes('OAEP')) {
        const privateKey = await importAsymmetricKey('privateKey', 'private', { name: 'RSA-OAEP', hash: 'SHA-256' }, ['decrypt']);
        current();
        learning('fact','rsa','modulusBits',privateKey.algorithm?.modulusLength);
        plaintext = trace && globalThis.WorkspaceRsaExecution
          ? await WorkspaceRsaExecution.decrypt({key:privateKey,input:ciphertext,hash:'SHA-256'},cryptoRsaExecutionHooks(trace,current))
          : new Uint8Array(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, ciphertext));
        if(!globalThis.WorkspaceRsaExecution)try { cryptoLearningStep(trace,"RSA-OAEP 私钥解密","EM = c^d mod n；M = OAEPDecode(EM)","WebCrypto 已完成 OAEP 结构与标签摘要检查；内部掩码和编码块未返回。",[{label:"密文 c",bytes:ciphertext},{label:"明文 M",bytes:plaintext}]); } catch {}
      } else {
        const privateJwk = await rsaJwkFromField('privateKey', 'private', '私钥'); current();
        learning('fact','rsa','modulusBits',bytesToBigInt(base64UrlToBytes(privateJwk.n)).toString(2).length);
        try { plaintext = rsaPkcs1DecryptBytes(ciphertext, privateJwk, trace); }
        catch (error) { if (error.fieldId === 'result') error.fieldId = source; throw error; }
      }
      const fallback = publishRsa(plaintext, current, destination);
      return { statusMessage: `RSA 解密完成，${plaintext.length}字节明文已写入消息框。` + (fallback ? ' 明文已按Hex无损保留。' : '') };
    }
    return oldRsa(action,rsaOwner(sequence,action));
  };

  const oldSm9Encode = sm9EncodeForField;
  sm9EncodeForField = (fieldId, bytes) => {
    // app.js calls this as (fieldId, bytes), not (bytes, fieldId).
    if (!(bytes instanceof Uint8Array)) throw fail('SM9输出必须为字节数组。', fieldId);
    try { return oldSm9Encode(fieldId, bytes); }
    catch (error) {
      if (error?.code !== 'LOSSY_TEXT') throw error;
      const value = encodeBytes(bytes, '十六进制');
      const field = fieldById(fieldId);
      if (typeof setFieldSegmentActive === 'function') setFieldSegmentActive(field, '十六进制');
      return value;
    }
  };
  const oldSm9 = computeSm9Result;
  computeSm9Result = async action => {
    if (['wrap','unwrap','derive-secret'].includes(action)) strictInteger(fieldValue('length'), 1, 4096, 'length', '输出长度');
    return oldSm9(action);
  };

  const oldEcdsa = computeEcdsaResult;
  computeEcdsaResult = async (...args) => {
    const action = args[0], result = await oldEcdsa(...args);
    if (action === 'sign') {
      const field = fieldById('publicKey'), format = getActiveSegment(field) || '十六进制', value = fieldValue('publicKey');
      if (format !== '十六进制' && /^(?:04)?[0-9a-fA-F]{128,}$/.test(value)) {
        const bytes = hexToBytes(value); setFieldValue('publicKey', encodeBytes(bytes, format));
      }
    }
    return result;
  };

  if (typeof ofdReferenceDigestBytes === 'function') {
    const oldOfdDigest = ofdReferenceDigestBytes;
    const aliases = new Map([
      ['MD5','MD5'], ['1.2.840.113549.2.5','MD5'],
      ['SM3','SM3'], ['1.2.156.10197.1.401','SM3'],
      ['SHA-256','SHA-256'], ['SHA256','SHA-256'], ['2.16.840.1.101.3.4.2.1','SHA-256'],
      ['SHA-1','SHA-1'], ['SHA1','SHA-1'], ['1.3.14.3.2.26','SHA-1']
    ]);
    ofdReferenceDigestBytes = async (bytes, method) => {
      // Preserve the production (bytes, method) signature at every call site.
      if (!(bytes instanceof Uint8Array)) throw Error('OFD引用原文必须为字节数组。');
      const key = typeof method === 'string' ? method.trim().toUpperCase() : '';
      if (!aliases.has(key)) throw Error(`OFD 摘要算法未支持：${key || '空值'}；未按子串猜测算法。`);
      const name = aliases.get(key), output = await oldOfdDigest(bytes, name);
      const length = name === 'MD5' ? 16 : name === 'SHA-1' ? 20 : 32;
      if (!(output instanceof Uint8Array) || output.length !== length) throw Error(`OFD ${name}摘要返回值类型或长度无效。`);
      return output;
    };
  }
  globalThis.WorkspaceAsymmetricContracts = Object.freeze({ strictInteger });
})();
