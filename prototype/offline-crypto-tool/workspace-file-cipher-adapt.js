/* Bounded representation adaptation around the existing authenticated GCM
 * file core. A decoded representation is only a candidate, never plaintext.
 * OCTENC parameters come from its exact header; raw GCM parameters are always
 * explicit. No algorithm/key guessing, format recursion or partial decryption.
 * Load after workspace-file-cipher-core, workspace-file-bytes and encoding-core.
 */
((scope) => {
  'use strict';
  const MiB = 1048576;
  const limits = Object.freeze({ sourceBytes: 68 * MiB, messageBytes: 16 * MiB, candidateBytes: 16 * MiB + 65536 + 20 + 16, maxAttempts: 3, learningSteps: 160 });
  const encodings = ['original', 'hex', 'base64'], algorithms = { SM4: 16, 'AES-128': 16, 'AES-192': 24, 'AES-256': 32 };
  const MAGIC = [0x4f, 0x43, 0x54, 0x45, 0x4e, 0x43, 0x0d, 0x0a];
  const check = (ok, message) => { if (!ok) throw Error(message); };
  const meta = file => file ? { name: file.name, size: file.size, type: file.type, lastModified: file.lastModified } : null;
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const integer = (n, maximum = Number.MAX_SAFE_INTEGER) => Number.isSafeInteger(n) && n >= 0 && n <= maximum;
  const hex = (s, length, maximum = length) => typeof s === 'string' && /^(?:[0-9a-f]{2})*$/i.test(s) && s.length / 2 >= length && s.length / 2 <= maximum;
  function active(options) { if (options.signal?.aborted) throw new DOMException('自动适配解密已取消，未发布本次结果。', 'AbortError'); }
  function emit(options, key, value) { try { options[key]?.(value); } catch { /* Observers cannot change results. */ } }
  function stepCopy(value) { return { title: String(value.title), formula: String(value.formula || ''), principle: String(value.principle || ''), values: (value.values || []).map(v => v.bytes instanceof Uint8Array ? { label: String(v.label), bytes: new Uint8Array(v.bytes) } : { label: String(v.label), text: String(v.text ?? '') }) }; }
  async function read(file, start, length, options) {
    active(options); const data = new Uint8Array(await file.slice(start, start + length).arrayBuffer()); active(options);
    check(data.length === length, '文件读取不完整，未使用部分字节。'); return data;
  }
  async function equalFiles(a, b, options) {
    if (a === b) return true;
    if (a.size !== b.size) return false;
    for (let offset = 0; offset < a.size; offset += MiB) {
      const length = Math.min(MiB, a.size - offset), x = await read(a, offset, length, options), y = await read(b, offset, length, options);
      if (!x.every((v, i) => v === y[i])) return false;
      await new Promise(resolve => setTimeout(resolve, 0)); active(options);
    }
    return true;
  }
  function charset(prefix) {
    check(!(prefix[0] === 0 && prefix[1] === 0 && prefix[2] === 254 && prefix[3] === 255 || prefix[0] === 255 && prefix[1] === 254 && prefix[2] === 0 && prefix[3] === 0), 'UTF-32不在自动适配范围。');
    return prefix[0] === 255 && prefix[1] === 254 ? 'utf-16le' : prefix[0] === 254 && prefix[1] === 255 ? 'utf-16be' : 'utf-8';
  }
  function candidate(encoding, status, bytes, detail, extra = {}) {
    return { encoding, status, bytes, detail, textEncoding: null, aliasOf: null, code: null, characterIndex: null, byteOffset: null, ...extra };
  }
  async function representations(file, a, options, progress, step) {
    const result = [];
    a.candidates.push(candidate('original', file.size <= limits.candidateBytes ? 'available' : 'skipped', file.size, file.size <= limits.candidateBytes ? '保留完整原文件字节，包括BOM、换行和零字节。' : '原始表示超过16 MiB消息及容器头预算；继续检查完整文本还原候选。'));
    if (file.size <= limits.candidateBytes) result.push({ encoding: 'original', textEncoding: null, file });
    const prefix = await read(file, 0, Math.min(file.size, 4096), options); let textEncoding, sample;
    try { textEncoding = charset(prefix); sample = new TextDecoder(textEncoding, { fatal: true }).decode(prefix, { stream: file.size > prefix.length }); }
    catch (error) {
      for (const encoding of ['hex', 'base64']) a.candidates.push(candidate(encoding, 'skipped', null, '有界前缀不是支持的编码文本：' + error.message));
      return result;
    }
    for (const [index, encoding] of ['hex', 'base64'].entries()) {
      active(options);
      const alphabet = encoding === 'hex' ? /^[\da-fA-F\t\n\v\f\r ]*$/ : /^[A-Za-z\d+/=\t\n\v\f\r ]*$/;
      if (!alphabet.test(sample)) { a.candidates.push(candidate(encoding, 'skipped', null, '前缀包含编码字符表之外的字符，未修改或截取原文件。', { textEncoding })); continue; }
      try {
        const converted = await scope.WorkspaceFileEncodingCore.convert({ file, action: 'decode', format: encoding, textEncoding, whitespace: 'ignore' }, {
          signal: options.signal,
          onProgress: p => progress('decode:' + encoding, p.loadedBytes, p.totalBytes, index * 12 + 12 * p.progress),
          onStep: step
        }); active(options);
        check(converted.output instanceof Blob, '转换核心未返回完整文件。');
        if (converted.output.size > limits.candidateBytes) { a.candidates.push(candidate(encoding, 'skipped', converted.output.size, '完整还原结果超过16 MiB消息及容器头预算，未截取解密。', { textEncoding })); continue; }
        const restored = new File([converted.output], file.name + '.' + encoding + '.restored.bin', { type: 'application/octet-stream', lastModified: file.lastModified });
        let duplicate;
        for (const prior of result) if (await equalFiles(prior.file, restored, options)) { duplicate = prior; break; }
        a.candidates.push(candidate(encoding, duplicate ? 'duplicate' : 'available', restored.size, duplicate ? '与已有候选完整字节相同，只认证一次。' : '全部编码文本严格还原；没有忽略尾部、非法字符或非零填充位。', { textEncoding, aliasOf: duplicate?.encoding || null }));
        if (!duplicate) result.push({ encoding, textEncoding, file: restored });
      } catch (error) {
        if (error.name === 'AbortError') throw error;
        a.candidates.push(candidate(encoding, 'failed', null, error.message, { textEncoding, code: error.code || null, characterIndex: error.characterIndex ?? null, byteOffset: error.byteOffset ?? null }));
      }
    }
    return result;
  }
  function missingRaw(q) {
    const missing = [];
    if (!Object.hasOwn(algorithms, q.algorithm)) missing.push('明确的算法（SM4 / AES-128 / AES-192 / AES-256）');
    if (!['raw', 'password'].includes(q.keyMode)) missing.push('密钥方式');
    if (typeof q.nonceHex !== 'string' || q.nonceHex === '') missing.push('12字节Nonce');
    if (typeof q.tagHex !== 'string' || q.tagHex === '') missing.push('16字节认证标签Tag');
    if (typeof q.aadHex !== 'string') missing.push('AAD（无附加数据时明确填空串）');
    if (q.keyMode === 'password') {
      if (typeof q.saltHex !== 'string' || q.saltHex === '') missing.push('16字节PBKDF2 Salt');
      if (q.iterations === undefined || q.iterations === null || q.iterations === '') missing.push('PBKDF2迭代次数');
    }
    return missing;
  }
  function missingSecret(q, keyMode) {
    return keyMode === 'raw' && (typeof q.keyHex !== 'string' || !q.keyHex.trim()) ? ['完整原始密钥'] : keyMode === 'password' && typeof q.password !== 'string' ? ['口令（空口令须明确提供空串）'] : [];
  }
  async function decrypt(args, supplied = {}) {
    const options = { signal: supplied.signal, onProgress: supplied.onProgress, onStep: supplied.onStep };
    active(options); check(args && typeof args === 'object', '缺少自动适配解密参数。');
    const q = Object.fromEntries(['file', 'algorithm', 'keyMode', 'keyHex', 'password', 'nonceHex', 'aadHex', 'tagHex', 'saltHex', 'iterations'].map(k => [k, args[k]]));
    check(typeof File === 'function' && q.file instanceof File, '自动适配需要选择完整File原文件。');
    check(integer(q.file.size, limits.sourceBytes), '自动适配输入最多68 MiB；实际GCM消息仍最多16 MiB，未截取文件。');
    const core = scope.WorkspaceFileCipherCore;
    check(core?.decrypt && core?.inspectContainer && scope.WorkspaceFileEncodingCore?.convert, '既有文件加解密或编码模块未加载，未使用替代计算。');
    const source = meta(q.file), a = { version: 1, source, candidates: [], attempts: [], matches: [], selected: null, ambiguous: false, notices: [], learningStepsOmitted: 0 };
    const result = { version: 1, source, output: null, decryptedFile: null, cipherFile: null, name: '', parameters: null, tagHex: '', inputBytes: q.file.size, outputBytes: 0, authenticated: false, authentication: 'not-performed', steps: [], omittedSteps: 0, adaptation: a };
    let lastPercent = 0;
    function progress(phase, completed, total, percent, attempt = null) {
      active(options); lastPercent = Math.max(lastPercent, Math.min(100, percent));
      emit(options, 'onProgress', { phase: 'adaptation:' + phase, completed, total, percent: lastPercent, loadedBytes: completed, totalBytes: total, progress: lastPercent / 100, attempt }); active(options);
    }
    function step(value) {
      if (value && Object.hasOwn(value, 'omittedSteps')) {
        if (integer(value.omittedSteps) && value.omittedSteps > 0) { a.learningStepsOmitted = Math.min(Number.MAX_SAFE_INTEGER, a.learningStepsOmitted + value.omittedSteps); emit(options, 'onStep', { omittedSteps: value.omittedSteps, omissionReason: String(value.omissionReason || '候选计算的详细步骤按预算省略。').slice(0, 200) }); }
        return;
      }
      if (result.steps.length >= limits.learningSteps) { a.learningStepsOmitted++; emit(options, 'onStep', { omittedSteps: 1, omissionReason: '自动适配步骤达到本次采集预算。' }); return; }
      const copy = stepCopy(value); result.steps.push(copy); emit(options, 'onStep', stepCopy(copy));
    }
    // Leave room across candidates for length binding, Tag checks and the
    // authenticated output. The core checks this before publishing each step.
    step.wantsStep = important => result.steps.length < limits.learningSteps - (important ? 0 : 16);
    progress('read', 0, q.file.size, 0);
    const candidates = await representations(q.file, a, options, progress, step); active(options);
    const successes = [];
    for (const [index, entry] of candidates.entries()) {
      active(options); const prefix = await read(entry.file, 0, Math.min(8, entry.file.size), options);
      // A damaged or truncated OCTENC marker must not be reinterpreted as raw.
      const container = prefix.length >= 6 && MAGIC.slice(0, 6).every((b, i) => prefix[i] === b);
      const attempt = { index, encoding: entry.encoding, textEncoding: entry.textEncoding, format: container ? 'container' : 'raw', inputBytes: entry.file.size, rangeStart: 0, rangeEndExclusive: entry.file.size, algorithm: null, keyMode: null, parameters: null, authenticationAttempted: false, authenticated: false, status: 'skipped', missing: [], detail: '', error: null };
      a.attempts.push(attempt);
      try {
        if (container) {
          const inspection = await core.inspectContainer(entry.file, { signal: options.signal }); active(options);
          attempt.parameters = inspection.parameters; attempt.algorithm = inspection.parameters.algorithm; attempt.keyMode = inspection.parameters.keyMode;
          step({ title: '识别OCTENC容器参数（尚未认证）', formula: 'AAD = 原始固定头20字节 || 原始UTF-8 JSON字节', principle: '只读取并保留真实容器头；算法、Nonce、Tag、Salt和迭代次数要在GCM标签验证后才获得完整性保证。', values: [{ label: '候选编码', text: entry.encoding }, { label: '算法', text: attempt.algorithm }, { label: '头字节数', text: String(inspection.range.headerBytes) }, { label: '密文字节数', text: String(inspection.range.ciphertextBytes) }] });
        } else {
          attempt.algorithm = Object.hasOwn(algorithms, q.algorithm) ? q.algorithm : null; attempt.keyMode = ['raw', 'password'].includes(q.keyMode) ? q.keyMode : null;
          attempt.missing.push(...missingRaw(q));
          if (entry.file.size > limits.messageBytes) { attempt.detail = '裸GCM密文超过16 MiB上限，未截取或解密。'; continue; }
        }
        attempt.missing.push(...missingSecret(q, attempt.keyMode));
        if (attempt.missing.length) { attempt.detail = '缺少必要材料或参数：' + attempt.missing.join('、') + '。'; continue; }
        const computed = await core.decrypt({ ...q, file: entry.file, format: attempt.format }, {
          signal: options.signal, onStep: step,
          onProgress: p => { if (p.phase === 'gcm') attempt.authenticationAttempted = true; progress(p.phase, p.completed, p.total, 25 + 70 * (index + p.percent / 100) / Math.max(1, candidates.length), index); }
        }); active(options);
        check(computed.authenticated === true && computed.authentication === 'verified' && computed.output instanceof Blob && computed.output.size === computed.parameters.originalBytes, '加解密核心未返回完整且认证通过的明文。');
        attempt.authenticationAttempted = true; attempt.authenticated = true; attempt.status = 'verified'; attempt.parameters = computed.parameters; attempt.algorithm = computed.parameters.algorithm; attempt.keyMode = computed.parameters.keyMode;
        attempt.detail = '完整候选字节范围[0,' + entry.file.size + ')的GCM认证通过；解密得到' + computed.output.size + '字节。';
        successes.push({ attempt, entry, computed }); a.matches.push(attempt);
      } catch (error) {
        if (error.name === 'AbortError') throw error;
        attempt.status = attempt.authenticationAttempted ? 'failed' : 'error'; attempt.error = String(error.message); attempt.detail = String(error.message);
      } finally {
        if (!options.signal?.aborted) {
          step({ title: '记录自动适配解密候选结果', formula: '可输出明文 ⇔ 唯一完整候选的GCM标签验证通过', principle: '全部候选与失败原因保留；结构可解析、文本可还原、错误密钥或缺少参数均不作为认证通过。', values: [{ label: '编码 / 格式', text: entry.encoding + ' / ' + attempt.format }, { label: '完整候选字节数', text: String(entry.file.size) }, { label: '状态', text: attempt.status }, { label: '依据', text: attempt.detail }] });
          progress('candidate', index + 1, candidates.length, 25 + 70 * (index + 1) / Math.max(1, candidates.length), index);
        }
      }
      await new Promise(resolve => setTimeout(resolve, 0)); active(options);
    }
    a.ambiguous = successes.length > 1;
    if (successes.length === 1) {
      const { attempt, entry, computed } = successes[0]; a.selected = attempt;
      result.cipherFile = entry.file;
      const outputName = computed.name === q.file.name ? computed.name + '.decrypted' : computed.name;
      result.output = result.decryptedFile = new File([computed.output], outputName, { type: 'application/octet-stream', lastModified: q.file.lastModified });
      Object.assign(result, { name: outputName, parameters: { ...computed.parameters, automaticAdaptation: true }, tagHex: computed.tagHex, outputBytes: computed.outputBytes, authenticated: true, authentication: 'verified' });
    } else if (a.ambiguous) {
      result.authentication = 'ambiguous'; a.notices.push('多个不同候选分别通过认证；全部结果已记录，未自动选择或输出明文。请按材料实际编码在手动入口还原并解密。');
    } else {
      result.authentication = a.attempts.some(item => item.status === 'failed') ? 'failed' : 'not-performed';
      a.notices.push('没有候选获得唯一、完整的GCM认证通过；未生成明文。缺少密钥、未知外部格式或非GCM模式需要提供实际协议和参数。');
    }
    result.omittedSteps = a.learningStepsOmitted;
    validateResult(result); progress('done', q.file.size, q.file.size, 100); active(options); return result;
  }
  function validateParameters(p, attempt) {
    check(p && p.format === attempt.format && p.algorithm === attempt.algorithm && p.keyMode === attempt.keyMode && Object.hasOwn(algorithms, p.algorithm) && p.mode === 'GCM' && ['raw', 'password'].includes(p.keyMode), '自动解密算法或格式记录不一致。');
    check(p.keyBytes === algorithms[p.algorithm] && p.tagBytes === 16 && hex(p.nonceHex, 12) && hex(p.aadHex, 0, 16384) && hex(p.tagHex, 16) && typeof p.originalName === 'string' && p.originalName.length <= 1024 && integer(p.originalBytes, limits.messageBytes), '自动解密认证参数无效。');
    check(p.keyMode === 'password' ? hex(p.saltHex, 16) && integer(p.iterations, 1000000) && p.iterations >= 1 : p.saltHex === '' && p.iterations === null, '自动解密派生参数无效。');
    check(!Object.hasOwn(p, 'keyHex') && !Object.hasOwn(p, 'password'), '公开参数不应包含密钥或口令。');
    check(p.format === 'raw' ? attempt.inputBytes === p.originalBytes : attempt.inputBytes > p.originalBytes + 36 && attempt.inputBytes <= p.originalBytes + 65536 + 36, '候选长度与认证消息长度不符。');
  }
  function validateResult(r) {
    check(r && r.version === 1 && r.source && typeof r.source.name === 'string' && typeof r.source.type === 'string' && integer(r.source.size, limits.sourceBytes) && Number.isSafeInteger(r.source.lastModified), '自动解密来源记录无效。');
    const a = r.adaptation;
    check(a?.version === 1 && same(r.source, a.source) && Array.isArray(a.candidates) && a.candidates.length === 3 && Array.isArray(a.attempts) && a.attempts.length <= limits.maxAttempts && Array.isArray(a.matches), '自动解密候选或尝试记录无效。');
    check(Array.isArray(a.notices) && a.notices.length <= 16 && a.notices.every(t => typeof t === 'string') && integer(a.learningStepsOmitted) && r.omittedSteps === a.learningStepsOmitted, '自动解密说明或步骤计数无效。');
    for (const [index, c] of a.candidates.entries()) {
      check(c.encoding === encodings[index] && ['available', 'duplicate', 'failed', 'skipped'].includes(c.status) && typeof c.detail === 'string' && (c.bytes === null || integer(c.bytes, limits.sourceBytes)) && [null, 'utf-8', 'utf-16le', 'utf-16be'].includes(c.textEncoding), '自动解密候选元数据无效。');
      check((c.code === null || typeof c.code === 'string') && (c.characterIndex === null || integer(c.characterIndex)) && (c.byteOffset === null || integer(c.byteOffset, r.source.size)), '自动解密编码错误位置无效。');
      if (c.status === 'available' || c.status === 'duplicate') check(integer(c.bytes, limits.candidateBytes), '可执行候选超过容量预算。');
      if (c.status === 'duplicate') check(a.candidates.slice(0, index).some(p => p.encoding === c.aliasOf && p.status === 'available' && p.bytes === c.bytes), '自动解密重复候选关联无效。');
      else check(c.aliasOf === null, '非重复候选不能关联其他候选。');
    }
    check(a.candidates[0].bytes === r.source.size && a.candidates[0].textEncoding === null, '自动解密原始候选与源文件不符。');
    const available = a.candidates.filter(c => c.status === 'available');
    check(a.attempts.length === available.length, '自动解密记录缺少可执行候选。');
    for (const [index, t] of a.attempts.entries()) {
      const c = available[index];
      check(t.index === index && t.encoding === c.encoding && t.textEncoding === c.textEncoding && t.inputBytes === c.bytes && t.rangeStart === 0 && t.rangeEndExclusive === t.inputBytes && ['raw', 'container'].includes(t.format), '自动解密尝试的完整字节范围无效。');
      check((t.algorithm === null || Object.hasOwn(algorithms, t.algorithm)) && [null, 'raw', 'password'].includes(t.keyMode) && ['verified', 'failed', 'skipped', 'error'].includes(t.status) && typeof t.authenticationAttempted === 'boolean' && t.authenticated === (t.status === 'verified'), '自动解密尝试状态无效。');
      check(typeof t.detail === 'string' && (t.error === null || typeof t.error === 'string') && Array.isArray(t.missing) && t.missing.every(v => typeof v === 'string') && t.missing.length <= 12, '自动解密失败或缺少参数记录无效。');
      check(t.status === 'verified' || t.status === 'failed' ? t.authenticationAttempted : !t.authenticationAttempted, '自动解密认证状态缺少实际执行依据。');
      if (t.parameters !== null) validateParameters(t.parameters, t);
      if (t.authenticated) check(t.parameters && t.missing.length === 0 && t.error === null, '成功候选缺少参数或带有失败记录。');
    }
    const passed = a.attempts.filter(t => t.authenticated);
    check(a.matches.length === passed.length && a.matches.every((t, index) => same(t, passed[index])) && a.ambiguous === (passed.length > 1), '自动解密匹配列表或歧义标记与尝试不一致。');
    check(r.authenticated === (passed.length === 1) && r.authentication === (passed.length > 1 ? 'ambiguous' : passed.length === 1 ? 'verified' : a.attempts.some(t => t.status === 'failed') ? 'failed' : 'not-performed'), '自动解密认证结论与实际尝试不一致。');
    check(r.inputBytes === r.source.size && Array.isArray(r.steps) && r.steps.length <= limits.learningSteps, '自动解密输入或步骤记录无效。');
    for (const s of r.steps) check(s && typeof s.title === 'string' && typeof s.formula === 'string' && typeof s.principle === 'string' && Array.isArray(s.values) && s.values.every(v => v && typeof v.label === 'string' && (typeof v.text === 'string' || v.bytes instanceof Uint8Array)), '自动解密学习步骤无效。');
    if (r.authenticated) {
      check(same(a.selected, passed[0]) && typeof File === 'function' && r.output instanceof File && r.output === r.decryptedFile && r.cipherFile instanceof File && r.cipherFile.size === a.selected.inputBytes && r.output.size === a.selected.parameters.originalBytes && r.outputBytes === r.output.size && r.name === r.output.name && r.name !== r.source.name, '自动解密成功记录缺少完整明文或原始候选附件。');
      check(r.parameters?.automaticAdaptation === true && same(r.parameters, { ...a.selected.parameters, automaticAdaptation: true }) && r.tagHex === r.parameters.tagHex, '自动解密最终参数与选定候选不一致。');
    } else check(a.selected === null && r.output === null && r.decryptedFile === null && r.cipherFile === null && r.parameters === null && r.outputBytes === 0 && r.name === '' && r.tagHex === '', '未唯一认证的候选不能恢复为明文输出。');
    return true;
  }
  function reportToJson(r) {
    validateResult(r);
    return JSON.stringify({ version: 1, source: r.source, inputBytes: r.inputBytes, outputBytes: r.outputBytes, authenticated: r.authenticated, authentication: r.authentication, parameters: r.parameters, cipherFile: meta(r.cipherFile), decryptedFile: meta(r.decryptedFile), adaptation: r.adaptation, omittedSteps: r.omittedSteps }, null, 2);
  }
  scope.WorkspaceFileCipherAdapt = Object.freeze({ version: 1, limits, decrypt, validateResult, reportToJson });
})(globalThis);
