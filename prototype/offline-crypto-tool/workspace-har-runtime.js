/* Scheduling and batch preparation around the existing HAR/crypto primitives.
 * Loaded after existing adapters. No skipped requests or metadata-only fallback.
 */
((scope) => {
  'use strict';
  const wp = scope.WorkspaceProductivity, D = scope.WorkspaceDiagnostics;
  const flowJobs = new WeakMap(), contextJobs = new WeakMap();
  const now = () => performance.now();
  const aborted = () => Object.assign(Error('操作已取消，未采用本次结果。'), { name: 'AbortError', code: 'ABORT_ERR' });
  const owner = () => typeof activeOperation === 'undefined' ? null : activeOperation;
  function jobFor(signal, context) {
    const task = owner();
    const taskSignal = task && wp?.operationSignal ? wp.operationSignal(task) : null;
    let yielded = now(), reported = -Infinity, lastStage = "";
    const combinedSignal = signal && taskSignal && signal !== taskSignal ? AbortSignal.any([signal, taskSignal]) : signal || taskSignal;
    const check = () => {
      if (signal?.aborted || taskSignal?.aborted || task?.cancelled || task && owner() !== task) throw aborted();
    };
    return { task, signal: combinedSignal, context, check,
      async checkpoint(force = false) {
        check();
        if (force || now() - yielded >= 12) {
          await new Promise(resolve => setTimeout(resolve, 0));
          yielded = now(); check();
        }
      },
      stage(name, counts = {}, fraction) {
        check(); D?.progress(context, name, counts);
        if (name === lastStage && now() - reported < 100) return;
        lastStage = name; reported = now();
        if (task && fraction !== undefined) wp?.reportTaskProgress?.(task, fraction,
          `HAR：${name}${counts.entry ? ` · 请求 ${counts.entry}/${counts.entries}` : ''}${counts.attempts !== undefined ? ` · 已尝试 ${counts.attempts} 组` : ''}`);
      }
    };
  }
  function parseInWorker(payload, job) {
    return wp.runHeavyWorkerTask('har-parse-worker.js', 'parseHar', payload, {
      signal: job.signal, timeoutMs: 480000,
      onProgress: (_, detail) => job.stage(({ read: '读取文件', decode: '解码文本', 'parse-json': '解析JSON' })[detail?.stage] || '读取材料', {}, 0.04)
    });
  }

  // Same source paths and original field classifier, scheduled between fields.
  // Collecting descriptors is cheap; expensive certificate/signature detection
  // happens only after an actual task-yield opportunity for each field.
  function rawFields(record, entry) {
    const fields = [], request = entry.request || {}, response = entry.response || {};
    const add = (source, path, name, value, metadata = {}) => {
      if (value === undefined) return;
      fields.push({ source, path, name, value, valueType:value===null?'null':typeof value,...metadata });
    };
    add('Request.URL', '$.request.url', 'url', request.url || '');
    if (record.urlObject) {
      add('Request.URLPath', '$.request.url.path', 'path', record.urlObject.pathname || '');
      record.urlObject.queryEntries.forEach(([key, value]) => add('Request.Query', `$.request.query.${key}`, key, value));
    }
    (request.queryString || []).forEach((item, index) => add('Request.Query', `$.request.queryString[${index}].${item.name || ''}`, item.name || `query${index + 1}`, item.value));
    (request.headers || []).forEach((item, index) => {
      const name = item.name || `header${index + 1}`, value = item.value;
      add('Request.Header', `$.request.headers[${index}].${name}`, name, value);
      const basic = harBasicAuthParts(value);
      if (basic) {
        add('Request.Header.Authorization.Basic', `$.request.headers[${index}].Authorization.username`, 'username', basic.username);
        add('Request.Header.Authorization.Basic', `$.request.headers[${index}].Authorization.password`, 'password', basic.password);
      }
    });
    (request.cookies || []).forEach((item, index) => add('Request.Cookie', `$.request.cookies[${index}].${item.name || ''}`, item.name || `cookie${index + 1}`, item.value));
    (request.postData?.params || []).forEach((item, index) => add('Request.BodyParam', `$.request.postData.params[${index}].${item.name || ''}`, item.name || `param${index + 1}`, item.value===undefined?item.fileName:item.value));
    harBodyFieldDescriptors(record,request.postData?.text,request.postData?.encoding,request.postData?.mimeType||harHeaderValue(request.headers,'content-type'),'Request.Body','$.request.postData.text').forEach(f=>add(f.source,f.path,f.name,f.value,f));
    (response.headers || []).forEach((item, index) => add('Response.Header', `$.response.headers[${index}].${item.name || ''}`, item.name || `header${index + 1}`, item.value));
    (response.cookies || []).forEach((item, index) => add('Response.Cookie', `$.response.cookies[${index}].${item.name || ''}`, item.name || `cookie${index + 1}`, item.value));
    harBodyFieldDescriptors(record,response.content?.text,response.content?.encoding,response.content?.mimeType||harHeaderValue(response.headers,'content-type'),'Response.Body','$.response.content.text').forEach(f=>add(f.source,f.path,f.name,f.value,f));
    const security = record.securityDetails;
    if (security) {
      add('SecurityDetails', '$.securityDetails.protocol', 'protocol', security.protocol || '');
      add('SecurityDetails', '$.securityDetails.cipherSuite', 'cipherSuite', security.cipherSuite || '');
      add('SecurityDetails', '$.securityDetails.subjectName', 'subjectName', security.subjectName || security.subject || '');
      add('SecurityDetails', '$.securityDetails.issuer', 'issuer', security.issuer || '');
      (security.sanList || security.subjectAlternativeNames || []).forEach((value, index) => add('SecurityDetails', `$.securityDetails.sanList[${index}]`, `san${index + 1}`, value));
      const certificates = security.certificate || security.certificates || [];
      (Array.isArray(certificates) ? certificates : [certificates]).forEach((value, index) => add('SecurityDetails.Certificate', `$.securityDetails.certificates[${index}]`, `tlsCertificate${index + 1}`, value));
    }
    ['_resourceType', '_priority', '_initiator'].forEach(key => {
      const value = entry[key];
      if (typeof value === 'string') add('Vendor', `$.${key}`, key, value);
      if (value && typeof value === 'object') add('Vendor', `$.${key}`, key, JSON.stringify(value));
    });
    return fields;
  }
  async function normalize(entry, index, job) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw Object.assign(Error(`HAR第${index}条请求不是对象。`), { code: 'HAR_ENTRY_INVALID' });
    const request = entry.request || {}, response = entry.response || {}, url = request.url || '', urlObject = safeUrl(url);
    const record = { originalIndex: index, index, entryId: `har-entry-${index}`,
      startedDateTime: entry.startedDateTime || '', timeMs: Number(entry.time || 0) || 0,
      pageref: entry.pageref || '', serverIPAddress: entry.serverIPAddress || '', connection: entry.connection || '',
      method: request.method || '', url,
      // The effective asynchronous path must persist the same plain semantics
      // as normalizeHarEntry; URL/URLSearchParams instances are transient only.
      urlObject: urlObject ? { protocol: urlObject.protocol, pathname: urlObject.pathname, port: urlObject.port, queryEntries: Array.from(urlObject.searchParams.entries()) } : null,
      host: urlObject?.host || '', path: urlObject?.pathname || '', query: urlObject?.search || '',
      status: Number(response.status || 0) || 0, statusText: response.statusText || '', mimeType: response.content?.mimeType || '',
      request, response, securityDetails: entry._securityDetails || entry.securityDetails || null,
      fields: [], tags: new Set(), loginScore: 0 };
    await job.checkpoint();
    for (const field of rawFields(record, entry)) {
      await job.checkpoint();
      record.fields.push(makeHarField(record, field.source, field.path, field.name, field.value,field));
    }
    return record;
  }
  if (typeof includeNeighborHarEntries === 'function') includeNeighborHarEntries = function (group, strong) {
    const indexes = new Set(); let first = Infinity, last = -Infinity;
    for (const record of strong) { indexes.add(record.index); first = Math.min(first, record.index); last = Math.max(last, record.index); }
    first = Math.max(1, first - 2); last += 3;
    return group.filter(record => indexes.has(record.index) || record.index >= first && record.index <= last && !record.tags.has('StaticResource')).slice(0, 80);
  };
  async function flowsFor(pageId, records, counts, certificates, job) {
    const groups = new Map(), flows = [];
    for (const record of records) {
      await job.checkpoint();
      const key = record.pageref || record.host || 'HAR';
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(record);
    }
    for (const [key, group] of groups) {
      await job.checkpoint();
      const relevant = group.filter(r => r.loginScore > 0 || !r.tags.has('StaticResource'));
      if (!relevant.length) continue;
      const strong = relevant.filter(r => r.loginScore >= 18);
      const entries = strong.length ? includeNeighborHarEntries(group, strong) : relevant.slice(0, 20);
      const flow = await buildHarLoginFlow(pageId, key, entries, counts, flows.length + 1);
      if (typeof harAttachGroupEvidence === 'function') harAttachGroupEvidence(flow, group);
      flows.push(flow);
    }
    if (!flows.length) {
      const fallback = records.filter(r => !r.tags.has('StaticResource')).slice(0, 30);
      if (fallback.length) flows.push(await buildHarLoginFlow(pageId, 'HAR', fallback, counts, 1));
    }
    await job.checkpoint();
    const materials = harBuildGlobalVerificationContext(records, certificates);
    for (const flow of flows) {
      flowJobs.set(flow, job);
      try { await finalizeHarLoginFlow(flow, counts, materials); }
      finally { flowJobs.delete(flow); }
    }
    return flows.sort((a, b) => Number(Boolean(b.signatureVerificationSummary?.ok)) - Number(Boolean(a.signatureVerificationSummary?.ok)) || b.confidenceScore - a.confidenceScore || harTimeMs(a.startTime) - harTimeMs(b.startTime));
  }

  if (typeof analyzeHarTraffic === 'function') analyzeHarTraffic = async function (pageId, bytes, source, options = {}) {
    const context = D?.forTask(owner()) || D?.begin(null, pageId, 'HAR完整分析');
    const standalone = context && !D?.forTask(owner()), job = jobFor(options.signal, context);
    let projectInfo = null, containerType = 'HAR', sourceSummary = source;
    try {
      // postMessage/Blob snapshot the supplied source before the first await.
      job.check();
      job.stage('读取材料', { bytes: bytes?.byteLength || 0 }, 0.02);
      const parsed = await parseInWorker(options.harEntries ? { entries: options.harEntries } : { blob: new Blob([bytes]) }, job);
      job.check(); let data = parsed.data;
      if (parsed.notJson) {
        job.stage('读取Yakit/SQLite容器', {}, 0.08);
        projectInfo = await parseYakitProjectTraffic(bytes, source); job.check();
        if (!projectInfo) throw Object.assign(Error(`HAR不是有效JSON，且未识别为YakitProject/SQLite。${parsed.parseError || ''}`), { code: 'HAR_INVALID_JSON' });
        data = projectInfo.har; containerType = projectInfo.containerType;
        sourceSummary = `${source}（YakitProject：${projectInfo.flowCount} 条 HTTPFlow）`;
      }
      const entries = Array.isArray(data?.log?.entries) ? data.log.entries : Array.isArray(data?.entries) ? data.entries : [];
      if (!entries.length) throw Object.assign(Error('HAR文件中未找到请求记录。'), { code: 'HAR_NO_ENTRIES' });
      const records = [];
      for (let i = 0; i < entries.length; i++) {
        job.stage('识别请求字段', { entry: i + 1, entries: entries.length }, 0.1 + 0.35 * i / entries.length);
        records.push(await normalize(entries[i], i + 1, job));
      }
      // Parse each timestamp once, not O(n log n) repeated Date.parse calls.
      const times = new Map(records.map(r => [r, harTimeMs(r.startedDateTime)]));
      records.sort((a, b) => times.get(a) - times.get(b) || a.originalIndex - b.originalIndex);
      for (let i = 0; i < records.length; i++) {
        await job.checkpoint(); const record = records[i];
        record.index = i + 1; record.entryId = `har-entry-${i + 1}`;
        for (const field of record.fields) { field.entryIndex = record.index; field.entryId = record.entryId; }
        classifyHarEntry(record);
      }
      job.stage('关联登录流程', { entries: records.length }, 0.48);
      const challenges = countHarValues(records, 'Challenge');
      const auxiliary = options.harAuxiliaryCertificates || [];
      const flows = await flowsFor(pageId, records, challenges, auxiliary, job);
      await job.checkpoint(true);
      const rows = flows.map((flow, i) => harFlowToProtocolRow(pageId, flow, i + 1));
      const filters = readProtocolFilters(pageId), filteredRows = rows.filter(row => protocolRowMatches(row, filters));
      job.stage('完整分析完成', { entries: records.length, flows: flows.length }, 0.79);
      const result = { pageId, source: sourceSummary, containerType, filters, rows, filteredRows,
        summary: summarizeProtocolRisks(rows), maxRisk: highestRisk(rows.map(row => row.riskLevel)),
        entryCount: records.length, bodyIssues:records.flatMap(r=>r.bodyIssues||[]),bodyAdaptations:records.flatMap(r=>r.bodyAdaptations||[]), auxiliaryCertificateCount: auxiliary.length, projectInfo, parseTime: new Date().toISOString() };
      if (standalone) D?.finish(context, 'completed');
      return result;
    } catch (error) {
      D?.error(error, context); if (standalone) D?.finish(context, error.name === 'AbortError' ? 'cancelled' : 'failed');
      throw error;
    }
  };

  // In SM2, sG + (r+s)P does NOT depend on message/ID/encoding. Prepare it once
  // per actual signature and public key, using the unchanged point primitives.
  // This is algebraically the same test as the original sm2VerifyDigest.
  function prepareSm2(signature, publicKey, curve) {
    const n = curveOrder(curve), { r, s } = signature;
    if (r <= 0n || r >= n || s <= 0n || s >= n) return () => false;
    const t = mod(r + s, n);
    if (!t) return () => false;
    const point = pointAdd(pointMultiply(curve.g, s, curve), pointMultiply(publicKey, t, curve), curve);
    return point ? digest => mod(scalarFromBytes(digest) + point.x, n) === r : () => false;
  }
  if (typeof harVerifySignatureMaterials === 'function') harVerifySignatureMaterials = async function (flow, materialContext = null) {
    const job = flowJobs.get(flow) || jobFor(null, D?.current());
    return harVerifySignatureMaterialsScoped(flow, materialContext, {
      async checkpoint(stage, context) {
        await job.checkpoint(true);
        job.stage(stage, { signatures: context.signatureCount, attempts: context.attempts, limit: context.limit }, 0.6);
      },
      bind(context) { contextJobs.set(context, job); },
      release(context) { contextJobs.delete(context); }
    });
  };
  const verificationJob = context => contextJobs.get(context) || jobFor(null, D?.current());
  const tick = async (job, context, algorithm) => {
    await job.checkpoint(); job.stage(`${algorithm}自动验签`, { attempts: context.attempts, limit: context.limit }, 0.6 + 0.15 * context.attempts / context.limit);
  };
  if (typeof harTrySm2Verification === 'function') harTrySm2Verification = async function (signatures, originals, materials, context) {
    const curve = EC_CURVES.SM2P256V1, job = verificationJob(context), prepared = new Map();
    const userIds = context.userIds?.length ? context.userIds : [{ value: '1234567812345678', bytes: new TextEncoder().encode('1234567812345678'), source: '默认ID' }];
    for (const material of materials) {
      await job.checkpoint(); let publics;
      try { publics = typeof harPublicPointCandidates === 'function' ? harPublicPointCandidates(material, curve) : parsePublicPointMaterialCandidates(material.rawValue, material.format || harValueFormat(material.rawValue), curve, { includePem: true }); } catch { continue; }
      for (const pub of publics) for (const signature of signatures) {
        await job.checkpoint(); let candidates;
        try { candidates = parseSignatureMaterialCandidates(signature.computationValue || signature.rawValue, signature.format || harValueFormat(signature.rawValue), curve); } catch { continue; }
        for (const candidate of candidates) {
          await job.checkpoint();
          const key = `${pub.point.x}:${pub.point.y}:${candidate.signature.r}:${candidate.signature.s}`;
          if (!prepared.has(key)) prepared.set(key, prepareSm2(candidate.signature, pub.point, curve));
          const verify = prepared.get(key);
          for (const original of originals) for (const input of harOriginalByteCandidates(original)) {
            await tick(job, context, 'SM2');
            if (context.attempts >= context.limit) return null;
            context.attempts++;
            const common = { signatureFormat: candidate.format, originalFormat: input.format,
              publicKeyFormat: pub.format, publicKeySource: pub.source, publicKeyHex: pointToUncompressed(pub.point, curve) };
            if (input.bytes.length === curve.size && verify(input.bytes)) return harVerificationResult('SM2', signature, original, material,
              { ...common, replayProof: harVerificationReplay('SM2', input.bytes, encodeSignatureRaw(candidate.signature, curve), hexToBytes(pointToUncompressed(pub.point, curve)), { messageKind: 'digest', curve: curve.name, hash: 'SM3' }), attempts: context.attempts, digestHex: bytesToHex(input.bytes), originalRule: `${original.rule || '候选'}；按 e 值/摘要验签` });
            for (const userId of userIds) {
              await tick(job, context, 'SM2');
              if (context.attempts >= context.limit) return null;
              context.attempts++;
              const digest = harSm2MessageDigest(input.bytes, pub.point, userId.bytes, curve);
              if (verify(digest)) return harVerificationResult('SM2/SM3', signature, original, material,
                { ...common, replayProof: harVerificationReplay('SM2', input.bytes, encodeSignatureRaw(candidate.signature, curve), hexToBytes(pointToUncompressed(pub.point, curve)), { messageKind: 'message', curve: curve.name, hash: 'SM3', identity: userId.bytes }), attempts: context.attempts, digestHex: bytesToHex(digest), userId: userId.value, userIdSource: userId.source, originalRule: original.rule || '业务候选' });
            }
          }
        }
      }
    }
    return null;
  };
  if (typeof harTryRsaVerification === 'function') harTryRsaVerification = async function (signatures, originals, materials, context) {
    const job = verificationJob(context);
    for (const hash of ['SHA-256', 'SHA-1', 'SHA-384', 'SHA-512']) for (const material of materials) {
      await job.checkpoint(); let keys;
      try { keys = await harRsaPublicCandidates(material, { name: 'RSASSA-PKCS1-v1_5', hash }); } catch { continue; }
      for (const key of keys) for (const signature of signatures) for (const sig of harSignatureByteCandidates(signature)) for (const original of originals) for (const input of harOriginalByteCandidates(original)) {
        await tick(job, context, 'RSA'); if (context.attempts >= context.limit) return null; context.attempts++;
        let ok = false;
        try { ok = await crypto.subtle.verify({ name: 'RSASSA-PKCS1-v1_5' }, key.key, harRsaSignatureBytes(sig.bytes, key.key), input.bytes); } catch { /* A failed crypto attempt is not a match. */ }
        job.check();
        if (ok) return harVerificationResult(`RSA/${hash}`, signature, original, material,
          { replayProof: harVerificationReplay('RSASSA-PKCS1-v1_5', input.bytes, harRsaSignatureBytes(sig.bytes, key.key), new Uint8Array(await crypto.subtle.exportKey('spki', key.key)), { hash, keyFormat: 'spki' }), attempts: context.attempts, signatureFormat: sig.format, originalFormat: input.format, publicKeyFormat: key.format, publicKeySource: key.source, originalRule: original.rule || '业务候选' });
      }
    }
    return null;
  };
  if (typeof harTryEcdsaVerification === 'function') harTryEcdsaVerification = async function (signatures, originals, materials, context) {
    const job = verificationJob(context);
    for (const curve of [EC_CURVES['P-256'], EC_CURVES['P-384'], EC_CURVES['P-521']].filter(Boolean)) for (const material of materials) {
      if (material.verificationCurve && material.verificationCurve !== curve.name) continue;
      await job.checkpoint(); let publics;
      try { publics = typeof harPublicPointCandidates === 'function' ? harPublicPointCandidates(material, curve) : parsePublicPointMaterialCandidates(material.rawValue, material.format || harValueFormat(material.rawValue), curve, { includePem: true }); } catch { continue; }
      for (const pub of publics) for (const signature of signatures) {
        await job.checkpoint(); let candidates;
        try { candidates = parseSignatureMaterialCandidates(signature.computationValue || signature.rawValue, signature.format || harValueFormat(signature.rawValue), curve); } catch { continue; }
        for (const candidate of candidates) for (const original of originals) for (const input of harOriginalByteCandidates(original)) for (const hash of ['SHA-256', 'SHA-384', 'SHA-512', 'SM3']) {
          // Precomputed digest inputs formerly bypassed every real task yield.
          await tick(job, context, 'ECDSA'); if (context.attempts >= context.limit) return null; context.attempts++;
          const digest = input.bytes.length === curve.size ? input.bytes : await computeHashDigestBytes(hash, input.bytes);
          job.check();
          if (ecdsaVerifyDigest(digest, candidate.signature, pub.point, curve)) return harVerificationResult(`ECDSA/${curve.name}/${input.bytes.length === curve.size ? '摘要' : hash}`, signature, original, material,
            { replayProof: harVerificationReplay('ECDSA', input.bytes, encodeSignatureRaw(candidate.signature, curve), hexToBytes(pointToUncompressed(pub.point, curve)), { messageKind: input.bytes.length === curve.size ? 'digest' : 'message', curve: curve.name, hash: input.bytes.length === curve.size ? '' : hash }), attempts: context.attempts, signatureFormat: candidate.format, originalFormat: input.format, publicKeyFormat: pub.format, publicKeySource: pub.source, publicKeyHex: pointToUncompressed(pub.point, curve), digestHex: bytesToHex(digest), originalRule: original.rule || '业务候选' });
        }
      }
    }
    return null;
  };
  if (wp?.analyzeHarEntries) wp.analyzeHarEntries = (entries, options = {}) => analyzeHarTraffic('har', new Uint8Array(), options.name || '选中请求',
    { harEntries: entries, signal: options.signal, harAuxiliaryCertificates: harAuxiliaryCertificatesFromInput() });

  // The shared async primitive also serves certificate/protocol/manual SM2
  // batches. Preserve the primitive and snapshot inputs before yielding.
  if (typeof sm2VerifyDigest === 'function') {
    const original = sm2VerifyDigest;
    let lastYield = now();
    sm2VerifyDigest = async function (digest, signature, point, curve, trace = null) {
      const input = new Uint8Array(digest), sig = { ...signature }, pub = { ...point }, cv = { ...curve, g: { ...curve.g } };
      const job = jobFor(null, D?.current()); job.check();
      if (now() - lastYield >= 12) { await job.checkpoint(true); lastYield = now(); }
      return original(input, sig, pub, cv, trace);
    };
  }
  // Attach metadata to existing operations without changing Promise or result
  // semantics (a completed negative verification is not a runtime exception).
  if (typeof beginOperation === 'function') {
    const begin = beginOperation;
    beginOperation = function (...args) { const task = begin.apply(this, args); if (task) D?.begin(task, args[0], args[1]); return task; };
  }
  if (typeof computeToolResult === 'function') {
    const compute = computeToolResult;
    computeToolResult = function (id, action, ...args) {
      const context = D?.forTask(owner()); if (context) context.action = String(action);
      try {
        const result = compute.call(this, id, action, ...args);
        if (result?.then) result.then(() => D?.progress(context, '渲染结果', {}, true), error => D?.error(error, context));
        return result;
      } catch (error) { D?.error(error, context); throw error; }
    };
  }
  if (typeof finishOperation === 'function') {
    const finish = finishOperation;
    finishOperation = function (task) {
      const status = wp?.activePage?.()?.querySelector('.operation-status');
      D?.finish(D?.forTask(task), task?.cancelled ? 'cancelled' : status?.dataset.state || 'finished', status?.textContent || '');
      return finish.apply(this, arguments);
    };
  }
  if (typeof setOperationStatus === 'function') {
    const setStatus = setOperationStatus;
    setOperationStatus = function (type, message, ...args) {
      const result = setStatus.call(this, type, message, ...args), context = D?.current();
      const page = wp?.activePage?.();
      if (!page?.querySelector || !scope.document) return result;
      page.querySelector('[data-runtime-diagnostic]')?.remove();
      if (type !== 'error' || !context?.lastError || !context.active) return result;
      const details = document.createElement('details'), summary = document.createElement('summary'), text = document.createElement('pre'), copy = document.createElement('button');
      details.dataset.runtimeDiagnostic = context.id;
      summary.textContent = `错误详情 · ${context.lastError.code || context.lastError.name || 'ERROR'} · ${context.id}`;
      text.textContent = `操作：${context.tool} / ${context.action}\n阶段：${context.stage}\n原因：${context.lastError.message || context.lastError}`;
      text.style.whiteSpace = 'pre-wrap'; text.style.overflowWrap = 'anywhere';
      copy.type = 'button'; copy.textContent = '复制诊断记录';
      copy.addEventListener('click', async () => {
        try { await navigator.clipboard.writeText(D.exportText()); copy.textContent = '诊断记录已复制'; }
        catch (error) { text.textContent += `\n复制失败：${error.message}`; }
      });
      details.append(summary, text, copy); page.append(details);
      return result;
    };
  }
  scope.WorkspaceHarRuntime = Object.freeze({ jobFor, normalize, rawFields, prepareSm2 });
})(globalThis);
