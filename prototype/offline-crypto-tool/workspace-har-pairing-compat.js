/* Exact HAR signature material pairing. These adapters choose bounded inputs;
 * all signature mathematics remain in the existing verification paths. */
(() => {
  'use strict';
  if (typeof harVerifySignatureMaterialsScoped !== 'function' || typeof harSignatureValueSources !== 'function') throw Error('HAR材料配对组件依赖未加载。');
  const originalSources = harSignatureValueSources, originalBytes = harOriginalByteCandidates;
  const MAX_ORIGINALS = 140, MAX_IDS = 20, MAX_SIGNATURES = 12;
  const stringMaterial = value => value && !value.referenceOnly && (value.valueType === undefined || value.valueType === 'string') && typeof (value.rawValue ?? value.value) === 'string';
  const entry = value => String(value?.originalIndex || value?.requestEvidence?.originalIndex || value?.entryIndex || '');
  const position = value => JSON.stringify(harEvidenceLocation(value));
  const raw = value => value.rawValue ?? value.value;
  const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  function alias(value) { return { ...harEvidenceLocation(value), rawValue: String(value.rawValue ?? value.value ?? ''), format: value.format || '' }; }
  function signatureBytes(source) {
    const value = source.computationValue || source.rawValue, format = harPreferredFormat(source);
    try {
      if (format === 'hex') return bytesFromValue(value, '十六进制');
      if (format === 'base64' || /-----BEGIN\s/.test(value)) return WorkspaceTextMaterial.decode(value, { format: format === 'base64' ? 'base64' : 'auto' }).bytes;
      const candidates = harSignatureByteCandidates(source);
      return candidates.length && candidates.every(v => equal(v.bytes, candidates[0].bytes)) ? candidates[0].bytes : null;
    } catch { return null; }
  }
  function isCms(bytes) { try { return Boolean(globalThis.WorkspaceCmsMaterial?.inspect(bytes)?.containerKind); } catch { return false; } }
  harSignatureValueSources = function(flow) {
    const out = [], identities = new Map(), fields = new Map((flow.fields || []).map(f => [position(f), f]));
    for (const source of originalSources.call(this, flow)) {
      const field = fields.get(position(source));
      if (!stringMaterial(field || source)) continue;
      const bytes = signatureBytes(source), request = entry(source);
      // The following CMS adapter retains its own container aliases. Unknown
      // request identity or ambiguous/invalid encodings are never merged.
      const key = request && bytes?.length && !isCms(bytes) ? `${request}|${bytesToHex(bytes)}` : '';
      const known = key && identities.get(key), location = alias(source);
      if (known) { if (!known.signatureAliases.some(v => JSON.stringify(v) === JSON.stringify(location))) known.signatureAliases.push(location); continue; }
      const value = { ...source, signatureAliases: [location] };
      if (key) identities.set(key, value);
      out.push(value);
    }
    return out;
  };

  const explicit = field => Boolean(field && (field.type === 'SigningOriginal' || field.semantics?.some(s => s === 'SigningOriginal' || s === 'Digest') || harFieldLooksExplicitOriginalCandidate(field)));
  function originalPool(flow, context, signature) {
    const out = [], seen = new Set(), fields = new Map();
    for (const source of [flow, context].filter(Boolean)) for (const field of source.fields || []) fields.set(position(field), field);
    function add(candidate, declared = false) {
      const observed = fields.get(position(candidate)) || candidate;
      if (!stringMaterial(observed)) return;
      const value = raw(observed);
      if (value === '' && !declared && !explicit(observed)) return;
      const locations = candidate.components || [];
      // Generated legacy combinations must not turn a displayed JSON number,
      // null, unknown body encoding or reference back into string evidence.
      if (locations.some(location => !stringMaterial(fields.get(position(location)) || location))) return;
      const key = JSON.stringify([value, position(candidate), locations]);
      if (seen.has(key)) return;
      seen.add(key);
      out.push({ ...harEvidenceLocation(candidate), components: locations, rawValue: value, value,
        label: candidate.label || '签名原文候选', format: candidate.format || harValueFormat(value),
        rule: candidate.rule || (declared ? '显式签名原文字段' : '业务候选'), type: candidate.type || '',
        explicitOriginal: declared || explicit(observed), valueType: 'string', _harExplicitEmpty: value === '' });
    }
    for (const source of [flow, context].filter(Boolean)) {
      for (const field of source.fields || []) if (explicit(field)) add(field, true);
      for (const item of source.keyData || []) if (item.type === 'SigningOriginal') add(item, true);
      for (const candidate of harGeneratedSigningOriginalCandidates(source)) add(candidate);
    }
    const requests = new Set(signature ? [entry(signature)].filter(Boolean) : harSignatureValueSources(flow).map(entry).filter(Boolean));
    const related = value => requests.has(entry(value)) || value.components?.length && value.components.every(v => requests.has(entry(v)));
    const rank = value => (related(value) ? 1000 : 0) + (value.explicitOriginal ? 200 : 0);
    out.sort((a, b) => rank(b) - rank(a));
    return { candidates: out.slice(0, MAX_ORIGINALS), available: out.length, truncated: Math.max(0, out.length - MAX_ORIGINALS) };
  }
  harSignatureOriginalSources = function(flow) { return originalPool(flow, null, null).candidates; };
  harOriginalByteCandidates = function(candidate) {
    if (candidate?._harExplicitEmpty && candidate.rawValue === '' && candidate.valueType === 'string') return [{ bytes: new Uint8Array(), format: '字符串' }];
    return originalBytes.call(this, candidate);
  };

  function identityPool(flow, context, signature) {
    const requests = new Set(signature ? [entry(signature)].filter(Boolean) : harSignatureValueSources(flow).map(entry).filter(Boolean));
    const values = [], seen = new Map();
    const add = (value, source, location, priority) => {
      if (typeof value !== 'string') return;
      const bytes = harExactUtf8Bytes(value), key = bytesToHex(bytes), existing = seen.get(key);
      if (existing) { if (location) existing.locations.push(harEvidenceLocation(location)); if (priority > existing.priority) Object.assign(existing, { source, location, priority }); return; }
      const item = { value, bytes, source, format: '字符串', locations: location ? [harEvidenceLocation(location)] : [], priority, location };
      seen.set(key, item); values.push(item);
    };
    for (const source of [flow, context].filter(Boolean)) for (const field of source.fields || []) {
      if (!stringMaterial(field) || !/user[_-]?id|userid|certdn|subjectdn|sm2id|signid|用户标识/i.test(harFieldNameText(field))) continue;
      const value = raw(field);
      if (value.length > 128) continue;
      const named = /^(?:sm2[_-]?id|sign[_-]?id)$/i.test(field.name || ''), local = requests.has(entry(field));
      add(value, `请求 #${field.entryIndex || field.originalIndex || '-'} ${field.name}`, field, (named ? 400 : 100) + (local ? 200 : 0));
    }
    add('1234567812345678', '默认ID', null, 250); add('', '空用户标识', null, 240);
    values.sort((a, b) => b.priority - a.priority);
    return { candidates: values.slice(0, MAX_IDS), available: values.length, truncated: Math.max(0, values.length - MAX_IDS) };
  }
  harSm2UserIdCandidates = function(flow) { return identityPool(flow, null, null).candidates; };

  harVerifySignatureMaterialsScoped = async function(flow, materialContext = null, hooks = {}) {
    const signatures = harSignatureValueSources(flow);
    const publicMaterials = harMergeHarSources(harPublicKeySources(flow), materialContext ? harPublicKeySources(materialContext) : [], 36);
    const routes = publicMaterials.map(harPublicMaterialRoute), limit = materialContext ? 6000 : 3000;
    const context = { attempts: 0, limit, signatureCount: signatures.length, originalCount: 0, publicKeyCount: publicMaterials.length, globalMaterialSearch: Boolean(materialContext), userIds: [] };
    Object.defineProperty(context, 'checkpoint', { value: () => hooks.checkpoint?.('SM9自动验签', context) });
    Object.defineProperty(context, 'identityFields', { value: flow.fields || [] });
    const keyRouting = routes.map(route => ({ ...harEvidenceLocation(route.material), family: route.family, curve: route.curve || '', algorithmOid: route.algorithmOid || '', reason: route.reason, notes: route.notes || [] }));
    const families = [['SM2', harTrySm2Verification], ['RSA', harTryRsaVerification], ['ECDSA', harTryEcdsaVerification], ['SM9', harTrySm9Verification]], results = [];
    await hooks.checkpoint?.('准备自动验签', context); hooks.bind?.(context);
    try {
      for (let index = 0; index < Math.max(1, signatures.length); index++) {
        checkOperationCancellation();
        const signature = signatures[index], originals = originalPool(flow, materialContext, signature), identities = identityPool(flow, materialContext, signature);
        context.originalCount = originals.candidates.length; context.userIds = identities.candidates;
        const before = context.attempts, attemptedFamilies = []; let found = null;
        context.uncheckedReasons = [];
        const missing = [signature ? '' : '未识别签名值', context.originalCount ? '' : '未形成签名原文候选', publicMaterials.length ? '' : '未识别证书或公钥'].filter(Boolean).join('；');
        const unchecked = missing || (index >= MAX_SIGNATURES ? '达到12个签名的自动计算预算；此签名未检查。' : context.attempts >= limit ? '本组自动计算预算已耗尽；此签名未检查。' : '');
        if (!unchecked) for (const [family, verify] of families) {
          const materials = routes.filter(v => v.family === family).map(v => v.material);
          if (!materials.length || context.attempts >= limit) continue;
          await hooks.checkpoint?.(`${family}自动验签`, context); const start = context.attempts;
          found = await verify([signature], originals.candidates, materials, context);
          if (context.attempts > start) attemptedFamilies.push(family);
          await hooks.checkpoint?.(`${family}自动验签`, context); if (found) break;
        }
        const attempts = context.attempts - before, exhausted = context.attempts >= limit, omitted = originals.truncated || identities.truncated;
        let reason = unchecked || context.uncheckedReasons.join('；') || (!attempts ? '公钥算法、曲线或签名表示未明确匹配已支持的自动验签路径；未猜测算法。' : exhausted ? '达到自动候选预算，仍未找到匹配；未证明签名错误。' : '已检查与明确公钥类型兼容的候选，未找到匹配；未证明业务认证失败或已穷尽厂商签名规则。');
        if (!found && omitted) reason += `；容量限制保留 ${originals.truncated} 个原文和 ${identities.truncated} 个ID候选未自动尝试，原材料未删除。`;
        if (found?.algorithm?.startsWith('SM2') && found.replayProof?.messageKind === 'message') {
          const identity = identities.candidates.find(v => v.value === found.userId);
          if (identity?.location && found.originalInputs?.userId) found.originalInputs.userId = { ...found.originalInputs.userId, location: harEvidenceLocation(identity.location) };
        }
        results.push({ ...context, ...found, ok: Boolean(found?.ok), attempted: attempts > 0,
          status: found?.ok ? '此签名验签通过' : attempts ? exhausted || omitted ? '部分尝试/未匹配' : '候选未匹配' : '未执行验签',
          outcome: found?.ok ? 'verified' : attempts ? exhausted || omitted ? 'partial' : 'unmatched' : 'unchecked',
          reason: found?.ok ? '仅此签名、原文和公钥组合通过数学验签；不代表其他签名、业务登录或证书信任。' : reason,
          attempts, totalAttempts: context.attempts, attemptedFamilies, keyRouting,
          signatureValue: signature?.rawValue || '', signatureLocation: harEvidenceLocation(signature), signatureAliases: signature?.signatureAliases || [],
          signatureMeta: found?.signatureMeta || harEvidenceLocationText(signature), signatureCount: signatures.length,
          scope: 'signature-material', candidateSearchComplete: Boolean(found?.ok), boundedCandidateSearch: true,
          candidateLimits: { signatures: MAX_SIGNATURES, originals: MAX_ORIGINALS, publicKeys: 36, userIds: MAX_IDS, attempts: limit },
          candidateCoverage: { originals: { available: originals.available, considered: originals.candidates.length, omitted: originals.truncated }, userIds: { available: identities.available, considered: identities.candidates.length, omitted: identities.truncated } } });
      }
    } finally { hooks.release?.(context); }
    return results;
  };
  globalThis.WorkspaceHarPairingCompatibility = Object.freeze({ originals: originalPool, identities: identityPool, signatureBytes });
})();
