/* Read-only compatibility for archives created before batch certificate checks
 * were removed. No UI, parsers, cryptographic calls, or render hooks. */
(() => {
  'use strict';
  const R = globalThis.WorkspaceSessionRegistry, moduleId = 'certificate-tools';
  if (!R || R.entries().some(([id]) => id === moduleId)) return;
  const fileBytes = 2 * 1048576;
  const purposes = new Set(['serverAuth', 'clientAuth', 'codeSigning', 'emailProtection', 'timeStamping']);
  const outcomes = new Set(['passed', 'failed', 'not-performed', 'performed', 'unsupported', 'incomplete', 'explicit-anchor-reached', 'not-established']);
  const check = (ok, text) => { if (!ok) throw Error(text); };
  let archive = null;
  const string = x => typeof x === 'string', file = f => f instanceof File && f.size <= fileBytes;
  function validateReport(r) {
    check(r?.version === 1 && string(r.applicationVersion) && string(r.createdAt) && Array.isArray(r.sources) && r.sources.length <= 64 && r.sources.every(s => s && string(s.name) && string(s.role) && Number.isSafeInteger(s.bytes) && s.bytes > 0 && s.bytes <= fileBytes) && Array.isArray(r.inventory) && r.inventory.length <= 64 && Array.isArray(r.inputErrors) && Array.isArray(r.relations) && r.relations.length <= 512 && Array.isArray(r.paths) && r.paths.length === r.inventory.length && r.summary && r.parameters && Array.isArray(r.boundaries) && r.boundaries.every(string) && typeof r.truncated === 'boolean', '证书报告结构无效。');
    const ids = new Set(), validCheck = x => x && outcomes.has(x.status) && string(x.detail);
    check(r.privateKeySource === null || r.privateKeySource && string(r.privateKeySource.name) && Number.isSafeInteger(r.privateKeySource.bytes) && r.privateKeySource.bytes > 0 && r.privateKeySource.bytes <= 262144, '证书配对私钥来源记录无效。');
    for (const row of r.inventory) {
      check(row && /^[a-f0-9]{64}$/.test(row.id) && row.fingerprint === row.id && !ids.has(row.id) && Array.isArray(row.sources) && row.sources.every(string) && ['subject', 'issuer', 'serial', 'algorithm', 'notBefore', 'notAfter', 'ski', 'aki'].every(k => string(row[k])) && typeof row.explicitAnchor === 'boolean' && row.checks && ['structure', 'time', 'name', 'purpose', 'privateKey'].every(k => validCheck(row.checks[k])) && Array.isArray(row.extensionIssues) && row.extensionIssues.every(string), '证书清单内容无效。'); ids.add(row.id);
    }
    for (const x of r.relations) check(x && ids.has(x.child) && ids.has(x.parent) && ['name', 'keyIdentifier', 'signature'].every(k => validCheck(x[k])), '证书候选关系无效。');
    const pathIds = new Set();
    for (const x of r.paths) {
      check(x && ids.has(x.certificate) && !pathIds.has(x.certificate) && Array.isArray(x.candidates) && x.candidates.length <= 16 && typeof x.truncated === 'boolean', '证书路径内容无效。'); pathIds.add(x.certificate);
      for (const p of x.candidates) {
        check(p && Array.isArray(p.certificates) && p.certificates.length > 0 && p.certificates.length <= 16 && p.certificates[0] === x.certificate && p.certificates.every(id => ids.has(id)) && new Set(p.certificates).size === p.certificates.length && ['signatureMath', 'chain', 'trust'].every(k => validCheck(p[k])) && Array.isArray(p.issues) && p.issues.every(string) && string(p.terminal), '证书候选路径无效。');
        for (let i = 1; i < p.certificates.length; i++) check(r.relations.some(e => e.child === p.certificates[i - 1] && e.parent === p.certificates[i] && e.signature.status === 'passed' && e.keyIdentifier.status !== 'failed'), '证书路径没有对应的通过签名记录。');
        if (p.chain.status === 'passed') check(p.terminal === 'anchor' && r.inventory.find(c => c.id === p.certificates.at(-1)).explicitAnchor && p.issues.length === 0 && p.trust.status === 'explicit-anchor-reached', '证书通过结论没有对应的明确锚。');
      }
      check(x.passingPaths === x.candidates.filter(p => p.chain.status === 'passed').length, '证书通过路径数量不一致。');
    }
    check(validCheck(r.privateKey) && r.summary.certificates === r.inventory.length && r.summary.signatureChecks === r.relations.length && r.summary.invalidInputs === r.inputErrors.length && r.summary.explicitAnchors === r.inventory.filter(x => x.explicitAnchor).length && r.summary.matchedKeys === r.inventory.filter(x => x.checks.privateKey.status === 'passed').length && r.summary.signaturePassed === r.relations.filter(x => x.signature.status === 'passed').length && r.summary.certificatesWithPath === r.paths.filter(x => x.passingPaths).length, '证书统计与实际记录不一致。');
    check(r.inputErrors.every(x => x && string(x.name) && string(x.detail)) && ['atTime', 'hostname', 'purpose'].every(k => string(r.parameters[k])), '证书报告参数或问题清单无效。');
  }
  function validate(data) {
    check(data?.version === 1 && (data.model === null || typeof data.model === 'object'), '证书工作区模型无效。'); if (!data.model) return;
    const m = data.model;
    const inputs = x => x && Array.isArray(x.files) && Array.isArray(x.anchors) && x.files.length + x.anchors.length <= 64 && [...x.files, ...x.anchors].every(file) && (x.privateKey === null || x.privateKey instanceof File && x.privateKey.size <= 262144) && x.parameters && ['atTime', 'hostname', 'purpose'].every(k => string(x.parameters[k])) && (!x.parameters.purpose || purposes.has(x.parameters.purpose));
    check(m.version === 1 && inputs(m) && string(m.status) && ['open', 'stale', 'historical', 'running'].every(k => typeof m[k] === 'boolean') && Number.isSafeInteger(m.omittedSteps) && m.omittedSteps >= 0 && m.omittedSteps <= 1024 && Array.isArray(m.steps) && m.steps.length <= 128 && (!m.omittedSteps || m.steps.length === 128) && m.steps.every(s => s && ['title', 'formula', 'principle'].every(k => string(s[k])) && Array.isArray(s.values) && s.values.every(v => v && string(v.label) && string(v.text))), '证书文件或参数状态无效。');
    if (m.report) {
      validateReport(m.report); check(inputs(m.reportInputs), '证书结果缺少保存时原文件。');
      const saved = m.reportInputs, params = m.report.parameters, sources = [...saved.files.map(f => ({ file: f, role: '待检查证书' })), ...saved.anchors.map(f => ({ file: f, role: '明确信任锚' }))];
      check(params.hostname === saved.parameters.hostname.trim() && params.purpose === saved.parameters.purpose && Number.isFinite(Date.parse(params.atTime)) && (!saved.parameters.atTime || Date.parse(params.atTime) === Date.parse(saved.parameters.atTime)), '证书报告参数与执行时输入不一致。');
      check(m.report.sources.length === sources.length && m.report.sources.every((s, i) => s.name === sources[i].file.name.slice(0, 512) && s.bytes === sources[i].file.size && s.role === sources[i].role), '证书报告来源与执行时文件不一致。');
      check(saved.privateKey ? m.report.privateKeySource?.name === saved.privateKey.name.slice(0, 512) && m.report.privateKeySource?.bytes === saved.privateKey.size : m.report.privateKeySource === null, '证书报告私钥来源不一致。');
      if (!m.stale) check(m.files.length === m.reportInputs.files.length && m.anchors.length === m.reportInputs.anchors.length && m.files.every((f, i) => f === m.reportInputs.files[i]) && m.anchors.every((f, i) => f === m.reportInputs.anchors[i]) && m.privateKey === m.reportInputs.privateKey && JSON.stringify(m.parameters) === JSON.stringify(m.reportInputs.parameters), '证书结果与当前输入不一致。');
    } else check(m.reportInputs === null, '证书结果来源缺少报告。');
  }
  R.register(moduleId, {
    missingData() { return { version: 1, model: null }; },
    capture({ pageIds = [], scope } = {}) {
      // All-tabs saves retain archived data even after its original tab closed.
      // A current-page save must not include unrelated stored material.
      return { version: 1, model: scope === 'all' || pageIds.includes('cert-format') ? structuredClone(archive) : null };
    },
    validate,
    restore(data) {
      // Former execution flags are archived values and cannot schedule work.
      validate(data);
      archive = structuredClone(data.model);
    }
  });
})();
