/* Records use executed bytes and a fixed time; restoring never rechecks them. */
(() => {
  'use strict';
  const P = globalThis.WorkspaceEvidencePolicy, R = globalThis.WorkspaceSessionRegistry;
  if (!P || !R) return;
  const ids = ['cert-revoke', 'crl', 'timestamp'], records = new Map(), uploads = new Map(), revisions = new WeakMap(), jobs = new Map();
  const isOutput = e => e?.closest?.('.field-output,.wp-compare-panel,[data-ep-record]');
  for (const type of ['input', 'change', 'click']) document.addEventListener(type, e => { const root = e.target.closest?.('.tool-page'); if (!root || !ids.includes(root.dataset.toolId) || isOutput(e.target) || type === 'click' && !e.target.closest?.('.segment,[data-run=clear],[data-run=clean]')) return; revisions.set(root, (revisions.get(root) || 0) + 1); }, true);
  const priorConfig = toolConfigFor;
  toolConfigFor = function (id) {
    const c = priorConfig(id); if (!ids.includes(id) || !c) return c;
    const fields = [...c.fields.filter(f => !f.output), specField('evidenceReviewTime', '复核时间', '2026-10-23T12:00:00+08:00', '可选；留空固定使用本次执行时刻，填写须含秒和时区；原材料与策略随工作区保存。', { control: 'input', required: false, segments: ['字符串'], active: '字符串', hideSegments: true, hideStandardActions: true, hideFooter: true })];
    if (id === 'cert-revoke') fields.push(specField('ocspSavedResponse', '已保存 OCSP 响应（可选）', '上传响应 DER 或粘贴 Hex / Base64', '离线复核使用当前目标证书、直接签发者和该响应，不访问网络。', { segments: ['十六进制', 'Base64'], active: '十六进制', required: false, extraActions: [['upload-file', '上传响应']], accept: '.ocsp,.der,application/ocsp-response,application/octet-stream' }));
    fields.push(...c.fields.filter(f => f.output));
    return { ...c, fields, actions: id === 'cert-revoke' ? [...c.actions, ['ocsp-recheck', '复核已保存 OCSP 响应']] : c.actions };
  };
  const parentCompute = computeToolResult;
  computeToolResult = function (id, action, ...args) {
    if (id === 'cert-revoke' && action === 'ocsp-recheck') return computeCertificateResult(id, action);
    return parentCompute.call(this, id, action, ...args);
  };
  function retainUpload(pageId, field, file) {
    if (!ids.includes(pageId) || !(file instanceof File) || !field?.dataset.fieldId) return;
    const control = getFieldControl(field); if (!control || control.type === 'file') return;
    uploads.set(pageId + ':' + field.dataset.fieldId, { pageId, fieldId: field.dataset.fieldId, file, value: control.value, format: getActiveSegment(field) });
  }
  function sourceFile(pageId, id) {
    const integrated = globalThis.WorkspaceProductivity?.getInputFile?.(pageId, id)?.file; if (integrated) return integrated;
    const r = uploads.get(pageId + ':' + id); if (!r) return null;
    const field = state.activePage === pageId ? fieldById(id) : null;
    const current = field ? { value: getFieldControl(field)?.value, active: getActiveSegment(field) } : state.formState?.[pageId]?.fields?.[id];
    return current?.value === r.value && current?.active === r.format ? r.file : null;
  }
  function begin(pageId) {
    const root = document.querySelector(`.tool-page[data-tool-id="${pageId}"]`), controls = [...(root?.querySelectorAll('input,textarea,select') || [])].filter(e => !e.closest('.field-output,.wp-compare-panel,[data-ep-record]'));
    const initial = controls.map(e => [e, e.value, e.checked, [...(e.files || [])]]);
    const segments = [...(root?.querySelectorAll('.segment') || [])].filter(e => !e.closest('.field-output,.wp-compare-panel,[data-ep-record]')).map(e => [e, e.className]);
    const policy = P.fixed(fieldValue('evidenceReviewTime') || ''), revision = revisions.get(root) || 0, job = (jobs.get(pageId) || 0) + 1; jobs.set(pageId, job);
    const sources = {};
    for (const id of ['input', 'chain', 'issuerCert', 'ocspSavedResponse', 'original', 'timestampRequest', 'timestampSignerCertificate']) {
      const file = sourceFile(pageId, id);
      if (file instanceof File) sources[id] = file;
    }
    return { policy, sources, acceptField(id) { for (const row of initial) if (row[0].closest('[data-field-id]')?.dataset.fieldId === id) row[1] = row[0].value; }, current: () => jobs.get(pageId) === job && (!root || (revisions.get(root) || 0) === revision && Object.entries(sources).every(([id, file]) => sourceFile(pageId, id) === file) && root.isConnected && state.activePage === pageId && segments.every(([e, c]) => e.isConnected && e.className === c) && initial.every(([e, value, checked, files]) => e.isConnected && e.value === value && e.checked === checked && files.length === (e.files?.length || 0) && files.every((f, i) => e.files[i] === f))) };
  }
  async function record(pageId, kind, review, materials, result, extra = {}) {
    if (!review) return result;
    const captured = Object.fromEntries(Object.entries(materials).map(([id, bytes]) => [id, new Uint8Array(bytes)]));
    const materialHashes = {};
    for (const [id, bytes] of Object.entries(captured)) materialHashes[id] = [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))].map(x => x.toString(16).padStart(2, '0')).join('');
    if (!review.current()) throw Object.assign(Error('材料或页面已变化，未采用旧证据复核结果。'), { name: 'AbortError' });
    const entry = { version: 1, pageId, kind, policy: review.policy, sources: review.sources, materials: captured, materialHashes, result: structuredClone(result), extra: structuredClone(extra), restored: false };
    validate({ version: 1, records: [entry] }); records.set(pageId, entry); render(); return result;
  }
  function validate(data) {
    if (data?.version !== 1 || !Array.isArray(data.records) || data.records.length > ids.length) throw Error('复核证据存档无效。');
    if (data.uploads !== undefined && (!Array.isArray(data.uploads) || data.uploads.length > 21 || data.uploads.some(u => !ids.includes(u?.pageId) || typeof u.fieldId !== 'string' || !(u.file instanceof File) || u.file.size > 128 * 1048576 || typeof u.value !== 'string' || typeof u.format !== 'string'))) throw Error('复核原文件存档无效。');
    const seen = new Set();
    for (const r of data.records) {
      if (r?.version !== 1 || !ids.includes(r.pageId) || seen.has(r.pageId) || typeof r.kind !== 'string' || !r.sources || !r.materials || !r.materialHashes || !r.result || typeof r.restored !== 'boolean') throw Error('复核证据内容无效。');
      seen.add(r.pageId); P.validate(r.policy);
      if (Object.keys(r.sources).length > 7 || !Object.values(r.sources).every(f => f instanceof File) || Object.values(r.sources).some(f => f.size > 128 * 1048576)) throw Error('复核原文件无效。');
      if (!Object.keys(r.materials).length || Object.keys(r.materials).length > 8 || Object.entries(r.materials).some(([id, b]) => !(b instanceof Uint8Array) || b.length > (id === 'original' ? 128 : 16) * 1048576 || !/^[a-f0-9]{64}$/.test(r.materialHashes[id] || ''))) throw Error('复核材料或摘要无效。');
    }
  }
  function render() {
    const root = document.querySelector('.tool-page'), entry = records.get(root?.dataset.toolId); if (!entry || root.querySelector('[data-ep-record]')?._entry === entry) return;
    root.querySelector('[data-ep-record]')?.remove();
    const fold = document.createElement('details'); fold.dataset.epRecord = ''; fold._entry = entry; fold.className = 'evidence-review-record';
    const summary = document.createElement('summary'); summary.textContent = '查看本次复核证据';
    const text = document.createElement('p'); text.textContent = `${entry.restored ? '保存时历史结果；恢复未重算。' : ''}本记录保留执行时的固定材料；更改输入不会改写本记录。复核时刻 ${entry.policy.reviewAt}；原材料 ${Object.keys(entry.materials).length} 份。${entry.policy.boundary}`;
    fold.append(summary, text);
    const save = (type, name, value) => { const a = document.createElement('a'), url = URL.createObjectURL(new Blob([value], { type })); a.href = url; a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(url), 10000); };
    for (const [label, action] of [
      ['导出证据 JSON', () => save('application/json', '复核证据.json', JSON.stringify({ ...entry, sources: Object.fromEntries(Object.entries(entry.sources).map(([k, f]) => [k, { name: f.name, bytes: f.size }])), materials: Object.fromEntries(Object.entries(entry.materials).map(([k, b]) => [k, bytesToHex(b)])) }, null, 2))],
      ['导出报告 TXT', () => save('text/plain;charset=utf-8', '复核报告.txt', [text.textContent, `类型：${entry.kind}`, `执行时刻：${entry.policy.recordedAt}`, ...Object.entries(entry.materials).map(([id, b]) => `${id}：${b.length} 字节，SHA-256 ${entry.materialHashes[id]}`), JSON.stringify(entry.result, null, 2)].join('\n'))]
    ]) { const b = document.createElement('button'); b.type = 'button'; b.className = 'small-button'; b.textContent = label; b.addEventListener('click', action); fold.append(b); }
    if (entry.kind === 'OCSP' && entry.materials.response) { const b = document.createElement('button'); b.type = 'button'; b.className = 'small-button'; b.textContent = '带入保存的 OCSP 响应'; b.addEventListener('click', () => { setFieldValue('ocspSavedResponse', bytesToHex(entry.materials.response)); }); fold.append(b); }
    root.append(fold);
  }
  R.register('evidence-review-policy', { missingData: () => ({ version: 1, records: [] }), capture: ({ pageIds }) => ({ version: 1, uploads: [...uploads.values()].filter(u => pageIds.includes(u.pageId) && sourceFile(u.pageId, u.fieldId) === u.file).map(u => structuredClone(u)), records: [...records.values()].filter(r => pageIds.includes(r.pageId)).map(r => structuredClone(r)) }), validate,
    restore(data) { uploads.clear(); for (const u of data.uploads || []) uploads.set(u.pageId + ':' + u.fieldId, structuredClone(u)); records.clear(); for (const entry of data.records) records.set(entry.pageId, { ...structuredClone(entry), restored: true }); }, afterRender: render });
  new MutationObserver(render).observe(document.getElementById('content'), { childList: true, subtree: true });
  globalThis.WorkspaceEvidencePolicyUi = Object.freeze({ begin, record, retainUpload, sourceFile });
})();
