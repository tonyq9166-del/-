/* A verification step inside the existing HAR/UKey/device correlation dialog. */
(() => {
  'use strict';
  const V = window.WorkspaceSignatureVerifier;
  if (!V) return;
  const names = { signature: '签名', message: '原文', challenge: '挑战值', digest: '摘要', certificate: '证书', 'public-key': '公钥', data: '数据' };
  function mount({ host, report, alive, locate, status = () => {} }) {
    if (!host || host.querySelector('[data-login-verification]')) return () => {};
    const panel = document.createElement('section'); panel.dataset.loginVerification = ''; panel.className = 'wv-panel';
    panel.innerHTML = `<h3>对所选材料执行签名验签</h3><p>先选择精确原文、签名值及签名者证书/公钥。来源匹配、签名值验证、证书信任与登录结果分别判断。</p>
      <div class="wv-grid"><label>签名算法<select data-lv-algorithm></select></label><label>椭圆曲线签名表示<select data-lv-signature-format><option value="der">ASN.1 DER（r、s）</option><option value="raw">定长 r||s</option></select></label>
      <label>输入含义<select data-lv-mode><option value="message">原文（由所选算法处理）</option><option value="sm2-digest">SM2完整摘要e（32字节，不再哈希）</option></select></label><label data-lv-salt-label hidden>PSS盐长度（字节）<input type="number" value="32" min="0" max="1024" data-lv-salt></label>
      <label data-lv-id-label>SM2用户标识（UTF-8；不删除空格）<input value="1234567812345678" data-lv-id></label></div>
      <div class="wv-grid" data-lv-materials></div><p data-lv-status data-op-message data-status-tone="idle" class="cr-status" role="status" aria-live="polite">未执行验签。</p>
      <div class="cr-actions"><button type="button" data-lv-run>执行验签</button><button type="button" data-lv-cancel disabled title="仅在验签运行时可取消">取消验签</button></div><pre data-lv-result hidden></pre>`;
    host.append(panel); const q = s => panel.querySelector(s), records = report.matches || [];
    let revision = 0, disposed = false, controller = null;
    function showStatus(text, tone) { const node=q('[data-lv-status]');node.dataset.statusTone=tone;node.textContent=text; }
    const orderedAlgorithms = ['SM2-SM3', 'RSA-SHA-256', 'PSS-SHA-256', 'ECDSA-SHA-256', 'Ed25519', ...Object.keys(V.algorithms)];
    for (const id of new Set(orderedAlgorithms)) { const o = document.createElement('option'); o.value = id; o.textContent = V.algorithms[id]; q('[data-lv-algorithm]').append(o); }
    for (const [id, label, preferred] of [['message', '待验原文／摘要', ['message', 'challenge', 'digest']], ['signature', '签名值', ['signature']], ['publicKey', '签名者证书／SPKI', ['certificate', 'public-key']]]) {
      const section = document.createElement('div'); section.className = 'wv-material'; section.dataset.lvField = id;
      const lab = document.createElement('label'); lab.textContent = label;
      const select = document.createElement('select'); select.dataset.lvSource = id;
      const candidates = [...records].sort((a, b) => Number(preferred.includes(b.kind)) - Number(preferred.includes(a.kind)));
      for (const m of candidates) { const o = document.createElement('option'); o.value = m.id; o.textContent = `${m.id} · ${names[m.kind] || m.kind} · ${m.byteLength}字节 · ${m.sourceIds.join('/')}`; select.append(o); }
      const manual = document.createElement('option'); manual.value = 'manual'; manual.textContent = '补充材料（粘贴）'; select.append(manual); if (!records.some(m => preferred.includes(m.kind))) select.value = 'manual';
      lab.append(select); section.append(lab);
      const manualBox = document.createElement('div'); manualBox.dataset.lvManual = id;
      const formatLabel = document.createElement('label'); formatLabel.textContent = '补充材料表示'; const format = document.createElement('select'); format.dataset.lvEncoding = id;
      for (const name of id === 'message' ? ['字符串', 'Hex', 'Base64'] : ['Hex', 'Base64', 'PEM']) { const o = document.createElement('option'); o.textContent = name; format.append(o); }
      if (id === 'publicKey') format.value = 'PEM'; formatLabel.append(format);
      const textLabel = document.createElement('label'); textLabel.textContent = '补充材料内容'; const text = document.createElement('textarea'); text.rows = 4; text.spellcheck = false; text.dataset.lvText = id; textLabel.append(text);
      manualBox.append(formatLabel, textLabel); section.append(manualBox);
      const length = document.createElement('p'); length.dataset.lvLength = id; const locations = document.createElement('div'); locations.dataset.lvLocations = id;
      section.append(length, locations); q('[data-lv-materials]').append(section);
    }
    const valid = token => !disposed && panel.isConnected && alive() && revision === token;
    function clearCurrent() { delete report.signatureVerificationResult; report.signatureVerification = 'not-executed'; }
    function stop() { revision++; controller?.abort(); controller = null; q('[data-lv-run]').disabled = false; q('[data-lv-cancel]').disabled = true; }
    function material(id) {
      const chosen = q(`[data-lv-source="${id}"]`).value;
      if (chosen === 'manual') return { bytes: V.decode(q(`[data-lv-text="${id}"]`).value, q(`[data-lv-encoding="${id}"]`).value), source: { type: 'manual', encoding: q(`[data-lv-encoding="${id}"]`).value } };
      const m = records.find(m => m.id === chosen); if (!m) throw Error('未选择' + id);
      return { bytes: V.decode(m.bytesHex, 'Hex'), source: { type: 'correlated', materialId: m.id, occurrences: m.occurrences, sourceIds: m.sourceIds } };
    }
    function sync() {
      const algorithm = q('[data-lv-algorithm]').value, sm2 = algorithm === 'SM2-SM3';
      q('[data-lv-id-label]').hidden = !sm2 || q('[data-lv-mode]').value === 'sm2-digest';
      q('[data-lv-salt-label]').hidden = !algorithm.startsWith('PSS-');
      q('[data-lv-mode] option[value="sm2-digest"]').disabled = !sm2;
      if (!sm2 && q('[data-lv-mode]').value !== 'message') q('[data-lv-mode]').value = 'message';
      q('[data-lv-signature-format]').disabled = !(sm2 || algorithm.startsWith('ECDSA-'));
      for (const id of ['message', 'signature', 'publicKey']) {
        const chosen = q(`[data-lv-source="${id}"]`).value; q(`[data-lv-manual="${id}"]`).hidden = chosen !== 'manual';
        const target = q(`[data-lv-locations="${id}"]`); target.replaceChildren();
        try { const a = material(id).bytes; q(`[data-lv-length="${id}"]`).textContent = `${a.length} 字节 / ${a.length * 8} 位 · Hex ${a.length * 2} 字符 · Base64 ${Math.ceil(a.length / 3) * 4} 字符`; }
        catch (e) { q(`[data-lv-length="${id}"]`).textContent = '长度未确定：' + e.message; }
        const m = records.find(r => r.id === chosen);
        for (const sourceId of m?.sourceIds || []) { const b = document.createElement('button'); b.type = 'button'; b.className = 'small-button'; b.textContent = `定位 ${sourceId}`; b.onclick = () => { if (alive() && !disposed) locate(m, sourceId); }; target.append(b); }
      }
    }
    function changed(event) {
      if (event?.target === q('[data-lv-algorithm]') && q('[data-lv-algorithm]').value.startsWith('PSS-')) q('[data-lv-salt]').value = String(Number(q('[data-lv-algorithm]').value.slice(8)) / 8);
      stop(); clearCurrent(); q('[data-lv-result]').hidden = true; q('[data-lv-result]').textContent = ''; showStatus('材料或参数已变化，请重新验签。','warning'); sync();
    }
    panel.addEventListener('input', changed); panel.addEventListener('change', changed);
    q('[data-lv-cancel]').onclick = () => { stop(); clearCurrent(); showStatus('已取消验签，未应用迟到结果。','cancelled'); };
    q('[data-lv-run]').onclick = async () => {
      stop(); clearCurrent(); const token = revision; controller = new AbortController();
      q('[data-lv-run]').disabled = true; q('[data-lv-cancel]').disabled = false; q('[data-lv-result]').hidden = true; showStatus('正在对所选精确数据验签…','running');
      try {
        const m = material('message'), s = material('signature'), k = material('publicKey');
        const result = await V.verify({ message: m.bytes, signature: s.bytes, publicKey: k.bytes,
          algorithm: q('[data-lv-algorithm]').value, signatureFormat: q('[data-lv-signature-format]').value,
          inputMode: q('[data-lv-mode]').value, userId: new TextEncoder().encode(q('[data-lv-id]').value), saltLength: Number(q('[data-lv-salt]').value),
          signal: controller.signal, source: { message: m.source, signature: s.source, publicKey: k.source } }, window.WorkspaceSignatureAdapters || {});
        if (!valid(token)) return;
        report.signatureVerificationResult = result; report.signatureVerification = 'selected-materials-' + result.status;
        const text = result.verified === true ? '所选材料签名值验证通过' : result.executed ? '所选材料签名值验证失败' : '未能执行验签';
        showStatus(text + '；' + result.note,result.verified===true?'success':result.executed?'error':'warning'); q('[data-lv-result]').hidden = false; q('[data-lv-result]').textContent = JSON.stringify(result, null, 2);
        status(text + '；关联报告已包含本次原文、签名、公钥、来源和验签参数；登录结果未判定。');
      } catch (e) { if (valid(token)) showStatus(e.message,'error'); }
      finally { if (valid(token)) { controller = null; q('[data-lv-run]').disabled = false; q('[data-lv-cancel]').disabled = true; } }
    };
    report.notice = '关联依据为解码后字节相同或明确派生关系；验签状态见所选材料核验结果。源偏移从0开始，右端不包含。';
    sync();
    return () => { if (disposed) return; disposed = true; stop(); panel.removeEventListener('input', changed); panel.removeEventListener('change', changed); panel.remove(); };
  }
  window.WorkspaceLoginVerificationUi = Object.freeze({ mount });
})();
