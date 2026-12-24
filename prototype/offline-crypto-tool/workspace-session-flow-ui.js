/* Add a walkthrough to the existing session details. Preserve current parsers,
 * IKE decrypt fixes, row IDs and certificate export handlers. */
(() => {
  'use strict';
  const F = window.WorkspaceSessionFlow, P = window.WorkspaceProtocolEvidence, wp = window.WorkspaceProductivity;
  if (!F || !P || !wp) return;
  const esc = v => wp.escapeHtml(String(v ?? ''));
  if (typeof tlsSessionRowFromGroup === 'function') {
    const original = tlsSessionRowFromGroup;
    tlsSessionRowFromGroup = async function(pageId, group, sequence, containerType) {
      const row = await original.apply(this, arguments); if (!row?.tlsDetail) return row;
      try {
        const endpoints = tlsSessionEndpoints(group.frames), version = row.tlsDetail.protocolVersion;
        const evidence = { messages: [], records: [], issues: [] };
        for (const [sender, source, destination] of [['client', endpoints.client, endpoints.server], ['server', endpoints.server, endpoints.client]]) {
          const stream = tlsReassembledEvidence(group.frames, source, destination), parsed = P.tlsStream(stream.bytes, { version: /TLS 1\.3/.test(version) ? 'TLS 1.3' : version });
          evidence.issues.push(...parsed.issues.map(s => `${sender}: ${s}`));
          for (const h of parsed.handshakes) {
            let fields = null, name = h.typeName;
            if (sender === 'server' && h.type === 2 && h.body.length >= 34 && P.hex(h.body.subarray(2, 34)).toLowerCase() === 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c') name = 'HelloRetryRequest';
            try { if (h.type === 1) fields = parseTlsClientHello(h.body); else if (h.type === 2) fields = parseTlsServerHello(h.body); } catch (e) { fields = { parseError: e.message }; }
            evidence.messages.push({ sender, name, type: h.type, bodyHex: P.hex(h.body), rawHex: P.hex(h.raw), recordEndOffset: h.recordEndOffset, coordinate: 'directional-reassembled-tcp-stream', fields: F.plain(fields) });
          }
          evidence.records.push(...parsed.records.map(r => ({ sender, type: r.typeName, offset: r.offset, end: r.end, length: r.length, encrypted: r.encrypted || r.contentType === 23, fragmentHex: P.hex(r.fragment), coordinate: 'directional-reassembled-tcp-stream' })));
        }
        row.sessionFlowEvidence = evidence;
      } catch (e) { row.sessionFlowEvidence = { messages: [], records: [], issues: [e.message] }; }
      return row;
    };
  }
  const rows = new Map(); let current = null;
  for (const name of ['renderTlsSessionDetail', 'renderIpsecSessionDetail']) {
    if (typeof window[name] !== 'function') continue;
    const original = window[name];
    window[name] = function(row, mode) {
      const html = original.apply(this, arguments); if (!row?.sessionId) return html;
      const pageId = row.ipsecDetail ? 'ipsec' : wp.currentPageId?.() || 'tls', key = `${pageId}:${row.sessionId}`;
      rows.set(key, row); if (rows.size > 2048) rows.delete(rows.keys().next().value);
      return html + `<div class="cr-actions"><button type="button" class="small-button" data-session-flow="${esc(key)}">查看会话建立流程</button></div>`;
    };
  }

  function open(row) {
    current?.dispose(); const owner = wp.activePage(), model = F.fromRow(row), body = document.createElement('div'); body.className = 'wv-panel';
    const heading = document.createElement('p'); heading.textContent = `${model.protocol} · ${model.captureStatus} · ${model.reference}`;
    const note = document.createElement('p'); note.textContent = model.note;
    const layout = document.createElement('div'); layout.className = 'wv-flow-layout';
    const nav = document.createElement('nav'); nav.className = 'wv-flow-nav'; nav.setAttribute('aria-label', '会话参考阶段'); const detail = document.createElement('section'); detail.className = 'wv-flow-detail';
    function block(label, value) { const wrap = document.createElement('details'), summary = document.createElement('summary'); summary.textContent = label; const pre = document.createElement('pre'); pre.textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2); wrap.append(summary, pre); return wrap; }
    function select(index) {
      detail.replaceChildren(); const step = model.steps[index]; nav.querySelectorAll('button').forEach((b, i) => b.setAttribute('aria-pressed', String(i === index)));
      for (const text of [`${step.index}. ${step.sender} → ${step.name}`, `作用：${step.purpose}`, `数据格式：${step.format}`, `适用条件：${step.condition}`, `捕获状态：${step.status}`]) { const p = document.createElement('p'); p.textContent = text; detail.append(p); }
      step.observations.forEach(m => { const d = block(`实际材料 ${m.evidenceIndex} · ${m.sender} · ${m.name || m.exchange} · ${m.frameIndex != null ? '帧 ' + m.frameIndex : '方向流内，记录结束偏移 ' + (m.recordEndOffset ?? '未提供')}`, m); d.open = true; detail.append(d); });
    }
    model.steps.forEach((s, i) => { const b = document.createElement('button'); b.type = 'button'; b.className = 'small-button'; b.textContent = `${s.index}. ${s.sender} · ${s.name} ${s.observed ? '（已捕获）' : '（无可见材料）'}`; b.onclick = () => select(i); nav.append(b); });
    layout.append(nav, detail); body.append(heading, note, layout);
    body.append(block('全部实际捕获消息（按各方向解析顺序；不伪造跨方向时间顺序）', model.observations));
    if (model.unassigned.length) body.append(block('其他交换／消息（不强行归入参考步骤）', model.unassigned));
    if (model.records.length) body.append(block('原始TLS记录（包括加密记录）', model.records));
    if (model.issues.length) body.append(block('解析问题', model.issues));

    const overlay = wp.createDialog({ title: '会话建立流程', body, className: 'wp-crypto-dialog' }); let disposed = false;

    const observer = new MutationObserver(() => { if (!overlay.isConnected || owner && (!owner.isConnected || wp.activePage() !== owner)) { dispose(); if (wp.state?.activeDialog === overlay) wp.closeDialog(); else overlay.remove(); } });
    observer.observe(document.body, { childList: true }); const content = document.getElementById('content'); if (content) observer.observe(content, { childList: true, subtree: true });
    function dispose() { if (disposed) return; disposed = true; observer.disconnect(); if (current?.overlay === overlay) current = null; }
    current = { overlay, dispose }; if (model.steps.length) select(0);
  }
  document.addEventListener('click', event => { const b = event.target.closest?.('[data-session-flow]'); if (!b) return; const row = rows.get(b.dataset.sessionFlow); if (!row) return; event.preventDefault(); event.stopPropagation(); open(row); });
  window.addEventListener('pagehide', () => { current?.dispose(); rows.clear(); });
  window.WorkspaceSessionFlowUi = Object.freeze({ open });
})();
