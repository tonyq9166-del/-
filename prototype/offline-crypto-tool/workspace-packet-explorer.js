(() => {
  "use strict";
  const wp = window.WorkspaceProductivity, core = window.WorkspacePacketCore;
  if (!wp || !core || !wp.createVirtualList) return;
  // The complete application uses its original material field and primary
  // action. This standalone explorer remains available to isolated consumers.
  if (wp.integratedMode) return;
  const targetPages = new Set(["tls", "ssh", "ipsec", "tcp", "ukey"]);
  const esc = wp.escapeHtml, yieldUi = () => new Promise(resolve => setTimeout(resolve, 0));
  const cache = new WeakMap();
  let active = null, model = null, filterTimer = 0;
  const bytes = value => {
    const n = Number(value) || 0;
    return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KiB` : n < 1073741824 ? `${(n / 1048576).toFixed(2)} MiB` : `${(n / 1073741824).toFixed(2)} GiB`;
  };
  function ui(panel) {
    if (!cache.has(panel)) cache.set(panel, Object.fromEntries(["file", "search", "protocol", "sort", "meta", "start", "cancel", "copy", "export", "summary-copy", "clear", "progress-wrap", "progress", "percent", "status", "results", "summary", "list", "detail", "source"].map(name => [name, panel.querySelector(`[data-wp-packet-${name}]`)])));
    return cache.get(panel);
  }
  function status(panel, state, text) { const el = ui(panel).status; el.dataset.state = state; el.textContent = text; }
  function markup() {
    return `<details class="wp-heavy-panel wp-packet-panel"><summary>流量会话快速索引 <span>PCAP/PCAPNG后台分块 · 虚拟列表</span></summary><div class="wp-heavy-body">
      <p class="wp-heavy-note">按IP和传输层元数据归并双向会话，不等同于TLS、TLCP、SSH、IPsec、UKey或其他上层协议的完整解析和安全结论。非首片未重组，不计入端口会话。</p>
      <div class="wp-heavy-controls"><label class="wp-heavy-file">本地流量文件<input type="file" accept=".pcap,.pcapng,application/vnd.tcpdump.pcap" data-wp-packet-file></label><label>会话搜索<input type="search" placeholder="IP、端口或协议" data-wp-packet-search disabled></label><label>传输协议<select data-wp-packet-protocol disabled><option value="">全部协议</option></select></label><label>排序<select data-wp-packet-sort disabled><option value="packets">包数从多到少（默认）</option><option value="bytes">体积从大到小</option><option value="duration">持续时间从长到短</option></select></label></div>
      <p class="wp-heavy-meta" data-wp-packet-meta>最大4 GiB；后台按8 MiB窗口读取；最多5,000,000个包和100,000个会话。</p>
      <div class="wp-heavy-actions"><button type="button" data-wp-packet-start>建立会话索引</button><button type="button" data-wp-packet-cancel disabled hidden>取消</button><button type="button" data-wp-packet-clear>清空结果（保留材料与条件）</button></div>
      <div class="wp-heavy-progress" data-wp-packet-progress-wrap hidden><progress max="1" value="0" data-wp-packet-progress></progress><span data-wp-packet-percent>0%</span></div><p class="wp-heavy-status" data-wp-packet-status role="status" aria-live="polite">等待操作</p>
      <div class="wp-heavy-results" data-wp-packet-results hidden><p class="wp-heavy-note" data-wp-packet-source role="status"></p><div class="wp-summary-cards" data-wp-packet-summary></div><div class="wp-heavy-actions"><button type="button" data-wp-packet-copy disabled>复制筛选会话JSON</button><button type="button" data-wp-packet-export disabled>导出筛选会话JSON文件</button><button type="button" data-wp-packet-summary-copy disabled>复制核验摘要</button></div><div class="wp-virtual-shell" data-wp-packet-list aria-label="流量会话虚拟列表"></div><div class="wp-detail-grid" data-wp-packet-detail>选择一行查看双向统计</div></div></div></details>`;
  }
  function controls(panel) {
    const v = ui(panel), busy = active?.panel === panel;
    v.start.disabled = v.file.disabled = Boolean(busy);
    v.cancel.disabled = !busy; v.cancel.hidden = !busy;
    for (const name of ["search", "protocol", "sort"]) v[name].disabled = !model || model.panel !== panel || active?.kind === "index";
    for (const name of ["copy", "export", "summary-copy"]) v[name].disabled = !model || model.panel !== panel || model.filtering || Boolean(busy);
  }
  function sourceState(panel) {
    if (!model || model.panel !== panel) return false;
    model.stale = model.file !== ui(panel).file.files?.[0];
    const el = ui(panel).source;
    el.textContent = `${model.stale ? "材料已变化，以下是上一次文件的结果" : "当前索引结果"} · 来源：${model.file.name || "未命名文件"} · ${model.time}`;
    el.dataset.state = model.stale ? "warning" : "success";
    return model.stale;
  }
  function row(session) {
    const el = document.createElement("div"); el.className = `wp-packet-row${model?.selectedId === session.id ? " is-selected" : ""}`; el.dataset.packetSessionId = String(session.id);
    el.innerHTML = `<strong>${esc(session.protocol)}</strong><div class="wp-row-primary" title="${esc(`${session.a} ↔ ${session.b}`)}">${esc(session.a)} ↔ ${esc(session.b)}</div><div class="wp-row-muted">${session.packets.toLocaleString("zh-CN")}包</div><div class="wp-row-muted">${bytes(session.bytes)}</div><div class="wp-row-muted">${esc(core.durationLabel(session.durationMs))}</div>`;
    return el;
  }
  function detail(panel, session) {
    const fields = [["协议", session.protocol], ["端点A", session.a], ["端点B", session.b], ["A→B", `${session.aToBPackets}包，${bytes(session.aToBBytes)}`], ["B→A", `${session.bToAPackets}包，${bytes(session.bToABytes)}`], ["合计", `${session.packets}包，${bytes(session.bytes)}`], ["持续时间", core.durationLabel(session.durationMs)], ["TCP标志汇总", session.protocol === "TCP" ? `0x${session.tcpFlags.toString(16).padStart(2, "0")}` : "—"]];
    ui(panel).detail.innerHTML = fields.map(([name, value]) => `<div><dt>${esc(name)}</dt><dd>${esc(String(value))}</dd></div>`).join("");
  }
  // Historical core field overflowSessions counts excluded PACKETS. Keep core
  // compatibility, but never call this a count of distinct extra sessions.
  const excluded = result => result.overflowPackets ?? result.overflowSessions ?? 0;
  function summary(panel) {
    const m = model, r = m.result, fragments = r.nonInitialFragments || 0;
    sourceState(panel);
    const cards = [["数据包（全部）", r.packetCount], ["会话（筛选 / 已保留）", `${m.filtered.length} / ${r.sessionCount}`], ["捕获体积（全部）", bytes(r.capturedBytes)], ["可归并元数据包", r.parsedPackets], ["非首片未重组", fragments], ["其他未解析包", Math.max(0, r.unparsedPackets - fragments)], ["因会话上限未计入的包", excluded(r)]];
    ui(panel).summary.innerHTML = cards.map(([name, value]) => `<div class="wp-summary-card"><span>${esc(name)}</span><strong>${esc(String(value))}</strong></div>`).join("");
    status(panel, m.stale || r.unparsedPackets || excluded(r) ? "warning" : "success", `${m.stale ? "下方为上次文件结果。" : ""}已扫描${r.packetCount}个包，保留${r.sessionCount}个会话，当前筛选${m.filtered.length}个；超限未计入${excluded(r)}个包（不是新会话数）。`);
  }
  function query(panel) { const v = ui(panel); return { search: v.search.value.trim().toLowerCase(), protocol: v.protocol.value, sort: v.sort.value }; }
  async function refresh(panel) {
    const m = model; if (!m || m.panel !== panel) return;
    const generation = ++m.generation, f = query(panel), items = [];
    m.filtering = true; controls(panel); status(panel, "working", "正在筛选会话，可继续输入…"); await yieldUi();
    let started = performance.now();
    for (let i = 0; i < m.result.sessions.length; i++) {
      if (i % 256 === 0) {
        if (model !== m || generation !== m.generation || !panel.isConnected) return;
        if (performance.now() - started >= 8) { await yieldUi(); started = performance.now(); }
      }
      const s = m.result.sessions[i];
      if (f.protocol && s.protocol !== f.protocol) continue;
      if (f.search && !`${s.protocol} ${s.a} ${s.b}`.toLowerCase().includes(f.search)) continue;
      items.push(s);
    }
    if (model !== m || generation !== m.generation || !panel.isConnected) return;
    // At most 100k short numeric records; default retains the core's ordering.
    if (f.sort === "bytes") items.sort((a, b) => b.bytes - a.bytes || a.id - b.id);
    if (f.sort === "duration") items.sort((a, b) => (Number.isFinite(b.durationMs) ? b.durationMs : -1) - (Number.isFinite(a.durationMs) ? a.durationMs : -1) || a.id - b.id);
    m.filtered = items; m.filters = f; m.filtering = false;
    if (m.selectedId != null && !items.some(s => s.id === m.selectedId)) { m.selectedId = null; ui(panel).detail.textContent = "选择一行查看双向统计"; }
    m.virtual.setItems(items, false); summary(panel); controls(panel);
  }
  function scheduleFilter(panel, delay = 0) {
    clearTimeout(filterTimer); if (!model || model.panel !== panel) return;
    if (active?.kind === "export") stop("条件已变化，导出已取消。");
    model.generation++; model.filtering = true; controls(panel);
    filterTimer = setTimeout(() => { void refresh(panel); }, delay);
  }
  function stop(message = "任务已取消。") {
    const task = active; if (!task) return;
    active = null; task.controller.abort();
    if (task.panel.isConnected) { controls(task.panel); status(task.panel, "idle", message); }
  }
  function clear(panel) {
    stop(); clearTimeout(filterTimer); model?.virtual.destroy(); model = null;
    const v = ui(panel); v.results.hidden = true; v.detail.textContent = "选择一行查看双向统计"; v["progress-wrap"].hidden = true; v.progress.value = 0; v.percent.textContent = "0%";
    controls(panel); status(panel, "idle", "结果已清空，材料与筛选条件保留。");
  }
  async function run(panel) {
    const v = ui(panel), file = v.file.files?.[0];
    if (!file || !file.size || file.size > core.MAX_FILE_BYTES) { status(panel, "error", !file ? "请先选择PCAP或PCAPNG文件。" : "文件为空或超过4 GiB上限。"); return; }
    clear(panel);
    const task = { controller: new AbortController(), panel, kind: "index" }; active = task; controls(panel);
    v["progress-wrap"].hidden = false; status(panel, "working", "正在后台分块读取并归并流量会话…");
    try {
      const result = await wp.runHeavyWorkerTask("packet-index-worker.js", "indexFile", { file }, { signal: task.controller.signal, timeoutMs: 30 * 60 * 1000, onProgress(progress) { if (active !== task || !panel.isConnected) return; v.progress.value = progress; v.percent.textContent = `${Math.round(progress * 100)}%`; } });
      if (active !== task || !panel.isConnected) return;
      model = { panel, file, result, time: new Date().toISOString(), selectedId: null, filtered: [], generation: 0, filtering: true, stale: false };
      const previousProtocol = v.protocol.value;
      v.protocol.innerHTML = '<option value="">全部协议</option>' + [...new Set(result.sessions.map(s => s.protocol))].sort().map(p => `<option value="${esc(p)}">${esc(p)}</option>`).join("");
      if ([...v.protocol.options].some(o => o.value === previousProtocol)) v.protocol.value = previousProtocol;
      model.virtual = wp.createVirtualList(v.list, { rowHeight: 46, overscan: 10, emptyText: "没有匹配会话。", renderRow: row });
      v.results.hidden = false; v.progress.value = 1; v.percent.textContent = "100%"; sourceState(panel); void refresh(panel);
    } catch (error) { if (active === task && panel.isConnected) status(panel, error.name === "AbortError" ? "idle" : "error", error.message || "索引失败。"); }
    finally { if (active === task) { active = null; if (panel.isConnected) controls(panel); } }
  }
  async function output(panel, mode) {
    const m = model; if (!m || m.panel !== panel || m.filtering || active) return;
    sourceState(panel);
    if (m.stale && !confirm("这是上一次文件的结果，是否继续导出历史结果？")) return;
    if (mode === "copy" && m.filtered.length > 5000) { status(panel, "warning", "超过5000条，请导出JSON文件或缩小筛选范围。"); return; }
    const file = ui(panel).file.files?.[0], generation = m.generation, task = { controller: new AbortController(), panel, kind: "export" };
    active = task; controls(panel); let clipboardStage = false;
    const valid = () => { if (active !== task || task.controller.signal.aborted || model !== m || generation !== m.generation || !panel.isConnected || file !== ui(panel).file.files?.[0]) throw new Error("任务或材料已变化，未输出本次结果。"); };
    try {
      status(panel, "working", "正在生成结果，可取消…");
      const r = m.result;
      if (mode === "summary") {
        const text = `流量元数据核验摘要\n来源：${m.file.name}\n索引时间：${m.time}\n结果状态：${m.stale ? "历史结果" : "当前结果"}\n格式：${r.format}\n数据包：${r.packetCount}\n保留会话：${r.sessionCount}；筛选会话：${m.filtered.length}\n非首片未重组：${r.nonInitialFragments || 0}\n因会话上限未计入包：${excluded(r)}\n${r.note}`;
        valid(); clipboardStage = true; await navigator.clipboard.writeText(text);
      } else {
        const meta = { schema: "offline-crypto-tool.packet-session-filtered-export.v1", source: r.source, analyzedAt: m.time, stale: m.stale, format: r.format, filters: m.filters, count: m.filtered.length, overflowPackets: excluded(r), nonInitialFragments: r.nonInitialFragments || 0, note: r.note };
        const parts = [], encoder = new TextEncoder(), limit = (mode === "file" ? 64 : 2) * 1048576;
        let size = 0, chunk = JSON.stringify(meta).slice(0, -1) + ',"sessions":[';
        const flush = () => { const data = encoder.encode(chunk); size += data.length; if (size > limit) throw new Error(mode === "file" ? "结果超过64 MiB，请缩小筛选范围；未输出残缺JSON。" : "复制结果超过2 MiB，请导出文件。"); parts.push(data); chunk = ""; };
        for (let i = 0; i < m.filtered.length; i++) { if (i % 64 === 0) { await yieldUi(); valid(); } chunk += (i ? "," : "") + JSON.stringify(m.filtered[i]); if (chunk.length >= 65536) flush(); }
        chunk += "]}"; flush(); valid(); const blob = new Blob(parts, { type: "application/json;charset=utf-8" });
        if (mode === "file") { const url = URL.createObjectURL(blob), link = document.createElement("a"); link.href = url; link.download = "packet-session-metadata.json"; document.body.append(link); try { link.click(); } finally { link.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000); } }
        else { const text = await blob.text(); valid(); clipboardStage = true; await navigator.clipboard.writeText(text); }
      }
      if (active === task && panel.isConnected) status(panel, "success", mode === "file" ? "已生成JSON下载文件，包含来源与历史标记。" : "结果已复制，包含来源与历史标记。");
    } catch (error) { if (active === task && panel.isConnected) status(panel, "error", clipboardStage ? "剪贴板写入失败，请使用JSON文件导出。" : error.message); }
    finally { if (active === task) { active = null; if (panel.isConnected) controls(panel); } }
  }
  function mount() {
    const page = wp.activePage(); if (!page || !targetPages.has(page.dataset.toolId) || page.querySelector(".wp-packet-panel")) return;
    const holder = document.createElement("div"); holder.innerHTML = markup(); const panel = holder.firstElementChild, anchor = page.querySelector(".operation-controls,.command-section");
    if (anchor) anchor.after(panel); else page.append(panel);
  }
  document.addEventListener("input", event => { if (event.target.matches("[data-wp-packet-search]")) scheduleFilter(event.target.closest(".wp-packet-panel"), 200); });
  document.addEventListener("change", event => {
    const panel = event.target.closest(".wp-packet-panel"); if (!panel) return;
    if (event.target.matches("[data-wp-packet-protocol],[data-wp-packet-sort]")) scheduleFilter(panel);
    if (event.target.matches("[data-wp-packet-file]")) { const file = event.target.files?.[0]; ui(panel).meta.textContent = file ? `${file.name} · ${bytes(file.size)}` : "未选择文件；最大4 GiB。"; if (active?.kind === "export") stop("材料已变化，导出已取消。"); if (model?.panel === panel) sourceState(panel); }
  });
  document.addEventListener("click", event => {
    for (const [name, action] of [["start", run], ["cancel", () => stop()], ["clear", clear], ["copy", p => output(p, "copy")], ["export", p => output(p, "file")], ["summary-copy", p => output(p, "summary")]]) { const button = event.target.closest(`[data-wp-packet-${name}]`); if (button) { event.preventDefault(); if (!button.disabled) void action(button.closest(".wp-packet-panel")); return; } }
    const el = event.target.closest(".wp-packet-row"); if (el && model) { const s = model.filtered.find(item => item.id === Number(el.dataset.packetSessionId)); if (s) { model.selectedId = s.id; detail(model.panel, s); model.virtual.refresh(); } }
  }, true);
  const content = document.getElementById("content");
  if (content) new MutationObserver(() => { if (active && !active.panel.isConnected) stop(); if (model && !model.panel.isConnected) { model.virtual.destroy(); model = null; clearTimeout(filterTimer); } queueMicrotask(mount); }).observe(content, { childList: true });
  window.addEventListener("pagehide", () => { stop(); clearTimeout(filterTimer); model?.virtual.destroy(); model = null; });
  mount();
})();
