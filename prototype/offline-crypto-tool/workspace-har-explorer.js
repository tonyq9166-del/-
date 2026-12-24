(() => {
  "use strict";
  const wp = window.WorkspaceProductivity, core = window.WorkspaceHarCore;
  if (!wp || !core || !wp.createVirtualList) return;
  // Do not create a second file picker or execution lifecycle in the app.
  if (wp.integratedMode) return;
  let active = null, model = null, filterTimer = 0;
  const esc = wp.escapeHtml;
  const yieldToUi = () => new Promise(resolve => setTimeout(resolve, 0));
  const MAX_SEARCH_CACHE_CHARACTERS = 16 * 1024 * 1024;
  const MAX_COPY_BYTES = 2 * 1024 * 1024, MAX_EXPORT_BYTES = 64 * 1024 * 1024;
  const uiCache = new WeakMap();
  function formatBytes(value) {
    const bytes = Number(value) || 0;
    return bytes < 1024 ? `${bytes} B` : bytes < 1048576 ? `${(bytes / 1024).toFixed(1)} KiB` : `${(bytes / 1048576).toFixed(2)} MiB`;
  }
  function inputControl(page) {
    if (!page) return null;
    const field = page.querySelector('.field[data-field-id="input"],.field[data-field-id="harInput"],.field[data-field-id="har"]');
    return wp.fieldControl(field) || [...page.querySelectorAll("textarea")].find(item => !item.readOnly) || null;
  }
  function ui(panel) {
    if (uiCache.has(panel)) return uiCache.get(panel);
    const names = {file:"file",search:"search",method:"method",statusClass:"status-class",host:"host",hostQuery:"host-query",hostNote:"host-note",sort:"sort",meta:"meta",current:"current",fileStart:"file-start",cancel:"cancel",copy:"copy",export:"export",source:"source",progressWrap:"progress-wrap",progress:"progress",percent:"percent",status:"status",results:"results",summary:"summary",list:"list",detail:"detail"};
    const controls = Object.fromEntries(Object.entries(names).map(([key, name]) => [key, panel.querySelector(`[data-wp-har-${name}]`)]));
    uiCache.set(panel, controls); return controls;
  }
  function setStatus(panel, state, message) { const element = ui(panel).status; element.dataset.state = state; element.textContent = message; }
  function markup() {
    return `<details class="wp-heavy-panel wp-har-panel"><summary>大文件模式（高级）：HAR请求索引 <span>后台整文件解析 · 元数据索引</span></summary><div class="wp-heavy-body">
      <p class="wp-heavy-note">在后台整文件读取并执行 JSON.parse，不是流式JSON解析。正文不复制到结果列表；本索引不替代登录流程、签名或密码算法核验。</p>
      <div class="wp-heavy-controls"><label class="wp-heavy-file">本地HAR文件<input type="file" accept=".har,application/json" data-wp-har-file></label><label>文本过滤<input type="search" placeholder="URL、主机、路径、类型或状态" data-wp-har-search disabled></label><label>请求方法<select data-wp-har-method disabled><option value="">全部方法</option></select></label><label>状态类别<select data-wp-har-status-class disabled><option value="">全部状态</option><option>1xx</option><option>2xx</option><option>3xx</option><option>4xx</option><option>5xx</option><option>无状态</option></select></label><label>主机<select data-wp-har-host disabled><option value="">全部主机</option></select><input type="search" data-wp-har-host-query placeholder="输入完整主机名（含非默认端口），精确匹配" hidden disabled><span data-wp-har-host-note></span></label><label>排序<select data-wp-har-sort disabled><option value="original">原始顺序</option><option value="duration">请求耗时从长到短</option><option value="bytes">体积从大到小</option></select></label></div>
      <p class="wp-heavy-meta" data-wp-har-meta>文件最大128 MiB；文本最大32 MiB；最多200,000条请求。</p>
      <div class="wp-heavy-actions"><button type="button" data-wp-har-current>索引当前页面文本</button><button type="button" data-wp-har-file-start>索引所选文件</button><button type="button" data-wp-har-cancel disabled hidden>取消</button><button type="button" data-wp-har-clear>清空结果（保留材料与条件）</button></div>
      <div class="wp-heavy-progress" hidden data-wp-har-progress-wrap><progress max="1" value="0" data-wp-har-progress></progress><span data-wp-har-percent>0%</span></div><p class="wp-heavy-status" data-wp-har-status role="status" aria-live="polite">等待操作</p>
      <div class="wp-heavy-results" hidden data-wp-har-results><p class="wp-heavy-note" data-wp-har-source role="status"></p><div class="wp-summary-cards" data-wp-har-summary></div><div class="wp-heavy-actions"><button type="button" data-wp-har-copy disabled>复制筛选结果JSON</button><button type="button" data-wp-har-export disabled>导出筛选结果JSON文件</button></div><div class="wp-virtual-shell" data-wp-har-list aria-label="HAR请求虚拟列表"></div><div class="wp-detail-grid" data-wp-har-detail>选择一行查看详细元数据</div></div></div></details>`;
  }
  function renderRow(entry) {
    const row = document.createElement("div"); row.className = `wp-har-row${model?.selectedId === entry.id ? " is-selected" : ""}`; row.dataset.harId = String(entry.id);
    row.innerHTML = `<strong>${esc(entry.method || "—")}</strong><span class="wp-status-badge" data-state="${entry.status >= 400 ? "fail" : entry.status >= 300 ? "warning" : entry.status >= 200 ? "pass" : "insufficient"}">${entry.status || "—"}</span><div class="wp-row-primary" title="${esc(entry.url)}">${esc(entry.url)}${entry.urlTruncated ? "（预览截短）" : ""}</div><div class="wp-row-muted">${esc(core.durationLabel(entry.duration, entry.durationKnown))}</div><div class="wp-row-muted">${esc(core.byteLabel(entry.requestBytes === null || entry.responseBytes === null ? null : entry.requestBytes + entry.responseBytes, entry.sizeFieldsKnown > 0))}${entry.requestBytesComplete && entry.responseBytesComplete ? "" : "（部分）"}</div>`;
    return row;
  }
  function filters(panel) { const v = ui(panel); return { search: v.search.value.trim().toLowerCase(), method: v.method.value, statusClass: v.statusClass.value, host: (v.host.hidden ? v.hostQuery.value : v.host.value).trim().toLowerCase(), sort: v.sort.value }; }
  function updateOutputs(panel) {
    const disabled = !model || model.panel !== panel || model.filtering || Boolean(active);
    const v = ui(panel); v.copy.disabled = v.export.disabled = disabled;
  }
  function updateSource(panel) {
    if (!model || model.panel !== panel || !panel.isConnected) return;
    const source = model.input;
    model.stale = source.kind === "file" ? source.file !== ui(panel).file.files?.[0] : source.text !== String(inputControl(panel.closest(".tool-page"))?.value || "");
    ui(panel).source.textContent = `${model.stale ? "输入已变化，以下是上一次材料的结果" : "当前索引结果"} · 来源：${source.kind === "file" ? source.file.name : "页面HAR文本"} · ${model.time}`;
    ui(panel).source.dataset.state = model.stale ? "warning" : "success";
  }
  function resultStatus(panel) {
    if (!model || model.panel !== panel || !panel.isConnected) return;
    updateSource(panel);
    setStatus(panel, model.stale || model.result.truncated ? "warning" : "success", `${model.stale ? "输入已变化，下方是上一次材料的结果。" : ""}已索引${model.result.entryCount}条，筛选${model.filtered.length}条${model.result.truncated ? "；达到条目上限，结果不完整" : ""}。`);
  }
  async function refresh(panel, preserveScroll = false) {
    const m = model;
    if (!m || m.panel !== panel) return;
    const generation = ++m.filterGeneration, f = filters(panel), filtered = [];
    m.filtering = true; updateOutputs(panel);
    setStatus(panel, "working", "正在筛选请求，可继续输入或更改条件…");
    await yieldToUi();
    let sliceStarted = performance.now();
    for (let index = 0; index < m.result.entries.length; index += 1) {
      if (index % 256 === 0) {
        if (model !== m || m.filterGeneration !== generation || !panel.isConnected) return;
        if (performance.now() - sliceStarted >= 8) { await yieldToUi(); sliceStarted = performance.now(); }
      }
      const e = m.result.entries[index];
      if ((f.method && e.method !== f.method) || (f.host && e.host.toLowerCase() !== f.host) ||
          (f.statusClass && (e.status > 0 ? `${Math.floor(e.status / 100)}xx` : "无状态") !== f.statusClass)) continue;
      if (f.search) {
        let text = m.searchCache.get(e.id);
        if (text === undefined) {
          text = `${e.method} ${e.url} ${e.host} ${e.path} ${e.status} ${e.statusText} ${e.mimeType} ${e.serverIPAddress}`.toLowerCase();
          if (m.cacheCharacters + text.length <= MAX_SEARCH_CACHE_CHARACTERS) { m.searchCache.set(e.id, text); m.cacheCharacters += text.length; }
        }
        if (!text.includes(f.search)) continue;
      }
      filtered.push(e);
    }
    if (model !== m || m.filterGeneration !== generation || !panel.isConnected) return;
    if (f.sort === "duration") filtered.sort((a, b) => Number(b.durationKnown) - Number(a.durationKnown) || b.duration - a.duration || a.id - b.id);
    else if (f.sort === "bytes") filtered.sort((a, b) => (b.requestBytes + b.responseBytes) - (a.requestBytes + a.responseBytes) || a.id - b.id);
    m.filtered = filtered; m.appliedFilters = f; m.filtering = false;
    if (m.selectedId != null && !filtered.some(e => e.id === m.selectedId)) {
      m.selectedId = null; ui(panel).detail.textContent = "选择一行查看详细元数据";
    }
    m.virtual.setItems(filtered, preserveScroll);
    const summary = m.result.summary;
    ui(panel).summary.innerHTML = [["筛选请求 / 已索引", `${filtered.length} / ${m.result.entryCount}`], ...core.summaryLabels(summary), ["平均已记录耗时", core.durationLabel(summary.averageDuration, summary.durationCount > 0)], ["最慢已记录请求", summary.slowestRequest ? `${core.durationLabel(summary.slowestRequest.duration)} · #${summary.slowestRequest.id + 1}` : "—"]].map(([label, value]) => `<div class="wp-summary-card"><span>${esc(label)}</span><strong>${esc(String(value))}</strong></div>`).join("");
    resultStatus(panel); updateOutputs(panel);
  }
  function scheduleFilter(panel, delay = 0) {
    clearTimeout(filterTimer);
    if (!model || model.panel !== panel || !panel.isConnected) return;
    if (active?.kind === "export") stop("筛选条件已变化，导出已取消。");
    model.filterGeneration += 1; model.filtering = true; updateOutputs(panel);
    filterTimer = setTimeout(() => { void refresh(panel); }, delay);
  }
  function showDetail(panel, e) {
    const t = e.timings;
    const fields = [["请求", `${e.method} ${e.url}`], ["响应", `${e.status || "—"} ${e.statusText}`], ["协议 / 类型", `${e.httpVersion || "—"} / ${e.mimeType || "—"}`], ["时间", `${e.startedDateTime || "未知"}，${core.durationLabel(e.duration, e.durationKnown, 2)}`], ["阶段耗时(ms)", `DNS ${t.dns}，连接 ${t.connect}，SSL ${t.ssl}，等待 ${t.wait}，接收 ${t.receive}`], ["体积", `请求已知 ${core.byteLabel(e.requestBytes, e.sizes.requestHeaders !== null || e.sizes.requestBody !== null)}${e.requestBytesComplete ? "" : "（不完整）"}，响应已知 ${core.byteLabel(e.responseBytes, e.sizes.responseHeaders !== null || e.sizes.responseBody !== null)}${e.responseBytesComplete ? "" : "（不完整）"}`], ["服务器 / 连接", `${e.serverIPAddress || "—"} / ${e.connection || "—"}`], ["正文存在", `请求 ${e.hasRequestBody ? "是" : "否"}，响应 ${e.hasResponseBody ? "是" : "否"}（正文未进入索引）`]];
    ui(panel).detail.innerHTML = fields.map(([name, value]) => `<div><dt>${esc(name)}</dt><dd>${esc(value)}</dd></div>`).join("");
  }
  function prepare(panel, result, input) {
    model?.virtual?.destroy(); model = { panel, result, input, time: new Date().toISOString(), filtered: [], selectedId: null, virtual: null, stale: false, filtering: true, filterGeneration: 0, searchCache: new Map(), cacheCharacters: 0 };
    const v = ui(panel), previousMethod = v.method.value, previousHost = (v.host.hidden ? v.hostQuery.value : v.host.value), methods = [...new Set(result.entries.map(e => e.method).filter(Boolean))].sort();
    v.method.innerHTML = '<option value="">全部方法</option>' + methods.map(x => `<option value="${esc(x)}">${esc(x)}</option>`).join("");
    if (methods.includes(previousMethod)) v.method.value = previousMethod;
    const manyHosts = result.summary.allHosts.length > 200;
    v.host.hidden = manyHosts; v.hostQuery.hidden = !manyHosts;
    // Keep every host searchable without placing 200k options in the DOM.
    v.host.innerHTML = '<option value="">全部主机</option>' + (manyHosts ? "" : result.summary.allHosts.map(x => `<option value="${esc(x)}">${esc(x)}</option>`).join(""));
    if (manyHosts) v.hostQuery.value = previousHost;
    else if (result.summary.allHosts.includes(previousHost)) v.host.value = previousHost;
    v.hostNote.textContent = manyHosts ? `共有${result.summary.allHosts.length}个主机；输入完整主机名精确筛选，留空为全部。模糊查找可用文本过滤。` : "";
    v.detail.textContent = "选择一行查看详细元数据";
    for (const control of [v.search, v.method, v.statusClass, v.sort]) control.disabled = false;
    v.host.disabled = manyHosts; v.hostQuery.disabled = !manyHosts;
    updateSource(panel);
    model.virtual = wp.createVirtualList(v.list, { rowHeight: 52, overscan: 8, emptyText: "没有匹配请求。", renderRow });
    v.results.hidden = false; refresh(panel);
  }
  function stop(reason = "HAR索引已取消。") {
    if (!active) return;
    const task = active; active = null; task.controller.abort();
    if (task.panel.isConnected) { const v = ui(task.panel); v.current.disabled = v.fileStart.disabled = v.file.disabled = false; v.cancel.disabled = true; v.cancel.hidden = true; setStatus(task.panel, "idle", reason); updateOutputs(task.panel); }
  }
  async function run(panel, kind) {
    const v = ui(panel); let task, payload;
    try {
      if (kind === "file") { const file = v.file.files?.[0]; if (!file) throw new Error("请先选择HAR文件。"); if (file.size > core.MAX_FILE_BYTES) throw new Error("HAR文件超过128 MiB上限。"); task = "indexFile"; payload = { file }; }
      else { const text = String(inputControl(panel.closest(".tool-page"))?.value || ""); if (!text.trim()) throw new Error("当前页面没有HAR文本。"); task = "indexText"; payload = { text }; }
    } catch (error) { setStatus(panel, "error", error.message); return; }
    stop(); clearTimeout(filterTimer); model?.virtual?.destroy(); model = null; v.results.hidden = true;
    for (const control of [v.search, v.method, v.statusClass, v.host, v.hostQuery, v.sort]) control.disabled = true;
    updateOutputs(panel);
    const controller = new AbortController(), token = Symbol("har-index"); active = { controller, token, panel, kind: "index" };
    v.current.disabled = v.fileStart.disabled = v.file.disabled = true; v.cancel.disabled = false; v.cancel.hidden = false; v.progressWrap.hidden = false; v.progress.value = 0; v.percent.textContent = "0%";
    setStatus(panel, "working", "正在后台整文件读取、解析并建立HAR元数据索引…");
    try {
      const result = await wp.runHeavyWorkerTask("har-index-worker.js", task, payload, { signal: controller.signal, timeoutMs: 480000, onProgress(progress) { if (active?.token !== token || !panel.isConnected) return; v.progress.value = progress; v.percent.textContent = `${Math.round(progress * 100)}%`; } });
      if (active?.token !== token || !panel.isConnected) return;
      prepare(panel, result, { kind, ...payload }); v.progress.value = 1; v.percent.textContent = "100%";
    } catch (error) {
      if (active?.token === token && panel.isConnected) setStatus(panel, error.name === "AbortError" ? "idle" : "error", error.name === "AbortError" ? "HAR索引已取消。" : error.message);
    } finally {
      if (active?.token === token) active = null;
      if (panel.isConnected && (!active || active.panel !== panel)) { v.current.disabled = v.fileStart.disabled = v.file.disabled = false; v.cancel.disabled = true; v.cancel.hidden = true; updateOutputs(panel); }
    }
  }
  function clear(panel) {
    stop(); model?.virtual?.destroy(); model = null; clearTimeout(filterTimer); const v = ui(panel);
    v.results.hidden = true; v.detail.textContent = "选择一行查看详细元数据"; v.source.textContent = "";
    v.progressWrap.hidden = true; v.progress.value = 0; v.percent.textContent = "0%";
    for (const control of [v.search, v.method, v.statusClass, v.host, v.hostQuery, v.sort]) control.disabled = true;
    updateOutputs(panel); setStatus(panel, "idle", "结果已清空，材料与筛选条件保留。");
  }
  async function exportFiltered(panel, download = false) {
    const m = model;
    if (!m || m.panel !== panel || m.filtering || active) return;
    updateSource(panel);
    if (!download && m.filtered.length > 5000) { setStatus(panel, "warning", "超过5000条，请使用导出JSON文件，或缩小筛选范围后复制。"); return; }
    if (m.stale && !window.confirm("这是上一次材料的索引，来源见结果区。是否继续导出历史结果？")) return;
    const controller = new AbortController(), token = Symbol("har-export"), v = ui(panel);
    active = { controller, token, panel, kind: "export" }; updateOutputs(panel);
    v.cancel.disabled = false; v.cancel.hidden = false;
    const generation = m.filterGeneration, stale = m.stale;
    const sourceAtStart = m.input.kind === "file" ? v.file.files?.[0] : String(inputControl(panel.closest(".tool-page"))?.value || "");
    const ensureCurrent = () => {
      updateSource(panel);
      const currentSource = m.input.kind === "file" ? v.file.files?.[0] : String(inputControl(panel.closest(".tool-page"))?.value || "");
      if (controller.signal.aborted || model !== m || !panel.isConnected || m.filterGeneration !== generation || currentSource !== sourceAtStart) {
        const error = new Error("导出已取消或材料已变化，未输出文件。"); error.name = "AbortError"; throw error;
      }
    };
    let clipboardStage = false;
    try {
      setStatus(panel, "working", "正在分批生成筛选结果JSON，可取消…");
      const meta = { schema: "offline-crypto-tool.har-filtered-export.v1", source: m.result.source, analyzedAt: m.time, stale, truncated: m.result.truncated, sourceEntries: m.result.sourceEntries, indexedEntries: m.result.entryCount, filters: m.appliedFilters, count: m.filtered.length, note: m.result.note };
      const parts = [], encoder = new TextEncoder(), maximum = download ? MAX_EXPORT_BYTES : MAX_COPY_BYTES;
      let total = 0, chunk = JSON.stringify(meta).slice(0, -1) + ',"entries":[';
      const flush = () => { const data = encoder.encode(chunk); total += data.length; if (total > maximum) throw new Error(download ? "导出超过64 MiB，请缩小筛选范围；未输出截断JSON。" : "剪贴板结果超过2 MiB，请改用导出JSON文件。"); parts.push(data); chunk = ""; };
      for (let index = 0; index < m.filtered.length; index += 1) { if (index % 64 === 0) { ensureCurrent(); await yieldToUi(); } chunk += (index ? "," : "") + JSON.stringify(m.filtered[index]); if (chunk.length >= 65536) flush(); }
      chunk += "]}"; flush(); ensureCurrent(); const blob = new Blob(parts, { type: "application/json;charset=utf-8" });
      if (download) {
        const url = URL.createObjectURL(blob), link = document.createElement("a"); link.href = url; link.download = "har-filtered-metadata.json";
        document.body.append(link); try { link.click(); } finally { link.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000); }
      } else {
        const text = await blob.text(); ensureCurrent(); clipboardStage = true;
        if (!navigator.clipboard?.writeText) throw new Error("剪贴板不可用"); await navigator.clipboard.writeText(text);
      }
      if (active?.token === token && panel.isConnected) setStatus(panel, "success", `${download ? "已生成下载文件" : "已复制"}：${m.filtered.length}条元数据，${formatBytes(total)}；包含来源和旧结果标记。`);
    } catch (error) { if (active?.token === token && panel.isConnected) setStatus(panel, error.name === "AbortError" ? "idle" : "error", clipboardStage ? "剪贴板写入失败，请使用导出JSON文件。" : error.message || "JSON生成失败，未输出结果。"); }
    finally { if (active?.token === token) active = null; if (panel.isConnected && !active) { v.cancel.disabled = true; v.cancel.hidden = true; updateOutputs(panel); } }
  }
  function mount() {
    const page = wp.activePage(); if (!page || page.dataset.toolId !== "har" || page.querySelector(".wp-har-panel")) return;
    const holder = document.createElement("div"); holder.innerHTML = markup(); const panel = holder.firstElementChild;
    const anchor = page.querySelector(".operation-controls,.command-section"); if (anchor) anchor.insertAdjacentElement("afterend", panel); else page.append(panel);
  }
  document.addEventListener("input", event => {
    if (event.target.matches("[data-wp-har-search],[data-wp-har-host-query]")) scheduleFilter(event.target.closest(".wp-har-panel"), 200);
    else if (model && event.target === inputControl(model.panel.closest(".tool-page"))) resultStatus(model.panel);
  });
  document.addEventListener("workspace:input-changed", () => { if (model) resultStatus(model.panel); });
  document.addEventListener("change", event => {
    if (event.target.matches("[data-wp-har-method],[data-wp-har-status-class],[data-wp-har-host],[data-wp-har-sort]")) scheduleFilter(event.target.closest(".wp-har-panel"));
    if (event.target.matches("[data-wp-har-file]")) { const panel = event.target.closest(".wp-har-panel"), file = event.target.files?.[0]; ui(panel).meta.textContent = file ? `${file.name} · ${formatBytes(file.size)}` : "未选择文件"; if (model?.panel === panel) resultStatus(panel); }
  });
  document.addEventListener("click", event => {
    for (const [name, handler] of [["current", p => run(p, "text")], ["file-start", p => run(p, "file")], ["cancel", () => stop()], ["clear", clear], ["copy", p => exportFiltered(p, false)], ["export", p => exportFiltered(p, true)]]) { const button = event.target.closest(`[data-wp-har-${name}]`); if (button) { event.preventDefault(); if (!button.disabled) void handler(button.closest(".wp-har-panel")); return; } }
    const row = event.target.closest(".wp-har-row"); if (row && model) { const e = model.filtered.find(item => item.id === Number(row.dataset.harId)); if (e) { model.selectedId = e.id; showDetail(model.panel, e); model.virtual.refresh(); } }
  }, true);
  const content = document.getElementById("content");
  if (content) new MutationObserver(() => { if (active && !active.panel.isConnected) stop("页面已切换，HAR索引已取消。"); if (model && !model.panel.isConnected) { model.virtual.destroy(); model = null; clearTimeout(filterTimer); } queueMicrotask(mount); }).observe(content, { childList: true, subtree: false });
  window.addEventListener("pagehide", () => { stop(); clearTimeout(filterTimer); model?.virtual.destroy(); model = null; }, { once: true });
  mount();
})();
