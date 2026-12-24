(() => {
  "use strict";
  const wp = window.WorkspaceProductivity, core = window.WorkspaceRandomCore;
  if (!wp || !core) return;
  if (wp.integratedMode) return; // The original upload/action/result area owns both complete tests and screening.
  const esc = wp.escapeHtml, cache = new WeakMap();
  let active = null, last = null;
  const size = n => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KiB` : `${(n / 1048576).toFixed(2)} MiB`;
  const value = n => Number.isFinite(n) ? n.toPrecision(6) : "—";
  const label = state => ({ pass: "通过", fail: "异常", warning: "警告／未完成", insufficient: "样本不足" })[state] || state;
  function field(page) { return page?.querySelector('.field[data-field-id="input"]') || [...(page?.querySelectorAll(".field:not(.field-output)") || [])].find(f => wp.fieldControl(f) instanceof HTMLTextAreaElement) || null; }
  function ui(panel) {
    if (!cache.has(panel)) cache.set(panel, Object.fromEntries(["alpha", "block", "file", "file-meta", "current", "file-start", "cancel", "progress-wrap", "progress", "percent", "status", "results", "summary", "tests", "diagnostics", "problems", "source", "copy-report", "copy-json"].map(name => [name, panel.querySelector(`[data-wp-random-${name}]`)])));
    return cache.get(panel);
  }
  function snapshot(panel, kind) {
    const v = ui(panel), input = field(panel.closest(".tool-page"));
    return { kind, alpha: Number(v.alpha.value), blockBytes: Number(v.block.value), ...(kind === "file" ? { file: v.file.files?.[0] } : { text: String(wp.fieldControl(input)?.value || ""), format: wp.fieldFormat(input) }) };
  }
  function same(a, b) { return a.alpha === b.alpha && a.blockBytes === b.blockBytes && (a.kind === "file" ? a.file === b.file : a.text === b.text && a.format === b.format); }
  function status(panel, state, message) { const el = ui(panel).status; el.dataset.state = state; el.textContent = message; }
  function freshness(panel) {
    if (!last || last.panel !== panel) return;
    last.stale = !same(last.input, snapshot(panel, last.input.kind));
    const source = last.input.kind === "file" ? last.input.file.name : `页面输入（${last.input.format}）`;
    const el = ui(panel).source;
    el.textContent = `${last.stale ? "材料或参数已变化，以下是上一次结果" : "当前筛查结果"} · 来源：${source} · ${last.time} · 实际α=${last.result.alpha}，分块=${last.result.diagnostics.blockBytes}字节`;
    el.dataset.state = last.stale ? "warning" : "success";
  }
  function controls(panel) {
    const v = ui(panel), busy = active?.panel === panel;
    for (const name of ["current", "file-start", "alpha", "block", "file"]) v[name].disabled = Boolean(busy);
    v.cancel.disabled = !busy; v.cancel.hidden = !busy;
    for (const name of ["copy-report", "copy-json"]) v[name].disabled = !last || last.panel !== panel || Boolean(busy);
  }
  function markup() {
    return `<details class="wp-heavy-panel wp-random-panel"><summary>大样本随机数快速筛查 <span>后台分块 · 非正式合格判定</span></summary><div class="wp-heavy-body">
      <p class="wp-heavy-note">用于快速发现明显统计偏差，不等同于国家标准、行业标准或检测机构的随机性合格结论。</p>
      <div class="wp-heavy-controls wp-random-controls"><label>显著性水平<select data-wp-random-alpha><option value="0.05">0.05</option><option value="0.01" selected>0.01</option><option value="0.001">0.001</option></select></label><label>分块频数大小<select data-wp-random-block><option value="32">32字节</option><option value="128" selected>128字节</option><option value="512">512字节</option><option value="2048">2048字节</option></select></label><label class="wp-heavy-file">本地随机数文件<input type="file" data-wp-random-file></label></div>
      <p class="wp-heavy-meta" data-wp-random-file-meta>当前输入最大64 MiB；本地文件最大2 GiB。</p>
      <div class="wp-heavy-actions"><button type="button" data-wp-random-current>分析当前输入</button><button type="button" data-wp-random-file-start>分析所选文件</button><button type="button" data-wp-random-cancel disabled hidden>取消</button><button type="button" data-wp-random-clear>清空结果（保留材料与参数）</button></div>
      <div class="wp-heavy-progress" data-wp-random-progress-wrap hidden><progress max="1" value="0" data-wp-random-progress></progress><span data-wp-random-percent>0%</span></div><p class="wp-heavy-status" data-wp-random-status role="status" aria-live="polite">等待操作</p>
      <div class="wp-random-results" data-wp-random-results hidden><p class="wp-heavy-note" data-wp-random-source role="status"></p><div class="wp-summary-cards" data-wp-random-summary></div><div class="wp-heavy-filter"><label><input type="checkbox" data-wp-random-problems> 只看失败、警告或样本不足</label></div><div class="wp-table-wrap"><table class="wp-result-table"><thead><tr><th>检验</th><th>结论</th><th>P值／统计量</th><th>说明</th></tr></thead><tbody data-wp-random-tests></tbody></table></div><div class="wp-random-diagnostics" data-wp-random-diagnostics></div><div class="wp-heavy-actions"><button type="button" data-wp-random-copy-report disabled>复制文本报告</button><button type="button" data-wp-random-copy-json disabled>复制JSON</button></div></div></div></details>`;
  }
  function render(panel) {
    const v = ui(panel); if (!last || last.panel !== panel) { v.results.hidden = true; return; }
    const r = last.result, d = r.diagnostics;
    v.results.hidden = false; freshness(panel);
    v.summary.innerHTML = [["总体", r.summary.label], ["样本", `${r.sample.bytes}字节`], ["0 / 1", `${r.sample.zeros} / ${r.sample.ones}`], ["字节熵", `${d.entropyBitsPerByte.toFixed(6)} bit/byte`]].map(([name, text]) => `<div class="wp-summary-card"><span>${esc(name)}</span><strong>${esc(text)}</strong></div>`).join("");
    const tests = v.problems.checked ? r.tests.filter(t => t.status !== "pass") : r.tests;
    v.tests.innerHTML = tests.length ? tests.map(t => `<tr data-state="${t.status}"><td>${esc(t.name)}</td><td><span class="wp-status-badge" data-state="${t.status}">${label(t.status)}</span></td><td>${Number.isFinite(t.pValue) ? `p=${value(t.pValue)}<br>` : ""}${Number.isFinite(t.statistic) ? `统计量=${value(t.statistic)}` : "—"}</td><td>${esc(t.details || "")}</td></tr>`).join("") : '<tr><td colspan="4">当前筛选没有项目。</td></tr>';
    const diagnostics = [["相邻字节相关系数", value(d.serialCorrelation)], ["相邻字节相同率", Number.isFinite(d.adjacentEqualRatio) ? `${(d.adjacentEqualRatio * 100).toFixed(4)}%` : "—"], ["总游程数", d.runs], ["最长连续0 / 1", `${d.longestZeroRun} / ${d.longestOneRun}`], ["实际分块", `${d.completeBlocks}个完整块，每块${d.blockBytes}字节，尾部${d.remainingBytes}字节`]];
    v.diagnostics.innerHTML = `<dl>${diagnostics.map(([name, text]) => `<div><dt>${esc(name)}</dt><dd>${esc(String(text))}</dd></div>`).join("")}</dl><p>${esc(r.note)}</p>`;
  }
  function stop(message = "随机数筛查已取消。") {
    const task = active; if (!task) return; active = null; task.controller.abort();
    if (task.panel.isConnected) { controls(task.panel); status(task.panel, "idle", message); }
  }
  function clear(panel) {
    stop(); last = null; const v = ui(panel);
    v.results.hidden = true; v["progress-wrap"].hidden = true; v.progress.value = 0; v.percent.textContent = "0%";
    v.source.textContent = ""; controls(panel); status(panel, "idle", "结果已清空，材料和参数保留。");
  }
  async function run(panel, kind) {
    const input = snapshot(panel, kind); let payload, transfer = [], taskName;
    try {
      if (kind === "file") {
        if (!input.file || !input.file.size || input.file.size > core.MAX_FILE_BYTES) throw new Error("请选择非空且不超过2 GiB的文件。");
        payload = { file: input.file }; taskName = "analyzeFile";
      } else {
        const format = input.format.toLowerCase();
        const data = format.includes("十六") || format === "hex" ? wp.decodeHex(input.text) : format.includes("base64") ? wp.decodeBase64(input.text) : new TextEncoder().encode(input.text);
        if (!data.length || data.length > core.MAX_MEMORY_BYTES) throw new Error("输入为空或超过64 MiB，请改用本地文件。");
        const buffer = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
        payload = { buffer }; transfer = [buffer]; taskName = "analyzeBytes";
      }
    } catch (error) { status(panel, "error", error.message); return; }
    clear(panel);
    const task = { panel, input, controller: new AbortController() }; active = task; controls(panel);
    const v = ui(panel); v["progress-wrap"].hidden = false; status(panel, "working", "正在后台分块筛查…");
    try {
      const result = await wp.runHeavyWorkerTask("random-screening-worker.js", taskName, { ...payload, alpha: input.alpha, blockBytes: input.blockBytes }, { transfer, signal: task.controller.signal, timeoutMs: kind === "file" ? 1800000 : 120000, onProgress(progress) { if (active !== task || !panel.isConnected) return; v.progress.value = progress; v.percent.textContent = `${Math.round(progress * 100)}%`; } });
      if (active !== task || !panel.isConnected) return;
      last = { panel, input, result, time: new Date().toISOString(), stale: false }; render(panel);
      v.progress.value = 1; v.percent.textContent = "100%";
      status(panel, last.stale || result.summary.status !== "pass" ? "warning" : "success", `${last.stale ? "输入已变化，以下为历史结果。" : ""}${result.summary.label}：通过${result.summary.passed}项，异常${result.summary.failed}项，样本不足${result.summary.insufficient}项，数值未完成${result.summary.errors || 0}项。`);
    } catch (error) { if (active === task && panel.isConnected) status(panel, error.name === "AbortError" ? "idle" : "error", error.message || "筛查失败。"); }
    finally { if (active === task) { active = null; if (panel.isConnected) controls(panel); } }
  }
  async function copy(panel, json) {
    const record = last; if (!record || record.panel !== panel || active) return;
    freshness(panel); if (record.stale && !confirm("材料或参数已变化，是否复制包含原来源和参数的历史结果？")) return;
    const r = record.result;
    const source = record.input.kind === "file" ? record.input.file.name : `页面输入（${record.input.format}）`;
    const output = { ...r, analyzedAt: record.time, stale: record.stale, inputFormat: record.input.format || "binary-file" };
    const text = json ? JSON.stringify(output, null, 2) : ["随机数大样本快速筛查报告", `来源：${source}`, `时间：${record.time}`, `状态：${record.stale ? "历史结果" : "当前结果"}`, `样本：${r.sample.bytes}字节`, `实际显著性水平：${r.alpha}`, `实际分块大小：${r.diagnostics.blockBytes}字节`, `总体：${r.summary.label}`, `0/1：${r.sample.zeros}/${r.sample.ones}`, `字节熵：${r.diagnostics.entropyBitsPerByte.toFixed(8)} bit/byte`, ...r.tests.map(t => `${t.name}：${label(t.status)}${Number.isFinite(t.pValue) ? `，p=${t.pValue}` : ""}；${t.details || ""}`), r.note].join("\n");
    try { await navigator.clipboard.writeText(text); if (last === record && panel.isConnected) status(panel, "success", "结果已复制，包含原来源、实际参数和历史标记。"); }
    catch { if (last === record && panel.isConnected) status(panel, "error", "剪贴板写入失败；可在结果区选择文本复制。"); }
  }
  function mount() {
    const page = wp.activePage(); if (!page || page.dataset.toolId !== "random" || page.querySelector(".wp-random-panel")) return;
    const holder = document.createElement("div"); holder.innerHTML = markup(); const panel = holder.firstElementChild, anchor = page.querySelector(".operation-controls,.command-section");
    if (anchor) anchor.after(panel); else page.append(panel);
  }
  document.addEventListener("input", () => { if (last) freshness(last.panel); });
  document.addEventListener("workspace:input-changed", () => { if (last) freshness(last.panel); });
  document.addEventListener("change", event => {
    if (event.target.matches("[data-wp-random-file]")) { const panel = event.target.closest(".wp-random-panel"), file = event.target.files?.[0]; ui(panel)["file-meta"].textContent = file ? `${file.name} · ${size(file.size)}` : "未选择文件；本地文件最大2 GiB。"; }
    if (last) { if (event.target.matches("[data-wp-random-problems]")) render(last.panel); else freshness(last.panel); }
  });
  document.addEventListener("click", event => {
    for (const [name, action] of [["current", p => run(p, "memory")], ["file-start", p => run(p, "file")], ["cancel", () => stop()], ["clear", clear], ["copy-report", p => copy(p, false)], ["copy-json", p => copy(p, true)]]) { const button = event.target.closest(`[data-wp-random-${name}]`); if (button) { event.preventDefault(); if (!button.disabled) void action(button.closest(".wp-random-panel")); return; } }
    if (last && event.target.closest(".segment")) queueMicrotask(() => { if (last) freshness(last.panel); });
  }, true);
  const content = document.getElementById("content");
  if (content) new MutationObserver(() => { if (active && !active.panel.isConnected) stop(); if (last && !last.panel.isConnected) last = null; queueMicrotask(mount); }).observe(content, { childList: true });
  window.addEventListener("pagehide", () => { stop(); last = null; });
  mount();
})();
