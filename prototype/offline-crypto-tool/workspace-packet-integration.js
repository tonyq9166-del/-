(() => {
  "use strict";
  const wp = window.WorkspaceProductivity, core = window.WorkspacePacketCore;
  if (!wp?.integratedMode || !wp.integratedHandlers || !core) return;
  const pages = ["tls", "ssh", "ipsec", "tcp", "ukey"];
  const MiB = 1048576, models = new Map(), jobs = new Map(), revisions = new Map();
  const esc = wp.escapeHtml, tick = () => new Promise(resolve => setTimeout(resolve, 0));
  const field = () => "file";
  const action = () => "parse";
  const source = pageId => wp.getInputFile(pageId, field(pageId));
  const abortError = () => new DOMException("材料或操作已变化，未应用旧结果。", "AbortError");
  const formatBytes = value => `${(value / MiB).toFixed(2)} MiB`;
  const scopeText = session => `Section ${session.sectionId + 1} / Interface ${session.interfaceId} · ${session.a} ↔ ${session.b}`;

  function stop(pageId) {
    const job = jobs.get(pageId);
    jobs.delete(pageId); job?.controller.abort();
  }
  function begin(ctx, file) {
    stop(ctx.pageId);
    const controller = new AbortController(), signal = wp.operationSignal(ctx.task);
    const job = { controller, file, revision: revisions.get(ctx.pageId) || 0 };
    const abort = () => controller.abort(); signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort(); jobs.set(ctx.pageId, job);
    job.check = () => {
      if (jobs.get(ctx.pageId) !== job || controller.signal.aborted || signal.aborted
        || (revisions.get(ctx.pageId) || 0) !== job.revision || source(ctx.pageId)?.file !== file
        || wp.currentPageId() !== ctx.pageId) throw abortError();
    };
    job.finish = () => { signal.removeEventListener("abort", abort); if (jobs.get(ctx.pageId) === job) jobs.delete(ctx.pageId); };
    return job;
  }
  async function worker(ctx, job, task, payload, label) {
    job.check();
    const result = await wp.runHeavyWorkerTask("packet-index-worker.js", task, payload, { signal: job.controller.signal, timeoutMs: 30 * 60 * 1000,
      onProgress(progress) { job.check(); wp.reportTaskProgress(ctx.task, progress, label); } });
    job.check(); return result;
  }
  // The same container boundary is used by status text, JSON export and
  // protocol handoff. Retaining good frames does not complete a truncated file.
  const containerCoverage = index => ({ ...index.captureCoverage,
    completeContainerScan: index.captureCoverage?.completeContainerScan !== false });
  const partialNotice = index => index.captureCoverage?.truncated
    ? `${index.captureCoverage.reason}；仅保留前 ${index.captureCoverage.retainedFrames} 个完整帧，尾部 ${index.captureCoverage.trailingBytes} 字节未解析（文件偏移 ${index.captureCoverage.incompleteRecordOffset}）。` : "";
  function indexSummary(model) {
    const r = model.index, omitted = r.overflowPackets ?? r.overflowSessions ?? 0;
    return `文件：${model.file.name}（${formatBytes(model.file.size)}）\n${r.captureCoverage?.truncated ? "部分容器扫描" : "全文件容器扫描"}：${r.packetCount.toLocaleString()} 帧；保留 ${r.sessionCount.toLocaleString()} 个同接口传输端点组。\n未归并包：${r.unparsedPackets.toLocaleString()}；因会话限额未纳入列表的包：${omitted.toLocaleString()}。\n协议深度核验：尚未完成全文件核验。选择下方会话，自动从同一原文件提取完整帧进行原协议解析，无需重新上传。\n${partialNotice(r)}\n${r.note}\n资源上限：4 GiB 文件 / 5,000,000 帧 / 100,000 端点组；超限不会假称完整解析。`;
  }
  function emptyAnalysis(pageId, model) {
    return { pageId, source: model.file.name, containerType: model.index.format, rows: [], filteredRows: [], filters: {},
      packetCoverage: { ...containerCoverage(model.index), completeProtocolAnalysis: false, retainedSessions: model.index.sessionCount, unparsedPackets: model.index.unparsedPackets, overflowPackets: model.index.overflowSessions } };
  }
  function selectedNote(model, extracted) {
    const coverage = extracted.coverage;
    return `${partialNotice(extracted)}\n本次深度核验仅限：${scopeText(model.selected)}${model.pageId === "ipsec" ? "（包括两端 IP 下的 IKE / ESP 关联上下文）" : ""}。\n已从原文件完整读取 ${extracted.frameCount} 帧 / ${formatBytes(extracted.byteLength)}，保留原始帧号与偏移；没有用索引包头替代载荷。\n该接口未知包 ${coverage.unparsedInScope}，所选 IP 对分片 ${coverage.fragmentsInScope}，所选范围截断/格式异常包 ${coverage.truncatedInScope}。${coverage.fragmentsInScope || coverage.truncatedInScope || coverage.unparsedInScope ? "存在未完整核验的数据，请结合排除项和原始捕获复核。" : ""}\n这不是全文件协议核验，也不是证书信任、合规或安全结论。`;
  }

  async function selectedResult(ctx, job, previous, session) {
    const selector = { ...session, mode: ctx.pageId === "ipsec" ? "ipsec-context" : "session" };
    const extracted = await worker(ctx, job, "extractFrames", { file: job.file, selector, maxBytes: 128 * MiB,
      maxFrames: 1_000_000 }, "从原文件读取所选会话完整帧");
    if (!extracted.frames.length) throw new Error("所选范围没有可交给原协议分析器的完整帧；索引统计不是协议解析成功。");
    const model = { ...previous, selected: session, pending: null, mode: "detail", stale: false, panel: null, virtual: null };
    model.note = selectedNote(model, extracted);
    wp.reportTaskProgress(ctx.task, 0, "使用原协议分析器核验所选范围");
    await tick(); job.check();
    const analysis = await wp.analyzeProtocolFrames(ctx.pageId, extracted.frames, `${job.file.name} · ${scopeText(session)} · 仅所选范围`, extracted.format);
    job.check();
    analysis.packetCoverage = { ...extracted.coverage, completeProtocolAnalysis: false, originalSource: job.file.name, selectedScope: selector };
    model.analysis = analysis;
    const result = { protocolAnalysis: analysis, resultCompleted: true, text: model.note, statusType: "warn", statusMessage: `所选范围深度解析得到 ${analysis.rows.length} 个协议会话；全文件尚未完整核验。` };
    job.check(); previous.virtual?.destroy(); models.set(ctx.pageId, model);
    return result;
  }
  async function attachTcpMedia(ctx, job, analysis) {
    if(ctx.pageId!=='tcp'||!analysis?.rows)return;
    const media=window.WorkspaceSipMedia.create(analysis.rows);
    if(!media.hasBindings)return;
    // The ordinary TCP parser deliberately retains TCP frames only. Read the
    // original capture for SDP-declared UDP media; never use a TCP prefix as
    // if it contained the complete media flow. Reuse the unified-page rules.
    const plan=await worker(ctx,job,'indexFile',{file:job.file,pageId:'protocol-all'},'自动定位本会话媒体');
    for(let i=0;i<plan.groups.length;i++){
      const extracted=await worker(ctx,job,'readPlannedFrames',{file:job.file,group:plan.groups[i]},`自动关联媒体 ${i+1}/${plan.groups.length}`);
      job.check();media.consume(extracted.frames);await tick();
    }
    job.check();media.finish();
    if (plan.captureCoverage?.truncated) analysis.packetCoverage = { ...analysis.packetCoverage, ...containerCoverage(plan), completeProtocolAnalysis: false };
  }
  async function compute(ctx) {
    const current = source(ctx.pageId), file = current?.file;
    if (ctx.action !== action(ctx.pageId)) {
      if (ctx.action === "generate") clear(ctx.pageId);
      return ctx.computeOriginal();
    }
    const normalLimit = 128 * MiB;
    if (!file || file.size <= normalLimit) {
      clear(ctx.pageId);
      const result=await ctx.computeOriginal();
      if(file&&ctx.pageId==='tcp'&&result?.protocolAnalysis){
        const job=begin(ctx,file);
        try{
          await attachTcpMedia(ctx,job,result.protocolAnalysis);
          if (result.protocolAnalysis.packetCoverage?.completeContainerScan === false) {
            result.statusType = "warn"; result.statusMessage = "捕获文件尾部不完整；已保留可读取的协议和媒体结果。";
          }
        }finally{job.finish();}
      }
      return result;
    }
    if (ctx.pageId === "ukey") throw new Error("UKey 原深度解析保留 USB / HID / APDU 与辅助证书核验；当前完整材料上限为 128 MiB。此文件超限，未用空 IP 会话索引替代 UKey 解析。请按完整 USB 交互拆分材料。");
    if (file.size > core.MAX_FILE_BYTES) throw new Error("捕获文件超过 4 GiB 上限；未读取前缀冒充全文件分析。");
    const previous = models.get(ctx.pageId), job = begin(ctx, file);
    const pending = previous?.file === file && !previous.stale ? previous.pending : null;
    if (previous) previous.pending = null;
    try {
      if (["tls", "ssh", "ipsec", "tcp"].includes(ctx.pageId)) {
        const plan = await worker(ctx, job, "indexFile", { file, pageId: ctx.pageId }, "后台扫描并自动分组");
        const analyses = [];
        for (let i = 0; i < plan.groups.length; i++) {
          const extracted = await worker(ctx, job, "readPlannedFrames", { file, group: plan.groups[i] }, `自动解析协议分组 ${i + 1}/${plan.groups.length}`);
          job.check(); await tick();
          analyses.push(await wp.analyzeProtocolFrames(ctx.pageId, extracted.frames, file.name, plan.format));
          job.check();
        }
        const analysis = wp.mergeProtocolAnalyses(ctx.pageId, analyses, file.name, plan.format);
        await attachTcpMedia(ctx,job,analysis);
        analysis.packetCoverage = { ...containerCoverage(plan), ...(plan.captureCoverage?.truncated ? { completeProtocolAnalysis: false } : {}), automaticGrouping: true, scannedFrames: plan.packetCount, unparsedPackets: plan.unparsedPackets, overflowPackets: plan.overflowSessions };
        previous?.virtual?.destroy(); previous?.panel?.remove();models.delete(ctx.pageId);
        return { protocolAnalysis: analysis, resultCompleted: true, text: `${partialNotice(plan)}\n已扫描 ${plan.packetCount.toLocaleString()} 帧，后台自动处理 ${plan.groups.length} 个分组。`,
          statusType: plan.captureCoverage?.truncated || analysis.packetBoundaryEvidence?.count ? "warn" : "success",
          statusMessage: plan.captureCoverage?.truncated ? `文件不完整，部分解析：${analysis.rows.length} 个当前协议会话。` : analysis.packetBoundaryEvidence?.count ? `解析得到 ${analysis.rows.length} 个当前协议会话；${analysis.packetBoundaryEvidence.count} 帧存在载荷边界或分片问题，详见报文线索。` : `解析完成：${analysis.rows.length} 个当前协议会话。` };
      }
      if (pending) return await selectedResult(ctx, job, previous, pending);
      const index = await worker(ctx, job, "indexFile", { file }, "扫描原始捕获文件与会话定位");
      const model = { pageId: ctx.pageId, file, index, mode: "index", pending: null, selected: null, stale: false, query: "", protocol: "", sort: "packets", generation: 0, time: new Date().toISOString() };
      model.note = indexSummary(model); previous?.virtual?.destroy(); models.set(ctx.pageId, model);
      return { protocolAnalysis: emptyAnalysis(ctx.pageId, model), text: model.note, statusType: "warn", statusMessage: "全文件会话定位完成，尚未完成协议深度核验；选择会话自动解析，无需重新上传。" };
    } finally { job.finish(); }
  }
  function select(model, session) {
    if (models.get(model.pageId) !== model || model.stale || source(model.pageId)?.file !== model.file) return;
    const button = wp.activePage()?.querySelector(`[data-run="${action(model.pageId)}"]`);
    if (!button || button.disabled || jobs.has(model.pageId)) return;
    model.pending = session; button.click();
  }
  async function filter(model) {
    const panel = model.panel; if (!panel?.isConnected) return;
    const generation = ++model.generation, items = [], query = model.query.toLocaleLowerCase();
    for (let i = 0; i < model.index.sessions.length; i++) {
      if (i % 1024 === 0) { await tick(); if (models.get(model.pageId) !== model || generation !== model.generation || !panel.isConnected) return; }
      const item = model.index.sessions[i];
      if (model.protocol && item.protocol !== model.protocol) continue;
      if (!query || `${item.protocol} ${item.a} ${item.b} section ${item.sectionId + 1} interface ${item.interfaceId}`.toLocaleLowerCase().includes(query)) items.push(item);
    }
    if (models.get(model.pageId) !== model || generation !== model.generation || !panel.isConnected) return;
    if (model.sort === "bytes") items.sort((a, b) => b.bytes - a.bytes || a.id - b.id);
    else if (model.sort === "duration") items.sort((a, b) => (b.durationMs ?? -1) - (a.durationMs ?? -1) || a.id - b.id);
    model.filtered = items; model.virtual.setItems(items);
    panel.querySelector("[data-packet-count]").textContent = `显示 ${items.length.toLocaleString()} / ${model.index.sessionCount.toLocaleString()} 个传输端点组；点击或按 Enter 调用原协议解析。`;
  }
  async function exportIndex(model, mode) {
    if (models.get(model.pageId) !== model || jobs.has(model.pageId) || model.exporting || !model.filtered) return;
    if (model.stale && !confirm("材料已变化；是否继续输出明确标注来源的历史会话索引？")) return;
    const panel = model.panel, generation = model.generation, revision = revisions.get(model.pageId) || 0;
    const buttons = [...panel.querySelectorAll("[data-packet-export]")], notice = panel.querySelector("[data-packet-export-status]");
    const valid = () => { if (!panel.isConnected || models.get(model.pageId) !== model || generation !== model.generation || revision !== (revisions.get(model.pageId) || 0) || jobs.has(model.pageId)) throw abortError(); };
    model.exporting = true; buttons.forEach(button => { button.disabled = true; });
    try {
      valid();
      if (mode === "summary") { await navigator.clipboard.writeText(`${model.stale ? "历史结果\n" : ""}${indexSummary(model)}`); valid(); }
      else {
        if (mode === "copy" && model.filtered.length > 5000) throw new Error("复制最多 5,000 条，请缩小筛选范围或导出文件。");
        const meta = { schema: "offline-crypto-tool.packet-session-filtered-export.v1", source: model.index.source, analyzedAt: model.time, stale: model.stale, filters: { search: model.query, protocol: model.protocol, sort: model.sort }, count: model.filtered.length, coverage: emptyAnalysis(model.pageId, model).packetCoverage, note: model.index.note };
        const parts = [], encoder = new TextEncoder(), limit = (mode === "file" ? 64 : 2) * MiB;
        let chunk = JSON.stringify(meta).slice(0, -1) + ',"sessions":[', size = 0;
        const flush = () => { const data = encoder.encode(chunk); size += data.length; if (size > limit) throw new Error(`输出超过 ${limit / MiB} MiB，请缩小筛选范围；未输出残缺 JSON。`); parts.push(data); chunk = ""; };
        for (let i = 0; i < model.filtered.length; i++) {
          if (i % 64 === 0) { await tick(); valid(); }
          chunk += (i ? "," : "") + JSON.stringify(model.filtered[i]); if (chunk.length >= 65536) flush();
        }
        chunk += "]}"; flush(); valid(); const blob = new Blob(parts, { type: "application/json;charset=utf-8" });
        if (mode === "file") {
          const url = URL.createObjectURL(blob), link = document.createElement("a"); link.href = url; link.download = "packet-session-metadata.json"; document.body.append(link);
          try { link.click(); } finally { link.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000); }
        } else { const value = await blob.text(); valid(); await navigator.clipboard.writeText(value); valid(); }
      }
      notice.textContent = mode === "file" ? "已生成完整筛选索引 JSON 下载（包含来源、接口和核验范围）。" : "已复制来源与核验范围明确的结果。";
    } catch (error) { if (panel.isConnected && models.get(model.pageId) === model) notice.textContent = error.message || "输出失败，请改用文件导出。"; }
    finally { model.exporting = false; if (panel.isConnected && models.get(model.pageId) === model) buttons.forEach(button => { button.disabled = false; }); }
  }
  function render(page) {
    if (!page) return;
    const model = models.get(page.dataset.toolId); if (!model) return;
    if (model.panel?.isConnected) { const note = model.panel.querySelector("[data-packet-note]"); note.textContent = `${model.historical ? "恢复的历史捕获结果，未重新执行。\n" : ""}${model.stale ? "材料/条件已变化，以下为历史结果；请重新解析。\n" : ""}${model.mode === "index" ? partialNotice(model.index) || "已完成容器扫描；尚未完成全文件协议核验。" : model.note}`; return; }
    model.virtual?.destroy();
    const panel = document.createElement("section"); model.panel = panel;
    panel.className = "wp-heavy-panel wp-integrated-packet"; panel.setAttribute("aria-label", "原始捕获会话与核验范围");
    panel.innerHTML = `<div class="wp-heavy-body"><p class="wp-heavy-note" data-packet-note role="status"></p>${model.mode === "index" ? `<div class="wp-summary-cards">${[[model.index.captureCoverage?.truncated ? "已保留完整帧" : "已扫描全部帧", model.index.packetCount.toLocaleString()], ["同接口端点组", model.index.sessionCount.toLocaleString()], ["未归并包", model.index.unparsedPackets.toLocaleString()], ["未纳入列表的超限包", (model.index.overflowSessions || 0).toLocaleString()]].map(([label, value]) => `<div class="wp-summary-card"><span>${esc(label)}</span><strong>${esc(value)}</strong></div>`).join("")}</div><div class="wp-heavy-filter"><label>会话搜索<input type="search" data-packet-search placeholder="IP、端口、接口" value="${esc(model.query)}"></label><label>传输协议<select data-packet-protocol><option value="">全部</option>${[...new Set(model.index.sessions.map(item => item.protocol))].sort().map(value => `<option${value === model.protocol ? " selected" : ""}>${esc(value)}</option>`).join("")}</select></label></div><p class="wp-heavy-meta" data-packet-count></p><div class="wp-virtual-shell" data-packet-sessions aria-label="同接口传输端点组列表"></div>` : `<div class="wp-heavy-actions"><button type="button" data-packet-back>返回全部会话</button></div>`}</div>`;
    const anchor = page.querySelector(".protocol-results-heading");
    if (anchor) anchor.after(panel); else { const output = page.querySelector('.field[data-field-id="result"]'); if (output) output.before(panel); else page.append(panel); }
    page.querySelectorAll(".protocol-results").forEach(node => { node.hidden = model.mode === "index"; });
    if (model.mode === "index") {
      const sort = document.createElement("label"); sort.innerHTML = '排序<select data-packet-sort><option value="packets">包数从多到少</option><option value="bytes">体积从大到小</option><option value="duration">持续时间从长到短</option></select>';
      sort.querySelector("select").value = model.sort; panel.querySelector(".wp-heavy-filter").append(sort);
      const tools = document.createElement("div"); tools.className = "wp-heavy-actions";
      tools.innerHTML = '<button type="button" data-packet-export="copy">复制筛选会话 JSON</button><button type="button" data-packet-export="file">导出筛选会话 JSON</button><button type="button" data-packet-export="summary">复制核验摘要</button>';
      panel.querySelector("[data-packet-count]").before(tools);
      const notice = document.createElement("p"); notice.className = "wp-heavy-meta"; notice.dataset.packetExportStatus = ""; notice.setAttribute("role", "status"); tools.after(notice);
      tools.addEventListener("click", event => { const button = event.target.closest("[data-packet-export]"); if (button && !button.disabled) void exportIndex(model, button.dataset.packetExport); });
      model.virtual = wp.createVirtualList(panel.querySelector("[data-packet-sessions]"), { rowHeight: 54, overscan: 8, emptyText: "没有可归并的 IP 端点组；这不代表文件已经完成协议核验。", onSelect: item => select(model, item), renderRow(item) {
        const row = document.createElement("div"); row.className = "wp-packet-row"; row.dataset.integratedPacketId = String(item.id);
        row.innerHTML = `<strong>${esc(item.protocol)}</strong><div class="wp-row-primary" title="${esc(scopeText(item))}；选择后自动解析协议详情">${esc(item.a)} ↔ ${esc(item.b)}<br><small>Section ${item.sectionId + 1} / Interface ${item.interfaceId}</small></div><span>${item.packets.toLocaleString()} 帧</span><span>${formatBytes(item.capturedBytes)}</span><span>${esc(core.durationLabel(item.durationMs))}</span>`;
        return row;
      } });
      panel.addEventListener("input", event => { if (event.target.matches("[data-packet-search]")) { model.query = event.target.value; void filter(model); } });
      panel.addEventListener("change", event => { if (event.target.matches("[data-packet-protocol]")) { model.protocol = event.target.value; void filter(model); } else if (event.target.matches("[data-packet-sort]")) { model.sort = event.target.value; void filter(model); } });
      panel.addEventListener("click", event => { const row = event.target.closest("[data-integrated-packet-id]"); if (row) { const item = model.index.sessions.find(entry => entry.id === Number(row.dataset.integratedPacketId)); if (item) select(model, item); } });
      void filter(model);
    } else panel.querySelector("[data-packet-back]").addEventListener("click", () => {
      if (jobs.has(model.pageId)) return;
      model.mode = "index"; model.selected = null;
      wp.applyProtocolAnalysis(model.pageId, emptyAnalysis(model.pageId, model));
      render(wp.activePage());
    });
    render(page);
  }
  function clear(pageId) {
    stop(pageId); const model = models.get(pageId); models.delete(pageId); model?.virtual?.destroy(); model?.panel?.remove();
    wp.activePage()?.querySelectorAll(".protocol-results[hidden]").forEach(node => { node.hidden = false; });
  }
  document.addEventListener("workspace:input-changed", event => {
    const pageId = event.detail?.pageId; if (!pages.includes(pageId)) return;
    revisions.set(pageId, (revisions.get(pageId) || 0) + 1); stop(pageId);
    const model = models.get(pageId); if (model) { model.stale = true; model.pending = null; render(wp.activePage()); }
  });
  const content = document.getElementById("content");
  if (content) new MutationObserver(() => {
    for (const [pageId] of jobs) if (wp.currentPageId() !== pageId) stop(pageId);
    queueMicrotask(() => render(wp.activePage()));
  }).observe(content, { childList: true });
  for (const pageId of pages) wp.integratedHandlers.set(pageId, { compute, afterRender: render, clear: () => clear(pageId) });
  // Read-only introspection for coverage tests and future result consumers.
  wp.packetIntegration = Object.freeze({ pages: Object.freeze(pages), modelFor: pageId => models.get(pageId) || null });
  const savedModelKeys=['pageId','file','index','mode','selected','stale','query','protocol','sort','time','note','report','analysis','historical','restoredAt'];
  globalThis.WorkspaceSessionRegistry?.register('packet-navigation', {
    capture({pageIds}={}) { const selected=pageIds&&new Set(pageIds);return {version:1,models:[...models.values()].filter(m=>!selected||selected.has(m.pageId)).map(m=>Object.fromEntries(savedModelKeys.filter(k=>Object.hasOwn(m,k)).map(k=>[k,m[k]]))),running:[...jobs.keys()].filter(id=>!selected||selected.has(id))}; },
    validate(data) { if(data?.version!==1||!Array.isArray(data.models)||!Array.isArray(data.running)||data.running.some(id=>!pages.includes(id)))throw Error('工作区捕获导航格式无效。');const seen=new Set();for(const m of data.models){if(!m||!pages.includes(m.pageId)||seen.has(m.pageId)||!(m.file instanceof Blob)||!['index','detail'].includes(m.mode)||!Array.isArray(m.index?.sessions)||['packetCount','sessionCount','unparsedPackets'].some(k=>!Number.isSafeInteger(m.index[k])||m.index[k]<0)||typeof m.query!=='string'||typeof m.protocol!=='string'||!['packets','bytes','duration'].includes(m.sort)||typeof m.time!=='string'||typeof m.note!=='string'||Object.keys(m).some(k=>!savedModelKeys.includes(k)))throw Error('工作区捕获导航模型无效。');seen.add(m.pageId);for(const s of m.index.sessions)if(!s||!Number.isSafeInteger(s.id)||!Number.isFinite(s.packets)||!Number.isFinite(s.capturedBytes)||!Number.isFinite(s.interfaceId)||!Number.isFinite(s.sectionId)||typeof s.protocol!=='string'||typeof s.a!=='string'||typeof s.b!=='string')throw Error('工作区捕获会话条目无效。');if(m.mode==='detail'&&(!m.selected||!m.index.sessions.some(s=>s.id===m.selected.id)))throw Error('工作区捕获选中范围无效。');if(m.analysis&&(!Array.isArray(m.analysis.rows)||m.analysis.rows.some(r=>!r||typeof r!=='object')))throw Error('工作区捕获分析无效。');} },
    restore(data,{restoredAt}={}) { for(const id of [...jobs.keys()])stop(id);for(const id of [...models.keys()])clear(id);for(const saved of data.models){revisions.set(saved.pageId,(revisions.get(saved.pageId)||0)+1);models.set(saved.pageId,{...saved,pending:null,panel:null,virtual:null,generation:0,exporting:false,historical:true,restoredAt});} },
    afterRender() { render(wp.activePage()); }
  });
})();
