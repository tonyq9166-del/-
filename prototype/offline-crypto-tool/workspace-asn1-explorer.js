(() => {
  "use strict";

  const wp = window.WorkspaceProductivity;
  const core = window.WorkspaceAsn1Core;
  if (!wp || !core || !wp.createVirtualList) return;
  // The application uses its original upload and primary action. This legacy
  // standalone explorer is only mounted by the isolated component harness.
  if (wp.integratedMode) return;

  let active = null;
  let model = null;
  let filterTimer = 0;

  function formatBytes(value) {
    const bytes = Number(value) || 0;
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KiB`;
    return `${(bytes / 1024 / 1024).toFixed(2)} MiB`;
  }

  function sourceField(page) {
    if (!page) return null;
    return page.querySelector('.field[data-field-id="input"]') || [...page.querySelectorAll(".field:not(.field-output)")].find(field => wp.fieldControl(field) instanceof HTMLTextAreaElement) || null;
  }

  function markup() {
    return `<details class="wp-heavy-panel wp-asn1-panel">
      <summary>大型ASN.1结构浏览 <span>后台索引 · 按需展开 · 虚拟列表</span></summary>
      <div class="wp-heavy-body">
        <p class="wp-heavy-note">仅建立标签、长度、偏移、OID和文本预览索引；不替代上方的对象识别、签名验证或证书信任判断。不定长BER请先转换为定长DER。</p>
        <div class="wp-heavy-controls">
          <label>节点上限<select data-wp-asn1-max><option value="10000">10,000</option><option value="50000" selected>50,000</option><option value="100000">100,000</option></select></label>
          <label class="wp-heavy-file">本地ASN.1/DER文件<input type="file" data-wp-asn1-file accept=".pem,.der,.cer,.crt,.csr,.p10,.crl,.p7b,.p7c,.p7s,.bin,.asn1"></label>
          <label>搜索节点<input type="search" data-wp-asn1-search placeholder="标签、OID、文本、偏移或路径" disabled></label>
        </div>
        <p class="wp-heavy-meta" data-wp-asn1-file-meta>当前输入或本地文件最大64 MiB，节点最多100,000，嵌套最多128层。</p>
        <div class="wp-heavy-actions"><button type="button" data-wp-asn1-current>索引当前输入</button><button type="button" data-wp-asn1-file-start>索引所选文件</button><button type="button" data-wp-asn1-cancel disabled>取消</button><button type="button" data-wp-asn1-expand disabled>展开前两层</button><button type="button" data-wp-asn1-collapse disabled>全部折叠</button><button type="button" data-wp-asn1-clear>清空索引</button></div>
        <div class="wp-heavy-progress" hidden data-wp-asn1-progress-wrap><progress max="1" value="0" data-wp-asn1-progress></progress><span data-wp-asn1-percent>0%</span></div>
        <p class="wp-heavy-status" data-wp-asn1-status role="status" aria-live="polite">等待操作</p>
        <div class="wp-heavy-results" hidden data-wp-asn1-results>
          <p class="wp-heavy-note" data-wp-asn1-source role="status"></p>
          <div class="wp-summary-cards" data-wp-asn1-summary></div>
          <div class="wp-virtual-shell" data-wp-asn1-list aria-label="ASN.1节点列表"></div>
          <div class="wp-detail-grid" data-wp-asn1-detail><div><dt>节点</dt><dd>选择一行查看详情</dd></div></div>
        </div>
      </div>
    </details>`;
  }

  function controls(panel) {
    return {
      max: panel.querySelector("[data-wp-asn1-max]"), file: panel.querySelector("[data-wp-asn1-file]"), search: panel.querySelector("[data-wp-asn1-search]"), fileMeta: panel.querySelector("[data-wp-asn1-file-meta]"), current: panel.querySelector("[data-wp-asn1-current]"), fileStart: panel.querySelector("[data-wp-asn1-file-start]"), cancel: panel.querySelector("[data-wp-asn1-cancel]"), expand: panel.querySelector("[data-wp-asn1-expand]"), collapse: panel.querySelector("[data-wp-asn1-collapse]"), progressWrap: panel.querySelector("[data-wp-asn1-progress-wrap]"), progress: panel.querySelector("[data-wp-asn1-progress]"), percent: panel.querySelector("[data-wp-asn1-percent]"), status: panel.querySelector("[data-wp-asn1-status]"), results: panel.querySelector("[data-wp-asn1-results]"), summary: panel.querySelector("[data-wp-asn1-summary]"), list: panel.querySelector("[data-wp-asn1-list]"), detail: panel.querySelector("[data-wp-asn1-detail]"),
    };
  }

  function setStatus(panel, state, message) {
    const status = controls(panel).status;
    status.dataset.state = state;
    status.textContent = message;
  }

  function sourceSnapshot(panel, kind) {
    const view = controls(panel), field = sourceField(panel.closest(".tool-page"));
    return kind === "file" ? { kind, file: view.file.files?.[0], max: view.max.value } :
      { kind, value: String(wp.fieldControl(field)?.value || ""), format: wp.fieldFormat(field), max: view.max.value };
  }

  function showSource(panel) {
    if (!model || model.panel !== panel || !panel.isConnected) return;
    const before = model.source, now = sourceSnapshot(panel, before.kind);
    const stale = before.max !== now.max || (before.kind === "file" ? before.file !== now.file : before.value !== now.value || before.format !== now.format);
    model.stale = stale;
    const source = before.kind === "file" ? before.file.name : `页面输入（${before.format}）`;
    const note = panel.querySelector("[data-wp-asn1-source]");
    note.textContent = `${stale ? "输入或参数已变化，以下为上一次材料的结果" : "当前索引结果"} · 来源：${source} · ${model.time} ${model.result.normalizationNote || ""}`;
    note.dataset.state = stale ? "warning" : "success";
  }

  function prepareModel(result, panel, source) {
    model?.virtual?.destroy();
    const children = new Map();
    const roots = [];
    for (const node of result.nodes) {
      if (node.parentId == null) roots.push(node.id);
      else {
        if (!children.has(node.parentId)) children.set(node.parentId, []);
        children.get(node.parentId).push(node.id);
      }
    }
    const expanded = new Set(result.nodes.filter(node => node.depth < 2 && node.childCount).map(node => node.id));
    model = { result, source, time: new Date().toLocaleString("zh-CN"), children, roots, expanded, selectedId: null, panel, virtual: null, visible: [] };
    controls(panel).detail.textContent = "选择一行查看详情";
    showSource(panel);
    model.virtual = wp.createVirtualList(controls(panel).list, { rowHeight: 34, overscan: 10, emptyText: "没有匹配节点。", renderRow: renderRow });
    refresh(panel);
  }

  function visibleNodes(query) {
    if (!model) return [];
    const normalized = String(query || "").trim().toLocaleLowerCase("zh-CN");
    if (normalized) return model.result.nodes.filter(node => `${node.label} ${node.oid} ${node.text} ${node.previewHex} ${node.offset} ${node.path}`.toLocaleLowerCase("zh-CN").includes(normalized));
    const output = [];
    const visit = id => {
      const node = model.result.nodes[id];
      if (!node) return;
      output.push(node);
      if (model.expanded.has(id)) for (const child of model.children.get(id) || []) visit(child);
    };
    for (const root of model.roots) visit(root);
    return output;
  }

  function renderRow(node) {
    const row = document.createElement("div");
    row.className = `wp-asn1-row${model?.selectedId === node.id ? " is-selected" : ""}`;
    row.dataset.nodeId = String(node.id);
    const expandable = node.childCount > 0;
    const icon = expandable ? (model.expanded.has(node.id) ? "▾" : "▸") : "·";
    row.innerHTML = `<div class="wp-row-primary" style="padding-left:${Math.min(60, node.depth * 14)}px"><button type="button" class="wp-asn1-toggle" data-wp-asn1-toggle="${node.id}"${expandable ? "" : " disabled"}>${icon}</button><strong>${wp.escapeHtml(node.label)}</strong>${core.previewLabel(node) ? ` <span>${wp.escapeHtml(core.previewLabel(node))}</span>` : ""}</div><div class="wp-row-muted">@${node.offset}</div><div class="wp-row-muted">${node.length}字节</div><div class="wp-row-muted">${wp.escapeHtml(node.previewHex || "—")}</div>`;
    return row;
  }

  function showDetail(panel, node) {
    const detail = controls(panel).detail;
    detail.innerHTML = `<div><dt>路径</dt><dd>${wp.escapeHtml(node.path)}</dd></div><div><dt>标签</dt><dd>${wp.escapeHtml(node.className)} ${node.tagNumber}${node.constructed ? "（构造）" : ""}</dd></div><div><dt>偏移</dt><dd>起始${node.offset}，内容${node.contentOffset}</dd></div><div><dt>长度</dt><dd>头${node.headerLength}，内容${node.length}，总计${node.totalLength}</dd></div><div><dt>子节点</dt><dd>${node.childCount}</dd></div><div><dt>OID / 文本预览（转义显示）</dt><dd style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:10em;overflow:auto">${wp.escapeHtml(core.previewLabel(node) || "—")}</dd></div><div><dt>内容预览</dt><dd>${wp.escapeHtml(node.previewHex || "—")}</dd></div>`;
  }

  function refresh(panel) {
    if (!model) return;
    const view = controls(panel);
    model.visible = visibleNodes(view.search.value);
    model.virtual.setItems(model.visible, true);
    view.summary.innerHTML = [["节点", model.result.nodeCount.toLocaleString("zh-CN")], ["最大深度", String(model.result.maximumDepth)], ["输入大小", formatBytes(model.result.bytes)], ["索引状态", model.result.truncated ? "达到节点上限" : "完整"]].map(([label, value]) => `<div class="wp-summary-card"><span>${label}</span><strong>${wp.escapeHtml(value)}</strong></div>`).join("");
  }

  function stop(reason = "ASN.1索引已取消。") {
    if (!active) return;
    const task = active; active = null;
    task.controller.abort();
    if (task.panel?.isConnected) setStatus(task.panel, "idle", reason);
  }

  async function run(panel, kind) {
    const view = controls(panel);
    let task;
    let payload;
    let transfer = [];
    try {
      if (kind === "memory") {
        const field = sourceField(panel.closest(".tool-page"));
        const text = String(wp.fieldControl(field)?.value || "");
        if (!text.trim()) throw new Error("当前ASN.1输入为空。");
        // Text decoding and indexing share one Worker path, including explicit
        // format precedence, padding checks and lossless source normalization.
        task = "indexSource";
        payload = { text, format: wp.fieldFormat(field), maxNodes: Number(view.max.value), maxDepth: core.MAX_DEPTH };
      } else {
        const file = view.file.files?.[0];
        if (!file) throw new Error("请先选择ASN.1/DER文件。");
        if (file.size > core.MAX_BYTES) throw new Error("文件超过64 MiB上限。");
        task = "indexSource";
        payload = { file, maxNodes: Number(view.max.value), maxDepth: core.MAX_DEPTH };
      }
    } catch (error) {
      setStatus(panel, "error", error?.message || String(error));
      return;
    }
    stop();
    model?.virtual?.destroy();
    model = null;
    view.results.hidden = true;
    const controller = new AbortController();
    const token = Symbol("asn1-index");
    const source = sourceSnapshot(panel, kind);
    active = { controller, token, panel };
    view.current.disabled = true; view.fileStart.disabled = true; view.cancel.disabled = false; view.file.disabled = true; view.max.disabled = true; view.progressWrap.hidden = false; view.progress.value = 0; view.percent.textContent = "0%";
    setStatus(panel, "working", kind === "file" ? "正在读取并索引本地ASN.1文件…" : "正在后台索引当前ASN.1输入…");
    try {
      const result = await wp.runHeavyWorkerTask("asn1-index-worker.js", task, payload, { signal: controller.signal, transfer, timeoutMs: 5 * 60 * 1_000, onProgress(progress, detail) {
        if (!active || active.token !== token || !panel.isConnected) return;
        view.progress.value = progress; view.percent.textContent = `${Math.round(progress * 100)}%`;
        if (detail?.nodes) view.fileMeta.textContent = `已索引${detail.nodes.toLocaleString("zh-CN")}个节点，已处理${formatBytes(detail.parsedBytes || 0)}。`;
      } });
      if (!active || active.token !== token || !panel.isConnected) return;
      prepareModel(result, panel, source);
      view.results.hidden = false; view.search.disabled = false; view.expand.disabled = false; view.collapse.disabled = false; view.progress.value = 1; view.percent.textContent = "100%";
      setStatus(panel, model.stale || result.truncated ? "warning" : "success", model.stale ? "索引已完成，但输入已变化；结果来源见下方。" : result.truncated ? `索引达到${result.nodeCount.toLocaleString("zh-CN")}个节点上限，已保留可浏览部分。` : `索引完成：${result.nodeCount.toLocaleString("zh-CN")}个节点，最大深度${result.maximumDepth}。`);
    } catch (error) {
      const cancelled = error?.name === "AbortError" || error?.code === "ABORT_ERR";
      if (active?.token === token && panel.isConnected) setStatus(panel, cancelled ? "idle" : "error", cancelled ? "ASN.1索引已取消。" : (error?.message || String(error)));
    } finally {
      if (active?.token === token) active = null;
      if (panel.isConnected && (!active || active.panel !== panel)) { view.current.disabled = false; view.fileStart.disabled = false; view.cancel.disabled = true; view.file.disabled = false; view.max.disabled = false; }
    }
  }

  function clear(panel) {
    stop();
    clearTimeout(filterTimer);
    model?.virtual?.destroy(); model = null;
    const view = controls(panel);
    view.results.hidden = true; view.search.value = ""; view.search.disabled = true; view.expand.disabled = true; view.collapse.disabled = true; view.progressWrap.hidden = true; view.file.value = ""; view.fileMeta.textContent = "当前输入或本地文件最大64 MiB，节点最多100,000，嵌套最多128层。"; setStatus(panel, "idle", "等待操作");
  }

  function mount() {
    const page = wp.activePage();
    if (!page || page.dataset.toolId !== "asn1" || page.querySelector(".wp-asn1-panel")) return;
    const holder = document.createElement("div"); holder.innerHTML = markup();
    const panel = holder.firstElementChild;
    const anchor = page.querySelector(".operation-controls, .command-section");
    if (anchor) anchor.insertAdjacentElement("afterend", panel); else page.append(panel);
  }

  document.addEventListener("input", event => {
    const search = event.target.closest("[data-wp-asn1-search]");
    if (search && model) { clearTimeout(filterTimer); const panel = search.closest(".wp-asn1-panel"); filterTimer = setTimeout(() => { if (model?.panel === panel) refresh(panel); }, 200); }
    else if (model) showSource(model.panel);
  });
  document.addEventListener("change", () => { if (model) showSource(model.panel); });
  document.addEventListener("workspace:input-changed", () => { if (model) showSource(model.panel); });
  document.addEventListener("click", event => { if (model && event.target.closest(".segment")) queueMicrotask(() => { if (model) showSource(model.panel); }); });
  document.addEventListener("change", event => { const input = event.target.closest("[data-wp-asn1-file]"); if (input) { const file = input.files?.[0]; controls(input.closest(".wp-asn1-panel")).fileMeta.textContent = file ? `${file.name} · ${formatBytes(file.size)} · ${file.type || "未声明类型"}` : "当前输入或本地文件最大64 MiB，节点最多100,000，嵌套最多128层。"; } });
  document.addEventListener("click", event => {
    const current = event.target.closest("[data-wp-asn1-current]"); if (current) { event.preventDefault(); void run(current.closest(".wp-asn1-panel"), "memory"); return; }
    const file = event.target.closest("[data-wp-asn1-file-start]"); if (file) { event.preventDefault(); void run(file.closest(".wp-asn1-panel"), "file"); return; }
    if (event.target.closest("[data-wp-asn1-cancel]")) { event.preventDefault(); stop(); return; }
    const clearButton = event.target.closest("[data-wp-asn1-clear]"); if (clearButton) { event.preventDefault(); clear(clearButton.closest(".wp-asn1-panel")); return; }
    const expand = event.target.closest("[data-wp-asn1-expand]"); if (expand && model) { event.preventDefault(); model.expanded = new Set(model.result.nodes.filter(node => node.depth < 2 && node.childCount).map(node => node.id)); refresh(expand.closest(".wp-asn1-panel")); return; }
    const collapse = event.target.closest("[data-wp-asn1-collapse]"); if (collapse && model) { event.preventDefault(); model.expanded.clear(); refresh(collapse.closest(".wp-asn1-panel")); return; }
    const toggle = event.target.closest("[data-wp-asn1-toggle]"); if (toggle && model) { event.preventDefault(); const id = Number(toggle.dataset.wpAsn1Toggle); if (model.expanded.has(id)) model.expanded.delete(id); else model.expanded.add(id); refresh(toggle.closest(".wp-asn1-panel")); return; }
    const row = event.target.closest(".wp-asn1-row"); if (row && model) { model.selectedId = Number(row.dataset.nodeId); showDetail(row.closest(".wp-asn1-panel"), model.result.nodes[model.selectedId]); model.virtual.refresh(); }
  }, true);

  const content = document.getElementById("content");
  if (content) new MutationObserver(() => { if (active && !active.panel.isConnected) stop("页面已切换，ASN.1索引已取消。"); if (model && !model.panel.isConnected) { model.virtual?.destroy(); model = null; clearTimeout(filterTimer); } queueMicrotask(mount); }).observe(content, { childList: true, subtree: false });
  window.addEventListener("pagehide", () => stop("页面已关闭。"), { once: true });
  mount();
})();
