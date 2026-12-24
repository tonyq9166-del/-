(() => {
  "use strict";
  const wp = window.WorkspaceProductivity;
  const har = window.WorkspaceHarCore;
  const asn = window.WorkspaceAsn1Core;
  if (!wp?.integratedMode || !wp.integratedHandlers || !wp.createVirtualList) return;

  // A supplement to the original computation, never a replacement for its
  // object recognition, cross-request analysis, signature or trust semantics.
  const models = new Map();
  const esc = wp.escapeHtml;
  let sequence = 0;
  const bytesLabel = bytes => `${(Number(bytes || 0) / 1048576).toFixed(2)} MiB`;
  const abortError = () => { const error = new Error("操作已取消，未应用补充索引。"); error.name = "AbortError"; return error; };
  const ensureActive = signal => { if (signal?.aborted) throw abortError(); };

  function disposeView(model, releaseSession = true) {
    if (!model) return;
    if (model.panel?.isConnected && model.virtual?.getViewState) model.viewState = model.virtual.getViewState();
    model.detailController?.abort();
    clearTimeout(model.searchTimer); model.filterGeneration++;
    model.virtual?.destroy();
    if (releaseSession) { model.detailSession?.dispose(); model.detailSession = null; }
    model.virtual = null; model.detailController = null; model.selectedBlob = null;
  }
  function harTask(model, task, payload, options) {
    // A source-generation key is never a filename/size guess. It changes on
    // every analysis, even when two different files share name and length.
    payload = { ...payload, sourceKey: `har-material-${model.id}` };
    if (wp.createHarWorkerSession) {
      model.detailSession ||= wp.createHarWorkerSession();
      return model.detailSession.run(task, payload, options);
    }
    return wp.runHeavyWorkerTask("har-index-worker.js", task, payload, options);
  }
  function trackView(model, list) {
    // Detached scroll containers can report zero. Capture while connected,
    // rather than overwriting the last visible position during disposal.
    const save = () => { if (list.isConnected && model.virtual?.getViewState) model.viewState = model.virtual.getViewState(); };
    list.addEventListener("scroll", save, { passive: true });
    list.addEventListener("click", () => queueMicrotask(save));
    list.addEventListener("keydown", () => queueMicrotask(save));
  }
  function clear(pageId) {
    const model = models.get(pageId);
    disposeView(model); model?.controller.abort(); model?.panel?.remove();
    models.delete(pageId);
  }
  async function sourceFor(pageId) {
    return wp.readInputSource(pageId, pageId === "har" ? "file" : "input");
  }
  function payloadFor(source) {
    if (source.file) return { file: source.file, format: source.format, name: source.name };
    if (source.bytes) {
      const bytes = source.bytes instanceof Uint8Array ? source.bytes : new Uint8Array(source.bytes);
      return { buffer: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength), format: source.format, name: source.name };
    }
    return { text: String(source.text || ""), format: source.format, name: source.name };
  }
  async function compute(ctx) {
    clear(ctx.pageId);
    const controller = new AbortController(), signal = wp.operationSignal?.(ctx.task);
    const cancel = () => controller.abort();
    signal?.addEventListener("abort", cancel, { once: true });
    const model = { id: ++sequence, pageId: ctx.pageId, controller, source: null, index: null, error: "", panel: null, virtual: null, selectedId: null, filterGeneration: 0, selectedBlob: null, stale: false, completed: false };
    models.set(ctx.pageId, model);
    try {
      ensureActive(signal);
      try { model.source = await sourceFor(ctx.pageId); }
      catch (error) { model.error = error.message || String(error); }
      // Always preserve the existing full computation, for every originally
      // supported size. In particular an 8 MiB HAR must not become metadata-only.
      const original = await ctx.computeOriginal();
      ensureActive(signal); ensureActive(controller.signal);
      try {
        if (!model.source) throw new Error(model.error || "没有可用于补充导航的源材料。");
        const source = model.source;
        let task, payload = payloadFor(source), worker;
        if (ctx.pageId === "har") {
          worker = "har-index-worker.js";
          if (source.file && /\.yakitproject$/i.test(source.name || source.file.name || "")) throw new Error("YakitProject 的完整流程已保留；请求导航当前只支持 HAR/JSON 容器。");
          task = source.file ? "indexFile" : "indexText";
          if (!source.file && payload.buffer) payload = { text: har.decodeTextFile(new Uint8Array(payload.buffer)) };
        } else {
          worker = "asn1-index-worker.js"; task = "indexSource";
          const prepared = source.file && wp.preparedInputSource?.("asn1", "input", source.file);
          if (prepared?.bytes) {
            // Reuse the original analyser's normalised bytes, but transfer a
            // copy: never detach a buffer still needed by its full result tree.
            payload = payloadFor({ bytes: prepared.bytes, format: "binary", name: source.name });
          }
        }
        wp.reportTaskProgress?.(ctx.task, 0.8, "完整解析已完成，正在后台准备结果导航…");
        const run = worker === "har-index-worker.js" ? (t, p, o) => harTask(model, t, p, o) : (t, p, o) => wp.runHeavyWorkerTask(worker, t, p, o);
        model.index = await run(task, payload, {
          signal: controller.signal, timeoutMs: 480000,
          transfer: payload.buffer ? [payload.buffer] : [],
          onProgress: progress => wp.reportTaskProgress?.(ctx.task, 0.8 + progress * 0.19, "正在后台准备结果导航；保留原完整分析。"),
        });
      } catch (error) {
        if (error.name === "AbortError" || signal?.aborted || controller.signal.aborted) throw abortError();
        // BER indefinite-length, unsupported container and navigation budgets
        // must not discard a successful result from the original analyser.
        model.error = error.message || String(error);
      }
      ensureActive(signal); ensureActive(controller.signal);
      if (models.get(ctx.pageId) !== model) throw abortError();
      model.completed = true;
      return { ...original, structuredResult: { pageId: ctx.pageId, id: model.id, supplemental: true } };
    } finally { signal?.removeEventListener("abort", cancel); }
  }

  function sourceNote(model) {
    if (!model.panel?.isConnected) return;
    const source = model.source || {};
    const fieldId = model.pageId === "har" ? "file" : "input";
    if (wp.inputSourceMatches) model.stale = !wp.inputSourceMatches(model.pageId, fieldId, source);
    else {
      // Compatibility with isolated hosts; production uses the same input
      // identity contract as original-file processing and material transfer.
      const current = wp.getInputFile?.(model.pageId, fieldId);
      if (source.file) model.stale = (current?.file || null) !== source.file;
      else {
        const field = model.panel.closest(".tool-page")?.querySelector(`.field[data-field-id="${fieldId}"]`);
        const value = wp.fieldControl(field)?.value;
        if (value !== undefined && source.text !== undefined) model.stale = Boolean(current) || String(value) !== String(source.text) || wp.fieldFormat(field) !== source.format;
      }
    }
    const note = model.panel.querySelector("[data-structured-source]");
    note.dataset.state = model.stale ? "warning" : "success";
    note.textContent = `${model.historical ? '恢复的历史导航，未重新执行。' : ''}${model.stale ? "输入已变化；这是上一次材料的导航，不能视为当前输入的结论。" : "原完整分析结果保留在上方；下方仅为结果导航。"} 来源：${source.name || source.file?.name || "页面输入"}。`;
    if (model.stale) {
      model.detailController?.abort(); model.detailController = null;
      model.detailSession?.dispose(); model.detailSession = null; model.selectedBlob = null;
    }
  }
  function afterRender(page, result) {
    const pageId = page?.dataset.toolId, model = models.get(pageId);
    if (!model?.completed || !page || (result?.structuredResult && result.structuredResult.id !== model.id)) return;
    const existing = page.querySelector(".wp-structured-results");
    if (existing && existing === model.panel && existing.isConnected) { sourceNote(model); return; }
    disposeView(model, false); existing?.remove();
    const panel = document.createElement("section");
    panel.className = "wp-heavy-panel wp-integrated-results wp-structured-results";
    panel.dataset.structuredTool = pageId;
    panel.setAttribute("aria-label", pageId === "har" ? "HAR请求导航" : "ASN.1结构导航");
    panel.innerHTML = `<div class="wp-heavy-body"><div class="section-title">${pageId === "har" ? "请求浏览" : "结构导航"}</div><p class="wp-heavy-note" data-structured-source role="status"></p><p class="wp-heavy-note" data-structured-boundary></p><div data-structured-content></div></div>`;
    // Append after the original analysis sections, never between inputs and
    // their primary action and never inside a nested output field.
    page.append(panel); model.panel = panel; sourceNote(model);
    const boundary = panel.querySelector("[data-structured-boundary]");
    if (!model.index) { boundary.textContent = `未建立补充导航：${model.error || "没有索引结果"} 原完整识别/协议分析结果不受影响。`; return; }
    if (pageId === "har") renderHar(model, boundary); else renderAsn1(model, boundary);
  }

  function rowNode(className, html) {
    const row = document.createElement("div"); row.className = className; row.innerHTML = html; return row;
  }
  function renderAsn1(model, boundary) {
    const index = model.index;
    boundary.textContent = `导航含 ${index.nodeCount} 个节点，${index.bytes} 字节，最大深度 ${index.maximumDepth}；${index.truncated ? "达到10万节点预算，导航不完整，不能代替上方原结构树。" : "这是标签/长度/偏移导航，不代表额外完成对象识别或可信验证。"} ${index.normalizationNote || ""}`;
    const content = model.panel.querySelector("[data-structured-content]");
    content.innerHTML = '<label>查找节点<input type="search" data-structured-search placeholder="标签、OID或文本"></label><div class="wp-virtual-shell" data-structured-list data-wp-asn1-list aria-label="ASN.1节点导航"></div><div class="wp-detail-grid" data-structured-detail>选择节点查看偏移及值预览；完整值见上方原结构树。</div>';
    const children = new Map();
    const expanded = model.expanded ||= new Set(index.nodes.filter(node => node.depth < 2).map(node => node.id));
    for (const node of index.nodes) { const key = node.parentId ?? -1; if (!children.has(key)) children.set(key, []); children.get(key).push(node); }
    const list = content.querySelector("[data-structured-list]"), detail = content.querySelector("[data-structured-detail]"), search = content.querySelector("[data-structured-search]");
    search.value = model.query || "";
    const emptyDetail = () => { model.selectedId = null; detail.textContent = "选择节点查看偏移及值预览；完整值见上方原结构树。"; };
    const refresh = async (preserveScroll = false, restoreState = null) => {
      const generation = ++model.filterGeneration, query = search.value.trim().toLowerCase(), visible = [];
      model.query = search.value;
      const owns = () => models.get(model.pageId) === model && model.filterGeneration === generation && content.isConnected;
      if (query) {
        for (let i = 0; i < index.nodes.length; i++) {
          if (i % 2048 === 0 && i) { await new Promise(resolve => setTimeout(resolve, 0)); if (!owns()) return; }
          const node = index.nodes[i];
          if (`${node.label} ${node.oid} ${node.text} ${node.offset}`.toLowerCase().includes(query)) visible.push(node);
        }
      } else {
        const stack = [...(children.get(-1) || [])].reverse();
        while (stack.length) {
          const node = stack.pop(); visible.push(node);
          if (expanded.has(node.id)) { const childNodes = children.get(node.id) || []; for (let i = childNodes.length - 1; i >= 0; i--) stack.push(childNodes[i]); }
          if (visible.length % 2048 === 0) { await new Promise(resolve => setTimeout(resolve, 0)); if (!owns()) return; }
        }
      }
      if (!owns()) return;
      if (model.selectedId != null && !visible.some(node => node.id === model.selectedId)) emptyDetail();
      model.virtual.setItems(visible, preserveScroll);
      if (restoreState && model.virtual.restoreViewState) model.virtual.restoreViewState(restoreState);
    };
    const select = node => {
      model.selectedId = node.id;
      detail.innerHTML = [["节点", `${node.path} · ${node.label}`], ["位置", `偏移 ${node.offset}，头 ${node.headerLength} 字节，内容 ${node.length} 字节`], ["OID / 文本预览（转义显示）", asn.previewLabel(node) || "—"], ["十六进制预览", node.previewHex || "（空内容）"]].map(([name, value]) => `<div><dt>${esc(name)}</dt><dd>${esc(value)}</dd></div>`).join("");
      for (const value of detail.querySelectorAll("dd")) {
        value.style.whiteSpace = "pre-wrap"; value.style.overflowWrap = "anywhere";
        value.style.maxHeight = "10em"; value.style.overflow = "auto";
      }
      model.virtual.refresh();
    };
    model.virtual = wp.createVirtualList(list, { rowHeight: 36, role: "tree", overscan: 8, onSelect: select, renderRow(node) {
      const row = rowNode(`wp-asn1-row${model.selectedId === node.id ? " is-selected" : ""}`, `<button type="button" data-wp-asn1-toggle ${node.childCount ? "" : "disabled"} aria-label="展开或折叠节点">${node.childCount ? expanded.has(node.id) ? "▾" : "▸" : "·"}</button><div class="wp-row-primary">${esc(node.label)} ${esc(asn.previewLabel(node) || "")}</div><span class="wp-row-muted">@${node.offset} · ${node.length} B</span>`);
      row.dataset.nodeId = String(node.id);
      row.style.paddingLeft = `${Math.min(node.depth, 24) * 14}px`;
      row.addEventListener("click", event => {
        if (event.target.closest("[data-wp-asn1-toggle]") && node.childCount) {
          clearTimeout(model.searchTimer);
          // The toggled branch is the anchor even if the previous active item
          // was a descendant about to disappear. Searches still reset to top.
          const oldIndex = model.virtual.getItems().findIndex(item => item.id === node.id);
          if (oldIndex >= 0) model.virtual.focusIndex(oldIndex);
          expanded.has(node.id) ? expanded.delete(node.id) : expanded.add(node.id);
          void refresh(true);
        } else select(node);
      });
      return row;
    } });
    trackView(model, list);
    search.addEventListener("input", () => {
      model.query = search.value; model.filterGeneration++; clearTimeout(model.searchTimer);
      model.searchTimer = setTimeout(() => { void refresh(false); }, 150);
    });
    void refresh(false, model.viewState);
  }

  const HAR_TEXT_PAGE_UNITS = 65536;
  function textPageOffsets(text) {
    const offsets = [0];
    while (offsets[offsets.length - 1] < text.length) {
      let end = Math.min(text.length, offsets[offsets.length - 1] + HAR_TEXT_PAGE_UNITS);
      // Do not split a Unicode surrogate pair or CRLF across display pages.
      // The original string and complete request Blob remain untouched.
      if (end < text.length && ((text.charCodeAt(end - 1) >= 0xd800 && text.charCodeAt(end - 1) <= 0xdbff && text.charCodeAt(end) >= 0xdc00 && text.charCodeAt(end) <= 0xdfff) || (text[end - 1] === "\r" && text[end] === "\n"))) end--;
      offsets.push(end);
    }
    return offsets;
  }
  function textArea(parent, label, value, owns = () => parent.isConnected) {
    const text = String(value || "");
    const wrap = document.createElement("label"); wrap.textContent = label;
    const control = document.createElement("textarea"); control.readOnly = true; control.rows = 8; control.setAttribute("aria-label", label);
    wrap.append(control); parent.append(wrap);
    if (text.length <= HAR_TEXT_PAGE_UNITS) { control.value = text; return control; }
    // Bound the native text control's layout work, not the evidence. Replacing
    // one page avoids the eventual multi-megabyte layout of cumulative append.
    const offsets = textPageOffsets(text), total = offsets.length - 1;
    const navigation = document.createElement("div"); navigation.className = "wp-heavy-actions";
    navigation.setAttribute("role", "group"); navigation.setAttribute("aria-label", `${label}分段浏览`);
    const previous = document.createElement("button"); previous.type = "button"; previous.textContent = "上一段";
    const next = document.createElement("button"); next.type = "button"; next.textContent = "下一段";
    const pageLabel = document.createElement("label"); pageLabel.textContent = "段号";
    const pageNumber = document.createElement("input"); pageNumber.type = "number"; pageNumber.min = "1"; pageNumber.max = String(total); pageNumber.step = "1";
    pageNumber.setAttribute("aria-label", `${label}段号`); pageNumber.style.width = "6em"; pageLabel.append(pageNumber);
    const jump = document.createElement("button"); jump.type = "button"; jump.textContent = "跳转";
    const status = document.createElement("p"); status.className = "wp-heavy-note"; status.setAttribute("role", "status"); status.setAttribute("aria-live", "polite");
    navigation.append(previous, next, pageLabel, jump); parent.append(navigation, status);
    let page = 0;
    const render = index => {
      if (!owns() || !control.isConnected) {
        previous.disabled = next.disabled = pageNumber.disabled = jump.disabled = true;
        status.textContent = "材料或所选请求已变化，此分段浏览已失效；请重新选择请求。";
        return;
      }
      if (!Number.isSafeInteger(index) || index < 0 || index >= total) { pageNumber.value = String(page + 1); return; }
      page = index; control.value = text.slice(offsets[page], offsets[page + 1]);
      control.scrollTop = 0; control.scrollLeft = 0; pageNumber.value = String(page + 1);
      previous.disabled = page === 0; next.disabled = page === total - 1;
      status.textContent = `第 ${page + 1} / ${total} 段 · 文本位置 ${offsets[page] + 1}–${offsets[page + 1]} / ${text.length}（UTF-16代码单元，非字节数）。完整内容未截断，可翻页查看；上方按钮导出此请求完整JSON。`;
    };
    previous.addEventListener("click", () => { if (!previous.disabled) render(page - 1); });
    next.addEventListener("click", () => { if (!next.disabled) render(page + 1); });
    const go = () => { if (!jump.disabled) render(pageNumber.value.trim() ? Number(pageNumber.value) - 1 : NaN); };
    jump.addEventListener("click", go);
    pageNumber.addEventListener("keydown", event => { if (event.key === "Enter") { event.preventDefault(); go(); } });
    render(0); return control;
  }
  function bodyText(parent, label, value, encoding, owns) {
    const view = har.bodyView(value, encoding);
    textArea(parent, `${label}（${view.note}）`, view.value, owns);
  }
  function renderHar(model, boundary) {
    const index = model.index;
    boundary.textContent = `请求导航 ${index.entryCount} / ${index.sourceEntries} 条；${index.truncated ? "达到20万条导航预算，导航不完整。" : "元数据列表不复制正文。"} 16 MiB/5万条以内按材料版本暂存后台解析结果，60秒空闲或离页释放；超预算时按需重读原HAR，只返回选中正文。不是流式JSON解析。原全量登录流程、跨请求随机数和自动验签结论仍以上方完整分析为准。`;
    const content = model.panel.querySelector("[data-structured-content]");
    const summary = index.summary, manyHosts = summary.allHosts.length > 200;
    content.innerHTML = `<div class="wp-summary-cards" data-structured-summary>${har.summaryLabels(summary).map(([name, value]) => `<div class="wp-summary-card"><span>${esc(name)}</span><strong>${esc(String(value))}</strong></div>`).join("")}</div><div class="wp-heavy-controls"><label>查找请求<input type="search" data-structured-search placeholder="方法、主机、URL或状态"></label><label>请求主机${manyHosts ? '<input type="search" data-structured-host placeholder="完整主机名（含非默认端口），精确匹配">' : `<select data-structured-host><option value="">全部主机</option>${summary.allHosts.map(host => `<option value="${esc(host)}">${esc(host)}</option>`).join("")}</select>`}</label></div><p data-structured-count role="status"></p><div class="wp-virtual-shell" data-structured-list aria-label="HAR请求导航"></div><section data-structured-detail><p>选择请求查看完整请求与响应正文。</p></section>`;
    const list = content.querySelector("[data-structured-list]"), search = content.querySelector("[data-structured-search]"), host = content.querySelector("[data-structured-host]"), count = content.querySelector("[data-structured-count]");
    search.value = model.query || ""; host.value = model.hostQuery || "";
    model.virtual = wp.createVirtualList(list, { rowHeight: 52, overscan: 8, onSelect: entry => void showHarEntry(model, entry), renderRow(entry) {
      const row = rowNode(`wp-har-row${entry.id === model.selectedId ? " is-selected" : ""}`, `<strong>${esc(entry.method || "—")}</strong><span class="wp-status-badge">${entry.status || "—"}</span><div class="wp-row-primary" title="${esc(entry.url)}">${esc(entry.url)}${entry.urlTruncated ? "（预览截短，完整URL见详情）" : ""}</div><span class="wp-row-muted">${esc(har.durationLabel(entry.duration, entry.durationKnown))}</span><span class="wp-row-muted">#${entry.id + 1}</span>`);
      row.addEventListener("click", () => void showHarEntry(model, entry)); return row;
    } });
    trackView(model, list);
    const refresh = async () => {
      const generation = ++model.filterGeneration, query = search.value.trim().toLowerCase(), hostQuery = host.value.trim().toLowerCase(), rows = [];
      model.query = search.value; model.hostQuery = host.value;
      for (let offset = 0; offset < index.entries.length; offset += 2048) {
        if (generation !== model.filterGeneration || !model.panel?.isConnected) return;
        for (const entry of index.entries.slice(offset, offset + 2048)) if ((!hostQuery || entry.host.toLowerCase() === hostQuery) && (!query || `${entry.method} ${entry.url} ${entry.host} ${entry.status}`.toLowerCase().includes(query))) rows.push(entry);
        if (offset + 2048 < index.entries.length) await new Promise(resolve => setTimeout(resolve, 0));
      }
      if (generation !== model.filterGeneration || !model.panel?.isConnected) return;
      count.textContent = `显示 ${rows.length} / ${index.entryCount} 条请求。此查找仅筛选导航，不改变上方完整流程结论。`;
      if (model.selectedId != null && !rows.some(entry => entry.id === model.selectedId)) {
        model.detailController?.abort(); model.detailController = null;
        model.selectedId = null; model.selectedBlob = null;
        content.querySelector("[data-structured-detail]").textContent = "所选请求不在当前筛选内，请重新选择。";
      }
      model.virtual.setItems(rows);
    };
    const schedule = () => { model.query = search.value; model.hostQuery = host.value; model.filterGeneration++; clearTimeout(model.searchTimer); model.searchTimer = setTimeout(() => { void refresh(); }, 150); };
    search.addEventListener("input", schedule); host.addEventListener("input", schedule); host.addEventListener("change", schedule);
    void refresh().then(() => { if (model.virtual && content.isConnected && model.viewState) model.virtual.restoreViewState?.(model.viewState); if(content.isConnected&&model.selectedEntry&&model.selectedId!=null){const entry=index.entries.find(e=>e.id===model.selectedId);if(entry)void showHarEntry(model,entry,model.selectedEntry);} });
  }
  async function showHarEntry(model, entry, cached = null) {
    sourceNote(model);
    const detail = model.panel?.querySelector("[data-structured-detail]");
    if (!detail) return;
    if (model.stale && !cached) { detail.textContent = "输入已变化；请使用原解析按钮更新结果后再读取正文。"; return; }
    model.detailController?.abort();
    const controller = new AbortController(); model.detailController = controller;
    model.selectedId = entry.id; model.selectedBlob = null; model.virtual.refresh();
    detail.textContent = `正在后台按需读取请求 #${entry.id + 1} 正文…`;
    try {
      const source = model.source;
      const payload = source.file ? { file: source.file, entryId: entry.id } : { text: source.text ?? har.decodeTextFile(source.bytes instanceof Uint8Array ? source.bytes : new Uint8Array(source.bytes)), entryId: entry.id };
      const selected = cached || await harTask(model, "readEntry", payload, { signal: controller.signal, timeoutMs: 480000 });
      const ownsDetail = () => {
        sourceNote(model);
        return (!model.stale || !!cached) && !controller.signal.aborted && model.detailController === controller && detail.isConnected && models.get("har") === model;
      };
      if (!ownsDetail()) return;
      model.selectedEntry = selected; model.selectedBlob = selected.blob; detail.replaceChildren();
      const sourceRequest = selected.entry?.request;
      const exactUrl = typeof sourceRequest?.url === "string" ? sourceRequest.url : entry.url;
      const exactMethod = typeof sourceRequest?.method === "string" ? sourceRequest.method : entry.method || "—";
      const heading = document.createElement("p"); heading.textContent = `请求 #${entry.id + 1} · ${exactMethod} ${exactUrl} · 条目JSON ${bytesLabel(selected.bytes)}`;
      heading.style.overflowWrap = "anywhere"; heading.style.maxHeight = "6em"; heading.style.overflowY = "auto"; detail.append(heading);
      const save = document.createElement("button"); save.type = "button"; save.textContent = "导出此请求完整JSON";
      save.addEventListener("click", () => {
        if (!ownsDetail() || !selected.blob) return;
        const url = URL.createObjectURL(selected.blob), link = document.createElement("a"); link.href = url; link.download = `har-request-${entry.id + 1}.json`; document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000);
      });
      detail.append(save);
      if (selected.previewOnly) {
        const note = document.createElement("p"); note.textContent = "单条JSON超过16 MiB展示预算，仅显示前64 Ki字符预览；未将截断预览送作完整分析。导出保留此请求全部原始数据；上方原完整流程结果未被替换。"; detail.append(note);
        textArea(detail, "请求原始JSON预览（非完整）", selected.preview, ownsDetail); return;
      }
      const request = selected.entry?.request || {}, response = selected.entry?.response || {};
      textArea(detail, "请求头与参数", JSON.stringify({ headers: request.headers || [], cookies: request.cookies || [], queryString: request.queryString || [], bodyParams: request.postData?.params || [] }, null, 2), ownsDetail);
      bodyText(detail, "请求正文", request.postData?.text, request.postData?.encoding, ownsDetail);
      textArea(detail, "响应头", JSON.stringify({ status: response.status, headers: response.headers || [], cookies: response.cookies || [] }, null, 2), ownsDetail);
      bodyText(detail, "响应正文", response.content?.text, response.content?.encoding, ownsDetail);
      const note = document.createElement("p"); note.textContent = "正文仅在编码明确且可无损显示时解码；其他情况保留原编码，全部字段可导出。正文可读不等于签名可信；全量密码、证书和流程分析见上方原结果。"; detail.append(note);
    } catch (error) {
      if (model.detailController !== controller || !detail.isConnected) return;
      detail.textContent = error.name === "AbortError" ? "正文读取已取消。" : `正文未加载：${error.message}。上方完整分析结果保持不变。`;
    }
  }

  for (const pageId of ["asn1", "har"]) wp.integratedHandlers.set(pageId, { compute, afterRender, clear: () => clear(pageId) });
  document.addEventListener("workspace:input-changed", () => { for (const model of models.values()) sourceNote(model); });
  document.addEventListener("input", event => {
    if (event.target.closest(".wp-structured-results")) return;
    const model = models.get(event.target.closest(".tool-page")?.dataset.toolId); if (model) sourceNote(model);
  });
  document.addEventListener("change", () => { for (const model of models.values()) sourceNote(model); });
  document.addEventListener("click", event => {
    if (event.target.closest?.(".field:not(.field-output) .segment")) queueMicrotask(() => { for (const model of models.values()) sourceNote(model); });
  });
  const content = document.getElementById("content");
  if (content) new MutationObserver(() => {
    for (const model of models.values()) if (model.panel && !model.panel.isConnected) disposeView(model);
    // Opening an original HAR flow rerenders the article; retain the same
    // supplement/source without re-reading or re-running the original analysis.
    queueMicrotask(() => afterRender(wp.activePage()));
  }).observe(content, { childList: true });
  window.addEventListener("pagehide", () => { for (const pageId of [...models.keys()]) clear(pageId); }, { once: true });
  wp.structuredIntegrationLimits = Object.freeze({ asn1IndexBytes: 64 * 1048576, asn1Nodes: 100000, harIndexBytes: 128 * 1048576, harIndexEntries: 200000, harSelectedEntryBytes: 16 * 1048576, originalAnalysisAlwaysRuns: true });
  const savedModelKeys=['id','pageId','source','index','error','selectedId','stale','completed','expanded','query','hostQuery','viewState','selectedEntry','historical','restoredAt'];
  globalThis.WorkspaceSessionRegistry?.register('structured-navigation', {
    capture({pageIds}={}) { const selected=pageIds&&new Set(pageIds);return {version:1,models:[...models.values()].filter(m=>!selected||selected.has(m.pageId)).map(m=>{if(m.panel?.isConnected&&m.virtual?.getViewState)m.viewState=m.virtual.getViewState();return Object.fromEntries(savedModelKeys.filter(k=>Object.hasOwn(m,k)).map(k=>[k,m[k]]));})}; },
    validate(data) {
      if(data?.version!==1||!Array.isArray(data.models))throw Error('工作区导航记录格式无效。');const seen=new Set();
      for(const m of data.models){if(!m||!['har','asn1'].includes(m.pageId)||seen.has(m.pageId)||!Number.isSafeInteger(m.id)||typeof m.completed!=='boolean'||typeof m.stale!=='boolean'||(m.source?.file&&!(m.source.file instanceof Blob))||Object.keys(m).some(k=>!savedModelKeys.includes(k))||['query','hostQuery','error'].some(k=>m[k]!==undefined&&typeof m[k]!=='string')||(m.selectedId!=null&&!Number.isSafeInteger(m.selectedId)))throw Error('工作区导航模型无效。');seen.add(m.pageId);if(m.index){const rows=m.pageId==='har'?m.index.entries:m.index.nodes;if(!m.source||!Array.isArray(rows))throw Error('工作区导航条目缺失。');if(m.pageId==='har'&&(!Array.isArray(m.index.summary?.allHosts)||m.index.summary.allHosts.some(h=>typeof h!=='string')))throw Error('工作区HAR摘要无效。');for(const row of rows)if(!row||!Number.isSafeInteger(row.id)||(m.pageId==='har'&&(typeof row.url!=='string'||typeof row.host!=='string'||!Number.isFinite(row.status)))||(m.pageId==='asn1'&&['depth','offset','length','headerLength','childCount'].some(k=>!Number.isSafeInteger(row[k])||row[k]<0)))throw Error('工作区导航条目无效。');}if(m.expanded&&(!(m.expanded instanceof Set)||[...m.expanded].some(id=>!Number.isSafeInteger(id))))throw Error('工作区展开节点无效。');if(m.selectedEntry&&(!(m.selectedEntry.blob instanceof Blob)||!Number.isFinite(m.selectedEntry.bytes)||(m.selectedEntry.previewOnly?typeof m.selectedEntry.preview!=='string':!m.selectedEntry.entry||typeof m.selectedEntry.entry!=='object')))throw Error('工作区HAR正文附件无效。');}
    },
    restore(data,{restoredAt}={}) { for(const id of [...models.keys()])clear(id);for(const saved of data.models){sequence=Math.max(sequence,saved.id);models.set(saved.pageId,{...saved,controller:new AbortController(),panel:null,virtual:null,detailController:null,detailSession:null,filterGeneration:0,selectedBlob:null,historical:true,restoredAt});} },
    afterRender() { afterRender(wp.activePage()); }
  });
})();
