(() => {
  "use strict";
  const wp = window.WorkspaceProductivity;
  const digestCore = window.WorkspaceDigestCore;
  if (!wp || !digestCore) return;
  if (wp.integratedMode) return;

  const maximumFileBytes = 2 * 1024 * 1024 * 1024;
  let activeJob = null;
  const records = new WeakMap();
  const revisions = new WeakMap();

  function changed(panel, notify = true) {
    revisions.set(panel, (revisions.get(panel) || 0) + 1);
    if (notify) document.dispatchEvent(new CustomEvent("workspace:output-changed", { detail: { pageId: "hash-algo", fieldId: "fileDigest" } }));
  }

  function formatBytes(value) {
    const bytes = Number(value) || 0;
    if (bytes < 1024) return `${bytes} B`;
    const units = ["KiB", "MiB", "GiB"];
    let amount = bytes;
    let index = -1;
    do { amount /= 1024; index += 1; } while (amount >= 1024 && index < units.length - 1);
    return `${amount.toFixed(amount >= 10 ? 1 : 2)} ${units[index]}`;
  }

  function panelMarkup() {
    return `<details class="wp-file-hash-panel">
      <summary>文件摘要（后台分块） <span>本地处理</span></summary>
      <div class="wp-file-hash-body">
        <p class="wp-file-hash-help">文件只在当前浏览器的 Dedicated Worker 中分块读取，不上传服务端、不写入材料托盘；最大 2 GiB。</p>
        <div class="wp-file-hash-controls">
          <label>摘要算法<select data-wp-file-hash-algorithm>${digestCore.SUPPORTED_ALGORITHMS.map(algorithm => `<option value="${algorithm}"${algorithm === "SM3" ? " selected" : ""}>${algorithm}</option>`).join("")}</select></label>
          <label class="wp-file-hash-file">选择本地文件<input type="file" data-wp-file-hash-input></label>
        </div>
        <p class="wp-file-hash-meta" data-wp-file-hash-meta>尚未选择文件。</p>
        <div class="wp-file-hash-actions">
          <button type="button" data-wp-file-hash-start>计算文件摘要</button>
          <button type="button" data-wp-file-hash-cancel disabled hidden>取消</button>
          <button type="button" data-wp-file-hash-clear>清空结果（保留文件与算法）</button>
        </div>
        <div class="wp-file-hash-progress" hidden data-wp-file-hash-progress-wrap>
          <progress value="0" max="1" data-wp-file-hash-progress></progress>
          <span data-wp-file-hash-percent>0%</span>
        </div>
        <p class="wp-file-hash-status" data-wp-file-hash-status role="status" aria-live="polite">等待操作</p>
        <p class="wp-file-hash-meta" data-wp-file-hash-source role="status" hidden></p>
        <div class="field field-medium field-wide field-output wp-file-hash-result" data-field-id="fileDigest" data-required="false">
          <div class="field-label"><span>文件摘要</span></div>
          <div class="field-control-row">
            <div class="segmented" aria-label="摘要显示格式">
              <button class="segment active" data-wp-file-hash-format="hex" type="button">十六进制</button>
              <button class="segment" data-wp-file-hash-format="base64" type="button">Base64</button>
            </div>
            <div class="field-actions"><button class="small-button" data-wp-file-hash-copy type="button" disabled>复制</button></div>
          </div>
          <div class="field-shell"><textarea readonly spellcheck="false" aria-label="文件摘要结果"></textarea></div>
          <p class="field-help">摘要值可使用“暂存”带入其他工具；暂存后仍只保存在当前会话内存。</p>
        </div>
      </div>
    </details>`;
  }

  function elements(panel) {
    return {
      file: panel.querySelector("[data-wp-file-hash-input]"),
      algorithm: panel.querySelector("[data-wp-file-hash-algorithm]"),
      start: panel.querySelector("[data-wp-file-hash-start]"),
      cancel: panel.querySelector("[data-wp-file-hash-cancel]"),
      clear: panel.querySelector("[data-wp-file-hash-clear]"),
      meta: panel.querySelector("[data-wp-file-hash-meta]"),
      source: panel.querySelector("[data-wp-file-hash-source]"),
      copy: panel.querySelector("[data-wp-file-hash-copy]"),
      status: panel.querySelector("[data-wp-file-hash-status]"),
      progressWrap: panel.querySelector("[data-wp-file-hash-progress-wrap]"),
      progress: panel.querySelector("[data-wp-file-hash-progress]"),
      percent: panel.querySelector("[data-wp-file-hash-percent]"),
      result: panel.querySelector(".wp-file-hash-result textarea"),
    };
  }

  function setStatus(panel, state, message) {
    const { status } = elements(panel);
    status.dataset.state = state;
    status.textContent = message;
  }

  function resetResult(panel) {
    records.delete(panel);
    panel.dataset.digestHex = "";
    panel.dataset.digestBase64 = "";
    panel.dataset.digestStale = "false";
    const ui = elements(panel);
    ui.result.value = "";
    ui.source.textContent = "";
    ui.source.hidden = true;
    panel.querySelector(".wp-file-hash-result").dataset.digestFormat = "十六进制";
    panel.querySelectorAll("[data-wp-file-hash-format]").forEach(button => button.classList.toggle("active", button.dataset.wpFileHashFormat === "hex"));
    updateControls(panel);
    changed(panel);
  }

  function showDigest(panel, format) {
    const value = format === "base64" ? panel.dataset.digestBase64 : panel.dataset.digestHex;
    const field = panel.querySelector(".wp-file-hash-result");
    const result = field.querySelector("textarea");
    result.value = value || "";
    panel.querySelectorAll("[data-wp-file-hash-format]").forEach(button => button.classList.toggle("active", button.dataset.wpFileHashFormat === format));
    const segmentLabel = format === "base64" ? "Base64" : "十六进制";
    field.dataset.digestFormat = segmentLabel;
    changed(panel);
  }

  function updateControls(panel) {
    const ui = elements(panel), busy = activeJob?.panel === panel;
    ui.start.disabled = ui.file.disabled = ui.algorithm.disabled = Boolean(busy);
    ui.cancel.disabled = !busy;
    ui.cancel.hidden = !busy;
    ui.copy.disabled = Boolean(busy) || !records.has(panel);
  }

  function updateSource(panel) {
    const record = records.get(panel), ui = elements(panel);
    if (!record) return false;
    record.stale = record.file !== ui.file.files?.[0] || record.algorithm !== ui.algorithm.value;
    panel.dataset.digestStale = String(record.stale);
    ui.source.hidden = false;
    ui.source.dataset.state = record.stale ? "warning" : "success";
    ui.source.textContent = `${record.stale ? "文件或算法已变化，以下为历史摘要" : "当前文件摘要"} · 文件：${record.file.name || "未命名文件"} · 实际算法：${record.algorithm} · 计算时间：${record.analyzedAt}`;
    return record.stale;
  }

  function owns(job) {
    return activeJob === job && job.panel.isConnected;
  }

  function cancelActive(reason = "文件摘要已取消。") {
    if (!activeJob) return;
    const job = activeJob;
    activeJob = null;
    job.controller.abort();
    if (job.panel.isConnected) {
      changed(job.panel, false);
      updateControls(job.panel);
      setStatus(job.panel, "idle", reason);
    }
  }

  function updateFileMeta(panel) {
    const { file, meta } = elements(panel);
    const selected = file.files?.[0];
    if (!selected) { meta.textContent = "尚未选择文件。"; return; }
    meta.textContent = `${selected.name} · ${formatBytes(selected.size)} · ${selected.type || "未声明类型"}`;
  }

  async function startHash(panel) {
    const ui = elements(panel);
    const file = ui.file.files?.[0];
    if (!file) { setStatus(panel, "error", "请先选择本地文件。"); return; }
    if (file.size > maximumFileBytes) { setStatus(panel, "error", "文件超过 2 GiB 上限。"); return; }
    if (!wp.workerSupported?.()) { setStatus(panel, "error", "当前浏览器不支持 Web Worker，未在主线程执行大文件摘要。"); return; }
    cancelActive();
    const controller = new AbortController();
    const token = Symbol("file-hash");
    const algorithm = ui.algorithm.value;
    const job = { controller, token, panel, file, algorithm };
    activeJob = job;
    changed(panel, false);
    updateControls(panel);
    updateSource(panel);
    ui.progressWrap.hidden = false;
    ui.progress.value = 0;
    ui.percent.textContent = "0%";
    setStatus(panel, "working", `正在使用 ${algorithm} 分块计算摘要…`);
    try {
      const result = await wp.runWorkerTask("hashFile", { file, algorithm }, {
        signal: controller.signal,
        timeoutMs: 20 * 60 * 1_000,
        onProgress(progress) {
          if (!owns(job)) return;
          const value = Math.max(0, Math.min(1, Number(progress) || 0));
          ui.progress.value = value;
          ui.percent.textContent = `${Math.round(value * 100)}%`;
        },
      });
      if (!owns(job)) return;
      records.set(panel, { file, algorithm, analyzedAt: new Date().toISOString(), stale: false });
      panel.dataset.digestHex = result.digestHex;
      panel.dataset.digestBase64 = result.digestBase64;
      showDigest(panel, "hex");
      const stale = updateSource(panel);
      setStatus(panel, stale ? "warning" : "success", `${stale ? "材料已变化，以下为历史结果。" : ""}${algorithm} 完成：${formatBytes(result.fileSize)}，${result.chunks} 个分块，耗时 ${result.elapsedMs.toLocaleString("zh-CN")} ms。`);
      ui.progress.value = 1;
      ui.percent.textContent = "100%";
      wp.enhanceFields?.();
    } catch (error) {
      if (!owns(job)) return;
      const cancelled = error?.name === "AbortError" || error?.code === "ABORT_ERR";
      setStatus(panel, cancelled ? "idle" : "error", cancelled ? "文件摘要已取消。" : (error?.message || String(error)));
    } finally {
      if (activeJob === job) {
        activeJob = null;
        if (panel.isConnected) updateControls(panel);
      }
    }
  }

  function clearPanel(panel) {
    cancelActive();
    const ui = elements(panel);
    ui.progress.value = 0;
    ui.progressWrap.hidden = true;
    ui.percent.textContent = "0%";
    updateFileMeta(panel);
    resetResult(panel);
    setStatus(panel, "idle", "结果已清空，所选文件与摘要算法保留。");
  }

  function renderPanel() {
    const page = wp.activePage();
    if (!page || page.dataset.toolId !== "hash-algo" || page.querySelector(".wp-file-hash-panel")) return;
    const holder = document.createElement("div");
    holder.innerHTML = panelMarkup();
    const panel = holder.firstElementChild;
    const outputField = [...page.querySelectorAll(".field-output")].at(-1);
    const operation = page.querySelector(".operation-controls, .command-section");
    if (outputField) outputField.insertAdjacentElement("afterend", panel);
    else if (operation) operation.insertAdjacentElement("afterend", panel);
    else page.append(panel);
    try {
      const currentAlgorithm = typeof activeOption === "function" ? digestCore.normalizeAlgorithm(activeOption("algorithm")) : "";
      const algorithmSelect = panel.querySelector("[data-wp-file-hash-algorithm]");
      if (digestCore.SUPPORTED_ALGORITHMS.includes(currentAlgorithm)) algorithmSelect.value = currentAlgorithm;
    } catch {}
    wp.enhanceFields?.();
  }

  document.addEventListener("change", event => {
    const input = event.target.closest("[data-wp-file-hash-input],[data-wp-file-hash-algorithm]");
    if (input) {
      const panel = input.closest(".wp-file-hash-panel");
      if (activeJob?.panel === panel) cancelActive("文件或算法已变化，旧摘要任务已取消。");
      updateFileMeta(panel);
      const stale = updateSource(panel);
      changed(panel);
      const file = elements(panel).file.files?.[0];
      if (file?.size > maximumFileBytes) setStatus(panel, "error", "文件超过 2 GiB 上限，请选择较小文件；历史摘要仍保留。");
      else if (stale) setStatus(panel, "warning", "文件或算法已变化，下方历史摘要不适用于当前参数；可重新计算或复制历史结果。");
      else setStatus(panel, "idle", records.has(panel) ? "参数与已完成摘要一致，来源与计算时间见下方。" : file ? "文件与算法已选择，尚未计算摘要。" : "请先选择本地文件。");
    }
  });

  document.addEventListener("click", event => {
    const format = event.target.closest("[data-wp-file-hash-format]");
    if (format) {
      event.preventDefault();
      event.stopPropagation();
      showDigest(format.closest(".wp-file-hash-panel"), format.dataset.wpFileHashFormat);
      return;
    }
    const start = event.target.closest("[data-wp-file-hash-start]");
    if (start) { event.preventDefault(); if (!start.disabled) void startHash(start.closest(".wp-file-hash-panel")); return; }
    const cancel = event.target.closest("[data-wp-file-hash-cancel]");
    if (cancel) { event.preventDefault(); if (!cancel.disabled) cancelActive(); return; }
    const clear = event.target.closest("[data-wp-file-hash-clear]");
    if (clear) { event.preventDefault(); clearPanel(clear.closest(".wp-file-hash-panel")); return; }
    const copy = event.target.closest("[data-wp-file-hash-copy]");
    if (copy) {
      event.preventDefault();
      if (copy.disabled) return;
      const panel = copy.closest(".wp-file-hash-panel");
      const value = elements(panel).result.value;
      if (!value) { setStatus(panel, "error", "尚无可复制的文件摘要。"); return; }
      const record = records.get(panel), stale = updateSource(panel);
      if (stale && !window.confirm(`这是 ${record.file.name || "未命名文件"} 的 ${record.algorithm} 历史摘要，是否继续复制？`)) return;
      const revision = revisions.get(panel);
      const current = () => panel.isConnected && records.get(panel) === record && revisions.get(panel) === revision && !activeJob;
      Promise.resolve().then(() => {
        if (!current()) return false;
        if (!navigator.clipboard?.writeText) throw new Error("剪贴板不可用");
        return navigator.clipboard.writeText(value).then(() => true);
      }).then(written => { if (written && current()) setStatus(panel, stale ? "warning" : "success", stale ? "历史摘要已复制，文件与算法以结果来源为准。" : "文件摘要已复制。"); }, () => { if (current()) setStatus(panel, "error", "浏览器未允许写入剪贴板。可选择结果文本复制。"); });
    }
  }, true);

  const content = document.getElementById("content");
  if (content) new MutationObserver(() => {
    if (activeJob && !activeJob.panel.isConnected) cancelActive("页面已切换，文件摘要任务已取消。");
    queueMicrotask(renderPanel);
  }).observe(content, { childList: true, subtree: false });
  window.addEventListener("pagehide", () => cancelActive("页面已关闭。"), { once: true });
  renderPanel();
  Object.assign(wp, { renderFileHashPanel: renderPanel, maximumHashFileBytes: maximumFileBytes });
})();
