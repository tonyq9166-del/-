(() => {
  "use strict";
  if (window.WorkspaceOperationStatus) return;
  const bar = document.getElementById("workspaceOperationStatus");
  const messageNode = document.getElementById("workspaceOperationMessage");
  const labelNode = document.getElementById("workspaceOperationLabel");
  if (!bar || !messageNode || !labelNode) return;

  const labels = { idle: "状态", success: "完成", warn: "提醒", error: "失败", running: "处理中" };
  const maximumMessageLength = 2000;
  const currentPage = () => document.querySelector(".tool-page[data-tool-id]");
  const currentPageId = () => currentPage()?.dataset.toolId ||
    (typeof state !== "undefined" ? state.activePage : "") || "home";
  let pageId = currentPageId(), page = currentPage();
  const compactStates = new WeakMap();

  // Keep the original status node and full text authoritative. Folding is only
  // presentation: execution tracking, saved state and diagnostics still read it.
  function present(status, actionLabel = '') {
    if (!status || !status.closest('.operation-controls,.fo-operation-controls')) return;
    const text = status.textContent || '', type = status.dataset.state || status.dataset.statusTone;
    const previousState = compactStates.get(status);
    const wrapper = status.parentElement?.classList.contains('wp-operation-detail') ? status.parentElement : null;
    if (previousState?.text === text && previousState.type === type && (!previousState.folded || wrapper)) return;
    const parameterSummary = /^(?:SM[2349]|AES|RSA|ECDSA|SHA-|MD5|HMAC)[\w /-]*\s*·/.test(text);
    const folded = type === 'success' && (text.length > 72 || /[\r\n]/.test(text) || parameterSummary);
    if (!folded) {
      if (wrapper) { wrapper.before(status); wrapper.remove(); }
      compactStates.set(status, {text,type,folded:false}); return;
    }
    const firstLine = text.split(/[\r\n]/, 1)[0];
    const summaryText = !parameterSummary && firstLine.length <= 48 ? firstLine : actionLabel ? `${actionLabel}已完成` : '操作已完成，详见说明';
    const detail = wrapper || document.createElement('details');
    if (!wrapper) {
      detail.className = 'wp-operation-detail';
      const summary = document.createElement('summary'), headline = document.createElement('span'), affordance = document.createElement('span');
      headline.className = 'wp-operation-headline'; headline.dataset.statusTone = 'success'; headline.setAttribute('role','status');
      affordance.className = 'wp-operation-detail-label'; affordance.textContent = '详情';
      summary.append(headline,affordance); detail.append(summary); status.before(detail); detail.append(status);
    }
    detail.open = false;
    detail.querySelector('.wp-operation-headline').textContent = summaryText;
    compactStates.set(status,{text,type,folded:true});
  }

  function clear() {
    bar.hidden = true;
    messageNode.textContent = "";
    labelNode.textContent = "";
    delete bar.dataset.state;
    delete bar.dataset.pageId;
  }

  function show(type, message, sourcePageId = currentPageId()) {
    const activePageId = currentPageId();
    if (sourcePageId !== activePageId) return false;
    pageId = activePageId; page = currentPage();
    const text = String(message ?? "");
    if (!text.trim()) { clear(); return true; }
    const level = Object.prototype.hasOwnProperty.call(labels, type) ? type : "idle";
    const title = window.WorkspaceProductivity?.currentPageTitle?.() || activePageId;
    bar.dataset.state = level;
    bar.dataset.pageId = activePageId;
    labelNode.textContent = `${title} · ${labels[level]}`;
    messageNode.textContent = text.length <= maximumMessageLength ? text :
      `${text.slice(0, maximumMessageLength)}…（完整内容见当前页面）`;
    bar.hidden = false;
    return true;
  }

  // Compatibility adapter for the existing global UI contract. Preserve inline
  // feedback on old pages while giving extension pages a reliable status outlet.
  const previous = window.setOperationStatus;
  window.setOperationStatus = function (type, message) {
    const result = typeof previous === "function" ? previous.apply(this, arguments) : undefined;
    // Existing pages already have their own outlet. Only extension pages
    // without one need the workspace fallback; never announce twice.
    if (typeof previous === "function" && document.querySelector(".tool-page .operation-status")) clear();
    else show(type, message);
    const label = typeof activeOperation === 'undefined' ? '' : activeOperation?.label || '';
    present(document.querySelector('.tool-page .operation-controls .operation-status'),label);
    return result;
  };

  document.getElementById("workspaceOperationDismiss")?.addEventListener("click", clear);
  const content = document.getElementById("content");
  if (content) {
    new MutationObserver(() => {
      const nextPageId = currentPageId(), nextPage = currentPage();
      if (nextPageId !== pageId || nextPage !== page) {
        pageId = nextPageId; page = nextPage; clear();
      }
      for (const status of content.querySelectorAll('.operation-controls .operation-status,.fo-operation-controls [data-fo-status]')) present(status);
    }).observe(content, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ["data-tool-id","data-state","data-status-tone"] });
  }
  window.WorkspaceOperationStatus = Object.freeze({ show, clear });
})();
