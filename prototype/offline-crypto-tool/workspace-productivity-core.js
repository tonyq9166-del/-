(() => {
  "use strict";

  const textEncoder = new TextEncoder();
  const api = window.WorkspaceProductivity = window.WorkspaceProductivity || {};
  const state = api.state = api.state || {
    favourites: new Set(),
    tray: [],
    comparisons: new Map(),
    activeDialog: null,
    lastFocus: null,
  };

  const favouriteStorageKey = "offlineCryptoTool.favoritePages.v1";
  const maxTransferCharacters = 1_000_000;
  const maxTrayItems = 24;

  function safeJsonParse(value, fallback) {
    try { return JSON.parse(value); } catch { return fallback; }
  }

  function loadFavourites() {
    let stored = [];
    try { stored = safeJsonParse((window.WorkspaceUiPreferences || localStorage).getItem(favouriteStorageKey) || "[]", []); } catch {}
    const validIds = new Set(pageRecords().map(page => page.id));
    state.favourites = new Set(Array.isArray(stored) ? stored.filter(item => typeof item === "string" && validIds.has(item)) : []);
  }

  function saveFavourites() {
    try { (window.WorkspaceUiPreferences || localStorage).setItem(favouriteStorageKey, JSON.stringify([...state.favourites])); } catch {}
  }

  function pageRecords() {
    if (typeof pages === "undefined" || !(pages instanceof Map)) return [];
    return [...pages.values()]
      .filter(page => page && page.id !== "home" && !page.hidden)
      .map(page => ({
        id: String(page.id),
        title: String(page.title || page.id),
        group: String(page.group || "功能菜单"),
        summary: String(page.summary || ""),
        aliases: Array.isArray(page.aliases) ? page.aliases : [],
      }));
  }

  function normalizeSearch(value) {
    return String(value || "").trim().toLocaleLowerCase("zh-CN").replace(/\s+/g, " ");
  }

  function searchPages(query, records = pageRecords()) {
    const terms = normalizeSearch(query).split(" ").filter(Boolean);
    if (!terms.length) return records.slice().sort((a, b) => a.group.localeCompare(b.group, "zh-CN") || a.title.localeCompare(b.title, "zh-CN"));
    return records.map(page => {
      const title = normalizeSearch(page.title);
      const group = normalizeSearch(page.group);
      const summary = normalizeSearch(page.summary);
      const id = normalizeSearch(page.id);
      const aliases = (page.aliases || []).map(normalizeSearch);
      let score = 0;
      for (const term of terms) {
        if (title === term || id === term) score += 100;
        else if (title.startsWith(term)) score += 50;
        else if (title.includes(term)) score += 30;
        if (group.includes(term)) score += 12;
        if (summary.includes(term)) score += 6;
        if (id.includes(term)) score += 4;
        if (aliases.some(alias => alias === term)) score += 90;
        else if (aliases.some(alias => alias.includes(term))) score += 20;
      }
      return { page, score };
    }).filter(item => item.score > 0)
      .sort((a, b) => b.score - a.score || a.page.title.localeCompare(b.page.title, "zh-CN"))
      .map(item => item.page);
  }

  function decodeHex(value) {
    const normalized = String(value || "").replace(/^0x/i, "").replace(/[\s:_-]+/g, "");
    if (!normalized || normalized.length % 2 || !/^[0-9a-f]+$/i.test(normalized)) throw new Error("十六进制必须是完整字节，且只能包含 0-9、a-f。");
    const output = new Uint8Array(normalized.length / 2);
    for (let i = 0; i < output.length; i += 1) output[i] = Number.parseInt(normalized.slice(i * 2, i * 2 + 2), 16);
    return output;
  }

  function decodeBase64(value) {
    const compact = String(value || "").replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    if (!compact) throw new Error("Base64 预期值不能为空。");
    const padded = compact + "=".repeat((4 - compact.length % 4) % 4);
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(padded)) throw new Error("Base64 / Base64url 格式不正确。");
    let binary;
    try { binary = atob(padded); } catch { throw new Error("Base64 / Base64url 解码失败。"); }
    return Uint8Array.from(binary, char => char.charCodeAt(0));
  }

  function bytesFromText(value) {
    return textEncoder.encode(String(value ?? ""));
  }

  function firstByteDifference(left, right) {
    const common = Math.min(left.length, right.length);
    for (let index = 0; index < common; index += 1) if (left[index] !== right[index]) return index;
    return left.length === right.length ? -1 : common;
  }

  function compareValues(actual, expected, mode) {
    if (String(actual ?? "").length > 2_000_000 || String(expected ?? "").length > 2_000_000) {
      throw new Error("单次预期值比对最多处理 2,000,000 个字符。");
    }
    if (mode === "hex") {
      const left = decodeHex(actual), right = decodeHex(expected), firstDifference = firstByteDifference(left, right);
      return { equal: firstDifference < 0, unit: "字节", actualLength: left.length, expectedLength: right.length, firstDifference };
    }
    if (mode === "base64") {
      const left = decodeBase64(actual), right = decodeBase64(expected), firstDifference = firstByteDifference(left, right);
      return { equal: firstDifference < 0, unit: "字节", actualLength: left.length, expectedLength: right.length, firstDifference };
    }
    const normalize = mode === "text-space" ? value => String(value ?? "").replace(/\s+/g, "") : value => String(value ?? "");
    const left = normalize(actual), right = normalize(expected);
    let firstDifference = -1;
    const common = Math.min(left.length, right.length);
    for (let index = 0; index < common; index += 1) if (left[index] !== right[index]) { firstDifference = index; break; }
    if (firstDifference < 0 && left.length !== right.length) firstDifference = common;
    return { equal: firstDifference < 0, unit: "字符", actualLength: left.length, expectedLength: right.length, firstDifference };
  }

  function fieldControl(field) {
    return field?.querySelector("textarea, input:not([type=file]), select") || null;
  }

  function fieldLabel(field) {
    return field?.querySelector(".field-label span, .field-label")?.textContent?.trim() || field?.dataset.fieldId || "数据";
  }

  function encodingFieldFormat(format) {
    const name = String(format || '');
    if (/^(?:base16|hex|十六进制)$/i.test(name)) return '十六进制';
    if (/^base64url$/i.test(name)) return 'Base64url';
    if (/^base64$/i.test(name)) return 'Base64';
    if (/^(?:UTF-?8\s*字符串|字符串)$/i.test(name)) return '字符串';
    return name;
  }
  function fieldFormat(field) {
    const page = field?.closest?.('.tool-page'), pageId = page?.dataset.toolId;
    const fieldId = field?.dataset.fieldId;
    if (pageId === 'encoding' && ['input', 'result'].includes(fieldId)) {
      const selected = page.querySelector(`[data-option-id="${fieldId === 'input' ? 'sourceFormat' : 'targetFormat'}"] select`)?.value;
      const retained = fieldId === 'result' && typeof formStateFor === 'function' ? formStateFor('encoding').encodingOutputView : null;
      // A changed target selector must not relabel bytes already published in
      // an old result. The publication record survives ordinary tab rerenders.
      const format = retained && retained.value === fieldControl(field)?.value ? retained.format : selected;
      if (format) return encodingFieldFormat(format);
    }
    const contract = window.WorkspaceMaterialRouting?.fieldContract?.(pageId, fieldId);
    if (contract?.format) return contract.format;
    try { if (typeof getActiveSegment === "function") return getActiveSegment(field) || "字符串"; } catch {}
    return field?.querySelector(".segment.active")?.textContent?.trim() || "字符串";
  }

  function setFieldFormat(field, format) {
    if (!format) return;
    const page = field?.closest?.('.tool-page');
    if (page?.dataset.toolId === 'encoding' && field.dataset.fieldId === 'input') {
      const group = page.querySelector('[data-option-id="sourceFormat"]'), select = group?.querySelector('select');
      const option = [...(select?.options || [])].find(item => !item.disabled && encodingFieldFormat(item.value) === encodingFieldFormat(format));
      if (!select || select.disabled || !option) return;
      select.value = option.value;
      if (typeof rememberToolOptionState === 'function') rememberToolOptionState(group, 'encoding');
      return;
    }
    const supported = [...(field?.querySelectorAll(".segment") || [])].some(button => button.textContent.trim() === format);
    if (!supported) return;
    try { if (typeof setFieldSegmentActive === "function") setFieldSegmentActive(field, format); }
    catch { field.querySelectorAll(".segment").forEach(button => button.classList.toggle("active", button.textContent.trim() === format)); }
  }

  function activePage() {
    return document.querySelector(".tool-page[data-tool-id]");
  }

  function currentPageId() {
    return activePage()?.dataset.toolId || "";
  }

  function currentPageTitle() {
    const id = currentPageId();
    const record = pageRecords().find(page => page.id === id);
    return record?.title || activePage()?.querySelector("h1")?.textContent?.trim() || id || "当前页面";
  }

  function openProductPage(id) {
    if (typeof openPage === "function") openPage(id);
  }

  function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>'"]/g, char => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" })[char]);
  }

  function isSensitive(label, id, value) {
    const descriptor = `${label} ${id}`;
    if (/-----BEGIN (?:(?:ENCRYPTED|RSA|EC|DSA|OPENSSH) )?PRIVATE KEY-----/i.test(String(value || ""))) return true;
    if (/(公钥|public\s*key)/i.test(descriptor) && !/(私钥|private)/i.test(descriptor)) return false;
    return /(私钥|主私钥|密钥种子|共享秘密|口令|密码|对称密钥|会话密钥|secret|private|password|seed|\bkey\b)/i.test(descriptor);
  }

  // Legacy API name retained; material previews are never redacted.
  function maskedPreview(item) {
    const compact = item.value.replace(/\s+/g, " ").trim();
    return compact.length <= 120 ? compact : `${compact.slice(0, 72)} … ${compact.slice(-32)}`;
  }

  let dialogInertState = null;
  let dialogReturnSelector = null;
  const dialogVisible = element => {
    if (!(element instanceof HTMLElement) || element.getClientRects().length === 0 ||
      element.closest('[hidden], [inert]') || ['hidden', 'collapse'].includes(getComputedStyle(element).visibility)) return false;
    // Closed disclosures can retain layout boxes in Chromium. Only their first
    // direct summary is focusable; every ancestor must permit the element.
    for (let parent = element.parentElement; parent; parent = parent.parentElement) {
      if (parent.tagName === 'DETAILS' && !parent.open && !parent.querySelector(':scope > summary')?.contains(element)) return false;
    }
    return true;
  };
  function dialogFocusable(root) {
    return [...root.querySelectorAll('button, input, select, textarea, a[href], summary, [tabindex], [contenteditable="true"]')]
      .filter(element => dialogVisible(element) && !element.matches(':disabled') && element.tabIndex >= 0);
  }
  const topDialog = () => [...document.querySelectorAll('[role="dialog"][aria-modal="true"]')].filter(dialogVisible).at(-1);
  function focusSelector(element) {
    if (element?.id) return `#${CSS.escape(element.id)}`;
    const attribute = [...(element?.attributes || [])].find(item => /^data-(?:wp-search|wp-favourites|wp-tray|wp-page-help|tab|.*-detail-open|session-walkthrough|action|run)$/.test(item.name));
    return attribute ? `[${attribute.name}="${CSS.escape(attribute.value)}"]` : null;
  }

  function createDialog({ title, description = "", body, className = "", initialFocus }) {
    closeDialog();
    const overlay = document.createElement("div");
    overlay.className = `wp-dialog-overlay ${className}`.trim();
    overlay.innerHTML = `<section class="wp-dialog" role="dialog" aria-modal="true" aria-labelledby="wp-dialog-title"><header><div><h2 id="wp-dialog-title">${escapeHtml(title)}</h2>${description ? `<p>${escapeHtml(description)}</p>` : ""}</div><button type="button" class="wp-icon-button" data-wp-close aria-label="关闭">×</button></header><div class="wp-dialog-body"></div></section>`;
    overlay.querySelector(".wp-dialog-body").append(body);
    state.lastFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    dialogReturnSelector = focusSelector(state.lastFocus);
    state.activeDialog = overlay;
    document.body.append(overlay);
    const appRoot = document.getElementById("app");
    dialogInertState = appRoot ? { root: appRoot, previous: appRoot.inert } : null;
    if (appRoot) appRoot.inert = true;

    const dialog = overlay.querySelector('.wp-dialog');
    dialog.tabIndex = -1;
    const focusable = () => dialogFocusable(dialog);
    overlay.addEventListener("keydown", event => {
      if (state.activeDialog !== overlay || topDialog() !== dialog || event.isComposing || event.keyCode === 229 || event.defaultPrevented) return;
      if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); closeDialog(); return; }
      if (event.key !== "Tab") return;
      const items = focusable();
      if (!items.length) { event.preventDefault(); dialog.focus({ preventScroll: true }); return; }
      const first = items[0], last = items[items.length - 1];
      const index = items.indexOf(document.activeElement);
      if (event.shiftKey && index <= 0) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && (index < 0 || document.activeElement === last)) { event.preventDefault(); first.focus(); }
    });
    overlay.addEventListener("click", event => {
      if (state.activeDialog === overlay && topDialog() === dialog && (event.target === overlay || event.target.closest("[data-wp-close]"))) closeDialog();
    });
    queueMicrotask(() => {
      if (state.activeDialog !== overlay || !overlay.isConnected || topDialog() !== dialog) return;
      const preferred = initialFocus?.(overlay);
      const target = preferred && dialogVisible(preferred) ? preferred : focusable()[0] || dialog;
      target.focus({ preventScroll: true });
    });
    return overlay;
  }

  function closeDialog() {
    if (!state.activeDialog) return;
    state.activeDialog.remove();
    state.activeDialog = null;
    // Restore only the root owned by this dialog, not a newly mounted #app.
    const inertState = dialogInertState; dialogInertState = null;
    if (inertState) inertState.root.inert = inertState.previous;
    const focus = state.lastFocus?.isConnected ? state.lastFocus : dialogReturnSelector && document.querySelector(dialogReturnSelector);
    state.lastFocus = null;
    dialogReturnSelector = null;
    const remaining = topDialog();
    if (dialogVisible(focus) && (!remaining || remaining.contains(focus))) focus.focus({ preventScroll: true });
    else if (remaining && !remaining.contains(document.activeElement)) (dialogFocusable(remaining)[0] || remaining).focus({ preventScroll: true });
    else if (!remaining && (document.activeElement === document.body || !dialogVisible(document.activeElement))) document.querySelector('[role="tab"].active')?.focus({ preventScroll: true });
  }

  function ensureToolbar() {
    const topbar = document.querySelector(".topbar");
    if (!topbar) return null;
    let toolbar = topbar.querySelector(".wp-toolbar");
    if (toolbar) return toolbar;
    toolbar = document.createElement("div");
    toolbar.className = "wp-toolbar";
    toolbar.setAttribute("aria-label", "效率工具");
    topbar.insertBefore(toolbar, document.getElementById("uiScaleButton") || topbar.lastElementChild);
    return toolbar;
  }

  function renderToolbar() {
    const toolbar = ensureToolbar();
    if (!toolbar) return;
    toolbar.innerHTML = `<button type="button" data-wp-search title="搜索功能（Ctrl/⌘+K）">搜索</button><button type="button" data-wp-favourites title="收藏的功能">收藏 <span>${state.favourites.size}</span></button><button type="button" data-wp-tray title="当前会话材料托盘">材料 <span>${state.tray.length}</span></button>`;
  }

  loadFavourites();
  globalThis.WorkspaceSessionRegistry?.register('productivity', {
    capture() { return {version:1,favourites:[...state.favourites],tray:state.tray.map(item=>({...item,material:item.material?globalThis.WorkspaceMaterialContext.serialize(item.material):null}))}; },
    validate(data) { if(data?.version!==1||!Array.isArray(data.favourites)||data.favourites.some(id=>typeof id!=='string')||!Array.isArray(data.tray)||data.tray.length>maxTrayItems)throw Error('工作区材料暂存数据无效。');const seen=new Set();for(const item of data.tray){if(!item||typeof item.id!=='string'||seen.has(item.id)||typeof item.value!=='string'||typeof item.format!=='string')throw Error('工作区暂存条目无效。');seen.add(item.id);if(item.material)globalThis.WorkspaceMaterialContext.validateSaved(item.material);} },
    restore(data) { closeDialog();state.pendingTransfer=null;for(const item of state.tray)if(item.material)globalThis.WorkspaceMaterialContext.release(item.material);state.favourites=new Set(data.favourites);state.tray=data.tray.map(item=>({...item,material:item.material?globalThis.WorkspaceMaterialContext.rehydrate(item.material):null}));saveFavourites(); },
    afterRender() { renderToolbar(); }
  });
  Object.assign(api, {
    favouriteStorageKey, maxTransferCharacters, maxTrayItems,
    searchPages, compareValues, decodeHex, decodeBase64, bytesFromText,
    pageRecords, fieldControl, fieldLabel, fieldFormat, setFieldFormat,
    activePage, currentPageId, currentPageTitle, openProductPage,
    escapeHtml, isSensitive, maskedPreview, createDialog, closeDialog,
    renderToolbar, saveFavourites,
  });
})();
