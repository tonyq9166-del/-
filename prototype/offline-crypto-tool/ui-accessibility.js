/* Keyboard/semantic enhancement shared by the desktop and Web shells. */
(() => {
  let compactLayout = innerWidth <= 760;
  if (compactLayout) document.getElementById("app").classList.add("sidebar-collapsed");
  window.addEventListener("resize", () => {
    const nextCompact = innerWidth <= 760;
    if (nextCompact && !compactLayout) document.getElementById("app").classList.add("sidebar-collapsed");
    compactLayout = nextCompact;
  });
  let activeDialog = null;
  let lastTrigger = null;
  const dialogReturns = new WeakMap();
  const dialogInitialReturns = new WeakMap();
  const closeSelector = "[data-esign-detail-close], [data-tls-detail-close], [data-ipsec-detail-close], [data-tcp-detail-close], [data-ukey-detail-close], [data-cert-export-cancel]";
  const visible = element => element instanceof HTMLElement && element.getClientRects().length > 0 &&
    !element.closest('[hidden], [inert]') && !['hidden', 'collapse'].includes(getComputedStyle(element).visibility);
  const focusables = dialog => [...dialog.querySelectorAll('button, input, select, textarea, a[href], summary, [tabindex], [contenteditable="true"]')]
    .filter(element => visible(element) && !element.matches(':disabled') && element.tabIndex >= 0);
  const topDialog = () => [...document.querySelectorAll('[role="dialog"][aria-modal="true"]')].filter(visible).at(-1);
  const wpDialog = dialog => Boolean(dialog?.closest('.wp-dialog-overlay'));
  function focusRecord(element) {
    const attribute = [...(element?.attributes || [])].find(item => /^data-(?:.*-detail-open|session-walkthrough|wp-search|wp-favourites|wp-tray|wp-page-help|tab|action|run)$/.test(item.name));
    return { target: element, selector: element?.id ? `#${CSS.escape(element.id)}` : attribute ? `[${attribute.name}="${CSS.escape(attribute.value)}"]` : null };
  }
  function restoreFocus(record, remaining) {
    const target = record?.target?.isConnected ? record.target : record?.selector && document.querySelector(record.selector);
    if (visible(target) && (!remaining || remaining.contains(target))) target.focus({ preventScroll: true });
    else if (remaining && !remaining.contains(document.activeElement)) (focusables(remaining)[0] || remaining).focus({ preventScroll: true });
    else if (!remaining && (document.activeElement === document.body || !visible(document.activeElement))) document.querySelector('[role="tab"].active')?.focus({ preventScroll: true });
  }
  function rememberTarget(target) {
    const control = target?.closest?.('button, a[href], summary, input, select, textarea, [tabindex]');
    if (!control || control.matches(closeSelector) || control.hasAttribute('data-wp-close')) return;
    lastTrigger = focusRecord(control);
  }
  document.addEventListener("pointerdown", event => rememberTarget(event.target), true);
  document.addEventListener("focusin", event => {
    const dialog = event.target.closest?.('[role="dialog"][aria-modal="true"]');
    // Some body dialogs focus their input synchronously, before the observer
    // sees their insertion. Retain the focus origin before it is lost.
    if (dialog && !wpDialog(dialog) && !dialogReturns.has(dialog) && !dialogInitialReturns.has(dialog) &&
        event.relatedTarget instanceof HTMLElement && !dialog.contains(event.relatedTarget)) {
      dialogInitialReturns.set(dialog, focusRecord(event.relatedTarget));
    }
  }, true);
  document.addEventListener("keydown", event => {
    if (event.isComposing || event.keyCode === 229 || event.defaultPrevented) return;
    if (event.key === "Enter" || event.key === " ") rememberTarget(event.target);
    const dialog = topDialog();
    if (dialog) {
      // The WP container owns its own lifecycle and trap, including standalone
      // hosts that do not load this file. Never steal its requested initial focus.
      if (wpDialog(dialog)) return;
      if (event.key === "Escape") {
        const close = dialog.querySelector(closeSelector);
        if (close) { event.preventDefault(); event.stopPropagation(); close.click(); }
      } else if (event.key === "Tab") {
        const elements = focusables(dialog);
        const index = elements.indexOf(document.activeElement);
        if (!elements.length) { event.preventDefault(); dialog.focus(); }
        else if (event.shiftKey && index <= 0) { event.preventDefault(); elements.at(-1).focus(); }
        else if (!event.shiftKey && (index < 0 || index === elements.length - 1)) { event.preventDefault(); elements[0].focus(); }
      }
      return;
    }
    const tab = event.target.closest?.('[role="tab"][data-tab]');
    if (tab && ["ArrowLeft", "ArrowRight", "Home", "End", "Delete"].includes(event.key)) {
      event.preventDefault();
      const options = [...document.querySelectorAll('[role="tab"][data-tab]')];
      if (event.key === "Delete") { tab.closest(".tab-shell")?.querySelector("[data-close]")?.click(); document.querySelector('[role="tab"].active')?.focus(); return; }
      const index = options.indexOf(tab);
      const next = event.key === "Home" ? 0 : event.key === "End" ? options.length - 1 : (index + (event.key === "ArrowRight" ? 1 : -1) + options.length) % options.length;
      const id = options[next].dataset.tab;
      options[next].click();
      document.querySelector(`[role="tab"][data-tab="${CSS.escape(id)}"]`)?.focus();
    }
  });
  document.addEventListener('click', event => {
    const target = event.target;
    if (!(target instanceof Element) || !target.matches('.tls-detail-dialog-backdrop, .esign-detail-dialog-backdrop, .cert-export-dialog-backdrop')) return;
    const dialog = topDialog();
    if (!dialog || wpDialog(dialog) || !target.contains(dialog)) return;
    const close = dialog.querySelector(closeSelector);
    if (close) { event.preventDefault(); event.stopPropagation(); close.click(); }
  }, true);
  function enhanceDialog() {
    const dialog = topDialog();
    if (dialog === activeDialog) return;
    const previous = activeDialog;
    activeDialog = dialog;
    if (!dialog) {
      if (previous && !wpDialog(previous)) restoreFocus(dialogReturns.get(previous), null);
      return;
    }
    if (wpDialog(dialog)) {
      if (previous && !previous.isConnected && !wpDialog(previous)) restoreFocus(dialogReturns.get(previous), dialog);
      return;
    }
    if (dialogReturns.has(dialog)) {
      if (previous && !previous.isConnected && !wpDialog(previous)) restoreFocus(dialogReturns.get(previous), dialog);
      return;
    }
    // renderContent can replace an open detail without closing it. Preserve
    // the original opener through that replacement instead of a removed child.
    const replaced = previous && !previous.isConnected && !wpDialog(previous) && previous.className === dialog.className;
    dialogReturns.set(dialog, replaced ? dialogReturns.get(previous) : dialogInitialReturns.get(dialog) || lastTrigger || focusRecord(document.activeElement));
    lastTrigger = null;
    dialog.tabIndex = -1;
    if (!dialog.contains(document.activeElement)) (focusables(dialog)[0] || dialog).focus({ preventScroll: true });
  }
  function enhance() {
    document.querySelectorAll(".tool-option, .algorithm-row").forEach((option, index) => {
      const label = option.querySelector(":scope > span");
      if (!label) return;
      label.id = `option-label-${index}`;
      option.querySelectorAll("select").forEach(select => select.setAttribute("aria-labelledby", label.id));
      option.querySelectorAll(".segmented").forEach(group => { group.setAttribute("role", "group"); group.setAttribute("aria-labelledby", label.id); });
    });
    document.querySelectorAll(".segment, .mode-button").forEach(button => button.setAttribute("aria-pressed", String(button.classList.contains("active"))));
    document.querySelectorAll(".field").forEach(field => field.querySelectorAll("input, textarea, select").forEach(control => control.setAttribute("aria-invalid", String(Boolean(field.querySelector(".field-help.error"))))));
    document.querySelectorAll('[role="tab"][data-tab]').forEach(tab => { tab.setAttribute("aria-keyshortcuts", "ArrowLeft ArrowRight Home End Delete Shift+F10"); tab.title = `${tab.textContent.trim()} · 方向键切换，Delete 关闭，Shift+F10 打开菜单`; });
    enhanceDialog();
  }
  new MutationObserver(enhance).observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ["class", "hidden", "open"] });
  enhance();
})();
