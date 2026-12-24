/* Compatibility navigation API. Full tools live in the regular menu groups. */
(() => {
  'use strict';
  const layout = window.WorkspaceNavigationLayout, wp = window.WorkspaceProductivity;
  if (!layout || !wp || window.WorkspaceNavigationShortcuts) return;
  let generation = 0;
  const actions = {
    conversion: () => window.WorkspaceConversionRecoveryUi?.openConversion,
    builder: () => window.WorkspaceAsn1BuilderUi?.open,
    recovery: () => window.WorkspaceConversionRecoveryUi?.openRecovery,
  };
  function available(item) {
    return Boolean(window.OfflineCryptoPageRegistry?.page(item.pageId)) && typeof actions[item.action]?.() === 'function';
  }
  function showError(message) {
    let node = document.querySelector('[data-navigation-status]');
    if (!node) {
      node = document.createElement('p'); node.dataset.navigationStatus = '';
      node.setAttribute('role', 'status'); node.setAttribute('aria-live', 'polite');
      wp.activePage()?.prepend(node);
    }
    node.textContent = message;
  }
  function open(id) {
    const item = layout.shortcuts.find(value => value.id === id), token = ++generation;
    if (!item || !available(item)) { showError('该功能模块尚未加载完成，请重新打开页面。'); return false; }
    // Capture the originating page, and reject delayed opens after another click.
    wp.closeDialog(); wp.openProductPage(item.pageId);
    queueMicrotask(() => {
      if (token !== generation || wp.currentPageId() !== item.pageId) return;
      const launch = actions[item.action]();
      if (typeof launch !== 'function') { showError('功能模块未就绪。'); return; }
      try { launch(); } catch (error) { showError(error.message || '无法打开该功能。'); }
    });
    return true;
  }
  function mount() {
    document.querySelectorAll('[data-navigation-shortcuts]').forEach(node=>node.remove());
  }
  document.addEventListener('click', event => {
    const button = event.target.closest('[data-navigation-open]');
    if (!button || button.disabled) return;
    event.preventDefault(); event.stopPropagation(); open(button.dataset.navigationOpen);
  });
  window.addEventListener('pagehide', () => { generation++; });
  window.WorkspaceNavigationShortcuts = Object.freeze({ open, mount });
  mount();
})();
