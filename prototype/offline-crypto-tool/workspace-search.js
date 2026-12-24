(() => {
  "use strict";
  const wp = window.WorkspaceProductivity;
  if (!wp) return;
  let selectedIndex = 0;

  function toggleFavourite(id) {
    if (wp.state.favourites.has(id)) wp.state.favourites.delete(id);
    else wp.state.favourites.add(id);
    wp.saveFavourites();
    wp.renderToolbar();
  }

  function resultMarkup(records) {
    if (!records.length) return '<p class="wp-empty">没有找到匹配功能。</p>';
    return records.map((page, index) => `<div id="wp-search-result-${index}" class="wp-search-item${index === selectedIndex ? " is-selected" : ""}" data-wp-search-row="${wp.escapeHtml(page.id)}" role="option" aria-selected="${index === selectedIndex}"><button type="button" class="wp-search-open" data-wp-open-page="${wp.escapeHtml(page.id)}"><strong>${wp.escapeHtml(page.title)}</strong><span>${wp.escapeHtml(page.group)} · ${wp.escapeHtml(page.summary)}</span></button><button type="button" class="wp-star" data-wp-toggle-favourite="${wp.escapeHtml(page.id)}" aria-label="${wp.state.favourites.has(page.id) ? "取消收藏" : "收藏"}${wp.escapeHtml(page.title)}" aria-pressed="${wp.state.favourites.has(page.id)}">${wp.state.favourites.has(page.id) ? "★" : "☆"}</button></div>`).join("");
  }

  function openSearch(initialQuery = "") {
    selectedIndex = 0;
    const body = document.createElement("div");
    body.className = 'wp-search-body';
    body.innerHTML = `<div class="wp-search-controls"><label class="wp-search-label" for="wp-function-search">搜索功能名称、菜单或用途</label><input id="wp-function-search" class="wp-search-input" type="search" role="combobox" aria-autocomplete="list" aria-controls="wp-function-results" aria-expanded="true" autocomplete="off" placeholder="例如：SM2、证书、HAR、编码转换"></div><div id="wp-function-results" class="wp-search-results" role="listbox" aria-label="功能搜索结果"></div><p class="wp-keyboard-help wp-search-footer">↑↓ 选择 · Enter 打开 · Esc 关闭 · 星标仅保存页面编号</p>`;
    const dialog = wp.createDialog({ title: "搜索功能", description: `直接打开 ${wp.pageRecords().length} 个功能页，不改变页面数据。`, body, className: "wp-search-dialog", initialFocus: overlay => overlay.querySelector("#wp-function-search") });
    const input = dialog.querySelector("#wp-function-search");
    const results = dialog.querySelector(".wp-search-results");

    const refresh = () => {
      const records = wp.searchPages(input.value, wp.pageRecords()).slice(0, 40);
      selectedIndex = Math.max(0, Math.min(selectedIndex, Math.max(0, records.length - 1)));
      results.dataset.ids = JSON.stringify(records.map(page => page.id));
      results.innerHTML = resultMarkup(records);
      if (records.length) input.setAttribute('aria-activedescendant', `wp-search-result-${selectedIndex}`);
      else input.removeAttribute('aria-activedescendant');
    };
    input.value = initialQuery;
    input.addEventListener("input", () => { selectedIndex = 0; refresh(); });
    input.addEventListener("keydown", event => {
      // IME confirmation/candidate keys belong to composing text, not routing.
      if (event.isComposing || event.keyCode === 229) return;
      const ids = JSON.parse(results.dataset.ids || "[]");
      if (event.key === "ArrowDown" || event.key === "ArrowUp") {
        event.preventDefault();
        selectedIndex = ids.length ? (selectedIndex + (event.key === "ArrowDown" ? 1 : -1) + ids.length) % ids.length : 0;
        refresh();
        const selected = results.querySelector('.is-selected');
        if (selected) {
          const row = selected.getBoundingClientRect(), bounds = results.getBoundingClientRect();
          // DOMRect uses screen pixels; scrollTop uses the list's CSS pixels.
          const scale = results.offsetHeight ? bounds.height / results.offsetHeight : 1;
          if (row.top < bounds.top) results.scrollTop -= (bounds.top - row.top) / scale;
          else if (row.bottom > bounds.bottom) results.scrollTop += (row.bottom - bounds.bottom) / scale;
        }
      } else if (event.key === "Enter" && ids[selectedIndex]) {
        event.preventDefault();
        const id = ids[selectedIndex];
        wp.closeDialog();
        wp.openProductPage(id);
      }
    });
    results.addEventListener("click", event => {
      const favourite = event.target.closest("[data-wp-toggle-favourite]");
      if (favourite) { toggleFavourite(favourite.dataset.wpToggleFavourite); refresh(); return; }
      const open = event.target.closest("[data-wp-open-page]");
      if (open) { wp.closeDialog(); wp.openProductPage(open.dataset.wpOpenPage); }
    });
    refresh();
  }

  function openFavourites() {
    const body = document.createElement("div");
    const records = wp.pageRecords().filter(page => wp.state.favourites.has(page.id));
    body.innerHTML = records.length
      ? `<div class="wp-favourite-list">${records.map(page => `<div class="wp-favourite-row"><button type="button" data-wp-open-page="${wp.escapeHtml(page.id)}"><strong>${wp.escapeHtml(page.title)}</strong><span>${wp.escapeHtml(page.group)}</span></button><button type="button" class="wp-star" data-wp-remove-favourite="${wp.escapeHtml(page.id)}" aria-label="取消收藏${wp.escapeHtml(page.title)}">★</button></div>`).join("")}</div>`
      : '<p class="wp-empty">还没有收藏功能。打开“搜索”后点击星标即可收藏。</p>';
    const dialog = wp.createDialog({ title: "收藏功能", description: "收藏保存在本机，下次打开可继续使用；不保存输入或结果。", body });
    dialog.addEventListener("click", event => {
      const remove = event.target.closest("[data-wp-remove-favourite]");
      if (remove) { toggleFavourite(remove.dataset.wpRemoveFavourite); wp.closeDialog(); openFavourites(); return; }
      const open = event.target.closest("[data-wp-open-page]");
      if (open) { wp.closeDialog(); wp.openProductPage(open.dataset.wpOpenPage); }
    });
  }

  document.addEventListener("click", event => {
    if (event.target.closest("[data-wp-search]")) openSearch();
    else if (event.target.closest("[data-wp-favourites]")) openFavourites();
  });
  document.addEventListener("keydown", event => {
    if (event.isComposing || event.keyCode === 229) return;
    if ((event.ctrlKey || event.metaKey) && event.key.toLocaleLowerCase("en-US") === "k") {
      event.preventDefault();
      openSearch();
    }
  });
  Object.assign(wp, { openSearch, openFavourites, toggleFavourite });
  wp.renderToolbar();
})();
