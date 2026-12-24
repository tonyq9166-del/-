(() => {
  "use strict";
  const wp = window.WorkspaceProductivity;
  if (!wp) return;

  // Menu headings, aliases and home tasks share one versioned navigation model.
  const taskGroups = window.WorkspaceNavigationLayout?.tasks || Object.freeze([]);

  function pageMap() {
    return new Map(wp.pageRecords().map(page => [page.id, page]));
  }

  function taskButton(page) {
    return `<button type="button" data-wp-task-open="${wp.escapeHtml(page.id)}"><strong>${wp.escapeHtml(page.title)}</strong><span>${wp.escapeHtml(page.summary)}</span></button>`;
  }

  function launcherMarkup() {
    const records = pageMap();
    const groups = taskGroups.map(group => {
      const pageButtons = group.pages.map(id => records.get(id)).filter(Boolean).map(taskButton).join("");
      return `<article class="wp-task-card"><header><h3>${wp.escapeHtml(group.title)}</h3><p>${wp.escapeHtml(group.description)}</p></header><div class="wp-task-links">${pageButtons}</div></article>`;
    }).join("");
    const favourites = wp.pageRecords().filter(page => wp.state.favourites.has(page.id)).slice(0, 8);
    const favouriteMarkup = favourites.length
      ? `<div class="wp-home-favourites"><strong>我的收藏</strong><div>${favourites.map(page => `<button type="button" data-wp-task-open="${wp.escapeHtml(page.id)}">${wp.escapeHtml(page.title)}</button>`).join("")}</div></div>`
      : "";
    return `<section class="wp-task-launcher" aria-labelledby="wp-task-launcher-title"><header class="wp-task-launcher-head"><div><h2 id="wp-task-launcher-title">按任务开始</h2><p>选择要完成的工作，或从按功能模块整理的两级菜单进入工具。</p></div><div class="wp-task-launcher-actions"><button type="button" data-wp-home-search>搜索全部功能</button><button type="button" data-wp-home-tray>打开材料托盘</button></div></header>${favouriteMarkup}<div class="wp-task-grid">${groups}</div></section>`;
  }

  function homeIsActive() {
    if (wp.currentPageId() === "home") return true;
    const selectedHomeTab = document.querySelector('#tabs [data-tab="home"][aria-selected="true"], #tabs .active[data-tab="home"], #tabs [data-tab="home"].selected');
    return Boolean(selectedHomeTab) || (!wp.activePage() && Boolean(document.querySelector("#content .home-grid, #content .home-layout, #content .home-page")));
  }

  function renderLauncher() {
    if (!homeIsActive()) return;
    const content = document.getElementById("content");
    if (!content || content.querySelector(".wp-task-launcher")) return;
    const wrapper = document.createElement("div");
    wrapper.innerHTML = launcherMarkup();
    content.prepend(wrapper.firstElementChild);
  }

  document.addEventListener("click", event => {
    const open = event.target.closest("[data-wp-task-open]");
    if (open) {
      wp.openProductPage(open.dataset.wpTaskOpen);
      return;
    }
    if (event.target.closest("[data-wp-home-search]")) wp.openSearch?.();
    if (event.target.closest("[data-wp-home-tray]")) wp.openTray?.();
    if (event.target.closest("[data-wp-toggle-favourite], [data-wp-remove-favourite]")) {
      queueMicrotask(() => {
        document.querySelector(".wp-task-launcher")?.remove();
        renderLauncher();
      });
    }
  });

  const content = document.getElementById("content");
  if (content) new MutationObserver(() => queueMicrotask(renderLauncher)).observe(content, { childList: true, subtree: false });
  renderLauncher();
  Object.assign(wp, { taskGroups, renderTaskLauncher: renderLauncher, homeIsActive });
})();
