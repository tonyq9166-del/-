(() => {
  "use strict";

  // Navigation and generated inventories consume the same pure layout model.
  if (typeof menuGroups !== "undefined" && Array.isArray(menuGroups) && window.WorkspaceNavigationLayout) {
    const organized = window.WorkspaceNavigationLayout.organize(menuGroups);
    if (organized !== menuGroups) menuGroups.splice(0, menuGroups.length, ...organized);
    if (typeof pages !== "undefined" && pages instanceof Map) {
      for (const group of menuGroups) {
        for (const page of Array.isArray(group.children) ? group.children : [group]) {
          const previous = pages.get(page.id);
          pages.set(page.id, { ...previous, ...page, hidden: Boolean(group.hidden || page.hidden), group: Array.isArray(group.children) ? group.title : "独立功能" });
        }
      }
    }
  }

  function normalizePage(page, group, order, hidden = false) {
    return Object.freeze({
      id: String(page.id || ""),
      title: String(page.title || page.id || ""),
      group: String(group || "功能菜单"),
      summary: String(page.summary || ""),
      aliases: Object.freeze(Array.isArray(page.aliases) ? page.aliases.map(String) : []),
      hidden: Boolean(hidden || page.hidden),
      order,
    });
  }

  const groups = [];
  const registeredPages = [];
  if (typeof menuGroups !== "undefined" && Array.isArray(menuGroups)) {
    let order = 0;
    for (const group of menuGroups) {
      const groupTitle = String(group?.title || group?.id || "功能菜单");
      const children = Array.isArray(group?.children) ? group.children : null;
      const pageIds = [];
      if (children) {
        for (const child of children) {
          const page = normalizePage(child, groupTitle, order++, group?.hidden || child?.hidden);
          if (!page.id) continue;
          registeredPages.push(page);
          pageIds.push(page.id);
        }
      } else if (group?.id) {
        const page = normalizePage(group, "独立功能", order++, group?.hidden);
        registeredPages.push(page);
        pageIds.push(page.id);
      }
      groups.push(Object.freeze({
        id: String(group?.id || ""),
        title: groupTitle,
        pageIds: Object.freeze(pageIds),
        hidden: Boolean(group?.hidden),
      }));
    }
  }

  const unique = new Map();
  for (const page of registeredPages) {
    if (unique.has(page.id)) throw new Error(`页面编号重复：${page.id}`);
    unique.set(page.id, page);
  }

  const pagesList = Object.freeze([...unique.values()]);
  const visiblePages = Object.freeze(pagesList.filter(page => !page.hidden));
  const hiddenPages = Object.freeze(pagesList.filter(page => page.hidden));
  // A missing ID such as toString must not resolve through Object.prototype.
  // Explicitly registered extension IDs with those spellings still work.
  const byId = Object.freeze(Object.assign(Object.create(null), Object.fromEntries(pagesList.map(page => [page.id, page]))));

  function records(options = {}) {
    const source = options.includeHidden ? pagesList : visiblePages;
    return source.map(page => ({
      id: page.id,
      title: page.title,
      group: page.group,
      summary: page.summary,
      aliases: [...page.aliases],
      hidden: page.hidden,
      order: page.order,
    }));
  }

  function attachProductivity() {
    const productivity = window.WorkspaceProductivity;
    if (!productivity || typeof productivity !== "object") return false;
    productivity.pageRegistry = registry;
    productivity.pageRecords = options => records(options);
    return true;
  }

  const registry = Object.freeze({
    groups: Object.freeze(groups),
    pages: pagesList,
    visiblePages,
    hiddenPages,
    byId,
    visibleCount: visiblePages.length,
    hiddenCount: hiddenPages.length,
    page(id) { return byId[String(id || "")] || null; },
    records,
    attachProductivity,
  });

  window.OfflineCryptoPageRegistry = registry;
  if (!attachProductivity()) {
    window.addEventListener("DOMContentLoaded", attachProductivity, { once: true });
  }
  window.dispatchEvent(new CustomEvent("offline-crypto:page-registry-ready", {
    detail: Object.freeze({ visibleCount: registry.visibleCount, hiddenCount: registry.hiddenCount }),
  }));
  // The original app owns the sidebar/tab renderers and their click handlers.
  if (window.WorkspaceNavigationLayout) {
    if (typeof renderSidebar === "function") renderSidebar();
    if (typeof renderTabs === "function") renderTabs();
  }
})();
