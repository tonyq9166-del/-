(() => {
  "use strict";
  const wp = window.WorkspaceProductivity;
  if (!wp) return;
  let sequence = 0;
  function createVirtualList(container, options = {}) {
    if (!(container instanceof HTMLElement)) throw new TypeError("虚拟列表容器无效。");
    const rowHeight = Math.max(24, Number(options.rowHeight) || 44), overscan = Math.max(2, Math.min(30, Number(options.overscan) || 6));
    const tree = options.role === "tree" || container.hasAttribute("data-wp-asn1-list"), prefix = `wp-list-${++sequence}`;
    const spacer = document.createElement("div"); spacer.className = "wp-virtual-spacer"; spacer.setAttribute("role", "presentation");
    container.replaceChildren(spacer); container.tabIndex = 0; container.setAttribute("role", tree ? "tree" : "listbox");
    let items = [], active = -1, selectedKey = null, destroyed = false, frame = 0;
    const key = (item, index) => options.getKey?.(item) ?? item?.id ?? item?.key ?? index;
    function renderNow() {
      if (frame) cancelAnimationFrame(frame); frame = 0;
      if (destroyed) return;
      spacer.style.height = `${items.length * rowHeight}px`;
      const start = Math.max(0, Math.floor(container.scrollTop / rowHeight) - overscan), end = Math.min(items.length, start + Math.ceil(container.clientHeight / rowHeight) + overscan * 2);
      const fragment = document.createDocumentFragment();
      for (let index = start; index < end; index++) {
        const item = items[index], row = options.renderRow?.(item, index);
        if (!(row instanceof HTMLElement)) continue;
        row.classList.add("wp-virtual-row"); row.classList.toggle("is-active", index === active);
        row.id = `${prefix}-${index}`; row.style.top = `${index * rowHeight}px`; row.style.height = `${rowHeight}px`; row.dataset.virtualIndex = String(index);
        row.setAttribute("role", tree ? "treeitem" : "option");
        row.setAttribute("aria-selected", String(row.classList.contains("is-selected") || key(item, index) === selectedKey));
        if (tree) {
          row.setAttribute("aria-level", String(Math.max(1, (Number(item?.depth) || 0) + 1)));
          const toggle = row.querySelector("[data-wp-asn1-toggle]");
          if (toggle && !toggle.disabled) row.setAttribute("aria-expanded", String(toggle.textContent.trim() === "▾"));
        } else { row.setAttribute("aria-setsize", String(items.length)); row.setAttribute("aria-posinset", String(index + 1)); }
        row.querySelectorAll("button").forEach(button => { button.tabIndex = -1; }); fragment.append(row);
      }
      spacer.replaceChildren(fragment);
      if (!items.length) { const empty = document.createElement("div"); empty.className = "wp-virtual-empty"; empty.textContent = options.emptyText || "没有可显示的数据。"; spacer.replaceChildren(empty); spacer.style.height = "100%"; }
      if (container.querySelector(`#${prefix}-${active}`)) container.setAttribute("aria-activedescendant", `${prefix}-${active}`); else container.removeAttribute("aria-activedescendant");
    }
    function ensureVisible() {
      if (active < 0 || !container.clientHeight) return;
      const top = active * rowHeight;
      if (top < container.scrollTop) container.scrollTop = top;
      else if (top + rowHeight > container.scrollTop + container.clientHeight) container.scrollTop = Math.max(0, top + rowHeight - container.clientHeight);
    }
    function focusIndex(index) { if (!items.length || destroyed) return; active = Math.max(0, Math.min(items.length - 1, index)); ensureVisible(); renderNow(); }
    function schedule() { if (!frame && !destroyed) frame = requestAnimationFrame(renderNow); }
    function setItems(nextItems, preserveScroll = false) {
      if (destroyed) return;
      const oldKey = active >= 0 && items[active] !== undefined ? key(items[active], active) : null;
      items = Array.isArray(nextItems) ? nextItems : [];
      if (selectedKey != null && !items.some((item, index) => key(item, index) === selectedKey)) selectedKey = null;
      // Reset scroll AND focus together. Preserve mode retains the active key
      // and makes it visible rather than leaving a hidden keyboard target.
      active = preserveScroll && oldKey != null ? items.findIndex((item, index) => key(item, index) === oldKey) : -1;
      if (active < 0 && items.length) active = preserveScroll ? Math.min(items.length - 1, Math.floor(container.scrollTop / rowHeight)) : 0;
      spacer.style.height = `${items.length * rowHeight}px`;
      container.scrollTop = preserveScroll ? Math.min(container.scrollTop, Math.max(0, items.length * rowHeight - container.clientHeight)) : 0;
      if (preserveScroll) ensureVisible(); renderNow();
    }
    function onClick(event) {
      const row = event.target.closest("[data-virtual-index]"); if (!row || !event.composedPath().includes(container)) return;
      const index = Number(row.dataset.virtualIndex); if (index < 0 || index >= items.length) return;
      active = index; selectedKey = key(items[index], index); container.focus({ preventScroll: true }); schedule();
    }
    function onKey(event) {
      if (event.altKey || event.ctrlKey || event.metaKey || !items.length) return;
      const page = Math.max(1, Math.floor(container.clientHeight / rowHeight));
      const targets = { ArrowDown: active + 1, ArrowUp: active - 1, Home: 0, End: items.length - 1, PageDown: active + page, PageUp: active - page };
      if (Object.hasOwn(targets, event.key)) { event.preventDefault(); focusIndex(targets[event.key]); return; }
      if (["Enter", " "].includes(event.key)) {
        event.preventDefault(); focusIndex(active); selectedKey = key(items[active], active);
        if (options.onSelect) options.onSelect(items[active], active); else container.querySelector(`#${prefix}-${active}`)?.click(); renderNow(); return;
      }
      if (!tree || !["ArrowLeft", "ArrowRight"].includes(event.key)) return;
      event.preventDefault(); focusIndex(active);
      const toggle = container.querySelector(`#${prefix}-${active} [data-wp-asn1-toggle]`), expanded = toggle?.textContent.trim() === "▾";
      if (toggle && !toggle.disabled && ((event.key === "ArrowRight" && !expanded) || (event.key === "ArrowLeft" && expanded))) toggle.click();
      else if (event.key === "ArrowRight" && expanded && active + 1 < items.length && Number(items[active + 1]?.depth) > Number(items[active]?.depth)) focusIndex(active + 1);
      else if (event.key === "ArrowLeft") { const depth = Number(items[active]?.depth) || 0; for (let index = active - 1; index >= 0; index--) if (Number(items[index]?.depth) < depth) { focusIndex(index); break; } }
      container.focus({ preventScroll: true });
    }
    container.addEventListener("scroll", schedule, { passive: true }); container.addEventListener("click", onClick); container.addEventListener("keydown", onKey);
    const resizeObserver = typeof ResizeObserver === "function" ? new ResizeObserver(schedule) : null; resizeObserver?.observe(container);
    function getViewState() {
      return Object.freeze({ scrollTop: container.scrollTop, activeKey: active >= 0 && items[active] !== undefined ? key(items[active], active) : null, selectedKey });
    }
    function restoreViewState(saved) {
      if (destroyed || !saved || !items.length) return;
      const found = items.findIndex((item, index) => key(item, index) === saved.activeKey);
      active = found >= 0 ? found : 0;
      selectedKey = items.some((item, index) => key(item, index) === saved.selectedKey) ? saved.selectedKey : null;
      const scroll = Number(saved.scrollTop);
      container.scrollTop = Math.max(0, Math.min(Number.isFinite(scroll) ? scroll : 0, Math.max(0, items.length * rowHeight - container.clientHeight)));
      ensureVisible(); renderNow();
    }
    function destroy() { destroyed = true; if (frame) cancelAnimationFrame(frame); resizeObserver?.disconnect(); container.removeEventListener("scroll", schedule); container.removeEventListener("click", onClick); container.removeEventListener("keydown", onKey); container.removeAttribute("aria-activedescendant"); container.replaceChildren(); items = []; }
    renderNow(); return Object.freeze({ setItems, refresh: renderNow, destroy, getItems: () => items.slice(), rowHeight, focusIndex, getViewState, restoreViewState });
  }
  Object.assign(wp, { createVirtualList });
})();
