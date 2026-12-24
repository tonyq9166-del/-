/* Field-local feedback for the existing recipe editor. No global status wrapper,
 * algorithm replacement, result dashboard, or layout change on other tools. */
(() => {
  'use strict';
  if (typeof document === 'undefined' || !globalThis.WorkspaceRecipeCore) return;
  const core = globalThis.WorkspaceRecipeCore;
  const current = () => document.querySelector('.tool-page[data-tool-id="recipe-lab"]');
  const revisions = new WeakMap(), marks = new Map();
  const style = document.createElement('style');
  style.textContent = '.tool-page[data-tool-id="recipe-lab"] .wp-schema-error{grid-column:1/-1;min-width:0;max-height:4.8em;overflow:auto;overflow-wrap:anywhere;font-size:12px;line-height:1.6;margin:4px 0}.tool-page[data-tool-id="recipe-lab"] .wp-recipe-row{min-width:0}.tool-page[data-tool-id="recipe-lab"] .operation-status{max-height:4.8em;overflow:auto;overflow-wrap:anywhere}';
  document.head.append(style);
  function clear(p) {
    for (const e of p?.querySelectorAll('.wp-schema-error') || []) e.remove();
    for (const [control, old] of marks) {
      if (!control.isConnected || p?.contains(control)) {
        for (const [name, value] of Object.entries(old)) {
          if (value === null) control.removeAttribute(name); else control.setAttribute(name, value);
        }
        marks.delete(control);
      }
    }
  }
  function show(error, p, importing = false) {
    if (!p || p !== current()) return;
    clear(p);
    const row = !importing && Number.isInteger(error.stepIndex) ? p.querySelector(`[data-recipe-row="${error.stepIndex}"]`) : null;
    const control = row?.querySelector('[data-recipe-arg]:not([disabled])') || row?.querySelector('[data-recipe-op]') ||
      (importing ? p.querySelector('[data-recipe-import]') : p.querySelector('[data-field-id="input"] textarea'));
    const anchor = row || (importing ? p.querySelector('.wp-recipe-tools') : p.querySelector('[data-field-id="input"]'));
    if (!anchor) return;
    const message = document.createElement('p'); message.className = 'wp-schema-error'; message.id = 'recipe-schema-error'; message.setAttribute('role', 'alert');
    message.textContent = String(error.message || error); anchor.append(message);
    if (control) {
      const old = { 'aria-invalid': control.getAttribute('aria-invalid'), 'aria-describedby': control.getAttribute('aria-describedby') }; marks.set(control, old);
      control.setAttribute('aria-invalid', 'true'); control.setAttribute('aria-describedby', [old['aria-describedby'], message.id].filter(Boolean).join(' '));
    }
  }
  const sync = (name, args, importing) => {
    const p = current(); clear(p);
    try { return core[name](...args); } catch (e) { show(e, p, importing); throw e; }
  };
  globalThis.WorkspaceRecipeCore = Object.freeze({ ...core,
    recipe(...args) { return sync('recipe', args, typeof args[0] === 'string'); },
    input(...args) { return sync('input', args, false); },
    async run(...args) {
      const p = current(), revision = p ? revisions.get(p) || 0 : 0; clear(p);
      try { return await core.run(...args); } catch (e) { if (!p || (revisions.get(p) || 0) === revision) show(e, p); throw e; }
    },
  });
  const changed = e => {
    const p = e.target.closest?.('.tool-page[data-tool-id="recipe-lab"]');
    if (!p) return;
    revisions.set(p, (revisions.get(p) || 0) + 1); clear(p);
  };
  document.addEventListener('input', changed);
  document.addEventListener('change', changed);
  document.addEventListener('click', e => { if (e.target.closest?.('[data-recipe-add],[data-recipe-remove],[data-recipe-move],[data-recipe-undo],[data-run="clear"]')) changed(e); });
})();
