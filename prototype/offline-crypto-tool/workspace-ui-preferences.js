(() => {
  "use strict";
  const prefix = "offlineCryptoTool.";
  const keys = new Set(["theme", "uiScale", "sidebarCollapsed", "expandedGroups", "favoritePages.v1"].map(key => prefix + key));
  const boot = window.__offlineCryptoToolDesktopPreferences;
  const desktop = Boolean(boot && window.chrome?.webview?.postMessage);
  const values = new Map(), pending = new Map();
  let sequence = 0;

  function valid(key, value) {
    if (!keys.has(key) || typeof value !== "string" || value.length > 12288) return false;
    if (key === prefix + "theme") return ["light", "dark-blue"].includes(value);
    if (key === prefix + "uiScale") { const scale = Number(value); return /^(?:0|1|2)(?:\.[0-9]{1,2})?$/.test(value) && scale >= 0.8 && scale <= 2 && Math.abs(scale * 20 - Math.round(scale * 20)) < 1e-8; }
    if (key === prefix + "sidebarCollapsed") return ["true", "false"].includes(value);
    try {
      const list = JSON.parse(value);
      return Array.isArray(list) && list.length <= 128 && list.every(item => typeof item === "string" && /^[a-z][a-z0-9-]{0,63}$/.test(item));
    } catch { return false; }
  }
  if (desktop) for (const [key, value] of Object.entries(boot)) if (valid(key, value)) values.set(key, value);

  function failed(message) {
    const text = `设置未能保存：${message || "请检查配置目录是否可写"}。`;
    window.dispatchEvent(new CustomEvent("workspace-preference-save-error", {detail: text}));
    if (typeof setOperationStatus === "function") setOperationStatus("warn", text);
  }
  function saveDesktop(key, value) {
    const id = `preferences-${Date.now()}-${++sequence}`;
    const timeout = setTimeout(() => { pending.delete(id); failed("桌面保存没有返回结果"); }, 5000);
    pending.set(id, timeout);
    try { window.chrome.webview.postMessage({type: "offline-crypto-tool.preferences.save.v1", id, values: {[key]: value}}); }
    catch (error) { clearTimeout(timeout); pending.delete(id); failed(error.message); }
  }
  if (desktop) window.chrome.webview.addEventListener("message", event => {
    const reply = event.data;
    if (reply?.type !== "offline-crypto-tool.preferences.saved.v1" || !pending.has(reply.replyTo)) return;
    clearTimeout(pending.get(reply.replyTo)); pending.delete(reply.replyTo);
    if (reply.ok !== true) failed(reply.message);
  });
  window.WorkspaceUiPreferences = Object.freeze({
    getItem(key) {
      if (!keys.has(key)) return null;
      if (values.has(key)) return values.get(key);
      let value = null;
      try { value = window.localStorage.getItem(key); } catch { /* Desktop file remains available. */ }
      if (!valid(key, value)) return null;
      values.set(key, value);
      if (desktop) saveDesktop(key, value);
      return value;
    },
    setItem(key, value) {
      value = String(value);
      if (!valid(key, value)) throw new Error("配置值无效，未保存。");
      values.set(key, value);
      let error;
      try { window.localStorage.setItem(key, value); } catch (caught) { error = caught; }
      if (desktop) saveDesktop(key, value);
      else if (error) failed(error.message);
    },
  });
})();
