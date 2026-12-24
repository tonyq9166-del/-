(() => {
  "use strict";
  const wp = window.WorkspaceProductivity;
  if (!wp) return;

  const pending = new Map();
  let sequence = 0;
  let worker = null;
  const maximumTimeoutMs = 30 * 60 * 1_000;

  function workerSupported() {
    return typeof Worker === "function" && typeof URL === "function";
  }

  function settle(id, outcome, value) {
    const entry = pending.get(id);
    if (!entry) return;
    pending.delete(id);
    clearTimeout(entry.timer);
    entry.signal?.removeEventListener("abort", entry.abortHandler);
    if (outcome === "resolve") entry.resolve(value);
    else entry.reject(value);
  }

  function stopWorker(reason) {
    if (worker) worker.terminate();
    worker = null;
    for (const id of [...pending.keys()]) {
      settle(id, "reject", new Error(reason || "后台任务线程已停止。"));
    }
  }

  function ensureWorker() {
    if (!workerSupported()) throw new Error("当前浏览器不支持 Web Worker，未启动后台任务。 ");
    if (worker) return worker;
    const url = new URL("./workers/workspace-worker.js?v=20261027-sharedresources1", (typeof document !== "undefined" && document.baseURI) || window.location.href);
    const instance = new Worker(url, { name: "offline-crypto-workspace" });
    worker = instance;
    instance.addEventListener("message", event => {
      if (worker !== instance) return;
      const message = event.data || {};
      const entry = pending.get(String(message.id || ""));
      if (!entry) return;
      if (message.type === "progress") {
        try { entry.onProgress?.(Math.max(0, Math.min(1, Number(message.progress) || 0))); }
        catch (error) {
          try { instance.postMessage({ type: "cancel", id: String(message.id) }); } catch {}
          settle(String(message.id), "reject", error);
        }
        return;
      }
      if (message.type === "result") {
        settle(String(message.id), "resolve", message.result);
        return;
      }
      if (message.type === "error") {
        const error = new Error(message.error?.message || "后台任务执行失败。");
        error.code = message.error?.code || "WORKER_TASK_ERROR";
        settle(String(message.id), "reject", error);
      }
    });
    instance.addEventListener("error", event => {
      if (worker === instance) stopWorker(event.message ? `后台任务线程异常：${event.message}` : "后台任务线程异常。 ");
    });
    instance.addEventListener("messageerror", () => {
      if (worker === instance) stopWorker("后台任务结果无法反序列化，未应用本次结果。");
    });
    return instance;
  }

  function startWorkerTask(task, payload, options = {}) {
    const id = `${Date.now()}-${++sequence}`;
    let cancel = () => {};
    const promise = new Promise((resolve, reject) => {
      if (options.signal?.aborted) { reject(new DOMException("后台任务已取消。", "AbortError")); return; }
      let activeWorker;
      try {
        activeWorker = ensureWorker();
      } catch (error) {
        reject(error);
        return;
      }
      const timeoutMs = Math.max(1_000, Math.min(Number(options.timeoutMs) || 45_000, maximumTimeoutMs));
      const abortHandler = () => {
        if (!pending.has(id)) return;
        try { activeWorker.postMessage({ type: "cancel", id }); } catch {}
        const error = new DOMException("后台任务已取消。", "AbortError");
        settle(id, "reject", error);
      };
      const timer = setTimeout(() => {
        try { activeWorker.postMessage({ type: "cancel", id }); } catch {}
        const error = new Error("后台任务超时，未应用本次结果。");
        error.code = "TIMEOUT";
        settle(id, "reject", error);
      }, timeoutMs);
      pending.set(id, {
        resolve,
        reject,
        timer,
        signal: options.signal,
        abortHandler,
        onProgress: typeof options.onProgress === "function" ? options.onProgress : null,
      });
      if (options.signal?.aborted) {
        abortHandler();
        return;
      }
      options.signal?.addEventListener("abort", abortHandler, { once: true });
      cancel = abortHandler;
      try {
        activeWorker.postMessage({ type: "run", id, task, payload });
      } catch (error) {
        settle(id, "reject", error);
      }
    });
    return { id, promise, cancel };
  }

  function runWorkerTask(task, payload, options) {
    return startWorkerTask(task, payload, options).promise;
  }

  Object.assign(wp, { workerSupported, startWorkerTask, runWorkerTask, stopWorker, maximumWorkerTimeoutMs: maximumTimeoutMs });
  window.addEventListener("pagehide", () => stopWorker("页面已关闭。"));
})();
