(() => {
  "use strict";
  const wp = window.WorkspaceProductivity;
  if (!wp) return;
  // Versions are per component. HTML, worker URL and importScripts must agree.
  const versions = Object.freeze({
    "sm2-digested-data-worker.js": "20261024-software1",
    "ppk-argon2-worker.js": "20260914-ppk1",
    "random-full-worker.js": "20261024-remaining1",
    "random-screening-worker.js": "20260912-accuracy1",
    "asn1-index-worker.js": "20260918-asn1depth1",
    "har-parse-worker.js": "20261027-har-bounds1",
    "har-index-worker.js": "20261027-har-bounds1",
    "packet-index-worker.js": "20261027-sharedresources1"
  });
  const maximumTimeoutMs = 30 * 60 * 1000;
  const maximumGB2026TimeoutMs = 72 * 60 * 60 * 1000;
  function abortError() { const error = new Error("后台任务已取消。"); error.name = "AbortError"; error.code = "ABORT_ERR"; return error; }
  function workerFailure(error, workerName, task, code = "WORKER_TASK_ERROR", context = null) {
    const detail = error || {};
    const result = error instanceof Error ? error : new Error(detail.message || "后台任务执行失败。");
    result.code ||= detail.code || code;
    result.workerName = workerName; result.workerTask = String(task || "");
    result.workerStack = detail.workerStack || detail.stack || "";
    result.fileName ||= detail.filename || workerName;
    window.WorkspaceDiagnostics?.error(result, context, {
      file: result.fileName, line: detail.lineno, column: detail.colno
    });
    return result;
  }
  function runHeavyWorkerTask(workerName, task, payload, options = {}) {
    const name = String(workerName || "").trim();
    const diagnosticContext = window.WorkspaceDiagnostics?.current();
    if (!Object.hasOwn(versions, name)) throw new Error(`不允许的后台任务线程：${name || "未指定"}`);
    if (typeof Worker !== "function" || typeof URL !== "function") return Promise.reject(workerFailure({ message: "当前浏览器不支持Web Worker，未在主线程执行大数据任务。" }, name, task, "WORKER_UNAVAILABLE", diagnosticContext));
    if (options.signal?.aborted) return Promise.reject(abortError());
    const maximum = name === "random-full-worker.js" && task === "analyzeGB2026" ? maximumGB2026TimeoutMs : maximumTimeoutMs;
    const timeoutMs = Math.max(1000, Math.min(Number(options.timeoutMs) || 120000, maximum));
    let worker;
    try { worker = new Worker(new URL(`./workers/${name}?v=${versions[name]}`, (typeof document !== "undefined" && document.baseURI) || window.location.href), { name: `offline-crypto-${name.replace(/\.js$/, "")}` }); }
    catch (error) { return Promise.reject(workerFailure(error, name, task, "WORKER_START_FAILED", diagnosticContext)); }
    const id = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
    return new Promise((resolve, reject) => {
      let settled = false;
      const finish = (error, result) => {
        if (settled) return;
        settled = true; clearTimeout(timer); options.signal?.removeEventListener("abort", abort); worker.terminate();
        if (error) reject(workerFailure(error, name, task, "WORKER_TASK_ERROR", diagnosticContext)); else resolve(result);
      };
      const abort = () => finish(abortError());
      const timer = setTimeout(() => { const error = new Error("后台任务超时，未应用本次结果。"); error.code = "TIMEOUT"; finish(error); }, timeoutMs);
      worker.addEventListener("message", event => {
        const message = event.data || {};
        if (settled || String(message.id || "") !== id) return;
        if (message.type === "progress") { try { options.onProgress?.(Math.max(0, Math.min(1, Number(message.progress) || 0)), message.detail || null); } catch (error) { finish(error); } return; }
        if (message.type === "result") finish(null, message.result);
        else if (message.type === "error") { const error = new Error(message.error?.message || "后台任务执行失败。"); error.code = message.error?.code || "WORKER_TASK_ERROR"; error.workerStack = message.error?.stack || ""; finish(error); }
      });
      worker.addEventListener("error", event => finish(workerFailure(event, name, task, "WORKER_RUNTIME_ERROR", diagnosticContext)));
      worker.addEventListener("messageerror", () => finish(workerFailure({ message: "后台任务结果无法反序列化。" }, name, task, "WORKER_MESSAGE_ERROR", diagnosticContext)));
      options.signal?.addEventListener("abort", abort, { once: true });
      if (options.signal?.aborted) { abort(); return; }
      try { worker.postMessage({ type: "run", id, task: String(task || ""), payload }, Array.isArray(options.transfer) ? options.transfer : []); }
      catch (error) { finish(error); }
    });
  }
  // A single sequential session for HAR navigation, not a general worker pool.
  // Success may retain bounded worker-local parsing data. Abort/error/timeout
  // terminates the worker immediately; idle or disposal releases it as well.
  function createSequentialWorkerSession(workerName, label, options = {}) {
    const requestedIdle = Number(options.idleTimeoutMs);
    const idleTimeoutMs = Number.isFinite(requestedIdle) ? Math.max(1000, Math.min(60000, requestedIdle)) : 60000;
    let worker = null, pending = null, idleTimer = null, closed = false, sequence = 0;
    const terminate = () => { clearTimeout(idleTimer); idleTimer = null; worker?.terminate(); worker = null; };
    function dispose() { closed = true; if (pending) pending.finish(abortError()); else terminate(); }
    function run(task, payload, taskOptions = {}) {
      const diagnosticContext = window.WorkspaceDiagnostics?.current();
      if (closed) return Promise.reject(abortError());
      if (taskOptions.signal?.aborted) return Promise.reject(abortError());
      if (pending) pending.finish(abortError());
      clearTimeout(idleTimer); idleTimer = null;
      if (typeof Worker !== "function" || typeof URL !== "function") return Promise.reject(workerFailure({ message: "当前浏览器不支持Web Worker，未改用主线程解析大文件。" }, workerName, task, "WORKER_UNAVAILABLE", diagnosticContext));
      const timeout = Number(taskOptions.timeoutMs);
      const timeoutMs = Number.isFinite(timeout) && timeout > 0 ? Math.max(1000, Math.min(timeout, maximumTimeoutMs)) : 480000;
      return new Promise((resolve, reject) => {
        let instance;
        try {
          if (!worker) worker = new Worker(new URL(`./workers/${workerName}?v=${versions[workerName]}`, (typeof document !== "undefined" && document.baseURI) || window.location.href), { name: `offline-crypto-${label}-session` });
          instance = worker;
        } catch (error) { terminate(); reject(workerFailure(error, workerName, task, "WORKER_START_FAILED", diagnosticContext)); return; }
        const id = `${label}-session-${++sequence}`;
        let settled = false, timer = null;
        const abort = () => finish(abortError());
        const onError = event => finish(workerFailure(event, workerName, task, "WORKER_RUNTIME_ERROR", diagnosticContext));
        const onMessageError = () => finish(workerFailure({ message: `${label}后台结果无法反序列化。` }, workerName, task, "WORKER_MESSAGE_ERROR", diagnosticContext));
        const onMessage = event => {
          const message = event.data || {};
          if (settled || message.id !== id || instance !== worker) return;
          if (message.type === "progress") {
            try { taskOptions.onProgress?.(Math.max(0, Math.min(1, Number(message.progress) || 0)), message.detail || null); }
            catch (error) { finish(error); }
          } else if (message.type === "result") finish(null, message.result);
          else if (message.type === "error") {
            const error = new Error(message.error?.message || `${label}后台任务失败。`);
            error.code = message.error?.code || "WORKER_TASK_ERROR"; error.workerStack = message.error?.stack || ""; finish(error);
          }
        };
        function finish(error, result) {
          if (settled) return;
          settled = true; clearTimeout(timer);
          taskOptions.signal?.removeEventListener("abort", abort);
          instance.removeEventListener("message", onMessage);
          instance.removeEventListener("error", onError);
          instance.removeEventListener("messageerror", onMessageError);
          if (pending?.id === id) pending = null;
          if (error) { terminate(); reject(workerFailure(error, workerName, task, "WORKER_TASK_ERROR", diagnosticContext)); }
          else { idleTimer = setTimeout(terminate, idleTimeoutMs); resolve(result); }
        }
        pending = { id, finish };
        timer = setTimeout(() => { const error = new Error(`${label}后台任务超时，未采用本次结果。`); error.code = "TIMEOUT"; finish(error); }, timeoutMs);
        instance.addEventListener("message", onMessage);
        instance.addEventListener("error", onError);
        instance.addEventListener("messageerror", onMessageError);
        taskOptions.signal?.addEventListener("abort", abort, { once: true });
        if (taskOptions.signal?.aborted) { abort(); return; }
        try { instance.postMessage({ type: "run", id, task: String(task || ""), payload }, Array.isArray(taskOptions.transfer) ? taskOptions.transfer : []); }
        catch (error) { finish(error); }
      });
    }
    return Object.freeze({ run, dispose });
  }
  const createHarWorkerSession = options => createSequentialWorkerSession("har-index-worker.js", "HAR", options);
  const createPacketWorkerSession = options => createSequentialWorkerSession("packet-index-worker.js", "流量", options);
  Object.assign(wp, { createHarWorkerSession, createPacketWorkerSession, runHeavyWorkerTask, heavyWorkerVersions: versions, heavyWorkerNames: Object.freeze(Object.keys(versions)), maximumHeavyWorkerTimeoutMs: maximumTimeoutMs });
})();
