/* Local runtime diagnostics. No network endpoint and no material serialization. */
((scope) => {
  'use strict';
  const records = [], tasks = new WeakMap();
  const session = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
  let sequence = 0, current = null, lastHeartbeat = performance.now(), lastSlowReport = 0;
  const text = (value, maximum = 2048) => String(value ?? '').slice(0, maximum);
  function record(event, details = {}) {
    const entry = { source: 'offline-crypto-diagnostics', session, sequence: ++sequence,
      time: new Date().toISOString(), event, ...details };
    records.push(entry); if (records.length > 256) records.shift();
    try { scope.chrome?.webview?.postMessage(entry); } catch { /* The in-memory copy remains exportable. */ }
    return entry;
  }
  function begin(task, tool, action) {
    if (task && tasks.has(task)) return tasks.get(task);
    const context = { id: `${session}-${sequence + 1}`, tool: text(tool, 80), action: text(action, 160),
      stage: 'prepare', started: performance.now(), reported: -Infinity, active: true };
    if (task && typeof task === 'object') tasks.set(task, context);
    current = context;
    record('operation.begin', { id: context.id, tool: context.tool, action: context.action, stage: context.stage });
    return context;
  }
  function progress(context, stage, counts = {}, force = false) {
    if (!context?.active) return;
    const changed = stage !== context.stage; context.stage = stage;
    if (!force && !changed && performance.now() - context.reported < 500) return;
    context.reported = performance.now();
    // Deliberately flat metadata. Do not stringify a HAR/ASN.1/result graph in logging.
    const numbers = Object.fromEntries(Object.entries(counts).filter(([, value]) =>
      typeof value === 'number' && Number.isFinite(value)).slice(0, 16));
    record('operation.progress', { id: context.id, tool: context.tool, action: context.action,
      stage: text(stage, 160), counts: numbers, elapsedMs: Math.round(performance.now() - context.started) });
  }
  function error(error, context = current, extra = {}) {
    if (error?.name === 'AbortError' || error?.code === 'ABORT_ERR') {
      if (context?.lastCancellation === error) return;
      if (context) context.lastCancellation = error;
      record('operation.cancelled', { id: context?.id, tool: context?.tool, stage: context?.stage, message: text(error.message) });
      return;
    }
    if (context && context.lastError === error) return;
    if (context) context.lastError = error;
    record('operation.error', { id: context?.id, tool: context?.tool, action: context?.action,
      stage: context?.stage, elapsedMs: context ? Math.round(performance.now() - context.started) : undefined,
      code: text(error?.code || error?.name || 'ERROR', 160), message: text(error?.message ?? error, 4096),
      stack: text(error?.stack, 12000), workerStack: text(error?.workerStack, 4000),
      worker: text(error?.workerName, 160), task: text(error?.workerTask, 160),
      file: text(extra.file || error?.fileName, 512), line: extra.line, column: extra.column });
  }
  function finish(context, outcome, message = '') {
    if (!context?.active) return;
    record('operation.end', { id: context.id, tool: context.tool, action: context.action,
      stage: context.stage, outcome: text(outcome, 96), message: text(message),
      elapsedMs: Math.round(performance.now() - context.started) });
    context.active = false; if (current === context) current = null;
  }
  scope.addEventListener?.('error', event => {
    const target = event.target;
    if (target && target !== scope && (target.src || target.href)) {
      error(Object.assign(Error('界面资源加载失败'), { code: 'RESOURCE_LOAD_FAILED' }), current,
        { file: target.src || target.href });
    } else error(event.error || Error(event.message || '未捕获的界面异常'), current,
      { file: event.filename, line: event.lineno, column: event.colno });
  }, true);
  scope.addEventListener?.('unhandledrejection', event => error(event.reason || Error('未处理的异步异常')));
  const timer = setInterval(() => {
    const now = performance.now(), gap = now - lastHeartbeat; lastHeartbeat = now;
    if (gap > 3000 && now - lastSlowReport > 5000 && !scope.document?.hidden) {
      lastSlowReport = now;
      record('ui.event-loop-delayed', { id: current?.id, tool: current?.tool, stage: current?.stage, gapMs: Math.round(gap) });
    }
  }, 1000);
  scope.addEventListener?.('pagehide', () => { clearInterval(timer); record('ui.pagehide'); }, { once: true });
  scope.WorkspaceDiagnostics = Object.freeze({ record, begin, progress, error, finish,
    forTask: task => task && tasks.get(task), current: () => current,
    exportText: () => records.map(entry => JSON.stringify(entry)).join('\n') });
  record('ui.diagnostics.ready');
})(globalThis);
