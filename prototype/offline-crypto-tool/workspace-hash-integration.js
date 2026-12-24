(() => {
  "use strict";
  const wp = window.WorkspaceProductivity, core = window.WorkspaceDigestCore;
  if (!wp?.integratedMode || !wp.integratedHandlers || !core) return;
  let active = null, revision = 0;
  const abortError = () => new DOMException("输入、参数或操作已变化，未应用旧摘要。", "AbortError");
  const fileRecord = () => wp.getInputFile("hash-algo", "input");
  const snapshot = () => JSON.stringify({ algorithm: activeOption("algorithm"), mode: activeOption("hashMode"), saltMode: activeOption("saltMode"),
    resultFormat: getActiveSegment(fieldById("result")) || activeOption("targetFormat") || "十六进制",
    fields: ["key", "salt", "iterations"].map(id => [id, fieldValue(id), getActiveSegment(fieldById(id))]) });
  function cancel() { const job = active; active = null; job?.controller.abort(); }
  async function compute(ctx) {
    const record = fileRecord();
    if (!["digest", "hmac"].includes(ctx.action) || !record) return ctx.computeOriginal();
    const algorithm = core.normalizeAlgorithm(activeOption("algorithm") || "SHA-256");
    if (!core.SUPPORTED_ALGORITHMS.includes(algorithm)) {
      if (record.size <= 128 * 1048576) return ctx.computeOriginal();
      throw new Error(`${algorithm} 当前完整文件处理上限为128 MiB；此文件未被截取、也未切换为其他算法。2 GiB分块计算支持 ${core.SUPPORTED_ALGORITHMS.join("、")}。`);
    }
    const mode = ctx.action === "hmac" || activeOption("hashMode") === "HMAC" ? "hmac" : "digest";
    const saltMode = ({ "前置": "prefix", "后置": "suffix" })[activeOption("saltMode")] || "none";
    const target = getActiveSegment(fieldById("result")) || activeOption("targetFormat") || "十六进制";
    const iterationText = String(fieldValue("iterations") ?? "").trim();
    const iterations = iterationText === "" ? 1 : /^\d+$/.test(iterationText) ? Number(iterationText) : NaN;
    if (!Number.isSafeInteger(iterations) || iterations < 1 || iterations > 100000) {
      throw Object.assign(new Error("迭代次数须为1至100000的十进制整数；未截取前缀、取整或自动限幅。"), { fieldId: "iterations", code: "INVALID_ITERATIONS" });
    }
    // Preserve original validation, including nonempty salt even when disabled.
    const salt = fieldValue("salt") ? bytesFromField("salt") : new Uint8Array();
    if (mode === "hmac" && !fieldValue("key")) throw new Error("HMAC 模式需要输入 Key。");
    const key = mode === "hmac" ? bytesFromField("key") : new Uint8Array();
    cancel();
    const controller = new AbortController(), signal = wp.operationSignal(ctx.task), start = snapshot();
    const page = wp.activePage?.() || null;
    const job = { controller, record, revision }, abort = () => controller.abort(); active = job;
    signal.addEventListener("abort", abort, { once: true }); if (signal.aborted) abort();
    const owns = () => active === job && !controller.signal.aborted && !signal.aborted && revision === job.revision && fileRecord()?.file === record.file && snapshot() === start && wp.currentPageId() === "hash-algo" && (!page || (page.isConnected && wp.activePage() === page));
    try {
      const result = await wp.runWorkerTask("hashFile", { file: record.file, algorithm, mode, saltMode, salt, key, iterations }, {
        signal: controller.signal, timeoutMs: 20 * 60 * 1000,
        onProgress(progress) { if (owns()) wp.reportTaskProgress(ctx.task, progress, `${algorithm}${mode === "hmac" ? " HMAC" : ""} · 完整文件计算`); }
      });
      if (!owns()) throw abortError();
      // A worker result must describe this job, not merely contain some Hex.
      const length = core.HASH_LENGTHS[algorithm];
      const matches = result && result.fileSize === record.size && result.algorithm === algorithm &&
        result.mode === mode && result.saltMode === saltMode && result.iterations === iterations &&
        typeof result.digestHex === "string" && result.digestHex.length === length * 2 && /^(?:[0-9a-f]{2})+$/i.test(result.digestHex);
      if (!matches) throw Object.assign(new Error("后台摘要结果的参数、文件长度或摘要长度与本次任务不一致，未应用结果。"), { code: "HASH_RESULT_MISMATCH", fieldId: "result" });
      const digest = wp.decodeHex(result.digestHex);
      if (core.bytesToBase64(digest) !== result.digestBase64) throw Object.assign(new Error("后台摘要的Hex与Base64结果不一致，未应用结果。"), { code: "HASH_RESULT_MISMATCH", fieldId: "result" });
      const value = encodeBytes(digest, target);
      return { fieldId: "result", value, statusType: "success", statusMessage: `${algorithm}${mode === "hmac" ? " HMAC" : ""} 完成：完整处理 ${record.size.toLocaleString()} 字节，${iterations} 次迭代${saltMode === "none" ? "，不使用盐值" : `，盐值${saltMode === "prefix" ? "前置" : "后置"}（仅首轮）`}。`, inputCoverage: { fileName: record.name, fileBytes: record.size, complete: true, algorithm, mode, iterations, saltMode } };
    } finally { signal.removeEventListener("abort", abort); if (active === job) active = null; }
  }
  document.addEventListener("workspace:input-changed", event => { if (event.detail?.pageId === "hash-algo") { revision++; cancel(); } });
  wp.integratedHandlers.set("hash-algo", { compute, clear: () => { revision++; cancel(); } });
  globalThis.WorkspaceSessionRegistry?.register('hash-file-task', {
    capture(){return {version:1,wasRunning:Boolean(active)};},
    validate(data){if(data?.version!==1||typeof data.wasRunning!=='boolean')throw Error('工作区摘要任务状态无效。');},
    restore(){revision++;cancel();}
  });
})();
