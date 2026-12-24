"use strict";

importScripts("../workspace-random-core.js?v=20260912-accuracy1", "../workspace-random-full-core.js?v=20260918-nonoverlap1", "../workspace-random-batch-core.js?v=20260919-planned-workflows1", "../workspace-random-gb2026-core.js?v=20261024-remaining1");

const full = globalThis.WorkspaceRandomFullCore, screening = globalThis.WorkspaceRandomCore;
const CHUNK_BYTES = 2 * 1024 * 1024;
const cancelled = new Set();

function failure(message, code) { const error = new Error(message); error.code = code; return error; }
function ensureActive(id) { if (cancelled.has(id)) throw failure("随机数检测已取消。", "ABORT_ERR"); }
async function progress(id, value, detail) {
  self.postMessage({ type: "progress", id, progress: value, detail });
  await new Promise(resolve => setTimeout(resolve, 0));
  ensureActive(id);
}

async function analyze(id, payload, fileMode) {
  const source = fileMode ? payload?.file : payload?.buffer;
  const validFile = source && Number.isSafeInteger(source.size) && typeof source.slice === "function";
  if (fileMode ? !validFile : Object.prototype.toString.call(source) !== "[object ArrayBuffer]") throw failure("未收到有效随机数输入。", "INVALID_SAMPLE");
  const size = fileMode ? source.size : source.byteLength;
  if (size <= 0) throw failure("随机数样本不能为空。", "EMPTY_SAMPLE");
  if (size > (fileMode ? full.MAX_FILE_BYTES : full.MAX_MEMORY_BYTES)) throw failure(fileMode ? "文件超过2 GiB上限。" : "页面输入超过64 MiB，请使用原上传文件入口。", "INPUT_TOO_LARGE");
  const methods = full.selectedMethods(payload?.methods);
  const plan = full.planSample(size, payload?.sampleBits ?? "all");
  // Only the selected, bounded prefix is retained. The complete file is never
  // expanded into text, an Array of bits, or one contiguous ArrayBuffer.
  const sample = new Uint8Array(Math.ceil(plan.usedBitLength / 8));
  const accumulator = new screening.RandomAccumulator();
  const memory = fileMode ? null : new Uint8Array(source);
  const startedAt = Date.now();
  for (let offset = 0; offset < size; offset += CHUNK_BYTES) {
    ensureActive(id);
    const end = Math.min(size, offset + CHUNK_BYTES);
    const bytes = fileMode ? new Uint8Array(await source.slice(offset, end).arrayBuffer()) : memory.subarray(offset, end);
    ensureActive(id);
    if (bytes.length !== end - offset) throw failure("文件分块读取长度不一致，未应用结果。", "SHORT_FILE_READ");
    accumulator.update(bytes);
    if (offset < sample.length) sample.set(bytes.subarray(0, Math.min(bytes.length, sample.length - offset)), offset);
    await progress(id, (end / size) * 0.5, { stage: "read", bytes: end, totalBytes: size, message: `已读取${end}/${size}字节，正在统计完整输入。` });
  }
  const stats = accumulator.finalize();
  let rows;
  if (plan.resourceLimited) rows = full.incompleteRows(methods, plan.resourceNote);
  else {
    const bits = full.bitsFromBytes(sample, plan.usedBitLength);
    rows = [];
    for (let index = 0; index < methods.length; index += 1) {
      ensureActive(id);
      rows.push(full.runRandomTest(methods[index], bits));
      await progress(id, 0.5 + ((index + 1) / methods.length) * 0.5, { stage: "test", completedMethods: index + 1, totalMethods: methods.length, message: `已完成${index + 1}/${methods.length}项所选检测。` });
    }
  }
  ensureActive(id);
  return {
    ...full.buildAnalysis(plan, rows, { source: fileMode ? String(source.name || "未命名文件") : String(payload?.name || "页面输入"), screening: stats, elapsedMs: Math.max(0, Date.now() - startedAt) }),
    execution: fileMode ? "worker-file-stream-and-selected-sample" : "worker-selected-sample",
    sourceKind: fileMode ? "file" : "memory", analyzedAt: new Date().toISOString(),
  };
}

async function execute(message) {
  const id = String(message.id);
  try {
    if (!["analyzeFile", "analyzeBytes", "analyzeBatchFile", "analyzeBatchBytes", "analyzeGB2026"].includes(message.task)) throw failure("未知完整随机数检测任务。", "UNKNOWN_TASK");
    let result;
    if(message.task==='analyzeGB2026'){
      const p=message.payload||{},start=Date.now();
      const source=p.files||p.file||(Object.prototype.toString.call(p.buffer)==='[object ArrayBuffer]'?new Uint8Array(p.buffer):null);
      if(!source)throw failure('未收到新版随机性检测材料。','INVALID_SAMPLE');
      result=await globalThis.WorkspaceRandomGB2026Core.analyze(source,{sampleBits:p.sampleBits,sampleCount:p.sampleCount,source:p.name,cancelled:()=>cancelled.has(id),progress:(value,detail)=>self.postMessage({type:'progress',id,progress:value,detail})});
      result.execution='worker-gb2026-streamed-samples';result.elapsedMs=Date.now()-start;
    } else if (message.task.startsWith('analyzeBatch')) {
      const fileMode = message.task === 'analyzeBatchFile', p = message.payload || {};
      if (!fileMode && Object.prototype.toString.call(p.buffer) !== '[object ArrayBuffer]') throw failure('未收到有效随机数输入。','INVALID_SAMPLE');
      const source = fileMode ? p.file : new Uint8Array(p.buffer);
      const start = Date.now();
      result = await globalThis.WorkspaceRandomBatchCore.analyze(source, {sampleBits:p.sampleBits,sampleCount:p.sampleCount,methods:p.methods,source:p.name,
        cancelled:()=>cancelled.has(id),progress:(value,detail)=>self.postMessage({type:'progress',id,progress:value,detail})});
      result.execution = fileMode ? 'worker-batch-file' : 'worker-batch-memory';
      result.analyzedAt = new Date().toISOString(); result.elapsedMs = Date.now()-start;
    } else result = await analyze(id, message.payload, message.task === "analyzeFile");
    ensureActive(id);
    self.postMessage({ type: "result", id, result });
  } catch (error) {
    self.postMessage({ type: "error", id, error: { message: error?.message || String(error), code: error?.code || "RANDOM_FULL_ERROR" } });
  } finally { cancelled.delete(id); }
}

self.addEventListener("message", event => {
  const message = event.data || {};
  if (message.type === "cancel" && message.id) cancelled.add(String(message.id));
  else if (message.type === "run" && message.id) void execute(message);
});
