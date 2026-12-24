"use strict";

importScripts("../workspace-random-core.js?v=20260912-accuracy1");

const core = globalThis.WorkspaceRandomCore;
const cancelled = new Set();
const FILE_CHUNK_BYTES = 2 * 1024 * 1024;

function taskError(message, code = "RANDOM_SCREENING_ERROR") {
  const error = new Error(message);
  error.code = code;
  return error;
}

function ensureActive(id) {
  if (cancelled.has(id)) throw taskError("随机数筛查已取消。", "ABORT_ERR");
}

async function progress(id, completed, total, detail = null) {
  self.postMessage({ type: "progress", id, progress: total > 0 ? Math.min(1, completed / total) : 1, detail });
  await new Promise(resolve => setTimeout(resolve, 0));
  ensureActive(id);
}

function optionsFrom(payload) {
  const alpha = Number(payload?.alpha ?? core.DEFAULT_ALPHA);
  const blockBytes = Number(payload?.blockBytes ?? core.DEFAULT_BLOCK_BYTES);
  if (!Number.isFinite(alpha) || alpha <= 0 || alpha >= 1) throw taskError("显著性水平必须位于0和1之间。", "INVALID_ALPHA");
  if (!Number.isSafeInteger(blockBytes) || blockBytes < 1 || blockBytes > 1_048_576) throw taskError("分块大小无效。", "INVALID_BLOCK_SIZE");
  return { alpha, blockBytes };
}

async function analyzeBytes(id, payload) {
  const buffer = payload?.buffer;
  if (Object.prototype.toString.call(buffer) !== "[object ArrayBuffer]") throw taskError("未收到有效的随机数样本。", "INVALID_SAMPLE");
  if (buffer.byteLength === 0) throw taskError("随机数样本不能为空。", "EMPTY_SAMPLE");
  if (buffer.byteLength > core.MAX_MEMORY_BYTES) throw taskError("当前输入解码后超过64 MiB，请改用本地文件筛查。", "INPUT_TOO_LARGE");
  const options = optionsFrom(payload);
  const accumulator = new core.RandomAccumulator(options);
  const bytes = new Uint8Array(buffer);
  const step = 1024 * 1024;
  for (let offset = 0; offset < bytes.length; offset += step) {
    ensureActive(id);
    const end = Math.min(bytes.length, offset + step);
    accumulator.update(bytes.subarray(offset, end));
    await progress(id, end, bytes.length, { bytes: end });
  }
  return { ...accumulator.finalize(options), source: { kind: "memory", bytes: bytes.length }, execution: "worker-chunked" };
}

async function analyzeFile(id, payload) {
  const file = payload?.file;
  if (!file || typeof file.size !== "number" || typeof file.slice !== "function") throw taskError("请选择随机数文件。", "INVALID_FILE");
  if (!Number.isSafeInteger(file.size) || file.size <= 0) throw taskError("随机数文件不能为空。", "EMPTY_FILE");
  if (file.size > core.MAX_FILE_BYTES) throw taskError("文件超过2 GiB上限。", "FILE_TOO_LARGE");
  const options = optionsFrom(payload);
  const accumulator = new core.RandomAccumulator(options);
  let offset = 0;
  let chunks = 0;
  const startedAt = Date.now();
  while (offset < file.size) {
    ensureActive(id);
    const end = Math.min(file.size, offset + FILE_CHUNK_BYTES);
    const buffer = await file.slice(offset, end).arrayBuffer();
    ensureActive(id);
    accumulator.update(new Uint8Array(buffer));
    offset = end;
    chunks += 1;
    await progress(id, offset, file.size, { bytes: offset, chunks });
  }
  return {
    ...accumulator.finalize(options),
    source: { kind: "file", name: String(file.name || "未命名文件"), bytes: file.size, chunks },
    elapsedMs: Math.max(0, Date.now() - startedAt),
    execution: "worker-file-stream",
  };
}

async function execute(message) {
  const id = String(message.id || "");
  try {
    let result;
    if (message.task === "analyzeBytes") result = await analyzeBytes(id, message.payload);
    else if (message.task === "analyzeFile") result = await analyzeFile(id, message.payload);
    else throw taskError(`未知随机数任务：${message.task || ""}`, "UNKNOWN_TASK");
    ensureActive(id);
    self.postMessage({ type: "result", id, result });
  } catch (error) {
    self.postMessage({ type: "error", id, error: { message: error?.message || String(error), code: error?.code || "RANDOM_SCREENING_ERROR" } });
  } finally {
    cancelled.delete(id);
  }
}

self.addEventListener("message", event => {
  const message = event.data || {};
  if (message.type === "cancel" && message.id) {
    cancelled.add(String(message.id));
    return;
  }
  if (message.type === "run" && message.id) void execute(message);
});
