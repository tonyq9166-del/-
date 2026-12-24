"use strict";
importScripts("../workspace-certificate-conversion-core.js?v=20261026-p7-material1", "../workspace-har-json.js?v=20261106-body-adapt1", "../workspace-har-core.js?v=20261027-har-bounds1");
const core = globalThis.WorkspaceHarCore, cancelled = new Set();
const MAX_CACHED_SOURCE_BYTES = 16 * 1048576, MAX_CACHED_ENTRIES = 50000;
// This is a source-size/entry-count bound, not a claim of a fixed JS heap size.
// The client owns one HAR worker, terminates it after 60s idle or on cancellation,
// source replacement, page detachment and disposal. No disk/network persistence.
let cache = null;
function fail(message, code = "HAR_INDEX_ERROR") { const error = new Error(message); error.code = code; return error; }
function ensureActive(id) { if (cancelled.has(id)) throw fail("HAR索引已取消。", "ABORT_ERR"); }
function progress(id, value, detail = null) { self.postMessage({ type: "progress", id, progress: Math.max(0, Math.min(1, value)), detail }); }
const sourceKey = payload => typeof payload?.sourceKey === "string" && payload.sourceKey.length <= 128 ? payload.sourceKey : "";
function entriesOf(data) {
  const entries = Array.isArray(data?.log?.entries) ? data.log.entries : data?.entries;
  if (!Array.isArray(entries)) throw fail("HAR必须包含log.entries或entries数组。", "INVALID_HAR");
  return entries;
}
function remember(key, data, bytes) {
  const entries = entriesOf(data);
  cache = key && bytes <= MAX_CACHED_SOURCE_BYTES && entries.length <= MAX_CACHED_ENTRIES ? { key, entries, bytes } : null;
}
function parse(text, sourceByteLength) {
  try { return WorkspaceHarJson.parse(text.replace(/^\uFEFF/, ""),{sourceByteLength}); }
  catch (error) { throw fail(`HAR JSON解析失败：${error?.message || error}`, error.code==='HAR_JSON_INVALID'?'INVALID_JSON':error.code||'INVALID_JSON'); }
}
async function parseText(id, text, source, key) {
  ensureActive(id);
  if (!text.trim()) throw fail("HAR内容为空。", "EMPTY_INPUT");
  progress(id, 0.35, { stage: "parse-json" });
  await new Promise(resolve => setTimeout(resolve, 0)); ensureActive(id);
  const value = parse(text,source.bytes);
  progress(id, 0.55, { stage: "index" });
  await new Promise(resolve => setTimeout(resolve, 0)); ensureActive(id);
  const result = core.indexHarObject(value, { maxEntries: core.MAX_ENTRIES });
  remember(key, value, source.bytes);
  progress(id, 1, { stage: "complete", entries: result.entryCount });
  return { ...result, source, execution: "worker-har-index", navigationCache: { retained: Boolean(cache), maximumSourceBytes: MAX_CACHED_SOURCE_BYTES, maximumEntries: MAX_CACHED_ENTRIES } };
}
// File.text() silently replaces invalid UTF-8. Read real bytes once and fail
// locally instead of indexing or exporting a changed request/signature string.
async function fileText(id, file) {
  if (!file || !Number.isSafeInteger(file.size) || file.size <= 0 || typeof file.arrayBuffer !== "function") throw fail("请选择非空HAR文件。", "INVALID_FILE");
  if (file.size > core.MAX_FILE_BYTES) throw fail("HAR文件超过128 MiB上限。", "FILE_TOO_LARGE");
  const buffer = await file.arrayBuffer(); ensureActive(id);
  let size;
  try { size = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get.call(buffer); }
  catch { throw fail("文件读取未返回ArrayBuffer。", "INVALID_FILE"); }
  if (size !== file.size) throw fail("实际读取字节数与文件大小不一致，未采用材料。", "INVALID_FILE");
  try { return core.decodeTextFile(new Uint8Array(buffer)); }
  catch { throw fail("HAR文件不是有效UTF-8或带BOM的UTF-16；未替换错误字节。", "INVALID_UTF8"); }
}
function memoryText(payload) {
  const text = payload?.text;
  if (typeof text !== "string") throw fail("HAR文本必须是字符串，未转换其他类型。", "INVALID_INPUT");
  if (text.length > 32 * 1048576) throw fail("HAR文本超过32 MiB，请改用文件索引。", "INPUT_TOO_LARGE");
  const bytes = new TextEncoder().encode(text).length;
  if (bytes > 32 * 1048576) throw fail("HAR文本超过32 MiB，请改用文件索引。", "INPUT_TOO_LARGE");
  return { text, bytes };
}
async function indexFile(id, payload) {
  cache = null;
  const file = payload?.file;
  progress(id, 0.05, { stage: "read", bytes: 0 });
  const text = await fileText(id, file);
  progress(id, 0.3, { stage: "read", bytes: file.size });
  return parseText(id, text, { kind: "file", name: String(file.name || "未命名.har"), bytes: file.size }, sourceKey(payload));
}
async function indexText(id, payload) {
  cache = null;
  const { text, bytes } = memoryText(payload);
  progress(id, 0.1, { stage: "prepare", bytes });
  return parseText(id, text, { kind: "memory", bytes }, sourceKey(payload));
}
async function readEntry(id, payload) {
  const key = sourceKey(payload);
  let entries, cacheHit = false;
  if (key && cache?.key === key) { entries = cache.entries; cacheHit = true; }
  else {
    cache = null;
    let text, bytes;
    if (payload?.file) {
      const file = payload.file;
      progress(id, 0.05, { stage: "read-selected-source" });
      text = await fileText(id, file); bytes = file.size;
    } else {
      ({ text, bytes } = memoryText(payload));
    }
    ensureActive(id); progress(id, 0.3, { stage: "parse-selected-source" });
    await new Promise(resolve => setTimeout(resolve, 0)); ensureActive(id);
    const data = parse(text,bytes); entries = entriesOf(data); remember(key, data, bytes);
  }
  // No coercion of empty, fractional or missing IDs to request zero.
  const index = payload?.entryId;
  if (!Number.isSafeInteger(index) || index < 0 || index >= entries.length) throw fail("请求索引已失效或不存在。", "ENTRY_NOT_FOUND");
  const entry = entries[index];
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) throw fail("所选HAR条目不是请求对象。", "INVALID_HAR");
  const serialized = JSON.stringify(entry);
  const blob = new Blob([serialized], { type: "application/json;charset=utf-8" });
  const maximum = 16 * 1048576;
  ensureActive(id); progress(id, 1, { stage: "selected-entry", bytes: blob.size, cacheHit });
  return {
    entryId: index, sourceEntries: entries.length, bytes: blob.size,
    entry: blob.size <= maximum ? entry : null,
    previewOnly: blob.size > maximum,
    preview: blob.size > maximum ? serialized.slice(0, 65536) : "",
    blob, maximumEntryBytes: maximum, cacheHit,
    note: "只按需返回选中的原始请求；原全量登录流程、跨请求风险和签名分析结果保持不变。",
  };
}
async function execute(message) {
  const id = String(message.id || "");
  try {
    let result;
    if (message.task === "indexFile") result = await indexFile(id, message.payload);
    else if (message.task === "indexText") result = await indexText(id, message.payload);
    else if (message.task === "readEntry") result = await readEntry(id, message.payload);
    else throw fail(`未知HAR任务：${message.task || ""}`, "UNKNOWN_TASK");
    ensureActive(id); self.postMessage({ type: "result", id, result });
  } catch (error) { cache = null; self.postMessage({ type: "error", id, error: { message: error?.message || String(error), code: error?.code || "HAR_INDEX_ERROR" } }); }
  finally { cancelled.delete(id); }
}
self.addEventListener("message", event => { const message = event.data || {}; if (message.type === "cancel" && message.id) { cache = null; cancelled.add(String(message.id)); return; } if (message.type === "run" && message.id) void execute(message); });
