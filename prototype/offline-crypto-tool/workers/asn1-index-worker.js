"use strict";
importScripts("../workspace-asn1-core.js?v=20260918-asn1depth1");
const core = globalThis.WorkspaceAsn1Core, cancelled = new Set();
function fail(message, code = "ASN1_INDEX_ERROR") { const error = new Error(message); error.code = code; return error; }
function ensureActive(id) { if (cancelled.has(id)) throw fail("ASN.1索引已取消。", "ABORT_ERR"); }
const space = b => b === 32 || b >= 9 && b <= 13;
const trim = s => s.replace(/^[\t\n\v\f\r ]+|[\t\n\v\f\r ]+$/g, "");
const compactText = s => s.replace(/[\t\n\v\f\r ]/g, "");
function bufferSize(buffer) {
  try { return Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get.call(buffer); }
  catch { throw fail("未收到真实ArrayBuffer字节数据。", "INVALID_INPUT"); }
}
function indexOptions(payload) {
  return { maxBytes: payload?.maxBytes, maxNodes: payload?.maxNodes, maxDepth: payload?.maxDepth };
}
async function runIndex(id, bytes, options) {
  const indexer = new core.DerIndexer(bytes, options);
  while (!indexer.done) {
    ensureActive(id); indexer.step(2048);
    self.postMessage({ type: "progress", id, progress: Math.min(1, indexer.offset / indexer.bytes.length), detail: { parsedBytes: indexer.offset, nodes: indexer.nodes.length } });
    await new Promise(resolve => setTimeout(resolve, 0)); ensureActive(id);
  }
  self.postMessage({ type: "progress", id, progress: 1, detail: { parsedBytes: indexer.offset, nodes: indexer.nodes.length } });
  return indexer.result();
}
async function readFile(id, file) {
  if (!file || typeof file.arrayBuffer !== "function" || !Number.isSafeInteger(file.size) || file.size <= 0) throw fail("请选择非空ASN.1文件。", "INVALID_FILE");
  if (file.size > core.MAX_BYTES) throw fail("ASN.1文件超过64 MiB上限；不影响原完整识别。", "FILE_TOO_LARGE");
  ensureActive(id); self.postMessage({ type: "progress", id, progress: 0.02, detail: { stage: "read", bytes: 0 } });
  const buffer = await file.arrayBuffer(); ensureActive(id);
  if (bufferSize(buffer) !== file.size) throw fail("读取字节数与文件大小不一致，未采用该材料。", "INVALID_FILE");
  return new Uint8Array(buffer);
}
async function indexBytes(id, payload) {
  const size = bufferSize(payload?.buffer);
  if (!size) throw fail("ASN.1数据不能为空。", "EMPTY_INPUT");
  if (size > core.MAX_BYTES) throw fail("ASN.1数据超过64 MiB上限。", "INPUT_TOO_LARGE");
  const result = await runIndex(id, new Uint8Array(payload.buffer), indexOptions(payload));
  return { ...result, source: { kind: "memory", bytes: size }, execution: "worker-index" };
}
async function indexFile(id, payload) {
  // This raw-file API remains binary-only. indexSource owns text normalization.
  const bytes = await readFile(id, payload?.file);
  const result = await runIndex(id, bytes, indexOptions(payload));
  return { ...result, source: { kind: "file", name: String(payload.file.name || "未命名文件"), bytes: bytes.length }, execution: "worker-file-index" };
}
function formatName(value) {
  if (value == null || value === "") return "auto";
  if (typeof value !== "string") throw fail("数据表示必须为明确的编码名称。", "INVALID_FORMAT");
  const f = value.trim().toLowerCase();
  if (["auto", "自动", "自动识别", "字符串", "text", "utf-8", "utf8"].includes(f)) return "auto";
  if (["hex", "base16", "十六进制"].includes(f)) return "hex";
  if (["base64", "pem"].includes(f)) return f;
  if (["binary", "der", "ber", "der/ber", "二进制"].includes(f)) return "binary";
  throw fail("未支持的数据表示；请选择Hex、Base64、PEM或二进制。", "INVALID_FORMAT");
}
function base64(value, decode = true) {
  const compact = compactText(value), at = compact.indexOf("=");
  const body = at < 0 ? compact : compact.slice(0, at), padding = at < 0 ? "" : compact.slice(at);
  const remain = body.length % 4, expected = (4 - remain) % 4;
  if (!body || /[^A-Za-z0-9+/]/.test(body) || remain === 1 || (padding && padding !== "=".repeat(expected))) throw fail("Base64字符、长度或填充无效。", "INVALID_BASE64");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", last = alphabet.indexOf(body.at(-1));
  if (remain === 2 && (last & 15) || remain === 3 && (last & 3)) throw fail("Base64含非零填充位；未静默改写编码。", "INVALID_BASE64");
  const size = Math.floor(body.length * 6 / 8);
  if (size > core.MAX_BYTES) throw fail("Base64解码结果超过64 MiB预算。", "INPUT_TOO_LARGE");
  if (!decode) return size;
  let binary; try { binary = atob(body + "=".repeat(expected)); } catch { throw fail("Base64解码失败。", "INVALID_BASE64"); }
  return Uint8Array.from(binary, ch => ch.charCodeAt(0));
}
function pemObjects(value) {
  let at = 0, count = 0, first;
  const begin = /-----BEGIN ([A-Z0-9](?:[A-Z0-9 -]*[A-Z0-9])?)-----/y;
  while (at < value.length) {
    while (at < value.length && space(value.charCodeAt(at))) at++;
    if (at === value.length) break;
    begin.lastIndex = at; const m = begin.exec(value);
    if (!m || / {2}|--/.test(m[1])) throw fail("PEM标签无效或存在未解释的外侧文本。", "INVALID_PEM");
    const endMarker = `-----END ${m[1]}-----`, end = value.indexOf(endMarker, begin.lastIndex);
    if (end < 0) throw fail("PEM首尾标签不匹配或对象不完整。", "INVALID_PEM");
    if (++count > 512) throw fail("PEM对象超过512项导航预算。", "INPUT_TOO_LARGE");
    const decoded = base64(value.slice(begin.lastIndex, end), count === 1);
    if (count === 1) first = decoded;
    at = end + endMarker.length;
  }
  if (!count) throw fail("未找到完整PEM对象。", "INVALID_PEM");
  return { bytes: first, encoding: "PEM", objectCount: count,
    note: count > 1 ? `共有${count}个PEM块，导航仅对应第1个；其他对象未建索引，完整识别以原结果为准。` : "" };
}
function decodeText(text, format) {
  if (typeof text !== "string") throw fail("ASN.1文本必须是字符串。", "INVALID_INPUT");
  if (text.length > core.MAX_BYTES * 2 + 4096) throw fail("结构导航文本超过内存预算。", "INPUT_TOO_LARGE");
  const value = trim(text.replace(/^\uFEFF/, ""));
  if (!value) throw fail("ASN.1文本不能为空。", "EMPTY_INPUT");
  let f = format;
  if (f === "binary") throw fail("二进制格式需要文件或ArrayBuffer；未把文本字符当作DER字节。", "INVALID_FORMAT");
  if (f === "pem" || f === "auto" && value.startsWith("-----BEGIN ")) return pemObjects(value);
  const compact = compactText(value);
  const hexText = compact.replace(/[:_-]/g, "");
  const isHex = /^(?:0x)?[0-9a-f]+$/i.test(hexText) && hexText.replace(/^0x/i, "").length % 2 === 0;
  if (f === "auto") f = isHex ? "hex" : "base64";
  if (f === "hex") {
    const h = hexText.replace(/^0x/i, "");
    if (!h || h.length % 2 || /[^0-9a-f]/i.test(h)) throw fail("十六进制需要完整字节；未切换成其他编码。", "INVALID_HEX");
    if (h.length / 2 > core.MAX_BYTES) throw fail("Hex解码结果超过64 MiB。", "INPUT_TOO_LARGE");
    // Avoid millions of temporary regex matches for large text inputs.
    const bytes = new Uint8Array(h.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
    return { bytes, encoding: "Hex", note: format === "auto" ? "未指定编码，按完整Hex文本解码；其他编码请明确选择。" : "" };
  }
  return { bytes: base64(compact), encoding: "Base64", note: format === "auto" ? "未指定编码，按Base64文本解码；其他编码请明确选择。" : "" };
}
function utf8Text(bytes) {
  try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); }
  catch { throw fail("所选文本文件不是有效UTF-8，未替换原字节。", "INVALID_TEXT"); }
}
function fileNormalization(bytes, format) {
  if (format === "binary") return { bytes, encoding: "DER/BER" };
  if (format !== "auto") return decodeText(utf8Text(bytes), format);
  let at = bytes[0] === 239 && bytes[1] === 187 && bytes[2] === 191 ? 3 : 0;
  while (at < bytes.length && space(bytes[at])) at++;
  const pem = [..."-----BEGIN "].every((ch, i) => bytes[at + i] === ch.charCodeAt(0));
  // Scan the whole source, not a fixed prefix, before selecting a textual
  // representation. Explicit binary/Hex/Base64 always takes precedence.
  const textual = pem || bytes.every((b, i) => i < at || space(b) || b >= 48 && b <= 57 || b >= 65 && b <= 90 || b >= 97 && b <= 122 || [43, 47, 61, 58, 95, 45].includes(b));
  if (!textual) return { bytes, encoding: "DER/BER" };
  if (!pem) {
    let completeBinaryHeader = false;
    try {
      const tag = core.readTag(bytes, 0, bytes.length), len = core.readLength(bytes, tag.bytesRead, bytes.length);
      completeBinaryHeader = tag.bytesRead + len.bytesRead + len.length === bytes.length;
    } catch {} // This is only ambiguity detection, never a semantic DER check.
    if (completeBinaryHeader) throw fail("材料既可能是二进制ASN.1，也可能是编码文本；请明确选择格式。", "AMBIGUOUS_FORMAT");
  }
  return decodeText(utf8Text(bytes), "auto");
}
async function indexSource(id, payload) {
  let decoded, name = String(payload?.name || ""), sourceBytes;
  if (payload?.file) {
    const f = formatName(payload.format), file = payload.file;
    name = String(file.name || name);
    const bytes = await readFile(id, file); sourceBytes = bytes.length;
    decoded = fileNormalization(bytes, f);
  } else if (payload?.buffer !== undefined) {
    // The buffer contract is already-normalized bytes from the original
    // analyser; never decode them again using a stale UI format selection.
    const size = bufferSize(payload.buffer);
    if (!size || size > core.MAX_BYTES) throw fail("ASN.1字节输入为空或超过64 MiB。", "INPUT_TOO_LARGE");
    sourceBytes = size; decoded = { bytes: new Uint8Array(payload.buffer), encoding: "DER/BER" };
  } else {
    decoded = decodeText(payload?.text, formatName(payload?.format));
  }
  ensureActive(id);
  const result = await runIndex(id, decoded.bytes, indexOptions(payload));
  return { ...result, source: { kind: payload?.file ? "file" : "memory", name, bytes: decoded.bytes.length, encoding: decoded.encoding,
    ...(sourceBytes === undefined ? {} : { sourceBytes }), ...(decoded.objectCount ? { objectCount: decoded.objectCount, selectedObject: 1 } : {}) },
    normalizationNote: decoded.note || "", execution: "worker-structure-supplement" };
}
async function execute(message) {
  const id = String(message.id || "");
  try {
    let result; const payload = { ...message.payload };
    if (message.task === "indexBytes") result = await indexBytes(id, payload);
    else if (message.task === "indexFile") result = await indexFile(id, payload);
    else if (message.task === "indexSource") result = await indexSource(id, payload);
    else throw fail(`未知ASN.1任务：${message.task || ""}`, "UNKNOWN_TASK");
    ensureActive(id); self.postMessage({ type: "result", id, result });
  } catch (error) { self.postMessage({ type: "error", id, error: { message: error?.message || String(error), code: error?.code || "ASN1_INDEX_ERROR", offset: error?.offset ?? null } }); }
  finally { cancelled.delete(id); }
}
self.addEventListener("message", event => { const message = event.data || {}; if (message.type === "cancel" && message.id) { cancelled.add(String(message.id)); return; } if (message.type === "run" && message.id) void execute(message); });
