"use strict";

if (!globalThis.WorkspaceValueInspection && typeof importScripts === "function") {
  importScripts("../workspace-value-inspection.js?v=20261024-detail1");
}

const MAX_COMPARE_CHARACTERS = 2_000_000;
const COMPARE_CHUNK_SIZE = 65_536;
const MAX_HASH_FILE_BYTES = 2 * 1024 * 1024 * 1024;
const HASH_CHUNK_SIZE = 2 * 1024 * 1024;
const cancelledTasks = new Set();
const activeTasks = new Set();

function taskError(message, code = "WORKER_TASK_ERROR") {
  const error = new Error(message);
  error.code = code;
  return error;
}

function ensureText(value, label) {
  const text = String(value ?? "");
  if (text.length > MAX_COMPARE_CHARACTERS) {
    throw taskError(`${label}最多处理 ${MAX_COMPARE_CHARACTERS.toLocaleString("zh-CN")} 个字符。`, "INPUT_TOO_LARGE");
  }
  return text;
}

function decodeHex(value) {
  const normalized = value.replace(/^0x/i, "").replace(/[\s:_-]+/g, "");
  if (!normalized || normalized.length % 2 || !/^[0-9a-f]+$/i.test(normalized)) {
    throw taskError("十六进制必须是完整字节，且只能包含 0-9、a-f。", "INVALID_HEX");
  }
  const output = new Uint8Array(normalized.length / 2);
  for (let index = 0; index < output.length; index += 1) {
    output[index] = Number.parseInt(normalized.slice(index * 2, index * 2 + 2), 16);
  }
  return output;
}

function decodeBase64(value) {
  const compact = value.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!compact) throw taskError("Base64 预期值不能为空。", "INVALID_BASE64");
  const padded = compact + "=".repeat((4 - compact.length % 4) % 4);
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(padded)) {
    throw taskError("Base64 / Base64url 格式不正确。", "INVALID_BASE64");
  }
  let binary;
  try {
    binary = atob(padded);
  } catch {
    throw taskError("Base64 / Base64url 解码失败。", "INVALID_BASE64");
  }
  return Uint8Array.from(binary, character => character.charCodeAt(0));
}

function throwIfCancelled(id) {
  if (cancelledTasks.has(id)) throw taskError("任务已取消，未产生本次完整结果。", "ABORT_ERR");
}

async function yieldProgress(id, completed, total) {
  const progress = total > 0 ? Math.min(1, completed / total) : 1;
  self.postMessage({ type: "progress", id, progress });
  await new Promise(resolve => setTimeout(resolve, 0));
  throwIfCancelled(id);
}

async function firstArrayDifference(id, left, right) {
  const common = Math.min(left.length, right.length);
  for (let offset = 0; offset < common; offset += COMPARE_CHUNK_SIZE) {
    const end = Math.min(common, offset + COMPARE_CHUNK_SIZE);
    for (let index = offset; index < end; index += 1) {
      if (left[index] !== right[index]) return index;
    }
    await yieldProgress(id, end, Math.max(left.length, right.length));
  }
  return left.length === right.length ? -1 : common;
}

async function firstTextDifference(id, left, right) {
  const common = Math.min(left.length, right.length);
  for (let offset = 0; offset < common; offset += COMPARE_CHUNK_SIZE) {
    const end = Math.min(common, offset + COMPARE_CHUNK_SIZE);
    for (let index = offset; index < end; index += 1) {
      if (left.charCodeAt(index) !== right.charCodeAt(index)) return index;
    }
    await yieldProgress(id, end, Math.max(left.length, right.length));
  }
  return left.length === right.length ? -1 : common;
}

async function compareValues(id, payload) {
  const actual = ensureText(payload?.actual, "实际结果");
  const expected = ensureText(payload?.expected, "预期结果");
  const mode = String(payload?.mode || "text-exact");
  throwIfCancelled(id);

  if (mode === 'bytes-detail') {
    if (!globalThis.WorkspaceByteComparison) importScripts('../workspace-byte-comparison.js?v=20260916-compare1');
    const result = await globalThis.WorkspaceByteComparison.compare(payload, {
      cancelled: () => cancelledTasks.has(id),
      progress: progress => self.postMessage({ type: 'progress', id, progress }),
    });
    throwIfCancelled(id);
    return { ...result, execution: 'worker' };
  }

  if (mode === "hex" || mode === "base64") {
    const left = mode === "hex" ? decodeHex(actual) : decodeBase64(actual);
    const right = mode === "hex" ? decodeHex(expected) : decodeBase64(expected);
    const firstDifference = await firstArrayDifference(id, left, right);
    return {
      equal: firstDifference < 0,
      unit: "字节",
      actualLength: left.length,
      expectedLength: right.length,
      firstDifference,
      execution: "worker",
    };
  }

  if (!["text-exact", "text-space"].includes(mode)) {
    throw taskError(`不支持的比对方式：${mode}`, "UNSUPPORTED_MODE");
  }
  const normalize = mode === "text-space" ? value => value.replace(/\s+/g, "") : value => value;
  const left = normalize(actual);
  const right = normalize(expected);
  const firstDifference = await firstTextDifference(id, left, right);
  return {
    equal: firstDifference < 0,
    unit: "字符",
    actualLength: left.length,
    expectedLength: right.length,
    firstDifference,
    execution: "worker",
  };
}

async function inspectValue(id, payload) {
  throwIfCancelled(id);
  const inspector = globalThis.WorkspaceValueInspection;
  if (!inspector?.inspectValue) throw taskError("字段统计模块未加载。", "INSPECTOR_UNAVAILABLE");
  const result = inspector.inspectValue(payload?.value, payload?.format);
  throwIfCancelled(id);
  self.postMessage({ type: "progress", id, progress: 1 });
  return { ...result, execution: "worker" };
}

function ensureDigestDependencies(algorithm) {
  if (!globalThis.WorkspaceDigestCore && typeof importScripts === "function") {
  importScripts("../workspace-digest-core.js?v=20261024-software1");
  }
  const digestCore = globalThis.WorkspaceDigestCore;
  if (!digestCore?.createHasher) throw taskError("文件摘要模块未加载。", "DIGEST_UNAVAILABLE");
  const normalized = digestCore.normalizeAlgorithm(algorithm);
  // Reject unsupported requests before loading a backend they cannot use.
  if (!digestCore.SUPPORTED_ALGORITHMS.includes(normalized)) {
    throw taskError(`文件摘要暂不支持 ${normalized || "所选算法"}。`, "UNSUPPORTED_HASH");
  }
  if (normalized !== "SM3" && !globalThis.forge && typeof importScripts === "function") {
    // The vendored UMD bundle exports through `window`. A Dedicated Worker
    // has no Window; use an isolated export host rather than aliasing self,
    // whose postMessage has different semantics from Window.postMessage.
    const hadWindow = Object.hasOwn(globalThis, "window");
    const previousWindow = globalThis.window;
    const exportHost = {};
    try {
      globalThis.window = exportHost;
      importScripts("../vendor/forge.min.js?v=1.4.0-pss-zero1");
      if (!exportHost.forge?.md) throw new Error("Forge未导出摘要模块。");
      globalThis.forge = exportHost.forge;
    } catch (error) {
      throw taskError(`文件摘要依赖加载失败：${error?.message || String(error)}`, "DIGEST_DEPENDENCY_UNAVAILABLE");
    } finally {
      if (hadWindow) globalThis.window = previousWindow;
      else delete globalThis.window;
    }
  }
  return { digestCore, normalized };
}

async function hashFile(id, payload) {
  const file = payload?.file;
  if (!file || typeof file.size !== "number" || typeof file.slice !== "function") {
    throw taskError("请选择要计算摘要的本地文件。", "INVALID_FILE");
  }
  if (!Number.isSafeInteger(file.size) || file.size < 0 || file.size > MAX_HASH_FILE_BYTES) {
    throw taskError("文件大小无效或超过 2 GiB 上限。", "FILE_TOO_LARGE");
  }
  // Only an omitted option selects a default. Explicit null/false/0/empty
  // options must never silently become a different successful calculation.
  const algorithm = payload?.algorithm === undefined ? "SM3" : payload.algorithm;
  const mode = payload?.mode === undefined ? "digest" : payload.mode;
  const saltMode = payload?.saltMode === undefined ? "none" : payload.saltMode;
  if (typeof algorithm !== "string" || !algorithm.trim() || !["digest", "hmac"].includes(mode) || !["none", "prefix", "suffix"].includes(saltMode)) {
    throw taskError("摘要算法、模式或盐值位置无效；未替换为默认配置。", "INVALID_HASH_OPTIONS");
  }
  const iterations = payload?.iterations ?? 1;
  if (!Number.isSafeInteger(iterations) || iterations < 1 || iterations > 100000) throw taskError("迭代次数必须是1到100000的整数。", "INVALID_ITERATIONS");
  const { digestCore, normalized } = ensureDigestDependencies(algorithm);
  const learningSteps=[];let learningChars=0,learningOmitted=0,currentRound=1;
  // The worker never retains the full file for learning. Actual small digest
  // values are copied while they exist; the bounded trace travels with the result.
  const learn=entry=>{
    if(payload?.learningTrace!==true)return;
    if(learningSteps.length>=512||learningChars>=2*1024*1024){learningOmitted++;return;}
    const cost=String(entry.title||'').length+String(entry.formula||'').length+String(entry.principle||'').length+(entry.values||[]).reduce((n,v)=>n+String(v.label||'').length+(v.bytes instanceof Uint8Array?v.bytes.length*2:String(v.text||'').length),0);
    if(learningChars+cost>2*1024*1024){learningOmitted++;return;}
    learningChars+=cost;learningSteps.push({...entry,values:(entry.values||[]).map(v=>v.bytes instanceof Uint8Array?{...v,bytes:new Uint8Array(v.bytes)}:{...v})});
  };
  const metadata = (value, label) => {
    const bytes = value == null ? new Uint8Array() : digestCore.toBytes(value);
    if (bytes.length > 16 * 1024 * 1024) throw taskError(`${label}超过16 MiB参数上限，未忽略该参数。`, "HASH_PARAMETER_LIMIT");
    return new Uint8Array(bytes);
  };
  const salt = metadata(payload?.salt, "盐值"), key = metadata(payload?.key, "HMAC密钥");
  const digestSize = digestCore.HASH_LENGTHS[normalized];
  const hash = (captureInternal = false) => {
    // Observe only the first message hash in this request. Key normalization,
    // HMAC outer hashes and later iterations never acquire internal observers.
    const onStep = captureInternal && currentRound === 1 && payload?.learningTrace === true
      ? entry => learn({ ...entry, title: `${mode === "hmac" ? "文件HMAC首轮内部摘要" : "文件摘要首轮"} · ${entry.title}` })
      : undefined;
    const engine = digestCore.createHasher(normalized, globalThis.forge, onStep ? { onStep } : undefined);
    return { update: b => engine.update(b), digest: () => {
      const result = engine.digest();
      if (!(result instanceof Uint8Array) || result.length !== digestSize) throw taskError("摘要引擎返回值类型或长度与所选算法不一致。", "INVALID_DIGEST_RESULT");
      return new Uint8Array(result);
    } };
  };
  const absorb = async (hasher, bytes) => {
    const size = /SHA-384|SHA-512|SHA3|SHAKE|BLAKE2b/.test(normalized) ? 4096 : 65536;
    let yieldedAt = Date.now();
    for (let at = 0; at < bytes.length; at += size) {
      throwIfCancelled(id);
      hasher.update(bytes.subarray(at, at + size));
      if (at + size < bytes.length && Date.now() - yieldedAt >= 16) {
        await new Promise(resolve => setTimeout(resolve, 0));
        throwIfCancelled(id);
        yieldedAt = Date.now();
      }
    }
  };
  let innerPad, outerPad;
  if (mode === "hmac") {
    const blockSize = digestCore.hashBlockSize(normalized);
    let normalizedKey = key;
    if (key.length > blockSize) { const keyHasher = hash(); await absorb(keyHasher, key); normalizedKey = keyHasher.digest(); }
    innerPad = new Uint8Array(blockSize).fill(0x36); outerPad = new Uint8Array(blockSize).fill(0x5c);
    for (let i = 0; i < normalizedKey.length; i++) { innerPad[i] ^= normalizedKey[i]; outerPad[i] ^= normalizedKey[i]; }
    learn({title:'文件HMAC准备密钥',formula:'K₀ = pad_B(K)，若len(K)>B则先K=H(K)；ipad=K₀ XOR 36；opad=K₀ XOR 5C',principle:'长度以字节计算；ipad/opad与文件流参与同一次实际HMAC计算。',values:[{label:'原Key长度',text:String(key.length)},{label:'规范化Key（补零前）',bytes:normalizedKey},{label:'ipad异或结果',bytes:innerPad},{label:'opad异或结果',bytes:outerPad}]});
  }
  // Standard HMAC construction over the existing vetted digest implementations;
  // the file is streamed only in the first round, exactly like the original UI.
  const messageHasher = () => {
    const inner = hash(true); if (innerPad) inner.update(innerPad);
    return { update: bytes => inner.update(bytes), digest: () => {
      const value = inner.digest(); if (!outerPad) return value;
      const outer = hash(); outer.update(outerPad); outer.update(value); const result=outer.digest();
      learn({title:`文件HMAC第${currentRound}轮内外摘要`,formula:'inner=H(ipad || M)；R=H(opad || inner)',principle:'inner和R来自本轮实际流式摘要，未再次读取文件或重算。',values:[{label:'内部摘要inner',bytes:value},{label:'本轮HMAC',bytes:result}]});
      return result;
    } };
  };
  learn({title:'组织文件摘要首轮输入',formula:saltMode==='prefix'?'M₁ = Salt || FileBytes':saltMode==='suffix'?'M₁ = FileBytes || Salt':'M₁ = FileBytes',principle:'首轮按文件顺序增量读取，盐仅在首轮使用；工作线程不为学习过程重新读取文件。',values:[{label:'文件实际字节数',text:String(file.size)},{label:'本次使用盐字节数',text:String(saltMode==='none'?0:salt.length)},{label:'总迭代次数',text:String(iterations)}]});
  learn({title:'本次内部步骤采集范围',formula:mode==='hmac'?'首轮内部流 = ipad || M₁':'首轮内部流 = M₁',principle:"仅首轮实际输入流的首个分组展开对应算法的内部轮次，并记录该次摘要的真实填充和最终链接值。HMAC首分组是ipad，不冒充文件原文；密钥规范化、外层摘要及后续迭代不展开内部轮次。后续计算照常完成；学习明细最多512步、2 MiB，超出时列明省略数量，最终结果以结果区完整摘要为准。",values:[{label:'实际总迭代次数',text:String(iterations)},{label:'采集内部过程的迭代',text:'第1轮'},{label:'未展开内部过程的后续迭代次数',text:String(iterations-1)}]});
  let hasher;
  try { hasher = messageHasher(); }
  catch (error) { throw taskError(error?.message || String(error), "HASH_INIT_FAILED"); }
  if (saltMode === "prefix") await absorb(hasher, salt);

  const startedAt = Date.now();
  let offset = 0;
  let chunks = 0;
  if (file.size === 0) self.postMessage({ type: "progress", id, progress: 0 });
  while (offset < file.size) {
    throwIfCancelled(id);
    const end = Math.min(file.size, offset + HASH_CHUNK_SIZE);
    const buffer = await file.slice(offset, end).arrayBuffer();
    throwIfCancelled(id);
    let actualSize;
    try { actualSize = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get.call(buffer); }
    catch { throw taskError("文件分块未返回ArrayBuffer，未采用本次结果。", "SHORT_FILE_READ"); }
    if (actualSize !== end - offset) throw taskError(`文件分块读取长度不一致：需要${end - offset}字节，实际${actualSize}字节；未报告完整处理。`, "SHORT_FILE_READ");
    await absorb(hasher, new Uint8Array(buffer));
    learn({title:`读取并吸收文件第${chunks+1}片`,formula:'HashState ← update(FileBytes[start:end])',principle:'连续字节片送入同一个摘要状态；这里记录文件读取边界，不把独立分片摘要冒充文件摘要。',values:[{label:'起始偏移（含）',text:String(offset)},{label:'结束偏移（不含）',text:String(end)},{label:'本片实际字节数',text:String(actualSize)}]});
    offset += actualSize;
    chunks += 1;
    await yieldProgress(id, (iterations > 1 ? 0.85 : 1) * offset, file.size);
  }
  throwIfCancelled(id);
  if (saltMode === "suffix") await absorb(hasher, salt);
  let digest = hasher.digest();
  learn({title:'文件摘要第1轮结果',formula:mode==='hmac'?'R₁=HMAC(K,M₁)':'R₁=H(M₁)',principle:'包含完整文件输入以及所选首轮盐值。',values:[{label:'R₁',bytes:digest}]});
  for (let round = 1; round < iterations; round++) {
    if (round % 32 === 1) await yieldProgress(id, 0.85 + (round / iterations) * 0.15, 1);
    throwIfCancelled(id);currentRound=round+1;const previous=digest; hasher = messageHasher(); hasher.update(digest); digest = hasher.digest();
    learn({title:`文件摘要第${round+1}轮结果`,formula:mode==='hmac'?'Rᵢ=HMAC(K,Rᵢ₋₁)':'Rᵢ=H(Rᵢ₋₁)',principle:'本轮输入是上一轮完整原始摘要字节，不使用编码文本。',values:[{label:'上一轮结果',bytes:previous},{label:'本轮结果',bytes:digest}]});
  }
  throwIfCancelled(id);
  self.postMessage({ type: "progress", id, progress: 1 });
  return {
    fileName: String(file.name || "未命名文件"),
    fileSize: file.size,
    algorithm: normalized,
    mode, saltMode, iterations,
    digestHex: digestCore.bytesToHex(digest),
    digestBase64: digestCore.bytesToBase64(digest),
    chunks,
    elapsedMs: Math.max(0, Date.now() - startedAt),
    execution: "worker-stream",
    ...(payload?.learningTrace===true?{learningSteps,learningOmitted}:{}),
  };
}

async function execute(message) {
  const { id, task, payload } = message;
  activeTasks.add(id);
  try {
    let result;
    if (task === "compare") result = await compareValues(id, payload);
    else if (task === "inspect") result = await inspectValue(id, payload);
    else if (task === "hashFile") result = await hashFile(id, payload);
    else throw taskError(`未知后台任务：${task}`, "UNKNOWN_TASK");
    throwIfCancelled(id);
    self.postMessage({ type: "result", id, result });
  } catch (error) {
    self.postMessage({
      type: "error",
      id,
      error: {
        message: error?.message || String(error),
        code: error?.code || "WORKER_TASK_ERROR",
      },
    });
  } finally {
    cancelledTasks.delete(id); activeTasks.delete(id);
  }
}

self.addEventListener("message", event => {
  const message = event.data || {};
  if (message.type === "cancel" && message.id) {
    if (activeTasks.has(String(message.id))) cancelledTasks.add(String(message.id));
    return;
  }
  if (message.type === "run" && message.id) void execute({ ...message, id: String(message.id) });
});
