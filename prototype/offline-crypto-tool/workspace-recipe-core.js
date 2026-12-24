/* Bounded local byte transformations. No scripts, requests or persistent inputs. */
(() => {
  "use strict";
  const MAX_BYTES = 1024 * 1024, MAX_TOTAL = 8 * MAX_BYTES, MAX_STEPS = 32;
  const encoder = new TextEncoder(), decoder = new TextDecoder("utf-8", { fatal: true });
  const operations = Object.freeze({
    "from-hex": "Hex 解码", "from-base64": "Base64 解码", "to-hex": "转为 Hex 文本",
    "to-base64": "转为 Base64 文本", reverse: "字节逆序", slice: "截取字节", xor: "循环 XOR", digest: "计算摘要",
  });
  function hex(bytes) { return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join(""); }
  function fromHex(value) {
    const text = String(value).replace(/^0x/i, "").replace(/\s/g, "");
    if (text.length % 2 || !/^[\da-f]*$/i.test(text)) throw Error("Hex 必须是完整字节，只接受十六进制和空白。");
    if (text.length > MAX_BYTES * 2) throw Error("单步结果超过 1 MiB。");
    return Uint8Array.from(text.match(/../g) || [], item => parseInt(item, 16));
  }
  function base64(bytes) { let raw = ""; for (let i = 0; i < bytes.length; i += 8192) raw += String.fromCharCode(...bytes.subarray(i, i + 8192)); return btoa(raw); }
  function fromBase64(value) {
    const text = String(value).replace(/\s/g, "");
    if (text.length > Math.ceil(MAX_BYTES / 3) * 4 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)) throw Error("Base64 格式或大小不正确；须使用规范填充。");
    const bytes = Uint8Array.from(atob(text), c => c.charCodeAt(0));
    if (base64(bytes) !== text) throw Error("Base64 存在非零填充位。");
    return bytes;
  }
  function input(value, format = "字符串") {
    if (String(value).length > MAX_BYTES * 2) throw Error("输入超过本地操作链限制。");
    if (!["字符串", "十六进制", "Base64"].includes(format)) throw Error("输入编码未支持，不按字符串猜测。");
    const bytes = format === "十六进制" ? fromHex(value) : format === "Base64" ? fromBase64(value) : encoder.encode(validUnicode(String(value)));
    if (bytes.length > MAX_BYTES) throw Error("输入解码后最多 1 MiB。");
    return bytes;
  }

  function strictJson(text, maximum) {
    if (typeof text !== 'string' || text.length > maximum || new TextEncoder().encode(text).length > maximum) throw Error('JSON输入超过本入口大小限制。');
    // First validate the grammar. Only then scan member names before returning
    // the parsed value; JSON.parse alone would lose duplicate-name evidence.
    const parsed = JSON.parse(text);
    let p = 0, nodes = 0;
    const ws = () => { while (p < text.length && /[\x20\t\r\n]/.test(text[p])) p++; };
    function string() {
      const start = p++;
      while (p < text.length) {
        const c = text[p++];
        if (c === '"') return JSON.parse(text.slice(start, p));
        if (c === '\\') p++;
      }
      throw Error('JSON字符串未闭合。');
    }
    function visit(depth, path) {
      if (depth > 32 || ++nodes > 10000) throw Error('JSON超过32层或10000项限制。');
      ws();
      if (text[p] === '"') { string(); return; }
      if (text[p] === '{') {
        p++; ws(); const names = new Set();
        if (text[p] === '}') { p++; return; }
        for (;;) {
          ws(); const key = string();
          if (names.has(key)) throw Object.assign(Error(`${path}：重复JSON字段 ${key.slice(0, 80)}，未选择其中任意一项。`), { jsonPath: path, stepIndex: /^\$\[(\d+)\]$/.test(path) ? Number(/^\$\[(\d+)\]$/.exec(path)[1]) : undefined });
          names.add(key); ws(); p++; visit(depth + 1, `${path}.${key.slice(0, 80)}`); ws();
          if (text[p++] === '}') return;
        }
      }
      if (text[p] === '[') {
        p++; ws(); let index = 0;
        if (text[p] === ']') { p++; return; }
        for (;;) { visit(depth + 1, `${path}[${index++}]`); ws(); if (text[p++] === ']') return; }
      }
      const m = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(text.slice(p));
      if (!m) throw Error('JSON值无效。'); p += m[0].length;
    }
    visit(0, '$'); return parsed;
  }
  function validUnicode(text) {
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) { const d = text.charCodeAt(++i); if (!(d >= 0xdc00 && d <= 0xdfff)) throw Error('输入含未配对Unicode代理项，未替换原字节。'); }
      else if (c >= 0xdc00 && c <= 0xdfff) throw Error('输入含未配对Unicode代理项，未替换原字节。');
    }
    return text;
  }
  function recipe(value) {
    const steps = typeof value === "string" ? strictJson(value, 65536) : value;
    if (!Array.isArray(steps) || steps.length < 1 || steps.length > MAX_STEPS) throw Error("操作链须包含 1–32 步。");
    return Array.from(steps, (step, i) => {
      const fail = message => { throw Object.assign(Error(`第 ${i + 1} 步：${message}`), { stepIndex: i, fieldId: 'recipe' }); };
      if (!step || typeof step !== 'object' || Array.isArray(step) || !Object.hasOwn(step, 'op')) fail('操作不受支持。');
      const op = step.op;
      if (typeof op !== 'string' || !Object.hasOwn(operations, op)) fail('op必须是受支持操作的字符串，不接受数组、对象或隐式转换。');
      if (Object.keys(step).some(k => !['op', 'arg'].includes(k))) fail('含未知字段。');
      const arg = step.arg === undefined ? '' : step.arg;
      if (typeof arg !== 'string' || arg.length > 8192) fail('参数须为最多8192字符的文本。');
      try { validUnicode(arg); } catch (e) { fail(e.message); }
      if (!['slice', 'xor', 'digest'].includes(op) && arg !== '') fail('本步骤不使用参数，请清空arg；不会静默忽略。');
      return { op, arg };
    });
  }

  async function run(value, steps, adapters = {}) {
    const plan = recipe(steps);
    const stopAfter = adapters.stopAfter === undefined ? plan.length : adapters.stopAfter;
    if (!Number.isSafeInteger(stopAfter) || stopAfter < 1 || stopAfter > plan.length) throw Error("运行终点须为当前配方中的步骤序号。");
    if (!(value instanceof Uint8Array)) throw Error("操作链输入必须为Uint8Array字节，未转换缺失值或数字。");
    let bytes = new Uint8Array(value), total = bytes.length;
    if (bytes.length > MAX_BYTES) throw Error("输入解码后最多 1 MiB。");
    const results = [];
    for (const [i, step] of plan.slice(0, stopAfter).entries()) {
      if (adapters.cancelled?.()) throw Error("操作链已取消。");
      const before = bytes.length;
      try {
        switch (step.op) {
          case "from-hex": bytes = fromHex(decoder.decode(bytes)); break;
          case "from-base64": bytes = fromBase64(decoder.decode(bytes)); break;
          case "to-hex": if (bytes.length > MAX_BYTES / 2) throw Error("Hex 文本超过 1 MiB。"); bytes = encoder.encode(hex(bytes)); break;
          case "to-base64": if (4 * Math.ceil(bytes.length / 3) > MAX_BYTES) throw Error("Base64 文本超过 1 MiB。"); bytes = encoder.encode(base64(bytes)); break;
          case "reverse": bytes.reverse(); break;
          case "slice": {
            const match = /^(\d+)\s*:\s*(\d*)$/.exec(step.arg.trim());
            if (!match) throw Error("截取参数为起点:终点（从 0 起，不含终点；终点可空）。");
            const start = Number(match[1]), end = match[2] === "" ? bytes.length : Number(match[2]);
            if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start > end || end > bytes.length) throw Error("截取范围超出本步字节长度。");
            bytes = bytes.slice(start, end); break;
          }
          case "xor": {
            const key = fromHex(step.arg);
            if (!key.length || key.length > 4096) throw Error("XOR 密钥须为 1–4096 字节 Hex。");
            bytes = bytes.map((b, j) => b ^ key[j % key.length]); break;
          }
          case "digest": {
            if (!["SM3", "SHA-256", "SHA-384", "SHA-512", "SHA-1", "MD5"].includes(step.arg)) throw Error("请选择支持的摘要算法。");
            if (!adapters.digest) throw Error("摘要引擎不可用。");
            const value = await adapters.digest(step.arg, new Uint8Array(bytes));
            const required = { SM3: 32, 'SHA-256': 32, 'SHA-384': 48, 'SHA-512': 64, 'SHA-1': 20, MD5: 16 }[step.arg];
            if (!(value instanceof Uint8Array) || value.length !== required) throw Error(`摘要引擎必须返回${required}字节Uint8Array，未采用缺失或畸形结果。`);
            bytes = new Uint8Array(value); break;
          }
          default: throw Error("本步骤没有执行规则，未将未执行的操作报告为完成。");
        }
        if (bytes.length > MAX_BYTES || (total += bytes.length) > MAX_TOTAL) throw Error("中间结果总计最多 8 MiB，每步最多 1 MiB；请拆分配方。");
        results.push({ index: i + 1, operation: operations[step.op], inputBytes: before, outputBytes: bytes.length, hex: hex(bytes), base64: base64(bytes) });
        adapters.progress?.(i + 1, stopAfter);
        if (adapters.yield) await adapters.yield();
      } catch (error) { throw Object.assign(Error(`第 ${i + 1} 步（${operations[step.op]}）：${error.message}`), { stepIndex: i, fieldId: "recipe" }); }
    }
    if (adapters.cancelled?.()) throw Error("操作链已取消。");
    const partial = stopAfter < plan.length;
    return { schemaVersion: 1, status: partial ? "partial" : "completed", summary: partial ? `已执行 ${stopAfter}/${plan.length} 步；后续 ${plan.length-stopAfter} 步未执行。当前结果 ${bytes.length} 字节。` : `已完成 ${plan.length} 步；最终结果 ${bytes.length} 字节。`, executedSteps: stopAfter, totalSteps: plan.length, recipe: plan, steps: results, outputHex: hex(bytes), outputBase64: base64(bytes), limitations: ["只验证本地步骤执行，不推断加密算法或攻击是否成立。", "报告保留实际步骤参数和中间结果；执行完成不代表已证明密码分析条件成立。"] };
  }
  const api = Object.freeze({ operations, recipe, input, run, hex, fromHex, base64, fromBase64, limits: { bytes: MAX_BYTES, aggregate: MAX_TOTAL, steps: MAX_STEPS } });
  (typeof window !== "undefined" ? window : globalThis).WorkspaceRecipeCore = api;
})();
