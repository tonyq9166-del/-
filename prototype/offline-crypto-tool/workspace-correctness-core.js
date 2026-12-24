/* Shared byte/parameter/structure contracts. No substitute cryptography.
 * RFC 5705 section 4; RFC 3161 Accuracy (IMPLICIT TAGS).
 * DER semantics reuse WorkspaceAsn1Builder.inspect, including its scope warnings.
 */
((scope) => {
  'use strict';
  const fail = (message, code = 'INPUT_INVALID', fieldId) => {
    const e = new Error(message); e.code = code; e.fieldId = fieldId; throw e;
  };
  const copy = value => {
    if (!(value instanceof Uint8Array)) fail('需要字节数据。');
    return new Uint8Array(value);
  };
  function integer(value, { defaultValue, min = 1, max = 4096, fieldId, label = '参数' } = {}) {
    const text = value == null ? '' : String(value).trim();
    const n = text === '' ? defaultValue : /^\d+$/.test(text) ? Number(text) : NaN;
    if (!Number.isSafeInteger(n) || n < min || n > max) fail(`${label}必须为 ${min} 至 ${max} 的十进制整数；未自动修正输入。`, 'INPUT_INVALID', fieldId);
    return n;
  }
  function modPow(base, exponent, modulus) {
    if ([base, exponent, modulus].some(x => typeof x !== 'bigint')) fail('模幂参数必须为整数。');
    if (modulus <= 0n) fail('模数必须大于零。', 'INPUT_INVALID', 'modulus');
    if (exponent < 0n) fail('模幂不接受负指数；请使用求逆运算。', 'INPUT_INVALID', 'exponent');
    let result = 1n % modulus, b = ((base % modulus) + modulus) % modulus, e = exponent;
    while (e > 0n) { if (e & 1n) result = result * b % modulus; e >>= 1n; b = b * b % modulus; }
    return result;
  }
  function utf8(value) {
    try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(copy(value)); }
    catch { return fail('数据不是有效 UTF-8，不能无损显示为字符串；请改用十六进制或 Base64。', 'LOSSY_TEXT'); }
  }
  function exporterSeed(client, server, context, provided) {
    client = copy(client); server = copy(server); context = copy(context);
    if (client.length !== 32) fail('Client Random 必须为32字节。', 'INPUT_INVALID', 'clientRandom');
    if (server.length !== 32) fail('Server Random 必须为32字节。', 'INPUT_INVALID', 'serverRandom');
    if (typeof provided !== 'boolean') fail('请明确是否提供 Context。');
    if (!provided && context.length) fail('未使用 Context 时不能填写 Context 数据。', 'INPUT_INVALID', 'context');
    if (context.length > 65535) fail('Context 超过65535字节。', 'INPUT_INVALID', 'context');
    const out = new Uint8Array(64 + (provided ? 2 + context.length : 0));
    out.set(client); out.set(server, 32);
    if (provided) { out[64] = context.length >>> 8; out[65] = context.length & 255; out.set(context, 66); }
    return out;
  }
  function exporterLabel(value, tls13 = false) {
    const label = String(value ?? '');
    if (!/^[\x20-\x7e]+$/.test(label)) fail('Exporter Label 必须为非空可打印 ASCII。', 'INPUT_INVALID', 'exporterLabel');
    if ((!tls13 && ['client finished', 'server finished', 'master secret', 'key expansion'].some(x => label.startsWith(x))) || (tls13 && label.length > 249)) fail('Exporter Label 为保留标签或超过TLS 1.3标签长度上限。', 'INPUT_INVALID', 'exporterLabel');
    return label;
  }
  const ASN1_LIMITS = Object.freeze({ depth: 128, nodes: 100000 });
  function parseAsn1(value, start = 0, limit = value.length, initialDepth = 0, single = false) {
    if (!(value instanceof Uint8Array) || !Number.isSafeInteger(start) || !Number.isSafeInteger(limit) || start < 0 || limit > value.length || start > limit) fail('ASN.1输入或边界无效。');
    let count = 0, maximumDepth = initialDepth;
    function read(offset, end, depth) {
      if (depth > ASN1_LIMITS.depth || ++count > ASN1_LIMITS.nodes) fail('ASN.1超过深度128/10万节点预算，未完成解析。', 'ASN1_BUDGET');
      maximumDepth = Math.max(maximumDepth, depth);
      const origin = offset;
      if (offset + 2 > end) fail(`ASN.1 @${offset} 头部截断。`, 'ASN1_TRUNCATED');
      const tagByte = value[offset++], tagClass = tagByte >>> 6, constructed = !!(tagByte & 32);
      let tagNumber = tagByte & 31;
      if (tagNumber === 31) {
        tagNumber = 0; let n = 0, b;
        do { if (offset >= end || ++n > 6) fail(`ASN.1 @${origin} 高标签号截断或过长。`); b = value[offset++]; tagNumber = tagNumber * 128 + (b & 127); } while (b & 128);
      }
      if (offset >= end) fail(`ASN.1 @${origin} 缺少长度。`);
      const first = value[offset++], indefinite = first === 128; let length = first;
      if (first > 128) {
        const n = first & 127;
        if (n > 6 || offset + n > end) fail(`ASN.1 @${origin} 长度编码截断或过长。`);
        length = 0; for (let i = 0; i < n; i++) length = length * 256 + value[offset++];
      }
      if (tagClass === 0 && tagNumber === 0) fail(`ASN.1 @${origin} EOC只能结束不定长容器。`);
      if (indefinite && !constructed) fail(`ASN.1 @${origin} 原始类型不能使用不定长。`);
      const valueStart = offset;
      if (!indefinite && length > end - valueStart) fail(`ASN.1 @${origin} 内容越界。`, 'ASN1_TRUNCATED');
      const node = { start: origin, headerLength: offset - origin, tagByte, tagNumber, tagClass, constructed,
        length: indefinite ? 0 : length, valueStart, valueEnd: indefinite ? valueStart : valueStart + length,
        next: indefinite ? valueStart : valueStart + length, indefinite, depth, children: [] };
      if (constructed) {
        const bound = indefinite ? end : node.valueEnd; let closed = !indefinite;
        while (offset < bound) {
          if (indefinite && offset + 1 < bound && value[offset] === 0 && value[offset + 1] === 0) {
            node.valueEnd = offset; node.length = offset - valueStart; node.next = offset + 2; closed = true; break;
          }
          const child = read(offset, bound, depth + 1); node.children.push(child.node); offset = child.next;
        }
        if (!closed) fail(`ASN.1 @${origin} 不定长容器缺少EOC。`, 'ASN1_TRUNCATED');
      } else if (tagClass === 0 && [3, 4].includes(tagNumber) && length > 2 && depth < 8) {
        // Preserve the existing optional embedded-DER navigation, but do not
        // treat arbitrary OCTET STRING contents as required ASN.1 syntax.
        const nestedStart = valueStart + (tagNumber === 3 ? 1 : 0);
        if ((tagNumber !== 3 || value[valueStart] === 0) && [48, 49].includes(value[nestedStart])) {
          let p = nestedStart; const children = [];
          try { while (p < node.valueEnd) { const child = read(p, node.valueEnd, depth + 1); children.push(child.node); p = child.next; } node.children = children; }
          catch (e) { if (e.code === 'ASN1_BUDGET') throw e; }
        }
      }
      return { node, next: node.next };
    }
    const roots = []; let offset = start;
    while (offset < limit) { const item = read(offset, limit, initialDepth); roots.push(item.node); offset = item.next; if (single) break; }
    return { roots, offset, nodeCount: count, maximumDepth };
  }
  function derStatus(value, inspect) {
    if (typeof inspect !== 'function') return { status: 'not-checked', strictDer: false, issues: ['严格DER检查模块未加载。'] };
    try {
      const result = inspect(copy(value)), warnings = [...result.warnings];
      const stack = [result.root];
      while (stack.length) {
        const n = stack.pop();
        if (n.cls !== 0) warnings.push('上下文/应用/私有标签的隐式类型及DEFAULT约束需要ASN.1模式。');
        if (n.constructed) stack.push(...n.children);
      }
      const issues = [...new Set(warnings)];
      return { status: issues.length ? 'schema-required' : 'checked-subset', strictDer: issues.length === 0,
        scope: '已实现基本类型的DER编码规则；不代表特定标准结构或签名有效', issues };
    } catch (e) {
      return { status: /预算|最多|超过.*MiB/.test(e.message) ? 'not-checked' : 'invalid', strictDer: false, issues: [e.message] };
    }
  }
  function completeCbor(value) {
    if (!(value instanceof Uint8Array) || !value.length) return false;
    let at = 0, count = 0;
    function item(depth = 0, chunkMajor = -1) {
      if (depth > 128 || ++count > 100000 || at >= value.length) throw Error();
      const head = value[at++], major = head >>> 5, ai = head & 31;
      if (chunkMajor >= 0 && (major !== chunkMajor || ai === 31)) throw Error();
      if (ai === 31) {
        if (![2, 3, 4, 5].includes(major)) throw Error(); let n = 0;
        while (at < value.length && value[at] !== 255) { item(depth + 1, major <= 3 ? major : -1); n++; }
        if (at >= value.length || (major === 5 && n % 2)) throw Error(); at++; return;
      }
      if (ai >= 28) throw Error();
      let length = ai;
      if (ai >= 24) {
        const bytes = 2 ** (ai - 24); if (at + bytes > value.length) throw Error();
        if (major === 7) {
          // RFC 8949 section 3.3: F8 followed by 00..1f is not well-formed.
          // This is not the optional preferred-serialization rule for integers.
          if (ai === 24 && value[at] < 32) throw Error();
          at += bytes; return;
        }
        if (major === 0 || major === 1 || major === 6) {
          // Integer/tag arguments are values, not allocation lengths. All uint64
          // encodings fit the wire format, including tags above 2^53 - 1. An
          // unrecognised tag remains only a candidate, not validated semantics.
          at += bytes;
          if (major === 6) item(depth + 1);
          return;
        }
        let n = 0n; for (let i = 0; i < bytes; i++) n = n * 256n + BigInt(value[at++]);
        if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw Error(); length = Number(n);
      }
      if (major === 2 || major === 3) {
        if (length > value.length - at) throw Error();
        if (major === 3) utf8(value.subarray(at, at + length)); at += length;
      } else if (major === 4 || major === 5) {
        const n = length * (major === 5 ? 2 : 1); if (n > value.length - at) throw Error();
        for (let i = 0; i < n; i++) item(depth + 1);
      } else if (major === 6) item(depth + 1);
    }
    try { item(); return at === value.length; } catch { return false; }
  }
  function signedInteger(value) {
    const a = copy(value); if (!a.length) fail('INTEGER内容不能为空。');
    if (a.length > 1 && ((a[0] === 0 && !(a[1] & 128)) || (a[0] === 255 && (a[1] & 128)))) fail('INTEGER不是最短补码。');
    let n = 0n; for (const b of a) n = n * 256n + BigInt(b);
    return a[0] & 128 ? n - (1n << BigInt(a.length * 8)) : n;
  }
  function accuracy(node) {
    if (!node || node.tagClass !== 0 || node.tagNumber !== 16) fail('Accuracy必须为SEQUENCE。');
    let previous = -1; const parts = [];
    for (const child of node.children || []) {
      const order = child.tagClass === 0 && child.tagNumber === 2 ? 0 : child.tagClass === 2 && [0, 1].includes(child.tagNumber) ? child.tagNumber + 1 : -1;
      if (order < 0 || order <= previous || child.constructed) fail('Accuracy字段重复、乱序或未使用IMPLICIT整数。');
      previous = order; const n = signedInteger(child.value);
      if (n < 0n || (order > 0 && (n < 1n || n > 999n))) fail('Accuracy秒数必须非负，millis/micros必须为1至999。');
      parts.push(`${['seconds', 'millis', 'micros'][order]}=${n}`);
    }
    return parts.join('，') || 'seconds=0，millis=0，micros=0';
  }
  function groupTcp(frames) {
    const current = new Map(), groups = [];
    for (const frame of frames) {
      const p = frame.parsed || {}; if (p.layer4 !== 'TCP') continue;
      const left = JSON.stringify([p.srcIp || '', Number(p.srcPort)]), right = JSON.stringify([p.dstIp || '', Number(p.dstPort)]);
      const endpoints = [left, right].sort(), tupleKey = endpoints.join(' <-> '), direction = left === endpoints[0] ? 0 : 1;
      const flags = Number(p.flags || 0), syn = !!(flags & 2), ack = !!(flags & 16), seq = Number(p.sequence);
      let g = current.get(tupleKey);
      const pureSyn = syn && !ack;
      const retransmittedSyn = g && !g.closed && pureSyn && g.syn[direction] === seq;
      const simultaneousOpen = g && pureSyn && !g.closed && !g.sawPayload && g.syn[direction] == null && g.syn[1 - direction] != null;
      if (!g || (pureSyn && !retransmittedSyn && !simultaneousOpen)) {
        const instance = (g?.instance || 0) + 1;
        g = { key: `${tupleKey} #${instance}`, tupleKey, instance, frames: [], syn: [null, null], fins: new Set(), closed: false, sawPayload: false, incompleteStart: !pureSyn };
        current.set(tupleKey, g); groups.push(g);
      }
      if (pureSyn) g.syn[direction] = Number.isFinite(seq) ? seq : null;
      g.frames.push(frame); if (p.payload?.length) g.sawPayload = true;
      if (flags & 1) g.fins.add(direction);
      if ((flags & 4) || g.fins.size === 2) g.closed = true;
    }
    return groups.map(({ syn, fins, sawPayload, ...g }) => g);
  }
  // Keep variable-length user input separately from fixed algorithm outputs.
  // Invalid/blank user values are preserved for the normal validator to reject,
  // never silently replaced by a default or clamped.
  function lengthState(previous, options) {
    const { mode, defaultValue, fixedValue, value = '', edited = false, reset = false, restored = false } = options;
    if (!['fixed', 'exporter', 'key-block'].includes(mode)) fail('输出长度模式无效。');
    const manual = Object.create(null);
    for (const key of ['exporter', 'key-block']) {
      if (typeof previous?.manual?.[key] === 'string') manual[key] = previous.manual[key];
    }
    if (previous && previous.mode !== 'fixed' && !reset && (edited || String(value) !== previous.value)) manual[previous.mode] = String(value);
    if (!previous && mode !== 'fixed' && (edited || restored) && !reset) manual[mode] = String(value);
    if (reset) delete manual[mode];
    const hasManual = Object.hasOwn(manual, mode);
    return { version: 1, mode, manual, origin: mode === 'fixed' ? 'fixed' : hasManual ? 'manual' : 'auto',
      value: mode === 'fixed' ? String(fixedValue) : hasManual ? manual[mode] : String(defaultValue) };
  }
  scope.WorkspaceCorrectness = Object.freeze({ integer, modPow, utf8, exporterSeed, exporterLabel,
    parseAsn1, derStatus, completeCbor, accuracy, signedInteger, groupTcp, ASN1_LIMITS, lengthState });
})(globalThis);
