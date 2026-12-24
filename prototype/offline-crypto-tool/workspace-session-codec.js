/* Versioned offline workspace value graph + raw attachments. SHA-256 checks
 * corruption, not authorship or trust. No extraction paths, Base64 or network.
 * Typed arrays/DataView are native binary values: bytes, type, offset, length,
 * and backing-buffer aliasing. Ad-hoc properties on views are not workspace
 * state; put such metadata in a plain wrapper. Never enumerate binary indices.
 * Other native objects reject custom properties. Plain object/array data properties
 * are retained, including non-enumerable ones; accessors are never evaluated. */
((scope) => {
  'use strict';
  const FORMAT = 'offline-crypto-tool.workspace-container', VERSION = 1, HEADER_BYTES = 64;
  const MAGIC = Uint8Array.of(79, 67, 84, 87, 83, 80, 0, 0);
  const limits = Object.freeze({ containerBytes: 8 * 1024 ** 3, manifestBytes: 32 * 1024 ** 2,
    nodes: 100000, entries: 500000, arrayLength: 1000000, attachments: 10000,
    bufferBytes: 256 * 1024 ** 2, totalBufferBytes: 512 * 1024 ** 2,
    bigintDigits: 100000, chunkBytes: 1024 * 1024 });
  const forbidden = new Set(['__proto__', 'prototype', 'constructor']);
  const encoder = new TextEncoder(), decoder = new TextDecoder('utf-8', { fatal: true });
  const viewNames = ['Int8Array','Uint8Array','Uint8ClampedArray','Int16Array','Uint16Array',
    'Int32Array','Uint32Array','Float32Array','Float64Array','BigInt64Array','BigUint64Array','DataView'];
  if (typeof scope.Float16Array === 'function') viewNames.push('Float16Array');
  const views = new Map(viewNames.filter(name => typeof scope[name] === 'function').map(name => [name, scope[name]]));
  const numberNames = new Set(['NaN', 'Infinity', '-Infinity', '-0']);
  // Browser Blob/File have no own fields; Node uses private Symbol keys. Accept
  // only the exact intrinsic symbols observed on fresh values in this runtime.
  const blobSymbols = new Set(Reflect.ownKeys(new Blob()).filter(key => typeof key === 'symbol'));
  const fileSymbols = typeof File === 'function' ? new Set(Reflect.ownKeys(new File([], '')).filter(key => typeof key === 'symbol')) : new Set();
  const fail = (code, message) => { throw Object.assign(new Error(message), { code }); };
  const requireThat = (ok, message, code = 'INVALID_CONTAINER') => { if (!ok) fail(code, message); };
  const integer = (value, max = Number.MAX_SAFE_INTEGER) => Number.isSafeInteger(value) && value >= 0 && value <= max;
  const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
  const own = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
  // Only packets created by the local TCP parser may replace these two display
  // accessors with immutable bytes. Never execute or generally allow getters.
  const tcpPackets = new WeakMap();
  const typedArrayLength = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'length').get;
  function packetByteLength(bytes) {
    requireThat(bytes instanceof Uint8Array && Object.getPrototypeOf(bytes) === Uint8Array.prototype,
      'TCP 报文字节类型无效。', 'UNSUPPORTED_VALUE');
    // Typed-array instances may shadow intrinsic properties. Never obtain the
    // payload size through such a user-defined getter, or enumerate byte keys.
    for (const key of ['length','buffer','byteOffset','byteLength'])
      requireThat(!Object.getOwnPropertyDescriptor(bytes, key)?.get && !Object.getOwnPropertyDescriptor(bytes, key)?.set,
        'TCP 报文字节包含自定义访问器，未执行该访问器。', 'UNSUPPORTED_VALUE');
    return typedArrayLength.call(bytes);
  }
  function registerTcpPacket(packet, bytes) {
    const length = packetByteLength(bytes);
    requireThat(packet && Object.getPrototypeOf(packet) === Object.prototype && bytes instanceof Uint8Array &&
      Object.getPrototypeOf(bytes) === Uint8Array.prototype && Object.getOwnPropertyDescriptor(packet, 'payloadLength')?.value === length,
    'TCP 报文字节或长度无效。', 'UNSUPPORTED_VALUE');
    const display = {};
    for (const key of ['hex', 'preview']) {
      const descriptor = Object.getOwnPropertyDescriptor(packet, key);
      requireThat(descriptor && typeof descriptor.get === 'function' && !descriptor.set && descriptor.configurable,
        'TCP 报文展示访问器无效。', 'UNSUPPORTED_VALUE');
      display[key] = descriptor;
    }
    tcpPackets.set(packet, { bytes, length, display });
    return packet;
  }
  function registeredPacket(packet) {
    const record = tcpPackets.get(packet);
    if (!record) return null;
    requireThat(Object.getOwnPropertyDescriptor(packet, 'payloadLength')?.value === packetByteLength(record.bytes) &&
      Object.getOwnPropertyDescriptor(packet, 'payloadLength')?.value === record.length,
      'TCP 报文字节长度已变化。', 'UNSUPPORTED_VALUE');
    for (const key of ['hex', 'preview']) {
      const descriptor = Object.getOwnPropertyDescriptor(packet, key), expected = record.display[key];
      requireThat(descriptor && descriptor.get === expected.get && descriptor.set === expected.set &&
        descriptor.enumerable === expected.enumerable && descriptor.configurable === expected.configurable,
      'TCP 报文展示访问器已变化，未执行该访问器。', 'UNSUPPORTED_VALUE');
    }
    return record;
  }
  function installPacketDisplay(packet, bytes, display) {
    const getters = {
      hex() {
        // A requested packet only, never the whole capture. Avoid per-byte
        // Array.from arrays while preserving the original uppercase display.
        let text = ''; for (const byte of bytes) text += byte.toString(16).padStart(2, '0');
        return text.toUpperCase();
      },
      preview() {
        return typeof scope.tcpPayloadPreview === 'function' ? scope.tcpPayloadPreview(bytes) :
          hex(bytes.subarray(0, 48)).toUpperCase();
      }
    };
    for (const key of ['hex', 'preview']) Object.defineProperty(packet, key,
      { get: getters[key], enumerable: display[key], configurable: true });
    registerTcpPacket(packet, bytes);
  }
  // Native file pickers can return mixed-case MIME labels. Blob/File
  // constructors lowercase these labels; only that representation is
  // canonicalized, never a file byte or ordinary report/header string.
  function fileMime(value) {
    requireThat(typeof value === 'string' && /^[\x20-\x7e]*$/.test(value), '附件 MIME 编码无效。');
    return value.toLowerCase();
  }
  function exact(value, names) {
    requireThat(value !== null && typeof value === 'object' && !Array.isArray(value), '工作区记录不是对象。');
    const keys = Object.keys(value);
    requireThat(keys.length === names.length && names.every(name => own(value, name)), '工作区记录含未知或缺失字段。');
  }
  function control(options = {}) {
    requireThat(options && typeof options === 'object', '工作区选项无效。', 'INVALID_OPTIONS');
    const { signal, onProgress } = options;
    requireThat(signal === undefined || signal && typeof signal.aborted === 'boolean', '取消信号无效。', 'INVALID_OPTIONS');
    requireThat(onProgress === undefined || typeof onProgress === 'function', '进度回调无效。', 'INVALID_OPTIONS');
    const check = () => { if (signal?.aborted) throw Object.assign(new Error('工作区读写已取消。'), { name: 'AbortError', code: 'ABORT_ERR' }); };
    return { check, report(progress) { check(); onProgress?.(Object.freeze(progress)); check(); } };
  }
  function hasher() {
    const value = scope.WorkspaceDigestCore?.createHasher?.('SHA-256');
    requireThat(value && typeof value.update === 'function' && typeof value.digest === 'function',
      '工作区需要已有 SHA-256 分块摘要引擎；未使用替代摘要。', 'HASH_UNAVAILABLE');
    return value;
  }
  function finishHash(hash) {
    const value = hash.digest();
    requireThat(value instanceof Uint8Array && value.length === 32, 'SHA-256 引擎返回无效结果。', 'HASH_UNAVAILABLE');
    return hex(value);
  }
  async function readChunks(blob, c, phase, consume, extra = {}) {
    c.report({ phase, loadedBytes: 0, totalBytes: blob.size, ...extra });
    for (let offset = 0; offset < blob.size; offset += limits.chunkBytes) {
      c.check();
      const chunk = new Uint8Array(await blob.slice(offset, Math.min(blob.size, offset + limits.chunkBytes)).arrayBuffer());
      c.check();
      requireThat(chunk.length === Math.min(limits.chunkBytes, blob.size - offset), '工作区附件读取不完整。');
      consume(chunk, offset);
      c.report({ phase, loadedBytes: offset + chunk.length, totalBytes: blob.size, ...extra });
      // Keep cancellation and rendering responsive even for memory-backed Blobs.
      await new Promise(resolve => setTimeout(resolve, 0));
      c.check();
    }
  }
  async function hashBlob(blob, c, phase, extra) {
    const hash = hasher();
    await readChunks(blob, c, phase, chunk => hash.update(chunk), extra);
    c.check();
    return finishHash(hash);
  }
  async function samePayload(left, right, c, extra) {
    if (left === right) return true;
    if (left.size !== right.size) return false;
    c.report({ phase: 'encode-compare', loadedBytes: 0, totalBytes: left.size, ...extra });
    for (let offset = 0; offset < left.size; offset += limits.chunkBytes) {
      c.check();
      const end = Math.min(left.size, offset + limits.chunkBytes);
      const a = new Uint8Array(await left.slice(offset, end).arrayBuffer()); c.check();
      const b = new Uint8Array(await right.slice(offset, end).arrayBuffer()); c.check();
      requireThat(a.length === end - offset && b.length === a.length, '工作区附件读取不完整。');
      for (let index = 0; index < a.length; index++) if (a[index] !== b[index]) return false;
      c.report({ phase: 'encode-compare', loadedBytes: end, totalBytes: left.size, ...extra });
      await new Promise(resolve => setTimeout(resolve, 0)); c.check();
    }
    return true;
  }
  function budget() {
    let strings = 0, entries = 0;
    return {
      entry(count = 1) { entries += count; requireThat(entries <= limits.entries, '工作区字段数量超过预算。', 'LIMIT_EXCEEDED'); },
      string(value) {
        requireThat(typeof value === 'string' && value.length <= limits.manifestBytes, '工作区文本超过元数据预算。', 'LIMIT_EXCEEDED');
        // Count a conservative UTF-8/JSON upper bound without allocating a second
        // giant encoded string. The final exact manifest length is checked too.
        let bytes = 2;
        for (let i = 0; i < value.length; i++) {
          const unit = value.charCodeAt(i);
          if (unit === 34 || unit === 92) bytes += 2;
          else if (unit < 32 || unit >= 0xd800 && unit <= 0xdfff) bytes += 6;
          else bytes += unit < 128 ? 1 : unit < 2048 ? 2 : 3;
        }
        strings += bytes;
        requireThat(strings <= limits.manifestBytes, '工作区文本超过元数据预算。', 'LIMIT_EXCEEDED');
      }
    };
  }
  function safeKey(key, b) {
    requireThat(typeof key === 'string' && !forbidden.has(key), '工作区包含不允许的属性键。', 'UNSUPPORTED_VALUE');
    b.string(key);
  }
  function specialNumber(value) { return Number.isNaN(value) ? 'NaN' : value === Infinity ? 'Infinity' : value === -Infinity ? '-Infinity' : '-0'; }
  function capture(snapshot, c) {
    const nodes = [], queue = [], seen = new Map(), textNodes = new Map(), payloads = [], b = budget();
    let payloadBytes = 0, bufferBytes = 0;
    function value(input) {
      b.entry();
      if (input === null || typeof input === 'boolean') return input;
      if (typeof input === 'string') {
        // HAR response bodies and signature material often occur in several
        // retained views. Reference exact immutable strings, not truncated or
        // normalized copies. Keep small labels inline and the same 32 MiB cap.
        if (input.length < 16 * 1024) { b.string(input); return input; }
        if (textNodes.has(input)) return { t: 'ref', id: textNodes.get(input) };
        b.string(input);
        requireThat(nodes.length < limits.nodes, '工作区对象数量超过预算。', 'LIMIT_EXCEEDED');
        const id = nodes.length; textNodes.set(input, id);
        nodes.push({ type: 'text', value: input }); queue.push(null);
        return { t: 'ref', id };
      }
      if (typeof input === 'number') return Number.isFinite(input) && !Object.is(input, -0) ? input : { t: 'number', v: specialNumber(input) };
      if (typeof input === 'undefined') return { t: 'undefined' };
      if (typeof input === 'bigint') {
        const digits = input.toString();
        requireThat(digits.length <= limits.bigintDigits, '工作区大整数超过位数预算。', 'LIMIT_EXCEEDED');
        b.string(digits); return { t: 'bigint', v: digits };
      }
      requireThat(typeof input === 'object', '工作区不能保存函数或 Symbol。', 'UNSUPPORTED_VALUE');
      if (seen.has(input)) return { t: 'ref', id: seen.get(input) };
      requireThat(nodes.length < limits.nodes, '工作区对象数量超过预算。', 'LIMIT_EXCEEDED');
      const id = nodes.length; seen.set(input, id); nodes.push(null); queue.push(input);
      return { t: 'ref', id };
    }
    function properties(input, array = false, skip) {
      const result = [];
      for (const key of Reflect.ownKeys(input)) {
        if (array && key === 'length') continue;
        if (skip?.has(key)) continue;
        safeKey(key, b);
        const descriptor = Object.getOwnPropertyDescriptor(input, key);
        requireThat(descriptor && own(descriptor, 'value'), '工作区不能保存访问器属性。', 'UNSUPPORTED_VALUE');
        result.push([key, value(descriptor.value), descriptor.enumerable]);
      }
      return result;
    }
    function nativeProperties(input, intrinsicSymbols = new Set()) {
      // Standard native objects carry intrinsic state, not application fields.
      requireThat(Reflect.ownKeys(input).every(key => intrinsicSymbols.has(key)), '原生值含自定义属性；请将附加状态放入普通对象。', 'UNSUPPORTED_VALUE');
    }
    function attachment(source) {
      const size = source instanceof ArrayBuffer ? source.byteLength : source.size;
      requireThat(integer(size) && payloadBytes + size <= limits.containerBytes - HEADER_BYTES,
        '工作区附件总量超过 8 GiB 容器预算。', 'LIMIT_EXCEEDED');
      requireThat(payloads.length < limits.attachments, '工作区附件数量超过预算。', 'LIMIT_EXCEEDED');
      const index = payloads.length; payloads.push(source); payloadBytes += size; return index;
    }
    const root = value(snapshot);
    // Capture the entire mutable graph and ArrayBuffers before the first await.
    for (let id = 0; id < queue.length; id++) {
      c.check();
      if (nodes[id]?.type === 'text') continue;
      const input = queue[id], proto = Object.getPrototypeOf(input);
      if (Array.isArray(input)) {
        requireThat(proto === Array.prototype && integer(input.length, limits.arrayLength), '工作区数组类型或长度不受支持。', 'LIMIT_EXCEEDED');
        nodes[id] = { type: 'array', length: input.length, entries: properties(input, true) };
      } else if (proto === Object.prototype || proto === null) {
        const packet = registeredPacket(input);
        nodes[id] = packet ? { type: 'tcp-packet', entries: properties(input, false, new Set(['hex','preview'])),
          bytes: packet.length ? value(packet.bytes) : null,
          display: { hex: packet.display.hex.enumerable, preview: packet.display.preview.enumerable } } :
          { type: 'object', nullPrototype: proto === null, entries: properties(input) };
      } else if (proto === Map.prototype) {
        nativeProperties(input); nodes[id] = { type: 'map', entries: Array.from(input, ([key, item]) => [value(key), value(item)]) };
      } else if (proto === Set.prototype) {
        nativeProperties(input); nodes[id] = { type: 'set', values: Array.from(input, value) };
      } else if (proto === Date.prototype) {
        nativeProperties(input); nodes[id] = { type: 'date', time: value(Date.prototype.getTime.call(input)) };
      } else if (proto === ArrayBuffer.prototype) {
        nativeProperties(input);
        requireThat(!input.resizable, '不支持可变长度 ArrayBuffer，请先固定快照。', 'UNSUPPORTED_VALUE');
        requireThat(input.byteLength <= limits.bufferBytes && (bufferBytes += input.byteLength) <= limits.totalBufferBytes,
          '工作区内存数组超过单项 256 MiB / 总计 512 MiB 预算；大附件请使用 Blob/File。', 'LIMIT_EXCEEDED');
        // Constructing this view also rejects detached buffers.
        // Budget the complete graph before copying any buffer. A huge capture
        // must fail here without first cloning its accepted prefix.
        new Uint8Array(input); // Reject detached buffers without a copy.
        nodes[id] = { type: 'buffer', attachment: attachment(input) };
      } else if (ArrayBuffer.isView(input)) {
        const pair = [...views].find(([, ctor]) => proto === ctor.prototype);
        requireThat(pair, '工作区不支持该数组视图。', 'UNSUPPORTED_VALUE');
        const intrinsic = pair[0] === 'DataView' ? DataView.prototype : Object.getPrototypeOf(Uint8Array.prototype);
        const read = name => Object.getOwnPropertyDescriptor(intrinsic, name).get.call(input);
        const buffer = read('buffer'), byteOffset = read('byteOffset'), byteLength = read('byteLength');
        requireThat(buffer instanceof ArrayBuffer, '工作区不支持共享内存。', 'UNSUPPORTED_VALUE');
        requireThat([...forbidden].every(key => !own(input, key)), '数组视图包含危险属性。', 'UNSUPPORTED_VALUE');
        // Retain shared backing buffers, offsets and view types, including DataView.
        nodes[id] = { type: 'view', name: pair[0], buffer: value(buffer), byteOffset, byteLength };
      } else if (typeof File === 'function' && proto === File.prototype) {
        nativeProperties(input, fileSymbols); b.string(input.name); b.string(input.type);
        requireThat(Number.isSafeInteger(input.lastModified), '工作区文件时间无效。', 'UNSUPPORTED_VALUE');
        nodes[id] = { type: 'file', attachment: attachment(input), name: input.name, mime: fileMime(input.type), lastModified: input.lastModified };
      } else if (proto === Blob.prototype) {
        nativeProperties(input, blobSymbols); b.string(input.type);
        nodes[id] = { type: 'blob', attachment: attachment(input), mime: fileMime(input.type) };
      } else fail('UNSUPPORTED_VALUE', '工作区包含不支持的对象（DOM、类实例、WeakMap 等），未跳过该材料。');
    }
    return { manifest: { format: FORMAT, version: VERSION, root, nodes, attachments: [] }, payloads, payloadBytes };
  }
  async function encode(snapshot, options) {
    const c = control(options); c.check();
    const captured = capture(snapshot, c), { manifest } = captured;
    const payloads = captured.payloads.map(source => {
      c.check(); return source instanceof ArrayBuffer ? new Blob([new Uint8Array(source)]) : source;
    });
    // File/Blob metadata and graph identities stay on separate nodes. Only the
    // immutable byte payload is shared, after both digest and byte comparison.
    const uniquePayloads = [], candidates = new Map(), attachmentIds = [];
    let offset = 0, payloadBytes = 0;
    for (const [index, blob] of payloads.entries()) {
      const sha256 = await hashBlob(blob, c, 'encode-attachment', { attachmentIndex: index, attachmentCount: payloads.length });
      const key = `${blob.size}:${sha256}`, matches = candidates.get(key) || [];
      let shared;
      for (const candidate of matches) if (await samePayload(blob, uniquePayloads[candidate], c,
        { attachmentIndex: index, attachmentCount: payloads.length })) { shared = candidate; break; }
      if (shared === undefined) {
        shared = uniquePayloads.length; uniquePayloads.push(blob); matches.push(shared); candidates.set(key, matches);
        manifest.attachments.push({ offset, size: blob.size, sha256 }); offset += blob.size; payloadBytes += blob.size;
      }
      attachmentIds[index] = shared;
    }
    for (const node of manifest.nodes) if (own(node, 'attachment')) node.attachment = attachmentIds[node.attachment];
    const json = JSON.stringify(manifest);
    requireThat(json.length <= limits.manifestBytes, '工作区清单超过 32 MiB。', 'LIMIT_EXCEEDED');
    const manifestBytes = encoder.encode(json);
    requireThat(manifestBytes.length <= limits.manifestBytes && HEADER_BYTES + manifestBytes.length + payloadBytes <= limits.containerBytes,
      '工作区清单或容器超过容量预算。', 'LIMIT_EXCEEDED');
    const digest = await hashBlob(new Blob([manifestBytes]), c, 'encode-manifest');
    const header = new Uint8Array(HEADER_BYTES), view = new DataView(header.buffer);
    header.set(MAGIC); view.setUint32(8, VERSION, true); view.setUint32(12, 0, true);
    view.setBigUint64(16, BigInt(manifestBytes.length), true); view.setBigUint64(24, BigInt(payloadBytes), true);
    header.set(Uint8Array.from(digest.match(/../g), byte => parseInt(byte, 16)), 32);
    const result = new Blob([header, manifestBytes, ...uniquePayloads], { type: 'application/vnd.offline-crypto-tool.workspace' });
    c.report({ phase: 'done', loadedBytes: result.size, totalBytes: result.size }); return result;
  }
  function validateManifest(manifest, payloadLength, c) {
    exact(manifest, ['format','version','root','nodes','attachments']);
    requireThat(manifest.format === FORMAT && manifest.version === VERSION, '工作区清单版本不支持。', 'UNSUPPORTED_VERSION');
    requireThat(Array.isArray(manifest.nodes) && manifest.nodes.length <= limits.nodes && Array.isArray(manifest.attachments) && manifest.attachments.length <= limits.attachments,
      '工作区对象或附件数量超过预算。', 'LIMIT_EXCEEDED');
    const { nodes, attachments } = manifest, b = budget(), used = new Set(); let offset = 0, bufferBytes = 0;
    for (const part of attachments) {
      exact(part, ['offset','size','sha256']);
      requireThat(integer(part.offset) && integer(part.size) && part.offset === offset && part.size <= payloadLength - offset && /^[a-f0-9]{64}$/.test(part.sha256), '工作区附件范围或摘要无效。');
      offset += part.size;
    }
    requireThat(offset === payloadLength, '工作区附件长度不匹配。');
    function value(item) {
      b.entry();
      if (item === null || typeof item === 'boolean') return;
      if (typeof item === 'string') { b.string(item); return; }
      if (typeof item === 'number') { requireThat(Number.isFinite(item) && !Object.is(item, -0), '工作区数字编码无效。'); return; }
      requireThat(item && typeof item === 'object' && !Array.isArray(item), '工作区值编码无效。');
      if (item.t === 'ref') { exact(item, ['t','id']); requireThat(integer(item.id, nodes.length - 1), '工作区对象引用不存在。'); }
      else if (item.t === 'undefined') exact(item, ['t']);
      else if (item.t === 'number') { exact(item, ['t','v']); requireThat(numberNames.has(item.v), '工作区特殊数字编码无效。'); }
      else if (item.t === 'bigint') { exact(item, ['t','v']); requireThat(typeof item.v === 'string' && item.v.length <= limits.bigintDigits && /^(?:0|-?[1-9]\d*)$/.test(item.v), '工作区大整数编码无效。'); b.string(item.v); }
      else fail('INVALID_CONTAINER', '工作区包含未知值类型。');
    }
    function propertyEntries(node) {
      requireThat(Array.isArray(node.entries), '工作区属性列表无效。'); const keys = new Set();
      for (const entry of node.entries) {
        requireThat(Array.isArray(entry) && entry.length === 3 && typeof entry[2] === 'boolean', '工作区属性编码无效。');
        const [key, item] = entry; safeKey(key, b);
        requireThat(!keys.has(key), '工作区包含重复属性。'); keys.add(key);
        if (node.type === 'array') {
          requireThat(key !== 'length', '数组长度不能作为普通属性。');
          if (/^(?:0|[1-9]\d*)$/.test(key) && Number(key) < 2 ** 32 - 1) requireThat(Number(key) < node.length, '数组索引超出声明长度。');
        }
        value(item);
      }
    }
    value(manifest.root);
    for (const node of nodes) {
      c.check(); requireThat(node && typeof node === 'object' && !Array.isArray(node), '工作区节点无效。');
      if (node.type === 'text') { exact(node, ['type','value']); requireThat(typeof node.value === 'string', '工作区文本节点无效。'); b.string(node.value); }
      else if (node.type === 'object') { exact(node, ['type','nullPrototype','entries']); requireThat(typeof node.nullPrototype === 'boolean', '对象原型标志无效。'); propertyEntries(node); }
      else if (node.type === 'tcp-packet') {
        exact(node, ['type','entries','bytes','display']); propertyEntries(node);
        exact(node.display, ['hex','preview']);
        requireThat(typeof node.display.hex === 'boolean' && typeof node.display.preview === 'boolean' &&
          !node.entries.some(([key]) => key === 'hex' || key === 'preview'), 'TCP 报文展示字段无效。');
        const length = node.entries.find(([key]) => key === 'payloadLength')?.[1];
        requireThat(integer(length, limits.bufferBytes), 'TCP 报文长度无效。');
        if (node.bytes === null) requireThat(length === 0, 'TCP 空报文字节长度不一致。');
        else {
          value(node.bytes);
          const bytes = node.bytes?.t === 'ref' && nodes[node.bytes.id];
          requireThat(bytes?.type === 'view' && bytes.name === 'Uint8Array' && bytes.byteLength === length,
            'TCP 报文字节引用或长度无效。');
        }
      }
      else if (node.type === 'array') { exact(node, ['type','length','entries']); requireThat(integer(node.length, limits.arrayLength), '数组长度超过预算。', 'LIMIT_EXCEEDED'); propertyEntries(node); }
      else if (node.type === 'map') {
        exact(node, ['type','entries']); requireThat(Array.isArray(node.entries), 'Map 条目无效。');
        for (const entry of node.entries) { requireThat(Array.isArray(entry) && entry.length === 2, 'Map 条目无效。'); value(entry[0]); value(entry[1]); }
      } else if (node.type === 'set') { exact(node, ['type','values']); requireThat(Array.isArray(node.values), 'Set 条目无效。'); for (const item of node.values) value(item); }
      else if (node.type === 'date') {
        exact(node, ['type','time']); value(node.time);
        requireThat(typeof node.time === 'number' && Number.isInteger(node.time) && Math.abs(node.time) <= 8640000000000000 || node.time?.t === 'number' && node.time.v === 'NaN', 'Date 时间无效。');
      } else if (node.type === 'view') {
        exact(node, ['type','name','buffer','byteOffset','byteLength']); value(node.buffer);
        const ctor = views.get(node.name), source = node.buffer?.t === 'ref' && nodes[node.buffer.id];
        requireThat(ctor && source?.type === 'buffer' && integer(source.attachment, attachments.length - 1), '数组视图引用无效。');
        const size = attachments[source.attachment]?.size, width = ctor.BYTES_PER_ELEMENT || 1;
        requireThat(integer(node.byteOffset) && integer(node.byteLength) && node.byteOffset % width === 0 && node.byteLength % width === 0 && node.byteOffset <= size && node.byteLength <= size - node.byteOffset, '数组视图范围或对齐无效。');
      } else if (['buffer','blob','file'].includes(node.type)) {
        exact(node, node.type === 'buffer' ? ['type','attachment'] : node.type === 'blob' ? ['type','attachment','mime'] : ['type','attachment','mime','name','lastModified']);
        requireThat(integer(node.attachment, attachments.length - 1), '附件引用无效。'); used.add(node.attachment);
        if (node.type === 'buffer') {
          const size = attachments[node.attachment].size;
          requireThat(size <= limits.bufferBytes && (bufferBytes += size) <= limits.totalBufferBytes, '内存数组超过容量预算。', 'LIMIT_EXCEEDED');
        } else {
          // Earlier versions wrote the picker spelling verbatim. Accept those
          // exact historical labels too; the native constructor handles case.
          b.string(node.mime); fileMime(node.mime);
          if (node.type === 'file') { b.string(node.name); requireThat(Number.isSafeInteger(node.lastModified), '文件时间无效。'); requireThat(typeof File === 'function', '当前环境不能恢复 File。', 'UNSUPPORTED_VALUE'); }
        }
      } else fail('UNSUPPORTED_VALUE', '工作区含未知节点类型，未跳过该材料。');
    }
    requireThat(used.size === attachments.length, '工作区存在未归属的附件。');
  }
  async function decode(container, options) {
    const c = control(options); c.check();
    requireThat(container instanceof Blob, '请提供工作区 Blob/File。');
    requireThat(integer(container.size, limits.containerBytes), '工作区容器超过 8 GiB。', 'LIMIT_EXCEEDED');
    requireThat(container.size >= HEADER_BYTES, '工作区文件头被截断。');
    const header = new Uint8Array(await container.slice(0, HEADER_BYTES).arrayBuffer()); c.check();
    requireThat(header.length === HEADER_BYTES && MAGIC.every((byte, i) => header[i] === byte), '不是支持的工作区容器。');
    const view = new DataView(header.buffer);
    requireThat(view.getUint32(8, true) === VERSION && view.getUint32(12, true) === 0, '工作区容器版本或标志不支持。', 'UNSUPPORTED_VERSION');
    const manifestSize = view.getBigUint64(16, true), payloadSize = view.getBigUint64(24, true);
    requireThat(manifestSize > 0n && manifestSize <= BigInt(limits.manifestBytes) && payloadSize <= BigInt(limits.containerBytes), '工作区清单或附件超过容量预算。', 'LIMIT_EXCEEDED');
    requireThat(BigInt(HEADER_BYTES) + manifestSize + payloadSize === BigInt(container.size), '工作区被截断或含未声明的尾部数据。');
    const bytes = new Uint8Array(Number(manifestSize)), hash = hasher();
    await readChunks(container.slice(HEADER_BYTES, HEADER_BYTES + bytes.length), c, 'decode-manifest', (chunk, offset) => { hash.update(chunk); bytes.set(chunk, offset); });
    requireThat(finishHash(hash) === hex(header.subarray(32)), '工作区清单 SHA-256 不匹配。', 'INTEGRITY_ERROR');
    let manifest;
    try {
      const text = decoder.decode(bytes); manifest = JSON.parse(text);
      // Encoding is canonical JSON. This rejects duplicate keys, noncanonical
      // numbers, replacement UTF-8 and parser-dependent ambiguities.
      requireThat(JSON.stringify(manifest) === text, '工作区清单 JSON 不是规范编码。');
    } catch (error) { if (error.code === 'INVALID_CONTAINER') throw error; fail('INVALID_CONTAINER', '工作区清单不是有效 UTF-8 JSON。'); }
    validateManifest(manifest, Number(payloadSize), c);
    const start = HEADER_BYTES + bytes.length;
    const payloads = manifest.attachments.map(part => container.slice(start + part.offset, start + part.offset + part.size));
    for (const [index, part] of manifest.attachments.entries()) {
      const actual = await hashBlob(payloads[index], c, 'decode-attachment', { attachmentIndex: index, attachmentCount: payloads.length });
      requireThat(actual === part.sha256, `工作区附件 ${index + 1} SHA-256 不匹配。`, 'INTEGRITY_ERROR');
    }
    const buffers = new Map();
    for (const [id, node] of manifest.nodes.entries()) if (node.type === 'buffer') {
      const data = new Uint8Array(payloads[node.attachment].size);
      await readChunks(payloads[node.attachment], c, 'decode-buffer', (chunk, offset) => data.set(chunk, offset), { nodeIndex: id });
      buffers.set(id, data.buffer);
    }
    const result = inflate(manifest, payloads, buffers, c);
    c.report({ phase: 'done', loadedBytes: container.size, totalBytes: container.size }); return result;
  }
  function inflate(manifest, payloads, buffers, c) {
    const values = new Array(manifest.nodes.length);
    for (const [id, node] of manifest.nodes.entries()) {
      c.check();
      if (node.type === 'text') values[id] = node.value;
      else if (node.type === 'object') values[id] = node.nullPrototype ? Object.create(null) : {};
      else if (node.type === 'tcp-packet') values[id] = {};
      else if (node.type === 'array') values[id] = new Array(node.length);
      else if (node.type === 'map') values[id] = new Map();
      else if (node.type === 'set') values[id] = new Set();
      else if (node.type === 'date') values[id] = new Date(typeof node.time === 'number' ? node.time : NaN);
      else if (node.type === 'blob') values[id] = payloads[node.attachment].slice(0, undefined, node.mime);
      else if (node.type === 'file') values[id] = new File([payloads[node.attachment]], node.name, { type: node.mime, lastModified: node.lastModified });
      else if (node.type === 'buffer') values[id] = buffers.get(id);
    }
    for (const [id, node] of manifest.nodes.entries()) if (node.type === 'view') {
      const ctor = views.get(node.name), buffer = values[node.buffer.id];
      values[id] = new ctor(buffer, node.byteOffset, node.byteLength / (ctor.BYTES_PER_ELEMENT || 1));
    }
    function value(item) {
      if (!item || typeof item !== 'object') return item;
      if (item.t === 'ref') return values[item.id];
      if (item.t === 'undefined') return undefined;
      if (item.t === 'bigint') return BigInt(item.v);
      return item.v === '-0' ? -0 : Number(item.v);
    }
    for (const [id, node] of manifest.nodes.entries()) {
      c.check(); const output = values[id];
      if (node.type === 'array' || node.type === 'object' || node.type === 'tcp-packet') for (const [key, item, enumerable] of node.entries)
        Object.defineProperty(output, key, { value: value(item), enumerable, writable: true, configurable: true });
      else if (node.type === 'map') for (const [key, item] of node.entries) {
        const resolved = value(key); requireThat(!output.has(resolved), 'Map 包含重复键。'); output.set(resolved, value(item));
      } else if (node.type === 'set') for (const item of node.values) {
        const resolved = value(item); requireThat(!output.has(resolved), 'Set 包含重复值。'); output.add(resolved);
      }
    }
    for (const [id, node] of manifest.nodes.entries()) if (node.type === 'tcp-packet')
      installPacketDisplay(values[id], node.bytes === null ? new Uint8Array() : value(node.bytes), node.display);
    return value(manifest.root);
  }
  function clone(snapshot, options) {
    const c = control(options); c.check();
    const { manifest, payloads } = capture(snapshot, c), buffers = new Map();
    for (const [id, node] of manifest.nodes.entries()) if (node.type === 'buffer') {
      c.check(); buffers.set(id, payloads[node.attachment].slice(0));
    }
    return inflate(manifest, payloads, buffers, c);
  }
  scope.WorkspaceSessionCodec = Object.freeze({ encode, decode, clone, registerTcpPacket,
    version: VERSION, format: FORMAT, limits, headerBytes: HEADER_BYTES });
})(globalThis);
