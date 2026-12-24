/* Original USBPcap transport evidence; this module does not infer APDUs or keys.
 * Layout: https://desowin.org/usbpcap/captureformat.html and USBPcap's USBPcap.h.
 * Device/configuration descriptors: USB standard descriptor fields; HID boot
 * mouse classification follows USB-IF HID 1.11, sections 4.2 and 4.3.
 */
((scope) => {
  'use strict';
  const transferNames = ['等时', '中断', '控制', '批量'];
  const hex = (number, digits) => Number(number).toString(16).padStart(digits, '0').toUpperCase();
  const u16 = (bytes, at) => bytes[at] | bytes[at + 1] << 8;
  const u32 = (bytes, at) => (bytes[at] | bytes[at + 1] << 8 | bytes[at + 2] << 16 | bytes[at + 3] << 24) >>> 0;
  const bytesEqual = (a, b) => a.length === b.length && a.every((value, index) => value === b[index]);
  const count = (map, value) => { map[value] = (map[value] || 0) + 1; };
  function checkpoint(options, index = 0) {
    if (options.signal?.aborted) { const error = new Error('已取消USB捕获分析。'); error.name = 'AbortError'; throw error; }
    if (index % 256 === 0) options.checkpoint?.();
  }
  function scopeOf(frame) {
    return { section: frame.sectionId ?? frame.section ?? 0, interface: frame.interfaceId ?? frame.interface ?? 0 };
  }
  function issue(frameIndex, code, message, extras = {}) { return { frameIndex, code, message, ...extras }; }
  function parseFrame(frame) {
    if (frame?.linkType !== 249) return null;
    const bytes = frame.data || frame.bytes, origin = scopeOf(frame), frameIndex = frame.index;
    // Streaming reader uses fileOffset; main and packet Worker use offset.
    // Both denote the first captured packet byte, never the record/block head.
    const fileOffset = Number.isSafeInteger(frame.fileOffset) && frame.fileOffset >= 0 ? frame.fileOffset
      : Number.isSafeInteger(frame.offset) && frame.offset >= 0 ? frame.offset : null;
    const identity = `${origin.section}:${origin.interface}:${frameIndex}:${fileOffset ?? ''}`;
    const fail = message => ({ rejected: true, frameIndex, frameKey: identity, scope: origin,
      fileOffset, capturedBytes: bytes?.byteLength || 0,
      issue: issue(frameIndex, 'usb-header-invalid', message) });
    if (!(bytes instanceof Uint8Array) || bytes.length < 27) return fail('USBPcap基础头不足27字节；原帧仍保留在源文件。');
    const headerLength = u16(bytes, 0);
    if (headerLength < 27 || headerLength > bytes.length) return fail('USBPcap头长度超出本帧原始字节范围。');
    const declaredPayloadBytes = u32(bytes, 23), payload = bytes.subarray(headerLength), transferType = bytes[22];
    return { frameKey: identity, frameIndex, scope: origin, fileOffset,
      timestamp: frame.timestamp ?? frame.time ?? null,
      bus: u16(bytes, 17), deviceAddress: u16(bytes, 19), endpoint: bytes[21],
      direction: bytes[21] & 128 ? '设备->主机' : '主机->设备', transferType,
      transferLabel: transferNames[transferType] || `未知类型 ${transferType}`,
      irpId: Array.from(bytes.subarray(2, 10), value => hex(value, 2)).join(''),
      status: u32(bytes, 10), function: u16(bytes, 14), info: bytes[16],
      isCompletion: Boolean(bytes[16] & 1), stage: transferType === 2 && headerLength >= 28 ? bytes[27] : null,
      headerLength, declaredPayloadBytes, capturedPayloadBytes: payload.length,
      capturedBytes: bytes.length, complete: declaredPayloadBytes <= payload.length,
      // Keep every captured payload byte, including unusual exporter trailers.
      // This is a view of the original frame; never write to it or trim padding.
      payload, headerBytes: bytes.subarray(0, headerLength) };
  }
  // Bounded original transport windows for exact known-material searches. This
  // never removes vendor framing or claims that a window is an application PDU.
  function createPayloadWindowCollector(options = {}) {
    const windowBytes = options.windowBytes ?? 262144, overlapBytes = options.overlapBytes ?? 131072;
    const maxRetainedBytes = options.maxRetainedBytes ?? 4 * 1048576;
    const maxSegmentsPerStream = options.maxSegmentsPerStream ?? 16384, maxRetainedSegments = options.maxRetainedSegments ?? 65536;
    if (![windowBytes, overlapBytes, maxRetainedBytes].every(Number.isSafeInteger) || windowBytes <= 0 || overlapBytes < 0 || overlapBytes >= windowBytes || maxRetainedBytes < windowBytes || maxRetainedBytes > 4 * 1048576) throw new RangeError('USB载荷窗口或4MiB保留预算无效。');
    if (!Number.isSafeInteger(maxSegmentsPerStream) || maxSegmentsPerStream < 1 || maxSegmentsPerStream > 16384 || !Number.isSafeInteger(maxRetainedSegments) || maxRetainedSegments < maxSegmentsPerStream || maxRetainedSegments > 65536) throw new RangeError('USB窗口分段元数据预算无效。');
    const streams = new Map(), epochs = new Map(), pending = new Map(), lastFrames = new Map(), issues = [];
    const totals = { inputFrames: 0, usbFrames: 0, eligibleTransfers: 0, acceptedBytes: 0, excludedPayloadBytes: 0, windows: 0, retainedPayloadBytes: 0, peakRetainedPayloadBytes: 0, retainedSegments: 0, peakRetainedSegments: 0, boundaries: 0, duplicateOrOutOfOrderFrames: 0, missingSubmissions: 0, omittedIssues: 0, capacityBoundaries: 0, metadataCapacityBoundaries: 0 };
    let finished = false, stopped = false, clock = 0;
    const note = (frameIndex, code, message, extra = {}) => {
      const entry = issue(frameIndex, code, message, extra);
      if (issues.length < 128) issues.push(entry); else totals.omittedIssues++;
      try { options.onIssue?.(entry); } catch { /* Passive diagnostics only. */ }
    };
    const endpointKey = t => JSON.stringify([t.scope.section, t.scope.interface, t.bus, t.deviceAddress, t.endpoint, t.transferType]);
    const sameDevice = (a, b) => a.scope.section === b.scope.section && a.scope.interface === b.scope.interface && a.bus === b.bus && a.deviceAddress === b.deviceAddress;
    const emit = (s, output) => {
      if (!s.length || !s.fresh) return;
      const bytes = new Uint8Array(s.length), segments = []; let at = 0;
      for (const part of s.parts) {
        bytes.set(part.bytes, at);
        segments.push({ frameIndex: part.frameIndex, payloadOffset: part.payloadOffset, windowOffset: at, length: part.bytes.length, frameOffset: part.headerLength + part.payloadOffset, absoluteFileOffset: part.fileOffset === null ? null : part.fileOffset + part.headerLength + part.payloadOffset });
        at += part.bytes.length;
      }
      output.push({ key: s.key, scope: { ...s.scope }, bus: s.bus, deviceAddress: s.deviceAddress, endpoint: s.endpoint, transferType: s.transferType, epoch: s.epoch, streamOffset: s.position - s.length, bytes, segments, interpretation: 'usb-transport-byte-window' });
      totals.windows++; s.fresh = false;
    };
    const discard = s => { totals.retainedPayloadBytes -= s.length; totals.retainedSegments -= s.parts.length; s.parts = []; s.length = 0; s.fresh = false; };
    const boundary = (test, output, frameIndex, code, message, report = true, clearPending = true) => {
      let affected = 0;
      for (const [base, s] of streams) if (test(s)) { emit(s, output); discard(s); streams.delete(base); epochs.set(base, s.epoch + 1); affected++; }
      if (clearPending) for (const [key, item] of pending) if (test(item)) pending.delete(key);
      totals.boundaries++; if (report) note(frameIndex, code, message, { affectedStreams: affected });
    };
    const retain = s => {
      const cut = s.length - overlapBytes, parts = []; let at = 0;
      for (const part of s.parts) {
        const end = at + part.bytes.length;
        if (end > cut) { const skip = Math.max(0, cut - at); parts.push({ ...part, payloadOffset: part.payloadOffset + skip, bytes: new Uint8Array(part.bytes.subarray(skip)) }); }
        at = end;
      }
      totals.retainedPayloadBytes -= cut; totals.retainedSegments += parts.length - s.parts.length; s.parts = parts; s.length = overlapBytes;
    };
    const append = (t, output) => {
      const base = endpointKey(t);
      if (!epochs.has(base)) {
        if (epochs.size >= 4096) { stopped = true; note(t.frameIndex, 'usb-window-stream-budget', 'USB端点窗口达到4096个作用域预算；后续窗口未冒充完整覆盖。'); return; }
        epochs.set(base, 0);
      }
      let s = streams.get(base);
      const open = () => { const epoch = epochs.get(base); s = { ...t, parts: [], length: 0, position: 0, fresh: false, epoch, key: `${base}:${epoch}` }; delete s.payload; delete s.headerBytes; streams.set(base, s); };
      if (!s) open();
      for (let offset = 0; offset < t.payload.length;) {
        checkpoint(options, totals.inputFrames);
        if (s.parts.length >= maxSegmentsPerStream || totals.retainedSegments >= maxRetainedSegments) {
          totals.metadataCapacityBoundaries++;
          boundary(other => endpointKey(other) === base, output, t.frameIndex, 'usb-window-segment-budget', 'USB窗口分段元数据达到预算；已输出已有字节并断开后续连续性。', true, false);
          open();
          // Other endpoints can hold the global metadata budget. Retire one
          // explicitly instead of retaining unbounded per-byte objects.
          while (totals.retainedSegments >= maxRetainedSegments) {
            const oldest = [...streams.values()].filter(other => other !== s && other.parts.length).sort((a, b) => a.used - b.used)[0];
            if (!oldest) break;
            boundary(other => endpointKey(other) === endpointKey(oldest), output, t.frameIndex, 'usb-window-segment-budget', 'USB全局分段元数据达到预算；旧端点已输出并断流。', true, false);
          }
        }
        let n = Math.min(windowBytes - s.length, t.payload.length - offset);
        while (totals.retainedPayloadBytes + n > maxRetainedBytes) {
          const oldest = [...streams.values()].filter(other => other !== s && other.length).sort((a, b) => a.used - b.used)[0];
          if (!oldest) { n = Math.min(n, maxRetainedBytes - totals.retainedPayloadBytes); break; }
          totals.capacityBoundaries++;
          boundary(other => endpointKey(other) === endpointKey(oldest), output, t.frameIndex, 'usb-window-retained-budget', 'USB载荷达到4MiB保留预算；已输出旧窗口并断开其后续连续性。');
        }
        if (n <= 0) throw Error('USB窗口容量状态无效。');
        const bytes = new Uint8Array(t.payload.subarray(offset, offset + n));
        const previous = s.parts.at(-1);
        if (previous?.frameIndex === t.frameIndex && previous.fileOffset === t.fileOffset && previous.payloadOffset + previous.bytes.length === offset) {
          const joined = new Uint8Array(previous.bytes.length + bytes.length); joined.set(previous.bytes); joined.set(bytes, previous.bytes.length); previous.bytes = joined;
        } else { s.parts.push({ bytes, frameIndex: t.frameIndex, payloadOffset: offset, fileOffset: t.fileOffset, headerLength: t.headerLength }); totals.retainedSegments++; }
        s.length += n; s.position += n; s.fresh = true; s.used = ++clock;
        totals.acceptedBytes += n; totals.retainedPayloadBytes += n; totals.peakRetainedPayloadBytes = Math.max(totals.peakRetainedPayloadBytes, totals.retainedPayloadBytes);
        totals.peakRetainedSegments = Math.max(totals.peakRetainedSegments, totals.retainedSegments);
        offset += n;
        if (s.length === windowBytes) { emit(s, output); retain(s); }
      }
    };
    const push = frame => {
      if (finished) throw Error('USB窗口收集已结束。');
      checkpoint(options, totals.inputFrames++); const output = [];
      if (frame?.linkType !== 249) return output;
      totals.usbFrames++;
      const t = parseFrame(frame), origin = scopeOf(frame);
      if (!Number.isSafeInteger(origin.section) || origin.section < 0 || !Number.isSafeInteger(origin.interface) || origin.interface < 0 || !Number.isSafeInteger(frame.index) || frame.index < 0) {
        boundary(() => true, output, frame?.index ?? null, 'usb-window-coordinate-invalid', 'USB帧作用域或原帧索引无效，未跨此帧拼接。'); return output;
      }
      const scopeKey = `${origin.section}:${origin.interface}`, last = lastFrames.get(scopeKey);
      if (last !== undefined && frame.index <= last) {
        totals.duplicateOrOutOfOrderFrames++;
        boundary(s => s.scope.section === origin.section && s.scope.interface === origin.interface, output, frame.index, 'usb-window-frame-order', 'USB原帧重复、冲突或逆序；已断开窗口且未重复加入载荷。'); return output;
      }
      if (lastFrames.size >= 4096 && !lastFrames.has(scopeKey)) { stopped = true; note(frame.index, 'usb-window-scope-budget', 'USB窗口作用域达到4096项预算。'); return output; }
      lastFrames.set(scopeKey, frame.index);
      if (t.rejected) { boundary(s => s.scope.section === origin.section && s.scope.interface === origin.interface, output, frame.index, 'usb-window-malformed', 'USB帧头损坏或被截断，未跨此帧拼接。'); return output; }
      if (stopped) { totals.excludedPayloadBytes += t.payload.length; return output; }
      if (t.transferType === 2 || [0, 1, 2, 0x1e, 0x30, 0x31].includes(t.function)) {
        boundary(s => sameDevice(s, t), output, t.frameIndex, 'usb-window-control-boundary', 'USB控制或管道状态操作形成传输边界。', false); return output;
      }
      if (![1, 3].includes(t.transferType)) { totals.excludedPayloadBytes += t.payload.length; return output; }
      const base = endpointKey(t), isEndpoint = s => endpointKey(s) === base, irpKey = `${base}:${t.irpId}`;
      const dataStage = t.endpoint & 128 ? t.isCompletion : !t.isCompletion;
      // A no-body IN submission/OUT completion may record the requested length,
      // rather than captured payload length. Only data stages carry bytes here.
      const metadataOnly = !dataStage && t.payload.length === 0;
      if (t.status !== 0 || !metadataOnly && t.declaredPayloadBytes !== t.payload.length || frame.truncated === true || Number.isSafeInteger(frame.originalLength) && frame.originalLength > t.capturedBytes) {
        totals.excludedPayloadBytes += t.payload.length;
        pending.delete(irpKey);
        boundary(isEndpoint, output, t.frameIndex, 'usb-window-transfer-incomplete', 'USB传输失败、载荷长度不符或捕获被截断，未跨此传输拼接。', true, false); return output;
      }
      if (!t.isCompletion) {
        if (pending.has(irpKey)) boundary(isEndpoint, output, t.frameIndex, 'usb-window-irp-conflict', '同一IRP缺少完成阶段即再次提交，未跨缺失阶段拼接。');
        if (pending.size >= 8192) { boundary(() => true, output, t.frameIndex, 'usb-window-irp-budget', 'USB待完成传输达到8192项预算，已断开窗口。'); }
        pending.set(irpKey, { scope: t.scope, bus: t.bus, deviceAddress: t.deviceAddress, endpoint: t.endpoint, transferType: t.transferType, key: streams.get(base)?.key });
      } else {
        const submitted = pending.has(irpKey); pending.delete(irpKey);
        // One orphan IRP must not erase other independently observed pending
        // submissions on a pipelined endpoint. The byte stream still breaks.
        if ((t.endpoint & 128) && !submitted) { totals.missingSubmissions++; totals.excludedPayloadBytes += t.payload.length; boundary(isEndpoint, output, t.frameIndex, 'usb-window-submission-missing', 'USB IN完成帧缺少对应提交阶段，未跨缺失报文拼接。', true, false); return output; }
      }
      if (!dataStage || !t.payload.length) return output;
      totals.eligibleTransfers++; append(t, output); return output;
    };
    const finish = () => {
      if (finished) return []; checkpoint(options, 0); const output = [];
      for (const s of streams.values()) { emit(s, output); discard(s); }
      streams.clear(); pending.clear(); finished = true; return output;
    };
    return Object.freeze({ push, finish, snapshot: () => ({ totals: { ...totals }, issues: issues.map(entry => ({ ...entry })), scanComplete: !stopped }) });
  }

  function createDevice(transfer) {
    const { scope: origin, bus, deviceAddress } = transfer;
    return { id: `usb:${origin.section}:${origin.interface}:${bus}:${deviceAddress}`, scope: { ...origin },
      bus, deviceAddress, vendorId: null, productId: null, deviceClass: null, deviceSubclass: null,
      deviceProtocol: null, identityConflict: false, identities: [], interfaces: [], descriptorSources: [],
      classification: 'usb-unknown', label: 'USB设备（未取得类型描述符）', packetCount: 0,
      capturedBytes: 0, payloadBytes: 0, nonemptyPayloads: 0, activityPacketCount: 0,
      frameIndexes: [], endpoints: [], transfers: [] };
  }
  function describe(device, transfer, expected, issues) {
    if (![1, 2].includes(expected.type)) return;
    const bytes = transfer.payload;
    if (bytes.length < 2 || bytes[1] !== expected.type) {
      issues.push(issue(transfer.frameIndex, 'usb-descriptor-type-mismatch', '控制返回与原GET_DESCRIPTOR请求的描述符类型不一致。'));
      return;
    }
    const baseSource = { frameIndex: transfer.frameIndex, descriptorType: expected.type,
      requestFrameIndex: expected.frameIndex, payloadOffset: 0 };
    if (expected.type === 1) {
      if (bytes[0] < 18 || bytes.length < bytes[0]) { issues.push(issue(transfer.frameIndex, 'usb-device-descriptor-truncated', 'USB设备描述符不足声明长度。')); return; }
      const value = { vendorId: hex(u16(bytes, 8), 4), productId: hex(u16(bytes, 10), 4),
        deviceClass: bytes[4], deviceSubclass: bytes[5], deviceProtocol: bytes[6] };
      if (!device.identities.some(entry => Object.keys(value).every(key => entry[key] === value[key]))) device.identities.push(value);
      if (device.identities.length === 1) Object.assign(device, value);
      else { device.identityConflict = true; for (const key of Object.keys(value)) device[key] = null;
        issues.push(issue(transfer.frameIndex, 'usb-device-identity-conflict', '同一USB地址观察到不同设备描述符；未合并成确定身份。')); }
      device.descriptorSources.push({ ...baseSource, length: bytes[0], complete: true });
    } else if (expected.type === 2) {
      if (bytes.length < 9 || bytes[0] < 9) { issues.push(issue(transfer.frameIndex, 'usb-configuration-descriptor-truncated', 'USB配置描述符不足9字节。')); return; }
      const total = u16(bytes, 2), end = Math.min(total, bytes.length), configuration = bytes[5];
      if (total < bytes[0]) { issues.push(issue(transfer.frameIndex, 'usb-configuration-length-invalid', 'USB配置总长度小于配置头。')); return; }
      if (total > bytes.length) issues.push(issue(transfer.frameIndex, 'usb-configuration-descriptor-truncated', 'USB配置返回不完整；仅记录实际完整取得的描述符。'));
      device.descriptorSources.push({ ...baseSource, length: total, capturedBytes: bytes.length, complete: total <= bytes.length });
      let current = null;
      for (let offset = 0; offset < end;) {
        const length = bytes[offset], type = bytes[offset + 1];
        if (offset + 2 > end || length < 2 || offset + length > end) { issues.push(issue(transfer.frameIndex, 'usb-configuration-member-truncated', 'USB配置中的成员描述符长度无效。', { payloadOffset: offset })); break; }
        if (type === 4 && length >= 9) {
          const value = { configuration, number: bytes[offset + 2], alternate: bytes[offset + 3],
            classCode: bytes[offset + 5], subclassCode: bytes[offset + 6], protocolCode: bytes[offset + 7],
            declaredEndpoints: bytes[offset + 4], endpoints: [], sourceFrameIndexes: [transfer.frameIndex] };
          current = device.interfaces.find(entry => ['configuration', 'number', 'alternate', 'classCode', 'subclassCode', 'protocolCode'].every(key => entry[key] === value[key]));
          if (current) { if (!current.sourceFrameIndexes.includes(transfer.frameIndex)) current.sourceFrameIndexes.push(transfer.frameIndex); }
          else { current = value; device.interfaces.push(current); }
        } else if (type === 5 && length >= 7 && current) {
          const endpoint = { address: bytes[offset + 2], attributes: bytes[offset + 3],
            maxPacketSize: u16(bytes, offset + 4) & 0x7ff, interval: bytes[offset + 6] };
          if (!current.endpoints.some(entry => Object.keys(endpoint).every(key => entry[key] === endpoint[key]))) current.endpoints.push(endpoint);
        }
        offset += length;
      }
    }
  }
  function build(transfers, rejectedFrames, inputFrames, options) {
    const devices = new Map(), pending = new Map(), issues = rejectedFrames.map(entry => entry.issue);
    let completePayloads = 0;
    for (let index = 0; index < transfers.length; index++) {
      checkpoint(options, index); const transfer = transfers[index];
      const key = `${transfer.scope.section}:${transfer.scope.interface}:${transfer.bus}:${transfer.deviceAddress}`;
      if (!devices.has(key)) devices.set(key, createDevice(transfer)); const device = devices.get(key);
      device.transfers.push(transfer); device.frameIndexes.push(transfer.frameIndex); device.packetCount++;
      device.capturedBytes += transfer.capturedBytes; device.payloadBytes += transfer.payload.length;
      if (transfer.payload.length) device.nonemptyPayloads++;
      if (transfer.transferType !== 2 && transfer.payload.length) device.activityPacketCount++;
      let endpoint = device.endpoints.find(entry => entry.address === transfer.endpoint);
      if (!endpoint) { endpoint = { address: transfer.endpoint, direction: transfer.direction, packetCount: 0, payloadBytes: 0, nonemptyPayloads: 0, transferTypes: {} }; device.endpoints.push(endpoint); }
      endpoint.packetCount++; endpoint.payloadBytes += transfer.payload.length; if (transfer.payload.length) endpoint.nonemptyPayloads++; count(endpoint.transferTypes, transfer.transferType);
      if (transfer.declaredPayloadBytes !== transfer.payload.length) issues.push(issue(transfer.frameIndex, 'usb-payload-length-mismatch', 'USBPcap声明数据长度与捕获数据不一致；保留全部实际捕获字节。', { declaredBytes: transfer.declaredPayloadBytes, capturedBytes: transfer.payload.length }));
      else completePayloads++;
      if (transfer.transferType !== 2 || transfer.stage === null) continue;
      const irpKey = `${key}:${transfer.irpId}`, bytes = transfer.payload;
      if (!transfer.isCompletion && transfer.stage === 0) {
        pending.delete(irpKey);
        if (bytes.length >= 8 && bytes[1] === 6 && (bytes[0] & 0xe0) === 0x80)
          pending.set(irpKey, { type: bytes[3], index: bytes[2], frameIndex: transfer.frameIndex });
      } else if (transfer.isCompletion && [1, 3].includes(transfer.stage)) {
        const expected = pending.get(irpKey);
        if (expected && transfer.status === 0 && (transfer.endpoint & 128) && transfer.declaredPayloadBytes === bytes.length && bytes.length) describe(device, transfer, expected, issues);
        if (transfer.stage === 3) pending.delete(irpKey);
      }
    }
    const result = [...devices.values()];
    for (const device of result) {
      device.endpoints.sort((a, b) => a.address - b.address);
      const interfaces = device.interfaces;
      if (!device.identityConflict && interfaces.length && interfaces.every(item => item.classCode === 3 && item.subclassCode === 1 && item.protocolCode === 2)) {
        device.classification = 'hid-mouse'; device.label = '普通HID鼠标';
      } else if (!device.identityConflict && interfaces.length && interfaces.every(item => item.classCode === 3 && item.subclassCode === 0 && item.protocolCode === 0)) {
        device.classification = 'hid-vendor'; device.label = '非Boot HID（应用协议未识别）';
      } else if (interfaces.length || device.deviceClass !== null) { device.classification = 'usb-other'; device.label = '其他USB设备'; }
    }
    checkpoint(options, 0);
    return { version: 1, totals: { inputFrames, usbFrames: transfers.length + rejectedFrames.length,
      validUsbFrames: transfers.length, rejectedUsbFrames: rejectedFrames.length, devices: result.length,
      activeDevices: result.filter(device => device.activityPacketCount > 0).length,
      capturedBytes: result.reduce((sum, device) => sum + device.capturedBytes, 0),
      payloadBytes: result.reduce((sum, device) => sum + device.payloadBytes, 0), completePayloads },
      devices: result, rejectedFrames, issues, interpretation: 'usb-transport-only' };
  }
  function deduplicate(transfers, options) {
    const seen = new Map(), result = [];
    for (let index = 0; index < transfers.length; index++) {
      checkpoint(options, index); const transfer = transfers[index];
      const previous = seen.get(transfer.frameKey);
      if (previous) {
        if (!bytesEqual(previous.headerBytes, transfer.headerBytes) || !bytesEqual(previous.payload, transfer.payload)) throw Error('USB重复原始帧引用存在字节冲突，未静默合并。');
      } else { seen.set(transfer.frameKey, transfer); result.push(transfer); }
    }
    return result.sort((a, b) => a.frameIndex - b.frameIndex || (a.fileOffset ?? 0) - (b.fileOffset ?? 0));
  }
  function analyze(frames, options = {}) {
    if (!Array.isArray(frames)) throw new TypeError('需要USB捕获原始帧列表。');
    const transfers = [], rejected = [];
    for (let index = 0; index < frames.length; index++) { checkpoint(options, index); const parsed = parseFrame(frames[index]); if (parsed?.rejected) rejected.push(parsed); else if (parsed) transfers.push(parsed); }
    return build(deduplicate(transfers, options), rejected, frames.length, options);
  }
  function merge(summaries, options = {}) {
    if (!Array.isArray(summaries)) throw new TypeError('需要USB批次结果列表。');
    const transfers = [], rejected = new Map(); let inputFrames = 0;
    for (let index = 0; index < summaries.length; index++) {
      checkpoint(options, index); const summary = summaries[index];
      if (summary?.version !== 1 || !Array.isArray(summary.devices) || !Array.isArray(summary.rejectedFrames)) throw Error('USB批次结果结构无效。');
      inputFrames += summary.totals.inputFrames;
      for (const device of summary.devices) for (const transfer of device.transfers) { checkpoint(options, transfers.length); transfers.push(transfer); }
      for (const frame of summary.rejectedFrames) rejected.set(frame.frameKey, frame);
    }
    // Rebuild metadata from actual ordered transfers. A setup request and its
    // descriptor completion may be on opposite sides of a batch boundary.
    return build(deduplicate(transfers, options), [...rejected.values()], inputFrames, options);
  }
  // A UI summary may contain tens of thousands of transfers. Persist its data
  // in fixed typed columns and one byte pool, rather than one scope object and
  // several binary attachments per frame. The global workspace budgets stay
  // unchanged. Expansion is deserialization of saved fields, not USB parsing.
  const storage = 'usb-transfer-columns-v1';
  const scalarFields = Object.freeze(['frameKey', 'frameIndex', 'fileOffset', 'timestamp',
    'bus', 'deviceAddress', 'endpoint', 'direction', 'transferType', 'transferLabel',
    'irpId', 'status', 'function', 'info', 'isCompletion', 'stage', 'headerLength',
    'declaredPayloadBytes', 'capturedPayloadBytes', 'capturedBytes', 'complete',
    'scope.section', 'scope.interface']);
  const transferFields = new Set([...scalarFields.filter(name => !name.startsWith('scope.')), 'scope', 'headerBytes', 'payload']);
  const scalarIndex = Object.fromEntries(scalarFields.map((field, index) => [field, index]));
  const requireStored = (ok, message) => { if (!ok) throw new Error(`USB保存记录无效：${message}`); };
  const ownData = (value, key) => {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    requireStored(descriptor && Object.hasOwn(descriptor, 'value'), `字段 ${key} 缺失或含访问器`);
    return descriptor.value;
  };
  function isCompact(value) { return value?.storage === storage; }
  function compact(summary, options = {}) {
    if (isCompact(summary)) { validateColumns(summary, options); return summary; }
    requireStored(summary?.version === 1 && Array.isArray(summary.devices), '不是USB结果');
    requireStored(!Object.hasOwn(summary, 'storage') && !Object.hasOwn(summary, 'table'), '未知存储字段');
    let count = 0, byteCount = 0, inspected = 0;
    for (const device of summary.devices) {
      requireStored(Array.isArray(device.transfers) && Array.isArray(device.frameIndexes), '缺少原始传输');
      count += device.transfers.length;
      for (const transfer of device.transfers) {
        checkpoint(options, inspected++);
        requireStored(Reflect.ownKeys(transfer).every(key => typeof key === 'string' && transferFields.has(key)), '传输含未支持字段，未跳过该字段');
        requireStored(ownData(transfer, 'headerBytes') instanceof Uint8Array && ownData(transfer, 'payload') instanceof Uint8Array, '传输字节类型错误');
        requireStored(ownData(transfer, 'scope') && Reflect.ownKeys(transfer.scope).length === 2 && ['section','interface'].every(key => Object.hasOwn(transfer.scope,key)), '捕获作用域错误');
        byteCount += transfer.headerBytes.length + transfer.payload.length;
      }
    }
    requireStored(Number.isSafeInteger(count) && count <= 1000000, '传输数量超过保存容量');
    requireStored(Number.isSafeInteger(byteCount) && byteCount <= 256 * 1024 * 1024, '原始传输超过单项256MiB内存数组预算');
    const types = new Uint8Array(count * scalarFields.length), values = new Float64Array(types.length),
      byteRanges = new Uint32Array(count + 1), bytes = new Uint8Array(byteCount),
      deviceRanges = new Uint32Array(summary.devices.length + 1), strings = [], stringIds = new Map();
    const stringId = value => { if (!stringIds.has(value)) { stringIds.set(value, strings.length); strings.push(value); } return stringIds.get(value); };
    let row = 0, cursor = 0;
    const devices = summary.devices.map((device, deviceIndex) => {
      deviceRanges[deviceIndex] = row;
      const saved = { ...device, frameIndexes: new Float64Array(device.frameIndexes) }; delete saved.transfers;
      requireStored(device.frameIndexes.every(value => Number.isSafeInteger(value) && value >= 0), '原帧索引不是非负安全整数');
      for (const transfer of device.transfers) {
        checkpoint(options, row);
        for (let column = 0; column < scalarFields.length; column++) {
          const field = scalarFields[column], value = field.startsWith('scope.') ? ownData(transfer.scope,field.slice(6)) : ownData(transfer,field), at = row * scalarFields.length + column;
          if (value === null) types[at] = 0;
          else if (value === undefined) types[at] = 1;
          else if (typeof value === 'number') { types[at] = 2; values[at] = value; }
          else if (typeof value === 'string') { types[at] = 3; values[at] = stringId(value); }
          else if (typeof value === 'boolean') types[at] = value ? 5 : 4;
          else throw new Error(`USB保存记录含未支持的字段值：${field}；未跳过该值。`);
        }
        byteRanges[row] = cursor;
        bytes.set(transfer.headerBytes, cursor); cursor += transfer.headerBytes.length;
        bytes.set(transfer.payload, cursor); cursor += transfer.payload.length;
        row++;
      }
      return saved;
    });
    byteRanges[count] = cursor; deviceRanges[devices.length] = row;
    const result = { ...summary, storage, devices,
      table: { count, fields: [...scalarFields], types, values, strings, byteRanges, bytes, deviceRanges } };
    validateColumns(result, options); return result;
  }
  function validateColumns(summary, options = {}) {
    requireStored(summary?.version === 1 && summary.storage === storage && Array.isArray(summary.devices), '存储版本错误');
    const table = summary.table;
    requireStored(table && typeof table === 'object', '缺少列式传输');
    const keys = ['count','fields','types','values','strings','byteRanges','bytes','deviceRanges'];
    requireStored(Reflect.ownKeys(table).length === keys.length && keys.every(key => Object.hasOwn(table,key)), '列式记录含未知或缺失字段');
    for (const key of keys) ownData(table, key);
    requireStored(Number.isSafeInteger(table.count) && table.count >= 0 && table.count <= 1000000, '传输数量无效');
    requireStored(Array.isArray(table.fields) && table.fields.length === scalarFields.length && table.fields.every((value,index) => value === scalarFields[index]), '列定义错误');
    const length = table.count * scalarFields.length;
    requireStored(table.types instanceof Uint8Array && table.types.length === length && table.values instanceof Float64Array && table.values.length === length, '列长度或类型错误');
    requireStored(Array.isArray(table.strings) && table.strings.length <= 1000000 && table.strings.every(value => typeof value === 'string'), '字符串表错误');
    requireStored(table.bytes instanceof Uint8Array && table.bytes.length <= 256 * 1024 * 1024 && table.byteRanges instanceof Uint32Array && table.byteRanges.length === table.count + 1, '原字节列错误');
    requireStored(table.byteRanges[0] === 0 && table.byteRanges[table.count] === table.bytes.length, '原字节范围错误');
    requireStored(table.deviceRanges instanceof Uint32Array && table.deviceRanges.length === summary.devices.length + 1 && table.deviceRanges[0] === 0 && table.deviceRanges[summary.devices.length] === table.count, '设备传输范围错误');
    const read = (row, field) => {
      const at = row * scalarFields.length + scalarIndex[field], type = table.types[at], value = table.values[at];
      requireStored(type <= 5, '字段类型代码错误');
      if (type === 0) return null; if (type === 1) return undefined; if (type === 2) return value;
      if (type === 3) { requireStored(Number.isSafeInteger(value) && value >= 0 && value < table.strings.length, '字符串引用超界'); return table.strings[value]; }
      return type === 5;
    };
    for (let row = 0; row < table.count; row++) {
      checkpoint(options, row);
      // Validate every encoded scalar before allocating expanded transfer objects.
      for (const field of scalarFields) read(row, field);
      const start = table.byteRanges[row], end = table.byteRanges[row + 1], header = read(row, 'headerLength');
      requireStored(end >= start && end <= table.bytes.length && Number.isSafeInteger(header) && header >= 27 && header <= end - start, '传输字节长度错误');
      requireStored(read(row, 'capturedBytes') === end - start && read(row, 'capturedPayloadBytes') === end - start - header, '传输长度元数据不一致');
      requireStored(typeof read(row, 'complete') === 'boolean' && typeof read(row, 'isCompletion') === 'boolean', '传输状态类型错误');
    }
    for (let index = 0; index < summary.devices.length; index++) {
      const device = summary.devices[index], start = table.deviceRanges[index], end = table.deviceRanges[index + 1];
      requireStored(end >= start && end <= table.count && device.frameIndexes instanceof Float64Array && device.frameIndexes.length === end - start && device.packetCount === end - start, '设备帧索引或计数错误');
      requireStored(!Object.hasOwn(device, 'transfers'), '压缩设备仍含展开传输');
      for (let row = start; row < end; row++) requireStored(device.frameIndexes[row - start] === read(row, 'frameIndex'), '设备帧索引与原传输不一致');
    }
    return { table, read };
  }
  function expand(summary, options = {}) {
    if (!isCompact(summary)) {
      requireStored(summary?.version === 1 && !Object.hasOwn(summary,'storage') && Array.isArray(summary.devices) && summary.devices.every(device => Array.isArray(device.transfers)), '旧版USB结果结构错误');
      return summary;
    }
    const { table, read } = validateColumns(summary, options), devices = summary.devices.map((device, deviceIndex) => {
      const saved = { ...device, frameIndexes: Array.from(device.frameIndexes), transfers: [] };
      for (let row = table.deviceRanges[deviceIndex]; row < table.deviceRanges[deviceIndex + 1]; row++) {
        checkpoint(options, row);
        const transfer = {};
        for (const field of scalarFields) if (!field.startsWith('scope.')) transfer[field] = read(row, field);
        transfer.scope = { section: read(row, 'scope.section'), interface: read(row, 'scope.interface') };
        const packet = table.bytes.slice(table.byteRanges[row], table.byteRanges[row + 1]);
        transfer.headerBytes = packet.subarray(0, transfer.headerLength); transfer.payload = packet.subarray(transfer.headerLength);
        saved.transfers.push(transfer);
      }
      return saved;
    });
    const { storage: stored, table: columns, ...result } = summary;
    return { ...result, devices };
  }
  scope.WorkspaceUsbCaptureCore = Object.freeze({ analyze, merge, compact, expand, isCompact, createPayloadWindowCollector });
})(typeof window !== 'undefined' ? window : globalThis);
