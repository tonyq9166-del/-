"use strict";

importScripts("../workspace-packet-core.js?v=20261025-research-fixes1");

const core = globalThis.WorkspacePacketCore;
const cancelled = new Set();
const WINDOW_BYTES = 8 * 1024 * 1024;
const MAX_BLOCK_BYTES = core.MAX_PACKET_BYTES + 1024 * 1024;

function fail(message, code = "PACKET_INDEX_ERROR") {
  const error = new Error(message);
  error.code = code;
  return error;
}

function active(id) {
  if (cancelled.has(id)) throw fail("流量会话索引已取消。", "ABORT_ERR");
}

async function yieldProgress(id, completed, total, detail = null) {
  self.postMessage({ type: "progress", id, progress: total > 0 ? Math.min(1, completed / total) : 1, detail });
  await new Promise(resolve => setTimeout(resolve, 0));
  active(id);
}

function combine(left, right) {
  if (!left.length) return right;
  const value = new Uint8Array(left.length + right.length);
  value.set(left);
  value.set(right, left.length);
  return value;
}

async function readBytes(file, start, end) {
  if (!file || !Number.isSafeInteger(file.size) || typeof file.slice !== "function"
    || !Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end < start || end > file.size) throw fail("捕获文件读取范围无效。", "INVALID_FILE_RANGE");
  const buffer = await file.slice(start, end).arrayBuffer();
  let size;
  try { size = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get.call(buffer); }
  catch { throw fail("捕获文件读取未返回字节缓冲区。", "INVALID_FILE_READ"); }
  if (size !== end - start) throw fail("捕获文件读取长度与请求范围不一致，未返回残缺帧。", "SHORT_FILE_READ");
  return new Uint8Array(buffer);
}

// A second bounded scan reads exact original frame bytes. No reconstructed
// payload or 512-byte metadata prefix is passed to a protocol analyzer.
// Keep only byte-range references until a first fragment establishes a unique
// transport key. Out-of-order tails do not require buffering unrelated payloads.
function rememberFragment(sets, packet, metadata) {
  const key = core.fragmentKey(packet, metadata);
  if (!key) return false;
  let group = sets.get(key);
  if (!group) { group = { key, frames: [], candidates: new Map() }; sets.set(key, group); }
  group.frames.push({ metadata, truncated: Boolean(packet.truncated || packet.malformed) });
  if (!packet.nonInitialFragment && Number.isInteger(packet.sourcePort) && Number.isInteger(packet.destinationPort)) {
    const candidate = core.sessionKey(packet, metadata);
    if (candidate) group.candidates.set(candidate.key, packet);
  }
  return true;
}
function groupIdentity(packet, metadata) {
  const scope = `${metadata.sectionId}/${metadata.interfaceId}`;
  const pair = packet?.sourceIp && packet?.destinationIp ? `${scope}|${[packet.sourceIp, packet.destinationIp].sort().join("|")}` : "";
  const key = packet?.transport === "TCP" ? core.sessionKey(packet, metadata)?.key || pair : pair || `${scope}|link-${metadata.linkType}`;
  return { key, pair, sectionId: metadata.sectionId, interfaceId: metadata.interfaceId };
}
class FrameCollector {
  constructor(payload) {
    const selector = payload?.selector;
    if (!selector || !["session", "ipsec-context", "ip-pair"].includes(selector.mode)
      || !Number.isSafeInteger(selector.sectionId) || selector.sectionId < 0
      || !Number.isSafeInteger(selector.interfaceId) || selector.interfaceId < 0
      || (selector.mode === "session" && typeof selector.key !== "string")
      || (selector.mode !== "session" && (!selector.aIp || !selector.bIp))) throw fail("会话提取范围无效。", "INVALID_SELECTOR");
    this.selector = selector;
    const endpointIp = value => /^\[([^\]]+)\]:[0-9]+$/.exec(value || "")?.[1] || /^(.*):[0-9]+$/.exec(value || "")?.[1];
    const parts = selector.key?.split("|") || [];
    this.aIp = selector.aIp || endpointIp(parts[2]); this.bIp = selector.bIp || endpointIp(parts[3]);
    this.maxBytes = Math.min(128 * 1024 * 1024, Math.max(1, Number(payload.maxBytes) || 128 * 1024 * 1024));
    this.maxFrames = Math.min(1_000_000, Math.max(1, Number(payload.maxFrames) || 1_000_000));
    this.frames = []; this.sessions = new Map(); this.packetCount = 0; this.byteLength = 0; this.fragmentSets = new Map(); this.unknownFragmentFrames = [];
    this.unparsedInScope = 0; this.fragmentsInScope = 0; this.truncatedInScope = 0;
  }
  retain(metadata, truncated = false) {
    if (this.frames.length >= this.maxFrames || this.byteLength + metadata.capturedLength > this.maxBytes)
      throw fail(`所选范围完整帧超过深度解析上限（${this.maxBytes / 1048576} MiB / ${this.maxFrames.toLocaleString("zh-CN")}帧）；未截取前缀或生成残缺解析。请缩小抓包范围。`, "DETAIL_LIMIT");
    if (metadata.originalLength > metadata.capturedLength || truncated) this.truncatedInScope++;
    this.byteLength += metadata.capturedLength;
    this.frames.push(metadata);
  }
  add(packet, metadata, data) {
    this.packetCount++;
    const s = this.selector;
    if (metadata.sectionId !== s.sectionId || metadata.interfaceId !== s.interfaceId) return;
    if (!packet?.sourceIp || !packet?.destinationIp) this.unparsedInScope++;
    const pair = packet && ((packet.sourceIp === this.aIp && packet.destinationIp === this.bIp) || (packet.sourceIp === this.bIp && packet.destinationIp === this.aIp));
    if (pair && packet.fragmented) this.fragmentsInScope++;
    if (s.mode === "session" && packet?.fragmented) {
      if (pair || !this.aIp || !this.bIp) {
        if (!rememberFragment(this.fragmentSets, packet, metadata)) this.unknownFragmentFrames.push(metadata.index);
      }
      return;
    }
    const matches = s.mode === "session" ? core.sessionKey(packet, metadata)?.key === s.key
      : s.mode === "ip-pair" ? pair || !packet?.sourceIp || !packet?.destinationIp || metadata.originalLength > data.length
      : pair && (packet.transport === "IP-50" || packet.transport === "IP-51" || (packet.transport === "UDP" && [packet.sourcePort, packet.destinationPort].some(port => port === 500 || port === 4500)) || packet.fragmented);
    if (matches) this.retain(metadata, packet?.truncated || packet?.malformed);
  }
  result(details) {
    let ambiguousFragmentDatagrams = 0, unresolvedFragmentDatagrams = 0;
    const fragmentCoverage = [];
    if (this.unknownFragmentFrames.length) {
      unresolvedFragmentDatagrams++;
      fragmentCoverage.push({ datagram: null, reason: "identity-unavailable", frameIndices: this.unknownFragmentFrames });
    }
    for (const group of this.fragmentSets.values()) {
      if (group.candidates.size === 1 && group.candidates.has(this.selector.key)) {
        for (const f of group.frames) this.retain(f.metadata, f.truncated);
      } else if (!group.candidates.size || group.candidates.has(this.selector.key)) {
        const reason = group.candidates.size ? "ambiguous" : "unresolved";
        if (reason === "ambiguous") ambiguousFragmentDatagrams++; else unresolvedFragmentDatagrams++;
        fragmentCoverage.push({ datagram: group.key, reason, frameIndices: group.frames.map(f => f.metadata.index) });
      }
    }
    this.frames.sort((a, b) => a.index - b.index);
    return { schema: "offline-crypto-tool.packet-selected-frames.v1", ...details, frames: this.frames, packetCount: this.packetCount, frameCount: this.frames.length, byteLength: this.byteLength, selector: this.selector,
      coverage: { completeScan: !details.captureCoverage?.truncated, completeContainerScan: !details.captureCoverage?.truncated,
        selectedScopeOnly: true, unparsedInScope: this.unparsedInScope, fragmentsInScope: this.fragmentsInScope,
        truncatedInScope: this.truncatedInScope, ambiguousFragmentDatagrams, unresolvedFragmentDatagrams, fragmentCoverage,
        maxBytes: this.maxBytes, maxFrames: this.maxFrames } };
  }
}

class ProtocolPlan extends core.SessionAccumulator {
  constructor(pageId) {
    super();
    if (!["protocol-all", "tls", "ssh", "tcp", "ipsec"].includes(pageId)) throw fail("无效的协议页面。", "INVALID_PROTOCOL");
    this.pageId = pageId; this.groups = new Map(); this.weaknessTaints = new Set(); this.fragmentSets = new Map();
  }
  append(identity, frames, association) {
    if (!this.groups.has(identity.key)) this.groups.set(identity.key, { ...identity, frames: [], byteLength: 0 });
    const target = this.groups.get(identity.key);
    for (const frame of frames) { target.frames.push(frame); target.byteLength += frame.capturedLength; }
    if (association) target.fragmentAssociation = association;
  }
  add(packet, metadata) {
    super.add(packet, metadata);
    if (["protocol-all", "tls", "ssh", "tcp"].includes(this.pageId)) {
      // TLS analysis also receives complete UDP datagrams. The datagram parser
      // identifies the actual wire header later; this plan does not label UDP
      // as TLS and does not discard noninitial fragments before reassembly.
      if (this.pageId !== "protocol-all" && packet?.transport !== "TCP" && !(this.pageId === "tls" && packet?.transport === "UDP") && !packet?.fragmented) return;
      if (packet?.fragmented && rememberFragment(this.fragmentSets, packet, metadata)) return;
      const identity = groupIdentity(packet, metadata);
      if (packet?.fragmented) identity.key = `unresolved-fragment|${identity.pair}`;
      this.append(identity, [metadata], packet?.fragmented ? "unresolved" : null);
      return;
    }
    const analysisScope=`section-${metadata.sectionId}/interface-${metadata.interfaceId}`;
    if(metadata.originalLength>metadata.capturedLength)this.weaknessTaints.add(JSON.stringify([analysisScope,"capture-truncated"]));
    if(packet?.fragmented&&packet.sourceIp&&packet.destinationIp)this.weaknessTaints.add(JSON.stringify([analysisScope,...[packet.sourceIp,packet.destinationIp].sort()]));
    if (!packet?.sourceIp || !packet?.destinationIp) return;
    const ipsec = this.pageId === "ipsec";
    const eligible = ipsec
      ? ["IP-50", "IP-51"].includes(packet.transport) || (packet.transport === "UDP" && [packet.sourcePort, packet.destinationPort].some(p => p === 500 || p === 4500)) || packet.fragmented
      : packet.transport === "TCP";
    if (!eligible) return;
    const identity = groupIdentity(packet, metadata);
    if (ipsec) identity.key = identity.pair;
    if (identity.key) this.append(identity, [metadata]);
  }
  result(details) {
    for (const group of this.fragmentSets.values()) {
      const metadata = group.frames[0].metadata, frames = group.frames.map(f => f.metadata);
      if (group.candidates.size === 1) {
        const packet = group.candidates.values().next().value;
        // Non-TCP fragmented datagrams remain visible on dedicated TCP pages,
        // but cannot be attached to an unrelated TCP connection on the IP pair.
        this.append(groupIdentity(packet, metadata), frames, "identified");
      } else this.append({ key: `fragment|${group.key}`, sectionId: metadata.sectionId, interfaceId: metadata.interfaceId,
        candidateSessionKeys: [...group.candidates.keys()] }, frames, group.candidates.size ? "ambiguous" : "unresolved");
    }
    for (const group of this.groups.values()) group.frames.sort((a, b) => a.index - b.index);
    return { ...super.result(details), groups: [...this.groups.values()], pageId: this.pageId, weaknessTaints: [...this.weaknessTaints] };
  }
}

async function readPlannedFrames(id, payload) {
  const { file, group } = payload || {};
  if (!file || !Array.isArray(group?.frames)) throw fail("缺少原始捕获分组。", "INVALID_PLAN");
  let bytes = 0;
  for (const frame of group.frames) {
    if (!Number.isSafeInteger(frame.offset) || !Number.isSafeInteger(frame.capturedLength) || frame.offset < 0 || frame.capturedLength < 0 || frame.offset + frame.capturedLength > file.size) throw fail("原始帧范围无效。", "INVALID_PLAN");
    bytes += frame.capturedLength;
  }
  if (bytes > 128 * 1024 * 1024 || group.frames.length > 1_000_000) throw fail("单个协议分组超过完整解析资源上限；未截取报文。", "GROUP_LIMIT");
  const frames = [];
  let window = new Uint8Array(), start = -1;
  for (let i = 0; i < group.frames.length; i++) {
    active(id);
    const f = group.frames[i];
    if (start < 0 || f.offset < start || f.offset + f.capturedLength > start + window.length) {
      start = f.offset;
      let end = start + f.capturedLength;
      // Read only needed ranges. Sparse groups must not cause an 8 MiB read
      // per tiny packet; nearby frames still share a bounded sequential read.
      for (let j = i + 1; j < group.frames.length; j++) {
        const next = group.frames[j], nextEnd = next.offset + next.capturedLength;
        if (next.offset < start || next.offset > end + 64 * 1024 || nextEnd - start > WINDOW_BYTES) break;
        end = Math.max(end, nextEnd);
      }
      window = await readBytes(file, start, end);
    }
    frames.push({ ...f, data: window.slice(f.offset - start, f.offset - start + f.capturedLength), timestamp: f.timestampExact ?? (Number.isFinite(f.timestamp) ? String(f.timestamp) : "") });
    if (i % 4096 === 0) await yieldProgress(id, i, group.frames.length);
  }
  return { frames, frameCount: frames.length, byteLength: bytes };
}

async function parseClassic(id, file, prefix, accumulator = new core.SessionAccumulator()) {
  if (file.size < 24) throw fail("PCAP文件头被截断。", "TRUNCATED_FILE");
  const header = prefix.length >= 24 ? prefix.subarray(0, 24) : await readBytes(file, 0, 24);
  const info = core.parsePcapHeader(header);
  let position = 24;
  let pending = new Uint8Array(0);
  let packetCount = 0;
  while (position < file.size) {
    active(id);
    const end = Math.min(file.size, position + WINDOW_BYTES);
    const chunk = await readBytes(file, position, end);
    active(id);
    const data = combine(pending, chunk);
    let cursor = 0;
    while (cursor + 16 <= data.length) {
      const seconds = core.read32(data, cursor, info.little);
      const fraction = core.read32(data, cursor + 4, info.little);
      const capturedLength = core.read32(data, cursor + 8, info.little);
      const originalLength = core.read32(data, cursor + 12, info.little);
      if (capturedLength > core.MAX_PACKET_BYTES) throw fail(`PCAP单包捕获长度超过${core.MAX_PACKET_BYTES}字节上限。`, "PACKET_TOO_LARGE");
      const recordLength = 16 + capturedLength;
      if (cursor + recordLength > data.length) break;
      // The window already holds this whole frame. A zero-copy full view lets
      // the bounded header parser find transport headers beyond byte 512.
      const packetBytes = data.subarray(cursor + 16, cursor + 16 + capturedLength);
      const packet = core.parsePacket(packetBytes, info.linkType);
      const recordOffset = position - pending.length + cursor;
      accumulator.add(packet, { index: packetCount + 1, capturedLength, originalLength, ...core.captureTimestamp(BigInt(seconds) * (info.nanoseconds ? 1000000000n : 1000000n) + BigInt(fraction), info.nanoseconds ? 9 : 6), linkType: info.linkType, sectionId: 0, interfaceId: 0, recordOffset, offset: recordOffset + 16 }, data.subarray(cursor + 16, cursor + recordLength));
      packetCount += 1;
      if (packetCount > core.MAX_PACKETS) throw fail(`流量包数量超过${core.MAX_PACKETS.toLocaleString("zh-CN")}上限。`, "PACKET_LIMIT");
      cursor += recordLength;
      if (packetCount % 20_000 === 0) await yieldProgress(id, position - pending.length + cursor, file.size, { packets: packetCount, sessions: accumulator.sessions.size });
    }
    pending = new Uint8Array(data.subarray(cursor));
    if (pending.length > core.MAX_PACKET_BYTES + 16) throw fail("PCAP记录长度异常或文件损坏。", "INVALID_RECORD_LENGTH");
    position = end;
    await yieldProgress(id, Math.min(file.size, position - pending.length), file.size, { packets: packetCount, sessions: accumulator.sessions.size });
  }
  if (pending.length) {
    // All consumers receive an explicit incomplete-container boundary. Keep
    // only complete records; never manufacture or resynchronize the EOF tail.
    return accumulator.result({ format: "pcap", source: { kind: "file", name: String(file.name || "未命名.pcap"), bytes: file.size }, header: info,
      captureCoverage: { truncated: true, completeContainerScan: false, retainedFrames: packetCount, incompleteRecordOffset: file.size - pending.length, trailingBytes: pending.length, reason: "PCAP末尾记录不完整" } });
  }
  return accumulator.result({ format: "pcap", source: { kind: "file", name: String(file.name || "未命名.pcap"), bytes: file.size }, header: info });
}

function interfaceTimeOptions(bytes, start, end, little) {
  let cursor = start;
  let resolution = 1e-6, resolutionCode = 6;
  let offsetSeconds = 0;
  const seen = new Map(), compatibilityNotes = [];
  while (cursor < end) {
    if (cursor + 4 > end) throw fail("PCAPNG接口选项头被截断。", "INVALID_INTERFACE_OPTION");
    const code = core.read16(bytes, cursor, little);
    const length = core.read16(bytes, cursor + 2, little);
    cursor += 4;
    if (code === 0) {
      if (length !== 0) throw fail("PCAPNG接口结束选项长度无效。", "INVALID_INTERFACE_OPTION");
      break;
    }
    const paddedLength = (length + 3) & ~3;
    if (cursor + paddedLength > end) throw fail("PCAPNG接口选项内容被截断。", "INVALID_INTERFACE_OPTION");
    if (code === 9 || code === 14) {
      const value = bytes.subarray(cursor, cursor + length), previous = seen.get(code);
      if (previous) {
        if (previous.length !== value.length || !previous.every((b, i) => b === value[i]))
          throw fail("PCAPNG接口时间选项存在冲突，不能唯一确定时间。", "INVALID_INTERFACE_OPTION");
        if (!compatibilityNotes.includes(code)) compatibilityNotes.push(code);
      } else seen.set(code, new Uint8Array(value));
    }
    if (code === 9) {
      if (length !== 1) throw fail("PCAPNG时间分辨率选项长度必须为1。", "INVALID_INTERFACE_OPTION");
      const value = bytes[cursor]; resolutionCode = value;
      resolution = value & 0x80 ? 2 ** -(value & 0x7f) : 10 ** -value;
    } else if (code === 14) {
      if (length !== 8) throw fail("PCAPNG时间偏移选项长度必须为8。", "INVALID_INTERFACE_OPTION");
      const low = core.read32(bytes, cursor + (little ? 0 : 4), little);
      const high = core.read32(bytes, cursor + (little ? 4 : 0), little);
      const signed = BigInt.asIntN(64, (BigInt(high) << 32n) | BigInt(low));
      if (signed > BigInt(Number.MAX_SAFE_INTEGER) || signed < BigInt(Number.MIN_SAFE_INTEGER)) throw fail("PCAPNG接口时间偏移超过可精确表示范围。", "TIMESTAMP_OFFSET_RANGE");
      offsetSeconds = Number(signed);
    }
    cursor += paddedLength;
  }
  return { resolution, resolutionCode, offsetSeconds,
    compatibilityNotes: compatibilityNotes.map(code => `接口时间选项 ${code} 重复但值相同；采用相同值，原始捕获未修改`) };
}

function sectionHeaderAt(bytes, cursor) {
  return bytes[cursor] === 0x0a && bytes[cursor + 1] === 0x0d && bytes[cursor + 2] === 0x0d && bytes[cursor + 3] === 0x0a;
}

async function parsePcapng(id, file, accumulator = new core.SessionAccumulator()) {
  const interfaces = [];
  let little = null;
  let position = 0;
  let pending = new Uint8Array(0);
  let packetCount = 0;
  let sectionId = -1;
  scan: while (position < file.size) {
    active(id);
    const end = Math.min(file.size, position + WINDOW_BYTES);
    const chunk = await readBytes(file, position, end);
    active(id);
    const data = combine(pending, chunk);
    let cursor = 0;
    while (cursor + 12 <= data.length) {
      const isSection = sectionHeaderAt(data, cursor);
      let blockLittle = little;
      if (isSection) {
        if (cursor + 12 > data.length) break;
        blockLittle = core.pcapngEndian(data.subarray(cursor, cursor + 12));
      }
      if (blockLittle == null) throw fail("PCAPNG必须以Section Header Block开始。", "MISSING_SECTION_HEADER");
      const blockType = isSection ? 0x0a0d0d0a : core.read32(data, cursor, blockLittle);
      const blockLength = core.read32(data, cursor + 4, blockLittle);
      const knownBlock = isSection || [1, 2, 3, 6].includes(blockType);
      if (blockLength < 12 || blockLength % 4 !== 0 || knownBlock && blockLength > MAX_BLOCK_BYTES) throw fail(`PCAPNG块长度无效：${blockLength}。`, "INVALID_BLOCK_LENGTH");
      if (!knownBlock && cursor + blockLength > data.length) {
        // Unknown/vendor metadata has no frame payload to retain. Skip its
        // body by file offset rather than allocating it or applying a packet
        // size limit. Still validate the complete block's original trailer.
        const blockOffset = position - pending.length + cursor, blockEnd = blockOffset + blockLength;
        if (blockEnd > file.size) return accumulator.result({ format: "pcapng", source: { kind: "file", name: String(file.name || "未命名.pcapng"), bytes: file.size },
          captureCoverage: { truncated: true, completeContainerScan: false, retainedFrames: packetCount, incompleteRecordOffset: blockOffset, trailingBytes: file.size - blockOffset, reason: "PCAPNG末尾块不完整" } });
        const trailer = await readBytes(file, blockEnd - 4, blockEnd);
        active(id);
        if (core.read32(trailer, 0, blockLittle) !== blockLength) throw fail("PCAPNG块首尾长度不一致。", "BLOCK_LENGTH_MISMATCH");
        position = blockEnd; pending = new Uint8Array(0);
        await yieldProgress(id, position, file.size, { packets: packetCount, sessions: accumulator.sessions.size });
        continue scan;
      }
      if (cursor + blockLength > data.length) break;
      if (core.read32(data, cursor + blockLength - 4, blockLittle) !== blockLength) throw fail("PCAPNG块首尾长度不一致。", "BLOCK_LENGTH_MISMATCH");
      if (isSection) {
        if (blockLength < 28) throw fail("PCAPNG节头被截断。", "TRUNCATED_SHB");
        little = blockLittle;
        interfaces.length = 0;
        sectionId++;
      } else if (blockType === 1) {
        if (blockLength < 20) throw fail("PCAPNG接口描述块被截断。", "TRUNCATED_IDB");
        if (interfaces.length >= 65536) throw fail("单个PCAPNG Section超过65,536个接口的资源上限；未返回部分索引。", "INTERFACE_LIMIT");
        const linkType = core.read16(data, cursor + 8, little);
        const snapLength = core.read32(data, cursor + 12, little);
        const timeOptions = interfaceTimeOptions(data, cursor + 16, cursor + blockLength - 4, little);
        interfaces.push({ linkType, snapLength, ...timeOptions });
      } else if (blockType === 6 || blockType === 2) {
        if (blockLength < 32) throw fail("PCAPNG增强包或旧版包块被截断。", "TRUNCATED_EPB");
        // Legacy Packet Blocks use a 16-bit interface ID followed by a
        // dropped-packet count; all remaining fixed offsets match EPB.
        const interfaceId = blockType === 2 ? core.read16(data, cursor + 8, little) : core.read32(data, cursor + 8, little);
        const high = core.read32(data, cursor + 12, little);
        const low = core.read32(data, cursor + 16, little);
        const capturedLength = core.read32(data, cursor + 20, little);
        const originalLength = core.read32(data, cursor + 24, little);
        if (capturedLength > core.MAX_PACKET_BYTES || 28 + ((capturedLength + 3) & ~3) + 4 > blockLength) throw fail("PCAPNG包长度无效。", "INVALID_PACKET_LENGTH");
        const iface = interfaces[interfaceId];
        if (!iface) throw fail("PCAPNG包引用了不存在的接口。", "INVALID_INTERFACE_ID");
        const packetBytes = data.subarray(cursor + 28, cursor + 28 + capturedLength);
        const packet = core.parsePacket(packetBytes, iface.linkType);
        const timestampUnits = (BigInt(high) << 32n) | BigInt(low);
        const recordOffset = position - pending.length + cursor;
        accumulator.add(packet, { index: packetCount + 1, capturedLength, originalLength, ...core.captureTimestamp(timestampUnits, iface.resolutionCode, iface.offsetSeconds), linkType: iface.linkType, timeCompatibility: iface.compatibilityNotes, sectionId, interfaceId, recordOffset, offset: recordOffset + 28 }, data.subarray(cursor + 28, cursor + 28 + capturedLength));
        packetCount += 1;
      } else if (blockType === 3) {
        if (blockLength < 16) throw fail("PCAPNG简单包块被截断。", "TRUNCATED_SPB");
        const originalLength = core.read32(data, cursor + 8, little);
        const iface = interfaces[0];
        if (!iface) throw fail("PCAPNG简单包缺少接口描述。", "INVALID_INTERFACE_ID");
        const capturedLength = Math.min(originalLength, iface.snapLength || originalLength);
        if (capturedLength > core.MAX_PACKET_BYTES || 16 + ((capturedLength + 3) & ~3) !== blockLength) throw fail("PCAPNG简单包长度或填充无效。", "INVALID_PACKET_LENGTH");
        const packetBytes = data.subarray(cursor + 12, cursor + 12 + capturedLength);
        const recordOffset = position - pending.length + cursor;
        accumulator.add(core.parsePacket(packetBytes, iface.linkType), { index: packetCount + 1, capturedLength, originalLength, timestamp: null, linkType: iface.linkType, timeCompatibility: iface.compatibilityNotes, sectionId, interfaceId: 0, recordOffset, offset: recordOffset + 12 }, data.subarray(cursor + 12, cursor + 12 + capturedLength));
        packetCount += 1;
      }
      if (packetCount > core.MAX_PACKETS) throw fail(`流量包数量超过${core.MAX_PACKETS.toLocaleString("zh-CN")}上限。`, "PACKET_LIMIT");
      cursor += blockLength;
      if (packetCount && packetCount % 20_000 === 0) await yieldProgress(id, position - pending.length + cursor, file.size, { packets: packetCount, sessions: accumulator.sessions.size });
    }
    pending = new Uint8Array(data.subarray(cursor));
    if (pending.length > MAX_BLOCK_BYTES) throw fail("PCAPNG块过大或文件损坏。", "BLOCK_TOO_LARGE");
    position = end;
    await yieldProgress(id, Math.min(file.size, position - pending.length), file.size, { packets: packetCount, sessions: accumulator.sessions.size });
  }
  if (pending.length) {
    // Recover only an EOF-short block after a validated section. Invalid
    // lengths, trailers and interface references above still reject the file.
    if (sectionId < 0) throw fail(`PCAPNG末尾存在${pending.length}字节未完成块。`, "TRUNCATED_BLOCK");
    return accumulator.result({ format: "pcapng", source: { kind: "file", name: String(file.name || "未命名.pcapng"), bytes: file.size },
      captureCoverage: { truncated: true, completeContainerScan: false, retainedFrames: packetCount, incompleteRecordOffset: file.size - pending.length, trailingBytes: pending.length, reason: "PCAPNG末尾块不完整" } });
  }
  return accumulator.result({ format: "pcapng", source: { kind: "file", name: String(file.name || "未命名.pcapng"), bytes: file.size } });
}

async function indexFile(id, payload, extract = false) {
  const file = payload?.file;
  if (!file || typeof file.size !== "number" || typeof file.slice !== "function") throw fail("请选择PCAP或PCAPNG文件。", "INVALID_FILE");
  if (!Number.isSafeInteger(file.size) || file.size <= 0) throw fail("流量文件不能为空。", "EMPTY_FILE");
  if (file.size > core.MAX_FILE_BYTES) throw fail("流量文件超过4 GiB上限。", "FILE_TOO_LARGE");
  const prefix = await readBytes(file, 0, Math.min(file.size, 64));
  active(id);
  const kind = core.captureKind(prefix);
  const accumulator = extract ? new FrameCollector(payload) : payload.pageId ? new ProtocolPlan(payload.pageId) : new core.SessionAccumulator();
  let result;
  if (kind === "pcap") result = await parseClassic(id, file, prefix, accumulator);
  else if (kind === "pcapng") result = await parsePcapng(id, file, accumulator);
  else throw fail("无法识别PCAP或PCAPNG文件头。", "UNSUPPORTED_CAPTURE");
  // Fragment attribution is complete only after seeing the whole capture.
  // Read exactly the selected references, not every same-IP fragment payload.
  if (extract) return { ...result, ...await readPlannedFrames(id, { file, group: { frames: result.frames } }) };
  return result;
}

async function execute(message) {
  const id = String(message.id || "");
  try {
    if (!["indexFile", "extractFrames", "readPlannedFrames"].includes(message.task)) throw fail(`未知流量索引任务：${message.task || ""}`, "UNKNOWN_TASK");
    const result = message.task === "readPlannedFrames" ? await readPlannedFrames(id, message.payload) : await indexFile(id, message.payload, message.task === "extractFrames");
    active(id);
    self.postMessage({ type: "progress", id, progress: 1, detail: { packets: result.packetCount, sessions: result.sessionCount } });
    self.postMessage({ type: "result", id, result }, result.frames ? result.frames.map(frame => frame.data.buffer) : []);
  } catch (error) {
    self.postMessage({ type: "error", id, error: { message: error?.message || String(error), code: error?.code || "PACKET_INDEX_ERROR" } });
  } finally {
    cancelled.delete(id);
  }
}

self.addEventListener("message", event => {
  const message = event.data || {};
  if (message.type === "cancel" && message.id) { cancelled.add(String(message.id)); return; }
  if (message.type === "run" && message.id) void execute(message);
});
