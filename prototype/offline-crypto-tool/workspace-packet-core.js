((scope) => {
  "use strict";

  const MAX_FILE_BYTES = 4 * 1024 * 1024 * 1024;
  const MAX_PACKET_BYTES = 16 * 1024 * 1024;
  const MAX_PACKETS = 5_000_000;
  const MAX_SESSIONS = 100_000;
  // Kept for older callers; the worker scans the complete bounded frame view.
  const PACKET_PREFIX_BYTES = 512;
  const MAX_ENCAPSULATION_HEADERS = 64;

  function read16(bytes, offset, little) {
    return little ? bytes[offset] | (bytes[offset + 1] << 8) : (bytes[offset] << 8) | bytes[offset + 1];
  }

  function read32(bytes, offset, little) {
    return little
      ? (bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0
      : ((bytes[offset] << 24) | (bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3]) >>> 0;
  }

  function ipv4(bytes, offset) {
    return `${bytes[offset]}.${bytes[offset + 1]}.${bytes[offset + 2]}.${bytes[offset + 3]}`;
  }

  function ipv6(bytes, offset) {
    const groups = [];
    for (let index = 0; index < 16; index += 2) groups.push(((bytes[offset + index] << 8) | bytes[offset + index + 1]).toString(16));
    let bestStart = -1;
    let bestLength = 0;
    for (let start = 0; start < groups.length;) {
      if (groups[start] !== "0") { start += 1; continue; }
      let end = start;
      while (end < groups.length && groups[end] === "0") end += 1;
      if (end - start > bestLength && end - start > 1) { bestStart = start; bestLength = end - start; }
      start = end;
    }
    if (bestStart >= 0) {
      const left = groups.slice(0, bestStart).join(":");
      const right = groups.slice(bestStart + bestLength).join(":");
      return `${left}::${right}`.replace(/^:::?/, "::").replace(/:::?$/, "::");
    }
    return groups.join(":");
  }

  function endpoint(ip, port) {
    return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
  }

  function skipIpv6Extensions(bytes, offset, end, nextHeader) {
    let cursor = offset, protocol = nextHeader;
    let fragmented = false, moreFragments = false, fragmentId = null, fragmentProtocol = null, hasFragmentHeader = false, fragmentIdentityAmbiguous = false;
    // AH is an IPsec protocol boundary, not an ordinary header to erase.
    // Keep it like IPv4 AH so IPsec grouping/extraction retains the real frame.
    // This identifies protocol 51; it does not verify AH structure or its ICV.
    const extensions = [0, 43, 44, 60];
    for (let count = 0; count < MAX_ENCAPSULATION_HEADERS && extensions.includes(protocol); count += 1) {
      if (cursor + 2 > end) return null;
      const following = bytes[cursor];
      const length = protocol === 44 ? 8 : (bytes[cursor + 1] + 1) * 8;
      if (length < 8 || cursor + length > end) return null;
      if (protocol === 44) {
        const flags = read16(bytes, cursor + 2, false);
        const fragmentOffset = flags & 0xfff8;
        if (hasFragmentHeader) fragmentIdentityAmbiguous = true;
        else { fragmentId = read32(bytes, cursor + 4, false); fragmentProtocol = following; }
        hasFragmentHeader = true;
        moreFragments = moreFragments || (flags & 1) !== 0;
        fragmented = fragmented || fragmentOffset > 0 || moreFragments;
        // Later fragments do not start with a transport/extension header.
        if (fragmentOffset) return { protocol: following, nonInitialFragment: true, fragmentOffset, moreFragments, fragmented, fragmentId, fragmentProtocol, hasFragmentHeader, fragmentIdentityAmbiguous };
      }
      cursor += length;
      protocol = following;
    }
    if (extensions.includes(protocol)) return null;
    return { protocol, offset: cursor, fragmented, moreFragments, fragmentId, fragmentProtocol, hasFragmentHeader, fragmentIdentityAmbiguous };
  }

  function parseTransport(bytes, offset, end, protocol, sourceIp, destinationIp, options = {}) {
    const transport = protocol === 6 ? "TCP" : protocol === 17 ? "UDP" : protocol === 1 ? "ICMP" : protocol === 58 ? "ICMPv6" : `IP-${protocol}`;
    const base = { network: "IP", transport, sourceIp, destinationIp, fragmented: Boolean(options.fragmented), ...(options.truncated ? { truncated: true } : {}) };
    if (protocol === 6 || protocol === 17) {
      const minimum = protocol === 6 ? 20 : 8;
      // SnapLen may retain both ports without the rest of the transport header.
      // Attribute only those observed bytes; never fabricate flags or a payload.
      const observedPorts = offset + 4 <= end ? {
        sourcePort: read16(bytes, offset, false), destinationPort: read16(bytes, offset + 2, false),
        source: endpoint(sourceIp, read16(bytes, offset, false)),
        destination: endpoint(destinationIp, read16(bytes, offset + 2, false))
      } : {};
      if (offset + minimum > end) return { ...base, ...observedPorts, truncated: true };
      if (protocol === 6) {
        const headerLength = (bytes[offset + 12] >>> 4) * 4;
        if (headerLength < 20) return { ...base, malformed: true };
        if (offset + headerLength > end) return { ...base, ...observedPorts, truncated: true };
      } else {
        let length = read16(bytes, offset + 4, false);
        // RFC 2675 section 4 also defines the receiving fallback when an
        // IPv6 packet has zero UDP Length without a Jumbo Payload option.
        // Use the IP-declared boundary minus extension headers, never captured
        // padding or a first fragment's partial length as the whole datagram.
        if (length === 0 && options.ipVersion === 6 && !options.fragmented) {
          length = options.declaredEnd - offset;
          base.udpLength = length;
          base.udpLengthSource = options.jumboPayloadLength ? "ipv6-jumbo-payload" : "ipv6-payload";
          base.compatibility = ["UDP长度为0；按已明确的IPv6载荷长度扣除扩展头计算，原始报文未修改"];
        }
        if (length < 8 || (!options.fragmented && offset + length > options.declaredEnd)) return { ...base, malformed: true };
      }
      const sourcePort = read16(bytes, offset, false), destinationPort = read16(bytes, offset + 2, false);
      return { ...base, sourcePort, destinationPort, ...(protocol === 6 ? { flags: bytes[offset + 13] } : {}), source: endpoint(sourceIp, sourcePort), destination: endpoint(destinationIp, destinationPort) };
    }
    return { ...base, source: sourceIp, destination: destinationIp };
  }

  function parseIp(bytes, offset, end) {
    if (offset >= end) return null;
    const version = bytes[offset] >>> 4;
    if (version === 4) {
      if (offset + 20 > end) return null;
      const headerLength = (bytes[offset] & 0x0f) * 4;
      const totalLength = read16(bytes, offset + 2, false);
      if (headerLength < 20 || totalLength < headerLength || offset + headerLength > end) return null;
      const declaredEnd = offset + totalLength;
      const flags = read16(bytes, offset + 6, false), fragmentOffset = (flags & 0x1fff) * 8;
      const moreFragments = (flags & 0x2000) !== 0;
      const sourceIp = ipv4(bytes, offset + 12), destinationIp = ipv4(bytes, offset + 16), protocol = bytes[offset + 9];
      const identity = { ipVersion: 4, ipProtocol: protocol, ...(fragmentOffset || moreFragments ? {
        fragmentId: read16(bytes, offset + 4, false), fragmentProtocol: protocol, fragmentOffset, moreFragments } : {}) };
      if (fragmentOffset) return { network: "IP", transport: `IP-${protocol}`, sourceIp, destinationIp, fragmented: true, nonInitialFragment: true, ...identity };
      return { ...parseTransport(bytes, offset + headerLength, Math.min(end, declaredEnd), protocol, sourceIp, destinationIp,
        { declaredEnd, fragmented: moreFragments, truncated: declaredEnd > end }), ...identity };
    }
    if (version === 6) {
      if (offset + 40 > end) return null;
      let payloadLength = read16(bytes, offset + 4, false), jumboPayloadLength = null;
      if (!payloadLength && bytes[offset + 6] !== 59) {
        // Read only the bounded Hop-by-Hop options. A 32-bit declared size
        // never allocates memory and is not a reason to invent captured bytes.
        if (bytes[offset + 6] !== 0 || offset + 42 > end) return null;
        const hbhEnd = offset + 40 + (bytes[offset + 41] + 1) * 8;
        if (hbhEnd > end) return null;
        for (let at = offset + 42; at < hbhEnd;) {
          const type = bytes[at++]; if (type === 0) continue;
          if (at >= hbhEnd) return null;
          const size = bytes[at++]; if (at + size > hbhEnd) return null;
          if (type === 0xc2) {
            if (size !== 4) return null;
            const value = read32(bytes, at, false);
            if (value <= 65535 || jumboPayloadLength !== null && value !== jumboPayloadLength) return null;
            jumboPayloadLength = value;
          }
          at += size;
        }
        if (jumboPayloadLength === null) return null;
        payloadLength = jumboPayloadLength;
      }
      const declaredEnd = offset + 40 + payloadLength, packetEnd = Math.min(end, declaredEnd);
      const sourceIp = ipv6(bytes, offset + 8), destinationIp = ipv6(bytes, offset + 24);
      const extension = skipIpv6Extensions(bytes, offset + 40, packetEnd, bytes[offset + 6]);
      if (!extension || jumboPayloadLength !== null && extension.hasFragmentHeader) return null;
      const identity = { ipVersion: 6, ipProtocol: extension.protocol, ...(extension.hasFragmentHeader ? {
        fragmentId: extension.fragmentId, fragmentProtocol: extension.fragmentProtocol, fragmentOffset: extension.fragmentOffset || 0,
        moreFragments: extension.moreFragments, fragmentIdentityAmbiguous: extension.fragmentIdentityAmbiguous } : {}),
        ...(jumboPayloadLength !== null ? { jumboPayloadLength } : {}) };
      if (extension.nonInitialFragment) return { network: "IP", transport: `IP-${extension.protocol}`, sourceIp, destinationIp, ...extension, ...identity };
      return { ...parseTransport(bytes, extension.offset, packetEnd, extension.protocol, sourceIp, destinationIp,
        { declaredEnd, fragmented: extension.fragmented, jumboPayloadLength, ipVersion: 6, truncated: declaredEnd > end }), ...identity };
    }
    return null;
  }

  // Shared with material extraction: identify the declared NULL/LOOP family,
  // never guess an IP offset from an arbitrary version-looking byte.
  function nullLoopIpOffset(bytes, linkType) {
    if (!(bytes instanceof Uint8Array) || ![0, 108].includes(linkType) || bytes.length < 5) return null;
    const version = bytes[4] >>> 4;
    const families = linkType === 0 ? [read32(bytes, 0, false), read32(bytes, 0, true)] : [read32(bytes, 0, false)];
    const expected = version === 4 ? [2] : version === 6 ? [10, 23, 24, 26, 28, 30] : [];
    return families.some(family => expected.includes(family)) ? 4 : null;
  }

  function ipFrameOffset(bytes, linkType) {
    if (!(bytes instanceof Uint8Array)) return null;
    const end = bytes.length;
    let offset = 0;
    let etherType = null;
    if (linkType === 0 || linkType === 108) {
      // Npcap/BSD NULL is host-endian; LOOP is network-endian. The family
      // must agree with the following IP version; never treat arbitrary data
      // as IP just because its first nibble resembles an IP header.
      const ipOffset = nullLoopIpOffset(bytes, linkType);
      return ipOffset;
    }
    if (linkType === 1) {
      if (end < 14) return null;
      etherType = (bytes[12] << 8) | bytes[13];
      offset = 14;
    } else if (linkType === 101 || linkType === 228 || linkType === 229) {
      if ((linkType === 228 && bytes[0] >>> 4 !== 4) || (linkType === 229 && bytes[0] >>> 4 !== 6)) return null;
      return [4, 6].includes(bytes[0] >>> 4) ? 0 : null;
    } else if (linkType === 113) {
      if (end < 16) return null;
      etherType = (bytes[14] << 8) | bytes[15];
      offset = 16;
    } else if (linkType === 276) {
      // LINKTYPE_LINUX_SLL2: protocol at 0, reserved at 2, 20-byte header.
      if (end < 20) return null;
      etherType = (bytes[0] << 8) | bytes[1];
      offset = 20;
    } else return null;
    // VLAN tags may follow Ethernet or the Linux cooked pseudo-header.
    // Read the declared stack with a fixed work bound, not a two-tag guess.
    for (let count = 0; count < MAX_ENCAPSULATION_HEADERS && [0x8100, 0x88a8, 0x9100].includes(etherType); count += 1) {
      if (offset + 4 > end) return null;
      etherType = (bytes[offset + 2] << 8) | bytes[offset + 3];
      offset += 4;
    }
    if ((etherType === 0x0800 && bytes[offset] >>> 4 === 4) || (etherType === 0x86dd && bytes[offset] >>> 4 === 6)) return offset;
    return null;
  }

  function parsePacket(bytes, linkType) {
    const offset = ipFrameOffset(bytes, linkType);
    return offset === null ? null : parseIp(bytes, offset, bytes.length);
  }

  function captureKind(prefix) {
    if (prefix.length < 4) return null;
    const signature = [...prefix.subarray(0, 4)].map(value => value.toString(16).padStart(2, "0")).join("");
    if (["d4c3b2a1", "a1b2c3d4", "4d3cb2a1", "a1b23c4d"].includes(signature)) return "pcap";
    if (signature === "0a0d0d0a") return "pcapng";
    return null;
  }

  function parsePcapHeader(bytes) {
    if (bytes.length < 24) throw new Error("PCAP全局头被截断。");
    const signature = [...bytes.subarray(0, 4)].map(value => value.toString(16).padStart(2, "0")).join("");
    const little = signature === "d4c3b2a1" || signature === "4d3cb2a1";
    const nanoseconds = signature === "4d3cb2a1" || signature === "a1b23c4d";
    if (!["d4c3b2a1", "a1b2c3d4", "4d3cb2a1", "a1b23c4d"].includes(signature)) throw new Error("不是受支持的PCAP文件。");
    // The low 16 bits hold LinkType. High bits may legitimately describe
    // an appended FCS and must not change Ethernet/IP protocol dispatch.
    const linkTypeInformation = read32(bytes, 20, little);
    const fcsPresent = Boolean(linkTypeInformation & 0x04000000);
    return { little, nanoseconds, snapLength: read32(bytes, 16, little), linkType: linkTypeInformation & 0xffff, linkTypeInformation, fcsPresent, fcsLengthBytes: fcsPresent ? (linkTypeInformation >>> 28) * 2 : null };
  }

  function pcapngEndian(sectionHeader) {
    if (sectionHeader.length < 12) throw new Error("PCAPNG节头被截断。");
    const signature = [...sectionHeader.subarray(8, 12)].map(value => value.toString(16).padStart(2, "0")).join("");
    if (signature === "4d3c2b1a") return true;
    if (signature === "1a2b3c4d") return false;
    throw new Error("PCAPNG字节序标记无效。");
  }

  // PCAPNG timestamps are unsigned 64-bit counters, scaled by an interface's
  // decimal/binary resolution plus a signed seconds offset. Keep the counter
  // exact before converting to the legacy Number-valued display timestamp.
  function decimalTicks(ticks, resolution) {
    const exponent = resolution & 127, binary = Boolean(resolution & 128);
    const denominator = (binary ? 2n : 10n) ** BigInt(exponent);
    const negative = ticks < 0n, absolute = negative ? -ticks : ticks;
    const whole = absolute / denominator, remainder = absolute % denominator;
    const fraction = remainder ? (binary ? remainder * 5n ** BigInt(exponent) : remainder).toString().padStart(exponent, "0").replace(/0+$/, "") : "";
    return `${negative ? "-" : ""}${whole}${fraction ? `.${fraction}` : ""}`;
  }

  function captureTimestamp(counter, resolution = 6, offsetSeconds = 0) {
    if (typeof counter !== "bigint" || counter < 0n || counter > 0xffffffffffffffffn
      || !Number.isInteger(resolution) || resolution < 0 || resolution > 255
      || !Number.isSafeInteger(offsetSeconds)) throw new Error("捕获时间计数、分辨率或偏移无效。");
    const denominator = (resolution & 128 ? 2n : 10n) ** BigInt(resolution & 127);
    const ticks = counter + BigInt(offsetSeconds) * denominator;
    const timestampExact = decimalTicks(ticks, resolution);
    return { timestamp: Number(timestampExact), timestampExact, timestampTicks: ticks.toString(), timestampResolution: resolution };
  }

  function durationLabel(milliseconds) {
    if (!Number.isFinite(milliseconds) || milliseconds < 0) return "时间不完整";
    if (milliseconds === 0) return "0 ms";
    const scale = milliseconds < 0.001 ? 1e6 : milliseconds < 1 ? 1000 : 1;
    const unit = scale === 1e6 ? "ns" : scale === 1000 ? "µs" : "ms";
    return `${Number((milliseconds * scale).toPrecision(8))} ${unit}`;
  }

  function sessionKey(packet, metadata = {}) {
    if (!packet?.source || !packet?.destination) return null;
    const ordered = packet.source.localeCompare(packet.destination) <= 0;
    const a = ordered ? packet.source : packet.destination;
    const b = ordered ? packet.destination : packet.source;
    const sectionId = Number(metadata.sectionId) || 0, interfaceId = Number(metadata.interfaceId) || 0;
    return { key: `${sectionId}/${interfaceId}|${packet.transport}|${a}|${b}`, a, b, forward: ordered, sectionId, interfaceId };
  }

  // Datagrams, not bidirectional IP pairs: protocol, identification and source
  // direction are necessary to prevent mixing concurrent TCP/UDP fragments.
  function fragmentKey(packet, metadata = {}) {
    if (!packet?.fragmented || packet.fragmentIdentityAmbiguous || ![4, 6].includes(packet.ipVersion)
      || !Number.isInteger(packet.fragmentId) || packet.fragmentId < 0 || packet.fragmentId > 0xffffffff
      || !Number.isInteger(packet.fragmentProtocol) || !packet.sourceIp || !packet.destinationIp) return null;
    return JSON.stringify([metadata.sectionId ?? 0, metadata.interfaceId ?? 0, packet.ipVersion,
      packet.sourceIp, packet.destinationIp, packet.fragmentProtocol, packet.fragmentId]);
  }

  class SessionAccumulator {
    constructor(options = {}) {
      this.maxSessions = Math.max(1, Math.min(MAX_SESSIONS, Number(options.maxSessions) || MAX_SESSIONS));
      this.sessions = new Map();
      this.exactTimes = new Map();
      this.packetCount = 0;
      this.parsedPackets = 0;
      this.unparsedPackets = 0;
      this.capturedBytes = 0;
      this.originalBytes = 0;
      this.overflowSessions = 0;
      this.nonInitialFragments = 0;
      this.linkTypes = new Map();
    }

    add(packet, metadata = {}) {
      this.packetCount += 1;
      this.capturedBytes += Number(metadata.capturedLength) || 0;
      this.originalBytes += Number(metadata.originalLength) || 0;
      const linkType = Number(metadata.linkType);
      if (Number.isFinite(linkType)) this.linkTypes.set(linkType, (this.linkTypes.get(linkType) || 0) + 1);
      if (packet?.nonInitialFragment) this.nonInitialFragments += 1;
      if (!packet?.source || !packet?.destination) { this.unparsedPackets += 1; return; }
      this.parsedPackets += 1;
      const normalized = sessionKey(packet, metadata);
      if (!normalized) return;
      let session = this.sessions.get(normalized.key);
      if (!session) {
        if (this.sessions.size >= this.maxSessions) { this.overflowSessions += 1; return; }
        session = { key: normalized.key, protocol: packet.transport, a: normalized.a, b: normalized.b, aIp: normalized.forward ? packet.sourceIp : packet.destinationIp, bIp: normalized.forward ? packet.destinationIp : packet.sourceIp, sectionId: normalized.sectionId, interfaceId: normalized.interfaceId, packets: 0, bytes: 0, capturedBytes: 0, aToBPackets: 0, bToAPackets: 0, aToBBytes: 0, bToABytes: 0, firstTimestamp: null, lastTimestamp: null, unknownTimestamps: 0, tcpFlags: 0, fragmentedPackets: 0, truncatedPackets: 0, malformedPackets: 0, firstFrame: metadata.index ?? null, lastFrame: null, firstOffset: metadata.recordOffset ?? null, lastOffset: null };
        this.sessions.set(normalized.key, session);
      }
      const bytes = Number(metadata.originalLength) || Number(metadata.capturedLength) || 0;
      session.packets += 1;
      session.bytes += bytes;
      session.capturedBytes += Number(metadata.capturedLength) || 0;
      session.lastFrame = metadata.index ?? null;
      session.lastOffset = metadata.recordOffset ?? null;
      if (packet.fragmented) session.fragmentedPackets += 1;
      if (packet.truncated || Number(metadata.originalLength) > Number(metadata.capturedLength)) session.truncatedPackets += 1;
      if (packet.malformed) session.malformedPackets += 1;
      if (normalized.forward) { session.aToBPackets += 1; session.aToBBytes += bytes; }
      else { session.bToAPackets += 1; session.bToABytes += bytes; }
      if (packet.transport === "TCP") session.tcpFlags |= Number(packet.flags) || 0;
      const timestamp = typeof metadata.timestamp === "number" ? metadata.timestamp : NaN;
      if (Number.isFinite(timestamp)) {
        session.firstTimestamp = session.firstTimestamp == null ? timestamp : Math.min(session.firstTimestamp, timestamp);
        session.lastTimestamp = session.lastTimestamp == null ? timestamp : Math.max(session.lastTimestamp, timestamp);
      } else session.unknownTimestamps += 1;
      // Only worker-supplied exact tick metadata enables high-resolution spans.
      // Older callers using Number timestamps retain an explicitly approximate path.
      if (typeof metadata.timestampTicks === "string" && metadata.timestampTicks.length <= 160
        && /^-?(?:0|[1-9][0-9]*)$/.test(metadata.timestampTicks)
        && Number.isInteger(metadata.timestampResolution) && metadata.timestampResolution >= 0 && metadata.timestampResolution <= 255) {
        const ticks = BigInt(metadata.timestampTicks), resolution = metadata.timestampResolution;
        let exact = this.exactTimes.get(normalized.key);
        if (!exact) { exact = { min: ticks, max: ticks, resolution, count: 0, compatible: true }; this.exactTimes.set(normalized.key, exact); }
        if (exact.resolution !== resolution) exact.compatible = false;
        exact.min = ticks < exact.min ? ticks : exact.min;
        exact.max = ticks > exact.max ? ticks : exact.max;
        exact.count++;
      }
    }

    result(details = {}) {
      const sessions = [...this.sessions.values()].sort((left, right) => right.packets - left.packets || right.bytes - left.bytes || left.key.localeCompare(right.key)).map((session, id) => {
        const exact = this.exactTimes.get(session.key);
        const complete = !session.unknownTimestamps && exact?.compatible && exact.count === session.packets;
        const durationMsExact = complete ? decimalTicks((exact.max - exact.min) * 1000n, exact.resolution) : null;
        return Object.freeze({ id, ...session,
          durationMs: complete ? Number(durationMsExact) : !session.unknownTimestamps && session.firstTimestamp != null && session.lastTimestamp != null ? Math.max(0, (session.lastTimestamp - session.firstTimestamp) * 1000) : null,
          durationMsExact, timestampPrecision: complete ? "capture-resolution" : session.unknownTimestamps ? "unknown" : "floating-point",
          firstTimestampExact: complete ? decimalTicks(exact.min, exact.resolution) : null,
          lastTimestampExact: complete ? decimalTicks(exact.max, exact.resolution) : null });
      });
      return Object.freeze({
        schema: "offline-crypto-tool.packet-session-index.v1",
        format: details.format || "unknown",
        ...(details.captureCoverage ? { captureCoverage: details.captureCoverage } : {}),
        packetCount: this.packetCount,
        parsedPackets: this.parsedPackets,
        unparsedPackets: this.unparsedPackets,
        capturedBytes: this.capturedBytes,
        originalBytes: this.originalBytes,
        sessionCount: sessions.length,
        overflowSessions: this.overflowSessions,
        nonInitialFragments: this.nonInitialFragments,
        sessions: Object.freeze(sessions),
        linkTypes: Object.freeze([...this.linkTypes.entries()].map(([linkType, packets]) => Object.freeze({ linkType, packets }))),
        source: details.source || null,
        note: "该索引按同一PCAPNG Section/Interface内可识别的IP/TCP/UDP端点归并，不跨接口合并；一个端点组可能含多次连接。非首片未重组，不计入端口会话；未知时间保持未知。不等同于TLS、TLCP、SSH、IPsec、UKey或其他上层协议的完整解析及安全结论。",
      });
    }
  }

  scope.WorkspacePacketCore = Object.freeze({ MAX_FILE_BYTES, MAX_PACKET_BYTES, MAX_PACKETS, MAX_SESSIONS, PACKET_PREFIX_BYTES, read16, read32, nullLoopIpOffset, ipFrameOffset, captureKind, parsePcapHeader, pcapngEndian, parsePacket, sessionKey, fragmentKey, captureTimestamp, durationLabel, SessionAccumulator });
})(globalThis);
