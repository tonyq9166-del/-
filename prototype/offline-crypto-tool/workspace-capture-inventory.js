/* One classification per original frame. Header inventory is not a protocol
 * conversation, decryption, authentication or trust conclusion. */
((scope) => {
  "use strict";
  const read16 = (b, p) => (b[p] << 8) | b[p + 1];
  const hexType = n => `0x${n.toString(16).padStart(4, "0")}`;
  const result = (protocol, kind, detail, extra = {}) => ({ protocol, scope: kind, detail, ...extra });
  const raw = frame => {
    const value = frame?.data ?? frame?.bytes;
    if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    return value instanceof ArrayBuffer ? new Uint8Array(value) : null;
  };
  const ipDetail = "按原始 IP 协议号和已捕获头部识别；不代表内容解密、认证或完整应用层解析。";
  const messageDetail = "按实际消息结构及服务端口基本识别；未检查请求应答配对或内容可信性。";
  function dnsMessage(b, netbios = false) {
    if (b.length < 12) return false;
    const counts = [4, 6, 8, 10].map(p => read16(b, p));
    if (!counts.some(Boolean) || counts.reduce((a, c) => a + c, 0) > 2048) return false;
    let work = 0;
    function name(start) {
      let p = start, after = null, length = 0, first = true;
      const seen = new Set();
      while (p < b.length && ++work < 16384) {
        if (seen.has(p)) return null;
        seen.add(p);
        const size = b[p++];
        if (!size) return after ?? p;
        if ((size & 0xc0) === 0xc0) {
          if (p >= b.length) return null;
          const target = ((size & 0x3f) << 8) | b[p++];
          if (target < 12 || target >= b.length) return null;
          if (after === null) after = p;
          p = target; continue;
        }
        if (size > 63 || p + size > b.length || (length += size + 1) > 255) return null;
        if (first && netbios && (size !== 32 || b.subarray(p, p + 32).some(x => x < 65 || x > 80))) return null;
        first = false; p += size;
      }
      return null;
    }
    let p = 12;
    for (let section = 0; section < 4; section++) for (let i = 0; i < counts[section]; i++) {
      p = name(p); if (p === null) return false;
      if (!section) { if (p + 4 > b.length) return false; p += 4; }
      else { if (p + 10 > b.length) return false; const size = read16(b, p + 8); p += 10 + size; if (p > b.length) return false; }
    }
    return p === b.length;
  }
  function dhcp(b) {
    if (b.length < 244 || ![1, 2].includes(b[0]) || !b[1] || b[2] < 1 || b[2] > 16
      || b[236] !== 99 || b[237] !== 130 || b[238] !== 83 || b[239] !== 99) return false;
    let message = false;
    for (let p = 240; p < b.length;) {
      const tag = b[p++]; if (!tag) continue; if (tag === 255) return message;
      if (p >= b.length) return false; const size = b[p++]; if (p + size > b.length) return false;
      if (tag === 53 && size === 1 && b[p] > 0) message = true;
      p += size;
    }
    return false;
  }
  function dhcp6(b) {
    if (b.length < 4 || b[0] < 1 || b[0] > 36) return false;
    let p = b[0] === 12 || b[0] === 13 ? 34 : 4;
    if (p > b.length) return false;
    while (p < b.length) { if (p + 4 > b.length) return false; const size = read16(b, p + 2); p += 4 + size; if (p > b.length) return false; }
    return true;
  }
  function ssdp(b) {
    if (b.length < 24 || b.length > 65535) return false;
    let text = ""; for (let i = 0; i < Math.min(b.length, 8192); i++) { if (b[i] > 127) return false; text += String.fromCharCode(b[i]); }
    if (!/^(?:M-SEARCH \* HTTP\/1\.1|NOTIFY \* HTTP\/1\.1|HTTP\/1\.1 200(?: |\r?\n))/i.test(text)) return false;
    return /\r?\n(?:ST|NT|USN|MAN):[^\r\n]+/i.test(text) && /\r?\n\r?\n/.test(text);
  }
  function ike(b) {
    if (b.length < 28 || (b[17] >>> 4) < 1 || (b[17] >>> 4) > 2 || b[18] < 1) return false;
    const size = new DataView(b.buffer, b.byteOffset, b.byteLength).getUint32(24);
    return size === b.length && b.subarray(0, 8).some(Boolean);
  }
  function udpMessage(b, offset, end, ipVersion, truncated) {
    if (offset + 8 > end) return result("UDP", "ip-header", ipDetail, { truncated: true });
    const a = read16(b, offset), z = read16(b, offset + 2), declared = read16(b, offset + 4);
    const length = !declared && ipVersion === 6 ? end - offset : declared;
    if (length < 8 || offset + length > end || truncated) return result("UDP", "ip-header", ipDetail, { truncated: offset + length > end || truncated, malformed: length < 8 });
    const body = b.subarray(offset + 8, offset + length), ports = [a, z];
    const msg = protocol => result(protocol, "message-header", messageDetail);
    if (ports.includes(5353) && dnsMessage(body)) return msg("mDNS");
    if (ports.includes(5355) && dnsMessage(body)) return msg("LLMNR");
    if (ports.includes(137) && dnsMessage(body, true)) return msg("NBNS");
    if (ports.includes(53) && dnsMessage(body)) return msg("DNS");
    if (ports.some(x => x === 67 || x === 68) && dhcp(body)) return msg("DHCP");
    if (ipVersion === 6 && ports.some(x => x === 546 || x === 547) && dhcp6(body)) return msg("DHCPv6");
    if (ports.includes(1900) && ssdp(body)) return msg("SSDP");
    if (ports.includes(500) && ike(body)) return msg("IKE");
    if (ports.includes(4500) && body.length > 4 && body.subarray(0, 4).every(x => x === 0) && ike(body.subarray(4))) return msg("IKE");
    return result("UDP", "ip-header", ipDetail);
  }
  function transport(b, offset, end, number, version, fragmented, truncated) {
    const name = ({ 6: "TCP", 17: "UDP", 1: "ICMP", 2: "IGMP", 50: "ESP", 51: "AH", 58: "ICMPv6", 59: "IPv6 无后续头" })[number] || `IPv${version}（协议 ${number}）`;
    if (fragmented) return result(`${name}（IPv${version}分片）`, "fragment", `按原始 IPv${version} 外层协议号 ${number} 计数；清单未重组，不能推断每片含完整上层头部。`, { fragmented: true, truncated });
    if (number === 17) return udpMessage(b, offset, end, version, truncated);
    const min = ({ 6: 20, 1: 4, 2: 8, 50: 8, 51: 12, 58: 4 })[number] || 0;
    return result(name, "ip-header", ipDetail, { truncated: truncated || offset + min > end });
  }
  function ip(b, offset, expected) {
    const bad = detail => result(`IPv${expected}（头部不完整）`, "unrecognized", detail, { truncated: true });
    if (offset >= b.length || b[offset] >>> 4 !== expected) return bad("链路声明与已捕获 IP 版本不一致，未猜测载荷协议。");
    if (expected === 4) {
      if (offset + 20 > b.length) return bad("IPv4 固定头未完整捕获。");
      const header = (b[offset] & 15) * 4, length = read16(b, offset + 2);
      if (header < 20 || length < header || offset + header > b.length) return bad("IPv4 头长或总长度无效，未猜测载荷协议。");
      const flags = read16(b, offset + 6), end = Math.min(b.length, offset + length);
      return transport(b, offset + header, end, b[offset + 9], 4, Boolean(flags & 0x3fff), offset + length > b.length);
    }
    if (offset + 40 > b.length) return bad("IPv6 固定头未完整捕获。");
    const length = read16(b, offset + 4); let number = b[offset + 6], cursor = offset + 40;
    if (!length && number !== 59) return result("IPv6（载荷长度未确定）", "unrecognized", "未在清单推断 IPv6 Jumbo Payload 长度；原有解析路径保持不变。");
    const end = Math.min(b.length, cursor + length), truncated = cursor + length > b.length;
    for (let count = 0; [0, 43, 44, 60].includes(number); count++) {
      if (count >= 32 || cursor + 2 > end) return bad("IPv6 扩展头未完整捕获或超过有界识别范围。");
      const next = b[cursor], size = number === 44 ? 8 : (b[cursor + 1] + 1) * 8;
      if (cursor + size > end) return bad("IPv6 扩展头长度超出已捕获边界。");
      if (number === 44 && (read16(b, cursor + 2) & 0xfff9)) return transport(b, cursor + 8, end, next, 6, true, truncated);
      cursor += size; number = next;
    }
    return transport(b, cursor, end, number, 6, false, truncated);
  }
  function lldp(b, start, end) {
    let p = start, count = 0;
    while (p + 2 <= end && count < 128) {
      const word = read16(b, p), type = word >>> 9, size = word & 511; p += 2;
      if (p + size > end) return false;
      if (!type) return !size && count >= 3;
      if (count < 3 && (type !== count + 1 || size < 2 || type === 3 && size !== 2)) return false;
      count++; p += size;
    }
    return false;
  }
  function classify(frame) {
    const b = raw(frame), link = frame?.linkType;
    if (!b) return result("原帧字节不可用", "unrecognized", "历史或外部记录未提供原始帧字节，未根据名称猜测协议。");
    if (link === 249) return result("USBPcap", "link-header", "捕获链路类型为 USBPcap；不据此认定存在 UKey 或 APDU 操作。");
    let offset, type;
    if (link === 1) { if (b.length < 14) return result("Ethernet（头部不完整）", "unrecognized", "Ethernet 固定头未完整捕获。", { truncated: true }); offset = 14; type = read16(b, 12); }
    else if (link === 113) { if (b.length < 16) return result("Linux SLL（头部不完整）", "unrecognized", "Linux cooked 固定头未完整捕获。", { truncated: true }); offset = 16; type = read16(b, 14); }
    else if (link === 276) { if (b.length < 20) return result("Linux SLL2（头部不完整）", "unrecognized", "Linux cooked v2 固定头未完整捕获。", { truncated: true }); offset = 20; type = read16(b, 0); }
    else if ([101, 228, 229].includes(link)) {
      const version = link === 228 ? 4 : link === 229 ? 6 : b[0] >>> 4;
      return [4, 6].includes(version) ? ip(b, 0, version) : result("Raw IP（版本未识别）", "unrecognized", "未确认原始 IP 版本，未猜测载荷协议。");
    }
    else if ([0, 108].includes(link)) { const start = scope.WorkspacePacketCore?.nullLoopIpOffset(b, link); return start === null || start === undefined ? result("NULL/LOOP（地址族未识别）", "unrecognized", "未确认地址族与 IP 版本，未猜测载荷偏移。") : ip(b, start, b[start] >>> 4); }
    else return result(`链路类型 ${Number.isSafeInteger(link) ? link : "未知"}`, "unrecognized", "此清单尚未识别该捕获链路，保留原始帧与已有解析结果。");
    for (let count = 0; [0x8100, 0x88a8, 0x9100].includes(type); count++) { if (count >= 32 || offset + 4 > b.length) return result("VLAN（头部不完整）", "unrecognized", "VLAN 标签栈未完整捕获或超过有界识别范围。", { truncated: true }); type = read16(b, offset + 2); offset += 4; }
    if (type === 0x0800 || type === 0x86dd) return ip(b, offset, type === 0x0800 ? 4 : 6);
    if (type === 0x0806 || type === 0x8035) {
      const valid = offset + 8 <= b.length && b[offset + 4] > 0 && b[offset + 5] > 0 && offset + 8 + 2 * (b[offset + 4] + b[offset + 5]) <= b.length;
      return result(type === 0x0806 ? "ARP" : "RARP", "link-header", "按 EtherType、地址长度及 ARP 固定头基本识别；未检查地址绑定或请求应答关系。", { malformed: !valid });
    }
    if (type === 0x88cc) return result("LLDP", "link-header", "按 EtherType 及 TLV 边界基本识别；未进行拓扑或设备身份判断。", { malformed: !lldp(b, offset, b.length) });
    if (type <= 1500) {
      const end = Math.min(b.length, offset + type), p = offset;
      if (p + 7 <= end && b[p] === 0x42 && b[p + 1] === 0x42 && b[p + 2] === 3 && !read16(b, p + 3) && [0, 2, 3].includes(b[p + 5]) && [0, 2, 0x80].includes(b[p + 6])) return result("STP", "link-header", "按 IEEE 802.3 LLC 和 BPDU 协议头基本识别；未判断生成树状态。");
      return result("IEEE 802.3 LLC（未识别）", "unrecognized", "已识别长度型 Ethernet/LLC 载荷，未将其误作 IP 或 TCP。");
    }
    return result(`未知 EtherType ${hexType(type)}`, "unrecognized", "保留原始 EtherType，尚未解析该链路载荷。");
  }
  function summarize(frames, check = () => {}) {
    const counts = new Map();
    for (const frame of frames) {
      check(); const item = classify(frame), key = `${item.protocol}\n${item.scope}`;
      let entry = counts.get(key);
      if (!entry) { entry = { protocol: item.protocol, scope: item.scope, detail: item.detail, count: 0, fragmentCount: 0, truncatedCount: 0, malformedCount: 0 }; counts.set(key, entry); }
      entry.count++; if (item.fragmented) entry.fragmentCount++; if (item.truncated) entry.truncatedCount++; if (item.malformed) entry.malformedCount++;
    }
    return [...counts.values()];
  }
  scope.WorkspaceCaptureInventory = Object.freeze({ classify, summarize });
})(typeof window !== "undefined" ? window : globalThis);
