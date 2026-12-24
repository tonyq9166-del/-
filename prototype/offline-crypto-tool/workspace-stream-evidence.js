/* TCP/TLS capture reconstruction, not an endpoint TCP implementation.
 * RFC 9293 3.4: serial arithmetic and SYN's sequence position.
 * Only contiguous, unambiguous bytes enter existing protocol parsers. All
 * captured fragments (including alternatives) remain attached as evidence.
 */
((scope) => {
  'use strict';
  if (scope.WorkspaceStreamEvidence) return;
  const MOD = 0x100000000, HALF = 0x80000000;
  const serial = n => ((n % MOD) + MOD) % MOD;
  const seq = n => Number.isInteger(n) && n >= 0 && n < MOD;
  // Coverage of declared TCP payload intervals only. This does not fabricate
  // bytes: callers must compare every returned overlap against actual payload.
  function sequenceCoverage(input) {
    if (!Array.isArray(input) || input.length > 100000) throw Error('TCP片段数量无效');
    if (!input.length) return { anchor: null, ranges: [], gaps: [], overlaps: [], complete: true };
    if (input.some(s => !seq(s.sequence) || !Number.isSafeInteger(s.length) || s.length <= 0 || s.length >= HALF)) throw Error('TCP原始序号或载荷长度无效');
    const first = input[0].sequence;
    const ranges = input.map((s, index) => {
      const d = serial(s.sequence - first);
      if (d === HALF) throw Error('TCP序号相距半个序号空间，顺序有歧义');
      const start = d >= HALF ? d - MOD : d;
      return { index, sequence: s.sequence, frame: s.frame, start, end: start + s.length };
    }).sort((a, b) => a.start - b.start || a.index - b.index);
    const origin = ranges[0].start, anchor = serial(first + origin);
    let farthest = origin;for (const r of ranges) farthest = Math.max(farthest, r.end);
    if (farthest - origin >= HALF) throw Error('TCP观察跨度达到半个序号空间，顺序有歧义');
    for (const r of ranges) { r.start -= origin; r.end -= origin; }
    const pieces = [], gaps = [], overlaps = []; let high = 0;
    for (const r of ranges) {
      if (r.start > high) gaps.push({ streamOffset: high, nextOffset: r.start, missingBytes: r.start - high, nextFrame: r.frame });
      let lo = 0, hi = pieces.length;
      while (lo < hi) { const mid = (lo + hi) >>> 1; if (pieces[mid].end <= r.start) lo = mid + 1; else hi = mid; }
      for (let i = lo; i < pieces.length && pieces[i].start < r.end; i++) {
        if (overlaps.length >= 4096) throw Error('TCP重传覆盖超过4096处，未自动核验');
        const p = pieces[i], start = Math.max(p.start, r.start), end = Math.min(p.end, r.end);
        overlaps.push({ first: p.index, second: r.index, firstOffset: start - p.originalStart, secondOffset: start - r.start, length: end - start, sequence: serial(anchor + start) });
      }
      if (r.end > high) { pieces.push({ ...r, originalStart: r.start, start: Math.max(high, r.start) }); high = r.end; }
    }
    return { anchor, ranges, gaps, overlaps, complete: !gaps.length };
  }
  const cat = parts => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0; for (const part of parts) { out.set(part, at); at += part.length; }
    return out;
  };
  function reassemble(frames, from, to) {
    const segments = [], excludedFrames = [];
    for (let order = 0; order < frames.length; order++) {
      const frame = frames[order], raw = frame.parsed || {};
      if ((raw.fragmented || raw.malformed || raw.truncated) && raw.srcIp === from?.ip && raw.dstIp === to?.ip) {
        if (excludedFrames.length < 64) excludedFrames.push({ frameIndex: frame.index ?? order + 1, reasons: raw.boundaryIssues || ['IP 分片或报文边界不完整'] });
        continue;
      }
      const p = typeof tcpParsedFrame === 'function' ? tcpParsedFrame(frame) : frame.parsed;
      if (!p || p.fragmented || p.malformed || p.truncated || p.layer4 !== 'TCP' || !tcpSameEndpoint(p, from, 'src') || !tcpSameEndpoint(p, to, 'dst') || !p.payload?.length) continue;
      segments.push({ frameIndex: frame.index ?? order + 1, order,
        scope: `${frame.sectionId ?? 0}/${frame.interfaceId ?? 0}`,
        sequence: seq(p.sequence) ? serial(p.sequence + ((p.flags & 2) ? 1 : 0)) : null,
        // A view is sufficient while the synchronous builder runs. Published
        // evidence below is copied so later input edits cannot change it.
        payload: p.payload });
    }
    const sequenceUnavailable = segments.some(s => s.sequence === null);
    const mixedScope = new Set(segments.map(s => s.scope)).size > 1;
    let anchor = segments.find(s => s.sequence !== null)?.sequence ?? 0;
    let sequenceAmbiguous = mixedScope;
    for (const s of segments) {
      const distance = serial((s.sequence ?? anchor) - anchor);
      if (distance === HALF) sequenceAmbiguous = true;
      s.start = distance >= HALF ? distance - MOD : distance;
      s.end = s.start + s.payload.length;
    }
    const pieces = [], conflicts = [], gaps = [], runs = [];
    let duplicateCount = 0, retransmissionCount = 0, high = null;
    if (sequenceUnavailable || sequenceAmbiguous) {
      // Unknown order or mixed capture interfaces must not become a guessed
      // concatenation. Each captured fragment remains separately inspectable.
      for (const s of segments) { runs.push({ start: pieces.length, end: pieces.length + 1 }); pieces.push({ ...s, sourceOffset: 0 }); }
    } else {
      segments.sort((a, b) => a.start - b.start || a.frameIndex - b.frameIndex || a.order - b.order);
      const origin = segments[0]?.start ?? 0;
      anchor = serial(anchor + origin);
      for (const s of segments) { s.start -= origin; s.end -= origin; }
      for (const s of segments) {
        const covered = high === null ? 0 : Math.max(0, Math.min(high, s.end) - s.start);
        let differs = false;
        if (covered > 0) {
          // Binary search retained disjoint intervals, then compare ALL overlap
          // bytes. A shared prefix/hash is not duplicate evidence.
          let lo = 0, hi = pieces.length;
          while (lo < hi) { const mid = (lo + hi) >>> 1; if (pieces[mid].end <= s.start) lo = mid + 1; else hi = mid; }
          for (let i = lo; i < pieces.length && pieces[i].start < s.end; i++) {
            const p = pieces[i], start = Math.max(p.start, s.start), end = Math.min(p.end, s.end);
            let first = null, last = null, count = 0;
            for (let n = start; n < end; n++) if (p.payload[p.sourceOffset + n - p.start] !== s.payload[n - s.start]) {
              first ??= n; last = n; count++;
            }
            if (first !== null) {
              differs = true;
              conflicts.push({ sequence: serial(anchor + first), streamOffset: first,
                endOffset: last + 1, conflictingBytes: count,
                firstFrame: p.frameIndex, alternateFrame: s.frameIndex });
            }
          }
          if (!differs && s.end <= high) duplicateCount++;
          else retransmissionCount++;
        }
        if (high === null || s.start > high) {
          if (high !== null) gaps.push({ sequence: serial(anchor + high), streamOffset: high,
            nextSequence: s.sequence, missingBytes: s.start - high, nextFrame: s.frameIndex });
          runs.push({ start: pieces.length, end: pieces.length });
        }
        if (high === null || s.end > high) {
          const skip = high === null ? 0 : Math.max(0, high - s.start);
          pieces.push({ ...s, start: s.start + skip, sourceOffset: skip });
          high = s.end; runs[runs.length - 1].end = pieces.length;
        }
      }
    }
    const observedBytes = cat(pieces.map(p => p.payload.subarray(p.sourceOffset)));
    let at = 0;
    const capturedRanges = pieces.map(p => {
      const range = { start: at, end: at + p.payload.length - p.sourceOffset,
        frameIndex: p.frameIndex, sequence: p.sequence === null ? null : serial(p.sequence + p.sourceOffset),
        streamOffset: sequenceUnavailable || sequenceAmbiguous ? null : p.start, sourceOffset: p.sourceOffset };
      at = range.end; return range;
    });
    const capturedRuns = runs.map(run => ({ start: capturedRanges[run.start]?.start ?? 0,
      end: capturedRanges[run.end - 1]?.end ?? 0, firstFrame: capturedRanges[run.start]?.frameIndex }));
    let prefix = capturedRuns[0]?.end ?? 0;
    // Stop before the first disputed byte, even when the rest of that TCP
    // segment agrees. A selected copy cannot stand for both alternatives.
    let earliestConflict = Infinity;
    for (const c of conflicts) earliestConflict = Math.min(earliestConflict, c.streamOffset);
    for (const r of capturedRanges) {
      if (r.start >= prefix) break;
      if (earliestConflict >= r.streamOffset && earliestConflict < r.streamOffset + r.end - r.start) {
        prefix = Math.min(prefix, r.start + earliestConflict - r.streamOffset); break;
      }
    }
    const ranges = capturedRanges.filter(r => r.start < prefix).map(r => ({ ...r, end: Math.min(prefix, r.end) }));
    const issues = [];
    if (excludedFrames.length) issues.push('同方向存在未完整重组或边界无效的 IP 报文，未将其作为完整 TCP 载荷');
    if (sequenceUnavailable) issues.push('TCP序号缺失，未按捕获顺序拼接成完整流');
    if (sequenceAmbiguous) issues.push(mixedScope ? '材料跨捕获接口，未合并为同一TCP流' : 'TCP序号相距半个序号空间，顺序有歧义');
    if (gaps.length) issues.push(`TCP存在${gaps.length}处缺口，共缺少${gaps.reduce((n, g) => n + g.missingBytes, 0)}字节；未跨缺口拼接`);
    if (conflicts.length) issues.push(`TCP重叠载荷存在${conflicts.length}处内容冲突；未将冲突当作普通重传`);
    return { bytes: prefix === observedBytes.length ? observedBytes : observedBytes.slice(0, prefix), ranges, duplicateCount, retransmissionCount,
      gapCount: gaps.length, conflictCount: conflicts.length, sequenceUnavailable, sequenceAmbiguous,
      gaps, conflicts, issues, observedBytes, capturedRanges, capturedRuns, excludedFrames,
      sequenceAnchor: sequenceUnavailable || sequenceAmbiguous ? null : anchor,
      capturedFragments: issues.length ? segments.map(s => ({ frameIndex: s.frameIndex, sequence: s.sequence, scope: s.scope, bytes: new Uint8Array(s.payload) })) : [],
      complete: !issues.length, observedByteLength: observedBytes.length, parsedByteLength: prefix,
      remainingObservedBytes: observedBytes.length - prefix };
  }
  const describe = t => ({ scope: 'captured-range-only', sequenceAnchor: t.sequenceAnchor, complete: t.complete, gapCount: t.gapCount, conflictCount: t.conflictCount,
    duplicateCount: t.duplicateCount, retransmissionCount: t.retransmissionCount,
    sequenceUnavailable: t.sequenceUnavailable, sequenceAmbiguous: t.sequenceAmbiguous,
    observedBytes: t.observedByteLength, parsedBytes: t.parsedByteLength,
    remainingObservedBytes: t.remainingObservedBytes, gaps: t.gaps, conflicts: t.conflicts, issues: t.issues });
  const ambiguous = c => [c?.clientTransport, c?.serverTransport].some(t => t?.conflictCount || t?.sequenceAmbiguous);
  const ambiguityNote = 'TCP重叠内容冲突或序号顺序有歧义；原报文已保留，未选择一种字节版本进行自动验签。';
  if (typeof tcpReassembledStream === 'function') tcpReassembledStream = reassemble;
  if (typeof tlsReassembledEvidence === 'function') tlsReassembledEvidence = reassemble;
  const P = scope.WorkspaceProtocolEvidence;
  const completeHello = stream => stream.handshakes?.some(h => [1, 2].includes(h.type) && h.body?.length >= 38);
  if (P && typeof tlsSessionGroups === 'function' && typeof tcpSessionGroups === 'function') {
    const original = tlsSessionGroups;
    tlsSessionGroups = function (frames) {
      const groups = original(frames);
      const key = f => `${f.sectionId ?? 0}/${f.interfaceId ?? 0}/${f.index}`;
      const included = new Set(groups.flatMap(g => g.frames.map(key)));
      // Reuse the already-installed TCP connection/Section/Interface splitter;
      // do not invent a second endpoint grouping or merge separate connections.
      for (const group of tcpSessionGroups(frames)) {
        if (group.frames.some(f => included.has(key(f)))) continue;
        const ep = tlsSessionEndpoints(group.frames);
        if (!ep.client || !ep.server) continue;
        const found = [[ep.client, ep.server], [ep.server, ep.client]].some(([from, to]) => {
          try { return completeHello(P.tlsCapturedStream(reassemble(group.frames, from, to).bytes)); }
          catch { return false; }
        });
        if (found) { groups.push(group); for (const f of group.frames) included.add(key(f)); }
      }
      return groups.sort((a, b) => (a.frames[0]?.index ?? 0) - (b.frames[0]?.index ?? 0));
    };
  }
  if (P && typeof parseTlsTransportStream === 'function') {
    // The original row builder returns before the later facts wrapper when
    // both directions start with CONNECT/HTTP. Recover at the actual entry,
    // using the existing complete-Hello check and preserving prefix offsets.
    parseTlsTransportStream = bytes => P.tlsCapturedStream(bytes);
  }
  if (P && typeof tlsSessionEndpoints === 'function') {
    const original = tlsSessionEndpoints;
    tlsSessionEndpoints = function (frames) {
      const endpoints = new Map();
      for (const f of frames) {
        const p = f.parsed; if (p?.layer4 !== 'TCP') continue;
        for (const [ip, port] of [[p.srcIp, p.srcPort], [p.dstIp, p.dstPort]])
          if (ip && port !== undefined) endpoints.set(JSON.stringify([ip, port]), { ip, port });
      }
      const all = [...endpoints.values()];
      if (all.length === 2) for (const [from, to] of [[all[0], all[1]], [all[1], all[0]]]) {
        const t = reassemble(frames, from, to);
        let stream; try { stream = P.tlsCapturedStream(t.bytes); } catch { continue; }
        if (stream.handshakes.some(h => h.type === 1 && h.body?.length >= 38)) return { client: from, server: to };
        if (stream.handshakes.some(h => h.type === 2 && h.body?.length >= 38)) return { client: to, server: from };
      }
      return original(frames);
    };
  }
  for (const name of ['tlsServerKeyExchangeEvidence', 'tlsCertificateVerifyEvidence']) {
    const original = scope[name];
    if (typeof original === 'function') scope[name] = function (body, context) {
      return ambiguous(context) ? { reason: ambiguityNote } : original.apply(this, arguments);
    };
  }
  const T = scope.WorkspaceTlcpVerification;
  if (T) scope.WorkspaceTlcpVerification = Object.freeze({ ...T,
    prepare(kind, context) {
      if (ambiguous(context)) throw Object.assign(Error(ambiguityNote), { code: 'TCP_EVIDENCE_AMBIGUOUS' });
      return T.prepare(kind, context);
    },
    async verify(kind, context, backend) {
      if (backend?.signal?.aborted || backend?.cancelled?.()) throw Object.assign(Error('TLCP核验已取消。'), { name: 'AbortError', code: 'ABORT_ERR' });
      if (ambiguous(context)) return { status: '材料冲突', verified: null, executed: false,
        code: 'TCP_EVIDENCE_AMBIGUOUS', note: ambiguityNote, trust: '未执行证书链/信任验证' };
      return T.verify(kind, context, backend);
    }
  });
  function annotate(row, client, server, detailKey) {
    const evidence = { client: describe(client), server: describe(server) };
    row.transportEvidence = evidence;
    if (row[detailKey]) row[detailKey].transportEvidence = evidence;
    const problems = [...client.issues.map(s => `客户端：${s}`), ...server.issues.map(s => `服务端：${s}`)];
    if (!problems.length) return row;
    const note = problems.join('；') + '。仅将首段连续、无冲突字节交给协议解析；其余片段及冲突原文保留在捕获帧中。';
    row.fields ||= {}; row.fields['TCP重组说明'] = note;
    row.fields['捕获唯一载荷字节'] = client.observedByteLength + server.observedByteLength;
    row.fields['参与连续解析字节'] = client.parsedByteLength + server.parsedByteLength;
    row.detailLines = [...(row.detailLines || []), note];
    row.summary = `${row.summary || ''}（TCP重组材料不完整）`;
    row.search = `${row.search || ''} ${note}`;
    // The actual TLS/TCP tables render fixed detail properties rather than
    // arbitrary row.fields. Keep the visible capture status in sync as well.
    if (detailKey === 'tlsDetail' && row.tlsDetail) {
      row.tlsDetail.handshakeEvidence = [row.tlsDetail.handshakeEvidence, note].filter(Boolean).join('；');
      row.tlsDetail.label = row.tlsDetail.handshakeEvidence;
      row.sessionStatus = row.tlsDetail.handshakeEvidence;
      row.fields['捕获状态'] = row.tlsDetail.handshakeEvidence;
    }
    return row;
  }
  for (const name of ['renderTlsSessionDetail', 'renderTcpSessionDetail']) {
    const original = scope[name]; if (typeof original !== 'function') continue;
    scope[name] = function (row) {
      const html = original.apply(this, arguments), note = row?.fields?.['TCP重组说明'];
      if (!note || typeof html !== 'string' || typeof renderTlsFullRow !== 'function') return html;
      const evidence = renderTlsFullRow('TCP重组说明', note)
        + renderTlsFullRow('捕获字节 / 连续解析字节', `${row.fields['捕获唯一载荷字节']} / ${row.fields['参与连续解析字节']} 字节`);
      return html.replace('</tbody>', evidence + '</tbody>');
    };
  }
  for (const [name, detailKey, endpointFn] of [
    ['tlsSessionRowFromGroup', 'tlsDetail', () => tlsSessionEndpoints],
    ['tcpSessionRowFromGroup', 'tcpDetail', () => tcpSessionEndpoints]
  ]) {
    const original = scope[name]; if (typeof original !== 'function') continue;
    scope[name] = async function (pageId, group, sequence, containerType) {
      const endpoints = endpointFn()(group.frames);
      if (!endpoints.client || !endpoints.server) return original.apply(this, arguments);
      const client = reassemble(group.frames, endpoints.client, endpoints.server), server = reassemble(group.frames, endpoints.server, endpoints.client);
      let row = await original.apply(this, arguments);
      if (!row && (!client.complete || !server.complete)) {
        const note = 'TCP重组材料不完整，未取得可用于完整协议解析的连续字节。';
        row = makeProtocolRow(pageId, group.frames[0] || { index: sequence }, group.frames[0]?.parsed || {}, {
          sequence, protocol: pageId === 'tls' ? 'TLS/TLCP待解析' : 'TCP',
          sourceAddress: endpoints.client.ip, sourcePort: endpoints.client.port,
          destinationAddress: endpoints.server.ip, destinationPort: endpoints.server.port,
          packetCount: group.frames.length, byteCount: client.observedByteLength + server.observedByteLength,
          sessionStatus: note, summary: note, fields: {}, detailLines: [], risks: [] });
        row.sessionId = `${pageId}-partial-${sequence}`;
      }
      return row ? annotate(row, client, server, detailKey) : row;
    };
  }
  // Complete container scanning and complete network datagrams are different
  // claims. Keep bounded original-frame references separate from captureCoverage.
  const originalScopes = scope.analyzeProtocolFrameScopes;
  if (typeof originalScopes === 'function') scope.analyzeProtocolFrameScopes = async function (pageId, inputFrames, source, containerType, options) {
    // Raw OUT/IN logs are UKey input, not captured IPv4 datagrams. In
    // particular ASCII 'O' (0x4f) can be guessed as an IPv4 version/IHL byte.
    // Only the existing log parser may confirm this exception; actual capture
    // containers and all network protocol pages retain the boundary isolation.
    if (pageId === 'ukey' && containerType === 'Raw bytes' && inputFrames.length === 1 &&
        typeof scope.parseUkeyTextApduPackets === 'function' &&
        scope.parseUkeyTextApduPackets(inputFrames[0].data || new Uint8Array()).length) {
      return originalScopes.call(this, pageId, inputFrames, source, containerType, options);
    }
    const frames = reassembleIpv4ProtocolFrames(inputFrames), entries = [], usable = []; let count = 0;
    for (const frame of frames) {
      const p = frame.parsed || {}, excluded = Boolean(p.fragmented || p.malformed || p.truncated);
      const reasons = p.boundaryIssues?.length ? p.boundaryIssues : excluded ? ['IP 分片未补齐、首部无效或捕获长度不足，未进入上层解析。'] : [];
      if (reasons.length) {
        count++;
        if (entries.length < 64) entries.push({ frameIndex: frame.index, sectionId: frame.sectionId ?? 0, interfaceId: frame.interfaceId ?? 0,
          fileOffset: frame.offset ?? frame.fileOffset ?? null, capturedLength: frame.data?.length ?? null, excludedFromUpperLayer: excluded,
          source: p.srcIp, destination: p.dstIp, protocol: p.protocol, fragmentOffset: p.fragmentOffset, moreFragments: p.moreFragments, reasons });
      }
      if (!excluded) usable.push(frame);
    }
    const result = await originalScopes.call(this, pageId, usable, source, containerType, options);
    if (count) result.packetBoundaryEvidence = { count, entries, omitted: count - entries.length, originalFramesRetainedInInput: true };
    return result;
  };
  function boundaryDetails(evidence) {
    const esc = value => escapeHtml(String(value ?? '未知'));
    return `<details class="protocol-auxiliary"><summary>报文边界线索（${evidence.count} 帧）</summary><div class="protocol-auxiliary-content"><ul>${evidence.entries.map(e => `<li>帧 ${esc(e.frameIndex)} · Section/Interface ${esc(e.sectionId)}/${esc(e.interfaceId)} · 文件偏移 ${esc(e.fileOffset)}：${esc(e.reasons.join('；'))}</li>`).join('')}</ul>${evidence.omitted ? `<p>其余 ${evidence.omitted} 帧未在此展开；原始抓包保留全部帧。</p>` : ''}</div></details>`;
  }
  for (const name of ['renderSshProtocolResults','renderTlsProtocolResults','renderTcpProtocolResults','renderIpsecProtocolResults']) {
    const original = scope[name]; if (typeof original !== 'function') continue;
    scope[name] = function (id) {
      const html = original.apply(this, arguments), evidence = state.protocolAnalyses?.[id]?.packetBoundaryEvidence;
      if (!evidence?.count) return html;
      // Outside the summary grid: long reasons must not become a narrow cell.
      return html.replace(/(<div class="protocol-summary-strip">[\s\S]*?<\/div>)/, `$1${boundaryDetails(evidence)}`);
    };
  }
  scope.WorkspaceStreamEvidence = Object.freeze({ reassemble, sequenceCoverage, describe, annotate });
})(globalThis);
