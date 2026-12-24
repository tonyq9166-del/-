/* Replayable capture evidence: retain offsets, not the complete TCP payload.
 * Consumers must finish processing each yielded window before requesting more.
 */
((scope) => {
  'use strict';
  async function* blocks(file, sourceId, options = {}) {
    const C = scope.WorkspaceLoginCorrelation;
    const windowBytes = options.blockBytes ?? 262144;
    const overlapBytes = options.overlapBytes ?? 131072;
    if (!Number.isSafeInteger(windowBytes) || !Number.isSafeInteger(overlapBytes) || overlapBytes < 0 || windowBytes <= overlapBytes || windowBytes > 16 * 1048576) throw Error('无效的重组窗口');
    const active = () => {
      if (options.signal?.aborted || options.cancelled?.()) throw new DOMException('已取消捕获匹配', 'AbortError');
    };
    // Reassembly follows TCP sequence order, so nearby payloads may require many
    // tiny reads. Keep the same 4 MiB ceiling with smaller windows: sparse
    // interleaved captures must not reread 1 MiB for each distant payload.
    const readWindows = new Map(), readWindowBytes = 65536;
    const read = async (offset, length) => {
      active();
      if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(length) || offset < 0 || length < 0 || offset + length > file.size) throw Error('原始捕获文件读取范围错误');
      const result = new Uint8Array(length);
      for (let copied = 0; copied < length;) {
        const at = offset + copied, start = Math.floor(at / readWindowBytes) * readWindowBytes;
        let bytes = readWindows.get(start);
        if (bytes) readWindows.delete(start);
        else {
          const end = Math.min(file.size, start + readWindowBytes);
          bytes = new Uint8Array(await file.slice(start, end).arrayBuffer()); active();
          if (bytes.length !== end - start) throw Error('原始捕获文件读取截断');
        }
        readWindows.set(start, bytes);
        if (readWindows.size > 64) readWindows.delete(readWindows.keys().next().value);
        const n = Math.min(length - copied, bytes.length - (at - start));
        result.set(bytes.subarray(at - start, at - start + n), copied); copied += n;
      }
      active(); return result;
    };
    const streams = new Map(), epoch = C.tcpEpochs(options.issue);
    const usb = scope.WorkspaceUsbCaptureCore?.createPayloadWindowCollector?.({windowBytes,overlapBytes,signal:options.signal,checkpoint:active});
    for await (const frame of scope.WorkspaceCaptureReader.frames(file, options)) {
      active();
      const p = C.networkPayload(frame), streamKey = epoch(p);
      yield {bytes: frame.bytes, sourceId, coordinate: 'frame', frameIndex: frame.index, hasTcpPayload: p?.kind === 'tcp' && p.bytes.length > 0,
        segments: [{start: 0, end: frame.bytes.length, fileOffset: frame.fileOffset, frameOffset: 0, frameIndex: frame.index}]};
      active();
      if(usb)for(const window of usb.push(frame)){yield C.usbPayloadBlock(window,sourceId);active();}
      if (!p?.bytes.length) continue;
      const segment = {start: 0, end: p.bytes.length, fileOffset: frame.fileOffset + p.offset, frameOffset: p.offset, frameIndex: frame.index};
      yield {bytes: p.bytes, sourceId, coordinate: 'network-payload', frameIndex: frame.index, segments: [segment]};
      active();
      if (p.kind === 'tcp') {
        if (!streams.has(streamKey)) streams.set(streamKey, []);
        streams.get(streamKey).push({...segment, seq: p.seq, length: p.bytes.length});
      }
    }
    if(usb){for(const window of usb.finish()){yield C.usbPayloadBlock(window,sourceId);active();}C.usbCollectorIssues(usb,message=>options.issue?.(message));}
    // Sequence ordering is independent of capture order. Scope includes section/interface.
    const streamsTotal = streams.size; let streamsDone = 0, recordsDone = 0, lastReassemblyProgress = 0;
    const progress = (force = false) => {if (force || Date.now() - lastReassemblyProgress >= 500) {lastReassemblyProgress = Date.now(); options.progress?.({stage: 'tcp-reassembly', offset: file.size, total: file.size, streamsDone, streamsTotal, records: recordsDone});}};
    progress(true);
    for (const [stream, records] of streams) {
      active();
      const origin = records[0].seq;
      for (const s of records) s.order = ((s.seq - origin + 2147483648) >>> 0) - 2147483648;
      records.sort((a, b) => a.order - b.order || a.frameIndex - b.frameIndex);
      let accepted = [], end = null, storage = new Uint8Array(windowBytes), pending = storage.subarray(0, 0), map = [];
      const result = () => ({bytes: pending, sourceId, coordinate: 'tcp-stream', stream, segments: map});
      const reset = () => {accepted = []; end = null; storage = new Uint8Array(windowBytes); pending = storage.subarray(0, 0); map = [];};
      const retain = () => {
        const cut = pending.length - overlapBytes;
        storage = new Uint8Array(windowBytes);
        storage.set(pending.subarray(cut));
        pending = storage.subarray(0, overlapBytes);
        map = map.filter(s => s.end > cut).map(s => {
          const skip = Math.max(0, cut - s.start);
          return {...s, start: Math.max(0, s.start - cut), end: s.end - cut, fileOffset: s.fileOffset + skip, frameOffset: s.frameOffset + skip};
        });
      };
      for (const s of records) {
        active();
        recordsDone++; progress();
        if (end !== null && s.order > end) {
          options.issue?.(`TCP ${stream} 序列缺口 ${end}-${s.order}`);
          if (pending.length) yield result();
          reset();
        }
        const length = Math.min(s.length, Math.max(0, (end ?? s.order) - s.order));
        let conflict = false;
        // Compare even retransmissions older than the retained byte window against original offsets.
        if (length) {
          let compared = 0;
          for (const a of accepted) {
            const from = Math.max(a.order, s.order), to = Math.min(a.order + a.length, s.order + length);
            if (to <= from) continue;
            const left = await read(a.fileOffset + from - a.order, to - from);
            const right = await read(s.fileOffset + from - s.order, to - from);
            compared += to - from;
            if (!left.every((v, i) => v === right[i])) {conflict = true; break;}
          }
          if (compared !== length) conflict = true;
        }
        if (conflict) {
          options.issue?.(`TCP ${stream} 重叠字节冲突，未跨冲突重组`);
          if (pending.length) yield result();
          reset();
        }
        const skip = Math.min(s.length, Math.max(0, (end ?? s.order) - s.order));
        if (skip === s.length) continue;
        const acceptedSegment = {...s, order: s.order + skip, length: s.length - skip, fileOffset: s.fileOffset + skip, frameOffset: s.frameOffset + skip};
        accepted.push(acceptedSegment);
        for (let offset = skip; offset < s.length;) {
          const n = Math.min(windowBytes - pending.length, s.length - offset);
          const bytes = await read(s.fileOffset + offset, n), start = pending.length;
          storage.set(bytes, start); pending = storage.subarray(0, start + n);
          map.push({start, end: start + n, fileOffset: s.fileOffset + offset, frameOffset: s.frameOffset + offset, frameIndex: s.frameIndex});
          offset += n;
          if (pending.length === windowBytes) {yield result(); active(); retain();}
        }
        end = s.order + s.length;
      }
      if (pending.length) yield result();
      // Allow collected metadata from this stream to be reclaimed before the next one.
      streams.delete(stream);
      streamsDone++;
    }
    progress(true);
  }
  // The discovery index has the same bounded sampling budget as the byte-array path.
  // Only indexed windows are retained; the second capture is never accumulated.
  async function binarySeeds(replay, ids, issues) {
    const P = scope.WorkspaceProtocolEvidence, C = scope.WorkspaceLoginCorrelation;
    const index = new Map(), out = [], dedup = new Set(); let indexed = 0;
    const width = 32; let pow = 1;
    for (let i = 1; i < width; i++) pow = Math.imul(pow, 257) >>> 0;
    function rolling(bytes, callback) {
      if (bytes.length < width) return;
      let h = 0;
      for (let i = 0; i < width; i++) h = (Math.imul(h, 257) + bytes[i]) >>> 0;
      for (let i = 0;; i++) {
        if (callback(h, i) === false || i + width >= bytes.length) return;
        h = (Math.imul((h - Math.imul(bytes[i], pow)) >>> 0, 257) + bytes[i + width]) >>> 0;
      }
    }
    for await (const b of replay(ids[0])) {
      if (b.coordinate === 'network-payload' || b.hasTcpPayload) continue;
      rolling(b.bytes, (h, i) => {
        if (i % 16) return;
        if (indexed++ >= 524288) return false;
        if (new Set(b.bytes.subarray(i, i + width)).size < 8) return;
        const refs = index.get(h) || [];
        if (refs.length < 4) {refs.push({b, i}); index.set(h, refs);}
      });
      if (indexed >= 524288) {issues.push('二进制公共片段索引达到8MiB预算；后续字节仍参与已知材料搜索'); break;}
    }
    for await (const b of replay(ids[1])) {
      if (b.coordinate === 'network-payload' || b.hasTcpPayload) continue;
      let coveredUntil = -1;
      rolling(b.bytes, (h, i) => {
        if (i < coveredUntil) return;
        for (const ref of index.get(h) || []) {
          if (!P.eq(ref.b.bytes.subarray(ref.i, ref.i + width), b.bytes.subarray(i, i + width))) continue;
          let n = width;
          while (n < 4096 && ref.i + n < ref.b.bytes.length && i + n < b.bytes.length && ref.b.bytes[ref.i + n] === b.bytes[i + n]) n++;
          const bytes = b.bytes.slice(i, i + n), key = P.hex(bytes);
          if (dedup.has(key)) continue;
          dedup.add(key); coveredUntil = i + n;
          out.push({bytes, kind: 'binary-shared', sourceId: ids[0], location: {coordinate: 'capture-file', segments: C.locations(ref.b, ref.i, n, 'binary')}});
          if (out.length >= 64) return false;
        }
      });
      if (out.length >= 64) {issues.push('公共二进制片段候选达到64条，优先显示结构化材料'); break;}
    }
    return out;
  }
  scope.WorkspaceCaptureBlocks = Object.freeze({blocks, binarySeeds});
})(globalThis);
