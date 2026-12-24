/* Byte-for-byte file comparison. Only bounded File slices are read; source
 * offsets are preserved and no insertion/deletion alignment is inferred. */
((scope) => {
  'use strict';
  const MAX_RANGES = 10000, MAX_CONTEXT_BYTES = 256, MAX_CHUNK_STEPS = 16;
  const fail = message => Object.assign(new Error(message), { code: 'INVALID_FILE_COMPARISON' });
  function runtime() {
    const value = scope.WorkspaceFileBytes;
    if (!value) throw fail('文件字节读取组件不可用。');
    return value;
  }
  function options(value = {}) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw fail('文件比较参数无效。');
    return value;
  }
  function step(B, opts, title, formula, principle, values) {
    B.emit(opts, 'onStep', { title, formula, principle, values: Object.entries(values).map(([label, value]) => ({ label, text: String(value) })) });
  }
  async function compare(left, right, input = {}) {
    const B = runtime(), opts = options(input);
    B.file(left, { maxBytes: B.MAX_FILE_BYTES, label: '左侧文件' });
    B.file(right, { maxBytes: B.MAX_FILE_BYTES, label: '右侧文件' });
    B.checkpoint(opts.signal);
    const total = Math.max(left.size, right.size), ranges = [];
    let differentBytes = 0, firstDifference = null, lastDifference = null, rangeCount = 0;
    let openStart = null, comparedBytes = 0, readBytes = 0, chunks = 0;
    const closeRange = endExclusive => {
      if (openStart !== null && ranges.length < MAX_RANGES) ranges.push({ start: openStart, endExclusive });
      openStart = null;
    };
    step(B, opts, '按相同偏移逐字节比较', 'd(i) = 1，当 L[i] ≠ R[i] 或任一侧在 i 处无字节；否则 d(i) = 0', '偏移从 0 开始。仅比较同一偏移的原始字节，不推断插入或删除；较长文件的尾部均计为差异。', {
      左侧字节数: left.size, 右侧字节数: right.size, 扫描偏移数: total, 每块最多字节数: B.CHUNK_BYTES,
    });
    for (let start = 0; start < total; start += B.CHUNK_BYTES) {
      B.checkpoint(opts.signal);
      const length = Math.min(B.CHUNK_BYTES, total - start);
      const leftLength = Math.max(0, Math.min(length, left.size - start));
      const rightLength = Math.max(0, Math.min(length, right.size - start));
      const [a, b] = await Promise.all([
        leftLength ? B.read(left, start, leftLength, { signal: opts.signal }) : Promise.resolve(new Uint8Array()),
        rightLength ? B.read(right, start, rightLength, { signal: opts.signal }) : Promise.resolve(new Uint8Array()),
      ]);
      B.checkpoint(opts.signal);
      const previousDifferences = differentBytes, previousRangeCount = rangeCount;
      for (let i = 0; i < length; i++) {
        const offset = start + i;
        if (i >= a.length || i >= b.length || a[i] !== b[i]) {
          differentBytes++;
          if (firstDifference === null) firstDifference = offset;
          lastDifference = offset;
          if (openStart === null) { openStart = offset; rangeCount++; }
        } else if (openStart !== null) closeRange(offset);
      }
      chunks++;
      comparedBytes = start + length;
      readBytes += a.length + b.length;
      if (chunks <= MAX_CHUNK_STEPS) step(B, opts, `第 ${chunks} 块比较`, 'D块 = Σ d(i)，连续 d(i) = 1 的偏移合并为 [start, endExclusive)', '差异区间跨读取块继续合并；读取块的边界不会人为拆分差异。', {
        起始偏移: start, 结束偏移_不含: comparedBytes, 左侧本块读取字节: a.length, 右侧本块读取字节: b.length,
        本块差异字节: differentBytes - previousDifferences, 本块新增差异区间: rangeCount - previousRangeCount, 累计差异字节: differentBytes,
      });
      B.emit(opts, 'onProgress', { phase: 'compare', completed: comparedBytes, total, loadedBytes: comparedBytes, totalBytes: total, progress: total ? comparedBytes / total : 1, readBytes });
      await B.yield(opts.signal);
    }
    B.checkpoint(opts.signal);
    if (openStart !== null) closeRange(total);
    const result = {
      version: 1, left: B.source(left), right: B.source(right), equal: differentBytes === 0,
      comparedBytes, differentBytes, firstDifference, lastDifference, ranges, rangeCount,
      omittedRanges: rangeCount - ranges.length, readBytes,
    };
    step(B, opts, '比较完成', 'D = Σ d(i)；完全一致 ⇔ D = 0；区间长度 = endExclusive − start', '统计扫描了全部偏移。只限制展示和导出的区间数量，未展示区间仍计入差异总数；任意偏移可回到原文件读取上下文。', {
      已比较偏移数: comparedBytes, 两侧实际读取总字节数: readBytes, 差异字节数: differentBytes,
      首个差异偏移: firstDifference ?? '无', 最后差异偏移: lastDifference ?? '无', 差异区间总数: rangeCount,
      已保留区间数: ranges.length, 未保留区间数: result.omittedRanges, 未逐块展示的读取块数: Math.max(0, chunks - MAX_CHUNK_STEPS), 完全一致: result.equal ? '是' : '否',
    });
    B.emit(opts, 'onProgress', { phase: 'complete', completed: total, total, loadedBytes: total, totalBytes: total, progress: 1, readBytes });
    B.checkpoint(opts.signal);
    return result;
  }
  async function context(left, right, offset, input = {}) {
    const B = runtime(), opts = options(input);
    B.file(left, { maxBytes: B.MAX_FILE_BYTES, label: '左侧文件' });
    B.file(right, { maxBytes: B.MAX_FILE_BYTES, label: '右侧文件' });
    const maximum = Math.max(left.size, right.size);
    const position = B.integer(offset, '定位偏移', 0, maximum);
    const before = B.integer(opts.before ?? 16, '前文长度', 0, MAX_CONTEXT_BYTES - 1);
    const after = B.integer(opts.after ?? 47, '后文长度', 0, MAX_CONTEXT_BYTES - 1);
    if (before + 1 + after > MAX_CONTEXT_BYTES) throw fail(`每侧上下文最多 ${MAX_CONTEXT_BYTES} 字节。`);
    B.checkpoint(opts.signal);
    const start = Math.max(0, position - before), endExclusive = Math.min(maximum, position + 1 + after);
    async function side(file) {
      const ownStart = Math.min(start, file.size), ownEnd = Math.min(endExclusive, file.size);
      const bytes = await B.read(file, ownStart, ownEnd - ownStart, { signal: opts.signal });
      return { source: B.source(file), start: ownStart, endExclusive: ownEnd, bytes, hex: B.hex(bytes) };
    }
    const [a, b] = await Promise.all([side(left), side(right)]);
    B.checkpoint(opts.signal);
    return { offset: position, start, endExclusive, left: a, right: b };
  }
  function validateResult(result) {
    const B = runtime(), r = result;
    if (!r || typeof r !== 'object' || r.version !== 1 || typeof r.equal !== 'boolean' || !Array.isArray(r.ranges) || r.ranges.length > MAX_RANGES) throw fail('文件比较结果无效。');
    for (const name of ['left', 'right']) {
      if (!r[name] || typeof r[name].name !== 'string') throw fail('文件比较结果缺少来源。');
      if (!Number.isSafeInteger(r[name].size)) throw fail('文件比较结果的来源字节数无效。');
      B.integer(r[name].size, '来源字节数', 0, B.MAX_FILE_BYTES);
    }
    const total = Math.max(r.left.size, r.right.size);
    if (r.comparedBytes !== total || r.readBytes !== r.left.size + r.right.size) throw fail('文件比较结果的读取统计不完整。');
    if (!Number.isSafeInteger(r.differentBytes) || !Number.isSafeInteger(r.rangeCount) || !Number.isSafeInteger(r.omittedRanges)) throw fail('文件比较结果的差异统计必须为整数。');
    B.integer(r.differentBytes, '差异字节数', 0, total);
    B.integer(r.rangeCount, '差异区间数', 0, r.differentBytes);
    if (r.ranges.length !== Math.min(r.rangeCount, MAX_RANGES) || r.omittedRanges !== r.rangeCount - r.ranges.length || r.omittedRanges < 0 || r.equal !== (r.differentBytes === 0)) throw fail('文件比较结果的差异统计不一致。');
    if (r.differentBytes === 0) {
      if (r.firstDifference !== null || r.lastDifference !== null || r.rangeCount !== 0) throw fail('一致结果不应包含差异偏移。');
    } else {
      if (!Number.isSafeInteger(r.firstDifference) || !Number.isSafeInteger(r.lastDifference)) throw fail('文件比较结果的差异偏移必须为整数。');
      B.integer(r.firstDifference, '首个差异偏移', 0, total - 1);
      B.integer(r.lastDifference, '最后差异偏移', r.firstDifference, total - 1);
      if (!r.ranges.length || r.ranges[0].start !== r.firstDifference || r.rangeCount < 1 || r.differentBytes > r.lastDifference - r.firstDifference + 1) throw fail('差异结果的首末偏移和字节数不一致。');
    }
    let end = -1, retainedBytes = 0;
    for (const range of r.ranges) {
      if (!range || !Number.isSafeInteger(range.start) || !Number.isSafeInteger(range.endExclusive) || range.start <= end || range.endExclusive <= range.start || range.endExclusive > total) throw fail('差异区间无效或尚未合并。');
      end = range.endExclusive;
      retainedBytes += range.endExclusive - range.start;
    }
    if (retainedBytes > r.differentBytes || (r.ranges.length && end - 1 > r.lastDifference) || (!r.omittedRanges && (retainedBytes !== r.differentBytes || (r.ranges.length && end - 1 !== r.lastDifference)))) throw fail('差异区间与总字节数不一致。');
    if (r.omittedRanges) {
      const remainingBytes = r.differentBytes - retainedBytes;
      // Every omitted interval contains >=1 differing byte and is separated
      // from its predecessor by >=1 equal byte. All fit before lastDifference.
      const availableSpan = r.lastDifference - end;
      if (remainingBytes < r.omittedRanges || availableSpan < remainingBytes + r.omittedRanges - 1) throw fail('省略区间没有足够的剩余差异字节或偏移空间。');
    }
    return r;
  }
  function resultsToJson(result) {
    return JSON.stringify({ schema: 'oct.file-comparison.v1', ...validateResult(result) }, null, 2) + '\n';
  }
  function resultsToCsv(result) {
    const r = validateResult(result);
    const csv = value => `"${String(value ?? '').replace(/"/g, '""')}"`;
    const header = ['record', 'leftNameJson', 'rightNameJson', 'leftBytes', 'rightBytes', 'equal', 'comparedBytes', 'differentBytes', 'firstDifference', 'lastDifference', 'rangeCount', 'omittedRanges', 'start', 'endExclusive', 'length'];
    const summary = ['summary', JSON.stringify(r.left.name), JSON.stringify(r.right.name), r.left.size, r.right.size, r.equal, r.comparedBytes, r.differentBytes, r.firstDifference, r.lastDifference, r.rangeCount, r.omittedRanges, '', '', ''];
    const rows = [header, summary];
    for (const range of r.ranges) rows.push(['range', '', '', '', '', '', '', '', '', '', '', '', range.start, range.endExclusive, range.endExclusive - range.start]);
    return rows.map(row => row.map(csv).join(',')).join('\r\n') + '\r\n';
  }
  scope.WorkspaceFileCompareCore = Object.freeze({ compare, context, validateResult, resultsToJson, resultsToCsv, MAX_RANGES, MAX_CONTEXT_BYTES });
})(typeof window === 'undefined' ? globalThis : window);
