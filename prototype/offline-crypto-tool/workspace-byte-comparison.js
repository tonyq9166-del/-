/* Positional byte diagnostics shared by the page and its existing worker.
 * No cipher guessing, text normalization or edit-distance claims. */
((scope) => {
  'use strict';
  const MAX_CHARACTERS = 2_000_000, MAX_BYTES = 2_000_000;
  const formats = Object.freeze(['hex', 'base64', 'base64url', 'utf8']);
  const fail = (message, code = 'INVALID_COMPARISON') => { throw Object.assign(Error(message), { code }); };
  function decode(value, format, label) {
    if (typeof value !== 'string') fail(`${label}必须是文本形式的数据。`);
    if (value.length > MAX_CHARACTERS) fail(`${label}超过2,000,000字符。`, 'INPUT_TOO_LARGE');
    if (!formats.includes(format)) fail(`${label}编码未明确选择。`);
    let out;
    if (format === 'utf8') {
      for (let i = 0; i < value.length; i++) {
        const n = value.charCodeAt(i);
        if (n >= 0xd800 && n <= 0xdbff) {
          const low = value.charCodeAt(++i);
          if (!(low >= 0xdc00 && low <= 0xdfff)) fail(`${label}包含未配对的Unicode代理项，未替换原文。`);
        } else if (n >= 0xdc00 && n <= 0xdfff) fail(`${label}包含未配对的Unicode代理项，未替换原文。`);
      }
      out = new TextEncoder().encode(value);
    } else if (format === 'hex') {
      let s = value.replace(/[ \t\r\n:_-]/g, '');
      const prefix = /^0x/i.test(s); if (prefix) s = s.slice(2);
      if ((prefix && !s) || s.length % 2 || !/^[a-f\d]*$/i.test(s)) fail(`${label}Hex必须由完整字节组成，未删除非法字符。`, 'INVALID_HEX');
      out = new Uint8Array(s.length / 2);
      for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(s.slice(i * 2, i * 2 + 2), 16);
    } else {
      const s = value.replace(/[ \t\r\n]/g, '');
      const url = format === 'base64url';
      if (!(url ? /^[A-Za-z0-9_-]*={0,2}$/ : /^[A-Za-z0-9+/]*={0,2}$/).test(s)) fail(`${label}${format}字母表或填充无效。`, 'INVALID_BASE64');
      const bare = s.replace(/=+$/, ''), normalized = bare.replace(/-/g, '+').replace(/_/g, '/');
      if (bare.length % 4 === 1) fail(`${label}Base64长度无效。`, 'INVALID_BASE64');
      const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
      const expectedPadding = padded.length - normalized.length;
      if ((!url && s.length !== padded.length) || (s.includes('=') && s.length - bare.length !== expectedPadding)) fail(`${label}Base64填充无效。`, 'INVALID_BASE64');
      let binary;
      try { binary = atob(padded); } catch { fail(`${label}Base64解码失败。`, 'INVALID_BASE64'); }
      if (btoa(binary) !== padded) fail(`${label}Base64尾部比特非规范，未纠正输入。`, 'INVALID_BASE64');
      out = Uint8Array.from(binary, c => c.charCodeAt(0));
    }
    if (out.length > MAX_BYTES) fail(`${label}解码后超过2,000,000字节。`, 'INPUT_TOO_LARGE');
    return out;
  }
  async function compare(payload, options = {}) {
    const left = decode(payload?.actual, payload?.actualFormat, '实际值');
    const right = decode(payload?.expected, payload?.expectedFormat, '预期值');
    if (!left.length && payload.actualProvided !== true) fail('实际结果为0字节；请明确勾选允许空实际值，不能把未计算当作空结果。');
    if (!right.length && payload.expectedProvided !== true) fail('预期结果为0字节；请明确勾选允许空预期值。');
    const active = () => { if (options.cancelled?.()) fail('比对已取消，未产生完整结论。', 'ABORT_ERR'); };
    const total = Math.max(left.length, right.length), common = Math.min(left.length, right.length);
    const ranges = []; let first = -1, last = -1, differenceCount = 0, rangeStart = -1, rangeCount = 0;
    const endRange = end => { if (rangeStart >= 0) { rangeCount++; if (ranges.length < 16) ranges.push({ start: rangeStart, endExclusive: end }); rangeStart = -1; } };
    active();
    for (let start = 0; start < total; start += 65536) {
      const end = Math.min(total, start + 65536);
      for (let i = start; i < end; i++) {
        if (left[i] !== right[i]) {
          if (first < 0) first = i;
          last = i; differenceCount++; if (rangeStart < 0) rangeStart = i;
        } else endRange(i);
      }
      options.progress?.(end / total);
      await new Promise(resolve => setTimeout(resolve, 0)); active();
    }
    endRange(total);
    let suffix = 0; const prefix = first < 0 ? common : Math.min(first, common);
    while (suffix < common - prefix && left[left.length - 1 - suffix] === right[right.length - 1 - suffix]) suffix++;
    const contextStart = first < 0 ? 0 : Math.max(0, first - 8), contextEnd = first < 0 ? 0 : Math.min(total, first + 9);
    const context = [];
    for (let i = contextStart; i < contextEnd; i++) context.push({ offset: i, actual: i < left.length ? left[i] : null, expected: i < right.length ? right[i] : null });
    active(); if (!total) options.progress?.(1);
    return { schema: 'oct.byte-comparison.v1', equal: first < 0, unit: '字节', actualLength: left.length, expectedLength: right.length,
      firstDifference: first, lastDifference: last, lengthDelta: left.length - right.length, differenceCount,
      commonPrefix: prefix, commonSuffix: suffix, ranges, rangeCount, rangesTruncated: rangeCount > ranges.length,
      context, actualFormat: payload.actualFormat, expectedFormat: payload.expectedFormat,
      semantics: '按相同偏移逐字节比较；不是编辑距离，不推断差异由插入、填充或鉴别标签造成。' };
  }
  scope.WorkspaceByteComparison = Object.freeze({ decode, compare, formats, MAX_CHARACTERS, MAX_BYTES });
})(globalThis);
