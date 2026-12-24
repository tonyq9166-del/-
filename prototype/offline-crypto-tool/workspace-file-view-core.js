/* Bounded byte preview and exact range extraction. No text roundtrip is used
 * for extracted output. Load after workspace-file-bytes.js. */
(function (scope) {
  'use strict';
  const PAGE_SIZES = Object.freeze([256, 1024, 4096]), ROW_BYTES = 16;
  const fail = (message, fieldId) => Object.assign(Error(message), { fieldId });
  function helper() {
    if (!scope.WorkspaceFileBytes) throw fail('文件字节读取模块不可用。');
    return scope.WorkspaceFileBytes;
  }
  function options(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw fail('文件操作选项无效。');
    return value;
  }
  function request(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw fail('缺少文件查看参数。');
    return value;
  }
  function outputName(source, start, length) {
    const base = String(source.name || 'file').split(/[\\/]/).pop().replace(/[\x00-\x1f\x7f<>:"|?*]/g, '_').replace(/[. ]+$/g, '').slice(0, 140) || 'file';
    // A fixed non-device prefix and appended range keep the default target
    // distinct from its source, including an already extracted source file.
    const name = `片段_${base}_offset-${start}_len-${length}.bin`;
    return name === source.name ? name + '.extracted.bin' : name;
  }
  function display(bytes, encoding) {
    const text = new Array(bytes.length), counts = { invalidBytes: 0, continuationBytes: 0, hiddenCharacters: 0 };
    const decoder = encoding === 'utf-8' ? new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }) : null;
    for (let i = 0; i < bytes.length;) {
      const byte = bytes[i];
      if (encoding === 'ascii' || byte < 0x80) {
        text[i] = byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : '.';
        if (text[i] === '.' && byte !== 0x2e) counts.hiddenCharacters++;
        i++; continue;
      }
      const width = byte >= 0xc2 && byte <= 0xdf ? 2 : byte >= 0xe0 && byte <= 0xef ? 3 : byte >= 0xf0 && byte <= 0xf4 ? 4 : 0;
      let scalar;
      if (width && i + width <= bytes.length) {
        try { scalar = decoder.decode(bytes.subarray(i, i + width)); } catch { /* Invalid UTF-8 remains visible below. */ }
      }
      if (scalar === undefined) { text[i++] = '�'; counts.invalidBytes++; continue; }
      // Directional controls, combining marks and line separators can alter
      // adjacent visual columns. Keep their bytes in Hex; render a dot here.
      if (/[\p{Cc}\p{Cf}\p{M}\p{Zl}\p{Zp}]/u.test(scalar)) { text[i] = '.'; counts.hiddenCharacters++; }
      else text[i] = scalar;
      for (let j = 1; j < width; j++) text[i + j] = '·';
      counts.continuationBytes += width - 1; i += width;
    }
    return { text, counts };
  }
  function step(B, opts, title, formula, principle, values) { B.emit(opts, 'onStep', { title, formula, principle, values }); B.checkpoint(opts.signal); }
  function progress(B, opts, loadedBytes, totalBytes, phase) {
    B.emit(opts, 'onProgress', { phase, loadedBytes, totalBytes, progress: totalBytes ? loadedBytes / totalBytes : phase === 'completed' ? 1 : 0 });
    B.checkpoint(opts.signal);
  }
  async function view(value, settings = {}) {
    const B = helper(), args = request(value), opts = options(settings);
    const file = B.file(args.file, { maxBytes: B.MAX_FILE_BYTES, label: '查看文件' });
    const offset = B.integer(args.offset ?? 0, '起始偏移', 0, file.size), pageSize = B.integer(args.pageSize ?? 256, '每页字节数', 256, 4096);
    if (!PAGE_SIZES.includes(pageSize)) throw fail('每页字节数请选择 256、1024 或 4096。', 'pageSize');
    const textEncoding = args.textEncoding ?? 'ascii';
    if (!['ascii', 'utf-8'].includes(textEncoding)) throw fail('文本预览请选择 ASCII 或 UTF-8。', 'textEncoding');
    const length = Math.min(pageSize, file.size - offset), source = B.source(file);
    B.checkpoint(opts.signal);
    step(B, opts, '确定本页原始字节范围', 'n = min(P, N − o)；范围 = [o, o + n)', '偏移从 0 开始；只读取本页，文件末尾不足一页时不补零。', [
      { label: '文件字节数 N', text: String(file.size) }, { label: '起始偏移 o', text: String(offset) }, { label: '页容量 P', text: String(pageSize) }, { label: '本页实际字节数 n', text: String(length) }
    ]);
    progress(B, opts, 0, length, 'reading');
    const bytes = await B.read(file, offset, length, { signal: opts.signal });
    B.checkpoint(opts.signal);
    const shown = display(bytes, textEncoding), rows = [];
    for (let at = 0; at < bytes.length; at += ROW_BYTES) rows.push({ offset: offset + at, hex: B.hex(bytes.subarray(at, at + ROW_BYTES)).match(/../g).join(' '), text: shown.text.slice(at, at + ROW_BYTES).join('') });
    const notice = textEncoding === 'ascii'
      ? 'ASCII 预览只显示 0x20–0x7E；其他字节用 . 表示。Hex 和原始字节不变。'
      : 'UTF-8 预览：字符显示在首字节位置，续字节用 · 表示，跨行字符按首字节所属行显示；控制字符、组合标记和方向控制用 . 表示。无效序列及跨页的不完整字节用 � 表示；这些显示标记不写入原始字节或提取结果。';
    step(B, opts, '读取并显示本页', 'Hex[i] = byte[i] 的两位十六进制表示；每行最多 16 字节', notice, [
      { label: '本页原始字节', bytes: new Uint8Array(bytes) }, { label: '实际范围', text: `[${offset}, ${offset + bytes.length})` }, { label: '显示处理统计', text: JSON.stringify(shown.counts) }
    ]);
    progress(B, opts, bytes.length, length, 'completed');
    return { version: 1, source, offset, endExclusive: offset + bytes.length, totalBytes: file.size, pageSize, hasPrevious: offset > 0, hasNext: offset + bytes.length < file.size, rows, bytes, notice, parameters: { offset, pageSize, textEncoding, rowBytes: ROW_BYTES, previewBytes: bytes.length, ...shown.counts } };
  }
  async function extract(value, settings = {}) {
    const B = helper(), args = request(value), opts = options(settings);
    const file = B.file(args.file, { maxBytes: B.MAX_FILE_BYTES, label: '提取来源文件' });
    const start = B.integer(args.start ?? 0, '提取起始偏移', 0, file.size), length = B.integer(args.length, '提取长度', 0, B.MAX_OUTPUT_BYTES);
    if (length > file.size - start) throw fail('提取范围超出文件末尾；请减小长度。', 'length');
    const endExclusive = start + length, source = B.source(file), range = { start, endExclusive, length };
    B.checkpoint(opts.signal);
    step(B, opts, '确定提取范围', '输出 = F[start : start + length]；0 ≤ start ≤ N；0 ≤ length ≤ N − start', '按原始字节截取，不解析文本、不调整换行、不解码后重新编码。起点位于文件末尾时允许提取 0 字节。', [
      { label: '源文件字节数 N', text: String(file.size) }, { label: '起始偏移', text: String(start) }, { label: '提取长度', text: String(length) }, { label: '结束偏移（不含）', text: String(endExclusive) }
    ]);
    progress(B, opts, 0, length, 'reading');
    let completed = 0, chunks = 0;
    // Validate actual readability in bounded chunks before returning a Blob.
    // The final Blob refers to the immutable source range, avoiding a second
    // complete in-memory copy. A slice alone would not prove this range read.
    do {
      const count = Math.min(B.CHUNK_BYTES, length - completed), at = start + completed;
      const bytes = await B.read(file, at, count, { signal: opts.signal });
      B.checkpoint(opts.signal); completed += bytes.length; if (count) chunks++;
      step(B, opts, count ? `读取原始片段第 ${chunks} 块` : '验证空片段', '本块 = F[at : at + count]；累计已读取 = 各块实际长度之和', '每次最多读取 1 MiB，检查返回长度。下方只预览本块前后最多 16 字节；完整内容保留在输出文件。', [
        { label: '本块范围', text: `[${at}, ${at + count})` }, { label: '本块实际字节数', text: String(bytes.length) }, { label: '累计读取字节数', text: String(completed) },
        { label: '本块开头预览', bytes: bytes.slice(0, ROW_BYTES) }, { label: '本块末尾预览', bytes: bytes.slice(Math.max(0, bytes.length - ROW_BYTES)) }
      ]);
      progress(B, opts, completed, length, 'reading');
      await B.yield(opts.signal);
    } while (completed < length);
    B.checkpoint(opts.signal);
    const output = file.slice(start, endExclusive, 'application/octet-stream');
    if (!(output instanceof Blob) || output.size !== length) throw fail('输出片段长度异常，未返回可保存结果。', 'file');
    const name = outputName(source, start, length);
    step(B, opts, '生成原始片段文件', '|输出| = length；输出[i] = 源文件[start + i]', '全部指定范围已真实分块读取；输出为原 Blob 的精确字节范围，默认文件名包含来源、偏移和长度，不覆盖源文件。', [
      { label: '输出文件名', text: name }, { label: '输出字节数', text: String(output.size) }, { label: '实际读取块数', text: String(chunks) }
    ]);
    progress(B, opts, completed, length, 'completed');
    return { version: 1, source, range, output, name, inputBytes: file.size, outputBytes: output.size, readBytes: completed, chunks, parameters: { start, length, endExclusive, sourceBytes: file.size, maxChunkBytes: B.CHUNK_BYTES, transformed: false } };
  }
  scope.WorkspaceFileViewCore = Object.freeze({ version: 1, PAGE_SIZES, ROW_BYTES, view, extract });
})(globalThis);
