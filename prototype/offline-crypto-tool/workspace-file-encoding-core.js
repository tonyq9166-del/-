/* Exact byte/text conversion. Input is read in bounded slices and output is
 * assembled from bounded Blob parts; no whole-file text or Base64 JSON. */
((scope) => {
  'use strict';
  const MiB = 1024 * 1024, MAX_ENCODE_BYTES = 128 * MiB, MAX_DECODE_BYTES = 256 * MiB, MAX_OUTPUT_BYTES = 256 * MiB;
  const CHUNK_BYTES = MiB, PREVIEW_CHARACTERS = 2048, PREVIEW_BYTES = 128;
  const HEX = '0123456789abcdef', BASE64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const fail = (message, code = 'INVALID_PARAMETERS', location) => Object.assign(new Error(location ? `${message}（第 ${location.characterIndex + 1} 个字符，原文件字节偏移 ${location.byteOffset}）。` : message), { code }, location || {});
  function dependencies() {
    const b = scope.WorkspaceFileBytes;
    if (!b || typeof b.read !== 'function' || typeof b.checkpoint !== 'function') throw fail('文件字节处理组件不可用。', 'FILE_BYTES_UNAVAILABLE');
    return b;
  }
  function choice(value, fallback, choices, label) {
    const result = value === undefined ? fallback : value;
    if (!choices.includes(result)) throw fail(`${label}无效。`);
    return result;
  }
  function settings(args) {
    if (!args || typeof args !== 'object' || Array.isArray(args)) throw fail('文件转换参数无效。');
    return {
      action: choice(args.action, 'encode', ['encode', 'decode'], '转换方向'),
      format: choice(args.format, 'hex', ['hex', 'base64'], '文件编码格式'),
      textEncoding: choice(args.textEncoding, 'utf-8', ['utf-8', 'utf-16le', 'utf-16be'], '文本字符编码'),
      whitespace: choice(args.whitespace, 'ignore', ['ignore', 'reject'], '空白处理方式'),
      lineWidth: Number(choice(String(args.lineWidth === undefined ? '0' : args.lineWidth), '0', ['0', '64', '76'], '每行字符数')),
      newline: choice(args.newline, 'lf', ['lf', 'crlf'], '换行方式')
    };
  }
  function emit(fn, ...args) { try { fn?.(...args); } catch { /* Observers cannot change conversion results. */ } }
  function predictedEncodingBytes(size, p) {
    const chars = p.format === 'hex' ? size * 2 : Math.ceil(size / 3) * 4;
    const breaks = p.lineWidth && chars ? Math.floor((chars - 1) / p.lineWidth) : 0;
    return { chars, bytes: (chars + breaks * (p.newline === 'crlf' ? 2 : 1)) * (p.textEncoding === 'utf-8' ? 1 : 2) + (p.textEncoding === 'utf-8' ? 0 : 2), breaks };
  }
  // This writer retains completed output parts only; its mutable buffer never
  // exceeds one MiB and is never shared with a completed part.
  function byteWriter() {
    const parts = [], preview = []; let block = new Uint8Array(CHUNK_BYTES), used = 0, total = 0;
    return {
      push(byte) {
        if (total >= MAX_OUTPUT_BYTES) throw fail('转换结果超过 256 MiB 输出上限，未生成有效结果。', 'OUTPUT_TOO_LARGE');
        block[used++] = byte; total++;
        if (preview.length < PREVIEW_BYTES) preview.push(byte);
        if (used === block.length) { parts.push(block); block = new Uint8Array(CHUNK_BYTES); used = 0; }
      },
      finish(type) { if (used) parts.push(block.slice(0, used)); block = null; return new Blob(parts, { type }); },
      get size() { return total; }, get preview() { return Uint8Array.from(preview); }
    };
  }
  function textWriter(p, bytes) {
    let column = 0, characters = 0, newlines = 0, preview = '';
    const code = c => { if (p.textEncoding === 'utf-8') bytes.push(c); else if (p.textEncoding === 'utf-16le') { bytes.push(c); bytes.push(0); } else { bytes.push(0); bytes.push(c); } };
    if (p.textEncoding === 'utf-16le') { bytes.push(0xff); bytes.push(0xfe); }
    if (p.textEncoding === 'utf-16be') { bytes.push(0xfe); bytes.push(0xff); }
    return {
      push(c) {
        if (p.lineWidth && column === p.lineWidth) {
          if (p.newline === 'crlf') { code(13); if (preview.length < PREVIEW_CHARACTERS) preview += '\r'; }
          code(10); if (preview.length < PREVIEW_CHARACTERS) preview += '\n'; column = 0; newlines++;
        }
        code(c); if (preview.length < PREVIEW_CHARACTERS) preview += String.fromCharCode(c); column++; characters++;
      },
      get preview() { return preview; }, get characters() { return characters; }, get newlines() { return newlines; }
    };
  }
  function base64Value(code) {
    if (code >= 65 && code <= 90) return code - 65;
    if (code >= 97 && code <= 122) return code - 71;
    if (code >= 48 && code <= 57) return code + 4;
    return code === 43 ? 62 : code === 47 ? 63 : -1;
  }
  function hexValue(code) {
    if (code >= 48 && code <= 57) return code - 48;
    if (code >= 65 && code <= 70) return code - 55;
    if (code >= 97 && code <= 102) return code - 87;
    return -1;
  }
  const isWhitespace = code => code === 32 || (code >= 9 && code <= 13);
  function parser(p, output) {
    let pending = null, quartet = [], ended = false, whitespace = 0, characters = 0, unpadded = false;
    const error = (message, location, code = 'INVALID_ENCODING_TEXT') => { throw fail(message, code, location); };
    function endQuartet() {
      const [a, b, c, d] = quartet;
      if (c.value === -2 && d.value !== -2) error('Base64 的双填充必须连续为 ==', d);
      if (c.value === -2 && (b.value & 15)) error('Base64 最后一个有效字符含非零填充位，无法唯一还原', b, 'NONZERO_PAD_BITS');
      if (d.value === -2 && c.value !== -2 && (c.value & 3)) error('Base64 最后一个有效字符含非零填充位，无法唯一还原', c, 'NONZERO_PAD_BITS');
      output.push((a.value << 2) | (b.value >> 4));
      if (c.value !== -2) output.push(((b.value & 15) << 4) | (c.value >> 2));
      if (d.value !== -2) output.push(((c.value & 3) << 6) | d.value);
      if (c.value === -2 || d.value === -2) ended = true;
      quartet = [];
    }
    return {
      push(code, location) {
        if (isWhitespace(code)) { if (p.whitespace === 'reject') error('文本含空白；当前选择不允许空白', location, 'WHITESPACE_REJECTED'); whitespace++; return; }
        characters++;
        if (p.format === 'hex') {
          const value = hexValue(code);
          if (value < 0) error(`Hex 含非法字符 U+${code.toString(16).toUpperCase().padStart(4, '0')}`, location);
          if (pending) { output.push((pending.value << 4) | value); pending = null; } else pending = { ...location, value };
          return;
        }
        if (ended) error('Base64 填充结束后仍有编码字符', location, 'DATA_AFTER_PADDING');
        const value = code === 61 ? -2 : base64Value(code);
        if (value === -1) error(`Base64 含非法字符 U+${code.toString(16).toUpperCase().padStart(4, '0')}`, location);
        if (value === -2 && quartet.length < 2) error('Base64 填充符 = 位置无效', location, 'INVALID_PADDING');
        if (quartet.length === 3 && quartet[2].value === -2 && value !== -2) error('Base64 的双填充必须连续为 ==', location, 'INVALID_PADDING');
        quartet.push({ ...location, value }); if (quartet.length === 4) endQuartet();
      },
      finish() {
        if (pending) error('Hex 有未配对的半字节，不能还原完整字节', pending, 'ODD_HEX_LENGTH');
        if (!quartet.length) return;
        if (quartet.length === 1) error('Base64 尾部只有一个字符，不能还原完整字节', quartet[0], 'INVALID_BASE64_LENGTH');
        const [a, b, c] = quartet;
        if (c?.value === -2) error('Base64 双填充缺少第二个 =', c, 'INVALID_PADDING');
        if (quartet.length === 2 && (b.value & 15)) error('无填充 Base64 尾部含非零填充位', b, 'NONZERO_PAD_BITS');
        if (quartet.length === 3 && (c.value & 3)) error('无填充 Base64 尾部含非零填充位', c, 'NONZERO_PAD_BITS');
        output.push((a.value << 2) | (b.value >> 4));
        if (quartet.length === 3) output.push(((b.value & 15) << 4) | (c.value >> 2));
        unpadded = true; quartet = [];
      },
      get whitespace() { return whitespace; }, get characters() { return characters; }, get unpadded() { return unpadded; }
    };
  }
  function detectBom(bytes, textEncoding) {
    let encoding = null, length = 0;
    if (bytes[0] === 0 && bytes[1] === 0 && bytes[2] === 0xfe && bytes[3] === 0xff) { encoding = 'utf-32be'; length = 4; }
    else if (bytes[0] === 0xff && bytes[1] === 0xfe && bytes[2] === 0 && bytes[3] === 0) { encoding = 'utf-32le'; length = 4; }
    else if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) { encoding = 'utf-8'; length = 3; }
    else if (bytes[0] === 0xff && bytes[1] === 0xfe) { encoding = 'utf-16le'; length = 2; }
    else if (bytes[0] === 0xfe && bytes[1] === 0xff) { encoding = 'utf-16be'; length = 2; }
    if (encoding && encoding !== textEncoding) throw fail(`文件 BOM 表明 ${encoding.toUpperCase()}，与选择的 ${textEncoding.toUpperCase()} 不一致；请明确选择支持的文本编码。`, 'BOM_MISMATCH', { characterIndex: 0, byteOffset: 0 });
    return length;
  }
  // Decode Unicode explicitly so an invalid symbol can identify its exact
  // source byte offset even across slice, UTF-8 sequence or UTF-16 boundaries.
  function textReader(p, consume, initialCharacterIndex) {
    let index = initialCharacterIndex, first = null, high = null, utf8 = null;
    const location = byteOffset => ({ characterIndex: index, byteOffset });
    const encodingError = (message, byteOffset) => { throw fail(message, 'INVALID_TEXT_ENCODING', location(byteOffset)); };
    const character = (code, byteOffset) => { consume(code, location(byteOffset)); index++; };
    function unit(value, byteOffset) {
      if (high) {
        if (value < 0xdc00 || value > 0xdfff) encodingError('UTF-16 高代理项后缺少低代理项', high.offset);
        const previous = high; high = null; character(0x10000 + ((previous.value - 0xd800) << 10) + value - 0xdc00, previous.offset); return;
      }
      if (value >= 0xd800 && value <= 0xdbff) { high = { value, offset: byteOffset }; return; }
      if (value >= 0xdc00 && value <= 0xdfff) encodingError('UTF-16 出现孤立低代理项', byteOffset);
      character(value, byteOffset);
    }
    return {
      push(bytes, start, skip = 0) {
        for (let n = skip; n < bytes.length; n++) {
          const value = bytes[n], offset = start + n;
          if (p.textEncoding !== 'utf-8') {
            if (first) { unit(p.textEncoding === 'utf-16le' ? first.value | (value << 8) : (first.value << 8) | value, first.offset); first = null; }
            else first = { value, offset };
            continue;
          }
          if (utf8) {
            if (value < 0x80 || value > 0xbf) encodingError('UTF-8 多字节字符的后续字节无效', offset);
            utf8.code = (utf8.code << 6) | (value & 63); utf8.remaining--;
            if (!utf8.remaining) {
              const sequence = utf8; utf8 = null;
              if (sequence.code < sequence.min || sequence.code > 0x10ffff || (sequence.code >= 0xd800 && sequence.code <= 0xdfff)) encodingError('UTF-8 字符不是最短有效 Unicode 编码', sequence.offset);
              character(sequence.code, sequence.offset);
            }
          } else if (value < 0x80) character(value, offset);
          else if (value >= 0xc2 && value <= 0xdf) utf8 = { code: value & 31, remaining: 1, min: 0x80, offset };
          else if (value >= 0xe0 && value <= 0xef) utf8 = { code: value & 15, remaining: 2, min: 0x800, offset };
          else if (value >= 0xf0 && value <= 0xf4) utf8 = { code: value & 7, remaining: 3, min: 0x10000, offset };
          else encodingError('UTF-8 起始字节无效', offset);
        }
      },
      finish() {
        if (utf8) encodingError('UTF-8 多字节字符在文件尾部截断', utf8.offset);
        if (first) encodingError('UTF-16 文件尾部剩余半个码元', first.offset);
        if (high) encodingError('UTF-16 高代理项在文件尾部截断', high.offset);
      }
    };
  }
  async function convert(args, options = {}) {
    const b = dependencies(), p = settings(args);
    if (!options || typeof options !== 'object') throw fail('文件转换选项无效。');
    const input = b.file(args.file, { maxBytes: p.action === 'encode' ? MAX_ENCODE_BYTES : MAX_DECODE_BYTES, label: '待转换文件' });
    b.checkpoint(options.signal);
    const budget = p.action === 'encode' ? predictedEncodingBytes(input.size, p) : { bytes: p.format === 'hex' ? Math.floor(input.size / 2) : Math.floor(input.size * 3 / 4) };
    if (budget.bytes > MAX_OUTPUT_BYTES) throw fail(`按 ${p.textEncoding.toUpperCase()}、行宽及换行计算，输出需要 ${budget.bytes} 字节，超过 256 MiB；请减少文件大小或调整输出格式。`, 'OUTPUT_TOO_LARGE');
    const output = byteWriter(), steps = [], source = b.source(input);
    const step = value => { steps.push(value); emit(options.onStep, value); };
    step({ title: '确认文件与容量', formula: p.action === 'encode' ? 'Hex 字符数 = 2n；Base64 字符数 = 4 × ceil(n / 3)；UTF-16 每字符 2 字节' : 'Hex 每两个有效字符还原 1 字节；Base64 每 4 个字符最多还原 3 字节', principle: '按原文件字节处理，预先计入文本编码、BOM 与换行的容量。', values: [{ label: '输入字节数', text: String(input.size) }, { label: '输出字节预算', text: String(budget.bytes) }, { label: '方向/格式/文本编码', text: `${p.action}/${p.format}/${p.textEncoding}` }] });
    let chunks = 0, bomBytes = 0, firstPreview = new Uint8Array(), encodedCharacters = 0, ignoredWhitespace = 0, unpaddedBase64 = false, outputPreview = '', newlineCount = 0;
    const writer = p.action === 'encode' ? textWriter(p, output) : null;
    const parse = p.action === 'decode' ? parser(p, output) : null;
    let reader = null, tail = [];
    emit(options.onProgress, { phase: p.action, loadedBytes: 0, totalBytes: input.size, progress: 0 });
    for (let offset = 0; offset < input.size; offset += CHUNK_BYTES) {
      b.checkpoint(options.signal);
      const data = await b.read(input, offset, Math.min(CHUNK_BYTES, input.size - offset), { signal: options.signal });
      chunks++;
      if (offset === 0) firstPreview = data.slice(0, 32);
      if (p.action === 'decode') {
        if (offset === 0) { bomBytes = detectBom(data, p.textEncoding); reader = textReader(p, parse.push, bomBytes ? 1 : 0); }
        reader.push(data, offset, offset === 0 ? bomBytes : 0);
      } else if (p.format === 'hex') {
        for (let i = 0; i < data.length; i++) { writer.push(HEX.charCodeAt(data[i] >> 4)); writer.push(HEX.charCodeAt(data[i] & 15)); }
      } else {
        let position = 0;
        const triple = (a, c, d) => { writer.push(BASE64.charCodeAt(a >> 2)); writer.push(BASE64.charCodeAt(((a & 3) << 4) | (c >> 4))); writer.push(BASE64.charCodeAt(((c & 15) << 2) | (d >> 6))); writer.push(BASE64.charCodeAt(d & 63)); };
        if (tail.length) { while (tail.length < 3 && position < data.length) tail.push(data[position++]); if (tail.length === 3) { triple(...tail); tail = []; } }
        for (; position + 2 < data.length; position += 3) triple(data[position], data[position + 1], data[position + 2]);
        while (position < data.length) tail.push(data[position++]);
      }
      emit(options.onProgress, { phase: p.action, loadedBytes: offset + data.length, totalBytes: input.size, progress: input.size ? (offset + data.length) / input.size : 1 });
      await b.yield(options.signal);
    }
    b.checkpoint(options.signal);
    if (p.action === 'decode') {
      reader?.finish(); parse.finish(); encodedCharacters = parse.characters; ignoredWhitespace = parse.whitespace; unpaddedBase64 = parse.unpadded;
      outputPreview = Array.from(output.preview, n => n.toString(16).padStart(2, '0')).join(' ');
    } else {
      if (tail.length) { const [a, c = 0] = tail; writer.push(BASE64.charCodeAt(a >> 2)); writer.push(BASE64.charCodeAt(((a & 3) << 4) | (c >> 4))); writer.push(tail.length === 2 ? BASE64.charCodeAt((c & 15) << 2) : 61); writer.push(61); }
      encodedCharacters = writer.characters; newlineCount = writer.newlines; outputPreview = writer.preview; bomBytes = p.textEncoding === 'utf-8' ? 0 : 2;
      if (output.size !== budget.bytes) throw fail('实际输出长度与容量计算不一致，未生成有效结果。', 'OUTPUT_LENGTH_MISMATCH');
    }
    const conversionFormula = p.format === 'hex'
      ? (p.action === 'encode' ? '高半字节 = b >> 4；低半字节 = b & 15；依次映射到 0123456789abcdef' : '字节 = 16 × 高半字节 + 低半字节')
      : (p.action === 'encode' ? 'x₀ = a >> 2；x₁ = ((a & 3) << 4) | (b >> 4)；x₂ = ((b & 15) << 2) | (c >> 6)；x₃ = c & 63；六位数值查标准 Base64 表' : 'a = (x₀ << 2) | (x₁ >> 4)；b = ((x₁ & 15) << 4) | (x₂ >> 2)；c = ((x₂ & 3) << 6) | x₃');
    step({ title: '分块读取与边界处理', formula: conversionFormula, principle: '不足一组的字节或字符保留到下一块；编码时尾部不足三字节只为分组补零并写明 =，还原时只接受合法尾部，不丢弃半字节或非零填充位。', values: [{ label: '实际读取块数', text: String(chunks) }, { label: '每块最多字节数', text: String(CHUNK_BYTES) }, { label: '输入前 32 字节（仅预览）', bytes: firstPreview }, { label: '有效编码字符数', text: String(encodedCharacters) }] });
    step({ title: '字符编码与兼容处理', formula: '原文件字节位置保持可追溯；忽略的空白不参与 Hex/Base64 数值转换', principle: '仅允许明确选择的 UTF-8、UTF-16LE、UTF-16BE；BOM 必须匹配，空白仅限 ASCII TAB/LF/VT/FF/CR/SPACE。', values: [{ label: p.action === 'encode' ? '写入 BOM 字节数' : '消费 BOM 字节数', text: String(bomBytes) }, { label: '忽略空白字符数', text: String(ignoredWhitespace) }, { label: '接受无填充 Base64', text: unpaddedBase64 ? '是；已校验尾部填充位为零' : '否' }, { label: '插入换行数', text: String(newlineCount) }] });
    const parameters = { ...p, bom: bomBytes ? (p.action === 'encode' ? 'emitted' : 'consumed') : 'none', bomBytes, encodedCharacters, ignoredWhitespace, unpaddedBase64, processedChunks: chunks, newlineCount, outputBudgetBytes: budget.bytes, previewKind: p.action === 'encode' ? 'text' : 'hex', previewTruncated: p.action === 'encode' ? encodedCharacters + newlineCount * (p.newline === 'crlf' ? 2 : 1) > PREVIEW_CHARACTERS : output.size > PREVIEW_BYTES };
    const outputBlob = output.finish(p.action === 'encode' ? `text/plain;charset=${p.textEncoding}` : 'application/octet-stream');
    b.checkpoint(options.signal);
    step({ title: '完成转换并保留原始结果文件', formula: `输入 ${input.size} 字节 → 输出 ${outputBlob.size} 字节`, principle: '输出为完整 Blob 文件；界面仅显示有界预览，保存和工作区恢复保留全部输出字节。', values: [{ label: '输出字节数', text: String(outputBlob.size) }, { label: '输出前 128 字节（仅预览）', bytes: output.preview }] });
    emit(options.onProgress, { phase: 'complete', loadedBytes: input.size, totalBytes: input.size, progress: 1 });
    b.checkpoint(options.signal);
    const name = String(input.name || 'file.bin') + (p.action === 'encode' ? (p.format === 'hex' ? '.hex' : '.b64') : '.restored.bin');
    return { version: 1, output: outputBlob, name, inputBytes: input.size, outputBytes: outputBlob.size, parameters, source, preview: outputPreview, steps, omittedSteps: 0 };
  }
  scope.WorkspaceFileEncodingCore = Object.freeze({ convert, MAX_ENCODE_BYTES, MAX_DECODE_BYTES, MAX_OUTPUT_BYTES, CHUNK_BYTES });
})(typeof window === 'object' ? window : globalThis);
