/* Clipboard representation adapters only; never apply to message/password text.
 * RFC 4648/RFC 7468 encodings do not replace signature-covered wire bytes.
 * Each compatible spelling retains its original source and an explicit note.
 */
((scope) => {
  'use strict';
  const DEFAULT_MAX_BYTES = 16 * 1048576, DEFAULT_MAX_CHARACTERS = 24 * 1048576;
  const MAX_BYTES = 128 * 1048576, MAX_CHARACTERS = 192 * 1048576, MAX_PEM_BLOCKS = 512;
  const FORMATS = new Set(['auto', 'base64', 'base64url', 'pem']);
  const fail = (message, code = 'INVALID_TEXT_MATERIAL') => { throw Object.assign(Error(message), { code }); };
  function settings(options = {}) {
    const format = String(options.format || 'auto').toLowerCase();
    if (!FORMATS.has(format)) fail('材料格式必须为auto、base64、base64url或pem。', 'INVALID_OPTIONS');
    const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES, maxCharacters = options.maxCharacters ?? DEFAULT_MAX_CHARACTERS;
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_BYTES ||
        !Number.isSafeInteger(maxCharacters) || maxCharacters < 1 || maxCharacters > MAX_CHARACTERS) {
      fail('材料读取预算超出允许范围。', 'INVALID_OPTIONS');
    }
    return { ...options, format, maxBytes, maxCharacters };
  }
  function input(value, options) {
    if (typeof value !== 'string') fail('编码材料必须是文本。', 'INVALID_INPUT');
    if (value.length > options.maxCharacters) fail(`材料文本超过${options.maxCharacters.toLocaleString('en-US')}字符预算。`, 'INPUT_TOO_LARGE');
    return value;
  }
  const addNote = (notes, note) => { if (!notes.includes(note)) notes.push(note); };
  function unescapeLiteral(text, notes) {
    if (!text.includes('\\')) return text;
    const out = text.replace(/\\(?:u([0-9a-fA-F]{4})|([nrtf/\\]))/g, (match, hex, simple) => {
      if (hex) return String.fromCharCode(Number.parseInt(hex, 16));
      return ({ n: '\n', r: '\r', t: '\t', f: '\f', '/': '/', '\\': '\\' })[simple];
    });
    if (out.includes('\\')) fail('材料包含无法明确还原的反斜杠转义；未删除或猜测字符。', 'INVALID_ESCAPE');
    addNote(notes, '已还原复制文本中的换行、制表、斜杠或Unicode转义；原始表示保留。');
    return out;
  }
  function unwrap(original, options) {
    let source = original, mediaType = '', json = false, literal = false, percent = false, dataUri = false;
    const notes = [];
    // Each wrapper is consumed at most once. Nested or doubly escaped unknown
    // representations fail instead of repeatedly interpreting a message string.
    for (let round = 0; round < 5; round++) {
      const trimmed = source.trim();
      if (!json && trimmed.startsWith('"')) {
        let parsed;
        try { parsed = JSON.parse(trimmed); } catch { fail('复制的JSON字符串包装不完整或转义无效。', 'INVALID_JSON_STRING'); }
        if (typeof parsed !== 'string') fail('这里只接受完整JSON字符串，不提取对象中的任意字段。', 'INVALID_JSON_STRING');
        source = parsed; json = true;
        addNote(notes, '已解开复制的完整JSON字符串包装；字符串中的JSON转义按原值还原。');
        continue;
      }
      if (!dataUri && /^data:/i.test(trimmed)) {
        const match = /^data:([^,]*);base64,([\s\S]*)$/i.exec(trimmed);
        if (!match) fail('Data URI未明确声明base64或缺少分隔逗号。', 'INVALID_DATA_URI');
        mediaType = match[1]; source = match[2]; dataUri = true;
        addNote(notes, '已读取Data URI中明确声明的Base64正文；媒体类型及原始表示保留。');
        continue;
      }
      if (!percent && source.includes('%')) {
        if (/%(?![0-9a-fA-F]{2})/.test(source)) fail('URL百分号编码不完整；未删除非法百分号。', 'INVALID_PERCENT_ENCODING');
        try { source = decodeURIComponent(source); } catch { fail('URL百分号编码含无效UTF-8或不完整字节。', 'INVALID_PERCENT_ENCODING'); }
        percent = true;
        addNote(notes, '已还原URL百分号编码；加号保持为加号，未把空格猜成加号。');
        continue;
      }
      if (!literal && source.includes('\\')) { source = unescapeLiteral(source, notes); literal = true; continue; }
      break;
    }
    if (source.length > options.maxCharacters) fail('还原后的材料文本超过字符预算。', 'INPUT_TOO_LARGE');
    return { source, notes, mediaType };
  }
  function encode(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 16384) binary += String.fromCharCode(...bytes.subarray(i, i + 16384));
    return btoa(binary);
  }
  function decodeBody(text, budget, notes) {
    const compact = text.replace(/\s/g, '');
    if (compact !== text) addNote(notes, '已忽略编码正文中的真实空白分隔；未修改解码后字节。');
    const match = /^([A-Za-z0-9+/_-]*)(=*)$/.exec(compact);
    if (!match || (compact && !match[1])) fail('Base64含非法字符、内部填充或缺少有效数据，无法唯一还原。', 'INVALID_BASE64');
    const body = match[1];
    if (body.length % 4 === 1) fail('Base64长度缺少完整字节，无法唯一还原。', 'INVALID_BASE64');
    const length = Math.floor(body.length * 6 / 8);
    if (length > budget) fail('Base64解码后超过字节预算。', 'INPUT_TOO_LARGE');
    const normalized = body.replace(/-/g, '+').replace(/_/g, '/');
    const padding = '='.repeat((4 - body.length % 4) % 4);
    let bytes;
    try { bytes = Uint8Array.from(atob(normalized + padding), c => c.charCodeAt(0)); }
    catch { fail('Base64无法解码，原始文本保留。', 'INVALID_BASE64'); }
    const canonical = encode(bytes), alphabet = /[-_]/.test(body) ? 'base64url' : 'base64';
    if (alphabet === 'base64url') addNote(notes, '兼容Base64url字母表；按相同六位值还原。');
    if (/[-_]/.test(body) && /[+/]/.test(body)) addNote(notes, '输入混用了两种Base64字母表；六位值可唯一还原，格式化时统一表示。');
    if (match[2] !== padding) addNote(notes, '兼容缺省或多余的末尾Base64填充；未增删有效字节。');
    if (canonical.replace(/=+$/, '') !== normalized) addNote(notes, '输入未使用尾部位非零；已保留有效字节，格式化使用规范尾部位。');
    return { bytes, canonical, alphabet, empty: !bytes.length };
  }
  function parsePem(source, options, notes) {
    const blocks = [];
    let cursor = 0, remaining = options.maxBytes;
    // Monotonic searches avoid regex retries over a large malformed bundle.
    // Headers are read a line at a time; millions of blank body lines never
    // create millions of temporary array entries.
    for (;;) {
      const start = source.indexOf('-----BEGIN ', cursor);
      if (start < 0) break;
      if (source.slice(cursor, start).trim()) fail('PEM块之间包含未识别文本或不匹配的边界；未静默丢弃。', 'INVALID_PEM');
      if (blocks.length >= MAX_PEM_BLOCKS) fail(`PEM块数超过${MAX_PEM_BLOCKS}个。`, 'INPUT_TOO_LARGE');
      const labelEnd = source.indexOf('-----', start + 11), label = source.slice(start + 11, labelEnd);
      if (labelEnd < 0 || labelEnd > start + 112 || !/^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,100}$/.test(label)) fail('PEM开始标签缺失或过长。', 'INVALID_PEM');
      const marker = `-----END ${label}-----`, end = source.indexOf(marker, labelEnd + 5);
      if (end < 0) fail('PEM结束标签缺失或与开始标签不匹配。', 'INVALID_PEM');
      const headers = [], content = source.slice(labelEnd + 5, end).trimStart();
      let at = 0;
      for (;;) {
        let lineEnd = content.indexOf('\n', at); if (lineEnd < 0) lineEnd = content.length;
        const line = content.slice(at, lineEnd).replace(/\r$/, '');
        if (!/^[A-Za-z][A-Za-z0-9-]*:[^\r\n]*$/.test(line)) break;
        if (headers.length >= 64 || line.length > 8192) fail('PEM封装头数量或行长超过预算。', 'INPUT_TOO_LARGE');
        headers.push(line); at = lineEnd < content.length ? lineEnd + 1 : lineEnd;
      }
      if (headers.length) {
        addNote(notes, '已保留PEM封装头；解码得到的是原封装正文，未执行口令解密。');
      }
      const body = decodeBody(content.slice(at), remaining, notes);
      if (body.empty) fail('PEM块缺少正文，不按空对象成功。', 'INVALID_PEM');
      remaining -= body.bytes.length;
      cursor = end + marker.length;
      blocks.push({ label, headers, bytes: body.bytes, canonical: body.canonical, sourceStart: start, sourceEnd: cursor });
    }
    if (!blocks.length || source.slice(cursor).trim()) fail('PEM边界缺失、不匹配或包含未识别尾部文本。', 'INVALID_PEM');
    if (blocks.length > 1) {
      addNote(notes, `包含${blocks.length}个独立PEM块；按原顺序保留，未拼接DER字节。`);
      if (!options.allowMultiple) fail(`输入含${blocks.length}个PEM块，请选择一个对象或使用证书链导入。`, 'MULTIPLE_PEM_BLOCKS');
    }
    return blocks;
  }
  function strongSignal(original, source) {
    const compact = source.replace(/\s/g, '');
    return /-----BEGIN /.test(source) || /^data:/i.test(original.trim()) ||
      /=+$/.test(compact) || /(?:\\[nrtf/u]|%[0-9a-f]{2})/i.test(original);
  }
  function decode(value, given = {}) {
    const options = settings(given), original = input(value, options), unwrapped = unwrap(original, options);
    const { source, notes, mediaType } = unwrapped;
    const isPem = /-----BEGIN /.test(source);
    if (options.format === 'auto' && !strongSignal(original, source)) fail('文本缺少明确编码标志；请明确选择Base64/PEM，未改写普通原文。', 'AMBIGUOUS_MATERIAL');
    if (isPem || options.format === 'pem') {
      const blocks = parsePem(source, options, notes), single = blocks.length === 1 ? blocks[0] : null;
      return { recognized: true, original, source, format: 'pem', mediaType, bytes: single?.bytes ?? null,
        canonical: single?.canonical ?? null, notes, blocks, empty: false };
    }
    const body = decodeBody(source, options.maxBytes, notes);
    return { recognized: true, original, source, format: options.format === 'base64url' ? 'base64url' : body.alphabet,
      mediaType, bytes: body.bytes, canonical: body.canonical, notes, blocks: [], empty: body.empty };
  }
  function inspect(value, given = {}) {
    const options = settings(given), original = input(value, options);
    try { return decode(original, options); }
    catch (error) {
      if (error.code !== 'AMBIGUOUS_MATERIAL') throw error;
      return { recognized: false, original, source: original, format: 'text', text: original, bytes: null, canonical: null, notes: [], blocks: [], empty: !original.length };
    }
  }
  function wrap(text, width) {
    const lines = [];
    for (let i = 0; i < text.length; i += width) lines.push(text.slice(i, i + width));
    return lines.join('\n');
  }
  function format(value, options = {}) {
    const width = options.lineLength ?? 64;
    if (width !== 64 && width !== 76) fail('Base64格式化行宽请选择64或76字符。', 'INVALID_OPTIONS');
    const result = inspect(value, options);
    if (!result.recognized) return result;
    let text;
    if (result.format === 'pem') text = result.blocks.map(block => [
      `-----BEGIN ${block.label}-----`, ...(block.headers.length ? [...block.headers, ''] : []),
      wrap(block.canonical, 64), `-----END ${block.label}-----`
    ].join('\n')).join('\n');
    else text = wrap(result.format === 'base64url' ? result.canonical.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') : result.canonical, width);
    return { ...result, text };
  }
  scope.WorkspaceTextMaterial = Object.freeze({ decode, inspect, format, DEFAULT_MAX_BYTES, DEFAULT_MAX_CHARACTERS, MAX_BYTES, MAX_CHARACTERS, MAX_PEM_BLOCKS });
})(globalThis);
