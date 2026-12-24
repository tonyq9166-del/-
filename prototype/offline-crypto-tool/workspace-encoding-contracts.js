/* Byte-preserving repairs for the existing encoding page. No crypto engine.
 * URL Standard percent-decode and form component rules are deliberately separate.
 * Install after existing correctness/schema adapters, before release-integrity. */
(() => {
  'use strict';
  const FORM = 'URL 表单值编码（+为空格）';
  const encoder = new TextEncoder();
  const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  const failure = (message, offset) => {
    const error = Object.assign(Error(message), { code: 'INVALID_ENCODING', fieldId: 'input' });
    if (offset !== undefined) error.inputOffset = offset;
    throw error;
  };
  function scalar(value, label = '输入') {
    const text = String(value ?? '');
    for (let i = 0; i < text.length; i++) {
      const high = text.charCodeAt(i);
      if (high >= 0xd800 && high <= 0xdbff) {
        const low = text.charCodeAt(i + 1);
        if (!(low >= 0xdc00 && low <= 0xdfff)) failure(`${label}第${i + 1}个UTF-16码元为未配对高代理项，未替换原文。`, i);
        i++;
      } else if (high >= 0xdc00 && high <= 0xdfff) failure(`${label}第${i + 1}个UTF-16码元为未配对低代理项，未替换原文。`, i);
    }
    return text;
  }
  function unicodeEncode(value) {
    const text = scalar(value), out = [];
    // charCodeAt is intentional: emit BOTH UTF-16 code units of a non-BMP point.
    for (let i = 0; i < text.length; i++) out.push(`\\u${text.charCodeAt(i).toString(16).toUpperCase().padStart(4, '0')}`);
    return out.join('');
  }
  function unicodeDecode(value) {
    const text = String(value ?? ''), out = [];
    for (let i = 0; i < text.length;) {
      if (text[i] !== '\\') { out.push(text[i++]); continue; }
      const start = i;
      if (text[i + 1] === '\\') { out.push('\\'); i += 2; continue; }
      if (text[i + 1] !== 'u') failure(`第${i + 1}个字符处需要\\uXXXX或\\u{码点}转义；未忽略未知转义。`, i);
      if (text[i + 2] === '{') {
        const end = text.indexOf('}', i + 3), digits = end < 0 ? '' : text.slice(i + 3, end);
        if (!/^[0-9a-f]+$/i.test(digits)) failure(`第${i + 1}个字符处Unicode码点转义不完整或含非法字符。`, i);
        const point = Number.parseInt(digits, 16);
        if (!Number.isSafeInteger(point) || point > 0x10ffff) failure(`第${i + 1}个字符处Unicode码点超过10FFFF。`, i);
        out.push(String.fromCodePoint(point)); i = end + 1;
      } else {
        const digits = text.slice(i + 2, i + 6);
        if (!/^[0-9a-f]{4}$/i.test(digits)) failure(`第${i + 1}个字符处Unicode转义需要恰好4个Hex数字。`, i);
        out.push(String.fromCharCode(Number.parseInt(digits, 16))); i += 6;
      }
      if (i <= start) failure('Unicode解码未前进。', start);
    }
    // Single-pass decode: a decoded backslash does not start a second escape.
    return scalar(out.join(''), '解码结果');
  }
  function numberGroups(value, radix, label) {
    const text = String(value ?? ''), alphabet = { 2: /^[01]+$/, 8: /^[0-7]+$/, 10: /^[0-9]+$/, 16: /^[0-9a-f]+$/i }[radix];
    if (!alphabet) failure('字节分组仅支持二、八、十、十六进制。');
    const out = []; let group = 0;
    for (const match of text.matchAll(/[^\s,;]+/g)) {
      group++;
      if (!alphabet.test(match[0])) failure(`${label}第${group}组（第${match.index + 1}个字符）含非法数字或尾部文本：${match[0].slice(0, 48)}。`, match.index);
      const n = Number.parseInt(match[0], radix);
      if (!Number.isSafeInteger(n) || n > 255) failure(`${label}第${group}组超出0至255字节范围，未截断或取模。`, match.index);
      out.push(n);
    }
    return Uint8Array.from(out);
  }
  const hexDigit = b => b >= 48 && b <= 57 ? b - 48 : b >= 65 && b <= 70 ? b - 55 : b >= 97 && b <= 102 ? b - 87 : -1;
  function percentDecode(value, form = false) {
    const bytes = encoder.encode(scalar(value)), out = new Uint8Array(bytes.length); let used = 0;
    for (let i = 0; i < bytes.length; i++) {
      const a = hexDigit(bytes[i + 1]), b = hexDigit(bytes[i + 2]);
      if (bytes[i] === 37 && a >= 0 && b >= 0) { out[used++] = a * 16 + b; i += 2; }
      else out[used++] = form && bytes[i] === 43 ? 32 : bytes[i];
    }
    // WHATWG preserves a '%' not followed by two hex digits, without data loss.
    return out.slice(0, used);
  }
  function formEncode(bytes) {
    if (!(bytes instanceof Uint8Array)) failure('表单值编码需要Uint8Array字节。');
    const out = [];
    for (const b of bytes) out.push(b === 32 ? '+' : ((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || [42, 45, 46, 95].includes(b)) ? String.fromCharCode(b) : `%${b.toString(16).toUpperCase().padStart(2, '0')}`);
    return out.join('');
  }
  function jsDecode(value, octal = false) {
    const text = String(value ?? ''), token = octal ? /\\([0-7]{1,3})/y : /\\x([0-9a-fA-F]{2})/y, out = [];
    let offset = 0;
    while (offset < text.length) {
      if (/\s/.test(text[offset])) { offset++; continue; }
      token.lastIndex = offset; const match = token.exec(text);
      if (!match) failure(`${octal ? 'jsOctal' : 'jsHex'}第${offset + 1}个字符开始存在未解码内容；仅接受字节转义及分隔空白，不会静默提取或删除文本。`, offset);
      const n = Number.parseInt(match[1], octal ? 8 : 16);
      if (n > 255) failure(`第${offset + 1}个字符处八进制字节超过377。`, offset);
      out.push(n); offset = token.lastIndex;
    }
    return Uint8Array.from(out);
  }
  encodeUnicodeEscapes = unicodeEncode;
  decodeUnicodeEscapes = unicodeDecode;
  decodeNumberGroups = numberGroups;
  percentToBytes = value => percentDecode(value, false);
  decodeJsHex = value => jsDecode(value, false);
  decodeJsOctal = value => jsDecode(value, true);


  // Base45's alphabet contains U+0020 (RFC 9285). Only whitespace outside
  // that alphabet is presentation whitespace; never trim an encoded space.
  if (typeof decodeBase45 === 'function') decodeBase45 = value => {
    const compact = String(value ?? '').replace(/[^\S ]/g, ''), out = [];
    for (let offset = 0; offset < compact.length;) {
      const count = Math.min(3, compact.length - offset);
      if (count === 1) failure('Base45尾部分组不完整。', offset);
      let number = 0, factor = 1;
      for (let i = 0; i < count; i++, factor *= 45) {
        const digit = base45Alphabet.indexOf(compact[offset + i]);
        if (digit < 0) failure('Base45数据包含非法字符。', offset + i);
        number += digit * factor;
      }
      if (number > (count === 2 ? 255 : 65535)) failure('Base45分组超过原始字节范围，未截断数据。', offset);
      if (count === 3) out.push(number >>> 8);
      out.push(number & 255); offset += count;
    }
    return Uint8Array.from(out);
  };
  // Preserve permissive case, line wrapping and omitted/noncanonical padding.
  // Reject only symbol counts that cannot encode a whole number of bytes.
  if (typeof decodeBase32 === 'function') {
    const oldBase32 = decodeBase32;
    decodeBase32 = function (value, alphabet, label) {
      const body = String(value ?? '').replace(/\s/g, '').replace(/=+$/, '');
      if ([1, 3, 6].includes(body.length % 8)) failure(`${label || 'Base32'}包含无法还原为完整字节的尾部分组。`);
      return oldBase32(value, alphabet, label);
    };
  }
  // The legacy decoders use JS bitwise operators to split a 32-bit word.
  // Check its full value first, instead of silently reducing modulo 2^32.
  function word85(text, alphabet, offset = 0) {
    let value = 0;
    for (let i = 0; i < text.length; i++) {
      const digit = alphabet.indexOf(text[i]);
      if (digit < 0) failure('Base85分组包含非法字符。', offset + i);
      value = value * 85 + digit;
    }
    if (value > 0xffffffff) failure('Base85分组超过4字节范围，未丢弃高位。', offset);
  }
  if (typeof decodeAscii85 === 'function') {
    const oldAscii85 = decodeAscii85;
    const alphabet = Array.from({ length: 85 }, (_, i) => String.fromCharCode(33 + i)).join('');
    decodeAscii85 = value => {
      // Normalize line wrapping before optional Adobe delimiters, not after.
      const compact = String(value ?? '').replace(/\s/g, '').replace(/^<~/, '').replace(/~>$/, '');
      let block = '', start = 0;
      for (let i = 0; i < compact.length; i++) {
        if (compact[i] === 'z') {
          if (block) failure('ASCII85的z必须位于分组边界。', i);
          continue;
        }
        if (!block) start = i;
        block += compact[i];
        if (block.length === 5) { word85(block, alphabet, start); block = ''; }
      }
      if (block.length === 1) failure('ASCII85尾部分组不完整。', start);
      if (block) word85(block.padEnd(5, 'u'), alphabet, start);
      return oldAscii85(compact);
    };
  }
  if (typeof decodeZ85 === 'function') {
    const oldZ85 = decodeZ85;
    decodeZ85 = value => {
      const compact = String(value ?? '').replace(/\s/g, '');
      if (compact.length % 5) failure('Z85输入长度必须为5的整数倍。');
      for (let i = 0; i < compact.length; i += 5) word85(compact.slice(i, i + 5), z85Alphabet, i);
      return oldZ85(compact);
    };
  }
  if (typeof decodeHexOctBinBytes === 'function') {
    const oldHexOctBin = decodeHexOctBinBytes;
    decodeHexOctBinBytes = value => {
      const text = String(value ?? '');
      if (!/^\s*Hex:/i.test(text)) return oldHexOctBin(value);
      const match = /^\s*Hex:[ \t]*([^\r\n]*)\r?\nOctal:[ \t]*([^\r\n]*)\r?\nBinary:[ \t]*([^\r\n]*)\s*$/i.exec(text);
      if (!match) failure('HexOctBin需要完整的Hex、Octal、Binary三行结果。');
      const hex = match[1].replace(/\s/g, '');
      if (hex.length % 2 || !/^[0-9a-f]*$/i.test(hex)) failure('HexOctBin的Hex行不是完整字节。');
      const a = Uint8Array.from(hex.match(/../g) || [], h => parseInt(h, 16));
      const b = numberGroups(match[2], 8, 'Octal'), c = numberGroups(match[3], 2, 'Binary');
      if ([b, c].some(v => v.length !== a.length || v.some((x, i) => x !== a[i]))) failure('HexOctBin的三种表示不一致，未擅自选择其中一行。');
      return a;
    };
  }

  // Base58Check verification is asynchronous, so keep the generic synchronous
  // representation decoder intact and verify at the existing async conversion
  // boundary before any target text is produced. Reuse the original SHA-256.
  if (typeof convertEncodingValue === 'function') {
    const oldConvert = convertEncodingValue;
    convertEncodingValue = async function (value, sourceFormat, targetFormat) {
      const format = sourceFormat === '自动识别' ? detectEncodingSourceFormat(value) : sourceFormat;
      if (format !== 'Base58Check') return oldConvert(value, sourceFormat, targetFormat);
      const decoded = decodeBaseNBigInt(value, base58Alphabet, 'Base58Check');
      if (decoded.length < 4) failure('Base58Check数据不足4字节校验和。');
      const payload = decoded.slice(0, -4), supplied = decoded.slice(-4);
      const expected = (await doubleSha256(payload)).slice(0, 4);
      if (supplied.some((byte, i) => byte !== expected[i])) failure('Base58Check校验和不匹配，未把损坏内容作为转换结果。');
      return encodeEncodingValue(payload, undefined, targetFormat);
    };
  }

  const originalDecode = decodeEncodingValue, originalEncode = encodeEncodingValue;
  decodeEncodingValue = (value, format) => {
    if (format !== FORM) return originalDecode(value, format);
    const bytes = percentDecode(value, true);
    // Text is a view only. Binary targets must always use the original bytes.
    return { bytes, text: undefined, format };
  };
  encodeEncodingValue = async (bytes, text, format, sourceFormat) => {
    if (format === FORM) return formEncode(bytes);
    if (/^ASCII\s*字符串$/i.test(String(format))) {
      if (bytes.some(value => value > 127)) failure('原始字节超出ASCII范围；请选择Latin1、Hex或Base64，未清除最高位。');
      return Array.from(bytes, value => String.fromCharCode(value)).join('');
    }
    if (/^UTF-?8\s*字符串$/i.test(String(format))) {
      try { return utf8.decode(bytes); }
      catch { failure('原始字节不是完整UTF-8；请选择Hex或Base64，未替换为乱码或删除BOM。'); }
    }
    if (['unicode', 'htmlEntity', 'htmlEntityAll'].includes(format)) {
      // Declared text retains its character semantics (including Latin1/UTF-16).
      // Binary sources must first have a lossless, BOM-preserving UTF-8 view.
      let decoded;
      const declaredText = sourceFormat !== undefined && (isTextEncodingFormat(sourceFormat) || ['unicode', 'htmlEntity', 'htmlEntityAll'].includes(sourceFormat));
      try { decoded = declaredText && text !== undefined ? scalar(text) : utf8.decode(bytes); }
      catch { failure('原始材料不是完整Unicode文本，不能转换为Unicode转义或HTML实体；请选择Hex或Base64保留字节。'); }
      return format === 'unicode' ? unicodeEncode(decoded) : encodeHtmlEntities(decoded, format === 'htmlEntityAll');
    }
    return originalEncode(bytes, text, format);
  };
  if (typeof encodingFormatOptions !== 'undefined' && !encodingFormatOptions.includes(FORM)) encodingFormatOptions.push(FORM);
  globalThis.WorkspaceEncodingContracts = Object.freeze({ FORM, scalar, unicodeEncode, unicodeDecode, numberGroups, percentDecode, formEncode, jsDecode });
})();
