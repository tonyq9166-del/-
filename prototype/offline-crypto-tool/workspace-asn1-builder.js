/* Schema-driven ASN.1 editor/DER subset codec. No Node-only API or cryptography.
 * SET (distinct effective tags) and SET OF (lexicographic encodings) differ.
 * RAW preserves a TLV; inspect() reports types whose semantics it cannot check.
 */
(function (scope) {
  'use strict';
  const LIMITS = Object.freeze({ bytes: 1048576, jsonBytes: 2 * 1048576,
    nodes: 4096, depth: 32, workBytes: 16 * 1048576, integerDigits: 4096 });
  const encoder = new TextEncoder(), decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  const TYPES = Object.freeze(['SEQUENCE', 'SET', 'SET OF', 'INTEGER', 'ENUMERATED',
    'BOOLEAN', 'NULL', 'OID', 'OCTET STRING', 'BIT STRING', 'UTF8String',
    'PrintableString', 'IA5String', 'BMPString', 'UTCTime', 'GeneralizedTime', 'CONTEXT', 'TAGGED', 'RAW']);
  function ensure(ok, message, path = 'root', field) {
    if (!ok) { const e = new Error(`${path}：${message}`); e.path = path; if (field) e.field = field; throw e; }
  }
  const typeOf = n => String(n?.type || '').toUpperCase();
  function bytes(a) { ensure(a instanceof Uint8Array && a.length <= LIMITS.bytes, '字节材料最多1 MiB'); return a; }
  function concat(parts) {
    const length = parts.reduce((n, a) => n + a.length, 0);
    ensure(length <= LIMITS.bytes, '单个结构超过1 MiB');
    const result = new Uint8Array(length); let p = 0;
    for (const a of parts) { result.set(a, p); p += a.length; } return result;
  }
  const compare = (a, b) => {
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  };
  function hex(a) { return Array.from(bytes(a), b => b.toString(16).padStart(2, '0')).join(''); }
  function unhex(s) {
    ensure(typeof s === 'string' && s.length <= LIMITS.jsonBytes, 'Hex过大或类型错误');
    s = s.replace(/^\s*0x/i, '').replace(/[\s:_-]/g, '');
    ensure(s.length % 2 === 0 && /^[0-9a-f]*$/i.test(s), 'Hex必须为完整字节');
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  function base64(a) {
    bytes(a); let s = '';
    for (let i = 0; i < a.length; i += 16384) s += String.fromCharCode(...a.subarray(i, i + 16384));
    return btoa(s);
  }
  function unbase64(s) {
    ensure(typeof s === 'string' && s.length <= LIMITS.jsonBytes, 'Base64过大或类型错误');
    s = s.replace(/\s/g, '');
    ensure(/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s), '需要规范且有填充的Base64');
    const a = bytes(Uint8Array.from(atob(s), x => x.charCodeAt(0)));
    ensure(base64(a) === s, 'Base64尾部比特错误'); return a;
  }
  function tagBytes(cls, constructed, tag) {
    ensure(Number.isInteger(cls) && cls >= 0 && cls <= 3 && Number.isSafeInteger(tag) && tag >= 0 && tag <= 0x7fffffff, '标签参数无效', 'root', 'tag');
    const h = (cls << 6) | (constructed ? 32 : 0);
    if (tag < 31) return Uint8Array.of(h | tag);
    const result = [tag & 127];
    while ((tag = Math.floor(tag / 128))) result.unshift((tag & 127) | 128);
    return Uint8Array.of(h | 31, ...result);
  }
  function tlv(cls, constructed, tag, a) {
    let n = a.length; const length = [];
    do { length.unshift(n & 255); n = Math.floor(n / 256); } while (n);
    return concat([tagBytes(cls, constructed, tag), Uint8Array.from(a.length < 128 ? [a.length] : [128 + length.length, ...length]), a]);
  }
  function integer(s, path) {
    ensure((typeof s === 'string' || Number.isSafeInteger(s)), '整数请用十进制字符串（可为负数）', path);
    s = String(s).trim();
    ensure(s.length <= LIMITS.integerDigits && /^-?(?:0|[1-9]\d*)$/.test(s), '整数格式错误或超过4096位数字', path);
    let n = BigInt(s), length = 1;
    if (n >= 0n) {
      let h = n.toString(16); let a = unhex(h.length % 2 ? '0' + h : h);
      return a[0] & 128 ? concat([Uint8Array.of(0), a]) : a;
    }
    // Minimal signed two's complement. Bound is enforced before BigInt parsing.
    length = Math.ceil(((~n).toString(2).length + 1) / 8);
    const h = ((1n << BigInt(length * 8)) + n).toString(16).padStart(length * 2, '0');
    return unhex(h);
  }
  function oidContent(s, path) {
    ensure(typeof s === 'string' && s.length <= 8192 && /^(?:0|1|2)(?:\.(?:0|[1-9]\d*))+$/u.test(s), 'OID格式无效', path);
    const p = s.split('.').map(BigInt);
    ensure(p.length <= 128 && p[1] >= 0n && (p[0] === 2n || p[1] < 40n), 'OID首两段或段数错误', path);
    const result = [];
    for (let n of [p[0] * 40n + p[1], ...p.slice(2)]) {
      ensure(n < (1n << 128n), 'OID分量超过128位', path);
      const block = [Number(n & 127n)];
      while ((n >>= 7n)) block.unshift(Number(n & 127n) | 128);
      result.push(...block);
    }
    return Uint8Array.from(result);
  }
  function oidText(a, path) {
    ensure(a.length > 0, 'OID不能为空', path); let n = 0n, start = true; const arcs = [];
    for (const b of a) {
      ensure(!(start && b === 128), 'OID不是最短编码', path);
      n = n * 128n + BigInt(b & 127); ensure(n < (1n << 128n), 'OID分量过长', path);
      start = !(b & 128);
      if (start) { arcs.push(n); n = 0n; }
    }
    ensure(start && arcs.length <= 127, 'OID截断或过长', path);
    const h = arcs.shift(), cls = h < 40n ? 0n : h < 80n ? 1n : 2n;
    return [cls, h - cls * 40n, ...arcs].join('.');
  }
  function unicode(s, path) {
    ensure(typeof s === 'string' && s.length <= LIMITS.bytes, '字符串过长或类型错误', path);
    // TextEncoder would silently replace unpaired UTF-16 surrogates.
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) { const d = s.charCodeAt(++i); ensure(d >= 0xdc00 && d <= 0xdfff, '存在未配对的Unicode代理项', path); }
      else ensure(c < 0xdc00 || c > 0xdfff, '存在未配对的Unicode代理项', path);
    }
    return s;
  }
  function time(s, utc, path) {
    ensure(typeof s === 'string' && (utc ? /^\d{12}Z$/ : /^\d{14}(?:\.\d*[1-9])?Z$/).test(s),
      utc ? '使用YYMMDDHHMMSSZ' : '使用YYYYMMDDHHMMSSZ；小数秒不得以0结尾', path);
    const yearLength = utc ? 2 : 4, yy = Number(s.slice(0, yearLength));
    const y = utc ? (yy >= 50 ? 1900 + yy : 2000 + yy) : yy;
    const values = Array.from({ length: 5 }, (_, i) => Number(s.slice(yearLength + i * 2, yearLength + i * 2 + 2)));
    const [m, d, h, min, sec] = values;
    const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
    ensure(y >= 1 && m >= 1 && m <= 12 && d >= 1 && d <= [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1] && h <= 23 && min <= 59 && sec <= 59, '日历日期/时间无效（本配置不接收闰秒）', path);
    return s;
  }
  function header(a, start, end, path) {
    let p = start; ensure(p + 2 <= end, 'TLV头截断', path);
    const initial = a[p++], cls = initial >>> 6, constructed = !!(initial & 32); let tag = initial & 31;
    if (tag === 31) {
      tag = 0; let count = 0, b;
      do { ensure(p < end && ++count <= 5, '高标签号截断或过长', path); b = a[p++];
        ensure(count !== 1 || (b & 127) !== 0, '高标签号非最短编码', path); tag = tag * 128 + (b & 127);
      } while (b & 128);
      ensure(tag >= 31 && tag <= 0x7fffffff, '高标签号范围错误', path);
    }
    ensure(p < end, '长度缺失', path); let n = a[p++];
    if (n & 128) {
      const size = n & 127; ensure(size > 0 && size <= 3 && p + size <= end && a[p] !== 0, '拒绝不定长BER或非最短长度', path);
      n = 0; for (let j = 0; j < size; j++) n = n * 256 + a[p++]; ensure(n >= 128, '长度不是最短编码', path);
    }
    ensure(p + n <= end, '内容越界', path);
    return { cls, constructed, tag, start, content: p, end: p + n };
  }
  const names = { 1: 'BOOLEAN', 2: 'INTEGER', 3: 'BIT STRING', 4: 'OCTET STRING', 5: 'NULL',
    6: 'OID', 10: 'ENUMERATED', 12: 'UTF8String', 16: 'SEQUENCE', 17: 'SET（需指定语义）',
    19: 'PrintableString', 22: 'IA5String', 23: 'UTCTime', 24: 'GeneralizedTime', 30: 'BMPString' };
  function inspect(input) {
    const a = bytes(input); ensure(a.length, 'DER不能为空'); const warnings = new Set(); let count = 0;
    function read(start, end, depth, path) {
      ensure(depth <= LIMITS.depth && ++count <= LIMITS.nodes, '结构超过深度32/4096节点预算', path);
      const n = header(a, start, end, path); n.children = []; n.path = path;
      n.value = a.subarray(n.content, n.end); n.raw = a.subarray(n.start, n.end);
      if (n.cls === 0) {
        ensure(n.tag !== 0, 'DER不能包含EOC结束节点', path);
        if ([16, 17].includes(n.tag)) ensure(n.constructed, '容器必须为构造型', path);
        else if (names[n.tag]) ensure(!n.constructed, '该DER基本类型不能为构造型', path);
        else warnings.add(`UNIVERSAL ${n.tag}仅检查TLV，未核验该类型的完整DER语义`);
      }
      if (n.constructed) {
        let p = n.content;
        while (p < n.end) { const c = read(p, n.end, depth + 1, `${path}.children[${n.children.length}]`); n.children.push(c); p = c.end; }
      } else if (n.cls === 0) {
        const v = n.value;
        if (n.tag === 1) ensure(v.length === 1 && (v[0] === 0 || v[0] === 255), 'BOOLEAN必须为00或FF', path);
        if ([2, 10].includes(n.tag)) ensure(v.length > 0 && !(v.length > 1 && ((v[0] === 0 && !(v[1] & 128)) || (v[0] === 255 && (v[1] & 128)))), 'INTEGER/ENUMERATED不是最短补码', path);
        if (n.tag === 3) ensure(v.length >= 1 && v[0] <= 7 && (v.length > 1 ? !(v.at(-1) & ((1 << v[0]) - 1)) : v[0] === 0), 'BIT STRING未使用位错误', path);
        if (n.tag === 5) ensure(v.length === 0, 'NULL必须为空', path);
        if (n.tag === 6) oidText(v, path);
        if ([12, 19, 22, 23, 24].includes(n.tag)) {
          let s; try { s = decoder.decode(v); } catch { ensure(false, 'UTF-8无效', path); }
          if (n.tag === 19) ensure(/^[A-Za-z0-9 '()+,\-.\/:=?]*$/.test(s), 'PrintableString字符超范围', path);
          if (n.tag === 22) ensure(/^[\x00-\x7f]*$/.test(s), 'IA5String只允许ASCII', path);
          if ([23, 24].includes(n.tag)) time(s, n.tag === 23, path);
        }
        if (n.tag === 30) { ensure(v.length % 2 === 0, 'BMPString字节长度必须为偶数', path);
          for (let i = 0; i < v.length; i += 2) ensure(v[i] < 0xd8 || v[i] > 0xdf, 'BMPString不接受代理项', path); }
      }
      if (n.cls === 0 && n.tag === 17) warnings.add('原始SET/SET OF排序需要ASN.1模式；导入保留RAW，不擅自选择排序规则');
      return n;
    }
    const root = read(0, a.length, 0, 'root'); ensure(root.end === a.length, '不允许额外尾部或多个根节点');
    return { root, nodes: count, warnings: [...warnings] };
  }
  function build(root) {
    let count = 0, work = 0; const ancestors = new Set();
    function emit(n, depth, path) {
      ensure(n && typeof n === 'object' && !Array.isArray(n) && !ancestors.has(n), '节点错误或存在循环引用', path);
      ensure(depth <= LIMITS.depth && ++count <= LIMITS.nodes, '超过深度32/4096节点预算', path);
      ancestors.add(n);
      ensure(typeof n.type === 'string', 'type必须是明确的类型字符串，不接受数组或对象的隐式转换', path, 'type');
      const t = typeOf(n); let result;
      const fields = ['type', 'name'];
      if (['SEQUENCE', 'SET', 'SET OF'].includes(t)) fields.push('children');
      else if (t === 'CONTEXT') fields.push('tag', 'explicit', 'child');
      else if (t === 'TAGGED') fields.push('class', 'tag', 'constructed', 'children', 'value');
      else if (t !== 'NULL') fields.push('value');
      if (t === 'BIT STRING') fields.push('unused');
      for (const k of Object.keys(n)) ensure(fields.includes(k), `未知字段${k}，没有静默丢弃`, path);
      if (n.name != null) ensure(typeof n.name === 'string' && n.name.length <= 200, '节点名称最多200字符', path);
      try {
        if (['SEQUENCE', 'SET', 'SET OF'].includes(t)) {
          ensure(Array.isArray(n.children) && n.children.length <= LIMITS.nodes, '需要children数组', path);
          const parts = n.children.map((c, i) => emit(c, depth + 1, `${path}.children[${i}]`));
          if (t === 'SET OF') parts.sort(compare);
          if (t === 'SET') {
            const tagged = parts.map(a => ({ a, h: header(a, 0, a.length, path) }));
            tagged.sort((a, b) => a.h.cls - b.h.cls || a.h.tag - b.h.tag);
            for (let i = 1; i < tagged.length; i++) ensure(tagged[i].h.cls !== tagged[i - 1].h.cls || tagged[i].h.tag !== tagged[i - 1].h.tag, 'SET组件标签重复；同类型集合请用SET OF', path);
            parts.splice(0, parts.length, ...tagged.map(x => x.a));
          }
          result = tlv(0, true, t === 'SEQUENCE' ? 16 : 17, concat(parts));
        } else if (t === 'INTEGER' || t === 'ENUMERATED') result = tlv(0, false, t === 'INTEGER' ? 2 : 10, integer(n.value, path));
        else if (t === 'BOOLEAN') { ensure([true, false, 'true', 'false'].includes(n.value), 'BOOLEAN只能为true或false', path); result = tlv(0, false, 1, Uint8Array.of(n.value === true || n.value === 'true' ? 255 : 0)); }
        else if (t === 'NULL') result = tlv(0, false, 5, new Uint8Array());
        else if (t === 'OID') result = tlv(0, false, 6, oidContent(n.value, path));
        else if (t === 'OCTET STRING') result = tlv(0, false, 4, unhex(n.value ?? ''));
        else if (t === 'BIT STRING') {
          const unused = n.unused === undefined ? 0 : n.unused, a = unhex(n.value ?? '');
          ensure(Number.isInteger(unused) && unused >= 0 && unused <= 7 && (a.length > 0 || unused === 0), 'BIT STRING未使用位数必须为0至7；空内容只能为0，不能留空或为null', path, 'unused');
          ensure(!a.length || !(a.at(-1) & ((1 << unused) - 1)), 'BIT STRING尾部未使用位必须为0', path, 'value');
          result = tlv(0, false, 3, concat([Uint8Array.of(unused), a]));
        } else if (['UTF8STRING', 'PRINTABLESTRING', 'IA5STRING', 'BMPSTRING', 'UTCTIME', 'GENERALIZEDTIME'].includes(t)) {
          const s = unicode(n.value ?? '', path); let a = encoder.encode(s);
          if (t === 'PRINTABLESTRING') ensure(/^[A-Za-z0-9 '()+,\-.\/:=?]*$/.test(s), 'PrintableString字符超范围', path);
          if (t === 'IA5STRING') ensure(/^[\x00-\x7f]*$/.test(s), 'IA5String只允许ASCII', path);
          if (t === 'BMPSTRING') { a = new Uint8Array(s.length * 2);
            for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); ensure(c < 0xd800 || c > 0xdfff, 'BMPString不能编码代理项', path); a[i * 2] = c >>> 8; a[i * 2 + 1] = c & 255; } }
          if (t === 'UTCTIME' || t === 'GENERALIZEDTIME') time(s, t === 'UTCTIME', path);
          result = tlv(0, false, { UTF8STRING: 12, PRINTABLESTRING: 19, IA5STRING: 22, BMPSTRING: 30, UTCTIME: 23, GENERALIZEDTIME: 24 }[t], a);
        } else if (t === 'CONTEXT') {
          ensure(n.explicit === undefined || typeof n.explicit === 'boolean', 'explicit须为布尔值，不能为null', path, 'explicit');
          const child = emit(n.child, depth + 1, path + '.child');
          if (n.explicit !== false) result = tlv(2, true, n.tag, child);
          else { const h = header(child, 0, child.length, path); result = tlv(2, h.constructed, n.tag, child.subarray(h.content)); }
        } else if (t === 'TAGGED') {
          ensure(['APPLICATION', 'CONTEXT', 'PRIVATE'].includes(n.class) && typeof n.constructed === 'boolean', 'TAGGED类别或构造标志错误', path);
          let a;
          if (n.constructed) { ensure(n.value == null && Array.isArray(n.children), '构造型TAGGED需要children，不同时接受value', path); a = concat(n.children.map((c, i) => emit(c, depth + 1, `${path}.children[${i}]`))); }
          else { ensure(n.children == null, '原始型TAGGED不能有children', path); a = unhex(n.value ?? ''); }
          result = tlv({ APPLICATION: 1, CONTEXT: 2, PRIVATE: 3 }[n.class], n.constructed, n.tag, a);
        } else if (t === 'RAW') {
          result = unhex(n.value ?? ''); const inspected = inspect(result);
          count += inspected.nodes - 1; ensure(count <= LIMITS.nodes, 'RAW累计节点超过预算', path);
        } else ensure(false, '不支持的类型：' + t, path);
        work += result.length; ensure(work <= LIMITS.workBytes, '累计构造字节超过16 MiB预算', path);
        return result;
      } catch (e) { if (e.path === 'root' && path !== 'root') { e.message = e.message.replace(/^root：/, `${path}：`); e.path = path; } throw e; }
      finally { ancestors.delete(n); }
    }
    const result = emit(root, 0, 'root'); inspect(result); return result;
  }
  function fromDer(a) {
    const report = inspect(a);
    function model(n) {
      if (n.cls !== 0) return { type: 'TAGGED', class: ['UNIVERSAL', 'APPLICATION', 'CONTEXT', 'PRIVATE'][n.cls], tag: n.tag,
        constructed: n.constructed, ...(n.constructed ? { children: n.children.map(model) } : { value: hex(n.value) }) };
      const value = n.value;
      if (!names[n.tag] || n.tag === 17) return { type: 'RAW', value: hex(n.raw), name: n.tag === 17 ? 'SET语义未知；按原字节保留' : '未支持语义；按原字节保留' };
      if (n.tag === 16) return { type: 'SEQUENCE', children: n.children.map(model) };
      if (n.tag === 5) return { type: 'NULL' };
      if (n.tag === 1) return { type: 'BOOLEAN', value: value[0] === 255 };
      if ([2, 10].includes(n.tag)) {
        // The writer budget counts decimal text (including a negative sign).
        // Bound BigInt conversion before doing it, then apply the same exact
        // text budget. A valid but larger value remains an editable RAW TLV.
        const raw = () => {
          report.warnings.push(`${n.path}：整数超出${LIMITS.integerDigits}字符十进制编辑预算，已按RAW保留原始TLV。`);
          return { type: 'RAW', value: hex(n.raw), name: '大整数原始TLV（超出十进制编辑预算）' };
        };
        if (value.length > Math.ceil((LIMITS.integerDigits * Math.log2(10) + 1) / 8)) return raw();
        let x = BigInt('0x' + hex(value));
        if (value[0] & 128) x -= 1n << BigInt(value.length * 8);
        const decimal = x.toString();
        return decimal.length > LIMITS.integerDigits ? raw() : { type: names[n.tag], value: decimal };
      }
      if (n.tag === 6) return { type: 'OID', value: oidText(value, 'root') };
      if (n.tag === 3) return { type: 'BIT STRING', value: hex(value.subarray(1)), unused: value[0] };
      if (n.tag === 4) return { type: 'OCTET STRING', value: hex(value) };
      if (n.tag === 30) { let s = ''; for (let i = 0; i < value.length; i += 2) s += String.fromCharCode(value[i] * 256 + value[i + 1]); return { type: 'BMPString', value: s }; }
      return { type: names[n.tag], value: decoder.decode(value) };
    }
    const root = model(report.root); return { root, warnings: report.warnings };
  }
  // All numeric fields of the node schema are integers. Check the decimal
  // token BEFORE JSON.parse/Number can round a fraction to an integer or turn
  // a tiny nonzero number into zero. Exact integral exponent notation remains
  // supported; large ASN.1 INTEGER values use decimal strings instead.
  function exactJsonInteger(token) {
    const m = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(token);
    const fraction = m[3] || '', digits = (m[2] + fraction).replace(/^0+/, '');
    if (!digits) return; // Mathematical zero, including 0e999999 and -0.
    const scale = Number(m[4] || 0) - fraction.length;
    const places = digits.length + scale;
    const message = 'JSON数值必须精确表示为安全整数；小数不能用作INTEGER、标签或位数，大整数请使用十进制字符串';
    ensure(Number.isSafeInteger(scale) && places > 0 && places <= 16, message);
    let whole;
    if (scale >= 0) whole = digits + '0'.repeat(scale);
    else {
      ensure(/^0*$/.test(digits.slice(places)), message);
      whole = digits.slice(0, places);
    }
    ensure(BigInt(whole) <= BigInt(Number.MAX_SAFE_INTEGER), message);
  }
  // HTML number inputs still expose their original decimal text. Do not use
  // Number(value) until the same exact-token check as JSON import has run.
  // Invalid edits stay in the UI model as text and are rejected by build().
  function parseIntegerField(text) {
    ensure(typeof text === 'string' && text.length <= 4096, '数字字段最多4096个源字符');
    const token = text.trim();
    ensure(/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(token), '需要完整的十进制整数，可使用精确整数的指数表示');
    exactJsonInteger(token);
    return Number(token);
  }
  // Reject duplicate JSON keys, including escaped spellings, before JSON.parse.
  function parseJson(text) {
    ensure(typeof text === 'string' && text.length <= LIMITS.jsonBytes && encoder.encode(text).length <= LIMITS.jsonBytes, '节点JSON最多2 MiB');
    text = text.replace(/^\uFEFF/, ''); // One external BOM, never string contents.
    let p = 0, tokens = 0;
    const ws = () => { while (/[\x20\t\r\n]/.test(text[p] || 'X')) p++; };
    function str() { const start = p++; let escaped = false;
      while (p < text.length) { const c = text[p++]; if (!escaped && c === '"') return JSON.parse(text.slice(start, p)); if (!escaped && c === '\\') escaped = true; else escaped = false; }
      ensure(false, 'JSON字符串未闭合'); }
    function value(depth) {
      ws(); ensure(depth <= 100 && ++tokens <= 60000, 'JSON深度/数量超限');
      if (text[p] === '"') { str(); return; }
      if (text[p] === '{') { p++; ws(); const keys = new Set(); if (text[p] === '}') { p++; return; }
        for (;;) { ws(); ensure(text[p] === '"', 'JSON字段名错误'); const k = str(); ensure(!keys.has(k), 'JSON包含重复字段：' + k); keys.add(k); ws(); ensure(text[p++] === ':', 'JSON缺少冒号'); value(depth + 1); ws(); const c = text[p++]; if (c === '}') return; ensure(c === ',', 'JSON对象分隔符错误'); }
      }
      if (text[p] === '[') { p++; ws(); if (text[p] === ']') { p++; return; }
        for (;;) { value(depth + 1); ws(); const c = text[p++]; if (c === ']') return; ensure(c === ',', 'JSON数组分隔符错误'); }
      }
      const m = text.slice(p).match(/^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/);
      ensure(m, 'JSON值错误');
      if (/^[-0-9]/.test(m[0])) exactJsonInteger(m[0]);
      p += m[0].length;
    }
    value(0); ws(); ensure(p === text.length, 'JSON包含额外尾部'); const root = JSON.parse(text); build(root); return root;
  }
  function readInput(data, format) {
    if (data instanceof Uint8Array && format === 'der') return new Uint8Array(bytes(data));
    if (data instanceof Uint8Array) ensure(data.length <= LIMITS.jsonBytes, '编码文本最多2 MiB，未解码超限材料');
    const text = data instanceof Uint8Array ? decoder.decode(data) : data;
    ensure(typeof text === 'string' && text.length <= LIMITS.jsonBytes, '输入类型错误或超过2 MiB');
    if (format === 'hex') return unhex(text);
    if (format === 'base64') return unbase64(text);
    if (format === 'pem') { const m = text.trim().match(/^-----BEGIN ([A-Z0-9]+(?: [A-Z0-9]+)*)-----\s*([A-Za-z0-9+/=\s]+)\s*-----END \1-----$/);
      ensure(m, '需要单个完整PEM且首尾标签一致'); return unbase64(m[2]); }
    ensure(false, '明确选择DER文件/Hex/Base64/PEM');
  }
  function pem(a) { return `-----BEGIN ASN1-----\n${base64(a).match(/.{1,64}/g).join('\n')}\n-----END ASN1-----\n`; }
  function defaultNode(type) {
    const t = type.toUpperCase();
    if (['SEQUENCE', 'SET', 'SET OF'].includes(t)) return { type, children: [] };
    if (t === 'NULL') return { type };
    if (t === 'CONTEXT') return { type, tag: 0, explicit: true, child: { type: 'NULL' } };
    if (t === 'TAGGED') return { type, class: 'CONTEXT', tag: 0, constructed: false, value: '' };
    if (t === 'BIT STRING') return { type, unused: 0, value: '' };
    return { type, value: t === 'BOOLEAN' ? false : ['INTEGER', 'ENUMERATED'].includes(t) ? '0' : t === 'OID' ? '1.2.156.10197.1.401' : t === 'UTCTIME' ? '260913000000Z' : t === 'GENERALIZEDTIME' ? '20260913000000Z' : t === 'RAW' ? '0500' : '' };
  }
  const templates = {
    example: { type: 'SEQUENCE', children: [{ type: 'INTEGER', value: '1' }, { type: 'OID', value: '1.2.156.10197.1.401' }, { type: 'UTF8String', value: '示例数据' }] },
    algorithmIdentifier: { type: 'SEQUENCE', children: [{ type: 'OID', value: '1.2.840.113549.1.1.1' }, { type: 'NULL' }] },
    extension: { type: 'SEQUENCE', children: [{ type: 'OID', value: '2.5.29.19' }, { type: 'BOOLEAN', value: true }, { type: 'OCTET STRING', value: '3000' }] },
    nameAttribute: { type: 'SEQUENCE', children: [{ type: 'OID', value: '2.5.4.3' }, { type: 'UTF8String', value: '示例名称' }] },
    rdn: { type: 'SET OF', children: [{ type: 'SEQUENCE', children: [{ type: 'OID', value: '2.5.4.3' }, { type: 'UTF8String', value: '示例名称' }] }] },
    signature: { type: 'SEQUENCE', children: [{ type: 'INTEGER', name: 'r（结构示例，非真实签名）', value: '1' }, { type: 'INTEGER', name: 's', value: '2' }] }
  };
  function freeze(n) { if (n && typeof n === 'object') { Object.values(n).forEach(freeze); Object.freeze(n); } }
  freeze(templates);
  scope.WorkspaceAsn1Builder = Object.freeze({ build, inspect, fromDer, parseJson, parseIntegerField, readInput, pem, hex, unhex, base64, unbase64, defaultNode, templates, TYPES, LIMITS });
})(globalThis);
