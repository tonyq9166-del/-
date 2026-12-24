/* Streaming HAR envelope validation and exact, on-demand entry ranges.
 * Memory is bounded by the read window and one entry, not total file size.
 */
((scope) => {
  'use strict';
  async function* entries(file, options = {}) {
    const need = (ok, message) => {if (!ok) throw Error(message);};
    need(file && Number.isSafeInteger(file.size) && file.size > 0 && typeof file.slice === 'function', '需要有效的HAR文件');
    const active = () => {if (options.signal?.aborted || options.cancelled?.()) throw new DOMException('HAR读取已取消', 'AbortError');};
    const stack = [], ready = [], utf8 = new TextDecoder('utf-8', {fatal: true});
    let started = false, found = false, count = 0, mode = '', raw = '', tokenStart = 0, keyToken = false, escape = false, unicode = 0;
    let activeKeyBytes = 0;
    const target = path => path.length === 2 && path[0] === 'log' && path[1] === 'entries';
    const error = () => {throw Error('HAR JSON结构或标记无效');};
    function token(type, value, start, end) {
      const parent = stack.at(-1);
      if (type === '}' || type === ']') {
        need(parent && (type === '}' ? parent.kind === '{' && ['keyOrEnd','comma'].includes(parent.state) : parent.kind === '[' && ['valueOrEnd','comma'].includes(parent.state)), 'HAR JSON容器未正确结束');
        stack.pop(); activeKeyBytes -= parent.keyBytes || 0;
        if (parent.entryStart !== undefined) ready.push({start: parent.entryStart, end, index: count++});
        return;
      }
      if (parent?.kind === '{' && ['keyOrEnd','key'].includes(parent.state)) {
        need(type === 'string', 'HAR JSON对象键必须是字符串');
        need(!parent.keys.has(value), `HAR包含重复JSON字段 ${String(value).slice(0,80)}（字节偏移${start}），未选择其中任意一项`);
        const cost = value.length * 2 + 64;
        need(parent.keys.size < 100000 && activeKeyBytes + cost <= 16 * 1048576, 'HAR活动对象键超过内存/数量预算');
        parent.keys.add(value); parent.keyBytes += cost; activeKeyBytes += cost;
        parent.key = value; parent.state = 'colon'; return;
      }
      if (parent?.state === 'colon') {need(type === ':', 'HAR JSON对象缺少冒号'); parent.state = 'value'; return;}
      if (parent?.state === 'comma') {need(type === ',', 'HAR JSON值后缺少逗号'); parent.state = parent.kind === '{' ? 'key' : 'value'; return;}
      if (parent) need(['value','valueOrEnd'].includes(parent.state), 'HAR JSON值位置错误');
      else {need(!started, 'HAR包含多个根值'); started = true;}
      need(['string','primitive','{','['].includes(type), 'HAR JSON值无效');
      const path = parent ? [...parent.path, parent.kind === '{' ? parent.key : parent.index++] : [];
      const entry = parent && target(parent.path);
      if (entry) need(type === '{', 'HAR条目必须是对象');
      if (target(path)) {need(type === '[' && !found, 'HAR log.entries必须为唯一数组'); found = true;}
      if (parent) parent.state = 'comma';
      if (type === '{' || type === '[') {
        need(stack.length < 256, 'HAR JSON嵌套超过256层');
        stack.push({kind: type, state: type === '{' ? 'keyOrEnd' : 'valueOrEnd', path, index: 0, keys: new Set(), keyBytes: 0, ...(entry ? {entryStart: start} : {})});
      }
    }
    function consume(bytes, offset) {
      for (let i = 0; i < bytes.length; i++) {
        const b = bytes[i], at = offset + i;
        if (mode === 'string') {
          if (keyToken) {raw += String.fromCharCode(b); need(raw.length <= 65536, 'HAR对象键过长');}
          if (unicode) {need(/[\da-f]/i.test(String.fromCharCode(b)), 'HAR Unicode转义无效'); unicode--; continue;}
          if (escape) {need([34,92,47,98,102,110,114,116,117].includes(b), 'HAR字符串转义无效'); if (b === 117) unicode = 4; escape = false; continue;}
          if (b === 92) {escape = true; continue;}
          if (b === 34) {
            const key = keyToken ? JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(raw, c => c.charCodeAt(0)))) : null;
            token('string', key, tokenStart, at + 1); mode = ''; raw = ''; continue;
          }
          need(b >= 32, 'HAR字符串包含未转义控制字符'); continue;
        }
        if (mode === 'primitive') {
          if (b > 32 && ![44,93,125].includes(b)) {raw += String.fromCharCode(b); need(raw.length <= 65536, 'HAR数字标记过长'); continue;}
          need(/^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)$/.test(raw), 'HAR JSON标记无效');
          token('primitive', null, tokenStart, at); mode = ''; raw = ''; i--; continue;
        }
        if ([32,9,10,13].includes(b)) continue;
        if (b === 34) {mode = 'string'; tokenStart = at; const p = stack.at(-1); keyToken = p?.kind === '{' && ['key','keyOrEnd'].includes(p.state); raw = keyToken ? '"' : ''; continue;}
        if ([123,125,91,93,44,58].includes(b)) {token(String.fromCharCode(b), null, at, at + 1); continue;}
        if (b === 45 || b >= 48 && b <= 57 || [116,102,110].includes(b)) {mode = 'primitive'; tokenStart = at; raw = String.fromCharCode(b); continue;}
        error();
      }
    }
    const windowBytes = options.windowBytes ?? 1048576;
    need(Number.isSafeInteger(windowBytes) && windowBytes > 0 && windowBytes <= 8 * 1048576, 'HAR读取窗口无效');
    const read = async (start, end) => {
      active(); const buffer = await file.slice(start, end).arrayBuffer(); active();
      let length;
      try { length = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'byteLength').get.call(buffer); }
      catch { throw Error('HAR读取未返回ArrayBuffer'); }
      need(length === end - start, 'HAR文件读取长度不一致，未跳过或补齐字节');
      return new Uint8Array(buffer);
    };
    const prefix = await read(0, Math.min(3, file.size));
    const firstOffset = prefix.length === 3 && prefix[0] === 239 && prefix[1] === 187 && prefix[2] === 191 ? 3 : 0;
    for (let offset = firstOffset; offset < file.size; offset += windowBytes) {
      const bytes = await read(offset, Math.min(file.size, offset + windowBytes));
      utf8.decode(bytes, {stream: true}); consume(bytes, offset);
      for (const range of ready) {
        // Per-entry parsing bound remains explicit; it is not a whole-HAR size bound.
        need(range.end - range.start <= 16 * 1048576, '单个HAR条目超过16MiB，尚需逐字段流式解析');
        const text = new TextDecoder('utf-8',{fatal:true}).decode(await read(range.start, range.end)); active();
        yield {...range, entry: JSON.parse(text)}; active();
      }
      ready.length = 0;
      options.progress?.({offset: Math.min(file.size, offset + bytes.length), total: file.size, entries: count});
    }
    utf8.decode();
    need(!mode && stack.length === 0 && started && found, 'HAR JSON截断或缺少log.entries'); active();
  }
  scope.WorkspaceHarReader = Object.freeze({entries});
})(globalThis);
