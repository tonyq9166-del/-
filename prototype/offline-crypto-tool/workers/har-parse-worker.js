/* Full JSON preparation, not a metadata-only substitute for HAR analysis. */
'use strict';
importScripts('../workspace-har-json.js?v=20261106-body-adapt1');
self.addEventListener('message', async event => {
  const { id, type, task, payload } = event.data || {};
  if (type !== 'run' || task !== 'parseHar' || !id) return;
  const progress = stage => self.postMessage({ id, type: 'progress', progress: 0, detail: { stage } });
  try {
    if (Array.isArray(payload?.entries)) {
      self.postMessage({ id, type: 'result', result: { data: { log: { entries: payload.entries } } } });
      return;
    }
    progress('read');
    if(!payload?.blob||!Number.isSafeInteger(payload.blob.size)||payload.blob.size>WorkspaceHarJson.MAX_BYTES||typeof payload.blob.arrayBuffer!=='function')throw Object.assign(Error('HAR文件超过128 MiB或材料类型错误。'),{code:'HAR_FILE_LIMIT'});
    const bytes = new Uint8Array(await payload.blob.arrayBuffer());
    if(bytes.byteLength!==payload.blob.size)throw Object.assign(Error('HAR读取字节数与原文件大小不一致。'),{code:'HAR_READ_ERROR'});
    progress('decode');
    // Accept UTF-8 and BOM-marked UTF-16 without replacing malformed bytes.
    const encoding = bytes[0] === 255 && bytes[1] === 254 ? 'utf-16le'
      : bytes[0] === 254 && bytes[1] === 255 ? 'utf-16be' : 'utf-8';
    let text;
    try { text = new TextDecoder(encoding, { fatal: true }).decode(bytes).replace(/^\uFEFF/, ''); }
    catch (error) {
      // SQLite/Yakit may contain arbitrary binary bytes. Keep its existing
      // foreground fallback with the untouched source, but never emit a HAR
      // whose request or signing material was changed to replacement text.
      self.postMessage({ id, type: 'result', result: { notJson: true,
        parseError: `HAR文本编码无效（${encoding}），未替换错误字节：${error.message}` } });
      return;
    }
    progress('parse-json');
    let data;
    try { data = WorkspaceHarJson.parse(text,{sourceByteLength:bytes.length}); }
    catch (error) {
      if(error.code!=='HAR_JSON_INVALID')throw error;
      // The foreground still tries its existing Yakit/SQLite importer, using
      // original bytes. Do not misreport every non-JSON file as malformed HAR.
      self.postMessage({ id, type: 'result', result: { notJson: true, parseError: error.message } });
      return;
    }
    self.postMessage({ id, type: 'result', result: { data } });
  } catch (error) {
    self.postMessage({ id, type: 'error', error: { message: error.message || String(error),
      code: error.code || 'HAR_READ_ERROR', stack: error.stack || '' } });
  }
});
