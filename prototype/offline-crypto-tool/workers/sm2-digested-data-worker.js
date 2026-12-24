/* One job per worker; the shared heavy-task client terminates it on every outcome. */
'use strict';
importScripts('../workspace-digest-core.js?v=20261024-software1', '../workspace-sm2-digested-data.js?v=20261024-software1');
let started = false;
async function bytes(source, label) {
  if (source instanceof Blob) {
    const expected = source.size, buffer = await source.arrayBuffer();
    let length;
    try { length = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'byteLength').get.call(buffer); }
    catch { throw new TypeError(label + '文件读取没有返回ArrayBuffer'); }
    if (length !== expected) throw new TypeError(label + '文件读取长度与原文件不一致，未使用部分内容');
    return new Uint8Array(buffer);
  }
  if (source instanceof Uint8Array) return source;
  if (source instanceof ArrayBuffer) return new Uint8Array(source);
  throw new TypeError(label + '必须为文件或字节数组');
}
self.addEventListener('message', async event => {
  const { type, id, task, payload } = event.data || {};
  if (started || type !== 'run' || typeof id !== 'string') return;
  started = true;
  try {
    if (!['create', 'verify'].includes(task)) throw new TypeError('不支持的摘要消息操作');
    const input = await bytes(payload?.input, '输入');
    const options = {};
    if(payload.profile!==undefined)options.profile=payload.profile;
    if (task === 'create') {
      if (payload.detached !== undefined) options.detached = payload.detached;
      if (payload.wrapped !== undefined) options.wrapped = payload.wrapped;
    } else if (payload.detachedContent !== undefined) {
      options.detachedContent = await bytes(payload.detachedContent, '外部内容');
    }
    self.postMessage({ type: 'progress', id, progress: 0, detail: { phase: 'digest' } });
    const result = await WorkspaceSm2DigestedData[task](input, options);
    // The UI needs the verdict and digest, not a second copy of all source content.
    if (task === 'verify') delete result.parts;
    const transfers = [result.bytes, result.digest, result.calculated]
      .filter(value => value instanceof Uint8Array).map(value => value.buffer);
    self.postMessage({ type: 'result', id, result }, [...new Set(transfers)]);
  } catch (error) {
    self.postMessage({ type: 'error', id, error: { code: 'DIGESTED_DATA_ERROR', message: error?.message || '摘要消息处理失败' } });
  }
});
