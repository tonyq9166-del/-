'use strict';
importScripts('../workspace-packet-core.js?v=20261025-research-fixes1','../workspace-protocol-evidence.js?v=20261001-protocol-offset1','../workspace-certificate-conversion-core.js?v=20261026-p7-material1','../workspace-har-json.js?v=20261106-body-adapt1','../workspace-signature-compat.js?v=20260924-signature-compat1','../workspace-usb-capture-core.js?v=20261106-login-transport1','../workspace-login-correlation.js?v=20261106-login-transport1','../workspace-capture-reader.js?v=20261026-capture-material1','../workspace-capture-blocks.js?v=20261106-login-transport1','../workspace-har-reader.js?v=20260919-flow-evidence1','../workspace-digest-core.js?v=20261024-software1');
// A worker has no Window. The existing Forge UMD uses window as its export
// target, not as WorkerGlobalScope; do not alias window to self/postMessage.
function ensureForge() {
  if (self.forge?.md) return;
  const hadWindow = Object.hasOwn(globalThis, 'window'), previous = globalThis.window, host = {};
  try {
    globalThis.window = host;
    importScripts('../vendor/forge.min.js?v=1.4.0-pss-zero1');
    if (!host.forge?.md) throw Error('摘要兼容库未正确导出');
    self.forge = host.forge;
  } finally {
    if (hadWindow) globalThis.window = previous;
    else delete globalThis.window;
  }
}
let used = false;
self.onmessage = async e => {
  if (used) return;
  const {id, sources, deriveDigests = true} = e.data || {};
  if (typeof id !== 'string' || !id.length || id.length > 64) return;
  used = true;
  try {
    if (typeof deriveDigests !== 'boolean') throw Error('摘要关联选项必须为布尔值');
    if (deriveDigests && !self.crypto?.subtle) ensureForge();
    const report = await WorkspaceLoginCorrelation.correlate(sources, {
      digest: deriveDigests ? async (hash, bytes) => {
        if (hash !== 'SM3' && self.crypto?.subtle) return new Uint8Array(await crypto.subtle.digest(hash, bytes));
        if (!self.WorkspaceDigestCore) throw Error('摘要模块未加载');
        return WorkspaceDigestCore.createHasher(hash).update(bytes).digest();
      } : undefined,
      progress: message => self.postMessage({id, progress: message})
    });
    self.postMessage({id, report});
  } catch (error) {
    self.postMessage({id, error: error?.message || '关联分析失败'});
  }
};
