'use strict';
importScripts(
  '../workspace-certificate-conversion-core.js?v=20261026-p7-material1',
  '../workspace-standard-key-formats.js?v=20260925-deep-combinations1',
  '../workspace-key-der.js?v=20260925-runtime-repair1',
  '../workspace-digest-core.js?v=20261024-software1',
  '../workspace-sm4-block-core.js?v=20260925-runtime-repair1',
  '../workspace-private-key-protection.js?v=20261024-remaining1',
  '../workspace-legacy-key-protection.js?v=20261003-correctness1',
  '../workspace-pfx.js?v=20261024-remaining1',
  '../workspace-pfx-jobs.js?v=20260925-deep-combinations1'
);
if(typeof globalThis.WorkspacePrivateKeyProtection?.decryptProtected!=='function'||
   typeof globalThis.WorkspaceSm4BlockCore?.ecb!=='function'||
   typeof globalThis.WorkspaceDigestCore?.createHasher!=='function')throw Error('PFX共享保护依赖未完整加载。');

// WebCrypto does not supply RC2/3DES/MD5. Load the existing vendored library
// even in secure contexts, without aliasing Window's API to WorkerGlobalScope.
function ensureLegacyBackend() {
  if (!self.forge?.md || !self.forge?.rc2) {
    const hadWindow = Object.hasOwn(globalThis, 'window'), previous = globalThis.window;
    const host = {};
    try {
      globalThis.window = host;
      importScripts('../vendor/forge.min.js?v=1.4.0-pss-zero1');
      const forge = host.forge || self.forge;
      if (!forge?.md || !forge?.rc2 || !forge?.cipher) throw Error('PFX兼容算法依赖加载失败。');
      self.forge = forge;
    } finally {
      if (hadWindow) globalThis.window = previous;
      else delete globalThis.window;
    }
  }
  const base = WorkspacePfx.backend(), legacy = WorkspaceLegacyKeyProtection.runtime();
  return { ...base, digest: (hash, data) => hash === 'MD5' ? legacy.digest(hash, data) : base.digest(hash, data) };
}
let started = false;
self.onmessage = async event => {
  if (started) return;
  const { id, request } = event.data || {};
  if (typeof id !== 'string' || id.length > 40) return;
  started = true;
  let report;
  try {
    const backend = ensureLegacyBackend();
    report = await WorkspacePfxJobs.execute(request, { backend, progress: message => self.postMessage({ id, progress: message }) });
    self.postMessage({ id, report });
  } catch (error) {
    self.postMessage({ id, error: error?.message || 'PFX处理失败。' });
  } finally {
    if (report) { WorkspacePfxJobs.wipe(report.files); report.archive.fill(0); }
  }
};
