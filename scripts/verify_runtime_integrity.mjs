// Guard behavior tests with a synthetic DOM/engine transport, not algorithm or deployed-server acceptance.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export async function verifyRuntimeIntegrity(repoRoot = resolve('.')) {
  const source = await readFile(resolve(repoRoot, 'prototype/offline-crypto-tool/release-integrity.js'), 'utf8');
  const zucAuthenticated = Object.freeze({ contract: 'zuc-128-gxm-mur-byte-aligned-v1', gxm: true, mur: true, byteAlignedOnly: true, tamperRejection: true, keyBytes: 16, hashKeyBytes: 16, ivBytes: 16, tagSizesBytes: [8,9,10,11,12,13,14,15,16] });
  const valid = { engine: 'gmsm', version: 'v0.43.0', zuc: true, sm9: true, zucAuthenticated };
  let groups = 0;
  function create({ hostname, protocol = 'http:', bridge = false, result = valid, failure = null, automation = false }) {
    const calls = []; const certificate = async () => 'test-certificate-path';
    const context = vm.createContext({ window: { location: { hostname, protocol, search: automation ? '?automated-regression=1' : '' }, ...(bridge ? { chrome: { webview: { postMessage() {} } } } : {}) }, navigator: { webdriver: automation }, document: { getElementById: id => id === 'release-integrity-style' ? {} : null, querySelector: () => null, addEventListener() {} }, queueMicrotask, console, computeCertificateResult: certificate, nativeCryptoEngineRequest: async payload => { calls.push(payload.command); if (payload.command === 'selfTest') { if (failure) throw new Error(failure); return result; } return { transportReached: true }; } });
    vm.runInContext(source, context, { filename: 'release-integrity.js', timeout: 5000 }); return { context, calls, certificate };
  }
  for (const hostname of ['127.0.0.1','localhost','192.0.2.10','toolbox.example','[::1]']) { const {context,calls}=create({hostname}); const results=await Promise.all(['zucCrypt','sm9Sign','mlkemGenerate'].map(command=>context.nativeCryptoEngineRequest({command}))); assert.ok(results.every(item=>item.transportReached)); assert.equal(calls.filter(command=>command==='selfTest').length,1); assert.equal(calls[0],'selfTest'); assert.equal(context.window.CRYPTO_NATIVE_ENGINE_STATE.status,'ready'); groups++; }
  for (const options of [{hostname:'toolbox.example',protocol:'https:'},{hostname:'offline-crypto-tool.local',protocol:'https:',bridge:true}]) { const {context,certificate}=create(options); assert.equal((await context.nativeCryptoEngineRequest({command:'zucCrypt'})).transportReached,true); assert.equal(context.computeCertificateResult,certificate); assert.equal(await context.computeCertificateResult('cert-issue','issue'),'test-certificate-path'); assert.match(context.window.CRYPTO_RELEASE_CAPABILITY_STATUS['cert-issue'].message,/临时 CA/); groups++; }
  for (const options of [{hostname:'',protocol:'file:'},{hostname:'offline-crypto-tool.local',protocol:'https:'},{hostname:'toolbox.example',protocol:'ftp:'}]) { const {context,calls}=create(options); await assert.rejects(context.nativeCryptoEngineRequest({command:'zucCrypt'}),/没有可验证/); assert.deepEqual(calls,[]); groups++; }
  const invalidCapabilities = [
    null, {}, { ...valid, engine:'other' }, { ...valid, version:'v0.42.0' }, { ...valid, zuc:false }, { ...valid, sm9:'true' },
    { ...valid, zucAuthenticated: undefined }, { ...valid, zucAuthenticated: { ...zucAuthenticated, contract:'old' } }, { ...valid, zucAuthenticated: { ...zucAuthenticated, gxm:false } }, { ...valid, zucAuthenticated: { ...zucAuthenticated, mur:false } }, { ...valid, zucAuthenticated: { ...zucAuthenticated, tamperRejection:false } }, { ...valid, zucAuthenticated: { ...zucAuthenticated, tagSizesBytes:[8,12,16] } },
  ];
  for (const result of invalidCapabilities) { const {context,calls}=create({hostname:'toolbox.example',result,automation:true}); await assert.rejects(context.nativeCryptoEngineRequest({command:'sm9Sign'}),/自检/); await assert.rejects(context.nativeCryptoEngineRequest({command:'sm9Sign'}),/自检/); assert.deepEqual(calls,['selfTest']); assert.equal(context.window.CRYPTO_NATIVE_ENGINE_STATE.status,'failed'); groups++; }
  const {context,calls}=create({hostname:'192.0.2.10',failure:'engine missing'}); await assert.rejects(context.nativeCryptoEngineRequest({command:'pkcs7Sign'}),/engine missing/); assert.deepEqual(calls,['selfTest']); groups++;
  return { passed: groups, boundary: 'Synthetic transport tests; real algorithms and server deployment are tested separately.' };
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) console.log(JSON.stringify(await verifyRuntimeIntegrity(resolve(process.argv[2] || '.')), null, 2));
