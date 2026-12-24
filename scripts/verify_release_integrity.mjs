// Source, Web, desktop resources and native engine guard contracts.
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { Script } from 'node:vm';
import { join, resolve } from 'node:path';
import { verifyRuntimeIntegrity } from './verify_runtime_integrity.mjs';
const repoRoot=resolve(process.argv[2] || '.');
const dir=join(repoRoot,'prototype/offline-crypto-tool');
const requireText=(t,n,l)=>assert.ok(t.includes(n),l);
const forbidText=(t,n,l)=>assert.ok(!t.includes(n),l);
const paths={index:'index.html',app:'app.js',pkcs10:'standard-pkcs10.js',releaseIntegrity:'release-integrity.js'};
const files=Object.fromEntries(await Promise.all(Object.entries(paths).map(async ([k,v])=>[k,await readFile(join(dir,v),'utf8')])));
forbidText(files.index,'cert-issue-ca-config.js','normal application fixed test CA reference');forbidText(files.index,'capability-hardening.js','legacy hardening loader');forbidText(files.index,'capability-enforcement.js','legacy enforcement loader');
const appIndex=files.index.lastIndexOf('app.js'),csrIndex=files.index.lastIndexOf('standard-pkcs10.js'),integrityIndex=files.index.lastIndexOf('release-integrity.js');assert.ok(appIndex>=0&&csrIndex>appIndex&&integrityIndex>csrIndex,'script order must be app.js -> standard-pkcs10.js -> release-integrity.js');
for(const n of ['StandardPkcs10','RSASSA-PKCS1-v1_5','CERTIFICATE REQUEST','PRIVATE KEY','certificationRequestInfo'])requireText(files.pkcs10,n,`PKCS#10 implementation ${n}`);
for(const n of ['CRYPTO_NATIVE_ENGINE_STATE','ensureNativeEngineReady','payload.command !== "selfTest"','data.engine === "gmsm"','data.version === "v0.43.0"','data.zuc === true','data.sm9 === true','zuc-128-gxm-mur-byte-aligned-v1','validZucAuthenticatedCapability','tamperRejection','tagSizesBytes','tls13CaptureDeleteLast','ECDSA 本身不是加密算法','固定测试 CA 已从正式包移除'])requireText(files.releaseIntegrity,n,`runtime integrity ${n}`);
forbidText(files.releaseIntegrity,'navigator.webdriver','webdriver capability bypass');forbidText(files.releaseIntegrity,'automated-regression','query-string capability bypass');
const seen=new Set();
for(const [,name] of files.index.matchAll(/(?:src|href)="\.\/([^"?#]+)/g)) {
  assert.ok(!name.split('/').includes('..'));
  assert.ok((await readFile(join(dir,name))).length>0,name);
  if(name.endsWith('.js')){assert.ok(!seen.has(name),'duplicate '+name);seen.add(name);}
}
for(const path of await readdir(dir,{recursive:true})) {
  assert.ok(!/(?:^|[\\/])(?:cert-issue-ca-config|capability-hardening|capability-enforcement)\.js$/i.test(path),path);
  if(path.endsWith('.js')&&!path.startsWith('vendor'))new Script(await readFile(join(dir,path),'utf8'),{filename:path});
}
for(const name of ['assets/logo.svg','assets/logo.ico','assets/logo.png'])assert.ok((await readFile(join(dir,name))).length>0);
const ocr=JSON.parse(await readFile(join(dir,'vendor/code-ocr/manifest.json'),'utf8'));
const assets=[
 ['forge.min.js','6f9fcfc82eb2b68383da338753a032ab2e223372a437219ce08b323e1c4a5d40'],
 ['argon2.umd.min.js','dcec617a2e1b700fa132d1583a186cb70611113395e869f2dd6cc82b415d3094'],
 ...ocr.files.map(f=>['code-ocr/'+f.name,f.sha256])
];
for (const [name,hash] of assets)assert.equal(createHash('sha256').update(await readFile(join(dir,'vendor',name))).digest('hex'),hash,name);
console.log({entryScripts:seen.size,dependencies:assets.length,guard:await verifyRuntimeIntegrity(repoRoot)});
