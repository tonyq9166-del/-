// Reproducible third-party asset import. No npm lifecycle scripts are executed.
import {createHash} from 'node:crypto';
import {mkdir,readFile,writeFile,copyFile} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
const root=fileURLToPath(new URL('../',import.meta.url));
const cache=path.join(root,'.tmp/code-ocr-vendor'),dest=path.join(root,'prototype/offline-crypto-tool/vendor/code-ocr');
const packages=[
 {name:'tesseract.js',version:'6.0.1',archive:'tesseract.js-6.0.1.tgz',integrity:'sha512-/sPvMvrCtgxnNRCjbTYbr7BRu0yfWDsMZQ2a/T5aN/L1t8wUQN6tTWv6p6FwzpoEBA0jrN2UD2SX4QQFRdoDbA==',files:{'dist/worker.min.js':'worker.min.js','dist/worker.min.js.LICENSE.txt':'worker.min.js.LICENSE.txt','LICENSE.md':'tesseract-LICENSE.md'}},
 {name:'tesseract.js-core',version:'6.0.0',archive:'tesseract.js-core-6.0.0.tgz',integrity:'sha512-1Qncm/9oKM7xgrQXZXNB+NRh19qiXGhxlrR8EwFbK5SaUbPZnS5OMtP/ghtqfd23hsr1ZvZbZjeuAGcMxd/ooA==',files:Object.fromEntries(['tesseract-core.wasm.js','tesseract-core-simd.wasm.js','tesseract-core-lstm.wasm.js','tesseract-core-simd-lstm.wasm.js','LICENSE'].map(n=>[n,n==='LICENSE'?'core-LICENSE':n]))},
 {name:'@tesseract.js-data/eng',version:'1.0.0',archive:'tesseract.js-data-eng-1.0.0.tgz',integrity:'sha512-mbTumm6KQPUHyzTPQaF3ObXYnx0SqqfV2nabqFVQBwD6Kl7PhGSLSzOlfFTWy0P3BjghaSKA2W9GB19Jk+ZcTg==',files:{'4.0.0_best_int/eng.traineddata.gz':'eng.traineddata.gz','package.json':'eng-package.json'}},
 {name:'@tesseract.js-data/chi_sim',version:'1.0.0',archive:'tesseract.js-data-chi_sim-1.0.0.tgz',integrity:'sha512-iuErURkPbECDUazgsLn/r3c+tU2y5o5S/w14d0A/YiagfsjYyZKgTo75RUpsGJ311qtu0dIX4hqnXAAjmqf2CA==',files:{'4.0.0_best_int/chi_sim.traineddata.gz':'chi_sim.traineddata.gz','package.json':'chi_sim-package.json'}},
];
await mkdir(cache,{recursive:true});await mkdir(dest,{recursive:true});const files=[];
for(const pkg of packages){
 const leaf=pkg.name.split('/').at(-1),url=`https://registry.npmjs.org/${pkg.name}/-/${leaf}-${pkg.version}.tgz`,archive=path.join(cache,pkg.archive);
 let bytes;try{bytes=await readFile(archive);}catch(e){if(e.code!=='ENOENT')throw e;const response=await fetch(url);if(!response.ok)throw Error('Download failed: '+url);bytes=Buffer.from(await response.arrayBuffer());await writeFile(archive,bytes);}
 if('sha512-'+createHash('sha512').update(bytes).digest('base64')!==pkg.integrity)throw Error('Package integrity mismatch: '+pkg.name);
 const unpack=path.join(cache,pkg.name.replaceAll('/','-'));await mkdir(unpack,{recursive:true});
 const args=['-xzf',archive,'-C',unpack,...Object.keys(pkg.files).map(f=>'package/'+f)];
 const extraction=spawnSync('tar',args,{encoding:'utf8'});if(extraction.status!==0)throw Error(extraction.stderr||'tar extraction failed');
 for(const [source,name]of Object.entries(pkg.files)){const from=path.join(unpack,'package',source),data=await readFile(from);await copyFile(from,path.join(dest,name));files.push({name,bytes:data.length,sha256:createHash('sha256').update(data).digest('hex'),package:pkg.name,version:pkg.version,source});}
}
await writeFile(path.join(dest,'manifest.json'),JSON.stringify({packages:packages.map(({name,version,integrity})=>({name,version,integrity})),files},null,2)+'\n');
console.log(JSON.stringify({files:files.length,bytes:files.reduce((n,f)=>n+f.bytes,0),destination:path.relative(root,dest)}));
