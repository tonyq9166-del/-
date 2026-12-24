/* One isolated worker per KDF. Completion, cancellation and timeout terminate it. */
(() => {
 'use strict';
 async function derive(p){
  p.checkActive?.();
  const run=window.WorkspaceProductivity?.runHeavyWorkerTask;
  if(!run)throw Error('PPK后台计算组件未加载。');
  const controller=new AbortController();let failure;
  const timer=setInterval(()=>{try{p.checkActive?.();}catch(e){failure=e;controller.abort();}},25);
  try{return await run('ppk-argon2-worker.js','ppk-argon2',{password:p.password,salt:p.salt,flavour:p.flavour,memorySize:p.memorySize,iterations:p.iterations,parallelism:p.parallelism},{signal:controller.signal,timeoutMs:120000});}
  catch(error){throw failure||error;}
  finally{clearInterval(timer);}
 }
 window.WorkspacePpkArgon2=Object.freeze({derive});
})();
