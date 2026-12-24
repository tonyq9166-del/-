"use strict";
importScripts('../vendor/argon2.umd.min.js');
self.onmessage=async event=>{
 const {id,task,payload:p}=event.data||{};let out;
 try{
  if(task!=='ppk-argon2'||!p||!['Argon2d','Argon2i','Argon2id'].includes(p.flavour))throw Error('PPK Argon2任务无效。');
  if(!(p.password instanceof Uint8Array)||p.password.length>4096||!(p.salt instanceof Uint8Array)||p.salt.length<8||p.salt.length>64)throw Error('PPK Argon2输入长度错误。');
  if(!Number.isInteger(p.parallelism)||p.parallelism<1||p.parallelism>16||!Number.isInteger(p.memorySize)||p.memorySize<8*p.parallelism||p.memorySize>262144||!Number.isInteger(p.iterations)||p.iterations<1||p.iterations>100||p.memorySize*p.iterations>1048576)throw Error('PPK Argon2参数超出计算预算。');
  out=await hashwasm[p.flavour.toLowerCase()]({password:p.password,salt:p.salt,parallelism:p.parallelism,memorySize:p.memorySize,iterations:p.iterations,hashLength:80,outputType:'binary'});
  self.postMessage({type:'result',id,result:out},[out.buffer]);
 }catch(error){self.postMessage({type:'error',id,error:{message:error.message}});}
 finally{p?.password?.fill?.(0);if(out?.byteLength)out.fill(0);}
};
