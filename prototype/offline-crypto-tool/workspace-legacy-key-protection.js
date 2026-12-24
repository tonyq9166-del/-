/* Compatibility encodings: RFC7292 Appendix B, PKCS#5 PBES1 and
 * OpenSSL traditional PEM EVP_BytesToKey. No format is inferred from suffixes.
 */
(function(scope){
'use strict';
const C=scope.WorkspaceCertificateConversion,B=scope.WorkspaceKeyDer;
const check=(v,m)=>{if(!v)throw Error(m);},enc=new TextEncoder();
const cat=(...xs)=>{const n=xs.reduce((n,x)=>n+x.length,0);check(n<=32*1048576,'派生/容器材料超过32 MiB。');const a=new Uint8Array(n);let p=0;for(const x of xs){a.set(x,p);p+=x.length;}return a;};
const profiles=Object.freeze({
 '1.2.840.113549.1.12.1.3':['pkcs12','SHA-1','3DES',24,0],
 '1.2.840.113549.1.12.1.4':['pkcs12','SHA-1','3DES',16,0],
 '1.2.840.113549.1.12.1.5':['pkcs12','SHA-1','RC2',16,128],
 '1.2.840.113549.1.12.1.6':['pkcs12','SHA-1','RC2',5,40],
 '1.2.840.113549.1.5.3':['pbkdf1','MD5','DES',8,0],
 '1.2.840.113549.1.5.6':['pbkdf1','MD5','RC2',8,64],
 '1.2.840.113549.1.5.10':['pbkdf1','SHA-1','DES',8,0],
 '1.2.840.113549.1.5.11':['pbkdf1','SHA-1','RC2',8,64]
});
const pemCiphers=Object.freeze({'AES-128-CBC':['AES',16,16],'AES-192-CBC':['AES',24,16],'AES-256-CBC':['AES',32,16],'DES-EDE3-CBC':['3DES',24,8],'DES-CBC':['DES',8,8]});
function runtime(base={}){
 const binary=a=>{let s='';for(let i=0;i<a.length;i+=16384)s+=String.fromCharCode(...a.subarray(i,i+16384));return s;},bytes=s=>Uint8Array.from(s,c=>c.charCodeAt(0));
 return {...base,random:base.random||(n=>scope.crypto.getRandomValues(new Uint8Array(n))),
  async digest(hash,a){if(base.digest)return base.digest(hash,a);if(hash!=='MD5'&&scope.crypto?.subtle&&!scope.cryptoCompatibility?.active)return new Uint8Array(await scope.crypto.subtle.digest(hash,a));const f=scope.forge?.md?.[hash.toLowerCase().replace('-','')];check(f,'缺少'+hash+'兼容实现。');const h=f.create();h.update(binary(a));return bytes(h.digest().getBytes());},
  async cipher(data,key,iv,name,encrypt,bits=0){if(base.legacyCipher)return base.legacyCipher(data,key,iv,name,encrypt,bits);if(name==='AES'&&base.aesCbc)return base.aesCbc(data,key,iv,encrypt);let k=key;if(name==='3DES'&&key.length===16)k=cat(key,key.subarray(0,8));const f=scope.forge;check(f,'旧式加密兼容模块未加载。');let c;if(name==='RC2'){check(f.rc2,'缺少RC2实现。');c=encrypt?f.rc2.createEncryptionCipher(binary(k),bits):f.rc2.createDecryptionCipher(binary(k),bits);c.start(binary(iv));}else{const nameInForge={AES:'AES-CBC','3DES':'3DES-CBC',DES:'DES-CBC'}[name];check(nameInForge,'加密算法未支持。');c=encrypt?f.cipher.createCipher(nameInForge,binary(k)):f.cipher.createDecipher(nameInForge,binary(k));c.start({iv:binary(iv)});}c.update(f.util.createBuffer(binary(data)));check(C.finishCbc(c,encrypt,data.length,name==='AES'?16:8),'口令错误或兼容加密填充错误。');return bytes(c.output.getBytes());}
 };
}
function active(options){if(options.cancelled?.()){const e=Error('兼容转换已取消。');e.name='AbortError';throw e;}}
function password(p,bmp=false){check(typeof p==='string'&&p.length<=1024,'口令长度或类型错误。');
 for(let i=0;i<p.length;i++){const x=p.charCodeAt(i);if(x>=0xd800&&x<=0xdbff){const y=p.charCodeAt(++i);check(y>=0xdc00&&y<=0xdfff,'口令含未配对Unicode代理项，未替换原文。');}else check(x<0xdc00||x>0xdfff,'口令含未配对Unicode代理项，未替换原文。');}
 if(!bmp)return enc.encode(p);const a=new Uint8Array(2*(p.length+1));for(let i=0;i<p.length;i++){a[2*i]=p.charCodeAt(i)>>8;a[2*i+1]=p.charCodeAt(i)&255;}return a;}
function exact(value,length,label){check(value instanceof Uint8Array&&value.length===length,label+'返回类型或长度错误。');return new Uint8Array(value);}
function material(value,label){check(value instanceof Uint8Array&&value.length<=32*1048576,label+'必须为预算内的字节数组。');return new Uint8Array(value);}
async function checkedDigest(b,hash,data,options={}){active(options);const out=await b.digest(hash,data);active(options);return exact(out,hash==='SHA-1'?20:16,hash+'摘要');}
async function checkedCipher(b,data,key,iv,name,encrypt,bits,options){
 active(options);const size=name==='AES'?16:8,out=await b.cipher(data,key,iv,name,encrypt,bits);active(options);
 check(out instanceof Uint8Array&&(encrypt?out.length===(Math.floor(data.length/size)+1)*size:data.length-out.length>=1&&data.length-out.length<=size),'CBC返回类型或PKCS#7长度错误。');return new Uint8Array(out);
}
async function pkcs12Kdf(pass,salt,rounds,id,length,b,options={}){
 check(Number.isSafeInteger(rounds)&&rounds>=1&&rounds<=1000000&&[1,2,3].includes(id)&&Number.isSafeInteger(length)&&length>=1&&length<=64&&salt instanceof Uint8Array&&salt.length<=64,'PKCS#12派生参数错误或超限。');
 const encoded=password(pass,true),p=options.bcEmptyPassword===true&&pass===''?new Uint8Array():encoded,repeat=a=>{const r=new Uint8Array(64*Math.ceil(a.length/64));for(let i=0;i<r.length;i++)r[i]=a[i%a.length];return r;};const D=new Uint8Array(64).fill(id),I=cat(repeat(salt),repeat(p)),result=new Uint8Array(length);encoded.fill(0);p.fill(0);
 try{for(let out=0;out<length;out+=20){active(options);let a=await checkedDigest(b,'SHA-1',cat(D,I),options);for(let i=1;i<rounds;i++){if(i%256===0){active(options);await new Promise(r=>setTimeout(r,0));}a=await checkedDigest(b,'SHA-1',a,options);}result.set(a.subarray(0,Math.min(20,length-out)),out);const repeatA=repeat(a);for(let offset=0;offset<I.length;offset+=64){let carry=1;for(let j=63;j>=0;j--){const n=I[offset+j]+repeatA[j]+carry;I[offset+j]=n&255;carry=n>>>8;}}a.fill(0);}active(options);return result;}finally{I.fill(0);}
}
function algorithm(n){
 check(n?.tag===48&&n.children.length===2,'旧式保护AlgorithmIdentifier错误。');
 const oid=C.oidValue(n.children[0]);
 check(n.children[1].tag===48&&n.children[1].children.length===2,'旧式PBE参数错误。');
 const [salt,it]=n.children[1].children;check(salt.tag===4&&salt.value.length<=64,'PBE盐参数错误。');
 const rounds=C.number(it);check(rounds>=1&&rounds<=1000000,'PBE迭代超限。');
 return {oid,salt:salt.value,rounds};
}
async function decryptOnce(alg,encrypted,pass,backend,options={}){
 active(options);const a=algorithm(alg);a.salt=new Uint8Array(a.salt);encrypted=material(encrypted,'旧式PBE密文');const spec=profiles[a.oid];check(spec,'未支持的旧式PBE算法：'+a.oid);const b=runtime(backend),[kdf,hash,name,length,bits]=spec;let key,iv;
 try{if(kdf==='pkcs12'){key=await pkcs12Kdf(pass,a.salt,a.rounds,1,length,b,options);iv=await pkcs12Kdf(pass,a.salt,a.rounds,2,8,b,options);}else{check(a.salt.length===8,'PBES1盐须8字节。');let d=cat(password(pass),a.salt);for(let i=0;i<a.rounds;i++){if(i%256===0){active(options);await new Promise(r=>setTimeout(r,0));}d=await checkedDigest(b,hash,d,options);}key=new Uint8Array(d.subarray(0,8));iv=new Uint8Array(d.subarray(8,16));d.fill(0);}check(encrypted.length>0&&encrypted.length%8===0,'旧式PBE密文须按8字节对齐。');active(options);return await checkedCipher(b,encrypted,key,iv,name,false,bits,options);}finally{key?.fill(0);iv?.fill(0);}
}
// Empty PKCS#12 passwords have two deployed encodings. A context validator
// selects the actual plaintext, not merely the first successful CBC padding.
async function decrypt(alg,encrypted,pass,backend,options={}){
 active(options);const a=algorithm(alg),spec=profiles[a.oid];
 const modes=spec?.[0]==='pkcs12'&&pass===''&&!Object.hasOwn(options,'bcEmptyPassword')?[false,true]:[options.bcEmptyPassword===true];
 const validate=options.validatePlaintext,accepted=[];let firstError;
 try{
  for(const empty of modes){let plain;
   try{
    plain=await decryptOnce(alg,encrypted,pass,backend,{...options,bcEmptyPassword:empty});active(options);
    if(validate)check(await validate(plain),'解密内容不符合本次声明的容器结构。');
    else if(empty&&modes.length>1)check(C.describe(plain).kind==='private-key','历史空口令候选未形成完整PKCS#8，不能仅凭填充选中。');
    accepted.push({plain,empty});plain=null;
    // Preserve existing generic, non-ASN.1 callers: absent a schema validator,
    // an already successful ordinary-password operation is not reinterpreted.
    if(!validate)break;
   }catch(error){if(error.name==='AbortError')throw error;firstError ||= error;}
   finally{plain?.fill(0);}
  }
  check(accepted.length,firstError?.message||'旧式PBE解密失败。');
  const chosen=accepted[0];
  for(const item of accepted.slice(1))check(C.hex(item.plain)===C.hex(chosen.plain),'空口令存在不同有效明文候选，需要明确编码；未猜测成功结果。');
  active(options);
  if(chosen.empty)options.onCompatibility?.('旧式PBE空口令采用零长度历史编码；解密内容已按本次结构核对');
  const result=new Uint8Array(chosen.plain);return result;
 }finally{accepted.forEach(x=>x.plain.fill(0));}
}

async function seal(der,pass,oid='1.2.840.113549.1.12.1.3',rounds=10000,backend,options={}){
 active(options);der=material(der,'旧式PBE原文');check(Object.hasOwn(profiles,oid)&&profiles[oid][0]==='pkcs12','旧式输出只支持明确的PKCS#12-PBE配置。');check(Number.isSafeInteger(rounds)&&rounds>=1&&rounds<=1000000,'PBE迭代超限。');const b=runtime(backend),spec=profiles[oid],salt=exact(b.random(16),16,'随机盐');let key,iv;
 try{key=await pkcs12Kdf(pass,salt,rounds,1,spec[3],b,options);iv=await pkcs12Kdf(pass,salt,rounds,2,8,b,options);const data=await checkedCipher(b,der,key,iv,spec[2],true,spec[4],options);return B.build({type:'SEQUENCE',children:[{type:'SEQUENCE',children:[{type:'OID',value:oid},{type:'SEQUENCE',children:[{type:'OCTET STRING',value:C.hex(salt)},{type:'INTEGER',value:String(rounds)}]}]},{type:'OCTET STRING',value:C.hex(data)}]});}finally{key?.fill(0);iv?.fill(0);}
}
async function evp(pass,salt,length,b,options={}){const p=password(pass),out=new Uint8Array(Math.ceil(length/16)*16);let old=new Uint8Array();try{for(let at=0;at<length;at+=16){old=await checkedDigest(b,'MD5',cat(old,p,salt),options);out.set(old,at);}return new Uint8Array(out.subarray(0,length));}finally{p.fill(0);out.fill(0);}}
function looksEncryptedPem(text){return typeof text==='string'&&/-----BEGIN [A-Z0-9 .#/_+-]+-----[\s\S]*?Proc-Type\s*:\s*4\s*,\s*ENCRYPTED/mi.test(text);}
function parseEncryptedPem(text){
 check(typeof text==='string'&&text.length<=131072,'传统PEM文本超限。');
 const re=/-----BEGIN ([A-Z0-9][A-Z0-9 .#/_+-]*?)-----([\s\S]*?)-----END ([A-Z0-9][A-Z0-9 .#/_+-]*?)-----/gi;
 const matches=[...text.matchAll(re)],markers=[...text.matchAll(/-----\s*(?:BEGIN|END)\b/gi)];
 check(matches.length===1&&markers.length===2,'需要一个完整传统加密PEM对象，未忽略其他或未闭合对象。');
 const m=matches[0],lines=m[2].split(/\r\n|\r|\n/),headers=new Map(),payload=[];let body=false;
 for(const line of lines){
  if(!body){
   const h=line.match(/^[ \t]*([A-Za-z][A-Za-z0-9-]*)\s*:\s*(.*?)\s*$/);
   if(h){const name=h[1].toLowerCase(),value=h[2];check(!headers.has(name)||headers.get(name)===value,'传统PEM头存在冲突重复字段。');headers.set(name,value);continue;}
   if(!line.trim())continue;body=true;
  }
  payload.push(line);
 }
 check(/^4\s*,\s*ENCRYPTED$/i.test(headers.get('proc-type')||''),'缺少明确的Proc-Type:4,ENCRYPTED。');
 const dek=(headers.get('dek-info')||'').match(/^([^,]+),(.+)$/);check(dek,'缺少明确的DEK-Info算法和IV。');
 const cipher=dek[1].trim().toUpperCase(),spec=pemCiphers[cipher];check(spec,'传统PEM加密配置未支持：'+cipher);
 const iv=C.unhex(dek[2]),data=C.unbase64(payload.join('\n'));
 check(iv.length===spec[2]&&data.length>0&&data.length%spec[2]===0,'传统PEM IV/密文长度错误。');
 return {label:m[1],endLabel:m[3],cipher,spec,iv,data,sourceText:text,headers:Object.fromEntries(headers)};
}
async function openPem(text,pass,backend,options={}){
 active(options);const m=parseEncryptedPem(text),b=runtime(backend),key=await evp(pass,m.iv.subarray(0,8),m.spec[1],b,options);let plain;
 try{
  active(options);plain=await checkedCipher(b,m.data,key,m.iv,m.spec[0],false,0,options);
  const d=C.describe(plain);check(['rsa-private-key','ec-private-key','private-key'].includes(d.kind),'传统PEM解密后不是可识别的完整私钥。');
  // Labels and annotations are evidence, never a substitute for the actual key.
  options.onCompatibility?.('按实际解密私钥读取；原PEM标签、头字段和说明保留在来源记录');
  return C.toPkcs8(plain);
 }finally{plain?.fill(0);key.fill(0);}
}

async function sealPem(der,pass,cipher='AES-256-CBC',backend,options={}){active(options);const spec=pemCiphers[cipher];check(spec,'传统PEM输出配置未支持。');const b=runtime(backend),p8=C.toPkcs8(der),raw=await scope.WorkspacePrivateKeyProtection?.traditional?.(p8,b)??await scope.WorkspaceStandardKeyFormats.exportTraditional(p8);const d=C.describe(raw);check(['rsa-private-key','ec-private-key'].includes(d.kind),'传统PEM只支持RSA/EC。');const iv=exact(b.random(spec[2]),spec[2],'随机IV'),key=await evp(pass,iv.subarray(0,8),spec[1],b,options);try{active(options);const data=await checkedCipher(b,raw,key,iv,spec[0],true,0,options);return `-----BEGIN ${d.label}-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: ${cipher},${C.hex(iv).toUpperCase()}\n\n${C.base64(data).match(/.{1,64}/g).join('\n')}\n-----END ${d.label}-----\n`;}finally{p8.fill(0);raw.fill(0);key.fill(0);}}
scope.WorkspaceLegacyKeyProtection=Object.freeze({profiles,runtime,pkcs12Kdf,decrypt,seal,openPem,sealPem,looksEncryptedPem,parseEncryptedPem});
})(globalThis);
