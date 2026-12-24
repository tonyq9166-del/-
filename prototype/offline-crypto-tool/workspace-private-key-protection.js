/* Reprotect the same private key; never changes its algorithm or invents a key.
 * PBES2/SMPBES adapters reuse the application's real SM2/SM4 and digest engines.
 */
(function(scope){
  'use strict';
  const C=scope.WorkspaceCertificateConversion,S=scope.WorkspaceStandardKeyFormats,B=scope.WorkspaceKeyDer;
  const enc=new TextEncoder(),dec=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}),MAX=65536;
  const check=(ok,m)=>{if(!ok)throw Error(m);};
  function material(value,label,maximum=MAX){
    check(value instanceof Uint8Array&&value.length<=maximum,label+'必须为预算内的字节数组。');
    return new Uint8Array(value);
  }
  function exact(value,length,label){
    check(value instanceof Uint8Array&&value.length===length,label+'返回类型或长度错误，应为'+length+'字节。');
    return new Uint8Array(value);
  }
  function fullPoint(value,label){const p=exact(value,65,label);check(p[0]===4,label+'须为65字节非压缩公钥。');return p;}
  const O=Object.freeze({pbes2:C.O.pbes2,pbkdf2:C.O.pbkdf2,smpbes:'1.2.156.10197.6.4.1.5.2',smpbkdf:'1.2.156.10197.6.4.1.5.1',sm3:'1.2.156.10197.1.401.2',sm4ecb:'1.2.156.10197.1.104.1',sm4cbc:'1.2.156.10197.1.104.2',sm4gcm:'1.2.156.10197.1.104.8'});
  const hashes=Object.freeze({[C.O.sha1]:'SHA-1','1.2.840.113549.2.8':'SHA-224',[C.O.sha256]:'SHA-256','1.2.840.113549.2.10':'SHA-384','1.2.840.113549.2.11':'SHA-512',[O.sm3]:'SM3'});
  const ciphers=Object.freeze({[C.O.aes128]:['AES',16,'CBC'],[C.O.aes192]:['AES',24,'CBC'],[C.O.aes256]:['AES',32,'CBC'],'2.16.840.1.101.3.4.1.6':['AES',16,'GCM'],'2.16.840.1.101.3.4.1.26':['AES',24,'GCM'],'2.16.840.1.101.3.4.1.46':['AES',32,'GCM'],[O.sm4ecb]:['SM4',16,'ECB'],[O.sm4cbc]:['SM4',16,'CBC'],[O.sm4gcm]:['SM4',16,'GCM']});
  const profiles=Object.freeze({
    'pbes2-aes128-cbc':{outer:O.pbes2,kdf:O.pbkdf2,hash:'SHA-256',cipher:C.O.aes128},
    'pbes2-aes192-cbc':{outer:O.pbes2,kdf:O.pbkdf2,hash:'SHA-256',cipher:C.O.aes192},
    'pbes2-aes256-cbc':{outer:O.pbes2,kdf:O.pbkdf2,hash:'SHA-256',cipher:C.O.aes256},
    'pbes2-aes256-gcm':{outer:O.pbes2,kdf:O.pbkdf2,hash:'SHA-256',cipher:'2.16.840.1.101.3.4.1.46'},
    'pbes2-sm4-cbc':{outer:O.pbes2,kdf:O.pbkdf2,hash:'SM3',cipher:O.sm4cbc},
    'smpbes-sm4-cbc':{outer:O.smpbes,kdf:O.smpbkdf,hash:'SM3',cipher:O.sm4cbc},
    'smpbes-sm4-ecb':{outer:O.smpbes,kdf:O.smpbkdf,hash:'SM3',cipher:O.sm4ecb},
    'smpbes-sm4-gcm':{outer:O.smpbes,kdf:O.smpbkdf,hash:'SM3',cipher:O.sm4gcm}
  });
  function cat(...parts){const n=parts.reduce((n,a)=>n+a.length,0);check(n<=C.MAX+32,'容器计算副本超过16 MiB预算。');const out=new Uint8Array(n);let p=0;for(const a of parts){out.set(a,p);p+=a.length;}return out;}
  function same(a,b){if(a.length!==b.length)return false;let n=0;for(let i=0;i<a.length;i++)n|=a[i]^b[i];return n===0;}
  const raw=a=>({type:'RAW',value:C.hex(a)}),seq=(...children)=>({type:'SEQUENCE',children}),oid=value=>({type:'OID',value}),oct=a=>({type:'OCTET STRING',value:C.hex(a)}),integer=value=>({type:'INTEGER',value:String(value)}),nil={type:'NULL'};
  function oidText(n){return C.oidValue(n);}
  function alg(n){check(n?.tag===48&&(n.children.length===1||n.children.length===2),'AlgorithmIdentifier字段错误。');return {oid:oidText(n.children[0]),param:n.children[1]};}
  const number=n=>C.number(n);
  const pass=s=>{check(typeof s==='string'&&s.length<=1024,'口令须为最多1024个字符，保留空格。');
    for(let i=0;i<s.length;i++){const x=s.charCodeAt(i);if(x>=0xd800&&x<=0xdbff){const y=s.charCodeAt(++i);check(y>=0xdc00&&y<=0xdfff,'口令含未配对Unicode代理项，未替换原文。');}else check(x<0xdc00||x>0xdfff,'口令含未配对Unicode代理项，未替换原文。');}
    return enc.encode(s);};
  function ctl(options={}){let work=0;const active=()=>{if(options.cancelled?.()){const e=Error('私钥转换已取消。');e.name='AbortError';throw e;}};return {active,charge(n){active();work+=n;check(work<=2000000,'本次口令派生超过计算预算。');},async yield(i){if(i%256===0){active();await new Promise(r=>setTimeout(r,0));}}};}
  // FIPS 180-4 SHA-224 (SHA-256 compression, distinct initial state).
  // Available in both the main page and the existing conversion worker.
  const SHA224_K=Uint32Array.from([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
  function sha224Bytes(input){
    check(input instanceof Uint8Array&&input.length<=2*MAX,'SHA-224输入超过私钥派生预算。');
    const a=new Uint8Array(Math.ceil((input.length+9)/64)*64),v=new DataView(a.buffer);
    a.set(input);a[input.length]=128;v.setBigUint64(a.length-8,BigInt(input.length)*8n);
    const h=Uint32Array.of(0xc1059ed8,0x367cd507,0x3070dd17,0xf70e5939,0xffc00b31,0x68581511,0x64f98fa7,0xbefa4fa4),w=new Uint32Array(64);
    const rr=(x,n)=>(x>>>n)|(x<<(32-n));
    for(let off=0;off<a.length;off+=64){
      for(let i=0;i<16;i++)w[i]=v.getUint32(off+4*i);
      for(let i=16;i<64;i++){const x=w[i-15],y=w[i-2];w[i]=(w[i-16]+(rr(x,7)^rr(x,18)^(x>>>3))+w[i-7]+(rr(y,17)^rr(y,19)^(y>>>10)))>>>0;}
      let [a0,b,c,d,e,f,g,h0]=h;
      for(let i=0;i<64;i++){const t1=(h0+(rr(e,6)^rr(e,11)^rr(e,25))+((e&f)^(~e&g))+SHA224_K[i]+w[i])>>>0,t2=((rr(a0,2)^rr(a0,13)^rr(a0,22))+((a0&b)^(a0&c)^(b&c)))>>>0;h0=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a0;a0=(t1+t2)>>>0;}
      [a0,b,c,d,e,f,g,h0].forEach((x,i)=>h[i]=(h[i]+x)>>>0);
    }
    const out=new Uint8Array(28),view=new DataView(out.buffer);for(let i=0;i<7;i++)view.setUint32(4*i,h[i]);a.fill(0);w.fill(0);h.fill(0);return out;
  }
  function runtime(base){
    base=base||scope.WorkspaceConversionRecoveryUi?.primitiveBackend?.();check(base,'原密码运行模块未加载。');
    const binary=a=>{let s='';for(let i=0;i<a.length;i+=16384)s+=String.fromCharCode(...a.subarray(i,i+16384));return s;},bytes=s=>Uint8Array.from(s,c=>c.charCodeAt(0));
    const b={...base,async digest(hash,a){if(hash==='SHA-224')return sha224Bytes(a);if(hash==='SM3'){check(scope.WorkspaceDigestCore,'SM3摘要模块未加载。');return scope.WorkspaceDigestCore.createHasher('SM3').update(a).digest();}if(scope.crypto?.subtle&&!scope.cryptoCompatibility?.active&&hash!=='MD5')return new Uint8Array(await scope.crypto.subtle.digest(hash,a));const factory=scope.forge?.md?.[hash.toLowerCase().replace('-','')];check(factory,'缺少'+hash+'摘要实现。');const md=factory.create();md.update(binary(a));return bytes(md.digest().getBytes());},
      async pbkdf2(password,salt,rounds,length,hash){if(['SM3','SHA-224'].includes(hash))throw Error(hash+'派生通过受控PBKDF2实现执行。');if(scope.crypto?.subtle&&!scope.cryptoCompatibility?.active){const k=await scope.crypto.subtle.importKey('raw',password,'PBKDF2',false,['deriveBits']);return new Uint8Array(await scope.crypto.subtle.deriveBits({name:'PBKDF2',salt,iterations:rounds,hash},k,length*8));}const f=scope.forge,md=f?.md?.[hash.toLowerCase().replace('-','')];check(md,'缺少PBKDF2 '+hash+'实现。');return new Promise((resolve,reject)=>f.pkcs5.pbkdf2(binary(password),binary(salt),rounds,length,md.create(),(e,v)=>e?reject(e):resolve(bytes(v))));},
      async aesGcm(data,key,iv,encrypt,tagLength){if(base.aesGcm)return base.aesGcm(data,key,iv,encrypt,tagLength);if(iv.length>=12&&scope.crypto?.subtle&&!scope.cryptoCompatibility?.active){const k=await scope.crypto.subtle.importKey('raw',key,'AES-GCM',false,[encrypt?'encrypt':'decrypt']);return new Uint8Array(await scope.crypto.subtle[encrypt?'encrypt':'decrypt']({name:'AES-GCM',iv,tagLength:tagLength*8},k,data));}check(scope.forge,'当前环境缺少AES-GCM实现。');const f=scope.forge,c=encrypt?f.cipher.createCipher('AES-GCM',binary(key)):f.cipher.createDecipher('AES-GCM',binary(key));c.start({iv:binary(iv),tagLength:tagLength*8,...(!encrypt?{tag:binary(data.subarray(data.length-tagLength))}:{})});c.update(f.util.createBuffer(binary(encrypt?data:data.subarray(0,-tagLength))));check(c.finish(),'AES-GCM认证失败。');return encrypt?cat(bytes(c.output.getBytes()),bytes(c.mode.tag.getBytes())):bytes(c.output.getBytes());}
    };return b;
  }
  async function observedDerive(password,salt,rounds,length,hash,size,control,onStep){
    const core=scope.WorkspaceDigestCore;
    check(typeof core?.createHasher==='function','真实摘要观察模块未加载，未用另算示例代替派生过程。');
    const blockBytes=['SHA-384','SHA-512'].includes(hash)?128:64;
    const make=()=>core.createHasher(hash,undefined,{forceObservable:true});
    let key,innerBase,outerBase;
    const ipad=new Uint8Array(blockBytes).fill(0x36),opad=new Uint8Array(blockBytes).fill(0x5c),out=new Uint8Array(length);
    const emit=step=>{control.active();try{onStep({...step,values:step.values.map(v=>v.bytes instanceof Uint8Array?{...v,bytes:new Uint8Array(v.bytes)}:{...v})});}catch{}control.active();};
    try{
      control.active();key=password.length>blockBytes?make().update(password).digest():new Uint8Array(password);
      for(let i=0;i<key.length;i++){ipad[i]^=key[i];opad[i]^=key[i];}
      innerBase=make().update(ipad);outerBase=make().update(opad);
      check(typeof innerBase.clone==='function'&&typeof outerBase.clone==='function','真实摘要状态不能复制，未重复运行口令派生来补造步骤。');
      const hmac=data=>{const inner=innerBase.clone().update(data).digest();try{return outerBase.clone().update(inner).digest();}finally{inner.fill(0);}};
      emit({title:'初始化实际PBKDF2-HMAC',formula:'HMAC(P,M) = H((K₀ XOR opad) || H((K₀ XOR ipad) || M))',principle:'下面的U与累计异或值直接来自本次派生。预吸收后的摘要状态供每次HMAC独立复制；不重新执行一遍教学计算。',values:[{label:'PRF',text:'HMAC-'+hash},{label:'Salt',bytes:salt},{label:'迭代次数 c',text:String(rounds)},{label:'派生长度 dkLen（字节）',text:String(length)},{label:'HMAC分组长度（字节）',text:String(blockBytes)}]});
      for(let block=1,at=0;at<length;block++,at+=size){
        const idx=Uint8Array.of(block>>>24,(block>>>16)&255,(block>>>8)&255,block&255),first=cat(salt,idx);
        let u,t;
        try{
          u=hmac(first);t=new Uint8Array(u);
          for(let iteration=1;iteration<=rounds;iteration++){
            const sampled=iteration<=4||iteration===rounds;let previous;
            if(iteration>1){const old=u;if(sampled)previous=new Uint8Array(old);u=hmac(old);old.fill(0);for(let j=0;j<size;j++)t[j]^=u[j];}
            if(sampled)emit({title:`PBKDF2第${block}块 · 第${iteration}次迭代`,formula:iteration===1?'U₁ = HMAC(P, S || INT32_BE(i)); T⁽¹⁾ = U₁':'Uⱼ = HMAC(P, Uⱼ₋₁); T⁽ʲ⁾ = T⁽ʲ⁻¹⁾ XOR Uⱼ',principle:'这是生成最终派生密钥的实际迭代。只展开前4次和最后一次；其余迭代仍全部执行。',values:[{label:'块编号 i',text:String(block)},{label:'迭代编号 j',text:String(iteration)},{label:iteration===1?'S || INT32_BE(i)':'本次HMAC输入 Uⱼ₋₁',bytes:iteration===1?first:previous},{label:'本次HMAC结果 Uⱼ',bytes:u},{label:'累计异或 T',bytes:t}]});
            previous?.fill(0);
            if(iteration%256===0)await control.yield(iteration);
          }
          out.set(t.subarray(0,Math.min(size,length-at)),at);
        }finally{first.fill(0);u?.fill(0);t?.fill(0);}
      }
      control.active();emit({title:'截取本次真实派生密钥',formula:'DK = (T₁ || T₂ || …)[0..dkLen)',principle:'最终密钥由上述同一次完整迭代结果拼接截取。省略的仅是界面逐次展示，不省略任何实际计算。',values:[{label:'实际派生密钥 DK',bytes:out},{label:'每块未展开的迭代次数',text:String(Math.max(0,rounds-5))}]});return out;
    }catch(error){out.fill(0);throw error;}finally{key?.fill(0);ipad.fill(0);opad.fill(0);innerBase?.destroy?.();outerBase?.destroy?.();}
  }
  async function derive(password,salt,rounds,length,hash,b,control,options={}){check(Number.isSafeInteger(rounds)&&rounds>=1&&rounds<=1000000,'PBKDF2迭代范围为1至1000000。');const size={SM3:32,'SHA-224':28,'SHA-1':20,'SHA-256':32,'SHA-384':48,'SHA-512':64}[hash];check(size,'PRF未支持：'+hash);check(Number.isSafeInteger(length)&&length>=1&&length<=64,'派生长度须为1至64字节。');check(password instanceof Uint8Array&&password.length<=4096&&salt instanceof Uint8Array&&salt.length<=64,'PBKDF2口令/盐长度或类型错误。');control.charge(rounds*Math.ceil(length/size));if(typeof options.onStep==='function')return observedDerive(password,salt,rounds,length,hash,size,control,options.onStep);if(!['SM3','SHA-224'].includes(hash)){const out=await b.pbkdf2(password,salt,rounds,length,hash);control.active();check(out instanceof Uint8Array&&out.length===length,'PBKDF2返回长度或类型错误。');return out;}
    const digest=async a=>{const out=await b.digest(hash,a);control.active();check(out instanceof Uint8Array&&out.length===size,hash+'摘要返回长度错误。');return out;};let key=password.length>64?await digest(password):new Uint8Array(password);const ipad=new Uint8Array(64).fill(0x36),opad=new Uint8Array(64).fill(0x5c);for(let i=0;i<key.length;i++){ipad[i]^=key[i];opad[i]^=key[i];}key.fill(0);async function hmac(data){let inner;const a=cat(ipad,data);try{inner=await digest(a);const outer=cat(opad,inner);try{return await digest(outer);}finally{outer.fill(0);}}finally{a.fill(0);inner?.fill(0);}}
    const out=new Uint8Array(length);try{for(let block=1,at=0;at<length;block++,at+=size){const idx=Uint8Array.of(block>>>24,(block>>>16)&255,(block>>>8)&255,block&255);let u=await hmac(cat(salt,idx)),t=new Uint8Array(u);try{for(let i=1;i<rounds;i++){await control.yield(i);const old=u;u=await hmac(old);old.fill(0);for(let j=0;j<size;j++)t[j]^=u[j];}out.set(t.subarray(0,Math.min(size,length-at)),at);}finally{u.fill(0);t.fill(0);}}control.active();return out;}catch(e){out.fill(0);throw e;}finally{ipad.fill(0);opad.fill(0);}}
  const pad=a=>{const n=16-a.length%16;return cat(a,new Uint8Array(n).fill(n));};
  function unpad(a){check(a.length>0&&a.length%16===0,'SM4填充输入未对齐。');const n=a.at(-1);check(n>=1&&n<=16&&a.subarray(a.length-n).every(x=>x===n),'口令错误或SM4 PKCS#7填充错误。');return new Uint8Array(a.subarray(0,a.length-n));}
  function gf(x,y){let z=0n,v=y;for(let i=127;i>=0;i--){if((x>>BigInt(i))&1n)z^=v;v=(v>>1n)^((v&1n)?0xe1000000000000000000000000000000n:0n);}return z;}
  const big=a=>BigInt('0x'+C.hex(a));
  const bigBytes=n=>C.unhex(n.toString(16).padStart(32,'0'));
  function gcmInitialCounter(nonce,h){
    if(nonce.length===12)return cat(nonce,Uint8Array.of(0,0,0,1));
    let y=0n;for(let i=0;i<nonce.length;i+=16){const block=new Uint8Array(16);block.set(nonce.subarray(i,i+16));y=gf(y^big(block),h);}
    const lengths=new Uint8Array(16);new DataView(lengths.buffer).setBigUint64(8,BigInt(nonce.length)*8n);return bigBytes(gf(y^big(lengths),h));
  }
  async function sm4Gcm(data,key,nonce,encrypt,tagLength,b,control=ctl()){
    check(typeof encrypt==='boolean','SM4-GCM操作方向必须明确。');
    check(nonce instanceof Uint8Array&&nonce.length>=1&&nonce.length<=64&&Number.isInteger(tagLength)&&tagLength>=12&&tagLength<=16,'SM4-GCM支持1至64字节Nonce、12至16字节Tag。');
    data=material(data,'SM4-GCM输入',control.maximumBytes||MAX);key=exact(key,16,'SM4-GCM密钥');nonce=new Uint8Array(nonce);
    check(encrypt||data.length>=tagLength,'GCM认证标签截断。');
    const cipher=encrypt?null:data.subarray(0,-tagLength),source=encrypt?data:cipher;
    let out,mask,counter;
    const blockCipher=async input=>{control.active();const r=exact(await b.sm4Ecb(input,key,true),16,'SM4分组引擎');control.active();return r;};
    try{
      const h=big(await blockCipher(new Uint8Array(16))),j0=gcmInitialCounter(nonce,h);
      mask=await blockCipher(j0);out=new Uint8Array(source.length);counter=new Uint8Array(j0);const view=new DataView(counter.buffer);
      for(let i=0;i<source.length;i+=16){
        view.setUint32(12,view.getUint32(12)+1);const block=await blockCipher(counter);
        for(let j=0;j<16&&i+j<source.length;j++)out[i+j]=source[i+j]^block[j];block.fill(0);
      }
      const ciphertext=encrypt?out:cipher;let y=0n;
      for(let i=0;i<ciphertext.length;i+=16){const block=new Uint8Array(16);block.set(ciphertext.subarray(i,i+16));y=gf(y^big(block),h);}
      const lengths=new Uint8Array(16);new DataView(lengths.buffer).setBigUint64(8,BigInt(ciphertext.length)*8n);
      const tag=bigBytes(gf(y^big(lengths),h));for(let i=0;i<16;i++)tag[i]^=mask[i];control.active();
      if(encrypt)return cat(out,tag.subarray(0,tagLength));
      check(same(tag.subarray(0,tagLength),data.subarray(-tagLength)),'SM4-GCM认证失败，未输出私钥。');return new Uint8Array(out);
    }finally{data.fill(0);key.fill(0);nonce.fill(0);out?.fill(0);counter?.fill(0);mask?.fill(0);}
  }
  async function crypt(data,key,spec,iv,encrypt,tagLength,b,control=ctl()){
    const [family,,mode]=spec;control.active();
    if(family==='AES'){
      const r=mode==='CBC'?await b.aesCbc(data,key,iv,encrypt):await b.aesGcm(data,key,iv,encrypt,tagLength);
      control.active();check(r instanceof Uint8Array,'AES引擎必须返回字节数组。');
      if(mode==='GCM')return exact(r,data.length+(encrypt?tagLength:-tagLength),'AES-GCM引擎');
      if(encrypt)return exact(r,data.length+16-data.length%16,'AES-CBC引擎');
      check(r.length>=data.length-16&&r.length<data.length,'AES-CBC解封返回长度与PKCS#7填充不符。');return new Uint8Array(r);
    }
    check(typeof b.sm4Ecb==='function','原SM4引擎未加载。');
    if(mode==='GCM')return sm4Gcm(data,key,iv,encrypt,tagLength,b,control);
    const input=encrypt?pad(data):new Uint8Array(data),out=new Uint8Array(input.length);
    check(input.length>0&&input.length%16===0,'SM4密文长度无效。');
    const run=async block=>{control.active();const r=exact(await b.sm4Ecb(block,key,encrypt),block.length,'SM4分组引擎');control.active();return r;};
    try{
      if(mode==='ECB'){const result=await run(input);out.set(result);result.fill(0);}
      else{
        check(iv?.length===16,'SM4-CBC IV须16字节。');let previous=new Uint8Array(iv);
        try{for(let i=0;i<input.length;i+=16){
          const block=new Uint8Array(input.subarray(i,i+16));if(encrypt)for(let j=0;j<16;j++)block[j]^=previous[j];
          const result=await run(block);if(!encrypt)for(let j=0;j<16;j++)result[j]^=previous[j];
          out.set(result,i);previous.fill(0);previous=new Uint8Array(encrypt?result:input.subarray(i,i+16));block.fill(0);result.fill(0);
        }}finally{previous.fill(0);}
      }
      return encrypt?new Uint8Array(out):unpad(out);
    }finally{input.fill(0);out.fill(0);}
  }
  // Shared PBES2/SMPBES parameters and real primitives for keys and PFX
  // SafeContents. Authentication/identity conclusions remain with the caller.
  // Buffer actual observations until authenticated decryption/schema validation
  // succeeds. Observers receive bounded copies and cannot change live secrets.
  function protectedObservation(options,control){
    const enabled=typeof options.onStep==='function',steps=[];let chars=0,omitted=0;
    const step=value=>{
      if(!enabled)return;
      if(steps.length>=95||chars>=512*1024-1024){omitted++;return;}
      const next={title:String(value.title||'').slice(0,200),formula:String(value.formula||'').slice(0,2000),principle:String(value.principle||'').slice(0,2000),values:[]};
      for(const item of (value.values||[]).slice(0,32)){
        const label=String(item.label||'').slice(0,200);
        if(item.bytes instanceof Uint8Array){next.values.push({label:item.bytes.length>4096?label+'（前4096字节；完整长度'+item.bytes.length+'字节）':label,bytes:new Uint8Array(item.bytes.subarray(0,4096))});}
        else next.values.push({label,text:String(item.text??'').slice(0,8192)});
      }
      const size=next.values.reduce((n,v)=>n+(v.bytes?v.bytes.length*2:v.text.length)+v.label.length,0)+next.title.length+next.formula.length+next.principle.length;
      if(chars+size>512*1024-1024){omitted++;return;}chars+=size;steps.push(next);
    };
    return {step,commit(){if(!enabled)return;control.active();if(omitted)steps.push({title:'私钥解封学习记录范围',formula:'记录最多96步 / 512KiB',principle:'仅限制学习记录，实际派生和解密完整执行。',values:[{label:'未记录步骤',text:String(omitted)}]});for(const s of steps){try{options.onStep(s);}catch{}}}};
  }
  async function decryptProtected(algorithmNode,encrypted,password,b,control=ctl(),options={}){
    control.active();
    const maximum=options.maximumBytes??MAX;check(Number.isSafeInteger(maximum)&&maximum>0&&maximum<=C.MAX,'容器预算错误');
    const algorithmBytes=material(algorithmNode.raw||algorithmNode,'保护参数',MAX);
    encrypted=material(encrypted,'受保护内容',maximum);
    const outerControl=control;control={...outerControl,maximumBytes:maximum,
      async yield(i){outerControl.active();if(outerControl.yield)await outerControl.yield(i);else if(i%256===0)await new Promise(r=>setTimeout(r,0));outerControl.active();}};
    const outer=alg(C.materialParse(algorithmBytes));check([O.pbes2,O.smpbes].includes(outer.oid),'此入口支持PBES2/SMPBES，未知厂商或旧PBE配置未静默替代。');check(outer.param?.tag===48&&outer.param.children.length===2,'PBES2/SMPBES参数错误。');const kdf=alg(outer.param.children[0]),cipher=alg(outer.param.children[1]);check([O.pbkdf2,O.smpbkdf].includes(kdf.oid)&&kdf.param?.tag===48,'KDF类型未支持。');const p=kdf.param.children;check(p.length>=2&&p.length<=4&&p[0].tag===4&&p[0].value.length<=64,'PBKDF2盐或字段错误。');const rounds=number(p[1]);let at=2,declared=null,hash=kdf.oid===O.smpbkdf?'SM3':'SHA-1';if(p[at]?.tag===2)declared=number(p[at++]);if(p[at]){const prf=alg(p[at++]);hash=hashes[prf.oid];check(hash&&(!prf.param||prf.param.tag===5),'PBKDF2 PRF未支持或参数无效：'+prf.oid);}check(at===p.length,'KDF含多余字段。');const spec=ciphers[cipher.oid];check(spec,'加密算法OID未支持：'+cipher.oid+'；不猜测模式。');check(declared==null||declared===spec[1],'派生密钥长度与加密算法冲突。');let iv=null,tagLength=16;if(spec[2]==='CBC'){check(cipher.param?.tag===4&&cipher.param.value.length===16,'CBC IV须16字节。');iv=cipher.param.value;}else if(spec[2]==='GCM'){check(cipher.param?.tag===48&&[1,2].includes(cipher.param.children.length),'GCM参数错误。');const g=cipher.param.children;check(g[0].tag===4&&g[0].value.length>=1&&g[0].value.length<=64,'当前GCM容器支持1至64字节Nonce，实际'+(g[0].value?.length??0)+'字节。');iv=g[0].value;tagLength=g[1]?number(g[1]):12;check(tagLength>=12&&tagLength<=16,'GCM Tag长度未支持。');}else check(!cipher.param||cipher.param.tag===5,'ECB参数须缺省或NULL。');const ciphertext=encrypted;check(spec[2]==='GCM'?ciphertext.length>=tagLength:ciphertext.length>0&&ciphertext.length%16===0,'密文长度与'+spec[2]+'参数不符。');const pBytes=pass(password);let key,plain;try{const observed=protectedObservation(options,control);key=await derive(pBytes,p[0].value,rounds,spec[1],hash,b,control,typeof options.onStep==='function'?{onStep:observed.step}:{});control.active();plain=await crypt(encrypted,key,spec,iv,false,tagLength,b,control);if(options.validatePlaintext)check(await options.validatePlaintext(plain),'解密后内容与声明结构不符。');control.active();observed.step({title:'本次受保护内容解封',formula:'K = PBKDF2(P,S,c,L); Plain = '+spec[0]+'-'+spec[2]+'-Decrypt(K,IV,C)',principle:spec[2]==='GCM'?'本次鉴别和声明结构均已通过后才发布实际派生记录；这不是证书信任结论。':'本次实际CBC/ECB解密、填充及声明结构检查通过；CBC/ECB不提供认证完整性。',values:[{label:'KDF OID',text:kdf.oid},{label:'Cipher OID',text:cipher.oid},{label:'实际派生密钥',bytes:key},...(iv?[{label:'实际IV/Nonce',bytes:iv}]:[]),{label:'实际密文字节数',text:String(encrypted.length)},{label:'实际明文字节数',text:String(plain.length)},{label:'integrityProtected',text:String(spec[2]==='GCM')}]});observed.commit();return plain;}catch(e){plain?.fill(0);throw e;}finally{pBytes.fill(0);key?.fill(0);encrypted.fill(0);}}
  async function openProtected(der,password,b,control=ctl(),options={}){
    control.active();der=material(der,'受保护私钥');
    const item=C.describe(der);check(item.kind==='encrypted-private-key','需要EncryptedPrivateKeyInfo。');
    return decryptProtected(item.root.children[0],item.root.children[1].value,password,b,control,
      {...options,validatePlaintext:a=>C.describe(a).kind==='private-key'});
  }

  async function sealProtected(der,password,profile,rounds,b,control=ctl()){
    control.active();check(Object.hasOwn(profiles,profile),'目标保护配置未支持。');
    const pBytes=pass(password);check(pBytes.length>0,'口令保护输出需要非空口令；明文PKCS#8可单独选择。');
    check(Number.isSafeInteger(rounds)&&rounds>=10000&&rounds<=1000000,'输出迭代须在10000至1000000。');
    der=material(der,'待保护私钥');let key,encrypted,salt,iv;
    try{
      check(C.describe(der).kind==='private-key','待保护对象必须是完整PKCS#8私钥。');
      const config=profiles[profile],spec=ciphers[config.cipher];
      salt=exact(b.random(16),16,'随机盐');iv=spec[2]==='ECB'?null:exact(b.random(spec[2]==='GCM'?12:16),spec[2]==='GCM'?12:16,'随机IV/Nonce');
      key=await derive(pBytes,salt,rounds,spec[1],config.hash,b,control);control.active();
      encrypted=await crypt(der,key,spec,iv,true,16,b,control);control.active();
      const prf=Object.keys(hashes).find(k=>hashes[k]===config.hash);
      const cipherParam=spec[2]==='ECB'?nil:spec[2]==='CBC'?oct(iv):seq(oct(iv),integer(16));
      const result=B.build(seq(seq(oid(config.outer),seq(seq(oid(config.kdf),seq(oct(salt),integer(rounds),integer(spec[1]),seq(oid(prf),nil))),seq(oid(config.cipher),cipherParam))),oct(encrypted)));
      check(result.length<=MAX,'输出受保护私钥超过64 KiB。');control.active();return result;
    }finally{der.fill(0);key?.fill(0);encrypted?.fill(0);pBytes.fill(0);salt?.fill(0);iv?.fill(0);}
  }
  const order=0xfffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123n;
  function scalar(der){const item=C.describe(der);check(item.kind==='private-key'&&item.algorithm.oid===C.O.ec&&item.algorithm.curve===C.O.sm2,'需要明确SM2曲线的PKCS#8私钥。');const inner=C.materialParse(item.privateBytes);return {d:C.sm2Scalar(der),declared:inner.children.find(n=>n.tag===161)?.children[0],item};}
  async function rawSm2(a,b){
    a=exact(a,32,'裸SM2私钥');
    try{const n=big(a);check(n>0n&&n<order,'SM2私钥范围无效。');check(typeof b.sm2Public==='function','SM2公钥推导模块未加载。');
      const pub=fullPoint(await b.sm2Public(a),'SM2公钥推导');
      return B.build(seq(integer(0),seq(oid(C.O.ec),oid(C.O.sm2)),oct(B.build(seq(integer(1),oct(a),{type:'CONTEXT',tag:1,child:{type:'BIT STRING',value:C.hex(pub)}})))));
    }finally{a.fill(0);}
  }
  async function publicKey(der,b){
    der=material(der,'私钥');
    try{
      const item=C.describe(der);
      if(item.kind==='private-key'&&item.algorithm.oid===C.O.ec&&item.algorithm.curve===C.O.sm2){
        const v=scalar(der);
        try{
          const pub=fullPoint(await b.sm2Public(v.d),'SM2公钥推导');
          const declared=[v.declared,...item.root.children.filter(n=>n.tag===129)].filter(Boolean);
          for(const node of declared){
            check([3,129].includes(node.tag)&&node.value[0]===0,'SM2内含公钥BIT STRING编码错误。');
            let point=node.value.subarray(1);
            if(point.length===33&&[2,3].includes(point[0])){
              check(typeof S.normalizeEcPoint==='function','SM2压缩公钥解码模块未加载。');point=S.normalizeEcPoint('SM2',point);
            }
            check(same(fullPoint(point,'SM2内含公钥'),pub),'SM2私钥与内含公钥不一致。');
          }
          return B.build(seq(seq(oid(C.O.ec),oid(C.O.sm2)),{type:'BIT STRING',value:C.hex(pub)}));
        }finally{v.d.fill(0);}
      }
      return await S.derivePublic(der);
    }finally{der.fill(0);}
  }
  async function traditional(der,b){
    const item=C.describe(der);
    if(item.algorithm?.curve!==C.O.sm2)return S.exportTraditional(der);
    let pub,privateCopy;
    try{pub=await publicKey(der,b);privateCopy=C.toPkcs8(der);const d=C.describe(privateCopy);
      const minimal=B.build(seq(integer(0),raw(d.algorithm.raw),oct(d.privateBytes)));
      try{return C.unwrapPrivate(minimal);}finally{minimal.fill(0);}
    }finally{pub?.fill(0);privateCopy?.fill(0);}
  }
  async function convert(request,base,options={}){check(request&&typeof request==='object'&&!Array.isArray(request),'转换请求无效。');
    // Select all scalar options and optional materials before any derivation.
    // Copies are owned by this operation; caller files/buffers remain unchanged.
    request={...request};const selected=[];
    for(const field of ['source','protection','recipient','expectedCertificate']){
      const value=request[field];if(value==null)continue;
      check(typeof value==='string'||value instanceof Uint8Array,field+'材料类型错误。');
      if(value instanceof Uint8Array){request[field]=material(value,field,2*MAX);selected.push(request[field]);}
      else check(value.length<=2*MAX&&enc.encode(value).length<=2*MAX,field+'文本超过128 KiB。');
    }
    const b=runtime(base),control=ctl(options),sourcePassword=request.sourcePassword??'',targetPassword=request.targetPassword??'',sourceType=request.sourceType??'auto',target=request.target??'pkcs8',format=request.outputFormat??'pem';pass(sourcePassword).fill(0);pass(targetPassword).fill(0);check(['auto','raw-sm2','sm2-envelope'].includes(sourceType),'源私钥类型未支持。');check(['pem','der','hex','base64'].includes(format),'输出表示无效。');check(typeof request.source==='string'||request.source instanceof Uint8Array,'源材料类型错误。');check((typeof request.source==='string'?enc.encode(request.source).length:request.source.length)<=2*MAX,'源私钥文本超过128 KiB。');let der,output,protection;
    function readOne(value,encoding='auto'){const a=C.importData(value,encoding);check(a.length===1,'私钥转换一次需要恰好一个对象。');return a[0].der;}
    try{control.active();if(sourceType==='raw-sm2'){const encoded=request.source instanceof Uint8Array&&['hex','base64'].includes(request.inputFormat)?C.decodeTextFile(request.source):request.source;const a=typeof encoded==='string'?(request.inputFormat==='base64'?C.unbase64(encoded):request.inputFormat==='hex'?C.unhex(encoded):null):encoded;check(a,'裸SM2文本须明确选择Hex或Base64。');der=await rawSm2(a,b);}else{const input=readOne(request.source,request.inputFormat||'auto'),kind=C.describe(input).kind;if(kind==='sm2-envelope'||sourceType==='sm2-envelope'){check(request.protection,'解封SM2封装需要保护私钥。');protection=readOne(request.protection,request.protectionFormat||'auto');der=await C.openSm2Envelope(input,protection,b);}else if(kind==='encrypted-private-key')der=await openProtected(input,sourcePassword,b,control);else der=C.toPkcs8(input);input.fill(0);}check(der.length<=MAX,'私钥超过64 KiB。');control.active();const pub=await publicKey(der,b);if(request.expectedCertificate){const expected=C.publicKey(readOne(request.expectedCertificate,request.expectedFormat||'auto'));check(scope.WorkspaceAdditionalKeyFormats.samePublic(pub,expected),'私钥与指定证书/公钥不匹配。');}const validation='public-key-derived';pub.fill(0);
      if(target==='pkcs8')output=new Uint8Array(der);else if(target==='traditional')output=await traditional(der,b);else if(target==='raw-sm2'){output=scalar(der).d;}else if(target==='sm2-envelope'){check(request.recipient,'生成SM2封装需要接收者证书/SPKI。');const recipient=readOne(request.recipient,request.recipientFormat||'auto');try{output=await C.sealSm2Envelope(der,recipient,b);}finally{recipient.fill(0);}}else output=await sealProtected(der,targetPassword,target,request.rounds??200000,b,control);control.active();check(output.length<=MAX,'输出密钥超过64 KiB。');if(target==='raw-sm2')check(format!=='pem','裸SM2标量只能输出DER（二进制字节）、Hex或Base64，不伪造PEM私钥标签。');const data=format==='pem'?C.pem(output):format==='hex'?C.hex(output):format==='base64'?C.base64(output):new Uint8Array(output);return {files:[{name:'converted-private.'+{pem:'pem',der:target==='raw-sm2'?'bin':'der',hex:'hex',base64:'b64'}[format],data,privateMaterial:true}],validation,target};
    }finally{der?.fill(0);output?.fill(0);protection?.fill(0);for(const a of selected)a.fill(0);}}
  scope.WorkspacePrivateKeyProtection=Object.freeze({convert,openProtected,decryptProtected,sealProtected,rawSm2,publicKey,traditional,runtime,derive,sha224Bytes,sm4Gcm,profiles,O,MAX,control:ctl});
})(globalThis);
