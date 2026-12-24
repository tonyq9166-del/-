/* OpenSSH bcrypt_pbkdf, AES-CTR/CBC import and AES-CTR export.
 * Algorithm reference: openssh-portable/openbsd-compat/bcrypt_pbkdf.c,
 * PROTOCOL.key. This is bcrypt_pbkdf, not a bcrypt password-hash API.
 * Blowfish initialization words are generated from the hexadecimal digits of pi.
 */
(function(scope){
  'use strict';
  const C=scope.WorkspaceCertificateConversion,A=scope.WorkspaceAdditionalKeyFormats;
  const check=(x,m)=>{if(!x)throw Error(m);};
  const exact=(value,length,label)=>{check(value instanceof Uint8Array&&value.length===length,label+'返回类型或长度错误。');return new Uint8Array(value);};
  const encoder=new TextEncoder(),decoder=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
  // Fixed Blowfish constants: the first 8336 fractional hex digits of pi.
  // Machin's identity with 64 guard bits reproduces the complete canonical table.
  // Computed once (~40 ms on the test machine), not once per password round.
  const initial=(()=>{
    const bits=1042*32,scale=1n<<BigInt(bits+64);
    const atan=n=>{const q=BigInt(n*n);let x=scale/BigInt(n),sum=x,i=3n,sign=-1n;
      for(;;){x/=q;if(!x)break;sum+=sign*(x/i);i+=2n;sign=-sign;}return sum;};
    const hex=((16n*atan(5)-4n*atan(239))>>64n).toString(16).slice(1);
    check(hex.length===8336&&hex.startsWith('243f6a8885a308d3')&&hex.endsWith('3ac372e6'),'Blowfish初始化失败。');
    return Uint32Array.from({length:1042},(_,i)=>parseInt(hex.slice(i*8,i*8+8),16));
  })();
  class Blowfish {
    constructor(){this.p=new Uint32Array(initial.subarray(0,18));this.s=new Uint32Array(initial.subarray(18));}
    f(x){const s=this.s;return (((s[x>>>24]+s[256+((x>>>16)&255)])^s[512+((x>>>8)&255)])+s[768+(x&255)])>>>0;}
    encrypt(l,r){const p=this.p;l=(l^p[0])>>>0;for(let i=1;i<=16;i+=2){r=(r^this.f(l)^p[i])>>>0;l=(l^this.f(r)^p[i+1])>>>0;}return [(r^p[17])>>>0,l];}
    expand(key,salt=null){let kp=0,sp=0;const word=(a,p)=>((a[p%a.length]<<24)|(a[(p+1)%a.length]<<16)|(a[(p+2)%a.length]<<8)|a[(p+3)%a.length])>>>0;
      for(let i=0;i<18;i++){this.p[i]^=word(key,kp);kp=(kp+4)%key.length;}
      let l=0,r=0;for(const arr of [this.p,this.s])for(let i=0;i<arr.length;i+=2){if(salt){l^=word(salt,sp);sp=(sp+4)%salt.length;r^=word(salt,sp);sp=(sp+4)%salt.length;}[l,r]=this.encrypt(l,r);arr[i]=l;arr[i+1]=r;}
    }
  }
  function bcryptHash(pass,salt){const b=new Blowfish();b.expand(pass,salt);for(let i=0;i<64;i++){b.expand(salt);b.expand(pass);}const magic=encoder.encode('OxychromaticBlowfishSwatDynamite'),v=new DataView(magic.buffer),words=Uint32Array.from({length:8},(_,i)=>v.getUint32(i*4));for(let i=0;i<64;i++)for(let j=0;j<8;j+=2)[words[j],words[j+1]]=b.encrypt(words[j],words[j+1]);const out=new Uint8Array(32),view=new DataView(out.buffer);words.forEach((w,i)=>view.setUint32(i*4,w,true));return out;}
  const cat=(...parts)=>{const length=parts.reduce((n,a)=>n+a.length,0);check(length<=131072,'OpenSSH材料超过128 KiB。');const a=new Uint8Array(length);let p=0;for(const b of parts){a.set(b,p);p+=b.length;}return a;};
  const u32=n=>{const a=new Uint8Array(4);new DataView(a.buffer).setUint32(0,n);return a;},wire=a=>cat(u32(a.length),a),word=s=>wire(encoder.encode(s));
  function reader(a){let at=0;const take=n=>{check(Number.isSafeInteger(n)&&n>=0&&at+n<=a.length,'OpenSSH字段截断。');const out=a.subarray(at,at+n);at+=n;return out;};const uint=()=>{const x=take(4);return new DataView(x.buffer,x.byteOffset,4).getUint32(0);};return {take,uint,field:()=>take(uint()),offset:()=>at,done:()=>check(at===a.length,'OpenSSH尾部数据未解释。')};}
  function active(options){if(options.cancelled?.()){const e=Error('OpenSSH转换已取消。');e.name='AbortError';throw e;}}
  async function pbkdf(password,salt,rounds,length,backend,options={}){
    check(password instanceof Uint8Array&&password.length>0&&password.length<=4096&&salt instanceof Uint8Array&&salt.length>0&&salt.length<=1024,'bcrypt口令或盐长度错误。');
    check(Number.isSafeInteger(rounds)&&rounds>=1&&rounds<=1024&&Number.isSafeInteger(length)&&length>0&&length<=128,'bcrypt迭代/输出长度超过预算。');
    active(options);password=new Uint8Array(password);salt=new Uint8Array(salt);
    let pass;const out=new Uint8Array(length);
    // A digest adapter may reuse its output storage. Keep the password hash
    // independent from later SHA-512 outputs and from the caller's live bytes.
    const digest=async a=>{const value=await backend.digest('SHA-512',a);active(options);return exact(value,64,'bcrypt SHA-512');};
    try{
      pass=await digest(password);const stride=Math.ceil(length/32),amount=Math.ceil(length/stride);
      for(let count=1;count<=stride;count++){
        active(options);let h=bcryptHash(pass,await digest(cat(salt,u32(count)))),acc=new Uint8Array(h);
        for(let i=1;i<rounds;i++){
          h=bcryptHash(pass,await digest(h));for(let j=0;j<32;j++)acc[j]^=h[j];
          if(i%4===0){active(options);await new Promise(r=>setTimeout(r,0));}
        }
        for(let i=0;i<amount;i++){const dest=i*stride+count-1;if(dest<length)out[dest]=acc[i];}
        h.fill(0);acc.fill(0);
      }
      active(options);return out;
    }catch(e){out.fill(0);throw e;}
    finally{password.fill(0);salt.fill(0);pass?.fill(0);}
  }
  function unpack(input){let a=input;if(typeof a==='string'){const m=a.trim().match(/^-----BEGIN OPENSSH PRIVATE KEY-----\s*([A-Za-z0-9+/=\s]+)\s*-----END OPENSSH PRIVATE KEY-----$/);check(m,'需要完整OpenSSH私钥PEM。');a=C.unbase64(m[1]);}else if(a instanceof Uint8Array&&a.length<=65536){let header='';try{header=decoder.decode(a.subarray(0,128));}catch{}if(/^\s*-----BEGIN OPENSSH PRIVATE KEY-----/.test(header))return unpack(decoder.decode(a));}check(a instanceof Uint8Array&&a.length<=65536,'OpenSSH输入最多64 KiB。');const r=reader(a),magic=r.take(15);check(decoder.decode(magic)==='openssh-key-v1\0','OpenSSH魔数错误。');const cipher=decoder.decode(r.field()),kdf=decoder.decode(r.field()),params=r.field();check(r.uint()===1,'仅支持单私钥OpenSSH容器。');const pub=r.field(),priv=r.field();r.done();return {cipher,kdf,params,pub,priv};}
  function bodyLength(a,block){check(a.length%block===0,'OpenSSH加密内容未对齐。');const r=reader(a);check(r.uint()===r.uint(),'OpenSSH口令错误或checkint不匹配。');const type=decoder.decode(r.field()),fields=type==='ssh-rsa'?6:type==='ssh-ed25519'?2:type.startsWith('ecdsa-sha2-')?3:0;check(fields,'OpenSSH私钥算法未支持。');for(let i=0;i<fields+1;i++)r.field();const end=r.offset(),padding=a.subarray(end);check(padding.length<block&&padding.every((b,i)=>b===i+1),'OpenSSH填充错误。');return end;}
  const padding=n=>Uint8Array.from({length:n},(_,i)=>i+1);
  function pack(cipher,kdf,params,pub,priv){const a=cat(encoder.encode('openssh-key-v1\0'),word(cipher),word(kdf),wire(params),u32(1),wire(pub),wire(priv));return `-----BEGIN OPENSSH PRIVATE KEY-----\n${C.base64(a).match(/.{1,70}/g).join('\n')}\n-----END OPENSSH PRIVATE KEY-----\n`;}
  async function aesCtr(data,key,iv,backend){if(backend.aesCtr)return backend.aesCtr(data,key,iv);if(scope.crypto?.subtle&&!scope.cryptoCompatibility?.active){const k=await scope.crypto.subtle.importKey('raw',key,'AES-CTR',false,['encrypt']);return new Uint8Array(await scope.crypto.subtle.encrypt({name:'AES-CTR',counter:iv,length:128},k,data));}check(scope.forge,'AES-CTR运行模块未加载。');const binary=a=>Array.from(a,x=>String.fromCharCode(x)).join(''),f=scope.forge,c=f.cipher.createCipher('AES-CTR',binary(key));c.start({iv:binary(iv)});c.update(f.util.createBuffer(binary(data)));check(c.finish(),'AES-CTR处理失败。');return Uint8Array.from(c.output.getBytes(),x=>x.charCodeAt(0));}
  const cipherSizes=Object.freeze({'aes128-ctr':16,'aes192-ctr':24,'aes256-ctr':32,'aes128-cbc':16,'aes192-cbc':24,'aes256-cbc':32});
  function passwordBytes(password){
    check(typeof password==='string'&&password.length>0&&password.length<=1024,'加密OpenSSH口令须为1至1024个字符，保留空格。');
    for(let i=0;i<password.length;i++){const x=password.charCodeAt(i);if(x>=0xd800&&x<=0xdbff){const y=password.charCodeAt(++i);check(y>=0xdc00&&y<=0xdfff,'口令含未配对Unicode代理项。');}else check(x<0xdc00||x>0xdfff,'口令含未配对Unicode代理项。');}
    return encoder.encode(password);
  }
  function parameters(e){
    if(e.cipher==='none'){check(e.kdf==='none'&&!e.params.length,'未加密OpenSSH须使用none KDF和空参数。');return {ciphername:e.cipher,kdfname:e.kdf,supported:true};}
    const supported=Object.hasOwn(cipherSizes,e.cipher)&&e.kdf==='bcrypt';
    if(!supported)return {ciphername:e.cipher,kdfname:e.kdf,supported:false};
    const r=reader(e.params),salt=r.field(),rounds=r.uint();r.done();
    check(salt.length>0&&salt.length<=1024&&rounds>=1&&rounds<=1024,'OpenSSH bcrypt盐或迭代超出支持范围。');
    check(e.priv.length>0&&e.priv.length%16===0,'OpenSSH加密区须按16字节对齐。');
    return {ciphername:e.cipher,kdfname:e.kdf,supported:true,salt,rounds};
  }
  function inspect(input){const e=unpack(input),p=parameters(e);return {ciphername:p.ciphername,kdfname:p.kdfname,supported:p.supported,encrypted:e.cipher!=='none',...(p.salt?{saltBytes:p.salt.length,rounds:p.rounds}:{})};}
  async function cbcRawDecrypt(data,key,iv,b){
    check(data.length>0&&data.length%16===0,'OpenSSH CBC密文未对齐。');
    if(b.aesCbcRaw){const out=await b.aesCbcRaw(data,key,iv,false);check(out instanceof Uint8Array&&out.length===data.length,'原始CBC接口返回长度错误。');return out;}
    // The existing backend is PKCS#7, whereas OpenSSH pads 01,02,... .
    // Append a synthetic encrypted full-padding block, exactly as the existing
    // PPK adapter does. Only that added block is removed by the CBC backend.
    let aes=b.aesCbc;
    if(!aes&&scope.crypto?.subtle&&!scope.cryptoCompatibility?.active){const k=await scope.crypto.subtle.importKey('raw',key,'AES-CBC',false,['encrypt','decrypt']);aes=async(a,_key,v,encrypt)=>new Uint8Array(await scope.crypto.subtle[encrypt?'encrypt':'decrypt']({name:'AES-CBC',iv:v},k,a));}
    if(!aes){check(scope.forge,'OpenSSH AES-CBC运行模块未加载。');const f=scope.forge,binary=a=>Array.from(a,x=>String.fromCharCode(x)).join('');const c=f.cipher.createDecipher('AES-CBC',binary(key));c.start({iv:binary(iv)});c.update(f.util.createBuffer(binary(data)));check(c.finish(()=>true),'OpenSSH原始CBC解密失败。');const out=Uint8Array.from(c.output.getBytes(),x=>x.charCodeAt(0));check(out.length===data.length,'OpenSSH CBC返回长度错误。');return out;}
    let tail,padded;
    try{tail=await aes(new Uint8Array(16).fill(16),key,data.subarray(-16),true);check(tail instanceof Uint8Array&&tail.length===32,'CBC后端必须遵守PKCS#7输出契约。');padded=cat(data,tail.subarray(0,16));const out=await aes(padded,key,iv,false);check(out instanceof Uint8Array&&out.length===data.length,'CBC后端移除了非PKCS#7数据。');return out;}finally{tail?.fill(0);padded?.fill(0);}
  }
  async function open(input,password,backend,options={}){
    active(options);if(input instanceof Uint8Array)input=new Uint8Array(input);const e=unpack(input),p=parameters(e);
    if(!p.supported)throw Object.assign(Error(`OpenSSH保护配置暂未支持：cipher=${p.ciphername.slice(0,80)}，kdf=${p.kdfname.slice(0,80)}；未尝试口令。`),{code:'UNSUPPORTED_KEY_PROTECTION'});
    if(e.cipher==='none'){const out=await A.importOpenSsh(input);active(options);return out;}
    const size=cipherSizes[e.cipher],pass=passwordBytes(password);let key,plain,body,result;
    try{key=await pbkdf(pass,p.salt,p.rounds,size+16,backend,options);active(options);
      plain=await (e.cipher.endsWith('-cbc')?cbcRawDecrypt(e.priv,key.subarray(0,size),key.subarray(size),backend):aesCtr(e.priv,key.subarray(0,size),key.subarray(size),backend));active(options);
      check(plain instanceof Uint8Array&&plain.length===e.priv.length,'OpenSSH解密返回长度错误。');
      const end=bodyLength(plain,16);body=cat(plain.subarray(0,end),padding((8-end%8)%8));
      result=await A.importOpenSsh(pack('none','none',new Uint8Array(),e.pub,body));active(options);
      return {...result,protection:{ciphername:p.ciphername,kdfname:p.kdfname,rounds:p.rounds,checks:'checkint/padding/public-key-match'}};
    }catch(error){result?.der?.fill(0);throw error;}finally{pass.fill(0);key?.fill(0);plain?.fill(0);body?.fill(0);}
  }
  async function seal(der,password,backend,options={}){
    active(options);check(der instanceof Uint8Array&&der.length<=65536,'OpenSSH私钥输入须为64 KiB内的完整字节。');
    const pass=passwordBytes(password),source=new Uint8Array(der),comment=options.comment||'',rounds=options.rounds??16;
    let original,body,key;
    try{
      original=unpack(await A.exportOpenSsh(source,comment));active(options);
      const end=bodyLength(original.priv,8);
      body=cat(original.priv.subarray(0,end),padding((16-end%16)%16));
      const salt=exact(backend.random(16),16,'OpenSSH随机盐');
      key=await pbkdf(pass,salt,rounds,48,backend,options);active(options);
      const encrypted=exact(await aesCtr(body,key.subarray(0,32),key.subarray(32),backend),body.length,'OpenSSH AES-CTR');
      active(options);return pack('aes256-ctr','bcrypt',cat(wire(salt),u32(rounds)),original.pub,encrypted);
    }finally{source.fill(0);pass.fill(0);body?.fill(0);key?.fill(0);original?.priv.fill(0);}
  }
  scope.WorkspaceOpenSshProtection=Object.freeze({open,seal,pbkdf,inspect});
})(globalThis);
