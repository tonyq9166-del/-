/* Sun JKS v1/v2, asymmetric COSE_Key and unencrypted OpenSSH private-key v1.
 * No Java deserialization or policy-changing key downgrade. Key checks reuse S.
 */
(function(scope){
  'use strict';
  const C=scope.WorkspaceCertificateConversion,S=scope.WorkspaceStandardKeyFormats,B=scope.WorkspaceKeyDer;
  const enc=new TextEncoder(),dec=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
  const LIMITS=Object.freeze({bytes:16*1048576,key:65536,entries:128,certificates:512,hashes:131072});
  const check=(ok,m)=>{if(!ok)throw Error(m);};

  // Public operations own their input bytes and options for the whole job.
  // Java passwords intentionally remain UTF-16 code units; only UTF-8 text
  // formats reject unpaired surrogates. No KDF/cipher formula is replaced here.
  function scalarText(value,label){
    if(typeof value!=='string')return;
    for(let i=0;i<value.length;i++){
      const n=value.charCodeAt(i);
      if(n>=0xd800&&n<=0xdbff){const low=value.charCodeAt(++i);check(low>=0xdc00&&low<=0xdfff,label+'含未配对Unicode代理项，未替换原文。');}
      else check(n<0xdc00||n>0xdfff,label+'含未配对Unicode代理项，未替换原文。');
    }
  }
  function checkedBackend(base,active){
    const out={...base},sizes={'MD5':16,'SHA-1':20,'SHA-224':28,'SHA-256':32,'SHA-384':48,'SHA-512':64,SM3:32};
    const exact=(v,n,label)=>{
      if(!(v instanceof Uint8Array)||!Number.isSafeInteger(n)||n<0||v.length!==n)
        throw Object.assign(Error(label+'返回类型或长度错误，未生成目标文件。'),{code:'KEY_FORMAT_PRIMITIVE'});
      return new Uint8Array(v);
    };
    const wrap=(name,size)=>{
      if(typeof base[name]!=='function')return;
      out[name]=async(...args)=>{active();const n=size(args),value=await base[name](...args);active();return exact(value,n,name);};
    };
    if(typeof base.random==='function')out.random=n=>{active();return exact(base.random(n),n,'随机源');};
    wrap('digest',a=>sizes[a[0]]);
    wrap('pbkdf2',a=>a[3]);
    wrap('argon2',a=>a[0].hashLength);
    wrap('aesCcm',a=>a[0].length+(a[3]?a[4]:-a[4]));
    for(const name of ['cipher','legacyCipher','aesCbc'])if(typeof base[name]==='function'){
      out[name]=async(...args)=>{
        active();const n=args[0]?.length,encrypt=name==='aesCbc'?args[3]:args[4],block=name==='aesCbc'||args[3]==='AES'?16:8;
        const result=await base[name](...args);active();
        const valid=result instanceof Uint8Array&&(encrypt?result.length===(Math.floor(n/block)+1)*block:n-result.length>=1&&n-result.length<=block);
        if(!valid)throw Object.assign(Error('CBC返回类型或填充后长度错误，未采用不完整结果。'),{code:'KEY_FORMAT_PRIMITIVE'});
        return new Uint8Array(result);
      };
    }
    // Legacy.runtime uses this hook when constructing its cipher dispatch.
    if(out.cipher)out.legacyCipher=out.cipher;
    return out;
  }
  function ownedOperation(fn,layout){
    return async function(...args){
      const owned=[];let total=0,result;
      const copy=value=>{
        check(value instanceof Uint8Array,'材料必须为完整字节数组。');total+=value.length;
        check(total<=LIMITS.bytes,'本次材料及证书链总计超过16 MiB，未开始处理。');
        const a=new Uint8Array(value);owned.push(a);return a;
      };
      let options={};
      try{
        if(layout==='items'){
          check(Array.isArray(args[0])&&args[0].length<=LIMITS.entries,'条目数量或类型错误。');
          args[0]=Array.from(args[0],item=>{
            check(item&&typeof item==='object'&&!Array.isArray(item),'条目类型错误。');
            const v={...item,der:copy(item.der)};
            if(item.chain!=null){check(Array.isArray(item.chain)&&item.chain.length<=LIMITS.certificates,'证书链类型或数量错误。');v.chain=Array.from(item.chain,copy);}
            return v;
          });
        }else if(args[0] instanceof Uint8Array)args[0]=copy(args[0]);
        const oi=layout==='ppk'?1:['store','items','ppk-export'].includes(layout)?2:-1;
        if(oi>=0){
          const original=args[oi]??{};check(typeof original==='object'&&!Array.isArray(original),'转换选项须为对象。');options={...original};
          if(original.keyPasswords!=null){check(typeof original.keyPasswords==='object'&&!Array.isArray(original.keyPasswords),'条目口令映射类型错误。');options.keyPasswords=Object.assign(Object.create(null),original.keyPasswords);}
          args[oi]=options;
        }
        const active=()=>{if(options.cancelled?.())throw Object.assign(Error('格式转换已取消，未返回旧结果。'),{name:'AbortError',code:'ABORT_ERR'});};
        active();
        if(layout==='ppk'||layout==='ppk-export'){
          scalarText(options.password,'PPK口令');
          if(layout==='ppk')scalarText(args[0],'PPK文本');
          else {scalarText(args[1],'PPK注释');check(options.encrypt==null||typeof options.encrypt==='boolean','PPK加密选项须为布尔值，未隐式改为明文。');}
        }
        if(layout==='ssh-export')scalarText(args[1],'OpenSSH注释');
        // Derivation callbacks return a borrowed value; cleanup only owns a copy.
        if(oi>=0){const derive=options.derivePublic||S.derivePublic;options.derivePublic=async der=>{
          active();const value=await derive(der);active();
          check(value instanceof Uint8Array&&value.length>0&&value.length<=LIMITS.key,'公钥推导未返回完整SPKI字节。');
          const pub=new Uint8Array(value);check(C.describe(pub).kind==='public-key','公钥推导结果不是SPKI。');return pub;
        };}
        const bi=layout==='ssh-export'?2:layout==='ppk'?2:['store','items','ppk-export'].includes(layout)?3:-1;
        if(bi>=0){
          // Resolve defaults once, then guard even default Legacy/BCFKS paths.
          const supplied=args[bi]??{};let base={...runtime(),...supplied};
          if(scope.WorkspaceLegacyKeyProtection)base=scope.WorkspaceLegacyKeyProtection.runtime(base);
          args[bi]=checkedBackend(base,active);
        }
        result=await fn(...args);active();return result;
      }catch(error){
        if(error.name==='AbortError'){
          if(result instanceof Uint8Array)result.fill(0);
          result?.der?.fill(0);
          for(const item of result?.items||[]){item.der?.fill(0);item.chain?.forEach(a=>a.fill(0));}
        }
        throw error;
      }finally{owned.forEach(a=>a.fill(0));}
    };
  }

  function cat(...parts){const n=parts.reduce((n,a)=>n+a.length,0);check(n<=LIMITS.bytes,'结构超过16 MiB。');const out=new Uint8Array(n);let p=0;for(const a of parts){out.set(a,p);p+=a.length;}return out;}
  function same(a,b){if(a.length!==b.length)return false;let x=0;for(let i=0;i<a.length;i++)x|=a[i]^b[i];return x===0;}
  const u32=n=>{check(Number.isSafeInteger(n)&&n>=0&&n<=0xffffffff,'32位整数无效。');const a=new Uint8Array(4);new DataView(a.buffer).setUint32(0,n);return a;};
  const wire=a=>cat(u32(a.length),a),word=s=>wire(enc.encode(s));
  function reader(a){let p=0;const take=n=>{check(Number.isSafeInteger(n)&&n>=0&&p+n<=a.length,'长度越界或数据截断。');const b=a.subarray(p,p+n);p+=n;return b;};const uint=()=>{const b=take(4);return new DataView(b.buffer,b.byteOffset,4).getUint32(0);};return {take,uint,field(max=LIMITS.key){const n=uint();check(n<=max,'字段超过长度预算。');return take(n);},left:()=>a.subarray(p),done:()=>check(p===a.length,'含未解释尾部。')};}
  function binary(a){let s='';for(let i=0;i<a.length;i+=16384)s+=String.fromCharCode(...a.subarray(i,i+16384));return s;}
  function runtime(){return {random:n=>scope.crypto.getRandomValues(new Uint8Array(n)),async digest(hash,a){if(scope.crypto?.subtle&&!scope.cryptoCompatibility?.active)return new Uint8Array(await scope.crypto.subtle.digest(hash,a));const factory=scope.forge?.md?.[hash.toLowerCase().replace('-','')];check(factory,'当前环境缺少'+hash+'实现。');const h=factory.create();h.update(binary(a));return Uint8Array.from(h.digest().getBytes(),c=>c.charCodeAt(0));}};}
  function control(options={}){let hashes=0;const active=()=>{if(options.cancelled?.()){const e=Error('格式转换已取消。');e.name='AbortError';throw e;}};return {active,async tick(){active();check(++hashes<=LIMITS.hashes,'密钥保护计算超过预算。');if(hashes%128===0)await new Promise(r=>setTimeout(r,0));}};}
  async function sha1(b,parts){const a=cat(...parts);try{return await b.digest('SHA-1',a);}finally{a.fill(0);}}
  function passwordBytes(s){check(typeof s==='string'&&s.length<=1024,'口令须为最多1024个UTF-16代码单元。');const a=new Uint8Array(s.length*2);for(let i=0;i<s.length;i++){a[2*i]=s.charCodeAt(i)>>8;a[2*i+1]=s.charCodeAt(i)&255;}return a;}
  function mutf(s){check(typeof s==='string'&&s.length<=1024,'别名须为最多1024字符。');const bytes=[];for(let i=0;i<s.length;i++){const n=s.charCodeAt(i);if(n>0&&n<128)bytes.push(n);else if(n<2048)bytes.push(192|(n>>6),128|(n&63));else bytes.push(224|(n>>12),128|((n>>6)&63),128|(n&63));}return cat(Uint8Array.of(bytes.length>>8,bytes.length&255),Uint8Array.from(bytes));}
  function readMutf(r){const len=r.take(2),a=r.take(len[0]*256+len[1]);let s='';for(let i=0;i<a.length;){const c=a[i++];let n;if(c>0&&c<128)n=c;else if((c&224)===192){check(i<a.length&&(a[i]&192)===128,'Modified UTF-8截断。');n=((c&31)<<6)|(a[i++]&63);check(n===0||n>=128,'Modified UTF-8非最短表示。');}else if((c&240)===224){check(i+1<a.length&&(a[i]&192)===128&&(a[i+1]&192)===128,'Modified UTF-8截断。');n=((c&15)<<12)|((a[i++]&63)<<6)|(a[i++]&63);check(n>=2048,'Modified UTF-8非最短表示。');}else throw Error('Modified UTF-8编码错误。');s+=String.fromCharCode(n);check(s.length<=1024,'JKS字符串超过预算。');}return s;}
  const phrase=enc.encode('Mighty Aphrodite'),keyOid='1.3.6.1.4.1.42.2.17.1.1';
  async function storeHash(pass,data,b){const p=passwordBytes(pass);try{return await sha1(b,[p,phrase,data]);}finally{p.fill(0);}}
  async function keyProtect(plain,pass,b,ctl){check(plain.length>0&&plain.length<=LIMITS.key,'JKS单个私钥最多64 KiB。');const p=passwordBytes(pass),salt=b.random(20),encrypted=new Uint8Array(plain.length);let h=salt;
    try{for(let offset=0;offset<plain.length;offset+=20){await ctl.tick();const old=h;h=await sha1(b,[p,h]);if(old!==salt)old.fill(0);for(let j=0;j<20&&offset+j<plain.length;j++)encrypted[offset+j]=plain[offset+j]^h[j];}const checksum=await sha1(b,[p,plain]);const protectedBytes=cat(salt,encrypted,checksum);try{return B.build({type:'SEQUENCE',children:[{type:'SEQUENCE',children:[{type:'OID',value:keyOid},{type:'NULL'}]},{type:'OCTET STRING',value:C.hex(protectedBytes)}]});}finally{protectedBytes.fill(0);checksum.fill(0);}}finally{p.fill(0);h.fill(0);encrypted.fill(0);}}
  async function keyUnprotect(encoded,pass,b,ctl){const item=C.describe(encoded);check(item.kind==='encrypted-private-key'&&item.algorithm.oid===keyOid&&(!item.algorithm.param||item.algorithm.param.tag===5),'不是已支持的Sun JKS私钥保护算法。');const a=item.root.children[1].value;check(a.length>40&&a.length<=LIMITS.key+40,'JKS保护私钥长度错误。');const p=passwordBytes(pass),plain=new Uint8Array(a.length-40);let h=a.subarray(0,20);
    try{for(let offset=0;offset<plain.length;offset+=20){await ctl.tick();const old=h;h=await sha1(b,[p,h]);if(offset)old.fill(0);for(let j=0;j<20&&offset+j<plain.length;j++)plain[offset+j]=a[20+offset+j]^h[j];}check(same(await sha1(b,[p,plain]),a.subarray(a.length-20)),'JKS私钥口令错误或保护摘要不匹配。');check(C.describe(plain).kind==='private-key','JKS解封结果不是PKCS#8。');return plain;}catch(e){plain.fill(0);throw e;}finally{p.fill(0);h.fill(0);}}
  async function openJks(input,pass='',options={},b=runtime()){check(input instanceof Uint8Array&&input.length>=32&&input.length<=LIMITS.bytes,'JKS输入大小错误。');const data=input.subarray(0,-20),r=reader(data),ctl=control(options);ctl.active();const magic=r.uint();check(magic===0xfeedfeed,magic===0xcececece?'这是JCEKS；不执行Java对象反序列化。':'JKS魔数不匹配。');const version=r.uint(),count=r.uint();check(version===1||version===2,'只支持Sun JKS v1/v2。');check(count<=LIMITS.entries,'JKS条目数量超过128。');check(same(await storeHash(pass,data,b),input.subarray(-20)),'JKS库口令错误或存储摘要不匹配。');const items=[],entries=[],aliases=new Set();let certs=0;
    const readCert=()=>{check(++certs<=LIMITS.certificates,'JKS证书累计超过512项。');const type=version===2?readMutf(r):'X.509';check(type.toUpperCase()==='X.509','JKS含非X.509证书。');const der=new Uint8Array(r.field(LIMITS.bytes));check(C.describe(der).kind==='certificate','JKS证书结构错误。');return der;};
    try{for(let i=0;i<count;i++){ctl.active();const tag=r.uint(),alias=readMutf(r);check(!aliases.has(alias.toLowerCase()),'JKS别名重复（不忽略大小写冲突）。');aliases.add(alias.toLowerCase());const t=r.take(8),timestamp=new DataView(t.buffer,t.byteOffset,8).getBigInt64(0).toString();if(tag===1){const protectedKey=r.field(LIMITS.key+256),keyPassword=options.keyPasswords&&Object.hasOwn(options.keyPasswords,alias)?options.keyPasswords[alias]:options.keyPassword??pass;const der=await keyUnprotect(protectedKey,keyPassword,b,ctl),item={kind:'private-key',der,alias,timestamp,chain:[]};items.push(item);const n=r.uint();check(n<=LIMITS.certificates-certs,'JKS证书链超过预算。');for(let j=0;j<n;j++)item.chain.push(readCert());entries.push({alias,timestamp,kind:'private-key',object:items.length,chainLength:n});}else if(tag===2){items.push({kind:'certificate',der:readCert(),alias,timestamp,role:'stored-trusted-certificate'});entries.push({alias,timestamp,kind:'stored-trusted-certificate',object:items.length});}else throw Error('JKS含未支持条目，未跳过。');}r.done();return {items,metadata:{version,entries,integrity:'verified',trust:'not-evaluated'}};}catch(e){for(const x of items){x.der.fill(0);x.chain?.forEach(a=>a.fill(0));}throw e;}}
  function samePublic(a,b){check(typeof S?.samePublic==='function','公钥配对模块未加载。');return S.samePublic(a,b);}
  async function packJks(items,pass='',options={},b=runtime()){check(Array.isArray(items)&&items.length<=128,'JKS最多128个条目；空数组表示明确创建空库。');const ctl=control(options),aliases=new Set(),records=[];let certs=0;const generated=[];
    const certificate=der=>{check(++certs<=512,'JKS证书总数超过512。');check(der instanceof Uint8Array&&C.describe(der).kind==='certificate','不是X.509证书。');return cat(mutf('X.509'),wire(der));};
    try{for(let i=0;i<items.length;i++){ctl.active();const x=items[i],alias=x.alias??(x.kind==='private-key'?'key-':'certificate-')+(i+1);check(typeof alias==='string'&&alias.length>0&&!aliases.has(alias.toLowerCase()),'JKS别名为空或重复。');aliases.add(alias.toLowerCase());let time=BigInt(x.timestamp??Date.now());check(time>=-(1n<<63n)&&time<(1n<<63n),'JKS时间戳越界。');const tb=new Uint8Array(8);new DataView(tb.buffer).setBigInt64(0,time);
        if(x.kind==='private-key'){const key=C.toPkcs8(x.der);generated.push(key);let chain=x.chain;if(!chain){const derive=options.derivePublic||S.derivePublic,pub=await derive(key);chain=[];try{for(let j=0;j<items.length;j++)if(items[j].kind==='certificate'&&samePublic(C.publicKey(items[j].der),pub)){chain.push(items[j].der);break;}}finally{pub.fill(0);}check(chain.length,'JKS私钥缺少匹配的叶证书；没有猜测证书链。');}check(Array.isArray(chain)&&chain.length>0,'JKS私钥条目需要证书链。');if(x.chain){const pub=await (options.derivePublic||S.derivePublic)(key);try{check(samePublic(C.publicKey(chain[0]),pub),'JKS私钥与提供的链首证书不匹配。');}finally{pub.fill(0);}}const keyPassword=options.keyPasswords&&Object.hasOwn(options.keyPasswords,alias)?options.keyPasswords[alias]:options.keyPassword??pass;const protectedKey=await keyProtect(key,keyPassword,b,ctl);generated.push(protectedKey);records.push({index:i,bytes:cat(u32(1),mutf(alias.toLowerCase()),tb,wire(protectedKey),u32(chain.length),...chain.map(certificate))});}
        else{check(x.kind==='certificate','JKS只支持私钥/证书。');records.push({index:i,bytes:cat(u32(2),mutf(alias.toLowerCase()),tb,certificate(x.der))});}}
      // A separate certificate entry has its own alias/role, even when also used
      // as a key entry's leaf certificate. Do not silently consume that entry.
      const retained=records,data=cat(u32(0xfeedfeed),u32(2),u32(retained.length),...retained.map(r=>r.bytes));generated.push(data);ctl.active();return cat(data,await storeHash(pass,data,b));
    }finally{generated.forEach(a=>a.fill(0));records.forEach(r=>r.bytes.fill(0));}}
  function cborRead(input){
    check(input instanceof Uint8Array&&input.length<=LIMITS.key,'COSE_Key最多64 KiB。');
    const r=reader(input);let count=0;
    function value(depth){
      check(depth<=4&&++count<=128,'CBOR嵌套或项数超过预算。');
      const h=r.take(1)[0],major=h>>5,ai=h&31;
      if(major===7&&[20,21,22].includes(ai))return ai===22?null:ai===21;
      let n=ai;
      if(ai>=24){const k={24:1,25:2,26:4,27:8}[ai];check(k&&major!==7,'CBOR长度或数值类型未支持。');n=0;for(const b of r.take(k)){n=n*256+b;check(Number.isSafeInteger(n),'CBOR整数超出精度。');}}
      if(major===0)return n;
      if(major===1){check(Number.isSafeInteger(-1-n),'CBOR负整数超出精度。');return -1-n;}
      if(major===2)return new Uint8Array(r.take(n));
      if(major===3)return dec.decode(r.take(n));
      if(major===4){check(n<=128,'CBOR数组超过预算。');return Array.from({length:n},()=>value(depth+1));}
      if(major===5){
        check(n<=16,'COSE字段超过16项。');const m=new Map();
        for(let i=0;i<n;i++){const k=value(depth+1);check((Number.isSafeInteger(k)||depth>0&&typeof k==='string')&&!m.has(k),'COSE重复标签或标签类型错误。');m.set(k,value(depth+1));}
        return m;
      }
      throw Error('COSE字段类型未支持。');
    }
    const result=value(0);r.done();check(result instanceof Map,'需要COSE_Key Map。');return result;
  }
  function head(major,n){
    check(Number.isSafeInteger(n)&&n>=0,'CBOR整数越界。');
    if(n>0xffffffff){const bytes=new Uint8Array(8);new DataView(bytes.buffer).setBigUint64(0,BigInt(n));return cat(Uint8Array.of((major<<5)|27),bytes);}
    return n<24?Uint8Array.of((major<<5)|n):n<256?Uint8Array.of((major<<5)|24,n):n<65536?Uint8Array.of((major<<5)|25,n>>8,n&255):cat(Uint8Array.of((major<<5)|26),u32(n));
  }
  function cborWrite(x){
    let count=0;
    function write(value,depth){
      check(depth<=4&&++count<=128,'CBOR构造嵌套或项数超过读取预算。');
      if(value===null)return Uint8Array.of(246);
      if(typeof value==='boolean')return Uint8Array.of(value?245:244);
      if(typeof value==='string'){scalarText(value,'CBOR文本');const bytes=enc.encode(value);check(bytes.length<=LIMITS.key,'COSE文本超过64 KiB。');return cat(head(3,bytes.length),bytes);}
      if(Array.isArray(value)){check(value.length<=128,'CBOR数组超过预算。');return cat(head(4,value.length),...value.map(x=>write(x,depth+1)));}
      if(Number.isSafeInteger(value))return value>=0?head(0,value):head(1,-1-value);
      if(value instanceof Uint8Array){check(value.length<=LIMITS.key,'COSE字节串超过64 KiB。');return cat(head(2,value.length),value);}
      check(value instanceof Map&&value.size<=16,'COSE构造需要最多16个整数标签。');
      const entries=[...value].map(([k,v])=>{check(Number.isSafeInteger(k)||depth>0&&typeof k==='string','COSE标签类型错误。');return [write(k,depth+1),write(v,depth+1)];}).sort((a,b)=>a[0].length-b[0].length||((a,b)=>{for(let i=0;i<a.length;i++)if(a[i]!==b[i])return a[i]-b[i];return 0;})(a[0],b[0]));
      const out=cat(head(5,entries.length),...entries.flat());check(out.length<=LIMITS.key,'COSE构造结果超过64 KiB。');return out;
    }
    const result=write(x,0);check(result.length<=LIMITS.key,'COSE构造结果超过64 KiB。');return result;
  }
  const coseEvidence=new WeakMap();
  const coseCompatibility=der=>coseEvidence.get(der)||null;
  const curveIds=Object.freeze({'P-256':1,'P-384':2,'P-521':3,X25519:4,X448:5,Ed25519:6,Ed448:7,secp256k1:8});
  async function importCose(input){
    const m=cborRead(input),type=m.get(1),j={kty:{1:'OKP',2:'EC',3:'RSA'}[type]};check(j.kty,'COSE密钥类型未支持。');
    const labels=type===3?{n:-1,e:-2,d:-3,p:-4,q:-5,dp:-6,dq:-7,qi:-8}:type===2?{x:-2,y:-3,d:-4}:{x:-2,d:-4};
    const allowed=new Set([1,...Object.values(labels),...(type===3?[-9]:[-1])]);
    // RFC8230 section 4: other is an array of maps, NOT discardable metadata.
    if(type===3&&m.has(-9)){
      const others=m.get(-9);check(Array.isArray(others)&&others.length>0&&others.length<=32,'COSE other需要非空且有界的OtherPrimeInfos数组。');
      j.oth=others.map(item=>{
        check(item instanceof Map,'COSE OtherPrimeInfo需要Map。');
        return Object.fromEntries([['r',-10],['d',-11],['t',-12]].map(([name,label])=>{
          const v=item.get(label);check(v instanceof Uint8Array&&v.length>0,'COSE OtherPrimeInfo分量须为非空字节串。');return [name,S.b64u(v)];
        }));
      });
    }
    const metadata=[...m].filter(([label])=>!allowed.has(label)).map(([label,value])=>({label,cborBase64:C.base64(cborWrite(new Map([[label,value]])))}));
    if(type===3&&m.has(-9))m.get(-9).forEach((item,index)=>{for(const [label,value]of item)if(![-10,-11,-12].includes(label))metadata.push({path:[-9,index],label,cborBase64:C.base64(cborWrite(new Map([[label,value]])))});});
    const notes=[];
    const remember=der=>{if(metadata.length||notes.length)coseEvidence.set(der,{format:'COSE_Key',notes:[...(metadata.length?['COSE附加字段保留在原始记录中，计算仅使用实际密钥参数。']:[]),...notes],metadata,sourceBase64:C.base64(input)});return der;};
    if(type!==3){j.crv=Object.keys(curveIds).find(k=>curveIds[k]===m.get(-1));check(j.crv&&(type===2?['P-256','P-384','P-521','secp256k1'].includes(j.crv):['Ed25519','Ed448','X25519','X448'].includes(j.crv)),'COSE曲线与密钥类型不符。');}
    const component=(name,value)=>{
      check(value instanceof Uint8Array,'COSE参数须为字节串；只有EC2的y允许布尔符号位。');
      if(type!==2)return value;
      const normalized=S.normalizeEcInteger(j.crv,value);
      if(!same(value,normalized))notes.push('COSE '+name+'按同值无符号整数恢复曲线宽度；原表示保留。');
      return normalized;
    };
    if(type!==3&&m.has(-4)&&(!m.has(-2)||(type===2&&!m.has(-3)))){
      const scalar=component('d',m.get(-4));let der;
      try{
        der=await S.importPrivateScalar(j.crv,scalar);
        if(m.has(-2)||(type===2&&m.has(-3))){
          const actual=await S.exportJwk(der);
          for(const [name,label]of type===2?[['x',-2],['y',-3]]:[['x',-2]])if(m.has(label)){
            const supplied=m.get(label),expected=S.unb64u(actual[name]);
            check(name==='y'&&typeof supplied==='boolean'?Boolean(expected.at(-1)&1)===supplied:same(component(name,supplied),expected),'COSE给定公钥分量与私钥不匹配。');
          }
        }
        return remember(der);
      }catch(error){der?.fill(0);throw error;}finally{if(type===2)scalar.fill(0);}
    }
    for(const [name,label]of Object.entries(labels))if(m.has(label)){
      const value=m.get(label);
      if(type===2&&name==='y'&&typeof value==='boolean'){
        const x=component('x',m.get(-2)),normalized=S.normalizeEcPoint(j.crv,cat(Uint8Array.of(value?3:2),x));
        j.y=S.b64u(normalized.subarray(1+x.length));
      }else j[name]=S.b64u(component(name,value));
    }
    return remember(await S.importJwk(j));
  }
  async function exportCose(der){
    const j=await S.exportJwk(der),type={RSA:3,EC:2,OKP:1}[j.kty],m=new Map([[1,type]]),labels=type===3?{n:-1,e:-2,d:-3,p:-4,q:-5,dp:-6,dq:-7,qi:-8}:type===2?{x:-2,y:-3,d:-4}:{x:-2,d:-4};
    if(type!==3)m.set(-1,curveIds[j.crv]);
    for(const [name,label]of Object.entries(labels))if(Object.hasOwn(j,name))m.set(label,S.unb64u(j[name]));
    if(type===3&&j.oth)m.set(-9,j.oth.map(item=>new Map([[-10,S.unb64u(item.r)],[-11,S.unb64u(item.d)],[-12,S.unb64u(item.t)]])));
    return cborWrite(m);
  }
  function requireSshPrivateRepresentation(j,target){
    if(j.kty==='RSA'&&j.oth?.length)throw Object.assign(Error(target+'私钥格式只有两素数分量，无法完整表示此多素数RSA私钥；请使用PKCS#8、PKCS#1、JWK或COSE。未生成缺失分量的文件。'),{code:'UNREPRESENTABLE_MULTIPRIME_RSA',target});
  }
  const magic=enc.encode('openssh-key-v1\0'),sshCurves={nistp256:['P-256',32],nistp384:['P-384',48],nistp521:['P-521',66]};
  function mp(a){check(a.length>0&&!(a[0]&128)&&!(a.length>1&&a[0]===0&&!(a[1]&128)),'OpenSSH mpint不是最短正整数。');return a[0]===0&&a.length>1?a.subarray(1):a;}
  const big=a=>BigInt('0x'+C.hex(a)),uint=n=>{let s=n.toString(16);return C.unhex(s.length%2?'0'+s:s);},mpWire=a=>wire(a[0]&128?cat(Uint8Array.of(0),a):a);
  async function importOpenSsh(input){let bytes=input;if(typeof input==='string'||input instanceof Uint8Array&&!same(input.subarray(0,magic.length),magic)){const text=typeof input==='string'?input:dec.decode(input);check(text.length<=131072,'OpenSSH PEM过大。');const m=text.trim().match(/^-----BEGIN OPENSSH PRIVATE KEY-----\s*([A-Za-z0-9+/=\s]+)\s*-----END OPENSSH PRIVATE KEY-----$/);check(m,'需要单个完整OpenSSH私钥PEM。');bytes=C.unbase64(m[1]);}check(bytes instanceof Uint8Array&&bytes.length<=LIMITS.key,'OpenSSH私钥最多64 KiB。');const r=reader(bytes);check(same(r.take(magic.length),magic),'OpenSSH魔数错误。');const cipher=dec.decode(r.field()),kdf=dec.decode(r.field()),kdfOptions=r.field();check(cipher==='none'&&kdf==='none'&&!kdfOptions.length,'本配置只支持未加密OpenSSH v1；bcrypt加密私钥需要对应解封适配器，未按明文处理。');check(r.uint()===1,'OpenSSH文件须恰好一把私钥。');const pub=r.field(),priv=r.field();r.done();check(priv.length%8===0,'OpenSSH私钥区未按8字节对齐。');const q=reader(priv);check(q.uint()===q.uint(),'OpenSSH checkint不匹配。');const type=dec.decode(q.field());let j;
    if(type==='ssh-rsa'){const values=['n','e','d','qi','p','q'].map(()=>mp(q.field()));j={kty:'RSA'};['n','e','d','qi','p','q'].forEach((k,i)=>j[k]=S.b64u(values[i]));const d=big(values[2]),p=big(values[4]),primeQ=big(values[5]);check(p>2n&&primeQ>2n,'RSA因子无效。');j.dp=S.b64u(uint(d%(p-1n)));j.dq=S.b64u(uint(d%(primeQ-1n)));}
    else if(type==='ssh-ed25519'){const p=q.field(),d=q.field();check(p.length===32&&d.length===64&&same(p,d.subarray(32)),'Ed25519内含公私字段不匹配。');j={kty:'OKP',crv:'Ed25519',x:S.b64u(p),d:S.b64u(d.subarray(0,32))};}
    else{const name=dec.decode(q.field()),curve=sshCurves[name];check(curve&&type==='ecdsa-sha2-'+name,'OpenSSH EC类型/曲线不支持。');const p=q.field(),d=mp(q.field()),width=curve[1];check(p.length===1+2*width&&p[0]===4&&d.length<=width,'OpenSSH EC材料长度错误。');const scalar=new Uint8Array(width);scalar.set(d,width-d.length);j={kty:'EC',crv:curve[0],x:S.b64u(p.subarray(1,1+width)),y:S.b64u(p.subarray(1+width)),d:S.b64u(scalar)};scalar.fill(0);}
    const comment=q.field(4096),padding=q.left();check(padding.length<=8&&padding.every((b,i)=>b===i+1),'OpenSSH填充不符合顺序。');let der;try{der=await S.importJwk(j);const [expected]=await S.importSsh(type+' '+C.base64(pub));check(samePublic(await S.derivePublic(der),expected),'OpenSSH外部公钥与私钥不匹配。');return {der,commentBase64:C.base64(comment)};}catch(e){der?.fill(0);throw e;}}
  async function exportOpenSsh(der,comment='',b=runtime()){check(typeof comment==='string'&&enc.encode(comment).length<=4096,'OpenSSH注释最多4096字节。');const j=await S.exportJwk(der);check(j.d,'OpenSSH私钥输出需要真实私钥。');requireSshPrivateRepresentation(j,'OpenSSH');const [type,pub64]=(await S.exportSsh(der)).trim().split(' '),pub=C.unbase64(pub64);let fields;
    if(j.kty==='RSA')fields=cat(...['n','e','d','qi','p','q'].map(k=>mpWire(S.unb64u(j[k]))));
    else if(j.kty==='OKP'&&j.crv==='Ed25519')fields=cat(wire(S.unb64u(j.x)),wire(cat(S.unb64u(j.d),S.unb64u(j.x))));
    else if(j.kty==='EC'){const name=Object.keys(sshCurves).find(k=>sshCurves[k][0]===j.crv);check(name,'OpenSSH曲线未支持。');fields=cat(word(name),wire(cat(Uint8Array.of(4),S.unb64u(j.x),S.unb64u(j.y))),mpWire(uint(big(S.unb64u(j.d)))));}
    else throw Error('该私钥没有SSH签名算法映射。');
    const checkInt=b.random(4),plain=cat(checkInt,checkInt,word(type),fields,word(comment)),padding=Uint8Array.from({length:(8-plain.length%8)%8},(_,i)=>i+1),raw=cat(magic,word('none'),word('none'),wire(new Uint8Array()),u32(1),wire(pub),wire(cat(plain,padding)));
    try{return `-----BEGIN OPENSSH PRIVATE KEY-----\n${C.base64(raw).match(/.{1,70}/g).join('\n')}\n-----END OPENSSH PRIVATE KEY-----\n`;}finally{plain.fill(0);fields.fill(0);raw.fill(0);}}
  async function ppkMac(version,type,comment,pub,priv,b,encryption='none',password='',macKey){
    const hash=version===2?'SHA-1':'SHA-256',preimage=enc.encode('putty-private-key-file-mac-key'+(encryption==='none'?'':password));let key;
    try{key=macKey?new Uint8Array(macKey):version===2?await b.digest('SHA-1',preimage):new Uint8Array();}finally{preimage.fill(0);}
    const inner=new Uint8Array(64).fill(0x36),outer=new Uint8Array(64).fill(0x5c);for(let i=0;i<key.length;i++){inner[i]^=key[i];outer[i]^=key[i];}
    const data=cat(word(type),word(encryption),wire(comment),wire(pub),wire(priv)),first=cat(inner,data);let digest,second;
    try{digest=await b.digest(hash,first);second=cat(outer,digest);return await b.digest(hash,second);}finally{key.fill(0);inner.fill(0);outer.fill(0);data.fill(0);first.fill(0);digest?.fill(0);second?.fill(0);}
  }
  async function ppkV2Crypt(data,password,encrypt,b,v3){
    check(data.length>0&&data.length%16===0,'PPK加密区必须按16字节对齐。');
    const pass=enc.encode(password),parts=[],iv=v3?v3.subarray(32,48):new Uint8Array(16);let key,joined,padded,tail,result;
    const aes=b.aesCbc||scope.WorkspacePrivateKeyProtection?.runtime(b).aesCbc;check(typeof aes==='function','PPK缺少AES-CBC实现。');
    try{if(v3)key=v3.slice(0,32);else{for(let i=0;i<2;i++)parts.push(await sha1(b,[u32(i),pass]));joined=cat(...parts);key=joined.slice(0,32);}
      // Existing AES backend is PKCS#7. PPK uses random padding instead.
      // Encryption drops the backend's extra block; decryption appends a
      // synthesized encrypted full-padding block, leaving PPK bytes intact.
      if(encrypt){result=await aes(data,key,iv,true);return result.slice(0,data.length);}
      tail=await aes(new Uint8Array(16).fill(16),key,data.subarray(-16),true);padded=cat(data,tail.subarray(0,16));return await aes(padded,key,iv,false);
    }finally{pass.fill(0);parts.forEach(a=>a.fill(0));key?.fill(0);joined?.fill(0);padded?.fill(0);tail?.fill(0);result?.fill(0);}
  }
  async function ppkArgon2(password,params,b,ctl){
    const {flavour,memory,passes,parallelism,salt}=params;
    check(['Argon2d','Argon2i','Argon2id'].includes(flavour),'PPK Argon2类型错误。');
    check(Number.isInteger(parallelism)&&parallelism>=1&&parallelism<=16&&Number.isInteger(memory)&&memory>=8*parallelism&&memory<=262144&&Number.isInteger(passes)&&passes>=1&&passes<=100&&memory*passes<=1048576,'PPK Argon2参数超出计算预算。');
    check(salt instanceof Uint8Array&&salt.length>=8&&salt.length<=64,'PPK Argon2盐须8至64字节。');
    const fn=b.argon2||scope.WorkspacePpkArgon2?.derive;check(typeof fn==='function','PPK Argon2实现未加载。');ctl.active();const p=enc.encode(password);let out;
    try{out=await fn({password:p,salt,iterations:passes,parallelism,memorySize:memory,hashLength:80,outputType:'binary',flavour,checkActive:ctl.active});check(out instanceof Uint8Array&&out.length===80,'PPK Argon2输出长度错误。');ctl.active();return out;}catch(e){out?.fill(0);throw e;}finally{p.fill(0);}
  }
  async function importPpk(input,options={},b=runtime()){
    const ctl=control(options);ctl.active();const source=typeof input==='string'?enc.encode(input):input;check(source instanceof Uint8Array&&source.length<=2*LIMITS.key,'PPK输入超过128 KiB或类型错误。');
    const lines=binary(source).split(/\r\n|\r|\n/);if(lines.at(-1)==='')lines.pop();let pos=0;
    const first=lines[pos++]?.match(/^PuTTY-User-Key-File-([23]): (ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521))$/);check(first,'PPK需要v2/v3的RSA、Ed25519或NIST ECDSA私钥。');const version=Number(first[1]),type=first[2];
    const header=name=>{const line=lines[pos++];check(line?.startsWith(name+': '),'PPK缺少或错序字段：'+name);return line.slice(name.length+2);};
    const encryption=header('Encryption'),password=options.password??'';check(typeof password==='string'&&password.length<=1024,'PPK口令类型或长度错误。');check(encryption==='none'||encryption==='aes256-cbc','此PPK版本的加密配置尚未支持。');const commentText=header('Comment');check(commentText.length<=4096,'PPK注释超过4096字节。');const comment=Uint8Array.from(commentText,c=>c.charCodeAt(0));
    const block=name=>{const value=header(name);check(/^[1-9][0-9]{0,3}$/.test(value),'PPK行数无效。');const n=Number(value);check(n<=2048&&pos+n<=lines.length,'PPK行数超限或截断。');const parts=lines.slice(pos,pos+n);pos+=n;check(parts.every(s=>s.length>0&&s.length<=1024&&/^[A-Za-z0-9+/=]+$/.test(s)),'PPK Base64行错误。');const bytes=C.unbase64(parts.join(''));check(bytes.length<=LIMITS.key,'PPK字段超过64 KiB。');return bytes;};
    const pub=block('Public-Lines');let params;
    if(version===3&&encryption!=='none'){const flavour=header('Key-Derivation'),integer=name=>{const s=header(name);check(/^[1-9][0-9]{0,8}$/.test(s),'PPK Argon2整数错误。');return Number(s);},memory=integer('Argon2-Memory'),passes=integer('Argon2-Passes'),parallelism=integer('Argon2-Parallelism'),saltText=header('Argon2-Salt');check(/^(?:[0-9a-fA-F]{2}){8,64}$/.test(saltText),'PPK Argon2盐格式错误。');params={flavour,memory,passes,parallelism,salt:C.unhex(saltText)};}
    const stored=block('Private-Lines');let der,priv=stored,v3;
    try{const mac=header('Private-MAC');check(new RegExp('^[0-9a-fA-F]{'+(version===2?40:64)+'}$').test(mac)&&pos===lines.length,'PPK MAC格式错误或含额外尾部。');if(params)v3=await ppkArgon2(password,params,b,ctl);if(encryption!=='none')priv=await ppkV2Crypt(stored,password,false,b,v3);check(same(await ppkMac(version,type,comment,pub,priv,b,encryption,password,v3?.subarray(48)),C.unhex(mac)),'PPK口令错误或MAC不匹配。');ctl.active();
      const [spki]=await S.importSsh(type+' '+C.base64(pub)),j=await S.exportJwk(spki),r=reader(priv);
      if(type==='ssh-rsa'){for(const k of ['d','p','q','qi'])j[k]=S.b64u(mp(r.field()));const d=big(S.unb64u(j.d)),p=big(S.unb64u(j.p)),q=big(S.unb64u(j.q));check(p>2n&&q>2n,'PPK RSA因子无效。');j.dp=S.b64u(uint(d%(p-1n)));j.dq=S.b64u(uint(d%(q-1n)));}
      else if(type==='ssh-ed25519'){const seed=r.field();check(seed.length===32,'PPK Ed25519种子必须为32字节。');j.d=S.b64u(seed);}
      else{const d=mp(r.field()),width=sshCurves[type.slice('ecdsa-sha2-'.length)][1];check(d.length<=width,'PPK EC标量过长。');const scalar=new Uint8Array(width);scalar.set(d,width-d.length);j.d=S.b64u(scalar);scalar.fill(0);}
      if(encryption==='none')r.done();else check(r.left().length<16,'PPK随机填充长度错误。');der=await S.importJwk(j);check(samePublic(await S.derivePublic(der),spki),'PPK公私钥不匹配。');ctl.active();return {der,version,commentBase64:C.base64(comment),integrity:'verified',encrypted:encryption!=='none'};
    }catch(error){der?.fill(0);throw error;}finally{priv.fill(0);stored.fill(0);v3?.fill(0);}
  }
  async function exportPpk(der,comment='',options={},b=runtime()){
    const ctl=control(options),version=options.version??3;ctl.active();check(version===2||version===3,'PPK输出版本仅支持2/3。');check(typeof comment==='string'&&!/[\r\n]/.test(comment)&&enc.encode(comment).length<=4096,'PPK注释不可含换行，最多4096字节。');
    const password=options.password??'',encryption=options.encrypt===true?'aes256-cbc':'none';check(typeof password==='string'&&password.length<=1024,'PPK口令类型或长度错误。');check(encryption!=='none'||!password,'不能在明文PPK输出中忽略口令。');const j=await S.exportJwk(der);check(j.d&&(j.kty==='RSA'||j.kty==='OKP'&&j.crv==='Ed25519'||j.kty==='EC'&&Object.values(sshCurves).some(c=>c[0]===j.crv)),'PPK输出需要RSA、Ed25519或NIST ECDSA私钥。');
    requireSshPrivateRepresentation(j,'PPK');
    // PuTTY ecc-ssh.c: Ed25519 is a length-prefixed fixed 32-byte seed, not an SSH mpint.
    const [type,pub64]=(await S.exportSsh(der)).trim().split(' '),pub=C.unbase64(pub64),priv=j.kty==='RSA'?cat(...['d','p','q','qi'].map(k=>mpWire(uint(big(S.unb64u(j[k])))))):j.kty==='OKP'?wire(S.unb64u(j.d)):mpWire(uint(big(S.unb64u(j.d))));
    let padded=priv,stored=priv,v3,kdfHeaders='';try{if(encryption!=='none'&&version===3){const params={flavour:options.flavour??'Argon2id',memory:options.memory??8192,passes:options.passes??13,parallelism:options.parallelism??1,salt:b.random(16)};v3=await ppkArgon2(password,params,b,ctl);kdfHeaders=`Key-Derivation: ${params.flavour}\nArgon2-Memory: ${params.memory}\nArgon2-Passes: ${params.passes}\nArgon2-Parallelism: ${params.parallelism}\nArgon2-Salt: ${C.hex(params.salt)}\n`;}if(encryption!=='none'){padded=cat(priv,b.random((16-priv.length%16)%16));stored=await ppkV2Crypt(padded,password,true,b,v3);}const mac=await ppkMac(version,type,enc.encode(comment),pub,padded,b,encryption,password,v3?.subarray(48)),publicLines=pub64.match(/.{1,64}/g),privateLines=C.base64(stored).match(/.{1,64}/g);ctl.active();return `PuTTY-User-Key-File-${version}: ${type}\nEncryption: ${encryption}\nComment: ${comment}\nPublic-Lines: ${publicLines.length}\n${publicLines.join('\n')}\n${kdfHeaders}Private-Lines: ${privateLines.length}\n${privateLines.join('\n')}\nPrivate-MAC: ${C.hex(mac)}\n`;}finally{priv.fill(0);padded.fill(0);stored.fill(0);v3?.fill(0);}
  }
  // BKS wire format follows BC 1.85 BcKeyStoreSpi. HMAC covers the entry stream,
  // not its header; authenticate it before decoding or decrypting any entries.
  function bksControl(options){let work=0;const ctl=control(options);return {...ctl,spend(rounds,blocks=1){ctl.active();check(Number.isSafeInteger(rounds)&&rounds>=1&&rounds<=1000000,'BKS迭代次数无效或超限。');work+=rounds*blocks;check(work<=1000000,'BKS累计派生工作量超过预算。');}};}
  async function bksMac(data,pass,salt,rounds,length,b,options){
    const key=await scope.WorkspaceLegacyKeyProtection.pkcs12Kdf(pass,salt,rounds,3,length,b,{...options,bcEmptyPassword:true}),inner=new Uint8Array(64).fill(0x36),outer=new Uint8Array(64).fill(0x5c);
    try{for(let i=0;i<key.length;i++){inner[i]^=key[i];outer[i]^=key[i];}const h=await sha1(b,[inner,data]);try{return await sha1(b,[outer,h]);}finally{h.fill(0);}}finally{key.fill(0);inner.fill(0);outer.fill(0);}
  }
  async function bksCipher(data,pass,salt,rounds,encrypt,b,options,ctl){
    ctl.spend(rounds,3);let key,iv;
    try{const opts={...options,bcEmptyPassword:true},kdf=scope.WorkspaceLegacyKeyProtection.pkcs12Kdf;key=await kdf(pass,salt,rounds,1,24,b,opts);iv=await kdf(pass,salt,rounds,2,8,b,opts);ctl.active();return await b.cipher(data,key,iv,'3DES',encrypt);}finally{key?.fill(0);iv?.fill(0);}
  }
  function bksKey(r){
    const type=r.take(1)[0],format=readMutf(r),algorithm=readMutf(r),der=new Uint8Array(r.field(LIMITS.key));
    try{check(type<=2,'BKS密钥类型未知。');if(type===2){check(format==='RAW'&&algorithm.length>0,'BKS对称密钥格式不是RAW。');return {kind:'secret-key',der,algorithm,format};}
      const kind=type===0?'private-key':'public-key',d=C.describe(der);check(d.kind===kind,'BKS密钥类型与DER不一致。');check(type===0?['PKCS#8','PKCS8'].includes(format):['X.509','X509'].includes(format),'BKS密钥编码标签不匹配。');
      const algorithms={'1.2.840.113549.1.1.1':['RSA'],'1.2.840.113549.1.1.10':['RSASSA-PSS'],'1.2.840.10045.2.1':['EC','ECDSA','ECDH'],'1.3.101.112':['Ed25519','EdDSA'],'1.3.101.113':['Ed448','EdDSA'],'1.3.101.110':['X25519','XDH'],'1.3.101.111':['X448','XDH'],'1.2.840.10040.4.1':['DSA']};
      check(algorithms[d.algorithm.oid]?.includes(algorithm),'BKS算法名称与DER不一致或尚未支持。');return {kind,der,algorithm,format};
    }catch(error){der.fill(0);throw error;}
  }
  async function openBks(input,pass='',options={},backend={}){
    check(input instanceof Uint8Array&&input.length>=34&&input.length<=LIMITS.bytes,'BKS输入大小错误。');const ctl=bksControl(options),b=scope.WorkspaceLegacyKeyProtection.runtime(backend),r=reader(input),version=r.uint();ctl.active();
    check([0,1,2].includes(version),'BKS版本未知。');const salt=r.field(64);check(salt.length>0,'BKS盐为空。');const rounds=r.uint();ctl.spend(rounds);const rest=r.left();check(rest.length>=21,'BKS条目或MAC截断。');
    const data=rest.subarray(0,-20),mac=await bksMac(data,pass,salt,rounds,version===2?20:2,b,options);try{check(same(mac,rest.subarray(-20)),'BKS库口令错误或MAC不匹配。');}finally{mac.fill(0);}
    const stream=reader(data),items=[],entries=[],aliases=new Set();let certificates=0;
    const cert=()=>{check(++certificates<=LIMITS.certificates,'BKS证书数量超过预算。');check(readMutf(stream).toUpperCase()==='X.509','BKS证书类型未支持。');const der=new Uint8Array(stream.field(LIMITS.bytes));check(C.describe(der).kind==='certificate','BKS证书结构错误。');return der;};
    try{for(;;){ctl.active();const type=stream.take(1)[0];if(type===0)break;check(items.length<LIMITS.entries,'BKS条目超过128。');check(type>=1&&type<=4,'BKS条目类型未知。');const alias=readMutf(stream);check(!aliases.has(alias),'BKS别名重复。');aliases.add(alias);const time=stream.take(8),timestamp=new DataView(time.buffer,time.byteOffset,8).getBigInt64(0).toString(),count=stream.uint();check(count<=LIMITS.certificates-certificates,'BKS链长度超限。');const item={alias,timestamp,chain:[],storageType:type};items.push(item);for(let i=0;i<count;i++)item.chain.push(cert());
        if(type===1)Object.assign(item,{kind:'certificate',der:cert()});
        else if(type===2)Object.assign(item,bksKey(stream));
        else if(type===3)Object.assign(item,{kind:'protected-key',der:new Uint8Array(stream.field(LIMITS.key)),format:'opaque'});
        else{const protectedBytes=stream.field(LIMITS.key+256),sealed=reader(protectedBytes),keySalt=sealed.field(64);check(keySalt.length>0,'BKS私钥盐为空。');const keyRounds=sealed.uint(),ciphertext=sealed.left();check(ciphertext.length>0&&ciphertext.length%8===0,'BKS密封数据未按块对齐。');const keyPass=options.keyPasswords&&Object.hasOwn(options.keyPasswords,alias)?options.keyPasswords[alias]:options.keyPassword??pass;let plain;
          try{plain=await bksCipher(ciphertext,keyPass,keySalt,keyRounds,false,b,options,ctl);const keyReader=reader(plain);Object.assign(item,bksKey(keyReader));keyReader.done();}finally{plain?.fill(0);}}
        const entry={alias,timestamp,kind:item.kind,chainLength:count,storageType:type};entries.push(entry);
        if(item.kind==='private-key'){const pub=await (options.derivePublic||S.derivePublic)(item.der);try{ctl.active();if(count){check(samePublic(C.publicKey(item.chain[0]),pub),'BKS私钥与链首证书不匹配。');entry.certificateKeyMatch='verified';}entry.keyValidation='public-key-derived';}finally{pub.fill(0);}}
      }stream.done();ctl.active();return {items,metadata:{version,entries,integrity:'verified',macKeyBits:version===2?160:16,legacyWeakMac:version!==2,trust:'not-evaluated'}};
    }catch(error){for(const item of items){item.der?.fill(0);item.chain.forEach(d=>d.fill(0));}throw error;}
  }
  async function packBks(items,pass='',options={},backend={}){
    check(Array.isArray(items)&&items.length<=128,'BKS最多128条目。');const ctl=bksControl(options),b=scope.WorkspaceLegacyKeyProtection.runtime(backend),rounds=options.rounds??2048,aliases=new Set(),records=[];let certificates=0;ctl.spend(rounds);
    const cert=der=>{check(++certificates<=512&&der instanceof Uint8Array&&C.describe(der).kind==='certificate','BKS证书无效或累计超限。');return cat(mutf('X.509'),wire(der));};
    try{for(const [i,item]of items.entries()){ctl.active();const alias=item.alias??'entry-'+(i+1);check(typeof alias==='string'&&!aliases.has(alias),'BKS别名重复或无效。');aliases.add(alias);const time=BigInt(item.timestamp??Date.now());check(time>=-(1n<<63n)&&time<(1n<<63n),'BKS时间戳越界。');const stamp=new Uint8Array(8);new DataView(stamp.buffer).setBigInt64(0,time);const chain=item.chain??[];check(Array.isArray(chain)&&chain.length<=512-certificates,'BKS证书链超限。');const encodedChain=cat(u32(chain.length),...chain.map(cert));let body,type;
        if(item.kind==='certificate'){type=1;body=cert(item.der);}
        else if(item.kind==='protected-key'){type=3;check(item.der instanceof Uint8Array&&item.der.length<=LIMITS.key,'BKS不透明保护数据超限。');body=wire(item.der);}
        else{check(['private-key','public-key','secret-key'].includes(item.kind),'BKS对象类型未支持。');const keyType={ 'private-key':0,'public-key':1,'secret-key':2}[item.kind],format=keyType===0?'PKCS#8':keyType===1?'X.509':'RAW';let algorithm=item.algorithm;
          if(!algorithm&&keyType!==2){const oid=C.describe(item.der).algorithm.oid;algorithm={'1.2.840.113549.1.1.1':'RSA','1.2.840.10045.2.1':'EC','1.3.101.112':'Ed25519'}[oid];}check(algorithm,'BKS密钥算法名称缺失。');const encoded=cat(Uint8Array.of(keyType),mutf(format),mutf(algorithm),wire(item.der));let checked;
          try{checked=bksKey(reader(encoded));if(keyType===0){const pub=await (options.derivePublic||S.derivePublic)(item.der);try{check(chain.length>0&&samePublic(C.publicKey(chain[0]),pub),'BKS私钥需要匹配的链首证书。');}finally{pub.fill(0);}}const keyPass=options.keyPasswords&&Object.hasOwn(options.keyPasswords,alias)?options.keyPasswords[alias]:options.keyPassword??pass,keySalt=b.random(20);type=4;const encrypted=await bksCipher(encoded,keyPass,keySalt,rounds,true,b,options,ctl);try{body=wire(cat(wire(keySalt),u32(rounds),encrypted));}finally{encrypted.fill(0);}}finally{encoded.fill(0);checked?.der.fill(0);}}
        try{records.push(cat(Uint8Array.of(type),mutf(alias),stamp,encodedChain,body));}finally{body?.fill(0);}
      }const data=cat(...records,Uint8Array.of(0)),salt=b.random(20);let mac;try{mac=await bksMac(data,pass,salt,rounds,20,b,options);ctl.active();return cat(u32(2),wire(salt),u32(rounds),data,mac);}finally{data.fill(0);mac?.fill(0);}
    }finally{records.forEach(r=>r.fill(0));}
  }
  async function jceksCrypt(data,keyPass,sourceSalt,rounds,encrypt,b,ctl){
    check(typeof keyPass==='string'&&keyPass.length<=1024&&(keyPass==='\0'||/^[\x20-\x7e]*$/.test(keyPass)),'JCEKS私钥保护只接受SunJCE ASCII口令；不截断或改写口令。');
    check(sourceSalt.length===8&&Number.isSafeInteger(rounds)&&rounds>0&&rounds<=5000000,'JCEKS保护参数错误。');const password=enc.encode(keyPass),salt=new Uint8Array(sourceSalt),material=new Uint8Array(32);
    if(same(salt.subarray(0,4),salt.subarray(4)))salt.subarray(0,4).reverse();let yieldedAt=performance.now();
    try{for(let half=0;half<2;half++){let digest=new Uint8Array(salt.subarray(half*4,half*4+4));try{for(let i=0;i<rounds;i++){if(i%256===0){ctl.active();if(performance.now()-yieldedAt>=16){await new Promise(r=>setTimeout(r,0));ctl.active();yieldedAt=performance.now();}}const block=cat(digest,password);try{const next=await b.digest('MD5',block);digest.fill(0);digest=next;}finally{block.fill(0);}}material.set(digest,half*16);}finally{digest.fill(0);}}
      ctl.active();return await b.cipher(data,material.subarray(0,24),material.subarray(24),'3DES',encrypt);
    }finally{password.fill(0);salt.fill(0);material.fill(0);}
  }
  function serializeJceksKey(values,sealed=false){
    const temporary=[],c=(...a)=>{const v=cat(...a);temporary.push(v);return v;},byte=n=>Uint8Array.of(n),text=s=>c(byte(0x74),mutf(s));
    const descriptor=(name,uid,fields,parent=byte(0x70))=>c(byte(0x72),mutf(name),C.unhex(uid),byte(2),Uint8Array.of(0,fields.length),...fields.map(([type,name,signature])=>c(enc.encode(type),mutf(name),text(signature))),byte(0x78),parent);
    const array=data=>c(byte(0x75),descriptor('[B','acf317f8060854e0',[]),u32(data.length),data);
    try{
      let desc,data;
      if(sealed){const parent=descriptor('javax.crypto.SealedObject','3e363da6c3b75470',[['[','encodedParams','[B'],['[','encryptedContent','[B'],['L','paramsAlg','Ljava/lang/String;'],['L','sealAlg','Ljava/lang/String;']]);desc=descriptor('com.sun.crypto.provider.SealedObjectForKeyProtector','cd57ca59e730bb53',[],parent);data=c(array(values.params),array(values.encrypted),text('PBEWithMD5AndTripleDES'),text('PBEWithMD5AndTripleDES'));}
      else{desc=descriptor('javax.crypto.spec.SecretKeySpec','5b470b66e230614d',[['L','algorithm','Ljava/lang/String;'],['[','key','[B']]);data=c(text(values.algorithm),array(values.key));}
      return new Uint8Array(c(C.unhex('aced000573'),desc,data));
    }finally{temporary.forEach(a=>a.fill(0));}
  }
  function jceksSalt(b){for(let attempt=0;attempt<50;attempt++){const salt=b.random(8);check(salt instanceof Uint8Array&&salt.length===8,'JCEKS随机盐生成错误。');if(!(same(salt.subarray(0,4),salt.subarray(4))&&salt[0]===salt[3]&&salt[1]===salt[2]))return salt;}throw Error('JCEKS无法生成合适盐值。');}
  async function packJceks(items,pass='',options={},backend={}){
    check(Array.isArray(items)&&items.length<=128,'JCEKS最多128条目。');const b=scope.WorkspaceLegacyKeyProtection.runtime(backend),ctl=control(options),rounds=options.rounds??200000,aliases=new Set(),records=[];let certificates=0,work=0;
    check(Number.isSafeInteger(rounds)&&rounds>=10000&&rounds<=5000000,'JCEKS输出迭代须为10000至5000000。');
    const cert=der=>{check(++certificates<=512&&der instanceof Uint8Array&&C.describe(der).kind==='certificate','JCEKS证书错误或超过预算。');return cat(mutf('X.509'),wire(der));};
    try{for(const [i,item]of items.entries()){ctl.active();check(['private-key','certificate','secret-key'].includes(item.kind),'JCEKS输出只支持私钥/证书/对称密钥，不丢弃其他条目。');const alias=item.alias??'entry-'+(i+1);check(typeof alias==='string'&&!aliases.has(alias.toLowerCase()),'JCEKS别名重复或无效。');aliases.add(alias.toLowerCase());const time=BigInt(item.timestamp??Date.now());check(time>=-(1n<<63n)&&time<(1n<<63n),'JCEKS时间戳越界。');const stamp=new Uint8Array(8);new DataView(stamp.buffer).setBigInt64(0,time);
        if(item.kind==='certificate'){records.push(cat(u32(2),mutf(alias.toLowerCase()),stamp,cert(item.der)));continue;}
        if(item.kind==='secret-key'){
          check(item.der instanceof Uint8Array&&item.der.length>0&&item.der.length<=LIMITS.key&&typeof item.algorithm==='string'&&item.algorithm.length>0&&item.algorithm.length<=128,'JCEKS对称密钥算法或长度错误。');check((!item.format||item.format==='RAW')&&!item.chain?.length,'JCEKS对称密钥须RAW编码且不带证书链。');work+=rounds*2;check(work<=10000000,'JCEKS累计派生工作量超限。');const salt=jceksSalt(b),key=serializeJceksKey({algorithm:item.algorithm,key:item.der}),keyPass=options.keyPasswords&&Object.hasOwn(options.keyPasswords,alias)?options.keyPasswords[alias]:options.keyPassword??pass;let encrypted,object,params;
          try{encrypted=await jceksCrypt(key,keyPass,salt,rounds,true,b,ctl);params=B.build({type:'SEQUENCE',children:[{type:'OCTET STRING',value:C.hex(salt)},{type:'INTEGER',value:String(rounds)}]});object=serializeJceksKey({params,encrypted},true);ctl.active();records.push(cat(u32(3),mutf(alias.toLowerCase()),stamp,object));}finally{key.fill(0);encrypted?.fill(0);object?.fill(0);params?.fill(0);}continue;
        }
        check(item.der instanceof Uint8Array&&item.der.length<=LIMITS.key,'JCEKS单私钥超过64 KiB。');work+=rounds*2;check(work<=10000000,'JCEKS累计派生工作量超限。');const key=C.toPkcs8(item.der);let pub,encrypted,protectedKey;
        try{pub=await (options.derivePublic||S.derivePublic)(key);let chain=item.chain;if(!chain?.length){const leaf=items.find(x=>x.kind==='certificate'&&samePublic(C.publicKey(x.der),pub));check(leaf,'JCEKS私钥需要匹配叶证书。');chain=[leaf.der];}check(Array.isArray(chain)&&chain.length<=512-certificates&&samePublic(C.publicKey(chain[0]),pub),'JCEKS私钥与链首证书不匹配或链超限。');
          let salt;for(let attempt=0;attempt<50;attempt++){salt=b.random(8);check(salt instanceof Uint8Array&&salt.length===8,'JCEKS随机盐生成错误。');if(!(same(salt.subarray(0,4),salt.subarray(4))&&salt[0]===salt[3]&&salt[1]===salt[2]))break;salt=undefined;}check(salt,'JCEKS无法生成合适盐值。');const keyPass=options.keyPasswords&&Object.hasOwn(options.keyPasswords,alias)?options.keyPasswords[alias]:options.keyPassword??pass;
          encrypted=await jceksCrypt(key,keyPass,salt,rounds,true,b,ctl);protectedKey=B.build({type:'SEQUENCE',children:[{type:'SEQUENCE',children:[{type:'OID',value:'1.3.6.1.4.1.42.2.19.1'},{type:'SEQUENCE',children:[{type:'OCTET STRING',value:C.hex(salt)},{type:'INTEGER',value:String(rounds)}]}]},{type:'OCTET STRING',value:C.hex(encrypted)}]});records.push(cat(u32(1),mutf(alias.toLowerCase()),stamp,wire(protectedKey),u32(chain.length),...chain.map(cert)));
        }finally{key.fill(0);pub?.fill(0);encrypted?.fill(0);protectedKey?.fill(0);}
      }ctl.active();const data=cat(u32(0xcececece),u32(2),u32(records.length),...records);let checksum;try{checksum=await storeHash(pass,data,b);ctl.active();return cat(data,checksum);}finally{data.fill(0);checksum?.fill(0);}
    }finally{records.forEach(r=>r.fill(0));}
  }
  // Data-only subset of Java Serialization for JCEKS, never class loading or
  // object execution. Exact schemas reject proxies, custom writeObject data,
  // externalizable classes, cycles and arbitrary object graphs.
  function javaKeyObject(stream){
    let consumed=0;const handles=[],schemas={
      'com.sun.crypto.provider.SealedObjectForKeyProtector':{uid:'cd57ca59e730bb53',fields:[],parent:'javax.crypto.SealedObject'},
      'javax.crypto.SealedObject':{uid:'3e363da6c3b75470',fields:[['[','encodedParams','[B'],['[','encryptedContent','[B'],['L','paramsAlg','Ljava/lang/String;'],['L','sealAlg','Ljava/lang/String;']],parent:null},
      'javax.crypto.spec.SecretKeySpec':{uid:'5b470b66e230614d',fields:[['L','algorithm','Ljava/lang/String;'],['[','key','[B']],parent:null},
      '[B':{uid:'acf317f8060854e0',fields:[],parent:null}
    };
    const take=n=>{consumed+=n;check(consumed<=LIMITS.key+4096,'JCEKS序列化数据超限。');return stream.take(n);},u8=()=>take(1)[0],u16=()=>{const a=take(2);return a[0]*256+a[1];},u32=()=>{const a=take(4);return new DataView(a.buffer,a.byteOffset,4).getUint32(0);},utf=()=>readMutf({take}),save=x=>{check(handles.length<64,'JCEKS序列化引用超限。');handles.push(x);return x;};
    function read(depth=0){
      check(depth<8,'JCEKS序列化嵌套过深。');const token=u8();if(token===0x70)return null;
      if(token===0x71){const index=u32()-0x7e0000;check(index>=0&&index<handles.length,'JCEKS序列化引用无效。');const x=handles[index];check(x.kind!=='object','JCEKS拒绝对象引用与循环。');return x;}
      if(token===0x74)return save({kind:'string',value:utf()});
      if(token===0x72){const name=utf(),uid=C.hex(take(8)),schema=schemas[name];check(schema&&schema.uid===uid,'JCEKS序列化类或版本未支持。');const d=save({kind:'descriptor',name,fields:[],parent:null});check(u8()===2,'JCEKS不执行自定义序列化方法。');const count=u16();check(count===schema.fields.length,'JCEKS序列化字段数量错误。');for(let i=0;i<count;i++){const type=String.fromCharCode(u8()),field=utf(),signature=read(depth+1);check(signature?.kind==='string'&&type===schema.fields[i][0]&&field===schema.fields[i][1]&&signature.value===schema.fields[i][2],'JCEKS序列化字段不匹配。');d.fields.push({type,field});}check(u8()===0x78,'JCEKS类注释未支持。');d.parent=read(depth+1);check(schema.parent?d.parent?.kind==='descriptor'&&d.parent.name===schema.parent:d.parent===null,'JCEKS继承结构错误。');return d;}
      if(token===0x75){const desc=read(depth+1);check(desc?.kind==='descriptor'&&desc.name==='[B','JCEKS仅支持字节数组。');const array=save({kind:'array',value:null}),length=u32();check(length<=LIMITS.key+1024,'JCEKS序列化数组超限。');array.value=take(length);return array;}
      if(token===0x73){const desc=read(depth+1);check(desc?.kind==='descriptor'&&desc.name!=='[B','JCEKS对象类型错误。');const obj=save({kind:'object',name:desc.name,values:Object.create(null)});function fields(d){if(d.parent)fields(d.parent);for(const f of d.fields){const v=read(depth+1);check(f.type==='['?v?.kind==='array':v?.kind==='string','JCEKS字段值类型错误。');obj.values[f.field]=v.value;}}fields(desc);return obj;}
      throw Error('JCEKS序列化标记未支持，未执行Java对象。');
    }
    check(C.hex(take(4))==='aced0005','JCEKS序列化流头错误。');const result=read();check(result?.kind==='object','JCEKS需要密钥数据对象。');return result;
  }
  async function openJceks(input,pass='',options={},backend={}){
    check(input instanceof Uint8Array&&input.length>=32&&input.length<=LIMITS.bytes,'JCEKS输入大小错误。');const b=scope.WorkspaceLegacyKeyProtection.runtime(backend),ctl=control(options),data=input.subarray(0,-20),r=reader(data);ctl.active();check(r.uint()===0xcececece,'JCEKS魔数不匹配。');const version=r.uint(),count=r.uint();check([1,2].includes(version)&&count<=128,'JCEKS版本或条目数量错误。');check(same(await storeHash(pass,data,b),input.subarray(-20)),'JCEKS库口令错误或存储摘要不匹配。');
    const items=[],entries=[],aliases=new Set();let certificates=0,work=0;
    const cert=()=>{check(++certificates<=512,'JCEKS证书超过预算。');check(version===1||readMutf(r).toUpperCase()==='X.509','JCEKS证书类型未支持。');const der=new Uint8Array(r.field(LIMITS.bytes));check(C.describe(der).kind==='certificate','JCEKS证书结构错误。');return der;};
    const decrypt=async(encoded,keyPass)=>{
      const d=C.describe(encoded);if(d.algorithm?.oid===keyOid)return keyUnprotect(encoded,keyPass,b,ctl);
      check(d.kind==='encrypted-private-key'&&d.algorithm.oid==='1.3.6.1.4.1.42.2.19.1','JCEKS私钥保护算法未支持。');const params=d.algorithm.param;check(params?.tag===48&&params.children.length===2,'JCEKS保护参数错误。');const [s,it]=params.children;check(s.tag===4&&s.value.length===8&&it.tag===2&&it.value.length>0&&it.value.length<=4&&!(it.value[0]&128),'JCEKS盐或迭代编码错误。');const rounds=it.value.reduce((n,x)=>n*256+x,0);check(rounds>0&&rounds<=5000000,'JCEKS迭代超限。');work+=2*rounds;check(work<=10000000,'JCEKS累计派生工作量超限。');check(typeof keyPass==='string'&&keyPass.length<=1024&&(keyPass==='\0'||/^[\x20-\x7e]*$/.test(keyPass)),'JCEKS私钥保护只接受SunJCE ASCII口令；不截断或改写口令。');
      const encrypted=d.root.children[1].value;check(encrypted.length>0&&encrypted.length%8===0,'JCEKS密文块长度错误。');let plain;try{plain=await jceksCrypt(encrypted,keyPass,s.value,rounds,false,b,ctl);check(C.describe(plain).kind==='private-key','JCEKS解封结果不是PKCS#8。');return plain;}catch(error){plain?.fill(0);throw error;}
    };
    try{for(let i=0;i<count;i++){ctl.active();const tag=r.uint(),alias=readMutf(r);check(!aliases.has(alias.toLowerCase()),'JCEKS别名重复。');aliases.add(alias.toLowerCase());const tb=r.take(8),timestamp=new DataView(tb.buffer,tb.byteOffset,8).getBigInt64(0).toString(),item={alias,timestamp,chain:[]};items.push(item);
        if(tag===1){const encoded=r.field(LIMITS.key+256),keyPass=options.keyPasswords&&Object.hasOwn(options.keyPasswords,alias)?options.keyPasswords[alias]:options.keyPassword??pass;item.kind='private-key';item.der=await decrypt(encoded,keyPass);const n=r.uint();check(n<=512-certificates,'JCEKS证书链超过预算。');for(let j=0;j<n;j++)item.chain.push(cert());const pub=await (options.derivePublic||S.derivePublic)(item.der);try{ctl.active();if(n)check(samePublic(C.publicKey(item.chain[0]),pub),'JCEKS私钥与链首证书不匹配。');}finally{pub.fill(0);}}
        else if(tag===2){item.kind='certificate';item.der=cert();}
        else if(tag===3){
          const sealed=javaKeyObject(r);check(sealed.name==='com.sun.crypto.provider.SealedObjectForKeyProtector','JCEKS密钥封装对象未支持。');const v=sealed.values;check(v.sealAlg==='PBEWithMD5AndTripleDES'&&v.paramsAlg==='PBEWithMD5AndTripleDES','JCEKS对称密钥保护算法未支持。');const param=C.parse(v.encodedParams);check(param.tag===48&&param.children.length===2,'JCEKS PBE参数错误。');const [salt,it]=param.children;check(salt.tag===4&&salt.value.length===8&&it.tag===2&&it.value.length>0&&it.value.length<=4&&!(it.value[0]&128),'JCEKS PBE盐或迭代错误。');const rounds=it.value.reduce((n,x)=>n*256+x,0);check(rounds>0&&rounds<=5000000,'JCEKS迭代超限。');work+=2*rounds;check(work<=10000000,'JCEKS累计派生工作量超限。');const keyPass=options.keyPasswords&&Object.hasOwn(options.keyPasswords,alias)?options.keyPasswords[alias]:options.keyPassword??pass;
          check(typeof keyPass==='string'&&keyPass.length<=1024&&(keyPass==='\0'||/^[\x20-\x7e]*$/.test(keyPass)),'JCEKS密钥保护只接受SunJCE ASCII口令。');check(v.encryptedContent.length>0&&v.encryptedContent.length%8===0,'JCEKS密文块长度错误。');let plain;
          try{plain=await jceksCrypt(v.encryptedContent,keyPass,salt.value,rounds,false,b,ctl);const inner=reader(plain),secret=javaKeyObject(inner);inner.done();check(secret.name==='javax.crypto.spec.SecretKeySpec','JCEKS密钥数据类型未支持。');const values=secret.values;check(values.algorithm.length>0&&values.algorithm.length<=128&&values.key.length>0&&values.key.length<=LIMITS.key,'JCEKS密钥算法或长度错误。');item.kind='secret-key';item.algorithm=values.algorithm;item.format='RAW';item.der=new Uint8Array(values.key);}finally{plain?.fill(0);}
        }else throw Error('JCEKS条目类型未支持，未跳过。');entries.push({alias,timestamp,kind:item.kind,chainLength:item.chain.length});
      }r.done();ctl.active();return {items,metadata:{format:'JCEKS',version,entries,integrity:'verified',trust:'not-evaluated'}};
    }catch(error){for(const item of items){item.der?.fill(0);item.chain.forEach(d=>d.fill(0));}throw error;}
  }
  async function openValidatedJks(input,pass='',options={},b=runtime()){
    const opened=await openJks(input,pass,options,b),ctl=control(options);
    try{for(const item of opened.items){ctl.active();if(item.kind!=='private-key')continue;let pub;try{pub=await (options.derivePublic||S.derivePublic)(item.der);ctl.active();if(item.chain.length)check(samePublic(C.publicKey(item.chain[0]),pub),'JKS私钥与链首证书不匹配。');const entry=opened.metadata.entries.find(e=>e.alias===item.alias);entry.keyValidation='public-key-derived';if(item.chain.length)entry.certificateKeyMatch='verified';}finally{pub?.fill(0);}}ctl.active();return opened;}
    catch(error){for(const item of opened.items){item.der.fill(0);item.chain?.forEach(der=>der.fill(0));}throw error;}
  }
  const BCFKS_COMMENT_BYTES=65536;
  function bcfksReadComment(node){
    check(node?.tag===12&&node.value.length<=BCFKS_COMMENT_BYTES,'BCFKS注释须为不超过64 KiB的UTF8String。');
    try{return dec.decode(node.value);}catch{throw Error('BCFKS注释含无效UTF-8。');}
  }
  function bcfksCommentBytes(value){
    check(typeof value==='string','BCFKS注释须为字符串，缺省与空字符串不同。');
    const bytes=enc.encode(value);
    check(bytes.length<=BCFKS_COMMENT_BYTES&&dec.decode(bytes)===value,'BCFKS注释超过64 KiB或含无效Unicode。');
    return bytes;
  }
  const bcfksSecretAlgorithms=Object.freeze({AES:'2.16.840.1.101.3.4.1',DESEDE:'1.3.14.3.2.17',HMACSHA1:'1.2.840.113549.2.7',HMACSHA224:'1.2.840.113549.2.8',HMACSHA256:'1.2.840.113549.2.9',HMACSHA384:'1.2.840.113549.2.10',HMACSHA512:'1.2.840.113549.2.11'});
  function bcfksSecretKey(algorithm,der){check(der instanceof Uint8Array&&der.length>0&&der.length<=LIMITS.key,'BCFKS对称密钥长度错误。');check(Object.hasOwn(bcfksSecretAlgorithms,algorithm),'BCFKS对称密钥算法尚未支持。');check(algorithm!=='AES'||[16,24,32].includes(der.length),'AES密钥须16/24/32字节。');check(algorithm!=='DESEDE'||[16,24].includes(der.length),'DESede密钥须16/24字节。');}
  // BCFKS default PBKDF2-SHA512 / AES256-CCM profile, BC 1.85.
  // Purpose strings are part of the password input, not ordinary PBES2 passwords.
  async function openBcfks(input,pass='',options={},backend={}){
    check(input instanceof Uint8Array&&input.length>0&&input.length<=LIMITS.bytes,'BCFKS输入须为不超过16 MiB的字节。');
    const ctl=control(options),b=scope.WorkspacePrivateKeyProtection.runtime(backend),items=[],entries=[],aliases=new Set();let work=0,certs=0,plain;
    const sq=(n,min,max=min)=>{check(n?.tag===48&&n.children.length>=min&&n.children.length<=max,'BCFKS SEQUENCE字段错误。');return n.children;};
    const oid=n=>{check(n?.tag===6,'BCFKS需要OID。');return B.fromDer(n.raw).value;};
    const num=n=>{check(n?.tag===2&&n.value.length<=4&&!(n.value[0]&128),'BCFKS需要有界非负整数。');return n.value.reduce((v,x)=>v*256+x,0);};
    const oct=n=>{check(n?.tag===4,'BCFKS需要OCTET STRING。');return n.value;};
    const algorithm=(n,id)=>{const a=sq(n,1,2);check(oid(a[0])===id,'BCFKS算法未支持。');return a[1];};
    const sha512=n=>{const param=algorithm(n,'1.2.840.113549.2.11');check(!param||(param.tag===5&&!param.value.length),'BCFKS SHA512参数错误。');};
    const pw=s=>{const a=passwordBytes(s);if(!a.length)return a;const out=cat(a,Uint8Array.of(0,0));a.fill(0);return out;};
    async function derive(kdf,purpose,password,length){
      const p=sq(algorithm(kdf,'1.2.840.113549.1.5.12'),3,4),salt=oct(p[0]),rounds=num(p[1]);
      check(salt.length>0&&salt.length<=64&&rounds>=1&&rounds<=1000000,'BCFKS盐或迭代次数超限。');
      let prf=p[2];if(prf.tag===2){check(num(prf)===length&&p.length===4,'BCFKS派生长度错误。');prf=p[3];}else check(p.length===3&&length===32,'BCFKS完整性KDF须声明密钥长度。');sha512(prf);
      work+=rounds;check(work<=2000000,'BCFKS累计口令派生超过预算。');ctl.active();
      const a=pw(password),purposeBytes=pw(purpose),secret=cat(a,purposeBytes);let key;
      try{key=await b.pbkdf2(secret,salt,rounds,length,'SHA-512');ctl.active();check(key.length===length,'BCFKS派生返回长度错误。');return key;}catch(e){key?.fill(0);throw e;}finally{a.fill(0);purposeBytes.fill(0);secret.fill(0);}
    }
    async function decrypt(container,purpose,password){
      const [alg,ciphertext]=sq(container,2),[kdf,cipher]=sq(algorithm(alg,'1.2.840.113549.1.5.13'),2);
      const params=sq(algorithm(cipher,'2.16.840.1.101.3.4.1.47'),1,2),nonce=oct(params[0]),tagLength=params[1]?num(params[1]):12,data=oct(ciphertext);
      check(nonce.length>=7&&nonce.length<=13&&[4,6,8,10,12,14,16].includes(tagLength)&&data.length>=tagLength,'BCFKS CCM参数错误。');
      const key=await derive(kdf,purpose,password,32);let out;
      try{
        if(backend.aesCcm)out=await backend.aesCcm(data,key,nonce,false,tagLength);
        else{
          check(scope.OfflineCcm&&typeof createBlockCipher==='function','AES-CCM运行模块未加载。');const block=await createBlockCipher('AES',key);let count=0;
          out=await scope.OfflineCcm.decrypt({key,nonce,aad:new Uint8Array(),input:data.subarray(0,-tagLength),tag:data.subarray(-tagLength),tagLength,encryptBlock:async(_key,chunk)=>{ctl.active();if(++count%128===0){await new Promise(r=>setTimeout(r,0));ctl.active();}return block.encryptBlock(chunk);}});
        }
        ctl.active();return out;
      }catch(e){out?.fill(0);throw e;}finally{key.fill(0);}
    }
    const time=n=>{check(n?.tag===24,'BCFKS时间字段错误。');const s=dec.decode(n.value);check(/^\d{14}Z$/.test(s),'BCFKS时间编码未支持。');const iso=s.slice(0,4)+'-'+s.slice(4,6)+'-'+s.slice(6,8)+'T'+s.slice(8,10)+':'+s.slice(10,12)+':'+s.slice(12,14)+'.000Z',t=Date.parse(iso);check(Number.isFinite(t)&&new Date(t).toISOString()===iso,'BCFKS日期无效。');return String(t);};
    const cert=data=>{check(++certs<=LIMITS.certificates&&C.describe(data).kind==='certificate','BCFKS证书无效或累计超限。');return new Uint8Array(data);};
    try{
      ctl.active();const [encrypted,integrity]=sq(C.parse(input),2),[mac,kdf,expected]=sq(integrity,3);sha512(mac);check(oct(expected).length===64,'BCFKS MAC长度错误。');
      const key=await derive(kdf,'INTEGRITY_CHECK',pass,64),ipad=new Uint8Array(128).fill(0x36),opad=new Uint8Array(128).fill(0x5c);let inner,actual,innerData,outerData;
      try{for(let i=0;i<key.length;i++){ipad[i]^=key[i];opad[i]^=key[i];}innerData=cat(ipad,encrypted.raw);inner=await b.digest('SHA-512',innerData);outerData=cat(opad,inner);actual=await b.digest('SHA-512',outerData);ctl.active();check(same(actual,expected.value),'BCFKS库口令错误或MAC不匹配。');}finally{for(const a of [key,ipad,opad,inner,actual,innerData,outerData])a?.fill(0);}
      plain=await decrypt(encrypted,'STORE_ENCRYPTION',pass);const fields=sq(C.parse(plain),5,6);check(num(fields[0])===1,'BCFKS版本未支持。');check(same(fields[1].raw,mac.raw),'BCFKS内外完整性算法不一致。');const created=time(fields[2]),modified=time(fields[3]),records=sq(fields[4],0,LIMITS.entries),storeComment=fields.length===6?{comment:bcfksReadComment(fields[5])}:{};
      for(const record of records){
        ctl.active();const f=sq(record,5,6),type=num(f[0]);check(f[1].tag===12,'BCFKS别名编码错误。');const alias=dec.decode(f[1].value);check(alias.length<=1024&&!aliases.has(alias),'BCFKS别名超限或重复。');aliases.add(alias);
        const item={alias,created:time(f[2]),timestamp:time(f[3]),storageType:type,...(f.length===6?{comment:bcfksReadComment(f[5])}:{})};items.push(item);const data=oct(f[4]);
        if(type===0){item.kind='certificate';item.der=cert(data);}
        else if(type===1||type===3){
          check(data.length<=LIMITS.bytes,'BCFKS私钥条目过大。');const [protectedKey,chain]=sq(C.parse(data),2);check(protectedKey.raw.length<=LIMITS.key+2048,'BCFKS保护私钥过大。');item.kind='private-key';item.chain=sq(chain,1,LIMITS.certificates-certs).map(n=>cert(n.raw));
          const password=options.keyPasswords&&Object.hasOwn(options.keyPasswords,alias)?options.keyPasswords[alias]:options.keyPassword??pass;
          item.der=await decrypt(protectedKey,'PRIVATE_KEY_ENCRYPTION',password);check(item.der.length<=LIMITS.key&&C.describe(item.der).kind==='private-key','BCFKS解密结果不是PKCS#8。');
          const pub=await (options.derivePublic||S.derivePublic)(item.der);try{check(samePublic(C.publicKey(item.chain[0]),pub),'BCFKS私钥与链首证书不匹配。');}finally{pub.fill(0);}
        }else if(type===2||type===4){
          check(data.length<=LIMITS.key+2048,'BCFKS保护对称密钥过大。');const password=options.keyPasswords&&Object.hasOwn(options.keyPasswords,alias)?options.keyPasswords[alias]:options.keyPassword??pass,secret=await decrypt(C.parse(data),'SECRET_KEY_ENCRYPTION',password);
          try{const [alg,key]=sq(C.parse(secret),2),id=oid(alg),algorithm=Object.keys(bcfksSecretAlgorithms).find(name=>bcfksSecretAlgorithms[name]===id);check(algorithm,'BCFKS对称密钥算法尚未支持。');item.kind='secret-key';item.algorithm=algorithm;item.format='RAW';item.der=new Uint8Array(oct(key));bcfksSecretKey(algorithm,item.der);}finally{secret.fill(0);}
        }else throw Error('BCFKS条目类型尚未支持，未跳过或返回部分成功。');
        entries.push({alias,kind:item.kind,timestamp:item.timestamp,chainLength:item.chain?.length||0,...(Object.hasOwn(item,'comment')?{comment:item.comment}:{})});
      }
      ctl.active();return {items,metadata:{format:'BCFKS',version:1,created,modified,entries,...storeComment,integrity:'verified',trust:'not-evaluated'}};
    }catch(e){for(const x of items){x.der?.fill(0);x.chain?.forEach(a=>a.fill(0));}throw e;}finally{plain?.fill(0);}
  }
  async function packBcfks(items,pass='',options={},backend={}){
    check(Array.isArray(items)&&items.length>0&&items.length<=LIMITS.entries,'BCFKS需要1至128个条目。');
    const b=scope.WorkspacePrivateKeyProtection.runtime({...runtime(),...backend}),ctl=control(options),rounds=options.rounds??51200,temporary=[],records=[],aliases=new Set();let work=0,certs=0;
    check(Number.isSafeInteger(rounds)&&rounds>=10000&&rounds<=1000000,'BCFKS迭代范围为10000至1000000。');
    if(Object.hasOwn(options,'comment'))bcfksCommentBytes(options.comment);
    for(const item of items){check(item&&typeof item==='object','BCFKS条目类型错误。');if(Object.hasOwn(item,'comment'))bcfksCommentBytes(item.comment);}
    const keep=a=>{temporary.push(a);return a;},tlv=(tag,a)=>{let n=a.length,len=[];do{len.unshift(n&255);n=Math.floor(n/256);}while(n);return keep(cat(Uint8Array.of(tag,...(a.length<128?[a.length]:[128+len.length,...len])),a));};
    const seq=(...a)=>tlv(48,keep(cat(...a))),oct=a=>tlv(4,a),oid=s=>B.build({type:'OID',value:s}),integer=n=>B.build({type:'INTEGER',value:String(n)}),macAlg=seq(oid('1.2.840.113549.2.11'),Uint8Array.of(5,0));
    const rand=n=>{const a=b.random(n);check(a instanceof Uint8Array&&a.length===n,'BCFKS随机源长度错误。');return keep(new Uint8Array(a));};
    const pw=s=>{const a=keep(passwordBytes(s));return a.length?keep(cat(a,Uint8Array.of(0,0))):a;};
    const now=Date.now(),date=value=>{const n=Number(value??now);check(Number.isSafeInteger(n),'BCFKS日期超出精度。');const d=new Date(n);check(Number.isFinite(d.valueOf())&&d.getUTCFullYear()>=1&&d.getUTCFullYear()<=9999,'BCFKS日期越界。');return tlv(24,enc.encode(d.toISOString().slice(0,19).replace(/[-:T]/g,'')+'Z'));};
    async function derive(purpose,password,length){
      ctl.active();work+=rounds;check(work<=2000000,'BCFKS累计口令派生超过预算。');const salt=rand(64),secret=keep(cat(pw(password),pw(purpose)));let key;
      try{key=await b.pbkdf2(secret,salt,rounds,length,'SHA-512');ctl.active();check(key.length===length,'BCFKS派生长度错误。');return {key,kdf:seq(oid('1.2.840.113549.1.5.12'),seq(oct(salt),integer(rounds),integer(length),macAlg))};}catch(e){key?.fill(0);throw e;}finally{secret.fill(0);}
    }
    async function protect(data,purpose,password){
      const {key,kdf}=await derive(purpose,password,32),nonce=rand(12),tagLength=8;let encrypted;
      try{
        if(backend.aesCcm)encrypted=await backend.aesCcm(data,key,nonce,true,tagLength);
        else{check(scope.OfflineCcm&&typeof createBlockCipher==='function','AES-CCM运行模块未加载。');const block=await createBlockCipher('AES',key);let count=0;const result=await scope.OfflineCcm.encrypt({key,nonce,aad:new Uint8Array(),input:data,tagLength,encryptBlock:async(_key,chunk)=>{ctl.active();if(++count%128===0){await new Promise(r=>setTimeout(r,0));ctl.active();}return block.encryptBlock(chunk);}});encrypted=cat(result.ciphertext,result.tag);result.ciphertext.fill(0);result.tag.fill(0);}
        ctl.active();check(encrypted.length===data.length+tagLength,'BCFKS CCM输出长度错误。');return seq(seq(oid('1.2.840.113549.1.5.13'),seq(kdf,seq(oid('2.16.840.1.101.3.4.1.47'),seq(oct(nonce),integer(tagLength))))),oct(encrypted));
      }finally{key.fill(0);encrypted?.fill(0);}
    }
    function certificate(der){check(der instanceof Uint8Array&&++certs<=LIMITS.certificates&&C.describe(der).kind==='certificate','BCFKS证书无效或数量超限。');return der;}
    try{
      for(let i=0;i<items.length;i++){
        ctl.active();const x=items[i],alias=x.alias??'entry-'+(i+1);check(typeof alias==='string'&&alias.length<=1024&&!aliases.has(alias),'BCFKS别名重复或超长。');check(dec.decode(enc.encode(alias))===alias,'BCFKS别名包含无效Unicode。');aliases.add(alias);
        const created=date(x.created??x.timestamp),modified=date(x.timestamp);let type,data;
        if(x.kind==='certificate'){type=0;data=certificate(x.der);}
        else if(x.kind==='secret-key'){
          check(!x.chain?.length&&(!x.format||x.format==='RAW'),'BCFKS对称密钥不附证书链且须RAW编码。');const algorithm=String(x.algorithm||'').toUpperCase();bcfksSecretKey(algorithm,x.der);type=2;const password=options.keyPasswords&&Object.hasOwn(options.keyPasswords,alias)?options.keyPasswords[alias]:options.keyPassword??pass;
          const secret=seq(oid(bcfksSecretAlgorithms[algorithm]),oct(x.der));data=await protect(secret,'SECRET_KEY_ENCRYPTION',password);secret.fill(0);
        }
        else{
          check(x.kind==='private-key','BCFKS写出当前支持私钥/证书，未跳过未知条目。');type=1;const der=keep(C.toPkcs8(x.der));check(der.length<=LIMITS.key,'BCFKS私钥超过64 KiB。');check(Array.isArray(x.chain)&&x.chain.length>0,'BCFKS私钥须有匹配叶证书的链。');const chain=x.chain.map(certificate),pub=await (options.derivePublic||S.derivePublic)(der);
          try{check(samePublic(C.publicKey(chain[0]),pub),'BCFKS私钥与链首证书不匹配。');}finally{pub.fill(0);}
          const password=options.keyPasswords&&Object.hasOwn(options.keyPasswords,alias)?options.keyPasswords[alias]:options.keyPassword??pass;
          data=seq(await protect(der,'PRIVATE_KEY_ENCRYPTION',password),seq(...chain));der.fill(0);
        }
        records.push(seq(integer(type),tlv(12,enc.encode(alias)),created,modified,oct(data),...(Object.hasOwn(x,'comment')?[tlv(12,bcfksCommentBytes(x.comment))]:[])));
      }
      const store=seq(integer(1),macAlg,date(options.created),date(options.modified),seq(...records),...(Object.hasOwn(options,'comment')?[tlv(12,bcfksCommentBytes(options.comment))]:[])),encrypted=await protect(store,'STORE_ENCRYPTION',pass);store.fill(0);
      const {key,kdf}=await derive('INTEGRITY_CHECK',pass,64),ipad=new Uint8Array(128).fill(0x36),opad=new Uint8Array(128).fill(0x5c);let inner,mac;
      try{for(let i=0;i<key.length;i++){ipad[i]^=key[i];opad[i]^=key[i];}inner=await b.digest('SHA-512',keep(cat(ipad,encrypted)));mac=await b.digest('SHA-512',keep(cat(opad,inner)));ctl.active();const result=seq(encrypted,seq(macAlg,kdf,oct(mac)));ctl.active();return new Uint8Array(result);}finally{for(const a of [key,ipad,opad,inner,mac])a?.fill(0);}
    }finally{temporary.forEach(a=>a.fill(0));}
  }
  scope.WorkspaceAdditionalKeyFormats=Object.freeze({
    openBcfks:ownedOperation(openBcfks,'store'),packBcfks:ownedOperation(packBcfks,'items'),
    openJks:ownedOperation(openValidatedJks,'store'),packJks:ownedOperation(packJks,'items'),
    openJceks:ownedOperation(openJceks,'store'),packJceks:ownedOperation(packJceks,'items'),
    openBks:ownedOperation(openBks,'store'),packBks:ownedOperation(packBks,'items'),
    importPpk:ownedOperation(importPpk,'ppk'),exportPpk:ownedOperation(exportPpk,'ppk-export'),
    importCose:ownedOperation(importCose,'bytes'),coseCompatibility,exportCose:ownedOperation(exportCose,'bytes'),
    importOpenSsh:ownedOperation(importOpenSsh,'bytes'),exportOpenSsh:ownedOperation(exportOpenSsh,'ssh-export'),
    cborRead,cborWrite,samePublic,runtime,LIMITS
  });
})(globalThis);
