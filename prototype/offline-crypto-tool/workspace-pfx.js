/* PKCS#12 v3 password-integrity / PBES2 containers (RFC 7292, RFC 8018).
 * Extracts every supported bag or fails atomically. No server or persistence.
 * Bounded BER material views retain exact authenticated bytes; not a trust engine.
 */
(function(scope) {
  'use strict';
  const C = scope.WorkspaceCertificateConversion;
  const enc = new TextEncoder();
  const LIMITS = Object.freeze({input:16*1048576, output:32*1048576, bags:256, depth:8, rounds:1000000, macRounds:100000, work:4000000});
  const O = Object.freeze({data:C.O.data, encrypted:'1.2.840.113549.1.7.6', key:'1.2.840.113549.1.12.10.1.1', shrouded:'1.2.840.113549.1.12.10.1.2', cert:'1.2.840.113549.1.12.10.1.3', crl:'1.2.840.113549.1.12.10.1.4', nested:'1.2.840.113549.1.12.10.1.6', x509:'1.2.840.113549.1.9.22.1', x509crl:'1.2.840.113549.1.9.23.1', friendly:'1.2.840.113549.1.9.20', keyId:'1.2.840.113549.1.9.21'});
  const hashes = Object.freeze({'1.3.14.3.2.26':['SHA-1',20,64], '2.16.840.1.101.3.4.2.1':['SHA-256',32,64], '2.16.840.1.101.3.4.2.2':['SHA-384',48,128], '2.16.840.1.101.3.4.2.3':['SHA-512',64,128]});
  const prfs = Object.freeze({[C.O.sha1]:'SHA-1', [C.O.sha256]:'SHA-256', '1.2.840.113549.2.10':'SHA-384', '1.2.840.113549.2.11':'SHA-512'});
  const check = (ok, message) => { if (!ok) throw Error(message); };
  function cat(...parts) { const size=parts.reduce((n,p)=>n+p.length,0);check(size<=LIMITS.output,'构造结果超过32 MiB。');const out=new Uint8Array(size);let at=0;for(const p of parts){out.set(p,at);at+=p.length;}return out; }
  function tlv(tag,value) { let n=value.length;const len=[];do{len.unshift(n&255);n=Math.floor(n/256);}while(n);return cat(Uint8Array.from([tag,...(value.length<128?[value.length]:[128+len.length,...len])]),value); }
  const seq=(...v)=>tlv(48,cat(...v)), oct=v=>tlv(4,v), integer=n=>{check(Number.isSafeInteger(n)&&n>=0,'整数无效。');let s=n.toString(16);let a=C.unhex(s.length%2?'0'+s:s);if(a[0]&128)a=cat(Uint8Array.of(0),a);return tlv(2,a);};
  function oid(s) { const p=s.split('.').map(BigInt),out=[];for(let n of [p[0]*40n+p[1],...p.slice(2)]){const a=[Number(n&127n)];while((n>>=7n)>0n)a.unshift(Number(n&127n)|128);out.push(...a);}return tlv(6,Uint8Array.from(out)); }
  function oidText(n) { check(n?.tag===6&&n.value.length,'需要OID。');let value=0n;const arcs=[];let start=true;for(const b of n.value){value=value*128n+BigInt(b&127);check(value<1n<<128n,'OID过长。');start=!(b&128);if(start){arcs.push(value);value=0n;}}check(start,'OID截断。');const h=arcs.shift(),first=h<40n?0n:h<80n?1n:2n;return [first,h-first*40n,...arcs].join('.'); }
  function children(n,count) { check(n?.tag===48&&(!count||n.children.length===count),'容器SEQUENCE字段错误。');return n.children; }
  function number(n) { check(n?.tag===2&&n.value.length&&!(n.value[0]&128),'需要有界非负整数。');let v=n.value;while(v.length>1&&v[0]===0)v=v.subarray(1);check(v.length<=6,'整数有效数值超出预算。');return v.reduce((a,b)=>a*256+b,0); }
  function explicit(n) { check(n?.tag===160&&n.children.length===1,'需要唯一[0]显式内容。');return n.children[0]; }
  function algorithm(n) { const c=children(n);check(c.length===1||c.length===2,'算法标识字段错误。');return {oid:oidText(c[0]),param:c[1]}; }
  function equal(a,b) { if(a.length!==b.length)return false;let diff=0;for(let i=0;i<a.length;i++)diff|=a[i]^b[i];return diff===0; }
  function password(s) {
    check(typeof s==='string'&&s.length<=1024,'口令最多1024个UTF-16代码单元。');
    for(let i=0;i<s.length;i++){
      const c=s.charCodeAt(i);
      if(c>=0xd800&&c<=0xdbff){const low=s.charCodeAt(++i);check(low>=0xdc00&&low<=0xdfff,'口令含未配对Unicode代理项，未替换原文。');}
      else check(c<0xdc00||c>0xdfff,'口令含未配对Unicode代理项，未替换原文。');
    }
    return s;
  }
  // Copy primitive outputs before later awaits or cleanup: an adapter is allowed
  // to reuse its result storage, but a PFX must bind one exact byte sequence.
  const hashLengths=Object.freeze({'SHA-1':20,'SHA-224':28,'SHA-256':32,'SHA-384':48,'SHA-512':64,MD5:16});
  function exact(value,length,label){
    if(!(value instanceof Uint8Array)||value.length!==length)throw Object.assign(Error(label+'返回类型或长度错误，未生成或提取PFX材料。'),{code:'PFX_PRIMITIVE_RESULT'});
    return new Uint8Array(value);
  }
  function checkedBackend(b){
    return {...b,
      random:n=>exact(b.random(n),n,'随机数据'),
      async digest(hash,data){return exact(await b.digest(hash,data),hashLengths[hash],hash+'摘要');},
      async hmac(hash,key,data){return exact(await b.hmac(hash,key,data),hashLengths[hash],hash+' HMAC');},
      async pbkdf2(pass,salt,rounds,length,hash){return exact(await b.pbkdf2(pass,salt,rounds,length,hash),length,'PBKDF2');},
      async aesCbc(data,key,iv,encrypt){
        const length=data.length,out=await b.aesCbc(data,key,iv,encrypt);
        if(!(out instanceof Uint8Array)||(encrypt?out.length!==(Math.floor(length/16)+1)*16:length-out.length<1||length-out.length>16))
          throw Object.assign(Error('AES-CBC返回类型或PKCS#7长度错误，未采用部分结果。'),{code:'PFX_PRIMITIVE_RESULT'});
        return new Uint8Array(out);
      }
    };
  }
  function passwordBytes(s) { password(s);const out=new Uint8Array((s.length+1)*2);for(let i=0;i<s.length;i++){out[2*i]=s.charCodeAt(i)>>8;out[2*i+1]=s.charCodeAt(i)&255;}return out; }
  function control(options={}) {
    let work=0,bytes=0,nodes=0;const notes=new Set();
    const active=()=>{if(options.cancelled?.()){const e=Error('PFX处理已取消。');e.name='AbortError';throw e;}};
    const steps=[];let traceChars=0,omitted=0;
    const step=value=>{if(typeof options.onStep!=='function')return;if(steps.length>=95||traceChars>=512*1024-1024){omitted++;return;}
      const next={title:String(value.title||'').slice(0,200),formula:String(value.formula||'').slice(0,2000),principle:String(value.principle||'').slice(0,2000),values:[]};
      for(const v of (value.values||[]).slice(0,32)){const label=String(v.label||'').slice(0,200);next.values.push(v.bytes instanceof Uint8Array?{label:v.bytes.length>4096?label+'（前4096字节；完整长度'+v.bytes.length+'字节）':label,bytes:new Uint8Array(v.bytes.subarray(0,4096))}:{label,text:String(v.text??'').slice(0,8192)});}
      const size=next.values.reduce((n,v)=>n+(v.bytes?v.bytes.length*2:v.text.length)+v.label.length,0)+next.title.length+next.formula.length+next.principle.length;if(traceChars+size>512*1024-1024){omitted++;return;}traceChars+=size;steps.push(next);};
    return {active,notes,step,observing:typeof options.onStep==='function',checkpoint:()=>({length:steps.length,chars:traceChars,omitted}),rollback(mark){steps.length=mark.length;traceChars=mark.chars;omitted=mark.omitted;},
      commit(){if(typeof options.onStep!=='function')return;active();if(omitted)steps.push({title:'PFX学习记录范围',formula:'最多96步 / 512KiB',principle:'只限制学习记录，真实派生和材料处理完整执行。',values:[{label:'未记录步骤',text:String(omitted)}]});for(const s of steps){try{options.onStep(s);}catch{}}},
      progress:options.progress||(()=>{}),charge(n){active();work+=n;check(work<=LIMITS.work,'本批派生计算超过预算，请减少条目或迭代次数。');},parse(a){active();bytes+=a.length;check(bytes<=64*1048576,'嵌套/解封累计输入超过64 MiB。');const root=C.materialParse(a),todo=[root];while(todo.length){const n=todo.pop();nodes++;check(nodes<=200000,'PFX累计ASN.1节点超过200000。');for(const note of n.compatibility||[])notes.add(note);todo.push(...n.children,...(n.encodedChildren||[]));}return root;}};
  }
  function backend() {
    const subtle=scope.crypto?.subtle&&!scope.cryptoCompatibility?.active?scope.crypto.subtle:null;
    const binary=a=>{let s='';for(let i=0;i<a.length;i+=16384)s+=String.fromCharCode(...a.subarray(i,i+16384));return s;};
    const bytes=s=>Uint8Array.from(s,c=>c.charCodeAt(0));
    const md=hash=>{const f=scope.forge?.md?.[hash.toLowerCase().replace('-','')];check(f,'当前环境不支持'+hash);return f.create();};
    return {
      random:n=>scope.crypto.getRandomValues(new Uint8Array(n)),
      async digest(hash,data){if(subtle)return new Uint8Array(await subtle.digest(hash,data));const d=md(hash);d.update(binary(data));return bytes(d.digest().getBytes());},
      async hmac(hash,key,data){if(subtle){const k=await subtle.importKey('raw',key,{name:'HMAC',hash},false,['sign']);return new Uint8Array(await subtle.sign('HMAC',k,data));}check(scope.forge,'缺少HMAC实现。');const h=scope.forge.hmac.create();h.start(md(hash),binary(key));h.update(binary(data));return bytes(h.digest().getBytes());},
      async pbkdf2(p,salt,iterations,length,hash){if(subtle){const k=await subtle.importKey('raw',p,'PBKDF2',false,['deriveBits']);return new Uint8Array(await subtle.deriveBits({name:'PBKDF2',salt,iterations,hash},k,length*8));}check(scope.forge,'缺少PBKDF2实现。');return new Promise((resolve,reject)=>scope.forge.pkcs5.pbkdf2(binary(p),binary(salt),iterations,length,md(hash),(e,r)=>e?reject(e):resolve(bytes(r))));},
      async aesCbc(data,key,iv,encrypt){if(subtle){const k=await subtle.importKey('raw',key,'AES-CBC',false,[encrypt?'encrypt':'decrypt']);return new Uint8Array(await subtle[encrypt?'encrypt':'decrypt']({name:'AES-CBC',iv},k,data));}check(scope.forge,'缺少AES实现。');const f=scope.forge,c=encrypt?f.cipher.createCipher('AES-CBC',binary(key)):f.cipher.createDecipher('AES-CBC',binary(key));c.start({iv:binary(iv)});c.update(f.util.createBuffer(binary(data)));check(C.finishCbc(c,encrypt,data.length,16),'AES-CBC解密或填充错误。');return bytes(c.output.getBytes());}
    };
  }
  // RFC 7292 B.2/B.4, ID=3, requested MAC key length=u: exactly one block.
  async function macKey(pass,salt,rounds,hash,b,ctl,emptyAsNull=false) {
    check(rounds>=1&&rounds<=LIMITS.macRounds,'MAC迭代须在1至100000之间。');check(salt.length<=64,'导入MAC盐最多64字节；新容器仍使用随机盐。');ctl.charge(rounds);
    const p=emptyAsNull&&pass===''?new Uint8Array():passwordBytes(pass),v=hash[2];const repeat=a=>{const out=new Uint8Array(v*Math.ceil(a.length/v));for(let i=0;i<out.length;i++)out[i]=a[i%a.length];return out;};
    const data=cat(new Uint8Array(v).fill(3),repeat(salt),repeat(p));let value;
    const sampled=(i,input,result)=>{if(i<=4||i===rounds)ctl.step({title:'PFX MAC密钥实际摘要第'+i+'轮',formula:i===1?'A₁ = H(D || S || P)':'Aⱼ = H(Aⱼ₋₁)',principle:'RFC7292附录B，ID=3，所需MAC密钥长度等于摘要长度，只生成一个派生块。前4轮和最后一轮来自本次真实循环，其余轮仍全部执行。',values:[{label:'实际摘要算法',text:hash[0]},{label:'实际输入',bytes:input},{label:'实际输出 A',bytes:result},{label:'当前轮 / 完整轮数',text:i+' / '+rounds},{label:'口令编码',text:emptyAsNull?'legacy-empty-octets':'UTF16BE-with-terminator'}]});};
    try{value=await b.digest(hash[0],data);sampled(1,data,value);for(let i=1;i<rounds;i++){if(i%128===0){ctl.active();await new Promise(r=>setTimeout(r,0));}const old=value;value=await b.digest(hash[0],old);sampled(i+1,old,value);old.fill(0);}ctl.active();return value;}catch(e){value?.fill(0);throw e;}finally{p.fill(0);data.fill(0);}
  }
  function dataInfo(n) { const c=children(n,2);check(oidText(c[0])===O.data,'只支持口令完整性data容器，不支持SignedData签名完整性。');const data=explicit(c[1]);check(data.tag===4,'data须为可完整读取的OCTET STRING。');return data.value; }
  async function decryptCbcFallback(aNode,encrypted,pass,b,ctl) {
    const a=algorithm(aNode);check(a.oid===C.O.pbes2,'仅支持PBES2保护；旧RC2/3DES、SM4等其他PBE配置未被静默替换。');
    const [kd,cd]=children(a.param,2),k=algorithm(kd),cipher=algorithm(cd);check(k.oid===C.O.pbkdf2,'仅支持PBKDF2。');const p=children(k.param);
    check(p.length>=2&&p.length<=4&&p[0].tag===4&&p[0].value.length<=64,'PBKDF2盐或字段错误。');const rounds=number(p[1]);check(rounds>=1&&rounds<=LIMITS.rounds,'PBKDF2迭代超过预算。');
    let i=2,declared=null,hash='SHA-1';if(p[i]?.tag===2)declared=number(p[i++]);if(p[i]){const prf=algorithm(p[i++]);hash=prfs[prf.oid];check(hash&&(!prf.param||prf.param.tag===5),'PBKDF2 PRF未支持。');}check(i===p.length,'PBKDF2额外字段。');
    const length={[C.O.aes128]:16,[C.O.aes192]:24,[C.O.aes256]:32}[cipher.oid];check(length&&(declared==null||declared===length)&&cipher.param?.tag===4&&cipher.param.value.length===16,'仅支持AES-CBC及匹配的密钥长度/16字节IV。');check(encrypted.length>0&&encrypted.length%16===0,'密文须按16字节对齐。');
    ctl.charge(rounds*Math.ceil(length/(hash==='SHA-1'?20:Number(hash.slice(4))/8)));
    let key;const pBytes=enc.encode(password(pass));
    try{key=await b.pbkdf2(pBytes,p[0].value,rounds,length,hash);ctl.active();return await b.aesCbc(encrypted,key,cipher.param.value,false);}finally{key?.fill(0);pBytes.fill(0);}
  }
  function validateSafeContents(data){
    const root=C.materialParse(data);check(root.tag===48,'解封结果不是SafeContents');
    for(const n of root.children){const c=children(n);check((c.length===2||c.length===3)&&c[0].tag===6&&c[1].tag===160&&c[1].children.length===1,'解封SafeBag结构不完整');oidText(c[0]);}return true;
  }
  async function decrypt(aNode,encrypted,pass,b,ctl,privateKey=false){
    const validatePlaintext=privateKey?data=>C.describe(data).kind==='private-key':validateSafeContents;
    const a=algorithm(aNode),legacy=scope.WorkspaceLegacyKeyProtection;
    if(legacy?.profiles[a.oid]){
      const info=a.param?.children;check(info?.length===2,'旧式PFX保护参数错误');
      // Charge both empty-password interpretations; MAC convention need not
      // equal the privacy convention. Valid plaintext schema decides, not padding.
      ctl.charge(number(info[1])*3*(pass===''?2:1));
      return legacy.decrypt(aNode,encrypted,pass,b,{cancelled:()=>{ctl.active();return false;},validatePlaintext,
        onCompatibility:note=>ctl.notes.add(note)});
    }
    const R=scope.WorkspacePrivateKeyProtection;
    if(R?.decryptProtected){
      const runtime=R.runtime({...b,...(scope.WorkspaceSm4BlockCore?{sm4Ecb:scope.WorkspaceSm4BlockCore.ecb}:{})});
      return R.decryptProtected(aNode,encrypted,pass,runtime,ctl,{maximumBytes:privateKey?65536:LIMITS.input,validatePlaintext,onStep:ctl.observing?ctl.step:undefined});
    }
    // Standalone integrations with only C/PFX retain every existing CBC path.
    const result=await decryptCbcFallback(aNode,encrypted,pass,b,ctl);
    try{validatePlaintext(result);return result;}catch(e){result.fill(0);throw e;}
  }
  function attributes(n) {
    if(!n)return {der:null,friendlyName:null,localKeyId:null};
    check(n.tag===49&&n.children.length<=64&&n.raw.length<=65536,'SafeBag属性类型或大小错误。');
    const friendlyNames=[],localKeyIds=[],notes=[];
    for(const item of n.children){
      // Attributes describe evidence; they never replace actual key matching.
      const oidSeen=new Set();
      if(item.tag!==48||item.children.length!==2||item.children[0].tag!==6||item.children[1].tag!==49){notes.push('非标准属性结构已原样保留，未作为密钥关联依据');continue;}
      const [id,values]=item.children;let s;try{s=oidText(id);}catch{notes.push('无法解释的属性OID已保留');continue;}
      for(const v of values.children){
        if(s===O.friendly){
          let name=null;
          if(v.value.length<=4096){
            if(v.tag===30&&v.value.length%2===0){name='';for(let i=0;i<v.value.length;i+=2)name+=String.fromCharCode(v.value[i]*256+v.value[i+1]);}
            else if(v.tag===12){try{name=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(v.value);}catch{}}
            else if([19,22].includes(v.tag)&&v.value.every(b=>b<128))name=String.fromCharCode(...v.value);
          }
          if(name!==null)friendlyNames.push(name);else notes.push('friendlyName原值保留，当前未唯一解码');
          if(v.tag!==30)notes.push('兼容非BMPString的friendlyName属性');
        }
        if(s===O.keyId){if(v.tag===4&&v.value.length<=1024)localKeyIds.push(C.hex(v.value));else notes.push('localKeyId非通常字节表示，保留原属性而不猜值');}
      }
    }
    const names=[...new Set(friendlyNames)],ids=[...new Set(localKeyIds)];
    if(names.length>1||ids.length>1)notes.push('属性存在多个不同值，保留全部候选；不据此判定密钥配对');
    return {der:C.base64(n.raw),friendlyName:names.length===1?names[0]:null,localKeyId:ids.length===1?ids[0]:null,
      ...(notes.length?{compatibility:[...new Set(notes)],friendlyNames:names,localKeyIds:ids}:{})};
  }
  function encryptedOctets(n) {
    if(n.tag===128)return n.value;
    check(n.tag===160&&n.children.every(x=>x.tag===4),'隐式加密内容必须为完整OCTET STRING片段。');
    return cat(...n.children.map(x=>x.value));
  }
  async function open(input,pass='',options={},b=backend()) {
    password(pass);check(input instanceof Uint8Array&&input.length>0&&input.length<=LIMITS.input,'PFX须为1字节至16 MiB。');check(options.allowNoMac==null||typeof options.allowNoMac==='boolean','缺失MAC确认须为布尔值。');
    // MAC checking and parsing must see the same snapshot, including after awaits.
    input=new Uint8Array(input);b=checkedBackend(b);
    const privacy=password(options.privacyPassword??pass),ctl=control(options),r=children(ctl.parse(input));check((r.length===2||r.length===3)&&number(r[0])===3,'需要PKCS#12 v3。');const auth=dataInfo(r[1]);
    let integrity={status:'absent'},macPresent=!!r[2];
    if(macPresent){const m=children(r[2]);check(m.length===2||m.length===3,'MacData字段错误。');const d=children(m[0],2),a=algorithm(d[0]),hash=hashes[a.oid];check(hash&&(!a.param||a.param.tag===5)&&d[1].tag===4&&d[1].value.length===hash[1]&&m[1].tag===4,'MAC算法或长度未支持。');const rounds=m[2]?number(m[2]):1;
      ctl.progress('校验容器完整性');let matched=false,convention='BMPString-with-terminator';
      // Empty and absent passwords have two deployed PKCS#12 representations.
      // Try the second only for the actual empty password, and require its MAC.
      for(const emptyAsNull of pass===''?[false,true]:[false]){
        const mark=ctl.checkpoint();
        const key=await macKey(pass,m[1].value,rounds,hash,b,ctl,emptyAsNull);
        let computed;try{computed=await b.hmac(hash[0],key,auth);matched=equal(computed,d[1].value);if(matched)ctl.step({title:'PFX实际MAC完整性核对',formula:'computed = HMAC(K_MAC, AuthenticatedSafe原始字节); computed ≟ MacData.digest',principle:'MAC核对来自本次实际HMAC。通过只说明口令完整性，不说明证书链或发布者可信。失败候选不会进入学习记录。',values:[{label:'实际MAC密钥',bytes:key},{label:'AuthenticatedSafe原字节数',text:String(auth.length)},{label:'实际计算MAC',bytes:computed},{label:'原MacData值',bytes:d[1].value},{label:'一致',text:'true'}]});else ctl.rollback(mark);}finally{key.fill(0);computed?.fill(0);}
        if(matched){if(emptyAsNull){convention='legacy-empty-octets';ctl.notes.add('空口令使用零长度字节的历史表示；MAC已实际核对');}break;}
      }
      check(matched,'PFX口令错误或MAC不匹配，未提取任何材料。');integrity={status:'verified',hash:hash[0],rounds,passwordEncoding:convention};
    }else check(options.allowNoMac===true,'容器没有MacData，需明确允许无完整性校验的提取。');
    const entries=[],containers=[];let count=0,outputBytes=0;
    async function safe(raw,path,depth){check(depth<=LIMITS.depth,'SafeContents嵌套超过8层。');const bags=children(ctl.parse(raw));
      for(let i=0;i<bags.length;i++){ctl.active();check(++count<=LIMITS.bags,'SafeBag累计超过256项。');const c=children(bags[i]);check(c.length===2||c.length===3,'SafeBag字段错误。');const id=oidText(c[0]),value=explicit(c[1]),attrs=attributes(c[2]),location=path+'.'+(i+1);let der,kind;
        if(id===O.nested){containers.push({path:location,attributes:attrs});await safe(value.raw,location,depth+1);continue;}
        try{
          if(id===O.key){der=new Uint8Array(value.raw);kind='private-key';}
          else if(id===O.shrouded){const p=children(value,2);check(p[1].tag===4,'ShroudedKeyBag密文错误。');ctl.progress('解封私钥 '+location);der=await decrypt(p[0],p[1].value,privacy,b,ctl,true);kind='private-key';}
          else if(id===O.cert||id===O.crl){const p=children(value,2);check(oidText(p[0])===(id===O.cert?O.x509:O.x509crl),'证书/CRL Bag类型未支持。');const raw=explicit(p[1]);check(raw.tag===4,'证书/CRL须为OCTET STRING。');der=new Uint8Array(raw.value);kind=id===O.cert?'certificate':'crl';}
          else {der=new Uint8Array(bags[i].raw);kind='opaque-bag';ctl.notes.add('厂商或未支持SafeBag '+id+' 已完整保留，未声明解封或识别出密钥');}
          if(kind!=='opaque-bag')check(C.describe(der).kind===kind,'Bag内容与声明类型不符。');outputBytes+=der.length;check(outputBytes<=LIMITS.output,'提取材料超过32 MiB。');entries.push({path:location,kind,der,attributes:attrs,protected:id===O.shrouded,...(kind==='opaque-bag'?{bagOid:id,opaque:true}:{})});der=null;
        }finally{der?.fill(0);}
      }
    }
    try{const infos=children(ctl.parse(auth));check(infos.length<=256,'AuthenticatedSafe条目过多。');
      for(let i=0;i<infos.length;i++){ctl.active();const c=children(infos[i],2),type=oidText(c[0]);
        if(type===O.data)await safe(dataInfo(infos[i]),String(i+1),0);
        else if(type===O.encrypted){const ed=children(explicit(c[1]),2);check(number(ed[0])===0,'EncryptedData版本未支持。');const ec=children(ed[1],3);check(oidText(ec[0])===O.data,'EncryptedContentInfo内容类型未支持。');const plain=await decrypt(ec[1],encryptedOctets(ec[2]),privacy,b,ctl);try{await safe(plain,String(i+1),0);}finally{plain.fill(0);}}
        else throw Error('AuthenticatedSafe内容类型未支持：'+type);
      }
      ctl.active();ctl.step({title:'本次PFX材料提取完成',formula:'AuthenticatedSafe → 已检查的SafeBag原始DER',principle:'完整容器和声明结构成功处理后才发布上述实际计算记录。私钥与证书是否配对仍由后续真实公钥比较判断。',values:[{label:'实际材料数',text:String(entries.length)},{label:'MAC状态',text:integrity.status},{label:'trust',text:'not-evaluated'}]});ctl.commit();return {entries,containers,integrity,empty:entries.length===0,compatibility:[...ctl.notes],trust:'not-evaluated'};
    }catch(e){entries.forEach(x=>x.der.fill(0));throw e;}
  }
  const contentInfo=raw=>seq(oid(O.data),tlv(160,oct(raw)));
  function makeAttributes(name,keyId) { const a=[];if(name!=null){check(typeof name==='string'&&name.length<=1024,'名称过长。');a.push(seq(oid(O.friendly),tlv(49,tlv(30,passwordBytes(name).subarray(0,name.length*2)))));}if(keyId)a.push(seq(oid(O.keyId),tlv(49,oct(keyId))));a.sort((x,y)=>{for(let i=0;i<Math.min(x.length,y.length);i++)if(x[i]!==y[i])return x[i]-y[i];return x.length-y.length;});return a.length?tlv(49,cat(...a)):new Uint8Array(); }
  function samePublic(left,right) {
    // Use the shared canonical point comparison in both Window and PFX Worker.
    const shared=scope.WorkspaceStandardKeyFormats?.samePublic;
    if(typeof shared==='function')return shared(left,right);
    // Standalone C+PFX callers still support exact encodings and RSA NULL/absent.
    // Without a point decoder, do not misreport alternate EC encodings as unequal.
    const a=C.describe(left),b=C.describe(right);
    if(a.kind!=='public-key'||b.kind!=='public-key'||a.algorithm.oid!==b.algorithm.oid)return false;
    if(a.algorithm.oid===C.O.ec&&equal(a.algorithm.raw,b.algorithm.raw)&&!equal(a.publicBytes,b.publicBytes))throw Object.assign(Error('EC公钥表示不同，需要加载公钥规范化模块后配对。'),{code:'EC_COMPARISON_UNAVAILABLE'});
    if(!equal(a.publicBytes,b.publicBytes))return false;
    if(a.algorithm.oid===C.O.rsa)return (!a.algorithm.param||a.algorithm.param.tag===5)&&(!b.algorithm.param||b.algorithm.param.tag===5);
    return equal(a.algorithm.raw,b.algorithm.raw);
  }
  async function matchKeys(entries,derive=scope.WorkspaceStandardKeyFormats?.derivePublic,options={}) {
    const report=[],ctl=control(options);ctl.active();
    check(Array.isArray(entries)&&entries.length<=LIMITS.bags,'配对条目列表无效或超限。');
    let total=0;
    for(const entry of entries){check(entry&&entry.der instanceof Uint8Array,'配对材料须为字节。');total+=entry.der.length;}
    check(total<=LIMITS.output,'配对材料超过32 MiB。');
    entries=entries.map(entry=>({kind:entry.kind,der:new Uint8Array(entry.der)}));
    try {
    for(let i=0;i<entries.length;i++){
      if(entries[i].kind!=='private-key')continue;ctl.active();let publicKey;
      try{
        check(typeof derive==='function','当前环境未提供该私钥的公钥推导。');
        const derived=await derive(new Uint8Array(entries[i].der));ctl.active();
        check(derived instanceof Uint8Array&&derived.length<=65536,'公钥推导未返回有界字节数据。');
        publicKey=new Uint8Array(derived);
        check(C.describe(publicKey).kind==='public-key','公钥推导未返回完整SPKI。');
        const matches=[];
        for(let j=0;j<entries.length;j++){
          ctl.active();
          if(entries[j].kind==='certificate'&&samePublic(C.publicKey(entries[j].der),publicKey))matches.push(j+1);
        }
        report.push({key:i+1,status:matches.length?'matched':'no-matching-certificate',certificates:matches});
      }catch(e){
        ctl.active();if(e.name==='AbortError')throw e;
        report.push({key:i+1,status:'not-verified',reason:e.message,certificates:[]});
      }finally{if(publicKey instanceof Uint8Array)publicKey.fill(0);}
    }
    ctl.active();return report;
    } finally {entries.forEach(e=>e.der.fill(0));}
  }
  async function seal(materials,pass='',options={},b=backend()) {
    options={...options};const privacy=password(options.privacyPassword??pass);
    password(pass);b=checkedBackend(b);check(options.matchKeys==null||typeof options.matchKeys==='boolean','配对选项须为布尔值。');const encryptKeys=options.encryptKeys===true;check(options.encryptKeys==null||typeof options.encryptKeys==='boolean','私钥加密选项须为布尔值。');check(!encryptKeys||privacy.length>0,'加密私钥须提供非空密钥口令；空口令可使用明文KeyBag。');
    const rounds=options.rounds??200000;check(!encryptKeys||(Number.isSafeInteger(rounds)&&rounds>=10000&&rounds<=LIMITS.rounds),'输出PBKDF2迭代须在10000至1000000之间。');
    check(Array.isArray(materials)&&materials.length>0&&materials.length<=LIMITS.bags,'需要1至256个证书、CRL或私钥。');check(materials.reduce((n,d)=>n+(d?.length||0),0)<=LIMITS.input,'打包材料超过16 MiB。');const ctl=control(options),entries=[],bags=[];let safeBytes,auth;
    try{
      for(const raw of materials){ctl.active();check(raw instanceof Uint8Array,'打包材料须为字节。');const d=C.describe(raw),kind=d.kind;check(['certificate','crl','private-key','rsa-private-key','ec-private-key'].includes(kind),'打包仅支持证书、CRL和明文私钥。');entries.push({kind:kind.includes('private')?'private-key':kind,der:kind.includes('private')?C.toPkcs8(raw):new Uint8Array(raw)});}
      const pairs=options.matchKeys===true?await matchKeys(entries,options.derivePublic,options):[];
      const links=new Map();for(const p of pairs)if(p.status==='matched'){const existing=p.certificates.find(c=>links.has(c)),id=existing?links.get(existing):b.random(20);links.set(p.key,id);for(const c of p.certificates)if(!links.has(c))links.set(c,id);}
      for(let i=0;i<entries.length;i++){ctl.active();ctl.progress('打包对象 '+(i+1)+'/'+entries.length);const e=entries[i];let value,id;
        try{if(e.kind==='private-key'){id=encryptKeys?O.shrouded:O.key;if(encryptKeys){ctl.charge(rounds);value=await C.sealPkcs8(e.der,privacy,b,rounds);}else value=new Uint8Array(e.der);}
          else {id=e.kind==='certificate'?O.cert:O.crl;value=seq(oid(e.kind==='certificate'?O.x509:O.x509crl),tlv(160,oct(e.der)));}
          bags.push(seq(oid(id),tlv(160,value),makeAttributes('object-'+(i+1),links.get(i+1))));
        }finally{value?.fill(0);}
      }
      safeBytes=seq(...bags);auth=seq(contentInfo(safeBytes));const hash=hashes['2.16.840.1.101.3.4.2.1'],salt=b.random(16),macRounds=2048,key=await macKey(pass,salt,macRounds,hash,b,ctl);
      try{const mac=await b.hmac(hash[0],key,auth);ctl.active();return {der:seq(integer(3),contentInfo(auth),seq(seq(seq(oid('2.16.840.1.101.3.4.2.1'),tlv(5,new Uint8Array())),oct(mac)),oct(salt),integer(macRounds))),pairs,encryptedPrivateKeys:encryptKeys};}finally{key.fill(0);}
    }finally{entries.forEach(e=>e.der.fill(0));bags.forEach(a=>a.fill(0));safeBytes?.fill(0);auth?.fill(0);}
  }
  scope.WorkspacePfx=Object.freeze({open,seal,matchKeys,backend,LIMITS});
})(globalThis);
