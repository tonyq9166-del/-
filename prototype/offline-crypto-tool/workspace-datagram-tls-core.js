/* GM/T 0128-2023 §§6.3-6.5; RFC 6347 §§4.1-4.2. Offline evidence only.
 * UDP datagrams remain separate. No port heuristics, TCP-style concatenation,
 * inferred peer authentication, or unverified CBC plaintext is published. */
((scope) => {
  'use strict';
  const VERSION='20261024.2', MAX_BYTES=128*1048576, MAX_RECORDS=8192, MAX_HANDSHAKE=2*1048576, MAX_BUFFER=16*1048576;
  const VERSIONS={257:'DTLCP 1.1',65279:'DTLS 1.0',65277:'DTLS 1.2'};
  const TYPES={20:'ChangeCipherSpec',21:'Alert',22:'Handshake',23:'ApplicationData'};
  const NAMES={0:'HelloRequest',1:'ClientHello',2:'ServerHello',3:'HelloVerifyRequest',4:'NewSessionTicket',11:'Certificate',12:'ServerKeyExchange',13:'CertificateRequest',14:'ServerHelloDone',15:'CertificateVerify',16:'ClientKeyExchange',20:'Finished'};
  const need=(v,m)=>{if(!v)throw Error(m);}, u16=(a,o)=>a[o]*256+a[o+1],u24=(a,o)=>a[o]*65536+a[o+1]*256+a[o+2];
  const hex=a=>Array.from(a||[],v=>v.toString(16).padStart(2,'0')).join('');
  const unhex=s=>{need(typeof s==='string'&&/^(?:[\da-f]{2})*$/i.test(s)&&s.length<=2*MAX_HANDSHAKE,'Hex格式或长度错误');return Uint8Array.from(s.match(/../g)||[],v=>parseInt(v,16));};
  const equal=(a,b)=>{let d=a.length^b.length;for(let i=0;i<a.length;i++)d|=a[i]^(b[i]||0);return d===0;};
  const cat=(...a)=>{const n=a.reduce((s,v)=>s+v.length,0);need(n<=MAX_BYTES,'数据总量超过128 MiB');const r=new Uint8Array(n);let p=0;for(const v of a){r.set(v,p);p+=v.length;}return r;};
  const bytes=(a,max=MAX_BYTES)=>{need(a instanceof Uint8Array&&a.length<=max,'需要范围内的完整字节数组');return a;};
  const active=b=>{if(b.signal?.aborted)throw new DOMException('操作已取消','AbortError');b.checkCancelled?.();};
  const endpoint=(p,which)=>`${p[which+'Ip']||''}:${p[which+'Port']??''}`;
  function candidate(a){return a instanceof Uint8Array&&a.length>=3&&!!TYPES[a[0]]&&!!VERSIONS[u16(a,1)];}
  function datagram(a,location={}) {
    bytes(a,65535);const records=[],issues=[];if(!candidate(a))return {recognized:false,records,issues};let offset=0;
    while(offset<a.length){
      if(offset+13>a.length){issues.push(`记录头截断 @${offset}`);break;}
      const type=a[offset],version=u16(a,offset+1),length=u16(a,offset+11),end=offset+13+length;
      if(!TYPES[type]||!VERSIONS[version]){issues.push(`记录类型或版本无效 @${offset}`);break;}
      if(length>18432||end>a.length){issues.push(`记录长度无效或截断 @${offset}：声明${length}字节`);break;}
      const epoch=u16(a,offset+3),sequence=hex(a.subarray(offset+5,offset+11));
      records.push({type,typeName:TYPES[type],version,versionName:VERSIONS[version],epoch,sequence,length,offset,end,frameIndex:location.frameIndex??null,fileOffset:location.fileOffset??null,direction:location.direction||'unknown',fragment:a.slice(offset+13,end),raw:a.slice(offset,end),duplicate:false,sequenceConflict:false});
      offset=end;
    }
    return {recognized:true,records,issues,parsedBytes:offset,totalBytes:a.length,complete:offset===a.length&&!issues.length};
  }
  function vector(a,p,width,min=0,max=65535){need(p+width<=a.length,'向量长度字段截断');let n=0;for(let i=0;i<width;i++)n=n*256+a[p+i];p+=width;need(n>=min&&n<=max&&p+n<=a.length,'向量长度或边界无效');return {value:a.slice(p,p+n),next:p+n};}
  function hello(type,a) {
    bytes(a,MAX_HANDSHAKE);need(a.length>=3,'Hello消息截断');const version=u16(a,0);need(VERSIONS[version],'Hello版本不支持');
    if(type===3){const c=vector(a,2,1);need(c.next===a.length,'HelloVerifyRequest尾部有多余字节');return {version,versionName:VERSIONS[version],cookieHex:hex(c.value)};}
    need([1,2].includes(type)&&a.length>=35,'Hello消息结构错误');const session=vector(a,34,1,0,32);let p=session.next;const r={version,versionName:VERSIONS[version],randomHex:hex(a.subarray(2,34)),sessionIdHex:hex(session.value),extensions:[]};
    if(type===1){const cookie=vector(a,p,1);p=cookie.next;const suites=vector(a,p,2,2);p=suites.next;need(suites.value.length%2===0,'密码套件列表长度不是偶数');const compression=vector(a,p,1,1);p=compression.next;Object.assign(r,{cookieHex:hex(cookie.value),cipherSuites:Array.from({length:suites.value.length/2},(_,i)=>u16(suites.value,i*2)),compressionMethods:[...compression.value]});}
    else{need(p+3<=a.length,'ServerHello套件字段截断');r.cipherSuite=u16(a,p);r.compression=a[p+2];p+=3;}
    if(p<a.length){const ex=vector(a,p,2);need(ex.next===a.length,'扩展尾部有多余字节');let q=0;const seen=new Set();while(q<ex.value.length){need(q+4<=ex.value.length,'扩展头截断');const id=u16(ex.value,q),v=vector(ex.value,q+2,2);need(!seen.has(id),'重复Hello扩展');seen.add(id);r.extensions.push({type:id,dataHex:hex(v.value)});q=v.next;}}
    return r;
  }
  function certificateList(a){const list=vector(a,0,3);need(list.next===a.length,'证书列表尾部有多余字节');const out=[];let p=0;while(p<list.value.length){const v=vector(list.value,p,3,1,MAX_HANDSHAKE);out.push(v.value);p=v.next;need(out.length<=128,'证书数量超过128');}return out;}
  function fragmentHeaders(record){
    const a=record.fragment,out=[];let p=0;
    while(p<a.length){need(p+12<=a.length,'握手分片头截断');const type=a[p],length=u24(a,p+1),messageSeq=u16(a,p+4),offset=u24(a,p+6),n=u24(a,p+9);need(NAMES[type]&&(type!==4||record.version!==257)&&length<=MAX_HANDSHAKE&&offset+n<=length&&p+12+n<=a.length,'握手分片类型、长度或范围无效');need(n>0||length===0,'非空握手消息含空分片');out.push({type,length,messageSeq,offset,bytes:a.slice(p+12,p+12+n),recordOffset:record.offset+13+p});p+=12+n;}
    return out;
  }
  function reassemble(records,issues,authenticated=false,ignoreHelloRequest=false){
    const map=new Map();let allocated=0,fragmentCount=0;
    for(const r of records){if(r.type!==22||(r.epoch!==0&&!(authenticated&&r.authenticated===true))||r.duplicate||r.sequenceConflict)continue;let parts;try{parts=fragmentHeaders(r);}catch(e){issues.push(`帧${r.frameIndex}：${e.message}`);continue;}
      for(const f of parts){if(ignoreHelloRequest&&f.type===0)continue;need(++fragmentCount<=32768,'握手重组分片总数超过32768；未截断或声明完整');const key=`${r.direction}|${r.epoch}|${f.messageSeq}`;let m=map.get(key);
        if(!m){need(map.size<MAX_RECORDS,'握手重组消息超过8192；未截断或声明完整');allocated+=f.length*2;need(allocated<=MAX_BUFFER,'握手重组缓冲超过16 MiB；未截取为完整消息');m={type:f.type,name:NAMES[f.type],length:f.length,messageSeq:f.messageSeq,epoch:r.epoch,direction:r.direction,body:new Uint8Array(f.length),mask:new Uint8Array(f.length),filled:0,fragments:[],conflict:false};map.set(key,m);}
        need(m.fragments.length<MAX_RECORDS,'单条握手消息分片超过8192；未截断或声明完整');
        if(m.type!==f.type||m.length!==f.length){m.conflict=true;issues.push(`握手消息${f.messageSeq}类型或总长度冲突`);continue;}
        let overlap=0;for(let i=0;i<f.bytes.length;i++){const j=f.offset+i;if(m.mask[j]){overlap++;if(m.body[j]!==f.bytes[i])m.conflict=true;}else{m.mask[j]=1;m.body[j]=f.bytes[i];m.filled++;}}
        m.fragments.push({frameIndex:r.frameIndex,recordOffset:f.recordOffset,offset:f.offset,length:f.bytes.length,overlapBytes:overlap,sequence:r.sequence});
      }
    }
    const sm9Epochs=new Set();for(const m of map.values())if(m.type===2&&m.filled===m.length&&!m.conflict)try{const h=hello(2,m.body);if(h.version===257&&[0xe015,0xe055,0xe017,0xe057].includes(h.cipherSuite))sm9Epochs.add(m.epoch);}catch{}
    return [...map.values()].map(m=>{delete m.mask;m.complete=m.filled===m.length&&!m.conflict;if(!m.complete)issues.push(`方向${m.direction}握手${m.messageSeq}：${m.conflict?'分片内容冲突':`缺少${m.length-m.filled}字节`}`);if(m.complete){try{if([1,2,3].includes(m.type))m.hello=hello(m.type,m.body);if(m.type===11){if(sm9Epochs.has(m.epoch)){need(m.body.length<=131072,'SM9标识与公共参数超过128KiB');const id=vector(m.body,0,2,1,65535),params=vector(m.body,id.next,3,1,131072);need(params.next===m.body.length,'SM9标识公共参数向量有尾部数据');m.certificates=[];}else m.certificates=certificateList(m.body);}}catch(e){m.complete=false;m.error=e.message;issues.push(`${m.name}：${e.message}`);}}return m;}).sort((a,b)=>a.direction.localeCompare(b.direction)||a.messageSeq-b.messageSeq);
  }
  function cookieEvidence(messages){
    const clients=messages.filter(m=>m.complete&&m.type===1),requests=messages.filter(m=>m.complete&&m.type===3);
    if(!requests.length)return {status:'not-observed',matched:null,parametersSame:null,authenticated:false,note:'未观察到Cookie挑战；规范允许省略，不能据此判失败。'};
    const request=requests.at(-1),second=clients.find(m=>m.hello.cookieHex===request.hello.cookieHex&&m.hello.cookieHex&&m.direction!==request.direction),first=clients.find(m=>!m.hello.cookieHex&&m.direction!==request.direction);
    const compare=h=>{const {cookieHex,extensions,...base}=h;return JSON.stringify(base);};
    return {status:second?'echo-matched':'echo-not-observed',matched:!!second,parametersSame:first&&second?compare(first.hello)===compare(second.hello):null,authenticated:false,note:'仅比较实捕获Cookie及Hello参数；未持有服务端Cookie密钥，未验证其HMAC。'};
  }
  function analyze(frames,backend={}){
    need(Array.isArray(frames),'需要完整帧数组');const groups=new Map(),currentGroups=new Map();let size=0,count=0;
    for(const frame of frames){active(backend);const p=frame.parsed||{},a=p.payload;if(p.layer4!=='UDP'||!candidate(a))continue;size+=a.length;need(size<=MAX_BYTES,'数据报解析总量超过128 MiB');const from=endpoint(p,'src'),to=endpoint(p,'dst'),key=`${frame.sectionId??0}:${frame.interfaceId??0}|${[from,to].sort().join('|')}`;const r=datagram(a,{frameIndex:frame.index??null,fileOffset:frame.offset??null,direction:from});let initialHello='';for(const row of r.records)if(row.epoch===0&&row.type===22){try{const part=fragmentHeaders(row).find(f=>f.type===1&&f.messageSeq===0&&f.offset===0&&f.bytes.length===f.length);if(part&&!hello(1,part.bytes).cookieHex)initialHello=from+'|'+hex(part.bytes);}catch{/* malformed messages retain their parser issues below */}}let g=currentGroups.get(key);if(!g||initialHello&&g.initialHello&&initialHello!==g.initialHello){const association=groups.size+1;g={key:key+'|association='+association,initialHello,frames:[],records:[],issues:[],endpoints:[from,to],packetBytes:0};groups.set(g.key,g);currentGroups.set(key,g);}else if(initialHello&&!g.initialHello)g.initialHello=initialHello;g.frames.push(frame);g.packetBytes+=a.length;g.records.push(...r.records);g.issues.push(...r.issues.map(s=>`帧${frame.index??'?'}：${s}`));count+=r.records.length;need(count<=MAX_RECORDS,'数据报记录超过8192条；未把截断结果声明为完整');}
    for(const g of groups.values()){
      active(backend);const seen=new Map();for(const r of g.records){const key=`${r.direction}|${r.epoch}|${r.sequence}`;if(seen.has(key)){const old=seen.get(key);r.duplicate=equal(r.raw,old.raw);if(!r.duplicate){old.sequenceConflict=r.sequenceConflict=true;g.issues.push(`帧${r.frameIndex}：同方向epoch/序号的记录内容冲突`);}}else seen.set(key,r);}
      g.messages=reassemble(g.records,g.issues);const ch=g.messages.find(m=>m.complete&&m.type===1),sh=g.messages.find(m=>m.complete&&m.type===2);g.client=ch?.direction||((sh&&g.endpoints.find(e=>e!==sh.direction))||null);g.server=sh?.direction||((ch&&g.endpoints.find(e=>e!==ch.direction))||null);if(ch&&sh&&ch.direction===sh.direction){g.client=g.server=null;g.issues.push('同方向出现ClientHello和ServerHello，角色不确定');}
      const versions=new Set(g.records.map(r=>r.version));g.version=sh?.hello.version||ch?.hello.version||g.records[0]?.version;g.protocol=VERSIONS[g.version]||'未知数据报版本';if(versions.size>1)g.issues.push('同端点组观察到多个记录版本，未视为单一已协商版本');g.clientHello=ch?.hello||null;g.serverHello=sh?.hello||null;g.cookie=cookieEvidence(g.messages);if(g.cookie.parametersSame===false)g.issues.push('Cookie后ClientHello参数发生变化');
      g.complete=g.issues.length===0;g.cryptographicAuthentication='not-executed';g.handshakeComplete=null;g.certificateTrust='not-evaluated';
    }
    return [...groups.values()];
  }
  const PROFILES=Object.freeze({
    'SM4-GCM':{cipher:'SM4',mode:'GCM',keyBytes:[16],hash:'SM3'},
    'SM4-CBC-SM3':{cipher:'SM4',mode:'CBC',keyBytes:[16],hash:'SM3',macBytes:32},
    'SM4-CBC-SHA256':{cipher:'SM4',mode:'CBC',keyBytes:[16],hash:'SHA-256',macBytes:32},
    'AES-GCM':{cipher:'AES',mode:'GCM',keyBytes:[16,32],hash:'SHA-256'},
    'AES-CCM':{cipher:'AES',mode:'CCM',keyBytes:[16,32],hash:'SHA-256',tagBytes:16,fixedIvBytes:4},
    'AES-CCM-8':{cipher:'AES',mode:'CCM',keyBytes:[16,32],hash:'SHA-256',tagBytes:8,fixedIvBytes:4},
    'CHACHA20-POLY1305':{cipher:'ChaCha20',mode:'CHACHA20-POLY1305',keyBytes:[32],hash:'SHA-256',tagBytes:16,fixedIvBytes:12},
    'AES-CBC-SHA':{cipher:'AES',mode:'CBC',keyBytes:[16,32],hash:'SHA-1',macBytes:20},
    'AES-CBC-SHA256':{cipher:'AES',mode:'CBC',keyBytes:[16,32],hash:'SHA-256',macBytes:32},
    'AES-CBC-SHA384':{cipher:'AES',mode:'CBC',keyBytes:[32],hash:'SHA-384',macBytes:48}
  });
  function validateConfig(c){need(c&&typeof c==='object'&&!Array.isArray(c)&&Object.keys(c).every(k=>['profile','keyHex','macKeyHex','fixedIvHex','compression','encryptThenMac','truncatedHmac'].includes(k)),'记录参数含未知字段');const p=PROFILES[c.profile];need(p,'不支持此记录保护配置');const key=unhex(c.keyHex||'');need(p.keyBytes.includes(key.length),'记录工作密钥长度错误');need(!c.compression,'当前记录核验不支持协商压缩');for(const name of ['encryptThenMac','truncatedHmac'])need(c[name]===undefined||typeof c[name]==='boolean','记录保护扩展参数需要布尔值');need(p.mode==='CBC'||!c.encryptThenMac&&!c.truncatedHmac,'AEAD不能套用CBC的EtM或截短HMAC');if(p.mode!=='CBC')need(unhex(c.fixedIvHex||'').length===(p.fixedIvBytes||4)&&!c.macKeyHex,`${p.mode}需要${p.fixedIvBytes||4}字节固定IV且没有MAC密钥`);else need(unhex(c.macKeyHex||'').length===p.macBytes&&!c.fixedIvHex,'CBC需要完整长度MAC工作密钥；IV从每条记录提取');return p;}
  const little=a=>{let n=0n;for(let i=a.length-1;i>=0;i--)n=(n<<8n)|BigInt(a[i]);return n;};
  const littleBytes=(n,size)=>{const a=new Uint8Array(size);for(let i=0;i<size;i++){a[i]=Number(n&255n);n>>=8n;}return a;};
  // RFC7748 §§5/6.2. Exact X448 Montgomery ladder for offline analysis on
  // hosts without X448 WebCrypto. BigInt is not a constant-time facility.
  async function x448(privateKey,publicU,backend={}){
    bytes(privateKey,56);bytes(publicU,56);need(privateKey.length===56&&publicU.length===56,'X448私钥与公钥必须各为56字节');active(backend);
    const scalar=privateKey.slice();scalar[0]&=252;scalar[55]|=128;const k=little(scalar),p=(1n<<448n)-(1n<<224n)-1n,mod=n=>{const r=n%p;return r<0n?r+p:r;},x1=little(publicU)%p;let x2=1n,z2=0n,x3=x1,z3=1n,swap=0n;
    try{for(let t=447;t>=0;t--){if(t%32===31){active(backend);await new Promise(resolve=>setTimeout(resolve,0));active(backend);}const bit=(k>>BigInt(t))&1n;swap^=bit;if(swap){[x2,x3]=[x3,x2];[z2,z3]=[z3,z2];}swap=bit;const a=mod(x2+z2),aa=mod(a*a),b=mod(x2-z2),bb=mod(b*b),e=mod(aa-bb),c=mod(x3+z3),d=mod(x3-z3),da=mod(d*a),cb=mod(c*b);x3=mod((da+cb)**2n);z3=mod(x1*mod((da-cb)**2n));x2=mod(aa*bb);z2=mod(e*mod(aa+39081n*e));}
      if(swap){[x2,x3]=[x3,x2];[z2,z3]=[z3,z2];}let power=p-2n,base=z2,inverse=1n;while(power){if(power&1n)inverse=mod(inverse*base);base=mod(base*base);power>>=1n;}active(backend);return littleBytes(mod(x2*inverse),56);
    }finally{scalar.fill(0);}
  }
  function trace(b,step){try{b.traceStep?.(step);}catch{/* A passive observer never changes authentication. */}}
  // RFC8439 2.5/2.8: bounded offline verification, not a constant-time module.
  function poly1305(input,key){
    bytes(input,16448);bytes(key,32);need(key.length===32,'Poly1305需要32字节一次性密钥');
    const r=little(key.subarray(0,16))&0x0ffffffc0ffffffc0ffffffc0fffffffn,s=little(key.subarray(16)),p=(1n<<130n)-5n,samples=[];let acc=0n,index=0;
    for(let at=0;at<input.length;at+=16){const part=input.subarray(at,at+16),n=little(part)+(1n<<BigInt(8*part.length));acc=((acc+n)*r)%p;index++;if(index<=2||at+16>=input.length)samples.push({index,input:hex(part),n:n.toString(16),acc:acc.toString(16)});}
    return {tag:littleBytes((acc+s)&((1n<<128n)-1n),16),r:r.toString(16),s:s.toString(16),samples,blocks:index};
  }
  function chacha20Poly1305Open(key,nonce,data,associated,tag,block,backend={}){
    bytes(key,32);bytes(nonce,12);bytes(data,16384);bytes(associated,32);bytes(tag,16);need(key.length===32&&nonce.length===12&&tag.length===16,'ChaCha20-Poly1305密钥、Nonce或Tag长度错误');need(typeof block==='function','ChaCha20分组原语未就绪');need(Math.ceil(data.length/64)<=0xffffffff,'ChaCha20消息越过32位计数器上限');active(backend);
    const first=block(key,nonce,0);bytes(first,64);need(first.length===64,'ChaCha20原语输出长度错误');const otk=first.slice(0,32);first.fill(0);let expected,plain;
    try{
      const macInput=cat(associated,new Uint8Array((16-associated.length%16)%16),data,new Uint8Array((16-data.length%16)%16),littleBytes(BigInt(associated.length),8),littleBytes(BigInt(data.length),8)),observed=poly1305(macInput,otk);expected=observed.tag;need(equal(expected,tag),'记录认证失败');active(backend);
      plain=new Uint8Array(data.length);for(let at=0;at<data.length;at+=64){active(backend);const stream=block(key,nonce,1+at/64);bytes(stream,64);need(stream.length===64,'ChaCha20原语输出长度错误');for(let j=0;j<Math.min(64,data.length-at);j++)plain[at+j]=data[at+j]^stream[j];stream.fill(0);}active(backend);
      trace(backend,{title:'本次ChaCha20-Poly1305实际认证',formula:'OTK=ChaCha20(K,nonce,0)[0:32]; r=clamp(OTK[0:16]); s=OTK[16:32]',principle:'完整Tag通过后才发布本次一次性密钥和解密过程；消息使用计数器1起的密钥流。',values:[{label:'实际Nonce',text:hex(nonce)},{label:'实际一次性密钥',text:hex(otk)},{label:'clamp后的r（整数Hex）',text:observed.r},{label:'s（整数Hex）',text:observed.s}]});
      trace(backend,{title:'本次Poly1305实际累加与标签',formula:'accᵢ=((accᵢ₋₁+LE(blockᵢ)+2^(8·len(blockᵢ)))·r) mod (2^130−5); Tag=LE128(acc+s)',principle:'记录本次真实首两块与末块的累加值；较长输入仅保留前2048字节，完整数据仍参与实际认证。',values:[{label:'实际Poly1305输入（'+macInput.length+'字节）',text:hex(macInput.subarray(0,2048))+(macInput.length>2048?'…（仅显示前2048字节）':'')},{label:'实际块数',text:String(observed.blocks)},{label:'实际累加采样',text:JSON.stringify(observed.samples)},{label:'计算Tag',text:hex(expected)},{label:'收到Tag',text:hex(tag)}]});
      if(observed.blocks>observed.samples.length)trace(backend,{omittedSteps:observed.blocks-observed.samples.length,reason:'Poly1305累加仅采集首两块和末块'});return plain;
    }catch(e){plain?.fill(0);throw e;}finally{otk.fill(0);expected?.fill(0);}
  }
  function recordSequence(record){return record.tcpSequence||record.raw.subarray(3,11);}
  function macHeader(record,length){need(Number.isInteger(length)&&length>=0&&length<=18432,'MAC头长度超出范围');const result=new Uint8Array(13);result.set(recordSequence(record));result[8]=record.type;result[9]=record.version>>>8;result[10]=record.version&255;result[11]=length>>>8;result[12]=length&255;return result;}
  function aad(record,length){need(Number.isInteger(length)&&length>=0&&length<=16384,'记录明文长度超过2^14');return macHeader(record,length);}
  function negotiatedProtection(ch,sh,profile,previous=null){
    const p=PROFILES[profile];need(ch&&sh&&p,'缺少实际双方Hello或记录保护配置');const result={};
    if(sh.version!==257){const client=ch.extensions?.find(e=>e.type===0xff01),server=sh.extensions?.find(e=>e.type===0xff01),scsv=ch.cipherSuites?.includes(0x00ff);for(const [who,e]of [['客户端',client],['服务端',server]])if(e){const body=unhex(e.dataHex);need(body.length>=1&&body[0]===body.length-1,who+'安全重握手绑定向量长度错误');if(!previous)need(body.length===1,who+'携带前一轮Finished绑定；请提供后续轮主密钥并核验前轮');}if(previous){need(previous.secure===true,'前轮未协商安全重握手，不能将新轮绑定为同一已认证关联');need(!scsv&&client&&server,'安全重握手必须包含双方绑定扩展且客户端不能发送SCSV');need(client.dataHex==='0c'+previous.client&&server.dataHex==='18'+previous.client+previous.server,'安全重握手与前轮实际双方Finished绑定不一致');}else if(server)need(client||scsv,'服务端安全重握手扩展未由客户端扩展或SCSV提出');need(sh.cipherSuite!==0x00ff,'安全重握手SCSV不是可协商密码套件');}

    for(const [id,name]of [[22,'encryptThenMac'],[4,'truncatedHmac']]){const a=ch.extensions?.find(e=>e.type===id),b=sh.extensions?.find(e=>e.type===id);if(a)need(a.dataHex==='','客户端记录扩展必须为空');if(b){need(b.dataHex===''&&a,'服务端扩展为空且必须由客户端先提出');need(sh.version!==257,'DTLCP此记录扩展尚缺正式配置依据');if(name==='encryptThenMac')need(p.mode==='CBC','AEAD不能协商Encrypt-then-MAC');if(p.mode==='CBC')result[name]=true;}}
    if(previous?.encryptThenMacEver&&p.mode==='CBC')need(result.encryptThenMac===true,'重握手不能将Encrypt-then-MAC降级为MAC-then-encrypt（包括经AEAD中转）');
    return result;
  }
  async function decryptRecord(record,config,backend={}){
    active(backend);const parsed=datagram(bytes(record.raw,65535),record);need(parsed.complete&&parsed.records.length===1,'核验需要完整的单条数据报记录');const r=parsed.records[0];need(r.epoch>0,'epoch 0为明文记录，不执行加密记录核验');return decryptParsed(r,config,backend);
  }
  // RFC5246 TCP records carry five bytes, not the DTLS epoch/48-bit sequence.
  // The caller supplies the actual per-direction uint64 counter reset at CCS.
  async function decryptTlsRecord(record,config,backend={}){
    active(backend);const raw=bytes(record?.raw,18437).slice();need(raw.length>=5&&[21,22,23,24].includes(raw[0])&&[0x0303,0x0101].includes(u16(raw,1))&&u16(raw,3)===raw.length-5&&raw.length-5<=18432,'需要完整TLS1.2/TLCP1.1五字节头记录');need(typeof record.sequence==='string'&&/^[\da-f]{16}$/i.test(record.sequence),'TCP保护记录需要明确64位方向序号');const r={transport:'TCP',raw,fragment:raw.slice(5),type:raw[0],version:u16(raw,1),sequence:record.sequence.toLowerCase(),tcpSequence:unhex(record.sequence)};return decryptParsed(r,config,backend);
  }
  async function decryptParsed(r,config,backend){
    const p=validateConfig(config);need(r.version===257?p.cipher==='SM4':['AES','ChaCha20'].includes(p.cipher),'所选工作密钥算法与协议不匹配');need(!(r.version===65279&&p.mode!=='CBC'),'DTLS 1.0不支持当前AEAD配置');const key=unhex(config.keyHex),macKey=unhex(config.macKeyHex||'');let plain,padded,nonce,associated;const pending=[];let omittedSteps=0;
    const capture=step=>{if(Number.isSafeInteger(step?.omittedSteps)&&step.omittedSteps>0){omittedSteps+=step.omittedSteps;return;}if(pending.length<32)pending.push({title:String(step.title||''),formula:String(step.formula||''),principle:String(step.principle||''),values:(step.values||[]).map(v=>({label:String(v.label||''),text:v.bytes instanceof Uint8Array?hex(v.bytes):String(v.text||'')}))});else omittedSteps++;};
    try{
      if(p.mode==='GCM'){
        need(r.fragment.length>=24,'GCM记录缺少显式Nonce或Tag');nonce=cat(unhex(config.fixedIvHex),r.fragment.slice(0,8));associated=aad(r,r.fragment.length-24);need(typeof backend.gcmDecrypt==='function','GCM认证解密引擎未就绪');plain=await backend.gcmDecrypt(p.cipher,key,nonce,r.fragment.slice(8,-16),associated,r.fragment.slice(-16));bytes(plain,16384);need(plain.length===r.fragment.length-24,'GCM引擎输出长度错误');
      }else if(p.mode==='CCM'){
        need(r.fragment.length>=8+p.tagBytes,'CCM记录缺少显式Nonce或Tag');nonce=cat(unhex(config.fixedIvHex),r.fragment.slice(0,8));associated=aad(r,r.fragment.length-8-p.tagBytes);need(typeof backend.ccmDecrypt==='function','CCM认证解密引擎未就绪');plain=await backend.ccmDecrypt(p.cipher,key,nonce,r.fragment.slice(8,-p.tagBytes),associated,r.fragment.slice(-p.tagBytes),capture);bytes(plain,16384);need(plain.length===r.fragment.length-8-p.tagBytes,'CCM引擎输出长度错误');
      }else if(p.mode==='CHACHA20-POLY1305'){
        need(r.fragment.length>=16,'ChaCha20-Poly1305记录缺少Tag');nonce=unhex(config.fixedIvHex);const sequence=recordSequence(r);for(let i=0;i<8;i++)nonce[i+4]^=sequence[i];associated=aad(r,r.fragment.length-16);plain=chacha20Poly1305Open(key,nonce,r.fragment.slice(0,-16),associated,r.fragment.slice(-16),backend.chacha20Block,{...backend,traceStep:capture});
      }else{
        const tagBytes=config.truncatedHmac?10:p.macBytes,etm=!!config.encryptThenMac;let ciphertext=r.fragment;
        need(typeof backend.cbcNoPadding==='function'&&typeof backend.hmac==='function','CBC/HMAC核验引擎未就绪');
        if(etm){
          need(ciphertext.length>=32+tagBytes&&(ciphertext.length-tagBytes)%16===0,'EtM记录需要显式IV、完整分组和协商长度MAC');ciphertext=r.fragment.subarray(0,-tagBytes);associated=macHeader(r,ciphertext.length);
          const full=await backend.hmac(p.hash,macKey,cat(associated,ciphertext));bytes(full,p.macBytes);need(full.length===p.macBytes&&equal(full.subarray(0,tagBytes),r.fragment.subarray(-tagBytes)),'记录认证失败');active(backend);
          capture({title:'本次CBC Encrypt-then-MAC实际验证',formula:'Tag=HMAC(MAC_key,epoch||sequence||type||version||uint16(IV+ciphertext.length)||IV||ciphertext)[0:tag_length]',principle:'先核验密文和显式IV的MAC；失败时不调用CBC解密。截短时只传输实际完整HMAC的前10字节。',values:[{label:'实际MAC头',text:hex(associated)},{label:'实际完整HMAC',text:hex(full)},{label:'收到MAC',text:hex(r.fragment.subarray(-tagBytes))}]});full.fill(0);
        }else need(ciphertext.length>=32&&ciphertext.length%16===0,'CBC记录需要16字节显式IV和完整分组');
        nonce=ciphertext.slice(0,16);padded=await backend.cbcNoPadding(p.cipher,key,nonce,ciphertext.slice(16));bytes(padded,18432);need(padded.length===ciphertext.length-16,'CBC引擎输出长度错误');active(backend);
        const padding=padded.at(-1),end=padded.length-padding-1;let invalid=end<(etm?0:tagBytes)?1:0;for(let i=0;i<256&&i<padded.length;i++)if(i<=padding)invalid|=padded[padded.length-1-i]^padding;
        const n=Math.max(0,end-(etm?0:tagBytes));need(n<=16384,'记录明文长度超过2^14');
        if(!etm){associated=aad(r,n);const full=await backend.hmac(p.hash,macKey,cat(associated,padded.subarray(0,n)));bytes(full,p.macBytes);invalid|=full.length^p.macBytes;invalid|=equal(full.subarray(0,tagBytes),padded.subarray(n,n+tagBytes))?0:1;capture({title:'本次CBC MAC-then-encrypt实际验证',formula:'Tag=HMAC(MAC_key,epoch||sequence||type||version||uint16(plaintext.length)||plaintext)[0:tag_length]',principle:'检查本次实际CBC填充与HMAC。截短标签不改变MAC密钥长度或PRF；失败不发布候选明文或轨迹。',values:[{label:'实际MAC头',text:hex(associated)},{label:'实际完整HMAC',text:hex(full)},{label:'收到MAC',text:hex(padded.subarray(n,n+tagBytes))}]});full.fill(0);}
        need(invalid===0,'记录认证失败');plain=padded.slice(0,n);
      }
      active(backend);for(const step of pending)trace(backend,r.transport==='TCP'&&step.formula?{...step,formula:step.formula.replace('epoch||sequence','uint64(sequence)')}:step);if(omittedSteps)trace(backend,{omittedSteps,reason:'记录认证计算按32步预算采样；完整计算仍已执行'});return {schema:r.transport==='TCP'?'oct.tls-record.v1':'oct.datagram-record.v1',profile:config.profile,authenticated:true,plaintext:plain.slice(),plaintextBytes:plain.length,...(r.transport==='TCP'?{}:{epoch:r.epoch}),sequence:r.sequence,type:r.type,version:r.version,nonceHex:hex(nonce),aadHex:hex(associated),recordHex:hex(r.raw),...(config.encryptThenMac||config.truncatedHmac?{recordProtection:{encryptThenMac:!!config.encryptThenMac,truncatedHmac:!!config.truncatedHmac}}:{}),trust:'not-evaluated',handshakeCompleted:null};
    }catch(error){if(error.name==='AbortError')throw error;if(/引擎|参数|长度|需要|不支持|格式|范围|超过/.test(error.message))throw error;throw Error('记录认证失败；未输出候选明文。');}
    finally{key.fill(0);macKey.fill(0);plain?.fill(0);padded?.fill(0);}
  }
  scope.WorkspaceDatagramTls=Object.freeze({VERSION,MAX_BYTES,MAX_RECORDS,PROFILES,VERSIONS,NAMES,candidate,datagram,hello,certificateList,analyze,validateConfig,negotiatedProtection,decryptRecord,decryptTlsRecord,reassemble,fragmentHeaders,hex,unhex,chacha20Poly1305Open,x448});
})(globalThis);
