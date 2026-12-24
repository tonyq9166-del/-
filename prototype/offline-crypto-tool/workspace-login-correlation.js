/* Cross-source byte evidence. Matching is not signature verification or proof
 * of login success. Original coordinates and reversible encodings are retained.
 */
((scope)=>{'use strict';
const P=scope.WorkspaceProtocolEvidence,E=new TextEncoder(),D=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}),MAX=16*1048576;
const check=(v,m)=>{if(!v)throw Error(m);},hex=P.hex,cat=P.cat;
function binaryString(a){let s='';for(let i=0;i<a.length;i+=8192)s+=String.fromCharCode(...a.subarray(i,i+8192));return s;}
const base64=a=>btoa(binaryString(a));
function unbase64(s){const compact=s.replace(/\s+/g,'').replace(/-/g,'+').replace(/_/g,'/');if(!compact||compact.length%4===1||!/^[A-Za-z0-9+/]*={0,2}$/.test(compact))return null;try{const data=Uint8Array.from(atob(compact),c=>c.charCodeAt(0));return base64(data).replace(/=+$/,'')===compact.replace(/=+$/,'')?data:null;}catch{return null;}}
function scalarText(value){
 check(typeof value==='string','证据字段须为字符串');
 for(let i=0;i<value.length;i++){const c=value.charCodeAt(i);if(c>=0xd800&&c<=0xdbff){const next=value.charCodeAt(++i);check(next>=0xdc00&&next<=0xdfff,'证据文本含未配对Unicode代理项，未替换字节');}else check(c<0xdc00||c>0xdfff,'证据文本含未配对Unicode代理项，未替换字节');}return value;
}
function uniqueJson(text){
 const result=JSON.parse(text);let p=0,count=0;
 const ws=()=>{while(p<text.length&&/[\x20\t\r\n]/.test(text[p]))p++;};
 const string=()=>{const start=p++;while(p<text.length){const c=text[p++];if(c==='"')return JSON.parse(text.slice(start,p));if(c==='\\')p++;}throw Error('JSON字符串截断');};
 function visit(depth){check(depth<=256&&++count<=1000000,'JSON结构超过证据解析预算');ws();
  if(text[p]==='"'){string();return;}
  if(text[p]==='{'){p++;ws();const keys=new Set();if(text[p]==='}'){p++;return;}for(;;){ws();const k=string();if(keys.has(k))throw Object.assign(Error('证据JSON含重复字段 '+k.slice(0,80)+'，未选择其中任意一项'),{code:'AMBIGUOUS_JSON'});keys.add(k);ws();p++;visit(depth+1);ws();if(text[p++]==='}')return;}}
  else if(text[p]==='['){p++;ws();if(text[p]===']'){p++;return;}for(;;){visit(depth+1);ws();if(text[p++]===']')return;}}
  else{const m=/^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(text.slice(p));check(m,'JSON标记无效');p+=m[0].length;}
 }
 visit(0);return result;
}
function formComponent(value){
 const a=E.encode(scalarText(value.replace(/\+/g,' '))),out=[];
 for(let i=0;i<a.length;i++){const pair=String.fromCharCode(a[i+1]||0,a[i+2]||0);if(a[i]===37&&/^[0-9a-f]{2}$/i.test(pair)){out.push(parseInt(pair,16));i+=2;}else out.push(a[i]);}
 return new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(Uint8Array.from(out));
}
function variants(value,minimum=16){scalarText(value);const out=[{bytes:E.encode(value),encoding:'utf8'}];const pem=value.match(/^\s*-----BEGIN ([A-Z0-9 ]+)-----\s*([A-Za-z0-9+/=\s]+)-----END \1-----\s*$/);if(pem){const bytes=unbase64(pem[2]);if(bytes)out.push({bytes,encoding:'pem'});return out;}const s=value.trim();if(s.length>=Math.max(2,minimum*2)&&s.length%2===0&&/^[\da-f]+$/i.test(s))out.push({bytes:P.unhex(s),encoding:'hex'});if(s.length>=Math.max(2,Math.ceil(minimum*4/3))){const bytes=unbase64(s);if(bytes&&bytes.length>=minimum)out.push({bytes,encoding:'base64'});}return out;}
function roleFor(path){if(/^(?:identity|user[-_ ]?id|sm[29][-_ ]?(?:user[-_ ]?)?(?:id|identity|identifier)|用户标识|SM[29]用户标识)$/i.test(path))return 'identity';return /cert(ificate)?|证书/i.test(path)?'certificate':/public.?key|pubkey|master.?public|公钥/i.test(path)?'public-key':/signature|sign(value|data)?$|签名值/i.test(path)?'signature':/digest|hash|摘要/i.test(path)?'digest':/nonce|challenge|random|随机数/i.test(path)?'challenge':/message|original|plaintext|sign.?text|原文/i.test(path)?'message':'data';}
function harMaterials(input,sourceId,entryOffset=0){
 const text=typeof input==='string'?input:D.decode(input);check(E.encode(text).length<=MAX,'HAR超过16MiB');
 const har=uniqueJson(text.replace(/^\uFEFF/,'')),entries=har.log?.entries;check(Array.isArray(entries)&&entries.length<=10000,'需要HAR log.entries，最多10000条');
 const materials=[],issues=[],bodyIssues=[],bodyRecords=[];let count=0;
 function walk(v,path,context,depth=0){
  check(depth<=12&&++count<=100000,'HAR字段深度或总数超限');
  if(typeof v==='string'){
   if(v.length>65536){issues.push(path+' 字段超过64KiB候选上限，未提取');return;}
   const role=roleFor(context.fieldName||path);let decoded;
   try{decoded=variants(v,role==='data'?16:1);}catch(error){issues.push(path+' '+error.message);return;}
   const exact=context.jsonFields?.get(context.jsonPath);
   for(const a of decoded){
    if((a.bytes.length<16&&role==='data')||a.bytes.length>65536)continue;
    materials.push({...a,sourceId,kind:P.certificateShape(a.bytes)?'certificate':role,location:{coordinate:'har-json',path,entryIndex:context.entryIndex,url:context.url,side:context.side,fieldName:context.fieldName||'',encoding:a.encoding,sourceText:v,
     ...(context.bodyEncoding?{bodyEncoding:context.bodyEncoding}:{}),
     ...(context.bodySourcePath?{bodySourcePath:context.bodySourcePath,sourceEncoding:context.sourceEncoding||'',encodingInferred:context.encodingInferred===true,processingChain:context.processingChain||[]}:{}),
     ...(exact?{jsonPath:exact.path,jsonLiteral:exact.jsonLiteral,jsonRange:{...exact.jsonRange},jsonRangeUnit:exact.jsonRangeUnit}:{}),
    },context:context.entryIndex});check(materials.length<=4096,'HAR候选字段超过4096');
   }return;
  }
  if(Array.isArray(v)){v.forEach((x,i)=>walk(x,`${path}[${i}]`,{...context,...(context.jsonPath?{jsonPath:`${context.jsonPath}[${i}]`}:{})},depth+1));return;}
  if(v&&typeof v==='object')for(const [k,x]of Object.entries(v))walk(x,`${path}[${JSON.stringify(k)}]`,{...context,fieldName:k,...(context.jsonPath?{jsonPath:/^[A-Za-z_$][\w$]*$/.test(k)?`${context.jsonPath}.${k}`:`${context.jsonPath}[${JSON.stringify(k)}]`}:{})},depth+1);
 }
 entries.forEach((entry,index)=>{index+=entryOffset;for(const side of ['request','response']){
  const object=entry[side]||{},context={entryIndex:index+1,url:entry.request?.url||'',side},prefix=`log.entries[${index}].${side}`;
  for(const field of ['queryString','headers','cookies'])for(const [i,pair]of (Array.isArray(object[field])?object[field]:[]).entries())if(typeof pair.value==='string')walk(pair.value,`${prefix}.${field}[${i}].value`,{...context,fieldName:pair.name||''});
  const body=side==='request'?object.postData:object.content;if(!body)continue;
  if(body.params!=null&&!Array.isArray(body.params))issues.push(prefix+' 正文params不是数组，未猜测字段');
  for(const [i,pair]of (Array.isArray(body.params)?body.params:[]).entries())if(typeof pair.value==='string')walk(pair.value,`${prefix}.${side==='request'?'postData':'content'}.params[${i}].value`,{...context,fieldName:pair.name||''});
  let value=body.text;const path=`${prefix}.${side==='request'?'postData':'content'}.text`;
  if(value===undefined)continue;
  const before=materials.length,beforeCount=count;
  try{
   check(typeof value==='string'&&value.length<=MAX,'正文text不是字符串或超过16MiB，未作为原文字节');
   const shared=scope.WorkspaceHarJson;
   if(shared?.structuredBody){
    const mime=body.mimeType||(Array.isArray(object.headers)?object.headers.find(h=>String(h.name||'').toLowerCase()==='content-type')?.value:'')||'';
    const decoded=shared.structuredBody(value,body.encoding,mime,{maxBytes:MAX,maxDepth:12,maxNodes:100000,maxFields:4096});
    if(!decoded.eligible){
     if(decoded.state==='binary'){
      if(/^(?:application|text)\/(?:(?:[a-z0-9!#$&^_.+-]+\+)|x-)?json(?:\s*;|$)/i.test(String(mime).trim()))throw Object.assign(Error('声明为JSON的Base64正文还原后不是有效UTF-8，未按文本提取'),{code:'HAR_BODY_UTF8_INVALID'});
      const bytes=unbase64(value);if(bytes)for(const c of P.scanCertificates(bytes))materials.push({bytes:c.bytes,kind:'certificate',sourceId,location:{coordinate:'decoded-har-content',path,offset:c.offset,length:c.length,entryIndex:index+1,encoding:'base64'}});
      check(materials.length<=4096,'HAR候选字段超过4096');continue;
     }
     throw Object.assign(Error(decoded.note||'正文无法按声明编码提取'),{code:'HAR_BODY_UNAVAILABLE'});
    }
    value=decoded.value;
    context.bodySourcePath=path;context.sourceEncoding=decoded.sourceEncoding||'';context.encodingInferred=decoded.encodingInferred===true;context.processingChain=decoded.processingChain||[];
    if(decoded.decoded)context.bodyEncoding=decoded.sourceEncoding||'base64';
    if(decoded.structuredFields){context.jsonFields=new Map(decoded.structuredFields.map(field=>[field.path,field]));context.jsonPath='$';}
    // One body receipt only. Per-field evidence refers to this original source
    // path/range; correlate retains the original File and its exact entryRange.
    if(decoded.decoded)bodyRecords.push({path,entryIndex:index+1,side,original:body.text,value,sourceEncoding:context.sourceEncoding,encodingInferred:context.encodingInferred,processingChain:context.processingChain,scalarCount:decoded.structuredFields?.length||0});
   }else{
    // Preserve the legacy standalone consumer contract. Production workers load
    // the strict shared body adapter before this module.
    if(body.encoding!=null&&body.encoding!==''&&body.encoding!=='base64')throw Error('未支持的正文编码 '+String(body.encoding).slice(0,80)+'，未按明文提取');
    if(body.encoding==='base64'){
     context.bodyEncoding='base64';const bytes=unbase64(value);check(bytes,'Base64错误');
     try{value=D.decode(bytes);}catch{for(const c of P.scanCertificates(bytes))materials.push({bytes:c.bytes,kind:'certificate',sourceId,location:{coordinate:'decoded-har-content',path,offset:c.offset,length:c.length,entryIndex:index+1,encoding:'base64'}});check(materials.length<=4096,'HAR候选字段超过4096');continue;}
    }
   }
   let json;
   try{json=uniqueJson(value);}catch(error){
    if(error.code==='AMBIGUOUS_JSON')throw error;
    if(!(error instanceof SyntaxError))throw error;
    if(/x-www-form-urlencoded/i.test(body.mimeType||'')){
     let i=0;for(const part of value.split('&')){if(!part)continue;const at=part.indexOf('='),rawName=at<0?part:part.slice(0,at),rawValue=at<0?'':part.slice(at+1);try{const name=formComponent(rawName),v=formComponent(rawValue);walk(v,`${path}::FORM[${i}].${name}`,{...context,fieldName:name});}catch(error){issues.push(`${path}::FORM[${i}] 字段编码无效，未替换原始字节`);}i++;}
    }else walk(value,path,context);
    continue;
   }
   walk(json,path+'::JSON',context);
  }catch(error){
   // Discard partial extraction from this body, retaining headers/params and all
   // other entries. The unchanged source remains available by entryRange.
   materials.length=before;count=beforeCount;
   const issue={path,entryIndex:index+1,side,code:error.code||'HAR_BODY_INVALID',message:error.message||String(error)};bodyIssues.push(issue);issues.push(path+' '+issue.message);
  }
 }});
 return {materials,issues,bodyIssues,bodyRecords,entries:entries.length};
}
function captureFrames(a){
 check(a instanceof Uint8Array&&a.length>=4&&a.length<=MAX,'捕获文件须为4字节至16MiB');const frames=[],issues=[];let p=0,index=0;const magic=hex(a.subarray(0,4)),v=new DataView(a.buffer,a.byteOffset,a.byteLength);
 function add(start,length,meta){check(frames.length<100000,'捕获记录超过100000');check(length>=0&&length<=MAX&&start+length<=a.length,'捕获帧截断');frames.push({index:++index,bytes:a.subarray(start,start+length),fileOffset:start,capturedLength:length,...meta});}
 function lengths(length,originalLength,label,notes=[]){
  const lengthMismatch=length>originalLength,compatibilityNotes=[...notes,...(lengthMismatch?[label+'捕获长度大于记录的原始帧长；保留全部捕获字节与两种长度，未推断缺失字节或修正原始长度。']:[])];
  for(const note of compatibilityNotes)if(!issues.includes(note))issues.push(note);
  return {originalLength,truncated:length<originalLength,...(lengthMismatch?{lengthMismatch}:{}),...(compatibilityNotes.length?{compatibilityNotes}:{})};
 }
 if(['d4c3b2a1','a1b2c3d4','4d3cb2a1','a1b23c4d'].includes(magic)){
  const little=magic.startsWith('d4')||magic.startsWith('4d');check(a.length>=24,'PCAP全局头截断');const linkType=v.getUint32(20,little)&65535;check(v.getUint16(4,little)===2&&v.getUint16(6,little)===4,'PCAP版本错误');p=24;
  while(p<a.length){check(p+16<=a.length,'PCAP记录头截断');const length=v.getUint32(p+8,little),orig=v.getUint32(p+12,little);check(length<=MAX,'PCAP长度错误');add(p+16,length,{linkType,section:0,interface:0,time:`${v.getUint32(p,little)}.${String(v.getUint32(p+4,little)).padStart(magic.includes('3c')?'9':'6','0')}`,...lengths(length,orig,'PCAP')});p+=16+length;}
 }else if(magic==='0a0d0d0a'){
  let little=null,interfaces=[],section=-1;
  while(p<a.length){
   check(p+12<=a.length,'PCAPNG块头截断');const shb=hex(a.subarray(p,p+4))==='0a0d0d0a';if(shb){const bom=hex(a.subarray(p+8,p+12));check(['4d3c2b1a','1a2b3c4d'].includes(bom),'PCAPNG字节序错误');little=bom==='4d3c2b1a';interfaces=[];section++;}
   check(little!==null,'PCAPNG缺少Section Header');const type=v.getUint32(p,little),size=v.getUint32(p+4,little);check(size>=12&&size%4===0&&p+size<=a.length&&v.getUint32(p+size-4,little)===size,'PCAPNG块长度错误');if(shb)check(size>=28,'PCAPNG节头截断');
   if(type===1){
    check(size>=20,'IDB截断');const iface={linkType:v.getUint16(p+8,little),snaplen:v.getUint32(p+12,little),compatibilityNotes:[]},seen=new Map(),end=p+size-4;
    for(let cursor=p+16;cursor<end;){
     check(cursor+4<=end,'PCAPNG接口选项头截断');const code=v.getUint16(cursor,little),length=v.getUint16(cursor+2,little);cursor+=4;if(!code){check(length===0,'PCAPNG接口结束选项长度错误');break;}check(cursor+Math.ceil(length/4)*4<=end,'PCAPNG接口选项截断');
     if(code===9||code===14){const value=a.subarray(cursor,cursor+length),previous=seen.get(code);if(previous){check(previous.length===value.length&&previous.every((b,i)=>b===value[i]),'PCAPNG接口时间选项存在冲突，不能唯一确定时间');const note=`接口时间选项 ${code} 重复但值相同；采用相同值，原始捕获未修改`;if(!iface.compatibilityNotes.includes(note))iface.compatibilityNotes.push(note);}else seen.set(code,new Uint8Array(value));}
     if(code===9)check(length===1,'PCAPNG时间精度长度错误');
     if(code===14){check(length===8,'PCAPNG时间偏移长度错误');const signed=v.getBigInt64(cursor,little);check(signed<=BigInt(Number.MAX_SAFE_INTEGER)&&signed>=BigInt(Number.MIN_SAFE_INTEGER),'PCAPNG接口时间偏移超过可精确表示范围');}
     cursor+=Math.ceil(length/4)*4;
    }
    interfaces.push(iface);
   }else if(type===6||type===2){
    check(size>=32,'PCAPNG包记录截断');const id=type===2?v.getUint16(p+8,little):v.getUint32(p+8,little),length=v.getUint32(p+20,little),orig=v.getUint32(p+24,little),iface=interfaces[id];check(iface&&28+Math.ceil(length/4)*4+4<=size,'EPB接口/长度错误');add(p+28,length,{linkType:iface.linkType,section,interface:id,timeTicks:(BigInt(v.getUint32(p+12,little))*4294967296n+BigInt(v.getUint32(p+16,little))).toString(),...lengths(length,orig,'PCAPNG',iface.compatibilityNotes)});
   }else if(type===3){
    check(interfaces[0]&&size>=16,'SPB接口缺失');const orig=v.getUint32(p+8,little),len=Math.min(orig,interfaces[0].snaplen||orig);check(12+Math.ceil(len/4)*4+4===size,'SPB长度错误');add(p+12,len,{linkType:interfaces[0].linkType,section,interface:0,time:null,...lengths(len,orig,'PCAPNG',interfaces[0].compatibilityNotes)});
   }
   p+=size;
  }
 }else throw Error('需要PCAP或PCAPNG捕获文件');return {frames,issues};
}
function networkPayload(frame){const a=frame.bytes;let p=0,etherType;const u16=o=>a[o]*256+a[o+1],u32=o=>(a[o]*16777216+a[o+1]*65536+a[o+2]*256+a[o+3])>>>0;
 if(frame.linkType===0||frame.linkType===108){const offset=scope.WorkspacePacketCore?.nullLoopIpOffset(a,frame.linkType);if(offset==null)return null;p=offset;etherType=(a[p]>>>4)===4?0x800:0x86dd;}
 else if(frame.linkType===1){if(a.length<14)return null;etherType=u16(12);p=14;for(let i=0;i<4&&[0x8100,0x88a8,0x9100].includes(etherType);i++){if(p+4>a.length)return null;etherType=u16(p+2);p+=4;}}
 else if(frame.linkType===113){if(a.length<16)return null;etherType=u16(14);p=16;}else if(frame.linkType===276){if(a.length<20)return null;etherType=u16(0);p=20;}else if([101,228,229].includes(frame.linkType)){const version=a[0]>>>4;if(![4,6].includes(version)||frame.linkType===228&&version!==4||frame.linkType===229&&version!==6)return null;etherType=version===4?0x800:0x86dd;}else return null;
 let protocol,src,dst,end;if(etherType===0x800){if(p+20>a.length||(a[p]>>>4)!==4)return null;const header=(a[p]&15)*4,size=u16(p+2);if(header<20||size<header||p+size>a.length||u16(p+6)&0x3fff)return null;src=Array.from(a.subarray(p+12,p+16)).join('.');dst=Array.from(a.subarray(p+16,p+20)).join('.');protocol=a[p+9];end=p+size;p+=header;}
 else if(etherType===0x86dd){if(p+40>a.length||(a[p]>>>4)!==6)return null;end=p+40+u16(p+4);if(end>a.length)return null;src=hex(a.subarray(p+8,p+24));dst=hex(a.subarray(p+24,p+40));protocol=a[p+6];p+=40;for(let i=0;i<8&&[0,43,60,51].includes(protocol);i++){if(p+2>end)return null;const length=protocol===51?(a[p+1]+2)*4:(a[p+1]+1)*8;protocol=a[p];p+=length;}if(protocol===44)return null;}
 else return null;
 if(protocol===6){if(p+20>end)return null;const header=(a[p+12]>>>4)*4;if(header<20||p+header>end)return null;const seq=(u32(p+4)+((a[p+13]&2)?1:0))>>>0;const from=`${src}:${u16(p)}`,to=`${dst}:${u16(p+2)}`,scopeKey=`${frame.section??0}|${frame.interface??0}`;return {kind:'tcp',key:`${scopeKey}|${from}>${to}`,connectionKey:JSON.stringify([scopeKey,[from,to].sort()]),direction:from,flags:a[p+13],sequence:u32(p+4),seq,offset:p+header,bytes:a.subarray(p+header,end)};}
 if(protocol===17){if(p+8>end)return null;const length=u16(p+4);if(length<8||p+length>end)return null;return {kind:'udp',key:`${src}:${u16(p)}>${dst}:${u16(p+2)}`,offset:p+8,bytes:a.subarray(p+8,p+length)};}return null;}
// Capture-derived epochs, not TCP endpoint state validation. A visible new SYN
// or closed connection boundary must never create evidence across incarnations.
// Without observed handshake/close markers, the capture cannot prove reuse.
function tcpEpochs(issue=()=>{}){
 const states=new Map();
 return p=>{if(p?.kind!=='tcp')return p?.key;
  const key=p.connectionKey,dir=p.direction,syn=!!(p.flags&2),ack=!!(p.flags&16);let state=states.get(key);
  const fresh=state&&(syn&&!ack&&(state.closed||state.hasData||state.syn.has(dir)&&state.syn.get(dir)!==p.sequence)||syn&&ack&&state.hasData&&(!state.syn.has(dir)||state.syn.get(dir)!==p.sequence)||state.closed&&p.bytes.length>0);
  if(!state||fresh){const number=(state?.number||0)+1;if(state)issue(`TCP ${key} 观察到连接边界，未跨连接拼接`);state={number,syn:new Map(),fins:new Set(),closed:false,hasData:false};states.set(key,state);}
  if(syn)state.syn.set(dir,p.sequence);
  if(!syn&&p.bytes.length)state.hasData=true;
  if(p.flags&1)state.fins.add(dir);
  if(p.flags&4||state.fins.size===2)state.closed=true;
  return p.key+'|connection-'+state.number;
 };
}
// One TCP payload is already a stream range. Keep its payload-relative origin
// like the File reader; otherwise no-HAR discovery aligns windows to IP/TCP headers.
function usbPayloadBlock(window,sourceId){check(window.bytes instanceof Uint8Array&&Array.isArray(window.segments)&&window.segments.every(s=>Number.isSafeInteger(s.absoluteFileOffset)&&s.absoluteFileOffset>=0&&Number.isSafeInteger(s.frameOffset)&&s.frameOffset>=0),'USB载荷窗口缺少准确原文件位置，未推测偏移');return {bytes:window.bytes,sourceId,coordinate:'usb-endpoint-payload',stream:`${window.key}|epoch-${window.epoch}`,usb:{scope:window.scope,bus:window.bus,deviceAddress:window.deviceAddress,endpoint:window.endpoint,transferType:window.transferType,epoch:window.epoch,streamOffset:window.streamOffset},segments:window.segments.map(s=>({start:s.windowOffset,end:s.windowOffset+s.length,fileOffset:s.absoluteFileOffset,frameOffset:s.frameOffset,frameIndex:s.frameIndex,payloadOffset:s.payloadOffset}))};}
function usbCollectorIssues(collector,emit){if(!collector)return;for(const issue of collector.snapshot().issues)emit(`USB ${issue.frameIndex==null?'':`帧${issue.frameIndex} `}${issue.message||issue.code||String(issue)}`);}
function captureBlocks(parsed,sourceId){const blocks=[],streams=new Map(),issues=[...parsed.issues],epoch=tcpEpochs(message=>issues.push(message)),usb=scope.WorkspaceUsbCaptureCore?.createPayloadWindowCollector?.();for(const frame of parsed.frames){blocks.push({bytes:frame.bytes,sourceId,coordinate:'frame',frameIndex:frame.index,fileOffset:frame.fileOffset,segments:[{start:0,end:frame.bytes.length,fileOffset:frame.fileOffset,frameIndex:frame.index,frameOffset:0}]});if(usb)for(const window of usb.push(frame))blocks.push(usbPayloadBlock(window,sourceId));const p=networkPayload(frame),streamKey=epoch(p);if(p?.bytes.length)blocks.push({bytes:p.bytes,sourceId,coordinate:'network-payload',frameIndex:frame.index,segments:[{start:0,end:p.bytes.length,fileOffset:frame.fileOffset+p.offset,frameOffset:p.offset,frameIndex:frame.index}]});if(p?.kind==='tcp'&&p.bytes.length){const entry={...p,frame};if(!streams.has(streamKey))streams.set(streamKey,[]);streams.get(streamKey).push(entry);}}
 if(usb){for(const window of usb.finish())blocks.push(usbPayloadBlock(window,sourceId));usbCollectorIssues(usb,message=>issues.push(message));}
 for(const [key,segments]of streams){const origin=segments[0].seq;const list=segments.map(s=>({...s,order:((s.seq-origin+2147483648)>>>0)-2147483648})).sort((a,b)=>a.order-b.order||a.frame.index-b.frame.index);let chunks=[],map=[],start=null,end=null,length=0;
 const flush=()=>{if(chunks.length)blocks.push({bytes:cat(...chunks),sourceId,coordinate:'tcp-stream',stream:key,segments:map});chunks=[];map=[];start=null;end=null;length=0;};
 for(const s of list){if(start===null){start=s.order;end=s.order;}if(s.order>end){issues.push(`TCP ${key} 序列缺口 ${end}-${s.order}`);flush();start=s.order;end=s.order;}const overlap=Math.max(0,end-s.order);if(overlap){const current=cat(...chunks),from=s.order-start,match=current.subarray(from,from+Math.min(overlap,s.bytes.length));if(match.length!==Math.min(overlap,s.bytes.length)||!P.eq(match,s.bytes.subarray(0,match.length))){issues.push(`TCP ${key} 重叠字节冲突，未跨冲突重组`);flush();start=s.order;end=s.order;}}
 const skip=Math.max(0,end-s.order);if(skip<s.bytes.length){const data=s.bytes.subarray(skip);chunks.push(data);map.push({start:length,end:length+data.length,fileOffset:s.frame.fileOffset+s.offset+skip,frameOffset:s.offset+skip,frameIndex:s.frame.index});length+=data.length;end=s.order+s.bytes.length;}}
 flush();}return {blocks,issues};}
function locations(block,offset,length,encoding){const end=offset+length;return block.segments.filter(s=>s.start<end&&s.end>offset).map(s=>{const begin=Math.max(offset,s.start),finish=Math.min(end,s.end);return {coordinate:'capture-file',frameIndex:s.frameIndex,fileOffset:s.fileOffset+begin-s.start,frameOffset:s.frameOffset+begin-s.start,length:finish-begin,end:s.fileOffset+finish-s.start,stream:block.stream||null,encoding};});}
function binarySeeds(blocks,sources,issues){
 const ids=sources.filter(s=>s.kind!=='har').map(s=>s.kind);if(ids.length!==2)return [];
 const preferred=id=>{const all=blocks.filter(b=>b.sourceId===id),streamFrames=new Set(all.filter(b=>b.coordinate==='tcp-stream').flatMap(b=>b.segments.map(s=>s.frameIndex)));return all.filter(b=>b.coordinate==='tcp-stream'||b.coordinate==='frame'&&!streamFrames.has(b.frameIndex));};
 const refs=preferred(ids[0]),others=preferred(ids[1]),index=new Map(),out=[],dedup=new Set();let indexed=0;const width=32,pow=(()=>{let n=1;for(let i=1;i<width;i++)n=Math.imul(n,257)>>>0;return n;})();
 const rolling=(bytes,callback)=>{if(bytes.length<width)return;let h=0;for(let j=0;j<width;j++)h=(Math.imul(h,257)+bytes[j])>>>0;for(let j=0;;j++){if(callback(h,j)===false)return;if(j+width>=bytes.length)return;h=(Math.imul((h-Math.imul(bytes[j],pow))>>>0,257)+bytes[j+width])>>>0;}};
 for(const b of refs){rolling(b.bytes,(h,i)=>{if(i%16)return;if(indexed++>=524288)return false;const a=b.bytes.subarray(i,i+width);if(new Set(a).size<8)return;const values=index.get(h)||[];if(values.length<4){values.push({b,i});index.set(h,values);}});if(indexed>=524288){issues.push('二进制公共片段索引达到8MiB预算；后续字节仍参与已知材料搜索');break;}}
 for(const b of others){rolling(b.bytes,(h,i)=>{for(const ref of index.get(h)||[]){if(!P.eq(ref.b.bytes.subarray(ref.i,ref.i+width),b.bytes.subarray(i,i+width)))continue;let n=width;while(n<4096&&ref.i+n<ref.b.bytes.length&&i+n<b.bytes.length&&ref.b.bytes[ref.i+n]===b.bytes[i+n])n++;const a=new Uint8Array(b.bytes.subarray(i,i+n)),key=hex(a);if(dedup.has(key)||out.some(x=>x.target===b&&i>=x.offset&&i<x.offset+x.bytes.length))continue;dedup.add(key);out.push({bytes:a,kind:'binary-shared',sourceId:ids[0],location:{coordinate:'capture-file',segments:locations(ref.b,ref.i,n,'binary')},target:b,offset:i});if(out.length>=64)return false;} });if(out.length>=64){issues.push('公共二进制片段候选达到64条，优先显示结构化材料');break;}}return out;
}
function locationKey(location){const segments=location.segments||(Number.isInteger(location.fileOffset)?[location]:null);if(segments)return JSON.stringify([location.sourceId,segments.map(s=>[s.frameIndex,s.fileOffset,s.length]),location.derivedRepresentation||'',location.certificateOffset??null]);return JSON.stringify([location.sourceId,location.entryIndex,location.path,location.encoding,location.derivedRepresentation||'']);}
async function correlate(sources,options={}){check(Array.isArray(sources)&&sources.length>=2&&sources.length<=3,'至少上传两类、最多三类材料');check(new Set(sources.map(s=>s.kind)).size===sources.length&&sources.every(s=>['har','ukey','device'].includes(s.kind)),'来源类别必须各不相同');const active=()=>{if(options.cancelled?.()){const e=Error('登录流程匹配已取消');e.name='AbortError';throw e;}};
 let inputBudget=0;
 sources=sources.map(source=>{const item={kind:source.kind,name:source.name,file:source.file};if(!item.file){const data=source.data;check(typeof data==='string'||data instanceof Uint8Array,'内存材料须为字符串或字节');check(data.length<=MAX,'内存材料超过预算');const size=typeof data==='string'?E.encode(data).length:data.length;check(size<=MAX&&(inputBudget+=size)<=48*1048576,'内存材料超过预算');item.data=typeof data==='string'?data:new Uint8Array(data);}return item;});
 const candidates=new Map(),blocks=[],issues=[],metadata=[],files=new Map();let total=0;
 async function* replay(id){for(const block of blocks)if(!id||block.sourceId===id)yield block;for(const [kind,file]of files)if(!id||kind===id)yield* scope.WorkspaceCaptureBlocks.blocks(file,kind,{cancelled:options.cancelled,progress:p=>options.progress?.(p.stage==='tcp-reassembly'?`正在重组${kind} TCP：${p.streamsDone}/${p.streamsTotal}组，${p.records}个片段`:`正在扫描${kind}：${p.offset}/${p.total}字节`)});}
 function discover(block,sourceId){for(const c of P.scanCertificates(block.bytes,128))add({bytes:c.bytes,kind:'certificate',sourceId,location:{coordinate:'capture-file',segments:locations(block,c.offset,c.length,'binary')}});if(block.bytes.length<=1048576){const text=binaryString(block.bytes);for(const m of text.matchAll(/[A-Za-z0-9+/_-]{32,}={0,2}/g)){if(m[0].length>131072)continue;for(const a of variants(m[0]))if(a.encoding!=='utf8')add({...a,kind:'data',sourceId,location:{coordinate:'capture-file',segments:locations(block,m.index,m[0].length,a.encoding)}});}}}
 function add(candidate){if((candidate.bytes.length<16&&candidate.kind==='data')||candidate.bytes.length>65536)return;const key=hex(candidate.bytes);if(!candidates.has(key)){check(candidates.size<512,'匹配候选超过512项，请缩小登录时间段');candidates.set(key,{bytes:candidate.bytes,kind:candidate.kind,kinds:[],origins:[],locations:[],derived:[]});}const c=candidates.get(key);if(!c.kinds.includes(candidate.kind))c.kinds.push(candidate.kind);if(c.kind==='data'&&candidate.kind!=='data')c.kind=candidate.kind;if(candidate.location)c.origins.push({sourceId:candidate.sourceId,...candidate.location});if(candidate.derivation)c.derived.push(candidate.derivation);}
 for(const source of sources){active();if(source.file&&source.kind==='har'){check(scope.WorkspaceHarReader,'HAR分块读取器未就绪');let entryCount=0;metadata.push({id:source.kind,name:String(source.name||source.kind),bytes:source.file.size});for await(const row of scope.WorkspaceHarReader.entries(source.file,{cancelled:options.cancelled,progress:p=>options.progress?.(`正在读取HAR：${p.offset}/${p.total}字节`)})){const parsed=harMaterials(JSON.stringify({log:{entries:[row.entry]}}),source.kind,row.index);for(const material of parsed.materials){material.location.entryRange={start:row.start,end:row.end};add(material);}issues.push(...parsed.issues);entryCount++;}metadata.at(-1).entries=entryCount;continue;}if(source.file&&source.kind!=='har'){check(scope.WorkspaceCaptureBlocks&&Number.isSafeInteger(source.file.size)&&typeof source.file.slice==='function','捕获文件分块读取器未就绪');files.set(source.kind,source.file);const meta={id:source.kind,name:String(source.name||source.kind),bytes:source.file.size,frames:0};metadata.push(meta);for await(const block of scope.WorkspaceCaptureBlocks.blocks(source.file,source.kind,{cancelled:options.cancelled,issue:message=>issues.push(message),progress:p=>options.progress?.(p.stage==='tcp-reassembly'?`正在重组${source.kind} TCP：${p.streamsDone}/${p.streamsTotal}组，${p.records}个片段`:`正在读取${source.kind}：${p.offset}/${p.total}字节`)})){active();if(block.coordinate==='frame')meta.frames++;discover(block,source.kind);}continue;}const bytes=typeof source.data==='string'?E.encode(source.data):source.data;check(bytes instanceof Uint8Array&&bytes.length<=MAX,'内存材料最多16MiB，大捕获文件请传入原始File');total+=bytes.length;check(total<=48*1048576,'合计内存材料最多48MiB');metadata.push({id:source.kind,name:String(source.name||source.kind),bytes:bytes.length});
 if(source.kind==='har'){const parsed=harMaterials(source.data,source.kind);parsed.materials.forEach(add);issues.push(...parsed.issues);metadata.at(-1).entries=parsed.entries;}
 else{const parsed=captureFrames(bytes),found=captureBlocks(parsed,source.kind);blocks.push(...found.blocks);issues.push(...found.issues);metadata.at(-1).frames=parsed.frames.length;
 for(const block of found.blocks)discover(block,source.kind);
 }}
 if(!sources.some(s=>s.kind==='har'))for(const seed of files.size?await scope.WorkspaceCaptureBlocks.binarySeeds(replay,sources.map(s=>s.kind),issues):binarySeeds(blocks,sources,issues))add(seed);
 // Certificate/public-key representations keep their original location and transformation.
 for(const parent of [...candidates.values()])if(parent.kind==='certificate'&&P.certificateShape(parent.bytes)){
  const root=P.tlv(parent.bytes),t=P.children(parent.bytes,P.children(parent.bytes,root)[0]),at=t[0]?.tag===160?1:0,spki=t[at+5],fields=P.children(parent.bytes,spki),forms=[{bytes:new Uint8Array(spki.raw),encoding:'X509-SPKI',offset:spki.start}];
  if(fields[1]?.tag===3&&fields[1].value[0]===0){const point=fields[1].value.subarray(1);if([65,97,133].includes(point.length)&&point[0]===4){forms.push({bytes:new Uint8Array(point),encoding:'X509-EC-point',offset:fields[1].valueStart+1},{bytes:new Uint8Array(point.subarray(1)),encoding:'X509-EC-XY',offset:fields[1].valueStart+2});}}
  for(const form of forms){for(const origin of parent.origins)add({bytes:form.bytes,kind:'public-key',sourceId:origin.sourceId,location:{...origin,derivedRepresentation:form.encoding,certificateOffset:form.offset},derivation:{transform:form.encoding,parentHex:hex(parent.bytes)}});}
 }
 // A signature representation can be compared across transports without
 // asserting its mathematical validity. Bind the 32-byte width to an explicit
 // SM2 curve in a certificate from the same HAR entry; keep the source DER.
 const sm2Entries=new Set(),sm2Oid='1.2.156.10197.1.301',sm2Order=0xfffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123n;
 for(const certificate of candidates.values())if(certificate.kinds.includes('certificate')&&P.certificateShape(certificate.bytes))try{
  const root=P.tlv(certificate.bytes),t=P.children(certificate.bytes,P.children(certificate.bytes,root)[0]),at=t[0]?.tag===160?1:0,spki=P.children(certificate.bytes,t[at+5]),algorithm=P.children(certificate.bytes,spki[0]);
  if(algorithm[1]?.tag===6&&P.oid(algorithm[1].value)===sm2Oid)for(const origin of certificate.origins)if(origin.sourceId==='har'&&Number.isInteger(origin.entryIndex))sm2Entries.add(origin.entryIndex);
 }catch{/* A malformed/non-SM2 certificate does not establish the signature width. */}
 for(const parent of [...candidates.values()])if(parent.kinds.includes('signature')){
  const origins=parent.origins.filter(origin=>origin.sourceId==='har'&&sm2Entries.has(origin.entryIndex));if(!origins.length)continue;
  let raw;
  try{
   const root=P.tlv(parent.bytes);check(root.tag===48&&root.end===parent.bytes.length,'需要完整DER签名');const pair=P.children(parent.bytes,root);
   check(pair.length===2&&pair.every(part=>part.tag===2&&part.value.length>0&&!(part.value[0]&128)&&(part.value.length===1||part.value[0]!==0||(part.value[1]&128))),'需要两个规范正INTEGER');
   const adapter=scope.WorkspaceSignatureCompatibility;if(!adapter){issues.push('同条目SM2签名的表示适配模块未加载；原DER保留');continue;}
   raw=adapter.candidates(parent.bytes,32,sm2Order,'der')[0].raw;
  }catch{continue;/* Keep malformed/RSA/other signature material; never invent an r/s pair. */}
  for(const origin of origins)add({bytes:raw,kind:'signature',sourceId:origin.sourceId,location:{...origin,derivedRepresentation:'SM2-DER-to-RS32',representationWidth:32},derivation:{transform:'SM2-DER-to-RS32',parentHex:hex(parent.bytes),curveOid:sm2Oid,width:32,basis:'same-har-entry-certificate',mathematicalVerification:'not-executed'}});
 }
 // Additional explicitly linked digests: never call a digest match the original bytes.
 if(options.digest){for(const c of [...candidates.values()].filter(c=>c.kinds.some(kind=>['message','challenge'].includes(kind))&&c.bytes.length<=65536)){for(const algorithm of ['SM3','SHA-256']){active();const returned=await options.digest(algorithm,new Uint8Array(c.bytes));active();check(returned instanceof Uint8Array&&returned.length===32,'摘要后端必须返回32字节，未建立错误派生关系');const digest=new Uint8Array(returned);add({bytes:digest,kind:'digest',derivation:{algorithm,parentHex:hex(c.bytes)},sourceId:null});}}}
 // Short explicit fields remain selectable, but are not scanned as arbitrary
 // capture substrings: one-byte identities would produce incidental, unbounded hits.
 const searches=[...candidates.values()].filter(c=>c.bytes.length>=16).map(c=>{const variants=[{value:binaryString(c.bytes),encoding:'binary'},{value:hex(c.bytes),encoding:'hex-text'},{value:hex(c.bytes).toUpperCase(),encoding:'hex-text'},{value:base64(c.bytes),encoding:'base64-text'},{value:base64(c.bytes).replace(/=+$/,''),encoding:'base64-unpadded'}];return {c,locationSet:new Set(c.origins.map(locationKey)),distinct:[...new Map(variants.map(v=>[v.value,v])).values()]};});let steps=0;
 for await(const block of replay()){active();const text=binaryString(block.bytes);for(const {c,locationSet,distinct}of searches){for(const v of distinct){let start=0;while(start<=text.length-v.value.length){const at=text.indexOf(v.value,start);if(at<0)break;const occurrence={sourceId:block.sourceId,segments:locations(block,at,v.value.length,v.encoding)},key=locationKey(occurrence);if(!locationSet.has(key)){c.locations.push(occurrence);locationSet.add(key);}start=at+Math.max(1,v.value.length);}}}if(++steps%512===0){options.progress?.(`已检查${steps}个数据窗口，匹配${candidates.size}个候选材料`);await new Promise(r=>setTimeout(r,0));}}
 // Retention and cross-source matching are different results. Single-source and
 // computed-only material must survive so an explicit verification can use it.
 const materials=[];for(const c of candidates.values()){const origins=c.origins.filter(x=>x.sourceId),locs=[...origins,...c.locations];const seen=new Set(),unique=locs.filter(l=>{const key=locationKey(l);if(seen.has(key))return false;seen.add(key);return true;});const ids=[...new Set(unique.map(x=>x.sourceId))],crossSource=ids.length>=2;
  materials.push({id:'material-'+(materials.length+1),kind:c.kind,kinds:c.kinds,bytesHex:hex(c.bytes),byteLength:c.bytes.length,sourceIds:ids,sourceCount:ids.length,crossSource,origins,occurrences:unique,derivations:c.derived,captureSearch:c.bytes.length<16?'not-scanned-short-material':'executed',matchStatus:crossSource?(ids.length===sources.length?'全部已上传来源中找到':'部分来源中找到'):ids.length?'仅1类来源中识别；未形成跨源匹配':'计算派生材料；未在上传来源中找到'});
 }
 const order=['signature','message','challenge','digest','certificate','public-key','identity','data','binary-shared'];
 materials.sort((a,b)=>b.sourceIds.length-a.sourceIds.length||order.indexOf(a.kind)-order.indexOf(b.kind));
 const matches=materials.filter(m=>m.crossSource);
 const flows=materials.filter(m=>m.kinds.includes('signature')).map(signature=>{const contexts=new Set(signature.occurrences.filter(x=>x.sourceId==='har').map(x=>x.entryIndex));return {signatureId:signature.id,relatedIds:materials.filter(m=>m!==signature&&m.occurrences.some(x=>x.sourceId==='har'&&contexts.has(x.entryIndex))).map(m=>m.id),status:'同一HAR条目的关联材料候选；未执行签名验签'};});
 active();return {schema:'oct.login-correlation.v1',sources:metadata,materials,matches,flows,issues,signatureVerification:'not-executed',loginResult:'not-inferred',notice:'保留所有识别材料；跨源匹配仅表示至少两类来源中出现解码后相同字节或明确的派生表示。短于16字节的字段保留供选择，未按任意子串扫描捕获包。验签状态：未执行。源文件偏移从0开始，区间右端不包含。'};
}
scope.WorkspaceLoginCorrelation=Object.freeze({correlate,harMaterials,captureFrames,captureBlocks,networkPayload,locations,variants,unbase64,binarySeeds,tcpEpochs,usbPayloadBlock,usbCollectorIssues});
})(globalThis);
