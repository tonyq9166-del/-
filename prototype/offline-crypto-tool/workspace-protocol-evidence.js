/* Protocol evidence, not risk scores. RFC2408/2409, RFC7296/7427,
 * RFC5246/8446/8998. Coordinates are zero-based and end-exclusive. */
((scope) => {
'use strict';
const MAX=16*1048576, E=new TextEncoder(), D=new TextDecoder();
const need=(v,m)=>{if(!v)throw Error(m);};
const hex=a=>Array.from(a||[],b=>b.toString(16).padStart(2,'0')).join('');
const unhex=s=>{need(typeof s==='string','需要Hex文本');s=s.replace(/\s/g,'');need(s.length%2===0&&/^[\da-f]*$/i.test(s)&&s.length<=2*MAX,'Hex编码或长度错误');return Uint8Array.from(s.match(/../g)||[],v=>parseInt(v,16));};
const cat=(...p)=>{const n=p.reduce((n,a)=>n+a.length,0);need(n<=MAX,'报文超过16 MiB');const out=new Uint8Array(n);let i=0;for(const a of p){out.set(a,i);i+=a.length;}return out;};
const eq=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
// RFC2409 5.1: RSA type-1 padding over HASH_I/R directly, not DigestInfo.
// Public operation only; callers must derive the exact role-bound HASH separately.
function verifyIkev1RsaSignature(signature,expectedHash,modulus,exponent){
 for(const a of [signature,expectedHash,modulus,exponent])need(a instanceof Uint8Array,'RSA核验需要字节数组');
 need(modulus.length>=64&&modulus.length<=1024&&modulus[0]!==0,'RSA模数须为64至1024字节无前导零整数');
 need(exponent.length>0&&exponent.length<=8&&exponent[0]!==0,'RSA公钥指数无效');
 need(expectedHash.length>0&&expectedHash.length<=128,'IKE HASH长度无效');
 need(signature.length===modulus.length,'RSA签名长度须等于模数长度');
 const integer=a=>BigInt('0x'+hex(a)),n=integer(modulus),e=integer(exponent),s=integer(signature);
 need(n%2n===1n&&e>=3n&&e%2n===1n&&e<n,'RSA公钥参数无效');
 if(s>=n)return false;
 let power=s,result=1n,k=e;while(k){if(k&1n)result=result*power%n;power=power*power%n;k>>=1n;}
 const encoded=unhex(result.toString(16).padStart(modulus.length*2,'0')),separator=encoded.length-expectedHash.length-1;
 if(separator<10||encoded[0]!==0||encoded[1]!==1||encoded[separator]!==0)return false;
 for(let i=2;i<separator;i++)if(encoded[i]!==255)return false;
 return eq(encoded.subarray(separator+1),expectedHash);
}
const u16=(a,o)=>a[o]*256+a[o+1],u24=(a,o)=>a[o]*65536+a[o+1]*256+a[o+2],u32=(a,o)=>(a[o]*16777216+a[o+1]*65536+a[o+2]*256+a[o+3])>>>0;
const NAMES={1:{1:'SA',4:'KE',5:'ID',6:'CERT',7:'CERTREQ',8:'HASH',9:'SIG',10:'NONCE',11:'NOTIFY',12:'DELETE',13:'VENDOR'},2:{33:'SA',34:'KE',35:'IDi',36:'IDr',37:'CERT',38:'CERTREQ',39:'AUTH',40:'NONCE',41:'NOTIFY',42:'DELETE',43:'VENDOR',44:'TSi',45:'TSr',46:'SK',47:'CP',48:'EAP',53:'SKF'}};
const EXCH={1:{1:'Base',2:'Main Mode',4:'Aggressive Mode',5:'Informational',32:'Quick Mode'},2:{34:'IKE_SA_INIT',35:'IKE_AUTH',36:'CREATE_CHILD_SA',37:'INFORMATIONAL',38:'IKE_SESSION_RESUME',43:'IKE_INTERMEDIATE'}};
const AUTH={1:'RSA PKCS#1 v1.5 / SHA-1',2:'Shared Key MIC',3:'DSS / SHA-1',9:'ECDSA / SHA-256 / P-256',10:'ECDSA / SHA-384 / P-384',11:'ECDSA / SHA-512 / P-521',12:'Generic Secure Password',13:'NULL Authentication',14:'Digital Signature'};
const OIDS={'1.2.840.113549.1.1.5':'RSA / SHA-1','1.2.840.113549.1.1.11':'RSA / SHA-256','1.2.840.113549.1.1.12':'RSA / SHA-384','1.2.840.113549.1.1.13':'RSA / SHA-512','1.2.840.113549.1.1.10':'RSA-PSS','1.2.840.10045.4.3.2':'ECDSA / SHA-256','1.2.840.10045.4.3.3':'ECDSA / SHA-384','1.2.840.10045.4.3.4':'ECDSA / SHA-512','1.2.156.10197.1.501':'SM2 / SM3','1.3.101.112':'Ed25519','1.3.101.113':'Ed448'};
const TRANS={1:{2:'DES-CBC',3:'3DES-CBC',11:'NULL',12:'AES-CBC',13:'AES-CTR',14:'AES-CCM-8',15:'AES-CCM-12',16:'AES-CCM-16',18:'AES-GCM-8',19:'AES-GCM-12',20:'AES-GCM-16',23:'Camellia-CBC',28:'CHACHA20-POLY1305'},2:{1:'PRF-HMAC-MD5',2:'PRF-HMAC-SHA1',4:'PRF-AES128-XCBC',5:'PRF-HMAC-SHA256',6:'PRF-HMAC-SHA384',7:'PRF-HMAC-SHA512',8:'PRF-AES128-CMAC'},3:{0:'NONE',1:'HMAC-MD5-96',2:'HMAC-SHA1-96',5:'AES-XCBC-96',8:'AES-CMAC-96',12:'HMAC-SHA256-128',13:'HMAC-SHA384-192',14:'HMAC-SHA512-256'},4:{1:'MODP-768',2:'MODP-1024',5:'MODP-1536',14:'MODP-2048',15:'MODP-3072',16:'MODP-4096',17:'MODP-6144',18:'MODP-8192',19:'ECP-256',20:'ECP-384',21:'ECP-521',31:'Curve25519',32:'Curve448'},5:{0:'NO-ESN',1:'ESN'}};
function tlv(a,offset=0,end=a.length){need(offset+2<=end,'DER头截断');let p=offset,tag=a[p++],n=a[p++];need((tag&31)!==31,'此结构需要单字节标签');if(n&128){const c=n&127;need(c>0&&c<=4&&p+c<=end&&a[p]!==0,'DER长度错误');n=0;for(let i=0;i<c;i++)n=n*256+a[p++];need(n>=128,'DER长度非最简');}need(p+n<=end,'DER内容截断');return {tag,start:offset,valueStart:p,end:p+n,value:a.subarray(p,p+n),raw:a.subarray(offset,p+n)};}
function children(a,n){need(n.tag&32,'需要构造类型');let p=n.valueStart;const out=[];while(p<n.end){need(out.length<4096,'DER节点超限');const c=tlv(a,p,n.end);out.push(c);p=c.end;}return out;}
function oid(a){need(a.length,'OID为空');const out=[];let n=0n,start=true;for(const b of a){need(!(start&&b===128),'OID非最简');n=n*128n+BigInt(b&127);need(n<(1n<<128n),'OID超限');start=!(b&128);if(start){out.push(n);n=0n;}}need(start,'OID截断');const h=out.shift(),f=h<40n?0n:h<80n?1n:2n;return [f,h-f*40n,...out].join('.');}
function algorithmIdentifier(a){const r=tlv(a);need(r.tag===48&&r.end===a.length,'算法标识边界错误');const c=children(a,r);need(c.length>=1&&c.length<=2&&c[0].tag===6,'算法标识字段错误');const id=oid(c[0].value);return {oid:id,name:OIDS[id]||`OID ${id}`,parametersHex:c[1]?hex(c[1].raw):'',derHex:hex(a)};}
function certificateShape(a){try{const r=tlv(a);if(r.tag!==48||r.end!==a.length)return false;const c=children(a,r);if(c.length!==3||c[0].tag!==48||c[1].tag!==48||c[2].tag!==3)return false;const t=children(a,c[0]),i=t[0]?.tag===160?1:0;return t.length>=i+6&&t[i].tag===2&&t.slice(i+1,i+6).every(x=>x.tag===48);}catch{return false;}}
function payloads(a,first,major=2,base=0){const out=[],issues=[];let type=first,p=0;while(type){if(out.length>=512||p+4>a.length){issues.push('载荷头截断或数量超限');break;}const nextType=a[p],length=u16(a,p+2);if(length<4||p+length>a.length){issues.push(`载荷${type}长度错误 @${base+p}`);break;}const item={type,nextType,name:NAMES[major]?.[type]||`Payload-${type}`,length,offset:base+p,bodyOffset:base+p+4,body:a.slice(p+4,p+length),raw:a.slice(p,p+length)};out.push(item);p+=length;if(major===2&&[46,53].includes(type)){item.encrypted=true;item.innerFirstType=nextType;if(type===53){if(item.body.length<4)issues.push('SKF分片头截断');else{item.fragmentNumber=u16(item.body,0);item.totalFragments=u16(item.body,2);if(!item.fragmentNumber||!item.totalFragments||item.fragmentNumber>item.totalFragments)issues.push('SKF分片编号无效');}}if(p!==a.length)issues.push('SK/SKF后有额外字节');return {payloads:out,issues,parsedBytes:p};}type=nextType;}if(!type&&p!==a.length)issues.push(`载荷链后剩余${a.length-p}字节`);return {payloads:out,issues,parsedBytes:p};}
function parseIke(parsed,frame={}){if(!['UDP'].includes(parsed?.layer4||parsed?.transport))return null;const srcPort=Number(parsed.srcPort??parsed.sourcePort),dstPort=Number(parsed.dstPort??parsed.destinationPort);if(![500,4500].includes(srcPort)&&![500,4500].includes(dstPort))return null;const wire=parsed.payload;if(!(wire instanceof Uint8Array)||wire.length>MAX)return null;const natt=srcPort===4500||dstPort===4500;if(natt&&(wire.length<4||!wire.subarray(0,4).every(x=>x===0)))return null;const marker=natt?4:0,a=wire.subarray(marker);if(a.length<28||a.subarray(0,8).every(x=>x===0))return null;const major=a[17]>>>4,declaredLength=u32(a,24);if(![1,2].includes(major)||declaredLength<28||declaredLength>MAX)return null;const flags=a[19],encrypted=major===1&&!!(flags&1),end=Math.min(a.length,declaredLength),d=encrypted?{payloads:[],issues:[]}:payloads(a.subarray(28,end),a[16],major,28+marker);const m={srcIp:parsed.srcIp??parsed.sourceIp??'',dstIp:parsed.dstIp??parsed.destinationIp??'',srcPort,dstPort,initiatorSpi:hex(a.subarray(0,8)).toUpperCase(),responderSpi:hex(a.subarray(8,16)).toUpperCase(),version:a[17],major,versionName:`IKEv${major}.${a[17]&15}`,exchangeType:a[18],exchangeLabel:EXCH[major][a[18]]||`Exchange-${a[18]}`,flags,isResponse:major===2?!!(flags&32):null,fromInitiator:major===2?!!(flags&8):null,messageId:hex(a.subarray(20,24)).toUpperCase(),nextPayload:a[16],declaredLength,complete:declaredLength<=a.length,natTraversal:natt,markerBytes:marker,raw:a.slice(0,end),payloads:d.payloads,issues:d.issues,encrypted,frameIndex:frame.index??null,timestamp:frame.timestamp||'',fileOffset:frame.offset??null};if(!m.complete)m.issues.push(`IKE声明${declaredLength}字节，实捕获${a.length}字节`);if(a.length>declaredLength)m.issues.push(`IKE报文后有${a.length-declaredLength}字节`);return m;}
const effective=m=>m.decryptedPayloads||m.payloads||[];
function location(m,p,start=0,length=p.body.length){const offset=p.bodyOffset+start,end=offset+length,reassembled=m.decryptedPayloads?.includes(p)&&m.decryption?.fragments;return {frameIndex:reassembled?null:m.frameIndex,offset,length,end,coordinate:reassembled?'reassembled-ike-plaintext':m.decryptedPayloads?.includes(p)?'decrypted-ike-payload':'udp-payload',...(reassembled?{fragments:reassembled.filter(f=>f.plaintextOffset<end&&f.plaintextOffset+f.length>offset).map(f=>({fragmentNumber:f.number,frameIndices:f.frameIndices,fragmentPlaintextOffset:Math.max(offset,f.plaintextOffset)-f.plaintextOffset,length:Math.min(end,f.plaintextOffset+f.length)-Math.max(offset,f.plaintextOffset)}))}:{}),messageId:m.messageId,sender:m.fromInitiator===true?'initiator':m.fromInitiator===false?'responder':m.senderRole||'unknown'};}
// Fast structural rejection avoids throwing on random encrypted payload bytes.
// The existing certificateShape remains the final acceptance predicate.
function probeTlv(a,offset,end=a.length){if(offset+2>end)return null;let p=offset,tag=a[p++],n=a[p++];if((tag&31)===31)return null;if(n&128){const c=n&127;if(!c||c>4||p+c>end||a[p]===0)return null;n=0;for(let i=0;i<c;i++)n=n*256+a[p++];if(n<128)return null;}if(p+n>end)return null;return {tag,valueStart:p,end:p+n};}
function scanCertificates(a,max=128){need(a instanceof Uint8Array&&a.length<=MAX,'证书扫描数据超限');const out=[];for(let i=0;i+2<a.length;i++){if(a[i]!==48)continue;const root=probeTlv(a,i);if(!root)continue;const tbs=probeTlv(a,root.valueStart,root.end);if(tbs?.tag!==48)continue;const algorithm=probeTlv(a,tbs.end,root.end);if(algorithm?.tag!==48)continue;const signature=probeTlv(a,algorithm.end,root.end);if(signature?.tag!==3||signature.end!==root.end)continue;const raw=a.subarray(i,root.end);if(!certificateShape(raw))continue;need(out.length<max,'证书数量超限');out.push({bytes:new Uint8Array(raw),offset:i,length:raw.length});i=root.end-1;}return out;}
function certificateEvidence(m){const out=[];for(const p of effective(m)){if(!p.body.length)continue;if(m.major===1&&[128,132].includes(p.type)){for(const c of scanCertificates(p.body))out.push({kind:'certificate',encoding:'vendor',bytes:c.bytes,location:location(m,p,c.offset,c.length),source:'明文扩展载荷内的X.509结构'});continue;}if(p.type!==(m.major===2?37:6))continue;const encoding=p.body[0],a=p.body.subarray(1),loc=location(m,p,1,a.length);if(encoding===4)out.push({kind:certificateShape(a)?'certificate':'invalid-certificate',encoding,bytes:new Uint8Array(a),location:loc});else if([12,13].includes(encoding)&&m.major===2)out.push({kind:'certificate-reference',encoding,location:loc,hash:hex(a.subarray(0,20)),url:D.decode(a.subarray(20)),complete:a.length>20});else if(encoding===1){try{const root=tlv(a);need(root.end===a.length,'PKCS#7尾部');let count=0;const walk=(n,depth)=>{need(depth<24&&++count<=4096,'PKCS#7节点超限');if(certificateShape(n.raw)){out.push({kind:'certificate',encoding,bytes:new Uint8Array(n.raw),location:location(m,p,1+n.start,n.raw.length)});return;}if(n.tag&32)for(const c of children(a,n))walk(c,depth+1);};walk(root,0);}catch(e){out.push({kind:'invalid-certificate-bundle',encoding,location:loc,error:e.message});}}else out.push({kind:encoding===15?'raw-public-key':'certificate-other',encoding,bytes:new Uint8Array(a),location:loc});}return out;}
function authentication(m){const out=[];for(const p of effective(m)){if(m.major===2&&p.type===39){if(p.body.length<=4){out.push({kind:'invalid-auth',error:'AUTH头或认证数据缺失',location:location(m,p)});continue;}const method=p.body[0],a={kind:method===2?'mac':'signature',method,algorithm:AUTH[method]||`AUTH Method ${method}`,bytes:p.body.slice(4),location:location(m,p,4,p.body.length-4),verified:null};if(method===14){try{const n=a.bytes[0];need(n>0&&1+n<a.bytes.length,'RFC7427算法标识长度错误');a.algorithmIdentifier=algorithmIdentifier(a.bytes.slice(1,1+n));a.algorithm=a.algorithmIdentifier.name;a.bytes=a.bytes.slice(1+n);a.location=location(m,p,5+n,a.bytes.length);}catch(e){a.kind='invalid-auth';a.error=e.message;}}if([12,13].includes(method))a.kind='authentication-data';out.push(a);}else if(m.major===1&&[8,9].includes(p.type))out.push({kind:p.type===8?'hash':'signature',algorithm:p.type===8?'IKEv1 HASH（协商PRF）':'IKEv1 SIG（协商认证算法）',bytes:new Uint8Array(p.body),location:location(m,p),verified:null});}return out;}
function attributes(a){const out=[];let p=0;while(p<a.length){need(p+4<=a.length,'Transform属性头截断');const t=u16(a,p),basic=!!(t&32768),n=u16(a,p+2),end=basic?p+4:p+4+n;need(end<=a.length,'Transform属性值截断');const v=a.subarray(p+(basic?2:4),end);out.push({type:t&32767,value:v.length<=6?Array.from(v).reduce((v,b)=>v*256+b,0):null,valueHex:hex(v),basic});p=end;}return out;}
function proposals(m){const out=[];for(const p of effective(m)){if(p.type!==(m.major===2?33:1))continue;try{const a=p.body;let i=m.major===1?8:0;need(a.length>=i,'SA头截断');while(i<a.length){need(out.length<256&&i+8<=a.length,'Proposal头截断');const n=u16(a,i+2),end=i+n,spi=a[i+6],count=a[i+7];need(n>=8+spi&&end<=a.length,'Proposal长度错误');const entry={number:a[i+4],protocolId:a[i+5],spi:hex(a.subarray(i+8,i+8+spi)),transforms:[],source:m.isResponse===true?'response':m.isResponse===false?'request':'wire',frameIndex:m.frameIndex,exchange:m.exchangeLabel};let j=i+8+spi;while(j<end){need(j+8<=end,'Transform头截断');const size=u16(a,j+2);need(size>=8&&j+size<=end,'Transform长度错误');const type=m.major===2?a[j+4]:null,id=m.major===2?u16(a,j+6):a[j+5],attrs=attributes(a.subarray(j+8,j+size));entry.transforms.push({type,id,name:m.major===2?(TRANS[type]?.[id]||`Transform ${type}:${id}`):`Transform ${id}`,attributes:attrs,keyBits:attrs.find(x=>x.type===14)?.value??null});j+=size;}need(entry.transforms.length===count,'Transform计数不符');out.push(entry);i=end;}}catch(e){out.push({error:e.message,frameIndex:m.frameIndex});}}return out;}
function notifications(m){return effective(m).filter(p=>p.type===(m.major===2?41:11)).map(p=>{const o=m.major===2?0:4;if(p.body.length<o+4)return {error:'Notify头截断'};const spi=p.body[o+1];if(o+4+spi>p.body.length)return {error:'Notify SPI截断'};return {type:u16(p.body,o+2),dataHex:hex(p.body.subarray(o+4+spi)),frameIndex:m.frameIndex,response:m.isResponse};});}
function observe(ms){const certificates=ms.flatMap(certificateEvidence),auth=ms.flatMap(authentication),issues=ms.flatMap(m=>m.issues);if(!ms.length)return {status:'未观察到IKE报文',certificates,authentication:auth,issues,proposals:[]};const encrypted=ms.some(m=>!m.decryptedPayloads&&(m.encrypted||m.payloads.some(p=>p.encrypted))),v2=ms[0].major===2,errors=ms.flatMap(notifications).filter(n=>[7,14,17,24].includes(n.type)&&(v2?n.response!==false:true));let status;if(errors.length)status=`已观察到Notify ${errors[0].type}（帧${errors[0].frameIndex??'?'}）`;else if(v2){const auths=ms.filter(m=>m.exchangeType===35);const paired=auths.some(a=>auths.some(b=>a.messageId===b.messageId&&a.isResponse!==b.isResponse&&a.fromInitiator!==b.fromInitiator));if(paired)status=[true,false].every(side=>auths.some(m=>m.fromInitiator===side&&authentication(m).some(a=>a.kind!=='invalid-auth'&&a.bytes?.length)))?'已观察到双方IKE_AUTH认证数据（未验签）':encrypted?'已观察到双向IKE_AUTH密文（未解密）':'已观察到双向IKE_AUTH，认证载荷尚未齐备';else if(auths.length)status=encrypted?'已观察到单向IKE_AUTH密文（未解密）':'已观察到单向IKE_AUTH';else if(ms.some(m=>m.exchangeType===34&&m.isResponse)&&ms.some(m=>m.exchangeType===34&&!m.isResponse))status='已观察到双向IKE_SA_INIT，未观察到IKE_AUTH';else status=`已观察到${[...new Set(ms.map(m=>m.exchangeLabel))].join(' / ')}`;}else status=encrypted?'已观察到IKEv1加密交换（未解密）':auth.length?'已观察到IKEv1认证载荷（未校验）':`已观察到${[...new Set(ms.map(m=>m.exchangeLabel))].join(' / ')}明文交换`;if(ms.some(m=>!m.complete))status+='；存在截断报文';return {status,authenticationVerified:false,encrypted,issues,certificates,authentication:auth,proposals:ms.flatMap(proposals),messageCount:ms.length,retransmissions:ms.reduce((n,m)=>n+(m.retransmissions||0),0)};}
function sessionGroups(frames){const families=new Map();for(const f of frames){const m=parseIke(f.parsed||{},f);if(!m)continue;m.frame=f;const key=`${f.sectionId??0}|${f.interfaceId??0}|${m.major}|${[m.srcIp,m.dstIp].sort().join('|')}|${m.initiatorSpi}`;if(!families.has(key))families.set(key,[]);families.get(key).push(m);}const out=[];for(const [key,ms]of families){const responderSpis=[...new Set(ms.map(m=>m.responderSpi).filter(s=>!/^0+$/.test(s)))];for(const spi of responderSpis.length>1?responderSpis:['']){const list=ms.filter(m=>!spi||m.responderSpi===spi||/^0+$/.test(m.responderSpi)),seen=new Map(),unique=[];for(const original of list){const m={...original},id=`${m.srcIp}|${m.srcPort}|${hex(m.raw)}`;if(seen.has(id)){const prior=seen.get(id);prior.retransmissions++;prior.repeatedFrames.push(m.frameIndex);continue;}m.retransmissions=0;m.repeatedFrames=[];seen.set(id,m);unique.push(m);}const first=unique[0];if(!first)continue;const sender=unique.find(m=>m.major===2&&m.fromInitiator||m.major===1&&/^0+$/.test(m.responderSpi));let initiator,responder;if(sender){initiator={ip:sender.srcIp,port:sender.srcPort};responder={ip:sender.dstIp,port:sender.dstPort};}else if(first.major===2&&!first.fromInitiator){initiator={ip:first.dstIp,port:first.dstPort};responder={ip:first.srcIp,port:first.srcPort};}else{initiator={ip:first.srcIp,port:first.srcPort};responder={ip:first.dstIp,port:first.dstPort};}unique.forEach(m=>m.senderRole=m.major===2?(m.fromInitiator?'initiator':'responder'):(m.srcIp===initiator.ip?'initiator':'responder'));out.push({key:key+'|'+(spi||first.responderSpi),messages:unique,frames:list.map(m=>m.frame),phase:'session',initiatorEndpoint:initiator,responderEndpoint:responder,exchangeLabel:[...new Set(unique.map(m=>m.exchangeLabel))].join(' → '),messageId:first.messageId});}}return out.sort((a,b)=>(a.frames[0]?.index||0)-(b.frames[0]?.index||0));}
function activeIke(backend){if(backend.signal?.aborted||backend.cancelled?.())throw Object.assign(Error('IKE核验已取消，未采用解密结果'),{name:'AbortError',code:'ABORT_ERR'});}
function ikeBytes(value,length,label){need(value instanceof Uint8Array&&value.length===length,label+'返回类型或长度错误');return new Uint8Array(value);}
async function hmac(hash,key,data,backend){
 activeIke(backend);const sizes={'MD5':16,'SHA-1':20,'SHA-256':32,'SHA-384':48,'SHA-512':64,SM3:32},size=sizes[hash];need(size,'HMAC算法未支持');
 let out;
 if(backend.hmac)out=await backend.hmac(hash,new Uint8Array(key),new Uint8Array(data));
 else{need(scope.crypto?.subtle,'HMAC引擎不可用');const k=await scope.crypto.subtle.importKey('raw',key,{name:'HMAC',hash},false,['sign']);activeIke(backend);out=new Uint8Array(await scope.crypto.subtle.sign('HMAC',k,data));}
 out=ikeBytes(out,size,'HMAC-'+hash);activeIke(backend);return out;
}
// The parsed payload and its source packet are independent byte arrays. ICV
// verifies the raw packet: require the same bytes/headers for decryption and
// retain an owned snapshot before the first await, including an entire SKF batch.
function pinIkev2(m){
 need(m?.major===2&&m.complete&&m.raw instanceof Uint8Array&&m.raw.length>=28&&m.raw.length<=MAX,'需要完整有界IKEv2原始报文');
 need(Array.isArray(m.issues)&&!m.issues.length&&Array.isArray(m.payloads),'IKEv2原始报文存在结构问题');
 const raw=new Uint8Array(m.raw),natt=m.srcPort===4500||m.dstPort===4500;
 const parsed=parseIke({layer4:'UDP',srcIp:m.srcIp,dstIp:m.dstIp,srcPort:m.srcPort,dstPort:m.dstPort,payload:natt?cat(new Uint8Array(4),raw):raw},{index:m.frameIndex,timestamp:m.timestamp,offset:m.fileOffset});
 need(parsed?.major===2&&parsed.complete&&!parsed.issues.length&&parsed.raw.length===raw.length,'IKEv2原始字节不是完整单报文');
 for(const key of ['major','version','initiatorSpi','responderSpi','exchangeType','flags','messageId','nextPayload','declaredLength','markerBytes','natTraversal','isResponse','fromInitiator'])need(m[key]===parsed[key],'IKE原始头与解析字段不一致：'+key);
 need(m.payloads.length===parsed.payloads.length,'IKE原始报文与载荷数量不一致');
 for(let i=0;i<m.payloads.length;i++){
  const a=m.payloads[i],b=parsed.payloads[i];
  need(a&&a.raw instanceof Uint8Array&&a.body instanceof Uint8Array&&eq(a.raw,b.raw)&&eq(a.body,b.body),'IKE原始报文与载荷字节不一致');
  for(const key of ['type','nextType','length','offset','bodyOffset','encrypted','innerFirstType','fragmentNumber','totalFragments'])need(a[key]===b[key],'IKE原始报文与载荷字段不一致：'+key);
 }
 return {...m,...parsed,payloads:parsed.payloads,issues:[],decryptedPayloads:undefined,decryption:undefined};
}
// RFC2409 Appendix B: IKEv1 CBC protects the payload chain, not the 28-byte
// header. Its trailing block padding is NOT the IKEv2 Pad Length field.
async function decryptIkev1(m,cfg,backend={}){
 need(m?.major===1&&m.complete&&m.encrypted,'需要完整且设置加密标志的IKEv1报文');
 need(!m.issues.length,'IKEv1原始报文结构存在错误');
 const block=cfg.cipher==='3DES-CBC'?8:16,sizes={'AES-CBC':[16,24,32],'3DES-CBC':[24],'SM4-CBC':[16]};
 need(sizes[cfg.cipher],'IKEv1需要明确CBC算法');
 const key=unhex(cfg.keyHex),iv=unhex(cfg.ivHex),cipher=m.raw.subarray(28);
 need(sizes[cfg.cipher].includes(key.length)&&iv.length===block,'IKEv1密钥或本报文IV长度错误');
 need(cipher.length>0&&cipher.length%block===0,'IKEv1密文必须为完整分组');
 need(typeof backend.cbcNoPadding==='function','CBC原始分组解密引擎不可用');
 let plain;
 try{
  plain=await backend.cbcNoPadding(cipher,key,iv,cfg.cipher);
  need(plain instanceof Uint8Array&&plain.length===cipher.length,'IKEv1解密引擎返回长度错误');
  let pos=0,type=m.nextPayload,count=0;
  need(type!==0,'IKEv1加密载荷链为空');
  while(type){need(++count<=512&&pos+4<=plain.length,'IKEv1解密载荷头截断或数量超限');const length=u16(plain,pos+2);need(length>=4&&pos+length<=plain.length,'IKEv1解密载荷长度错误');type=plain[pos];pos+=length;}
  const padding=plain.subarray(pos);need(padding.length<block,'IKEv1载荷链后多出完整分组');
  const decoded=payloads(plain.subarray(0,pos),m.nextPayload,1,0);need(!decoded.issues.length,'IKEv1解密载荷链错误');
  return {...m,decryptedPayloads:decoded.payloads,decryption:{status:'已解密并解析载荷；HASH/SIG须另行校验',cipher:cfg.cipher,integrity:'not-verified',authenticationVerified:false,ivHex:hex(iv),nextIvHex:hex(cipher.subarray(-block)),paddingHex:hex(padding),paddingZero:padding.every(b=>b===0)},issues:[...m.issues]};
 }finally{key.fill(0);iv.fill(0);plain?.fill(0);}
}
// RFC2409 Appendix B. Each exchange has one bidirectional CBC context.
// Work on copies and publish only when the complete requested batch succeeds.
async function verifyIkev1Phase1Hashes(messages,cfg,backend={}){
 need(Array.isArray(messages)&&messages.length>0&&messages.length<=4096,'IKEv1认证报文数量错误');
 need(['SHA-1','SHA-256','SHA-384','SHA-512','MD5','SM3'].includes(cfg.prfHash),'须明确HMAC PRF摘要prfHash');
 const first=messages[0],phase=messages.filter(m=>m.major===1&&[2,4].includes(m.exchangeType)&&m.messageId==='00000000');
 need(phase.length>0&&new Set(phase.map(m=>m.exchangeType)).size===1,'不能混用Main/Aggressive Mode材料');
 need(messages.every(m=>m.major===1&&m.initiatorSpi===first.initiatorSpi)&&new Set(messages.map(m=>m.responderSpi).filter(s=>!/^0+$/.test(s))).size===1,'IKEv1认证材料SA不唯一');
 need(phase.every(m=>m.complete&&!m.issues.length),'IKEv1认证材料存在截断或格式错误');
 const unique=(side,type)=>{const values=phase.filter(m=>m.senderRole===side).flatMap(m=>effective(m).filter(p=>p.type===type).map(p=>p.body));const distinct=[...new Map(values.map(a=>[hex(a),a])).values()];need(distinct.length===1,'认证所需'+side+'载荷'+type+'缺失或冲突');return distinct[0];};
 const gi=unique('initiator',4),gr=unique('responder',4),sa=unique('initiator',1),ci=unhex(first.initiatorSpi),cr=unhex(messages.find(m=>!/^0+$/.test(m.responderSpi)).responderSpi),key=unhex(cfg.skeyidHex);
 need(key.length>0&&key.length<=128,'SKEYID长度错误');
 const out=[];
 try{for(const m of messages){
  if(!phase.includes(m)||!effective(m).some(p=>p.type===8||cfg.rsaPublicKeys&&p.type===9)){out.push(m);continue;}
  need(['initiator','responder'].includes(m.senderRole),'认证发送方未确定');
  const hashes=effective(m).filter(p=>p.type===8||p.type===9);need(hashes.length===1,'HASH/SIG须唯一且不能混用');
  const initiator=m.senderRole==='initiator',id=unique(m.senderRole,5),input=cat(initiator?gi:gr,initiator?gr:gi,initiator?ci:cr,initiator?cr:ci,sa,id),expected=await hmac(cfg.prfHash,key,input,backend),kind=initiator?'HASH_I':'HASH_R';
  need(expected instanceof Uint8Array,'HMAC后端结果错误');
  if(hashes[0].type===9){
   const publicKey=cfg.rsaPublicKeys?.[m.senderRole];need(publicKey,'缺少'+m.senderRole+'的明确RSA公钥');
   const modulus=unhex(publicKey.modulusHex),exponent=unhex(publicKey.exponentHex);
   need(verifyIkev1RsaSignature(hashes[0].body,expected,modulus,exponent),'IKEv1 RSA '+kind+'签名不匹配');
   out.push({...m,signatureVerification:{verified:true,kind:initiator?'SIG_I':'SIG_R',algorithm:'IKEv1 RSA PKCS#1 type-1',prf:'HMAC-'+cfg.prfHash,inputHex:hex(input),hashHex:hex(expected),signatureHex:hex(hashes[0].body),publicKey:{modulusHex:hex(modulus),exponentHex:hex(exponent)}}});
  }else{
   need(eq(expected,hashes[0].body),'IKEv1 '+kind+'不匹配');
   out.push({...m,hashVerification:{verified:true,kind,prf:'HMAC-'+cfg.prfHash,inputHex:hex(input),valueHex:hex(expected)}});
  }
 }}finally{key.fill(0);}
 need(out.some(m=>m.hashVerification||m.signatureVerification),'未发现可见HASH载荷；SIG须单独验签');return out;
}
async function decryptIkev1Session(messages,cfg,backend={}){
 need(!cfg.rsaPublicKeys||cfg.skeyidHex!==undefined,'RSA自动验签需要SKEYID');
 need(Array.isArray(messages)&&messages.length>0&&messages.length<=4096,'IKEv1会话报文数量错误');
 const block=cfg.cipher==='3DES-CBC'?8:16;
 need(['AES-CBC','3DES-CBC','SM4-CBC'].includes(cfg.cipher),'自动IV仅用于CBC');
 need(['SHA-1','SHA-256','SHA-384','SHA-512','MD5','SM3'].includes(cfg.hash),'须明确协商摘要算法');
 const same=messages[0],seen=new Map(),contexts=new Map(),out=[];
 const phaseTypes=[...new Set(messages.filter(m=>[2,4].includes(m.exchangeType)&&m.messageId==='00000000').map(m=>m.exchangeType))];need(phaseTypes.length===1,'自动IV需要唯一Main/Aggressive Mode阶段一');const phaseType=phaseTypes[0];
 need(new Set(messages.map(m=>m.responderSpi).filter(s=>!/^0+$/.test(s))).size<=1,'IKEv1自动IV不能混用不同响应方SPI');
 let phaseIv=null,phaseFinal=null,phaseStep=0;
 const digest=async a=>{let d;if(backend.digest)d=await backend.digest(cfg.hash,a);else{need(scope.crypto?.subtle&&cfg.hash!=='MD5'&&cfg.hash!=='SM3','协商摘要引擎不可用');d=new Uint8Array(await scope.crypto.subtle.digest(cfg.hash,a));}need(d instanceof Uint8Array&&d.length>=block,'IV摘要输出长度错误');return d.slice(0,block);};
 const ke=side=>{const values=messages.filter(m=>m.major===1&&!m.encrypted&&m.exchangeType===phaseType&&m.messageId==='00000000'&&m.senderRole===side).flatMap(m=>effective(m).filter(p=>p.type===4).map(p=>p.body));const unique=[...new Map(values.map(a=>[hex(a),a])).values()];need(unique.length===1,'阶段一双方DH值缺失或存在冲突，不能自动推导IV');return unique[0];};
 for(const m of messages){
  need(m.major===1&&m.initiatorSpi===same.initiatorSpi&&(m.responderSpi===same.responderSpi||/^0+$/.test(m.responderSpi)||/^0+$/.test(same.responderSpi)),'IKEv1自动IV不能混用SA');
  if(!m.encrypted){out.push(m);continue;}
  need(m.senderRole==='initiator'||m.senderRole==='responder','发送方未知，不能推进IV');
  const duplicateKey=m.senderRole+'|'+hex(m.raw);
  if(seen.has(duplicateKey)){const prior=seen.get(duplicateKey);out.push({...m,decryptedPayloads:prior.decryptedPayloads.map(p=>({...p,body:new Uint8Array(p.body),raw:new Uint8Array(p.raw)})),decryption:{...prior.decryption,retransmissionOf:prior.frameIndex}});continue;}
  let iv,context,seed;
  if(m.exchangeType===phaseType&&m.messageId==='00000000'){
   need(phaseType===4?phaseStep===0&&m.senderRole==='initiator':phaseStep<2&&m.senderRole===(phaseStep===0?'initiator':'responder'),'阶段一加密消息次序或方向不完整；请使用明确帧IV');
   if(!phaseIv)phaseIv=await digest(cat(ke('initiator'),ke('responder')));
   iv=phaseIv;seed=phaseStep===0?'HASH(g^xi||g^xr)':'previous-main-mode-ciphertext';
  }else{
   need([32,5].includes(m.exchangeType)&&m.messageId!=='00000000','此IKEv1交换不支持自动IV，须指定帧IV');
   need(phaseFinal,'缺少完整阶段一末密文块，不能推导阶段二IV');
   context=contexts.get(m.messageId);
   if(context){const opposite=context.starter==='initiator'?'responder':'initiator';need(context.exchange===m.exchangeType&&context.step<3&&m.exchangeType===32&&m.senderRole===(context.step%2?opposite:context.starter),'阶段二报文次序/方向冲突或Message ID复用');iv=context.iv;seed='previous-exchange-ciphertext';}
   else{iv=await digest(cat(phaseFinal,unhex(m.messageId)));seed='HASH(last-phase1-block||message-id)';context={exchange:m.exchangeType,step:0,starter:m.senderRole};}
  }
  const result=await decryptIkev1(m,{...cfg,ivHex:hex(iv)},backend),ps=result.decryptedPayloads;
  if(m.exchangeType===2)need(ps.some(p=>p.type===5)&&ps.some(p=>[8,9].includes(p.type)),'Main Mode解密后缺少ID或HASH/SIG，不推进IV');
  else if(m.exchangeType===4)need(ps.some(p=>[8,9].includes(p.type)),'Aggressive Mode末报文缺少HASH/SIG');
  else need(ps[0]?.type===8,'阶段二解密后首载荷不是HASH，不推进IV');
  if(m.exchangeType===32&&context.step<2)need(ps.some(p=>p.type===1),'Quick Mode首两报文缺少SA，不推进IV');
  if(m.exchangeType===2&&cfg.skeyidHex!==undefined&&!cfg.rsaPublicKeys){
   need(['SHA-1','SHA-256','SHA-384','SHA-512','MD5','SM3'].includes(cfg.prfHash),'HASH核验须明确HMAC PRF摘要prfHash');
   const ids=ps.filter(p=>p.type===5),hashes=ps.filter(p=>p.type===8);need(ids.length===1&&hashes.length===1&&!ps.some(p=>p.type===9),'HASH核验需要唯一ID和HASH；SIG须单独验签');
   const sas=messages.filter(x=>!x.encrypted&&x.exchangeType===2&&x.messageId==='00000000'&&x.senderRole==='initiator').flatMap(x=>effective(x).filter(p=>p.type===1).map(p=>p.body));
   const unique=[...new Map(sas.map(a=>[hex(a),a])).values()];need(unique.length===1,'缺少唯一原始发起方SA内容，不能组装HASH原文');
   const initiator=m.senderRole==='initiator',ci=unhex(m.initiatorSpi),cr=unhex(m.responderSpi);
   const input=cat(ke(initiator?'initiator':'responder'),ke(initiator?'responder':'initiator'),initiator?ci:cr,initiator?cr:ci,unique[0],ids[0].body),skeyid=unhex(cfg.skeyidHex);
   need(skeyid.length>0&&skeyid.length<=128,'SKEYID长度错误');
   let expected;try{expected=await hmac(cfg.prfHash,skeyid,input,backend);}finally{skeyid.fill(0);}
   need(expected instanceof Uint8Array&&eq(expected,hashes[0].body),'IKEv1 '+(initiator?'HASH_I':'HASH_R')+'不匹配');
   result.decryption.hashVerification={verified:true,kind:initiator?'HASH_I':'HASH_R',prf:'HMAC-'+cfg.prfHash,inputHex:hex(input),valueHex:hex(expected)};
   result.decryption.status='载荷已解密，'+(initiator?'HASH_I':'HASH_R')+'校验通过';
  }
  result.decryption.ivSource=seed;result.decryption.ivMode='derived';
  if([32,5].includes(m.exchangeType)&&cfg.skeyidAHex!==undefined){
   need(['SHA-1','SHA-256','SHA-384','SHA-512','MD5','SM3'].includes(cfg.prfHash),'阶段二HASH核验须明确prfHash');
   need(ps.filter(p=>p.type===8).length===1,'阶段二必须包含唯一HASH');
   const mid=unhex(m.messageId),tail=cat(...ps.slice(1).map(p=>p.raw));let input,kind;
   if(m.exchangeType===5){need(ps.length>=2&&ps.slice(1).every(p=>[11,12].includes(p.type)),'Informational须为Notify/Delete载荷');input=cat(mid,tail);kind='Informational HASH(1)';}
   else if(context.step===2){need(ps.length===1&&context.ni&&context.nr,'HASH(3)须有本交换双方Nonce且仅含HASH');input=cat(Uint8Array.of(0),mid,context.ni,context.nr);kind='Quick Mode HASH(3)';}
   else{const nonce=ps.filter(p=>p.type===10);need(nonce.length===1&&nonce[0].body.length>=8&&nonce[0].body.length<=256,'Quick Mode须有唯一8至256字节Nonce');if(context.step===0){input=cat(mid,tail);context.ni=new Uint8Array(nonce[0].body);kind='Quick Mode HASH(1)';}else{need(context.ni,'HASH(2)缺少本交换发起方Nonce');input=cat(mid,context.ni,tail);context.nr=new Uint8Array(nonce[0].body);kind='Quick Mode HASH(2)';}}
   const skeyidA=unhex(cfg.skeyidAHex);need(skeyidA.length>0&&skeyidA.length<=128,'SKEYID_a长度错误');let expected;
   try{expected=await hmac(cfg.prfHash,skeyidA,input,backend);}finally{skeyidA.fill(0);}
   need(expected instanceof Uint8Array&&eq(expected,ps[0].body),kind+'不匹配');
   result.decryption.hashVerification={verified:true,kind,prf:'HMAC-'+cfg.prfHash,inputHex:hex(input),valueHex:hex(expected)};result.decryption.status='载荷已解密，'+kind+'校验通过';
  }
  const next=unhex(result.decryption.nextIvHex);
  if(m.exchangeType===phaseType){phaseIv=next;if(++phaseStep===(phaseType===4?1:2))phaseFinal=next;}
  else{context.iv=next;context.step++;contexts.set(m.messageId,context);}
  seen.set(duplicateKey,result);out.push(result);
 }
 return (phaseType===4||cfg.rsaPublicKeys)&&cfg.skeyidHex!==undefined?verifyIkev1Phase1Hashes(out,cfg,backend):out;
}
async function decryptIkeContent(m,cfg,backend,p){
 activeIke(backend);need(m.major===2&&m.complete,'需要完整IKEv2报文');
 const skip=p.type===53?4:0,key=unhex(cfg.keyHex),a=p.body.subarray(skip);let plain,ik;
 try{
  if(cfg.cipher==='AES-GCM'){
   const salt=unhex(cfg.saltHex||''),tag=cfg.tagBytes??16;
   need([16,24,32].includes(key.length)&&salt.length===4&&[8,12,16].includes(tag)&&a.length>=8+tag+1,'AES-GCM密钥/盐/标签参数错误');
   const iv=cat(salt,a.subarray(0,8)),aad=m.raw.slice(0,p.bodyOffset-m.markerBytes+skip),encrypted=a.slice(8);
   let out;
   if(backend.aesGcm)out=await backend.aesGcm(encrypted,key.slice(),iv,aad,tag);
   else{need(scope.crypto?.subtle,'AES-GCM引擎不可用');const k=await scope.crypto.subtle.importKey('raw',key,'AES-GCM',false,['decrypt']);activeIke(backend);out=new Uint8Array(await scope.crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:aad,tagLength:tag*8},k,encrypted));}
   plain=ikeBytes(out,a.length-8-tag,'AES-GCM解密');
  }else{
   need(['AES-CBC','SM4-CBC','3DES-CBC'].includes(cfg.cipher),'未支持此IKE解密配置');
   const spec={'HMAC-SHA1-96':['SHA-1',12],'HMAC-SHA256-128':['SHA-256',16],'HMAC-SHA384-192':['SHA-384',24],'HMAC-SHA512-256':['SHA-512',32],'HMAC-SM3-128':['SM3',16]}[cfg.integrity];
   need(spec,'必须明确完整性算法，不跳过ICV');const tag=spec[1],block=cfg.cipher==='3DES-CBC'?8:16;ik=unhex(cfg.integrityKeyHex);
   need((cfg.cipher==='AES-CBC'?[16,24,32].includes(key.length):cfg.cipher==='SM4-CBC'?key.length===16:key.length===24)&&ik.length&&a.length>=block*2+tag&&(a.length-block-tag)%block===0,'SK密文/ICV长度错误');
   const digest=await hmac(spec[0],ik,m.raw.subarray(0,-tag),backend);activeIke(backend);
   need(eq(digest.subarray(0,tag),m.raw.subarray(-tag)),'IKE完整性ICV不匹配');
   need(typeof backend.cbcNoPadding==='function','CBC原始分组解密引擎不可用');
   plain=ikeBytes(await backend.cbcNoPadding(a.slice(block,-tag),key.slice(),a.slice(0,block),cfg.cipher),a.length-block-tag,'CBC原始解密');
  }
  activeIke(backend);need(plain.length>0,'解密结果为空');const padding=plain.at(-1);need(padding<plain.length,'IKE Pad Length错误');return plain.slice(0,plain.length-padding-1);
 }finally{key.fill(0);ik?.fill(0);plain?.fill(0);}
}
async function decryptIkev2(m,cfg,backend={}){
 activeIke(backend);m=pinIkev2(m);cfg={...cfg};const p=m.payloads.find(p=>p.type===46);need(p,'需要SK载荷；SKF需逐片认证解密后重组');
 const body=await decryptIkeContent(m,cfg,backend,p);
 try{const decoded=payloads(body,p.innerFirstType,2,0);need(!decoded.issues.length,'解密载荷链错误：'+decoded.issues.join('；'));activeIke(backend);return {...m,decryptedPayloads:decoded.payloads,decryption:{status:'完整性校验通过并解密',cipher:cfg.cipher,integrity:cfg.cipher==='AES-GCM'?'AEAD':cfg.integrity},issues:[...m.issues]};}finally{body.fill(0);}
}
// RFC7383: authenticate/decrypt each fragment BEFORE concatenating plaintext.
async function decryptIkev2Fragments(messages,cfg,backend={}){
 activeIke(backend);need(Array.isArray(messages)&&messages.length>0&&messages.length<=4096,'SKF片数为空或超过4096');
 let bytes=0;for(const m of messages){need(m?.raw instanceof Uint8Array,'SKF需要原始字节');bytes+=m.raw.length;need(bytes<=64*1048576,'SKF本批捕获字节超过64 MiB预算');}
 messages=messages.map(pinIkev2);cfg={...cfg};
 const id=m=>[m.initiatorSpi,m.responderSpi,m.version,m.exchangeType,m.flags,m.messageId,m.srcIp,m.dstIp,m.srcPort,m.dstPort].join('|');
 const first=messages[0],group=id(first),pieces=new Map(),discarded=[];let total=null,size=0;
 for(const m of messages){
  activeIke(backend);need(m.major===2&&m.complete&&id(m)===group,'SKF会话、方向、交换或报文编号不一致');
  need(!m.issues.length,'SKF报文结构存在错误');
  const p=m.payloads.at(-1);need(p?.type===53&&p.body.length>=4,'需要SKF载荷');
  const n=p.fragmentNumber,t=p.totalFragments;need(n>=1&&n<=t&&t<=4096,'SKF分片编号或数量无效');
  need(n===1?p.innerFirstType!==0:p.innerFirstType===0,'SKF后续片Next Payload必须为0');
  if(total!==null&&(t<total||(t>total&&pieces.size===total))){discarded.push({frameIndex:m.frameIndex,totalFragments:t,reason:t<total?'旧轮次分片':'已完成重组后的新轮次'});continue;}
  const prior=t===total?pieces.get(n):null;if(prior){need(eq(prior.message.raw,m.raw),'SKF相同编号内容冲突');prior.frames.push(m.frameIndex);continue;}
  const body=await decryptIkeContent(m,cfg,backend,p);
  // An unauthenticated larger Total Fragments must never flush a valid queue.
  if(total!==null&&t>total){for(const old of pieces.values())discarded.push({frameIndex:old.message.frameIndex,totalFragments:total,reason:'已被认证的新轮次替代'});pieces.clear();size=0;}
  total=t;size+=body.length;need(size<=MAX,'SKF重组超过16 MiB');
  pieces.set(n,{message:m,payload:p,body,frames:[m.frameIndex]});
 }
 need(pieces.size===total,'SKF缺片，不能重组');
 const ordered=Array.from({length:total},(_,i)=>pieces.get(i+1));need(ordered.every(Boolean),'SKF缺少连续分片');
 const body=cat(...ordered.map(p=>p.body)),decoded=payloads(body,ordered[0].payload.innerFirstType,2,0);need(!decoded.issues.length,'SKF重组载荷链错误：'+decoded.issues.join('；'));
 let offset=0;const fragments=ordered.map((p,i)=>{const result={number:i+1,frameIndices:p.frames,plaintextOffset:offset,length:p.body.length};offset+=p.body.length;return result;});
 activeIke(backend);return {...ordered[0].message,decryptedPayloads:decoded.payloads,decryption:{status:'逐片完整性校验通过并重组',cipher:cfg.cipher,integrity:cfg.cipher==='AES-GCM'?'AEAD':cfg.integrity,fragments,discardedFragments:discarded},issues:[...ordered[0].message.issues]};
}
const SIG_SCHEMES={0x0201:'RSA PKCS#1 / SHA-1',0x0401:'RSA PKCS#1 / SHA-256',0x0501:'RSA PKCS#1 / SHA-384',0x0601:'RSA PKCS#1 / SHA-512',0x0202:'DSA / SHA-1',0x0402:'DSA / SHA-256',0x0203:'ECDSA / SHA-1',0x0403:'ECDSA P-256 / SHA-256',0x0503:'ECDSA P-384 / SHA-384',0x0603:'ECDSA P-521 / SHA-512',0x0708:'SM2 / SM3',0x0804:'RSA-PSS-RSAE / SHA-256',0x0805:'RSA-PSS-RSAE / SHA-384',0x0806:'RSA-PSS-RSAE / SHA-512',0x0807:'Ed25519',0x0808:'Ed448',0x0809:'RSA-PSS-PSS / SHA-256',0x080a:'RSA-PSS-PSS / SHA-384',0x080b:'RSA-PSS-PSS / SHA-512'};
const HANDSHAKES={0:'HelloRequest',1:'ClientHello',2:'ServerHello',4:'NewSessionTicket',5:'EndOfEarlyData',8:'EncryptedExtensions',11:'Certificate',12:'ServerKeyExchange',13:'CertificateRequest',14:'ServerHelloDone',15:'CertificateVerify',16:'ClientKeyExchange',20:'Finished',24:'KeyUpdate',25:'CompressedCertificate',254:'message_hash'};
function vector(a,offset,width){need(offset+width<=a.length,'向量长度头截断');let n=0;for(let i=0;i<width;i++)n=n*256+a[offset+i];const start=offset+width;need(start+n<=a.length,'向量内容截断');return {start,end:start+n,bytes:a.subarray(start,start+n)};}
function certificateList(a,version='TLS 1.2'){let p=0;const out=[];const tls13=version==='TLS 1.3';if(tls13)p=vector(a,0,1).end;const list=vector(a,p,3);need(list.end===a.length,'Certificate列表边界错误');p=list.start;while(p<list.end){need(out.length<512,'证书数量超过512');const c=vector(a,p,3);need(c.bytes.length>0,'证书条目为空');p=c.end;let extensionsHex='';if(tls13){const ext=vector(a,p,2);p=ext.end;extensionsHex=hex(ext.bytes);}out.push({bytes:new Uint8Array(c.bytes),offset:c.start,length:c.bytes.length,isX509:certificateShape(c.bytes),extensionsHex});}need(p===list.end,'证书条目边界错误');return out;}
function signatureField(a,schemePresent=true,offset=0){let p=offset,scheme=null;if(schemePresent){need(p+2<=a.length,'签名方案截断');scheme=u16(a,p);p+=2;}const sig=vector(a,p,2);need(sig.end===a.length&&sig.bytes.length>0,'签名长度或尾部错误');return {scheme,algorithm:scheme===null?'协议版本规定的签名算法':SIG_SCHEMES[scheme]||`SignatureScheme 0x${scheme.toString(16).padStart(4,'0')}`,bytes:new Uint8Array(sig.bytes),offset:sig.start,length:sig.bytes.length};}
function serverKeyExchange(body,{version='TLS 1.2',keyExchange='',clientRandom,serverRandom}={}){let p=0;const fields=[];if(/PSK|anon/i.test(keyExchange))return {kind:'key-exchange',algorithm:keyExchange,rawHex:hex(body),signature:null};if(/ECDHE/i.test(keyExchange)){need(body.length>=4&&body[0]===3,'只自动拆分named_curve ECDHE参数');const curve=u16(body,1),point=vector(body,3,1);fields.push({name:'named_curve',value:curve},{name:'ECPoint',hex:hex(point.bytes)});p=point.end;}else if(/DHE|^DH$/i.test(keyExchange)){for(const name of ['dh_p','dh_g','dh_Ys']){const v=vector(body,p,2);fields.push({name,hex:hex(v.bytes)});p=v.end;}}else return {kind:'key-exchange',algorithm:keyExchange,rawHex:hex(body),signature:null};const signature=signatureField(body,version==='TLS 1.2',p);return {kind:'key-exchange',parameters:fields,parametersHex:hex(body.subarray(0,p)),signature,signedBytes:clientRandom?.length===32&&serverRandom?.length===32?cat(clientRandom,serverRandom,body.subarray(0,p)):null};}
function tlsStream(a,options={}){need(a instanceof Uint8Array&&a.length<=MAX,'TLS流大小错误');const records=[],handshakes=[],issues=[],transcript=[];let pending=new Uint8Array(),offset=0,encrypted=false,handshakeBlocked=false;while(offset+5<=a.length){const type=a[offset],length=u16(a,offset+3),end=offset+5+length;if(![20,21,22,23,24].includes(type)||!((a[offset+1]===3&&a[offset+2]>=1&&a[offset+2]<=4)||(a[offset+1]===1&&a[offset+2]===1))||length>18432){issues.push(`TLS记录头不匹配 @${offset}`);break;}if(end>a.length){issues.push(`TLS记录截断 @${offset}`);break;}const fragment=a.slice(offset+5,end),record={contentType:type,typeName:{20:'ChangeCipherSpec',21:'Alert',22:'Handshake',23:'ApplicationData',24:'Heartbeat'}[type],versionName:a[offset+1]===1?'TLCP 1.1':`TLS record 3.${a[offset+2]}`,length,offset,end,fragment,handshakeNames:[],encrypted};records.push(record);
 if(type===20){if(fragment.length!==1||fragment[0]!==1){issues.push('ChangeCipherSpec内容错误');break;}if(options.version!=='TLS 1.3'){encrypted=true;if(pending.length)issues.push('CCS前存在不完整Handshake');pending=new Uint8Array();}}
 // TLS 1.3 forbids interleaving handshake fragments (RFC8446 5.1).
 // Valid unprotected compatibility CCS is explicitly ignored by section 5;
 // retain the looser legacy TLS 1.2 behavior rather than applying 1.3 to it.
 if(options.version==='TLS 1.3'&&pending.length&&type!==22&&type!==20&&!handshakeBlocked){issues.push(`TLS 1.3握手分片被其他记录类型中断 @${offset}，未跨记录交错拼接`);handshakeBlocked=true;}
 if(type===22&&!encrypted&&!handshakeBlocked){pending=cat(pending,fragment);let p=0;while(p+4<=pending.length){const ht=pending[p],len=u24(pending,p+1),he=p+4+len;need(len<=MAX,'Handshake长度超过预算');if(he>pending.length)break;const raw=pending.slice(p,he),h={type:ht,typeName:HANDSHAKES[ht]||`Handshake-${ht}`,body:pending.slice(p+4,he),raw,recordEndOffset:end};handshakes.push(h);need(handshakes.length<=65536,'Handshake数量超限');transcript.push(raw);record.handshakeNames.push(h.typeName);p=he;}pending=pending.slice(p);}
 offset=end;}if(offset<a.length&&!issues.length)issues.push('TLS记录头截断');if(pending.length&&!handshakeBlocked)issues.push(`TLS流末尾存在${pending.length}字节不完整Handshake`);return {records,handshakes,parsedBytes:offset,totalBytes:a.length,pendingHandshakeBytes:pending.length,handshakeTranscript:cat(...transcript),issues};}
function tlsStatus(client,server,version){
 const streams=[client,server],all=streams.flatMap(s=>s.handshakes||[]),finish=streams.map(s=>(s.handshakes||[]).some(h=>h.type===20&&h.body?.length>=12));
 if(finish.every(Boolean))return '已观察到双方Finished（尚未校验verify_data）';
 if(version==='TLS 1.3'&&streams.some(s=>(s.records||[]).some(r=>r.contentType===23)))return '已观察到TLS 1.3加密记录；未解密的认证过程不可见';
 const protectedExchange=s=>{const rs=s.records||[],ccs=rs.findIndex(r=>r.contentType===20&&r.fragment?.length===1&&r.fragment[0]===1),handshake=rs.findIndex((r,i)=>i>ccs&&ccs>=0&&r.contentType===22&&r.encrypted&&r.length>0);return {handshake:handshake>=0,application:handshake>=0&&rs.some((r,i)=>i>handshake&&r.contentType===23&&r.length>0)};};
 const exchange=streams.map(protectedExchange);
 if(all.some(h=>h.type===1)&&all.some(h=>h.type===2)&&exchange.every(e=>e.handshake))return exchange.every(e=>e.application)?'已进入双向加密通信；双方已交换CCS及加密握手记录':'双方已交换CCS及加密握手记录；Finished内容处于加密保护中';
 if(all.some(h=>h.type===2))return '已观察到ServerHello；尚无完整的双向后续握手记录';if(all.some(h=>h.type===1))return '仅观察到ClientHello';return '仅观察到记录层数据';
}
function tlsCapturedStream(a,options={}){
 const strict=tlsStream(a,options);if(strict.records.length||!strict.issues.length)return strict;
 // Recovery is only for a leading non-TLS prefix, never after a valid record.
 // Require a complete Hello in a complete record; preserve original offsets.
 for(let start=1;start<Math.min(65536,a.length-43);start++){
  if(a[start]!==22||!((a[start+1]===3&&a[start+2]>=1&&a[start+2]<=4)||(a[start+1]===1&&a[start+2]===1)))continue;
  const length=u16(a,start+3),end=start+5+length,kind=a[start+5],body=u24(a,start+6);
  if(length>18432||end>a.length||![1,2].includes(kind)||body<38||body+4>length)continue;
  if(options.helloType&&kind!==options.helloType)continue;
  const parsed=tlsStream(a.slice(start),options);if(!parsed.handshakes.length)continue;
  parsed.records.forEach(r=>{r.offset+=start;r.end+=start;});parsed.handshakes.forEach(h=>h.recordEndOffset+=start);
  // Diagnostics use the same original direction-stream coordinate as records;
  // tlsStream above parsed a slice, so its reported offsets need the prefix.
  parsed.issues=parsed.issues.map(issue=>issue.replace(/ @(\d+)/g,(_,offset)=>` @${Number(offset)+start}`));
  parsed.parsedBytes+=start;parsed.totalBytes=a.length;parsed.leadingBytesHex=hex(a.slice(0,start));parsed.leadingBytes=start;
  parsed.issues.unshift(`TLS起点前保留${start}字节非TLS数据；后续偏移仍对应原方向流`);return parsed;
 }
 return strict;
}
function hasCertificate(row,detailKey){
 const candidates=[...(row[detailKey]?.clientCertificates||[]),...(row[detailKey]?.serverCertificates||[]),...(row.tlsDetail?.clientCertificates||[]),...(row.tlsDetail?.serverCertificates||[]),...(row.ipsecDetail?.clientCertificates||[]),...(row.ipsecDetail?.serverCertificates||[]),...(row.harFlow?.certificates||[]),...(row.ukeyDetail?.certificates||[])];
 if(candidates.some(c=>c.bytes instanceof Uint8Array&&certificateShape(c.bytes)))return true;
 return (row.certificates||[]).some(c=>c?.validDer===true||(c?.bytes instanceof Uint8Array&&certificateShape(c.bytes)));
}
function certificateFirst(rows,detailKey){return rows.map((row,i)=>({row,i,found:hasCertificate(row,detailKey)})).sort((a,b)=>Number(b.found)-Number(a.found)||a.i-b.i).map(x=>x.row);}
scope.WorkspaceProtocolEvidence=Object.freeze({hex,unhex,cat,eq,tlv,children,oid,algorithmIdentifier,certificateShape,payloads,parseIke,effective,location,scanCertificates,certificateEvidence,authentication,proposals,notifications,observe,sessionGroups,decryptIkev1,verifyIkev1RsaSignature,verifyIkev1Phase1Hashes,decryptIkev1Session,decryptIkev2,decryptIkev2Fragments,certificateList,signatureField,serverKeyExchange,tlsStream,tlsCapturedStream,tlsStatus,hasCertificate,certificateFirst,signatureSchemes:Object.freeze(SIG_SCHEMES),transformNames:Object.freeze(TRANS)});
})(globalThis);
