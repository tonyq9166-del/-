/* GB/T 35275-2026 clause 10 / GB/T 47471-2026 clause 13.
 * Digest equality is not signature or trust validation. */
((scope)=>{
 'use strict';
 const need=(ok,message)=>{if(!ok)throw new TypeError(message);};
 const join=parts=>{const n=parts.reduce((n,p)=>n+p.length,0),out=new Uint8Array(n);let p=0;for(const a of parts){out.set(a,p);p+=a.length;}return out;};
 const equal=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
 function settingsFor(options){
  const settings={...options};
  for(const key of ['check','yield'])if(settings[key]!==undefined)need(typeof settings[key]==='function',key+'必须为函数');
  return settings;
 }
 function digestResult(value){
  need(value instanceof Uint8Array&&value.length===32,'SM3引擎返回类型或长度错误，未生成或核验摘要消息');
  return new Uint8Array(value);
 }
 const profiles=Object.freeze({SM2:{version:1,branch:2,type:10},SM9:{version:2,branch:4,type:7}});
 function profileFor(name){need(Object.hasOwn(profiles,name),'未知摘要消息格式');return profiles[name];}
 function parse(input,check=()=>{}){
  need(input instanceof Uint8Array,'消息必须为字节数组');let count=0;
  function node(start,end,depth){
   check();need(++count<=100000&&depth<=64,'ASN.1结构过深或节点过多');need(start+2<=end,'ASN.1头截断');
   let p=start,tag=input[p++],length=input[p++];need(tag!==0&&(tag&31)!==31,'不支持的标签或意外EOC');
   const indefinite=length===128;
   if(indefinite)need(!!(tag&32),'基本类型不能使用不定长编码');
   else if(length&128){const n=length&127;need(n>0&&n<=6&&p+n<=end,'ASN.1长度字段无效');length=0;for(let i=0;i<n;i++)length=length*256+input[p++];}
   const contentStart=p,limit=indefinite?end:p+length;need(Number.isSafeInteger(limit)&&limit<=end,'ASN.1内容截断');
   const children=[];
   if(tag&32){while(p<limit){if(indefinite&&p+2<=limit&&input[p]===0&&input[p+1]===0)return {tag,children,value:input.subarray(contentStart,p),end:p+2};const child=node(p,limit,depth+1);children.push(child);p=child.end;}need(!indefinite,'不定长内容缺少EOC');}
   return {tag,children,value:input.subarray(contentStart,limit),end:limit};
  }
  const root=node(0,input.length,0);need(root.end===input.length,'消息尾部存在额外数据');return root;
 }
 function oid(node){
  need(node?.tag===6&&node.value.length>0,'OID字段错误');let value=0n,parts=[],first=true;
  for(const b of node.value){need(!(value===0n&&b===128),'OID非最短编码');value=value*128n+BigInt(b&127);if(!(b&128)){if(first){parts.push(value<40n?0n:value<80n?1n:2n);parts.push(value-(parts[0]*40n));first=false;}else parts.push(value);value=0n;}}
  need(!(node.value.at(-1)&128),'OID截断');return parts.join('.');
 }
 function octets(node){need(node?.tag===4||node?.tag===36,'需要OCTET STRING');return node.tag===4?[node.value]:node.children.flatMap(octets);}
 function inspect(input,options={}){
  const check=options.check||(()=>{});let root=parse(input,check),wrapped=false,profile=options.profile===undefined?'SM2':options.profile;profileFor(profile);
  need(root.tag===48,'需要SEQUENCE');
  if(root.children[0]?.tag===6){const type=oid(root.children[0]),detected=Object.keys(profiles).find(k=>type===`1.2.156.10197.6.1.4.${profiles[k].branch}.${profiles[k].type}`);need(root.children.length===2&&detected,'不是SM2/SM9 DigestedData ContentInfo');need(options.profile===undefined||profile===detected,'所选格式与消息OID不一致');profile=detected;const wrapper=root.children[1];need(wrapper.tag===160&&wrapper.children.length===1,'ContentInfo显式内容错误');root=wrapper.children[0];wrapped=true;}
  need(root.tag===48&&root.children.length===4,'DigestedData字段数量错误');const [version,algorithm,content,digest]=root.children;
  const spec=profileFor(profile);need(version.tag===2&&version.value.length===1&&version.value[0]===spec.version,`${profile} DigestedData版本必须为${spec.version}`);
  const digestAlgorithmOid=algorithm?.tag===48&&algorithm.children.length?oid(algorithm.children[0]):null;
  need(algorithm.tag===48&&[1,2].includes(algorithm.children.length)&&['1.2.156.10197.1.401','1.2.156.10197.1.401.1'].includes(digestAlgorithmOid),'摘要算法必须为SM3（不接受SM3-HMAC标识）');
  if(algorithm.children.length===2)need(algorithm.children[1].tag===5&&algorithm.children[1].value.length===0,'SM3参数必须缺省或NULL');
  need(content.tag===48&&[1,2].includes(content.children.length),'EncapsulatedContentInfo结构错误');const contentType=oid(content.children[0]);let parts=null;
  if(content.children.length===2){const wrapper=content.children[1];need(wrapper.tag===160&&wrapper.children.length===1,'eContent显式封装错误');parts=octets(wrapper.children[0]);}
  const digestBytes=join(octets(digest));need(digestBytes.length===32,'SM3摘要必须为32字节');
  if(parts===null&&options.detachedContent!==undefined){need(options.detachedContent instanceof Uint8Array,'外部内容必须为字节数组');parts=[options.detachedContent];}
  else if(parts!==null&&options.detachedContent!==undefined)throw new TypeError('已有内嵌内容，不能用外部内容替换');
  return {profile,version:spec.version,wrapped,contentType,digestAlgorithmOid,parts,digest:digestBytes,contentPresent:parts!==null,contentLength:parts?.reduce((n,p)=>n+p.length,0)??null};
 }
 async function verify(input,options={}){
  need(input instanceof Uint8Array,'消息必须为字节数组');
  const snapshot=new Uint8Array(input),settings=settingsFor(options);
  if(settings.detachedContent instanceof Uint8Array)settings.detachedContent=new Uint8Array(settings.detachedContent);
  const result=inspect(snapshot,settings),check=settings.check||(()=>{});
  if(!result.contentPresent)return {...result,verified:null,executed:false,scope:'digest-only',note:'未附内容，无法计算摘要'};
  need(scope.WorkspaceDigestCore,'摘要组件未加载');const hash=scope.WorkspaceDigestCore.createHasher('SM3');
  for(const part of result.parts){for(let p=0;p<part.length;p+=1048576){check();hash.update(part.subarray(p,p+1048576));if(settings.yield)await settings.yield();}}
  check();const calculated=digestResult(hash.digest());check();return {...result,calculated,verified:equal(calculated,result.digest),executed:true,scope:'digest-only',note:'仅核对SM3摘要，不代表签名或来源可信'};
 }
 function der(tag,...parts){const value=join(parts),length=[];let n=value.length;do{length.unshift(n%256);n=Math.floor(n/256);}while(n);return join([Uint8Array.of(tag,...(value.length<128?[value.length]:[128+length.length,...length])),value]);}
 async function create(input,options={}){
  need(input instanceof Uint8Array,'内容必须为字节数组');need(scope.WorkspaceDigestCore,'摘要组件未加载');
  // Content and encoding choices belong to one operation, before any hook/yield.
  const settings=settingsFor(options),content=new Uint8Array(input);
  const profile=settings.profile===undefined?'SM2':settings.profile,spec=profileFor(profile);
  for(const key of ['detached','wrapped'])if(settings[key]!==undefined)need(typeof settings[key]==='boolean',key+'必须为布尔值');
  const check=settings.check||(()=>{});check();const hash=scope.WorkspaceDigestCore.createHasher('SM3');
  for(let p=0;p<content.length;p+=1048576){check();hash.update(content.subarray(p,p+1048576));if(settings.yield)await settings.yield();}
  check();const digest=digestResult(hash.digest());check();const sm3=Uint8Array.of(6,8,42,129,28,207,85,1,131,17),data=Uint8Array.of(6,10,42,129,28,207,85,6,1,4,spec.branch,1);
  const encapsulated=der(48,data,...(settings.detached?[]:[der(160,der(4,content))]));
  const internal=der(48,Uint8Array.of(2,1,spec.version),der(48,sm3),encapsulated,der(4,digest));
  const digestedType=new Uint8Array(data);digestedType[digestedType.length-1]=spec.type;
  const bytes=settings.wrapped===false?internal:der(48,digestedType,der(160,internal));
  return {profile,version:spec.version,bytes,digest,contentType:`1.2.156.10197.6.1.4.${spec.branch}.1`,contentLength:content.length,detached:!!settings.detached,wrapped:settings.wrapped!==false,scope:'digest-only'};
 }
 scope.WorkspaceSm2DigestedData=Object.freeze({inspect,verify,create});
})(globalThis);
