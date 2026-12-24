/* ISO/TS 32004:2024 §§5/6, RFC5652 §9, RFC5869, RFC3394.
 * Verify original token / PDF bytes. A MAC proves file-key possession, not identity.
 * No writer, CMS re-encoder, signature verifier or trust-store mutation. */
((scope)=>{
  'use strict';
  const O={auth:'1.2.840.113549.1.9.16.1.2',info:'1.0.32004.1.0',kdf:'1.0.32004.1.1',attached:'1.0.32004.1.2',wrap:'2.16.840.1.101.3.4.1.45',hmac:'1.2.840.113549.2.9',ct:'1.2.840.113549.1.9.3',md:'1.2.840.113549.1.9.4',ap:'1.2.840.113549.1.9.52',signed:'1.2.840.113549.1.7.2'};
  const HASH=Object.freeze({'2.16.840.1.101.3.4.2.1':'SHA-256','2.16.840.1.101.3.4.2.2':'SHA-384','2.16.840.1.101.3.4.2.3':'SHA-512','2.16.840.1.101.3.4.2.8':'SHA3-256','2.16.840.1.101.3.4.2.9':'SHA3-384','2.16.840.1.101.3.4.2.10':'SHA3-512'});
  const need=(ok,note)=>{if(!ok)throw Error(note);},unsupported=note=>{throw Object.assign(Error(note),{unsupported:true});};
  const eq=(a,b)=>{let d=a.length^b.length;for(let i=0;i<Math.max(a.length,b.length);i++)d|=(a[i]||0)^(b[i]||0);return d===0;};
  const nm=v=>v?.kind==='name'?v.value:'',num=v=>v?.kind==='number'&&Number.isSafeInteger(v.value)?v.value:null;
  const cat=(...a)=>{const out=new Uint8Array(a.reduce((n,b)=>n+b.length,0));let at=0;for(const b of a){out.set(b,at);at+=b.length;}return out;};
  const hex=a=>Array.from(a,b=>b.toString(16).padStart(2,'0')).join('');
  function der(bytes,{padding=false,maximum=131072,ber=false}={}){
    need(bytes instanceof Uint8Array&&bytes.length>0&&bytes.length<=maximum,'PDF MAC CMS为空或超出解析上限。');let count=0;
    function read(at,limit,depth){
      need(depth<=24&&++count<=8192,'PDF MAC ASN.1层数或节点数超限。');need(at+2<=limit,'PDF MAC ASN.1头截断。');const start=at,tag=bytes[at++];need((tag&31)!==31&&tag!==0,'PDF MAC ASN.1标签无效或未支持。');let len=bytes[at++];const indefinite=len===128;need(!indefinite||ber,'PDF MAC须使用定长DER，不能使用不定长BER。');need(!indefinite||(tag&32),'PDF MAC不定长BER只能用于构造类型。');
      if(len>128){const n=len&127;need(n<=4&&at+n<=limit&&(ber||bytes[at]!==0),'PDF MAC DER长度无效。');len=0;for(let i=0;i<n;i++)len=len*256+bytes[at++];need(ber||len>=128,'PDF MAC DER长度不是最短编码。');}
      const content=at,children=[];let contentEnd=indefinite?limit:at+len,end=contentEnd;need(contentEnd<=limit,'PDF MAC ASN.1内容截断。');if(tag&32){while(at<contentEnd){if(indefinite&&bytes[at]===0&&bytes[at+1]===0){contentEnd=at;end=at+2;break;}const c=read(at,contentEnd,depth+1);children.push(c);at=c.end;}need(indefinite?end===at+2&&end<=limit:at===end,'PDF MAC ASN.1子节点越界或BER缺少结束标记。');}
      if(indefinite)len=contentEnd-content;
      if(tag===5)need(len===0,'DER NULL含多余内容。');if(tag===2)need(len>0&&!(len>1&&bytes[content]===0&&bytes[content+1]<128)&&!(len>1&&bytes[content]===255&&bytes[content+1]>=128),'DER INTEGER不是最短编码。');
      const node={tag,start,content,end,children,bytes:bytes.subarray(content,contentEnd),raw:bytes.subarray(start,end)};if(tag===49&&!ber)sorted(children);return node;
    }
    const root=read(0,bytes.length,0);need(padding?bytes.subarray(root.end).every(v=>v===0):root.end===bytes.length,'PDF MAC DER后有额外数据。');return root;
  }
  function sorted(a){for(let i=1;i<a.length;i++){const x=a[i-1].raw,y=a[i].raw;let c=0;for(let j=0;j<Math.min(x.length,y.length);j++)if(x[j]!==y[j]){c=x[j]-y[j];break;}if(!c)c=x.length-y.length;need(c<=0,'PDF MAC SET OF不是DER排序。');}}
  function tag(n,t,label){need(n?.tag===t,label+'类型无效。');return n;}
  function oid(n){tag(n,6,'OID');need(n.bytes.length>0,'OID为空。');const a=[];let v=0,first=true;for(const b of n.bytes){need(!(first&&b===128),'OID不是最短编码。');v=v*128+(b&127);need(Number.isSafeInteger(v),'OID分量超限。');first=false;if(!(b&128)){a.push(v);v=0;first=true;}}need(first,'OID截断。');const firstArc=a.shift();return [firstArc<40?0:firstArc<80?1:2,firstArc<40?firstArc:firstArc<80?firstArc-40:firstArc-80,...a].join('.');}
  function zero(n,label){tag(n,2,label);need(n.bytes.length===1&&n.bytes[0]===0,label+'必须为0。');}
  function alg(n,expected,{implicit=false,noParams=false}={}){tag(n,implicit?n?.tag:48,'算法标识');need(n.children.length>=1&&n.children.length<=2,'算法标识字段数无效。');const id=oid(n.children[0]);if(expected)need(id===expected,'PDF MAC算法标识不符：'+id+'。');if(noParams)need(n.children.length===1,'PDF MAC KDF/包装算法参数必须缺省。');else if(n.children.length===2)tag(n.children[1],5,'算法参数');return id;}
  function attrs(n,expectedTag,{canonical=true}={}){tag(n,expectedTag,'CMS属性');need(n.children.length>0&&n.children.length<=64,'CMS属性数量无效。');if(canonical){der(n.raw);sorted(n.children);}const m=new Map();for(const a of n.children){tag(a,48,'CMS属性');need(a.children.length===2,'CMS属性字段数无效。');const id=oid(a.children[0]),values=tag(a.children[1],49,'CMS属性值');need(values.children.length>0,'CMS属性值为空。');const list=m.get(id)||[];list.push(values.children);m.set(id,list);}return m;}
  function unique(m,id,label,optional=false){const a=m.get(id);if(optional&&!a)return null;need(a?.length===1&&a[0].length===1,label+'必须恰好出现一次且只有一个值。');return a[0][0];}
  function originator(n){
    tag(n,160,'originatorInfo');need(n.children.length<=2,'originatorInfo字段数量无效。');let previous=-1,version=0;const counts={x509:0,extendedCertificates:0,attributeCertificatesV1:0,attributeCertificatesV2:0,otherCertificates:0,crls:0,otherRevocations:0};
    function signedObject(item){need(item.children.length===3&&item.children[0].tag===48&&item.children[1].tag===48&&item.children[2].tag===3,'originatorInfo证书/撤销对象结构无效。');const bits=item.children[2].bytes;need(bits.length>1&&bits[0]===0,'originatorInfo签名位串无效。');}
    for(const field of n.children){need([160,161].includes(field.tag)&&field.tag>previous,'originatorInfo字段重复、次序或类型无效。');previous=field.tag;need(field.children.length<=64,'originatorInfo单类材料超过64项。');sorted(field.children);
      for(const item of field.children){
        if(field.tag===160){const kind={48:'x509',160:'extendedCertificates',161:'attributeCertificatesV1',162:'attributeCertificatesV2',163:'otherCertificates'}[item.tag];need(kind,'originatorInfo证书选择类型无效。');counts[kind]++;if(item.tag===163){need(item.children.length===2,'其他证书格式字段无效。');oid(item.children[0]);version=3;}else{signedObject(item);if(item.tag===162&&version!==3)version=1;}}
        else if(item.tag===48){signedObject(item);counts.crls++;}else{need(item.tag===161&&item.children.length===2,'originatorInfo撤销材料选择无效。');oid(item.children[0]);counts.otherRevocations++;version=3;}
      }
    }
    return{present:true,rawHex:hex(n.raw),counts,requiredVersion:version,authenticated:false,usedForKeyDerivation:false,trustChecked:false,note:'附带资料只保留原字节与结构，未受本次MAC认证，不参与密钥派生，也未用于证书链或信任判断。'};
  }
  function tokenInfo(token){
    const ci=tag(der(token),48,'PDF MAC ContentInfo');need(ci.children.length===2&&oid(ci.children[0])===O.auth,'PDF MAC不是AuthenticatedData。');const wrapper=tag(ci.children[1],160,'PDF MAC内容');need(wrapper.children.length===1,'PDF MAC内容数量无效。');const ad=tag(wrapper.children[0],48,'AuthenticatedData'),originatorInfo=ad.children[1]?.tag===160?originator(ad.children[1]):null,a=originatorInfo?[ad.children[0],...ad.children.slice(2)]:ad.children;need(a.length===7,'PDF MAC AuthenticatedData字段不符或含禁止的unauthAttrs。');tag(a[0],2,'AuthenticatedData版本');need(a[0].bytes.length===1&&a[0].bytes[0]===(originatorInfo?.requiredVersion||0),'AuthenticatedData版本与originatorInfo类型不一致。');
    const recipients=tag(a[1],49,'recipientInfos');need(recipients.children.length===1,'PDF MAC必须只有一个PasswordRecipientInfo。');const pwri=tag(recipients.children[0],163,'PasswordRecipientInfo');need(pwri.children.length===4,'PasswordRecipientInfo字段数无效。');zero(pwri.children[0],'PasswordRecipientInfo版本');tag(pwri.children[1],160,'PDF MAC KDF');alg(pwri.children[1],O.kdf,{implicit:true,noParams:true});alg(pwri.children[2],O.wrap,{noParams:true});const wrapped=tag(pwri.children[3],4,'包装MAC密钥').bytes;need(wrapped.length===40,'HMAC-SHA256的包装密钥必须为40字节。');
    alg(a[2],O.hmac);tag(a[3],161,'摘要算法');const hashOid=alg(a[3],null,{implicit:true}),algorithm=HASH[hashOid];if(!algorithm)unsupported('PDF MAC摘要算法未支持：'+hashOid+'。');if(algorithm.startsWith('SHA3'))need(a[3].children.length===1,'SHA3算法参数必须缺省。');
    const eci=tag(a[4],48,'EncapsulatedContentInfo');need(eci.children.length===2&&oid(eci.children[0])===O.info,'PDF MAC封装内容类型无效。');const ec=tag(eci.children[1],160,'PDF MAC eContent');need(ec.children.length===1,'PDF MAC eContent数量无效。');const content=tag(ec.children[0],4,'PDF MAC内容字节').bytes,info=tag(der(content),48,'PdfMacIntegrityInfo');need(info.children.length===2||info.children.length===3,'PdfMacIntegrityInfo字段数无效。');zero(info.children[0],'PdfMacIntegrityInfo版本');const dataDigest=tag(info.children[1],4,'文档摘要').bytes,signatureDigest=info.children[2]?tag(info.children[2],128,'签名摘要').bytes:null;
    const auth=attrs(a[5],162);need(oid(unique(auth,O.ct,'contentType属性'))===O.info,'PDF MAC contentType属性错误。');const messageDigest=tag(unique(auth,O.md,'messageDigest属性'),4,'messageDigest').bytes,protection=unique(auth,O.ap,'CMSAlgorithmProtection属性',true);
    if(protection){tag(protection,48,'CMSAlgorithmProtection');need(protection.children.length===2,'CMS算法保护字段数无效。');need(alg(protection.children[0])===hashOid,'CMS受保护摘要算法与外层不一致。');tag(protection.children[1],162,'受保护MAC算法');alg(protection.children[1],O.hmac,{implicit:true});}
    const mac=tag(a[6],4,'MAC').bytes;need(mac.length===32,'HMAC-SHA256认证值必须为32字节。');const authBytes=new Uint8Array(a[5].raw);authBytes[0]=49;
    return{wrapped,algorithm,content,dataDigest,signatureDigest,messageDigest,mac,authBytes,algorithmProtection:!!protection,originatorInfo};
  }
  function readSignedContainer(contents){
    // Reading is bounded and retains original BER length/EOC octets. This is
    // not a CMS re-encoder and says nothing about signature math or trust.
    const root=tag(der(contents,{padding:true,maximum:2*1048576,ber:true}),48,'签名ContentInfo');need(root.children.length===2&&oid(root.children[0])===O.signed,'附签MAC需要原SignedData。');const w=tag(root.children[1],160,'SignedData内容');need(w.children.length===1,'SignedData内容数量无效。');const signedData=tag(w.children[0],48,'SignedData');need(signedData.children.length>=4,'SignedData字段数量无效。');const content=tag(signedData.children[2],48,'EncapsulatedContentInfo');need(content.children.length===1||content.children.length===2,'CMS封装内容字段数量无效。');oid(content.children[0]);let encapsulated;
    if(content.children[1]){const wrapper=tag(content.children[1],160,'CMS封装内容');need(wrapper.children.length===1,'CMS封装内容数量无效。');const octets=n=>{if(n.tag===4)return n.bytes;need(n.tag===36,'CMS封装内容必须为OCTET STRING。');return cat(...n.children.map(octets));};encapsulated=octets(wrapper.children[0]);}
    return{original:root.raw,signedData,encapsulated};
  }
  function signedToken(contents){
    const {signedData:sd}=readSignedContainer(contents),signers=tag(sd.children.at(-1),49,'SignerInfos');need(signers.children.length===1,'附签MAC要求恰好一个SignerInfo。');const si=tag(signers.children[0],48,'SignerInfo'),a=si.children;need(a.length>=6&&a.length<=7,'SignerInfo字段数量无效。');let i=3;if(a[i]?.tag===160)attrs(a[i++],160);tag(a[i++],48,'签名算法');const signature=tag(a[i++],4,'原签名值').bytes;need(i===a.length-1,'附签MAC缺少unsignedAttrs或有额外字段。');const ua=attrs(a[i],161,{canonical:false}),token=unique(ua,O.attached,'pdfMacData属性');return{token:token.raw,signature};
  }
  function range(v,inputLength,hole,revisionEnd){const a=v?.kind==='array'?v.items.map(num):[];need(a.length===4&&a.every(n=>Number.isSafeInteger(n)&&n>=0)&&a[0]===0&&a[1]>0&&a[2]>a[1]&&a[2]+a[3]===revisionEnd&&revisionEnd<=inputLength,'PDF MAC ByteRange必须完整覆盖当前修订，且只有一个合法空洞。');need(a[1]===hole.start&&a[2]===hole.end,'PDF MAC ByteRange空洞没有精确绑定原MAC/Contents值。');return a;}
  function pdfBytes(v,read){need(v&&['hex','string'].includes(v.kind),'PDF MAC材料必须是直接字节串。');return Uint8Array.from(read(v));}
  async function sha(algorithm,chunks,current){need(scope.WorkspaceDigestCore?.createHasher,'PDF MAC摘要组件不可用。');const h=scope.WorkspaceDigestCore.createHasher(algorithm);let sinceYield=0;for(const b of chunks)for(let i=0;i<b.length;i+=65536){current();const part=b.subarray(i,i+65536);h.update(part);sinceYield+=part.length;if(sinceYield>=1048576){sinceYield=0;await new Promise(resolve=>setTimeout(resolve,0));current();}}current();return h.digest();}
  async function verify(options){
    const {input,authCode,encrypt={},fileKey,stringBytes,objects,recordStep}=options,current=()=>options.current?.(),result={present:!!authCode,status:'invalid',documentBinding:'not-verified',tokenIntegrity:'not-verified',trustChecked:false,identityTrusted:false,note:'PDF MAC只验证文件密钥持有者产生的文档完整性；签名数学、证书链及身份信任分别检查。'};let prk,kek;const buffered=[];
    const step=(title,formula,principle,values)=>buffered.push({title,formula,principle,values});
    try{
      current();need(input instanceof Uint8Array,'PDF MAC输入须为原文件字节。');
      if(!authCode){const required=options.required===true||!!encrypt.KDFSalt||(num(encrypt.V)>=5&&num(encrypt.P)!==null&&((num(encrypt.P)>>>0)&4096)===0);result.status=required?'invalid':'absent';result.reason=required?'加密参数要求PDF MAC，但当前修订缺少AuthCode。':'当前修订未声明PDF MAC。';return result;}
      need(input.length<=128*1048576,'PDF MAC原文件超过128 MiB。');need(typeof stringBytes==='function','PDF MAC原字节读取入口不可用。');
      need(authCode.kind==='dict','AuthCode必须为直接字典。');need(num(encrypt.V)>=5,'PDF MAC只允许V至少为5的安全处理器。');const d=authCode.entries,location=nm(d.MACLocation);result.location=location;
      const salt=pdfBytes(encrypt.KDFSalt,stringBytes);need(salt.length===32,'PDF MAC KDFSalt必须为32字节。');need(fileKey instanceof Uint8Array&&fileKey.length===32,'PDF MAC需要本修订安全处理器的32字节真实文件密钥。');const end=options.revisionEnd??input.length;let token,signature=null,br;
      if(location==='Standalone'){
        need(!d.SigObjRef,'Standalone不能含SigObjRef。');need(d.MAC?.kind==='hex','Standalone MAC须为直接十六进制字节串。');const raw=input.subarray(d.MAC.start,d.MAC.end),text=String.fromCharCode(...raw.subarray(0,Math.min(raw.length,2)));
        need(text[0]==='<'&&raw.at(-1)===62&&raw.length>=4&&(raw.length-2)%2===0,'Standalone MAC十六进制边界/长度无效。');need(raw.length<=262146,'PDF MAC Token超过128 KiB。');for(let i=1;i<raw.length-1;i++)need((raw[i]>=48&&raw[i]<=57)||(raw[i]>=65&&raw[i]<=70)||(raw[i]>=97&&raw[i]<=102),'Standalone MAC不能含空白、奇数半字节或填充。');token=pdfBytes(d.MAC,stringBytes);br=range(d.ByteRange,input.length,d.MAC,end);
      }else if(location==='AttachedToSig'){
        need(!d.MAC&&!d.ByteRange,'AttachedToSig不能含MAC/ByteRange。');const r=d.SigObjRef;need(r?.kind==='ref','AttachedToSig SigObjRef须为间接引用。');const o=objects?.get(r.id);need(o&&o.generation===r.generation&&o.value?.kind==='dict'&&!o.compressed,'SigObjRef未指向本修订的原签名字典。');const s=o.value.entries;need(s.Contents?.kind==='hex','附签MAC需要原十六进制Contents。');br=range(s.ByteRange,input.length,s.Contents,end);const original=pdfBytes(s.Contents,stringBytes),opened=signedToken(original);token=opened.token;signature=opened.signature;
      }else unsupported('PDF MAC位置未支持：'+(location||'缺少MACLocation')+'。');
      const info=tokenInfo(token),algorithm=info.algorithm;result.digestAlgorithm=algorithm;result.algorithmProtection=info.algorithmProtection;if(info.originatorInfo)result.originatorInfo=info.originatorInfo;current();const digest=await sha(algorithm,[input.subarray(0,br[1]),input.subarray(br[2],end)],current),signatureDigest=signature?await sha(algorithm,[signature],current):null;
      need(eq(digest,info.dataDigest),'PDF MAC文档摘要不一致，原文件可能已被更改。');need(signature?info.signatureDigest&&eq(signatureDigest,info.signatureDigest):info.signatureDigest===null,signature?'PDF MAC原签名值摘要不一致。':'Standalone MAC不能包含signatureDigest。');result.documentBinding='valid';result.byteRange=br;result.coveredEnd=end;
      const contentDigest=await sha(algorithm,[info.content],current);need(eq(contentDigest,info.messageDigest),'PDF MAC封装内容与messageDigest属性不一致。');
      const subtle=scope.crypto?.subtle;need(subtle,'PDF MAC需要本地WebCrypto。');const hmac=async(key,data)=>{current();const k=await subtle.importKey('raw',key,{name:'HMAC',hash:'SHA-256'},false,['sign']);current();const out=new Uint8Array(await subtle.sign('HMAC',k,data));current();return out;};
      prk=await hmac(salt,fileKey);kek=await hmac(prk,Uint8Array.from([80,68,70,77,65,67,1]));let macKey;try{const wrapping=await subtle.importKey('raw',kek,'AES-KW',false,['unwrapKey']);current();macKey=await subtle.unwrapKey('raw',info.wrapped,wrapping,'AES-KW',{name:'HMAC',hash:'SHA-256'},false,['sign']);current();}catch(error){current();if(error.name==='AbortError')throw error;throw Error('PDF MAC密钥包装完整性校验失败，文件密钥或Token不匹配。');}
      const computed=new Uint8Array(await subtle.sign('HMAC',macKey,info.authBytes));current();need(eq(computed,info.mac),'PDF MAC HMAC-SHA256认证值不一致。');result.tokenIntegrity='valid';result.status='valid';
      step('PDF MAC原文件与签名绑定','dataDigest = H(PDF[0:L1] || PDF[S:S+L2])；signed时 signatureDigest = H(original signature octets)','直接摘要原始密文字节范围；未重新编码原PDF、CMS或签名值。',[{label:'摘要算法',text:algorithm},{label:'原ByteRange',text:JSON.stringify(br)},{label:'当次实际文档摘要',bytes:digest},...(signatureDigest?[{label:'当次实际签名摘要',bytes:signatureDigest}]:[])]);
      step('PDF MAC封装内容摘要','messageDigest = H(original eContent octets)','摘要不包含eContent的ASN.1标签和长度；同时核对唯一contentType和可用算法保护属性。',[{label:'原eContent',bytes:new Uint8Array(info.content)},{label:'实际内容摘要',bytes:contentDigest},{label:'CMS算法保护',text:info.algorithmProtection?'已核对':'未提供（标准建议提供）'}]);
      step('PDF MAC规定HKDF密钥派生','PRK = HMAC-SHA256(KDFSalt, fileKey)；KEK = HMAC-SHA256(PRK, UTF8("PDFMAC") || 01)','ISO/TS32004规定SHA256、32字节盐、32字节输出。PubSec输入须为DefaultCryptFilter真实密钥；只使用本次实际派生结果。',[{label:'KDFSalt（32字节）',bytes:salt},{label:'实际PRK',bytes:new Uint8Array(prk)},{label:'实际KEK（32字节）',bytes:new Uint8Array(kek)}]);
      step('PDF MAC密钥解包与认证','MACKey = AES256-KW-Unwrap(KEK, encryptedKey)；MAC = HMAC-SHA256(MACKey, DER SET OF authAttrs)','WebCrypto执行真实AES-KW完整性验证；按RFC5652只将原authAttrs的[2]标签换成SET标签，长度与内容字节不重编码。解包返回不可导出的CryptoKey，本路径未取得裸MACKey及AES解包内部轮次。',[{label:'原包装密钥',bytes:new Uint8Array(info.wrapped)},{label:'本次实际认证输入',bytes:info.authBytes},{label:'实际HMAC',bytes:computed},{label:'原Token的MAC',bytes:new Uint8Array(info.mac)}]);
      current();for(const s of buffered){current();try{recordStep?.(s);}catch{/* Observers cannot change validation. */}current();}return result;
    }catch(error){if(error.name==='AbortError')throw error;result.status=error.unsupported?'unsupported':'invalid';result.reason=error.message;return result;}finally{prk?.fill(0);kek?.fill(0);}
  }
  scope.WorkspacePdfMac=Object.freeze({verify,readSignedContainer});
})(globalThis);
