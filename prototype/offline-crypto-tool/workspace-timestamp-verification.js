/* RFC 3161 / RFC 5816 and GB/T 20520-2025 token checks. Signature operations remain in the bundled
 * native CMS engine. Supplying a TSA certificate does NOT establish trust. */
((scope) => {
  'use strict';
  const O = Object.freeze({ signedData:'1.2.840.113549.1.7.2', sm2Signed:'1.2.156.10197.6.1.4.2.2',sm9Signed:'1.2.156.10197.6.1.4.4.2',sm2Data:'1.2.156.10197.6.1.4.2.1',sm9Data:'1.2.156.10197.6.1.4.4.1',tst:'1.2.840.113549.1.9.16.1.4',
    contentType:'1.2.840.113549.1.9.3', digest:'1.2.840.113549.1.9.4',
    ess1:'1.2.840.113549.1.9.16.2.12', ess2:'1.2.840.113549.1.9.16.2.47',
    eku:'2.5.29.37', ku:'2.5.29.15', timestamp:'1.3.6.1.5.5.7.3.8' });
  const HASH = Object.freeze({ '1.3.14.3.2.26':['SHA-1',20], '2.16.840.1.101.3.4.2.1':['SHA-256',32],
    '2.16.840.1.101.3.4.2.2':['SHA-384',48], '2.16.840.1.101.3.4.2.3':['SHA-512',64],
    '1.2.156.10197.1.401':['SM3',32], '1.2.156.10197.1.401.1':['SM3',32] });
  const fail = (message, code='TIMESTAMP_INVALID') => { throw Object.assign(Error(message), {code}); };
  const require = (ok, message) => { if (!ok) fail(message); };
  const equal = (a,b) => a?.length === b?.length && a.every((v,i)=>v===b[i]);
  const nameEqual = (a,b) => typeof scope.x509NamesEqual==='function' ? scope.x509NamesEqual(a,b) : equal(a,b);
  const is = (n,cls,tag,constructed) => !!n && n.tagClass===cls && n.tagNumber===tag && (constructed===undefined || n.constructed===constructed);
  const seq = n => { require(is(n,0,16,true),'需要ASN.1 SEQUENCE。'); return n.children; };
  const value = (n,tag) => { require(is(n,0,tag,false),`需要ASN.1基本类型 ${tag}。`); return n.value; };
  const note=(n,message)=>{if(n?.compatibility&&!n.compatibility.includes(message))n.compatibility.push(message);};
  function integer(n) {
    const b=value(n,2); require(b.length>0,'INTEGER不能为空。');
    if(b.length>1&&((b[0]===0&&!(b[1]&128))||(b[0]===255&&(b[1]&128))))note(n,'INTEGER冗余符号字节按原整数读取');
    let v=0n; for (const x of b) v=(v<<8n)|BigInt(x);
    return b[0]&128 ? v-(1n<<BigInt(b.length*8)) : v;
  }
  function oid(n) {
    const b=value(n,6); require(b.length>0,'OID为空。');
    const arcs=[]; let v=0n,first=true;
    for (let i=0;i<b.length;i++) {
      if(first&&b[i]===128)note(n,'OID冗余Base-128前导零按原算法读取');
      v=(v<<7n)|BigInt(b[i]&127); first=false;
      require(v<=(1n<<63n),'OID分量超过预算。');
      if (!(b[i]&128)) { arcs.push(v); v=0n; first=true; }
    }
    require(first,'OID末尾截断。'); const a=arcs.shift();
    return [a<40n?0:a<80n?1:2,a<40n?a:a<80n?a-40n:a-80n,...arcs].join('.');
  }
  // Validate both universal BIT STRING and schema-defined IMPLICIT instances.
  function bitString(b) {
    require(b.length>0 && b[0]<=7 && (b.length>1 || b[0]===0) &&
      (b.length<2 || (b.at(-1)&((1<<b[0])-1))===0),'BIT STRING未使用位或尾部填充无效。');
    return b;
  }
  function identifier(n) {
    const a=seq(n);require(a.length===1||a.length===2,'AlgorithmIdentifier字段数错误。');
    return {oid:oid(a[0]),parameters:a[1]};
  }
  function sameIdentifier(left,right) {
    const a=identifier(left),b=identifier(right);
    if(a.oid!==b.oid)return false;
    if(!a.parameters&&!b.parameters)return true;
    if(a.parameters&&b.parameters&&equal(a.parameters.raw,b.parameters.raw))return true;
    // RFC 4055 permits NULL/absent for these RSA PKCS#1 v1.5 identifiers.
    // Never drop PSS parameters or generalise this equivalence to other OIDs.
    const rsaNull=['1.2.840.113549.1.1.5','1.2.840.113549.1.1.14',
      '1.2.840.113549.1.1.11','1.2.840.113549.1.1.12','1.2.840.113549.1.1.13'];
    const absentOrNull=n=>!n||(is(n,0,5,false)&&n.value.length===0);
    return rsaNull.includes(a.oid)&&absentOrNull(a.parameters)&&absentOrNull(b.parameters);
  }
  function parse(bytes) {
    require(bytes instanceof Uint8Array && bytes.length>0 && bytes.length<=4*1024*1024,'时间戳材料须为1字节至4 MiB。');
    const C=scope.WorkspaceCorrectness;
    require(C?.parseAsn1,'有界ASN.1解析模块未加载。');
    const p=C.parseAsn1(bytes); require(p.roots.length===1 && p.offset===bytes.length,'材料必须是单个完整ASN.1对象。');
    const notes=[],root=p.roots[0];
    function visit(n){
      n.compatibility=notes;n.value=bytes.subarray(n.valueStart,n.valueEnd);n.raw=bytes.subarray(n.start,n.next);
      if(n.indefinite)note(n,'兼容完整不定长BER；认证覆盖内容仍使用原始字节');
      let at=n.start+1;
      if((bytes[n.start]&31)===31){
        if(bytes[at]===128||n.tagNumber<31)note(n,'高标签采用非最短表示');
        while(bytes[at++]&128){}
      }
      const lengthByte=bytes[at++];
      if(lengthByte>128&&(bytes[at]===0||n.length<128))note(n,'长度采用非最短表示，原对象未重编码');
      if(n.constructed)for(const child of n.children)visit(child);
      if(n.tagClass!==0)return;
      if([16,17].includes(n.tagNumber))require(n.constructed,'SEQUENCE/SET必须是构造类型。');
      if(n.constructed&&[3,4].includes(n.tagNumber)){
        const C=scope.WorkspaceCertificateConversion;
        require(C?.materialParse,'构造字符串的共享材料解析模块未加载。');
        const material=C.materialParse(n.raw);
        require(material.tag===n.tagNumber,'构造字符串分段类型不一致。');
        n.encodedChildren=n.children;n.children=[];n.wireConstructed=true;n.constructed=false;n.value=new Uint8Array(material.value);
        note(n,'构造OCTET/BIT STRING按有序有效内容读取，原始分段保留');
      }
      if([1,2,3,4,5,6,23,24].includes(n.tagNumber))require(!n.constructed,'基本类型构造方式无法唯一解释。');
      if(n.tagNumber===2)integer(n);
      if(n.tagNumber===3)bitString(n.value);
      if(n.tagNumber===1){require(n.value.length===1,'BOOLEAN编码长度无效。');if(![0,255].includes(n.value[0]))note(n,'BOOLEAN非零值按TRUE读取');}
      if(n.tagNumber===5)require(n.value.length===0,'NULL长度无效。');
      if(n.tagNumber===6)oid(n);
    }
    visit(root);
    return p.roots[0];
  }
  function algorithm(n) {
    const a=seq(n); require(a.length>=1 && a.length<=2,'AlgorithmIdentifier字段数错误。');
    if(a[1]) require(is(a[1],0,5,false) && a[1].value.length===0,'摘要算法参数仅支持省略或NULL。');
    const id=oid(a[0]); if(!HASH[id]) fail(`不支持此摘要算法：${id}。`,'TIMESTAMP_UNSUPPORTED');
    return {oid:id,name:HASH[id][0],length:HASH[id][1]};
  }
  function imprint(n) {
    const a=seq(n); require(a.length===2,'MessageImprint字段数错误。');
    const alg=algorithm(a[0]),digest=value(a[1],4);
    require(digest.length===alg.length,'MessageImprint摘要长度与算法不符。'); return {algorithm:alg,digest};
  }
  function time(n) {
    require(is(n,0,23,false)||is(n,0,24,false),'时间类型无效。');
    if(n.value.length>128)fail('时间字段超过128字节解析预算。','TIMESTAMP_UNSUPPORTED');
    const s=String.fromCharCode(...n.value),utc=n.tagNumber===23;
    const m=s.match(utc?/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/:/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$/);
    require(m,'时间必须包含完整有效的UTC时刻。');
    if(m[7]?.endsWith('0'))note(n,'时间小数尾零不改变时刻，原时间字符串保留');
    const a=m.slice(1,7).map(Number); if(utc)a[0]+=a[0]<50?2000:1900;
    const d=new Date(0);d.setUTCFullYear(a[0],a[1]-1,a[2]);d.setUTCHours(a[3],a[4],a[5],0);
    require(d.getUTCFullYear()===a[0] && d.getUTCMonth()===a[1]-1 && d.getUTCDate()===a[2] && d.getUTCHours()===a[3] && d.getUTCMinutes()===a[4] && d.getUTCSeconds()===a[5],'时间字段超出范围。');
    return {text:s,seconds:BigInt(d.getTime()/1000),fraction:m[7]||''};
  }
  function compareTime(a,b) { if(a.seconds!==b.seconds)return a.seconds<b.seconds?-1:1; const l=Math.max(a.fraction.length,b.fraction.length),x=a.fraction.padEnd(l,'0'),y=b.fraction.padEnd(l,'0');return x===y?0:x<y?-1:1; }
  function extensions(n) {
    const out=new Map(); for(const e of n.children) {
      const a=seq(e);require(a.length===2||a.length===3,'扩展字段数错误。');const id=oid(a[0]);require(!out.has(id),'扩展OID重复。');
      let critical=false;if(a.length===3){require(is(a[1],0,1,false)&&a[1].value.length===1,'扩展critical必须是单字节BOOLEAN。');critical=a[1].value[0]!==0;if(!critical)note(a[1],'显式DEFAULT FALSE按缺省含义读取');}
      out.set(id,{critical,value:value(a.at(-1),4)});
    } return out;
  }
  function tstInfo(bytes) {
    const n=parse(bytes),a=seq(n);require(a.length>=5,'TSTInfo必填字段缺失。');
    const version=integer(a[0]);require(version===1n||version===2n,'TSTInfo只支持RFC版本1或GB/T20520-2025版本2。');const policy=oid(a[1]),mi=imprint(a[2]),serial=integer(a[3]);require(serial>0n,'时间戳序列号必须为正整数。');
    require(is(a[4],0,24,false),'genTime必须为GeneralizedTime。');const genTime=time(a[4]);
    let prev=-1,nonce=null,tsa=null,ordering=false; const exts=new Map();
    for(const x of a.slice(5)) {
      const order=is(x,0,16,true)?0:is(x,0,1,false)?1:is(x,0,2,false)?2:is(x,2,0,true)?3:is(x,2,1,true)?4:-1;
      require(order>=0&&order>prev,'TSTInfo可选字段重复、乱序或未知。');prev=order;
      if(order===0){
        // Preserve the original Accuracy fields; the existing semantic validator
        // receives same-value minimal INTEGER contents, not altered numbers.
        const children=x.children.map(child=>{let b=child.value;while(b.length>1&&((b[0]===0&&!(b[1]&128))||(b[0]===255&&(b[1]&128))))b=b.subarray(1);if(b.length!==child.value.length)note(child,'Accuracy整数冗余符号字节按原值读取');return {...child,value:b};});
        scope.WorkspaceCorrectness.accuracy({...x,children});
      }
      if(order===1){ordering=x.value[0]!==0;if(!ordering)note(x,'显式ordering FALSE按缺省含义读取');}
      if(order===2) {nonce=integer(x);require(nonce>=0n,'nonce不能为负数。');}
      if(order===3) {require(x.children.length===1,'tsa显式标签必须含单个GeneralName。');tsa=x.children[0];}
      if(order===4) for(const [k,v] of extensions(x))exts.set(k,v);
    }
    return {node:n,version:Number(version),policy,imprint:mi,serial,genTime,nonce,tsa,ordering,extensions:exts,compatibility:n.compatibility};
  }
  function request(bytes) {
    const n=parse(bytes),a=seq(n);require(a.length>=2,'TimeStampReq字段缺失。');const version=integer(a[0]);require(version===1n||version===2n,'TimeStampReq只支持RFC版本1或GB/T20520-2025版本2。');
    const r={version:Number(version),imprint:imprint(a[1]),policy:null,nonce:null,certReq:false,extensions:new Map(),compatibility:n.compatibility};let prev=-1;
    for(const x of a.slice(2)) {
      const order=is(x,0,6,false)?0:is(x,0,2,false)?1:is(x,0,1,false)?2:is(x,2,0,true)?3:-1;
      require(order>=0&&order>prev,'请求可选字段重复、乱序或未知。');prev=order;
      if(order===0) r.policy=oid(x);if(order===1){r.nonce=integer(x);require(r.nonce>=0n,'请求nonce不能为负数。');}
      if(order===2){r.certReq=x.value[0]!==0;if(!r.certReq)note(x,'显式certReq FALSE按缺省含义读取');}
      if(order===3) r.extensions=extensions(x);
    }return r;
  }
  function certificate(bytes) {
    const root=parse(bytes),a=seq(root);require(a.length===3,'X.509证书字段数错误。');const t=seq(a[0]);let i=is(t[0],2,0,true)?1:0;
    const version=i?(require(t[0].children.length===1,'证书版本字段无效。'),integer(t[0].children[0])):0n;
    require(version>=0n&&version<=2n,'不支持此X.509证书版本。');
    if(i&&version===0n)note(t[0],'证书显式v1版本按原值读取；不是v3证书');
    require(t.length>=i+6,'证书字段缺失。');const serial=integer(t[i]),issuer=t[i+2],validity=seq(t[i+3]),subject=t[i+4];
    // Check structure without claiming certificate-chain/signature trust.
    seq(issuer);seq(subject);
    require(sameIdentifier(t[i+1],a[1]),'证书内外签名算法或参数不一致。');
    const signature=value(a[2],3);require(signature.length>1&&signature[0]===0,'证书签名BIT STRING必须非空且按字节对齐。');
    const spki=seq(t[i+5]);require(spki.length===2,'证书SPKI必须恰好含算法和公钥。');identifier(spki[0]);
    const publicKey=value(spki[1],3);require(publicKey.length>1&&publicKey[0]===0,'证书公钥BIT STRING必须非空且按字节对齐。');
    require(validity.length===2,'证书有效期结构错误。');const notBefore=time(validity[0]),notAfter=time(validity[1]);
    if(notBefore.fraction||notAfter.fraction)note(root,'证书有效期含小数秒；按精确时刻比较，原签名对象保留');
    require(compareTime(notBefore,notAfter)<=0,'证书有效期起止顺序错误。');
    let previous=0,exts=new Map();
    for(const x of t.slice(i+6)) {
      require(x.tagClass===2&&[1,2,3].includes(x.tagNumber)&&x.tagNumber>previous,'证书可选字段重复、乱序或未知。');
      previous=x.tagNumber;
      if(x.tagNumber<3) {
        require(version>=1n&&!x.constructed,'证书唯一标识需要v2/v3及IMPLICIT BIT STRING。');bitString(x.value);
      } else {
        require(version===2n&&x.constructed&&x.children.length===1,'证书扩展需要v3及单个显式扩展集合。');
        require(is(x.children[0],0,16,true),'证书扩展集合必须为SEQUENCE。');
        const items=seq(x.children[0]);require(items.length>0,'证书Extensions不能为空。');exts=extensions(x.children[0]);
      }
    }
    // Non-positive legacy serials remain inspectable (RFC 5280 graceful handling).
    // Only the selected TSA signer is required to meet the positive-serial profile.
    return {bytes,version,serial,issuer,subject,notBefore,notAfter,extensions:exts,compatibility:root.compatibility};
  }
  const concat = parts => {const b=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));let at=0;for(const p of parts){b.set(p,at);at+=p.length;}return b;};
  function tlv(tag,content) {const size=content.length,len=[];let n=size;do{len.unshift(n&255);n=Math.floor(n/256);}while(n);return concat([new Uint8Array([tag,...(size<128?[size]:[128+len.length,...len])]),content]);}
  function token(input,externalCertificate) {
    let root=parse(input),a=seq(root),response=null;
    if(is(a[0],0,16,true) && is(a[0].children[0],0,2,false)) {
      const statusInfo=seq(a[0]);
      response=Number(integer(statusInfo[0]));require([0,1].includes(response),'时间戳响应未授予成功状态。');
      require(statusInfo.length===1 || (statusInfo.length===2 && is(statusInfo[1],0,16,true) && statusInfo[1].children.every(n=>is(n,0,12,false))),'成功响应不得含failInfo或未知状态字段。');
      require(a.length===2,'成功响应必须含单个TimeStampToken。');root=a[1];a=seq(root);
      require(a[0],'缺少TimeStampToken。');
    }
    const containerOid=oid(a[0]);
    require(a.length===2&&[O.signedData,O.sm2Signed,O.sm9Signed].includes(containerOid)&&is(a[1],2,0,true)&&a[1].children.length===1,'需要支持的SignedData时间戳令牌（不是裸TSTInfo或请求）。');
    if(containerOid===O.sm9Signed)return tokenSM9(root,response,externalCertificate);
    const family=containerOid===O.sm2Signed?'SM2':'RFC3161';
    const sd=a[1].children[0],s=seq(sd);require(s.length>=4&&integer(s[0])===(family==='SM2'?1n:3n),family==='SM2'?'国密SM2 SignedData版本必须为1。':'RFC 3161 SignedData版本必须为3。');
    require(is(s[1],0,17,true)&&s[1].children.length===1,'时间戳仅支持单个摘要算法。');
    const digestAlgorithm=algorithm(s[1].children[0]);const ci=seq(s[2]);
    const contentTypeOid=oid(ci[0]);
    require(ci.length===2&&(contentTypeOid===O.tst||family==='SM2'&&contentTypeOid===O.sm2Data)&&is(ci[1],2,0,true)&&ci[1].children.length===1,'令牌内容类型必须为支持的内嵌TSTInfo。');
    const content=value(ci[1].children[0],4),tst=tstInfo(content),signerSet=s.at(-1);
    require(tst.version===(family==='SM2'?2:1),'TSTInfo版本与RFC/国密容器体系不一致。');
    require(is(signerSet,0,17,true)&&signerSet.children.length===1,'TSA令牌必须包含一个SignerInfo。');
    const signer=seq(signerSet.children[0]);require(signer.length>=6&&signer.length<=7,'SignerInfo字段数错误。');
    const signerVersion=integer(signer[0]);
    require((family==='SM2'?[1n,2n].includes(signerVersion):signerVersion===1n)&&is(signer[1],0,16,true),'SignerInfo版本或issuerAndSerialNumber签名者标识错误。');
    if(family==='SM2'&&signerVersion===1n)note(root,'SM2 SignerInfo v1按既有部署结构兼容读取；保留原始签名字节，不认定其为2026版SignerInfo v2编码');
    const sid=seq(signer[1]);require(sid.length===2,'签名者标识结构错误。');const serial=integer(sid[1]);
    const digest=algorithm(signer[2]);require(digest.oid===digestAlgorithm.oid,'SignerInfo与SignedData摘要算法不一致。');
    require(is(signer[3],2,0,true)&&signer[3].children.length>0,'TSTInfo签名必须包含signedAttrs。');
    seq(signer[4]);require(value(signer[5],4).length>0,'签名值不能为空。');
    if(signer[6])require(is(signer[6],2,1,true),'SignerInfo尾部字段无效。');
    const attrs=new Map();let previous=null;
    for(const x of signer[3].children){
      const p=seq(x);require(p.length===2&&is(p[1],0,17,true),'签名属性结构错误。');const id=oid(p[0]);require(!attrs.has(id),'签名属性OID重复。');
      if(previous) {let comparison=0;for(let k=0;k<Math.min(previous.length,x.raw.length);k++){if(previous[k]!==x.raw[k]){comparison=previous[k]-x.raw[k];break;}}if(!comparison)comparison=previous.length-x.raw.length;if(comparison>0)note(signer[3],'signedAttrs顺序非规范；未重排原签名材料，由真实引擎核验');}previous=x.raw;
      attrs.set(id,p[1].children);
    }
    const bags=s.slice(3,-1);let certField=null,seenCrl=false;
    for(const x of bags){if(is(x,2,0,true)){require(!certField&&!seenCrl,'证书集合重复或乱序。');certField=x;}else if(is(x,2,1,true)){require(!seenCrl,'撤销集合重复。');seenCrl=true;}else fail('SignedData包含未知字段。');}
    const candidateNodes=certField?.children||[];require(candidateNodes.length<=64,'证书数量超过64项预算。');
    const certs=candidateNodes.map(n=>certificate(n.raw));
    const matches=certs.filter(c=>c.serial===serial&&nameEqual(c.issuer.raw,sid[0].raw));
    // Duplicated matching candidates are ambiguous even when a library picks the first.
    require(matches.length<=1,'令牌含多个相同签名者标识的证书，拒绝歧义。');
    let selected=matches[0],external=false;
    if(externalCertificate?.length){const c=certificate(externalCertificate);require(c.serial===serial&&nameEqual(c.issuer.raw,sid[0].raw),'外部TSA证书与SignerInfo标识不匹配。');if(selected)require(equal(selected.bytes,c.bytes),'外部TSA证书与令牌内签名者证书不一致。');else{selected=c;external=true;}}
    require(selected,'未找到TSA签名者证书；请提供令牌对应的外部TSA证书。');
    // Certificate set is not signed: when absent, add the explicitly supplied
    // matching cert for the existing native verifier, preserving signed bytes.
    let cms=root.raw;
    if(external){const parts=s.slice(0,3).map(n=>n.raw);parts.push(tlv(160,concat([...(certField?.children||[]).map(n=>n.raw),selected.bytes])));for(const x of bags)if(x!==certField)parts.push(x.raw);parts.push(signerSet.raw);cms=tlv(48,concat([a[0].raw,tlv(160,tlv(48,concat(parts)))]));}
    if(family==='SM2')require(digest.name==='SM3'&&['1.2.156.10197.1.301.1','1.2.156.10197.1.501'].includes(oid(seq(signer[4])[0])),'国密SM2时间戳必须使用SM3摘要和SM2签名算法。');
    return {cms,content,tst,digest,attrs,family,contentTypeOid,certificate:selected,certificateCount:candidateNodes.length,external,response,compatibility:[...new Set([...(root.compatibility||[]),...(tst.compatibility||[]),...certs.flatMap(c=>c.compatibility||[])])]};
  }
  function only(attrs,id,label) {const a=attrs.get(id);require(a?.length===1,`${label}必须恰好出现一次且仅有一个属性值。`);return a[0];}
  function tokenSM9(root,response,externalCertificate) {
    const outer=seq(root),s=seq(outer[1].children[0]);
    require(s.length>=4&&integer(s[0])===2n,'SM9 SignedData版本必须为2。');
    require(is(s[1],0,17,true)&&s[1].children.length===1,'SM9时间戳仅支持一个摘要算法。');
    const digestAlgorithm=algorithm(s[1].children[0]);require(digestAlgorithm.name==='SM3','SM9时间戳须使用SM3摘要。');
    const ci=seq(s[2]),contentTypeOid=oid(ci[0]);
    require(ci.length===2&&[O.tst,O.sm9Data].includes(contentTypeOid)&&is(ci[1],2,0,true)&&ci[1].children.length===1,'SM9令牌须含完整内嵌TSTInfo。');
    const content=value(ci[1].children[0],4),tst=tstInfo(content);require(tst.version===2,'国密SM9令牌须使用GB/T20520-2025 TSTInfo v2。');
    let previous=-1;for(const n of s.slice(3,-1)){require(n.tagClass===2&&[0,1].includes(n.tagNumber)&&n.constructed&&n.tagNumber>previous,'SM9公开参数/IRL重复、乱序或含未知字段。');previous=n.tagNumber;}
    const set=s.at(-1);require(is(set,0,17,true)&&set.children.length===1,'SM9 TSA令牌必须恰好包含一个签名者。');
    const signer=seq(set.children[0]);require(signer.length>=6&&signer.length<=7&&integer(signer[0])===2n,'SM9 SignerInfo版本或字段数错误。');
    seq(signer[1]);const digest=algorithm(signer[2]);require(digest.oid===digestAlgorithm.oid,'SM9摘要集合与签名者算法不一致。');
    require(is(signer[3],2,0,true)&&signer[3].children.length>0,'SM9时间戳缺少signedAttrs。');
    const alg=seq(signer[4]);require(alg.length>=1&&alg.length<=2&&oid(alg[0])==='1.2.156.10197.1.302.1','SM9时间戳签名算法错误。');
    if(alg[1])require(is(alg[1],0,5,false)&&alg[1].value.length===0,'SM9签名算法参数仅接受省略或NULL。');
    const signature=seq(signer[5]);require(signature.length===2&&value(signature[0],4).length===32,'SM9签名h长度错误。');
    const point=value(signature[1],3);require(point.length===66&&point[0]===0&&point[1]===4,'SM9签名S须为65字节非压缩点。');
    if(signer[6])require(is(signer[6],2,1,true),'SM9签名者尾部字段错误。');
    const attrs=new Map();for(const attr of signer[3].children){const a=seq(attr);require(a.length===2&&is(a[1],0,17,true),'SM9签名属性结构错误。');const id=oid(a[0]);require(!attrs.has(id),'SM9签名属性OID重复。');attrs.set(id,a[1].children);}
    return {cms:root.raw,content,tst,digest,attrs,family:'SM9',contentTypeOid,signerIdentifier:signer[1].raw,certificate:null,certificateCount:0,external:!!externalCertificate?.length,response,compatibility:[...new Set([...(root.compatibility||[]),...(tst.compatibility||[])])]};
  }
  async function ess(parsed,hash) {
    let count=0;
    for(const id of [O.ess1,O.ess2])if(parsed.attrs.has(id)){
      const a=seq(only(parsed.attrs,id,'SigningCertificate')),certs=seq(a[0]);require(a.length>=1&&a.length<=2&&certs.length>0,'ESS证书列表不能为空。');
      const first=seq(certs[0]);let at=0,alg=id===O.ess1?HASH['1.3.14.3.2.26']:HASH['2.16.840.1.101.3.4.2.1'];
      if(id===O.ess2&&is(first[0],0,16,true)){const info=algorithm(first[at++]);alg=[info.name,info.length];}
      const wanted=value(first[at++],4);require(wanted.length===alg[1],'ESS证书摘要长度错误。');
      require(equal(await hash(alg[0],parsed.certificate.bytes),wanted),'ESS签名证书摘要与实际TSA证书不一致。');
      if(first[at]){
        const issuer=seq(first[at++]);require(issuer.length===2&&integer(issuer[1])===parsed.certificate.serial,'ESS证书序列号不一致。');
        const names=seq(issuer[0]);require(names.length>0&&names.some(n=>is(n,2,4,true)&&n.children.length===1&&nameEqual(n.children[0].raw,parsed.certificate.issuer.raw)),'ESS证书颁发者名称未匹配。');
      }
      require(at===first.length,'ESSCertID包含多余字段。');count++;
    }
    require(count>0,'令牌缺少SigningCertificate/SigningCertificateV2签名证书绑定。');
  }
  async function verify(input, dependencies, options={}) {
    const checks=[],report={schema:'oct.timestamp-verification.v1',checks,overall:'partial',trusted:null};
    const signatureState={attempted:false,executed:false,verified:null};
    const check=(id,status,detail)=>checks.push({id,status,detail,...(id==='tsaSignature'?signatureState:{})});
    const engineError=message=>Object.assign(Error(message),{code:'TIMESTAMP_EXECUTION_ERROR'});
    // Dependency faults are not evidence of a bad signature or bad document.
    const invoke=async(fn,args,label)=>{
      if(typeof fn!=='function')throw engineError(`${label}不可用，未完成计算。`);
      try{return await fn(...args);}catch(e){
        if(e?.name==='AbortError')throw e;
        throw engineError(`${label}执行异常，未得出验证结论：${e?.message||String(e)}`);
      }
    };
    const active=()=>{if(options.cancelled?.())throw Object.assign(Error('时间戳核验已取消或输入已变化。'),{name:'AbortError'});};
    const step=async(id,fn)=>{active();try{await fn();active();check(id,'passed','核对通过。');}catch(e){active();if(e.name==='AbortError')throw e;check(id,e.code==='TIMESTAMP_UNSUPPORTED'?'unsupported':e.code==='TIMESTAMP_EXECUTION_ERROR'?'execution-error':'failed',e.message||String(e));}};
    const hash=async(name,b)=>{
      active();const out=await invoke(dependencies?.hash,[name,new Uint8Array(b)],`${name}摘要引擎`);active();
      const spec=Object.values(HASH).find(([label])=>label===name);
      if(!(out instanceof Uint8Array)||!spec||out.length!==spec[1])throw engineError(`${name}摘要模块返回值类型或长度无效。`);
      return new Uint8Array(out);
    };
    active();let p,requestBytes,originalBytes,masterPublic;
    try {
      require(input instanceof Uint8Array&&input.length<=4*1024*1024,'时间戳输入必须是预算内的字节数组。');
      const optional=(b,label)=>{if(b==null)return undefined;require(b instanceof Uint8Array&&b.length<=4*1024*1024,`${label}必须是预算内的字节数组。`);return new Uint8Array(b);};
      requestBytes=optional(options.request,'时间戳请求');
      masterPublic=optional(options.masterPublic,'SM9签名主公钥');
      if(options.original!=null){require(options.original instanceof Uint8Array&&options.original.length<=16*1024*1024,'被绑定数据必须为16 MiB以内的字节数组。');originalBytes=new Uint8Array(options.original);}
      p=token(new Uint8Array(input),optional(options.certificate,'TSA证书'));check('tokenStructure','passed','已读取单签名CMS/TSTInfo原始材料。');
      report.compatibility={notes:p.compatibility,originalTokenBytes:input.length,computationTokenBytes:p.cms.length,signedContentPreserved:true};
      if(p.compatibility.length)check('encodingConformance','warning',p.compatibility.join('；'));
    }
    catch(e){check('tokenStructure',e.code==='TIMESTAMP_UNSUPPORTED'?'unsupported':'failed',e.message);}
    if(p){
      report.policy=p.tst.policy;report.genTime=p.tst.genTime.text;report.serial=p.tst.serial.toString();report.profile=p.family==='RFC3161'?'RFC3161-v1':`GB/T20520-2025-${p.family}-v2`;report.tstInfoVersion=p.tst.version;report.signerCertificateSource=p.family==='SM9'?'identifier-not-x509-certificate':p.external?'external':'embedded';
      if(options.reviewPolicy){
        scope.WorkspaceEvidencePolicy.validate(options.reviewPolicy);report.reviewPolicy=structuredClone(options.reviewPolicy);
        const window=scope.WorkspaceEvidencePolicy.timestampWindow(p.tst.genTime,options.reviewPolicy);
        check('reviewTimeWindow',window.verified?'passed':'failed',window.detail);
      }
      await step('signedContentType',async()=>require(oid(only(p.attrs,O.contentType,'content-type'))===p.contentTypeOid,'签名属性content-type与内嵌TSTInfo内容类型不一致。'));
      await step('signedContentDigest',async()=>{
        const wanted=value(only(p.attrs,O.digest,'message-digest'),4);
        require(wanted.length===p.digest.length,'message-digest长度与SignerInfo摘要算法不符。');
        require(equal(wanted,await hash(p.digest.name,p.content)),'签名属性摘要与内嵌TSTInfo不一致。');
      });
      if(originalBytes)await step('messageImprintBinding',async()=>require(equal(p.tst.imprint.digest,await hash(p.tst.imprint.algorithm.name,originalBytes)),'MessageImprint未绑定本次提供的精确数据字节。'));
      else check('messageImprintBinding','not-provided','未提供本次被加盖时间戳的数据，未推断摘要绑定。');
      if(p.family==='SM9'){
        check('signerCertificateBinding','unsupported','SM9签名者是Identifier；本次未把公开参数/IRL误读为X.509证书，也未建立Identifier、证书与主公钥的可信绑定。');
        check('tsaCertificatePurpose','not-executed','未取得并绑定TSA证书材料，未宣称证书用途或有效期通过。');
      }else{
      await step('signerCertificateBinding',()=>ess(p,hash));
      await step('tsaCertificatePurpose',async()=>{
        require(p.certificate.version===2n,'TSA签名者证书必须是X.509 v3。');
        require(p.certificate.serial>0n,'TSA签名证书序列号必须为正整数；证书仍可用于结构检查。');
        const ext=p.certificate.extensions.get(O.eku);require(ext?.critical,'TSA证书EKU必须存在且为critical。');const usages=seq(parse(ext.value));require(usages.length===1&&oid(usages[0])===O.timestamp,'TSA证书EKU必须专用于timeStamping。');
        const ku=p.certificate.extensions.get(O.ku);if(ku){const b=value(parse(ku.value),3);require(b.length>=2&&b[0]<=7&&(b.at(-1)&((1<<b[0])-1))===0&&(b[1]&192)!==0,'证书KeyUsage编码错误或未允许数字签名/不可否认。');}
        require(compareTime(p.tst.genTime,p.certificate.notBefore)>=0&&compareTime(p.tst.genTime,p.certificate.notAfter)<=0,'genTime不在TSA证书有效期内。');
      });
      }
      if(p.tst.tsa)await step('tsaName',async()=>{
        if(p.family==='SM9')fail('SM9 Identifier与TSA名称的可信关联尚未建立。','TIMESTAMP_UNSUPPORTED');
        if(!is(p.tst.tsa,2,4,true))fail('tsa名称目前仅核验directoryName；其他GeneralName未核验。','TIMESTAMP_UNSUPPORTED');
        require(p.tst.tsa.children.length===1&&nameEqual(p.tst.tsa.children[0].raw,p.certificate.subject.raw),'tsa名称与签名证书主体不一致。');
      });
      if([...p.tst.extensions.values()].some(e=>e.critical))check('tokenExtensions','unsupported','TSTInfo含尚未实现语义的critical扩展，不能给出完整结论。');
      if(requestBytes?.length)await step('requestBinding',async()=>{
        const r=request(requestBytes);if(r.compatibility.length)check('requestEncoding','warning',r.compatibility.join('；'));require(r.version===p.tst.version,'请求和响应的时间戳版本不同。');require(r.imprint.algorithm.oid===p.tst.imprint.algorithm.oid&&equal(r.imprint.digest,p.tst.imprint.digest),'请求与令牌的MessageImprint算法或摘要不同。');
        if(r.policy)require(r.policy===p.tst.policy,'令牌策略与请求策略不一致。');
        if(r.nonce!==null)require(r.nonce===p.tst.nonce,'令牌nonce与请求nonce不一致。');
        if(p.family==='SM9'&&r.certReq)fail('SM9 certReq要求的TSA证书材料尚未建立，未以公开参数集合代替。','TIMESTAMP_UNSUPPORTED');
        require(r.certReq?p.certificateCount>0&&!p.external:p.certificateCount===0,'certReq与原始令牌的证书集合不一致。');
        if(r.extensions.size)fail('请求包含扩展：基本字段已核对，但扩展业务语义尚未实现。','TIMESTAMP_UNSUPPORTED');
        if(r.nonce===null)check('responseFreshness','not-executed','请求未带nonce，未依据可信时钟判定响应新鲜度。');
      });else check('requestBinding','not-provided','未提供TimeStampReq，未核对nonce、策略及请求摘要绑定。');
      await step('tsaSignature',async()=>{
        if(p.family==='SM9'&&!masterPublic?.length)fail('SM9签名主公钥未提供，未推断或生成替代公钥。','TIMESTAMP_UNSUPPORTED');
        const verify=p.family==='SM9'?dependencies?.verifySm9:dependencies?.verifyCms;
        signatureState.attempted=typeof verify==='function';
        const r=await invoke(verify,[new Uint8Array(p.cms),{family:p.family,masterPublic:masterPublic?new Uint8Array(masterPublic):undefined}],'本地时间戳验签引擎');active();
        if(!r||typeof r.verified!=='boolean')throw engineError('原生验签未返回布尔verified。');
        if(r.verified===false){
          signatureState.executed=true;signatureState.verified=false;
          fail(typeof r.detail==='string'&&r.detail?r.detail:'TSA签名密码学验证失败。');
        }
        if(r.signers!==1)throw engineError('原生验签签名者数量与解析结果不一致。');
        if(!(r.content instanceof Uint8Array)||!equal(r.content,p.content))throw engineError('原生验签返回内容与本次TSTInfo不一致。');
        signatureState.executed=true;signatureState.verified=true;
      });
    }
    if(!checks.some(c=>c.id==='tsaSignature'))check('tsaSignature','not-executed','令牌/签名证书材料未通过前置检查。');
    check('certificateTrust','not-executed','未验证证书链和信任锚；内嵌或手工提供证书都不自动建立信任。');
    check('revocation','not-executed','未核对CRL/OCSP或历史吊销状态。');
    report.overall=checks.some(c=>c.status==='failed')?'failed':'partial';active();return report;
  }
  scope.WorkspaceTimestampVerification=Object.freeze({verify,parseToken:token,parseRequest:request,parseTstInfo:tstInfo,parseCertificate:certificate,OIDS:O});
})(globalThis);
