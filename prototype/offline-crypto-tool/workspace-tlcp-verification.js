/* TLCP SM2 handshake signatures. GB/T 38636; wire formulas cross-checked
 * against GmSSL src/tlcp.c and src/tls12.c. This is not Finished or trust validation. */
((scope) => {
  'use strict';
  const need=(ok,message)=>{if(!ok)throw Error(message);};
  const hex=a=>Array.from(a||[],b=>b.toString(16).padStart(2,'0')).join('');
  const cat=(...parts)=>{const n=parts.reduce((s,a)=>s+a.length,0);need(n<=16*1048576,'签名原文超过16 MiB');const out=new Uint8Array(n);let p=0;for(const a of parts){out.set(a,p);p+=a.length;}return out;};
  const identity=()=>Uint8Array.from([49,50,51,52,53,54,55,56,49,50,51,52,53,54,55,56]);
  const unique=(stream,type)=>{const a=(stream.handshakes||[]).filter(h=>h.type===type),name=({1:'ClientHello',2:'ServerHello',12:'ServerKeyExchange',15:'CertificateVerify'})[type]||`握手消息 ${type}`;need(a.length===1,a.length?`捕获到多条 ${name}，尚不能确定本次签名对应哪一轮握手`:`未捕获 ${name}，缺少该签名所需的原始数据`);return a[0];};
  function signature(body,offset=0){need(body instanceof Uint8Array&&offset+2<=body.length,'签名长度缺失');const n=body[offset]*256+body[offset+1];need(n>0&&offset+2+n===body.length,'签名长度或尾部错误');return body.slice(offset+2);}
  function active(backend) {
    if (backend?.signal?.aborted || backend?.cancelled?.()) throw Object.assign(Error('TLCP核验已取消，未采用结果。'), { name:'AbortError', code:'ABORT_ERR' });
  }
  function exact(value, length, label) {
    need(value instanceof Uint8Array && value.length === length, `${label}返回类型或长度错误`);
    return new Uint8Array(value);
  }
  async function digestOf(backend, hash, message) {
    active(backend);
    need(typeof backend?.digest === 'function', '摘要引擎未加载');
    const value = await backend.digest(hash, new Uint8Array(message)); active(backend);
    return exact(value, ({SM3:32,'SHA-256':32,MD5:16,'SHA-1':20})[hash], hash);
  }
  // Pin evidence once for the entire candidate search. Do not let subsequent
  // awaits rewrite Hello candidates, certificate bytes or source-frame labels.
  function snapshot(context) {
    need(context && typeof context === 'object', 'TLCP上下文缺失');
    let total = 0;
    const copy = value => {
      if (value === undefined) return undefined;
      need(value instanceof Uint8Array && value.length <= 16*1048576, '握手或证书须为有界完整字节');
      total += value.length; need(total <= 48*1048576, 'TLCP核验材料合计超过48 MiB');
      return new Uint8Array(value);
    };
    const stream = v => {
      if (!v) return v;
      const hs = v.handshakes || []; need(Array.isArray(hs) && hs.length <= 4096, '握手条目过多或类型错误');
      return {handshakes:hs.map(h=>({type:h.type,body:copy(h.body),raw:copy(h.raw),recordEndOffset:h.recordEndOffset}))};
    };
    const transport = v => {
      if (!v) return v;
      const rs = v.ranges || []; need(Array.isArray(rs) && rs.length <= 1000000, '握手来源范围过多或类型错误');
      return {gapCount:v.gapCount,sequenceUnavailable:v.sequenceUnavailable,ranges:rs.map(r=>({start:r.start,end:r.end,frameIndex:r.frameIndex}))};
    };
    const certs = v => { if (!v) return v; need(Array.isArray(v) && v.length <= 256, '证书条目过多'); return v.map(c=>({bytes:copy(c.bytes)})); };
    return {version:context.version,suiteName:context.suiteName,
      clientStream:stream(context.clientStream),serverStream:stream(context.serverStream),
      clientTransport:transport(context.clientTransport),serverTransport:transport(context.serverTransport),
      clientCertificates:certs(context.clientCertificates),serverCertificates:certs(context.serverCertificates)};
  }
  function prepare(kind,c){
    need(c.version==='TLCP 1.1','仅处理明确协商的TLCP 1.1');
    const suite=c.suiteName||'',rsa=/^TLCP_RSA_SM4_(CBC|GCM)_(SM3|SHA256)$/.test(suite);need(rsa||/^TLCP_(ECC|ECDHE)_SM4_(CBC|GCM)_SM3$/.test(suite),'此套件不是已支持的TLCP签名分支');
    for(const t of [c.clientTransport,c.serverTransport])need(t&&!t.gapCount&&!t.sequenceUnavailable,'TCP缺口或序号缺失，不能构造完整握手原文');
    const ch=unique(c.clientStream,1),sh=unique(c.serverStream,2);
    need(ch.body?.length>=34&&sh.body?.length>=34&&ch.body[0]===1&&ch.body[1]===1&&sh.body[0]===1&&sh.body[1]===1,'Hello版本或随机数字段无效');
    let message,sig,key,formula;
    if(kind==='server'){
      const body=unique(c.serverStream,12).body;
      key=c.serverCertificates?.[0]?.bytes;need(key?.length,'缺少服务端签名证书');
      let parameters;
      if(rsa||suite.startsWith('TLCP_ECC_')){
        const cert=c.serverCertificates?.[1]?.bytes;need(cert?.length&&cert.length<0x1000000,'缺少服务端加密证书');
        parameters=cat(Uint8Array.of(cert.length>>>16,(cert.length>>>8)&255,cert.length&255),cert);sig=signature(body);
        formula='ClientRandom || ServerRandom || uint24(加密证书长度) || 加密证书DER';
      }else{
        need(body?.length>=4&&body[0]===3&&body[1]===0&&body[2]===41&&body[3]===65&&body[4]===4,'ECDHE需SM2命名曲线与65字节公钥');
        parameters=body.slice(0,69);sig=signature(body,69);formula='ClientRandom || ServerRandom || ServerECDHParams';
      }
      message=cat(ch.body.slice(2,34),sh.body.slice(2,34),parameters);
    }else{
      need(kind==='client','未知发送方');const target=unique(c.clientStream,15);key=c.clientCertificates?.[0]?.bytes;need(key?.length,'缺少客户端签名证书');sig=signature(target.body);
      const all=[];
      for(const [role,stream,t]of [['client',c.clientStream,c.clientTransport],['server',c.serverStream,c.serverTransport]])for(const [order,h]of (stream.handshakes||[]).entries()){
        const r=t.ranges?.find(r=>r.start<h.recordEndOffset&&r.end>=h.recordEndOffset);need(Number.isFinite(r?.frameIndex),'握手消息缺少原始帧坐标');all.push({h,role,order,frame:r.frameIndex});
      }
      all.sort((a,b)=>a.frame-b.frame||a.order-b.order);const at=all.findIndex(x=>x.h===target),prefix=all.slice(0,at);
      need(at>0&&prefix[0].h===ch&&prefix.some(x=>x.h===sh)&&prefix.some(x=>x.role==='server'&&x.h.type===14)&&prefix.some(x=>x.role==='client'&&x.h.type===16),'未捕获首轮完整握手转录');
      need(!prefix.some(x=>[0,15,20].includes(x.h.type)),'握手转录存在额外轮次或不匹配消息');
      for(const {h}of prefix)need(h.raw instanceof Uint8Array&&h.body instanceof Uint8Array&&h.raw.length===h.body.length+4&&h.raw[0]===h.type&&h.raw[1]*65536+h.raw[2]*256+h.raw[3]===h.body.length&&h.body.every((b,i)=>b===h.raw[i+4]),'握手原始字节缺失或与解析字段不一致');
      message=cat(...prefix.map(x=>x.h.raw));formula='SM2签名原文 = SM3(ClientHello至ClientKeyExchange的完整握手消息，含4字节握手头、不含记录头)';
    }
    if(rsa)formula=kind==='client'?'RSA PKCS#1 v1.5：核验完整握手转录摘要（含握手头，不含记录头）':formula;
    return {algorithm:rsa?'RSASSA-PKCS1-v1_5':'SM2',kind,hash:suite.endsWith('SHA256')?'SHA-256':'SM3',message,signature:sig,key:new Uint8Array(key),identity:identity(),messageKind:'message',signatureFormat:'der',formula,transcriptDigest:kind==='client'&&!rsa?'SM3':null};
  }
  function certificateIsCa(bytes) {
    // Only locate the declared role. Extension conformance, validity and trust
    // belong to their own checks and must not prevent exact-SPKI mathematics.
    // Explicit FALSE is readable here even though strict DER omits the default.
    need(bytes instanceof Uint8Array && bytes.length && bytes.length <= 65536, '签名证书缺失或超过上限');
    function node(start, limit) {
      let at=start; need(at+2<=limit,'证书角色字段截断'); const tag=bytes[at++]; let length=bytes[at++];
      if(length&128){const count=length&127;need(count>0&&count<=4&&at+count<=limit&&bytes[at]!==0,'证书角色字段长度错误');length=0;for(let i=0;i<count;i++)length=length*256+bytes[at++];need(length>=128,'证书角色字段长度非最简');}
      need(length<=limit-at,'证书角色字段越界');return {tag,start,valueStart:at,end:at+length};
    }
    function children(n){const out=[];for(let at=n.valueStart;at<n.end;){need(out.length<256,'证书角色字段过多');const child=node(at,n.end);out.push(child);at=child.end;}return out;}
    const root=node(0,bytes.length);need(root.tag===48&&root.end===bytes.length,'需要单一完整证书');
    const outer=children(root);need(outer.length===3&&outer[0].tag===48&&outer[1].tag===48&&outer[2].tag===3,'证书外层结构错误');
    const fields=children(outer[0]),shift=fields[0]?.tag===160?1:0;
    need(fields.length>=shift+6&&fields[shift].tag===2&&fields.slice(shift+1,shift+6).every(n=>n.tag===48),'证书TBS结构错误');
    const optional=fields.slice(shift+6);let previous=0;
    for(const field of optional){need([129,130,163].includes(field.tag)&&field.tag>previous,'证书可选字段重复或歧义，无法确定证书角色');previous=field.tag;}
    const extensions=optional.filter(n=>n.tag===163);
    if(!extensions.length)return false;
    const wrapper=children(extensions[0]);need(wrapper.length===1&&wrapper[0].tag===48,'证书扩展容器结构错误');
    let found=false,ca=false;
    for(const extension of children(wrapper[0])){
      need(extension.tag===48,'证书扩展条目结构错误');const parts=children(extension),id=parts[0];need(id?.tag===6&&id.end>id.valueStart,'证书扩展缺少OID');
      let arcStart=true;for(let at=id.valueStart;at<id.end;at++){need(!(arcStart&&bytes[at]===128),'证书扩展OID歧义');arcStart=!(bytes[at]&128);}need(arcStart,'证书扩展OID截断');
      if(id.end-id.valueStart!==3||bytes[id.valueStart]!==85||bytes[id.valueStart+1]!==29||bytes[id.valueStart+2]!==19)continue;
      need(!found,'重复的BasicConstraints，无法确定证书角色');found=true;
      need((parts.length===2||parts.length===3)&&parts.at(-1).tag===4,'BasicConstraints封装错误');
      if(parts.length===3)need(parts[1].tag===1&&parts[1].end-parts[1].valueStart===1&&[0,255].includes(bytes[parts[1].valueStart]),'BasicConstraints critical BOOLEAN错误');
      const value=parts.at(-1),basic=node(value.valueStart,value.end);need(basic.tag===48&&basic.end===value.end,'BasicConstraints结构错误');
      const values=children(basic);let index=0;
      if(values[0]?.tag===1){const flag=values[index++];need(flag.end-flag.valueStart===1&&[0,255].includes(bytes[flag.valueStart]),'BasicConstraints cA BOOLEAN错误，无法确定证书角色');ca=bytes[flag.valueStart]===255;}
      if(values[index]?.tag===2)index++;
      need(index===values.length,'BasicConstraints角色字段歧义');
    }
    return ca;
  }
  async function verifyRsa(material,backend){
    need(scope.CertificateLab&&typeof backend?.digest==='function','RSA公钥解析或摘要引擎未加载');
    active(backend);
    const spki=scope.WorkspaceEvidenceVerify.publicMaterial(material.key).spki;
    const key=await scope.CertificateLab.publicKeyInfo(spki); active(backend);
    need(key.algorithmOid==='1.2.840.113549.1.1.1'&&key.materialValidation==='basic-integer-checks-only'&&key.bits<=8192,'RSA公钥参数无效或超出当前核验范围');
    const n=BigInt(key.n),e=BigInt(key.e),size=Math.ceil(key.bits/8);need(e.toString(2).length<=64,'RSA公钥指数过长');
    const digest=await digestOf(backend,material.hash,material.message);
    const prefix=material.hash==='SM3'?'3030300c06082a811ccf5501831105000420':'3031300d060960864801650304020105000420';
    const tail=prefix+hex(digest),pad=size-tail.length/2-3;need(pad>=8,'RSA模数不足');
    let verified=false,encoding='PKCS#1 DigestInfo';
    if(material.signature.length===size){let base=BigInt('0x'+hex(material.signature)),power=e,value=1n;if(base<n){while(power){if(power&1n)value=value*base%n;base=base*base%n;power>>=1n;}const decoded=value.toString(16).padStart(size*2,'0');verified=decoded==='0001'+'ff'.repeat(pad)+'00'+tail;
      // OpenSSL 3.5.6 rsa_sign.c uses the historical .504 identifier for SM3.
      // Keep this exact compatibility encoding explicit; never accept arbitrary OIDs.
      if(material.hash==='SM3'&&decoded==='0001'+'ff'.repeat(pad)+'00'+'3030300c06082a811ccf5501837805000420'+hex(digest)){verified=true;encoding='OpenSSL SM3 DigestInfo (.504)';}
      const raw=/^0001(?:ff){8,}00([0-9a-f]+)$/.exec(decoded);
      if(!verified&&raw&&raw[1].length===72){
        // Recognise only exact historical wire encodings, with full type-1
        // padding above. A match proves the RSA operation, not TLCP compliance.
        let expected,compatibilityEncoding,actualHash;
        if(material.kind==='server'){
          const md5=await digestOf(backend,'MD5',material.message),sha1=await digestOf(backend,'SHA-1',material.message);
          need(md5 instanceof Uint8Array&&md5.length===16&&sha1 instanceof Uint8Array&&sha1.length===20,'历史RSA摘要返回值错误');
          expected=hex(md5)+hex(sha1);compatibilityEncoding='MD5 || SHA-1 原始块';actualHash='MD5 + SHA-1';
        }else if(material.kind==='client'&&material.hash==='SM3'){
          expected=hex(digest)+'00000000';compatibilityEncoding='SM3 || 00000000 原始块';actualHash='SM3';
        }
        if(expected&&raw[1]===expected)return {verified:true,executed:true,encoding:compatibilityEncoding,compatibilityEncoding:true,actualHash,recoveredBlockHex:raw[1],calculatedDigestHex:expected};
        return {verified:null,executed:false,error:'签名回算得到36字节原始块，与已核对的编码规则不匹配；保留回算数据，不判定通过。',recoveredBlockHex:raw[1],calculatedDigestHex:expected||hex(digest)};
      }
    }}
    return {verified,executed:true,encoding};
  }
  async function verifyOne(kind,context,backend){
    let material, phase='material';
    try{
      active(backend);
      material=prepare(kind,context);const V=scope.WorkspaceEvidenceVerify;need(V,'验签模块未加载');backend=backend||scope.WorkspaceEvidenceVerifyUi?.backend(()=>false);
      need(!certificateIsCa(material.key),'首张证书为CA证书，不能按TLCP顺序确定端点签名公钥；未重排证书或执行端点验签');
      phase='verification';
      let transcriptHex='';
      // GB/T38636 §6.4.5.9 and GM/T0024-2023 §6.4.5.9 sign sm3_hash,
      // then SM2 performs its own ZA-bound digest. This is NOT raw e mode.
      if(material.transcriptDigest){need(typeof backend?.digest==='function','SM3摘要引擎未加载');transcriptHex=hex(material.message);const digest=await digestOf(backend,'SM3',material.message);material={...material,message:new Uint8Array(digest)};}
      const rsa=material.algorithm==='RSASSA-PKCS1-v1_5',result=rsa?await verifyRsa(material,backend):await V.verify({...material,message:material.message.slice(),signature:material.signature.slice(),key:material.key.slice(),identity:material.identity.slice()},backend);
      active(backend);
      need(result && typeof result.executed==='boolean' && (result.executed?typeof result.verified==='boolean':result.verified===null), '验签引擎结果状态不一致，未判定通过');
      const stream=kind==='server'?context.serverStream:context.clientStream,transport=kind==='server'?context.serverTransport:context.clientTransport;
      const signedHandshake=(stream.handshakes||[]).find(h=>h.type===(kind==='server'?12:15));
      const frameIndex=transport.ranges?.find(r=>r.start<signedHandshake?.recordEndOffset&&r.end>=signedHandshake.recordEndOffset)?.frameIndex;
      return {status:result.verified===true?'验证通过':result.verified===false?'验证失败':'未执行',verified:result.verified,executed:result.executed,
        frameIndex,actualHash:result.actualHash||material.hash,
        signature:hex(material.signature),publicKey:hex(V.publicMaterial(material.key).publicBytes),certificateHex:hex(material.key),signedText:hex(material.message),transcriptHex,scheme:rsa?`TLCP RSA PKCS#1 v1.5 / ${result.actualHash||material.hash}`:'TLCP SM2 / SM3',identity:rsa?null:'1234567812345678',formula:material.formula,encoding:result.encoding,compatibilityEncoding:!!result.compatibilityEncoding,recoveredBlockHex:result.recoveredBlockHex,calculatedDigestHex:result.calculatedDigestHex,
        note:result.compatibilityEncoding?`RSA数学核验通过：${result.encoding}与自动提取原文完全匹配。此为兼容编码，不是SM3/SHA256 DigestInfo标准编码；不据此判定协议合规。`:result.executed?(rsa?`已对自动提取原文执行RSA PKCS#1 v1.5 / ${material.hash}验签，严格比对填充和摘要算法。`:'已对自动提取的完整原文执行SM2/SM3验签；使用协议默认SM2标识1234567812345678。'):result.error||result.note,
        trust:'未执行证书链/信任验证'};
    }catch(error){
      if(error?.name==='AbortError'||error?.code==='ABORT_ERR')throw error;
      active(backend);
      return {status:phase==='verification'?'执行异常':'材料不足',verified:null,executed:false,note:error.message,signature:hex(material?.signature),signedText:hex(material?.message),publicKey:hex(material?.key),trust:'未执行证书链/信任验证'};
    }
  }
  async function verifyCandidates(kind,context,backend){
    const hellos=(context.clientStream?.handshakes||[]).filter(h=>h.type===1);
    if(kind!=='server'||hellos.length<=1)return verifyOne(kind,context,backend);
    const insufficient=note=>({status:'材料不足',verified:null,executed:false,note,trust:'未执行证书链/信任验证'});
    if(hellos.length>8)return insufficient('ClientHello候选超过8条，不能可靠关联本次服务端签名');
    const servers=(context.serverStream?.handshakes||[]).filter(h=>h.type===2);
    if(servers.length!==1)return insufficient('存在多轮或缺失ServerHello，不能混用不同轮次的签名材料');
    const frame=(h,t)=>t?.ranges?.find(r=>r.start<h.recordEndOffset&&r.end>=h.recordEndOffset)?.frameIndex;
    const serverFrame=frame(servers[0],context.serverTransport);
    if(!Number.isFinite(serverFrame))return insufficient('ServerHello缺少原始帧坐标');
    const checks=[],passed=[];
    for(const h of hellos){
      active(backend);
      const clientFrame=frame(h,context.clientTransport);
      if(!Number.isFinite(clientFrame)||clientFrame>=serverFrame)return insufficient('ClientHello候选的帧顺序无法可靠确定');
      const result=await verifyOne(kind,{...context,clientStream:{...context.clientStream,handshakes:context.clientStream.handshakes.filter(x=>x.type!==1||x===h)}},backend);
      checks.push({frameIndex:clientFrame,clientRandomHex:hex(h.body?.slice(2,34)),verified:result.verified,executed:result.executed});
      if(result.status==='执行异常')return {...result,candidateChecks:checks};
      if(result.verified===true)passed.push({result,h,clientFrame});
    }
    if(passed.length!==1||checks.some(c=>!c.executed))return {...insufficient(passed.length>1?'多条ClientHello候选均匹配签名，不能唯一关联': '未取得唯一且完整的ClientHello签名匹配结果'),candidateChecks:checks};
    const match=passed[0];
    return {...match.result,clientHelloEvidence:{frameIndex:match.clientFrame,rawHex:hex(match.h.raw)},candidateChecks:checks,note:match.result.note+` ${hellos.length}条ClientHello逐一验签，唯一匹配帧${match.clientFrame}；不表示额外Hello符合协议流程。`};
  }
  async function verify(kind,context,backend) {
    active(backend);
    let fixed;
    try { fixed=snapshot(context); }
    catch(error){return {status:'材料不足',verified:null,executed:false,note:error.message,trust:'未执行证书链/信任验证'};}
    const result=await verifyCandidates(kind,fixed,backend); active(backend); return result;
  }
  scope.WorkspaceTlcpVerification=Object.freeze({prepare,verify,verifyRsa});
})(globalThis);
