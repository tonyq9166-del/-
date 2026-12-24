((scope)=>{
  'use strict';
  // GB35114-2017 C.2/C.3/C.4. Explicit byte profiles: never guess wire
  // representation from a failed signature, and never equate math with trust.
  const S=scope.WorkspaceSipProtocol,utf8=new TextEncoder();
  const need=(ok,message)=>{if(!ok)throw Error(message);};
  const hex=a=>Array.from(a,b=>b.toString(16).padStart(2,'0')).join('');
  const cat=parts=>{const n=parts.reduce((n,a)=>n+a.length,0);need(Number.isSafeInteger(n),'认证原文长度无效');const out=new Uint8Array(n);let i=0;for(const a of parts){out.set(a,i);i+=a.length;}return out;};
  const base64=a=>{let s='';for(const b of a)s+=String.fromCharCode(b);return btoa(s);};
  function decode(value){
    need(typeof value==='string'&&value.length>0&&/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value),'认证字段不是完整Base64');
    const out=Uint8Array.from(atob(value),c=>c.charCodeAt(0));need(base64(out)===value,'Base64填充位不规范');return out;
  }
  const header=(m,name)=>{const v=S.headerValues(m,name);need(v.length===1&&v[0].length>0,`缺少或重复${name}字段`);return v[0];};
  function parameters(item){need(item&&!item.issues.length,'认证参数重复或格式不明确');return Object.fromEntries(item.parameters.map(p=>[p.name,p.value]));}
  function prepareNote(message,{vkek,vkekEncoding='raw'}={}){
    need(vkek instanceof Uint8Array&&vkek.length===16,'需要16字节VKEK');
    need(['raw','base64-text'].includes(vkekEncoding),'未知VKEK参与摘要的编码');
    const notes=S.videoSecurity(message).filter(v=>v.header.toLowerCase()==='note'&&v.scheme==='digest');need(notes.length===1,'需要唯一的Note: Digest');
    const p=parameters(notes[0]);need(p.algorithm?.toUpperCase()==='SM3','此控制信令摘要仅支持明确声明的SM3');
    const expected=decode(p.nonce);need(expected.length===32,'SM3摘要应为32字节');
    const cseq=/^\d+[ \t]+([^ \t]+)$/.exec(header(message,'cseq'));need(cseq,'CSeq方法无效');
    const method=message.type==='request'?message.method:cseq[1];need(method===cseq[1]&&method!=='REGISTER','方法与CSeq不一致或不适用于REGISTER');
    const values=[method,header(message,'from'),header(message,'to'),header(message,'call-id'),header(message,'date')];
    need(message.body instanceof Uint8Array,'缺少消息体原始字节');
    const key=vkekEncoding==='raw'?vkek:utf8.encode(base64(vkek));
    return {message:cat([...values.map(v=>utf8.encode(v)),key,message.body]),expected,method,date:values[4],vkekEncoding,formula:'METHOD || From || To || Call-ID || Date || VKEK || 原始消息体'};
  }
  async function verifyNote(message,options,backend){
    try{
      if(backend?.cancelled?.())throw new DOMException('操作已取消','AbortError');
      const material=prepareNote(message,options);need(typeof backend?.digest==='function','SM3摘要引擎未加载');
      const digest=await backend.digest('SM3',material.message);need(digest instanceof Uint8Array&&digest.length===32,'SM3摘要返回长度无效');
      if(backend.cancelled?.())throw new DOMException('操作已取消','AbortError');
      let difference=0;for(let i=0;i<32;i++)difference|=digest[i]^material.expected[i];
      return {executed:true,verified:difference===0,algorithm:'SM3',vkekEncoding:material.vkekEncoding,expectedDigestHex:hex(material.expected),calculatedDigestHex:hex(digest),formula:material.formula,date:material.date,scope:'控制信令摘要一致性；不包含时效、设备身份或信任判定'};
    }catch(error){if(error?.name==='AbortError')throw error;return {executed:false,verified:null,error:String(error.message||error)};}
  }
  function prepareRegistration(message,{key,randomEncoding='wire',identity=utf8.encode('1234567812345678')}={}){
    need(key instanceof Uint8Array&&key.length>0,'需要签名方证书或公钥');need(identity instanceof Uint8Array,'SM2用户标识必须为字节');
    need(['wire','base64-bytes'].includes(randomEncoding),'未知随机数参与签名的编码');
    const fields=S.videoSecurity(message).filter(v=>(message.type==='request'?v.header.toLowerCase()==='authorization':v.header.toLowerCase()==='securityinfo')&&['unidirection','bidirection'].includes(v.scheme));
    need(fields.length===1,'需要唯一的REGISTER认证签名字段');const p=parameters(fields[0]);
    const algorithms=p.algorithm?.split(';').map(v=>v.trim())||[];need(algorithms.filter(v=>v.startsWith('SI:')).length===1&&algorithms.includes('SI:SM3-SM2'),'未明确选择SM3-SM2签名');
    const random=name=>{need(typeof p[name]==='string'&&p[name].length>0,`缺少${name}`);return randomEncoding==='wire'?utf8.encode(p[name]):decode(p[name]);};
    let parts,signature,formula;
    if(message.type==='request'){
      need(p.serverid,'缺少服务器标识');parts=[random('random2'),random('random1'),utf8.encode(p.serverid)];signature=decode(p.sign1);formula='random2 || random1 || serverid';
    }else{
      need(fields[0].scheme==='bidirection'&&p.deviceid,'缺少双向认证设备标识');
      const device=Boolean(p.cryptkey),platform=Boolean(p.cryptkey1||p.cryptkey2);need(device!==platform,'密钥密文类型缺失或冲突');
      const keys=device?[p.cryptkey]:[p.cryptkey1,p.cryptkey2];keys.forEach(decode);
      parts=[random('random1'),random('random2'),utf8.encode(p.deviceid),...keys.map(v=>utf8.encode(v))];signature=decode(p.sign2);
      formula=device?'random1 || random2 || deviceid || cryptkey':'random1 || random2 || deviceid || cryptkey1 || cryptkey2';
    }
    return {algorithm:'SM2',hash:'SM3',message:cat(parts),signature,key,identity,messageKind:'message',signatureFormat:'der',formula,randomEncoding};
  }
  async function verifyRegistration(message,options,backend){
    try{
      const material=prepareRegistration(message,options);need(scope.WorkspaceEvidenceVerify,'签名值验证模块未加载');
      const result=await scope.WorkspaceEvidenceVerify.verify(material,backend);
      return {...result,formula:material.formula,randomEncoding:material.randomEncoding,scope:'SM2签名值验证；不包含随机数新鲜性、设备标识绑定、证书链或信任判定'};
    }catch(error){if(error?.name==='AbortError')throw error;return {executed:false,verified:null,error:String(error.message||error)};}
  }
  function envelopeBytes(der){
    need(der instanceof Uint8Array&&der.length<=256,'VKEK密文封装长度无效');
    const read=(at,end)=>{
      need(at+2<=end,'密文DER头不完整');const tag=der[at++];let length=der[at++];
      if(length&128){const count=length&127;need(count>0&&count<=2&&at+count<=end&&der[at]!==0,'密文DER长度无效');length=0;for(let i=0;i<count;i++)length=length*256+der[at++];need(length>=128&&(count===1||length>=256),'密文DER长度不是最短编码');}
      need(at+length<=end,'密文DER内容不完整');return {tag,start:at,end:at+length,value:der.subarray(at,at+length)};
    };
    const root=read(0,der.length);need(root.tag===48&&root.end===der.length,'需要完整SM2Cipher DER序列');
    const children=[];for(let at=root.start;at<root.end;){const child=read(at,root.end);children.push(child);at=child.end;}
    need(children.length===4&&children[0].tag===2&&children[1].tag===2&&children[2].tag===4&&children[3].tag===4,'SM2Cipher字段类型或数量无效');
    const coordinate=v=>{
      need(v.length>0&&!(v[0]&128)&&!(v.length>1&&v[0]===0&&!(v[1]&128)),'坐标INTEGER不是最短正数编码');
      if(v[0]===0&&v.length>1)v=v.subarray(1);need(v.length<=32,'SM2坐标超过256位');const out=new Uint8Array(32);out.set(v,32-v.length);return out;
    };
    need(children[2].value.length===32&&children[3].value.length===16,'需要32字节C3和16字节VKEK密文');
    return cat([new Uint8Array([4]),coordinate(children[0].value),coordinate(children[1].value),children[2].value,children[3].value]);
  }
  async function decryptEnvelope(message,{privateKey}={},backend){
    try{
      need(privateKey instanceof Uint8Array&&privateKey.length===32,'需要接入方32字节SM2私钥标量');
      need(message.type==='response'&&message.statusCode>=200&&message.statusCode<300,'仅处理REGISTER成功响应的VKEK密文');
      const fields=S.videoSecurity(message).filter(f=>f.header.toLowerCase()==='securityinfo'&&['unidirection','bidirection'].includes(f.scheme));
      need(fields.length===1,'需要唯一SecurityInfo字段');const p=parameters(fields[0]);
      const algorithms=p.algorithm?.split(';').map(v=>v.trim())||[];need(algorithms.filter(v=>v.startsWith('A:')).length===1&&algorithms.includes('A:SM2'),'未明确选择SM2公钥加密');
      need(Boolean(p.cryptkey)!==Boolean(p.cryptkey1),'VKEK密文字段缺失或冲突');
      const ciphertext=envelopeBytes(decode(p.cryptkey||p.cryptkey1));need(typeof backend?.sm2DecryptEnvelope==='function','SM2解密引擎未加载');
      if(backend.cancelled?.())throw new DOMException('操作已取消','AbortError');
      const result=await backend.sm2DecryptEnvelope({ciphertext,privateKey});
      if(backend.cancelled?.())throw new DOMException('操作已取消','AbortError');
      if(result?.verified===false)return {executed:true,verified:false,error:'C3不匹配：指定私钥与密文不匹配，或密文已改变'};
      need(result?.verified===true,'SM2解密引擎返回状态无效');const plaintext=result.plaintext;
      need(plaintext instanceof Uint8Array&&plaintext.length===16,'解密结果不是16字节VKEK');
      return {executed:true,verified:true,vkekHex:hex(plaintext),field:p.cryptkey?'cryptkey':'cryptkey1',scope:'SM2 C3完整性及VKEK长度；不包含服务器身份或密钥版本绑定'};
    }catch(error){if(error?.name==='AbortError')throw error;return {executed:false,verified:null,error:String(error.message||error)};}
  }
  function capturedKeyContext(row,message){
    const address=name=>{
      const values=S.headerValues(message,name);if(values.length!==1)return null;
      const value=values[0],angle=/^[^<>,]*<(sips?:[^<>\s]+)>(?:\s*;[^<>,]*)?$/.exec(value);
      const uri=angle?angle[1]:/^(sips?:[^\s;,<>]+)(?:;tag=[^\s;,]+)?$/.exec(value)?.[1];
      return uri&&/^sips?:[^\s<>]+$/.test(uri)?uri:null;
    };
    const from=address('from'),to=address('to'),ends=[row.sourceAddress,row.sourcePort,row.destinationAddress,row.destinationPort];
    if(!from||!to||!message.captureScope||!Number.isInteger(message.captureOrder)||!ends.every(v=>v!==undefined&&v!==null&&String(v)!==''))return null;
    // TCP material is limited to the parsed connection; UDP can cross Call-ID
    // on the same transport endpoints, but never across devices/interfaces.
    if(!row.sipDetail&&!row.sessionId)return null;
    return JSON.stringify([message.captureScope,row.sipDetail?'UDP':row.sessionId,
      [JSON.stringify(ends.slice(0,2)),JSON.stringify(ends.slice(2))].sort(),[from,to].sort()]);
  }
  async function verifyAutomaticNotes(rows,backend){
    const entries=rows.flatMap(row=>{
      const detail=row.sipDetail||row.tcpDetail,messages=row.sipDetail?.messages||row.tcpDetail?.sip?.messages||[];
      return messages.map((m,i)=>({m,context:capturedKeyContext(row,m),op:detail.operations.find(o=>o.semantic==='SipMessage'&&o.sequence===i+1)}));
    }).filter(e=>e.context&&e.op).sort((a,b)=>a.m.captureOrder-b.m.captureOrder);
    const updates=new Map();
    for(const e of entries){
      if(!e.op.videoEnvelope||e.m.type!=='response')continue;
      const values=S.headerValues(e.m,'cseq');if(values.length!==1||!/^\d+[ \t]+REGISTER$/.test(values[0]))continue;
      if(!updates.has(e.context))updates.set(e.context,[]);
      const list=updates.get(e.context),raw=hex(e.m.raw);
      // An old retransmission must not re-activate a previous key.
      if(list.some(v=>v.raw===raw))continue;
      list.push({...e,raw});
    }
    for(const e of entries){
      if(e.op.videoVerification||!S.videoSecurity(e.m).some(f=>f.header.toLowerCase()==='note'))continue;
      const prior=(updates.get(e.context)||[]).filter(k=>k.m.captureOrder<e.m.captureOrder).sort((a,b)=>b.m.captureOrder-a.m.captureOrder);
      if(!prior.length)continue;
      const chosen=prior[0],sameOrder=prior.filter(k=>k.m.captureOrder===chosen.m.captureOrder);
      // A new undecodable envelope invalidates old material. An explicitly
      // failed server signature also prevents automatic use of that update.
      if(sameOrder.length!==1||!chosen.op.videoEnvelope.verified||chosen.op.videoVerification?.verified===false)continue;
      const vkek=Uint8Array.from(chosen.op.videoEnvelope.vkekHex.match(/../g),v=>parseInt(v,16));
      let result;try{result=await verifyNote(e.m,{vkek},backend);}finally{vkek.fill(0);}
      e.op.videoVerification={...result,keySourceFrames:[...(chosen.m.frameIndices||[])],keySource:'captured-envelope'};
      if(result.executed)e.op.outputs.push({name:'控制信令SM3摘要',value:`${result.verified?'通过':'不匹配'}（使用同一通信双方此前解出的VKEK；不代表身份信任）`},
        {name:'密钥来源',value:`REGISTER响应帧 ${(chosen.m.frameIndices||[]).join(', ')}；按捕获顺序取最近未冲突更新，不跨接口/端点/身份`},
        {name:'签名/摘要原文顺序',value:result.formula});
    }
  }
  async function verifyRows(rows,materials,backend){
    for(const row of rows){
      const detail=row.sipDetail||row.tcpDetail, messages=row.sipDetail?.messages||row.tcpDetail?.sip?.messages;
      if(!messages)continue;
      for(let i=0;i<messages.length;i++){
        if(backend.cancelled?.())throw new DOMException('操作已取消','AbortError');
        const m=messages[i],fields=S.videoSecurity(m),op=detail.operations.find(o=>o.semantic==='SipMessage'&&o.sequence===i+1);
        if(!op)continue;
        if((materials.privateKey||materials.errors?.privateKey)&&fields.some(f=>f.header.toLowerCase()==='securityinfo'&&f.parameters.some(p=>['cryptkey','cryptkey1'].includes(p.name)))){
          const decrypted=materials.errors?.privateKey?{executed:false,error:materials.errors.privateKey}:await decryptEnvelope(m,{privateKey:materials.privateKey},backend);
          op.videoEnvelope=decrypted;
          op.outputs.push(decrypted.verified?{name:'VKEK解密与C3校验',value:`通过 · 16字节 · Hex ${decrypted.vkekHex}（仅当前密文字段，不代表信任或密钥版本绑定）`}:{name:decrypted.executed?'VKEK解密与C3校验':'VKEK解密未完成',value:decrypted.error});
        }
        let result,label;
        if((materials.vkek||materials.errors?.vkek)&&fields.some(f=>f.header.toLowerCase()==='note')){
          result=materials.errors?.vkek?{executed:false,verified:null,error:materials.errors.vkek}:await verifyNote(m,{vkek:materials.vkek},backend);label='控制信令SM3摘要';
        }else{
          const device=m.type==='request',key=device?materials.deviceKey:materials.serverKey,error=materials.errors?.[device?'deviceKey':'serverKey'];
          if((!key&&!error)||!fields.some(f=>f.header.toLowerCase()===(device?'authorization':'securityinfo')&&f.parameters.some(p=>p.name===(device?'sign1':'sign2'))))continue;
          result=error?{executed:false,verified:null,error}:await verifyRegistration(m,{key},backend);label=device?'设备sign1数学签名':'服务器sign2数学签名';
        }
        op.videoVerification=result;
        if(!result.executed){
          // Only explicit supplied material triggers an actionable explanation;
          // no empty "pending" rows for every unsupported/absent check.
          op.outputs.push({name:`${label} · 本次未执行`,value:result.error||result.reason||'所给材料或算法不满足核验条件'});continue;
        }
        op.outputs.push({name:label,value:`${result.verified?'通过':'不匹配'}（使用本页提供的${label.includes('摘要')?'VKEK':'签名方证书或公钥'}；不代表身份或证书信任）`},
          {name:'本次核验口径',value:label.includes('摘要')?'VKEK原始16字节；消息体使用抓包原始字节':'随机数按传送字符串连接；SM2 ID：1234567812345678'},
          {name:'签名/摘要原文顺序',value:result.formula});
      }
    }
    if(materials.privateKey&&!materials.vkek&&!materials.errors?.vkek)await verifyAutomaticNotes(rows,backend);
  }
  scope.WorkspaceVideoAuth=Object.freeze({prepareNote,verifyNote,prepareRegistration,verifyRegistration,envelopeBytes,decryptEnvelope,verifyRows,verifyAutomaticNotes});
})(typeof window!=='undefined'?window:globalThis);
