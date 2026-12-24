((scope)=>{
  'use strict';
  // OPC 10000-6 §§5.2.2, 7.1.2 and 6.7.2. Contiguous plaintext TCP only.
  const decoder=new TextDecoder('utf-8',{fatal:true});
  const names={HEL:'请求连接协商',ACK:'确认连接参数',ERR:'连接错误',RHE:'服务器请求反向连接',OPN:'打开安全通道',MSG:'通道消息块',CLO:'关闭安全通道'};
  const hex=b=>Array.from(b,v=>v.toString(16).padStart(2,'0')).join('');
  function openPlaintext(bytes){
    const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);let at=0;
    const need=n=>{if(n<0||n>bytes.length-at)throw new Error('明文服务字段超出消息边界');};
    const take=n=>{need(n);const b=bytes.slice(at,at+n);at+=n;return b;};
    const u8=()=>{need(1);return bytes[at++];};
    const u16=()=>{need(2);const n=view.getUint16(at,true);at+=2;return n;};
    const u32=()=>{need(4);const n=view.getUint32(at,true);at+=4;return n;};
    const blob=()=>{const n=u32();if(n===0xffffffff)return null;if(n>0x7fffffff)throw new Error('非法负长度');return take(n);};
    const str=()=>{const b=blob();return b===null?null:decoder.decode(b);};
    const node=()=>{
      const type=u8();if(type===0)return {ns:0,id:u8()};
      if(type===1)return {ns:u8(),id:u16()};
      const ns=u16();if(type===2)return {ns,id:u32()};
      if(type===3){str();return {ns};}if(type===4){take(16);return {ns};}if(type===5){blob();return {ns};}
      throw new Error('非法NodeId编码');
    };
    const extension=()=>{node();const encoding=u8();if(encoding===0)return;if(encoding===1||encoding===2){blob();return;}throw new Error('非法扩展头编码');};
    const diagnostic=(depth=0)=>{
      if(depth>9)throw new Error('诊断嵌套超过10层');const mask=u8();if(mask&128)throw new Error('非法诊断标志');
      for(const flag of [1,2,4,8])if(mask&flag)u32();
      if(mask&16)str();if(mask&32)u32();if(mask&64)diagnostic(depth+1);
    };
    const timestamp=()=>{need(8);const ticks=view.getBigInt64(at,true);at+=8;return ticks.toString();};
    const result={sequenceNumber:u32(),requestId:u32()},service=node();
    if(service.ns!==0||![446,449,397].includes(service.id))throw new Error('OPN服务类型不匹配');
    result.serviceId=service.id;
    if(service.id===446){
      result.authenticationToken=node();result.timestamp=timestamp();result.requestHandle=u32();u32();str();result.timeout=u32();extension();
      result.protocolVersion=u32();result.requestType=u32();result.securityMode=u32();result.nonce=blob();result.lifetime=u32();
    }else{
      result.timestamp=timestamp();result.requestHandle=u32();result.serviceResult=u32();diagnostic();
      const count=u32();if(count!==0xffffffff){if(count>Math.floor((bytes.length-at)/4))throw new Error('字符串表越界');for(let i=0;i<count;i++)str();}extension();
      if(service.id===449){result.protocolVersion=u32();result.channelId=u32();result.tokenId=u32();result.createdAt=timestamp();result.lifetime=u32();result.nonce=blob();}
    }
    if(at!==bytes.length)throw new Error('明文服务包含多余字节');
    return result;
  }
  function parse(bytes){
    if(!(bytes instanceof Uint8Array))throw new TypeError('OPC UA输入应为字节');
    const messages=[];let offset=0,stopReason='complete';
    while(offset<bytes.length){
      if(bytes.length-offset<8){stopReason='incomplete-header';break;}
      const type=String.fromCharCode(...bytes.subarray(offset,offset+3)),chunk=String.fromCharCode(bytes[offset+3]);
      if(!names[type]||(['OPN','MSG','CLO'].includes(type)?!'CFA'.includes(chunk):chunk!=='F')){stopReason='not-opcua';break;}
      const size=new DataView(bytes.buffer,bytes.byteOffset+offset,8).getUint32(4,true);
      if(size<8){stopReason='invalid-length';break;}
      if(size>bytes.length-offset){stopReason='incomplete-message';break;}
      const raw=bytes.slice(offset,offset+size),view=new DataView(raw.buffer,raw.byteOffset,raw.byteLength);let at=8;
      const m={type,chunk,length:size,offset,bodyOffset:offset+8,raw,fields:[],issues:[]};
      const need=n=>{if(n<0||n>raw.length-at)throw new Error('字段超出消息边界');};
      const number=()=>{need(4);const n=view.getUint32(at,true);at+=4;return n;};
      const blob=()=>{need(4);const n=view.getInt32(at,true);at+=4;if(n===-1)return null;if(n<0)throw new Error('非法负长度');need(n);const b=raw.slice(at,at+n);at+=n;return b;};
      const string=()=>{const b=blob();return b===null?null:decoder.decode(b);};
      const field=(name,value)=>m.fields.push({name,value:String(value??'未提供')});
      try{
        if(type==='HEL'||type==='ACK'){
          m.version=number();field('连接协议版本',m.version);
          for(const [key,label] of [['receiveBuffer','接收缓冲区'],['sendBuffer','发送缓冲区'],['maxMessage','最大消息'],['maxChunks','最大分块数']]){
            m[key]=number();field(label,`${m[key]}${key==='maxChunks'?'':' 字节'}${m[key]===0&&['maxMessage','maxChunks'].includes(key)?'（声明无限制）':''}`);
          }
          if(type==='HEL'){m.endpoint=string();field('目标端点',m.endpoint);}
          // HEL may request a newer version; ACK may select a lower one.
          // The version number alone does not establish a negotiation error.
          if(m.receiveBuffer<1024||m.sendBuffer<1024)m.issues.push('缓冲区小于当前规范最小值1024字节');
        }else if(type==='RHE'){
          field('服务器URI',string());field('目标端点',string());
        }else if(type==='ERR'){
          field('错误状态码',`0x${number().toString(16).padStart(8,'0')}`);field('原因',string());
        }else{
          m.channelId=number();field('安全通道号',m.channelId);
          if(type==='OPN'){
            m.policy=string();field('安全策略URI',m.policy);
            m.senderCertificate=blob();m.receiverThumbprint=blob();
            field('发送方证书数据',m.senderCertificate?`${m.senderCertificate.length} 字节（可含证书链）`:'未携带');
            field('接收方证书SHA-1指纹',m.receiverThumbprint?hex(m.receiverThumbprint):'未携带');
            if(m.policy!==null&&new TextEncoder().encode(m.policy).length>255)throw new Error('安全策略URI超过255字节');
            if(m.receiverThumbprint?.length&&! [20].includes(m.receiverThumbprint.length))m.issues.push('接收方证书指纹长度不是20字节');
          }else{m.tokenId=number();field('安全令牌号',m.tokenId);}
          need(9);m.protectedBytes=raw.slice(at);at=raw.length;
          field('后续序列头/消息体/保护数据长度',`${m.protectedBytes.length} 字节`);
          if(type==='OPN'&&chunk==='F'&&m.policy==='http://opcfoundation.org/UA/SecurityPolicy#None'){
            if(m.senderCertificate?.length||m.receiverThumbprint?.length)m.issues.push('None策略与证书保护头不一致');
            else try{
              const p=openPlaintext(m.protectedBytes);m.plaintext=p;
              field('服务类型',({446:'OpenSecureChannelRequest · 打开/续期请求',449:'OpenSecureChannelResponse · 通道响应',397:'ServiceFault · 服务错误'})[p.serviceId]);
              field('消息序列号',p.sequenceNumber);field('请求关联号',p.requestId);field('请求句柄',p.requestHandle);
              if(p.protocolVersion!==undefined)field('服务协议版本',p.protocolVersion);
              if(p.serviceId===446){
                field('请求类型',({0:'Issue · 新建令牌',1:'Renew · 续期令牌'})[p.requestType]??`未知值 ${p.requestType}`);
                field('请求安全模式',({1:'None · 不签名、不加密',2:'Sign · 签名',3:'SignAndEncrypt · 签名并加密'})[p.securityMode]??`未知值 ${p.securityMode}`);
                if(p.securityMode!==1)m.issues.push('请求安全模式与None策略不一致');
                if(![0,1].includes(p.requestType))m.issues.push('未知令牌请求类型');
              }
              if(p.serviceResult!==undefined)field('服务结果',`0x${p.serviceResult.toString(16).padStart(8,'0')} · ${p.serviceResult>>>30===0?'Good':p.serviceResult>>>30===1?'Uncertain':'Bad'}`);
              if(p.tokenId!==undefined){field('返回通道号',p.channelId);field('返回令牌号',p.tokenId);}
              if(p.lifetime!==undefined)field(p.serviceId===446?'请求有效期':'返回有效期',`${p.lifetime} 毫秒`);
              if(p.nonce!==undefined)field('Nonce',p.nonce?.length?hex(p.nonce):'未携带（None模式不需要）');
            }catch(error){m.issues.push(error.message);}
          }
          // Do not parse SequenceHeader from ciphertext or infer a mode from
          // the unencrypted policy header. Mode/service fields are separate.
        }
        if(at!==raw.length)throw new Error('消息包含多余正文');
      }catch(error){
        // MessageSize already bounded this whole wire chunk. A bad or vendor
        // body must remain visible without swallowing subsequent valid chunks.
        // No scanning/resynchronization inside its bytes and no invented values.
        m.bodyValid=false;
        m.issues.push(error.message);
        m.unparsedBody=raw.slice(at);
      }
      messages.push(m);offset+=size;
    }
    return {messages,consumed:offset,trailingBytes:bytes.length-offset,stopReason};
  }
  function connectionChecks(messages){
    const checks=[];
    const equal=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
    const distinct=list=>list.filter((m,i)=>!list.slice(0,i).some(p=>p.direction===m.direction&&equal(p.raw,m.raw)));
    const hellos=distinct(messages.filter(m=>m.type==='HEL'));
    const acks=distinct(messages.filter(m=>m.type==='ACK'));
    if(hellos.length!==1||acks.length!==1)return checks;
    const hello=hellos[0],ack=acks[0];
    if(hello.bodyValid===false||ack.bodyValid===false)return checks;
    if(!hello.direction||hello.direction===ack.direction||hello.captureOrder>=ack.captureOrder)return checks;
    const add=(target,label,ok,value,source)=>checks.push({target,source,label,ok,value});
    add(ack,'版本协商',ack.version<=hello.version,`HEL ${hello.version} → ACK ${ack.version}`,hello);
    add(ack,'服务端接收缓冲区',ack.receiveBuffer<=hello.sendBuffer&&ack.receiveBuffer>=(hello.sendBuffer>=8192?8192:1024),`ACK接收 ${ack.receiveBuffer} 字节；HEL发送 ${hello.sendBuffer} 字节`,hello);
    add(ack,'服务端发送缓冲区',ack.sendBuffer<=hello.receiveBuffer&&ack.sendBuffer>=(hello.receiveBuffer>=8192?8192:1024),`ACK发送 ${ack.sendBuffer} 字节；HEL接收 ${hello.receiveBuffer} 字节`,hello);
    // MessageSize covers the actual wire chunk. MaxMessageSize refers to the
    // unencrypted body, so it cannot be compared with ciphertext length here.
    // The same connection error boundary applies to every later chunk.
    // Find it once, instead of rescanning all messages for each data chunk.
    let firstError=Infinity;
    for(const m of messages)if(m.type==='ERR'&&m.captureOrder>=ack.captureOrder)firstError=Math.min(firstError,m.captureOrder);
    if(checks.every(c=>c.ok))for(const m of messages){
      if(!['OPN','MSG','CLO'].includes(m.type)||m.captureOrder<=ack.captureOrder)continue;
      if(firstError<m.captureOrder)continue;
      const limit=m.direction===hello.direction?ack.receiveBuffer:m.direction===ack.direction?ack.sendBuffer:null;
      if(limit!==null&&m.length>limit)add(m,'消息块长度超出协商缓冲区',false,`本块 ${m.length} 字节；对应方向上限 ${limit} 字节`,ack);
    }
    return checks;
  }
  function analyzeReassembled(clientStream,serverStream){
    const client=scope.WorkspaceSipProtocol.parseReassembled(clientStream,'客户端 → 服务端',parse);
    const server=scope.WorkspaceSipProtocol.parseReassembled(serverStream,'服务端 → 客户端',parse);
    const messages=[...client.messages,...server.messages].sort((a,b)=>a.captureOrder-b.captureOrder||a.offset-b.offset);
    const recognized=messages.some(m=>!m.issues.length&&(['HEL','ACK','RHE'].includes(m.type)||m.type==='OPN'&&m.policy?.startsWith('http://opcfoundation.org/UA/SecurityPolicy#')));
    return {recognized,client,server,messages,coverage:[
      ...scope.WorkspaceSipProtocol.streamCoverage({client,server,messages}),
      ...messages.filter(m=>m.bodyValid===false).map(m=>({direction:m.direction,offset:m.offset,byteLength:m.length,
        reason:'invalid-body',frameIndices:m.frameIndices,retainedMessage:true}))
    ]};
  }
  function channelChecks(messages){
    const checks=[],seen=[];
    for(const m of messages){
      // OPN correlation uses only negotiation/boundary messages, not every
      // ordinary MSG's protected payload. Those remain in the result unchanged.
      if(!['HEL','ACK','ERR','CLO'].includes(m.type)&&!m.plaintext)continue;
      if(seen.some(p=>p.direction===m.direction&&p.raw.length===m.raw.length&&p.raw.every((v,i)=>v===m.raw[i])))continue;
      seen.push(m);
    }
    const add=(target,source,label,ok,value)=>checks.push({target,source,label,ok,value});
    for(const response of seen.filter(m=>[449,397].includes(m.plaintext?.serviceId))){
      const p=response.plaintext;
      const requests=seen.filter(m=>m.plaintext?.serviceId===446&&m.plaintext.requestId===p.requestId);
      const responses=seen.filter(m=>[449,397].includes(m.plaintext?.serviceId)&&m.plaintext.requestId===p.requestId);
      if(requests.length!==1||responses.length!==1)continue;
      const request=requests[0],q=request.plaintext;
      if(!request.direction||request.direction===response.direction||request.captureOrder>=response.captureOrder)continue;
      if(seen.some(m=>['ERR','CLO','HEL'].includes(m.type)&&m.captureOrder>request.captureOrder&&m.captureOrder<response.captureOrder))continue;
      add(response,request,'请求响应关联',q.requestHandle===p.requestHandle,`请求号 ${p.requestId}；请求句柄 ${q.requestHandle} → ${p.requestHandle}`);
      if(q.requestHandle!==p.requestHandle)continue;
      if(p.serviceId===397||(p.serviceResult>>>30)!==0){
        add(response,request,'通道响应',undefined,`服务端返回${p.serviceId===397?'ServiceFault':'非Good结果'}，不据此认定通道建立`);continue;
      }
      add(response,request,'返回通道号检查',p.channelId===response.channelId,`消息头 ${response.channelId}；令牌内 ${p.channelId}`);
      if(q.requestType===1)add(response,request,'续期通道号检查',request.channelId===p.channelId,`请求通道 ${request.channelId}；返回通道 ${p.channelId}`);
      for(const [message,type] of [[request,'HEL'],[response,'ACK']]){
        const candidates=seen.filter(m=>m.type===type&&m.direction===message.direction&&m.captureOrder<request.captureOrder);
        if(candidates.length===1&&candidates[0].bodyValid!==false)add(message,candidates[0],'服务与连接版本检查',message.plaintext.protocolVersion===candidates[0].version,`${type} ${candidates[0].version}；OPN ${message.plaintext.protocolVersion}`);
      }
      const bad=checks.some(c=>(c.target===request||c.target===response)&&c.ok===false)||request.issues.length||response.issues.length;
      add(response,request,'通道响应',undefined,bad?'服务端返回Good，但参数存在不一致':`服务端已返回${q.requestType===1?'续期':'新建'}令牌 ${p.tokenId}，有效期 ${p.lifetime} 毫秒；不代表应用会话已激活`);
    }
    return checks;
  }
  function toTcpAnalysis(analysis){
    const checks=[...connectionChecks(analysis.messages),...channelChecks(analysis.messages)];
    const operations=analysis.messages.map((m,i)=>({
      sequence:i+1,name:`${m.type} · ${names[m.type]}`,api:'OPC UA / TCP',semantic:'OpcUaMessage',direction:m.direction,
      frameRange:m.frameIndices.join(', '),status:m.issues.length?'字段异常':'已解析',summary:names[m.type],
      parameters:[{name:'消息类型',value:m.type},{name:'分块标志',value:({F:'F · 最终块',C:'C · 中间块',A:'A · 中止块'})[m.chunk]},{name:'消息长度',value:`${m.length} 字节`},...m.fields],
      outputs:[...checks.filter(c=>c.target===m).map(c=>({name:c.label,value:`${c.ok===undefined?'':c.ok?'一致 · ':'不一致 · '}${c.value}；依据帧 ${c.source.frameIndices.join(', ')}`})),...m.issues.map(value=>({name:'字段检查',value})),...(m.protectedBytes?[{name:'安全边界',value:m.plaintext?'已解析None策略明文服务；不代表应用会话已建立或身份可信。':'仅解析可见头域；未将后续字节猜成明文服务、序列号或验签结果。'}]:[]),{name:'原始消息（Hex）',value:hex(m.raw)}],keyData:[]
    }));
    const reasons={'incomplete-header':'报文头不完整','incomplete-message':'报文未达到声明长度','invalid-length':'声明长度无效','invalid-body':'消息字段未能完整解释','not-opcua':'后续字节不符合当前支持的OPC UA封装','unmapped-bytes':'缺少帧来源坐标'};
    const coverage=analysis.coverage||scope.WorkspaceSipProtocol.streamCoverage(analysis);
    for(const operation of scope.WorkspaceSipProtocol.coverageOperations(coverage,operations.length+1,'OPC UA / TCP','OpcUaCoverage',reasons))operations.push(operation);
    return {detected:true,protocol:'OPC UA / TCP',payloadType:'OPC UA连接与安全通道',keyData:[],certificates:[],operations,coverage};
  }
  scope.WorkspaceOpcUaProtocol=Object.freeze({parse,analyzeReassembled,toTcpAnalysis,connectionChecks,channelChecks});
})(typeof window!=='undefined'?window:globalThis);
