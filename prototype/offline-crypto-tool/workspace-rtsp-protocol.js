((scope) => {
  'use strict';
  // RFC 2326 §§4,10,12 and RFC 7826 §§5,13,14,18. Plaintext only.
  const decoder = new TextDecoder('utf-8', {fatal:true});
  const values = (m,name) => m.headers.filter(h=>h.name===name).map(h=>h.value);
  const hex = bytes => Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
  // Only called for an explicitly negotiated plaintext RTP/AVP(F)/TCP channel.
  function parseRtp(bytes){
    if(!(bytes instanceof Uint8Array)||bytes.length<12||bytes[0]>>>6!==2)throw Error('RTP固定头不完整或版本不是2');
    const v=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),cc=bytes[0]&15;
    let offset=12+4*cc;if(offset>bytes.length)throw Error('RTP贡献源列表不完整');
    const csrc=Array.from({length:cc},(_,i)=>v.getUint32(12+4*i));let extension=null;
    if(bytes[0]&16){
      if(offset+4>bytes.length)throw Error('RTP扩展头不完整');
      const size=v.getUint16(offset+2)*4;
      if(offset+4+size>bytes.length)throw Error('RTP扩展数据不完整');
      extension={profile:v.getUint16(offset),bytes:bytes.subarray(offset+4,offset+4+size)};offset+=4+size;
    }
    const padding=bytes[0]&32?bytes.at(-1):0;
    if((bytes[0]&32)&&(!padding||padding>bytes.length-offset))throw Error('RTP填充长度无效');
    return {protocol:'RTP/2',sequence:v.getUint16(2),timestamp:v.getUint32(4),ssrc:v.getUint32(8),marker:bytes[1]>>>7,payloadType:bytes[1]&127,csrc,extension,padding,payload:bytes.subarray(offset,bytes.length-padding)};
  }
  function parseRtcp(bytes,{retainPrefix=false}={}){
    if(!(bytes instanceof Uint8Array)||!bytes.length)throw Error('RTCP数据为空');
    const packets=[];let offset=0;
    while(offset<bytes.length){
      try {
      if(offset+4>bytes.length||bytes[offset]>>>6!==2)throw Error('RTCP头不完整或版本不是2');
      const v=new DataView(bytes.buffer,bytes.byteOffset+offset,bytes.length-offset),length=(v.getUint16(2)+1)*4,type=bytes[offset+1],count=bytes[offset]&31;
      if(length>bytes.length-offset)throw Error('RTCP报文未达到声明长度');
      const padding=bytes[offset]&32?bytes[offset+length-1]:0;
      if((bytes[offset]&32)&&(!padding||padding%4||padding>length-4||offset+length!==bytes.length))throw Error('RTCP填充长度或位置无效');
      const end=length-padding,p={type,count,length,padding,reports:[]};
      if(type===200||type===201){
        const fixed=type===200?28:8;if(end<fixed+count*24)throw Error('RTCP统计报告不完整');
        p.name=type===200?'SR发送报告':'RR接收报告';p.ssrc=v.getUint32(4);
        if(type===200)p.sender={ntpSeconds:v.getUint32(8),ntpFraction:v.getUint32(12),rtpTimestamp:v.getUint32(16),packetCount:v.getUint32(20),octetCount:v.getUint32(24)};
        for(let i=0;i<count;i++){
          const at=fixed+i*24;let lost=(v.getUint8(at+5)<<16)|(v.getUint8(at+6)<<8)|v.getUint8(at+7);if(lost&0x800000)lost-=0x1000000;
          p.reports.push({ssrc:v.getUint32(at),fractionLost:v.getUint8(at+4),cumulativeLost:lost,highestSequence:v.getUint32(at+8),jitter:v.getUint32(at+12),lastSenderReport:v.getUint32(at+16),delaySinceLastSenderReport:v.getUint32(at+20)});
        }
        p.extension=bytes.subarray(offset+fixed+count*24,offset+end);
      }else if(type===202){
        p.name='SDES来源描述';p.chunks=[];let at=4;
        for(let i=0;i<count;i++){
          if(at+4>end)throw Error('RTCP SDES来源标识不完整');
          const chunk={ssrc:v.getUint32(at),items:[]};at+=4;let terminated=false;
          while(at<end){
            const itemType=v.getUint8(at++);if(itemType===0){terminated=true;break;}
            if(at>=end)throw Error('RTCP SDES项目长度缺失');
            const size=v.getUint8(at++);if(at+size>end)throw Error('RTCP SDES项目内容不完整');
            const data=bytes.subarray(offset+at,offset+at+size),item={type:itemType,data};
            if(itemType===8){
              if(!size||data[0]>size-1)throw Error('RTCP SDES私有项前缀长度无效');
              item.prefix=data.subarray(1,1+data[0]);item.value=data.subarray(1+data[0]);
            }
            chunk.items.push(item);at+=size;
          }
          if(!terminated)throw Error('RTCP SDES缺少结束标记');
          while(at%4){if(at>=end||v.getUint8(at++)!==0)throw Error('RTCP SDES对齐填充无效');}
          p.chunks.push(chunk);
        }
        if(at!==end)throw Error('RTCP SDES来源数量与数据长度不一致');
      }else if(type===203){
        p.name='BYE离开通知';let at=4+count*4;if(at>end)throw Error('RTCP BYE来源列表不完整');
        p.sources=Array.from({length:count},(_,i)=>v.getUint32(4+i*4));
        if(at<end){
          const size=v.getUint8(at++);if(at+size>end)throw Error('RTCP BYE原因不完整');
          p.reason=bytes.subarray(offset+at,offset+at+size);at+=size;
          if(Math.ceil(at/4)*4!==end)throw Error('RTCP BYE尾部长度无效');
          while(at<end)if(v.getUint8(at++)!==0)throw Error('RTCP BYE对齐填充无效');
        }
      }else if(type===204){
        if(end<12)throw Error('RTCP APP头不完整');
        p.name='APP应用扩展';p.ssrc=v.getUint32(4);p.subtype=count;
        p.appName=bytes.subarray(offset+8,offset+12);p.appData=bytes.subarray(offset+12,offset+end);
      }else if(type===205||type===206){
        if(end<12)throw Error('RTCP反馈头不完整');
        p.fmt=count;p.ssrc=v.getUint32(4);p.mediaSsrc=v.getUint32(8);p.feedback=[];
        p.name=type===205?'RTPFB传输反馈':'PSFB载荷反馈';
        if(type===205&&count===1){
          if(end<16||(end-12)%4)throw Error('RTCP NACK反馈项长度无效');
          p.name='NACK丢包反馈';
          for(let at=12;at<end;at+=4){const pid=v.getUint16(at),mask=v.getUint16(at+2),sequences=[pid];for(let bit=0;bit<16;bit++)if(mask&(1<<bit))sequences.push((pid+bit+1)&65535);p.feedback.push({pid,mask,sequences});}
        }else if(type===206&&count===1){
          if(end!==12)throw Error('RTCP PLI不应包含反馈参数');
          p.name='PLI画面丢失指示';
        }else if(type===206&&count===2){
          if(end<16||(end-12)%4)throw Error('RTCP SLI反馈项长度无效');
          p.name='SLI图像分片丢失指示';
          for(let at=12;at<end;at+=4){const word=v.getUint32(at);p.feedback.push({first:word>>>19,number:(word>>>6)&8191,pictureId:word&63});}
        }else p.rawBody=bytes.subarray(offset+12,offset+end);
      }else{p.name=`RTCP类型 ${type}`;p.rawBody=bytes.subarray(offset+4,offset+end);}
      packets.push(p);offset+=length;
      } catch(error) {
        if(!retainPrefix)throw error;
        // Keep the successfully read compound prefix and the exact remainder.
        // Never search for a plausible header inside damaged RTCP bytes.
        packets.coverage={offset,byteLength:bytes.length-offset,reason:error.message,raw:bytes.slice(offset)};
        break;
      }
    }
    return packets;
  }
  function parse(bytes) {
    if (!(bytes instanceof Uint8Array)) throw new TypeError('RTSP input must be Uint8Array');
    const messages=[];let offset=0,stopReason='complete';
    while(offset<bytes.length){
      while(bytes[offset]===10||bytes[offset]===13&&bytes[offset+1]===10)offset+=bytes[offset]===13?2:1;
      if(offset===bytes.length)break;
      if(bytes[offset]===36){
        if(bytes.length-offset<4){stopReason='incomplete-interleaved-header';break;}
        const length=bytes[offset+2]*256+bytes[offset+3],bodyOffset=offset+4;
        if(length>bytes.length-bodyOffset){stopReason='incomplete-interleaved-data';break;}
        messages.push({type:'interleaved',channel:bytes[offset+1],offset,length:length+4,bodyOffset,bodyLength:length,body:bytes.subarray(bodyOffset,bodyOffset+length),headers:[]});
        offset=bodyOffset+length;continue;
      }
      let cursor=offset,bodyOffset=-1,headerEnd=offset,usedLf=false;
      while(cursor<bytes.length){
        let nl=cursor;while(nl<bytes.length&&bytes[nl]!==10)nl++;
        if(nl===bytes.length)break;
        const cr=nl>cursor&&bytes[nl-1]===13,contentEnd=cr?nl-1:nl;usedLf ||= !cr;
        if(contentEnd===cursor){bodyOffset=nl+1;break;}
        headerEnd=contentEnd;cursor=nl+1;
      }
      if(bodyOffset<0){stopReason='incomplete-header';break;}
      let text;try{text=decoder.decode(bytes.subarray(offset,headerEnd));}catch{stopReason='invalid-header-encoding';break;}
      const lines=text.split(/\r?\n/),startLine=lines.shift();
      const req=/^([!#$%&'*+.^_`|~0-9A-Za-z-]+) (\S+) RTSP\/(1\.0|2\.0)$/.exec(startLine);
      const res=/^RTSP\/(1\.0|2\.0) ([1-5][0-9]{2}) (.*)$/.exec(startLine);
      if(!req&&!res){stopReason='not-rtsp';break;}
      const headers=[];let invalid=false;
      for(const line of lines){
        if(/[\x00-\x08\x0a-\x1f\x7f]/.test(line)){invalid=true;break;}
        if(/^[ \t]/.test(line)){if(!headers.length){invalid=true;break;}headers.at(-1).value+=' '+line.trim();continue;}
        const h=/^([!#$%&'*+.^_`|~0-9A-Za-z-]+)[ \t]*:[ \t]*(.*)$/.exec(line);
        if(!h){invalid=true;break;}headers.push({name:h[1].toLowerCase(),originalName:h[1],value:h[2].trim()});
      }
      if(invalid){stopReason='invalid-header';break;}
      const m={type:req?'request':'response',protocol:`RTSP/${req?.[3]||res[1]}`,method:req?.[1]||null,uri:req?.[2]||null,statusCode:res?Number(res[2]):null,startLine,headers,offset};
      const lengths=values(m,'content-length');
      if(lengths.some(v=>!/^\d+$/.test(v)||!Number.isSafeInteger(Number(v)))){stopReason='invalid-content-length';break;}
      const bodyLength=lengths.length?Number(lengths[0]):0;
      if(lengths.some(v=>Number(v)!==bodyLength)){stopReason='duplicate-content-length';break;}
      if(usedLf||lengths.length>1)m.compatibility=[...(usedLf?['兼容RTSP头部单LF换行；原始消息未重写']:[]),...(lengths.length>1?['Content-Length重复但数值相同；消息边界唯一']:[])];
      if(bodyLength>bytes.length-bodyOffset){stopReason='incomplete-body';break;}
      const cseq=values(m,'cseq');
      const sequenceKeys=cseq.map(v=>/^\d+$/.test(v)?v.replace(/^0+(?=\d)/,''):null);
      m.cseq=sequenceKeys.length&&sequenceKeys[0]!==null&&sequenceKeys.every(v=>v===sequenceKeys[0])?sequenceKeys[0]:null;
      if(cseq.length>1&&m.cseq!==null){m.compatibility??=[];m.compatibility.push('CSeq重复但数值相同；保留全部字段，关联使用唯一序号');}
      m.issues=m.cseq===null?['CSeq缺失、重复或格式错误，不能自动配对']:[];
      m.bodyOffset=bodyOffset;m.bodyLength=bodyLength;m.length=bodyOffset+bodyLength-offset;m.body=bytes.subarray(bodyOffset,bodyOffset+bodyLength);m.raw=bytes.subarray(offset,offset+m.length);
      messages.push(m);offset+=m.length;
    }
    return {messages,consumed:offset,trailingBytes:bytes.length-offset,stopReason};
  }
  function correlate(messages){
    const groups=new Map(),unmatched=[];
    messages.forEach((m,i)=>{
      if(m.type==='interleaved')return;
      if(m.cseq===null){unmatched.push({indices:[i],status:'缺少有效CSeq，未配对',ambiguous:true});return;}
      // Each endpoint owns its request CSeq space; servers can also issue requests.
      const initiator=m.type==='request'?m.direction:m.direction==='客户端 → 服务端'?'服务端 → 客户端':'客户端 → 服务端';
      const key=JSON.stringify([m.protocol,initiator,m.cseq]);
      if(!groups.has(key))groups.set(key,{requests:[],responses:[]});
      groups.get(key)[m.type==='request'?'requests':'responses'].push(i);
    });
    const equal=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
    const result=[...unmatched];
    for(const g of groups.values()){
      const requests=g.requests.map(i=>messages[i]),finals=g.responses.map(i=>messages[i]).filter(m=>m.statusCode>=200);
      const ambiguous=requests.some(m=>!equal(m.raw,requests[0].raw))||finals.some(m=>!equal(m.raw,finals[0].raw));
      const codes=[...new Set(g.responses.map(i=>messages[i].statusCode))];
      result.push({indices:[...g.requests,...g.responses],requestIndices:g.requests,responseIndices:g.responses,ambiguous,
        status:ambiguous?'相同CSeq报文冲突，不能唯一配对':!requests.length?'抓包未见对应请求':!g.responses.length?'抓包未见对应响应':!finals.length?'仅观察到临时响应':`已关联响应 ${codes.join(' / ')}`});
    }
    return result;
  }
  function analyzeReassembled(clientStream,serverStream){
    // Shared provenance walker splits sequence gaps before invoking this protocol's framer.
    const walker=scope.WorkspaceSipProtocol.parseReassembled;
    const client=walker(clientStream,'客户端 → 服务端',parse),server=walker(serverStream,'服务端 → 客户端',parse);
    const messages=[...client.messages,...server.messages].sort((a,b)=>a.captureOrder-b.captureOrder||a.offset-b.offset);
    const recognized=messages.some(m=>m.type!=='interleaved'&&m.cseq!==null);
    const coverage=scope.WorkspaceSipProtocol.streamCoverage({client,server,messages});
    return {recognized,protocol:[...new Set(messages.filter(m=>m.protocol).map(m=>m.protocol))].join(' / '),client,server,messages,transactions:correlate(messages),coverage};
  }
  function splitTransport(value,separator){
    const parts=[];let part='',quoted=false,escaped=false;
    for(const ch of value){
      if(escaped){part+=ch;escaped=false;continue;}
      if(ch==='\\'&&quoted){part+=ch;escaped=true;continue;}
      if(ch==='"'){quoted=!quoted;part+=ch;continue;}
      if(ch===separator&&!quoted){parts.push(part.trim());part='';}else part+=ch;
    }
    if(quoted||escaped)return null;
    parts.push(part.trim());return parts;
  }
  function interleavedTransport(message){
    const headers=values(message,'transport');if(headers.length!==1)return null;
    const alternatives=splitTransport(headers[0],',');if(alternatives?.length!==1)return null;
    const parts=splitTransport(alternatives[0],';');if(!parts)return null;
    const fields=parts.slice(1).filter(p=>/^interleaved[ \t]*=/i.test(p));if(fields.length!==1)return null;
    const value=fields[0].replace(/^interleaved[ \t]*=[ \t]*/i,'');
    const decoded=value.startsWith('"')&&value.endsWith('"')?value.slice(1,-1).replace(/\\(.)/g,'$1'):value;
    const pair=/^([0-9]+)(?:[ \t]*-[ \t]*([0-9]+))?$/.exec(decoded);if(!pair)return null;
    const rtp=Number(pair[1]),rtcp=pair[2]===undefined?null:Number(pair[2]);
    if(!Number.isSafeInteger(rtp)||rtp>255||rtcp!==null&&(!Number.isSafeInteger(rtcp)||rtcp>255||rtp===rtcp))return null;
    return {profile:parts[0],rtp,rtcp};
  }
  function toTcpAnalysis(analysis){
    const textOrHex=bytes=>{try{return decoder.decode(bytes);}catch{return `Hex ${hex(bytes)}`;}};
    const purpose={OPTIONS:'查询对端支持的方法',DESCRIBE:'获取媒体描述（通常为SDP）',ANNOUNCE:'提交或更新媒体描述',SETUP:'协商媒体传输方式与会话标识',PLAY:'请求开始或继续播放',PAUSE:'请求暂停播放',TEARDOWN:'请求释放媒体会话',GET_PARAMETER:'读取参数或保活',SET_PARAMETER:'设置会话参数',REDIRECT:'通知客户端迁移到其他服务',PLAY_NOTIFY:'服务端通知播放状态'};
    const associations=new Map();for(const t of analysis.transactions)for(const i of t.indices)associations.set(i,t);
    const operations=[],media=new Map(),displayIndices=new Map(),channels=new Map(),appliedSetups=new Set(),appliedTeardowns=new Set(),regions=new Map();
    let lastGapIndex=0;
    const sessionState=message=>{
      const headers=values(message,'session');
      const ids=headers.map(v=>splitTransport(v,';')?.[0]);
      const valid=!ids.length||!!ids[0]&&!/\s/.test(ids[0])&&ids.every(id=>id===ids[0]);
      return {present:headers.length>0,valid,id:valid&&ids.length?ids[0]:null};
    };
    const sessionId=message=>sessionState(message).id;
    analysis.messages.forEach((m,i)=>{if(m.type!=='interleaved')displayIndices.set(i,displayIndices.size+1);});
    const headerLabels={'cseq':'CSeq（请求响应序号）','session':'Session（会话标识及超时）','transport':'Transport（媒体传输参数）','range':'Range（播放时间范围）','rtp-info':'RTP-Info（媒体初始序号与时间戳）','content-type':'Content-Type（正文格式）','content-length':'Content-Length（正文字节数）','authorization':'Authorization（认证凭据）','www-authenticate':'WWW-Authenticate（认证挑战）'};
    analysis.messages.forEach((m,i)=>{
      // Missing control bytes can contain renegotiation. Retain the binary
      // evidence, but require a newly observed SETUP before decoding media.
      if(Number.isInteger(m.regionStart)){
        if((regions.get(m.direction)??0)!==m.regionStart){channels.clear();lastGapIndex=i;}
        regions.set(m.direction,m.regionStart);
      }
      if(m.type==='interleaved'){
        const binding=channels.get(m.channel);
        // Channel numbers are reusable. Do not merge different SETUP epochs,
        // tracks or sessions into one apparently continuous media operation.
        const key=JSON.stringify([m.direction,m.channel,binding?.generation??null]);
        if(!media.has(key))media.set(key,{direction:m.direction,channel:m.channel,binding,count:0,bytes:0,frames:new Set(),fields:[]});
        const group=media.get(key);group.count++;group.bytes+=m.bodyLength;for(const f of m.frameIndices)group.frames.add(f);
        if(binding){
          const field=value=>group.fields.push({name:`帧 ${m.frameIndices.join(', ')} · ${binding.kind}`,value});
          try{
            if(binding.kind==='RTP'){
              const p=parseRtp(m.body);field(`SSRC ${p.ssrc} · 序号 ${p.sequence} · RTP时间戳 ${p.timestamp} · PT ${p.payloadType} · M ${p.marker} · 净载荷 ${p.payload.length} 字节 · 填充 ${p.padding} 字节`);
              if(p.csrc.length)field(`CSRC ${p.csrc.join(', ')}`);
              if(p.extension)field(`扩展标识 ${p.extension.profile} · Hex ${hex(p.extension.bytes)}`);
            }else {
              const reports=parseRtcp(m.body,{retainPrefix:true});
              for(const p of reports){
              field(`${p.name} · ${p.length} 字节${p.ssrc===undefined?'':` · SSRC ${p.ssrc}`}`);
              if(p.sender)field(`发送者统计：NTP原值 ${p.sender.ntpSeconds}/${p.sender.ntpFraction} · RTP时间戳 ${p.sender.rtpTimestamp} · 已发 ${p.sender.packetCount} 包 / ${p.sender.octetCount} 载荷字节`);
              for(const r of p.reports)field(`接收者报告 SSRC ${r.ssrc} · 丢失比例 ${r.fractionLost}/256 · 累计丢包 ${r.cumulativeLost} · 扩展最高序号 ${r.highestSequence} · 抖动 ${r.jitter}（RTP时钟单位） · LSR ${r.lastSenderReport} · DLSR ${r.delaySinceLastSenderReport}/65536秒`);
              for(const chunk of p.chunks||[])for(const item of chunk.items){
                const label=({1:'CNAME规范名称',2:'NAME名称',3:'EMAIL邮箱',4:'PHONE电话',5:'LOC位置',6:'TOOL工具',7:'NOTE备注',8:'PRIV私有项'})[item.type]||`类型${item.type}`;
                field(`来源 ${chunk.ssrc} · ${label} · ${item.type===8?`${textOrHex(item.prefix)}: ${textOrHex(item.value)}`:textOrHex(item.data)}`);
              }
              if(p.sources)field(`离开来源 ${p.sources.join(', ')||'空列表'}${p.reason?` · 原因 ${textOrHex(p.reason)}`:''}`);
              if(p.appName)field(`应用名称 ${textOrHex(p.appName)} · 子类型 ${p.subtype} · 应用数据 Hex ${hex(p.appData)}`);
              if(p.fmt!==undefined){
                field(`反馈格式 FMT ${p.fmt} · 被反馈媒体 SSRC ${p.mediaSsrc}；仅表示反馈方报告，不证明攻击、实际丢包率或修复成功`);
                for(const feedback of p.feedback)field(feedback.sequences?`报告丢失的RTP序号 ${feedback.sequences.join(', ')} · PID ${feedback.pid} · BLP 0x${feedback.mask.toString(16).padStart(4,'0')}`:`首个宏块 ${feedback.first} · 宏块数量 ${feedback.number} · 图像标识低6位 ${feedback.pictureId}`);
              }
              if(p.rawBody?.length)field(`未解释类型正文 Hex ${hex(p.rawBody)}`);
              if(p.extension?.length)field(`报告扩展 Hex ${hex(p.extension)}`);
              }
              if(reports.coverage)field(`未解析RTCP尾部 ${reports.coverage.byteLength} 字节（偏移 ${reports.coverage.offset}）：${reports.coverage.reason}；Hex ${hex(reports.coverage.raw)}`);
            }
          }catch(error){field(`无法按协商通道解析：${error.message}`);}
        }
        return;
      }
      const association=associations.get(i),checks=[...m.issues,...(m.compatibility||[])];
      const pairedRequest=m.type==='response'&&!association?.ambiguous&&association?.requestIndices?.length?analysis.messages[association.requestIndices[0]]:null;
      const ownSession=sessionState(m),requestSessionState=pairedRequest?sessionState(pairedRequest):null;
      const sessionConsistent=ownSession.valid&&(!requestSessionState||requestSessionState.valid&&
        !(ownSession.present&&requestSessionState.present&&ownSession.id!==requestSessionState.id));
      if(!sessionConsistent)checks.push('Session声明不唯一或请求与响应不一致；不据此建立或释放媒体映射');
      else if(values(m,'session').length>1)checks.push('Session重复但标识相同；原始参数保留，未推断超时状态');
      if(m.type==='response'&&m.statusCode>=200&&m.statusCode<300&&sessionConsistent&&!association?.ambiguous&&!appliedSetups.has(association)&&association?.requestIndices?.[0]>=lastGapIndex&&association?.requestIndices?.some(n=>n<i&&analysis.messages[n].method==='SETUP')){
        // Apply a transaction once: a repeated old response must not resurrect a
        // channel after TEARDOWN or a subsequent SETUP. Other tracks are independent.
        // A response after missing control bytes cannot confirm a pre-gap request.
        appliedSetups.add(association);
        const request=analysis.messages[association.requestIndices[0]],requestSession=sessionId(request),session=sessionId(m)||requestSession,uri=request.uri;
        for(const [channel,binding] of channels)if(binding.uri===uri&&(!session||binding.session===session||binding.session===requestSession))channels.delete(channel);
        const transport=interleavedTransport(m);
        if(transport){
          // Reusing a channel invalidates that previous track's complete pair,
          // not an unrelated track and not merely one half of a stale binding.
          const conflicts=[channels.get(transport.rtp),channels.get(transport.rtcp)].filter(Boolean);
          for(const [channel,binding] of channels)if(conflicts.some(c=>c.uri===binding.uri&&c.session===binding.session))channels.delete(channel);
          if(/^RTP\/AVPF?\/TCP$/i.test(transport.profile)){
            channels.set(transport.rtp,{kind:'RTP',session,uri,generation:i,rtcpDeclared:transport.rtcp!==null});
            if(transport.rtcp!==null)channels.set(transport.rtcp,{kind:'RTCP',session,uri,generation:i});
          }
        }else if(values(m,'transport').some(v=>/interleaved/i.test(v)))checks.push('交织通道声明不明确，未建立本轨道RTP/RTCP映射；其他轨道保持');
        // UDP or an unsupported transport on this URI must not clear mappings
        // for another media URI. This track's old mapping was removed above.
      }
      if(m.type==='response'&&m.statusCode>=200&&m.statusCode<300&&sessionConsistent&&!association?.ambiguous&&!appliedTeardowns.has(association)&&association?.requestIndices?.some(n=>n<i&&analysis.messages[n].method==='TEARDOWN')){
        // Like SETUP, an observed transaction affects channel state once.
        // A duplicate old reply must not tear down a later SETUP epoch.
        appliedTeardowns.add(association);
        const request=analysis.messages[association.requestIndices[0]],session=sessionId(request);
        const matching=[...channels].filter(([,binding])=>!session||binding.session===session);
        const track=matching.some(([,binding])=>binding.uri===request.uri);
        for(const [channel,binding] of matching)if(track?binding.uri===request.uri:Boolean(session))channels.delete(channel);
      }
      if(values(m,'authorization').some(v=>/^Basic\s/i.test(v)))checks.push('本捕获中Basic凭据可直接解码；需结合捕获点及外层保护评估');
      operations.push({sequence:operations.length+1,name:m.method||`响应 ${m.statusCode}`,api:m.protocol,semantic:'RtspMessage',direction:m.direction,
        status:association?.status||'已解析',frameRange:m.frameIndices.join(', '),summary:m.method?(purpose[m.method]||'RTSP扩展方法请求'):`对请求的${m.statusCode<200?'临时':'最终'}响应`,
        parameters:[{name:'请求响应关联',value:association?.status||''},{name:'关联消息序号',value:association?.ambiguous?'不唯一':association?.indices.map(n=>`#${displayIndices.get(n)}`).join(', ')||''},{name:'起始行',value:m.startLine},...m.headers.map(h=>({name:headerLabels[h.name]||h.originalName,value:h.value})),...checks.map(value=>({name:'协议检查',value}))],
        outputs:m.bodyLength?[...scope.WorkspaceSipProtocol.sdpFields(m),{name:'正文长度',value:`${m.bodyLength} 字节`},{name:'正文原始字节（Hex）',value:hex(m.body)}]:[],keyData:[]});
    });
    // Media is summarized, retaining raw bytes in analysis.messages for on-demand use.
    for(const g of media.values())operations.push({sequence:operations.length+1,name:`交织数据 · 通道 ${g.channel}`,api:'RTSP interleaved',semantic:'RtspMedia',direction:g.direction,status:'已解析封装',frameRange:[...g.frames].join(', '),summary:`${g.count} 块 · ${g.bytes} 字节；仅按成功SETUP响应的明文通道解释RTP/RTCP，时间戳不直接当日历时间，报告统计不等于本抓包实测丢包`,parameters:[{name:'通道号',value:String(g.channel)},...(g.binding?[{name:'对应媒体URI',value:g.binding.uri},{name:'Session',value:g.binding.session||'响应未提供'},...(g.binding.rtcpDeclared===false?[{name:'单通道声明',value:'RTP通道已声明；RTCP未明确声明，不猜测其他通道'}]:[]),{name:'通道建立依据',value:`SETUP响应 · 帧 ${analysis.messages[g.binding.generation].frameIndices.join(', ')}`}]:[{name:'媒体解释范围',value:'未绑定到当前可确认的明文SETUP；保留交织封装，不猜测载荷'}]),{name:'数据块数',value:String(g.count)},{name:'数据长度',value:`${g.bytes} 字节`},...g.fields],outputs:[],keyData:[]});
    const reasons={'incomplete-header':'控制消息头不完整','incomplete-body':'正文未达到声明长度','incomplete-interleaved-header':'交织数据头不完整','incomplete-interleaved-data':'交织数据未达到声明长度','invalid-header-encoding':'消息头编码无法解析','invalid-header':'消息头格式无法解析','duplicate-content-length':'正文长度字段重复','invalid-content-length':'正文长度无效','not-rtsp':'后续字节不符合RTSP消息格式','unmapped-bytes':'缺少帧来源坐标'};
    const coverage=analysis.coverage||scope.WorkspaceSipProtocol.streamCoverage(analysis);
    for(const operation of scope.WorkspaceSipProtocol.coverageOperations(coverage,operations.length+1,analysis.protocol,'RtspCoverage',reasons))operations.push(operation);
    return {detected:true,protocol:analysis.protocol,payloadType:'RTSP控制信令与交织数据',operations,coverage,keyData:[],certificates:[]};
  }
  scope.WorkspaceRtspProtocol=Object.freeze({parse,correlate,analyzeReassembled,toTcpAnalysis,parseRtp,parseRtcp});
})(typeof window!=='undefined'?window:globalThis);
