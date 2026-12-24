((scope)=>{
  'use strict';
  // SDP destination declarations are evidence of association, not negotiated
  // authentication or a guarantee that a media session has been established.
  const S=scope.WorkspaceSipProtocol;
  const address=value=>{
    if(/^\d+\.\d+\.\d+\.\d+$/.test(value))return value.split('.').every(v=>Number(v)<=255)?value.split('.').map(Number).join('.'):null;
    if(!/^[0-9a-f:.]+$/i.test(value)||!value.includes(':'))return null;
    try{return new URL(`http://[${value}]/`).hostname.slice(1,-1);}catch{return null;}
  };
  const connection=values=>{
    if(!values.length)return null;
    const parsed=values.map(value=>{
      const m=/^IN[ \t]+(IP4|IP6)[ \t]+(\S+)[ \t]*$/.exec(value);
      if(!m||((m[1]==='IP6')!==m[2].includes(':')))return null;
      return address(m[2]);
    });
    return parsed[0]&&parsed.every(ip=>ip===parsed[0])?parsed[0]:null;
  };
  const key=(scope,ip,port)=>JSON.stringify([scope,ip,port]);
  function datagram(frame){
    if(!frame.data)return frame.parsed;
    const bytes=frame.data;let offset=({0:4,108:4,1:14,101:0,228:0,229:0,113:16,276:20})[frame.linkType];
    if(offset===undefined||offset>=bytes.length||frame.originalLength>bytes.length)return null;
    const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),vlans=[];
    // Same link variants as capture indexing. AF and IP version must agree;
    // do not search arbitrary bytes for an IP-looking header.
    if(frame.linkType===0||frame.linkType===108){
      const families=[view.getUint32(0,false),...(frame.linkType===0?[view.getUint32(0,true)]:[])];
      const version=bytes[offset]>>>4;
      if(!families.some(f=>version===4?f===2:version===6&&[10,23,24,26,28,30].includes(f)))return null;
    }
    if(frame.linkType===228&&bytes[offset]>>>4!==4||frame.linkType===229&&bytes[offset]>>>4!==6)return null;
    const typeOffset=({1:12,113:14,276:0})[frame.linkType];
    if(typeOffset!==undefined){
      if(typeOffset+2>bytes.length)return null;
      let type=view.getUint16(typeOffset);
      while([0x8100,0x88a8,0x9100].includes(type)){if(vlans.length>=64)return null;if(offset+4>bytes.length)return null;vlans.push({type,id:view.getUint16(offset)&4095});type=view.getUint16(offset+2);offset+=4;}
      if(offset>=bytes.length||!((type===0x0800&&bytes[offset]>>>4===4)||(type===0x86dd&&bytes[offset]>>>4===6)))return null;
    }
    const version=bytes[offset]>>>4;let udp,end,srcIp,dstIp;
    if(version===4){
      if(offset+20>bytes.length)return null;
      const ihl=(bytes[offset]&15)*4,total=view.getUint16(offset+2),flags=view.getUint16(offset+6);
      if(ihl<20||total<ihl+8||offset+total>bytes.length||bytes[offset+9]!==17||(flags&0x3fff))return null;
      udp=offset+ihl;end=offset+total;
      const ip=at=>Array.from(bytes.subarray(at,at+4)).join('.');srcIp=ip(offset+12);dstIp=ip(offset+16);
    }else if(version===6){
      if(offset+40>bytes.length)return null;
      const length=view.getUint16(offset+4);if(!length)return null; // Jumbo Payload requires separate option handling.
      end=offset+40+length;if(end>bytes.length)return null;
      const ip=at=>address(Array.from({length:8},(_,i)=>view.getUint16(at+i*2).toString(16)).join(':'));
      srcIp=ip(offset+8);dstIp=ip(offset+24);udp=offset+40;let next=bytes[offset+6];
      while([0,43,44,51,60].includes(next)){
        if(udp+8>end)return null;
        const kind=next;next=bytes[udp];
        if(kind===44&&(view.getUint16(udp+2)&0xfff9))return null; // Non-atomic fragment: no prefix interpretation.
        if(kind===43&&bytes[udp+3]!==0)return null; // Routing destination is not yet the final receiver.
        const size=kind===44?8:kind===51?(bytes[udp+1]+2)*4:(bytes[udp+1]+1)*8;
        if(udp+size>end)return null;udp+=size;
      }
      if(next!==17||udp+8>end)return null;
    }else return null;
    const declaredLength=view.getUint16(udp+4);
    // RFC 2675 receiving rule: zero UDP length uses the bounded IPv6 payload
    // after extension headers. IPv4 and non-atomic fragments never use it.
    const length=declaredLength===0&&version===6?end-udp:declaredLength;
    if(length<8||udp+length>end)return null;
    return {layer4:'UDP',srcIp,dstIp,vlans,srcPort:view.getUint16(udp),dstPort:view.getUint16(udp+2),payload:bytes.subarray(udp+8,udp+length)};
  }
  function create(rows){
    const bindings=new Map(),streams=new Map();
    for(const row of rows){
      const detail=row.sipDetail||row.tcpDetail;
      const messages=detail?.messages||detail?.sip?.messages;
      if(!messages)continue;
      const active=new Map();
      for(const message of [...messages].sort((a,b)=>a.captureOrder-b.captureOrder)){
        const captureScope=message.captureScope;
        if(!captureScope||!Number.isSafeInteger(message.captureOrder))continue;
        const callId=S.identityHeader(message,'call-id');if(callId===null)continue;
        if(message.type==='request'&&message.method==='BYE'){
          for(const [k,list] of active)if(list[0]?.callId===callId){for(const b of list)b.end=Math.min(b.end,message.captureOrder);active.delete(k);}
          continue;
        }
        const sdp=S.parseSdp(message);if(!sdp?.session)continue;
        const direction=message.direction,owner=JSON.stringify([callId,direction,S.headerValues(message,'from'),S.headerValues(message,'to')]),previous=active.get(owner)||[];
        // Identical retransmissions do not establish a new lifetime.
        const fingerprint=JSON.stringify([S.identityHeader(message,'cseq'),sdp.lines]);
        if(previous.length&&previous[0].fingerprint===fingerprint)continue;
        for(const b of previous)b.end=Math.min(b.end,message.captureOrder);
        const current=[];active.set(owner,current);
        if((sdp.sessionIssues||sdp.issues).length)continue;
        for(const [mediaIndex,m] of sdp.media.entries()){
          if(m.invalid||!m.port||m.portCount!==1)continue;
          const ip=connection(m.effectiveConnections);if(!ip)continue;
          const plain=/^RTP\/AVPF?$/.test(m.transport),secure=/^(?:UDP\/TLS\/)?RTP\/SAVPF?$/.test(m.transport);
          if(!plain&&!secure)continue;
          const add=(target,port,kind)=>{
            if(!target||!Number.isInteger(port)||port<1||port>65535)return;
            const b={row,detail,message,m,mediaIndex,owner,callId,fingerprint,start:message.captureOrder,end:Infinity,kind,plain:plain&&!m.rtcp.invalid&&!m.issues?.length,ip:target,port};
            const k=key(captureScope,target,port);if(!bindings.has(k))bindings.set(k,[]);bindings.get(k).push(b);current.push(b);
          };
          add(ip,m.port,m.rtcpMux?'mux':'rtp');
          // A mux offer may also carry an explicit non-mux fallback endpoint.
          if(m.rtcp.source==='显式声明'&&!m.rtcp.invalid)add(connection(m.rtcp.connections),m.rtcp.port,'rtcp');
          else if(!m.rtcpMux&&m.port%2===0)add(ip,m.port+1,'rtcp');
        }
      }
    }
    function consume(frames){
      for(const frame of frames){
        const p=datagram(frame);if(p?.layer4!=='UDP'||!(p.payload instanceof Uint8Array)||p.fragmented||p.truncated)continue;
        const ip=address(p.dstIp||''),captureScope=`${frame.sectionId??0}/${frame.interfaceId??0}`;
        const matches=(bindings.get(key(captureScope,ip,p.dstPort))||[]).filter(b=>frame.index>b.start&&frame.index<b.end);
        // Multiple dialog/media owners, encryption declarations and malformed
        // declarations must not silently resolve to a convenient plaintext owner.
        if(!matches.length||matches.some(b=>!b.plain))continue;
        const owners=new Set(matches.map(b=>JSON.stringify([rows.indexOf(b.row),b.mediaIndex,b.owner])));
        if(owners.size!==1)continue;
        if(new Set(matches.map(b=>b.kind)).size>1&&!matches.some(b=>b.kind==='mux'))continue;
        const b=matches[0];let kind=b.kind;
        if(kind==='mux'){
          if(b.m.formats.some(f=>/^\d+$/.test(f)&&Number(f)>=64&&Number(f)<=95))continue;
          kind=p.payload[1]>=192&&p.payload[1]<=223?'rtcp':'rtp';
        }
        if(kind==='rtp'&&['sendonly','inactive','冲突'].includes(b.m.direction))continue;
        if(kind==='rtcp'&&(p.payload[1]<200||p.payload[1]>207))continue;
        let parsed;try{parsed=kind==='rtp'?scope.WorkspaceRtspProtocol.parseRtp(p.payload):scope.WorkspaceRtspProtocol.parseRtcp(p.payload,{retainPrefix:true});}catch{continue;}
        if(kind==='rtp'&&!b.m.formats.some(f=>/^\d+$/.test(f)&&Number(f)===parsed.payloadType))continue;
        const streamKey=JSON.stringify([rows.indexOf(b.row),b.start,b.mediaIndex,captureScope,p.vlans||[],p.srcIp,p.srcPort,p.dstIp,p.dstPort,kind,kind==='rtp'?parsed.ssrc:null,kind==='rtp'?parsed.payloadType:null]);
        const endpoint=(ip,port)=>`${ip.includes(':')?`[${ip}]`:ip}:${port}`;
        if(!streams.has(streamKey))streams.set(streamKey,{b,kind,from:endpoint(p.srcIp,p.srcPort),to:endpoint(p.dstIp,p.dstPort),vlans:p.vlans||[],packets:[]});
        const packet=kind==='rtp'?{frame:frame.index,sequence:parsed.sequence,timestamp:parsed.timestamp,ssrc:parsed.ssrc,payloadType:parsed.payloadType,marker:parsed.marker,payloadBytes:parsed.payload.length}: {frame:frame.index,reports:parsed,coverage:parsed.coverage?{...parsed.coverage,frame:frame.index}:null};
        streams.get(streamKey).packets.push(packet);
      }
    }
    function finish(){
      for(const stream of streams.values()){
        const {b,kind,packets}=stream;packets.sort((a,b)=>a.frame-b.frame);
        const outputs=packets.map(p=>({name:`帧 ${p.frame}`,value:kind==='rtp'?`SSRC ${p.ssrc} · PT ${p.payloadType} · 序号 ${p.sequence} · 时间戳 ${p.timestamp} · M ${p.marker} · 载荷 ${p.payloadBytes} 字节`:p.reports.map(r=>`${r.name||`类型 ${r.type}`} · ${r.length} 字节${r.ssrc!==undefined?` · SSRC ${r.ssrc}`:''}${r.mediaSsrc!==undefined?` · 媒体SSRC ${r.mediaSsrc}`:''}${r.reports.map(v=>` · 报告源 ${v.ssrc} 累计丢包 ${v.cumulativeLost} 抖动 ${v.jitter}`).join('')}`).join('；')}));
        const coverage=packets.filter(p=>p.coverage).map(p=>({frame:p.frame,offset:p.coverage.offset,byteLength:p.coverage.byteLength,reason:p.coverage.reason,raw:p.coverage.raw.slice()}));
        for(const c of coverage)outputs.push({name:`帧 ${c.frame} · RTCP未解析尾部`,value:`UDP载荷偏移 ${c.offset}，${c.byteLength} 字节；${c.reason}；Hex ${Array.from(c.raw,b=>b.toString(16).padStart(2,'0')).join('')}`});
        const operations=b.detail.operations;
        const vlanFields=stream.vlans.length?[{name:'媒体VLAN（外层到内层）',value:stream.vlans.map(v=>`0x${v.type.toString(16)} / VID ${v.id}`).join(' → ')}]:[];
        operations.push({sequence:operations.length+1,name:`${kind.toUpperCase()} / UDP · ${packets.length} 帧`,semantic:'SipMedia',status:coverage.length?'部分解析':'已解析',coverage,direction:`${stream.from} → ${stream.to}`,frameRange:packets.length===1?String(packets[0].frame):`${packets[0].frame}–${packets.at(-1).frame}（具体帧见详情）`,summary:'与本会话SDP声明的接收地址、端口及捕获接口对应；不代表双方已完成协商或媒体已认证。',parameters:[{name:'SDP来源帧',value:b.message.frameIndices.join(', ')},{name:'媒体声明',value:b.m.raw},...vlanFields,{name:'关联方式',value:'目标地址/端口匹配，声明后且未被同方向新SDP或BYE替换'}],outputs});
      }
      return streams.size;
    }
    return {consume,finish,hasBindings:bindings.size>0};
  }
  scope.WorkspaceSipMedia=Object.freeze({create});
})(typeof window!=='undefined'?window:globalThis);
