((scope) => {
  "use strict";
  // RFC 3261 §§7.3–7.5. Input must be contiguous plaintext, not TLS records.
  const compact = {i:"call-id",m:"contact",e:"content-encoding",l:"content-length",c:"content-type",f:"from",s:"subject",k:"supported",t:"to",v:"via"};
  const token = "[A-Za-z0-9.!%*_+`'~-]+";
  const requestLine = new RegExp(`^(${token}) ([^\\s]+) SIP/2\\.0$`);
  const headerLine = new RegExp(`^(${token})[ \\t]*:[ \\t]*(.*)$`);
  const utf8 = new TextDecoder("utf-8", {fatal:true});
  const nameOf = name => compact[name.toLowerCase()] || name.toLowerCase();
  const trimLws = value => value.replace(/^[ \t]+|[ \t]+$/g,'');
  // Validate unfolded values too. Quoted-pair is permitted only inside the
  // quoted-string/comment constructs of these structured headers (RFC 3261
  // section 25.1); this is not a claim to validate every header's full grammar.
  const quotedHeaders = new Set(['from','to','contact','route','record-route','reply-to','warning','authorization','proxy-authorization','www-authenticate','proxy-authenticate','content-type','content-disposition','accept','accept-encoding','accept-language']);
  const commentHeaders = new Set(['via','server','user-agent','retry-after']);
  function headerControlsValid(header){
    let quote=false,depth=0;
    const value=header.value;
    for(let i=0;i<value.length;i++){
      const c=value[i],n=value.charCodeAt(i);
      if(c==='\\'&&(quote||depth)){
        const next=value.charCodeAt(++i);
        if(!(next<=127&&next!==10&&next!==13))return false;
        continue;
      }
      if(n===127||(n<32&&n!==9))return false;
      if(c==='"'&&!depth&&quotedHeaders.has(header.name))quote=!quote;
      if(!quote&&commentHeaders.has(header.name)){
        if(c==='(')depth++;
        else if(c===')'&&depth)depth--;
      }
    }
    return !quote&&!depth;
  }
  function parse(bytes, {transport="tcp"}={}) {
    if (!(bytes instanceof Uint8Array)) throw new TypeError("SIP input must be Uint8Array");
    if (!['tcp','udp'].includes(transport)) throw new TypeError("Unsupported SIP transport");
    const messages=[]; let offset=0, stopReason="complete";
    while(offset<bytes.length){
      if(transport==='tcp')while(bytes[offset]===10||bytes[offset]===13&&bytes[offset+1]===10)offset+=bytes[offset]===13?2:1;
      if(offset===bytes.length)break;
      let cursor=offset,bodyOffset=-1,headerEnd=offset,usedLf=false;
      while(cursor<bytes.length){
        let nl=cursor;while(nl<bytes.length&&bytes[nl]!==10)nl++;
        if(nl===bytes.length)break;
        const cr=nl>cursor&&bytes[nl-1]===13,contentEnd=cr?nl-1:nl;
        usedLf ||= !cr;
        if(contentEnd===cursor){bodyOffset=nl+1;break;}
        headerEnd=contentEnd;cursor=nl+1;
      }
      if(bodyOffset<0){stopReason="incomplete-header";break;}
      let lines;
      try{lines=utf8.decode(bytes.subarray(offset,headerEnd)).split(/\r?\n/);}
      catch{stopReason="invalid-header-encoding";break;}
      const startLine=lines.shift();
      const req=requestLine.exec(startLine), res=/^SIP\/2\.0 ([1-6][0-9]{2}) (.*)$/.exec(startLine);
      if(!req&&!res){stopReason="not-sip";break;}
      const headers=[];let invalid=false,headerStart=0,lineStart=offset;
      while(lineStart<bodyOffset&&bytes[lineStart]!==10)lineStart++;
      lineStart++;
      for(let i=0;i<lines.length;i++){
        const line=lines[i];let nl=lineStart;while(bytes[nl]!==10)nl++;
        const position={start:lineStart,end:nl-(bytes[nl-1]===13?1:0)};lineStart=nl+1;
        if(/^[ \t]/.test(line)){
          if(!headers.length){invalid=true;break;}
          const header=headers.at(-1);header.value+=' '+trimLws(line);header.raw=utf8.decode(bytes.subarray(headerStart,position.end));
        }else{
          const match=headerLine.exec(line);if(!match){invalid=true;break;}headerStart=position.start;
          headers.push({name:nameOf(match[1]),originalName:match[1],value:trimLws(match[2]),raw:line});
        }
      }
      if(invalid||headers.some(h=>!headerControlsValid(h))){stopReason="invalid-header";break;}
      const lengths=headers.filter(h=>h.name==='content-length'),compatibility=[];
      if(usedLf)compatibility.push('兼容SIP头部单LF换行；原始头部及正文没有重写');
      if(!lengths.length&&transport==='tcp'){stopReason="missing-content-length";break;}
      if(lengths.some(h=>!/^[0-9]+$/.test(h.value)||!Number.isSafeInteger(Number(h.value)))){stopReason="invalid-content-length";break;}
      const bodyLength=lengths.length?Number(lengths[0].value):bytes.length-bodyOffset;
      if(lengths.some(h=>Number(h.value)!==bodyLength)){stopReason="duplicate-content-length";break;}
      if(lengths.length>1)compatibility.push('Content-Length/l重复但数值相同；保留全部头字段，消息边界唯一');
      if(bodyLength>bytes.length-bodyOffset){stopReason="incomplete-body";break;}
      const messageEnd=bodyOffset+bodyLength;
      const message={protocol:"SIP/2.0",type:req?"request":"response",method:req?.[1]||null,uri:req?.[2]||null,
        statusCode:res?Number(res[1]):null,reason:res?.[2]??null,startLine,headers,offset,length:messageEnd-offset,
        bodyOffset,bodyLength,raw:bytes.slice(offset,messageEnd),body:bytes.slice(bodyOffset,messageEnd)};
      for(const name of ['call-id','cseq'])if(headerValues(message,name).length>1&&identityHeader(message,name)!==null)
        compatibility.push(`${name==='call-id'?'Call-ID/i':'CSeq'}重复但含义相同；保留原始字段，关联使用唯一值`);
      if(compatibility.length)message.compatibility=compatibility;
      messages.push(message);
      offset=messageEnd;
      if(transport==='udp'){if(offset<bytes.length)stopReason="datagram-trailing-bytes";break;}
    }
    return {messages,consumed:offset,trailingBytes:bytes.length-offset,stopReason};
  }
  function headerValues(message,name){return message.headers.filter(h=>h.name===nameOf(name)).map(h=>h.value);}
  // Only comparison keys are normalized. All original header occurrences,
  // raw message bytes and authentication inputs remain unchanged.
  function identityHeader(message,name){
    const values=headerValues(message,name);if(!values.length)return null;
    const canonical=value=>{
      if(nameOf(name)!=='cseq')return value;
      const match=/^([0-9]+)[ \t]+([^ \t]+)$/.exec(value);
      return match?match[1].replace(/^0+(?=\d)/,'')+' '+match[2]:value;
    };
    const first=canonical(values[0]);
    return values.every(value=>canonical(value)===first)?first:null;
  }
  const hasIdentity=m=>identityHeader(m,'call-id')!==null&&identityHeader(m,'cseq')!==null&&headerValues(m,'via').length>0;
  // Split header lists/parameters only outside quoted strings and comments.
  function splitHeader(value,separator){
    const parts=[];let part='',quote=false,depth=0,escaped=false;
    for(const char of value){
      if(escaped){if(!depth)part+=char;escaped=false;continue;}
      if(char==='\\'&&(quote||depth)){if(!depth)part+=char;escaped=true;continue;}
      if(char==='"'&&!depth){quote=!quote;part+=char;continue;}
      if(!quote&&char==='('){depth++;continue;}
      if(!quote&&char===')'){if(!depth)return null;depth--;continue;}
      if(depth)continue;
      if(char===separator&&!quote){parts.push(part.trim());part='';}else part+=char;
    }
    if(quote||depth||escaped)return null;
    parts.push(part.trim());return parts;
  }
  function transactionIdentity(m){
    if(!hasIdentity(m))return null;
    const cseq=/^([0-9]+)[ \t]+([^ \t]+)$/.exec(identityHeader(m,'cseq'));
    if(!cseq||!Number.isSafeInteger(Number(cseq[1]))||Number(cseq[1])>=2147483648||m.type==='request'&&cseq[2]!==m.method)return null;
    const top=splitHeader(headerValues(m,'via')[0],',')?.[0],parts=top&&splitHeader(top,';');
    if(!parts||!/^SIP\/2\.0\/[A-Za-z]+[ \t]+\S+$/.test(parts[0]))return null;
    const branches=parts.slice(1).filter(p=>/^branch[ \t]*=/i.test(p));
    if(branches.length!==1)return null;
    const branch=/^branch[ \t]*=[ \t]*(z9hG4bK[A-Za-z0-9.!%*_+`'~-]*)$/i.exec(branches[0]);
    if(!branch||!branch[1].startsWith('z9hG4bK'))return null;
    return {key:JSON.stringify([identityHeader(m,'call-id'),Number(cseq[1]),cseq[2],parts[0].split(/[ \t]+/)[1].toLowerCase(),branch[1]]),method:cseq[2]};
  }
  function correlate(messages){
    const groups=new Map(),unmatched=[];
    messages.forEach((m,index)=>{
      const identity=transactionIdentity(m);
      if(!identity){unmatched.push({indices:[index],status:'关联字段不足或不明确'});return;}
      if(!groups.has(identity.key))groups.set(identity.key,{method:identity.method,requests:[],responses:[]});
      groups.get(identity.key)[m.type==='request'?'requests':'responses'].push(index);
    });
    const equal=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
    const results=[];
    for(const g of groups.values()){
      const req=g.requests.map(i=>messages[i]),res=g.responses.map(i=>messages[i]);
      const ambiguous=req.some(m=>m.direction!==req[0].direction||!equal(m.raw,req[0].raw))||res.some(m=>req.length&&m.direction===req[0].direction);
      const codes=[...new Set(res.map(m=>m.statusCode))];
      const status=ambiguous?'同一事务标识对应的数据有冲突':g.method==='ACK'?'ACK确认消息（不等待响应）':!req.length?'抓包未见对应请求':!res.length?'抓包未见对应响应':codes.some(n=>n>=200)?`已关联最终响应：${codes.join(' / ')}`:`仅见临时响应：${codes.join(' / ')}`;
      results.push({indices:[...g.requests,...g.responses],requestIndices:g.requests,responseIndices:g.responses,method:g.method,status,ambiguous,requestRetransmissions:ambiguous?0:Math.max(0,req.length-1)});
    }
    return [...results,...unmatched];
  }
  // MIME is a byte envelope. Never replace the SIP/RTSP body or signature
  // input with the selected part. Offsets below refer to the current body.
  function mediaType(value){
    const parts=splitHeader(value,';');if(!parts?.length)return null;
    const name=parts.shift().trim().toLowerCase(),parameters=new Map();
    if(!/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(name))return null;
    for(const part of parts){
      const match=/^([^=\s]+)[ \t]*=[ \t]*(?:"((?:[^"\\]|\\.)*)"|([^\s;]+))$/.exec(part);
      if(!match)return null;
      const key=match[1].toLowerCase(),v=match[2]===undefined?match[3]:match[2].replace(/\\(.)/g,'$1');
      if(parameters.has(key)&&parameters.get(key)!==v)return null;
      parameters.set(key,v);
    }
    return {name,parameters};
  }
  function mimeParts(bytes,boundary,budget){
    if(!boundary||boundary.length>200||/[^\x20-\x7e]/.test(boundary)||bytes.length>16*1048576)throw Error('MIME边界缺失、冲突或超出读取预算');
    const marker=new TextEncoder().encode('--'+boundary),parts=[];let start=null,closed=false;
    for(let at=0;at<bytes.length;){
      const lineStart=at;while(at<bytes.length&&bytes[at]!==10)at++;
      let end=at;if(end>lineStart&&bytes[end-1]===13)end--;
      const next=at<bytes.length?at+1:at;
      if(end-lineStart>=marker.length&&marker.every((b,i)=>bytes[lineStart+i]===b)){
        let tail=lineStart+marker.length;
        const closing=bytes[tail]===45&&bytes[tail+1]===45;if(closing)tail+=2;
        while(tail<end&&(bytes[tail]===32||bytes[tail]===9))tail++;
        if(tail===end){
          if(start!==null){
            let partEnd=lineStart;if(partEnd>start&&bytes[partEnd-1]===10){partEnd--;if(partEnd>start&&bytes[partEnd-1]===13)partEnd--;}
            if(--budget.parts<0)throw Error('MIME分段超过128项，未选择部分内容冒充完整结果');
            parts.push({start,end:partEnd});
          }
          if(closing){closed=true;break;}start=next;
        }
      }
      at=next;
    }
    if(!closed)throw Error('MIME结束边界未完整捕获，未猜测分段');
    return parts.map(part=>{
      let at=part.start,bodyOffset=-1,headers=[];
      while(at<part.end){
        let nl=at;while(nl<part.end&&bytes[nl]!==10)nl++;
        let end=nl;if(end>at&&bytes[end-1]===13)end--;
        const next=nl<part.end?nl+1:nl;
        if(end===at){bodyOffset=next;break;}
        const line=utf8.decode(bytes.subarray(at,end));
        if(/^[ \t]/.test(line)){if(!headers.length)throw Error('MIME折行没有对应字段');headers.at(-1).value+=' '+trimLws(line);}
        else {const match=headerLine.exec(line);if(!match)throw Error('MIME字段无法唯一解释');headers.push({name:match[1].toLowerCase(),originalName:match[1],value:trimLws(match[2]),raw:line});}
        at=next;
      }
      if(bodyOffset<0)throw Error('MIME分段头不完整');
      return {headers,body:bytes.subarray(bodyOffset,part.end),bodyOffset,wireLength:part.end-bodyOffset};
    });
  }
  function multipartSdp(message,type,budget,depth){
    const error=value=>({media:[],issues:[value],lines:[]});
    if(depth>=4)return error('MIME嵌套超过4层，未猜测SDP位置');
    try{
      const candidates=[];
      for(const part of mimeParts(message.body,type.parameters.get('boundary'),budget)){
        const types=headerValues(part,'content-type');if(!types.length)continue;
        if(types.some(v=>v!==types[0]))throw Error('MIME分段类型声明冲突');
        const mt=mediaType(types[0]);if(!mt)throw Error('MIME分段类型无法解释');
        if(mt.name!=='application/sdp'&&!mt.name.startsWith('multipart/'))continue;
        const dispositions=headerValues(part,'content-disposition');
        if(dispositions.length&&dispositions.some(v=>v.split(';')[0].trim().toLowerCase()!=='session'))continue;
        const codings=headerValues(part,'content-transfer-encoding').map(v=>v.toLowerCase());
        if(codings.some(v=>v!==codings[0]))throw Error('MIME传输编码声明冲突');
        const encoding=codings[0]||'binary';
        if(encoding==='base64'){
          const raw=utf8.decode(part.body).replace(/\s/g,''),text=raw.replace(/=+$/,'');
          if(!/^[A-Za-z0-9+/_-]*$/.test(text)||text.length%4===1||!text)throw Error('MIME Base64正文不完整');
          part.body=Uint8Array.from(atob(text.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-text.length%4)%4)),c=>c.charCodeAt(0));
        }else if(!['binary','8bit','7bit','identity'].includes(encoding))throw Error('MIME传输编码尚未解码，未把编码内容当作SDP');
        const parsed=parseSdp(part,budget,depth+1);
        if(parsed)candidates.push({...parsed,mimeSource:{bodyOffset:part.bodyOffset,wireLength:part.wireLength,encoding,child:parsed.mimeSource||null}});
      }
      if(candidates.length!==1)return error(candidates.length?'MIME包含多个SDP候选，不能唯一确定本次媒体声明':'MIME中未找到唯一可读取的会话SDP');
      const result=candidates[0];result.compatibility=[...(result.compatibility||[]),'从MIME分段提取SDP；原始正文保留，未验证MIME签名或认证'];return result;
    }catch(e){return error(e.message);}
  }
  // RFC 8866 charset applies to human-readable fields, never the SDP grammar
  // as a whole. Split on captured ASCII line boundaries BEFORE decoding values.
  // Unknown encodings stay octets; one unreadable title must not erase ports.
  function sdpText(bytes){
    const records=[];let start=bytes[0]===239&&bytes[1]===187&&bytes[2]===191?3:0;
    for(let at=start;at<=bytes.length;at++)if(at===bytes.length||bytes[at]===10){
      let end=at;if(end>start&&bytes[end-1]===13)end--;
      if(end>start)records.push({start,end,bytes:bytes.subarray(start,end)});
      start=at+1;
    }
    const ascii=b=>b.every(v=>v<128)?String.fromCharCode(...b):null;
    const declarations=[];
    for(const r of records){
      if(r.bytes[0]===109&&r.bytes[1]===61)break;
      if(r.bytes.length<=256&&ascii(r.bytes.subarray(0,10))==='a=charset:')declarations.push(ascii(r.bytes.subarray(10))?.trim()||'');
    }
    const canonical=name=>{
      if(/^(?:iso-8859-1|iso8859-1|latin1|latin-1|l1|iso-ir-100)$/i.test(name))return 'iso-8859-1';
      try{return new TextDecoder(name,{fatal:true}).encoding;}catch{return 'unsupported:'+name.toLowerCase();}
    };
    const declared=declarations.map(canonical),encoding=declared.length?declared[0]:'utf-8';
    const conflict=declared.some(v=>v!==encoding),issues=[],textFields=[],lines=[];
    const latin1=b=>{let out='';for(let i=0;i<b.length;i+=4096)out+=String.fromCharCode(...b.subarray(i,i+4096));return out;};
    for(const r of records){
      const field=r.bytes[1]===61?String.fromCharCode(r.bytes[0]):'';
      const dependent=['s','i','e','p'].includes(field)||field==='a'&&ascii(r.bytes.subarray(2,9))==='keywds:';
      const selected=dependent?encoding:'utf-8',value=field?r.bytes.subarray(2):r.bytes;
      let text=null,reason=null;
      try{
        if(dependent&&conflict)throw Error('字符集声明冲突');
        text=selected==='iso-8859-1'?latin1(value):new TextDecoder(selected,{fatal:true,ignoreBOM:true}).decode(value);
        if(/[\x00\r\n]/.test(text))throw Error('字段含不允许的控制字节');
      }catch(error){reason=error.message;issues.push(`SDP ${field||'?'}字段在偏移${r.start}无法按${selected}解码；保留Hex字节，不影响其他可解释字段`);}
      const hex=()=>Array.from(value,b=>b.toString(16).padStart(2,'0')).join('');
      lines.push((field?field+'=':'')+(text===null?'[Hex '+hex()+']':text));
      if(dependent||text===null)textFields.push({field,offset:r.start,length:r.end-r.start,encoding:selected,text,...(text===null?{hex:hex(),reason}:{}),raw:r.bytes.slice()});
    }
    return {lines,issues,textFields,charset:{declarations,encoding,conflict}};
  }
  function parseSdp(message,budget={parts:128},depth=0){
    const types=headerValues(message,'content-type');
    if(types.length!==1)return null;
    // Direct SDP previously ignored parameters. Keep that accepted path even
    // when a vendor parameter is noncanonical; only MIME boundaries require
    // an unambiguous parsed parameter set.
    const direct=types[0].split(';')[0].trim().toLowerCase()==='application/sdp';
    const type=direct?{name:'application/sdp'}:mediaType(types[0]);
    if(!type||type.name!=='application/sdp'&&!type.name.startsWith('multipart/'))return null;
    const encodings=headerValues(message,'content-encoding');
    if(encodings.length&&encodings.some(v=>v.toLowerCase()!=='identity'))return {media:[],issues:['SDP正文已编码，尚未解码'],lines:[]};
    if(type.name.startsWith('multipart/'))return multipartSdp(message,type,budget,depth);
    const decoded=sdpText(message.body);
    const session={connections:[],attributes:[],issues:[]},media=[],issues=[...decoded.issues],compatibility=[],lines=decoded.lines;let current=session;
    const issue=(value,target=current)=>{issues.push(value);target.issues.push(value);};
    for(const line of lines){
      if(!/^[a-z]=/.test(line)){issue('存在无法识别的SDP字段行');continue;}
      const type=line[0],value=line.slice(2);
      if((type==='m'||type==='a'&&/^(?:rtpmap|rtcp):/.test(value))&&/\t| {2,}/.test(value))
        compatibility.push('兼容SDP媒体参数的水平空白分隔；原始行和正文未改写');
      if(type==='m'){
        const match=/^(\S+)[ \t]+([0-9]+)(?:\/([0-9]+))?[ \t]+(\S+)[ \t]+(.+)$/.exec(value);
        current={connections:[],attributes:[],issues:[],raw:line,invalid:!match};media.push(current);
        if(!match){issue('媒体描述行不完整');continue;}
        Object.assign(current,{kind:match[1],port:Number(match[2]),portCount:Number(match[3]||1),transport:match[4],formats:match[5].trim().split(/[ \t]+/)});
        if(!Number.isSafeInteger(current.port)||current.port>65535||!Number.isSafeInteger(current.portCount)||current.portCount<1){current.invalid=true;issue('媒体端口或数量无效');}
      }else if(type==='c')current.connections.push(value);
      else if(type==='a')current.attributes.push(value);
      else if(current===session&&['v','o','s','i','t'].includes(type)){
        if(!session[type])session[type]=[];session[type].push(value);
      }
    }
    if(session.v?.length!==1||session.v[0]!=='0')issue('SDP版本字段缺失或不支持',session);
    for(const key of ['o','s','t'])if(!session[key]?.length)issue(`SDP缺少${key}=字段`,session);
    const directions=a=>a.filter(v=>['sendrecv','recvonly','sendonly','inactive'].includes(v));
    const inherited=directions(session.attributes);
    if(session.attributes.some(v=>v==='rtcp'||v.startsWith('rtcp:')))issue('rtcp属性只能位于媒体级，不继承会话级声明',session);
    for(const m of media){
      m.effectiveConnections=m.connections.length?m.connections:session.connections;
      const rtcpOriginal=m.attributes.filter(v=>v==='rtcp'||v.startsWith('rtcp:'));
      const rtcpKey=v=>{
        const p=/^rtcp:([0-9]+)(?:[ \t]+(IN)[ \t]+(IP4|IP6)[ \t]+(\S+))?$/.exec(v);
        return p?JSON.stringify([p[1].replace(/^0+(?=\d)/,''),p[2]||'',p[3]||'',p[4]||'']):v;
      };
      const rtcpValues=[...new Map(rtcpOriginal.map(v=>[rtcpKey(v),v])).values()];
      if(rtcpOriginal.length>1&&rtcpValues.length===1)compatibility.push('rtcp重复但端口和地址相同；保留原始声明');
      const muxOriginal=m.attributes.filter(v=>v==='rtcp-mux'||v.startsWith('rtcp-mux:'));
      const muxValues=[...new Set(muxOriginal)];
      if(muxValues.length===1&&muxValues[0]==='rtcp-mux'&&muxOriginal.length>1)compatibility.push('rtcp-mux重复但含义相同；原始属性全部保留');
      m.rtcpMux=muxValues.length===1&&muxValues[0]==='rtcp-mux';
      m.rtcp={source:'未声明',port:null,connections:[],invalid:false};
      if(muxValues.length>1||muxValues.some(v=>v!=='rtcp-mux')){
        m.rtcp.invalid=true;issue('rtcp-mux属性重复或带有不允许的参数',m);
      }
      if(rtcpValues.length){
        const match=rtcpValues.length===1&&/^rtcp:([0-9]+)(?:[ \t]+(IN)[ \t]+(IP4|IP6)[ \t]+(\S+))?$/.exec(rtcpValues[0]);
        if(!match||!Number.isSafeInteger(Number(match[1]))||Number(match[1])>65535){
          m.rtcp.invalid=true;issue('RTCP端口声明重复或格式无效',m);
        }else Object.assign(m.rtcp,{source:'显式声明',port:Number(match[1]),connections:match[2]?[`${match[2]} ${match[3]} ${match[4]}`]:[...m.effectiveConnections]});
      }
      const own=directions(m.attributes),declared=own.length?own:inherited,ds=[...new Set(declared)];
      if(declared.length>1&&ds.length===1)compatibility.push('媒体方向属性重复但值相同；不误报为方向冲突');
      m.direction=ds.length>1?'冲突':ds[0]||'sendrecv';m.directionSource=own.length?'媒体声明':inherited.length?'会话继承':'默认';
      m.codecs=[];
      for(const value of m.attributes.filter(v=>v.startsWith('rtpmap:'))){
        const match=/^rtpmap:([0-9]+)[ \t]+([^ /]+)\/([0-9]+)(?:\/([0-9]+))?$/.exec(value);
        if(!match||Number(match[1])>127||!Number.isSafeInteger(Number(match[3]))||Number(match[3])<1){issue('rtpmap字段格式无效',m);continue;}
        const payloadType=String(Number(match[1]));
        m.codecs.push({payloadType,encoding:match[2],clockRate:Number(match[3]),channels:match[4]||'',raw:value,offered:m.formats?.some(f=>/^\d+$/.test(f)&&Number(f)===Number(payloadType))||false});
      }
      for(const c of m.codecs){
        const same=m.codecs.filter(other=>other.payloadType===c.payloadType);
        const channelKey=codec=>codec.channels?String(BigInt(codec.channels)):m.kind==='audio'?'1':'';
        c.conflicting=same.some(other=>other.encoding.toLowerCase()!==c.encoding.toLowerCase()||other.clockRate!==c.clockRate||channelKey(other)!==channelKey(c));
        if(c.conflicting)issue(`媒体 ${media.indexOf(m)+1} 的PT ${c.payloadType}编码声明冲突`,m);
      }
    }
    return {session,media,issues:[...new Set(issues)],sessionIssues:session.issues,lines,textFields:decoded.textFields,charset:decoded.charset,...(compatibility.length?{compatibility:[...new Set(compatibility)]}:{})};
  }
  function sdpFields(message){
    const sdp=parseSdp(message);if(!sdp)return [];
    const directionNames={sendrecv:'收发',sendonly:'仅发送',recvonly:'仅接收',inactive:'不收发'};
    const fields=[{name:'SDP说明',value:'本条信令声明的媒体参数，不代表媒体已传输或协商已完成'}];
    if(sdp.session){
      for(const [key,label] of [['o','会话来源（原始声明）'],['s','会话名称'],['i','会话说明'],['t','会话时间（SDP原值）']])
        for(const value of sdp.session[key]||[])fields.push({name:label,value});
      for(const value of sdp.session.attributes)fields.push({name:'会话级属性',value});
    }
    for(const [i,m] of sdp.media.entries()){
      if(m.invalid){fields.push({name:`媒体 ${i+1}`,value:m.raw});continue;}
      fields.push({name:`媒体 ${i+1} · 类型与传输`,value:`${m.kind} · ${m.transport}`},
        {name:'连接地址（声明）',value:m.effectiveConnections.join('；')||'未提供'},
        {name:'媒体端口（声明）',value:`${m.port}${m.portCount>1?` / ${m.portCount} 个端口`:''}`},
        {name:'媒体方向',value:`${directionNames[m.direction]||m.direction}（${m.directionSource}，相对于本报文发送者）`},
        {name:'格式编号',value:m.formats.join(', ')},
        ...(m.rtcp.source==='显式声明'?[{name:'RTCP地址与端口（声明）',value:`${m.rtcp.connections.join('；')||'未提供地址'} · ${m.rtcp.port}${m.rtcp.invalid?'（声明异常）':''}`}]:[]),
        ...(m.rtcpMux?[{name:'RTP/RTCP端口复用',value:'本条SDP声明支持共用媒体端口；须结合双方信令确认协商结果'}]:[]),
        ...m.codecs.map(c=>({name:`PT ${c.payloadType} 编码声明`,value:`${c.encoding} / ${c.clockRate} Hz${c.channels?` / ${c.channels} 声道`:''}${c.offered?'':'（未列于当前m=格式列表）'}${c.conflicting?'（同一PT存在冲突声明）':''}`})),
        ...m.attributes.filter(v=>!m.codecs.some(c=>c.raw===v)&&!['sendrecv','recvonly','sendonly','inactive'].includes(v)).map(value=>({name:'媒体扩展属性',value})));
    }
    if(sdp.compatibility?.length)fields.push({name:'SDP兼容读取',value:sdp.compatibility.join('；')});
    if(sdp.issues.length)fields.push({name:'SDP字段说明',value:sdp.issues.join('；')});
    return fields;
  }
  function videoSecurity(message){
    const cseq=identityHeader(message,'cseq');
    const registration=message.type==='request'?message.method==='REGISTER':cseq!==null&&/^\d+[ \t]+REGISTER$/.test(cseq);
    const results=[];
    for(const header of message.headers){
      if(registration?!['authorization','www-authenticate','securityinfo'].includes(header.name):header.name!=='note')continue;
      const match=(registration?/^(Capability|Unidirection|Bidirection)[ \t]+(.+)$/i:/^(Digest)[ \t]+(.+)$/i).exec(header.value);if(!match)continue;
      const scheme=match[1].toLowerCase();
      if(scheme==='capability'&&header.name!=='authorization')continue;
      const parts=splitHeader(match[2],','),parameters=[],issues=[],seen=new Set();
      if(!parts){results.push({header:header.originalName,scheme,parameters,issues:['认证参数引号不完整']});continue;}
      for(const part of parts){
        const parameter=/^([A-Za-z][A-Za-z0-9_-]*)[ \t]*=[ \t]*(?:"((?:[^"\\]|\\.)*)"|([^ \t",]+))$/.exec(part);
        if(!parameter){issues.push('认证参数格式不明确');continue;}
        const name=parameter[1].toLowerCase(),value=parameter[2]!==undefined?parameter[2].replace(/\\(.)/g,'$1'):parameter[3];
        if(seen.has(name))issues.push(`参数${name}重复`);seen.add(name);parameters.push({name,value});
      }
      results.push({header:header.originalName,scheme,parameters,issues});
    }
    return results;
  }
  function videoSecurityFields(message){
    const names={random1:'服务器随机数 R1',random2:'设备随机数 R2',serverid:'服务器标识',deviceid:'设备标识',sign1:'设备签名值',sign2:'服务器签名值',cryptkey:'接入方公钥加密的 VKEK',cryptkey1:'接入方公钥加密的 VKEK',cryptkey2:'接入方公钥加密的 VEMK及版本',keyversion:'密钥版本',nonce:'控制信令认证摘要（传送值）'};
    return videoSecurity(message).flatMap(item=>[
      {name:'视频安全扩展',value:`${item.header} · ${{capability:'能力上报',unidirection:'单向认证',bidirection:'双向认证',digest:'控制信令认证'}[item.scheme]}`},
      ...item.parameters.map(p=>({name:p.name==='algorithm'?(item.scheme==='capability'?'支持算法（能力声明）':'本报文选择的算法'):names[p.name]||p.name,value:p.value||'空值'})),
      ...(item.scheme==='digest'?[{name:'认证计算顺序',value:'METHOD + From + To + Call-ID + Date + VKEK + 消息体，摘要后作Base64编码（不是HMAC）'}]:[]),
      ...(item.issues.length?[{name:'扩展字段说明',value:item.issues.join('；')}]:[])
    ]);
  }
  function videoAlgorithmSelection(messages){
    const checks=[];
    const algorithms=item=>{
      if(!item||item.issues.length)return null;
      const value=item.parameters.filter(p=>p.name==='algorithm');if(value.length!==1)return null;
      const result=new Map();
      for(const part of value[0].value.split(';')){
        const match=/^(A|H|S|SI):(.+)$/.exec(part.trim());if(!match||result.has(match[1]))return null;
        result.set(match[1],match[2].split(',').map(s=>s.trim().toUpperCase()));
      }
      return ['A','H','S','SI'].every(k=>result.has(k))?result:null;
    };
    for(const t of correlate(messages)){
      if(t.ambiguous||!t.requestIndices?.length)continue;
      const ri=t.requestIndices[0],caps=videoSecurity(messages[ri]).filter(v=>v.scheme==='capability');
      const offered=caps.length===1?algorithms(caps[0]):null;if(!offered)continue;
      for(const si of t.responseIndices){
        if(messages[si].statusCode!==401)continue;
        const choices=videoSecurity(messages[si]).filter(v=>v.header.toLowerCase()==='www-authenticate'&&['unidirection','bidirection'].includes(v.scheme));
        const selected=choices.length===1?algorithms(choices[0]):null;if(!selected)continue;
        const outside=[];for(const [category,values] of selected)for(const value of values)if(!offered.get(category).includes(value))outside.push(`${category}:${value}`);
        checks.push({requestIndex:ri,responseIndex:si,outside,status:outside.length?`所选算法未在能力列表声明：${outside.join('；')}`:'所选算法均包含在设备能力列表中'});
      }
    }
    return checks;
  }
  // Bind captured exchanges, not arbitrary equal nonces from other sessions.
  // These are field-consistency checks, never signature/trust verdicts.
  function videoRegistrationChecks(messages){
    const singleton=(m,n)=>{if(['call-id','cseq'].includes(n))return identityHeader(m,n);const v=headerValues(m,n);return v.length===1?v[0]:null;};
    const auth=(m,name)=>{
      const items=videoSecurity(m).filter(v=>v.header.toLowerCase()===name&&['unidirection','bidirection'].includes(v.scheme));
      if(items.length!==1||items[0].issues.length)return null;
      return {scheme:items[0].scheme,p:Object.fromEntries(items[0].parameters.map(v=>[v.name,v.value]))};
    };
    const transactions=correlate(messages).filter(t=>!t.ambiguous&&t.method==='REGISTER'&&t.requestIndices?.length);
    const checks=[];
    const add=(sourceIndex,targetIndex,source,target,fields,label)=>{
      const names={random1:'服务器随机数 R1',random2:'设备随机数 R2'};
      for(const field of fields){
        if(!source.p[field]||!target.p[field])continue;
        checks.push({sourceIndex,targetIndex,field,verified:source.p[field]===target.p[field],
          label:`${label} · ${names[field]}`,sourceValue:source.p[field],targetValue:target.p[field],
          sourceFrames:[...(messages[sourceIndex].frameIndices||[])],targetFrames:[...(messages[targetIndex].frameIndices||[])]});
      }
    };
    for(const t of transactions){
      const ri=t.requestIndices[0],request=messages[ri],signed=auth(request,'authorization');
      if(!signed)continue;
      // Retry REGISTER has a new CSeq/branch. Require same captured endpoint
      // direction, scope, Call-ID, From and request target; ambiguous rounds
      // are not guessed. Retransmitted identical challenges are deduplicated.
      const candidates=[];
      for(const prior of transactions){
        const pi=prior.requestIndices[0],initial=messages[pi];
        if(pi>=ri||!request.direction||request.direction!==initial.direction||request.captureScope!==initial.captureScope||request.uri!==initial.uri)continue;
        if(!['call-id','from'].every(n=>singleton(request,n)&&singleton(request,n)===singleton(initial,n)))continue;
        if(Number(singleton(initial,'cseq')?.split(/\s/)[0])>=Number(singleton(request,'cseq')?.split(/\s/)[0]))continue;
        for(const ci of prior.responseIndices){
          const response=messages[ci],challenge=auth(response,'www-authenticate');
          if(ci>=ri||response.statusCode!==401||!challenge||response.captureScope!==request.captureScope)continue;
          if(!candidates.some(c=>messages[c.index].raw.length===response.raw.length&&messages[c.index].raw.every((b,i)=>b===response.raw[i])))candidates.push({index:ci,auth:challenge});
        }
      }
      if(candidates.length===1)add(candidates[0].index,ri,candidates[0].auth,signed,['random1'],'挑战与注册请求');
      for(const si of t.responseIndices){
        const response=messages[si],returned=auth(response,'securityinfo');
        if(si<=ri||response.statusCode<200||response.statusCode>=300||!returned||response.captureScope!==request.captureScope)continue;
        add(ri,si,signed,returned,['random1','random2'],'注册请求与响应');
      }
    }
    return checks;
  }
  function analyzeDatagrams(frames){
    const groups=new Map();
    for(const frame of frames){
      const p=frame.parsed;
      if(p?.layer4!=='UDP'||!(p.payload instanceof Uint8Array))continue;
      const result=parse(p.payload,{transport:'udp'}),m=result.messages[0];
      if(!m||!hasIdentity(m))continue;
      const from=`${p.srcIp}:${p.srcPort}`,to=`${p.dstIp}:${p.dstPort}`;
      // Captured signaling group, not a claim that a SIP dialog exists.
      const key=JSON.stringify([frame.sectionId??0,frame.interfaceId??0,[from,to].sort(),identityHeader(m,'call-id')]);
      if(!groups.has(key))groups.set(key,{firstFrame:frame,messages:[],trailingBytes:0});
      m.direction=`${from} → ${to}`;m.frameIndices=p.fragmentFrames?.length?[...p.fragmentFrames]:[frame.index];m.captureOrder=frame.index;
      m.captureScope=`${frame.sectionId??0}/${frame.interfaceId??0}`;
      if(result.trailingBytes)m.datagramCoverage={direction:m.direction,coordinate:'datagram',offset:result.consumed,
        byteLength:result.trailingBytes,reason:result.stopReason,frameIndices:[...m.frameIndices]};
      groups.get(key).messages.push(m);groups.get(key).trailingBytes+=result.trailingBytes;
    }
    return [...groups.values()].map(group=>({...group,coverage:streamCoverage(group)}));
  }
  function parseReassembled(stream,direction,frameParser=parse){
    const {bytes}=stream,ranges=stream.ranges||[];
    if(!(bytes instanceof Uint8Array))throw new TypeError("缺少重组字节");
    if(!ranges.length)return {messages:[],regions:[],unmappedBytes:bytes.length};
    let end=0;
    for(const r of ranges){
      if(!Number.isInteger(r.start)||!Number.isInteger(r.end)||r.start!==end||r.end<=r.start||r.end>bytes.length||!Number.isInteger(r.sequence)||!Number.isInteger(r.frameIndex))throw new TypeError("重组来源坐标无效");
      end=r.end;
    }
    if(end!==bytes.length)throw new TypeError("重组来源坐标未覆盖全部字节");
    const messages=[],regions=[],discontinuities=[];let start=0,cursor=0,regionFirst=0;
    for(let i=1;i<=ranges.length;i++){
      const prev=ranges[i-1],next=ranges[i];
      if(next&&((prev.sequence+prev.end-prev.start)>>>0)===(next.sequence>>>0))continue;
      const stop=prev.end,result=frameParser(bytes.subarray(start,stop));
      // Only visit this region's ranges. A full-array filter here makes a
      // capture with N discontinuities take quadratic time before rendering.
      const remainderFrames=new Set(),remainingOffset=start+result.consumed;
      if(result.trailingBytes)for(let j=regionFirst;j<i;j++)if(ranges[j].end>remainingOffset)remainderFrames.add(ranges[j].frameIndex);
      regions.push({start,end:stop,consumed:result.consumed,trailingBytes:result.trailingBytes,stopReason:result.stopReason,
        frameIndices:[...remainderFrames]});
      if(next){
        const expectedSequence=(prev.sequence+prev.end-prev.start)>>>0,actualSequence=next.sequence>>>0;
        const delta=(actualSequence-expectedSequence)>>>0;
        discontinuities.push({offset:stop,expectedSequence,actualSequence,sequenceSpan:delta<0x80000000?delta:null,
          frameIndices:[...new Set([prev.frameIndex,next.frameIndex])]});
      }
      for(const m of result.messages){
        m.offset+=start;m.bodyOffset+=start;m.direction=direction;m.regionStart=start;
        while(cursor<ranges.length&&ranges[cursor].end<=m.offset)cursor++;
        const frames=new Set();let order=0;
        for(let j=cursor;j<ranges.length&&ranges[j].start<m.offset+m.length;j++){frames.add(ranges[j].frameIndex);order=Math.max(order,ranges[j].frameIndex);}
        m.frameIndices=[...frames];m.captureOrder=order;messages.push(m);
      }
      start=stop;regionFirst=i;
    }
    return {messages,regions,discontinuities,unmappedBytes:0};
  }
  // Coverage describes captured bytes and sequence discontinuities separately.
  // A sequence span is not a measured network-loss count and is never filled
  // with invented bytes. The same helpers serve SIP, RTSP and OPC UA adapters.
  function streamCoverage(analysis){
    const coverage=[];
    for(const [parsed,direction] of [[analysis.client,'客户端 → 服务端'],[analysis.server,'服务端 → 客户端']]){
      for(const r of parsed?.regions||[])if(r.trailingBytes)coverage.push({direction,offset:r.start+r.consumed,byteLength:r.trailingBytes,reason:r.stopReason,frameIndices:r.frameIndices||[]});
      for(const gap of parsed?.discontinuities||[])coverage.push({...gap,direction,byteLength:0,reason:'sequence-discontinuity'});
      if(parsed?.unmappedBytes)coverage.push({direction,offset:0,byteLength:parsed.unmappedBytes,reason:'unmapped-bytes',frameIndices:[]});
    }
    for(const m of analysis.messages||[])if(m.datagramCoverage)coverage.push(m.datagramCoverage);
    return coverage;
  }
  function coverageOperations(coverage,firstSequence,protocol,semantic,reasons){
    return coverage.map((c,i)=>{
      const gap=c.reason==='sequence-discontinuity',label=gap?'TCP序列不连续':reasons[c.reason]||c.reason;
      return {sequence:firstSequence+i,name:gap?label:`未解析数据 · ${c.byteLength} 字节`,api:protocol,semantic,direction:c.direction,status:'部分解析',
        frameRange:c.frameIndices.join(', ')||'无来源坐标',summary:`${label}；已解析消息保留，不据此认定端点故障或网络丢包。`,
        parameters:[{name:'停止原因',value:label},...(gap?[
          {name:'预期TCP序列号',value:String(c.expectedSequence)},{name:'实际TCP序列号',value:String(c.actualSequence)},
          {name:'捕获序列跨度',value:c.sequenceSpan===null?'无法按正向缺口确定':`${c.sequenceSpan} 字节（非实测网络丢包）`}
        ]:[{name:'未解析长度',value:`${c.byteLength} 字节`}]),
          {name:c.coordinate==='datagram'?'UDP载荷内偏移（从0开始）':'方向内重组偏移（从0开始）',value:String(c.offset)}],outputs:[],keyData:[]};
    });
  }
  function analyzeReassembled(clientStream,serverStream){
    const client=parseReassembled(clientStream,"客户端 → 服务端"),server=parseReassembled(serverStream,"服务端 → 客户端");
    const messages=[...client.messages,...server.messages].sort((a,b)=>a.captureOrder-b.captureOrder||a.offset-b.offset);
    // Identity from an actual SIP start line and correlation headers, never port 5060.
    const recognized=messages.some(hasIdentity);
    return {recognized,client,server,messages,coverage:streamCoverage({client,server,messages})};
  }
  function parseVideoControl(message){
    const types=headerValues(message,'content-type');
    if(message.type!=='request'||message.method!=='MESSAGE'||types.length!==1||!/^application\/manscdp\+xml(?:\s*;|\s*$)/i.test(types[0])||typeof scope.DOMParser!=='function')return null;
    let text,doc;
    try{
      const charsets=[...types[0].matchAll(/;\s*charset\s*=\s*(?:"([^"]+)"|([^;\s]+))/gi)];
      if(charsets.length>1)return null;
      const declared=new TextDecoder('ascii').decode(message.body.subarray(0,180)).match(/^\s*<\?xml\s[^?]*encoding\s*=\s*['"]([^'"]+)['"]/i)?.[1];
      const charset=charsets[0]?.[1]||charsets[0]?.[2];
      const norm=x=>new TextDecoder(x,{fatal:true}).encoding;
      if(charset&&declared&&norm(charset)!==norm(declared))return null;
      text=new TextDecoder(charset||declared||'utf-8',{fatal:true}).decode(message.body);
      // No DTD/entity expansion or external resources are part of control data.
      if(/<!DOCTYPE|<!ENTITY/i.test(text))return null;
      doc=new scope.DOMParser().parseFromString(text,'application/xml');
    }catch{return null;}
    if(doc.querySelector('parsererror'))return null;
    const root=doc.documentElement;if(!['Control','Response'].includes(root.localName))return null;
    const read=name=>{
      const nodes=Array.from(root.children).filter(n=>n.localName===name);
      return nodes.length===1&&nodes[0].namespaceURI===root.namespaceURI&&!nodes[0].children.length?nodes[0].textContent.trim():null;
    };
    const command=read('CmdType');if(!['SignatureControl','EncryptionControl'].includes(command))return null;
    const sn=read('SN'),deviceId=read('DeviceID'),value=read(root.localName==='Control'?'ControlCmd':'Result');
    const valid=Boolean(sn&&/^[0-9]+$/.test(sn)&&/[1-9]/.test(sn)&&deviceId&&value&&(root.localName==='Response'||['Start','Stop'].includes(value)));
    return {type:root.localName,command,sn,deviceId,value,valid};
  }
  function attachVideoControls(rows){
    const entries=[];
    const uri=(m,name)=>{
      const values=headerValues(m,name);if(values.length!==1)return null;
      return /^[^<>,]*<(sips?:[^<>\s]+)>(?:\s*;[^<>,]*)?$/.exec(values[0])?.[1]||/^(sips?:[^\s;,<>]+)(?:;tag=[^\s;,]+)?$/.exec(values[0])?.[1]||null;
    };
    for(const row of rows){
      const detail=row.sipDetail||row.tcpDetail,messages=row.sipDetail?.messages||row.tcpDetail?.sip?.messages||[];
      messages.forEach((m,i)=>{
        const c=parseVideoControl(m),op=detail.operations.find(o=>o.semantic==='SipMessage'&&o.sequence===i+1);if(!c||!op)return;
        const label=c.command==='SignatureControl'?'视频签名':'视频加密';
        op.summary=`${label} · ${c.type==='Control'?'控制请求':'设备报告结果'}`;
        op.outputs.unshift({name:'视频控制',value:`${label} · ${c.type==='Control'?'请求':'设备报告结果'}`},
          {name:'目标设备',value:c.deviceId||'未提供'}, {name:'命令序号 SN',value:c.sn||'未提供'},
          {name:c.type==='Control'?'请求动作':'报告结果',value:c.type==='Control'?({Start:'启动',Stop:'停止'}[c.value]||c.value||'未提供'):(c.value||'未提供')});
        if(!c.valid)op.outputs.push({name:'控制字段',value:'必要字段缺失、重复或格式不正确；原始正文保留'});
        const ends=[row.sourceAddress,row.sourcePort,row.destinationAddress,row.destinationPort],from=uri(m,'from'),to=uri(m,'to');
        if(!c.valid||!from||!to||!m.direction||!m.captureScope||!Number.isInteger(m.captureOrder)||ends.some(v=>v===undefined||v===null||String(v)==='')||!row.sipDetail&&!row.sessionId)return;
        const context=JSON.stringify([m.captureScope,row.sipDetail?'UDP':row.sessionId,[JSON.stringify(ends.slice(0,2)),JSON.stringify(ends.slice(2))].sort(),c.command,c.sn.replace(/^0+/,''),c.deviceId]);
        entries.push({m,c,op,context,from,to});
      });
    }
    for(const response of entries.filter(e=>e.c.type==='Response')){
      const candidates=entries.filter(e=>e.c.type==='Control'&&e.context===response.context&&e.from===response.to&&e.to===response.from&&e.m.direction!==response.m.direction&&e.m.captureOrder<response.m.captureOrder);
      const unique=[];
      for(const e of candidates)if(!unique.some(p=>p.m.raw.length===e.m.raw.length&&p.m.raw.every((v,i)=>v===e.m.raw[i])))unique.push(e);
      if(unique.length===1)response.op.outputs.unshift({name:'对应控制请求',value:`帧 ${unique[0].m.frameIndices.join(', ')} · ${unique[0].c.value==='Start'?'启动':'停止'}；按设备、命令序号与通信双方关联。设备报告不等于媒体验证。`});
    }
    return rows;
  }
  function toTcpAnalysis(analysis){
    const purpose={REGISTER:"登记设备或用户的联系地址",INVITE:"发起会话并协商媒体",ACK:"确认INVITE最终响应",BYE:"结束已建立会话",CANCEL:"取消尚未完成的请求",OPTIONS:"查询对端能力",MESSAGE:"传递应用消息",INFO:"传递会话内信息",SUBSCRIBE:"订阅事件",NOTIFY:"通知订阅事件"};
    const associations=new Map();
    for(const t of correlate(analysis.messages))for(const i of t.indices)associations.set(i,t);
    const selections=new Map(videoAlgorithmSelection(analysis.messages).map(c=>[c.responseIndex,c.status]));
    const registration=videoRegistrationChecks(analysis.messages);
    const responseSummary=m=>{
      const cseq=identityHeader(m,'cseq');
      // RFC 3428 §3 and GB 35114 C.5.3/C.6.3: accepting a MESSAGE
      // does not establish a dialog or prove the control action completed.
      if(m.statusCode===200&&cseq!==null&&/^[0-9]+[ \t]+MESSAGE$/.test(cseq))return '对端已接收 MESSAGE；不代表控制命令已执行或媒体已启用保护';
      return `对请求的${m.statusCode<200?'临时':'最终'}响应：${m.reason}`;
    };
    const operations=analysis.messages.map((m,i)=>({
      sequence:i+1,name:m.type==='request'?m.method:`响应 ${m.statusCode}`,api:"SIP/2.0",semantic:"SipMessage",direction:m.direction,
      status:"已解析",frameRange:m.frameIndices.join(', '),summary:m.type==='request'?(purpose[m.method]||"SIP扩展方法请求"):responseSummary(m),
      parameters:[...(m.compatibility?.length?[{name:"兼容读取",value:m.compatibility.join("；")}]:[]),{name:"请求响应关联",value:associations.get(i)?.status||''},{name:"关联消息序号",value:associations.get(i)?.ambiguous?'对应关系不唯一':associations.get(i)?.indices.map(n=>`#${n+1}`).join(', ')||''},{name:"起始行",value:m.startLine},...videoSecurityFields(m),...(selections.has(i)?[{name:'算法选择一致性',value:selections.get(i)}]:[]),...m.headers.map(h=>({name:h.originalName,value:h.value})),{name:"正文长度",value:`${m.bodyLength} 字节`}],
      outputs:[...registration.filter(c=>c.targetIndex===i).map(c=>({name:c.label,value:`${c.verified?'一致':'不一致'}；来源消息 #${c.sourceIndex+1}${c.sourceFrames.length?`（帧 ${c.sourceFrames.join(', ')}）`:''} → #${c.targetIndex+1}；原值 ${c.sourceValue}；本报文 ${c.targetValue}（字段比对，不代表验签）`})),...(m.bodyLength?[...sdpFields(m),{name:"正文原始字节（Hex）",value:Array.from(m.body,v=>v.toString(16).padStart(2,'0')).join('')}]:[])],keyData:[]
    }));
    const coverage=analysis.coverage||streamCoverage(analysis);
    const reasons={'incomplete-header':'信令头不完整','incomplete-body':'正文未达到声明长度','invalid-header-encoding':'信令头不是有效UTF-8',
      'invalid-header':'信令头格式无效','not-sip':'后续字节不符合SIP消息格式','duplicate-content-length':'正文长度字段重复',
      'missing-content-length':'TCP信令缺少正文长度','invalid-content-length':'正文长度无效',
      'datagram-trailing-bytes':'UDP载荷超出信令声明长度，尾随字节未作为第二条消息解释','unmapped-bytes':'缺少帧来源坐标'};
    for(const operation of coverageOperations(coverage,operations.length+1,'SIP/2.0','SipCoverage',reasons))operations.push(operation);
    return {detected:true,protocol:'SIP/2.0',payloadType:'SIP信令',keyData:[],certificates:[],operations,coverage};
  }
  scope.WorkspaceSipProtocol={parse,headerValues,identityHeader,parseReassembled,streamCoverage,coverageOperations,analyzeReassembled,analyzeDatagrams,correlate,parseSdp,sdpFields,videoSecurity,videoAlgorithmSelection,videoRegistrationChecks,parseVideoControl,attachVideoControls,toTcpAnalysis};
})(typeof window!=="undefined"?window:globalThis);
