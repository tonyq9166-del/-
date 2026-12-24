((scope) => {
  "use strict";
  // Application Protocol V1.1b3 §§4,6; TCP Implementation Guide V1.0b §3.1.3.
  // Input is a contiguous, already reassembled plaintext stream, never TLS ciphertext.
  const names = {1:"读线圈",2:"读离散输入",3:"读保持寄存器",4:"读输入寄存器",5:"写单个线圈",6:"写单个寄存器",15:"写多个线圈",16:"写多个寄存器",22:"掩码写寄存器",23:"读写多个寄存器",24:"读取FIFO队列"};
  const u16 = (b,p) => b[p]*256+b[p+1];
  function decodePdu(pdu, direction) {
    const code=pdu[0], fn=code&127, errors=[];
    const value={functionCode:code,functionName:names[fn]||`功能码 ${fn}`,supported:!!names[fn],errors,warnings:[]};
    if(code&128){
      if(direction!=="response"||pdu.length!==2)errors.push("异常响应结构不正确");
      value.exceptionCode=pdu[1]; return value;
    }
    if(!value.supported)return value;
    if(fn===22){
      if(pdu.length!==7){errors.push("掩码写报文应为7字节PDU");return value;}
      value.address=u16(pdu,1);value.andMask=u16(pdu,3);value.orMask=u16(pdu,5);return value;
    }
    if(fn===24){
      if(direction==="request"){
        if(pdu.length!==3)errors.push("FIFO请求应包含2字节地址");
        else value.address=u16(pdu,1);
      }else{
        if(pdu.length<5){errors.push("FIFO响应头不完整");return value;}
        value.byteCount=u16(pdu,1);value.fifoCount=u16(pdu,3);
        if(value.fifoCount>31||value.byteCount!==2+value.fifoCount*2||pdu.length!==3+value.byteCount)errors.push("FIFO数量或响应长度不正确");
        value.registers=Array.from({length:Math.floor((pdu.length-5)/2)},(_,i)=>u16(pdu,5+2*i));
      }
      return value;
    }
    if(fn===23&&direction==="request"){
      if(pdu.length<10){errors.push("读写组合请求头不完整");return value;}
      value.address=u16(pdu,1);value.quantity=u16(pdu,3);value.writeAddress=u16(pdu,5);value.writeQuantity=u16(pdu,7);value.byteCount=pdu[9];
      if(value.quantity<1||value.quantity>125||value.writeQuantity<1||value.writeQuantity>121)errors.push("读写数量超出功能允许范围");
      if(value.address+value.quantity>65536||value.writeAddress+value.writeQuantity>65536)errors.push("读写地址范围溢出");
      if(value.byteCount!==value.writeQuantity*2||pdu.length!==10+value.byteCount)errors.push("组合写入字节数不正确");
      value.registers=Array.from({length:Math.floor((pdu.length-10)/2)},(_,i)=>u16(pdu,10+2*i));return value;
    }
    if(fn===15||fn===16){
      if(pdu.length<5){errors.push("缺少写入地址或数量");return value;}
      value.address=u16(pdu,1);value.quantity=u16(pdu,3);
      if(value.quantity<1||value.quantity>(fn===15?1968:123))errors.push("写入数量超出功能允许范围");
      if(value.address+value.quantity>65536)errors.push("写入地址范围溢出");
      if(direction==="response"){
        if(pdu.length!==5)errors.push("批量写入响应长度不正确");
      }else{
        value.byteCount=pdu[5];value.data=Array.from(pdu.subarray(6));
        const expected=fn===15?Math.ceil(value.quantity/8):value.quantity*2;
        if(pdu.length<7||value.byteCount!==expected||pdu.length!==6+value.byteCount)errors.push("写入字节数与数量或报文长度不一致");
        if(fn===16)value.registers=Array.from({length:Math.floor(value.data.length/2)},(_,i)=>u16(value.data,i*2));
        else {
          value.coils=Array.from({length:Math.min(value.quantity,value.data.length*8)},(_,i)=>!!(value.data[i>>3]&(1<<(i%8))));
          if(!errors.length&&value.quantity%8&&(value.data.at(-1)&(255<<(value.quantity%8))))
            value.warnings.push("写线圈末字节的未使用高位非零；原始字节未修改");
        }
      }
      return value;
    }
    if((fn<=4||fn===23)&&direction==="response"){
      value.byteCount=pdu[1];
      if(pdu.length<3||pdu.length!==2+value.byteCount||value.byteCount>250||(fn>=3&&value.byteCount%2))errors.push("响应数据长度不正确");
      value.data=Array.from(pdu.subarray(2));
      if(fn>=3&&value.byteCount%2===0)value.registers=Array.from({length:Math.floor((pdu.length-2)/2)},(_,i)=>u16(pdu,2+2*i));
    }else{
      if(pdu.length!==5){errors.push("功能数据应为4字节");return value;}
      value.address=u16(pdu,1);
      if(fn<=4){
        value.quantity=u16(pdu,3);
        if(value.quantity<1||value.quantity>(fn<=2?2000:125))errors.push("读取数量超出功能允许范围");
        if(value.address+value.quantity>65536)errors.push("读取地址范围溢出");
      }else{
        value.value=u16(pdu,3);
        if(fn===5&&![0,0xff00].includes(value.value))errors.push("线圈值须为0000或FF00");
      }
    }
    return value;
  }
  function parseStream(bytes,direction){
    if(!(bytes instanceof Uint8Array)||!["request","response"].includes(direction))throw new TypeError("需要连续字节流及明确的请求/响应方向");
    const messages=[];let offset=0;
    while(offset<bytes.length){
      if(bytes.length-offset<7)return {messages,consumed:offset,trailingBytes:bytes.length-offset,stopReason:"incomplete-header"};
      const protocolId=u16(bytes,offset+2),length=u16(bytes,offset+4);
      if(protocolId!==0||length<2||length>254)return {messages,consumed:offset,trailingBytes:bytes.length-offset,stopReason:"invalid-header"};
      if(bytes.length-offset<6+length)return {messages,consumed:offset,trailingBytes:bytes.length-offset,stopReason:"incomplete-message"};
      const pdu=bytes.slice(offset+7,offset+6+length);
      messages.push({offset,length:6+length,transactionId:u16(bytes,offset),unitId:bytes[offset+6],direction,...decodePdu(pdu,direction),rawPdu:Array.from(pdu)});
      offset+=6+length;
    }
    return {messages,consumed:offset,trailingBytes:0,stopReason:"complete"};
  }
  // Caller orders events by actual capture positions within ONE TCP connection.
  // Do not infer request failure from capture absence; duplicate outstanding IDs
  // are ambiguous and must not be paired using an arbitrary first/last choice.
  function pairTransactions(events){
    const pending=new Map(),markedPending=new WeakMap(),transactions=[];
    for(const message of events){
      const key=`${message.transactionId}:${message.unitId}`;
      if(message.direction==="request"){
        const entry={request:message,response:null,state:"response-not-observed",issues:[],warnings:[]};
        const list=pending.get(key)||[];list.push(entry);pending.set(key,list);transactions.push(entry);
      }else{
        const list=pending.get(key)||[];
        if(list.length!==1){
          // A response WAS observed. Do not label its candidate requests as
          // merely unanswered, or choose a request by arbitrary array order.
          // Visit each pending request once, even with many duplicate replies.
          for(let i=markedPending.get(list)||0;i<list.length;i++){
            const entry=list[i];entry.state='ambiguous';
            entry.issues.push('已观察到响应，但多个未完成请求共用事务号与单元号，不能唯一对应');
          }
          if(list.length)markedPending.set(list,list.length);
          transactions.push({request:null,response:message,state:list.length?"ambiguous":"request-not-observed",issues:list.length?["多个未完成请求使用相同事务号与单元号"]:[]});continue;
        }
        const entry=list[0];pending.delete(key);entry.response=message;entry.state="paired";
        if((message.functionCode&127)!==entry.request.functionCode)entry.issues.push("响应功能码与请求不一致");
        else if(!(message.functionCode&128)){
          const q=entry.request;
          if((q.functionCode<=4||q.functionCode===23)&&message.byteCount!== (q.functionCode<=2?Math.ceil(q.quantity/8):q.quantity*2))entry.issues.push("响应字节数与请求数量不一致");
          // Padding is a conformance observation, not a framing/identity failure.
          // Quantity is only meaningful after a unique, structurally valid pair.
          if([1,2].includes(q.functionCode)&&!q.errors.length&&!message.errors.length&&message.byteCount===Math.ceil(q.quantity/8)){
            entry.bitValues=Array.from({length:q.quantity},(_,i)=>({address:q.address+i,value:(message.data[i>>3]>>(i%8))&1}));
            if(q.quantity%8&&(message.data.at(-1)&(255<<(q.quantity%8))))
              entry.warnings.push("响应末字节的未使用高位非零；原始字节未修改");
          }
          if([5,6,22].includes(q.functionCode)&&JSON.stringify(q.rawPdu)!==JSON.stringify(message.rawPdu))entry.issues.push("写入响应未正确回显请求");
          if([15,16].includes(q.functionCode)&&(q.address!==message.address||q.quantity!==message.quantity))entry.issues.push("批量写入响应地址或数量与请求不一致");
        }
      }
    }
    return transactions;
  }
  function parseReassembled(stream,direction){
    const bytes=stream.bytes,ranges=stream.ranges||[];
    if(!(bytes instanceof Uint8Array))throw new TypeError("缺少重组字节");
    if(!ranges.length)return {messages:[],regions:[],unmappedBytes:bytes.length};
    let end=0;
    for(const r of ranges){
      if(!Number.isInteger(r.start)||!Number.isInteger(r.end)||r.start!==end||r.end<=r.start||r.end>bytes.length||!Number.isInteger(r.sequence)||!Number.isInteger(r.frameIndex))throw new TypeError("重组来源坐标无效");
      end=r.end;
    }
    if(end!==bytes.length)throw new TypeError("重组来源坐标未覆盖全部字节");
    const regions=[],messages=[],discontinuities=[];let start=0,sourceCursor=0,regionFirst=0;
    for(let i=1;i<=ranges.length;i++){
      const previous=ranges[i-1],next=ranges[i];
      // Sequence arithmetic is modulo 2^32. A capture hole starts a new region;
      // never synthesize an ADU using payloads on opposite sides of that hole.
      if(next&&((previous.sequence+previous.end-previous.start)>>>0)===(next.sequence>>>0))continue;
      const stop=previous.end,parsed=parseStream(bytes.subarray(start,stop),direction);
      const remainderFrames=new Set(),remainingOffset=start+parsed.consumed;
      if(parsed.trailingBytes)for(let j=regionFirst;j<i;j++)if(ranges[j].end>remainingOffset)remainderFrames.add(ranges[j].frameIndex);
      regions.push({start,end:stop,consumed:parsed.consumed,trailingBytes:parsed.trailingBytes,stopReason:parsed.stopReason,
        frameIndices:[...remainderFrames]});
      if(next){
        const expectedSequence=(previous.sequence+previous.end-previous.start)>>>0,actualSequence=next.sequence>>>0;
        const delta=(actualSequence-expectedSequence)>>>0;
        discontinuities.push({offset:stop,expectedSequence,actualSequence,sequenceSpan:delta<0x80000000?delta:null,
          frameIndices:[...new Set([previous.frameIndex,next.frameIndex])]});
      }
      for(const message of parsed.messages){
        message.offset+=start;
        while(sourceCursor<ranges.length&&ranges[sourceCursor].end<=message.offset)sourceCursor++;
        const touched=[];
        for(let j=sourceCursor;j<ranges.length&&ranges[j].start<message.offset+message.length;j++)touched.push(ranges[j]);
        message.frameIndices=[...new Set(touched.map(r=>r.frameIndex))];
        message.captureOrder=Math.max(...message.frameIndices);
        messages.push(message);
      }
      start=stop;regionFirst=i;
    }
    return {messages,regions,discontinuities,unmappedBytes:0};
  }
  function analyzeReassembled(clientStream,serverStream){
    const client=parseReassembled(clientStream,"request"),server=parseReassembled(serverStream,"response");
    const events=[...client.messages,...server.messages].sort((a,b)=>a.captureOrder-b.captureOrder||a.offset-b.offset);
    const transactions=pairTransactions(events);
    // Conservative automatic identity: a syntactically valid supported request
    // and corresponding response, not a port or a plausible MBAP prefix alone.
    const recognized=transactions.some(t=>t.state==="paired"&&t.request.supported&&t.response.supported&&!t.request.errors.length&&!t.response.errors.length&&!t.issues.length);
    return {recognized,protocol:recognized?"Modbus/TCP":"",client,server,transactions};
  }
  function toTcpAnalysis(analysis){
    const fields=m=>m?[
      {name:"事务号",value:String(m.transactionId)},{name:"单元号",value:String(m.unitId)},
      ...["address","quantity","writeAddress","writeQuantity","andMask","orMask","fifoCount","value","byteCount","exceptionCode"].filter(k=>m[k]!==undefined).map(k=>({name:({address:"起始地址（从0计）",quantity:"数量",writeAddress:"写入地址（从0计）",writeQuantity:"写入数量",andMask:"AND掩码",orMask:"OR掩码",fifoCount:"FIFO数据数量",value:"写入值",byteCount:"数据字节数",exceptionCode:"异常码"})[k],value:String(m[k])})),
      ...(m.registers?[{name:m.functionCode===23?(m.direction==="request"?"写入寄存器值（先写后读）":"读取寄存器值"):"寄存器值",value:m.registers.join(", ")}]:[]),
      ...(m.coils?[{name:"线圈值",value:m.coils.map(v=>v?1:0).join(", ")}]:[]),
      {name:"原始PDU（Hex）",value:m.rawPdu.map(b=>b.toString(16).padStart(2,"0")).join("")}
    ]:[];
    const operations=analysis.transactions.map((t,i)=>{
      const message=t.request||t.response,issues=[...t.issues,...(t.warnings||[]),...(t.request?.errors||[]),...(t.response?.errors||[]),...(t.request?.warnings||[]),...(t.response?.warnings||[])];
      const status=issues.length?issues.join("；"):t.response?.exceptionCode!==undefined?`设备异常响应：${t.response.exceptionCode}`:({paired:"已匹配响应","response-not-observed":"抓包未见响应","request-not-observed":"抓包未见请求",ambiguous:"事务对应不唯一"})[t.state];
      return {sequence:i+1,name:message.functionName,api:"Modbus/TCP",semantic:"ModbusTransaction",opcode:message.functionCode,
        direction:t.request?"客户端 → 服务端":"服务端 → 客户端",status,
        frameRange:[...new Set([...(t.request?.frameIndices||[]),...(t.response?.frameIndices||[])])].join(", "),
        summary:`事务 ${message.transactionId} · 单元 ${message.unitId} · ${status}`,
        parameters:fields(t.request),outputs:[...fields(t.response),...(t.bitValues?[{name:t.request.functionCode===1?"读取线圈（地址=值）":"离散输入（地址=值）",value:t.bitValues.map(b=>`${b.address}=${b.value}`).join(", ")}]:[]),{name:"事务结果",value:status}],keyData:[]};
    });
    const reasons={"incomplete-header":"报文头不完整","incomplete-message":"报文未达到声明长度","invalid-header":"后续报文头无法解释","unmapped-bytes":"缺少帧来源坐标"};
    const coverage=[];
    for(const [parsed,direction] of [[analysis.client,"客户端 → 服务端"],[analysis.server,"服务端 → 客户端"]]){
      for(const r of parsed?.regions||[])if(r.trailingBytes)coverage.push({direction,offset:r.start+r.consumed,byteLength:r.trailingBytes,reason:r.stopReason,frameIndices:r.frameIndices||[]});
      for(const gap of parsed?.discontinuities||[])coverage.push({...gap,direction,byteLength:0,reason:'sequence-discontinuity'});
      if(parsed?.unmappedBytes)coverage.push({direction,offset:0,byteLength:parsed.unmappedBytes,reason:"unmapped-bytes",frameIndices:[]});
    }
    for(const c of coverage){
      const gap=c.reason==='sequence-discontinuity',label=gap?'TCP序列不连续':reasons[c.reason]||c.reason;
      operations.push({sequence:operations.length+1,name:gap?label:`未解析数据 · ${c.byteLength} 字节`,api:"Modbus/TCP",semantic:"ModbusCoverage",direction:c.direction,status:"部分解析",
        frameRange:c.frameIndices.join(", ")||"无来源坐标",summary:`${label}；已解析消息保留，不据此认定端点故障或网络丢包。`,
        parameters:[{name:"停止原因",value:label},...(gap?[
          {name:'预期TCP序列号',value:String(c.expectedSequence)},{name:'实际TCP序列号',value:String(c.actualSequence)},
          {name:'捕获序列跨度',value:c.sequenceSpan===null?'无法按正向缺口确定':`${c.sequenceSpan} 字节（非实测网络丢包）`}
        ]:[{name:"未解析长度",value:`${c.byteLength} 字节`}]),{name:"方向内重组偏移（从0开始）",value:String(c.offset)}],outputs:[],keyData:[]});
    }
    return {detected:true,protocol:"Modbus/TCP",payloadType:"Modbus应用报文",operations,coverage,keyData:[],certificates:[]};
  }
  scope.WorkspaceModbusProtocol=Object.freeze({parseStream,pairTransactions,parseReassembled,analyzeReassembled,toTcpAnalysis});
})(typeof window!=="undefined"?window:globalThis);
