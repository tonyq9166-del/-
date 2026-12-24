/* Bounded original-file reader shared by analysis workers. No whole-file copy. */
((scope) => {
  'use strict';
  const need=(ok,message)=>{if(!ok)throw Error(message);};
  async function* frames(file,options={}) {
    need(file && Number.isSafeInteger(file.size) && file.size>=4 && typeof file.slice==='function','需要有效的PCAP/PCAPNG文件');
    const windowBytes=options.windowBytes??8*1048576;
    need(Number.isSafeInteger(windowBytes)&&windowBytes>0&&windowBytes<=16*1048576,'捕获读取窗口须为1字节至16MiB');
    let window=new Uint8Array(),windowStart=0,index=0;
    const active=()=>{if(options.signal?.aborted||options.cancelled?.())throw new DOMException('已取消捕获文件读取','AbortError');};
    const readExact=async(start,end)=>{
      active();const buffer=await file.slice(start,end).arrayBuffer();active();let length;
      try{length=Object.getOwnPropertyDescriptor(ArrayBuffer.prototype,'byteLength').get.call(buffer);}catch{throw Error('捕获读取未返回ArrayBuffer');}
      need(length===end-start,'捕获文件读取长度不一致，未采用部分帧');return new Uint8Array(buffer);
    };
    const read=async(offset,length)=>{
      active();need(Number.isSafeInteger(offset)&&Number.isSafeInteger(length)&&offset>=0&&length>=0&&offset+length<=file.size,'捕获文件被截断');
      need(length<=16*1048576,'单个捕获记录超过16MiB，不能作为一个合法帧处理');
      if(window.length && length<=32 && offset>=windowStart+window.length){const tiny=await readExact(offset,offset+length);active();return tiny;}
      if(offset<windowStart||offset+length>windowStart+window.length){windowStart=offset;window=await readExact(offset,Math.min(file.size,offset+Math.max(windowBytes,length)));active();options.progress?.({offset,total:file.size,frames:index});}
      return window.subarray(offset-windowStart,offset-windowStart+length);
    };
    const u16=(a,o,le)=>new DataView(a.buffer,a.byteOffset,a.byteLength).getUint16(o,le),u32=(a,o,le)=>new DataView(a.buffer,a.byteOffset,a.byteLength).getUint32(o,le);
    const hex=a=>Array.from(a,b=>b.toString(16).padStart(2,'0')).join('');
    const magic=hex(await read(0,4));
    const emit=async(start,length,meta)=>({index:++index,bytes:new Uint8Array(await read(start,length)),fileOffset:start,...meta});
    if(['d4c3b2a1','a1b2c3d4','4d3cb2a1','a1b23c4d'].includes(magic)){
      const le=magic==='d4c3b2a1'||magic==='4d3cb2a1',nano=magic==='4d3cb2a1'||magic==='a1b23c4d',header=await read(0,24);
      need(u16(header,4,le)===2&&u16(header,6,le)===4,'PCAP版本无效');
      const linkType=u32(header,20,le)&65535;let offset=24,reportedLengthMismatch=false;
      while(offset<file.size){const h=await read(offset,16),length=u32(h,8,le),originalLength=u32(h,12,le),seconds=u32(h,0,le),fraction=u32(h,4,le);
        // The captured length locates the next record. Some exporters report
        // originalLength without a link-layer header; never discard captured
        // bytes or relabel the source metadata to make the lengths agree.
        // emit/read still requires the complete captured range in the file.
        const lengthMismatch=length>originalLength;
        const compatibilityNotes=lengthMismatch?['PCAP捕获长度大于记录的原始帧长；保留全部捕获字节与两种长度，未推断缺失字节或修正原始长度。']:[];
        const frame=await emit(offset+16,length,{linkType,section:0,interface:0,time:seconds+fraction/(nano?1e9:1e6),capturedLength:length,originalLength,truncated:length<originalLength,...(lengthMismatch?{lengthMismatch,compatibilityNotes}:{})});
        if(lengthMismatch&&!reportedLengthMismatch){options.issue?.(compatibilityNotes[0]);reportedLengthMismatch=true;}
        yield frame;offset+=16+length;
        if(index%4096===0){await new Promise(r=>setTimeout(r,0));active();}
      }
    }else if(magic==='0a0d0d0a'){
      let offset=0,le,section=-1,interfaces=[],reportedLengthMismatch=false;
      while(offset<file.size){active();const h=await read(offset,12),shb=hex(h.subarray(0,4))==='0a0d0d0a';
        if(shb){const bom=hex(h.subarray(8,12));need(['4d3c2b1a','1a2b3c4d'].includes(bom),'PCAPNG字节序错误');le=bom==='4d3c2b1a';section++;interfaces=[];}
        need(le!==undefined,'PCAPNG缺少节头');const type=u32(h,0,le),size=u32(h,4,le);
        need(size>=12&&size%4===0&&offset+size<=file.size,'PCAPNG块长度错误');
        need(u32(await read(offset+size-4,4),0,le)===size,'PCAPNG块尾长度不一致');
        if(shb){need(size>=28,'PCAPNG节头截断');}
        else if(type===1){need(size>=20,'PCAPNG接口头截断');const body=await read(offset+8,size-12);const iface={linkType:u16(body,0,le),snaplen:u32(body,4,le),resolution:1e-6,timeOffset:0,compatibilityNotes:[]},seen=new Map();
          for(let p=8;p<body.length;){need(p+4<=body.length,'PCAPNG接口选项头截断');const code=u16(body,p,le),n=u16(body,p+2,le);p+=4;if(!code){need(n===0,'PCAPNG接口结束选项长度错误');break;}need(p+Math.ceil(n/4)*4<=body.length,'PCAPNG接口选项截断');
            if(code===9||code===14){const value=body.subarray(p,p+n),previous=seen.get(code);if(previous){need(previous.length===value.length&&previous.every((b,i)=>b===value[i]),'PCAPNG接口时间选项存在冲突，不能唯一确定时间');const note=`接口时间选项 ${code} 重复但值相同；采用相同值，原始捕获未修改`;if(!iface.compatibilityNotes.includes(note))iface.compatibilityNotes.push(note);}else seen.set(code,new Uint8Array(value));}
            if(code===9){need(n===1,'PCAPNG时间精度长度错误');iface.resolution=body[p]&128?2**-(body[p]&127):10**-body[p];}
            if(code===14){need(n===8,'PCAPNG时间偏移长度错误');const signed=new DataView(body.buffer,body.byteOffset+p,8).getBigInt64(0,le);need(signed<=BigInt(Number.MAX_SAFE_INTEGER)&&signed>=BigInt(Number.MIN_SAFE_INTEGER),'PCAPNG接口时间偏移超过可精确表示范围');iface.timeOffset=Number(signed);}
            p+=Math.ceil(n/4)*4;
          }
          interfaces.push(iface);
        }else if(type===6||type===2){need(size>=32,'PCAPNG记录头截断');const b=await read(offset+8,20),id=type===2?u16(b,0,le):u32(b,0,le),iface=interfaces[id],length=u32(b,12,le),originalLength=u32(b,16,le);
          need(iface&&28+Math.ceil(length/4)*4+4<=size,'PCAPNG记录接口或长度错误');
          const lengthMismatch=length>originalLength,compatibilityNotes=[...iface.compatibilityNotes,...(lengthMismatch?['PCAPNG捕获长度大于记录的原始帧长；保留全部捕获字节与两种长度，未推断缺失字节或修正原始长度。']:[])];
          const ticks=BigInt(u32(b,4,le))*4294967296n+BigInt(u32(b,8,le));
          const frame=await emit(offset+28,length,{linkType:iface.linkType,section,interface:id,timeTicks:ticks.toString(),time:Number(ticks)*iface.resolution+iface.timeOffset,capturedLength:length,originalLength,truncated:length<originalLength,...(lengthMismatch?{lengthMismatch}:{}),...(compatibilityNotes.length?{compatibilityNotes}:{})});
          if(lengthMismatch&&!reportedLengthMismatch){options.issue?.(compatibilityNotes.at(-1));reportedLengthMismatch=true;}yield frame;
        }else if(type===3){need(size>=16&&interfaces[0],'PCAPNG简单包缺少接口');const originalLength=u32(await read(offset+8,4),0,le),iface=interfaces[0],length=Math.min(originalLength,iface.snaplen||originalLength);
          need(12+Math.ceil(length/4)*4+4===size,'PCAPNG简单包长度错误');yield await emit(offset+12,length,{linkType:iface.linkType,section,interface:0,time:null,originalLength,truncated:length<originalLength});
        }
        offset+=size;if(index&&index%4096===0){await new Promise(r=>setTimeout(r,0));active();}
      }
    }else throw Error('需要PCAP或PCAPNG捕获文件');
    active();options.progress?.({offset:file.size,total:file.size,frames:index});active();
  }
  scope.WorkspaceCaptureReader=Object.freeze({frames});
})(globalThis);
