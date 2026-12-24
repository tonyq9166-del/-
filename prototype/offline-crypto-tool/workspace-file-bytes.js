/* Bounded original-byte reads shared by file comparison, coding and inspection. */
(() => {
  'use strict';
  const MAX_FILE_BYTES=2*1024*1024*1024,CHUNK_BYTES=1024*1024,MAX_OUTPUT_BYTES=256*1024*1024;
  function checkpoint(signal){if(signal?.aborted)throw new DOMException('文件任务已取消，未发布不完整结果。','AbortError');}
  function integer(value,label='数值',min=0,max=Number.MAX_SAFE_INTEGER){
    if(typeof value==='string'){const text=value.trim();if(!/^(?:\d+|0x[0-9a-f]+)$/i.test(text))throw Error(`${label}须为非负整数（十进制或 0x 十六进制）。`);value=Number(text);}
    if(!Number.isSafeInteger(value)||value<min||value>max)throw Error(`${label}须在 ${min} 至 ${max} 之间。`);return value;
  }
  function file(value,{maxBytes=MAX_FILE_BYTES,label='文件'}={}){if(!(value instanceof Blob)||!Number.isSafeInteger(value.size)||value.size<0)throw Error(`请选择${label}；零字节文件也须明确选择。`);if(value.size>maxBytes)throw Error(`${label}超过 ${maxBytes.toLocaleString()} 字节上限。`);return value;}
  function range(value,start,length){file(value);start=integer(start,'起始偏移',0,value.size);length=integer(length,'长度',0,value.size-start);return {start,length,endExclusive:start+length};}
  async function read(value,start,length,options={}){const r=range(value,start,length);if(r.length>CHUNK_BYTES)throw Error('一次读取不能超过 1 MiB。');checkpoint(options.signal);const bytes=new Uint8Array(await value.slice(r.start,r.endExclusive).arrayBuffer());checkpoint(options.signal);if(bytes.length!==r.length)throw Error(`文件读取不完整：偏移 ${r.start}，应读 ${r.length} 字节，实际 ${bytes.length} 字节。`);return bytes;}
  async function yieldTask(signal){checkpoint(signal);await new Promise(resolve=>setTimeout(resolve,0));checkpoint(signal);}
  function emit(options,name,value){try{options?.[name]?.(value);}catch{/* Observers cannot change byte results. */}}
  function source(value){file(value);return {name:typeof value.name==='string'?value.name:'未命名文件',size:value.size,type:value.type||'',lastModified:Number.isSafeInteger(value.lastModified)?value.lastModified:null};}
  function hex(bytes){return Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');}
  globalThis.WorkspaceFileBytes=Object.freeze({MAX_FILE_BYTES,CHUNK_BYTES,MAX_OUTPUT_BYTES,checkpoint,integer,file,range,read,yield:yieldTask,emit,source,hex});
})();
