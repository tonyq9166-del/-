/* Ordinary ZUC on the existing stream page. The only cryptographic backend is
 * nativeCryptoEngineRequest. This module validates I/O, not the cipher itself. */
(() => {
  'use strict';
  const rules = Object.freeze({
    'ZUC-128': Object.freeze({ keyBytes:16, ivBytes:16, tagBytes:4 }),
    'ZUC-256': Object.freeze({ keyBytes:32, ivBytes:23, tagBytes:16 }),
  });
  const maxMessageBytes = 16 * 1024 * 1024;
  const modes = Object.freeze(['按输入自动判断', '已提供（允许0字节）', '未提供']);
  const sources = Object.freeze(['消息框', '结果框']);
  const error = (message, fieldId = 'input') => Object.assign(Error(message), {fieldId});
  const abort = () => Object.assign(Error('输入、参数或页面已变化，未采用旧ZUC任务结果。'), {name:'AbortError'});
  function bytes(a, name, max = maxMessageBytes) {
    if (!(a instanceof Uint8Array) || a.length > max) throw error('材料必须是大小未超限的字节数据。',name);
    return new Uint8Array(a);
  }
  function base64(a) {
    let s=''; for(let i=0;i<a.length;i+=32768)s+=String.fromCharCode(...a.subarray(i,i+32768));
    return btoa(s);
  }
  function request(algorithm, action, values, provided) {
    const rule=rules[algorithm];
    if (!rule) throw error('请选择ZUC-128或ZUC-256，不根据长度猜测算法。','algorithm');
    if (!['encrypt','decrypt','mac'].includes(action)) throw error('普通ZUC仅支持加密、解密或MAC计算。','algorithm');
    if (provided !== true) throw error('请明确提供消息；零字节数据可选择“已提供（允许0字节）”或上传空文件。');
    const key=bytes(values.key,'key',65536),iv=bytes(values.iv,'iv',65536),input=bytes(values.input,'input');
    if(key.length!==rule.keyBytes)throw error(`${algorithm}密钥必须为${rule.keyBytes}字节，当前${key.length}字节。`,'key');
    if(iv.length!==rule.ivBytes)throw error(`${algorithm} IV必须为${rule.ivBytes}字节，当前${iv.length}字节；未自动截断或补齐。`,'iv');
    return {command:action==='mac'?'zucMac':'zucCrypt', key:base64(key),iv:base64(iv),input:base64(input),messageConfirmed:true,tagSize:rule.tagBytes};
  }
  async function execute(send, algorithm, action, values, provided, current=()=>{}) {
    // Build the complete immutable request before invoking an asynchronous backend.
    const inputLength=values.input?.length, payload=request(algorithm,action,values,provided);
    current();
    let result;
    try { result=await send(payload); } catch(e) { current();throw e; }
    current();
    const out=globalThis.WorkspaceZucAuthenticated?.decodeOutput(result?.output);
    if(!(out instanceof Uint8Array))throw error('ZUC结果解码器不可用，未采用输出。','result');
    if(out.length!==(action==='mac'?rules[algorithm].tagBytes:inputLength))throw error('ZUC返回长度与本次消息或MAC规格不一致，未采用输出。','result');
    return out;
  }
  globalThis.WorkspaceZucStream=Object.freeze({rules,modes,sources,maxMessageBytes,request,execute});
  if(typeof document==='undefined')return;
  const pageId='stream-cipher',presenceId='zucMessagePresence',sourceId='zucDecryptSource';
  const page=()=>document.querySelector(`.tool-page[data-tool-id="${pageId}"]`);
  const field=(p,id)=>p?.querySelector(`[data-field-id="${id}"]`);
  const control=(p,id)=>field(p,id)?.querySelector('textarea,input:not([type=file]),select');
  const option=id=>activeOption(id)||'';
  const normal=()=>!!rules[option('algorithm')||'ZUC-128']&&((option('algorithm')||'ZUC-128')!=='ZUC-128'||!['GXM','MUR'].includes(option('zucAuthMode')));
  const file=(p,id)=>{
    const retained=globalThis.WorkspaceProductivity?.getInputFile?.(pageId,id)?.file;
    if(retained)return retained;
    // An editable field owns its current material after upload unbinding.
    // Only a file-only field may use the picker's selected File directly.
    return control(p,id)?null:field(p,id)?.querySelector('input[type=file]')?.files?.[0]||null;
  };
  const stored=id=>typeof storedUploadForField==='function'?storedUploadForField(pageId,id):null;
  const auxiliary=e=>!!e?.closest?.('.wp-compare-panel,.wp-file-hash-panel,.wp-heavy-panel');
  const revisions=new WeakMap(),outputRecords=new WeakMap();
  let sequence=0,observer,mounted=null,publishing=false,busy=null;
  const revision=p=>revisions.get(p)||0;
  const status=(p,text,state='idle')=>{const s=p?.querySelector('.operation-status');if(s){s.textContent=text;s.dataset.state=state;}};
  function releaseBusy() {
    if(!busy)return;
    for(const [b,wasDisabled] of busy.buttons)if(b.isConnected){
      if(b.dataset.releaseIntegrityDisabled){
        b.dataset.releaseIntegrityWasDisabled=wasDisabled?'1':'0';b.disabled=true;
      }else b.disabled=wasDisabled;
    }
    busy=null;
  }
  function changed(p) {
    if(!p||publishing)return;
    revisions.set(p,revision(p)+1);sequence++;releaseBusy();
    // Retain editable result text, but revoke its producer binding and success.
    // It may be intentionally selected as the next decryption's source.
    const f=field(p,'result');outputRecords.delete(f);globalThis.WorkspaceMaterialContext?.clearBinding(f);
    globalThis.WorkspaceProductivity?.resultRecords?.set(pageId,{...globalThis.WorkspaceProductivity.resultRecords.get(pageId),stale:true});
    status(p,'输入或参数已变化，请重新执行；结果框保留原值供明确选择。');
  }
  function mutations(records) {
    for(const r of records)for(const n of r.removedNodes){
      if(n.nodeType!==1||auxiliary(r.target)||auxiliary(n))continue;
      if(n===mounted||n.contains?.(mounted))changed(mounted);
      else if(mounted?.contains(r.target)&&(n.matches?.('input,select,textarea,.segment')||n.querySelector?.('input,select,textarea,.segment')))changed(mounted);
    }
  }
  function begin(sourceField) {
    if(observer)mutations(observer.takeRecords());
    const p=page();if(!p)throw abort();
    const n=++sequence,v=revision(p);
    const controls=[...p.querySelectorAll('input,select,textarea')].filter(e=>!auxiliary(e)&&(!e.closest('[data-field-id="result"]')||sourceField==='result'));
    const values=controls.map(e=>[e.value,e.checked,[...(e.files||[])]]);
    const segments=[...p.querySelectorAll('.segment')].filter(e=>!auxiliary(e)&&(!e.closest('[data-field-id="result"]')||sourceField==='result'));
    const formats=segments.map(e=>e.classList.contains('active'));
    const ids=['key','iv',sourceField],files=ids.map(id=>file(p,id)),uploads=ids.map(stored);
    const current=()=>{
      if(observer)mutations(observer.takeRecords());
      if(sequence!==n||revision(p)!==v||!p.isConnected||page()!==p||
        !controls.every((e,i)=>e.isConnected&&e.value===values[i][0]&&e.checked===values[i][1]&&[...(e.files||[])].length===values[i][2].length&&values[i][2].every((f,j)=>e.files[j]===f))||
        !segments.every((e,i)=>e.isConnected&&e.classList.contains('active')===formats[i])||
        !ids.every((id,i)=>file(p,id)===files[i]&&stored(id)===uploads[i]))throw abort();
    };
    return {p,n,current};
  }
  async function read(p,id,max) {
    try {
      const f=file(p,id),s=stored(id);
      if(f){
        if(!Number.isSafeInteger(f.size)||f.size<0||f.size>max)throw error('文件长度无效或超过本入口大小上限，未读取或截断。',id);
        const expected=f.size,buffer=await f.arrayBuffer();
        let actual;
        try{actual=Object.getOwnPropertyDescriptor(ArrayBuffer.prototype,'byteLength').get.call(buffer);}
        catch{throw error('文件读取未返回ArrayBuffer，未采用本次材料。',id);}
        if(actual!==expected)throw error(`文件读取长度不一致：需要${expected}字节，实际${actual}字节；未采用不完整材料。`,id);
        return {data:bytes(new Uint8Array(buffer),id,max),provided:true};
      }
      if(s?.bytes instanceof Uint8Array)return {data:bytes(s.bytes,id,max),provided:true};
      const data=bytes(bytesFromField(id),id,max),bound=globalThis.WorkspaceMaterialContext?.bound(field(p,id),control(p,id)?.value||'',getActiveSegment(field(p,id))||'十六进制');
      return {data,provided:!!bound||data.length>0};
    }catch(e){if(e?.name==='AbortError')throw e;throw error(e?.message||String(e),id);}
  }
  async function compute(action) {
    const lesson=globalThis.WorkspaceLearning,lessonToken=lesson?.activeId(pageId);
    const learningContext=lessonToken?{pageId,token:lessonToken,task:typeof activeOperation==='undefined'?null:activeOperation}:null;
    const algorithm=option('algorithm')||'ZUC-128';
    if(algorithm==='ZUC-128'&&option('zucAuthMode')&&option('zucAuthMode')!=='普通序列 / MAC')throw error('请选择普通序列 / MAC；GXM/MUR必须使用鉴别加密入口。','zucAuthMode');
    const sourceValue=option(sourceId)||sources[0],presence=option(presenceId)||modes[0];
    if(!sources.includes(sourceValue))throw error('解密来源无效。',sourceId);
    if(!modes.includes(presence))throw error('消息提供状态无效。',presenceId);
    const src=action==='decrypt'&&sourceValue===sources[1]?'result':'input',job=begin(src);
    try {
    const key=await read(job.p,'key',65536);job.current();
    const iv=await read(job.p,'iv',65536);job.current();
    const input=await read(job.p,src,maxMessageBytes);job.current();
    try{for(const [id,value]of [['key',key.data],['iv',iv.data],[src,input.data]])lesson?.input(pageId,id,value,lessonToken);
      lesson?.step(pageId,{title:'读取本次ZUC材料',principle:'以下为实际送入配套原生引擎的字节；消息长度按解码后的字节计算。',values:[{label:'Key',bytes:key.data},{label:'IV',bytes:iv.data},{label:'输入消息',bytes:input.data}]},lessonToken);}catch{}
    if(presence===modes[2]&&input.provided)throw error('已选择未提供消息，但所选来源仍有材料，请清空或更改状态。',src);
    const provided=presence!==modes[2]&&(presence===modes[1]||input.provided);
    let nativeSteps=0;
    const send=async payload=>{const result=await nativeCryptoEngineRequest(payload,60000,learningContext);nativeSteps+=result?.learningSteps?.length||0;return result;};
    const output=await execute(send,algorithm,action,{key:key.data,iv:iv.data,input:input.data},provided,job.current);
    try{lesson?.step(pageId,{title:action==='mac'?'原生引擎返回MAC':'原生引擎返回序列密码结果',formula:action==='mac'?'Tag = ZUC-MAC(K, IV, M)':'C = M XOR Z；M = C XOR Z',principle:nativeSteps?'Z为本次实际引擎密钥流；初始化、寄存器与首段实际生成字由同一次原生运算返回，后续按预算省略，未重跑算法。':'Z为引擎生成的密钥流；本次未取得内部观察记录，不以另算示例补充。',values:[{label:action==='mac'?'MAC':action==='decrypt'?'明文':'密文',bytes:output}]},lessonToken);
      if(lesson?.activeId(pageId)===lessonToken)lesson?.outputs(pageId,{[src==='result'?'input':'result']:output});}catch{}
    return {...job,output,algorithm,action,sourceField:src,destination:src==='result'?'input':'result',inputLength:input.data.length};
    } catch(e) { job.current();if(src==='result'&&e?.fieldId==='input')e.fieldId=src;throw e; }
  }
  function publish(result) {
    result.current();
    const {p,destination:id,output,action,algorithm}=result,f=field(p,id);
    let format=getActiveSegment(f)||'十六进制',text,fallback=false;
    try{text=encodeBytes(output,format);}catch(e){if(e.code!=='LOSSY_TEXT')throw e;format='十六进制';text=encodeBytes(output,format);fallback=true;}
    publishing=true;
    try{
      if(typeof clearStoredUploadForField==='function')clearStoredUploadForField(pageId,id);else globalThis.WorkspaceProductivity?.clearInputFile?.(pageId,id);
      for(const input of f?.querySelectorAll('input[type=file]')||[])input.value='';
      if(fallback)setFieldSegmentActive(f,format);
      setFieldValue(id,text);
      outputRecords.set(f,{bytes:new Uint8Array(output),text,format});
      const M=globalThis.WorkspaceMaterialContext;
      // Optional tray provenance has a smaller budget than the calculation.
      // Do not turn a valid large output into a failed operation after writing it.
      if(M&&output.length<=M.MAX_BYTES&&text.length<=M.MAX_BYTES){const record=M.create({value:text,format,raw:output,role:action==='encrypt'?'ciphertext':action==='decrypt'?'message':'unspecified',provenance:{algorithm}});M.bind(f,record,text,format);}
      else M?.clearBinding(f);
      if(id==='input'&&output.length===0){const c=control(p,presenceId);if(c){c.value=modes[1];rememberFieldState(field(p,presenceId),pageId);}}
      globalThis.WorkspaceProductivity?.resultRecords?.set(pageId,{...globalThis.WorkspaceProductivity.resultRecords.get(pageId),stale:false,lastAttemptIncomplete:false});
      const textStatus=action==='mac'?`${algorithm} MAC计算完成：${result.inputLength}字节消息，${output.length}字节鉴别码。`:`${algorithm}${action==='decrypt'?'解密':'加密'}完成：${result.inputLength}字节输入，${output.length}字节输出。普通序列加密不提供完整性鉴别。`;
      status(p,textStatus+(fallback?' 输出不能无损显示为字符串，已按十六进制保留。':''),fallback?'warn':'success');
    }finally{publishing=false;}
  }
  function report(p,e) {
    if(e.name==='AbortError')return;
    const c=control(p,e.fieldId);if(c){c.setAttribute('aria-invalid','true');c.dataset.zucStreamError='';c.focus();}
    status(p,`操作失败：${e.message} 未采用本次输出。`,'error');
  }
  async function run(action) {
    releaseBusy();
    const p=page();
    for(const c of p.querySelectorAll('[data-zuc-stream-error]')){c.removeAttribute('aria-invalid');delete c.dataset.zucStreamError;}
    const buttons=[...p.querySelectorAll('[data-run="encrypt"],[data-run="decrypt"],[data-run="mac"]')].map(b=>[b,b.disabled]);
    const lease={buttons,sourceField:action==='decrypt'&&option(sourceId)===sources[1]?'result':'input'};busy=lease;for(const [b]of buttons)b.disabled=true;
    globalThis.WorkspaceProductivity?.resultRecords?.set(pageId,{...globalThis.WorkspaceProductivity.resultRecords.get(pageId),lastAttemptIncomplete:true});
    status(p,'正在读取所选材料并调用配套ZUC引擎…');
    const lesson=globalThis.WorkspaceLearning,lessonToken=lesson?.start(pageId,action);
    try{const result=await compute(action);publish(result);lesson?.complete(pageId,lessonToken,{fieldId:result.destination,value:control(p,result.destination)?.value});}catch(e){lesson?.complete(pageId,lessonToken,null,e);if(page()===p&&busy===lease)report(p,e);}
    finally{if(busy===lease)releaseBusy();}
  }
  const original=computeStreamCipherResult;
  computeStreamCipherResult=async function(action){
    if(!normal()){
      if(rules[option('algorithm')||'ZUC-128'])throw error('GXM/MUR必须通过鉴别加密入口执行，未回退为普通ZUC。','zucAuthMode');
      return original.apply(this,arguments);
    }
    const result=await compute(action);result.current();
    const text=encodeBytes(result.output,getActiveSegment(field(result.p,result.destination))||'十六进制');
    return result.destination==='input'?{fieldId:'input',value:text}:text;
  };
  // This shared table also drives the existing one-click parameter generator.
  if(typeof streamCipherAlgorithmRules!=='undefined')streamCipherAlgorithmRules['ZUC-256']={...streamCipherAlgorithmRules['ZUC-256'],ivLengths:[23],defaultIvLength:23};
  if(typeof streamCipherRuleFor==='function'){
    const oldRule=streamCipherRuleFor;
    streamCipherRuleFor=algorithm=>{
      if(!['ZUC-128','ZUC-256','RC4','ChaCha20','Salsa20'].includes(algorithm))throw error('未知序列密码算法，未回退为ZUC。','algorithm');
      return oldRule(algorithm);
    };
  }
  const configFor=toolConfigFor;
  toolConfigFor=id=>{
    const c=configFor(id);if(id!==pageId||!c)return c;
    return {...c,fields:[...c.fields.map(f=>f.id==='iv'?{...f,help:String(f.help||'').replace('ZUC-256 使用 25 字节','ZUC-256 使用 23 字节')}:f),
      selectField(presenceId,'普通ZUC消息状态',modes,modes[0],'空格和换行是消息字节；明确0字节消息不等于未提供。'),
      selectField(sourceId,'普通ZUC解密来源',sources,sources[0],'仅解密使用。消息框为空也不会自动改读结果框。') ]};
  };
  function sync(){
    const p=page();if(p!==mounted){if(mounted)changed(mounted);mounted=p;}
    if(!p)return;
    for(const id of [presenceId,sourceId]){const f=field(p,id);if(f)f.hidden=!normal();}
    let note=p.querySelector('[data-zuc-stream-note]');if(!note){note=document.createElement('p');note.dataset.zucStreamNote='';note.className='field-help';p.append(note);}
    note.hidden=!normal();
    if(normal()){
      const algorithm=option('algorithm')||'ZUC-128',r=rules[algorithm];
      const t=`${algorithm}：Key ${r.keyBytes}字节，IV ${r.ivBytes}字节，MAC ${r.tagBytes}字节。加密/MAC读取消息框；解密按所选来源读取。零字节消息仍调用配套引擎，不以空输入生成密钥流。`;
      if(note.textContent!==t)note.textContent=t;
    }
    for(const id of ['key','iv']){const f=field(p,id);if(f){updateByteCount(f);globalThis.WorkspaceProductivity?.scheduleFieldInspection?.(f,0);}}
  }
  window.addEventListener('click',e=>{
    const p=page();if(!p||!p.contains(e.target)||!normal()||auxiliary(e.target))return;
    const b=e.target.closest('[data-run]'),a=b?.dataset.run;
    if(['encrypt','decrypt','mac'].includes(a)){
      e.preventDefault();e.stopImmediatePropagation();if(!b.disabled)void run(a);return;
    }
    const segment=e.target.closest('.segment'),f=segment?.closest('[data-field-id="result"]'),saved=outputRecords.get(f);
    if(segment&&f&&saved&&control(p,'result')?.value===saved.text&&getActiveSegment(f)===saved.format){
      e.preventDefault();e.stopImmediatePropagation();
      if(busy?.sourceField==='result'&&!segment.classList.contains('active'))changed(p);
      try{
        const format=segment.textContent.trim(),text=encodeBytes(saved.bytes,format);
        publishing=true;setFieldSegmentActive(f,format);setFieldValue('result',text);outputRecords.set(f,{...saved,text,format});
      }catch(err){status(p,'未切换结果编码：'+err.message+' 原结果已保留。','warn');}finally{publishing=false;}
      return;
    }
    if((segment&&!segment.classList.contains('active')&&(!segment.closest('[data-field-id="result"]')||busy?.sourceField==='result'))||['clear','clean'].includes(a))changed(p);
  },true);
  for(const name of ['input','change'])document.addEventListener(name,e=>{
    const p=e.target.closest?.(`.tool-page[data-tool-id="${pageId}"]`);if(!p||auxiliary(e.target))return;
    if(normal()||e.target.closest('[data-option-id="algorithm"],[data-option-id="zucAuthMode"]'))changed(p);
    if(name==='change')queueMicrotask(sync);
  },true);
  for(const name of ['setFieldValue','setFieldSegmentActive']){
    const old=globalThis[name];if(typeof old!=='function')continue;
    globalThis[name]=function(id,value){
      const p=page(),f=name==='setFieldValue'?field(p,id):id;
      if(p&&normal()&&f?.closest('.tool-page')===p&&(!f.matches('[data-field-id="result"]')||(name==='setFieldSegmentActive'?busy?.sourceField==='result':!!busy))){
        const previous=name==='setFieldValue'?control(p,id)?.value:getActiveSegment(f);
        if(previous!==String(value??''))changed(p);
      }
      return old.apply(this,arguments);
    };
  }
  const host=document.getElementById('content');if(host){observer=new MutationObserver(records=>{mutations(records);if(page()!==mounted)sync();});observer.observe(host,{childList:true,subtree:true});}
  sync();
})();
