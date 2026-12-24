/* Adapters for existing pages. The five-page contracts stay out of global
 * banners; optional parameters are in bounded disclosures next to the form. */
(() => {
  'use strict';
  const C=globalThis.WorkspaceCryptoContracts;
  if(!C)throw Error('密码输入契约未加载。');
  const managed=new Set(['mac','gcm','ccm','hash-algo','stream-cipher']);
  const hasDom=typeof document!=='undefined';
  const page=id=>hasDom?document.querySelector(`.tool-page[data-tool-id="${id}"]`):null;
  const option=id=>activeOption(id)||'';
  const field=(p,id)=>p?.querySelector(`[data-field-id="${id}"]`);
  const formControl=f=>f?.querySelector('textarea,input:not([type=file]),select');
  const file=(id,name)=>{
    const retained=globalThis.WorkspaceProductivity?.getInputFile?.(id,name)?.file;
    if(retained)return retained;
    const f=field(page(id),name);
    // A hidden upload picker is not a live source after its editable material
    // has replaced/unbound the retained file. Pure file fields still work.
    return formControl(f)?null:f?.querySelector('input[type=file]')?.files?.[0]||null;
  };
  const stored=(id,name)=>typeof storedUploadForField==='function'?storedUploadForField(id,name):null;
  const fail=C.fail, rev=new WeakMap(),serial=new Map(), outputRecords=new WeakMap();
  let publishing=false,scheduled=false,hostObserver=null;
  const fileJobs=new Map(),roleScopes=new WeakMap();
  const learning=(method,...args)=>{try{return globalThis.WorkspaceLearning?.[method]?.(...args);}catch{return null;}};
  function learningTrace(id) {
    const token=learning('activeId',id);
    const step=payload=>learning('step',id,payload,token);
    step.context={pageId:id,token};
    return step;
  }
  function relevantField(p,target) {
    const scope=roleScopes.get(p);if(!scope)return true;
    const id=target?.closest?.('[data-field-id]')?.dataset.fieldId||target?.closest?.('[data-option-id]')?.dataset.optionId;
    return !id||scope.has(id);
  }
  const isAux=e=>!!e?.closest?.('.wp-compare-panel,.wp-file-hash-panel,.wp-heavy-panel');
  function clearSource(id,name) {
    if(typeof clearStoredUploadForField==='function')clearStoredUploadForField(id,name);
    else globalThis.WorkspaceProductivity?.clearInputFile?.(id,name);
    const f=field(page(id),name);
    for(const input of f?.querySelectorAll('input[type=file]')||[])input.value='';
    globalThis.WorkspaceMaterialContext?.clearBinding(f);
  }
  function clearOutputs(id,names) {
    if(!hasDom)return;
    publishing=true;
    try { for(const name of names) { clearSource(id,name);outputRecords.delete(field(page(id),name));setFieldValue(name,''); } }
    finally{publishing=false;}
  }
  function begin(id,inputIds,outputIds=[],parameterIds=null) {
    flushHost();const p=page(id),version=p?rev.get(p)||0:0,n=(serial.get(id)||0)+1;serial.set(id,n);
    const parameters=parameterIds||globalThis.WorkspaceActionContracts?.parametersFor(id,inputIds);
    const included=parameters?new Set([...inputIds,...parameters]):null;
    if(p&&included)roleScopes.set(p,new Set([...included,...outputIds]));
    const excluded=e=>{
      if(isAux(e))return true;
      const fieldId=e.closest?.('[data-field-id]')?.dataset.fieldId,optionId=e.closest?.('[data-option-id]')?.dataset.optionId;
      return included?!included.has(fieldId||optionId):outputIds.includes(fieldId);
    };
    const controls=p?[...p.querySelectorAll('input,select,textarea')].filter(e=>!excluded(e)):[];
    const values=controls.map(e=>[e.value,e.checked,[...(e.files||[])]]);
    const segments=p?[...p.querySelectorAll('.segment')].filter(e=>!excluded(e)):[],formats=segments.map(e=>e.classList.contains('active'));
    const files=inputIds.map(name=>file(id,name)),uploads=inputIds.map(name=>stored(id,name));
    return () => {
      flushHost();
      if(typeof checkOperationCancellation==='function')checkOperationCancellation();
      if(serial.get(id)!==n||(p&&(!p.isConnected||page(id)!==p||(rev.get(p)||0)!==version||
        !controls.every((e,i)=>e.isConnected&&e.value===values[i][0]&&e.checked===values[i][1]&&[...(e.files||[])].length===values[i][2].length&&values[i][2].every((f,j)=>e.files[j]===f))||
        !segments.every((e,i)=>e.isConnected&&e.classList.contains('active')===formats[i])||
        !inputIds.every((name,i)=>file(id,name)===files[i]&&stored(id,name)===uploads[i]))))
        throw Object.assign(Error('输入、编码或页面已变化，未采用旧任务结果。'),{name:'AbortError'});
    };
  }
  async function read(id,name,max=C.MAX_BYTES) {
    const token=learning('activeId',id);
    const accept=value=>{const bytes=C.byteArray(value,name,max);learning('input',id,name,bytes,token);return bytes;};
    try {
      const f=file(id,name),s=stored(id,name);
      if(f){
        if(!Number.isSafeInteger(f.size)||f.size<0||f.size>max)throw Error('文件超过本入口大小上限或长度无效，未读取或截断。');
        const buffer=await f.arrayBuffer();
        let size;try{size=Object.getOwnPropertyDescriptor(ArrayBuffer.prototype,'byteLength').get.call(buffer);}catch{throw Error('文件读取未返回ArrayBuffer。');}
        if(size!==f.size)throw Error('文件读取字节数与原文件不一致，未采用不完整材料。');
        return accept(new Uint8Array(buffer));
      }
      if(s?.bytes instanceof Uint8Array)return accept(s.bytes);
      return accept(bytesFromField(name));
    }catch(e){e.fieldId=name;throw e;}
  }
  function encodedResults(id,values,current=()=>{}) {
    // Prepare every representation before modifying fields. UTF-8 failures do
    // not discard a mathematically valid binary output.
    const prepared=Object.entries(values).map(([name,bytes])=>{
      const f=fieldById(name);let format=getActiveSegment(f)||'十六进制',text,fallback=false;
      try{text=encodeBytes(bytes,format);}catch(e){if(e.code!=='LOSSY_TEXT')throw e;format='十六进制';text=encodeBytes(bytes,format);fallback=true;}
      return {name,bytes:new Uint8Array(bytes),format,text,fallback};
    });
    current();learning('outputs',id,values);publishing=true;
    try{
      for(const r of prepared){clearSource(id,r.name);if(r.fallback&&typeof setFieldSegmentActive==='function')setFieldSegmentActive(fieldById(r.name),r.format);const f=field(page(id),r.name);if(f)outputRecords.set(f,r);}
    }finally{publishing=false;}
    return {fieldValues:prepared.map(r=>({fieldId:r.name,value:r.text})),displayFallback:prepared.some(r=>r.fallback)};
  }
  function errorAt(id,e) {
    const p=page(id);if(!p||e.name==='AbortError')return;
    const f=field(p,e.fieldId);if(f&&typeof setFieldError==='function')setFieldError(f,e.message);
    const control=f?formControl(f):p.querySelector(`[data-option-id="${e.fieldId}"] select`);
    if(control){control.setAttribute('aria-invalid','true');control.dataset.cryptoContractError='1';control.closest('details')?.setAttribute('open','');control.focus?.();}
  }
  async function guarded(id,inputs,outputs,fn,{preserveOutputs=false}={}) {
    if(!preserveOutputs)clearOutputs(id,outputs);
    const p=page(id);for(const control of p?.querySelectorAll('[data-crypto-contract-error]')||[]) { control.removeAttribute('aria-invalid');delete control.dataset.cryptoContractError;const f=control.closest('[data-field-id]');if(f&&typeof clearFieldError==='function')clearFieldError(f); }
    const current=begin(id,inputs,outputs);
    try{const r=await fn(current);current();return r;}catch(e){try{current();}catch(stale){throw stale;}errorAt(id,e);throw e;}
  }
  const completion=(result,message,ok=true)=>{
    if(typeof activeOperation!=='undefined'&&activeOperation)activeOperation.resultCompleted=true;
    return {...result,statusType:ok?'success':'error',statusMessage:message+(result.displayFallback?' 二进制结果已按Hex保留。':'')};
  };

  computeMacResult=async action=>{
    const step=learningTrace('mac');
    if(!['mac','verify'].includes(action))throw Error('不支持的MAC操作。');
    const algorithm=option('algorithm')||'SM4-CMAC';
    const inputs=['input','key',...(algorithm==='EMAC'?['key2']:algorithm==='ANSI-retail-MAC'?['key2','key3']:[]),...(['CBC-MAC','MacDES'].includes(algorithm)?['iv']:[]),...(action==='verify'?['expectedMac']:[])];
    return guarded('mac',inputs,['result'],async current=>{
      const values={key:await read('mac','key',65536)};
      for(const name of ['key2','key3'])if(inputs.includes(name))values[name]=await read('mac',name,65536);
      C.macKeys(algorithm,values);
      const input=await read('mac','input'),iv=inputs.includes('iv')?await read('mac','iv',16):undefined;
      const expected=action==='verify'?await read('mac','expectedMac',16):null;
      const rule=macAlgorithmRules[algorithm];if(!rule)throw fail('MAC配置无效。','algorithm');
      const label=option('macLength')||rule.macLengths[0],match=/^(\d+) 字节$/.exec(label);
      if(!match||!rule.macLengths.includes(label))throw fail('MAC长度不适用于当前算法。','macLength');
      const length=Number(match[1]);
      if(expected&&expected.length!==length)throw fail(`待校验MAC必须为${length}字节；请填入独立的待校验字段。`,'expectedMac');
      current();const full=await C.mac(algorithm,values,input,rule.padding?option('padding')||macPaddingOptions[0]:'NoPadding',iv?.length?iv:undefined,current,step),out=full.slice(0,length);current();
      step({title:'选择MAC输出长度',formula:'MAC = 完整MAC的前 t 字节',principle:'截取发生在完整MAC计算之后，t由本次MAC长度选项确定。',values:[{label:'完整MAC',bytes:full},{label:'t（字节）',text:String(length)},{label:'本次MAC',bytes:out}]});
      const ok=expected?constantTimeEqual(expected,out):true,result=encodedResults('mac',{result:out},current);
      if(expected)step({title:'比较待校验MAC',formula:'matched = constantTimeEqual(expected, MAC)',principle:'逐字节比较独立输入的待校验值与本次计算值。',values:[{label:'待校验MAC',bytes:expected},{label:'本次MAC',bytes:out},{label:'比较结果',text:ok?'一致':'不一致'}]});
      if(expected)learning('verification','mac',{macMatched:ok});
      return completion(result,`${algorithm} ${action==='verify'?(ok?'校验通过':'校验不通过'):'计算完成'} · ${input.length}字节消息 · ${length}字节MAC。`,ok);
    },{preserveOutputs:true});
  };
  // Prevent the old helper from accepting malformed field boundaries in other
  // callers. Mixed-size EMAC must use the named-key API, not a packed buffer.
  macKeyMaterial=algorithm=>{
    const values={key:bytesFromField('key')};
    if(['EMAC','ANSI-retail-MAC'].includes(algorithm))values.key2=bytesFromField('key2');
    if(algorithm==='ANSI-retail-MAC'&&fieldValue('key3'))values.key3=bytesFromField('key3');
    const k=C.macKeys(algorithm,values);
    if(algorithm==='EMAC'&&k.key.length!==k.key2.length)throw fail('不同长度的EMAC密钥必须通过独立字段接口计算，不能打包重新平分。','key2');
    return concatByteArrays(Object.values(k));
  };
  gcmTagLengthBytes=()=>C.integer(option('gcmTagLength')||/^(\d+)\s*字节$/.exec(getActiveSegment(fieldById('tag'))||'')?.[1]||'16',{min:4,max:16,id:'tag',label:'Tag长度'});
  computeGcmResult=async action=>{
    const step=learningTrace('gcm');
    if(!['encrypt','decrypt'].includes(action))throw Error('GCM操作无效。');
    const decrypting=action==='decrypt',src=decrypting?'ciphertext':'message',targets=decrypting?['message']:['ciphertext','tag'];
    return guarded('gcm',['key','iv','aad',src,...(decrypting?['tag']:[])],targets,async current=>{
      const algorithm=selectedAlgorithm(),p={key:await read('gcm','key',65536),iv:await read('gcm','iv',C.MAX_IV_BYTES),input:await read('gcm',src),aad:await read('gcm','aad'),tagLength:gcmTagLengthBytes()};
      if(decrypting)p.tag=await read('gcm','tag',16);current();
      if(!p.input.length&&option('gcmMessagePresence')!=='已提供（允许0字节）'&&!file('gcm',src)&&!(stored('gcm',src)?.bytes instanceof Uint8Array))throw fail('请提供消息；零字节数据可在参数设置中明确选择。',src);
      const output=await C.gcm(algorithm,p,action,current,step);current();
      if(decrypting)learning('verification','gcm',{authentication:true});
      const result=encodedResults('gcm',decrypting?{message:output}:output,current);
      publishing=true;try{for(const v of result.fieldValues)setFieldValue(v.fieldId,v.value);}finally{publishing=false;}
      if(typeof activeOperation!=='undefined'&&activeOperation)activeOperation.resultCompleted=true;
      return `${algorithm} · ${p.input.length}字节 · Tag ${p.tagLength}字节${decrypting?'，鉴别通过':''}${result.displayFallback?'；二进制结果已按Hex保留':''}。`;
    },{preserveOutputs:true});
  };
  runGcmAction=async action=>{
    if(typeof activeOperation!=='undefined'&&activeOperation)return false;
    const owner=page('gcm');
    const task=beginOperation('gcm',action==='decrypt'?'解密并鉴别':'加密');
    const ownsPage=()=>activeOperation===task&&owner?.isConnected&&page('gcm')===owner;
    try{await waitForUiPaint();const message=await computeGcmResult(action);if(!ownsPage())return false;setOperationStatus('success',message);return true;}
    catch(e){if(ownsPage()){errorAt('gcm',e);setOperationStatus(e.name==='AbortError'?'idle':'error',e.message);}return false;}
    finally{finishOperation(task);}
  };
  const oldValidateField=typeof validateField==='function'?validateField:null;
  if(oldValidateField)validateField=(f,opts={})=>{
    if(!page('gcm')||f?.closest?.('.tool-page')?.dataset.toolId!=='gcm')return oldValidateField(f,opts);
    clearFieldError(f);const id=f.dataset.fieldId;
    try{const b=bytesFromField(id);if(id==='key'&&b.length)C.keyCheck(b,[expectedGcmKeyLength(selectedAlgorithm())],'key');if(id==='iv'&&b.length>C.MAX_IV_BYTES)throw Error('IV超过本页上限。');if(id==='tag'&&b.length&&b.length!==gcmTagLengthBytes())throw Error('Tag长度与所选配置不一致。');return true;}
    catch(e){setFieldError(f,e.message);return false;}
  };
  async function computeCcm(action) {
    const step=learningTrace('ccm');
    if(!['encrypt','decrypt'].includes(action))throw Error('CCM操作无效。');
    const decrypting=action==='decrypt',src=decrypting?'ciphertext':'plaintext';
    return guarded('ccm',['key','nonce','aad',src,...(decrypting?['tag']:[])],decrypting?['plaintext']:['ciphertext','tag'],async current=>{
      const algorithm=option('algorithm')||'SM4',key=await read('ccm','key',65536),nonce=await read('ccm','nonce',13),aad=await read('ccm','aad',1048576),input=await read('ccm',src,1048576);
      const tagLength=C.integer(option('tagLength'),{min:4,max:16,id:'tag',label:'Tag长度'}),tag=decrypting?await read('ccm','tag',16):null;
      if(nonce.length<7)throw fail('CCM Nonce需要7至13字节。','nonce');
      if(BigInt(input.length)>=(1n<<BigInt(8*(15-nonce.length))))throw fail(`此Nonce配置消息最多${(1n<<BigInt(8*(15-nonce.length)))-1n}字节。`,src);
      if(![4,6,8,10,12,14,16].includes(tagLength))throw fail('CCM标签长度必须为4至16之间的偶数字节。','tag');
      if(decrypting&&tag.length!==tagLength)throw fail(`Tag需要${tagLength}字节。`,'tag');
      const keyLengths={'SM4':16,'AES-128':16,'AES-192':24,'AES-256':32};
      if(!Object.hasOwn(keyLengths,algorithm))throw fail('请选择SM4或明确位数的AES。','algorithm');
      C.keyCheck(key,[keyLengths[algorithm]],'key');
      const cipher=await createBlockCipher(algorithm,key);let blocks=0;
      const encryptBlock=async(_key,b,observed)=>{if(++blocks%128===0){await waitForUiPaint();current();}cipher.learningStep=observed;return cipher.encryptBlock(b);};
      current();const p={key,nonce,aad,input,tagLength,encryptBlock,learningStep:step,learningSkip:count=>learning('skip','ccm',count,step.context.token),cancelled:()=>{current();return false;}};
      const result=decrypting?{plaintext:await OfflineCcm.decrypt({...p,tag})}:await OfflineCcm.encrypt(p);current();
      if(decrypting)learning('verification','ccm',{authentication:true});
      return completion(encodedResults('ccm',result,current),`${algorithm}-CCM · ${input.length}字节 · Tag ${tagLength}字节${decrypting?'，鉴别通过':''}。`);
    });
  }
  const oldExtensionCompute=globalThis.ToolExtensions?.compute;
  if(oldExtensionCompute)globalThis.ToolExtensions.compute=(id,action)=>id==='ccm'?computeCcm(action):oldExtensionCompute(id,action);

  function hashOptions(action) {
    try { return C.hashSettings(action,Object.fromEntries(['algorithm','hashMode','saltMode','hashKeyPresence'].map(n=>[n,option(n)])),{iterations:fieldValue('iterations')}); }
    catch(e) { errorAt('hash-algo',e); throw e; }
  }
  function prepareHash(action) {
    // A new attempt owns the result even if its parameters are rejected.
    // Stop previous file work before reading new fields or choosing a fallback.
    fileJobs.get('hash-algo')?.abort();
    serial.set('hash-algo',(serial.get('hash-algo')||0)+1);
    clearOutputs('hash-algo',['result']);
    try {
      if(!['digest','hmac'].includes(action))throw fail('不支持的摘要操作，未执行计算。','hashMode');
      return hashOptions(action);
    }catch(e){errorAt('hash-algo',e);throw e;}
  }
  async function hashKey(settings) {
    if(settings.mode!=='HMAC')return new Uint8Array();
    const key=await read('hash-algo','key');
    if(settings.emptyKey&&key.length)throw fail('已选择0字节Key，但Key字段仍有数据；未忽略该数据。','key');
    if(!key.length&&!settings.emptyKey&&!file('hash-algo','key')&&!(stored('hash-algo','key')?.bytes instanceof Uint8Array))throw fail('请填写HMAC Key，或明确选择0字节Key。','key');
    return key;
  }
  computeHashResult=async(action='digest')=>{
    const step=learningTrace('hash-algo');
    const s=prepareHash(action),inputs=['input',...(s.mode==='HMAC'?['key']:[]),...(s.saltMode!=='不使用'?['salt']:[])];
    return guarded('hash-algo',inputs,['result'],async current=>{
      let value=await read('hash-algo','input',128*1048576);const key=await hashKey(s),salt=s.saltMode==='不使用'?new Uint8Array():await read('hash-algo','salt');
      if(s.saltMode==='前置')value=concatByteArrays([salt,value]);if(s.saltMode==='后置')value=concatByteArrays([value,salt]);
      step({title:'组织首轮消息',formula:s.saltMode==='前置'?'M₁ = Salt || M':s.saltMode==='后置'?'M₁ = M || Salt':'M₁ = M',principle:'编码先还原为字节；盐值仅加入第1轮，后续轮直接使用上一轮摘要字节。',values:[{label:'首轮消息 M₁',bytes:value},{label:'迭代次数',text:String(s.iterations)}]});
      const internalStep=globalThis.WorkspaceDigestCore?.SUPPORTED_ALGORITHMS.includes(s.algorithm)&&step.context.token!=null&&typeof globalThis.WorkspaceDigestCore?.createHasher==='function'
        ? entry=>step({...entry,title:`${s.mode==='HMAC'?'HMAC首轮内部摘要':'摘要首轮'} · ${entry.title}`}):null;
      step({title:'摘要内部步骤采集范围',formula:s.mode==='HMAC'?'首轮内部流 = ipad || M₁':'首轮内部流 = M₁',principle:internalStep?'记录首轮真实输入流的首个实际分组、对应算法的内部轮次及本次填充和最终链接值；HMAC首块是ipad，不是文件或消息原文。后续分组和迭代照常计算，仅省略逐轮展开。':'本页保留现有摘要引擎；当前未采集此算法的压缩内部状态，不以另算示例补充。实际输入和各轮输出仍来自本次计算。',values:[{label:'实际迭代次数',text:String(s.iterations)},{label:'内部逐轮展开范围',text:internalStep?'第1轮的首个实际压缩分组':'未采集'}]});
      const size=C.hashLengths[s.algorithm];
      for(let i=0;i<s.iterations;i++){
        if(i%32===0){await waitForUiPaint();current();}
        const output=s.mode==='HMAC'?await hmacDigestBytes(s.algorithm,key.slice(),value,{...step.context,current,onDigestStep:i===0?internalStep:null}):await computeHashDigestBytes(s.algorithm,value,{current,onStep:i===0?internalStep:null});
        if(!(output instanceof Uint8Array)||output.length!==size)throw fail('摘要引擎返回类型或长度与所选算法不一致，未继续迭代。','result');
        step({title:`第${i+1}轮${s.mode==='HMAC'?'HMAC':'摘要'}`,formula:s.mode==='HMAC'?'Rᵢ = HMAC(K, Mᵢ)':'Rᵢ = H(Mᵢ)',principle:i?'本轮输入为上一轮原始结果字节，不是Hex或Base64文本。':'本轮对实际首轮消息计算。',values:[{label:'本轮输入',bytes:value},{label:`R${i+1}`,bytes:output}]});
        value=new Uint8Array(output);current();
      }
      current();return completion(encodedResults('hash-algo',{result:value},current),`${s.algorithm}${s.mode==='HMAC'?' HMAC':''} · ${s.iterations}次 · ${s.saltMode==='不使用'?'不使用盐值':`首轮盐值${s.saltMode}`}。`);
    });
  };
  const oldStream=computeStreamCipherResult;
  computeStreamCipherResult=async action=>{
    const step=learningTrace('stream-cipher');
    const algorithm=option('algorithm')||'ZUC-128';
    if(/^ZUC-/.test(algorithm))return oldStream(action);
    if(!['encrypt','decrypt'].includes(action))throw fail('此算法没有通用MAC操作。','algorithm');
    const selected=option('streamDecryptSource')||'消息框';
    if(!['消息框','结果框'].includes(selected))throw fail('请选择明确的解密来源。','streamDecryptSource');
    const source=action==='decrypt'&&selected==='结果框'?'result':'input',dest=source==='result'?'input':'result';
    return guarded('stream-cipher',['key',source,...(algorithm==='RC4'?[]:['iv'])],[dest],async current=>{
      const key=await read('stream-cipher','key',256),input=await read('stream-cipher',source),iv=algorithm==='RC4'?new Uint8Array():await read('stream-cipher','iv',12);
      const counter=algorithm==='RC4'?'0':fieldValue('streamCounter')||'0';
      current();const output=await C.stream(algorithm,key,iv,input,counter,current,step);current();
      return completion(encodedResults('stream-cipher',{[dest]:output},current),`${algorithm} · 来源${source==='result'?'结果框':'消息框'} · ${input.length}字节${algorithm==='RC4'?'':` · 初始块${counter}`}。`);
    });
  };
  const oldValidate=typeof validateGenericTool==='function'?validateGenericTool:null;
  if(oldValidate)validateGenericTool=(config,action,id='')=>{
    if(['mac','ccm','hash-algo'].includes(id)||id==='stream-cipher'&&!/^ZUC-/.test(option('algorithm')||'ZUC-128'))return [];
    return oldValidate(config,action,id);
  };
  const wp=globalThis.WorkspaceProductivity;
  async function fileHashCompute(ctx) {
    const step=learningTrace('hash-algo');
    const record=wp?.getInputFile?.('hash-algo','input');
    if(!record||!['digest','hmac'].includes(ctx.action))return ctx.computeOriginal();
    const s=prepareHash(ctx.action);
    const core=globalThis.WorkspaceDigestCore,algorithm=core?.normalizeAlgorithm(s.algorithm);
    if(!core?.SUPPORTED_ALGORITHMS.includes(algorithm)) {
      if(record.size<=128*1048576)return ctx.computeOriginal();
      throw fail('此算法完整文件处理上限128 MiB；未截取或更换算法。','input');
    }
    return guarded('hash-algo',['input',...(s.mode==='HMAC'?['key']:[]),...(s.saltMode==='不使用'?[]:['salt'])],['result'],async current=>{
      const key=await hashKey(s),salt=s.saltMode==='不使用'?new Uint8Array():await read('hash-algo','salt');current();
      fileJobs.get('hash-algo')?.abort();
      const controller=new AbortController(),signal=wp.operationSignal(ctx.task),abort=()=>controller.abort();
      fileJobs.set('hash-algo',controller);signal.addEventListener('abort',abort,{once:true});if(signal.aborted)abort();
      try {
        const result=await wp.runWorkerTask('hashFile',{file:record.file,algorithm,mode:s.mode==='HMAC'?'hmac':'digest',saltMode:({'前置':'prefix','后置':'suffix'})[s.saltMode]||'none',salt,key,iterations:s.iterations,learningTrace:step.context.token!=null},{signal:controller.signal,timeoutMs:20*60*1000,onProgress(progress){try{current();wp.reportTaskProgress(ctx.task,progress,`${algorithm} · 完整文件`);}catch{controller.abort();}}});
        current();
        if(controller.signal.aborted)throw Object.assign(Error('摘要任务已取消。'),{name:'AbortError'});
        // This later-registered handler replaces workspace-hash-integration;
        // enforce the same complete-job result contract here as well.
        const size=core.HASH_LENGTHS[algorithm];
        const mode=s.mode==='HMAC'?'hmac':'digest',saltMode=({'前置':'prefix','后置':'suffix'})[s.saltMode]||'none';
        if(!result||result.fileSize!==record.size||result.algorithm!==algorithm||result.mode!==mode||result.saltMode!==saltMode||result.iterations!==s.iterations||typeof result.digestHex!=='string'||result.digestHex.length!==size*2||!/^[0-9a-f]+$/i.test(result.digestHex))throw fail('后台摘要的文件、参数或摘要长度与本次任务不一致，未报告完整处理。','result');
        const bytes=wp.decodeHex(result.digestHex);
        if(core.bytesToBase64(bytes)!==result.digestBase64)throw fail('后台摘要Hex与Base64不是同一份结果。','result');
        for(const item of result.learningSteps||[])step(item);
        if(Number.isSafeInteger(result.learningOmitted)&&result.learningOmitted>0)learning('skip','hash-algo',result.learningOmitted,step.context.token);
        return {...completion(encodedResults('hash-algo',{result:bytes},current),`${algorithm}${s.mode==='HMAC'?' HMAC':''} · 完整${record.size}字节 · ${s.iterations}次 · ${s.saltMode==='不使用'?'不使用盐值':`首轮盐值${s.saltMode}`}。`),inputCoverage:{fileName:record.name,fileBytes:record.size,complete:true,algorithm,mode:s.mode,iterations:s.iterations,saltMode:s.saltMode}};
      }finally{signal.removeEventListener('abort',abort);if(fileJobs.get('hash-algo')===controller)fileJobs.delete('hash-algo');}
    });
  }
  if(wp?.integratedHandlers?.has('hash-algo'))wp.integratedHandlers.set('hash-algo',{compute:fileHashCompute,clear:()=>{fileJobs.get('hash-algo')?.abort();serial.set('hash-algo',(serial.get('hash-algo')||0)+1);}});
  globalThis.WorkspaceCryptoContractUi=Object.freeze({hashOptions,hashKey,read,encodedResults,computeCcm,begin,clearOutputs,fileHashCompute});
  if(!hasDom)return;

  const oldConfig=toolConfigFor;
  toolConfigFor=id=>{
    const conf=oldConfig(id);if(!conf)return conf;
    if(id==='mac')return {...conf,fields:[...conf.fields,specField('expectedMac','待校验MAC','请输入待校验MAC','校验读取此处；本次计算值在结果框显示。',{control:'input',simple:true,segments:['十六进制','Base64'],active:'十六进制',required:false})]};
    if(id==='stream-cipher')return {...conf,fields:[...conf.fields,specField('streamCounter','初始块计数器','0','仅ChaCha20/Salsa20使用，十进制；不代表字节偏移。',{control:'input',segments:['十进制'],active:'十进制',defaultValue:'0',simple:true,required:false})],options:[...conf.options,selectOptionGroup('streamDecryptSource','解密来源',['消息框','结果框'],'消息框')]};
    if(id==='hash-algo')return {...conf,options:[...conf.options,selectOptionGroup('hashKeyPresence','HMAC Key状态',['输入Key','明确0字节Key'],'输入Key')],fields:conf.fields.map(f=>f.id==='input'?{...f,required:false}:f)};
    return conf;
  };
  const setText=(e,text)=>{if(e&&e.textContent!==text)e.textContent=text;};
  function smallHelp(f,text){const h=f?.querySelector('.field-help');if(h){h.dataset.defaultHelp=text;if(!h.classList.contains('error'))setText(h,text);}}
  function disclosure(p) {
    let d=p.querySelector('.crypto-contract-details');if(d)return d;
    d=document.createElement('details');d.className='crypto-contract-details';
    const s=document.createElement('summary');s.textContent='参数与兼容设置';d.append(s);
    const body=document.createElement('div');body.className='crypto-contract-detail-body';d.append(body);
    const note=document.createElement('p');note.className='crypto-contract-rule';body.append(note);
    const anchor=p.querySelector('.tool-options,.algorithm-row');if(anchor)anchor.after(d);else p.prepend(d);
    return d;
  }
  function optionControl(p,id,label,values,initial) {
    let node=p.querySelector(`[data-option-id="${id}"]`);if(node)return node;
    node=document.createElement('div');node.className='tool-option';node.dataset.optionId=id;
    const l=document.createElement('span');l.textContent=label;
    const select=document.createElement('select');select.className='option-select';select.setAttribute('aria-label',label);
    for(const value of values)select.append(new Option(value,value));
    select.value=typeof savedOptionValue==='function'?savedOptionValue(id,initial,p.dataset.toolId):initial;
    if(!values.includes(select.value))select.value=initial;
    node.append(l,select);disclosure(p).querySelector('.crypto-contract-detail-body').append(node);return node;
  }
  function move(body,node){if(node&&node.parentNode!==body)body.append(node);}
  function mount() {
    const p=document.querySelector('.tool-page[data-tool-id]');if(!p||!managed.has(p.dataset.toolId))return;
    const id=p.dataset.toolId; p.classList.add('crypto-contract-page');
    const d=disclosure(p),body=d.querySelector('.crypto-contract-detail-body'),rule=body.querySelector('.crypto-contract-rule');
    if(id==='gcm') {
      const tag=field(p,'tag'),segments=tag?.querySelector('.segmented');
      const legacy=/^(\d+)\s*字节$/.exec(getActiveSegment(tag)||'')?.[1]||'16';
      optionControl(p,'gcmTagLength','Tag长度（字节）',C.TAGS.map(String),legacy);
      optionControl(p,'gcmMessagePresence','消息状态',['按输入判断','已提供（允许0字节）'],'按输入判断');
      if(segments&&!segments.dataset.cryptoTagEncoding) {
        const value=formControl(tag)?.value||'',base64=value.trim()&&!/^[\da-f\s]*$/i.test(value);
        segments.replaceChildren(...['十六进制','Base64'].map((label,i)=>{const b=document.createElement('button');b.type='button';b.className='segment'+((base64?i===1:i===0)?' active':'');b.textContent=label;return b;}));
        segments.dataset.cryptoTagEncoding='1';updateByteCount(tag);rememberFieldState(tag,'gcm');
      }
      smallHelp(field(p,'iv'),'默认生成12字节；其他非空IV可核验，本页最多65536字节。');
      smallHelp(tag,`只填Tag，当前${option('gcmTagLength')||16}字节；Hex或Base64在此单独选择。`);
      setText(rule,'一次输入是一个GCM消息。空格和换行是字符串的实际字节；空消息请明确选择。4/8字节短Tag仅用于已有配置的核验。');
    } else if(id==='ccm') {
      let length=null;try{length=bytesFromField('nonce').length;}catch{}
      const limit=length>=7&&length<=13?(length===13?65535:1048576):null;
      smallHelp(field(p,'nonce'),limit===null?'需要7至13字节Nonce。':`当前${length}字节Nonce；本配置消息上限${limit.toLocaleString()}字节。`);
      setText(rule,'密文与Tag分开输入；鉴别通过后才返回明文。不能显示为UTF-8时，原始字节按Hex保留。AAD上限1 MiB。');
    } else if(id==='hash-algo') {
      move(body,p.querySelector('[data-option-id="hashKeyPresence"]'));
      move(body,field(p,'iterations'));
      const salt=field(p,'salt'),used=option('saltMode')!=='不使用'&&!!option('saltMode');if(salt)salt.hidden=!used;
      setText(rule,'迭代次数必须为1至100000整数；每轮使用上轮原始摘要字节。盐值仅首轮使用。不使用盐值时不读取旧盐值。');
    } else if(id==='mac') {
      const alg=option('algorithm')||'SM4-CMAC';
      const needed=new Set(['key',...(['EMAC','ANSI-retail-MAC'].includes(alg)?['key2']:[]),...(alg==='ANSI-retail-MAC'?['key3']:[]),...(['CBC-MAC','MacDES'].includes(alg)?['iv']:[])]);
      for(const name of ['key','key2','key3','iv']) { const f=field(p,name);if(f){f.hidden=!needed.has(name);if(needed.has(name))f.classList.remove('is-hidden');} }
      for(const name of ['key','key2','key3']) {
        const f=field(p,name);if(!f)continue;
        if(name==='key3'&&alg==='ANSI-retail-MAC')f.classList.remove('is-hidden');
        smallHelp(f,alg==='ANSI-retail-MAC'?`${({key:'K1',key2:'K2',key3:'K3'})[name]}：8字节${name==='key3'?'，可省略；省略时使用K1':''}。`:alg==='EMAC'?`${({key:'K1',key2:'K2',key3:'K3'})[name]}：16/24/32字节，独立校验，不重新平分。`:alg==='SM4-CMAC'?'16字节Key。':'按当前算法填写Key。');
      }
      setText(rule,alg==='EMAC'?'先使用K1计算AES-CBC-MAC，再由K2执行一次AES加密。两把Key分别使用；不退回其他算法。':alg==='ANSI-retail-MAC'?'K1/K2/K3分别为8字节；省略K3时使用K1。待校验MAC不会被本次计算值覆盖。':'待校验MAC与本次结果分开。C.4使用长度块后补零，不使用80标记。MacDES表示DES/3DES-CBC-MAC兼容配置。');
    } else {
      const algorithm=option('algorithm')||'ZUC-128',zuc=/^ZUC-/.test(algorithm);
      const source=p.querySelector('[data-option-id="streamDecryptSource"]');if(source){source.hidden=zuc;move(body,source);}
      const counter=field(p,'streamCounter');if(counter){counter.hidden=zuc||algorithm==='RC4';move(body,counter);}
      const iv=field(p,'iv');if(iv)iv.hidden=algorithm==='RC4';
      const macButton=p.querySelector('[data-run="mac"]');
      if(macButton&&!zuc){if(!macButton.dataset.cryptoStreamDisabled)macButton.dataset.cryptoStreamDisabled=macButton.disabled?'was-disabled':'was-enabled';macButton.disabled=true;}
      else if(macButton?.dataset.cryptoStreamDisabled){const disabled=macButton.dataset.cryptoStreamDisabled==='was-disabled';if(macButton.dataset.releaseIntegrityDisabled){macButton.dataset.releaseIntegrityWasDisabled=disabled?'1':'0';macButton.disabled=true;}else if(typeof activeOperation==='undefined'||!activeOperation)macButton.disabled=disabled;delete macButton.dataset.cryptoStreamDisabled;}
      setText(rule,zuc?'ZUC继续使用配套原生引擎及原有来源/消息状态检查。':`${algorithm}不提供鉴别；解密只读取明确选择的来源，不根据空白内容猜测。${algorithm==='RC4'?'不读取IV。':`初始块计数器为${algorithm==='ChaCha20'?32:64}位十进制整数，越界拒绝，不回绕。`}`);
    }
  }
  // Hash output selectors change a view, not the message being hashed.
  // Only reuse a computed record while its displayed value still matches.
  function hashOutputFormat(event) {
    const button=event.target.closest?.('.segment');
    const f=button?.closest('[data-field-id="result"]');
    const p=f?.closest('.tool-page[data-tool-id="hash-algo"]');
    if(!p||isAux(button))return false;
    if(button.disabled||button.classList.contains('active')) {
      event.preventDefault();event.stopImmediatePropagation();return true;
    }
    const control=formControl(f),saved=outputRecords.get(f);
    const matching=saved&&control?.value===saved.text&&getActiveSegment(f)===saved.format;
    // User-edited or unrelated historical text retains the ordinary field
    // interpretation behavior; never restore an older computed digest over it.
    if(!matching&&control?.value)return false;
    event.preventDefault();event.stopImmediatePropagation();
    const format=button.textContent.trim();
    let text='';
    try { if(matching)text=encodeBytes(saved.bytes,format); }
    catch(e) {
      if(typeof setOperationStatus==='function')setOperationStatus('warn',`摘要显示编码未切换：${e.message} 原结果及编码已保留。`);
      return true;
    }
    publishing=true;
    try {
      setFieldSegmentActive(f,format);
      if(matching) {
        setFieldValue('result',text);
        outputRecords.set(f,{...saved,format,text});
      }
      if(typeof updateByteCount==='function')updateByteCount(f);
      if(typeof rememberFieldState==='function')rememberFieldState(f,'hash-algo');
      document.dispatchEvent(new CustomEvent('workspace:output-changed',{detail:{pageId:'hash-algo',fieldId:'result'}}));
    }finally{publishing=false;}
    return true;
  }
  function change(e) {
    if(publishing||isAux(e.target))return;
    const p=e.target.closest?.('.tool-page[data-tool-id]');if(!p||!managed.has(p.dataset.toolId))return;
    if(!relevantField(p,e.target))return;
    const segment=e.type==='click'?e.target.closest?.('.segment'):null;
    if(p.dataset.toolId==='hash-algo'&&segment&&(segment.disabled||segment.classList.contains('active')))return;
    rev.set(p,(rev.get(p)||0)+1);fileJobs.get(p.dataset.toolId)?.abort();
    for(const f of p.querySelectorAll('[data-field-id]'))outputRecords.delete(f);
    if(e.target.dataset?.cryptoContractError){e.target.removeAttribute('aria-invalid');delete e.target.dataset.cryptoContractError;}
    schedule();
  }
  function mutations(records) {
    // Child removal invalidates old jobs, including detach/reattach (A->B->A).
    for(const r of records)for(const n of r.removedNodes){if(n.nodeType!==1||isAux(r.target))continue;for(const id of managed){if(n.matches?.(`.tool-page[data-tool-id="${id}"]`)||n.querySelector?.(`.tool-page[data-tool-id="${id}"]`)){serial.set(id,(serial.get(id)||0)+1);if(id==='hash-algo')fileJobs.get(id)?.abort();}}}
  }
  function flushHost(){if(hostObserver)mutations(hostObserver.takeRecords());}
  function schedule(){if(scheduled)return;scheduled=true;queueMicrotask(()=>{scheduled=false;mount();});}
  document.addEventListener('workspace:input-changed',e=>{if(publishing)return;const id=e.detail?.pageId,p=page(id);if(p&&managed.has(id)){if(e.detail?.fieldId&&roleScopes.has(p)&&!roleScopes.get(p).has(e.detail.fieldId))return;rev.set(p,(rev.get(p)||0)+1);fileJobs.get(id)?.abort();schedule();}});
  document.addEventListener('input',change,true);document.addEventListener('change',change,true);
  document.addEventListener('click',e=>{if(hashOutputFormat(e))return;if(e.target.closest?.('.segment,[data-run="clear"],[data-run="clean"]'))change(e);schedule();},true);
  if(typeof render==='function'){const previous=render;render=function(...args){const value=previous.apply(this,args);mount();return value;};}
  if(typeof renderContent==='function'){const previous=renderContent;renderContent=function(...args){const value=previous.apply(this,args);mount();return value;};}
  const host=document.getElementById('content');if(host){hostObserver=new MutationObserver(records=>{mutations(records);schedule();});hostObserver.observe(host,{childList:true,subtree:true});}
  mount();
})();
