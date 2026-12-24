/* File queues and portable manifests; all digest/HMAC arithmetic stays in the
 * existing incremental hashFile worker. Paths are associations, never disk IO. */
((scope) => {
  'use strict';
  const SCHEMA='oct.file-digest-manifest.v1', MAX_FILE_BYTES=2*1024*1024*1024, MAX_ITEMS=1000;
  const LENGTHS=Object.freeze({SM3:32,'SHA-256':32,'SHA-384':48,'SHA-512':64,'SHA-1':20,MD5:16});
  const SUPPORTED_ALGORITHMS=Object.freeze(Object.keys(LENGTHS));
  // One budget belongs to the whole batch, including mixed-manifest algorithms.
  // It limits observations only; every selected byte is still hashed in full.
  const BATCH_LEARNING_STEPS=192,BATCH_LEARNING_CHARS=256*1024;
  const batchLearning=input=>typeof input.onStep==='function'?{steps:0,chars:0,observedFiles:0,unobservedFiles:0,omittedSteps:0}:null;
  function finishLearning(input,budget){if(!budget)return;emit(input.onStep,{title:'本批学习记录采集范围',formula:'完整摘要计算范围与内部过程的展示预算分别统计',principle:'每个文件均按完整原始字节计算。内部过程只保留整批预算内的真实观察值；未采集内部过程的文件不推算其轮次数，完整摘要仍在每项结果中。',values:[{label:'采集过内部过程的文件/算法组合数',text:String(budget.observedFiles)},{label:'未采集内部过程的文件/算法组合数',text:String(budget.unobservedFiles)},{label:'保留的内部步骤数',text:String(budget.steps)},{label:'已观察但超预算未保留的步骤数',text:String(budget.omittedSteps)}]});}
  const active=new WeakSet();
  const fail=(message,code='INVALID_PARAMETERS')=>Object.assign(new Error(message),{code});
  const abort=()=>new DOMException('文件任务已取消；未完成项没有摘要。','AbortError');
  const check=signal=>{if(signal?.aborted)throw abort();};
  const emit=(fn,...args)=>{try{fn?.(...args);}catch{/* Presentation must not alter a file result. */}};
  const isObject=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
  function algorithm(value='SHA-256'){
    if(typeof value!=='string'||!value.trim())throw fail('请选择有效的摘要算法。');
    const name=scope.WorkspaceDigestCore?.normalizeAlgorithm(value)||value;
    if(!Object.hasOwn(LENGTHS,name))throw fail(`文件摘要不支持 ${name}。`,'UNSUPPORTED_HASH');
    return name;
  }
  function bytes(value,label){
    if(value===undefined)throw fail(`${label}未提供。`);
    try{return new Uint8Array(scope.WorkspaceDigestCore.toBytes(value));}
    catch{throw fail(`${label}必须是有效的原始字节。`);}
  }
  function expected(value,name){
    if(value===undefined||value===null||value==='')return null;
    if(typeof value!=='string')throw fail('预期摘要必须是十六进制文本。');
    const hex=value.trim().replace(/^0x/i,'').replace(/\s/g,'').toLowerCase();
    if(hex.length!==LENGTHS[name]*2||!/^[0-9a-f]+$/.test(hex))throw fail(`${name}预期摘要应为${LENGTHS[name]*2}个十六进制字符。`,'INVALID_EXPECTED_DIGEST');
    return hex;
  }
  function options(input={}){
    if(!isObject(input))throw fail('文件摘要参数无效。');
    const name=algorithm(input.algorithm),mode=input.mode===undefined?'digest':input.mode;
    if(!['digest','hmac'].includes(mode))throw fail('摘要模式必须为 digest 或 hmac。');
    const key=mode==='hmac'?bytes(input.key,'HMAC密钥'):new Uint8Array();
    if(key.length>16*1024*1024)throw fail('HMAC密钥超过现有16 MiB参数上限。');
    if(input.signal!==undefined&&(!input.signal||typeof input.signal.aborted!=='boolean'||typeof input.signal.addEventListener!=='function'))throw fail('取消信号无效。');
    if(input.runHash!==undefined&&typeof input.runHash!=='function')throw fail('摘要执行器无效。');
    return {...input,algorithm:name,mode,key,expectedHex:expected(input.expectedHex,name)};
  }
  function validateFile(file){
    if(!(file instanceof Blob)||!Number.isSafeInteger(file.size)||file.size<0)throw fail('请选择实际本地文件。','INVALID_FILE');
    if(file.size>MAX_FILE_BYTES)throw fail('文件超过现有分块摘要的2 GiB上限。','FILE_TOO_LARGE');
    return file;
  }
  function filePath(value){
    if(typeof value!=='string'||!value||value.includes('\0'))throw fail('文件相对路径不能为空或包含NUL。','INVALID_PATH');
    // No case folding or Unicode normalization: distinct source names stay distinct.
    return value.replace(/\\/g,'/');
  }
  function createQueue(files){
    if(!files||typeof files[Symbol.iterator]!=='function')throw fail('文件队列必须可逐项读取。');
    const values=Array.from(files);if(values.length>MAX_ITEMS)throw fail(`每批最多${MAX_ITEMS}项文件。`,'QUEUE_LIMIT');
    const ids=new Set();
    return {version:1,items:values.map((value,index)=>{
      const record=value instanceof Blob?{file:value}:value,file=record?.file;
      if(!(file instanceof Blob)||!Number.isSafeInteger(file.size))throw fail(`第${index+1}项不是实际文件。`,'INVALID_FILE');
      const name=String(record.name??file.name??'未命名文件'),path=filePath(record.path??(file.webkitRelativePath||name));
      const id=record.id===undefined?`file-${index+1}`:record.id;
      if(typeof id!=='string'||!id||ids.has(id))throw fail('文件条目编号为空或重复。','DUPLICATE_ID');ids.add(id);
      return {id,file,name,path,size:file.size,lastModified:Number.isSafeInteger(file.lastModified)?file.lastModified:null,status:'pending',digestHex:null,digestBase64:null,algorithm:null,mode:null,verification:'not-checked',expectedHex:null,error:null,result:null,results:[]};
    })};
  }
  function validateQueue(queue){
    if(!queue||queue.version!==1||!Array.isArray(queue.items)||queue.items.length>MAX_ITEMS)throw fail('文件队列结构无效。');
    const ids=new Set();for(const item of queue.items){if(!item||typeof item.id!=='string'||!item.id||ids.has(item.id)||!(item.file instanceof Blob)||item.size!==item.file.size||typeof item.name!=='string'||filePath(item.path)!==item.path)throw fail('文件条目或来源关联无效。');ids.add(item.id);}
    return queue;
  }
  function clearItem(item){Object.assign(item,{status:'pending',digestHex:null,digestBase64:null,algorithm:null,mode:null,verification:'not-checked',expectedHex:null,error:null,result:null,results:[]});}
  function assignResult(item,result){Object.assign(item,{status:'completed',digestHex:result.digestHex,digestBase64:result.digestBase64,algorithm:result.algorithm,mode:result.mode,verification:result.verification,expectedHex:result.expectedHex,error:null,result});item.results.push(result);}
  function itemError(item,error){item.status=error?.name==='AbortError'?'cancelled':'error';item.error={code:error?.code||error?.name||'FILE_DIGEST_FAILED',message:error?.message||String(error)};}
  function sourceGuard(queue,item){const file=item.file,path=item.path,size=item.size;return ()=>{if(item.file!==file||item.path!==path||item.size!==size||!queue.items.includes(item))throw fail('文件或来源路径已变化，未采用旧摘要。','SOURCE_CHANGED');};}
  async function digestFile(file,input={},learningBudget=null){
    const opts=options(input);validateFile(file);check(opts.signal);
    const run=opts.runHash||((payload,request)=>{
      if(typeof scope.WorkspaceProductivity?.runWorkerTask!=='function')throw fail('文件摘要后台线程不可用。','WORKER_UNAVAILABLE');
      return scope.WorkspaceProductivity.runWorkerTask('hashFile',payload,{...request,timeoutMs:20*60*1000});
    });
    const collect=typeof opts.onStep==='function'&&(!learningBudget||learningBudget.steps<BATCH_LEARNING_STEPS&&learningBudget.chars<BATCH_LEARNING_CHARS);
    let response;try{response=await run({file,algorithm:opts.algorithm,mode:opts.mode,key:opts.key,saltMode:'none',iterations:1,learningTrace:collect},{signal:opts.signal,onProgress:p=>{if(!opts.signal?.aborted)emit(opts.onProgress,Math.max(0,Math.min(1,Number(p)||0)));}});}catch(error){check(opts.signal);throw error;}
    check(opts.signal);
    const hex=response?.digestHex;
    if(!response||response.fileSize!==file.size||response.algorithm!==opts.algorithm||response.mode!==opts.mode||response.saltMode!=='none'||response.iterations!==1||typeof hex!=='string'||hex.length!==LENGTHS[opts.algorithm]*2||!/^[0-9a-f]+$/i.test(hex)||typeof response.digestBase64!=='string')throw fail('摘要结果与本次文件、算法或长度不一致。','HASH_RESULT_MISMATCH');
    const digest=Uint8Array.from(hex.match(/../g),pair=>parseInt(pair,16));
    if(scope.WorkspaceDigestCore.bytesToBase64(digest)!==response.digestBase64)throw fail('摘要Hex与Base64结果不一致。','HASH_RESULT_MISMATCH');
    const result={...response,digestHex:hex.toLowerCase(),expectedHex:opts.expectedHex,verification:opts.expectedHex===null?'not-checked':hex.toLowerCase()===opts.expectedHex?'matched':'mismatched'};
    if(learningBudget){
      const retained=[];let omitted=Number.isSafeInteger(response.learningOmitted)&&response.learningOmitted>0?response.learningOmitted:0;
      if(collect)learningBudget.observedFiles++;else learningBudget.unobservedFiles++;
      for(const step of response.learningSteps||[]){
        const chars=String(step.title||'').length+String(step.formula||'').length+String(step.principle||'').length+(step.values||[]).reduce((n,v)=>n+String(v.label||'').length+(v.bytes instanceof Uint8Array?v.bytes.length*2:String(v.text||'').length),0);
        if(learningBudget.steps>=BATCH_LEARNING_STEPS||learningBudget.chars+chars>BATCH_LEARNING_CHARS){omitted++;continue;}
        retained.push(step);learningBudget.steps++;learningBudget.chars+=chars;
      }
      // Do not retain an unbounded per-file copy behind the bounded UI record.
      result.learningSteps=retained;result.learningOmitted=omitted;result.learningInternalCollected=collect;
      learningBudget.omittedSteps+=omitted;
    }
    for(const step of result.learningSteps||[])emit(opts.onStep,step,{itemId:opts.itemId,path:opts.path||file.name||'未命名文件',algorithm:opts.algorithm,mode:opts.mode});
    if(result.learningOmitted)emit(opts.onStep,{omittedSteps:result.learningOmitted,omissionReason:'实际文件摘要观察步骤超过记录预算；完整计算未省略文件字节。'},{itemId:opts.itemId,path:opts.path,algorithm:opts.algorithm,mode:opts.mode});
    return result;
  }
  function progress(opts,item,index,total){return p=>emit(opts.onProgress,{itemId:item.id,path:item.path,index,total,progress:p,loadedBytes:Math.floor(item.size*p),totalBytes:item.size});}
  async function runQueue(queue,input={}){
    validateQueue(queue);const opts=options(input);
    if(active.has(queue))throw fail('此文件队列仍在运行。','QUEUE_RUNNING');
    if(opts.expectedHex!==null&&queue.items.length!==1)throw fail('一个预期摘要只能对应一个文件；批量请按条目编号提供预期值。');
    const byId=input.expectedById===undefined?{}:input.expectedById;
    if(!isObject(byId)||Object.keys(byId).some(id=>!queue.items.some(item=>item.id===id)))throw fail('预期摘要关联了未知文件条目。');
    const expect=new Map(queue.items.map(item=>[item.id,expected(Object.hasOwn(byId,item.id)?byId[item.id]:opts.expectedHex,opts.algorithm)]));
    const learning=batchLearning(opts);active.add(queue);queue.items.forEach(clearItem);
    try{
      for(const [index,item]of queue.items.entries()){
        if(opts.signal?.aborted){item.status='not-run';emit(opts.onUpdate,queue,item);continue;}
        const current=sourceGuard(queue,item);item.status='running';emit(opts.onUpdate,queue,item);
        try{current();const result=await digestFile(item.file,{...opts,itemId:item.id,path:item.path,expectedHex:expect.get(item.id),onProgress:progress(opts,item,index,queue.items.length)},learning);current();assignResult(item,result);}
        catch(error){itemError(item,error);}
        emit(opts.onUpdate,queue,item);
      }
      queue.cancelled=Boolean(opts.signal?.aborted);if(!queue.cancelled)finishLearning(opts,learning);return queue;
    }finally{active.delete(queue);}
  }
  function validateManifest(manifest){
    if(!isObject(manifest)||manifest.schema!==SCHEMA||!Array.isArray(manifest.entries)||manifest.entries.length>MAX_ITEMS)throw fail('摘要清单版本或条目数量无效。','INVALID_MANIFEST');
    for(const entry of manifest.entries){
      if(!isObject(entry)||typeof entry.name!=='string'||filePath(entry.path)!==entry.path||!Number.isSafeInteger(entry.size)||entry.size<0||!['digest','hmac'].includes(entry.mode)||algorithm(entry.algorithm)!==entry.algorithm||expected(entry.digestHex,entry.algorithm)===null||entry.digestHex!==entry.digestHex.toLowerCase()||entry.digestHex!==expected(entry.digestHex,entry.algorithm))throw fail('摘要清单条目缺少精确路径、字节数、算法或完整摘要。','INVALID_MANIFEST');
    }
    if(manifest.omitted!==undefined&&(!Array.isArray(manifest.omitted)||manifest.omitted.some(item=>!item||typeof item.path!=='string'||typeof item.status!=='string')))throw fail('摘要清单未完成项记录无效。','INVALID_MANIFEST');
    return manifest;
  }
  function createManifest(queue){
    validateQueue(queue);const entries=[],omitted=[];
    for(const item of queue.items){const values=item.results?.length?item.results:item.status==='completed'&&item.result?[item.result]:[];
      for(const value of values)entries.push({path:item.path,name:item.name,size:item.size,algorithm:value.algorithm,mode:value.mode,digestHex:value.digestHex});
      if(item.status!=='completed')omitted.push({path:item.path,name:item.name,size:item.size,status:item.status,error:item.error?.message||''});
    }
    return validateManifest({schema:SCHEMA,createdAt:new Date().toISOString(),entries,omitted,notice:'完整原文件摘要或HMAC；相同摘要不构成签名或证书信任结论。HMAC密钥不包含在清单中。'});
  }
  const entryKey=entry=>JSON.stringify([entry.path,entry.algorithm,entry.mode]);
  function group(values,key){const map=new Map();values.forEach((item,index)=>{const k=key(item);if(!map.has(k))map.set(k,[]);map.get(k).push({item,index});});return map;}
  function plan(manifest,queue){
    validateManifest(manifest);validateQueue(queue);
    const files=group(queue.items,x=>x.path),entries=group(manifest.entries,entryKey),duplicates=[];
    for(const [path,items]of files)if(items.length>1)duplicates.push({source:'files',path,itemIds:items.map(x=>x.item.id)});
    for(const values of entries.values())if(values.length>1)duplicates.push({source:'manifest',path:values[0].item.path,algorithm:values[0].item.algorithm,mode:values[0].item.mode,entryIndexes:values.map(x=>x.index)});
    const rows=manifest.entries.map((entry,index)=>{
      const candidates=files.get(entry.path)||[],duplicate=candidates.length>1||entries.get(entryKey(entry)).length>1;
      return {entryIndex:index,path:entry.path,name:entry.name,size:entry.size,algorithm:entry.algorithm,mode:entry.mode,expectedHex:entry.digestHex,itemIds:candidates.map(x=>x.item.id),status:duplicate?'duplicate':!candidates.length?'missing':'not-computed',reason:duplicate?'相对路径或清单同算法条目重复，未任意选取文件。':!candidates.length?'未选择该相对路径的文件。':'尚未计算所需算法。',actualHex:null,actualSize:candidates.length===1?candidates[0].item.size:null};
    });
    const listed=new Set(manifest.entries.map(x=>x.path));
    for(const item of queue.items)if(!listed.has(item.path))rows.push({entryIndex:null,path:item.path,name:item.name,size:item.size,itemIds:[item.id],status:'unlisted',reason:'文件未列入清单。',actualHex:null,duplicate:files.get(item.path).length>1});
    return {schema:'oct.file-digest-verification.v1',createdAt:new Date().toISOString(),rows,duplicates,summary:{},cancelled:false,queue};
  }
  function summary(report){const counts={matched:0,mismatched:0,missing:0,unlisted:0,duplicate:0,'not-computed':0,error:0,cancelled:0};for(const row of report.rows)counts[row.status]=(counts[row.status]||0)+1;report.summary={...counts,duplicateGroups:report.duplicates.length};return report;}
  function compare(row,item,result){
    if(!result){row.status='not-computed';row.reason=`文件状态为${item.status}，没有所需算法的完整计算结果。`;return;}
    row.actualHex=result.digestHex;row.actualSize=item.size;
    row.status=item.size===row.size&&result.digestHex===row.expectedHex?'matched':'mismatched';
    row.reason=row.status==='matched'?'字节数和摘要一致。':item.size!==row.size?'文件字节数与清单不一致。':'摘要与清单不一致。';
  }
  function verifyManifest(manifest,queue){
    const report=plan(manifest,queue),byId=new Map(queue.items.map(item=>[item.id,item]));
    for(const row of report.rows)if(row.status==='not-computed'){const item=byId.get(row.itemIds[0]);const result=(item.results||[]).find(r=>r.algorithm===row.algorithm&&r.mode===row.mode)||(item.status==='completed'&&item.result?.algorithm===row.algorithm&&item.result?.mode===row.mode?item.result:null);compare(row,item,result);}
    return summary(report);
  }
  async function verifyFiles(manifest,queueOrFiles,input={}){
    const queue=queueOrFiles?.version===1?queueOrFiles:createQueue(queueOrFiles),report=plan(manifest,queue);
    if(!isObject(input))throw fail('清单核验参数无效。');
    // All configuration is validated before changing any prior queue result.
    const configKey=entry=>JSON.stringify([entry.algorithm,entry.mode]),configurations=new Map();for(const entry of manifest.entries)if(!configurations.has(configKey(entry)))configurations.set(configKey(entry),options({...input,algorithm:entry.algorithm,mode:entry.mode,expectedHex:null}));
    if(active.has(queue))throw fail('此文件队列仍在运行。','QUEUE_RUNNING');
    const learning=batchLearning(input);active.add(queue);queue.items.forEach(clearItem);
    const byId=new Map(queue.items.map(item=>[item.id,item])),cache=new Map();
    try{
      for(const row of report.rows){if(row.status!=='not-computed')continue;
        const item=byId.get(row.itemIds[0]),opts=configurations.get(configKey(row));
        if(input.signal?.aborted){item.status=item.results.length?'completed':'not-run';row.reason='已取消；此条目未执行。';emit(input.onUpdate,queue,item);continue;}
        const key=JSON.stringify([item.id,row.algorithm,row.mode]),current=sourceGuard(queue,item);item.status='running';emit(input.onUpdate,queue,item);
        try{
          current();let result=cache.get(key);if(!result){result=await digestFile(item.file,{...opts,itemId:item.id,path:item.path,expectedHex:row.expectedHex,onProgress:progress(input,item,row.entryIndex,manifest.entries.length)},learning);current();cache.set(key,result);assignResult(item,result);}
          compare(row,item,result);
        }catch(error){itemError(item,error);row.status=item.status==='cancelled'?'cancelled':'error';row.reason=item.error.message;}
        emit(input.onUpdate,queue,item);
      }
      for(const item of queue.items)if(item.status==='pending')item.status='not-run';
      report.cancelled=Boolean(input.signal?.aborted);queue.cancelled=report.cancelled;if(!report.cancelled)finishLearning(input,learning);return summary(report);
    }finally{active.delete(queue);}
  }
  function csvCell(value){return '"'+String(value??'').replace(/"/g,'""')+'"';}
  function csvRows(rows){return '\uFEFF'+rows.map(row=>row.map(csvCell).join(',')).join('\r\n')+'\r\n';}
  function parseCsv(text){
    const rows=[];let row=[],field='',quoted=false,closed=false;
    for(let i=0;i<text.length;i++){const c=text[i];if(quoted){if(c==='"'){if(text[i+1]==='"'){field+='"';i++;}else{quoted=false;closed=true;}}else field+=c;continue;}
      if(c==='"'&&!field&&!closed){quoted=true;continue;}
      if(c===','||c==='\n'||c==='\r'){row.push(field);field='';closed=false;if(c!==','){if(c==='\r'&&text[i+1]==='\n')i++;rows.push(row);row=[];}continue;}
      if(closed)throw fail('CSV引号后存在无效字符。','INVALID_MANIFEST');field+=c;
    }
    if(quoted)throw fail('CSV引号未闭合。','INVALID_MANIFEST');if(field||row.length||closed){row.push(field);rows.push(row);}return rows;
  }
  function manifestToJson(manifest){return JSON.stringify(validateManifest(manifest),null,2);}
  function manifestToCsv(manifest){validateManifest(manifest);return csvRows([['pathJson','nameJson','size','algorithm','mode','digestHex'],...manifest.entries.map(e=>[JSON.stringify(e.path),JSON.stringify(e.name),e.size,e.algorithm,e.mode,e.digestHex])]);}
  function parseManifest(text){
    if(typeof text!=='string'||text.length>8*1024*1024)throw fail('清单须为不超过8 MiB的JSON或CSV文本。','INVALID_MANIFEST');
    const source=text.replace(/^\uFEFF/,'').trim();
    if(source.startsWith('{'))return validateManifest(JSON.parse(source));
    const rows=parseCsv(source),header=['pathJson','nameJson','size','algorithm','mode','digestHex'];
    if(!rows.length||rows[0].length!==header.length||rows[0].some((v,i)=>v!==header[i]))throw fail('CSV须包含 pathJson,nameJson,size,algorithm,mode,digestHex 六列。','INVALID_MANIFEST');
    const entries=rows.slice(1).map(row=>{if(row.length!==6||!/^\d+$/.test(row[2]))throw fail('CSV列数或字节长度无效。','INVALID_MANIFEST');return {path:JSON.parse(row[0]),name:JSON.parse(row[1]),size:Number(row[2]),algorithm:row[3],mode:row[4],digestHex:row[5]};});
    return validateManifest({schema:SCHEMA,entries,omitted:[]});
  }
  function publicResults(value){
    if(value?.schema==='oct.file-digest-verification.v1'){const {queue,...report}=value;return report;}
    validateQueue(value);return {schema:'oct.file-digest-results.v1',createdAt:new Date().toISOString(),cancelled:Boolean(value.cancelled),items:value.items.map(({id,name,path,size,status,algorithm,mode,digestHex,digestBase64,expectedHex,verification,error,results})=>({id,name,path,size,status,algorithm,mode,digestHex,digestBase64,expectedHex,verification,error,results:results.map(r=>({algorithm:r.algorithm,mode:r.mode,digestHex:r.digestHex,digestBase64:r.digestBase64,verification:r.verification,expectedHex:r.expectedHex,chunks:r.chunks,fileSize:r.fileSize}))}))};
  }
  function resultsToJson(value){return JSON.stringify(publicResults(value),null,2);}
  function resultsToCsv(value){const report=publicResults(value),rows=report.rows||report.items;return csvRows([['pathJson','nameJson','size','algorithm','mode','status','digestHex','expectedHex','verification','errorJson'],...rows.map(r=>[JSON.stringify(r.path),JSON.stringify(r.name),r.size,r.algorithm||'',r.mode||'',r.status,r.digestHex||r.actualHex||'',r.expectedHex||'',r.verification||'',JSON.stringify(r.error?.message||r.reason||'')])]);}
  scope.WorkspaceFileDigestCore=Object.freeze({SUPPORTED_ALGORITHMS,MAX_FILE_BYTES,MAX_ITEMS,BATCH_LEARNING_STEPS,BATCH_LEARNING_CHARS,createQueue,digestFile,runQueue,verifyFiles,createManifest,validateManifest,parseManifest,manifestToJson,manifestToCsv,verifyManifest,resultsToJson,resultsToCsv});
})(globalThis);
