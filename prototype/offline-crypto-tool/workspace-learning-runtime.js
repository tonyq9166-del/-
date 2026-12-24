/* Passive invocation observer and action-local preflight selection.
 * The original function, Promise identity, result, exception and engine remain
 * authoritative. Lesson failures must never change a business operation. */
(() => {
  'use strict';
  const A=globalThis.WorkspaceActionContracts,C=globalThis.WorkspaceLearningCore;
  if(!A||!C||typeof document==='undefined')return;
  const records=new Map(),listeners=new Set(),chosen=new Map(),analysisPublications=new WeakMap(),matchedVerifications=new WeakMap(),formatPublications=new WeakMap(),publishingFormats=new WeakMap(),consumedInputs=new WeakMap(),recordGenerations=new WeakMap(),settledRecords=new WeakSet();let generation={},sequence=0,depth=0;
  const safe=(fn,fallback=null)=>{try{return fn();}catch{return fallback;}};
  // Bound newly collected lessons. Older workspace records remain intact and
  // are paged by the view; importing them must not silently discard evidence.
  const traceLimits=Object.freeze({maxSteps:512,maxValueBytes:65536,maxChars:2*1024*1024});
  const nonCalculation=action=>['export','export-report','save-output','save','download'].includes(action);
  function omit(record,count,reason) {
    if(!Number.isSafeInteger(count)||count<=0)return false;
    const total=(record.traceOmitted||0)+count;
    record.traceOmitted=Math.min(Number.MAX_SAFE_INTEGER,total);
    if(!Number.isSafeInteger(total))record.traceOmittedAtLeast=true;
    if(typeof reason==='string'&&reason.trim()){
      record.traceOmissionReasons||=[];
      const label=reason.slice(0,200);
      if(record.traceOmissionReasons.length<4&&!record.traceOmissionReasons.includes(label))record.traceOmissionReasons.push(label);
    }
    return true;
  }
  function appendStep(record,payload) {
    if(!record||!payload||typeof payload!=='object')return false;
    if(Object.hasOwn(payload,'omittedSteps'))return omit(record,payload.omittedSteps,payload.omissionReason);
    record.trace||=[];record.traceChars||=0;
    if(record.trace.length>=traceLimits.maxSteps||record.traceChars>=traceLimits.maxChars){omit(record,1);return false;}
    const text=(v,n=4000)=>String(v??'').slice(0,n);
    const step={title:text(payload.title,200),formula:text(payload.formula),principle:text(payload.principle),values:[]};
    step.omittedValues=Math.max(0,(Array.isArray(payload.values)?payload.values.length:0)-64);
    step.truncatedMetadata=['title','formula','principle'].filter(key=>String(payload[key]??'').length>step[key].length);
    for(const value of (Array.isArray(payload.values)?payload.values:[]).slice(0,64)){
      if(!value||typeof value!=='object')continue;
      const item={label:text(value.label,200),origin:'operation-step'};
      if(value.bytes instanceof Uint8Array){
        item.bytes=value.bytes.length;item.hex=Array.from(value.bytes.subarray(0,traceLimits.maxValueBytes),v=>v.toString(16).padStart(2,'0')).join('');
        item.truncated=value.bytes.length>traceLimits.maxValueBytes;
      }else if(value.text!==undefined){const source=String(value.text);item.text=source.slice(0,traceLimits.maxValueBytes*2);item.textTruncated=source.length>item.text.length;}
      else continue;
      step.values.push(Object.freeze(item));
    }
    const size=step.title.length+step.formula.length+step.principle.length+step.values.reduce((n,v)=>n+v.label.length+(v.hex||v.text||'').length,0);
    if(record.traceChars+size>traceLimits.maxChars){omit(record,1);return false;}
    record.traceChars+=size;record.trace.push(Object.freeze({...step,values:Object.freeze(step.values)}));return true;
  }
  const page=()=>document.querySelector('.tool-page[data-tool-id]');
  const local=(p,id)=>p?.querySelector(`[data-field-id="${id}"]`);
  const control=f=>f?.querySelector('textarea,input:not([type=file]),select');
  const auxiliary=e=>!!e?.closest?.('.wp-compare-panel,.wp-file-hash-panel,.wp-heavy-panel');
  const format=f=>safe(()=>getActiveSegment(f))||'字符串';
  const label=f=>String(f?.querySelector('.field-label span,.field-label')?.textContent||f?.dataset.fieldId||'').trim().slice(0,100);
  const notify=()=>{for(const fn of listeners)safe(fn);};
  function decode(value, f) {
    if(typeof decodeBytes==='function')return decodeBytes(value,f);
    // The app's pure decoder uses the same spelling compatibility as execution.
    // textFact bounds this work and preserves explicitly selected text verbatim.
    if(typeof bytesFromValue==='function')return bytesFromValue(value,f);
    throw Error('当前入口未提供纯解码器，未猜测字节表示。');
  }
  function fieldTextFact(value,f,base,decoder=decode) {
    const selected=f?.querySelector('.segmented .segment.active')?.textContent.trim();
    const numeric=[...(f?.querySelectorAll('.segmented .segment')||[])].some(s=>/^(十进制|二进制|八进制)$/.test(s.textContent.trim()));
    const explicit=!numeric&&/^(字符串|十六进制|Base64|PEM|UTF-8|URL编码)$/.test(selected||'');
    // Unformatted filters, counters and ordinary prose are text facts, not
    // invented byte inputs. ASN.1 retains its dedicated explicit parser below.
    return C.textFact(value,selected||'',explicit?decoder:null,base);
  }
  function optionsFor(p) {
    const options=Object.create(null);
    for(const node of p?.querySelectorAll('[data-option-id]')||[]){if(auxiliary(node))continue;const c=control(node),segment=node.querySelector('.segment.active');if(c)options[node.dataset.optionId]=c.value;else if(segment)options[node.dataset.optionId]=segment.textContent.trim();}
    for(const field of p?.querySelectorAll('[data-field-id]')||[]){if(auxiliary(field))continue;const c=control(field);if(c&&(c.tagName==='SELECT'||c.type==='number'))options[field.dataset.fieldId]=c.value;}
    // Some existing numeric settings are plain text inputs.
    for(const id of ['iterations','streamCounter','length','exporterLabel']){const c=control(local(p,id));if(c)options[id]=c.value;}
    if(p?.dataset.toolId==='attach-detach'&&typeof normalizedAttachTab==='function')options.attachTab=safe(()=>normalizedAttachTab())||'';
    if(p?.dataset.toolId==='point-compress')options.pointDecompressSource=String(control(local(p,'pointQ'))?.value||'').trim()?'pointQ':'point';
    return options;
  }
  function factsFor(p, contract, {outputs=false}={}) {
    const facts=Object.create(null),id=p?.dataset.toolId,wp=globalThis.WorkspaceProductivity;
    for(const f of p?.querySelectorAll('[data-field-id]')||[]){
      if(auxiliary(f)||Object.keys(facts).length>=128)continue;
      const name=f.dataset.fieldId,role=contract?.roles[name]||'context',base={label:label(f),role};
      if(role==='unused'){facts[name]={...base,note:'本次不参与，不读取或校验内容'};continue;}
      if(role==='output'&&!outputs){facts[name]={...base,note:'由本次操作产生；执行前不作输入检查'};continue;}
      const c=control(f)||f.querySelector('input[type=file]');if(!c)continue;
      if(role==='parameter'||c.tagName==='SELECT'||['number','checkbox'].includes(c.type)){facts[name]={...base,text:c.type==='checkbox'?String(c.checked):String(c.value).slice(0,200),origin:'current-parameter'};continue;}
      const retained=safe(()=>wp?.getInputFile?.(id,name)),picker=c.type==='file'?c:null;
      const selected=picker?[...(picker.files||[])]:[];
      if(!retained?.file&&selected.length>1){
        facts[name]={...base,source:selected.slice(0,8).map(f=>f.name).join('、'),fileCount:selected.length,
          fileBytes:selected.reduce((sum,f)=>sum+f.size,0),bytes:null,byteKind:'physical',origin:'file-metadata',
          note:'多个已选文件的物理长度合计；未读取文件或将其视为一个解码对象'};continue;
      }
      const file=retained?.file||selected[0];
      const stored=!file?safe(()=>typeof storedUploadForField==='function'?storedUploadForField(id,name):null):null;
      const prepared=file?safe(()=>wp?.preparedInputSource?.(id,name,file)):null;
      if(prepared?.bytes instanceof Uint8Array){facts[name]=C.byteFact(prepared.bytes,{...base,source:retained?.name||file.name,origin:'prepared-material'});continue;}
      if(file){facts[name]={...base,source:retained?.name||file.name,bytes:null,fileBytes:file.size,byteKind:'physical',origin:'file-metadata',note:'文件物理长度；学习区未重新读取文件，实际解码长度由执行入口通知'};continue;}
      if(stored?.bytes instanceof Uint8Array){facts[name]=C.byteFact(stored.bytes,{...base,source:stored.name,origin:'retained-material'});continue;}
      if(picker){facts[name]={...base,bytes:null,origin:'file-metadata',note:'尚未选择文件；未把空文件控件当作零字节输入'};continue;}
      const decodeCurrent=id==='asn1'&&name==='input'&&typeof normalizeAsn1Input==='function'
        ?(value,representation)=>normalizeAsn1Input({value,format:representation}).bytes:decode;
      facts[name]=fieldTextFact(c.value,f,base,decodeCurrent);
    }
    return facts;
  }
  function snapshot(p=page(),action=chosen.get(p?.dataset.toolId)||'') {
    if(!p)return null;
    const id=p.dataset.toolId,options=optionsFor(p),config=safe(()=>typeof toolConfigFor==='function'?toolConfigFor(id):null)||{};
    const contract=A.resolve(id,action,options,config),fields=factsFor(p,contract);
    for(const name of contract?.parameters||[])if(!fields[name]&&options[name]!==undefined){
      const group=p.querySelector(`[data-option-id="${name}"]`);
      fields[name]={label:String(group?.querySelector('span,label')?.textContent||name).slice(0,100),role:'parameter',text:String(options[name]).slice(0,200),origin:'current-parameter'};
    }
    return {pageId:id,title:safe(()=>globalThis.WorkspaceProductivity?.currentPageTitle?.())||id,action,options,contract,fields,
      alternatives:(config.actions||[]).filter(a=>Array.isArray(a)&&A.resolve(id,a[0],options,config)).map(a=>({action:a[0],label:a[1],contract:A.resolve(id,a[0],options,config)}))};
  }
  function watch(p,contract,selected=()=>null) {
    const relevant=e=>!auxiliary(e)&&(!contract||['input','optional','parameter'].includes(contract.roles[e.closest('[data-field-id]')?.dataset.fieldId||e.closest('[data-option-id]')?.dataset.optionId]));
    const items=[...p.querySelectorAll('input,textarea,select')].filter(relevant);
    // Strings are immutable; file objects are identity tokens. No File is read.
    const values=items.map(e=>[e.value,e.checked,[...(e.files||[])],e.closest('[data-field-id]')?format(e.closest('[data-field-id]')):null]);
    const sourceIds=[...(contract?.input||[]),...(contract?.optional||[])];
    const source=id=>[safe(()=>globalThis.WorkspaceProductivity?.getInputFile?.(p.dataset.toolId,id)?.file),safe(()=>typeof storedUploadForField==='function'?storedUploadForField(p.dataset.toolId,id):null)];
    const sources=sourceIds.map(source);
    return (written=[],approvedFormats=null)=>p.isConnected&&page()===p&&items.every((e,i)=>e.isConnected&&((selected()&& !selected().has(e.closest('[data-field-id]')?.dataset.fieldId||e.closest('[data-option-id]')?.dataset.optionId))||written.includes(e.closest('[data-field-id]')?.dataset.fieldId)||
      (e.value===values[i][0]&&e.checked===values[i][1]&&[...(e.files||[])].length===values[i][2].length&&values[i][2].every((f,j)=>e.files[j]===f)&&(!values[i][3]||format(e.closest('[data-field-id]'))===values[i][3]||format(e.closest('[data-field-id]'))===approvedFormats?.[e.closest('[data-field-id]')?.dataset.fieldId]))))&&
      sourceIds.every((id,i)=>written.includes(id)||source(id).every((v,j)=>v===sources[i][j]));
  }
  function begin(id,action) {
    const p=page();if(p?.dataset.toolId!==id)return null;
    chosen.set(id,action);
    const context=snapshot(p,action);if(!context)return null;
    const record={id:++sequence,pageId:id,owner:p,task:safe(()=>activeOperation),action,options:context.options,contract:context.contract,state:'running',inputFacts:{...context.fields},outputFacts:{},verification:{},facts:{},trace:[],traceChars:0,traceOmitted:0,error:null,changed:false};
    record.matches=watch(p,context.contract,()=>consumedInputs.get(record));recordGenerations.set(record,generation);records.set(id,record);notify();return record;
  }
  // A saved numeric ID is evidence, not an execution capability. Restoring a
  // workspace retires the whole live generation; no late callback may adopt a
  // restored object merely because its saved ID equals the old request token.
  function live(record){return record&&!record.historical&&recordGenerations.get(record)===generation&&records.get(record.pageId)===record;}
  function current(record){return live(record)&&record.owner?.isConnected&&page()===record.owner;}
  function taskCurrent(record){return !record.task||(!record.task.cancelled&&safe(()=>activeOperation)===record.task);}
  function writable(id,token){const r=records.get(id);return current(r)&&r.state==='running'&&!r.changed&&taskCurrent(r)&&(token===undefined||r.id===token)?r:null;}
  function matchedInputFacts(record,matches) {
    // These are the exact message/ID bytes used by a successful production
    // verification. A parsed curve point is not the public-key input encoding.
    for(const id of ['input','userId'])if(matches[id]?.bytes instanceof Uint8Array){
      const field=local(record.owner,id);
      record.inputFacts[id]=C.byteFact(matches[id].bytes,{label:label(field),role:record.contract?.roles[id]||'input',format:matches[id].format,origin:'operation-input'});
    }
  }
  const verifySm2=globalThis.sm2VerifyWithFormatFallback;
  if(typeof verifySm2==='function')globalThis.sm2VerifyWithFormatFallback=function(...args){
    const record=records.get('sm2'),task=safe(()=>activeOperation),result=verifySm2.apply(this,args);
    const accept=verified=>safe(()=>{
      if(!task||activeOperation!==task||task.cancelled||!current(record)||record.action!=='verify'||record.state!=='running'||record.changed||!record.matches()||verified?.ok!==true||!verified.matches)return;
      if(verified.autoMatched)matchedVerifications.set(verified.matches,{record,task});
      else matchedInputFacts(record,verified.matches);
    });
    if(result&&typeof result.then==='function')result.then(accept,()=>{});else accept(result);
    return result;
  };
  const applyFormats=globalThis.applyMatchedFormats;
  if(typeof applyFormats==='function')globalThis.applyMatchedFormats=function(matches,...args){
    const pending=matches&&matchedVerifications.get(matches),record=pending?.record,task=pending?.task;
    const eligible=safe(()=>task&&activeOperation===task&&!task.cancelled&&current(record)&&record.state==='running'&&!record.changed&&record.matches(),false);
    if(pending)matchedVerifications.delete(matches);
    const approved=eligible?Object.fromEntries(Object.entries(matches).map(([id,match])=>[id,match?.format])):null;
    const result=applyFormats.call(this,matches,...args);
    // Only the synchronous format labels proved by this exact successful
    // verification may change. Values, File identities, page and task may not.
    if(eligible&&safe(()=>activeOperation===task&&!task.cancelled&&current(record)&&record.state==='running'&&!record.changed&&record.matches([],approved),false))safe(()=>{
      matchedInputFacts(record,matches);record.matches=watch(record.owner,record.contract,()=>consumedInputs.get(record));
    });
    return result;
  };
  // These two publishers intentionally rebuild the whole tool page. Match the
  // original invocation and its exact returned analysis, then compare actual
  // input controls and retained sources across that synchronous publication.
  // Ordinary navigation/rerendering must never adopt a previous execution.
  function publicationInputs(p,contract,selected=null) {
    const config=safe(()=>toolConfigFor(p.dataset.toolId));if(!config)return null;
    const ids=new Set([...(config.fields||[]).filter(f=>!f.output).map(f=>f.id),...(config.options||[]).map(f=>f.id)]);
    return [...p.querySelectorAll('[data-field-id],[data-option-id]')].filter(f=>{
      const id=f.dataset.fieldId||f.dataset.optionId;
      return !auxiliary(f)&&!f.classList.contains('field-output')&&ids.has(id)&&(!selected||selected.has(id))&&(!contract||['input','optional','parameter'].includes(contract.roles[id]));
    }).map(f=>{
      const id=f.dataset.fieldId||f.dataset.optionId;
      return {id,format:f.dataset.fieldId?format(f):null,
        retained:safe(()=>globalThis.WorkspaceProductivity?.getInputFile?.(p.dataset.toolId,id)?.file),
        stored:safe(()=>storedUploadForField(p.dataset.toolId,id)),
        controls:[...f.querySelectorAll('input,textarea,select')].map(c=>({type:c.type||c.tagName,value:c.type==='file'?'':c.value,checked:c.checked,files:[...(c.files||[])]}))};
    });
  }
  function samePublicationInputs(before,after) {
    return before&&after&&before.length===after.length&&before.every((a,i)=>{
      const b=after[i];return a.id===b.id&&a.format===b.format&&a.retained===b.retained&&a.stored===b.stored&&a.controls.length===b.controls.length&&a.controls.every((c,j)=>{
        const d=b.controls[j];if(c.type!==d.type||c.value!==d.value||c.checked!==d.checked)return false;
        if(c.files.length===d.files.length&&c.files.every((file,k)=>file===d.files[k]))return true;
        // The file workspace restores its SAME retained File into a rebuilt
        // picker in a later microtask. That is not a replacement upload.
        if(c.type==='file'&&c.files.length===0&&d.files.length===1&&d.files[0]===a.retained)return true;
        // Rebuilt file pickers are empty; the same retained file/byte object is
        // the authoritative source. A different selected File is never equal.
        return c.type==='file'&&c.files.length===1&&d.files.length===0&&Boolean(a.retained||a.stored?.bytes);
      });
    });
  }
  const displayedAnalysis=(record)=>safe(()=>record.pageId==='esign'?state.esignAnalysis:record.pageId==='attach-detach'?state.formState['attach-detach']?.cmsResultsByTab?.[normalizedAttachTab()]:state.protocolAnalyses[record.pageId]);
  function adoptAnalysisOwner(record,next) {
    const selected=consumedInputs.get(record),inputs=publicationInputs(next,record.contract,selected);if(!inputs)return;
    record.owner=next;record.publishedAnalysis=displayedAnalysis(record);
    // Result-only controls (for example a selected TLS row's detail text) are
    // presentation, not new parser inputs on these analysis pages.
    record.matches=()=>next.isConnected&&page()===next&&samePublicationInputs(inputs,publicationInputs(next,record.contract,selected));
    notify();
  }
  const render=globalThis.renderContent;
  if(typeof render==='function')globalThis.renderContent=function(...args){
    const previous=page(),record=records.get(previous?.dataset.toolId);
    const eligible=safe(()=>!activeOperation&&state.activePage===record?.pageId&&record.publishedAnalysis&&displayedAnalysis(record)===record.publishedAnalysis&&current(record)&&record.state==='returned'&&!record.changed&&record.matches(record.writtenIds||[]),false);
    const before=eligible?safe(()=>publicationInputs(previous,record.contract,consumedInputs.get(record))):null;
    const result=render.apply(this,args),next=page();
    if(eligible&&safe(()=>records.get(record.pageId)===record&&record.state==='returned'&&!record.changed&&state.activePage===record.pageId&&next?.dataset.toolId===record.pageId&&displayedAnalysis(record)===record.publishedAnalysis&&samePublicationInputs(before,publicationInputs(next,record.contract,consumedInputs.get(record))),false))safe(()=>adoptAnalysisOwner(record,next));
    return result;
  };
  for(const [name,kind] of [['setProtocolAnalysis','protocolAnalysis'],['setESignAnalysis','esignAnalysis'],['setCmsResultAnalysis','cmsAnalysis']]){
    const publish=globalThis[name];if(typeof publish!=='function')continue;
    globalThis[name]=function(...args){
      const analysis=args[kind==='protocolAnalysis'?1:0],pending=analysis&&analysisPublications.get(analysis);
      const record=pending?.record,task=safe(()=>activeOperation);
      const eligible=safe(()=>pending?.kind===kind&&(kind!=='protocolAnalysis'||args[0]===record.pageId)&&pending.task&&pending.task===task&&!task.cancelled&&current(record)&&record.state==='returned'&&!record.changed&&record.matches(record.writtenIds||[]),false);
      const before=eligible?safe(()=>publicationInputs(record.owner,record.contract,consumedInputs.get(record))):null;
      // A payload can establish ownership only during its first publication.
      if(pending)analysisPublications.delete(analysis);
      const result=publish.apply(this,args),next=page();
      if(eligible&&safe(()=>records.get(record.pageId)===record&&record.state==='returned'&&!record.changed&&activeOperation===task&&!task.cancelled&&next?.dataset.toolId===record.pageId&&samePublicationInputs(before,publicationInputs(next,record.contract,consumedInputs.get(record))),false)){
        safe(()=>adoptAnalysisOwner(record,next));
      }
      return result;
    };
  }
  function returnedFacts(result) {
    const facts=[];
    const visit=(value,path,level)=>{
      if(facts.length>=24||value==null)return;
      if(value instanceof Uint8Array){facts.push({id:path,label:path,role:'output',...C.byteFact(value,{origin:'operation-return'})});return;}
      if(Array.isArray(value)){facts.push({id:path,label:path,role:'output',text:`${value.length}项（只统计返回结构，不另作密码或信任推断）`});return;}
      if(['string','number','boolean'].includes(typeof value)){facts.push({id:path,label:path,role:'output',text:String(value).slice(0,600),textTruncated:String(value).length>600,origin:'operation-return'});return;}
      if(typeof value==='object'&&level<2)for(const [k,v] of Object.entries(value)){
        if(['fieldId','fieldValues','value','refreshContent'].includes(k))continue;
        visit(v,path?`${path}.${k}`:k,level+1);if(facts.length>=24)break;
      }
    };
    visit(result,'',0);return facts;
  }
  function finish(record,result,error) {
    if(!live(record)||settledRecords.has(record)||!['running','stale'].includes(record.state))return;
    settledRecords.add(record);
    // The production dispatcher publishes scalar/text returns to `result`.
    // Keep the same destination rule; never parse a status string as a
    // signature or invent an output on pages without that destination.
    const scalar=typeof result==='string'?result:typeof result?.text==='string'?result.text:null;
    const values=Array.isArray(result?.fieldValues)?result.fieldValues:(result?.fieldId?[{fieldId:result.fieldId,value:result.value}]:
      scalar!==null&&local(record.owner,'result')&&(!record.contract||record.contract.output.includes('result'))?[{fieldId:'result',value:scalar}]:[]);
    // Explicit returned field IDs are publication evidence even on an unmapped
    // page. They are not a guess that every field named 'result' is an output.
    const returnedIds=values.map(v=>v?.fieldId).filter(id=>typeof id==='string'&&local(record.owner,id)&&(!record.contract||record.contract.output.includes(id)));
    const written=[...new Set([...Object.keys(record.outputFacts),...returnedIds])];
    if(!current(record)||!taskCurrent(record)||record.changed||!record.matches(written)){record.changed=true;record.state='cancelled';record.error={message:'输入、页面或任务已变化，未将本次返回绑定到新材料。'};notify();return;}
    if(error){record.state=error.name==='AbortError'?'cancelled':'failed';record.error={message:String(error.message||error).slice(0,1200),fieldId:error.fieldId||null};notify();return;}
    record.state='returned';record.returnFacts=returnedFacts(result);
    safe(()=>{const structured=globalThis.WorkspaceLearningStructured?.recordResult(result);if(structured){for(const step of structured.steps)appendStep(record,step);record.traceOmitted+=structured.omitted||0;if(structured.omittedExact===false)record.traceOmittedAtLeast=true;}});
    // Values are read from actual returned fields, not inferred from a success
    // phrase. Direct-write legacy functions may provide no structured output.
    for(const v of values){if(!returnedIds.includes(v?.fieldId))continue;const f=local(record.owner,v.fieldId);if(f&&!record.outputFacts[v.fieldId])record.outputFacts[v.fieldId]=fieldTextFact(v.value,f,{label:label(f),role:'output',origin:'operation-return'});}
    if(typeof result?.verified==='boolean')record.verification.signature=result.verified;
    if(result?.sm2Verification && ['message','digest','ambiguous','none'].includes(result.sm2Verification.mode))record.verification.sm2Mode=result.sm2Verification.mode;
    if(result?.inputCoverage){
      record.coverage={...result.inputCoverage};
      if(record.coverage.complete===true&&Number.isSafeInteger(record.coverage.fileBytes)&&record.coverage.fileBytes>=0)
        record.inputFacts.input={label:'原文文件',role:'input',bytes:record.coverage.fileBytes,byteKind:'decoded',origin:'operation-input',source:record.coverage.fileName,note:'来自生产入口的完整输入覆盖记录；未再次读取文件'};
    }
    if(result?.statusType==='error')record.error={message:String(result.statusMessage||'原操作返回失败状态').slice(0,1200)};
    const recorded=Object.values(record.outputFacts).filter(f=>['operation-output','operation-return'].includes(f.origin));
    if(recorded.length)appendStep(record,{title:'输出本次结果',principle:'显示文本与解码字节分别列出。数字/文本结果保留其原有表示；Hex每两位表示1字节。',values:recorded.flatMap(f=>[
      ...(f.text!==undefined?[{label:(f.label||'输出')+(f.textTruncated?'（显示文本摘要）':'（显示文本）'),text:f.text}]:[]),
      ...(f.hex!==undefined?[{label:(f.label||'输出')+(f.fullValueOmitted?`（仅前48字节，共${f.bytes}字节）`:'（解码字节，Hex）'),text:f.fullHex??f.hex}]:[])
    ])});
    // The outer dispatcher may publish after several await/adoption steps.
    // Bind the expected returned text now, rather than capturing an old/empty
    // field in one microtask and later calling normal publication a user edit.
    // Never reset the input watcher here: that would adopt intervening edits.
    record.writtenIds=written;
    record.display=Object.fromEntries([...new Set([...(record.contract?.output||[]),...written])].map(id=>{
      const f=local(record.owner,id),c=control(f),v=values.find(v=>v?.fieldId===id);
      const before=c?.value||'',text=v&&typeof v.value==='string'?v.value:before;
      return [id,{text,format:format(f),before,beforeFormat:format(f),pending:text!==before}];
    }));
    record.pendingPublication=Object.values(record.display).some(d=>d.pending);
    // A returned operation may also publish detected input encodings. Bind the
    // exact returned object, task and format map, not a reusable record number.
    // Only labels may change; values and retained File identities stay owned.
    if(result?.fieldFormats&&typeof result.fieldFormats==='object'&&!Array.isArray(result.fieldFormats)){
      const entries=Object.entries(result.fieldFormats);
      if(entries.length<=128&&entries.every(([id,value])=>local(record.owner,id)&&typeof value==='string'&&value.length<=100))
        formatPublications.set(result,{record,task:safe(()=>activeOperation),map:result.fieldFormats,formats:Object.fromEntries(entries)});
    }
    if(result?.resultCompleted!==false)for(const kind of ['protocolAnalysis','esignAnalysis','cmsAnalysis'])if(result?.[kind]&&typeof result[kind]==='object')analysisPublications.set(result[kind],{record,kind,task:safe(()=>activeOperation)});
    notify();
  }
  function observe(host,name,select) {
    const original=host?.[name];if(typeof original!=='function')return false;
    const wrapped=function(...args){
      const selection=safe(()=>select(args));
      if(!selection||depth||nonCalculation(selection[1]))return original.apply(this,args);
      // Integrated handlers await preparation and then re-enter the original
      // dispatcher. Synchronous depth has already unwound, but this is still
      // the SAME task/action, not a second operation. Keep the outer record's
      // object, token and completion observer (including an invalidated ABA).
      const inherited=records.get(selection[0]),task=safe(()=>activeOperation);
      if(task&&live(inherited)&&!settledRecords.has(inherited)&&inherited.task===task&&inherited.action===selection[1]&&inherited.owner===page())return original.apply(this,args);
      const record=safe(()=>begin(...selection));let result;
      depth++;
      try{result=original.apply(this,args);}catch(error){safe(()=>finish(record,null,error));throw error;}finally{depth--;}
      if(result&&typeof result.then==='function'){
        // Attach a side observer; return the ORIGINAL Promise to every caller.
        result.then(value=>safe(()=>finish(record,value,null)),error=>safe(()=>finish(record,null,error)));
      }else safe(()=>finish(record,result,null));
      return result;
    };return safe(()=>Reflect.set(host,name,wrapped)&&host[name]===wrapped,false);
  }
  const methods={computeHashResult:'hash-algo',computeGcmResult:'gcm',computeMacResult:'mac',computeRsaResult:'rsa',computeSm2Result:'sm2',computeEcdsaResult:'ecdsa',computeSm9Result:'sm9',computeStreamCipherResult:'stream-cipher',computeBlockCipherResult:'block-cipher',computeAttachDetachResult:'attach-detach',computeTlsKeyResult:'tls-key',computePrfResult:'prf',computeKdfResult:'kdf',computePasswordKdfResult:'password-kdf'};
  const covered=new Set();
  for(const [method,id] of Object.entries(methods)){
    // KDF helpers call one another asynchronously: only the outer dispatcher
    // owns a record. A helper's algorithm/page argument is never an action.
    if(['computePrfResult','computeTlsKeyResult','computePasswordKdfResult','computeKdfResult'].includes(method))continue;
    const select=method==='computeBlockCipherResult'?args=>[id,String(args[1]||'compute')]:
      method==='computeKdfResult'?args=>[String(args[0]||id),'compute']:args=>[id,String(args[0]||'compute')];
    if(observe(globalThis,method,select)){covered.add(id);if(method==='computeKdfResult')for(const pageId of ['prf','tls-key','password-kdf'])covered.add(pageId);}
  }
  if(globalThis.ToolExtensions&&observe(globalThis.ToolExtensions,'compute',args=>args[0]==='ccm'?['ccm',String(args[1])]:null))covered.add('ccm');
  observe(globalThis,'computeToolResult',args=>covered.has(args[0])?null:[String(args[0]),String(args[1])]);
  const wp=globalThis.WorkspaceProductivity;
  const hash=wp?.integratedHandlers?.get('hash-algo');
  if(hash?.compute)safe(()=>{const wrapped={...hash};observe(wrapped,'compute',args=>['hash-algo',String(args[0]?.action||'digest')]);wp.integratedHandlers.set('hash-algo',wrapped);});
  const previousValidate=globalThis.validateGenericTool;
  if(typeof previousValidate==='function')globalThis.validateGenericTool=function(config,action,id,...rest){
    // Exporting an existing result is not another cryptographic execution.
    // Keep the original computation's token, action and actual trace intact.
    if(nonCalculation(action))return previousValidate.call(this,config,action,id,...rest);
    const p=page();if(p?.dataset.toolId===id){
      chosen.set(id,action);
      const r=records.get(id);
      if(r&&r.action!==action){if(r.state==='running')r.changed=true;r.state='stale';}
      notify();
    }
    const options=p?.dataset.toolId===id?optionsFor(p):{};
    const contract=A.resolve(id,action,options,config);
    return previousValidate.call(this,A.filterConfig(config,contract),action,id,...rest);
  };
  const previousFieldValidate=globalThis.validateField;
  if(typeof previousFieldValidate==='function')globalThis.validateField=function(f,...args){
    const p=f?.closest?.('.tool-page'),id=p?.dataset.toolId,action=chosen.get(id),name=f?.dataset.fieldId;
    if(id==='gcm'){
      const contract=action?A.resolve(id,action,optionsFor(p)):null;
      const unused=contract&&['unused','output'].includes(contract.roles[name]);
      // With no selected operation, byte counters remain available, while
      // ambiguous input/output fields wait for an actual action's preflight.
      if(unused||(!action&&['message','ciphertext','tag'].includes(name))){if(typeof clearFieldError==='function')clearFieldError(f);return true;}
    }
    return previousFieldValidate.call(this,f,...args);
  };
  function invalidate(event) {
    const p=event.target?.closest?.('.tool-page[data-tool-id]');if(!p||auxiliary(event.target))return;
    const record=records.get(p.dataset.toolId);if(!record){notify();return;}
    const id=event.target.closest('[data-field-id]')?.dataset.fieldId||event.target.closest('[data-option-id]')?.dataset.optionId;
    if(id&&consumedInputs.has(record)&&!consumedInputs.get(record).has(id))return;
    const role=record.contract?.roles[id];if(role==='unused')return;
    if(role==='output'&&record.state!=='running'){
      queueMicrotask(()=>safe(()=>{
        if(!current(record))return;const f=local(p,id),c=control(f),saved=record.outputFacts[id];
        const shown=c?fieldTextFact(c.value,f):null;
        // Only compare complete previews. Long outputs require exact text and
        // format equality; never treat matching prefixes as equal material.
        const equal=saved&&shown&&knownBytesEqual(saved,shown);
        const display=record.display?.[id],sameDisplay=display&&c&&sameOutput(display,c,f,saved);
        if(!equal&&!sameDisplay)record.state='edited';notify();
      }));return;
    }
    if(record.state==='running'){record.changed=true;record.state='stale';}
    else if(['returned','edited','failed','cancelled'].includes(record.state))record.state='stale';
    notify();
  }
  document.addEventListener('workspace:input-changed',event=>{
    const {pageId,fieldId}=event.detail||{},r=records.get(pageId);if(!r)return;
    if(fieldId&&consumedInputs.has(r)&&!consumedInputs.get(r).has(fieldId))return;
    if(fieldId&&r.contract?.roles[fieldId]==='unused')return;
    if(r.matches&&r.matches(r.writtenIds||[],publishingFormats.get(r)))return;
    if(r.state==='running')r.changed=true;r.state='stale';notify();
  });
  function knownBytesEqual(a,b){return Number.isSafeInteger(a.bytes)&&a.bytes>=0&&a.bytes===b.bytes&&!a.truncated&&!b.truncated&&typeof a.hex==='string'&&a.hex===b.hex;}
  function sameOutput(display,control,field,fact){
    if(control.value===display.text&&format(field)===display.format)return true;
    // Check ALL bytes, not just the 48-byte lesson preview. Bound the work;
    // large representations need exact text equality, never a prefix match.
    if(!fact||!Number.isSafeInteger(fact.bytes)||display.text.length>16384||control.value.length>16384)return false;
    return safe(()=>{
      const a=decode(display.text,display.format),b=decode(control.value,format(field));
      return a instanceof Uint8Array&&b instanceof Uint8Array&&a.length===fact.bytes&&a.length===b.length&&a.every((v,i)=>v===b[i]);
    },false);
  }
  for(const type of ['input','change'])document.addEventListener(type,invalidate,true);
  document.addEventListener('click',e=>{
    const p=e.target.closest?.('.tool-page');if(!p)return;
    const segment=e.target.closest('.segment');if(segment&&!segment.disabled&&!segment.classList.contains('active'))invalidate(e);
    const button=e.target.closest('[data-run]');
    if(button&&!button.disabled&&['clear','clean'].includes(button.dataset.run)){records.delete(p.dataset.toolId);chosen.delete(p.dataset.toolId);notify();}
  },true);
  const clearForm=globalThis.clearGenericForm;
  if(typeof clearForm==='function')globalThis.clearGenericForm=function(...args){const id=page()?.dataset.toolId,r=clearForm.apply(this,args);records.delete(id);chosen.delete(id);notify();return r;};
  const sessionRecordKeys=['id','pageId','action','options','contract','state','inputFacts','outputFacts','verification','facts','trace','traceChars','traceOmitted','traceOmittedAtLeast','traceOmissionReasons','error','changed','returnFacts','display','writtenIds','derivedPublicKeyHex','historical','restoredAt','savedState','calculation'];
  globalThis.WorkspaceSessionRegistry?.register('learning-records', {
    capture({pageIds}={}) { const selected=pageIds&&new Set(pageIds);return {version:1,chosen:[...chosen].filter(([id])=>!selected||selected.has(id)),records:[...records].filter(([id])=>!selected||selected.has(id)).map(([id,r])=>{safe(()=>globalThis.WorkspaceLearning.getRecord(id));const saved=Object.fromEntries(sessionRecordKeys.filter(k=>Object.hasOwn(r,k)).map(k=>[k,r[k]]));if(!saved.calculation)saved.calculation=safe(()=>globalThis.WorkspaceLearning.exportRecord(id)?.calculation)||null;return saved;})}; },
    validate(data) { if(data?.version!==1||!Array.isArray(data.records)||!Array.isArray(data.chosen))throw Error('工作区学习记录格式无效。');const seen=new Set(),states=new Set(['running','returned','failed','cancelled','stale','edited','incomplete']);for(const r of data.records){if(!r||typeof r.pageId!=='string'||seen.has(r.pageId)||!states.has(r.state)||typeof r.action!=='string'||!Number.isSafeInteger(r.id)||!Array.isArray(r.trace)||!r.inputFacts||!r.outputFacts||!r.options)throw Error('工作区学习记录无效。');if(r.traceOmissionReasons!==undefined&&(!Array.isArray(r.traceOmissionReasons)||r.traceOmissionReasons.length>4||r.traceOmissionReasons.some(v=>typeof v!=='string'||v.length>200)))throw Error('工作区学习步骤省略说明无效。');if(r.traceOmittedAtLeast!==undefined&&typeof r.traceOmittedAtLeast!=='boolean')throw Error('工作区学习步骤省略标记无效。');seen.add(r.pageId);for(const key of Object.keys(r))if(!sessionRecordKeys.includes(key))throw Error('工作区学习记录含运行时字段。');for(const step of r.trace)if(!step||typeof step.title!=='string'||!Array.isArray(step.values))throw Error('工作区学习步骤无效。');}for(const row of data.chosen)if(!Array.isArray(row)||row.length!==2||row.some(x=>typeof x!=='string'))throw Error('工作区学习动作无效。'); },
    restore(data,{restoredAt}={}) { generation={};records.clear();chosen.clear();depth=0;for(const [id,action] of data.chosen)chosen.set(id,action);for(const saved of data.records){sequence=Math.max(sequence,saved.id);const r={...saved,owner:null,task:null,matches:null,historical:true,restoredAt,savedState:saved.savedState||saved.state,state:saved.state==='running'?'incomplete':saved.state,pendingPublication:false};records.set(r.pageId,r);} },
    afterRender() { const p=page(),r=records.get(p?.dataset.toolId);if(r?.historical)r.owner=p;notify(); }
  });
  globalThis.WorkspaceLearning=Object.freeze({
    version:2,traceLimits,subscribe(fn){listeners.add(fn);return()=>listeners.delete(fn);},snapshot,
    step(id,payload,token){return safe(()=>{const r=writable(id,token);if(token===undefined||!r)return false;return appendStep(r,payload);},false);},
    // Material format discovery may determine dependencies only while executing.
    // Extend that original record's selection, never recapture edited inputs or
    // revive an invalidated token. Known static action contracts stay intact.
    consumeInputs(id,fields,token){return safe(()=>{const r=writable(id,token);if(token===undefined||!r||r.contract||!Array.isArray(fields)||fields.length>128||fields.some(f=>typeof f!=='string'||f.length>100))return false;const selected=consumedInputs.get(r)||new Set();for(const f of fields)selected.add(f);consumedInputs.set(r,selected);for(const [name,fact]of Object.entries(r.inputFacts))if(fact.role!=='output')fact.role=selected.has(name)?'input':'unused';return true;},false);},
    skip(id,count,token){safe(()=>{const r=writable(id,token);if(token!==undefined&&r)omit(r,count);});},
    start(id,action){return safe(()=>begin(id,action)?.id);},
    complete(id,token,result,error){safe(()=>{const r=records.get(id);if(live(r)&&r.id===token)finish(r,result,error);});},
    publishInputFormats(result,publish){
      const pending=result&&formatPublications.get(result),r=pending?.record,task=pending?.task;
      if(pending)formatPublications.delete(result);
      const sameFormats=()=>pending&&result.fieldFormats===pending.map&&Object.keys(result.fieldFormats).length===Object.keys(pending.formats).length&&Object.entries(pending.formats).every(([id,value])=>result.fieldFormats[id]===value);
      const eligible=safe(()=>sameFormats()&&task&&activeOperation===task&&!task.cancelled&&current(r)&&r.state==='returned'&&!r.changed&&r.matches(r.writtenIds||[]),false);
      if(eligible)publishingFormats.set(r,pending.formats);
      let output;
      try{output=publish();}
      finally{
        if(eligible&&safe(()=>sameFormats()&&activeOperation===task&&!task.cancelled&&current(r)&&r.state==='returned'&&!r.changed&&r.matches(r.writtenIds||[],pending.formats),false))safe(()=>{
          for(const [id,value]of Object.entries(pending.formats))if(r.inputFacts[id]&&format(local(r.owner,id))===value)r.inputFacts[id]=Object.freeze({...r.inputFacts[id],format:value});
          r.matches=watch(r.owner,r.contract,()=>consumedInputs.get(r));
        });
        if(r)publishingFormats.delete(r);
      }
      return output;
    },
    exportRecord(id){
      const r=this.getRecord(id);if(!r||r.state==='running')return null;
      const context=r.historical?null:snapshot(r.owner,r.action);
      return {version:1,pageId:id,action:r.action,state:r.state,options:{...r.options},inputs:r.inputFacts,outputs:r.outputFacts,verification:{...r.verification},error:r.error,
        steps:r.trace||[],omittedSteps:r.traceOmitted||0,omittedStepsAtLeast:!!r.traceOmittedAtLeast,omissionReasons:r.traceOmissionReasons||[],limits:traceLimits,
        historical:!!r.historical,restoredAt:r.restoredAt||null,savedState:r.savedState||r.state,
        calculation:r.historical?r.calculation||null:context?globalThis.WorkspaceLearningCalculation?.build({...context,options:r.options,fields:r.inputFacts},r)||null:null};
    },
    getRecord(id){
      const r=records.get(id);
      if(r?.state==='returned'&&!r.historical&&r.owner===page()){
        if(r.matches&&!r.matches(r.writtenIds||[],publishingFormats.get(r)))r.state='stale';
        else for(const [name,display] of Object.entries(r.display||{})){
          const f=local(r.owner,name),c=control(f);if(!c)continue;
          if(sameOutput(display,c,f,r.outputFacts[name])){display.pending=false;continue;}
          if(display.pending&&c.value===display.before&&format(f)===display.beforeFormat)continue;
          r.state='edited';break;
        }
      }
      if(r)r.pendingPublication=Object.values(r.display||{}).some(d=>d.pending);
      return r||null;
    },
    activeId(id){return writable(id)?.id??null;},
    publishedField(id,name,{task,action,before}={}){
      const r=records.get(id),allowed={'generate-keypair':['privateKey','publicKey'],'parse-private':['privateKey','publicKey'],'compute-public':['publicKey'],'sign':['signature','publicKey'],'compute-e':['za','result'],'decrypt':['input']};
      const knownOutput=id==='sm2'?allowed[action]?.includes(name):id==='ecdsa'&&action==='sign'&&['signature','publicKey'].includes(name);
      if(!knownOutput||!current(r)||r.state!=='running'||r.changed||r.action!==action||!task||r.task!==task||safe(()=>activeOperation)!==task||task.cancelled)return false;
      const written=[...new Set([...Object.keys(r.outputFacts),name])];
      if(!r.matches(written))return false;
      const f=local(r.owner,name),c=control(f);if(!c)return false;
      if(action==='sign'&&name==='publicKey'){
        if(String(r.inputFacts.publicKey?.text||'').trim())return false;
        if(String(before||'').trim()){
          // ECDSA first writes the derived point as Hex, then its existing
          // adapter encodes those exact bytes using the selected format.
          // Accept only that same owned value and a byte-for-byte conversion.
          if(id!=='ecdsa'||before!==r.derivedPublicKeyHex)return false;
          const equivalent=safe(()=>{
            const a=decode(before,'十六进制'),b=decode(c.value,format(f));
            return a instanceof Uint8Array&&b instanceof Uint8Array&&a.length===b.length&&a.every((value,index)=>value===b[index]);
          },false);
          if(!equivalent)return false;
        }else if(id==='ecdsa'){
          const bytes=safe(()=>decode(c.value,'十六进制'));if(!(bytes instanceof Uint8Array))return false;
          r.derivedPublicKeyHex=c.value;
          r.outputFacts[name]=C.byteFact(bytes,{label:label(f),role:'output',format:'十六进制',origin:'operation-output'});
          return true;
        }
      }
      r.outputFacts[name]=fieldTextFact(c.value,f,{label:label(f),role:'output',origin:'operation-output'});
      return true;
    },
    input(id,name,bytes,token){const r=writable(id,token);if(token===undefined||!r)return;const f=local(r.owner,name);r.inputFacts[name]=C.byteFact(bytes,{label:label(f),role:r.contract?.roles[name]||'input',origin:'operation-input'});},
    outputs(id,values,token){const r=writable(id,token);if(!r)return;for(const [name,bytes] of Object.entries(values)){const f=local(r.owner,name);r.outputFacts[name]=C.byteFact(bytes,{label:label(f),role:'output',origin:'operation-output'});}},
    verification(id,value,token){const r=writable(id,token);if(r)Object.assign(r.verification,value);},
    fact(id,name,value,token){const r=writable(id,token);if(r&&['modulusBits'].includes(name)&&Number.isSafeInteger(value))r.facts[name]=value;},
    release(id){records.delete(id);chosen.delete(id);notify();},
  });
})();
