/* Auxiliary controls stay outside the input fields; batch review belongs to results. */
(() => {
  'use strict';
  const P=globalThis.WorkspaceOperationProductivity,L=globalThis.WorkspaceLearning,host=document.getElementById('content');if(!P||!L||!host)return;
  const create=(tag,text,cls)=>{const node=document.createElement(tag);if(text!==undefined)node.textContent=text;if(cls)node.className=cls;return node;};
  const page=()=>host.querySelector('.tool-page[data-tool-id]');
  const currentId=()=>page()?.dataset.toolId;
  const button=(text,action)=>{const node=create('button',text,'small-button');node.type='button';node.dataset.opAction=action;return node;};
  const field=(root,id)=>root.querySelector(`[data-field-id="${CSS.escape(id)}"]`);
  const control=node=>node?.querySelector('input:not([type=file]),textarea,select');
  const busy=()=>typeof activeOperation!=='undefined'&&!!activeOperation;
  let panel=null,queued=false,batchJob=null;const executionParameters=new Map();
  const safe=fn=>{try{return fn();}catch{return null;}};
  function metadata(id){return {application:globalThis.DESKTOP_PRODUCT_NAME||document.title.replace(/ ·.*/,''),version:globalThis.OFFLINE_CRYPTO_VERSION||globalThis.WorkspaceRelease?.version||(typeof RELEASE_MANIFEST!=='undefined'?RELEASE_MANIFEST?.version:'')||document.querySelector('[data-version]')?.dataset.version||'未记录',title:safe(()=>toolConfigFor(id)?.title)||id,actionTitle:safe(()=>{const r=L.getRecord(id);return globalThis.WorkspaceActionContracts?.actions?.[r?.action]||r?.action;})};}
  function freezeCurrent(){const id=currentId();if(!id)return;const record=L.getRecord(id);if(!record)return;if(record.state==='running'){if(executionParameters.get(id)?.id!==record.id){const values=P.profiles[id]?schemeControls(page(),id).values:{options:{},fields:{}};executionParameters.set(id,{id:record.id,values:{...values.options,...values.fields}});}return;}const snapshot=executionParameters.get(id);P.captureRecord(record,{...metadata(id),parameterSnapshot:snapshot?.id===record.id?snapshot.values:{}});}

  const batchTones={PASS:'success',FAIL:'warning',ERROR:'error',UNVERIFIED:'warning'};
  function mark(node,tone){node.dataset.statusTone=tone;}
  function message(text,tone='info',owner=panel){const node=owner?.isConnected&&owner.querySelector('[data-op-message]');if(node){node.textContent=text;node.dataset.error=String(tone==='error');mark(node,tone);}}
  function queue(){if(queued)return;queued=true;queueMicrotask(()=>{queued=false;try{render();}catch(error){message(error.message,'error');}});}
  function schemeControls(root,id){
    const profile=P.profiles[id],schema={options:{},fields:{}},values={options:{},fields:{}},targets={options:{},fields:{}};
    for(const key of profile.options){const group=key==='tagLength'&&id==='gcm'?field(root,'tag'):root.querySelector(`[data-option-id="${CSS.escape(key)}"]`);if(!group)continue;const select=group.querySelector('select'),segments=[...group.querySelectorAll('.segment')];if(select){schema.options[key]={allowed:[...select.options].map(o=>o.value)};values.options[key]=select.value;targets.options[key]={select,group};}else if(segments.length){schema.options[key]={allowed:segments.map(s=>s.textContent.trim())};values.options[key]=segments.find(s=>s.classList.contains('active'))?.textContent.trim()||'';targets.options[key]={segments,group};}}
    for(const key of profile.fields){const group=field(root,key),input=control(group);if(!input)continue;schema.fields[key]={};values.fields[key]=input.value;targets.fields[key]={input,group};}
    return {schema,values,targets};
  }
  function applyScheme(root,id,schemeId){
    if(busy()||batchJob)throw Error('请等待当前操作完成后应用方案。');
    const {schema,targets}=schemeControls(root,id),saved=P.getScheme(schemeId);
    // Obtain the destination mode's actual supported list before changing the
    // form. XTS profiles and normal padding are distinct existing parameters.
    if(id==='block-cipher'&&schema.options.padding){const mode=saved.parameters.options.mode,algorithm=saved.parameters.options.algorithm;schema.options.padding.allowed=mode==='XTS'?globalThis.WorkspaceBlockCipher.profiles(algorithm):['CTR','OFB','CFB'].includes(mode)?['NoPadding']:[...blockCipherPaddingOptions];}
    const plan=P.planScheme(schemeId,id,schema);
    if(id==='block-cipher'&&targets.options.padding){const form=formStateFor(id),memory=form.blockCipherPreferences||={};if(plan.options.mode==='XTS'){memory.xts||={};memory.xts[plan.options.algorithm]=plan.options.padding;}else if(!['CTR','OFB','CFB'].includes(plan.options.mode))memory.padding=plan.options.padding;setSelectValues(targets.options.padding.select,schema.options.padding.allowed,plan.options.padding);}
    for(const kind of ['options','fields'])for(const [key,value]of Object.entries(plan[kind])){const target=targets[kind][key];if(target.select)target.select.value=value;else if(target.input)target.input.value=value;else for(const segment of target.segments)segment.classList.toggle('active',segment.textContent.trim()===value);}
    // Persist all options before delivering ordinary parameter notifications.
    if(typeof formStateFor==='function'){const form=formStateFor(id);for(const [key,value]of Object.entries(plan.options))if(!(id==='gcm'&&key==='tagLength'))form.options[key]=value;}
    for(const kind of ['options','fields'])for(const key of Object.keys(plan[kind])){const target=targets[kind][key];if(target.input){target.input.dispatchEvent(new Event('input',{bubbles:true}));safe(()=>rememberFieldState(target.group));}else if(target.select)target.select.dispatchEvent(new Event('change',{bubbles:true}));else if(id==='gcm'&&key==='tagLength')safe(()=>rememberFieldState(target.group));}
    document.dispatchEvent(new CustomEvent('workspace:input-changed',{detail:{pageId:id,fieldId:'parameters'}}));
    if(id==='block-cipher')safe(()=>syncBlockCipherXtsUi());
    message('参数方案已应用。原文、密钥、IV / Nonce 和 AAD 保留；上次结果已标记为历史，请重新执行。',L.getRecord(id)?'history':'info');
  }
  function mount(root,id){
    panel=create('section',undefined,'operation-productivity');panel.dataset.operationProductivity=id;panel.setAttribute('aria-label','参数方案与操作记录');
    if(P.profiles[id]){
      const details=create('details'),summary=create('summary','参数方案');details.append(summary);
      const body=create('div',undefined,'operation-productivity-body'),saveRow=create('div',undefined,'operation-productivity-setting'),saveCopy=create('div',undefined,'operation-productivity-copy'),saveActions=create('div',undefined,'operation-productivity-row'),name=create('input');
      name.dataset.opName='';name.type='text';name.maxLength=80;name.placeholder='方案名称';name.setAttribute('aria-label','参数方案名称');
      saveCopy.append(create('span','保存当前参数'));
      saveActions.append(name,button('保存参数','save'));saveRow.append(saveCopy,saveActions);
      const savedRow=create('div',undefined,'operation-productivity-setting'),savedCopy=create('div',undefined,'operation-productivity-copy'),savedActions=create('div',undefined,'operation-productivity-row'),select=create('select');
      select.dataset.opScheme='';select.setAttribute('aria-label','已保存参数方案');savedCopy.append(create('span','已保存方案'));
      savedActions.append(select,button('应用','apply'),button('重命名','rename'),button('删除','delete'));savedRow.append(savedCopy,savedActions);
      body.append(saveRow,savedRow,create('p','仅保存算法、模式、长度和迭代等参数。密钥、IV / Nonce、AAD、原文和文件由工作区保存。'));details.append(body);panel.append(details);
    }
    const reports=create('div',undefined,'operation-productivity-setting'),reportCopy=create('div',undefined,'operation-productivity-copy'),reportActions=create('div',undefined,'operation-productivity-row'),history=create('span',undefined,'operation-productivity-note');history.dataset.opHistory='';reportCopy.append(create('span','操作记录'),history);reportActions.append(button('导出 TXT','report-txt'),button('导出 HTML','report-html'));reports.append(reportCopy,reportActions);panel.append(reports);
    if(id==='capability-batch'){const details=create('details');details.dataset.opBatch='';details.append(create('summary','批量复核：筛选、差异与选中重试'));const body=create('div',undefined,'operation-productivity-body');body.dataset.opBatchBody='';details.append(body);panel.append(details);}
    const status=create('p');status.dataset.opMessage='';status.setAttribute('role','status');mark(status,'idle');panel.append(status);
    const results=id==='capability-batch'?root.querySelector('.analysis-results'):null,raw=results?.querySelector('.analysis-result-text');
    if(raw){
      let disclosure=raw.closest('[data-op-raw-report]');
      if(!disclosure){disclosure=create('details');disclosure.dataset.opRawReport='';disclosure.append(create('summary','完整检查报告 / JSON'));raw.before(disclosure);disclosure.append(raw);}
      // Keep the original per-case disclosure before every new disclosure:
      // older workspaces restore its open state by its existing details index.
      const auxiliary=results.querySelector('.analysis-result-auxiliary');if(auxiliary)results.insertBefore(auxiliary,disclosure);
      results.insertBefore(panel,disclosure);
    }else root.after(panel);
    panel.addEventListener('click',onClick);panel.addEventListener('change',onChange);
  }
  function renderBatch(id){if(id!=='capability-batch')return;const snapshot=safe(()=>globalThis.ToolExtensions?.getBatchSnapshot?.());if(snapshot?.report&&P.adoptBatch(snapshot))message('','idle');const batch=P.snapshot().batch,body=panel.querySelector('[data-op-batch-body]');if(!batch){if(body.dataset.empty!=='true'){const status=panel.querySelector('[data-op-message]');if(status)panel.append(status);body.replaceChildren(create('p','完成批量比对后，可筛选失败例、查看差异并仅重试选中例。'));body.dataset.empty='true';body.parentElement.open=false;}return;}
    if(body.dataset.empty!=='false')body.parentElement.open=true;
    const historical=typeof fieldValue==='function'&&fieldValue('input')!==batch.source;const model=JSON.stringify(batch)+Boolean(batchJob)+historical;if(body._model===model)return;body._model=model;body.dataset.empty='false';const messageNode=panel.querySelector('[data-op-message]');if(historical&&!batchJob&&messageNode?.textContent)mark(messageNode,'history');
    const bar=create('div',undefined,'operation-productivity-row'),select=create('select');select.dataset.opFilter='';select.setAttribute('aria-label','批量状态筛选');for(const [value,label]of [['ISSUES','全部待复核'],['ALL','全部'],['FAIL','与预期不一致'],['ERROR','计算错误'],['UNVERIFIED','未提供预期'],['PASS','与预期一致']])select.append(new Option(label,value,false,batch.filter===value));
    bar.append(select,button('导出当前筛选','batch-filter-export'),button('选择当前待复核例','select-visible'),button('清除选择','select-none'),button('导出选中记录','batch-export'));
    const actions=create('div',undefined,'operation-productivity-row operation-productivity-primary-actions'),retry=button(batchJob?'正在重试…':'重试选中例','retry'),cancel=button('取消重试','cancel');retry.disabled=!!batchJob||!batch.selected.length||historical;cancel.disabled=!batchJob;cancel.hidden=!batchJob;actions.append(retry,cancel);
    const rows=P.batchRows(),list=create('div',undefined,'operation-productivity-cases');for(const row of rows){const item=create('details');item.dataset.originalIndex=String(row.index);const summary=create('summary'),checkbox=create('input');checkbox.type='checkbox';checkbox.dataset.opSelect=String(row.index);checkbox.checked=batch.selected.includes(row.index);checkbox.disabled=row.status==='PASS'||!!batchJob;checkbox.setAttribute('aria-label',`选择原始第 ${row.index+1} 例 ${row.id}`);checkbox.addEventListener('click',event=>event.stopPropagation());const result=create('span',row.status,'status-chip');result.dataset.statusTone=batchTones[row.status]||'info';summary.append(checkbox,document.createTextNode(`第 ${row.index+1} 例 · ${row.id} · `),result,document.createTextNode(` · ${row.operation} / ${row.algorithm}`));item.append(summary);
      const content=create('pre');let source;try{source=JSON.parse(batch.source).cases[row.index];}catch{}content.textContent=`原始序号：${row.index+1}\n实际值：${JSON.stringify(row.actual)}\n预期值：${JSON.stringify(row.expected)}\n${row.error?`错误：${row.error.message}\n`:''}原始输入与参数：\n${JSON.stringify(source,null,2)}`;item.append(content);list.append(item);}
    const controls=create('div',undefined,'operation-productivity-primary-controls'),status=panel.querySelector('[data-op-message]');if(status)controls.append(status);controls.append(actions);
    const note=create('p',historical?'当前输入已变化；以下是原输入的历史报告，重试已停用。修改后的输入请重新执行完整批量比对。':'以下为本次完整批量比对的固定报告。'),saved=P.snapshot().reports.find(r=>r.pageId===id),isHistory=historical||saved?.restored;mark(note,isHistory?'history':batch.report.cases.some(row=>row.status!=='PASS')?'warning':'info');
    body.replaceChildren(bar,note,create('p',`当前显示 ${rows.length} / ${batch.report.cases.length} 例，已选择 ${batch.selected.length} 例。PASS 不重试；原失败和重试结果分别保留。`),list,controls);
    if(batch.retries.length){const history=create('details');history.append(create('summary',`查看 ${batch.retries.length} 次重试记录`));batch.retries.forEach((retry,index)=>{history.append(create('p',`第 ${index+1} 次 · ${retry.createdAt} · 原始序号 ${retry.originalIndices.map(i=>i+1).join('、')}`),create('pre',JSON.stringify(retry.report,null,2)));});body.append(history);}
  }
  function render(){const root=page(),id=root?.dataset.toolId;if(!root){panel?.remove();panel=null;return;}if(!panel?.isConnected||panel.dataset.operationProductivity!==id){panel?.remove();mount(root,id);}copyStepButtons();freezeCurrent();const snapshot=P.snapshot();const select=panel.querySelector('[data-op-scheme]');if(select){const schemes=snapshot.schemes.filter(s=>s.pageId===id),model=JSON.stringify(schemes.map(s=>[s.id,s.name]));if(select._model!==model){const selected=select.value;select.replaceChildren(new Option('选择参数方案',''),...schemes.map(s=>new Option(s.name,s.id)));select.value=schemes.some(s=>s.id===selected)?selected:'';select._model=model;}}
    const record=snapshot.reports.find(r=>r.pageId===id);for(const node of panel.querySelectorAll('[data-op-action^=report-]'))node.disabled=!record;const history=panel.querySelector('[data-op-history]'),current=L.getRecord(id),historical=record&&(record.restored||!current||current.id!==record.executionId||['stale','edited','incomplete'].includes(current.state)||current.historical);const text=record?(historical?'历史执行记录（保留执行时的值）':'已固定保存本次执行值'):'执行后可导出；不会重新计算';if(history.textContent!==text)history.textContent=text;mark(history,historical?'history':record?.error?'error':record?'info':'idle');renderBatch(id);copyStepButtons();}
  async function download(data,name,mime){if(typeof saveBytesToFile==='function')return saveBytesToFile(new TextEncoder().encode(data),name,mime,[name.endsWith('.html')?'.html':name.endsWith('.json')?'.json':'.txt'],'操作记录');const url=URL.createObjectURL(new Blob([data],{type:mime})),a=create('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
  async function retry(){if(batchJob||busy())throw Error('请等待当前操作完成。');const root=page(),owner=panel,id=currentId(),source=fieldValue('input'),job={cancelled:false};batchJob=job;message('正在重试选中例…','running',owner);queue();const check=()=>{if(job.cancelled||batchJob!==job||!root.isConnected||page()!==root||currentId()!==id||fieldValue('input')!==source||busy())throw Object.assign(Error('重试已取消或输入/页面已变化，未采用结果。'),{name:'AbortError'});};try{const result=await P.retryBatch({source,run:globalThis.CapabilityWorkbench?.run,adapters:globalThis.ToolExtensions?.batchAdapters,check}),tone=result.report.cases.some(row=>row.status==='ERROR')?'error':result.report.cases.some(row=>row.status!=='PASS')?'warning':'success';message('选中例复核完成。原报告和原失败保留，重试结果已单独记录。',tone,owner);}finally{if(batchJob===job)batchJob=null;queue();}}
  async function onClick(event){const node=event.target.closest('[data-op-action]');if(!node||node.disabled)return;const action=node.dataset.opAction,id=currentId(),root=page(),owner=panel;try{
    if(action==='save'){const name=panel.querySelector('[data-op-name]').value;const saved=P.saveScheme(id,name,schemeControls(root,id).values);queue();queueMicrotask(()=>{const select=panel?.querySelector('[data-op-scheme]');if(select)select.value=saved.id;});message('参数方案已保存；保存工作区可一并保留方案。','success');}
    else if(['apply','rename','delete'].includes(action)){const scheme=panel.querySelector('[data-op-scheme]').value;if(!scheme)throw Error('请先选择参数方案。');if(action==='apply')applyScheme(root,id,scheme);else if(action==='rename'){P.renameScheme(scheme,panel.querySelector('[data-op-name]').value);message('方案已重命名。','success');}else{P.deleteScheme(scheme);message('方案已删除。','success');}}
    else if(action.startsWith('report-')){freezeCurrent();const result=P.report(id,action.slice(7),L.getRecord(id));await download(result.text,result.filename,result.mime);message(result.historical?'已导出历史记录，保留当时输入和参数。':'操作记录已导出。',result.historical?'history':'success',owner);}
    else if(action==='select-visible'){P.selectBatch(P.batchRows().filter(row=>row.status!=='PASS').map(row=>row.index));}
    else if(action==='select-none')P.selectBatch([]);
    else if(action==='retry')await retry();
    else if(action==='cancel'){if(batchJob)batchJob.cancelled=true;message('已请求取消，当前原报告保留。','warning');}
    else if(action==='batch-filter-export')await download(JSON.stringify(P.batchExport({filteredOnly:true}),null,2),'批量筛选记录.json','application/json');
    else if(action==='batch-export')await download(JSON.stringify(P.batchExport({selectedOnly:true}),null,2),'批量选中复核记录.json','application/json');
    queue();
  }catch(error){message(error.message,error.name==='AbortError'?'cancelled':'error',owner);}}
  function onChange(event){try{if(event.target.matches('[data-op-filter]'))P.setBatchFilter(event.target.value);else if(event.target.matches('[data-op-select]')){const selected=new Set(P.snapshot().batch.selected),index=Number(event.target.dataset.opSelect);event.target.checked?selected.add(index):selected.delete(index);P.selectBatch([...selected]);}else if(event.target.matches('[data-op-scheme]')&&event.target.value)panel.querySelector('[data-op-name]').value=P.getScheme(event.target.value).name;}catch(error){message(error.message,'error');}}
  function copyStepButtons(){for(const section of host.querySelectorAll('[data-learning-section="actual-trace"],[data-learning-fold="history"]')){const steps=[...section.querySelectorAll('li.learn-calculation-step')];for(const [visibleIndex,item]of steps.entries()){if(item.querySelector('[data-copy-recorded-step]'))continue;const index=item.dataset.learningStepIndex===undefined?visibleIndex:Number(item.dataset.learningStepIndex);if(!Number.isSafeInteger(index)||index<0)continue;const copy=button('复制这一步','copy-step');copy.dataset.copyRecordedStep='';copy.addEventListener('click',async()=>{const step=item._learningStep||P.snapshot().reports.find(r=>r.pageId===currentId())?.steps[index];if(!step)return;try{await navigator.clipboard.writeText(P.stepText(step,index));copy.textContent='已复制';}catch{message('系统剪贴板不可用，请使用 TXT 导出。','error');}});item.append(copy);}}}
  L.subscribe(()=>{try{freezeCurrent();}catch(error){message(error.message,'error');}queue();});P.subscribe(queue);
  new MutationObserver(records=>{if(records.some(record=>!panel?.contains(record.target)&&!(record.target instanceof Element&&record.target.closest('[data-copy-recorded-step]'))))queue();}).observe(host,{childList:true,subtree:true});
  document.addEventListener('workspace:input-changed',queue);
  document.addEventListener('click',event=>{const node=event.target.closest?.('[data-run]');if(node&&['clear','clear-all'].includes(node.dataset.run)){P.release(currentId());message('','idle');}});
  // Mount before WorkspaceSession restores indexed view state. The session
  // wrapper loads after this script; deferred observers alone are too late.
  const originalRender=renderContent;renderContent=function(...args){const result=originalRender.apply(this,args);render();return result;};
  queue();
})();
