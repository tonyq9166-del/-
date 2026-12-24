/* Parameter-only schemes, immutable execution reports and original-row batch review.
 * No algorithms live here: retries call the existing CapabilityWorkbench engine. */
(() => {
  'use strict';
  const profiles=Object.freeze({
    'block-cipher':{options:['algorithm','mode','padding','bcUnpad','bcAligned'],fields:[]},
    'hash-algo':{options:['algorithm','saltMode','hashKeyPresence'],fields:['iterations']},
    mac:{options:['algorithm','padding','macLength'],fields:[]},
    gcm:{options:['algorithm','gcmTagLength','gcmMessagePresence'],fields:[]},
    ccm:{options:['algorithm','tagLength'],fields:[]},
    kdf:{options:['algorithm','targetFormat'],fields:['length','iterations']}
  });
  const limits=Object.freeze({schemes:100,name:80,retries:20,reportCharacters:8*1024*1024});
  const states=new Set(['returned','failed','cancelled','stale','edited','incomplete']);
  const statusLabels={PASS:'与预期一致',FAIL:'与预期不一致',ERROR:'计算错误',UNVERIFIED:'未提供预期',returned:'执行已返回',failed:'执行失败',cancelled:'已取消',stale:'输入已变化，历史记录',edited:'结果已编辑，历史记录',incomplete:'执行未完成'};
  const own=(value,key)=>Object.hasOwn(value,key),plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&[Object.prototype,null].includes(Object.getPrototypeOf(value));
  const fail=message=>{throw Error(message);};
  const clone=value=>structuredClone(value);
  function safeData(value,depth=0,seen=new Set()) {
    if(value===null||['string','boolean'].includes(typeof value))return;
    if(typeof value==='number'&&Number.isFinite(value))return;
    if(depth>30||(!Array.isArray(value)&&!plain(value))||seen.has(value))fail('记录含不支持的数据类型或循环引用。');
    seen.add(value);for(const [key,item]of Object.entries(value)){if(['__proto__','prototype','constructor'].includes(key))fail('记录字段无效。');safeData(item,depth+1,seen);}seen.delete(value);
  }
  function boundedData(value) {safeData(value);if(JSON.stringify(value).length>limits.reportCharacters)fail('记录超过 8 MiB 文本预算，请保留原工作区和原报告。');return clone(value);}
  function parameters(pageId,values) {
    const profile=profiles[pageId];if(!profile||!plain(values)||Object.keys(values).some(k=>!['options','fields'].includes(k)))fail('此页暂不支持命名参数方案。');
    const output={options:{},fields:{}};
    for(const kind of ['options','fields']){
      if(!plain(values[kind]))fail('参数方案字段无效。');
      for(const [key,value]of Object.entries(values[kind])){
        if(!profile[kind].includes(key)||typeof value!=='string'||value.length>256)fail('参数方案不能包含密钥、输入材料、文件或未知参数。');
        if(kind==='fields'&&value!==''&&!/^\d+$/.test(value))fail('数值参数需要非负十进制整数。');
        output[kind][key]=value;
      }
    }
    return output;
  }
  function nameOf(name){if(typeof name!=='string'||!name.trim()||name.trim().length>limits.name)fail('方案名称需要 1–80 个字符。');return name.trim();}
  function newStore(){return {version:1,schemes:[],reports:[],batch:null};}
  let store=newStore(),sequence=0;
  const listeners=new Set();
  const notify=()=>{for(const fn of listeners){try{fn();}catch{}}};
  function saveScheme(pageId,name,values){name=nameOf(name);const params=parameters(pageId,values);if(store.schemes.some(s=>s.pageId===pageId&&s.name===name))fail('此页已有同名方案，请另取名称。');if(store.schemes.length>=limits.schemes)fail('最多保存 100 个参数方案。');const row={id:`scheme-${Date.now()}-${++sequence}`,pageId,name,parameters:params};store.schemes.push(row);notify();return clone(row);}
  function getScheme(id){const value=store.schemes.find(s=>s.id===id);if(!value)fail('参数方案不存在。');return clone(value);}
  function renameScheme(id,name){name=nameOf(name);const row=getScheme(id);if(store.schemes.some(s=>s.pageId===row.pageId&&s.id!==id&&s.name===name))fail('此页已有同名方案。');store.schemes.find(s=>s.id===id).name=name;notify();}
  function deleteScheme(id){getScheme(id);store.schemes=store.schemes.filter(s=>s.id!==id);notify();}
  // Validate every target before touching a form. Missing/obsolete options fail closed.
  function planScheme(id,pageId,schema){const row=getScheme(id);if(row.pageId!==pageId)fail('此方案不属于当前页面。');for(const kind of ['options','fields'])for(const [key,value]of Object.entries(row.parameters[kind])){const target=schema?.[kind]?.[key];if(!target||Array.isArray(target.allowed)&&!target.allowed.includes(value))fail(`当前页面不支持方案参数 ${key}=${value}，未应用任何参数。`);}return clone(row.parameters);}
  function captureRecord(record,metadata={}){
    if(!record||!states.has(record.state)||typeof record.pageId!=='string'||!Number.isSafeInteger(record.id))return null;
    const existing=store.reports.find(r=>r.pageId===record.pageId&&r.executionId===record.id);
    if(existing)return clone(existing);
    const value={version:1,pageId:record.pageId,executionId:record.id,action:String(record.action||''),state:states.has(record.savedState)?record.savedState:record.state,
      capturedAt:new Date().toISOString(),application:String(metadata.application||'密码工具箱'),applicationVersion:String(metadata.version||'未记录'),
      pageTitle:String(metadata.title||record.pageId),actionTitle:String(metadata.actionTitle||record.action||''),
      options:{...(metadata.parameterSnapshot||{}),...(record.options||{})},inputs:record.inputFacts||{},outputs:record.outputFacts||{},verification:record.verification||{},
      returned:record.returnFacts||[],steps:record.trace||[],omittedSteps:record.traceOmitted||0,omittedStepsAtLeast:!!record.traceOmittedAtLeast,
      error:record.error||null,restored:!!record.historical};
    const saved=boundedData(value);store.reports=store.reports.filter(r=>r.pageId!==record.pageId);store.reports.push(saved);notify();return clone(saved);
  }
  const labels={algorithm:'算法',mode:'工作模式',padding:'填充',iterations:'迭代次数',length:'输出字节数',tagLength:'标签字节数',macLength:'MAC 长度',saltMode:'盐值位置',targetFormat:'输出格式',signature:'签名值验证',chain:'证书链验证',trust:'信任结论'};
  const stringify=value=>value===null?'未记录 / 不适用':typeof value==='object'?JSON.stringify(value,null,2):String(value);
  function factLines(fact,key){
    const lines=[`${fact?.label||key}：`];if(!plain(fact))return [...lines,stringify(fact)];
    const mapped={source:'来源',origin:'记录来源',format:'表示',role:'用途',bytes:'字节数',fileBytes:'原文件字节数',text:'文本',fullHex:'完整 Hex',hex:'Hex',note:'说明'};
    for(const [id,label]of Object.entries(mapped))if(own(fact,id)&&!(id==='hex'&&own(fact,'fullHex')))lines.push(`  ${label}：${fact[id]===''?'（零长度）':stringify(fact[id])}`);
    if(fact.truncated&&!own(fact,'fullHex')||fact.textTruncated||fact.fullValueOmitted)lines.push('  记录不完整：仅保留已记录部分，完整材料须查看工作区或原始文件。');
    for(const [id,value]of Object.entries(fact))if(!own(mapped,id)&&!['truncated','textTruncated','fullValueOmitted'].includes(id))lines.push(`  ${id}：${stringify(value)}`);
    return lines;
  }
  function stepText(step,index=0){const lines=[`第 ${index+1} 步：${step.title||'已记录步骤'}`];if(step.formula)lines.push(`公式：${Array.isArray(step.formula)?step.formula.join('\n'):step.formula}`);if(step.principle)lines.push(`原理：${step.principle}`);for(const [i,value]of (step.values||[]).entries())lines.push(...factLines(value,`数据 ${i+1}`));if(step.availability)lines.push(`范围：${step.availability}`);if(step.omittedValues)lines.push(`另有 ${step.omittedValues} 项未记录。`);if(step.truncatedMetadata?.length)lines.push('标题、公式或说明超过记录容量，仅保存前缀。');return lines.join('\n');}
  function report(pageId,format='txt',currentRecord=null){
    if(!['txt','html'].includes(format))fail('报告格式仅支持 TXT 或 HTML。');
    const saved=store.reports.find(r=>r.pageId===pageId);if(!saved)fail('本页没有已完成或失败的执行记录，请先执行一次。');
    const history=saved.restored||!currentRecord||currentRecord.id!==saved.executionId||['stale','edited','incomplete'].includes(currentRecord.state)||!!currentRecord.historical;
    const lines=[`${saved.application} · 操作记录`,`${saved.pageTitle} / ${saved.actionTitle}`,`应用版本：${saved.applicationVersion}`,`记录时间：${saved.capturedAt}`,`记录编号：${saved.pageId} / ${saved.executionId}`,
      history?'记录状态：历史执行记录；输入或结果可能已经变化，以下仍为执行时保存的值。':'记录状态：本次执行记录；以下为执行时保存的值。',`执行状态：${statusLabels[saved.state]||saved.state}`,
      '此报告用于阅读；完整文件和可恢复页面状态请保存工作区。记录未提供的数据不会重新计算或补造。','', '参数'];
    for(const [key,value]of Object.entries(saved.options))lines.push(`${labels[key]||key}：${stringify(value)}`);
    for(const [title,values]of [['输入与来源',saved.inputs],['输出结果',saved.outputs]]){lines.push('',title);for(const [key,value]of Object.entries(values))lines.push(...factLines(value,key));}
    lines.push('','检查项');if(!Object.keys(saved.verification).length)lines.push('未记录独立校验结论。');for(const [key,value]of Object.entries(saved.verification))lines.push(`${labels[key]||key}：${stringify(value)}`);
    if(saved.returned.length){lines.push('','返回详情');saved.returned.forEach((value,index)=>lines.push(...factLines(value,`返回 ${index+1}`)));}
    if(saved.error)lines.push('','失败 / 取消信息',stringify(saved.error));
    lines.push('','已记录计算步骤');saved.steps.forEach((step,index)=>lines.push('',stepText(step,index)));if(!saved.steps.length)lines.push('执行路径未记录内部计算步骤。');if(saved.omittedSteps)lines.push(`另有${saved.omittedStepsAtLeast?'至少 ':''}${saved.omittedSteps} 步超过容量，未记录；此记录不完整。`);
    lines.push('','验证边界：结构解析、摘要一致性、签名值验证、证书链验证和信任结论分别判断；未执行的检查不构成通过。');
    const text=lines.join('\n');const escape=t=>t.replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    return {text:format==='txt'?text:`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escape(saved.pageTitle)} · 操作记录</title><style>body{font:15px/1.7 system-ui,sans-serif;max-width:1000px;margin:32px auto;padding:0 24px;color:#202923}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit}h1{font-size:22px}@media print{body{margin:0;max-width:none}}</style><h1>${escape(saved.application)} · 操作记录</h1><pre>${escape(text)}</pre></html>`,mime:format==='txt'?'text/plain;charset=utf-8':'text/html;charset=utf-8',filename:`操作记录-${pageId}.${format}`,historical:history};
  }
  function validateBatch(batch){
    if(!batch||typeof batch.source!=='string'||batch.source.length>1048576||!plain(batch.report)||!Array.isArray(batch.report.cases)||batch.report.cases.length>100||!Array.isArray(batch.selected)||!Array.isArray(batch.retries)||batch.retries.length>limits.retries||!['ALL','ISSUES','PASS','FAIL','ERROR','UNVERIFIED'].includes(batch.filter))fail('批量复核记录无效。');
    let source;try{source=JSON.parse(batch.source);}catch{fail('批量复核来源不是有效 JSON。');}
    if(!Array.isArray(source.cases)||source.cases.length!==batch.report.cases.length||batch.report.sourceText!==batch.source)fail('批量原报告与原始输入未绑定。');
    if(batch.report.cases.some(r=>!['PASS','FAIL','ERROR','UNVERIFIED'].includes(r.status)))fail('批量状态无效。');
    if(new Set(batch.selected).size!==batch.selected.length||batch.selected.some(i=>!Number.isInteger(i)||i<0||i>=source.cases.length||batch.report.cases[i].status==='PASS'))fail('批量选择包含成功例或无效原始序号。');
    for(const retry of batch.retries){if(!retry||!Array.isArray(retry.originalIndices)||!retry.report||!Array.isArray(retry.report.cases)||retry.originalIndices.length!==retry.report.cases.length||new Set(retry.originalIndices).size!==retry.originalIndices.length||retry.originalIndices.some(i=>!Number.isInteger(i)||i<0||i>=source.cases.length||batch.report.cases[i].status==='PASS'))fail('批量重试记录无效。');const sub=JSON.parse(retry.report.sourceText);if(JSON.stringify(sub.cases)!==JSON.stringify(retry.originalIndices.map(i=>source.cases[i])))fail('批量重试原始序号与输入不一致。');}
    return source;
  }
  function adoptBatch(snapshot){
    if(!snapshot?.report)return false;const source=snapshot.source,report=snapshot.report;
    if(store.batch?.source===source&&JSON.stringify(store.batch.report)===JSON.stringify(report))return false;
    const batch={source,report,filter:'ISSUES',selected:[],retries:[]};validateBatch(batch);store.batch=boundedData(batch);notify();return true;
  }
  function batchRows(filter=store.batch?.filter||'ALL'){if(!store.batch)return [];return store.batch.report.cases.map((row,index)=>({index,...clone(row)})).filter(row=>filter==='ALL'||filter==='ISSUES'&&row.status!=='PASS'||row.status===filter);}
  function setBatchFilter(filter){if(!store.batch)fail('尚无批量报告。');if(!['ALL','ISSUES','PASS','FAIL','ERROR','UNVERIFIED'].includes(filter))fail('批量筛选无效。');store.batch.filter=filter;notify();}
  function selectBatch(indices){if(!store.batch)fail('尚无批量报告。');const value={...store.batch,selected:[...indices]};validateBatch(value);store.batch.selected=[...indices];notify();}
  async function retryBatch({run,adapters,check=()=>{},source}={}){
    const batch=store.batch;if(!batch||source!==batch.source)fail('当前输入与原报告不一致，请先重新执行完整批量比对。');
    if(!batch.selected.length)fail('请先选择需要复核的失败、错误或无预期例。');if(batch.retries.length>=limits.retries)fail('单份原报告最多保留 20 次重试，请导出复核记录后重新完整比对。');
    const original=validateBatch(batch),indices=[...batch.selected].sort((a,b)=>a-b);
    if(indices.some(i=>batch.report.cases[i].error?.code==='DUPLICATE_ID'))fail('重复编号依赖完整输入上下文，请修改编号后重新执行完整批量比对。');
    if(typeof run!=='function'||!plain(adapters))fail('既有批量计算引擎未加载。');
    const document={...original,cases:indices.map(i=>original.cases[i])};const current=()=>{check();if(store.batch!==batch||source!==batch.source)throw Object.assign(Error('批量记录或页面已变化，未采用旧重试结果。'),{name:'AbortError'});};
    const guarded=Object.fromEntries(Object.entries(adapters).filter(([key,value])=>key!=='checkCancelled'&&typeof value==='function').map(([key,fn])=>[key,async item=>{current();const value=await fn(item);current();return value;}]));guarded.checkCancelled=current;
    current();const result=await run(JSON.stringify(document),guarded);current();
    const retry={createdAt:new Date().toISOString(),originalIndices:indices,report:boundedData(result)};validateBatch({...batch,retries:[...batch.retries,retry]});batch.retries.push(retry);notify();return clone(retry);
  }
  function batchExport({selectedOnly=false,filteredOnly=false}={}){const batch=store.batch;if(!batch)fail('尚无批量报告。');if(selectedOnly&&filteredOnly)fail('请选择一种子集导出范围。');const indices=filteredOnly?batchRows().map(row=>row.index):selectedOnly?[...batch.selected]:batch.report.cases.map((_,i)=>i);if(!indices.length)fail(filteredOnly?'当前筛选没有记录。':'请先选择记录。');const source=validateBatch(batch);return {format:'offline-crypto-tool.batch-review.v1',sourceText:batch.source,originalReport:clone(batch.report),exportScope:filteredOnly?'current-filter':selectedOnly?'selected':'all',filter:filteredOnly?batch.filter:null,selected:indices.map(index=>({originalIndex:index,originalNumber:index+1,input:clone(source.cases[index]),result:clone(batch.report.cases[index])})),retries:clone(batch.retries),notice:'原始报告保留；重试按原始序号单独归档，不替换原始失败。'};}
  function validate(data){
    if(!plain(data)||data.version!==1||Object.keys(data).some(k=>!['version','schemes','reports','batch'].includes(k))||!Array.isArray(data.schemes)||data.schemes.length>limits.schemes||!Array.isArray(data.reports)||data.reports.length>1000)fail('操作便利功能存档无效。');
    const ids=new Set(),names=new Set();for(const row of data.schemes){if(!plain(row)||typeof row.id!=='string'||ids.has(row.id)||Object.keys(row).some(k=>!['id','pageId','name','parameters'].includes(k)))fail('参数方案存档无效。');ids.add(row.id);nameOf(row.name);parameters(row.pageId,row.parameters);const key=`${row.pageId}\0${row.name}`;if(names.has(key))fail('参数方案名称重复。');names.add(key);}
    const pages=new Set();for(const record of data.reports){if(!plain(record)||record.version!==1||typeof record.pageId!=='string'||pages.has(record.pageId)||!Number.isSafeInteger(record.executionId)||!states.has(record.state)||!Array.isArray(record.steps)||!Array.isArray(record.returned)||!plain(record.inputs)||!plain(record.outputs)||!plain(record.options)||!plain(record.verification)||!Number.isSafeInteger(record.omittedSteps)||record.omittedSteps<0||record.steps.some(s=>!plain(s)||typeof s.title!=='string'||!Array.isArray(s.values)))fail('固定操作记录无效。');pages.add(record.pageId);}
    if(data.batch!==null)validateBatch(data.batch);boundedData(data);return true;
  }
  const api=Object.freeze({profiles,limits,saveScheme,getScheme,renameScheme,deleteScheme,planScheme,parameters,captureRecord,report,stepText,
    adoptBatch,batchRows,setBatchFilter,selectBatch,retryBatch,batchExport,validate,
    snapshot:()=>clone(store),subscribe(fn){listeners.add(fn);return()=>listeners.delete(fn);},
    release(pageId){store.reports=store.reports.filter(r=>r.pageId!==pageId);if(pageId==='capability-batch')store.batch=null;notify();},
    restore(data){validate(data);store=clone(data);for(const r of store.reports)r.restored=true;notify();}
  });
  globalThis.WorkspaceOperationProductivity=api;
  globalThis.WorkspaceSessionRegistry?.register('operation-productivity',{
    capture({pageIds}={}){const value=api.snapshot();if(pageIds){value.reports=value.reports.filter(r=>pageIds.includes(r.pageId));if(!pageIds.includes('capability-batch'))value.batch=null;}return value;},
    validate,restore:data=>api.restore(data),afterRender:()=>notify(),missingData:()=>newStore()
  });
})();
