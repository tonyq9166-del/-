/* Learning records stay read-only. Explicit example buttons only fill reviewed input mappings. */
(() => {
  'use strict';
  const L=globalThis.WorkspaceLearning,C=globalThis.WorkspaceLearningCore,K=globalThis.WorkspaceLearningCatalog,A=globalThis.WorkspaceActionContracts;
  const host=document.getElementById('content');if(!host||!L||!C||!K||host.dataset.learningInstalled)return;
  host.dataset.learningInstalled='1';
  const panels=new Map();let queued=false,currentPage=null,disposed=false;
  const create=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e;};
  const setText=(e,text)=>{if(e.textContent!==text)e.textContent=text;};
  function paragraph(section,text,cls){if(text)section.append(create('p',text,cls));}
  function section(parent,title,key){const e=create('section',undefined,'learn-section');if(key)e.dataset.learningSection=key;e.append(create('h3',title));parent.append(e);return e;}
  const lines=value=>Array.isArray(value)?value.filter(text=>typeof text==='string'&&text.trim()):[];
  function actionLabel(pageId,action,p=currentPage){
    if(!action)return '';
    if(A.actions[action])return A.actions[action];
    try{const label=typeof toolConfigFor==='function'?toolConfigFor(pageId)?.actions?.find(item=>Array.isArray(item)&&item[0]===action)?.[1]:null;if(typeof label==='string'&&label.trim())return label.trim();}catch{}
    const button=p?.dataset.toolId===pageId?p.querySelector(`[data-run="${CSS.escape(action)}"]`):null;
    return button?.textContent?.trim()||K.pages[pageId]?.guide?.actions?.[action]?.title||action;
  }
  function list(parent,items,ordered=false){if(!items.length)return;const e=create(ordered?'ol':'ul',undefined,ordered?'learn-steps':'learn-list');for(const text of items)e.append(create('li',text));parent.append(e);}
  function fold(parent,title,key){const e=create('details',undefined,'learn-fold');e.dataset.learningFold=key;e.append(create('summary',title));const body=create('div',undefined,'learn-fold-body');e.append(body);parent.append(e);return body;}
  function onFirstOpen(details,fill){let loaded=false;details.addEventListener('toggle',()=>{if(details.open&&!loaded){loaded=true;fill();}});}
  function longValue(parent,summary,value){const detail=create('details');detail.append(create('summary',summary));onFirstOpen(detail,()=>detail.append(create('pre',value||'（零字节）','learn-data')));parent.append(detail);}
  const originLabels={'operation-input':'本次实际读取','operation-output':'本次实际输出','operation-return':'本次返回字段','draft-preview':'当前表示预览','prepared-material':'已准备材料','retained-material':'已保留材料','file-metadata':'文件信息','current-parameter':'当前选项'};
  function factText(f){
    if(f.role==='unused')return '本次不参与，不读取或校验';
    const text=[];
    if(f.source)text.push(`来源：${f.source}`);
    if(f.format)text.push(`表示：${f.format}`);
    if(Number.isSafeInteger(f.bytes))text.push(`${f.bytes}字节 / ${f.bytes*8}位`);
    else if(Number.isSafeInteger(f.fileBytes))text.push(`原文件${f.fileBytes}字节（非解码长度）`);
    if(f.hex!==undefined)text.push(`字节：${f.hex||'（零字节）'}${f.truncated?' …（仅展示前48字节）':''}`);
    else if(f.text!==undefined)text.push(`${f.text}${f.textTruncated?' …（摘要显示）':''}`);
    if(originLabels[f.origin])text.push(originLabels[f.origin]);
    return text.join(' · ');
  }
  // Empty filters and parser diagnostics are not useful material. Zero bytes
  // are meaningful only when an actual operation recorded an empty payload.
  const populated=f=>Boolean(f.source||f.hex||String(f.text||'').trim())||Number.isSafeInteger(f.fileBytes)||
    Number.isSafeInteger(f.bytes)&&(f.bytes>0||['operation-input','operation-output','operation-return','prepared-material','retained-material'].includes(f.origin));
  function facts(parent,items){
    items=items.filter(populated);if(!items.length)return;
    const list=create('dl',undefined,'learn-facts');
    for(const f of items){const row=create('div',undefined,'learn-fact');row.append(create('dt',f.label||f.id));const value=create('dd');value.append(create('span',A.labels[f.role]||A.labels.context,'learn-role'),create('span',factText(f)));if(f.fullHex&&f.truncated)longValue(value,`展开完整数据（${f.bytes}字节，Hex）`,f.fullHex);if(f.fullValueOmitted)paragraph(value,'此材料超过64 KiB，学习区仅保留长度和前48字节；完整材料仍在上方输入或输出中。','learn-caution');row.append(value);list.append(row);}parent.append(list);
  }
  function stepValues(parent,values){
    if(!Array.isArray(values)||!values.length)return;
    const data=create('dl',undefined,'learn-facts');
    for(const value of values){
      const row=create('div',undefined,'learn-fact'),dd=create('dd');row.append(create('dt',value.label||'数据'));
      const hex=value.fullHex??value.hex,raw=hex!==undefined?hex:String(value.text??''),preview=raw.slice(0,160);
      if(Number.isSafeInteger(value.bytes))paragraph(dd,`${value.bytes}字节 / ${value.bytes*8}位${hex!==undefined?' · Hex':''}`);
      if(raw.length>160)longValue(dd,`${preview}…（展开${value.truncated&&!value.fullHex||value.textTruncated?'已记录部分':'完整值'}）`,raw);
      else dd.append(create('pre',raw||'（零字节）','learn-data'));
      if((value.truncated&&!value.fullHex)||value.textTruncated)paragraph(dd,'超过单项记录上限，以上仅为已记录前缀，不能据此复算完整材料。','learn-caution');
      row.append(dd);data.append(row);
    }parent.append(data);
  }
  function calculationStep(parent,step,index,collapsed=false){
    const item=create('li',undefined,'learn-calculation-step'),title=step.title||`第${index+1}步`;
    item.dataset.learningStepIndex=String(index);
    Object.defineProperty(item,'_learningStep',{value:step});
    const fill=body=>{
      paragraph(body,step.principle);if(step.formula)body.append(create('pre',Array.isArray(step.formula)?step.formula.join('\n'):step.formula,'learn-formula'));
      stepValues(body,step.values);paragraph(body,step.availability,'learn-caution');
      if(step.omittedValues)paragraph(body,`本步另有${step.omittedValues}项超过字段数量上限，未保存。`,'learn-caution');
      if(step.truncatedMetadata?.length)paragraph(body,'本步标题、公式或说明过长，只记录了前缀；本步记录不完整。','learn-caution');
    };
    if(collapsed){const detail=create('details',undefined,'learn-step-detail');detail.append(create('summary',title));onFirstOpen(detail,()=>fill(detail));item.append(detail);}
    else{item.append(create('h4',title));fill(item);}
    parent.append(item);
  }
  function traceList(parent,trace){
    const size=6,list=create('ol',undefined,'learn-steps'),nav=create('div',undefined,'learn-trace-nav');
    const previous=create('button','上一页','learn-trace-more'),next=create('button','下一页','learn-trace-more'),range=create('span');let start=0;
    previous.type=next.type='button';previous.dataset.learningPrevious='';next.dataset.learningNext='';
    previous.setAttribute('aria-label','查看上一页计算步骤');next.setAttribute('aria-label','查看下一页计算步骤');
    range.setAttribute('aria-live','polite');
    const show=()=>{const end=Math.min(start+size,trace.length);list.replaceChildren();list.start=start+1;for(let i=start;i<end;i++)calculationStep(list,trace[i],i,true);previous.disabled=start===0;next.disabled=end===trace.length;range.textContent=`第 ${start+1}–${end} 步，共 ${trace.length} 步`;nav.hidden=trace.length<=size;};
    previous.addEventListener('click',()=>{if(start){start=Math.max(0,start-size);show();}});
    next.addEventListener('click',()=>{if(start+size<trace.length){start+=size;show();}});
    nav.append(previous,range,next);show();parent.append(list,nav);
  }
  function exportSteps(parent,pageId,label='导出本次计算步骤（JSON）'){
    const button=create('button',label,'learn-trace-export');button.type='button';
    paragraph(parent,'记录含输入、密钥和中间值。步骤保存在当前页面内存中，清空或关闭标签后释放；导出文件会保留这些数据。','learn-caution');
    button.addEventListener('click',()=>{const record=L.exportRecord(pageId);if(!record)return;const url=URL.createObjectURL(new Blob([JSON.stringify(record,null,2)],{type:'application/json;charset=utf-8'}));const a=create('a');a.href=url;a.download=`计算过程-${pageId}-${record.action}.json`;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);});parent.append(button);
  }
  function calculations(parent,explanation,pageId){
    const model=explanation.calculation,steps=Array.isArray(model?.steps)?model.steps:[],trace=explanation.trace||[];
    if(!steps.length&&!trace.length)return;
    const part=section(parent,'详细计算过程','calculation-detail');
    paragraph(part,model?.symbols||'符号：|| 表示字节拼接，XOR / ⊕ 表示按位异或，mod 表示取余；Hex每两位表示1字节。');
    if(steps.length){const plan=fold(part,'查看完整算法流程、公式与原理','calculation-principles');onFirstOpen(plan.parentElement,()=>{const flow=create('ol',undefined,'learn-steps');for(const [i,step]of steps.entries())calculationStep(flow,step,i);plan.append(flow);if(model.reference)paragraph(plan,`依据：${model.reference}`,'learn-caution');});}
    if(trace.length){
      const actual=section(part,`${explanation.historical?'保存的历史记录':'本次实际记录'} · ${trace.length}步`,'actual-trace');
      paragraph(actual,explanation.historical?'以下为工作文件中保存的计算步骤，未重新执行。':explanation.state==='returned'?'下面的数据在本次运算执行时记录。展开步骤查看公式和中间值。':'以下只记录本次已执行部分；操作没有产生可采用的成功结果。');
      traceList(actual,trace);
    }else paragraph(part,'执行后，这里会列出本次取得的步骤数据。引擎未提供的内部状态会在对应步骤注明，不以示例值填补。','learn-caution');
    if(explanation.traceOmitted)paragraph(part,`本次另有${explanation.traceOmittedAtLeast?'至少':''}${explanation.traceOmitted}步未记录。为保持页面流畅，重复分组或超出容量的步骤不逐一保存；最终计算结果不受影响。使用较短消息或较少迭代可查看更完整的过程。`,'learn-caution');
    for(const reason of explanation.traceOmissionReasons||[])paragraph(part,reason,'learn-caution');
    if(!explanation.previous&&['returned','failed','cancelled'].includes(explanation.state))exportSteps(part,pageId,explanation.historical?'导出保存的计算步骤（JSON）':'导出本次计算步骤（JSON）');
  }
  function example(parent,guide,formulas,pageId){
    const mappings=globalThis.WorkspaceLearningExamples?.forPage(pageId)||[];
    if(mappings.length){
      const part=section(parent,'教学示例','example');part.classList.add('learn-example');
      paragraph(part,'以下为公开示例。填入只修改列出的输入与参数，不执行计算；预期值不作为本次结果。','learn-example-label');
      for(const sample of mappings){
        part.append(create('h4',sample.title));
        const detail=create('details');detail.append(create('summary','查看完整示例输入和预期结果'));
        const labels=globalThis.WorkspaceLearningExamples.labels;
        list(detail,Object.entries(sample.options).map(([key,value])=>`${labels[key]||key}：${value}`));
        for(const [key,value]of Object.entries(sample.fields))detail.append(create('p',`${labels[key]||key}（${value.active}）`),create('pre',value.value||'（空）','learn-data'));
        paragraph(detail,`预期：${sample.expected}`);paragraph(detail,`依据：${sample.reference}`);part.append(detail);
        const button=create('button',`填入 ${sample.title} 示例`,'small-button');button.type='button';button.dataset.learningExample=sample.id;
        button.addEventListener('click',()=>{try{globalThis.WorkspaceLearningExamples.apply(pageId,sample.id);}catch(error){setOperationStatus('error',error.message);}});part.append(button);
      }
      return;
    }
    const model=guide.example,extra=model?[]:formulas.filter(text=>/^教学示例[：:]/.test(text));
    if(!model&&!extra.length)return;
    const part=section(parent,model?.title||'教学示例','example');part.classList.add('learn-example');
    paragraph(part,'下面是用于理解步骤的小例子，与当前输入和本次运算结果无关。','learn-example-label');
    if(lines(model?.input).length){part.append(create('h4','示例输入'));list(part,lines(model.input));}
    if(lines(model?.steps).length){part.append(create('h4','示例步骤'));list(part,lines(model.steps),true);}
    for(const formula of extra)part.append(create('pre',formula.replace(/^教学示例[：:]\s*/,''),'learn-formula'));
    if(lines(model?.result).length){part.append(create('h4','示例预期'));list(part,lines(model.result));}
  }
  function references(parent,items){
    for(const text of items){const p=create('p'),url=text.match(/https?:\/\/[^\s）)]+/);if(url){const before=text.slice(0,url.index).replace(/[（(]\s*$/,'').trim();const link=create('a',before||url[0]);link.href=url[0];link.target='_blank';link.rel='noopener noreferrer';p.append(link);}else p.textContent=text;parent.append(p);}
  }
  function renderBody(panel,p){
    const context=L.snapshot(p);if(!context)return;
    let record=L.getRecord(context.pageId);
    if(record&&!record.historical&&record.owner!==p)record={...record,state:'stale'};
    const explanation=C.explain(context,record);if(!explanation)return;
    const catalog=K.pages[context.pageId],guide=explanation.guide||catalog.guide||{},actionGuide=guide.actions?.[context.action]||{};
    // Compare small view metadata, not megabytes of immutable trace values on
    // every input event. Old saved traces may be much larger than new limits.
    const {trace,previous,...metadata}=explanation;
    const previousMetadata=previous?{...previous,trace:undefined,traceCount:previous.trace?.length||0}:null;
    const model=JSON.stringify({explanation:metadata,previous:previousMetadata,traceCount:trace?.length||0,guide,action:context.action});
    if(panel._model===model&&(!trace?.length||panel._trace===trace)&&panel._previousTrace===previous?.trace)return;
    panel._model=model;panel._trace=trace;panel._previousTrace=previous?.trace;
    const body=panel.querySelector('[data-learning-body]'),fragment=document.createDocumentFragment();
    const expanded=new Set([...body.querySelectorAll('[data-learning-fold][open]')].map(item=>item.dataset.learningFold));
    const intro=section(fragment,'当前要做什么','task');paragraph(intro,explanation.overview,'learn-goal');
    const status=create('p',explanation.stateLabel,'learn-state');status.dataset.learningState=explanation.state;intro.append(status);
    if(record?.historical)paragraph(intro,'此记录从工作文件恢复，保留保存时的输入、参数和结果；打开工作区没有重新执行计算。','learn-caution');
    if(explanation.error){const error=create('div',undefined,'learn-error');error.append(create('strong','本次需要处理'));paragraph(error,explanation.error.message);if(explanation.error.fieldId){const label=context.fields[explanation.error.fieldId]?.label;if(label)paragraph(error,`请先检查「${label}」。`);}intro.append(error);}
    const steps=lines(actionGuide.steps||guide.steps);
    if(steps.length){const how=section(fragment,actionGuide.title?`这一步怎么操作 · ${actionGuide.title}`:'这一步怎么操作','steps');list(how,steps,true);}
    const current=lines(explanation.current),formulas=lines(explanation.formulas),actualFormulas=formulas.filter(text=>!/^教学示例[：:]/.test(text));
    if(current.length||actualFormulas.length){const calculation=section(fragment,'结合当前输入理解计算','calculation');for(const text of current)paragraph(calculation,text);for(const formula of actualFormulas)calculation.append(create('pre',formula,'learn-formula'));}
    calculations(fragment,explanation,context.pageId);
    example(fragment,guide,formulas,context.pageId);
    const interpretation=lines(actionGuide.results||guide.results),boundaries=lines(explanation.boundaries);
    if(interpretation.length||explanation.outputNote||boundaries.length){const result=section(fragment,'结果怎么看','results');list(result,interpretation);paragraph(result,explanation.outputNote,'learn-current-result');for(const text of boundaries)paragraph(result,text,'learn-caution');}
    const pitfalls=lines(guide.pitfalls);if(pitfalls.length){const problems=section(fragment,'失败时先查哪里','troubleshooting');list(problems,pitfalls);}
    const inputs=(explanation.inputs||[]).filter(populated),outputs=(explanation.outputs||[]).filter(populated),returns=(explanation.returnFacts||[]).filter(populated);
    if(inputs.length||outputs.length||returns.length){const detail=fold(fragment,'查看当前材料与结果明细','materials');if(inputs.length){detail.append(create('h4','输入与参数'));facts(detail,inputs);}if(outputs.length){detail.append(create('h4','输出材料'));facts(detail,outputs);}if(returns.length){detail.append(create('h4','结果详情'));facts(detail,returns);}}
    if(explanation.previous){const previous=fold(fragment,'查看上次执行记录（不代表当前结果）','history');paragraph(previous,`上次动作：${actionLabel(context.pageId,explanation.previous.action,p)}`);const options=Object.entries(explanation.previous.options||{}).filter(([,value])=>String(value).trim());if(options.length)paragraph(previous,`上次配置：${options.map(([key,value])=>{const label=context.fields[key]?.label||p.querySelector(`[data-option-id="${CSS.escape(key)}"]`)?.querySelector('span,label')?.textContent?.trim();return label?`${label}：${value}`:String(value);}).join('；')}`);facts(previous,Object.entries(explanation.previous.outputFacts||{}).map(([id,f])=>({id,...f})));if(explanation.previous.trace?.length){traceList(previous,explanation.previous.trace);if(explanation.previous.traceOmitted)paragraph(previous,`另有${explanation.previous.traceOmittedAtLeast?'至少':''}${explanation.previous.traceOmitted}步超过容量，未保存。`,'learn-caution');exportSteps(previous,context.pageId,'导出上次执行步骤（JSON）');}}
    const theory=lines(explanation.theory),refs=lines(explanation.references).filter(text=>!/^当前工具对应模块|^当前页面|^以当前工具/.test(text));
    if(theory.length||refs.length){const more=fold(fragment,'原理与参考资料','references');for(const text of theory)paragraph(more,text);if(refs.length){more.append(create('h4','参考资料'));references(more,refs);}}
    body.replaceChildren(fragment);
    for(const details of body.querySelectorAll('[data-learning-fold]'))details.open=expanded.has(details.dataset.learningFold);
  }
  function makePanel(id){
    const panel=create('details');panel.dataset.learningPanel=id;
    const summary=create('summary');summary.append(create('strong','学习说明'),create('span','','learn-summary'));panel.append(summary);
    const body=create('div');body.dataset.learningBody='';panel.append(body);
    panel.addEventListener('toggle',()=>{if(panel.open&&currentPage?.dataset.toolId===id)renderBody(panel,currentPage);});
    return panel;
  }
  function openIds(){
    // Use the actual tab registry only when its shape is recognizable. Never
    // release another page based solely on which page happens to be visible.
    try{if(typeof state!=='undefined'){const tabs=state.tabs||state.openTabs;if(Array.isArray(tabs)&&tabs.every(t=>typeof t==='string'||t&&typeof t.id==='string'))return new Set(tabs.map(t=>typeof t==='string'?t:t.id));}}catch{}
    const tabs=[...document.querySelectorAll('#tabs [role="tab"]')];
    const ids=tabs.map(t=>t.dataset.pageId||t.dataset.page||t.dataset.tabId).filter(Boolean);
    return ids.length===tabs.length&&ids.length?new Set(ids):null;
  }
  function render(){
    queued=false;const p=host.querySelector('.tool-page[data-tool-id]');currentPage=p;
    for(const element of host.querySelectorAll(':scope > [data-learning-panel]'))if(element.dataset.learningPanel!==p?.dataset.toolId)element.remove();
    // Closing the last tool usually displays home (or no tool). Retire closed
    // records before that early return, so reopening is genuinely a new tab.
    const open=openIds();
    if(open)for(const key of panels.keys())if(key!==p?.dataset.toolId&&!open.has(key)){panels.get(key).remove();panels.delete(key);L.release(key);}
    if(!p||!K.pages[p.dataset.toolId])return;
    const id=p.dataset.toolId;
    let panel=panels.get(id);if(!panel){panel=makePanel(id);panels.set(id,panel);}
    if(panel.parentNode!==host||panel.previousElementSibling!==p)p.insertAdjacentElement('afterend',panel);
    const r=L.getRecord(id),algorithm=p.querySelector('[data-option-id="algorithm"] select')?.value||'';
    // Historical records retain their saved state across passive DOM rebuilds.
    // Their owner is not a live publication guard; genuine edits still change
    // r.state through the normal invalidation path and must remain visible.
    const status=r?C.states[r.historical||r.owner===p?r.state:'stale']:'操作步骤、示例与结果解读';
    const actualInput=r?.state==='returned'&&!r.pendingPublication&&r.owner===p?Object.entries(r.inputFacts||{}).find(([key,f])=>['input','message','plaintext','ciphertext'].includes(key)&&Number.isSafeInteger(f.bytes))?.[1]:null;
    const actualOutput=actualInput?Object.values(r.outputFacts||{}).find(f=>Number.isSafeInteger(f.bytes)):null;
    const arrow=actualInput&&actualOutput?`${actualInput.bytes}字节 → ${actualOutput.bytes}字节`:'';
    setText(panel.querySelector('.learn-summary'),[algorithm,r?actionLabel(id,r.action,p):'',arrow,status].filter(Boolean).join(' · '));
    if(panel.open)renderBody(panel,p);
  }
  function schedule(){if(queued||disposed)return;queued=true;queueMicrotask(()=>{try{render();}catch{queued=false;}});}
  const dispose=L.subscribe(schedule);
  const observer=new MutationObserver(records=>{
    if(records.some(r=>!r.target.closest?.('[data-learning-panel]')&&[...r.addedNodes,...r.removedNodes].some(n=>n.nodeType===1&&!n.matches?.('[data-learning-panel]'))))schedule();
  });observer.observe(host,{childList:true,subtree:true});
  const tabs=document.getElementById('tabs');if(tabs)observer.observe(tabs,{childList:true,subtree:true});
  for(const type of ['input','change','click'])document.addEventListener(type,e=>{if(e.target.closest?.('.tool-page')&&!e.target.closest?.('[data-learning-panel]'))schedule();},true);
  document.addEventListener('workspace:output-changed',schedule);document.addEventListener('workspace:input-changed',schedule);
  globalThis.WorkspaceLearningUi=Object.freeze({refresh:schedule,dispose(){disposed=true;dispose();observer.disconnect();for(const p of panels.values())p.remove();panels.clear();}});
  render();
})();
