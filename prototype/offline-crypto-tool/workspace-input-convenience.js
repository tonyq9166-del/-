/* Existing input receivers remain authoritative: drops dispatch their real change
 * event, and error copying reads the current failed operation only. */
(() => {
  'use strict';
  const wp=globalThis.WorkspaceProductivity,content=document.getElementById('content');
  if(!wp||!content)return;
  function targetFor(node) {
    const page=node.closest?.('.tool-page');if(!page||node.closest('.fo-page'))return null;
    const field=node.closest('.field'),label=node.closest('label');
    const input=(field||label)?.querySelector('input[type=file]');
    if(input)return {page,field,input};
    if(field&&wp.canUseInputFile?.(page.dataset.toolId,field.dataset.fieldId))return {page,field,input:null};
    return null;
  }
  function failure(page,message) {
    if(page.isConnected&&wp.activePage()===page&&typeof setOperationStatus==='function')setOperationStatus('error',message);
  }
  document.addEventListener('dragover',event=>{if(targetFor(event.target)&&[...(event.dataTransfer?.types||[])].includes('Files'))event.preventDefault();});
  document.addEventListener('drop',event=>{
    const target=targetFor(event.target);if(!target)return;
    event.preventDefault();event.stopPropagation();const files=[...(event.dataTransfer?.files||[])];if(!files.length)return;
    if(target.input?.disabled){failure(target.page,'当前文件输入不可用，请等待本次操作完成。');return;}
    if(files.length>1&&!target.input?.multiple){failure(target.page,'此字段只接收一个文件；请只拖入一份文件，原材料保留。');return;}
    if(target.input){const transfer=new DataTransfer();for(const file of files)transfer.items.add(file);target.input.files=transfer.files;target.input.dispatchEvent(new Event('change',{bubbles:true}));}
    else Promise.resolve(wp.acceptInputFile(target.page.dataset.toolId,target.field,files[0])).catch(error=>failure(target.page,error.message));
  });
  function failed(status){return ['error','failed'].includes(status.dataset.state||status.dataset.statusTone);}
  const failureSnapshots=new Map();
  const formSignature=page=>JSON.stringify([...page.querySelectorAll('.field:not(.field-output) textarea,.field:not(.field-output) input:not([type=file]),[data-option-id] select,[data-option-id] .segment.active,[data-fo-param]')].map(node=>[node.closest('[data-field-id],[data-option-id]')?.dataset.fieldId||node.closest('[data-option-id]')?.dataset.optionId||node.dataset.foParam,node.value??node.textContent]));
  function errorText(page,status) {
    const id=page.dataset.toolId,last=globalThis.WorkspaceLearning?.getRecord(id),record=last?.error?.message&&status.textContent.includes(last.error.message)?last:null,lines=[`工具：${wp.currentPageTitle?.()||id}`,`动作：${record?.action||'本次操作'}`];
    if(record)lines.push(`执行记录：${record.id}`);
    const fixed=record&&globalThis.WorkspaceOperationProductivity?.snapshot().reports.find(item=>item.pageId===id&&item.executionId===record.id);
    const algorithm=record?.options?.algorithm||fixed?.options?.algorithm||page.querySelector('[data-option-id=algorithm] select')?.value||page.querySelector('[data-option-id=algorithm] .segment.active')?.textContent||page.querySelector('[data-fo-param=algorithm],[data-fo-param=profile]')?.value;
    if(algorithm)lines.push(`算法：${algorithm}`);
    if(record?.error?.fieldId){const fact=record.inputFacts?.[record.error.fieldId];lines.push(`字段：${fact?.label||record.error.fieldId}；${record.error.message}`);if(fact?.bytes!==undefined)lines.push(`实际长度：${fact.bytes} 字节`);}
    else for(const help of page.querySelectorAll('.field-help.error')) {const field=help.closest('.field');lines.push(`字段：${wp.fieldLabel(field)||field?.dataset.fieldId||'未命名'}；${help.textContent}`);const counter=field?.querySelector('.byte-count,.field-count');if(counter)lines.push(`实际长度：${counter.textContent}`);}
    lines.push(`原始错误：${status.textContent}`);
    if(record?.error)lines.push(`本次执行错误：${typeof record.error==='string'?record.error:JSON.stringify(record.error)}`);
    return lines.join('\n');
  }
  function sync() {
    const page=wp.activePage();if(!page)return;
    for(const status of page.querySelectorAll('.operation-status,[data-fo-status]')) {
      let button=[...page.querySelectorAll('[data-copy-operation-error]')].find(node=>node._errorSource===status);
      if(!failed(status)){if(button)button.hidden=true;continue;}
      if(!button){button=document.createElement('button');button.type='button';button.className='command-action is-secondary';button.dataset.copyOperationError='';button.textContent='复制错误说明';button._errorSource=status;
        button.addEventListener('click',async()=>{if(!page.isConnected||wp.activePage()!==page||!failed(status)||!button._errorSnapshot)return;const snapshot=button._errorSnapshot,text=(formSignature(page)!==snapshot.form?'记录状态：历史失败；以下为失败时参数与错误。\n':'')+snapshot.text;try{const copied=typeof copyToClipboard==='function'?await copyToClipboard(text):await navigator.clipboard.writeText(text).then(()=>true);if(page.isConnected&&failed(status))button.textContent=copied?'已复制错误说明':'复制失败，请选择错误文字';}catch{if(page.isConnected)button.textContent='复制失败，请选择错误文字';}});
        const actions=status.closest('.operation-controls,.fo-operation-controls')?.querySelector('.command-bar,.fo-main-actions');if(actions)actions.append(button);else{const row=document.createElement('div');row.className='field-actions';row.append(button);status.after(row);}}
      const record=globalThis.WorkspaceLearning?.getRecord(page.dataset.toolId),key=`${record?.id||0}:${status.textContent}`;
      button.hidden=false;if(button._errorKey!==key){button._errorKey=key;let saved=failureSnapshots.get(page.dataset.toolId);if(saved?.key!==key){saved={key,text:errorText(page,status),form:formSignature(page),executionId:record?.id||null};failureSnapshots.set(page.dataset.toolId,saved);}button._errorSnapshot=saved;button.textContent='复制错误说明';}
    }
  }
  let queued=false;const queue=()=>{if(queued)return;queued=true;queueMicrotask(()=>{queued=false;sync();});};
  new MutationObserver(queue).observe(content,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:['data-state','data-status-tone']});
  sync();
})();
