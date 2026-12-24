/* Adds standard-key actions inside the existing certificate conversion dialog.
 * No new page/menu, backend endpoint, account requirement or persistence.
 */
(() => {
  'use strict';
  const actions = new Map([
    ['jwk-import','JWK／JWKS → PKCS#8／SPKI'],
    ['jwk-export','标准密钥 → JWK／JWKS'],
    ['ssh-import','SSH公钥 → SPKI'],
    ['ssh-export','标准密钥 → SSH公钥'],
    ['derive-public','从私钥推导SPKI公钥']
  ]);
  const handles = action => actions.has(action)||action==='traditional';
  function mount(ui) {
    const group=document.createElement('optgroup');group.label='标准密钥交换格式';
    for(const [value,label] of actions){const option=document.createElement('option');option.value=value;option.textContent=label;group.append(option);}
    ui.get('[data-cr-action]').append(group);
    const hint=document.createElement('p');hint.className='cr-note';hint.dataset.standardKeyHint='';
    hint.textContent='JWK/JWKS支持RSA、P-256/P-384/P-521、Ed25519/X25519等标准密钥。SSH支持公钥及带选项行的密钥提取；PKCS#8附加属性不阻止转换。新格式每批最多32个文件、128个对象，单源2 MiB、合计16 MiB。EC/OKP私钥须由当前环境原生WebCrypto推导并核对公钥；不支持时明确失败。JWK附加属性不阻止读取；原属性及兼容说明随结果保存，裸密钥不承载原用途策略。SSH注释不带入SPKI。';
    ui.get('[data-cr-action]').closest('.cr-grid').after(hint);
    const clear=document.createElement('button');clear.type='button';clear.dataset.standardKeyClearFile='';clear.textContent='取消文件选择，改用文本';
    const sourceState=document.createElement('div');sourceState.className='cr-source-state';
    const sourceNote=document.createElement('span');sourceNote.className='cr-note';sourceNote.dataset.sourceSelection='';sourceNote.setAttribute('role','status');sourceNote.setAttribute('aria-live','polite');sourceState.append(sourceNote,clear);
    ui.get('[data-source-file]').closest('.cr-grid').after(sourceState);
    const syncSource=()=>{const files=Array.from(ui.get('[data-source-file]').files||[]);sourceState.hidden=!files.length;sourceNote.textContent=files.length?`当前使用 ${files.length} 个文件：${files.map(f=>f.name).join('、')}。下方文本保留，但不参与本次处理。`:'';};
    ui.get('[data-source-file]').addEventListener('change',syncSource);syncSource();
    ui.onDispose(()=>ui.get('[data-source-file]').removeEventListener('change',syncSource));
    clear.onclick=()=>{ui.get('[data-source-file]').value='';syncSource();ui.changed();ui.get('[data-source-text]').focus();};
    const sync=()=>{
      const a=ui.get('[data-cr-action]').value,active=handles(a);
      ui.get('[data-source-file]').multiple=active;
      ui.get('[data-cr-format]').disabled=['jwk-import','ssh-import'].includes(a);
      ui.get('[data-cr-output]').disabled=['jwk-export','ssh-export'].includes(a);
      hint.hidden=!active;
    };
    ui.get('[data-cr-action]').addEventListener('change',sync);ui.onSessionRestore?.(()=>{sync();syncSource();});sync();
    const overlay=ui.body.closest('.wp-dialog-overlay');
    if(!overlay){ui.onDispose(()=>ui.get('[data-cr-action]').removeEventListener('change',sync));return;}
    const wp=window.WorkspaceProductivity,owner=wp.activePage(),ownerId=owner?.dataset.toolId;
    // Source-page changes must end this dialog's work. Never close a newer
    // dialog from an old observer callback after a replacement has opened.
    const ownership=new MutationObserver(()=>{
      if(!overlay?.isConnected){ui.dispose();return;}
      if(owner&&(!owner.isConnected||wp.activePage()!==owner||owner.dataset.toolId!==ownerId)){
        const ownsActiveDialog=wp.state.activeDialog===overlay;
        ui.dispose();
        if(ownsActiveDialog)wp.closeDialog();else overlay.remove();
      }
    });
    const content=document.getElementById('content');
    if(content)ownership.observe(content,{childList:true,subtree:true,attributes:true,attributeFilter:['data-tool-id']});
    ui.onDispose(()=>ownership.disconnect());
    const keyboard=e=>{
      if(!overlay?.isConnected)return;
      if(e.key==='Escape'){e.preventDefault();e.stopPropagation();window.WorkspaceProductivity.closeDialog();return;}
      if(e.key!=='Tab')return;
      // One focus trap owns this event; the older shared dialog handler must
      // not retarget focus using controls hidden by an ancestor.
      e.stopPropagation();
      const items=[...overlay.querySelectorAll('button,input,select,textarea,summary,[tabindex]')].filter(x=>!x.matches(':disabled')&&x.tabIndex>=0&&x.getClientRects().length&&!x.closest('[inert]')&&getComputedStyle(x).visibility==='visible');
      if(!items.length)return;
      const first=items[0],last=items[items.length-1],focus=document.activeElement;
      if(!overlay.contains(focus)||(e.shiftKey&&focus===first)||(!e.shiftKey&&focus===last)){e.preventDefault();e.stopPropagation();(e.shiftKey?last:first).focus();}
    };
    document.addEventListener('keydown',keyboard,true);
    ui.onDispose(()=>{document.removeEventListener('keydown',keyboard,true);ui.get('[data-cr-action]').removeEventListener('change',sync);});
  }
  async function run(ui,g,{action,format,inputFormat}) {
    const files=Array.from(ui.get('[data-source-file]').files||[]),sources=[];
    if(files.length>32||files.some(f=>f.size>2*1048576)||files.reduce((n,f)=>n+f.size,0)>16*1048576)throw Error('新格式每批最多32个文件；单文件2 MiB，合计16 MiB。');
    for(const f of files){sources.push(new Uint8Array(await f.arrayBuffer()));if(!ui.valid(g))throw Error('读取已取消。');}
    if(!files.length){const text=ui.get('[data-source-text]').value;if(text.length>2*1048576||new TextEncoder().encode(text).length>2*1048576)throw Error('新格式文本最多2 MiB。');sources.push(text);}
    if(!ui.valid(g))throw Error('操作已取消。');
    if(typeof Worker!=='function')throw Error('当前环境缺少Worker，无法执行标准密钥转换。');
    return new Promise((resolve,reject)=>{
      const worker=new Worker(new URL('./workers/standard-key-conversion-worker.js?v=20261027-sharedresources1',document.baseURI));ui.worker(worker);
      let settled=false;
      const finish=(error,value)=>{if(settled)return;settled=true;clearTimeout(timer);worker.terminate();worker.onmessage=null;worker.onerror=null;worker.removeEventListener('messageerror',onMessageError);error?reject(error):resolve(value);};
      const timer=setTimeout(()=>finish(Error('标准密钥转换超过两分钟预算，请缩小批次。')),120000);
      ui.onCancel(()=>finish(Error('标准密钥转换已取消。')));
      worker.onerror=e=>finish(Error(e.message||'标准密钥Worker加载或执行失败。'));
      function onMessageError(){finish(Error('标准密钥Worker结果无法反序列化，未采用本次结果。'));}
      worker.addEventListener('messageerror',onMessageError);
      worker.onmessage=e=>{
        try {
          if(!e.data||typeof e.data!=='object'||Array.isArray(e.data))throw Error('标准密钥Worker消息结构错误。');
          if(e.data.id!==String(g))return;
          if(!ui.valid(g)){finish(Error('操作已取消。'));return;}
          if(e.data.error){finish(Error(e.data.error));return;}
          if(!Array.isArray(e.data.files)){finish(Error('标准密钥Worker结果结构错误。'));return;}
          finish(null,e.data.files);
        } catch(error) { finish(error); }
      };
      try{worker.postMessage({id:String(g),request:{action,sources,inputFormat,outputFormat:format}});}catch(error){finish(error);}
    });
  }
  function render(ui,files) {
    const host=ui.get('[data-cr-results]');let available=true;
    const retire=()=>{available=false;for(const file of files){if(file.data instanceof Uint8Array)file.data.fill(0);file.data='';}files.length=0;};
    ui.onClear(retire);ui.onDispose?.(retire);
    for(const file of files){
      const row=document.createElement('div');row.className='cr-file';const label=document.createElement('span');
      label.textContent=file.name;
      const save=document.createElement('button');save.type='button';save.textContent='保存文件';
      save.onclick=()=>{
        if(!available||!host.isConnected||!row.isConnected)return;
        const url=URL.createObjectURL(new Blob([file.data],{type:typeof file.data==='string'?'text/plain;charset=utf-8':'application/octet-stream'}));
        const a=document.createElement('a');a.href=url;a.download=file.name;document.body.append(a);
        try{a.click();}finally{a.remove();setTimeout(()=>URL.revokeObjectURL(url),10000);}
      };
      row.append(label,save);host.append(row);
    }
  }
  window.WorkspaceStandardKeyUi=Object.freeze({handles,mount,run,render});
})();
