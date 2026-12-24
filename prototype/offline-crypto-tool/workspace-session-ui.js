/* Explicit, local workspace files. Import validates everything before replacing state. */
(() => {
  'use strict';
  const registry=globalThis.WorkspaceSessionRegistry,codec=globalThis.WorkspaceSessionCodec;
  if(!registry||!codec||typeof state==='undefined')return;
  const host=document.getElementById('content'),topbar=document.querySelector('.topbar'),bar=document.createElement('div');
  if(!host||!topbar)return;
  bar.id='workspaceSessionToolbar';bar.className='workspace-session-toolbar';bar.setAttribute('aria-label','工作区保存与打开');
  const icon=path=>`<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="${path}"/></svg>`;
  bar.innerHTML=`<div class="session-save-group"><button type="button" data-session-save="all" aria-label="保存全部标签页" title="保存全部标签页、输入、参数、文件和结果">${icon('M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h12l4 4v12a2 2 0 0 1-2 2ZM7 3v6h10V3M7 21v-8h10v8')}<span>保存全部</span></button><button type="button" data-session-menu-toggle aria-label="更多保存选项" title="更多保存选项" aria-haspopup="menu" aria-expanded="false" aria-controls="workspaceSessionMenu">${icon('m7 10 5 5 5-5')}</button></div><button type="button" data-session-open aria-label="打开工作区" title="打开工作区">${icon('M3 7V5a2 2 0 0 1 2-2h5l2 3h7a2 2 0 0 1 2 2v1M3 7h5l2 3h11l-3 10H5L3 7Z')}<span>打开</span></button><input type="file" accept=".cworkspace" aria-label="选择工作区文件" hidden><div id="workspaceSessionMenu" class="workspace-session-menu" role="menu" aria-label="保存选项" popover="manual" hidden><button type="button" role="menuitem" tabindex="-1" data-session-save="current">仅保存当前标签页</button><button type="button" role="menuitem" tabindex="-1" data-session-recent>查看最近状态</button></div><div class="workspace-session-notice" data-session-notice role="region" aria-label="工作区提示" popover="manual" hidden><span data-session-status role="status" aria-live="polite" aria-atomic="true">尚未保存或打开工作区。</span><div class="session-notice-actions"><button type="button" data-session-undo hidden>撤销打开</button><button type="button" data-session-cancel hidden>取消</button><button type="button" data-session-dismiss aria-label="关闭工作区提示" title="关闭提示">${icon('m6 6 12 12M6 18 18 6')}</button></div></div>`;
  topbar.insertBefore(bar,topbar.querySelector('.wp-toolbar')||topbar.querySelector('#tabNavigation')?.nextSibling||null);topbar.classList.add('workspace-session-inline');
  const status=bar.querySelector('[data-session-status]'),input=bar.querySelector('input[type=file]'),menu=bar.querySelector('[role=menu]'),menuToggle=bar.querySelector('[data-session-menu-toggle]'),notice=bar.querySelector('[data-session-notice]');
  const menuItems=()=>[...menu.querySelectorAll('[role=menuitem]:not(:disabled)')];
  function positionFloating(node,anchor){
    if(node.hidden)return;
    const box=node.getBoundingClientRect(),factor=box.width/node.offsetWidth||1;
    node.style.maxWidth=`${Math.max(120,(window.innerWidth-24)/factor)}px`;node.style.maxHeight=`${Math.max(80,(window.innerHeight-24)/factor)}px`;
    const size=node.getBoundingClientRect(),target=anchor.getBoundingClientRect(),left=Math.max(12,Math.min(target.right-size.width,window.innerWidth-size.width-12)),top=Math.max(12,Math.min(target.bottom+8,window.innerHeight-size.height-12));
    node.style.left=`${(parseFloat(node.style.left)||0)+(left-size.left)/factor}px`;node.style.top=`${(parseFloat(node.style.top)||0)+(top-size.top)/factor}px`;
  }
  function showFloating(node,anchor){node.hidden=false;if(typeof node.showPopover==='function'&&!node.matches(':popover-open'))node.showPopover();positionFloating(node,anchor);}
  function hideFloating(node){if(typeof node.hidePopover==='function'&&node.matches(':popover-open'))node.hidePopover();node.hidden=true;}
  function closeMenu(returnFocus=false){hideFloating(menu);menuToggle.setAttribute('aria-expanded','false');if(returnFocus)menuToggle.focus({preventScroll:true});}
  function openMenu(last=false){showFloating(menu,menuToggle);menuToggle.setAttribute('aria-expanded','true');const items=menuItems();(last?items.at(-1):items[0])?.focus({preventScroll:true});}
  const hasVisibleDialog=()=>[...document.querySelectorAll('[role="dialog"][aria-modal="true"]')].some(dialog=>dialog.getClientRects().length&&!dialog.closest('[hidden],[inert]')&&getComputedStyle(dialog).visibility!=='hidden');
  // A manual popover lives above CSS dialogs. Keep the latest status/undo data,
  // but leave modal controls unobstructed; it remains in "查看最近状态".
  function showNotice(){if(!hasVisibleDialog())showFloating(notice,topbar);}
  function dismissNotice(){const focused=notice.contains(document.activeElement);hideFloating(notice);if(focused)menuToggle.focus({preventScroll:true});}
  menuToggle.addEventListener('keydown',event=>{if(['ArrowDown','ArrowUp'].includes(event.key)){event.preventDefault();openMenu(event.key==='ArrowUp');}});
  menu.addEventListener('keydown',event=>{const items=menuItems(),index=items.indexOf(document.activeElement);if(['ArrowDown','ArrowUp','Home','End'].includes(event.key)){event.preventDefault();const next=event.key==='Home'?0:event.key==='End'?items.length-1:(index+(event.key==='ArrowDown'?1:-1)+items.length)%items.length;items[next]?.focus();}else if(event.key==='Escape'){event.preventDefault();event.stopPropagation();closeMenu(true);}else if(event.key==='Tab')closeMenu(true);});
  notice.addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();event.stopPropagation();dismissNotice();}});
  document.addEventListener('pointerdown',event=>{if(!menu.hidden&&!menu.contains(event.target)&&!menuToggle.contains(event.target))closeMenu();},true);
  document.addEventListener('focusin',event=>{if(!menu.hidden&&!menu.contains(event.target)&&event.target!==menuToggle)closeMenu();if(event.target.closest?.('[role="dialog"][aria-modal="true"]'))hideFloating(notice);});
  const reposition=()=>{positionFloating(menu,menuToggle);positionFloating(notice,topbar);};window.addEventListener('resize',reposition);new ResizeObserver(reposition).observe(topbar);
  renderTabs();
  const initial=structuredClone(state),stateKeys=Object.keys(initial);
  const initialCertificateNodes=certFormatNodes.map(([id])=>id);
  const pageMaps=new Set(['formState','protocolFormState','protocolUploadState','protocolAnalyses','protocolSelectedRows','protocolPages']);
  const transient=new Set(['protocolParsingPage','protocolDetailOpen','tls13CaptureRequestId','tls13CaptureEnvironment','certIssuePendingExport']);
  // Overflow is calculated from the current viewport by renderTabs. Persist
  // actual tab order and selection, never a previous window's layout cache.
  const derived=new Set(['tabOverflowIds']);
  const owners={hashGuess:'hash-guess',random:'random',sm2:'sm2',rsa:'rsa',ecdsa:'ecdsa',attach:'attach-detach',certIssue:'cert-issue',certFormat:'cert-format',crl:'crl',esign:'esign',asn1:'asn1',timestamp:'timestamp',sm9:'sm9',tls13:'tls13-capture'};
  let views=new Map(),restoreTime=null,job=null,undo=null,pendingForms=null;
  const pageOwner=id=>String(id).split(':')[0];
  function currentPage(){return host.querySelector('.tool-page');}
  function rememberCertificateInput(page){
    // Node handlers change state before calling renderContent. The old DOM still
    // belongs to its marked node; never save that input into the new node or
    // recreate a node that the handler has just removed.
    const id=page.querySelector('[data-cert-node].active')?.dataset.certNode;
    if(!certFormatNodes.some(([known])=>known===id)||!Object.hasOwn(state.certFormatNodeValues,id)||!Object.hasOwn(state.certFormatNodeFormats,id))return;
    const control=page.querySelector('[data-field-id="input"] textarea,[data-field-id="input"] input:not([type=file])');
    if(!control)return;
    state.certFormatNodeValues[id]=control.value;
    state.certFormatNodeFormats[id]=detectDataFormat(control.value,state.certFormatNodeFormats[id]||'PEM');
  }
  function rememberView(){
    if(registry.restoring)return;
    const page=currentPage(),id=page?.dataset.toolId;if(!id)return;
    rememberCurrentFormState();
    if(id==='cert-format')rememberCertificateInput(page);
    const next=registry.forms.capture(page),old=views.get(id);
    if(old){const merged=new Map(old.controls.map(c=>[c.key,c]));for(const c of next.controls)merged.set(c.key,c);next.controls=[...merged.values()];}
    views.set(id,next);
    for(const key of views.keys())if(!state.openTabs.includes(key))views.delete(key);
  }
  function context(){return {pageIds:[...state.openTabs],activePage:state.activePage,root:currentPage(),restoredAt:restoreTime};}
  function afterRender(){for(const [,a]of registry.entries())a.afterRender?.(context());}
  function restoreView(){
    const root=currentPage(),data=views.get(state.activePage);pendingForms=null;
    if(root&&data){const missing=registry.forms.restore(root,data);if(missing.controls.length)pendingForms={root,data:missing};}
  }
  // A material handoff replaces one page's context. Its previous DOM cache
  // must not reapply old file inputs or delayed panel controls on arrival.
  function discardPageView(pageId){
    views.delete(pageId);
    if(pendingForms?.root?.dataset.toolId===pageId)pendingForms=null;
  }
  // Several protocol panels mount after the main page. Restore only unmatched
  // controls when they appear, once; never overwrite subsequent user edits.
  new MutationObserver(()=>{if(!pendingForms)return;const pending=pendingForms;if(!pending.root.isConnected){pendingForms=null;return;}pending.data=registry.forms.restore(pending.root,pending.data);if(!pending.data.controls.length)pendingForms=null;}).observe(host,{childList:true,subtree:true});
  const originalRender=renderContent;
  renderContent=function(...args){
    const prior=currentPage()?.dataset.toolId;rememberView();
    const result=originalRender.apply(this,args);
    if(!registry.restoring&&prior!==state.activePage){afterRender();restoreView();}
    return result;
  };
  function capture(scope='all'){
    rememberView();
    const pageIds=scope==='current'?[state.activePage]:[...state.openTabs];
    // The codec retains registered TCP packet bytes, not their lazy display
    // strings. Capture never formats a whole trace or mutates its result rows.
    const app={};for(const key of stateKeys){
      if(transient.has(key)||derived.has(key))continue;
      const owner=Object.entries(owners).find(([prefix])=>key.startsWith(prefix))?.[1];
      const value=owner&&!pageIds.includes(owner)?initial[key]:state[key];
      app[key]=pageMaps.has(key)?Object.fromEntries(Object.entries(value||{}).filter(([id])=>pageIds.includes(pageOwner(id)))):value;
    }
    app.openTabs=pageIds;app.activePage=state.activePage;app.recentPages=(state.recentPages||[]).filter(item=>pageIds.includes(item.id));
    const modules={};for(const [id,a]of registry.entries())modules[id]=a.capture({pageIds,scope});
    return {kind:'commercial-crypto-workspace',version:1,createdAt:new Date().toISOString(),scope,
      applicationVersion:globalThis.OFFLINE_CRYPTO_VERSION||globalThis.OfflineCryptoBuildInfo?.version||document.documentElement.dataset.version||null,
      app,certificateNodes:pageIds.includes('cert-format')?certFormatNodes.map(([id])=>id):[...initialCertificateNodes],
      views:new Map([...views].filter(([id])=>pageIds.includes(id))),modules};
  }
  const certificateNodeLabel=id=>id==='root'?'根证书':id==='end'?'终端证书':id==='middle'?'中间证书':`中间证书 ${id.slice(6)}`;
  function validateCertificateNodes(snapshot){
    const app=snapshot.app,values=app.certFormatNodeValues,formats=app.certFormatNodeFormats;
    // Version-1 archives predating the node list still contain the per-node
    // maps. Their insertion order preserves the middle-node order.
    const nodes=Object.hasOwn(snapshot,'certificateNodes')?snapshot.certificateNodes:
      ['root',...Object.keys(values).filter(id=>id!=='root'&&id!=='end'),'end'];
    const validId=id=>typeof id==='string'&&/^(?:root|end|middle(?:[1-9][0-9]{0,8})?)$/.test(id);
    if(!Array.isArray(nodes)||nodes.length<2||nodes.length>10000||nodes.some(id=>!validId(id))||new Set(nodes).size!==nodes.length||nodes[0]!=='root'||nodes.at(-1)!=='end'||nodes.slice(1,-1).some(id=>!id.startsWith('middle')))throw new Error('工作区证书节点清单无效');
    const ids=new Set(nodes);
    for(const map of [values,formats])if(Object.keys(map).length!==nodes.length||Object.keys(map).some(id=>!ids.has(id))||nodes.some(id=>!Object.hasOwn(map,id)))throw new Error('工作区证书节点与材料关联无效');
    if(nodes.some(id=>typeof values[id]!=='string'||!['PEM','Base64','十六进制'].includes(formats[id]))||!ids.has(app.certFormatNode))throw new Error('工作区证书节点材料或格式无效');
    return [...nodes];
  }
  function validate(snapshot){
    if(!snapshot||snapshot.kind!=='commercial-crypto-workspace'||snapshot.version!==1)throw new Error('不支持此工作区版本');
    const app=snapshot.app;
    if(!app||!Array.isArray(app.openTabs)||!app.openTabs.length||app.openTabs.length>pages.size||new Set(app.openTabs).size!==app.openTabs.length||app.openTabs.some(id=>!pages.has(id))||!app.openTabs.includes(app.activePage))throw new Error('工作区包含未知页面、重复标签或无效当前页');
    if(!(app.expandedGroups instanceof Set)||!Array.isArray(app.recentPages)||typeof app.sideMode!=='string')throw new Error('工作区导航状态无效');
    for(const key of Object.keys(app))if(!stateKeys.includes(key)||transient.has(key))throw new Error(`不支持的页面状态：${key}`);
    for(const key of stateKeys)if(!transient.has(key)&&!derived.has(key)&&!Object.hasOwn(app,key))throw new Error(`工作区缺少页面状态：${key}`);
    // Older version-1 files included this layout cache. Validate its data shape
    // for compatibility, then discard it rather than overriding today's layout.
    if(Object.hasOwn(app,'tabOverflowIds')&&(!Array.isArray(app.tabOverflowIds)||app.tabOverflowIds.some(id=>typeof id!=='string'||!pages.has(id))))throw new Error('工作区标签布局状态无效');
    for(const key of stateKeys){
      if(transient.has(key)||derived.has(key))continue;
      const template=initial[key],value=app[key];let valid;
      if(template===null)valid=value===null||value&&typeof value==='object'&&!Array.isArray(value);
      else if(Array.isArray(template))valid=Array.isArray(value);
      else if(template instanceof Set)valid=value instanceof Set;
      else if(typeof template==='object')valid=value&&typeof value==='object'&&!Array.isArray(value)&&!(value instanceof Set)&&!(value instanceof Map);
      else valid=typeof value===typeof template&&(typeof value!=='number'||Number.isFinite(value));
      if(!valid)throw new Error(`工作区页面状态类型无效：${key}`);
    }
    for(const key of pageMaps){if(!app[key]||typeof app[key]!=='object'||Array.isArray(app[key])||Object.keys(app[key]).some(id=>!app.openTabs.includes(pageOwner(id))))throw new Error(`工作区页面关联无效：${key}`);}
    globalThis.WorkspaceTlsPrivateRecoveryUi?.validateAnalyses?.(app.protocolAnalyses);
    globalThis.WorkspaceTlsSessionTransfer?.validateDecodedMaterials?.(app.formState?.tls?.tlsDecodedMaterials);
    const certificateNodes=validateCertificateNodes(snapshot);
    if(!(snapshot.views instanceof Map))throw new Error('工作区表单清单无效');
    const validatedViews=new Map();
    for(const [id,data]of snapshot.views){if(!app.openTabs.includes(id))throw new Error('表单关联了未打开的页面');validatedViews.set(id,registry.forms.normalize(data));}
    const entries=registry.entries(),modules={...snapshot.modules};
    if(!snapshot.modules||Array.isArray(snapshot.modules)||Object.keys(modules).some(id=>!entries.some(([known])=>known===id)))throw new Error('工作区模块不完整或版本不兼容');
    // Missing-module adapters inspect this validated snapshot, never the live
    // workspace. This lets old files omit tools introduced after they were saved
    // without discarding protocol state that actually requires those modules.
    for(const [id,a]of entries){try{if(!Object.hasOwn(modules,id)){if(typeof a.missingData!=='function')throw new Error('工作区缺少模块');modules[id]=a.missingData({pageIds:app.openTabs,app});}a.validate(modules[id],{pageIds:app.openTabs});}catch(e){throw new Error(`${id}：${e.message}`);}}
    return {...snapshot,views:validatedViews,certificateNodes,modules};
  }
  // Legacy result tables contain presentation markup. Keep their text/table layout,
  // but imported data cannot install handlers, URLs, controls, scripts or CSS.
  // Known certificate indentation is regenerated below from node order only.
  function safeResultHtml(html){
    const template=document.createElement('template');template.innerHTML=String(html||'');
    const tags=new Set(['DIV','SPAN','TABLE','THEAD','TBODY','TFOOT','TR','TH','TD','P','PRE','CODE','STRONG','B','EM','SMALL','DETAILS','SUMMARY','UL','OL','LI','BR','H2','H3','H4','SECTION','HEADER','FOOTER','TIME','A']);
    function clean(parent){for(const child of [...parent.childNodes]){if(child.nodeType===3)continue;if(child.nodeType!==1){child.remove();continue;}if(!tags.has(child.tagName)){child.replaceWith(document.createTextNode(child.textContent||''));continue;}for(const attr of [...child.attributes])if(!['class','role','aria-label','colspan','rowspan','open'].includes(attr.name))child.removeAttribute(attr.name);clean(child);}}
    clean(template.content);
    // The certificate-chain renderer encodes parent/child depth with 22px per
    // ordered node. Rebuild only that fixed presentation after stripping all
    // imported styles; arbitrary CSS, URLs and event handlers remain forbidden.
    for(const tree of template.content.querySelectorAll('div.cert-chain-result-tree')){
      const nodes=[...tree.children].filter(child=>child.matches('div.cert-chain-item'));
      for(const [index,node]of nodes.entries())node.setAttribute('style',`margin-left:${index*22}px`);
    }
    return template.innerHTML;
  }
  function apply(snapshot){
    registry.restoring=true;
    try{
      closeCertIssueExportDialog();
      for(const [key,value]of uploadRevisions)uploadRevisions.set(key,value+1);
      // The old form must not be remembered over the incoming form by renderContent.
      host.replaceChildren();
      pendingForms=null;
      for(const key of stateKeys)state[key]=transient.has(key)||derived.has(key)?structuredClone(initial[key]):snapshot.app[key];
      globalThis.WorkspaceTlsPrivateRecoveryUi?.restoreAnalyses?.(state.protocolAnalyses);
      certFormatNodes.splice(0,certFormatNodes.length,...snapshot.certificateNodes.map(id=>[id,certificateNodeLabel(id)]));
      state.tls13CaptureRequestId=Date.now();
      state.certFormatLastHtml=safeResultHtml(state.certFormatLastHtml);state.crlLastHtml=safeResultHtml(state.crlLastHtml);
      views=snapshot.views;restoreTime=new Date().toISOString();
      const ctx={pageIds:[...state.openTabs],restoredAt:restoreTime};
      for(const [id,a]of registry.entries())a.restore(snapshot.modules[id],ctx);
      render();
      afterRender();restoreView();
    }finally{registry.restoring=false;}
  }
  function restore(snapshot){
    snapshot=validate(snapshot);
    if(activeOperation||[...pendingFileReadPages.values()].some(n=>n>0))throw new Error('当前计算或文件读取尚未结束，请结束后再打开工作区；当前内容已保留。');
    const previous=codec.clone(capture());validate(previous);
    try{apply(snapshot);undo=previous;bar.querySelector('[data-session-undo]').hidden=false;say(`已恢复 ${state.openTabs.length} 个标签页。结果为保存时记录；可撤销本次打开。`);}
    catch(error){try{apply(previous);}catch(rollback){throw new Error(`恢复失败：${error.message}；回滚失败：${rollback.message}`);}throw new Error(`恢复失败，已还原原工作区数据；执行记录按历史保留。${error.message}`);}
    return {pageCount:state.openTabs.length,activePage:state.activePage};
  }
  function say(text,error=false){status.textContent=text;status.dataset.error=String(error);status.setAttribute('role',error?'alert':'status');notice.dataset.error=String(error);showNotice();}
  function busy(value){for(const b of bar.querySelectorAll('[data-session-save],[data-session-open],[data-session-undo]'))b.disabled=value;bar.querySelector('[data-session-cancel]').hidden=!value;bar.setAttribute('aria-busy',String(value));reposition();}
  function progress(p){if(job&&p.totalBytes>0)say(`${job.label} ${Math.min(100,Math.floor(100*p.loadedBytes/p.totalBytes))}%`);}
  async function task(label,fn){if(job)return;job={label,controller:new AbortController()};busy(true);say(label+'…');try{await fn({signal:job.controller.signal,onProgress:progress});}catch(e){say(e.name==='AbortError'?'操作已取消，当前工作区已保留。':e.message,true);}finally{job=null;busy(false);input.value='';}}
  async function save(scope){return task('正在保存工作区',async options=>{
    const snapshot=capture(scope);validate(snapshot);const blob=await codec.encode(snapshot,options);
    const productName=document.querySelector('.brand-title')?.firstChild?.textContent?.trim()||'密码工具箱';
    const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=`${productName}-${scope==='current'?'当前标签':'全部标签'}-${new Date().toISOString().replace(/[:.]/g,'-')}.cworkspace`;a.click();setTimeout(()=>URL.revokeObjectURL(url),60000);
    say(`已生成工作文件，包含 ${snapshot.app.openTabs.length} 个标签页及其材料和结果。`);
  });}
  bar.addEventListener('click',event=>{
    const b=event.target.closest('button');if(!b)return;
    if(b.hasAttribute('data-session-menu-toggle')){menu.hidden?openMenu():closeMenu(true);return;}
    if(b.hasAttribute('data-session-dismiss')){dismissNotice();return;}
    if(b.hasAttribute('data-session-recent')){closeMenu(true);showNotice();return;}
    if(menu.contains(b))closeMenu(true);
    if(b.hasAttribute('data-session-save'))void save(b.dataset.sessionSave);
    if(b.hasAttribute('data-session-open'))input.click();
    if(b.hasAttribute('data-session-cancel'))job?.controller.abort();
    if(b.hasAttribute('data-session-undo')&&undo){try{const saved=undo;restore(saved);say('已恢复打开工作文件前的工作区。');}catch(e){say(e.message,true);}}
  });
  input.addEventListener('change',()=>{const file=input.files[0];if(file)void task('正在读取工作区',async options=>{const snapshot=await codec.decode(file,options);const result=restore(snapshot);say(`已恢复 ${result.pageCount} 个标签页。结果为保存时记录；可撤销本次打开。`);});});
  globalThis.WorkspaceSession=Object.freeze({version:1,capture,validate,restore,save,discardPageView,extension:'.cworkspace'});
})();
