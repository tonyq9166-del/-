(() => {
  "use strict";
  const wp = window.WorkspaceProductivity;
  const routing = window.WorkspaceMaterialRouting;
  const material = window.WorkspaceMaterialContext;
  if (!wp || !routing) return;
  const captures = new WeakMap(), pageRevisions = new WeakMap();
  const optionsFor = () => Object.fromEntries(['protocolVersion','cipherSuite','deriveType','algorithm'].map(k => [k,typeof activeOption === 'function' ? activeOption(k) : '']));
  const notify = (kind, text) => { if (typeof setOperationStatus === 'function') setOperationStatus(kind,text); };
  const release = item => { if (item?.material) material?.release(item.material); };
  const isOutput = f => f.classList.contains('field-output');
  let lifecycle;
  function readLifecycle(records) {
    for (const r of records) for (const node of r.removedNodes) {
      if (node.nodeType !== 1) continue;
      const pages = [...node.querySelectorAll('.tool-page')];
      if (node.matches('.tool-page')) pages.push(node);
      for (const page of pages) pageRevisions.set(page,(pageRevisions.get(page)||0)+1);
    }
  }
  function captureField(field) {
    const control = wp.fieldControl(field);
    if (!control) return;
    const page = wp.activePage(), pageId = wp.currentPageId(), fieldId = field.dataset.fieldId || '';
    const format = wp.fieldFormat(field), value = String(control.value ?? '');
    const produced = isOutput(field) ? material?.bound(field,value,format) : null;
    const source = produced ? null : wp.getInputFile?.(pageId,fieldId)?.file || field.querySelector('input[type=file]')?.files?.[0];
    const stale = isOutput(field) && (wp.resultRecords?.get(pageId)?.stale || wp.resultRecords?.get(pageId)?.lastAttemptIncomplete);
    if (stale) { notify('error','该结果已失效，未作为当前参数对应的材料暂存；请重新计算。'); return; }
    if (!value && !source && !produced) { notify('error','该字段没有可暂存的数据；零字节材料可从空文件读取。'); return; }
    if (value.length > wp.maxTransferCharacters || (source && source.size > Math.min(material?.MAX_BYTES || 1000000, Math.floor(wp.maxTransferCharacters / 2)))) { notify('error','材料超过会话暂存大小上限，未截断内容。'); return; }
    const token = {}, revision = pageRevisions.get(page) || 0; captures.set(field,token);
    const same = () => {
      if (lifecycle) readLifecycle(lifecycle.takeRecords());
      return captures.get(field) === token && (pageRevisions.get(page) || 0) === revision && (!produced || material.bound(field,value,format) === produced) && field.isConnected && wp.fieldControl(field) === control && wp.activePage() === page && control.value === value && wp.fieldFormat(field) === format && (!source || (wp.getInputFile?.(pageId,fieldId)?.file || field.querySelector('input[type=file]')?.files?.[0]) === source);
    };
    const finish = raw => {
      if (!same()) return;
      const item = {id:crypto.randomUUID?.() || `${Date.now()}-${Math.random().toString(16).slice(2)}`,pageId,pageTitle:wp.currentPageTitle(),fieldId,label:wp.fieldLabel(field),format,value,createdAt:new Date().toISOString()};
      if (pageId === 'cert-format' && fieldId === 'input' && typeof activeCertFormatNode === 'function') {
        item.certificateNodeId = activeCertFormatNode(); item.certificateRole = routing.certificateNodeRole(item.certificateNodeId);
        if (typeof activeCertFormatNodeLabel === 'function') item.label = activeCertFormatNodeLabel();
      }
      if (material) {
        const existing = material.bound(field,value,format);
        const spec = material.fieldContract(pageId,fieldId,optionsFor());
        // Output roles come from the producer binding, not current selectors.
        const role = existing?.role || item.certificateRole || (!isOutput(field) ? spec?.role : null) || 'unspecified';
        const provenance = existing?.provenance || (!isOutput(field) ? spec?.context : {}) || {};
        const inspection = wp.fieldInspectionFormat?.(field, control) || routing.inspectionFormat?.(pageId,fieldId,k => typeof activeOption === 'function' ? activeOption(k) : '') || '';
        if (!source && !existing && /^integer-/.test(inspection)) item.inspectionFormat = inspection;
        if (source) {
          if (!(raw instanceof Uint8Array) || raw.length !== source.size) throw Error('源文件大小与实际读取数据不一致，未暂存。');
          // File contents, not the upload-success label. No inferred DER/PEM type.
          item.format='十六进制';item.value=material.encode(raw,'hex');item.label += `（${source.name}原始文件字节）`;
          item.material=material.create({...item,raw,role:'unspecified',provenance:{sourceName:source.name}});
        } else if (existing) item.material=material.create({...item,raw:material.read(existing),role,provenance});
        else if (material.formatName(format) && !/^integer-/.test(inspection) && (pageId === 'encoding' || !/^representation:/.test(inspection))) {
          try { item.material=material.create({...item,role,provenance}); }
          catch (e) { if (e.code !== 'PEM_TEXT_ONLY') throw e; }
        }
        // Integer/structured controls and unsupported PEM keep their exact text.
      }
      item.profile = profileFor(item);
      wp.state.tray.unshift(item);
      wp.state.tray.splice(wp.maxTrayItems).forEach(release);
      wp.renderToolbar();notify('success',`已暂存“${item.label}”${item.material ? `，${item.material.byteLength}字节，${material.roleLabels[item.material.role]}` : '（保持原表示）'}。`);
    };
    if (source) return source.arrayBuffer().then(b=>finish(new Uint8Array(b))).catch(e=>{if(same())notify('error',e.message);});
    try { finish(); } catch(e) { notify('error',e.message || '材料读取失败，未暂存。'); }
  }
  function targetFields() {
    return [...(wp.activePage()?.querySelectorAll('.field:not(.field-output)') || [])].filter(field=>{
      const c=wp.fieldControl(field);return c && c.tagName!=='SELECT' && c.type!=='file' && !c.disabled && !c.readOnly && Boolean(field.dataset.fieldId) && !field.closest('[hidden]');
    }).map(field=>({field,control:wp.fieldControl(field),id:field.dataset.fieldId || '',
      label:wp.currentPageId()==='cert-format' && field.dataset.fieldId==='input' && typeof activeCertFormatNodeLabel==='function' ? `${activeCertFormatNodeLabel()}（当前节点）` : wp.fieldLabel(field),
      certificateRole:wp.currentPageId()==='cert-format' && field.dataset.fieldId==='input' && typeof activeCertFormatNode==='function' ? routing.certificateNodeRole(activeCertFormatNode()) : ''}));
  }
  function profileFor(item) {
    const guessed = item.profile || routing.classifyMaterial(item), role = item.material?.role;
    if (!role || role === 'unspecified') return guessed;
    const tls = ['client-random','server-random','premaster-secret','master-secret','handshake-secret','tls13-master-secret','traffic-secret','exporter-master-secret'].includes(role);
    const primary = tls ? 'tls-secret' : role.includes('certificate') ? 'certificate' : ['message','aad'].includes(role) ? 'message' : role === 'iv' ? 'random' : ['signature','ciphertext','public-key','private-key'].includes(role) ? role : 'binary';
    return Object.freeze({...guessed,primary,label:routing.KIND_LABELS?.[primary] || material.roleLabels[role],
      kinds:Object.freeze([primary]),roles:Object.freeze(tls ? [role,'tls-secret'] : [role]),basis:'recorded-material-role'});
  }
  const quickRoutes=item=>routing.routeCandidates({...item,profile:profileFor(item)}).slice(0,6);
  function routeButtons(item) {
    const routes=quickRoutes(item);if(!routes.length)return '';
    return `<div class="wp-route-actions"><span>快速带入</span>${routes.map(r=>`<button type="button" data-wp-direct-route="${wp.escapeHtml(r.id)}" data-wp-item-id="${wp.escapeHtml(item.id)}">${wp.escapeHtml(r.label)}</button>`).join('')}</div>`;
  }
  function profileMarkup(item) {
    const p=profileFor(item),m=item.material;
    const extra=m?` · ${m.byteLength}字节 · ${material.roleLabels[m.role]}${Object.entries(m.provenance).map(([k,v])=>` · ${k}=${v}`).join('')}`:'';
    return `<span class="wp-material-profile" title="内容分类是候选；用途和上下文以已记录信息为准">识别：${wp.escapeHtml(p.label)}${wp.escapeHtml(p.algorithms.length?' · '+p.algorithms.join('/').toUpperCase():'')}${wp.escapeHtml(extra)}</span>`;
  }
  function trayMarkup() {
    if(!wp.state.tray.length)return '<p class="wp-empty">当前会话还没有暂存材料。各字段右上角可以点击“暂存”。</p>';
    const targets=targetFields();
    return `<p class="wp-memory-notice">最多24项会话材料。带入前核对已记录用途、阶段和编码；未知用途不冒充已核验。</p><div class="wp-tray-list">${wp.state.tray.map(item=>`<article class="wp-tray-item" data-wp-tray-id="${wp.escapeHtml(item.id)}"><header><div><strong>${wp.escapeHtml(item.label)}</strong><span>${wp.escapeHtml(item.pageTitle)} · ${wp.escapeHtml(item.format)}</span>${profileMarkup(item)}</div><button type="button" class="wp-icon-button" data-wp-remove-tray="${wp.escapeHtml(item.id)}" aria-label="移除${wp.escapeHtml(item.label)}">×</button></header><p>${wp.escapeHtml(wp.maskedPreview(item))}</p>${routeButtons(item)}${targets.length?`<div class="wp-transfer-controls"><label>带入当前页字段<select data-wp-target>${targets.map(t=>`<option value="${wp.escapeHtml(t.id)}">${wp.escapeHtml(t.label)}</option>`).join('')}</select></label><button type="button" data-wp-apply-tray="${wp.escapeHtml(item.id)}">带入</button></div>`:'<p class="wp-empty-inline">当前没有可写入字段。</p>'}</article>`).join('')}</div><div class="wp-dialog-footer"><button type="button" data-wp-clear-tray>清空全部材料</button></div>`;
  }
  function encodingName(value) {
    const name=String(value||'').trim().toLowerCase();if(['hex','base16','十六进制'].includes(name))return 'hex';if(['字符串','文本','text','utf-8','utf8','utf-8 字符串','utf8 字符串'].includes(name))return 'text';return name;
  }
  function applyItem(item,target) {
    const page=wp.activePage(),pageId=wp.currentPageId();
    try {
      if(!routing.targetCompatible(profileFor(item),target))throw Error(`材料角色与“${target.label}”不匹配，未写入。`);
      if(target.control.disabled||target.control.readOnly||target.field.closest('[hidden]')||!target.control.isConnected)throw Error('目标字段不可写，未改变材料。');
      const segments=[...target.field.querySelectorAll('.segment')],wanted=encodingName(item.format);
      let segment=segments.find(b=>encodingName(b.textContent)===wanted&&!b.disabled),targetFormat=segment?.textContent.trim()||wp.fieldFormat(target.field),text=item.value;
      // The encoding page uses a source dropdown, not field segments. Prefer
      // the material's actual representation before attempting a UTF-8 view.
      const encodingInput=pageId==='encoding'&&target.id==='input';
      const sourceSelect=encodingInput?page.querySelector('[data-option-id="sourceFormat"] select'):null;
      const sourceOption=[...(sourceSelect?.options||[])].find(o=>!o.disabled&&encodingName(o.value)===wanted);
      if(encodingInput)targetFormat=sourceOption?item.format:item.material?'十六进制':targetFormat;
      const contract=routing.fieldContract(pageId,target.id),typed=material?.fieldContract(pageId,target.id,optionsFor());
      const targetInspection=wp.fieldInspectionFormat?.(target.field,target.control)||routing.inspectionFormat?.(pageId,target.id,k=>typeof activeOption==='function'?activeOption(k):'')||'';
      if(/^integer-/.test(item.inspectionFormat||'')&&!/^integer-/.test(targetInspection))throw Error('来源是整数表示，不是固定宽度字节；未把负号或分组当作字节分隔符。请先明确字节宽度与有符号编码。');
      if(item.material) {
        const provenance={...(typed?.context||{})};
        if(pageId==='tls-key')for(const other of targetFields().filter(t=>t.id!==target.id&&!t.field.hidden)) {
          const b=material.bound(other.field,other.control.value,wp.fieldFormat(other.field));
          const connection=b?.provenance.connectionId;
          if(connection) {
            if(provenance.connectionId && provenance.connectionId !== connection) throw Error('当前页面已有不同连接的材料，请先处理连接冲突。');
            provenance.connectionId=connection;
          }
        }
        material.transferCheck(item.material,{fieldId:target.id,contract:typed,provenance});
        const inspection=routing.inspectionFormat?.(pageId,target.id,k=>typeof activeOption==='function'?activeOption(k):'')||'';
        if(/^(integer-|representation:)/.test(inspection))throw Error('目标是整数或结构表示，不能把材料字节直接当作数值；请先显式转换。');
        if(!segment&&segments.length)segment=segments.find(b=>encodingName(b.textContent)==='hex'&&!b.disabled)||segments.find(b=>encodingName(b.textContent)==='base64'&&!b.disabled);
        if(!encodingInput)targetFormat=segment?.textContent.trim()||wp.fieldFormat(target.field);
        text=material.view(item.material,targetFormat);
      } else if(!wanted||(encodingInput?!sourceOption:segments.length?!segment:encodingName(targetFormat)!==wanted))throw Error('目标不支持来源表示，请先进行格式转换；未猜测编码。');
      if(text.length>wp.maxTransferCharacters)throw Error('转换后的表示超过带入大小上限，未截断或写入。');
      if(contract?.sec1&&(encodingName(targetFormat)!=='hex'||!routing.sec1Matches(contract.sec1==='uncompressed'?text.replace(/\s/g,''):text,contract.sec1)))throw Error('目标只接受规定的SEC1公钥，不接受DER/SPKI冒充点坐标。');
      if(contract?.bytes){const c=text.replace(/\s+/g,'');if(encodingName(targetFormat)!=='hex'||!new RegExp(`^[a-f\\d]{${contract.bytes*2}}$`,'i').test(c))throw Error(`目标需要${contract.bytes}字节十六进制。`);}
      if(target.control.value&&target.control.value!==text&&!window.confirm(`“${target.label}”已有内容。是否用“${item.label}”替换？`)){notify('idle','已取消带入，原内容与托盘材料保留。');return false;}
      if(wp.activePage()!==page||!target.control.isConnected)throw Error('目标页面已变化，未写入。');
      const oldValue=target.control.value,oldFormat=wp.fieldFormat(target.field);
      try {
        if(segment||(pageId==='encoding'&&target.id==='input'))wp.setFieldFormat(target.field,targetFormat);
        if(encodingName(wp.fieldFormat(target.field))!==encodingName(targetFormat))throw Error('目标编码切换失败。');
        if(typeof setFieldValue==='function')setFieldValue(target.id,text);else target.control.value=text;
        if(target.control.value!==text)throw Error('目标字段未接受完整内容。');
      } catch(e) {
        wp.setFieldFormat(target.field,oldFormat);
        if(typeof setFieldValue==='function')setFieldValue(target.id,oldValue);else target.control.value=oldValue;
        if(typeof rememberFieldState==='function')rememberFieldState(target.field,pageId);
        throw e;
      }
      // Remove stale upload sources only after text and format were accepted.
      if(typeof clearStoredUploadForField==='function')clearStoredUploadForField(pageId,target.id);else wp.clearInputFile?.(pageId,target.id);
      for(const f of target.field.querySelectorAll('input[type=file]'))f.value='';
      target.control.dispatchEvent(new Event('input',{bubbles:true}));
      if(item.material)material.bind(target.field,item.material,text,targetFormat);
      wp.scheduleFieldInspection?.(target.field,0);target.control.focus();return true;
    } catch(e){notify('error',e.message||'带入失败，原材料保留。');return false;}
  }
  function bestTarget(item,route) {
    const candidates=targetFields();
    if(item.material&&material) {
      const compatible=candidates.filter(t=>{try{material.transferCheck(item.material,{fieldId:t.id,contract:material.fieldContract(route.pageId,t.id,optionsFor())});return true;}catch{return false;}});
      // If the intended field exists but rejects this material, let applyItem
      // report its exact length/role/context error. All validation still runs
      // before any value or option is changed; no guessed target is written.
      return routing.selectBestTarget(route,profileFor(item),compatible,item) || routing.selectBestTarget(route,profileFor(item),candidates,item);
    }
    return routing.selectBestTarget(route,profileFor(item),candidates,item);
  }
  function prepareCertificateTarget(item,route) {
    if(route.pageId!=='cert-format')return true;
    if(typeof activeCertFormatNode!=='function'||typeof certFormatNodes==='undefined')throw Error('证书节点接口不可用。');
    const profile=profileFor(item),ids=certFormatNodes.map(([id])=>id),hasRole=profile.roles.some(r=>['root-certificate','issuer-certificate','leaf-certificate'].includes(r));
    let nodeId=routing.selectCertificateNode(profile,ids,item.certificateNodeId);
    if(!nodeId){const active=activeCertFormatNode();if(hasRole&&!profile.roles.includes(routing.certificateNodeRole(active)))throw Error('中间证书目标不唯一，请先选择正确节点。');if(!window.confirm(`材料未指定唯一证书节点，是否带入当前“${activeCertFormatNodeLabel()}”？`))return false;nodeId=active;}
    if(nodeId!==activeCertFormatNode()){
      if(typeof state==='undefined'||typeof storeCurrentCertFormatInput!=='function'||typeof renderContent!=='function')throw Error('证书节点切换接口不可用。');
      storeCurrentCertFormatInput();state.certFormatNode=nodeId;renderContent();
    }return true;
  }
  function scheduleDirectTransfer(item,route) {
    const pending=Object.freeze({itemId:item.id,routeId:route.id,startedAt:Date.now()});wp.state.pendingTransfer=pending;wp.closeDialog();wp.openProductPage(route.pageId);
    // Bind the request to the page selected by this action, not merely its ID.
    // Delayed controls may appear in that page; visiting another page (even
    // returning to the same ID/element) must not revive a queued write.
    const destination = () => {
      if(lifecycle)readLifecycle(lifecycle.takeRecords());
      const page=wp.activePage();
      return {page,revision:pageRevisions.get(page)||0,options:JSON.stringify(optionsFor())};
    };
    let targetPage=destination();
    const ownsDestination = () => {
      if(lifecycle)readLifecycle(lifecycle.takeRecords());
      return targetPage.page?.isConnected && wp.activePage()===targetPage.page && wp.currentPageId()===route.pageId &&
        (pageRevisions.get(targetPage.page)||0)===targetPage.revision && JSON.stringify(optionsFor())===targetPage.options;
    };
    let attempts=0;const schedule=typeof requestAnimationFrame==='function'?requestAnimationFrame:cb=>setTimeout(cb,16);
    const attempt=()=>{
      if(wp.state.pendingTransfer!==pending)return;
      if(!wp.state.tray.includes(item)||!ownsDestination()){wp.state.pendingTransfer=null;return;}
      attempts++;
      try{
        if(!prepareCertificateTarget(item,route)){wp.state.pendingTransfer=null;return;}
        // The explicit certificate-node selection can intentionally render a
        // new page. Only this synchronous preparation may renew the binding.
        if(route.pageId==='cert-format')targetPage=destination();
      }catch(e){wp.state.pendingTransfer=null;notify('error',e.message);return;}
      if(!ownsDestination()){wp.state.pendingTransfer=null;return;}
      const target=bestTarget(item,route);
      if(target){wp.state.pendingTransfer=null;if(applyItem(item,target))notify('success',`已将“${item.label}”带入“${target.label}”；用途未标明的材料不作一致性结论。`);return;}
      if(attempts<30&&Date.now()-pending.startedAt<5000){schedule(attempt);return;}
      wp.state.pendingTransfer=null;notify('error','目标没有匹配的可写字段；请核对用途和派生阶段，材料仍保留。');
    };schedule(attempt);
  }
  function openTray() {
    const body=document.createElement('div');body.innerHTML=trayMarkup();
    const dialog=wp.createDialog({title:'当前会话材料',description:'材料、用途和来源上下文一起带入，编码转换不改变原字节。',body,className:'wp-tray-dialog'});
    dialog.addEventListener('click',event=>{
      const remove=event.target.closest('[data-wp-remove-tray]');
      if(remove){const item=wp.state.tray.find(i=>i.id===remove.dataset.wpRemoveTray);release(item);wp.state.tray=wp.state.tray.filter(i=>i!==item);wp.renderToolbar();wp.closeDialog();openTray();return;}
      if(event.target.closest('[data-wp-clear-tray]')){wp.state.tray.forEach(release);wp.state.tray=[];wp.state.pendingTransfer=null;wp.renderToolbar();wp.closeDialog();openTray();return;}
      const direct=event.target.closest('[data-wp-direct-route]');
      if(direct){const item=wp.state.tray.find(i=>i.id===direct.dataset.wpItemId),route=routing.routes.find(r=>r.id===direct.dataset.wpDirectRoute);if(item&&route)scheduleDirectTransfer(item,route);return;}
      const apply=event.target.closest('[data-wp-apply-tray]');if(!apply)return;
      const item=wp.state.tray.find(i=>i.id===apply.dataset.wpApplyTray),id=apply.closest('[data-wp-tray-id]')?.querySelector('[data-wp-target]')?.value,target=targetFields().find(t=>t.id===id);
      if(item&&target&&applyItem(item,target))notify('success',`已将“${item.label}”带入“${target.label}”。`);wp.closeDialog();
    });
  }
  function enhanceFields() {
    const page=wp.activePage();if(!page)return;
    page.querySelectorAll('.field').forEach(field=>{
      if(field.querySelector('[data-wp-stash]'))return;
      const c=wp.fieldControl(field),actions=field.querySelector('.field-actions');
      if(!c||!actions||c.tagName==='SELECT'||c.type==='file')return;
      const b=document.createElement('button');b.type='button';b.className='small-button';b.dataset.wpStash='';b.textContent='暂存';b.title='暂存材料及已知用途，带入前核对目标';actions.append(b);
    });
  }
  // Upload/sample/transfer writes often do not dispatch DOM input events.
  // Observe the existing setter APIs so A -> B -> A cannot revive a pending
  // read or provenance. Do not alter DOM prototypes or classify Copy as an edit.
  function observeWrite(owner, name, resolveField, checkBinding) {
    const original = owner[name]; if (typeof original !== 'function') return;
    owner[name] = function (...args) {
      const f = resolveField(args[0]), p = f?.closest?.('.tool-page');
      const before = f ? [wp.fieldControl(f)?.value, wp.fieldFormat(f)] : null;
      const result = original.apply(this, args);
      if (f && p && before && (before[0] !== wp.fieldControl(f)?.value || before[1] !== wp.fieldFormat(f))) {
        captures.delete(f);pageRevisions.set(p,(pageRevisions.get(p)||0)+1);
        // A producer can bind its future output before the main app writes it.
        // Validate after the write: preserve that binding and lossless views,
        // discard metadata only when the displayed bytes really differ.
        if (checkBinding) material?.bound(f,String(wp.fieldControl(f)?.value??''),wp.fieldFormat(f));
      }
      return result;
    };
  }
  observeWrite(window,'setFieldValue',id=>typeof fieldById==='function'?fieldById(id):null,true);
  observeWrite(window,'setFieldSegmentActive',f=>f,false);
  observeWrite(wp,'setFieldFormat',f=>f,false);
  document.addEventListener('click',event=>{
    const segment=event.target.closest('.segment');if(segment&&!segment.classList.contains('active')){captures.delete(segment.closest('.field'));const p=segment.closest('.tool-page');if(p)pageRevisions.set(p,(pageRevisions.get(p)||0)+1);}
    const stash=event.target.closest('[data-wp-stash]');
    if(stash){event.preventDefault();event.stopImmediatePropagation();void captureField(stash.closest('.field'));}
    else if(event.target.closest('[data-wp-tray]'))openTray();
  },true);
  for(const name of ['input','change'])document.addEventListener(name,e=>{
    const f=e.target.closest?.('.field');if(f){captures.delete(f);material?.clearBinding(f);}
    const p=e.target.closest?.('.tool-page');if(p)pageRevisions.set(p,(pageRevisions.get(p)||0)+1);
  },true);
  const content=document.getElementById('content');
  if(content){lifecycle=new MutationObserver(records=>{readLifecycle(records);queueMicrotask(enhanceFields);});lifecycle.observe(content,{childList:true,subtree:true});}
  enhanceFields();Object.assign(wp,{openTray,enhanceFields,captureField,transferRoutes:routing.routes,quickTransferRoutes:quickRoutes,classifyMaterial:routing.classifyMaterial});
})();
