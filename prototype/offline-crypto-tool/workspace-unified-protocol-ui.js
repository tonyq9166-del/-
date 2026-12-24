(() => {
  "use strict";
  const wp = window.WorkspaceProductivity, D = window.WorkspaceProtocolDispatch, id = "protocol-all";
  if (!wp?.integratedHandlers || !D) return;
  const titles = {tls:"TLS / TLCP",ssh:"SSH / CSSH",ipsec:"IKE / IPsec",ukey:"UKey / APDU",tcp:"TCP 连接与其他载荷",sip:"SIP / UDP 信令"};
  const C = window.WorkspaceUnifiedFlowCore;
  if (!C) return;
  const filters = { protocol: "", query: "" };
  const view = { page: 1, selected: "", evidence: "", attention: false, detailOpen: false, proofPage:1, certPage:1 };
  const pageSize = 25;
  const targetFor = kind => kind === 'sip' ? 'tcp' : kind;
  const targetTitle = kind => kind === 'sip' ? 'TCP 页面 · SIP / UDP 信令' : titles[kind];
  const videoFields = ['videoDeviceKey','videoServerKey','videoVkek','videoPrivateKey'];
  let queryTimer=0,evidenceTimer=0;
  let filterOpen = false;
  const protocolName = C.protocolName;
  function clearAliases() {
    for (const kind of D.ids) { const key = `${id}:${kind}`; delete state.protocolAnalyses[key]; delete state.protocolSelectedRows[key]; delete state.protocolPages[key]; }
  }
  function clear() { clearTimeout(queryTimer);clearTimeout(evidenceTimer);clearAliases(); filters.protocol = ""; filters.query = ""; filterOpen = false; Object.assign(view,{page:1,selected:"",evidence:"",attention:false,detailOpen:false,proofPage:1,certPage:1}); }
  function operationStatus() {
    const result = state.protocolAnalyses[id];
    if (!result?.analyses) return {};
    const failures = result.failures?.length || 0;
    const coverage = result.captureCoverage;
    if (coverage?.truncated) return {statusState:"warn",statusText:`已解析 ${Number(result.scannedFrames).toLocaleString()} 个完整帧；文件末尾记录不完整（偏移 ${coverage.incompleteRecordOffset}，剩余 ${coverage.trailingBytes} 字节），未完成全文件核验。${failures?`另有 ${failures} 项解析异常。`:""}`};
    if (Object.values(result.analyses).some(a => a.packetBoundaryEvidence?.count)) return {statusState:"warn",statusText:"已保留可解析会话；部分报文的载荷边界或分片不完整，详见报文线索。"};
    const usb=result.analyses.ukey?.usbCapture;
    if(usb?.totals.usbFrames&&!Object.values(result.analyses).some(a=>a.rows?.length))return {statusState:'warn',statusText:`已扫描 ${Number(result.scannedFrames).toLocaleString()} 帧，识别到 ${usb.totals.devices} 个USB设备；尚未识别到支持的应用指令，设备与原始传输见下方。`};
    return { statusState: failures ? "warn" : "success", statusText: failures
      ? `解析完成，${failures} 项解析异常，见下方结果。`
      : `解析完成：已扫描 ${Number(result.scannedFrames).toLocaleString()} 帧。` };
  }
  function renderFilters() {
    const result = state.protocolAnalyses[id], option = (value,label) => `<option value="${escapeHtml(value)}"${filters.protocol === value ? " selected" : ""}>${escapeHtml(label)}</option>`;
    const choices = D.ids.map(kind => {
      const rows = result?.analyses?.[kind]?.rows || [], counts = new Map();
      for (const row of rows) { const name = protocolName(kind,row); counts.set(name,(counts.get(name)||0)+1); }
      return `<optgroup label="${escapeHtml(titles[kind])}">${option(kind,`${titles[kind]} · 全部${result ? `（${rows.length}）` : ""}`)}${[...counts].map(([name,count])=>option(`${kind}:${name}`,`${name}（${count}）`)).join("")}</optgroup>`;
    }).join("");
    return `<details class="protocol-auxiliary protocol-filters" data-unified-filters${filterOpen ? " open" : ""}>
      <summary>筛选条件（可选） · ${filters.protocol || filters.query ? "已启用筛选" : "全部协议"}</summary>
      <div class="protocol-auxiliary-content"><div class="protocol-field-grid">
        <label><span class="field-label">协议类型</span><select class="option-select" data-unified-filter="protocol" aria-label="协议类型">${option("","全部协议")}${choices}</select></label>
        <label><span class="field-label">IP、端口或关键字</span><input type="search" class="option-select" data-unified-filter="query" aria-label="IP、端口或关键字" value="${escapeHtml(filters.query)}" placeholder="在已有解析结果中查找"></label>
      </div><button type="button" class="small-button" data-unified-filter-reset>重置筛选</button></div>
    </details>`;
  }
  const esc = value => escapeHtml(String(value ?? ""));
  const short = (value, maximum = 160) => { const s=String(value ?? ""); return s.length > maximum ? `${s.slice(0,maximum)}…` : s; };
  const endpoint = (address,port) => `${address || "端点未记录"}${port !== "" && port !== undefined && port !== null ? `:${port}` : ""}`;
  const checkText = group => { const yes=group.checks.filter(c=>c.state==="pass").length,no=group.checks.filter(c=>c.state==="fail").length,pending=group.checks.filter(c=>c.state==="pending").length,history=group.checks.filter(c=>c.state==="history").length; return [yes?`${yes} 项通过`:"",no?`${no} 项未通过`:"",pending?`${pending} 项未执行`:"",history?`${history} 项历史记录`:""].filter(Boolean).join("，") || "未执行密码学核验"; };
  const overviewHtml=(result,o)=>`<div><dt>已扫描</dt><dd>${Number(result.scannedFrames||0).toLocaleString()} 帧</dd></div><div><dt>会话</dt><dd>${o.groups.toLocaleString()}</dd></div><div><dt>提取证书</dt><dd>${o.certificates}</dd></div><div><dt>密码学核验</dt><dd>${o.passedChecks||o.failedChecks?`${o.passedChecks} 项通过`:"未执行"}${o.failedChecks?` · <span class="unified-tone-error">${o.failedChecks} 项未通过</span>`:""}${o.historicalChecks?` · ${o.historicalChecks} 项历史记录`:""}</dd></div>`;
  const rowsHtml=(groups,total,start=0)=>groups.map((group,index)=>`<tr data-unified-row="${esc(group.id)}"${group.id===view.selected?' class="unified-selected"':""}><td class="unified-frame-number">${start+index+1}</td><td><button type="button" class="unified-flow-select" data-unified-select="${esc(group.id)}" aria-expanded="${group.id===view.selected}" aria-controls="unifiedFlowOverview" aria-label="${group.id===view.selected?'收起':'展开'}会话概要：${esc(endpoint(group.row.sourceAddress,group.row.sourcePort))} 至 ${esc(endpoint(group.row.destinationAddress,group.row.destinationPort))}"><svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="m6 3 5 5-5 5" fill="none" stroke="currentColor" stroke-width="1.5"/></svg><span><span>${esc(endpoint(group.row.sourceAddress,group.row.sourcePort))}</span><span>↔ ${esc(endpoint(group.row.destinationAddress,group.row.destinationPort))}</span></span></button></td><td>${group.protocols.map(p=>`<span class="unified-value-line">${esc(short(p,80))}</span>`).join("")}</td><td class="unified-frame-number">${group.frames.length.toLocaleString()}</td><td${group.checks.some(c=>c.state==="fail")?' class="unified-tone-error"':""}>${esc(checkText(group))}</td><td class="unified-tone-${group.tone}">${esc(short(group.status,110))}</td></tr>${group.id===view.selected?`<tr class="unified-summary-row"><td colspan="6">${renderDetail(group)}</td></tr>`:""}`).join("")||`<tr><td colspan="6">${total?"没有匹配的会话，可重置筛选。":"未识别到支持协议的会话，详见覆盖统计和报文线索。"}</td></tr>`;
  function selectedEvidence(group) {
    return group?.members.find(e=>e.key===view.evidence)||group?.members.find(e=>e.kind!=="tcp")||group?.members[0];
  }
  function hasMaterial(value,seen=new WeakSet()) {
    if(value instanceof Blob)return true;
    if(!value||typeof value!=='object')return typeof value==='string'?!!value.trim():!!value;
    if(seen.has(value))return false;
    seen.add(value);return Object.values(value).some(item=>hasMaterial(item,seen));
  }
  function openDetailedAnalysis() {
    const result=state.protocolAnalyses[id],group=result?.analyses&&C.build(result).groups.find(g=>g.id===view.selected),entry=selectedEvidence(group);
    if(!entry||activeOperation)return;
    const target=targetFor(entry.kind),file=result.sourceFile,analysis=result.analyses[entry.kind];
    const showError=message=>{const node=document.querySelector('[data-unified-transfer-status]');if(node){node.textContent=message;node.hidden=false;}};
    // A failed/replaced upload may coexist with a valid older result. Only the
    // File bound by that successful parse may travel with the result.
    if(!(file instanceof File)){showError('这份历史结果未绑定原文件。请重新选择原流量包并解析后再带入；当前结果仍可查看。');return;}
    if(file.size>wp.inputCapability(target,'file').maximumBytes){showError(`原文件超过${pageOf(target).title}的文件上限，未截取或替换目标页。当前结果仍可查看。`);return;}
    const facts=globalThis.WorkspaceProtocolFacts;
    let ikeContext=null,oldIkeContext=null;
    if(entry.kind==='ipsec'){
      try{
        ikeContext=facts.capturePageContext(id);oldIkeContext=facts.capturePageContext(target);
        if(ikeContext.panel?.running||oldIkeContext.panel?.running)throw Error('IKE会话仍在执行核验，请完成或取消后再带入。');
      }catch(error){showError(error.message);return;}
    }
    const previous=state.protocolAnalyses[target],existingFile=wp.getInputFile(target,'file')?.file;
    const reusable=previous?.unifiedTransfer?.sourceAnalysis===analysis&&previous.unifiedTransfer.kind===entry.kind&&existingFile===file;
    if(!reusable){
      const existingFields=Object.entries(state.formState[target]?.fields||{}).some(([key,value])=>key!=='result'&&String(value?.value||'').trim());
      const existingParams=Object.values(state.protocolFormState[target]||{}).some(value=>String(value||'').trim());
      const existingExtra=Object.entries(state.formState[target]||{}).some(([key,value])=>!['fields','options'].includes(key)&&hasMaterial(value));
      const existingIke=entry.kind==='ipsec'&&facts.hasPageContext(target);
      if((previous||existingFile||existingFields||existingParams||existingExtra||existingIke)&&!window.confirm(`“${pageOf(target).title}”已有材料或结果。是否用本次选中的流量替换？取消将保留原页面。`))return;
      if(wp.currentPageId()!==id||state.protocolAnalyses[id]!==result||activeOperation)return;
      const fields=target==='tcp'?Object.fromEntries(videoFields.filter(key=>result.sourceForm?.fields?.[key]).map(key=>[key,{...result.sourceForm.fields[key]}])):{};
      // Validate the only fallible write before replacing the page context.
      const record=wp.storeInputFile(target,'file',file,{format:'binary',displayValue:''});
      wp.integratedHandlers.get(target)?.clear?.();
      invalidateUpload(target,'file');
      setStoredUploadForField(target,'file',record);
      state.formState[target]={fields,options:{}};
      state.protocolFormState[target]=Object.fromEntries(Object.entries(fields).map(([key,value])=>[key,value.value||'']));
      state.protocolAnalyses[target]={...analysis,pageId:target,source:result.source,sourceFile:file,sourceForm:result.sourceForm,
        rows:analysis.rows,filteredRows:analysis.rows,filters:{},unifiedTransfer:{kind:entry.kind,sourceAnalysis:analysis}};
    }
    if(ikeContext){
      const parameters=context=>JSON.stringify({keyText:context.keyText,draft:context.draft});
      if(reusable&&facts.hasPageContext(target)&&parameters(oldIkeContext)!==parameters(ikeContext)&&!window.confirm('IKE / IPsec 页面已有不同的补充参数。是否带入综合页面当前参数？取消将保留原页面。'))return;
      facts.applyPageContext(target,ikeContext);
    }
    // Reuse the exact rows, including raw bytes, manual inputs, and WeakMap-
    // backed verification models. Navigation must not parse or verify again.
    // UKey's established result view displays one device/command stream and
    // paginates its commands, rather than paginating outer protocol sessions.
    state.protocolAnalyses[target].filteredRows=target==='ukey'?[entry.row]:analysis.rows;
    state.protocolAnalyses[target].filters={};
    for(const field of toolConfigFor(target).fields.filter(field=>!field.output&&field.control!=='file'&&!videoFields.includes(field.id)&&field.id!=='certData')){
      if(state.formState[target]?.fields?.[field.id])state.formState[target].fields[field.id].value='';
      if(state.protocolFormState[target])state.protocolFormState[target][field.id]='';
    }
    globalThis.WorkspaceSession?.discardPageView(target);
    state.protocolSelectedRows[target]=entry.row.sessionId;
    state.protocolPages[target]=target==='ukey'?1:Math.floor(analysis.rows.indexOf(entry.row)/PROTOCOL_PAGE_SIZE)+1;
    state.protocolDetailOpen='';
    rememberCurrentFormState(id);
    wp.openProductPage(target);
    if(wp.currentPageId()!==target)return;
    const fileInput=document.querySelector('.field[data-field-id="file"] input[type="file"]');
    if(fileInput){const transfer=new DataTransfer();transfer.items.add(file);fileInput.files=transfer.files;}
    if(!reusable)document.dispatchEvent(new CustomEvent('workspace:input-changed',{detail:{pageId:target,fieldId:'file'}}));
    setOutputText(protocolRowDetailText(entry.row,state.protocolAnalyses[target]));
    const selected=document.querySelector(`[data-protocol-row="${CSS.escape(entry.row.sessionId)}"]`)||document.querySelector('[data-sip-session][open]')||document.querySelector('.protocol-results');
    selected?.scrollIntoView({block:'nearest'});
    selected?.querySelector('button,summary')?.focus({preventScroll:true});
  }
  function renderDetail(group) {
    if(!group)return "";
    const entry=selectedEvidence(group),detail=entry.row[`${entry.kind}Detail`]||{};
    const values=[],add=(label,value)=>{if(value!==undefined&&value!==null&&String(value).trim()&&value!=="-")values.push([label,short(value,800)]);};
    add("协议",group.protocols.join(" / "));
    add("来源报文",group.frames.length?`帧 ${group.frames[0]}–${group.frames.at(-1)} · 共 ${group.frames.length.toLocaleString()} 帧`:"未记录帧号");
    add("传输",`${group.transport} · 捕获接口 ${group.scope}`);
    add("密码套件",detail.cipherSuite||detail.negotiatedAlgorithms?.encryption||entry.row.fields?.加密套件);
    add("认证方式",detail.authMode);
    if(detail.httpSummary){const h=detail.httpSummary;add("HTTP 请求",[h.method,h.target].filter(Boolean).join(" "));add("HTTP 响应",[h.status,h.statusText].filter(Boolean).join(" "));add("主机",h.host);add("内容类型",h.contentType);}
    if(entry.kind==='ipsec'){
      const parts=items=>items.filter(([,value])=>value&&value!=='-').map(([label,value])=>`${label}：${value}`).join(' · ');
      add("交换过程",detail.exchangeType);
      add("协商来源",detail.proposalSource);
      add("保护算法",parts([["加密",detail.encryptionAlgorithm],["完整性",detail.macAlgorithm],["PRF",detail.prfAlgorithm]]));
      add("密钥交换",detail.asymmetricAlgorithm);
      add("认证线索",detail.authAlgorithm);
      add("SPI",parts([["发起方",detail.initiatorSpi],["响应方",detail.responderSpi]])||entry.row.fields?.SPI);
      if(!detail.encryptionAlgorithm||detail.encryptionAlgorithm==='-')add("算法证据",entry.row.fields?.加密算法);
      add("捕获状态",entry.row.sessionStatus);
    }else add("握手状态",detail.handshakeEvidence);
    add("核验",checkText(group));
    if(group.certificates.length)add("证书",`${group.certificates.length} 张 · ${[...new Set(group.certificates.map(c=>c.subject).filter(Boolean))].slice(0,3).join("；")}`);
    const notes=[...new Set((group.observations||[]).filter(o=>o.message!==detail.handshakeEvidence).map(o=>o.message))];
    return `<section class="unified-flow-detail" id="unifiedFlowOverview" tabindex="-1" aria-label="会话概要">
      <div class="unified-flow-detail-heading"><strong>会话概要</strong><button type="button" class="small-button" data-unified-analyze aria-label="查看${esc(targetTitle(entry.kind))}详情">详情</button></div>
      <dl class="unified-session-summary">${values.map(([label,value])=>`<div><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`).join("")}</dl>
      ${group.issues.length?`<ul class="unified-flow-issues">${group.issues.slice(0,6).map(issue=>`<li class="unified-tone-${issue.tone}">${esc(short(issue.message,300))}</li>`).join("")}${group.issues.length>6?'<li>其余问题可在详情中查看。</li>':""}</ul>`:""}
      ${notes.length?`<p class="field-help">${esc(short(notes.slice(0,2).join("；"),360))}</p>`:""}
      <p class="unified-tone-error" data-unified-transfer-status role="status" hidden></p>
    </section>`;
  }
  function renderResults() {
    const result=state.protocolAnalyses[id];
    if(!result?.analyses)return "";
    const model=C.build(result),groups=C.filter(model,filters),o=model.overview;
    for(const kind of D.ids)if(result.analyses[kind])state.protocolAnalyses[`${id}:${kind}`]={...result.analyses[kind],filteredRows:result.analyses[kind].rows,filters:{...filters}};
    result.filteredRows=groups.flatMap(g=>g.members.map(e=>e.row));result.filters={...filters};
    view.page=Math.max(1,Math.min(view.page,Math.max(1,Math.ceil(groups.length/pageSize))));
    const selectedIndex=groups.findIndex(group=>group.id===view.selected);
    if(selectedIndex>=0)view.page=Math.floor(selectedIndex/pageSize)+1;
    const start=(view.page-1)*pageSize,visible=groups.slice(start,start+pageSize);
    let html=`<section class="unified-flow-results" aria-label="综合分析结果">
      <dl class="unified-flow-overview">${overviewHtml(result,o)}</dl>
      ${globalThis.WorkspaceUsbCaptureUi?.render(result.analyses.ukey,id)||''}
      `;
    if(model.failures.length||result.captureCoverage?.truncated)html+=`<div class="unified-flow-global-issues" role="status">${result.captureCoverage?.truncated?'<p class="unified-tone-warning">原文件末尾记录不完整，未完成全文件核验。</p>':""}${model.failures.map(f=>`<p class="unified-tone-error">${esc(titles[f.parser]||f.parser)}${f.group?`（分组 ${f.group}）`:""}：${esc(f.message)}</p>`).join("")}</div>`;
    if(model.boundaries.length)html+=`<details class="protocol-auxiliary"><summary>报文边界线索（${model.boundaries.length} 帧）</summary><div class="protocol-auxiliary-content"><ul>${model.boundaries.slice(0,64).map(e=>`<li>帧 ${esc(e.frameIndex)} · 捕获接口 ${esc(e.sectionId)}/${esc(e.interfaceId)}：${esc((e.reasons||[]).join('；'))}</li>`).join("")}</ul><p class="field-help">最多展开 64 帧；原文件保留全部字节。</p></div></details>`;
    html+=`<div class="unified-flow-list-heading"><strong>会话 <span class="unified-secondary">${groups.length===o.groups?`${o.groups.toLocaleString()} 条`:`筛选 ${groups.length.toLocaleString()} / ${o.groups.toLocaleString()} 条`}</span></strong><span class="unified-secondary">重要会话优先 · 点击展开概要</span></div>`;
    html+=`<div class="unified-flow-scroll"><table class="result-table unified-flow-table"><thead><tr><th>序号</th><th>通信双方</th><th>协议</th><th>报文数</th><th>密码学核验</th><th>解析情况</th></tr></thead><tbody>${rowsHtml(visible,o.groups,start)}</tbody></table></div>`;
    html+=`<div class="unified-flow-pagination"><span>每页 ${pageSize} 条 · 第 ${view.page} / ${Math.max(1,Math.ceil(groups.length/pageSize))} 页</span><button type="button" class="small-button" data-unified-page="${view.page-1}"${view.page===1?" disabled":""}>上一页</button><button type="button" class="small-button" data-unified-page="${view.page+1}"${start+pageSize>=groups.length?" disabled":""}>下一页</button></div>`;
    const packetTypes=result.packetProtocolInventory||[];
    html+=`<details class="protocol-auxiliary"><summary>报文协议清单与解析范围</summary><div class="protocol-auxiliary-content"><p>${esc(result.source)} · ${Number(result.scannedFrames||0).toLocaleString()} 个原始帧${result.captureCoverage?.truncated?"（文件末尾不完整）":""}</p>${packetTypes.length?`<div class="unified-flow-scroll"><table class="result-table"><thead><tr><th>报文协议</th><th>帧数</th><th>识别范围</th></tr></thead><tbody>${packetTypes.map(item=>`<tr><td>${esc(item.protocol)}</td><td>${Number(item.count).toLocaleString()}</td><td>${esc(item.detail||({header:"报文头识别",basic:"基本消息结构识别",fragment:"按 IP 头识别分片；不是完整消息",unrecognized:"未识别，保留原始报文"}[item.scope])||"报文头识别")}</td></tr>`).join("")}</tbody></table></div>`:(result.frameInventory||[]).map(item=>`<p>${esc(item.transport)}：${Number(item.count).toLocaleString()} 帧</p>`).join("")}<p class="field-help">逐帧统计，不等于业务协议完整解析。分片按原始帧计数；会话详情中的重组消息另计。原文件完整保留。</p></div></details></section>`;
    return html;
  }
  async function compute(ctx,onlyKind='') {
    if (ctx.action !== "parse") return ctx.computeOriginal();
    const owner=ctx.pageId||id,kinds=onlyKind?[onlyKind]:D.ids;
    const file = wp.getInputFile(owner,"file")?.file;
    if (!file) throw new Error("请先上传 PCAP 或 PCAPNG 流量包。");
    rememberCurrentFormState(owner);
    const sourceForm={fields:Object.fromEntries(videoFields.filter(key=>state.formState[owner]?.fields?.[key]).map(key=>[key,{...state.formState[owner].fields[key]}]))};
    const signal = wp.operationSignal(ctx.task);
    const check = () => { checkOperationCancellation(); if(signal.aborted || wp.currentPageId()!==owner || wp.getInputFile(owner,"file")?.file!==file) throw new DOMException("已取消流量解析。","AbortError"); };
    const session = wp.createPacketWorkerSession();
    const worker = (task,payload,label) => session.run(task,payload,{signal,timeoutMs:30*60*1000,onProgress:p=>{check();wp.reportTaskProgress(ctx.task,p,label);}});
    try {
    check();
    if(/\.har$/i.test(file.name)){
      const prefix=new TextDecoder().decode(await file.slice(0,128).arrayBuffer());check();
      if(/^[\uFEFF\s]*[\[{]/.test(prefix))throw new Error('检测到HAR请求文件；请在“HAR解析”页面上传此文件，综合流量解析读取PCAP/PCAPNG抓包。');
    }
    const plan = await worker("indexFile",{file,pageId:id},"后台扫描流量包");
    const results = Object.fromEntries(kinds.map(kind=>[kind,[]])), failures = [], inventory = new Map(), packetInventory = new Map();
    for (let i=0;i<plan.groups.length;i++) {
      check(); const extracted = await worker("readPlannedFrames",{file,group:plan.groups[i]},`自动解析 ${i+1}/${plan.groups.length}`);
      const result = onlyKind
        ? {analyses:{[onlyKind]:await wp.analyzeProtocolFrames(onlyKind,extracted.frames,file.name,plan.format,{signal})},failures:[],frameInventory:[]}
        : await wp.analyzeAllProtocolFrames(extracted.frames,file.name,plan.format,{signal,onProgress:p=>wp.reportTaskProgress(ctx.task,(i+p.completed/p.total)/Math.max(1,plan.groups.length),`自动解析 ${i+1}/${plan.groups.length} · ${titles[p.parser]||"完成"}`)}); check();
      const group=plan.groups[i];
      if(Number.isSafeInteger(group.sectionId)&&Number.isSafeInteger(group.interfaceId))for(const analysis of Object.values(result.analyses))for(const row of analysis.rows||[])row.captureScope=`${group.sectionId}:${group.interfaceId}`;
      for (const kind of kinds) if(result.analyses[kind]) results[kind].push(result.analyses[kind]);
      failures.push(...result.failures.map(f=>({...f,group:i+1})));
      for(const entry of result.frameInventory)inventory.set(entry.transport,(inventory.get(entry.transport)||0)+entry.count);
      for(const entry of result.packetProtocolInventory||[]){
        const key=JSON.stringify([entry.protocol,entry.scope]),previous=packetInventory.get(key);
        if(previous){previous.count+=entry.count;for(const counter of ['fragmentCount','truncatedCount','malformedCount'])previous[counter]=(previous[counter]||0)+(entry[counter]||0);}
        else packetInventory.set(key,{...entry});
      }
    }
    check(); const analyses = Object.fromEntries(kinds.map(kind=>[kind,wp.mergeProtocolAnalyses(kind,results[kind],file.name,plan.format)]));
    const media=window.WorkspaceSipMedia.create([...(analyses.sip?.rows||[]),...(analyses.tcp?.rows||[])]);
    if(media.hasBindings){
      for(let i=0;i<plan.groups.length;i++){
        check();const extracted=await worker('readPlannedFrames',{file,group:plan.groups[i]},`自动关联媒体 ${i+1}/${plan.groups.length}`);
        media.consume(extracted.frames);
      }
      check();media.finish();
    }
    const coverage=plan.captureCoverage || {truncated:false,completeContainerScan:true,retainedFrames:plan.packetCount};
    for(const analysis of Object.values(analyses)){analysis.filters={};analysis.filteredRows=analysis.rows;analysis.captureCoverage=coverage;}
    const rows=Object.values(analyses).flatMap(a=>a.rows);
    const boundaryProblems=Object.values(analyses).some(a=>a.packetBoundaryEvidence?.count);
    if(onlyKind){
      const filters=readProtocolFilters(owner),analysis=analyses[onlyKind];
      return {resultCompleted:true,protocolAnalysis:{...analysis,pageId:owner,sourceFile:file,sourceForm,filters,filteredRows:analysis.rows.filter(row=>protocolRowMatches(row,filters)),
        unifiedTransfer:{kind:onlyKind,sourceAnalysis:analysis}},statusType:coverage.truncated||boundaryProblems?'warn':'success',
        statusMessage:coverage.truncated?'文件末尾不完整，已保留可读取的 SIP / UDP 信令和媒体结果。':`解析完成：${analysis.rows.length} 组 SIP / UDP 信令。`};
    }
    clearAliases();
    Object.assign(view,{page:1,selected:"",evidence:"",attention:false,detailOpen:false,proofPage:1,certPage:1});
    filters.protocol="";filters.query="";
    const usbOnly=analyses.ukey?.usbCapture?.totals.usbFrames&&!rows.length;
    return {resultCompleted:true,protocolAnalysis:{pageId:id,source:file.name,sourceFile:file,sourceForm,containerType:plan.format,analyses,rows,filteredRows:rows,filters:{},failures,captureCoverage:coverage,scannedFrames:plan.packetCount,frameInventory:[...inventory].map(([transport,count])=>({transport,count})),packetProtocolInventory:[...packetInventory.values()]},
      statusType:coverage.truncated||failures.length||boundaryProblems||usbOnly?"warn":"success",statusMessage:coverage.truncated?`已解析 ${plan.packetCount.toLocaleString()} 个完整帧；文件末尾记录不完整（偏移 ${coverage.incompleteRecordOffset}，剩余 ${coverage.trailingBytes} 字节），未完成全文件核验。${failures.length?`另有 ${failures.length} 项解析异常。`:""}`:failures.length?`解析完成，${failures.length} 项解析异常，见下方结果。`:boundaryProblems?"已保留可解析会话；部分报文的载荷边界或分片不完整，详见报文线索。":usbOnly?`已扫描 ${plan.packetCount.toLocaleString()} 帧，识别到 ${analyses.ukey.usbCapture.totals.devices} 个USB设备；应用指令尚未识别。`:`解析完成：已扫描 ${plan.packetCount.toLocaleString()} 帧。`};
    } finally { session.dispose(); }
  }
  wp.integratedHandlers.set(id,{compute,clear});
  const tcpHandler=wp.integratedHandlers.get('tcp');
  if(tcpHandler)wp.integratedHandlers.set('tcp',{...tcpHandler,compute:ctx=>{
    const previous=state.protocolAnalyses.tcp;
    return ctx.action==='parse'&&previous?.unifiedTransfer?.kind==='sip'&&previous.sourceFile===wp.getInputFile('tcp','file')?.file
      ? compute(ctx,'sip') : tcpHandler.compute(ctx);
  }});
  function refreshFilters(control) {
    view.page = 1;
    for (const kind of D.ids) { state.protocolPages[`${id}:${kind}`] = 1; delete state.protocolSelectedRows[`${id}:${kind}`]; }
    const name = control?.dataset.unifiedFilter, start = control?.selectionStart;
    updateProtocolAnalysisView(id);
    const next = name && document.querySelector(`[data-unified-filter="${name}"]`);
    next?.focus({preventScroll:true}); if (name === "query" && Number.isInteger(start)) next.setSelectionRange(start,start);
  }
  document.addEventListener('workspace:protocol-evidence-updated',event=>{
    const result=state.protocolAnalyses[id],row=event.detail?.row;
    if(wp.currentPageId()!==id||!row||!result?.analyses||!Object.values(result.analyses).some(a=>a.rows?.includes(row)))return;
    clearTimeout(evidenceTimer);
    evidenceTimer=setTimeout(()=>{
      if(wp.currentPageId()!==id||state.protocolAnalyses[id]!==result||!Object.values(result.analyses).some(a=>a.rows?.includes(row)))return;
      const host=document.querySelector('.tool-page[data-tool-id="protocol-all"] .unified-flow-results');if(!host)return;
      // Only shared summaries change. The original evidence panel owns running
      // jobs, learning tokens, key inputs, focus and selection; never replace it.
      const model=C.build(result),groups=C.filter(model,filters),o=model.overview;
      const overview=host.querySelector('.unified-flow-overview');if(overview)overview.innerHTML=overviewHtml(result,o);
      const body=host.querySelector('.unified-flow-table tbody');if(body)body.innerHTML=rowsHtml(groups.slice((view.page-1)*pageSize,view.page*pageSize),o.groups,(view.page-1)*pageSize);
      const heading=host.querySelector('.unified-flow-list-heading strong .unified-secondary');if(heading)heading.textContent=groups.length===o.groups?`${o.groups.toLocaleString()} 条`:`筛选 ${groups.length.toLocaleString()} / ${o.groups.toLocaleString()} 条`;
    },80);
  });
  document.addEventListener("toggle", event => { if (event.target?.isConnected && event.target.matches?.("[data-unified-filters]")) filterOpen = event.target.open; }, true);
  // Native toggle is queued: persist summary activation before navigation can detach the panel.
  document.addEventListener("click", event => {
    const summary = event.target.closest?.('[data-unified-filters] > summary');
    if (!summary || !summary.isConnected || event.defaultPrevented || wp.currentPageId() !== id) return;
    event.preventDefault();
    const panel = summary.parentElement;
    filterOpen = !panel.open;
    panel.open = filterOpen;
  });
  for (const type of ["input","change"]) document.addEventListener(type,event=>{
    const control=event.target, name=control?.dataset?.unifiedFilter;
    if (!control?.isConnected || wp.currentPageId()!==id || !["protocol","query"].includes(name) || (name==="protocol" ? type!=="change" : type!=="input")) return;
    filters[name]=control.value;filterOpen=true;clearTimeout(queryTimer);
    if(name==='query'){const source=wp.getInputFile(id,'file')?.file;queryTimer=setTimeout(()=>{if(wp.currentPageId()===id&&control.isConnected&&wp.getInputFile(id,'file')?.file===source)refreshFilters(control);},180);}else refreshFilters(control);
  });
  document.addEventListener("click",event=>{if(event.target.closest?.("[data-unified-filter-reset]")&&wp.currentPageId()===id){filters.protocol="";filters.query="";filterOpen=true;refreshFilters(document.querySelector('[data-unified-filter="protocol"]'));}});
  document.addEventListener("click",event=>{
    if(wp.currentPageId()!==id||activeOperation)return;
    const target=event.target.closest?.('[data-unified-select],[data-unified-row],[data-unified-analyze],[data-unified-page]');
    if(!target?.isConnected)return;
    if(target.hasAttribute('data-unified-row')&&(window.getSelection()?.toString()||event.target.closest('button,a,input,select,textarea')))return;
    event.preventDefault();
    if(target.hasAttribute('data-unified-analyze')){openDetailedAnalysis();return;}
    const next=target.dataset.unifiedSelect||target.dataset.unifiedRow;
    if(next){view.selected=next===view.selected?'':next;view.evidence='';view.detailOpen=false;}
    if(target.hasAttribute('data-unified-page')){view.page=Math.max(1,Number(target.dataset.unifiedPage)||1);view.selected='';view.detailOpen=false;}
    const previousTop=next?target.closest('tr')?.getBoundingClientRect().top:null;
    updateProtocolAnalysisView(id);
    if(next){
      const button=document.querySelector(`[data-unified-select="${CSS.escape(next)}"]`),row=button?.closest('tr');
      // Keep the clicked row in place. The summary opens directly below it.
      if(row&&Number.isFinite(previousTop)){const scroller=row.closest('.tool-page')?.parentElement;if(scroller&&scroller.scrollHeight>scroller.clientHeight)scroller.scrollTop+=row.getBoundingClientRect().top-previousTop;}
      button?.focus({preventScroll:true});
    }
  });
  globalThis.WorkspaceSessionRegistry?.register('unified-protocol-filters', {
    capture({pageIds}={}) { const included=!pageIds||pageIds.includes(id);return {version:1,filters:included?{...filters}:{protocol:'',query:''},open:included&&filterOpen,view:included?{...view}:{page:1,selected:'',evidence:'',attention:false,detailOpen:false,proofPage:1,certPage:1}}; },
    validate(data) {
      if(data?.version!==1||!data.filters||typeof data.filters.protocol!=='string'||typeof data.filters.query!=='string'||typeof data.open!=='boolean'||Object.keys(data.filters).some(k=>!['protocol','query'].includes(k)))throw Error('工作区协议筛选无效。');
      if(data.view!==undefined&&(!data.view||!Number.isSafeInteger(data.view.page)||data.view.page<1||typeof data.view.selected!=='string'||typeof data.view.evidence!=='string'||typeof data.view.attention!=='boolean'||typeof data.view.detailOpen!=='boolean'||['proofPage','certPage'].some(k=>data.view[k]!==undefined&&(!Number.isSafeInteger(data.view[k])||data.view[k]<1))||Object.keys(data.view).some(k=>!['page','selected','evidence','attention','detailOpen','proofPage','certPage'].includes(k))))throw Error('工作区综合分析视图无效。');
    },
    restore(data) { clearTimeout(queryTimer);clearTimeout(evidenceTimer);C.markHistorical(state.protocolAnalyses[id]);filters.protocol=data.filters.protocol;filters.query=data.filters.query;filterOpen=data.open;Object.assign(view,{page:1,selected:'',evidence:'',attention:false,detailOpen:false,proofPage:1,certPage:1},data.view||{}, {attention:false,detailOpen:false,evidence:""}); }
  });
  window.WorkspaceUnifiedProtocolUi=Object.freeze({renderResults,renderFilters,operationStatus});
})();
