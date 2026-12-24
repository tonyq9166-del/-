/* Reuses real session rows and the existing modal. No replacement protocol parser. */
(() => {
  'use strict';
  const W=window.WorkspaceSessionWalkthrough, wp=window.WorkspaceProductivity, P=window.WorkspaceProtocolEvidence;
  if(!W||!wp||window.WorkspaceSessionWalkthroughUi)return;
  let capturedGroups=new WeakMap(),expandedRows=new WeakMap();const groups={set:(row,group)=>capturedGroups.set(row,group),get:row=>capturedGroups.get(row)||window.WorkspaceProtocolFacts?.getSessionGroup?.(row)}, rows=new Map();let sequence=0,current=null;
  const roleName=role=>({client:'客户端',server:'服务端',initiator:'发起方',responder:'响应方',either:'双方分别发送',unknown:'方向未确定'}[role]||role);
  const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  // Presentation labels describe the visible message, never a completed phase.
  const phases={negotiate:'协商连接参数',authenticate:'交换密钥与身份',protect:'切换与确认保护',later:'后续交换',unknown:'其他可见消息'};
  function messageGuide(m,protocol=''){
    if(m.recordCount>1)return {title:'后续加密数据汇总',phase:'later',purpose:`本项汇总 ${m.recordCount} 条加密记录，共 ${m.payloadByteLength.toLocaleString()} 字节。原始数据保留在抓包中，不能将汇总项当作单条空记录。`};
    if(m.encrypted&&!m.exchange)return {title:m.recordType===23?'加密传输的数据':'受保护的消息',phase:'protect',purpose:'捕获到了受保护的数据。未解密时不能确定里面的具体消息或参数。'};
    const tls={1:['客户端提出连接参数','negotiate'],2:['服务端回应连接参数','negotiate'],11:['发送身份认证证书','authenticate'],12:['发送密钥交换参数','authenticate'],13:['请求对方提供证书','authenticate'],14:['服务端结束本轮协商','negotiate'],15:['证明持有证书私钥','authenticate'],16:['发送客户端密钥交换数据','authenticate'],20:['确认密钥与握手内容','protect'],4:['发放本轮会话恢复票据','protect'],5:['结束早期数据，进入握手确认','protect'],8:['回应受保护的扩展参数','negotiate'],24:['更新流量密钥','later']};
    if(typeof m.type==='number'&&tls[m.type])return {title:m.type===2&&/TLS 1\.3/.test(protocol)?'服务端回应或请求重试':tls[m.type][0],phase:tls[m.type][1]};
    if(m.recordType===20)return /TLS 1\.3/.test(protocol)?{title:'发送兼容消息，不切换密钥',phase:'negotiate',purpose:'TLS 1.3 中的兼容用 ChangeCipherSpec 会被忽略，不触发流量密钥切换。'}:{title:'通知切换记录保护状态',phase:'protect'};
    if(m.code==='banner')return {title:'交换协议与软件版本',phase:'negotiate'};
    if(m.code===20)return {title:'提出 SSH 算法列表',phase:'negotiate'};
    if(m.code===21)return {title:'启用新协商的密钥',phase:'protect'};
    if(m.code===200)return {title:'发送客户端随机数',phase:'authenticate',purpose:'发送本轮 8 字节随机数，服务端将对双方随机数签名。'};
    if(m.code===201)return {title:'发送服务端证书与签名',phase:'authenticate',purpose:'返回服务端证书、8 字节随机数和 SM2 签名。签名原文与公钥自动提取，结果见下方核验区。'};
    if(m.code===202)return {title:'传送加密后的会话密钥',phase:'authenticate',purpose:'客户端用服务端加密公钥保护会话密钥 K；双方随后派生传输密钥并发送 NEWKEYS。'};
    if(typeof m.code==='number'&&m.code>=30&&m.code<=49)return {title:'交换密钥计算材料',phase:'authenticate'};
    const ike={IKE_SA_INIT:['协商 IKE 参数与随机数','negotiate'],IKE_AUTH:['交换身份认证数据','authenticate'],IKE_INTERMEDIATE:['补充认证前的协商材料','authenticate'],CREATE_CHILD_SA:['建立或更新安全关联','later'],INFORMATIONAL:['交换通知或维护消息','later'],'Main Mode':['主模式协商消息','authenticate'],'Aggressive Mode':['野蛮模式协商消息','authenticate']};
    if(ike[m.exchange])return {title:ike[m.exchange][0],phase:ike[m.exchange][1]};
    return {title:'观察到的消息',phase:'unknown'};
  }
  // Retain only references here; parse a direction only when its walkthrough is opened.
  if(typeof tlsSessionRowFromGroup==='function'){const previous=tlsSessionRowFromGroup;tlsSessionRowFromGroup=async function(...args){const row=await previous.apply(this,args);if(row)groups.set(row,args[1]);return row;};}
  if(typeof ipsecSessionRowFromGroup==='function'){const previous=ipsecSessionRowFromGroup;ipsecSessionRowFromGroup=function(...args){const row=previous.apply(this,args);if(row)groups.set(row,args[1]);return row;};}
  if(typeof tlsRawRecordRow==='function'){const previous=tlsRawRecordRow;tlsRawRecordRow=function(...args){const row=previous.apply(this,args);if(row)groups.set(row,{rawPayload:args[3]});return row;};}
  if(typeof sshSessionRowFromGroup==='function'){const previous=sshSessionRowFromGroup;sshSessionRowFromGroup=function(...args){const row=previous.apply(this,args);if(row)groups.set(row,args[1]);return row;};}
  function expandedRow(row){
    if(expandedRows.has(row))return expandedRows.get(row);
    const retain=value=>{expandedRows.set(row,value);return value;};
    if(row.sshDetail&&groups.get(row)?.frames){try{const group=groups.get(row),endpoints=sshSessionEndpoints(group.frames),messages=[];for(const [role,from,to]of [['client',endpoints.client,endpoints.server],['server',endpoints.server,endpoints.client]]){const stream=tlsReassembledEvidence(group.frames,from,to);messages.push(...W.sshMessages(stream.bytes,{role,ranges:stream.ranges,establishmentOnly:true}));}if(messages.every(m=>Number.isFinite(m.frameIndex)))messages.sort((a,b)=>a.frameIndex-b.frameIndex||a.location.offset-b.location.offset);return retain({...row,sshDetail:{...row.sshDetail,walkthroughMessages:messages,walkthroughEndpoints:endpoints}});}catch(error){return retain({...row,sshDetail:{...row.sshDetail,walkthroughError:error.message}});}}
    const raw=groups.get(row)?.rawPayload;
    if(row.tlsDetail&&raw){
      try{const stream=P.tlsStream(raw,{version:/TLS 1\.3/.test(row.tlsDetail.protocolVersion)?'TLS 1.3':undefined}),messages=stream.handshakes.map((h,i)=>({role:'unknown',type:h.type,name:h.typeName,bodyBytes:h.body,recordEndOffset:h.recordEndOffset,directionSequence:i+1}));
        for(const r of stream.records)if(r.contentType!==22||r.encrypted)messages.push({role:'unknown',type:null,name:r.typeName,bodyBytes:r.fragment,payloadByteLength:r.length,recordEndOffset:r.end,recordType:r.contentType,encrypted:r.encrypted||r.contentType===23});
        messages.sort((a,b)=>a.recordEndOffset-b.recordEndOffset);return retain({...row,tlsDetail:{...row.tlsDetail,walkthroughMessages:messages,...(stream.issues.length?{walkthroughError:stream.issues.join('；')}: {})}});
      }catch(error){return {...row,tlsDetail:{...row.tlsDetail,walkthroughError:error.message}};}
    }
    const group=groups.get(row);if(!row.tlsDetail||!group||typeof tlsSessionEndpoints!=='function'||typeof tlsReassembledEvidence!=='function')return row;
    const d={...row.tlsDetail},messages=[];
    try{
      const endpoints=tlsSessionEndpoints(group.frames);
      for(const [role,from,to]of[['client',endpoints.client,endpoints.server],['server',endpoints.server,endpoints.client]]){
        const evidence=tlsReassembledEvidence(group.frames,from,to),stream=P.tlsCapturedStream(evidence.bytes,{helloType:role==='client'?1:2,version:/TLS 1\.3/.test(d.protocolVersion)?'TLS 1.3':undefined});
        const direction=stream.handshakes.map((h,i)=>({role,type:h.type,name:h.typeName,bodyBytes:h.body,recordEndOffset:h.recordEndOffset,directionSequence:i+1}));
        for(const record of stream.records)if(record.contentType!==22||record.encrypted)direction.push({role,type:null,name:record.typeName,payloadByteLength:record.length,bodyBytes:record.fragment,recordEndOffset:record.end,recordType:record.contentType,encrypted:record.encrypted||record.contentType===23});
        direction.sort((a,b)=>a.recordEndOffset-b.recordEndOffset);
        for(const m of direction){const range=evidence.ranges?.find(r=>r.start<m.recordEndOffset&&r.end>=m.recordEndOffset);m.frameIndex=range?.frameIndex??null;}
        messages.push(...direction);
      }
      if(messages.every(m=>Number.isFinite(m.frameIndex)))messages.sort((a,b)=>a.frameIndex-b.frameIndex||a.recordEndOffset-b.recordEndOffset);
      d.walkthroughMessages=messages;d.walkthroughEndpoints=endpoints;
    }catch(error){d.walkthroughError=error.message;}
    return retain({...row,tlsDetail:d});
  }
  function materialReport(row){
    const V=window.WorkspaceEvidenceVerify,d=row.tlsDetail||row.ipsecDetail||row.sshDetail||{},matches=[];let total=0;
    const add=(kind,a,label,location)=>{if(!(a instanceof Uint8Array)||!a.length||matches.length>=256)return;total+=a.length;if(total>16*1048576)throw Error('会话材料超过16 MiB');matches.push({id:'session-material-'+(matches.length+1),kind:label||kind,bytesHex:V.hex(a),byteLength:a.length,sourceIds:['capture'],occurrences:[{sourceId:'capture',...location}]});};
    if(!V)return{matches:[]};
    if(d.cssh){const C=window.WorkspaceCssh;add('message',C.unhex(d.cssh.signedText),'CSSH 签名原文（双方随机数）');add('signature',C.unhex(d.cssh.signatureHex),'CSSH 服务端签名');}
    for(const role of ['client','server'])for(const certificate of d[role+'Certificates']||[])add('certificate',certificate.bytes,role+'证书',certificate.locations?.[0]);
    for(const m of d.authenticationMessages||[]){const signature=m.signature||m.keyExchange?.signature;if(signature)add('signature',signature.bytes,m.role+' '+m.name+'签名',{role:m.role,recordEndOffset:m.recordEndOffset});if(m.keyExchange?.signedBytes)add('message',m.keyExchange.signedBytes,m.role+' SKE精确签名原文',{role:m.role,recordEndOffset:m.recordEndOffset});}
    for(const a of d.authentication||[])add('signature',a.bytes,a.algorithm||'AUTH认证数据',a.location);
    for(const m of groups.get(row)?.messages||[]){if(m.major===2&&m.exchangeType===34)add('ike-initial',m.raw,m.senderRole+' IKE_SA_INIT完整报文',{frameIndex:m.frameIndex,coordinate:'ike-message'});for(const p of P.effective(m))if([35,36,40].includes(p.type))add(p.type===40?'nonce':'id-body',p.body,m.senderRole+' '+p.name,P.location(m,p));}
    return{schema:'oct.session-materials.v1',matches,signatureVerification:'not-executed'};
  }
  function open(row){
    current?.dispose();const owner=wp.activePage(),pageId=owner?.dataset.toolId;
    const analysis=typeof state!=='undefined'?state.protocolAnalyses?.[pageId]:null;
    const body=document.createElement('div');body.className='session-walkthrough wp-conversion-recovery';
    body.innerHTML='<div class="sw-overview"><span class="sw-capture-badge">本次捕获</span><p data-sw-status role="status"></p></div><section class="sw-interaction" aria-label="实际报文交互"><div class="sw-peers" data-sw-peers></div><p class="sw-source" data-sw-source></p><nav class="sw-phases" data-sw-phases aria-label="按消息阶段定位"></nav><div class="sw-navigation"><button type="button" class="small-button" data-sw-previous>上一条</button><span data-sw-position role="status"></span><button type="button" class="small-button" data-sw-next>下一条</button></div><section class="sw-timeline" data-sw-observed aria-label="捕获的消息"></section><p class="sw-capture-note">这里只展示捕获到的消息。缺包或密文不可见时，不能判断某一步没有发生，也不能据此认定会话建立成功。</p></section><details class="sw-reference"><summary>对照标准流程 · 参考步骤</summary><p>以下是所选协议的参考顺序，未匹配到捕获记录的步骤不代表本次已发生。</p><label>参考流程配置<select data-sw-profile aria-label="参考流程配置"></select></label><section data-sw-steps aria-label="规范步骤"></section><section data-sw-unassigned></section></details><section class="sw-verification" data-sw-verification></section>';
    const overlay=wp.createDialog({title:'会话建立流程',body,className:'wp-crypto-dialog wp-session-dialog',initialFocus:node=>node.querySelector('[data-sw-phase]')}),q=s=>body.querySelector(s);let disposed=false,report=null,verifier=null,materials=null;
    const valid=()=>!disposed&&overlay.isConnected&&wp.activePage()===owner&&(!analysis||(state.protocolAnalyses?.[pageId]===analysis&&(analysis.rows?.includes(row)||analysis.filteredRows?.includes(row))));
    const selected=q('[data-sw-profile]');for(const[id,p]of Object.entries(W.profiles)){const o=document.createElement('option');o.value=id;o.textContent=p.title;selected.append(o);}selected.value=W.selectProfile(row);
    // Full material is rendered lazily when its existing disclosure is opened.
    function evidence(m){
      const box=document.createElement('details'),summary=document.createElement('summary');summary.textContent=`记录${m.index} · ${roleName(m.role)} · ${m.name}${m.frameIndex!=null?' · 帧'+m.frameIndex:''}${m.encrypted?' · 密文不可见':''}`;box.append(summary);
      box.className='sw-parameters';
      if(m.location?.recordEndOffset!=null){const location=document.createElement('p');location.className='sw-location-note';location.textContent=`所属记录结束于本方向 TCP 流偏移 ${m.location.recordEndOffset}；这不是下方参数在抓包文件中的起始位置。`;box.append(location);}
      let rendered=false;box.addEventListener('toggle',()=>{if(!box.open||rendered||!valid()||!report)return;rendered=true;
        let parsed;try{parsed=W.messageFields(m,expanded);}catch(error){parsed={fields:[],error:error.message};}const fields=parsed.fields||[];
        if(parsed.error){const error=document.createElement('p');error.className='sw-field-note';error.textContent='解析状态：'+parsed.error;box.append(error);}
        if(m.recordCount>1){const aggregate=document.createElement('p');aggregate.className='sw-location-note';aggregate.textContent=`这是 ${m.recordCount} 条记录的汇总，不提供单一字段起始位置。请在原始抓包中逐条查看 ${m.payloadByteLength.toLocaleString()} 字节的保护数据。`;box.append(aggregate);return;}
        if(!fields.length){const empty=document.createElement('p');empty.textContent=m.encrypted?'字段被加密，当前无法读取。':m.sourceFormat==='tshark'?'当前解码摘要未提供此消息的内部参数；完整记录与来源保留在原分析中。':'本条消息没有可展开的参数。';box.append(empty);}
        const fieldNav=document.createElement('nav');fieldNav.className='sw-fields-nav';fieldNav.setAttribute('aria-label','快速定位参数');if(fields.length>1)box.append(fieldNav);
        for(const field of fields){
          const guide=window.WorkspaceSessionParameterGuide?.describe(field,{protocol:report.protocol,profile:report.profile,message:m})||{nameZh:field.name,originalName:field.name,purpose:'当前消息中的原始字段。',structure:'按原协议字段结构查看。',locationText:'未提供字段的具体坐标。',locationKnown:false};
          const entry=document.createElement('section');entry.className='sw-field';entry.dataset.swField=field.name;
          const heading=document.createElement('div');heading.className='sw-field-heading';const name=document.createElement('h4'),size=document.createElement('span');name.textContent=guide.nameZh;size.className='sw-field-size';size.textContent=Number.isSafeInteger(field.bytes)?field.bytes+' 字节':'解码来源值';heading.append(name,size);entry.append(heading);
          name.tabIndex=-1;const jump=document.createElement('button');jump.type='button';jump.className='sw-field-jump';jump.textContent=guide.nameZh;jump.onclick=()=>{name.focus({preventScroll:true});entry.scrollIntoView({block:'start',behavior:'instant'});};fieldNav.append(jump);
          if(guide.originalName&&guide.originalName!==guide.nameZh){const original=document.createElement('code');original.className='sw-field-original';original.textContent=guide.originalName;entry.append(original);}
          const purpose=document.createElement('p');purpose.className='sw-field-purpose';purpose.textContent=guide.purpose;entry.append(purpose);
          const location=document.createElement('dl');location.className='sw-field-location';for(const [label,value]of [['所在结构',guide.structure],['具体位置',guide.locationShort||guide.locationText]])if(value){const dt=document.createElement('dt'),dd=document.createElement('dd');dt.textContent=label;dd.textContent=value;location.append(dt,dd);}entry.append(location);
          if(!guide.locationKnown)entry.dataset.swLocationUnknown='';
          const valueGuide=window.WorkspaceSessionParameterGuide?.value?.(field,{protocol:report.protocol,profile:report.profile,message:m}),value=document.createElement('p');value.className='sw-field-value';value.textContent='本次原始值：'+(valueGuide?.raw||field.hex||field.value||'（空值）');entry.append(value);
          if(valueGuide?.meaning){const meaning=document.createElement('p');meaning.className='sw-field-meaning';meaning.textContent='本次含义：'+valueGuide.meaning;entry.append(meaning);}
          if(guide.notes?.length){const notes=document.createElement('div'),toggle=document.createElement('button'),content=document.createElement('div');notes.className='sw-field-notes';toggle.type='button';toggle.className='sw-note-toggle';toggle.textContent='定位说明';toggle.setAttribute('aria-expanded','false');content.hidden=true;for(const note of guide.notes){const p=document.createElement('p');p.className='sw-field-note';p.textContent=note;content.append(p);}toggle.onclick=()=>{content.hidden=!content.hidden;toggle.setAttribute('aria-expanded',String(!content.hidden));};notes.append(toggle,content);entry.append(notes);}
          const bytes=document.createElement('div'),button=document.createElement('button'),pre=document.createElement('pre');bytes.className='sw-field-bytes';button.type='button';button.className='small-button sw-byte-toggle';const format=field.value!=null?'来源值':'Hex';button.textContent='查看完整原始值（'+format+'）';button.setAttribute('aria-expanded','false');pre.hidden=true;button.onclick=()=>{if(!pre.textContent)pre.textContent=field.value!=null?String(field.value):field.hex||'（空值，0 字节）';pre.hidden=!pre.hidden;button.setAttribute('aria-expanded',String(!pre.hidden));button.textContent=pre.hidden?'查看完整原始值（'+format+'）':'收起完整原始值（'+format+'）';};bytes.append(button,pre);entry.append(bytes);box.append(entry);
        }
      });
      for(const issue of m.issues||[]){const p=document.createElement('p');p.className='sw-field-note';p.textContent='解析状态：'+issue;box.append(p);}return box;
    }
    const expanded=expandedRow(row);
    let active=-1;
    function navigate(index){const cards=[...q('[data-sw-observed]').querySelectorAll(':scope > article')];if(!cards.length)return;active=Math.max(0,Math.min(index,cards.length-1));cards.forEach((card,i)=>{card.classList.toggle('sw-active',i===active);if(i===active)card.setAttribute('aria-current','step');else card.removeAttribute('aria-current');});for(const button of q('[data-sw-phases]').querySelectorAll('button')){if(button.dataset.swPhase===cards[active].dataset.swPhase)button.setAttribute('aria-current','step');else button.removeAttribute('aria-current');}q('[data-sw-position]').textContent=`${active+1} / ${cards.length} 条消息`;q('[data-sw-previous]').disabled=active===0;q('[data-sw-next]').disabled=active===cards.length-1;return cards[active];}
    function move(delta){const card=navigate(active+delta);if(!card)return;card.querySelector('details').open=true;card.querySelector('summary').focus({preventScroll:true});card.scrollIntoView({block:'nearest',behavior:'instant'});}
    q('[data-sw-previous]').onclick=()=>move(-1);q('[data-sw-next]').onclick=()=>move(1);
    function interactions(){
      const ike=!!row.ipsecDetail,left=ike?'发起方':'客户端',right=ike?'响应方':'服务端',group=groups.get(row);
      let endpoints=ike?{client:group?.initiatorEndpoint,server:group?.responderEndpoint}:null;
      if(!ike)endpoints=(expanded.tlsDetail||expanded.sshDetail)?.walkthroughEndpoints||row.tlsDetail?.captureEndpoints||null;
      q('[data-sw-peers]').replaceChildren();for(const [role,label]of [['client',left],['server',right]]){const peer=document.createElement('div'),name=document.createElement('strong'),address=document.createElement('span');name.textContent=endpoints?.rolesKnown===false?(role==='client'?'端点一':'端点二'):label;const e=endpoints?.[role];address.textContent=e?.ip?`${e.ip}${e.port!=null?':'+e.port:''}`:'当前材料没有端点地址';peer.append(name,address);q('[data-sw-peers]').append(peer);}
      q('[data-sw-source]').textContent=`${analysis?.source||'当前会话'} · ${report.observed.length} 条建立消息`+(report.observed.length&&report.observed.every(m=>Number.isFinite(m.frameIndex))?' · 按已知抓包帧顺序排列':' · 保留捕获顺序；方向流缺少帧坐标时分别排列');
      const host=q('[data-sw-observed]');host.replaceChildren();q('[data-sw-phases]').replaceChildren();const phaseCounts=new Map();
      for(const m of report.observed){const guide=messageGuide(m,report.protocol),card=document.createElement('article'),flow=document.createElement('div'),label=document.createElement('strong'),meta=document.createElement('span');const fromLeft=['client','initiator'].includes(m.role),fromRight=['server','responder'].includes(m.role);card.className='sw-message '+(fromLeft?'sw-from-left':fromRight?'sw-from-right':'sw-direction-unknown');card.dataset.swMessage=String(m.index);card.dataset.swPhase=guide.phase;flow.className='sw-direction';label.textContent=fromLeft?`${left} → ${right}`:fromRight?`${left} ← ${right}`:'方向未确定';const frameLabel=ike?'关联捕获帧 ':row.sshDetail?'消息完成于帧 ':m.recordCount>1?'首条记录完成于帧 ':'记录完成于帧 ';meta.textContent=`${m.recordCount>1?'汇总项':'消息'} ${m.index}${Number.isFinite(m.frameIndex)?' · '+frameLabel+m.frameIndex:' · 抓包帧位置未知'}${m.encrypted?' · 密文':''}`;flow.append(label,meta);card.append(flow);
        const heading=document.createElement('h3'),original=document.createElement('p');heading.className='sw-message-title';heading.textContent=guide.title;original.className='sw-message-original';original.textContent=m.name;card.append(heading,original);
        const explanation=document.createElement('p'),step=report.steps.find(s=>s.evidenceIds.includes(m.index));
        explanation.className='sw-message-purpose';explanation.textContent=guide.purpose||step?.purpose||'本次交换的实际报文，具体数据见下方参数。';card.append(explanation);
        const detail=evidence(m);detail.querySelector('summary').textContent=`查看本条参数 · 原始值、含义与位置${m.encrypted?' · 加密内容不可见':''}`;detail.addEventListener('toggle',()=>{if(detail.open)navigate([...host.querySelectorAll(':scope > article')].indexOf(card));});card.append(detail);
        host.append(card);phaseCounts.set(guide.phase,(phaseCounts.get(guide.phase)||0)+1);}
      if(!report.observed.length){const empty=document.createElement('p');empty.textContent='当前材料中没有可展示的交互消息。';host.append(empty);}
      for(const [phase,count]of phaseCounts){const button=document.createElement('button');button.type='button';button.dataset.swPhase=phase;button.className='sw-phase-button';button.textContent=phases[phase]+' · '+count;button.onclick=()=>{const cards=[...host.querySelectorAll(':scope > article')],card=navigate(cards.findIndex(card=>card.dataset.swPhase===phase));card?.querySelector('summary').focus({preventScroll:true});card?.scrollIntoView({block:'start',behavior:'instant'});};q('[data-sw-phases]').append(button);}
      q('[data-sw-phases]').hidden=!phaseCounts.size;
      q('.sw-navigation').hidden=!host.querySelector(':scope > article');if(!q('.sw-navigation').hidden){navigate(0);host.querySelector(':scope > article > details').open=true;}
    }
    function render(){
      if(!valid())return;verifier?.dispose();q('[data-sw-steps]').replaceChildren();q('[data-sw-unassigned]').replaceChildren();q('[data-sw-verification]').replaceChildren();
      try{
        report=W.establishment(expanded,selected.value);
        q('[data-sw-status]').textContent=(report.protocol||'当前会话')+' · '+report.observed.length+' 条建立消息';interactions();
        const boundary=report.displaySelection,captureNote=q('.sw-capture-note');captureNote.textContent=boundary.completionObserved?(row.sshDetail?'已观察到双方 NEWKEYS，建立流程显示至此；不等于主机身份已验证。':'已观察到双方 Finished，建立流程显示至此；未据此核验 verify_data 或证书信任。'):boundary.opaqueRecords?'加密内容尚不可见，不能判断 Finished 或建立是否完成。':'这里只展示捕获到的建立消息；缺包时不能认定某一步没有发生或已经完成。';captureNote.textContent+=' 后续应用数据与后握手消息保留在完整流量分析和原始材料中。';
        for(const s of report.steps){const box=document.createElement('section');box.className='sw-step';const title=document.createElement('h3');title.textContent=s.index+'. '+s.name+' · '+roleName(s.role);const purpose=document.createElement('p');purpose.textContent=s.purpose;const format=document.createElement('p');format.textContent='参数：'+s.fields;const observation=document.createElement('p');observation.className='sw-reference-observation';observation.textContent=s.evidenceIds.length?'对应捕获记录：'+s.evidenceIds.map(id=>'#'+id).join('、'):'参考步骤 · '+s.observation;box.append(title,purpose,format,observation);q('[data-sw-steps]').append(box);}
        const other=q('[data-sw-unassigned]'),h=document.createElement('h3');h.textContent='参考依据：'+(report.references.join('；')||'观察视图');other.append(h);
        const walkthroughError=(expanded.tlsDetail||expanded.sshDetail)?.walkthroughError;if(walkthroughError){const p=document.createElement('p');p.textContent='消息解析错误：'+walkthroughError;q('[data-sw-observed]').append(p);}
        const verificationHost=q('[data-sw-verification]'),title=document.createElement('h3');title.textContent='会话自动核验';verificationHost.append(title);
        const proofs=row.tlsDetail?[['服务端交换签名',row.tlsDetail.serverKeyExchangeVerify],['客户端握手签名',row.tlsDetail.certificateVerify]]:row.sshDetail?[['CSSH 服务端签名',row.sshDetail.serverSignatureVerify]]:(row.ipsecDetail?.messages||[]).flatMap(m=>[[`帧${m.frameIndex} 签名`,m.signatureVerification],[`帧${m.frameIndex} HASH`,m.decryption?.hashVerification||m.hashVerification]]);
        const available=proofs.filter(([,p])=>p);report.signatureVerification=available.map(([label,p])=>({label,...p}));
        const note=document.createElement('p');note.textContent='以下材料与结果自动取自当前会话，无需手工填写。';verificationHost.append(note);
        for(const [label,proof]of available){const box=document.createElement('details'),heading=document.createElement('summary');heading.textContent=label+' · '+(proof.verified===true?'验证通过':proof.verified===false?'验证失败':'材料已提取');box.append(heading);let loaded=false;box.addEventListener('toggle',()=>{if(!box.open||loaded||!valid())return;loaded=true;const explanation=document.createElement('p');explanation.textContent=proof.note||proof.status||'';box.append(explanation);for(const [name,value]of [['计算方式',proof.formula],['签名原文',proof.signedText||proof.inputHex],['签名值',proof.signature||proof.signatureHex],['公钥',proof.publicKey],['摘要值',proof.hashHex||proof.valueHex],['完整握手原文（摘要前）',proof.transcriptHex]])if(value){const h=document.createElement('strong'),pre=document.createElement('pre');h.textContent=name;pre.textContent=typeof value==='string'?value:JSON.stringify(value,null,2);box.append(h,pre);}});verificationHost.append(box);}
        const materialBox=document.createElement('details'),materialTitle=document.createElement('summary');let materialLoaded=false;materialTitle.textContent='查看原会话自动提取的证书与认证材料';materialBox.append(materialTitle);materialBox.addEventListener('toggle',()=>{if(!materialBox.open||materialLoaded||!valid())return;materialLoaded=true;try{materials=materialReport(row);for(const m of materials.matches){const h=document.createElement('strong'),pre=document.createElement('pre');h.textContent=m.kind+' · '+m.byteLength+'字节';pre.textContent=m.bytesHex;materialBox.append(h,pre);}if(!materials.matches.length){const p=document.createElement('p');p.textContent='当前未观察到可提取的证书或认证材料。';materialBox.append(p);}}catch(error){const p=document.createElement('p');p.textContent='材料未展开：'+error.message;materialBox.append(p);}});verificationHost.append(materialBox);
        verifier=window.WorkspaceTlsSessionTransferUi?.mount({row,group:groups.get(row),host:verificationHost,isCurrent:valid});
        if(!available.length&&!verifier){const p=document.createElement('p');p.textContent='当前可见报文没有可执行的签名核验材料；加密认证字段需会话密钥才能读取。';verificationHost.append(p);}
      }catch(error){report=null;q('[data-sw-status]').textContent='未完成流程展开：'+error.message;}
    }
    selected.onchange=render;
    function dispose(){if(disposed)return;disposed=true;verifier?.dispose();report=null;materials=null;observer.disconnect();document.removeEventListener('workspace:input-changed',invalidate);if(current?.overlay===overlay)current=null;}
    function invalidate(e){if(!e.detail?.pageId||e.detail.pageId===pageId){dispose();if(wp.state?.activeDialog===overlay)wp.closeDialog();else overlay.remove();}}
    const observer=new MutationObserver(()=>{if(!valid()){dispose();if(overlay.isConnected){if(wp.state?.activeDialog===overlay)wp.closeDialog();else overlay.remove();}}});observer.observe(document.body,{childList:true,subtree:true});if(owner)observer.observe(owner,{attributes:true,attributeFilter:['data-tool-id']});
    // The shared dialog owns top-layer Escape/Tab and focus restoration.
    document.addEventListener('workspace:input-changed',invalidate);current={dispose,overlay};render();
  }
  const append=(previous,row,args)=>{const html=previous(row,...args);if(typeof html!=='string'||!row)return html;const key=String(++sequence);rows.set(key,row);while(rows.size>256)rows.delete(rows.keys().next().value);return html+`<button type="button" class="small-button" data-session-walkthrough="${key}">会话建立流程</button>`;};
  if(typeof renderTlsSessionDetail==='function'){const previous=renderTlsSessionDetail;renderTlsSessionDetail=function(row,...args){return append(previous,row,args);};}
  if(typeof renderIpsecSessionDetail==='function'){const previous=renderIpsecSessionDetail;renderIpsecSessionDetail=function(row,...args){return append(previous,row,args);};}
  if(typeof renderSshSessionDetail==='function'){const previous=renderSshSessionDetail;renderSshSessionDetail=function(row,...args){return append(previous,row,args);};}
  document.addEventListener('click',e=>{const b=e.target.closest?.('[data-session-walkthrough]');if(!b)return;const row=rows.get(b.dataset.sessionWalkthrough);if(row)open(row);else{b.disabled=true;b.title='会话视图已更新，请重新打开详情';}});
  document.addEventListener('workspace:input-changed',()=>rows.clear());window.addEventListener('pagehide',()=>{current?.dispose();rows.clear();});
  globalThis.WorkspaceSessionRegistry?.register('session-walkthrough',{
    capture({pageIds}={}){const selected=pageIds&&new Set(pageIds),seen=new Set(),captured=[],expanded=[];for(const [id,analysis]of Object.entries(typeof state==='undefined'?{}:state.protocolAnalyses||{})){if(selected&&!selected.has(id.split(':')[0]))continue;for(const row of [...(analysis?.rows||[]),...Object.values(analysis?.analyses||{}).flatMap(a=>a?.rows||[])]){if(!row||seen.has(row))continue;seen.add(row);const group=groups.get(row),value=expandedRows.get(row);if(group)captured.push([row,group]);if(value)expanded.push([row,value]);}}return{version:1,captured,expanded};},
    validate(data){if(data?.version!==1||!Array.isArray(data.captured)||!Array.isArray(data.expanded))throw Error('工作区会话流程证据无效。');const validRow=row=>row&&typeof row==='object'&&(row.tlsDetail||row.ipsecDetail||row.sshDetail);for(const pair of data.captured)if(!Array.isArray(pair)||pair.length!==2||!validRow(pair[0])||!pair[1]||(!Array.isArray(pair[1].frames)&&!(pair[1].rawPayload instanceof Uint8Array)))throw Error('工作区会话原始数据无效。');for(const pair of data.expanded)if(!Array.isArray(pair)||pair.length!==2||!validRow(pair[0])||!validRow(pair[1]))throw Error('工作区会话展开记录无效。');},
    restore(data){const overlay=current?.overlay;current?.dispose();if(overlay?.isConnected){if(wp.state?.activeDialog===overlay)wp.closeDialog();else overlay.remove();}rows.clear();capturedGroups=new WeakMap(data.captured);expandedRows=new WeakMap(data.expanded);}
  });
  window.WorkspaceSessionWalkthroughUi=Object.freeze({open,expandedRow,materialReport});
})();
