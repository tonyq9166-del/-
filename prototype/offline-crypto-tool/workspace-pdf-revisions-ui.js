/* Add revision evidence beside the existing signature result; no new page. */
(() => {
  'use strict';
  if (!globalThis.WorkspacePdfRevisions || typeof renderESignValidationPanel !== 'function') return;
  const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const range = value => value ? `[${value[0]}, ${value[1]})` : '—';
  // Use the ordinary form-state/workspace mechanism for the optional PDF
  // password, including stale-result detection and each open tab's draft.
  if(typeof esignConfigFor==='function'){
    const previousConfig=esignConfigFor;
    const materialIds=['pdfRecipientCertificate','pdfRecipientPrivateKey'],optionIds=['pdfRecipientPassword','pdfRecipientPrivacyPassword','pdfRecipientEntry'],recipientIds=[...materialIds,...optionIds];
    esignConfigFor=function(...args){const config=previousConfig.apply(this,args);return{...config,fields:[...config.fields,specField('pdfPassword','PDF 打开口令（可选）','仅口令加密 PDF 需要，普通 PDF / OFD 留空','',{simple:true,control:'input',required:false}),
      specField('pdfRecipientCertificate','收件人证书 / 证书链（可选）','粘贴PEM证书或证书链，或上传PEM / DER文件','PFX内有唯一配对证书时可留空。保留原证书，不代表链已可信；单项最多128 KiB。',{segments:['PEM','Base64','十六进制'],active:'PEM',required:false,extraActions:[['upload-file','上传文件']],accept:'.pem,.cer,.crt,.der,.p7b'}),
      specField('pdfRecipientPrivateKey','收件人私钥 / PFX / P12','粘贴私钥，或上传私钥 / PFX / P12文件','自动识别RSA / EC私钥、加密私钥和带MAC的PFX/P12，实际核对证书配对；单项最多128 KiB。',{segments:['PEM','Base64','十六进制'],active:'PEM',required:false,extraActions:[['upload-file','上传文件']],accept:'.pem,.key,.der,.pfx,.p12'}),
      specField('pdfRecipientPassword','私钥 / PFX 口令（可选）','按原样使用，包括空格','加密私钥用于解封；PFX用于完整性验证。',{simple:true,control:'input',required:false}),
      specField('pdfRecipientPrivacyPassword','PFX 内容口令（可选）','与上方口令相同时留空','仅PFX内容口令与完整性口令不同时填写。',{simple:true,control:'input',required:false}),
      specField('pdfRecipientEntry','PFX 私钥条目（可选）','唯一配对时自动选择','多个配对条目时，按错误提示填写原SafeBag路径。',{simple:true,control:'input',required:false})]};};
    const previousPage=renderESignToolPage;
    renderESignToolPage=function(id,config){
      const extra=config.fields.filter(f=>f.id==='pdfPassword'||recipientIds.includes(f.id)),password=extra.find(f=>f.id==='pdfPassword'),html=previousPage.call(this,id,{...config,fields:config.fields.filter(f=>!extra.includes(f))});if(!password)return html;
      const field=renderGenericField(password).replace('<input placeholder="仅口令加密 PDF 需要，普通 PDF / OFD 留空"','<input type="password" autocomplete="off" placeholder="仅口令加密 PDF 需要，普通 PDF / OFD 留空"');
      const hasRecipient=extra.some(f=>recipientIds.includes(f.id)&&(fieldWithSavedState(f).defaultValue||globalThis.WorkspaceProductivity?.getInputFile?.('esign',f.id)));
      const renderRecipient=f=>{const h=renderGenericField(f);return /Password$/.test(f.id)?h.replace('<input placeholder=', '<input type="password" autocomplete="off" placeholder='):h;};
      return html.replace('</section>',`<details class="pdf-password-options"${fieldWithSavedState(password).defaultValue||hasRecipient?' open':''}><summary>加密 PDF 打开材料</summary>${field}<details class="pdf-recipient-options"${hasRecipient?' open':''}><summary>证书收件人 PDF</summary>${extra.filter(f=>recipientIds.includes(f.id)).map(renderRecipient).join('')}</details></details></section>`);
    };
    globalThis.WorkspacePdfPassword=()=>typeof fieldValue==='function'?fieldValue('pdfPassword'):undefined;
	// Capture the original operation/token before any asynchronous PDF work.
	// Standard-security PDFs have no recipient credential observer of their own.
	globalThis.WorkspacePdfLearningObserver=()=>{
	  const trace=typeof cryptoLearningContext==='function'?cryptoLearningContext(['esign']):null,page=document.querySelector('.tool-page[data-tool-id="esign"]');
	  return steps=>{if(!trace||!page?.isConnected||state.activePage!=='esign'||trace.task?.cancelled||trace.task!==(typeof activeOperation==='undefined'?null:activeOperation)||globalThis.WorkspaceLearning?.activeId?.('esign')!==trace.token)return;
	    for(const step of steps)globalThis.WorkspaceLearning?.step?.('esign',{title:step.title,formula:step.formula,principle:step.principle,values:(step.values||[]).map(v=>({label:v.label,text:v.bytes instanceof Uint8Array?globalThis.WorkspaceCertificateConversion.hex(v.bytes):v.hex!==undefined?v.hex+(v.truncated?' …（共 '+v.bytes+' 字节）':''):v.text??''}))},trace.token);
	  };
	};
    const revisions=new Map(),consumed=['input','pdfPassword',...recipientIds],bump=id=>revisions.set(id,(revisions.get(id)||0)+1);
    globalThis.WorkspacePdfPasswordRevision=()=>revisions.get('pdfPassword')||0;
    const changed=event=>{const field=event.target.closest?.('.field[data-field-id]');if(field?.closest('.tool-page')?.dataset.toolId==='esign'&&consumed.includes(field.dataset.fieldId))bump(field.dataset.fieldId);};
    document.addEventListener('input',changed,true);document.addEventListener('change',changed,true);
    document.addEventListener('click',event=>{if(event.target.closest?.('.segment,[data-action="clear"],[data-integrated-file-clear]'))changed(event);},true);
    document.addEventListener('workspace:input-changed',event=>{if(event.detail?.pageId==='esign'&&consumed.includes(event.detail.fieldId))bump(event.detail.fieldId);});
    globalThis.WorkspacePdfRecipientCredentials=async()=>{
      const page=document.querySelector('.tool-page[data-tool-id="esign"]'),task=typeof activeOperation==='undefined'?null:activeOperation,trace=typeof cryptoLearningContext==='function'?cryptoLearningContext(['esign']):null,wp=globalThis.WorkspaceProductivity,saved=new Map(consumed.map(id=>[id,revisions.get(id)||0])),upload=typeof storedUploadForField==='function'?storedUploadForField('esign','input'):null;
      globalThis.WorkspaceLearning?.consumeInputs?.('esign',materialIds,trace?.token);
      const sources=materialIds.map(id=>({id,file:wp?.getInputFile?.('esign',id)?.file,value:fieldValue(id),format:getActiveSegment(fieldById(id))})),optionValues=Object.fromEntries(optionIds.map(id=>[id,fieldValue(id)])),usedOptions=new Set();
      const current=()=>{if(!page?.isConnected||state.activePage!=='esign'||task?.cancelled||task!==(typeof activeOperation==='undefined'?null:activeOperation)||['input',...materialIds,...usedOptions].some(id=>(revisions.get(id)||0)!==saved.get(id))||upload!==(typeof storedUploadForField==='function'?storedUploadForField('esign','input'):null)||[...usedOptions].some(id=>fieldValue(id)!==optionValues[id])||sources.some(s=>wp?.getInputFile?.('esign',s.id)?.file!==s.file||fieldValue(s.id)!==s.value||getActiveSegment(fieldById(s.id))!==s.format))throw Object.assign(Error('PDF或收件人材料已变化，未采用旧解封结果。'),{name:'AbortError'});};
      const material=[];for(const s of sources){current();if(s.file?.size>128*1024)throw Error('PDF收件人证书和私钥单项最多128 KiB，未截断文件。');const b=s.file?new Uint8Array(await readLocalFile(s.file)):bytesFromField(s.id);current();if(b.length>128*1024)throw Error('PDF收件人证书和私钥单项最多128 KiB，未截断材料。');material.push(b);}
      if(!globalThis.WorkspacePdfRecipientMaterials?.resolve)throw Error('PDF收件人材料组件未加载，未退回不支持容器的旧路径。');
      const resolved=await globalThis.WorkspacePdfRecipientMaterials.resolve({certificate:material[0],privateKey:material[1],password:optionValues.pdfRecipientPassword,privacyPassword:optionValues.pdfRecipientPrivacyPassword,entry:optionValues.pdfRecipientEntry},{current,consume:names=>{const ids={password:'pdfRecipientPassword',privacyPassword:'pdfRecipientPrivacyPassword',entry:'pdfRecipientEntry'},added=names.map(name=>ids[name]);for(const id of added)usedOptions.add(id);globalThis.WorkspaceLearning?.consumeInputs?.('esign',added,trace?.token);}});try{current();}catch(error){resolved.privateKey.fill(0);for(const step of resolved.learningSteps)for(const v of step.values||[])v.bytes?.fill?.(0);throw error;}
      const recipientMaterial={...resolved.metadata,certificates:resolved.certificateChain.map(cryptoEngineBase64)},materialSteps=resolved.learningSteps;let materialStepsPublished=false;
      return{certificate:resolved.certificate,privateKey:resolved.privateKey,current,dispose:()=>{resolved.privateKey.fill(0);for(const step of materialSteps)for(const v of step.values||[])v.bytes?.fill?.(0);},observe:steps=>{current();if(trace)for(const step of steps)globalThis.WorkspaceLearning?.step?.('esign',{title:step.title,formula:step.formula,principle:step.principle,values:(step.values||[]).map(v=>({label:v.label,text:v.bytes instanceof Uint8Array?globalThis.WorkspaceCertificateConversion.hex(v.bytes):v.hex!==undefined?v.hex+(v.truncated?' …（共 '+v.bytes+' 字节）':''):v.text??''}))},trace.token);},open:async(cms,credential)=>{current();let value;try{value=await nativeCryptoEngineRequest({command:'cmsEnvelopedDecrypt',purpose:'pdf-pubsec',ciphertext:cryptoEngineBase64(cms),certificate:cryptoEngineBase64(credential.certificate),privateKey:cryptoEngineBase64(credential.privateKey),...(trace?{learningTrace:true}:{})},60000,null);}catch(error){current();if(/\bCMS_RECIPIENT_NOT_FOUND:/.test(error.message||''))error.code='CMS_RECIPIENT_NOT_FOUND';throw error;}current();const content=cryptoEngineBytes(value.content,'PDF收件人内容'),learningSteps=[...(materialStepsPublished?[]:materialSteps),...(value.learningSteps||[])];materialStepsPublished=true;return{...value,recipientMaterial,learningSteps,content};}};
    };
  }
  function permissionsHtml(data){
    const permissions=data.permissions||{},labels={'not-present':'未声明','not-verified':'未核对',unsupported:'未支持，不能判定',invalid:'声明或引用异常',violated:'检测到不允许的修改'};
    const status=(value,field=false)=>value==='allowed'?(field?'锁定字段及依赖未变':'已支持范围内符合许可'):(labels[value]||'未核对');
    const tone=value=>value==='allowed'?'success':['invalid','violated'].includes(value)?'error':['unsupported','not-verified'].includes(value)?'warning':'info';
    const rows=[['DocMDP',permissions.docMdp,permissions.doc],['FieldMDP',permissions.fieldMdp,permissions.field]];
    return `<section data-pdf-mdp-permissions><h3>签后修改权限</h3><p>权限来自本签名保护的第 ${esc(permissions.declarationRevision||'—')} 版；当前文件不能重新定义旧签名的许可。这里不替代 CMS 验签、当前文件覆盖、证书链或信任判断。</p><div class="pdf-revision-table-scroll" tabindex="0" aria-label="签后修改权限分项"><table class="result-table"><thead><tr><th>权限</th><th>受保护的规则</th><th>结构检查结论</th></tr></thead><tbody>${rows.map(([method,value,info])=>`<tr><td>${method}</td><td>${info?.permission?`P=${info.permission} · ${esc(info.permissionDescription)}`:info?.action?`${esc(info.action)} · 锁定：${esc(info.lockedFields?.join('、')||'未匹配字段')}`:value==='not-present'?'本签名未声明该权限':'未取得完整有效声明'}</td><td><span data-op-message data-status-tone="${tone(value)}">${esc(status(value,method==='FieldMDP'))}</span></td></tr>`).join('')}</tbody></table></div>${rows.filter(([, ,info])=>info).map(([method,,info])=>`<details data-pdf-mdp-method="${method}"><summary>${method} 逐修订证据</summary>${info.supportedChanges?`<p>${esc(info.supportedChanges)}</p>`:''}${info.issues?.length?`<p>${esc(info.issues.join('；'))}</p>`:''}${info.unmatchedNames?.length?`<p>规则中未匹配的字段名：${esc(info.unmatchedNames.join('、'))}；未据此扩大锁定范围。</p>`:''}${(info.revisions||[]).map(rev=>`<p>第 ${rev.revision} 版：${esc(status(rev.status,method==='FieldMDP'))}${rev.issues?.length?' · '+esc(rev.issues.join('；')):''}</p><ul>${(rev.changes||rev.fields||[]).filter(item=>item.status!=='allowed').map(item=>`<li>${esc(item.name||`对象 ${item.objectId} ${item.generation}`)}：${esc(item.reason||status(item.status))}${item.changedObjects?.length?' · 关联对象 '+esc(item.changedObjects.join('、')):''}</li>`).join('')}</ul>`).join('')||(data.signature?.postSignatureChanges?.length?'<p>未能对后续修订完成权限判定。</p>':'<p>本签名之后没有增量修订。</p>')}</details>`).join('')}</section>`;
  }
  function recipientHtml(data){
    const e=data.encryption;if(e?.handler!=='Adobe.PubSec'||e.status!=='authenticated')return'';
    const hasPermissions=Number.isInteger(e.permissions),flags=hasPermissions?Number(e.permissions)>>>0:null,all=hasPermissions&&Boolean(flags&2),rights=hasPermissions?(all?'允许改变加密设置及全部访问操作':[[4,'打印'],[8,'修改内容'],[16,'复制/提取'],[32,'注释和表单'],[256,'填写已有表单'],[512,'辅助技术提取'],[1024,'组装页面'],[2048,'高质量打印']].filter(([bit])=>flags&bit).map(([,label])=>label).join('、')||'未授予上述访问操作'):'';
    const rightsFor=value=>{const p=Number(value)>>>0;return p&2?'全部访问操作':[[4,'打印'],[8,'修改内容'],[16,'复制/提取'],[32,'注释和表单'],[256,'填写已有表单'],[512,'辅助技术提取'],[1024,'组装页面'],[2048,'高质量打印']].filter(([bit])=>p&bit).map(([,label])=>label).join('、')||'未授予上述访问操作';};
    const material=e.recipientMaterial,materialText=material?`<p>${esc(material.formats?.join(' + '))} · 私钥路径 ${esc(material.selectedEntry)}，实际公私钥匹配；保留 ${esc(material.certificateCount)} 份原证书。未据此判定链或信任。</p>`:'';
    const filters=e.cryptFilters?.length?`<div class="pdf-revision-table-scroll" tabindex="0" aria-label="实际加密过滤器"><table class="result-table"><thead><tr><th>过滤器</th><th>算法</th><th>认证事件</th><th>收件人内容</th><th>该过滤器权限</th></tr></thead><tbody>${e.cryptFilters.map(f=>`<tr><td>${esc(f.filterName)}</td><td>${esc(f.algorithm)}</td><td>${esc(f.authEvent)}</td><td>${esc(f.recipientContentBytes)} 字节</td><td>${Number.isInteger(f.permissions)?(Number(f.permissions)>>>0).toString(16).padStart(8,'0').toUpperCase()+' · '+esc(rightsFor(f.permissions)):'不携带权限字节'}</td></tr>`).join('')}</tbody></table></div>`:'';
    const permissionText=hasPermissions?`<p>过滤器 ${esc(e.filterName||e.defaultStreamFilter||'默认')} 的权限字节（大端）：${flags.toString(16).padStart(8,'0').toUpperCase()} · ${esc(rights)}。各过滤器权限分别生效，不合并为整个文档的授权；DocMDP/FieldMDP仍单独核对。</p>`:'<p>此配置未包含文档级权限字节；未据此推定允许或禁止访问操作。</p>';
    return `<details data-pdf-recipient-evidence><summary>收件人打开与访问权限</summary><p>${esc(e.algorithm)}${Number.isInteger(e.recipientGroup)?' · 匹配第 '+esc(e.recipientGroup+1)+' 组、第 '+esc(e.matchedRecipient+1)+' 位收件人':''}。</p>${materialText}${permissionText}${filters}<p>解密不证明文件完整性或证书信任。</p></details>`;
  }
  function authenticationHtml(data){
    const e=data.encryption||{},g=data.objectAuthentication||e.objectAuthentication,macs=data.macRevisions||e.macRevisions||[],rows=[];
    const filters=e.handler==='Adobe.PubSec'?(e.cryptFilters||[]).map(f=>[f.filterName,f.objectAuthentication]):[['',g]];
    for(const [name,a]of filters)if(a?.verifiedObjects)rows.push([`AES-GCM 对象认证${name?' · '+name:''}`,`已通过 ${a.verifiedObjects} 次对象认证；IV ${a.ivBytes} 字节，标签 ${a.tagBytes} 字节，AAD ${a.aadBytes} 字节。`,'success']);
    for(const m of macs)if(m.present||m.status!=='absent'){const attached=m.originatorInfo?.present?` 附带 ${Object.values(m.originatorInfo.counts||{}).reduce((a,b)=>a+b,0)} 项未认证证书/撤销资料，未用于密钥派生或信任判断。`:'';rows.push([`第 ${m.revision} 版 PDF MAC`,(m.status==='valid'?`原文件摘要绑定与 HMAC 均通过${m.digestAlgorithm?'；'+m.digestAlgorithm:''}。`:m.reason||'未取得有效MAC结论。')+attached,m.status==='valid'?'success':m.status==='unsupported'?'warning':'error']);}
    if(!rows.length)return'';
    return `<details data-pdf-authentication><summary>文件完整性与对象认证</summary><div class="pdf-revision-table-scroll" tabindex="0" aria-label="文件认证分项"><table class="result-table"><thead><tr><th>检查范围</th><th>实际结果</th></tr></thead><tbody>${rows.map(([label,text,tone])=>`<tr><td>${esc(label)}</td><td><span data-op-message data-status-tone="${tone}">${esc(text)}</span></td></tr>`).join('')}</tbody></table></div><p>AES-GCM 认证对应对象；PDF MAC 核对文件密钥持有者保护的字节范围。数字签名、签后修改权限、证书链及身份信任分别判断。</p></details>`;
  }
  const previous = renderESignValidationPanel;
  renderESignValidationPanel = function (...args) {
    const html = previous.apply(this, args), signature = selectedESignSignature(), data = signature?.pdfRevisionEvidence||state.esignAnalysis?.pdfDocumentEvidence;
    if (!data) return html;
    const bound = data.status === 'checked' && data.signature?.coveredRevision;
    const resultKey=signature?.fileDigest&&signature?.id?JSON.stringify([signature.fileDigest,signature.id,signature.signatureDigest||'']):'';
    const old=typeof document==='undefined'?null:document.querySelector('.tool-page[data-tool-id="esign"] [data-pdf-revisions]');
    const folds=resultKey&&old?.dataset.pdfResultKey===resultKey?[old,...old.querySelectorAll('details')].map(e=>e.open):null;
    let index=0;
    const text = !signature&&data.status==='checked' ? `已检查 ${data.revisionCount??data.revisions?.length??0} 个 PDF 修订版；文件未包含可识别数字签名。` : bound ? `本签名保护第 ${bound} / ${data.revisionCount} 个修订版；其后 ${data.signature.postSignatureChanges.length} 次增量更新。` : `修订链${data.status === 'invalid' ? '结构异常' : data.status === 'password-required' ? '需要打开口令' : data.status === 'recipient-required' ? '需要收件人证书及私钥' : data.status === 'unsupported' ? '暂未支持' : '未能绑定当前签名'}：${data.issues.join('；') || 'ByteRange须精确对应当前Contents与修订版EOF。'}`;
    const evidence = `<p class="cr-status" data-op-message data-status-tone="${data.status === 'invalid' ? 'error' : 'warning'}">${esc(text)} ${esc(data.permissions.note)}</p><details class="pdf-revision-evidence" data-pdf-revisions data-pdf-result-key="${esc(resultKey)}"><summary>修订记录与签后变化</summary><p>${esc(data.scope || '以下只保留已解析的部分线索，未完成修订链核对。')}</p>${authenticationHtml(data)}${recipientHtml(data)}${permissionsHtml(data)}${(data.revisions || []).map(rev => `<details><summary>第 ${rev.number} 版 · 字节 ${range([rev.start, rev.end])} · xref ${rev.xrefOffset} · ${rev.changes.length} 个对象变化</summary><div class="pdf-revision-table-scroll" tabindex="0" aria-label="该修订版对象变化"><table class="result-table"><thead><tr><th>对象</th><th>变化</th><th>定位类别</th><th>原字节范围</th><th>前版范围</th></tr></thead><tbody>${rev.changes.map(c => `<tr><td>${c.objectId} ${c.generation}</td><td>${({added:'新增', modified:'更新', deleted:'删除'})[c.kind]}</td><td>${esc(c.category)}</td><td>${range(c.range)}</td><td>${range(c.previousRange)}</td></tr>`).join('')}</tbody></table></div></details>`).join('')}<p>范围采用从 0 开始、左闭右开字节偏移；“页面正文内容流”只定位流对象变化，未渲染判断视觉差异。所有签名仍分别执行原有密码学验证。</p>${signature?`<button type="button" class="small-button" data-pdf-revisions-export="${esc(signature.id)}" data-pdf-source-digest="${esc(signature.fileDigest)}">导出修订记录 JSON</button>`:''}</details>`;
    // Only preserve the same result across redraws; workspace restore remains unchanged.
    return html+(folds?evidence.replace(/<details(?=[\s>])([^>]*)>/g,(tag,attributes)=>{const open=folds[index++];return open===undefined?tag:`<details${attributes.replace(/\sopen(?:=(?:"[^"]*"|'[^']*'|[^\s>]+))?/g,'')}${open?' open':''}>`;}):evidence);
  };
  document.addEventListener('click', event => {
    const button = event.target.closest?.('[data-pdf-revisions-export]'); if (!button) return;
    const signature = selectedESignSignature();
    if (!signature?.pdfRevisionEvidence || signature.id !== button.dataset.pdfRevisionsExport || signature.fileDigest !== button.dataset.pdfSourceDigest) return;
    const record = { version: 1, source: { name: signature.fileName, sha256: signature.fileDigest }, signatureId: signature.id, signatureSha256: signature.signatureDigest, evidence: signature.pdfRevisionEvidence };
    const url = URL.createObjectURL(new Blob([JSON.stringify(record, null, 2)], { type: 'application/json' })), a = document.createElement('a');
    a.href = url; a.download = 'PDF修订记录.json'; a.click(); setTimeout(() => URL.revokeObjectURL(url), 10000);
  });
})();
