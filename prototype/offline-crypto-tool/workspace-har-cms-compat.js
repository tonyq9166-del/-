/* HAR CMS is verified by the shipped engine. Original fields, containers and
 * alternative representations remain evidence; none are re-encoded as a CMS. */
(() => {
  'use strict';
  const M=globalThis.WorkspaceCmsMaterial,U=globalThis.WorkspaceCmsResultsUi,T=globalThis.WorkspaceTextMaterial,C=globalThis.WorkspaceCertificateConversion,wp=globalThis.WorkspaceProductivity;
  if(!M||!U||!T||!C||!wp||typeof harVerifySignatureMaterialsScoped!=='function')throw Error('HAR P7兼容组件依赖未加载。');
  const oldSources=harSignatureValueSources,oldVerify=harVerifySignatureMaterialsScoped,oldClassify=classifyHarField,oldSummary=harSignatureVerificationSummary;
  const revisions=new WeakMap(),contexts=new WeakMap(),materialCache=new Map(),display=new Map(),bound=new WeakMap();
  let generation=0,standalone=null,cacheBytes=0,materialSerial=0,scheduled=false;
  const PAGE=5,MAX_BYTES=16*1024*1024,MAX_CACHE=32*1024*1024;
  const clearMaterialCache=()=>{materialCache.clear();cacheBytes=0;};
  const esc=value=>wp.escapeHtml(String(value??'')),same=(a,b)=>a.length===b.length&&a.every((n,i)=>n===b[i]);
  const abort=()=>Object.assign(Error('HAR材料、输入或页面已变化，未采用旧验签结果。'),{name:'AbortError'});
  const page=()=>document.querySelector('.tool-page[data-tool-id="har"]');
  const originalName=field=>/^unsigned[_-]?data$/i.test(field?.name||'');
  const referenceName=field=>/^(?:(?:signature|signing|encryption|encrypt|sign|cert)[_-]*)*(?:cert(?:ificate)?[_-]*)?(?:sn|serial(?:number)?)$/i.test(field?.name||'')&&/cert|signature|sign|encrypt/i.test(field?.name||'');
  const falseSignature=field=>originalName(field)||referenceName(field);
  const cmsInvalid=data=>data?.contentSelection?.status==='invalid'||data?.signerDetails?.some(s=>[s.digest,s.mathematicalSignature,s.attributes,s.attributesEncoding].some(v=>v?.status==='invalid'));
  harSignatureVerificationSummary=function(list){const summary=oldSummary.call(this,list);if(!list?.some(v=>v.cmsInspection))return summary;const signatures=list.filter(v=>v.signatureValue),failed=signatures.filter(v=>!v.ok&&(v.cmsInspection?cmsInvalid(v.cmsInspection):v.attempted)).length,unfinished=Math.max(0,summary.total-summary.verified-failed);return{...summary,unmatched:failed,unchecked:unfinished,status:summary.ok?`全部 ${summary.total} 个签名验签通过`:`通过 ${summary.verified}/${summary.total}；未通过 ${failed}；未完成 ${unfinished}`,reason:'逐签名材料核验；缺少原文等材料时整体未完成，即使部分数学签名可验证；证书信任和业务认证另列。'};};
  classifyHarField=function(field,...args){const result=oldClassify.call(this,field,...args);if(falseSignature(field)){const actual=classify(field);field.semantics=(field.semantics||[]).filter(s=>s!=='Signature'&&(!referenceName(field)||!['Certificate','PublicKey','SigningOriginal','Digest'].includes(s)));if(actual){field.semantics=field.semantics.filter(s=>s!=='SigningOriginal');field.semantics.push('Signature');}else if(originalName(field)&&!field.semantics.includes('SigningOriginal'))field.semantics.push('SigningOriginal');field.primarySemantic=harPrimarySemantic(field.semantics);}return result;};
  function decode(value,format){if(format!=='hex')return T.decode(value,{format});let input=String(value).replace(/^\uFEFF/,'').trim();if(input.startsWith('"')){const parsed=WorkspaceStandardKeyFormats.parseJson(input);if(typeof parsed!=='string')throw Error('Hex材料应为完整字符串。');input=parsed;}else input=input.replace(/\\r\\n|\\[rnt]/g,' ');return{bytes:C.unhex(input),format:'Hex'};}
  function classify(source){
    const raw=String(source.computationValue||source.rawValue||source.value||'');
    if(!raw||raw.length>MAX_BYTES*1.5+4096)return null;
    if(materialCache.has(raw))return materialCache.get(raw);
    let result=null;
    for(const value of [...new Set([String(source.rawValue??''),raw])])for(const format of ['auto','base64','hex'])try{
      // This is a signature-material field. Explicit decoding is safe only
      // after the whole result is confirmed to be a supported CMS structure.
      const bytes=decode(value,format).bytes;if(bytes.length>MAX_BYTES)continue;const inspection=M.inspect(bytes);
      if(result&&!same(result.bytes,bytes))return null;
      if(!result)result={id:++materialSerial,bytes,inspection};
    }catch{/* Bare signatures keep their original path and original text. */}
    // Keys retain original UTF-16 text even for negative matches. Include both
    // representations and bounded parsed metadata, not just successful DER.
    let cost=raw.length*2+(result?.bytes.length||0);const seen=new WeakSet();
    const measure=value=>{if(cost>MAX_CACHE)return;if(typeof value==='string'){cost+=value.length*2;return;}if(!value||typeof value!=='object'||seen.has(value)||ArrayBuffer.isView(value))return;seen.add(value);for(const valuePart of Object.values(value))measure(valuePart);};if(result)measure(result.inspection);
    if(cost<=MAX_CACHE){if(cacheBytes+cost>MAX_CACHE||materialCache.size>=256)clearMaterialCache();materialCache.set(raw,result);cacheBytes+=cost;}
    return result;
  }
  function location(source){return{...harEvidenceLocation(source),rawValue:String(source.rawValue??source.value??''),format:source.format||''};}
  harSignatureValueSources=function(flow){
    const out=[],containers=[];
    for(const source of oldSources.call(this,flow)){
      const material=classify(source);
      if(falseSignature(source)&&!material)continue;
      if(!material){out.push(source);continue;}
      const entry=source.originalIndex||source.entryIndex||'',found=containers.find(v=>v.entry===entry&&same(v.material.bytes,material.bytes));
      const alias=location(source);
      if(found){if(!found.source.cmsAliases.some(v=>JSON.stringify(v)===JSON.stringify(alias)))found.source.cmsAliases.push(alias);continue;}
      const value={...source,cmsAliases:[alias]};containers.push({entry,material,source:value});out.push(value);
    }
    return out;
  };
  const analyze=analyzeHarTraffic;
  analyzeHarTraffic=async function(...args){
    clearMaterialCache();
    const task=typeof activeOperation==='undefined'?null:activeOperation,owner=page(),version=owner?revisions.get(owner)||0:0,file=wp.getInputFile('har','file')?.file,sequence=++generation;
    const context={check(){if(task?.cancelled||task&&activeOperation!==task||owner&&(!owner.isConnected||page()!==owner||(revisions.get(owner)||0)!==version)||wp.getInputFile('har','file')?.file!==file||!task&&standalone!==context)throw abort();checkOperationCancellation();}};
    if(task)contexts.set(task,context);else standalone=context;
    try{context.check();const result=await analyze.apply(this,args);context.check();return result;}
    finally{if(task&&contexts.get(task)===context)contexts.delete(task);if(standalone===context)standalone=null;clearMaterialCache();}
  };
  function guard(){const task=typeof activeOperation==='undefined'?null:activeOperation,known=task?contexts.get(task):standalone;if(known)return known.check;const owner=page(),version=owner?revisions.get(owner)||0:0;return()=>{if(task?.cancelled||task&&activeOperation!==task||owner&&(!owner.isConnected||page()!==owner||(revisions.get(owner)||0)!==version))throw abort();checkOperationCancellation();};}
  function originals(flow,source,context){
    const result=[];
    const add=(bytes,candidate,format)=>{if(!(bytes instanceof Uint8Array)||bytes.length>MAX_BYTES||result.some(v=>same(v.bytes,bytes)))return;if(result.length<16)result.push({bytes,location:harEvidenceLocation(candidate),format});};
    // Explicit originals are considered. No concatenation or guessed business rule.
    const fields=[...(flow.fields||[]),...(context?.fields||[])].filter(f=>f.semantics?.includes('SigningOriginal')||originalName(f));
    // The generic field collector omits empty strings; an explicitly present
    // empty original is still a real, zero-byte detached signing input.
    for(const entry of [...(flow.entries||[]),...(context?.entries||[])]){
      const post=entry.request?.postData,addEmpty=(name,value,path)=>{if(value===''&&/^(?:message|original|unsigned[_-]?data|sign[_-]?content|signing[_-]?original)$/i.test(name))fields.push({name,rawValue:'',entryIndex:entry.index,originalIndex:entry.originalIndex,entryId:entry.entryId,source:'Request.Body',path,requestEvidence:{originalIndex:entry.originalIndex,method:entry.method,url:entry.url},semantics:['SigningOriginal']});};
      for(const [index,param]of(post?.params||[]).entries())addEmpty(param.name,param.value,`$.request.postData.params[${index}]`);
      if(post?.text)try{const object=WorkspaceStandardKeyFormats.parseJson(post.text);if(object&&typeof object==='object'&&!Array.isArray(object))for(const [name,value]of Object.entries(object))addEmpty(name,value,`$.${name}`);}catch{}
    }
    fields.sort((a,b)=>Number(String(b.entryIndex)===String(source.entryIndex))-Number(String(a.entryIndex)===String(source.entryIndex)));
    for(const field of fields){const raw=String(field.rawValue??field.value??'');try{add(harExactUtf8Bytes(raw),field,'字符串');}catch{}for(const format of ['auto','base64','hex'])try{const decoded=decode(raw,format);add(decoded.bytes,field,decoded.format||format);}catch{}if(result.length>=16)break;}
    return result;
  }
  async function native(material,input,check){check();const trace=typeof cryptoLearningContext==='function'?cryptoLearningContext(['har']):null,payload={command:'pkcs7Verify',parameterSet:'inspect',signature:cryptoEngineBase64(material.bytes)};if(input){payload.detached=true;payload.input=cryptoEngineBase64(input.bytes);}const data=await nativeCryptoEngineRequest(payload,60000,trace);check();try{cryptoLearningNative(trace,payload,data);}catch{}if(data?.parsed!==true||!Array.isArray(data.signerDetails)||typeof data.verified!=='boolean')throw Error('P7原生引擎未返回完整解析与逐签名者结论。');return data;}
  async function verifyCms(source,flow,context,check){
    const material=classify(source);let data=await native(material,null,check),attempts=1,selected=null,candidates=[];
    if(!material.inspection.contentPresent&&material.inspection.signers){candidates=originals(flow,source,context);for(const candidate of candidates){check();const actual=await native(material,candidate,check);attempts++;if(actual.verified){data=actual;selected=candidate;break;}if(data.contentSource==='missing')data=actual;}}
    const checked=data.signerDetails.some(s=>['valid','invalid'].includes(s.mathematicalSignature?.status)||['valid','invalid'].includes(s.digest?.status));
    return{ok:data.verified===true&&data.signers>0,attempted:checked,algorithm:[...new Set(data.signerDetails.map(s=>s.signatureAlgorithm?.name||s.signatureAlgorithm?.oid).filter(Boolean))].join(' / ')||'PKCS#7/CMS',status:data.verified?'此P7签名容器验签通过':cmsInvalid(data)?'P7签名或摘要未通过':data.contentSource==='missing'?'P7缺少分离原文，整体核验未完成':'P7未完成密码学验签',outcome:data.verified?'verified':cmsInvalid(data)?'unmatched':'unchecked',attempts,signatureValue:source.rawValue,signatureLocation:harEvidenceLocation(source),signatureMeta:harEvidenceLocationText(source),signatureCount:1,cmsInspection:data,cmsAliases:source.cmsAliases||[location(source)],cmsOriginalSource:selected?{...selected.location,format:selected.format}:null,cmsCandidateCount:candidates.length,cmsUi:{},reason:data.verified?'本容器逐签名者密码学核验通过；证书链、信任及业务登录结论另列。':data.detail||(!material.inspection.contentPresent&&!candidates.length?'分离P7签名缺少明确原文；未猜测原文。':'P7摘要、数学签名或材料未完成核验，详见分项。')};
  }
  harVerifySignatureMaterialsScoped=async function(flow,context=null,hooks={}){
    const check=guard(),sources=harSignatureValueSources(flow),cms=sources.filter(s=>classify(s)),bare=sources.filter(s=>!classify(s));
    check();if(!cms.length)return oldVerify.call(this,flow,context,hooks);
    const results=[];
    for(const [index,source]of cms.entries()){
      check();await hooks.checkpoint?.('P7/CMS原生验签',{signatureCount:sources.length,attempts:index,limit:12});
      if(index>=12){const material=classify(source);results.push({ok:false,attempted:false,status:'P7未执行验签',outcome:'unchecked',algorithm:'PKCS#7/CMS',signatureValue:source.rawValue,signatureLocation:harEvidenceLocation(source),cmsInspection:material.inspection,cmsAliases:source.cmsAliases,reason:'达到每组12个P7容器的原生自动核验预算，原材料保留。'});continue;}
      results.push(await verifyCms(source,flow,context,check));
    }
    if(bare.length){const keep=f=>!falseSignature(f)&&!classify(f);const bareFlow={...flow,keyData:(flow.keyData||[]).filter(f=>f.type!=='Signature'||keep(f)),signatureSourceFields:(flow.signatureSourceFields||flow.fields||[]).filter(keep)};results.push(...await oldVerify.call(this,bareFlow,context,hooks));}
    check();for(const result of results)result.signatureCount=sources.length;return results;
  };
  function cmsItems(flow){return(flow.signatureVerifications||[]).map((value,index)=>({value,index})).filter(v=>v.value.cmsInspection);}
  function token(flow,index){return `${flow.id||flow.groupKey||flow.sequence}:${index}`;}
  const aliasItems=value=>value.cmsAliases||value.signatureAliases||[];
  const aliasStateKey=value=>value.cmsInspection?'cmsAliasesUi':'signatureAliasesUi';
  function aliasHtml(value,key){return `<details data-har-cms-aliases="${esc(key)}"${value[aliasStateKey(value)]?.open?' open':''}><summary>${value.cmsInspection?'原始P7材料':'请求 #'+(value.signatureLocation?.originalIndex||value.signatureLocation?.entryIndex||'-')+' · 原始签名材料'}与来源（${aliasItems(value).length||1} 个表示）</summary><div data-har-cms-alias-body></div></details>`;}
  function blocks(analysis){
    const items=(analysis?.filteredRows||[]).flatMap(row=>cmsItems(row.harFlow).map(item=>({...item,flow:row.harFlow})));if(!items.length)return'';
    const form=formStateFor('har'),pages=Math.ceil(items.length/PAGE),current=Math.max(0,Math.min(Number(form.cmsPage)||0,pages-1));form.cmsPage=current;
    const html=items.slice(current*PAGE,(current+1)*PAGE).map(item=>{const key=token(item.flow,item.index);display.set(key,item.value);const source=`请求 #${item.value.signatureLocation?.originalIndex||item.value.signatureLocation?.entryIndex||'-'} · ${item.value.cmsAliases?.length||1} 个原始表示`;return`<div data-har-cms-result="${esc(key)}">${U.render(U.normalize(item.value.cmsInspection,{action:'verify',source}),{state:item.value.cmsUi})}</div>${aliasHtml(item.value,key)}`;}).join('');
    return`<section aria-label="P7签名容器核验">${html}${pages>1?`<div class="cms-pagination"><span>第 ${current+1}/${pages} 页 · 共 ${items.length} 个P7容器</span><button type="button" class="small-button" data-har-cms-page="${current-1}"${current?'':' disabled'}>上一页</button><button type="button" class="small-button" data-har-cms-page="${current+1}"${current<pages-1?'':' disabled'}>下一页</button></div>`:''}</section>`;
  }
  const verifiedRenderer=renderHarVerifiedSignatureResults;
  renderHarVerifiedSignatureResults=function(analysis){display.clear();const bare={...analysis,filteredRows:(analysis?.filteredRows||[]).map(row=>({...row,harFlow:{...row.harFlow,signatureVerifications:(row.harFlow?.signatureVerifications||[]).filter(v=>!v.cmsInspection)}}))};const rendered=blocks(analysis)+verifiedRenderer.call(this,bare),sources=bare.filteredRows.flatMap(row=>(row.harFlow.signatureVerifications||[]).flatMap((value,index)=>{if((value.signatureAliases?.length||0)<2)return[];const key=token(row.harFlow,'bare:'+index);display.set(key,value);return[aliasHtml(value,key)];}));return rendered+sources.join('');};
  const verificationRenderer=renderHarSignatureVerification;
  renderHarSignatureVerification=function(flow){const items=cmsItems(flow),bare=(flow.signatureVerifications||[]).filter(v=>!v.cmsInspection);return(items.length?`<p>${esc(harSignatureVerificationSummary(flow.signatureVerifications).status)}</p><p class="field-help">签名者、算法、证书、原文及签名值见本页P7结果表。</p>`:'')+(bare.length?verificationRenderer.call(this,{...flow,signatureVerifications:bare}):items.length?'':verificationRenderer.call(this,flow));};
  const previousResultRenderer=renderHarProtocolResults;
  renderHarProtocolResults=function(id){
    const analysis=state.protocolAnalyses[id];if(id!=='har'||!analysis)return previousResultRenderer.apply(this,arguments);
    const rows=analysis.filteredRows||[],groups=rows.flatMap(row=>harDisplayVerificationGroups(row.harFlow).map(group=>({...group.verification,signatureCount:1}))),summary=harSignatureVerificationSummary(groups);
    return`<section class="protocol-results har-results"><div class="tls-session-heading har-session-heading"><span>已读取 ${Number(analysis.entryCount||0).toLocaleString()} 个请求 · 当前 ${rows.length} 个材料关联组</span><strong>${esc(formatDateTimeForDisplay(analysis.parseTime)||'-')}</strong></div>
      <p class="field-help">关联组、分类仅是材料线索；签名通过不等于登录成功。</p>
      <div class="har-table-wrap"><table class="result-table protocol-table har-flow-table"><thead><tr><th></th><th>序号</th><th>请求序列</th><th>方法</th><th>Host</th><th>关键 URL</th><th>状态码</th><th>分类线索</th><th>关键标记</th></tr></thead><tbody>${renderHarProtocolRows(id)}</tbody></table>${renderProtocolPagination(id)}</div>
      <div class="har-signature-summary" role="status"><strong>签名材料 ${summary.total} 组</strong><span class="cms-tone-${summary.verified?'success':'neutral'}">通过 ${summary.verified}</span><span class="cms-tone-${summary.unmatched?'error':'neutral'}">未通过 ${summary.unmatched}</span><span class="cms-tone-${summary.unchecked?'warning':'neutral'}">未完成 ${summary.unchecked}</span></div>
      ${renderHarVerifiedSignatureResults(analysis)}${summary.total?'':'<p class="field-help">未提取到可核验的签名材料。展开对应请求可查看已识别原文、证书和其他字段。</p>'}</section>`;
  };
  function mount(){scheduled=false;if(!page()){display.clear();clearMaterialCache();return;}if(!document.querySelector('[data-har-cms-result],[data-har-cms-aliases]'))display.clear();for(const host of document.querySelectorAll('[data-har-cms-result]')){if(bound.has(host))continue;const value=display.get(host.dataset.harCmsResult);if(!value)continue;const model=U.normalize(value.cmsInspection,{action:'verify',source:`请求 #${value.signatureLocation?.originalIndex||value.signatureLocation?.entryIndex||'-'}`});const binding=U.mount(host,model,{state:value.cmsUi,onState:s=>{value.cmsUi=s;},onCopy:async text=>{if(!host.isConnected||display.get(host.dataset.harCmsResult)!==value)throw Error('原结果已关闭或替换。');await navigator.clipboard.writeText(text);}});bound.set(host,binding);}}
  const observer=new MutationObserver(()=>{if(!scheduled){scheduled=true;queueMicrotask(mount);}});observer.observe(document.getElementById('content'),{childList:true,subtree:true});
  document.addEventListener('input',event=>{const owner=event.target.closest?.('.tool-page[data-tool-id="har"]');if(owner&&!event.target.closest('[data-har-cms-result]'))revisions.set(owner,(revisions.get(owner)||0)+1);},true);
  document.addEventListener('change',event=>{const owner=event.target.closest?.('.tool-page[data-tool-id="har"]');if(owner&&!event.target.closest('[data-har-cms-result]'))revisions.set(owner,(revisions.get(owner)||0)+1);},true);
  function aliases(details,value){const body=details.querySelector('[data-har-cms-alias-body]'),items=aliasItems(value),stateKey=aliasStateKey(value),pages=Math.max(1,Math.ceil(items.length/50)),current=Math.max(0,Math.min(Number(value[stateKey]?.page)||0,pages-1));value[stateKey]={open:details.open,page:current};body.replaceChildren();for(const alias of items.slice(current*50,current*50+50)){const p=document.createElement('p');p.textContent=`${harEvidenceLocationText(alias)} · ${alias.rawValue.length} 字符 · ${alias.format||'原表示'}`;const b=document.createElement('button');b.type='button';b.className='small-button';b.textContent='复制此原始表示';b.onclick=async()=>{if(!details.isConnected||display.get(details.dataset.harCmsAliases)!==value)return;try{await navigator.clipboard.writeText(alias.rawValue);b.textContent='已复制此原始表示';}catch{b.textContent='复制未完成，请检查剪贴板权限';}};body.append(p,b);}if(pages>1){const p=document.createElement('p');p.textContent=`第 ${current+1}/${pages} 页，共 ${items.length} 个原始表示`;body.append(p);for(const [label,index]of[['上一页',current-1],['下一页',current+1]]){const b=document.createElement('button');b.type='button';b.className='small-button';b.textContent=label;b.disabled=index<0||index>=pages;b.onclick=()=>{value[stateKey].page=index;aliases(details,value);};body.append(b);}}}
  document.addEventListener('toggle',event=>{const details=event.target;if(!details.matches?.('[data-har-cms-aliases]'))return;const value=display.get(details.dataset.harCmsAliases);if(!value)return;const stateKey=aliasStateKey(value);value[stateKey]={...value[stateKey],open:details.open};if(details.open)aliases(details,value);},true);
  document.addEventListener('click',event=>{const button=event.target.closest?.('[data-har-cms-page]');if(button?.isConnected&&wp.currentPageId()==='har'){formStateFor('har').cmsPage=Math.max(0,Number(button.dataset.harCmsPage)||0);updateProtocolAnalysisView('har');}});
  globalThis.WorkspaceHarCmsCompatibility=Object.freeze({classify,sources:flow=>harSignatureValueSources(flow),cacheInfo:()=>({entries:materialCache.size,estimatedBytes:cacheBytes,budgetBytes:MAX_CACHE,displayedResults:display.size})});
})();
