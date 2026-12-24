/* An ordinary second-level workspace page. Original app owns navigation and tabs. */
(() => {
  'use strict';
  const ID='code-analysis',Core=window.WorkspaceCodeAnalysis;
  if(!Core||window.WorkspaceCodeAnalysisUi||typeof renderContent!=='function')return;
  let view=null,worker=null,workerUrl=null,timer=null,revision=0,importRevision=0,last=null,ocrJob=null,imageUrls=[],imageFiles=[],pendingImages=[],reviewLines=[],pendingSession=null;
  const q=s=>view?.querySelector(s),status=(s,tone='info')=>{if(view){const e=q('[data-ca-status]');e.textContent=s;e.dataset.statusTone=tone;}};
  const active=()=>typeof state!=='undefined'&&state.activePage===ID;
  function cancel(message,tone='cancelled'){revision++;clearTimeout(timer);timer=null;worker?.terminate();worker=null;if(workerUrl)URL.revokeObjectURL(workerUrl);workerUrl=null;if(view){q('[data-ca-run]').disabled=false;q('[data-ca-cancel]').disabled=true;if(message){status(message,tone);if(!last)q('[data-ca-summary]').textContent='尚未分析';}}}
  function stopOcr(){ocrJob?.cancel();ocrJob=null;if(view){q('[data-ca-ocr-progress]').hidden=true;q('[data-ca-run]').disabled=false;q('[data-ca-cancel]').disabled=true;}}
  function clearImages(){for(const url of imageUrls)URL.revokeObjectURL(url);imageUrls=[];imageFiles=[];pendingImages=[];reviewLines=[];if(view){q('[data-ca-images]').replaceChildren();q('[data-ca-ocr-review]').replaceChildren();q('[data-ca-image-source]').hidden=true;q('[data-ca-ocr-note]').hidden=true;q('[data-ca-image]').value='';}}
  function invalidate(message,tone='info'){stopOcr();cancel();last=null;if(!view)return;q('[data-ca-results]').replaceChildren();q('[data-ca-details]').replaceChildren();q('[data-ca-summary]').textContent=message||'尚未分析';for(const el of view.querySelectorAll('[data-ca-export],[data-ca-json],[data-ca-copy]'))el.disabled=true;status(message||'输入已改变，请重新分析。',tone);}
  function dispose(){importRevision++;stopOcr();cancel();clearImages();last=null;view?.remove();view=null;}
  const element=(tag,value,cls='')=>{const e=document.createElement(tag);e.textContent=value;if(cls)e.className=cls;return e;};
  function locate(line){const e=q('[data-ca-code]'),rows=e.value.split('\n'),start=rows.slice(0,line-1).reduce((n,s)=>n+s.length+1,0);e.focus();e.setSelectionRange(start,start+(rows[line-1]?.length||0));e.scrollTop=Math.max(0,(line-4)*parseFloat(getComputedStyle(e).lineHeight));q('[data-ca-lines]').scrollTop=e.scrollTop;}
  function lineButton(line){const b=element('button','第'+line+'行','small-button');b.type='button';b.onclick=()=>locate(line);return b;}
  function updateLines(){const s=q('[data-ca-code]').value,n=s.split('\n').length;q('[data-ca-lines]').textContent=Array.from({length:n},(_,i)=>i+1).join('\n');q('[data-ca-count]').textContent=n.toLocaleString()+'行 · '+new TextEncoder().encode(s).length.toLocaleString()+'字节';}
  function details(title,content){const d=document.createElement('details');d.append(element('summary',title),typeof content==='string'?element('p',content):content);return d;}
  function recognitionResult(result,files){
    if(!result || typeof result.text!=='string' || !Array.isArray(result.images) || result.images.length!==files.length)throw Error('图片识别结果与本次图片数量不一致。');
    for(const image of result.images){
      if(!image || typeof image.name!=='string' || typeof image.text!=='string' || !image.text.trim() || !Array.isArray(image.reviewLines))throw Error('图片识别结果字段不完整。');
      const count=image.text.split('\n').length;
      if(image.reviewLines.some(n=>!Number.isSafeInteger(n)||n<1||n>count))throw Error('图片校对行号超出对应识别文本。');
    }
    if(result.text!==result.images.map(image=>image.text).join('\n\n'))throw Error('图片识别的汇总文本与逐图内容不一致。');
    return result;
  }
  function analysisResult(message,source){
    const r=message?.report,summary=r?.summary;
    const arrays=['findings','calculations','lifecycle','pending'];
    if(message?.ok!==true || !r || r.source!==source || typeof r.version!=='string' || typeof r.conclusion!=='string' || !summary || ['confirmed','conditional','review','calculations'].some(k=>!Number.isSafeInteger(summary[k])||summary[k]<0) || arrays.some(k=>!Array.isArray(r[k])) || !r.sources || typeof r.sources!=='object' || !r.coverage || ['functions','diagnostics','unsupported'].some(k=>!Array.isArray(r.coverage[k])))throw Error('分析线程返回内容与本次代码或报告结构不一致，未采用结果。');
    Core.validateCryptoAssets?.(r.cryptoAssets,r.source.split(/\r?\n/).length);
    return r;
  }
  async function importImages(files){
    if(!files.length)return;const stamp=++importRevision,owner=view,editor=q('[data-ca-code]'),before=editor.value;
    pendingImages=[...files];invalidate('正在本地识别代码图片…','running');const valid=()=>stamp===importRevision&&view===owner&&owner.isConnected&&active()&&editor.value===before;
    if(!window.WorkspaceCodeOcr){status('图片识别组件未加载，请刷新页面后重试。','error');return;}
    q('[data-ca-run]').disabled=true;q('[data-ca-cancel]').disabled=false;q('[data-ca-ocr-progress]').hidden=false;
    let index=1;
    let job=null;
    try{
    job=window.WorkspaceCodeOcr.start(files,{onProgress:p=>{
      if(!valid())return;if(p.index)index=p.index;const percent=Math.round((p.progress||0)*100);
      const labels={'loading tesseract core':'加载本地识别引擎','loading language traineddata':'加载本地中英文识别数据','initializing tesseract':'初始化图片识别','initializing api':'初始化图片识别','recognizing text':'识别代码'};
      q('[data-ca-ocr-progress]').value=percent;status(`${labels[p.stage]||'准备代码图片'} · ${index}/${files.length} · ${percent}%`,'running');
    }});ocrJob=job;
      const response=await job.promise;if(!valid())return;const result=recognitionResult(response,files),code=window.WorkspaceCodeOcr.appendCode(before,result.text);
      // Validate the whole batch before changing any editor text or image metadata.
      editor.value=code;updateLines();q('[data-ca-summary]').textContent='尚未分析 · 图片代码已就绪';q('[data-ca-ocr-note]').hidden=false;q('[data-ca-image-source]').hidden=false;
      imageFiles.push(...files);pendingImages=[];for(const [i,file]of files.entries()){const url=URL.createObjectURL(file);imageUrls.push(url);const figure=document.createElement('figure'),img=document.createElement('img');img.src=url;img.alt='代码原图 '+imageUrls.length;figure.append(img,element('figcaption',result.images[i].name));q('[data-ca-images]').append(figure);}
      q('[data-ca-image-source] summary').textContent='识别原图（'+imageUrls.length+'张，点击对照）';
      let lineOffset=before?before.split('\n').length+(before.endsWith('\n')?0:1):0;const review=[];
      for(const item of result.images){for(const line of item.reviewLines)review.push(lineOffset+line);lineOffset+=item.text.split('\n').length+1;}
      reviewLines=[...review];const reviewHost=q('[data-ca-ocr-review]');reviewHost.replaceChildren();if(review.length){reviewHost.append(element('span','优先校对：'));for(const line of review.slice(0,8))reviewHost.append(lineButton(line));if(review.length>8)reviewHost.append(element('span','等'+review.length+'行'));}
      status(`已${before?'追加':'识别'}${files.length}张图片的代码${before?'，原代码已保留':''}。可校对后点击“开始分析”。`);
    }catch(e){if(valid()&&e.name!=='AbortError'){q('[data-ca-summary]').textContent='尚未分析';status((e.message||String(e))+' 原代码已保留。','error');}}
    finally{if(ocrJob===job){ocrJob=null;if(view===owner){q('[data-ca-ocr-progress]').hidden=true;q('[data-ca-run]').disabled=false;q('[data-ca-cancel]').disabled=true;}}}
  }
  const confidence={confirmed:'已确认代码事实',conditional:'条件检查',review:'需核验上下文'};
  const display=v=>typeof v==='object'?JSON.stringify(v,null,2):String(v);
  function render(r){q('[data-ca-summary]').textContent=`${r.summary.confirmed}项事实 · ${r.summary.conditional}项条件检查 · ${r.summary.review}项待核验 · ${r.summary.calculations}项计算 · ${r.pending.length}项未确定`;
    // Repetitive unchecked-return findings stay in exports, but occupy one card per function.
    const returnGroups=new Map(),visible=[];
    for(const f of r.findings){if(f.id!=='API.RETURN.IGNORED'){visible.push(f);continue;}const fn=r.coverage.functions.filter(x=>f.line>=x.from&&f.line<=x.to).sort((a,b)=>b.from-a.from)[0],key=fn?.from??0;const old=returnGroups.get(key);if(old){old.relatedLines.push(f.line);old.count++;}else{const item={...f,relatedLines:[...f.relatedLines],count:1};returnGroups.set(key,item);visible.push(item);}}
    for(const item of returnGroups.values())if(item.count>1)item.title+='（'+item.count+'处）';
    const groups=new Map(),items=[...visible.map(f=>({...f,type:'finding'})),...r.calculations.map(c=>({...c,type:'calculation'}))].sort((a,b)=>a.line-b.line);
    for(const item of items){const fn=r.coverage.functions.filter(f=>item.line>=f.from&&item.line<=f.to).sort((a,b)=>b.from-a.from)[0],key=fn?fn.name+' · 第'+fn.from+'行':'顶层/局部片段';if(!groups.has(key))groups.set(key,[]);groups.get(key).push(item);}
    const host=q('[data-ca-results]');host.replaceChildren();if(!items.length)host.append(element('p',r.conclusion));
    for(const [name,entries]of groups){const section=document.createElement('section');section.className='ca-function';section.append(element('h3',name));
      for(const item of entries){const card=document.createElement('article');card.className=item.type==='finding'?'ca-finding':'ca-calculation';card.dataset.confidence=item.confidence||'calculation';const heading=document.createElement('div');heading.className='ca-card-heading';heading.append(element('strong',item.title),lineButton(item.line));card.append(heading);
        if(item.type==='finding'){card.append(element('span',confidence[item.confidence],'ca-tag'),element('pre',item.evidence,'ca-evidence'),element('p',item.detail));if(item.relatedLines.length){const links=element('div','关联位置：','ca-related');for(const n of item.relatedLines)links.append(lineButton(n));card.append(links);}const basis=['risk','assessment','assessmentFaq'].includes(item.basis)?null:r.sources[item.basis];card.append(details('建议、规则与依据',`${item.fix}\n${(item.dimensions||[]).join(' / ')}\n规则 ${item.id}\n${basis?.title||''}\n${basis?.note||''}\n${item.assessment||''}`));}
        else card.append(element('span',item.kind==='pending-computation'?'未计算':'计算 / 推导','ca-tag'),element('pre',display(item.value)),element('p',item.detail));section.append(card);
      }host.append(section);
    }
    const life=document.createElement('div');life.className='ca-lifecycle';for(const s of r.lifecycle){const row=document.createElement('article');row.append(element('h4',s.stage+' · '+(s.status==='observed'?'有代码证据':'未取得证据')),element('p',s.requirement),element('p',s.conclusion,'ca-muted'));for(const e of s.evidence){const p=element('p',e.material+'：'+e.detail);p.prepend(lineButton(e.line));row.append(p);}life.append(row);}
    const more=q('[data-ca-details]');more.replaceChildren();
    if(r.families){const familyHost=document.createElement('div');for(const f of r.families)familyHost.append(element('p',`${f.title}：${f.findings}条发现\n${f.scope}`));familyHost.append(element('p','按问题类别检查，不按题号套答案；零条发现不表示该类别安全或符合。'));more.append(details('问题分类与检查范围',familyHost));}
    more.append(details('密钥生命周期检查',life));
    const coverage=document.createElement('div');coverage.append(element('p',r.coverage.method),element('p',`发现${r.coverage.functions.length}个函数区域、${r.coverage.calls}次调用；${r.coverage.recognizedCalls}次匹配基础接口契约。这不是完整覆盖率。`));
    for(const d of r.coverage.diagnostics)coverage.append(element('p','第'+d.line+'行：'+d.message));for(const p of r.pending){const row=element('p',p.reason);row.prepend(lineButton(p.line));coverage.append(row);}coverage.append(element('p','未覆盖：'+r.coverage.unsupported.join('；')));if(r.coverage.limitsReached)coverage.append(element('p','结果达到预算，需拆分输入；不能视为完整分析。'));more.append(details('解析范围、缺少条件与能力边界',coverage));
    for(const el of view.querySelectorAll('[data-ca-export],[data-ca-json],[data-ca-copy]'))el.disabled=false;
  }
  function markdown(r){const code=s=>String(s).split('\n').map(l=>'    '+l).join('\n');let out=`# 代码分析\n\n规则版本：${r.version}\n\n${r.conclusion}\n\n${r.input?.kind==='image-ocr'?'输入包含图片识别代码；分析仅针对下附编辑区文字，不证明图片转写完全正确。\n\n':''}## 问题与计算\n`;
    const items=[...r.findings.map(x=>({...x,type:'finding'})),...r.calculations.map(x=>({...x,type:'calculation'}))].sort((a,b)=>a.line-b.line);for(const i of items){out+=`\n### 第${i.line}行：${i.title}\n\n`;if(i.type==='finding')out+=`${confidence[i.confidence]}\n\n${code(i.evidence)}\n\n${i.detail}\n\n${i.fix}\n\n规则：${i.id}；依据：${r.sources[i.basis]?.title}\n`;else out+=`${code(display(i.value))}\n\n${i.detail}\n`;}
    out+='\n## 密钥生命周期\n';for(const s of r.lifecycle)out+=`\n### ${s.stage}\n\n${s.requirement}\n\n${s.conclusion}\n${s.evidence.map(e=>'第'+e.line+'行 '+e.material+'：'+e.detail).join('\n')}\n`;
    out+='\n## 范围与缺项\n\n'+r.coverage.method+'\n\n'+r.coverage.unsupported.join('；')+'\n\n'+r.pending.map(x=>'第'+x.line+'行：'+x.reason).join('\n')+'\n\n## 本次代码快照\n\n'+code(r.source)+'\n';return out;
  }
  function mount(host){if(view){if(!host.contains(view))host.replaceChildren(view);return;}view=document.createElement('section');view.className='tool-page ca-page';view.dataset.toolId=ID;view.setAttribute('aria-label','代码分析');
    view.innerHTML=`<header class="ca-header"><div><h1>代码分析</h1><p>输入代码或粘贴代码图片，检查密码使用与接口流程，计算可确定的结果。</p></div><span class="ca-offline">本地 · 不上传</span></header>
      <div class="ca-toolbar"><label class="small-button ca-upload">导入代码<input type="file" data-ca-file accept=".c,.h,.cpp,.hpp,.py,.java,.go,.js,.ts,.cs,.txt" aria-label="导入代码文件"></label><label class="small-button ca-upload">上传图片<input type="file" data-ca-image accept="image/png,image/jpeg,image/webp,image/bmp,.bmp" multiple aria-label="上传代码图片"></label><button type="button" class="small-button" data-ca-paste-image>粘贴图片</button><span data-ca-count></span><button type="button" class="small-button" data-ca-copy disabled>复制解题说明</button><button type="button" class="small-button" data-ca-export disabled>导出说明</button><button type="button" class="small-button" data-ca-json disabled>导出数据</button></div>
      <div class="ca-operation-controls"><p role="status" aria-live="polite" class="ca-status" data-op-message data-status-tone="idle" data-ca-status>等待输入。不需要先选择算法或题型，不执行所粘贴的程序。</p><div class="ca-main-actions"><button type="button" class="primary-button" data-ca-run>开始分析</button><button type="button" class="small-button" data-ca-cancel disabled>停止</button><button type="button" class="small-button" data-ca-clear>清空</button></div></div>
      <progress data-ca-ocr-progress max="100" value="0" aria-label="图片识别进度" hidden></progress>
      <details class="ca-image-source" data-ca-image-source hidden><summary>识别原图</summary><div data-ca-images></div></details>
      <div class="ca-columns"><section class="ca-editor-panel"><label for="ca-source">代码片段</label><p class="ca-muted ca-ocr-note" data-ca-ocr-note hidden>代码由图片识别，可直接修改。请对照原图校对 0/O、1/l、引号、运算符和缩进；分析以编辑区文字为准。</p><div class="ca-editor"><pre data-ca-lines aria-hidden="true">1</pre><textarea id="ca-source" data-ca-code spellcheck="false" maxlength="131072" placeholder="粘贴代码、按 Ctrl+V 粘贴代码图片，或导入文件。\n相关宏、辅助函数和测试数据可以一起输入。\n\n程序会把问题、公式推导和可计算结果关联到原代码位置。"></textarea></div><p class="ca-muted">明确的uint32/unsigned int采用32位无符号参考模型；未知平台、循环和外部函数保留条件，不生成伪精确结果。</p></section><section class="ca-results" aria-label="统一分析结果"><h3 data-ca-summary>尚未分析</h3><div data-ca-results></div><div data-ca-details></div></section></div>`;
    // Match the workspace reading order: input, status, actions, then results.
    const controls=q('.ca-operation-controls'),columns=q('.ca-columns'),results=q('.ca-results');
    columns.after(controls,results);
    const exports=document.createElement('div');exports.className='ca-export-actions';
    exports.append(q('[data-ca-copy]'),q('[data-ca-export]'),q('[data-ca-json]'));
    q('[data-ca-summary]').after(exports);
    const reviewHost=document.createElement('div');reviewHost.dataset.caOcrReview='';reviewHost.className='ca-related ca-ocr-review';q('[data-ca-ocr-note]').after(reviewHost);
    host.replaceChildren(view);updateLines();const editor=q('[data-ca-code]');editor.addEventListener('input',()=>{importRevision++;invalidate('代码已改变，旧结果失效。');q('[data-ca-ocr-review]').replaceChildren();reviewLines=[];updateLines();});editor.addEventListener('scroll',()=>q('[data-ca-lines]').scrollTop=editor.scrollTop);
    q('[data-ca-clear]').onclick=()=>{importRevision++;editor.value='';q('[data-ca-file]').value='';clearImages();invalidate('已清空。');updateLines();};q('[data-ca-cancel]').onclick=()=>{importRevision++;stopOcr();cancel('已停止，未采用迟到结果。');};
    q('[data-ca-image]').onchange=e=>{const files=Array.from(e.target.files||[]);e.target.value='';void importImages(files);};
    view.addEventListener('paste',e=>{const files=window.WorkspaceCodeOcr?.clipboardImages(e.clipboardData)||[];if(files.length){e.preventDefault();e.stopPropagation();void importImages(files);}});
    q('[data-ca-paste-image]').onclick=async()=>{const stamp=importRevision,owner=view;try{if(!navigator.clipboard?.read)throw Error('请在代码编辑区按 Ctrl+V 粘贴截图，或使用上传图片。');const items=await navigator.clipboard.read(),files=[];for(const item of items){const type=item.types.find(t=>/^image\/(png|jpeg|webp|bmp)$/.test(t));if(type)files.push(new File([await item.getType(type)],'粘贴图片.'+(type==='image/jpeg'?'jpg':type.split('/')[1]),{type}));}if(stamp!==importRevision||view!==owner||!active())return;if(!files.length)throw Error('剪贴板中没有图片，请先复制截图。');void importImages(files);}catch(e){if(stamp===importRevision&&view===owner)status(e.name==='NotAllowedError'?'无法读取剪贴板，请在代码编辑区按 Ctrl+V 粘贴截图。':e.message,'error');}};
    q('[data-ca-file]').onchange=async e=>{const file=e.target.files?.[0];if(!file)return;const stamp=++importRevision,owner=view;invalidate('正在读取代码…','running');try{if(file.size>262144)throw Error('文件超过256KiB，请按函数拆分');const data=await file.arrayBuffer();if(stamp!==importRevision||view!==owner||!active())return;let actual;try{actual=Object.getOwnPropertyDescriptor(ArrayBuffer.prototype,'byteLength').get.call(data);}catch{throw Error('代码文件读取没有返回ArrayBuffer，原代码未替换');}if(actual!==file.size)throw Error('代码文件实际读取长度与所选文件不一致，原代码未替换');const source=new TextDecoder('utf-8',{fatal:true}).decode(data);if(source.length>131072||source.includes('\0'))throw Error('请输入预算以内的UTF-8代码文本');editor.value=source;clearImages();updateLines();status('已读取 '+file.name+'，点击开始分析。');}catch(e){if(stamp===importRevision&&view===owner)status(e.message,'error');}};
    q('[data-ca-run]').onclick=()=>{importRevision++;const source=editor.value;invalidate('正在本地解析与计算…','running');const stamp=revision,owner=view;try{if(!source.trim())throw Error('请先输入代码');workerUrl=URL.createObjectURL(new Blob([Core.workerSource()],{type:'text/javascript'}));worker=new Worker(workerUrl);q('[data-ca-run]').disabled=true;q('[data-ca-cancel]').disabled=false;
        const valid=()=>stamp===revision&&view===owner&&view.isConnected&&active()&&source===editor.value;
        timer=setTimeout(()=>{if(valid())cancel('超过30秒预算，已停止；请按函数拆分。','warning');},30000);
        worker.onerror=()=>{if(valid())cancel('分析线程异常，本次没有生成结论。','error');};
        worker.addEventListener('messageerror',()=>{if(valid())cancel('分析线程结果无法反序列化，本次没有生成结论。','error');},{once:true});
        worker.onmessage=e=>{
          if(!valid()||!e.data||e.data.id!==stamp)return;
          const result=e.data;cancel();
          if(result.ok===false){status(typeof result.error==='string'?result.error:'分析线程未完成，本次没有生成结论。','error');return;}
          try{
            const report=analysisResult(result,source);
            if(imageUrls.length)report.input={kind:'image-ocr',imageCount:imageUrls.length,note:'分析基于可编辑识别文本；不保证图片转写完全正确。'};
            render(report);last=report;status(report.conclusion,(report.pending.length||report.summary.conditional||report.summary.review)?'warning':'info');
          }catch(error){invalidate(error.message||'分析线程返回无效报告，未采用本次结果。','error');}
        };worker.postMessage({id:stamp,source,options:{cUnsignedIntBits:32}});
      }catch(e){cancel(e.message,'error');}};
    const current=()=>last&&last.source===editor.value;
    function save(json){if(!current()){invalidate('代码与报告不一致，请重新分析。');return;}const body=json?JSON.stringify(last,null,2):markdown(last),url=URL.createObjectURL(new Blob([body],{type:json?'application/json':'text/markdown;charset=utf-8'})),a=document.createElement('a');a.href=url;a.download=json?'代码分析.json':'代码分析.md';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),10000);}
    q('[data-ca-export]').onclick=()=>save(false);q('[data-ca-json]').onclick=()=>save(true);
    q('[data-ca-copy]').onclick=async()=>{if(!current())return;const captured=last,owner=view;const valid=()=>view===owner&&owner.isConnected&&active()&&current()&&last===captured;try{if(!navigator.clipboard?.writeText)throw Error('当前环境不提供剪贴板接口，请使用导出说明');await navigator.clipboard.writeText(markdown(captured));if(valid())status('已复制解题说明。');}catch(e){if(valid())status(e.message,'error');}};
  }
  function captureSession(){return structuredClone({version:1,forms:globalThis.WorkspaceSessionRegistry.forms.capture(view),last,imageFiles,pendingImages,reviewLines,status:q('[data-ca-status]').textContent,incomplete:!!(worker||ocrJob)});}
  function restoreSession(data){importRevision++;stopOcr();cancel();clearImages();globalThis.WorkspaceSessionRegistry.forms.restore(view,data.forms);last=structuredClone(data.last);imageFiles=[...data.imageFiles];pendingImages=[...data.pendingImages];reviewLines=[...data.reviewLines];for(const file of [...imageFiles,...pendingImages]){const url=URL.createObjectURL(file);imageUrls.push(url);const figure=document.createElement('figure'),img=document.createElement('img');img.src=url;img.alt='代码原图 '+imageUrls.length;figure.append(img,element('figcaption',file.name));q('[data-ca-images]').append(figure);}q('[data-ca-image-source]').hidden=!imageUrls.length;q('[data-ca-ocr-note]').hidden=!imageUrls.length;q('[data-ca-image-source] summary').textContent='识别原图（'+imageUrls.length+'张，点击对照）';for(const line of reviewLines.slice(0,8))q('[data-ca-ocr-review]').append(lineButton(line));updateLines();if(last)render(last);status(data.incomplete?'保存时任务未完成，原材料与已有记录已恢复。':data.status,'history');}
  globalThis.WorkspaceSessionRegistry?.register('code-analysis',{
    capture({pageIds}){return pageIds.includes(ID)?(view?captureSession():structuredClone(pendingSession)):null;},
    validate(data){if(data===null)return;if(!data||data.version!==1||typeof data.status!=='string'||!Array.isArray(data.imageFiles)||!Array.isArray(data.pendingImages)||!Array.isArray(data.reviewLines)||[...data.imageFiles,...data.pendingImages].some(f=>!(f instanceof File))||data.reviewLines.some(n=>!Number.isSafeInteger(n)||n<1))throw Error('代码分析存档无效。');globalThis.WorkspaceSessionRegistry.forms.validate(data.forms);if(data.last){const r=analysisResult({ok:true,report:data.last},data.last.source);if(typeof r.source!=='string'||r.findings.some(f=>!f||!Array.isArray(f.relatedLines)||f.dimensions!=null&&!Array.isArray(f.dimensions))||r.lifecycle.some(s=>!s||!Array.isArray(s.evidence)||s.evidence.some(e=>!e))||r.calculations.some(c=>!c)||r.pending.some(p=>!p)||r.coverage.functions.some(f=>!f)||r.coverage.diagnostics.some(d=>!d)||r.families!=null&&(!Array.isArray(r.families)||r.families.some(f=>!f)))throw Error('代码分析报告条目无效。');}},
    restore(data,{pageIds}){dispose();pendingSession=pageIds.includes(ID)&&data?structuredClone(data):null;}
  });
  function renderPage(id,host,tabs){const open=Array.isArray(tabs)&&tabs.some(t=>(typeof t==='string'?t:t?.id)===ID);if(id!==ID&&!open){dispose();return false;}if(id!==ID){importRevision++;const busy=worker||ocrJob;stopOcr();if(busy)cancel('已切换页签，任务停止；代码和已完成结果保留。');return false;}mount(host);if(pendingSession){const data=pendingSession;pendingSession=null;restoreSession(data);}return true;}
  const original=renderContent;renderContent=function(...args){if(renderPage(state.activePage,document.getElementById('content'),state.openTabs))return;return original.apply(this,args);};
  window.addEventListener('pagehide',()=>{importRevision++;stopOcr();cancel();});window.WorkspaceCodeAnalysisUi=Object.freeze({renderPage,dispose,markdown});if(active())renderContent();
})();
