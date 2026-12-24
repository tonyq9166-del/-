(() => {
  "use strict";
  const wp = window.WorkspaceProductivity, core = window.WorkspaceRandomFullCore, batch = window.WorkspaceRandomBatchCore;
  if (!wp || !core || !batch) return;
  const SINGLE='单样本检测', BATCH='连续等长分组';
  const LEGACY='原有统计诊断', GB2026='GB/T 32915—2026';
  let displayedAnalysis=null;
  const originalConfig=toolConfigFor;
  toolConfigFor=id=>{
    const config=originalConfig(id);
    if(id!=='random'||!config)return config;
    const page=document.querySelector('.tool-page[data-tool-id="random"]');
    const multipleSource=page?.querySelector('[data-field-id="randomStandardProfile"] select')?.value===GB2026&&page?.querySelector('[data-random-gb-files]')?.files.length>0;
    return {...config,fields:[...config.fields.map(f=>f.id==='input'&&multipleSource?{...f,required:false}:f.id==='sampleBits'?{...f,help:'单样本按所选长度分析；连续分组时表示每组比特数。批量不足整组会报错，不补零或缩短。'}:f),
      selectField('randomStandardProfile','检测配置',[LEGACY,GB2026],LEGACY,'新版配置自动选择规定方法；统计通过不等于随机源安全认证。'),
      specField('randomGBSampleBits','每组样本长度','', '使用附录A对应的完整参数，不截短或补零。',{control:'select',values:[['20,000 比特','20000'],['1,000,000 比特','1000000'],['100,000,000 比特','100000000']],active:'20000',required:false}),
      selectField('randomBatchMode','检测组织方式',[SINGLE,BATCH],SINGLE,'批量使用所选长度分组；新版完整样本集为1000组。'),
      specField('randomBatchCount','批量样本组数','55','2至1000组；总量最多64 Mi比特。至少55个适用样本才判定P值分布；切分不证明独立性。',{control:'input',defaultValue:'55',simple:true,required:false})]};
  };
  // The original random renderer consumes only its first two fields. Explicitly
  // add the two new fields inside that existing control panel, not a new page.
  const originalPage=renderRandomToolPage;
  renderRandomToolPage=(id,config)=>{
    const html=originalPage(id,config), extra=config.fields.filter(f=>['randomStandardProfile','randomGBSampleBits','randomBatchMode','randomBatchCount'].includes(f.id));
    if(!extra.length)return html;
    const marker='<section class="random-control-panel">';
    if(!html.includes(marker))throw Error('随机数控制区结构不匹配，未隐藏批量参数。');
    const multiple='<div class="field field-wide" data-field-id="randomGBFiles" hidden><label class="field-label" for="randomGBFilePicker">多个随机数文件（可选）</label><input id="randomGBFilePicker" type="file" multiple data-random-gb-files><p class="field-help" data-random-gb-files-note>留空时使用原输入；选择多个文件后按列表顺序连续读取，每个文件最多2 GiB。完整工作区仍受原保存容量限制。</p></div>';
    return html.replace(marker,marker+extra.map(f=>renderGenericField(f)).join('')+multiple);
  };
  const originalPanel=renderRandomAnalysisPanel;
  renderRandomAnalysisPanel=analysis=>{
    if(analysis?.schema==='oct.random-gb2026.v1'){
      const esc=wp.escapeHtml,p=analysis.plan;
      const summary=[['配置','GB/T 32915—2026'],['样本',`${p.sampleCount} × ${p.sampleBits} 比特`],['统计子项',String(analysis.rows.length)],['结论',analysis.complete?(analysis.overall?'样本集统计通过':'样本集统计未通过'):'未形成完整样本集结论']];
      return `<section class="random-result-panel"><div class="random-summary-grid">${summary.map(([k,v])=>`<div><span>${esc(k)}</span><strong>${esc(v)}</strong></div>`).join('')}</div>${randomReportMarkup(analysis)}</section>`;
    }
    if(analysis?.schema!=='oct.random-batch.v1')return originalPanel(analysis);
    const esc=wp.escapeHtml, p=analysis.plan;
    // No fake entropy=0: batch mode reads selected groups, not the full file.
    const summary=[['分组',`${p.sampleCount} × ${p.sampleBits} 比特`],['检测范围',`[0, ${p.selectedBits})`],['未参与',`${p.unusedBits} 比特`],['统计子项',String(analysis.channels.length)]];
    return `<section class="random-result-panel"><div class="random-result-heading"><h3>连续分组统计诊断</h3><span class="table-tag ${analysis.overall?'match':'mismatch'}">${analysis.overall?'选定统计项通过':'需复核'}</span></div><div class="random-summary-grid">${summary.map(([k,v])=>`<div><span>${esc(k)}</span><strong>${esc(v)}</strong></div>`).join('')}</div>${randomReportMarkup(analysis)}</section>`;
  };
  function report(analysis) {
    if(analysis.schema==='oct.random-gb2026.v1'){
      const p=analysis.plan;
      return ['GB/T 32915—2026 随机性检测',`来源：${analysis.source}；时间：${analysis.analyzedAt||'未记录'}`,
        `每组${p.sampleBits}比特，共${p.sampleCount}组；实际范围[0, ${p.selectedBits})；未参与${p.unusedBits}比特。`,
        `正式样本集要求1000组，每子项至少981组P≥0.01，Q值十区间均匀性PT≥0.0001。`,
        `结论：${analysis.complete?(analysis.overall?'样本集统计通过':'样本集统计未通过'):'未形成完整样本集结论'}；统计子项${analysis.rows.length}，通过${analysis.passCount}，未完成${analysis.incompleteCount}。`,
        ...analysis.rows.map(r=>`${r.name} ${JSON.stringify(r.parameters)}：${r.status}；有效${r.eligible}/${r.count}组，P通过${r.passed}组；Q均匀性PT=${r.uniformPValue??'未完成'}；十箱=${r.histogram.join('/')}`),
        ...(p.sampleCount===1?['本次单样本P/Q：',...analysis.samples[0].rows.map(r=>`${r.name} ${JSON.stringify(r.parameters)}：P=${r.pValue??'未完成'}，Q=${r.qValue??'未完成'}，V=${r.statistic??'未完成'}${r.message?'；'+r.message:''}`)]:[]),
        '逐组原精度P/Q、统计量和实际使用比特见JSON导出。',analysis.note].join('\n');
    }
    if(analysis.schema==='oct.random-batch.v1') {
      const p=analysis.plan;
      return ['随机数连续分组检测结果',`来源：${analysis.source}；时间：${analysis.analyzedAt||'未记录'}`,
        `参数档案：${analysis.profile.id}；统计诊断，不是新版国标或完整NIST合格结论。`,
        `原输入${p.sourceBits}比特；${p.sampleCount}组×${p.sampleBits}比特；本批范围[0, ${p.selectedBits})，MSB-first。`,
        `未参与${p.unusedBits}比特（含${p.unusedCompleteSamples}组完整未选样本、末尾${p.trailingBits}比特）。`,
        `所选方法：${analysis.rows.length}项；通过${analysis.passCount}项，样本不足${analysis.insufficientCount}项，未完成${analysis.incompleteCount}项。`,
        '每个子项单独统计；有效的失败P值仍计入分母，样本不足/未完成/资源截取单独列出。',
        ...analysis.channels.flatMap(c=>[
          `${c.methodId} / ${c.subtest}：有效${c.eligible}/${c.count}，通过${c.passed}，失败${c.failed}；比例=${c.proportion??'未判定'}，下限=${c.lowerBound??'未判定'}；P分布=${c.uniformPValue??'未判定'}（${c.uniformStatus}）`,
          `  十区间计数：${c.histogram.join(' / ')}；排除${c.excluded.length}组；参数=${JSON.stringify(c.parameters)}`]),
        '逐组未舍入P值、比特区间和排除原因见JSON导出。',analysis.note].join('\n');
    }
    const stats = analysis.screening;
    return [
      "随机数检测结果", `来源：${analysis.source}`, `时间：${analysis.analyzedAt || "未记录"}`,
      `原始输入：${analysis.byteLength}字节 / ${analysis.bitLength}比特`,
      `所选方法：${analysis.rows.length}项；提供给各项的样本：${analysis.usedBitLength}比特；显著性水平：0.01`,
      `通过${analysis.passCount}项；样本不足${analysis.insufficientCount}项；未完成${analysis.incompleteCount}项；资源截取${analysis.partialMethodCount||0}项。`,
      ...(analysis.sampleShortfall ? [`要求${analysis.configuredBitLength}比特但输入不足；实际范围已列出，不作为满足所选长度的结论。`] : []),
      ...(analysis.resourceNote ? [analysis.resourceNote] : []),
      ...analysis.rows.map(row => `[${row.code}] ${row.name}：${row.status}；${row.statistic}；P=${row.pValue == null ? "未判定" : row.pValue}；实际使用${row.sampling?.usedBits??'未记录'}比特；${row.message}`),
      ...(stats ? ["", "完整输入补充快速统计（独立5项，仅辅助；不替代上方所选完整检测）：", `样本：${stats.sample.bytes}字节；熵：${stats.diagnostics.entropyBitsPerByte.toFixed(6)} bit/byte；0/1：${stats.sample.zeros}/${stats.sample.ones}`,
        ...stats.tests.map(test => `${test.name}：${({ pass: "未见偏差", fail: "统计异常", warning: "未完成", insufficient: "样本不足" })[test.status]}；P=${test.pValue == null ? "未判定" : test.pValue}；${test.details || ""}`), stats.note] : []),
      "", analysis.note,
    ].join("\n");
  }

  async function compute(ctx) {
    if (ctx.action === "generate") return ctx.computeOriginal();
    const page = document.querySelector('.tool-page[data-tool-id="random"]');
    const methods = [...page.querySelectorAll("[data-random-method]:checked")].map(input => input.dataset.randomMethod);
    const option=id=>typeof activeOption==='function'?activeOption(id):page.querySelector(`[data-field-id="${id}"] select`)?.value;
    const sampleBits = option('sampleBits') || 'all', mode=option('randomBatchMode')||SINGLE, profile=option('randomStandardProfile')||LEGACY;
    if(![LEGACY,GB2026].includes(profile))throw Error('检测配置无效。');
    if(![SINGLE,BATCH].includes(mode))throw Error('检测组织方式无效。');
    if(profile===LEGACY)core.selectedMethods(methods);
    const signal = wp.operationSignal(ctx.task);
    if (signal.aborted) throw new DOMException("随机数检测已取消。", "AbortError");
    const selectedFiles=profile===GB2026?[...(page.querySelector('[data-random-gb-files]')?.files||[])]:[];
    const source = selectedFiles.length?{files:selectedFiles}:ctx.source || await wp.readInputSource(ctx.pageId, "input");
    if (signal.aborted) throw new DOMException("随机数检测已取消。", "AbortError");
    let payload, transfer = [], task;
    if(source.files){payload={files:source.files};task='analyzeGB2026';}
    else if (source.file) { payload = { file: source.file }; task = "analyzeFile"; }
    else {
      const bytes = window.WorkspaceRandomCore.toBytes(source.bytes);
      if (!bytes.length) throw new Error("请输入或上传待检测随机数数据。");
      const buffer = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
      payload = { buffer, name: source.name }; transfer = [buffer]; task = "analyzeBytes";
    }
    if(profile===GB2026){
      const gb=window.WorkspaceRandomGB2026Core;if(!gb)throw Error('新版随机性检测模块未加载。');
      const n=Number(option('randomGBSampleBits')||'20000'),count=mode===BATCH?Number(page.querySelector('[data-field-id="randomBatchCount"] input')?.value):1;
      gb.plan(source.files?source.files.map(f=>f.size):[source.file?.size??payload.buffer.byteLength],n,count);
      const analysis=await wp.runHeavyWorkerTask('random-full-worker.js','analyzeGB2026',{...payload,sampleBits:n,sampleCount:count},{transfer,signal,timeoutMs:72*60*60*1000,onProgress(value,detail){wp.reportTaskProgress(ctx.task,value,detail?.message||'正在逐组检测…');}});
      if(signal.aborted)throw new DOMException('随机数检测已取消。','AbortError');
      return {randomAnalysis:analysis,statusType:analysis.overall?'success':'warn',statusMessage:analysis.complete?(analysis.overall?'样本集统计通过。':'样本集统计未通过，请查看各项结果。'):analysis.plan.sampleCount<1000?`${analysis.plan.sampleCount}组计算完成；完整样本集需要1000组。`:'检测存在未完成项目，请查看各项原因。'};
    }
    if(mode===BATCH) {
      const control=page.querySelector('[data-field-id="randomBatchCount"] input');
      try {
        const p=batch.plan(source.file?.size??payload.buffer.byteLength,sampleBits,control?.value);
        payload.sampleCount=p.sampleCount; control?.removeAttribute('aria-invalid');
      } catch(error) { control?.setAttribute('aria-invalid','true');throw error; }
      task=source.file?'analyzeBatchFile':'analyzeBatchBytes';
    }
    const analysis = await wp.runHeavyWorkerTask("random-full-worker.js", task, { ...payload, methods, sampleBits }, {
      transfer, signal, timeoutMs: source.file || mode===BATCH ? 1800000 : 120000,
      onProgress(value, detail) { wp.reportTaskProgress(ctx.task, value, detail?.message || "正在后台检测随机数…"); },
    });
    if (signal.aborted) throw new DOMException("随机数检测已取消。", "AbortError");
    return { randomAnalysis: analysis, statusType: analysis.overall ? "success" : "warn",
      statusMessage: `随机数${mode===BATCH?'批量':''}检测完成：所选${analysis.rows.length}项，通过${analysis.passCount}项，样本不足${analysis.insufficientCount}项，未完成${analysis.incompleteCount}项。${analysis.resourceLimited ? "超过完整检测样本上限，请调整原检测长度；补充快速统计不替代完整检测。" : analysis.partialMethodCount ? '部分方法仅覆盖样本前缀，不能作为所选样本完整通过。' : ''}` };
  }

  function randomReportMarkup(analysis) {
    if (!analysis) return "";
    displayedAnalysis=analysis;
    const esc = wp.escapeHtml;
    const note = analysis.resourceNote || analysis.note;
    return `<p data-random-integrated-result="true" class="field-help">${esc(note)}</p><div class="field field-wide field-output" data-field-id="randomReport" data-random-integrated-result="true"><div class="field-label">检测与统计报告</div><textarea readonly rows="16" aria-label="随机数检测完整文本报告" spellcheck="false">${esc(report(analysis))}</textarea></div><button type="button" data-random-export-json data-random-integrated-result="true">导出逐样本JSON（原精度）</button>`;
  }
  function afterRender(page, result) {
    const analysis = result?.randomAnalysis;
    const panel = page?.querySelector(".random-result-panel");
    if (!panel || !analysis) return;
    displayedAnalysis=analysis;
    if (!panel.querySelector('[data-field-id="randomReport"]')) panel.insertAdjacentHTML("beforeend", randomReportMarkup(analysis));
    if (typeof setFieldValue === "function") setFieldValue("randomReport", report(analysis));
    document.dispatchEvent(new CustomEvent("workspace:output-changed", { detail: { pageId: "random", fieldId: "randomReport" } }));
  }
  function mount() {
    const page=document.querySelector('.tool-page[data-tool-id="random"]');if(!page)return;
    const field=page.querySelector('[data-field-id="randomBatchCount"]');
    if(field)field.hidden=(page.querySelector('[data-field-id="randomBatchMode"] select')?.value||SINGLE)!==BATCH;
    const modern=page.querySelector('[data-field-id="randomStandardProfile"] select')?.value===GB2026;
    for(const id of ['randomGBSampleBits','randomGBFiles']){const e=page.querySelector(`[data-field-id="${id}"]`);if(e)e.hidden=!modern;}
    const oldLength=page.querySelector('[data-field-id="sampleBits"]'),oldMethods=page.querySelector('.random-method-panel');if(oldLength)oldLength.hidden=modern;if(oldMethods){oldMethods.hidden=modern;oldMethods.style.display=modern?'none':'';}
    const help=field?.querySelector('.field-help');if(help){const text=modern?'完整样本集需1000组；1至999组仅显示已计算P/Q，不给出完整结论。':'2至1000组；总量最多64 Mi比特。至少55个适用样本才判定P值分布；切分不证明独立性。';if(help.textContent!==text)help.textContent=text;}
    const lengthHelp=page.querySelector('[data-field-id="randomGBSampleBits"] .field-help');if(lengthHelp){const large=page.querySelector('[data-field-id="randomGBSampleBits"] select')?.value==='100000000',text=large?'完整1000组需12.5 GB，可能运行数十小时，可随时取消。':'使用附录A对应的完整参数，不截短或补零。';if(lengthHelp.textContent!==text)lengthHelp.textContent=text;}
    const picker=page.querySelector('[data-random-gb-files]'),note=page.querySelector('[data-random-gb-files-note]');if(note){const text=picker?.files.length?`按顺序读取：${[...picker.files].map((f,i)=>`${i+1}. ${f.name}（${f.size}字节）`).join('；')}`:'留空时使用原输入；选择多个文件后按列表顺序连续读取，每个文件最多2 GiB。完整工作区仍受原保存容量限制。';if(note.textContent!==text)note.textContent=text;}
  }
  document.addEventListener('change',event=>{if(event.target.closest?.('.tool-page[data-tool-id="random"]')){if(event.target.closest('[data-field-id="randomStandardProfile"]')&&event.target.value===GB2026){const page=event.target.closest('.tool-page'),mode=page.querySelector('[data-field-id="randomBatchMode"] select'),count=page.querySelector('[data-field-id="randomBatchCount"] input');if(mode)mode.value=BATCH;if(count)count.value='1000';}mount();}});
  const host=document.getElementById('content');
  if(host)new MutationObserver(()=>queueMicrotask(mount)).observe(host,{subtree:true,childList:true});
  document.addEventListener('click',event=>{
    if(!event.target.closest?.('[data-random-export-json]'))return;
    const page=event.target.closest('.tool-page[data-tool-id="random"]'),analysis=displayedAnalysis;
    if(!page||!analysis)return;
    try {
      if(typeof activeOperation!=='undefined'&&activeOperation)throw Error('检测进行中，未导出旧结果。');
      if(page.querySelector('[data-field-id="randomReport"] textarea')?.value!==report(analysis))throw Error('显示结果已变化，未将其他记录当作本次结果导出。');
      const record=wp.resultRecords?.get('random');
      const json=JSON.stringify({schema:'oct.random-export.v1',freshness:record?(record.stale||record.lastAttemptIncomplete?'historical':'current'):'not-assessed',analysis},null,2);
      if(new TextEncoder().encode(json).length>32*1024*1024)throw Error('逐组报告超过32 MiB，未截断导出；请减少所选组数或方法。');
      const url=URL.createObjectURL(new Blob([json],{type:'application/json;charset=utf-8'})),a=document.createElement('a');
      a.href=url;a.download='random-analysis.json';document.body.append(a);
      try{a.click();}finally{a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);}
    } catch(error) { if(typeof setOperationStatus==='function')setOperationStatus('error',error.message); }
  });
  wp.integratedHandlers ||= new Map();
  wp.integratedHandlers.set("random", { compute, afterRender, clear() {displayedAnalysis=null;} });
  wp.randomReportMarkup = randomReportMarkup;
  globalThis.WorkspaceSessionRegistry?.register('random-report', {
    capture({pageIds}={}) { return {version:1,analysis:!pageIds||new Set(pageIds).has('random')?displayedAnalysis:null}; },
    validate(data) { const a=data?.analysis;if(data?.version!==1||(a&&(!Array.isArray(a.rows)||typeof a.overall!=='boolean')))throw Error('工作区随机数报告无效。');if(a){if(a.schema==='oct.random-gb2026.v1')window.WorkspaceRandomGB2026Core.validateResult(a);report(a);for(const n of ['passCount','insufficientCount','incompleteCount'])if(!Number.isSafeInteger(a[n])||a[n]<0)throw Error('工作区随机数计数无效。');} },
    restore(data) { displayedAnalysis=data.analysis; },
    afterRender() { const page=wp.activePage();if(page?.dataset.toolId!=='random'||!displayedAnalysis)return;const panel=page.querySelector('.random-result-panel');if(panel&&!panel.querySelector('[data-field-id="randomReport"]'))panel.insertAdjacentHTML('beforeend',randomReportMarkup(displayedAnalysis)); }
  });
  mount();
})();
