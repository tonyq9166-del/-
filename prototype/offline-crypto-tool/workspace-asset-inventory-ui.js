/* Reuse the existing code-analysis page; no extra top-level menu or scanner. */
(() => {
  'use strict';
  const Core=globalThis.WorkspaceAssetInventory,Registry=globalThis.WorkspaceSessionRegistry;
  if(!Core||!Registry||typeof document==='undefined')return;
  const ID='code-analysis';let record=null,opened=false,epoch=0,notice='汇总已打开页面中的证书、协议和代码事实，导出时保留来源与未知项。',tone='info';
  const host=()=>document.querySelector('.tool-page[data-tool-id="code-analysis"]'),box=()=>host()?.querySelector('[data-asset-inventory]');
  const sha=async bytes=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
  function sync() {
    const panel=box();if(!panel)return;
    const status=panel.querySelector('[data-assets-status]');status.textContent=notice;status.dataset.statusTone=tone;
    for(const button of panel.querySelectorAll('[data-assets-export]'))button.disabled=!record;
    const body=panel.querySelector('tbody');body.replaceChildren();
    for(const asset of record?.assets.slice(0,50)||[]) {
      const tr=document.createElement('tr');
      for(const value of [({certificate:'证书',protocol:'协议',code:'代码'})[asset.category],asset.name,asset.algorithm||'未知',`${asset.source.pageId||'未知页面'}${asset.source.line?' · 第'+asset.source.line+'行':asset.source.frame?' · 帧'+asset.source.frame:''}`,asset.source.currentness==='historical'?'历史记录':asset.source.currentness==='current'?'本次来源':'时效未确认']) {const td=document.createElement('td');td.textContent=value;tr.append(td);}
      body.append(tr);
    }
    panel.querySelector('[data-assets-count]').textContent=record?`${record.statistics.assets} 条：证书 ${record.statistics.certificates}、协议 ${record.statistics.protocols}、代码 ${record.statistics.code}；另有 ${record.statistics.unidentified} 处未识别。${record.assets.length>50?'表格显示前 50 条，导出包含全部条目。':''}`:'尚未生成清单。';
    panel.querySelector('[data-assets-table]').hidden=!record?.assets.length;
  }
  function mount() {
    const page=host();if(!page||box())return;
    const panel=document.createElement('details');panel.className='analysis-result-details';panel.dataset.assetInventory='';panel.open=opened;
    panel.innerHTML='<summary>本地密码资产清单</summary><p>汇总已经打开并分析的材料，查看算法、证书和接口使用位置。不会扫描电脑或网络，也不会导出私钥、口令、会话密钥和原始代码。</p><div class="operation-controls"><p class="operation-status" data-assets-status data-op-message data-status-tone="info" role="status"></p><div class="command-bar"><button type="button" class="command-action is-primary" data-assets-collect>更新清单</button><button type="button" class="command-action is-secondary" data-assets-export="json" disabled>导出 JSON</button><button type="button" class="command-action is-secondary" data-assets-export="csv" disabled>导出 CSV</button><button type="button" class="command-action is-secondary" data-assets-clear>清空清单</button></div></div><p data-assets-count></p><div class="pdf-revision-table-scroll" data-assets-table tabindex="0" aria-label="本地密码资产清单" hidden><table class="result-table"><thead><tr><th>类别</th><th>名称</th><th>算法 / 套件</th><th>来源</th><th>来源时效</th></tr></thead><tbody></tbody></table></div><p>这里只记录观察事实。结构声明、签名数学验证、证书信任和产品认证分别判断；未识别项保留未知。</p>';
    page.append(panel);panel.addEventListener('toggle',()=>{if(!Registry.restoring&&panel.isConnected)opened=panel.open;});sync();
  }
  async function collect() {
    const stamp=++epoch,owner=box();
    const current=()=>stamp===epoch&&owner===box()&&owner?.isConnected&&state.activePage===ID;
    notice='正在汇总已有分析记录…';tone='running';sync();
    try {
      const ids=[...state.openTabs],input={certificates:[],protocols:[],codeReports:[]};
      for(const [pageId,analysis]of Object.entries(state.protocolAnalyses||{}))if(ids.includes(pageId)&&Array.isArray(analysis?.rows))input.protocols.push({pageId,rows:analysis.rows,fileName:analysis.source?.name||analysis.fileName,currentness:'unknown'});
      if(ids.includes('cert-format'))for(const [node,value]of Object.entries(state.certFormatNodeValues||{})) {
        if(!value)continue;
        try {
          const format=state.certFormatNodeFormats?.[node]||'PEM',bytes=format==='PEM'?new TextEncoder().encode(value):bytesFromValue(value,format),certificate=x509SummaryFromBytes(bytes),digest=await sha(bytes);if(!current())return;
          input.certificates.push({certificate,source:{pageId:'cert-format',reportPath:`certFormatNodeValues.${node}`,sha256:digest,currentness:'current'}});
        } catch(error) {input.certificates.push({certificate:{validDer:false},source:{pageId:'cert-format',reportPath:`certFormatNodeValues.${node}`,currentness:'current'}});}
      }
      const codeAdapter=Registry.entries().find(([id])=>id===ID)?.[1];
      const code=codeAdapter?.capture({pageIds:ids})?.last;
      if(code) {
        const currentCode=document.querySelector('[data-ca-code]')?.value;
        input.codeReports.push({cryptoAssets:code.cryptoAssets,sha256:await sha(new TextEncoder().encode(code.source)),currentness:currentCode===code.source?'current':'historical'});if(!current())return;
      }
      const next=Core.build(input);if(!current())return;
      record=next;notice=`已汇总 ${record.assets.length} 条事实；未重新计算签名、协议或代码分析。输入变化后点击“更新清单”。`;tone=record.assets.length?'success':'info';sync();
    } catch(error) {if(current()){notice=error.message;tone='error';sync();}}
  }
  document.addEventListener('click',async event=>{
    const panel=event.target.closest?.('[data-asset-inventory]');if(!panel)return;
    if(event.target.closest('[data-assets-collect]'))return collect();
    if(event.target.closest('[data-assets-clear]')) {epoch++;record=null;notice='清单已清空，其他分析结果保持不变。';tone='info';sync();return;}
    const button=event.target.closest('[data-assets-export]');if(!button||!record)return;
    const captured=record,stamp=epoch;
    try {
      Core.validate(captured);const csv=button.dataset.assetsExport==='csv',bytes=new TextEncoder().encode(csv?Core.csv(captured):JSON.stringify(captured,null,2));
      await saveBytesToFile(bytes,`密码资产清单-${captured.generatedAt.replace(/[:.]/g,'-')}.${csv?'csv':'json'}`,csv?'text/csv;charset=utf-8':'application/json',[csv?'.csv':'.json'],'本地密码资产清单');
      if(epoch===stamp&&record===captured&&panel===box()){notice='清单已导出；来源、未知项和验证范围一并保留。';tone='success';sync();}
    } catch(error) {if(epoch===stamp&&record===captured&&panel===box()){notice=error.message;tone='error';sync();}}
  });
  Registry.register('asset-inventory',{
    // This section shares the old code-analysis page. Its old inputs/results
    // do not prove an inventory existed; absent module has no independent marker.
    missingData() {return null;},
    capture({pageIds}) {return pageIds.includes(ID)?structuredClone({version:1,record,opened,notice,tone}):null;},
    validate(data) {if(data===null)return;if(!data||data.version!==1||typeof data.opened!=='boolean'||typeof data.notice!=='string'||!['info','success','running','error','history'].includes(data.tone))throw Error('密码资产清单工作区无效。');if(data.record)Core.validate(data.record);},
    restore(data,{pageIds}) {epoch++;record=pageIds.includes(ID)&&data?.record?structuredClone(data.record):null;opened=!!data?.opened;notice=data?.notice||'尚未生成清单。';tone=data?.tone==='running'?'history':data?.tone||'info';},
    afterRender() {if(state.activePage===ID){mount();sync();}}
  });
  new MutationObserver(()=>mount()).observe(document.getElementById('content'),{childList:true});
  globalThis.WorkspaceAssetInventoryUi=Object.freeze({collect,snapshot:()=>structuredClone(record)});mount();
})();
