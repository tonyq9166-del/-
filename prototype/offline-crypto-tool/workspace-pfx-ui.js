/* PFX actions reuse the current conversion dialog and its owned-job lifecycle. */
(() => {
  'use strict';
  const handles=action=>['pfx-open','pfx-pack'].includes(action);
  function mount(ui){
    const group=document.createElement('optgroup');group.label='PFX／PKCS#12容器';
    for(const [value,text] of [['pfx-open','PFX／PKCS#12 → 提取证书与私钥'],['pfx-pack','证书／私钥 → PFX／PKCS#12']]){const o=document.createElement('option');o.value=value;o.textContent=text;group.append(o);}ui.get('[data-cr-action]').append(group);
    const panel=document.createElement('section');panel.dataset.pfxPanel='';panel.hidden=true;
    panel.innerHTML='<div class="cr-grid"><label>PFX口令（保留空格，可为空）<input type="text" autocomplete="off" data-pfx-password></label><label data-pfx-rounds-label hidden>输出私钥PBKDF2迭代次数<input type="number" min="10000" max="1000000" value="200000" data-pfx-rounds></label></div><label data-pfx-encrypt-label hidden><span><input type="checkbox" data-pfx-encrypt> 加密输出私钥</span></label><div data-pfx-open-options><label><span><input type="checkbox" checked data-pfx-same-password> 加密口令与PFX完整性口令相同</span></label><label data-pfx-privacy-label hidden>单独私钥加密口令（保留空格）<input type="text" autocomplete="off" data-pfx-privacy></label><label><span><input type="checkbox" data-pfx-no-mac> 明确允许没有MacData的容器提取</span></label></div><label><span><input type="checkbox" checked data-pfx-match> 实际推导公钥并核对证书配对</span></label><p class="cr-note" data-pfx-note></p><details><summary>PFX支持范围与边界</summary><p class="cr-note">支持PKCS#12 v3与有界BER、明文KeyBag、PBES2加密私钥及加密SafeContents、证书/CRL、嵌套SafeContents和原Bag属性。MAC支持SHA-1/256/384/512；共享PBES2/SMPBES适配器支持已列明的AES-CBC/GCM、SM4-ECB/CBC/GCM及对应PRF配置。读取另支持已列明的PKCS#12-PBE 3DES/RC2与PBES1 MD5/SHA1＋DES/RC2配置；复用统一转换的兼容实现。未知Bag作为未解释原始条目保存，不冒充密钥解封；未实现的保护算法明确说明，不替换算法。每批32文件、16 MiB、累计256对象；输出文件16 MiB，ZIP另计。localKeyId不等于密钥匹配，匹配也不等于信任。此功能不验证证书链、签名和吊销；不改原证书页面。</p></details>';
    ui.get('[data-cr-action]').closest('.cr-grid').after(panel);
    const sync=()=>{
      const a=ui.get('[data-cr-action]').value,active=handles(a),pack=a==='pfx-pack';panel.hidden=!active;
      ui.get('[data-pfx-encrypt-label]').hidden=!pack;
      ui.get('[data-pfx-open-options]').hidden=pack&&!ui.get('[data-pfx-encrypt]').checked;
      ui.get('[data-pfx-no-mac]').closest('label').hidden=pack;
      ui.get('[data-pfx-rounds-label]').hidden=!(pack&&ui.get('[data-pfx-encrypt]').checked);
      ui.get('[data-pfx-privacy-label]').hidden=ui.get('[data-pfx-same-password]').checked;
      ui.get('[data-pfx-note]').textContent=pack?'未勾选加密时，私钥以明文KeyBag保存；MAC只校验完整性。选中文件全部参与打包，也可粘贴多块PEM。':'上传PFX二进制文件，或明确选择Hex/Base64。MAC存在却不匹配时始终停止；允许缺少MAC不代表跳过错误MAC。';
      if(active){ui.get('[data-source-file]').multiple=true;ui.get('[data-cr-format]').disabled=false;ui.get('[data-cr-output]').disabled=pack;}
    };
    for(const q of ['[data-cr-action]','[data-pfx-encrypt]','[data-pfx-same-password]'])ui.get(q).addEventListener('change',sync);
    ui.onDispose(()=>{for(const q of ['[data-cr-action]','[data-pfx-encrypt]','[data-pfx-same-password]'])ui.get(q)?.removeEventListener('change',sync);});ui.onSessionRestore?.(sync);sync();
  }
  async function run(ui,g,{action,format,inputFormat}){
    const password=ui.get('[data-pfx-password]').value;
    const request={action,inputFormat,outputFormat:format,password,privacyPassword:ui.get('[data-pfx-same-password]').checked?password:ui.get('[data-pfx-privacy]').value,encryptKeys:ui.get('[data-pfx-encrypt]').checked,allowNoMac:ui.get('[data-pfx-no-mac]').checked,matchKeys:ui.get('[data-pfx-match]').checked,rounds:Number(ui.get('[data-pfx-rounds]').value),sources:[]};
    const files=[...(ui.get('[data-source-file]').files||[])];
    if(files.length>32||files.reduce((n,f)=>n+f.size,0)>16*1048576)throw Error('PFX每批最多32个文件，合计16 MiB。');
    if(files.length)for(const f of files){request.sources.push({name:f.name,data:new Uint8Array(await f.arrayBuffer())});if(!ui.valid(g))throw Error('读取已取消。');}
    else{const text=ui.get('[data-source-text]').value;if(text.length>16*1048576||new TextEncoder().encode(text).length>16*1048576)throw Error('PFX文本输入最多16 MiB。');request.sources.push({name:'文本输入',data:text});}
    if(!ui.valid(g))throw Error('PFX任务已取消。');
    if(typeof Worker!=='function')throw Error('当前环境缺少Worker，无法处理PFX。');
    return new Promise((resolve,reject)=>{
      const worker=new Worker(new URL('./workers/pfx-worker.js?v=20261027-sharedresources1',document.baseURI));ui.worker(worker);let settled=false;
      const finish=(error,value)=>{if(settled)return;settled=true;clearTimeout(timer);worker.terminate();worker.onmessage=null;worker.onerror=null;worker.removeEventListener('messageerror',onMessageError);error?reject(error):resolve(value);};
      const timer=setTimeout(()=>finish(Error('PFX处理超过两分钟预算，已停止，请缩小批次。')),120000);
      ui.onCancel(()=>finish(Error('PFX处理已取消。')));
      worker.onmessage=e=>{
        try {
          if(!e.data||typeof e.data!=='object'||Array.isArray(e.data))throw Error('PFX工作线程消息结构错误。');
          if(e.data.id!==String(g))return;if(!ui.valid(g)){if(e.data.report)clear(e.data.report);finish(Error('PFX处理已取消。'));return;}
          if(typeof e.data.progress==='string'){ui.status(e.data.progress.slice(0,512));return;}
          if(e.data.error){finish(Error(e.data.error));return;}
          const r=e.data.report;if(!r||!Array.isArray(r.files)||!Array.isArray(r.summaries)||!(r.archive instanceof Uint8Array)){finish(Error('PFX结果结构错误。'));return;}finish(null,r);
        } catch(error) { finish(error); }
      };
      worker.onerror=e=>finish(Error(e.message||'PFX工作线程加载/执行失败。'));
      function onMessageError(){finish(Error('PFX工作线程结果无法反序列化，未采用本次结果。'));}
      worker.addEventListener('messageerror',onMessageError);
      try{worker.postMessage({id:String(g),request});}catch(e){finish(e);}
    });
  }
  function clear(report){for(const f of report.files||[]){if(f.data instanceof Uint8Array)f.data.fill(0);f.data='';}report.files?.splice(0);report.archive?.fill(0);}
  function save(data,name){
    const url=URL.createObjectURL(new Blob([data],{type:typeof data==='string'?'text/plain;charset=utf-8':'application/octet-stream'})),a=document.createElement('a');a.href=url;a.download=name;document.body.append(a);
    try{a.click();}finally{a.remove();setTimeout(()=>URL.revokeObjectURL(url),10000);}
  }
  function render(ui,report){
    const host=ui.get('[data-cr-results]');let available=true;
    const retire=()=>{available=false;clear(report);};ui.onClear(retire);ui.onDispose?.(retire);
    const saveCurrent=(data,name,element)=>{if(available&&host.isConnected&&element.isConnected)save(data,name);};
    const summary=document.createElement('p');summary.textContent=report.summaries.map(s=>`输入${s.source}：${s.objects}个对象，${{verified:'MAC校验通过',absent:'没有MAC，完整性未校验',created:'已生成新容器'}[s.integrity]||'状态未知'}${s.encryptedPrivateKeys===false?'；私钥未加密':''}`).join('；');host.append(summary);
    const pairs=report.summaries.flatMap(s=>(s.pairs||[]).map(x=>({...x,source:s.source})));if(pairs.length){const p=document.createElement('p');p.textContent=pairs.map(x=>`输入${x.source}私钥${x.key}：${{matched:'已核对匹配证书 '+x.certificates.join(','),'no-matching-certificate':'没有匹配证书','not-verified':'未完成公钥核对：'+(x.reason||'能力不支持')}[x.status]||'未知'}`).join('；');host.append(p);}
    const all=document.createElement('button');all.type='button';all.textContent='保存本批全部文件（ZIP）';all.onclick=()=>saveCurrent(report.archive,'pfx-results.zip',all);host.append(all);
    for(const f of report.files){const row=document.createElement('div');row.className='cr-file';const label=document.createElement('span');label.textContent=f.name;const b=document.createElement('button');b.type='button';b.textContent='保存文件';b.onclick=()=>saveCurrent(f.data,f.name,b);row.append(label,b);host.append(row);}
    ui.status(`本批PFX处理完成，生成${report.files.length}个文件；未进行证书信任或链验证。`);
  }
  window.WorkspacePfxUi=Object.freeze({handles,mount,run,render,clear});
})();
