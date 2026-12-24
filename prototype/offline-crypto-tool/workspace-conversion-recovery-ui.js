/* Independent tab pages available from the regular menu. In-memory state only,
 * no duplicate big-file mode, remote calls or replacement crypto engine.
 */
(() => {
  'use strict';
  const C=window.WorkspaceCertificateConversion,wp=window.WorkspaceProductivity;
  if(!C||!wp||window.WorkspaceConversionRecoveryUi)return;
  let current=null;
  const sessions=new Map();
  const pendingSessions=new Map();
  const pageTitles={'key-conversion':'证书与密钥格式转换'};
  function renderPage(id,host,openTabs){
    for(const [key,ui] of sessions){
      if(!openTabs.includes(key)){ui.dispose();sessions.delete(key);}
      else if(key!==id&&ui.body.isConnected)ui.pause();
    }
    if(!pageTitles[id])return false;
    let ui=sessions.get(id);
    if(ui){if(!host.contains(ui.body))host.replaceChildren(ui.body);current=ui;return true;}
    host.replaceChildren();
    if(id==='key-conversion')openConversion();
    return true;
  }
  const escape=wp.escapeHtml;
  function download(data,name,type='application/octet-stream') {
    const blob=new Blob([data],{type}),url=URL.createObjectURL(blob),a=document.createElement('a');
    a.href=url;a.download=name;document.body.append(a);
    try{a.click();}finally{a.remove();setTimeout(()=>URL.revokeObjectURL(url),10000);}
  }
  function lifecycle(title,html){
    const id=state.activePage;
    const body=document.createElement('article');body.className='tool-page wp-conversion-recovery';body.dataset.toolId=id;body.setAttribute('aria-label',title);body.innerHTML=html;
    document.getElementById('content').replaceChildren(body);
    body.querySelector('[data-cr-run]').textContent=id==='key-conversion'?'执行转换':'分析与恢复';
    let generation=0,worker=null,disposed=false;const listeners=[],sessionListeners=[];let transient=[],outputs=[],sessionOutput=null,sessionPreview=null;
    const status=(text,error=false,tone)=>{const p=body.querySelector('[data-cr-status]');p.textContent=text;p.dataset.state=error?'error':'idle';p.dataset.statusTone=tone||(error?'error':body.querySelector('[data-cr-run]').disabled?'running':'info');};
    const busy=value=>{body.querySelectorAll('[data-cr-run]').forEach(b=>b.disabled=value);body.querySelector('[data-cr-cancel]').disabled=!value;};
    function cancel(message='操作已取消，未应用迟到结果。',tone='cancelled'){generation++;worker?.terminate();worker=null;transient.splice(0).forEach(f=>f());busy(false);status(message,false,tone);}
    const clearOutputs=()=>{outputs.splice(0).forEach(f=>f());sessionOutput=null;sessionPreview=null;};
    const changed=()=>{cancel('输入已变化，请重新运行。','warning');clearOutputs();body.querySelector('[data-cr-results]').replaceChildren();};
    body.addEventListener('input',changed);body.addEventListener('change',changed);
    body.querySelector('[data-cr-cancel]').onclick=()=>cancel();
    body.querySelector('[data-cr-clear]').onclick=()=>{cancel('结果已清空，材料和参数保留。','info');clearOutputs();body.querySelector('[data-cr-results]').replaceChildren();};
    function dispose(){if(disposed)return;disposed=true;cancel();clearOutputs();body.removeEventListener('input',changed);body.removeEventListener('change',changed);body.querySelectorAll('textarea,input').forEach(e=>e.value='');body.querySelector('[data-cr-results]').replaceChildren();listeners.forEach(f=>f());if(current?.body===body)current=null;}
    const api={body,status,busy,dispose,changed,pause(){if(body.querySelector('[data-cr-run]').disabled)cancel('已切换页面，处理中任务已取消；材料保留。');},onDispose:f=>listeners.push(f),onCancel:f=>transient.push(f),onClear:f=>outputs.push(f),start(){cancel('正在处理…','running');clearOutputs();busy(true);return generation;},valid:g=>!disposed&&body.isConnected&&state.activePage===id&&generation===g,worker:w=>worker=w,finish:g=>{if(api.valid(g)){worker?.terminate();worker=null;busy(false);const p=body.querySelector('[data-cr-status]');if(p.dataset.statusTone==='running')status(p.textContent,false,sessionOutput&&id==='key-conversion'?'success':'info');}},get:q=>body.querySelector(q)};
    Object.assign(api,{
      setSessionOutput(value){sessionOutput=value;},ownsSessionOutput:value=>!disposed&&body.isConnected&&sessionOutput===value,setSessionPreview(value){sessionPreview=value;},onSessionRestore(fn){sessionListeners.push(fn);},
      rememberFile(file){if(sessionOutput?.kind!=='files')sessionOutput={kind:'files',files:[]};sessionOutput.files.push(file);},
      capture(){return structuredClone({version:1,forms:globalThis.WorkspaceSessionRegistry.forms.capture(body),output:sessionOutput,preview:sessionPreview,status:body.querySelector('[data-cr-status]').textContent,statusType:body.querySelector('[data-cr-status]').dataset.state,incomplete:body.querySelector('[data-cr-run]').disabled,rows:body.querySelectorAll('[data-r-samples] > tr').length,rowIndex:api.sampleIndex||0});},
      restore(data){cancel();clearOutputs();body.querySelector('[data-cr-results]').replaceChildren();api.prepareSessionRestore?.(data);globalThis.WorkspaceSessionRegistry.forms.restore(body,data.forms);sessionListeners.forEach(fn=>fn(data));if(data.output){const value=structuredClone(data.output);if(value.kind==='unified')window.WorkspaceUnifiedConversionSession.render(api,value.report);else if(value.kind==='pfx'){window.WorkspacePfxUi.render(api,value.report);sessionOutput=value;}else if(value.kind==='standard'){window.WorkspaceStandardKeyUi.render(api,value.files);sessionOutput=value;}else{sessionOutput=value;for(const f of value.files){const row=document.createElement('div');row.className='cr-file';const label=document.createElement('span');label.textContent=f.name;const b=document.createElement('button');b.type='button';b.textContent='保存文件';b.onclick=()=>{if(!disposed&&sessionOutput===value&&row.isConnected)download(f.data,f.name,f.type||'application/octet-stream');};row.append(label,b);api.get('[data-cr-results]').append(row);}}}if(data.preview)window.WorkspaceUnifiedConversionSession?.restorePreview(api,structuredClone(data.preview));globalThis.WorkspaceSessionRegistry.forms.restore(body,data.forms);status(data.incomplete?'保存时任务未完成，材料和已有结果已恢复。':data.status,data.statusType==='error',data.incomplete?'warning':'history');}
    });
    current=api;sessions.set(id,api);return api;
  }
  const actions='<p class="cr-status" data-cr-status data-status-tone="idle" role="status" aria-live="polite">等待输入</p><div class="cr-actions"><button type="button" data-cr-run>开始处理</button><button type="button" data-cr-cancel disabled>取消</button><button type="button" data-cr-clear>清空结果</button></div><section data-cr-results aria-label="处理结果"></section>';
  function primitiveBackend(){
    const binary=a=>{let s='';for(let i=0;i<a.length;i+=16384)s+=String.fromCharCode(...a.subarray(i,i+16384));return s;};
    const from=s=>Uint8Array.from(s,c=>c.charCodeAt(0));
    const curve=()=>{if(typeof EC_CURVES==='undefined'||!EC_CURVES.SM2P256V1)throw Error('SM2运行模块未加载。');return EC_CURVES.SM2P256V1;};
    const scalar=a=>{const d=BigInt('0x'+C.hex(a));if(d<=0n||d>=curve().n)throw Error('SM2私钥不在有效范围。');return d;};
    return {
      random:n=>crypto.getRandomValues(new Uint8Array(n)),
      async pbkdf2(password,salt,iterations,length,hash){
        if(crypto.subtle&&!window.cryptoCompatibility?.active){const k=await crypto.subtle.importKey('raw',password,'PBKDF2',false,['deriveBits']);return new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',salt,iterations,hash},k,length*8));}
        if(!window.forge)throw Error('当前环境缺少PBKDF2实现。');
        return new Promise((resolve,reject)=>forge.pkcs5.pbkdf2(binary(password),binary(salt),iterations,length,forge.md[hash==='SHA-1'?'sha1':'sha256'].create(),(error,result)=>error?reject(error):resolve(from(result))));
      },
      async aesCbc(data,key,iv,encrypt){
        if(crypto.subtle&&!window.cryptoCompatibility?.active){const k=await crypto.subtle.importKey('raw',key,'AES-CBC',false,[encrypt?'encrypt':'decrypt']);return new Uint8Array(await crypto.subtle[encrypt?'encrypt':'decrypt']({name:'AES-CBC',iv},k,data));}
        if(!window.forge)throw Error('AES运行模块缺失。');
        const c=encrypt?forge.cipher.createCipher('AES-CBC',binary(key)):forge.cipher.createDecipher('AES-CBC',binary(key));c.start({iv:binary(iv)});c.update(forge.util.createBuffer(binary(data)));if(!C.finishCbc(c,encrypt,data.length,16))throw Error('AES-CBC解密或填充失败。');return from(c.output.getBytes());
      },
      sm2Public:d=>hexToBytes(pointToUncompressed(pointMultiply(curve().g,scalar(d),curve()),curve())),
      sm2Encrypt:(message,pub)=>sm2Encrypt(message,parsePoint(C.hex(pub),'十六进制',curve()),curve()),
      sm2Decrypt:(cipher,d)=>sm2Decrypt(cipher,scalar(d),curve()),
      sm4Ecb(data,key,encrypt){if(data.length%16)throw Error('SM4-ECB输入未对齐。');let keys=sm4RoundKeys(key);if(!encrypt)keys=[...keys].reverse();const out=new Uint8Array(data.length);for(let i=0;i<data.length;i+=16)out.set(sm4CryptBlock(data.subarray(i,i+16),keys),i);return out;},
    };
  }
  async function readMaterial(ui,prefix,format,evidence=[]){
    if((ui.get(`[data-${prefix}-file]`)?.files?.length||0)>1)throw Error('此处理只接收一个源文件，请重新选择；未忽略其他文件。');
    const file=ui.get(`[data-${prefix}-file]`)?.files?.[0],text=ui.get(`[data-${prefix}-text]`)?.value||'';
    if(file&&file.size>C.MAX)throw Error('单文件超过16 MiB。');
    const value=file?new Uint8Array(await file.arrayBuffer()):text,objects=C.importData(value,format);
    const record=C.sourceEvidence(value,{id:prefix,name:file?.name||'文本输入',format,role:prefix},objects);
    evidence.push(record);objects.forEach((item,i)=>item.sourceObjectId=record.objects[i].id);
    return objects;
  }
  function addFile(ui,der,name,format,privateMaterial){
    const item=C.describe(der);let content=new Uint8Array(der),suffix='der',type='application/octet-stream';
    if(format==='pem'){content=C.pem(der);suffix='pem';type='text/plain;charset=utf-8';}
    if(format==='hex'){content=C.hex(der);suffix='hex';type='text/plain;charset=utf-8';}
    if(format==='base64'){content=C.base64(der);suffix='b64';type='text/plain;charset=utf-8';}
    const row=document.createElement('div');row.className='cr-file';
    const label=document.createElement('span');label.textContent=`${name}.${suffix} · ${item.kind} · ${der.length}字节`;
    const button=document.createElement('button');button.type='button';button.textContent='保存文件';
    button.onclick=()=>{if(content!==null&&row.isConnected)download(content,`${name}.${suffix}`,type);};
    row.append(label,button);ui.get('[data-cr-results]').append(row);
    ui.onClear(()=>{if(content instanceof Uint8Array)content.fill(0);content=null;});
    ui.rememberFile({name:`${name}.${suffix}`,kind:item.kind,data:content,type});
    return {name:`${name}.${suffix}`,kind:item.kind,data:content};
  }
  function addEvidence(ui,record){
    let content=JSON.stringify(record,null,2);
    const row=document.createElement('div');row.className='cr-file';
    const label=document.createElement('span');label.textContent='conversion-evidence.json · 原始材料、处理说明与输出来源';
    const button=document.createElement('button');button.type='button';button.textContent='保存举证记录';
    button.onclick=()=>{if(content!==null&&row.isConnected)download(content,'conversion-evidence.json','application/json;charset=utf-8');};
    row.append(label,button);ui.get('[data-cr-results]').append(row);ui.onClear(()=>content=null);
    ui.rememberFile({name:'conversion-evidence.json',data:content,type:'application/json;charset=utf-8'});
  }
  function openConversion(){
    if(state.activePage!=='key-conversion'){openPage('key-conversion');return;}
    if(sessions.has('key-conversion'))return;
    const ui=lifecycle('证书与密钥格式转换',`<p class="cr-note">保留原始签名对象；转换不等于验签或信任检查。当前支持范围见下方。所有材料只在本页处理。</p><div class="cr-grid"><label>源文件（选文件时优先于文本）<input type="file" data-source-file></label><label>输入表示<select data-cr-format><option value="auto">自动（DER文件／带头PEM）</option><option value="pem">PEM</option><option value="hex">Hex</option><option value="base64">Base64</option></select></label></div><label>源材料<textarea data-source-text placeholder="粘贴完整PEM，或明确选择Hex/Base64；不会仅凭文件后缀猜测"></textarea></label><div class="cr-grid"><label>本次处理<select data-cr-action><option value="recode">原对象重编码（全部对象保留）</option><option value="extract-certs">提取全部证书（证书／P7B）</option><option value="bundle">组成P7B证书集合（输入多张PEM证书）</option><option value="public">提取／转换SPKI公钥</option><option value="pkcs8">明文私钥 → PKCS#8</option><option value="traditional">PKCS#8 → PKCS#1／SEC1</option><option value="pbe-open">PBES2加密PKCS#8 → 明文PKCS#8</option><option value="pbe-seal">明文私钥 → 加密PKCS#8（AES-256-CBC）</option><option value="gm-open">SM2密钥对保护封装 → PKCS#8</option><option value="gm-seal">SM2私钥 → 密钥对保护封装</option></select></label><label>输出表示<select data-cr-output><option value="pem">PEM</option><option value="der">DER</option><option value="base64">Base64</option><option value="hex">Hex</option></select></label></div><div class="cr-grid" data-cr-pbe hidden><label>口令（不删除空格）<input type="text" autocomplete="off" data-cr-password></label><label data-cr-rounds-label>输出PBKDF2迭代次数<input type="number" min="10000" max="1000000" value="200000" data-cr-rounds></label></div><section data-cr-gm hidden><p class="cr-note">仅GB/T 35276—2017 SM2密钥对保护：SM4-ECB、无填充、32字节标量。不是SKF/SDF/CKX/CFCA通用转换。解封需保护私钥；生成需接收者证书或SPKI。公私钥必须匹配。</p><div class="cr-grid"><label>保护材料文件（PEM／DER）<input type="file" data-protection-file></label><label>可选加密证书文件（用于公私钥配对检查）<input type="file" data-expected-file></label></div><label>保护材料PEM<textarea data-protection-text></textarea></label></section><details><summary>已实现范围与限制</summary><p>证书、CSR、CRL、SPKI、PKCS#1、SEC1、PKCS#8、加密PKCS#8、定长DER的CMS证书集合。证书和通用容器重编码不依赖具体签名算法。PBE目前支持PBKDF2-HMAC-SHA1/SHA256＋AES-CBC128/192/256读取，SHA256＋AES256输出。JWK/JWKS与SSH公钥通过下拉框新增动作处理；PFX通过新增专用动作提取/打包；尚未实现JKS/BKS/SSH私钥/COSE、SM9专用封装及其他国密保护变体；未知格式不伪造成功，未知DER可选择原样DER/Hex/Base64。单文件16 MiB。</p></details>${actions}`);
    const keyExtension=window.WorkspaceStandardKeyUi;keyExtension?.mount(ui);
    function sync(){const action=ui.get('[data-cr-action]').value;ui.get('[data-cr-pbe]').hidden=!action.startsWith('pbe');ui.get('[data-cr-rounds-label]').hidden=action!=='pbe-seal';ui.get('[data-cr-gm]').hidden=!action.startsWith('gm');}
    ui.get('[data-cr-action]').addEventListener('change',sync);ui.onSessionRestore(sync);sync();
    const pfxExtension=window.WorkspacePfxUi;pfxExtension?.mount(ui);
    ui.get('[data-cr-run]').onclick=async()=>{
      const g=ui.start(),out=ui.get('[data-cr-results]');out.replaceChildren();
      const action=ui.get('[data-cr-action]').value,format=ui.get('[data-cr-output]').value,inputFormat=ui.get('[data-cr-format]').value,password=ui.get('[data-cr-password]').value,rounds=Number(ui.get('[data-cr-rounds]').value);
      try{
        if(pfxExtension?.handles(action)){
          const report=await pfxExtension.run(ui,g,{action,format,inputFormat});
          if(ui.valid(g)){pfxExtension.render(ui,report);ui.setSessionOutput({kind:'pfx',report});}
          else pfxExtension.clear(report);
          return;
        }
        if(keyExtension?.handles(action)){
          const files=await keyExtension.run(ui,g,{action,format,inputFormat});
          if(ui.valid(g)){ui.setSessionOutput({kind:'standard',files});keyExtension.render(ui,files);ui.status(`已完成${files.length}个输出文件；转换不等于证书签名、路径或信任验证。`,false,'success');}
          else for(const file of files){if(file.data instanceof Uint8Array)file.data.fill(0);file.data='';}
          return;
        }
        const evidence=[],owned=[],converted=[],links=[],support=[];
        try{
          const source=await readMaterial(ui,'source',inputFormat,evidence);owned.push(...source.map(x=>x.der));
          if(!ui.valid(g))return;
          let protection=null,expected=null;
          if(action.startsWith('gm')){
            const material=await readMaterial(ui,'protection','auto',evidence);owned.push(...material.map(x=>x.der));
            if(material.length!==1)throw Error('保护材料必须恰好一个对象。');protection=material[0].der;support.push(material[0].sourceObjectId);
            if(ui.get('[data-expected-file]').files?.[0]){
              const cert=await readMaterial(ui,'expected','auto',evidence);owned.push(...cert.map(x=>x.der));
              if(cert.length!==1||cert[0].kind!=='certificate')throw Error('加密证书必须恰好一张X.509证书。');
              expected=cert[0].der;support.push(cert[0].sourceObjectId);
            }
          }
          if(!ui.valid(g))return;
          const backend=primitiveBackend(),append=(data,ids)=>{converted.push(data);links.push(ids);};
          if(action==='bundle')append(C.certificateBundle(source.map(x=>x.der)),source.map(x=>x.sourceObjectId));
          else for(const item of source){
            if(!ui.valid(g))return;
            let result;
            if(action==='recode')result=new Uint8Array(item.der);
            else if(action==='extract-certs'){for(const cert of C.extractCertificates(item.der))append(cert,[item.sourceObjectId]);continue;}
            else if(action==='public')result=C.publicKey(item.der);
            else if(action==='pkcs8')result=C.toPkcs8(item.der);
            else if(action==='traditional')result=C.unwrapPrivate(item.der);
            else if(action==='pbe-open')result=await C.openPkcs8(item.der,password,backend);
            else if(action==='pbe-seal')result=await C.sealPkcs8(item.der,password,backend,rounds);
            else if(action==='gm-open')result=await C.openSm2Envelope(item.der,protection,backend,expected);
            else if(action==='gm-seal')result=await C.sealSm2Envelope(item.der,protection,backend,expected);
            else throw Error('不支持的处理。');
            append(result,[item.sourceObjectId]);await new Promise(resolve=>setTimeout(resolve,0));
          }
          if(!ui.valid(g))return;
          // Serialize all outputs and evidence BEFORE publishing any row.
          const prepared=converted.map((data,i)=>{const kind=C.describe(data).kind,suffix={pem:'pem',der:'der',hex:'hex',base64:'b64'}[format];
            const encoded=format==='pem'?C.pem(data):format==='hex'?C.hex(data):format==='base64'?C.base64(data):data;
            return C.outputEvidence(`converted-${i+1}.${suffix}`,kind,encoded,links[i],{format,operation:action,supportingObjectIds:support,decodedBytes:data});});
          const record=C.provenance(action,evidence,prepared);JSON.stringify(record);
          for(let i=0;i<converted.length;i++)addFile(ui,converted[i],`converted-${i+1}`,format,/private|envelope/.test(prepared[i].kind));
          addEvidence(ui,record);
          ui.status(`已完成${converted.length}个对象，并保留原始材料及输出来源记录。${action==='gm-open'?'包内公私钥已实际匹配。':''}未执行证书签名、路径或信任认证。`,false,'success');
        }finally{owned.forEach(a=>a.fill(0));converted.forEach(a=>a.fill(0));}

      }catch(error){if(ui.valid(g)){out.replaceChildren();ui.status(error.message,true);}}finally{ui.finish(g);}
    };
    if(pendingSessions.has('key-conversion')){const data=pendingSessions.get('key-conversion');pendingSessions.delete('key-conversion');ui.restore(data);}
  }
  window.addEventListener('pagehide',()=>{sessions.forEach(ui=>ui.dispose());sessions.clear();});
  function validateStoredOutput(output){
    if(!output||!['files','standard','pfx','unified' ].includes(output.kind))throw Error('转换结果类型无效。');
    const report=output.report;
    const files=output.files||report?.files;
    if(!Array.isArray(files)||files.some(f=>!f||typeof f.name!=='string'||typeof f.data!=='string'&&!(f.data instanceof Uint8Array)))throw Error('转换生成文件无效。');
    if(output.kind==='unified'&&(!Array.isArray(report.excluded)||report.excluded.some(x=>!x)||report.metadata!=null&&(!Array.isArray(report.metadata)||report.metadata.some(x=>!x))))throw Error('转换对象清单无效。');
    if(output.kind==='pfx'&&(!(report.archive instanceof Uint8Array)||!Array.isArray(report.summaries)||report.summaries.some(s=>!s||s.pairs!=null&&(!Array.isArray(s.pairs)||s.pairs.some(p=>!p||!Array.isArray(p.certificates))))))throw Error('PFX转换报告无效。');
  }
  function validateStoredPreview(report){for(const key of ['sources','objects','blockers','excluded','notes','conditions'])if(!Array.isArray(report[key])||report[key].some(x=>x===null))throw Error('转换预检状态无效。');if(report.metadata!=null&&(!Array.isArray(report.metadata)||report.metadata.some(x=>!x)))throw Error('转换预检注释无效。');}
  globalThis.WorkspaceSessionRegistry?.register('conversion-recovery',{
    capture({pageIds}){return {version:1,pages:pageIds.filter(id=>pageTitles[id]).map(id=>[id,sessions.get(id)?.capture()||structuredClone(pendingSessions.get(id)||null)]).filter(([,data])=>data)};},
    validate(data){if(!data||data.version!==1||!Array.isArray(data.pages))throw Error('转换恢复存档无效。');for(const row of data.pages){if(!Array.isArray(row)||row.length!==2||!pageTitles[row[0]])throw Error('转换页面编号无效。');const d=row[1];if(!d||d.version!==1||typeof d.status!=='string'||!Number.isSafeInteger(d.rows)||d.rows<0||d.rows>255||!Number.isSafeInteger(d.rowIndex))throw Error('转换页面状态无效。');globalThis.WorkspaceSessionRegistry.forms.validate(d.forms);if(d.output)validateStoredOutput(d.output);if(d.preview)validateStoredPreview(d.preview);}},
    restore(data,{pageIds}){sessions.forEach(ui=>ui.dispose());sessions.clear();pendingSessions.clear();for(const [id,value]of data.pages)if(pageIds.includes(id))pendingSessions.set(id,structuredClone(value));}
  });
  window.WorkspaceConversionRecoveryUi=Object.freeze({openConversion,primitiveBackend,renderPage});
  if(pageTitles[state.activePage])renderContent();
})();
