/* A selected handshake fills the existing verifier; it never runs implicitly. */
(() => {
  'use strict';
  const T=window.WorkspaceTlsSessionTransfer,V=window.WorkspaceEvidenceVerify,P=window.WorkspaceProtocolEvidence;
  if(!T||!V)return;
  function legacyContext(row,group){
    if(!group?.frames?.length)throw Error('缺少本会话捕获帧');
    const endpoints=tlsSessionEndpoints(group.frames),d=row.tlsDetail,c={version:d.protocolVersion,suiteName:d.cipherSuiteInfo?.name||d.cipherSuite,clientCertificates:d.clientCertificates,serverCertificates:d.serverCertificates};
    for(const [role,from,to]of [['client',endpoints.client,endpoints.server],['server',endpoints.server,endpoints.client]]){const transport=tlsReassembledEvidence(group.frames,from,to);if(transport.gapCount||transport.sequenceUnavailable)throw Error('TCP 缺帧或序号缺失，未构造签名原文');c[role+'Transport']=transport;c[role+'Stream']=P.tlsCapturedStream(transport.bytes,{helloType:role==='client'?1:2,version:c.version});if(c[role+'Stream'].issues?.length)throw Error(c[role+'Stream'].issues.join('；'));}return c;
  }
  async function prepareLegacy(row,group,role,backend){
    const c=legacyContext(row,group),d=row.tlsDetail;
    let p,signatureSettings;
    if(c.version==='TLS 1.2'){
      const unique=(side,type)=>{const all=c[side+'Stream'].handshakes.filter(h=>h.type===type);if(all.length!==1)throw Error('缺少唯一的本轮握手消息：'+side+'/'+type);return all[0];},ch=unique('client',1),sh=unique('server',2),h=unique(role,role==='server'?12:15);let message,signature;
      if(role==='server'){const parsed=P.serverKeyExchange(h.body,{version:c.version,keyExchange:d.cipherSuiteInfo?.keyExchange,clientRandom:ch.body.slice(2,34),serverRandom:sh.body.slice(2,34)});message=parsed.signedBytes;signature=parsed.signature;}
      else{const all=[];for(const side of ['client','server'])for(const item of c[side+'Stream'].handshakes){const range=c[side+'Transport'].ranges.find(r=>r.start<item.recordEndOffset&&r.end>=item.recordEndOffset);if(!Number.isFinite(range?.frameIndex))throw Error('握手缺少帧坐标');all.push({item,frame:range.frameIndex,side});}all.sort((a,b)=>a.frame-b.frame||a.item.recordEndOffset-b.item.recordEndOffset);const at=all.findIndex(x=>x.item===h),prefix=all.slice(0,at);if(prefix[0]?.item!==ch||!prefix.some(x=>x.item===sh)||!prefix.some(x=>x.item.type===16)||prefix.some(x=>[15,20].includes(x.item.type)))throw Error('本轮 CertificateVerify 转录不完整或包含其他轮次');message=P.cat(...prefix.filter(x=>x.item.type!==0).map(x=>x.item.raw));signature=P.signatureField(h.body);}
      if(!message||!signature?.bytes)throw Error('当前套件签名材料不足');signatureSettings=T.signatureConfig(signature.scheme,{protocol:c.version,certificateHex:T.hex(c[role+'Certificates']?.[0]?.bytes||new Uint8Array())});p={algorithm:signatureSettings.algorithm,hash:signatureSettings.hash,message,signature:signature.bytes,key:c[role+'Certificates']?.[0]?.bytes,identity:new Uint8Array(),signatureFormat:'der',formula:role==='server'?'ClientRandom || ServerRandom || ServerKeyExchange 参数':'本次 CertificateVerify 之前完整握手转录'};if(!p.key?.length)throw Error('缺少该方向的签名证书');
    }else if(c.version==='TLCP 1.1')p=WorkspaceTlcpVerification.prepare(role,c);
    else throw Error('未保留本轮可验证的握手原字节');
    if(p.transcriptDigest)p.message=await V.digest(p.transcriptDigest,p.message,backend);
    if(p.algorithm!=='SM2'&&p.hash==='SM3')throw Error('TLCP RSA/SM3 请使用本会话已有的原自动核验结果');
    const configuration={context:'message',algorithm:p.algorithm,role,hash:p.hash,'signature-format':p.signatureFormat,...signatureSettings},frames=[];
    for(const side of ['client','server'])for(const h of c[side+'Stream'].handshakes){const range=c[side+'Transport'].ranges.find(r=>r.start<h.recordEndOffset&&r.end>=h.recordEndOffset);frames.push({role:side,type:h.type,frame:range?.frameIndex,range,hex:T.hex(h.raw)});}
    return{configuration,fields:{message:T.hex(p.message),signature:T.hex(p.signature),key:T.hex(p.key),identity:T.hex(p.identity)},missing:[],binding:{kind:'tls-session-transfer',source:{kind:'captured-tlcp',session:group.key},stream:group.key,clientRandom:d.clientRandom,serverRandom:d.serverRandom,role,protocol:c.version,suiteName:c.suiteName,configuration,formula:p.formula,transcriptFrames:frames}};
  }
  function mount({row,group,host,isCurrent}){
    if(!row.tlsDetail)return null;const d=row.tlsDetail,s=d.verificationTransfer;
    const choices=s?s.messages.map((m,index)=>({m,index})).filter(x=>[12,15,20].includes(x.m.type)).map(({m,index})=>({id:String(index),label:`帧 ${m.frame} · ${m.role==='client'?'客户端':'服务端'} · ${{12:'ServerKeyExchange',15:'CertificateVerify',20:'Finished'}[m.type]}`})):['TLCP 1.1','TLS 1.2'].includes(d.protocolVersion)&&group?.frames?[{id:'server',label:'服务端 ServerKeyExchange'},{id:'client',label:'客户端 CertificateVerify'}]:[];
    if(!choices.length)return null;
    const details=document.createElement('details');details.className='tls-session-transfer';details.dataset.tlsTransfer='';const summary=document.createElement('summary');summary.textContent='选择握手消息并带入核验';details.append(summary);host.append(details);
    const label=document.createElement('label');label.textContent='本次会话中的认证消息';const select=document.createElement('select');select.dataset.tlsTransferMessage='';for(const c of choices)select.add(new Option(c.label,c.id));label.append(select);details.append(label);
    const status=document.createElement('p');status.className='operation-status';status.dataset.opMessage='';status.dataset.statusTone=s?.issues.length?'warning':'neutral';status.setAttribute('role','status');status.textContent=s?.issues.length?s.issues.join('；'):'选择消息后，带入实际原字节、参数和来源；只需补充缺失材料。';details.append(status);
    const actions=document.createElement('div');actions.className='cr-actions';const button=document.createElement('button');button.type='button';button.className='small-button';button.dataset.tlsTransferApply='';button.textContent='带入所选消息';actions.append(button);details.append(actions);
    const verifierHost=document.createElement('div');details.append(verifierHost);let verifier=null,revision=0,disposed=false;
    const alive=()=>!disposed&&isCurrent();
    const save=()=>{if(verifier&&alive())d.verificationTransferUi={selection:select.value,state:verifier.capture(),open:details.open};};
    const ensure=()=>verifier||(verifier=WorkspaceEvidenceVerifyUi.mount({host:verifierHost,report:d,isCurrent:alive,onUpdate:()=>queueMicrotask(save)}));
    const restored=d.verificationTransferUi;if(restored){select.value=restored.selection;details.open=restored.open;ensure()?.restore(restored.state);}
    select.addEventListener('change',()=>{revision++;button.disabled=false;status.dataset.statusTone='neutral';status.textContent='已选择另一条消息，尚未带入；原核验记录保留。';});
    button.onclick=async()=>{const n=++revision;status.dataset.statusTone='neutral';status.textContent='正在提取所选消息的实际材料…';button.disabled=true;try{const prepared=s?await T.prepare(s,Number(select.value),WorkspaceEvidenceVerifyUi.backend(()=>!alive())):await prepareLegacy(row,group,select.value,WorkspaceEvidenceVerifyUi.backend(()=>!alive()));if(n!==revision||!alive())return;ensure().applyTransfer(prepared);status.textContent='已带入所选消息。下方保留完整输入，可检查后执行核验。';save();}catch(e){if(alive()&&n===revision){status.dataset.statusTone='error';status.textContent='未带入：'+e.message;}}finally{if(alive()&&n===revision)button.disabled=false;}};
    details.addEventListener('input',()=>queueMicrotask(save));details.addEventListener('change',()=>queueMicrotask(save));details.addEventListener('toggle',save);
    return{dispose(){save();disposed=true;revision++;verifier?.dispose();}};
  }
  window.WorkspaceTlsSessionTransferUi=Object.freeze({mount,prepareLegacy});
  // Explicit import belongs to the existing TLS parser. The TLS1.3 capture
  // page keeps its original protocol filter and never silently mixes TLS1.2.
  const importModel=()=>{const m=formStateFor('tls').tlsDecodedMaterials;T.validateDecodedMaterials(m);return m||(formStateFor('tls').tlsDecodedMaterials={json:null,keylog:null,note:'',open:false});};
  function enhanceImport(){
    const page=document.querySelector('.tool-page[data-tool-id="tls"]');if(!page||page.querySelector('[data-tls-decoded-import]'))return;
    const box=document.createElement('details');box.dataset.tlsDecodedImport='';box.className='tls-session-transfer tls-decoded-import';box.innerHTML='<summary>读取已解密握手材料（TLS 1.2 / 1.3）</summary><p>选择 tshark 导出的 JSON（须含 -x 原字节）和对应密钥日志。按实际消息进入原会话表，证书、签名和 Finished 可直接带入核验。</p><div class="ev-grid"><label>解密握手 JSON<input type="file" data-tls-decoded-file="json" accept=".json,application/json"><span data-tls-decoded-name="json"></span></label><label>对应 keylog（可选，Finished 核验需要）<input type="file" data-tls-decoded-file="keylog" accept=".log,.keys,.txt"><span data-tls-decoded-name="keylog"></span></label></div><p class="operation-status" data-op-message data-status-tone="neutral" data-tls-decoded-status role="status"></p><div class="cr-actions"><button class="small-button" type="button" data-tls-decoded-read>读取解密会话</button><button class="small-button" type="button" data-tls-decoded-clear>清除补充材料</button></div>';
    const anchor=page.querySelector('.operation-controls');if(anchor)anchor.after(box);else page.append(box);
    let revision=0;const fileRevisions={json:0,keylog:0};const model=importModel();box.open=!!model.open;const status=box.querySelector('[data-tls-decoded-status]'),read=box.querySelector('[data-tls-decoded-read]');
    const show=()=>{for(const kind of ['json','keylog'])box.querySelector(`[data-tls-decoded-name="${kind}"]`).textContent=model[kind]?`${model[kind].name} · ${model[kind].size.toLocaleString()} 字节`:'尚未选择';status.textContent=model.note||'读取后从会话详情选择实际握手消息。原抓包文件不受影响。';};show();
    box.addEventListener('toggle',()=>{if(box.isConnected&&!WorkspaceSessionRegistry?.restoring)model.open=box.open;});
    box.addEventListener('change',async e=>{const kind=e.target.dataset.tlsDecodedFile;if(!kind)return;const file=e.target.files?.[0];if(!file)return;revision++;read.disabled=false;const n=++fileRevisions[kind];try{if(file.size>V.TLS_FILE_LIMITS[kind])throw Error(kind==='json'?'JSON 最多 24 MiB':'keylog 最多 1 MiB');const bytes=new Uint8Array(await file.arrayBuffer());new TextDecoder('utf-8',{fatal:true}).decode(bytes);if(!box.isConnected||n!==fileRevisions[kind])return;model[kind]={name:file.name,size:bytes.length,lastModified:file.lastModified,file};model.note='补充材料已保存，点击“读取解密会话”使用当前文件。';status.dataset.statusTone='neutral';}catch(error){if(!box.isConnected||n!==fileRevisions[kind])return;model.note='文件未采用：'+error.message;status.dataset.statusTone='error';}show();});
    read.onclick=async()=>{const n=++revision;read.disabled=true;status.dataset.statusTone='neutral';status.textContent='正在读取原字节和会话来源…';try{if(!model.json)throw Error('请先选择包含 Handshake 原字节的 JSON');const jsonBytes=await T.materialBytes(model.json,'json'),keyBytes=model.keylog?await T.materialBytes(model.keylog,'keylog'):new Uint8Array();const analysis=await T.readDecoded({jsonText:new TextDecoder('utf-8',{fatal:true}).decode(jsonBytes),keylogText:new TextDecoder('utf-8',{fatal:true}).decode(keyBytes),jsonName:model.json.name,keylogName:model.keylog?.name||''});analysis.decodedMaterialSource.originalJSONFileSHA256=T.hex(await V.digest('SHA-256',jsonBytes));analysis.decodedMaterialSource.originalKeylogFileSHA256=keyBytes.length?T.hex(await V.digest('SHA-256',keyBytes)):'';if(!box.isConnected||n!==revision)return;model.note=`已读取 ${analysis.rows.length} 组实际会话；在会话详情中选择签名或 Finished。`;setProtocolAnalysis('tls',analysis);status.dataset.statusTone='success';show();}catch(error){if(box.isConnected&&n===revision){model.note='未读取：'+error.message;status.dataset.statusTone='error';show();}}finally{if(box.isConnected&&n===revision)read.disabled=false;}};
    box.querySelector('[data-tls-decoded-clear]').onclick=()=>{revision++;fileRevisions.json++;fileRevisions.keylog++;model.json=null;model.keylog=null;model.note='补充材料已清除；已读取的会话结果仍保留。';for(const input of box.querySelectorAll('input'))input.value='';status.dataset.statusTone='neutral';read.disabled=false;show();};
  }
  let queued=false;const schedule=()=>{if(queued)return;queued=true;queueMicrotask(()=>{queued=false;enhanceImport();});};
  const root=document.getElementById('content');if(root)new MutationObserver(schedule).observe(root,{childList:true,subtree:true});document.addEventListener('click',schedule);enhanceImport();
})();
