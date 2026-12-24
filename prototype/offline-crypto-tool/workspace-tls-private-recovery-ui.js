/* One optional section on an existing selected TCP TLS session. No new page. */
(()=>{
  'use strict';
  const R=window.WorkspaceTlsPrivateRecovery,C=window.WorkspaceCertificateConversion,Private=window.WorkspacePrivateKeyProtection,T=window.WorkspaceTlsSessionTransferUi;
  if(!R||!C||!Private||!T)return;
  const make=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n;};
  function directionTransport(frames,from,to){
    const segments=[];for(const f of frames){const p=typeof tcpParsedFrame==='function'?tcpParsedFrame(f):f.parsed;if(!p?.payload?.length||p.srcIp!==from.ip||Number(p.srcPort)!==Number(from.port)||p.dstIp!==to.ip||Number(p.dstPort)!==Number(to.port))continue;if(!Number.isInteger(p.sequence)||p.sequence<0||p.sequence>0xffffffff)throw Error('TCP序号缺失，不能唯一重组保护记录');if(segments.length>=65536)throw Error('本会话单方向TCP分段超过65536，未截取为完整记录');segments.push({sequence:(p.sequence+((p.flags&2)?1:0))>>>0,bytes:p.payload,frameIndex:f.index??null});}
    if(!segments.length)throw Error('缺少该方向TCP原始记录');const anchor=segments[0].sequence;for(const s of segments)s.position=((s.sequence-anchor+0x80000000)>>>0)-0x80000000;segments.sort((a,b)=>a.position-b.position);const first=segments[0].position,end=segments.reduce((n,s)=>Math.max(n,s.position+s.bytes.length),first);if(end-first>R.MAX)throw Error('TCP方向流跨度超过128MiB或跨越不明确的序号周期');const bytes=new Uint8Array(end-first),ranges=[];let cursor=0,retransmissionCount=0;
    for(const s of segments){const start=s.position-first;if(start>cursor)throw Error('TCP字节流有缺口，未填零冒充完整记录');const overlap=Math.min(s.bytes.length,cursor-start);if(overlap>0){retransmissionCount++;for(let i=0;i<overlap;i++)if(bytes[start+i]!==s.bytes[i])throw Error('TCP重传或重叠分段有冲突字节，不能任意采用第一份');}if(overlap<s.bytes.length){bytes.set(s.bytes.subarray(overlap),start+overlap);ranges.push({start:start+overlap,end:start+s.bytes.length,frameIndex:s.frameIndex});cursor=start+s.bytes.length;}}
    return{bytes,ranges,gapCount:0,sequenceUnavailable:false,conflictCount:0,retransmissionCount,overlapVerified:true};
  }
  function context(group){
    if(!group?.frames?.length)throw Error('缺少本会话原始捕获帧');const endpoints=tlsSessionEndpoints(group.frames),input={};
    for(const role of ['client','server'])input[role]=directionTransport(group.frames,endpoints[role],endpoints[role==='client'?'server':'client']);
    return input;
  }
  async function privateMaterial(source,password,certificate,check){
    const importer=window.WorkspaceProtocolPrivateMaterial;if(!importer)throw Error('协议私钥材料组件未加载。');
    const pub=C.describe(C.publicKey(certificate)),algorithm=pub.algorithm?.oid===C.O.rsa?'RSA':pub.algorithm?.oid===C.O.ec&&pub.algorithm?.curve===C.O.sm2?'SM2':null;
    if(!algorithm)throw Error('本入口仅使用实际捕获RSA或SM2加密证书对应的私钥。');
    return importer.open(source,password,{certificate,algorithm,check});
  }
  function backend(check){
    const V=window.WorkspaceEvidenceVerify,base=WorkspaceEvidenceVerifyUi.backend(()=>{try{check();return false;}catch{return true;}});
    return{...base,checkCancelled:check,
      async openPremaster(m){check();const r=await nativeCryptoEngineRequest({command:'datagramPremasterDecrypt',parameterSet:m.algorithm,purpose:m.protocol==='TLCP 1.1'?'tlcp-premaster':'tls-premaster',context:m.version.toString(16).padStart(4,'0'),certificate:cryptoEngineBase64(m.certificate),privateKey:cryptoEngineBase64(m.privateKey),ciphertext:cryptoEngineBase64(m.ciphertext)},60000,null);check();if(r.algorithm!==m.algorithm||r.certificateMatched!==true||r.trustChecked!==false||r.sessionAuthenticated!==false)throw Error('本地TCP预主密钥解封合同不一致');return cryptoEngineBytes(r.output,'实际TCP预主密钥');},
      async verifySignature(m){check();if(m.version===257){if(m.algorithm==='RSASSA-PKCS1-v1_5')return WorkspaceTlcpVerification.verifyRsa({kind:m.role,hash:m.hash,message:m.signedBytes,signature:m.signature,key:m.certificate},base);return V.verify({algorithm:'SM2',hash:'SM3',message:m.signedBytes,signature:m.signature,key:m.certificate,identity:new TextEncoder().encode('1234567812345678'),messageKind:'message',signatureFormat:'der'},base);}const pub=V.publicMaterial(m.certificate);return WorkspaceTlsVerification.verify({scheme:m.scheme,signedBytes:m.signedBytes,signature:m.signature,certificate:{summary:{spkiDer:pub.spki}}});},
      async gcmDecrypt(cipher,key,iv,data,aad,tag){check();if(cipher==='SM4')return sm4GcmDecrypt(key,iv,data,aad,tag);const k=await crypto.subtle.importKey('raw',key,'AES-GCM',false,['decrypt']);return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:aad,tagLength:128},k,concatByteArrays([data,tag])));},
      async ccmDecrypt(cipher,key,nonce,input,aad,tag,learningStep){check();const block=await createBlockCipher('AES-'+key.length*8,key);return OfflineCcm.decrypt({key,nonce,input,aad,tag,tagLength:tag.length,learningStep,encryptBlock:(_,v)=>block.encryptBlock(v)});},
      async cbcNoPadding(cipher,key,iv,data){const block=await createBlockCipher(cipher,key),out=new Uint8Array(data.length);let previous=iv;for(let p=0;p<data.length;p+=16){check();const value=await block.decryptBlock(data.slice(p,p+16));for(let i=0;i<16;i++)out[p+i]=value[i]^previous[i];previous=data.slice(p,p+16);}return out;}
    };
  }
  const modelFields=(o,keys,label)=>{if(!o||typeof o!=='object'||Array.isArray(o)||Object.keys(o).some(k=>!keys.includes(k)))throw Error(label+'含未知字段或格式错误');};
  function validateModel(m,row){
    modelFields(m,['version','keyText','password','file','open','result','historical','status'],'TCP私钥工作区');
    if(m.version!==1||typeof m.keyText!=='string'||m.keyText.length>262144||typeof m.password!=='string'||m.password.length>1024||typeof m.status!=='string'||m.status.length>4096||typeof m.open!=='boolean'||typeof m.historical!=='boolean')throw Error('TCP私钥工作区版本、字段或长度错误');
    if(m.file!==null){modelFields(m.file,['name','type','lastModified','bytes'],'TCP私钥文件');if(typeof m.file.name!=='string'||m.file.name.length>4096||typeof m.file.type!=='string'||m.file.type.length>256||!Number.isFinite(m.file.lastModified)||!(m.file.bytes instanceof Uint8Array)||!m.file.bytes.length||m.file.bytes.length>128*1024)throw Error('TCP私钥文件元数据或原字节错误');}
    if(m.result!==null){R.validateResult(m.result);if(row?.tlsDetail&&(row.tlsDetail.datagram||row.tlsDetail.protocolVersion!==m.result.protocol))throw Error('TCP保存结果与所属会话版本不一致');}
    return true;
  }
  function eachModel(analyses,visit){if(analyses===undefined||analyses===null)return;const seen=new WeakSet();for(const a of Object.values(analyses)){if(!a||typeof a!=='object')continue;for(const rows of [a.rows,a.filteredRows]){if(!Array.isArray(rows))continue;for(const row of rows){const m=row?.tlsDetail?.tcpPrivateRecovery;if(Object.hasOwn(row?.tlsDetail||{},'tcpPrivateRecovery')){if(!m||typeof m!=='object')throw Error('TCP私钥工作区结构错误');if(!seen.has(m)){seen.add(m);visit(m,row);}}}}}}
  function validateAnalyses(analyses){eachModel(analyses,validateModel);return true;}
  function restoreAnalyses(analyses){validateAnalyses(analyses);eachModel(analyses,m=>{if(m.result){m.historical=true;m.status='已恢复保存的历史核验结果；未重新执行密码运算。';}});}
  function mount({row,group,host,isCurrent=()=>host.isConnected}){
    if(!row?.tlsDetail||row.tlsDetail.datagram||!['TLS 1.2','TLCP 1.1'].includes(row.tlsDetail.protocolVersion)||!group?.frames)return null;
    const m=row.tlsDetail.tcpPrivateRecovery||(row.tlsDetail.tcpPrivateRecovery={version:1,keyText:'',password:'',file:null,open:false,result:null,historical:false,status:''});validateModel(m,row);const box=make('details',undefined,'tls-session-transfer protocol-evidence-section');box.dataset.tcpPrivateRecovery='';box.open=!!m.open;box.append(make('summary','使用服务端私钥核验完整握手'));host.append(box);
    const form=make('div',undefined,'ike-simple-form ike-fields');const add=(label,control)=>{const l=make('label');l.append(make('span',label),control);form.append(l);};
    const file=make('input');file.type='file';file.accept='.pem,.key,.der,.p8,.p12,.pfx,application/octet-stream';file.dataset.tcpPrivateFile='';const fileBox=make('span'),name=make('span',m.file?.name||'尚未选择文件','cr-note'),remove=make('button','清除所选文件','small-button');remove.type='button';fileBox.append(file,name,remove);add('服务端加密私钥文件',fileBox);
    const key=make('textarea');key.dataset.tcpPrivateKey='';key.rows=4;key.maxLength=262144;key.value=m.keyText;key.autocomplete='off';key.spellcheck=false;add('或粘贴私钥（PEM / Hex / Base64）',key);
    const password=make('input');password.type='password';password.dataset.tcpPrivatePassword='';password.value=m.password;password.maxLength=1024;password.autocomplete='off';add('私钥或PFX口令（需要时填写）',password);box.append(form,make('p','自动采用本会话的算法、证书和原始握手。双方Finished及适用签名数学核验均通过后显示密钥和明文。','cr-note'));
    const status=make('p',m.status||'提供与捕获加密证书匹配的服务端私钥后执行。','operation-status');status.dataset.tcpPrivateStatus='';status.dataset.statusTone=m.result?'history':'neutral';status.setAttribute('role','status');status.setAttribute('aria-live','polite');box.append(status);
    const actions=make('div',undefined,'cr-actions'),run=make('button','核验握手并解密记录','small-button primary-button'),cancel=make('button','取消','small-button');run.type=cancel.type='button';run.dataset.tcpPrivateRun='';cancel.dataset.tcpPrivateCancel='';cancel.hidden=true;actions.append(run,cancel);box.append(actions);const result=make('div');result.dataset.tcpPrivateResult='';box.append(result);
    let revision=0,fileRevision=0,job=null,disposed=false;const alive=()=>!disposed&&box.isConnected&&isCurrent();
    const show=()=>{result.replaceChildren();if(!m.result)return;const r=m.result;result.append(make('p',(m.historical?'保存的历史结果；':'')+'双方Finished、记录认证和适用签名数学核验通过。','cr-note'),make('p',`${r.protocol} · 0x${r.suite.toString(16).padStart(4,'0')} · ${r.records.length}条认证记录 · ${r.extendedMasterSecret?'EMS':'传统master派生'}`));
      const keys=make('details'),summary=make('summary','查看派生密钥与Finished详细结果');keys.append(summary);keys.addEventListener('toggle',()=>{if(keys.open&&keys.children.length===1){const pre=make('pre',JSON.stringify({derivation:r.derivation,finished:r.finished,signatures:r.signatures,certificateChain:r.certificateChain,trust:r.trust},null,2),'ev-output');keys.append(pre);}});result.append(keys);
      const select=make('input');select.type='number';select.min='1';select.max=String(r.records.length);select.value='1';select.dataset.tcpPrivateRecord='';const label=make('label','查看认证记录序号 ');label.append(select);const pre=make('pre',undefined,'ev-output');const draw=()=>{const n=Number(select.value)-1,a=r.records[n];pre.textContent=a?`${a.role} · ${a.type} · seq=${a.sequence} · ${a.plaintextBytes}字节\n${C.hex(a.plaintext)}`:'请选择有效的记录序号';};select.oninput=draw;result.append(label,pre);draw();};show();
    const notify=()=>document.dispatchEvent(new CustomEvent('workspace:protocol-evidence-updated',{detail:{row}}));
    const changed=()=>{revision++;job?.controller.abort();m.keyText=key.value;m.password=password.value;m.historical=!!m.result;m.status=m.result?'输入已改变，当前保留上一次有效结果。':'输入已改变，请执行核验。';status.textContent=m.status;status.dataset.statusTone=m.result?'history':'neutral';notify();};key.oninput=changed;password.oninput=changed;remove.onclick=()=>{fileRevision++;m.file=null;file.value='';name.textContent='尚未选择文件';changed();};
    file.onchange=async()=>{const n=++fileRevision;changed();const f=file.files?.[0];if(!f)return;try{if(f.size>128*1024)throw Error('私钥或PFX文件最多128KiB');const bytes=new Uint8Array(await f.arrayBuffer());if(n!==fileRevision||!alive())return;m.file={name:f.name,type:f.type,lastModified:f.lastModified,bytes};name.textContent=f.name;changed();}catch(error){if(alive()){status.dataset.statusTone='error';status.textContent=error.message;}}};
    box.addEventListener('toggle',()=>{if(alive())m.open=box.open;});cancel.onclick=()=>job?.controller.abort();
    run.onclick=async()=>{job?.controller.abort();const current={controller:new AbortController(),revision,token:WorkspaceLearning?.start(state.activePage,'tcp-private-recovery'),pageId:state.activePage};job=current;const check=()=>{if(!alive()||job!==current||revision!==current.revision||current.controller.signal.aborted)throw new DOMException('材料、页面或任务已改变','AbortError');};run.disabled=true;cancel.hidden=false;status.dataset.statusTone='running';status.textContent='正在匹配证书、核验记录和双方Finished…';let material;
      try{const input=context(group),plan=R.inspect(input);check();material=await privateMaterial(m.file?m.file.bytes:key.value,password.value,plan.certificate,check);check();const r=await R.verify(input,{privateKey:material.der},{...backend(check),signal:current.controller.signal,initialSteps:material.steps,onStep:step=>{check();WorkspaceLearning?.step(current.pageId,step,current.token);}});check();WorkspaceLearning?.complete(current.pageId,current.token,{text:'TCP双方Finished和适用签名数学核验通过；证书链及信任未检查'},null);m.result=r;m.historical=false;m.status='双方Finished及记录认证通过；密钥、明文和分项结论见下方。';status.textContent=m.status;status.dataset.statusTone='success';show();}
      catch(error){WorkspaceLearning?.complete(current.pageId,current.token,null,error);if(alive()&&job===current){m.historical=!!m.result;m.status=(error.name==='AbortError'?'已取消，未采用候选结果。':(String(error.message||'').trim()||'私钥解封或会话核验失败，请核对口令、私钥与捕获材料。'))+(m.result?' 上一次有效结果已保留。':'');status.textContent=m.status;status.dataset.statusTone=error.name==='AbortError'?'cancelled':'error';}}
      finally{material?.der.fill(0);if(job===current){job=null;run.disabled=false;cancel.hidden=true;notify();}}};
    const observer=new MutationObserver(()=>{if(!box.isConnected){job?.controller.abort();observer.disconnect();}});observer.observe(document.body,{childList:true,subtree:true});return{dispose(){disposed=true;job?.controller.abort();observer.disconnect();}};
  }
  function evidenceFor(row){
    const m=row?.tlsDetail?.tcpPrivateRecovery;if(!m)return null;const r=m.result;
    return {historical:!!m.historical,status:m.status,handshake:r?{schema:r.schema,authenticated:r.handshakeAuthenticated===true,finishedVerified:r.finishedVerified===true,recordAuthenticated:r.recordAuthentication===true,recordCount:r.records?.length||0,certificateChain:'not-evaluated',trust:'not-evaluated',
      finished:Object.fromEntries(['client','server'].map(role=>[role,{verified:typeof r.finished?.[role]?.verified==='boolean'?r.finished[role].verified:null,status:r.finished?.[role]?.status||'pending'}])),
      signatures:(r.signatures||[]).map(s=>({role:s.role,type:s.type,status:s.status,verified:typeof s.verified==='boolean'?s.verified:null,note:String(s.note||'').slice(0,512)}))}:null};
  }
  window.WorkspaceTlsPrivateRecoveryUi=Object.freeze({mount,context,privateMaterial,backend,directionTransport,validateAnalyses,restoreAnalyses,evidenceFor});
  window.WorkspaceTlsSessionTransferUi=Object.freeze({...T,mount(options){const original=T.mount(options),extra=mount(options);return original||extra?{dispose(){original?.dispose();extra?.dispose();}}:null;}});
})();

