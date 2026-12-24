/* Extend the existing timestamp page, retaining offline structure-only use.
 * The bundled CMS command is the sole production signature-verification path. */
(() => {
  'use strict';
  const core=globalThis.WorkspaceTimestampVerification;
  if(!core)throw Error('时间戳签名核验模块未加载。');
  const id='timestamp',modeId='timestampVerificationMode';
  const ownedFields=['input','original','timestampRequest','timestampSignerCertificate','timestampSm9MasterPublic'];
  const modes=['结构与原文摘要','结构、摘要与TSA签名'];
  const labels={tokenStructure:'令牌结构（本次支持范围）',signedContentType:'签名内容类型',signedContentDigest:'内嵌TSTInfo签名摘要',
    signerCertificateBinding:'ESS签名证书绑定',tsaCertificatePurpose:'TSA证书用途与签发时有效期',tsaName:'TSA名称绑定',
    requestBinding:'请求响应绑定',messageImprintBinding:'时间戳对精确原始数据的摘要绑定',responseFreshness:'响应新鲜度',reviewTimeWindow:'指定复核时间与genTime',tokenExtensions:'令牌扩展',tsaSignature:'TSA签名密码学验证',
    certificateTrust:'证书链与信任锚',revocation:'证书撤销状态'};
  const configFor=toolConfigFor;
  toolConfigFor=function(pageId){
    const c=configFor(pageId);if(pageId!==id||!c)return c;
    const dataField=(fieldId,title,note)=>specField(fieldId,title,'粘贴Hex、Base64或PEM，也可上传文件',note,
      {segments:['十六进制','Base64','PEM'],active:'十六进制',required:false,extraActions:[['upload-file','上传文件']],accept:'*/*'});
    return {...c,fields:[...c.fields,
      selectField(modeId,'本次核验范围',modes,modes[0],'结构解析可离线使用；TSA签名需要配套原生密码引擎。证书链和撤销状态单独说明。'),
      dataField('timestampRequest','原始时间戳请求（可选）','提供TimeStampReq后核对MessageImprint、策略、nonce和certReq，不根据时间相近猜测请求。'),
      dataField('timestampSignerCertificate','外部TSA签名证书（可选）','当令牌未内嵌证书时提供。若令牌已带签名证书，则两者必须完全相同；提供证书不自动建立信任。'),
      dataField('timestampSm9MasterPublic','SM9签名主公钥（仅SM9令牌需要）','提供SM9标准ASN.1签名主公钥；不以SM2/RSA证书代替。核验SM9数学签名，不自动建立标识与TSA证书信任。')
    ]};
  };
  const page=()=>typeof document==='undefined'?null:document.querySelector('.tool-page[data-tool-id="timestamp"]');
  const output=e=>!!e?.closest?.('[data-field-id="result"], .timestamp-analysis-panel, .wp-compare-panel');
  const revisions=new WeakMap();let sequence=0;
  const sourceFile=(field,p)=>globalThis.WorkspaceProductivity?.getInputFile?.(id,field)?.file||
    globalThis.WorkspaceEvidencePolicyUi?.sourceFile?.(id,field)||
    p?.querySelector(`[data-field-id="${field}"] input[type=file]`)?.files?.[0]||null;
  function uploadedPem(bytes,sm9=false){
    // Only an explicit PEM boundary selects text decoding. DER bytes are never
    // trimmed, interpreted as UTF-8, or selected by an untrusted filename.
    let at=bytes[0]===239&&bytes[1]===187&&bytes[2]===191?3:0;
    const space=b=>[9,10,11,12,13,32].includes(b);
    while(at<bytes.length&&space(bytes[at]))at++;
    if(![45,45,45,45,45].every((b,i)=>bytes[at+i]===b))return bytes;
    let text;
    try{text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);}
    catch{throw Error('上传的PEM材料不是有效UTF-8/ASCII文本。');}
    if(text.charCodeAt(0)===0xfeff)text=text.slice(1);
    const match=/^[\t\n\v\f\r ]*-----BEGIN ([A-Z0-9 ]+)-----[\t\n\v\f\r ]*([A-Za-z0-9+/=\t\n\v\f\r ]+)-----END \1-----[\t\n\v\f\r ]*$/.exec(text);
    const allowed=sm9?['SM9 SIGN MASTER PUBLIC KEY','SM9 MASTER PUBLIC KEY','PUBLIC KEY']:['CERTIFICATE'];
    if(!match||!allowed.includes(match[1]))throw Error(sm9?'SM9主公钥文件必须是单个完整的SM9 SIGN MASTER PUBLIC KEY、SM9 MASTER PUBLIC KEY或PUBLIC KEY PEM；内容仍须为SM9标准主公钥ASN.1。':'外部TSA证书文件必须是单个完整CERTIFICATE PEM；不接受证书链、其他标签或附加文本。');
    const encoded=match[2].replace(/[\t\n\v\f\r ]/g,'');
    if(!encoded||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded))throw Error('PEM材料的Base64长度或填充无效。');
    const binary=atob(encoded);
    if(btoa(binary)!==encoded)throw Error('PEM材料的Base64填充位不规范。');
    return Uint8Array.from(binary,c=>c.charCodeAt(0));
  }
  async function optionalBytes(field,p){
    try{
      const f=sourceFile(field,p);
      if(f){
        if(f.size===0)throw Error('已上传的时间戳请求/证书/主公钥为空文件，请提供完整材料或移除上传。');
        if(f.size>4*1024*1024)throw Error('时间戳请求/证书/主公钥不能超过4 MiB。');
        const bytes=new Uint8Array(await f.arrayBuffer());
        return field==='timestampSignerCertificate'?uploadedPem(bytes):field==='timestampSm9MasterPublic'?uploadedPem(bytes,true):bytes;
      }
      const result=bytesFromField(field);if(!(result instanceof Uint8Array))throw Error('时间戳材料解码结果不是字节。');return new Uint8Array(result);
    }catch(e){if(e&&typeof e==='object')e.fieldId ||= field;throw e;}
  }
  function ownership(){
    const owner=page(),job=++sequence,revision=owner?revisions.get(owner)||0:0;
    const controls=owner?[...owner.querySelectorAll('input,select,textarea')].filter(e=>!output(e)):[];
    const states=controls.map(e=>[e,e.value,e.checked,[...(e.files||[])]]);
    const segments=owner?[...owner.querySelectorAll('.segment')].filter(e=>!output(e)):[];
    const formats=segments.map(e=>[e,e.className,e.getAttribute('aria-selected')]);
    const files=ownedFields.map(f=>sourceFile(f,owner));
    const observer=owner&&typeof MutationObserver==='function'?new MutationObserver(records=>record(records)):null;
    let changed=false;
    function record(records){if(records.some(r=>!output(r.target)&&(r.type==='attributes'?r.target.matches?.('.segment'):[...r.addedNodes,...r.removedNodes].some(n=>n.nodeType===1&&!output(n)&&(n.matches?.('input,select,textarea,.segment,option')||n.querySelector?.('input,select,textarea,.segment,option'))))))changed=true;}
    const parent=owner?.parentNode;
    const detached=records=>{if(records.some(r=>[...r.removedNodes].some(n=>n===owner||n.contains?.(owner))))changed=true;};
    const lifecycle=parent&&typeof MutationObserver==='function'?new MutationObserver(detached):null;
    lifecycle?.observe(parent,{childList:true,subtree:true});
    observer?.observe(owner,{childList:true,subtree:true,attributes:true,attributeFilter:['class','aria-selected']});
    const current=()=>{
      if(observer)record(observer.takeRecords());if(lifecycle)detached(lifecycle.takeRecords());
      return job===sequence&&!changed&&(!owner||(owner.isConnected&&page()===owner&&(revisions.get(owner)||0)===revision&&
        states.every(([e,v,c,fs])=>e.isConnected&&e.value===v&&e.checked===c&&[...(e.files||[])].length===fs.length&&fs.every((f,i)=>e.files[i]===f))&&
        formats.every(([e,c,s])=>e.isConnected&&e.className===c&&e.getAttribute('aria-selected')===s)&&
        files.every((f,i)=>f===sourceFile(ownedFields[i],owner))));
    };
    return {owner,current,close:()=>{observer?.disconnect();lifecycle?.disconnect();}};
  }
  const previous=computeTimestampResult;
  function gbAnalysis(analysis,parsed){
    if(!parsed||parsed.family==='RFC3161')return false;
    analysis.typeName=`GB/T20520-2025 ${parsed.family}时间戳${analysis.response?'响应':'令牌'}`;
    analysis.tstInfo=timestampParseTstInfoNode(parsed.tst.node,{});
    analysis.signedData={version:parsed.family==='SM2'?'1':'2',digestAlgorithms:[{oid:parsed.digest.oid,name:parsed.digest.name}],eContentTypeOid:parsed.contentTypeOid,eContentTypeName:'TSTInfo内容',certificateCount:parsed.certificateCount,crlCount:0,signerInfoCount:1,signerAlgorithms:[parsed.family],tstInfo:analysis.tstInfo};
    analysis.contentInfo={contentTypeOid:parsed.family==='SM2'?core.OIDS.sm2Signed:core.OIDS.sm9Signed,contentTypeName:`${parsed.family} SignedData`,signedData:analysis.signedData,tstInfo:analysis.tstInfo};
    // The old generic view does not recognize GM SignedData. Replace only
    // that failed recognition after the strict new parser has checked it.
    analysis.checks=analysis.checks.filter(c=>c.name!=='成功响应携带令牌');
    if(analysis.response)analysis.checks.push(timestampCheck('成功响应携带令牌',true,'已通过国密容器与TSTInfo v2严格解析。'));
    analysis.checks.push(timestampCheck('国密时间戳容器与版本',true,`${parsed.family} SignedData；TSTInfo v2。`));
    return true;
  }
  computeTimestampResult=async function(){
    const selected=activeOption(modeId)||modes[0];if(!modes.includes(selected))throw Error('请选择有效的时间戳核验范围。');
    if(selected===modes[0]&&!globalThis.WorkspaceEvidencePolicyUi){let gb=false;try{gb=core.parseToken(timestampInputBytes()).family!=='RFC3161';}catch{}if(!gb)return previous.apply(this,arguments);}
    const review=globalThis.WorkspaceEvidencePolicyUi?.begin(id);
    const state=ownership(),aborted=()=>Object.assign(Error('时间戳材料、编码或页面已变化，未采用旧核验结果。'),{name:'AbortError'});
    const assertCurrent=()=>{if(!state.current())throw aborted();};
    try{
      // Copy every material at operation start; no reread after awaiting a user edit.
      const input=new Uint8Array(timestampInputBytes()), original=new Uint8Array(timestampOriginalBytes());
      const [baseline,request,certificate,masterPublic]=await Promise.all([previous.apply(this,arguments),
        selected===modes[0]?new Uint8Array():optionalBytes('timestampRequest',state.owner),selected===modes[0]?new Uint8Array():optionalBytes('timestampSignerCertificate',state.owner),selected===modes[0]?new Uint8Array():optionalBytes('timestampSm9MasterPublic',state.owner)]);assertCurrent();
      let parsed;try{parsed=core.parseToken(input,certificate);}catch{}
      if(gbAnalysis(baseline.timestampAnalysis,parsed)){await timestampApplyOriginalVerification(baseline.timestampAnalysis,original);assertCurrent();}
      if(selected===modes[0]){
        const a=baseline.timestampAnalysis;
        if(review&&a?.tstInfo?.genTime){
          // The existing parser retains the signed fractional digits. Read the
          // same token through the strict parser rather than rounding genTime.
          let parsed;try{parsed=core.parseToken(input,certificate).tst.genTime;}catch{try{parsed=core.parseTstInfo(input).genTime;}catch{parsed=null;}}
          if(!parsed)a.checks.push(timestampReview(labels.reviewTimeWindow,'无法从本次严格支持的令牌/TSTInfo结构提取原始genTime，未执行指定时间核对。'));
          if(parsed){const w=WorkspaceEvidencePolicy.timestampWindow(parsed,review.policy);a.checks.push(timestampCheck(labels.reviewTimeWindow,w.verified,w.detail));timestampRefreshOverall(a);}
        }
        if(review)await WorkspaceEvidencePolicyUi.record(id,parsed?.family==='RFC3161'?'RFC3161-structure':'GB20520-structure',review,{response:input,original,request,certificate,masterPublic},a);assertCurrent();
        return {...baseline,statusType:a.overall==='不通过'?'error':'warn',statusMessage:a.overall==='不通过'?
          '时间戳结构/摘要核对发现失败项；TSA签名、信任及请求绑定未形成结论。':
          '时间戳结构/摘要核对已完成；TSA签名、信任及请求绑定未形成结论。'};
      }
      const verification=await core.verify(input,{
        hash:async(h,a)=>{
          const digest=await computeHashDigestBytes(h,a);assertCurrent();
          if(!(digest instanceof Uint8Array))throw Error('摘要模块必须返回字节数组；未强制转换其他类型。');
          return new Uint8Array(digest);
        },
        verifyCms:async (cms,context={})=>{
          assertCurrent();const r=await nativeCryptoEngineRequest(context.family==='SM2'?{command:'timestampVerify2025',parameterSet:'SM2',signature:cryptoEngineBase64(cms)}:{command:'pkcs7Verify',signature:cryptoEngineBase64(cms),detached:false});assertCurrent();
          if(typeof r?.verified!=='boolean')throw Error('原生引擎返回值缺少布尔verified，未采用结果。');
          // No truthiness conversion, no stale plaintext, no fallback engine.
          if(!r.verified)return {verified:false,detail:r.detail||'原生CMS验签失败。'};
          if(typeof r.content!=='string')throw Error('原生验签未返回内嵌TSTInfo。');
          return {verified:true,signers:r.signers,content:new Uint8Array(cryptoEngineBytes(r.content,'已验签TSTInfo'))};
        },
        verifySm9:async(cms,context)=>{
          assertCurrent();const r=await nativeCryptoEngineRequest({command:'timestampVerify2025',parameterSet:'SM9',signature:cryptoEngineBase64(cms),masterPublic:cryptoEngineBase64(context.masterPublic)});assertCurrent();
          if(typeof r?.verified!=='boolean')throw Error('SM9原生验签未返回布尔verified。');
          if(!r.verified)return {verified:false,detail:r.detail||'SM9时间戳签名验证失败。'};
          if(typeof r.content!=='string')throw Error('SM9原生验签未返回内嵌TSTInfo。');
          return {verified:true,signers:r.signers,content:new Uint8Array(cryptoEngineBytes(r.content,'SM9已验签TSTInfo'))};
        }
      },{request,certificate,masterPublic,...(original.length||sourceFile('original',state.owner)?{original}:{}),...(review?{reviewPolicy:review.policy}:{}),cancelled:()=>!state.current()});assertCurrent();
      const a=baseline.timestampAnalysis;if(!a||!Array.isArray(a.checks))throw Error('原时间戳分析结果结构无效。');
      // Replace the old blanket "TSA not executed" scope note, retaining all
      // independent structure/imprint checks, including failures.
      a.checks=a.checks.filter(c=>c.name!=='核验范围');
      for(const c of verification.checks)a.checks.push(c.status==='passed'?timestampCheck(labels[c.id]||c.id,true,c.detail):
        c.status==='failed'?timestampCheck(labels[c.id]||c.id,false,c.detail):timestampReview(labels[c.id]||c.id,c.detail));
      a.tsaVerification=verification;
      if(review)await WorkspaceEvidencePolicyUi.record(id,verification.profile||'timestamp',review,{response:input,original,request,certificate,masterPublic},verification,{originalVerification:baseline.timestampAnalysis?.originalVerification||null});assertCurrent();
      const statusFor=key=>verification.checks.find(c=>c.id===key)?.status||'not-executed';
      a.verification={...a.verification,tsaSignature:statusFor('tsaSignature'),signerCertificateBinding:statusFor('signerCertificateBinding'),
        requestBinding:statusFor('requestBinding'),certificateTrust:'not-executed',trusted:null};
      timestampRefreshOverall(a);
      const failed=verification.overall==='failed'||a.overall==='不通过';
      const executionError=verification.checks.some(c=>c.status==='execution-error');
      const signaturePassed=statusFor('tsaSignature')==='passed';
      return {...baseline,timestampAnalysis:a,statusType:failed||executionError?'error':'warn',statusMessage:failed?
        '时间戳核验发现失败项，查看分项结果。':executionError?
        '时间戳核验未完成：引擎执行异常；不能据此判断签名不匹配，请查看分项结果。':!signaturePassed?
        '本次TSA签名核验未完整执行，请查看缺少或未支持的材料；尚未得出签名结论。':
        '已完成可执行的TSA签名与绑定核对；证书链、信任及撤销尚未验证。'};
    }catch(e){assertCurrent();throw e;}finally{state.close();}
  };
  const format=timestampFormatAnalysis;
  timestampFormatAnalysis=function(a){
    const text=format(a);if(!a.tsaVerification)return text;
    // Original formatter may retain a generic recommendation; do not silently
    // remove it. Append authoritative, per-check results with a distinct title.
    return text+`\n\nTSA签名与绑定分项（${a.tsaVerification.profile||'RFC3161 / GB/T20520-2025'}）：\n`+a.tsaVerification.checks.map(c=>
      `${labels[c.id]||c.id}：${({passed:'通过',failed:'不通过',unsupported:'未支持', 'execution-error':'执行异常（未得出验证结论）', 'not-provided':'未提供', 'not-executed':'未执行'})[c.status]||c.status}；${c.detail}`).join('\n')+
      '\n综合信任：未建立。密码学签名通过不等于证书链、历史撤销或可信时间源已经验证。';
  };
  if(typeof document==='undefined')return;
  function sync(){const p=page();if(!p)return;const enabled=activeOption(modeId)===modes[1];for(const f of ['timestampRequest','timestampSignerCertificate','timestampSm9MasterPublic']){const e=p.querySelector(`[data-field-id="${f}"]`);if(e)e.hidden=!enabled;}}
  const edit=e=>{const p=e.target.closest?.('.tool-page[data-tool-id="timestamp"]');if(!p||output(e.target))return;revisions.set(p,(revisions.get(p)||0)+1);};
  document.addEventListener('input',edit,true);document.addEventListener('change',e=>{edit(e);sync();},true);
  document.addEventListener('click',e=>{if(e.target.closest?.('.segment')||['clear','clean'].includes(e.target.closest?.('[data-run]')?.dataset.run))edit(e);},true);
  const host=document.getElementById('content');if(host)new MutationObserver(sync).observe(host,{childList:true,subtree:true});sync();
})();
