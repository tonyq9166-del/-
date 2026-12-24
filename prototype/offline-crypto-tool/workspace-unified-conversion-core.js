/* Source -> typed material inventory -> destination. No extension-name guessing.
 * Every excluded object and container metadata is recorded in a sidecar manifest.
 */
(function(scope){
  'use strict';
  const C=scope.WorkspaceCertificateConversion,S=scope.WorkspaceStandardKeyFormats,A=scope.WorkspaceAdditionalKeyFormats,R=scope.WorkspacePrivateKeyProtection;
  const enc=new TextEncoder();
  const check=(ok,m)=>{if(!ok)throw Error(m);};
  const sources=Object.freeze(['auto','standard','pfx','jks','bks','jceks','bcfks','encrypted-pem','jwk','ssh-public','openssh-private','ppk','cose','raw-sm2','sm2-envelope']);
  const targets=Object.freeze(['objects','certificates','p7b','pfx','jks','bks','jceks','bcfks','pkcs8','traditional','jwk','ssh-public','openssh-private','openssh-encrypted','ppk-v2','ppk-v3','ppk-v2-encrypted','ppk-v3-encrypted','traditional-pem-aes256','pkcs12-pbe-3des','pkcs8-scrypt-aes256','cose','spki','raw-sm2','sm2-envelope',...Object.keys(R.profiles)]);
  const privateKind=kind=>['private-key','ec-private-key','rsa-private-key'].includes(kind);
  const wipe=files=>{for(const f of files){if(f.data instanceof Uint8Array)f.data.fill(0);f.data='';}};
  function typed(der,extra={}){return {kind:C.describe(der).kind,der,...extra};}
  function binary(input,format){if(format==='hex')return C.unhex(C.decodeTextFile(input));if(format==='base64')return C.unbase64(C.decodeTextFile(input));check(input instanceof Uint8Array&&format==='auto','二进制容器请上传文件，或明确选择Hex/Base64。');return new Uint8Array(input);}
  function sequenceOrPem(input){
    try{return C.parse(input);}catch(error){
      try{if(/-----BEGIN [A-Za-z0-9][A-Za-z0-9 .#/_+-]*-----/i.test(C.decodeTextFile(input)))return null;}catch{}
      throw error;
    }
  }
  function integerValue(node){if(node?.tag!==2||!node.value.length||node.value[0]&128)return null;let value=0;for(const b of node.value){value=value*256+b;if(value>0xffffffff)return null;}return value;}
  function canonicalOid(node){try{return node?.tag===6?C.hex(C.canonicalize(node.raw)):null;}catch{return null;}}
  function detect(input,format){let a=input;if(format==='hex'||format==='base64')a=binary(input,format);if(a instanceof Uint8Array){if(a.length>=4&&new DataView(a.buffer,a.byteOffset,4).getUint32(0)===0xfeedfeed)return 'jks';if(new TextDecoder().decode(a.subarray(0,15))==='openssh-key-v1\0')return 'openssh-private';if(a.length&&((a[0]>>5)===5))return 'cose';if(a.length&&a[0]===48){const r=sequenceOrPem(a);if(!r)return 'standard';const ns=r.children;if(integerValue(ns[0])===3&&ns[1]?.tag===48&&canonicalOid(ns[1].children[0])==='06092a864886f70d010701')return 'pfx';return 'standard';}if(new TextDecoder().decode(a.subarray(0,24)).startsWith('PuTTY-User-Key-File-'))return 'ppk';}const s=C.decodeTextFile(a).trimStart();if(/^PuTTY-User-Key-File-/.test(s))return 'ppk';if(scope.WorkspaceLegacyKeyProtection?.looksEncryptedPem(s))return 'encrypted-pem';if(s.startsWith('-----BEGIN OPENSSH PRIVATE KEY-----'))return 'openssh-private';if(s.startsWith('{'))return 'jwk';if(/^(ssh-rsa|ssh-ed25519|ecdsa-sha2-)/.test(s))return 'ssh-public';if(/-----BEGIN [A-Za-z0-9][A-Za-z0-9 .#/_+-]*-----/i.test(s))return 'standard';if(/^(?:(?:[^\s"]|"(?:[^"\\]|\\.)*")+[ \t]+)?(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-)/.test(s.split(/\r\n|\r|\n/).find(line=>line.trim()&&!line.trimStart().startsWith('#'))?.trimStart()||''))return 'ssh-public';throw Error('无法无歧义识别来源；请选择源格式与字节表示，不根据扩展名猜测。');}
  // Detection and execution must use the same file-text boundary. This never
  // applies to binary keystores, COSE material, raw scalars or password fields.
  const decodedText=(data,format)=>C.decodeTextFile(['hex','base64'].includes(format)?binary(data,format):data);
  function openSshInput(data,format){
    const input=['hex','base64'].includes(format)?binary(data,format):data;
    const magic='openssh-key-v1\0';
    if(input instanceof Uint8Array&&Array.from(magic).every((c,i)=>input[i]===c.charCodeAt(0)))return input;
    return C.decodeTextFile(input);
  }
  function detectSource(input,format){const a=['hex','base64'].includes(format)?binary(input,format):input;if(a instanceof Uint8Array&&a.length>=4&&new DataView(a.buffer,a.byteOffset,4).getUint32(0)===0xcececece)return 'jceks';if(a instanceof Uint8Array&&a.length>=34){const v=new DataView(a.buffer,a.byteOffset,a.length),version=v.getUint32(0),saltLength=v.getUint32(4);if(version<=2&&saltLength>0&&saltLength<=64&&12+saltLength+21<=a.length)return 'bks';}
    if(a instanceof Uint8Array&&a[0]===48){const root=sequenceOrPem(a);if(!root)return 'standard';const n=root.children,encrypted=n[0],mac=n[1];if(n.length===2&&encrypted?.tag===48&&encrypted.children.length===2&&encrypted.children[0]?.tag===48&&encrypted.children[0].children[0]?.tag===6&&C.hex(encrypted.children[0].children[0].value)==='2a864886f70d01050d'&&encrypted.children[1]?.tag===4&&mac?.tag===48&&mac.children.length===3&&mac.children[0]?.tag===48&&mac.children[1]?.tag===48&&mac.children[2]?.tag===4)return 'bcfks';}
    return detect(input,format);}
  const privateTargets=new Set(['ppk-v2','ppk-v3','ppk-v2-encrypted','ppk-v3-encrypted','pkcs8','traditional','openssh-private','openssh-encrypted','traditional-pem-aes256','pkcs12-pbe-3des','pkcs8-scrypt-aes256','raw-sm2','sm2-envelope',...Object.keys(R.profiles)]);
  function keySelection(inventory,target){
    let selected=inventory.filter(x=>privateKind(x.kind)||x.kind==='public-key'||x.kind==='rsa-public-key');
    if(privateTargets.has(target))selected=selected.filter(x=>privateKind(x.kind));
    else if(!selected.length)selected=inventory.filter(x=>{
      if(x.kind==='certificate')return true;
      if(!['request','unknown'].includes(x.kind))return false;
      try{C.publicKeyDetails(x.der);return true;}catch{return false;}
    });
    return selected;
  }
  // Metadata is never guessed or flattened across different source stores.
  function metadataPlan(items,sources,target){
    const stores=sources.filter(s=>s.type==='bcfks'&&Object.hasOwn(s.container||{},'comment'));
    const values=new Set(stores.map(s=>s.container.comment));
    const retainStore=items.length>0&&target==='bcfks'&&values.size===1;
    const records=stores.map(s=>({scope:'store',source:s.source,comment:s.container.comment,disposition:retainStore?'target-and-manifest':'manifest-only',reason:retainStore?'保留库级注释':!items.length?'空库未生成目标文件，注释保存在清单。':target==='bcfks'?'多个来源的库级注释不同，分别保存在清单，不合并或覆盖。':'目标不承载BCFKS库级注释，原文保存在清单。'}));
    for(const [i,x]of items.entries())if(Object.hasOwn(x,'comment'))records.push({scope:'entry',source:x.source,alias:x.alias,object:i+1,comment:x.comment,disposition:target==='bcfks'?'target-and-manifest':'manifest-only',reason:target==='bcfks'?'保留条目注释':'条目注释原文保存在转换清单。'});
    return {records,storeOptions:retainStore?{comment:stores[0].container.comment}:{}};
  }
  const isEmptyStore=sources=>sources.length>0&&sources.every(s=>s.objects===0&&(s.type==='pfx'?s.integrity?.status==='verified':['jks','jceks','bks','bcfks'].includes(s.type)&&s.container?.integrity==='verified'));
  // Uses the inventory decoded by execute(), never extension names or a second
  // parser. The plan contains metadata only and cannot be used as an export.
  function planInventory(items,inventory,request,sourceMetadata){
    const target=request.target,container=['pfx','jks','bks','jceks','bcfks'].includes(target);
    const keyTarget=!container&&!['objects','certificates','p7b'].includes(target);
    const selected=new Set(keyTarget?keySelection(inventory,target):[]),originals=new Set(items);
    const notes=[],blockers=[],conditions=[],empty=inventory.length===0&&isEmptyStore(sourceMetadata),metadata=metadataPlan(inventory,sourceMetadata,target);
    const records=inventory.map((x,i)=>{
      let action='excluded',reason='该对象不进入所选密钥目标格式';
      if(target==='objects'){action='retain';reason='提取原对象；独立元数据保存在转换清单中。';}
      else if(['certificates','p7b'].includes(target)){
        if(x.kind==='certificate'){action='retain';reason='保留证书原始签名对象。';}
        else if(x.kind==='certificate-bundle'){action='extract-certificates';reason='只提取证书；原SignedData内容、签名及CRL不进入目标。';}
        else reason='目标仅接受证书';
      }else if(target==='pfx'){
        if(x.kind==='certificate-bundle'){action='extract-certificates';reason='提取证书并重新打包，不迁移原SignedData。';}
        else if(x.kind==='certificate'||x.kind==='crl'||privateKind(x.kind)){action='repack';reason='以目标PFX策略重新封装。';}
        else reason='目标PFX不接受该对象类型';
      }else if(container){
        if(!originals.has(x)){action='retain-chain';reason='作为原私钥条目的既有证书链保留，不另建独立条目。';}
        else if(x.kind==='certificate-bundle'){action='extract-certificates';reason='从原容器提取证书并重新打包。';}
        else if(x.kind==='certificate'||privateKind(x.kind)||(target!=='jks'&&['public-key','secret-key','protected-key'].includes(x.kind))){action='candidate';reason='进入目标密钥库适配器；算法、条目类型及保护兼容性在生成时验证。';}
        else reason=target.toUpperCase()+'不支持该对象类型';
      }else if(selected.has(x)){
        action=['spki','ssh-public'].includes(target)?'public-only':'convert-key';
        reason=action==='public-only'?'仅输出公钥部分，不输出私钥或证书链。':'转换密钥表示或保护方式，不更换密钥值或算法。';
      }
      const r={object:i+1,source:x.source,kind:x.kind,byteLength:x.der.length,action,reason};
      for(const k of ['alias','chainOf','path','algorithm','format'])if(typeof x[k]==='string')r[k]=x[k];
      return r;
    });
    for(const x of selected)if(['request','unknown'].includes(x.kind))notes.push(...C.publicKeyDetails(x.der).notes);
    for(const source of sourceMetadata)if(source.compatibility)notes.push('来源'+source.source+'兼容读取：'+source.compatibility.notes.join('；'));
    const excluded=records.filter(x=>x.action==='excluded');
    if(empty)notes.push('库完整性检查通过，0个对象；仅提供读取清单，不生成目标密钥库。');
    if(metadata.records.length)notes.push('注释处理见下方元数据明细；完整原文保存在转换清单。');
    if(!empty&&!records.some(x=>x.action!=='excluded'&&x.action!=='retain-chain'))blockers.push('来源中没有目标可以处理的对象。');
    if(target==='objects'&&(request.outputFormat||'pem')==='pem'&&records.some(x=>x.kind==='unknown'))blockers.push('未知对象没有确定的PEM标签；请选择DER、Hex或Base64原样提取。');
    if(request.expectedCertificate)conditions.push('指定配对证书与各私钥的匹配将在实际转换阶段验证。');
    if(target==='raw-sm2'&&(request.outputFormat||'pem')==='pem')blockers.push('裸SM2私钥没有PEM标签；输出请选择DER（二进制）、Hex或Base64。');
    if(target==='sm2-envelope'&&!(typeof request.recipient==='string'?request.recipient.trim().length:request.recipient?.length))blockers.push('SM2封装还需要目标接收者证书或SPKI。');
    if(target.startsWith('ppk-')){
      if(target.endsWith('-encrypted')&&!request.targetPassword)blockers.push('加密PPK需要非空目标口令。');
      if(!target.endsWith('-encrypted')&&request.targetPassword)blockers.push('明文PPK不使用目标口令；请选择加密目标或清空目标口令。');
    }
    if(keyTarget){
      notes.push('证书链、库条目别名、属性和原容器策略不自动进入独立密钥目标；原始元数据只保存在转换清单。');
      if(records.some(x=>x.action==='convert-key'&&x.kind==='certificate'))notes.push('从证书提取的是公钥，不包含证书主体、签名或信任属性。');
      conditions.push('具体密钥算法、曲线及目标格式变体在生成阶段继续验证。');
    }
    if(records.some(x=>x.action==='extract-certificates'))notes.push('提取证书不保留原签名容器中的签名内容、签名值及撤销列表。');
    if(container&&inventory.some(x=>privateKind(x.kind))){
      conditions.push('私钥和叶证书必须实际匹配；已有链的签名、用途及信任不由格式转换证明。');
      if(!inventory.some(x=>['certificate','certificate-bundle'].includes(x.kind))&&['jks','bks','jceks','bcfks'].includes(target))blockers.push('目标密钥库的私钥条目需要匹配的叶证书，当前来源未包含证书。');
    }
    if(target==='pfx')notes.push(request.encryptKeys===true?'目标PFX私钥将加密；MAC和加密是不同的检查。':'目标PFX使用明文KeyBag；存在完整性MAC不表示私钥已加密。');
    if(target==='objects')notes.push('标准加密对象仅重编码时保持其保护；密钥库、OpenSSH和加密PEM的提取仍需要读取或解封源容器。');
    if(container)notes.push('新容器由目标适配器重新生成；不承诺继承原库全部属性、策略或条目时间。');
    if(empty){blockers.length=0;conditions.length=0;notes.splice(0,notes.length,'库完整性检查通过，0个对象；仅提供读取清单，不生成目标密钥库。');}
    return {schema:'oct.conversion.preflight.v1',preflight:true,target,outputFormat:request.outputFormat||'pem',
      sourceCount:request.sources.length,objectCount:inventory.length,objects:records,excluded,blockers,conditions,notes,empty,metadata:metadata.records,
      sources:sourceMetadata.filter(s=>s.source).map(s=>({source:s.source,name:s.name,type:s.type,objects:s.objects})),
      status:blockers.length?'blocked':empty?'empty':'reviewed',generatedFiles:0,trust:'not-evaluated',
      notice:'预检只读取来源并说明目标处理范围，尚未生成文件；算法兼容、配对及目标保护参数仍由实际转换验证。'};
  }
  async function execute(request,base,options={},inspectOnly=false){
    check(request&&sources.includes(request.sourceFormat||'auto')&&targets.includes(request.target),'源格式或目标格式未支持。');const format=request.outputFormat||'pem',inputFormat=request.inputFormat||'auto';check(['pem','der','hex','base64'].includes(format)&&['auto','pem','hex','base64'].includes(inputFormat),'输入或输出表示错误。');
    let list=request.sources;check(Array.isArray(list)&&list.length>0&&list.length<=32,'每批需要1至32个源文件/文本。');let total=0;for(const s of list){check(s&&(typeof s.data==='string'||s.data instanceof Uint8Array),'源材料类型错误。');check(s.name==null||typeof s.name==='string'&&s.name.length<=512,'源名称过长。');total+=typeof s.data==='string'?enc.encode(s.data).length:s.data.length;}check(total>0&&total<=16*1048576,'本批输入须为1字节至16 MiB。');
    // Pin the complete batch, including later sources, before any async adapter.
    request={...request};list=list.map(s=>({...s,data:typeof s.data==='string'?s.data:new Uint8Array(s.data)}));request.sources=list;
    for(const name of ['protection','recipient','expectedCertificate'])if(request[name] instanceof Uint8Array)request[name]=new Uint8Array(request[name]);
    for(const p of ['sourcePassword','targetPassword','sourceKeyPassword','targetKeyPassword'])check(request[p]==null||typeof request[p]==='string'&&request[p].length<=1024,'口令类型或长度错误。');
    function active(){if(options.cancelled?.()){const e=Error('本批转换已取消。');e.name='AbortError';throw e;}}
    for(const flag of ['encryptKeys','allowNoMac'])check(request[flag]==null||typeof request[flag]==='boolean','容器选项须为布尔值。');
    const items=[],files=[],sourceMetadata=[],sourceRecords=[],outputRecords=[],excluded=[],target=request.target,rb=R.runtime(base),lb=scope.WorkspaceLegacyKeyProtection.runtime(base),b={...rb,digest:(h,a)=>h==='MD5'?lb.digest(h,a):rb.digest(h,a)},pass=request.sourcePassword||'',keyPass=request.sourceKeyPassword??pass;
    let outBytes=0,evidenceBytes=0,currentRefs=null;
    let inventory=[];
    const sourceRefs=new Map(),bundleCache=new Map();
    // One extraction view is shared by leaf matching and target serialization.
    // Derived certificates refer to the unchanged source bundle object.
    function bundleCertificates(item){
      if(!bundleCache.has(item))bundleCache.set(item,C.extractCertificates(item.der).map(der=>{
        sourceRefs.set(der,[item.sourceObjectId]);
        return {kind:'certificate',der,source:item.source,sourceObjectId:item.sourceObjectId,bundleOf:item.sourceObjectId};
      }));
      return bundleCache.get(item);
    }
    function add(data,suffix,kind,secret){
      const n=typeof data==='string'?enc.encode(data).length:data.length;
      if(kind==='metadata'){evidenceBytes+=n;if(evidenceBytes>64*1048576)throw Error('本批举证记录超过64 MiB。');}
      else{outBytes+=n;if(outBytes>16*1048576){if(data instanceof Uint8Array)data.fill(0);throw Error('本批输出超过16 MiB，未发布部分结果。');}}
      const name=`converted-${files.length+1}.${suffix}`;files.push({name,data,kind,privateMaterial:!!secret});
      if(kind!=='metadata'){
        const refs=currentRefs||inventory.filter((x,i)=>!excluded.some(e=>e.object===i+1)).map(x=>x.sourceObjectId);
        outputRecords.push(C.outputEvidence(name,kind,data,[...new Set(refs)],{format:suffix,operation:target}));
      }
    }
    function output(der,kind,refs){
      const previous=currentRefs;if(refs)currentRefs=refs;
      const data=format==='pem'?C.pem(der):format==='hex'?C.hex(der):format==='base64'?C.base64(der):new Uint8Array(der);
      try{add(data,{pem:'pem',der:'der',hex:'hex',base64:'b64'}[format],kind,privateKind(kind));}finally{currentRefs=previous;}
    }
    try{
      for(let index=0;index<list.length;index++){
        active();options.progress?.('读取来源 '+(index+1)+'/'+list.length);const source=list[index],type=request.sourceFormat==='auto'||!request.sourceFormat?detectSource(source.data,inputFormat):request.sourceFormat,metadata={source:index+1,name:source.name||'文本输入',type};const sourceRepresentation=source.data.length<=4096
          ?(typeof source.data==='string'?{format:inputFormat,text:source.data}:{format:inputFormat,bytesBase64:C.base64(source.data)})
          :{format:inputFormat,sourceRecordId:`source-${index+1}`,jsonPointer:`/provenance/sources/${index}/representation`};const before=items.length;let sourceObjects=null;
        const evidenceOptions={id:`source-${index+1}`,name:source.name,format:inputFormat};
        if(type==='pfx'){check(scope.WorkspacePfx,'PFX核心未加载。');const opened=await scope.WorkspacePfx.open(binary(source.data,inputFormat),pass,{privacyPassword:keyPass,allowNoMac:request.allowNoMac===true,cancelled:options.cancelled,progress:options.progress},{...scope.WorkspacePfx.backend(),...b});for(const e of opened.entries)items.push({kind:e.kind,der:e.der,source:index+1,attributes:e.attributes,path:e.path,...(e.opaque?{opaque:true,bagOid:e.bagOid}:{})});metadata.integrity=opened.integrity;metadata.containers=opened.containers;metadata.empty=opened.empty;if(opened.compatibility?.length)metadata.compatibility={format:'PFX',notes:opened.compatibility};}
        else if(type==='jks'){const opened=await A.openJks(binary(source.data,inputFormat),pass,{keyPassword:keyPass,derivePublic:der=>R.publicKey(der,b),cancelled:options.cancelled});items.push(...opened.items.map(x=>({...x,source:index+1})));metadata.container=opened.metadata;}
        else if(['bks','jceks','bcfks'].includes(type)){const open={bks:A.openBks,jceks:A.openJceks,bcfks:A.openBcfks}[type],opened=await open(binary(source.data,inputFormat),pass,{...options,keyPassword:keyPass,derivePublic:der=>R.publicKey(der,b)},b);items.push(...opened.items.map(x=>({...x,source:index+1})));metadata.container=opened.metadata;}
        else if(type==='jwk'){const text=decodedText(source.data,inputFormat),keys=await S.importJwks(text);items.push(...keys.map(d=>typed(d,{source:index+1})));if(keys.compatibility)metadata.compatibility=keys.compatibility;}
        else if(type==='ssh-public'){const keys=await S.importSsh(decodedText(source.data,inputFormat));items.push(...keys.map(d=>typed(d,{source:index+1})));if(keys.compatibility)metadata.compatibility=keys.compatibility;}
        else if(type==='ppk'){const input=decodedText(source.data,inputFormat),opened=await A.importPpk(input,{...options,password:pass},b);items.push(typed(opened.der,{source:index+1}));metadata.commentBase64=opened.commentBase64;metadata.version=opened.version;metadata.integrity=opened.integrity;metadata.encrypted=opened.encrypted;}
        else if(type==='openssh-private'){const input=openSshInput(source.data,inputFormat),opened=await scope.WorkspaceOpenSshProtection.open(input,pass,b,options);items.push(typed(opened.der,{source:index+1}));metadata.commentBase64=opened.commentBase64;}
        else if(type==='encrypted-pem'){const der=await scope.WorkspaceLegacyKeyProtection.openPem(decodedText(source.data,inputFormat),pass,b,options);items.push(typed(der,{source:index+1}));}
        else if(type==='cose'){const der=await A.importCose(binary(source.data,inputFormat));items.push(typed(der,{source:index+1}));const record=A.coseCompatibility?.(der);if(record)metadata.compatibility=record;}
        else if(type==='raw-sm2'||type==='sm2-envelope'){const result=await R.convert({source:source.data,sourceType:type,inputFormat,target:'pkcs8',outputFormat:'der',sourcePassword:pass,protection:request.protection,protectionFormat:request.protectionFormat||'auto'},base,options);items.push(typed(result.files[0].data,{source:index+1}));metadata.keyValidation=result.validation;}
        else{sourceObjects=C.importData(source.data,inputFormat);sourceRecords[index]=C.sourceEvidence(source.data,evidenceOptions,sourceObjects);for(const x of sourceObjects){const record=x.compatibility||S.compatibility?.(x.der);if(record)metadata.compatibility=record;if(target!=='objects'&&(x.kind==='encrypted-private-key'||x.kind==='sm2-envelope')){let result;const description=C.describe(x.der);if(scope.WorkspaceScryptKeyProtection?.matches(x.der)){const der=await scope.WorkspaceScryptKeyProtection.open(x.der,pass,b,options);try{const pub=await R.publicKey(der,b);pub.fill(0);result={files:[{data:der}],validation:'public-key-derived'};}catch(e){der.fill(0);throw e;}}else if(scope.WorkspaceLegacyKeyProtection.profiles[description.algorithm?.oid]){const der=await scope.WorkspaceLegacyKeyProtection.decrypt(description.root.children[0],description.root.children[1].value,pass,b,options);try{check(C.describe(der).kind==='private-key','旧式PBE解封结果不是PKCS#8。');const pub=await R.publicKey(der,b);pub.fill(0);result={files:[{data:der}],validation:'public-key-derived'};}catch(e){der.fill(0);throw e;}}else result=await R.convert({source:x.der,target:'pkcs8',outputFormat:'der',sourcePassword:pass,protection:request.protection,protectionFormat:request.protectionFormat||'auto'},base,options);items.push(typed(result.files[0].data,{source:index+1}));x.der.fill(0);metadata.keyValidation=result.validation;}else items.push(typed(x.der,{source:index+1}));}}
        const produced=items.slice(before);
        sourceRecords[index]||=C.sourceEvidence(source.data,evidenceOptions,produced);
        produced.forEach((item,i)=>{item.sourceObjectId=sourceRecords[index].objects[i].id;sourceRefs.set(item.der,[item.sourceObjectId]);});
        if(metadata.compatibility)metadata.compatibility={...S.compactCompatibility(metadata.compatibility),sourceRepresentation};
        check(items.length<=256,'本批材料超过256个对象。');metadata.objects=items.length-before;sourceMetadata.push(metadata);await new Promise(r=>setTimeout(r,0));
      }
      active();for(const item of items){inventory.push(item);if(item.chain)for(const [i,der] of item.chain.entries()){
        const object={kind:'certificate',der,source:item.source,chainOf:item.alias,sourceObjectId:`${item.sourceObjectId}:chain-${i+1}`};
        const record=C.sourceEvidence('',{id:'chain'},[object]).objects[0];record.id=object.sourceObjectId;
        sourceRecords[item.source-1].objects.push(record);inventory.push(object);sourceRefs.set(der,[object.sourceObjectId]);
      }}check(inventory.length<=512,'含证书链的对象超过512项。');
      for(const [name,formatName] of [['protection','protectionFormat'],['recipient','recipientFormat'],['expectedCertificate','expectedFormat']])if(typeof request[name]==='string'||request[name] instanceof Uint8Array)sourceRecords.push(C.sourceEvidence(request[name],{id:name,name,role:name,format:request[formatName]||'auto'}));
      if(inspectOnly){active();return planInventory(items,inventory,request,sourceMetadata);}
      const metadata=metadataPlan(inventory,sourceMetadata,target);
      if(!inventory.length&&isEmptyStore(sourceMetadata)){
        const notice='库完整性检查通过，0个对象；未生成目标文件，仅保留读取清单。';
        add(JSON.stringify({schema:'oct.conversion.inventory.v1',target,empty:true,provenance:C.provenance(target,sourceRecords,[]),sources:sourceMetadata,objects:[],files:[],excluded:[],metadata:metadata.records,trust:'not-evaluated',notice},null,2),'metadata.json','metadata',false);
        active();return {files,sourceCount:list.length,objectCount:0,excluded:[],empty:true,metadata:metadata.records,notice};
      }
      if(request.expectedCertificate){const expected=C.importData(request.expectedCertificate,request.expectedFormat||'auto');check(expected.length===1,'配对证书/公钥须恰好一个对象。');let expectedPublic;try{expectedPublic=C.publicKey(expected[0].der);const keys=inventory.filter(x=>privateKind(x.kind));check(keys.length,'来源没有可与指定证书配对的私钥。');for(const x of keys){active();const copy=C.toPkcs8(x.der);let pub;try{pub=await R.publicKey(copy,b);check(A.samePublic(pub,expectedPublic),'输入私钥与指定配对证书/公钥不匹配。');}finally{copy.fill(0);pub?.fill(0);}}sourceMetadata.push({providedCertificateKeyMatch:'verified',privateKeys:keys.length});}finally{expectedPublic?.fill(0);expected.forEach(x=>x.der.fill(0));}}
      function certificates(){const list=[];for(const [i,x] of inventory.entries()){if(x.kind==='certificate')list.push(x.der);else if(x.kind==='certificate-bundle'){const certs=bundleCertificates(x).map(x=>x.der);list.push(...certs);for(const cert of certs)sourceRefs.set(cert,[x.sourceObjectId]);sourceMetadata.push({source:x.source,note:'从SignedData提取证书；原签名、签名内容及CRL不进入证书集合。'});}else excluded.push({object:i+1,kind:x.kind,reason:'目标仅接受证书'});}return list;}
      if(target==='objects'){for(const x of inventory){currentRefs=[x.sourceObjectId];if(['secret-key','protected-key','opaque-bag'].includes(x.kind))add(new Uint8Array(x.der),'bin',x.kind,true);else output(x.der,x.kind);}}
      else if(['bks','jceks','bcfks'].includes(target)){
        const selected=[],copies=[];
        const leafCandidates=inventory.flatMap(x=>x.kind==='certificate-bundle'?bundleCertificates(x):x.kind==='certificate'?[x]:[]);
        try{for(const [i,x]of items.entries()){
          if(x.kind==='certificate-bundle')selected.push(...bundleCertificates(x));
          else if(privateKind(x.kind)){const der=C.toPkcs8(x.der);copies.push(der);let chain=x.chain;if(!chain?.length){const pub=await R.publicKey(der,b);try{const leaf=leafCandidates.find(c=>A.samePublic(C.publicKey(c.der),pub));check(leaf,'目标密钥库的私钥需要匹配的叶证书。');chain=[leaf.der];}finally{pub.fill(0);}}selected.push({...x,kind:'private-key',der,chain});}
          else if(['certificate','public-key','secret-key','protected-key'].includes(x.kind))selected.push(x);
          else excluded.push({object:inventory.indexOf(x)+1,kind:x.kind,reason:target.toUpperCase()+'不支持该对象类型'});
        }check(selected.length,'没有可打包的密钥库对象。');const pack={bks:A.packBks,jceks:A.packJceks,bcfks:A.packBcfks}[target],data=await pack(selected,request.targetPassword||'',{keyPassword:request.targetKeyPassword??request.targetPassword??'',derivePublic:der=>R.publicKey(der,b),cancelled:options.cancelled,...target==='jceks'?{rounds:request.rounds??200000}:target==='bcfks'?{rounds:request.rounds??51200,...metadata.storeOptions}:{}},b);add(data,target,target,selected.some(x=>privateKind(x.kind)||['secret-key','protected-key'].includes(x.kind)));}finally{copies.forEach(d=>d.fill(0));}
      }
      else if(target==='certificates'||target==='p7b'){const certs=certificates();check(certs.length,'来源中没有X.509证书。');if(target==='p7b'){const bundle=C.certificateBundle(certs);output(bundle,'certificate-bundle',[...new Set(certs.flatMap(c=>sourceRefs.get(c)||[]))]);}else for(const cert of certs)output(cert,'certificate',sourceRefs.get(cert));}
      else if(target==='pfx'){const objects=[];for(const [i,x]of inventory.entries()){if(x.kind==='certificate-bundle')objects.push(...bundleCertificates(x).map(x=>x.der));else if(x.kind==='certificate'||x.kind==='crl'||privateKind(x.kind))objects.push(x.der);else excluded.push({object:i+1,kind:x.kind,reason:'PFX打包不接受独立公钥'});}check(objects.length,'没有可打包的证书、CRL或私钥。');const pfx=await scope.WorkspacePfx.seal(objects,request.targetPassword||'',{encryptKeys:request.encryptKeys===true,privacyPassword:request.targetKeyPassword??request.targetPassword??'',rounds:request.rounds??200000,matchKeys:true,derivePublic:der=>R.publicKey(der,b),cancelled:options.cancelled,progress:options.progress});add(pfx.der,'p12','pfx',objects.some(d=>privateKind(C.describe(d).kind)));sourceMetadata.push({targetPairing:pfx.pairs,encryptedPrivateKeys:pfx.encryptedPrivateKeys});}
      else if(target==='jks'){const selected=[],privateCopies=[];for(const [i,x]of items.entries()){if(x.kind==='certificate-bundle')selected.push(...bundleCertificates(x));else if(privateKind(x.kind)){const copy=C.toPkcs8(x.der);privateCopies.push(copy);selected.push({...x,kind:'private-key',der:copy});}else if(x.kind==='certificate')selected.push(x);else excluded.push({object:inventory.indexOf(x)+1,kind:x.kind,reason:'JKS不支持该对象类型'});}check(selected.length,'没有JKS可打包对象。');try{const data=await A.packJks(selected,request.targetPassword||'',{keyPassword:request.targetKeyPassword??request.targetPassword??'',derivePublic:der=>R.publicKey(der,b),cancelled:options.cancelled});add(data,'jks','jks',selected.some(x=>privateKind(x.kind)));}finally{privateCopies.forEach(d=>d.fill(0));}}
      else{
        const selected=keySelection(inventory,target);check(selected.length,'来源没有目标需要的私钥或公钥。');for(const [i,x]of inventory.entries())if(!selected.includes(x))excluded.push({object:i+1,kind:x.kind,reason:'该对象不进入所选密钥目标格式'});
        for(const x of selected)if(['request','unknown'].includes(x.kind))sourceMetadata.push({source:x.source,sourceObjectId:x.sourceObjectId,publicFieldExtraction:C.publicKeyDetails(x.der).notes});
        currentRefs=selected.map(x=>x.sourceObjectId);
        if(target==='jwk'){const keys=[];for(const x of selected){active();keys.push(await S.exportJwk(x.der));}add(JSON.stringify(keys.length===1?keys[0]:{keys},null,2),keys.length===1?'jwk.json':'jwks.json','jwk',keys.some(k=>Object.hasOwn(k,'d')));}
        else for(const [i,x]of selected.entries()){currentRefs=[x.sourceObjectId];active();options.progress?.('生成目标 '+(i+1)+'/'+selected.length);if(target==='spki'){let p,copy;try{if(privateKind(x.kind)){copy=C.toPkcs8(x.der);p=await R.publicKey(copy,b);}else p=C.publicKey(x.der);output(p,'public-key');}finally{copy?.fill(0);p?.fill(0);}}
          else if(target==='ssh-public')add(await S.exportSsh(x.der),'pub','ssh-public',false);
          else if(target==='traditional'){const der=await R.traditional(x.der,b);try{output(der,C.describe(der).kind);}finally{der.fill(0);}}
          else if(target.startsWith('ppk-')){check(privateKind(x.kind),'PPK输出需要私钥。');const encrypt=target.endsWith('-encrypted');check(encrypt||!request.targetPassword,'明文PPK目标不使用口令；不能静默忽略目标口令。');check(!encrypt||request.targetPassword,'加密PPK输出需要非空口令。');add(await A.exportPpk(x.der,request.comment||'',{...options,version:target.startsWith('ppk-v2')?2:3,encrypt,password:request.targetPassword||''},b),'ppk',target,true);}
          else if(target==='openssh-private')add(await A.exportOpenSsh(x.der,request.comment||''),'openssh.pem','openssh-private',true);
          else if(target==='openssh-encrypted')add(await scope.WorkspaceOpenSshProtection.seal(x.der,request.targetPassword||'',b,{...options,rounds:request.bcryptRounds??16,comment:request.comment||''}),'openssh.pem',target,true);
          else if(target==='traditional-pem-aes256')add(await scope.WorkspaceLegacyKeyProtection.sealPem(x.der,request.targetPassword||'','AES-256-CBC',b,options),'pem',target,true);
          else if(target==='pkcs12-pbe-3des'){const p8=C.toPkcs8(x.der);try{const encrypted=await scope.WorkspaceLegacyKeyProtection.seal(p8,request.targetPassword||'','1.2.840.113549.1.12.1.3',request.rounds??10000,b,options);output(encrypted,'encrypted-private-key');}finally{p8.fill(0);}}
          else if(target==='pkcs8-scrypt-aes256'){const encrypted=await scope.WorkspaceScryptKeyProtection.seal(x.der,request.targetPassword||'',b,{...options,N:request.scryptN??16384,r:request.scryptR??8,p:request.scryptP??1});output(encrypted,'encrypted-private-key');}
          else if(target==='cose')add(await A.exportCose(x.der),'cose','cose',privateKind(x.kind));
          else{const converted=await R.convert({source:x.der,target,outputFormat:format,targetPassword:request.targetPassword||'',rounds:request.rounds??200000,recipient:request.recipient,recipientFormat:request.recipientFormat||'auto',expectedCertificate:request.expectedCertificate,expectedFormat:request.expectedFormat||'auto'},base,options);for(const f of converted.files){const suffix=f.name.split('.').slice(1).join('.');add(f.data,suffix,target,true);}}await new Promise(r=>setTimeout(r,0));}
      }
      active();const manifest={schema:'oct.conversion.inventory.v1',provenance:C.provenance(target,sourceRecords,outputRecords),target,outputFormat:format,sources:sourceMetadata,objects:inventory.map((x,i)=>({object:i+1,kind:x.kind,source:x.source,alias:x.alias,path:x.path,chainOf:x.chainOf,attributes:x.attributes,...(x.opaque?{opaque:true,bagOid:x.bagOid}:{}),algorithm:x.algorithm,format:x.format,timestamp:x.timestamp,storageType:x.storageType,...(Object.hasOwn(x,'comment')?{comment:x.comment}:{})})),files:files.map(f=>({name:f.name,kind:f.kind,privateMaterial:f.privateMaterial})),excluded,metadata:metadata.records,trust:'not-evaluated',notice:'转换或提取不等于证书签名、证书链或根信任有效；元数据另存不等于目标裸密钥自动执行原库策略。'};
      if(sourceMetadata.some(s=>s.compatibility))manifest.notice+=' 兼容读取说明和原始表示已保存在metadata.json，不影响实际密钥计算。';
      const sensitive=inventory.some(x=>privateKind(x.kind)||['secret-key','protected-key','opaque-bag'].includes(x.kind));add(JSON.stringify(manifest,null,2),'metadata.json','metadata',sensitive);active();return {files,sourceCount:list.length,objectCount:inventory.length,excluded,metadata:metadata.records,notice:manifest.notice};
    }catch(e){wipe(files);throw e;}finally{for(const x of items){x.der.fill(0);x.chain?.forEach(d=>d.fill(0));}for(const records of bundleCache.values())for(const x of records)x.der.fill(0);for(const source of list)if(source.data instanceof Uint8Array)source.data.fill(0);}
  }
  scope.WorkspaceUnifiedConversion=Object.freeze({convert:(r,b,o)=>execute(r,b,o),inspect:(r,b,o)=>execute(r,b,o,true),detect:detectSource,sources,targets,wipe});
})(globalThis);
