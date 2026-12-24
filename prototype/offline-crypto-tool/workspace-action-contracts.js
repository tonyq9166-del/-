/* Action-local field roles shared by preflight filtering and read-only lessons.
 * This registry selects fields, never supplies a cryptographic implementation. */
(() => {
  'use strict';
  const labels = Object.freeze({input:'输入材料', optional:'可选输入', parameter:'控制参数', output:'本次输出', unused:'本次不参与', context:'页面材料（由原入口解释）'});
  const actions = Object.freeze({encrypt:'加密',decrypt:'解密',sign:'签名',verify:'校验',digest:'计算摘要',hmac:'计算HMAC',mac:'计算MAC',derive:'派生',compute:'计算',parse:'解析',compare:'比较',encode:'编码',decode:'还原',view:'查看',extract:'提取','generate-keypair':'生成密钥对','compute-public':'从私钥计算公钥',compress:'压缩点',decompress:'解压点'});
  const list = value => value ? value.split(' ').filter(Boolean) : [];
  function resolve(pageId, action, options = {}, config = {}) {
    const o = id => options[id] ?? '', is = (...names) => names.includes(action);
    let input=[],optional=[],parameters=[],output=[],kind=pageId,known=true;
    const set = (i,p,out,opt='') => { input=list(i);parameters=list(p);output=list(out);optional=list(opt); };
    if(pageId==='file-cipher'&&is('encrypt','decrypt'))set('file','action algorithm keyMode format nonceHex aadHex saltHex tagHex iterations','result','keyHex password');
    else if(pageId==='file-signature'&&is('sign','verify'))set('file','action profile sm2Id'+(o('profile')==='auto'?'':' signatureEncoding'),'result','keyFile keyText certificateFile certificateText signatureFile signatureHex');
    else if(pageId==='file-digest'&&is('digest','hmac','verify'))set('file','algorithm mode expectedHex','result','keyHex manifestFile');
    else if(pageId==='file-compare'&&is('compare'))set('file secondaryFile','action','result');
    else if(pageId==='file-encoding'&&is('encode','decode'))set('file',is('encode')?'action format textEncoding lineWidth newline':'action format textEncoding whitespace','result');
    else if(pageId==='file-view'&&is('view','extract'))set('file',is('view')?'action offset pageSize textEncoding':'action start length','result');
    else if(pageId==='hash-algo' && is('digest','hmac')) {
      const hmac=action==='hmac'||o('hashMode')==='HMAC',salt=o('saltMode')&&o('saltMode')!=='不使用';
      set('input'+(hmac?' key':'')+(salt?' salt':''),'algorithm hashMode saltMode iterations'+(hmac?' hashKeyPresence':''),'result');kind=hmac?'hmac':'digest';
    } else if(pageId==='gcm' && is('encrypt','decrypt')) {
      set(is('decrypt')?'key iv ciphertext tag':'key iv message','algorithm gcmTagLength gcmMessagePresence',is('decrypt')?'message':'ciphertext tag','aad');
    } else if(pageId==='ccm' && is('encrypt','decrypt')) {
      set(is('decrypt')?'key nonce ciphertext tag':'key nonce plaintext','algorithm tagLength',is('decrypt')?'plaintext':'ciphertext tag','aad');
    } else if(pageId==='block-cipher' && is('encrypt','decrypt')) {
      const mode=o('mode')||'ECB';set('key '+(is('decrypt')?'ciphertext':'plaintext')+(mode==='ECB'?'':' iv'),'algorithm mode'+(['CTR','CFB','OFB'].includes(mode)?'':' padding')+(is('decrypt')?' bcUnpad':' bcAligned'),is('decrypt')?'plaintext':'ciphertext');kind=mode;
    } else if(pageId==='mac' && is('mac','verify')) {
      const alg=o('algorithm')||'SM4-CMAC';
      set('input key'+(['EMAC','ANSI-retail-MAC'].includes(alg)?' key2':'')+(is('verify')?' expectedMac':''),'algorithm macLength'+(/CMAC$/.test(alg)?'':' padding'),'result',(['CBC-MAC','MacDES'].includes(alg)?'iv ':'')+(alg==='ANSI-retail-MAC'?'key3':''));
    } else if(pageId==='standard-container'&&is('analyze')) {
      const consumed=globalThis.StandardContainerUi?.consumed?.();
      if(!Array.isArray(consumed))known=false;
      else set(consumed.filter(id=>id!=='scIV').join(' '),'scOperation scFamily'+(/^(加密数据容器|生成签名加密容器)$/.test(o('scOperation'))?' scCipher':'')+(o('scFamily')==='SM9'&&o('scOperation')==='生成签名加密容器'?' scVersion':''),'result',consumed.includes('scIV')?'scIV':'');
    } else if(pageId==='mlkem') {
      if(is('generate-keypair'))set('','parameterSet','seed publicKey ciphertext sharedSecret','seed');
      else if(is('encapsulate'))set('publicKey','parameterSet','ciphertext sharedSecret');
      else if(is('decapsulate'))set('seed ciphertext','parameterSet','sharedSecret');
      else known=false;
    } else if(pageId==='pqc-container') {
      if(o('pqcMode')==='独立签名') {
        if(is('generate-keypair'))set('','pqcMode pqcParameterSet','privateKey publicKey');
        else if(is('sign'))set('input privateKey','pqcMode pqcParameterSet','signature publicKey','context');
        else if(is('verify'))set('input publicKey signature','pqcMode pqcParameterSet','','context');
        else known=false;
      } else if(is('analyze'))set('certificate','pqcMode','result','issuerPublicKey');else known=false;
    } else if(pageId==='rsa') {
      if(is('generate-keypair'))set('','keyLength','publicKey privateKey');
      else if(is('compute-public'))set('privateKey','','publicKey');
      else if(is('encrypt'))set('publicKey input','padding','result');
      else if(is('decrypt'))set('privateKey result','padding','input');
      else if(is('sign'))set('privateKey input','signAlgorithm','signature');
      else if(is('verify'))set('publicKey input signature','signAlgorithm','');else known=false;
    } else if(pageId==='ecdsa') {
      if(is('generate-keypair'))set('','curve','privateKey publicKey');
      else if(is('sign'))set('privateKey input','curve hash','signature','publicKey');
      else if(is('verify'))set('publicKey input signature','curve hash','');else known=false;
    } else if(pageId==='sm9'&&is('sign','verify')) {
      const format=o('sm9SignatureFormat')||'裸签名',container=format!=='裸签名';
      if(is('sign'))set('input userSignPrivate'+(container?' signMasterPublic identity':''),'sm9SignatureFormat messagePresence','signature','userPrivate');
      else if(format==='内嵌原文')set('signMasterPublic signature','sm9SignatureFormat','');
      else set('input signMasterPublic signature'+(container?'':' identity'),'sm9SignatureFormat messagePresence','');
    } else if(pageId==='sm2') {
      if(is('generate-keypair'))set('','','privateKey publicKey');
      else if(is('compute-public'))set('privateKey','','publicKey');
      else if(is('encrypt'))set('publicKey input','cipherFormat','result');
      else if(is('decrypt'))set('privateKey result','','input');
      // Signature/e-value subpages retain their exact production validators;
      // do not guess their ID/ZA input-mode field names from a design label.
      else known=false;
    } else if(pageId==='stream-cipher' && !/^ZUC/.test(o('algorithm')||'ZUC-128') && is('encrypt','decrypt')) {
      const source=is('decrypt')&&o('streamDecryptSource')==='结果框'?'result':'input';
      set('key '+source+(o('algorithm')==='RC4'?'':' iv'),'algorithm'+(is('decrypt')?' streamDecryptSource':'')+(o('algorithm')==='RC4'?'':' streamCounter'),source==='input'?'result':'input');
    } else if(pageId==='attach-detach' && is('encrypt','decrypt')) {
      if(is('encrypt'))set('cert input','envelopeMode','ciphertext result');
      else set('cert privateKey ciphertext','','input result');
    } else if(pageId==='attach-detach' && is('sign','verify') && o('attachTab')!=='envelope') {
      if(is('sign'))set('cert privateKey input','mode signatureProfile messagePresence','signature result');
      else set('signature','messagePresence','input result','input');
    } else if(pageId==='attach-detach' && is('parse') && o('attachTab')==='parse') {
      set('p7Data','','result');
    } else if(pageId==='tls-key' && is('derive','compute','generate')) {
      const tls13=o('protocolVersion')==='TLS 1.3',type=o('deriveType')||'生成主密钥',exporter=!['生成主密钥','生成Key Block'].includes(type);
      set('secret'+(tls13?'':' clientRandom serverRandom'),'protocolVersion cipherSuite deriveType length'+(exporter?' exporterLabel exporterContextMode':''),'result',exporter?'context':'');
    } else if(pageId==='point-compress' && is('compress','decompress')) {
      const source=is('compress')?'point':o('pointDecompressSource')==='point'?'point':'pointQ';
      set(source,'curve',is('compress')?'pointQ':'point');
    } else if(pageId==='encoding' && is('convert','compute'))set('input','sourceFormat targetFormat','result');
    else if(pageId==='byte-reverse' && is('reverse','compute'))set('input','mode groupSize','result');
    else known=false;
    if(!known)return null;
    const fileFields=pageId==='file-encoding'?list('action format textEncoding lineWidth newline whitespace'):pageId==='file-view'?list('action offset pageSize textEncoding start length'):pageId==='file-signature'?list('signatureEncoding'):[];
    const all=[...new Set([...input,...optional,...parameters,...output,...fileFields,...(config.fields||[]).map(f=>f.id),...(config.options||[]).map(f=>f.id)])];
    const roles=Object.fromEntries(all.map(id=>[id,input.includes(id)?'input':optional.includes(id)?'optional':parameters.includes(id)?'parameter':output.includes(id)?'output':'unused']));
    return Object.freeze({pageId,action,kind,input:Object.freeze(input),optional:Object.freeze(optional),parameters:Object.freeze(parameters),output:Object.freeze(output),roles:Object.freeze(roles)});
  }
  function filterConfig(config, contract) {
    if(!contract||!config?.fields)return config;
    return {...config,fields:config.fields.filter(f=>['input','optional','parameter'].includes(contract.roles[f.id]))};
  }
  // Existing adapters already supply exact consumed input IDs. Only parameter
  // dependencies are added here; unused fields must not cancel those jobs.
  function parametersFor(pageId, inputIds) {
    if(pageId==='hash-algo')return ['algorithm','hashMode','saltMode','iterations',...(inputIds.includes('key')?['hashKeyPresence']:[])];
    if(pageId==='gcm')return ['algorithm','gcmTagLength','gcmMessagePresence'];
    if(pageId==='ccm')return ['algorithm','tagLength'];
    if(pageId==='mac')return ['algorithm','macLength','padding'];
    if(pageId==='stream-cipher')return ['algorithm','streamDecryptSource','streamCounter'];
    return null;
  }
  globalThis.WorkspaceActionContracts=Object.freeze({version:1,labels,actions,resolve,filterConfig,parametersFor});
})();
