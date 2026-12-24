/* Shared key-material import for existing TCP/DTLS protocol operations.
 * Representation decoding never rewrites a message, password or captured byte.
 * A PFX is accepted only after its MAC and a unique captured-certificate key
 * match; container certificate labels alone do not authenticate its private key.
 */
((scope) => {
  'use strict';
  const MAX_BYTES = 128 * 1024, MAX_CHARACTERS = 262144;
  const need = (ok, message) => { if (!ok) throw Error(message); };
  const equal = (a,b) => a.length === b.length && a.every((v,i) => v === b[i]);
  function isPfx(C, bytes) {
    try{const root=C.materialParse(bytes),a=root.children||[];
      return root.tag===48&&[2,3].includes(a.length)&&a[0]?.tag===2&&C.number(a[0])===3&&a[1]?.children[0]?.tag===6&&C.oidValue(a[1].children[0])===C.O.data;
    }catch{return false;}
  }
  function privateKind(item, algorithm) {
    return ['private-key','rsa-private-key','ec-private-key','encrypted-private-key'].includes(item.kind)
      || algorithm==='SM9'&&item.kind==='unknown';
  }
  function algorithmMatches(C, der, algorithm) {
    const d=C.describe(der);
    if(algorithm==='RSA')return d.algorithm?.oid===C.O.rsa;
    if(algorithm==='SM2')return d.algorithm?.oid===C.O.ec&&d.algorithm?.curve===C.O.sm2;
    return algorithm==='SM9'; // Its original user-key/hid/master pairing is checked natively.
  }
  function expectedCertificate(C, certificate, algorithm) {
    if(algorithm==='SM9'){need(!certificate,'SM9标识配置不能套用X.509证书匹配。');return null;}
    need(certificate instanceof Uint8Array&&certificate.length>0,'缺少当前方向实际捕获的加密证书，不能猜测私钥归属。');
    need(C.describe(certificate).kind==='certificate','需要当前方向实际捕获的X.509加密证书。');
    const pub=C.publicKey(certificate),d=C.describe(pub);
    need(algorithm==='RSA'?d.algorithm?.oid===C.O.rsa:algorithm==='SM2'&&d.algorithm?.oid===C.O.ec&&d.algorithm?.curve===C.O.sm2,'私钥模式与实际捕获证书的公钥算法或曲线不匹配。');
    return pub;
  }
  function decode(source, algorithm, C, T, L) {
    const candidates=[],errors=[];
    const add=(bytes,format,notes=[])=>{
      if(!(bytes instanceof Uint8Array)||!bytes.length||bytes.length>MAX_BYTES)return;
      try {
        const item=C.describe(bytes),pfx=isPfx(C,bytes);
        if(!privateKind(item,algorithm)&&!pfx&&!(algorithm==='SM2'&&bytes.length===32))return;
      } catch { if(!(algorithm==='SM2'&&bytes.length===32))return; }
      if(!candidates.some(c=>equal(c.bytes,bytes)))candidates.push({bytes:bytes.slice(),format,notes});
    };
    if(source instanceof Uint8Array){
      need(source.length<=MAX_BYTES,'私钥或PFX文件最多128KiB。');
      // Binary ASN.1 wins even if its first octets happen to be printable.
      try{const all=C.importData(source,'auto');if(all.length===1)add(all[0].der,'DER',all[0].compatibility?.notes||[]);for(const item of all)item.der.fill(0);}catch(error){errors.push(error.message);}
      if(candidates.length)return candidates[0];
      if(algorithm==='SM2'&&source.length===32)add(source,'SM2 raw scalar');
    }else need(typeof source==='string'&&source.length<=MAX_CHARACTERS,'私钥文本最多262144字符。');
    let text;
    try{text=C.decodeTextFile(source,MAX_BYTES);}catch(error){if(candidates.length)return candidates[0];throw error;}
    // Complete JSON string wrappers are representation syntax, never an object
    // field search and never a password cleanup operation.
    if(text.trimStart().startsWith('"')){let value;try{value=JSON.parse(text.trim());}catch{throw Error('私钥材料的JSON字符串包装无效。');}need(typeof value==='string','私钥材料只接受完整JSON字符串包装。');text=value;}
    need(text.length<=MAX_CHARACTERS,'还原后的私钥文本超过262144字符。');
    if(L?.looksEncryptedPem(text))return {legacyPem:text,format:'OpenSSL encrypted PEM',notes:[]};
    try{const all=C.importData(text,'auto');need(all.length===1,'请只提供一个私钥对象或一个PFX/P12容器。');add(all[0].der,'PEM',all[0].compatibility?.notes||[]);for(const item of all)item.der.fill(0);}catch(error){errors.push(error.message);}
    if(candidates.length)return candidates[0];
    let normalized=text;
    try{
      const read=T.decode(text,{format:'base64',maxBytes:MAX_BYTES,maxCharacters:MAX_CHARACTERS});normalized=read.source;
      if(read.format==='pem'){
        const all=C.importData(read.source,'auto');need(all.length===1,'请只提供一个私钥对象或一个PFX/P12容器。');add(all[0].der,'PEM',read.notes);for(const item of all)item.der.fill(0);
      }else add(read.bytes,read.format,read.notes);
    }catch(error){errors.push(error.message);}
    // Hex and Base64 candidates must decode to a supported key/container (or
    // a 32-byte SM2 scalar under an explicit captured SM2 certificate).
    for(const value of new Set([text,normalized]))try{const bytes=C.unhex(value);add(bytes,'Hex',[]);bytes.fill(0);}catch{}
    need(candidates.length<=1,'私钥文本存在多个不同且有效的材料解释，请使用带类型的PEM或原始DER文件。');
    need(candidates.length===1,'未识别有效私钥或PFX/P12：支持PEM、DER及其Hex/Base64表示；裸SM2标量仅限捕获证书明确为SM2时。'+(errors.at(-1)?' '+errors.at(-1):''));
    return candidates[0];
  }
  async function open(source,password,{certificate=null,algorithm,check=()=>{}}={}) {
    const C=scope.WorkspaceCertificateConversion,T=scope.WorkspaceTextMaterial,P=scope.WorkspacePrivateKeyProtection,
      L=scope.WorkspaceLegacyKeyProtection,S=scope.WorkspaceScryptKeyProtection,K=scope.WorkspaceStandardKeyFormats;
    need(C&&T&&P&&K,'协议私钥材料组件未加载。');need(['RSA','SM2','SM9'].includes(algorithm),'当前握手私钥算法不明确。');
    need(typeof password==='string'&&password.length<=4096,'私钥口令类型错误或超过4096字符。');
    // The existing datagram workspace stores bounded label/text steps. Convert
    // the values observed in this very import, rather than persisting mutable
    // byte views or running a second teaching calculation.
    const stepText=(value,max)=>{const s=String(value??'');return s.length>max?s.slice(0,max-16)+'…（展示已截短）':s;};
    const steps=[],control={cancelled:()=>{check();return false;},onStep:s=>{check();if(steps.length<16)steps.push({title:stepText(s.title,4096),formula:stepText(s.formula,4096),principle:stepText(s.principle,4096),values:(s.values||[]).slice(0,8).map(v=>({label:stepText(v.label,256),text:stepText(v.bytes instanceof Uint8Array?C.hex(v.bytes):v.text??v.value,8192)}))});}},runtime=P.runtime();
    let decoded,der,publicBytes,expected,opened,usesPassword=false;
    try {
      check();expected=expectedCertificate(C,certificate,algorithm);decoded=decode(source,algorithm,C,T,L);check();
      if(decoded.legacyPem){usesPassword=true;der=await L.openPem(decoded.legacyPem,password,runtime,control);}
      else if(isPfx(C,decoded.bytes)){
        need(algorithm!=='SM9','此SM9标识配置不能从PFX证书猜测用户私钥；请提供原SM9用户私钥。');need(scope.WorkspacePfx?.open,'PKCS#12解析组件未加载。');
        usesPassword=true;opened=await scope.WorkspacePfx.open(decoded.bytes,password,{...control,privacyPassword:password,allowNoMac:false});check();
        need(opened.integrity.status==='verified','PFX完整性校验未通过。');const candidates=[];
        for(const entry of opened.entries.filter(e=>e.kind==='private-key')){
          check();if(!algorithmMatches(C,entry.der,algorithm))continue;
          const pub=await P.publicKey(entry.der,runtime);try{check();if(K.samePublic(pub,expected))candidates.push(entry);}finally{pub.fill(0);}
        }
        need(candidates.length===1,candidates.length?'PFX存在多个与本方向捕获证书匹配的私钥条目，不能任意选取。':'PFX私钥与本方向捕获的加密证书不匹配。');
        der=candidates[0].der.slice();decoded.format='PKCS#12 / '+candidates[0].path;
      }else{
        let item;try{item=C.describe(decoded.bytes);}catch{}
        if(item?.kind==='encrypted-private-key'){usesPassword=true;der=S?.matches(decoded.bytes)?await S.open(decoded.bytes,password,runtime,control):L?.profiles[item.algorithm?.oid]?await L.decrypt(item.root.children[0],item.root.children[1].value,password,runtime,{...control,validatePlaintext:v=>C.describe(v).kind==='private-key'}):await P.openProtected(decoded.bytes,password,runtime,P.control(control),{onStep:control.onStep});}
        else if(algorithm==='SM2'&&decoded.bytes.length===32&&!privateKind(item||{},algorithm))der=await P.rawSm2(decoded.bytes.slice(),runtime);
        else der=algorithm==='SM9'?decoded.bytes.slice():C.toPkcs8(decoded.bytes);
      }
      check();need(der instanceof Uint8Array&&der.length>0&&der.length<=MAX_BYTES,'解封的私钥长度无效或超过128KiB。');
      if(algorithm!=='SM9'){
        need(algorithmMatches(C,der,algorithm),'私钥算法或曲线与当前方向捕获证书不匹配。');
        publicBytes=await P.publicKey(der,runtime);check();need(K.samePublic(publicBytes,expected),'私钥与本方向捕获的加密证书不匹配。');
      }
      const result={der,steps,format:decoded.format,sourceFormat:decoded.format,notes:decoded.notes||[],usesPassword};
      der=null;return result;
    }finally{
      der?.fill(0);decoded?.bytes?.fill(0);publicBytes?.fill(0);expected?.fill(0);for(const entry of opened?.entries||[])entry.der.fill(0);
    }
  }
  function datagramTarget(data,config) {
    const C=scope.WorkspaceDatagramTls,H=scope.WorkspaceDatagramHandshake;
    need(C&&H&&data?.client&&data?.server&&Array.isArray(data.records),'缺少当前数据报会话的原始记录。');
    const issues=[],messages=C.reassemble(data.records.filter(r=>r.epoch===0),issues,true,true);
    need(!issues.length&&messages.every(m=>m.complete&&!m.conflict),'本轮握手分片缺失或冲突，不能猜测私钥归属。');
    const hellos=messages.filter(m=>m.type===2&&m.direction===data.server);need(hellos.length===1&&hellos[0].hello,'缺少唯一原始ServerHello，不能判断私钥算法。');
    const sh=hellos[0],info=H.suite(sh.hello.version,sh.hello.cipherSuite);let role='server',algorithm;
    if(config.mode==='sm9'){need(sh.hello.version===257&&info.kx==='SM9-IBSDH','SM9用户协商私钥仅用于实际DTLCP IBSDH套件。');return {certificate:null,algorithm:'SM9'};}
    if(config.mode==='sm2'){need(sh.hello.version===257&&info.kx==='SM2-AGREEMENT','SM2长期与临时私钥仅用于实际DTLCP SM2协商套件。');need(['client','server'].includes(config.privateRole),'请选择本方私钥所属方向。');role=config.privateRole;algorithm='SM2';}
    else{need(config.mode==='private','当前模式不需要长期私钥。');if(info.kx==='SM9-IBC')return {certificate:null,algorithm:'SM9'};need(['RSA','SM2'].includes(info.kx),'实际套件不是长期RSA/SM2私钥解封；请使用该套件需要的临时材料或主密钥。');algorithm=info.kx;}
    const rows=messages.filter(m=>m.type===11&&m.direction===data[role]);need(rows.length===1,'缺少本方向唯一完整的捕获证书消息。');
    const certificates=C.certificateList(rows[0].body),certificate=certificates[sh.hello.version===257?1:0];need(certificate?.length,'缺少本方向实际加密证书，不能使用签名证书替代。');
    return {certificate:certificate.slice(),algorithm};
  }
  scope.WorkspaceProtocolPrivateMaterial=Object.freeze({open,datagramTarget,limits:Object.freeze({bytes:MAX_BYTES,characters:MAX_CHARACTERS})});
})(globalThis);
