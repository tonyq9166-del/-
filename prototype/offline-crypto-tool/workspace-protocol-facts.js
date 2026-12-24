/* Integrates wire evidence with the existing application, tables and exports.
 * No risk prose. Parsing, authenticated decryption and authentication are distinct.
 */
(() => {
'use strict';
const P=window.WorkspaceProtocolEvidence;if(!P||window.WorkspaceProtocolFacts)return;
const protocolIds=new Set(['tls','tls13-capture','ipsec','ssh','tcp','har','ukey']);
let groupsByRow=new WeakMap();const escape=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const empty=new Uint8Array(),join=(a,fallback='未捕获')=>[...new Set(a.filter(Boolean))].join(' / ')||fallback;
const summary=bytes=>typeof x509SummaryFromBytes==='function'?x509SummaryFromBytes(bytes):{validDer:P.certificateShape(bytes),subject:'未提供证书字段解析器'};
const payloads=m=>P.effective(m);
function safePlain(value){if(value instanceof Uint8Array)return P.hex(value);if(Array.isArray(value))return value.map(safePlain);if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).filter(([k])=>!['frame','raw','body'].includes(k)).map(([k,v])=>[k,safePlain(v)]));return value;}
function exactCertificates(messages,role,id){const all=messages.flatMap(P.certificateEvidence).filter(c=>c.kind==='certificate'),seen=new Map(),out=[];for(const c of all){const key=P.hex(c.bytes);if(seen.has(key)){seen.get(key).locations.push(c.location);continue;}const cert={id:`${id}|${role}|${out.length}`,role,bytes:c.bytes,summary:summary(c.bytes),locations:[c.location]};seen.set(key,cert);out.push(cert);}return out;}
function facts(messages){
 const entries=[];
 for(const m of messages){for(const proposal of P.proposals(m)){if(proposal.error){entries.push(proposal);continue;}const record={...proposal,sender:m.senderRole,version:m.versionName,algorithms:{}};if(m.major===2){for(const [type,name]of [[1,'encryption'],[2,'prf'],[3,'integrity'],[4,'group'],[5,'esn']])record.algorithms[name]=join(proposal.transforms.filter(t=>t.type===type).map(t=>t.name+(t.keyBits?` (${t.keyBits} bit)`:'')),'未列出');}
 else{const legacy=m.version===0x11;record.algorithms.alternatives=proposal.transforms.map(t=>{const a=code=>t.attributes.find(v=>v.type===code)?.value;const label=(fn,n)=>typeof fn==='function'?fn(n,legacy):`编号 ${n??'未列出'}`;return {encryption:label(typeof ipsecEncryptionName==='function'?ipsecEncryptionName:null,a(1)),hash:label(typeof ipsecMacName==='function'?ipsecMacName:null,a(2)),authentication:label(typeof ipsecAuthName==='function'?ipsecAuthName:null,a(3)),group:label(typeof ipsecGroupName==='function'?ipsecGroupName:null,a(legacy&&a(20)!==undefined?20:4)),keyBits:a(14),rawAttributes:t.attributes};});}
 entries.push(record);}}
 return entries;
}
function makeIpsecRow(pageId,group,index,containerType){
 const messages=group.messages,first=messages[0];if(!first)return null;const observation=P.observe(messages),client=messages.filter(m=>m.senderRole==='initiator'),server=messages.filter(m=>m.senderRole==='responder'),id=`ipsec-session-${index}`;
 const proposals=facts(messages),response=proposals.filter(p=>!p.error&&p.protocolId===1&&p.sender==='responder'&&(first.major===1||p.exchange==='IKE_SA_INIT')),display=response.length?response:proposals.filter(p=>!p.error&&p.protocolId===1);
 const picks=key=>display.flatMap(p=>p.algorithms.alternatives?p.algorithms.alternatives.map(t=>t[key]):[p.algorithms[key]]);
 const auth=P.authentication;const clientAuth=client.flatMap(auth),serverAuth=server.flatMap(auth),authAll=[...clientAuth,...serverAuth];
 const signatureChecks=messages.filter(m=>m.signatureVerification?.verified===true).length,hashChecks=messages.filter(m=>(m.hashVerification||m.decryption?.hashVerification)?.verified===true).length;
 if(signatureChecks||hashChecks){
  observation.captureStatus=observation.status;
  observation.completedChecks={signatureValues:signatureChecks,hashValues:hashChecks};
  observation.status=[observation.status.startsWith('已观察到Notify ')?observation.status:'',signatureChecks?`RSA签名值核验通过${signatureChecks}条`:'',hashChecks?`HASH核验通过${hashChecks}条`:'',observation.encrypted?'另有加密载荷':'',messages.some(m=>!m.complete)?'存在截断报文':''].filter(Boolean).join('；');
 }
 const detail={protocolVersion:first.versionName,exchangeType:group.exchangeLabel,messageId:join(messages.map(m=>m.messageId)),initiatorSpi:first.initiatorSpi,responderSpi:messages.find(m=>!/^0+$/.test(m.responderSpi))?.responderSpi||first.responderSpi,handshakeEvidence:observation.status,handshakeComplete:null,label:observation.status,
   encryptionAlgorithm:join(picks('encryption')),macAlgorithm:join(picks(first.major===2?'integrity':'hash')),prfAlgorithm:join(picks('prf')),asymmetricAlgorithm:join(picks('group')),authAlgorithm:join(authAll.filter(a=>a.kind!=='invalid-auth').map(a=>a.algorithm),first.major===1?join(picks('authentication')):'未捕获可见AUTH'),parameterProfile:first.major===2?'IKEv2':'IKEv1（保留扩展编号）',algorithmsNegotiated:response.length===1&&response[0].transforms?.every(t=>response[0].transforms.filter(u=>u.type===t.type).length===1),proposalSource:response.length?'响应报文SA':display.length?'发起方提议（未观察到选择）':'未捕获可解析SA',keyLifetime:first.major===2?'IKEv2不在SA中协商寿命':'见原始SA属性',
   clientCertificates:exactCertificates(client,'client',id),serverCertificates:exactCertificates(server,'server',id),
   clientSignature:join(clientAuth.filter(a=>a.bytes?.length).map(a=>P.hex(a.bytes)),''),serverSignature:join(serverAuth.filter(a=>a.bytes?.length).map(a=>P.hex(a.bytes)),''),
   proposals,authentication:authAll,certificateReferences:observation.certificates.filter(c=>c.kind!=='certificate'),observation,
   messages:messages.map(m=>({frameIndex:m.frameIndex,timestamp:m.timestamp,sender:m.senderRole,exchange:m.exchangeLabel,messageId:m.messageId,response:m.isResponse,retransmissions:m.retransmissions,repeatedFrames:m.repeatedFrames,complete:m.complete,decryption:m.decryption||null,encrypted:!m.decryptedPayloads&&(m.encrypted||m.payloads.some(p=>p.encrypted)),issues:m.issues,payloads:payloads(m).map(p=>({type:p.type,name:p.name,length:p.length,location:P.location(m,p),bodyHex:P.hex(p.body),...(p.type===53?{fragmentNumber:p.fragmentNumber,totalFragments:p.totalFragments}:{})}))})),
 };
 detail.messages.forEach((m,i)=>{if(messages[i].hashVerification)m.hashVerification=messages[i].hashVerification;if(messages[i].signatureVerification)m.signatureVerification=messages[i].signatureVerification;});
 const firstValue=(ms,t)=>ms.flatMap(m=>payloads(m).filter(p=>p.type===(m.major===2?t[1]:t[0])).map(p=>P.hex(p.body))).join('\n');detail.clientNonce=firstValue(client,[10,40]);detail.serverNonce=firstValue(server,[10,40]);detail.clientIdentity=firstValue(client,[5,35]);detail.serverIdentity=firstValue(server,[5,36]);
 const rowOptions={sequence:index,protocol:first.versionName,sourceAddress:group.initiatorEndpoint.ip,sourcePort:group.initiatorEndpoint.port,destinationAddress:group.responderEndpoint.ip,destinationPort:group.responderEndpoint.port,sessionStatus:observation.status,packetCount:group.frames.length,byteCount:group.frames.reduce((n,f)=>n+(f.data?.length||0),0),summary:`${group.exchangeLabel} / ${detail.encryptionAlgorithm} / ${detail.authAlgorithm}`,fields:{协议版本:first.versionName,捕获状态:observation.status,SA来源:detail.proposalSource,加密算法:detail.encryptionAlgorithm,完整性算法:detail.macAlgorithm,PRF:detail.prfAlgorithm,认证算法:detail.authAlgorithm,密钥交换:detail.asymmetricAlgorithm,证书数量:detail.clientCertificates.length+detail.serverCertificates.length},risks:[],certificates:[...detail.clientCertificates,...detail.serverCertificates].map(c=>c.summary),detailLines:[`协议：${first.versionName}`,`交换：${group.exchangeLabel}`,`状态：${observation.status}`,`加密：${detail.encryptionAlgorithm}`,`完整性：${detail.macAlgorithm}`,`认证：${detail.authAlgorithm}`]};
 const row=typeof makeProtocolRow==='function'?makeProtocolRow(pageId,group.frames[0]||{index},group.frames[0]?.parsed||{},rowOptions):{...rowOptions,index};Object.assign(row,{sessionId:id,ipsecDetail:detail,risks:[],riskSummary:'',riskLevel:'',search:JSON.stringify(safePlain(detail)).toLowerCase()});groupsByRow.set(row,{...group,_sequence:index});return row;
}
function cleanRow(row){if(!row)return row;row.risks=[];row.riskLevel='';row.riskSummary='';for(const field of ['fields','tlsDetail','ipsecDetail'])if(row[field])for(const k of Object.keys(row[field]))if(/风险|合规|gmCompliance/i.test(k))delete row[field][k];if(row.detailLines)row.detailLines=row.detailLines.filter(s=>!/风险|密评|国密合规/.test(s));return row;}
function cleanAnalysis(a){if(!a)return a;a.rows?.forEach(cleanRow);a.filteredRows?.forEach(cleanRow);a.maxRisk='';return a;}
if(typeof makeProtocolRow==='function'){const original=makeProtocolRow;makeProtocolRow=function(pageId,...args){const row=original(pageId,...args);return protocolIds.has(pageId)?cleanRow(row):row;};}
if(typeof parseIsakmpMessage==='function')parseIsakmpMessage=(parsed)=>P.parseIke(parsed);
if(typeof parseIsakmpPayloadChain==='function')parseIsakmpPayloadChain=(bytes,type)=>P.payloads(bytes,type,type>=33?2:1).payloads;
if(typeof ipsecSessionGroups==='function')ipsecSessionGroups=frames=>P.sessionGroups(frames);
if(typeof ipsecCertificatePayloadBytes==='function')ipsecCertificatePayloadBytes=ms=>ms.flatMap(P.certificateEvidence).filter(c=>c.kind==='certificate').map(c=>c.bytes);
if(typeof ipsecUniqueCertificateBytes==='function')ipsecUniqueCertificateBytes=xs=>{const seen=new Set();return xs.filter(a=>{const key=P.hex(a);if(!P.certificateShape(a)||seen.has(key))return false;seen.add(key);return true;});};
if(typeof ipsecSessionRowFromGroup==='function')ipsecSessionRowFromGroup=makeIpsecRow;
if(typeof analyzeIpsecTraffic==='function'){
 const original=analyzeIpsecTraffic;
 analyzeIpsecTraffic=function(pageId,frames,source,containerType){const a=original(pageId,frames,source,containerType);return cleanAnalysis(a);};
}
if(typeof sortProtocolRowsByCompleteness==='function')sortProtocolRowsByCompleteness=(rows,key)=>P.certificateFirst(rows,key);
if(typeof parseTlsTransportStream==='function')parseTlsTransportStream=bytes=>P.tlsStream(bytes);
if(typeof parseTlsCertificateList==='function')parseTlsCertificateList=(body,version='TLS 1.2')=>{try{return P.certificateList(body,version).map(c=>c.bytes);}catch{return [];}};
if(typeof parseTlsCertificateInfos==='function')parseTlsCertificateInfos=function(handshakes,role,context={}){return (handshakes||[]).flatMap(item=>{try{return P.certificateList(item.body,context.protocolVersion).map((c,i)=>({...tlsCertificateInfo(c.bytes,role,{...context,certificateIndex:i}),location:{coordinate:'handshake-body',offset:c.offset,length:c.length},entryExtensionsHex:c.extensionsHex}));}catch(e){item.certificateParseError=e.message;return [];}});};
if(typeof TLS_CIPHER_SUITE_DETAILS!=='undefined')for(const [code,name,mode]of [[0x00c6,'TLS_SM4_GCM_SM3','GCM'],[0x00c7,'TLS_SM4_CCM_SM3','CCM']])TLS_CIPHER_SUITE_DETAILS[code]={name,protocol:'TLS 1.3',standard:'RFC8998',keyExchange:'由key_share/psk扩展确定',authentication:'由CertificateVerify/PSK确定',bulkCipher:'SM4',mode,recordProtection:`SM4-${mode} AEAD`,mac:'AEAD',prf:'HKDF-SM3',digest:'SM3'};
function tlsAuthRows(stream,role,version,context){const out=[];for(const h of stream.handshakes){if(![11,12,13,15,16,20,25].includes(h.type))continue;const entry={role,type:h.type,name:h.typeName,recordEndOffset:h.recordEndOffset,bodyHex:P.hex(h.body)};try{if(h.type===15)entry.signature=P.signatureField(h.body,version==='TLS 1.2'||version==='TLS 1.3');if(h.type===12)entry.keyExchange=P.serverKeyExchange(h.body,context);if(h.type===11)entry.certificates=P.certificateList(h.body,version).map(c=>({offset:c.offset,length:c.length,isX509:c.isX509}));}catch(e){entry.parseStatus=e.message;}out.push(entry);}return out;}
function tlsVersionEvidence(clientHello,serverHello,clientStream,serverStream,selectedVersion){
 if(serverHello.cipherSuite)return {source:'server-hello',label:selectedVersion,versions:[selectedVersion]};
 if(clientHello.version&&clientStream.handshakes.some(h=>h.type===1&&h.body?.length>=38)){
  const offered=clientHello.offeredVersions||clientHello.negotiatedVersion||clientHello.version;
  return {source:'client-hello',label:offered+'（仅观察到客户端提议）',versions:[offered]};
 }
 const versions=[...new Set([...clientStream.records,...serverStream.records].map(r=>r.versionName).filter(Boolean))];
 const label=versions.length?versions.map(v=>v.replace(/^TLS record /,'TLS 记录层 ')).join(' / '):'TLS / TLCP';
 return {source:'record-layer',label:label+'（未捕获握手）',versions};
}
if(typeof tlsSessionRowFromGroup==='function'){
 const original=tlsSessionRowFromGroup;
 tlsSessionRowFromGroup=async function(pageId,group,sequence,containerType){const row=await original(pageId,group,sequence,containerType);if(!row?.tlsDetail)return row;cleanRow(row);const d=row.tlsDetail;
  try{const ep=tlsSessionEndpoints(group.frames),ct=tlsReassembledEvidence(group.frames,ep.client,ep.server),st=tlsReassembledEvidence(group.frames,ep.server,ep.client);let cs=P.tlsCapturedStream(ct.bytes,{helloType:1}),ss=P.tlsCapturedStream(st.bytes,{helloType:2});const ch=parseTlsClientHello(cs.handshakes.find(h=>h.type===1)?.body),sh=parseTlsServerHello(ss.handshakes.find(h=>h.type===2)?.body),version=sh.negotiatedVersion||sh.version||d.protocolVersion;
   if(version==='TLS 1.3'){cs=P.tlsCapturedStream(ct.bytes,{version,helloType:1});ss=P.tlsCapturedStream(st.bytes,{version,helloType:2});}
   const context={version,keyExchange:sh.cipherSuiteInfo?.keyExchange||'',clientRandom:ch.randomHex?P.unhex(ch.randomHex):empty,serverRandom:sh.randomHex?P.unhex(sh.randomHex):empty};
   if(version==='TLCP 1.1'&&/^TLCP_((ECC|ECDHE)_SM4_(CBC|GCM)_SM3|RSA_SM4_(CBC|GCM)_(SM3|SHA256))$/.test(sh.cipherSuiteInfo?.name||'')&&window.WorkspaceTlcpVerification){
    const input={version,suiteName:sh.cipherSuiteInfo?.name,clientStream:cs,serverStream:ss,clientTransport:ct,serverTransport:st,clientCertificates:d.clientCertificates,serverCertificates:d.serverCertificates};
    if(ss.handshakes.some(h=>h.type===12))d.serverKeyExchangeVerify=await WorkspaceTlcpVerification.verify('server',input);
    const associated=d.serverKeyExchangeVerify?.verified===true&&d.serverKeyExchangeVerify.clientHelloEvidence;
    if(associated){
     const raw=P.unhex(associated.rawHex),selected=parseTlsClientHello(raw.slice(4));
     Object.assign(ch,selected);context.clientRandom=P.unhex(selected.randomHex);
     d.clientHelloAssociation={...associated,note:'由服务端签名唯一匹配ClientRandom；不表示扩展或整段ClientHello经过签名认证。'};
     d.clientHelloCandidates=cs.handshakes.filter(h=>h.type===1).map(h=>({rawHex:P.hex(h.raw),recordEndOffset:h.recordEndOffset}));
     Object.assign(d,{clientRandom:selected.randomHex||'',clientSessionId:selected.sessionIdHex||'',clientCipherSuites:selected.cipherSuitesText||'',clientCipherSuiteInfos:selected.cipherSuiteInfos||[],clientTlcpStandardCipherSuiteCount:selected.tlcpStandardCipherSuiteCount||0,clientCompressionMethods:selected.compressionMethodsText||'',clientExtensions:selected.extensionsText||''});
     const fields={'客户端随机数':d.clientRandom,'客户端会话 ID':d.clientSessionId,'客户端压缩方法':d.clientCompressionMethods,'客户端扩展':d.clientExtensions,'客户端 TLCP 标准套件数量':d.clientTlcpStandardCipherSuiteCount};
     row.detailLines=(row.detailLines||[]).map(line=>{const key=Object.keys(fields).find(k=>line.startsWith(k+'：'));return key?key+'：'+(fields[key]===''?'-':fields[key]):line;});
     row.detailLines.push(`ClientHello关联：服务端签名唯一匹配帧 ${associated.frameIndex} 的随机数；原始候选消息均保留。`);
    }
    if(cs.handshakes.some(h=>h.type===15))d.certificateVerify=await WorkspaceTlcpVerification.verify('client',input);
   }else if(version==='TLCP 1.1'){
    const suite=sh.cipherSuiteInfo?.name||sh.cipherSuite||'未识别套件';
    for(const key of ['serverKeyExchangeVerify','certificateVerify'])if(d[key])d[key]={...d[key],status:'未执行',executed:false,verified:null,note:`实际协商套件：${suite}。${/IBC|IBSDH/.test(suite)?'此处为标识密码认证，不能套用SM2证书验签；当前尚未接入该套件的自动验签。':'当前未接入此套件的自动验签。'}已保留签名报文，不代表签名失败。`};
   }
   d.authenticationMessages=[...tlsAuthRows(cs,'client',version,context),...tlsAuthRows(ss,'server',version,context)];d.handshakeEvidence=P.tlsStatus(cs,ss,version);d.handshakeComplete=null;d.negotiatedProtocolVersion=sh.cipherSuite?'服务端选择 '+version:'未观察到ServerHello';d.versionEvidence=tlsVersionEvidence(ch,sh,cs,ss,version);d.protocolVersion=d.versionEvidence.label;row.protocol=d.protocolVersion;d.cipherSuite=sh.cipherSuite||'未观察到服务端套件选择';d.cipherSuiteInfo=sh.cipherSuiteInfo||null;
   d.authMode=ss.handshakes.some(h=>h.type===13)?'服务端请求客户端认证':d.clientCertificates.length?'已提取客户端证书':d.serverCertificates.length?'已提取服务端证书':version==='TLS 1.3'?'认证内容位于加密握手内':'未捕获认证证书';
   d.captureIssues=[...cs.issues.map(issue=>'客户端：'+issue),...ss.issues.map(issue=>'服务端：'+issue)];
   d.handshakeEvidence+=(cs.issues.length+ss.issues.length?`；${join([...cs.issues,...ss.issues])}`:'');row.fields={...row.fields,协议版本:d.protocolVersion,密码套件:d.cipherSuite,认证方式:d.authMode,捕获状态:d.handshakeEvidence};row.sessionStatus=d.handshakeEvidence;d.label=row.sessionStatus;d.observedFrames=group.frames.map(f=>({index:f.index,time:f.timestamp,source:f.parsed?.srcIp,destination:f.parsed?.dstIp}));row.search=[row.search,d.handshakeEvidence,d.authMode].join(' ').toLowerCase();
  }catch(e){d.evidenceParseStatus=e.message;}return row;};
}
if(typeof tlsRawRecordRow==='function'){const old=tlsRawRecordRow;tlsRawRecordRow=function(...args){const row=old(...args);if(!row)return row;cleanRow(row);if(row.tlsDetail&&!row.tlsDetail.serverRandom){row.tlsDetail.cipherSuite='未观察到服务端套件选择';row.tlsDetail.cipherSuiteInfo=null;if(row.fields){row.fields.密码套件='未观察到服务端套件选择';row.fields.密钥交换='未观察到服务端套件选择';}}if(row.tlsDetail){row.tlsDetail.authMode='仅观察到单向/裸记录；认证方向与结果未确定';row.tlsDetail.handshakeEvidence='仅观察到单向/裸记录，无法确定双向握手完成状态';}return row;};}
// Every protocol overview is factual. Do not replace unrelated certificate checks.
if(typeof renderProtocolSummary==='function')renderProtocolSummary=function(id){const a=typeof state!=='undefined'?state.protocolAnalyses?.[id]:null,rows=a?.filteredRows||[];const count=rows.filter(r=>P.hasCertificate(r)).length;return `<span>会话 ${rows.length}</span><span>含证书会话 ${count}（优先显示）</span><span>协议 ${escape(join(rows.map(r=>r.protocol),'未捕获'))}</span>`;};
if(typeof renderProtocolRiskItems==='function')renderProtocolRiskItems=()=>({__html:''});
if(typeof renderTlsFullRow==='function'){const original=renderTlsFullRow;renderTlsFullRow=function(label,...args){if(/风险|密评|国密合规/.test(String(label)))return '';return original(label,...args);};}
function copy(label,value,meta=''){if(!value)return '';return `<div class="protocol-copy-block"><div class="protocol-copy-head"><strong>${escape(label)}</strong><span>${escape(meta)}</span><button type="button" class="small-button" data-copy-value>复制</button></div><code class="copy-value-raw" hidden>${escape(value)}</code><pre class="protocol-copy-code copy-value-content">${escape(value)}</pre></div>`;}
function coords(l){return l?`帧 ${l.frameIndex??'未定位'} · ${l.coordinate} [${l.offset}, ${l.end})`:'';}
function renderIkeDetail(row,mode='inline'){
 const source=row.ipsecDetail||{},d={...source,messages:(source.messages||[]).map(m=>m.hashVerification?{...m,decryption:{...(m.decryption||{}),status:m.decryption?.status||'明文载荷，HASH校验通过',hashVerification:m.hashVerification}}:m)},pairs=(a,b,c,e)=>renderTlsPairRow(a,b||'未捕获',c,e||'未捕获');
 const head=`<table class="result-table tls-detail-table"><tbody>${pairs('协议',d.protocolVersion,'捕获状态',d.handshakeEvidence)}${pairs('SA来源',d.proposalSource,'实际可见认证算法',d.authAlgorithm)}${pairs('加密算法',d.encryptionAlgorithm,'完整性算法',d.macAlgorithm)}${pairs('PRF',d.prfAlgorithm,'密钥交换组',d.asymmetricAlgorithm)}${pairs('发起方SPI',d.initiatorSpi,'响应方SPI',d.responderSpi)}</tbody></table>`;
 if(mode!=='dialog')return head;
 const certs=`<table class="result-table tls-detail-table"><tbody>${renderTlsCertificateRows('发起方证书',d.clientCertificates||[],'data-ipsec-cert-export')}${renderTlsCertificateRows('响应方证书',d.serverCertificates||[],'data-ipsec-cert-export')}</tbody></table>`;
 const refs=(d.certificateReferences||[]).map(c=>`<p>${escape(c.kind)} · 编码${c.encoding} · ${escape(coords(c.location))}${c.url?' · '+escape(c.url):''}${c.error?' · '+escape(c.error):''}</p>`).join('');
 const proposals=(d.proposals||[]).map(p=>`<details><summary>帧 ${p.frameIndex??'?'} · ${escape(p.sender||'')} · ${escape(p.exchange||'')} · Proposal ${p.number??'?'} · 协议ID ${p.protocolId??'?'}</summary><pre>${escape(JSON.stringify(safePlain(p),null,2))}</pre></details>`).join('');
 const auth=(d.authentication||[]).map((a,i)=>{const checked=a.kind==='hash'&&(d.messages||[]).find(m=>m.frameIndex===a.location?.frameIndex&&m.decryption?.hashVerification?.verified&&m.decryption.hashVerification.valueHex===P.hex(a.bytes||empty));const signed=(d.messages||[]).find(m=>m.frameIndex===a.location?.frameIndex&&m.signatureVerification?.verified&&m.signatureVerification.signatureHex===P.hex(a.bytes||empty));return copy(`${i+1}. ${a.algorithm||a.kind}`,P.hex(a.bytes||empty),`${coords(a.location)} · ${a.error||(signed?signed.signatureVerification.kind+' RSA签名值验证通过':checked?checked.decryption.hashVerification.kind+'校验通过':'仅提取，未执行认证验签')}`)+(a.algorithmIdentifier?copy('签名AlgorithmIdentifier DER',a.algorithmIdentifier.derHex,a.algorithmIdentifier.oid):'');}).join('');
 const messages=(d.messages||[]).map(m=>`<details><summary>帧 ${m.frameIndex??'?'} · ${escape(m.sender)} · ${escape(m.exchange)} · ID ${escape(m.messageId)} · ${m.encrypted?'加密载荷':m.decryption?escape(m.decryption.status):'明文载荷'}${m.retransmissions?` · 重传${m.retransmissions}`:''}</summary>${m.issues?.length?`<p>${escape(m.issues.join('；'))}</p>`:''}${m.decryption?.hashVerification?.verified?copy(m.decryption.hashVerification.kind+'完整核验原文',m.decryption.hashVerification.inputHex,m.decryption.hashVerification.prf):''}${m.payloads.map(p=>copy(`${p.name} (${p.type})`,p.bodyHex,coords(p.location))).join('')}</details>`).join('');
 const rsaProof=(d.messages||[]).filter(m=>m.signatureVerification?.verified).map(m=>{const v=m.signatureVerification;return `<details><summary>帧 ${m.frameIndex} · ${escape(v.kind)} RSA签名值验证通过</summary>`+copy('完整HASH核验原文',v.inputHex,v.prf)+copy('HASH实值',v.hashHex)+copy('签名值',v.signatureHex)+copy('所用RSA模数',v.publicKey.modulusHex)+copy('所用RSA指数',v.publicKey.exponentHex)+'</details>';}).join('');
 return head+certs+refs+`<section class="protocol-evidence-section"><h3>SA提议与响应（不混合不同候选）</h3>${proposals||'<p>未捕获可解析SA</p>'}<h3>认证与签名字段</h3>${rsaProof}${auth||'<p>未捕获可见认证载荷</p>'}<h3>完整交换顺序与载荷</h3>${messages}</section>`;
}
if(typeof renderIpsecSessionDetail==='function')renderIpsecSessionDetail=renderIkeDetail;
if(typeof renderTlsSessionDetail==='function'){const old=renderTlsSessionDetail;renderTlsSessionDetail=function(row,mode){let original=old(row,mode);if(String(row.sessionId||'').startsWith('tls-raw'))original=original.replace(/服务端证书信息|服务端证书链/g,'Certificate载荷（方向未确定）');if(mode!=='dialog')return original;const messages=row.tlsDetail?.authenticationMessages||[];return original+`<section class="protocol-evidence-section"><h3>认证过程原始字段</h3>${messages.map(m=>`<details><summary>${escape(m.role)} · ${escape(m.name)} · 记录结束偏移 ${m.recordEndOffset??'?'}</summary>${m.parseStatus?`<p>${escape(m.parseStatus)}</p>`:''}${m.signature?copy('签名值',P.hex(m.signature.bytes),m.signature.algorithm):''}${m.keyExchange?.signedBytes?copy('ServerKeyExchange精确签名原文',P.hex(m.keyExchange.signedBytes)):''}${copy('完整握手消息体',m.bodyHex)}${m.keyExchange?`<pre>${escape(JSON.stringify(safePlain(m.keyExchange),null,2))}</pre>`:''}</details>`).join('')||'<p>未捕获可见认证握手，原始加密记录保留在记录列表。</p>'}</section>`;};}
// Keep existing row IDs, expansion controls and export handlers; remove only the
// retired risk presentation, not protocol parameters or verification errors.
function withoutRiskMarkup(html){const template=document.createElement('template');template.innerHTML=html;template.content.querySelectorAll('.risk-badge,.protocol-risk-list').forEach(e=>e.remove());for(const table of template.content.querySelectorAll('table')){const header=table.querySelector('thead tr');if(!header)continue;const indices=[...header.children].map((e,i)=>/^(?:风险|风险等级|风险提示)$/.test(e.textContent.trim())?i:-1).filter(i=>i>=0).reverse();for(const row of table.rows)if(row.closest('table')===table)for(const index of indices)row.cells[index]?.remove();}return template.innerHTML;}
for(const name of ['renderTlsProtocolRows','renderIpsecProtocolRows','renderProtocolRows','renderProtocolResults'])if(typeof window[name]==='function'){const original=window[name];window[name]=function(...args){const id=args[0];if(protocolIds.has(id)&&typeof state!=='undefined'){const analysis=state.protocolAnalyses?.[id];if(analysis){cleanAnalysis(analysis);if(analysis.rows)analysis.rows=P.certificateFirst(analysis.rows);if(analysis.filteredRows)analysis.filteredRows=P.certificateFirst(analysis.filteredRows);}}const html=original.apply(this,args);return typeof html==='string'?withoutRiskMarkup(html):html;};}
const engine={
 async digest(hash,data){if(typeof computeHashDigestBytes!=='function')throw Error('摘要引擎未加载');return computeHashDigestBytes(hash,data);},
 async hmac(hash,key,data){if(typeof hmacDigestBytes==='function')return hmacDigestBytes(hash,key,data);const k=await crypto.subtle.importKey('raw',key,{name:'HMAC',hash},false,['sign']);return new Uint8Array(await crypto.subtle.sign('HMAC',k,data));},
 async cbcNoPadding(data,key,iv,cipher){
  if(cipher==='SM4-CBC'){if(typeof sm4RoundKeys!=='function')throw Error('SM4引擎未加载');const roundKeys=[...sm4RoundKeys(key)].reverse(),out=new Uint8Array(data.length);let prev=iv;for(let i=0;i<data.length;i+=16){const block=sm4CryptBlock(data.subarray(i,i+16),roundKeys);for(let j=0;j<16;j++)out[i+j]=block[j]^prev[j];prev=data.subarray(i,i+16);}return out;}
  if(!window.forge)throw Error('原始CBC解密引擎未加载');const bin=a=>Array.from(a,b=>String.fromCharCode(b)).join(''),c=forge.cipher.createDecipher(cipher==='3DES-CBC'?'3DES-CBC':'AES-CBC',bin(key));c.start({iv:bin(iv)});c.update(forge.util.createBuffer(bin(data)));if(!c.finish(()=>true))throw Error('CBC解密失败');return Uint8Array.from(c.output.getBytes(),x=>x.charCodeAt(0));
 }
};
// SPI is hexadecimal data, not case-sensitive text. Validate the complete batch
// before invoking the engine so duplicates and bad parameters cannot partly apply.
function ikeConfigKey(initiatorSpi,responderSpi,sender){
 return `${String(initiatorSpi).toLowerCase()}|${String(responderSpi).toLowerCase()}|${sender}`;
}
function parseIkeDecryptConfig(text){
 if(typeof text!=='string'||new TextEncoder().encode(text).length>65536)throw Error('参数JSON最多64KiB');
 let entries;try{entries=JSON.parse(text);}catch{throw Error('解密参数不是有效JSON');}
 if(!Array.isArray(entries)||!entries.length||entries.length>128)throw Error('参数须为1至128条配置的数组');
 const seen=new Set();
 return entries.map((c,index)=>{
  const fail=message=>{throw Error(`配置${index+1}：${message}`);};
  if(!c||typeof c!=='object'||Array.isArray(c))fail('每项必须是配置对象');
  for(const name of ['initiatorSpi','responderSpi'])if(typeof c[name]!=='string'||!/^[a-fA-F0-9]{16}$/.test(c[name]))fail(`${name}须为16位Hex字符串`);
  const version=c.version??2;
  const verifyOnly=version===1&&c.mode==='verify-hash',automatic=version===1&&(c.ivMode==='auto'||verifyOnly);
  if(!(automatic?c.sender==='both':['initiator','responder'].includes(c.sender)))fail(automatic?'自动IV使用sender=both（双向共享上下文）':'sender须为initiator或responder');
  if(![1,2].includes(version))fail('version须为1或2');
  if(version===1&&!automatic&&(!Number.isSafeInteger(c.frameIndex)||c.frameIndex<0))fail('IKEv1须明确frameIndex及该帧ivHex');
  const id=ikeConfigKey(c.initiatorSpi,c.responderSpi,c.sender)+(version===1?'|v1|'+(verifyOnly?'verify-hash':automatic?'auto':c.frameIndex):'');
  if(seen.has(id))fail('同一SPI/方向存在重复配置（Hex大小写视为相同）');
  seen.add(id);
  if(c.rsaPublicKeys!==undefined){
   if(!verifyOnly&&!(version===1&&automatic&&c.skeyidHex!==undefined))fail('RSA SIG核验需verify-hash或带SKEYID的IKEv1自动解密配置');
   if(!c.rsaPublicKeys||typeof c.rsaPublicKeys!=='object'||Array.isArray(c.rsaPublicKeys)||!Object.keys(c.rsaPublicKeys).length)fail('RSA公钥按initiator/responder分别配置');
   for(const [role,k]of Object.entries(c.rsaPublicKeys)){if(!['initiator','responder'].includes(role)||!k||typeof k!=='object')fail('RSA公钥角色错误');let n,e;try{n=P.unhex(k.modulusHex);e=P.unhex(k.exponentHex);}catch{fail('RSA模数/指数须为有效Hex');}if(n.length<64||n.length>1024||n[0]===0||!(n.at(-1)&1)||!e.length||e.length>8||e[0]===0||!(e.at(-1)&1)||e.length===1&&e[0]<3)fail('RSA模数/指数范围错误');}
  }
  if(verifyOnly){if(!['SHA-1','SHA-256','SHA-384','SHA-512','MD5','SM3'].includes(c.prfHash))fail('HASH核验需明确prfHash');let key;try{key=P.unhex(c.skeyidHex);}catch{fail('SKEYID须为有效Hex');}if(!key?.length||key.length>128)fail('SKEYID长度错误');return {...c,initiatorSpi:c.initiatorSpi.toLowerCase(),responderSpi:c.responderSpi.toLowerCase(),skeyidHex:P.hex(key)};}
  const sizes={'AES-GCM':[16,24,32],'AES-CBC':[16,24,32],'SM4-CBC':[16],'3DES-CBC':[24]};
  if(!Object.hasOwn(sizes,c.cipher))fail('cipher须为AES-GCM、AES-CBC、SM4-CBC或3DES-CBC');
  const field=(name,allowed)=>{
   let bytes;try{bytes=P.unhex(c[name]);}catch{fail(`${name}须为有效Hex字符串`);}
   if(!bytes.length||allowed&&!allowed.includes(bytes.length))fail(`${name}长度错误${allowed?'（字节：'+allowed.join('/')+'）':''}`);
   return P.hex(bytes);
  };
  const result={...c,initiatorSpi:c.initiatorSpi.toLowerCase(),responderSpi:c.responderSpi.toLowerCase(),keyHex:field('keyHex',sizes[c.cipher])};
  if(version===1){
   if(c.cipher==='AES-GCM')fail('IKEv1此入口仅支持CBC');
   if(automatic){if(!['SHA-1','SHA-256','SHA-384','SHA-512','MD5','SM3'].includes(c.hash))fail('自动IV须指定协商hash');if(c.ivHex!==undefined||c.frameIndex!==undefined)fail('自动IV不要同时指定ivHex或frameIndex');}
   else result.ivHex=field('ivHex',[c.cipher==='3DES-CBC'?8:16]);
   if(c.skeyidHex!==undefined){if(!automatic)fail('HASH核验需自动会话模式取得完整材料');if(!['SHA-1','SHA-256','SHA-384','SHA-512','MD5','SM3'].includes(c.prfHash))fail('HASH核验需prfHash');result.skeyidHex=field('skeyidHex');if(result.skeyidHex.length>256)fail('SKEYID最多128字节');}
   if(c.skeyidAHex!==undefined){if(!automatic||!['SHA-1','SHA-256','SHA-384','SHA-512','MD5','SM3'].includes(c.prfHash))fail('阶段二HASH核验需自动模式和prfHash');result.skeyidAHex=field('skeyidAHex');if(result.skeyidAHex.length>256)fail('SKEYID_a最多128字节');}
  }else if(c.cipher==='AES-GCM'){
   result.saltHex=field('saltHex',[4]);result.tagBytes=c.tagBytes??16;
   if(![8,12,16].includes(result.tagBytes))fail('tagBytes须为8、12或16');
  }else{
   if(!['HMAC-SHA1-96','HMAC-SHA256-128','HMAC-SHA384-192','HMAC-SHA512-256','HMAC-SM3-128'].includes(c.integrity))fail('必须明确受支持的完整性算法，不跳过ICV');
   result.integrityKeyHex=field('integrityKeyHex');
  }
  return result;
 });
}
const keyTexts=new Map(),simpleDrafts=new Map(),panelDrafts=new Map();let decryptGeneration=0;
let decryptStatuses=new WeakMap();
const currentIpsecAnalysis=pageId=>typeof state!=='undefined'?(pageId==='protocol-all'?state.protocolAnalyses?.['protocol-all']?.analyses?.ipsec:state.protocolAnalyses?.ipsec):null;
function simpleIkeConfig(row,values){
 const group=groupsByRow.get(row),first=group?.messages?.[0],detail=row?.ipsecDetail;
 if(!first||!detail)throw Error('请先选择已解析的IKE会话');
 const initiatorSpi=detail.initiatorSpi,responderSpi=detail.responderSpi;
 if(!/^[a-f\d]{16}$/i.test(initiatorSpi)||!(/^[a-f\d]{16}$/i.test(responderSpi))||/^0+$/.test(responderSpi))throw Error('该会话尚未捕获完整的双方SPI，无法匹配解密配置');
 const base={version:first.major,initiatorSpi,responderSpi};
 if(first.major===1){
  if(values.purpose==='hash')return {...base,mode:'verify-hash',sender:'both',prfHash:values.prfHash,skeyidHex:values.skeyidHex};
  const config={...base,ivMode:'auto',sender:'both',cipher:values.cipher,hash:values.hash,keyHex:values.keyHex};
  if(values.skeyidHex)Object.assign(config,{skeyidHex:values.skeyidHex,prfHash:values.prfHash});
  if(values.skeyidAHex)Object.assign(config,{skeyidAHex:values.skeyidAHex,prfHash:values.prfHash});
  return config;
 }
 const config={...base,sender:values.sender,cipher:values.cipher,keyHex:values.keyHex};
 if(values.cipher==='AES-GCM')Object.assign(config,{saltHex:values.saltHex,tagBytes:16});
 else Object.assign(config,{integrity:values.integrity,integrityKeyHex:values.integrityKeyHex});
 return config;
}
function mount(){
 const page=document.querySelector('.tool-page[data-tool-id="ipsec"],.tool-page[data-tool-id="protocol-all"]');
 if(!page||page.querySelector('[data-ike-decrypt-panel]'))return;
 const pageId=page.dataset.toolId;let keyText=keyTexts.get(pageId)||'';
 const panel=document.createElement('details');panel.dataset.ikeDecryptPanel='';panel.className='protocol-evidence-section';
 panel.innerHTML=`<summary>使用会话密钥解密或核验（可选）</summary>
  <p class="ike-intro">先解析流量，再选一条会话；只有拿到该会话的密钥材料时才需要这里。选择会话后自动填写双方 SPI，无须编写 JSON。</p>
  <form data-ike-simple class="ike-simple-form">
   <label class="ike-wide">1. 选择会话<select data-ike-session aria-label="要处理的IKE会话"></select></label>
   <p class="ike-session-note" data-ike-session-note></p>
   <label data-ike-purpose-field>2. 要做什么<select data-ike-purpose></select></label>
   <div class="ike-fields" data-ike-simple-fields>
    <label data-ike-field="sender">报文方向<select data-ike-value="sender"><option value="initiator">发起方 → 响应方</option><option value="responder">响应方 → 发起方</option></select><small>两个方向的密钥不同；需要分别执行。</small></label>
    <label data-ike-field="cipher">加密算法<select data-ike-value="cipher"><option>AES-GCM</option><option>AES-CBC</option><option>SM4-CBC</option><option>3DES-CBC</option></select></label>
    <label data-ike-field="keyHex">会话加密密钥（Hex）<input data-ike-value="keyHex" autocomplete="off" spellcheck="false" placeholder="粘贴密钥，不含 0x"></label>
    <label data-ike-field="saltHex">GCM Salt（4 字节 Hex）<input data-ike-value="saltHex" autocomplete="off" spellcheck="false"></label>
    <label data-ike-field="integrity">完整性算法<select data-ike-value="integrity"><option>HMAC-SHA256-128</option><option>HMAC-SHA1-96</option><option>HMAC-SHA384-192</option><option>HMAC-SHA512-256</option><option>HMAC-SM3-128</option></select></label>
    <label data-ike-field="integrityKeyHex">完整性密钥（Hex）<input data-ike-value="integrityKeyHex" autocomplete="off" spellcheck="false"></label>
    <label data-ike-field="hash">协商的摘要算法<select data-ike-value="hash"><option>SHA-256</option><option>SHA-1</option><option>SHA-384</option><option>SHA-512</option><option>SM3</option><option>MD5</option></select></label>
    <label data-ike-field="skeyidHex">SKEYID（Hex，核验阶段一 HASH）<input data-ike-value="skeyidHex" autocomplete="off" spellcheck="false" placeholder="已有 SKEYID 时填写；不是 PSK"></label>
    <label data-ike-field="skeyidAHex">SKEYID_a（Hex，核验阶段二 HASH）<input data-ike-value="skeyidAHex" autocomplete="off" spellcheck="false" placeholder="已有 SKEYID_a 时填写"></label>
    <label data-ike-field="prfHash">HASH 使用的 PRF 摘要<select data-ike-value="prfHash"><option>SHA-256</option><option>SHA-1</option><option>SHA-384</option><option>SHA-512</option><option>SM3</option><option>MD5</option></select></label>
   </div>
   <p class="ike-field-help" data-ike-field-help></p>
   <button type="submit" class="small-button" data-ike-simple-run>3. 执行并查看结果</button>
  </form>
  <p data-ike-decrypt-status role="status" aria-live="polite"></p>
  <details data-ike-advanced><summary>高级：批量配置、逐帧 IV 或 RSA 签名核验</summary>
   <p>一次处理多个方向或多个会话时，可输入 JSON 配置。IKEv1 逐帧模式需要 frameIndex 与 ivHex；RSA SIG 核验需要明确的 RSA 公钥。此入口保留原有配置格式。</p>
   <textarea data-ike-decrypt-keys rows="5" spellcheck="false" aria-label="IKE高级配置JSON"></textarea>
   <button type="button" class="small-button" data-ike-decrypt>执行高级配置</button>
  </details>`;
 const input=panel.querySelector('[data-ike-decrypt-keys]'),button=panel.querySelector('[data-ike-decrypt]'),notice=panel.querySelector('[data-ike-decrypt-status]');
 const simple=panel.querySelector('[data-ike-simple]'),simpleButton=panel.querySelector('[data-ike-simple-run]');
 const sessionSelect=panel.querySelector('[data-ike-session]'),purposeSelect=panel.querySelector('[data-ike-purpose]');
 const rows=currentIpsecAnalysis(pageId)?.rows?.filter(row=>groupsByRow.has(row))||[];
 sessionSelect.innerHTML='<option value="">请选择已解析会话</option>'+rows.map((row,i)=>`<option value="${i}">${escape(row.ipsecDetail?.protocolVersion||'IKE')} · ${escape(row.sourceAddress||'')} → ${escape(row.destinationAddress||'')} · ${escape(row.ipsecDetail?.initiatorSpi||'')}</option>`).join('');
 const value=name=>panel.querySelector(`[data-ike-value="${name}"]`).value;
 function syncSimple(){
  const row=rows[Number(sessionSelect.value)],group=rows.length&&sessionSelect.value!==''?groupsByRow.get(row):null,v1=group?.messages?.[0]?.major===1;
  sessionSelect.disabled=rows.length===0;
  for(const selector of ['[data-ike-purpose-field]','[data-ike-simple-fields]','[data-ike-field-help]'])panel.querySelector(selector).hidden=!group;
  simpleButton.disabled=!group||button.disabled;
  const previous=purposeSelect.value;
  purposeSelect.innerHTML=v1?'<option value="decrypt">解密加密报文，可同时核验 HASH</option><option value="hash">只核验明文 HASH，不解密</option>':'<option value="decrypt">解密 SK/SKF 并校验完整性</option>';
  if(v1&&previous==='hash')purposeSelect.value='hash';
  const hashOnly=v1&&purposeSelect.value==='hash',gcm=!v1&&value('cipher')==='AES-GCM';
  for(const [name,visible] of Object.entries({sender:!v1,cipher:!hashOnly,keyHex:!hashOnly,saltHex:!v1&&gcm,integrity:!v1&&!gcm,integrityKeyHex:!v1&&!gcm,hash:v1&&!hashOnly,skeyidHex:v1,skeyidAHex:v1&&!hashOnly,prfHash:v1}))panel.querySelector(`[data-ike-field="${name}"]`).hidden=!visible;
  panel.querySelector('[data-ike-session-note]').textContent=group?`已从会话读取双方 SPI：${row.ipsecDetail.initiatorSpi} / ${row.ipsecDetail.responderSpi}。算法提示：${row.ipsecDetail.encryptionAlgorithm}；请以实际密钥材料为准。`:'请先解析流量并选择会话。';
  panel.querySelector('[data-ike-field-help]').textContent=hashOnly?'输入 SKEYID 和 PRF 摘要；SKEYID 不是预共享密钥 PSK。':v1?'输入会话加密密钥与协商摘要；完整交换可自动推导 IV。HASH 核验仅在填写相应 SKEYID 时执行。':gcm?'输入此方向的加密密钥和 4 字节 Salt；Tag 将按报文校验。':'输入此方向的加密密钥、完整性算法和完整性密钥；ICV 校验失败时不会采用明文。';
 }
 const sessionKey=row=>[row?.ipsecDetail?.protocolVersion,row?.ipsecDetail?.initiatorSpi,row?.ipsecDetail?.responderSpi].join('|');
 const fieldNames=['sender','cipher','keyHex','saltHex','integrity','integrityKeyHex','hash','skeyidHex','skeyidAHex','prfHash'];
 const saveSimple=()=>{const row=rows[Number(sessionSelect.value)];if(sessionSelect.value!==''&&row)simpleDrafts.set(pageId,{sessionKey:sessionKey(row),purpose:purposeSelect.value,values:Object.fromEntries(fieldNames.map(name=>[name,value(name)]))});};
 sessionSelect.addEventListener('change',()=>{syncSimple();saveSimple();});purposeSelect.addEventListener('change',()=>{syncSimple();saveSimple();});panel.querySelector('[data-ike-value="cipher"]').addEventListener('change',()=>{syncSimple();saveSimple();});simple.addEventListener('input',saveSimple);
 const draft=simpleDrafts.get(pageId),draftIndex=draft&&rows.findIndex(row=>sessionKey(row)===draft.sessionKey);
 if(draftIndex>=0){sessionSelect.value=String(draftIndex);syncSimple();purposeSelect.value=draft.purpose;for(const name of fieldNames)if(draft.values[name]!==undefined)panel.querySelector(`[data-ike-value="${name}"]`).value=draft.values[name];}
 syncSimple();
 input.value=keyText;
 const saved=decryptStatuses.get(currentIpsecAnalysis(pageId));
 notice.textContent=saved?.input===keyText?saved.text:'';
 input.addEventListener('input',()=>{keyText=input.value;keyTexts.set(pageId,keyText);decryptGeneration++;decryptStatuses.delete(currentIpsecAnalysis(pageId));notice.textContent=button.disabled?'输入已改变，本次处理已取消；已有结果保留。':'';remember();});
 button.onclick=async()=>{
  const analysis=currentIpsecAnalysis(pageId),token=++decryptGeneration;
  const valid=()=>token===decryptGeneration&&page.isConnected&&currentIpsecAnalysis(pageId)===analysis;
  const status=(text,persist=true)=>{notice.textContent=text;if(analysis){if(persist)decryptStatuses.set(analysis,{input:keyText,text});else decryptStatuses.delete(analysis);}if(panelDrafts.has(pageId))panelDrafts.get(pageId).historical=false;remember();};
  try{
   if(!analysis)throw Error('请先解析流量包');
   const config=parseIkeDecryptConfig(input.value),bySession=new Map(config.map(c=>[ikeConfigKey(c.initiatorSpi,c.responderSpi,c.sender)+(c.version===1?'|v1|'+(c.mode==='verify-hash'?'verify-hash':c.ivMode==='auto'?'auto':c.frameIndex):''),c]));
   for(const c of config.filter(c=>c.version===1&&(c.ivMode==='auto'||c.mode==='verify-hash')))if(config.some(x=>x!==c&&x.version===1&&x.initiatorSpi===c.initiatorSpi&&x.responderSpi===c.responderSpi))throw Error('同一IKEv1 SA不能混用自动IV、HASH核验和逐帧配置');
   button.disabled=true;simpleButton.disabled=true;status(config.every(c=>c.mode==='verify-hash')?'正在核验HASH或所配置的RSA签名…':config.every(c=>c.version===1)?'正在处理IKEv1解密及所配置的HASH检查…':'正在按配置解密并核验报文…',false);
   let n=0,v1=0,hashVerified=0,signatureVerified=0,fragmented=0;const replacement=new Map();
   for(const row of analysis.rows){
    const original=groupsByRow.get(row);if(!original)continue;
    const group={...original,messages:[...original.messages]},handled=new Set();let changed=false;
    const anchor=group.messages.find(m=>m.major===1&&!/^0+$/.test(m.responderSpi));
    const verifier=anchor&&bySession.get(ikeConfigKey(anchor.initiatorSpi,anchor.responderSpi,'both')+'|v1|verify-hash');
    if(verifier){group.messages=await P.verifyIkev1Phase1Hashes(group.messages,verifier,engine);if(!valid())return;group.messages.forEach((m,i)=>handled.add(i));changed=true;}
    const automatic=anchor&&bySession.get(ikeConfigKey(anchor.initiatorSpi,anchor.responderSpi,'both')+'|v1|auto');
    if(automatic){group.messages=await P.decryptIkev1Session(group.messages,automatic,engine);if(!valid())return;v1+=group.messages.filter(m=>m.encrypted).length;group.messages.forEach((m,i)=>handled.add(i));changed=group.messages.some(m=>m.encrypted);}
    for(let i=0;i<group.messages.length;i++){
     if(!valid())return;
     if(handled.has(i))continue;
     const m=group.messages[i],match=bySession.get(ikeConfigKey(m.initiatorSpi,m.responderSpi,m.senderRole)+(m.major===1?'|v1|'+m.frameIndex:''));
     if(!match||!(m.major===1&&m.encrypted||m.major===2&&m.payloads.some(p=>p.type===46||p.type===53)))continue;
     try{
      if(m.major===1){group.messages[i]=await P.decryptIkev1(m,match,engine);v1++;}
      else if(m.payloads.some(p=>p.type===53)){
       const key=x=>[x.initiatorSpi,x.responderSpi,x.version,x.exchangeType,x.flags,x.messageId,x.srcIp,x.dstIp,x.srcPort,x.dstPort].join('|');
       const indices=group.messages.map((x,j)=>x.payloads.some(p=>p.type===53)&&key(x)===key(m)?j:-1).filter(j=>j>=0);
       const result=await P.decryptIkev2Fragments(indices.map(j=>group.messages[j]),match,engine);
       const anchor=indices.find(j=>group.messages[j].frameIndex===result.frameIndex);
       if(anchor===undefined)throw Error('SKF重组来源帧缺失');
       group.messages[anchor]=result;for(const j of indices)handled.add(j);
       fragmented++;
      }else{group.messages[i]=await P.decryptIkev2(m,match,engine);n++;}
     }catch(error){throw Error('帧'+m.frameIndex+'：'+error.message);}
     if(!valid())return;
     changed=true;
    }
    if(changed){hashVerified+=group.messages.filter(m=>(m.hashVerification||m.decryption?.hashVerification)?.verified).length;signatureVerified+=group.messages.filter(m=>m.signatureVerification?.verified).length;replacement.set(row,makeIpsecRow('ipsec',group,original._sequence||analysis.rows.indexOf(row)+1,analysis.containerType));}
   }
   if(!valid())return;
   if(!n&&!v1&&!fragmented&&!hashVerified&&!signatureVerified)throw Error('未匹配到可处理的IKE报文，请核对双方SPI、sender方向、IKEv1帧号及捕获内容');
   replaceIpsecRows(analysis,replacement,pageId);
   status(`${v1?`解密${v1}条IKEv1报文；`:''}${n||fragmented?`ICV/Tag校验后解密${n}条SK报文${fragmented?`，重组${fragmented}组SKF报文`:''}；`:''}${hashVerified?`HASH校验通过${hashVerified}条；类型和原文见报文详情`:'HASH/认证签名未校验'}`);
   if(signatureVerified)status(`${v1?`解密${v1}条IKEv1报文；`:''}RSA签名值验证通过${signatureVerified}条${hashVerified?`；HASH校验通过${hashVerified}条`:''}；完整材料见报文详情`);
   // Complete the live panel before rendering; the new panel restores this draft.
   // A busy draft would otherwise replace a successful result with an interrupted one.
   button.disabled=false;syncSimple();remember();
   if(typeof renderContent==='function'){
    const expanded=panel.open;renderContent();mount();
    const current=document.querySelector(`.tool-page[data-tool-id="${pageId}"] [data-ike-decrypt-panel]`);if(current)current.open=expanded;
   }
  }catch(e){if(valid())status(e.message);}
  finally{button.disabled=false;syncSimple();remember();}
 };
 simple.addEventListener('submit',event=>{event.preventDefault();try{
  const row=rows[Number(sessionSelect.value)];if(sessionSelect.value==='')throw Error('请先选择一条会话');
  const values=Object.fromEntries(fieldNames.map(name=>[name,value(name).trim()]));
  values.purpose=purposeSelect.value;
  saveSimple();
  const config=simpleIkeConfig(row,values);input.value=JSON.stringify([config]);keyText=input.value;keyTexts.set(pageId,keyText);button.onclick();
 }catch(error){notice.textContent=error.message;remember();}});
 (page.querySelector('.protocol-input-section,.protocol-inputs,.protocol-control-deck')||page).append(panel);
 const restored=panelDrafts.get(pageId);
 if(restored){globalThis.WorkspaceSessionRegistry?.forms.restore(panel,restored.form);syncSimple();keyText=input.value;if(keyText||keyTexts.has(pageId))keyTexts.set(pageId,keyText);notice.textContent=restored.running?'保存时运行中，未完成；未继续执行。':restored.text?`${restored.historical?'恢复的历史记录：':''}${restored.text}`:'';}
 const remember=()=>{if(!panel.isConnected)return;const form=globalThis.WorkspaceSessionRegistry?.forms.capture(panel);if(form)panelDrafts.set(pageId,{form,text:notice.textContent.replace(/^恢复的历史记录：/,''),running:button.disabled,historical:!!panelDrafts.get(pageId)?.historical});};
 for(const type of ['input','change','toggle'])panel.addEventListener(type,remember,true);
}
function captureIkePanel(){const page=document.querySelector('.tool-page[data-tool-id="ipsec"],.tool-page[data-tool-id="protocol-all"]'),panel=page?.querySelector('[data-ike-decrypt-panel]');if(panel)panelDrafts.set(page.dataset.toolId,{form:globalThis.WorkspaceSessionRegistry.forms.capture(panel),text:panel.querySelector('[data-ike-decrypt-status]').textContent.replace(/^恢复的历史记录：/,''),running:panel.querySelector('[data-ike-decrypt]').disabled,historical:!!panelDrafts.get(page.dataset.toolId)?.historical});}
function retainIpsecIdentity(before,after){
 const generated=after.sessionId,original=before.sessionId,seen=new WeakSet();
 const visit=value=>{
  if(!value||typeof value!=='object'||ArrayBuffer.isView(value)||value instanceof ArrayBuffer||seen.has(value))return;
  seen.add(value);
  for(const [key,descriptor]of Object.entries(Object.getOwnPropertyDescriptors(value))){
   if(!Object.hasOwn(descriptor,'value'))continue;
   const child=descriptor.value;
   if(['id','certificateId','certId','sessionId'].includes(key)&&typeof child==='string'&&typeof generated==='string'&&typeof original==='string'&&(child===generated||child.startsWith(generated+'|')))value[key]=original+child.slice(generated.length);
   else if(child&&typeof child==='object')visit(child);
  }
 };
 visit(after);
 for(const key of ['sessionId','index','sequence','timestamp','captureScope','sourceId','frameIndices','sourceAddress','sourcePort','destinationAddress','destinationPort'])if(Object.hasOwn(before,key))after[key]=before[key];
 return after;
}
function replaceIpsecRows(analysis,replacements,pageId){
 if(!analysis||!Array.isArray(analysis.rows)||!(replacements instanceof Map))throw Error('IKE会话更新缺少原结果或逐行对应。');
 for(const [before,after]of replacements)if(!analysis.rows.includes(before)||!before?.ipsecDetail||!after?.ipsecDetail)throw Error('IKE更新包含不属于本次结果的会话。');
 for(const [before,after]of replacements)retainIpsecIdentity(before,after);
 const current=typeof state==='undefined'?{}:state.protocolAnalyses||{},transfer=analysis.unifiedTransfer;
 const source=transfer?.kind==='ipsec'?transfer.sourceAnalysis:analysis;
 const parent=current['protocol-all']?.analyses?.ipsec===source?current['protocol-all']:null;
 // Shared source identity AND original row identity are required. An older
 // context must never replace a newer/different capture's independently held rows.
 const linked=source&&Array.isArray(source.rows)&&[...replacements.keys()].every(row=>source.rows.includes(row));
 const targets=new Map([[analysis,false]]);
 if(linked){
  targets.set(source,false);
  for(const [key,candidate]of Object.entries(current)){
   if(candidate?.unifiedTransfer?.kind==='ipsec'&&candidate.unifiedTransfer.sourceAnalysis===source)targets.set(candidate,false);
   else if(key==='protocol-all:ipsec'&&parent)targets.set(candidate,true);
  }
 }
 const newRows=P.certificateFirst((linked?source.rows:analysis.rows).map(row=>replacements.get(row)||row),'ipsecDetail');
 for(const [target,alias]of targets){
  target.rows=newRows;
  target.filteredRows=alias?target.rows:target.rows.filter(row=>protocolRowMatches(row,target.filters||{}));
 }
 if(linked&&parent){
  parent.rows=Object.values(parent.analyses).flatMap(item=>item.rows||[]);
  const C=window.WorkspaceUnifiedFlowCore;
  parent.filteredRows=C?C.filter(C.build(parent),parent.filters||{}).flatMap(group=>group.members.map(member=>member.row)):parent.rows;
 }
 return analysis.rows;
}
// A page handoff copies only this panel's data. Full workspace restoration
// deliberately clears maps and therefore cannot be reused for one flow.
function ikeContextPage(pageId){
 if(!['ipsec','protocol-all'].includes(pageId))throw Error('IKE材料所属页面无效。');
 return pageId;
}
function validatePageContext(context){
 if(!context||context.version!==1||typeof context.keyText!=='string'||Object.keys(context).some(key=>!['version','keyText','draft','panel'].includes(key)))throw Error('IKE携带材料格式无效。');
 const draft=context.draft,panel=context.panel;
 if(draft!==null&&(!draft||typeof draft.sessionKey!=='string'||typeof draft.purpose!=='string'||!draft.values||Object.values(draft.values).some(value=>typeof value!=='string')))throw Error('IKE携带的会话参数无效。');
 if(panel!==null){
  if(!panel||typeof panel.text!=='string'||typeof panel.running!=='boolean'||typeof panel.historical!=='boolean')throw Error('IKE携带的面板记录无效。');
  globalThis.WorkspaceSessionRegistry.forms.validate(panel.form);
 }
 return context;
}
function capturePageContext(pageId){
 ikeContextPage(pageId);
 const page=document.querySelector(`.tool-page[data-tool-id="${pageId}"]`),panel=page?.querySelector('[data-ike-decrypt-panel]');
 let keyText=keyTexts.get(pageId)||'',draft=simpleDrafts.get(pageId)||null,saved=panelDrafts.get(pageId)||null;
 if(panel){
  keyText=panel.querySelector('[data-ike-decrypt-keys]').value;
  const select=panel.querySelector('[data-ike-session]'),rows=currentIpsecAnalysis(pageId)?.rows?.filter(row=>groupsByRow.has(row))||[],row=select.value===''?null:rows[Number(select.value)];
  draft=row?{sessionKey:[row.ipsecDetail.protocolVersion,row.ipsecDetail.initiatorSpi,row.ipsecDetail.responderSpi].join('|'),purpose:panel.querySelector('[data-ike-purpose]').value,
   values:Object.fromEntries([...panel.querySelectorAll('[data-ike-value]')].map(control=>[control.dataset.ikeValue,control.value]))}:null;
  saved={form:globalThis.WorkspaceSessionRegistry.forms.capture(panel),text:panel.querySelector('[data-ike-decrypt-status]').textContent.replace(/^恢复的历史记录：/,''),running:panel.querySelector('[data-ike-decrypt]').disabled,historical:!!saved?.historical};
 }
 return structuredClone(validatePageContext({version:1,keyText,draft,panel:saved}));
}
function hasPageContext(pageId){
 const context=capturePageContext(pageId);
 return Boolean(context.keyText.length||context.draft||context.panel?.text||context.panel?.running);
}
function applyPageContext(pageId,snapshot){
 ikeContextPage(pageId);
 const context=structuredClone(validatePageContext(snapshot));
 if(context.panel?.running)throw Error('源IKE会话仍在执行核验，请完成或取消后再带入。');
 // Validate and clone every value before replacing any target entry. Original
// rows/groups and all other page drafts remain associated with their owners.
 if(context.keyText.length)keyTexts.set(pageId,context.keyText);else keyTexts.delete(pageId);
 if(context.draft)simpleDrafts.set(pageId,context.draft);else simpleDrafts.delete(pageId);
 if(context.panel)panelDrafts.set(pageId,{...context.panel,historical:!!context.panel.text||context.panel.historical});else panelDrafts.delete(pageId);
 const panel=document.querySelector(`.tool-page[data-tool-id="${pageId}"] [data-ike-decrypt-panel]`);
 if(panel){decryptGeneration++;panel.remove();mount();}
 return {copied:true,hasParameters:Boolean(context.keyText.length||context.draft),selectedSessionKey:context.draft?.sessionKey||''};
}
globalThis.WorkspaceSessionRegistry?.register('ike-evidence',{
 capture({pageIds}={}){captureIkePanel();const ids=['ipsec','protocol-all'].filter(id=>!pageIds||pageIds.includes(id)),selected=new Set(ids),groups=[],statuses=[],seen=new Set();for(const id of ids){const analysis=currentIpsecAnalysis(id);if(!analysis)continue;const saved=decryptStatuses.get(analysis);if(saved)statuses.push([analysis,{...saved}]);for(const row of analysis.rows||[]){const group=groupsByRow.get(row);if(group&&!seen.has(row)){seen.add(row);groups.push([row,group]);}}}return {version:1,groups,statuses,keys:[...keyTexts].filter(([id])=>selected.has(id)),drafts:[...simpleDrafts].filter(([id])=>selected.has(id)),panels:[...panelDrafts].filter(([id])=>selected.has(id))};},
 validate(data){if(data?.version!==1||!['groups','statuses','keys','drafts','panels'].every(k=>Array.isArray(data[k])))throw Error('工作区IKE证据无效。');const pages=new Set(['ipsec','protocol-all']);for(const key of ['keys','drafts','panels']){const seen=new Set();for(const pair of data[key]){if(!Array.isArray(pair)||pair.length!==2||!pages.has(pair[0])||seen.has(pair[0]))throw Error('工作区IKE页面记录无效。');seen.add(pair[0]);const value=pair[1];if(key==='keys'){if(typeof value!=='string')throw Error('工作区IKE密钥草稿无效。');}else if(key==='drafts'){if(!value||typeof value.sessionKey!=='string'||typeof value.purpose!=='string'||!value.values||Object.values(value.values).some(v=>typeof v!=='string'))throw Error('工作区IKE表单草稿无效。');}else{if(!value||typeof value.text!=='string'||typeof value.running!=='boolean'||typeof value.historical!=='boolean')throw Error('工作区IKE历史状态无效。');globalThis.WorkspaceSessionRegistry.forms.validate(value.form);}}}for(const pair of data.groups){if(!Array.isArray(pair)||pair.length!==2||!pair[0]?.ipsecDetail||!pair[1]||!Array.isArray(pair[1].messages)||!Array.isArray(pair[1].frames)||!pair[1].messages.length)throw Error('工作区IKE原始会话缺失。');for(const m of pair[1].messages)if(!m||![1,2].includes(m.major)||!Array.isArray(m.payloads)||m.payloads.some(p=>!p||!(p.body instanceof Uint8Array)))throw Error('工作区IKE报文载荷无效。');}for(const pair of data.statuses)if(!Array.isArray(pair)||pair.length!==2||!Array.isArray(pair[0]?.rows)||typeof pair[1]?.input!=='string'||typeof pair[1]?.text!=='string')throw Error('工作区IKE历史结论无效。');},
 restore(data){decryptGeneration++;groupsByRow=new WeakMap(data.groups);decryptStatuses=new WeakMap(data.statuses);keyTexts.clear();simpleDrafts.clear();panelDrafts.clear();for(const [id,v]of data.keys)keyTexts.set(id,v);for(const [id,v]of data.drafts)simpleDrafts.set(id,v);for(const [id,v]of data.panels)panelDrafts.set(id,{...v,historical:true});document.querySelectorAll('[data-ike-decrypt-panel]').forEach(panel=>panel.remove());},
 afterRender(){mount();}
});
const content=document.getElementById('content');if(content)new MutationObserver(()=>queueMicrotask(mount)).observe(content,{childList:true,subtree:true});window.addEventListener('pagehide',()=>{decryptGeneration++;});mount();
window.WorkspaceProtocolFacts=Object.freeze({makeIpsecRow,facts,cleanRow,cleanAnalysis,renderIkeDetail,engine,ikeConfigKey,parseIkeDecryptConfig,capturePageContext,hasPageContext,applyPageContext,replaceIpsecRows,getSessionGroup:row=>groupsByRow.get(row)});
})();
