/* Exact captured TLS materials, not a replacement cryptographic engine. */
((scope) => {
  'use strict';
  const need=(ok,text)=>{if(!ok)throw Error(text);}, V=scope.WorkspaceEvidenceVerify;
  const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
  const unhex=s=>{need(typeof s==='string'&&/^(?:[a-f\d]{2})*$/i.test(s),'原字节 Hex 无效');return Uint8Array.from(s.match(/../g)||[],x=>parseInt(x,16));};
  const u16=(a,p)=>a[p]*256+a[p+1],u24=(a,p)=>a[p]*65536+a[p+1]*256+a[p+2];
  const cat=(...a)=>{const n=a.reduce((n,b)=>n+b.length,0);need(n<=16*1048576,'转录超过 16 MiB');const b=new Uint8Array(n);let p=0;for(const v of a){b.set(v,p);p+=v.length;}return b;};
  const entries=n=>n?.[Symbol.for('tls13CaptureJsonMembers')]||Object.entries(n||{}).map(([key,value])=>({key,value}));
  function walk(n,visit,path=[]){if(!n||typeof n!=='object')return;for(const m of entries(n)){visit(m,[...path,m.key]);if(m.value&&typeof m.value==='object')walk(m.value,visit,[...path,m.key]);}}
  function scalar(n,key){let out='';walk(n,m=>{if(m.key===key&&typeof m.value==='string')out=m.value;});return out;}
  const endpoint=n=>(scalar(n,'ip.src')||scalar(n,'ipv6.src'))+':'+scalar(n,'tcp.srcport');
  const target=n=>(scalar(n,'ip.dst')||scalar(n,'ipv6.dst'))+':'+scalar(n,'tcp.dstport');
  function certificate(body,tls13){let p=tls13?1+body[0]:0;need(p+3<=body.length,'Certificate 长度缺失');const end=p+3+u24(body,p);p+=3;need(end===body.length,'Certificate 列表长度不完整');const all=[];while(p<end){need(p+3<=end,'证书长度缺失');const n=u24(body,p);p+=3;need(n>0&&p+n<=end,'证书原字节截断');all.push(hex(body.slice(p,p+n)));p+=n;if(tls13){need(p+2<=end,'证书扩展长度缺失');p+=2+u16(body,p);need(p<=end,'证书扩展截断');}}return all;}
  function hello(body){need(body.length>=38,'ServerHello 不完整');const p=35+body[34];need(p+3<=body.length,'ServerHello session_id 不完整');const suite=u16(body,p);let version=u16(body,0),q=p+3;if(q<body.length){need(q+2<=body.length&&q+2+u16(body,q)===body.length,'ServerHello 扩展长度不匹配');q+=2;while(q<body.length){need(q+4<=body.length,'ServerHello 扩展截断');const type=u16(body,q),n=u16(body,q+2);q+=4;need(q+n<=body.length,'ServerHello 扩展截断');if(type===43){need(n===2,'selected_version 长度错误');version=u16(body,q);}q+=n;}}return{suite,version,random:hex(body.slice(2,34))};}
  function keylog(text,random,label,bytes){need(text.length<=1048576,'密钥日志超过 1 MiB');const values=[];for(const line of text.split(/\r?\n/)){const s=line.trim();if(!s||s.startsWith('#'))continue;const parts=s.split(/\s+/);if(parts[0]!==label||parts[1]?.toLowerCase()!==random)continue;need(parts.length===3&&/^[a-f\d]+$/i.test(parts[2])&&parts[2].length===bytes*2,'本会话密钥日志的长度或编码错误');values.push(parts[2].toLowerCase());}need(new Set(values).size<=1,'同一 ClientRandom 的密钥记录冲突');return values[0]||'';}
  function tcpPayload(layers,length) {
    let payload=null,tcp=null;
    walk(layers,m=>{if(m.key==='tcp.payload_raw'&&Array.isArray(m.value))payload=unhex(m.value[0]);else if(m.key==='tcp.payload'&&typeof m.value==='string'&&payload===null)payload=unhex(m.value.replace(/:/g,''));else if(m.key==='tcp_raw'&&Array.isArray(m.value))tcp=unhex(m.value[0]);});
    if(payload===null&&tcp){need(tcp.length>=20,'TCP原字节头截断');const header=(tcp[12]>>>4)*4;need(header>=20&&header<=tcp.length,'TCP原字节头长度错误');payload=tcp.slice(header);}
    if(payload!==null)need(payload.length===length,'TCP原载荷与声明长度不一致');return payload;
  }
  function sessions(parsed,{source={},complete=false,keylogText='',suiteInfo=()=>null}={}){
    need(Array.isArray(parsed)&&parsed.length<=100000,'捕获 JSON 数量无效');const groups=new Map();
    for(const packet of parsed){const layers=packet?._source?.layers;if(!layers)continue;const stream=scalar(layers,'tcp.stream');if(!stream)continue;
      let g=groups.get(stream);if(!g){g={version:1,stream,source:structuredClone(source),complete:!!complete,messages:[],segments:[],issues:[],keylogText};groups.set(stream,g);}
      const frame=Number(scalar(layers,'frame.number')),from=endpoint(layers),to=target(layers),seq=Number(scalar(layers,'tcp.seq_raw')),length=Number(scalar(layers,'tcp.len'));
      if(length>0){try{need(scalar(layers,'tcp.seq_raw').trim()!==''&&Number.isSafeInteger(seq)&&seq>=0&&seq<0x100000000,'TCP 原始序号缺失或无效');const payload=tcpPayload(layers,length),syn=scalar(layers,'tcp.flags.syn')==='1';g.segments.push({frame,from,to,sequence:(seq+(syn?1:0))%0x100000000,length,payload,scope:scalar(layers,'frame.section_number')+'/'+scalar(layers,'frame.interface_id')});}catch(e){g.issues.push(e.message);}}
      walk(layers,(m,path)=>{if(m.key!=='tls.handshake_raw')return;const a=m.value;try{need(Array.isArray(a)&&a.length>=3&&Number.isInteger(a[1])&&Number.isInteger(a[2]),'Handshake 原始范围缺失');const bytes=unhex(a[0]);need(bytes.length>=4&&u24(bytes,1)+4===bytes.length&&bytes.length===a[2],'Handshake 原字节长度不匹配');need(Number.isSafeInteger(frame)&&frame>0,'来源帧缺失');need(g.messages.length<4096,'握手条目超过限制');g.messages.push({type:bytes[0],hex:hex(bytes),frame,from,to,ordinal:g.messages.length,range:{coordinate:'tshark-handshake-data-source',offset:a[1],length:a[2],jsonPath:path,jsonStart:m.valueStart,jsonEnd:m.valueEnd,note:'偏移属于 tshark 对该字段使用的原始或解密数据源，不是 pcap 文件偏移。'}});}catch(e){g.issues.push(e.message);}});
    }
    for(const g of groups.values()){
      try{
        need(g.complete,'捕获分析不完整，未自动构造完整转录');need(g.messages.length>0,'未保留实际 Handshake 原字节');
        const ch=g.messages.filter(m=>m.type===1),sh=g.messages.filter(m=>m.type===2);need(ch.length>=1&&ch.length<=2&&sh.length>=1&&sh.length<=2,'Hello 缺失或包含多轮握手');
        need(g.messages[0]===ch[0],'捕获未从 ClientHello 开始');const cb=unhex(ch[0].hex).slice(4);need(cb.length>=34,'ClientHello random 缺失');g.clientRandom=hex(cb.slice(2,34));g.client=ch[0].from;g.server=ch[0].to;
        need(g.client!==g.server&&g.client!==':'&&g.server!==':','会话端点缺失');
        for(const m of g.messages){need(m.from===g.client&&m.to===g.server||m.from===g.server&&m.to===g.client,'会话端点混合');m.role=m.from===g.client?'client':'server';need(m.type!==1||m.role==='client','ClientHello 方向不匹配');need(m.type!==2||m.role==='server','ServerHello 方向不匹配');}
        const final=hello(unhex(sh.at(-1).hex).slice(4));g.protocol=final.version===0x0304?'TLS 1.3':final.version===0x0303?'TLS 1.2':'';need(g.protocol,'当前只自动带入明确协商的 TLS 1.2 / 1.3');g.serverRandom=final.random;g.suite=final.suite;
        const info=suiteInfo(g.suite);g.suiteName=info?.name||'0x'+g.suite.toString(16);g.keyExchange=info?.keyExchange||'';
        g.hash=g.protocol==='TLS 1.3'?({4865:'SHA-256',4866:'SHA-384',4867:'SHA-256',198:'SM3',199:'SM3'})[g.suite]:/384/.test(info?.prf||'')?'SHA-384':info&&!info.isUnknown?'SHA-256':'';need(g.hash,'套件 PRF 未识别，不能猜测摘要');
        const retry='cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';g.hrr=sh.length===2;
        if(g.hrr)need(g.protocol==='TLS 1.3'&&ch.length===2&&hello(unhex(sh[0].hex).slice(4)).random===retry&&g.messages[1]===sh[0]&&g.messages[2]===ch[1]&&g.messages[3]===sh[1],'HelloRetryRequest 顺序或原字节不完整');else need(ch.length===1&&final.random!==retry,'重试缺少后续 Hello，或存在额外 ClientHello');
        need(typeof scope.WorkspaceStreamEvidence?.sequenceCoverage==='function','TCP序号覆盖检查未加载');g.tcpCoverage=[];
        for(const from of [g.client,g.server]){const segments=g.segments.filter(x=>x.from===from);need(new Set(segments.map(x=>x.scope)).size<=1,'材料跨捕获接口，未合并为同一TCP流');const coverage=scope.WorkspaceStreamEvidence.sequenceCoverage(segments),evidence={from,scope:'declared-captured-payload-intervals',anchor:coverage.anchor,segments:segments.length,overlapRanges:coverage.overlaps.length,payloadOverlapCheck:coverage.overlaps.length?'pending':'no-overlap',gaps:coverage.gaps};g.tcpCoverage.push(evidence);need(!coverage.gaps.length,'TCP 有缺帧或序号缺口');for(const o of coverage.overlaps){const first=segments[o.first],second=segments[o.second],a=first.payload,b=second.payload;const detail={firstFrame:first.frame,alternateFrame:second.frame,sequence:o.sequence,length:o.length};if(!a||!b){evidence.unavailableOverlap=detail;throw Error('TCP重叠片段缺少实际载荷，无法确认重传是否一致');}for(let i=0;i<o.length;i++)if(a[o.firstOffset+i]!==b[o.secondOffset+i]){evidence.conflict={...detail,sequence:(o.sequence+i)%0x100000000};throw Error('TCP重叠载荷存在内容冲突，未选择一种字节版本');}}if(coverage.overlaps.length)evidence.payloadOverlapCheck='all-overlap-bytes-equal';}
        const certs={client:[],server:[]};for(const m of g.messages){if(m.type===11)certs[m.role]=certificate(unhex(m.hex).slice(4),g.protocol==='TLS 1.3');if([12,15,20].includes(m.type))m.certificateHex=certs[m.role][0]||'';}
      }catch(e){g.issues.push(e.message);}
      // Keep only matching secrets, not unrelated sessions from a browser's key log.
      const matches={};if(g.clientRandom&&g.hash)for(const role of ['client','server']){const label=g.protocol==='TLS 1.2'?'CLIENT_RANDOM':role.toUpperCase()+'_HANDSHAKE_TRAFFIC_SECRET';try{matches[role]=keylog(keylogText,g.clientRandom,label,g.protocol==='TLS 1.2'?48:g.hash==='SHA-384'?48:32);}catch(e){g.issues.push(e.message);}}g.secrets=matches;delete g.keylogText;delete g.segments;
    }
    return [...groups.values()];
  }
  const signatureConfig=(scheme,{protocol='',certificateHex=''}={})=>{const table={0x0201:['RSASSA-PKCS1-v1_5','SHA-1'],0x0401:['RSASSA-PKCS1-v1_5','SHA-256'],0x0501:['RSASSA-PKCS1-v1_5','SHA-384'],0x0601:['RSASSA-PKCS1-v1_5','SHA-512'],0x0403:['ECDSA','SHA-256','P-256'],0x0503:['ECDSA','SHA-384','P-384'],0x0603:['ECDSA','SHA-512','P-521'],0x0804:['RSA-PSS','SHA-256'],0x0805:['RSA-PSS','SHA-384'],0x0806:['RSA-PSS','SHA-512'],0x0807:['Ed25519','SHA-256'],0x0708:['SM2','SM3']};const v=table[scheme];need(v,'签名方案尚不能安全带入：0x'+scheme.toString(16));const config={algorithm:v[0],hash:v[1],curve:v[2]||'P-256',salt:String({'SHA-256':32,'SHA-384':48,'SHA-512':64}[v[1]]||32),'signature-format':'der'};if(config.algorithm==='ECDSA'&&protocol){need(['TLS 1.2','TLS 1.3'].includes(protocol),'ECDSA握手版本不支持');need(certificateHex,'缺少签名证书/SPKI，不能确定ECDSA曲线');const key=V.publicMaterial(unhex(certificateHex));need(key.algorithmOid==='1.2.840.10045.2.1','握手签名算法与证书SPKI不符');const curve=Object.keys(V.curves).find(name=>V.curves[name][0]===key.curveOid);need(curve,'证书ECDSA曲线不支持或未明确命名');if(protocol==='TLS 1.2')config.curve=curve;else need(config.curve===curve,'TLS1.3签名方案曲线与证书SPKI不符');}return config;};
  async function prepare(session,index,backend){const s=structuredClone(session);need(!s.issues.length,s.issues.join('；'));const m=s.messages[index];need(m&&[12,15,20].includes(m.type),'请选择签名或 Finished 消息');const body=unhex(m.hex).slice(4),prefix=s.messages.slice(0,index).filter(x=>x.type!==0);need(prefix.some(x=>x.type===2),'缺少 ServerHello');
    if(s.protocol==='TLS 1.3')need(!prefix.some(x=>x.type===20&&x.role==='client'),'这是握手后的认证消息，不能使用初始握手流量密钥；未自动带入');
    let raw=prefix.map(x=>unhex(x.hex));if(s.hrr){const digest=await V.digest(s.hash,raw[0],backend);raw[0]=cat(Uint8Array.of(254,0,0,digest.length),digest);}const transcript=cat(...raw),fields={},configuration={role:m.role,prf:s.hash},binding={kind:'tls-session-transfer',source:s.source,stream:s.stream,client:s.client,server:s.server,clientRandom:s.clientRandom,serverRandom:s.serverRandom,suite:s.suite,suiteName:s.suiteName,protocol:s.protocol,role:m.role,frame:m.frame,messageIndex:index,range:m.range,handshakeHex:m.hex,transcriptHex:hex(transcript),transcriptFrames:prefix.map(x=>({frame:x.frame,ordinal:x.ordinal,role:x.role,range:x.range,hex:x.hex}))};
    if(m.type===20){configuration.context=s.protocol==='TLS 1.3'?'finished13':'finished12';fields.message=hex(await V.digest(s.hash,transcript,backend));fields.signature=hex(body);fields.secret=s.secrets[m.role]||'';}
    else if(m.type===15){need(body.length>=4&&u16(body,2)+4===body.length,'CertificateVerify 签名长度错误');Object.assign(configuration,signatureConfig(u16(body,0),{protocol:s.protocol,certificateHex:m.certificateHex}));configuration.context=s.protocol==='TLS 1.3'?'tls13':'message';fields.message=s.protocol==='TLS 1.3'?hex(await V.digest(s.hash,transcript,backend)):hex(transcript);fields.signature=hex(body.slice(4));fields.key=m.certificateHex;if(configuration.algorithm==='SM2')fields.identity=hex(new TextEncoder().encode(s.protocol==='TLS 1.3'?'TLSv1.3+GM+Cipher+Suite':'1234567812345678'));}
    else{need(s.protocol==='TLS 1.2','TLS 1.3 没有 ServerKeyExchange');const p=scope.WorkspaceProtocolEvidence.serverKeyExchange(body,{version:s.protocol,keyExchange:s.keyExchange,clientRandom:unhex(s.clientRandom),serverRandom:unhex(s.serverRandom)});need(p.signedBytes&&p.signature?.bytes,'密钥交换签名材料不足');Object.assign(configuration,signatureConfig(p.signature.scheme,{protocol:s.protocol,certificateHex:m.certificateHex}));configuration.context='message';fields.message=hex(p.signedBytes);fields.signature=hex(p.signature.bytes);fields.key=m.certificateHex;}
    binding.configuration=structuredClone(configuration);return{configuration,fields,binding,missing:Object.keys(fields).filter(k=>!fields[k])};
  }
  function validateBindings(bindings,configuration){const all=Object.values(bindings).filter(x=>x?.kind==='tls-session-transfer');if(!all.length)return;const first=all[0];for(const b of all){need(b.stream===first.stream&&b.clientRandom===first.clientRandom&&JSON.stringify(b.source)===JSON.stringify(first.source),'核验材料来自不同会话');for(const k of Object.keys(b.configuration))need(String(configuration[k])===String(b.configuration[k]),'参数与所选握手不一致：'+k+'；请重新选择实际消息带入');}}
  function bindRows(rows,all){for(const row of rows){const records=row.tlsDetail?.captureRecords||[],ids=new Set(records.map(r=>String(r.tcpStream??r['tcp.stream']??'')));const endpoints=row.tlsDetail?.captureEndpoints;const client=endpoints?.client,server=endpoints?.server;const candidates=all.filter(s=>ids.has(s.stream)||(client&&server&&s.client===client.ip+':'+client.port&&s.server===server.ip+':'+server.port));if(candidates.length===1)row.tlsDetail.verificationTransfer=candidates[0];}return rows;}
  function decodedRow(s,records,index,source){
    const endpoints=tls13CaptureEndpoints(records),info=tlsCipherSuiteInfo(s.suite),id='decoded-tls-'+index,certs=tls13CaptureCertificateSummaries(records,id,endpoints),clientCertificates=certs.filter(c=>c.role==='client'),serverCertificates=certs.filter(c=>c.role==='server');
    const risks=tlsGmComplianceRisks({protocolVersion:s.protocol,cipherSuite:s.suiteName,cipherSuiteInfo:info,clientCipherSuiteInfos:[info],clientCertificates,serverCertificates,authMode:'已解密握手材料，待核验',hasServerHello:true});
    const row=makeProtocolRow('tls',{index:s.messages[0]?.frame||index,timestamp:records[0]?.['frame.time']||''},{},{sequence:index,protocol:s.protocol,sourceAddress:endpoints.client.ip,sourcePort:endpoints.client.port,destinationAddress:endpoints.server.ip,destinationPort:endpoints.server.port,packetCount:records.length,summary:s.suiteName,sessionStatus:'已读取握手原字节，尚未核验',fields:{来源文件:source.jsonName,协议版本:s.protocol,密码套件:s.suiteName,来源说明:source.coordinateNote},risks,certificates:certs.map(c=>c.summary)});
    row.sessionId=id;row.tlsDetail={protocolVersion:s.protocol,handshakeComplete:null,handshakeEvidence:'已读取原字节；看到 Finished 不等于 verify_data 已通过',authMode:'已解密握手材料，待核验',cipherSuite:s.suiteName,cipherSuiteInfo:info,label:source.jsonName,clientRandom:s.clientRandom,serverRandom:s.serverRandom,clientSessionId:'',serverSessionId:'',clientCipherSuites:'',clientCipherSuiteInfos:[],clientTlcpStandardCipherSuiteCount:0,clientCompressionMethods:'',serverCompressionMethod:'',clientExtensions:'',serverExtensions:'',clientCertificates,serverCertificates,unknownCertificates:certs.filter(c=>c.role==='unknown'),certificateVisibilityNote:'证书来自所选 JSON 的原始字节，未据此判断证书链或信任。',clientSignature:'',serverSignature:'',preMasterSecret:'',serverKeyExchangeVerify:null,certificateVerify:null,captureRecords:records,captureEndpoints:endpoints,records:tls13CaptureRecordSummaries(records,s.protocol),verificationTransfer:s,walkthroughEndpoints:endpoints,walkthroughMessages:s.messages.map(m=>({role:m.role,type:m.type,name:TLS_HANDSHAKE_NAMES[m.type]||'Handshake '+m.type,bodyBytes:unhex(m.hex).slice(4),frameIndex:m.frame,sourceFormat:'tshark-raw',location:m.range}))};
    row.detailLines=['来源文件：'+source.jsonName,'套件：'+s.suiteName,'来源坐标：'+source.coordinateNote,...s.issues];return row;
  }
  async function readDecoded({jsonText,keylogText='',jsonName,keylogName=''}){
    need(typeof jsonText==='string'&&typeof keylogText==='string','TLS文件文本类型无效');const jsonBytes=V.decodeTlsFile(jsonText,'json','utf8'),keylogBytes=V.decodeTlsFile(keylogText,'keylog','utf8');const source={kind:'user-selected-tshark-raw-json',jsonName,keylogName,jsonSHA256:hex(await V.digest('SHA-256',jsonBytes)),keylogSHA256:keylogText?hex(await V.digest('SHA-256',keylogBytes)):'',coordinateNote:'来源为所选完整 JSON 文件及其帧编号；未声明它与另一个 pcap 文件字节一致或捕获完整。'};
    const parsed=tls13CaptureParseJsonText(jsonText),all=sessions(parsed,{source,complete:true,keylogText,suiteInfo:tlsCipherSuiteInfo});need(all.some(s=>s.messages.length),'JSON 不含 tshark -x 输出的完整 Handshake 原字节，不能从字段文本重建');
    const records=tls13CaptureRecordsFromData({tsharkJsonText:jsonText}),rows=all.filter(s=>['TLS 1.2','TLS 1.3'].includes(s.protocol)).map((s,index)=>decodedRow(s,records.filter(r=>String(r['tcp.stream'])===s.stream),index+1,source));need(rows.length,'未识别到可绑定的 TLS1.2/1.3 会话');return{pageId:'tls',source:jsonName,rows,filteredRows:rows,filters:{},summary:summarizeProtocolRisks(rows),maxRisk:highestRisk(rows.map(r=>r.riskLevel)),parseTime:localMinuteText(new Date()),decodedMaterialSource:source};
  }
  function validateDecodedMaterials(model) {
    if(model==null)return;
    need(typeof model==='object'&&!Array.isArray(model),'TLS补充材料存档无效');
    need(model.open==null||typeof model.open==='boolean','TLS补充材料展开状态无效');
    need(model.note==null||typeof model.note==='string'&&model.note.length<=1048576,'TLS补充材料提示无效');
    for(const kind of ['json','keylog']) {
      const file=model[kind];if(file==null)continue;
      need(typeof file==='object'&&!Array.isArray(file)&&typeof file.name==='string'&&file.name.length<=4096,'TLS文件来源名称无效');
      need(Number.isSafeInteger(file.size)&&file.size>=0&&file.size<=V.TLS_FILE_LIMITS[kind],'TLS文件大小超过'+(kind==='json'?'24':'1')+' MiB或元数据无效');
      need(file.lastModified==null||Number.isSafeInteger(file.lastModified)&&file.lastModified>=0,'TLS文件时间无效');
      if(Object.hasOwn(file,'file')) {
        need(!Object.hasOwn(file,'base64'),'TLS文件不得重复保留两种权威原字节');
        need(typeof File!=='undefined'&&file.file instanceof File,'TLS文件附件类型无效');
        need(file.file.size===file.size&&file.file.name===file.name&&(file.lastModified==null||file.file.lastModified===file.lastModified),'TLS文件附件与存档元数据不一致');
      } else need(V.tlsFileSize(file.base64,kind)===file.size,'TLS文件原字节长度与存档元数据不一致');
    }
  }
  async function materialBytes(file,kind) {
    need(['json','keylog'].includes(kind),'TLS文件类型无效');validateDecodedMaterials({[kind]:file});
    need(file,'TLS文件材料缺失');
    const bytes=Object.hasOwn(file,'file')?new Uint8Array(await file.file.arrayBuffer()):V.decodeTlsFile(file.base64,kind);
    need(bytes.length===file.size&&bytes.length<=V.TLS_FILE_LIMITS[kind],'TLS文件原字节长度与存档元数据不一致');return bytes;
  }
  scope.WorkspaceTlsSessionTransfer=Object.freeze({materialBytes,sessions,prepare,validateBindings,signatureConfig,readDecoded,validateDecodedMaterials,hex,unhex});
  if(typeof tls13CaptureProtocolAnalysis==='function'){
    const previous=tls13CaptureProtocolAnalysis;tls13CaptureProtocolAnalysis=async function(data,...args){const analysis=await previous.call(this,data,...args);try{const text=tls13CaptureJsonText(data);if(!text)return analysis;const all=sessions(tls13CaptureParseJsonText(text),{complete:data.analysisComplete===true,source:{pcapPath:data.pcapPath||'',jsonPath:data.jsonPath||'',keylogPath:data.keylogSource||'',saveDir:data.saveDir||''},keylogText:data.keylogBase64?new TextDecoder('utf-8',{fatal:true}).decode(V.decodeTlsFile(data.keylogBase64,'keylog')):'',suiteInfo:tlsCipherSuiteInfo});bindRows(analysis.rows||[],all);}catch(e){analysis.transferError=e.message;}return analysis;};
  }
})(globalThis);
