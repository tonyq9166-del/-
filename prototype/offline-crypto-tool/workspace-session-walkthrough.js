/* Standards-guided walkthrough over captured evidence. Templates are not packets.
 * RFC5246 §7.3, RFC8446 §2/4, RFC7296 §1.2/2.15, RFC2409 §5, RFC4253 §7. */
((scope) => {
  'use strict';
  const MAX_BYTES = 16 * 1024 * 1024, MAX_MESSAGES = 512;
  const hex = a => Array.from(a || [], b => b.toString(16).padStart(2,'0')).join('');
  const need = (ok, message) => { if (!ok) throw Error(message); };
  const NAMES = { 1:'ClientHello',2:'ServerHello',4:'NewSessionTicket',5:'EndOfEarlyData',8:'EncryptedExtensions',11:'Certificate',12:'ServerKeyExchange',13:'CertificateRequest',14:'ServerHelloDone',15:'CertificateVerify',16:'ClientKeyExchange',20:'Finished',24:'KeyUpdate' };
  const step = (role, type, name, purpose, fields, optional = false) => ({ role, type, name, purpose, fields, optional });
  const TLS12 = [
    step('client',1,'ClientHello','提出协议版本、算法和扩展；不是已协商结果。','版本、32字节随机数、会话ID、密码套件列表、压缩方法、扩展'),
    step('server',2,'ServerHello','选择本次版本、套件和扩展。','版本、32字节随机数、会话ID、所选套件与压缩方法、扩展'),
    step('server',11,'Certificate','提供服务端签名或密钥交换的证书材料；提取不代表受信任。','certificate_list长度、各证书长度及原始DER',true),
    step('server',12,'ServerKeyExchange','在适用的密钥交换中提供参数及其签名。','DH/ECDH参数、签名方案、签名值；原文含双方随机数',true),
    step('server',13,'CertificateRequest','请求客户端证书认证。','证书类型、签名算法、可接受CA名称',true),
    step('server',14,'ServerHelloDone','结束服务端本轮协商消息。','消息体应为空'),
    step('client',11,'Certificate','按服务端请求提交客户端证书；允许按协议发送空证书列表。','证书列表和证书DER',true),
    step('client',16,'ClientKeyExchange','发送所选套件需要的密钥交换数据。','加密的预主密钥或DH/ECDH公有值；含义依实际套件'),
    step('client',15,'CertificateVerify','使用客户端私钥签署此前的握手转录。','签名算法、签名长度、签名值',true),
    step('client','ccs','ChangeCipherSpec','切换记录保护状态；这是记录类型，不是握手消息类型。','记录类型20，消息值01'),
    step('client',20,'Finished','证明本方掌握密钥并校验握手转录。','verify_data；没有密钥/完整转录不能验证'),
    step('server','ccs','ChangeCipherSpec','服务端切换记录保护状态。','记录类型20，消息值01'),
    step('server',20,'Finished','服务端完成密钥确认和转录校验。','verify_data；看到密文记录不等于Finished已验证')
  ];
  const TLS13 = [
    step('client',1,'ClientHello','提出版本、套件、密钥份额、签名算法；可携带PSK。','legacy_version、random、legacy_session_id、cipher_suites、extensions'),
    step('server',2,'ServerHello / HelloRetryRequest','选择版本和密钥份额；HRR需后续ClientHello，不凭相同消息类型判定最终选择。','legacy_version、random、所选套件、supported_versions、key_share等'),
    step('server',8,'EncryptedExtensions','在握手流量密钥保护下回应其他扩展。','扩展列表；未解密时内容不可见'),
    step('server',13,'CertificateRequest','需要双向证书认证时请求客户端证书。','请求上下文、签名算法等扩展',true),
    step('server',11,'Certificate','非PSK认证时提供服务端证书及每证书扩展。','request_context、certificate_list、DER、entry_extensions',true),
    step('server',15,'CertificateVerify','签署规定的上下文与转录摘要，证明持有签名私钥。','signature_scheme、签名值；原文=64个空格字节||context||00||Transcript-Hash',true),
    step('server',20,'Finished','验证握手摘要和服务端握手密钥。','HMAC(finished_key, Transcript-Hash)'),
    step('client',5,'EndOfEarlyData','被接受的0-RTT场景中结束早期数据。','空消息体；仅适用相应早期数据流程',true),
    step('client',11,'Certificate','收到CertificateRequest时提供证书或空列表。','请求上下文、证书列表',true),
    step('client',15,'CertificateVerify','客户端证明对其证书私钥的持有。','客户端context和此前握手转录摘要的签名',true),
    step('client',20,'Finished','客户端完成握手密钥确认。','客户端finished_key和完整握手转录'),
    step('server',4,'NewSessionTicket','为后续恢复连接提供票据；不是当前身份信任结论。','票据寿命、age_add、nonce、ticket、扩展',true),
    step('either',24,'KeyUpdate','连接建立后更新应用流量密钥。','request_update；不重新执行证书认证',true)
  ];
  const IKE2 = [
    step('initiator','init','IKE_SA_INIT 请求','协商IKE SA并交换DH和Nonce，尚未认证对方。','HDR(SPIi,SPIr,版本,交换类型,标志,MessageID,长度)、SAi1、KEi、Ni'),
    step('responder','init','IKE_SA_INIT 响应','选择IKE算法并提供响应方DH和Nonce；可能有Cookie/错误通知。','SAr1、KEr、Nr、可选CERTREQ/Notify'),
    step('initiator','auth','IKE_AUTH 请求','在SK/SKF保护下发送身份、认证数据和Child SA提议。','IDi、可选CERT/CERTREQ/IDr、AUTH或EAP、SAi2、TSi/TSr'),
    step('responder','auth','IKE_AUTH 响应','回应身份认证及Child SA；EAP可有多轮，不能固定为仅四包。','IDr、CERT、AUTH或EAP、SAr2、TSi/TSr'),
    step('either','child','CREATE_CHILD_SA','新建或更新Child SA/IKE SA。','SA、Nonce、可选KE、TSi/TSr',true),
    step('either','info','INFORMATIONAL','交换通知、删除请求或存活检查；空交换也是合法消息。','Notify、Delete、或空SK',true)
  ];
  const IKE1 = [
    step('initiator','sa','主模式1：SA提议','提出Phase 1安全策略。','HDR、SA'),step('responder','sa','主模式2：SA选择','响应Phase 1安全策略。','HDR、SA'),
    step('initiator','ke','主模式3：KE / Ni','发送密钥交换公有值和随机数。','KE、Nonce'),step('responder','ke','主模式4：KE / Nr','响应密钥交换公有值和随机数。','KE、Nonce'),
    step('initiator','identity','主模式5：身份认证','发送加密身份和HASH/SIG；布局依认证方式。','ID、可选CERT、HASH_I或SIG_I'),step('responder','identity','主模式6：身份认证','验证身份并发送响应方认证。','ID、可选CERT、HASH_R或SIG_R')
  ];
  const PROFILES = Object.freeze({
    'tlcp':{title:'TLCP 1.1 双证书握手',references:['GB/T 38636（TLCP）','GmSSL src/tlcp.c 报文结构'],steps:TLS12.map(s=>({...s,...(s.type===11?{purpose:'交换身份认证和密钥交换使用的证书；签名证书与加密证书用途不同。',fields:'证书列表长度、签名证书、加密证书及证书链 DER'}:s.type===12?{purpose:'服务端用签名绑定双方随机数及本次密钥交换材料。',fields:'ECC套件为签名长度及签名值；ECDHE套件还包括曲线与临时公钥'}:s.type===13?{fields:'客户端证书类型、可接受CA名称列表（不含TLS 1.2签名算法列表）'}:s.type===15?{fields:'签名长度、签名值；不含TLS 1.2 signature_scheme字段'}:{})}))},
    'tls12':{title:'TLS 1.2 完整握手',references:['RFC5246 §7.3–7.4','RFC8422 §5.4'],steps:TLS12},
    'tls12-resume':{title:'TLS 1.2 会话恢复',references:['RFC5246 §7.3'],steps:[TLS12[0],TLS12[1],TLS12[11],TLS12[12],TLS12[9],TLS12[10]]},
    'tls13':{title:'TLS 1.3 会话建立',references:['RFC8446 §2、§4','RFC8998（显式国密套件时）'],steps:TLS13},
    'ike2':{title:'IKEv2 会话建立',references:['RFC7296 §1.2、§2.15','RFC7427 §3'],steps:IKE2},
    'ike1-main':{title:'IKEv1 主模式',references:['RFC2409 §5'],steps:IKE1},
    'ike1-aggressive':{title:'IKEv1 野蛮模式',references:['RFC2409 §5'],steps:[step('initiator','aggressive-request','野蛮模式1','同时提交提议、公有值、Nonce和身份。','SA、KE、Ni、IDi'),step('responder','aggressive-response','野蛮模式2','响应提议、公有值、Nonce、身份与认证。','SA、KE、Nr、IDr、HASH/SIG'),step('initiator','aggressive-final','野蛮模式3','完成发起方认证。','HASH/SIG')]},
    'ssh':{title:'SSH 传输层建立',references:['RFC4253 §4、§7–§8'],steps:[step('either','banner','版本标识','双方交换协议与软件标识。','SSH-协议版本-软件版本'),step('either','kexinit','KEXINIT','列出各方向算法，双方按协议选择。','cookie、kex/host-key/cipher/MAC/compression name-lists'),step('either','kex','密钥交换消息','按已选方法交换公有值并验证主机签名。','方法特定字段；不能把30–49统一假定为DH'),step('either','newkeys','NEWKEYS','切换加密/MAC保护；后续用户认证属于上层协议。','SSH_MSG_NEWKEYS')]},
    'cssh':{title:'CSSH 国密传输层建立',references:['GM/T 0129-2023 §8.2–8.5（SSH-2.0 标识的国密扩展保留其实际版本）'],steps:[
      step('either','banner','版本标识','双方声明协议与实现；保留捕获的 CSSH-1.0 或 SSH-2.0 标识。','版本标识行'),
      step('either','kexinit','KEXINIT','双方列出算法，按客户端优先顺序确定交集。','cookie、密钥交换、公钥、双向加密与 MAC 列表'),
      step('client',200,'KEX_REQUEST','客户端发送本轮 8 字节随机数，绑定服务端随后的签名。','random-client'),
      step('server',201,'KEX_REPLY','服务端发送证书和 8 字节随机数；用签名证明掌握对应私钥。','certificate、random-server、SM2签名；原文为 random-client || random-server'),
      step('client',202,'KEX','客户端用服务端加密公钥加密会话密钥 K，发送 enc(K)。抓包不含明文 K。','enc(K)；据 K 和本轮材料计算会话摘要并派生双向密钥与 IV'),
      step('either','newkeys','NEWKEYS','双方各自通知启用新密钥；此后登录认证和业务数据处于加密保护中。','SSH_MSG_NEWKEYS')
    ]},
    'observed':{title:'仅观察到的消息（不推定标准流程）',references:[],steps:[]}
  });
  function decodeHex(text) { need(typeof text==='string'&&text.length<=MAX_BYTES*2&&text.length%2===0&&/^[0-9a-f]*$/i.test(text),'字段不是完整Hex或超过预算'); return Uint8Array.from(text.match(/../g)||[],v=>parseInt(v,16)); }
  function bodyFields(type, body, version = '', context = {}) {
    const a=body instanceof Uint8Array?body:decodeHex(body||''), out=[];let p=0;
    const take=(name,n,encoding='Hex')=>{need(Number.isSafeInteger(n)&&n>=0&&p+n<=a.length,'消息字段截断：'+name);const start=p,v=a.subarray(p,p+n);p+=n;const f={name,encoding,hex:hex(v),bytes:n,location:{coordinate:'handshake-body',offset:start,length:n}};out.push(f);return v;};
    const number=(name,n)=>{const v=take(name,n,'无符号大端整数');return v.reduce((s,b)=>s*256+b,0);};
    const keyShares=(start,length)=>{const end=start+length,field=(name,at,n,encoding='Hex')=>out.push({name,encoding,hex:hex(a.subarray(at,at+n)),bytes:n,location:{coordinate:'handshake-body',offset:at,length:n}});let at=start;
      // Only add subfields after validating the entire extension. Unknown or
      // malformed layouts keep the original extension, without guessed bytes.
      const shares=[];if(type===1){if(length<2||a[at]*256+a[at+1]!==length-2)return;at+=2;}else if(length===2){field('key_share_group',at,2,'无符号大端整数');return;}
      while(at<end){if(at+4>end)return;const n=a[at+2]*256+a[at+3];if(at+4+n>end)return;shares.push({at,n});at+=4+n;if(type===2&&at!==end)return;}if(shares.length>64)return;
      for(const {at,n}of shares){field('key_share_group',at,2,'无符号大端整数');field('key_share公有值长度',at+2,2,'无符号大端整数');field('key_share_public_value',at+4,n);}
    };
    try {
      if(type===1||type===2){number('legacy_version / 版本',2);take('random',32);take('session_id',number('session_id长度',1));if(type===1){take('cipher_suites（提议列表）',number('cipher_suites字节长度',2));take('compression_methods',number('compression_methods长度',1));}else{take('cipher_suite（服务端选择）',2);take('compression_method',1);}if(p<a.length){const length=number('extensions总长度',2);need(p+length===a.length,'扩展总长度与消息体不符');while(p<a.length){const t=number('extension_type',2),n=number('extension_data长度',2),start=p;take('extension_data ['+t+']',n);if(t===51&&/TLS 1\.3/.test(version))keyShares(start,n);}}}
      else if(type===11&&/TLS 1\.[23]|TLCP/.test(version)){
        if(/TLS 1\.3/.test(version))take('certificate_request_context',number('请求上下文长度',1));
        const length=number('certificate_list总长度',3);need(p+length===a.length,'证书列表总长度不符');let index=0;
        while(p<a.length){need(++index<=256,'证书条目超过256');const n=number('证书'+index+'长度',3);need(n>0,'证书条目不能为空');take('证书'+index+' DER',n);if(/TLS 1\.3/.test(version))take('证书'+index+'扩展',number('证书扩展长度',2));}
      }
      else if(type===13&&/TLS 1\.[23]/.test(version)){
        if(/TLS 1\.3/.test(version)){take('certificate_request_context',number('请求上下文长度',1));take('请求扩展',number('请求扩展总长度',2));}
        else{take('certificate_types',number('证书类型数量',1));const n=number('签名算法列表字节长度',2);need(n%2===0,'签名算法列表未对齐');take('supported_signature_algorithms',n);const length=number('certificate_authorities总长度',2);need(p+length===a.length,'CA名称列表总长度错误');let i=0;while(p<a.length){need(++i<=256,'CA名称数量超限');take('CA名称'+i+' DER',number('CA名称长度',2));}}
        need(p===a.length,'CertificateRequest尾部有额外数据');
      }
      else if(type===8&&/TLS 1\.3/.test(version)){take('EncryptedExtensions扩展列表',number('扩展列表总长度',2));need(p===a.length,'EncryptedExtensions长度不符');}
      else if(type===24){need(number('request_update',1)<=1&&p===a.length,'KeyUpdate取值或长度错误');}
      else if(type===5)need(a.length===0,'EndOfEarlyData消息体应为空');
      else if(type===13&&/TLCP/.test(version)){take('certificate_types',number('证书类型数量',1));const n=number('certificate_authorities总长度',2);need(p+n===a.length,'CA名称列表总长度错误');while(p<a.length)take('CA名称 DER',number('CA名称长度',2));}
      else if(type===12&&(/^(?:ECDHE|DHE)$/.test(context.keyExchange||'')&&!/PSK/.test(context.suiteName||'')||/^TLCP_(?:ECC|ECDHE|RSA)_/.test(context.suiteName||''))){
        if(/ECDHE/.test(context.keyExchange||'')||/^TLCP_ECDHE_/.test(context.suiteName||'')){need(number('curve_type',1)===3,'仅拆分明确的命名曲线参数');number('named_curve',2);take('server_public_value',number('公有值长度',1));}
        else if(/DHE/.test(context.keyExchange||'')){for(const name of ['dh_p','dh_g','dh_Ys'])take(name,number(name+'长度',2));}
        if(!/_anon_/.test(context.suiteName||'')){if(!/TLCP/.test(version))number('signature_scheme',2);take('signature',number('signature长度',2));}need(p===a.length,'密钥交换消息尾部多余数据');
      }
      else if(type===16&&(/^(?:ECDHE|ECDH|DHE|DH|RSA)$/.test(context.keyExchange||'')&&!/PSK/.test(context.suiteName||'')||/^TLCP_(?:ECC|RSA|ECDHE)_/.test(context.suiteName||''))){
        const ec=/ECDH/.test(context.keyExchange||'')||/^TLCP_ECDHE_/.test(context.suiteName||'');
        take(ec?'client_public_value':/DHE|^DH$/.test(context.keyExchange||'')?'dh_Yc':'encrypted_premaster_secret',number('密钥交换数据长度',ec?1:2));need(p===a.length,'客户端密钥交换消息尾部多余数据');
      }
      else if(type===15){if(!/TLCP/.test(version))number('signature_scheme',2);take('signature',number('signature长度',2));need(p===a.length,'签名消息尾部多余数据');}
      else if(type===20)take('verify_data',a.length);
      else if(type===14)need(a.length===0,'ServerHelloDone消息体应为空');
      else take('完整消息体（类型特定结构见解析详情）',a.length);
      return {fields:out,error:null};
    }catch(e){return{fields:out,error:e.message};}
  }
  function selectProfile(row) {if(row.tlsDetail?.datagram||/^DTL(?:S|CP)(?: |$)/.test(row.tlsDetail?.protocolVersion||row.protocol||''))return'observed';const d=row.ipsecDetail;if(d){if(/IKEv2/.test(d.protocolVersion||''))return'ike2';if(/Aggressive/i.test(d.exchangeType||''))return'ike1-aggressive';if(/Main/i.test(d.exchangeType||''))return'ike1-main';return'observed';}const version=row.tlsDetail?.protocolVersion||row.protocol||'';if(/TLCP 1\.1/.test(version))return'tlcp';if(/GMT|GM\/T/.test(version))return'observed';if(/TLS 1\.3/.test(version))return'tls13';if(/TLS 1\.2/.test(version))return'tls12';return row.sshDetail?.cssh?'cssh':row.sshDetail?'ssh':'observed';}
  // Initial plaintext SSH transport only; NEWKEYS changes framing protection.
  function sshMessages(bytes,{role='unknown',ranges=[],establishmentOnly=false}={}) {
    need(bytes instanceof Uint8Array&&bytes.length<=MAX_BYTES,'SSH流超过16 MiB或输入错误');
    const out=[];let offset=0,identified=false;
    const field=(name,start,end,encoding='Hex')=>({name,encoding,bytes:end-start,hex:hex(bytes.subarray(start,end)),location:{coordinate:'directional-ssh-stream',offset:start,length:end-start}});
    const add=(name,code,start,end,fields,issues=[],encrypted=false)=>{need(out.length<MAX_MESSAGES,'SSH消息超过512条');const frame=ranges.find(r=>r.start<end&&r.end>=end);out.push({role,name,code,bodyHex:hex(bytes.subarray(start,end)),fields,issues,encrypted,frameIndex:frame?.frameIndex??null,location:{coordinate:'directional-ssh-stream',offset:start,length:end-start}});};
    while(offset<bytes.length&&offset<8192){const end=bytes.indexOf(10,offset);if(end<0||end-offset>1024)break;const line=new TextDecoder().decode(bytes.subarray(offset,end)).replace(/\r$/,'');if(/^(?:SSH-|CSSH-)/.test(line)){if(end+1-offset>255||!/^(?:SSH-(?:2\.0|1\.[0-9]+)|CSSH-1\.0)-[\x21-\x2c\x2e-\x7e]+(?: [\x20-\x7e]*)?$/.test(line)){add('版本标识格式错误',null,offset,end+1,[field('原始版本行',offset,end+1)],['SSH/CSSH版本行格式或长度错误']);return out;}add(line,'banner',offset,end+1,[field('版本标识（含行结束符）',offset,end+1,'ASCII')]);offset=end+1;identified=true;break;}add('版本前文本',null,offset,end+1,[field('原始文本',offset,end+1,'ASCII')]);offset=end+1;}
    if(!identified){if(offset<bytes.length)add('原始SSH数据',null,offset,bytes.length,[field('完整数据',offset,bytes.length)]);return out;}
    const u32=p=>bytes[p]*16777216+bytes[p+1]*65536+bytes[p+2]*256+bytes[p+3];
    while(offset<bytes.length){const start=offset;
      if(start+5>bytes.length){add('截断报文',null,start,bytes.length,[field('原始数据',start,bytes.length)],['SSH报文头截断']);break;}
      const length=u32(start),padding=bytes[start+4],end=start+4+length,payloadEnd=end-padding;
      if(length<6||end>bytes.length||padding<4||payloadEnd<=start+5||(length+4)%8!==0){add('报文边界错误',null,start,bytes.length,[field('原始数据',start,bytes.length)],['SSH长度、填充或块对齐错误']);break;}
      const code=bytes[start+5],extension=scope.WorkspaceCssh?.parseMessage(bytes.slice(start+5,payloadEnd)),name=extension?.name||(code===20?'SSH_MSG_KEXINIT':code===21?'SSH_MSG_NEWKEYS':code>=30&&code<=49?'密钥交换消息 '+code:'SSH消息 '+code);
      const fields=[field('完整SSH报文（含头与填充）',start,end)],issues=[];
      if(code===20){let p=start+6;try{need(p+16<=payloadEnd,'KEXINIT cookie截断');fields.push(field('cookie',p,p+16));p+=16;for(const label of ['密钥交换算法','主机公钥算法','客户端至服务端加密算法','服务端至客户端加密算法','客户端至服务端MAC','服务端至客户端MAC','客户端至服务端压缩','服务端至客户端压缩','客户端至服务端语言','服务端至客户端语言']){need(p+4<=payloadEnd,'KEXINIT名称列表长度截断');const n=u32(p);p+=4;need(p+n<=payloadEnd,'KEXINIT名称列表截断');fields.push(field(label,p,p+n,'ASCII name-list'));p+=n;}need(p+5===payloadEnd,'KEXINIT尾部长度错误');fields.push(field('first_kex_packet_follows',p,p+1),field('reserved',p+1,p+5));need(bytes[p]<=1&&u32(p+1)===0,'KEXINIT标志或保留值错误');}catch(e){issues.push(e.message);}}
      else if(extension){fields.push(...extension.fields.map(f=>({...f,location:{coordinate:'directional-ssh-stream',offset:start+5+f.location.offset,length:f.bytes}})));issues.push(...extension.issues);}
      else fields.push(field('消息负载',start+5,payloadEnd));
      if(code===21&&payloadEnd!==start+6)issues.push('NEWKEYS负载长度错误');add(name,code,start,end,fields,issues);offset=end;
      if(code===21){if(offset<bytes.length&&!establishmentOnly)add('NEWKEYS后保护数据',null,offset,bytes.length,[field('完整保护数据',offset,bytes.length)],[],true);break;}
    }
    return out;
  }
  function normalize(row) {
    const d=row.ipsecDetail||row.tlsDetail||row.sshDetail||{}, items=[];let budget=0;
    const signatureFields=proof=>proof?.verified===true?[
      ['签名值验证通过 · 完整认证原文',proof.inputHex],['认证摘要',proof.hashHex],['RSA签名值',proof.signatureHex],['RSA公钥模数 n',proof.publicKey?.modulusHex],['RSA公钥指数 e',proof.publicKey?.exponentHex]
    ].map(([label,value])=>({name:(proof.kind||'RSA')+' · '+label,encoding:'Hex',bytes:(value||'').length/2,hex:value||''})):[];
    const add=m=>{need(items.length<MAX_MESSAGES,'本会话超过512条消息，请缩小捕获范围');const checked=m.decryption?.hashVerification;if(checked?.verified===true){m={...m,fields:[...(m.fields||[]),{name:checked.kind+' · 校验通过 · 完整核验原文',encoding:checked.prf+' / Hex',bytes:(checked.inputHex||'').length/2,hex:checked.inputHex||''},{name:checked.kind+' · 实际认证值',encoding:'Hex',bytes:(checked.valueHex||'').length/2,hex:checked.valueHex||''}]};}budget+=(m.bodyHex?.length||0)/2;for(const f of m.fields||[])budget+=(f.hex?.length||0)/2;need(budget<=MAX_BYTES,'本会话展开材料超过16 MiB，请缩小范围');items.push({...m,index:items.length+1});};
    if(row.ipsecDetail){for(const m of d.messages||[]){const payloads=m.payloads||[],proof=m.hashVerification;add({role:m.sender||'unknown',name:m.exchange||'未知交换',exchange:m.exchange,messageId:m.messageId,encrypted:!!m.encrypted,decryption:m.decryption||null,hashVerification:proof||null,signatureVerification:m.signatureVerification?{...m.signatureVerification,publicKey:{...m.signatureVerification.publicKey}}:null,frameIndex:m.frameIndex,timestamp:m.timestamp,issues:m.issues||[],payloadTypes:payloads.map(p=>p.type),fields:[...signatureFields(m.signatureVerification),...payloads.map(p=>({name:p.name||'Payload '+p.type,encoding:'Hex载荷内容',bytes:(p.bodyHex||'').length/2,hex:p.bodyHex||'',location:p.location||null})),...(proof?.verified===true?[{name:proof.kind+' · 校验通过 · 完整核验原文',encoding:proof.prf+' / Hex',bytes:proof.inputHex.length/2,hex:proof.inputHex},{name:proof.kind+' · 实际认证值',encoding:'Hex',bytes:proof.valueHex.length/2,hex:proof.valueHex}]:[])],retransmissions:m.retransmissions||0});}}
    else if(row.tlsDetail){for(const m of d.walkthroughMessages||d.authenticationMessages||[]){const body=m.bodyBytes?hex(m.bodyBytes):m.bodyHex||'';const parsed=bodyFields(m.type,m.bodyBytes||body,d.protocolVersion||'');add({role:m.role||'unknown',type:m.type,name:NAMES[m.type]||m.name||'记录',bodyHex:body,fields:parsed.fields,issues:parsed.error?[parsed.error]:[],encrypted:!!m.encrypted,recordCount:m.recordCount||1,payloadByteLength:m.payloadByteLength??body.length/2,frameIndex:m.frameIndex??null,location:{coordinate:'directional-tls-stream',recordEndOffset:m.recordEndOffset??null,directionSequence:m.directionSequence??null},recordType:m.recordType??null});}}
    else if(row.sshDetail){for(const m of d.walkthroughMessages||[])add({...m});}
    return items;
  }
  function matches(s,m,profile) {
    if(s.role!=='either'&&s.role!==m.role)return false;
    if(profile.startsWith('tls')||profile==='tlcp')return s.type==='ccs'?m.recordType===20:typeof s.type==='number'&&m.type===s.type;
    if(profile==='ike2')return ({init:'IKE_SA_INIT',auth:'IKE_AUTH',child:'CREATE_CHILD_SA',info:'INFORMATIONAL'})[s.type]===m.exchange;
    if(profile==='ssh')return s.type==='banner'?m.code==='banner':s.type==='kexinit'?m.code===20:s.type==='newkeys'?m.code===21:typeof m.code==='number'&&m.code>=30&&m.code<=49;
    if(profile==='cssh')return s.type==='banner'?m.code==='banner':s.type==='kexinit'?m.code===20:s.type==='newkeys'?m.code===21:m.code===s.type;
    const p=m.payloadTypes||[];
    if(profile==='ike1-main')return m.exchange==='Main Mode'&&(s.type==='sa'?p.includes(1):s.type==='ke'?p.includes(4):m.encrypted||p.some(t=>[5,8,9].includes(t)));
    if(profile==='ike1-aggressive')return m.exchange==='Aggressive Mode'&&(s.type==='aggressive-request'?p.includes(1)&&m.role==='initiator':s.type==='aggressive-response'?m.role==='responder':m.role==='initiator'&&!p.includes(1));
    return false;
  }
  function build(row, requested) {
    need(row&&typeof row==='object','缺少当前会话');const profile=requested||selectProfile(row);need(Object.hasOwn(PROFILES,profile),'未支持的流程配置');
    const definition=PROFILES[profile],observed=normalize(row),steps=definition.steps.map((s,index)=>{const ids=observed.filter(m=>matches(s,m,profile)).map(m=>m.index);return{...s,index:index+1,evidenceIds:ids,observation:ids.length?'存在对应捕获记录':s.optional?'当前没有可见记录；该步骤依场景可选':'当前没有可见记录；可能未捕获或位于密文，不能判断未执行'};});
    const referenced=new Set(steps.flatMap(s=>s.evidenceIds));
    const d=row.ipsecDetail||row.tlsDetail||row.sshDetail||{};
    return{schema:'oct.session-walkthrough.v1',profile,title:definition.title,sessionId:row.sessionId||row.id||'',protocol:d.protocolVersion||row.protocol||'',references:definition.references,steps,observed,unassigned:observed.filter(m=>!referenced.has(m.index)).map(m=>m.index),captureStatus:d.handshakeEvidence||row.sessionStatus||'未提供',signatureVerification:'see-separate-verification',trust:'not-evaluated',handshakeCompleted:null,notes:['上方步骤是所选规范的参考顺序，不是凭空生成的实捕获消息。','双向TLS流内偏移不确定双方消息的全局先后；各方向序号与原偏移分别保留。','没有可见消息不等于对端未发送；密文、PSK/恢复、HRR、EAP和缺包需结合原始材料。','TLCP与未知版本使用观察视图，不套用TLS1.3流程或宣称标准兼容。']};
  }
  // Establishment is a presentation projection. Never shorten source rows,
  // raw streams or the complete normalize/build evidence contract above.
  function selectEstablishment(messages, family) {
    const kept=[],finished=new Set(),visibleFinished=new Set(),application=new Set();let excluded=0,opaqueRecords=0,opaqueBytes=0;
    const v13=/TLS 1\.3|^tls13$/.test(family),tls=/TLS|TLCP|^tls/.test(family),ike2=/IKEv2|^ike2$/.test(family),ike1=/IKEv1|^ike1/.test(family),ssh=/SSH|^ssh$/i.test(family);
    for(const m of messages||[]){
      const role=m.role||m.sender||'unknown',known=['client','server','initiator','responder'].includes(role);
      let keep=true;
      if(tls){
        if((known&&finished.has(role))||application.has(role))keep=false;
        if(v13&&[4,24].includes(m.type))keep=false;
        if(m.recordType===23){keep=false;if(!v13)application.add(role);}
        if(m.encrypted&&m.recordType!==20){keep=false;opaqueRecords+=m.recordCount||1;opaqueBytes+=m.payloadByteLength??m.bodyBytes?.length??(m.bodyHex||'').length/2;}
        if(keep&&m.type===20&&known){finished.add(role);if(m.sourceFormat==='tshark'||(m.bodyBytes?.length??(m.bodyHex||'').length/2)>=12)visibleFinished.add(role);}
      }else if(ike2)keep=['IKE_SA_INIT','IKE_AUTH','IKE_INTERMEDIATE'].includes(m.exchange||m.name);
      else if(ike1)keep=['Main Mode','Aggressive Mode'].includes(m.exchange||m.name)&&(!m.messageId||/^0+$/.test(m.messageId));
      else if(ssh){keep=!m.encrypted&&m.name!=='NEWKEYS后保护数据'&&(!known||!finished.has(role));if(keep&&m.code===21&&known){finished.add(role);if(!m.issues?.length)visibleFinished.add(role);}}
      if(keep)kept.push(m);else excluded+=m.recordCount||1;
    }
    return {messages:kept,excluded,opaqueRecords,opaqueBytes,finishedRoles:[...visibleFinished],completionObserved:(tls||ssh)&&visibleFinished.has('client')&&visibleFinished.has('server')};
  }
  function establishment(row, requested) {
    need(row&&typeof row==='object','缺少当前会话');const profile=requested||selectProfile(row);need(Object.hasOwn(PROFILES,profile),'未支持的流程配置');
    const d=row.ipsecDetail||row.tlsDetail||row.sshDetail||{},protocol=d.protocolVersion||row.protocol||'',source=row.ipsecDetail?(d.messages||[]):(d.walkthroughMessages||d.captureWalkthroughMessages||d.authenticationMessages||[]);
    const selection=selectEstablishment(source,row.ipsecDetail?(/IKEv2/.test(protocol)?'ike2':'ike1'):row.sshDetail?'ssh':protocol);
    need(selection.messages.length<=MAX_MESSAGES,'建立消息超过512条，请缩小捕获范围');
    const observed=selection.messages.map((m,i)=>({...m,role:m.role||m.sender||'unknown',name:NAMES[m.type]||m.name||m.exchange||'消息',index:i+1,payloadTypes:m.payloadTypes||(m.payloads||[]).map(p=>p.type),
      location:m.location||{coordinate:'directional-tls-stream',recordEndOffset:m.recordEndOffset??null,directionSequence:m.directionSequence??null}}));
    const definition=PROFILES[profile],steps=definition.steps.filter(s=>!(profile==='tls13'&&[4,24].includes(s.type))&&!(profile==='ike2'&&['child','info'].includes(s.type))).map((s,i)=>{const ids=observed.filter(m=>matches(s,m,profile)).map(m=>m.index);return{...s,index:i+1,evidenceIds:ids,observation:ids.length?'存在对应捕获记录':'当前没有可见记录；可能未捕获、加密或本分支不适用'};});
    return {schema:'oct.session-establishment.v1',profile,title:definition.title,sessionId:row.sessionId||'',protocol,references:definition.references,steps,observed,
      displaySelection:{...selection,messages:undefined},captureStatus:d.handshakeEvidence||row.sessionStatus||'未提供',handshakeCompleted:null,trust:'not-evaluated',signatureVerification:'see-separate-verification'};
  }
  function messageFields(message,row={}) {
    const d=row.tlsDetail||row.ipsecDetail||row.sshDetail||{};
    if(row.tlsDetail){if(message.fields)return {fields:message.fields, error:null};return bodyFields(message.type,message.bodyBytes||message.bodyHex||'',d.protocolVersion||'',{keyExchange:d.cipherSuiteInfo?.keyExchange||'',suiteName:d.cipherSuiteInfo?.name||''});}
    if(row.ipsecDetail){
      const fields=[];for(const p of message.payloads||[]){const a=decodeHex(p.bodyHex||''),loc=p.location||{},take=(name,start,end,encoding='Hex')=>fields.push({name,encoding,bytes:end-start,hex:hex(a.subarray(start,end)),location:{...loc,offset:loc.offset==null?undefined:loc.offset+start,length:end-start,end:loc.offset==null?undefined:loc.offset+end}});
        const v2=/IKEv2/.test(d.protocolVersion||'');
        if(v2&&p.type===33){let cursor=0,count=0;try{while(cursor<a.length){need(++count<=256&&cursor+8<=a.length,'SA提议头截断或数量超限');const end=cursor+a[cursor+2]*256+a[cursor+3],spiSize=a[cursor+6];need(end<=a.length&&end>=cursor+8+spiSize,'SA提议长度不完整');take('ike_proposal_number',cursor+4,cursor+5,'无符号大端整数');take('ike_proposal_protocol',cursor+5,cursor+6,'无符号大端整数');take('ike_proposal_spi',cursor+8,cursor+8+spiSize);let t=cursor+8+spiSize;while(t<end){need(t+8<=end,'SA变换头截断');const stop=t+a[t+2]*256+a[t+3],type=a[t+4];need(stop>=t+8&&stop<=end,'SA变换长度错误');take('ike_transform_type',t+4,t+5,'无符号大端整数');take('ike_transform_id ['+type+']',t+6,t+8,'无符号大端整数');let attr=t+8;while(attr<stop){need(attr+4<=stop,'SA属性头截断');const basic=!!(a[attr]&128),kind=(a[attr]&127)*256+a[attr+1],n=a[attr+2]*256+a[attr+3],next=basic?attr+4:attr+4+n;need(next<=stop,'SA属性长度错误');take(kind===14?'ike_key_length':'ike_transform_attribute ['+kind+']',attr+(basic?2:4),next,basic?'无符号大端整数':'Hex');attr=next;}t=stop;}cursor=end;}}catch(error){take('SA',0,a.length);return {fields,error:error.message};}}
        else if(v2&&p.type===34&&a.length>=4){take('ike_dh_group',0,2,'无符号大端整数');take('ike_ke_reserved',2,4);take('ike_public_value',4,a.length);}
        else if((v2?[35,36]:[5]).includes(p.type)&&a.length>=4){take('ike_identity_type',0,1,'无符号大端整数');take(v2?'ike_id_reserved':'ike_id_protocol_port',1,4);take('ike_identity_data',4,a.length);}
        else if(v2&&p.type===39&&a.length>=4){take('ike_auth_method',0,1,'无符号大端整数');take('ike_auth_reserved',1,4);take('ike_auth_data',4,a.length);}
        else if(p.type===(v2?37:6)&&a.length){take('ike_certificate_encoding',0,1,'无符号大端整数');take('ike_certificate_data',1,a.length);}
        else take(p.name||'Payload '+p.type,0,a.length);
      }return {fields,error:null};
    }
    if(row.sshDetail&&[30,31].includes(message.code)&&/^(?:curve25519-sha256|ecdh-sha2-|diffie-hellman-group(?:1|14|16|18)-)/.test(d.keyExchangeAlgorithm||'')){
      const a=decodeHex(message.bodyHex||''),fields=[];let p=6;try{need(a.length>=6,'SSH交换报文截断');const end=a.length-a[4],ec=/curve25519|ecdh/.test(d.keyExchangeAlgorithm),string=name=>{need(p+4<=end,'SSH字符串长度截断');const n=a[p]*16777216+a[p+1]*65536+a[p+2]*256+a[p+3];p+=4;need(p+n<=end,'SSH交换字段截断');fields.push({name,bytes:n,hex:hex(a.subarray(p,p+n)),encoding:'Hex',location:{coordinate:'directional-ssh-stream',offset:(message.location?.offset||0)+p,length:n}});p+=n;};
        if(message.code===31)string('ssh_host_key');string(ec?(message.code===30?'ssh_client_ec_public':'ssh_server_ec_public'):(message.code===30?'ssh_client_dh_public':'ssh_server_dh_public'));if(message.code===31)string('ssh_exchange_signature');need(p===end,'SSH交换消息尾部多余数据');return {fields,error:null};
      }catch(error){return {fields:message.fields||[],error:error.message};}
    }
    return {fields:message.fields||[],error:null};
  }
  scope.WorkspaceSessionWalkthrough=Object.freeze({build,normalize,bodyFields,sshMessages,selectProfile,selectEstablishment,establishment,messageFields,profiles:PROFILES,MAX_MESSAGES});
})(globalThis);
