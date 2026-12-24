/* Read-only labels over existing parsed fields. No byte parsing, crypto or
 * reconstruction of missing capture coordinates. All offsets are zero-based. */
((scope)=>{
  'use strict';
  const refs=Object.freeze({
    tls12:'https://www.rfc-editor.org/rfc/rfc5246#section-7.4',
    tls13:'https://www.rfc-editor.org/rfc/rfc8446#section-4',
    tlcp:'https://github.com/guanzhi/GmSSL/blob/master/src/tlcp.c',
    ike1:'https://www.rfc-editor.org/rfc/rfc2408#section-3',
    ike2:'https://www.rfc-editor.org/rfc/rfc7296#section-3',
    ssh:'https://www.rfc-editor.org/rfc/rfc4253#section-7.1'
  });
  const entry=(nameZh,purpose,structure)=>({nameZh,purpose,structure});
  const ike=Object.freeze({
    SA:entry('安全关联提议','提出或选择保护通信的算法、参数和安全关联。请求中的候选与响应中的选择含义不同。','SA载荷内容 > 提议与变换参数'),
    KE:entry('密钥交换公有值','交换协商共享秘密所需的公开材料。它不是私钥，也不是已生成的会话密钥。','KE载荷内容 > 密钥交换参数与公有值'),
    ID:entry('身份标识','声明本方身份；必须结合认证值核验，单有身份字符串不能证明身份。','ID载荷内容 > 身份类型及身份数据'),
    IDi:entry('发起方身份','声明IKE发起方身份，并参与其认证计算；不一定等于抓包源IP。','IDi载荷内容 > 身份类型、保留字段及身份数据'),
    IDr:entry('响应方身份','声明或请求匹配响应方身份；需结合AUTH核验，不由IP地址直接替代。','IDr载荷内容 > 身份类型、保留字段及身份数据'),
    CERT:entry('证书材料','携带指定编码的证书或证书引用。提取到证书不等于证书链受信任。','CERT载荷内容 > 编码类型及证书材料'),
    CERTREQ:entry('证书请求','告知对方接受的证书编码及认证机构相关信息，帮助对方选择证书。','CERTREQ载荷内容 > 编码类型及认证机构信息'),
    HASH:entry('IKEv1认证散列值','按当前交换的规定核验身份或消息。阶段一使用SKEYID，阶段二使用SKEYID_a，不能直接代入口令。','HASH载荷内容 > 认证值'),
    SIG:entry('IKEv1数字签名','证明发送方持有相应私钥；需要当前交换规定的认证原文与公钥才能验证。','SIG载荷内容 > 签名值'),
    AUTH:entry('身份认证数据','按认证方法绑定身份和此前IKE交换。可能采用签名或共享密钥认证，不能一律当作RSA签名。','AUTH载荷内容 > 认证方法、保留字段及认证数据'),
    NONCE:entry('本次交换随机数','提供本次交换的新鲜性，并参与密钥派生或认证。它不是加密Key，也不是所有算法直接使用的IV。','Nonce载荷内容 > 随机数字节'),
    NOTIFY:entry('状态或错误通知','传递通知类型及相应数据；有些是错误，有些是协商能力或状态，不能仅凭存在就判定失败。','Notify载荷内容 > 协议标识、SPI及通知数据'),
    DELETE:entry('安全关联删除通知','请求删除指定IKE或IPsec安全关联。应结合协议标识和SPI列表确定对象。','Delete载荷内容 > 协议标识与SPI列表'),
    VENDOR:entry('厂商或实现标识','声明实现或扩展相关标识，不直接证明对方已通过身份认证。','Vendor ID载荷内容 > 标识字节'),
    TSi:entry('发起方流量选择范围','约定Child SA保护的发起方地址、端口及上层协议范围。它描述业务流量，不等同于IKE外层地址。','TSi载荷内容 > 选择器数量及各范围'),
    TSr:entry('响应方流量选择范围','约定Child SA保护的响应方地址、端口及上层协议范围，与TSi共同限定保护范围。','TSr载荷内容 > 选择器数量及各范围'),
    SK:entry('加密且受认证保护的载荷','封装后续IKEv2载荷。解密与完整性核验完成前，不能把这里的密文字节解释为明文身份或AUTH。','SK载荷内容 > IV、加密内容与认证数据（布局取决于所选算法）'),
    SKF:entry('加密消息分片','携带一个受保护的IKEv2消息分片；需校验并按分片编号重组，单片不等于完整交换。','SKF载荷内容 > 分片编号、总片数及受保护片段'),
    CP:entry('网络配置参数','请求或下发内部地址、DNS等配置；这是协商数据，不等于已完成主机网络配置。','配置载荷内容 > 配置类型及属性列表'),
    EAP:entry('扩展认证交换','承载EAP认证消息，可能需要多个往返。看到一个EAP载荷不代表认证完成。','EAP载荷内容 > EAP消息')
  });
  const ssh=Object.freeze({
    'cssh_certificate长度':entry('证书字段长度','4 字节大端整数，表示其后整个证书字段的字节数；不包括这 4 字节本身。','SSH_MSG_KEX_REPLY (201) > certificate 的 SSH string 长度'),
    'cssh_signature长度':entry('签名字段长度','4 字节大端整数，表示其后 DER 签名的字节数；不是签名公钥位数。','SSH_MSG_KEX_REPLY (201) > sign 的 SSH string 长度'),
    'cssh_encrypted_key长度':entry('加密密钥字段长度','4 字节大端整数，表示其后 enc(K) 的字节数；不代表明文会话密钥长度。','SSH_MSG_KEX (202) > enc(K) 的 SSH string 长度'),
    cssh_random_client:entry('客户端随机数','客户端生成的 8 字节值。与服务端随机数拼接后作为服务端 SM2 签名原文。不是密钥。','SSH_MSG_KEX_REQUEST (200) > random-client'),
    cssh_random_server:entry('服务端随机数','服务端生成的 8 字节值。核验时自动与本轮客户端随机数拼接。','SSH_MSG_KEX_REPLY (201) > random-server'),
    cssh_certificate:entry('服务端证书字段','保留整个 SSH string 内容。本实现兼容字段内连续的签名、加密证书 DER。证书本身不等于身份已受信任。','SSH_MSG_KEX_REPLY (201) > certificate'),
    cssh_certificate_1:entry('服务端签名证书','此证书公钥用于验证本轮双方随机数的 SM2 签名；KeyUsage 与签名值分别检查。','SSH_MSG_KEX_REPLY > certificate > 第 1 张 X.509 DER'),
    cssh_certificate_2:entry('随附证书','双证书实现中用于加密会话密钥 K；若为 CA 证书则属于证书链材料，不替换第 1 张证书验签。','SSH_MSG_KEX_REPLY > certificate > 第 2 张 X.509 DER'),
    cssh_signature:entry('服务端 SM2 签名','DER 编码的 r、s；验证原文为客户端随机数 || 服务端随机数，自动提取证书公钥。','SSH_MSG_KEX_REPLY (201) > sign'),
    cssh_encrypted_key:entry('加密后的会话密钥','客户端生成 32 字节会话密钥 K 后用服务端加密公钥保护。这里是 enc(K)，不是可直接使用的明文 K 或 IV。','SSH_MSG_KEX (202) > enc(K)'),
    '版本标识（含行结束符）':entry('SSH版本与软件标识','声明SSH协议版本与软件实现；末尾行结束符也是原始数据的一部分。软件名称不等于本次采用的算法。','明文连接开头 > SSH版本标识行'),
    '原始版本行':entry('原始SSH版本行','保留收到的版本行；格式或长度异常应结合当前解析提示检查。','明文连接开头 > SSH版本标识行'),
    '原始文本':entry('版本标识前的文本','SSH版本标识之前收到的文字，不属于KEXINIT算法列表。','版本标识之前的明文行'),
    '完整数据':entry('未识别出版本行的SSH数据','当前材料未找到完整有效的SSH版本标识，可能从连接中途开始或发生截断；不能将这些字节认作已解析的密钥交换参数。','本发送方向已保留字节流 > 未识别部分'),
    '原始数据':entry('边界异常处的SSH原始数据','报文头、长度、填充或块对齐未通过解析检查；保留原始字节供核对，不代表已经取得完整SSH消息。','本发送方向已保留字节流 > 当前报文边界异常处'),
    cookie:entry('密钥交换随机填充值','KEXINIT中的16字节随机字段，避免交换散列出现可预先确定的内容。不是HTTP Cookie或会话密钥。','SSH_MSG_KEXINIT > cookie'),
    '密钥交换算法':entry('密钥交换算法候选','列出本方支持的密钥交换方法，按协议使用双方可接受的方法；仅有单方列表不能确定最终选择。','SSH_MSG_KEXINIT > kex_algorithms名称列表'),
    '主机公钥算法':entry('服务器主机公钥算法候选','列出服务器主机密钥及签名算法偏好，用于认证服务器；不同于后续用户登录公钥。','SSH_MSG_KEXINIT > server_host_key_algorithms名称列表'),
    first_kex_packet_follows:entry('是否紧跟猜测的交换消息','为减少等待，本方可能先按首选算法发送下一条交换消息；猜错时对方按协议忽略它。','SSH_MSG_KEXINIT > 名称列表后的1字节布尔标志'),
    reserved:entry('保留字段','KEXINIT末尾的4字节保留值，发送时应为0；不作为算法编号或密钥数据。','SSH_MSG_KEXINIT > 最后的reserved字段'),
    '完整SSH报文（含头与填充）':entry('完整SSH传输报文','保留长度、填充长度、消息负载和填充；这些边界不能当作上层认证数据直接拼接。','SSH传输层报文 > 报文头、负载与填充'),
    '消息负载':entry('SSH消息内容','首字节为消息编号，后续结构由实际协商的方法决定；30–49号消息不能统一按DH解析。','SSH传输层报文 > payload（不含填充）'),
    '完整保护数据':entry('切换密钥后的受保护数据','NEWKEYS之后的原始保护数据；没有相应密钥与完整记录状态不能推断其中的消息字段。','发送方向的NEWKEYS之后 > 受保护字节流')
  });
  function protocolFor(context={}){
    const hint=String(context.protocol||context.profile||'');
    if(/TLCP|^tlcp$/i.test(hint))return'tlcp';
    if(/TLS\s*1\.3|^tls13$/i.test(hint))return'tls13';
    if(/TLS|^tls12/i.test(hint))return'tls12';
    if(/IKEv?2|^ike2$/i.test(hint))return'ike2';
    if(/IKE|^ike1/i.test(hint))return'ike1';
    if(/SSH/i.test(hint))return'ssh';return'unknown';
  }
  function tlsField(name,family,message){
    const v13=family==='tls13',tlcp=family==='tlcp',hello=message.type===1?'ClientHello':message.type===2?'ServerHello':'Hello';
    if(name==='legacy_version / 版本')return entry(v13?'兼容版本号':'协议版本号',v13?'TLS 1.3为兼容旧设备在这里填0303；真正协商版本查看supported_versions扩展，不能因此误判为TLS 1.2。':tlcp?'TLCP 1.1的版本编号为0101；不能按TLS 1.3的兼容版本规则解释。':'客户端提出版本、服务端选择版本；还需结合版本扩展与完整握手判断。',`${hello}消息体 > version字段`);
    if(name==='random')return entry(message.role==='client'?'客户端随机数':message.role==='server'?'服务端随机数':'Hello随机数',v13?'32字节值参与握手转录；HelloRetryRequest使用规定的固定值，不能把该常量当作随机数复用。':'32字节随机数与另一方随机数共同参与握手及密钥计算；不是会话密钥。',`${hello}消息体 > 版本字段之后的random`);
    if(name==='session_id')return entry(v13?'兼容会话标识':'会话标识',v13?'客户端兼容会话标识由服务端回显；TLS 1.3会话恢复使用PSK/票据，不能仅凭它认定恢复成功。':'用于标记或恢复已有会话；是否采用会话恢复还需结合完整握手。',`${hello}消息体 > session_id长度字段后的标识内容`);
    if(name==='cipher_suites（提议列表）')return entry('客户端密码套件候选',v13?'列出支持的AEAD加密与HKDF摘要组合；TLS 1.3的密钥交换和签名算法通过其他字段协商。':'列出客户端支持的套件候选，服务端需要从可接受候选中选择；候选列表不等于协商结果。','ClientHello消息体 > cipher_suites长度之后的列表');
    if(name==='cipher_suite（服务端选择）')return entry('服务端选定的密码套件',v13?'指定本次AEAD加密和HKDF摘要组合；不单独决定密钥交换或证书签名方案。':'给出服务端选择的套件编号，应与客户端提议及其他握手材料一致。','ServerHello消息体 > session_id之后的cipher_suite');
    if(/^compression_methods?$/.test(name))return entry(name.endsWith('s')?'客户端压缩方法列表':'服务端压缩方法',v13?'TLS 1.3只使用兼容值00，表示不压缩。':'00表示不压缩；本字段描述记录压缩协商，不是证书压缩扩展。',`${hello}消息体 > 密码套件之后的压缩字段`);
    if(name==='extension_type')return entry('扩展类型编号','说明紧随其后的扩展数据应按哪一种结构解释；未知编号仍应保留原始数据。',`${hello}扩展列表 > 每个扩展的类型字段`);
    const ext=/^extension_data \[(\d+)\]$/.exec(name);
    if(ext){const types={0:['服务器名称','携带或回应目标服务器名称，用于选择服务；名称存在不等于证书域名验证通过。'],10:['支持的密钥交换组','提出可用的有限域或椭圆曲线组；单方列表不代表最终选定组。'],13:['支持的签名方案','提出可接受的签名算法组合，用于后续证书或握手签名选择。'],16:['应用层协议协商','提出或选择HTTP/2等应用层协议；与TLS版本和密码套件分开协商。'],41:['预共享密钥身份与绑定值','提供或选择PSK身份；客户端还包含绑定握手的binder，不能把身份文本当作PSK。'],42:['早期数据指示','用于协商0-RTT早期数据；是否接受及重放风险需结合完整握手。'],43:['支持或选定的TLS版本','ClientHello列出版本候选，ServerHello给出选定版本；TLS 1.3以此判断版本。'],44:['重试Cookie','服务端重试相关状态，客户端按要求回送；不是HTTP Cookie。'],45:['PSK密钥交换模式','声明PSK结合独立密钥交换或仅PSK的模式偏好。'],51:['密钥交换公有份额 / 重试组选项','ClientHello提供候选组与公有份额，普通ServerHello给出选定组与份额；HelloRetryRequest只请求一个组选项，不含公有份额。公有份额不等于双方最终派生的共享秘密。']};const value=types[ext[1]];return entry(value?value[0]+'扩展':'扩展数据（类型'+ext[1]+'）',value?.[1]||'当前仅保留此扩展的原始内容；需按该编号的协议定义解释，不能套用其他扩展。',`${hello}扩展列表 > 类型${ext[1]} > extension_data内容`);}
    if(name==='certificate_request_context')return entry('证书请求上下文','把证书响应与相应请求关联。主握手与后握手认证的上下文规则不同；它不是随机挑战的通用替代品。','Certificate / CertificateRequest消息体 > 上下文长度之后的内容');
    if(/^证书\d+ DER$/.test(name))return entry(name.replace(' DER','原始证书'),'承载一张DER证书，用于后续身份、公钥与签名检查。TLCP可能包含用途不同的签名和加密证书；不能只凭此项宣称可信。','Certificate消息体 > certificate_list > 证书条目长度之后的DER');
    if(/^证书\d+扩展$/.test(name))return entry('证书条目扩展','TLS 1.3中附属于这一张证书的扩展，不是Hello消息的扩展列表。','Certificate消息体 > certificate_list > 当前证书DER之后的扩展');
    if(name==='certificate_types')return entry('可接受的客户端证书类型','请求客户端提供某类签名证书；类型要求不同于可信CA名称与具体签名算法。','CertificateRequest消息体 > 证书类型数量之后的列表');
    if(name==='supported_signature_algorithms')return entry('可接受的客户端签名算法','TLS 1.2证书请求中的摘要与签名算法组合列表；TLCP此处不包含这一列表。','TLS 1.2 CertificateRequest > 签名算法长度之后的列表');
    if(/^CA名称(?:\d+)? DER$/.test(name))return entry('可接受的认证机构名称','证书请求中的DER编码名称，用于帮助客户端选择证书；这里只是名称，不是完整CA证书。','CertificateRequest > certificate_authorities > 名称长度之后的DER');
    if(name==='signature_scheme')return entry('握手签名方案','标明签名算法及相关摘要方案，决定如何验证紧随其后的签名值。',(message.type===12?'ServerKeyExchange':'CertificateVerify')+'消息体 > signature_scheme');
    if(name==='signature')return entry('握手签名值',v13?'验证规定上下文与握手转录摘要的签名，证明持有证书私钥；签名通过不自动意味着证书可信。':'验证此消息对应的握手签名，需要原文、算法和公钥；不能只检查签名长度。',(message.type===12?'ServerKeyExchange':'CertificateVerify')+'消息体 > signature长度之后的签名字节');
    if(name==='key_share_group')return entry('当前密钥份额使用的组','指定这一份公有值采用的曲线或有限域组。HRR只有请求的组，没有公有份额。',`${hello}消息体 > key_share扩展 > KeyShareEntry.group`);
    if(name==='key_share_public_value')return entry(message.role==='client'?'客户端密钥交换公有份额':message.role==='server'?'服务端密钥交换公有份额':'密钥交换公有份额','按当前组发送的公开计算材料；双方结合各自私有值计算共享秘密，不能将本字段当作会话密钥。',`${hello}消息体 > key_share扩展 > KeyShareEntry.key_exchange`);
    if(name==='verify_data')return entry('握手完成认证值',v13?'用finished_key对握手转录摘要计算HMAC，检查双方的密钥与转录是否一致。':'按本协议的PRF和握手转录计算完成认证值；仅捕获到字节不等于已核验通过。','Finished消息体 > verify_data');
    const exchange={curve_type:entry('椭圆曲线参数形式','3表示使用命名曲线，后面的组编号决定曲线；它不是公钥或私钥。','ServerKeyExchange > ServerECDHParams > curve_type'),named_curve:entry('密钥交换使用的命名组','指定本次公开交换值所用的曲线或组，双方需使用对应规则计算共享秘密。','ServerKeyExchange > ServerECDHParams > named_curve'),server_public_value:entry('服务端临时交换公有值','服务端发送的公开交换材料，与客户端私有值参与计算共享秘密；公有值本身不是会话密钥。','ServerKeyExchange > 公有值长度之后的ECPoint'),client_public_value:entry('客户端临时交换公有值','客户端发给服务端的公开交换值；共享秘密在双方本地结合各自私有值计算。','ClientKeyExchange > 公有值长度之后的ECPoint'),dh_p:entry('DH模数p','有限域DH运算使用的模数，规定计算范围；它是公开参数。','ServerKeyExchange > ServerDHParams > dh_p'),dh_g:entry('DH生成元g','双方使用的公开生成元，结合私有指数计算公有值。','ServerKeyExchange > ServerDHParams > dh_g'),dh_Ys:entry('服务端DH公有值','服务端发送的DH交换结果，客户端结合自己的私有指数计算共享秘密。','ServerKeyExchange > ServerDHParams > dh_Ys'),dh_Yc:entry('客户端DH公有值','客户端发送的DH交换结果，服务端结合自己的私有指数计算共享秘密。','ClientKeyExchange > dh_Yc'),encrypted_premaster_secret:entry('加密的预主密钥材料','客户端用当前密钥传输方式保护的预主密钥数据；这里只能看到密文，不是已经派生的会话密钥。','ClientKeyExchange > 长度字段之后的密文')};
    if(exchange[name])return exchange[name];
    if(name==='request_update')return entry('是否请求对端更新密钥','0表示本次只更新发送方密钥，1还请求对端更新发送密钥；不是重新交换证书。','KeyUpdate消息体 > request_update');
    if(name==='请求扩展'||name==='EncryptedExtensions扩展列表')return entry(name==='请求扩展'?'证书请求扩展列表':'加密握手扩展列表','容纳该握手消息允许的扩展。此处保留完整列表，不能直接当作某个单独扩展的数据。',`${message.name||'握手消息'}消息体 > 扩展总长度之后的列表`);
    if(name==='完整消息体（类型特定结构见解析详情）'){
      if(message.type==null&&Number.isInteger(message.recordType))return entry(message.recordType===20?(v13?'兼容用ChangeCipherSpec':'切换记录保护状态的消息'):message.recordType===21?'警报记录内容':message.encrypted?'受保护的TLS记录内容':'TLS记录载荷',message.recordType===20?(v13?'TLS 1.3兼容模式中的ChangeCipherSpec值为01，不改变TLS 1.3流量密钥；这里保留记录内容，尚未单独核验取值。':'ChangeCipherSpec用于切换后续记录的保护状态，合法消息值为01；这里保留记录内容，尚未单独核验取值。'):message.encrypted?'这里只保留记录的受保护字节；未解密时不能将其识别为证书、Finished或明文业务。':message.recordType===21?'警报用于通报连接状态或错误；这里尚未细分警报级别与描述，不能只凭记录存在就判定原因。':'这里保留当前记录载荷，未进一步拆分内部结构；不能按握手消息头解释。','TLS记录 > 5字节记录头之后的载荷');
      const whole={
        4:entry('新会话票据消息',v13?'服务端提供用于后续PSK恢复的票据及相关参数；不是当前连接的会话密钥，也不是认证成功结论。':'服务端提供后续恢复会话使用的票据及寿命提示；票据不等于明文会话密钥。','NewSessionTicket消息体'),
        12:entry('服务端密钥交换消息',tlcp?'按TLCP套件提供密钥交换所需的认证材料；ECC与ECDHE套件的结构不同。':'按选定的密钥交换方法发送服务端参数及适用的签名；具体结构取决于套件，不能统一当作某一种曲线公钥。','ServerKeyExchange消息体'),
        16:entry('客户端密钥交换消息','发送当前套件规定的密钥交换材料，可能是加密预主密钥或DH/ECDH公有值；不是已经派生的记录加密密钥。','ClientKeyExchange消息体'),
        25:entry('压缩证书消息','TLS 1.3中用协商的压缩方式携带Certificate消息；解压并校验结构后才能读取证书，压缩字节本身不是证书DER。','CompressedCertificate消息体')
      };
      if(whole[message.type])return {...whole[message.type],purpose:whole[message.type].purpose+'此处仅保留完整消息体，尚未拆分内部参数。'};
    }
    if(/长度|数量/.test(name)){
      const labels={'session_id长度':'会话标识长度','cipher_suites字节长度':'密码套件列表字节长度','compression_methods长度':'压缩方法列表长度','extensions总长度':'Hello扩展列表总长度','extension_data长度':'当前扩展数据长度','certificate_list总长度':'证书列表总长度','certificate_authorities总长度':'认证机构名称列表总长度','signature长度':'握手签名值长度'};
      return entry(labels[name]||name.replace(/^证书(\d+)长度$/,'第$1张证书长度'),/数量/.test(name)?'说明紧随其后列表包含多少个项目，用于确定列表边界。':'说明相应向量或字段占用的字节数，不包含这个长度字段自身。必须结合当前消息边界检查。',`${message.name||hello}消息体 > 对应数据之前的长度或计数字段`);
    }
    return null;
  }
  const coordinateInfo=Object.freeze({
    'handshake-body':['握手消息体','从握手消息体首字节计数，不含4字节握手头。消息可能跨TLS记录和TCP帧，不能直接作为抓包文件或帧内偏移。'],
    'tls-record-fragment':['TLS记录载荷','从当前记录头之后的载荷首字节计数，不含5字节TLS记录头；不据此推断密文内部的握手字段。'],
    'directional-ssh-stream':['本发送方向重组SSH字节流','从此方向已保留字节流起点计数，包含此前版本行与报文；不是单个SSH消息体或抓包文件偏移。'],
    'udp-payload':['UDP负载','从UDP负载起点计数，不含UDP头；如存在NAT-T标记，解析器已把它计入，不再额外加4。IP分片时，关联捕获帧可能只是重组关联；未提供各片坐标时不能推断字段完整所在帧。'],
    'decrypted-ike-payload':['解密后的IKE载荷明文','这是解密明文中的位置，不是原线上密文或帧内的同一字节偏移。关联捕获帧可能对应重组后的IP分片报文，不代表明文完整位于该帧。'],
    'reassembled-ike-plaintext':['重组后的IKE明文','这是多个解密片段重组后的坐标；不能把这个偏移直接用于任一原始帧。']
  });
  const natural=n=>Number.isSafeInteger(n)&&n>=0;
  function locate(field,message={}){
    const raw=field.location||{},notes=[];let coordinate=raw.coordinate;
    if(Number.isSafeInteger(message.recordCount)&&message.recordCount>1){
      const locationText=`本项汇总${message.recordCount}条TLS记录，不提供单一字段字节坐标；请在原始抓包中逐条定位。`;
      if(natural(message.frameIndex))notes.push(`关联帧${message.frameIndex}仅代表首条记录完成处，不表示全部汇总数据位于该帧。`);
      return{locationText,locationShort:locationText,locationKnown:false,coordinate:null,offset:null,length:null,endExclusive:null,notes};
    }
    // normalize() measures record fragments with the same local byte reader.
    // A non-handshake record is not a Handshake body even though it reused it.
    if(coordinate==='handshake-body'&&message.type==null&&Number.isInteger(message.recordType))coordinate='tls-record-fragment';
    const info=coordinateInfo[coordinate],offset=raw.offset,length=raw.length??field.bytes;
    const end=natural(offset)&&natural(length)&&Number.isSafeInteger(offset+length)?offset+length:null;
    const bodyLength=message.bodyBytes instanceof Uint8Array?message.bodyBytes.length:typeof message.bodyHex==='string'&&message.bodyHex.length%2===0?message.bodyHex.length/2:null;
    const parent=message.location,streamEnd=parent&&parent.coordinate===coordinate&&natural(parent.offset)&&natural(parent.length)&&Number.isSafeInteger(parent.offset+parent.length)?parent.offset+parent.length:null;
    const insideBody=!['handshake-body','tls-record-fragment'].includes(coordinate)||bodyLength===null||end!==null&&end<=bodyLength;
    const insideMessage=coordinate!=='directional-ssh-stream'||streamEnd===null||end!==null&&offset>=parent.offset&&end<=streamEnd;
    const consistent=(raw.end==null||raw.end===end)&&(field.bytes==null||natural(field.bytes))&&(!natural(field.bytes)||!natural(raw.length)||field.bytes===raw.length)&&insideBody&&insideMessage;
    const known=!!info&&end!==null&&consistent;
    const frame=natural(raw.frameIndex)?raw.frameIndex:natural(message.frameIndex)?message.frameIndex:null;
    let frameText='';
    if(frame!==null){
      if(coordinate==='udp-payload')frameText=`关联捕获帧${frame}；`;
      else if(coordinate==='handshake-body'||coordinate==='tls-record-fragment')frameText=`所属TLS记录完成于帧${frame}（不代表字段完整位于该帧）；`;
      else if(coordinate==='directional-ssh-stream')frameText=`SSH消息完成于帧${frame}（字段可能跨帧）；`;
      else if(coordinate==='decrypted-ike-payload')frameText=`密文报文的关联捕获帧${frame}；`;
    }
    let locationText=known?`${frameText}${info[0]}${length?`第${offset+1}–${end}字节`:`的空区间`}（0基偏移${offset}，长${length}字节，区间[${offset}, ${end})）。`:`${frameText}当前材料未提供可确认的字段字节坐标；请回到原始报文详情定位。`;
    const locationShort=known?`${info[0]}${length?`第${offset+1}–${end}字节`:'的空区间'}（0基偏移${offset}，长${length}字节）。`:'当前材料未提供可确认的字段字节坐标。';
    if(frameText)notes.push(frameText.replace(/；$/,'。'));
    if(known)notes.push(`本坐标中的字节区间为[${offset}, ${end})，右端不包含在内。`);
    if(info)notes.push(info[1]);
    if(!consistent)notes.push('字段长度、结束位置或所属消息边界不一致，未把矛盾坐标显示为精确位置。');
    if(natural(message.location?.recordEndOffset))notes.push(`已知本方向TLS流的所属记录结束偏移为${message.location.recordEndOffset}；它不是此字段的起始偏移。`);
    if(coordinate==='reassembled-ike-plaintext'&&Array.isArray(raw.fragments)){
      const fragments=raw.fragments.filter(f=>natural(f.fragmentNumber)&&f.fragmentNumber>0&&Array.isArray(f.frameIndices)&&f.frameIndices.every(natural)).slice(0,64);
      if(fragments.length)notes.push('已关联分片：'+fragments.map(f=>`${f.fragmentNumber}（帧${f.frameIndices.join('、')}）`).join('；')+'；各片明文位置与原帧偏移不同。');
    }
    return{locationText,locationShort,locationKnown:known,coordinate:info?coordinate:null,offset:known?offset:null,length:known?length:null,endExclusive:known?end:null,notes};
  }
  function describe(field={},context={}){
    const originalName=String(field.name||'未命名字段'),message=context.message||{},family=protocolFor(context),notes=[];
    const ikeName=Object.keys(ike).find(name=>name.toUpperCase()===originalName.trim().toUpperCase());
    let definition=null,evidenceKind='observed';
    if(/^ike_(proposal|transform|key_length)/.test(originalName)){
      const defs={ike_proposal_number:['安全关联提议编号','标识本条SA候选，响应方用编号指出接受的提议。'],ike_proposal_protocol:['安全关联保护的协议','1为IKE、2为AH、3为ESP，决定这条提议保护哪种协议。'],ike_proposal_spi:['安全关联SPI','标识该协议中的安全关联；初始IKE SA提议可没有SPI，并不表示丢字段。'],ike_transform_type:['算法参数类别','1为加密、2为PRF、3为完整性、4为密钥交换组、5为扩展序号。'],ike_key_length:['所提议或选择的密钥长度','以bit表示当前变换规定的密钥大小；它不是密钥原值。']},def=defs[originalName];definition=entry(def?.[0]||(/^ike_transform_id/.test(originalName)?'当前类别的算法编号':'算法附加属性原值'),def?.[1]||'按所在变换类别解释这个编号或属性，单方提议不等于双方最终选择。','SA载荷内容 > Proposal > Transform及其属性');
    }else if(/^ssh_(?:host_key|client_(?:ec|dh)_public|server_(?:ec|dh)_public|exchange_signature)$/.test(originalName))definition=entry(originalName==='ssh_host_key'?'服务器主机公钥':originalName==='ssh_exchange_signature'?'SSH交换散列的签名值':originalName.startsWith('ssh_client')?'客户端密钥交换公有值':'服务端密钥交换公有值',originalName==='ssh_exchange_signature'?'服务端对本次SSH交换散列的签名材料，需结合实际算法、双方版本/KEXINIT/交换参数核验；字段存在不等于签名或主机信任通过。':originalName==='ssh_host_key'?'本次服务器主机认证使用的公开密钥材料，区别于客户端用户登录公钥。':'按当前已协商的交换方法提供公开计算材料，结合本方私有值计算共享秘密；不是会话密钥。','SSH初次密钥交换消息 > 当前方法规定的长度前缀字段');
    else if(/完整核验原文|完整认证原文/.test(originalName)){definition=entry('本次核验使用的完整原文','核验路径按协议拼接或提取的认证原文；它可能来自多个报文，不是某一帧中的连续字段。','核验材料 > 认证原文');evidenceKind='verification-material';}
    else if(/认证摘要/.test(originalName)){definition=entry('本次认证摘要','核验路径保存的摘要，用于签名或认证比较；它不必作为独立字段直接出现在抓包中。','核验材料 > 摘要');evidenceKind='verification-material';}
    else if(/实际认证值/.test(originalName)){definition=entry('本次核验保留的认证值','用于认证核验的具体值；需结合该条核验的算法、原文及结果读取。','核验材料 > 认证值');evidenceKind='verification-material';}
    else if(/RSA公钥模数 n|RSA公钥指数 e|RSA签名值/.test(originalName)){definition=entry(/模数/.test(originalName)?'RSA公钥模数n':/指数/.test(originalName)?'RSA公钥指数e':'RSA签名值','从本次实际核验材料保留的数值；不能仅凭它推断原始报文位置或完整证书信任。','核验材料 > RSA参数');evidenceKind='verification-material';}
    else if(family==='ike1'||family==='ike2')definition=ike[ikeName]||({ike_dh_group:entry('IKE密钥交换组','规定DH或椭圆曲线交换的计算组；需与所选SA变换一致，组编号不是会话密钥。','KE载荷内容 > 首2字节DH Group'),ike_ke_reserved:entry('密钥交换保留字段','KE头中的2字节保留值，发送时应为0。','KE载荷内容 > 组编号之后的Reserved'),ike_public_value:entry('IKE密钥交换公有值','本方发送的公开DH或椭圆曲线值，与另一方公开值及本方私有值共同用于共享秘密计算。','KE载荷内容 > 4字节KE头之后'),ike_identity_type:entry('身份标识类型','决定后面的身份数据按IP地址、域名、邮件地址、DER名称或其他类型解释；身份声明仍需认证。','ID / IDi / IDr载荷内容 > 首字节ID Type'),ike_id_reserved:entry('身份载荷保留字段','IKEv2身份载荷中类型之后的3字节保留值。','IDi / IDr载荷内容 > ID Type之后的Reserved'),ike_id_protocol_port:entry('身份协议与端口','IKEv1身份载荷中用于描述身份相关协议和端口的字段；不能当作身份文本。','IKEv1 ID载荷内容 > 类型之后的协议与端口'),ike_identity_data:entry('具体身份数据','按身份类型编码的本次身份声明，需结合AUTH或HASH/SIG验证；不直接等于外层IP。','ID / IDi / IDr载荷内容 > 4字节头之后'),ike_auth_method:entry('IKE身份认证方法','决定认证值采用数字签名、共享密钥MIC或其他规定方法，不能统一按RSA解释。','IKEv2 AUTH载荷内容 > 首字节Auth Method'),ike_auth_reserved:entry('身份认证保留字段','认证方法之后的3字节保留值，发送时应为0。','IKEv2 AUTH载荷内容 > Auth Method之后的Reserved'),ike_auth_data:entry('本次身份认证值','按当前认证方法计算的认证数据，绑定身份与此前交换；有值不等于校验通过。','IKEv2 AUTH载荷内容 > 4字节头之后'),ike_certificate_encoding:entry('IKE证书编码方式','指定后续材料是X.509 DER、证书引用或其他格式，决定读取方法。','CERT载荷内容 > 首字节Cert Encoding'),ike_certificate_data:entry('IKE证书或证书引用内容','按编码类型提供认证材料；提取内容不等于证书可信。','CERT载荷内容 > 编码字节之后')})[originalName]||null;
    else if(family==='ssh'){
      definition=ssh[originalName]||null;
      if(!definition&&/^(客户端至服务端|服务端至客户端)(加密算法|MAC|压缩|语言)$/.test(originalName)){
        const direction=originalName.startsWith('客户端')?'客户端发送到服务端':'服务端发送到客户端';
        definition=entry(originalName.replace('MAC','消息认证码')+(originalName.endsWith('加密算法')?'候选':'算法或设置候选'),`描述${direction}方向的${originalName.endsWith('MAC')?'完整性算法':originalName.endsWith('压缩')?'压缩方法':originalName.endsWith('语言')?'语言标签偏好':'加密算法'}；两个方向分别协商，单方列表不代表最终采用。`,'SSH_MSG_KEXINIT > 对应方向的name-list');
      }
    }else if(family!=='unknown'){
      const sourceNames={'tls.handshake.version':'legacy_version / 版本','tls.handshake.random':'random','tls.handshake.session_id':'session_id','tls.handshake.ciphersuite':message.type===1?'cipher_suites（提议列表）':'cipher_suite（服务端选择）','tls.handshake.sig_hash_alg':'signature_scheme','tls.handshake.signature':'signature','tls.handshake.verify_data':'verify_data','tls.handshake.extensions.supported_version':'extension_data [43]','tls.handshake.extensions_server_name':'extension_data [0]','tls.handshake.extensions_key_share_group':'named_curve','tls.handshake.extensions_key_share_key_exchange':'server_public_value'};
      definition=tlsField(sourceNames[originalName]||originalName,family,message);
      if(originalName==='tls.handshake.type')definition=entry('本条握手消息编号','由解码器观察到的握手消息类型；编号20为Finished，但没有验证其认证值。','tshark解码结果 > tls.handshake.type');
      if(originalName==='tls.handshake.certificate')definition=entry('本帧解码的证书原值','解码器保留的证书字段；与消息、发送方的对应关系需按来源核对，提取不等于信任。','tshark解码结果 > Certificate字段');
      if(originalName==='tls.handshake.certificate_length')definition=entry('本帧解码的证书长度','解码器给出的证书条目长度；不能凭同帧出现就与某张证书盲目配对。','tshark解码结果 > certificate_length');
    }
    if(!definition){definition=entry(message.encrypted?'受保护的原始数据':'尚未细分的原始数据',message.encrypted?'这里保留受保护字节。未取得解密结果时不能把其中内容解释为身份、证书或密钥。':'当前解析器保留此字段的原始内容；具体语义取决于消息类型或扩展定义，不能仅凭长度推定。',`${message.name||'当前消息'} > ${originalName}`);}
    const position=locate(field,message);
    if(Array.isArray(field.sources)&&field.sources.length){const labels=field.sources.slice(0,4).map(s=>s.format==='json'&&natural(s.valueStart)&&natural(s.valueEnd)?`JSON来源文本[${s.valueStart}, ${s.valueEnd})（UTF-16字符坐标）`:s.format==='tsv'?`TSV来源第${s.recordIndex??'?'}行、第${natural(s.columnIndex)?s.columnIndex+1:'?'}列`:`解码来源${s.format||'未标明格式'}`);position.locationShort=position.locationText=labels.join('；')+'；没有提供原抓包字段字节坐标。';position.locationKnown=false;position.notes.push('来源文本的位置不是线上协议字段或抓包文件字节偏移。');}
    if(field.messageAssociation==='frame-only')position.notes.push('此字段与该捕获帧关联；同帧含多条消息时，尚未确定它属于哪条内部握手消息。');
    if(evidenceKind==='verification-material'&&!field.location)position.locationShort=position.locationText='本次核验材料未提供原始字段坐标；组合原文或计算结果不一定对应抓包中的连续字节。';
    const reference=(family==='ike1'&&['HASH','SIG'].includes(ikeName))?'https://www.rfc-editor.org/rfc/rfc2409#section-5':family==='ike2'&&ikeName==='SKF'?'https://www.rfc-editor.org/rfc/rfc7383#section-2.5':family.startsWith('tls')&&message.type===25?'https://www.rfc-editor.org/rfc/rfc8879#section-4':family==='tls12'&&message.type===4?'https://www.rfc-editor.org/rfc/rfc5077#section-3.3':refs[family]||null;
    return Object.freeze({...definition,originalName,evidenceKind,...position,notes:Object.freeze([...notes,...position.notes]),reference});
  }
  function value(field={},context={}){
    const h=String(field.hex||''),text=field.value!=null?String(field.value):null,raw=text!=null?(text.length>96?text.slice(0,96)+'…（完整值按下方按钮查看）':text):h.length>96?'Hex '+h.slice(0,96)+'…（'+(field.bytes??h.length/2)+'字节，完整值按下方按钮查看）':h?'Hex '+h:'（空值，0字节）';
    const name=field.name||'',message=context.message||{},family=protocolFor(context),P=scope.WorkspaceProtocolEvidence,n=/^[0-9a-f]{2,12}$/i.test(h)?parseInt(h,16):text!=null&&/^(?:0x[0-9a-f]+|\d+)$/i.test(text)?Number(text):null;
    let meaning='';
    if(name==='ike_key_length'&&n!=null)meaning=n+' bit';
    else if(/^ike_transform_id \[(\d+)\]$/.test(name)&&n!=null){const type=Number(/^ike_transform_id \[(\d+)\]$/.exec(name)[1]);meaning=P?.transformNames?.[type]?.[n]||'类别'+type+'中的算法编号 '+n;}
    else if(name==='ike_transform_type')meaning=({1:'加密算法',2:'伪随机函数PRF',3:'完整性算法',4:'密钥交换组',5:'扩展序号ESN'})[n]||'变换类别编号 '+n;
    else if(name==='ike_proposal_protocol')meaning=({1:'IKE',2:'AH',3:'ESP'})[n]||'协议编号 '+n;
    else if(/长度|数量|certificate_length/.test(name)&&n!=null)meaning=n+' '+(/数量/.test(name)?'项':'字节');
    else if(name==='legacy_version / 版本'||name==='tls.handshake.version')meaning=n===0x0303?(family==='tls13'?'TLS1.3使用的兼容值；实际版本看supported_versions':'TLS1.2版本编号'):n===0x0101?'TLCP1.1版本编号':n!=null?'版本编号0x'+n.toString(16):'';
    else if(/cipher_suite/.test(name)&&!(/长度/.test(name))){const codes=text!=null&&n!=null?[n]:h.length%4===0?Array.from({length:Math.min(h.length/4,32)},(_,i)=>parseInt(h.slice(i*4,i*4+4),16)):[];meaning=codes.map(c=>typeof tlsCipherSuiteInfo==='function'?tlsCipherSuiteInfo(c).displayName:'套件编号0x'+c.toString(16).padStart(4,'0')).join('；');if(meaning)meaning=(message.type===1?'本方提议：':'本帧套件字段：')+meaning;}
    else if(name==='signature_scheme'||name==='tls.handshake.sig_hash_alg')meaning=n==null?'':P?.signatureSchemes?.[n]||'未识别的签名方案编号 '+n;
    else if(name==='named_curve'||name==='key_share_group'||name==='tls.handshake.extensions_key_share_group')meaning=n==null?'':({23:'secp256r1 / P-256',24:'secp384r1 / P-384',25:'secp521r1 / P-521',29:'X25519',30:'X448',41:'curveSM2'})[n]||'未识别的组编号 '+n;
    else if(name==='ike_dh_group')meaning=n==null?'':P?.transformNames?.[4]?.[n]||'未识别的IKE组编号 '+n;
    else if(name==='ike_identity_type')meaning=({1:'IPv4地址',2:'完整域名（FQDN）',3:'RFC822邮件地址',5:'IPv6地址',9:'DER编码认证机构名称',10:'DER编码一般名称',11:'Key ID'})[n]||'身份类型编号 '+n;
    else if(name==='ike_auth_method')meaning=({1:'RSA数字签名',2:'共享密钥MIC',3:'DSS签名',9:'ECDSA / SHA-256',10:'ECDSA / SHA-384',11:'ECDSA / SHA-512',14:'数字签名（算法标识随认证数据携带）'})[n]||'认证方法编号 '+n;
    else if(name==='curve_type')meaning=n===3?'使用命名曲线编号':'曲线参数形式编号 '+n;
    else if(/^compression_methods?$/.test(name)&&/^00+$/.test(h))meaning='不压缩';
    else if(name==='extension_data [43]'&&/^(?:02)?03(?:03|04)$/.test(h))meaning=h.endsWith('0304')?'TLS1.3（按消息角色区分提议或选择）':'TLS1.2（按消息角色区分提议或选择）';
    else if(/^ASCII/.test(field.encoding||'')&&/^(?:[0-7][0-9a-f])*$/i.test(h))meaning=JSON.stringify(new TextDecoder().decode(Uint8Array.from(h.slice(0,192).match(/../g)||[],v=>parseInt(v,16))))+(h.length>192?'…（后续内容见完整原值）':'');
    return Object.freeze({raw,meaning});
  }
  scope.WorkspaceSessionParameterGuide=Object.freeze({version:2,describe,locate,value,references:refs});
})(globalThis);
