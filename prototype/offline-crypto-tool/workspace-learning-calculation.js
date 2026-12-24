/* Pure, action-specific calculation explanations. Never executes cryptography,
 * reads a file, invents an intermediate value or mutates an execution record. */
(() => {
  'use strict';
  const supported = new Set(['hash-algo','block-cipher','gcm','ccm','mac','stream-cipher','rsa','sm2','ecdsa','sm9','sm2-collaborative','kdf','password-kdf','prf','tls-key','attach-detach','mlkem','pqc-container','point-op','point-compress','cert-issue','cert-revoke','crl','timestamp','esign','logic','big-number','mod','byte-reverse','encoding']);
  const symbols = '符号：M/P=消息/明文，C=密文，K=密钥，H=所选摘要；||=按顺序拼接字节，⊕=逐位异或，mod=取余；E_K/D_K=用K进行一个分组的加密/解密；[k]P=曲线点P的标量乘法，≟=比较是否相等。';
  const references = Object.freeze({
    hash:'FIPS 180-4 / FIPS 202；HMAC：RFC 2104', block:'NIST SP 800-38A / SP 800-38E',
    gcm:'NIST SP 800-38D', ccm:'NIST SP 800-38C / RFC 3610', mac:'NIST SP 800-38B；当前页面所选MAC配置',
    rsa:'RFC 8017', sm2:'GB/T 32918.2、32918.3、32918.4', ecdsa:'FIPS 186-5 / RFC 6090',
    sm9:'GB/T 38635.2-2020', kdf:'RFC 5869 / RFC 8018 / RFC 7292；当前所选派生构造',
    prf:'RFC 5246 / RFC 7296', tls:'RFC 5246 / RFC 5705 / RFC 8446', cms:'RFC 5652；页面所选国密容器规范',
    mlkem:'FIPS 203', stream:'RFC 8439；所选序列算法及配套原生引擎', point:'RFC 6090'
  });
  // Parsing and diagnostic pages use their real data transformations. A parser
  // rule must not be presented as a signature equation or a trust decision.
  const supplementary = {
    'cert-format':[
      ['确定证书或容器边界','PEM → Base64解码 → DER/BER；TLV总长 = Tag长 + Length长 + Value长','先识别完整对象，再读取证书字段；P7B/PFX等容器可能含多份对象，不能只看第一个证书。'],
      ['逐字段解释证书','Certificate = TBSCertificate || signatureAlgorithm || signatureValue','主题、颁发者、公钥算法、扩展和有效期是声明；读取到这些字段不等于签名或信任通过。'],
      ['按当前动作转换或核验','格式转换保留原DER；密码学验证覆盖原始TBSCertificate编码','公钥、证书配对检查与证书链信任分开；未执行的检查明确保留为未验证。']
    ],
    'key-conversion':[
      ['识别密钥的层次','外层编码 → 容器 → 算法参数 → 密钥分量','PEM/Base64是外层编码；PKCS#8、SEC1、PKCS#1、JWK等组织不同字段；加密保护是另一层。'],
      ['按容器参数解开或加上保护','Key = KDF(口令,Salt,成本)；明文密钥 = Dec(Key,参数,密文)','只在所选容器确实带保护时使用口令；须保持PBES、摘要、迭代、IV及完整性规则，不能猜参数。'],
      ['重编码同一密钥材料','目标格式 = Encode_目标(原算法参数与密钥分量)','转换不应生成另一把密钥；若实际推导公钥比对，结果单独记录，不能由编码成功推断配对正确。']
    ],
    asn1:[
      ['读取Tag和Length','短Length直接给字节数；长Length先读长度字节数，再按大端读Value长度','Tag低5位为31时继续按Base-128读取标签号；不定长BER必须找到对应EOC，不能套用DER定长规则。'],
      ['计算节点边界','ValueStart = 节点起点 + 头长；ValueEnd = ValueStart + ValueLength','偏移从0开始，结束偏移按解析器区间约定显示；父节点中的子TLV必须在父Value范围内。'],
      ['解释类型与语义','INTEGER按二进制补码；BIT STRING先读未使用位数；OID分量按Base-128','类型解析只解释结构。识别出证书、CMS或时间戳后，还需相应的摘要、签名和信任检查。']
    ],
    'asn1-builder':[
      ['编码叶节点Value','INTEGER用最短有符号编码；BIT STRING = unusedBits || 内容字节','正整数最高位为1时需要前导00；BIT STRING的未使用位数不是内容本身。'],
      ['构造长度并向上合成','TLV = Tag || 最短Length(|Value|) || Value；父Value = 子TLV₁ || 子TLV₂ || …','父节点长度包括全部子节点的Tag和Length。显式标签包装内层TLV，隐式标签替换内层Tag。'],
      ['检查生成物边界','根节点总长度 ≟ 输出字节数；各子节点边界 ⊆ 父Value','编码完成后可重新解析验证结构；结构闭合不证明其中的签名、证书或密钥有效。']
    ],
    'protocol-all':[
      ['识别格式并保留来源','源文件 → 完整帧/记录 → 协议候选','记录来源文件、帧号与偏移；格式线索只用于选择解析器，不能仅凭端口判断加密算法。'],
      ['按层提取会话和密码材料','链路/网络 → 传输重组 → 协议消息 → 算法/证书/随机数/认证值','各字段必须绑定同一连接、方向和阶段；缺包、截断、未解密的字段不能补造。'],
      ['核对解析与验证范围','已解析记录 + 实际执行子检查 → 当前证据结论','实际协商值优先于客户端能力列表；结构可读、摘要一致、签名通过与业务成功分别报告。']
    ],
    tls:[
      ['重组TLS记录与握手消息','记录长度 → 记录边界；握手长度 → 跨记录重组完整Handshake','一个握手消息可跨多个记录；序列中缺字节时不能对拼接片段宣称完整转录。'],
      ['绑定握手摘要和认证值','TranscriptHash = H(按协议规定顺序的Handshake字节)','只包含当前阶段规定的消息，不含TLS记录头；TLS 1.3的特殊握手流程遵循转录规则。'],
      ['解释当前可验证范围','证书签名 / CertificateVerify / Finished / 记录Tag分别核验','握手宣告的算法不等于所有记录已解密；缺少相应密钥或转录时不推断成功。']
    ],
    'tls13-capture':[
      ['匹配连接与密钥日志','ClientRandom + Secret标签 → 对应连接及方向的Traffic Secret','不能将不同连接的Secret混用；早期数据、握手及应用流量的Secret分阶段。'],
      ['派生记录Key和Nonce','Key/IV = HKDF-Expand-Label(Secret,"key"/"iv",空)；Nonce = IV ⊕ 左补零的记录序号','每个方向独立计数；TLS 1.3 KeyUpdate后使用新Secret和对应序号，不能沿用旧Key。'],
      ['认证解密并移除内层填充','AEAD_Open(Key,Nonce,记录头AAD,密文,Tag) → 内容 || 内层类型 || 零填充','Tag通过后从尾部定位内容类型；解密失败时不把候选明文作为真实协议数据。']
    ],
    ipsec:[
      ['按IKE/ESP结构确定边界','报文头长度 + 载荷链 → 交换类型、方向、算法及密文范围','发起方提议与响应方选定套件分开；SPI、消息号与连接来源共同确定当前交换。'],
      ['按选定算法认证与解密','GCM：Nonce = Salt || 显式IV；CBC：先核对ICV，再解密并处理协议填充','SK_ei/SK_er和SK_ai/SK_ar按方向使用。协议Pad Length不等于PKCS#7，未知算法不换算法尝试。'],
      ['检查身份认证与结论','AUTH = 所选认证方法(规定SignedOctets)','密码核验、身份声明和实际建立SA分别判断；缺少原始报文、Nonce、ID或Key时保留缺证。']
    ],
    ssh:[
      ['重组SSH二进制包','packet_length → padding_length → payload → random padding → MAC/Tag','SSH版本标识与二进制包是不同层；加密后需相应密钥才能解释包长度/内容。'],
      ['读取双方协商与交换材料','H = HASH(版本串 || KEXINIT || 主机公钥 || 交换公有值 || 共享秘密)','具体字段顺序由实际KEX方法定义；双方算法列表和最终选择分别显示。'],
      ['区分主机签名和信任','Verify(主机公钥,交换摘要H,签名)；主机信任另行判断','数学签名通过不代表该主机公钥已被用户信任，也不表示用户登录认证成功。']
    ],
    har:[
      ['还原HTTP请求响应字节','entries → request/response；body按encoding还原','HAR字段可能只有文本、Base64或长度记录；缺失正文不能从Content-Length补造字节。'],
      ['关联会话与业务材料','时间 + URL/方法 + 请求响应关联 → 同一次业务交换','编码转换、压缩、重定向和Cookie更新要保留来源；只把实际提取到的字段纳入关联。'],
      ['分别检查签名、摘要和业务响应','密码材料核验结果 + HTTP/业务状态 → 分层结论','HTTP 200不等于签名被接受；HAR也不能单独证明未记录的TLS密码过程。']
    ],
    tcp:[
      ['按方向与序号重组数据','连接四元组 + TCP序号 → 连续字节区间','重传、乱序和缺口分别处理，不能把文件顺序直接当应用字节顺序。'],
      ['解析应用帧边界','帧头 + 声明长度 + 载荷 → 完整请求/响应','只解释有充分字节支持的协议字段；截断保留原偏移，不补零凑帧。'],
      ['解释密码字段和响应状态','实际请求的算法/参数/材料 ↔ 对应响应返回值','设备响应成功码、密码计算结果与签名信任是不同证据，分别列出。']
    ],
    ukey:[
      ['确定APDU或设备消息边界','命令头 + 长度字段 + 数据 + 返回状态 → 完整交互','方向、命令码、设备句柄和会话上下文决定字段含义；相同长度不是同一密钥。'],
      ['关联密码调用输入输出','设备操作标识 + 句柄 + 原文/摘要 → 返回签名/密文/状态','只绑定同一次调用实际出现的材料；摘要输入和原文输入不能混为一类。'],
      ['核对返回值与独立验签','状态成功 + 返回字节 + 实际密码验证 → 可支持的结论','设备成功返回不自动等于独立验签通过，更不证明证书链及应用登录成功。']
    ],
    'login-correlation':[
      ['按来源固定每份证据','文件/请求/响应/设备调用 → 时间、方向、字段及原始字节','保留完整来源链，不能以相同显示文本代替相同原始字节。'],
      ['对齐一次登录中的材料','挑战值 → 待签原文/摘要 → 签名 → 提交请求 → 服务端响应','逐项核对字节、编码、会话标识和时间；跨会话相似值不能自动连成一条链。'],
      ['按实际证据分层判定','材料一致性 ∧ 密码验证 ∧ 明确业务响应，各自记录','任何一层缺失都保留为未知；不能由客户端签名产生就推断服务端接受登录。']
    ],
    random:[
      ['确定实际统计样本','字节 → 按规定顺序的比特流；样本位数 = 字节数×8','是否完整文件、是否截取以及每段长度都影响统计结果；不能把预览字节当完整样本。'],
      ['计算所选统计量','单比特比例p = 1的数量/N；样本字节熵H = −Σpᵢlog₂pᵢ','频数、游程、块频数等各有统计量和适用样本条件；熵估计与随机性检验不是同一指标。'],
      ['按检验条件解释P值','统计量 → 对应分布的P值 → 与预设阈值比较','统计检验未拒绝假设不证明密码学随机，也不能替代生成器设计、熵源及安全评估。']
    ],
    'capability-batch':[
      ['解释每条测试向量','算法 + 参数 + 原始输入 + 期望输出 → 单项任务','测试向量来源和编码必须明确；演示数据不代表正式业务材料。'],
      ['执行同一生产计算入口','实际结果 = 已选算法(向量输入,参数)','不以固定答案或内部往返代替实际计算；每条记录实际执行、失败或未执行状态。'],
      ['逐字节比较独立期望值','Matchᵢ = 实际结果ᵢ ≟ 期望结果ᵢ','只有来自独立标准/工具的期望值才能支持相应互操作结论；通过数量不等于认证。']
    ],
    'code-analysis':[
      ['定位源代码中的材料和调用','输入代码 → 语法/文本位置 → 算法、参数、编码及来源','按真实语句记录证据；标识符名字不能单独证明变量运行时含义。'],
      ['连接数据变换与密码调用','输入表示 → 解码/拼接/摘要 → 加密或签名API → 输出编码','只保留有证据支持的数据流；动态配置、外部函数和未提供文件保留未知。'],
      ['给出可复现的候选参数','代码证据 + 常量/调用参数 → 候选计算配置','候选配置需用真实输入输出验证；静态分析不能声称实际执行过这些代码。']
    ],
    'cipher-length':[
      ['先确定真实字节长度','Hex字节数 = 有效字符数/2；Base64按解码结果计字节','字符数不是密文长度；容器头、IV和Tag可能与真正密文一起存放。'],
      ['比较分组、封装与重复特征','L mod blockSize；重复块数；字节分布/熵','分组对齐只能给模式线索；流模式、AEAD和有封装的数据都可能具有相似长度。'],
      ['输出候选及排除条件','长度线索 + 可见结构 → 候选解释列表','不能从长度唯一确定算法、Key或明文；仍需来源参数和独立试算。']
    ],
    'mode-detect':[
      ['按候选块宽切分样本','C = C₁ || C₂ || …；按8/16等候选块宽统计','每种对齐位置都要基于实际字节，封装前缀会改变分块边界。'],
      ['量化重复块线索','重复率 = 重复块出现次数/总块数（以结果中明确口径为准）','同Key下ECB对相同明文块输出相同密文块；重复少不能证明不是ECB。'],
      ['结合长度和结构解释候选','重复块 + 长度 + 外部参数 → 候选模式','候选模式不是已经完成密码验证；不同模式的短样本可能不可区分。']
    ],
    'hash-guess':[
      ['确定消息和目标摘要字节','目标长度/编码 → 可尝试算法集合','长度只筛选候选，例如32字节可对应多种摘要，不能据此确定SHA-256。'],
      ['按候选参数真实计算','Dᵢ = Hᵢ(实际消息，候选编码/盐/轮次)','每个候选都记录真实使用参数；不能只凭摘要外观或长度宣称匹配。'],
      ['逐字节核对目标','Dᵢ ≟ Target','完全相同才记为该候选匹配；未尝试的算法、编码或参数仍然未知。']
    ],
    'recipe-lab':[
      ['按顺序建立操作链','B₀=输入字节；Bᵢ=操作ᵢ(Bᵢ₋₁,参数ᵢ)','每步输入是上一步真实输出；编码/解码会改变表示或字节，顺序不可交换。'],
      ['执行每一步并保存类型','编码 → 字节/文本；摘要/解密 → 实际输出类型与长度','记录每步算法、参数和完整范围；不能把Hex文本自动当作原始摘要字节。'],
      ['定位失败步骤并保留已完成范围','第i步失败 → 停止后续依赖步骤；不填充伪输出','最终成功必须建立在全部必需步骤完成上；某一中间值看起来像明文不等于已验证正确。']
    ]
  };
  Object.keys(supplementary).forEach(id=>supported.add(id));
  function build(context, record = null) {
    if (!context || (!supported.has(context.pageId)&&!globalThis.WorkspaceLearningCatalog?.pages?.[context.pageId])) return null;
    const id=context.pageId, action=String(context.action||record?.action||''), o=context.options||{};
    const fresh=record?.state==='returned'&&(!record.action||record.action===action);
    const f=fresh?{...(context.fields||{}),...(record.inputFacts||{})}:context.fields||{};
    const out=fresh?record.outputFacts||{}:{};
    const steps=[], alg=String(o.algorithm||({'hash-algo':'SHA-256','block-cipher':'SM4',gcm:'SM4',ccm:'SM4',rsa:'RSA',sm2:'SM2',ecdsa:'ECDSA',mac:'SM4-CMAC',kdf:'HKDF-SHA256','password-kdf':'PBKDF2-HMAC-SHA256',prf:'TLS-PRF-SHA256','stream-cipher':'ZUC-128'})[id]||'');
    let reference='';
    const hasData=value=>value&&(typeof value.hex==='string'||typeof value.fullHex==='string'||typeof value.text==='string'||Number.isSafeInteger(value.bytes));
    function fact(value,label) {
      if(!hasData(value))return null;
      const r={label:label||value.label||'数据',origin:value.origin||(fresh?'operation-input':'draft-preview')};
      if(Number.isSafeInteger(value.bytes)&&value.bytes>=0)r.bytes=value.bytes;
      if(typeof value.fullHex==='string') {r.hex=value.fullHex;r.truncated=Number.isSafeInteger(value.bytes)&&value.fullHex.length!==value.bytes*2;}
      else if(typeof value.hex==='string') {r.hex=value.hex;r.truncated=!!value.truncated;}
      else if(typeof value.text==='string') {r.text=value.text;r.truncated=!!value.textTruncated;}
      if(value.note)r.note=value.note;
      return r;
    }
    const pick=(names,source=f)=>names.map(name=>fact(source[name],source[name]?.label||name)).filter(Boolean);
    const allInputs=()=>Object.entries(f).filter(([name,value])=>{
      if(!value||['output','unused'].includes(context.contract?.roles?.[name]||value.role))return false;
      if(id==='hash-algo'&&name==='key'&&action!=='hmac'&&o.hashMode!=='HMAC')return false;
      if(id==='hash-algo'&&name==='salt'&&(!o.saltMode||o.saltMode==='不使用'))return false;
      if(!context.contract&&['result','signature','sharedSecret'].includes(name)&&!action)return false;
      return !(value.text===''&&(!Number.isSafeInteger(value.bytes)||value.bytes===0)&&!value.source);
    }).map(([name,value])=>fact(value,value.label||name)).filter(Boolean);
    const allOutputs=()=>Object.entries(out).map(([name,value])=>fact(value,value.label||name)).filter(Boolean);
    const param=(label,value)=>({label,text:String(value),origin:'current-parameter'});
    function add(title,formula,principle,values=[],missing='') {
      steps.push({title,formula,principle,values:values.filter(Boolean),availability:missing||(fresh?'这些数值来自本次执行；未列出的内部值没有采集。':'尚无与当前参数对应的成功执行结果；这里显示当前输入与计算规则。')});
    }
    function internal(title,formula,principle,values=[],names='内部中间值') {
      add(title,formula,principle,values,`${names}需由实际计算入口采集；本步骤未取得这些值时不补算、不猜测。已采集值见下方本次执行步骤。`);
    }
    function result(title='输出本次结果',formula='结果字节 → 按所选格式显示',principle='Hex每字节显示为2个字符；换成Base64只是表示改变，不能改变原始结果字节。') {
      const values=allOutputs();
      if(!values.length&&fresh)for(const value of record.returnFacts||[]){const v=fact(value);if(v)values.push(v);}
      add(title,formula,principle,values,values.length?'本次执行返回的数据；长度与完整内容以这里的实际字节为准。':fresh?'本次入口没有返回可绑定的结果字节；不把旧输出框内容当作本次结果。':'尚未得到本次成功输出。');
    }
    function verification(kind='signature',label='签名值校验') {
      const v=fresh?record.verification?.[kind]:undefined;
      const value=typeof v==='boolean'?param(label,v?'通过':'不通过'):null;
      add('比较并解释结论','本次计算值 ≟ 待校验值','比较必须使用同一消息和同一参数。签名值有效、内容摘要一致、证书链有效和身份可信是不同结论。',value?[value]:[],value?'此处只报告本次实际比较；没有推断证书信任。':'未采集到本次明确的布尔核验结论；请结合上方实际结果，不能由“已返回”推断通过。');
    }
    function deriveOutput(){result('拼接、截取并输出','DK = (T₁ || T₂ || …)[0:L]','L是要求的字节数。最后一个块只取剩余字节，不能重复第一块凑长度。');}
    function phash(){
      internal('构造标签和种子','S = UTF8(Label) || Seed；A₀ = S','Label按原样编码，包含空格；Seed是字节。标签不要在Seed里重复加入。',pick(['label','seed']),'拼接后的S');
      internal('递推并生成扩展块','Aᵢ = HMAC(Secret,Aᵢ₋₁)；Tᵢ = HMAC(Secret,Aᵢ || S)','每次先更新A，再以A与完整S生成输出块。A链本身不是最终输出。',pick(['secret']),'各轮Aᵢ、Tᵢ');
    }
    add('确定本次输入和参数','框内表示 → 实际字节；算法参数单独参与计算',`字符串、Hex和Base64是输入表示；密码运算处理解码后的字节。${context.contract?'以下按当前动作列出使用的字段。':'以下是当前页面材料，执行后按实际动作更新；尚未确定动作时不把页面材料都当作必填输入。'}`,allInputs());

    if(id==='hash-algo') {
      reference=references.hash;const hmac=action==='hmac'||o.hashMode==='HMAC';
      const salt=o.saltMode==='前置'?'Salt || M':o.saltMode==='后置'?'M || Salt':'M';
      internal('准备首轮消息',`M₁ = ${salt}`,'盐只加入首轮。后续轮次处理前一轮的结果字节，不处理其Hex文本。',pick(['input',...(o.saltMode&&o.saltMode!=='不使用'?['salt']:[])]),'首轮实际拼接字节');
      if(hmac){
        internal('规范化HMAC密钥','K′ = |K| > B ? H(K) : K；K₀ = K′ || 零字节补至B字节','B是所选摘要的分组/速率宽度；超长密钥先摘要，短密钥补零。ipad每字节为36，opad每字节为5C（Hex）。',pick(['key']),'K′、K₀');
        internal('计算内层摘要','I = H((K₀ ⊕ ipad) || Mᵢ)','先把K₀逐字节异或36，再接本轮消息进行摘要。',[],'内层异或块、内层输入、I');
        internal('计算外层摘要','Rᵢ = H((K₀ ⊕ opad) || I)','外层使用5C异或块，拼接的是内层摘要的原始字节。',[],'外层异或块、外层输入、Rᵢ');
      } else internal('执行摘要','Rᵢ = H(Mᵢ)','所选摘要按自己的消息填充、分组/吸收与压缩/置换规则计算；不能将另一算法的轮函数当成本算法。',[],'填充消息、消息调度和每轮内部状态');
      internal('按迭代次数继续',`Mᵢ₊₁ = Rᵢ；共${String(o.iterations||'1')}轮`,'每轮都沿用同一算法；HMAC还沿用同一Key。上轮32字节摘要不是64字节Hex字符串。',[],'各轮完整摘要');result('输出最终摘要');
    } else if(id==='block-cipher') {
      reference=references.block;const mode=String(o.mode||'CBC'), decrypt=action==='decrypt',block=/^(?:SM4|AES)/.test(alg)?16:8;
      const padding=String(o.padding||'未选择');
      if(['ECB','CBC'].includes(mode))internal(decrypt?'分组与解密后去填充':'填充并按块分组',decrypt?'先恢复完整块，再按所选规则检查并去掉填充':/PKCS[57]/.test(padding)?`p = ${block} − (|M| mod ${block})；M′ = M || p重复p次`:'M′ = 按所选规则Pad(M)',`当前${alg}/${mode}，每块${block}字节，填充为${padding}。PKCS#7即使已对齐也要增加整块；保留原始解密字节时不去填充。`,[],decrypt?'原始解密块、已检查填充字节':'实际填充字节、各输入分组');
      const formulas={ECB:decrypt?'Pᵢ = D_K(Cᵢ)':'Cᵢ = E_K(Pᵢ)',CBC:decrypt?'Pᵢ = D_K(Cᵢ) ⊕ Cᵢ₋₁；C₀ = IV':'Cᵢ = E_K(Pᵢ ⊕ Cᵢ₋₁)；C₀ = IV',CTR:'Sᵢ = E_K(Counterᵢ)；输出ᵢ = 输入ᵢ ⊕ Sᵢ',OFB:'S₀ = IV；Sᵢ = E_K(Sᵢ₋₁)；输出ᵢ = 输入ᵢ ⊕ Sᵢ',CFB:decrypt?'Sᵢ = E_K(反馈寄存器ᵢ)；Pᵢ = Cᵢ ⊕ Sᵢ；反馈密文':'Sᵢ = E_K(反馈寄存器ᵢ)；Cᵢ = Pᵢ ⊕ Sᵢ；反馈密文',XTS:decrypt?'T₀ = E_K₂(IV)；Pᵢ = D_K₁(Cᵢ ⊕ Tᵢ) ⊕ Tᵢ；Tᵢ₊₁ = α·Tᵢ':'T₀ = E_K₂(IV)；Cᵢ = E_K₁(Pᵢ ⊕ Tᵢ) ⊕ Tᵢ；Tᵢ₊₁ = α·Tᵢ'};
      internal('逐块执行当前模式',formulas[mode]||'按所选模式执行',mode==='XTS'?'K₁和K₂是两半密钥。Tweak的乘α方向按所选配置；不足一整块的末尾按密文窃取规则处理。':mode==='CFB'?'反馈的是密文；本工具的反馈宽度按当前模式实现，不能把其他CFB位宽的向量直接代入。':mode==='CTR'?'计数器必须使用原始起点和该实现的递增约定；末块只取需要的密钥流字节。':'每块按所选模式依赖前块或独立处理；普通解密本身不证明消息未被改动。',pick(mode==='ECB'?['key']:['key','iv']),'每块异或输入、分组输出及反馈/计数状态');
      internal(`${alg}分组内部运算`,/^SM4/.test(alg)?'Xᵢ₊₄ = Xᵢ ⊕ T(Xᵢ₊₁ ⊕ Xᵢ₊₂ ⊕ Xᵢ₊₃ ⊕ rkᵢ)；32轮后反序输出':/^AES/.test(alg)?'状态 → AddRoundKey → 多轮SubBytes/ShiftRows/MixColumns/AddRoundKey':'Lᵢ₊₁ = Rᵢ；Rᵢ₊₁ = Lᵢ ⊕ F(Rᵢ,rkᵢ)',/^SM4/.test(alg)?'T包含S盒替换和线性变换；解密使用逆序轮密钥。':/^AES/.test(alg)?'AES的轮数由密钥长度决定，最后一轮不做MixColumns；解密执行相应逆变换。':'DES采用Feistel结构；3DES按照所选密钥组合执行EDE。',[],'密钥扩展、轮密钥及轮状态');result();
    } else if(id==='gcm') {
      reference=references.gcm;
      internal('生成认证子密钥和初始计数块','H = E_K(0¹²⁸)；96位IV时J₀ = IV || 00000001','H用于有限域乘法。其他IV长度按GCM的长度编码和GHASH构造J₀，不能截断成12字节。',pick(['key','iv']),'H、J₀');
      internal('生成密钥流并异或','Sᵢ = E_K(inc32ⁱ(J₀))；Cᵢ = Pᵢ ⊕ Sᵢ','数据首块从inc32(J₀)开始；只增加计数块末32位；末块按消息长度截取。解密用同一密钥流异或。',pick(action==='decrypt'?['ciphertext']:['message']),'各计数块、密钥流及异或结果');
      internal('累计认证值','X₀=0；Xᵢ=(Xᵢ₋₁ ⊕ Bᵢ)·H；S=GHASH_H(AAD || 补零 || C || 补零 || len(AAD)₆₄ || len(C)₆₄)','乘法在GF(2¹²⁸)中进行；末尾两长度以位为单位、各8字节大端。AAD只认证，不加密。',pick(['aad']),'GHASH输入块、每块累积值及S');
      internal('产生或校验Tag','Tag = 取前t字节(E_K(J₀) ⊕ S)','t是当前Tag字节数；解密要对比收到的Tag与本次计算值，通过后才能采用明文。',pick(['tag']), 'Tag掩码、未截断Tag与比较值');result();if(action==='decrypt')verification('authentication','认证Tag校验');
    } else if(id==='ccm') {
      reference=references.ccm;
      internal('编码首块和认证数据','L = 15 − |Nonce|；B₀ = Flags || Nonce || len(M)_L','Flags编码是否有AAD、Tag长度和L。长度字段是L字节大端；AAD按CCM长度格式编码，内部补齐16字节。',pick(['nonce','aad']), 'B₀、AAD长度前缀、内部编码块');
      internal('计算CBC-MAC','X₀ = 0¹²⁸；Xᵢ = E_K(Xᵢ₋₁ ⊕ Bᵢ)；T = 取前t字节(X_last)','依次认证B₀、编码后的AAD和明文，末块在内部补零；这不是给用户消息加PKCS#7。',pick(['key']), '各CBC-MAC中间块、原始T');
      internal('计数器加密与Tag保护','Aᵢ = Flags_ctr || Nonce || i_L；Sᵢ = E_K(Aᵢ)；Cᵢ = Pᵢ ⊕ Sᵢ（i≥1）；Tag = T ⊕ S₀[0:t]','计数0保护Tag，计数1开始加密明文；解密先内部恢复并核验认证值，通过后发布明文。',pick(action==='decrypt'?['ciphertext','tag']:['plaintext']), 'Aᵢ、Sᵢ、T及实际比较值');result();if(action==='decrypt')verification('authentication','认证Tag校验');
    } else if(id==='mac') {
      reference=references.mac;
      if(/CMAC$/.test(alg)){
        internal('生成CMAC子密钥','L = E_K(0ᵇ)；K₁ = dbl(L)；K₂ = dbl(K₁)','dbl是在对应二元有限域左移，最高位为1时再异或规定常数；128位分组使用Rb=87（Hex）。',pick(['key']),'L、K₁、K₂');
        internal('处理最后一块','完整非空末块：M_last′ = M_last ⊕ K₁；否则M_last′ = pad10*(M_last) ⊕ K₂','不足一块或空消息时先添加80再补00；完整末块不再补一整块。',pick(['input']),'划分块、处理后的末块');
      } else internal('按MAC规则填充消息',`M′ = Pad_${String(o.padding||'当前选择')}(M)`,'不同填充规则的编码不可互换；CBC派生MAC只在当前算法允许时读取IV。',pick(['input','iv']),'实际填充字节');
      internal('逐块累积MAC','X₀ = 当前初始块；Xᵢ = E_K(Xᵢ₋₁ ⊕ Mᵢ)','CMAC和EMAC从零块开始；CBC-MAC/MacDES采用当前允许的IV；最终结果还需遵循所选算法的结束变换。',pick(['key','key2','key3']),'各输入块、异或结果与Xᵢ');
      if(alg==='EMAC')internal('用第二把Key结束','MAC_full = E_K₂(X_last)','本页EMAC使用独立AES密钥K₁和K₂，不把拼接后的密钥重新平分。',[],'第二次加密结果');
      else if(alg==='ANSI-retail-MAC')internal('零售MAC结束变换','MAC_full = E_K₃(D_K₂(X_last))；未填K₃时K₃=K₁','前面的CBC链使用DES K₁；结尾先解密再加密，次序不能颠倒。',[],'D_K₂中间块、最终完整MAC');
      internal('按选择长度截取','MAC = MAC_full[0:t]','本页从完整MAC的前端取t字节；待校验MAC保留在独立字段，避免把它当作计算结果。',pick(['expectedMac']), '完整MAC和截取结果');result('输出计算MAC');if(action==='verify')verification('macMatched','MAC比较');
    } else if(id==='stream-cipher') {
      reference=references.stream;const auth=String(o.zucAuthMode||'普通模式');
      if(/GXM|MUR/.test(auth)){
        internal(`按${auth}构造鉴别加密输入`,'工作密钥、杂凑密钥、Nonce、AAD、消息 → 所选ZUC鉴别加密构造','GXM和MUR的密钥域、长度编码和标签处理由配套原生引擎按该模式执行；不能套用普通ZUC异或公式代替完整模式。',pick(['key','hashKey','iv','aad','tag']),'工作状态、认证输入块、累计值');
        internal('生成或验证认证标签',action==='decrypt'?'计算Tag ≟ 输入Tag；通过后采用明文':'执行所选模式 → 密文和Tag','标签验证与输出长度分别判断。未收到引擎明确校验成功时不展示“认证通过”。',[],'内部Tag计算与明确比较结论');
      } else {
        if(alg==='RC4')internal('初始化置换并生成RC4字节','KSA：j=(j+S[i]+K[i mod |K|]) mod 256；交换S[i],S[j]；PRGA：Z=S[(S[i]+S[j]) mod 256]','S初始为0至255；生成阶段递增i、更新j并交换后取字节。RC4不使用IV。',pick(['key']),'KSA/PRGA置换状态、i和j、密钥流');
        else if(alg==='ChaCha20')internal('构造ChaCha状态并执行20轮','16个32位字：常数 || Key || Counter || Nonce；Z = LE32(工作状态 + 初始状态)','四分之一轮使用32位模加、异或和左循环移位16/12/8/7；10次双轮，每块输出64字节。计数与Nonce按当前入口约定。',pick(['key','iv']), '初始16字状态、双轮状态、64字节密钥流');
        else if(alg==='Salsa20')internal('构造Salsa状态并执行20轮','初始状态 = 按Salsa规定位置排列常数、Key、Nonce和Counter；Z = LE32(工作状态 + 初始状态)','Salsa四分之一轮使用模加、异或和左循环移位7/9/13/18；每块64字节，不能按ChaCha状态布局替换。',pick(['key','iv']), '初始状态、列轮/行轮、密钥流');
        else internal('初始化ZUC并产生密钥流','Key、IV → LFSR初始化 → 比特重组 → 非线性函数F → 密钥流字','由配套原生ZUC引擎执行；ZUC-128与ZUC-256初始化不同。当前ZUC-256接口使用23字节IV，不能用旧的25字节布局替代。',pick(['key','iv']),'LFSR单元、重组字、R₁/R₂及密钥流');
        if(action==='mac')internal('按ZUC MAC构造累积认证值','Tag = 所选ZUC完整性算法(Key,IV,消息位串)','MAC是认证输出，不是密文；不能使用普通异或加密结果代替。',pick(['input']),'消息位长、密钥流片段和累计Tag');
        else internal('将消息与密钥流异或','Cᵢ = Pᵢ ⊕ Zᵢ；Pᵢ = Cᵢ ⊕ Zᵢ','同一位置异或两次会恢复原字节。输出与输入等长；普通序列解密不包含认证结论。',pick(['input','result']),'本次使用的密钥流及逐段异或结果');
      }result();
    } else if(id==='rsa') {
      reference=references.rsa;
      if(['generate-keypair','compute-public'].includes(action)){
        internal('建立RSA密钥关系','n=pq；λ(n)=lcm(p−1,q−1)；ed ≡ 1 mod λ(n)；公钥=(n,e)','生成操作由实际密码引擎选择素数和私钥；从私钥提取公钥只取n和e，不重新生成随机数。',pick(['privateKey']),'素数p/q、n/e/d及生成测试过程');result('输出密钥编码');
      } else if(['sign','verify'].includes(action)) {
        const pss=/PSS/.test(String(o.signAlgorithm||''));
        internal('对消息摘要并编码',pss?'mHash=H(M)；H′=H(00×8 || mHash || Salt)；DB=PS || 01 || Salt；maskedDB=DB ⊕ MGF1(H′)；EM=maskedDB || H′ || BC':'mHash=H(M)；T=DER(DigestInfo)；EM=00 || 01 || FF…FF || 00 || T','编码还需满足模数对应的长度；PSS按emBits清除最高多余位。PSS的Salt来自实际签名过程，不能用第二次随机生成的数据说明第一次签名。',pick(['input']),'mHash、Salt、MGF1掩码和实际EM');
        internal(action==='verify'?'用公钥恢复并检查编码':'执行私钥模幂运算',action==='verify'?'m = s^e mod n；恢复EM并检查所选编码与消息摘要':'s = OS2IP(EM)^d mod n；Signature = I2OSP(s,k)','OS2IP把字节转为大端整数，I2OSP补足k字节。验签还要检查范围和编码，不能只比较整数长度。',pick(action==='verify'?['publicKey','signature']:['privateKey']),'模数、指数、整数代表与恢复编码');
        result('输出签名或核验返回');if(action==='verify')verification();
      } else {
        const oaep=/OAEP/.test(String(o.padding||''));
        internal(action==='decrypt'?'恢复RSA编码块':'编码待加密消息',oaep?'DB=H(Label)||PS||01||M；maskedDB=DB⊕MGF1(seed)；maskedSeed=seed⊕MGF1(maskedDB)；EM=00||maskedSeed||maskedDB':'EM = 00 || 02 || PS（非零随机字节） || 00 || M',oaep?'OAEP按当前摘要与Label处理，解密必须逆向掩码并核对Label摘要和分隔符。':'PKCS#1 v1.5的PS至少8字节；解密检查完整填充结构后才输出消息。',pick(['input','result']),'seed/PS、掩码和实际EM');
        internal(action==='decrypt'?'私钥运算并核对填充':'公钥模幂运算',action==='decrypt'?'m = c^d mod n；EM = I2OSP(m,k)；M = Decode(EM)':'m = OS2IP(EM)；c = m^e mod n；C = I2OSP(c,k)','k是当前导入密钥模数的字节长度。消息必须先经过所选编码，不能直接对字符串做RSA幂运算。',pick(action==='decrypt'?['privateKey']:['publicKey']),'n/e/d、整数m/c和填充检查');result();
      }
    } else if(id==='sm2'||id==='ecdsa') {
      const sm2=id==='sm2';reference=sm2?references.sm2:references.ecdsa;
      if(['generate-keypair','compute-public','parse-private'].includes(action)) {
        internal('建立曲线密钥关系','Q = [d]G','d是私钥标量，G是所选曲线基点，Q是公钥点；点乘不是把X和Y各自乘d。编码长度按当前曲线确定。',pick(['privateKey']),'私钥标量和点乘中间点');result('输出私钥/公钥材料');
      } else if(action==='derive-secret') {
        internal('交换临时公钥并绑定双方身份','R_A=[r_A]G；R_B=[r_B]G；w=⌈log₂(n)/2⌉−1；x̄=2ʷ+(x mod 2ʷ)；t_A=(d_A+x̄₁r_A) mod n；U=[h·t_A](P_B+[x̄₂]R_B)','x̄从临时点横坐标截取并设置高位，h是余因子；响应方按对应公式得到同一共享点。此页由本地引擎模拟双方完整协商。',pick(['privateKey','peerPrivateKey','userId','peerId']),'r_A/r_B、R_A/R_B、t_A/t_B与共享点');
        internal('派生会话密钥并做双方确认','K=KDF(x_U || y_U || Z_A || Z_B,L)；按SM2规定构造并比较双方确认摘要','身份顺序、临时点和确认前缀必须按角色一致；只有引擎confirmed=true才采用会话密钥。',[],'Z_A/Z_B、KDF分块和双方确认值');result('输出确认后的协商密钥');
      } else if(sm2&&['encrypt','decrypt'].includes(action)) {
        internal('取得临时点与共享点',action==='decrypt'?'(x₂,y₂)=[d]C₁':'C₁=[k]G；(x₂,y₂)=[k]Q','加密的k是本次随机标量，不能事后重新生成；解密要校验C₁属于规定曲线。',pick(action==='decrypt'?['privateKey','result']:['publicKey','input']),'k、C₁及共享点x₂/y₂');
        internal('派生掩码并异或','t = KDF(x₂||y₂,|M|)；C₂ = M ⊕ t','KDF按32位大端计数从1开始产生SM3块；掩码全零时按规范处理。解密采用M=C₂⊕t。',[],'KDF每块、掩码t和C₂');
        internal('计算并核对完整性摘要','C₃ = SM3(x₂ || M || y₂)','解密把本次算出的C₃与密文C₃比较，通过后才采用明文；C₁/C₂/C₃的排列与DER封装是单独的编码步骤。',[],'C₃计算输入、实际/收到的C₃');result();
      } else {
        if(sm2&&action==='verify'){
          internal('自动核对消息与e输入','消息：e=SM3(ZA(ID,Q)||M)；32字节输入另核对直接e','两种解释分别执行实际验签；32字节不能仅凭长度判为e。实际尝试、ID、e及比较结果从本次采集步骤读取，不重算。',pick(['input','publicKey','userId']),'实际匹配模式与e');
        } else if(sm2&&o.signMode!=='基于 e 值'){
          internal('绑定用户标识与公钥','ZA = SM3(ENTL || ID || a || b || Gx || Gy || Qx || Qy)','ENTL是ID位数的2字节大端值；曲线六个分量各用固定宽度编码。ZA绑定身份和公钥。',pick(['userId','publicKey']),'ENTL、ZA输入和ZA');
          internal('得到实际签名摘要e','e = SM3(ZA || M)','先拼接32字节ZA和原文，再计算SM3。直接e模式则跳过此步骤，不再次摘要。',pick(['input','za']),'完整e');
        } else internal('取得签名整数e',sm2?'e = OS2IP(输入的32字节e)':'digest=H(M)；e=取摘要最左侧min(摘要位数,n位数)位',sm2?'当前直接使用e，不拼ID、不再SM3。':'摘要按所选算法计算，转换成整数前按曲线阶的位数截取，不能取右侧字节。',pick(['input']),'实际摘要及整数e');
        if(action==='compute-e')result('输出ZA和e');
        else if(action==='verify') {
          internal('执行签名验证方程',sm2?'t=(r+s) mod n；(x,y)=[s]G+[t]Q；R=(e+x) mod n；R ≟ r':'w=s⁻¹ mod n；u₁=ew mod n；u₂=rw mod n；(x,y)=[u₁]G+[u₂]Q；x mod n ≟ r','先检查r和s在1至n−1之间及公钥合法。点为无穷远、SM2的t为0等情况必须失败。',pick(['publicKey','signature']),'r/s、t或w/u₁/u₂、验证点和比较值');verification();
        } else {
          internal('生成临时点并计算签名',sm2?'(x,y)=[k]G；r=(e+x) mod n；s=(1+d)⁻¹(k−rd) mod n':'(x,y)=[k]G；r=x mod n；s=k⁻¹(e+rd) mod n','k属于此次签名随机过程；需要满足算法要求的非零/范围条件，不满足时重新选k。',pick(['privateKey']),'本次k、临时点、r和s');result('编码并输出签名','Signature = 固定宽度r || s，或DER SEQUENCE(INTEGER r, INTEGER s)','两种格式表达同一对整数；DER整数可能增加前导00保护正号。');
        }
      }
    } else if(['kdf','password-kdf'].includes(id)) {
      reference=references.kdf;
      if(/^HKDF/.test(alg)) {
        internal('提取固定长度伪随机密钥','PRK = HMAC(Salt,IKM)','IKM是输入密钥材料；Salt为空时按摘要长度使用全零Salt。PRK长度等于摘要长度。',pick(['secret','salt']),'PRK与实际Salt');
        internal('逐块扩展','T₀=空；Tᵢ=HMAC(PRK,Tᵢ₋₁||Info||BYTE(i))；1≤i≤255','Info区分用途；块号是单个字节。每块依赖前块，最多255块。',pick(['info']),'各扩展输入、Tᵢ');deriveOutput();
      } else if(/PBKDF2/.test(alg)) {
        internal('生成每个输出块的第一轮','U₁ = HMAC(Password,Salt || INT32_BE(i))','i从1开始，固定4字节大端。口令来自Key或Secret字段的真实字节，不自行去掉空格。',pick([id==='kdf'?'secret':'key','salt']),'每块U₁');
        internal('迭代并异或累计','Uⱼ=HMAC(Password,Uⱼ₋₁)；Tᵢ=U₁⊕U₂⊕…⊕U_c','c是每块的迭代次数；不是只取最后一个U。输出多于一个摘要时对下一块重新从Salt与块号开始。',[],'各Uⱼ与Tᵢ累计值');deriveOutput();
      } else if(/^PBKDF1/.test(alg)) {
        internal('反复摘要口令和盐','T₁=H(Password||Salt)；Tᵢ=H(Tᵢ₋₁)；DK=T_c[0:L]','Salt固定8字节；输出不得超过所选摘要长度，不能靠重复拼接结果扩展。',pick(['key','salt']),'每轮Tᵢ');result('输出派生值');
      } else if(alg==='PKCS#12-PBE-SHA1') {
        internal('编码口令和用途块','字符串口令：P=UTF16BE(口令)||0000；字节输入：P=所给口令字节；D=用途ID重复64字节；I=扩展Salt||扩展P','字符串按PKCS#12编码；Hex/Base64表示已准备好的口令字节，不重复转码。用途1派生加密Key，2派生IV，3派生MAC Key；Salt和P循环扩展到64字节整数倍。',pick(['key','salt']),'实际口令编码、D、S、P和I');
        internal('生成派生块并更新I','Aᵢ=SHA1迭代c次(D||I)；B=Aᵢ循环到64字节；每段Iⱼ=(Iⱼ+B+1) mod 2⁵¹²','SHA-1每块输出20字节；更新I后再算下一块，最终按L截取。',[],'Aᵢ、B及各次I');result('输出所选用途派生值');
      } else {
        const formula=/ConcatKDF/.test(alg)?'Tᵢ=H(INT32_BE(i)||Secret||Info)':/X9\.63/.test(alg)?'Tᵢ=H(Secret||INT32_BE(i)||Info)':'Tᵢ=SM3(Secret||Info||INT32_BE(i))';
        internal('按所选构造编码并摘要',formula,'块号从1开始，用4字节大端。计数器在消息中的位置属于算法定义，不能互换。',pick(['secret','info']),'各块编码输入与Tᵢ');deriveOutput();
      }
    } else if(id==='prf') {
      reference=references.prf;
      if(/^IKEv2-PRF\+-/.test(alg)) {internal('按IKEv2 PRF+逐块扩展','T₀=空；Tᵢ=HMAC(Secret,Tᵢ₋₁||Seed||BYTE(i))','计数器从01开始，最多255块；本页不把Label加入IKEv2的Seed。',pick(['secret','seed']),'各Tᵢ');deriveOutput();}
      else if(/^IKEv2-PRF-/.test(alg)) {internal('执行固定长度IKEv2 PRF','结果 = HMAC(Secret,Seed)','普通PRF输出固定摘要长度，不读取Label与要求长度；需要扩展时选择PRF+。',pick(['secret','seed']),'HMAC内层和外层结果');result();}
      else if(/MD5-SHA1/.test(alg)) {internal('将Secret分成两半','S₁=Secret前⌈n/2⌉字节；S₂=Secret后⌈n/2⌉字节','奇数字节长度时两半共用中间一个字节。',pick(['secret']),'S₁/S₂');internal('分别扩展后异或','PRF=P_MD5(S₁,Label||Seed) ⊕ P_SHA1(S₂,Label||Seed)','两条P_hash链各自产生足够长度，再逐字节异或；不是依次计算MD5再SHA-1。',pick(['label','seed']),'两条扩展链及异或结果');result();}
      else {phash();deriveOutput();}
    } else if(id==='tls-key') {
      reference=references.tls;const is13=o.protocolVersion==='TLS 1.3',kind=String(o.deriveType||'生成主密钥');
      if(is13) {
        internal('编码HKDF标签','HkdfLabel = uint16(L) || uint8(|"tls13 "||Label|) || "tls13 "||Label || uint8(|Context|) || Context','长度是字节长度，整数为大端；标签带规定前缀，Context有自己的1字节长度。',pick(['secret','context']),'完整HkdfLabel');
        if(kind==='生成主密钥')internal('从Handshake Secret得到Master Secret','Derived=HKDF-Expand-Label(HandshakeSecret,"derived",H(空),HashLen)；Master=HMAC(Derived,零字节×HashLen)','输入必须是当前阶段Handshake Secret；输出固定为所选摘要长度。',[],'H(空)、Derived和Master');
        else if(kind==='生成Key Block')internal('从当前方向Traffic Secret派生Key和IV','Key=HKDF-Expand-Label(Secret,"key",空,keyLen)；IV=HKDF-Expand-Label(Secret,"iv",空,12)','输出按Key||IV拼接；AES-256和ChaCha20的Key为32字节，AES-128为16字节。此阶段不读取双方Random。',[],'HKDF各T块、Key和IV分段');
        else internal('派生TLS 1.3 Exporter','D=HKDF-Expand-Label(ExporterMasterSecret,Label,H(空),HashLen)；输出=HKDF-Expand-Label(D,"exporter",H(Context),L)','自定义Label区分用途；先摘要Context，再进行最后一次扩展。',pick(['exporterLabel','context']),'H(Context)、D和扩展块');
      } else {
        internal('按阶段准备PRF输入',kind==='生成主密钥'?'Master=PRF(PreMaster,"master secret",ClientRandom||ServerRandom)[0:48]':kind==='生成Key Block'?'KeyBlock=PRF(Master,"key expansion",ServerRandom||ClientRandom)[0:L]':'Exporter=PRF(Master,Label,ClientRandom||ServerRandom||可选uint16(|Context|)||Context)[0:L]','两份Random均为32字节；主密钥与Key Block的拼接方向相反。Exporter的“未提供Context”和“提供0字节Context”有不同编码。',pick(['clientRandom','serverRandom','context','exporterLabel']),'实际Seed、Label编码和PRF分块');
        internal('执行协议所选PRF','TLS 1.0/1.1：P_MD5 ⊕ P_SHA1；TLS 1.2/TLCP：按当前套件PRF递推','算法由协议与套件共同决定，不因为目标长度相同就替换摘要。Key Block按套件规定切分各方向MAC Key、加密Key及IV。',[],'PRF各轮、Key Block的各段');
      }result('输出本阶段密钥材料');
    } else if(id==='sm9') {
      reference=references.sm9;
      if(['generate-sign-master','generate-encrypt-master'].includes(action)) {
        internal('生成主密钥并计算主公钥',action==='generate-sign-master'?'随机签名主私钥s；Ppub-s=[s]P₂':'随机加密主私钥s；Ppub-e=[s]P₁','主私钥在1至N−1范围内由配套原生引擎生成；签名主公钥和加密主公钥属于不同群与用途。',[],'本次主私钥、对应主公钥点与编码');
      } else if(['generate-user-key','generate-master','generate-keypair','derive-user','extract-user-key'].includes(action)) {
        internal('按用途建立主密钥或提取用户私钥','h₁=H₁(ID||hid,N)；t=s·(h₁+s)⁻¹ mod N；用户私钥=[t]P','签名、加密和协商使用各自的群、基点和用途标识hid；主私钥s与用户私钥不能混用。',pick(['identity','signMasterPrivate','encryptMasterPrivate']),'h₁、t及对应群上的用户私钥');
      } else if(['sign','verify'].includes(action)) {
        internal('确定SM9实际签名原文','裸签名：M；容器签名：按容器规则确定原文或SignedAttributes的DER','内嵌原文从容器读取；分离原文使用本次外部字节。不能把容器中的签名值误作被签名数据。',pick(['input','identity','signature']),'实际签名输入及身份标识');
        internal(action==='verify'?'双线性配对验签':'生成SM9签名',action==='verify'?'g=e(P₁,Ppub-s)；P=[H₁(ID||hid)]P₂+Ppub-s；w=e(S,P)·g^h；H₂(M||w,N) ≟ h':'g=e(P₁,Ppub-s)；w=g^r；h=H₂(M||w,N)；l=(r−h) mod N；S=[l]d_s','这里e(·,·)表示双线性配对，H₁/H₂是SM9规定的范围映射函数。所有配对与标量运算由配套原生引擎执行。',pick(['signMasterPublic','userSignPrivate']),'r、g/w、h/l/S或验签配对结果');
      } else if(action==='derive-secret') {
        internal('交换临时点并计算配对材料','R_A=[r_A]Q_B；R_B=[r_B]Q_A；双方按SM9协商公式形成共同的g₁、g₂、g₃','Q绑定对方身份与协商主公钥，协商用途hid与加密用途不同；同一页面模拟双方，不等于已通过网络认证对端。',pick(['identity','peerIdentity','userEncryptPrivate','peerUserEncryptPrivate']),'双方临时标量/点和配对材料');
        internal('派生并确认共同密钥','K=KDF(ID_A||ID_B||R_A||R_B||g₁||g₂||g₃,L)','拼接按规范编码和角色顺序；双方确认值匹配后采用Key。',[],'KDF输入、分块输出及双方确认值');
      } else {
        internal('由标识获得收件方点并封装','Q_B=[H₁(ID_B||hid)]P₁+Ppub-e；C₁=[r]Q_B；w=e(Ppub-e,P₂)^r；K=KDF(C₁||w||ID_B,L)','解封装使用用户私钥和C₁恢复同一配对材料；随机r、配对值w和派生Key都以原生引擎实际返回为准。',pick(['identity','encryptMasterPublic','userEncryptPrivate','result']),'h₁、Q_B、r、C₁/w、KDF中间块');
        if(['encrypt','decrypt'].includes(action))internal('按实际密文配置保护内容','派生/封装Key → 所选内容加密模式 → 完整性校验 → ASN.1密文/信封','原始SM9密文与CBC/GCM/CCM信封的内容加密和认证格式不同；本页所选格式决定路径，不把一种C₂/C₃公式套到全部封装。',pick(['input']),'内容Key、加密中间块、完整性值和封装结构');
      }result();if(action==='verify')verification();
    } else if(id==='attach-detach') {
      reference=references.cms;
      if(o.attachTab==='envelope'||['encrypt','decrypt'].includes(action)) {
        reference='GB/T 35275—2026：SM2 鉴别信封；SM4-GCM / SM4-CCM 按实际算法参数执行。';
        internal('封装或解封内容密钥',action==='decrypt'?'CEK = 用收件人私钥解封RecipientInfo中的加密Key':'生成CEK；EncryptedKey = SM2_Encrypt(收件人公钥,CEK)','CEK是本次内容密钥，与证书私钥不同。收件人证书用于选择公钥；解封仅证明所用私钥能够处理该密文。',pick(['cert','privateKey']),'实际CEK、SM2中间值和收件人信息');
        internal('处理鉴别信封内容','AAD=DER(SET OF authenticatedAttrs)；(C,Tag)=SM4-AEAD(CEK,Nonce,M,AAD)','本页执行GCM或CCM；受保护属性使用实际DER SET字节。算法OID、Nonce、密文及Tag进入信封；解密认证通过前不采用明文。',pick(['input','ciphertext']),'实际CEK、Nonce、受保护AAD、密文、Tag和DER结构');result('输出鉴别信封或认证通过的恢复内容');
      } else {
        internal('确定内容来源并摘要','Digest = H(Content)','Attach从容器取内容，Detach使用外部原文。只有两端对完全相同的字节计算，内容摘要才可能一致。',pick(['input','signature']),'实际Content与Digest');
        internal('确定真正参与签名的数据','有SignedAttributes：签名输入=DER SET OF SignedAttributes；否则签名输入=Content','有签名属性时messageDigest属性绑定内容摘要，签名覆盖属性的规范DER，不是简单把整个容器签名。',[],'messageDigest属性、完整SignedAttributes DER与签名输入');
        internal(action==='verify'?'验证每个SignerInfo':'生成签名并组装SignedData',action==='verify'?'摘要属性一致 ∧ SignatureVerify(PublicKey,签名输入,Signature)':'Signature=Sign(PrivateKey,签名输入)；SignedData=内容信息+证书+SignerInfo','真正的签名/验签由本地引擎执行。原文摘要匹配、签名值通过和证书链信任分别记录。',pick(['cert','privateKey']),'签名摘要/编码、SignerInfo和逐签名者结果');result();if(action==='verify')verification();
      }
    } else if(id==='mlkem') {
      reference=references.mlkem;
      if(action==='generate-keypair')internal('由种子生成或恢复ML-KEM密钥','seed = d || z；(ek,dk)=ML-KEM.KeyGen_internal(d,z)','d、z各32字节；ek为封装公钥，dk包含解封所需秘密。种子不是展开私钥。',pick(['seed']),'矩阵种子、噪声多项式、NTT中间值及展开私钥');
      else if(action==='encapsulate')internal('封装一份新共享秘密','随机m；(K,r)=G(m||H(ek))；c=K-PKE.Encrypt(ek,m,r)','KEM不接受任意用户明文进行加密；随机m属于本次封装。只有对应密钥和参数集才能恢复同一秘密。',pick(['publicKey']),'m、G输出、噪声/多项式及密文编码过程');
      else internal('解封并执行隐式拒绝','m′=K-PKE.Decrypt(dk,c)；(K′,r′)=G(m′||H(ek))；c′=K-PKE.Encrypt(ek,m′,r′)；c′≠c时采用拒绝秘密','长度合规的错误密文仍可返回32字节秘密。返回长度或解封未报错都不能证明密文有效，协议还需密钥确认。',pick(['seed','ciphertext']),'解密m′、重加密c′、比较结果与隐式拒绝路径');
      result('输出公钥、封装密文或共享秘密');
    } else if(id==='sm2-collaborative') {
      reference=references.sm2;
      internal('按所选协同协议建立双方材料','双方私钥份额 → 按当前协议协作构造公钥和签名份额','当前协同协议/移动盲签名模式不同，不能套用普通SM2单一私钥公式冒充双方协议。双方实际发送的字段由原生trace记录。',[],'角色份额、消息摘要与协议阶段字段');
      internal('合成签名并执行标准SM2验签','合成(r,s)；t=(r+s) mod n；R=(e+x([s]G+[t]Q)) mod n；R≟r','签名合成成功后还需标准SM2验签；本地两角色演示不证明远程设备或实际身份已经认证。',[],'合成r/s、验证点与逐步骤结果');result();
    } else if(['point-op','point-compress'].includes(id)) {
      reference=references.point;
      internal('检查所选曲线与坐标','0≤x,y<p；y² ≡ x³+ax+b (mod p)','p是域模数，n是基点阶，不能混用。无穷远点是群单位元，不是(0,0)。',pick(['point','pointP','p','q','input']),'坐标解析和曲线方程两侧');
      if(id==='point-compress')internal(action==='decompress'?'恢复Y坐标':'压缩公钥点',action==='decompress'?'y=√(x³+ax+b) mod p；按02/03选择偶/奇根':'Compressed = (y为偶数 ? 02 : 03) || x','固定宽度保留X；两种根y和p−y由前缀区分，不能只替换标签而认为点不变。',[],'所选根、完整x/y');
      else internal('执行当前点运算','点加：λ=(y₂−y₁)/(x₂−x₁)；倍点：λ=(3x₁²+a)/(2y₁)；x₃=λ²−x₁−x₂；y₃=λ(x₁−x₃)−y₁（均mod p）','除法表示模逆；分母为0时按群的特殊情况处理。标量乘法用重复倍点/点加，不能直接乘坐标。',[],'模逆、λ及各次中间点');result('输出曲线点或合法性检查');
    } else if(id==='pqc-container') {
      if(o.pqcMode==='独立签名')internal('按纯消息签名配置处理','M′ = 0x00 || len(ctx) || ctx || M；KeyGen / Sign / Verify 按所选 FIPS 204 或 205 参数集执行','上下文至多255字节；空消息是有效输入。原始文件完整参与，不预先摘要。密钥采用PKCS#8/SPKI标准编码。',pick(['input','context']),'实际种子、采样/NTT或哈希树节点');
      else internal('解析容器并确定实际签名输入','证书：TBSCertificate DER；CSR：CertificationRequestInfo DER；CMS：内容或SignedAttributes DER','容器OID、参数集、密钥与签名格式必须匹配；ML-KEM是封装算法，不能用于数字签名。',[],'实际签名覆盖字节和算法参数');
      internal('由配套引擎验证后量子签名','ML-DSA/SLH-DSA.Verify(公钥,签名输入,签名,上下文)','各算法的多项式/哈希树计算不同，内部状态未返回时明确缺失。签名值有效不代表证书链可信。',[],'挑战/多项式或哈希树路径、实际布尔验签结果');result();
    } else if(['cert-issue','cert-revoke','crl','esign','timestamp'].includes(id)) {
      internal('确定原始受保护字节',id==='timestamp'?'MessageImprint = H(原始内容)':id==='cert-issue'?'CSR覆盖CertificationRequestInfo；证书覆盖TBSCertificate':id==='crl'||id==='cert-revoke'?'CRL签名覆盖TBSCertList；OCSP签名覆盖ResponseData':'按签名格式取得ByteRange/引用对象/签名属性的原始编码','摘要对象是格式定义的确切字节，不是界面显示文字；结构解析、摘要比对与验签分别执行。',[],'实际覆盖区间/DER字节、摘要输入');
      internal('执行本页已支持的摘要或签名核验','Digest=H(覆盖内容)；若当前动作执行签名核验，则Verify(公钥,签名输入,签名)','时间戳页的结构与MessageImprint核对不自动包含TSA签名和信任验证；只将本次真实执行的子检查记录为已验证。',[],'计算摘要、期望摘要、签名值及各子检查');result('输出本次处理与核验结果');
    } else if(id==='logic') {
      internal('按整数语义逐位运算','AND：同为1才为1；OR：至少一位为1；XOR：两位不同为1；NOT：~A = −A−1','本页采用有符号BigInt整数；按无限符号扩展的二进制补码解释，不默认截成8位、32位或固定字节宽度。',[],'参与运算的整数和逐段结果');result();
    } else if(id==='mod') {
      if(o.operation==='中国剩余定理（CRT）'){
        internal('检查两组同余是否相容','g = gcd(M,n)；只有 g | (a−x) 才能合并','当前 x 是已合并同余的最小非负解，M 为其周期。余数差不能被最大公约数整除时明确无解。',pick(['crtSystem']),'各余数、模数、gcd 与整除检查');
        internal('计算合并解和新周期','t = ((a−x)/g)·(M/g)⁻¹ mod (n/g)；x′ = (x+M·t) mod lcm(M,n)','通过扩展欧几里得求互素约化模数下的逆元；每次保留最小非负代表，不要求原模数两两互素。',[],'约化模数、逆元、t、新解及最小公倍数');
        internal('逐条回代全部原始同余','对每行检查 x_final mod nᵢ = aᵢ mod nᵢ','只有全部原始等式一致才报告求解通过。公式说明不代替下方本次真实合并记录。',[],'逐行实际余数与比较结果');
      }else internal('按选择执行模运算','r=((a mod m)+m) mod m；逆元满足a·a⁻¹≡1(mod m)；模幂为aᵉ mod m','模逆只有gcd(a,m)=1时存在。具体动作按当前参数执行，不能把模幂与普通乘方截断混为一谈。',[],'商/余数、扩展欧几里得或平方乘中间值');result();
    } else if(id==='big-number') {
      internal('解析整数并执行所选运算','所选进制文本 → 精确整数 → 当前加/减/乘/除等运算','大整数不能先转换成有精度上限的浮点数；进制显示和字节序是不同概念。',[],'解析整数与对应中间结果');result();
    } else if(id==='byte-reverse') {
      internal('按选择单位逆序','输出[i] = 输入[n−1−i]（字节逆序）；分组逆序按所选组宽分别执行','字节逆序不等于把Hex字符倒排；多字节组内次序是否改变由当前动作决定。',[],'原字节、分组及逆序结果');result();
    } else if(id==='encoding') {
      internal('解码为字节，再按目标格式编码','输出 = Encode_目标(Decode_源(输入))','字符串需指定字符编码；Hex每2个字符代表1字节，Base64每4字符通常表示3字节。编码转换不提供加密保密性。',[],'解码字节与最终编码');result();
    } else {
      const catalog=globalThis.WorkspaceLearningCatalog?.pages?.[id],guide=catalog?.guide;
      const recipe=supplementary[id];
      if(recipe)for(const [title,formula,principle] of recipe)internal(title,formula,principle,[],'本步骤的实际计算量或解析字段');
      else for(const [index,text] of (guide?.actions?.[action]?.steps||guide?.steps||[]).entries())add(`步骤${index+1}`,String(text),String(catalog?.paragraphs?.[index]||catalog?.boundary||'按当前操作处理真实输入。'),[],'具体字段以本次真实返回为准；尚未采集的内部值不推演。');
      result('输出本次处理记录','实际输入 → 当前操作 → 真实返回值','解析字段、转换后字节、候选分析与密码学验证分别说明；未执行的校验不当作已通过。');
    }
    return {title:'本次计算怎么完成',symbols,reference,steps,hasExecution:fresh};
  }
  globalThis.WorkspaceLearningCalculation=Object.freeze({version:1,build,supported:Object.freeze([...supported])});
})();
