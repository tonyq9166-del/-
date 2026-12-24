/* Read-only explanations. No cipher, random generator, file reader or network. */
(() => {
  'use strict';
  const previewBytes=48;
  const hashSizes=Object.freeze({SM3:32,MD5:16,'SHA-1':20,'SHA-224':28,'SHA-256':32,'SHA-384':48,'SHA-512':64,'SHA-512/224':28,'SHA-512/256':32,'SHA3-224':28,'SHA3-256':32,'SHA3-384':48,'SHA3-512':64,'SHAKE128-256':32,'SHAKE256-512':64,'RIPEMD-160':20,'BLAKE2s-256':32,'BLAKE2b-512':64});
  const states=Object.freeze({draft:'尚未执行',running:'正在执行',returned:'本次执行已返回',failed:'本次操作失败',cancelled:'本次操作已取消',stale:'输入已改变，上次结果仅供对照',edited:'结果已手工改写，不再作为原计算输出'});
  const hex=bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
  const clip=(text,n=400)=>String(text??'').slice(0,n);
  const known=n=>Number.isSafeInteger(n)&&n>=0;
  function byteFact(bytes, extra={}) {
    if(!(bytes instanceof Uint8Array))return {...extra,bytes:null,note:'未取得有效字节快照'};
    // Length and a bounded preview only; never keep the caller's mutable buffer.
    return Object.freeze({...extra,bytes:bytes.length,hex:hex(bytes.subarray(0,previewBytes)),truncated:bytes.length>previewBytes,
      ...(bytes.length<=65536?{fullHex:hex(bytes)}:{fullValueOmitted:true}),byteKind:'decoded',origin:extra.origin||'operation-input'});
  }
  function textFact(text,format,decode,extra={}) {
    const value=String(text??'');const base={...extra,format,text:clip(value),textTruncated:value.length>400,codeUnits:value.length,origin:extra.origin||'draft-preview'};
    if(value.length>16384)return {...base,bytes:null,note:'长文本不为学习说明重复解码；执行时采集实际字节长度'};
    try {
      if(typeof decode!=='function')return {...base,bytes:null};
      return byteFact(decode(value,format),base);
    } catch(error) {return {...base,bytes:null,error:clip(error?.message),note:'草稿表示尚未取得有效字节；未触发字段校验'};}
  }
  function hashBlock(algorithm) {
    return ({'SHA3-224':144,'SHA3-256':136,'SHA3-384':104,'SHA3-512':72,'SHAKE128-256':168,'SHAKE256-512':136})[algorithm]||(['SHA-384','SHA-512','SHA-512/224','SHA-512/256','BLAKE2b-512'].includes(algorithm)?128:64);
  }
  function asn1HeaderFact(fact) {
    if(fact?.byteKind!=='decoded'||!known(fact.bytes)||typeof fact.hex!=='string'||fact.hex.length<4)return null;
    const preview=fact.hex.match(/../g)?.map(part=>Number.parseInt(part,16))||[];
    let cursor=1,tag=preview[0]&31;
    if(tag===31){tag=0;let count=0,octet;
      do{if(cursor>=preview.length||++count>6)return null;octet=preview[cursor++];tag=tag*128+(octet&127);}while(octet&128);
    }
    if(cursor>=preview.length)return null;
    const lengthByte=preview[cursor++];let valueLength=null,lengthKind='';
    if(lengthByte<128){valueLength=lengthByte;lengthKind='短格式';}
    else if(lengthByte===128)lengthKind='不定长BER';
    else {const count=lengthByte&127;if(count>6||cursor+count>preview.length)return null;
      valueLength=0;for(let i=0;i<count;i++)valueLength=valueLength*256+preview[cursor++];lengthKind=`长格式，后续${count}字节表示长度`;
    }
    return {tagClass:['通用','应用','上下文','私有'][preview[0]>>>6],constructed:!!(preview[0]&32),tag,headerBytes:cursor,valueLength,lengthKind,firstBytes:preview.slice(0,cursor).map(n=>n.toString(16).padStart(2,'0').toUpperCase()).join(' ')};
  }
  function explain(context, record=null) {
    const catalog=globalThis.WorkspaceLearningCatalog?.pages[context.pageId];
    if(!catalog)return null;
    const contract=context.contract,action=context.action||'',options=context.options||{};
    const sameAction=!record?.action||record.action===action;
    const state=record&&record.state==='returned'&&!sameAction?'stale':record?.state||'draft';
    const fresh=record&&state==='returned';
    const facts=fresh?{...context.fields,...record.inputFacts}:context.fields||{};
    const out=fresh?record.outputFacts||{}:{};
    const length=id=>{const f=facts[id];return f?.byteKind==='decoded'&&known(f.bytes)?f.bytes:null;};
    const num=id=>{const s=String(options[id]??'');return /^\d+$/.test(s)&&Number.isSafeInteger(Number(s))?Number(s):null;};
    const alg=String(options.algorithm||({'hash-algo':'SHA-256',gcm:'SM4',ccm:'SM4','block-cipher':'SM4',rsa:'RSA',sm2:'SM2'})[context.pageId]||'');
    const paragraphs=[], formulas=[], boundaries=[catalog.boundary];
    const guide=catalog.guide?{...catalog.guide,...catalog.guide.actions?.[action]}:null;
    if(context.pageId==='hash-algo') {
      const iterationText=String(options.iterations??'').trim(),iterationValue=iterationText===''?1:/^\d+$/.test(iterationText)?Number(iterationText):NaN;
      const size=hashSizes[alg],hmac=contract?.kind==='hmac'||action==='hmac'||options.hashMode==='HMAC',n=length('input'),k=length('key'),salt=length('salt'),rounds=Number.isSafeInteger(iterationValue)&&iterationValue>=1&&iterationValue<=100000?iterationValue:null;
      if(known(n))paragraphs.push(`当前消息为${n}字节（解码后的消息，不是框内字符数）。`);
      if(size)paragraphs.push(`${alg}的摘要长度为${size}字节（${size*8}位）。显示成Hex时每字节占2个字符，所以应为${size} × 2 = ${size*2}个字符；显示成带填充Base64时为4 × ⌈${size}/3⌉ = ${4*Math.ceil(size/3)}个字符。`);
      if(hmac){const block=hashBlock(alg);paragraphs.push(`HMAC使用${block}字节分组宽度；Key${known(k)?`为${k}字节，${k>block?'超过分组宽度，先摘要再补至分组宽度':'不超过分组宽度，按HMAC规则补至分组宽度'}`:'长度尚未取得'}。不是SM4/AES固定长度密钥规则。`);formulas.push('HMAC(K,M) = H((K₀ XOR opad) || H((K₀ XOR ipad) || M))');}
      else paragraphs.push('普通摘要只需要消息；只有选择HMAC时才需要双方约定的Key。');
      if(options.saltMode&&options.saltMode!=='不使用')paragraphs.push(`盐值${options.saltMode}${known(salt)?`，本次${salt}字节`:''}，仅第1轮加入。${known(n)&&known(salt)?`首轮消息总计${n+salt}字节。`:''}`);
      if(options.saltMode==='前置')formulas.push('首轮输入 M₁ = Salt || 消息（先放盐值字节，再放消息字节）');
      else if(options.saltMode==='后置')formulas.push('首轮输入 M₁ = 消息 || Salt（顺序不同，摘要通常也不同）');
      if(rounds!==null){paragraphs.push(`当前迭代${rounds}次。${rounds>1?'第2轮开始使用前一轮原始结果字节，不使用Hex或Base64文本。':'只处理本轮输入，不存在第二轮结果。'}`);if(rounds>1)formulas.push(`R₁ = ${hmac?'HMAC(K, M₁)':'H(M₁)'}；Rᵢ = ${hmac?'HMAC(K, Rᵢ₋₁)':'H(Rᵢ₋₁)'}，2 ≤ i ≤ ${rounds}`);}
      else paragraphs.push('迭代次数需要填写1至100000的十进制整数；留空按1次计算。当前值无效，不能按该次数执行。');
      if(hmac&&size&&known(k)){const block=hashBlock(alg);paragraphs.push(`把处理后的Key补到${block}字节得到K₀；内层先计算ipad异或块与消息的摘要，再把这${size}字节摘要接在opad异或块后计算外层摘要。ipad每字节为36，opad每字节为5C（Hex）。`);}
      if(alg.startsWith('SHAKE')&&hmac)boundaries.push('固定输出SHAKE的HMAC为本工具兼容组合，不是KMAC。');
    } else if(['gcm','ccm'].includes(context.pageId)) {
      const decrypt=action==='decrypt',src=decrypt?'ciphertext':context.pageId==='gcm'?'message':'plaintext';
      const n=length(src),aad=length('aad'),iv=length(context.pageId==='gcm'?'iv':'nonce'),tag=num(context.pageId==='gcm'?'gcmTagLength':'tagLength');
      paragraphs.push(action?`${decrypt?'解密':'加密'}时，Tag是${decrypt?'待核验输入':'本次输出'}；${decrypt?'明文':'密文和Tag'}框的旧内容不应作为本次必填输入。`:'尚未选择动作：加密产生密文与Tag；解密需要密文与Tag并产生明文。');
      if(known(n))paragraphs.push(`当前${decrypt?'密文':'消息'}为${n}字节，模式数据输出应同为${n}字节；${known(tag)?`Tag单独${tag}字节。`:''}本页不使用PKCS#7填充。`);
      if(known(aad))paragraphs.push(`AAD为${aad}字节，参与认证但不增加密文长度。解密必须采用与加密相同的AAD字节。`);
      if(context.pageId==='ccm'&&iv>=7&&iv<=13){const L=15-iv;formulas.push(`Nonce = ${iv}字节；L = 15 − ${iv} = ${L}；消息长度 < 2^${8*L}字节`);paragraphs.push('上述是模式的表示上限；本工具的文件/内存预算可能更小，两者分别检查。');}
      else if(context.pageId==='gcm'&&known(iv)){paragraphs.push(`当前IV为${iv}字节。${iv===12?'96位IV先拼接00000001形成初始计数块J₀；加密数据从其后一个计数值开始。':'非12字节IV需经过GCM规定的GHASH编码得到J₀，不能自行补零或截断。'}`);if(iv===12)formulas.push('J₀ = IV（12字节） || 00000001；首个数据块使用 inc32(J₀)');}
      formulas.push(context.pageId==='gcm'?'密文 = 明文 XOR 计数器密钥流；Tag绑定AAD、密文及长度':'CCM = 计数器加密 + CBC-MAC认证；内部编码不是用户填充');
      if(known(n)&&known(tag))formulas.push(`若外部协议把密文与Tag拼在一起：${n} + ${tag} = ${n+tag}字节；本页分框填写，不重复附加Tag。`);
      if(record?.verification?.authentication===true&&fresh)paragraphs.push('本次生产认证解密路径已返回认证通过的明文。此结论不包含证书信任或对端身份验证。');
      else if(decrypt)paragraphs.push('只在真实认证通过后采用明文；长度或可解码性不能替代认证。');
    } else if(context.pageId==='block-cipher') {
      const mode=options.mode||'ECB',padding=options.padding||'',src=action==='decrypt'?'ciphertext':'plaintext',n=length(src),block=/^AES|^SM4$/.test(alg)?16:8;
      paragraphs.push(`当前${alg}/${mode}分组宽度为${block}字节。${mode==='ECB'?'ECB不使用IV。':mode==='XTS'?'IV字段在此代表Tweak输入，不是CBC IV。':'本次使用所选模式的IV或完整计数块。'}`);
      if(['CBC','ECB'].includes(mode)&&action==='encrypt'&&known(n)&&/PKCS[57]/.test(padding)){const p=block-n%block,total=n+p;paragraphs.push(`当前${n}字节原文需要补${p}字节；每个填充字节为${p.toString(16).padStart(2,'0').toUpperCase()}。填充后${total}字节，共${total/block}个分组。已经对齐也会追加一整块。`);formulas.push(`${n} + (${block} − ${n} mod ${block}) = ${total}字节`);}
      if(['CTR','OFB','CFB','XTS'].includes(mode))paragraphs.push(`${mode}不采用普通PKCS#7填充。${known(n)?`当前输入${n}字节；长度解释须按模式输出与封装分别判断。`:''}`);
      if(action==='decrypt')paragraphs.push(options.bcUnpad==='保留原始解密字节'?'本次选择保留原始解密字节，不把输出称为已去除并验证填充。':'去填充只作用于解密后字节；填充失败不能唯一证明是哪一个输入参数错误。');
      if(mode==='CBC'){formulas.push(action==='decrypt'?'P₁ = D_K(C₁) XOR IV；Pᵢ = D_K(Cᵢ) XOR Cᵢ₋₁':'C₁ = E_K(P₁ XOR IV)；Cᵢ = E_K(Pᵢ XOR Cᵢ₋₁)');paragraphs.push('按块从左向右处理：首块与IV关联，后续块与前一个密文块关联。因此解密时不能用全零IV代替原IV，也不能调换密文块。');}
      else if(mode==='CTR')formulas.push('Cᵢ = Pᵢ XOR E_K(counterᵢ)');
      if(mode==='XTS')paragraphs.push(`所选XTS配置：${padding||'未取得'}。学习说明不更改既有数据单元或乘α约定。`);
    } else if(context.pageId==='rsa') {
      const n=length(action==='decrypt'?'result':'input');
      if(known(n))paragraphs.push(`本次${action==='decrypt'?'密文':'消息'}为${n}字节。${action==='decrypt'?'从密文框读取，使用私钥解密，明文写入消息框。':''}`);
      const bits=fresh?record?.facts?.modulusBits:null;const k=known(bits)?Math.ceil(bits/8):null;
      if(action==='encrypt'||action==='decrypt'){
        formulas.push(/OAEP/.test(options.padding||'')?'RSA-OAEP最大明文 = k − 2 × hLen − 2；本页SHA-256的hLen = 32字节':'RSA/PKCS#1 v1.5最大明文 = k − 11字节');
        if(k)paragraphs.push(`本次实际密钥模数为${bits}位，k=${k}字节，当前填充最大明文${/OAEP/.test(options.padding||'')?k-66:k-11}字节。`);
        else paragraphs.push('容量由导入密钥的实际模数决定。“生成位数”只控制新建密钥，不代表当前粘贴的密钥位数。');
      }
      if(['sign','verify'].includes(action)){paragraphs.push(`当前签名方案为${options.signAlgorithm||'页面所选方案'}。先按该方案对消息摘要并编码，再做RSA签名或校验；验签必须与签名端使用同一方案。`);formulas.push('签名：消息 → 摘要/编码 → 私钥运算 → 签名值',/PSS/.test(options.signAlgorithm||'')?'验签：公钥恢复PSS编码，提取其中的盐，再结合消息摘要检查编码结构与摘要':'验签：公钥恢复编码，与同一消息生成的预期编码比较');}
      if(action==='decrypt')paragraphs.push('输出可能是会话密钥等二进制数据。无法无损显示为UTF-8时按Hex保留，不能据此误判解密失败。');
    } else if(context.pageId==='sm2') {
      const n=length('input'),idLength=length('userId'),directE=options.signMode==='基于 e 值';
      if(action==='derive-secret') {
        paragraphs.push('本次以两个角色执行真实 SM2 密钥交换：长期私钥确定各自公钥，临时随机数只属于本次交换。');
        formulas.push('R_A=[r_A]G；R_B=[r_B]G；t_A=(d_A+x̄₁r_A) mod n；U=[h·t_A](P_B+[x̄₂]R_B)',
          'K=KDF(x_U || y_U || Z_A || Z_B,L)；按角色计算并核对双方确认值');
        const requested=num('length');
        if(known(requested)&&requested>0)paragraphs.push(`请求输出${requested}字节；SM3 KDF 每块32字节，共需${Math.ceil(requested/32)}块，最后截取所需字节。`);
      }
      if(['sign','verify','compute-e'].includes(action)){
        const explainMessageInputs=(candidate=false)=>{
          const scope=candidate?'消息候选：':'';
          formulas.push(`${scope}ZA = SM3(ENTL || ID || a || b || Gx || Gy || xA || yA)`);
          if(!candidate)formulas.push('e = SM3(ZA || 消息)');
          if(known(idLength)&&idLength>0&&idLength<=8191)paragraphs.push(`${scope}当前ID为${idLength}字节，ENTL记录位数：${idLength} × 8 = ${idLength*8}，用2字节大端表示为${(idLength*8).toString(16).padStart(4,'0').toUpperCase()}。SM2曲线参数和公钥的6个分量各32字节，ZA的摘要输入共2 + ${idLength} + 6 × 32 = ${194+idLength}字节。`);
          if(known(n))paragraphs.push(`${scope}ZA固定32字节，与当前${n}字节消息拼接后共${32+n}字节，再计算SM3得到32字节e。`);
        };
        if(action==='verify'){
          paragraphs.push('验签自动核对消息模式；对完整32字节输入同时核对直接e模式。32字节也可能是普通消息，实际通过的解释以本次核验记录为准。');
          formulas.push('消息：e = SM3(ZA(ID,Q) || M)','直接e：e = 输入的32字节，不再次哈希，ID不参与');
          paragraphs.push('以下ID、ENTL和ZA长度关系仅用于消息候选；直接e候选不使用ID或ZA。');
          explainMessageInputs(true);
          if(fresh&&record?.verification?.sm2Mode)paragraphs.push(`本次输入识别：${({message:'基于消息',digest:'基于 e 值',ambiguous:'多种解释通过，需核对记录',none:'未匹配'})[record.verification.sm2Mode]}。`);
        }
        else if(directE&&action==='sign'){paragraphs.push(`已选“基于 e 值”：消息框要填完整32字节e。${known(n)?`当前为${n}字节${n===32?'，长度符合要求':'，请核对是否误填原文或Hex文本的UTF-8字节'}。`:''}该模式直接使用e，不再拼接ID或计算SM3。`);formulas.push('输入e（32字节） → SM2签名公式');}
        else {paragraphs.push('已选基于消息：用户标识ID、公钥和原文共同决定e。验签时三者必须与签名端一致；默认ID文本是1234567812345678。');
          explainMessageInputs();
        }
        if(action==='verify')paragraphs.push('验签读取公钥、消息/e和签名；不需要私钥。公钥可用64字节X∥Y、带04前缀的点或证书，签名可用R∥S或DER。');
        else if(action==='sign')paragraphs.push('签名读取私钥；原文模式会使用对应公钥计算ZA。输出R和S各32字节，拼接为64字节，显示为128个Hex字符。');
        else paragraphs.push('Z值与e值分别输出：Z值绑定身份和公钥，e值再绑定消息。更换消息只改变e；更换ID或公钥会同时改变Z值和e。');
      }
      if(['encrypt','decrypt'].includes(action)){const order=options.cipherFormat||'C1||C3||C2';paragraphs.push(`${action==='encrypt'?`当前输出排列为${order}`:'解密直接读取密文框，识别C1编码和C2/C3排列，并核对C3'}。C1携带临时曲线点，C2与明文等长，C3是32字节校验值。`);formulas.push('C2 = 明文 XOR KDF(x₂ || y₂)；C3 = SM3(x₂ || 明文 || y₂)');if(action==='encrypt'&&known(n))formulas.push(`本页未压缩C1为65字节：65 + ${n} + 32 = ${97+n}字节原始密文（不含DER封装）。`);}
    } else if(context.pageId==='kdf'||context.pageId==='password-kdf') {
      const requested=num('length'),iterations=num('iterations'),hLen=/SHA512|SHA-512/.test(alg)?64:/SHA384|SHA-384/.test(alg)?48:/SHA224|SHA-224/.test(alg)?28:/SHA1|SHA-1/.test(alg)?20:/SM3|SHA256|SHA-256/.test(alg)?32:null;
      if(/^HKDF/.test(alg)){
        formulas.push('Extract：PRK = HMAC(Salt, IKM)','Expand：T₁ = HMAC(PRK, Info || 01)；Tᵢ = HMAC(PRK, Tᵢ₋₁ || Info || i)');
        paragraphs.push('IKM是已有密钥材料；Salt用于提取，Info用于区分用途。把各T块顺序拼接后截取所需长度；改变Info就会得到另一份派生结果。');
        if(known(requested)&&requested>0&&hLen)paragraphs.push(`每块${hLen}字节，当前需要${requested}字节：⌈${requested}/${hLen}⌉ = ${Math.ceil(requested/hLen)}块，最后一块取${requested%hLen||hLen}字节。HKDF标准最多255块，即${255*hLen}字节；本页另设4096字节预算，实际采用较小上限。`);
      } else if(/^PBKDF2/.test(alg)){
        formulas.push('U₁ = PRF(口令, Salt || INT32_BE(块号))；Uⱼ = PRF(口令, Uⱼ₋₁)','Tᵢ = U₁ XOR U₂ XOR … XOR Uc；输出 = T₁ || T₂ || …，截取所需字节');
        if(known(iterations)&&iterations>0&&known(requested)&&requested>0&&hLen)paragraphs.push(`所选摘要每块${hLen}字节，派生${requested}字节需${Math.ceil(requested/hLen)}块；每块迭代${iterations}轮。合计${Math.ceil(requested/hLen)} × ${iterations} = ${Math.ceil(requested/hLen)*iterations}次PRF计算，各轮结果按位异或。`);
        paragraphs.push('校验时口令编码、Salt字节、迭代次数、PRF算法和输出长度必须逐项一致；仅口令相同不足以得到相同结果。');
      }
    } else if(context.pageId==='tls-key') {
      const proto=options.protocolVersion||'TLS 1.2',suite=options.cipherSuite||'未取得',type=options.deriveType||'未取得';
      paragraphs.push(`当前协议${proto}，套件${suite}，动作${type}。`);
      if(proto==='TLS 1.3'&&type==='生成Key Block'){const k=/AES_256|CHACHA20/.test(suite)?32:16;paragraphs.push(`该套件扩展得到${k}字节Write Key和12字节Write IV，总计${k+12}字节。ClientRandom/ServerRandom不直接参与这个扩展动作。`);formulas.push('Write Key = HKDF-Expand-Label(Traffic Secret, "key", "", key_length)','Write IV = HKDF-Expand-Label(Traffic Secret, "iv", "", 12)');}
      else if(proto!=='TLS 1.3'&&type==='生成主密钥'){formulas.push('Master Secret = PRF(Pre-Master Secret, "master secret", ClientRandom || ServerRandom)');paragraphs.push('先从同一条握手取得双方各32字节Random，再按客户端在前、服务端在后的顺序拼接；输入的秘密应为Pre-Master Secret。');}
      else if(proto!=='TLS 1.3'&&type==='生成Key Block'){formulas.push('Key Block = PRF(Master Secret, "key expansion", ServerRandom || ClientRandom)');paragraphs.push('本阶段换用Master Secret，Random顺序是服务端在前、客户端在后。生成后还需按套件的MAC密钥、加密密钥和IV长度切分，不能把整块直接当作一把密钥。');}
    } else if(context.pageId==='asn1') {
      const input=facts.input,n=length('input'),head=asn1HeaderFact(input);
      if(known(n))paragraphs.push(`当前输入解码为${n}字节；这是整个输入长度，不是节点Value长度。`);
      if(head){
        paragraphs.push(`从当前输入前缀读取：${head.firstBytes}。Tag属于${head.tagClass}类、编号${head.tag}，${head.constructed?'为复合节点，Value内还应包含子TLV':'为原始节点，Value按该类型解释'}。`);
        if(head.valueLength===null)paragraphs.push('长度首字节为80，表示BER不定长；需要定位对应EOC才能确定节点边界，不能按DER定长公式直接计算。');
        else {const total=head.headerBytes+head.valueLength;
          formulas.push(`首节点总长度 = Tag/Length头${head.headerBytes}字节 + Value ${head.valueLength}字节 = ${total}字节`);
          paragraphs.push(`Length采用${head.lengthKind}；Value从偏移${head.headerBytes}开始，到偏移${total-1}结束（起始偏移为0）。${known(n)?total===n?'首节点恰好覆盖当前输入。':total<n?`后面还有${n-total}字节，需检查是否为后续TLV或附加数据。`:'声明长度超出当前输入，需检查截断或格式。':'尚无完整字节长度，不能判断是否覆盖整个输入。'}`);
        }
      } else if(facts.input?.fileBytes)paragraphs.push('先点击解析，将文件或PEM还原成ASN.1字节，再从结果树查看各节点的Tag、Length和偏移。');
      paragraphs.push('按层级核对每个子节点的起止偏移；OID按Base-128分量解码，INTEGER检查符号位，BIT STRING先读取未使用位计数字节。识别为证书、CRL、PFX或时间戳后仍需分别做业务结构与密码学核验。');
    } else if(context.pageId==='asn1-builder') {
      paragraphs.push('按叶节点向根节点计算：先编码Value，再写最短Length，最后加Tag；父节点的Value是各子节点完整TLV的拼接。');
      formulas.push('教学示例：INTEGER 128 → 02 02 00 80；前导00防止最高位被解释为负数。');
      formulas.push('教学示例：SEQUENCE包住该INTEGER → 30 04 02 02 00 80；外层04是内部TLV的4字节，不是整数值的2字节。');
      paragraphs.push('BIT STRING的Value首字节是未使用位数，OCTET STRING的Value则直接是字节内容；显式上下文标签包住完整内层TLV，隐式标签替换原Tag。输出后重新解析长度和边界。');
    } else if(context.pageId==='mac') {
      paragraphs.push(`当前算法${alg||'以页面选择为准'}；${action==='verify'?'待校验MAC为输入，本次计算值为输出，两者不得相互覆盖。':'本次计算MAC，不要求预先填入输出。'}`);
      const n=length('input');if(known(n))paragraphs.push(`本次消息${n}字节；MAC长度按当前配置，不等于消息长度。`);
      if(record?.verification?.macMatched!==undefined&&fresh)paragraphs.push(`本次生产比较结果：${record.verification.macMatched?'与待校验MAC一致':'与待校验MAC不一致'}。`);
    }
    const inputs=[],outputs=[],unused=[];
    for(const [id,f] of Object.entries(facts)){
      const role=contract?.roles[id]||f.role||'context';
      const item={...f,id,label:f.label||id,role};
      if(role==='unused')unused.push(item);else if(role==='output')outputs.push(out[id]?{...item,...out[id]}:item);else inputs.push(item);
    }
    for(const [id,f] of Object.entries(out))if(!outputs.some(x=>x.id===id))outputs.push({id,label:f.label||id,role:'output',...f});
    if(state==='stale')boundaries.unshift('下列参数解释针对当前草稿；上次执行结果保留在单独案例中，不当作当前配置的结果。');
    if(state==='edited')boundaries.unshift('可见输出已改变。其长度和表示仅作当前编辑内容说明，不再据此宣称引擎输出有效。');
    if(state==='failed'||state==='cancelled')boundaries.unshift('本次没有可采用的成功输出；不以旧结果、预测长度或教学例子填补。');
    const learned=Object.keys(out).length;
    const inputSource=inputs.find(f=>['input','message','plaintext','ciphertext'].includes(f.id));
    const outputSource=Object.values(out).find(f=>known(f.bytes));
    const summary=[alg,options.mode,globalThis.WorkspaceActionContracts?.actions[action]||action].filter(Boolean).join(' · ');
    return {title:catalog.title,summary,state,historical:!!record?.historical,stateLabel:record?.historical?`保存时记录 · ${state==='incomplete'?'未完成':states[state]||state}`:states[state]||states.draft,overview:guide?.overview||catalog.overview,inputs,outputs,unused,
      guide,current:paragraphs,formulas,theory:guide?.paragraphs||catalog.paragraphs,boundaries, references:guide?.references||catalog.references,error:record?.error||null,
      calculation:globalThis.WorkspaceLearningCalculation?.build(context,record)||null,
      trace:record&&sameAction&&!record.changed&&['returned','failed','cancelled'].includes(state)?record.trace||[]:[],
      traceOmitted:record&&sameAction&&!record.changed&&['returned','failed','cancelled'].includes(state)?record.traceOmitted||0:0,
      traceOmittedAtLeast:!!record?.traceOmittedAtLeast,
      traceOmissionReasons:Array.isArray(record?.traceOmissionReasons)?record.traceOmissionReasons:[],
      arrow:fresh&&!record.pendingPublication&&known(inputSource?.bytes)&&known(outputSource?.bytes)?`${inputSource.bytes}字节 → ${outputSource.bytes}字节`:'',
      outputNote:fresh?(record.pendingPublication?'结果正在写入页面。':learned?'以下材料来自本次执行。':'本次执行已返回，具体结论见上方结果区。'):'',
      returnFacts:fresh?record.returnFacts||[]:[],
      previous:record&&(['stale','edited'].includes(state)||record.changed)?{action:record.action,options:record.options,inputFacts:record.inputFacts,outputFacts:record.outputFacts,trace:record.trace||[],traceOmitted:record.traceOmitted||0,traceOmittedAtLeast:!!record.traceOmittedAtLeast}:null};
  }
  globalThis.WorkspaceLearningCore=Object.freeze({version:1,byteFact,textFact,explain,hashSizes,hashBlock,states,previewBytes});
})();
