/* Existing PRF/KDF/password/point tools: strict parameter meaning, no substitute
 * cipher or signature engine. RFC 5869, RFC 7296, RFC 8018, RFC 7292. */
(() => {
  'use strict';
  const fail = (message, fieldId) => { throw Object.assign(Error(message), { fieldId }); };
  const integer = (value, fallback, min, max, fieldId) => {
    if (value != null && !['string','number'].includes(typeof(value))) fail('整数参数须为十进制文本或安全整数，未隐式转换数组/对象。', fieldId);
    const s = String(value ?? '').trim(), n = s === '' ? fallback : /^\d+$/.test(s) ? Number(s) : NaN;
    if (!Number.isSafeInteger(n) || n < min || n > max) fail(`需要${min}至${max}的十进制整数；未自动修改参数。`, fieldId);
    return n;
  };
  const copy = (value, fieldId) => {
    if (!(value instanceof Uint8Array)) fail('需要完整字节材料。', fieldId);
    return new Uint8Array(value);
  };
  const hashBytes = Object.freeze({ MD5:16, 'SHA-1':20, 'SHA-224':28, 'SHA-256':32, 'SHA-384':48, 'SHA-512':64, SM3:32 });
  const hashFor = algorithm => {
    const m = /(?:^|-)(MD5|SHA-?1|SHA-?224|SHA-?256|SHA-?384|SHA-?512|SM3)$/.exec(algorithm);
    if (!m) fail('未识别的派生摘要算法，未回退到其他算法。', 'algorithm');
    return m[1].replace(/^SHA-?(\d+)$/, 'SHA-$1');
  };
  function spec(pageId, algorithm) {
    if (pageId === 'prf') {
      if (algorithm === 'TLS-PRF-MD5-SHA1') return { kind:'tls-legacy', hash:'MD5-SHA1', inputs:['secret','seed'], options:['length','label'] };
      if (/^TLS-PRF-/.test(algorithm)) return { kind:'tls-prf', hash:hashFor(algorithm), inputs:['secret','seed'], options:['length','label'] };
      if (/^IKEv2-PRF\+-/.test(algorithm)) return { kind:'ike-plus', hash:hashFor(algorithm), inputs:['secret','seed'], options:['length'] };
      if (/^IKEv2-PRF-/.test(algorithm)) return { kind:'ike-prf', hash:hashFor(algorithm), inputs:['secret','seed'], options:[], fixed:hashBytes[hashFor(algorithm)] };
    }
    if (pageId === 'kdf') {
      if (/PBKDF2/.test(algorithm)) return { kind:'pbkdf2', hash:hashFor(algorithm), inputs:['secret','salt'], options:['length','iterations'] };
      if (/^HKDF-/.test(algorithm)) return { kind:'hkdf', hash:hashFor(algorithm), inputs:['secret','salt','info'], options:['length'] };
      if (algorithm === 'SM3' || /^SM2(?:-|$)/.test(algorithm)) return { kind:'sm2', hash:'SM3', inputs:['secret','info'], options:['length'] };
      if (/^X9\.63-/.test(algorithm)) return { kind:'x963', hash:hashFor(algorithm), inputs:['secret','info'], options:['length'] };
      if (/^ConcatKDF-/.test(algorithm)) return { kind:'concat', hash:hashFor(algorithm), inputs:['secret','info'], options:['length'] };
    }
    if (pageId === 'password-kdf') {
      if (algorithm === 'PKCS#12-PBE-SHA1') return { kind:'pkcs12', hash:'SHA-1', inputs:['key','salt'], options:['length','iterations','pkcs12Purpose'] };
      if (/^PBKDF1-(?:MD5|SHA-?1)$/.test(algorithm)) return { kind:'pbkdf1', hash:hashFor(algorithm), inputs:['key','salt'], options:['length','iterations'], maximum:hashBytes[hashFor(algorithm)] };
      if (/^PBKDF2-/.test(algorithm)) return { kind:'pbkdf2', hash:hashFor(algorithm), inputs:['key','salt'], options:['length','iterations'] };
    }
    fail('当前派生配置没有明确的执行规则，未生成替代结果。', 'algorithm');
  }
  const digestLength = hash => {
    if (typeof hash !== 'string' || !Object.hasOwn(hashBytes,hash)) fail('派生摘要算法没有明确长度，未调用替代算法。','algorithm');
    return hashBytes[hash];
  };
  const outputBytes = (value, length) => {
    if (!(value instanceof Uint8Array) || value.length !== length) fail('派生输出类型或长度与所选配置不一致，未采用结果。','result');
    return new Uint8Array(value);
  };
  hkdfBytes = async (hash, ikm, salt, info, length, current = () => {}, trace = null) => {
    const size = digestLength(hash), wanted = integer(length, undefined, 0, size * 255, 'length');
    const input = copy(ikm,'secret'), actualSalt = copy(salt,'salt'), context = copy(info,'info');
    current();
    // RFC5869 Extract, then bounded Expand. Use the existing HMAC primitive;
    // a backend's returned length must never redefine HashLen or loop progress.
    const prk = outputBytes(await hmacDigestBytes(hash,actualSalt.length ? actualSalt : new Uint8Array(size),input),size);
    current();
    try { cryptoLearningStep(trace,"HKDF 提取","PRK = HMAC(salt, IKM)","盐为空时使用 HashLen 个零字节；PRK 是扩展阶段的密钥。",[{label:"有效盐",bytes:actualSalt.length?actualSalt:new Uint8Array(size)},{label:"PRK（敏感）",bytes:prk}]); } catch {}
    const out = new Uint8Array(wanted); let previous = new Uint8Array();
    for (let i = 1, offset = 0; i <= Math.ceil(wanted/size); i++) {
      current();
      previous = outputBytes(await hmacDigestBytes(hash,prk.slice(),concatByteArrays([previous,context,new Uint8Array([i])])),size);
      try { cryptoLearningStep(trace,`HKDF 扩展第 ${i} 块`,"T(0)=空；T(i)=HMAC(PRK,T(i−1)||info||byte(i))","每块依赖上一输出块；连接后截取所需长度。",[{label:"info",bytes:context},{label:"计数器",bytes:new Uint8Array([i])},{label:"T(i)",bytes:previous}]); } catch {}
      current(); const count = Math.min(size,wanted-offset); out.set(previous.subarray(0,count),offset); offset += count;
      if (i % 16 === 0) { await new Promise(resolve => setTimeout(resolve,0)); current(); }
    }
    current(); return out;
  };
  async function prfPlus(hash, key, seed, length, current = () => {}, trace = null) {
    const size = digestLength(hash), wanted = integer(length, undefined, 1, 255 * size, 'length');
    const k = copy(key,'secret'), s = copy(seed,'seed'), out = new Uint8Array(wanted);
    let previous = new Uint8Array(), offset = 0;
    // Bound the iteration count independently of returned data. An empty or
    // short PRF output must not stall progress or alter the RFC7296 recurrence.
    for (let i = 1; i <= Math.ceil(wanted / size); i++) {
      current();
      previous = outputBytes(await hmacDigestBytes(hash,k.slice(),concatByteArrays([previous,s,new Uint8Array([i])])),size);
      current();
      try { cryptoLearningStep(trace,`IKEv2 PRF+ 第 ${i} 块`,"T1=prf(K,S||01)；Ti=prf(K,T(i−1)||S||byte(i))","PRF+ 依次反馈上一块，使用单字节计数器；最多 255 块。",[{label:"seed",bytes:s},{label:"计数器",bytes:new Uint8Array([i])},{label:"Ti",bytes:previous}]); } catch {}
      const count = Math.min(size,wanted-offset); out.set(previous.subarray(0,count),offset); offset += count;
      if (i % 16 === 0) { await new Promise(resolve => setTimeout(resolve,0)); current(); }
    }
    current(); return out;
  }
  async function execute(pageId, algorithm, values, options = {}, current = () => {}, trace = null) {
    const s = spec(pageId, algorithm), v = {};
    for (const id of s.inputs) v[id] = copy(values[id] ?? new Uint8Array(), id);
    const length = s.fixed || integer(options.length, s.maximum || (pageId === 'prf' ? 48 : 32), 1, Math.min(4096,s.maximum || 4096), 'length');
    const rounds = s.options.includes('iterations') ? integer(options.iterations, pageId === 'password-kdf' ? 1024 : 10000, 1, 1000000, 'iterations') : undefined;
    try { cryptoLearningStep(trace,"派生参数","DK = KDF(输入材料, 参数)","以下是本次实际采用的算法、输出长度与迭代参数。",[{label:"算法",text:algorithm},{label:"输出字节数",text:String(length)},...(rounds===undefined?[]:[{label:"迭代次数",text:String(rounds)}])]); } catch {}
    current(); let out;
    if (s.kind === 'ike-prf') out = await hmacDigestBytes(s.hash,v.secret,v.seed,trace);
    else if (s.kind === 'ike-plus') out = await prfPlus(s.hash,v.secret,v.seed,length,current,trace);
    else if (s.kind === 'tls-prf') out = await hmacPrfBytes(s.hash,v.secret,v.seed,String(options.label ?? ''),length,trace);
    else if (s.kind === 'tls-legacy') out = await tlsLegacyPrfBytes(v.secret,String(options.label ?? ''),v.seed,length,trace);
    else if (s.kind === 'hkdf') out = await hkdfBytes(s.hash,v.secret,v.salt,v.info,length,current,trace);
    else if (s.kind === 'pbkdf2') out = await pbkdf2HmacBytes(s.hash,v.secret ?? v.key,v.salt,rounds,length,trace);
    else if (s.kind === 'pbkdf1') {
      if (v.salt.length !== 8) fail('标准PBKDF1的Salt需要8字节。','salt');
      out = await pbkdf1Bytes(s.hash,v.key,v.salt,rounds,length,trace);
    } else if (s.kind === 'pkcs12') {
      const purpose = integer(options.pkcs12Purpose,1,1,3,'pkcs12Purpose');
      out = await pkcs12PbeSha1Bytes(v.key,v.salt,rounds,length,purpose,trace);
    } else if (s.kind === 'sm2') out = sm2Kdf(concatByteArrays([v.secret,v.info]),length,trace);
    else if (s.kind === 'x963') out = await x963KdfBytes(s.hash,v.secret,v.info,length,trace);
    else if (s.kind === 'concat') out = await concatKdfBytes(s.hash,v.secret,v.info,length,trace);
    const result = outputBytes(out,length); current();
    return result;
  }
  // null is the group's identity for arithmetic, not an accepted public-key encoding.
  isPointOnCurve = (point, curve) => point === null || point === undefined ? true :
    !!curve && typeof point.x === 'bigint' && typeof point.y === 'bigint' &&
    point.x >= 0n && point.x < curve.p && point.y >= 0n && point.y < curve.p &&
    mod(point.y * point.y - point.x * point.x * point.x - curve.a * point.x - curve.b,curve.p) === 0n;
  parsePoint = (value, format, curve) => {
    const raw = String(value ?? '').trim();
    if (!raw || raw.length > 8192 || !curve || !Number.isInteger(curve.size)) fail('需要大小合理的完整曲线点编码。','point');
    const compact = raw.replace(/\s+/g,'').replace(/^0x/i,'');
    let point;
    // An explicitly selected coordinate format wins over compact Hex appearance.
    if (String(format).includes('十六进制') || (!String(format).includes('坐标') && /^[0-9a-f]+$/i.test(compact))) {
      if (!/^[0-9a-f]+$/i.test(compact)) fail('点编码包含非法十六进制字符。','point');
      if (compact.startsWith('04') && compact.length === 2 + 4 * curve.size) {
        point = { x:BigInt('0x' + compact.slice(2,2+2*curve.size)), y:BigInt('0x' + compact.slice(2+2*curve.size)) };
      } else if (/^0[23]/.test(compact) && compact.length === 2 + 2 * curve.size) {
        const x = BigInt('0x' + compact.slice(2));
        if (x >= curve.p) fail('X坐标必须小于域模数p，未自动取模。','point');
        let y = modSqrt(mod(x*x*x+curve.a*x+curve.b,curve.p),curve.p);
        if ((y & 1n) !== BigInt(compact[1] === '3')) y = curve.p - y;
        point = { x,y };
      } else fail(`点长度或前缀与${curve.name}不匹配。`,'point');
    } else {
      let text = raw;
      if ((text[0] === '(' && text.at(-1) === ')') || (text[0] === '[' && text.at(-1) === ']')) text = text.slice(1,-1).trim();
      const digit = '(?:0x)?([0-9a-f]+)';
      const labeled = new RegExp('^\\s*x\\s*[:=]\\s*'+digit+'(?:\\s*[,;，；]\\s*|\\s+)y\\s*[:=]\\s*'+digit+'\\s*$','i');
      const pair = new RegExp('^\\s*'+digit+'(?:\\s*[,;，；]\\s*|\\s+)'+digit+'\\s*$','i');
      const m = labeled.exec(text) || pair.exec(text);
      if (!m) fail('坐标模式仅接受完整的两项Hex坐标，例如X:00;Y:01；不能包含第三项或其他文本。','point');
      point = { x:BigInt('0x'+m[1]), y:BigInt('0x'+m[2]) };
    }
    if (!isPointOnCurve(point,curve)) fail('坐标必须满足0≤X,Y<p且位于所选曲线上；未自动取模或忽略数据。','point');
    return point;
  };
  // Remaining mathematical pages reuse the original arithmetic/EC functions.
  // Closed KDF and point parsing code above is intentionally byte-unchanged.
  // User-input boundary only: fixed-width X||Y is not a SEC1 encoding.
  // Keep parsePoint strict for certificate/SPKI/SEC1 and protocol containers.
  // Check the complete width BEFORE looking at the first coordinate byte:
  // a raw X may legitimately start with 02, 03, 04 or 30.
  function parseInputPoint(value, format, curve, fieldId = 'point') {
    if (typeof value !== 'string' || value.length > 8192 || !curve || !Number.isInteger(curve.size) || curve.size < 1)
      fail('需要大小合理的完整曲线点输入。',fieldId);
    try {
      if (String(format).includes('坐标')) return parsePoint(value,format,curve);
      let text = value;
      if (String(format).includes('Base64')) text = bytesToHex(bytesFromValue(value,format));
      const compact = text.replace(/\s+/g,'').replace(/^0x/i,'');
      const raw = /^[0-9a-f]+$/i.test(compact) && compact.length === 4 * curve.size;
      return parsePoint(raw ? '04' + compact : compact,'十六进制',curve);
    } catch(error) { error.fieldId=fieldId; throw error; }
  }
  function pointInputResult(pageId, action) {
    const trace=typeof cryptoLearningContext==='function'?cryptoLearningContext(['point-op','point-compress']):null;
    const observe=trace&&typeof cryptoInternalBound==='function'?cryptoInternalBound(trace):null;
    const name=activeOption('curve')||'SM2P256V1';
    if(typeof EC_CURVES==='undefined'||!Object.hasOwn(EC_CURVES,name)) fail('未支持的曲线；不会使用SM2曲线代替。','curve');
    const curve=EC_CURVES[name];
    const read=id=>parseInputPoint(fieldValue(id),getActiveSegment(fieldById(id)),curve,id);
    if(pageId==='point-compress') {
      if(!['compress','decompress'].includes(action)) fail('请选择压缩或解压操作。','operation');
      const source=action==='compress'?'point':String(fieldValue('pointQ')||'').trim()?'pointQ':'point';
      const point=read(source), destination=action==='compress'?'pointQ':'point';
      const value=action==='compress'?pointToCompressed(point,curve):pointToUncompressed(point,curve);
      // All decoding/validation completes before changing any result or view.
      if(typeof setFieldFormatIfAvailable==='function') setFieldFormatIfAvailable(destination,'十六进制');
      if(typeof cryptoLearningStep==='function')cryptoLearningStep(trace,action==='compress'?'压缩本次公钥点':'还原本次公钥点',action==='compress'?'Q = (y mod 2 = 0 ? 02 : 03) || I2OSP(x, 坐标字节数)':'y² = x³ + ax + b (mod p)；依据 02/03 选择偶/奇根；输出 04 || X || Y','X/Y来自本次原解析器实际返回的点，结果来自本次原编码器。求根内部迭代未暴露，不为学习区重新求点；原输入表示与完整输出分别保留。',[{label:'曲线',text:curve.name},{label:'实际采用的原输入',text:fieldValue(source)},{label:'坐标宽度（字节）',text:String(curve.size)},{label:'实际 x（Hex）',text:point.x.toString(16).padStart(curve.size*2,'0')},{label:'实际 y（Hex）',text:point.y.toString(16).padStart(curve.size*2,'0')},{label:action==='compress'?'压缩结果（Hex）':'未压缩结果（Hex）',text:value}]);
      // Use the existing dispatcher publication so the lesson can first bind
      // the exact returned destination. Early writes are input changes on the
      // legacy same-field decompression fallback and cannot prove ownership.
      return {fieldId:destination,value,statusMessage:action==='compress'?'压缩公钥完成：结果已写入压缩公钥输入框。':'解压公钥完成：结果已写入未压缩公钥输入框。'};
    }
    const op=mathValidate('point-op',action), point=read('point');
    const rows=[`曲线：${curve.name}`,...formatPointResult('输入点P',point,curve)];
    if(typeof cryptoLearningStep==='function')cryptoLearningStep(trace,'读取本次曲线点','0≤x,y<p；y² ≡ x³+ax+b (mod p)','原解析器已核对坐标范围和曲线合法性。下列是同一次解析得到的真实点；未额外重算方程两侧冒充解析器内部状态。',[{label:'曲线',text:curve.name},{label:'p（Hex）',text:curve.p.toString(16)},{label:'a（Hex）',text:curve.a.toString(16)},{label:'b（Hex）',text:curve.b.toString(16)},{label:'P.x（Hex）',text:point.x.toString(16)},{label:'P.y（Hex）',text:point.y.toString(16)}]);
    if(op==='合法性检查') rows.push('结论：点在所选曲线上。');
    else {
      let result, label;
      if(op==='点加') { result=pointAdd(point,read('pointQ'),curve,observe); label='P + Q'; }
      else if(op==='倍点') { result=pointAdd(point,point,curve,observe); label='2P'; }
      else { result=pointMultiply(point,mathRead('pointQ'),curve,observe); label='kP'; }
      rows.push(...formatPointResult(label,result,curve));
    }
    return rows.join('\n');
  }
  if(typeof computePointToolResult==='function') {
    const oldPointTool=computePointToolResult;
    computePointToolResult=function(pageId,action) {
      return ['point-op','point-compress'].includes(pageId)?pointInputResult(pageId,action):oldPointTool.apply(this,arguments);
    };
  }
  const mathIds = new Set(['big-number','mod','logic','point-op']);
  const mathOperations = Object.freeze({
    'big-number':Object.freeze(['加','减','乘','除','比较']),
    mod:Object.freeze(['A mod N','A^E mod N','求逆']),
    logic:Object.freeze(['AND','OR','XOR','NOT A','左移','右移']),
    'point-op':Object.freeze(['合法性检查','点加','倍点','点乘'])
  });
  const mathPage = () => typeof state !== 'undefined' ? state.activePage : '';
  function mathInteger(value, format, fieldId) {
    if (typeof value !== 'string' || !['十进制','十六进制'].includes(format)) fail('整数需要文本和明确的十进制/十六进制；未猜测进制。',fieldId);
    // Preserve documented 0x literals and existing whitespace grouping.
    // Parse magnitude first: the JS constructor does not accept -0xff.
    const match=/^([+-]?)(.*)$/.exec(value.replace(/\s+/g,''));
    const sign=match[1]==='-'?-1n:1n;
    let digits=match[2], hex=/^0x/i.test(digits)||format==='十六进制';
    if (/^0x/i.test(digits)) digits=digits.slice(2);
    if (!(hex?/^[0-9a-f]+$/i:/^\d+$/).test(digits)) fail('请输入完整有符号整数；不接受小数、指数或未声明的进制前缀。',fieldId);
    return sign*BigInt(hex?'0x'+digits:digits);
  }
  const mathRead = id => mathInteger(fieldValue(id),getActiveSegment(fieldById(id)),id);
  function mathFormat(value) {
    if (typeof value !== 'bigint') fail('数学结果不是完整整数。','result');
    return `十进制：${value}\n十六进制：${value<0n?'-':''}0x${(value<0n?-value:value).toString(16)}`;
  }
  // Apply the numeric contract only on these mathematical pages, not to keys,
  // signatures, other numeric tools or already verified KDF calculations.
  if (typeof parseBigIntField === 'function') {
    const old=parseBigIntField;
    parseBigIntField=function(id){return mathIds.has(mathPage())?mathRead(id):old.apply(this,arguments);};
  }
  if (typeof parseScalar === 'function') {
    const old=parseScalar;
    parseScalar=function(value,format){return mathPage()==='point-op'?mathInteger(value,format,'pointQ'):old.apply(this,arguments);};
  }
  if (typeof formatBigIntResult === 'function') {
    const old=formatBigIntResult;
    formatBigIntResult=function(value){return mathIds.has(mathPage())?mathFormat(value):old.apply(this,arguments);};
  }
  const legacyMath = {
    'big-number':typeof computeBigNumberResult==='function'?computeBigNumberResult:null,
    mod:typeof computeModResult==='function'?computeModResult:null,
    logic:typeof computeLogicResult==='function'?computeLogicResult:null,
    'point-op':typeof computePointToolResult==='function'?computePointToolResult:null
  };
  function mathValidate(id,action) {
    if (!mathIds.has(id)) fail('未登记的数学页面。','operation');
    if (!(id==='point-op'?['process','verify']:['calculate']).includes(action)) fail('当前数学页面不支持该操作。','operation');
    const op=activeOption('operation')||mathOperations[id][0];
    if (!mathOperations[id].includes(op)) fail('未识别的运算，未回退到其他公式。','operation');
    if (id==='point-op') {
      const name=activeOption('curve')||'SM2P256V1';
      if (typeof EC_CURVES==='undefined'||!Object.hasOwn(EC_CURVES,name)) fail('未支持的曲线；不会使用SM2曲线代替。','curve');
      const curve=EC_CURVES[name];
      try { parseInputPoint(fieldValue('point'),getActiveSegment(fieldById('point')),curve); }
      catch(e){e.fieldId='point';throw e;}
      if(op==='点加') {
        if(getActiveSegment(fieldById('pointQ'))!=='十六进制') fail('点加Q需要Hex点编码；十进制选项仅用于点乘标量。','pointQ');
        try{parseInputPoint(fieldValue('pointQ'),'十六进制',curve,'pointQ');}catch(e){e.fieldId='pointQ';throw e;}
      } else if(op==='点乘'&&mathRead('pointQ')<0n) fail('标量k不能为负数。','pointQ');
      return op;
    }
    mathRead('numberA');
    if(id==='big-number') {const b=mathRead('numberB');if(op==='除'&&b===0n)fail('除数不能为0。','numberB');}
    if(id==='mod') {
      if(mathRead('modulus')<=0n)fail('模数N必须大于0。','modulus');
      if(op==='A^E mod N'&&mathRead('exponent')<0n)fail('模幂不接受负指数；需要逆元时请选择求逆。','exponent');
    }
    if(id==='logic'&&op!=='NOT A') {
      const b=mathRead('numberB');
      if(['左移','右移'].includes(op)&&(b<0n||b>65536n))fail('移位位数必须为0至65536；不以负数反向移位或截断。','numberB');
    }
    return op;
  }
  function mathCompute(id,action) {
    if(mathPage()!==id)fail('当前页面与数学任务不一致。','operation');
    const op=mathValidate(id,action);
    if(!legacyMath[id])fail('原数学实现未加载，未返回替代结果。','result');
    // NOT uses A only; do not parse stale B retained from another operation.
    if(id==='logic'&&op==='NOT A'){
      const a=mathRead('numberA'),result=~a;
      try { const trace=typeof cryptoLearningContext==='function'?cryptoLearningContext([id]):null;cryptoLearningStep(trace,'整数按位取反','R = ~A = −A−1','有符号 BigInt 取反没有固定字节宽度。',[{label:'A',text:mathFormat(a)},{label:'R',text:mathFormat(result)}]); } catch {}
      return mathFormat(result);
    }
    return id==='point-op'?legacyMath[id](id,action):legacyMath[id]();
  }
  const math=Object.freeze({ids:Object.freeze([...mathIds]),operations:mathOperations,integer:mathInteger,format:mathFormat,validate:mathValidate,compute:mathCompute,maxShift:65536});

  globalThis.WorkspaceParameterTools = Object.freeze({ integer,spec,execute,prfPlus,hashBytes,math,parseInputPoint });
})();
