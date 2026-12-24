/* Exact byte/parameter contracts for the existing MAC, GCM, CCM, hash and
 * stream pages. Load after app.js and workspace-block-cipher.js.
 * No replacement for the native ZUC/SM9 backend; block/hash primitives are reused.
 */
(() => {
  'use strict';
  const TAGS = Object.freeze([4, 8, 12, 13, 14, 15, 16]);
  const MAX_BYTES = 16 * 1024 * 1024, MAX_IV_BYTES = 65536;
  const fail = (message, fieldId) => Object.assign(Error(message), { fieldId });
  const passive = callback => payload => { try { callback?.(payload); } catch { /* Learning cannot change cryptographic execution. */ } };
  function integer(value, { min = 0, max = Number.MAX_SAFE_INTEGER, fallback, id = 'iterations', label = '参数' } = {}) {
    const text = String(value ?? '').trim();
    if (!text && fallback !== undefined) return fallback;
    if (!/^[0-9]+$/.test(text) || text.length > 32) throw fail(`${label}必须是${min}至${max}之间的十进制整数。`, id);
    const n = Number(text);
    if (!Number.isSafeInteger(n) || n < min || n > max) throw fail(`${label}必须在${min}至${max}之间；未截断或改写。`, id);
    return n;
  }
  function byteArray(value, id, max = MAX_BYTES) {
    if (!(value instanceof Uint8Array) || value.length > max) throw fail(`${id}需要大小未超限的字节数据。`, id);
    return new Uint8Array(value);
  }
  function keyCheck(value, allowed, id) {
    const out = byteArray(value, id, 65536);
    if (!allowed.includes(out.length)) throw fail(`${id === 'key' ? '密钥' : id.toUpperCase()}需要${allowed.join('/')}字节，当前${out.length}字节。`, id);
    return out;
  }
  function macKeys(algorithm, values) {
    const allowed = ['SM4-CMAC', 'AES-CMAC', 'CBC-MAC', 'EMAC', 'ANSI-retail-MAC', 'MacDES'];
    if (!allowed.includes(algorithm)) throw fail('未知MAC配置，未切换为其他算法。', 'algorithm');
    const sizes = algorithm === 'SM4-CMAC' ? [16] : algorithm === 'ANSI-retail-MAC' ? [8] : algorithm === 'MacDES' ? [8,16,24] : [16,24,32];
    const out = { key: keyCheck(values.key, sizes, 'key') };
    if (algorithm === 'EMAC' || algorithm === 'ANSI-retail-MAC') out.key2 = keyCheck(values.key2, sizes, 'key2');
    if (algorithm === 'ANSI-retail-MAC' && values.key3 !== undefined && values.key3.length) out.key3 = keyCheck(values.key3, [8], 'key3');
    return out;
  }
  function macPadding(message, padding, size) {
    if (![8,16].includes(size)) throw Error('MAC分组长度只支持8或16字节。');
    if (padding === 'NoPadding') return requireBlockMultiple(message, size, 'MAC');
    const names = typeof macPaddingOptions === 'undefined' ? [] : macPaddingOptions;
    const index = names.indexOf(padding);
    const method = index >= 0 ? index + 2 : ({'C.2':2,'C.3':3,'C.4':4})[padding];
    if (method === 2) return applyBlockPadding(message, 'PKCS7', size);
    if (method === 3) return applyBlockPadding(message, 'ISO7816-4', size);
    if (method !== 4) throw fail('请选择明确的MAC填充方式；未退回默认填充。', 'padding');
    // GB/T 17964 C.4: bit-length block, message, zero padding. An empty
    // message uses one zero message block, matching gmsm's byte-oriented profile.
    const out = new Uint8Array(size + Math.max(size, Math.ceil(message.length / size) * size));
    out.set(lengthBlockForMac(message.length, size)); out.set(message, size);
    return out;
  }
  applyMacPadding = macPadding;
  async function mac(algorithm, values, message, padding, iv, checkpoint = () => {}, learningStep) {
    const step=passive(learningStep);
    const k = macKeys(algorithm, values), input = byteArray(message, 'input');
    const blockSize = ['ANSI-retail-MAC','MacDES'].includes(algorithm) ? 8 : 16;
    // CBC-derived modes may have a caller-supplied IV. Own it before the first
    // callback/key setup await; unused IV fields of other modes stay unused.
    const initial = ['CBC-MAC','MacDES'].includes(algorithm) && iv !== undefined
      ? keyCheck(iv, [blockSize], 'iv') : undefined;
    const exact = value => {
      if (!(value instanceof Uint8Array) || value.length !== blockSize)
        throw fail(`MAC分组引擎必须返回完整${blockSize}字节，未采用结果。`, 'result');
      return new Uint8Array(value);
    };
    const cipher = async (alg, key) => {
      checkpoint();
      const c = await createBlockCipher(alg, key); checkpoint();
      if (!c || c.blockSize !== blockSize || typeof c.encryptBlock !== 'function' || typeof c.decryptBlock !== 'function')
        throw fail('MAC分组引擎与所选算法的分组长度或接口不一致。', 'result');
      if (typeof learningStep === 'function') c.learningStep = step;
      let calls = 0;
      const wrap = method => async block => {
        if (++calls % 256 === 0) { await new Promise(r => setTimeout(r, 0)); }
        checkpoint();
        // Backends can reuse their output buffers: copy before callbacks or
        // the next block, and never let a short block redefine the tag length.
        const out = exact(await c[method](new Uint8Array(block)));
        step({title:`${alg} ${method==='encryptBlock'?'加密':'解密'}分组`,formula:method==='encryptBlock'?'Y = E_K(X)':'Y = D_K(X)',principle:'此值来自当前MAC实际调用的分组密码原语。分组密码内部轮状态由所用引擎决定。',values:[{label:'输入分组 X',bytes:block},{label:'输出分组 Y',bytes:out}]});
        checkpoint(); return out;
      };
      return { blockSize:c.blockSize, encryptBlock:wrap('encryptBlock'), decryptBlock:wrap('decryptBlock'),learningStep:step };
    };
    checkpoint(); let result;
    if (algorithm === 'EMAC') {
      const c1 = await cipher(`AES-${k.key.length*8}`, k.key), c2 = await cipher(`AES-${k.key2.length*8}`, k.key2);
      result = await c2.encryptBlock(await computeCbcMac(c1, input, padding));
    } else if (algorithm === 'ANSI-retail-MAC') {
      const c1 = await cipher('DES', k.key), c2 = await cipher('DES', k.key2), c3 = await cipher('DES', k.key3 || k.key);
      result = await c3.encryptBlock(await c2.decryptBlock(await computeCbcMacRaw(c1, macPadding(input, padding, 8))));
    } else {
      const name = algorithm === 'SM4-CMAC' ? 'SM4' : algorithm === 'MacDES' ? (k.key.length === 8 ? 'DES' : '3DES') : `AES-${k.key.length*8}`;
      const c = await cipher(name, k.key);
      result = algorithm.endsWith('CMAC') ? await computeCmac(c, input) : await computeCbcMac(c, input, padding, initial);
    }
    const out = exact(result); checkpoint();
    step({title:`${algorithm}完整MAC`,formula:'完整MAC = 最后一级分组处理结果',principle:'页面可在此完整结果上按所选长度截取。',values:[{label:'完整MAC',bytes:out}]});
    return out;
  }
  function unpackKeys(algorithm, material) {
    if (!(material instanceof Uint8Array)) return material;
    if (algorithm === 'EMAC') {
      if (![32,48,64].includes(material.length)) throw fail('打包EMAC密钥需要32/48/64字节；独立字段不得改变边界或退回CBC-MAC。', 'key');
      const half = material.length/2; return {key:material.slice(0,half),key2:material.slice(half)};
    }
    if (algorithm === 'ANSI-retail-MAC') {
      if (![16,24].includes(material.length)) throw fail('Retail-MAC打包密钥需要16/24字节。', 'key');
      return {key:material.slice(0,8),key2:material.slice(8,16),key3:material.slice(16)};
    }
    return {key:material};
  }
  computeEmac = async (material, message, padding) => mac('EMAC', unpackKeys('EMAC',material), message, padding);
  computeMacBytes = async (algorithm, material, message, padding, iv) => mac(algorithm, unpackKeys(algorithm,material), message, padding, iv);

  function gcmParameters(algorithm, values, decrypting = false) {
    const lengths = {'SM4':16,'AES-128':16,'AES-192':24,'AES-256':32};
    if (!Object.hasOwn(lengths, algorithm)) throw fail('请选择SM4或明确位数的AES。','algorithm');
    const key = keyCheck(values.key, [lengths[algorithm]], 'key'), iv = byteArray(values.iv, 'iv', MAX_IV_BYTES);
    if (!iv.length) throw fail('GCM需要非空IV。','iv');
    const input = byteArray(values.input,'input'), aad = byteArray(values.aad || new Uint8Array(),'aad');
    const tagLength = values.tagLength === undefined ? 16 : values.tagLength;
    if (!Number.isInteger(tagLength) || !TAGS.includes(tagLength)) throw fail('GCM Tag支持4/8/12/13/14/15/16字节。','tag');
    const tag = decrypting ? byteArray(values.tag,'tag',16) : null;
    if (tag && tag.length !== tagLength) throw fail(`Tag需要${tagLength}字节，当前${tag.length}字节。`,'tag');
    return {key,iv,input,aad,tagLength,tag};
  }
  // Guard existing internal SM4 entry points as well as the page adapter.
  const oldSeal = sm4GcmEncrypt, oldOpen = sm4GcmDecrypt;
  sm4GcmEncrypt = (key,iv,input,aad = new Uint8Array(),tagLength = 16) => {
    const p=gcmParameters('SM4',{key,iv,input,aad,tagLength}); return oldSeal(p.key,p.iv,p.input,p.aad,p.tagLength);
  };
  sm4GcmDecrypt = (key,iv,input,aad,tag) => {
    const p=gcmParameters('SM4',{key,iv,input,aad,tag,tagLength:tag?.length},true); return oldOpen(p.key,p.iv,p.input,p.aad,p.tag);
  };
  async function gcm(algorithm, values, action, checkpoint = () => {}, learningStep) {
    let shown=0,omitted=0;const reasons=[];
    const omit=(count,reason)=>{if(Number.isSafeInteger(count)&&count>0)omitted=Math.min(Number.MAX_SAFE_INTEGER,omitted+count);if(reason&&reasons.length<4&&!reasons.includes(reason))reasons.push(reason);};
    const wants=important=>{if(typeof learningStep!=='function'||shown>=(important?192:176))return false;try{return typeof learningStep.wantsStep!=='function'||learningStep.wantsStep(important)!==false;}catch{return false;}};
    const step=(payload,important=false)=>{
      if(typeof learningStep!=='function')return;
      if(payload&&Object.hasOwn(payload,'omittedSteps')){omit(payload.omittedSteps,payload.omissionReason);return;}
      if(!wants(important)){omit(1,'GCM实际步骤达到本次采集预算；计算仍完整执行。');return;}
      shown++;passive(learningStep)({...payload,values:(payload.values||[]).map(v=>v.bytes instanceof Uint8Array?{...v,bytes:new Uint8Array(v.bytes)}:{...v})});
    };
    // Allocate titles and byte snapshots only for steps that can be retained.
    // Omitted events are aggregated separately and never become fake steps.
    const emit=(build,important=false)=>{if(typeof learningStep!=='function')return;if(!wants(important)){omit(1,'GCM实际步骤达到本次采集预算；计算仍完整执行。');return;}try{step(build(),important);}catch{omit(1,'本步教学说明未能记录；原密码计算继续执行。');}};
    try {
    if (!['encrypt','decrypt'].includes(action)) throw Error('GCM操作无效。');
    const decrypting = action === 'decrypt', p = gcmParameters(algorithm, values, decrypting);
    const c = await createBlockCipher(algorithm,p.key); let work=0;
    if (!decrypting && typeof learningStep === 'function') c.learningStep = step;
    async function tick() { if (++work % 256 === 0) { await new Promise(r=>setTimeout(r,0)); checkpoint(); } }
    async function enc(block) {
      await tick();checkpoint();
      const value=await c.encryptBlock(new Uint8Array(block));
      if(!(value instanceof Uint8Array)||value.length!==16)throw fail('GCM分组引擎必须返回完整16字节，未采用结果。','result');
      const output=new Uint8Array(value);checkpoint();return output;
    }
    checkpoint(); const h = bytesToBigInt(await enc(new Uint8Array(16)));
    // app.js's final integer encoder defaults to minimal-width integers.
    // Every GHASH value is a fixed 128-bit field element, including leading 0s.
    emit(()=>({title:'生成GCM认证子密钥',formula:'H = E_K(0¹²⁸)',principle:'GHASH以此128位值作为有限域乘法因子。',values:[{label:'全零分组',bytes:new Uint8Array(16)},{label:'H',bytes:bigIntToBytes(h,16)}]}));
    async function hash(aad,text,label='AAD与密文') {
      let state=0n;
      let index=0;
      for(const [partIndex,part] of [aad,text].entries()) for(let offset=0;offset<part.length;offset+=16) {
        const block=new Uint8Array(16);block.set(part.subarray(offset,offset+16));
        const previous=state,mixed=state^bytesToBigInt(block);state=ghashMul(mixed,h);await tick();
        index++;emit(()=>({title:`${label} GHASH第${index}块`,formula:'Yᵢ = (Yᵢ₋₁ XOR Xᵢ) · H（GF(2¹²⁸)）',principle:`本块来自${partIndex?'消息/密文':'AAD'}，不足16字节的尾块补零；乘法按GCM规定的多项式约简。`,values:[{label:'前一状态 Y',bytes:bigIntToBytes(previous,16)},{label:'本块 X',bytes:block},{label:'异或结果',bytes:bigIntToBytes(mixed,16)},{label:'本块GHASH结果',bytes:bigIntToBytes(state,16)}]}));
      }
      const lengths=lengthBlock(aad.length,text.length),result=bigIntToBytes(ghashMul(state^bytesToBigInt(lengths),h),16);
      emit(()=>({title:`${label} GHASH长度块`,formula:'S = (Y XOR ([len(A)]₆₄ || [len(C)]₆₄)) · H',principle:'长度以位为单位，两个64位大端整数绑定AAD和数据的边界。',values:[{label:'末状态 Y',bytes:bigIntToBytes(state,16)},{label:'长度块',bytes:lengths},{label:'GHASH结果',bytes:result}]}),true);
      return result;
    }
    const j0=p.iv.length===12?concatByteArrays([p.iv,new Uint8Array([0,0,0,1])]):await hash(new Uint8Array(),p.iv,'IV');
    const tagMask=await enc(j0);
    emit(()=>({title:'生成初始计数块与Tag掩码',formula:p.iv.length===12?'J₀ = IV || 00000001；TagMask = E_K(J₀)':'J₀ = GHASH_H(IV及长度编码)；TagMask = E_K(J₀)',principle:'96位IV直接拼接；其它IV先经过GHASH。消息从inc32(J₀)开始。',values:[{label:'IV',bytes:p.iv},{label:'J₀',bytes:j0},{label:'TagMask',bytes:tagMask}]}));
    if(decrypting) {
      const expected=xorBytes(tagMask,await hash(p.aad,p.input)).slice(0,p.tagLength);
      const matched=constantTimeEqual(expected,p.tag);
      emit(()=>({title:'GCM鉴别标签比较',formula:'T = MSB_t(TagMask XOR GHASH_H(AAD,C))',principle:'先比较标签，只有一致才进行消息解密并发布明文。',values:[{label:'计算标签',bytes:expected},{label:'输入标签',bytes:p.tag},{label:'比较结果',text:matched?'一致':'不一致'}]}),true);
      if(!matched) throw fail('GCM鉴别失败：密钥、IV、AAD、密文或Tag不匹配。未返回明文。','tag');
      if (typeof learningStep === 'function') c.learningStep = step;
    }
    const out=new Uint8Array(p.input.length);let counter=incrementGcmCounter(j0);
    for(let offset=0;offset<p.input.length;offset+=16) {
      const mask=await enc(counter),n=Math.min(16,p.input.length-offset);
      for(let j=0;j<n;j++)out[offset+j]=p.input[offset+j]^mask[j];
      emit(()=>({title:`GCM计数器第${offset/16+1}块`,formula:'Sᵢ = E_K(counterᵢ)；输出ᵢ = 输入ᵢ XOR Sᵢ',principle:'计数器最低32位大端递增；最后一块只使用消息实际长度对应的密钥流。',values:[{label:'counter',bytes:counter},{label:'密钥流 S',bytes:mask},{label:'输入分组',bytes:p.input.subarray(offset,offset+n)},{label:'输出分组',bytes:out.subarray(offset,offset+n)}]}));
      counter=incrementGcmCounter(counter);
    }
    checkpoint();
    if(decrypting)return out;
    const tag=xorBytes(tagMask,await hash(p.aad,out)).slice(0,p.tagLength);checkpoint();
    emit(()=>({title:'生成GCM标签',formula:'T = MSB_t(TagMask XOR GHASH_H(AAD,C))',principle:'取最左侧t字节作为独立认证标签，标签不包含在密文长度里。',values:[{label:'t（字节）',text:String(p.tagLength)},{label:'Tag',bytes:tag}]}),true);
    return {ciphertext:out,tag};
    } finally {if(omitted&&typeof learningStep==='function')passive(learningStep)({omittedSteps:omitted,omissionReason:reasons.join('；')});}
  }

  // Preserve the existing Salsa20 rounds; accept exact 64-bit counters.
  salsa20Block = function salsa20Block64(key, nonce, counter, observe = null) {
  const state = new Uint32Array(16); state[0] = 0x61707865; state[5] = 0x3320646e; state[10] = 0x79622d32; state[15] = 0x6b206574;
  for (let index = 0; index < 4; index += 1) state[1 + index] = readU32LE(key, index * 4);
  for (let index = 0; index < 4; index += 1) state[11 + index] = readU32LE(key, 16 + index * 4);
  state[6] = readU32LE(nonce, 0); state[7] = readU32LE(nonce, 4); const counter64 = BigInt(counter);
  state[8] = Number(counter64 & 0xffffffffn); state[9] = Number((counter64 >> 32n) & 0xffffffffn);
  const x = new Uint32Array(state);
  if(observe)cryptoInternalStep(observe,'Salsa20 初始状态','State = constants、Key、Nonce、Counter 按规定位置排列','16个32位字以小端装入；计数器按实际64位值拆为两个字。',[{label:'初始16字',text:Array.from(state,v=>v.toString(16).padStart(8,'0')).join(' ')},{label:'64位计数器',text:counter64.toString()}]);
  for (let round = 0; round < 10; round += 1) {
    x[4] ^= rotateLeft32((x[0] + x[12]) >>> 0, 7); x[8] ^= rotateLeft32((x[4] + x[0]) >>> 0, 9); x[12] ^= rotateLeft32((x[8] + x[4]) >>> 0, 13); x[0] ^= rotateLeft32((x[12] + x[8]) >>> 0, 18);
    x[9] ^= rotateLeft32((x[5] + x[1]) >>> 0, 7); x[13] ^= rotateLeft32((x[9] + x[5]) >>> 0, 9); x[1] ^= rotateLeft32((x[13] + x[9]) >>> 0, 13); x[5] ^= rotateLeft32((x[1] + x[13]) >>> 0, 18);
    x[14] ^= rotateLeft32((x[10] + x[6]) >>> 0, 7); x[2] ^= rotateLeft32((x[14] + x[10]) >>> 0, 9); x[6] ^= rotateLeft32((x[2] + x[14]) >>> 0, 13); x[10] ^= rotateLeft32((x[6] + x[2]) >>> 0, 18);
    x[3] ^= rotateLeft32((x[15] + x[11]) >>> 0, 7); x[7] ^= rotateLeft32((x[3] + x[15]) >>> 0, 9); x[11] ^= rotateLeft32((x[7] + x[3]) >>> 0, 13); x[15] ^= rotateLeft32((x[11] + x[7]) >>> 0, 18);
    if(observe)cryptoInternalStep(observe,`Salsa20 第 ${round*2+1} 轮（列）`,'QR: b^=ROTL7(a+d); c^=ROTL9(b+a); d^=ROTL13(c+b); a^=ROTL18(d+c)','各组执行实际列轮，加法模2³²。',[{label:'列轮后16字',text:Array.from(x,v=>v.toString(16).padStart(8,'0')).join(' ')}]);
    x[1] ^= rotateLeft32((x[0] + x[3]) >>> 0, 7); x[2] ^= rotateLeft32((x[1] + x[0]) >>> 0, 9); x[3] ^= rotateLeft32((x[2] + x[1]) >>> 0, 13); x[0] ^= rotateLeft32((x[3] + x[2]) >>> 0, 18);
    x[6] ^= rotateLeft32((x[5] + x[4]) >>> 0, 7); x[7] ^= rotateLeft32((x[6] + x[5]) >>> 0, 9); x[4] ^= rotateLeft32((x[7] + x[6]) >>> 0, 13); x[5] ^= rotateLeft32((x[4] + x[7]) >>> 0, 18);
    x[11] ^= rotateLeft32((x[10] + x[9]) >>> 0, 7); x[8] ^= rotateLeft32((x[11] + x[10]) >>> 0, 9); x[9] ^= rotateLeft32((x[8] + x[11]) >>> 0, 13); x[10] ^= rotateLeft32((x[9] + x[8]) >>> 0, 18);
    x[12] ^= rotateLeft32((x[15] + x[14]) >>> 0, 7); x[13] ^= rotateLeft32((x[12] + x[15]) >>> 0, 9); x[14] ^= rotateLeft32((x[13] + x[12]) >>> 0, 13); x[15] ^= rotateLeft32((x[14] + x[13]) >>> 0, 18);
    if(observe)cryptoInternalStep(observe,`Salsa20 第 ${round*2+2} 轮（行）`,'各组行执行相同quarter-round','列轮与行轮合为一个双轮，共10次；没有额外重算。',[{label:'行轮后16字',text:Array.from(x,v=>v.toString(16).padStart(8,'0')).join(' ')}]);
  }
  const out = new Uint8Array(64); for (let index = 0; index < 16; index += 1) writeU32LE(out, index * 4, (x[index] + state[index]) >>> 0);
  if(observe)cryptoInternalStep(observe,'Salsa20 加回初始状态','Keystream = LE32(State₂₀ + State₀ mod 2³²)','逐字加回初值并按小端输出；末块只使用实际消息所需的字节。',[{label:'密钥流块',bytes:out}]);return out;
};

  function counterValue(value, algorithm) {
    const bits=algorithm==='ChaCha20'?32:64, text=String(value ?? '0').trim()||'0';
    if(!/^\d+$/.test(text)||text.length>20)throw fail('初始块计数器需要非负十进制整数。','streamCounter');
    const n=BigInt(text);if(n>=(1n<<BigInt(bits)))throw fail(`初始块计数器超出${bits}位范围。`,'streamCounter');
    return n;
  }
  async function stream(algorithm,key,iv,input,counter='0',checkpoint=()=>{},learningStep) {
    const step=passive(learningStep);
    if(!['RC4','ChaCha20','Salsa20'].includes(algorithm))throw fail('当前入口只处理RC4、ChaCha20或Salsa20。','algorithm');
    const data=byteArray(input,'input'), k=byteArray(key,'key',256), nonce=algorithm==='RC4'?new Uint8Array():byteArray(iv,'iv',12);
    if(algorithm==='RC4'?k.length<1:k.length!==32)throw fail(algorithm==='RC4'?'RC4 Key需要1至256字节。':'Key需要32字节。','key');
    if(algorithm!=='RC4'&&nonce.length!==(algorithm==='ChaCha20'?12:8))throw fail(`${algorithm} Nonce需要${algorithm==='ChaCha20'?12:8}字节。`,'iv');
    const start=algorithm==='RC4'?0n:counterValue(counter,algorithm), blocks=BigInt(Math.ceil(data.length/64));
    if(algorithm!=='RC4'&&start+blocks>(1n<<BigInt(algorithm==='ChaCha20'?32:64)))throw fail('消息将越过计数器上限；未回绕或产生重复密钥流。','streamCounter');
    const out=new Uint8Array(data.length);checkpoint();
    if(algorithm==='RC4') {
      // Identical KSA/PRGA, chunked only to preserve cancellation/UI response.
      const s=Uint8Array.from({length:256},(_,i)=>i);let j=0,i=0;
      for(let n=0;n<256;n++){j=(j+s[n]+k[n%k.length])&255;[s[n],s[j]]=[s[j],s[n]];}
      step({title:'RC4密钥调度完成',formula:'j = (j + S[i] + K[i mod keyLength]) mod 256；交换S[i],S[j]',principle:'从0至255的置换表开始，按密钥执行256次交换，得到实际KSA状态。',values:[{label:'KSA后的S表（索引0至255）',bytes:s}]});
      j=0;
      const indicesI=new Uint8Array(64),indicesJ=new Uint8Array(64),selectedI=new Uint8Array(64),selectedJ=new Uint8Array(64),streamBytes=new Uint8Array(64);
      for(let n=0;n<data.length;n++) {
        i=(i+1)&255;j=(j+s[i])&255;[s[i],s[j]]=[s[j],s[i]];out[n]=data[n]^s[(s[i]+s[j])&255];
        const slot=n%64;indicesI[slot]=i;indicesJ[slot]=j;selectedI[slot]=s[i];selectedJ[slot]=s[j];streamBytes[slot]=s[(s[i]+s[j])&255];
        if(slot===63||n===data.length-1){const start=n-slot,end=n+1,size=slot+1;
          step({title:`RC4第${start+1}至${end}字节`,formula:'i=(i+1) mod 256；j=(j+S[i]) mod 256；swap；Z=S[(S[i]+S[j]) mod 256]；Y=X XOR Z',principle:'以下各列按相同字节位置对应，记录每次交换后的索引、选中表值和密钥流；每64次迭代合为一组。',values:[{label:'逐字节i',bytes:indicesI.subarray(0,size)},{label:'逐字节j',bytes:indicesJ.subarray(0,size)},{label:'交换后S[i]',bytes:selectedI.subarray(0,size)},{label:'交换后S[j]',bytes:selectedJ.subarray(0,size)},{label:'密钥流Z',bytes:streamBytes.subarray(0,size)},{label:'输入X',bytes:data.subarray(start,end)},{label:'输出Y',bytes:out.subarray(start,end)}]});
        }
        if(n&&n%16384===0){await new Promise(r=>setTimeout(r,0));checkpoint();}
      }
    } else for(let offset=0;offset<data.length;offset+=64) {
      const observed = offset===0 && typeof learningStep==='function' ? step : null;
      if(offset>0&&typeof learningStep==='function')step({omittedSteps:22,omissionReason:'仅展开第1个流密码分组的20轮内部状态'});
      const count=start+BigInt(offset/64), mask=algorithm==='ChaCha20'?chacha20Block(k,nonce,Number(count),observed):salsa20Block(k,nonce,count,observed);
      for(let j=0;j<Math.min(64,data.length-offset);j++)out[offset+j]=data[offset+j]^mask[j];
      step({title:`${algorithm}第${offset/64+1}块`,formula:'Zᵢ = Block(K,Nonce,counterᵢ)；输出ᵢ = 输入ᵢ XOR Zᵢ',principle:'每个计数块生成64字节密钥流；末块只消耗实际输入长度。',values:[{label:'块计数器',text:count.toString()},{label:'Nonce',bytes:nonce},{label:'密钥流块',bytes:mask},{label:'输入块',bytes:data.subarray(offset,offset+64)},{label:'输出块',bytes:out.subarray(offset,offset+64)}]});
      if(offset&&offset%16384===0){await new Promise(r=>setTimeout(r,0));checkpoint();}
    }
    checkpoint();return out;
  }
  const hashLengths = Object.freeze({SM3:32,MD5:16,'SHA-1':20,'SHA-224':28,'SHA-256':32,'SHA-384':48,'SHA-512':64,
    'SHA-512/224':28,'SHA-512/256':32,'SHA3-224':28,'SHA3-256':32,'SHA3-384':48,'SHA3-512':64,
    'SHAKE128-256':32,'SHAKE256-512':64,'RIPEMD-160':20,'BLAKE2s-256':32,'BLAKE2b-512':64});
  // Raw digest callers also need the exact registry contract. The legacy
  // dispatcher parses a SHA3-* numeric prefix, accepting misspelled variants.
  // Reuse its arithmetic unchanged; do not guess or truncate an algorithm name.
  // All hash backends consume the same raw BufferSource bytes. Read intrinsic
  // offsets/lengths, not array elements or caller-shadowed view properties.
  function hashInputBytes(value, id) {
    try {
      const getter = (prototype, name, object) => Object.getOwnPropertyDescriptor(prototype, name).get.call(object);
      let buffer = value, offset = 0, length;
      if (ArrayBuffer.isView(value)) {
        let prototype = Object.getPrototypeOf(Uint8Array.prototype);
        try { prototype.values.call(value); }
        catch { prototype = DataView.prototype; }
        buffer = getter(prototype, 'buffer', value);
        offset = getter(prototype, 'byteOffset', value);
        length = getter(prototype, 'byteLength', value);
      }
      // Also rejects forged identities and shared backing stores. A synchronous
      // private copy is required; shared memory has no coherent snapshot here.
      const fullLength = getter(ArrayBuffer.prototype, 'byteLength', buffer);
      if (length === undefined) length = fullLength;
      return new Uint8Array(new Uint8Array(buffer, offset, length));
    } catch {
      throw fail('摘要输入需要有效的ArrayBuffer或数据视图；不接受文本、普通数组、已转移/越界视图或共享缓冲区。', id);
    }
  }
  const originalHashDigest = computeHashDigestBytes;
  computeHashDigestBytes = async (algorithm, input, options = null) => {
    if (typeof algorithm !== 'string' || !Object.hasOwn(hashLengths, algorithm))
      throw fail('未登记的摘要算法，未猜测输出长度或回退。', 'algorithm');
    const output = await originalHashDigest(algorithm, hashInputBytes(input, 'input'), options);
    if (!(output instanceof Uint8Array) || output.length !== hashLengths[algorithm])
      throw fail('摘要引擎返回类型或长度与所选算法不一致，未采用结果。', 'result');
    return output;
  };
  const originalHmacDigest = hmacDigestBytes;
  hmacDigestBytes = async (algorithm, key, input, trace = null) => {
    if (typeof algorithm !== 'string' || !Object.hasOwn(hashLengths, algorithm))
      throw fail('未登记的摘要算法，未猜测输出长度或回退。', 'algorithm');
    // Own BOTH inputs before the legacy long-key digest reaches its first await.
    const ownedKey = hashInputBytes(key, 'key'), ownedInput = hashInputBytes(input, 'input');
    return originalHmacDigest(algorithm, ownedKey, ownedInput, trace);
  };
  function hashSettings(action, options, fields) {
    const mode=action==='hmac'?'HMAC':options.hashMode||'普通哈希',saltMode=options.saltMode||'不使用';
    if(!['普通哈希','HMAC'].includes(mode)||!['不使用','前置','后置'].includes(saltMode))throw fail('摘要模式或盐值位置无效。','hashMode');
    const algorithm=options.algorithm||'SHA-256';
    if(typeof algorithm!=='string'||!Object.hasOwn(hashLengths,algorithm))throw fail('未登记的摘要算法，未猜测输出长度或回退。','algorithm');
    return {algorithm,mode,saltMode,
      iterations:integer(fields.iterations,{min:1,max:100000,fallback:1,id:'iterations',label:'迭代次数'}),
      emptyKey:options.hashKeyPresence==='明确0字节Key'};
  }
  globalThis.WorkspaceCryptoContracts=Object.freeze({TAGS,MAX_BYTES,MAX_IV_BYTES,fail,integer,byteArray,keyCheck,macKeys,macPadding,mac,gcmParameters,gcm,counterValue,stream,hashSettings,hashLengths});
})();
