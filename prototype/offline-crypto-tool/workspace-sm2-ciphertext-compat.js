/* SM2 raw-C1 interoperability. Keep the existing curve/KDF/C3 implementation. */
(() => {
  'use strict';
  if (typeof sm2Decrypt !== 'function') throw new Error('SM2 解密核心未加载。');
  const originalDecrypt = sm2Decrypt;

  sm2Decrypt = function (ciphertext, privateScalar, curve, trace = null) {
    if (!(ciphertext instanceof Uint8Array)) throw new Error('SM2 密文必须为字节数据。');
    if (typeof privateScalar !== 'bigint' || privateScalar <= 0n || privateScalar >= curveOrder(curve)) {
      throw new Error('SM2 私钥必须在 1..n-1 范围内。');
    }
    const xyLength = curve.size * 2;
    if (ciphertext.length < xyLength + 32) throw new Error('SM2 密文长度不足。');
    const candidates = [];
    if (ciphertext[0] === 0x04 && ciphertext.length >= xyLength + 1 + 32) {
      candidates.push({ bytes: ciphertext, c1Encoding: '04||X||Y' });
    }
    // Raw X can itself begin with 04. Never decide the encoding from one byte.
    candidates.push({
      bytes: concatByteArrays([new Uint8Array([0x04]), ciphertext]),
      c1Encoding: 'X||Y',
    });
    let decryptError = null;
    for (const candidate of candidates) {
      const x = scalarFromBytes(candidate.bytes.slice(1, 1 + curve.size));
      const y = scalarFromBytes(candidate.bytes.slice(1 + curve.size, 1 + xyLength));
      // The old point parser checks the equation modulo p, not canonical range.
      if (x >= curve.p || y >= curve.p || !isPointOnCurve({ x, y }, curve)) continue;
      try {
        // Both C1C3C2 and C1C2C3 still require the original full C3 check.
        return { ...originalDecrypt.call(this, candidate.bytes, privateScalar, curve, trace), c1Encoding: candidate.c1Encoding };
      } catch (error) {
        decryptError = error;
      }
    }
    if (decryptError) throw decryptError;
    throw new Error('SM2 密文 C1 无效：需要带 04 或不带 04 的完整 X、Y 坐标，且点必须在所选曲线上。');
  };

  if (typeof computeSm2Result !== 'function') return;
  const originalCompute = computeSm2Result;
  const SOURCE_OPTION='sm2CipherSource';
  const page=()=>typeof document==='undefined'?null:document.querySelector('.tool-page[data-tool-id="sm2"]');
  const revisions=new WeakMap();let job=0;
  const fail=(message,fieldId)=>Object.assign(Error(message),{fieldId});
  function reportError(error){
    if(error.name==='AbortError')return;
    const p=page();if(!p)return;
    const target=p.querySelector(`[data-field-id="${error.fieldId}"] textarea`);
    if(typeof setFieldError==='function'){
      const field=p.querySelector(`[data-field-id="${error.fieldId}"]`);if(field)setFieldError(field,error.message);
    }
    if(target)target.setAttribute('aria-invalid','true');
  }
  computeSm2Result = async function (action) {
    if (action !== 'decrypt') return originalCompute.apply(this, arguments);
    const trace = typeof cryptoLearningContext === "function" ? cryptoLearningContext(["sm2"]) : null;
    const p=page(),revision=p?revisions.get(p)||0:0,sequence=++job;
    const source='result';
    try{
      const adapter=globalThis.WorkspaceCryptoContractUi;
      const owned=adapter?.begin?.('sm2',[source,'privateKey'],['input'])||(()=>{});
      const current=()=>{owned();if(sequence!==job||(p&&(!p.isConnected||page()!==p||(revisions.get(p)||0)!==revision)))throw Object.assign(Error('输入、参数或页面已变化，未采用旧解密结果。'),{name:'AbortError'});};
      const curve=EC_CURVES.SM2P256V1,d=sm2PrivateScalarFromField();
      const ciphertext=adapter?.read?await adapter.read('sm2',source):new Uint8Array(bytesFromField(source));
      current();if(!ciphertext.length)throw fail('请在密文框输入密文。',source);
      let decoded;try{decoded=sm2Decrypt(ciphertext,d,curve,trace);}catch(e){e.fieldId=source;throw e;}
      current();
      const field=fieldById('input');let format=getActiveSegment(field)||'字符串',fallback=false,value;
      try{value=encodeBytes(decoded.message,format);if(format.includes('字符串')&&value.includes('\r')){format='十六进制';fallback=true;value=encodeBytes(decoded.message,format);}}catch(e){if(!format.includes('字符串')||e.code!=='LOSSY_TEXT')throw e;format='十六进制';fallback=true;value=encodeBytes(decoded.message,format);}
      current();
      // Only authenticated, fully encoded bytes may replace a destination upload.
      if(typeof clearStoredUploadForField==='function')clearStoredUploadForField('sm2','input');
      else globalThis.WorkspaceProductivity?.clearInputFile?.('sm2','input');
      globalThis.WorkspaceMaterialContext?.clearBinding?.(field);
      if(fallback)setFieldSegmentActive(field,format);
      return {fieldId:'input',value,statusMessage:`SM2解密 · ${decoded.format} · C3通过${fallback?' · 按Hex无损保留':''}。`};
    }catch(e){if(sequence!==job||(p&&(!p.isConnected||page()!==p||(revisions.get(p)||0)!==revision)))throw Object.assign(Error('输入或页面已变化，未采用旧任务错误。'),{name:'AbortError'});if(!e.fieldId&&source)e.fieldId=source;reportError(e);throw e;}
  };
  if(typeof toolConfigFor==='function'){
    const originalConfig=toolConfigFor;
    toolConfigFor=function(id){const c=originalConfig.apply(this,arguments);if(id!=='sm2'||!c)return c;return {...c,options:(c.options||[]).filter(o=>o.id!==SOURCE_OPTION)};};
  }
  if(typeof validateGenericTool==='function'){
    const oldValidate=validateGenericTool;
    validateGenericTool=function(config,action,id,...rest){
      // Private scalar and ciphertext are strictly checked by the real
      // decrypt path. Do not decode the unused text/public-key/identity fields.
      if(id==='sm2'&&action==='decrypt')return [];
      return oldValidate.call(this,config,action,id,...rest);
    };
  }
  if(typeof document!=='undefined'){
    const touch=e=>{const p=e.target.closest?.('.tool-page[data-tool-id="sm2"]');if(p)revisions.set(p,(revisions.get(p)||0)+1);};
    document.addEventListener('input',touch,true);document.addEventListener('change',touch,true);
    document.addEventListener('click',e=>{if(e.target.closest?.('.segment'))touch(e);},true);
  }
})();
