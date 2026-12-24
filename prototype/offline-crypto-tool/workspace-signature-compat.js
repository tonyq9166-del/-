/* Signature representation adapters for offline evidence, not a crypto engine.
 * Loaded after the existing signature verifier, before its evidence consumers.
 * Only r/s encoding is normalized. Messages, SPKI inputs and transcripts are
 * retained; the original verifiers still decide mathematical validity. */
((scope) => {
  'use strict';
  if (scope.WorkspaceSignatureCompatibility) return;
  const MAX = 65536;
  const hex = a => Array.from(a,b=>b.toString(16).padStart(2,'0')).join('');
  const need = (ok,message) => { if (!ok) throw Error(message); };
  const cat = (...parts) => { const out=new Uint8Array(parts.reduce((n,a)=>n+a.length,0));let at=0;for(const a of parts){out.set(a,at);at+=a.length;}return out; };
  const fixed = (n,width) => { const s=n.toString(16).padStart(width*2,'0');need(s.length===width*2,'签名分量超过曲线宽度。');return Uint8Array.from(s.match(/../g),x=>parseInt(x,16)); };
  const tlv = (tag,value) => { const length=[];let n=value.length;do{length.unshift(n&255);n=Math.floor(n/256);}while(n);return cat(Uint8Array.of(tag,...(value.length<128?[value.length]:[128+length.length,...length])),value); };
  const integer = n => { let s=n.toString(16);if(s.length%2)s='0'+s;let v=Uint8Array.from(s.match(/../g),x=>parseInt(x,16));if(v[0]&128)v=cat(Uint8Array.of(0),v);return tlv(2,v); };
  const der = pair => tlv(48,cat(integer(pair.r),integer(pair.s)));
  const raw = (pair,width) => cat(fixed(pair.r,width),fixed(pair.s,width));
  function candidates(input,width,order,format='auto') {
    need(input instanceof Uint8Array&&input.length>0&&input.length<=MAX,'签名需要1至65536字节的完整材料。');
    need(Number.isInteger(width)&&width>0&&width<=1024&&typeof order==='bigint'&&order>1n,'签名需要明确曲线宽度及阶。');
    const mode=String(format).toLowerCase();need(['auto','der','raw','p1363'].includes(mode),'请选择自动、DER或P1363签名表示。');
    const source=new Uint8Array(input),out=[],seen=new Set(),errors=[];
    const unsigned=value=>{let at=0;while(at<value.length-1&&value[at]===0)at++;need(value.length-at<=width,'签名分量超过曲线宽度。');let n=0n;for(;at<value.length;at++)n=(n<<8n)+BigInt(value[at]);return n;};
    function add(r,s,encoding,notes) {
      need(r>0n&&r<order&&s>0n&&s<order,'签名分量必须满足1≤r,s<n。');
      const id=r+':'+s;if(seen.has(id))return;seen.add(id);
      const pair={r,s},normalized=der(pair);
      out.push({...pair,encoding,notes:[...new Set(notes)],der:normalized,raw:raw(pair,width)});
    }
    function length(a,at,end,constructed) {
      need(at<end,'签名长度字段截断。');const first=a[at++];
      if(first===128){need(constructed,'基本类型不能使用不定长。');return {start:at,end:null,notes:['兼容BER不定长签名容器。']};}
      let n=first,notes=[];
      if(first&128){const count=first&127;need(count>0&&count<=4&&at+count<=end,'签名长度字段不完整或超过预算。');const initial=a[at];n=0;for(let i=0;i<count;i++)n=n*256+a[at++];if(initial===0||n<128)notes.push('兼容非最简ASN.1长度；有效字节不变。');}
      need(n<=end-at,'签名内容截断。');return {start:at,end:at+n,notes};
    }
    function sequence(a,notes) {
      need(a[0]===48,'签名不是SEQUENCE(r,s)。');const h=length(a,1,a.length,true);let at=h.start;const end=h.end??a.length-2;
      need(h.end===a.length||h.end===null&&a.length>=4&&a[a.length-2]===0&&a[a.length-1]===0,'签名容器边界或EOC错误。');
      const values=[];notes=[...notes,...h.notes];
      for(let i=0;i<2;i++){
        need(at<end&&a[at++]===2,'签名需要恰好两个INTEGER。');const p=length(a,at,end,false);at=p.start;
        need(p.end>at&&!(a[at]&128),'签名INTEGER应为正整数；未将负数改成无符号数。');
        if(p.end-at>1&&a[at]===0&&!(a[at+1]&128))notes.push('兼容INTEGER冗余前导零；数值未改变。');
        notes.push(...p.notes);values.push(unsigned(a.subarray(at,p.end)));at=p.end;
      }
      need(at===end,'签名含额外字段或尾随数据。');add(values[0],values[1],'ASN.1 r/s',notes);
    }
    function inspect(a,notes=[],depth=0) {
      need(depth<=4,'签名外层包装超过4层。');
      // Complete byte width, not the leading coordinate byte, determines Raw.
      // Parse ASN.1 first for compatibility with the original UI preference.
      if(mode!=='raw'&&mode!=='p1363')try{sequence(a,notes);}catch(e){errors.push(e.message);}
      if(mode!=='der'&&a.length===width*2)try{add(unsigned(a.subarray(0,width)),unsigned(a.subarray(width)),'P1363 r||s',[...notes,'按固定宽度r||s解释签名。']);}catch(e){errors.push(e.message);}
      if(mode!=='raw'&&mode!=='p1363'&&[3,4].includes(a[0])){
        try{const p=length(a,1,a.length,false);need(p.end===a.length,'签名包装含尾随数据。');let start=p.start;if(a[0]===3){need(start<p.end&&a[start++]===0,'签名BIT STRING必须按字节对齐。');}
          // Explicit DER permits a DER sequence wrapper, not a guessed raw body.
          inspect(a.subarray(start,p.end),[...notes,...p.notes,a[0]===3?'提取完整BIT STRING中的签名字节。':'提取完整OCTET STRING中的签名字节。'],depth+1);
        }catch(e){errors.push(e.message);}
      }
    }
    inspect(source);need(out.length,errors[0]||'签名长度或结构无法识别。');
    return out;
  }
  const evidence = (signature,choice,attempts) => ({originalHex:hex(signature),selectedEncoding:choice?.encoding||null,
    normalizedDerHex:choice?hex(choice.der):null,notes:choice?.notes||[],attempts});
  const curves=Object.freeze({
    '1.2.840.10045.3.1.7':[32,0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n],
    '1.3.132.0.34':[48,0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n],
    '1.3.132.0.35':[66,0x1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n],
    '1.2.156.10197.1.301':[32,0xfffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123n]
  });
  const copy = value => new Uint8Array(value instanceof Uint8Array?value:new Uint8Array(value));
  async function runCandidates(signature,choices,verify) {
    const attempts=[];let best=null,selected=null;
    for(const choice of choices){const result=await verify(choice);attempts.push({encoding:choice.encoding,attempted:result.attempted===true||result.executed===true,verified:result.verified??null});
      if(!best||best.verified===null&&result.verified!==null){best=result;selected=choice;}
      if(result.verified===true){best=result;selected=choice;break;}}
    return {...best,signatureCompatibility:evidence(signature,selected,attempts)};
  }
  // Existing source decoders remain the first path. Only signature/key material
  // gets a compatibility fallback; exact message/transcript text is not changed.
  function decode(value,format='Hex') {
    const V=originalVerifier,C=scope.WorkspaceCertificateConversion;
    try { return V.decode(value,format); } catch(error) {
      if(!C||String(value??'').length>V.maxMessageBytes*2)throw error;
      if(['Base64','Base64url'].includes(format))return C.unbase64(value);
      if(['Hex','十六进制'].includes(format))return C.unhex(value);
      if(format==='PEM'){const objects=C.importData(value,'pem');need(objects.length===1,'该输入需要一个对象；未静默选择多个对象中的一个。');return new Uint8Array(objects[0].der);}
      throw error;
    }
  }
  const originalVerifier=scope.WorkspaceSignatureVerifier,V=originalVerifier;
  if(V){
    async function verify(input,adapters={}){
      let choices,signature,message,key;
      try {
        if(!input||!(input.algorithm==='SM2-SM3'||String(input.algorithm).startsWith('ECDSA-')))return V.verify(input,adapters);
        if(!(input.signature instanceof Uint8Array)||!(input.message instanceof Uint8Array)||!(input.publicKey instanceof Uint8Array))return V.verify(input,adapters);
        if(input.signature.length>16384||input.message.length>V.maxMessageBytes||input.publicKey.length>1048576)return V.verify(input,adapters);
        signature=copy(input.signature);message=copy(input.message);key=copy(input.publicKey);
        const parsed=V.publicKey(key),cv=curves[parsed.curveOid];if(!cv)return V.verify(input,adapters);
        choices=candidates(signature,...cv,input.signatureFormat||'auto');
      }catch{return V.verify(input,adapters);}
      input={...input,message,publicKey:key};if(input.userId instanceof Uint8Array)input.userId=copy(input.userId);
      const result=await runCandidates(signature,choices,choice=>V.verify({...input,signature:choice.raw,signatureFormat:'raw'},adapters));
      // Keep the original source representation in the result, never present the
      // canonical work buffer as the captured signature.
      return {...result,signatureHex:hex(signature),signatureFormat:input.signatureFormat||'auto'};
    }
    scope.WorkspaceSignatureVerifier=Object.freeze({...V,verify,decode,
      signaturePair(signature,width,format){try{return candidates(signature,width,1n<<BigInt(8*width),format||'auto')[0].raw;}catch{return V.signaturePair(signature,width,format);}}
    });
  }
  const T=scope.WorkspaceTlsVerification;
  if(T)scope.WorkspaceTlsVerification=Object.freeze({...T,async verify(input={}){
    if(!input||typeof input!=='object'||Array.isArray(input))return T.verify(input);
    const value=input.scheme;
    if(typeof value!=='number'&&!(typeof value==='string'&&/^(?:[0-9]+|0x[0-9a-f]+)$/i.test(value.trim())))return T.verify(input);
    const scheme=Number(value);
    if(![0x0203,0x0403,0x0503,0x0603].includes(scheme)||!V)return T.verify(input);
    let signature,choices,message,certificate;
    try{
      // Preserve the original accepted byte types; all protocol/key checks are
      // still performed by the old verifier for each normalized signature.
      if(!(input.signature instanceof Uint8Array)&&!(input.signature instanceof ArrayBuffer))return T.verify(input);
      if(!(input.signedBytes instanceof Uint8Array)&&!(input.signedBytes instanceof ArrayBuffer))return T.verify(input);
      if(input.signature.byteLength>16384||input.signedBytes.byteLength>T.maxMessageBytes)return T.verify(input);
      signature=copy(input.signature);message=copy(input.signedBytes);
      if(signature.length>16384||message.length>T.maxMessageBytes)return T.verify(input);
      const spki=input.certificate?.summary?.spkiDer;if(!(spki instanceof Uint8Array)&&!(spki instanceof ArrayBuffer))return T.verify(input);
      if(spki.byteLength>65536)return T.verify(input);
      const key=copy(spki);if(key.length>65536)return T.verify(input);
      const desc=V.publicKey(key),cv=curves[desc.curveOid];if(!cv)return T.verify(input);
      choices=candidates(signature,...cv,input.signatureFormat||'auto');certificate={...input.certificate,summary:{...input.certificate.summary,spkiDer:key}};
    }catch{return T.verify(input);}
    const result=await runCandidates(signature,choices,choice=>T.verify({...input,certificate,signedBytes:message,signature:choice.der}));
    return {...result,signature:hex(signature)};
  }});
  const N=scope.EcdsaNonceLab;
  if(N)scope.EcdsaNonceLab=Object.freeze({...N,signatureParts(signature,format,curve='secp256k1'){
    try{
      const cv=curve==='P-256'?curves['1.2.840.10045.3.1.7']:curve==='secp256k1'?[32,0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n]:null;
      if(!cv)return N.signatureParts(signature,format,curve);
      const choice=candidates(signature,...cv,String(format).toLowerCase())[0];
      return {r:choice.r.toString(16).padStart(64,'0'),s:choice.s.toString(16).padStart(64,'0'),signatureFormat:format,compatibility:evidence(signature,choice,[])};
    }catch{return N.signatureParts(signature,format,curve);}
  }});
  // Global function bindings are intentionally updated: the original app's
  // candidate loops and SM2 verification keep their existing dispatch/lifecycle.
  function signatureBytes(value,format){try{return bytesFromValue(value,format);}catch(error){if(V)return decode(value,format);throw error;}}
  if(typeof parseSignatureMaterialWithFormat==='function'){
    const old=parseSignatureMaterialWithFormat;
    parseSignatureMaterialWithFormat=function(value,format,curve,encoding='auto'){
      try{const p=candidates(signatureBytes(value,format),curve.size,curveOrder(curve),encoding)[0];return {r:p.r,s:p.s};}
      catch{return old.apply(this,arguments);}
    };
  }
  if(typeof parseSignatureMaterialCandidates==='function'){
    const old=parseSignatureMaterialCandidates;
    parseSignatureMaterialCandidates=function(value,format,curve,options={}){
      let results=[];try{results=old.apply(this,arguments);}catch{}
      const seen=new Set(results.map(c=>c.signature.r+':'+c.signature.s));
      for(const candidateFormat of formatCandidatesForValue(value,format,{includePem:false,...options}))try{
        const source=signatureBytes(value,candidateFormat);
        for(const p of candidates(source,curve.size,curveOrder(curve))){
          const prior=results.find(c=>c.signature.r===p.r&&c.signature.s===p.s);
          if(prior){if(p.notes.length&&!prior.compatibility)prior.compatibility=evidence(source,p,[]);continue;}
          seen.add(p.r+':'+p.s);results.push({signature:{r:p.r,s:p.s},format:candidateFormat,compatibility:evidence(source,p,[])});
        }
      }catch{}
      return results.length?results:old.apply(this,arguments);
    };
  }
  scope.WorkspaceSignatureCompatibility=Object.freeze({candidates,der,raw,maxBytes:MAX});
})(globalThis);
