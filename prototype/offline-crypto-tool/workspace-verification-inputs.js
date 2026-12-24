/* One material boundary for shared, TLS and login/evidence verification.
 * No new signing/hash implementation. RFC4055 3.3 PSS key restrictions are
 * enforced BEFORE a computational rsaEncryption SPKI copy is imported.
 * Original keys, signatures, messages and scheme IDs remain in the receipt.
 * Load after workspace-evidence-verify and signature-compat, before their UI. */
((scope) => {
  'use strict';
  if (scope.WorkspaceVerificationInputs) return;
  const C=scope.WorkspaceCertificateConversion,K=scope.WorkspaceSignatureCompatibility;
  const V=scope.WorkspaceSignatureVerifier,E=scope.WorkspaceEvidenceVerify,T=scope.WorkspaceTlsVerification;
  if(!C||!K||!V||!E||!T)throw Error('统一验签材料依赖未加载。');
  const need=(ok,message)=>{if(!ok)throw Error(message);};
  const hex=C.hex,eq=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
  const cat=(...parts)=>{const a=new Uint8Array(parts.reduce((n,b)=>n+b.length,0));let at=0;for(const b of parts){a.set(b,at);at+=b.length;}return a;};
  const tlv=(tag,a)=>{let n=a.length,length=[];do{length.unshift(n&255);n=Math.floor(n/256);}while(n);return cat(Uint8Array.of(tag,...(a.length<128?[a.length]:[128+length.length,...length])),a);};
  const seq=(...a)=>tlv(48,cat(...a));
  const rsaAlg=C.unhex('300d06092a864886f70d0101010500');
  const sm2Alg=C.unhex('301306072a8648ce3d020106082a811ccf5501822d');
  const oid=n=>V.oid(C.materialParse(C.canonicalize(n.raw)));
  const integer=n=>{need(n?.tag===2&&n.value.length&&!(n.value[0]&128),'参数需要非负INTEGER。');let v=0n;for(const b of n.value){v=(v<<8n)|BigInt(b);need(v<=BigInt(Number.MAX_SAFE_INTEGER),'整数参数超过安全范围。');}return Number(v);};
  const curves={
    '1.2.840.10045.3.1.7':[32,0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n],
    '1.3.132.0.34':[48,0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n],
    '1.3.132.0.35':[66,0x1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n],
    '1.2.156.10197.1.301':[32,0xfffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123n]
  };
  const hashOids={'1.3.14.3.2.26':'SHA-1','2.16.840.1.101.3.4.2.4':'SHA-224','2.16.840.1.101.3.4.2.1':'SHA-256','2.16.840.1.101.3.4.2.2':'SHA-384','2.16.840.1.101.3.4.2.3':'SHA-512'};
  const hashSizes={'SHA-1':20,'SHA-224':28,'SHA-256':32,'SHA-384':48,'SHA-512':64};
  function own(value,max,empty=false,arrayBuffer=false){
    let a;if(value instanceof Uint8Array)a=value;
    else if(arrayBuffer){Object.getOwnPropertyDescriptor(ArrayBuffer.prototype,'byteLength').get.call(value);a=new Uint8Array(value);}
    need(a&&a.byteLength<=max&&(empty||a.byteLength),'材料缺失、类型错误或超过预算。');
    // Constructing a view also rejects detached / out-of-bounds typed arrays.
    a.subarray(0,0);return new Uint8Array(a);
  }
  function active(input,backend={}){if(input?.signal?.aborted||backend.cancelled?.()){const e=Error('验签已取消，结果未采用。');e.name='AbortError';throw e;}}
  function hashAlgorithm(n){
    need(n?.tag===48&&n.children.length>=1&&n.children.length<=2,'PSS摘要参数不是AlgorithmIdentifier。');
    const param=n.children[1];need(!param||param.tag===5&&param.value.length===0,'PSS摘要参数无法解释。');
    const name=hashOids[oid(n.children[0])];need(name,'PSS摘要算法未支持。');return name;
  }
  function pssParameters(param){
    if(!param)return {restricted:false}; // absent != empty SEQUENCE with defaults
    need(param.tag===48,'PSS公钥参数必须为SEQUENCE。');
    const result={restricted:true,hash:'SHA-1',mgf:'MGF1',mgfHash:'SHA-1',minimumSaltLength:20,trailerField:1},seen=new Set();
    for(const n of param.children){
      need([160,161,162,163].includes(n.tag)&&!seen.has(n.tag)&&n.children.length===1,'PSS参数重复、未知或包装不完整。');seen.add(n.tag);
      const v=n.children[0];
      if(n.tag===160)result.hash=hashAlgorithm(v);
      if(n.tag===161){need(v.tag===48&&v.children.length===2&&oid(v.children[0])==='1.2.840.113549.1.1.8','PSS掩码算法须为明确的MGF1。');result.mgfHash=hashAlgorithm(v.children[1]);}
      if(n.tag===162)result.minimumSaltLength=integer(v);
      if(n.tag===163)result.trailerField=integer(v);
    }
    return result;
  }
  function keyMaterial(value,{sm2=false,max=65536}={}){
    const original=own(value,max),notes=[];let sourceSpki,spki,origin='spki';
    // Bare X||Y is meaningful only under an explicitly selected SM2 algorithm.
    if(sm2&&(original.length===64||original.length===65&&original[0]===4||original.length===33&&[2,3].includes(original[0]))){
      let p=original.length===64?cat(Uint8Array.of(4),original):original;
      need(scope.WorkspaceStandardKeyFormats?.normalizeEcPoint,'曲线点解码模块未加载。');p=scope.WorkspaceStandardKeyFormats.normalizeEcPoint('SM2',p);
      spki=seq(sm2Alg,tlv(3,cat(Uint8Array.of(0),p)));sourceSpki=null;origin='sm2-point';
      notes.push('原公钥点按所选SM2曲线核对，仅计算副本使用SPKI表示。');
    }else{
      const details=C.publicKeyDetails(original),root=C.materialParse(original),ns=root.children;
      spki=details.spki;notes.push(...details.notes);
      if(details.sourceKind==='public-key'){sourceSpki=new Uint8Array(original);origin='spki';}
      else if(details.sourceKind==='rsa-public-key'){sourceSpki=null;origin='pkcs1-public';}
      else if(details.sourceKind==='request'){sourceSpki=new Uint8Array(ns[0].children[2].raw);origin='csr';}
      else{
        const tbs=ns[0].children,start=tbs[0]?.tag===160?1:0;
        sourceSpki=new Uint8Array(tbs[start+5].raw);origin='certificate';
      }
      if(sourceSpki&&!eq(spki,sourceSpki))notes.push('兼容原SPKI的ASN.1表示；只规范化公钥计算副本，原证书不改写。');
    }
    const description=C.describe(spki),algorithm=description.algorithm,publicBytes=description.publicBytes;
    need(description.kind==='public-key','公钥结构错误。');
    let rsaWidth=null;
    if([C.O.rsa,C.O.pss].includes(algorithm.oid)){
      const r=C.materialParse(publicBytes);need(r.tag===48&&r.children.length===2,'RSA公钥需要n/e。');
      for(const v of r.children)need(v.tag===2&&v.value.length&&!(v.value[0]&128)&&v.value.some(Boolean),'RSA n/e须为正整数。');
      let n=r.children[0].value;while(n.length>1&&n[0]===0)n=n.subarray(1);rsaWidth=n.length;
    }
    return {original,sourceSpki,spki,origin,algorithm,publicBytes,rsaWidth,notes};
  }
  function forOperation(material,algorithm,hash,saltLength){
    if(material.algorithm.oid!==C.O.pss)return material;
    need(algorithm==='RSA-PSS','PSS专用公钥不能按PKCS#1 v1.5或其他算法验签。');
    need(Object.hasOwn(hashSizes,hash)&&Number.isSafeInteger(saltLength)&&saltLength>=0&&saltLength<=1024,'PSS需要明确摘要和盐长度。');
    const p=pssParameters(material.algorithm.param);
    if(p.restricted){
      need(hash===p.hash,'PSS签名摘要与公钥约束不匹配。');
      need(p.mgfHash===hash,'此WebCrypto后端不能按公钥声明的不同MGF1摘要验签；未替换该参数。');
      need(saltLength>=p.minimumSaltLength,'PSS盐长度小于公钥约束的最小值。');
      need(p.trailerField===1,'PSS trailerField未支持，未替换为默认值。');
    }
    // CryptoKey implementations reject id-RSASSA-PSS SPKI. A computational
    // copy uses the exact same n/e ONLY after all declared restrictions passed.
    return {...material,spki:seq(rsaAlg,tlv(3,cat(Uint8Array.of(0),material.publicBytes))),pss:{...p,selectedHash:hash,selectedSaltLength:saltLength,checked:true},
      notes:[...material.notes,'已核对PSS专用公钥约束；后端仅使用同一n/e的计算副本，不丢弃原算法标识或约束。']};
  }
  function signatureChoices(signature,key,algorithm,format='auto'){
    if(algorithm==='SM2'||algorithm==='ECDSA'){
      const curve=curves[key.algorithm.curve|| (key.algorithm.oid===C.O.sm2?C.O.sm2:'')];need(curve,'签名曲线未支持。');
      return K.candidates(signature,...curve,format).map(x=>({...x,bytes:x.raw}));
    }
    if(algorithm==='RSA-PSS'||algorithm==='RSASSA-PKCS1-v1_5'){
      need(key.rsaWidth,'所选RSA算法与公钥不匹配。');
      let at=0;while(at<signature.length-key.rsaWidth&&signature[at]===0)at++;
      const v=signature.subarray(at);need(v.length&&v.length<=key.rsaWidth,'RSA签名整数超过模数宽度。');
      const bytes=new Uint8Array(key.rsaWidth);bytes.set(v,key.rsaWidth-v.length);
      return [{bytes,encoding:'RSA unsigned integer',notes:eq(bytes,signature)?[]:['RSA签名按无符号整数恢复模数宽度；原签名长度保留，仍执行真实验签。']}];
    }
    return [{bytes:signature,encoding:'original',notes:[]}];
  }
  function receipt(key,signature,choice,attempts){return {
    schema:'oct.verification-materials.v1',originalKeyHex:hex(key.original),originalSpkiHex:key.sourceSpki?hex(key.sourceSpki):null,
    computationSpkiHex:hex(key.spki),origin:key.origin,originalAlgorithmOid:key.algorithm.oid,
    ...(key.pss?{pssConstraints:key.pss}:{}),originalSignatureHex:hex(signature),originalSignatureBytes:signature.length,
    computationSignatureHex:choice?hex(choice.bytes):null,selectedEncoding:choice?.encoding||null,
    notes:[...key.notes,...(choice?.notes||[])],attempts
  };}
  async function attemptAll(input,backend,key,signature,choices,call){
    const attempts=[];let result=null,selected=null;
    for(const choice of choices){
      active(input,backend);const current=await call(choice);active(input,backend);
      attempts.push({encoding:choice.encoding,verified:current.verified??null,executed:current.executed===true});
      if(!result||result.verified==null&&current.verified!=null){result=current;selected=choice;}
      if(current.verified===true){result=current;selected=choice;break;}
    }
    return {...result,materialCompatibility:receipt(key,signature,selected,attempts)};
  }
  // Decoding is pure representation conversion. UTF-8 messages NEVER pass
  // through BOM removal, PEM extraction, integer padding or guessed formats.
  function decode(value,format,max=E.MAX,old=E.decode){
    const mode=String(format).toLowerCase(),text=String(value??'');
    if(['utf8','字符串','utf-8'].includes(mode))return old(value,format);
    need(text.length<=max*2+4096,'源文本超过统计/验签预算。');let result;
    if(['base64','base64url'].includes(mode))result=C.unbase64(text);
    else if(['hex','十六进制'].includes(mode))result=C.unhex(text);
    else if(mode==='pem'){const objects=C.importData(text,'pem');need(objects.length===1,'此字段需要一个完整对象，未忽略其他对象。');result=objects[0].der;}
    else return old(value,format);
    need(result.length<=max,'解码材料超过验签预算。');return new Uint8Array(result);
  }
  scope.WorkspaceSignatureVerifier=Object.freeze({...V,decode:(v,f='Hex')=>decode(v,f,V.maxMessageBytes,V.decode),
    publicKey(value){try{return V.publicKey(value);}catch(error){return V.publicKey(keyMaterial(value,{max:1048576}).spki);}},
    async verify(input,backend={}){
      let key,signature,choices,snapshot;
      try{
        active(input,backend);need(input&&Object.hasOwn(V.algorithms,input.algorithm),'需要明确选择签名算法。');
        snapshot={...input,message:own(input.message,V.maxMessageBytes,true),publicKey:own(input.publicKey,1048576),signature:own(input.signature,16384)};
        if(input.userId instanceof Uint8Array)snapshot.userId=own(input.userId,8191,true);
        const id=input.algorithm,algorithm=id==='SM2-SM3'?'SM2':id.startsWith('ECDSA-')?'ECDSA':id.startsWith('PSS-')?'RSA-PSS':id.startsWith('RSA-')?'RSASSA-PKCS1-v1_5':'Ed25519';
        const hash=id.startsWith('ECDSA-')?id.slice(6):id.slice(4),salt=input.saltLength??hashSizes[hash];
        key=forOperation(keyMaterial(snapshot.publicKey,{sm2:algorithm==='SM2',max:1048576}),algorithm,hash,salt);signature=snapshot.signature;
        choices=signatureChoices(signature,key,algorithm,input.signatureFormat||'auto');
      }catch(error){if(error.name==='AbortError')throw error;const result=await V.verify(snapshot||input,backend);return {...result,note:result.verified==null?error.message:result.note};}
      const result=await attemptAll(snapshot,backend,key,signature,choices,choice=>V.verify({...snapshot,publicKey:key.spki,signature:choice.bytes,signatureFormat:choice.raw?'raw':snapshot.signatureFormat},backend));
      return {...result,signatureHex:hex(signature),publicKeySpkiHex:key.sourceSpki?hex(key.sourceSpki):hex(key.original),publicKeyOrigin:key.origin};
    }
  });
  scope.WorkspaceEvidenceVerify=Object.freeze({...E,decode:(v,f)=>decode(v,f),
    publicMaterial(value){const k=keyMaterial(value);return {...E.publicMaterial(k.spki),originalHex:hex(k.original),certificate:k.origin==='certificate'};},
    signatureRaw(value,width,format){return K.candidates(value,width,1n<<BigInt(width*8),format||'auto')[0].raw;},
    async verify(input,backend={}){
      if(input?.algorithm==='SM9')return E.verify(input,backend);
      let key,signature,choices,snapshot;
      try{
        active(input,backend);need(input&&E.algorithms.includes(input.algorithm),'必须明确选择支持的签名算法。');
        snapshot={...input,message:own(input.message,E.MAX,true),key:own(input.key,65536),signature:own(input.signature,16384)};
        if(input.identity instanceof Uint8Array)snapshot.identity=own(input.identity,8191,true);
        key=forOperation(keyMaterial(snapshot.key,{sm2:input.algorithm==='SM2'}),input.algorithm,input.hash||'SHA-256',input.saltLength);signature=snapshot.signature;
        choices=signatureChoices(signature,key,input.algorithm,input.signatureFormat||'auto');
      }catch(error){if(error.name==='AbortError')throw error;const result=await E.verify(snapshot||input,backend);return {...result,error:result.verified==null?error.message:result.error};}
      const result=await attemptAll(snapshot,backend,key,signature,choices,choice=>E.verify({...snapshot,key:key.spki,signature:choice.bytes,signatureFormat:choice.raw?'raw':snapshot.signatureFormat},backend));
      return {...result,keyHex:hex(key.original),signatureHex:hex(signature),...(key.sourceSpki?{spkiHex:hex(key.sourceSpki)}:{}),parameters:{...result.parameters,signatureFormat:snapshot.signatureFormat||'auto'}};
    }
  });
  const tlsSchemes={0x0201:['RSASSA-PKCS1-v1_5','SHA-1'],0x0401:['RSASSA-PKCS1-v1_5','SHA-256'],0x0501:['RSASSA-PKCS1-v1_5','SHA-384'],0x0601:['RSASSA-PKCS1-v1_5','SHA-512'],
    0x0203:['ECDSA','SHA-1'],0x0403:['ECDSA','SHA-256'],0x0503:['ECDSA','SHA-384'],0x0603:['ECDSA','SHA-512'],
    0x0804:['RSA-PSS','SHA-256',32],0x0805:['RSA-PSS','SHA-384',48],0x0806:['RSA-PSS','SHA-512',64],
    0x0809:['RSA-PSS','SHA-256',32],0x080a:['RSA-PSS','SHA-384',48],0x080b:['RSA-PSS','SHA-512',64],0x0807:['Ed25519']};
  scope.WorkspaceTlsVerification=Object.freeze({...T,async verify(input={}){
    let key,signature,choices,snapshot,schemeId,workScheme;
    try{
      active(input);if(input.reason)return T.verify(input);
      const id=input.scheme;need(typeof id==='number'||typeof id==='string'&&/^(?:[0-9]+|0x[0-9a-f]+)$/i.test(id.trim()),'签名方案无效。');
      schemeId=Number(id);const scheme=tlsSchemes[schemeId];need(scheme,'未支持的签名方案。');
      signature=own(input.signature,16384,false,true);const message=own(input.signedBytes,T.maxMessageBytes,false,true);
      const original=own(input.certificate?.summary?.spkiDer,65536,false,true);
      key=keyMaterial(original);const [algorithm,hash,salt]=scheme;
      if(algorithm.startsWith('RSA')||algorithm==='RSASSA-PKCS1-v1_5')need(key.algorithm.oid===([0x0809,0x080a,0x080b].includes(schemeId)?C.O.pss:C.O.rsa),'TLS签名方案与原SPKI算法标识不匹配。');
      key=forOperation(key,algorithm,hash,salt);choices=signatureChoices(signature,key,algorithm,input.signatureFormat||'auto');
      workScheme=key.pss?schemeId-5:schemeId; // pss_pss -> pss_rsae computational import ONLY, after original key/scheme checks
      snapshot={...input,certificate:{...input.certificate,summary:{...input.certificate.summary,spkiDer:key.spki}},signedBytes:message,signature};
    }catch(error){if(error.name==='AbortError')throw error;const result=await T.verify(input);return {...result,note:result.verified==null?error.message:result.note};}
    const result=await attemptAll(snapshot,{},key,signature,choices,choice=>T.verify({...snapshot,scheme:workScheme,signature:choice.der||choice.bytes,signatureFormat:choice.der?'der':snapshot.signatureFormat}));
    return {...result,scheme:`0x${schemeId.toString(16).padStart(4,'0')}`,signature:hex(signature)};
  }});
  scope.WorkspaceVerificationInputs=Object.freeze({keyMaterial,pssParameters,decode,version:1});
})(globalThis);
