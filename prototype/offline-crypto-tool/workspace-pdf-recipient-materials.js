/* PDF opening materials only. Reuse the shipped PKCS#12/key protection engines;
 * retain original source files and certificate DER, never rewrite a signed PDF. */
(function(scope){
  'use strict';
  const MAX=128*1024,check=(value,message)=>{if(!value)throw Error(message);};
  const text=new TextDecoder('utf-8',{fatal:true});
  async function resolveMaterial(request,options={}){
    const C=scope.WorkspaceCertificateConversion,K=scope.WorkspaceStandardKeyFormats,P=scope.WorkspacePrivateKeyProtection;
    check(C&&K&&P,'PDF收件人材料解析组件未加载。');
    const current=()=>options.current?.(),consume=(...names)=>{options.consume?.(names);current();};
    const pass=request.password??'',privacy=request.privacyPassword??'',entry=request.entry??'';
    check([pass,privacy,entry].every(v=>typeof v==='string')&&pass.length<=1024&&privacy.length<=1024&&entry.length<=256,'收件人口令或条目路径类型/长度无效。');
    const input=[],owned=[],keys=[],certificates=[],formats=[],steps=[],preferred=new Set();let omitted=0;
    const keep=b=>{const copy=new Uint8Array(b);owned.push(copy);return copy;};
    const emit=s=>{current();if(steps.length<128)steps.push({...s,values:(s.values||[]).map(v=>({...v,...(v.bytes instanceof Uint8Array?{bytes:new Uint8Array(v.bytes)}:{})}))});else omitted++;};
    const control={cancelled:()=>{current();return false;},onStep:emit};
    function addCertificate(der){check(certificates.length<64,'PDF收件人材料最多64份证书。');check(der.length<=MAX&&C.describe(der).kind==='certificate','收件人证书结构无效。');if(!certificates.some(c=>C.hex(c)===C.hex(der)))certificates.push(keep(der));}
    function addKey(der,path,format){check(keys.length<16,'PDF收件人材料最多16个私钥条目。');check(der.length<=65536,'PDF收件人解封私钥最多64 KiB。');const p8=keep(C.toPkcs8(der)),d=C.describe(p8);check(d.algorithm?.oid===C.O.rsa||d.algorithm?.oid===C.O.ec&&['1.2.840.10045.3.1.7','1.3.132.0.34','1.3.132.0.35'].includes(d.algorithm.curve),'PDF收件人需要普通RSA或P-256/P-384/P-521 EC私钥；不按签名OID猜测或替换曲线。');keys.push({der:p8,path,format});}
    try{
      for(const [name,value] of [['certificate',request.certificate],['privateKey',request.privateKey]]){
        check(value==null||value instanceof Uint8Array,name+'必须是原材料字节。');if(!value?.length)continue;
        check(value.length<=MAX,'PDF收件人证书、私钥或PFX单项最多128 KiB，未截断材料。');input.push({name,bytes:keep(value)});
      }
      check(input.length,'请提供收件人私钥及证书，或含配对证书的PFX/P12。');
      for(const source of input){
        current();let pemText;
        try{pemText=text.decode(source.bytes);}catch{/* DER remains authoritative. */}
        const L=scope.WorkspaceLegacyKeyProtection;
        if(pemText&&L?.looksEncryptedPem(pemText)){
          consume('password');const der=await L.openPem(pemText,pass,P.runtime(),control);
          try{current();addKey(der,source.name,'OpenSSL encrypted PEM');formats.push('OpenSSL encrypted PEM');}finally{der.fill(0);}continue;
        }
        const root=source.bytes[0]===48?C.materialParse(source.bytes):null,c=root?.children||[];
        const pfx=root?.tag===48&&[2,3].includes(c.length)&&c[0]?.tag===2&&C.number(c[0])===3&&c[1]?.children[0]?.tag===6&&C.oidValue(c[1].children[0])===C.O.data;
        if(pfx){
          consume('password');check(scope.WorkspacePfx?.open,'PKCS#12解析组件未加载。');
          // A MAC-only PFX with clear KeyBags does not use its privacy option.
          // Inspect original ContentInfo/SafeBag types, never decrypt twice just
          // to decide which inputs can invalidate this operation.
          const auth=c[1].children[1]?.children[0];check(auth?.tag===4,'PFX authSafe须为data字节串。');
          let usesPrivacy=false;
          for(const ci of C.materialParse(auth.value).children){
            const type=C.oidValue(ci.children[0]);if(type==='1.2.840.113549.1.7.6'){usesPrivacy=true;break;}
            if(type===C.O.data){const raw=ci.children[1]?.children[0];check(raw?.tag===4,'PFX SafeContents须为data字节串。');const todo=[C.materialParse(raw.value)];while(todo.length){const n=todo.pop();if(n.tag===6&&C.oidValue(n)==='1.2.840.113549.1.12.10.1.2'){usesPrivacy=true;break;}todo.push(...n.children);}if(usesPrivacy)break;}
          }
          if(usesPrivacy)consume('privacyPassword');
          const opened=await scope.WorkspacePfx.open(source.bytes,pass,{...control,privacyPassword:privacy===''?pass:privacy,allowNoMac:false});
          try{current();check(opened.integrity.status==='verified','PFX未通过实际完整性校验，未采用其证书或私钥。');
            for(const e of opened.entries){if(e.kind==='certificate')addCertificate(e.der);else if(e.kind==='private-key')addKey(e.der,e.path,'PKCS#12');}
            formats.push('PKCS#12');emit({title:'PFX实际完整性与材料读取',formula:'MAC(KDF(password,salt,c),authSafe) = storedMAC；按原SafeBag路径读取',principle:'复用本次真实PFX完整性核对与解封；localKeyId不代替实际公私钥匹配，证书原DER保持。',values:[{label:'实际MAC结果',text:opened.integrity.status},{label:'MAC摘要/迭代',text:opened.integrity.hash+' / '+opened.integrity.rounds},{label:'原SafeBag条目数',text:String(opened.entries.length)}]});
          }finally{opened.entries.forEach(e=>e.der.fill(0));}continue;
        }
        const objects=C.importData(source.bytes,'auto');
        try{for(const object of objects){current();const d=C.describe(object.der);
          if(d.kind==='certificate'){addCertificate(object.der);if(source.name==='certificate')preferred.add(C.hex(object.der));formats.push('X.509');}
          else if(d.kind==='certificate-bundle'){const chain=C.extractCertificates(object.der);try{chain.forEach(b=>{addCertificate(b);if(source.name==='certificate')preferred.add(C.hex(b));});}finally{chain.forEach(b=>b.fill(0));}formats.push('CMS certificates');}
          else if(d.kind==='encrypted-private-key'){
            consume('password');const backend=P.runtime(),S=scope.WorkspaceScryptKeyProtection,L=scope.WorkspaceLegacyKeyProtection;
            const der=S?.matches(object.der)?await S.open(object.der,pass,backend,control):L?.profiles[d.algorithm?.oid]?await L.decrypt(d.root.children[0],d.root.children[1].value,pass,backend,{...control,validatePlaintext:b=>C.describe(b).kind==='private-key'}):await P.openProtected(object.der,pass,backend,P.control(control),{onStep:emit});
            try{current();addKey(der,source.name,'EncryptedPrivateKeyInfo');formats.push('EncryptedPrivateKeyInfo');}finally{der.fill(0);}
          }else if(['private-key','rsa-private-key','ec-private-key'].includes(d.kind)){addKey(object.der,source.name,d.kind);formats.push(d.kind);}
          else throw Error('材料不是证书、证书链、RSA/EC私钥、加密私钥或带MAC的PFX/P12。');
        }}finally{objects.forEach(o=>o.der.fill(0));}
      }
      current();check(keys.length,'材料中没有可用RSA/EC收件人私钥。');check(certificates.length,'请提供与私钥配对的证书，或含配对证书的PFX/P12。');
      let candidates=keys;
      if(entry!==''||keys.length>1){consume('entry');if(entry!=='')candidates=keys.filter(k=>k.path===entry);}
      check(candidates.length,'PFX私钥条目路径不存在；可用路径：'+keys.map(k=>k.path).join('、'));
      const pairs=[];
      for(const k of candidates){const pub=await K.derivePublic(k.der);try{current();for(const cert of certificates)if((!preferred.size||preferred.has(C.hex(cert)))&&K.samePublic(pub,C.publicKey(cert)))pairs.push({key:k,cert});}finally{pub.fill(0);}}
      check(pairs.length,'没有证书与所选私钥的实际公钥匹配。');
      check(pairs.length===1,'存在多个证书/私钥匹配组合；请提供唯一收件人证书，并在需要时填写PFX私钥条目路径。可用路径：'+keys.map(k=>k.path).join('、'));
      const selected=pairs[0];current();
      emit({title:'收件人材料实际公私钥匹配',formula:'SPKI(privateKey) = SPKI(recipientCertificate)',principle:'从本次真实私钥推导公钥并与证书公钥比较，不靠文件名、localKeyId或证书签名算法猜测；保留全部输入证书，未声明链或信任通过。',values:[{label:'实际材料格式',text:[...new Set(formats)].join(' + ')},{label:'所选私钥路径',text:selected.key.path},{label:'保留证书数',text:String(certificates.length)},{label:'公私钥匹配',text:'true'},{label:'证书信任已检查',text:'false'}]});
      if(omitted)steps.push({title:'收件人材料学习记录范围',formula:'材料步骤最多128步；派生和解封不省略',principle:'只省略超出记录预算的展示项，实际密码运算完整执行。',values:[{label:'未记录步骤',text:String(omitted)}]});
      return{certificate:new Uint8Array(selected.cert),privateKey:new Uint8Array(selected.key.der),certificateChain:certificates.map(c=>new Uint8Array(c)),learningSteps:steps,metadata:{formats:[...new Set(formats)],selectedEntry:selected.key.path,certificateCount:certificates.length,privateKeyMatched:true,trustChecked:false}};
    }catch(error){for(const s of steps)for(const v of s.values||[])v.bytes?.fill?.(0);throw error;}
    finally{owned.forEach(b=>b.fill(0));}
  }
  scope.WorkspacePdfRecipientMaterials=Object.freeze({resolve:resolveMaterial,MAX});
})(globalThis);
