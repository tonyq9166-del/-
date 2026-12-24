/* Structural CMS/P7B inspection. Original bytes are never canonicalized here.
 * Mathematical verification belongs exclusively to the native engine. */
(function(scope) {
  'use strict';
  const SIGNED=new Set(['1.2.840.113549.1.7.2','1.2.156.10197.6.1.4.2.2']);
  const names={ '1.2.840.113549.1.1.1':'RSA','1.2.840.113549.1.1.5':'SHA1withRSA','1.2.840.113549.1.1.11':'SHA256withRSA','1.2.840.113549.1.1.12':'SHA384withRSA','1.2.840.113549.1.1.13':'SHA512withRSA','1.2.840.113549.1.1.10':'RSA-PSS','1.2.840.10045.4.3.2':'ECDSAwithSHA256','1.2.156.10197.1.501':'SM2withSM3','1.2.156.10197.1.301':'SM2','1.2.156.10197.1.401':'SM3','2.16.840.1.101.3.4.2.1':'SHA-256','2.16.840.1.101.3.4.2.2':'SHA-384','2.16.840.1.101.3.4.2.3':'SHA-512','1.3.14.3.2.26':'SHA-1'};
  const core=()=>{const c=scope.WorkspaceCertificateConversion;if(!c)throw Error('证书/CMS结构解析模块未加载。');return c;};
  const check=(value,message)=>{if(!value)throw Error(message);};
  const b64=b=>core().base64(b),hex=b=>core().hex(b);
  const oid=n=>n?.tag===6?core().oidValue(n):'';
  const alg=n=>{const o=oid(n?.children?.[0]);return {oid:o,name:names[o]||o};};
  const notRun=()=>({status:'not-checked',detail:'仅结构解析，尚未执行密码学验证。'});
  const untrusted=()=>({status:'not-checked',detail:'未查询信任锚、撤销状态或业务用途。'});
  const serial=n=>hex(n?.value||new Uint8Array()).replace(/^(?:00)+(?=[0-9a-f]{2})/,'');
  function summary(bytes){try{return typeof x509SummaryFromBytes==='function'?x509SummaryFromBytes(bytes):null;}catch{return null;}}
  function certificateRecord(bytes,index,info=summary(bytes)){return {index,subject:info?.subject||'',issuer:info?.issuer||'',serialNumber:info?.serial||'',notBefore:info?.notBefore||'',notAfter:info?.notAfter||'',der:b64(bytes)};}
  function isCertificate(n){return n?.tag===48&&n.children.length===3&&n.children[0]?.tag===48&&n.children[1]?.tag===48&&n.children[2]?.tag===3;}
  function signedRoot(bytes){const c=core(),root=c.materialParse(bytes);check(root.tag===48,'P7数据不是ASN.1 SEQUENCE。');const contentOid=oid(root.children[0]);check(SIGNED.has(contentOid),'输入不是支持的PKCS#7/CMS SignedData或P7B证书包。');check(root.children.length===2&&root.children[1]?.tag===160&&root.children[1].children.length===1,'P7 ContentInfo封装不完整。');const sd=root.children[1].children[0];check(sd.tag===48&&sd.children.length>=4&&sd.children[0].tag===2&&sd.children[1].tag===49&&sd.children[2].tag===48,'P7 SignedData字段不完整。');check(sd.children.at(-1)?.tag===49,'P7缺少SignerInfos集合。');return {root,sd,contentOid};}
  function inspect(input){
    check(input instanceof Uint8Array&&input.length>0&&input.length<=16*1048576,'P7解析输入须为不超过16 MiB的原始字节。');
    const {sd,contentOid}=signedRoot(input),encap=sd.children[2],contentField=encap.children[1];
    check(encap.children.length>=1&&encap.children.length<=2&&oid(encap.children[0]),'P7原文类型无效。');
    let content=null;
    if(contentField){check(contentField.tag===160&&contentField.children.length===1&&contentField.children[0].tag===4,'P7内嵌原文不是完整OCTET STRING。');content=new Uint8Array(contentField.children[0].value);}
    const certFields=sd.children.slice(3,-1).filter(n=>n.tag===160);check(certFields.length<=1,'P7证书集合重复。');
    const certNodes=certFields[0]?.children||[];check(certNodes.length<=512,'P7证书数量超过512。');
    const summaries=certNodes.map(n=>{check(isCertificate(n),'P7证书集合含尚不支持的非X.509证书选择，未静默丢弃。');return summary(n.raw);});
    const certificates=certNodes.map((n,i)=>certificateRecord(n.raw,i+1,summaries[i]));
    const signers=sd.children.at(-1).children;check(signers.length<=512,'P7签名者数量超过512。');
    const signerDetails=signers.map((n,i)=>{
      check(n.tag===48&&n.children.length>=5,'P7 SignerInfo字段不完整。');const fields=n.children;let pos=0;check(fields[pos++]?.tag===2,'P7 SignerInfo版本缺失。');const sid=fields[pos++],digestAlgorithm=alg(fields[pos++]);let signedAttributes=null;if(fields[pos]?.tag===160)signedAttributes=fields[pos++];const signatureAlgorithm=alg(fields[pos++]),signature=fields[pos++];
      check(digestAlgorithm.oid&&signatureAlgorithm.oid&&signature?.tag===4,'P7签名算法或签名值字段无效。');check(pos===fields.length||pos+1===fields.length&&fields[pos]?.tag===161,'P7 SignerInfo含无法唯一解释的附加字段。');
      let serialNumber='',identifier='',issuerBytes=null;const candidates=[];
      if(sid.tag===48&&sid.children.length===2&&sid.children[0].tag===48&&sid.children[1].tag===2){serialNumber=serial(sid.children[1]);issuerBytes=sid.children[0].raw;identifier='issuerAndSerialNumber';}
      else if(sid.tag===128){identifier='subjectKeyIdentifier:'+hex(sid.value);}else throw Error('P7签名者标识结构无效。');
      for(let k=0;k<certNodes.length;k++){const info=summaries[k];if(!info?.validDer)continue;const certSerial=String(info.serial||'').replace(/[^0-9a-f]/gi,'').toLowerCase().replace(/^(?:00)+(?=[0-9a-f]{2})/,'');let match=false;
        if(issuerBytes&&certSerial===serialNumber)match=typeof x509NamesEqual==='function'?x509NamesEqual(info.issuerNameDer,issuerBytes):hex(info.issuerNameDer)===hex(issuerBytes);
        else if(sid.tag===128)match=String(info.subjectKeyIdentifier||'').replace(/[^0-9a-f]/gi,'').toLowerCase()===hex(sid.value);
        if(match)candidates.push(k);
      }
      const certificate=candidates.length===1?certificates[candidates[0]]:null;
      return {index:i+1,identifier,subject:certificate?.subject||'',issuer:certificate?.issuer||'',serialNumber:certificate?.serialNumber||serialNumber,certificateIndex:certificate?.index||0,digestAlgorithm,signatureAlgorithm,signature:b64(signature.value),signedAttributes:signedAttributes?b64(signedAttributes.raw):'',actualSignatureInput:'',actualSignatureInputLength:signedAttributes?null:(content?.length??null),signatureInputSource:signedAttributes?'signedAttributes':'content',digest:notRun(),mathematicalSignature:notRun(),signingTime:{status:'not-checked',detail:'未校验签名时间。'},chain:untrusted(),trust:untrusted(),verified:false,detail:candidates.length>1?'多个证书匹配签名者，未猜测选择。':!certificate?'未找到唯一匹配证书。':''};
    });
    return {parsed:true,containerKind:signers.length?'signedData':'certificateBundle',contentType:contentOid,encapsulatedContentType:oid(encap.children[0]),contentPresent:content!==null,contentSource:content!==null?'embedded':'missing',content:content===null?'':b64(content),certificates,certificateCount:certificates.length,signers:signers.length,signerDetails,verified:false,chain:untrusted(),trust:untrusted(),detail:signers.length?'结构解析完成；数学签名与原文摘要尚未验证。':'仅证书集合，没有签名者，不能据此判定签名通过。'};
  }
  function certificates(input){const c=core(),root=c.materialParse(input);if(isCertificate(root))return [new Uint8Array(input)];const data=inspect(input);return data.certificates.map(item=>c.unbase64(item.der));}
  scope.WorkspaceCmsMaterial=Object.freeze({inspect,certificates,signedContentTypes:[...SIGNED]});
})(globalThis);
