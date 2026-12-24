/* Format adapters, not replacement cryptography. Raw signed objects are retained.
 * PKCS#8 RFC5208/5958, SEC1 RFC5915, CMS RFC5652, PBES2 RFC8018.
 * SM2 envelope profile: GB/T35276-2017, SM4-ECB/no-padding, 32-byte scalar;
 * interoperable with gmsm v0.43.0 sm2/{Marshal,Parse}EnvelopedPrivateKey.
 * This is NOT a claim of every GM/T/vendor container variant support.
 */
(function (scope) {
  'use strict';
  const MAX = 16 * 1048576, MAX_OBJECTS = 512;
  const O = Object.freeze({ ec:'1.2.840.10045.2.1', sm2:'1.2.156.10197.1.301', rsa:'1.2.840.113549.1.1.1', pss:'1.2.840.113549.1.1.10', signed:'1.2.840.113549.1.7.2', data:'1.2.840.113549.1.7.1', pbes2:'1.2.840.113549.1.5.13', pbkdf2:'1.2.840.113549.1.5.12', sha1:'1.2.840.113549.2.7', sha256:'1.2.840.113549.2.9', aes128:'2.16.840.1.101.3.4.1.2', aes192:'2.16.840.1.101.3.4.1.22', aes256:'2.16.840.1.101.3.4.1.42', sm4:'1.2.156.10197.1.104', sm4ecb:'1.2.156.10197.1.104.1' });
  const names = Object.freeze({ [O.rsa]:'RSA', [O.pss]:'RSA-PSS（保留约束）', [O.ec]:'EC', [O.sm2]:'SM2', '1.3.101.112':'Ed25519', '1.3.101.113':'Ed448', '1.3.101.110':'X25519', '1.3.101.111':'X448', '1.2.840.10040.4.1':'DSA' });
  const enc = new TextEncoder();
  function check(ok, message) { if (!ok) throw new Error(message); }
  function bytes(value) { check(value instanceof Uint8Array && value.length <= MAX, '输入必须为不超过16 MiB的字节数据。'); return value; }
  function cat(...values) { const out = new Uint8Array(values.reduce((n, v) => n + v.length, 0)); let p=0; for(const v of values){out.set(v,p);p+=v.length;} return out; }
  // Forge's default CBC unpad checks only the final count. Validate the
  // whole PKCS#7 suffix before accepting decrypted container/key material.
  function finishCbc(cipher, encrypt, inputLength, blockSize) {
    if (encrypt) return cipher.finish();
    if (!inputLength || inputLength % blockSize) return false;
    return cipher.finish((size, output) => {
      const length = output.length(), count = output.last();
      if (size !== blockSize || count < 1 || count > size || count > length) return false;
      let difference = 0;
      for (let i = 0; i < count; i++) difference |= output.at(length - 1 - i) ^ count;
      if (difference) return false;
      output.truncate(count);
      return true;
    });
  }
  function equal(a,b) { return a.length===b.length && a.every((x,i)=>x===b[i]); }
  function hex(a) { return Array.from(a,b=>b.toString(16).padStart(2,'0')).join(''); }
  function unhex(s) { s=String(s).replace(/[\s:_-]/g,'').replace(/^0x/i,''); check(!(s.length%2)&&/^[a-f\d]*$/i.test(s),'Hex无效，不会删除非分隔符字符。'); check(s.length<=MAX*2,'Hex过大。'); return Uint8Array.from(s.match(/../g)||[],v=>parseInt(v,16)); }
  function base64(a) { let s='';for(let i=0;i<a.length;i+=16384)s+=String.fromCharCode(...a.subarray(i,i+16384));return btoa(s); }
  // Material decoding is not protocol conformance validation. Variants below
  // have an unambiguous byte result; callers can retain the accompanying notes.
  // Never use a re-encoded material string as the signed JWS/transcript input.
  function decodeBase64Material(value,maximum=MAX) {
    check(Number.isSafeInteger(maximum)&&maximum>=1&&maximum<=128*1048576,'Base64读取预算无效。');
    if(scope.WorkspaceTextMaterial){const result=scope.WorkspaceTextMaterial.decode(value,{format:'base64',maxBytes:maximum,maxCharacters:Math.min(192*1048576,Math.max(24*1048576,maximum*2))});return {bytes:result.bytes,canonical:result.canonical,notes:result.notes};}
    const compact=String(value).replace(/\s/g,''),body=compact.replace(/=+$/,'');
    check(/^[A-Za-z0-9+/_-]*$/.test(body)&&body.length%4!==1&&(!compact||body.length>0),
      'Base64含非法字符、内部填充或不完整字节，无法唯一还原。');
    const normalized=body.replace(/-/g,'+').replace(/_/g,'/'),padding='='.repeat((4-body.length%4)%4);
    check(normalized.length+padding.length<=Math.ceil(maximum/3)*4,'Base64过大。');
    const result=Uint8Array.from(atob(normalized+padding),c=>c.charCodeAt(0)),canonical=base64(result),notes=[];
    if(/[-_]/.test(body))notes.push('兼容Base64url字母表；按相同六位值解码。');
    if(compact.slice(body.length)!==padding)notes.push('兼容缺省或多余的末尾Base64填充；未增删有效字节。');
    if(canonical.replace(/=+$/,'')!==normalized)notes.push('Base64未使用尾部位非零；已保留有效字节，不将其视为密码学错误。');
    return {bytes:result,canonical,notes};
  }
  function unbase64(s) { return decodeBase64Material(s).bytes; }
  function tlv(tag, value) { let n=value.length, length=[];do{length.unshift(n&255);n=Math.floor(n/256);}while(n);return cat(Uint8Array.from([tag,...(value.length<128?[value.length]:[128+length.length,...length])]),value); }
  const seq=(...v)=>tlv(48,cat(...v)), oct=v=>tlv(4,v), bit=v=>tlv(3,cat(Uint8Array.of(0),v));
  function oid(s) { const parts=s.split('.').map(BigInt);check(parts.length>=2 && parts[0]<=2n && parts[1]>=0n && (parts[0]===2n||parts[1]<40n),'OID无效。');const out=[];for(let n of [parts[0]*40n+parts[1],...parts.slice(2)]){check(n>=0n,'OID负值。');let block=[Number(n&127n)];while((n>>=7n)>0n)block.unshift(Number(n&127n)|128);out.push(...block);}return tlv(6,Uint8Array.from(out)); }
  const int = value => { let a=typeof value==='number'?unhex(value.toString(16).padStart(Math.ceil(value.toString(16).length/2)*2,'0')):value;while(a.length>1&&a[0]===0)a=a.subarray(1);if(!a.length)a=Uint8Array.of(0);if(a[0]&128)a=cat(Uint8Array.of(0),a);return tlv(2,a); };
  // Parse wire structure without rewriting any signature/MAC-covered bytes.
  // For indefinite constructed values, EOC belongs to that container only.
  function parse(input) {
    const a=bytes(input);check(a.length,'空输入。');let count=0;
    function read(start,end,depth) {
      check(depth<=64&&++count<=100000,'ASN.1嵌套或节点数过大。');let p=start;
      check(p+2<=end,'ASN.1头截断。');const tag=a[p++];
      check((tag&31)!==31,'此转换器不解释高标签号结构，请使用ASN.1解析页。');
      let n=a[p++],indefinite=false;const compatibility=[];
      if(n===128){check(tag&32,'原始类型不允许不定长编码，无法确定值边界。');indefinite=true;compatibility.push('读取BER不定长构造值；原编码保留');}
      else if(n&128){
        const k=n&127;check(k>0&&k<=8&&p+k<=end,'ASN.1长度字段截断或超过预算。');
        const first=a[p];n=0;for(let j=0;j<k;j++){n=n*256+a[p++];check(Number.isSafeInteger(n)&&n<=MAX,'ASN.1长度超出输入预算。');}
        if(first===0)compatibility.push('长度字段含冗余前导零');if(n<128)compatibility.push('短长度使用了长格式');
      }
      let finish=indefinite?end:p+n;check(finish<=end,'ASN.1内容越界。');
      const node={tag,start,content:p,end:finish,value:null,raw:null,children:[],compatibility,indefinite};
      if(tag&32){
        let cursor=p,terminated=false;
        while(cursor<finish){
          if(indefinite&&cursor+2<=end&&a[cursor]===0&&a[cursor+1]===0){finish=cursor;node.end=cursor+2;terminated=true;break;}
          const child=read(cursor,finish,depth+1);node.children.push(child);cursor=child.end;
        }
        check(!indefinite||terminated,'BER不定长对象缺少完整结束标记。');
      }
      node.contentEnd=finish;node.value=a.subarray(p,finish);node.raw=a.subarray(start,node.end);n=finish-p;
      if(tag===2){check(n>0,'INTEGER为空。');if(n>1&&((a[p]===0&&!(a[p+1]&128))||(a[p]===255&&(a[p+1]&128))))compatibility.push('INTEGER使用冗余符号字节');}
      if(tag===3){check(n>=1&&a[p]<=7,'BIT STRING无效。');check(n>1||a[p]===0,'BIT STRING空值无效。');if(n>1&&a[p])check(!(a[finish-1]&((1<<a[p])-1)),'BIT STRING未使用位非零。');}
      if(tag===6&&node.value.some((b,i)=>b===128&&(i===0||!(node.value[i-1]&128))))compatibility.push('OID分量使用冗余Base-128前导零');
      if(tag===5)check(n===0,'NULL参数非空。');
      return node;
    }
    const root=read(0,a.length,0);check(root.end===a.length,'对象末尾包含额外字节，不会静默忽略。');return root;
  }
  function join(parts) {
    const length=parts.reduce((n,p)=>n+p.length,0);check(length<=MAX,'构造字符串超过16 MiB。');
    const out=new Uint8Array(length);let at=0;for(const p of parts){out.set(p,at);at+=p.length;}return out;
  }
  // Semantic string view only. raw/wireTag/encodedChildren retain the original
  // representation; content/value must not be substituted for signed raw TLVs.
  function materialParse(input) {
    let copied=0;
    function view(n) {
      const result={...n,children:n.children.map(view)};
      if(n.tag===36||n.tag===35){
        const tag=n.tag&31,children=result.children;
        check(children.every(c=>c.tag===tag),'BER构造字符串包含异类片段。');
        let value;
        if(tag===4)value=join(children.map(c=>c.value));
        else {
          check(children.slice(0,-1).every(c=>c.value[0]===0),'BIT STRING非末片段不能含未使用位。');
          value=join([Uint8Array.of(children.at(-1)?.value[0]||0),...children.map(c=>c.value.subarray(1))]);
        }
        copied+=value.length;check(copied<=64*1048576,'构造字符串累计展开超过64 MiB。');
        Object.assign(result,{wireTag:n.tag,encodedValue:n.value,encodedChildren:result.children,tag,value,children:[],valueIsConcatenated:true,
          compatibility:[...n.compatibility,'已连接BER构造字符串片段；有效字节顺序不变']});
      }
      return result;
    }
    return view(parse(input));
  }
  function collectCompatibility(root) {
    const notes=[],stack=[root];
    while(stack.length){const n=stack.pop();for(const note of n.compatibility||[])notes.push(note);
      stack.push(...n.children);if(n.encodedChildren)stack.push(...n.encodedChildren);if(n.embedded)stack.push(n.embedded);}
    return [...new Set(notes)];
  }
  function oidValue(node){check(node?.tag===6&&node.value.length,'需要OID。');let n=0n,values=[],first=true,continuing=false;for(const b of node.value){if(first&&b===128)node.compatibility?.push('OID分量使用冗余Base-128前导零');first=false;n=n*128n+BigInt(b&127);check(n.toString(2).length<=128,'OID分量过大。');continuing=!!(b&128);if(!continuing){values.push(n);n=0n;first=true;}}check(!continuing&&values.length,'OID截断。');const head=values.shift(),x=head<40n?0n:head<80n?1n:2n;return [x,head-40n*x,...values].join('.');}
  function number(node){check(node?.tag===2&&node.value.length&&!(node.value[0]&128),'需要有界非负INTEGER。');let value=node.value;while(value.length>1&&value[0]===0)value=value.subarray(1);check(value.length<=6,'INTEGER数值超过安全预算。');return Array.from(value).reduce((n,b)=>n*256+b,0);}
  function bitValue(node){check(node?.tag===3&&node.value[0]===0,'要求字节对齐BIT STRING。');return node.value.subarray(1);}
  function alg(node){check(node?.tag===48&&[1,2].includes(node.children.length)&&node.children[0].tag===6,'AlgorithmIdentifier结构无效。');const id=oidValue(node.children[0]),param=node.children[1];const curve=param?.tag===6?oidValue(param):null;return {oid:id,curve,name:curve===O.sm2?'SM2':names[id]||id,raw:node.raw,param};}
  const rsaSignatureNullEquivalent=new Set(['1.2.840.113549.1.1.5','1.2.840.113549.1.1.11','1.2.840.113549.1.1.12','1.2.840.113549.1.1.13','1.2.840.113549.1.1.14']);
  const absentOrNull=n=>!n||(n.tag===5&&n.value.length===0);
  function sameAlgorithm(left,right){
    const a=alg(left),b=alg(right);if(a.oid!==b.oid)return false;
    if(!a.param&&!b.param)return true;
    if(a.param&&b.param&&equal(canonicalize(a.param.raw),canonicalize(b.param.raw)))return true;
    return rsaSignatureNullEquivalent.has(a.oid)&&absentOrNull(a.param)&&absentOrNull(b.param);
  }
  function certificate(root){
    if(root.tag!==48||root.children.length!==3)return null;
    const [tbs,algorithm,signature]=root.children;if(tbs.tag!==48||algorithm.tag!==48||signature.tag!==3)return null;
    let i=tbs.children[0]?.tag===160?1:0;const c=tbs.children;
    if(c[i]?.tag!==2||c[i+1]?.tag!==48||c[i+2]?.tag!==48||c[i+3]?.tag!==48||c[i+4]?.tag!==48||c[i+5]?.tag!==48)return null;
    const validity=c[i+3].children;if(validity.length!==2||validity.some(n=>![23,24].includes(n.tag)))return null;
    const pub=c[i+5];if(pub.children.length!==2||pub.children[1].tag!==3)return null;
    if(!sameAlgorithm(c[i+1],algorithm))return null;
    const sig=bitValue(signature),publicBits=bitValue(pub.children[1]);if(!sig.length||!publicBits.length)return null;
    return {spki:pub.raw,algorithm:alg(pub.children[0])};
  }
  function crl(root){
    if(root.tag!==48||root.children.length!==3)return false;
    const [tbs,algorithm,signature]=root.children;if(tbs.tag!==48||algorithm.tag!==48||signature.tag!==3)return false;
    const c=tbs.children;let i=c[0]?.tag===2?1:0;
    if(c[i]?.tag!==48||c[i+1]?.tag!==48||![23,24].includes(c[i+2]?.tag))return false;
    if(!sameAlgorithm(c[i],algorithm)||!bitValue(signature).length)return false;
    return true;
  }
  // These checks establish container syntax, not RSA primality or key-pair consistency.
  function positiveInteger(node, label) {
    check(node?.tag === 2 && node.value.length > 0 && !(node.value[0] & 128) && node.value.some(b => b !== 0), `${label}必须为正INTEGER。`);
  }
  function rsaPrivateSchema(root) {
    const c = root.children;
    check(root.tag === 48 && c.length >= 1, 'RSAPrivateKey结构无效。');
    const version = number(c[0]);
    check(version === 0 || version === 1, 'RSAPrivateKey版本必须为0或1。');
    check(c.length === (version === 0 ? 9 : 10), version === 0 ? '两素数RSA私钥必须恰好包含9个INTEGER。' : '多素数RSA私钥必须包含9个INTEGER及OtherPrimeInfos。');
    for (let i = 1; i < 9; i++) positiveInteger(c[i], `RSA字段${i}`);
    if (version === 1) {
      const others = c[9];
      check(others.tag === 48 && others.children.length > 0, 'OtherPrimeInfos必须是非空SEQUENCE。');
      for (const item of others.children) {
        check(item.tag === 48 && item.children.length === 3, '每个OtherPrimeInfo必须包含prime/exponent/coefficient三项。');
        item.children.forEach((n, i) => positiveInteger(n, `OtherPrimeInfo字段${i + 1}`));
      }
    }
    return version;
  }
  // SEC1 / RFC 5915 structure only. Scalar range, on-curve points and
  // public/private consistency remain checks of the existing key engine.
  function ecPrivateSchema(root, outerCurve = null) {
    const c = root.children;
    check(root.tag === 48 && c.length >= 2 && c.length <= 4 && c[0].tag === 2 && number(c[0]) === 1 && c[1].tag === 4 && c[1].value.length > 0, 'ECPrivateKey必须包含版本1和非空私钥OCTET STRING。');
    let curve = null, previous = -1;const seen=new Set();
    for (const optional of c.slice(2)) {
      const kind = optional.tag === 160 ? 0 : optional.tag === 161 ? 1 : -1;
      check(kind>=0&&!seen.has(kind)&&optional.children.length===1,'ECPrivateKey可选字段重复、标签错误或显式包装不完整。');
      if(kind<previous)root.compatibility.push('SEC1唯一可选字段顺序不同；按标签读取，原顺序保留');
      seen.add(kind);previous=kind;
      if (kind === 0) curve = oidValue(optional.children[0]);
      else {
        const point = bitValue(optional.children[0]);
        check(point.length > 0, 'ECPrivateKey公钥BIT STRING不能为空。');
      }
    }
    check(!outerCurve || !curve || outerCurve === curve, 'ECPrivateKey内外曲线参数冲突。');
    return curve;
  }
  function privateKeyInfoSchema(root) {
    const c=root.children,version=number(c[0]);
    if(version>1)root.compatibility.push('PKCS#8版本为厂商扩展值；仅按已明确的算法/私钥字段读取，原版本保留');
    let publicSeen=false;
    for(const optional of c.slice(3)){
      check(optional.tag>=128,'PKCS#8附加字段必须带上下文标签，未猜测无标签数据。');
      if(optional.tag===160){root.compatibility.push('PKCS#8附加属性原TLV保留，不作为私钥运算参数');continue;}
      if(optional.tag===161){
        const parts=optional.children;check(parts.length>0&&parts.every(n=>n.tag===3),'外层公钥显式/构造字段必须为BIT STRING。');
        check(parts.slice(0,-1).every(n=>n.value[0]===0),'外层公钥非末片段含未使用位。');
        Object.assign(optional,{wireTag:161,encodedChildren:parts,tag:129,children:[],value:join([Uint8Array.of(parts.at(-1).value[0]),...parts.map(n=>n.value.subarray(1))])});
        root.compatibility.push('兼容外层公钥显式或构造BIT STRING表示');
      }
      if(optional.tag===129){
        check(!publicSeen,'PKCS#8出现多个外层公钥，需要明确选择，未静默覆盖。');publicSeen=true;
        const v=optional.value;check(v.length>=1&&v[0]<=7&&(v.length>1?!(v.at(-1)&((1<<v[0])-1)):v[0]===0),'PKCS#8公钥BIT STRING无效。');
        root.compatibility.push('PKCS#8携带外层公钥；转换时与实际私钥推导值核对');
        if(version!==1)root.compatibility.push('外层公钥与版本标记不一致；原版本保留，计算不依赖版本值');
      }else root.compatibility.push('PKCS#8厂商扩展字段原TLV保留，不作为密钥参数');
    }
    const algorithm=alg(c[1]);
    if([O.rsa,O.pss].includes(algorithm.oid)){c[2].embedded=materialParse(c[2].value);rsaPrivateSchema(c[2].embedded);}
    else if(algorithm.oid===O.ec){c[2].embedded=materialParse(c[2].value);ecPrivateSchema(c[2].embedded,algorithm.curve);}
    else if(['1.3.101.110','1.3.101.111','1.3.101.112','1.3.101.113'].includes(algorithm.oid)){
      const width={'1.3.101.110':32,'1.3.101.111':56,'1.3.101.112':32,'1.3.101.113':57}[algorithm.oid];
      if(c[2].value.length===width)root.compatibility.push('兼容OKP私钥字段直接携带完整原始种子；未把种子当整数补零');
      else try{c[2].embedded=materialParse(c[2].value);}catch{}
    }
    return algorithm;
  }
  // Explicit representation conversion, never used on whole signed containers.
  // Opaque OCTET/BIT payloads are not guessed to contain another ASN.1 layer.
  function canonicalize(input) {
    const root=materialParse(input);let copied=0;
    function encodeNode(node){
      let result;
      if(node.tag===6)result=oid(oidValue(node));
      else if(node.tag===2){let value=node.value;while(value.length>1&&((value[0]===0&&!(value[1]&128))||(value[0]===255&&(value[1]&128))))value=value.subarray(1);result=tlv(2,value);}
      else if(node.tag&32)result=tlv(node.tag,join(node.children.map(encodeNode)));
      else result=tlv(node.tag,node.value);
      copied+=result.length;check(copied<=64*1048576,'规范副本累计构造超过64 MiB。');return result;
    }
    return encodeNode(root);
  }
  const namedEcParameters=Object.freeze({[O.sm2]:'SM2','1.2.840.10045.3.1.1':'P-192','1.3.132.0.33':'P-224','1.2.840.10045.3.1.7':'P-256','1.3.132.0.34':'P-384','1.3.132.0.35':'P-521','1.3.132.0.10':'secp256k1'});
  function describeValue(input) {
    const root=materialParse(input), c=root.children;
    if(root.tag===6){const curve=oidValue(root);check(Object.hasOwn(namedEcParameters,curve),'EC PARAMETERS命名曲线未支持；未猜测或替换曲线。');return {kind:'ec-parameters',label:'EC PARAMETERS',algorithm:{oid:O.ec,curve,name:namedEcParameters[curve]},root};}
    check(root.tag===48,'转换入口需要SEQUENCE对象。');const cert=certificate(root);
    if(cert)return {kind:'certificate',label:'CERTIFICATE',...cert,root};
    if(c.length===2&&c[0].tag===48&&c[1].tag===3)return {kind:'public-key',label:'PUBLIC KEY',algorithm:alg(c[0]),publicBytes:bitValue(c[1]),root};
    if(c.length>=3&&c[0].tag===2&&c[1].tag===48&&c[2].tag===4){const algorithm=privateKeyInfoSchema(root);return {kind:'private-key',label:'PRIVATE KEY',algorithm,privateBytes:c[2].value,root};}
    if(c.length===2&&c[0].tag===48&&c[1].tag===4)return {kind:'encrypted-private-key',label:'ENCRYPTED PRIVATE KEY',algorithm:alg(c[0]),root};
    if(c.length>=2&&c[0].tag===2&&c[1].tag===4){const curve=ecPrivateSchema(root);return {kind:'ec-private-key',label:'EC PRIVATE KEY',algorithm:curve?{oid:O.ec,curve,name:curve===O.sm2?'SM2':'EC'}:{oid:O.ec,curve:null,name:'EC（曲线未声明）'},privateBytes:c[1].value,root};}
    if(c.length>=3&&c.slice(0,3).every(n=>n.tag===2)){rsaPrivateSchema(root);return {kind:'rsa-private-key',label:'RSA PRIVATE KEY',algorithm:{oid:O.rsa,name:'RSA'},root};}
    if(c.length===2&&c.every(n=>n.tag===2))return {kind:'rsa-public-key',label:'RSA PUBLIC KEY',algorithm:{oid:O.rsa,name:'RSA'},root};
    if(c.length===2&&c[0].tag===6&&[O.signed,'1.2.156.10197.6.1.4.2.2'].includes(oidValue(c[0]))&&c[1].tag===160)return {kind:'certificate-bundle',label:'PKCS7',root};
    if(c.length===4&&c[0].tag===48&&c[1].tag===48&&c[2].tag===3&&c[3].tag===3)return {kind:'sm2-envelope',label:'SM2 ENVELOPED PRIVATE KEY',algorithm:alg(c[0]),root};
    if(c.length===3&&c[0].tag===48&&c[1].tag===48&&c[2].tag===3&&c[0].children[0]?.tag===2&&c[0].children[1]?.tag===48&&c[0].children[2]?.tag===48&&c[0].children[2].children[1]?.tag===3)return {kind:'request',label:'CERTIFICATE REQUEST',root};
    if(crl(root))return {kind:'crl',label:'X509 CRL',root};
    return {kind:'unknown',label:null,root};
  }
  function describe(input) {
    const result=describeValue(input),notes=collectCompatibility(result.root);
    if(notes.length)result.compatibility={format:'ASN.1',notes,sourceBytesBase64:base64(input)};
    return result;
  }
  const labelKinds=Object.freeze({'CERTIFICATE':'certificate','X509 CERTIFICATE':'certificate','PUBLIC KEY':'public-key','PRIVATE KEY':'private-key','ENCRYPTED PRIVATE KEY':'encrypted-private-key','EC PARAMETERS':'ec-parameters','EC PRIVATE KEY':'ec-private-key','RSA PRIVATE KEY':'rsa-private-key','RSA PUBLIC KEY':'rsa-public-key','PKCS7':'certificate-bundle','CMS':'certificate-bundle','CERTIFICATE REQUEST':'request','NEW CERTIFICATE REQUEST':'request','X509 CRL':'crl','SM2 ENVELOPED PRIVATE KEY':'sm2-envelope'});
  // Local text files may carry a BOM. Remove only the encoding marker, not
  // interior characters, comments or passwords. UTF-16 requires an explicit
  // BOM; raw DER and unmarked binary are never guessed to be UTF-16 text.
  function decodeTextFile(value,maximum=MAX) {
    check(Number.isSafeInteger(maximum)&&maximum>=1&&maximum<=128*1048576,'文本读取预算无效。');
    if(typeof value==='string') {
      check(value.length<=maximum*2&&enc.encode(value).length<=maximum*2,'文本过大。');
      return value.charCodeAt(0)===0xfeff?value.slice(1):value;
    }
    check(value instanceof Uint8Array&&value.length<=maximum,'文本文件字节超出调用方预算。');
    const data=value;
    check(!(data[0]===0&&data[1]===0&&data[2]===254&&data[3]===255)&&
      !(data[0]===255&&data[1]===254&&data[2]===0&&data[3]===0),'不支持UTF-32文本文件；请另存为UTF-8或带BOM的UTF-16。');
    const encoding=data[0]===255&&data[1]===254?'utf-16le':data[0]===254&&data[1]===255?'utf-16be':'utf-8';
    try { return new TextDecoder(encoding,{fatal:true}).decode(data); }
    catch { throw Error('文本文件编码不完整或无效；UTF-16需要BOM，未替换或删除错误字节。'); }
  }
  const pemBoundary=/-----BEGIN(?: [A-Za-z0-9][A-Za-z0-9 .#/_+-]*|CERTIFICATE)-----/i;
  function readPemMaterial(text) {
    if(/-----BEGINCERTIFICATE-----/i.test(text)){
      // A deployed certificate export omits the one label separator. Accept
      // only this exact, matching, single-certificate envelope. Do not strip
      // arbitrary markers, discard adjacent objects or repair signed bytes.
      const match=/^\s*-----BEGINCERTIFICATE-----([\s\S]*?)-----ENDCERTIFICATE-----\s*$/i.exec(text);
      check(match,'无空格CERTIFICATE装甲须首尾一致且只包含一个完整对象。');
      const decoded=decodeBase64Material(match[1]),der=decoded.bytes,item=describe(der);
      check(item.kind==='certificate','无空格CERTIFICATE装甲内部必须是完整X.509证书。');
      return [{der,...item,compatibility:{format:'PEM',notes:['兼容CERTIFICATE装甲缺少标识空格；原始装甲与证书字节均已保留。',...decoded.notes,...(item.compatibility?.notes||[])],sourceText:text,annotations:[]}}];
    }
    const re=/-----BEGIN ([A-Za-z0-9][A-Za-z0-9 .#/_+-]*)-----([\s\S]*?)-----END ([A-Za-z0-9][A-Za-z0-9 .#/_+-]*)-----/gi;
    const objects=[],notes=[],annotations=[],boundaries=[];let match,end=0;
    const annotation=(value,offset)=>{
      // A second broken block is not an annotation: never silently lose an object.
      check(!/-----\s*(?:BEGIN|END)\b/i.test(value),'PEM包含未闭合或额外边界，未遗漏其中对象。');
      if(value.trim())annotations.push({offset,text:value});
    };
    while((match=re.exec(text))) {
      annotation(text.slice(end,match.index),end);check(objects.length<MAX_OBJECTS,'PEM对象过多。');
      const decoded=decodeBase64Material(match[2]),der=decoded.bytes,item=describe(der),label=match[1].toUpperCase();
      notes.push(...decoded.notes,...(item.compatibility?.notes||[]));
      if(match[1]!==match[3])notes.push('PEM首尾标签不同；以完整内部对象为准，原标签已保留。');
      if(!labelKinds[label]||labelKinds[label]!==item.kind)notes.push('PEM标签与内容类型不同或为厂商标签；实际类型为'+item.kind+'，未按标签替换算法。');
      else if(label!==match[1])notes.push('兼容PEM标签大小写；内部对象未改写。');
      objects.push({der,...item});boundaries.push(match.index,match.index+match[0].toUpperCase().lastIndexOf('-----END '));end=re.lastIndex;
    }
    check(objects.length,'未找到可完整读取的PEM对象。');annotation(text.slice(end),end);
    // Vendor labels may contain hyphens. A greedy label must not absorb a
    // second BEGIN/END boundary and silently lose the preceding broken object.
    const markers=[...text.matchAll(/-----\s*(?:BEGIN|END)\b/gi)].map(m=>m.index);
    check(markers.length===boundaries.length&&markers.every((at,i)=>at===boundaries[i]),'PEM包含相邻、嵌套或未闭合边界；未遗漏其中对象。');
    for(let i=0;i<objects.length;i++)if(objects[i].kind==='ec-parameters'&&objects.length>1){
      const key=objects[i+1];
      check(key?.kind==='ec-private-key','EC PARAMETERS须紧邻其后的EC PRIVATE KEY；不能猜测参数所属对象。');
      check(key.algorithm.curve&&key.algorithm.curve===objects[i].algorithm.curve,'EC PARAMETERS与私钥显式曲线缺失或冲突；未修改私钥或替换曲线。');
      notes.push('EC PARAMETERS与随后私钥的显式命名曲线一致；两个原始对象均已保留，参数块不是另一把密钥。');
    }
    if(annotations.length)notes.push('PEM附带说明/Bag Attributes等文本已保留在兼容记录，不作为密钥或签名数据。');
    if(notes.length) {
      const compatibility={format:'PEM',notes:[...new Set(notes)],sourceText:text,annotations};
      for(const object of objects)object.compatibility=compatibility;
    }
    return objects;
  }
  function importData(value,format='auto') {
    check(['auto','der','pem','base64','hex'].includes(format),'请选择PEM/DER/Hex/Base64。');
    let text;
    if(value instanceof Uint8Array) {
      bytes(value);
      if(['pem','base64','hex'].includes(format))text=decodeTextFile(value);
      else if(format==='auto') {
        if(value[0]===48){try{const item=describe(value);return [{der:new Uint8Array(value),...item}];}catch{}}
        // Binary DER has priority. Text annotations before a PEM boundary are
        // accepted only when the complete file decodes and a boundary exists.
        try { const candidate=decodeTextFile(value);if(pemBoundary.test(candidate))text=candidate; } catch {}
      }
      if(text===undefined){const der=bytes(value);return [{der:new Uint8Array(der),...describe(der)}];}
    } else text=decodeTextFile(value);
    if(format==='pem'||format==='auto'&&pemBoundary.test(text))return readPemMaterial(text);
    check(format!=='auto','无明确PEM头时请选择Hex或Base64，不猜测含糊编码。');
    const decoded=format==='base64'?decodeBase64Material(text):null;
    const der=format==='hex'?unhex(text):decoded?.bytes;check(der,'请选择PEM/DER/Hex/Base64。');
    const result=importData(der,'auto');
    if(decoded?.notes.length)for(const item of result)item.compatibility={format:'Base64',notes:decoded.notes,sourceText:text,...(item.compatibility?{inner:item.compatibility}:{})};
    return result;
  }
  function pem(der){const item=describe(der);check(item.label,'未知对象只能保留DER/Hex/Base64，不能伪造PEM标签。');return `-----BEGIN ${item.label}-----\n${base64(der).match(/.{1,64}/g).join('\n')}\n-----END ${item.label}-----\n`;}
  function extractCertificates(der){const item=describe(der);if(item.kind==='certificate')return [new Uint8Array(der)];check(item.kind==='certificate-bundle','不是证书或CMS证书集合。');const sd=item.root.children[1].children[0];check(sd?.tag===48,'SignedData无效。');const bag=sd.children.find(n=>n.tag===160);check(bag,'容器没有证书集合。');check(bag.children.length<=MAX_OBJECTS,'证书数量过多。');return bag.children.map(n=>{check(certificate(n),'集合含非X.509证书，未静默丢弃。');return new Uint8Array(n.raw);});}
  function certificateBundle(list){check(list.length>0&&list.length<=MAX_OBJECTS,'证书数量须为1至512。');for(const der of list)check(describe(der).kind==='certificate','只能打包证书。');const sorted=[...list].sort((a,b)=>{for(let i=0;i<Math.min(a.length,b.length);i++)if(a[i]!==b[i])return a[i]-b[i];return a.length-b.length;});return seq(oid(O.signed),tlv(160,seq(int(1),tlv(49,new Uint8Array()),seq(oid(O.data)),tlv(160,cat(...sorted)),tlv(49,new Uint8Array()))));}
  function ecComputationKey(input) {
    const root=materialParse(input);ecPrivateSchema(root);
    return seq(...root.children.slice(0,2).map(n=>canonicalize(n.raw)),
      ...root.children.slice(2).sort((a,b)=>a.tag-b.tag).map(n=>canonicalize(n.raw)));
  }
  function toPkcs8(der){
    const d=describe(der);
    if(d.kind==='private-key'){
      const c=d.root.children,known=[O.rsa,O.pss,O.ec,'1.2.840.10040.4.1','1.3.101.110','1.3.101.111','1.3.101.112','1.3.101.113'].includes(d.algorithm.oid);
      const seedWidth={'1.3.101.110':32,'1.3.101.111':56,'1.3.101.112':32,'1.3.101.113':57}[d.algorithm.oid];
      const inner=seedWidth&&d.privateBytes.length===seedWidth?oct(d.privateBytes):d.algorithm.oid===O.ec?ecComputationKey(d.privateBytes):known?canonicalize(d.privateBytes):d.privateBytes;
      // Attribute values may contain certificates: keep their original TLVs.
      return seq(canonicalize(c[0].raw),canonicalize(c[1].raw),oct(inner),...c.slice(3).map(n=>n.raw));
    }
    if(d.kind==='rsa-private-key')return seq(int(0),seq(oid(O.rsa),tlv(5,new Uint8Array())),oct(canonicalize(der)));
    if(d.kind==='ec-private-key'){check(d.algorithm.curve,'SEC1未声明曲线，不能猜测。');return seq(int(0),seq(oid(O.ec),oid(d.algorithm.curve)),oct(ecComputationKey(der)));}
    throw Error('不是可转换的明文私钥；受保护对象需要先解封。');
  }
  function unwrapPrivate(der){const d=describe(der);check(d.kind==='private-key','需要PKCS#8。');check(d.root.children.length===3,'包含属性/公钥扩展，提取会丢字段；请保留PKCS#8。');if(d.algorithm.oid===O.rsa){check(describe(d.privateBytes).kind==='rsa-private-key','RSA私钥结构不符。');return new Uint8Array(d.privateBytes);}if(d.algorithm.oid===O.ec){check(d.algorithm.curve,'显式曲线暂不重写。');const inner=materialParse(d.privateBytes);ecPrivateSchema(inner,d.algorithm.curve);const declared=inner.children.find(n=>n.tag===160);if(declared)check(oidValue(declared.children[0])===d.algorithm.curve,'内外曲线参数冲突。');return declared?new Uint8Array(d.privateBytes):seq(...inner.children.slice(0,2).map(n=>n.raw),tlv(160,oid(d.algorithm.curve)),...inner.children.slice(2).map(n=>n.raw));}throw new Error('该算法不能降为PKCS#1/SEC1；RSA-PSS限制不会被丢弃。');}
  // Extracting a located public field never authenticates its containing
  // certificate/CSR. Keep format issues separate from the computation SPKI.
  function publicKeyDetails(der) {
    let d=describe(der);const sourceKind=d.kind,notes=[...(d.compatibility?.notes||[])];
    if(d.kind==='certificate')d=describe(d.spki);
    else if(d.kind==='request'){
      notes.push('从CSR提取公钥；未验证请求签名或身份');
      d=describe(d.root.children[0].children[2].raw);
    }else if(d.kind==='unknown'){
      const c=d.root.children,t=c[0]?.children,i=t?.[0]?.tag===160?1:0;
      check(c.length===3&&c[0].tag===48&&c[1].tag===48&&c[2].tag===3&&
        t?.[i]?.tag===2&&t.slice(i+1,i+6).length===5&&t.slice(i+1,i+6).every(n=>n.tag===48)&&
        t[i+3].children.length===2&&t[i+3].children.every(n=>[23,24].includes(n.tag)),
        '未能唯一定位证书或CSR公钥字段；未猜测其他容器。');
      bitValue(c[2]);alg(t[i+1]);alg(c[1]);
      if(!sameAlgorithm(t[i+1],c[1]))notes.push('证书内外签名算法不一致；仅提取公钥，不给出证书有效结论');
      else notes.push('证书存在结构/格式问题；仅提取已定位公钥，原问题未改成通过');
      d=describe(t[i+5].raw);
    }
    let spki;
    if(d.kind==='public-key'){
      const pub=[O.rsa,O.pss].includes(d.algorithm.oid)?canonicalize(d.publicBytes):d.publicBytes;
      spki=seq(canonicalize(d.algorithm.raw),bit(pub));
    }else if(d.kind==='rsa-public-key'){
      for(const n of d.root.children)positiveInteger(n,'RSA公钥分量');
      spki=seq(seq(oid(O.rsa),tlv(5,new Uint8Array())),bit(canonicalize(der)));
      notes.push('PKCS#1 n/e已包装为同值SPKI计算副本');
    }else throw Error('公钥提取需要证书、CSR、SPKI或PKCS#1公钥；不会凭空生成私钥。');
    return {spki,sourceKind,notes,signature:'not-verified',trust:'not-evaluated'};
  }
  function publicKey(der){return publicKeyDetails(der).spki;}
  function sm2Scalar(der){
    const outer=describe(der),info=outer.kind==='private-key'?outer:null;
    check(!info||info.algorithm.oid===O.ec&&info.algorithm.curve===O.sm2,'需要明确SM2曲线的私钥');
    const inner=info?materialParse(info.privateBytes):outer.root,curve=ecPrivateSchema(inner,info?.algorithm.curve);
    check((info?.algorithm.curve||curve)===O.sm2,'未声明SM2曲线，不能猜测');
    let value=inner.children[1].value;while(value.length>32&&value[0]===0)value=value.subarray(1);
    check(value.length>0&&value.length<=32,'SM2标量超过32字节');
    const out=new Uint8Array(32);out.set(value,32-value.length);
    const n=BigInt('0x'+hex(out));check(n>0n&&n<0xfffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123n,'SM2私钥标量越界');return out;
  }
  function checkSm2Declarations(der,pub){
    const outer=describe(der),inner=outer.kind==='private-key'?materialParse(outer.privateBytes):outer.root;
    const fields=[...inner.children.filter(n=>n.tag===161).map(n=>n.children[0]),
      ...(outer.kind==='private-key'?outer.root.children.filter(n=>n.tag===129):[])];
    for(const node of fields){check([3,129].includes(node?.tag)&&node.value[0]===0,'SM2附带公钥不是完整字节');
      let value=node.value.subarray(1);if(value.length===33){check(scope.WorkspaceStandardKeyFormats?.normalizeEcPoint,'曲线点模块未加载');value=scope.WorkspaceStandardKeyFormats.normalizeEcPoint('SM2',value);}
      check(equal(value,pub),'SM2私钥与所带公钥不匹配，未忽略声明');}
  }
  function sm2Pkcs8(scalar,pub){check(scalar.length===32&&pub.length===65&&pub[0]===4,'SM2密钥长度错误。');return seq(int(0),seq(oid(O.ec),oid(O.sm2)),oct(seq(int(1),oct(scalar),tlv(161,bit(pub)))));}
  function sm2Public(der){
    const d=describe(publicKey(der));check(d.algorithm.oid===O.ec&&d.algorithm.curve===O.sm2,'需要SM2证书或SM2 SPKI。');
    let pub=d.publicBytes;
    if(pub.length===33&&[2,3].includes(pub[0])){
      const normalize=scope.WorkspaceStandardKeyFormats?.normalizeEcPoint;
      check(typeof normalize==='function','SM2压缩公钥解码模块未加载，未进行密钥封装。');
      // Preserve the original certificate/SPKI; the envelope still encodes the
      // existing uncompressed-point profile, using the shared curve checks.
      pub=normalize('SM2',pub);
    }
    check(pub instanceof Uint8Array&&pub.length===65&&pub[0]===4,'SM2公钥必须为完整压缩点或未压缩点。');
    return new Uint8Array(pub);
  }
  function cipherRaw(node){const c=node.children;check(node.tag===48&&c.length===4&&c[0].tag===2&&c[1].tag===2&&c[2].tag===4&&c[2].value.length===32&&c[3].tag===4&&c[3].value.length===16,'SM2保护密钥密文必须为x/y/C3/C2（C2为16字节）。');const coord=n=>{check(!(n.value[0]&128),'坐标为负。');let b=n.value;if(b[0]===0)b=b.subarray(1);check(b.length<=32,'坐标过长。');const out=new Uint8Array(32);out.set(b,32-b.length);return out;};return cat(Uint8Array.of(4),coord(c[0]),coord(c[1]),c[2].value,c[3].value);}
  function cipherDer(raw){check(raw.length===113&&raw[0]===4,'保护密钥SM2密文长度不符。');return seq(int(raw.subarray(1,33)),int(raw.subarray(33,65)),oct(raw.subarray(65,97)),oct(raw.subarray(97)));}
  const envelopeBytes=(value,length,label)=>{
    check(value instanceof Uint8Array&&value.length===length,`${label}必须返回${length}字节数据。`);
    return value;
  };
  async function openSm2Envelope(der,protectionPrivate,backend,expectedCertificate=null){
    // Pin all input material before the first asynchronous primitive call.
    const d=describe(new Uint8Array(bytes(der)));check(d.kind==='sm2-envelope','不是SM2密钥对保护结构。');const c=d.root.children,a=d.algorithm;
    check([O.sm4,O.sm4ecb].includes(a.oid)&&(!a.param||(a.param.tag===5&&a.param.value.length===0)),'当前仅支持SM4-ECB、无填充配置，不猜测其他保护算法。');
    const pub=bitValue(c[2]),encrypted=bitValue(c[3]);check(pub.length===65&&pub[0]===4&&encrypted.length===32,'要求65字节公钥、32字节被加密标量；不截断、补密文或猜填充。');
    const expected=expectedCertificate?sm2Public(expectedCertificate):null;
    const protectionCopy=new Uint8Array(bytes(protectionPrivate)),wrapping=sm2Scalar(protectionCopy);let key,scalar;
    try{
      const wrappingPublic=envelopeBytes(await backend.sm2Public(wrapping),65,'SM2保护公钥推导');checkSm2Declarations(protectionCopy,wrappingPublic);
      key=envelopeBytes(await backend.sm2Decrypt(cipherRaw(c[1]),wrapping),16,'SM2保护密钥解封');
      scalar=envelopeBytes(await backend.sm4Ecb(encrypted,key,false),32,'SM4私钥解封');
      const actual=envelopeBytes(await backend.sm2Public(scalar),65,'SM2公钥推导');
      check(equal(pub,actual),'解封私钥与包内公钥不匹配。');
      if(expected)check(equal(pub,expected),'加密证书与解封私钥不匹配。');
      return sm2Pkcs8(scalar,pub);
    }finally{protectionCopy.fill(0);wrapping.fill(0);key?.fill(0);scalar?.fill(0);}
  }
  async function sealSm2Envelope(privateDer,recipientDer,backend,expectedCertificate=null){
    const recipient=sm2Public(recipientDer),expected=expectedCertificate?sm2Public(expectedCertificate):null;
    const privateCopy=new Uint8Array(bytes(privateDer)),scalar=sm2Scalar(privateCopy);let key;
    try{
      const pub=envelopeBytes(await backend.sm2Public(scalar),65,'SM2公钥推导');check(pub[0]===4,'SM2推导公钥不是未压缩点。');checkSm2Declarations(privateCopy,pub);
      if(expected)check(equal(pub,expected),'私钥与加密证书不匹配。');
      key=envelopeBytes(backend.random(16),16,'随机保护密钥');
      const encrypted=envelopeBytes(await backend.sm4Ecb(scalar,key,true),32,'SM4私钥封装');
      const wrapped=envelopeBytes(await backend.sm2Encrypt(key,recipient),113,'SM2保护密钥封装');
      return seq(seq(oid(O.sm4ecb),tlv(5,new Uint8Array())),cipherDer(wrapped),bit(pub),bit(encrypted));
    }finally{privateCopy.fill(0);scalar.fill(0);key?.fill(0);}
  }
  async function openPkcs8(der,password,backend){
    // The PBES2 parameters and ciphertext are views into DER. Pin the complete
    // object before PBKDF2 yields so one open operation cannot mix old
    // parameters with ciphertext changed by the caller during that await.
    der=new Uint8Array(bytes(der));
    const d=describe(der);check(d.kind==='encrypted-private-key'&&d.algorithm.oid===O.pbes2,'仅支持PBES2；PBES1/PKCS#12不能冒充PBES2。');
    const p=d.algorithm.param;check(p?.tag===48&&p.children.length===2,'PBES2参数无效。');const kdf=alg(p.children[0]),cipher=alg(p.children[1]);check(kdf.oid===O.pbkdf2&&kdf.param?.tag===48,'仅支持PBKDF2。');
    const c=kdf.param.children;check(c.length>=2&&c.length<=4&&c[0].tag===4&&c[0].value.length>=1&&c[0].value.length<=64,'PBKDF2盐参数不支持。');const rounds=number(c[1]);check(rounds>=1&&rounds<=1000000,'PBKDF2迭代次数超出1至1000000的计算预算。');
    let pos=2,declared=null;if(c[pos]?.tag===2)declared=number(c[pos++]);let hash='SHA-1';if(c[pos]){const prf=alg(c[pos++]);check(Object.hasOwn({[O.sha1]:'SHA-1','1.2.840.113549.2.8':'SHA-224',[O.sha256]:'SHA-256','1.2.840.113549.2.10':'SHA-384','1.2.840.113549.2.11':'SHA-512'},prf.oid)&&(!prf.param||prf.param.tag===5),'PRF暂不支持。');hash=({[O.sha1]:'SHA-1','1.2.840.113549.2.8':'SHA-224',[O.sha256]:'SHA-256','1.2.840.113549.2.10':'SHA-384','1.2.840.113549.2.11':'SHA-512'})[prf.oid];}check(pos===c.length,'PBKDF2含额外参数。');
    const length={[O.aes128]:16,[O.aes192]:24,[O.aes256]:32}[cipher.oid];check(length&&cipher.param?.tag===4&&cipher.param.value.length===16,'当前PBES2只支持AES-CBC128/192/256与16字节IV。');check(declared==null||declared===length,'PBKDF2声明密钥长度与密码不符。');
    const encrypted=d.root.children[1].value;check(encrypted.length&&encrypted.length%16===0,'密文长度无效。');let key,plain;
    try{key=await backend.pbkdf2(enc.encode(String(password)),c[0].value,rounds,length,hash);plain=await backend.aesCbc(encrypted,key,cipher.param.value,false);check(describe(plain).kind==='private-key','口令错误或解密结果不是PKCS#8。');return plain;}catch(e){plain?.fill(0);throw new Error(`私钥解密失败：${e.message}`);}finally{key?.fill(0);}
  }
  async function sealPkcs8(der,password,backend,rounds=200000){
    check(String(password).length>0,'重新保护必须提供非空口令。');check(Number.isSafeInteger(rounds)&&rounds>=10000&&rounds<=1000000,'输出迭代次数应为10000至1000000。');const plain=toPkcs8(der),salt=backend.random(16),iv=backend.random(16);let key;
    try{key=await backend.pbkdf2(enc.encode(String(password)),salt,rounds,32,'SHA-256');const ciphertext=await backend.aesCbc(plain,key,iv,true);return seq(seq(oid(O.pbes2),seq(seq(oid(O.pbkdf2),seq(oct(salt),int(rounds),seq(oid(O.sha256),tlv(5,new Uint8Array())))),seq(oid(O.aes256),oct(iv)))),oct(ciphertext));}finally{key?.fill(0);plain.fill(0);}
  }
  // Export provenance is independent of a successful cryptographic result.
  // Capture before any asynchronous engine call or caller-owned buffer wipe.
  // Original representation is stored once per source; object bytes and their
  // stable IDs make one-to-many extraction and many-to-one packing traceable.
  function sourceEvidence(value,options={},objects=[]) {
    const id=String(options.id||'source-1'),isText=typeof value==='string';
    check(isText||value instanceof Uint8Array,'原始材料需要文本或字节数组。');
    const representation=isText?{type:'text',text:value}:{type:'bytes',base64:base64(value)};
    const cleanCompatibility=v=>{
      if(!v)return undefined;
      const result=JSON.parse(JSON.stringify(v));
      // Only known duplicate source fields are removed. Vendor metadata stays
      // intact even when it uses a property named sourceText or inner.
      delete result.sourceText;delete result.sourceBytesBase64;delete result.sourceRepresentation;
      if(v.inner)result.inner=cleanCompatibility(v.inner);
      return result;
    };
    return {id,name:String(options.name||'文本输入'),role:options.role||'source',inputFormat:options.format||'auto',
      byteLength:isText?enc.encode(value).length:value.length,representation,
      objects:objects.map((item,i)=>({id:`${id}:${i+1}`,kind:item.kind||'unknown',
        byteLength:item.der.length,derBase64:base64(item.der),
        ...(item.path?{path:item.path}:{}),...(item.label?{label:item.label}:{}),
        ...(item.compatibility?{compatibility:cleanCompatibility(item.compatibility)}:{}),
        ...(item.attributes?{attributes:JSON.parse(JSON.stringify(item.attributes))}:{})}))};
  }
  function outputEvidence(name,kind,data,sourceObjectIds,options={}) {
    return {file:name,kind,byteLength:typeof data==='string'?enc.encode(data).length:data.length,
      outputFormat:options.format||'der',operation:options.operation||'convert',
      sourceObjectIds:[...sourceObjectIds],supportingObjectIds:[...(options.supportingObjectIds||[])],
      ...(options.path?{path:options.path}:{}),
      ...(options.decodedBytes instanceof Uint8Array?{decodedByteLength:options.decodedBytes.length}:{})};
  }
  function provenance(action,sources,outputs) {
    // JSON copy is the handoff boundary: changes or cleanup of a source record
    // after this call cannot rewrite the evidence attached to an existing job.
    return JSON.parse(JSON.stringify({schema:'oct.conversion.provenance.v1',action,sources,outputs,
      trust:'not-evaluated',notice:'原始表示、解析对象与输出文件分别记录；来源关联不等于签名、身份或证书信任验证。'}));
  }
  scope.WorkspaceCertificateConversion=Object.freeze({MAX,O,finishCbc,sourceEvidence,outputEvidence,provenance,parse,materialParse,canonicalize,oidValue,number,describe,importData,decodeTextFile,decodeBase64Material,pem,hex,unhex,base64,unbase64,extractCertificates,certificateBundle,toPkcs8,unwrapPrivate,publicKey,publicKeyDetails,sm2Scalar,sm2Public,openSm2Envelope,sealSm2Envelope,openPkcs8,sealPkcs8});
})(globalThis);
