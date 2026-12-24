/* Standard asymmetric-key encodings: RFC 7517/7518/8037/8410, RFC 4253/5656.
 * No key generation, server requests, keystore password changes or trust policy.
 * Inputs containing application restrictions are not silently downgraded.
 */
(function (scope) {
  'use strict';
  const C = scope.WorkspaceCertificateConversion;
  if (!C) throw new Error('证书转换基础模块未加载。');
  const MAX_TEXT = 2 * 1048576, MAX_KEYS = 128, MAX_KEY_BYTES = 65536;
  const encoder = new TextEncoder();
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  function cat(...parts) {
    const length = parts.reduce((n, p) => n + p.length, 0);
    check(length <= MAX_KEY_BYTES, '单个标准密钥最多64 KiB。');
    const out = new Uint8Array(length); let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
  }
  const equal = (a,b) => a.length === b.length && a.every((v,i) => v === b[i]);
  function tlv(tag, data) {
    let n = data.length, length = [];
    do { length.unshift(n & 255); n = Math.floor(n / 256); } while (n);
    return cat(Uint8Array.from([tag, ...(data.length < 128 ? [data.length] : [128 + length.length, ...length])]), data);
  }
  const seq = (...p) => tlv(48, cat(...p)), oct = p => tlv(4,p), bit = p => tlv(3,cat(Uint8Array.of(0),p));
  function oid(text) {
    const arcs = text.split('.').map(BigInt), out = [];
    for (let n of [arcs[0]*40n+arcs[1], ...arcs.slice(2)]) {
      const block = [Number(n & 127n)];
      while ((n >>= 7n) > 0n) block.unshift(Number(n & 127n) | 128);
      out.push(...block);
    }
    return tlv(6, Uint8Array.from(out));
  }
  const positive = node => {
    check(node?.tag === 2 && node.value.length && !(node.value[0] & 128), '需要非负ASN.1整数。');
    return node.value.length > 1 && node.value[0] === 0 ? node.value.subarray(1) : node.value;
  };
  const magnitude = data => { let at=0;while(at<data.length-1&&data[at]===0)at++;return data.subarray(at); };
  const integer = data => { data=magnitude(data);return tlv(2,data[0]&128?cat(Uint8Array.of(0),data):data); };
  const zero = () => integer(Uint8Array.of(0));
  const b64u = bytes => C.base64(bytes).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  function unb64u(text, size) {
    check(typeof text==='string'&&text.length>0&&text.length<=16384,'密钥字段需要预算内的Base64字节表示。');
    const out=C.unbase64(text);
    check(out.length>0&&(size==null||out.length===size),'密钥字段有效字节长度不正确。');
    return out;
  }
  const unsigned = data => {
    // RSA parameters are unsigned integers, not fixed-width opaque byte strings.
    data=magnitude(data);check(data.length>0&&data.length<=1024,'RSA字段最多8192位。');
    return BigInt('0x'+C.hex(data));
  };
  function ecComponent(text,width) {
    const value=magnitude(unb64u(text));check(value.length<=width,'EC整数超过所选曲线宽度。');
    const out=new Uint8Array(width);out.set(value,width-value.length);return out;
  }
  const inputEvidence=new WeakMap();
  function compatibility(der) {
    const saved=inputEvidence.get(der);if(saved)return saved;
    const d=C.describe(der),notes=[...(d.compatibility?.notes||[])];
    if(d.kind==='private-key'&&d.root.children.length>3)notes.push('PKCS#8附加属性/外层公钥已保留；裸密钥不承载原属性，外层公钥在推导时另行核对。');
    return notes.length?{format:'ASN.1 key',notes,sourceBytesBase64:C.base64(der)}:null;
  }
  // Original source bytes/text are stored once. Large vendor metadata stays
  // there, rather than being copied into every derived-key record and file.
  function compactCompatibility(record) {
    if(!record||typeof record!=='object')return record;
    const out={...record};
    for(const key of ['sourceText','sourceBytesBase64','sourceRepresentation'])if(out[key]!=null){
      const n=typeof out[key]==='string'?out[key].length:JSON.stringify(out[key]).length;
      if(n>4096){delete out[key];out.originalSourceReference='sourceRepresentation';}
    }
    for(const key of ['metadata','setMetadata'])if(out[key]&&JSON.stringify(out[key]).length>4096){
      out[key+'Reference']={source:'sourceRepresentation',jsonPointer:out.jsonPointer||'',members:Object.keys(out[key])};delete out[key];
    }
    for(const key of ['keys','records'])if(Array.isArray(out[key]))out[key]=out[key].map(compactCompatibility);
    if(out.inner)out.inner=compactCompatibility(out.inner);
    return out;
  }
  const curves = Object.freeze({
    'P-256': Object.freeze({oid:'1.2.840.10045.3.1.7',width:32,ssh:'nistp256',p:0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,a:0xffffffff00000001000000000000000000000000fffffffffffffffffffffffcn,b:0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn}),
    'P-384': Object.freeze({oid:'1.3.132.0.34',width:48,ssh:'nistp384',p:0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,a:0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffcn,b:0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn}),
    'P-521': Object.freeze({oid:'1.3.132.0.35',width:66,ssh:'nistp521',p:(1n<<521n)-1n,a:(1n<<521n)-4n,b:0x51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00n}),
    'secp256k1': Object.freeze({oid:'1.3.132.0.10',width:32,ssh:null,p:0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn,a:0n,b:7n})
  });
  const okp = Object.freeze({Ed25519:['1.3.101.112',32],Ed448:['1.3.101.113',57],X25519:['1.3.101.110',32],X448:['1.3.101.111',56]});
  Object.values(okp).forEach(Object.freeze);
  // Point normalization is an encoding operation, never signature verification.
  // All listed fields are prime fields with p = 3 (mod 4), cofactor 1.
  // SM2 is comparison-only here; it is NOT added to the JWK/SSH curve mappings.
  const pointCurves = Object.freeze({...curves, SM2: Object.freeze({
    oid:C.O.sm2,width:32,
    p:0xfffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffffn,
    a:0xfffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffcn,
    b:0x28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93n
  })});
  function point(name, data) {
    const c = Object.hasOwn(pointCurves,name) ? pointCurves[name] : null;
    check(c && data instanceof Uint8Array, 'EC点需要已支持的命名曲线及字节数据。');
    const compressed = (data[0] === 2 || data[0] === 3) && data.length === 1+c.width;
    check(compressed || (data[0] === 4 && data.length === 1+2*c.width),
      'EC点须为完整压缩或未压缩表示；不接受混合点、无穷远点或缺失前缀。');
    const x = BigInt('0x'+C.hex(data.subarray(1,1+c.width)));
    check(x < c.p, 'EC公钥横坐标超出声明曲线范围。');
    const rhs = (x*x%c.p*x+c.a*x+c.b)%c.p;
    let y;
    if (compressed) {
      let power = (c.p+1n)/4n, base = rhs; y = 1n;
      while (power) { if (power&1n) y=y*base%c.p; base=base*base%c.p; power>>=1n; }
      check(y*y%c.p === rhs, '压缩EC公钥不对应声明曲线上的点。');
      if (Number(y&1n) !== (data[0]&1)) y=c.p-y;
    } else y=BigInt('0x'+C.hex(data.subarray(1+c.width)));
    check(y < c.p && y*y%c.p === rhs, 'EC公钥点不在声明曲线上或符号位无效。');
    return cat(Uint8Array.of(4),data.subarray(1,1+c.width),C.unhex(y.toString(16).padStart(c.width*2,'0')));
  }
  function samePublic(first, second) {
    const x=C.describe(C.publicKey(first)),y=C.describe(C.publicKey(second));
    if(x.kind!=='public-key'||y.kind!=='public-key'||x.algorithm.oid!==y.algorithm.oid)return false;
    if(x.algorithm.oid===C.O.rsa)return (!x.algorithm.param||x.algorithm.param.tag===5)&&
      (!y.algorithm.param||y.algorithm.param.tag===5)&&equal(x.publicBytes,y.publicBytes);
    // Preserve algorithm restrictions, including RSA-PSS and EC curve parameters.
    if(!equal(x.algorithm.raw,y.algorithm.raw))return false;
    if(x.algorithm.oid===C.O.ec){
      const entry=Object.entries(pointCurves).find(([,c])=>c.oid===x.algorithm.curve);
      if(entry)return equal(point(entry[0],x.publicBytes),point(entry[0],y.publicBytes));
      // Unknown/explicit curves keep the historical exact-encoding comparison.
      // Different encodings are unsupported here, not evidence of different keys.
      if(!equal(x.publicBytes,y.publicBytes))throw Object.assign(Error('该EC曲线暂不支持跨编码配对；请使用相同公钥表示。'),{code:'UNSUPPORTED_EC_POINT_COMPARISON'});
    }
    return equal(x.publicBytes,y.publicBytes);
  }
  function sshName(data, label) {
    check(data.length>0&&data.length<=64&&data.every(b=>b>=33&&b<=126&&b!==44),
      `SSH${label}须为原始可打印ASCII名称，不接受BOM、空白或控制字符。`);
    return String.fromCharCode(...data);
  }
  function fields(value, allowed) {
    check(value && typeof value === 'object' && !Array.isArray(value), '需要JWK对象。');
    // Optional and vendor metadata does not invalidate an offline key value.
    // Keep it as evidence; bare PKCS#8/SPKI does not enforce a JWK usage policy.
    return Object.fromEntries(Object.entries(value).filter(([key])=>!allowed.includes(key)));
  }
  // Duplicate JSON members are rejected before JSON.parse can overwrite them.
  function parseJson(text) {
    check(typeof text === 'string' && text.length <= MAX_TEXT && encoder.encode(text).length <= MAX_TEXT, 'JWK/JWKS文本最多2 MiB。');
    let at = 0, nodes = 0;
    const ws = () => { while (/[\x20\t\r\n]/.test(text[at] || 'X')) at++; };
    function str() {
      const start = at++; let escape = false;
      while (at < text.length) {
        const ch = text[at++];
        if (!escape && ch === '"') return JSON.parse(text.slice(start,at));
        if (!escape && ch === '\\') escape = true; else escape = false;
      }
      throw Error('JSON字符串未闭合。');
    }
    function value(depth) {
      ws(); check(depth <= 16 && ++nodes <= 20000, 'JSON嵌套或字段数超过预算。');
      if (text[at] === '"') { str(); return; }
      if (text[at] === '{') {
        at++; ws(); const keys = new Set(); if (text[at] === '}') { at++; return; }
        for (;;) {
          ws(); check(text[at] === '"', 'JSON字段名无效。'); const key = str();
          check(!keys.has(key), 'JSON包含重复字段。'); keys.add(key); ws();
          check(text[at++] === ':', 'JSON缺少冒号。'); value(depth+1); ws();
          const ch = text[at++]; if (ch === '}') return; check(ch === ',', 'JSON分隔符错误。');
        }
      }
      if (text[at] === '[') {
        at++; ws(); if (text[at] === ']') { at++; return; }
        for (;;) { value(depth+1); ws(); const ch=text[at++]; if(ch===']') return; check(ch===',','JSON分隔符错误。'); }
      }
      const m = text.slice(at).match(/^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/);
      check(m, 'JSON值无效。'); at += m[0].length;
    }
    value(0); ws(); check(at === text.length, 'JSON有多余尾部。'); return JSON.parse(text);
  }
  function rsa(j) {
    const n=unsigned(unb64u(j.n)),e=unsigned(unb64u(j.e));
    check(n>3n&&(n&1n)&&e>=3n&&(e&1n)&&e<n,'RSA公钥参数无效。');
    const names=['d','p','q','dp','dq','qi'],count=names.filter(k=>Object.hasOwn(j,k)).length;
    check(count===0||count===6,'RSA私钥需要完整或可推导的CRT参数。');
    if(Object.hasOwn(j,'oth'))check(count===6&&Array.isArray(j.oth)&&j.oth.length>0&&j.oth.length<=32,'多素数RSA需要完整且有界的OtherPrimeInfos');
    if(count){
      const [d,p,q,dp,dq,qi]=names.map(k=>unsigned(unb64u(j[k])));
      check(p>2n&&q>2n&&(p&1n)&&(q&1n)&&p!==q&&d>0n&&d<n,'RSA私钥因子或指数不一致。');
      check(dp===d%(p-1n)&&dq===d%(q-1n)&&qi>0n&&qi<p&&qi*q%p===1n&&d*e%(p-1n)===1n&&d*e%(q-1n)===1n,'RSA CRT参数不一致。');
      let product=p*q;const seen=new Set([p,q]);
      for(const item of j.oth||[]){
        check(item&&typeof item==='object'&&!Array.isArray(item),'OtherPrimeInfo必须为对象');
        const r=unsigned(unb64u(item.r)),di=unsigned(unb64u(item.d)),t=unsigned(unb64u(item.t));
        check(r>2n&&(r&1n)&&!seen.has(r)&&di===d%(r-1n)&&d*e%(r-1n)===1n&&t>0n&&t<r&&t*product%r===1n,'多素数RSA分量或累积CRT系数不匹配');
        product*=r;seen.add(r);check(product<=n,'RSA素因子乘积超过模数');
      }
      check(product===n,'RSA全部素因子乘积与模数不匹配');
    }
    return count>0;
  }
  const rsaAlgorithm = () => seq(oid(C.O.rsa),tlv(5,new Uint8Array()));
  function rsaJwk(der,privateKey){
    const root=C.materialParse(der),ns=root.children;
    const version=privateKey?C.number(ns[0]):0;
    check(root.tag===48&&ns.length===(privateKey?(version===1?10:9):2)&&(!privateKey||version===0||version===1),'RSA私钥版本或字段数错误');
    const j={kty:'RSA'},names=privateKey?['n','e','d','p','q','dp','dq','qi']:['n','e'];
    names.forEach((k,i)=>j[k]=b64u(magnitude(positive(ns[i+(privateKey?1:0)]))));
    if(privateKey&&version===1){
      check(ns[9].tag===48,'OtherPrimeInfos需要SEQUENCE');
      j.oth=ns[9].children.map(x=>{check(x.tag===48&&x.children.length===3,'OtherPrimeInfo需要三项');return Object.fromEntries(['r','d','t'].map((k,i)=>[k,b64u(magnitude(positive(x.children[i])))]));});
    }
    rsa(j);return j;
  }
  function privateInfo(der) {
    check(der instanceof Uint8Array&&der.length<=MAX_KEY_BYTES,'单个私钥最多64 KiB。');
    const data=C.toPkcs8(der),item=C.describe(data),a=item.algorithm,expected=[];
    const outside=item.root.children.find(n=>n.tag===129);
    if(outside){check(outside.value[0]===0&&outside.value.length>1,'OneAsymmetricKey公钥必须字节对齐且非空。');expected.push(seq(a.raw,bit(outside.value.subarray(1))));}
    let algorithm,usage,inner=item.privateBytes,scalar=null;
    try{
      if(a.oid===C.O.rsa){check(!a.param||a.param.tag===5,'RSA算法参数无法无损转换。');rsaJwk(inner,true);}
      else if(a.oid===C.O.ec){
        const entry=Object.entries(curves).find(([,c])=>c.oid===a.curve&&c.ssh);check(entry,'当前后端不支持该私钥曲线，不更换曲线。');
        const ns=C.materialParse(inner).children;check(ns[1]?.tag===4,'SEC1私钥字段错误。');
        scalar=ecComponent(b64u(ns[1].value),entry[1].width);
        const orders={'P-256':0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,'P-384':0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,'P-521':0x1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n};
        const d=BigInt('0x'+C.hex(scalar));check(d>0n&&d<orders[entry[0]],'EC私钥不在所选曲线阶范围，未取模。');
        for(const n of ns.slice(2))if(n.tag===161){const key=n.children[0];check(key?.tag===3&&key.value[0]===0,'SEC1公钥不是完整字节。');expected.push(seq(a.raw,bit(point(entry[0],key.value.subarray(1)))));}
        inner=seq(integer(Uint8Array.of(1)),oct(scalar));algorithm={name:'ECDSA',namedCurve:entry[0]};usage=['sign'];
      }else{
        const entry=Object.entries(okp).find(([,c])=>c[0]===a.oid);check(entry&&!a.param,'当前后端不支持该算法或其参数。');
        const n=C.materialParse(inner);check(n.tag===4&&n.value.length===entry[1][1],'OKP种子长度或嵌套错误。');
        scalar=new Uint8Array(n.value);inner=oct(scalar);algorithm={name:entry[0]};usage=entry[0].startsWith('X')?['deriveBits']:['sign'];
      }
      return {minimal:seq(zero(),a.raw,oct(inner)),algorithm,usage,expected,a:{...a,raw:new Uint8Array(a.raw)},scalar};
    }catch(error){scalar?.fill(0);throw error;}finally{data.fill(0);}
  }
  async function derivePublic(der) {
    const info=privateInfo(der);
    try{
      let result;
      if(info.a.oid===C.O.rsa){const item=C.describe(info.minimal),j=rsaJwk(item.privateBytes,true);result=seq(rsaAlgorithm(),bit(seq(integer(unb64u(j.n)),integer(unb64u(j.e)))));}
      else{
        const subtle=scope.crypto?.subtle;check(subtle&&!scope.cryptoCompatibility?.active,'当前环境没有原生WebCrypto，无法实际推导该EC/OKP公钥。');
        const key=await subtle.importKey('pkcs8',info.minimal,info.algorithm,true,info.usage),j=await subtle.exportKey('jwk',key);
        const pub=j.kty==='EC'?cat(Uint8Array.of(4),unb64u(j.x),unb64u(j.y)):unb64u(j.x);
        result=seq(C.describe(info.minimal).algorithm.raw,bit(pub));
      }
      for(const expected of info.expected)check(samePublic(result,expected),'PKCS#8/SEC1所带公钥与私钥实际推导结果不匹配。');
      return result;
    }finally{info.minimal.fill(0);info.scalar?.fill(0);info.expected.forEach(x=>x.fill(0));}
  }
  async function exportTraditional(der) {
    const before=new Uint8Array(der),info=privateInfo(before);let pub;
    try{
      // Validate declarations using the original, not the stripped backend copy.
      pub=await derivePublic(before);
      const item=C.describe(C.toPkcs8(before));let inner=item.privateBytes;
      if(item.algorithm.oid===C.O.ec){const nodes=C.materialParse(inner).children,tail=nodes.slice(2).map(n=>n.raw);
        if(!nodes.some(n=>n.tag===161))tail.push(tlv(161,bit(C.describe(pub).publicBytes)));
        inner=seq(nodes[0].raw,oct(info.scalar),...tail);}
      const result=C.unwrapPrivate(seq(zero(),item.algorithm.raw,oct(inner))),record=compatibility(before);
      if(record)inputEvidence.set(result,record);return result;
    }finally{info.minimal.fill(0);info.scalar?.fill(0);pub?.fill(0);before.fill(0);}
  }
  // A minimal COSE private key can omit its public coordinates. Derive them
  // from the exact supplied scalar/seed; never replace an unsupported curve.
  // EC components are unsigned integers. OKP seeds remain fixed byte strings.
  function normalizeEcInteger(name,value) {
    check(value instanceof Uint8Array && value.length > 0 && value.length <= MAX_KEY_BYTES,'EC整数需要完整、有界的字节表示。');
    const c=Object.hasOwn(curves,name)?curves[name]:null;
    check(c,'EC整数的曲线未支持。');
    return ecComponent(b64u(value),c.width);
  }
  async function importPrivateScalar(name, value) {
    check(value instanceof Uint8Array, '私钥分量必须为字节串。');
    const c=Object.hasOwn(curves,name)?curves[name]:null, o=Object.hasOwn(okp,name)?okp[name]:null;
    check(c||o, '私钥曲线未支持。');
    const orders={
      'P-256':0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
      'P-384':0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
      'P-521':0x1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n,
      secp256k1:0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
    };
    if(c)value=normalizeEcInteger(name,value);
    else check(value.length===o[1], '私钥分量长度与所选曲线不符。');
    if(c){const d=BigInt('0x'+C.hex(value));check(d>0n&&d<orders[name], 'EC私钥标量必须满足1≤d<n，不取模修正。');}
    if(c&&!c.ssh)throw Object.assign(Error('当前运行后端不能从'+name+'私钥推导公钥；未更换曲线。'),{code:'UNSUPPORTED_PRIVATE_DERIVATION'});
    const algorithm=c?seq(oid(C.O.ec),oid(c.oid)):seq(oid(o[0]));
    const inner=c?seq(integer(Uint8Array.of(1)),oct(value)):oct(value);
    const der=seq(zero(),algorithm,oct(inner));let pub;
    try{pub=await derivePublic(der);return der;}
    catch(error){der.fill(0);throw error;}
    finally{inner.fill(0);pub?.fill(0);}
  }
  async function completeRsa(original) {
    const key={...original},names=['p','q','dp','dq','qi'],completed=names.filter(k=>!Object.hasOwn(key,k));
    if(Object.hasOwn(key,'oth')){check(!completed.length,'多素数RSA需要提供全部因子和CRT分量，未按两素数恢复');return {key,completed};}
    if(!completed.length)return {key,completed};
    const n=unsigned(unb64u(key.n)),e=unsigned(unb64u(key.e)),d=unsigned(unb64u(key.d));
    check(n>3n&&(n&1n)&&e>=3n&&(e&1n)&&e<n&&d>0n&&d<n,'RSA n/e/d数值无效。');
    const get=k=>Object.hasOwn(key,k)?unsigned(unb64u(key[k])):null;
    let p=get('p'),q=get('q');const gcd=(a,b)=>{while(b)[a,b]=[b,a%b];return a;};
    const inverse=(a,m)=>{let b=m,x=1n,y=0n;while(b){const q=a/b;[a,b]=[b,a-q*b];[x,y]=[y,x-q*y];}check(a===1n,'RSA分量无逆元。');return (x%m+m)%m;};
    if(p!==null){check(p>1n&&n%p===0n,'RSA p不是n的因子。');if(q===null)q=n/p;}
    else if(q!==null){check(q>1n&&n%q===0n,'RSA q不是n的因子。');p=n/q;}
    else{
      // Recover factors from the supplied private exponent: ed-1=2^s*t.
      // Bounded, cooperatively yielding arithmetic; this is not public factoring.
      let t=e*d-1n,s=0;check(t>0n&&!(t&1n),'RSA n/e/d关系不能恢复有效因子。');while(!(t&1n)){t>>=1n;s++;}
      const deadline=Date.now()+10000;let work=0;
      async function power(a,k){let r=1n;for(;k;k>>=1n,a=a*a%n){if(k&1n)r=r*a%n;if(++work%128===0){check(Date.now()<=deadline,'RSA分量推导超过预算，请提供p或q。');await new Promise(r=>setTimeout(r,0));}}return r;}
      for(let base=2n;base<66n&&p===null;base++){
        let x=await power(base,t);if(x===1n||x===n-1n)continue;
        for(let i=0;i<s;i++){const y=x*x%n;if(y===1n){const factor=gcd(x-1n,n);if(factor>1n&&factor<n)p=factor;break;}if(y===n-1n)break;x=y;}
      }
      check(p!==null,'未在预算内恢复RSA因子，请提供p或q；未编造参数。');q=n/p;
    }
    check(p>2n&&q>2n&&(p&1n)&&(q&1n)&&p!==q&&p*q===n,'RSA因子无效。');
    const values=(p,q)=>({p,q,dp:d%(p-1n),dq:d%(q-1n),qi:inverse(q,p)});
    let result=values(p,q);
    const matches=v=>names.every(k=>!Object.hasOwn(key,k)||get(k)===v[k]);
    if(!matches(result)&&!Object.hasOwn(key,'p')&&!Object.hasOwn(key,'q'))result=values(q,p);
    check(matches(result),'已有RSA分量与推导结果不一致，未覆盖原值。');
    for(const field of completed){let text=result[field].toString(16);if(text.length%2)text='0'+text;key[field]=b64u(C.unhex(text));}
    rsa(key);return {key,completed};
  }
  async function importJwk(j) {
    check(j&&typeof j==='object'&&!Array.isArray(j),'需要JWK对象。');
    const sourceText=JSON.stringify(j);check(sourceText.length<=MAX_TEXT,'JWK输入超限。');j=parseJson(sourceText);
    const original=j;let completed=[];if(j.kty==='RSA'&&Object.hasOwn(j,'d')){const result=await completeRsa(j);j=result.key;completed=result.completed;}
    const allowed = j?.kty === 'RSA'?['kty','n','e','d','p','q','dp','dq','qi','oth']:j?.kty === 'EC'?['kty','crv','x','y','d']:['kty','crv','x','d'];
    const metadata=fields(j,allowed);let result,expected;
    // Multi-prime factors are key parameters, not ignorable metadata.
    const alias=({prime256v1:'P-256',secp256r1:'P-256',secp384r1:'P-384',secp521r1:'P-521'})[j.crv];
    if(j.kty==='EC'&&alias)j={...j,crv:alias};
    if (j.kty === 'RSA') {
      const privateKey = rsa(j), names = privateKey?['n','e','d','p','q','dp','dq','qi']:['n','e'];
      const others=j.oth?seq(...j.oth.map(x=>seq(...['r','d','t'].map(k=>integer(unb64u(x[k])))))):null;
      const body=seq(...(privateKey?[integer(Uint8Array.of(others?1:0))]:[]),...names.map(k=>integer(unb64u(j[k]))),...(others?[others]:[]));
      result = privateKey?seq(zero(),rsaAlgorithm(),oct(body)):seq(rsaAlgorithm(),bit(body));
    } else if (j.kty === 'EC') {
      const c = Object.hasOwn(curves,j.crv) ? curves[j.crv] : null; check(c, '该JWK曲线未支持；SM2不是P-256。');
      const a=seq(oid(C.O.ec),oid(c.oid));
      if(Object.hasOwn(j,'d')&&(!Object.hasOwn(j,'x')||!Object.hasOwn(j,'y'))){
        result=await importPrivateScalar(j.crv,ecComponent(j.d,c.width));
        try{
          const derived=await derivePublic(result),p=C.describe(derived).publicBytes;
          for(const [name,value] of [['x',p.subarray(1,1+c.width)],['y',p.subarray(1+c.width)]]){
            if(Object.hasOwn(j,name))check(equal(ecComponent(j[name],c.width),value),'JWK已有'+name+'坐标与私钥推导结果不匹配');
            else completed.push(name);
          }
          expected=derived;
        }catch(error){result.fill(0);throw error;}
      }else{
        const p=point(j.crv,cat(Uint8Array.of(4),ecComponent(j.x,c.width),ecComponent(j.y,c.width)));
        expected=seq(a,bit(p));result=Object.hasOwn(j,'d')?seq(zero(),a,oct(seq(integer(Uint8Array.of(1)),oct(ecComponent(j.d,c.width))))):expected;
      }
    } else if (j.kty === 'OKP') {
      const c = Object.hasOwn(okp,j.crv) ? okp[j.crv] : null; check(c, '该OKP曲线未支持。'); const a=seq(oid(c[0]));
      expected = seq(a,bit(unb64u(j.x,c[1])));
      result = Object.hasOwn(j,'d')?seq(zero(),a,oct(oct(unb64u(j.d,c[1])))):expected;
    } else throw Error('仅支持RSA/EC/OKP非对称JWK。');
    try {
      if(expected&&Object.hasOwn(j,'d'))check(equal(expected,await derivePublic(result)),'JWK公私钥不匹配。');
      const notes=completed.length?['根据已有私钥值推导并核对缺少的公开/CRT字段：'+completed.join(',')]:[];
      if(alias)notes.push('曲线别名'+original.crv+'按明确映射使用'+alias+'；未替换曲线');
      if(Object.keys(metadata).length)notes.push('JWK附加属性已保留；裸密钥输出只表示密钥值，不承诺执行use/alg/key_ops等源策略。');
      for(const field of allowed.filter(k=>!['kty','crv','oth'].includes(k)))if(Object.hasOwn(j,field)) {
        let bytes=unb64u(j[field]);
        if(j.kty==='RSA')bytes=magnitude(bytes);
        else if(j.kty==='EC')bytes=ecComponent(j[field],curves[j.crv].width);
        if(Object.hasOwn(original,field)&&b64u(bytes)!==original[field])notes.push('兼容JWK '+field+'的Base64或无符号整数宽度变体；保留原字段表示。');
      }
      if(notes.length)inputEvidence.set(result,{format:'JWK',notes,metadata,sourceText,completedFields:completed});
      return result;
    }
    catch (error) { result.fill(0); throw error; }
  }
  async function importJwks(text) {
    const value = parseJson(text); let keys;
    let setMetadata={};
    if(value&&Object.hasOwn(value,'keys')){setMetadata=fields(value,['keys']);keys=value.keys;}else keys=[value];
    check(Array.isArray(keys) && keys.length > 0 && keys.length <= MAX_KEYS, '每批需要1至128个JWK。');
    const out = [];
    try {
      for(const j of keys)out.push(await importJwk(j));
      const records=out.map((der,index)=>({key:index+1,jsonPointer:Object.hasOwn(value,'keys')?'/keys/'+index:'',...(compatibility(der)||{})})).filter(x=>x.notes);
      if(records.length||Object.keys(setMetadata).length)Object.defineProperty(out,'compatibility',{value:{format:'JWK/JWKS',
        notes:[...(Object.keys(setMetadata).length?['JWKS集合附加属性已保留；不作为密钥参数。']:[]),...records.flatMap(x=>x.notes)],
        setMetadata,keys:records,sourceText:text}});
      return out;
    }
    catch (error) { out.forEach(x=>x.fill(0)); throw error; }
  }
  async function exportJwk(der) {
    check(der instanceof Uint8Array && der.length <= MAX_KEY_BYTES, '单个标准密钥/证书最多64 KiB。');
    let item = C.describe(der), privateKey = ['private-key','rsa-private-key','ec-private-key'].includes(item.kind), data = null, scalar = null, pub;
    try {
      if (privateKey) {
        data = C.toPkcs8(der); item = C.describe(data);
        pub=await derivePublic(data);
        if (item.algorithm.oid === C.O.rsa) { check(!item.algorithm.param || item.algorithm.param.tag === 5, 'RSA算法参数不支持。'); return rsaJwk(item.privateBytes,true); }
        scalar = item.algorithm.oid === C.O.ec ? C.materialParse(item.privateBytes).children[1].value : C.materialParse(item.privateBytes).value;
        if(item.algorithm.oid===C.O.ec){const entry=Object.values(curves).find(c=>c.oid===item.algorithm.curve);scalar=ecComponent(b64u(scalar),entry.width);}
      } else pub = C.publicKey(der);
      const d = C.describe(pub), a = d.algorithm; let j;
      if (a.oid === C.O.rsa) { check(!a.param || a.param.tag === 5, 'RSA算法参数不支持。'); j=rsaJwk(d.publicBytes,false); }
      else if (a.oid === C.O.ec) {
        const entry = Object.entries(curves).find(([,v])=>v.oid === a.curve); check(entry,'没有已实现的JWK曲线映射。');
        const p = point(entry[0],d.publicBytes), width = entry[1].width;
        j={kty:'EC',crv:entry[0],x:b64u(p.subarray(1,1+width)),y:b64u(p.subarray(1+width))};
      } else {
        const entry = Object.entries(okp).find(([,v])=>v[0] === a.oid); check(entry && !a.param, '算法不支持或OKP参数未缺省。');
        check(d.publicBytes.length === entry[1][1], 'OKP公钥长度错误。'); j={kty:'OKP',crv:entry[0],x:b64u(d.publicBytes)};
      }
      if (privateKey) j.d=b64u(scalar); return j;
    } finally { data?.fill(0); }
  }
  const u32 = n => { const b=new Uint8Array(4); new DataView(b.buffer).setUint32(0,n); return b; };
  const wire = b => cat(u32(b.length),b), word = s => wire(encoder.encode(s));
  async function importSsh(text) {
    check(typeof text === 'string' && encoder.encode(text).length <= MAX_TEXT, 'SSH公钥文本最多2 MiB。');
    const originalLines=text.trim().split(/\r\n|\r|\n/),lines=originalLines.filter(line=>line.trim()&&!line.trimStart().startsWith('#'));
    check(lines.length>0&&lines.length<=MAX_KEYS,'每批需要1至128行SSH公钥。');
    const declarations=[];
    const result=lines.map((line,index)=>{
      let cursor=0;
      function token(){while(/[ \t]/.test(line[cursor]||'X'))cursor++;const start=cursor;let quoted=false,escaped=false;
        while(cursor<line.length){const ch=line[cursor];if(!quoted&&/[ \t]/.test(ch))break;cursor++;
          if(escaped){escaped=false;continue;}if(ch==='\\'&&quoted){escaped=true;continue;}if(ch==='"')quoted=!quoted;}
        check(!quoted&&!escaped,'SSH选项引号未闭合。');return line.slice(start,cursor);}
      const supported=/^(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521))$/;
      let typeToken=token(),options=null;if(!supported.test(typeToken)){options=typeToken;typeToken=token();}
      const encoded=token();check(supported.test(typeToken)&&encoded,'需要完整SSH算法名和Base64密钥。');
      if(options)declarations.push({line:index+1,options});
      const m=[null,typeToken,encoded];
      const raw=C.unbase64(encoded); check(raw.length <= MAX_KEY_BYTES,'SSH公钥超过64 KiB。'); let at=0;
      function take() { check(at+4<=raw.length,'SSH长度头截断。'); const n=new DataView(raw.buffer,raw.byteOffset+at,4).getUint32(0); at+=4; check(n<=MAX_KEY_BYTES&&at+n<=raw.length,'SSH字段越界。'); const b=raw.subarray(at,at+n); at+=n; return b; }
      const type=sshName(take(),'算法名'); check(type===m[1],'SSH内外类型不一致。'); let result;
      if (type==='ssh-rsa') {
        const mp=()=>{const b=take(); check(b.length&&!(b[0]&128),'SSH mpint必须为非负整数。');if(b.length>1&&b[0]===0&&!(b[1]&128))declarations.push({line:index+1,representation:'RSA mpint冗余前导零'});return magnitude(b);};
        const e=mp(),n=mp(); rsa({n:b64u(n),e:b64u(e)}); result=seq(rsaAlgorithm(),bit(seq(integer(n),integer(e))));
      } else if (type==='ssh-ed25519') { const p=take(); check(p.length===32,'Ed25519公钥应为32字节。'); result=seq(seq(oid(okp.Ed25519[0])),bit(p)); }
      else {
        const name=sshName(take(),'曲线名'),entry=Object.entries(curves).find(([,v])=>v.ssh===name);
        check(entry&&type==='ecdsa-sha2-'+name,'SSH曲线名称不一致。'); result=seq(seq(oid(C.O.ec),oid(entry[1].oid)),bit(point(entry[0],take())));
      }
      check(at===raw.length,'SSH含未解释尾部。'); return result;
    });
    if(lines.length!==originalLines.length||declarations.length)Object.defineProperty(result,'compatibility',{value:{format:'SSH',
      notes:['SSH选项/注释及表示差异已保留；只提取密钥，不执行command/from等授权策略。'],declarations,sourceText:text}});
    return result;
  }
  async function exportSsh(der) {
    const j=await exportJwk(der); let type, bytes;
    if (j.kty==='RSA') { type='ssh-rsa'; const mp=s=>{const b=unb64u(s); return wire(b[0]&128?cat(Uint8Array.of(0),b):b);}; bytes=cat(word(type),mp(j.e),mp(j.n)); }
    else if (j.kty==='OKP'&&j.crv==='Ed25519') { type='ssh-ed25519'; bytes=cat(word(type),wire(unb64u(j.x))); }
    else if (j.kty==='EC'&&curves[j.crv].ssh) { const name=curves[j.crv].ssh; type='ecdsa-sha2-'+name; bytes=cat(word(type),word(name),wire(cat(Uint8Array.of(4),unb64u(j.x),unb64u(j.y)))); }
    else throw Error('该算法没有已实现的SSH签名公钥映射。');
    return `${type} ${C.base64(bytes)}\n`;
  }
  const actions = Object.freeze(['jwk-import','jwk-export','ssh-import','ssh-export','derive-public','traditional']);
  async function convert(request) {
    check(request && actions.includes(request.action), '标准密钥转换动作不支持。');
    const {action, sources:providedSources, inputFormat='auto', outputFormat='pem'} = request;
    check(['auto','pem','hex','base64'].includes(inputFormat) && ['pem','der','hex','base64'].includes(outputFormat), '输入/输出表示不支持。');
    check(Array.isArray(providedSources) && providedSources.length > 0 && providedSources.length <= 32, '新格式每批最多32个文件。');
    let total=0;
    for (const source of providedSources) {
      check(typeof source === 'string' || source instanceof Uint8Array, '源材料类型错误。');
      const length=typeof source === 'string'?encoder.encode(source).length:source.length;
      check(length > 0 && length <= MAX_TEXT, '新格式单个源最多2 MiB，且不能为空。'); total+=length;
    }
    check(total <= 16*1048576, '本批源材料超过16 MiB。');
    // Freeze all source bytes before the first asynchronous key import.
    const sources=providedSources.map(s=>typeof s==='string'?s:new Uint8Array(s));
    const objects=[], files=[], sourceCompatibility=[];
    try {
      for(const [sourceIndex,source] of sources.entries()){
        let imported;
        if (action==='jwk-import') imported=await importJwks(C.decodeTextFile(source));
        else if (action==='ssh-import') imported=await importSsh(C.decodeTextFile(source));
        else { const entries=C.importData(source,inputFormat);imported=entries.map(o=>o.der);const records=entries.map(o=>o.compatibility||compatibility(o.der)).filter(Boolean);if(records.length)imported.compatibility={format:'ASN.1 keys',notes:records.flatMap(x=>x.notes),records}; }
        if(imported.compatibility)sourceCompatibility.push({source:sourceIndex+1,...compactCompatibility(imported.compatibility),sourceRepresentation:typeof source==='string'?{format:inputFormat,text:source}:{format:inputFormat,bytesBase64:C.base64(source)}});
        check(objects.length+imported.length <= MAX_KEYS, '新格式本批最多128个密钥对象。');
        for (const der of imported) check(der.length <= MAX_KEY_BYTES, '单个密钥/证书最多64 KiB。');
        objects.push(...imported);
      }
      if (action==='jwk-export') {
        const keys=[];for(const der of objects) keys.push(await exportJwk(der));
        files.push({name:keys.length===1?'converted.jwk.json':'converted.jwks.json',data:JSON.stringify(keys.length===1?keys[0]:{keys},null,2),privateMaterial:keys.some(k=>Object.hasOwn(k,'d'))});
      } else if (action==='ssh-export') {
        const lines=[];for(const der of objects) lines.push(await exportSsh(der));
        files.push({name:'converted.pub',data:lines.join(''),privateMaterial:false});
      } else for (let i=0;i<objects.length;i++) {
        const der=action==='derive-public'?await derivePublic(objects[i]):action==='traditional'?await exportTraditional(objects[i]):objects[i];
        const kind=C.describe(der).kind;
        const data=outputFormat==='pem'?C.pem(der):outputFormat==='base64'?C.base64(der):outputFormat==='hex'?C.hex(der):new Uint8Array(der);
        files.push({name:`converted-${i+1}.${{pem:'pem',der:'der',hex:'hex',base64:'b64'}[outputFormat]}`,data,privateMaterial:kind.includes('private')});
        if (action==='derive-public'||action==='traditional') der.fill(0);
      }
      if(sourceCompatibility.length)files.push({name:'input-compatibility.json',evidenceMaterial:true,containsOriginalMaterial:true,data:JSON.stringify({schema:'oct.material-compatibility.v1',sources:sourceCompatibility,notice:'按实际密钥值转换；原格式说明不是证书信任或用途授权结论。'},null,2),privateMaterial:objects.some(der=>C.describe(der).kind.includes('private'))});
      const size=f=>typeof f.data==='string'?encoder.encode(f.data).length:f.data.length;
      check(files.filter(f=>!f.evidenceMaterial).reduce((n,f)=>n+size(f),0)<=16*1048576,'密钥输出超过16 MiB。');
      check(files.filter(f=>f.evidenceMaterial).reduce((n,f)=>n+size(f),0)<=64*1048576,'举证记录超过64 MiB。');
      return files;
    } catch (error) { for(const f of files){if(f.data instanceof Uint8Array)f.data.fill(0);f.data='';}throw error; }
    finally { objects.forEach(der=>der.fill(0)); sources.forEach(s=>{if(s instanceof Uint8Array)s.fill(0);}); }
  }
  scope.WorkspaceStandardKeyFormats=Object.freeze({convert,actions,importPrivateScalar,normalizeEcInteger,importJwk,importJwks,exportJwk,derivePublic,exportTraditional,importSsh,exportSsh,parseJson,b64u,unb64u,compatibility,compactCompatibility,samePublic,normalizeEcPoint:point,MAX_TEXT,MAX_KEYS,MAX_KEY_BYTES});
})(globalThis);
