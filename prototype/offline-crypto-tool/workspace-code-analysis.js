/* Offline code facts, API protocols and bounded arithmetic. Never executes submitted code.
 * Rules are based on argument roles and value provenance, not question names or answers.
 * Deliberately incomplete language front end: unsupported paths are reported, not guessed.
 */
(function install(scope) {
  'use strict';
  const VERSION = '20261024.1';
  const LIMIT = {chars:131072, tokens:40000, bits:4096, findings:400, calculations:300};
  const own = (o,k) => Object.prototype.hasOwnProperty.call(o,k);
  const U = reason => ({kind:'unknown',reason});
  const I = (value,extra={}) => ({kind:'int',value:BigInt(value),...extra});
  const int = v => v?.kind==='int' ? v.value : null;
  const len = v => v?.kind==='bytes'?v.bytes.length:v?.kind==='buffer'?v.length:null;
  const small = v => int(v)!==null && v.numericType!=='bigint' && v.value>=0n && v.value<=65536n ? Number(v.value):null;
  const hex = b => Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
  const mod = (a,m) => ((a%m)+m)%m;
  function gcd(a,b) {while(b)[a,b]=[b,a%b];return a<0n?-a:a;}
  function inverse(a,m) {if(m<=1n)throw Error('模数须大于1');let b=m,u=1n,v=0n;a=mod(a,m);while(b){const q=a/b;[a,b]=[b,a-q*b];[u,v]=[v,u-q*v];}if(a!==1n)throw Error('逆元不存在');return mod(u,m);}
  function powmod(a,e,m) {if(m<1n||e<0n||e.toString(2).length>4096)throw Error('模幂参数无效或超过预算');let r=1n%m;a=mod(a,m);while(e){if(e&1n)r=r*a%m;a=a*a%m;e>>=1n;}return r;}
  const sources = Object.freeze({
    hqc:{title:'HQC提交方规范2025-08-22 §3.6',type:'指定版本的KEM技术参考',clause:null,url:'https://pqc-hqc.org/doc/hqc_specifications_2025_08_22.pdf',note:'区分PKE与KEM；该版本用H(公钥)、消息及salt派生共享密钥和随机性。不是中国密码标准符合性或已发布FIPS认证。'},
    gmt0091:{title:'GM/T 0091—2020 第6章、第7章、第8章',type:'已核对本地标准正文',clause:null,url:'https://oscca.gov.cn/sca/xwdt/2020-12/30/content_1060794.shtml',note:'第6章：随机盐至少64比特，迭代次数不少于1024。仅用于明确采用本标准的流程；不把该最低值当通用口令安全保证。'},
    gmt0051:{title:'GM/T 0051—2016 §6.6、§7.1、§7.2.2',type:'已核对本地标准正文',clause:null,note:'对称密钥管理适用范围内核对硬件保护、封装字段与安全通道。§7.1指令加密指定零IV和80/00填充，不能脱离该协议套通用CBC结论。'},
    cwe:{title:'CWE-190、CWE-457；C/Go语言与Socket契约',type:'常规软件安全',clause:null,url:'https://cwe.mitre.org/data/definitions/190.html',note:'区分确定的类型/数据流事实与需检查调用边界的可利用性；不将每条代码告警等同于独立漏洞。'},
    rfc5280:{title:'RFC 5280 §4.1.2.2、§4.1.2.5',type:'证书结构与验证参考',clause:null,url:'https://www.rfc-editor.org/rfc/rfc5280.html',note:'同一签发者下序列号须唯一，时间与用途须按验证目标处理；证书有效期长短还依赖证书策略。'},
    risk:{title:'高风险判定指引通用要求（2020公开正文）',type:'条件性密评风险关联',clause:null,url:'https://oscca.gov.cn/sca/xwdt/2020-12/08/1060792/files/c45eb79325bd44e2a768c90527261d30.pdf',note:'此链接为历史公开正文，不冒充最新版逐条核验。需配合FAQ第三版及适用要求核对用途；安全性未知或不足与非国密算法不是同一概念，不自动给出系统高风险结论。'},
    assessmentFaq:{title:'商用密码应用安全性评估FAQ第三版（2023-10）第4—6、29—32问',type:'已核对官方转载正文',clause:null,url:'https://www.scmgj.gov.cn/scsmmglj/c103248/2023/10/26/15b1809850d5462282c4345e9f771618/files/商用密码应用安全性评估FAQ（第三版）.pdf',note:'区分产品认证、密钥保护、开源库正确使用、组合算法和风险缓解。单个算法名称或调用成功不能直接推导整个系统的合规/高风险结论。'},
    sm2:{title:'GB/T 32918.2—2016、GB/T 32918.5—2017',type:'SM2签名与参数核对',clause:null,url:'https://openstd.samr.gov.cn/bzgk/std/newGbInfo?hcno=6F1FAEB62F9668F25F38E0BF0291D4AC',note:'核对随机数、摘要输入、标量范围与曲线运算；自定义同名函数不冒充已确认的标准接口。'},
    hmac:{title:'RFC 2104 HMAC',type:'技术结构参考',clause:null,url:'https://www.rfc-editor.org/rfc/rfc2104.html',note:'区分摘要、带密钥前缀摘要与HMAC；技术参考不替代国内适用性要求。'},
    x509:{title:'Go crypto/x509 Certificate.Verify',type:'证书验证接口参考',clause:null,url:'https://pkg.go.dev/crypto/x509#Certificate.Verify',note:'名称、序列号、时间检查不能替代证书签名、可信链及用途验证。上层已验证的证书不得重复误判。'},
    assessment:{title:'GB/T 39786—2021；GB/T 43206—2023第4章、§5.1—5.5',type:'密码应用与测评要求框架',clause:null,url:'https://std.samr.gov.cn/gb/search/gbDetailed?id=053404E3EF2D8F91E06397BE0A0A9209',note:'已核对43206的适用范围、算法、技术、产品、服务及密钥管理要求；需结合保护对象、用途、执行设备及实现方式，不根据代码片段判整个系统符合/不符合。'},
    lifecycle:{title:'GB/T 39786—2021密钥管理要求框架；NIST SP 800-57 Part 1 Rev.5技术参考',type:'要求关联',clause:null,url:'https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final',note:'核验生成到销毁的用途、授权和保护证据；备份/归档是否适用取决于密钥用途，未见不等于缺失。'},
    sdf:{title:'GM/T 0018—2023 §5、§6、附录A/B/C',type:'已核对正式正文的版本化接口契约',clause:null,url:'https://www.oscca.gov.cn/sca/xxgk/2023-12/23/content_1061160.shtml',note:'默认2023档；保留2012基础契约可选。区分分段、AEAD、HMAC、调试接口和厂商扩展；正文存在歧义的原型不强作确定判定。静态检查不证明实际设备ABI或认证。'},
    skf:{title:'GM/T 0016—2023 §6、§7、附录A/B/C',type:'已核对正式正文的版本化接口契约',clause:null,url:'https://www.oscca.gov.cn/sca/xxgk/2023-12/23/content_1061160.shtml',note:'2023保护ECC密钥结构Version为2；MAC/HMAC为独立对象句柄。长度查询、角色和状态分开检查；上层授权与厂商封装未知时保留条件。'},
    pkcs11:{title:'PKCS #11 Cryptographic Token Interface 3.2 OASIS Standard',type:'已核对正式规范及发布头文件',clause:null,url:'https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/pkcs11-spec-v3.2-os.html',note:'核对104个发布函数的参数数量；已建模状态/长度另行说明。CKR_PENDING不是成功，长度查询和BUFFER_TOO_SMALL不完成操作；属性、角色及实际设备执行仍需证据。'},
    openssl:{title:'OpenSSL EVP / RAND接口文档',type:'接口参考',clause:null,url:'https://docs.openssl.org/3.0/man3/EVP_EncryptInit/',note:'初始化、更新、最终化与认证分别检查；EVP成功值是1，不是SDF/SKF的0。'},
    modes:{title:'NIST SP 800-38A / SP 800-38D；模式数学性质',type:'技术依据',clause:null,url:'https://csrc.nist.gov/projects/block-cipher-techniques/bcm/current-modes',note:'按模式分别判断IV不可预测性、Nonce唯一性、分组对齐和认证；不是中国密评统一算法合格清单。'},
    password:{title:'GM/T 0091相关口令派生要求与接口参数',type:'需适用版本复核',clause:null,url:'https://www.oscca.gov.cn/',note:'计算成本不足仅作条件风险，不把筛查阈值冒充密评统一强制阈值。'},
    language:{title:'源语言字节、类型和表达式语义',type:'代码事实',clause:null,note:'显式uint32按32位无符号整数；未建模语法、执行字符集、未知函数与平台相关类型不猜测。'}
  });
  function lex(source) {
    const tokens=[],diagnostics=[];let p=0,line=1,column=1;
    function take(s,kind){const t={text:s,kind,start:p,line,column};const parts=s.split('\n');p+=s.length;if(parts.length>1){line+=parts.length-1;column=parts.at(-1).length+1;}else column+=s.length;t.end=p;if(kind)tokens.push(t);}
    while(p<source.length){
      if(tokens.length>=LIMIT.tokens)throw Error('超过40000词元，请按函数拆分');
      const s=source.slice(p);
      if(/^\s/.test(s)){take(s.match(/^\s+/)[0]);continue;}
      if(s.startsWith('//')){const before=source.slice(source.lastIndexOf('\n',p-1)+1,p),after=s.slice(2).split('\n')[0];const pythonFloor=/^\s*(?:[-+~(]*[A-Za-z_$0-9'\"])/.test(after)&&/(?:[A-Za-z_$0-9\]\)'\"]|\btrue|\bfalse)\s*$/.test(before)&&!/[;{}]|\b(?:if|for|while|switch|return|func)\b/.test(before);if(pythonFloor){take('//','symbol');diagnostics.push({line,message:'双斜线按可能的Python整除保留；其他语言需核对注释边界。'});}else take(s.split('\n')[0]);continue;}
      if(s[0]==='#'&&!/^#\s*(define|include|if|ifdef|ifndef|else|elif|endif|pragma|undef)\b/.test(s)){take(s.split('\n')[0]);continue;}
      if(s.startsWith('/*')){const end=s.indexOf('*/',2);if(end<0){diagnostics.push({line,message:'块注释未结束'});take(s);}else take(s.slice(0,end+2));continue;}
      const quote=s.match(/^(?:[brfuBRFU]{0,2})(["'`])/);
      if(quote){const q=quote[1],triple=s.slice(quote[0].length-1,quote[0].length+2)===q.repeat(3);let i=quote[0].length+(triple?2:0),closed=false;while(i<s.length){if(s[i]==='\\'){i+=2;continue;}if(triple?s.slice(i,i+3)===q.repeat(3):s[i]===q){i+=triple?3:1;closed=true;break;}i++;}if(!closed)diagnostics.push({line,message:'字符串未结束'});take(s.slice(0,i),'string');continue;}
      const m=s.match(/^(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)(?:n|[uUlL]+)?|^[A-Za-z_$][\w$]*|^(?:>>>=|<<=|>>=|===|!==|>>>|->|::|==|!=|<=|>=|&&|\|\||\+\+|--|\+=|-=|\*=|\/=|%=|\^=|&=|\|=|<<|>>|:=|\*\*|=>)/);
      const text=m?m[0]:s[0];take(text,/^\d/.test(text)?'number':/^[\w$]/.test(text)?'id':'symbol');
    }
    const pairs=new Map(),stack=[];
    tokens.forEach((t,i)=>{if(t.kind!=='symbol')return;if(['(','[','{'].includes(t.text))stack.push(i);else if([')',']','}'].includes(t.text)){const j=stack.at(-1);if(j!==undefined&&'([{'.indexOf(tokens[j].text)===')]}'.indexOf(t.text)){stack.pop();pairs.set(j,i);pairs.set(i,j);}else diagnostics.push({line:t.line,message:'括号不匹配'});}});
    for(const i of stack)diagnostics.push({line:tokens[i].line,message:'括号未闭合'});
    return {tokens,ts:tokens,pairs,diagnostics};
  }
  const join = a => a.map(t=>t.text).join('');
  function sourceLanguage(ts) {
    // Only syntax evidence outside comments/strings establishes a source
    // language. A fragment without such evidence keeps mixed semantics.
    const semicolonLines=new Set(ts.filter(t=>t.text===';').map(t=>t.line));
    const python = ts.some((t,i)=>t.kind==='id'&&(t.text==='def'&&ts[i+1]?.kind==='id'||t.text==='from'&&ts.slice(i+1,i+8).some(x=>x.line===t.line&&x.text==='import')||t.text==='import'&&ts[i+1]?.kind==='id'&&!semicolonLines.has(t.line))) || ts.some(t=>t.kind==='string'&&/^[bBrR]{1,2}["']/.test(t.text)&&/[bB]/.test(t.text.slice(0,t.text.search(/["']/))));
    const go = ts.some(t=>t.kind==='id'&&['func','package'].includes(t.text)) || ts.some(t=>t.text===':=');
    const javascript = ts.some((t,i)=>t.kind==='id'&&['function','let'].includes(t.text)||t.text==='=>'||t.kind==='number'&&/n$/.test(t.text)||!go&&['const','var'].includes(t.text)&&ts[i+1]?.kind==='id'&&ts[i+2]?.text==='=');
    const c = ts.some((t,i)=>t.kind==='id'&&['void','char','int','long','short','size_t','uint8_t','uint32_t','unsigned'].includes(t.text)&&ts[i+1]?.kind==='id') || ts.some((t,i)=>t.text==='#'&&ts[i+1]?.text==='include');
    const found=[python&&'python',go&&'go',javascript&&'javascript',c&&'c'].filter(Boolean);
    return found.length===1?found[0]:'mixed';
  }
  function prefixForCall(ts,start){let i=start-1;while(i>=0&&ts[i].line===ts[start].line&&![';','{','}'].includes(ts[i].text))i--;return ts.slice(i+1,start);}
  function split(a,separator=','){const result=[];let depth=0,start=0;for(let i=0;i<a.length;i++){if(a[i].kind==='symbol'){if('([{'.includes(a[i].text))depth++;else if(')]}'.includes(a[i].text))depth--;}if(!depth&&a[i].text===separator){result.push(a.slice(start,i));start=i+1;}}if(start<a.length)result.push(a.slice(start));return result;}
  function literal(raw){const at=raw.search(/["'`]/),prefix=raw.slice(0,at),q=raw[at];if(at<0||raw.at(-1)!==q||raw.includes(q.repeat(3))||/[fFuU]/.test(prefix)||q==='`'&&raw.includes('${'))return U('插值/多行/宽字符串未求值');let text='',binary=/b/i.test(prefix),numericHigh=false;const s=raw.slice(at+1,-1);
    for(let i=0;i<s.length;i++){if(s[i]!=='\\'||/r/i.test(prefix)){text+=s[i];continue;}const c=s[++i];if(c===undefined)return U('转义截断');const escapes={n:'\n',r:'\r',t:'\t',b:'\b',f:'\f',v:'\v','\\':'\\','"':'"',"'":"'"};if(own(escapes,c))text+=escapes[c];else if(c==='x'){const h=s.slice(i+1,i+3);if(!/^[\da-f]{2}$/i.test(h)||/[\da-f]/i.test(s[i+3]||'')&&!binary)return U('数值转义需语言上下文');const n=parseInt(h,16);numericHigh ||= n>127;text+=String.fromCharCode(n);i+=2;}else if(c==='u'){const h=s.slice(i+1,i+5);if(!/^[\da-f]{4}$/i.test(h))return U('Unicode转义无效');text+=String.fromCharCode(parseInt(h,16));i+=4;}else if(/[0-7]/.test(c)){const h=(c+s.slice(i+1)).match(/^[0-7]{1,3}/)[0],n=parseInt(h,8);numericHigh ||= n>127;text+=String.fromCharCode(n);i+=h.length-1;}else if(c!=='\n')return U('未支持的转义');}
    if(numericHigh&&!binary)return U('非ASCII数值转义未假定为UTF-8');if(binary&&[...text].some(c=>c.codePointAt(0)>255))return U('字节字面量越界');
    return {kind:'bytes',bytes:binary?Uint8Array.from(text,c=>c.charCodeAt(0)):new TextEncoder().encode(text),text,literal:true,cString:!binary,byteLiteral:binary};
  }
  function expression(tokens,env=new Map(),depth=0){
    if(depth>48||tokens.length>4096)return U('表达式嵌套/长度超过预算');let p=0;
    const precedence={'|':1,'^':2,'&':3,'<<':4,'>>':4,'>>>':4,'+':5,'-':5,'*':6,'/':6,'//':6,'%':6,'**':7};
    const safe=n=>{if(n.toString(2).length>LIMIT.bits)throw Error('整数超过4096位预算');return I(n);};
    const jsNumber=n=>Number.isFinite(n)&&Number.isInteger(n)&&!Object.is(n,-0)?{...safe(BigInt(n)),numericType:'number'}:U('JavaScript 非整数、负零或非有限 Number 未求值');
    const language=env.get('@language');
    const sub=a=>expression(a,env,depth+1);
    function invoke(name,raw){
      if(env.has('@shadow:'+name))return U('本地同名函数未按库接口求值');
      name=env.get('@alias:'+name)||name;const a=raw.map(sub),nums=a.map(int);
      if(['sizeof','strlen','len'].includes(name)&&a.length===1){let n=len(a[0]);if(name==='len'&&a[0]?.text!=null&&!a[0].byteLiteral)n=env.get('@language')==='go'?a[0].bytes.length:[...a[0].text].length;if(name==='sizeof'&&a[0]?.literal&&a[0].cString)n++;if(name==='sizeof'&&a[0]?.bits)n=a[0].bits/8;if(name==='strlen'){if(a[0]?.kind!=='bytes')return U('字符串终止位置未知');const at=a[0].bytes.indexOf(0);if(at>=0)n=at;else if(!a[0].cString)return U('未证明存在NUL终止');}return n===null?U('长度未知'):I(n);}
      if(['pow','powmod','gmpy2.powmod'].includes(name)&&nums.length===3&&nums.every(x=>x!==null))return I(powmod(...nums));
      if(['inverse','invert','gmpy2.invert','inverse_mod'].includes(name)&&nums.length===2&&nums.every(x=>x!==null))return I(inverse(...nums));
      if(['gcd','math.gcd','gmpy2.gcd'].includes(name)&&nums.length===2&&nums.every(x=>x!==null))return I(gcd(...nums));
      if(['bytes.fromhex','hex.DecodeString','Buffer.from'].includes(name)&&a[0]?.text!==undefined&&(name!=='Buffer.from'||a[1]?.text==='hex')){let h=a[0].text;if(name==='bytes.fromhex')h=h.replace(/[\t\n\r\f\v ]/g,'');if(!/^(?:[\da-f]{2})*$/i.test(h))return {kind:'invalid',reason:'Hex编码必须是完整字节；该输入包含非法字符或奇数个字符'};return {kind:'bytes',bytes:Uint8Array.from(h.match(/../g)||[],h=>parseInt(h,16)),decoded:true};}
      if(['bytes','bytearray','Uint8Array'].includes(name)&&a.length===1&&small(a[0])!==null)return {kind:'bytes',bytes:new Uint8Array(small(a[0]))};
      if(['os.urandom','secrets.token_bytes','crypto.randomBytes'].includes(name))return {kind:'buffer',length:small(a[0]),entropy:'csprng'};
      if(/^(random\.(randint|getrandbits|randbytes|random)|rand|Math\.random)$/.test(name))return {...U('非密码随机输出'),entropy:'noncrypto'};
      if(/^(algorithms\.)?(AES|SM4|TripleDES|ChaCha20)$/.test(name))return {kind:'algorithm',algorithm:name.split('.').at(-1),key:a[0]};
      if(/^(modes\.)?(CBC|CTR|CFB|OFB|GCM|ECB)$/.test(name))return {kind:'mode',mode:name.split('.').at(-1),iv:a[0]};
      if(name==='Cipher'&&a[0]?.kind==='algorithm'&&a[1]?.kind==='mode')return {...a[0],...a[1],kind:'cipher-config'};
      if(/^EVP_(sm4|aes_\d+)_(cbc|ecb|ctr|cfb\d*|ofb|gcm|ccm)$/.test(name))return {kind:'cipher-config',algorithm:name.includes('sm4')?'SM4':'AES',keySize:name.includes('sm4')?16:Number(name.match(/aes_(\d+)/)[1])/8,mode:name.split('_').at(-1).replace(/\d/g,'').toUpperCase()};
      if(/^(aes\.NewCipher|chacha20poly1305\.NewX?)$/.test(name))return {kind:'cipher-config',algorithm:name.startsWith('aes.')?'AES':'ChaCha20',key:a[0],mode:name.startsWith('aes.')?null:'AEAD',nonceSize:name.endsWith('NewX')?24:12};
      if(name==='cipher.NewGCM'&&a[0]?.kind==='cipher-config')return {...a[0],mode:'GCM',nonceSize:12};
      if(name==='cipher.NewGCMWithNonceSize'&&a[0]?.kind==='cipher-config')return {...a[0],mode:'GCM',nonceSize:small(a[1])};
      return U('未展开的函数：'+name);
    }
    function atom(){const t=tokens[p++];if(!t)return U('表达式缺失');if(['+','-','~'].includes(t.text)){const a=atom(),n=int(a);if(n===null)return U('未知一元操作数');if(language==='javascript'&&a.numericType!=='bigint')return jsNumber(t.text==='-'?-Number(n):t.text==='~'?~Number(n):Number(n));if(language==='javascript'&&a.numericType==='bigint'&&t.text==='+')return U('JavaScript BigInt 不支持一元加号');const v=t.text==='-'?-n:t.text==='~'?~n:n;return a.bits?I(BigInt.asUintN(a.bits,v),{bits:a.bits}):{...safe(v),...(a.numericType?{numericType:a.numericType}:{})};}
      if(t.kind==='number'){const s=t.text.replace(/(?:n|[uUlL]+)$/,'');if(/^0\d/.test(s))return U('前导零常量进制待核验');if(language==='javascript'){if(/[uUlL]$/.test(t.text))return U('JavaScript 不接受 C 整数后缀');return /n$/.test(t.text)?{...safe(BigInt(s)),numericType:'bigint'}:jsNumber(Number(s));}if(/n$/.test(t.text))return U('BigInt 字面量需要 JavaScript 上下文');const n=BigInt(s);if(/[uU]$/.test(t.text)&&!/[lL]/.test(t.text)&&n<=0xffffffffn)return I(n,{bits:32});if(/[lL]/.test(t.text))return U('long后缀的ABI待核验');return safe(n);}if(t.kind==='string')return literal(t.text);
      if(t.text==='('){if(['LPSTR','LPCSTR'].includes(tokens[p]?.text)&&tokens[p+1]?.text===')'){p+=2;return atom();}const a=parse(0);if(tokens[p++]?.text!==')')return U('括号/强制转换未解析');return a;}
      if(t.text==='['||t.text==='{'){const end=t.text==='['?']':'}',values=[];while(p<tokens.length&&tokens[p].text!==end){const a=parse(0);if(int(a)===null)return U('数组有未知项');values.push(a.value);if(tokens[p]?.text===',')p++;else break;}if(tokens[p++]?.text!==end||values.length>256)return U('数组过大或不完整');return {kind:'array',values};}
      if(t.kind==='id'){let name=t.text;while(['.','->','::'].includes(tokens[p]?.text)&&tokens[p+1]?.kind==='id'){name+='.'+tokens[p+1].text;p+=2;}
        if(tokens[p]?.text==='('){p++;let start=p,d=0;while(p<tokens.length){const x=tokens[p];if(x.kind==='symbol'){if(x.text===')'&&!d)break;if('([{'.includes(x.text))d++;if(')]}'.includes(x.text))d--;}p++;}if(p===tokens.length)return U('调用不完整');const a=split(tokens.slice(start,p));p++;return invoke(name,a);}
        if(['NULL','NULL_PTR','null','nil','None'].includes(name))return {kind:'null'};return env.get(name)||U('未确定变量：'+name);}
      return U('未支持词元：'+t.text);
    }
    function parse(min){let a=atom();while(own(precedence,tokens[p]?.text)&&precedence[tokens[p].text]>=min){const op=tokens[p++].text,b=parse(precedence[op]+(op==='**'?0:1));
        if(a.kind==='bytes'&&b.kind==='bytes'&&op==='+'&&a.bytes.length+b.bytes.length<=65536){const bytes=new Uint8Array(a.bytes.length+b.bytes.length);bytes.set(a.bytes);bytes.set(b.bytes,a.bytes.length);a={kind:'bytes',bytes,...(a.text!=null&&b.text!=null?{text:a.text+b.text,byteLiteral:a.byteLiteral&&b.byteLiteral}:{})};continue;}
        if(a.kind==='bytes'&&op==='*'&&small(b)!==null&&a.bytes.length*small(b)<=65536){const bytes=new Uint8Array(a.bytes.length*small(b));for(let i=0;i<small(b);i++)bytes.set(a.bytes,i*a.bytes.length);a={kind:'bytes',bytes,...(a.text!=null?{text:a.text.repeat(small(b)),byteLiteral:a.byteLiteral}:{})};continue;}
        let x=int(a),y=int(b);const width=a.bits||b.bits;if(x===null||y===null){a=U(a.kind==='unknown'?a.reason:b.kind==='unknown'?b.reason:'未知操作数');continue;}
        if(language==='javascript') {
          const leftBig=a.numericType==='bigint',rightBig=b.numericType==='bigint';
          if(leftBig!==rightBig){a=U('JavaScript Number 与 BigInt 混合运算不可隐式转换');continue;}
          if(op==='//' || leftBig&&op==='>>>'){a=U('JavaScript 不支持该数值类型的操作符');continue;}
          if(!leftBig){const nx=Number(x),ny=Number(y);if(op==='**'&&tokens.some(t=>['-','+'].includes(t.text))){a=U('含一元符号的 JavaScript 幂语法未求值');continue;}a=jsNumber(op==='+'?nx+ny:op==='-'?nx-ny:op==='*'?nx*ny:op==='/'?nx/ny:op==='%'?nx%ny:op==='^'?nx^ny:op==='&'?nx&ny:op==='|'?nx|ny:op==='<<'?nx<<ny:op==='>>'?nx>>ny:op==='>>>'?nx>>>ny:nx**ny);continue;}
        } else if(op==='>>>'){a=U('无符号右移需要 JavaScript Number 上下文');continue;}
        if(width){if(a.bits&&b.bits&&a.bits!==b.bits||!a.bits&&(x<-(1n<<BigInt(width-1))||x>=(1n<<BigInt(width)))||!b.bits&&(y<-(1n<<BigInt(width-1))||y>=(1n<<BigInt(width)))){a=U('混合整数位宽未建模');continue;}x=BigInt.asUintN(width,x);y=BigInt.asUintN(width,y);}
        if(language==='c'&&!width&&(['<<','>>'].includes(op)&&(x<0n||y<0n||y>=32n)||['+','-','*'].includes(op)&&[x,y,op==='+'?x+y:op==='-'?x-y:x*y].some(n=>n < -2147483648n||n>2147483647n))){a=U('C 整数类型提升、位宽或有符号溢出语义未确认');continue;}
        if(['<<','>>','**'].includes(op)&&(y<0n||y>4096n))throw Error('移位/幂超过预算');if(width&&['<<','>>'].includes(op)&&y>=BigInt(width))throw Error('移位量超过位宽，原代码存在未定义行为');if(['%','/','//'].includes(op)&&!y)throw Error('除数为0');if(op==='**'&&BigInt(x.toString(2).length)*y>8192n)throw Error('幂超过预算');
        if(op==='/'&&language==='python'){a=U('Python真除法浮点语义未求值');continue;}if(language==='mixed'&&(op==='/'||op==='%'&&(x<0n||y<0n))){a=U('源语言不明确，除法/负余数语义未确认');continue;}if(op==='//'&&language!=='python'){a=U('非Python双斜线语义未确认');continue;}if(op==='**'&&language==='python'&&tokens.some(t=>['-','+'].includes(t.text))){a=U('含一元符号的Python幂优先级未求值');continue;}const result=safe(op==='+'?x+y:op==='-'?x-y:op==='*'?x*y:op==='/'?x/y:op==='//'?x/y-((x%y!==0n)&&((x<0n)!==(y<0n))?1n:0n):op==='%'?(language==='python'?((x%y)+y)%y:x%y):op==='^'?x^y:op==='&'?x&y:op==='|'?x|y:op==='<<'?x<<y:op==='>>'?x>>y:x**y);a=width?I(BigInt.asUintN(width,result.value),{bits:width}):language==='javascript'?{...result,numericType:'bigint'}:result;
      }return a;}
    try{const a=parse(0);return p===tokens.length?a:U('表达式未完整解析');}catch(e){return {kind:'invalid',reason:e.message};}
  }
  // Shared argument-role contracts: output handles, parent handles, and stateful calls.
  const API = {
    SDF_OpenDevice:{argc:1,create:[0,'device','SDF_CloseDevice']},SDF_CloseDevice:{argc:1,close:0},
    SDF_OpenSession:{argc:2,create:[1,'session','SDF_CloseSession'],parent:0},SDF_CloseSession:{argc:1,close:0},
    SDF_GenerateRandom:{argc:3,random:[2,1]},
    SDF_ImportKey:{argc:4,create:[3,'key','SDF_DestroyKey'],parent:0,key:1,stage:'导入'},
    SDF_ImportKeyWithKEK:{argc:6,create:[5,'key','SDF_DestroyKey'],parent:0,wrapped:3,stage:'导入'},
    SDF_GenerateKeyWithKEK:{argc:7,create:[6,'key','SDF_DestroyKey'],parent:0,stage:'生成'},
    SDF_ImportKeyWithISK_ECC:{argc:4,create:[3,'key','SDF_DestroyKey'],parent:0,wrapped:2,stage:'导入'},
    SDF_GenerateKeyWithIPK_ECC:{argc:5,create:[4,'key','SDF_DestroyKey'],parent:0,stage:'生成'},
    SDF_GenerateKeyWithEPK_ECC:{argc:6,create:[5,'key','SDF_DestroyKey'],parent:0,stage:'生成'},
    SDF_DestroyKey:{argc:2,close:1,parent:0,stage:'销毁'},
    SDF_GetPrivateKeyAccessRight:{argc:4,grant:[0,1]},SDF_ReleasePrivateKeyAccessRight:{argc:2,revoke:[0,1]},
    SDF_Encrypt:{argc:8,useKey:1,parent:0},SDF_Decrypt:{argc:8,useKey:1,parent:0},SDF_CalculateMAC:{argc:8,useKey:1,parent:0},
    SDF_GenerateKeyPair_ECC:{argc:5,stage:'生成'},SDF_InternalSign_ECC:{argc:5,private:[0,1],digest:3},
    SDF_ExternalVerify_ECC:{argc:6,digest:4},SDF_InternalVerify_ECC:{argc:5,digest:3},
    SDF_ExternalEncrypt_ECC:{argc:6},SDF_InternalDecrypt_ECC:{argc:6,private:[0,1]},
    SDF_HashInit:{argc:5,state:['hash','init',0]},SDF_HashUpdate:{argc:3,state:['hash','update',0]},SDF_HashFinal:{argc:3,state:['hash','final',0]},
    SKF_ConnectDev:{argc:2,create:[1,'device','SKF_DisConnectDev']},SKF_DisConnectDev:{argc:1,close:0},
    SKF_OpenApplication:{argc:3,create:[2,'application','SKF_CloseApplication'],parent:0},SKF_CloseApplication:{argc:1,close:0},
    SKF_OpenContainer:{argc:3,create:[2,'container','SKF_CloseContainer'],parent:0},SKF_CloseContainer:{argc:1,close:0},
    SKF_VerifyPIN:{argc:4,grant:[0,1]},SKF_ClearSecureState:{argc:1,revoke:[0]},
    SKF_GenRandom:{argc:3,random:[1,2]},SKF_ECCSignData:{argc:4,digest:2},SKF_ECCVerify:{argc:5,digest:3},
    SKF_SetSymmKey:{argc:4,create:[3,'key','SKF_CloseHandle'],parent:0,key:1,stage:'导入'},SKF_CloseHandle:{argc:1,close:0},
    SKF_DigestInit:{argc:6,create:[5,'digest','SKF_CloseHandle'],parent:0},
    SKF_DigestUpdate:{argc:3,state:['digest','update',0]},SKF_DigestFinal:{argc:3,state:['digest','final',0]},SKF_Digest:{argc:5,state:['digest','oneshot',0]},
    SKF_EncryptInit:{argc:2,state:['encrypt','init',0]},SKF_EncryptUpdate:{argc:5,state:['encrypt','update',0]},SKF_EncryptFinal:{argc:3,state:['encrypt','final',0]},SKF_Encrypt:{argc:5,state:['encrypt','oneshot',0]},
    SKF_DecryptInit:{argc:2,state:['decrypt','init',0]},SKF_DecryptUpdate:{argc:5,state:['decrypt','update',0]},SKF_DecryptFinal:{argc:3,state:['decrypt','final',0]},SKF_Decrypt:{argc:5,state:['decrypt','oneshot',0]},
    C_Initialize:{argc:1},C_Finalize:{argc:1},C_OpenSession:{argc:5,create:[4,'session','C_CloseSession']},C_CloseSession:{argc:1,close:0},
    C_Login:{argc:4,grant:[0,1]},C_Logout:{argc:1,revoke:[0]},
    C_GenerateKey:{argc:5,create:[4,'key','C_DestroyObject'],parent:0,stage:'生成'},C_CreateObject:{argc:4,create:[3,'object','C_DestroyObject'],parent:0},
    C_UnwrapKey:{argc:8,create:[7,'key','C_DestroyObject'],parent:0,wrapped:3,stage:'导入'},C_DeriveKey:{argc:6,create:[5,'key','C_DestroyObject'],parent:0,stage:'生成'},C_DestroyObject:{argc:2,close:1,stage:'销毁'},
    RAND_bytes:{argc:2,random:[0,1],success:1},RAND_priv_bytes:{argc:2,random:[0,1],success:1}
  };
  for(const family of ['Encrypt','Decrypt','Sign','Digest','Verify']){
    API['C_'+family+'Init']={argc:family==='Digest'?2:3,state:[family.toLowerCase(),'init',0]};
    API['C_'+family+'Update']={argc:['Encrypt','Decrypt'].includes(family)?5:3,state:[family.toLowerCase(),'update',0]};
    API['C_'+family+'Final']={argc:3,state:[family.toLowerCase(),'final',0]};
    API['C_'+family]={argc:5,state:[family.toLowerCase(),'oneshot',0]};
  }
  // SDF/SKF/PKCS#11 use zero as the documented success code. Keep
  // OpenSSL functions such as RAND_bytes on their explicit per-call contract.
  for(const [name,spec] of Object.entries(API))if(/^(?:SDF_|SKF_|C_)/.test(name)&&spec.success===undefined)spec.success=0;
  // Function arities are facts transcribed from the formal 2023 texts and the
  // OASIS 3.2 published header. Detailed roles below are intentionally separate.
  const LEGACY_API=Object.fromEntries(Object.entries(API).map(([n,s])=>[n,{...s}]));
  const STANDARD_ARITIES={sdf:{"SDF_OpenDevice":1,"SDF_CloseDevice":1,"SDF_OpenSession":2,"SDF_CloseSession":1,"SDF_GetDeviceInfo":2,"SDF_GenerateRandom":3,"SDF_GetPrivateKeyAccessRight":4,"SDF_ReleasePrivateKeyAccessRight":2,"SDF_ExportSignPublicKey_RSA":3,"SDF_ExportEncPublicKey_RSA":3,"SDF_GenerateKeyWithIPK_RSA":6,"SDF_GenerateKeyWithEPK_RSA":6,"SDF_ImportKeyWithISK_RSA":5,"SDF_ExportSignPublicKey_ECC":3,"SDF_ExportEncPublicKey_ECC":3,"SDF_GenerateKeyWithIPK_ECC":5,"SDF_GenerateKeyWithEPK_ECC":6,"SDF_ImportKeyWithISK_ECC":4,"SDF_GenerateAgreementDataWithECC":8,"SDF_GenerateKeyWithECC":7,"SDF_GenerateAgreementDataAndKeyWithECC":12,"SDF_GenerateKeyWithKEK":7,"SDF_ImportKeyWithKEK":6,"SDF_DestroyKey":2,"SDF_ExternalPublicKeyOperation_RSA":6,"SDF_InternalPublicKeyOperation_RSA":6,"SDF_InternalPrivateKeyOperation_RSA":6,"SDF_ExternalVerify_ECC":6,"SDF_InternalSign_ECC":5,"SDF_InternalVerify_ECC":5,"SDF_ExternalEncrypt_ECC":6,"SDF_Decrypt":8,"SDF_CalculateMAC":8,"SDF_AuthEnc":13,"SDF_AuthDec":13,"SDF_EncryptInit":5,"SDF_EncryptUpdate":5,"SDF_EncryptFinal":3,"SDF_DecryptInit":5,"SDF_DecryptUpdate":5,"SDF_DecryptFinal":3,"SDF_CalculateMACInit":5,"SDF_CalculateMACUpdate":3,"SDF_CalculateMACFinal":3,"SDF_AuthEncInit":8,"SDF_AuthEncUpdate":5,"SDF_AuthEncFinal":5,"SDF_AuthDecInit":10,"SDF_AuthDecUpdate":5,"SDF_AuthDecFinal":3,"SDF_HMACInit":3,"SDF_HMACUpdate":3,"SDF_HMACFinal":3,"SDF_HashInit":5,"SDF_HashUpdate":3,"SDF_HashFinal":3,"SDF_CreateFile":4,"SDF_ReadFile":6,"SDF_WriteFile":6,"SDF_DeleteFile":3,"SDF_GenerateKeyPair_RSA":3,"SDF_GenerateKeyPair_ECC":4,"SDF_ExternalPrivateKeyOperation_RSA":5,"SDF_ExternalSign_ECC":5,"SDF_ExternalDecrypt_ECC":5,"SDF_ExternalSign_SM9":5,"SDF_ExternalDecrypt_SM9":null,"SDF_ExternalKeyEncrypt":9,"SDF_ExternalKeyDecrypt":9,"SDF_ExternalKeyEncryptInit":6,"SDF_ExternalKeyDecryptInit":6,"SDF_ExternalKeyHMACInit":4,"SDF_ExportUserID_SM9":4,"SDF_GenerateEncMasterKeyPair_SM9":4,"SDF_GenerateKeyWithEMK_SM9":7,"SDF_GenerateKeyWithIMK_SM9":7,"SDF_ImportKeyWithISK_SM9":5,"SDF_GenerateAgreementDataWithSM9":11,"SDF_GenerateKeyWithSM9":4,"SDF_GenerateAgreementDataAndKeyWithSM9":12,"SDF_VerifyWithMasterEPK_SM9":7,"SDF_VerifyWithMasterIPK_SM9":7,"SDF_InternalSignWithMasterEPK_SM9":6,"SDF_InternalSignWithMasterIPK_SM9":6,"SDF_EncryptWithMasterEPK_SM9":9,"SDF_EncryptWithMasterIPK_SM9":9,"SDF_DecryptWithISK_SM9":9,"SDF_GenerateKeywithIKE":16,"SDF_GenerateKeywithEPK_IKE":18,"SDF_GenerateKeywithIPSEC":17,"SDF_GenerateKeywithEPK_IPSEC":19,"SDF_GenerateKeywithSSL":19,"SDF_GenerateKeywithEPK_SSL":21,"SDF_Encrypt":8},skf:{"SKF_WaitForDevEvent":3,"SKF_CancelWaitForDevEvent":0,"SKF_EnumDev":3,"SKF_ConnectDev":2,"SKF_DisConnectDev":1,"SKF_GetDevState":2,"SKF_SetLabel":2,"SKF_GetDevInfo":2,"SKF_LockDev":2,"SKF_UnlockDev":1,"SKF_ChangeDevAuthKey":5,"SKF_DevAuth":3,"SKF_ChangePIN":5,"SKF_GetPINInfo":5,"SKF_VerifyPIN":4,"SKF_UnblockPIN":4,"SKF_ClearSecureState":1,"SKF_CreateApplication":8,"SKF_EnumApplication":3,"SKF_DeleteApplication":2,"SKF_OpenApplication":3,"SKF_CloseApplication":1,"SKF_CreateFile":5,"SKF_DeleteFile":2,"SKF_EnumFiles":3,"SKF_GetFileInfo":3,"SKF_ReadFile":6,"SKF_WriteFile":5,"SKF_CreateContainer":3,"SKF_DeleteContainer":2,"SKF_OpenContainer":3,"SKF_CloseContainer":1,"SKF_EnumContainer":3,"SKF_GetContainerType":2,"SKF_ImportCertificate":4,"SKF_ExportCertificate":4,"SKF_GenRandom":3,"SKF_GenRSAKeyPair":3,"SKF_ImportRSAKeyPair":6,"SKF_RSASignData":5,"SKF_RSAVerify":5,"SKF_RSAExportSessionKey":6,"SKF_ExtRSAPubKeyOperation":6,"SKF_GenECCKeyPair":3,"SKF_ImportECCKeyPair":2,"SKF_ECCSignData":4,"SKF_ECCVerify":5,"SKF_ECCExportSessionKey":5,"SKF_ExtECCEncrypt":5,"SKF_GenerateAgreementDataWithECC":7,"SKF_GenerateKeyWithECC":6,"SKF_GenerateAgreementDataAndKeyWithECC":10,"SKF_ExportPublicKey":4,"SKF_ImportSessionKey":5,"SKF_EncryptInit":2,"SKF_Encrypt":5,"SKF_EncryptUpdate":5,"SKF_EncryptFinal":3,"SKF_DecryptInit":2,"SKF_Decrypt":5,"SKF_DecryptUpdate":5,"SKF_DecryptFinal":3,"SKF_DigestInit":6,"SKF_Digest":5,"SKF_DigestUpdate":3,"SKF_DigestFinal":3,"SKF_MacInit":3,"SKF_Mac":5,"SKF_MacUpdate":3,"SKF_MacFinal":3,"SKF_HMACInit":2,"SKF_HMAC":5,"SKF_HMACUpdate":3,"SKF_HMACFinal":3,"SKF_CloseHandle":1,"SKF_GenExtRSAKey":3,"SKF_GenExtECCKey":4,"SKF_ExtRSAPriKeyOperation":6,"SKF_ExtECCDecrypt":5,"SKF_ExtECCSign":5,"SKF_ExtKeyEncrypt":7,"SKF_ExtKeyDecrypt":7,"SKF_ExtHmac":8,"SKF_Transmit":5,"SKF_ImportSM9SignMastPubKey":2,"SKF_ImportSM9EncMastPubKey":2,"SKF_ExportSM9SignMastPubKey":2,"SKF_ExportSM9EncMastPubKey":2,"SKF_GenSM9EncMastKeyPair":2,"SKF_ImportSM9SignEncapsulatedKey":2,"SKF_ImportSM9SignEnvelopedKey":2,"SKF_ImportSM9EncEncapsulatedKey":2,"SKF_ImportSM9EncEnvelopedKey":2,"SKF_SM9GenerateAgreementData":6,"SKF_SM9GenerateAgreementDataAndKey":7,"SKF_SM9GenerateKey":3,"SKF_SM9SignData":4,"SKF_SM9Verify":7,"SKF_SM9KeyEncapsulate":7,"SKF_SM9KeyDecapsulate":4,"SKF_SM9Encrypt":11,"SKF_SM9Decrypt":4,"SKF_GenerateKeywithIKE":16,"SKF_GenerateKeywithEPK_IKE":21,"SKF_GenerateKeywithIPSEC":15,"SKF_GenerateKeywithEPK_IPSEC":19,"SKF_GenerateKeywithSSL":19,"SKF_GenerateKeywithEPK_SSL":25},pkcs11:{"C_Initialize":1,"C_Finalize":1,"C_GetInfo":1,"C_GetFunctionList":1,"C_GetSlotList":3,"C_GetSlotInfo":2,"C_GetTokenInfo":2,"C_GetMechanismList":3,"C_GetMechanismInfo":3,"C_InitToken":4,"C_InitPIN":3,"C_SetPIN":5,"C_OpenSession":5,"C_CloseSession":1,"C_CloseAllSessions":1,"C_GetSessionInfo":2,"C_GetOperationState":3,"C_SetOperationState":5,"C_Login":4,"C_Logout":1,"C_CreateObject":4,"C_CopyObject":5,"C_DestroyObject":2,"C_GetObjectSize":3,"C_GetAttributeValue":4,"C_SetAttributeValue":4,"C_FindObjectsInit":3,"C_FindObjects":4,"C_FindObjectsFinal":1,"C_EncryptInit":3,"C_Encrypt":5,"C_EncryptUpdate":5,"C_EncryptFinal":3,"C_DecryptInit":3,"C_Decrypt":5,"C_DecryptUpdate":5,"C_DecryptFinal":3,"C_DigestInit":2,"C_Digest":5,"C_DigestUpdate":3,"C_DigestKey":2,"C_DigestFinal":3,"C_SignInit":3,"C_Sign":5,"C_SignUpdate":3,"C_SignFinal":3,"C_SignRecoverInit":3,"C_SignRecover":5,"C_VerifyInit":3,"C_Verify":5,"C_VerifyUpdate":3,"C_VerifyFinal":3,"C_VerifyRecoverInit":3,"C_VerifyRecover":5,"C_DigestEncryptUpdate":5,"C_DecryptDigestUpdate":5,"C_SignEncryptUpdate":5,"C_DecryptVerifyUpdate":5,"C_GenerateKey":5,"C_GenerateKeyPair":8,"C_WrapKey":6,"C_UnwrapKey":8,"C_DeriveKey":6,"C_SeedRandom":3,"C_GenerateRandom":3,"C_GetFunctionStatus":1,"C_CancelFunction":1,"C_WaitForSlotEvent":3,"C_GetInterfaceList":2,"C_GetInterface":4,"C_LoginUser":6,"C_SessionCancel":2,"C_MessageEncryptInit":3,"C_EncryptMessage":9,"C_EncryptMessageBegin":5,"C_EncryptMessageNext":8,"C_MessageEncryptFinal":1,"C_MessageDecryptInit":3,"C_DecryptMessage":9,"C_DecryptMessageBegin":5,"C_DecryptMessageNext":8,"C_MessageDecryptFinal":1,"C_MessageSignInit":3,"C_SignMessage":7,"C_SignMessageBegin":3,"C_SignMessageNext":7,"C_MessageSignFinal":1,"C_MessageVerifyInit":3,"C_VerifyMessage":7,"C_VerifyMessageBegin":3,"C_VerifyMessageNext":7,"C_MessageVerifyFinal":1,"C_EncapsulateKey":8,"C_DecapsulateKey":8,"C_VerifySignatureInit":5,"C_VerifySignature":3,"C_VerifySignatureUpdate":3,"C_VerifySignatureFinal":1,"C_GetSessionValidationFlags":3,"C_AsyncComplete":3,"C_AsyncGetID":3,"C_AsyncJoin":5,"C_WrapKeyAuthenticated":8,"C_UnwrapKeyAuthenticated":10}};
  const STANDARD_VERSIONS=Object.freeze({sdf:'2023',skf:'2023',pkcs11:'3.2'});
  for(const [family,entries]of Object.entries(STANDARD_ARITIES))for(const [name,argc]of Object.entries(entries))API[name]={...API[name],argc,success:0,standardVersion:STANDARD_VERSIONS[family],contractScope:'formal-arity'};
  for(const name of ['SDF_ImportKey','SDF_InternalDecrypt_ECC','SKF_SetSymmKey'])API[name]={...API[name],standardVersion:null,contractScope:'legacy-or-vendor-extension'};
  API.SDF_ExternalDecrypt_SM9.ambiguity='2023正文原型与参数说明不一致（算法标识/长度指针）；需要实际实现头文件消歧，不猜测参数数量。';
  const enrich=(name,roles)=>Object.assign(API[name],roles,{contractScope:'formal-roles'});
  for(const family of ['Encrypt','Decrypt','CalculateMAC','AuthEnc','AuthDec','HMAC']){
    const op=family.toLowerCase();enrich('SDF_'+family+'Init',{state:[op,'init',0],parent:0,useKey:1,algorithmIndex:2});
    enrich('SDF_'+family+'Update',{state:[op,'update',0],inputLengths:[[1,2]]});
    enrich('SDF_'+family+'Final',{state:[op,'final',0],output:1});
    if(!['HMAC','CalculateMAC'].includes(family))enrich('SDF_'+family+'Update',{output:3});
    if(family!=='HMAC')enrich('SDF_'+family+'Init',{inputLengths:[[3,4]]});
  }
  for(const name of ['SDF_AuthEnc','SDF_AuthDec','SDF_AuthEncInit','SDF_AuthDecInit'])enrich(name,{parent:0,useKey:1,algorithmIndex:2,inputLengths:[[3,4],[5,6]],authenticated:true});
  enrich('SDF_AuthEnc',{inputLengths:[[3,4],[5,6],[7,8]],output:9});
  enrich('SDF_AuthDec',{inputLengths:[[3,4],[5,6],[9,10]],output:11});
  enrich('SDF_AuthDecInit',{inputLengths:[[3,4],[5,6],[7,8]]});
  enrich('SDF_HashInit',{algorithmIndex:1,inputLengths:[[3,4]],publicKey:2});
  enrich('SDF_HashUpdate',{inputLengths:[[1,2]]});
  for(const name of ['SDF_Encrypt','SDF_Decrypt','SDF_CalculateMAC'])enrich(name,{algorithmIndex:2,inputLengths:[[4,5]],output:6});
  enrich('SDF_GenerateRandom',{inputLengths:[],output:2,outputSize:1});
  enrich('SDF_ExternalSign_ECC',{algorithmIndex:0,inputLengths:[[2,3]],digest:3});
  enrich('SDF_ExternalSign_SM9',{inputLengths:[[2,3]],digest:3});
  for(const [family,out]of [['Mac',2],['HMAC',1]]){
    const op=family.toLowerCase();enrich('SKF_'+family+'Init',{create:[out,op,'SKF_CloseHandle'],parent:0,useKey:0,initCreated:op});
    for(const phase of ['Update','Final',''])enrich('SKF_'+family+phase,{state:[op,phase==='Update'?'update':phase==='Final'?'final':'oneshot',0],...(phase==='Final'?{output:1}:{inputLengths:[[1,2]],...(phase===''?{output:3}:{})})});
  }
  for(const prefix of ['SKF_','C_'])for(const family of ['Encrypt','Decrypt','Digest','Sign'])for(const phase of ['','Update','Final']){
    const name=prefix+family+phase;if(!API[name])continue;
    if(phase!=='Final')enrich(name,{inputLengths:[[1,2]]});
    const hasOutput=phase!=='Update'||['Encrypt','Decrypt'].includes(family);if(hasOutput)enrich(name,{output:phase==='Final'?1:3,outputLength:phase==='Final'?2:4,queryOutput:true,inoutLength:true});
  }
  for(const name of ['SKF_Mac','SKF_HMAC','SKF_MacFinal'])enrich(name,{queryOutput:true,outputLength:name.endsWith('Final')?2:4,inoutLength:true});
  enrich('SKF_ChangeDevAuthKey',{inputLengths:[[1,2],[3,4]]});
  enrich('SKF_ImportSessionKey',{create:[4,'key','SKF_CloseHandle'],parent:0,algorithmIndex:1,inputLengths:[[2,3]],wrapped:2,stage:'导入'});
  enrich('SKF_DigestInit',{algorithmIndex:1,inputLengths:[[3,4]],publicKey:2});
  enrich('SKF_GenRandom',{output:1,outputSize:2});
  enrich('SKF_ImportECCKeyPair',{structure:[1,'ENVELOPEDKEYBLOB']});
  for(const name of ['C_EncapsulateKey','C_DecapsulateKey'])enrich(name,{create:[7,'key','C_DestroyObject'],parent:0,useKey:2,mechanismIndex:1,stage:'生成'});
  enrich('C_EncapsulateKey',{output:5,outputLength:6,queryOutput:true,inoutLength:true});
  enrich('C_DecapsulateKey',{inputLengths:[[5,6]],stage:'导入'});
  enrich('C_VerifySignatureInit',{state:['verify-signature','init',0],useKey:2,mechanismIndex:1,inputLengths:[[3,4]]});
  enrich('C_VerifySignature',{state:['verify-signature','oneshot',0],inputLengths:[[1,2]]});
  enrich('C_VerifySignatureUpdate',{state:['verify-signature','update',0],inputLengths:[[1,2]]});
  enrich('C_VerifySignatureFinal',{state:['verify-signature','final',0]});
  enrich('C_WrapKeyAuthenticated',{parent:0,useKey:2,mechanismIndex:1,inputLengths:[[4,5]],output:6,outputLength:7,queryOutput:true,inoutLength:true});
  enrich('C_UnwrapKeyAuthenticated',{create:[9,'key','C_DestroyObject'],parent:0,useKey:2,mechanismIndex:1,inputLengths:[[3,4],[7,8]],wrapped:3,stage:'导入'});
  for(const name of Object.keys(API))if(/^C_(Encrypt|Decrypt|Sign|Verify|Digest)Init$/.test(name)||['C_GenerateKey','C_GenerateKeyPair','C_UnwrapKey','C_DeriveKey','C_WrapKey'].includes(name))enrich(name,{mechanismIndex:1});
  const PKCS32_NEW=new Set(['C_EncapsulateKey','C_DecapsulateKey','C_VerifySignatureInit','C_VerifySignature','C_VerifySignatureUpdate','C_VerifySignatureFinal','C_GetSessionValidationFlags','C_AsyncComplete','C_AsyncGetID','C_AsyncJoin','C_WrapKeyAuthenticated','C_UnwrapKeyAuthenticated']);
  const STRUCTURE_CONTRACTS=Object.freeze({EnvelopedECCKey:{basis:'sdf',versionField:'Version',version:1,ecb:true},ENVELOPEDKEYBLOB:{basis:'skf',versionField:'Version',version:2},DEVICEINFO:{basis:'sdf',versionField:'StandardVersion',version:2}});
  const STATUS_CONSTANTS=Object.freeze({SDR_OK:0,SAR_OK:0,CKR_OK:0,CKR_BUFFER_TOO_SMALL:0x150,CKR_PENDING:0x204,CKR_OPERATION_ACTIVE:0x90,CKR_OPERATION_NOT_INITIALIZED:0x91,CKR_SIGNATURE_INVALID:0xc0,ADMIN_TYPE:0,USER_TYPE:1,CKU_SO:0,CKU_USER:1,CKU_CONTEXT_SPECIFIC:2});
  function validateCryptoAssets(items,maxLine=Number.MAX_SAFE_INTEGER){
    if(items===undefined)return true;
    if(!Array.isArray(items)||items.length>400)throw Error('代码密码资产记录数量无效。');
    const keys=['kind','api','family','algorithm','mode','keyBits','line','basis','standardVersion','confidence','unknown'];
    for(const a of items){
      if(!a||Object.keys(a).length!==keys.length||!Object.keys(a).every(k=>keys.includes(k))||a.kind!=='api-call'||typeof a.api!=='string'||a.api.length>160||!/^[$A-Za-z_][$\w.:]*$/.test(a.api)||!['sdf','skf','pkcs11','openssl','library'].includes(a.family)||!['sdf','skf','pkcs11','openssl','modes'].includes(a.basis)||a.algorithm!==null&&(typeof a.algorithm!=='string'||a.algorithm.length>64)||a.mode!==null&&!['ECB','CBC','CFB','OFB','CTR','GCM','CCM','AEAD'].includes(a.mode)||a.keyBits!==null&&(!Number.isSafeInteger(a.keyBits)||a.keyBits<0||a.keyBits>524288)||!Number.isSafeInteger(a.line)||a.line<1||a.line>maxLine||![null,'2012','2023','3.1','3.2'].includes(a.standardVersion)||!['declared','observed'].includes(a.confidence)||!Array.isArray(a.unknown)||new Set(a.unknown).size!==a.unknown.length||a.unknown.some(x=>!['algorithm','keyBits','api-contract','runtime-execution','device-conformance'].includes(x)))throw Error('代码密码资产记录字段无效。');
      if(a.unknown.includes('algorithm')!==(a.algorithm===null)||a.unknown.includes('keyBits')!==(a.keyBits===null)||!a.unknown.includes('runtime-execution')||!a.unknown.includes('device-conformance'))throw Error('代码密码资产的已知与未知范围不一致。');
    }return true;
  }
  const stages=['生成','分发','导入','导出','存储','使用','权限','轮换','备份','恢复','归档','撤销','销毁','审计'];
  const requirements={
    '生成':'核验适用算法/强度、随机源和生成成功结果；区分设备内生成、软件生成和口令派生。',
    '分发':'核验接收方身份、公钥/证书绑定、封装保护、完整性与重放约束，不能把字段名当作已加密。',
    '导入':'核验来源、保护格式、KEK或私钥用途、长度、权限和成功返回的句柄。',
    '导出':'区分公钥、明文私钥、封装密钥和句柄；核验导出权限与目标保护。',
    '存储':'核验敏感密钥的保密性、完整性、访问控制及与数据分离；未知数据库封装需补实现。',
    '使用':'核验用途隔离、算法/模式、授权状态、有效期和句柄归属；同名不等于同钥。',
    '权限':'核验鉴别成功、角色、最小权限、授权范围、失败终止及释放；不能只看有无PIN接口。',
    '轮换':'核验密钥版本、使用期限、替换触发、旧数据可读性与新旧密钥状态；不设统一轮换天数。',
    '备份':'先核验是否允许/需要备份，再核验备份封装、授权、完整性和分权；不要求所有私钥都可导出。',
    '恢复':'核验备份来源、完整性、接收环境和权限；避免把备份字节或恢复失败结果直接当活动密钥。',
    '归档':'按验证/解密历史数据用途确定归档对象、访问限制和保留期；不强制归档短期会话密钥。',
    '撤销':'核验密钥失陷处置、禁止新使用、证书撤销与依赖更新；关闭句柄不等于撤销证书。',
    '销毁':'核验销毁对象、成功返回、残留副本、备份/缓存与恢复可能性；free不等于设备密钥销毁。',
    '审计':'核验事件、主体、结果、时间、保护与可追溯性；日志不能直接泄露明文密钥。'
  };
  function analyze(source,options={}){
    if(typeof source!=='string'||!source.trim())throw Error('请先输入代码');if(source.length>LIMIT.chars||new TextEncoder().encode(source).length>262144)throw Error('单次最多128K字符/256KiB');
    const {tokens:ts,pairs,diagnostics}=lex(source),lines=source.split(/\r?\n/),findings=[],calculations=[],pending=[],events=[],functions=[],calls=[],constants=[],cryptoAssets=[];
    const standardVersions={...STANDARD_VERSIONS,...options.standardVersions};
    for(const [family,version]of Object.entries(standardVersions))if(!({sdf:['2012','2023'],skf:['2012','2023'],pkcs11:['3.1','3.2']}[family]?.includes(version)))throw Error('未知接口标准版本：'+family+' '+version);
    const reportSources={...sources};for(const family of ['sdf','skf','pkcs11'])if(standardVersions[family]!==STANDARD_VERSIONS[family])reportSources[family]={...sources[family],title:`${family.toUpperCase()} ${standardVersions[family]} 基础兼容参考`,type:'保留的旧版基础契约',note:'当前选择旧版基础兼容档，不宣称完整旧版标准符合性；新版函数和变更结构不直接套用。'};
    const seen=new Set(),global=new Map(),macroLines=new Set(),controls=new Set(['if','for','while','switch','catch','sizeof','return']);let work=0;
    const language=sourceLanguage(ts);global.set('@language',language);
    for(const [name,value]of Object.entries(STATUS_CONSTANTS))global.set(name,I(value));
    const tick=()=>{if(++work>400000)throw Error('达到工作量预算，请按函数拆分');};
    function note(line,reason){if(pending.length<180&&!pending.some(x=>x.line===line&&x.reason===reason))pending.push({line,reason});}
    function report(id,title,t,detail,confidence='conditional',basis='language',relatedLines=[],fix='按实际接口、适用配置和成立条件修正；用正确、错误和边界输入复验。'){const key=id+':'+t.start+':'+detail;if(seen.has(key)||findings.length>=LIMIT.findings)return;seen.add(key);findings.push({id,title,confidence,line:t.line,start:t.start,end:t.end,column:t.column,evidence:lines[t.line-1]||'',detail,relatedLines:[...new Set(relatedLines)].filter(Number.isFinite),basis,fix,dimensions:['正确性','有效性',...(basis==='assessment'||basis==='lifecycle'?['使用条件待核对']:[])]});}
    function calc(title,t,value,detail,kind='constant'){if(calculations.length<LIMIT.calculations)calculations.push({title,line:t.line,value,detail,kind});}
    const event=(stage,t,material,detail)=>{if(events.length<800)events.push({stage,line:t.line,material,detail});};
    const evalExpr=(a,f)=>expression(a,f.env);
    const rawName=a=>join(a).replace(/^&/,'').replace(/^\((?:const|unsigned|char|BYTE|void|LPSTR|HANDLE|int|long|\*)+\)/,'').replace(/->/g,'.');
    // Detect lexical function regions; no calls/assignments leak between sibling functions.
    for(let i=0;i<ts.length;i++){
      if(ts[i].text==='def'&&ts[i+1]?.kind==='id'&&ts[i+2]?.text==='('&&pairs.has(i+2)){
        const close=pairs.get(i+2),start=close+1;let end=ts.length;for(let j=start+1;j<ts.length;j++)if(ts[j].line>ts[start].line&&ts[j].column<=ts[i].column){end=j;break;}
        functions.push({name:ts[i+1].text,start,end,header:i+2,params:split(ts.slice(i+3,close)),language:'python'});
      }
      if(ts[i].text==='func'&&ts[i+1]?.kind==='id'&&ts[i+2]?.text==='('&&pairs.has(i+2)){
        const close=pairs.get(i+2);let b=close+1;while(b<ts.length&&ts[b].line<=ts[close].line+1&&ts[b].text!=='{')b++;
        if(ts[b]?.text==='{'&&pairs.has(b))functions.push({name:ts[i+1].text,start:b,end:pairs.get(b),header:i+2,params:split(ts.slice(i+3,close)),language:'go'});
      }
      if(ts[i].text==='{'&&pairs.has(i)&&ts[i-1]?.text===')'&&pairs.has(i-1)&&!functions.some(f=>f.language==='go'&&i>f.start&&i<f.end)){
        const o=pairs.get(i-1),name=ts[o-1];if(name?.kind==='id'&&!controls.has(name.text)&&!functions.some(f=>f.start===i))functions.push({name:name.text,start:i,end:pairs.get(i),header:o,params:split(ts.slice(o+1,i-1)),language:'brace'});
      }
    }
    const owner=i=>functions.filter(f=>i>f.start&&i<f.end).sort((a,b)=>b.start-a.start)[0]||null;
    const branchRegions=[];
    for(let i=0;i<ts.length;i++){
      if(['if','for','while','switch','catch'].includes(ts[i].text)&&ts[i+1]?.text==='('&&pairs.has(i+1)){
        const b=pairs.get(i+1)+1,condition=ts.slice(i+2,b-1);if(ts[b]?.text==='{'&&pairs.has(b))branchRegions.push([b,pairs.get(b),condition,ts[i].text]);else{let j=b;while(j<ts.length&&ts[j].text!==';'&&ts[j].line===ts[b]?.line)j++;branchRegions.push([b-1,j,condition,ts[i].text]);}
      }
      if(ts[i].text==='else'){let b=i+1;if(ts[b]?.text==='{'&&pairs.has(b))branchRegions.push([b,pairs.get(b)]);else{let j=b;while(j<ts.length&&ts[j].text!==';'&&ts[j].line===ts[b]?.line)j++;branchRegions.push([b-1,j]);}}
      if(['if','elif','for','while','try','except','else'].includes(ts[i].text)&&owner(i)?.language==='python'){
        let b=i;while(b<ts.length&&ts[b].line===ts[i].line&&ts[b].text!==':')b++;if(ts[b]?.text!==':')continue;let end=ts.length;for(let j=b+1;j<ts.length;j++)if(ts[j].line>ts[b].line&&ts[j].column<=ts[i].column){end=j;break;}branchRegions.push([b,end]);
      }
    }
    const branch=i=>branchRegions.some(([a,b])=>i>a&&i<b);
    // Nontrivial preprocessor selection is not evaluated as if all branches execute.
    let preDepth=0;const ppUnknown=new Set();
    for(let i=0;i<ts.length;i++)if(ts[i].text==='#'){const line=ts[i].line,cmd=ts[i+1]?.text;macroLines.add(line);if(['if','ifdef','ifndef'].includes(cmd))preDepth++;if(cmd==='endif')preDepth=Math.max(0,preDepth-1);if(cmd==='define'){const name=ts[i+2];let j=i+3;while(j<ts.length&&ts[j].line===line)j++;if(name&&(!ts[i+3]||ts[i+3].text!=='('||ts[i+3].start!==name.end)){if(preDepth)global.set(name.text,U('条件宏未求值'));else global.set('@macro:'+name.text,ts.slice(i+3,j));}}}else if(preDepth)ppUnknown.add(i);
    for(const f of functions)global.set('@shadow:'+f.name,true);
    // Import aliases are explicit bindings, not name guessing.
    for(const line of lines){let m=line.match(/^\s*from\s+([\w.]+)\s+import\s+(\w+)\s+as\s+(\w+)\s*$/);if(m)global.set('@alias:'+m[3],m[1]+'.'+m[2]);m=line.match(/^\s*import\s+([\w.]+)\s+as\s+(\w+)\s*$/);if(m)global.set('@module:'+m[2],m[1]);}
    for(let pass=0;pass<8;pass++)for(const [key,v]of global)if(key.startsWith('@macro:'))global.set(key.slice(7),expression(v,global));
    function endExpr(start){let d=0,j=start;for(;j<ts.length;j++){tick();const t=ts[j];if(!d&&(t.text===';'||t.text===','||t.text==='}'||j>start&&t.line>ts[j-1].line&&!['+','-','*','|','&','=',','].includes(ts[j-1].text)))break;if(t.kind==='symbol'){if('([{'.includes(t.text))d++;if(')]}'.includes(t.text)){if(!d)break;d--;}}}return j;}
    function assignment(i,env){if(!['=',':=','+=','-=','^=','*=','%=','|=','&=','<<=','>>='].includes(ts[i].text))return null;let k=i-1,size=null,indexed=false;const otherTargets=[];
      if(ts[k]?.text===']'&&pairs.has(k)){const o=pairs.get(k);size=small(expression(ts.slice(o+1,k),env));k=o-1;indexed=true;}
      if(ts[k]?.kind!=='id')return null;
      if(env.get('@language')==='go'&&!indexed&&['=',':='].includes(ts[i].text)){
        while(ts[k-1]?.text===','&&ts[k-2]?.kind==='id'){otherTargets.unshift(ts[k].text);k-=2;}
      }else if(ts[k].text==='_'&&ts[k-1]?.text===',')k-=2;
      let target=k;while(['.','->'].includes(ts[target-1]?.text)&&ts[target-2]?.kind==='id')target-=2;
      const id=rawName(ts.slice(target,k+1));let b=target-1;while(b>=0&&ts[b].line===ts[target].line&&![';','{','}',')'].includes(ts[b].text))b--;
      const decl=join(ts.slice(b+1,target)),end=endExpr(i+1),rhs=ts.slice(i+1,end),isByte=/^(?:(?:static|const|volatile|unsigned|signed)*)(?:char|BYTE|uint8_t)$/.test(decl.replace(/\*/g,''));
      let value=expression(rhs,env);if(ts[i].text!=='='&&ts[i].text!==':=')value=expression([{...ts[k],text:id},{...ts[i],text:ts[i].text.slice(0,-1)},...rhs],env);
      if(otherTargets.length){const callee=join(rhs.slice(0,rhs.findIndex(t=>t.text==='(')));if(otherTargets.length!==1||!['hex.DecodeString','aes.NewCipher','chacha20poly1305.New','chacha20poly1305.NewX','cipher.NewGCM','cipher.NewGCMWithNonceSize'].includes(callee))value=U('未建模的Go多值赋值');}
      if(indexed){if(!isByte&&decl==='')value=U('元素写入后原数组内容失效');else if(isByte&&size!==null){const bytes=new Uint8Array(size);if(value.kind==='array'&&value.values.length<=size&&value.values.every(n=>n>=0n&&n<=255n)){bytes.set(value.values.map(Number));value={kind:'bytes',bytes};}else if(value.kind==='bytes'&&value.bytes.length<=size){bytes.set(value.bytes);value={kind:'bytes',bytes};}else value={kind:'buffer',length:size};}}
      if(value.kind==='int'&&/^(const|static|volatile)*(unsignedint|uint32_t|uint32)$/.test(decl))value=I(BigInt.asUintN(32,value.value),{bits:32});
      else if(value.kind==='int'&&/\b/.test(decl)&&/(long|short|int|size_t)/.test(decl)&&!/(unsignedint|uint32_t)/.test(decl)&&value.value.toString(2).length>31)value=U('平台相关或有符号整数范围未确认');
      return {id,value:{...value,originLine:ts[k].line,originName:id},rhs,token:ts[k],end,decl,otherTargets};
    }
    // Only declarations (not arbitrary later assignments) seed function-global environments.
    for(let i=0;i<ts.length;i++)if(!owner(i)&&!macroLines.has(ts[i].line)&&ts[i].text==='='){
      const a=assignment(i,global);if(a)global.set(a.id,branch(i)||ppUnknown.has(i)?U('条件赋值'):a.value);
    }
    function context(f){f.env=new Map(global);f.env.set('@language',f.language==='brace'?language:f.language);f.handles=new Map();f.protocols=new Map();f.ciphers=new Map();f.rights=new Map();f.copies=[];f.wrapped=new Map();f.keyValues=new Set();f.keyNames=new Map();f.uses=new Map();f.poly=new Map();f.decryptions=[];f.accessCalls=[];f.plainOutputs=[];f.pendingAuth=new Map();f.opaque=false;return f;}
    const top=context({name:'顶层',start:-1,end:ts.length,language});for(const f of functions){context(f);for(const p of f.params){let n;if(f.language==='go'||f.language==='python')n=p.find(t=>t.kind==='id');else{const square=p.findIndex(t=>t.text==='[');n=(square>=0?p.slice(0,square):p).filter(t=>t.kind==='id').at(-1);}if(n)f.env.set(n.text,U('外部参数'));}}
    const nameAt=i=>{let k=i-1;if(ts[k]?.kind!=='id')return null;while(['.','->','::'].includes(ts[k-1]?.text)&&ts[k-2]?.kind==='id')k-=2;return {name:rawName(ts.slice(k,i)),start:k};};
    const basisFor=name=>name.startsWith('SDF_')?'sdf':name.startsWith('SKF_')?'skf':name.startsWith('C_')?'pkcs11':'openssl';
    const selectedContract=(name,basis)=>basis==='pkcs11'&&standardVersions.pkcs11==='3.1'?(PKCS32_NEW.has(name)?null:API[name]):standardVersions[basis]&&standardVersions[basis]!==STANDARD_VERSIONS[basis]?LEGACY_API[name]:API[name];
    function asset(c,spec,basis){
      const {name,values,ids,f}=c;let algorithm=null,mode=null,keyBits=null,declared=false;
      const config=values.find(v=>['cipher-config','algorithm'].includes(v?.kind));
      if(config){algorithm=config.algorithm||null;mode=config.mode||null;keyBits=config.keySize?config.keySize*8:len(config.key)!==null?len(config.key)*8:null;}
      const index=spec?.algorithmIndex??spec?.mechanismIndex;
      const identifier=index!==undefined?(f.env.get('@mechanism:'+ids[index])||ids[index]):'';
      let m=identifier.match(/^(?:SGD_|CKM_)(SM4|SM3|SM2|SM9|AES|RSA|SHA256|SHA384|SHA512|SHA_1|SHA3_256|ML_KEM|ML_DSA|SLH_DSA)(?:_([A-Z0-9_]+))?$/);
      if(m){algorithm=m[1].replace('SHA_1','SHA-1').replace(/_/g,'-');mode=/^(ECB|CBC|CFB|OFB|CTR|GCM|CCM)(?:_|$)/.exec(m[2]||'')?.[1]||null;declared=true;}
      if(!algorithm&&index!==undefined&&[0x401n,0x402n,0x404n,0x408n].includes(int(values[index]))){algorithm='SM4';mode=({1025:'ECB',1026:'CBC',1028:'CFB',1032:'OFB'})[Number(int(values[index]))];}
      if(!algorithm&&/^EVP_(sm4|aes_\d+)_(cbc|ecb|ctr|cfb\d*|ofb|gcm|ccm)$/.test(name)){algorithm=name.includes('sm4')?'SM4':'AES';keyBits=name.includes('sm4')?128:Number(name.match(/aes_(\d+)/)[1]);mode=name.split('_').at(-1).replace(/\d/g,'').toUpperCase();}
      if(!algorithm&&spec&&/^(?:SDF_|SKF_).*SM9/.test(name))algorithm='SM9';
      if(!algorithm&&name==='aes.NewCipher'){algorithm='AES';keyBits=len(values[0])!==null?len(values[0])*8:null;}
      if(!algorithm&&/^chacha20poly1305\.NewX?$/.test(name)){algorithm='ChaCha20-Poly1305';keyBits=len(values[0])!==null?len(values[0])*8:null;mode='AEAD';}
      if(!algorithm&&/^hashlib\.(sha256|sha384|sha512|sha1|md5)$/.test(name))algorithm=name.split('.').at(-1).toUpperCase();
      const recognized=spec||algorithm||/^(SDF_|SKF_|C_)/.test(name)||/^EVP_(Encrypt|Decrypt|Digest|Sign|Verify)(Init|Update|Final)/.test(name);
      if(!recognized||cryptoAssets.length>=400)return;
      cryptoAssets.push({kind:'api-call',api:name,family:standardVersions[basis]?basis:/^EVP_|^RAND_/.test(name)?'openssl':'library',algorithm,mode,keyBits,line:c.token.line,basis:standardVersions[basis]?basis:algorithm?'modes':'openssl',standardVersion:spec&&spec.contractScope!=='legacy-or-vendor-extension'?standardVersions[basis]||null:null,confidence:declared?'declared':'observed',unknown:[...(!algorithm?['algorithm']:[]),...(keyBits===null?['keyBits']:[]),...(!spec||spec.contractScope==='legacy-or-vendor-extension'?['api-contract']:[]),'runtime-execution','device-conformance']});
    }
    function contractLengths(c,spec,basis){
      const dereference=i=>c.args[i]?.[0]?.text==='&'?c.f.env.get(c.ids[i]):c.values[i];
      for(const [pointer,sizeIndex]of spec.inputLengths||[]){const n=int(dereference(sizeIndex)),capacity=len(c.values[pointer]);if(n!==null&&(n<0n||n>0xffffffffn)&&basis!=='pkcs11')report('API.LENGTH.RANGE','接口字节长度超出无符号32位范围',c.token,`${c.name}第${sizeIndex+1}参数不在0至2^32−1范围。`,'confirmed',basis);
        if(n!==null&&n>0n&&(c.values[pointer]?.kind==='null'||capacity!==null&&n>BigInt(capacity)))report('API.INPUT.BOUNDS','声明的输入长度超过实际缓冲区',c.token,`${c.name}第${pointer+1}参数已知容量${capacity??0}字节，声明读取${n}字节。`,'confirmed',basis);
      }
      if(spec.output!==undefined){const capacity=len(c.values[spec.output]),n=spec.outputSize!==undefined?int(c.values[spec.outputSize]):spec.inoutLength?int(dereference(spec.outputLength)):null;
        if(n!==null&&capacity!==null&&n>BigInt(capacity))report('API.OUTPUT.BOUNDS','声明的输出容量超过实际缓冲区',c.token,`${c.name}已知输出容量${capacity}字节，传入长度${n}字节；不能通过夸大长度扩大缓冲区。`,'confirmed',basis);
      }
    }
    function handle(f,id){const seen=new Set();while(f.env.get(id)?.alias&&!seen.has(id)){seen.add(id);id=f.env.get(id).alias;}return f.handles.get(id);}
    function trackKey(c,v,id,algo=null,allowed=null){const size=len(v);c.f.keyNames.set(id,c.token.line);if(v?.kind==='bytes')c.f.keyValues.add(hex(v.bytes));event('使用',c.token,id,(algo||'密钥')+'参数已关联，未证明流程合规');if(v?.entropy)event('生成',c.token,id,'随机输出到密钥参数的可见关联；成功返回需核验');
      if(v?.entropy==='noncrypto')report('RNG.KEY.SOURCE','非密码随机输出流入密钥参数',c.token,'来源已通过赋值关联到密码调用；不能仅依据random方法名称判密码随机质量。','conditional','lifecycle',[v.originLine]);
      if(v?.kind==='bytes')report('KEY.CONSTANT','密钥字节可由代码常量确定',c.token,'常量或确定性解码进入实际密钥参数。若用于真实保护，需改为受控生成/派生与存储；公开向量需单独处理。','conditional','lifecycle',[v.originLine]);
      if(allowed&&size!==null&&!allowed.includes(size))report('KEY.LENGTH','密钥长度与'+algo+'接口不匹配',c.token,`解码后${size}字节；该接口接受${allowed.join('/')}字节。`,'confirmed','modes',[v.originLine]);
    }
    function iv(c,value,mode,size=16,nonceSize=null,pointer=false){const n=len(value);if(value?.kind==='invalid')report('IV.ENCODING','IV/Nonce编码无效',c.token,value.reason,'confirmed');if(['CBC','CFB','OFB','CTR'].includes(mode)&&(value?.kind==='null'||n!==null&&(pointer?n<size:n!==size)))report('IV.LENGTH','IV/计数器分组长度错误',c.token,pointer?`${mode}接口读取${size}字节，已知缓冲区仅${n??'NULL'}；可能越界读取。`:`${mode}此构造要求${size}字节；观察到${n??'NULL'}。`,'confirmed','modes');
      if(nonceSize!==null&&n!==null&&n!==nonceSize)report('NONCE.LENGTH','Nonce长度与选定接口不匹配',c.token,`所选接口要求${nonceSize}字节，实际${n}字节。不是所有GCM实现都只能用12字节。`,'confirmed','modes');
      if(mode==='CCM'&&n!==null&&(n<7||n>13))report('NONCE.CCM.LENGTH','CCM的Nonce长度不在7至13字节范围',c.token,`当前${n}字节。`,'confirmed','modes');
      if(value?.kind==='bytes'&&mode&&mode!=='ECB'){
        // A known constant is a code fact in both directions. Only its reuse risk
        // depends on the sender, key scope, message boundaries and protocol profile.
        const label=['CBC','CFB','OFB'].includes(mode)?'IV':mode==='CTR'?'初始计数器':'Nonce';
        const direction=c.decrypt===true?'解密':c.decrypt===false?'加密':'';
        const risk=['CBC','CFB'].includes(mode)?'对应加密端若在同一密钥下跨消息复用，会违背IV不可预测性要求并泄露明文重复关系。':['CTR','OFB'].includes(mode)?'对应加密端若在同一密钥下跨消息复用，会复用密钥流。':'对应加密端若在同一密钥下跨消息复用，会破坏此模式的Nonce唯一性安全前提。';
        const generation=['CBC','CFB'].includes(mode)?'不可预测的IV':mode==='CTR'?'互不重叠的计数器区间':'同一密钥下不重复的'+label;
        const receiver='解密端必须使用对应密文加密时的'+label+'，不能自行重新随机生成。';
        const detail=`此调用的${label}可由源码常量确定。${risk}${c.decrypt===true?receiver:''}单次测试向量或标准专用结构需按其用途判断。`;
        const fix=c.decrypt===true?`${receiver}由报文或协议上下文取得该值并按协议验证完整性；跨消息复用应在加密端修正。`:`加密端按模式使用${generation}，并按协议传递和保护它；${receiver}`;
        report('IV.CONSTANT',mode+direction+'使用固定'+label,c.token,detail,'confirmed','modes',[value.originLine],fix);
      }
      if(value?.entropy==='noncrypto')report('RNG.IV.SOURCE','非密码随机输出流入IV/Nonce',c.token,'对CBC/CFB需满足不可预测性；对CTR/GCM必须另证同密钥下唯一性，不能把看似随机当作唯一。','conditional','modes',[value.originLine]);
    }
    function cipher(c,cfg,key,keyName,nonce,bytes=null,noPadding=null){const allowed=cfg.algorithm==='SM4'?[16]:cfg.keySize?[cfg.keySize]:cfg.algorithm==='AES'?[16,24,32]:cfg.algorithm==='ChaCha20'?[32]:null;trackKey(c,key,keyName,cfg.algorithm,allowed);iv(c,nonce,cfg.mode,cfg.blockSize||16,cfg.nonceSize??null);
      if(cfg.mode==='ECB')report('MODE.ECB','需要核对ECB是否直接保护业务数据',c.token,'用于直接多块数据会暴露重复块；若是CTR/CMAC内部原语则不能按业务ECB定错。','review','modes');
      if(noPadding===true&&['CBC','ECB'].includes(cfg.mode)&&bytes!==null&&bytes%(cfg.blockSize||16))report('PADDING.ALIGNMENT','无填充分组输入不是整块',c.token,`${bytes}字节不满足${cfg.blockSize||16}字节对齐；流式和AEAD模式不用此判据。`,'confirmed','modes');
    }
    function poly(f,id){return f.poly.has(id)?f.poly.get(id):{terms:new Map([[id,1n]]),modulus:null,lines:[]};}
    function combine(x,y,op,m,line){if(!x||!y||x.modulus&&x.modulus!==m||y.modulus&&y.modulus!==m)return null;const terms=new Map(),put=(k,v)=>{terms.set(k,(terms.get(k)||0n)+v);if(!terms.get(k))terms.delete(k);};if(op==='mul'){for(const [a,u]of x.terms)for(const[b,v]of y.terms){const names=[...a.split('*'),...b.split('*')].filter(Boolean).sort();if(names.length>4)return null;put(names.join('*'),u*v);if(terms.size>32)return null;}}else{for(const[a,u]of x.terms)put(a,u);for(const[b,v]of y.terms)put(b,op==='sub'?-v:v);}return {terms,modulus:m,lines:[...new Set([...x.lines,...y.lines,line])]};}
    for(let i=0;i<ts.length;i++){
      tick();const t=ts[i],f=owner(i)||top,env=f.env,uncertain=branch(i)||ppUnknown.has(i);
      if(macroLines.has(t.line))continue;
      if(STRUCTURE_CONTRACTS[t.text]&&ts[i+1]?.kind==='id')env.set('@structure:'+ts[i+1].text,t.text);
      if(['++','--'].includes(t.text)){const id=ts[i-1]?.kind==='id'?ts[i-1].text:ts[i+1]?.text;if(id)env.set(id,U('自增/循环次数未求值'));}
      if(t.kind==='id'&&ts[i+1]?.text==='['&&pairs.has(i+1)&&['char','BYTE','uint8_t'].includes(ts[i-1]?.text)){
        const e=pairs.get(i+1),n=small(expression(ts.slice(i+2,e),env));if(n!==null&&[';',','].includes(ts[e+1]?.text))env.set(t.text,{kind:'buffer',length:n,originLine:t.line});
      }
      if(['=',':=','+=','-=','^=','*=','%=','|=','&=','<<=','>>='].includes(t.text)){
        const a=assignment(i,env);if(a){(f.assignments ||= []).push({...a,index:i,uncertain});if(a.rhs.length===1&&a.rhs[0].kind==='id')a.value={...a.value,alias:a.rhs[0].text};if(uncertain)a.value=U('条件/循环赋值未作全路径证明');env.set(a.id,a.value);for(const id of a.otherTargets)if(id!=='_')env.set(id,U('Go多返回值的非首项未建模'));
          const mechanism=a.rhs.find(x=>x.kind==='id'&&/^CKM_[A-Z0-9_]+$/.test(x.text));if(mechanism&&(/CK_MECHANISM/.test(a.decl)||a.id.endsWith('.mechanism')))env.set('@mechanism:'+a.id.replace(/\.mechanism$/,''),mechanism.text);
          const [object,field]=a.id.split('.'),structure=STRUCTURE_CONTRACTS[env.get('@structure:'+object)];
          if(structure&&standardVersions[structure.basis]==='2023'){
            if(field===structure.versionField&&int(a.value)!==null&&int(a.value)!==BigInt(structure.version))report('API.STRUCTURE.VERSION','结构版本与所选接口规范不符',a.token,`${env.get('@structure:'+object)}.${field}要求${structure.version}；不能混用SKF和SDF同类结构的版本。`,'confirmed',structure.basis);
            if(structure.ecb&&field==='ulSymmAlgID'&&!uncertain&&a.rhs.some(x=>/^SGD_.*_(CBC|CFB|OFB|CTR|GCM|CCM)$/.test(x.text)))report('API.STRUCTURE.MODE','保护ECC密钥结构指定了错误模式',a.token,'GM/T0018—2023 §5.9的保护密钥结构规定对称算法使用ECB模式；不能套用通用业务加密的CBC建议。','confirmed','sdf');
          }
          if(a.value.kind==='invalid')report('EXPR.INVALID','表达式或编码输入无效',a.token,a.value.reason,'confirmed');
          if(a.value.kind==='unknown'&&/Python|JavaScript|源语言|语义/.test(a.value.reason))note(a.token.line,a.id+'：'+a.value.reason+'；未传播为确定的数值或字节长度。');
          if(a.value.kind==='int'&&a.rhs.length>1)calc('表达式：'+a.id,a.token,a.value.value.toString(),join(a.rhs)+(a.value.numericType==='number'?'；JavaScript Number（binary64；位运算按32位转换）':a.value.numericType==='bigint'?'；JavaScript BigInt 整数':a.value.bits?'；显式32位无符号参考模型':env.get('@language')==='python'?'；Python 整数语义':'；数学整数参考结果，未证明C类型提升/平台语义'));
          if(a.value.kind==='bytes'){constants.push({name:a.id,line:t.line,function:f.name,bytes:a.value.bytes.length});if(a.value.decoded)calc('解码字节长度：'+a.id,a.token,a.value.bytes.length,'严格解码后的字节长度，不是源字符串字符数。','length');}
          if(a.value.kind==='array'&&a.value.values.length>=4&&a.value.values.length<=256){const values=a.value.values.map(Number),n=values.length;if((n&(n-1))===0&&values.every(v=>v>=0&&v<n)){const unique=new Set(values).size===n,inverse=Array(n);if(unique)values.forEach((v,k)=>inverse[v]=k);calc('代换表：'+a.id,a.token,{permutation:unique,...(unique?{inverse}:{})},'只判断整数映射；不把可逆性当整个密码算法安全。','permutation');}}
        }
      }
      if(t.text!=='('||!pairs.has(i))continue;const ni=nameAt(i);if(!ni||controls.has(ni.name))continue;const end=pairs.get(i);
      if(functions.some(x=>x.header===i)||ts[ni.start-1]?.text==='def'||ts[ni.start-1]?.text==='func')continue;
      if(ts[end+1]?.text===';'&&['int','ULONG','CK_RV','extern'].includes(ts[ni.start-1]?.text))continue;
      let name=ni.name;name=env.get('@alias:'+name)||name;const dot=name.indexOf('.');if(dot>0&&env.has('@module:'+name.slice(0,dot)))name=env.get('@module:'+name.slice(0,dot))+name.slice(dot);
      const args=split(ts.slice(i+1,end)),values=args.map(a=>expression(a,env)),ids=args.map(rawName),c={name,args,values,ids,token:ts[ni.start],f,end,index:i,uncertain};calls.push({name,line:t.line,function:f.name});
      if(env.has('@shadow:'+name)){(f.localCalls ||= []).push(c);note(t.line,'本地定义'+name+'遮蔽同名接口，未套库契约；其内部语句另行局部分析。');for(const id of ids)if(env.get(id)?.kind==='bytes')env.set(id,{kind:'buffer',length:len(env.get(id))});continue;}
      const basis=basisFor(name),spec=selectedContract(name,basis);
      asset(c,spec,basis);
      if(basis==='pkcs11'&&standardVersions.pkcs11==='3.1'&&PKCS32_NEW.has(name))report('API.VERSION','调用超出所选接口版本',c.token,name+'由PKCS#11 3.2定义，不能按3.1契约确认。','confirmed','pkcs11');
      // Retain call-site values before later writes kill provenance. Never retain source comments as rules.
      (f.auditCalls ||= []).push(c);
      if(name==='SKF_VerifyPIN'&&values[2]?.kind==='bytes')report('AUTH.PIN.CONSTANT','设备PIN写死在源码中',c.token,'鉴别凭据可从程序恢复；且必须以VerifyPIN成功作为后续私钥操作的前置条件。公开演示值不应进入生产。','conditional','lifecycle');
      if(name==='SM2_sign'&&args.length===5&&values[2]?.kind==='bytes')report('SM2.NONCE.CONSTANT','SM2签名随机数参数为固定字节',c.token,'按此五参数封装中第三参数为k的契约，跨消息固定k会危及私钥；应确认封装并采用标准随机数生成。不是对所有同名签名API的推断。','conditional','sm2');
      if(name==='SDF_ExternalEncrypt_ECC'&&len(values[5])!==null&&len(values[5])<100)report('SM2.CIPHERTEXT.BUFFER','SM2输出缓冲区不足以容纳基础ECCCipher结构',c.token,`已知输出仅${len(values[5])}字节；基础结构包含两个坐标、摘要、长度和变长密文，不能用64字节签名缓冲区代替。核对厂商头文件并按结构分配。`,'conditional','sdf');
      let start=ni.start-1;while(start>=0&&ts[start].line===t.line&&![';','{','}'].includes(ts[start].text))start--;const prefix=ts.slice(start+1,ni.start),consumed=prefix.some(x=>['=',':=','if','return','assert','while'].includes(x.text));
      if((spec||/^EVP_(Encrypt|Decrypt|Digest|Sign|Verify)(Init|Update|Final)/.test(name))&&!consumed)report('API.RETURN.IGNORED','密码接口返回状态未被使用',c.token,name+'的返回值未保存、返回或用于当前条件。失败后不能把输出/句柄当有效结果。','confirmed',basis);
      if(spec?.success!==undefined&&['==','!=','===','!=='].includes(ts[end+1]?.text)){
        const compared=int(expression([ts[end+2]],env));
        if(compared!==null&&compared!==BigInt(spec.success)&&!(basis==='pkcs11'&&[0x150n,0x204n].includes(compared)))report('API.STATUS.PARTIAL','密码接口只比较了单个非成功状态值',c.token,name+'的已知成功码为'+spec.success+'；当前直接与'+compared+'比较。若该接口还有其他失败码，这个条件本身不能完整区分成功与全部失败；结合后续分支确认。','review',basis,[],'优先与明确成功码比较，或完整处理所有允许继续执行的状态。');
      }
      if(spec?.ambiguity)note(t.line,spec.ambiguity);
      if(spec?.contractScope==='legacy-or-vendor-extension')note(t.line,name+'不在本次正式2023函数清单中；沿用基础参考角色，只能作为旧版或厂商扩展核对。');
      if(spec&&spec.argc!==null&&args.length!==spec.argc){report('API.ARGUMENTS','参数数量与所选接口契约不同',c.token,`${name}实为${args.length}个参数；${standardVersions[basis]||'基础'}参考契约为${spec.argc}个。可能是厂商扩展，需实际头文件核对。`,'review',basis);continue;}
      if(spec)contractLengths(c,spec,basis);
      if(['SDF_HashInit','SKF_DigestInit'].includes(name)){
        const idLength=small(values[4]);if(idLength!==null&&idLength>0&&values[2]?.kind==='null'&&(ids[1]==='SGD_SM3'||int(values[1])===1n))report('API.SM2.PREPROCESS.KEY','SM2摘要预处理缺少签名者公钥',c.token,'SM3且身份长度非零时需公钥参与ZA预处理；不能以空公钥得到SM2签名摘要。','confirmed',basis);
      }
      if(spec?.random){const [d,l]=spec.random,n=small(values[l]);const old=env.get(ids[d]);if(old?.bytes)for(const [k,v]of env)if(k!==ids[d]&&v?.bytes===old.bytes)env.set(k,{kind:'buffer',length:len(v)});env.set(ids[d],{kind:'buffer',length:n,entropy:'csprng-requested',originLine:t.line,originName:ids[d]});note(t.line,'随机源调用不等于成功生成；仅当输出流入密钥参数时列为密钥生成证据。');}
      if(['srand','random.seed'].includes(name)&&int(values[0])!==null)report('RNG.FIXED.SEED','固定种子的非密码伪随机发生器',c.token,'种子可由代码确定为'+values[0].value+'；只有用于密码操作时才需要密码随机源。','conditional','lifecycle');
      if(spec?.key!==undefined)trackKey(c,values[spec.key],ids[spec.key]);
      if(spec?.wrapped!==undefined)f.wrapped.set(ids[spec.wrapped],{line:t.line,handle:ids[spec.create?.[0]]});
      // Opaque resources are tracked as objects, not inferred from variable names.
      if(spec?.create&&!(spec.queryOutput&&values[spec.output]?.kind==='null')){const [index,type,closer]=spec.create,id=ids[index];const old=handle(f,id);if(old&&old.state!=='closed')report('HANDLE.OVERWRITE','新建句柄覆盖尚未释放的本地资源',c.token,id+'之前由第'+old.line+'行创建；失败路径/转交所有权需另核验。','review',basis,[old.line]);f.handles.set(id,{id,type,closer,parent:spec.parent===undefined?null:ids[spec.parent],line:t.line,state:uncertain?'maybe-created':'created'});env.set(id,U('不透明设备句柄'));if(spec.stage)event(spec.stage,c.token,id,name+'返回对象；成功与保护属性需核验');if(type==='digest'||spec.initCreated)f.protocols.set((spec.initCreated||'digest')+':'+id,{phase:'init',line:t.line,uncertain});}
      if(spec?.close!==undefined){const id=ids[spec.close],r=handle(f,id);if(r){if(r.state==='closed')report('HANDLE.DOUBLE.CLOSE','相同已知句柄再次释放',c.token,id+'前次释放在第'+r.closeLine+'行；按两次调用成功的路径核验。','conditional',basis,[r.line,r.closeLine]);for(const child of f.handles.values())if(child.parent===id&&child.state!=='closed')report('HANDLE.ORDER','父资源先于已知子资源关闭',c.token,id+'关闭时尚未观察到'+child.closer+'('+child.id+')。','review',basis,[child.line]);r.state=uncertain?'maybe-closed':'closed';r.closeLine=t.line;if(r.type==='key')event('销毁',c.token,id,'调用'+name+'；返回成功前不认定实际销毁完成。');}}
      else for(const id of ids){const r=handle(f,id);if(r?.state==='closed')report('HANDLE.AFTER.CLOSE','使用之前已关闭/销毁的句柄',c.token,id+'的关闭调用位于第'+r.closeLine+'行。成功路径下此处需要重新创建。','conditional',basis,[r.line,r.closeLine]);}
      if(name==='free'&&handle(f,ids[0]))report('HANDLE.WRONG.FREE','设备句柄被交给free',c.token,'该句柄由密码接口创建，应由'+handle(f,ids[0]).closer+'释放；free不等于密钥销毁。','confirmed',basis,[handle(f,ids[0]).line]);
      if(spec?.grant){const key=spec.grant.map(n=>ids[n]).join(':');f.rights.set(key,{line:t.line,revoked:false});event('权限',c.token,key,'观察到授权请求，必须验证返回值和角色。');}
      if(spec?.revoke){const key=spec.revoke.map(n=>ids[n]).join(':');for(const [k,r]of f.rights)if(k===key||k.startsWith(key+':'))r.revoked=true;event('权限',c.token,key,'授权释放请求，不由此推导证书撤销。');}
      if(spec?.private){const key=spec.private.map(n=>ids[n]).join(':'),right=f.rights.get(key);if(right?.revoked)report('API.AUTH.RELEASED','已释放的私钥权限后仍请求私钥操作',c.token,'同一会话/索引的权限已释放；若未重新授权则操作不具备此权限。','conditional',basis,[right.line]);else if(!right)note(t.line,'未在本函数观察到'+key+'的私钥授权；上层可能已授权，不能直接判未鉴别。');}
      if(['SKF_ECCSignData','SKF_RSASignData','SKF_SM9SignData'].includes(name)){
        const app=handle(f,ids[0])?.parent,authorizations=(f.auditCalls||[]).filter(x=>x.name==='SKF_VerifyPIN'&&x.ids[0]===app);
        if(app&&authorizations.length&&int(authorizations.at(-1).values[1])===0n)report('API.AUTH.ROLE','管理员PIN不能代替用户私钥操作授权',c.token,'同一应用最后可见VerifyPIN请求使用ADMIN_TYPE；签名所需用户权限不能仅由管理员PIN推导，需核对USER_TYPE成功路径及上层状态。','conditional','skf',[authorizations.at(-1).token.line]);
      }
      if(name==='SDF_AuthDecUpdate')f.pendingAuth.set(ids[3],{session:ids[0],line:t.line});
      if(name==='SDF_AuthDecFinal')for(const [output,record]of f.pendingAuth)if(record.session===ids[0])f.pendingAuth.delete(output);
      if(['send','sendto','fwrite','printf','print'].includes(name))for(const id of ids){const pending=f.pendingAuth.get(id);if(pending)report('AEAD.PLAINTEXT.BEFORE.AUTH','分段鉴别解密结束前已输出候选明文',c.token,'AuthDecUpdate输出不等于完整鉴别成功；应待AuthDecFinal成功后统一释放明文。','conditional','sdf',[pending.line]);}
      if(/^C_Async/.test(name))note(t.line,'PKCS#11异步调用的CKR_PENDING仅表示仍在进行；C_AsyncComplete返回原操作状态后才能使用输出。静态片段不证明异步已完成。');
      if(spec?.useKey!==undefined){const id=ids[spec.useKey],r=handle(f,id);event('使用',c.token,id,name+'的密钥句柄');f.keyNames.set(id,t.line);if(r&&r.parent&&spec.parent!==undefined&&r.parent!==ids[spec.parent])report('HANDLE.SESSION','句柄的创建与使用会话表达式不同',c.token,'创建会话'+r.parent+'，使用会话'+ids[spec.parent]+'；会话别名和厂商共享规则需核验。','review',basis,[r.line]);}
      if(spec?.state){const [operation,phase,k]=spec.state,key=operation+':'+ids[k],old=f.protocols.get(key),outputIndex=spec.output??(phase==='final'?1:3),query=Boolean(spec.queryOutput)&&['final','oneshot','update'].includes(phase)&&values[outputIndex]?.kind==='null'&&operation!=='verify';
        const shortBufferRetry=basis==='pkcs11'&&old?.returnName&&old?.queryOutput&&branchRegions.some(([a,b,condition,kind])=>i>a&&i<b&&kind==='if'&&condition?.length===3&&condition[1].text==='=='&&!(f.assignments||[]).some(x=>x.id===old.returnName&&x.index>old.callIndex&&x.index<a)&&((condition[0].text===old.returnName&&int(expression([condition[2]],env))===0x150n)||(condition[2].text===old.returnName&&int(expression([condition[0]],env))===0x150n)));
        if(phase==='init'){if(old&&old.phase!=='final')report('API.STATE.REINIT','未完成的操作被重新初始化',c.token,'同一上下文'+key+'仍处于'+old.phase+'；可能被重置或返回操作活动错误。','review',basis,[old.line]);}
        else if(!old||old.phase==='final'&&!shortBufferRetry)report('API.STATE.ORDER','未观察到对应的当前初始化状态',c.token,old?'上次操作已结束，后续需重新Init。':'本函数未见'+operation+'初始化；借入上下文或外部初始化需补证据。','review',basis,old?[old.line]:[]);
        const equals=prefix.findIndex(t=>['=',':='].includes(t.text)),returnName=equals>0&&prefix[equals-1].kind==='id'?prefix[equals-1].text:null;
        f.protocols.set(key,{phase:query?(old?.phase||'unknown'):phase==='oneshot'?'final':phase,line:t.line,uncertain:uncertain||old?.uncertain,returnName,callIndex:i,queryOutput:Boolean(spec.queryOutput)});
      }
      if(['SDF_Encrypt','SDF_Decrypt'].includes(name)){
        const alg=ids[2],numeric=int(values[2]);const numericMode=new Map([[0x401n,'ECB'],[0x402n,'CBC'],[0x404n,'CFB'],[0x408n,'OFB']]);
        const m=alg.match(/^SGD_SM4_(ECB|CBC|CFB|OFB|CTR|GCM|CCM)$/),mode=m?.[1]||numericMode.get(numeric)||null,sm4=!!mode;
        c.decrypt=name==='SDF_Decrypt';if(sm4){iv(c,values[3],mode,16,null,true);const n=small(values[5]);if(n!==null&&['CBC','ECB'].includes(mode)&&n%16)report('PADDING.ALIGNMENT','分组输入长度不满足底层接口对齐要求',c.token,c.decrypt?`SM4-${mode}密文为${n}字节，不满足完整分组长度；应拒绝截断或格式错误的密文，不能给密文补PKCS#7来凑长度。`:`SM4-${mode}输入${n}字节；需先正确填充，接口不会自动采用应用层PKCS#7。`,'conditional','sdf');
          if(mode==='ECB'&&!c.decrypt)report('MODE.ECB','核验ECB是否直接加密业务数据',c.token,'直接多块业务数据存在重复块泄露；若用来产生计数器密钥流则应改分析计数器分配，不能仅看ECB标签。','review','modes');
        }else note(t.line,'算法标识'+alg+'没有固定映射，不假设为SM4或16字节分组。');
        const r=f.uses.get(ids[1])||{};r.encryption=t.line;f.uses.set(ids[1],r);
        if(c.decrypt)f.decryptions.push({buffer:ids[6],inputLength:ids[5],outputLength:ids[7],line:t.line});
        const out=env.get(ids[6]);env.set(ids[6],{kind:'buffer',length:len(out),originLine:t.line,cryptotype:c.decrypt?'plaintext':'ciphertext'});
      }
      if(name==='SDF_HMACInit'){const key=ids[1],used=f.uses.get(key);if(used?.encryption)report('KEY.USAGE.SEPARATION','同一密钥句柄用于加密和消息认证',c.token,'若两次确为同一密钥，需按方案进行用途隔离/独立派生；AEAD内部按标准使用同一主密钥不是此问题。','conditional','lifecycle',[used.encryption]);event('使用',c.token,key,'GM/T0018—2023 HMAC密钥句柄；认证成功和实际设备支持需另核验');}
      if(['SDF_HMACFinal','SDF_HashFinal'].includes(name)){const old=env.get(ids[1]);env.set(ids[1],{kind:'buffer',length:len(old),cryptotype:name.includes('HMAC')?'mac':'digest',originLine:t.line});}
      if(/^EVP_(Encrypt|Decrypt)Init_ex2?$/.test(name)){
        const modern=name.endsWith('ex2'),keyIndex=modern?2:3,ivIndex=modern?3:4;let cfg=values[1];
        if(cfg?.kind==='null')cfg=f.ciphers.get(ids[0]);
        if(cfg?.kind==='cipher-config'){
          const key=values[keyIndex]?.kind==='null'?cfg.key:values[keyIndex],nonce=values[ivIndex]?.kind==='null'?cfg.iv:values[ivIndex],n=len(key);
          if(n!==null&&n<cfg.keySize)report('KEY.READ.BOUNDS','密码接口读取密钥超出已知缓冲区',c.token,`配置读取${cfg.keySize}字节，已知缓冲区仅${n}字节。`,'confirmed','openssl');
          if(n!==null&&n>cfg.keySize)calc('密钥实际读取范围',c.token,{bufferBytes:n,consumedBytes:cfg.keySize},'EVP按算法长度读取指针；缓冲区更长不等于密钥强度提高。','length');
          c.decrypt=name.includes('Decrypt');trackKey(c,key,ids[keyIndex],cfg.algorithm);iv(c,nonce,cfg.mode,16,null,true);
          f.ciphers.set(ids[0],{...cfg,key,iv:nonce,line:t.line,noPadding:false,total:0,updated:false,final:false,uncertain});
        }else note(t.line,'此EVP算法配置未确定，不推测其密钥/IV/填充属性。');
      }
      if(name==='EVP_CIPHER_CTX_set_padding'){const cfg=f.ciphers.get(ids[0]);if(cfg&&int(values[1])!==null){cfg.noPadding=values[1].value===0n;cfg.uncertain ||= uncertain;}}
      if(/^EVP_(Encrypt|Decrypt)Update$/.test(name)){
        const cfg=f.ciphers.get(ids[0]);if(cfg){if(cfg.final)report('API.UPDATE.AFTER.FINAL','最终化后继续Update',c.token,'同一EVP上下文需要先正确重新初始化。','conditional','openssl',[cfg.line]);cfg.updated=t.line;const n=small(values[4]);if(values[1]?.kind!=='null'){cfg.total=n===null||cfg.total===null?null:cfg.total+n;cfg.uncertain ||= uncertain;const out=env.get(ids[1]);env.set(ids[1],{kind:'buffer',length:len(out),cryptotype:name.includes('Decrypt')?'plaintext':'ciphertext',originLine:t.line});}}else note(t.line,'未在本函数看到该EVP上下文初始化，可能由调用方传入。');
      }
      if(/^EVP_(Encrypt|Decrypt)Final_ex$/.test(name)){
        const cfg=f.ciphers.get(ids[0]);if(cfg){cfg.final=true;cfg.uncertain ||= uncertain;
          if(!cfg.uncertain&&cfg.total!==null&&['CBC','ECB'].includes(cfg.mode)){
            if(cfg.noPadding&&cfg.total%16)report('PADDING.ALIGNMENT','禁用填充后的累计输入不是整块',c.token,`${cfg.total}字节不能被16整除，Final会拒绝剩余部分。`,'conditional','openssl',[cfg.line,cfg.updated]);
            if(!cfg.noPadding&&name.includes('Encrypt'))calc('PKCS#7填充后长度',c.token,{input:cfg.total,padding:16-cfg.total%16,output:16*(Math.floor(cfg.total/16)+1)},'由同一上下文的已知Update长度累计；不是实际成功加密证明。','padding');
          }
          if(cfg.mode==='GCM'&&name.includes('Decrypt')&&!cfg.tagSet)note(t.line,'当前GCM解密未观察到SET_TAG。检查封装接口和期望标签，并确保Final成功后才采用明文。');
        }
      }
      if(name==='EVP_CIPHER_CTX_ctrl'){const cfg=f.ciphers.get(ids[0]);if(cfg&&/SET_TAG/.test(ids[1]))cfg.tagSet=true;if(cfg&&/SET_IVLEN/.test(ids[1])){const n=small(values[2]);if(n!==null)cfg.nonceSize=n;}if(cfg&&/GET_TAG/.test(ids[1])&&!cfg.final)report('AEAD.TAG.ORDER','在本函数观察到最终化之前读取认证标签',c.token,'GCM通常须成功Final后获取Tag；CCM等接口流程另核对。','review','openssl',[cfg.line]);}
      if(name==='EVP_CIPHER_CTX_free'){const cfg=f.ciphers.get(ids[0]);if(cfg?.updated&&!cfg.final)report('API.FINAL.MISSING','释放上下文前未观察到最终化',c.token,'已观察到Update，随后直接释放。分组尾部或AEAD流程可能未完成；外部封装未知时需补上下文。','review','openssl',[cfg.line,cfg.updated]);}
      if(name==='Cipher'&&values[0]?.kind==='algorithm'&&values[1]?.kind==='mode')cipher(c,{...values[0],...values[1]},values[0].key,rawName(args[0]),values[1].iv);
      if(['aes.NewCipher','chacha20poly1305.New','chacha20poly1305.NewX'].includes(name))trackKey(c,values[0],ids[0],name.startsWith('aes')?'AES':'ChaCha20',name.startsWith('aes')?[16,24,32]:[32]);
      if(name.endsWith('.Seal')||name.endsWith('.Open')){const cfg=env.get(name.slice(0,name.lastIndexOf('.')));if(cfg?.kind==='cipher-config'){c.decrypt=name.endsWith('.Open');iv(c,values[1],cfg.mode,16,cfg.nonceSize??null);}}
      if(['crypto.createCipheriv','createCipheriv','crypto.createDecipheriv','createDecipheriv'].includes(name)){
        const match=values[0]?.text?.match(/^(aes-(128|192|256)|sm4)-(cbc|ecb|ctr|cfb|ofb|gcm|ccm)$/i);if(match){c.decrypt=/Decipher/.test(name);cipher(c,{algorithm:match[1].toLowerCase()==='sm4'?'SM4':'AES',keySize:match[2]?Number(match[2])/8:16,mode:match[3].toUpperCase()},values[1],ids[1],values[2]);}
      }
      if(name==='Cipher.getInstance'&&values[0]?.text){const s=values[0].text;if(/^(AES|DES|DESede)$/.test(s))report('MODE.IMPLICIT','未显式指定工作模式和填充',c.token,'配置'+s+'依赖Provider默认值；不把所有Provider推测成同一个默认模式。','review','modes');if(/\/ECB\//.test(s))report('MODE.ECB','变换选择ECB模式',c.token,'用于直接多块业务数据时会暴露重复块；NoPadding并非所有场景都错误。','conditional','modes');}
      if((name==='RSA_public_encrypt'&&ids[4]==='RSA_NO_PADDING')||(name==='EVP_PKEY_CTX_set_rsa_padding'&&ids[1]==='RSA_NO_PADDING'))report('RSA.RAW.PADDING','RSA加密/配置明确不使用编码填充',c.token,'裸RSA不提供常规消息加密所需的随机化和编码保护；数学实验/底层原语应单独识别，签名填充和加密填充不能混用。','conditional','openssl');
      if(['EVP_SignInit_ex','EVP_DigestSignInit'].includes(name)&&ids.some(x=>x==='EVP_sha1()'||x==='EVP_md5()'))report('SIGN.LEGACY.DIGEST','签名用途选择已弱化摘要',c.token,'对签名碰撞风险核验摘要选择；不把同一摘要用于HMAC或历史验证自动判为同一种风险。','conditional','assessment');
      if(name==='ECDSA_do_sign_ex'&&[values[2],values[3]].every(x=>x?.kind==='bytes'||int(x)!==null))report('SIGN.FIXED.NONCE','ECDSA预计算随机数参数可由常量确定',c.token,'kinv/rp必须按签名语义正确生成且不能跨不同消息不当复用；不能把规范的确定性签名一概当固定随机数。','conditional','modes');
      if(name==='SSL_CTX_set_verify'&&ids.includes('SSL_VERIFY_NONE'))report('CERT.VERIFY.DISABLED','TLS配置关闭对端证书验证',c.token,'客户端不能据此建立对端信任；服务端是否要求客户端证书应结合认证方案。','conditional','assessment');
      if(name==='SSL_CTX_set_max_proto_version'&&/TLS1_[01]_VERSION/.test(ids[1]))report('TLS.LEGACY.ONLY','最高TLS版本被限制为旧版本',c.token,'需按实际协议要求核对；使用国产算法名称不等于协议配置正确。','conditional','assessment');
      if(spec?.digest!==undefined){const n=small(values[spec.digest]);if(n!==null&&n!==32)report('SIGN.DIGEST.LENGTH','SM2基础摘要接口输入不是32字节',c.token,`${name}输入${n}字节；须按真实摘要契约构造ZA/消息摘要，不能只把长度改为32。`,'conditional',basis);
        const buf=ids[spec.digest-1],copies=f.copies.filter(x=>x.dest===buf&&x.length!==null&&x.offset!==null);
        if(n!==null&&copies.length){const extent=Math.max(...copies.map(x=>x.length+x.offset));if(extent>n){report('SIGN.COVERAGE','已组装的尾部数据未传入此调用',c.token,`可见写入最大范围[0,${extent})，调用传入[0,${n})；尾部${extent-n}字节不在输入范围。`,'conditional',basis,copies.map(x=>x.line));calc('调用覆盖范围',c.token,{observedWriteExtent:extent,submittedBytes:n,omittedTailBytes:extent-n},'最大写入范围不证明中间没有空洞；实际签名摘要语义另外核验。','coverage');}}
      }
      if(name==='memcpy'&&args.length===3){const at=args[0].findIndex(t=>t.text==='+'),dest=rawName(at<0?args[0]:args[0].slice(0,at)),offset=at<0?0:small(expression(args[0].slice(at+1),env)),size=small(values[2]),cap=len(env.get(dest));const old=env.get(dest);if(old?.bytes)for(const [k,v]of env)if(k!==dest&&v?.bytes===old.bytes)env.set(k,{kind:'buffer',length:len(v)});f.copies.push({dest,offset,length:size,line:t.line,index:c.index});
        if(cap!==null&&size!==null&&offset!==null&&offset+size>cap)report('MEMORY.WRITE.BOUNDS','复制超出已知目标缓冲区',c.token,`目标${cap}字节，写入[${offset},${offset+size})。`,'confirmed');
        const src=env.get(ids[1]);if(src?.cryptotype==='mac'&&size!==null&&size<8)report('MAC.SHORT.TAG','消息认证码截断为较短标签',c.token,`保留${size}字节（${size*8}位）；理想独立猜测单次成功概率约2^(-${size*8})，还须评估重试次数。`,'conditional','modes',[src.originLine]);
        if(src?.cryptotype==='ciphertext')note(t.line,'密文数据被复制到'+dest+'；若将其当作MAC，必须另有真实认证计算，变量名不能证明完整性。');
        if(f.keyNames.has(ids[1]))f.keyNames.set(dest,t.line);
        if(f.wrapped.has(ids[1]))note(t.line,'已解封产生句柄的封装字节再次被复制；后续应区分封装密文和真实密钥，不能互相替代。');
        // Writes kill previous constant bytes unless the whole write can be evaluated.
        if(cap!==null){if(!uncertain&&size!==null&&offset!==null&&src?.kind==='bytes'&&src.bytes.length>=size&&offset+size<=cap&&env.get(dest)?.kind==='bytes'){const bytes=env.get(dest).bytes.slice();bytes.set(src.bytes.slice(0,size),offset);env.set(dest,{kind:'bytes',bytes,originLine:t.line});}else env.set(dest,{kind:'buffer',length:cap,originLine:t.line});}
      }
      if(name==='memset'&&args.length===3){const old=env.get(ids[0]);if(old?.bytes)for(const [k,v]of env)if(k!==ids[0]&&v?.bytes===old.bytes)env.set(k,{kind:'buffer',length:len(v)});const cap=len(values[0]),size=small(values[2]),n=int(values[1]);if(cap!==null&&size!==null&&size<=cap&&n!==null&&!uncertain&&values[0]?.kind==='bytes'){const bytes=values[0].bytes.slice();bytes.fill(Number(BigInt.asUintN(8,n)),0,size);env.set(ids[0],{kind:'bytes',bytes,originLine:t.line});}else if(cap!==null)env.set(ids[0],{kind:'buffer',length:cap});if(f.keyNames.has(ids[0])&&n===0n)note(t.line,'对密钥材料调用memset清零不证明优化后可靠擦除、设备销毁或备份副本已删除。');}
      if(['PKCS5_PBKDF2_HMAC','GMT0091_PBKDF2_HMAC'].includes(name)&&args.length>=8){const n=int(values[4]);if(n!==null&&n<1n)report('KDF.ITERATIONS.INVALID','口令派生迭代次数无效',c.token,'迭代次数='+n,'confirmed','password');else if(n!==null&&n<10000n)report('KDF.COST.REVIEW','口令派生计算成本需要复核',c.token,`观察到${n}次；10000是筛查提示值，实际成本需要按用途确定。`,'review','password');if(values[2]?.kind==='bytes')report('KDF.SALT.CONSTANT','派生盐由固定常量确定',c.token,'不同记录使用相同盐时，相同口令会产生相关派生结果；公开向量除外。','conditional','password');env.set(ids[7],{kind:'buffer',length:small(values[6]),originLine:t.line});f.keyNames.set(ids[7],t.line);event('生成',c.token,ids[7],'观察到口令派生，算法、盐、成本与返回结果分别核验。');}
      // Provenance-based material outputs, including names unrelated to "key".
      if(['fwrite','write','send','sendto','printf','fprintf','console.log','print','log.Printf'].includes(name)){
        for(let k=0;k<ids.length;k++){const v=values[k],known=f.keyNames.has(ids[k])||v?.kind==='bytes'&&f.keyValues.has(hex(v.bytes));if(known){const stage=['send','sendto'].includes(name)?'分发':['fwrite','write'].includes(name)?'存储':'审计';event(stage,c.token,ids[k],'已知密钥材料进入'+name+'；需检查后续通道/介质保护');report('KEY.OUTPUT','密钥材料进入输出或传输接口',c.token,'由密码参数关联到'+ids[k]+'，此处传给'+name+'；核验是否实际发送明文、是否受保护通道及是否允许导出。','conditional','lifecycle',[f.keyNames.get(ids[k])]);}}
      }
      if(name.startsWith('SDF_Export')&&name.includes('PublicKey'))event('导出',c.token,ids.at(-1),'接口导出公钥，不将其误报为私钥泄露。');
      if(/^PEM_write(?:_bio)?_PrivateKey$/.test(name)&&args.length>=3){event('导出',c.token,ids[1],'私钥序列化输出');if(values[2]?.kind==='null')report('KEY.PRIVATE.UNENCRYPTED','私钥序列化未启用该接口加密',c.token,'cipher参数为NULL；外层存储/传输保护未知，需核验密钥导出策略。','conditional','lifecycle');}
      if(name==='C_GetAttributeValue'&&args.length===4)note(t.line,'读取PKCS#11属性不等于导出明文密钥；需解析具体CKA_*属性与返回状态。');
      if(name==='C_WrapKey')event('导出',c.token,ids[3],'封装密钥请求；保护机制、CKA_WRAP/EXTRACTABLE和成功输出待核验。');
      // Symbolic polynomial interpretation is limited to pure modular BN arithmetic.
      if(name==='BN_copy'&&args.length===2){if(uncertain){f.poly.set(ids[0],null);env.set(ids[0],U('条件大数复制'));}else{f.poly.set(ids[0],poly(f,ids[1]));env.set(ids[0],env.get(ids[1])||U('符号大数'));}}
      if(name==='BN_set_word'&&args.length===2&&int(values[1])!==null&&!uncertain){env.set(ids[0],I(values[1].value));f.poly.set(ids[0],{terms:new Map([['',values[1].value]]),modulus:null,lines:[t.line]});}
      if(name==='BN_hex2bn'&&args.length===2&&values[1]?.text&&/^[\da-f]{1,1024}$/i.test(values[1].text)&&!uncertain){const n=BigInt('0x'+values[1].text);env.set(ids[0],I(n));f.poly.set(ids[0],{terms:new Map([['',n]]),modulus:null,lines:[t.line]});}
      if(/^BN_mod_(add|sub|mul)$/.test(name)&&args.length===5){const op=name.slice(7),x=int(env.get(ids[1])),y=int(env.get(ids[2])),m=int(env.get(ids[3]));if(uncertain){f.poly.set(ids[0],null);env.set(ids[0],U('条件大数运算'));}else{const p=combine(poly(f,ids[1]),poly(f,ids[2]),op,ids[3],t.line);f.poly.set(ids[0],p);if(x!==null&&y!==null&&m!==null&&m>0n){const n=mod(op==='mul'?x*y:op==='add'?x+y:x-y,m);env.set(ids[0],I(n));calc('大数模运算：'+ids[0],c.token,n.toString(),'从参数计算并保留模数，不推测未知的标准曲线。','modular');}else env.set(ids[0],U('符号运算'));}}
      if(/^hashlib\.sha(256|384|512)$/.test(name)&&values[0]?.kind==='bytes'&&values[0].byteLiteral!==false)calc('可计算摘要',c.token,{algorithm:'SHA-'+name.slice(-3),inputHex:hex(values[0].bytes)},'从已解析的字节材料调用白名单摘要原语，不执行提交的程序。','digest-task');
      const known=spec||/^EVP_|^BN_|^SSL_CTX_|^Cipher|^algorithms\.|^modes\.|^aes\.|^cipher\.|^chacha20poly1305\.|^hashlib\.|^SDF_Export.*PublicKey/.test(name)||['memcpy','memset','memcmp','free','malloc','len','sizeof','strlen','bytes.fromhex','hex.DecodeString','Buffer.from','crypto.createCipheriv','createCipheriv','crypto.createDecipheriv','createDecipheriv','crypto.randomBytes','os.urandom','secrets.token_bytes','PKCS5_PBKDF2_HMAC','GMT0091_PBKDF2_HMAC','SDF_HMACInit','SDF_HMACUpdate','SDF_HMACFinal','print','printf','fwrite','send','sendto'].includes(name)||name.endsWith('.Seal')||name.endsWith('.Open');
      if(!known){f.opaque=true;for(const id of ids){const v=env.get(id);if(v?.kind==='bytes'){for(const [k,x]of env)if(x?.bytes===v.bytes)env.set(k,{kind:'buffer',length:v.bytes.length,originLine:t.line});note(t.line,name+'可能改写'+id+'，后续不沿用旧常量。');}}if(/^SDF_|^SKF_|^C_/.test(name))note(t.line,name+'未建模完整契约，不能由其名称认定调用正确或完整。');}
    }
    for(const f of [top,...functions]){
      const token=ts[Math.max(0,f.start)]||ts[0];
      if(f!==top){
        const local=ts.slice(f.start,f.end).filter((_,j)=>owner(f.start+j)===f),code=join(local),cs=f.auditCalls||[];
        const named=n=>cs.filter(c=>c.name===n),has=n=>cs.some(c=>c.name===n);
        const emit=(id,title,c,detail,basis='assessment',confidence='conditional')=>report(id,title,c?.token||ts[f.header-1]||token,detail,confidence,basis);
        // These are explicitly bounded function checks, not absence proofs about callers or libraries.
        for(const c of named('RAND_bytes')){
          const output=c.ids[0],n=small(c.values[1]);
          const storage=cs.find(x=>x.index>c.index&&/^(store_to_db|fwrite|write)$/.test(x.name)&&x.ids.includes(output));
          if(storage){emit('KEY.RANDOM.STORAGE','随机材料直接进入存储接口',storage,'随机输出'+output+'直接传给存储调用；若用作密钥，应确认加密保护、授权和生命周期，不能因采用RAND_bytes就认为存储安全。','lifecycle');if(n!==null&&n<16)emit('KEY.SHORT.MATERIAL','持久化随机材料不足128位',storage,`仅${n}字节（${n*8}位）；若作为独立密码密钥，熵上限不足128位。标识符/盐不适用此结论。`,'lifecycle');}
        }
        if(has('SM2_mul_generator')&&(has('RAND_bytes')||has('SDF_GenerateRandom')))emit('SM2.SCALAR.RANGE','随机字节作为SM2私钥前需检查取值范围',named('SM2_mul_generator')[0],'本函数出现随机字节生成及SM2基点乘法；应拒绝零及超出标准范围的标量，不能用逐字节&0xff代替范围检查。若辅助函数已校验则不构成缺陷。','sm2','review');
        if(/(\w+)\s*=\s*\1\*/.test(code)&&/return/.test(code)&&!has('RAND_bytes'))emit('RNG.LINEAR.RECURRENCE','发现线性递推状态输出',null,'可见同一状态经乘加递推后返回，不是已证明的密码随机源。若用于密钥、挑战或签名随机数，会有可预测风险；普通模拟用途不适用。','lifecycle');
        for(const c of named('memcpy')){
          const dest=c.ids[0].split('+')[0],capacity=len(c.f.env.get(dest));
          if(capacity!==null&&small(c.values[2])===null&&c.args[2]?.length===1&&named('strlen').some(x=>join(prefixForCall(ts,x.index-1)).endsWith(c.ids[2]+'=')))emit('MEMORY.LENGTH.REVIEW','外部字符串长度直接复制到固定缓冲区',c,`目标缓冲区${capacity}字节，复制长度来自strlen；需验证长度和目标偏移总和不超过容量。此项未证明所有调用路径都无检查。`,'language','review');
          const wrapped=cs.find(x=>x.name==='SDF_ImportKeyWithKEK'&&x.ids[3]===c.ids[1]&&x.index<c.index);
          if(wrapped&&/0x36/.test(code)&&/0x5c/i.test(code)&&has('SDF_HashUpdate'))emit('MAC.WRAPPED.KEY','手写HMAC使用了封装密文字节而非解封密钥',c,'ImportKeyWithKEK输出密钥句柄，但此处把其输入封装字节复制进ipad/opad处理。封装密文不是原密钥；应使用解封句柄调用支持的MAC接口。','hmac');
          if(small(c.values[2])!==null&&small(c.values[2])<8&&c.values[1]?.cryptotype==='digest'&&/0x36/.test(code)&&/0x5c/i.test(code))emit('MAC.SHORT.TAG','手写HMAC结果截断过短',c,`仅保留${small(c.values[2])}字节；独立猜测单次成功概率约2^(-${8*small(c.values[2])})，重试会累积风险。`,'hmac');
          const base=c.args[1]?.find(t=>t.kind==='id')?.text;
          if(base&&cs.some(x=>/^EVP_EncryptUpdate$/.test(x.name)&&x.ids[1]===base)&&c.args[1].some(t=>t.text==='-'))emit('INTEGRITY.CIPHERTEXT.SLICE','输出末块作为认证值时需核对MAC构造',c,'此处复制加密输出的尾部。直接截取业务加密结果不能证明具备标准MAC的安全性质；专用CBC-MAC本来可以取最后一块，应核对适用规范、消息长度域、填充、初始化与密钥隔离，不能仅因取末块就判错。若只是拆分传输，本项不适用。','modes');
        }
        if(f.decryptions.length&&/\[[\w]+-1\]/.test(code)&&!has('EVP_DecryptFinal_ex'))emit('PADDING.CHECK.REVIEW','手动去填充需要验证完整填充串及长度',null,'可见读取末字节后裁剪明文。检查空输入、实际解密长度、每个填充字节及统一错误响应；只有攻击者可区分响应时才进一步构成填充预言机。','modes','review');
        if(/\.Issuer\.CommonName/.test(code)&&/\.Subject\.CommonName/.test(code)&&/returntrue/.test(code)&&!cs.some(c=>/\.(Verify|CheckSignatureFrom)$/.test(c.name)))emit('CERT.NAME.NOT.TRUST','名称和有效期比较不能建立证书信任',null,'该函数比较证书名称后可返回true，未见可信链/签名验证调用；还应检查NotBefore及用途。若调用方已完成可信链验证，应明确该前置条件。','x509');
        for(const c of cs.filter(c=>/^(verifyCert|verifyCertificate)$/.test(c.name))){
          const after=ts.slice(c.end+1,f.end),elseAt=after.findIndex(t=>t.text==='else');
          if(elseAt>=0){const tail=join(after.slice(elseAt));if(/^else\w+(?:\.\w+)?=\d+;/.test(tail)&&/memcpy\(/.test(tail)&&/return/.test(tail))emit('AUTH.FAIL.OPEN','认证失败分支只设置状态，后续仍继续处理',c,'失败分支仅赋值错误码，未提前返回；后续复制和返回仍可执行。敏感数据操作必须受认证成功控制，不能只依赖返回状态字段。');}
        }
        if(has('BN_copy')&&has('BN_mod_mul')&&has('BN_mod_add')){
          const copy=named('BN_copy').find(c=>cs.some(x=>x.name==='BN_mod_mul'&&x.ids.slice(1,3).includes(c.ids[0]))&&cs.some(x=>x.name==='BN_mod_add'&&x.ids.slice(1,3).includes(c.ids[1])));
          if(copy)emit('MPC.RANDOM.CORRELATION','分布式计算的两个标量被直接设为相同',copy,'同一标量的副本同时参与乘积和加法，可能导致随机掩码相消。下方模运算推导给出可消去项；只有中间量可见且因子可逆时才能推断秘密可恢复。','sm2');
        }
        const sm3Updates=named('SDF_HashUpdate');
        if(has('strlen')&&has('SDF_HashFinal')&&sm3Updates.some(u=>named('memcpy').some(c=>c.ids[0].split('+')[0]===u.ids[1]&&c.values[1]?.kind==='bytes')))emit('PASSWORD.FAST.HASH','字符串与固定材料直接作快速摘要',sm3Updates[0],'若此流程保存口令验证值，单次SM3加固定盐不能有效抵抗离线字典猜测；应使用带独立盐和适当成本的口令派生。普通数据摘要不适用。','password');
        for(const c of cs.filter(c=>c.name==='sm3.sm3_hash'))if((c.args[0]?.some(t=>t.text==='+')||cs.some(x=>x.name==='bytearray'&&x.args[0]?.some(t=>t.text==='+')&&join(prefixForCall(ts,x.index-1))===c.ids[0]+'='))&&!has('hmac.new'))emit('MAC.PREFIX.HASH','拼接后单次摘要不是HMAC',c,'当前构造为SM3(拼接数据)，不是HMAC的内外两层结构。若用于带密钥消息认证或动态口令，应使用规范MAC；普通无密钥摘要不适用。','hmac');
        if(has('modes.CTR')){
          const helper=(f.localCalls||[]).map(c=>functions.find(x=>x.name===c.name&&x!==f)).find(x=>x&&x.auditCalls?.some(c=>c.name==='struct.pack'&&c.values[0]?.text==='>I'));
          if(helper)emit('CTR.COUNTER.ALLOCATION','记录索引作为CTR起始计数器需避免区间重叠',named('modes.CTR')[0],'当前函数调用了把索引编码成32位整数的辅助函数。若其结果作为起始计数器、记录索引连续且一条记录超过一个分组，计数区间会重叠。应分配互不相交区间或独立nonce，并检查回绕；唯一记录编号本身不足以保证唯一密钥流。','modes');
        }
        const custom=has('addRoundKey')&&has('sBoxTransform')&&has('reverseBits');
        if(custom)emit('ALGORITHM.CUSTOM.REVIEW','检测到自行组合的轮函数加密结构',null,'出现位反转、代换、移位与轮密钥叠加的自定义流程，不能据此认定为标准SM4/AES。若用于重要数据保护，应核对算法来源与安全论证；教学实验按其用途核对。','risk');
        if(has('strtoul')&&has('_kg')&&has('_add_point')){
          for(const c of named('strtoul'))emit('INTEGER.CRYPTO.WIDTH','原生整数承接椭圆曲线标量会受位宽限制',c,'strtoul只有平台unsigned long宽度（常见32/64位），不能承接完整256位SM2标量；应采用完整大数并检查输入范围。','sm2');
          if(has('_double_point'))emit('SM2.VERIFY.EXTRA.DOUBLE','SM2验签参考流程出现额外倍点',named('_double_point')[0],'标准验签组合为[s]G+[t]P（t=(r+s) mod n）；若先把[s]G倍点再相加，得到的点不同。需核对这些自定义点运算的契约。','sm2');
          emit('SM2.VERIFY.RANGE','手写椭圆曲线验签需核对标量与摘要',null,'此处不是已知标准验签接口：核对r/s范围、t模n后非零、完整256位阶、公钥曲线合法性和SM3(ZA||M)；不能以能算出布尔值代替标准验签。','sm2','review');
        }
        for(const c of cs.filter(c=>c.name==='SetBytes'||c.name.endsWith('.SetBytes')))if(join(c.args[0]||[]).includes('[]byte(')&&c.args[0]?.some(t=>t.text===':'))emit('INTEGER.HEX.AS.ASCII','切片转字节后按整数读取，可能把Hex文本当ASCII',c,'SetBytes读取字节数值，不做十六进制文本解码；若切片是Hex签名，应先DecodeString或SetString(...,16)。二进制输入则不适用。','language');
        if(f.language==='go')for(const c of cs.filter(c=>/^(hex.DecodeString|aes.NewCipher|chacha20poly1305.New|cipher.NewGCM)$/.test(c.name)))if(join(prefixForCall(ts,c.index-1)).includes(',_'))emit('API.ERROR.DISCARDED','解码或密码构造器错误被丢弃',c,'用空白标识符丢弃error；非法编码/密钥长度可能留下无效对象并在后续调用崩溃。应先检查error再使用结果。','language','confirmed');
      }
      for(const r of f.handles.values())if(r.state!=='closed')report('HANDLE.CLEANUP.REVIEW','本地创建资源的释放路径待核验',token,`${r.id}在第${r.line}行创建，未见确定的${r.closer}；返回/转交所有权、goto清理和异常路径须结合上下文。`,'review',r.closer.startsWith('SKF')?'skf':r.closer.startsWith('C_')?'pkcs11':'sdf',[r.line]);
      for(const [key,state]of f.protocols)if(state.phase!=='final')note(state.line,key+'未在当前函数观察到完成；可能在外层继续，不直接判缺失。');
      for(const [key,r]of f.rights)if(!r.revoked)note(r.line,'权限'+key+'未在本函数观察到释放；按会话生命周期和上层清理策略核验。');
      for(const d of f.decryptions){const compact=join(ts.slice(Math.max(0,f.start),f.end));if(compact.includes(d.buffer+'['+d.inputLength+'-1]')&&d.inputLength!==d.outputLength)report('DECRYPT.OUTPUT.LENGTH','解密后用输入长度索引输出',token,'应基于成功返回的'+d.outputLength+'处理有效明文，不应未经证明使用'+d.inputLength+'；还要检查零长度和完整填充。','review','sdf',[d.line]);}
      const all=[...f.poly].filter(([,p])=>p?.modulus&&p.terms.size).slice(-24);let count=0;
      for(let a=0;a<all.length;a++)for(let b=a+1;b<all.length;b++){const [an,ap]=all[a],[bn,bp]=all[b];if(ap.modulus!==bp.modulus||ap.terms.size===1&&bp.terms.size===1)continue;const d=combine(bp,ap,'sub',ap.modulus,token.line);if(d?.terms.size===1&&count<6){const [[term,k]]=[...d.terms],factors=term.split('*');if(factors.length===2&&(k===1n||k===-1n)){calc('大数表达式公共项消去',token,{relation:`${bn} - ${an} ≡ ${k<0n?'-':''}${factors.join(' × ')} (mod ${ap.modulus})`,relatedLines:d.lines},'若差值和一个因子对对方可见，且该因子与模数互素，就能由模逆恢复另一因子。可见性不是本计算自动证明的。','algebra');count++;}}}
    }
    auditApplicationFlows();
    function auditApplicationFlows(){
      // A deliberately small evidence graph: declarations, copy ranges, call-site values,
      // returned structures and direct local helper edges. Submitted source is never executed.
      const parameterCache=new Map();
      const parameters=f=>{
        if(parameterCache.has(f))return parameterCache.get(f);
        const list=[];let goType='';for(const p of [...f.params].reverse()){
          if(f.language==='go'){if(p.length>1)goType=join(p.slice(1));list.unshift({name:p[0]?.text,type:goType,token:p[0]});}
          else if(f.language==='brace'){const stop=p.findIndex(t=>t.text==='['),part=stop<0?p:p.slice(0,stop),n=part.filter(t=>t.kind==='id').at(-1);if(n)list.unshift({name:n.text,type:join(part.slice(0,part.indexOf(n)))+(stop<0?'':'*'),token:n});}
        }parameterCache.set(f,list);return list;
      };
      const structs=new Map();
      for(let i=0;i<ts.length;i++)if(ts[i].text==='typedef'&&ts[i+1]?.text==='struct'&&ts[i+2]?.text==='{'&&pairs.has(i+2)){
        const end=pairs.get(i+2),name=ts[end+1]?.text,fields=[];
        for(const part of split(ts.slice(i+3,end),';')){
          const a=part.findIndex(t=>t.text==='['),id=a>=0?part[a-1]:part.filter(t=>t.kind==='id').at(-1);
          if(id)fields.push({name:id.text,token:id,type:join(part.slice(0,part.indexOf(id))),length:a>=0?small(expression(part.slice(a+1,-1),global)):null});
        }if(name)structs.set(name,fields);
      }
      for(const f of functions){
        const local=ts.slice(f.start+1,f.end).filter((_,j)=>owner(f.start+1+j)===f),code=join(local),cs=f.auditCalls||[],as=f.assignments||[];
        const allCalls=[...cs,...(f.localCalls||[])],named=n=>cs.filter(c=>c.name===n),has=n=>named(n).length>0;
        const head=ts[f.header-1]||ts[f.start],atLine=n=>ts.find(t=>t.line===n)||head;
        const say=(id,title,c,detail,basis='cwe',confidence='conditional',fix='',related=[])=>{
          const t=c?.token||c||head;report(id,title,t,detail,confidence,basis,related);
          const found=findings.findLast(x=>x.id===id&&x.start===t.start);
          if(found&&fix)found.fix=fix;
        };
        const assign=id=>as.filter(a=>a.id===id),priorCode=c=>join(ts.slice(f.start+1,c.index));
        const guarded=(id,c)=>{
          // Only recognize a visible early-exit guard mentioning the bounded operand.
          // This suppresses review noise, but is not counted as a verified safe path.
          for(let j=f.start+1;j<c.index;j++)if(ts[j].text==='if'&&ts[j+1]?.text==='('&&pairs.has(j+1)){
            const end=pairs.get(j+1),cond=ts.slice(j+2,end);if(!cond.some(t=>t.text===id))continue;
            let stop=ts[end+1]?.text==='{'?pairs.get(end+1):end+2;while(stop<c.index&&ts[stop]?.text!==';'&&ts[end+1]?.text!=='{')stop++;
            if(cond.some(t=>['>','>=','!','==','<='].includes(t.text))&&ts.slice(end+1,Math.min(stop+1,c.index)).some(t=>['return','throw','exit'].includes(t.text)))return true;
          }return false;
        };
        const paramInfo=parameters(f),types=new Map(paramInfo.map(p=>[p.name,p.type]));
        for(const a of as)if(/^(?:(?:static|const|volatile|unsigned|signed)*)(?:char|BYTE|uint8_t|int|long|ULONG|size_t|uint32_t)\**$/.test(a.decl))types.set(a.id,a.decl+(ts[ts.indexOf(a.token)+1]?.text==='['?'*':''));
        for(let j=0;j<local.length-2;j++)if(['ECCrefPublicKey','ECCrefPrivateKey','ECCSignature','ECCCipher'].includes(local[j].text)&&local[j+1]?.kind==='id'&&local[j+2]?.text===';')types.set(local[j+1].text,local[j].text);
        const pointerLevel=(args,value)=>{
          if(!args?.length)return null;const address=args[0].text==='&',id=rawName(args),type=types.get(id);
          if(args.length===1&&['0','NULL','nullptr'].includes(args[0].text))return null; // Null is a valid pointer expression; requiredness is a different contract.
          if(args[0].text==='('){const end=args.findIndex(t=>t.text===')'),cast=args.slice(1,end);if(end>0&&cast.some(t=>t.text==='*'))return cast.filter(t=>t.text==='*').length;}
          if(type)return (type.match(/\*/g)||[]).length+(address?1:0);
          if(args[0].text==='sizeof'||['strlen','len'].includes(args[0].text)||int(value)!==null)return 0;
          if(len(value)!==null)return 1;
          return null;
        };
        if(f.language==='brace'){
          for(const c of cs){
            const positions={SDF_Encrypt:[[7,1]],SDF_Decrypt:[[7,1]],SDF_CalculateMAC:[[7,1]],SDF_HashFinal:[[2,1]],SKF_VerifyPIN:[[3,1]],SDF_ExternalEncrypt_ECC:[[2,1]],SDF_GenerateRandom:[[1,0],[2,1]],SKF_GenRandom:[[1,1],[2,0]]}[c.name];
            if(!positions||API[c.name]?.argc!==c.args.length)continue;
            for(const [pos,want]of positions){const actual=pointerLevel(c.args[pos],c.values[pos]);if(actual!==null&&actual!==want)say('API.ARG.POINTER.LEVEL','接口参数的指针层级与基础契约不符',c,`${c.name}第${pos+1}参数需要${want?'一级指针':'长度数值'}，可见实参为${actual===0?'值':actual+'级指针'}；核对数据缓冲区、长度及输出地址的角色。`,'cwe','confirmed','核对原始声明；输出长度通常传&局部长度变量，已有长度指针直接传该指针。');}
          }
          for(const c of f.localCalls||[]){const target=functions.find(x=>x.name===c.name&&x.language==='brace');if(!target)continue;const expected=parameters(target);if(expected.length!==c.args.length)continue;
            for(let j=0;j<expected.length;j++){const want=(expected[j].type.match(/\*/g)||[]).length,actual=pointerLevel(c.args[j],c.values[j]);if(want>0&&actual!==null&&actual!==want)say('API.LOCAL.POINTER.LEVEL','本地函数调用与声明的指针层级不符',c,`${c.name}第${j+1}参数声明为${expected[j].type}，实参可见为${actual===0?'值':actual+'级指针'}。`,'cwe','confirmed','按当前函数声明修正实参，不把sizeof得到的数值当输出地址。',[expected[j].token.line]);}
          }
          for(const c of named('memset'))if(types.get(c.ids[1])?.includes('*')&&c.args[1]?.length===1)say('MEMORY.FILL.POINTER','memset的填充值误传为数据指针',c,'memset第二参数是单字节填充值，不会复制源指针指向的数组；即使强制转换也只会重复一个字节，不能得到原随机IV。','cwe','confirmed','需要复制数据时使用带正确长度检查的memcpy；清零时传整数0。');
          for(const a of as)if(/^(const|unsigned|signed)*char$/.test(a.decl)&&ts[ts.indexOf(a.token)+1]?.text!=='['&&a.value?.kind==='bytes'&&a.rhs.some(t=>t.kind==='string'&&t.text.includes('"')))say('C.SCALAR.STRING','单个char变量被赋予字符串',a.token,'字符串需要指针或字符数组；单个char不能保存字符串，也不能把该字符强转为有效字符串地址。','cwe','confirmed','使用正确的字符数组/字符串指针，并按接口区分字符串长度与输出计数地址。');
        }
        const used=p=>local.some(t=>t.kind==='id'&&t.text===p.name);
        const base=a=>rawName(a).split('+')[0];
        const externalStringLength=id=>{
          const a=as.findLast(a=>a.id===id);if(!a)return false;
          const token=a.rhs.find(t=>t.text==='strlen'),call=token&&named('strlen').find(c=>c.token.start===token.start);
          return !!call&&call.values[0]?.kind!=='bytes';
        };
        // Network challenge input and bounded copy dataflow.
        for(const c of named('recv')){
          if(!prefixForCall(ts,ts.indexOf(c.token)).some(t=>['=',':=','if','return'].includes(t.text)))say('NET.READ.RESULT','接收数据后没有检查实际收到的字节数',c,'recv可能返回短读、0或错误；本次接收结果未被使用，后续不能把请求长度当已接收长度。','cwe','confirmed','先检查返回值，再按协议累计完整消息，处理断开与错误。');
          const bytes=small(c.values[2]),copied=named('memcpy').filter(x=>base(x.args[1])===c.ids[1]);
          const signing=named('SKF_ECCSignData').find(s=>s.ids[1]===c.ids[1]||copied.some(x=>base(x.args[0])===s.ids[1]));
          if(signing&&bytes!==null&&bytes>0&&bytes<8)say('AUTH.CHALLENGE.SPACE','鉴别挑战值的可变空间过小',c,`只接收${bytes}字节挑战，可变空间最多2^${bytes*8}；固定前缀不增加随机性。若没有额外会话绑定和一次性消费，容易发生碰撞或重放。`,'assessment','conditional','扩大不可预测挑战值，并绑定身份、会话和请求，验证后立即失效。',[signing.token.line]);
        }
        for(const c of named('send'))if(!prefixForCall(ts,ts.indexOf(c.token)).some(t=>['=','if','return'].includes(t.text)))say('NET.WRITE.RESULT','发送结果未检查，可能只发送部分消息',c,'流式socket的一次send不保证发送全部请求字节；错误和短写会造成认证消息截断。','cwe','confirmed','检查返回值并按协议完成剩余发送。');
        for(const c of named('memcpy')){
          const dest=base(c.args[0]),cap=len(f.env.get(dest)),size=small(c.values[2]);
          const dynamicLength=size===null&&externalStringLength(c.ids[2]),offsetNames=c.args[0].slice(c.args[0].findIndex(t=>t.text==='+')+1).filter(t=>t.kind==='id'&&externalStringLength(t.text));
          if(cap!==null&&(dynamicLength||offsetNames.length)&&!(dynamicLength?guarded(c.ids[2],c):offsetNames.every(t=>guarded(t.text,c))))say('MEMORY.COPY.UNBOUNDED','字符串长度未经可见容量检查写入固定数组',c,`目标${dest}容量${cap}字节；长度或目标偏移依赖外部字符串的strlen值，还需计入其他字段并验证总范围。超长输入可能越界。`,'cwe','conditional','在复制前验证总长度不超过容量，避免相加溢出。');
          const send=named('send').find(s=>base(s.args[1])===dest&&s.index>c.index);
          if(send&&paramInfo.some(p=>p.name===c.ids[1]&&/char\*/.test(p.type))&&!cs.some(x=>/Encrypt|Seal/.test(x.name)&&x.index>c.index&&x.index<send.index))say('NET.CLEAR.PARAMETER','外部字符串原样进入socket发送缓冲区',c,`参数${c.ids[1]}经memcpy后发送；签名不会隐藏内容。若它是口令/敏感数据，且socket无外层安全通道，会暴露明文。`,'assessment','conditional','敏感凭据应使用经过正确认证的安全通道；不要把附加签名当加密。',[send.token.line]);
        }
        // Resource ownership and native buffer capacities.
        for(const c of named('free'))if(!handle(f,c.ids[0])&&cs.some(x=>API[x.name]?.useKey!==undefined&&x.ids[API[x.name].useKey]===c.ids[0]))say('HANDLE.BORROWED.FREE','借入的密码设备密钥句柄被free',c,'该参数已作为设备密钥句柄使用，不能用C堆释放函数销毁；借入句柄还需由拥有者决定何时释放。','sdf','confirmed','遵守句柄所有权，并使用对应DestroyKey接口。');
        for(const c of named('SDF_DestroyKey'))if(paramInfo.some(p=>p.name===c.ids[1])&&!cs.some(x=>API[x.name]?.create?.[1]==='key'&&x.ids[API[x.name].create[0]]===c.ids[1]))say('HANDLE.BORROWED.DESTROY','函数销毁了由调用方传入的密钥句柄',c,'调用方若仍保留并复用该句柄，下一次使用将失效；传参本身不说明所有权已转移。','sdf','conditional','由拥有者统一销毁，或在接口契约中明确转移所有权并使调用方副本失效。');
        for(const c of named('SDF_GetPrivateKeyAccessRight'))if(c.values[2]?.kind==='bytes')say('AUTH.ACCESS.CODE.CONSTANT','私钥访问控制码可由源码常量确定',c,'访问控制码用于控制设备私钥操作权限；写死在源码/程序中会削弱人员和调用方的鉴别与授权隔离。','lifecycle','conditional','按访问控制策略取得凭据并限定授权范围，使用后及时释放正确会话中的权限。');
        for(const c of cs.filter(x=>['SDF_HashUpdate','EVP_DigestUpdate','HMAC_Update'].includes(x.name))){
          const copies=named('memcpy').filter(x=>x.index<c.index&&base(x.args[0])===c.ids[1]),n=small(c.values[2]);
          const omitted=copies.find(x=>{const at=x.args[0].findIndex(t=>t.text==='+');if(at<0)return false;const offset=join(x.args[0].slice(at+1)),value=f.copies.find(p=>p.index===x.index)?.offset??null,sameSymbol=offset===c.ids[2]&&!as.some(a=>a.id===c.ids[2]&&a.index>x.index&&a.index<c.index);return (n!==null&&value!==null?value>=n:sameSymbol)&&(small(x.values[2])===null||small(x.values[2])>0);});
          if(omitted)say('DATA.HASH.COVERAGE','已拼接的尾部字段没有进入本次摘要或认证',c,`输入长度为${c.ids[2]}，此前在其末尾位置还复制了${omitted.ids[1]}；本次运算不覆盖该字段。若它是盐、挑战或应保护的数据，预期绑定没有生效。`,'assessment','conditional','明确需要保护的字段集合，传入完整序列化长度，并检查是否需要身份和会话绑定。',[omitted.token.line]);
        }
        for(const a of as.filter(a=>/^malloc\(/.test(join(a.rhs)))){
          const consumer=cs.find(c=>c.index>a.index&&c.ids.includes(a.id)&&c.name!=='free');
          if(consumer&&!guarded(a.id,consumer))say('MEMORY.ALLOC.NULL','分配结果未经可见空指针检查即被使用',a.token,`${a.id}来自malloc，分配失败会返回NULL；需要处理失败分支。`,'cwe','conditional','先检查分配结果；长度相加前检查上界。');
          if(!named('free').some(c=>c.ids[0]===a.id)&&!code.includes('return'+a.id))say('MEMORY.ALLOC.OWNERSHIP','动态分配的缓冲区未见释放或返回所有权',a.token,`本函数分配${a.id}后未见free或直接返回；如传给接管所有权的函数，须明确契约，否则会泄漏。`,'cwe','review','核对所有成功/错误路径的释放，敏感数据使用可靠清零。');
        }
        for(const c of cs.filter(c=>['SDF_Encrypt','EVP_EncryptUpdate'].includes(c.name))){
          const sdf=c.name==='SDF_Encrypt',out=sdf?6:1,n=sdf?5:4,cap=len(c.values[out]);
          if(cap!==null&&small(c.values[n])===null&&!guarded(c.ids[n],c))say('CRYPTO.OUTPUT.CAPACITY','可变长度加密输出写入固定容量数组',c,`输出数组仅${cap}字节，输入长度${c.ids[n]}不能静态确定；${sdf?'底层输出长度与输入/模式相关':'EVP Update/Final还可能增加填充块'}。`,'cwe','conditional','验证最大输入及填充后的容量，并检查每次接口返回值。');
          if(sdf){const p=paramInfo.find(p=>p.name===c.ids[7]);if(p?.type.includes('size_t*'))say('API.LENGTH.POINTER.ABI','size_t指针传给32位输出长度参数',c,'基础SDF输出长度参数为unsigned int*；64位环境size_t*通常为8字节，不能直接替代4字节长度指针。','sdf','conditional','使用契约指定的unsigned int临时长度，成功后检查范围再赋回size_t。');}
        }
        for(const p of paramInfo)if(p.type.includes('**')&&!used(p)&&code.includes('return0'))say('OUTPUT.PARAMETER.UNUSED','二级指针参数未写入却返回成功',p.token,`参数${p.name}在函数体没有使用；若它承担输出角色，调用方拿不到结果。`,'cwe','confirmed','完成输出赋值及长度/所有权说明；失败时返回明确错误。');
        // Parse explicit struct layouts; report field/range facts, never infer encryption from a field name.
        for(const p of paramInfo){const fields=structs.get(p.type);if(!fields)continue;const unused=fields.filter(x=>!code.includes(p.name+'.'+x.name)&&!code.includes(p.name+'->'+x.name));
          const wholePassed=allCalls.some(c=>c.ids.includes(p.name)||c.ids.includes('&'+p.name));
          if(unused.length&&!wholePassed&&unused.length<fields.length)say('AUTH.REQUEST.FIELDS.UNUSED','请求结构中的部分字段完全没有参与处理',p.token,'未读取字段：'+unused.map(x=>x.name).join('、')+'。若这些字段承载请求签名或接收者公钥，验对象证书并不能替代请求验签、持有证明和接收者绑定。','assessment','conditional','分别验证身份、请求签名和公钥绑定，再执行密钥分发。');
        }
        for(let j=0;j<local.length-2;j++)if(structs.has(local[j].text)&&local[j+1]?.kind==='id'&&local[j+2]?.text===';'){
          const obj=local[j+1].text,fields=structs.get(local[j].text);if(!code.includes('return'+obj+';'))continue;
          if(allCalls.some(c=>c.ids.includes(obj))||named('memset').some(c=>c.ids[0]===obj))continue;
          for(const field of fields.filter(x=>x.length!==null)){
            const copies=named('memcpy').filter(c=>base(c.args[0])===obj+'.'+field.name);if(!copies.length)continue;
            if(local.some((t,k)=>t.text===obj&&local[k+1]?.text==='.'&&local[k+2]?.text===field.name&&local[k+3]?.text==='['))continue;
            const ranges=copies.map(c=>{const plus=c.args[0].findIndex(t=>t.text==='+'),offset=plus<0?0:small(expression(c.args[0].slice(plus+1),f.env)),size=small(c.values[2]);return offset===null||size===null?null:[offset,Math.min(field.length,offset+size)];});
            if(ranges.every(Boolean)){
              let extent=0,end=0;for(const [start,stop]of ranges.sort((a,b)=>a[0]-b[0])){extent+=Math.max(0,stop-Math.max(start,end));end=Math.max(end,stop);}
              if(extent<field.length)say('MEMORY.RETURN.PARTIAL','返回结构的数组字段只初始化了部分字节',copies[0],`字段${field.name}容量${field.length}，各可见复制区间合计覆盖${extent}字节，余下${field.length-extent}字节无初始化证据；若整体序列化，会输出不确定数据。`,'cwe','conditional','初始化整个响应，并只序列化实际有效字段长度。');
            }
            for(const c of copies)say('TRANSFER.COPY.NOT.ENCRYPTION','返回字段只是原样复制，不会自动变成密文',c,`memcpy把${c.ids[1]}的字节原样放入${c.ids[0]}；名称即使含encrypted也不提供加密。若源为明文密钥，应先执行受保护封装。`,'lifecycle','conditional','核对源数据保护形态、接收者授权与封装操作。');
          }
        }
        // Explicit standard contract vs general cost recommendation.
        for(const c of named('GMT0091_PBKDF2_HMAC')){
          const iter=int(c.values[4]),salt=small(c.values[3]);
          if(iter!==null&&iter>0n&&iter<1024n)say('KDF.GMT0091.ITERATIONS','迭代次数低于GM/T 0091规定下限',c,`当前${iter}次；GM/T 0091—2020第6章要求不少于1024次。此调用明确声明该规范，通用 PBKDF2 配置按实际用途检查。`,'gmt0091','confirmed','至少满足适用标准下限，并按当前攻击成本和响应时间选更合适的成本。');
          if(salt!==null&&salt<8)say('KDF.GMT0091.SALT','盐长度低于GM/T 0091规定下限',c,`当前${salt}字节；第6章规定随机盐不少于64比特。`,'gmt0091','confirmed','使用至少8字节随机盐，并按用途隔离。');
        }
        for(const c of named('ASN1_OCTET_STRING_set'))if(c.values[1]?.text?.match(/^GM[\/_]T\s*0051-2016$/))say('FORMAT.GMT0051.CLAIM','写入标准号不能替代GM/T 0051密钥封装',c,'§7.2.2表1规定KeyID、KeyType、AtomKeyLen/Set、校验算法/值及系统、设备标识。只把标准号、IV、密文放进自定义ASN.1对象不等同于该封装。还须区分§7.1指令层零IV/80-00填充与普通EVP默认PKCS#7。','gmt0051','conditional','按实际采用的标准层次构造完整字段，不以字符串版本标签宣称兼容。');
        for(const c of named('SKF_ECCSignData'))if(small(c.values[2])===null&&paramInfo.some(p=>p.name===c.ids[1])&&!cs.some(x=>/HashFinal|DigestFinal/.test(x.name)))say('SIGN.DIGEST.PROVENANCE','传入SM2摘要签名接口的数据来源需要核对',c,'SKF基础ECCSignData接口输入应为32字节摘要，而当前直接转交外部数据和可变长度。若调用方已构造SM3(ZA||M)，应明确此契约；不能把原始文档直接传入。','skf','review','区分消息签名接口与摘要签名接口，验证ZA、摘要和实际输入长度。');
        // Certificate issuing, password policy and unused encryption context.
        for(const c of named('ASN1_INTEGER_set'))if(c.ids[0].includes('X509_get_serialNumber(')&&int(c.values[1])!==null)say('CERT.SERIAL.CONSTANT','签发证书的序列号由固定值决定',c,`固定值${int(c.values[1])}在重复调用时相同；同一CA签发不同证书不能重复使用同一序列号。`,'rfc5280','conditional','为每张证书分配正且唯一的序列号。');
        for(const c of named('X509_gmtime_adj'))if(c.ids[0].includes('notAfter')){
          const seconds=int(c.values[1]);if(seconds!==null&&seconds>2147483647n)say('CERT.TIME.ABI.OVERFLOW','证书时间偏移超出32位long范围',c,`数学偏移为${seconds}秒，超过2147483647。Windows/MSVC的long为32位，乘法会有有符号溢出问题；LP64环境也应核对证书策略。`,'cwe','conditional','使用检查过的时间运算；不要把过期时间和证书序列号混用。');
          if(seconds!==null&&seconds>315576000n)say('CERT.LIFETIME.POLICY','证书有效期跨度需要结合策略核对',c,`设置约${Number(seconds)/86400}天；长期证书会扩大密钥泄露与算法老化影响，但不能脱离证书类型套统一有效期上限。`,'rfc5280','review','按CP/CPS、证书类型、密钥更新与撤销机制确定期限。');
        }
        if(has('check_password')){
          const compare=local.findIndex(t=>t.text==='strlen');if(compare>=0){let k=compare;while(k<local.length&&local[k].text!=='<')k++;const threshold=small(expression(local.slice(k+1,k+2),f.env));if(threshold!==null&&threshold<8)say('PASSWORD.MINIMUM.WEAK','可接受的口令长度较短',local[compare],`当前最低${threshold}字符；例如若限数字只有10^${threshold}种。强度还取决于字符分布、MFA、在线限速和离线存储保护。`,'assessment','conditional','按鉴别方案提高口令强度并限制失败尝试。');}
          const c=named('check_password')[0];if(c?.uncertain&&code.includes('for('))say('AUTH.RETRY.NOT.RATE.LIMIT','单次请求内重复验同一口令不等于限制登录次数',c,'局部for循环只重复当前输入；不能据此认定实现了跨请求失败计数、锁定或限速。','assessment','conditional','使用按账户/来源保存的失败计数及退避策略，校验成功后按策略重置。');
        }
        for(const c of named('SDF_ImportKey'))if(c.args.length===5&&/^SGD_/.test(c.ids[1])&&c.values[2]?.kind==='bytes'){
          say('KEY.IMPORT.CONSTANT.CANDIDATE','疑似厂商扩展导入接口使用固定密钥',c,'五参数布局与基础契约不同，但可见第三参数为源码常量；若它是扩展接口的密钥字节，同一值会在每次调用使用。','lifecycle','conditional','先核对真实头文件，再修正密钥来源与接口参数。');
          const unused=paramInfo.filter(p=>!used(p)&&/char\*/.test(p.type));if(unused.length)say('KEY.CONTEXT.UNUSED','输入的上下文标识未参与密钥选择',unused[0].token,'未使用参数：'+unused.map(p=>p.name).join('、')+'；同时导入固定字节。若该标识用于租户/用户隔离，当前函数没有实现相应密钥绑定。','assessment','conditional','把授权主体与密钥域绑定，并测试不同租户不能互解。');
        }
        // CTR constructed from the ECB block primitive, not direct ECB encryption.
        for(const c of named('SDF_Encrypt'))if((int(c.values[2])===0x401n||c.ids[2]==='SGD_SM4_ECB')&&local.some(t=>t.text==='^')&&named('memcpy').some(x=>base(x.args[0])===c.ids[4]&&x.args[1]?.[0]?.text==='&')){
          const counterCopy=named('memcpy').find(x=>base(x.args[0])===c.ids[4]&&x.args[1]?.[0]?.text==='&');
          say('CTR.MANUAL.COUNTER','手写CTR须检查跨消息计数区间与回绕',c,`ECB在此加密计数器，输出再异或数据。连续起始索引不保证不同消息的块计数区间不重叠；${c.ids[4]}的计数值还通过主机字节序memcpy写入。`,'modes','conditional','按完整消息分配互不相交区间，明确网络字节序和回绕限制。',[counterCopy.token.line]);
        }
        // Arithmetic facts: a word is not a full-strength expanded key; truncating
        // the multiplication before modulo is not modular arithmetic over Z_p.
        if(f.language==='brace')for(let j=0;j<local.length-2;j++)if(local[j].text==='<<'&&Number(local[j+1].text)>=24&&Number(local[j+1].text)<32&&local[j-1]?.text===']'){
          const close=ts.indexOf(local[j-1]),open=pairs.get(close),operand=open===undefined?null:ts[open-1];
          if(!operand||!paramInfo.some(p=>p.name===operand.text&&/^(unsignedchar|uint8_t|BYTE)\*/.test(p.type)))continue;
          const before=ts.slice(Math.max(f.start,open-7),open-1);
          if(before.some(t=>t.text==='uint32_t')||join(before).includes('unsignedint'))continue;
          say('INTEGER.BYTE.SHIFT','字节移到高位前可能发生有符号整数提升',local[j],`${operand.text}是8位无符号字节指针；在常见32位int平台，字节先提升为int，再左移${local[j+1].text}位。高位字节可超出有符号int可表示范围。`,'cwe','conditional','左移前转为uint32_t，而不是移位结束后再强转。');
        }
        if(has('addRoundKey')&&has('sBoxTransform')){
          const p=paramInfo.find(p=>/^(unsignedint|uint32_t)$/.test(p.type));if(p)say('KEY.EXPANSION.ENTROPY','32位种子扩展不增加密钥搜索空间',p.token,'输入密钥为32位unsigned int，即使生成许多轮密钥或增加轮数，确定性扩展的可能结果仍最多2^32种。','risk','conditional','使用经过论证的标准算法与满足强度要求的独立随机密钥。');
        }
        for(const a of as){const m=join(a.rhs).match(/^\((\w+)\*(\w+)\)%(\w+)$/);if(!m||!['unsignedint','uint32_t'].includes(a.decl))continue;
          const modulus=int(f.env.get(m[3]));if(modulus===null)continue;
          say('ARITH.MULTIPLY.BEFORE.MOD','32位乘法可能先回绕再取模',a.token,`(${m[1]}*${m[2]})%${m[3]}使用32位无符号结果；乘积超界会先mod 2^32，通常不等于期望的整数乘积mod ${modulus}。`,'cwe','conditional','先提升到足够宽的无符号类型或使用经过测试的大数模乘。');
          if(modulus>2n&&modulus%2n===0n){say('ARITH.NONINVERTIBLE.MODULUS','偶数模数下乘法映射可能不可逆',a.token,`模数${modulus}为偶数；当乘数为2时，输入0和${modulus/2n}都映射到0，不是可逆分组加密。`,'risk','conditional','确认模数、乘数互素与明文域；生产加密使用标准原语。');calc('模乘碰撞反例',a.token,{modulus:modulus.toString(),multiplier:'2',inputs:['0',(modulus/2n).toString()],outputs:['0','0']},'不执行输入代码；按整数模运算构造的可复核反例。','counterexample');}
          if(code.includes('+=4')&&!/%4|&3|len<4|len>=4/.test(code))say('MEMORY.BLOCK.TAIL','按4字节读取末组但没有可见尾部处理',a.token,'循环每次推进4字节并读取i至i+3；若总长度不是4的倍数，最后一次可能越界。','cwe','conditional','拒绝未对齐输入或显式处理尾部。');
        }
        if(has('strtoul')&&has('_kg')&&has('_add_point')){
          const rem=as.find(a=>join(a.rhs).match(/^(\w+)%(\w+)$/));if(rem){const m=join(rem.rhs).match(/^(\w+)%(\w+)$/),pre=join(ts.slice(f.start,rem.index)),post=join(ts.slice(rem.index,f.end));if(pre.includes('if('+m[1]+'==0)')&&!post.includes('if('+m[1]+'==0)'))say('SM2.T.ZERO.ORDER','SM2的t非零检查放在取模之前',rem.token,'r+s非零并不能保证(r+s) mod n非零；r+s=n就是反例。GB/T 32918.2 §7.1 B5要求在取模后检查。','sm2','conditional','先求t=(r+s) mod n，再拒绝t=0。');}
        }
        if(has('_kg')&&has('_add_point')){
          const digest=cs.find(c=>(c.name==='SetBytes'||c.name.endsWith('.SetBytes'))&&/^\[\]byte\(\w+\)$/.test(c.ids[0]||'')&&paramInfo.some(p=>c.ids[0]==='[]byte('+p.name+')'));
          if(digest)say('SM2.VERIFY.MESSAGE.DIGEST','验签中的e直接从输入字节转为整数',digest,'若输入是消息，此处缺少SM3(ZA||M)步骤；只有调用方明确提供正确摘要时才可直接转换。若输入是Hex摘要，也不能按ASCII字节读取。','sm2','conditional','区分消息、摘要字节和摘要编码，使用标准验签接口核验。');
          if(f.language==='go')for(const mod of cs.filter(c=>/^\w+\.Mod$/.test(c.name))){
            const scalar=mod.name.slice(0,-4),multiply=cs.find(c=>c.name==='_kg'&&c.ids[0]===scalar&&c.index>mod.index);if(!multiply)continue;
            let rejected=false;
            for(let j=mod.index+1;j<multiply.index;j++)if(ts[j].text==='if'&&ts[j+1]?.text===scalar){
              let end=j+1;while(end<multiply.index&&ts[end].text!=='{')end++;
              const condition=join(ts.slice(j+1,end)),bodyEnd=pairs.get(end);
              const zero=condition===scalar+'.Sign()==0'||condition===scalar+'.Sign()<=0'||condition===scalar+'.Cmp(big.NewInt(0))==0';
              if(zero&&bodyEnd<multiply.index&&ts.slice(end+1,bodyEnd).some(t=>t.text==='return'))rejected=true;
            }
            if(!rejected)say('SM2.VERIFY.T.CHECK','点乘前没有观察到t模n后非零检查',mod,`标量${scalar}在取模后进入点乘，但没有可见拒绝0的分支；最终r.Cmp(e)比较不能替代此检查。`,'sm2','review','按标准B1/B2/B5检查标量，再处理点运算和无穷远点。');
          }
        }
        if(f.language==='go')for(const p of paramInfo.filter(p=>p.type==='string')){
          if(local.some((t,k)=>t.text===p.name&&local[k+1]?.text==='['&&local[k+2]?.kind==='string'))say('GO.STRING.INDEX.TYPE','string参数却使用字符串键索引',p.token,`${p.name}声明为string，不能使用["g"]这类字符串索引；Go字符串索引必须是整数。`,'cwe','confirmed','改为具有明确字段的曲线参数结构，并验证完整参数。');
        }
        if(f.language==='go')for(let j=0;j<local.length;j++)if(local[j].text==='if'){
          let end=j+1;while(end<local.length&&local[end].text!=='{')end++;
          const condition=local.slice(j+1,end);
          for(let k=0;k<condition.length;k++)if(['|','&'].includes(condition[k].text)){
            let a=k-1,b=k+1;while(a>=0&&!['&&','||',';'].includes(condition[a].text))a--;while(b<condition.length&&!['&&','||',';'].includes(condition[b].text))b++;
            const comparison=x=>x.some(t=>['==','!=','<','>','<=','>='].includes(t.text));
            if(comparison(condition.slice(a+1,k))&&comparison(condition.slice(k+1,b)))say('GO.BOOLEAN.BITWISE','Go条件中用位运算连接比较表达式',condition[k],'Go的|和&用于整数位运算，不是布尔逻辑运算；这里两侧包含比较表达式，需要核对是否误写了||或&&。','language','confirmed','按期望的短路逻辑使用||或&&；保留合法的整数掩码判断。');
          }
        }
        if(has('sm3.sm3_hash'))for(const a of as){const m=join(a.rhs).match(/^(\w+)\[:(\d+)\]$/);if(m&&a.id===m[1])say('MAC.KEY.TRUNCATION','截断密钥会令不同输入密钥等价',a.token,`超过${m[2]}字节的密钥只取相同前缀；后缀不再影响摘要，不能替代HMAC规定的长密钥处理。`,'hmac','conditional','按标准HMAC实现处理长密钥，不自行截断或改归一化规则。');}
        if(has('poly_mul_mod')&&has('concat_encode'))for(const a of as)if(/^hashlib\.sha512\(\w+\)\.digest\(\)\[:\d+\]$/.test(join(a.rhs)))say('KEM.HQC.DERIVATION','类HQC加密算式不等于完整HQC-KEM',a.token,'此处共享值只由消息摘要截断得到。HQC 2025-08-22 §3.6的K/θ派生还绑定公钥及salt，并由θ驱动PKE；不能用任意r1/r2/e和SHA-512(m)替代该KEM。是否为教学PKE须按用途区分。','hqc','conditional','明确方案版本，采用该版本完整封装/解封及隐式拒绝流程。');
        const seal=cs.find(c=>c.name.endsWith('.Seal')&&c.values[2]?.kind==='null');
        if(seal&&has('subtle.ConstantTimeCompare'))say('PASSWORD.AEAD.TAG','AEAD标签不等于抗离线猜测的口令存储',seal,'空明文的AEAD标签被用于口令比较；ConstantTimeCompare只减少比较时序泄露，不能增加猜测成本或替代独立盐与口令派生。','assessment','conditional','采用合适的口令验证结构；不要跨口令复用AEAD的key/nonce。');
        if(seal&&(f.localCalls||[]).some(c=>/sm2sign/i.test(c.name))||seal&&cs.some(c=>/^sm2Sign$/.test(c.name)))say('SM2.NONCE.FROM.TAG','AEAD标签被当成SM2签名随机数',seal,'此流程把16字节认证标签转成k，仅有128位输出空间，且不是SM2标准的随机标量生成。常量key/nonce还会重复Poly1305一次性密钥；不能作为安全确定性签名方案。','sm2','conditional','使用标准签名实现的随机数生成与范围检查。');
      }
    }
    auditSecurityFamilies();
    function auditSecurityFamilies(){
      // Preserve token boundaries while keeping example text out of executable patterns.
      const structural=tokens=>tokens.map(t=>t.kind==='string'?'__literal__':t.text).join('');
      for(const f of [top,...functions]){
        const cs=f.auditCalls||[],as=f.assignments||[],local=ts.slice(f.start+1,f.end).filter((_,i)=>owner(f.start+1+i)===(f===top?null:f));
        const code=join(local),head=ts[f.header-1]||local[0]||ts[0];
        const put=(id,title,c,detail,basis='assessment',confidence='conditional')=>report(id,title,c?.token||c||head,detail,confidence,basis);
        const sourceAt=(tokens,index,match,seen=new Set())=>{
          if(tokens.some(t=>t.kind==='id'&&f.env.has('@shadow:'+t.text)))return false;
          if(match(structural(tokens)))return true;
          for(const t of tokens.filter(t=>t.kind==='id')){
            if(seen.has(t.text)||seen.size>=12)continue;const a=as.findLast(a=>a.id===t.text&&a.index<index);
            if(a){const next=new Set(seen);next.add(t.text);if(sourceAt(a.rhs,a.index,match,next))return true;}
          }return false;
        };
        // Same invariant, different providers: peer identity validation cannot be replaced by encryption alone.
        for(const c of cs){
          const args=structural(c.args.flat());
          if(['tls.connect','https.request','https.get'].includes(c.name)&&/rejectUnauthorized:false/.test(args))put('TLS.PEER.VERIFY.OFF','TLS请求关闭了对端证书验证',c,'Node配置rejectUnauthorized:false；加密连接不能因此证明对端身份。自定义验证回调是否等效需单独核验。');
          if(/^requests\.(get|post|put|delete|request)$/.test(c.name)&&/verify=False/.test(args))put('TLS.PEER.VERIFY.OFF','HTTPS请求跳过证书验证',c,'requests显式设置verify=False，无法据此鉴别真实服务端；本地测试与正式保护用途应分开。');
          if(c.name==='ssl._create_unverified_context')put('TLS.PEER.VERIFY.OFF','创建了不验证证书的TLS上下文',c,'该构造明确不执行常规证书验证；后续若用于客户端，应检查身份认证替代机制。');
          const signatureOff=c.args.some(a=>a.some((t,i)=>t.kind==='string'&&/^['"]verify_signature['"]$/.test(t.text)&&a[i+1]?.text===':'&&a[i+2]?.text==='False'));
          if(c.name==='jwt.decode'&&(signatureOff||/verify=False/.test(args)))put('AUTH.JWT.SIGNATURE.OFF','JWT解码显式关闭签名校验',c,'解析载荷不是验证来源；如果用其中的身份/权限授权，攻击者可修改未验证的载荷。');
          if(['RSA_generate_key_ex','rsa.generate_private_key'].includes(c.name)){
            let bits=c.name==='RSA_generate_key_ex'?small(c.values[1]):null;
            const kw=c.args.find(a=>a[0]?.text==='key_size'&&a[1]?.text==='=');if(kw)bits=small(expression(kw.slice(2),f.env));
            if(bits!==null&&bits<2048)put('KEY.RSA.STRENGTH','生成的RSA模数小于2048位',c,`可见配置${bits}位；用于重要数据保护时安全强度不足，历史验证和教学小参数按其用途检查。`,'risk');
          }
          if(/^EVP_(Encrypt|Decrypt)Init_ex$/.test(c.name)&&/EVP_(des_(?:ecb|cbc)|rc4)\(\)/.test(c.ids[1]||''))put('ALGORITHM.LEGACY.CIPHER','使用已存在安全问题的传统加密算法',c,'检测到单DES或RC4配置；真实保护用途应评估已知强度/偏差问题。旧数据迁移解密与新数据保护应区分。','risk');
          const keyIndex=({SDF_ImportKey:1,SKF_SetSymmKey:1,EVP_EncryptInit_ex:3,EVP_DecryptInit_ex:3,'crypto.createCipheriv':1,createCipheriv:1,'aes.NewCipher':0,'chacha20poly1305.New':0,Cipher:0})[c.name];
          if(keyIndex!==undefined&&c.args[keyIndex]&&sourceAt(c.args[keyIndex],c.index,s=>/(?:^|[^\w])(Math\.random|random\.(?:randbytes|getrandbits|randint|random)|rand)\(/.test(s)))put('RNG.KEY.FLOW','普通伪随机源经过赋值或转换进入密钥参数',c,'已关联随机源到实际密钥输入；Math.random、C rand、Python random的普通生成器不适合生成密码密钥。','lifecycle');
          if(['os.system','child_process.exec'].includes(c.name)&&c.args[0]&&!c.values[0]?.literal)put('NET.SHELL.DYNAMIC','动态字符串交给命令解释器',c,'如果命令字符串受外部输入影响，拼接和元字符可能改变命令含义；固定内部命令不等同于注入。','cwe');
          if(/^subprocess\.(run|Popen|call)$/.test(c.name)&&/shell=True/.test(args)&&c.values[0]?.kind!=='bytes')put('NET.SHELL.DYNAMIC','动态命令启用了shell解释',c,'shell=True会对动态命令解释元字符；应优先使用参数数组并验证业务允许的值。','cwe');
          if(c.name.endsWith('.execute')&&c.args[0]?.some(t=>t.text==='+')&&c.args[0]?.some(t=>t.kind==='string'&&/SELECT|INSERT|UPDATE|DELETE/i.test(t.text)))put('NET.SQL.CONCAT','SQL语句由字符串拼接构造',c,'外部值拼接进SQL时可能改变查询结构；应使用数据库绑定参数，不能以自行转义或密码哈希替代参数化。','cwe');
          if(c.name==='EVP_DecryptUpdate'){
            const init=cs.findLast(x=>x.index<c.index&&x.name==='EVP_DecryptInit_ex'&&x.ids[0]===c.ids[0]);
            if(init&&/gcm\(\)/.test(init.ids[1]||'')){
              const final=cs.find(x=>x.index>c.index&&x.name==='EVP_DecryptFinal_ex'&&x.ids[0]===c.ids[0]);
              const escaped=cs.find(x=>x.index>c.index&&(!final||x.index<final.index)&&['send','write','fwrite','printf'].includes(x.name)&&x.ids.includes(c.ids[1]));
              if(escaped)put('AEAD.PLAINTEXT.BEFORE.AUTH','GCM认证完成前已输出解密数据',escaped,'Update得到的明文尚不能视为认证通过；必须先设置期望Tag并确认Final成功，才可输出或采用明文。','modes');
              if(!cs.some(x=>x.name==='EVP_CIPHER_CTX_ctrl'&&x.ids[0]===c.ids[0]&&/SET_TAG/.test(x.ids[1]||'')))put('AEAD.EXPECTED.TAG.ABSENT','当前GCM解密流程没有观察到期望标签设置',c,'本函数显式初始化GCM并解密，但未见SET_TAG；如由封装传入或其他接口设置，需核对该前置条件。','modes','review');
            }
          }
        }
        for(const a of as){
          if(/\.verify_mode$/.test(a.id)&&join(a.rhs)==='ssl.CERT_NONE')put('TLS.PEER.VERIFY.OFF','TLS上下文取消证书验证',a.token,'verify_mode被设置为ssl.CERT_NONE；如用于客户端，不应把仅加密连接视为服务端身份可信。');
          if(/\.check_hostname$/.test(a.id)&&join(a.rhs)==='False'&&cs.some(c=>c.name.startsWith('ssl.')))put('TLS.HOSTNAME.VERIFY.OFF','TLS上下文关闭主机名匹配',a.token,'可信CA签发不等于证书属于目标主机；关闭主机名匹配后需核对等效的身份绑定。');
          if(/tls\.Config\{/.test(structural(a.rhs))&&/InsecureSkipVerify:true/.test(structural(a.rhs)))put('TLS.PEER.VERIFY.OFF','Go TLS配置跳过默认证书和主机名验证',a.token,'InsecureSkipVerify:true取消默认验证；若配置VerifyConnection/VerifyPeerCertificate回调，须检查其是否真正建立等效信任。');
        }
        // Cross-purpose reuse: match equal bytes at actual key positions, not variable spelling.
        const materials=[];
        for(const c of cs){const cfg=c.name==='aes.NewCipher'?'AES':c.name==='chacha20poly1305.New'?'ChaCha20':null;if(cfg&&c.values[0]?.kind==='bytes')materials.push({cfg,hex:hex(c.values[0].bytes),c});}
        f.familyMaterials=materials;
      }
      const seenMaterials=new Map();
      for(const f of functions)for(const m of f.familyMaterials||[]){const old=seenMaterials.get(m.hex);if(old&&old.cfg!==m.cfg)report('KEY.CROSS.ALGORITHM.REUSE','同一密钥字节跨不同算法使用',m.c.token,`当前${m.cfg}与第${old.c.token.line}行${old.cfg}输入字节相同；应检查用途隔离、独立派生及生命周期，而不是仅改变量名称。`,'conditional','lifecycle',[old.c.token.line]);else seenMaterials.set(m.hex,m);}
    }
    for(const finding of findings){
      finding.dimensions=['正确性','有效性',...(['assessment','risk','lifecycle','gmt0091','gmt0051'].includes(finding.basis)?['合规性关联']:[])];
      finding.assessment='';
    }
    const familyDefs=[
      ['identity','身份鉴别、授权与防重放',/^(AUTH\.|PASSWORD\.|NET\.CLEAR)/,'身份凭据、挑战空间、请求绑定、失败控制与口令验证'],
      ['key','密钥与随机数生命周期',/^(KEY\.|RNG\.|KDF\.|HANDLE\.|OUTPUT\.|TRANSFER\.)/,'熵来源、用途隔离、导入导出、所有权与派生'],
      ['cipher','加密、认证与密码构造',/^(IV\.|MODE\.|MAC\.|AEAD\.|CTR\.|DATA\.HASH\.|INTEGRITY\.|SM2\.|SIGN\.|MPC\.|KEM\.|PADDING\.|DECRYPT\.|ALGORITHM\.|RSA\.|FORMAT\.)/,'模式不变量、认证边界、签名摘要与标准构造'],
      ['trust','证书、协议与信任配置',/^(CERT\.|TLS\.)/,'可信链、身份匹配、序列号、有效期和协议策略'],
      ['code','内存、数据表示与常规安全',/^(MEMORY\.|ARITH\.|INTEGER\.|GO\.|NET\.|API\.|CRYPTO\.|EXPR\.)/,'长度与初始化、整数语义、错误处理、注入检查']
    ];
    for(const finding of findings)finding.family=familyDefs.find(([,title,pattern])=>pattern.test(finding.id))?.[0]||'code';
    const families=familyDefs.map(([id,title,pattern,scope])=>({id,title,scope,findings:findings.filter(f=>f.family===id).length,conclusion:'仅报告当前有界规则取得的证据；零条不表示该类安全或符合。'}));
    const lifecycle=stages.map(stage=>({stage,status:events.some(e=>e.stage===stage)?'observed':'not-observed',evidence:events.filter(e=>e.stage===stage),requirement:requirements[stage],basis:'lifecycle',conclusion:events.some(e=>e.stage===stage)?'观察到相关代码证据；未证明全流程完整或合规。':'本片段未取得证据，不等于不符合；需补方案、配置、上层代码或日志。'}));
    const summary={confirmed:findings.filter(f=>f.confidence==='confirmed').length,conditional:findings.filter(f=>f.confidence==='conditional').length,review:findings.filter(f=>f.confidence==='review').length,calculations:calculations.length};
    return {schema:'oct.code-analysis.v1',version:VERSION,source,options:{...options,standardVersions,integerModel:'显式uint32/unsigned int为32位无符号参考模型；其余已知表达式为数学参考值，不执行未定义行为'},findings,calculations,lifecycle,sources:reportSources,pending,summary,families,cryptoAssets,
      coverage:{characters:source.length,lines:lines.length,tokens:ts.length,functions:functions.map(f=>({name:f.name,from:ts[f.start]?.line,to:ts[Math.min(f.end,ts.length-1)]?.line})),calls:calls.length,recognizedCalls:calls.filter(c=>own(API,c.name)).length,constants:constants.length,diagnostics,limitsReached:findings.length>=LIMIT.findings||calculations.length>=LIMIT.calculations,method:'有界词法结构、局部常量/来源传播、同函数接口状态和受限符号算术；不是完整编译器或全路径证明。',unsupported:['完整宏展开、条件编译和反射','函数指针与任意跨函数路径','复杂循环/别名/异常路径证明','未知厂商接口及运行时配置','任意密码协议安全性证明','仅凭代码确认设备认证与管理制度落实']},
      conclusion:findings.length?'显示代码检查项及计算结果。':'当前已解析范围内未发现已建模问题；未覆盖语法和缺失上下文不视为安全证明。'};
  }
  async function analyzeAsync(source,options={}){const r=analyze(source,options);for(const c of r.calculations)if(c.kind==='digest-task'){if(!scope.crypto?.subtle){c.kind='pending-computation';c.detail+=' 当前宿主不提供该原语，未计算。';continue;}try{const bytes=Uint8Array.from(c.value.inputHex.match(/../g)||[],x=>parseInt(x,16));c.value.digestHex=hex(new Uint8Array(await scope.crypto.subtle.digest(c.value.algorithm,bytes)));c.kind='digest';}catch(e){c.kind='pending-computation';c.detail+=' 原语失败：'+e.message;}}return r;}
  scope.WorkspaceCodeAnalysis=Object.freeze({analyze,analyzeAsync,lex,validateCryptoAssets,version:VERSION,contracts:API,standardVersions:STANDARD_VERSIONS,structureContracts:STRUCTURE_CONTRACTS,expression:(s,values={})=>expression(lex(s).tokens,new Map(Object.entries(values).map(([k,v])=>[k,I(v)]))),workerSource:()=>`(${install.toString()})(self);self.onmessage=async e=>{try{self.postMessage({id:e.data.id,ok:true,report:await self.WorkspaceCodeAnalysis.analyzeAsync(e.data.source,e.data.options)})}catch(x){self.postMessage({id:e.data.id,ok:false,error:x.message})}};`});
})(globalThis);
