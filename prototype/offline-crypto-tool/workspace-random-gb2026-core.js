/* GB/T 32915-2026 §§5–6, Annex A/B. Kept separate from the legacy diagnostics.
 * Official full-text source and acquisition manifest: docs/research/
 * STANDARDS_SOFTWARE_COMPLETION_20261024.md. A statistical pass is not RNG certification. */
((scope) => {
  'use strict';
  const math=scope.WorkspaceRandomCore, legacy=scope.WorkspaceRandomFullCore;
  if(!math||!legacy)throw Error('随机性2026配置的数学依赖缺失。');
  const STANDARD='GB/T 32915-2026', VERSION=1, SAMPLE_COUNT=1000;
  const LENGTHS=Object.freeze([20000,1000000,100000000]), MAX_FILES=1000;
  const error=(text,code='RANDOM_GB2026_INVALID')=>Object.assign(Error(text),{code});
  const check=(v,t)=>{if(!v)throw error(t);};
  const probability=p=>{check(Number.isFinite(p)&&p>=-1e-12&&p<=1+1e-12,'概率数值超出范围，未给出通过结论。');return Math.max(0,Math.min(1,p));};
  const normal=v=>({pValue:probability(math.erfc(Math.abs(v)/Math.SQRT2)),qValue:probability(.5*math.erfc(v/Math.SQRT2))});
  const chi=(v,df)=>{const p=probability(math.regularizedGammaQ(df/2,v/2));return {pValue:p,qValue:p};};
  const def=(method,parameters={},suffix='')=>({id:method+(suffix?':'+suffix:''),method,parameters});
  function configuration(n) {
    check(LENGTHS.includes(n),'2026配置样本长度只能为20,000、1,000,000或100,000,000比特。');
    const big=n===100000000, small=n===20000, rows=[def('monobit'),def('block-frequency',{m:small?1000:big?100000:10000})];
    for(const m of [4,8])rows.push(def('poker',{m},'m='+m));
    for(const m of big?[3,5,7]:[3,5])for(const statistic of [1,2])rows.push(def('serial',{m,statistic},`m=${m},v=${statistic}`));
    rows.push(def('runs'),def('runs-distribution'));
    for(const bit of [1,0])rows.push(def('longest-run',{m:small?128:10000,bit},'bit='+bit));
    for(const k of big?[3,7,15]:[3,7])rows.push(def('derivative',{k},'k='+k));
    for(const d of small?[2,8,16]:big?[1,2,8,16,32]:[1,2,8,16])rows.push(def('autocorrelation',{d},'d='+d));
    if(!small)rows.push(def('matrix-rank'));
    for(const reverse of [false,true])rows.push(def('cusum',{reverse},reverse?'reverse':'forward'));
    for(const m of big?[5,7]:[2,5])rows.push(def('approx-entropy',{m},'m='+m));
    if(!small){for(const m of big?[5000]:[500,1000])rows.push(def('linear',{m},'m='+m));rows.push(def('maurer',{L:7,Q:1280}));}
    rows.push(def('dft'));
    return {standard:STANDARD,version:VERSION,sampleBits:n,sampleCount:SAMPLE_COUNT,alpha:.01,uniformAlpha:.0001,uniformBins:10,requiredPasses:981,methods:rows};
  }
  function bitsFromBytes(bytes,n=bytes.length*8){check(bytes instanceof Uint8Array&&Number.isSafeInteger(n)&&n>0&&n<=100000000&&n<=bytes.length*8,'样本字节或比特范围无效。');const b=new Uint8Array(n);for(let i=0;i<n;i++)b[i]=(bytes[Math.floor(i/8)]>>>(7-i%8))&1;return b;}
  function counts(bits,m){const out=new Uint32Array(2**m), mask=out.length-1;let value=0;for(let i=0;i<bits.length+m-1;i++){value=((value<<1)|bits[i%bits.length])&mask;if(i>=m-1)out[value]++;}return out;}
  function psi(bits,m){if(m<=0)return 0;let s=0;for(const c of counts(bits,m))s+=c*c;return 2**m*s/bits.length-bits.length;}
  function rank(rows){let r=0;for(let c=31;c>=0;c--){let pivot=r;while(pivot<32&&!((rows[pivot]>>>c)&1))pivot++;if(pivot===32)continue;[rows[r],rows[pivot]]=[rows[pivot],rows[r]];for(let j=r+1;j<32;j++)if((rows[j]>>>c)&1)rows[j]^=rows[r];r++;}return r;}
  // The same Berlekamp–Massey recurrence over GF(2), with coefficient j in
  // bit j of a packed polynomial. Discrepancy is a parity dot product; no
  // samples, terms or block bits are skipped. Reuse the old-polynomial buffer
  // only when L grows, avoiding a new allocation for every nonzero discrepancy.
  function parity32(x){x^=x>>>16;x^=x>>>8;x^=x>>>4;return (0x6996>>>(x&15))&1;}
  function complexity(bits,start,m){
    const words=Math.ceil(m/32),c=new Uint32Array(words),b=new Uint32Array(words),old=new Uint32Array(words),packed=new Uint32Array(words+1);
    for(let i=0;i<m;i++)packed[i>>>5]|=bits[start+m-1-i]<<(i&31);
    c[0]=b[0]=1;let L=0,last=-1;
    for(let i=0;i<m;i++){
      const offset=m-1-i,base=offset>>>5,part=offset&31;let d=0;
      for(let w=0;w<=L>>>5;w++){const h=part?(packed[base+w]>>>part)|(packed[base+w+1]<<(32-part)):packed[base+w];d^=parity32(c[w]&h);}
      if(!d)continue;const grow=L<=i/2;if(grow)old.set(c);
      const shift=i-last,whole=shift>>>5,partial=shift&31;
      for(let w=words-1;w>=whole;w--){let value=b[w-whole]<<partial;if(partial&&w>whole)value|=b[w-whole-1]>>>(32-partial);c[w]^=value;}
      if(grow){L=i+1-L;last=i;b.set(old);}
    }
    return L;
  }
  // Mixed-radix Cooley–Tukey for the 2^a*5^b Annex A lengths above the legacy
  // FFT bound. Two Float64 buffers; never pad/shorten input. Allocation errors
  // are reported as incomplete, not a random/non-random conclusion.
  function spectralLarge(bits){
    check(bits instanceof Uint8Array&&bits.length>0&&bits.length<=100000000,'FFT输入长度无效。');
    const n=bits.length;let rest=n;while(rest%2===0)rest/=2;while(rest%5===0)rest/=5;check(rest===1,'大样本FFT长度必须由2和5的因子构成。');
    const re=new Float64Array(n),im=new Float64Array(n);
    const c5=Array.from({length:5},(_,l)=>Array.from({length:5},(_,j)=>Math.cos(-2*Math.PI*j*l/5)));
    const s5=Array.from({length:5},(_,l)=>Array.from({length:5},(_,j)=>Math.sin(-2*Math.PI*j*l/5)));
    function fft(at,input,stride,len){if(len===1){re[at]=2*bits[input]-1;return;}const r=len%2===0?2:5,m=len/r;for(let j=0;j<r;j++)fft(at+j*m,input+j*stride,stride*r,m);
      const ar=new Float64Array(r),ai=new Float64Array(r);for(let k=0;k<m;k++){for(let j=0;j<r;j++){const a=-2*Math.PI*j*k/len,c=Math.cos(a),s=Math.sin(a),p=at+j*m+k;ar[j]=re[p]*c-im[p]*s;ai[j]=re[p]*s+im[p]*c;}
        for(let l=0;l<r;l++){let vr=0,vi=0;for(let j=0;j<r;j++){const c=r===2?(l&&j?-1:1):c5[l][j],s=r===2?0:s5[l][j];vr+=ar[j]*c-ai[j]*s;vi+=ar[j]*s+ai[j]*c;}re[at+l*m+k]=vr;im[at+l*m+k]=vi;}}
    }fft(0,0,1,n);return {re,im};
  }
  function spectralCount(bits,threshold){let below=0;if(bits.length<=legacy.MAX_DFT_BITS){for(const value of legacy.spectralMagnitudes(bits))if(value<threshold)below++;}
    else{const {re,im}=spectralLarge(bits);for(let i=0;i<bits.length/2;i++)if(Math.hypot(re[i],im[i])<threshold)below++;}return below;}
  const names={'monobit':'单比特频数','block-frequency':'块内频数',poker:'扑克',serial:'重叠子序列',runs:'游程总数','runs-distribution':'游程分布','longest-run':'块内最大游程',derivative:'二元推导',autocorrelation:'自相关','matrix-rank':'矩阵秩',cusum:'累加和','approx-entropy':'近似熵',linear:'线性复杂度',maurer:'Maurer通用统计',dft:'离散傅里叶'};
  function calculate(method,bits,p={}){
    const n=bits.length;let v,numeric={},used=n,pair;
    if(method==='monobit'){let sum=0;for(const b of bits)sum+=2*b-1;v=sum/Math.sqrt(n);numeric={sum};pair=normal(v);}
    else if(method==='block-frequency'){const m=p.m,N=Math.floor(n/m);check(N>0,'没有完整频数分块。');v=0;for(let i=0;i<N;i++){let ones=0;for(let j=0;j<m;j++)ones+=bits[i*m+j];v+=4*m*(ones/m-.5)**2;}pair=chi(v,N);used=N*m;numeric={blocks:N};}
    else if(method==='poker'){const m=p.m,N=Math.floor(n/m),a=new Uint32Array(2**m);check(N>0,'没有完整扑克分块。');for(let i=0;i<N;i++){let x=0;for(let j=0;j<m;j++)x=x*2+bits[i*m+j];a[x]++;}let s=0;for(const c of a)s+=c*c;v=2**m*s/N-N;pair=chi(v,2**m-1);used=N*m;numeric={blocks:N,counts:Array.from(a)};}
    else if(method==='serial'){const a=psi(bits,p.m),b=psi(bits,p.m-1),c=psi(bits,p.m-2);v=p.statistic===1?a-b:a-2*b+c;pair=chi(Math.max(0,v),2**(p.m-p.statistic));numeric={psiM:a,psiM1:b,psiM2:c};}
    else if(method==='runs'){let ones=0,runs=1;for(let i=0;i<n;i++){ones+=bits[i];if(i&&bits[i]!==bits[i-1])runs++;}const pi=ones/n;
      if(pi===0||pi===1){return {pValue:0,qValue:0,statistic:null,numeric:{ones,runs,pi,degenerate:true},usedBits:n,reason:'常量序列的游程分母为0，按极限拒绝；未伪造有限统计量。'};}
      v=(runs-2*n*pi*(1-pi))/(2*Math.sqrt(n)*pi*(1-pi));pair=normal(v);numeric={ones,runs,pi};}
    else if(method==='runs-distribution'){let k=0;for(let i=1;i<=n&&(n-i+3)/2**(i+2)>=5;i++)k=i;check(k>=2,'游程分布期望桶数量不足。');const b=Array(k).fill(0),g=Array(k).fill(0);let T=0;
      for(let i=0;i<n;){let j=i+1;while(j<n&&bits[j]===bits[i])j++;(bits[i]?b:g)[Math.min(k,j-i)-1]++;T++;i=j;}v=0;const expected=[];for(let i=1;i<=k;i++){const e=T/2**(i===k?k:i+1);expected.push(e);v+=(b[i-1]-e)**2/e+(g[i-1]-e)**2/e;}pair=chi(v,2*k-2);numeric={k,totalRuns:T,ones:b,zeros:g,expected};}
    else if(method==='longest-run'){const m=p.m,options={8:[[1,2,3],[.2148,.3672,.2305,.1875]],128:[[4,5,6,7,8],[.1174,.2430,.2494,.1752,.1027,.1124]],10000:[[10,11,12,13,14,15],[.086632,.208201,.248419,.193913,.121458,.068011,.073366]]}[m];check(options,'最大游程分块参数无效。');const [bounds,prob]=options,N=Math.floor(n/m),a=Array(prob.length).fill(0);check(N>0,'没有完整游程分块。');for(let i=0;i<N;i++){let run=0,longest=0;for(let j=0;j<m;j++){run=bits[i*m+j]===p.bit?run+1:0;if(run>longest)longest=run;}let bin=0;while(bin<bounds.length&&longest>bounds[bin])bin++;a[bin]++;}v=a.reduce((s,c,i)=>s+(c-N*prob[i])**2/(N*prob[i]),0);pair=chi(v,prob.length-1);used=N*m;numeric={blocks:N,counts:a,probabilities:prob};}
    else if(method==='derivative'){const k=p.k;check(k<n&&Number.isInteger(k)&&k>0,'二元推导次数无效。');const shifts=[];for(let j=0;j<=k;j++)if((j&k)===j)shifts.push(j);let sum=0;for(let i=0;i<n-k;i++){let b=0;for(const j of shifts)b^=bits[i+j];sum+=2*b-1;}v=sum/Math.sqrt(n-k);pair=normal(v);numeric={sum,derivedBits:n-k};}
    else if(method==='autocorrelation'){const d=p.d;check(Number.isInteger(d)&&d>0&&d<n,'自相关距离无效。');let a=0;for(let i=0;i<n-d;i++)a+=bits[i]^bits[i+d];v=2*(a-(n-d)/2)/Math.sqrt(n-d);pair=normal(v);numeric={mismatches:a,pairs:n-d};}
    else if(method==='matrix-rank'){const N=Math.floor(n/1024),a=[0,0,0],prob=[.2888,.5776,.1336];check(N>0,'没有完整32×32矩阵。');for(let i=0;i<N;i++){const rows=new Uint32Array(32);for(let j=0;j<32;j++){let x=0;for(let k=0;k<32;k++)x=(x<<1)|bits[i*1024+j*32+k];rows[j]=x>>>0;}const r=rank(rows);a[r===32?0:r===31?1:2]++;}v=a.reduce((s,c,i)=>s+(c-N*prob[i])**2/(N*prob[i]),0);pair=chi(v,2);used=N*1024;numeric={matrices:N,counts:a,probabilities:prob};}
    else if(method==='cusum'){let sum=0,z=0;for(let i=0;i<n;i++){sum+=2*bits[p.reverse?n-1-i:i]-1;z=Math.max(z,Math.abs(sum));}let value=1;const cdf=x=>.5*math.erfc(-x/Math.SQRT2),sqrt=Math.sqrt(n);for(let k=Math.floor((-n/z+1)/4);k<=Math.floor((n/z-1)/4);k++)value-=cdf((4*k+1)*z/sqrt)-cdf((4*k-1)*z/sqrt);for(let k=Math.floor((-n/z-3)/4);k<=Math.floor((n/z-1)/4);k++)value+=cdf((4*k+3)*z/sqrt)-cdf((4*k+1)*z/sqrt);value=probability(value);v=z;pair={pValue:value,qValue:value};numeric={sum,maxAbsoluteSum:z};}
    else if(method==='approx-entropy'){const phi=m=>{let x=0;for(const c of counts(bits,m))if(c)x+=c/n*Math.log(c/n);return x;};const a=phi(p.m),b=phi(p.m+1);v=2*n*(Math.LN2-(a-b));pair=chi(Math.max(0,v),2**p.m);numeric={phiM:a,phiM1:b};}
    else if(method==='linear'){const m=p.m,N=Math.floor(n/m);check(N>0,'没有完整线性复杂度分块。');const a=Array(7).fill(0),prob=[.010417,.03125,.125,.5,.25,.0625,.020833],mean=m/2+(9+(-1)**(m+1))/36-(m/3+2/9)/2**m;for(let i=0;i<N;i++){const t=(-1)**m*(complexity(bits,i*m,m)-mean)+2/9;const bin=t<=-2.5?0:t<=-1.5?1:t<=-.5?2:t<=.5?3:t<=1.5?4:t<=2.5?5:6;a[bin]++;}v=a.reduce((s,c,i)=>s+(c-N*prob[i])**2/(N*prob[i]),0);pair=chi(v,6);used=N*m;numeric={blocks:N,counts:a,mean};}
    else if(method==='maurer'){const L=p.L,Q=p.Q,N=Math.floor(n/L),K=N-Q;check(L===7&&Q===1280&&K>0,'Maurer配置或样本不足。');const a=new Uint32Array(2**L);let sum=0;for(let i=1;i<=N;i++){let value=0;for(let j=0;j<L;j++)value=value*2+bits[(i-1)*L+j];if(i>Q)sum+=Math.log2(i-a[value]);a[value]=i;}const expected=6.1962507,variance=3.125,c=.7-.8/L+(4+32/L)*K**(-3/L)/15,sigma=c*Math.sqrt(variance/K);v=(sum/K-expected)/sigma;pair=normal(v);used=N*L;numeric={K,sum,average:sum/K,expected,sigma,correction:c};}
    else if(method==='dft'){check(n%2===0,'DFT需要偶数比特数，不会丢弃尾比特。');const threshold=Math.sqrt(2.995732274*n),N0=.95*n/2,N1=spectralCount(bits,threshold);v=(N1-N0)/Math.sqrt(.95*.05*n/3.8);pair=normal(v);numeric={threshold,expectedPeaks:N0,peaksBelow:N1,varianceDivisor:3.8};}
    else throw error('未知2026检测方法。');
    return {...pair,statistic:v,numeric,usedBits:used};
  }
  function runMethod(method,bits,parameters={}){check(names[method],'未知2026检测方法。');check(bits instanceof Uint8Array&&bits.length>0&&bits.length<=100000000&&!bits.some(b=>b!==0&&b!==1),'检测输入必须为0/1比特序列。');return calculate(method,bits,parameters);}
  function runSample(bits,n=bits.length){const cfg=configuration(n);check(bits instanceof Uint8Array&&bits.length===n&&!bits.some(b=>b!==0&&b!==1),'样本长度或比特值与标准档位不同。');return cfg.methods.map(d=>{try{const r=calculate(d.method,bits,d.parameters);return {...d,name:names[d.method],...r,status:r.pValue>=.01?'通过':'不通过',unusedBits:n-r.usedBits};}catch(e){return {...d,name:names[d.method],pValue:null,qValue:null,statistic:null,usedBits:0,unusedBits:n,status:'未完成',message:e.message};}});}
  function aggregate(entries){check(Array.isArray(entries)&&entries.length>0&&entries.length<=1000,'样本统计数量无效。');const histogram=Array(10).fill(0);let passed=0,eligible=0;const excluded=[];
    entries.forEach((e,i)=>{if(e.pValue===null||e.qValue===null){check(e.pValue===null&&e.qValue===null,'未完成项的P/Q值必须同时为空，类型不一致。');excluded.push(i+1);return;}check(typeof e.pValue==='number'&&typeof e.qValue==='number','P/Q值类型无效。');const p=probability(e.pValue),q=probability(e.qValue);eligible++;if(p>=.01)passed++;histogram[Math.min(9,Math.floor(q*10))]++;});
    const v=eligible?histogram.reduce((s,c)=>s+(c-eligible/10)**2/(eligible/10),0):null,pt=v===null?null:probability(math.regularizedGammaQ(4.5,v/2));
    const complete=entries.length===1000&&eligible===1000;return {count:entries.length,eligible,passed,failed:eligible-passed,excluded,histogram,chiSquare:v,uniformPValue:pt,requiredPasses:981,proportionPass:complete?passed>=981:null,uniformPass:complete?pt>=.0001:null,complete,status:complete?(passed>=981&&pt>=.0001?'通过':'不通过'):'未完成'};
  }
  const isFile=f=>f&&Number.isSafeInteger(f.size)&&f.size>=0&&typeof f.slice==='function';
  function plan(sizes,sampleBits,sampleCount=1000){const cfg=configuration(sampleBits);check(Array.isArray(sizes)&&sizes.length>0&&sizes.length<=MAX_FILES,'请选择1至1000个文件。');check(Number.isInteger(sampleCount)&&sampleCount>=1&&sampleCount<=1000,'样本组数必须为1至1000。');let total=0;const parts=sizes.map((size,index)=>{check(Number.isSafeInteger(size)&&size>0&&size<=math.MAX_FILE_BYTES,'每个文件必须非空且不超过2 GiB。');const start=total;total+=size;return {index,startByte:start,endByte:total,bytes:size};});const selectedBytes=sampleBits/8*sampleCount;check(total>=selectedBytes,`输入不足：需${sampleCount}组×${sampleBits}比特（${selectedBytes}字节），当前${total}字节。`);return {sampleBits,sampleCount,byteLength:total,sourceBits:total*8,selectedBits:selectedBytes*8,selectedBytes,unusedBits:(total-selectedBytes)*8,startBit:0,endBitExclusive:selectedBytes*8,parts,bitOrder:'MSB-first',formalSampleCount:cfg.sampleCount};}
  async function analyze(source,options={}){
    const files=Array.isArray(source)?source:isFile(source)?[source]:null;
    check(!files||files.every(isFile),'文件列表包含无效文件。');const bytes=files?null:new Uint8Array(math.toBytes(source));check(files||bytes.length<=math.MAX_MEMORY_BYTES,'内存输入超过64 MiB，请使用文件。');
    const p=plan(files?files.map(f=>f.size):[bytes.length],Number(options.sampleBits),options.sampleCount===undefined?1000:Number(options.sampleCount)),cfg=configuration(p.sampleBits),samples=[];let lastProgress=0;
    const active=()=>{if(options.cancelled?.())throw error('随机性检测已取消，未产生本次完整结论。','ABORT_ERR');};
    const read=async(start,end)=>{const chunk=new Uint8Array(end-start);if(bytes){chunk.set(bytes.subarray(start,end));return chunk;}for(const part of p.parts){if(part.endByte<=start||part.startByte>=end)continue;const a=Math.max(start,part.startByte),b=Math.min(end,part.endByte),data=new Uint8Array(await files[part.index].slice(a-part.startByte,b-part.startByte).arrayBuffer());active();check(data.length===b-a,'文件读取长度不一致，未补零。');chunk.set(data,a-start);}return chunk;};
    for(let i=0;i<p.sampleCount;i++){active();const start=i*p.sampleBits/8,raw=await read(start,start+p.sampleBits/8);active();const bits=bitsFromBytes(raw),rows=[];
      for(let j=0;j<cfg.methods.length;j++){active();const d=cfg.methods[j];try{const r=calculate(d.method,bits,d.parameters);rows.push({...d,name:names[d.method],...r,status:r.pValue>=.01?'通过':'不通过',unusedBits:p.sampleBits-r.usedBits});}catch(e){rows.push({...d,name:names[d.method],pValue:null,qValue:null,statistic:null,status:'未完成',message:e.message,usedBits:0,unusedBits:p.sampleBits});}
        if(Date.now()-lastProgress>=50||j===cfg.methods.length-1&&i===p.sampleCount-1){lastProgress=Date.now();options.progress?.((i+(j+1)/cfg.methods.length)/p.sampleCount,{sample:i+1,samples:p.sampleCount,method:d.id,message:`第${i+1}/${p.sampleCount}组，${names[d.method]}`});}}
      await new Promise(resolve=>setTimeout(resolve,0));
      samples.push({index:i+1,startBit:start*8,endBitExclusive:(start+p.sampleBits/8)*8,rows});}
    active();const rows=cfg.methods.map((d,j)=>({...d,name:names[d.method],...aggregate(samples.map(s=>s.rows[j]))}));
    return {schema:'oct.random-gb2026.v1',profile:cfg,plan:p,source:String(options.source||files?.map(f=>f.name||'未命名文件').join('；')||'页面输入'),sources:files?files.map(f=>({name:String(f.name||'未命名文件'),size:f.size,lastModified:Number.isSafeInteger(f.lastModified)?f.lastModified:0})):[],rows,samples,passCount:rows.filter(r=>r.status==='通过').length,insufficientCount:0,incompleteCount:rows.filter(r=>r.status==='未完成').length,complete:rows.every(r=>r.complete),overall:rows.every(r=>r.status==='通过'),
      note:`按${STANDARD}附录A和第6章计算。少于1000组仅显示计算结果，不形成完整样本集结论。文件按选择顺序连续读取；分组本身不证明样本独立性。统计通过不等于随机源安全认证。`,analyzedAt:new Date().toISOString()};
  }
  function validateResult(a){
    const allowed=['schema','profile','plan','source','sources','rows','samples','passCount','insufficientCount','incompleteCount','complete','overall','note','analyzedAt','execution','elapsedMs'];
    check(a&&typeof a==='object'&&Object.keys(a).every(k=>allowed.includes(k))&&a.schema==='oct.random-gb2026.v1','工作区新版随机性报告字段无效。');
    const p=a.plan,cfg=configuration(p?.sampleBits);check(JSON.stringify(a.profile)===JSON.stringify(cfg),'工作区标准配置与正式参数不符。');
    check(Array.isArray(p.parts),'工作区文件分组计划缺失。');const expectedPlan=plan(p.parts.map(f=>f.bytes),p.sampleBits,p.sampleCount);check(JSON.stringify(p)===JSON.stringify(expectedPlan),'工作区文件范围或组数不一致。');
    check(typeof a.source==='string'&&typeof a.note==='string'&&typeof a.analyzedAt==='string'&&Number.isFinite(Date.parse(a.analyzedAt)),'工作区来源或时间无效。');
    check(Array.isArray(a.sources)&&(a.sources.length===0||a.sources.length===p.parts.length)&&a.sources.every((s,i)=>s&&Object.keys(s).every(k=>['name','size','lastModified'].includes(k))&&typeof s.name==='string'&&s.size===p.parts[i].bytes&&Number.isSafeInteger(s.lastModified)),'工作区文件来源与读取范围不一致。');
    check(Array.isArray(a.samples)&&a.samples.length===p.sampleCount&&Array.isArray(a.rows)&&a.rows.length===cfg.methods.length,'工作区样本或统计子项缺失。');
    a.samples.forEach((s,i)=>{check(s&&Object.keys(s).every(k=>['index','startBit','endBitExclusive','rows'].includes(k))&&s.index===i+1&&s.startBit===i*p.sampleBits&&s.endBitExclusive===(i+1)*p.sampleBits&&Array.isArray(s.rows)&&s.rows.length===cfg.methods.length,'工作区样本编号或范围无效。');
      s.rows.forEach((r,j)=>{const d=cfg.methods[j];check(r&&Object.keys(r).every(k=>['id','method','parameters','name','pValue','qValue','statistic','numeric','usedBits','unusedBits','reason','status','message'].includes(k))&&r.id===d.id&&r.method===d.method&&r.name===names[d.method]&&JSON.stringify(r.parameters)===JSON.stringify(d.parameters),'工作区样本方法或参数不一致。');
        check(Number.isInteger(r.usedBits)&&r.usedBits>=0&&r.usedBits<=p.sampleBits&&r.unusedBits===p.sampleBits-r.usedBits,'工作区实际检测范围无效。');
        if(r.pValue===null||r.qValue===null)check(r.pValue===null&&r.qValue===null&&r.statistic===null&&r.status==='未完成'&&r.usedBits===0&&typeof r.message==='string','工作区未完成项状态不一致。');
        else{probability(r.pValue);probability(r.qValue);check(r.status===(r.pValue>=.01?'通过':'不通过')&&(Number.isFinite(r.statistic)||r.numeric?.degenerate===true&&r.statistic===null),'工作区P/Q状态无效。');}
      });
    });
    const rows=cfg.methods.map((d,j)=>({...d,name:names[d.method],...aggregate(a.samples.map(s=>s.rows[j]))}));check(JSON.stringify(rows)===JSON.stringify(a.rows),'工作区汇总与逐样本P/Q不一致。');
    check(a.passCount===rows.filter(r=>r.status==='通过').length&&a.insufficientCount===0&&a.incompleteCount===rows.filter(r=>r.status==='未完成').length&&a.complete===rows.every(r=>r.complete)&&a.overall===rows.every(r=>r.status==='通过'),'工作区总体结论与统计项不一致。');
    if(a.execution!==undefined)check(a.execution==='worker-gb2026-streamed-samples','工作区执行方式无效。');if(a.elapsedMs!==undefined)check(Number.isFinite(a.elapsedMs)&&a.elapsedMs>=0,'工作区耗时无效。');return true;
  }
  scope.WorkspaceRandomGB2026Core=Object.freeze({STANDARD,VERSION,LENGTHS,SAMPLE_COUNT,MAX_FILES,configuration,bitsFromBytes,runMethod,runSample,aggregate,plan,analyze,spectralLarge,validateResult});
})(globalThis);
