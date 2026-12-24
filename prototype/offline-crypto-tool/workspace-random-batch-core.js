/* Equal-length, non-overlapping sample diagnostics over the existing tests.
 * P-value channels stay separate. NIST SP 800-22r1a 4.2 is the aggregation
 * reference, NOT a claim of GB/T 32915-2026 or whole-suite conformance. */
((scope) => {
  'use strict';
  const full = scope.WorkspaceRandomFullCore, screening = scope.WorkspaceRandomCore;
  if (!full?.subtestIds || !screening) throw Error('随机数批量检测依赖未加载。');
  const MAX_SAMPLES = 1000, MAX_TOTAL_BITS = 64 * 1024 * 1024;
  const ALPHA = 0.01, UNIFORM_ALPHA = 0.0001, MIN_UNIFORM_SAMPLES = 55;
  const PROFILE = Object.freeze({id:'oct-random-diagnostic-20260916-v2',alpha:ALPHA,uniformAlpha:UNIFORM_ALPHA,
    uniformBins:10,minimumUniformSamples:MIN_UNIFORM_SAMPLES,proportionSigma:3,
    aggregationReference:'NIST SP 800-22r1a 4.2',standardConformance:'not-assessed',
    independence:'Not established by splitting one input; user must assess the sample source.'});
  const error = (message, code='RANDOM_BATCH_INVALID') => Object.assign(Error(message),{code});
  const check = (condition, message) => { if (!condition) throw error(message); };
  function plan(byteLength, sampleBits, sampleCount) {
    check(Number.isSafeInteger(byteLength) && byteLength > 0 && byteLength <= full.MAX_FILE_BYTES,'随机数输入须为非空且不超过2 GiB。');
    const bits = full.positiveInteger(sampleBits,'每组比特数（批量模式不能选择全部）',full.MAX_SAMPLE_BITS);
    const count = full.positiveInteger(sampleCount,'样本组数',MAX_SAMPLES);
    check(count >= 2,'批量模式至少需要2组样本。');
    const selectedBits = bits * count, sourceBits = byteLength * 8;
    check(Number.isSafeInteger(selectedBits) && selectedBits <= MAX_TOTAL_BITS,'本批所选样本总量超过64 Mi比特，未减少组数或截断样本。');
    check(selectedBits <= sourceBits,`输入只有${sourceBits}比特，不足${count}组×${bits}比特；未缩短样本或补零。`);
    return Object.freeze({byteLength,sourceBits,sampleBits:bits,sampleCount:count,selectedBits,startBit:0,endBitExclusive:selectedBits,
      unusedBits:sourceBits-selectedBits,unusedCompleteSamples:Math.floor((sourceBits-selectedBits)/bits),
      trailingBits:sourceBits%bits,bitOrder:'MSB-first',readScope:'selected-bit-range-only'});
  }
  function sliceBits(bytes, startBit, length) {
    check(bytes instanceof Uint8Array,'样本字节类型无效。');
    check(Number.isSafeInteger(startBit) && startBit >= 0 && Number.isSafeInteger(length) && length >= 1 && length <= full.MAX_SAMPLE_BITS && startBit + length <= bytes.length * 8,'分组比特范围无效，不接受截断或补零。');
    const bits = new Uint8Array(length);
    for (let i=0;i<length;i++) bits[i]=(bytes[(startBit+i)>>>3] >>> (7-((startBit+i)&7))) & 1;
    return bits;
  }
  function aggregateValues(entries) {
    check(Array.isArray(entries) && entries.length >= 1 && entries.length <= MAX_SAMPLES,'批量P值条目数量无效。');
    const histogram=Array(10).fill(0),excluded=[],valid=[],seen=new Set();
    for (const entry of entries) {
      check(Number.isSafeInteger(entry?.sample) && entry.sample > 0 && !seen.has(entry.sample),'样本编号无效或重复。'); seen.add(entry.sample);
      if (entry.reason) { excluded.push({sample:entry.sample,reason:String(entry.reason)}); continue; }
      check(typeof entry.value==='number' && Number.isFinite(entry.value) && entry.value>=0 && entry.value<=1,'有效P值必须为[0,1]内有限数值；不能将null或字符串当作0。');
      valid.push(entry.value);histogram[Math.min(9,Math.floor(entry.value*10))]++;
    }
    const n=valid.length,passed=valid.filter(p=>p>=ALPHA).length;
    const proportion=n ? passed/n : null;
    const lowerBound=n ? Math.max(0,1-ALPHA-3*Math.sqrt(ALPHA*(1-ALPHA)/n)) : null;
    let chiSquare=null,uniformPValue=null,uniformStatus='insufficient';
    if(n>=MIN_UNIFORM_SAMPLES) {
      chiSquare=histogram.reduce((sum,c)=>sum+(c-n/10)**2/(n/10),0);
      const p=screening.regularizedGammaQ(4.5,chiSquare/2);
      if(Number.isFinite(p)&&p>=0&&p<=1){uniformPValue=p;uniformStatus=p>=UNIFORM_ALPHA?'pass':'fail';}
      else uniformStatus='uncompleted';
    }
    const proportionPass=n ? proportion>=lowerBound : null;
    const statisticalStatus=proportionPass===false || uniformStatus==='fail' ? 'fail' :
      uniformStatus==='uncompleted' ? 'uncompleted' : n<MIN_UNIFORM_SAMPLES ? 'insufficient' : 'pass';
    return {count:entries.length,eligible:n,passed,failed:n-passed,excluded,proportion,lowerBound,proportionPass,
      histogram,chiSquare,uniformPValue,uniformStatus,statisticalStatus,
      complete:excluded.length===0 && n>=MIN_UNIFORM_SAMPLES && uniformStatus!=='uncompleted'};
  }
  function summarize(samples, options) {
    const methods=full.selectedMethods(options.methods),p=plan(options.byteLength,options.sampleBits,options.sampleCount);
    check(Array.isArray(samples) && samples.length===p.sampleCount,'样本组数与计划不一致，未生成完整结论。');
    const groups=new Map();
    for (const methodId of methods) {
      const parameters=full.methodParameters(methodId,p.sampleBits);
      for (const subtest of full.subtestIds(methodId)) groups.set(methodId+'/'+subtest,{methodId,subtest,parameters,entries:[]});
    }
    samples.forEach((sample,index)=>{
      check(sample?.index===index+1 && sample.startBit===index*p.sampleBits && sample.endBitExclusive===(index+1)*p.sampleBits,'样本编号或分组范围错位。');
      check(Array.isArray(sample.rows) && sample.rows.length===methods.length,'样本检测项缺失或重复。');
      sample.rows.forEach((row,i)=>{
        const methodId=methods[i],keys=full.subtestIds(methodId);
        check(row?.methodId===methodId && row.alpha===ALPHA && row.sampling?.inputBits===p.sampleBits,'样本方法、显著性或输入长度不匹配。');
        check(JSON.stringify(row.parameters)===JSON.stringify(full.methodParameters(methodId,p.sampleBits)),'样本参数不一致，未混合统计。');
        check(Array.isArray(row.channels) && row.channels.length===keys.length,'检测子项P值不完整，未使用最小P值替代。');
        row.channels.forEach((channel,j)=>{
          check(channel.id===keys[j],'检测子项顺序或标识不一致。');
          const reason=row.sampling.resourceLimited ? '超出本项完整计算资源上限；未截取样本或产生P值' : row.sampling.resourceTruncated ? '本项因资源上限只使用所选样本的一部分' :
            channel.status==='insufficient' ? '样本或适用条件不足' : channel.status==='uncompleted' ? '数值计算未完成' : null;
          if(!reason)check(channel.status==='pass'||channel.status==='fail','未知检测子项状态。');
          groups.get(methodId+'/'+channel.id).entries.push({sample:sample.index,value:channel.value,reason});
        });
      });
    });
    const channels=[...groups.values()].map(({entries,...g})=>({...g,...aggregateValues(entries)}));
    const rows=methods.map(methodId=>{
      const definition=full.METHODS.find(m=>m.id===methodId),parts=channels.filter(g=>g.methodId===methodId);
      const failed=parts.some(c=>c.statisticalStatus==='fail'),insufficient=parts.some(c=>c.statisticalStatus==='insufficient');
      const complete=parts.every(c=>c.complete);
      return {methodId,code:definition.code,name:definition.title,pValue:null,
        statistic:`${parts.length}个独立统计子项，${p.sampleCount}组样本`,
        status:failed?'不通过':insufficient?'样本不足':!complete?'未完成':'通过',
        message:'按子项分别汇总通过比例与P值分布；没有把多个P值的最小值当作均匀分布样本。',channels:parts};
    });
    return {schema:'oct.random-batch.v1',profile:PROFILE,plan:p,source:String(options.source||'页面输入'),methods,
      byteLength:p.byteLength,bitLength:p.sourceBits,usedBitLength:p.selectedBits,sourceKind:options.sourceKind||'memory',
      rows,channels,samples,passCount:rows.filter(r=>r.status==='通过').length,
      insufficientCount:rows.filter(r=>r.status==='样本不足').length,incompleteCount:rows.filter(r=>r.status==='未完成').length,
      complete:channels.every(c=>c.complete),overall:rows.every(r=>r.status==='通过'),
      note:'连续分组不证明组间独立性；结果仅为选定参数下的批量统计诊断。未覆盖比特、适用条件不足和资源截取逐项保留，不等于GB/T 32915-2026或完整NIST合格结论。'};
  }
  async function analyze(source, options={}) {
    const file=source && typeof source.slice==='function' && Number.isSafeInteger(source.size);
    const inputBytes=file?null:screening.toBytes(source);
    check(file || inputBytes.length<=full.MAX_MEMORY_BYTES,'内存输入超过64 MiB，请使用文件。');
    const p=plan(file?source.size:inputBytes.length,options.sampleBits,options.sampleCount),methods=full.selectedMethods(options.methods);
    // Later samples must belong to the same input as the first. Copy only the
    // selected range (at most 8 MiB), before any callback or await. Blob/File
    // inputs keep their bounded slice reader rather than becoming whole-file reads.
    const bytes=file?null:new Uint8Array(inputBytes.subarray(0,Math.ceil(p.selectedBits/8)));
    const sourceName=String((file?source.name:options.source)||'页面输入');
    const active=()=>{if(options.cancelled?.())throw error('批量检测已取消，未产生本次完整结果。','ABORT_ERR');};
    const samples=[];
    active();
    for(let i=0;i<p.sampleCount;i++) {
      const startBit=i*p.sampleBits,endBitExclusive=startBit+p.sampleBits;
      let bits;
      if(file) {
        const startByte=Math.floor(startBit/8),endByte=Math.ceil(endBitExclusive/8);
        const chunk=new Uint8Array(await source.slice(startByte,endByte).arrayBuffer()); active();
        check(chunk.length===endByte-startByte,'文件读取长度不一致，未补齐或继续统计。');
        bits=sliceBits(chunk,startBit%8,p.sampleBits);
      } else bits=sliceBits(bytes,startBit,p.sampleBits);
      const rows=[];
      for(let j=0;j<methods.length;j++) {
        active();rows.push(full.runRandomTest(methods[j],bits));
        options.progress?.((i+(j+1)/methods.length)/p.sampleCount,{stage:'batch',sample:i+1,samples:p.sampleCount,method:methods[j],message:`正在检测第${i+1}/${p.sampleCount}组，第${j+1}/${methods.length}项`});
        await new Promise(resolve=>setTimeout(resolve,0));active();
      }
      samples.push({index:i+1,startBit,endBitExclusive,rows});
    }
    active();return summarize(samples,{...p,methods,source:sourceName,sourceKind:file?'file':'memory'});
  }
  scope.WorkspaceRandomBatchCore=Object.freeze({PROFILE,MAX_SAMPLES,MAX_TOTAL_BITS,plan,sliceBits,aggregateValues,summarize,analyze});
})(globalThis);
