/* Existing pages and existing comparison panel. No extra result dashboard. */
(() => {
  'use strict';
  const P = globalThis.WorkspaceParameterTools, U = globalThis.WorkspaceCryptoContractUi;
  if (!P || !U) throw Error('派生参数或字节适配器未加载。');
  const ids = new Set(['prf','kdf','password-kdf']);
  const mathIds = new Set(P.math?.ids || []);
  // These producers return labelled integer/point reports, never byte buffers.
  const reportFields = fields => fields.map(f => f.id === 'result' && f.output
    ? {...f, segments:['字符串'], active:'字符串', help:'文本运算报告；整数的十六进制记法不是固定宽度字节编码。复制、暂存和比对使用报告原文。'} : f);
  const revisions=new WeakMap(), serial=new Map(), pendingComparisons=new WeakMap();
  const page = id => document.querySelector(`.tool-page[data-tool-id="${id}"]`);
  const field = (p,id) => p?.querySelector(`[data-field-id="${id}"]`);
  const control = f => f?.querySelector('textarea,input:not([type=file]),select');
  const error = (message,fieldId) => Object.assign(Error(message),{fieldId});
  const algorithmFor = id => activeOption('algorithm') || ({prf:'TLS-PRF-SHA256',kdf:'HKDF-SHA256','password-kdf':'PBKDF2-HMAC-SHA256'})[id];
  function expectedSnapshot(p) {
    const panel = p?.querySelector('.wp-compare-panel');
    if (!panel) throw error('预期结果比较器未就绪，未执行校验。','result');
    const value = selector => panel.querySelector(selector)?.value || '';
    const checked = selector => panel.querySelector(selector)?.checked === true;
    return { panel, expected:value('[data-wp-expected]'), expectedFormat:value('[data-wp-expected-format]') || 'hex',
      expectedProvided:checked('[data-wp-expected-empty]'), mode:value('[data-wp-compare-mode]') || 'bytes-detail', output:value('[data-wp-compare-output]') || 'result' };
  }
  function expectation(p) {
    const captured = expectedSnapshot(p);
    if (captured.output !== 'result') throw error('主校验仅比较本页派生结果，请在比较器中选择派生结果字段。','result');
    if (captured.expected === '' && !captured.expectedProvided) {
      captured.panel.open = true;captured.panel.querySelector('[data-wp-expected]')?.focus();
      throw error('请在“预期结果比对”中填写独立期望值；未把重新计算当成校验。','result');
    }
    const check = () => {
      const now = expectedSnapshot(p);
      if (Object.keys(captured).some(k=>captured[k]!==now[k])) throw Object.assign(Error('期望值或比对配置已变化，未采用旧校验结论。'),{name:'AbortError'});
    };
    return {captured,check};
  }
  async function compareComputed(bytes,expected,format,current) {
    const B = globalThis.WorkspaceByteComparison;
    if (!B?.compare) throw error('字节比较模块未就绪。','result');
    if (['bytes-detail','hex','base64'].includes(expected.mode)) {
      const ef = expected.mode === 'bytes-detail' ? expected.expectedFormat : expected.mode;
      return B.compare({actual:bytesToHex(bytes),actualFormat:'hex',actualProvided:true,
        expected:expected.expected,expectedFormat:ef,expectedProvided:expected.expectedProvided},
        {cancelled:()=>{current();return false;}});
    }
    if (!['text-exact','text-space'].includes(expected.mode)) throw error('比对方式无效。','result');
    let text;
    try {text=encodeBytes(bytes,format);} catch(e) {if(e.code!=='LOSSY_TEXT')throw e;text=bytesToHex(bytes);}
    const compare = globalThis.WorkspaceProductivity?.compareValues;
    if (!compare) throw error('文本比较模块未就绪。','result');
    return compare(text,expected.expected,expected.mode);
  }
  async function compute(id,action) {
    const trace = typeof cryptoLearningContext === "function" ? cryptoLearningContext([id]) : null;
    if (!['derive','verify'].includes(action)) throw error('派生页操作无效。','result');
    const p=page(id),algorithm=algorithmFor(id),s=P.spec(id,algorithm),format=getActiveSegment(fieldById('result'))||'十六进制';
    const expected=action==='verify'?expectation(p):null;
    const owns=U.begin(id,s.inputs,['result']),revision=revisions.get(p)||0,job=(serial.get(id)||0)+1;serial.set(id,job);
    const current=()=>{owns();if((revisions.get(p)||0)!==revision||serial.get(id)!==job)throw Object.assign(Error('输入或页面已变化，未采用旧任务。'),{name:'AbortError'});expected?.check();if(format!==(getActiveSegment(fieldById('result'))||'十六进制'))throw Object.assign(Error('结果显示格式已变化，请重新执行。'),{name:'AbortError'});};
    const values={},options={};
    for(const name of s.options) options[name]=fieldValue(name);
    // Fixed PRF length and IKE label are deliberately not read.
    for(const name of s.inputs){values[name]=await U.read(id,name);current();}
    if(s.kind==='pkcs12'&&(getActiveSegment(fieldById('key'))||'').includes('字符串')) {
      const text=globalThis.WorkspaceCorrectness.utf8(values.key);
      values.key=pkcs12PasswordBytes(text,'字符串');
    }
    const bytes=await P.execute(id,algorithm,values,options,current,trace);current();
    const compared=expected?await compareComputed(bytes,expected.captured,format,current):null;current();
    const result=U.encodedResults(id,{result:bytes},current);
    if(typeof activeOperation!=='undefined'&&activeOperation)activeOperation.resultCompleted=true;
    const complete={...result,statusType:compared&&!compared.equal?'error':'success',
      statusMessage:`${algorithm} · ${bytes.length}字节 · ${compared?(compared.equal?'与独立期望值一致':`与期望值不一致，首个差异${compared.unit==='字符'?'位置':'偏移'} ${compared.firstDifference}`):'派生完成（未执行期望值比对）'}${s.kind==='pkcs12'?` · 用途ID=${options.pkcs12Purpose||1}`:''}${result.displayFallback?' · 二进制结果已按Hex保留':''}。`,comparison:compared};
    if(expected)pendingComparisons.set(complete,{p,expected,compared,stillOwned:()=>{
      owns();if((revisions.get(p)||0)!==revision||serial.get(id)!==job)throw Object.assign(Error('派生材料或任务已变化，未写回旧比对结论。'),{name:'AbortError'});
    }});
    return complete;
  }
  const wp=globalThis.WorkspaceProductivity;
  if(wp){
    const previousAfter=wp.afterIntegratedResult;
    wp.afterIntegratedResult=async function(id,result,...rest){
      if(previousAfter)await previousAfter.call(this,id,result,...rest);
      const record=result&&pendingComparisons.get(result);if(!record)return;
      pendingComparisons.delete(result);if(!record.p.isConnected||page(id)!==record.p)return;
      try{record.stillOwned();record.expected.check();}catch{return;}
      const panel=record.expected.captured.panel,status=panel.querySelector('[data-wp-compare-result]'),r=record.compared;
      if(status){status.dataset.state=r.equal?'success':'error';status.dataset.historical='false';status.textContent=r.equal?`本次派生与独立期望值一致：${r.actualLength}${r.unit}。`:`本次派生与期望值不一致：实际${r.actualLength}${r.unit}，预期${r.expectedLength}${r.unit}，首个差异偏移${r.firstDifference}。`;}
      const detail=panel.querySelector('[data-wp-byte-detail]');
      if(detail){detail.hidden=!r.context;if(r.context)detail.textContent=r.context.map(x=>`${x.offset}: ${x.actual===null?'--':x.actual.toString(16).padStart(2,'0')} / ${x.expected===null?'--':x.expected.toString(16).padStart(2,'0')}`).join('\n');}
    };
  }
  const oldCompute = computeToolResult;
  computeToolResult = async function(id,action,...rest) {
    if(mathIds.has(id)){
      try{return P.math.compute(id,action);}catch(e){
        const f=field(page(id),e.fieldId);if(f&&typeof setFieldError==='function')setFieldError(f,e.message);throw e;
      }
    }
    if(!ids.has(id))return oldCompute.call(this,id,action,...rest);
    try{return await compute(id,action);}catch(e){
      if(e.name!=='AbortError'&&typeof setFieldError==='function'){const f=field(page(id),e.fieldId);if(f){setFieldError(f,e.message);f.closest('details')?.setAttribute('open','');}}
      throw e;
    }
  };
  const oldValidate = validateGenericTool;
  validateGenericTool = function(config,action,id,...rest) {
    if(mathIds.has(id)&&!['clear','clean'].includes(action)){
      config.fields.filter(f=>!f.output).forEach(f=>{const el=field(page(id),f.id);if(el&&typeof clearFieldError==='function')clearFieldError(el);});
      try{P.math.validate(id,action);return [];}catch(e){const f=field(page(id),e.fieldId);if(f&&typeof setFieldError==='function')setFieldError(f,e.message);return [e.message];}
    }
    if(!ids.has(id)||!['derive','verify'].includes(action))return oldValidate.call(this,config,action,id,...rest);
    let s;try{s=P.spec(id,algorithmFor(id));}catch(e){return [e.message];}
    return oldValidate.call(this,{...config,fields:config.fields.map(f=>s.inputs.includes(f.id)?f:{...f,required:false})},action,id,...rest);
  };
  const oldConfig = toolConfigFor;
  toolConfigFor = id => {
    const c=oldConfig(id);
    if(mathIds.has(id)&&c)return {...c,fields:reportFields(c.fields),options:c.options.map(o=>o.id==='numberBase'?{...o,label:'批量设置输入进制'}:o),help:[...(c.help||[]),
      id==='logic'?'NOT不使用B；移位位数为0–65536。负数按无限位二进制补码运算，结果显示有符号整数。':
      id==='point-op'?'点加Q使用Hex点编码；点乘k可选十进制或Hex。0倍及群阶倍返回无穷远点。':
      '以各字段进制为准；批量进制切换只改变解释方式，不改写文本。支持负数和±0x前缀；整数除法向零截断。']};
    if(!ids.has(id)||!c)return c;
    const out={...c,options:c.options.map(o=>({...o})),fields:c.fields.map(f=>({...f})),help:[...(c.help||[])]};
    if(id==='prf')out.options=out.options.map(o=>o.id==='algorithm'?{...o,values:[...new Set([...o.values,'IKEv2-PRF+-SHA1','IKEv2-PRF+-SHA256','IKEv2-PRF+-SHA384'])]}:o);
    if(id==='password-kdf')out.fields.push(selectField('pkcs12Purpose','PKCS#12派生用途',['1','2','3'],'1','1=加密Key；2=IV；3=MAC Key。口令字符串按UTF-16BE及结尾00 00处理。'));
    out.help.push('“校验”读取本页既有“预期结果比对”中的独立期望值；未填写不视为校验完成。');
    return out;
  };
  const stateFor=id=>{const f=formStateFor(id);return f.parameterTools ||= {};};
  const setText=(e,t)=>{if(e&&e.textContent!==t)e.textContent=t;};
  let queued=false;
  function enhance() {
    queued=false;
    // Old retained tabs may still have Hex/Base64 selected. Correct metadata
    // without decoding/re-encoding the already generated report or its zeros.
    for(const id of mathIds){
      const f=field(page(id),'result');if(!f)continue;
      let changed=false;
      for(const button of f.querySelectorAll('.segment'))if(button.textContent.trim()!=='字符串'){button.remove();changed=true;}
      if(f.querySelector('.segment')&&getActiveSegment(f)!=='字符串'){setFieldSegmentActive(f,'字符串');changed=true;}
      if(changed){rememberFieldState(f,id);wp?.scheduleFieldInspection?.(f,0);}
    }
    for(const id of mathIds){
      const p=page(id);if(!p)continue;const m=stateFor(id),base=activeOption('numberBase'),op=activeOption('operation')||P.math.operations[id][0];
      if(['big-number','mod'].includes(id)&&['十进制','十六进制'].includes(base)){
        if(m.mathBase!==undefined&&m.mathBase!==base)for(const name of ['numberA','numberB','exponent','modulus']){const f=field(p,name);if(f){setFieldSegmentActive(f,base);rememberFieldState(f,id);}}
        m.mathBase=base;
      }
      for(const [name,used] of id==='logic'?[['numberB',op!=='NOT A']]:id==='mod'?[['exponent',op==='A^E mod N']]:id==='point-op'?[['pointQ',['点加','点乘'].includes(op)]]:[]){
        const f=field(p,name);if(f&&f.hidden===used)f.hidden=!used;
      }
    }
    for(const id of ids){
      const p=page(id);if(!p)continue;p.classList.add('parameter-tools-page');
      const algorithm=algorithmFor(id),m=stateFor(id);let s;try{s=P.spec(id,algorithm);}catch{continue;}
      const length=control(field(p,'length'));
      if(length){
        if(s.fixed){
          if(!m.fixed){m.variableLength=length.value;m.fixed=true;}
          if(length.value!==String(s.fixed)){length.value=String(s.fixed);rememberFieldState(field(p,'length'),id);}
          length.readOnly=true;
        }else{
          length.readOnly=false;
          if(m.fixed){length.value=m.variableLength??String(s.maximum||32);m.fixed=false;rememberFieldState(field(p,'length'),id);}
          if(id==='password-kdf'&&m.algorithm!==algorithm&&!m.lengthEdited){length.value=String(s.maximum||32);rememberFieldState(field(p,'length'),id);}
        }
      }
      m.algorithm=algorithm;
      for(const o of field(p,'pkcs12Purpose')?.querySelectorAll('option')||[]){const value=o.value,label=({'1':'1 · 加密密钥','2':'2 · IV','3':'3 · MAC密钥'})[value];if(label){o.value=value;setText(o,label);}}
      for(const name of ['label','salt','info','iterations','pkcs12Purpose']){
        const f=field(p,name);if(!f)continue;
        const show=s.inputs.includes(name)||s.options.includes(name);if(f.hidden===show)f.hidden=!show;
        if(!show&&f.querySelector('.field-help.error'))clearFieldError(f);
      }
      const lf=field(p,'length'),help=lf?.querySelector('.field-help');
      const text=s.fixed?`本配置固定输出${s.fixed}字节；变长材料使用prf+。`:s.maximum?`本配置最多${s.maximum}字节；手工输入不会自动截断。`:'输出长度按字节填写，未自动截断或补齐。';
      if(help&&!help.classList.contains('error')){help.dataset.defaultHelp=text;setText(help,text);}
    }
  }
  const schedule=()=>{if(!queued){queued=true;queueMicrotask(enhance);}};
  document.addEventListener('input',e=>{const p=e.target.closest?.('.tool-page');if(!ids.has(p?.dataset.toolId))return;
    revisions.set(p,(revisions.get(p)||0)+1);
    if(e.target.closest('[data-field-id="length"]')&&!e.target.readOnly)stateFor(p.dataset.toolId).lengthEdited=true;
  },true);
  document.addEventListener('change',e=>{const p=e.target.closest?.('.tool-page');if(ids.has(p?.dataset.toolId))revisions.set(p,(revisions.get(p)||0)+1);schedule();});document.addEventListener('click',e=>{const p=e.target.closest?.('.tool-page');if(ids.has(p?.dataset.toolId)&&e.target.closest?.('.segment'))revisions.set(p,(revisions.get(p)||0)+1);schedule();});
  const root=document.getElementById('content');if(root)new MutationObserver(records=>{for(const r of records)for(const n of r.removedNodes){if(n.nodeType!==1)continue;for(const id of ids)if(n.matches?.(`.tool-page[data-tool-id="${id}"]`)||n.querySelector?.(`.tool-page[data-tool-id="${id}"]`))serial.set(id,(serial.get(id)||0)+1);}schedule();}).observe(root,{childList:true,subtree:true});
  globalThis.WorkspaceParameterToolsUi=Object.freeze({compute,compareComputed,expectedSnapshot,enhance});
  enhance();
})();
