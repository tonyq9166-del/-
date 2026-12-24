/* Explicit, reviewed input mappings. Examples never compute or replace saved results. */
(() => {
  'use strict';
  const hex=(value)=>({value,active:'十六进制'}),text=value=>({value,active:'字符串'});
  const examples=[
    {id:'sm3-abc',pageId:'hash-algo',title:'SM3：abc',action:'计算哈希',options:{algorithm:'SM3',saltMode:'不使用',hashKeyPresence:'输入Key'},fields:{input:text('abc'),key:hex(''),salt:hex(''),iterations:{value:'1',active:'十进制'}},expected:'66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0',reference:'SM3 公开 abc 测试向量'},
    {id:'hmac-rfc4231',pageId:'hash-algo',title:'HMAC-SHA-256：Hi There',action:'计算 HMAC',options:{algorithm:'SHA-256',saltMode:'不使用',hashKeyPresence:'输入Key'},fields:{input:text('Hi There'),key:hex('0b'.repeat(20)),salt:hex(''),iterations:{value:'1',active:'十进制'}},expected:'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7',reference:'RFC 4231，第 1 个测试向量'},
    {id:'aes-single-block',pageId:'block-cipher',title:'AES-128：单分组',action:'加密',options:{algorithm:'AES',mode:'ECB',padding:'NoPadding'},fields:{plaintext:hex('00112233445566778899aabbccddeeff'),key:hex('000102030405060708090a0b0c0d0e0f'),iv:hex('')},expected:'69c4e0d86a7b0430d8cdb78070b4c55a',reference:'FIPS 197，AES-128 公开单分组向量'},
    {id:'sm4-ccm-rfc8998',pageId:'ccm',title:'SM4-CCM：认证加密',action:'加密',options:{algorithm:'SM4',tagLength:'16'},fields:{plaintext:hex('AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDDEEEEEEEEEEEEEEEEFFFFFFFFFFFFFFFFEEEEEEEEEEEEEEEEAAAAAAAAAAAAAAAA'),key:hex('0123456789ABCDEFFEDCBA9876543210'),nonce:hex('00001234567800000000ABCD'),aad:hex('FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2')},expected:'密文：48AF93501FA62ADBCD414CCE6034D895DDA1BF8F132F042098661572E7483094FD12E518CE062C98ACEE28D95DF4416BED31A2F04476C18BB40C84A74B97DC5B；Tag：16842D4FA186F56AB33256971FA110F4',reference:'RFC 8998，附录 A.2'},
    {id:'mod-inverse',pageId:'mod',title:'模逆：3 在模 11 下的逆元',action:'计算',options:{operation:'求逆',numberBase:'十进制'},fields:{numberA:{value:'3',active:'十进制'},modulus:{value:'11',active:'十进制'},exponent:{value:'',active:'十进制'}},expected:'4；回代 3 × 4 mod 11 = 1',reference:'教学整数示例，可直接回代'},
  ];
  const freeze=value=>{if(value&&typeof value==='object'){Object.values(value).forEach(freeze);Object.freeze(value);}return value;};freeze(examples);
  function apply(pageId,id){
    const example=examples.find(e=>e.id===id&&e.pageId===pageId);
    const page=document.querySelector('.tool-page[data-tool-id]');
    if(!example||state.activePage!==pageId||page?.dataset.toolId!==pageId)throw Error('示例与当前页面不匹配，未改动输入。');
    if(typeof activeOperation!=='undefined'&&activeOperation)throw Error('请先结束当前计算，再填入示例。');
    if((pendingFileReadPages.get(pageId)||0)>0)throw Error('文件正在读取，请完成后再填入示例。');
    const fields=[],options=[];
    // Resolve every destination and supported format before the first write.
    for(const [key,value]of Object.entries(example.fields)){
      const group=page.querySelector(`[data-field-id="${CSS.escape(key)}"]`),control=group&&getFieldControl(group);
      const formats=[...(group?.querySelectorAll('.segment')||[])].map(n=>n.textContent.trim());
      const declared=toolConfigFor(pageId)?.fields?.find(f=>f.id===key)?.segments||[];
      const supported=formats.includes(value.active)||!formats.length&&declared.includes(value.active)&&getActiveSegment(group)===value.active;
      if(!group||!control||control.type==='file'||!supported)throw Error(`示例字段或格式不匹配：${key}。未改动输入。`);
      fields.push({key,value,group,control});
    }
    for(const [key,value]of Object.entries(example.options)){
      const group=page.querySelector(`[data-option-id="${CSS.escape(key)}"]`),select=group?.querySelector('select'),segments=[...(group?.querySelectorAll('.segment')||[])];
      const supported=pageId==='block-cipher'&&key==='padding'?[...blockCipherPaddingOptions]:select?[...select.options].map(n=>n.value):segments.map(n=>n.textContent.trim());
      if(!group||!supported.includes(value))throw Error(`示例选项不匹配：${key}。未改动输入。`);
      options.push({key,value,group,select,segments,supported});
    }
    rememberCurrentFormState(pageId);
    const form=formStateFor(pageId);
    for(const target of options){
      if(target.select){if(pageId==='block-cipher'&&target.key==='padding')setSelectValues(target.select,target.supported,target.value);target.select.value=target.value;}
      else for(const segment of target.segments)segment.classList.toggle('active',segment.textContent.trim()===target.value);
      form.options[target.key]=target.value;
    }
    if(pageId==='block-cipher'){form.blockCipherPreferences||={};form.blockCipherPreferences.padding='NoPadding';}
    for(const {key,value,group,control}of fields){
      clearStoredUploadForField(pageId,key);
      control.value=value.value;
      for(const segment of group.querySelectorAll('.segment'))segment.classList.toggle('active',segment.textContent.trim()===value.active);
      rememberFieldState(group,pageId);
      control.dispatchEvent(new Event('input',{bubbles:true}));
    }
    globalThis.WorkspaceProductivity?.recordInputChanged?.(page);
    document.dispatchEvent(new CustomEvent('workspace:input-changed',{detail:{pageId,fieldId:'example'}}));
    renderContent();
    setOperationStatus('idle',`已填入 ${example.title} 的公开示例，尚未计算。点击“${example.action}”执行；原结果仅作历史记录。`);
    return example;
  }
  const labels=Object.freeze({algorithm:'算法',mode:'工作模式',padding:'填充',saltMode:'盐值位置',hashKeyPresence:'HMAC 密钥输入方式',tagLength:'认证标签字节数',operation:'运算',numberBase:'进制',input:'输入消息',key:'密钥',salt:'盐值',iterations:'迭代次数',plaintext:'明文',iv:'初始化向量',nonce:'Nonce',aad:'附加认证数据',numberA:'整数 A',modulus:'模数 N',exponent:'指数 E',n:'模数 n',e:'第一指数 e',c:'第一密文 c',e2:'第二指数 e₂',c2:'第二密文 c₂',n2:'另一模数（本例不用）',samples:'广播样本（本例不用）'});
  globalThis.WorkspaceLearningExamples=Object.freeze({forPage:pageId=>examples.filter(e=>e.pageId===pageId),labels,apply});
})();
