/* Translate recognized, already-returned structures into learning steps.
 * No decoder, ASN.1 parser, file read, digest, verification or state mutation. */
(() => {
  'use strict';
  const MAX_NODES=512, MAX_SCAN=65536;
  const integer=value=>Number.isSafeInteger(value)&&value>=0;
  const scalar=value=>['string','number','boolean','bigint'].includes(typeof value);
  const field=(label,value)=>scalar(value)?{label,text:String(value)}:null;
  const fields=values=>values.filter(Boolean);
  const byteLength=hex=>typeof hex==='string'&&hex.length%2===0&&/^[0-9a-f]*$/i.test(hex)?hex.length/2:null;
  const classes=['通用','应用','上下文','私有'];
  function nodeStep(node,index,indexed=false) {
    const path=typeof node.path==='string'?node.path:String(index);
    const title=String(node.tagName||node.label||`Tag ${node.tagNumber}`);
    const length=integer(node.length)?node.length:null,header=integer(node.headerLength)?node.headerLength:null;
    const start=integer(node.offset)?node.offset:integer(node.start)?node.start:null;
    const valueStart=integer(node.contentOffset)?node.contentOffset:integer(node.valueStart)?node.valueStart:null;
    const rawLength=byteLength(node.rawTlvHex);
    const total=integer(node.totalLength)?node.totalLength:rawLength;
    const declared=header!==null&&length!==null?`${header} + ${length} = ${header+length} 字节`:'';
    const values=fields([
      field('节点路径',path),field('Tag名称',title),field('Tag类别',typeof node.tagClass==='number'?classes[node.tagClass]??node.tagClass:node.tagClass),
      field('Tag编号',node.tagNumber),field('是否为复合类型',node.constructed),
      field('Tag与Length头长（字节）',header),field('Value长度（字节）',length),
      field('节点起点（从0开始）',start),field('Value起点（从0开始）',valueStart),field('解析器返回的Value结束偏移',node.valueEnd),
      field('完整TLV长度（字节）',total),field('直接子节点数量',indexed?node.childCount:Array.isArray(node.children)?node.children.length:undefined),
    ]);
    if(start===null)values.push({label:'节点绝对偏移',text:'该执行入口未返回绝对偏移，未按树的显示次序猜测。'});
    if(typeof node.rawTlvHex==='string') {
      values.push({label:'完整TLV（Hex）',text:node.rawTlvHex});
      if(header!==null&&header*2<=node.rawTlvHex.length)values.push({label:'Tag与Length头（Hex，由返回TLV按已知头长截取）',text:node.rawTlvHex.slice(0,header*2)});
    }
    if(typeof node.valueHex==='string')values.push({label:'Value完整字节（Hex）',text:node.valueHex});
    else if(typeof node.previewHex==='string')values.push({label:byteLength(node.previewHex)===length?'Value字节（Hex）':'Value预览（Hex，解析器未返回完整值）',text:node.previewHex});
    if(typeof node.valueText==='string'&&node.valueText!=='')values.push({label:'解析器的值解释',text:node.valueText});
    else if(typeof node.text==='string'&&node.text!=='')values.push({label:'解析器的文字预览',text:node.text});
    if(typeof node.oid==='string'&&node.oid)values.push({label:'解析得到的OID',text:node.oid});
    if(typeof node.decodedLabel==='string'&&node.decodedLabel)values.push({label:'OID对应名称',text:node.decodedLabel});
    if(typeof node.previewNote==='string'&&node.previewNote)values.push({label:'预览范围说明',text:node.previewNote});
    const extra=total!==null&&header!==null&&length!==null&&total!==header+length
      ?`返回TLV总长为${total}字节，与头长加Value长不同；可能包含BER结束标记，未重新解析推断原因。`
      :'';
    return {title:`ASN.1节点 ${path} · ${title}`,
      formula:declared?`头长 + Value长 = ${declared}${start!==null&&valueStart!==null?`；返回偏移：节点${start}，Value${valueStart}`:''}`:'Tag || Length || Value（采用本次解析器实际返回）',
      principle:`Tag决定类型，Length描述Value字节数。以下值取自本次解析树；文字解释和结构可读不等于签名有效或证书可信。${extra}`,values};
  }
  function parseStep(analysis) {
    return {title:'本次ASN.1输入与解析范围',formula:'实际输入 → 已执行的解析器 → 节点树及解析状态',
      principle:'字节长度、编码规则、完整消费状态和错误分别记录；解析器给出的DER标记仅是其检查范围，不扩大为完整规范或密码学验证。',values:fields([
        field('输入来源',analysis.input?.sourceKind),field('输入编码',analysis.input?.encoding),field('实际字节数',analysis.input?.byteLength),
        field('源文件名',analysis.input?.fileName),field('PEM标签',analysis.input?.pemLabel),
        field('已返回的SHA-256前缀（非完整摘要）',analysis.input?.sha256Prefix),
        field('ASN.1解析状态',analysis.parse?.asn1Parsed),field('解析器编码规则',analysis.parse?.encodingRule),
        field('解析器strictDer标记',analysis.parse?.strictDer),field('是否完整消费输入',analysis.parse?.fullyConsumed),
        field('识别候选',analysis.summary?.bestFormatNameZh),field('识别说明',analysis.summary?.shortExplanationZh),
      ])};
  }
  function addIssues(steps,analysis) {
    const values=[];
    for(const [name,label] of [['errors','解析错误'],['warnings','解析提示']]) {
      const issues=analysis.parse?.[name];if(!Array.isArray(issues))continue;
      for(const [i,item] of issues.slice(0,32).entries()) {
        if(item&&typeof item==='object') {
          const text=[item.code,item.path,item.messageZh].filter(scalar).join(' · ');
          if(text)values.push({label:`${label}${i+1}`,text});
        } else if(scalar(item))values.push({label:`${label}${i+1}`,text:String(item)});
      }
      if(issues.length>32)values.push({label:`${label}展示范围`,text:`仅列前32项，另${issues.length-32}项见原解析结果。`});
    }
    if(values.length)steps.push({title:'本次解析器实际报告的问题',formula:'错误/提示来自解析器原始返回，未再次校验',principle:'错误不被成功措辞覆盖；没有返回的验证不推定通过。',values});
  }
  function recordResult(result) {
    const steps=[];let omitted=0,omittedExact=true;
    if(!result||typeof result!=='object')return {steps,omitted};
    const analysis=result.asn1Analysis;
    if(analysis&&typeof analysis==='object'&&analysis.input&&analysis.parse&&Array.isArray(analysis.tree)) {
      steps.push(parseStep(analysis));addIssues(steps,analysis);
      // Frames avoid copying an unbounded sibling list into a second stack.
      const frames=[{nodes:analysis.tree,next:0}],seen=new WeakSet();let count=0,scanned=0;
      while(frames.length&&scanned<MAX_SCAN) {
        const frame=frames[frames.length-1];
        if(frame.next>=frame.nodes.length){frames.pop();continue;}
        const node=frame.nodes[frame.next++];scanned++;
        if(!node||typeof node!=='object'||seen.has(node))continue;
        seen.add(node);
        if(integer(node.tagNumber)&&integer(node.length)&&integer(node.headerLength)) {
          if(count<MAX_NODES)steps.push(nodeStep(node,count));else omitted++;
          count++;
        }
        if(Array.isArray(node.children)&&node.children.length)frames.push({nodes:node.children,next:0});
      }
      if(frames.length) {
        // Unvisited direct entries are a lower bound; do not fabricate the
        // unknown number of descendants when the scan budget is exhausted.
        omitted+=frames.reduce((sum,frame)=>sum+frame.nodes.length-frame.next,0);omittedExact=false;
      }
    } else {
      const index=result.schema==='offline-crypto-tool.asn1-index.v1'?result:
        result.asn1Index?.schema==='offline-crypto-tool.asn1-index.v1'?result.asn1Index:null;
      if(index&&Array.isArray(index.nodes)) {
        steps.push({title:'本次ASN.1结构索引范围',formula:'输入字节 → 结构索引节点及真实偏移',principle:'这是生产索引器已经返回的数据；节点的previewHex可能只是前缀，不重新读文件补全。',values:fields([
          field('输入字节数',index.bytes),field('已解析字节数',index.parsedBytes),field('返回节点数',index.nodeCount),
          field('最大深度',index.maximumDepth),field('索引是否截断',index.truncated),field('索引器说明',index.note),
        ])});
        for(const [i,node] of index.nodes.slice(0,MAX_NODES).entries())if(node&&typeof node==='object'&&integer(node.offset)&&integer(node.length)&&integer(node.tagNumber))steps.push(nodeStep(node,i,true));
        omitted=Math.max(0,index.nodes.length-MAX_NODES);
      }
    }
    if(omitted||!omittedExact)steps.push({title:'本次学习节点展示范围',formula:`最多记录${MAX_NODES}个节点；省略${omittedExact?'':'至少'}${omitted}个节点`,
      principle:'省略的是学习区节点记录，原解析结果仍按原功能保留；这里没有把部分记录写成完整逐节点过程。',values:[{label:'省略计数是否精确',text:String(omittedExact)}]});
    return {steps,omitted,...(!omittedExact?{omittedExact:false}:{})};
  }
  globalThis.WorkspaceLearningStructured=Object.freeze({version:1,recordResult,MAX_NODES});
})();
