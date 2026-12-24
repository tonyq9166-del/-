/* HAR JSON ambiguity checks and exact body-token evidence. Native JSON.parse
 * remains the JSON interpreter; this bounded lexical pass never serializes a
 * parsed number back into purported signed bytes. No authentication verdicts. */
((scope) => {
  'use strict';
  const MAX_BYTES=128*1048576,MAX_FIELDS=20000,MAX_NODES=8000000,MAX_DEPTH=256;
  const fail=(message,code='HAR_JSON_INVALID')=>Object.assign(Error(message),{code});
  const need=(ok,message,code)=>{if(!ok)throw fail(message,code);};
  const number=/-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
  function budget(value,maximum,name){need(Number.isSafeInteger(value)&&value>=1&&value<=maximum,`${name}预算无效。`);return value;}
  function byteLength(text,maximum){
    need(typeof text==='string'&&text.length<=maximum,'HAR JSON文本超过读取预算。','HAR_JSON_LIMIT');
    let total=0;
    for(let i=0;i<text.length;i++){
      const c=text.charCodeAt(i);total+=c<128?1:c<2048?2:3;
      if(c>=0xd800&&c<=0xdbff&&text.charCodeAt(i+1)>=0xdc00&&text.charCodeAt(i+1)<=0xdfff){i++;total++;}
      need(total<=maximum,'HAR JSON文本超过读取预算。','HAR_JSON_LIMIT');
    }
    return total;
  }
  function inspect(text,options={}){
    const maximum=budget(options.maxBytes??MAX_BYTES,MAX_BYTES,'文本'),depthLimit=budget(options.maxDepth??MAX_DEPTH,MAX_DEPTH,'嵌套');
    const nodeLimit=budget(options.maxNodes??MAX_NODES,MAX_NODES,'节点'),fieldLimit=budget(options.maxFields??MAX_FIELDS,MAX_FIELDS,'字段');
    let bytes;
    if(options.sourceByteLength!==undefined){need(Number.isSafeInteger(options.sourceByteLength)&&options.sourceByteLength>=0&&options.sourceByteLength<=maximum&&typeof text==='string'&&text.length<=maximum,'HAR原文件或解码文本超过读取预算。','HAR_JSON_LIMIT');bytes=options.sourceByteLength;}
    else bytes=byteLength(text,maximum);
    const collect=options.collectFields===true,fields=[],bom=text.charCodeAt(0)===0xfeff?1:0;
    // Enforce allocation budgets before asking the native parser to build the
    // complete object. Native JSON.parse still interprets the final JSON value.
    let at=bom,nodes=0,activeKeyBytes=0;
    const ws=()=>{while(at<text.length&&/[\x20\t\r\n]/.test(text[at]))at++;};
    function string(decode){
      need(text[at]==='"','HAR JSON字段名或字符串起始无效。');const start=at++;
      while(at<text.length){const c=text[at++];if(c==='"')return{start,end:at,...(decode?{value:JSON.parse(text.slice(start,at))}:{})};need(c.charCodeAt(0)>=32,'HAR JSON字符串含未转义控制字符。');if(c==='\\'){const escape=text[at++];need(escape!==undefined&&'"\\/bfnrtu'.includes(escape),'HAR JSON字符串转义无效。');if(escape==='u'){need(/^[0-9a-f]{4}$/i.test(text.slice(at,at+4)),'HAR JSON Unicode转义无效。');at+=4;}}}
      throw fail('HAR JSON字符串未结束。');
    }
    function scalar(path,name,type,start,end,value){
      if(!collect)return;
      need(fields.length<fieldLimit,`HAR正文超过${fieldLimit}个标量字段，未截断提取或采用部分结果。`,'HAR_JSON_LIMIT');
      fields.push({path,name:name===undefined?'value':String(name),value:value===undefined?text.slice(start,end):value,valueType:type,jsonLiteral:text.slice(start,end),jsonRange:{start,end},jsonRangeUnit:'body-utf16-code-unit'});
    }
    function visit(depth,path,name){
      need(depth<=depthLimit&&++nodes<=nodeLimit,'HAR JSON嵌套或节点数超过预算，未采用部分结果。','HAR_JSON_LIMIT');ws();const start=at,c=text[at];
      if(c==='"'){const s=string(collect);scalar(path,name,'string',start,at,s.value);return;}
      if(c==='{'||c==='['){
        const object=c==='{',close=object?'}':']',keys=object?new Set():null;let keyBytes=0,index=0;at++;ws();if(text[at]===close){at++;return;}
        for(;;){
          let childName=index,childPath=`${path}[${index++}]`;
          if(object){ws();const keyStart=at,key=string(true).value;need(!keys.has(key),`HAR JSON包含重复字段 ${key.slice(0,80)}（字符偏移${keyStart}），未选择其中任意一项。`,'HAR_JSON_DUPLICATE');keys.add(key);
            const cost=key.length*2+64;keyBytes+=cost;activeKeyBytes+=cost;need(keys.size<=100000&&activeKeyBytes<=16*1048576,'HAR活动JSON对象键超过预算。','HAR_JSON_LIMIT');ws();need(text[at++]===':','HAR JSON对象缺少冒号。');childName=key;childPath=/^[A-Za-z_$][\w$]*$/.test(key)?`${path}.${key}`:`${path}[${JSON.stringify(key)}]`;}
          visit(depth+1,childPath,childName);ws();const end=text[at++];if(end===close)break;need(end===',','HAR JSON值后缺少逗号或容器结束符。');
        }
        activeKeyBytes-=keyBytes;return;
      }
      if(c==='t'||c==='f'||c==='n'){const token=c==='t'?'true':c==='f'?'false':'null';need(text.startsWith(token,at),'HAR JSON字面值无效。');at+=token.length;scalar(path,name,c==='n'?'null':'boolean',start,at);return;}
      number.lastIndex=at;const match=number.exec(text);need(match,'HAR JSON数字标记无效。');at=number.lastIndex;
      if(options.rejectUnsafeNumbers){const n=Number(match[0]);need(Number.isFinite(n)&&(!Number.isInteger(n)||Number.isSafeInteger(n)),`HAR外层数字 ${match[0].slice(0,80)} 超过可精确表示范围，未将舍入值作为原字段。`,'HAR_JSON_NUMBER_RANGE');}
      scalar(path,name,'number',start,at);
    }
    visit(0,'$');ws();need(at===text.length,'HAR JSON存在多余尾部。');
    let parsed;try{parsed=JSON.parse(bom?text.slice(1):text);}catch(error){throw fail(`HAR JSON无效：${error.message}`);}
    return{value:parsed,fields,bytes,nodes};
  }
  function parse(text,options={}){return inspect(text,{...options,collectFields:false,rejectUnsafeNumbers:options.rejectUnsafeNumbers??true}).value;}
  function fields(text,options={}){return inspect(text,{...options,collectFields:true,rejectUnsafeNumbers:false}).fields;}
  function encoding(value){return typeof value==='string'?value.trim().toLowerCase():value==null?'':null;}
  function body(value,marker){
    if(value===undefined)return{value:'',valueType:'missing',eligible:false,decoded:false,state:'missing',note:'正文未记录'};
    if(typeof value!=='string')return{value:value===null?'null':typeof value==='object'?JSON.stringify(value):String(value),valueType:value===null?'null':typeof value,eligible:false,decoded:false,state:'invalid-type',note:'正文text不是字符串；保留字段类型，未作为原文字节'};
    const normalized=encoding(marker);
    if(normalized==='')return{value,valueType:'string',eligible:true,decoded:false,state:'plain',note:'HAR文本'};
    if(normalized!=='base64')return{value,valueType:'encoded',eligible:false,decoded:false,state:'unsupported',note:'未支持的正文编码；保留原字段，未按明文提取'};
    try{
      const shared=scope.WorkspaceCertificateConversion;need(shared?.decodeBase64Material,'HAR Base64解码模块未加载。');
      const result=shared.decodeBase64Material(value,MAX_BYTES),data=result.bytes,notes=[...(marker!=='base64'?['兼容Base64编码标记大小写或两端空白']:[]),...(result.notes||[])];
      try{return{value:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(data),valueType:'string',eligible:true,decoded:true,state:'decoded',original:value,byteLength:data.length,note:['Base64 → UTF-8（保留原字符）',...notes].join('；')};}
      catch{return{value,valueType:'encoded',eligible:false,decoded:false,state:'binary',byteLength:data.length,note:['二进制或非UTF-8正文；保留Base64',...notes].join('；')};}
    }catch(error){return{value,valueType:'encoded',eligible:false,decoded:false,state:'invalid',note:`Base64无效；保留原字段，未猜测修复：${error.message}`};}
  }
  // A response can declare JSON while carrying one Base64 transport wrapper.
  // This entry point is for HAR bodies only: parse()/fields() remain strict JSON
  // and body(value, marker) retains its existing explicit-marker behaviour.
  function structuredBody(value,marker,contentType,options={}){
    const maximum=budget(options.maxBytes??MAX_BYTES,MAX_BYTES,'文本');
    if(typeof value==='string')byteLength(value,maximum);
    const result=body(value,marker),chain=[];
    if(result.decoded)chain.push({operation:'base64-decode',declared:true,outputBytes:result.byteLength},{operation:'utf8-decode',fatal:true,outputCharacters:result.value.length});
    if(!result.eligible)return{...result,processingChain:chain};
    const mime=typeof contentType==='string'?contentType.trim().toLowerCase():'';
    if(/(?:javascript|ecmascript|typescript|text\/css|stylesheet)/i.test(mime))return{...result,processingChain:chain};
    const jsonMime=/^(?:application|text)\/(?:(?:[a-z0-9!#$&^_.+-]+\+)|x-)?json(?:\s*;|$)/i.test(mime);
    if(!jsonMime&&!/^[\[{]/.test(result.value.trim()))return{...result,processingChain:chain};
    const jsonOptions={...options,collectFields:true,rejectUnsafeNumbers:false};
    const finish=(base,parsed,steps,inferred=false,sourceEncoding='')=>({
      ...base,structuredType:Array.isArray(parsed.value)?'array':parsed.value===null?'null':typeof parsed.value,
      structuredFields:parsed.fields.map(field=>({...field,...(base.decoded?{jsonRangeUnit:'decoded-body-utf16-code-unit',containerEncodingScope:'har-body',sourceEncoding:sourceEncoding||'base64',encodingInferred:inferred}:{})})),
      processingChain:[...steps,{operation:'parse-json-fields',strict:true,fields:parsed.fields.length,coordinates:base.decoded?'decoded-body-utf16-code-unit':'body-utf16-code-unit'}],
      ...(base.decoded?{sourceEncoding:sourceEncoding||'base64',encodingInferred:inferred}:{})
    });
    let originalError;
    try{return finish(result,inspect(result.value,jsonOptions),chain);}
    catch(error){originalError=error;}
    // A declared wrapper is never recursively guessed. JSON-looking malformed
    // text without a JSON MIME also remains a local syntax error.
    if(result.decoded||encoding(marker)!==''||!jsonMime)throw originalError;
    let decoded,text,sourceEncoding,normalization;
    try{
      const compact=value.replace(/[\x20\t\r\n]/g,'');
      need(compact.length>0&&/^[A-Za-z0-9+/_-]*={0,2}$/.test(compact),'HAR正文不是唯一可还原的Base64。','HAR_BODY_BASE64_INVALID');
      need(!(/[+\/]/.test(compact)&&/[-_]/.test(compact)),'HAR正文混用Base64字母表。','HAR_BODY_BASE64_INVALID');
      sourceEncoding=/[-_]/.test(compact)?'base64url':'base64';
      const normalized=compact.replace(/-/g,'+').replace(/_/g,'/'),padding=normalized.indexOf('=');
      need(normalized.length%4!==1&&(padding<0||normalized.length%4===0),'HAR正文Base64长度或填充无效。','HAR_BODY_BASE64_INVALID');
      const padded=padding<0?normalized+'='.repeat((4-normalized.length%4)%4):normalized;
      const binary=atob(padded);
      need(btoa(binary)===padded,'HAR正文Base64填充位非规范，未选择候选字节。','HAR_BODY_BASE64_INVALID');
      need(binary.length<=maximum,'HAR正文还原后超过读取预算。','HAR_JSON_LIMIT');
      decoded=Uint8Array.from(binary,c=>c.charCodeAt(0));
      try{text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(decoded);}
      catch{throw fail('HAR正文Base64还原后不是有效UTF-8。','HAR_BODY_UTF8_INVALID');}
      need(/^[\[{]/.test(text.trim()),'HAR正文Base64还原后不是完整JSON对象或数组。','HAR_BODY_NOT_JSON');
      normalization={asciiWhitespaceRemoved:compact.length!==value.length,paddingAdded:padded.length-normalized.length};
    }catch(error){originalError.bodyCompatibilityAttempt={code:error.code||'HAR_BODY_BASE64_INVALID',message:error.message};throw originalError;}
    // Duplicate keys, depth, node and scalar budgets are enforced by the same
    // exact-token parser. No JSON.stringify reconstruction enters the evidence.
    const parsed=inspect(text,jsonOptions);
    return finish({...result,value:text,original:value,decoded:true,state:'decoded',valueType:'string',byteLength:decoded.length,
      note:'未声明Base64；已严格还原为UTF-8 JSON，原HAR正文保留'},parsed,[
      {operation:'base64-decode',declared:false,encoding:sourceEncoding,inputCharacters:value.length,outputBytes:decoded.length,...normalization},
      {operation:'utf8-decode',fatal:true,inputBytes:decoded.length,outputCharacters:text.length}
    ],true,sourceEncoding);
  }
  scope.WorkspaceHarJson=Object.freeze({MAX_BYTES,MAX_FIELDS,MAX_NODES,MAX_DEPTH,inspect,parse,fields,body,structuredBody,encoding});
})(globalThis);
