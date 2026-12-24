/* Original-byte PDF incremental revisions. Classic/stream/hybrid xref and
 * compressed objects retain original container offsets; decoding and password
 * authentication never rewrite the document or its signed byte ranges.
 * ISO 32000-1 §§7.5/12.8 and ISO 32000-2 §12.8: bounded structural MDP
 * checks below are separate from CMS mathematics, coverage and trust. */
((scope) => {
  'use strict';
  const need=(ok,note)=>{if(!ok)throw Error(note);};
  const unsupported=note=>{const e=Error(note);e.unsupported=true;throw e;};
  const white=c=>c!==undefined&&/[\x00\t\n\f\r ]/.test(c);
  const boundary=c=>c===undefined||/[\x00\t\n\f\r ()<>\[\]{}/%]/.test(c);
  const name=v=>v?.kind==='name'?v.value:'';
  const integer=v=>v?.kind==='number'&&Number.isSafeInteger(v.value)&&v.value>=0?v.value:null;
  const ref=v=>v?.kind==='ref'?`${v.id} ${v.generation}`:null;
  function reader(text,start=0,limit=text.length){
    let at=start,nodes=0;
    const skip=()=>{while(at<limit){if(white(text[at]))at++;else if(text[at]==='%'){while(at<limit&&!/[\r\n]/.test(text[at]))at++;}else break;}};
    function word(w){skip();if(text.slice(at,at+w.length)===w&&boundary(text[at+w.length])){at+=w.length;return true;}return false;}
    function value(depth=0){
      need(depth<=64&&++nodes<=100000,'PDF对象嵌套或节点数超过支持上限。');skip();const begin=at,c=text[at];need(at<limit,'PDF对象截断。');
      if(text.slice(at,at+2)==='<<'){at+=2;const entries=Object.create(null);while(true){skip();if(text.slice(at,at+2)==='>>'){at+=2;return{kind:'dict',entries,start:begin,end:at};}const k=value(depth+1);need(k.kind==='name','PDF字典键不是Name。');need(!Object.hasOwn(entries,k.value),'PDF字典存在重复键，未选择其中之一。');entries[k.value]=value(depth+1);}}
      if(c==='['){at++;const items=[];while(true){skip();need(at<limit,'PDF数组截断。');if(text[at]===']'){at++;return{kind:'array',items,start:begin,end:at};}items.push(value(depth+1));}}
      if(c==='/'){at++;let s='';while(at<limit&&!boundary(text[at])){if(text[at]==='#'){need(/^[0-9a-f]{2}$/i.test(text.slice(at+1,at+3)),'PDF Name转义错误。');s+=String.fromCharCode(parseInt(text.slice(at+1,at+3),16));at+=3;}else s+=text[at++];}return{kind:'name',value:s,start:begin,end:at};}
      if(c==='('){at++;let nesting=1;while(at<limit&&nesting){const x=text[at++];if(x==='\\'){need(at<limit,'PDF字符串转义截断。');const e=text[at++];if(e==='\r'&&text[at]==='\n')at++;}else if(x==='(')nesting++;else if(x===')')nesting--;}need(!nesting,'PDF字符串截断。');return{kind:'string',raw:text.slice(begin,at),start:begin,end:at};}
      if(c==='<'){at++;while(at<limit&&text[at]!=='>'){need(white(text[at])||/[0-9a-f]/i.test(text[at]),'PDF十六进制字符串有非法字符。');at++;}need(text[at++]==='>','PDF十六进制字符串截断。');return{kind:'hex',raw:text.slice(begin,at),start:begin,end:at};}
      const m=/^[+-]?(?:\d+\.?\d*|\.\d+)/.exec(text.slice(at,Math.min(limit,at+80)));
      if(m){at+=m[0].length;need(boundary(text[at]),'PDF数字边界错误。');const v=Number(m[0]);need(Number.isFinite(v),'PDF数字无效。');const after=at;skip();const other=/^\d+/.exec(text.slice(at,Math.min(limit,at+24)));if(Number.isSafeInteger(v)&&v>=0&&other){at+=other[0].length;if(boundary(text[at])&&word('R')){const generation=Number(other[0]);need(Number.isSafeInteger(generation)&&generation<=65535,'PDF引用代数错误。');return{kind:'ref',id:v,generation,start:begin,end:at};}}at=after;return{kind:'number',value:v,start:begin,end:at};}
      for(const w of ['true','false','null'])if(word(w))return{kind:w,start:begin,end:at};
      throw Error('PDF对象含未知或不完整标记，偏移 '+at+'。');
    }
    return{get at(){return at;},set at(v){at=v;},skip,word,value};
  }
  const mdpFailure=(message,status='unsupported')=>{throw Object.assign(Error(message),{mdpStatus:status});};
  function resolved(value,snapshot,seen=new Set()){
    if(value?.kind!=='ref')return value;
    const key=ref(value),object=snapshot.objects.get(value.id);
    if(!object||object.generation!==value.generation)mdpFailure('权限/表单引用未定义或对象代数不匹配：'+key,'invalid');
    if(seen.has(key)||seen.size>=64)mdpFailure('权限/表单间接引用循环或深度超限。','invalid');
    seen.add(key);return resolved(object.value,snapshot,seen);
  }
  function dictionary(value,snapshot,label){const result=resolved(value,snapshot);if(result?.kind!=='dict')mdpFailure(label+'不是字典。','invalid');return result.entries;}
  function array(value,snapshot,label){const result=resolved(value,snapshot);if(result?.kind!=='array')mdpFailure(label+'不是数组。','invalid');return result.items;}
  function stringBytes(value,text){
    if(!['string','hex'].includes(value?.kind))mdpFailure('字段名称/值不是支持的PDF字符串。');
    if(value.bytes)return Array.from(value.bytes);
    if(value.raw!==undefined){text=value.raw;value={...value,start:0,end:text.length};}
    if(value.kind==='hex'){const hex=text.slice(value.start+1,value.end-1).replace(/[\x00\t\n\f\r ]/g,'');return Array.from((hex.length%2?hex+'0':hex).match(/../g)||[],pair=>parseInt(pair,16));}
    const result=[];for(let i=value.start+1;i<value.end-1;i++){
      let c=text[i];if(c==='\\'){
        c=text[++i];if(c==='\r'||c==='\n'){if(c==='\r'&&text[i+1]==='\n')i++;continue;}
        if(/[0-7]/.test(c)){let octal=c;while(octal.length<3&&/[0-7]/.test(text[i+1]||'x'))octal+=text[++i];result.push(parseInt(octal,8)&255);continue;}
        result.push(({n:10,r:13,t:9,b:8,f:12})[c]??c.charCodeAt(0));
      }else if(c==='\r'){if(text[i+1]==='\n')i++;result.push(10);}else result.push(c.charCodeAt(0));
    }return result;
  }
  function fieldName(value,snapshot,text,{multiline=false}={}){
    const bytes=stringBytes(resolved(value,snapshot),text);let result='';
    if(bytes[0]===254&&bytes[1]===255){
      if(bytes.length%2)mdpFailure('字段名称UTF-16BE长度无效。','invalid');
      for(let i=2;i<bytes.length;i+=2){const unit=bytes[i]*256+bytes[i+1];
        if(unit>=0xd800&&unit<=0xdbff){const next=bytes[i+2]*256+bytes[i+3];if(!(next>=0xdc00&&next<=0xdfff))mdpFailure('字段名称UTF-16BE代理对无效。','invalid');result+=String.fromCharCode(unit,next);i+=2;}
        else{if(unit>=0xdc00&&unit<=0xdfff)mdpFailure('字段名称UTF-16BE代理对无效。','invalid');result+=String.fromCharCode(unit);}
      }
    }else if(bytes[0]===239&&bytes[1]===187&&bytes[2]===191){try{result=new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(bytes.slice(3)));}catch{mdpFailure('字段名称UTF-8字节无效。','invalid');}}
    else{
      const specials={24:728,25:711,26:710,27:729,28:733,29:731,30:730,31:732,128:8226,129:8224,130:8225,131:8230,132:8212,133:8211,134:402,135:8260,136:8249,137:8250,138:8722,139:8240,140:8222,141:8220,142:8221,143:8216,144:8217,145:8218,146:8482,147:64257,148:64258,149:321,150:338,151:352,152:376,153:381,154:305,155:322,156:339,157:353,158:382,160:8364};
      if(bytes.some(n=>[127,159,173].includes(n)))mdpFailure('字段名称含PDFDocEncoding未定义字节。','invalid');result=bytes.map(n=>String.fromCodePoint(specials[n]??n)).join('');
    }
    if(!result||result.length>4096||(multiline?/[\x00-\x08\x0b\x0c\x0e-\x1f]/:/[\x00-\x1f]/).test(result))mdpFailure('字段名称为空、含控制符或过长。','invalid');return result;
  }
  function canonical(value,text,omit=new Set()){
    if(!value)return null;
    if(value.kind==='dict')return ['dict',...Object.keys(value.entries).sort().filter(k=>!omit.has(k)).map(k=>[k,canonical(value.entries[k],text)])];
    if(value.kind==='array')return ['array',...value.items.map(v=>canonical(v,text))];
    if(value.kind==='string'||value.kind==='hex')return ['bytes',stringBytes(value,text)];
    if(value.kind==='ref')return ['ref',value.id,value.generation];
    return [value.kind,value.value??null];
  }
  function signatureDictionaryMetadata(d,snapshot,text,encrypted){
    const fields=Object.create(null);
    for(const key of ['M','Name','Reason','Location','T']){
      if(!d[key]){fields[key]={status:'absent',value:''};continue;}
      try{
        const v=resolved(d[key],snapshot),bytes=stringBytes(v,text);need(bytes.length<=16384,'签名字典文本超过16 KiB预览上限。');
        const evidence={byteLength:bytes.length,bytesHex:bytes.map(n=>n.toString(16).padStart(2,'0')).join('')};
        fields[key]=bytes.length?{status:'decoded',value:fieldName(v,snapshot,text,{multiline:true}),...evidence}:{status:'empty',value:'',...evidence};
      }catch(error){fields[key]={status:'unavailable',value:'',reason:error.message};}
    }
    return{source:'本修订已打开的原签名字典',decrypted:!!encrypted,fields,note:'文本来自实际PDF对象字符串解码，不读取原密文作时间或名称；尚不据此证明签名时间可信。'};
  }
  const sameValue=(a,b,text,omit)=>JSON.stringify(canonical(a,text,omit))===JSON.stringify(canonical(b,text,omit));
  const sameObject=(a,b,text)=>!!a&&!!b&&a.generation===b.generation&&sameValue(a.value,b.value,text)&&
    ((!a.stream&&!b.stream)||(a.stream&&b.stream&&text.slice(a.stream.start,a.stream.end)===text.slice(b.stream.start,b.stream.end)));
  function formTree(snapshot,text){
    const catalog=dictionary(snapshot.root,snapshot,'Catalog'),fields=new Map(),byId=new Map(),allIds=new Set();
    if(!catalog.AcroForm)return {fields,byId,structure:'none',catalog};
    const form=dictionary(catalog.AcroForm,snapshot,'AcroForm');if(form.XFA)mdpFailure('XFA动态表单需要其独立数据/布局模型，未把静态AcroForm检查当成XFA许可。');
    if(form.CO)for(const item of array(form.CO,snapshot,'AcroForm.CO')){if(!ref(item))mdpFailure('AcroForm计算顺序须引用字段。','invalid');dictionary(item,snapshot,'AcroForm.CO字段');}
    const roots=array(form.Fields,snapshot,'AcroForm.Fields');let count=0;
    function visit(reference,parent=null,inheritedType='',prefix=''){
      if(!ref(reference))mdpFailure('字段树须使用间接字段对象。');
      const key=ref(reference);if(allIds.has(key)||++count>10000)mdpFailure('字段树存在重复引用、循环或超限。','invalid');allIds.add(key);
      const object=snapshot.objects.get(reference.id);dictionary(reference,snapshot,'字段');
      if(object?.stream)mdpFailure('字段对象不能是流。','invalid');
      const d=object.value.entries;
      if(parent?ref(d.Parent)!==ref(parent):Boolean(d.Parent))mdpFailure('字段Parent与AcroForm树关联不一致。','invalid');
      if(!d.T){if(name(d.Subtype)!=='Widget'||!parent||d.Kids||d.FT)mdpFailure('未命名字段仅支持末端Widget子对象。');return {widget:key};}
      const partial=fieldName(d.T,snapshot,text);if(partial.includes('.'))mdpFailure('字段局部名称含分隔点，层级关系不明确。');
      const fullName=prefix?prefix+'.'+partial:partial;if(fields.has(fullName))mdpFailure('字段全名重复，不能确定锁定对象。','invalid');
      const ft=d.FT?name(resolved(d.FT,snapshot)):inheritedType;
      if(d.FT&&!['Tx','Btn','Ch','Sig'].includes(ft))mdpFailure('未支持的表单字段类型。');
      const entry={name:fullName,id:reference.id,generation:reference.generation,reference,object,parent:parent?.id??null,ft,terminal:true,kids:[]};fields.set(fullName,entry);byId.set(entry.id,entry);
      if(d.Kids){for(const kid of array(d.Kids,snapshot,'字段Kids')){const child=visit(kid,reference,ft,fullName);entry.kids.push(child.widget||child.name);if(!child.widget)entry.terminal=false;}}
      if(entry.terminal&&!ft)mdpFailure('末端字段缺少可解析FT类型。');return entry;
    }
    for(const reference of roots)visit(reference);
    const structure=JSON.stringify([canonical(catalog.AcroForm.kind==='ref'?catalog.AcroForm:{kind:'name',value:'direct'},text),
      [...fields.values()].map(f=>[f.name,f.id,f.generation,f.parent,f.ft,f.terminal,f.kids]),roots.map(ref)]);
    return {fields,byId,structure,catalog,formValue:resolved(catalog.AcroForm,snapshot)};
  }
  const widgetPageIndexes=new WeakMap();
  function widgetPageAssociations(reference,d,snapshot){
    let index=widgetPageIndexes.get(snapshot);
    if(!index){
      index={pages:new Set(),widgets:new Map()};const visited=new Set(),catalog=dictionary(snapshot.root,snapshot,'Catalog');
      function visit(value){
        const key=ref(value);if(!key)mdpFailure('Widget页面树节点须为间接引用。','invalid');
        if(visited.has(key)||visited.size>=10000)mdpFailure('Widget页面树存在重复、循环或超过10000节点。','invalid');visited.add(key);
        const page=dictionary(value,snapshot,'Widget页面树节点'),type=name(page.Type);
        if(type==='Pages'){for(const child of array(page.Kids,snapshot,'Pages.Kids'))visit(child);return;}
        if(type!=='Page')mdpFailure('Widget页面树含非Page/Pages对象。','invalid');index.pages.add(key);
        for(const annotation of page.Annots&&page.Annots.kind!=='null'?array(page.Annots,snapshot,'Page.Annots'):[]){
          const annotationKey=ref(annotation);if(!annotationKey)continue;
          const list=index.widgets.get(annotationKey)||[];list.push(value);index.widgets.set(annotationKey,list);
        }
      }
      visit(catalog.Pages);widgetPageIndexes.set(snapshot,index);
    }
    const pages=index.widgets.get(ref(reference))||[];
    if(pages.length>1)mdpFailure('锁定Widget出现在多个页面或重复Annots条目，未猜测其归属。');
    if(d.P&&d.P.kind!=='null'){
      if(!ref(d.P))mdpFailure('Widget.P须为页面的间接引用。','invalid');
      if(name(dictionary(d.P,snapshot,'Widget关联页面').Type)!=='Page'||!index.pages.has(ref(d.P)))mdpFailure('Widget.P未指向文档页面树内的Page页面对象。','invalid');
      if(pages.length!==1||ref(pages[0])!==ref(d.P))mdpFailure('Widget.P与页面Annots中的实际归属不一致。','invalid');
    }
    // P may be absent, and an unplaced field may have no page annotation.
    // Retain only this widget's association: unrelated page content or other
    // annotations do not become dependencies of a locked field.
    return pages;
  }
  function fieldDependencies(field,tree,snapshot){
    const found=new Map(),visiting=new Set();
    function object(reference,fieldRoot=false){
      const key=ref(reference),o=snapshot.objects.get(reference.id);resolved(reference,snapshot);
      if(visiting.has(key))mdpFailure('锁定字段的间接依赖形成循环，未猜测其含义。');
      if(found.has(key))return;if(found.size>10000)mdpFailure('锁定字段依赖超过支持上限。');
      const omit=fieldRoot?new Set(['Parent','Kids']):new Set(),widget=fieldRoot&&name(o.value?.entries?.Subtype)==='Widget';found.set(key,{object:o,omit});
      if(widget){const pages=widgetPageAssociations(reference,o.value.entries,snapshot);found.set('Widget page association '+key,{object:{generation:0,value:{kind:'array',items:pages}},omit:new Set()});}
      visiting.add(key);walk(o.value,omit,widget);visiting.delete(key);
    }
    function walk(value,omit=new Set(),widgetRoot=false){
      if(value?.kind==='ref'){object(value);return;}
      if(value?.kind==='array'){for(const item of value.items)walk(item);return;}
      if(value?.kind==='dict')for(const [key,item]of Object.entries(value.entries)){
        if(omit.has(key))continue;
        // Widget.P is a page association, not the field's value/appearance
        // dependency. Retain the reference in canonical comparisons while
        // avoiding the normal Page/Pages/Parent cycle (ISO 32000-1 table 164).
        if(widgetRoot&&key==='P'){
          if(item?.kind==='null')continue; // Optional dictionary null equals absent (ISO 32000-1 7.3.9).
          if(!ref(item))mdpFailure('Widget.P须为页面的间接引用。','invalid');
          if(name(dictionary(item,snapshot,'Widget关联页面').Type)!=='Page')mdpFailure('Widget.P未指向Page页面对象。','invalid');
          continue;
        }
        // SigRef.Data names the document on which permissions apply, not the
        // value of the signed field. Following it would incorrectly lock all
        // otherwise excluded fields and create a Catalog/field/signature cycle.
        if(key==='Data'&&['DocMDP','FieldMDP'].includes(name(value.entries.TransformMethod)))continue;
        walk(item);
      }
    }
    let current=field;while(current){object(current.reference,true);current=current.parent===null?null:tree.byId.get(current.parent);}
    // A terminal field can own separate Widget children; their appearances
    // and resources belong to that field, even though ancestor Kids must not
    // pull excluded sibling fields into this field's lock.
    if(field.object.value.entries.Kids)for(const widget of array(field.object.value.entries.Kids,snapshot,'Widget Kids'))object(widget,true);
    // AcroForm defaults/resources may be inherited by a field. Fields and
    // SigFlags describe the tree/signing bookkeeping, not these field values.
    if(tree.formValue){const omit=new Set(['Fields','SigFlags']);found.set('AcroForm defaults',{object:{value:tree.formValue,generation:0},omit});walk(tree.formValue,omit);}
    return found;
  }
  const worst=statuses=>['invalid','violated','unsupported','allowed'].find(status=>statuses.includes(status))||'allowed';
  function mdpEvidence(sig,snapshots,signatures,text){
    const result={version:1,docMdp:'not-present',fieldMdp:'not-present',docMdpDeclared:false,fieldMdpDeclared:false,declarationsComplete:false,note:'只核对受签名版本中的权限声明和已支持的对象变化；签名数学、当前文档覆盖、证书链与信任分别判断。',declarationRevision:sig.coveredRevision,doc:null,field:null};
    if(!sig.coveredRevision){result.docMdp=result.fieldMdp='not-verified';result.note='ByteRange未绑定签名所在修订版，未据此采用权限声明。';return result;}
    const base=snapshots[sig.coveredRevision-1],signed=base.objects.get(sig.objectId);let tree,transforms=[],catalog;
    try{
      catalog=dictionary(base.root,base,'Catalog');
      if(signed.value.entries.Reference)for(const value of array(signed.value.entries.Reference,base,'签名Reference')){
        const d=dictionary(value,base,'签名Reference项'),method=name(resolved(d.TransformMethod,base));
        if(method==='DocMDP')result.docMdpDeclared=true;if(method==='FieldMDP')result.fieldMdpDeclared=true;
        if(d.Type&&name(d.Type)!=='SigRef')mdpFailure('Reference.Type不是SigRef。','invalid');
        if(!['DocMDP','FieldMDP'].includes(method))mdpFailure('包含尚未支持的签名TransformMethod：'+(method||'缺失')+'。');
        const params=d.TransformParams?dictionary(d.TransformParams,base,'TransformParams'):Object.create(null);
        if(params.Type&&name(params.Type)!=='TransformParams')mdpFailure('TransformParams.Type错误。','invalid');
        if(params.V&&name(params.V)!=='1.2')mdpFailure('仅支持TransformParams /V /1.2（或缺省）。');
        const known=new Set(method==='DocMDP'?['Type','P','V']:['Type','Action','Fields','V']);
        if(Object.keys(params).some(key=>!known.has(key)))mdpFailure('TransformParams包含未支持的扩展参数。');
        if(transforms.some(t=>t.method===method))mdpFailure('同一签名重复声明'+method+'，未选取其中之一。','invalid');
        transforms.push({method,params,data:d.Data,referenceRange:[resolved(value,base).start,resolved(value,base).end]});
      }
      const perms=catalog.Perms?dictionary(catalog.Perms,base,'Catalog.Perms'):{};
      if(perms.DocMDP&&ref(perms.DocMDP)===`${sig.objectId} ${sig.generation}`&&!transforms.some(t=>t.method==='DocMDP'))mdpFailure('Catalog指定了认证签名，但其Reference中没有DocMDP。','invalid');
      result.declarationsComplete=true;if(!transforms.length)return result;
      tree=formTree(base,text);
      const owners=[...tree.fields.values()].filter(f=>f.ft==='Sig'&&ref(f.object.value.entries.V)===`${sig.objectId} ${sig.generation}`);
      if(owners.length!==1)mdpFailure('权限签名必须唯一关联受保护版本中的签名字段。','invalid');
      for(const transform of transforms){
        const info={status:'allowed',declaredAtRevision:sig.coveredRevision,referenceRange:transform.referenceRange,revisions:[],issues:[]};
        if(transform.method==='DocMDP'){
          result.doc=info;
          if(ref(perms.DocMDP)!==`${sig.objectId} ${sig.generation}`)mdpFailure('DocMDP未由该受保护版本的Catalog.Perms正确绑定。','invalid');
          if(signatures.some(other=>other!==sig&&other.introducedRevision<=sig.coveredRevision&&other.objectOffset<sig.objectOffset))mdpFailure('DocMDP认证签名不是文档首个签名。','invalid');
          const p=transform.params.P?integer(transform.params.P):2;if(![1,2,3].includes(p))mdpFailure('DocMDP.P必须为1、2或3。','invalid');
          info.permission=p;info.permissionDescription=({1:'不允许修改',2:'允许填写表单、实例化页面模板和签名',3:'另允许创建、删除和修改注释'})[p];
          info.supportedChanges='按原始对象逐版核对既有文本/选择/按钮表单值、绑定表单外观、批准签名、P=3注释及纯DSS/文档时间戳增量例外；不执行脚本或宣称视觉等价。';
          for(let i=sig.coveredRevision;i<snapshots.length;i++)info.revisions.push(checkDocRevision(base,snapshots[i-1],snapshots[i],tree,p,signatures,text));
          info.status=worst(info.revisions.map(r=>r.status));result.docMdp=info.status;
        }else{
          result.field=info;
          if(ref(transform.data)!==ref(base.root))mdpFailure('FieldMDP.Data须指向该受保护版本的Catalog；其他作用对象暂未支持。');
          const action=name(transform.params.Action);if(!['All','Include','Exclude'].includes(action))mdpFailure('FieldMDP.Action必须为All、Include或Exclude。','invalid');
          const names=action==='All'?[]:array(transform.params.Fields,base,'FieldMDP.Fields').map(v=>fieldName(v,base,text));
          if(new Set(names).size!==names.length)mdpFailure('FieldMDP字段名重复。','invalid');
          const selected=f=>names.some(n=>f.name===n||f.name.startsWith(n+'.'));
          const locked=[...tree.fields.values()].filter(f=>f.terminal&&(action==='All'||(action==='Include'?selected(f):!selected(f))));
          info.action=action;info.fields=names;info.lockedFields=locked.map(f=>f.name);info.unmatchedNames=names.filter(n=>![...tree.fields.keys()].some(f=>f===n||f.startsWith(n+'.')));
          const dependencies=new Map(locked.map(f=>[f.name,fieldDependencies(f,tree,base)]));
          for(let i=sig.coveredRevision;i<snapshots.length;i++)info.revisions.push(checkFieldRevision(base,snapshots[i],tree,locked,dependencies,text));
          info.status=worst(info.revisions.map(r=>r.status));result.fieldMdp=info.status;
        }
      }
    }catch(error){
      const status=error.mdpStatus||'invalid';result.docMdp=result.fieldMdp=status;
      for(const key of ['doc','field']){result[key]||={revisions:[],issues:[]};result[key].status=status;result[key].issues.push(error.message);}
    }
    return result;
  }
  function checkFieldRevision(base,current,baseTree,locked,dependencies,text){
    const record={revision:current.number,status:'allowed',fields:[],issues:[]};
    try{
      const tree=formTree(current,text);
      for(const original of locked){
        const field=tree.fields.get(original.name),changed=[];
        if(!field||field.id!==original.id||field.generation!==original.generation){record.fields.push({name:original.name,status:'violated',reason:'锁定字段被删除、重命名或换成其他对象。'});continue;}
        const now=fieldDependencies(field,tree,current),before=dependencies.get(original.name);
        for(const [key,prior]of before){const next=now.get(key);if(!next||!sameValue(prior.object.value,next.object.value,text,prior.omit)||
          Boolean(prior.object.stream)!==Boolean(next.object.stream)||(prior.object.stream&&text.slice(prior.object.stream.start,prior.object.stream.end)!==text.slice(next.object.stream.start,next.object.stream.end)))changed.push(key);}
        for(const key of now.keys())if(!before.has(key))changed.push(key);
        record.fields.push({name:original.name,status:changed.length?'violated':'allowed',changedObjects:changed,reason:changed.length?'锁定字段或其间接依赖发生变化。':'锁定字段及已解析依赖保持不变。'});
      }
      if(tree.structure!==baseTree.structure&&!timestampTreeOnly(base,current,baseTree,tree,text))record.issues.push('AcroForm关联或字段树结构发生变化；除纯文档时间戳所需附加字段外未确认此变化可获许可。');
      record.status=worst([...record.fields.map(f=>f.status),...(record.issues.length?['unsupported']:[])]);
    }catch(error){record.status=error.mdpStatus||'unsupported';record.issues.push(error.message);}
    return record;
  }
  function timestampTreeOnly(previous,current,beforeTree,afterTree,text){
    // Only append top-level timestamp fields, preserving every pre-existing
    // field, reference and relative order. No page/annotation mutation is hidden.
    const added=[...afterTree.fields.values()].filter(f=>!beforeTree.fields.has(f.name));if(!added.length)return false;
    if([...beforeTree.fields].some(([n,f])=>{const g=afterTree.fields.get(n);return !g||g.id!==f.id||g.generation!==f.generation||JSON.stringify([f.parent,f.ft,f.terminal,f.kids])!==JSON.stringify([g.parent,g.ft,g.terminal,g.kids]);}))return false;
    for(const f of added){const fd=f.object.value.entries,v=fd.V,o=v?.kind==='ref'?current.objects.get(v.id):null,d=o?.value?.entries;if(f.parent!==null||f.ft!=='Sig'||!f.terminal||Object.keys(fd).some(k=>!['FT','T','V','Ff'].includes(k))||!o||previous.objects.has(o.id)||name(d?.Type)!=='DocTimeStamp'||name(d.SubFilter)!=='ETSI.RFC3161')return false;}
    const before=dictionary(beforeTree.catalog.AcroForm,previous,'AcroForm'),after=dictionary(afterTree.catalog.AcroForm,current,'AcroForm');
    if(!sameValue({kind:'dict',entries:before},{kind:'dict',entries:after},text,new Set(['Fields','SigFlags'])))return false;
    const a=array(before.Fields,previous,'Fields').map(ref),b=array(after.Fields,current,'Fields').map(ref);return a.every((r,i)=>r===b[i])&&b.length===a.length+added.length;
  }
  function dssException(previous,current,text){
    const allowed=new Set(),issues=[],oldCatalog=dictionary(previous.root,previous,'Catalog'),catalog=dictionary(current.root,current,'Catalog');if(!catalog.DSS)return{allowed,issues};
    const seen=new Set();
    function stream(reference){const key=ref(reference);if(!key)mdpFailure('DSS证书/撤销材料须为间接流。','invalid');const o=current.objects.get(reference.id);resolved(reference,current);if(!o?.stream||o.compressed)mdpFailure('DSS材料不是普通流。','invalid');if(previous.objects.has(o.id)&&!sameObject(previous.objects.get(o.id),o,text))mdpFailure('DSS已有证书/撤销材料被改写，未视为仅添加信息。');allowed.add(o.id);}
    function list(value){for(const item of array(value,current,'DSS材料数组'))stream(item);if(ref(value))allowed.add(value.id);}
    function vri(value){const d=dictionary(value,current,'VRI项');for(const [k,v]of Object.entries(d)){if(['Cert','OCSP','CRL'].includes(k))list(v);else if(k==='TS')stream(v);else if(k==='TU'){if(!['string','hex'].includes(resolved(v,current)?.kind))mdpFailure('DSS VRI TU不是时间字符串。','invalid');}else if(k==='Type'){if(name(v)!=='VRI')mdpFailure('VRI.Type无效。','invalid');}else mdpFailure('DSS VRI包含未知结构：'+k);}if(ref(value))allowed.add(value.id);}
    try{
      const d=dictionary(catalog.DSS,current,'DSS');for(const [k,v]of Object.entries(d)){if(['Certs','OCSPs','CRLs'].includes(k))list(v);else if(k==='VRI'){const entries=dictionary(v,current,'DSS.VRI');for(const [digest,item]of Object.entries(entries)){if(!/^[\da-f]{40}$/i.test(digest))mdpFailure('DSS VRI键不是40位摘要名。','invalid');vri(item);}if(ref(v))allowed.add(v.id);}else if(k==='Type'){if(name(v)!=='DSS')mdpFailure('DSS.Type无效。','invalid');}else mdpFailure('DSS包含未知结构：'+k);}
      if(oldCatalog.DSS){const old=dictionary(oldCatalog.DSS,previous,'原DSS');for(const k of ['Certs','OCSPs','CRLs'])if(old[k]){const original=array(old[k],previous,'原DSS材料'),now=d[k]?array(d[k],current,'DSS材料'):[];if(original.some(item=>!now.some(v=>sameValue(item,v,text))))mdpFailure('DSS移除了已有验证材料，未视为纯添加。');}if(old.VRI){const a=dictionary(old.VRI,previous,'原VRI'),b=d.VRI?dictionary(d.VRI,current,'VRI'):{};if(Object.keys(a).some(k=>!Object.hasOwn(b,k)))mdpFailure('DSS移除了已有VRI项。');}}
      if(ref(catalog.DSS))allowed.add(catalog.DSS.id);
      if(!sameValue(oldCatalog.DSS,catalog.DSS,text)||[...allowed].some(id=>!sameObject(previous.objects.get(id),current.objects.get(id),text))){
        if(ref(previous.root)===ref(current.root)&&sameValue(previous.objects.get(previous.root.id).value,current.objects.get(current.root.id).value,text,new Set(['DSS'])))allowed.add(current.root.id);
      }
    }catch(e){allowed.clear();issues.push(e.message);}
    return{allowed,issues};
  }
  function appearanceObjects(value,snapshot,forbidden){
    const ids=new Set(),walking=new Set();
    function visit(v){if(v?.kind==='ref'){if(forbidden.has(v.id))mdpFailure('表单外观引用了页面、正文或字段对象，不能归为单纯外观更新。');resolved(v,snapshot);if(walking.has(v.id))return;if(ids.has(v.id))return;ids.add(v.id);walking.add(v.id);visit(snapshot.objects.get(v.id).value);walking.delete(v.id);}else if(v?.kind==='array')for(const item of v.items)visit(item);else if(v?.kind==='dict')for(const item of Object.values(v.entries))visit(item);}
    if(value)visit(value);return ids;
  }
  function checkDocRevision(base,previous,current,baseTree,permission,signatures,text){
    const record={revision:current.number,status:'allowed',changes:[],issues:[]};
    try{
      const beforeTree=formTree(previous,text),afterTree=formTree(current,text);
      const timestampAddition=timestampTreeOnly(previous,current,beforeTree,afterTree,text);
      if(beforeTree.structure!==baseTree.structure&&!timestampTreeOnly(base,previous,baseTree,beforeTree,text)||afterTree.structure!==baseTree.structure&&!timestampTreeOnly(base,current,baseTree,afterTree,text))record.issues.push('字段树/AcroForm关联改变：除必要文档时间戳字段外未确认新增、移除或替换字段可获许可。');
      if(!sameValue(previous.trailer,current.trailer,text,new Set(['Prev','Size','XRefStm','Type','W','Index','Length','Filter','DecodeParms'])))record.issues.push('修订trailer的文档语义发生变化，权限语义未支持。');
      const addedSignatures=new Set(),fieldChanges=new Map(),appearanceAllowed=new Set(),timestampAllowed=new Set(),annotationAllowed=new Set(),dss=dssException(previous,current,text);
      if(dss.issues.length)record.issues.push(...dss.issues);
      for(const sig of signatures)if(sig.type==='DocTimeStamp'&&sig.subFilter==='ETSI.RFC3161'&&sig.coveredRevision===current.number&&!previous.objects.has(sig.objectId)){
        const owners=[...afterTree.fields.values()].filter(f=>f.ft==='Sig'&&ref(f.object.value.entries.V)===`${sig.objectId} ${sig.generation}`),d=current.objects.get(sig.objectId)?.value.entries,known=new Set(['Type','Filter','SubFilter','Contents','ByteRange','M','Name','Reason','Location','ContactInfo']);
        if(owners.length===1&&Object.keys(d).every(k=>known.has(k))){const f=owners[0],old=beforeTree.byId.get(f.id);if(!old&&timestampAddition||old&&!old.object.value.entries.V&&sameValue(old.object.value,f.object.value,text,new Set(['V']))){timestampAllowed.add(f.id);timestampAllowed.add(sig.objectId);}}
      }
      if(timestampAllowed.size&&timestampAddition){if(ref(current.root)===ref(previous.root)&&sameValue(current.objects.get(current.root.id).value,previous.objects.get(previous.root.id).value,text,new Set(['AcroForm','DSS'])))timestampAllowed.add(current.root.id);const form=afterTree.catalog.AcroForm;if(ref(form))timestampAllowed.add(form.id);}
      const forbidden=new Set([...current.objects.values()].filter(o=>['Page','Pages','Catalog'].includes(name(o.value?.entries?.Type))).map(o=>o.id));for(const id of afterTree.byId.keys())forbidden.add(id);for(const o of current.objects.values()){const c=o.value?.entries?.Contents;if(name(o.value?.entries?.Type)==='Page')for(const v of c?.kind==='array'?c.items:[c])if(ref(v))forbidden.add(v.id);}
      // Appearance resources can share fonts/XObjects with page rendering.
      // Follow the actual page rendering dependency graph so a changed shared
      // resource cannot be laundered through a permitted field appearance.
      const pageDependencies=new Set();
      function pageDependency(v){if(v?.kind==='ref'){if(pageDependencies.has(v.id))return;pageDependencies.add(v.id);const o=current.objects.get(v.id);if(o)pageDependency(o.value);}else if(v?.kind==='array')for(const item of v.items)pageDependency(item);else if(v?.kind==='dict')for(const [k,item]of Object.entries(v.entries)){if(['Parent','Annots','AA'].includes(k))continue;pageDependency(item);}}
      for(const o of current.objects.values())if(['Page','Pages'].includes(name(o.value?.entries?.Type)))for(const key of ['Resources','Contents'])pageDependency(o.value.entries[key]);
      for(const id of pageDependencies)if(!sameObject(previous.objects.get(id),current.objects.get(id),text))forbidden.add(id);
      const passive=new Set(['Text','FreeText','Line','Square','Circle','Polygon','PolyLine','Highlight','Underline','Squiggly','StrikeOut','Stamp','Ink','Popup','Caret','Redact']);
      for(const page of current.objects.values())if(name(page.value?.entries?.Type)==='Page'){
        const old=previous.objects.get(page.id);if(!old||!sameValue(old.value,page.value,text,new Set(['Annots'])))continue;
        const list=(snapshot,o)=>o.value.entries.Annots?array(o.value.entries.Annots,snapshot,'Page.Annots'):[],before=list(previous,old),after=list(current,page);
        let valid=true;const candidate=new Set();
        for(const reference of [...before,...after]){
          const snapshot=after.some(v=>ref(v)===ref(reference))?current:previous,annot=snapshot.objects.get(reference.id),d=annot?.value?.entries;
          if(!ref(reference)||!d){valid=false;break;}
          if(!passive.has(name(d.Subtype))&&before.some(v=>ref(v)===ref(reference))&&after.some(v=>ref(v)===ref(reference))&&sameObject(previous.objects.get(reference.id),current.objects.get(reference.id),text))continue;
          if(d.Type&&name(d.Type)!=='Annot'||!passive.has(name(d.Subtype))||d.A||d.AA||d.RichMediaContent||d.FS||d.OC||d.P&&ref(d.P)!==`${page.id} ${page.generation}`){valid=false;break;}
          candidate.add(annot.id);
          if(snapshot===current){const safe={kind:'dict',entries:Object.fromEntries(Object.entries(d).filter(([k])=>!['P','Popup','IRT'].includes(k)))};for(const id of appearanceObjects(safe,current,forbidden))candidate.add(id);}
        }
        if(valid){if(!sameValue(old.value.entries.Annots,page.value.entries.Annots,text))candidate.add(page.id);if(ref(page.value.entries.Annots))candidate.add(page.value.entries.Annots.id);for(const id of candidate)annotationAllowed.add(id);}
      }
      for(const [id,field]of afterTree.byId){
        const old=beforeTree.byId.get(id),baseline=baseTree.byId.get(id);if(!old||!baseline||!field.terminal||!sameValue(old.object.value,field.object.value,text,new Set(['V','I','AS','AP'])))continue;
        if(sameValue(old.object.value.entries.V,field.object.value.entries.V,text))continue;
        const value=field.object.value.entries.V;
        if(field.ft==='Tx'&&['string','hex'].includes(value?.kind))fieldChanges.set(id,'既有简单文本字段只更新直接V值。');
        if(field.ft==='Ch'&&(value?.kind==='string'||value?.kind==='hex'||value?.kind==='array'&&value.items.every(v=>['string','hex'].includes(v.kind)))){const selected=field.object.value.entries.I;if(!selected||selected.kind==='array'&&selected.items.every((v,i,a)=>integer(v)!==null&&(!i||integer(a[i-1])<integer(v))))fieldChanges.set(id,'既有选择字段填写V及有序选择索引，字段定义保持不变。');}
        if(field.ft==='Btn'&&value?.kind==='name'&&!((integer(field.object.value.entries.Ff)||0)&65536))fieldChanges.set(id,'既有复选/单选字段填写名称V，字段定义保持不变。');
        if(field.ft==='Sig'&&(!old.object.value.entries.V||old.object.value.entries.V.kind==='null')&&ref(value)&&
          signatures.some(s=>s.objectId===value.id&&s.generation===value.generation&&s.coveredRevision===current.number)&&!previous.objects.has(value.id)){
          fieldChanges.set(id,'既有空签名字段只新增签名V引用。');addedSignatures.add(value.id);
        }
        if(fieldChanges.has(id)){
          const widgets=field.object.value.entries.Kids?array(field.object.value.entries.Kids,current,'字段Widget'):[];
          const targets=[field.object,...widgets.map(v=>current.objects.get(v.id))];
          for(const widget of targets){const prior=previous.objects.get(widget?.id);if(!prior||!sameValue(prior.value,widget.value,text,new Set(['V','I','AS','AP'])))continue;const d=widget.value.entries;
            for(const target of appearanceObjects(d.AP,current,forbidden))appearanceAllowed.add(target);if(widget.id!==id)appearanceAllowed.add(widget.id);}
        }
      }
      for(const change of current.changes){
        const a=previous.objects.get(change.objectId),b=current.objects.get(change.objectId),item={objectId:change.objectId,generation:change.generation,kind:change.kind,status:'unsupported',reason:'此对象变化尚无已实现的许可证明。'};
        if(a&&b&&sameObject(a,b,text)){item.status='allowed';item.reason='仅重写对象位置，已解析对象值与流字节相同。';}
        else if(change.category==='交叉引用/对象流容器'){item.status='allowed';item.reason='xref/ObjStm结构容器；其中每个有效对象另行比较，不能据容器豁免正文。';}
        else if(dss.allowed.has(change.objectId)){item.status='allowed';item.reason='仅添加DSS验证材料及其必要引用；不据此认可材料真实性、撤销状态或签名信任。';}
        else if(timestampAllowed.has(change.objectId)){item.status='allowed';item.reason='仅添加精确ByteRange绑定的文档时间戳及必要签名字段；时间戳密码学与可信时间另行验证。';}
        else if(change.category==='页面正文内容流'){item.status='violated';item.reason='页面正文内容流改变，不属于DocMDP允许类别。';}
        else if(fieldChanges.has(change.objectId)){item.status=permission===1?'violated':'allowed';item.reason=permission===1?'P=1禁止表单填写或新增签名。':fieldChanges.get(change.objectId);}
        else if(appearanceAllowed.has(change.objectId)){item.status=permission===1?'violated':'allowed';item.reason=permission===1?'P=1禁止表单填写及外观更新。':'本次既有表单填写所绑定的Widget/外观依赖更新，未涉及页面正文。';}
        else if(annotationAllowed.has(change.objectId)){item.status=permission===3?'allowed':'violated';item.reason=permission===3?'P=3允许绑定页面的静态注释及其独立外观增删改；页面正文及共享资源另行核对。':'P=1/2不允许此注释增删改。';}
        else if(addedSignatures.has(change.objectId)){
          const d=b?.value?.entries||{},known=new Set(['Type','Filter','SubFilter','Contents','ByteRange','Name','M','Reason','Location','ContactInfo','Reference']);
          if(Object.keys(d).every(k=>known.has(k))&&!d.Reference){item.status=permission===1?'violated':'allowed';item.reason=permission===1?'P=1禁止新增签名。':'新增签名字典唯一用于预置空签名字段，ByteRange绑定当前修订。';}
          else item.reason='新签名字典含权限声明或其他未支持扩展，未直接视为允许。';
        }else if(permission===1&&name(b?.value?.entries?.Type)!=='DocTimeStamp'&&!afterTree.catalog.DSS){item.status='violated';item.reason='P=1不允许此对象变化。';}
        else if(change.category==='页面结构'){
          const changedKeys=new Set([...Object.keys(a?.value?.entries||{}),...Object.keys(b?.value?.entries||{})].filter(k=>!sameValue(a?.value?.entries?.[k],b?.value?.entries?.[k],text)));
          if(['Contents','Resources','MediaBox','CropBox','Rotate'].some(k=>changedKeys.has(k))){item.status='violated';item.reason='页面正文引用、资源或页面几何属性发生改变。';}
        }
        record.changes.push(item);
      }
      record.status=worst([...record.changes.map(c=>c.status),...(record.issues.length?['unsupported']:[])]);
    }catch(error){record.status=error.mdpStatus||'unsupported';record.issues.push(error.message);}
    return record;
  }
  function* analyzeSteps(input,options={}){
    const report={version:2,status:'not-checked',byteLength:input?.length||0,revisions:[],signatures:[],issues:[],encryption:{present:false},permissions:{docMdp:'not-verified',fieldMdp:'not-verified',note:'未验证DocMDP/FieldMDP许可；签名数学通过和结构变化定位不能证明修改被允许。'}};
    try{
      need(input instanceof Uint8Array&&input.length>=8&&input.length<=128*1048576,'PDF须为原始字节且不超过128 MiB。');
      let text='';for(let i=0;i<input.length;i+=16384)text+=String.fromCharCode(...input.subarray(i,i+16384));need(text.startsWith('%PDF-'),'未找到文件起始PDF头。');
      const tail=/startxref[\x00\t\n\f\r ]+(\d+)[\x00\t\n\f\r ]+%%EOF(?:\r\n|\r|\n)?[\x00\t\n\f\r ]*$/.exec(text);need(tail,'PDF尾部startxref/EOF缺失或有非空追加数据。');
      const codecs=scope.WorkspacePdfCodecs,decodeCache=new Map(),macRevisions=[],authenticatedNonces=new Map();let totalDecoded=0;
      function* decoded(o,security=null){
        need(codecs,'PDF流解析组件未加载。');const explicit=codecs.streamCryptFilter(o.value.entries),type=name(o.value.entries.Type),kind=type==='Metadata'?'metadata':type==='EmbeddedFile'?'embedded':'stream';
        if(security?.ensure)yield* security.ensure(security.filterName(kind,explicit));
        const key=o.start+':'+(security?(security.cacheIdentity??security.revision):'plain');if(decodeCache.has(key))return decodeCache.get(key);
        let source=input.subarray(o.stream.start,o.stream.end);
        if(security)source=o.authenticatedData??security.decrypt(source,o.id,o.generation,kind,explicit,'stream:'+o.id+':'+o.generation+':'+o.stream.start+':'+o.stream.end);delete o.authenticatedData;
        const out=yield* codecs.decodeSteps(source,o.value.entries,Boolean(security));totalDecoded+=out.length;need(totalDecoded<=128*1048576,'PDF累计结构流解码超过128 MiB。');decodeCache.set(key,out);return out;
      }
      function parseIndirect(at,limit,expectedId=null,expectedGeneration=null,lengthResolver=null){
        const h=/^(\d+)[\x00\t\n\f\r ]+(\d+)[\x00\t\n\f\r ]+obj(?=[\x00\t\n\f\r /<\[(])/.exec(text.slice(at,at+96));need(h,'xref未指向有效对象头，偏移 '+at+'。');const id=Number(h[1]),generation=Number(h[2]);need((expectedId===null||id===expectedId)&&(expectedGeneration===null||generation===expectedGeneration),'xref未指向对应对象头：'+expectedId+'。');
        const r=reader(text,at+h[0].length,limit),value=r.value();r.skip();let stream=null;
        if(r.word('stream')){need(value.kind==='dict','PDF流缺少字典。');if(text[r.at]==='\r'&&text[r.at+1]==='\n')r.at+=2;else if(text[r.at]==='\n')r.at++;else throw Error('PDF stream关键字后缺少换行。');let length=integer(value.entries.Length);if(length===null&&ref(value.entries.Length)&&lengthResolver)length=lengthResolver(value.entries.Length);need(length!==null&&length<=limit-r.at,'PDF流Length无效或越界。');stream={start:r.at,end:r.at+length};r.at+=length;need(r.word('endstream'),'PDF流Length不指向endstream。');}
        need(r.word('endobj'),'PDF对象缺少endobj：'+id+'。');return{id,generation,start:at,end:r.at,value,stream};
      }
      function* xrefStream(at){
        const o=parseIndirect(at,input.length),d=o.value?.entries;need(o.stream&&name(d?.Type)==='XRef','startxref没有指向xref表或XRef流。');
        const size=integer(d.Size),w=d.W?.kind==='array'?d.W.items.map(integer):[];need(size>0&&size<=1000000&&w.length===3&&w.every(n=>n!==null&&n<=8)&&w.reduce((a,b)=>a+b,0)>0,'XRef流Size/W无效。');
        const indexes=d.Index?(d.Index.kind==='array'?d.Index.items.map(integer):[]):[0,size];need(indexes.length>0&&indexes.length%2===0&&indexes.every(v=>v!==null),'XRef流Index无效。');
        const data=yield* decoded(o),entries=new Map(),row=w.reduce((a,b)=>a+b,0);let atData=0;
        const get=len=>{let v=0;for(let i=0;i<len;i++)v=v*256+data[atData++];need(Number.isSafeInteger(v),'XRef流字段超出精确整数范围。');return v;};
        for(let i=0;i<indexes.length;i+=2){const first=indexes[i],count=indexes[i+1];need(count<=1000000&&first+count<=size&&atData+row*count<=data.length,'XRef流Index/数据长度越界。');for(let j=0;j<count;j++){const id=first+j,type=w[0]?get(w[0]):1,a=get(w[1]),b=get(w[2]);need(!entries.has(id),'XRef流Index重复覆盖对象。');need(type<=2,'XRef流包含未知条目类型。');need(type===2||b<=65535,'XRef流对象代数越界。');entries.set(id,{id,type,offset:type===1?a:0,generation:type===2?0:b,inUse:type!==0,...(type===2?{objectStream:a,index:b}:{})});}}
        need(atData===data.length,'XRef流存在多余条目字节。');need(entries.get(o.id)?.type===1&&entries.get(o.id).offset===at&&entries.get(o.id).generation===o.generation,'XRef流缺少指向自身的准确条目。');return{object:o,entries,trailer:o.value};
      }
      let offset=Number(tail[1]);const reverse=[],seen=new Set();
      while(true){
        need(Number.isSafeInteger(offset)&&offset>0&&offset<text.length&&!seen.has(offset),'PDF Prev循环或交叉引用偏移无效。');need(reverse.length<128,'PDF修订版超过128次。');seen.add(offset);
        const r=reader(text,offset);let entries,trailer,kind='table',xrefObjects=[];
        if(r.word('xref')){
          entries=new Map();while(true){r.skip();if(text.slice(r.at,r.at+7)==='trailer'&&boundary(text[r.at+7])){r.at+=7;break;}const h=/^(\d+)[ \t]+(\d+)[ \t]*(?:\r\n|\r|\n)/.exec(text.slice(r.at,r.at+80));need(h,'xref分段头无效，偏移 '+r.at+'。');r.at+=h[0].length;const first=Number(h[1]),count=Number(h[2]);need(Number.isSafeInteger(first)&&Number.isSafeInteger(count)&&count<=1000000&&first+count<=1000000,'xref条目范围超过支持上限。');for(let i=0;i<count;i++){const e=/^(\d{10}) (\d{5}) ([nf])(?: \r\n| \r| \n|\r\n|\r|\n)/.exec(text.slice(r.at,r.at+24));need(e,'xref条目格式错误，偏移 '+r.at+'。');need(!entries.has(first+i),'xref存在重复对象编号。');r.at+=e[0].length;entries.set(first+i,{id:first+i,type:e[3]==='n'?1:0,offset:Number(e[1]),generation:Number(e[2]),inUse:e[3]==='n'});}}
          trailer=r.value();need(trailer.kind==='dict','PDF trailer不是字典。');
          if(trailer.entries.XRefStm){const hybridAt=integer(trailer.entries.XRefStm);need(hybridAt>0&&hybridAt<offset,'混合XRefStm偏移无效。');const hybrid=yield* xrefStream(hybridAt);for(const [id,e]of hybrid.entries)entries.set(id,e);xrefObjects.push(hybrid.object);kind='hybrid';}
        }else{const stream=yield* xrefStream(offset);entries=stream.entries;trailer=stream.trailer;xrefObjects.push(stream.object);r.at=stream.object.end;kind='stream';}
        const size=integer(trailer.entries.Size);need(size!==null&&size>0&&[...entries.keys()].every(id=>id<size),'trailer Size与xref条目不一致。');r.skip();
        // ISO 32000-1 F.3.4: the first-page section may be a table or stream;
        // its optional startxref/EOF is ignored. Prev points forward to the
        // main section, while the real final startxref points back here.
        // Merge these two physical partitions, never invent a signed revision.
        if(integer(trailer.entries.Prev)>offset){
          const first=reader(text,0);first.skip();const linear=parseIndirect(first.at,input.length),ld=linear.value?.entries,main=integer(trailer.entries.Prev);
          need(ld&&linear.end<=offset&&integer(ld.Linearized)===1&&integer(ld.L)>main&&integer(ld.L)<=input.length&&integer(ld.N)>0&&integer(ld.O)>0&&!seen.has(main),'向前Prev仅允许受有效Linearized字典约束的初始xref；不能回到已访问的xref。');seen.add(main);
          if(r.word('startxref')){need(integer(r.value())!==null,'线性化初始startxref不是整数。');while(white(text[r.at]))r.at++;need(text.slice(r.at,r.at+5)==='%%EOF'&&boundary(text[r.at+5]),'线性化初始xref缺少EOF。');r.at+=5;if(text[r.at]==='\r')r.at++;if(text[r.at]==='\n')r.at++;}const initialEnd=r.at;
          const mr=reader(text,main);let mainEntries,mt,mainKind;
          if(mr.word('xref')){mainKind='table';mainEntries=new Map();while(true){mr.skip();if(mr.word('trailer'))break;const h=/^(\d+)[ \t]+(\d+)[ \t]*(?:\r\n|\r|\n)/.exec(text.slice(mr.at,mr.at+80));need(h,'线性化主xref分段头无效。');mr.at+=h[0].length;const begin=Number(h[1]),count=Number(h[2]);need(Number.isSafeInteger(begin)&&Number.isSafeInteger(count)&&begin+count<=1000000,'线性化主xref超限。');for(let j=0;j<count;j++){const e=/^(\d{10}) (\d{5}) ([nf])(?: \r\n| \r| \n|\r\n|\r|\n)/.exec(text.slice(mr.at,mr.at+24));need(e&&!mainEntries.has(begin+j),'线性化主xref条目无效或重复。');mr.at+=e[0].length;mainEntries.set(begin+j,{id:begin+j,type:e[3]==='n'?1:0,offset:Number(e[1]),generation:Number(e[2]),inUse:e[3]==='n'});}}mt=mr.value();}
          else{mainKind='stream';const stream=yield* xrefStream(main);mainEntries=stream.entries;mt=stream.trailer;xrefObjects.push(stream.object);mr.at=stream.object.end;const t=integer(ld.T);need(t!==null&&t>offset&&t<=main,'线性化T未指向主xref流或其紧邻前导空白。');let tp=t;while(tp<main&&white(text[tp]))tp++;need(tp===main,'线性化T未指向主xref流或其紧邻前导空白。');}
          need(mt.kind==='dict'&&!mt.entries.Prev,'线性化主trailer无效或含额外历史边。');need(mr.word('startxref')&&integer(mr.value())===offset,'线性化最终startxref不匹配初始xref。');while(white(text[mr.at]))mr.at++;need(text.slice(mr.at,mr.at+5)==='%%EOF'&&boundary(text[mr.at+5]),'线性化主xref缺少EOF。');const eofTokenEnd=mr.at+5;mr.at=eofTokenEnd;if(text[mr.at]==='\r')mr.at++;if(text[mr.at]==='\n')mr.at++;need(mr.at===integer(ld.L),'线性化L与原始修订EOF长度不一致。');
          for(const [id,e]of entries)mainEntries.set(id,e);need([...mainEntries.keys()].every(id=>id<size),'线性化合并xref超出Size。');reverse.push({xrefOffset:offset,objectLimit:main,eofTokenEnd,end:mr.at,entries:mainEntries,trailer:{...trailer,entries:{...mt.entries,...trailer.entries,Prev:undefined}},kind:'linearized-'+mainKind,xrefObjects,bodySkips:[{start:offset,end:initialEnd}]});break;
        }
        need(r.word('startxref'),'trailer之后缺少startxref。');const sx=r.value();
        need(integer(sx)===offset,'修订版startxref与xref位置不一致。');
        while(white(text[r.at]))r.at++;need(text.slice(r.at,r.at+5)==='%%EOF'&&boundary(text[r.at+5]),'修订版缺少EOF。');const eofTokenEnd=r.at+5;r.at=eofTokenEnd;if(text[r.at]==='\r')r.at++;if(text[r.at]==='\n')r.at++;const end=r.at;
        const prev=trailer.entries.Prev?integer(trailer.entries.Prev):null;need(!trailer.entries.Prev||prev!==null&&prev>0&&prev<offset,'Prev须为更早的直接xref偏移。');reverse.push({xrefOffset:offset,eofTokenEnd,end,entries,trailer,kind,xrefObjects});if(prev===null)break;offset=prev;
      }
      const revisions=reverse.reverse();need(revisions.at(-1).eofTokenEnd===tail.index+tail[0].indexOf('%%EOF')+5,'末尾EOF不属于已验证链。');
      const effective=new Map(),previousObjects=new Map(),signatureOffsets=new Set(),snapshots=[];let parsedObjectCount=0,priorTrailer={};
      for(let index=0;index<revisions.length;index++){
        const rev=revisions[index],start=index?revisions[index-1].end:0,objectLimit=rev.objectLimit??rev.xrefOffset;need(!index||start<rev.xrefOffset,'PDF修订版区间重叠。');for(const [id,e]of rev.entries)effective.set(id,e);
        // Root/Info/ID/Encrypt may be inherited in an incremental trailer.
        const trailer={...rev.trailer,entries:{...priorTrailer,...rev.trailer.entries}};priorTrailer=trailer.entries;
        const objects=new Map(),reading=new Set(),objStreams=new Map(),structuralIds=new Set(rev.xrefObjects.map(o=>o.id));let security=null;const encryptRef=trailer.entries.Encrypt;
        function decryptStrings(value,id,generation,skipContents=false){if(value?.kind==='string'||value?.kind==='hex'){value.bytes=security.decrypt(Uint8Array.from(stringBytes(value,text)),id,generation,'string',undefined,'string:'+id+':'+generation+':'+value.start+':'+value.end);return;}if(value?.kind==='array')for(const v of value.items)decryptStrings(v,id,generation);if(value?.kind==='dict')for(const [key,v]of Object.entries(value.entries)){if(skipContents&&key==='Contents')continue;decryptStrings(v,id,generation);}}
        function* object(id){
          if(objects.has(id))return objects.get(id);need(++parsedObjectCount<=200000,'PDF累计对象解析量超过支持上限。');const e=effective.get(id);need(e?.inUse,'PDF对象引用未定义或已删除：'+id+'。');need(!reading.has(id),'PDF对象流/Length引用循环。');reading.add(id);let o;
          if(e.type===2){
            need(e.objectStream!==id&&e.generation===0,'PDF压缩对象引用无效。');const container=yield* object(e.objectStream);need(container.stream&&name(container.value?.entries?.Type)==='ObjStm'&&!container.compressed,'压缩对象不在普通ObjStm流内。');
            let items=objStreams.get(e.objectStream);if(!items){const d=container.value.entries,N=integer(d.N),first=integer(d.First),data=yield* decoded(container,security);need(N!==null&&N<=100000&&first!==null&&first<=data.length,'ObjStm的N/First无效。');const decodedText=codecs.binary(data),header=reader(decodedText,0,first),pairs=[];const unique=new Set();for(let i=0;i<N;i++){const objectId=integer(header.value()),relative=integer(header.value());need(objectId!==null&&objectId>0&&relative!==null&&!unique.has(objectId),'ObjStm对象编号/偏移无效。');unique.add(objectId);pairs.push({id:objectId,relative});}header.skip();need(header.at===first,'ObjStm First之前存在多余数据。');items=pairs.map((p,i)=>{const begin=first+p.relative,end=i+1<N?first+pairs[i+1].relative:data.length;need(begin>=first&&begin<end&&end<=data.length,'ObjStm对象边界无效。');const r=reader(decodedText,begin,end),value=r.value();r.skip();need(r.at===end,'ObjStm对象含额外数据。');need(!(value.kind==='dict'&&value.entries.ByteRange),'签名字典不能存放在对象流中。');return{id:p.id,generation:0,start:container.start,end:container.end,value,stream:null,compressed:{objectStream:e.objectStream,index:i,decodedRange:[begin,end]}};});objStreams.set(e.objectStream,items);}
            o=items[e.index];need(o&&o.id===id,'XRef压缩对象索引与ObjStm编号不一致。');
          }else{
            const isXref=rev.xrefObjects.find(x=>x.id===id&&x.start===e.offset);need(e.offset>0&&(e.offset<objectLimit||isXref)&&e.generation<=65535,'PDF对象偏移/代数越界：'+id+'。');
            // Parse Length dependencies first using a bounded dictionary peek;
            // the final parse still validates the original exact endstream.
            if(isXref)o=isXref;
            else{const h=/^\d+[\x00\t\n\f\r ]+\d+[\x00\t\n\f\r ]+obj/.exec(text.slice(e.offset,e.offset+96));need(h,'PDF对象头无效。');const peek=reader(text,e.offset+h[0].length,objectLimit),v=peek.value();let lengthValue=null;if(ref(v?.entries?.Length)){const target=effective.get(v.entries.Length.id);need(target?.generation===v.entries.Length.generation&&target.type!==2,'流Length引用代数错误或位于对象流。');lengthValue=integer((yield* object(v.entries.Length.id)).value);}
              o=parseIndirect(e.offset,objectLimit,id,e.generation,()=>lengthValue);}
            if(security&&id!==encryptRef?.id&&name(o.value?.entries?.Type)!=='XRef'){
              const d=o.value?.entries||{};if(security.ensure)yield* security.ensure(security.filterName('string'));
              if(o.stream){const explicit=codecs.streamCryptFilter(d),kind=name(d.Type)==='Metadata'?'metadata':name(d.Type)==='EmbeddedFile'?'embedded':'stream';if(security.ensure)yield* security.ensure(security.filterName(kind,explicit));else security.validateFilter?.(kind,explicit);if(security.isAuthenticatedFilter?.(kind,explicit)){const plain=security.decrypt(input.subarray(o.stream.start,o.stream.end),id,o.generation,kind,explicit,'stream:'+id+':'+o.generation+':'+o.stream.start+':'+o.stream.end);if(name(d.Type)==='ObjStm')o.authenticatedData=plain;}}
              decryptStrings(o.value,id,o.generation,Boolean(d.ByteRange&&d.Contents));
            }
          }
          objects.set(id,o);reading.delete(id);return o;
        }
        if(encryptRef){
          report.encryption={present:true,status:'password-required'};need(ref(encryptRef),'Encrypt必须为间接字典。');const enc=yield* object(encryptRef.id);need(enc.generation===encryptRef.generation&&enc.value.kind==='dict'&&!enc.compressed,'Encrypt字典引用无效。');
          need(name(enc.value.entries.Filter),'PDF加密字典缺少安全处理器Filter。');need(codecs,'PDF解密处理组件未加载。');
          if(name(enc.value.entries.Filter)==='Adobe.PubSec'){
            report.encryption={present:true,status:'recipient-required',handler:'Adobe.PubSec'};const plan=codecs.pubsecPlan(enc.value.entries,v=>stringBytes(v,text));
            security=codecs.pubsecContext(plan,authenticatedNonces);security.ensure=function*(filterName){const filter=security.filterPlan(filterName);if(!filter)return;const opened=yield{kind:'pubsec-open',recipients:filter.recipients,contentLength:filter.contentLength};security.addFilter(filterName,codecs.pubsecSecurity(filter,opened.content,opened,options.recordStep));};
          }else{
            if(name(enc.value.entries.Filter)!=='Standard')unsupported('PDF使用未支持的安全处理器：'+name(enc.value.entries.Filter)+'。');
            if(options.password===undefined)throw Object.assign(Error('此PDF已加密，请填写PDF打开口令后重新检查。'),{passwordRequired:true});const id=trailer.entries.ID?.items?.[0];need(id,'加密PDF缺少文件ID。');security=codecs.security(enc.value.entries,Uint8Array.from(stringBytes(id,text)),String(options.password),v=>stringBytes(v,text),options.recordStep);security.setAuthenticationHistory?.(authenticatedNonces);
            report.encryption={present:true,status:'authenticated',revision:security.revision,algorithm:security.algorithm,passwordRole:security.role,note:'口令仅解密原对象供结构核对；CMS仍对原文件ByteRange字节验签，不重写PDF。'};
          }
        }
        for(const [id,e]of effective)if(e.inUse)yield* object(id);
        if(security?.evidence)report.encryption={present:true,status:security.evidence.cryptFilters.length?'authenticated':'identity-only',...security.evidence,note:'按实际字符串、默认流、附件及显式Crypt分别选取过滤器；匹配私钥只解封所用CMS。原对象解密供结构核对，不证明文件完整性、签名或证书信任。'};
        if(security?.objectAuthentication?.verifiedObjects)report.encryption.objectAuthentication=security.objectAuthentication;
        const root=trailer.entries.Root;need(ref(root)&&effective.get(root.id)?.generation===root.generation,'Root引用/代数无效。');const catalog=(yield* object(root.id)).value;need(name(catalog?.entries?.Type)==='Catalog','Root未指向当前Catalog。');
        const resolveExtension=function*(v){return ref(v)?(yield* object(v.id)).value:v;},extensions=yield* resolveExtension(catalog.entries.Extensions),iso=yield* resolveExtension(extensions?.entries?.ISO_),extensionDeclarations=[];
        for(const item of iso?.kind==='array'?iso.items:iso?[iso]:[]){const value=yield* resolveExtension(item);if(value?.kind==='dict')extensionDeclarations.push(value.entries);}
        const macExtensionDeclared=extensionDeclarations.some(d=>integer(d.ExtensionLevel)===32004);
        if(security&&(security.revision===7||security.revision==='PubSec-6')){
          const declaration=extensionDeclarations.find(d=>integer(d.ExtensionLevel)===32003),issues=[];if(!declaration)issues.push('Catalog/Extensions未声明ISO_ 32003扩展');else{
            if(iso?.kind!=='array')issues.push('ISO_扩展未使用数组形式');if(name(declaration.Type)!=='DeveloperExtensions')issues.push('Type不是DeveloperExtensions');if(name(declaration.BaseVersion)!=='2.0')issues.push('BaseVersion不是2.0');
            const revision=declaration.ExtensionRevision,url=declaration.URL;if(!revision||!['hex','string'].includes(revision.kind)||codecs.binary(Uint8Array.from(stringBytes(revision,text)))!==':2023')issues.push('ExtensionRevision不是:2023');if(!url||!['hex','string'].includes(url.kind)||codecs.binary(Uint8Array.from(stringBytes(url,text)))!=='https://www.iso.org/standard/45876.html')issues.push('URL不是正式扩展标识');
          }
          const version=name(catalog.entries.Version)||/^%PDF-(\d\.\d)/.exec(text)?.[1];if(version!=='2.0')issues.push('有效PDF版本不是2.0');report.encryption.extension={standard:'ISO/TS 32003:2023',status:issues.length?'nonconforming-declaration':'declared',issues,note:'声明问题单独报告；AESV4参数和实际认证结果仍独立核对，未重写原文件。'};
        }
        const spans=[...objects.values()].filter(o=>!o.compressed&&o.start<objectLimit).sort((a,b)=>a.start-b.start);for(let i=1;i<spans.length;i++)need(spans[i].start>=spans[i-1].end,'xref对象范围重叠。');
        const spanAt=new Map([...spans,...(rev.bodySkips||[])].map(o=>[o.start,o]));const body=reader(text,index?start:0,objectLimit);body.skip();while(body.at<objectLimit){const o=spanAt.get(body.at);need(o,'修订正文中存在未被xref绑定的对象/额外数据，偏移 '+body.at+'。');body.at=o.end;body.skip();}
        const contentIds=new Set();for(const o of objects.values())if(name(o.value?.entries?.Type)==='Page'){const contents=o.value.entries.Contents;for(const v of contents?.kind==='array'?contents.items:[contents])if(ref(v))contentIds.add(v.id);}
        const classify=o=>{const d=o?.value?.entries||{},type=name(d.Type),ft=name(d.FT);if(type==='XRef'||type==='ObjStm')return'交叉引用/对象流容器';if(type==='Sig'||type==='DocTimeStamp')return'新增/更新签名字典';if(ft)return ft==='Sig'?'签名表单字段':'表单字段/值';if(type==='Annot'||name(d.Subtype)==='Widget')return'注释/表单外观';if(contentIds.has(o?.id))return'页面正文内容流';if(type==='Page'||type==='Pages')return'页面结构';if(type==='Catalog')return'文档目录/引用';return o?.stream?'其他流对象':'其他对象';};
        const changes=[];for(const [id,e]of effective){const now=objects.get(id),before=previousObjects.get(id);if(now&&(!before||now.start!==before.start||now.generation!==before.generation||JSON.stringify(now.compressed)!==JSON.stringify(before.compressed))){changes.push({objectId:id,generation:e.generation,kind:before?'modified':'added',category:classify(now),range:[now.start,now.end],previousRange:before?[before.start,before.end]:null,...(now.compressed?{compressed:now.compressed}:{})});}else if(!now&&before)changes.push({objectId:id,generation:e.generation,kind:'deleted',category:classify(before),range:null,previousRange:[before.start,before.end]});}
        for(const o of objects.values()){const d=o.value?.entries;if(!d||!d.ByteRange||!d.Contents||signatureOffsets.has(o.start))continue;signatureOffsets.add(o.start);const range=d.ByteRange.kind==='array'?d.ByteRange.items.map(integer):[],contents=d.Contents;report.signatures.push({objectId:o.id,generation:o.generation,objectOffset:o.start,objectRange:[o.start,o.end],introducedRevision:index+1,byteRange:range,contentsRange:[contents.start,contents.end],hexContents:contents.kind==='hex',type:name(d.Type),subFilter:name(d.SubFilter),dictionaryMetadata:signatureDictionaryMetadata(d,{objects},text,security),docMdpPresent:null,fieldMdpPresent:null});}
        snapshots.push({number:index+1,objects,root,trailer,changes,structuralIds});
        report.revisions.push({number:index+1,start,end:rev.end,eofTokenEnd:rev.eofTokenEnd,xrefOffset:rev.xrefOffset,xrefKind:rev.kind,prevXref:index?revisions[index-1].xrefOffset:null,objectCount:objects.size,compressedObjectCount:[...objects.values()].filter(o=>o.compressed).length,changes});previousObjects.clear();for(const [id,o]of objects)previousObjects.set(id,o);
        const authCode=trailer.entries.AuthCode,encrypt=encryptRef?(yield* object(encryptRef.id)).value.entries:{};
        if(authCode||encrypt.KDFSalt||macExtensionDeclared||security&&scope.WorkspacePdfMac){
          if(!scope.WorkspacePdfMac?.verify)unsupported('PDF MAC验证组件未加载，未将MAC保护文件按普通加密PDF处理。');
          let fileKey;try{
            if(authCode||encrypt.KDFSalt){if(name(encrypt.Filter)==='Adobe.PubSec')yield* security.ensure('DefaultCryptFilter');fileKey=security?.getMacKey?.();}
            const mac=yield{kind:'pdf-mac',input,authCode,encrypt,fileKey,required:macExtensionDeclared,revisionEnd:rev.end,eofTokenEnd:rev.eofTokenEnd,objects,stringBytes:v=>stringBytes(v,text)};
            macRevisions.push({revision:index+1,...mac});report.encryption.mac=mac;report.encryption.macRevisions=[...macRevisions];
            if(mac.status!=='valid'&&mac.status!=='absent'){report.structureStatus='checked';if(mac.status==='unsupported')unsupported(mac.reason||'PDF MAC配置尚未支持。');throw Error(mac.reason||'PDF MAC验证失败。');}
          }finally{fileKey?.fill(0);}
        }

      }
      for(const sig of report.signatures){const r=sig.byteRange,valid=r.length===4&&r.every(Number.isSafeInteger)&&r.every(n=>n>=0)&&r[0]===0&&r[1]>0&&r[2]>r[1]&&r[2]+r[3]<=input.length&&sig.hexContents&&r[1]===sig.contentsRange[0]&&r[2]===sig.contentsRange[1];const end=valid?r[2]+r[3]:-1,rev=report.revisions.find(r=>end>=r.eofTokenEnd&&end<=r.end);sig.coveredRevision=valid&&rev&&sig.introducedRevision===rev.number?rev.number:null;sig.coverageStatus=sig.coveredRevision?'bound':'invalid';sig.signedEnd=end;sig.postSignatureChanges=sig.coveredRevision?report.revisions.filter(r=>r.number>sig.coveredRevision).map(r=>({revision:r.number,range:[r.start,r.end],changes:r.changes})):[];}
      for(const sig of report.signatures){sig.permissions=mdpEvidence(sig,snapshots,report.signatures,text);sig.docMdpPresent=sig.permissions.docMdpDeclared||(sig.permissions.declarationsComplete?false:null);sig.fieldMdpPresent=sig.permissions.fieldMdpDeclared||(sig.permissions.declarationsComplete?false:null);}
      report.permissions={docMdp:'per-signature',fieldMdp:'per-signature',note:'按每个签名的受保护版本分别核对DocMDP/FieldMDP；未覆盖结构不作通过判断。'};
      report.status='checked';report.scope='原始字节传统/流/混合xref修订链、已解码压缩对象、对象偏移/边界与逐签名Contents/EOF绑定；已支持的DocMDP/FieldMDP结构权限逐项判定，不渲染或判定视觉等价。';
    }catch(error){if(error.name==='AbortError')throw error;report.status=error.recipientRequired?'recipient-required':error.passwordRequired?'password-required':error.unsupported?'unsupported':'invalid';report.issues.push(error.message);}
    return report;
  }
  function analyze(input,options={}){
    const steps=analyzeSteps(input,options),r=steps.next();if(r.done)return r.value;
    steps.return();return{version:2,status:'unsupported',byteLength:input?.length||0,revisions:[],signatures:[],issues:['压缩或公钥收件人PDF需要异步入口；请使用analyzeAsync。'],permissions:{docMdp:'not-verified',fieldMdp:'not-verified'}};
  }
  async function analyzeAsync(input,options={}){
    if(options.password===undefined&&typeof scope.WorkspacePdfPassword==='function')options={...options,password:scope.WorkspacePdfPassword()};
    const observe=options.observe??(typeof scope.WorkspacePdfLearningObserver==='function'?scope.WorkspacePdfLearningObserver():null);
    let credential=options.recipient,open=options.openRecipient,providerChecked=false;const openedCache=new Map(),observed=[];
    const current=()=>{options.current?.();credential?.current?.();};
    const steps=analyzeSteps(input,{...options,recordStep:step=>{if(observed.length<512)observed.push(step);}});let r=steps.next();try{while(!r.done){try{
      current();let result;if(r.value.kind==='pubsec-open'){
        if(!providerChecked){providerChecked=true;if(credential===undefined&&typeof scope.WorkspacePdfRecipientCredentials==='function')credential=await scope.WorkspacePdfRecipientCredentials();if(!open)open=credential?.open;}
        if(!credential?.certificate?.length||!credential?.privateKey?.length)throw Object.assign(Error('此PDF使用证书收件人加密，请提供匹配的收件人证书和私钥。'),{recipientRequired:true});
        need(typeof open==='function','PDF公钥收件人需要可用的本地CMS解封引擎，不能退回替代算法。');current();
        const groupKey=r.value.recipients.map(v=>v.length+':'+scope.WorkspacePdfCodecs.binary(v)).join('');result=openedCache.get(groupKey);
        if(!result){let last;for(let group=0;group<r.value.recipients.length;group++){
          current();try{const value=await open(r.value.recipients[group],credential);current();need(value?.content instanceof Uint8Array&&value.content.length===(r.value.contentLength??24),'本地引擎未返回合法的PDF收件人内容，当前过滤器需要'+(r.value.contentLength??24)+'字节。');result={...value,group};for(const step of Array.isArray(value.learningSteps)?value.learningSteps:[])if(observed.length<512)observed.push(step);break;}catch(error){current();if(error.name==='AbortError')throw error;last=error;if(error.code!=='CMS_RECIPIENT_NOT_FOUND')throw error;}
        }need(result,last?.message||'证书与PDF收件人均不匹配。');openedCache.set(groupKey,result);}
      }else if(r.value.kind==='pdf-mac')result=await scope.WorkspacePdfMac.verify({...r.value,current,recordStep:step=>{if(observed.length<512)observed.push(step);}});else result=await scope.WorkspacePdfCodecs.perform(r.value);current();r=steps.next(result);
    }catch(error){r=steps.throw(error);}}current();if(r.value.status==='checked'){try{(credential?.observe??observe)?.(observed);}catch{/* Display-only observers cannot change PDF validation. */}current();}return r.value;
    }finally{credential?.dispose?.();}
  }
  function forSignature(report,range){const matches=(report.signatures||[]).filter(s=>JSON.stringify(s.byteRange)===JSON.stringify(range)),signature=matches.length===1?matches[0]:null;return{status:report.status,structureStatus:report.structureStatus??(report.status==='checked'?'checked':'not-verified'),mac:report.encryption?.mac,macRevisions:report.encryption?.macRevisions,objectAuthentication:report.encryption?.objectAuthentication,scope:report.scope||'',issues:[...report.issues],encryption:report.encryption,revisionCount:report.revisions.length,revisions:report.revisions,permissions:signature?.permissions||report.permissions,signature};}
  scope.WorkspacePdfRevisions=Object.freeze({analyze,analyzeAsync,forSignature});
})(globalThis);
