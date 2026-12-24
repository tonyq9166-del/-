/* Independent file tools, with original-byte results and complete workspace state. */
(() => {
  'use strict';
  const ids=['file-cipher','file-signature','file-digest','file-compare','file-encoding','file-view'],models=new Map(),views=new Map(),jobs=new Map(),inspections=new Map(),keyHints=new WeakMap();
  const R=globalThis.WorkspaceSessionRegistry,wp=globalThis.WorkspaceProductivity,host=document.getElementById('content');
  if(!R||!wp||!host)return;
  const titles={'file-cipher':'文件加解密','file-signature':'文件签名验签','file-digest':'文件摘要与完整性校验','file-compare':'文件比较','file-encoding':'文件编码与还原','file-view':'文件内容查看与提取'};
  const create=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e;};
  const bytesLabel=n=>`${Number(n).toLocaleString()} 字节`;
  // File/Blob construction normalizes only its MIME label to ASCII lowercase.
  // Retained report metadata keeps its original spelling; all other source
  // attributes and the actual attachment remain strictly bound.
  const fileSourceMatches=(meta,file)=>file instanceof File&&meta&&['name','size','lastModified'].every(key=>meta[key]===file[key])&&typeof meta.type==='string'&&/^[\x20-\x7e]*$/.test(meta.type)&&meta.type.toLowerCase()===file.type.toLowerCase();
  function fresh(id){
    const parameters={
      'file-cipher':{action:'encrypt',algorithm:'SM4',keyMode:'raw',format:'container',keyHex:'',password:'',nonceHex:'',saltHex:'',aadHex:'',tagHex:'',iterations:'200000',envelopeMode:'GCM',certificateText:'',privateKeyText:'',privateKeyPassword:''},
      'file-signature':{action:'verify',profile:'auto',signatureEncoding:'der',sm2Id:'1234567812345678',keyText:'',certificateText:'',signatureHex:'',sm9Identity:'',masterPublicText:'',privateKeyPassword:'',privateKeyPrivacyPassword:'',privateKeyEntry:''},
      'file-digest':{algorithm:'SM3',mode:'digest',keyHex:'',expectedHex:''},'file-compare':{action:'compare'},
      'file-encoding':{action:'encode',format:'base64',textEncoding:'utf-8',whitespace:'ignore',lineWidth:'0',newline:'lf'},
      'file-view':{action:'view',offset:'0',pageSize:'1024',textEncoding:'ascii',start:'0',length:'0'}
    },files={primary:[],key:[],certificate:[],signature:[],manifest:[]};if(id==='file-compare')files.secondary=[];if(id==='file-signature')files.master=[];
    return {version:1,id,params:parameters[id],files,queue:null,results:[],trace:[],omitted:0,status:'选择文件后执行；原文件不会被覆盖。',statusKind:'idle',attemptState:'not-run',historical:false,revision:0};
  }
  // Only fields introduced in this revision may be absent in earlier complete archives.
  const addedParameters={'file-cipher':['envelopeMode','certificateText','privateKeyText','privateKeyPassword'],'file-signature':['sm9Identity','masterPublicText','privateKeyPassword','privateKeyPrivacyPassword','privateKeyEntry']};
  function normalizeParameters(id,value){const template=fresh(id).params;if(!value||typeof value!=='object'||Array.isArray(value))throw Error('文件操作参数无效。');for(const [key,item]of Object.entries(value))if(!Object.hasOwn(template,key)||typeof item!=='string')throw Error('文件操作参数无效。');for(const key of Object.keys(template))if(!Object.hasOwn(value,key)){if(!(addedParameters[id]||[]).includes(key))throw Error('文件操作参数不完整。');value[key]=template[key];}return value;}
  function model(id){if(!models.has(id))models.set(id,fresh(id));return models.get(id);}
  const statusTones=new Set(['idle','info','running','success','warning','error','history','cancelled']);
  function resultTone(r){const failed=r.kind==='cipher'&&r.result?.authenticated===false&&r.result?.authentication!=='created'||r.kind==='signature'&&r.result.verified===false||r.kind==='digest'&&r.queue.items.some(x=>x.status!=='completed'||x.verification==='mismatched')||r.kind==='manifest'&&r.result.rows.some(x=>x.status!=='matched');const attention=r.kind==='compare'&&!r.result.equal||r.kind==='signature'&&(r.result.adaptation?.ambiguous||r.result.warnings?.length);return failed?'error':attention?'warning':'success';}
  function statusChip(text,tone){const node=create('span',text,'status-chip');node.dataset.statusTone=tone;return node;}
  function statusStyle(node,tone){node.dataset.statusTone=statusTones.has(tone)?tone:'info';}
  function storedStatusTone(m){return m.historical?'history':m.attemptState==='running'?'running':m.attemptState==='cancelled'?'cancelled':m.attemptState==='incomplete'?'warning':m.results.some(r=>r.stale)?'history':m.statusKind||'idle';}
  function status(m,text,kind='info',tone=kind){if(text==='请选择真实文件或Blob。')text='请先选择要处理的文件。';if(kind==='error'&&m.id==='file-cipher'){const labels={keyHex:'密钥',nonceHex:'Nonce',saltHex:'Salt',tagHex:'认证标签 Tag',aadHex:'附加认证数据 AAD'};text=text.replace(/^(keyHex|nonceHex|saltHex|tagHex|aadHex)(?=须|必须|文本)/,id=>labels[id]);}m.status=text;m.statusKind=kind;const e=views.get(m.id)?.querySelector('[data-fo-status]');if(e){e.textContent=text;e.dataset.kind=kind;statusStyle(e,tone);e.setAttribute('role',kind==='error'?'alert':'status');}}
  function field(parent,m,name,label,{options,textarea=false,type='text',help='',wide=false}={}){
    const wrap=create('div',undefined,`fo-control ${wide?'fo-wide':''} ${options?'tool-option':'field'}`);
    if(options)wrap.dataset.optionId=name;else wrap.dataset.fieldId=name;
    const uid=`fo-${m.id}-${name}`,caption=create('label',label,'field-label');caption.htmlFor=uid;wrap.append(caption);
    const control=create(options?'select':textarea?'textarea':'input');control.id=uid;control.dataset.foParam=name;
    if(options){control.className='option-select';for(const [value,title]of options){const o=create('option',title);o.value=value;control.append(o);}}else if(!textarea)control.type=type;
    control.value=m.params[name]??'';control.spellcheck=false;wrap.append(control);if(help)wrap.append(create('span',help,'fo-help'));
    parent.append(wrap);return wrap;
  }
  function fileField(parent,m,name,label,{multiple=false,directory=false,accept='',wide=true,help=''}={}){
    const box=create('div',undefined,`fo-control fo-drop ${wide?'fo-wide':''} field`);box.dataset.foDrop=name;box.dataset.fieldId=name==='primary'?'file':name+'File';
    const uid=`fo-${m.id}-${name}-file`,caption=create('label',label,'field-label');caption.htmlFor=uid;
    const surface=create('div',undefined,'fo-file-surface'),choices=create('div',undefined,'fo-file-choices');box.append(caption,surface);
    const picker=create('input');picker.type='file';picker.id=uid;picker.dataset.foFile=name;picker.multiple=multiple;if(accept)picker.accept=accept;
    picker.hidden=true;const choose=button(multiple?'添加文件':'选择文件','data-fo-select',name);choose.setAttribute('aria-label',`${multiple?'添加':'选择'}${label}`);choose.addEventListener('click',()=>picker.click());choices.append(choose);
    box.append(picker);
    if(directory){const d=create('input');d.type='file';d.id=uid+'-directory';d.dataset.foFile=name;d.multiple=true;d.setAttribute('webkitdirectory','');d.hidden=true;const chooseDir=button('添加目录','data-fo-select-directory',name);chooseDir.setAttribute('aria-label','添加目录并保留相对路径');chooseDir.addEventListener('click',()=>d.click());choices.append(chooseDir);box.append(d);}
    const empty=create('span',multiple?'尚未添加文件，可拖入文件到此处。':'尚未选择文件，可拖入文件到此处。','fo-file-empty');empty.dataset.foFileEmpty=name;
    const list=create('ul',undefined,'fo-file-list');list.dataset.foFiles=name;surface.append(empty,list,choices,create('span',help||(name==='manifest'?'核验清单时选用；支持本工具导出的 JSON / CSV 清单。':multiple?'可多选文件；不同目录的同名文件不会合并。':'任意扩展名均按原始字节处理。'),'fo-help'));parent.append(box);return box;
  }
  function button(text,attr,value=''){const b=create('button',text);b.type='button';b.setAttribute(attr,value);return b;}
  function optionRow(parent,{band=true}={}){const row=create('div',undefined,`fo-options fo-wide${band?' workbench-options':''}`);parent.append(row);return row;}
  const signatureTextRoles={key:'keyText',signature:'signatureHex',certificate:'certificateText',master:'masterPublicText'};
  function signatureMaterial(parent,m,role,label,help){
    const group=create('section',undefined,'fo-signature-material fo-wide');group.dataset.foMaterialGroup=role;group.setAttribute('aria-label',label);
    const head=create('div',undefined,'fo-signature-material-head'),caption=create('span',label,'fo-signature-material-label'),modes=create('div',undefined,'fo-signature-source-tabs');caption.dataset.foMaterialLabel=role;head.append(caption,modes);group.append(head);
    for(const [mode,title]of [['file','文件'],['paste','粘贴']]){const b=button(title,'data-fo-material-mode',role);b.dataset.mode=mode;b.setAttribute('aria-label',`${label}：使用${title}`);modes.append(b);}
    const file=fileField(group,m,role,label,{help});file.classList.add('fo-signature-source-file');
    const pasted=field(group,m,signatureTextRoles[role],label,{textarea:true,help:role==='signature'?'支持 Hex、Base64 或 PEM，保留实际还原的签名字节。':'支持 PEM、DER 的 Hex / Base64 或 JWK；按真实结构识别材料。'});pasted.classList.add('fo-signature-source-paste');
    const conflict=create('p','文件与粘贴值同时存在。请选择一种来源后执行。','fo-material-conflict');conflict.dataset.foMaterialConflict=role;conflict.setAttribute('role','status');conflict.hidden=true;group.append(conflict);parent.append(group);return group;
  }
  function updateSignatureSources(m){const p=views.get(m.id);if(!p||m.id!=='file-signature')return;for(const [role,key]of Object.entries(signatureTextRoles)){
    const group=p.querySelector(`[data-fo-material-group=${role}]`);if(!group)continue;const hasFile=!!m.files[role]?.length,hasText=!!m.params[key],conflict=hasFile&&hasText;
    const mode=m.materialModes?.[role]||(hasText&&!hasFile?'paste':'file');group.querySelector('.fo-signature-source-file').hidden=!conflict&&mode==='paste';group.querySelector('.fo-signature-source-paste').hidden=!conflict&&mode!=='paste';group.querySelector('[data-fo-material-conflict]').hidden=!conflict;
    for(const b of group.querySelectorAll('[data-fo-material-mode]'))b.setAttribute('aria-pressed',String(!conflict&&b.dataset.mode===mode));
  }}
  async function inspectSignatureKey(m){
    if(m.params.action!=='sign')return;const previous=keyHints.get(m);if(previous?.revision===m.revision)return;
    const hint={revision:m.revision,password:false,pfx:false};keyHints.set(m,hint);const file=m.files.key[0],value=m.params.keyText;let materialText=value;
    try{let bytes;if(file){if(file.size>262144)return;bytes=new Uint8Array(await file.arrayBuffer());if(bytes[0]!==48)try{materialText=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}catch{materialText='';}}
      if(materialText){const C=WorkspaceCertificateConversion;const parsed=globalThis.WorkspaceTextMaterial?.inspect(materialText,{maxBytes:262144,maxCharacters:1048576});bytes=parsed?.recognized&&parsed.bytes?parsed.bytes:/^(?:hex:|0x)?[0-9a-f\s]+$/i.test(materialText)?C.unhex(materialText.replace(/^(?:hex:|0x)/i,'')):parsed?.recognized?null:C.unbase64(materialText.replace(/^base64:/i,''));}if(!bytes)return;
      const C=WorkspaceCertificateConversion,root=C.materialParse(bytes),children=root.children||[];hint.pfx=root.tag===48&&children[0]?.tag===2&&C.number(children[0])===3&&children[1]?.tag===48&&children[1].children[0]?.tag===6&&C.oidValue(children[1].children[0])===C.O.data;hint.password=hint.pfx||C.describe(bytes).kind==='encrypted-private-key';
    }catch{hint.password=/-----BEGIN ENCRYPTED PRIVATE KEY-----|Proc-Type:\s*4,ENCRYPTED/i.test(materialText)||!!file&&/\.(?:pfx|p12)$/i.test(file.name);hint.pfx=!!file&&/\.(?:pfx|p12)$/i.test(file.name);}
    if(models.get(m.id)===m&&hint.revision===m.revision)visibility(m);
  }
  function parameterChanged(m,key,value){
    const previous=m.params[key];if(m.id==='file-signature'&&previous===value)return;m.params[key]=value;
    if(m.id==='file-signature'){
      if(key==='action'&&value==='verify'){m.params.profile='auto';views.get(m.id)?.querySelector('[data-fo-param=profile]')?.setAttribute('data-selection-updated','');const profile=views.get(m.id)?.querySelector('[data-fo-param=profile]');if(profile)profile.value='auto';}
      const role=Object.keys(signatureTextRoles).find(role=>signatureTextRoles[role]===key);
      if(role&&value){m.files[role]=[];(m.materialModes||={})[role]='paste';syncFiles(m);}
    }
    changed(m);visibility(m);
  }
  function build(m){
    const page=create('article',undefined,'tool-page fo-page');page.dataset.toolId=m.id;page.append(create('h1',titles[m.id],'wp-page-heading-sr'));
    const help=m.id==='file-cipher'?'认证通过后才生成解密文件。':m.id==='file-signature'?'':'按文件原始字节校验；多文件可使用摘要清单。';
    const byteHelp={'file-compare':'按相同偏移比较原始字节，查看差异范围和附近字节，并导出报告；插入字节后仍按相同偏移比较。','file-encoding':'在原始文件与 Hex / Base64 文本之间转换，结果保存为新文件。','file-view':'分页查看 Hex 和文本，或按起始偏移与长度提取原始字节。'};
    const introduction=create('p',undefined,'fo-help');if(m.id==='file-signature'){const actionHelp=create('span');actionHelp.dataset.foSignatureHelp='';introduction.append(actionHelp);}introduction.append(document.createTextNode(byteHelp[m.id]||help));page.append(introduction);const form=create('div',undefined,'fo-form');page.append(form);
    if(m.id==='file-cipher'){
      const options=optionRow(form);
      field(options,m,'action','操作',{options:[['encrypt','加密文件'],['decrypt','解密文件']]});
      field(options,m,'algorithm','算法',{options:[['SM4','SM4-GCM'],['AES-128','AES-128-GCM'],['AES-192','AES-192-GCM'],['AES-256','AES-256-GCM']]});
      field(options,m,'format','文件格式',{options:[['auto','自动识别（解密）'],['container','本工具认证封装（.octenc）'],['raw','外部裸 GCM 密文（独立 Tag）'],['sm2-auth-2026','SM2 认证数字信封（DER）']]});
      field(options,m,'keyMode','密钥方式',{options:[['raw','输入原始密钥'],['password','口令派生（PBKDF2-HMAC-SHA256）']]});
      field(options,m,'envelopeMode','信封加密模式',{options:[['GCM','SM4-GCM'],['CCM','SM4-CCM']],help:'解密时从信封读取实际模式。'});
      fileField(form,m,'primary','原文件 / 密文文件',{help:'单文件明文最多 16 MiB；任意扩展名均按原始字节处理。自动适配支持二进制、Hex 和 Base64。'});
      const keys=create('div',undefined,'fo-materials fo-wide');form.append(keys);
      field(keys,m,'keyHex','密钥（Hex）',{help:'SM4/AES-128：16 字节；AES-192：24 字节；AES-256：32 字节。'});
      field(keys,m,'password','口令',{type:'password',help:'按原样使用，包括空格；封装解密按文件头选择密钥方式。'});
      const envelope=create('div',undefined,'fo-form fo-wide');envelope.dataset.foEnvelope='';form.append(envelope);
      const recipient=create('div',undefined,'fo-materials fo-wide');envelope.append(recipient);fileField(recipient,m,'certificate','接收方 SM2 证书',{wide:false,help:'PEM / DER；解密也需要同一接收方证书。'});field(recipient,m,'certificateText','或粘贴接收方证书',{textarea:true,help:'有证书文件时优先使用文件。'});
      const privateKeys=create('div',undefined,'fo-materials fo-wide');privateKeys.dataset.foEnvelopePrivate='';envelope.append(privateKeys);fileField(privateKeys,m,'key','接收方解密私钥',{wide:false,help:'PEM / DER；支持加密 PKCS#8，私钥须与证书配对。'});field(privateKeys,m,'privateKeyText','或粘贴解密私钥',{textarea:true});field(privateKeys,m,'privateKeyPassword','私钥口令',{type:'password',help:'仅加密私钥需要；按原样使用，包括空格。'});
      envelope.append(create('p','信封明文最多 8 MiB；标准容器不保存原文件名，解密结果另存为新文件。','fo-help fo-wide'));
      const advanced=create('details',undefined,'fo-advanced fo-wide');advanced.dataset.foCipherAdvanced='';advanced.append(create('summary','高级参数 / 外部裸密文'),create('p','本工具封装自动读取参数；外部裸 GCM 密文需填写完整参数。','fo-help'));const inner=create('div',undefined,'fo-form');advanced.append(inner);form.append(advanced);
      field(inner,m,'nonceHex','Nonce（Hex）',{help:'12 字节；封装加密留空会随机生成，裸密文解密必须提供。'});
      field(inner,m,'tagHex','认证标签 Tag（Hex）',{help:'16 字节；仅裸密文解密时填写，封装中的 Tag 自动读取。'});
      field(inner,m,'saltHex','Salt（Hex）',{help:'16 字节；口令加密留空会随机生成，裸密文口令解密必须提供。'});field(inner,m,'iterations','PBKDF2 迭代次数',{type:'number'});
      field(inner,m,'aadHex','附加认证数据 AAD（Hex）',{wide:true});
    }else if(m.id==='file-signature'){
      const options=optionRow(form);
      field(options,m,'action','操作',{options:[['verify','验签'],['sign','签名']]});
      fileField(form,m,'primary','原文件',{help:'保留完整原字节；内嵌 CMS 可留空。SM2 / ECDSA 最多 256 MiB，RSA / CMS / SM9 最多 8 MiB。'});
      signatureMaterial(form,m,'signature','签名数据','选择签名文件或 CMS 容器，也可切换粘贴。自动识别编码及签名格式。');
      signatureMaterial(form,m,'key','公钥或证书','CMS 自动读取容器中的证书；其他签名需提供实际公钥或证书。');
      signatureMaterial(form,m,'certificate','签名证书','CMS 签名时提供；PFX 内已有唯一配对证书时可留空。');
      const protection=create('div',undefined,'fo-signature-protection fo-form fo-wide');protection.dataset.foSignatureProtection='';form.append(protection);
      field(protection,m,'privateKeyPassword','私钥 / PFX 口令',{type:'password',wide:true,help:'使用容器的真实口令，包括原有空格。'});
      const pfxExtra=create('details',undefined,'fo-signature-pfx-extra fo-wide');pfxExtra.dataset.foPfxExtra='';pfxExtra.append(create('summary','PFX 多口令 / 多私钥选项'));const pfxInner=create('div',undefined,'fo-form');pfxExtra.append(pfxInner);protection.append(pfxExtra);field(pfxInner,m,'privateKeyPrivacyPassword','PFX 内容口令（可选）',{type:'password',help:'内容与完整性口令不同时填写；留空使用上方口令。'});field(pfxInner,m,'privateKeyEntry','PFX 私钥条目路径（可选）',{help:'仅存在多个私钥时，按解析提示指定条目。'});
      const advanced=create('details',undefined,'fo-advanced fo-wide');advanced.dataset.foSignatureAdvanced='';advanced.append(create('summary','高级设置'));const inner=create('div',undefined,'fo-form');advanced.append(inner);form.append(advanced);
      field(inner,m,'profile','算法与封装',{wide:true,options:[['auto','自动识别'],['sm2','SM2 / SM3 分离签名'],['rsa-pkcs1','RSA / SHA-256 / PKCS#1 v1.5'],['rsa-pss','RSA-PSS / SHA-256（Salt 32 字节）'],['ecdsa','ECDSA P-256 / SHA-256'],['sm9','SM9 标识签名'],['cms-detached','CMS SignedData 分离签名'],['cms-attached','CMS SignedData 内嵌原文']]});
      field(inner,m,'sm2Id','SM2 ID（UTF-8）',{help:'自动适配使用当前 ID；默认 ID 时也检查空 ID，并逐项报告实际结果。自定义 ID 按原值使用。CMS 使用引擎规定的 ID。'});
      field(inner,m,'signatureEncoding','SM2 / ECDSA 签名表示',{options:[['der','ASN.1 DER'],['raw','固定宽度 r || s']]});
      const optional=create('div',undefined,'fo-signature-optional fo-wide');optional.append(button('提供 SM9 签名者标识','data-fo-show-sm9'),button('输入私钥容器口令','data-fo-show-password'));inner.append(optional);
      const sm9Inputs=create('div',undefined,'fo-form fo-wide');sm9Inputs.dataset.foSm9Inputs='';inner.append(sm9Inputs);field(sm9Inputs,m,'sm9Identity','SM9 签名者标识',{wide:true,help:'须与该用户私钥签发时完全相同，软件不会猜测。'});
      const masterMaterials=create('div',undefined,'fo-wide');masterMaterials.dataset.foSm9Master='';sm9Inputs.append(masterMaterials);signatureMaterial(masterMaterials,m,'master','SM9 签名主公钥','签名时核对用户私钥与标识；不要填写主私钥或加密主公钥。');
    }else if(m.id==='file-compare'){
      fileField(form,m,'primary','文件 A',{wide:false,help:'最多 2 GiB；按原始字节比较，不改变源文件。'});fileField(form,m,'secondary','文件 B',{wide:false,help:'最多 2 GiB；与文件 A 按相同偏移比较。'});
    }else if(m.id==='file-encoding'){
      const options=optionRow(form);
      field(options,m,'action','操作',{options:[['encode','文件编码为文本'],['decode','文本还原为文件']]});
      field(options,m,'format','编码格式',{options:[['base64','Base64'],['hex','Hex（十六进制）']]});fileField(form,m,'primary','待编码文件 / 待还原文本文件',{help:'编码输入最多 128 MiB；还原输入及结果最多 256 MiB。'});
      const advanced=create('details',undefined,'fo-advanced fo-wide');advanced.append(create('summary','文本编码与换行'));const inner=create('div',undefined,'fo-form');advanced.append(inner);form.append(advanced);
      field(inner,m,'textEncoding','文本文件字符编码',{options:[['utf-8','UTF-8（输出不带 BOM）'],['utf-16le','UTF-16 LE（输出带 BOM）'],['utf-16be','UTF-16 BE（输出带 BOM）']]});
      field(inner,m,'whitespace','还原时的空白字符',{options:[['ignore','忽略空格、制表符和换行'],['reject','拒绝任何空白']]});
      field(inner,m,'lineWidth','编码文本每行字符数',{options:[['0','不换行'],['64','64 字符'],['76','76 字符']]});field(inner,m,'newline','换行方式',{options:[['lf','LF'],['crlf','CRLF']]});
    }else if(m.id==='file-view'){
      const options=optionRow(form);
      field(options,m,'action','操作',{options:[['view','分页查看内容'],['extract','提取原始字节']]});field(options,m,'pageSize','每页字节数',{options:[['256','256'],['1024','1024'],['4096','4096']]});field(options,m,'textEncoding','文本预览',{options:[['ascii','ASCII 可见字符'],['utf-8','UTF-8']]});
      fileField(form,m,'primary','源文件',{help:'源文件最多 2 GiB，每页最多查看 4096 字节；按原始字节读取。'});
      const offsets=optionRow(form,{band:false});offsets.classList.add('fo-offsets');
      field(offsets,m,'offset','查看起始偏移',{help:'从 0 开始；支持十进制或 0x 开头的十六进制。'});
      field(offsets,m,'start','提取起始偏移',{help:'从 0 开始；支持十进制或 0x。'});field(offsets,m,'length','提取字节数',{help:'单次最多 256 MiB；支持十进制或 0x，范围不能超出文件末尾。'});
    }else{
      const options=optionRow(form);
      field(options,m,'algorithm','摘要算法',{options:(globalThis.WorkspaceFileDigestCore?.SUPPORTED_ALGORITHMS||['SM3','SHA-256','SHA-512','MD5']).map(x=>[x,x])});
      field(options,m,'mode','计算方式',{options:[['digest','普通摘要'],['hmac','HMAC（需要相同密钥才能复核）']]});
      fileField(form,m,'primary','待校验文件',{multiple:true,directory:true,help:'单文件最多 2 GiB，队列最多 1000 项；可多选文件或目录，不同目录的同名文件不会合并。'});
      field(form,m,'keyHex','HMAC 密钥（Hex）',{help:'清单不包含密钥；核验 HMAC 清单时在此提供原密钥。'});
      field(form,m,'expectedHex','预期摘要（Hex，可选）',{help:'仅对单文件直接计算使用；多文件使用摘要清单核验。'});
      fileField(form,m,'manifest','摘要清单（JSON / CSV）',{accept:'.json,.csv'});
    }
    const actions=create('div',undefined,'fo-actions fo-main-actions');actions.append(button(m.id==='file-digest'?'计算摘要 / HMAC':'执行','data-fo-run'));
    if(m.id==='file-digest')actions.append(button('核验清单','data-fo-manifest'));
    if(m.id==='file-cipher')actions.append(button('自动适配解密','data-fo-cipher-adapt'));
    actions.append(button('取消任务','data-fo-cancel'),button('清空本页','data-fo-clear'));
    const progress=create('div',undefined,'fo-progress');progress.dataset.foProgress='';progress.hidden=true;const meter=create('progress');meter.max=1;meter.value=0;progress.append(meter,create('span','0%'));
    const notice=create('p',m.status,'fo-status');notice.dataset.foStatus='';notice.dataset.kind=m.statusKind;statusStyle(notice,storedStatusTone(m));notice.setAttribute('role','status');notice.setAttribute('aria-live','polite');
    const controls=create('section',undefined,'fo-operation-controls');controls.setAttribute('aria-label','操作状态与执行');controls.append(notice,progress,actions);page.append(controls);
    page.append(create('h2','结果与文件'));const outputs=create('div');outputs.dataset.foOutputs='';page.append(outputs);
    const summaryDetails=create('details',undefined,'fo-summary-details');summaryDetails.append(create('summary','复制本次操作摘要'));
    const result=create('div',undefined,'fo-control field field-output');result.dataset.fieldId='result';const label=create('label','本次操作摘要');label.htmlFor=`fo-${m.id}-result`;const resultText=create('textarea');resultText.id=label.htmlFor;resultText.readOnly=true;resultText.dataset.foResult='';result.append(label,resultText);summaryDetails.append(result);page.append(summaryDetails);
    page.addEventListener('input',event=>{const key=event.target.dataset.foParam;if(key)parameterChanged(m,key,event.target.value);});
    page.addEventListener('change',event=>{const key=event.target.dataset.foParam;if(key)parameterChanged(m,key,event.target.value);const fieldName=event.target.dataset.foFile;if(fieldName){event.stopPropagation();selectFiles(m,fieldName,[...event.target.files]);}});
    page.addEventListener('dragover',event=>{const drop=event.target.closest('[data-fo-drop]');if(drop){event.preventDefault();drop.dataset.drag='true';}});
    page.addEventListener('dragleave',event=>{const drop=event.target.closest('[data-fo-drop]');if(drop)delete drop.dataset.drag;});
    page.addEventListener('drop',event=>{const drop=event.target.closest('[data-fo-drop]');if(drop){event.preventDefault();event.stopPropagation();delete drop.dataset.drag;selectFiles(m,drop.dataset.foDrop,[...event.dataTransfer.files]);}});
    page.addEventListener('click',event=>{const b=event.target.closest('button');if(!b)return;
      if(b.hasAttribute('data-fo-run'))void execute(m,false);
      else if(b.hasAttribute('data-fo-material-mode')){const role=b.dataset.foMaterialMode,key=signatureTextRoles[role],mode=b.dataset.mode;changed(m);(m.materialModes||={})[role]=mode;if(mode==='file'){m.params[key]='';page.querySelector(`[data-fo-param=${key}]`).value='';}else m.files[role]=[];syncFiles(m);visibility(m);}
      else if(b.hasAttribute('data-fo-show-sm9')){m.signatureSm9Visible=true;visibility(m);}
      else if(b.hasAttribute('data-fo-show-password')){m.signaturePasswordVisible=true;visibility(m);}
      else if(b.hasAttribute('data-fo-cipher-adapt')){changed(m);m.params.format='auto';m.params.action='decrypt';for(const name of ['format','action'])page.querySelector(`[data-fo-param=${name}]`).value=m.params[name];visibility(m);void execute(m,false);}
      else if(b.hasAttribute('data-fo-adapt')){changed(m);m.params.profile='auto';m.params.action='verify';for(const name of ['profile','action'])page.querySelector(`[data-fo-param=${name}]`).value=m.params[name];visibility(m);void execute(m,false);}
      else if(b.hasAttribute('data-fo-manifest'))void execute(m,true);
      else if(b.hasAttribute('data-fo-cancel'))cancel(m,'任务已取消；原文件和已有结果保留。');
      else if(b.hasAttribute('data-fo-clear')){cancel(m);WorkspaceLearning?.release(m.id);models.set(m.id,fresh(m.id));views.delete(m.id);delete state.formState[m.id];renderContent();}
      else if(b.hasAttribute('data-fo-remove')){changed(m);const role=b.dataset.foRemove,index=Number(b.dataset.index);m.files[role].splice(index,1);if(role==='primary'&&m.id==='file-digest')m.queue=WorkspaceFileDigestCore.createQueue((m.queue?.items||[]).filter((_,i)=>i!==index));syncFiles(m);visibility(m);}
    });
    views.set(m.id,page);syncFiles(m);visibility(m);renderOutputs(m);setBusy(m,false);return page;
  }
  function setBusy(m,busy){const page=views.get(m.id);if(!page)return;for(const button of page.querySelectorAll('[data-fo-run],[data-fo-manifest],[data-fo-adapt],[data-fo-cipher-adapt]'))button.disabled=busy;const cancel=page.querySelector('[data-fo-cancel]');cancel.disabled=!busy;cancel.hidden=!busy;page.querySelector('[data-fo-progress]').hidden=!busy;page.setAttribute('aria-busy',String(busy));}
  function progress(m,value){const p=views.get(m.id)?.querySelector('[data-fo-progress]');if(!p)return;const ratio=typeof value==='number'?value:value.progress??(value.percent!=null?value.percent/100:value.totalBytes?value.loadedBytes/value.totalBytes:value.total?value.completed/value.total:0);const v=Math.max(0,Math.min(1,Number(ratio)||0));p.querySelector('progress').value=v;p.querySelector('span').textContent=`${Math.round(v*100)}%`;}
  function visibility(m){const p=views.get(m.id);if(!p)return;if(m.id==='file-cipher'){
      const decrypting=m.params.action==='decrypt',envelope=m.params.format==='sm2-auth-2026';p.querySelector('[data-fo-cipher-adapt]').hidden=!decrypting||envelope;p.querySelector('[data-fo-param=format] option[value=auto]').disabled=!decrypting;
      if(!decrypting&&m.params.format==='auto'){m.params.format='container';p.querySelector('[data-fo-param=format]').value='container';}
      const automatic=m.params.action==='decrypt'&&m.params.format==='container';
      for(const key of ['algorithm','keyMode']){const control=p.querySelector(`[data-fo-param=${key}]`);control.disabled=automatic;control.closest('.fo-control').hidden=envelope;}
      const recognized=automatic||m.params.format==='auto';p.querySelector('[data-fo-param=keyHex]').closest('.fo-control').hidden=envelope||!recognized&&m.params.keyMode!=='raw';p.querySelector('[data-fo-param=password]').closest('.fo-control').hidden=envelope||!recognized&&m.params.keyMode!=='password';
      p.querySelector('[data-fo-envelope]').hidden=!envelope;p.querySelector('[data-fo-envelope-private]').hidden=!decrypting;p.querySelector('[data-fo-cipher-advanced]').hidden=envelope;
      const mode=p.querySelector('[data-fo-param=envelopeMode]');mode.closest('.fo-control').hidden=!envelope;mode.disabled=decrypting;
      p.querySelector('[data-fo-drop=primary] .fo-help').textContent=envelope?'单文件明文最多 8 MiB；DER 认证数字信封；原文件按完整字节处理。':'单文件明文最多 16 MiB；任意扩展名均按原始字节处理。自动适配支持二进制、Hex 和 Base64。';
    }else if(m.id==='file-signature'){
      const verify=m.params.action==='verify',cms=m.params.profile.startsWith('cms-'),sm9=m.params.profile==='sm9';
      p.querySelector('[data-fo-signature-help]').textContent=verify?(m.params.profile==='auto'?'选择签名数据后验签，算法与格式自动匹配。':'按高级设置指定的算法验签。'):'选择原文件和私钥后签名；算法可在高级设置中调整。';
      const automatic=m.params.profile==='auto';p.querySelector('[data-fo-param=profile] option[value=auto]').disabled=!verify;
      if(!verify&&automatic){m.params.profile='sm2';p.querySelector('[data-fo-param=profile]').value='sm2';}
      p.querySelector('[data-fo-material-group=signature]').hidden=!verify;p.querySelector('[data-fo-param=sm2Id]').closest('.fo-control').hidden=!['sm2','auto'].includes(m.params.profile);
      const showSm9=sm9||!!m.signatureSm9Visible||!!m.params.sm9Identity||!!m.params.masterPublicText||!!m.files.master.length;
      p.querySelector('[data-fo-sm9-inputs]').hidden=!showSm9;p.querySelector('[data-fo-show-sm9]').hidden=showSm9;
      if(sm9||m.signatureSm9Visible)p.querySelector('[data-fo-signature-advanced]').open=true;
      p.querySelector('[data-fo-param=signatureEncoding]').closest('.fo-control').hidden=!['sm2','ecdsa'].includes(m.params.profile);
      p.querySelector('[data-fo-sm9-master]').hidden=verify;
      const legacyCertificate=!!m.files.certificate.length||!!m.params.certificateText;p.querySelector('[data-fo-material-group=certificate]').hidden=!(!verify&&cms||legacyCertificate);
      const keyLabel=sm9?(verify?'SM9 签名主公钥':'SM9 用户签名私钥'):verify?'公钥或证书':'签名私钥';p.querySelector('[data-fo-material-label=key]').textContent=keyLabel;p.querySelector('[data-fo-drop=key] .field-label').textContent=keyLabel;p.querySelector('[data-fo-select=key]').setAttribute('aria-label','选择'+keyLabel);
      p.querySelector('[data-fo-drop=key] .fo-help').textContent=sm9?(verify?'使用签名主公钥；签名者标识在高级设置中填写。':'使用对应用户签名私钥；不使用主私钥或加密私钥。'):verify?'CMS 自动读取内嵌证书；其他签名需提供真实公钥或证书。':'支持明文私钥、加密 PKCS#8 或 PFX。';
      const hint=keyHints.get(m),passwordNeeded=!verify&&!sm9&&(hint?.password||m.signaturePasswordVisible||m.params.privateKeyPassword||m.params.privateKeyPrivacyPassword||m.params.privateKeyEntry);
      p.querySelector('[data-fo-signature-protection]').hidden=!passwordNeeded;p.querySelector('[data-fo-show-password]').hidden=verify||sm9||passwordNeeded;p.querySelector('[data-fo-pfx-extra]').hidden=!hint?.pfx&&!m.params.privateKeyPrivacyPassword&&!m.params.privateKeyEntry;
      updateSignatureSources(m);void inspectSignatureKey(m);
    }else if(m.id==='file-digest'){
      const hmac=m.params.mode==='hmac';p.querySelector('[data-fo-param=keyHex]').closest('.fo-control').hidden=!hmac;p.querySelector('[data-fo-param=expectedHex]').closest('.fo-control').classList.toggle('fo-wide',!hmac);
    }else if(m.id==='file-encoding'){
      for(const key of ['lineWidth','newline','whitespace'])p.querySelector(`[data-fo-param=${key}]`).closest('.fo-control').hidden=key==='whitespace'?m.params.action!=='decode':m.params.action!=='encode';
    }else if(m.id==='file-view'){
      for(const key of ['offset','pageSize','textEncoding','start','length'])p.querySelector(`[data-fo-param=${key}]`).closest('.fo-control').hidden=['start','length'].includes(key)?m.params.action!=='extract':m.params.action!=='view';
    }
    const run=p.querySelector('[data-fo-run]');run.textContent=m.id==='file-cipher'?(m.params.action==='decrypt'?'解密并校验文件':'加密文件'):m.id==='file-signature'?(m.params.action==='verify'?'验签':'签名'):m.id==='file-compare'?'比较文件':m.id==='file-encoding'?(m.params.action==='decode'?'还原文件':'编码文件'):m.id==='file-view'?(m.params.action==='extract'?'提取并生成文件':'查看内容'):'计算摘要 / HMAC';
  }
  function changed(m){const wasRunning=jobs.has(m.id);cancel(m);m.revision++;m.historical=false;for(const result of m.results)result.stale=true;status(m,m.results.length?'输入已改变，下方保留上次结果；请执行后查看新结果。':wasRunning?'输入已改变，旧任务已取消，请重新执行。':'输入已更新，等待执行。','info',m.results.length?'history':wasRunning?'cancelled':'idle');renderOutputs(m);}
  function selectFiles(m,role,files){if(!files.length)return;if(!(m.id==='file-digest'&&role==='primary')&&files.length!==1){syncFiles(m);status(m,'此处一次接收一个文件，请分别放入对应材料栏。','error');return;}changed(m);
    if(m.id==='file-digest'&&role==='primary'){
      try{m.queue=WorkspaceFileDigestCore.createQueue([...(m.queue?.items||[]),...files.map(file=>({file,id:crypto.randomUUID()}))]);m.files.primary=m.queue.items.map(x=>x.file);}catch(e){syncFiles(m);status(m,e.message,'error');return;}
    }else m.files[role]=[files[0]];
    if(m.id==='file-signature'&&signatureTextRoles[role]){const key=signatureTextRoles[role];m.params[key]='';const input=views.get(m.id)?.querySelector(`[data-fo-param=${key}]`);if(input)input.value='';(m.materialModes||={})[role]='file';}
    syncFiles(m);visibility(m);status(m,'文件已载入，等待执行。','info',m.results.length?'history':'idle');
  }
  function syncFiles(m){const p=views.get(m.id);if(!p)return;for(const [role,files]of Object.entries(m.files)){
    const list=p.querySelector(`[data-fo-files=${role}]`);if(!list)continue;list.replaceChildren();list.hidden=!files.length;
    p.querySelector(`[data-fo-file-empty=${role}]`).hidden=files.length>0;
    const choose=p.querySelector(`[data-fo-select=${role}]`);if(choose&&!(m.id==='file-digest'&&role==='primary'))choose.textContent=files.length?'更换文件':'选择文件';
    files.forEach((file,i)=>{const row=create('li');const path=role==='primary'&&m.queue?.items[i]?.path||file.name;row.append(create('span',`${path} · ${bytesLabel(file.size)}${file.size===0?' · 空文件':''}`));const remove=button('移除','data-fo-remove',role);remove.dataset.index=String(i);remove.setAttribute('aria-label',`移除 ${path}`);row.append(remove);list.append(row);});
    for(const picker of p.querySelectorAll(`[data-fo-file=${role}]`)){if(picker.hasAttribute('webkitdirectory'))continue;const dt=new DataTransfer();for(const f of files)dt.items.add(f);picker.files=dt.files;}
  }if(m.id==='file-digest')renderQueue(m);}
  function cancel(m,message){inspections.get(m.id)?.abort();inspections.delete(m.id);const job=jobs.get(m.id);if(!job)return;job.controller.abort();jobs.delete(m.id);m.attemptState='cancelled';WorkspaceLearning?.complete(m.id,job.token,null,Object.assign(new Error(message||'材料已改变，旧任务已取消。'),{name:'AbortError'}));setBusy(m,false);if(message)status(m,message,'info','cancelled');}
  function strictHex(text,label){const value=String(text||'').replace(/\s/g,'');if(value.length%2||!/^[0-9a-f]*$/i.test(value))throw Error(`${label}必须是完整的 Hex 字节。`);return Uint8Array.from(value.match(/../g)||[],x=>parseInt(x,16));}
  function pastedSignature(value,automatic){
    if(automatic)return new TextEncoder().encode(value);
    const s=String(value||'').trim();if(/^(?:hex:|0x)?[0-9a-f\s]+$/i.test(s))return strictHex(s.replace(/^(?:hex:|0x)/i,''),'签名');
    if(globalThis.WorkspaceTextMaterial){const settings={maxBytes:9*1048576,maxCharacters:36*1048576},result=WorkspaceTextMaterial.decode(s,{...settings,format:/-----BEGIN /.test(s)?'pem':'base64'});if(result.bytes)return result.bytes;throw Error('签名输入须明确包含单个对象。');}
    return WorkspaceCertificateConversion.unbase64(s);
  }
  async function material(m,role,text,limit=1024*1024){const f=m.files[role][0];if(!f)return text||'';if(f.size>limit)throw Error(`${f.name} 超出材料大小限制。`);return new Uint8Array(await f.arrayBuffer());}
  function describeChecks(checks){const labels={structure:'结构',contentDigest:'内容摘要',contentAuthentication:'内容认证',keyMatch:'私钥与证书匹配',signatureMath:'签名数学验证',certificateTime:'证书有效期',certificateUsage:'证书用途',chain:'证书链',trust:'信任'},states={passed:'通过',failed:'未通过',computed:'已计算',created:'已生成','not-performed':'未执行','not-applicable':'不适用','not-reported':'引擎未报告'};return Object.entries(checks||{}).map(([key,value])=>`${labels[key]||key}：${states[value.status]||value.status} · ${value.detail||''}`).join('\n');}
  const messageLabels={original:'原文件完整字节',hex:'Hex 还原后的完整字节',base64:'Base64 还原后的完整字节',embedded:'CMS 内嵌完整原文'},profileLabels={sm2:'SM2 / SM3',sm9:'SM9 标识签名',ecdsa:'ECDSA P-256 / SHA-256','rsa-pkcs1':'RSA / SHA-256 / PKCS#1 v1.5','rsa-pss':'RSA-PSS / SHA-256','cms-attached':'CMS 内嵌','cms-detached':'CMS 分离'};
  function adaptationSummary(a){const selected=a.selected;return `已核对 ${a.attempts.length} 个组合，通过 ${a.matches.length} 个。${selected?`\n匹配输入：${messageLabels[selected.messageEncoding]||selected.messageEncoding}${selected.sm2VerifyMode?' · '+(selected.sm2VerifyMode==='digest'?'基于 e 值':'基于消息'):''} · ${bytesLabel(selected.messageBytes)}\n完整范围：[0, ${selected.messageBytes})\n算法：${profileLabels[selected.profile]||selected.profile}；签名：${selected.signatureWrapping} / ${selected.signatureEncoding}${selected.sm2Id!==null?'；SM2 ID：'+(selected.sm2Id===''?'空 ID':selected.sm2Id):''}${selected.profile==='sm9'?'；SM9 标识：'+selected.sm9Identity:''}`:'\n请查看适配记录中的失败原因；未通过不直接判定原文件被篡改。'}`;}
  function addStep(m,job,step){if(jobs.get(m.id)!==job||job.controller.signal.aborted)return;WorkspaceLearning?.step(m.id,step,job.token);const record=WorkspaceLearning?.getRecord(m.id);if(record?.id===job.token){if(m.trace.length!==record.trace.length)m.trace=record.trace.slice();m.omitted=record.traceOmitted||0;}}
  // Queue items are mutable progress slots; completed result objects and Files
  // are immutable evidence. Snapshot only the slots, keeping evidence aliases.
  function queueSnapshot(queue){return {...queue,items:queue.items.map(item=>({...item,results:[...item.results]}))};}
  async function execute(m,manifestMode){
    if(jobs.has(m.id))return;
    if(m.id==='file-compare'){for(const r of m.results)r.stale=true;renderOutputs(m);}
    const controller=new AbortController(),params={...m.params},revision=m.revision,action=m.id==='file-digest'?(manifestMode?'verify':params.mode==='hmac'?'hmac':'digest'):params.action;
    const job={controller,revision,reportedOmitted:0,token:WorkspaceLearning?.start(m.id,action)};jobs.set(m.id,job);m.trace=[];m.omitted=0;m.attemptState='running';setBusy(m,true);status(m,'正在处理文件…','info','running');progress(m,0);
    const options={signal:controller.signal,learningContext:job.token?{pageId:m.id,token:job.token,task:typeof activeOperation==='undefined'?null:activeOperation}:null,onProgress:value=>{if(jobs.get(m.id)===job)progress(m,value);},onStep:(step,source)=>{
      if(step&&Object.hasOwn(step,'omittedSteps')){if(Number.isSafeInteger(step.omittedSteps)&&step.omittedSteps>0)job.reportedOmitted+=step.omittedSteps;addStep(m,job,step);return;}
      addStep(m,job,source?{...step,title:`${source.path} · ${step.title}`,values:[{label:'文件与算法',text:`${source.path} · ${source.algorithm} · ${source.mode}`},...(step.values||[])]}:step);
    }};
    const current=()=>jobs.get(m.id)===job&&m.revision===revision&&!controller.signal.aborted;
    try{
      if(m.id==='file-signature')for(const [role,key]of Object.entries(signatureTextRoles))if(m.files[role].length&&params[key])throw Error('同一材料同时保存了文件与粘贴值。请在该组选择一种来源后再执行。');
      let record;
      if(m.id==='file-cipher'){
        const automatic=params.action==='decrypt'&&params.format==='auto',envelope=params.format==='sm2-auth-2026';
        const result=envelope?await WorkspaceFileEnvelopeCore[params.action==='encrypt'?'seal':'open']({file:m.files.primary[0],certificate:m.files.certificate[0]||params.certificateText,privateKey:m.files.key[0]||params.privateKeyText,password:params.privateKeyPassword,mode:params.envelopeMode},options):await (automatic?WorkspaceFileCipherAdapt.decrypt:WorkspaceFileCipherCore[params.action])({...params,file:m.files.primary[0],iterations:Number(params.iterations)},options);
        if(current()&&result.omittedSteps){const missing=Math.max(0,result.omittedSteps-job.reportedOmitted);if(missing)WorkspaceLearning?.step(m.id,{omittedSteps:missing,omissionReason:'文件处理结果中保存的实际省略步骤。'},job.token);m.omitted=WorkspaceLearning?.getRecord(m.id)?.traceOmitted||result.omittedSteps;}
        record={kind:'cipher',name:result.name,output:result.output,parameters:result.parameters||params,tagHex:result.tagHex,summary:automatic?cipherAdaptationSummary(result):`${params.action==='encrypt'?'加密完成':'认证通过，解密完成'}\n输入：${bytesLabel(result.inputBytes)}；输出：${bytesLabel(result.outputBytes)}\n算法：${result.parameters.algorithm} / ${result.parameters.mode||'GCM'}\nNonce：${result.parameters.nonceHex}\nTag：${result.tagHex}${envelope?'\n标准信封不保存原文件名；证书信任与内容认证分别判断。':''}`,source:m.files.primary[0],...(automatic||envelope?{result,requestParameters:params}:{}),...(envelope?{keySource:m.files.key[0]||null,certificateSource:m.files.certificate[0]||null}:{})};
      }else if(m.id==='file-signature'){
        const sm9=params.profile==='sm9',usesCertificate=params.profile.startsWith('cms-')||params.profile==='auto',args={file:m.files.primary[0],profile:params.profile,signatureEncoding:sm9?'der':params.signatureEncoding,sm2Id:params.sm2Id,sm9Identity:params.sm9Identity,privateKeyPassword:params.privateKeyPassword,privateKeyEntry:params.privateKeyEntry||undefined,...(params.privateKeyPrivacyPassword?{privateKeyPrivacyPassword:params.privateKeyPrivacyPassword}:{}),certificate:usesCertificate?await material(m,'certificate',params.certificateText):undefined};
        args[params.action==='sign'?'privateKey':'publicKey']=await material(m,'key',params.keyText);
        if(sm9&&params.action==='sign')args.publicKey=await material(m,'master',params.masterPublicText);
        if(params.action==='verify')args.signatureBytes=m.files.signature[0]?await material(m,'signature','',(params.profile==='auto'?36:9)*1024*1024):pastedSignature(params.signatureHex,params.profile==='auto');
        if(!current())return;const result=params.action==='verify'&&params.profile==='auto'?await WorkspaceFileSignatureAdapt.verify(args,options):await WorkspaceFileSignatureCore[params.action](args,options);
        if(result.requiresSm9Identity){m.signatureSm9Visible=true;visibility(m);}
        if(current()&&result.adaptation?.learningStepsOmitted){WorkspaceLearning?.skip(m.id,result.adaptation.learningStepsOmitted,job.token);m.omitted=WorkspaceLearning?.getRecord(m.id)?.traceOmitted||result.adaptation.learningStepsOmitted;}
        const extension=params.profile==='cms-attached'?'.p7m':params.profile==='cms-detached'?'.p7s':'.sig';
        record={kind:'signature',name:(m.files.primary[0]?.name||'文件')+extension,result,source:params.action==='verify'&&params.profile==='cms-attached'?null:m.files.primary[0]||null,signatureSource:params.action==='verify'?m.files.signature[0]||null:null,keySource:result.adaptation?m.files.key[0]||null:undefined,certificateSource:result.adaptation?m.files.certificate[0]||null:undefined,output:result.signatureBytes?new Blob([result.signatureBytes],{type:'application/octet-stream'}):null,summary:`${params.action==='sign'?'签名已生成':result.adaptation?.ambiguous?'多个组合验签通过，请核对实际原文和参数':result.verified?'签名数学验证通过':result.adaptation?'未找到验签通过的组合':'签名验证未通过'}${result.adaptation?'\n'+adaptationSummary(result.adaptation):''}\n${describeChecks(result.checks)}${result.warnings?.length?'\n'+result.warnings.join('\n'):''}`};
      }else if(m.id==='file-compare'){
        const left=m.files.primary[0],right=m.files.secondary[0],result=await WorkspaceFileCompareCore.compare(left,right,options);
        const context=result.firstDifference===null?null:await WorkspaceFileCompareCore.context(left,right,result.firstDifference,{signal:controller.signal});
        record={kind:'compare',source:left,sourceRight:right,result,context,rangePage:0,contextOffset:String(result.firstDifference??0),summary:`${result.equal?'两个文件逐字节完全相同':'文件内容不同'}\n文件 A：${bytesLabel(left.size)}；文件 B：${bytesLabel(right.size)}\n比较位置：${bytesLabel(result.comparedBytes)}；不同位置：${bytesLabel(result.differentBytes)}\n差异区间：${result.rangeCount}；首个差异偏移：${result.firstDifference??'无'}；最后差异偏移：${result.lastDifference??'无'}${result.omittedRanges?'\n仅保留前 10000 个区间，另外 '+result.omittedRanges+' 个区间未展开；总计包含全部差异。':''}`};
      }else if(m.id==='file-encoding'){
        const result=await WorkspaceFileEncodingCore.convert({...params,file:m.files.primary[0]},options);
        record={kind:'encoding',source:m.files.primary[0],output:result.output,name:result.name,inputBytes:result.inputBytes,outputBytes:result.outputBytes,parameters:result.parameters,preview:result.preview,summary:`${params.action==='encode'?'文件编码完成':'文件还原完成'} · ${params.format.toUpperCase()}\n输入：${bytesLabel(result.inputBytes)}；输出：${bytesLabel(result.outputBytes)}\n文本字符编码：${params.textEncoding.toUpperCase()}`};
      }else if(m.id==='file-view'){
        const result=await WorkspaceFileViewCore[params.action]({...params,file:m.files.primary[0]},options);
        record=params.action==='view'?{kind:'view',source:m.files.primary[0],result,summary:`查看范围：[${result.offset}, ${result.endExclusive})；文件总长：${bytesLabel(result.totalBytes)}\n本页：${bytesLabel(result.bytes.length)}${result.endExclusive===result.totalBytes?' · 已到文件末尾':''}`}:{kind:'extract',source:m.files.primary[0],result,output:result.output,name:result.name,summary:`原始字节提取完成\n源范围：[${result.range.start}, ${result.range.endExclusive})\n提取：${bytesLabel(result.outputBytes)}；未重新编码`};
      }else{
        const core=WorkspaceFileDigestCore;if(!m.queue?.items.length)throw Error('请先添加文件；已选择的空文件可以计算。');
        let initialized=false;const onUpdate=(_queue,item)=>{if(current())renderQueue(m,initialized?item:null);initialized=true;};
        if(manifestMode){const source=m.files.manifest[0];if(!source)throw Error('请选择需要核验的摘要清单。');if(source.size>4*1024*1024)throw Error('摘要清单不能超过 4 MiB。');const manifest=core.parseManifest(await source.text());if(!current())return;const key=manifest.entries.some(entry=>entry.mode==='hmac')?strictHex(params.keyHex,'HMAC 密钥'):undefined;const result=await core.verifyFiles(manifest,m.queue,{...options,key,onUpdate});const s=result.summary,savedQueue=queueSnapshot(result.queue);record={kind:'manifest',result:{...result,queue:savedQueue},queue:savedQueue,summary:`清单核验完成\n一致 ${s.matched}；不一致 ${s.mismatched}；缺失 ${s.missing}；未列入 ${s.unlisted}；重复歧义 ${s.duplicate}；失败 ${s.error}；取消 ${s.cancelled}；未计算 ${s['not-computed']}。`};}
        else{const key=params.mode==='hmac'?strictHex(params.keyHex,'HMAC 密钥'):undefined;await core.runQueue(m.queue,{...options,algorithm:params.algorithm,mode:params.mode,key,expectedHex:params.expectedHex,onUpdate});record={kind:'digest',queue:queueSnapshot(m.queue),summary:`文件计算结束：${m.queue.items.filter(x=>x.status==='completed').length}/${m.queue.items.length} 项完成。\n${params.mode==='hmac'?'HMAC':'摘要'} / ${params.algorithm}${params.expectedHex?'\n预期摘要核对：'+(m.queue.items[0].verification==='matched'?'一致':m.queue.items[0].verification==='mismatched'?'不一致':'未完成'):''}`};}
      }
      if(!current())return;record.createdAt=new Date().toISOString();record.parameters=record.parameters||params;record.trace=structuredClone(m.trace);record.omitted=m.omitted;record.historical=false;record.stale=false;if(['view','compare'].includes(record.kind))m.results=m.results.filter(r=>r.kind!==record.kind);m.results.push(record);m.attemptState='completed';m.historical=false;renderOutputs(m);
      const text=views.get(m.id)?.querySelector('[data-fo-result]');if(text)text.value=record.summary;
      WorkspaceLearning?.complete(m.id,job.token,{fieldValues:[{fieldId:'result',value:record.summary}]},null);
      const tone=resultTone(record);status(m,record.result?.requiresSm9Identity?'需填写 SM9 签名者标识；相关输入已展开，尚未完成验签。':record.summary,record.result?.requiresSm9Identity?'warning':tone==='error'?'error':'success',record.result?.requiresSm9Identity?'warning':tone);
    }catch(error){if(!current())return;m.attemptState=error.name==='AbortError'?'cancelled':'failed';WorkspaceLearning?.complete(m.id,job.token,null,error);status(m,error.message,'error',error.name==='AbortError'?'cancelled':'error');renderQueue(m);}
    finally{if(jobs.get(m.id)===job){jobs.delete(m.id);setBusy(m,false);}}
  }
  function renderQueue(m,item=null){const page=views.get(m.id);if(!page)return;let host=page.querySelector('[data-fo-live-queue]');if(!host){host=create('div');host.dataset.foLiveQueue='';page.querySelector('[data-fo-outputs]').prepend(host);}if(!m.queue?.items.length){host.replaceChildren();host._queue=null;host._queueTable=null;return;}
    if(host._queue!==m.queue||!host._queueTable){host._queue=m.queue;host._queueTable=queueTable(m.queue,{page:m.queuePage||0,onPage:value=>{m.queuePage=value;}});host.replaceChildren(host._queueTable);}else host._queueTable.updateQueue(item);
  }
  function traceOutput(record){
    const details=create('details'),trace=record.trace||[],pageSize=6;details.dataset.foTrace='';details.append(create('summary',`实际处理步骤（${trace.length} 步）`));let initialized=false,index=0;
    details.addEventListener('toggle',()=>{if(!details.open||initialized)return;initialized=true;
      const content=create('div'),navigation=create('div',undefined,'fo-actions'),previous=button('上一页','data-fo-trace-previous'),next=button('下一页','data-fo-trace-next'),position=create('span');position.setAttribute('aria-live','polite');navigation.append(previous,position,next);details.append(content,navigation);
      if(record.omitted)details.append(create('p',`另有 ${record.omitted} 个步骤未展开记录；原始文件与结果文件完整保留。`,'fo-help'));
      function render(){content.replaceChildren();const start=index*pageSize,end=Math.min(start+pageSize,trace.length);for(let i=start;i<end;i++){
          const step=trace[i],row=create('details');row.dataset.foTraceStep=String(i);row.append(create('summary',`${i+1}. ${step.title||'处理步骤'}`));let loaded=false;
          row.addEventListener('toggle',()=>{if(!row.open||loaded)return;loaded=true;if(step.principle)row.append(create('p',step.principle));if(step.formula)row.append(create('pre',Array.isArray(step.formula)?step.formula.join('\n'):step.formula));for(const v of step.values||[]){const value=v.fullHex??v.hex??v.text??(v.bytes instanceof Uint8Array?WorkspaceFileBytes.hex(v.bytes):JSON.stringify(v));row.append(create('pre',`${v.label||''}：${value}`));}});content.append(row);
        }position.textContent=trace.length?`${start+1}–${end} / ${trace.length} 步`:'没有已记录步骤';previous.disabled=index===0;next.disabled=end>=trace.length;navigation.hidden=trace.length<=pageSize;
      }
      previous.addEventListener('click',()=>{index--;render();});next.addEventListener('click',()=>{index++;render();});render();
    });return details;
  }
  function queueTable(queue,{page=0,onPage=()=>{}}={}){const container=create('div',undefined,'fo-queue'),wrap=create('div',undefined,'fo-table-wrap'),table=create('table',undefined,'fo-queue-table'),head=create('thead'),row=create('tr');wrap.tabIndex=0;wrap.setAttribute('role','region');wrap.setAttribute('aria-label','文件摘要队列；可横向滚动');for(const title of ['文件 / 相对路径','长度','状态','摘要'])row.append(create('th',title));head.append(row);table.append(head);const body=create('tbody'),rows=new Map(),pageSize=100;let pageIndex=Number.isSafeInteger(page)?Math.max(0,Math.min(page,Math.ceil(queue.items.length/pageSize)-1)):0;
    const statusLabels={pending:'未执行','not-run':'未执行',running:'计算中',completed:'完成',error:'失败',cancelled:'取消'},navigation=create('div',undefined,'fo-actions'),previous=button('上一页文件','data-fo-queue-previous'),next=button('下一页文件','data-fo-queue-next'),position=create('span');position.setAttribute('aria-live','polite');navigation.append(previous,position,next);
    const update=item=>{const tr=rows.get(item.id);if(!tr)return;const digest=item.digestHex||item.result?.digestHex||'',error=item.error?.message||item.error||'',fingerprint=JSON.stringify([item.path||item.name,item.size,item.status,item.verification,digest,error]);if(tr._queueFingerprint===fingerprint)return;tr._queueFingerprint=fingerprint;const tone=item.verification==='mismatched'?'error':({running:'running',completed:'success',error:'error',cancelled:'cancelled'}[item.status]||'idle'),cell=tr.children[2];tr.children[0].textContent=item.path||item.name;tr.children[1].textContent=bytesLabel(item.size);cell.replaceChildren(statusChip(statusLabels[item.status]||item.status,tone),document.createTextNode(`${error?' · '+error:''}${item.verification==='mismatched'?' · 预期值不一致':item.verification==='matched'?' · 预期值一致':''}`));tr.children[3].textContent=digest;};
    const render=()=>{rows.clear();body.replaceChildren();const start=pageIndex*pageSize,end=Math.min(queue.items.length,start+pageSize);for(const item of queue.items.slice(start,end)){const tr=create('tr');tr.dataset.foQueueId=item.id;tr.append(create('td'),create('td'),create('td'),create('td',undefined,'fo-digest'));rows.set(item.id,tr);body.append(tr);update(item);}position.textContent=`${start+1}–${end} / ${queue.items.length} 项`;previous.disabled=pageIndex===0;next.disabled=end>=queue.items.length;navigation.hidden=queue.items.length<=pageSize;};
    previous.onclick=()=>{pageIndex--;onPage(pageIndex);render();};next.onclick=()=>{pageIndex++;onPage(pageIndex);render();};container.updateQueue=item=>{if(item)update(item);else for(const value of queue.items)update(value);};navigation.setAttribute('aria-label','文件队列分页');table.append(body);wrap.append(table);container.append(wrap,navigation);render();return container;
  }
  async function saveBlob(m,record,blob,name){const sourceRevision=m.revision;const valid=()=>models.get(m.id)===m&&m.results.includes(record)&&m.revision===sourceRevision;
    try{if(!valid())return;if(typeof showSaveFilePicker==='function'){
        const handle=await showSaveFilePicker({suggestedName:name});if(!valid())return;const writable=await handle.createWritable();try{await writable.write(blob);if(!valid()){await writable.abort();return;}await writable.close();}catch(e){await writable.abort().catch(()=>{});throw e;}
        if(valid())status(m,`已保存：${name}`,'success');
      }else{const a=document.createElement('a'),url=URL.createObjectURL(blob);a.href=url;a.download=name;a.addEventListener('click',e=>e.stopPropagation(),{once:true});a.click();setTimeout(()=>URL.revokeObjectURL(url),60000);status(m,`已交给浏览器保存：${name}；请查看下载状态。`);}
    }catch(e){if(valid())status(m,e.name==='AbortError'?'已取消保存，结果仍保留。':`保存失败，结果仍保留：${e.message}`,e.name==='AbortError'?'info':'error',e.name==='AbortError'?'cancelled':'error');}
  }
  function downloadButton(parent,m,record,title,blob,name){const b=button(title,'data-fo-download');b.addEventListener('click',()=>{try{void saveBlob(m,record,typeof blob==='function'?blob():blob,name);}catch(e){status(m,`导出失败，已有结果保留：${e.message}`,'error');}});parent.append(b);}
  function byteTable(headings,rows){const wrap=create('div',undefined,'fo-table-wrap'),table=create('table',undefined,'fo-byte-table'),head=create('thead'),tr=create('tr');wrap.tabIndex=0;wrap.setAttribute('role','region');wrap.setAttribute('aria-label',headings.join('、')+'；可横向滚动');for(const h of headings)tr.append(create('th',h));head.append(tr);table.append(head);const body=create('tbody');for(const values of rows){const row=create('tr');for(const value of values){const cell=create('td');if(value instanceof Node)cell.append(value);else cell.textContent=String(value);row.append(cell);}body.append(row);}table.append(body);wrap.append(table);return wrap;}
  function signatureAdaptationOutput(row,actions,m,record){
    const result=record.result,a=result.adaptation;if(!a)return;
    const labels={verified:'通过',failed:'不匹配',skipped:'未执行',error:'无法执行'};
    const details=create('details');details.dataset.foAdaptation='';details.append(create('summary',`自动适配记录：${a.matches.length} 个通过 / ${a.attempts.length} 个组合`));
    details.append(create('p','每项保留实际原文表示、算法、签名格式及 ID。未通过的候选仅说明此组合不匹配；证书链和身份信任另行核查。','fo-help'));
    details.append(byteTable(['输入解释 / 字节数','算法 / 模式 / ID','签名表示','结果','说明'],a.attempts.map(item=>[`${messageLabels[item.messageEncoding]||item.messageEncoding}${item.messageTextEncoding?' / '+item.messageTextEncoding:''}\n${item.messageBytes===null?'—':bytesLabel(item.messageBytes)}`,`${profileLabels[item.profile]||item.profile}${item.sm2VerifyMode?'\n'+(item.sm2VerifyMode==='digest'?'基于 e 值':'基于消息'):''}${item.sm2Id!==null?'\nID：'+(item.sm2Id||'空 ID'):''}`,`${item.signatureWrapping} / ${item.signatureEncoding}`,labels[item.status]||item.status,(item.detail||item.error||'')+(item.eHex?'\ne：'+item.eHex:'')])));
    for(const notice of a.notices||[])details.append(create('p',notice,'fo-help'));row.append(details);
    if(a.container){const c=a.container;row.append(create('p',`已识别 JSON 头与二进制区：头部 ${bytesLabel(c.headerBytes)}，二进制区 [${c.payloadOffset}, ${c.payloadOffset+c.payloadBytes})；声明：${Object.entries(c.declaredAlgorithms).map(([key,value])=>key+'='+value).join('，')}。仅展示封装声明，未据此解密或认定标准符合性。`,'fo-help'));}
    if(result.verifiedFile){row.append(create('p',`实际验签原文：${result.verifiedFile.name} · ${bytesLabel(result.verifiedFile.size)}`,'fo-meta'));downloadButton(actions,m,record,'保存实际验签原文',result.verifiedFile,result.verifiedFile.name+'.verified.bin');}
    if(result.verifiedInputFile){row.append(create('p',`实际验签输入 e：${result.verifiedInputFile.name} · 32 字节`,'fo-meta'));downloadButton(actions,m,record,'保存验签输入 e',result.verifiedInputFile,result.verifiedInputFile.name+'.e.bin');}
    downloadButton(actions,m,record,'保存适配报告 JSON',()=>new Blob([WorkspaceFileSignatureAdapt.reportToJson(result)],{type:'application/json'}),'自动适配验签报告.json');
  }
  function cipherAdaptationSummary(result){const a=result.adaptation,s=a.selected;return `${result.authenticated?'认证通过，自动适配解密完成':a.ambiguous?'多个不同候选通过认证，请明确密文格式':'没有候选通过完整认证，未生成明文'}\n输入：${bytesLabel(result.inputBytes)}；输出：${bytesLabel(result.outputBytes)}\n已检查 ${a.attempts.length} 个候选，通过 ${a.matches.length} 个${s?`\n实际密文：${messageLabels[s.encoding]||s.encoding}；完整范围 [0, ${s.inputBytes})\n算法：${s.algorithm} / GCM；格式：${s.format==='container'?'本工具认证封装':'外部裸密文'}\nNonce：${result.parameters.nonceHex}\nTag：${result.tagHex}`:''}`;}
  function cipherAdaptationOutput(row,actions,m,record){const result=record.result,a=result.adaptation,details=create('details');details.dataset.foCipherAdaptation='';details.append(create('summary',`自动解密记录：${a.matches.length} 个通过 / ${a.attempts.length} 个候选`));
    details.append(byteTable(['密文表示 / 长度','格式 / 算法','认证结果','说明'],a.attempts.map(item=>[`${messageLabels[item.encoding]||item.encoding}\n${bytesLabel(item.inputBytes)}`,`${item.format==='container'?'本工具封装':'外部裸 GCM'} / ${item.algorithm||'未确定'}`,item.authenticated?'通过':item.status==='failed'?'未通过':'未执行',item.detail||item.error||''])));
    for(const c of a.candidates)if(c.status!=='available')details.append(create('p',`${messageLabels[c.encoding]||c.encoding}：${c.detail||c.status}`,'fo-help'));
    for(const text of a.notices)details.append(create('p',text,'fo-help'));row.append(details);
    downloadButton(actions,m,record,'保存解密适配报告 JSON',()=>new Blob([WorkspaceFileCipherAdapt.reportToJson(result)],{type:'application/json'}),'自动适配解密报告.json');
  }
  async function inspectContext(m,record,offset){
    inspections.get(m.id)?.abort();const controller=new AbortController(),revision=m.revision;inspections.set(m.id,controller);
    const valid=()=>models.get(m.id)===m&&m.revision===revision&&state.activePage===m.id&&m.results.includes(record)&&!record.stale&&inspections.get(m.id)===controller&&!controller.signal.aborted;
    try{const context=await WorkspaceFileCompareCore.context(record.source,record.sourceRight,offset,{signal:controller.signal});if(valid()){record.context=context;record.contextOffset=String(context.offset);renderOutputs(m);}}
    catch(e){if(valid())status(m,`定位失败：${e.message}`,'error');}finally{if(inspections.get(m.id)===controller)inspections.delete(m.id);}
  }
  function comparisonOutput(row,m,record){
    const result=record.result;
    if(record.stale){row.append(create('p','输入已变化或新比较未完成，旧差异明细已收起；历史报告仍可保存。','fo-help'));return;}
    const pane=create('div');pane.dataset.foDifferences='';row.append(pane);
    const pageCount=Math.max(1,Math.ceil(result.ranges.length/100));record.rangePage=Math.min(Math.max(0,record.rangePage||0),pageCount-1);
    if(result.ranges.length){
      const controls=create('div',undefined,'fo-actions');controls.append(create('span',`差异区间第 ${record.rangePage+1}/${pageCount} 页 · 共 ${result.rangeCount} 个${result.omittedRanges?'，只展开前 10000 个':''}`));
      for(const [direction,label,delta]of [['prev','上一组差异',-1],['next','下一组差异',1]]){const b=button(label,'data-fo-range-page',direction);b.disabled=record.rangePage+delta<0||record.rangePage+delta>=pageCount;b.onclick=()=>{record.rangePage+=delta;renderOutputs(m);};controls.append(b);}pane.append(controls);
      pane.append(byteTable(['起始偏移（含）','结束偏移（不含）','不同字节数','定位'],result.ranges.slice(record.rangePage*100,record.rangePage*100+100).map(range=>{const b=button('查看附近字节','data-fo-difference-locate',String(range.start));b.onclick=()=>void inspectContext(m,record,range.start);return [range.start,range.endExclusive,range.endExclusive-range.start,b];})));
    }
    const locate=create('div',undefined,'fo-actions fo-locate'),label=create('label','查看偏移'),input=create('input');input.id='fo-compare-context-offset';label.htmlFor=input.id;input.value=record.contextOffset||'0';input.dataset.foContextOffset='';input.spellcheck=false;input.oninput=()=>{record.contextOffset=input.value;};const go=button('查看附近字节','data-fo-locate-context');go.onclick=()=>void inspectContext(m,record,input.value);input.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();go.click();}};locate.append(label,input,go);pane.append(locate,create('p','偏移从 0 开始，支持十进制或 0x；默认显示前 16 字节及当前位置起 48 字节。','fo-help'));
    if(record.context){const c=record.context;pane.append(create('p',`定位偏移：${c.offset}（0x${c.offset.toString(16).toUpperCase()}）；上下文范围：[${c.start}, ${c.endExclusive})`,'fo-meta'));pane.append(byteTable(['文件','实际字节范围','Hex'],[['A · '+record.source.name,`[${c.left.start}, ${c.left.endExclusive})`,c.left.hex||'此文件在该处无字节'],['B · '+record.sourceRight.name,`[${c.right.start}, ${c.right.endExclusive})`,c.right.hex||'此文件在该处无字节']]));}
  }
  function viewOutput(row,m,record){
    if(record.stale){row.append(create('p','输入已变化，旧内容预览已收起；请重新查看。','fo-help'));return;}
    const result=record.result,controls=create('div',undefined,'fo-actions');
    for(const [direction,label,enabled,offset]of [['prev','上一页',result.hasPrevious,Math.max(0,result.offset-result.pageSize)],['next','下一页',result.hasNext,result.endExclusive]]){const b=button(label,'data-fo-view-page',direction);b.disabled=!enabled;b.onclick=()=>{m.params.action='view';m.params.offset=String(offset);const p=views.get(m.id);for(const name of ['action','offset'])p.querySelector(`[data-fo-param=${name}]`).value=m.params[name];changed(m);visibility(m);void execute(m,false);};controls.append(b);}row.append(controls,create('p',result.notice,'fo-help'),byteTable(['偏移（十进制 / Hex）','Hex（每行最多 16 字节）','文本预览'],result.rows.map(r=>[`${r.offset} / 0x${r.offset.toString(16).toUpperCase()}`,r.hex,r.text])));
  }
  function renderOutputs(m){const page=views.get(m.id),host=page?.querySelector('[data-fo-outputs]');if(!host)return;host.replaceChildren();if(!m.results.length)host.append(create('p','尚无结果。文件和参数可直接保存到工作区。','fo-help'));
    for(const record of m.results){const row=create('section',undefined,'fo-output'),heading=create('strong');heading.append(statusChip(record.stale?'上次结果（输入已变化）':record.historical?'恢复的历史结果':'已完成结果',record.stale||record.historical?'history':resultTone(record)),document.createTextNode(` · ${record.createdAt||''}`));row.append(heading);
      if(record.source)row.append(create('p',`来源文件：${record.source.name} · ${bytesLabel(record.source.size)}`,'fo-meta'));
      if(record.sourceRight)row.append(create('p',`比较文件 B：${record.sourceRight.name} · ${bytesLabel(record.sourceRight.size)}`,'fo-meta'));
      if(record.signatureSource)row.append(create('p',`签名材料：${record.signatureSource.name} · ${bytesLabel(record.signatureSource.size)}`,'fo-meta'));
      if(record.kind==='signature'&&record.result.verified!==undefined&&!record.signatureSource)row.append(create('p','签名材料：保存时填写的签名值','fo-meta'));
      if(record.output)row.append(create('p',`结果文件：${record.name} · ${bytesLabel(record.output.size)}`,'fo-meta'));
      const cmsInspection=record.kind==='signature'&&record.result?.cmsInspection;
      if(cmsInspection&&globalThis.WorkspaceCmsResultsUi){
        const cmsHost=create('div');row.append(cmsHost);
        WorkspaceCmsResultsUi.mount(cmsHost,WorkspaceCmsResultsUi.normalize(cmsInspection,{action:record.parameters?.action==='sign'?'sign':'verify',source:record.signatureSource?.name||record.name||''}),{
          state:record.cmsUiState,onState:value=>{record.cmsUiState=value;},
          onDownload:(value,name)=>saveBlob(m,record,new Blob([value],{type:'text/plain;charset=utf-8'}),name)
        });
        const prior=create('details');prior.append(create('summary','文件操作完整记录'),create('pre',record.summary,'fo-result-summary'));row.append(prior);
      }else row.append(create('pre',record.summary,'fo-result-summary'));
      const actions=create('div',undefined,'fo-actions');row.append(actions);
      if(record.output)downloadButton(actions,m,record,'保存结果文件',record.output,record.name);
      if(record.kind==='compare'){for(const format of ['Json','Csv'])downloadButton(actions,m,record,`保存比较报告 ${format.toUpperCase()}`,()=>new Blob([WorkspaceFileCompareCore['resultsTo'+format](record.result)]),'文件比较报告.'+format.toLowerCase());comparisonOutput(row,m,record);}
      if(record.kind==='encoding'){row.append(create('p',`结果预览（${record.parameters.previewKind==='hex'?'Hex':'文本'}${record.parameters.previewTruncated?'，已截断；保存的是完整结果文件':''}）`,'fo-help'),create('pre',record.preview||'（空文件）'));}
      if(record.kind==='view')viewOutput(row,m,record);
      if(record.kind==='cipher'&&record.output)downloadButton(actions,m,record,'保存参数 JSON',()=>new Blob([JSON.stringify(record.parameters,null,2)],{type:'application/json'}),record.name+'.parameters.json');
      if(record.kind==='cipher'&&record.result?.adaptation)cipherAdaptationOutput(row,actions,m,record);
      if(record.kind==='cipher'&&record.result?.profile==='sm2-auth-2026'){const checks=create('details');checks.append(create('summary','认证与证书检查范围'),create('pre',describeChecks(record.result.checks)));row.append(checks);}
      if(record.kind==='signature'&&record.result.verifiedContent)downloadButton(actions,m,record,'保存已验证原文',new Blob([record.result.verifiedContent]),(record.source?.name||'已验证原文')+'.verified.bin');
      if(record.kind==='signature'&&!record.result.adaptation&&record.result.verified&&record.result.parameters?.sm2MatchedMode==='digest'&&record.source instanceof File)downloadButton(actions,m,record,'保存验签输入 e',record.source,record.source.name+'.e.bin');
      if(record.kind==='signature'&&record.result.adaptation)signatureAdaptationOutput(row,actions,m,record);
      if(record.kind==='digest'){
        const core=WorkspaceFileDigestCore;row.append(queueTable(record.queue,{page:record.queuePage||0,onPage:value=>{record.queuePage=value;}}));
        for(const format of ['Json','Csv']){downloadButton(actions,m,record,`保存摘要清单 ${format.toUpperCase()}`,()=>new Blob([core['manifestTo'+format](core.createManifest(record.queue))]),'文件摘要清单.'+format.toLowerCase());downloadButton(actions,m,record,`保存结果 ${format.toUpperCase()}`,()=>new Blob([core['resultsTo'+format](record.queue)]),'文件摘要结果.'+format.toLowerCase());}
      }
      if(record.kind==='manifest'){const wrap=create('div',undefined,'fo-table-wrap'),table=create('table'),head=create('tr');for(const title of ['文件 / 相对路径','算法 / 模式','核验状态','预期 / 实际摘要'])head.append(create('th',title));table.append(head);const labels={matched:'一致',mismatched:'不一致',missing:'缺失',unlisted:'未列入清单',duplicate:'重复歧义','not-computed':'未计算',error:'失败',cancelled:'取消'};for(const r of record.result.rows||[]){const tr=create('tr');tr.append(create('td',r.path||r.name||''),create('td',`${r.algorithm||''} ${r.mode==='hmac'?'HMAC':''}`),create('td',`${labels[r.status]||r.status} · ${r.detail||r.reason||''}`),create('td',`预期：${r.expectedHex||'—'}\n实际：${r.actualHex||'—'}`,'fo-digest'));table.append(tr);}wrap.append(table);row.append(wrap);for(const format of ['Json','Csv'])downloadButton(actions,m,record,`保存核验报告 ${format.toUpperCase()}`,()=>new Blob([WorkspaceFileDigestCore['resultsTo'+format](record.result)]),'清单核验报告.'+format.toLowerCase());}
      row.append(traceOutput(record));host.append(row);
    }
    if(m.id==='file-digest')renderQueue(m);
    for(const wrap of host.querySelectorAll('.fo-table-wrap')){wrap.tabIndex=0;if(!wrap.hasAttribute('role'))wrap.setAttribute('role','region');if(!wrap.hasAttribute('aria-label'))wrap.setAttribute('aria-label','文件处理结果；可横向滚动');}
    const last=m.results.at(-1),summary=page.querySelector('[data-fo-result]');summary.closest('.fo-summary-details').hidden=!last;summary.closest('.fo-control').hidden=!last;if(last)summary.value=last.summary;
  }
  const oldRender=renderContent;
  renderContent=function(...args){const before=host.querySelector('.fo-page')?.dataset.toolId;if(before&&before!==state.activePage)cancel(model(before),'已切换页面，未完成任务已取消；文件和已有结果保留。');
    for(const id of [...models.keys()])if(!state.openTabs.includes(id)&&id!==state.activePage){cancel(model(id));models.delete(id);views.delete(id);}
    if(!ids.includes(state.activePage))return oldRender.apply(this,args);
    rememberCurrentFormState();const m=model(state.activePage);host.replaceChildren(views.get(m.id)||build(m));return undefined;
  };
  function validateModel(data,context){
    if(data?.version!==1||!Array.isArray(data.pages)||data.pages.length>ids.length)throw Error('文件操作工作区模型无效。');
    if(context?.pageIds){const expected=context.pageIds.filter(id=>ids.includes(id));if(expected.length!==data.pages.length||expected.some(id=>!data.pages.some(m=>m?.id===id)))throw Error('文件标签与页面数据不完整或不一致。');}
    const seen=new Set(),validQueue=q=>q&&q.version===1&&Array.isArray(q.items)&&q.items.length<=1000&&q.items.every(i=>i&&i.file instanceof File&&typeof i.id==='string'&&typeof i.path==='string'&&typeof i.name==='string'&&i.size===i.file.size&&Array.isArray(i.results));
    for(const m of data.pages){
      if(!m||!ids.includes(m.id)||seen.has(m.id)||m.version!==1||!m.params||!m.files||!Array.isArray(m.results)||!Array.isArray(m.trace)||typeof m.status!=='string'||!Number.isSafeInteger(m.revision)||m.revision<0)throw Error('文件页面状态无效。');
      if(m.materialModes!=null&&(!m.materialModes||typeof m.materialModes!=='object'||Array.isArray(m.materialModes)||Object.entries(m.materialModes).some(([role,mode])=>!Object.hasOwn(signatureTextRoles,role)||!['file','paste'].includes(mode))))throw Error('文件材料来源选择无效。');
      for(const key of ['signatureSm9Visible','signaturePasswordVisible'])if(m[key]!=null&&typeof m[key]!=='boolean')throw Error('文件签验展开状态无效。');
      seen.add(m.id);const template=fresh(m.id).params;normalizeParameters(m.id,m.params);
      if(m.id==='file-signature'&&!Object.hasOwn(m.files,'master'))m.files.master=[];
      const roles=Object.keys(fresh(m.id).files);if(Object.keys(m.files).length!==roles.length||Object.keys(m.files).some(key=>!roles.includes(key)))throw Error('文件材料角色不完整或含未知角色。');
      for(const role of ['primary','key','certificate','signature','manifest'])if(!Array.isArray(m.files[role])||m.files[role].length>(m.id==='file-digest'&&role==='primary'?1000:1)||!m.files[role].every(f=>f instanceof File))throw Error('文件操作缺少原始文件。');
      if(m.id==='file-signature'&&(!Array.isArray(m.files.master)||m.files.master.length>1||!m.files.master.every(f=>f instanceof File)))throw Error('SM9 签名主公钥文件无效。');
      if(m.id==='file-compare'&&(!Array.isArray(m.files.secondary)||m.files.secondary.length>1||!m.files.secondary.every(f=>f instanceof File)))throw Error('文件比较缺少第二个原文件。');
      for(const r of m.results){
        if(!r||!['cipher','signature','digest','manifest','compare','encoding','view','extract'].includes(r.kind)||typeof r.summary!=='string'||r.output!=null&&!(r.output instanceof Blob)||r.source!=null&&!(r.source instanceof File)||r.signatureSource!=null&&!(r.signatureSource instanceof File)||!Array.isArray(r.trace))throw Error('文件结果状态无效。');
        const kinds={'file-cipher':['cipher'],'file-signature':['signature'],'file-digest':['digest','manifest'],'file-compare':['compare'],'file-encoding':['encoding'],'file-view':['view','extract']};if(!kinds[m.id].includes(r.kind))throw Error('文件结果与页面功能不一致。');
        if(r.kind==='cipher'){
          if(typeof r.name!=='string'||!r.parameters)throw Error('文件加解密结果不完整。');
          if(r.requestParameters)normalizeParameters(m.id,r.requestParameters);
          if(r.result?.profile==='sm2-auth-2026'){
            WorkspaceFileEnvelopeCore.validateResult(r.result);if(r.requestParameters?.format!=='sm2-auth-2026'||r.requestParameters.action!==(r.result.authentication==='created'?'encrypt':'decrypt')||r.source!==undefined&&!(r.source instanceof File)||r.output!==r.result.output||r.name!==r.result.name||r.tagHex!==r.result.tagHex||JSON.stringify(r.parameters)!==JSON.stringify(r.result.parameters)||typeof r.stale!=='boolean'||typeof r.historical!=='boolean')throw Error('信封结果参数、来源或附件不一致。');
            const match=fileSourceMatches;if(!match(r.result.sources.file,r.source))throw Error('信封原文件与结果来源不一致。');
            for(const [role,key]of [['certificate','certificateSource'],['privateKey','keySource']]){if(r[key]!==null&&!(r[key] instanceof File))throw Error('信封密钥与证书文件记录无效。');const meta=r.result.sources[role];if(meta&&(r[key]? !match(meta,r[key]):meta.kind!=='text'))throw Error('信封密钥与证书来源不一致。');}
            if(!r.stale&&(r.source!==m.files.primary[0]||r.keySource!==(m.files.key[0]||null)||r.certificateSource!==(m.files.certificate[0]||null)||Object.entries(m.params).some(([key,value])=>r.requestParameters[key]!==value)))throw Error('信封结果与当前文件或参数不一致。');
          }else if(r.parameters.format==='sm2-auth-2026'||r.requestParameters?.format==='sm2-auth-2026')throw Error('信封结果缺少完整认证记录。');
          if(r.result?.adaptation){WorkspaceFileCipherAdapt.validateResult(r.result);if(r.requestParameters?.action!=='decrypt'||r.requestParameters?.format!=='auto')throw Error('自动解密结果的动作或格式归属无效。');if(!(r.source instanceof File)||r.output!==r.result.output||r.name!==r.result.name||r.tagHex!==r.result.tagHex||JSON.stringify(r.parameters)!==JSON.stringify(r.result.parameters||r.requestParameters)||typeof r.stale!=='boolean'||typeof r.historical!=='boolean'||!r.requestParameters||Object.keys(template).length!==Object.keys(r.requestParameters).length||Object.entries(r.requestParameters).some(([key,value])=>!Object.hasOwn(template,key)||typeof value!=='string')||!fileSourceMatches(r.result.source,r.source))throw Error('自动解密结果来源或附件不一致。');if(!r.stale&&(r.source!==m.files.primary[0]||Object.entries(m.params).some(([key,value])=>r.requestParameters[key]!==value)))throw Error('自动解密结果与当前材料不一致。');}
          else if(!(r.output instanceof Blob)||r.parameters.automaticAdaptation||r.requestParameters?.format==='auto')throw Error('文件加解密结果或自动适配记录不完整。');
        }
        if(r.kind==='signature'&&(!r.result||!r.result.checks||typeof r.name!=='string'||r.result.verifiedContent!=null&&!(r.result.verifiedContent instanceof Uint8Array)))throw Error('文件签名结果不完整。');
        if(r.kind==='signature')normalizeParameters(m.id,r.parameters);
        if(r.kind==='signature'&&(r.parameters?.profile==='auto'||r.result.parameters?.automaticAdaptation===true)&&!r.result.adaptation)throw Error('自动适配验签缺少组合结果，不能按旧手动结果恢复。');
        if(r.kind==='signature'&&r.result.adaptation){WorkspaceFileSignatureAdapt.validateResult(r.result);if(typeof r.stale!=='boolean'||typeof r.historical!=='boolean')throw Error('自动适配验签结果归属标记无效。');for(const key of ['keySource','certificateSource'])if(r[key]!==null&&!(r[key] instanceof File))throw Error('自动适配验签缺少公钥或证书来源记录。');if(r.source?!fileSourceMatches(r.result.source,r.source):r.result.source!==null)throw Error('自动适配验签来源元数据与原文件不一致。');if(!r.stale&&(r.source!==(m.files.primary[0]||null)||r.signatureSource!==(m.files.signature[0]||null)||r.keySource!==(m.files.key[0]||null)||r.certificateSource!==(m.files.certificate[0]||null)||Object.entries(m.params).some(([key,value])=>String(r.parameters?.[key])!==value)))throw Error('自动适配验签的材料或参数与当前结果不一致。');}
        if(['digest','manifest'].includes(r.kind)&&!validQueue(r.queue))throw Error('文件结果队列无效。');
        if(r.kind==='manifest'&&(!r.result||!Array.isArray(r.result.rows)||!r.result.summary))throw Error('清单核验结果无效。');
        if(['compare','encoding','view','extract'].includes(r.kind)){validateByteResult(r);if(!r.stale&&(r.source!==m.files.primary[0]||r.kind==='compare'&&r.sourceRight!==m.files.secondary[0]||Object.entries(m.params).some(([key,value])=>String(r.parameters?.[key])!==value)))throw Error('当前文件或参数与结果来源不一致；旧输入结果必须标记为历史输入。');}
      }
      if(m.forms)R.forms.validate(m.forms);
      if(m.queue&&!validQueue(m.queue))throw Error('文件队列数据无效。');
      if(m.id==='file-digest'&&m.files.primary.length&&(m.queue?.items.length!==m.files.primary.length||m.queue.items.some((item,i)=>item.file!==m.files.primary[i])))throw Error('文件队列与原文件不一致。');
    }
  }
  function validateByteResult(r){
    const B=WorkspaceFileBytes,check=(ok,message)=>{if(!ok)throw Error(message);};
    check(r.source instanceof File,'文件结果缺少来源文件。');B.file(r.source);check(typeof r.stale==='boolean'&&typeof r.historical==='boolean','文件结果归属标记无效。');
    const meta=(value,file)=>check(value&&value.size===file.size&&value.name===file.name,'结果来源与原文件不一致。');
    if(r.kind==='compare'){
      check(r.sourceRight instanceof File,'比较结果缺少文件 B。');B.file(r.sourceRight);WorkspaceFileCompareCore.validateResult(r.result);meta(r.result.left,r.source);meta(r.result.right,r.sourceRight);
      B.integer(r.rangePage,'差异分页',0,Math.max(0,Math.ceil(r.result.ranges.length/100)-1));check(typeof r.contextOffset==='string','比较定位输入缺失。');
      if(r.context){const c=r.context,total=Math.max(r.source.size,r.sourceRight.size);B.integer(c.offset,'比较定位',0,total);B.integer(c.start,'上下文起点',0,total);B.integer(c.endExclusive,'上下文终点',c.start,Math.min(total,c.start+256));check(c.start<=c.offset&&c.offset<=c.endExclusive,'比较上下文范围无效。');
        for(const [side,file]of [[c.left,r.source],[c.right,r.sourceRight]]){check(side&&side.bytes instanceof Uint8Array,'比较上下文缺少原字节。');meta(side.source,file);check(side.start===Math.min(c.start,file.size)&&side.endExclusive===Math.min(c.endExclusive,file.size)&&side.bytes.length===side.endExclusive-side.start&&side.hex===B.hex(side.bytes),'比较上下文数据不完整。');}
      }
    }else if(r.kind==='encoding'){
      check(r.output instanceof Blob&&r.output.size<=B.MAX_OUTPUT_BYTES&&r.inputBytes===r.source.size&&r.outputBytes===r.output.size&&typeof r.name==='string'&&r.name.length>0&&typeof r.preview==='string'&&r.preview.length<=4096&&r.parameters&&['encode','decode'].includes(r.parameters.action)&&['hex','base64'].includes(r.parameters.format),'编码结果文件或预览不完整。');
      check(r.parameters.action!=='encode'||r.parameters.outputBudgetBytes===r.output.size,'编码结果长度与计算长度不一致。');
    }else if(r.kind==='view'){
      const v=r.result;check(v&&v.version===1,'内容查看结果无效。');meta(v.source,r.source);check(v.totalBytes===r.source.size&&[256,1024,4096].includes(v.pageSize),'内容查看容量无效。');B.integer(v.offset,'查看偏移',0,r.source.size);
      check(v.endExclusive===Math.min(v.offset+v.pageSize,r.source.size)&&v.bytes instanceof Uint8Array&&v.bytes.length===v.endExclusive-v.offset&&Array.isArray(v.rows)&&v.rows.length===Math.ceil(v.bytes.length/16)&&typeof v.notice==='string'&&v.hasPrevious===(v.offset>0)&&v.hasNext===(v.endExclusive<v.totalBytes),'内容查看页不完整。');
      v.rows.forEach((row,i)=>check(row&&row.offset===v.offset+i*16&&row.hex===(B.hex(v.bytes.subarray(i*16,i*16+16)).match(/../g)||[]).join(' ')&&typeof row.text==='string'&&row.text.length<=32,'内容查看行与原始字节不一致。'));
    }else{
      const v=r.result;check(v&&v.version===1&&v.range,'提取结果无效。');meta(v.source,r.source);const range=B.range(r.source,v.range.start,v.range.length);
      check(range.length<=B.MAX_OUTPUT_BYTES&&range.endExclusive===v.range.endExclusive&&r.output instanceof Blob&&r.output.size===range.length&&v.output===r.output&&v.outputBytes===range.length&&v.readBytes===range.length&&v.inputBytes===r.source.size&&typeof r.name==='string'&&r.name===v.name,'提取范围或完整结果文件不一致。');
    }
  }
  R.register('file-operations',{
    missingData({pageIds}){if(pageIds.some(id=>ids.includes(id)))throw Error('文件页面缺少文件操作数据。');return {version:1,pages:[]};},
    capture({pageIds}){return {version:1,pages:pageIds.filter(id=>ids.includes(id)).map(id=>{const m=model(id);return structuredClone({...m,forms:views.has(id)?R.forms.capture(views.get(id)):m.forms||null});})};},
    validate:validateModel,
    restore(data){for(const m of models.values())cancel(m);models.clear();views.clear();for(const source of data.pages){const m=structuredClone(source);m.revision++;m.historical=true;if(m.attemptState==='running'){m.attemptState='incomplete';m.status='保存时任务未完成；文件和已完成结果已恢复。';}else m.status='已恢复保存时文件、参数和历史结果；未重新执行。';for(const r of m.results)r.historical=true;if(m.queue)for(const item of m.queue.items)if(item.status==='running')item.status='not-run';models.set(m.id,m);}},
    afterRender(){const m=models.get(state.activePage),p=views.get(state.activePage);if(m?.forms&&p){R.forms.restore(p,m.forms);delete m.forms;visibility(m);syncFiles(m);}}
  });
  globalThis.WorkspaceFileOperationsUi=Object.freeze({ids:Object.freeze(ids)});
})();
