/* Material diagnostics never authenticate a key, identity or container. Computation stays in the existing native-backed tools. */
(function(scope){
  'use strict';
  const schema='crypto-toolbox-mlkem-vector-v1',limit=65536;
  const sizes=Object.freeze({'ML-KEM-512':{publicKey:800,ciphertext:768,expanded:1632,supported:false},'ML-KEM-768':{publicKey:1184,ciphertext:1088,expanded:2400,supported:true},'ML-KEM-1024':{publicKey:1568,ciphertext:1568,expanded:3168,supported:true}});
  const source='https://github.com/usnistgov/ACVP-Server/blob/ad33b3d9504491767f1aa76382464f3b3fa2359e/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json';
  const known=[['ML-KEM-768','tgId 2 / tcId 26','E582B7D75E6C80B05AE392A1FC9F7153B12390FD99930368CC67A768BAEBC8A01CDACB8740C0B87C4A379575F187B367CBFA3B300BF591B109F79816E9CBE8F0','4158F6AFB5E516C99F1DA07DA8C651348422B17C1F4E9A08AD73FB1F91249B3E'],['ML-KEM-1024','tgId 3 / tcId 51','F3A706FAF090C03DB506863AB0B20BD8A1627956318E88C67EB875E8E726600935D2BC43DD1CC879F765BF2A0C5E297889DDE910E57E2BB0EAE417B90AB7A275','B78619E4FCEEEB86DEE3FEDB945ECA6DA61DAE312771EF8FA871951D391BD7B6']].map(([parameterSet,caseId,seedHex,publicKeySHA256])=>Object.freeze({schema,operation:'generate-keypair',parameterSet,source,caseId,seedHex,expected:{publicKeySHA256},notice:'公开 NIST ACVP 测试材料，禁止用于实际业务。预期摘要取自独立官方公钥字节。'}));
  const fail=message=>{throw Error(message);};
  function hex(value,label,length){if(typeof value!=='string'||!/^(?:[0-9a-fA-F]{2})+$/.test(value)||value.length!==length*2)fail(`${label}须为 ${length} 字节的完整 Hex。`);return value.toUpperCase();}
  function parse(text){
    if(typeof text!=='string'||text.length>limit)fail('向量 JSON 最多 64 KiB。');let v;try{v=JSON.parse(text);}catch{fail('向量不是有效 JSON。');}
    if(!v||Array.isArray(v)||v.schema!==schema)fail(`向量 schema 应为 ${schema}。`);
    const profile=sizes[v.parameterSet];if(!profile?.supported)fail('本页只运算 ML-KEM-768 / 1024；512 仅在容器页识别。');
    if(!['generate-keypair','decapsulate'].includes(v.operation))fail('独立向量支持确定性密钥恢复、解封装；随机封装没有可固定比较的输出，不能复用测试随机源。');
    if(typeof v.source!=='string'||!v.source.trim()||v.source.length>2048)fail('请填写向量来源 source；自有数据不自动视为独立标准向量。');
    const result={schema,operation:v.operation,parameterSet:v.parameterSet,source:v.source,caseId:typeof v.caseId==='string'?v.caseId.slice(0,256):'',seedHex:hex(v.seedHex,'私钥种子 d || z',64),expected:{}};
    if(!v.expected||typeof v.expected!=='object')fail('缺少独立预期值 expected。');
    if(v.operation==='generate-keypair')result.expected.publicKeySHA256=hex(v.expected.publicKeySHA256,'预期公钥 SHA-256',32);
    else{result.ciphertextHex=hex(v.ciphertextHex,'封装密文',profile.ciphertext);result.expected.sharedSecretHex=hex(v.expected.sharedSecretHex,'预期共享秘密',32);}
    return result;
  }
  function material(parameterSet,field,length){
    const s=sizes[parameterSet];if(!s)return '未知参数集；未推断算法。';
    if(field==='seed')return length===64?'64 字节私钥种子 d || z；不是展开私钥。':Object.values(sizes).some(x=>x.expanded===length)?`${length} 字节符合某参数集展开私钥长度；本页不接受展开私钥，请提供原始 64 字节种子，不能截取或猜测。`:`当前 ${length} 字节；需要 64 字节私钥种子。`;
    const expected=field==='sharedSecret'?32:s[field];return `当前 ${length} 字节；${parameterSet} 的${{publicKey:'公钥',ciphertext:'密文',sharedSecret:'共享秘密'}[field]}应为 ${expected} 字节。${length===expected?'长度一致仅是格式条件，不能证明材料有效。':'长度不一致。'}`;
  }
  const toHex=bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('').toUpperCase();
  async function compare(vector,actual,subtle=scope.crypto?.subtle){
    const field=vector.operation==='generate-keypair'?'publicKey':'sharedSecret';if(!(actual instanceof Uint8Array))fail('引擎未返回待比较的实际字节。');
    const expectedLength=field==='publicKey'?sizes[vector.parameterSet].publicKey:32;if(actual.length!==expectedLength)fail('引擎输出长度不符合参数集，未比对。');
    const value=field==='publicKey'?toHex(new Uint8Array(await subtle.digest('SHA-256',actual))):toHex(actual),expected=field==='publicKey'?vector.expected.publicKeySHA256:vector.expected.sharedSecretHex;
    return {operation:vector.operation,parameterSet:vector.parameterSet,source:vector.source,caseId:vector.caseId,compared:field==='publicKey'?'公钥 SHA-256':'共享秘密完整字节',actual:value,expected,passed:value===expected,command:vector.operation==='generate-keypair'?'mlkemGenerate':'mlkemDecapsulate',authenticated:false,scope:'仅与所提供的预期值比较；来源声明由材料提供者负责，不代表认证、密文有效或身份可信。'};
  }
  scope.WorkspaceCryptoMaterialDiagnostics=Object.freeze({schema,sizes,known,parse,material,compare});
  if(typeof document==='undefined'||typeof state==='undefined'||!scope.ToolExtensions)return;
  const model=id=>formStateFor(id).cryptoMaterialDiagnostics||(formStateFor(id).cryptoMaterialDiagnostics={text:'',report:null,notice:''});
  const page=()=>document.querySelector('.tool-page');
  const getBytes=id=>new Uint8Array(bytesFromField(id));
  const hint=(field,text)=>{const folded=text.length>240;let node=field.querySelector('[data-material-hint]');if(node&&((node.tagName==='DETAILS')!==folded)){node.remove();node=null;}if(!node){node=document.createElement(folded?'details':'p');node.dataset.materialHint='';node.className='crypto-material-hint';if(folded){node.append(document.createElement('summary'),document.createElement('p'));}field.append(node);}if(folded){const first=text.split('。')[0],summary=first.length<110?first:'材料详情（完整字节、用途及容器结构）';if(node.firstChild.textContent!==summary)node.firstChild.textContent=summary;if(node.lastChild.textContent!==text)node.lastChild.textContent=text;}else if(node.textContent!==text)node.textContent=text;};
  function snapshot(){return JSON.stringify({parameterSet:activeOption('parameterSet'),seed:toHex(getBytes('seed')),ciphertext:toHex(getBytes('ciphertext'))});}
  function safeSnapshot(){try{return snapshot();}catch{return null;}}
  function container(bytes){
    if(!bytes.length)return '尚未提供材料。';if(bytes.length>1024*1024)return `${bytes.length} 字节；超过即时结构诊断的 1 MiB 范围，保留原文，由原检查入口处理。`;
    try{const parsed=parseAsn1Node(bytes,0,0);if(parsed.next!==bytes.length)throw Error('存在尾随字节');const info=collectAsn1Info(bytes),names={'1.2.156.10197.6.1.4.4.2':'SM9 签名容器','1.2.156.10197.6.1.4.4.3':'SM9 CBC 信封','1.2.156.10197.6.1.4.4.8':'SM9 鉴别信封'};
      const identifiers=[];const visit=n=>{if(n.constructed&&n.tagClass===0&&n.tagNumber===16){let c=n.children;if(c[0]?.tagNumber===2||c[0]?.tagClass===2)c=c.slice(1);if(c[0]?.tagNumber===6&&decodeOid(c[0].value)==='1.2.156.10197.1.302'&&c[1]?.tagNumber===12&&c[2]?.tagNumber===4)identifiers.push(`标识数据 Hex = ${toHex(c[2].value)}；完整 Identifier DER = ${toHex(bytes.slice(n.start,n.valueEnd))}`);}if(n.constructed)n.children.forEach(visit);};visit(parsed.node);
      return `${bytes.length} 字节；可读取为单一 ASN.1 对象。${info.oids.length?` OID：${info.oids.map(x=>`${x.oid}${names[x.oid]||x.name?`（${names[x.oid]||x.name}）`:''}`).join('；')}。`:' 未观察到 OID，不能仅按长度确定用途。'}${identifiers.length?` 容器内 Identifier 结构候选：${identifiers.join('；')}。`:''} 原始字节保持不变；结构读取不表示配对、签名或信任验证通过。`;
    }catch{return `${bytes.length} 字节；未读取为完整单一 ASN.1 对象，可能为裸值、编码不符或未知格式。原始字节保持不变，未推断为有效密钥或容器。`;}
  }
  function enhance(){const p=page(),id=p?.dataset.toolId;if(!['sm9','mlkem','pqc-container'].includes(id))return;
    if(id==='sm9'){
      for(const fieldId of ['identity','peerIdentity']){const f=fieldById(fieldId);if(!f)continue;try{const bytes=new Uint8Array(sm9IdentityBytes(fieldId));hint(f,`${fieldValue(fieldId)?'当前输入':'空白时沿用原页默认测试标识'}实际字节：${bytes.length} 字节；Hex = ${toHex(bytes)}。字符串按 UTF-8 编码，空格与大小写均参与计算。${fieldId==='identity'&&activeOption('sm9SignatureFormat')!=='裸签名'&&activeOption('sm9SignatureFormat')?'容器验签使用容器内标识，当前输入不会替换容器标识。':''}`);}catch(e){hint(f,`标识编码错误：${e.message}`);}}
      for(const fieldId of ['mainPublic','mainPrivate','userPrivate','signMasterPublic','userSignPrivate','encryptMasterPublic','userEncryptPrivate','peerUserEncryptPrivate']){const f=fieldById(fieldId);if(!f)continue;if(!fieldValue(fieldId)){f.querySelector('[data-material-hint]')?.remove();continue;}try{const b=getBytes(fieldId);if(fieldId==='signMasterPublic'&&(b.length===128||b.length===129&&b[0]===4)){f.querySelector('[data-material-hint]')?.remove();continue;}const role=sm9RoleForBytes(b),binding=model('sm9').bindings?.[toHex(b)];hint(f,`${role?`本工作区记录用途：${sm9RoleLabel(role)}`:'导入密钥用途未确认；不凭长度推断用途'}。${binding?`生成时标识 Hex = ${binding.identityHex}；${binding.identityHex===toHex(new Uint8Array(sm9IdentityBytes(fieldId==='peerUserEncryptPrivate'?'peerIdentity':'identity')))?'与当前标识字节相同（仅生成记录比较，不是重新配对验证）':'与当前标识字节不同，请核对'}。`:''} ${container(b)}`);}catch(e){hint(f,`材料编码错误：${e.message}`);}}
      for(const fieldId of ['signature','result']){
        const f=fieldById(fieldId);if(!f)continue;
        if(!fieldValue(fieldId)){f.querySelector('[data-material-hint]')?.remove();continue;}
        try{
          const bytes=getBytes(fieldId),selected=activeOption(fieldId==='signature'?'sm9SignatureFormat':'sm9EnvelopeFormat');
          // A supported raw signature has no ASN.1 envelope to diagnose.
          // Native verification still reports invalid h/points and bad signatures.
          if(fieldId==='signature'&&selected==='裸签名'&&(bytes.length===96||bytes.length===97&&bytes[32]===4||bytes.length===65&&[2,3].includes(bytes[32]))){
            f.querySelector('[data-material-hint]')?.remove();continue;
          }
          const oids=bytes.length<=1024*1024?collectAsn1Info(bytes).oids.map(x=>x.oid):[];
          const actual=oids.find(x=>['1.2.156.10197.6.1.4.4.2','1.2.156.10197.6.1.4.4.3','1.2.156.10197.6.1.4.4.8'].includes(x));
          const expected=fieldId==='signature'?(selected==='裸签名'?null:'1.2.156.10197.6.1.4.4.2'):selected==='原始密文'?null:selected==='CBC信封'?'1.2.156.10197.6.1.4.4.3':'1.2.156.10197.6.1.4.4.8';
          hint(f,`${selected&&actual!==expected&&actual?`观察到的容器 OID 与所选“${selected}”不一致，请核对格式。 `:''}${container(bytes)}`);
        }catch(e){hint(f,`材料编码错误：${e.message}`);}
      }return;
    }
    if(id==='pqc-container'){for(const fieldId of ['certificate','issuerPublicKey']){const f=fieldById(fieldId);if(!f)continue;if(!fieldValue(fieldId)){f.querySelector('[data-material-hint]')?.remove();continue;}try{hint(f,container(getBytes(fieldId))+' ML-KEM-512 仅识别；ML-KEM 不用于签名。具体参数、长度及数学验签以原检查结果为准。');}catch(e){hint(f,`材料编码错误：${e.message}`);}}return;}
    for(const fieldId of ['seed','publicKey','ciphertext','sharedSecret']){const f=fieldById(fieldId);if(!f)continue;try{hint(f,fieldValue(fieldId)?material(activeOption('parameterSet'),fieldId,getBytes(fieldId).length):fieldId==='seed'?'空白时原按钮将生成随机新种子；独立向量比对需要明确种子。':'尚未提供材料。');}catch(e){hint(f,`材料编码错误：${e.message}`);}}
    let panel=p.querySelector('[data-material-vector]');const m=model(id);
    if(!panel){panel=document.createElement('details');panel.dataset.materialVector='';panel.className='crypto-material-vector';panel.innerHTML='<summary>独立向量导入与比对</summary><p>导入后使用本页原有“生成 / 恢复密钥”或“解封装”按钮运行。不会自动计算，也不会把当前输出当作预期值。向量可含私钥种子，请仅使用公开测试材料。</p><label for="materialVectorText">向量 JSON（完整原文）</label><textarea id="materialVectorText" data-material-vector-text rows="5" spellcheck="false"></textarea><p data-material-vector-notice data-op-message data-status-tone="idle" role="status"></p><div class="crypto-material-actions"><button class="command-action is-secondary" type="button" data-material-action="known768">NIST 768 向量</button><button class="command-action is-secondary" type="button" data-material-action="known1024">NIST 1024 向量</button><button class="command-action is-secondary" type="button" data-material-action="import">导入 JSON</button><button class="command-action is-secondary" type="button" data-material-action="apply">带入本页</button><button class="command-action is-secondary" type="button" data-material-action="export">导出向量与比对记录</button></div><pre data-material-vector-result></pre>';p.querySelector('.operation-controls')?.after(panel);panel.querySelector('textarea').value=m.text||'';panel.open=Boolean(m.open);panel.addEventListener('toggle',()=>{if(!scope.WorkspaceSessionRegistry?.restoring&&panel.isConnected)model('mlkem').open=panel.open;});}
    const notice=panel.querySelector('[data-material-vector-notice]'),noticeText=m.notice||'尚未导入或运行独立向量。';if(notice.textContent!==noticeText)notice.textContent=noticeText;
    let reportText='';if(m.report){const current=m.report.binding===safeSnapshot()&&m.report.vectorText===m.text;reportText=`${current?'本次向量比对':'历史比对（当前材料已变化）'}：${m.report.passed?'与预期一致':'与预期不一致'}\n引擎命令：${m.report.command}\n参数集：${m.report.parameterSet}\n比较项：${m.report.compared}\n实际值：${m.report.actual}\n预期值：${m.report.expected}\n来源：${m.report.source}\n例号：${m.report.caseId}\n${m.report.scope}`;}
    const result=panel.querySelector('[data-material-vector-result]');if(result.textContent!==reportText)result.textContent=reportText;result.hidden=!reportText;notice.dataset.statusTone=m.tone==='error'?'error':m.report?(m.report.binding!==safeSnapshot()||m.report.vectorText!==m.text?'history':m.report.passed?'success':'error'):m.notice?'info':'idle';
  }
  function applyVector(text){const v=parse(text);const select=document.querySelector('[data-option-id="parameterSet"] select');select.value=v.parameterSet;select.dispatchEvent(new Event('change',{bubbles:true}));for(const [id,value]of [['seed',v.seedHex],['ciphertext',v.ciphertextHex||''],['publicKey',''],['sharedSecret','']]){setFieldValue(id,encodeBytes(hexToBytes(value),getActiveSegment(fieldById(id))));rememberFieldState(fieldById(id));}const m=model('mlkem');m.text=text;m.report=null;m.tone='info';m.notice=`已带入 ${v.parameterSet}，请点击原${v.operation==='generate-keypair'?'“生成 / 恢复密钥”':'“解封装”'}按钮。尚未计算。`;const control=page()?.querySelector('[data-material-vector-text]');if(control)control.value=text;enhance();}
  const previousClear=scope.ToolExtensions.clear;scope.ToolExtensions.clear=function(id){if(['sm9','mlkem'].includes(id)){delete formStateFor(id).cryptoMaterialDiagnostics;const input=page()?.querySelector('[data-material-vector-text]');if(input)input.value='';}return previousClear.apply(this,arguments);};
  const previousCompute=scope.ToolExtensions.compute;
  scope.ToolExtensions.compute=async function(id,action){if(id!=='mlkem')return previousCompute.apply(this,arguments);const m=model(id),text=m.text||'',p=page();let vector=null;
    if(action==='clear'){m.text='';m.report=null;m.notice='';const input=p?.querySelector('[data-material-vector-text]');if(input)input.value='';return previousCompute.apply(this,arguments);}
    if(text){try{vector=parse(text);}catch(e){m.notice=`向量未参与比对：${e.message}`;}}
    const before=safeSnapshot();m.report=null;m.tone='info';let output;
    try{output=await previousCompute.apply(this,arguments);}catch(e){m.tone='error';m.notice='本次引擎运行失败，未生成向量比对结论。';enhance();throw e;}
    if(vector&&vector.operation===action){const seed=JSON.parse(before||'null')?.seed,cipher=JSON.parse(before||'null')?.ciphertext,current=JSON.parse(safeSnapshot()||'null');
      if(state.activePage!==id||page()!==p||m.text!==text||activeOption('parameterSet')!==vector.parameterSet||seed!==vector.seedHex||current?.seed!==vector.seedHex||(action==='decapsulate'&&(cipher!==vector.ciphertextHex||current?.ciphertext!==vector.ciphertextHex))){m.notice='当前输入与向量不一致或执行期间已变化，未采用向量比对结论。';}
      else{const field=action==='generate-keypair'?'publicKey':'sharedSecret',value=output.fieldValues?.find(x=>x.fieldId===field)?.value;const result=await compare(vector,new Uint8Array(bytesFromValue(value,getActiveSegment(fieldById(field)))));if(page()===p&&state.activePage===id&&m.text===text&&safeSnapshot()===JSON.stringify(current)){m.report={...result,vectorText:text,binding:JSON.stringify({parameterSet:vector.parameterSet,seed:vector.seedHex,ciphertext:action==='generate-keypair'?'':vector.ciphertextHex})};m.notice=`${result.passed?'实际结果与预期一致':'实际结果与预期不一致'}；仅代表该向量的计算比对，详情见下方。`;}}
    }else if(vector)m.notice='已执行原操作；与载入向量的操作不同，本次未做向量比对。';
    schedule();return output;
  };
  const previousSM9=computeSm9Result;
  computeSm9Result=async function(action){const p=page(),identity=action==='generate-user-key'?toHex(new Uint8Array(sm9IdentityBytes())):null;const result=await previousSM9.apply(this,arguments);if(identity!==null&&page()===p&&state.activePage==='sm9'){const m=model('sm9');m.bindings||={};m.bindings[toHex(getBytes('userPrivate'))]={identityHex:identity,purpose:sm9PurposeFromUserKeyTypeReal()};}schedule();return result;};
  document.addEventListener('click',async event=>{if(event.target.closest('[data-run="clear"]')&&state.activePage==='mlkem'&&!activeOperation){const m=model('mlkem');m.text='';m.report=null;m.notice='';const t=page()?.querySelector('[data-material-vector-text]');if(t)t.value='';}const button=event.target.closest('[data-material-action]');if(!button||state.activePage!=='mlkem'||activeOperation)return;const p=page(),m=model('mlkem'),initial=m.text;try{const action=button.dataset.materialAction;
    if(action.startsWith('known'))applyVector(JSON.stringify(known[action==='known768'?0:1],null,2));
    else if(action==='apply')applyVector(p.querySelector('[data-material-vector-text]').value);
    else if(action==='import'){const picked=await chooseLocalDataFile('.json,application/json',{deferRead:true});if(page()!==p||m.text!==initial||activeOperation)return;if(!picked){m.notice='未选择向量文件。';return;}if(picked.file.size>limit)fail('向量文件最多 64 KiB。');const text=await picked.file.text();if(page()!==p||m.text!==initial||activeOperation)return;applyVector(text);m.filename=picked.file.name;}
    else if(action==='export'){const text=p.querySelector('[data-material-vector-text]').value;parse(text);const original=JSON.parse(text);const exported={...original,comparisonRecord:m.report?{...m.report,current:m.report.binding===safeSnapshot()&&m.report.vectorText===text}:null};await saveBytesToFile(new TextEncoder().encode(JSON.stringify(exported,null,2)),'ML-KEM-test-vector.json','application/json',['.json'],'测试向量 JSON');}
  }catch(e){if(page()===p){m.tone='error';m.notice=e.message||String(e);}}finally{if(page()===p)enhance();}});
  document.addEventListener('input',event=>{if(event.target.matches('[data-material-vector-text]')&&state.activePage==='mlkem'){model('mlkem').tone='info';model('mlkem').text=event.target.value;model('mlkem').notice='向量原文已修改；请点击“带入本页”核对，尚未运行。';}schedule();});
  let queued=false;function schedule(){if(!queued){queued=true;queueMicrotask(()=>{queued=false;enhance();});}}
  for(const event of ['change','click'])document.addEventListener(event,schedule);const root=document.getElementById('content');if(root)new MutationObserver(schedule).observe(root,{subtree:true,childList:true});enhance();
})(globalThis);
