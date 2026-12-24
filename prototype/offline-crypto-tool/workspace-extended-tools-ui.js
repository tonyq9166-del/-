/* Shared analysis layout for bounded, local competition helpers. */
(() => {
  "use strict";
  const titles = { "recipe-lab": "本地解题操作链", "pqc-container": "后量子证书与签名", "sm2-collaborative":"SM2协同签名" };
  const has = id => Object.hasOwn(titles, id), reports = new Map();
  const revisions=new Map(), jobs=new Map();
  const pqcSets = ['ML-DSA-44','ML-DSA-65','ML-DSA-87',...['SHA2','SHAKE'].flatMap(hash=>['128s','128f','192s','192f','256s','256f'].map(size=>`SLH-DSA-${hash}-${size}`))];
  const pqcMessageMode = () => activeOption('pqcMode') === '独立签名';
  let steps = [{ op: "from-base64", arg: "" }], undo = [], importGeneration = 0, requestedRecipeEnd = null;
  const text = (id, label, help, options = {}) => specField(id, label, `请输入${label}`, help, { segments: ["字符串"], active: "字符串", required: false, wide: true, ...options });
  const scalar = (id, label, help = "十六进制整数，可带 0x 前缀；不按文本字节解释。") => text(id, label, help, { simple: true, control: "input", wide: false });
  const output = () => outputField("完整分析报告", "完整显示分析结果、输入关联及适用条件。", { segments: ["字符串"], hideSegments: true, wide: true });
  function configFor(id, base) {
    if (!has(id)) return null;
    const common = { ...base, options: [], actions: [["generate", "载入演示"], ["analyze", "开始分析"], ["export", "导出报告"], ["clear", "清空"]], help: ["仅处理本地授权样本，不访问远程靶机，不自动保存输入。", "修改输入或参数后，旧报告标为历史结果，必须重新运行才能导出。"] };
    if(id==='sm2-collaborative')return {...common,actions:[["generate","载入示例"],["analyze","开始计算"],["export","导出结果"],["clear","清空"]],options:[selectOptionGroup('coProfile','协议依据',['SM2协同签名','移动端与云服务协同签名'],'SM2协同签名'),selectOptionGroup('coMode','签名模式',['一般签名','消息确认','盲签名'],'一般签名'),selectOptionGroup('coConfirm','协作方消息确认',['未确认','同意签名'],'未确认')],fields:[text('message','待签名消息','先载入示例，再开始计算；消息将参与实际SM2签名。',{segments:['字符串','十六进制','Base64']}),text('identity','用户标识 ID','示例为1234567812345678；修改会改变ZA和签名核验。'),text('coShare1','发起方分量 d1','32字节Hex；留空由引擎随机生成。仅用于本地教学。',{segments:['十六进制'],active:'十六进制'}),text('coShare2','协作方分量 d2','32字节Hex；留空由引擎随机生成。不发送给另一角色。',{segments:['十六进制'],active:'十六进制'}),output()],help:['双方分别生成私钥分量，通过交互得到普通SM2验证器可验证的签名，不重建完整私钥。','本地双角色教学演示；不是生产手机/云端部署。每次独立生成随机数，签名不同是正常现象。','SM2协同签名支持一般签名和消息确认；移动端配置另有盲签名。盲签名中协作方不接收消息或摘要。']};
    if (id === "recipe-lab") return { ...common, fields: [
      text("input", "输入材料", "解码后最多 1 MiB；格式描述输入本身，步骤按顺序执行。", { segments: ["字符串", "十六进制", "Base64"], extraActions: [["upload-file", "上传文件"]] }), output()],
      help: [...common.help, "最多 32 步；每步结果最多 1 MiB，中间结果累计最多 8 MiB。达到限制会明确失败，不静默截断。", "导出配方保留全部步骤和参数；导出报告保留输入、全部中间结果和最终结果。"] };
    return { ...common, options: [selectOptionGroup('pqcMode','操作内容',['证书检查','独立签名'],'证书检查'),selectOptionGroup('pqcParameterSet','参数集',pqcSets,'ML-DSA-44')],
      actions: [["analyze", "检查并验签"],["generate-keypair","生成密钥对"],["sign","签名"],["verify","验签"], ["export", "导出报告"], ["clear", "清空"]], fields: [
      text("certificate", "X.509 证书", "PEM、Base64 或 DER Hex；只检查输入声明，不能由此认定算法实现符合标准。", { segments: ["PEM", "Base64", "十六进制"], active: "PEM", extraActions: [["upload-file", "上传文件"]] }),
      text("issuerPublicKey", "签发者公钥（可选）", "PUBLIC KEY 格式的 SPKI：PEM、Base64 或 DER Hex。提供后由本地引擎验证证书签名值，不建立信任链。", { segments: ["PEM", "Base64", "十六进制"], active: "PEM", extraActions: [["upload-file", "上传文件"]] }),
      text('input','待签名原文','完整原字节，最多 8 MiB；允许空原文。上传文件后使用文件本身，不签名文件名或预览。',{segments:['字符串','十六进制','Base64'],extraActions:[['upload-file','上传文件']]}),
      text('context','签名上下文（可选）','最多 255 字节；签名和验签必须完全相同。留空为标准的空上下文。',{segments:['字符串','十六进制','Base64']}),
      text('privateKey','私钥（PKCS#8）','未加密的标准 PKCS#8 私钥；请保密保存。',{segments:['PEM','Base64','十六进制'],active:'PEM',extraActions:[['upload-file','上传文件']]}),
      text('publicKey','公钥（SPKI）','标准 PUBLIC KEY 容器；参数集必须与所选配置相同。',{segments:['PEM','Base64','十六进制'],active:'PEM',extraActions:[['upload-file','上传文件']]}),
      text('signature','签名值','本页采用纯消息签名；不把摘要或 CMS 容器当作裸签名。',{segments:['Base64','十六进制'],active:'Base64',extraActions:[['upload-file','上传文件']]}),output()],
      help: [...common.help, "ML-DSA、SLH-DSA 是签名算法；ML-KEM 仅为密钥封装，不能用于签名。", "数学验签、证书路径、用途、吊销与信任分别判断；本页不会把验签成功称为受信任证书。", "真实验签需要随桌面发布或本机开发服务启动的密码引擎；缺失时明确失败，不使用替代算法。"] };
  }
  const e = value => escapeHtml(String(value));
  function recipeRows() {
    return steps.map((step, index) => `<div class="wp-recipe-row" data-recipe-row="${index}"><span class="wp-recipe-index">${index + 1}</span><label><span class="visually-hidden">第 ${index + 1} 步操作</span><select data-recipe-op>${Object.entries(window.WorkspaceRecipeCore.operations).map(([key, label]) => `<option value="${key}"${key === step.op ? " selected" : ""}>${e(label)}</option>`).join("")}</select></label><label><span class="visually-hidden">第 ${index + 1} 步参数</span>${step.op === "digest" ? `<select data-recipe-arg>${["SM3", "SHA-256", "SHA-384", "SHA-512", "SHA-1", "MD5"].map(item => `<option${item === step.arg ? " selected" : ""}>${item}</option>`).join("")}</select>` : `<input data-recipe-arg value="${e(step.arg)}" maxlength="8192" aria-label="第 ${index + 1} 步参数" placeholder="${step.op === "slice" ? "起点:终点，例如 0:16" : step.op === "xor" ? "Hex 密钥，例如 01ff" : "本步骤无参数"}"${!["slice", "xor"].includes(step.op) ? " disabled" : ""}>`}</label><div class="wp-recipe-order"><button type="button" class="small-button" data-recipe-run="${index + 1}" aria-label="从第一步运行到第 ${index + 1} 步">运行到此步</button><button type="button" class="small-button" data-recipe-move="-1" aria-label="上移第 ${index + 1} 步"${index === 0 ? " disabled" : ""}>↑</button><button type="button" class="small-button" data-recipe-move="1" aria-label="下移第 ${index + 1} 步"${index === steps.length - 1 ? " disabled" : ""}>↓</button><button type="button" class="small-button" data-recipe-remove aria-label="删除第 ${index + 1} 步"${steps.length === 1 ? " disabled" : ""}>删除</button></div></div>`).join("");
  }
  function inputsFor(id) {
    if(id==='sm2-collaborative')return '<details class="analysis-result-details"><summary>学习指引：双方如何共同签名？</summary><p>先载入公开示例，再选择协议与模式，点击开始计算。下方结果之后可逐步展开本次双方发送的数据及公式。</p><p>发起方持有d1，协作方持有d2；双方只交换公钥点及部分签名，不交换私钥分量。合成后的签名可用普通SM2验签算法验证。</p><p>一般签名由协作方处理摘要；消息确认要求明确同意消息；移动端盲签名通过盲化值隐藏消息。这里由本地引擎模拟两个角色，不连接手机或云服务。</p><p>示例为公开测试消息；每次使用新随机数，因此签名值会变化。</p></details>';
    if (id !== "recipe-lab") return "";
    return `<section class="wp-recipe-editor" aria-label="顺序操作配方"><h3>操作步骤</h3><div data-recipe-rows>${recipeRows()}</div><div class="wp-recipe-tools"><button type="button" class="small-button" data-recipe-add>添加步骤</button><button type="button" class="small-button" data-recipe-undo${!undo.length ? " disabled" : ""}>撤销步骤修改</button><button type="button" class="small-button" data-recipe-export>导出配方</button><label class="small-button wp-recipe-import">导入配方<input type="file" accept=".json,application/json" data-recipe-import></label></div><p class="wp-recipe-export-note">配方保留全部参数；报告保留输入、全部中间结果与最终结果。</p></section>`;
  }
  function snapshot(id) {
    const config = configFor(id, {});
    return JSON.stringify({ fields: config.fields.filter(f => !f.output).map(f => [f.id, fieldValue(f.id), getActiveSegment(fieldById(f.id))]), options: config.options.map(o => [o.id, activeOption(o.id)]), ...(id === "recipe-lab" ? {steps} : {}) });
  }
  function sync(id) {
    if (state.activePage !== id) return;
    if (id === 'pqc-container') {
      const message = pqcMessageMode();
      for (const name of ['certificate','issuerPublicKey']) { const field=fieldById(name); if(field) field.hidden=message; }
      for (const name of ['input','context','privateKey','publicKey','signature']) { const field=fieldById(name); if(field) field.hidden=!message; }
      const parameter=document.querySelector('[data-option-id="pqcParameterSet"]'); if(parameter) parameter.hidden=!message;
      for(const button of document.querySelectorAll('.tool-page[data-tool-id="pqc-container"] [data-run]')) {
        const action=button.dataset.run;
        if(['generate-keypair','sign','verify','analyze'].includes(action)) button.hidden=action==='analyze'?message:!message;
      }
    }
    if(id==='sm2-collaborative'){
      const share1=fieldById('coShare1'),share2=fieldById('coShare2');
      if(share1&&share2&&!share1.closest('[data-co-advanced]')){
        const advanced=document.createElement('details');advanced.className='analysis-result-details field-wide';advanced.dataset.coAdvanced='';
        advanced.innerHTML='<summary>双方私钥分量（可选）</summary><p>留空使用随机分量；载入示例使用公开测试值 d1=2、d2=3，不能用于实际密钥。签名随机数每次重新生成。修改分量会改变合成公钥。</p>';
        share1.before(advanced);advanced.append(share1,share2);
      }
      const modeControl=document.querySelector('[data-option-id="coMode"] select');
      if(modeControl&&activeOption('coProfile')!=='移动端与云服务协同签名'&&modeControl.value==='盲签名'){modeControl.value='一般签名';rememberToolOptionState(modeControl.closest('.tool-option'));}
      if(modeControl)for(const option of modeControl.options||[])option.disabled=option.value==='盲签名'&&activeOption('coProfile')!=='移动端与云服务协同签名';
      const confirmation=document.querySelector('[data-option-id="coConfirm"]');if(confirmation)confirmation.hidden=activeOption('coMode')!=='消息确认';
    }
    if (id === "recipe-lab") {
      const host = document.querySelector("[data-recipe-rows]"), rows = [...(host?.querySelectorAll("[data-recipe-row]") || [])];
      const unchanged = rows.length === steps.length && rows.every((row, index) => {
        const step = steps[index], arg = row.querySelector("[data-recipe-arg]"), placeholder = step.op === "slice" ? "起点:终点，例如 0:16" : step.op === "xor" ? "Hex 密钥，例如 01ff" : "本步骤无参数";
        return row.querySelector("[data-recipe-op]")?.value === step.op && arg?.value === step.arg && arg.tagName === (step.op === "digest" ? "SELECT" : "INPUT") && (step.op === "digest" || arg.placeholder === placeholder);
      });
      if (host && !unchanged) host.innerHTML = recipeRows();
      const button = document.querySelector("[data-recipe-undo]"); if (button) button.disabled = !undo.length;
    }
  }
  function changed(id) { const page = document.querySelector(`.tool-page[data-tool-id="${id}"]`); if (page) window.WorkspaceProductivity?.recordInputChanged?.(page); }
  function recipeChanged(render = true) { importGeneration++; revisions.set("recipe-lab",(revisions.get("recipe-lab")||0)+1); changed("recipe-lab"); if (render) sync("recipe-lab"); }
  function remember() { undo.push(structuredClone(steps)); if (undo.length > 32) undo.shift(); }
  let coConfirmationSource = '';
  function fieldChanged(id, fieldId) {
    if (!has(id) || fieldId === "result") return;
    revisions.set(id,(revisions.get(id)||0)+1);
    if(id==='sm2-collaborative'){
      const source=JSON.stringify([fieldValue('message'),getActiveSegment(fieldById('message')),fieldValue('identity'),fieldValue('coShare1'),fieldValue('coShare2'),activeOption('coProfile'),activeOption('coMode')]);
      if(source!==coConfirmationSource){
        const confirm=document.querySelector('[data-option-id="coConfirm"] select');
        if(confirm){confirm.value='未确认';rememberToolOptionState(confirm.closest('.tool-option'));}
        coConfirmationSource=source;
      }
      const previous=document.querySelector('.wp-co-steps');
      if(previous&&reports.get(id)?.source!==snapshot(id))previous.innerHTML='<p>输入已更改；重新计算后显示对应的交互步骤。</p>';
    }
    sync(id);
  }
  function resultsFor(id) { queueMicrotask(() => sync(id)); return ""; }
  function coStepFields(step,report){
    const meanings={P1:'发起方公钥分量，P1=[d1]G。仅公开椭圆曲线点，不包含d1。',P2:'协作方公钥分量，P2=[d2]G。发起方用PA=[d1]P2−G生成合成公钥。',Q1:'发起方临时点，Q1=[k1]P2。k1是本次专用随机数，不随请求发送。',Q2:'协作方临时点，Q2=[k2]G。发起方用它构造盲化请求。',e:'消息摘要，e=SM3(ZA∥M)，绑定用户标识、公钥及消息。',M:'待签名消息的原始字节。消息确认模式中，协作方明确同意后才参与签名。',ZA:'用户标识及曲线、公钥参数的绑定摘要。协作方按e=SM3(ZA∥M)计算消息摘要。',r:'签名第一分量，r=(e+x) mod n；x来自双方临时点组合。',s2:report.mode==='blind'?'协作方的部分签名，s2=d2⁻¹(k2+r1) mod n；它还不是最终签名。':'协作方的部分签名，s2=d2⁻¹(r+k2) mod n；发起方仍须合成s并验签。',r1:'盲化值，r1=(r+k3) mod n。协作方只获得r1，不获得消息、摘要或k3。'};
    const entries=Object.entries(step.fields);
    if(!entries.length)return '<p>本步仅发起请求，没有附带计算字段。</p>';
    return `<dl class="wp-co-values">${entries.map(([key,value])=>`<dt>${e(key)}</dt><dd><p>${e(meanings[key]||'本步交互字段。')}</p><pre aria-label="${e(key)} Base64完整值">${e(value)}</pre></dd>`).join('')}</dl>`;
  }
  function auxiliaryFor(id) {
    if(id==='sm2-collaborative'){
      const report=reports.get(id)?.report;if(!report)return '<div class="wp-co-steps"></div>';
      const names={setup:'协同生成密钥', 'setup-response':'返回协作方公钥',sign:'发送签名请求','sign-response':'返回部分签名','blind-start':'发起盲签名','blind-start-response':'返回随机点Q2','blind-request':'发送盲化值r1','blind-response':'返回部分签名s2'},roles={initiator:'发起方',cooperator:'协作方'};
      return `<section class="wp-co-steps"><h3>本次计算步骤</h3><p>公共参数：SM2曲线；PA是合成公钥，e是SM3(ZA∥M)。以下数值来自本次计算，字段采用Base64。</p><details><summary>先看懂公式与变量</summary><p>生成公钥：P1=[d1]G，P2=[d2]G，PA=[d1]P2−G。d1、d2是双方各自持有的分量。</p><p>${report.mode==='blind'?'盲签名：Q2=[k2]G；(x,y)=[k1]P2+Q2+[k3]G；r=(e+x) mod n；r1=(r+k3) mod n；s2=d2⁻¹(k2+r1) mod n。协作方只接收r1，不接收消息/摘要。':'一般签名：Q1=[k1]P2；(x,y)=[k2]G+Q1；r=(e+x) mod n；s2=d2⁻¹(r+k2) mod n。消息确认模式需协作方明确接受消息。'}</p><p>最终合成：s=(d1⁻¹(k1+s2)−r) mod n，使用PA和用户标识验证(r,s)。k1/k2/k3为独立一次性随机数，n为曲线阶。</p></details>${report.trace.map((step,i)=>`<details><summary>${i+1}. ${e(roles[step.from])} → ${e(roles[step.to])} · ${e(names[step.step]||step.step)}</summary>${coStepFields(step,report)}</details>`).join('')}<p>最终步骤：${report.verified?'本次SM2签名值验证通过':'本次未通过'}；完整公钥和签名见结果文本区。</p></section>`;
    }
    if (id !== "recipe-lab") return "";
    const report = reports.get(id)?.report;
    if (!report) return '<div class="wp-recipe-reuse"></div>';
    return `<div class="wp-recipe-reuse"><details class="analysis-result-details"><summary>复用中间结果（${report.steps.length} 步）</summary>${report.steps.map((step, i) => `<button type="button" class="small-button" data-recipe-reuse="${i}">第 ${i + 1} 步 · ${e(step.operation)} · ${step.outputBytes} 字节</button>`).join("")}</details></div>`;
  }
  function afterResult(id) { if (!has(id)) return; sync(id); const old = document.querySelector(id==='sm2-collaborative'?'.wp-co-steps':".wp-recipe-reuse"); if (old) old.outerHTML = auxiliaryFor(id); }
  function clear(id) { if (id === "recipe-lab") importGeneration++; revisions.set(id,(revisions.get(id)||0)+1); jobs.set(id,(jobs.get(id)||0)+1); reports.delete(id); window.ToolExtensions?.clearReportPresentation(id); if(id==='sm2-collaborative')afterResult(id); }
  function readable(report) {
    if (report.steps) return `${report.summary}\n\n${report.steps.map(step => `第 ${step.index} 步 · ${step.operation}\n${step.inputBytes} → ${step.outputBytes} 字节\nHex：${step.hex}\nBase64：${step.base64}`).join("\n\n")}\n\n${report.limitations.join("\n")}`;
    const labels = {predictionCount:"后续预测数量",predictionStartsAfter:"预测起点（恢复及预留样本之后）",summary:"结论", verified:"已通过独立核验", candidates:"候选结果", privateKey:"私钥 d（Hex）", nonce:"随机数 k（Hex）", publicKey:"公钥", checks:"回验项目", notes:"说明与限制", predictions:"后续预测", holdout:"保留样本", matched:"是否一致", mode:"模式", curve:"曲线"};
    Object.assign(labels,{executedSteps:"已执行步数",totalSteps:"配方总步数",signatureRHex:'签名分量 r（Hex）',signatureSHex:'签名分量 s（Hex）'});
    if(report.tool===titles['sm2-collaborative'])Object.assign(labels,{verified:'SM2签名值验证通过',profile:'协同签名配置',signature:'签名（DER/Base64）',publicKey:'合成公钥（SEC1/Base64）',trace:'实际交互记录',encoding:'记录编码说明',execution:'运行方式',from:'发送方',to:'接收方',step:'步骤',fields:'交互字段'});
    Object.assign(labels, {schemaVersion:"记录格式",tool:"工具",generatedAt:"生成时间",status:"结果类别",findings:"发现",nonceAlternatives:"等价随机数候选",normalizedS:"签名归一化分支",noncePoint:"随机点回算一致",signatures:"各签名回算一致",publicKeyMatched:"目标公钥匹配",kind:"生成器模型",modulus:"模数 m",modulusInferred:"模数为推定候选",recoveryCount:"参与恢复的样本数",holdoutCount:"独立保留样本数",multiplier:"乘数 a",increment:"增量 c",predictedHoldout:"对保留样本的预测",holdoutMatched:"保留样本全部匹配",mismatchPositions:"不匹配位置（从 1 起）",recovery:"恢复样本拟合",parameterFamily:"参数候选族",multiplierResidue:"乘数余数",multiplierModulus:"乘数同余模数",candidateCount:"候选数量",profileValid:"容器声明与约束检查通过",verificationAttempted:"已实际执行签名验证",signatureStatus:"签名核验状态",subjectAlgorithm:"主体公钥算法",signatureAlgorithm:"证书签名算法",issuerAlgorithm:"签发者算法"});
    if(report.tool===titles["pqc-container"]) Object.assign(labels,{verified:"签名值数学核验通过（非信任结论）",trusted:"已建立证书信任",subject:"证书主体",issuer:"签发者",serialNumber:"序列号",name:"名称",oid:"OID",family:"算法类别",expectedPublicKeyBytes:"该配置公钥长度（字节）",expectedSignatureBytes:"该配置签名长度（字节）",pqcSignatureSupported:"支持该后量子配置的数学验签",forbiddenInX509:"该配置不允许用于 X.509",publicKeyBytes:"实际公钥长度（字节）",signatureBytes:"实际签名长度（字节）",keyUsagePresent:"包含 keyUsage 扩展",keyUsage:"keyUsage 位掩码",detail:"说明",passed:"检查通过",parameterSet:'参数集',messageBytes:'完整原文字节数',context:'上下文（Base64）',prehashed:'使用预摘要',trust:'信任结论',mode:'消息模式',operation:'本次操作'});
    const walk = (value, depth=0) => value && typeof value === "object" ? Object.entries(value).map(([key,item]) => `${"  ".repeat(depth)}${labels[key] || key}：${item && typeof item === "object" ? "\n"+walk(item,depth+1) : item === true ? "是" : item === false ? "否" : item ?? "—"}`).join("\n") : String(value);
    return walk(report);
  }
  async function save(value, name) { await saveBytesToFile(new TextEncoder().encode(JSON.stringify(value, null, 2)), name, "application/json", [".json"], "本地分析记录"); }
  function publicRecipe() { return steps.map(step => ({ ...step })); }
  function setHex(id) { const field = fieldById(id); const nodes = [...(field?.querySelectorAll(".segment") || [])]; const target = nodes.find(node => node.textContent.trim() === "十六进制"); if (target) { nodes.forEach(node => node.classList.toggle("active", node === target)); rememberFieldState(field); } }
  async function computePqcMessage(action, trace) {
    const id='pqc-container',commands={'generate-keypair':'pqcGenerate',sign:'pqcSign',verify:'pqcVerify'};
    if(!commands[action])throw Error('请选择生成密钥对、签名或验签。');
    const source=snapshot(id),revision=revisions.get(id)||0,job=(jobs.get(id)||0)+1,page=document.querySelector('.tool-page[data-tool-id="pqc-container"]'),task=typeof activeOperation==='undefined'?null:activeOperation;
    const file=window.WorkspaceProductivity?.getInputFile?.(id,'input')?.file;
    jobs.set(id,job);reports.delete(id);window.ToolExtensions?.clearReportPresentation(id);
    const current=()=>{checkOperationCancellation();if(task?.cancelled||task!==(typeof activeOperation==='undefined'?null:activeOperation)||jobs.get(id)!==job||(revisions.get(id)||0)!==revision||state.activePage!==id||!page?.isConnected||source!==snapshot(id)||window.WorkspaceProductivity?.getInputFile?.(id,'input')?.file!==file)throw Object.assign(Error('操作期间输入或页面已变化，未应用旧结果。'),{name:'AbortError'});};
    const payload={command:commands[action],parameterSet:activeOption('pqcParameterSet')};
    if(action!=='generate-keypair') {
      if(file&&file.size>8*1024*1024)throw Error('独立后量子签名原文最多 8 MiB。');
      const message=file?new Uint8Array(await file.arrayBuffer()):bytesFromField('input'); current();
      if(message.length>8*1024*1024)throw Error('独立后量子签名原文最多 8 MiB，未截断。');
      payload.input=cryptoEngineBase64(message);payload.context=cryptoEngineBase64(bytesFromField('context'));
      if(action==='sign')payload.privateKey=cryptoEngineBase64(bytesFromField('privateKey'));
      else {payload.publicKey=cryptoEngineBase64(bytesFromField('publicKey'));payload.signature=cryptoEngineBase64(bytesFromField('signature'));}
    }
    current();const result=await nativeCryptoEngineRequest(payload,60000,trace);current();
    const put=(fieldId,value,format)=>{const field=fieldById(fieldId);setFieldSegmentActive(field,format);setFieldValue(fieldId,value);};
    const pem=(label,value)=>`-----BEGIN ${label}-----\n${value.match(/.{1,64}/g).join('\n')}\n-----END ${label}-----`;
    if(result.privateKey)put('privateKey',pem('PRIVATE KEY',result.privateKey),'PEM');
    if(result.publicKey)put('publicKey',pem('PUBLIC KEY',result.publicKey),'PEM');
    if(result.signature)put('signature',result.signature,'Base64');
    const report={schemaVersion:1,tool:titles[id],generatedAt:new Date().toISOString(),operation:action,parameterSet:result.parameterSet,oid:result.oid,messageBytes:result.messageBytes,...(result.signatureBytes===undefined?{}:{signatureBytes:result.signatureBytes}),...(result.expectedSignatureBytes===undefined?{}:{expectedSignatureBytes:result.expectedSignatureBytes}),context:result.context,mode:result.mode||'pure',prehashed:false,verified:action==='sign'?true:result.verified,trust:'未评估；数学签名验证不建立证书信任',summary:action==='generate-keypair'?'已生成标准 PKCS#8 私钥和 SPKI 公钥。':action==='sign'?'已完成完整原文签名，并通过对应公钥的数学复核。':result.verified?'签名值数学验证通过。':'签名值数学验证未通过。'};
    const value=window.ToolExtensions.presentReport(id,report,readable(report),true);
    reports.set(id,{source:snapshot(id),revision:revisions.get(id)||0,report});if(task)task.resultCompleted=true;
    return {fieldId:'result',value,statusType:action==='verify'&&!result.verified?'error':'success',statusMessage:report.summary};
  }
  async function compute(id, action) {
    const trace = typeof cryptoLearningContext === 'function' ? cryptoLearningContext([id]) : null;
    if (action === "generate") {
      let example;
      if (id === "recipe-lab") { remember(); steps = [{op:"from-base64",arg:""},{op:"reverse",arg:""}]; example = {input:"Q0JB"}; }
      if(id==='sm2-collaborative'){example={message:'协同签名学习示例：确认这是一条公开测试消息。',identity:'1234567812345678',coShare1:'0'.repeat(63)+'2',coShare2:'0'.repeat(63)+'3'};const field=fieldById('message');field?.querySelectorAll('.segment').forEach(node=>node.classList.toggle('active',node.textContent.trim()==='字符串'));rememberFieldState(field);const confirm=document.querySelector('[data-option-id="coConfirm"] select');if(confirm){confirm.value='未确认';rememberToolOptionState(confirm.closest('.tool-option'));}}
      // The dispatcher publishes returned examples before afterResult refreshes
      // the editor. Replacing recipe controls here invalidates its live owner.
      clear(id); if (id !== "recipe-lab") sync(id);
      const fields = configFor(id, {}).fields.filter(field=>!field.output);
      return { fieldValues: fields.map(field => ({fieldId:field.id,value:Array.isArray(example[field.id]) ? example[field.id].join("\n") : String(example[field.id] ?? ""), ...(id === "recipe-lab" && field.id === "input" ? {format:"字符串"} : {})})), statusType:"warn", statusMessage:"已载入 TEST ONLY 演示，尚未运行。" };
    }
    if (action === "export") {
      const saved = reports.get(id);
      if (!saved || saved.source !== snapshot(id) || saved.revision !== (revisions.get(id)||0)) throw Error("当前输入尚无有效报告，请重新分析。");
      const page = document.querySelector(`.tool-page[data-tool-id="${id}"]`), task = typeof activeOperation === "undefined" ? null : activeOperation;
      let report = saved.report;
      if (id === "recipe-lab") report = {...report,input:JSON.parse(saved.source).fields};
      await save(report, `${id}_TEST_ONLY_report.json`);
      checkOperationCancellation();
      if (state.activePage !== id || !page?.isConnected || document.querySelector(`.tool-page[data-tool-id="${id}"]`) !== page || reports.get(id) !== saved || saved.revision !== (revisions.get(id)||0) || saved.source !== snapshot(id) || task !== (typeof activeOperation === "undefined" ? null : activeOperation)) throw Object.assign(Error("保存期间输入、页面或任务已变化，未回写旧任务状态。"), {name:"AbortError"});
      return {statusType:"success",statusMessage:"报告已导出，请妥善保管。"};
    }
    if(id==='pqc-container'&&pqcMessageMode())return computePqcMessage(action,trace);
    if (action !== "analyze") throw Error("不支持的操作。");
    const source = snapshot(id), revision=revisions.get(id)||0, job=(jobs.get(id)||0)+1, page=document.querySelector(`.tool-page[data-tool-id="${id}"]`), task=typeof activeOperation==='undefined'?null:activeOperation;
    jobs.set(id,job);
    // A retry is a new attempt. Its failure/cancellation cannot make an older
    // same-input report exportable as the result of this attempt.
    reports.delete(id); window.ToolExtensions?.clearReportPresentation(id);
    const current=()=>{
      checkOperationCancellation();
      if(task?.cancelled || task!==(typeof activeOperation==='undefined'?null:activeOperation) || jobs.get(id)!==job || (revisions.get(id)||0)!==revision || state.activePage!==id || !page?.isConnected || document.querySelector(`.tool-page[data-tool-id="${id}"]`)!==page || source!==snapshot(id)) throw Object.assign(Error("分析期间输入、页面或任务已改变，请重新运行。"),{name:'AbortError'});
    };
    current(); let result;
    if (id === "recipe-lab") result = await window.WorkspaceRecipeCore.run(window.WorkspaceRecipeCore.input(fieldValue("input"),getActiveSegment(fieldById("input"))), steps, {stopAfter:requestedRecipeEnd ?? steps.length,digest:computeHashDigestBytes,yield:waitForUiPaint,cancelled:()=>{current();return false;}});
    if (id === "pqc-container") result = await nativeCryptoEngineRequest({command:"pqcInspect",certificate:cryptoEngineBase64(bytesFromField("certificate")),...(fieldValue("issuerPublicKey").trim() ? {publicKey:cryptoEngineBase64(bytesFromField("issuerPublicKey"))} : {})},60000,trace);
    if(id==='sm2-collaborative')result=await nativeCryptoEngineRequest({command:'sm2CollaborativeDemo',parameterSet:activeOption('coProfile')==='移动端与云服务协同签名'?'mobile-consultation':'sm2-consultation',purpose:({'一般签名':'general','消息确认':'confirmed','盲签名':'blind'})[activeOption('coMode')],userPrivate:cryptoEngineBase64(bytesFromField('coShare1')),peerUserPrivate:cryptoEngineBase64(bytesFromField('coShare2')),messageConfirmed:activeOption('coConfirm')==='同意签名',input:cryptoEngineBase64(bytesFromField('message')),identity:cryptoEngineBase64(new TextEncoder().encode(fieldValue('identity')))},60000,trace);
    current();
    const report = {schemaVersion:1,tool:titles[id],generatedAt:new Date().toISOString(),...result};
    try {
      if (id === 'sm2-collaborative') {
        const formulas={setup:'P1 = [d1]G','setup-response':'P2 = [d2]G；PA = [d1]P2 − G',sign:'Q1 = [k1]P2；e = SM3(ZA || M)','sign-response':'r = (e+x) mod n；s2 = d2⁻¹(r+k2) mod n','blind-start':'请求本次独立临时点','blind-start-response':'Q2 = [k2]G','blind-request':'(x,y)=[k1]P2+Q2+[k3]G；r1=(r+k3) mod n','blind-response':'s2=d2⁻¹(k2+r1) mod n'};
        for (const [i,step] of (report.trace || []).entries()) cryptoLearningStep(trace,`协同签名第 ${i+1} 步 · ${step.step}`,formulas[step.step]||'按所选协同签名协议交互','以下字段来自本次引擎实际交互，采用 Base64；未返回的私有随机数不作猜测。',Object.entries(step.fields || {}).map(([label,text])=>({label:`${label}（Base64）`,text:String(text)})));
        cryptoLearningStep(trace,'协同签名最终合成','s = (d1⁻¹(k1+s2) − r) mod n；用 PA 验证 (r,s)','最终签名值是否通过是数学验证结论，不代表证书信任。',[{label:'r（Hex）',text:String(report.signatureRHex||'引擎未返回')},{label:'s（Hex）',text:String(report.signatureSHex||'引擎未返回')},{label:'签名值验证',text:String(report.verified===true)}]);
      }
      if(id==='recipe-lab')for(const step of report.steps||[])cryptoLearningStep(trace,`操作链第 ${step.index} 步 · ${step.operation}`,'本步输出 = 当前操作(上一步输出)','以下为操作链本次实际输出；此结果继续作为下一步输入。',[{label:'输入字节数',text:String(step.inputBytes)},{label:'输出字节数',text:String(step.outputBytes)},{label:'输出 Hex',text:String(step.hex)}]);
    } catch { /* Learning is optional and cannot change the report. */ }
    const value=window.ToolExtensions.presentReport(id,report,readable(report),true); current();
    reports.set(id,{source,revision,report});
    if (task) task.resultCompleted = true;
    return {fieldId:"result",value,statusType:(report.verified === true && report.profileValid !== false) || report.status === "completed" ? "success" : "warn",statusMessage:id === "recipe-lab" ? report.summary : "分析完成，验证范围与结论见下方报告。"};
  }
  document.addEventListener("click", async event => {
    if (state.activePage !== "recipe-lab") return;
    const button = event.target.closest("button"), row = button?.closest("[data-recipe-row]"); if (!button) return;
    try {
      if (row && button.matches("[data-recipe-run]")) {
        if (typeof activeOperation !== "undefined" && activeOperation) return;
        requestedRecipeEnd = Number(button.dataset.recipeRun);
        try { await runGenericToolAction("recipe-lab", "analyze"); } finally { requestedRecipeEnd = null; }
        return;
      }
      if (button.matches("[data-recipe-add]")) { if (steps.length >= 32) throw Error("最多 32 步。"); remember(); steps.push({op:"reverse",arg:""}); recipeChanged(); }
      if (button.matches("[data-recipe-undo]") && undo.length) { steps = undo.pop(); recipeChanged(); }
      if (row && button.matches("[data-recipe-remove],[data-recipe-move]")) { const i=Number(row.dataset.recipeRow); remember(); if (button.hasAttribute("data-recipe-remove")) { if (steps.length>1) steps.splice(i,1); } else { const j=i+Number(button.dataset.recipeMove); if (j>=0&&j<steps.length) [steps[i],steps[j]]=[steps[j],steps[i]]; } recipeChanged(); }
      if (button.matches("[data-recipe-export]")) { const source=snapshot("recipe-lab"); await save(publicRecipe(),"local-recipe.json"); if(button.isConnected&&state.activePage==="recipe-lab"&&source===snapshot("recipe-lab"))setOperationStatus("success","配方已导出，全部步骤和参数完整保留。"); }
      if (button.matches("[data-recipe-reuse]")) { const saved=reports.get("recipe-lab"); if(!saved||saved.source!==snapshot("recipe-lab"))throw Error("这是历史结果，请先重新分析。"); const value=saved.report.steps[Number(button.dataset.recipeReuse)]?.hex; if(value===undefined)return; setHex("input"); setFieldValue("input",value); changed("recipe-lab"); setOperationStatus("idle","中间结果已载入输入，未自动执行步骤。"); }
    } catch(error) { if(button.isConnected&&state.activePage==="recipe-lab")setOperationStatus("error",error.message); }
  });
  document.addEventListener("change", async event => {
    if(state.activePage!=="recipe-lab")return;
    const row=event.target.closest("[data-recipe-row]");
    if(row&&event.target.matches("[data-recipe-op]")){remember();steps[Number(row.dataset.recipeRow)]={op:event.target.value,arg:event.target.value==="digest"?"SHA-256":""};recipeChanged();}
    if(event.target.matches("[data-recipe-import]")){
      const control=event.target,file=control.files?.[0];if(!file)return;
      const token=++importGeneration;
      const current=()=>token===importGeneration&&control.isConnected&&state.activePage==="recipe-lab";
      try{
        if(file.size>65536)throw Error("配方文件最多 64 KiB。");
        const content=await file.text();if(!current())return;
        const plan=window.WorkspaceRecipeCore.recipe(content);control.value="";
        remember();steps=plan;recipeChanged();setOperationStatus("idle","配方已导入，未运行。请检查步骤与参数。");
      }catch(error){if(current())setOperationStatus("error",error.message);}
      finally{if(current())control.value="";}
    }
    if(row&&event.target.matches("select[data-recipe-arg]")){remember();steps[Number(row.dataset.recipeRow)].arg=event.target.value;recipeChanged(false);}
  });
  document.addEventListener("input",event=>{const row=event.target.closest("[data-recipe-row]");if(state.activePage==="recipe-lab"&&row&&event.target.matches("input[data-recipe-arg]")){remember();steps[Number(row.dataset.recipeRow)].arg=event.target.value;recipeChanged(false);}});
  for(const eventName of ['input','change'])document.addEventListener(eventName,event=>{
    const page=event.target.closest?.('.tool-page');const id=page?.dataset.toolId;
    if(!has(id)||event.target.closest('[data-field-id="result"],.wp-compare-panel'))return;
    revisions.set(id,(revisions.get(id)||0)+1);
    const status=page.querySelector('[data-lab-material-status]');if(status){status.dataset.state='idle';status.textContent='取材参数已变化；点击填入分量才会改变r/s/z。';}
  });
  globalThis.WorkspaceSessionRegistry?.register('extended-tools', {
    capture({pageIds}) { return structuredClone({version:1,reports:[...reports].filter(([id])=>pageIds.includes(id)),steps:pageIds.includes('recipe-lab')?steps:null,undo:pageIds.includes('recipe-lab')?undo:[],coConfirmationSource}); },
    validate(data) {
      if(!data||data.version!==1||!Array.isArray(data.reports)||!Array.isArray(data.undo)||typeof data.coConfirmationSource!=='string')throw Error('扩展工具存档无效。');
      for(const entry of data.reports)if(!Array.isArray(entry)||entry.length!==2||!has(entry[0])||!entry[1]?.report||typeof entry[1].source!=='string'||(entry[1].revision!==undefined&&(!Number.isSafeInteger(entry[1].revision)||entry[1].revision<0)))throw Error('扩展报告存档无效。');
      const plan=p=>{if(!Array.isArray(p)||p.length>32||p.some(s=>!s||typeof s.op!=='string'||typeof s.arg!=='string'))throw Error('操作链状态无效。');};
      if(data.steps!==null)plan(data.steps);if(data.undo.length>32)throw Error('操作链撤销记录超限。');data.undo.forEach(plan);
      for(const [,entry]of data.reports){const r=entry.report;if(r.trace&&(!Array.isArray(r.trace)||r.trace.some(s=>!s||typeof s!=='object')))throw Error('协同签名轨迹无效。');if(r.steps&&(!Array.isArray(r.steps)||r.steps.some(s=>!Number.isSafeInteger(s.index)||!Number.isSafeInteger(s.inputBytes)||!Number.isSafeInteger(s.outputBytes)||typeof s.hex!=='string')))throw Error('操作链报告字段无效。');}
    },
    restore(data,{pageIds}) { importGeneration++;for(const id of Object.keys(titles)){jobs.set(id,(jobs.get(id)||0)+1);revisions.set(id,(revisions.get(id)||0)+1);}reports.clear();for(const [id,value]of data.reports)if(pageIds.includes(id)){const saved=structuredClone(value);saved.revision??=0;reports.set(id,saved);revisions.set(id,saved.revision);}steps=structuredClone(data.steps||[{op:'from-base64',arg:''}]);undo=structuredClone(data.undo);coConfirmationSource=data.coConfirmationSource; },
    afterRender() { if(has(state.activePage))afterResult(state.activePage); }
  });
  window.ExtendedToolsUi={has,configFor,inputsFor,introFor:()=>"",resultsFor,auxiliaryFor,afterResult,clear,fieldChanged,beforeAction:()=>{},compute};
})();
