/* Unified source/destination workflow in the existing conversion dialog.
 * All material exports are direct. Validation and cancellation remain active.
 */
(() => {
'use strict';
const U=window.WorkspaceUnifiedConversion;
if(!U||!window.WorkspaceStandardKeyUi||window.WorkspaceUnifiedConversionUi)return;
const sourceLabels={ppk:'PuTTY PPK 私钥（v2 / v3）',auto:'自动识别内容',standard:'标准 PEM / DER 对象',pfx:'PFX / P12 密钥库',jks:'Sun JKS 密钥库','encrypted-pem':'传统加密 PEM',jwk:'JWK / JWKS','ssh-public':'SSH 公钥','openssh-private':'OpenSSH 私钥（明文 / bcrypt加密）',cose:'COSE_Key','raw-sm2':'裸 SM2 私钥（32字节）','sm2-envelope':'SM2EnvelopedKey'};
const targetLabels={'ppk-v2':'PPK v2 明文私钥','ppk-v3':'PPK v3 明文私钥','ppk-v2-encrypted':'PPK v2 加密私钥（AES-CBC）','ppk-v3-encrypted':'PPK v3 加密私钥（Argon2id / AES-CBC）',objects:'提取全部对象 / 标准对象重编码',certificates:'所有 X.509 证书',p7b:'P7B / P7C 证书集合',pfx:'PFX / P12 密钥库',jks:'Sun JKS 密钥库',pkcs8:'PKCS#8 明文私钥',traditional:'PKCS#1 / SEC1 传统私钥',spki:'SPKI 公钥',jwk:'JWK / JWKS',cose:'COSE_Key','ssh-public':'SSH 公钥','openssh-private':'OpenSSH 明文私钥','openssh-encrypted':'OpenSSH 加密私钥（bcrypt / AES-CTR）','traditional-pem-aes256':'传统加密 PEM（AES-256-CBC）','pkcs12-pbe-3des':'加密 PKCS#8（PKCS#12-PBE / 3DES）','pkcs8-scrypt-aes256':'加密 PKCS#8（scrypt / AES-256-CBC）','raw-sm2':'裸 SM2 私钥','sm2-envelope':'SM2EnvelopedKey 公钥封装','pbes2-aes128-cbc':'PBES2 / AES-128-CBC','pbes2-aes192-cbc':'PBES2 / AES-192-CBC','pbes2-aes256-cbc':'PBES2 / AES-256-CBC','pbes2-aes256-gcm':'PBES2 / AES-256-GCM','pbes2-sm4-cbc':'PBES2 / HMAC-SM3 / SM4-CBC','smpbes-sm4-cbc':'SMPBES / HMAC-SM3 / SM4-CBC','smpbes-sm4-ecb':'SMPBES / HMAC-SM3 / SM4-ECB','smpbes-sm4-gcm':'SMPBES / HMAC-SM3 / SM4-GCM'};
sourceLabels.bks='BKS 密钥库';targetLabels.bks='BKS v2 密钥库';
sourceLabels.jceks='JCEKS 密钥库';targetLabels.jceks='JCEKS 密钥库';
sourceLabels.bcfks='BCFKS 密钥库';targetLabels.bcfks='BCFKS 密钥库';
const optionList=labels=>Object.entries(labels).map(([v,t])=>`<option value="${v}">${t}</option>`).join('');
const handles=action=>action==='unified-format-convert';
function mount(ui){
 const o=document.createElement('option');o.value='unified-format-convert';o.textContent='统一转换：源格式 → 目标格式';ui.get('[data-cr-action]').prepend(o);
 const panel=document.createElement('section');panel.className='uc-panel';panel.dataset.ucPanel='';panel.hidden=true;
 panel.innerHTML=`<div class="uc-heading"><strong>格式与保护方式</strong><span>解封 → 核对 → 转换 → 重新封装</span></div><div class="cr-grid"><label>源格式<select data-uc-source>${optionList(sourceLabels)}</select></label><label>目标格式<select data-uc-target>${optionList(targetLabels)}</select></label></div>
 <p class="cr-note" data-uc-hint></p>
 <div class="cr-grid"><label>源口令<input type="text" maxlength="1024" autocomplete="off" data-uc-source-password placeholder="用于读取加密源，保留前后空格"></label><label data-uc-target-password-label>目标口令<input type="text" maxlength="1024" autocomplete="off" data-uc-target-password placeholder="用于输出加密，与源口令相互独立"></label></div>
 <div class="cr-grid"><label data-uc-rounds-label>输出 PBKDF 迭代次数<input type="number" min="10000" max="1000000" value="200000" data-uc-rounds></label><label data-uc-bcrypt-label>OpenSSH bcrypt 轮数<input type="number" min="1" max="1024" value="16" data-uc-bcrypt></label><label data-uc-scrypt-label>scrypt 参数 N / r / p<input type="text" value="16384 / 8 / 1" data-uc-scrypt></label><label class="uc-check" data-uc-encrypt-label><input type="checkbox" data-uc-encrypt>加密目标 PFX 私钥</label></div>
 <details><summary>密钥库独立口令与完整性选项</summary><div class="cr-grid"><label>源私钥口令<input type="text" maxlength="1024" autocomplete="off" data-uc-source-key-password placeholder="勾选下方时使用源口令"></label><label>目标 JKS 私钥口令<input type="text" maxlength="1024" autocomplete="off" data-uc-target-key-password placeholder="勾选下方时使用目标口令"></label></div><label class="uc-check"><input type="checkbox" checked data-uc-source-same>源私钥口令与源库口令相同</label><label class="uc-check"><input type="checkbox" checked data-uc-target-same>目标私钥口令与目标库口令相同</label><label class="uc-check"><input type="checkbox" data-uc-no-mac>允许读取无 MacData 的 PFX（错误 MAC 仍会失败）</label></details>
 <details data-uc-envelope><summary>SM2 封装材料与配对证书</summary><div class="cr-grid"><label>源封装保护私钥<input type="file" data-uc-protection-file><textarea data-uc-protection aria-label="源封装保护私钥（粘贴 PEM）" placeholder="或粘贴保护私钥 PEM"></textarea></label><label>目标接收者证书 / SPKI<input type="file" data-uc-recipient-file><textarea data-uc-recipient aria-label="目标接收者证书或 SPKI（粘贴 PEM）" placeholder="或粘贴目标接收者 PEM"></textarea></label></div><label>可选配对证书 / SPKI<input type="file" data-uc-expected-file></label><p class="cr-note">源保护方与目标接收者可以不同。此入口使用已支持的 SM2EnvelopedKey 四字段封装，不猜测厂商二进制布局。</p></details>
 <label data-uc-comment-label>SSH / PPK 输出注释<input maxlength="4096" data-uc-comment></label>
 <details><summary>转换说明与兼容范围</summary><p class="cr-note">CER / CRT 是文件后缀；证书实际输出为 PEM 或 DER。P7B、PFX、JKS 可全量提取或重新打包，未进入目标格式的对象会列入转换清单。CSR 不会因格式转换变成签发证书。已支持传统加密 PEM、PBES1、旧式 3DES / RC2 PFX 的读取；OpenSSH 支持 bcrypt / AES-CTR、AES-CBC 导入。未知厂商封装不改变 OID、算法或私钥来冒充转换成功。</p><p class="cr-note">每批32文件、16 MiB，单密钥64 KiB。取消后不发布迟到结果；已进入浏览器原生密码函数的运算可能到返回时才结束。字段完整显示，所有生成文件直接保存。</p></details>`;
 ui.get('[data-cr-action]').closest('.cr-grid').after(panel);
 const inspectButton=document.createElement('button');inspectButton.type='button';inspectButton.dataset.ucInspect='';inspectButton.dataset.crRun='';inspectButton.textContent='查看转换前清单';
 ui.get('[data-cr-run]').after(inspectButton);
 const planHost=document.createElement('section');planHost.dataset.ucPreflight='';planHost.hidden=true;planHost.setAttribute('aria-label','转换前对象清单');panel.append(planHost);
 inspectButton.onclick=async()=>{
   if(!handles(ui.get('[data-cr-action]').value))return;
   const g=ui.start();ui.get('[data-cr-results]').replaceChildren();planHost.hidden=true;planHost.replaceChildren();
   try{
     const report=await run(ui,g,{format:ui.get('[data-cr-output]').value,inputFormat:ui.get('[data-cr-format]').value},true);
     if(!ui.valid(g))return;
     renderPlan(planHost,report);ui.setSessionPreview?.(report);ui.onClear(()=>{planHost.hidden=true;planHost.replaceChildren();});
     ui.status(report.empty?'有效空库，0个对象；可保存读取清单。':report.blockers.length?'预检发现需要调整的项目，尚未生成文件。':'预检完成，尚未生成文件；可继续执行转换。',report.blockers.length>0);
   }catch(e){if(ui.valid(g))ui.status(e.message||'预检失败，未生成文件。',true);}
   finally{ui.finish(g);}
 };

 function sync(){const a=handles(ui.get('[data-cr-action]').value),t=ui.get('[data-uc-target]').value,s=ui.get('[data-uc-source]').value;panel.hidden=!a;inspectButton.hidden=!a;const passwordTarget=/^(?:pbes2-|smpbes-|pkcs12-pbe|traditional-pem|openssh-encrypted|pkcs8-scrypt)/.test(t)||['pfx','jks','ppk-v2-encrypted','ppk-v3-encrypted'].includes(t);ui.get('[data-uc-target-password-label]').hidden=!passwordTarget;ui.get('[data-uc-rounds-label]').hidden=!(/^(?:pbes2-|smpbes-|pkcs12-pbe)/.test(t)||t==='pfx'&&ui.get('[data-uc-encrypt]').checked);ui.get('[data-uc-bcrypt-label]').hidden=t!=='openssh-encrypted';ui.get('[data-uc-scrypt-label]').hidden=t!=='pkcs8-scrypt-aes256';ui.get('[data-uc-encrypt-label]').hidden=t!=='pfx';ui.get('[data-uc-comment-label]').hidden=!(t.startsWith('openssh-')||t.startsWith('ppk-'));ui.get('[data-uc-source-key-password]').disabled=ui.get('[data-uc-source-same]').checked;ui.get('[data-uc-target-key-password]').disabled=ui.get('[data-uc-target-same]').checked;
 if(a){ui.get('[data-source-file]').multiple=true;ui.get('[data-cr-format]').disabled=false;ui.get('[data-cr-output]').disabled=['ppk-v2','ppk-v3','ppk-v2-encrypted','ppk-v3-encrypted','pfx','jks','jwk','cose','ssh-public','openssh-private','openssh-encrypted','traditional-pem-aes256'].includes(t);}
 ui.get('[data-uc-hint]').textContent=t==='raw-sm2'?'裸 SM2 输出请选择 DER（二进制 .bin）、Hex 或 Base64，不添加虚假的 PEM 私钥标签。':t==='pfx'?'未勾选“加密目标 PFX 私钥”时保存明文 KeyBag；完整性 MAC 不代表私钥已加密。':t==='jks'?'新建 JKS 私钥条目需要实际匹配的叶证书；保留已有链，不把任意证书列表当作可信链。':t==='objects'?'标准 ASN.1 对象仅重编码时保留原保护；读取 PFX、JKS、OpenSSH 或传统加密 PEM 则须解封其容器。':'源与目标保护参数分别填写；转换保留原密钥值及算法，结果清单列出各来源与输出。';}
 ui.get('[data-uc-source-key-password]').closest('label').firstChild.textContent='源密钥口令';
 ui.get('[data-uc-target-key-password]').closest('label').firstChild.textContent='目标密钥口令';
 ui.get('[data-uc-source-same]').nextSibling.textContent='源密钥口令与源库口令相同';
 ui.get('[data-uc-target-same]').nextSibling.textContent='目标密钥口令与目标库口令相同';
 ui.get('[data-uc-target]').addEventListener('change',()=>{ui.get('[data-uc-rounds]').max=ui.get('[data-uc-target]').value==='jceks'?'5000000':'1000000';});
 const syncRepresentation=()=>{const output=ui.get('[data-cr-output]'),target=ui.get('[data-uc-target]').value,source=ui.get('[data-uc-source]').value;ui.get('[data-uc-no-mac]').closest('label').hidden=!['auto','pfx'].includes(source);if(handles(ui.get('[data-cr-action]').value)&&['bks','jceks'].includes(target)){output.disabled=true;ui.get('[data-uc-target-password-label]').hidden=false;ui.get('[data-uc-hint]').textContent=target==='bks'?'输出 BKS v2；私钥需要匹配的叶证书。源与目标库口令独立，密钥口令可在下方展开设置；库完整性通过不代表证书可信。':'JCEKS 支持私钥、证书和 SecretKeySpec 对称密钥；仅私钥需要匹配的叶证书。密钥保护口令遵循 SunJCE ASCII 规则，可在下方独立设置。';if(target==='jceks')ui.get('[data-uc-rounds-label]').hidden=false;}else if(source==='jceks'&&handles(ui.get('[data-cr-action]').value)){ui.get('[data-uc-hint]').textContent+=' JCEKS 支持私钥、证书和 SecretKeySpec 对称密钥；密钥口令遵循 SunJCE ASCII 规则。';}output.closest('label').hidden=handles(ui.get('[data-cr-action]').value)&&output.disabled;};
 const syncBcfksHint=()=>{const hint=ui.get('[data-uc-hint]');hint.textContent=hint.textContent.replace('读取 PFX、JKS、OpenSSH','读取 PFX、JKS、BKS、JCEKS、BCFKS、OpenSSH');if(handles(ui.get('[data-cr-action]').value)){if(ui.get('[data-uc-target]').value==='bcfks'){const output=ui.get('[data-cr-output]');output.disabled=true;output.closest('label').hidden=true;ui.get('[data-uc-target-password-label]').hidden=false;ui.get('[data-uc-rounds-label]').hidden=false;hint.textContent='BCFKS 使用 PBKDF2-SHA512 / AES-256-CCM 保护密钥和库内容，HMAC-SHA512 校验完整性。支持私钥、证书及 AES / DESede / HMAC 对称密钥；仅私钥需要匹配的叶证书。密钥口令可在下方独立填写。';}else if(ui.get('[data-uc-source]').value==='bcfks')hint.textContent+=' BCFKS 支持 PBKDF2-SHA512 / AES-256-CCM 保护的私钥、证书和 AES / DESede / HMAC 对称密钥；提取对称密钥保留原始字节及算法清单。';}};
 for(const name of ['[data-cr-action]','[data-uc-source]','[data-uc-target]','[data-uc-encrypt]','[data-uc-source-same]','[data-uc-target-same]'])ui.get(name).addEventListener('change',()=>{sync();syncRepresentation();syncBcfksHint();});
 ui.get('[data-uc-source]').value='auto';ui.get('[data-uc-target]').value='objects';
 ui.get('[data-cr-action]').value='unified-format-convert';sync();syncRepresentation();syncBcfksHint();
 ui.onSessionRestore?.(()=>{sync();syncRepresentation();syncBcfksHint();});
 // Old entry-specific help must not contradict newly loaded adapters.
 queueMicrotask(()=>{if(!ui.body.isConnected)return;for(const el of ui.body.querySelectorAll('p')){
   if(el.children.length)continue;const text=el.textContent;
   if(text.includes('尚未实现JKS/BKS/SSH私钥/COSE'))el.textContent=text.replace('尚未实现JKS/BKS/SSH私钥/COSE、SM9专用封装及其他国密保护变体','统一转换已支持JKS、COSE、OpenSSH及指定国密保护配置；其他厂商布局按实际支持范围处理');
   if(text.includes('未知Bag、旧RC2/3DES及其他保护配置明确失败'))el.textContent=text.replace('未知Bag、旧RC2/3DES及其他保护配置明确失败','已支持旧式RC2/3DES PBE；未知Bag及未实现保护配置明确失败');
 }});
}
async function run(ui,g,{format,inputFormat},inspectOnly=false){
 const get=s=>ui.get(s),sourcePassword=get('[data-uc-source-password]').value,targetPassword=get('[data-uc-target-password-label]').hidden?'':get('[data-uc-target-password]').value;
 const r={sourceFormat:get('[data-uc-source]').value,target:get('[data-uc-target]').value,inputFormat,outputFormat:format,sourcePassword,targetPassword,sourceKeyPassword:get('[data-uc-source-same]').checked?sourcePassword:get('[data-uc-source-key-password]').value,targetKeyPassword:get('[data-uc-target-same]').checked?targetPassword:get('[data-uc-target-key-password]').value,encryptKeys:get('[data-uc-encrypt]').checked,allowNoMac:get('[data-uc-no-mac]').checked,comment:get('[data-uc-comment]').value,sources:[]};
 const numeric=(selector,label,min,max)=>{const input=get(selector),v=input.value.trim();const n=/^\d+$/.test(v)?Number(v):NaN;if(!Number.isSafeInteger(n)||n<min||n>max){input.setAttribute('aria-invalid','true');input.focus();throw Error(`${label}必须为${min}至${max}的十进制整数，未自动修正输入。`);}input.removeAttribute('aria-invalid');return n;};
 if(!get('[data-uc-rounds-label]').hidden)r.rounds=numeric('[data-uc-rounds]','迭代次数',10000,r.target==='jceks'?5000000:1000000);
 if(r.target==='openssh-encrypted')r.bcryptRounds=numeric('[data-uc-bcrypt]','bcrypt轮数',1,1024);
 if(r.target==='pkcs8-scrypt-aes256'){const m=get('[data-uc-scrypt]').value.match(/^\s*(\d+)\s*[/,]\s*(\d+)\s*[/,]\s*(\d+)\s*$/);if(!m)throw Error('scrypt参数为 N / r / p，不能省略。');[r.scryptN,r.scryptR,r.scryptP]=m.slice(1).map(Number);}
 const fs=Array.from(get('[data-source-file]').files||[]),text=get('[data-source-text]').value;
 if(fs.length>32||fs.reduce((n,f)=>n+f.size,0)>16*1048576||!fs.length&&new TextEncoder().encode(text).length>16*1048576)throw Error('每批源输入最多32个文件、16 MiB。');
 const extra=[['protection','[data-uc-protection-file]','[data-uc-protection]'],['recipient','[data-uc-recipient-file]','[data-uc-recipient]'],['expectedCertificate','[data-uc-expected-file]',null]].map(([k,f,t])=>({k,f:get(f).files?.[0],t:t?get(t).value:''}));
 for(const x of extra)if((x.f?.size||0)>65536||new TextEncoder().encode(x.t).length>65536)throw Error('保护材料/配对证书每项最多64 KiB。');
 let cancelled=false;ui.onCancel(()=>{cancelled=true;});const valid=()=>!cancelled&&ui.valid(g),timer=setTimeout(()=>{cancelled=true;},120000);const copies=[];
 try{for(const f of fs){const data=new Uint8Array(await f.arrayBuffer());copies.push(data);if(!valid())throw Error('读取已取消。');r.sources.push({name:f.name,data});}if(!fs.length)r.sources.push({name:'文本输入',data:text});for(const x of extra){if(x.f){r[x.k]=new Uint8Array(await x.f.arrayBuffer());copies.push(r[x.k]);}else if(x.t)r[x.k]=x.t;if(!valid())throw Error('读取已取消。');}const report=await U[inspectOnly?'inspect':'convert'](r,window.WorkspaceConversionRecoveryUi.primitiveBackend(),{cancelled:()=>!valid(),progress:s=>{if(valid())ui.status(s);}});if(!valid()){if(report.files)U.wipe(report.files);throw Error('操作取消或超过计算预算。');}return report;}finally{clearTimeout(timer);copies.forEach(a=>a.fill(0));}
}
function renderMetadata(host,records){
 if(!records?.length)return;
 const details=document.createElement('details');details.dataset.ucMetadata='';
 const summary=document.createElement('summary');summary.textContent=`注释与保留位置（${records.length}项）`;details.append(summary);
 const list=document.createElement('div');list.style.maxHeight='16rem';list.style.overflow='auto';list.style.minWidth='0';list.tabIndex=0;list.setAttribute('aria-label','注释原文及目标保留状态');
 for(const item of records){
   const row=document.createElement('div'),label=document.createElement('p'),value=document.createElement('pre');
   label.textContent=`来源${item.source} · ${item.scope==='store'?'库级':item.alias||'#'+item.object} · ${item.disposition==='target-and-manifest'?'写入目标并保留清单':'仅保留在清单'}：${item.reason}`;
   label.style.overflowWrap='anywhere';value.textContent=item.comment===''?'（空字符串）':item.comment;
   value.style.whiteSpace='pre-wrap';value.style.overflowWrap='anywhere';value.style.maxWidth='100%';value.style.margin='4px 0 12px';row.append(label,value);list.append(row);
 }
 details.append(list);host.append(details);
}
function renderPlan(host,report){
 host.replaceChildren();host.hidden=false;
 const text=(tag,value,parent=host)=>{const e=document.createElement(tag);e.textContent=value;parent.append(e);return e;};
 text('h3','转换前对象清单');
 text('p',`${report.sourceCount} 份来源，读取 ${report.objectCount} 个对象；${report.excluded.length} 项不进入目标。目标：${targetLabels[report.target]||report.target}。`);
 for(const s of report.sources)text('p',`来源 ${s.source}：${s.name} · ${sourceLabels[s.type]||s.type} · ${s.objects} 个直接对象`).className='cr-note';
 for(const item of report.blockers)text('p','需要调整：'+item).setAttribute('role','alert');
 const labels={retain:'保留对象','extract-certificates':'提取证书',repack:'重新封装',candidate:'交由目标适配器检查','retain-chain':'保留既有链','public-only':'只输出公钥','convert-key':'转换密钥',excluded:'不进入目标'};
 const kinds={'certificate':'证书','certificate-bundle':'证书/签名容器','private-key':'PKCS#8私钥','ec-private-key':'EC私钥','rsa-private-key':'RSA私钥','public-key':'公钥','rsa-public-key':'RSA公钥','encrypted-private-key':'加密私钥','secret-key':'对称密钥','protected-key':'受保护密钥',request:'证书请求',crl:'撤销列表'};
 const list=text('div','');list.style.maxHeight='24rem';list.style.overflow='auto';list.tabIndex=0;list.setAttribute('aria-label','逐对象处理说明');
 for(const x of report.objects){const row=text('p',`#${x.object} 来源${x.source} · ${kinds[x.kind]||x.kind} · ${x.byteLength}字节${x.alias?' · 别名：'+x.alias:''} — ${labels[x.action]||x.action}：${x.reason}`,list);row.dataset.ucPlanObject=String(x.object);row.style.overflowWrap='anywhere';}
 renderMetadata(host,report.metadata);
 for(const value of report.notes)text('p',value).className='cr-note';
 if(report.conditions.length){const details=text('details','');text('summary','生成时仍需验证的条件',details);for(const value of report.conditions)text('p',value,details);}
 text('p',report.notice).className='cr-note';
}
function save(data,name){const u=URL.createObjectURL(new Blob([data],{type:typeof data==='string'?'text/plain;charset=utf-8':'application/octet-stream'})),a=document.createElement('a');a.href=u;a.download=name;document.body.append(a);try{a.click();}finally{a.remove();setTimeout(()=>URL.revokeObjectURL(u),10000);}}
function zip(files){const enc=new TextEncoder(),parts=[],dirs=[],names=new Set();let offset=0;function crc(a){let c=0xffffffff;for(const b of a){c^=b;for(let j=0;j<8;j++)c=(c>>>1)^((c&1)?0xedb88320:0);}return (c^0xffffffff)>>>0;}
 if(!files.length||files.length>1024)throw Error('ZIP条目超限。');for(const f of files){if(!/^[\w][\w.-]{0,127}$/.test(f.name)||names.has(f.name))throw Error('ZIP文件名错误。');names.add(f.name);const name=enc.encode(f.name),data=typeof f.data==='string'?enc.encode(f.data):f.data,c=crc(data),h=new Uint8Array(30+name.length),v=new DataView(h.buffer);v.setUint32(0,0x04034b50,true);v.setUint16(4,20,true);v.setUint16(6,2048,true);v.setUint16(12,33,true);v.setUint32(14,c,true);v.setUint32(18,data.length,true);v.setUint32(22,data.length,true);v.setUint16(26,name.length,true);h.set(name,30);parts.push(h,data);const d=new Uint8Array(46+name.length),w=new DataView(d.buffer);w.setUint32(0,0x02014b50,true);w.setUint16(4,20,true);w.setUint16(6,20,true);w.setUint16(8,2048,true);w.setUint16(14,33,true);w.setUint32(16,c,true);w.setUint32(20,data.length,true);w.setUint32(24,data.length,true);w.setUint16(28,name.length,true);w.setUint32(42,offset,true);d.set(name,46);dirs.push(d);offset+=h.length+data.length;}const count=dirs.reduce((n,a)=>n+a.length,0),end=new Uint8Array(22),v=new DataView(end.buffer);v.setUint32(0,0x06054b50,true);v.setUint16(8,files.length,true);v.setUint16(10,files.length,true);v.setUint32(12,count,true);v.setUint32(16,offset,true);if(offset+count+22>96*1048576)throw Error('ZIP超过96 MiB；请分别保存目标文件和举证记录。');const out=new Uint8Array(offset+count+22);let at=0;for(const a of [...parts,...dirs,end]){out.set(a,at);at+=a.length;}return out;}
function render(ui,report){
 ui.setSessionOutput?.({kind:'unified',report});
 const host=ui.get('[data-cr-results]');let alive=true;
 const retire=()=>{alive=false;U.wipe(report.files);report.files.splice(0);};
 ui.onClear(retire);ui.onDispose?.(retire);
 const current=element=>alive&&host.isConnected&&element.isConnected;
 const p=document.createElement('p');p.className='uc-summary';
 p.textContent=report.empty?'有效空库，0个对象；未生成目标文件，仅提供读取清单。':`已处理 ${report.sourceCount} 份来源、${report.objectCount} 个对象，生成 ${report.files.length} 个文件（含完整转换清单）。`;
 host.append(p);renderMetadata(host,report.metadata);
 if(report.excluded.length){const note=document.createElement('p');note.textContent='不进入目标格式的对象：'+report.excluded.map(x=>`${x.object} ${x.kind}（${x.reason}）`).join('；');host.append(note);}
 const targets=report.files.filter(f=>f.kind!=='metadata'&&!f.evidenceMaterial);
 function batchButton(label,files,name){
   const button=document.createElement('button');button.type='button';button.textContent=label;
   button.onclick=()=>{if(!current(button))return;try{save(zip(files),name);}catch(e){ui.status(e.message,true);}};
   host.append(button);
 }
 batchButton('保存全部文件（ZIP）',report.files,'conversion-results.zip');
 if(targets.length)batchButton('仅保存目标文件（ZIP）',targets,'conversion-targets.zip');
 for(const f of report.files){
   const row=document.createElement('div');row.className='cr-file';
   const label=document.createElement('span');label.textContent=f.name;
   const button=document.createElement('button');button.type='button';button.textContent='保存文件';
   button.onclick=()=>{if(current(button))save(f.data,f.name);};
   row.append(label,button);host.append(row);
 }
 const note=document.createElement('p');note.className='cr-note';note.textContent=report.notice;host.append(note);
}
const original=window.WorkspaceStandardKeyUi,reports=new WeakMap();
// Extend the existing dispatcher without replacing its lifecycle/keyboard fixes.
window.WorkspaceStandardKeyUi=Object.freeze({...original,mount(ui){original.mount(ui);mount(ui);},handles:a=>handles(a)||original.handles(a),async run(ui,g,request){if(!handles(request.action))return original.run(ui,g,request);const report=await run(ui,g,request);reports.set(report.files,report);return report.files;},render(ui,files){const report=reports.get(files);if(report){reports.delete(files);render(ui,report);}else original.render(ui,files);}});
window.WorkspaceUnifiedConversionSession=Object.freeze({render,restorePreview(ui,report){const host=ui.get('[data-uc-preflight]');if(!host)return;renderPlan(host,report);ui.setSessionPreview(report);ui.onClear(()=>{host.hidden=true;host.replaceChildren();});}});
window.WorkspaceUnifiedConversionUi=Object.freeze({mount,handles,run,render,renderPlan,zip});
})();
