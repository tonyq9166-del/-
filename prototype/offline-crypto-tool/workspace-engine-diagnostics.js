/* Read-only capability checks reuse the release integrity gate and real engine. */
(() => {
  'use strict';
  const make=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n;};
  function mount(parent){
    const section=make('details'),summary=make('summary','程序与密码引擎检查');section.dataset.engineDiagnostics='';section.append(summary);
    const body=make('div'),intro=make('p','检查当前程序版本、引擎能力与运行自检。自检、已知答案测试和独立互操作分别记录。');
    const actions=make('div',undefined,'wp-dialog-actions'),run=make('button','开始检查','small-button'),copy=make('button','复制检查结果','small-button');run.type=copy.type='button';run.dataset.engineCheck='';copy.dataset.engineCopy='';copy.disabled=true;
    const status=make('p','尚未检查。','operation-status');status.dataset.engineStatus='';status.dataset.statusTone='idle';status.setAttribute('role','status');
    const output=make('pre');output.className='learn-data';output.dataset.engineReport='';output.hidden=true;
    let text='',running=false;
    run.addEventListener('click',async()=>{
      if(running)return;running=true;run.disabled=true;copy.disabled=true;output.hidden=true;
      status.textContent='正在检查程序与本地密码引擎…';status.dataset.statusTone='running';
      const report={checkedAt:new Date().toISOString(),application:document.title,applicationVersion:globalThis.OFFLINE_CRYPTO_VERSION||globalThis.OfflineCryptoBuildInfo?.version||'开发源码（无正式版本）',runtime:location.hostname==='offline-crypto-tool.local'?'已安装桌面程序':'浏览器环境',passed:false};
      try{
        if(!globalThis.OfflineCryptoEngineHealth)throw Error('完整性检查入口不可用，请重新打开程序。');
        report.selfTest=await OfflineCryptoEngineHealth.check();
        report.capabilities=await nativeCryptoEngineRequest({command:'engineCapabilities'},15000);
        const c=report.capabilities;
        if(c?.schemaVersion!==1||c.engine!==report.selfTest.engine||!Array.isArray(c.commands)||!c.commands.includes('selfTest')||c.dependencyVersion!==report.selfTest.version)throw Error('引擎能力清单、实际依赖版本与自检结果不一致。');
        report.passed=true;
      }catch(error){report.error=error.message||String(error);}
      report.integrity=globalThis.OfflineCryptoEngineHealth?.snapshot();
      const lines=[`程序：${report.application}`,`程序版本：${report.applicationVersion}`,`运行环境：${report.runtime}`,`检查时间：${report.checkedAt}`,`本次结果：${report.passed?'运行自检通过':'检查未通过'}`];
      if(report.error)lines.push(`原因：${report.error}`);
      if(report.capabilities){const c=report.capabilities;lines.push(`引擎：${c.engine} ${c.dependencyVersion}`,`平台：${c.os} / ${c.architecture}`,`运行库：${c.goVersion}`,`实际实现命令：${c.commands.join('、')}`);for(const [name,values]of Object.entries(c.parameterSets||{}))lines.push(`${name} 参数集：${values.join('、')}`);}
      if(report.selfTest)lines.push('已知答案：ZUC-128 固定向量；ZUC GXM/MUR 的真实自检结果见下方。','内部往返：SM9 生成、签名和验签。');
      lines.push('独立互操作：本次检查未执行。','标准认证：本工具不提供认证结论。','',JSON.stringify(report,null,2));text=lines.join('\n');
      running=false;
      if(!section.isConnected)return;
      run.disabled=false;copy.disabled=false;output.hidden=false;output.textContent=text;
      status.textContent=report.passed?'检查完成，运行自检通过；具体覆盖范围见下方。':`检查未通过：${report.error}`;status.dataset.statusTone=report.passed?'success':'error';
    });
    copy.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(text);if(section.isConnected){status.textContent='检查结果已复制。';status.dataset.statusTone='info';}}catch{if(section.isConnected){status.textContent='复制未完成，请选择下方文本复制。';status.dataset.statusTone='warning';}}});
    actions.append(run,copy);body.append(intro,status,actions,output);section.append(body);parent.append(section);
  }
  globalThis.WorkspaceEngineDiagnostics=Object.freeze({mount});
})();
