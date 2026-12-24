/* A local inventory of observed facts, not an enterprise scanner or trust score.
 * Inputs are existing structured reports. Never walk arbitrary objects: reports
 * may also contain private keys, decrypted plaintext and keylog material. */
(function (scope) {
  'use strict';
  const VERSION='oct.crypto-inventory.v1',MAX=10000;
  const text=v=>typeof v==='string'&&v.trim()&&!['-','未识别','未知'].includes(v.trim())?v:null;
  const number=v=>Number.isSafeInteger(v)&&v>=0?v:null;
  const certificateFields=['subject','issuer','serial','publicKeyAlgorithm','publicKeyAlgorithmOid','publicKeyCurveOid','signatureAlgorithm','signatureAlgorithmOid','notBefore','notAfter','keyUsage'];
  function source(value={}) {
    return {pageId:text(value.pageId),reportPath:text(value.reportPath),fileName:text(value.fileName),sha256:text(value.sha256),sessionId:text(value.sessionId),frame:number(value.frame),line:number(value.line),currentness:['current','historical'].includes(value.currentness)?value.currentness:'unknown'};
  }
  function build(input={}) {
    if(!input||typeof input!=='object')throw Error('资产清单来源无效。');
    const assets=[],skipped=[],add=value=>{if(assets.length>=MAX)throw Error('已观察资产超过 10,000 条，请缩小已打开的分析范围；未导出截断清单。');assets.push({id:`asset-${assets.length+1}`,...value});};
    const appendCertificate=(cert,where)=>{
      if(!cert||typeof cert!=='object')return;
      if(cert.validDer===false||!text(cert.publicKeyAlgorithm)&&!text(cert.publicKeyAlgorithmOid)) {if(skipped.length>=MAX)throw Error('未识别来源超过 10,000 条，请缩小分析范围。');skipped.push({source:source(where),reason:'证书结构或公钥算法未能识别，未猜测资产类型。'});return;}
      const declared=Object.fromEntries(certificateFields.map(k=>[k,text(cert[k])]));declared.publicKeyBits=number(cert.publicKeyBits);
      add({category:'certificate',name:text(cert.subject)||'已解析证书',algorithm:declared.publicKeyAlgorithm||declared.publicKeyAlgorithmOid,parameters:declared,source:source(where),evidence:'证书 DER 中的声明字段',confidence:'declared',verification:{structure:'parsed',signature:'not-evaluated',chain:'not-evaluated',trust:'not-evaluated'},unknown:['声明字段不证明私钥位置、产品认证或系统用途','此清单未重新验签或建立信任链']});
    };
    for(const item of input.certificates||[])appendCertificate(item.certificate,item.source);
    for(const group of input.protocols||[]) {
      const rows=Array.isArray(group.rows)?group.rows:[];
      for(const [index,row]of rows.entries()) {
        const tls=row.tlsDetail,ssh=row.sshDetail,ipsec=row.ipsecDetail,detail=tls||ssh||ipsec;
        if(!detail&&!/TLS|TLCP|SSH|IPsec|IKE/i.test(String(row.protocol||'')))continue;
        const where={pageId:group.pageId,reportPath:`protocolAnalyses.${group.pageId}.rows[${index}]`,fileName:group.fileName,sessionId:row.sessionId,frame:row.index,currentness:group.currentness};
        const protocol=text(detail?.protocolVersion)||text(row.protocol),fields=row.fields||{},suite=text(detail?.cipherSuite)||text(fields['密码套件']);
        const parameters={protocol,cipherSuite:suite,keyExchange:text(detail?.cipherSuiteInfo?.keyExchange)||text(fields['密钥交换']),recordProtection:text(detail?.cipherSuiteInfo?.recordProtection)||text(fields['记录保护']),sourceAddress:text(row.sourceAddress),sourcePort:number(row.sourcePort),destinationAddress:text(row.destinationAddress),destinationPort:number(row.destinationPort)};
        add({category:'protocol',name:protocol||'协议会话',algorithm:suite,parameters,source:source(where),evidence:'现有协议分析的已解析会话；未把客户端提议当作协商成功',confidence:'reported',verification:{signature:'not-evaluated',chain:'not-evaluated',trust:'not-evaluated'},unknown:[...(!suite?['未取得选定密码套件；算法保留未知']:[]),'未据此确认端点身份、密钥位置或系统合规性']});
        const seen=new Set();
        for(const [role,certs]of [['client',detail?.clientCertificates],['server',detail?.serverCertificates],['row',row.certificates]])for(const [j,cert]of (Array.isArray(certs)?certs:[]).entries()) {
          const id=[cert.subject,cert.serial,cert.publicKeyAlgorithmOid,cert.publicKey].join('|');if(seen.has(id))continue;seen.add(id);
          appendCertificate(cert,{...where,reportPath:where.reportPath+`.${role}Certificates[${j}]`});
        }
      }
    }
    for(const code of input.codeReports||[])for(const [index,fact]of (Array.isArray(code.cryptoAssets)?code.cryptoAssets:[]).entries()) {
      if(!fact||!text(fact.api)&&!text(fact.algorithm))continue;
      add({category:'code',name:text(fact.api)||text(fact.algorithm),algorithm:text(fact.algorithm),parameters:{api:text(fact.api),mode:text(fact.mode),keyBits:number(fact.keyBits),standardVersion:text(fact.standardVersion),basis:text(fact.basis)},source:source({pageId:'code-analysis',reportPath:`code-analysis.last.cryptoAssets[${index}]`,sha256:code.sha256,line:fact.line,currentness:code.currentness}),evidence:'已有代码分析器识别的实际调用或算法配置；未执行提交代码',confidence:['declared','observed','conditional'].includes(fact.confidence)?fact.confidence:'reported',verification:{runtime:'not-evaluated',device:'not-evaluated',trust:'not-evaluated'},unknown:Array.isArray(fact.unknown)?fact.unknown.filter(v=>typeof v==='string'):['运行时配置、实际设备和完整调用路径未确认']});
    }
    return {schema:VERSION,generatedAt:new Date().toISOString(),scope:'仅当前打开页面中已取得的证书、协议和代码事实；不是全机或全网扫描，不代表完整 CBOM 标准或认证。',statistics:{assets:assets.length,certificates:assets.filter(a=>a.category==='certificate').length,protocols:assets.filter(a=>a.category==='protocol').length,code:assets.filter(a=>a.category==='code').length,unidentified:skipped.length},assets,unidentified:skipped,limitations:['不导出私钥、口令、会话密钥、原文、签名或原始代码','相同算法在不同会话或源码位置保留独立来源，不推断为同一实际设备','来源 currentness 为 unknown 或 historical 时，不能当作当前输入的最新结果']};
  }
  function validate(record) {
    const keys=(value,allowed)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).every(k=>allowed.includes(k));
    const stringList=value=>Array.isArray(value)&&value.length<=100&&value.every(v=>typeof v==='string'&&v.length<=10000);
    const checkSource=value=>keys(value,['pageId','reportPath','fileName','sha256','sessionId','frame','line','currentness'])&&['unknown','current','historical'].includes(value.currentness);
    if(!keys(record,['schema','generatedAt','scope','statistics','assets','unidentified','limitations'])||record.schema!==VERSION||!Array.isArray(record.assets)||record.assets.length>MAX||!Array.isArray(record.unidentified)||record.unidentified.length>MAX||typeof record.generatedAt!=='string'||typeof record.scope!=='string'||!stringList(record.limitations))throw Error('密码资产清单存档无效。');
    const seen=new Set();
    for(const a of record.assets) {
      const parameterKeys=a.category==='certificate'?[...certificateFields,'publicKeyBits']:a.category==='protocol'?['protocol','cipherSuite','keyExchange','recordProtection','sourceAddress','sourcePort','destinationAddress','destinationPort']:['api','mode','keyBits','standardVersion','basis'];
      if(!keys(a,['id','category','name','algorithm','parameters','source','evidence','confidence','verification','unknown'])||!['certificate','protocol','code'].includes(a.category)||typeof a.id!=='string'||seen.has(a.id)||!checkSource(a.source)||!keys(a.parameters,parameterKeys)||!Object.values(a.parameters).every(v=>v===null||typeof v==='string'||Number.isSafeInteger(v))||!stringList(a.unknown)||!keys(a.verification,['structure','signature','chain','trust','runtime','device'])||a.verification.trust!=='not-evaluated'||typeof a.name!=='string'||!(a.algorithm===null||typeof a.algorithm==='string')||typeof a.evidence!=='string'||!['declared','reported','observed','conditional'].includes(a.confidence))throw Error('密码资产清单条目无效或包含未允许的材料字段。');
      seen.add(a.id);
    }
    const counts={assets:record.assets.length,certificates:record.assets.filter(a=>a.category==='certificate').length,protocols:record.assets.filter(a=>a.category==='protocol').length,code:record.assets.filter(a=>a.category==='code').length,unidentified:record.unidentified.length};
    if(!keys(record.statistics,Object.keys(counts))||Object.keys(counts).some(k=>record.statistics[k]!==counts[k])||record.unidentified.some(a=>!keys(a,['source','reason'])||!checkSource(a.source)||typeof a.reason!=='string'))throw Error('密码资产清单数量或来源无效。');
    return record;
  }
  // Quoting does not stop spreadsheet formula execution. Prefix dangerous cell
  // starts separately; JSON retains the exact declared text for evidence.
  const cell=v=>{let s=v===null||v===undefined?'':typeof v==='object'?JSON.stringify(v):String(v);if(/^[\s\u0000-\u001f]*[=+\-@]/.test(s))s="'"+s;return '"'+s.replaceAll('"','""')+'"';};
  function csv(record) {
    validate(record);
    const keys=['id','category','name','algorithm','parameters','source','confidence','verification','unknown'];
    return '\uFEFF'+[keys.map(cell).join(','),...record.assets.map(a=>keys.map(k=>cell(a[k])).join(','))].join('\r\n')+'\r\n';
  }
  scope.WorkspaceAssetInventory=Object.freeze({build,validate,csv,version:VERSION});
})(globalThis);
