/* PFX jobs and bounded, store-only ZIP output. No archive extraction. */
(function(scope){
  'use strict';
  const P=scope.WorkspacePfx,C=scope.WorkspaceCertificateConversion,enc=new TextEncoder();
  const check=(ok,message)=>{if(!ok)throw Error(message);};
  function wipe(files){for(const f of files){if(f.data instanceof Uint8Array)f.data.fill(0);f.data='';}}
  function zip(files){
    check(files.length>0&&files.length<=1024,'ZIP条目数超限。');const table=new Uint32Array(256);for(let i=0;i<256;i++){let c=i;for(let j=0;j<8;j++)c=(c&1)?0xedb88320^(c>>>1):c>>>1;table[i]=c;}
    const local=[],central=[],names=new Set();let offset=0;
    for(const f of files){check(typeof f.name==='string'&&/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(f.name)&&!names.has(f.name),'ZIP文件名非法或重复。');names.add(f.name);const name=enc.encode(f.name),data=typeof f.data==='string'?enc.encode(f.data):f.data;check(data instanceof Uint8Array,'ZIP内容类型错误。');check(offset+data.length<96*1048576,'ZIP超过96 MiB。');let crc=0xffffffff;for(const b of data)crc=table[(crc^b)&255]^(crc>>>8);crc=(crc^0xffffffff)>>>0;
      const a=new Uint8Array(30+name.length),v=new DataView(a.buffer);v.setUint32(0,0x04034b50,true);v.setUint16(4,20,true);v.setUint16(6,0x800,true);v.setUint16(12,33,true);v.setUint32(14,crc,true);v.setUint32(18,data.length,true);v.setUint32(22,data.length,true);v.setUint16(26,name.length,true);a.set(name,30);local.push(a,data);
      const b=new Uint8Array(46+name.length),w=new DataView(b.buffer);w.setUint32(0,0x02014b50,true);w.setUint16(4,20,true);w.setUint16(6,20,true);w.setUint16(8,0x800,true);w.setUint16(14,33,true);w.setUint32(16,crc,true);w.setUint32(20,data.length,true);w.setUint32(24,data.length,true);w.setUint16(28,name.length,true);w.setUint32(42,offset,true);b.set(name,46);central.push(b);offset+=a.length+data.length;
    }
    const size=central.reduce((n,a)=>n+a.length,0),end=new Uint8Array(22),v=new DataView(end.buffer);v.setUint32(0,0x06054b50,true);v.setUint16(8,files.length,true);v.setUint16(10,files.length,true);v.setUint32(12,size,true);v.setUint32(16,offset,true);check(offset+size+22<=96*1048576,'ZIP总输出超过96 MiB。');const out=new Uint8Array(offset+size+22);let at=0;for(const p of [...local,...central,end]){out.set(p,at);at+=p.length;}return out;
  }
  async function execute(request,control={}){
    check(request&&['pfx-open','pfx-pack'].includes(request.action),'PFX动作未支持。');
    const {action,sources:providedSources,password='',privacyPassword=password,inputFormat='auto',outputFormat='pem',encryptKeys=false,allowNoMac=false,matchKeys=true,rounds=200000}=request;
    check(typeof password==='string'&&typeof privacyPassword==='string','口令类型错误。');
    check([encryptKeys,allowNoMac,matchKeys].every(x=>typeof x==='boolean'),'PFX选项须为布尔值。');
    check(['auto','pem','hex','base64'].includes(inputFormat)&&['pem','der','hex','base64'].includes(outputFormat),'输入/输出表示未支持。');
    check(Array.isArray(providedSources)&&providedSources.length>0&&providedSources.length<=32,'每批最多32个文件。');let inputBytes=0;
    for(const source of providedSources){check(source&&(typeof source.data==='string'||source.data instanceof Uint8Array),'源材料类型错误。');check(source.name==null||typeof source.name==='string'&&source.name.length<=512,'文件名过长。');check(source.data.length>0&&source.data.length<=P.LIMITS.input,'单个源材料超过16 MiB或为空。');inputBytes+=typeof source.data==='string'?enc.encode(source.data).length:source.data.length;}check(inputBytes>0&&inputBytes<=P.LIMITS.input,'本批输入须为1字节至16 MiB。');
    // Snapshot the entire batch before opening the first source. Later sources
    // and their names cannot change while an earlier KDF/verification awaits.
    const sources=providedSources.map(s=>({name:s.name,data:typeof s.data==='string'?s.data:new Uint8Array(s.data)}));
    const files=[],summaries=[],materials=[],sourceRecords=[];let entriesCount=0,totalOut=0,totalEvidence=0;
    function active(){if(control.cancelled?.()){const e=Error('PFX任务已取消。');e.name='AbortError';throw e;}}
    // Source evidence has its own bounded allowance. Do not make a formerly
    // accepted 16 MiB conversion fail just because provenance is now included.
    function add(file,evidence=false){const n=typeof file.data==='string'?enc.encode(file.data).length:file.data.length;
      if(evidence){totalEvidence+=n;check(totalEvidence<=64*1048576,'本批举证记录超过64 MiB。');}
      else{totalOut+=n;check(totalOut<=16*1048576,'本批文件输出超过16 MiB（举证记录和ZIP另计），请缩小批次。');}files.push(file);}
    try{
      if(action==='pfx-open')for(let i=0;i<sources.length;i++){
        active();const source=sources[i];let data=source.data;
        if(['hex','base64'].includes(inputFormat)){const text=C.decodeTextFile(data);data=inputFormat==='hex'?C.unhex(text):C.unbase64(text);}else check(inputFormat==='auto'&&data instanceof Uint8Array,'PFX请上传二进制文件或明确选择Hex/Base64；不猜测文本。');
        const original=C.sourceEvidence(source.data,{id:`source-${i+1}`,name:source.name,format:inputFormat});
        const result=await P.open(data,password,{privacyPassword,allowNoMac,...control},control.backend);
        try{
          entriesCount+=result.entries.length;check(entriesCount<=256,'本批累计提取对象超过256项。');const pairs=matchKeys?await P.matchKeys(result.entries,undefined,control):[];
          const records=C.sourceEvidence(source.data,{id:original.id,name:source.name,format:inputFormat},result.entries);
          const outputRecords=[],entries=[];for(let j=0;j<result.entries.length;j++){active();const e=result.entries[j],format=e.kind==='opaque-bag'&&outputFormat==='pem'?'der':outputFormat,name=`pfx-${i+1}-object-${j+1}.${e.kind==='opaque-bag'?'opaque-bag.':''}${{pem:'pem',der:'der',hex:'hex',base64:'b64'}[format]}`;
            const data=format==='pem'?C.pem(e.der):format==='hex'?C.hex(e.der):format==='base64'?C.base64(e.der):new Uint8Array(e.der);add({name,data,privateMaterial:['private-key','opaque-bag'].includes(e.kind)});outputRecords.push(C.outputEvidence(name,e.kind,data,[records.objects[j].id],{format,operation:action,path:e.path,decodedBytes:e.der}));entries.push({file:name,path:e.path,kind:e.kind,attributes:e.attributes,protected:e.protected,...(e.opaque?{opaque:true,bagOid:e.bagOid}: {})});
          }
          const metadata={schema:'oct.pfx-extraction.v1',provenance:C.provenance(action,[{...records,representation:original.representation}],outputRecords),source:source.name||`输入${i+1}`,integrity:result.integrity,empty:result.empty,compatibility:result.compatibility,entries,containers:result.containers,pairs,pairCheckRequested:matchKeys,trust:'not-evaluated',notice:'localKeyId只是原容器属性，实际公私钥匹配另列；没有进行证书签名、链或吊销/信任验证。属性以原DER另存，不是原样重打包。'};
          add({name:`pfx-${i+1}-metadata.json`,data:JSON.stringify(metadata,null,2),privateMaterial:true},true);summaries.push({source:i+1,integrity:result.integrity.status,objects:result.entries.length,empty:result.empty,compatibility:result.compatibility,pairs});
        }finally{result.entries.forEach(e=>e.der.fill(0));}
      }else{
        for(const [i,source] of sources.entries()){active();const imported=C.importData(source.data,inputFormat);sourceRecords.push(C.sourceEvidence(source.data,{id:`source-${i+1}`,name:source.name,format:inputFormat},imported));materials.push(...imported.map(e=>e.der));check(materials.length<=256,'本批打包对象超过256项。');}
        const result=await P.seal(materials,password,{...control,encryptKeys,rounds,matchKeys,privacyPassword},control.backend);active();add({name:'converted.p12',data:result.der,privateMaterial:materials.some(d=>C.describe(d).kind.includes('private'))});
        add({name:'pfx-pack-metadata.json',privateMaterial:true,data:JSON.stringify({schema:'oct.pfx-pack.v1',provenance:C.provenance(action,sourceRecords,[C.outputEvidence('converted.p12','pfx',result.der,sourceRecords.flatMap(s=>s.objects.map(o=>o.id)),{operation:action,format:'der'})]),objects:materials.length,encryptedPrivateKeys:result.encryptedPrivateKeys,mac:'SHA-256',pairs:result.pairs,pairCheckRequested:matchKeys,trust:'not-evaluated',notice:'新容器打包，不沿用源库用途策略；证书仅按公钥关联，不代表链已验证。'},null,2)},true);summaries.push({source:1,integrity:'created',objects:materials.length,pairs:result.pairs,encryptedPrivateKeys:result.encryptedPrivateKeys});
      }
      active();const archive=zip(files);active();return {files,archive,summaries,privateMaterial:files.some(f=>f.privateMaterial)};
    }catch(e){wipe(files);throw e;}finally{materials.forEach(a=>a.fill(0));sources.forEach(s=>{if(s.data instanceof Uint8Array)s.data.fill(0);});}
  }
  scope.WorkspacePfxJobs=Object.freeze({execute,zip,wipe});
})(globalThis);
