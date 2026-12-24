/* Local-only image import. Pinned Tesseract.js 6 Worker message adapter.
   Image bytes stay in this browser. OCR output is code text, never executed. */
(() => {
  'use strict';
  const root=globalThis,MAX_PIXELS=32000000,MAX_TEXT=131072;
  const assetBase=typeof document!=='undefined'?new URL('./vendor/code-ocr/',document.currentScript?.src||document.baseURI).href:'';
  const isImage=file=>!!file&&(/^(?:image\/(?:png|jpeg|webp|bmp|x-ms-bmp))$/i.test(file.type)||(!file.type&&/\.(?:png|jpe?g|webp|bmp)$/i.test(file.name||'')));
  function clipboardImages(data){const out=[];for(const item of Array.from(data?.items||[])){if(item.kind==='file'){const f=item.getAsFile();if(isImage(f))out.push(f);}}return out;}
  function textFromResult(data){
    // Preserve operators verbatim. Recover only leading monospace indentation from geometry.
    const lines=(data.blocks||[]).flatMap(b=>(b.paragraphs||[]).flatMap(p=>p.lines||[]));
    if(!lines.length)return String(data.text||'').replace(/\r\n?/g,'\n').trimEnd();
    const widths=lines.flatMap(l=>(l.words||[]).filter(w=>/^[\x21-\x7e]{3,}$/.test(w.text||'')&&w.bbox).map(w=>(w.bbox.x1-w.bbox.x0)/w.text.length)).filter(w=>w>2).sort((a,b)=>a-b);
    const origin=Math.min(...lines.filter(l=>l.bbox).map(l=>l.bbox.x0)),unit=widths[Math.floor(widths.length/2)];
    return lines.map(l=>{const indent=unit&&l.bbox?Math.max(0,Math.min(120,Math.round((l.bbox.x0-origin)/unit))):0;return ' '.repeat(indent)+String(l.text||'').trim();}).join('\n').trimEnd();
  }
  function reviewLines(data){return (data.blocks||[]).flatMap(b=>(b.paragraphs||[]).flatMap(p=>p.lines||[])).flatMap((l,i)=>(l.words||[]).some(w=>Number.isFinite(w.confidence)&&w.confidence<75)?[i+1]:[]);}
  function appendCode(source,text){const content=String(text).replace(/\r\n?/g,'\n').trimEnd();if(!content.trim())throw Error('没有识别到文字，请使用清晰的代码截图。');const value=source+(source&&!source.endsWith('\n')?'\n':'')+(source?'\n':'')+content;if(value.length>MAX_TEXT)throw Error('识别后的代码超过编辑区预算，请分段截图分析；原代码未改变。');return value;}
  async function prepare(file,check){
    if(!isImage(file))throw Error('请选择 PNG、JPEG、WebP 或 BMP 代码图片。');
    let bitmap;try{bitmap=await createImageBitmap(file);}catch{throw Error('图片无法解码，请重新截图或转换为 PNG/JPEG。');}
    try{
      check();const {width,height}=bitmap;if(!width||!height||width*height>MAX_PIXELS)throw Error('图片像素过大，请裁剪到代码区域后重试（最多3200万像素）。');
      const scale=Math.min(1,4096/width,12000/height,Math.sqrt(12000000/(width*height))),canvas=document.createElement('canvas');
      canvas.width=Math.max(1,Math.round(width*scale));canvas.height=Math.max(1,Math.round(height*scale));
      const ctx=canvas.getContext('2d',{willReadFrequently:true});ctx.fillStyle='#fff';ctx.fillRect(0,0,canvas.width,canvas.height);ctx.drawImage(bitmap,0,0,canvas.width,canvas.height);
      const pixels=ctx.getImageData(0,0,canvas.width,canvas.height),samples=[];
      for(let i=0;i<pixels.data.length;i+=256)samples.push(.299*pixels.data[i]+.587*pixels.data[i+1]+.114*pixels.data[i+2]);samples.sort((a,b)=>a-b);
      const dark=samples[Math.floor(samples.length*.6)]<128;
      for(let i=0;i<pixels.data.length;i+=4){const gray=.299*pixels.data[i]+.587*pixels.data[i+1]+.114*pixels.data[i+2],value=dark?255-gray:gray;pixels.data[i]=pixels.data[i+1]=pixels.data[i+2]=value;}
      ctx.putImageData(pixels,0,0);
      // Code-sized glyphs, not image width, determine useful upscaling. Doubling already
      // large text made underscores disappear in real OCR; never rewrite guessed tokens.
      const bands=[];let band=0;
      for(let y=0;y<canvas.height;y++){let ink=0;for(let x=0;x<canvas.width;x++)if(pixels.data[(y*canvas.width+x)*4]<160)ink++;if(ink>=Math.max(3,canvas.width*.002))band++;else if(band){if(band>=5&&band<=80)bands.push(band);band=0;}}
      bands.sort((a,b)=>a-b);const glyph=bands[Math.floor(bands.length/2)],factor=bands.length>=2?Math.min(2.5,24/glyph,4096/canvas.width,12000/canvas.height,Math.sqrt(12000000/(canvas.width*canvas.height))):1;
      let output=canvas;if(factor>1.2||factor<.85){output=document.createElement('canvas');output.width=Math.max(1,Math.round(canvas.width*factor));output.height=Math.max(1,Math.round(canvas.height*factor));output.getContext('2d').drawImage(canvas,0,0,output.width,output.height);}
      check();const blob=await new Promise((resolve,reject)=>output.toBlob(b=>b?resolve(b):reject(Error('无法读取图片像素。')),'image/png'));check();
      return new Uint8Array(await blob.arrayBuffer());
    }finally{bitmap.close();}
  }
  function start(files,{onProgress=()=>{}}={}){
    files=Array.from(files||[]);let worker=null,pending=null,sequence=0,cancelled=false,deadline=null,messageError=null;
    const aborted=()=>new DOMException('图片识别已停止','AbortError');
    const check=()=>{if(cancelled)throw aborted();};
    const close=()=>{if(worker){worker.onmessage=null;worker.onerror=null;if(messageError)worker.removeEventListener('messageerror',messageError);worker.terminate();}worker=null;clearTimeout(deadline);deadline=null;};
    const fail=e=>{const p=pending;pending=null;p?.reject(e);close();};
    const cancel=()=>{cancelled=true;fail(aborted());};
    const call=(action,payload)=>new Promise((resolve,reject)=>{
      check();const jobId=String(++sequence);pending={jobId,resolve,reject};
      deadline=setTimeout(()=>fail(Error('图片识别超时，请裁剪到代码区域后重试。')),120000);
      try{worker.postMessage({workerId:'code-ocr',jobId,action,payload});}catch(error){fail(error);}
    });
    const promise=(async()=>{
      try{
        if(!files.length)throw Error('请先选择或粘贴代码图片。');if(files.some(f=>!isImage(f)))throw Error('请选择 PNG、JPEG、WebP 或 BMP 代码图片。');
        check();worker=new Worker(assetBase+'worker.min.js');
        worker.onerror=event=>{event.preventDefault();fail(Error('本地图片识别资源加载失败，请检查工具箱资源是否完整。'));};
        messageError=()=>fail(Error('本地识别线程结果无法反序列化，未采用本次识别结果。'));
        worker.addEventListener('messageerror',messageError);
        worker.onmessage=({data:m})=>{
          if(!pending||!m||m.jobId!==pending.jobId||cancelled)return;
          if(m.status==='progress'){
            try{if(!m.data||typeof m.data!=='object')throw Error('图片识别进度结构错误。');onProgress({stage:m.data.status,progress:m.data.progress});}catch(error){fail(error);}return;
          }
          const p=pending;pending=null;clearTimeout(deadline);deadline=null;
          if(m.status==='resolve')p.resolve(m.data);else p.reject(Error('图片识别失败：'+String(m.data)));
        };
        await call('load',{options:{lstmOnly:true,corePath:assetBase,logging:false}});check();
        await call('loadLanguage',{langs:['eng','chi_sim'],options:{langPath:assetBase.replace(/\/$/,''),gzip:true,cacheMethod:'none',lstmOnly:true}});check();
        await call('initialize',{langs:['eng','chi_sim'],oem:1,config:{load_system_dawg:'0',load_freq_dawg:'0',load_punc_dawg:'0',load_number_dawg:'0'}});check();
        await call('setParameters',{params:{tessedit_pageseg_mode:'6',preserve_interword_spaces:'1',user_defined_dpi:'300'}});
        const results=[];
        for(let i=0;i<files.length;i++){
          check();onProgress({stage:'image',index:i+1,total:files.length,progress:0});const bytes=await prepare(files[i],check);check();
          const data=await call('recognize',{image:bytes,options:{},output:{text:true,blocks:true}});check();
          const text=textFromResult(data);if(!text.trim())throw Error('第'+(i+1)+'张图片未识别到文字，原代码未改变。');
          results.push({name:files[i].name||'粘贴图片',text,confidence:data.confidence,reviewLines:reviewLines(data)});
          if(results.reduce((n,r)=>n+r.text.length,0)+2*(results.length-1)>MAX_TEXT)throw Error('识别代码过长，请分段截图分析。');
        }
        return {text:results.map(r=>r.text).join('\n\n'),images:results};
      }finally{close();}
    })();
    return Object.freeze({promise,cancel});
  }
  root.WorkspaceCodeOcr=Object.freeze({version:'20260919-f1',isImage,clipboardImages,textFromResult,reviewLines,appendCode,start});
})();
