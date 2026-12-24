/* Workspace adapters store data, never executable DOM or callbacks. */
(() => {
  'use strict';
  const adapters = new Map();
  const transientAttribute = name => /installed|bound|ready|revision|initialized|error|invalid|dirty|loading|busy/.test(name) || ['data-operation-locked','data-file-read-locked'].includes(name);
  const details = root => [...root.querySelectorAll('details')].filter(e => !e.classList.contains('wp-operation-detail'));
  const controls = root => [...root.querySelectorAll('input,textarea,select')].filter(e => !['button','submit','reset','image'].includes(e.type));
  function descriptors(root) {
    const counts = new Map();
    return controls(root).map(e => {
      const owner = e.closest('[data-field-id],[data-option-id]');
      const scope = owner ? `${owner.hasAttribute('data-field-id')?'field':'option'}:${owner.dataset.fieldId || owner.dataset.optionId}` : '';
      const attrs = [...e.attributes].filter(a => a.name.startsWith('data-') && !transientAttribute(a.name)).map(a => [a.name,a.value]).sort();
      const base = JSON.stringify([scope,e.tagName,e.type || '',e.name || '',e.id || '',attrs]);
      const ordinal = counts.get(base) || 0; counts.set(base,ordinal+1);
      return {e,key:`${base}:${ordinal}`,tag:e.tagName,type:e.type || ''};
    });
  }
  function capture(root) {
    if (!root) return {version:1,controls:[],details:[]};
    return {version:1,controls:descriptors(root).map(({e,key,tag,type}) => ({
      key,tag,type,value:type==='file'?'':e.value,checked:!!e.checked,
      selected:tag==='SELECT'?[...e.options].map((o,i)=>o.selected?i:-1).filter(i=>i>=0):[],
      files:type==='file'?[...e.files]:[]
    })),details:details(root).map((e,i)=>({index:i,open:e.open}))};
  }
  function validate(data) {
    if (!data || data.version!==1 || !Array.isArray(data.controls) || data.controls.length>100000 || !Array.isArray(data.details)) throw new Error('工作区表单数据无效');
    const keys = new Set();
    for (const c of data.controls) {
      if (!c || typeof c.key!=='string' || keys.has(c.key) || !['INPUT','TEXTAREA','SELECT'].includes(c.tag) || typeof c.type!=='string' || typeof c.value!=='string' || typeof c.checked!=='boolean' || !Array.isArray(c.selected) || !c.selected.every(i=>Number.isSafeInteger(i)&&i>=0) || !Array.isArray(c.files) || !c.files.every(f=>f instanceof File)) throw new Error('工作区控件数据无效');
      keys.add(c.key);
    }
    if (!data.details.every(d=>d&&Number.isSafeInteger(d.index)&&d.index>=0&&typeof d.open==='boolean')) throw new Error('工作区展开状态无效');
    return true;
  }
  function normalizedKey(key) {
    const split=key.lastIndexOf(':'),ordinal=key.slice(split+1);
    if(split<0||!/^\d+$/.test(ordinal))return key;
    try {
      const parts=JSON.parse(key.slice(0,split));
      if(!Array.isArray(parts)||parts.length!==6||!parts.slice(0,5).every(p=>typeof p==='string')||!Array.isArray(parts[5])||!parts[5].every(a=>Array.isArray(a)&&a.length===2&&a.every(v=>typeof v==='string')))return key;
      parts[5]=parts[5].filter(([name])=>!transientAttribute(name));
      return JSON.stringify(parts)+':'+ordinal;
    }catch{return key;}
  }
  function normalize(data) {
    validate(data);const grouped=new Map();
    for(const control of data.controls){const key=normalizedKey(control.key);if(!grouped.has(key))grouped.set(key,[]);grouped.get(key).push(control);}
    const normalized=[];
    for(const [key,items]of grouped){
      // Legacy archives retained both locked and ordinary keys for one control.
      // The ordinary key is the current control; a lock-only key is a stale
      // execution view and must never be queued to overwrite a later user edit.
      const ordinary=items.find(c=>c.key===key),chosen=ordinary||items[0];
      if(!ordinary&&items.length>1&&items.some(c=>c.tag!==chosen.tag||c.type!==chosen.type||c.value!==chosen.value||c.checked!==chosen.checked||JSON.stringify(c.selected)!==JSON.stringify(chosen.selected)||c.files.length!==chosen.files.length||c.files.some((file,i)=>file!==chosen.files[i])))throw new Error('工作区旧控件存在冲突的临时锁定记录，未猜测应恢复哪份输入。');
      normalized.push({...chosen,key});
    }
    return {...data,controls:normalized};
  }
  function restore(root,data) {
    data=normalize(data); if (!root) return data;
    const saved = new Map(data.controls.map(c=>[c.key,c]));
    for (const {e,key,tag,type} of descriptors(root)) {
      const c=saved.get(key); if (!c || c.tag!==tag || c.type!==type) continue;
      if (type==='file') { const transfer=new DataTransfer(); for (const file of c.files) transfer.items.add(file); e.files=transfer.files; }
      else if (tag==='SELECT') { for (let i=0;i<e.options.length;i++) e.options[i].selected=c.selected.includes(i); }
      else { e.value=c.value; if (type==='checkbox'||type==='radio') e.checked=c.checked; }
      saved.delete(key);
    }
    const nodes=details(root); for (const d of data.details) if(nodes[d.index]) nodes[d.index].open=d.open;
    return {version:1,controls:[...saved.values()],details:[]};
  }
  globalThis.WorkspaceSessionRegistry = {
    restoring:false,
    register(id,adapter) { if(typeof id!=='string'||!id||adapters.has(id)||!adapter||!['capture','validate','restore'].every(k=>typeof adapter[k]==='function')) throw new Error(`工作区适配器无效或重复：${id}`); adapters.set(id,adapter); },
    entries:()=>[...adapters.entries()],
    forms:Object.freeze({capture,validate,normalize,restore})
  };
})();
