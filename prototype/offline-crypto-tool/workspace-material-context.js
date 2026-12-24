/* Explicit material provenance and lossless views. This is not a crypto or
 * certificate validator. TLS roles follow RFC 8446 section 7, not byte length. */
((scope) => {
  'use strict';
  const MAX_BYTES = 2_000_000;
  const blobs = new WeakMap(); let fields = new WeakMap();
  const bindings = new Map();
  const bindingKey = field => { const pageId=field?.closest?.('.tool-page')?.dataset?.toolId, fieldId=field?.dataset?.fieldId; return pageId && fieldId ? `${pageId}:${fieldId}` : null; };
  const fail = (message, code = 'MATERIAL_INVALID') => { throw Object.assign(Error(message), { code }); };
  const roleLabels = Object.freeze({
    'client-random':'客户端随机数','server-random':'服务端随机数',
    'premaster-secret':'Pre-Master Secret','master-secret':'TLS 1.0–1.2 Master Secret',
    'handshake-secret':'TLS 1.3 Handshake Secret','tls13-master-secret':'TLS 1.3 Master Secret',
    'traffic-secret':'TLS 1.3 Traffic Secret','exporter-master-secret':'TLS 1.3 Exporter Master Secret',
    'key-iv-pair':'Key || IV','key-block':'双向 Key Block','exported-key':'Exporter 输出',
    'message':'原文','signature':'签名值','ciphertext':'密文','symmetric-key':'对称密钥',
    'iv':'IV / Nonce','aad':'附加鉴别数据','public-key':'公钥','private-key':'私钥',
    'certificate':'证书','root-certificate':'根证书','issuer-certificate':'签发者证书','leaf-certificate':'叶证书',
    'unspecified':'用途未标明'
  });
  function formatName(value) {
    const f = String(value || '').trim().toLowerCase();
    if (/^(hex|base16|十六进制)$/.test(f)) return 'hex';
    if (/^(utf-?8|text|字符串|文本)$/.test(f)) return 'utf8';
    if (/^base64url$/.test(f)) return 'base64url';
    if (/^base64$/.test(f)) return 'base64';
    if (f === 'pem') return 'pem';
    return null;
  }
  function bytesCopy(value) {
    if (!(value instanceof Uint8Array) || value.length > MAX_BYTES) fail('材料须为不超过2,000,000字节的数据。');
    return new Uint8Array(value);
  }
  function decoder(text, format) {
    const f = formatName(format);
    if (!f || typeof text !== 'string') fail('材料编码不明确，未猜测或转换。');
    if (text.length > MAX_BYTES) fail('材料文本超过2,000,000字符，未截断内容。');
    if (!scope.WorkspaceByteComparison) fail('字节解码模块未加载。');
    if (f !== 'pem') return bytesCopy(scope.WorkspaceByteComparison.decode(text, f, '材料'));
    // Exactly one ordinary block; do not strip encrypted PEM headers or invent
    // a label. Multi-block/legacy PEM remains exact text in the transfer tray.
    const m = /^\s*-----BEGIN ([A-Z0-9][A-Z0-9 .#/_+-]{0,79})-----\s*([A-Za-z0-9+/=\r\n\t ]+)\s*-----END \1-----\s*$/.exec(text);
    if (!m) fail('仅支持单个普通PEM块的字节视图；复合或传统加密PEM保持原表示。', 'PEM_TEXT_ONLY');
    return bytesCopy(scope.WorkspaceByteComparison.decode(m[2], 'base64', 'PEM材料'));
  }
  function encode(value, format) {
    const a = bytesCopy(value), f = formatName(format);
    if (f === 'hex') return Array.from(a, n => n.toString(16).padStart(2, '0')).join('');
    if (f === 'base64' || f === 'base64url') {
      let s = ''; for (let i = 0; i < a.length; i += 32768) s += String.fromCharCode(...a.subarray(i, i + 32768));
      const b = btoa(s); return f === 'base64' ? b : b.replaceAll('+','-').replaceAll('/','_').replace(/=+$/, '');
    }
    if (f === 'utf8') {
      try { return new TextDecoder('utf-8', {fatal:true, ignoreBOM:true}).decode(a); }
      catch { fail('字节不能无损表示为UTF-8，原材料未改变。', 'LOSSY_TEXT'); }
    }
    fail('不自动生成PEM标签或猜测材料格式。');
  }
  const stringKeys = ['protocol','suite','algorithm','connectionId','direction','stage','epoch','recordId','sourceName'];
  function context(value = {}) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) fail('材料上下文无效。');
    const out = {};
    for (const k of stringKeys) if (value[k] != null && value[k] !== '') {
      if (typeof value[k] !== 'string' && !(typeof value[k] === 'number' && Number.isSafeInteger(value[k]) && value[k] >= 0)) fail(`上下文${k}必须为文本或非负整数。`);
      const v = String(value[k]); if (v.length > 256 || /[\x00-\x1f]/.test(v)) fail(`上下文${k}过长或含控制字符。`);
      out[k] = v;
    }
    if (value.frame != null) {
      if (!Number.isSafeInteger(value.frame) || value.frame < 0) fail('帧号必须为非负整数。'); out.frame = value.frame;
    }
    return Object.freeze(out);
  }
  function tlsRole(fieldId, options = {}, output = false) {
    const protocol = options.protocolVersion || 'TLS 1.2', is13 = protocol === 'TLS 1.3';
    const operation = options.deriveType || '生成主密钥';
    if (fieldId === 'clientRandom') return 'client-random';
    if (fieldId === 'serverRandom') return 'server-random';
    if (fieldId === 'context') return 'message';
    if (fieldId === 'secret' && !output) return is13 ? operation === '生成主密钥' ? 'handshake-secret' : operation === '生成Key Block' ? 'traffic-secret' : 'exporter-master-secret' : operation === '生成主密钥' ? 'premaster-secret' : 'master-secret';
    if (fieldId === 'result' || output) return operation === '生成主密钥' ? is13 ? 'tls13-master-secret' : 'master-secret' : operation === '生成Key Block' ? is13 ? 'key-iv-pair' : 'key-block' : 'exported-key';
    return 'unspecified';
  }
  function fieldContract(pageId, fieldId, options = {}) {
    if (pageId === 'tls-key' && ['clientRandom','serverRandom','secret','context','result'].includes(fieldId)) {
      const role = tlsRole(fieldId, options), is13 = options.protocolVersion === 'TLS 1.3';
      const n = /SHA384/i.test(options.cipherSuite || '') ? 48 : 32;
      return Object.freeze({kind:'bytes', role, bytes: ['client-random','server-random'].includes(role) ? 32 : fieldId === 'secret' ? is13 ? n : role === 'master-secret' ? 48 : null : null,
        context:context({protocol:options.protocolVersion || 'TLS 1.2', suite:options.cipherSuite}), unit:'字节'});
    }
    return null;
  }
  function validate(value, contract, fieldId = '') {
    const a = bytesCopy(value);
    if (contract?.bytes != null && a.length !== contract.bytes) fail(`${fieldId || '目标字段'}需要${contract.bytes}字节，当前为${a.length}字节。`, 'FIELD_LENGTH');
    return a;
  }
  function create({value = '', format, raw, role = 'unspecified', provenance = {}, ...display}) {
    if (!Object.hasOwn(roleLabels, role)) fail('材料角色未定义，不能按标签猜测。');
    const a = raw === undefined ? decoder(value,format) : bytesCopy(raw);
    const record = Object.freeze({...display, value, format, role, byteLength:a.length, provenance:context(provenance)});
    blobs.set(record,a); return record;
  }
  function read(record) {
    const a = blobs.get(record); if (!a) fail('原始材料已释放或不是本会话创建的材料。'); return new Uint8Array(a);
  }
  function view(record, format) {
    if (formatName(format) === 'pem' && formatName(record.format) === 'pem') {
      const original = decoder(record.value, record.format), raw = read(record);
      if (original.length !== raw.length || !original.every((v,i) => v === raw[i])) fail('PEM视图与保留字节不一致，未使用旧文本。');
      return record.value;
    }
    return encode(read(record),format);
  }
  function release(record) { blobs.delete(record); }
  function bind(field, record, value, format) {
    if (!field || typeof field !== 'object') fail('字段对象无效。');
    const a = decoder(value,format), b = read(record);
    if (a.length !== b.length || !a.every((v,i) => v === b[i])) fail('字段显示与材料字节不一致，未记录错误来源。');
    const retained = create({...record, raw:b}), saved={record:retained,value,format}; fields.set(field,saved);
    const key=bindingKey(field); if(key)bindings.set(key,saved);
  }
  function bound(field, value, format) {
    const saved = fields.get(field); if (!saved) return null;
    if (saved.value === value && formatName(saved.format) === formatName(format)) return saved.record;
    try {
      const a=decoder(value,format), b=read(saved.record);
      if (a.length===b.length && a.every((x,i)=>x===b[i])) return saved.record;
    } catch {}
    clearBinding(field); return null;
  }
  function clearBinding(field) { fields.delete(field); const key=bindingKey(field); if(key)bindings.delete(key); }
  function serialize(record) { return {record:{...record,provenance:{...record.provenance}},raw:read(record)}; }
  function validateSaved(saved) {
    if(!saved || !saved.record || typeof saved.record.value!=='string' || typeof saved.record.format!=='string' || !Object.hasOwn(roleLabels,saved.record.role))fail('工作区材料记录无效。');
    const raw=bytesCopy(saved.raw); if(saved.record.byteLength!==raw.length)fail('工作区材料字节长度不匹配。'); context(saved.record.provenance);
  }
  function rehydrate(saved) { validateSaved(saved); return create({...saved.record,raw:saved.raw}); }
  function transferCheck(record, target = {}) {
    const a = read(record), spec = target.contract;
    validate(a,spec,target.fieldId);
    if (spec?.role && record.role !== 'unspecified' && record.role !== spec.role) fail(`材料用途“${roleLabels[record.role]}”与目标“${roleLabels[spec.role] || spec.role}”不一致。`, 'ROLE_MISMATCH');
    const p = record.provenance, declared = context(spec?.context || {}), supplied = context(target.provenance || {});
    const keys = ['protocol','suite','algorithm','connectionId','direction','stage','epoch'];
    // Extra target context may supplement, never overwrite a field contract.
    const contradictory = keys.filter(k => declared[k] && supplied[k] && declared[k] !== supplied[k]);
    if (contradictory.length) fail('目标参数与补充上下文冲突：'+contradictory.join('、')+'；未覆盖字段约束。','CONTEXT_MISMATCH');
    const t = context({...supplied,...declared}), conflicts=[];
    for (const k of keys) if (p[k] && t[k] && p[k] !== t[k]) conflicts.push(k);
    if (conflicts.length) fail('材料上下文不一致：'+conflicts.join('、')+'；未写入或改变参数。','CONTEXT_MISMATCH');
    return Object.freeze({byteLength:a.length,role:record.role,provenance:p,
      roleChecked:Boolean(spec?.role && record.role !== 'unspecified'),
      scope:!spec?.role || record.role==='unspecified'?'未作用途一致性结论；只核对可用的编码、长度和上下文':'已核对材料用途与双方已提供的上下文'});
  }
  scope.WorkspaceMaterialContext = Object.freeze({MAX_BYTES,roleLabels,formatName,decode:decoder,encode,context,tlsRole,fieldContract,validate,create,read,view,release,bind,bound,clearBinding,transferCheck,serialize,rehydrate,validateSaved});
  scope.WorkspaceSessionRegistry?.register('material-context', {
    capture({pageIds}={}) { const selected=pageIds&&new Set(pageIds); return {version:1,bindings:[...bindings].filter(([key])=>!selected||selected.has(key.split(':')[0])).map(([key,s])=>({key,value:s.value,format:s.format,material:serialize(s.record)}))}; },
    validate(data) { if(data?.version!==1||!Array.isArray(data.bindings))fail('工作区材料绑定格式无效。'); const seen=new Set(); for(const s of data.bindings){if(!s||typeof s.key!=='string'||!s.key.includes(':')||seen.has(s.key)||typeof s.value!=='string'||typeof s.format!=='string')fail('工作区材料绑定无效。');seen.add(s.key);validateSaved(s.material);const a=decoder(s.value,s.format),b=s.material.raw;if(a.length!==b.length||!a.every((v,i)=>v===b[i]))fail('工作区字段与材料字节不一致。');} },
    restore(data) { fields=new WeakMap();bindings.clear();for(const s of data.bindings)bindings.set(s.key,{record:rehydrate(s.material),value:s.value,format:s.format}); },
    afterRender() { for(const field of document.querySelectorAll('.tool-page .field[data-field-id]')){const s=bindings.get(bindingKey(field));if(!s)continue;const wp=scope.WorkspaceProductivity,c=wp?.fieldControl(field);if(c&&c.value===s.value&&formatName(wp.fieldFormat(field))===formatName(s.format))fields.set(field,s);} }
  });
})(globalThis);
