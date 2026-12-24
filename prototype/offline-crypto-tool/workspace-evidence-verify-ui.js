/* Verification stays inside the existing correlation/session dialog. */
(() => {
  'use strict';
  const V = window.WorkspaceEvidenceVerify; if (!V || window.WorkspaceEvidenceVerifyUi) return;
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const names = { SM2: 'SM2 / SM3', SM9: 'SM9（签名主公钥＋用户标识）', 'RSASSA-PKCS1-v1_5': 'RSA PKCS#1 v1.5', 'RSA-PSS': 'RSA-PSS', ECDSA: 'ECDSA', Ed25519: 'Ed25519' };
  function backend(cancelled) {
    return {
      cancelled,
      digest: (hash, data) => { if (typeof computeHashDigestBytes !== 'function') throw Error('摘要原语未加载'); return computeHashDigestBytes(hash, data); },
      hmac: (hash, key, data) => { if (typeof hmacDigestBytes !== 'function') throw Error('HMAC原语未加载'); return hmacDigestBytes(hash, key, data); },
      sm2DecryptEnvelope({ciphertext,privateKey}) {
        const curve=EC_CURVES.SM2P256V1,d=scalarFromBytes(privateKey);
        if(d<=0n||d>=curveOrder(curve))throw Error('SM2私钥超出有效范围');
        let result;try{result=sm2Decrypt(ciphertext,d,curve);}catch(error){if(error.message==='SM2 密文 C3 校验失败。')return {verified:false};throw error;}
        if(result.format!=='C1C3C2')throw Error('密文未通过指定C1C3C2格式校验');
        return {verified:true,plaintext:result.message};
      },
      async sm2Verify({ message, rawSignature, publicKey, identity, prehashed, onDigest }) {
        if (typeof EC_CURVES === 'undefined' || !EC_CURVES.SM2P256V1 || typeof sm2VerifyDigest !== 'function' || typeof sm3Digest !== 'function' || typeof sm2Za !== 'function' || typeof parsePoint !== 'function') throw Error('现有SM2引擎未加载');
        const curve = EC_CURVES.SM2P256V1, point = parsePoint(V.hex(publicKey), '十六进制', curve);
        const signature = { r: BigInt('0x' + V.hex(rawSignature.subarray(0, 32))), s: BigInt('0x' + V.hex(rawSignature.subarray(32))) };
        // This protocol adapter has an explicit SM2/SM3 contract. The generic
        // page helper reads activeOption('hash'), which belongs to another UI.
        const e = prehashed ? message : sm3Digest(concatByteArrays([sm2Za(point, identity, curve), message]));
        onDigest?.(new Uint8Array(e));
        return await sm2VerifyDigest(e, signature, point, curve);
      },
      async sm9Verify({ message, signature, masterPublic, identity }) {
        if (typeof nativeCryptoEngineRequest !== 'function') throw Error('SM9原生引擎不可用');
        const r = await nativeCryptoEngineRequest({ command: 'sm9Verify', input: V.base64(message), signature: V.base64(signature), masterPublic: V.base64(masterPublic), identity: V.base64(identity) });
        if (typeof r?.verified !== 'boolean') throw Error('SM9引擎响应不完整'); return r.verified;
      }
    };
  }
  const sessionPanels=new Set();let pendingSessions=[];
  function validateSession(data){if(!data||data.version!==1||typeof data.status!=='string'||typeof data.currentContext!=='string'||typeof data.currentAlgorithm!=='string'||!Array.isArray(data.identities)||!data.bindings||typeof data.bindings!=='object'||(data.result!==null&&typeof data.result!=='object'))throw Error('材料核验存档无效。');globalThis.WorkspaceSessionRegistry.forms.validate(data.forms);for(const row of data.identities)if(!Array.isArray(row)||row.length!==2||typeof row[0]!=='string'||!row[1]||typeof row[1].value!=='string'||typeof row[1].format!=='string')throw Error('核验标识状态无效。');}
  function mount({ host, report, isCurrent = () => host.isConnected, onUpdate = () => {}, retainDetached = false }) {
    if (!host || host.querySelector('[data-ev-panel]')) return null;
    const panel = document.createElement('section'); panel.dataset.evPanel = ''; panel.className = 'evidence-verification protocol-evidence-section';
    const available = (Array.isArray(report.materials) ? report.materials : report.matches || []);
    const materialOptions = '<option value="">手动输入／明确选择保留材料</option>' + available.map(m => `<option value="${esc(m.id)}">${esc(m.id)} · ${esc((m.kinds || [m.kind]).join('/'))} · ${esc(m.byteLength)}字节 · ${(m.sourceIds || []).length}类来源${(m.sourceIds || []).length < 2 ? '（未跨源匹配）' : '（跨源匹配）'} · ${esc([...new Set((m.origins || m.occurrences || []).map(o => o.derivedRepresentation || o.encoding).filter(Boolean))].join('/'))}</option>`).join('');
    const field = (id, label, format = 'hex', pick = false) => `<label data-ev-field="${id}"><strong>${label}</strong>${pick ? `<select data-ev-material="${id}" aria-label="${label}来源">${materialOptions}</select>` : ''}<select data-ev-format="${id}" aria-label="${label}表示">${[['hex','Hex'],['base64','Base64'],['pem','PEM'],['utf8','UTF-8字符串']].map(([v,n]) => `<option value="${v}"${v===format?' selected':''}>${n}</option>`).join('')}</select><textarea data-ev-value="${id}" rows="3" spellcheck="false" aria-label="${label}"></textarea><span data-ev-length="${id}" class="cr-note"></span></label>`;
    panel.innerHTML = `<h3>签名与认证值核验</h3><p>明确选取材料和算法后执行。相同字节、签名值有效、证书可信和服务端接受登录分别判断。</p><div class="ev-grid"><label>核验场景<select data-ev-context><option value="message">原文签名</option><option value="tls13">TLS 1.3 CertificateVerify（输入转录摘要）</option><option value="ike-sign">IKEv2 AUTH 数字签名</option><option value="ike-psk">IKEv2 AUTH 预共享密钥</option></select></label><label data-ev-algorithm-label>签名算法<select data-ev-algorithm>${V.algorithms.map(a => `<option value="${a}">${names[a]}</option>`).join('')}</select></label><label>发送方<select data-ev-role><option value="client">客户端／IKE发起方</option><option value="server">服务端／IKE响应方</option></select></label><label data-ev-kind-label>输入语义<select data-ev-kind><option value="auto">自动识别消息 / e值</option><option value="message">原文（由算法按规范处理）</option><option value="sm2-e">SM2 e值（已有ZA||M摘要，不再哈希）</option></select></label><label data-ev-hash-label>签名摘要<select data-ev-hash>${['SHA-256','SHA-384','SHA-512','SHA-1','SM3'].map(x => `<option>${x}</option>`).join('')}</select></label><label data-ev-curve-label>ECDSA曲线<select data-ev-curve>${Object.keys(V.curves).map(x => `<option>${x}</option>`).join('')}</select></label><label data-ev-signature-label>SM2/ECDSA签名格式<select data-ev-signature-format><option value="auto">自动识别（保留候选并验签）</option><option value="der">DER SEQUENCE(r,s)</option><option value="raw">定长r||s</option></select></label><label data-ev-salt-label>PSS盐长度（字节）<input data-ev-salt type="number" min="0" max="1024" value="32"></label><label data-ev-prf-label>IKE PRF／TLS转录摘要<select data-ev-prf>${['SHA-256','SHA-384','SHA-512','SHA-1','SM3'].map(x => `<option>${x}</option>`).join('')}</select></label></div><div class="ev-grid">
      ${field('message','原文／TLS转录摘要','hex',true)}${field('signature','签名值／AUTH数据（不含载荷头及算法标识）','hex',true)}${field('key','签名者证书或SPKI；SM2可用点，SM9须主公钥DER','hex',true)}${field('identity','SM2 ID／SM9用户标识','utf8',true)}
      ${field('initial','本方IKE_SA_INIT原始完整报文（不含UDP及Non-ESP Marker）','hex',true)}${field('nonce','对方IKE_SA_INIT Nonce值','hex',true)}${field('id','本方ID载荷内容（含类型和保留字段，不含通用载荷头）','hex',true)}${field('skp','本方SK_pi或SK_pr')}${field('psk','预共享密钥PSK','utf8')}</div><div class="cr-actions"><button type="button" class="small-button" data-ev-run>执行核验</button><button type="button" class="small-button" data-ev-cancel disabled>取消核验</button><button type="button" class="small-button" data-ev-save disabled>导出本次核验</button></div><p data-ev-status role="status">尚未执行核验；来源和算法须明确选择。</p><pre data-ev-result></pre>`;
    panel.querySelector('h3').textContent='按材料核验签名或认证值';
    const grids=panel.querySelectorAll('.ev-grid');
    grids[0].before(Object.assign(document.createElement('p'),{className:'ev-step-heading',textContent:'1. 选择要核验的内容和算法'}));
    const materialStep=document.createElement('div');materialStep.className='ev-material-guide';materialStep.innerHTML='<p class="ev-step-heading">2. 填写对应材料</p><p data-ev-guide></p>';
    grids[1].before(materialStep);
    panel.querySelector('[data-ev-run]').textContent='3. 执行核验';
    host.append(panel);
    const q = s => panel.querySelector(s), value = id => q(`[data-ev-value="${id}"]`), format = id => q(`[data-ev-format="${id}"]`);
    q('[data-ev-context]').insertAdjacentHTML('beforeend','<option value="finished13">TLS 1.3 Finished</option><option value="finished12">TLS 1.2 Finished</option>');
    q('[data-ev-field="psk"]').insertAdjacentHTML('afterend',field('secret','Finished密钥','hex'));
    value('identity').value = '1234567812345678';
    let revision = 0, disposed = false, result = null, bindings = {}, currentContext = 'message', currentAlgorithm = 'SM2';
    const identities=new Map();
    // Value and selected representation are one piece of user material.
    // Empty is an explicit value, not a request to restore a default ID.
    const identityKey=(algorithm,context)=>JSON.stringify([algorithm,context]);
    function switchIdentity(algorithm,context){
      if(algorithm===currentAlgorithm&&context===currentContext)return;
      identities.set(identityKey(currentAlgorithm,currentContext),{value:value('identity').value,format:format('identity').value,materialId:q('[data-ev-material="identity"]').value,binding:bindings.identity?structuredClone(bindings.identity):null});
      const id=identityKey(algorithm,context);
      if(!identities.has(id))identities.set(id,{value:algorithm==='SM2'?(context==='tls13'?'TLSv1.3+GM+Cipher+Suite':'1234567812345678'):'',format:'utf8'});
      const selected=identities.get(id);value('identity').value=selected.value;format('identity').value=selected.format;
      q('[data-ev-material="identity"]').value=selected.materialId||'';
      if(selected.binding)bindings.identity=structuredClone(selected.binding);else delete bindings.identity;
    }

    q('[data-ev-status]').classList.add('cr-status');
    q('[data-ev-status]').classList.add('operation-status');
    q('[data-ev-status]').dataset.opMessage='';
    q('[data-ev-status]').dataset.statusTone='neutral';
    q('[data-ev-status]').setAttribute('aria-live','polite');
    q('.cr-actions').before(q('[data-ev-status]'));
    const alive = n => !disposed && panel.isConnected && isCurrent() && n === revision;
    function clearResult() {
      revision++; result = null; q('[data-ev-result]').textContent = ''; q('[data-ev-save]').disabled = true; q('[data-ev-run]').disabled = false; q('[data-ev-cancel]').disabled = true;
      if (report.signatureVerificationDetails) { delete report.signatureVerificationDetails; report.signatureVerification = 'not-executed'; onUpdate(null); }
    }
    function lengths() {
      for (const id of ['message','signature','key','identity','initial','nonce','id','skp','psk','secret']) {
        const label = q(`[data-ev-length="${id}"]`); if (!value(id).value) { label.textContent = '0字节'; continue; }
        try { const a = V.decode(value(id).value, format(id).value); label.textContent = `${a.length}字节 / ${a.length*8}位 · Hex ${a.length*2}字符 · Base64 ${4*Math.ceil(a.length/3)}字符`; }
        catch (e) { label.textContent = '长度未确定：' + e.message; }
      }
    }
    function sync() {
      const context = q('[data-ev-context]').value, algorithm = q('[data-ev-algorithm]').value, ike = context.startsWith('ike-'), psk = context === 'ike-psk';
      const hash=q('[data-ev-hash]');if(algorithm==='SM2')hash.value='SM3';else if(hash.value==='SM3')hash.value='SHA-256';
      q('[data-ev-guide]').textContent=({
        message:'填写原文、签名值和签名者公钥或证书；可从保留材料中选择，包括仅单源识别的材料。SM9另须明确选择或填写用户标识。',
        tls13:'填写握手转录摘要、CertificateVerify 签名值和签名者公钥或证书。',
        'ike-sign':'填写本方初始完整报文、对方 Nonce、本方 ID、SK_p、AUTH 签名值和公钥。',
        'ike-psk':'填写本方初始完整报文、对方 Nonce、本方 ID、SK_p、PSK 和 AUTH 数据。',
        finished12:'填写当前 Finished 之前的转录摘要、verify_data 和 master_secret。',
        finished13:'填写当前 Finished 之前的转录摘要、verify_data 和发送方 handshake_traffic_secret。'
      })[context]||'只填写当前场景显示的材料；不确定来源时先核对原始报文。';
      for (const id of ['initial','nonce','id','skp']) q(`[data-ev-field="${id}"]`).hidden = !ike;
      q('[data-ev-field="psk"]').hidden = !psk; q('[data-ev-field="message"]').hidden = ike;
      q('[data-ev-field="key"]').hidden = psk; q('[data-ev-field="identity"]').hidden = psk || !['SM2','SM9'].includes(algorithm) || (algorithm === 'SM2' && context === 'message' && q('[data-ev-kind]').value === 'sm2-e');
      for (const [label, visible] of [['algorithm',!psk],['hash',!psk&&['ECDSA','RSA-PSS','RSASSA-PKCS1-v1_5'].includes(algorithm)],['curve',!psk&&algorithm==='ECDSA'],['signature',!psk&&['ECDSA','SM2'].includes(algorithm)],['salt',!psk&&algorithm==='RSA-PSS'],['kind',!ike&&context!=='tls13'&&algorithm==='SM2'],['prf',ike||context==='tls13']]) q(`[data-ev-${label}-label]`).hidden = !visible;
      switchIdentity(algorithm,context);
      const finished=context.startsWith('finished');q('[data-ev-field="secret"]').hidden=!finished;
      q('[data-ev-field="message"] strong').textContent=finished?'当前Finished之前的握手转录摘要（不含当前Finished）':'原文／TLS转录摘要';
      q('[data-ev-field="signature"] strong').textContent=finished?'Finished verify_data（不含Handshake头）':'签名值／AUTH数据（不含载荷头及算法标识）';
      q('[data-ev-field="secret"] strong').textContent=context==='finished12'?'TLS 1.2 master_secret（48字节）':'发送方 handshake_traffic_secret（不是master_secret）';
      if(finished){for(const name of ['algorithm','hash','curve','signature','salt','kind'])q(`[data-ev-${name}-label]`).hidden=true;q('[data-ev-prf-label]').hidden=false;for(const id of ['key','identity'])q(`[data-ev-field="${id}"]`).hidden=true;}
      currentContext = context; currentAlgorithm = algorithm; lengths();
    }
    const changed = () => { clearResult(); q('[data-ev-status]').dataset.statusTone='neutral'; q('[data-ev-status]').textContent = '材料或参数已变化，需重新核验。'; sync(); };
    panel.addEventListener('input', e => { if (e.target.matches('[data-ev-value]')) { const id=e.target.dataset.evValue;delete bindings[id];const picker=q(`[data-ev-material="${id}"]`);if(picker)picker.value=''; } changed(); });
    panel.addEventListener('change', e => {
      if (e.target.matches('[data-ev-material]')) {
        const id = e.target.dataset.evMaterial, m = available.find(m => m.id === e.target.value);
        if (m) { value(id).value = m.bytesHex; format(id).value = 'hex'; bindings[id] = { materialId: m.id, kind: m.kind, kinds: [...(m.kinds || [m.kind])], bytesHex: m.bytesHex, sourceIds: [...(m.sourceIds || [])], sourceCount: (m.sourceIds || []).length, crossSource: (m.sourceIds || []).length >= 2, origins: structuredClone(m.origins || m.occurrences || []), occurrences: structuredClone(m.occurrences || []), derivations: structuredClone(m.derivations || []), ...(m.captureSearch ? { captureSearch: m.captureSearch } : {}) };  }
        else delete bindings[id];
      } else if (e.target.matches('[data-ev-format]')) {const id=e.target.dataset.evFormat;delete bindings[id];const picker=q(`[data-ev-material="${id}"]`);if(picker)picker.value='';}
      changed();
    });
    q('[data-ev-cancel]').onclick = () => { clearResult(); q('[data-ev-status]').dataset.statusTone='neutral'; q('[data-ev-status]').textContent = '已取消，不应用迟到的核验结果。'; };
    q('[data-ev-run]').onclick = async () => {
      clearResult(); const n = revision; if (!alive(n)) return;
      q('[data-ev-run]').disabled = true; q('[data-ev-cancel]').disabled = false; q('[data-ev-status]').dataset.statusTone='info'; q('[data-ev-status]').textContent = '正在核验精确材料…';
      const context = q('[data-ev-context]').value, algorithm = q('[data-ev-algorithm]').value, role = q('[data-ev-role]').value;
      const read = id => V.decode(value(id).value, format(id).value), engine = backend(() => !alive(n));
      try {
        globalThis.WorkspaceTlsSessionTransfer?.validateBindings(bindings,Object.fromEntries(['context','algorithm','role','prf','hash','curve','salt','signature-format'].map(k=>[k,q(`[data-ev-${k}]`).value])));
        let message, preparation = null, verified;
        if (context === 'tls13') {
          if (!['SM2','RSA-PSS','ECDSA','Ed25519'].includes(algorithm)) throw Error('所选算法不适用于TLS1.3 CertificateVerify');
          if (['RSA-PSS','ECDSA'].includes(algorithm) && q('[data-ev-hash]').value === 'SHA-1') throw Error('TLS1.3 CertificateVerify不允许SHA-1');
          if (algorithm === 'ECDSA' && ({'P-256':'SHA-256','P-384':'SHA-384','P-521':'SHA-512'})[q('[data-ev-curve]').value] !== q('[data-ev-hash]').value) throw Error('TLS1.3 ECDSA曲线与摘要配置不匹配');
          if (algorithm === 'RSA-PSS' && Number(q('[data-ev-salt]').value) !== ({'SHA-256':32,'SHA-384':48,'SHA-512':64})[q('[data-ev-hash]').value]) throw Error('TLS1.3 PSS盐长度须等于摘要长度');
        }
        if (context.startsWith('finished')) { message=read('message');verified=await V.verifyTlsFinished({version:context==='finished12'?'TLS 1.2':'TLS 1.3',role,hash:q('[data-ev-prf]').value,secret:read('secret'),transcriptHash:message,verifyData:read('signature')},engine); }
        else if (context.startsWith('ike-')) {
          const req = { role: role === 'client' ? 'initiator' : 'responder', initialMessage: read('initial'), peerNonce: read('nonce'), idBody: read('id'), skp: read('skp'), prf: q('[data-ev-prf]').value };
          preparation = await V.ikeSignedOctets(req, engine); message = preparation.bytes;
          if (context === 'ike-psk') verified = await V.verifyIkePsk({ ...req, psk: read('psk'), auth: read('signature') }, engine);
        } else if (context === 'tls13') { message = await V.tls13SignedBytes(role, read('message'), q('[data-ev-prf]').value, engine); preparation = { formula: '64*0x20 | context | 0x00 | Transcript-Hash', bytes: message, standard: 'RFC8446 §4.4.3' }; }
        else message = read('message');
        const requiresIdentity = ['SM2','SM9'].includes(algorithm) && !(context === 'message' && algorithm === 'SM2' && q('[data-ev-kind]').value === 'sm2-e');
        if (!verified) verified = await V.verify({ algorithm, message, signature: read('signature'), key: read('key'), identity: requiresIdentity ? read('identity') : new Uint8Array(), messageKind: context === 'message' && algorithm === 'SM2' ? q('[data-ev-kind]').value : 'message', hash: q('[data-ev-hash]').value, curve: q('[data-ev-curve]').value, signatureFormat: q('[data-ev-signature-format]').value, saltLength: Number(q('[data-ev-salt]').value) }, engine);
        if (!alive(n)) return;
        const materialIds = context.startsWith('finished') ? ['message','signature','secret'] : context === 'ike-psk' ? ['initial','nonce','id','skp','psk','signature'] : [context.startsWith('ike-') ? ['initial','nonce','id','skp'] : ['message'], ['signature','key'], requiresIdentity ? ['identity'] : []].flat();
        const inputMaterials = Object.fromEntries(materialIds.map(id => [id, { format: format(id).value, sourceText: value(id).value, decodedHex: V.hex(read(id)) }]));
        result = { ...verified, context, role, inputMaterials, configuration: { algorithm: context === 'ike-psk' ? 'IKEv2-PSK' : algorithm, ...(context.startsWith('ike-') || context === 'tls13' ? { prfOrTranscriptHash: q('[data-ev-prf]').value } : {}) }, bindings: structuredClone(Object.fromEntries(Object.entries(bindings).filter(([id])=>materialIds.includes(id)))), ...(preparation ? { preparation: { formula: preparation.formula, standard: preparation.standard, signedOctetsHex: V.hex(preparation.bytes), ...(preparation.macedId ? { macedIdHex: V.hex(preparation.macedId) } : {}) } } : {}) };
        if(context.startsWith('finished')){result.configuration={algorithm:'TLS Finished',version:result.version,hash:result.hash};result.bindings=Object.fromEntries(Object.entries(result.bindings).filter(([id])=>materialIds.includes(id)));}
        report.signatureVerificationDetails = result; report.signatureVerification = result.executed ? 'one-explicit-selection-executed' : 'not-executed';
        q('[data-ev-result]').textContent = JSON.stringify(result, null, 2); q('[data-ev-save]').disabled = false;
        q('[data-ev-status]').dataset.statusTone=result.executed?(result.verified?'success':'error'):'warning';
        q('[data-ev-status]').textContent = result.executed ? (result.verified ? '核验通过'+(algorithm==='SM2'?' · '+(result.messageKind==='sm2-e'?'基于 e 值':result.messageKind==='message'?'基于消息':'多种输入解释通过'):'') : '核验不通过。') : '未执行密码学核验：' + (result.error || '材料或引擎不可用'); onUpdate(result);
      } catch (e) { if (alive(n) && e.name !== 'AbortError') { q('[data-ev-status]').dataset.statusTone='error'; q('[data-ev-status]').textContent = '未完成核验：' + e.message; } }
      finally { if (alive(n)) { q('[data-ev-run]').disabled = false; q('[data-ev-cancel]').disabled = true; } }
    };
    q('[data-ev-save]').onclick = () => {
      if (!result || !alive(revision)) return; const url = URL.createObjectURL(new Blob([JSON.stringify(result,null,2)],{type:'application/json'})), a=document.createElement('a'); a.href=url; a.download='evidence-verification.json'; document.body.append(a); try { a.click(); } finally { a.remove(); setTimeout(()=>URL.revokeObjectURL(url),1000); }
    };
    const observer = new MutationObserver(() => { if (!panel.isConnected && retainDetached) { const running=q('[data-ev-run]').disabled; revision++; q('[data-ev-run]').disabled=false; q('[data-ev-cancel]').disabled=true; if(running)q('[data-ev-status]').textContent='已切换页面，核验已取消；材料与参数保留，可重新执行。'; return; } if (!panel.isConnected || !isCurrent()) dispose(); }); observer.observe(document.body,{childList:true,subtree:true});
    function dispose() { if (disposed) return; disposed = true; revision++; result = null; bindings = {}; identities.clear(); observer.disconnect();sessionPanels.delete(session); }
    const pageId=host.closest('.tool-page')?.dataset.toolId||state.activePage;
    const session={pageId,dispose,
      applyTransfer(transfer){
        clearResult();bindings={};
        for(const [key,entry]of Object.entries(transfer.configuration)){const node=q(`[data-ev-${key}]`);if(!node)throw Error('未知核验参数：'+key);node.value=entry;if(node.value!==String(entry))throw Error('不支持的核验参数：'+key);}
        sync();
        for(const id of ['message','signature','key','identity','initial','nonce','id','skp','psk','secret']){value(id).value='';format(id).value='hex';const picker=q(`[data-ev-material="${id}"]`);if(picker)picker.value='';}
        for(const [id,bytes]of Object.entries(transfer.fields)){value(id).value=bytes;if(bytes)bindings[id]={...structuredClone(transfer.binding),bytesHex:bytes};}
        sync();q('[data-ev-status]').dataset.statusTone=transfer.missing.length?'warning':'neutral';q('[data-ev-status]').textContent=transfer.missing.length?'本条消息材料已带入；还需补充：'+transfer.missing.map(x=>({secret:'对应会话密钥',key:'签名者证书或公钥'}[x]||x)).join('、'):'本条消息的原字节和参数已带入，尚未执行核验。';
      },
      capture(){return structuredClone({version:1,forms:globalThis.WorkspaceSessionRegistry.forms.capture(panel),result,bindings,identities:[...identities],currentContext,currentAlgorithm,status:q('[data-ev-status]').textContent,statusTone:q('[data-ev-status]').dataset.statusTone,incomplete:q('[data-ev-run]').disabled});},
      restore(data){revision++;result=structuredClone(data.result);bindings=structuredClone(data.bindings);identities.clear();data.identities.forEach(([k,v])=>identities.set(k,structuredClone(v)));currentContext=data.currentContext;currentAlgorithm=data.currentAlgorithm;globalThis.WorkspaceSessionRegistry.forms.restore(panel,data.forms);sync();q('[data-ev-result]').textContent=result?JSON.stringify(result,null,2):'';q('[data-ev-save]').disabled=!result;q('[data-ev-run]').disabled=false;q('[data-ev-cancel]').disabled=true;q('[data-ev-status]').textContent=data.incomplete?'保存时核验未完成，材料已恢复。':data.status;q('[data-ev-status]').dataset.statusTone=data.incomplete?'warning':(['neutral','info','success','warning','error'].includes(data.statusTone)?data.statusTone:'neutral');if(result){report.signatureVerificationDetails=result;report.signatureVerification=result.executed?'one-explicit-selection-executed':'not-executed';}}
    };sessionPanels.add(session);sync();const pending=pendingSessions.findIndex(x=>x.pageId===pageId);if(pending>=0)session.restore(pendingSessions.splice(pending,1)[0].data);return Object.freeze(session);
  }
  globalThis.WorkspaceSessionRegistry?.register('evidence-verification',{
    capture({pageIds}){return {version:1,pages:[...pendingSessions.filter(x=>pageIds.includes(x.pageId)).map(x=>structuredClone(x)),...[...sessionPanels].filter(x=>pageIds.includes(x.pageId)).map(x=>({pageId:x.pageId,data:x.capture()}))]};},
    validate(data){if(!data||data.version!==1||!Array.isArray(data.pages))throw Error('核验页面存档无效。');for(const p of data.pages){if(typeof p.pageId!=='string')throw Error('核验页面编号无效。');validateSession(p.data);}},
    restore(data,{pageIds}){[...sessionPanels].forEach(x=>x.dispose());pendingSessions=data.pages.filter(x=>pageIds.includes(x.pageId)).map(x=>structuredClone(x));}
  });
  window.WorkspaceEvidenceVerifyUi = Object.freeze({ mount, backend, validateSession });
})();
