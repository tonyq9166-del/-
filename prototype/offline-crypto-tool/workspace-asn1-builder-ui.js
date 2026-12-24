/* Visual ASN.1 editor on the existing page; no secret persistence or network API. */
(() => {
  'use strict';
  const B = window.WorkspaceAsn1Builder, wp = window.WorkspaceProductivity;
  if (!B || !wp || window.WorkspaceAsn1BuilderUi) return;
  const clone = n => structuredClone(n);
  const templateNames = { example: '通用结构', algorithmIdentifier: '算法标识（RSA示例）',
    extension: 'X.509扩展结构', nameAttribute: '名称属性', rdn: 'RDN集合', signature: 'r/s签名结构（无签名运算）' };
  let current = null, pendingSession = null;
  function renderPage(id, host, tabs) {
    if(current && !tabs.includes('asn1-builder'))current.dispose();
    if(id!=='asn1-builder'){if(current?.overlay.isConnected)current.pause();return false;}
    if(current){if(!host.contains(current.overlay))host.replaceChildren(current.overlay);}
    else open();
    return true;
  }
  const $ = (root, selector) => root.querySelector(selector);
  function save(data, name) {
    const url = URL.createObjectURL(new Blob([data], { type: typeof data === 'string' ? 'text/plain;charset=utf-8' : 'application/octet-stream' }));
    const a = document.createElement('a'); a.href = url; a.download = name; document.body.append(a);
    try { a.click(); } finally { a.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000); }
  }
  const samePath = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const at = (root, path) => path.reduce((n, k) => n?.[k], root);
  function childPaths(n, path) {
    if (n.child) return [{ node: n.child, path: [...path, 'child'] }];
    return (n.children || []).map((node, i) => ({ node, path: [...path, 'children', i] }));
  }
  function open() {
    if(state.activePage!=='asn1-builder'){openPage('asn1-builder');return;}
    if(current)return;
    const body = document.createElement('article'); body.className = 'tool-page wp-conversion-recovery wp-asn1-builder';body.dataset.toolId='asn1-builder';body.setAttribute('aria-label','ASN.1 组装与生成');
    body.innerHTML = `<p class="cr-note">选节点、填写字段、添加子节点，再生成数据。不需要手写JSON；高级JSON导入保留在下方。结构生成不执行签名、加密或证书签发。</p>
      <div class="ab-toolbar"><label>常用模板<select data-ab-template></select></label><button type="button" data-ab-load>载入模板</button><button type="button" data-ab-undo disabled>撤销</button><button type="button" data-ab-redo disabled>重做</button><button type="button" data-ab-reset>清空为新结构</button></div>
      <div class="ab-layout"><section class="ab-tree-pane" aria-label="ASN.1节点列表"><div class="ab-toolbar"><strong>节点结构</strong><span data-ab-count></span><button type="button" data-ab-expand>展开全部</button></div><div data-ab-tree class="ab-tree"></div></section>
      <section class="ab-editor" aria-label="选中节点属性"><h3>节点属性</h3><div data-ab-editor></div>
      <div class="ab-toolbar"><label>新增类型<select data-ab-new-type></select></label><button type="button" data-ab-add>添加子节点</button><button type="button" data-ab-sibling>添加同级</button></div>
      <div class="ab-toolbar"><button type="button" data-ab-up>上移</button><button type="button" data-ab-down>下移</button><button type="button" data-ab-copy>复制节点</button><button type="button" data-ab-wrap>包入SEQUENCE</button><button type="button" data-ab-delete>删除节点</button></div></section></div>
      <details data-ab-import-panel><summary>导入已有结构／高级JSON</summary><div class="ab-toolbar"><label>导入表示<select data-ab-import-format><option value="json">节点树JSON</option><option value="der">DER二进制文件</option><option value="hex">Hex</option><option value="base64">Base64</option><option value="pem">PEM</option></select></label><label>选择文件（优先于文本）<input type="file" data-ab-import-file></label><button type="button" data-ab-unselect>取消文件选择</button></div>
      <label>待导入内容<textarea data-ab-json rows="7" spellcheck="false"></textarea></label><div class="ab-toolbar"><button type="button" data-ab-import>导入并编辑</button><button type="button" data-ab-json-current>查看当前JSON</button><button type="button" data-ab-save-model>保存节点JSON</button></div>
      <p class="cr-note">导入不猜测隐式标签原类型、SET/SET OF模式或业务字段名；未知结构按原始TLV保留。修改已签名对象会使其原签名失效。</p></details>
      <div class="ab-toolbar ab-main-actions"><button type="button" data-ab-build>生成并检查</button><button type="button" data-ab-cancel disabled>取消生成</button><button type="button" data-ab-clear>清空结果</button></div>
      <p data-ab-status data-status-tone="idle" class="cr-status" role="status" aria-live="polite">等待编辑或生成</p><section data-ab-result aria-label="生成结果"></section>
      <p class="cr-note ab-limits">编辑预算：1 MiB输出、4096节点、32层。RAW仅检查TLV与已支持基本类型，不等于完整ASN.1模式认证；通用PEM使用自定义ASN1标签，不伪装成证书。节点、私钥片段不写入持久存储。</p>`;
    const q = selector => $(body, selector);
    for (const [value, text] of Object.entries(templateNames)) { const o = document.createElement('option'); o.value = value; o.textContent = text; q('[data-ab-template]').append(o); }
    for (const type of B.TYPES) { const o = document.createElement('option'); o.value = type; o.textContent = type; q('[data-ab-new-type]').append(o); }
    let model = clone(B.templates.example), selected = [], generation = 0, disposed = false, worker = null, timer = null, result = null, resultWarnings = [];
    let importRevision = 0, history = [], future = [], historyBytes = 0; const collapsed = new Set();
    const overlay = body;document.getElementById('content').replaceChildren(body);
    q('.ab-main-actions').before(q('[data-ab-status]'));
    Object.assign(q('[data-ab-status]').style, { overflowWrap: 'anywhere', maxHeight: '6em', overflowY: 'auto' });
    const status = (message, error = false, tone = error ? 'error' : 'info') => { const node=q('[data-ab-status]');node.textContent=message;node.dataset.state=error?'error':'idle';node.dataset.statusTone=tone; };
    const active = g => !disposed && overlay.isConnected && generation === g;
    function stop() { generation++; worker?.terminate(); worker = null; clearTimeout(timer); timer = null; q('[data-ab-build]').disabled = false; q('[data-ab-cancel]').disabled = true; }
    function clearResult() { if (result) result.fill(0); result = null; resultWarnings=[]; q('[data-ab-result]').replaceChildren(); }
    function invalidate(message = '结构已修改，请重新生成。') { stop(); clearResult(); importRevision++; status(message,false,'warning'); }
    function snapshot() {
      const s = JSON.stringify({ model, selected });
      if (history.at(-1) === s) return;
      history.push(s); historyBytes += s.length * 2; future = [];
      while (history.length > 20 || historyBytes > 8 * 1048576) historyBytes -= history.shift().length * 2;
    }
    function controls() {
      q('[data-ab-undo]').disabled = !history.length; q('[data-ab-redo]').disabled = !future.length;
      const n = at(model, selected), last = selected.at(-1), list = at(model, selected.slice(0, -1));
      q('[data-ab-add]').disabled = !(Array.isArray(n?.children));
      q('[data-ab-sibling]').disabled = !Array.isArray(list);
      q('[data-ab-copy]').disabled = !Array.isArray(list);
      q('[data-ab-delete]').disabled = !Array.isArray(list);
      q('[data-ab-up]').disabled = !Array.isArray(list) || last === 0;
      q('[data-ab-down]').disabled = !Array.isArray(list) || last === list.length - 1;
    }
    function renderTree() {
      const host = q('[data-ab-tree]'), fragment = document.createDocumentFragment(); let count = 0;
      function walk(n, path, depth, visible = true) {
        count++;
        if (visible) {
          const row = document.createElement('div'); row.className = 'ab-node'; row.style.paddingInlineStart = `${Math.min(depth, 12) * 14}px`;
          const children = childPaths(n, path), key = JSON.stringify(path);
          if (children.length) { const collapse = document.createElement('button'); collapse.type = 'button'; collapse.className = 'ab-fold'; collapse.textContent = collapsed.has(key) ? '+' : '−'; collapse.setAttribute('aria-label', (collapsed.has(key) ? '展开' : '折叠') + '节点'); collapse.setAttribute('aria-expanded', String(!collapsed.has(key))); collapse.onclick = () => { collapsed.has(key) ? collapsed.delete(key) : collapsed.add(key); renderTree(); }; row.append(collapse); }
          const b = document.createElement('button'); b.type = 'button'; b.className = 'ab-select'; b.dataset.abPath = key;
          b.textContent = `${n.name ? n.name + ' · ' : ''}${n.type}${n.tag != null ? ' [' + n.tag + ']' : ''}`;
          b.setAttribute('aria-pressed', String(samePath(path, selected)));
          b.onclick = () => { selected = path; renderTree(); renderEditor(); };
          row.append(b); fragment.append(row);
        }
        const hidden = !visible || collapsed.has(JSON.stringify(path));
        childPaths(n, path).forEach(c => walk(c.node, c.path, depth + 1, !hidden));
      }
      walk(model, [], 0); host.replaceChildren(fragment); q('[data-ab-count]').textContent = `${count} 个节点`; controls();
    }
    function field(label, control, key) {
      const wrap = document.createElement('label'); wrap.textContent = label; control.dataset.abField = key; wrap.append(control); q('[data-ab-editor]').append(wrap); return control;
    }
    function renderNodeLength() {
      const n = at(model, selected), I = window.WorkspaceValueInspection;
      let hint = q('[data-ab-value-length]');
      if (!n || !Object.hasOwn(n, 'value') || !I) { hint?.remove(); return; }
      if (!hint) { hint = document.createElement('p'); hint.dataset.abValueLength = ''; hint.className = 'cr-note'; q('[data-ab-editor]').append(hint); }
      const type = n.type.toUpperCase(), value = String(n.value ?? '');
      try {
        const format = ['RAW', 'OCTET STRING', 'BIT STRING', 'TAGGED'].includes(type) ? 'Hex' : ['INTEGER', 'ENUMERATED'].includes(type) ? 'integer-decimal-signed' : '字符串';
        const result = I.inspectValue(value, format);
        let prefix = ['RAW'].includes(type) ? 'RAW完整TLV：' : format === '字符串' ? '源字段文本（非ASN.1编码长度）：' : '节点值（不含标签和长度字段）：';
        if (type === 'BMPSTRING') {
          if (/[\uD800-\uDFFF]/.test(value)) throw Error('BMPString不接受代理码点或补充字符。');
          Object.assign(result, I.byteMetrics(value.length * 2)); result.label = 'BMPString UTF-16BE'; result.kind = 'bmp'; prefix = '节点内容（不含TLV）：';
        }
        if (['PRINTABLESTRING', 'IA5STRING', 'UTCTIME', 'GENERALIZEDTIME'].includes(type)) {
          if (/[^\x00-\x7f]/.test(value)) throw Error(type + '需要ASCII字符。');
          result.label = type + ' ASCII'; result.kind = 'ascii'; prefix = '节点内容（不含TLV）：';
        }
        let suffix = '';
        if (type === 'BIT STRING' && result.valid) {
          const unused = n.unused === undefined ? 0 : n.unused;
          if (!Number.isInteger(unused) || unused < 0 || unused > 7 || (!result.bytes && unused)) throw Error('未使用位数必须为0–7；空值只能为0。');
          suffix = `；有效位 ${result.bytes * 8 - unused} 位（未使用 ${unused} 位）；尾位取值由生成校验。`;
        }
        hint.textContent = prefix + I.describeInspection(result) + suffix;
      } catch (error) { hint.textContent = '长度未确定：' + (error?.message || String(error)); }
    }
    function renderEditor() {
      const n = at(model, selected); if (!n) { selected = []; return renderEditor(); }
      q('[data-ab-editor]').replaceChildren(); const name = document.createElement('input'); name.value = n.name || ''; name.maxLength = 200; field('名称（仅编辑标记，不进入编码）', name, 'name');
      const select = document.createElement('select'); for (const type of B.TYPES) { const o = document.createElement('option'); o.value = type; o.textContent = type; select.append(o); } select.value = B.TYPES.find(t => t.toUpperCase() === n.type.toUpperCase()); field('ASN.1类型', select, 'type');
      if (n.type.toUpperCase() === 'TAGGED') {
        const c = document.createElement('select'); for (const text of ['CONTEXT', 'APPLICATION', 'PRIVATE']) { const o = document.createElement('option'); o.value = text; o.textContent = text; c.append(o); } c.value = n.class; field('标签类别', c, 'class');
        const constructed = document.createElement('select'); constructed.innerHTML = '<option value="false">原始型：Hex内容</option><option value="true">构造型：子节点</option>'; constructed.value = String(n.constructed); field('构造方式', constructed, 'constructed');
      }
      if (['CONTEXT', 'TAGGED'].includes(n.type.toUpperCase())) { const tag = document.createElement('input'); tag.type = 'number'; tag.min = '0'; tag.max = '2147483647'; tag.value = n.tag; field('标签号（支持高标签号）', tag, 'tag'); }
      if (n.type.toUpperCase() === 'CONTEXT') { const e = document.createElement('select'); e.innerHTML = '<option value="true">EXPLICIT：保留子节点完整TLV</option><option value="false">IMPLICIT：替换子节点标签</option>'; e.value = String(n.explicit !== false); field('标记方式', e, 'explicit'); }
      if (Object.hasOwn(n, 'value')) {
        if (n.type.toUpperCase() === 'BOOLEAN') { const b = document.createElement('select'); b.innerHTML = '<option value="true">true</option><option value="false">false</option>'; b.value = String(n.value); field('布尔值', b, 'value'); }
        else { const value = document.createElement('textarea'); value.rows = 5; value.spellcheck = false; value.value = n.value; field(['RAW', 'OCTET STRING', 'BIT STRING', 'TAGGED'].includes(n.type.toUpperCase()) ? '值（Hex；RAW包含完整TLV）' : ['INTEGER', 'ENUMERATED'].includes(n.type.toUpperCase()) ? '值（有符号十进制整数）' : '值（字符串／OID／UTC时间）', value, 'value'); }
      }
      if (n.type.toUpperCase() === 'BIT STRING') { const unused = document.createElement('input'); unused.type = 'number'; unused.min = '0'; unused.max = '7'; unused.value = n.unused === undefined ? 0 : n.unused ?? ''; field('末尾未使用位数', unused, 'unused'); }
      controls(); renderNodeLength();
    }
    function editField(e) {
      const el = e.target, key = el.dataset.abField; if (!key) return;
      el.removeAttribute('aria-invalid');
      const n = at(model, selected); snapshot(); let fieldError = '';
      if (key === 'type') {
        const replacement = B.defaultNode(el.value); if (n.name) replacement.name = n.name;
        if (replacement.children && n.children) replacement.children = n.children;
        else if ((n.children?.length || n.child) && !confirm('变更类型会移除该节点的子结构，确认？可使用撤销恢复。')) { renderEditor(); return; }
        if (!selected.length) model = replacement; else at(model, selected.slice(0, -1))[selected.at(-1)] = replacement;
      } else if (key === 'constructed') {
        const v = el.value === 'true';
        if ((n.children?.length || n.value) && !confirm('切换构造方式会清空该节点原内容，确认？')) { renderEditor(); return; }
        n.constructed = v; if (v) { delete n.value; n.children = []; } else { delete n.children; n.value = ''; }
      } else if (['tag', 'unused'].includes(key)) {
        try { n[key] = el.value === '' ? null : B.parseIntegerField(el.value); }
        catch (error) {
          n[key] = el.value; // Preserve the rejected token; never keep a rounded/old value.
          fieldError = error.message; el.setAttribute('aria-invalid', 'true');
        }
      }
      else if (key === 'explicit') n.explicit = el.value === 'true';
      else if (key === 'value' && n.type.toUpperCase() === 'BOOLEAN') n.value = el.value === 'true';
      else n[key] = el.value;
      invalidate(); renderTree(); if (['type', 'constructed'].includes(key)) renderEditor(); else renderNodeLength();
      if (fieldError) status(fieldError, true);
    }
    // Text input is captured as it changes; select changes fire only once.
    q('[data-ab-editor]').addEventListener('input', e => { if (e.target.tagName !== 'SELECT') editField(e); });
    q('[data-ab-editor]').addEventListener('change', e => { if (e.target.tagName === 'SELECT') editField(e); });
    function mutate(fn) {
      const before = clone(model), oldSelected = [...selected]; snapshot();
      try {
        fn(); const stack = [{ n: model, d: 0 }]; let count = 0;
        while (stack.length) { const { n, d } = stack.pop();
          if (++count > B.LIMITS.nodes || d > B.LIMITS.depth) throw Error('编辑结构超过4096节点/32层预算');
          for (const c of childPaths(n, [])) stack.push({ n: c.node, d: d + 1 });
        }
      } catch (e) { model = before; selected = oldSelected; throw e; }
      invalidate(); collapsed.clear(); renderTree(); renderEditor();
    }
    function countNodes(n) { return 1 + childPaths(n, []).reduce((s, c) => s + countNodes(c.node), 0); }
    function room(extra = 1) { if (countNodes(model) + extra > B.LIMITS.nodes) throw Error('节点数超过4096'); }
    function guarded(fn) { return () => { try { fn(); } catch (e) { status(e.message, true); } }; }
    q('[data-ab-add]').onclick = guarded(() => { room(); const node = B.defaultNode(q('[data-ab-new-type]').value); const n = at(model, selected); if (Array.isArray(n.children)) mutate(() => { const i = n.children.push(node) - 1; selected = [...selected, 'children', i]; }); });
    q('[data-ab-sibling]').onclick = guarded(() => { room(); const list = at(model, selected.slice(0, -1)); if (Array.isArray(list)) mutate(() => { const i = selected.at(-1) + 1; list.splice(i, 0, B.defaultNode(q('[data-ab-new-type]').value)); selected = [...selected.slice(0, -1), i]; }); });
    q('[data-ab-copy]').onclick = guarded(() => { const n = at(model, selected); room(countNodes(n)); const list = at(model, selected.slice(0, -1)); if (Array.isArray(list)) mutate(() => { const i = selected.at(-1) + 1; list.splice(i, 0, clone(n)); selected = [...selected.slice(0, -1), i]; }); });
    q('[data-ab-wrap]').onclick = guarded(() => { room(); mutate(() => { const n = at(model, selected), wrapped = { type: 'SEQUENCE', children: [n] }; if (!selected.length) model = wrapped; else at(model, selected.slice(0, -1))[selected.at(-1)] = wrapped; }); });
    q('[data-ab-delete]').onclick = () => { const list = at(model, selected.slice(0, -1)); if (Array.isArray(list)) mutate(() => { list.splice(selected.at(-1), 1); selected = selected.slice(0, -2); }); };
    for (const [key, delta] of [['up', -1], ['down', 1]]) q(`[data-ab-${key}]`).onclick = () => {
      const list = at(model, selected.slice(0, -1)), i = selected.at(-1); if (Array.isArray(list) && i + delta >= 0 && i + delta < list.length) mutate(() => { [list[i], list[i + delta]] = [list[i + delta], list[i]]; selected = [...selected.slice(0, -1), i + delta]; });
    };
    function restore(source, target) {
      if (!source.length) return; target.push(JSON.stringify({ model, selected })); const s = source.pop();
      ({ model, selected } = JSON.parse(s)); historyBytes = history.reduce((n, x) => n + x.length * 2, 0);
      invalidate('已恢复结构，请重新生成。'); collapsed.clear(); renderTree(); renderEditor();
    }
    q('[data-ab-undo]').onclick = () => restore(history, future); q('[data-ab-redo]').onclick = () => restore(future, history);
    q('[data-ab-expand]').onclick = () => { collapsed.clear(); renderTree(); };
    q('[data-ab-load]').onclick = () => { if (confirm('载入模板将替换当前结构，确认？可撤销恢复。')) mutate(() => { model = clone(B.templates[q('[data-ab-template]').value]); selected = []; }); };
    q('[data-ab-reset]').onclick = () => { if (confirm('清空当前结构并建立空SEQUENCE？可撤销恢复。')) mutate(() => { model = B.defaultNode('SEQUENCE'); selected = []; }); };
    q('[data-ab-json-current]').onclick = () => { q('[data-ab-json]').value = JSON.stringify(model, null, 2); q('[data-ab-import-format]').value = 'json'; q('[data-ab-import-file]').value = ''; importRevision++; };
    q('[data-ab-save-model]').onclick = () => { if (!disposed && overlay.isConnected) save(JSON.stringify(model, null, 2), 'asn1-nodes.json'); };
    q('[data-ab-unselect]').onclick = () => { q('[data-ab-import-file]').value = ''; importRevision++; };
    for (const key of ['json', 'import-format', 'import-file']) { const element = q(`[data-ab-${key}]`); element.addEventListener('input', () => { importRevision++; }); element.addEventListener('change', () => { importRevision++; }); }
    q('[data-ab-import]').onclick = async () => {
      const revision = ++importRevision, g = generation;
      const file = q('[data-ab-import-file]').files?.[0], format = q('[data-ab-import-format]').value, text = q('[data-ab-json]').value;
      try {
        if (file && file.size > B.LIMITS.jsonBytes) throw Error('导入文件最多2 MiB');
        const data = file ? new Uint8Array(await file.arrayBuffer()) : text;
        if (!active(g) || revision !== importRevision) return;
        const imported = format === 'json' ? { root: B.parseJson(typeof data === 'string' ? data : new TextDecoder('utf-8', { fatal: true }).decode(data)), warnings: [] } : B.fromDer(B.readInput(data, format));
        B.build(imported.root);
        if (!confirm('导入结构将替换当前节点，确认？可撤销恢复。')) return;
        mutate(() => { model = imported.root; selected = []; }); status('结构已导入；' + (imported.warnings.join('；') || '尚未进行业务模式或签名验证。'));
      } catch (e) { if (active(g) && revision === importRevision) status(e.message, true); }
    };
    function show(bytes, warnings) {
      result = bytes;resultWarnings=Array.isArray(warnings)?[...warnings]:[]; const host = q('[data-ab-result]'), summary = document.createElement('p');
      summary.textContent = `已生成 ${bytes.length.toLocaleString()} 字节。只完成结构编码和回读检查，不表示签名或证书有效。`; host.append(summary);
      const pre = document.createElement('textarea');pre.readOnly=true;pre.setAttribute('aria-label','完整ASN.1生成结果（Hex）');pre.value = B.hex(bytes);host.append(pre);
      const row = document.createElement('div'); row.className = 'ab-toolbar';
      for (const [label, name, format] of [['保存DER', 'asn1-generated.der', 'der'], ['保存Hex', 'asn1-generated.hex', 'hex'], ['保存Base64', 'asn1-generated.b64', 'base64'], ['保存通用PEM', 'asn1-generated.pem', 'pem']]) {
        const b = document.createElement('button'); b.type = 'button'; b.textContent = label;
        b.onclick = () => { if (result !== bytes) return; save(format === 'der' ? bytes : B[format](bytes), name); }; row.append(b);
      }
      host.append(row);
      if (warnings?.length) { const p = document.createElement('p'); p.className = 'cr-note'; p.textContent = warnings.join('；'); Object.assign(p.style, { overflowWrap: 'anywhere', maxHeight: '8em', overflowY: 'auto' }); host.append(p); }
      status('生成完成。更改结构后旧结果将立即失效。',false,warnings?.length?'warning':'success');
    }
    function highlight(path, field) {
      const m = /^root((?:\.children\[\d+\]|\.child)*)$/.exec(path || ''); if (!m) return;
      const next = []; for (const token of m[1].matchAll(/\.children\[(\d+)\]|\.child/g)) token[1] == null ? next.push('child') : next.push('children', Number(token[1]));
      if (at(model, next)) {
        selected = next; collapsed.clear(); renderTree(); renderEditor();
        const supported = ['name', 'type', 'value', 'tag', 'unused', 'explicit', 'class', 'constructed'];
        const el = (supported.includes(field) ? q(`[data-ab-field="${field}"]`) : null) || q('[data-ab-field="value"]') || q('[data-ab-field="type"]');
        el?.setAttribute('aria-invalid', 'true'); el?.focus();
      }
    }
    q('[data-ab-build]').onclick = () => {
      stop(); clearResult(); const g = generation;
      try {
        if (typeof Worker !== 'function') throw Error('此环境不支持Worker，不能运行生成任务。');
        worker = new Worker(new URL('./workers/asn1-builder-worker.js?v=20260919-planned-workflows1', document.baseURI));
        q('[data-ab-build]').disabled = true; q('[data-ab-cancel]').disabled = false; status('正在生成并回读检查…',false,'running');
        timer = setTimeout(() => { if (active(g)) { stop(); status('生成超过20秒预算，已停止；请减少节点或材料。', true); } }, 20000);
        worker.onmessage = e => { if (!active(g) || e.data.id !== String(g)) return;
          if (e.data.error) { stop(); status(e.data.error, true); highlight(e.data.path, e.data.field); return; }
          try { if (!(e.data.der instanceof Uint8Array) || !e.data.der.length || e.data.der.length > B.LIMITS.bytes || !Array.isArray(e.data.warnings) || e.data.warnings.some(w => typeof w !== 'string')) throw Error('生成线程返回无效结果'); show(e.data.der, e.data.warnings); }
          catch (error) { clearResult(); status(error.message, true); } finally { stop(); }
        };
        worker.onerror = e => { if (active(g)) { stop(); status(e.message || '生成线程无法加载', true); } };
        worker.onmessageerror = () => { if (active(g)) { stop(); clearResult(); status('生成线程结果无法读取，未采用本次结果。', true); } };
        worker.postMessage({ id: String(g), root: model });
      } catch (e) { stop(); status(e.message, true); }
    };
    q('[data-ab-cancel]').onclick = () => { stop(); status('生成已取消，没有应用迟到结果。',false,'cancelled'); };
    q('[data-ab-clear]').onclick = () => { stop(); clearResult(); status('结果已清空，节点和参数保留。'); };
    let messages = null;
    if (window.WorkspaceSm2DigestedUi) {
      const nodes = document.createElement('section'); nodes.className = 'ab-node-workspace';
      nodes.append(...body.childNodes); body.append(nodes);
      messages = window.WorkspaceSm2DigestedUi.create(); messages.element.hidden = true; body.append(messages.element);
      const mode = document.createElement('label'); mode.textContent = '操作方式';
      const select = document.createElement('select'); select.dataset.abMode = '';
      select.innerHTML = '<option value="nodes">ASN.1 节点编辑</option><option value="digested">SM2 / SM9 摘要消息</option>';
      mode.append(select); body.prepend(mode);
      select.onchange = () => { importRevision++; if (worker) { stop(); status('已切换操作，生成任务已取消；节点保留。',false,'cancelled'); } messages.pause(); nodes.hidden = select.value !== 'nodes'; messages.element.hidden = select.value !== 'digested'; };
    }
    function dispose() {
      if (disposed) return; disposed = true; stop(); clearResult();importRevision++;
      messages?.dispose();
      history = []; future = []; model = null; selected = []; body.querySelectorAll('textarea,input').forEach(e => e.value = '');
      // Drop captured handlers/materials after closure; do not close a newer modal.
      q('[data-ab-tree]').replaceChildren(); q('[data-ab-editor]').replaceChildren();
      if (current?.overlay === overlay) current = null;
    }
    current = { dispose, overlay,
      capture(){return clone({version:1,model,selected,history,future,collapsed:[...collapsed],forms:globalThis.WorkspaceSessionRegistry.forms.capture(body),result,resultWarnings,messages:messages?.capture()||null,status:q('[data-ab-status]').textContent,statusType:q('[data-ab-status]').dataset.state,incomplete:!!worker});},
      restore(data){stop();clearResult();importRevision++;model=clone(data.model);selected=clone(data.selected);history=[...data.history];future=[...data.future];historyBytes=history.reduce((n,s)=>n+s.length*2,0);collapsed.clear();data.collapsed.forEach(x=>collapsed.add(x));renderTree();renderEditor();globalThis.WorkspaceSessionRegistry.forms.restore(body,data.forms);if(data.result)show(data.result.slice(),data.resultWarnings);if(data.messages)messages?.restore(data.messages);const modeSelect=q('[data-ab-mode]');if(modeSelect&&messages){q('.ab-node-workspace').hidden=modeSelect.value==='digested';messages.element.hidden=modeSelect.value!=='digested';}status(data.incomplete?'保存时生成未完成，节点和材料已恢复。':data.status,data.statusType==='error',data.incomplete?'warning':'history');},
      pause(){messages?.pause();importRevision++;if(worker){stop();status('已切换页面，生成任务已取消；节点保留。',false,'cancelled');}} }; renderTree(); renderEditor();
    if(pendingSession){const data=pendingSession;pendingSession=null;current.restore(data);}
  }
  window.addEventListener('pagehide', () => current?.dispose());
  globalThis.WorkspaceSessionRegistry?.register('asn1-builder',{
    capture({pageIds}){return pageIds.includes('asn1-builder')?(current?.capture()||clone(pendingSession)):null;},
    validate(data){if(data===null)return;if(!data||data.version!==1||!data.model||!Array.isArray(data.selected)||!Array.isArray(data.history)||!Array.isArray(data.future)||!Array.isArray(data.collapsed)||typeof data.status!=='string'||!Array.isArray(data.resultWarnings)||data.resultWarnings.some(x=>typeof x!=='string')||(data.result!==null&&!(data.result instanceof Uint8Array)))throw Error('ASN.1工作区存档无效。');let count=0;const walk=(node,depth=0)=>{if(!node||typeof node!=='object'||typeof node.type!=='string'||++count>100000||depth>64||node.name!==undefined&&typeof node.name!=='string')throw Error('ASN.1节点存档无效。');if(node.children!==undefined){if(!Array.isArray(node.children))throw Error('ASN.1子节点无效。');node.children.forEach(n=>walk(n,depth+1));}if(node.child)walk(node.child,depth+1);};walk(data.model);if(!at(data.model,data.selected)||data.selected.some(k=>!['children','child'].includes(k)&&!Number.isSafeInteger(k)))throw Error('ASN.1选中节点路径无效。');for(const text of [...data.history,...data.future]){if(typeof text!=='string')throw Error('ASN.1撤销记录无效。');const v=JSON.parse(text);walk(v.model);if(!Array.isArray(v.selected)||v.selected.some(k=>!['children','child'].includes(k)&&!Number.isSafeInteger(k))||!at(v.model,v.selected))throw Error('ASN.1撤销路径无效。');}if(data.collapsed.some(x=>typeof x!=='string'))throw Error('ASN.1折叠状态无效。');globalThis.WorkspaceSessionRegistry.forms.validate(data.forms);if(data.messages)window.WorkspaceSm2DigestedUi.validateSession(data.messages);},
    restore(data,{pageIds}){current?.dispose();pendingSession=pageIds.includes('asn1-builder')&&data?clone(data):null;}
  });
  window.WorkspaceAsn1BuilderUi = Object.freeze({ open, renderPage });
  if(state.activePage==='asn1-builder')renderContent();
})();
