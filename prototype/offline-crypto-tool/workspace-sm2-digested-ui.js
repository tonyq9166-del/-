/* Embedded operation on the existing ASN.1 builder page, with no new route. */
(() => {
  'use strict';
  const wp = window.WorkspaceProductivity;
  if (!wp) return;
  function create() {
    const element = document.createElement('section');
    element.className = 'sd-workspace';
    element.setAttribute('aria-label', 'SM2与SM9摘要消息');
    element.innerHTML = `<p class="cr-note">DigestedData 将内容与 SM3 摘要封装在一起。核验只判断内容是否与摘要一致，不是签名验签。</p>
      <label>操作<select data-sd-operation><option value="create">生成摘要消息</option><option value="verify">核验摘要消息</option></select></label>
      <section data-sd-create class="sd-fields"><div data-sd-content></div>
        <details><summary>封装选项（可选）</summary><div class="sd-fields">
          <label>消息格式<select data-sd-profile><option value="SM2">SM2（GB/T 35275-2026）</option><option value="SM9">SM9（GB/T 47471-2026）</option></select></label>
          <label>内容保存方式<select data-sd-detached><option value="false">内嵌内容</option><option value="true">分离内容（核验时另附原文）</option></select></label>
          <label>外层封装<select data-sd-wrapped><option value="true">完整 ContentInfo</option><option value="false">仅 DigestedData 内部结构</option></select></label>
        </div></details>
      </section>
      <section data-sd-verify class="sd-fields" hidden><div data-sd-message></div>
        <details><summary>消息格式（可选）</summary><label>格式<select data-sd-verify-profile><option value="auto">按外层OID识别（裸结构默认SM2）</option><option value="SM2">SM2</option><option value="SM9">SM9</option></select></label></details>
        <details data-sd-external><summary>分离内容（消息未内嵌原文时填写）</summary><div data-sd-external-input></div>
          <label class="sd-check"><input type="checkbox" data-sd-use-external>使用外部原文（勾选后空输入按 0 字节处理）</label>
        </details>
      </section>
      <p class="cr-status" role="status" aria-live="polite" data-sd-status>等待操作</p>
      <div class="cr-actions"><button type="button" data-sd-run data-cr-run>生成摘要消息</button><button type="button" data-sd-example>载入示例</button><button type="button" data-sd-cancel disabled>取消</button><button type="button" data-sd-clear>清空结果</button></div>
      <section data-sd-result class="sd-fields" hidden><h3>处理结果</h3><p class="cr-note" data-sd-summary></p>
        <div class="ab-toolbar"><label>结果格式<select data-sd-output-format><option value="Hex">十六进制</option><option value="Base64">Base64</option></select></label><button type="button" data-sd-save>保存消息 DER</button><button type="button" data-sd-check-result>核验此消息</button></div>
        <strong>消息数据</strong><div class="sd-input-shell"><textarea aria-label="消息数据" data-sd-output readonly rows="6" spellcheck="false"></textarea><div class="sd-input-footer"><span data-sd-output-length></span></div></div>
      </section>`;
    const q = s => element.querySelector(s);
    let controller = null, revision = 0, disposed = false, output = null, generatedSource = null, outputProfile = 'SM2';
    const status = (text, error = false) => { q('[data-sd-status]').textContent = text; q('[data-sd-status]').dataset.state = error ? 'error' : 'idle'; };
    function stop() { revision++; controller?.abort(); controller = null; q('[data-sd-run]').disabled = false; q('[data-sd-cancel]').disabled = true; }
    function clearOutput() { output?.fill(0); output = null; generatedSource = null; q('[data-sd-result]').hidden = true; q('[data-sd-output]').value = ''; q('[data-sd-summary]').textContent = ''; }
    function invalidate() { stop(); clearOutput(); status('输入或参数已修改，请重新处理。'); }
    function input(host, title, formats, key) {
      host.className = 'sd-fields';
      host.innerHTML = `<strong></strong><div class="ab-toolbar"><label>输入格式<select data-sd-format></select></label><label>或选择文件<input type="file" data-sd-file></label></div>
        <div class="sd-input-shell"><textarea rows="5" spellcheck="false" data-sd-text></textarea><div class="sd-input-footer"><span data-sd-length></span><button type="button" data-sd-reset>清空</button></div></div>`;
      host.dataset.sdInput = key; host.querySelector('strong').textContent = title;
      const select = host.querySelector('select'), text = host.querySelector('textarea'), file = host.querySelector('input');
      text.setAttribute('aria-label', title); select.setAttribute('aria-label', title + '格式'); file.setAttribute('aria-label', title + '文件');
      for (const [value, label] of formats) { const option = document.createElement('option'); option.value = value; option.textContent = label; select.append(option); }
      let original = null;
      function update() {
        text.disabled = !!original; select.disabled = !!original;
        text.hidden = !!original; select.parentElement.hidden = !!original;
        host.classList.toggle('sd-has-file', !!original);
        host.querySelector('[data-sd-length]').textContent = original ? `${original.name || '消息文件'} · 原始文件 · ${original.size.toLocaleString('zh-CN')} 字节` :
          wpInspection(text.value, select.value);
      }
      const reset = () => { original = null; text.value = ''; file.value = ''; update(); };
      const edited = () => { text.removeAttribute('aria-invalid'); if (key === 'external') q('[data-sd-use-external]').checked = true; update(); invalidate(); };
      file.onchange = () => { original = file.files?.[0] || null; edited(); };
      text.oninput = edited; select.onchange = edited;
      host.querySelector('[data-sd-reset]').onclick = () => { reset(); invalidate(); };
      function source() {
        if (original) return original;
        if (select.value === 'UTF-8') {
          // TextEncoder replaces lone UTF-16 surrogates; never hash substituted
          // text while the input still displays a different message.
          const value = text.value;
          for (let i = 0; i < value.length; i++) {
            const unit = value.charCodeAt(i);
            if (unit >= 0xd800 && unit <= 0xdbff) {
              const next = value.charCodeAt(++i);
              if (next >= 0xdc00 && next <= 0xdfff) continue;
            } else if (unit < 0xdc00 || unit > 0xdfff) continue;
            text.setAttribute('aria-invalid', 'true');
            throw Error(title + '包含未配对Unicode代理项，未替换原始内容。');
          }
          return new TextEncoder().encode(value);
        }
        if (!text.value.trim()) return new Uint8Array();
        if (select.value === 'Hex') return wp.decodeHex(text.value);
        if (select.value === 'PEM') {
          const match = /^-----BEGIN ([A-Z0-9][A-Z0-9 ]*)-----\s*([\s\S]*?)\s*-----END \1-----$/.exec(text.value.trim());
          if (!match) throw Error('PEM 首尾标签不匹配，或包含多个对象。');
          return wp.decodeBase64(match[2]);
        }
        return wp.decodeBase64(text.value);
      }
      update();
      return { source, reset, capture:()=>({original}), restore(data){original=data.original;update();}, setText(value) { reset(); select.value = 'UTF-8'; text.value = value; update(); }, setBytes(value, name = 'sm2-digested-data.der') {
        reset(); original = new File([value], name);
        const transfer = new DataTransfer(); transfer.items.add(original); file.files = transfer.files;
        update();
      } };
    }
    function wpInspection(value, format) {
      const i = window.WorkspaceValueInspection;
      return i ? i.describeInspection(i.inspectValue(value, format === 'UTF-8' ? '字符串' : format)) : '长度统计组件未加载';
    }
    const formats = [['UTF-8', 'UTF-8 字符串'], ['Hex', '十六进制'], ['Base64', 'Base64']];
    const content = input(q('[data-sd-content]'), '原始内容', formats, 'content');
    const message = input(q('[data-sd-message]'), '摘要消息', [...formats.slice(1), ['PEM', 'PEM']], 'message');
    const external = input(q('[data-sd-external-input]'), '外部原文', formats, 'external');
    function mode(preserveResult = false) {
      const creating = q('[data-sd-operation]').value === 'create';
      q('[data-sd-create]').hidden = !creating; q('[data-sd-verify]').hidden = creating;
      q('[data-sd-example]').hidden = !creating;
      q('[data-sd-run]').textContent = creating ? '生成摘要消息' : '核验摘要消息';
      if(preserveResult!==true)invalidate();
    }
    q('[data-sd-operation]').onchange = mode;
    for (const s of ['[data-sd-profile]', '[data-sd-verify-profile]', '[data-sd-detached]', '[data-sd-wrapped]', '[data-sd-use-external]']) q(s).onchange = invalidate;
    q('[data-sd-example]').onclick = () => { content.setText('1234qwer1234qwer'); invalidate(); status('已载入 16 字节示例，可直接生成。'); };
    q('[data-sd-clear]').onclick = () => { stop(); clearOutput(); status('结果已清空，输入保留。'); };
    q('[data-sd-cancel]').onclick = () => { stop(); clearOutput(); status('已取消，没有应用本次结果。'); };
    function displayOutput() {
      if (!output) return;
      const format = q('[data-sd-output-format]').value, shown = output.subarray(0, 65536), b = window.WorkspaceAsn1Builder;
      const value = format === 'Hex' ? b.hex(shown) : b.base64(shown);
      q('[data-sd-output]').value = value;
      q('[data-sd-output-length]').textContent = wpInspection(value, format) + (shown.length < output.length ? `；仅预览前 ${shown.length.toLocaleString('zh-CN')} 字节，保存 DER 包含全部 ${output.length.toLocaleString('zh-CN')} 字节。` : '');
    }
    q('[data-sd-output-format]').onchange = displayOutput;
    q('[data-sd-save]').onclick = () => {
      if (!output) return;
      const url = URL.createObjectURL(new Blob([output], { type: 'application/octet-stream' }));
      const a = document.createElement('a'); a.href = url; a.download = `${outputProfile.toLowerCase()}-digested-data.der`; document.body.append(a);
      try { a.click(); } finally { a.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000); }
    };
    q('[data-sd-check-result]').onclick = () => {
      if (!output) return;
      message.setBytes(output, `${outputProfile.toLowerCase()}-digested-data.der`);
      q('[data-sd-verify-profile]').value = outputProfile;
      q('[data-sd-use-external]').checked = !!generatedSource;
      if (generatedSource) external.setBytes(generatedSource, generatedSource.name || '原始内容.bin');
      q('[data-sd-operation]').value = 'verify'; mode(); status('消息及所需原文已带入，点击核验。');
    };
    function checkedResult(result, task, payload) {
      const need = (ok, message) => { if (!ok) throw Error('摘要消息后台结果不一致：' + message); };
      const digest = (value, label) => {
        need(value instanceof Uint8Array && value.length === 32, label + '须为32字节');
        return new Uint8Array(value);
      };
      need(result && typeof result === 'object', '缺少结果');
      need(['SM2', 'SM9'].includes(result.profile) && result.version === (result.profile === 'SM2' ? 1 : 2) && result.scope === 'digest-only', '格式、版本或核验范围错误');
      if (payload.profile !== undefined) need(result.profile === payload.profile, '不是本次选择的消息格式');
      const fixed = { ...result, digest: digest(result.digest, '消息摘要') };
      if (task === 'create') {
        const length = payload.input instanceof Blob ? payload.input.size : payload.input.byteLength;
        need(result.bytes instanceof Uint8Array && result.bytes.length > 0, '没有生成完整消息字节');
        need(result.contentLength === length && result.detached === payload.detached && result.wrapped === payload.wrapped, '内容长度或封装选项与本次请求不一致');
        fixed.bytes = new Uint8Array(result.bytes);
      } else {
        need(typeof result.contentPresent === 'boolean', '缺少内容状态');
        if (result.contentPresent) {
          need(Number.isSafeInteger(result.contentLength) && result.contentLength >= 0 && result.executed === true && typeof result.verified === 'boolean', '已附内容的执行/验证状态错误');
          fixed.calculated = digest(result.calculated, '计算摘要');
          const equal = fixed.digest.every((value, i) => value === fixed.calculated[i]);
          need(result.verified === equal, '验证状态与实际摘要比较不一致');
        } else need(result.contentLength === null && result.executed === false && result.verified === null && result.calculated === undefined, '未附内容不能报告已经验证');
      }
      return fixed;
    }
    q('[data-sd-run]').onclick = async () => {
      stop(); clearOutput(); controller = new AbortController(); const activeController = controller, current = revision;
      q('[data-sd-run]').disabled = true; q('[data-sd-cancel]').disabled = false;
      const active = () => !disposed && revision === current && !activeController.signal.aborted && element.isConnected && !element.hidden;
      try {
        const task = q('[data-sd-operation]').value, payload = { input: (task === 'create' ? content : message).source() };
        if (task === 'create') { payload.profile = q('[data-sd-profile]').value; payload.detached = q('[data-sd-detached]').value === 'true'; payload.wrapped = q('[data-sd-wrapped]').value === 'true'; }
        else if (q('[data-sd-use-external]').checked) payload.detachedContent = external.source();
        if(task==='verify'&&q('[data-sd-verify-profile]').value!=='auto')payload.profile=q('[data-sd-verify-profile]').value;
        status(task === 'create' ? '正在后台生成摘要消息…' : '正在后台核验摘要…');
        const response = await wp.runHeavyWorkerTask('sm2-digested-data-worker.js', task, payload, { signal: activeController.signal, timeoutMs: 480000 });
        if (!active()) return;
        const result = checkedResult(response, task, payload);
        let bytes;
        if (task === 'create') bytes = result.bytes;
        else if (payload.input instanceof Blob) {
          const buffer = await payload.input.arrayBuffer();
          let length;
          try { length = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'byteLength').get.call(buffer); }
          catch { throw Error('消息文件读取没有返回ArrayBuffer，未采用结果。'); }
          if (length !== payload.input.size) throw Error('消息文件读取长度不完整，未采用结果。');
          bytes = new Uint8Array(buffer);
        } else bytes = new Uint8Array(payload.input);
        if (!active()) return;
        output = bytes;
        outputProfile = result.profile;
        generatedSource = task === 'create' && result.detached ? payload.input : null;
        q('[data-sd-summary]').textContent = `${result.profile} DigestedData · 版本 ${result.version} · SM3 · 内容 ${result.contentLength == null ? '未附' : result.contentLength.toLocaleString('zh-CN') + ' 字节'}\n消息摘要：${window.WorkspaceAsn1Builder.hex(result.digest)}\n${result.calculated ? '计算摘要：' + window.WorkspaceAsn1Builder.hex(result.calculated) + '\n' : ''}仅核对摘要，不代表签名或来源可信。`;
        q('[data-sd-check-result]').hidden = task !== 'create';
        q('[data-sd-result]').hidden = false; displayOutput();
        status(task === 'create' ? '摘要消息已生成。' : result.verified === true ? '摘要核验通过。' : result.verified === false ? '摘要不一致。' : '消息解析完成；请附上分离的原始内容后核验。', result.verified === false);
      } catch (error) { if (active()) { clearOutput(); status(error.message || '处理失败', true); } }
      finally { if (revision === current) { controller = null; q('[data-sd-run]').disabled = false; q('[data-sd-cancel]').disabled = true; } }
    };
    return { element,
      capture(){return structuredClone({version:1,forms:globalThis.WorkspaceSessionRegistry.forms.capture(element),content:content.capture(),message:message.capture(),external:external.capture(),output,generatedSource,outputProfile,summary:q('[data-sd-summary]').textContent,status:q('[data-sd-status]').textContent,statusType:q('[data-sd-status]').dataset.state,checkResultHidden:q('[data-sd-check-result]').hidden,incomplete:!!controller});},
      restore(data){stop();clearOutput();globalThis.WorkspaceSessionRegistry.forms.restore(element,data.forms);content.restore(data.content);message.restore(data.message);external.restore(data.external);output=data.output?.slice()||null;generatedSource=data.generatedSource;outputProfile=data.outputProfile;mode(true);q('[data-sd-summary]').textContent=data.summary;q('[data-sd-check-result]').hidden=data.checkResultHidden;q('[data-sd-result]').hidden=!output;if(output)displayOutput();status(data.incomplete?'保存时任务未完成，输入已恢复；可重新执行。':data.status,data.statusType==='error');},
      pause() { if (controller) { stop(); clearOutput(); status('已切换页面，后台任务已取消；输入保留。'); } }, dispose() { disposed = true; stop(); clearOutput(); content.reset(); message.reset(); external.reset(); } };
  }
  function validateSession(data){if(!data||data.version!==1||!['SM2','SM9'].includes(data.outputProfile)||typeof data.summary!=='string'||typeof data.status!=='string'||(data.output!==null&&!(data.output instanceof Uint8Array))||(data.generatedSource!==null&&!(data.generatedSource instanceof Uint8Array)&&!(data.generatedSource instanceof Blob)))throw Error('摘要消息存档无效。');globalThis.WorkspaceSessionRegistry.forms.validate(data.forms);for(const k of ['content','message','external'])if(!data[k]||(data[k].original!==null&&!(data[k].original instanceof Blob)))throw Error('摘要消息原文件无效。');}
  window.WorkspaceSm2DigestedUi = Object.freeze({ create, validateSession });
})();
