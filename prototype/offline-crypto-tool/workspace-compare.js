(() => {
  "use strict";
  const wp = window.WorkspaceProductivity;
  if (!wp) return;
  const supportedPages = new Set([
    "block-cipher", "stream-cipher", "gcm", "ccm", "hash-algo", "mac", "sm2", "sm9", "rsa", "ecdsa", "mlkem", "attach-detach", "point-compress", "encoding", "hash-guess", "big-number", "mod", "logic", "byte-reverse", "prf", "kdf", "tls-key", "point-op", "password-kdf", "timestamp",
  ]);
  const workerThreshold = 120_000;
  const activeJobs = new WeakMap();
  const panelStates = new WeakMap();
  const trackedPanels = new Set();
  const restorePending = new Set();
  const expectedFileFormats = ['binary','utf8','hex','base64','base64url'];
  const maximumExpectedFileBytes = 1_000_000;
  const auxiliaryPanels = ".wp-file-hash-panel, .wp-heavy-panel";

  function outputs(page) {
    return [...page.querySelectorAll(".field-output")].map(field => ({ field, id: field.dataset.fieldId || "result", label: wp.fieldLabel(field), control: wp.fieldControl(field), primary: !field.closest(auxiliaryPanels) })).filter(item => item.control).sort((a, b) => Number(b.primary) - Number(a.primary));
  }

  function panelState(panel) {
    if (!panelStates.has(panel)) panelStates.set(panel, { revision: 0, copyToken: null, outputs: [], locks: new Set() });
    return panelStates.get(panel);
  }

  function byteFormat(field) {
    const f = String(wp.fieldFormat(field) || '').toLowerCase();
    if (f === 'hex' || f.includes('十六')) return 'hex';
    if (f === 'base64url') return 'base64url';
    if (f === 'base64') return 'base64';
    if (['字符串', 'utf8', 'utf-8', 'utf-8 字符串', 'utf8 字符串'].includes(f)) return 'utf8';
    return 'unknown';
  }
  function preferences(panel) {
    return {
      actualEncoding: panel.querySelector('[data-wp-actual-format]').value,
      expectedFormat: panel.querySelector('[data-wp-expected-format]').value,
      actualProvided: panel.querySelector('[data-wp-actual-empty]').checked,
      expectedProvided: panel.querySelector('[data-wp-expected-empty]').checked,
      expectedFile: panelState(panel).expectedFile || null,
      expectedFileFormat: panel.querySelector('[data-wp-expected-file-format]')?.value || 'binary',
      expectedFileLoaded: panelState(panel).expectedFileLoaded === true,
    };
  }
  function syncMode(panel) {
    panel.querySelector('[data-wp-binary-controls]').hidden = panel.querySelector('[data-wp-compare-mode]').value !== 'bytes-detail';
  }

  function snapshot(panel) {
    const page = panel.closest(".tool-page");
    const outputId = panel.querySelector("[data-wp-compare-output]").value;
    const matches = outputs(page).filter(output => output.id === outputId);
    const item = matches.length === 1 ? matches[0] : null;
    const pageId = page?.dataset.toolId || "";
    const record = wp.resultRecords?.get(pageId);
    const fileDigestPanel = item?.field.closest(".wp-file-hash-panel");
    return {
      page, pageId, outputId, field: item?.field, control: item?.control, ...preferences(panel),
      actualFormat: preferences(panel).actualEncoding === 'field' ? byteFormat(item?.field) : preferences(panel).actualEncoding,
      actual: String(item?.control?.value ?? ""),
      mode: panel.querySelector("[data-wp-compare-mode]").value,
      expected: panel.querySelector("[data-wp-expected]").value,
      historical: fileDigestPanel ? fileDigestPanel.dataset.digestStale === "true" : Boolean(item?.primary && (record?.stale || record?.lastAttemptIncomplete)),
    };
  }

  function unchanged(panel, captured) {
    drainLifecycle();
    if (!panel.isConnected) return false;
    const current = snapshot(panel);
    return ["page", "pageId", "outputId", "field", "control", "actual", "expected", "mode", "historical", "actualFormat", "expectedFormat", "actualProvided", "expectedProvided"].every(key => current[key] === captured[key]);
  }

  function setStatus(panel, state, message) {
    const status = panel.querySelector("[data-wp-compare-result]");
    status.dataset.state = state;
    delete status.dataset.historical;
    status.textContent = message;
    const detail = panel.querySelector('[data-wp-byte-detail]'); if (detail) { detail.hidden = true; detail.textContent = ''; }
    rememberPanel(panel);
  }
  function rememberPanel(panel) {
    const pageId=panel.closest('.tool-page')?.dataset.toolId;if(!pageId)return;
    const status=panel.querySelector('[data-wp-compare-result]'),s=panelState(panel);
    wp.state.comparisons.set(pageId,{...(wp.state.comparisons.get(pageId)||{}),...preferences(panel),outputId:panel.querySelector('[data-wp-compare-output]').value,mode:panel.querySelector('[data-wp-compare-mode]').value,expected:panel.querySelector('[data-wp-expected]').value,open:panel.open,historical:status.dataset.historical==='true',status:{state:status.dataset.state||'idle',text:status.textContent.replace(/^恢复的历史比对记录：/,'')},lastResult:s.lastResult||wp.state.comparisons.get(pageId)?.lastResult||null,lastInputs:s.lastInputs||wp.state.comparisons.get(pageId)?.lastInputs||null});
  }
  function restorePanel(panel) {
    const pageId=panel.closest('.tool-page')?.dataset.toolId,saved=wp.state.comparisons.get(pageId);
    if(!saved||(!restorePending.has(pageId)&&!saved.historical))return;restorePending.delete(pageId);
    const s=panelState(panel);s.lastResult=saved.lastResult;s.lastInputs=saved.lastInputs;panel.open=!!saved.open;
    if(saved.lastResult)presentResult(panel.querySelector('[data-wp-compare-result]'),saved.lastResult,true);
    const status=panel.querySelector('[data-wp-compare-result]');if(saved.status){status.dataset.state=saved.status.state==='working'?'idle':saved.status.state;status.dataset.historical='true';status.textContent=`恢复的历史比对记录：${saved.status.state==='working'?'保存时运行中，未完成。':saved.status.text}`;}
  }

  function invalidate(panel, message = "内容已变化，请重新比对；上次结论不再适用于当前内容。") {
    const state = panelState(panel);
    state.revision++;
    state.copyToken = null;
    state.importToken = null;
    const job = activeJobs.get(panel);
    // Revoke ownership before aborting: an old rejection/finally must not
    // replace a newer status or unlock controls belonging to the next task.
    activeJobs.delete(panel);
    job?.controller.abort();
    if (panel.isConnected) { updateBusy(panel, false); setStatus(panel, "idle", message); }
  }

  function ownsJob(panel, job) {
    drainLifecycle();
    if (activeJobs.get(panel) !== job || panelState(panel).revision !== job.revision || !panel.isConnected) return false;
    if (unchanged(panel, job.snapshot)) return true;
    invalidate(panel);
    return false;
  }

  function inferredMode(field) {
    const format = wp.fieldFormat(field).toLocaleLowerCase("zh-CN");
    if (format.includes("十六") || format === "hex") return "hex";
    if (format.includes("base64")) return "base64";
    return "text-exact";
  }

  function renderPanel(page) {
    const pageId = page.dataset.toolId || "";
    if (!supportedPages.has(pageId)) return;
    const existing = page.querySelector(".wp-compare-panel");
    if (existing) { syncOutputs(existing); return; }
    const resultFields = outputs(page);
    if (!resultFields.length) return;
    const saved = { ...(wp.state.comparisons.get(pageId) || { outputId: resultFields[0].id, mode: inferredMode(resultFields[0].field) === 'text-exact' ? 'text-exact' : 'bytes-detail', expected: "" }) };
    if (!resultFields.some(item => item.id === saved.outputId)) saved.outputId = resultFields[0].id;
    const panel = document.createElement("details");
    panel.className = "wp-compare-panel";
    panel.innerHTML = `<summary>预期结果比对 <span>可选 · 大文本自动后台执行</span></summary><div class="wp-compare-grid"><label>实际结果字段<select data-wp-compare-output>${resultFields.map(item => `<option value="${wp.escapeHtml(item.id)}"${item.id === saved.outputId ? " selected" : ""}>${wp.escapeHtml(item.label)}</option>`).join("")}</select></label><label>比对方式<select data-wp-compare-mode><option value="bytes-detail">按字节精确比对（编码可不同）</option><option value="hex">Hex字节</option><option value="base64">Base64/Base64url字节</option><option value="text-exact">文本完全一致</option><option value="text-space">文本忽略空白</option></select></label><label class="wp-compare-expected">预期值<textarea data-wp-expected placeholder="粘贴标准向量、设备输出或接口文档中的预期结果"></textarea></label></div><div class="wp-compare-actions"><button type="button" data-wp-run-compare>开始比对</button><button type="button" data-wp-cancel-compare hidden>取消</button><button type="button" data-wp-copy-actual>复制实际结果</button></div><p class="wp-compare-result" data-wp-compare-result role="status" aria-live="polite">尚未比对。预期值和原文件可随工作区保存。</p>`;
    panel.querySelector("[data-wp-compare-mode]").value = saved.mode;
    panel.querySelector("[data-wp-expected]").value = saved.expected;
    const formatOptions = '<option value="hex">Hex</option><option value="base64">Base64（标准填充）</option><option value="base64url">Base64url</option><option value="utf8">UTF-8 字符串</option>';
    const binary = document.createElement('div'); binary.dataset.wpBinaryControls = ''; binary.className = 'wp-compare-grid';
    binary.innerHTML = `<label>实际值编码<select data-wp-actual-format><option value="field">使用实际结果字段的编码</option>${formatOptions}</select></label><label>预期值编码<select data-wp-expected-format>${formatOptions}</select></label><label><input type="checkbox" data-wp-actual-empty>允许实际值为0字节（不是尚未计算）</label><label><input type="checkbox" data-wp-expected-empty>允许预期值为0字节</label>`;
    panel.querySelector('.wp-compare-grid').after(binary);
    panel.querySelector('[data-wp-actual-format]').value = saved.actualEncoding || 'field';
    const initialField = resultFields.find(x => x.id === saved.outputId)?.field;
    panel.querySelector('[data-wp-expected-format]').value = saved.expectedFormat || (byteFormat(initialField) === 'unknown' ? 'hex' : byteFormat(initialField));
    panel.querySelector('[data-wp-actual-empty]').checked = saved.actualProvided === true;
    panel.querySelector('[data-wp-expected-empty]').checked = saved.expectedProvided === true;
    const fileRow = document.createElement('div'); fileRow.className = 'wp-compare-grid';
    fileRow.innerHTML = '<label>预期文件<input type="file" data-wp-expected-file></label><label>文件内容<select data-wp-expected-file-format><option value="binary">原始二进制字节</option><option value="utf8">UTF-8 文本</option><option value="hex">UTF-8 编码的 Hex 文本</option><option value="base64">UTF-8 编码的 Base64 文本</option><option value="base64url">UTF-8 编码的 Base64url 文本</option></select></label><div class="wp-compare-actions"><button type="button" data-wp-import-expected>读取预期文件</button></div>';
    binary.after(fileRow);
    const imported = panelState(panel); imported.expectedFile = saved.expectedFile || null; imported.expectedFileLoaded = saved.expectedFileLoaded === true;
    panel.querySelector('[data-wp-expected-file-format]').value = saved.expectedFileFormat || 'binary';
    if (imported.expectedFile) { const transfer = new DataTransfer(); transfer.items.add(imported.expectedFile); panel.querySelector('[data-wp-expected-file]').files = transfer.files; }
    const detail = document.createElement('pre'); detail.dataset.wpByteDetail = ''; detail.hidden = true;
    detail.style.whiteSpace = 'pre-wrap'; detail.style.overflowWrap = 'anywhere'; detail.setAttribute('aria-label', '字节差异详情'); panel.append(detail);
    syncMode(panel);
    const mainOutputs = resultFields.filter(item => item.primary);
    const lastOutput = (mainOutputs.length ? mainOutputs : resultFields).at(-1).field;
    let anchor = lastOutput.closest(".tool-result-section, .tool-results, .protocol-output, .cert-output") || lastOutput.closest(".tool-grid") || lastOutput;
    const actions = page.querySelector(".operation-controls, .command-section");
    if (actions && (anchor.compareDocumentPosition(actions) & Node.DOCUMENT_POSITION_FOLLOWING)) anchor = actions;
    anchor.insertAdjacentElement("afterend", panel);
    panelState(panel).outputs = resultFields;
    trackedPanels.add(panel);
    restorePanel(panel);
  }

  function syncOutputs(panel) {
    const state = panelState(panel), current = outputs(panel.closest(".tool-page"));
    if (state.outputs.length === current.length && state.outputs.every((old, i) =>
      ["field", "control", "id", "label"].every(key => old[key] === current[i][key]))) return;
    const select = panel.querySelector("[data-wp-compare-output]"), selected = select.value;
    const previous = state.outputs.filter(item => item.id === selected), next = current.filter(item => item.id === selected);
    const sourceChanged = previous.length !== 1 || next.length !== 1 || previous[0].field !== next[0].field || previous[0].control !== next[0].control;
    state.outputs = current;
    const choices = current.map(item => {
      const option = document.createElement("option"); option.value = item.id; option.textContent = item.label; return option;
    });
    if (!current.some(item => item.id === selected)) {
      const option = document.createElement("option"); option.value = "";
      option.textContent = "请选择实际结果字段（原字段已移除）"; choices.unshift(option);
    }
    select.replaceChildren(...choices);
    select.value = current.some(item => item.id === selected) ? selected : "";
    if (sourceChanged) invalidate(panel, "实际结果字段已变化，请重新选择或比对；预期值保留。");
  }

  function updateBusy(panel, busy) {
    const state = panelState(panel);
    panel.querySelector("[data-wp-cancel-compare]").hidden = !busy;
    const controls = panel.querySelectorAll("[data-wp-run-compare], [data-wp-compare-output], [data-wp-compare-mode], [data-wp-expected], [data-wp-binary-controls] select, [data-wp-binary-controls] input");
    if (busy) {
      for (const control of controls) if (!control.disabled) { state.locks.add(control); control.disabled = true; }
    } else {
      // Restore only locks acquired by this comparison, never another caller's.
      for (const control of state.locks) if (control.dataset.operationLocked !== "true") control.disabled = false;
      state.locks.clear();
      // A main calculation may have started while the comparison was running.
      // Let the existing app lock/release contract acquire these restored inputs.
      if (typeof syncOperationLock === "function") syncOperationLock();
    }
  }

  function validateResult(result, captured) {
    const invalid = () => { throw Error("比对返回结果的类型、范围或状态不一致，未采用本次结论。"); };
    const count = n => Number.isSafeInteger(n) && n >= 0 && n <= 2_000_000;
    if (!result || typeof result.equal !== "boolean" || !count(result.actualLength) || !count(result.expectedLength)) invalid();
    const total = Math.max(result.actualLength, result.expectedLength), common = Math.min(result.actualLength, result.expectedLength);
    const unit = captured.mode.startsWith("text-") ? "字符" : "字节";
    if (result.unit !== unit || !Number.isSafeInteger(result.firstDifference) ||
      (result.equal ? result.firstDifference !== -1 || result.actualLength !== result.expectedLength : result.firstDifference < 0 || result.firstDifference >= total)) invalid();
    if (captured.mode !== "bytes-detail") return;
    if (result.schema !== "oct.byte-comparison.v1" || result.actualFormat !== captured.actualFormat || result.expectedFormat !== captured.expectedFormat ||
      result.lengthDelta !== result.actualLength - result.expectedLength || !count(result.differenceCount) || result.differenceCount > total ||
      (result.equal ? result.differenceCount !== 0 || result.lastDifference !== -1 : result.differenceCount === 0 || !Number.isSafeInteger(result.lastDifference) || result.lastDifference < result.firstDifference || result.lastDifference >= total) ||
      !count(result.commonPrefix) || !count(result.commonSuffix) || result.commonPrefix + result.commonSuffix > common ||
      !Array.isArray(result.ranges) || !count(result.rangeCount) || result.ranges.length !== Math.min(result.rangeCount, 16) || result.rangesTruncated !== (result.rangeCount > 16) ||
      !Array.isArray(result.context) || result.context.length > 17 || typeof result.semantics !== "string") invalid();
    let lastEnd = -1;
    for (const range of result.ranges) {
      if (!range || !count(range.start) || !count(range.endExclusive) || range.start <= lastEnd || range.endExclusive <= range.start || range.endExclusive > total) invalid();
      lastEnd = range.endExclusive;
    }
    const byte = v => Number.isInteger(v) && v >= 0 && v <= 255;
    for (const row of result.context) if (!row || !count(row.offset) || row.offset >= total ||
      (row.offset < result.actualLength ? !byte(row.actual) : row.actual !== null) ||
      (row.offset < result.expectedLength ? !byte(row.expected) : row.expected !== null)) invalid();
  }

  function presentResult(status, result, historical) {
    status.dataset.state = historical ? "idle" : result.equal ? "success" : "error";
    status.dataset.historical = String(historical);
    const execution = result.execution === "worker" ? "（后台线程）" : "";
    // Legacy text comparisons report JS string offsets (UTF-16 code units),
    // unlike the code-point counts in the field inspector. Name that unit.
    const unit = result.unit === "字符" ? "UTF-16码元" : result.unit;
    status.textContent = result.equal
      ? `一致${execution}：实际与预期均为 ${result.actualLength} ${unit}。`
      : `不一致${execution}：实际 ${result.actualLength} ${unit}，预期 ${result.expectedLength} ${unit}；首个差异位于第 ${result.firstDifference + 1} ${unit}。`;
    const detail = status.closest('.wp-compare-panel').querySelector('[data-wp-byte-detail]');
    detail.hidden = result.schema !== 'oct.byte-comparison.v1';
    if (!detail.hidden) {
      const h = n => n === null ? '--' : n.toString(16).padStart(2, '0');
      detail.textContent = [
        `编码：实际 ${result.actualFormat}；预期 ${result.expectedFormat}。长度差（实际−预期）：${result.lengthDelta} 字节。`,
        `差异位置共 ${result.differenceCount} 个；相同前缀 ${result.commonPrefix} 字节；末尾相同部分 ${result.commonSuffix} 字节。`,
        result.equal ? '解码后字节完全相同。' : `首个差异偏移 ${result.firstDifference}；最后差异偏移 ${result.lastDifference}（偏移从0开始）。`,
        result.rangeCount ? `差异区间 [起点, 终点)：${result.ranges.map(r => `[${r.start}, ${r.endExclusive})`).join('，')}${result.rangesTruncated ? `；仅列前16段，共${result.rangeCount}段` : ''}` : '',
        result.context.length ? '首个差异附近：偏移 / 实际 / 预期（--表示该侧没有字节）\n' + result.context.map(r => `${r.offset} / ${h(r.actual)} / ${h(r.expected)}`).join('\n') : '',
        result.semantics,
      ].filter(Boolean).join('\n');
    }
    if (historical) status.textContent = `历史结果比对（不代表当前输入）：${status.textContent}`;
  }

  async function runCompare(panel) {
    drainLifecycle(); syncOutputs(panel);
    if (activeJobs.has(panel)) return;
    if(panelState(panel).importToken || panelState(panel).expectedFile && !panelState(panel).expectedFileLoaded) {setStatus(panel,'error','预期文件尚未读取完成，请先读取预期文件。');return;}
    const captured = snapshot(panel);
    const { pageId, outputId, mode, expected, actual } = captured;
    const status = panel.querySelector("[data-wp-compare-result]");
    wp.state.comparisons.set(pageId, { outputId, mode, expected, ...preferences(panel) });
    const state = panelState(panel);
    state.revision++;
    state.copyToken = null;
    if (!captured.control?.isConnected) { setStatus(panel, "error", "实际结果字段不存在或标识重复，不能作为0字节结果；请明确选择。"); return; }
    if (!["bytes-detail", "hex", "base64", "text-exact", "text-space"].includes(mode)) { setStatus(panel, "error", "请选择明确支持的比对方式，未回退为文本比对。"); return; }
    if (!actual && !(mode === 'bytes-detail' && captured.actualProvided)) { setStatus(panel, "error", "实际结果为空，请先执行本页功能。"); return; }
    if (!expected && !(mode === 'bytes-detail' && captured.expectedProvided)) { setStatus(panel, "error", "请填写预期值。"); return; }

    setStatus(panel, 'working', '正在比对…');
    const controller = new AbortController();
    const job = { controller, token: Symbol("comparison"), revision: state.revision, snapshot: captured };
    activeJobs.set(panel, job);
    updateBusy(panel, true);
    try {
      const useWorker = actual.length + expected.length >= workerThreshold && wp.workerSupported?.();
      let result;
      if (useWorker) {
        status.dataset.state = "working";
        status.textContent = "正在后台比对… 0%";
        result = await wp.runWorkerTask("compare", { actual, expected, mode, actualFormat: captured.actualFormat, expectedFormat: captured.expectedFormat, actualProvided: captured.actualProvided, expectedProvided: captured.expectedProvided }, {
          signal: controller.signal,
          timeoutMs: 60_000,
          onProgress: progress => {
            if (!ownsJob(panel, job)) return;
            status.textContent = `正在后台比对… ${Math.max(0, Math.min(100, Math.round(progress * 100)))}%`;
          },
        });
      } else {
        if (mode === 'bytes-detail') {
          if (!window.WorkspaceByteComparison) throw Error('字节比对模块未加载。');
          result = await window.WorkspaceByteComparison.compare(captured, { cancelled: () => controller.signal.aborted });
        } else result = wp.compareValues(actual, expected, mode);
        result.execution = "main";
      }
      if (!ownsJob(panel, job)) return;
      validateResult(result, captured);
      const {page,field,control,...inputs}=captured;
      state.lastResult=result;state.lastInputs=inputs;
      presentResult(status, result, captured.historical);
      rememberPanel(panel);
    } catch (error) {
      if (!ownsJob(panel, job)) return;
      const aborted = error?.name === "AbortError" || error?.code === "ABORT_ERR";
      setStatus(panel, aborted ? "idle" : "error", aborted
        ? "后台比对已取消，未应用本次结果。"
        : error?.message || String(error));
    } finally {
      if (activeJobs.get(panel) === job) {
        activeJobs.delete(panel);
        if (panel.isConnected) updateBusy(panel, false);
      }
    }
  }

  async function importExpected(panel) {
    drainLifecycle();
    const state = panelState(panel), control = panel.querySelector('[data-wp-expected-file]');
    const file = control.files?.[0] || state.expectedFile, format = panel.querySelector('[data-wp-expected-file-format]').value;
    if (!file) { setStatus(panel,'error','请先选择预期文件；空文件可以选择并读取。'); return; }
    invalidate(panel,'正在读取预期文件…');
    state.expectedFile=file; state.expectedFileLoaded=false;
    const token=Symbol('expected file'),revision=state.revision; state.importToken=token;
    const current=()=>{drainLifecycle();return panel.isConnected&&state.importToken===token&&state.revision===revision&&state.expectedFile===file&&panel.querySelector('[data-wp-expected-file-format]').value===format;};
    rememberPanel(panel);
    panel.querySelector('[data-wp-cancel-compare]').hidden=false;
    try {
      if (!expectedFileFormats.includes(format)) throw Error('请选择明确的文件内容格式。');
      if (file.size>maximumExpectedFileBytes) throw Error('预期文件最多 1,000,000 字节；更大的文件请使用独立文件比较。');
      const bytes=new Uint8Array(await file.arrayBuffer()); if(!current())return;
      if(bytes.length!==file.size)throw Error('预期文件读取长度与实际文件大小不一致。');
      let text;
      if(format==='binary'){const parts=[];for(let start=0;start<bytes.length;start+=16384)parts.push(Array.from(bytes.subarray(start,start+16384),b=>b.toString(16).padStart(2,'0')).join(''));text=parts.join('');}
      else {try{text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}catch{throw Error('预期文本文件不是有效 UTF-8；请改选原始二进制字节或先转换编码。');} WorkspaceByteComparison.decode(text,format,'预期文件');}
      if(!current())return;
      panel.querySelector('[data-wp-expected]').value=text;
      panel.querySelector('[data-wp-expected-format]').value=format==='binary'?'hex':format;
      panel.querySelector('[data-wp-compare-mode]').value='bytes-detail';
      panel.querySelector('[data-wp-expected-empty]').checked=WorkspaceByteComparison.decode(text,format==='binary'?'hex':format,'预期文件').length===0;
      state.expectedFileLoaded=true; state.importToken=null; syncMode(panel);
      panel.querySelector('[data-wp-cancel-compare]').hidden=true;
      setStatus(panel,'idle',`已读取 ${file.name}（${file.size.toLocaleString()} 字节）；请开始比对。`);
    }catch(error){if(current()){state.importToken=null;panel.querySelector('[data-wp-cancel-compare]').hidden=true;setStatus(panel,'error',`预期文件读取失败：${error.message} 原预期值保留。`);}}
  }

  async function copyActual(panel) {
    drainLifecycle(); syncOutputs(panel);
    const captured = snapshot(panel), value = captured.actual;
    if (!value) return;
    const state = panelState(panel), revision = state.revision, token = Symbol("copy actual");
    state.copyToken = token;
    const ownsCopy = () => {
      drainLifecycle();
      return state.copyToken === token && state.revision === revision && !activeJobs.has(panel) && unchanged(panel, captured);
    };
    try {
      await navigator.clipboard.writeText(value);
      if (ownsCopy()) setStatus(panel, "idle", captured.historical ? "历史实际结果已复制，不代表当前输入的计算结果。" : "实际结果已复制。");
    } catch {
      if (ownsCopy()) setStatus(panel, "idle", "浏览器未允许写入剪贴板，请使用结果字段自带的复制按钮。");
    }
  }

  function enhancePage() {
    for (const panel of trackedPanels) {
      if (panel.isConnected) continue;
      invalidate(panel);
      trackedPanels.delete(panel);
    }
    const page = wp.activePage(); if (page) renderPanel(page);
  }
  document.addEventListener("click", event => {
    const imported = event.target.closest('[data-wp-import-expected]');
    if(imported){event.preventDefault();void importExpected(imported.closest('.wp-compare-panel'));return;}
    const compare = event.target.closest("[data-wp-run-compare]");
    if (compare) { event.preventDefault(); void runCompare(compare.closest(".wp-compare-panel")); return; }
    const cancel = event.target.closest("[data-wp-cancel-compare]");
    if (cancel) { event.preventDefault(); invalidate(cancel.closest(".wp-compare-panel"), "后台比对已取消，未应用本次结果。"); return; }
    const copy = event.target.closest("[data-wp-copy-actual]");
    if (copy) { event.preventDefault(); void copyActual(copy.closest(".wp-compare-panel")); }
  });
  function rememberComparison(event) {
    const panel = event.target.closest(".wp-compare-panel");
    if (!panel) return;
    if(event.target.matches('[data-wp-expected-file],[data-wp-expected-file-format]')) {
      const s=panelState(panel); s.expectedFile=panel.querySelector('[data-wp-expected-file]').files?.[0]||null; s.expectedFileLoaded=false;
      invalidate(panel,'预期文件或格式已变化，请读取预期文件后再比对。');return;
    }
    if(event.target.matches('[data-wp-expected]')) {const s=panelState(panel);s.expectedFile=null;s.expectedFileLoaded=false;panel.querySelector('[data-wp-expected-file]').value='';}
    const pageId = panel.closest(".tool-page")?.dataset.toolId || "";
    wp.state.comparisons.set(pageId, {
      ...(wp.state.comparisons.get(pageId)||{}),
      ...preferences(panel),
      outputId: panel.querySelector("[data-wp-compare-output]").value,
      mode: panel.querySelector("[data-wp-compare-mode]").value,
      expected: panel.querySelector("[data-wp-expected]").value,
    });
    syncMode(panel); invalidate(panel);
  }
  document.addEventListener("input", rememberComparison);
  document.addEventListener("change", rememberComparison);
  function fieldChanged(event) {
    const target = event.target;
    if (!target?.closest || target.closest(".wp-compare-panel")) return;
    const page = target.closest(".tool-page"), panel = page?.querySelector(".wp-compare-panel");
    if (!panel) return;
    const field = target.closest(".field");
    const selectedOutput = panel.querySelector("[data-wp-compare-output]").value;
    if (field?.classList.contains("field-output")) {
      if (field.dataset.fieldId === selectedOutput) invalidate(panel, "实际结果或其格式已变化，请重新比对。");
    } else if (!target.closest(auxiliaryPanels) && target.closest(".field, .tool-option, .algorithm-row")) {
      invalidate(panel, "主输入或参数已变化；如继续比对保留的旧结果，请注意它不代表当前输入。");
    }
  }
  document.addEventListener("input", fieldChanged);
  document.addEventListener("change", fieldChanged);
  document.addEventListener("click", event => {
    if (event.target.closest(".segment, .option-button")) fieldChanged(event);
  });
  for (const name of ["workspace:input-changed", "workspace:output-changed"]) {
    document.addEventListener(name, event => {
      const { pageId, fieldId } = event.detail || {};
      if (!pageId) return;
      for (const panel of trackedPanels) {
        if (!panel.isConnected || panel.closest(".tool-page")?.dataset.toolId !== pageId) continue;
        if (name === "workspace:output-changed" && fieldId && panel.querySelector("[data-wp-compare-output]").value !== fieldId) continue;
        invalidate(panel, name === "workspace:output-changed" ? "实际结果已更新，请重新比对。" : "主输入或参数已变化；保留的旧比对结论已失效。");
      }
    });
  }
  function readLifecycle(records) {
    for (const record of records) for (const node of record.removedNodes) {
      if (node.nodeType !== 1) continue;
      for (const panel of trackedPanels) if (node === panel || node.contains(panel) || panelState(panel).outputs.filter(item => item.id === panel.querySelector("[data-wp-compare-output]").value).some(item =>
        node === item.field || node.contains(item.field) || node === item.control || node.contains(item.control))) {
        invalidate(panel, "结果来源或比对面板已重新挂载，旧任务已取消；请重新比对。");
      }
    }
  }
  function drainLifecycle() { readLifecycle(observer.takeRecords()); }
  const observer = new MutationObserver(records => { readLifecycle(records); queueMicrotask(enhancePage); });
  const content = document.getElementById("content");
  if (content) observer.observe(content, { childList: true, subtree: true });
  enhancePage();
  Object.assign(wp, { enhanceComparison: enhancePage, supportedComparePages: supportedPages, compareWorkerThreshold: workerThreshold });
  globalThis.WorkspaceSessionRegistry?.register('comparison', {
    capture({pageIds}={}) { for(const panel of trackedPanels)if(panel.isConnected)rememberPanel(panel);const selected=pageIds&&new Set(pageIds);return {version:1,comparisons:[...wp.state.comparisons].filter(([id])=>!selected||selected.has(id)).map(([id,value])=>[id,{...value}])}; },
    validate(data) { if(data?.version!==1||!Array.isArray(data.comparisons))throw Error('工作区比对记录格式无效。');const seen=new Set();for(const [id,s] of data.comparisons){if(!supportedPages.has(id)||seen.has(id)||!s||typeof s.expected!=='string'||typeof s.outputId!=='string'||!['bytes-detail','hex','base64','text-exact','text-space'].includes(s.mode))throw Error('工作区比对参数无效。');seen.add(id);if(s.expectedFile!==undefined&&s.expectedFile!==null&&!(s.expectedFile instanceof File)||s.expectedFileFormat!==undefined&&!expectedFileFormats.includes(s.expectedFileFormat)||s.expectedFileLoaded!==undefined&&typeof s.expectedFileLoaded!=='boolean')throw Error('工作区预期文件或内容格式无效。');if(s.status&&(typeof s.status.text!=='string'||!['idle','working','success','error','warning'].includes(s.status.state)))throw Error('工作区比对状态无效。');if(s.lastResult){if(!s.lastInputs||typeof s.lastInputs.actual!=='string'||typeof s.lastInputs.expected!=='string')throw Error('工作区比对原始值缺失。');validateResult(s.lastResult,s.lastInputs);}} },
    restore(data) { for(const panel of trackedPanels)invalidate(panel,'已打开工作区，旧比对任务已取消。');wp.state.comparisons.clear();restorePending.clear();for(const [id,s] of data.comparisons){wp.state.comparisons.set(id,{...s,historical:true});restorePending.add(id);} },
    afterRender() { enhancePage();for(const panel of trackedPanels)if(panel.isConnected)restorePanel(panel); }
  });
})();
