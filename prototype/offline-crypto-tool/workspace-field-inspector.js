/* One footer per control; typed counters share the same source revision. */
(() => {
  "use strict";
  const wp = window.WorkspaceProductivity, inspection = window.WorkspaceValueInspection;
  if (!wp || !inspection || wp.fieldInspectionVersion === 2) return;
  const workerThreshold = 120_000, debounceMs = 120, maxWorkers = 2;
  const records = new Map(), queue = [];
  const fileHexFields = {
    'file-cipher': ['keyHex', 'nonceHex', 'saltHex', 'aadHex', 'tagHex'],
    'file-signature': ['signatureHex'],
    'file-digest': ['keyHex', 'expectedHex'],
  };
  let metaSequence = 0, jobSequence = 0, workers = 0, pageTimer = null, disposed = false;
  const setText = (element, text) => { if (element.textContent !== text) element.textContent = text; };
  function inspectableControl(field) {
    // Upload buttons may contain a hidden file picker. It must not take ownership
    // away from the editable textarea or the result's text control.
    const control = wp.fieldControl(field) || field?.querySelector('input[type="file"]');
    if (!control) return null;
    if (control.matches?.("textarea.cert-analysis-raw") && field.querySelector(".cert-analysis-output")) return null;
    if (control.type === "file") return control;
    if (control.tagName === "SELECT" || ["checkbox", "radio", "button", "submit"].includes(control.type)) return null;
    if (fileHexFields[field.closest('.tool-page')?.dataset.toolId]?.includes(field.dataset.fieldId)) return control;
    // Output-size parameters are numbers of bytes, not byte-bearing text.
    // Their original input and operation validation remain authoritative.
    if (['prf', 'kdf', 'password-kdf', 'tls-key'].includes(field.closest('.tool-page')?.dataset.toolId) && field.dataset.fieldId === 'length') return null;
    if (window.WorkspaceMaterialRouting?.fieldContract?.(field.closest(".tool-page")?.dataset.toolId, field.dataset.fieldId)?.inspection) return control;
    const descriptor = `${field.dataset.fieldId || ""} ${wp.fieldLabel(field)}`;
    return control.tagName === "TEXTAREA" || control.type === "number" || field.querySelector(".segmented .segment") || /输入|输出|数据|内容|消息|原文|明文|密文|证书|公钥|私钥|签名|摘要|随机|nonce|iv|token|key|secret|certificate|signature|digest|cipher|message|data|result/i.test(descriptor) ? control : null;
  }
  function metadataElement(field, control) {
    let element = field.querySelector(".wp-field-inspection");
    const toolbar = field.querySelector(".field-toolbar");
    if (!element) {
      element = document.createElement(toolbar ? "span" : "p");
      element.className = "wp-field-inspection"; element.id = `wp-field-inspection-${++metaSequence}`;
      element.dataset.state = "empty";
      if (toolbar) { element.dataset.inline = "true"; toolbar.prepend(element); }
      else (field.querySelector(".field-shell") || control).insertAdjacentElement("afterend", element);
    }
    for (const counter of field.querySelectorAll(".byte-count")) { counter.hidden = true; counter.setAttribute("aria-hidden", "true"); }
    const ids = new Set((control.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean)); ids.add(element.id);
    const describedBy = [...ids].join(" ");
    if (control.getAttribute("aria-describedby") !== describedBy) control.setAttribute("aria-describedby", describedBy);
    return element;
  }
  function mathIntegerFormat(field) {
    const pageId=field.closest('.tool-page')?.dataset.toolId, id=field.dataset.fieldId;
    const scalar=(['logic','big-number'].includes(pageId)&&['numberA','numberB'].includes(id)) ||
      (pageId==='mod'&&['numberA','modulus','exponent'].includes(id)) ||
      (pageId==='point-op'&&id==='pointQ'&&activeOption('operation')==='点乘');
    if(!scalar)return '';
    const format=wp.fieldFormat(field);
    // Decimal mathematical controls also accept an explicit ±0x literal.
    return format==='十六进制'?'integer-hex-signed':format==='十进制'?'integer-auto-signed':'';
  }
  function inspectionFormat(field, control) {
    const pageId = field.closest(".tool-page")?.dataset.toolId || "";
    // Independent file parameters have fixed byte encodings, without segmented
    // format controls. Match their actual parsers; never count Hex as UTF-8.
    if (fileHexFields[pageId]?.includes(field.dataset.fieldId)) {
      return pageId === 'file-digest' && field.dataset.fieldId === 'expectedHex' ? 'hex-whitespace-prefix' : 'hex-whitespace';
    }
    if (pageId === "encoding" && ["input", "result"].includes(field.dataset.fieldId)) {
      let format = wp.fieldFormat(field);
      if (format === "自动识别" && typeof detectEncodingSourceFormat === "function") format = detectEncodingSourceFormat(control.value);
      // Byte encodings use decoded bytes. Other representations keep their exact
      // selected label and literal character count, never pretend to be UTF-8.
      return /^(?:十六进制|base16|base64|base64url|binary)$/i.test(format) ? format : `representation:${format}`;
    }
    const mathematical=mathIntegerFormat(field);if(mathematical)return mathematical;
    const typed = window.WorkspaceMaterialRouting?.inspectionFormat?.(pageId, field.dataset.fieldId || "", id => {
      try { return typeof activeOption === "function" ? activeOption(id) : ""; } catch { return ""; }
    });
    return typed || (control?.type === "number" ? "integer-decimal-signed" : wp.fieldFormat(field));
  }
  function snapshot(field, control) {
    const pageId = field.closest(".tool-page")?.dataset.toolId || "", fieldId = field.dataset.fieldId || "";
    const stored = wp.getInputFile?.(pageId, fieldId);
    const selectedFiles = control.type === "file" ? Array.from(control.files || []) : [];
    const retained = !stored && !selectedFiles.length && control.type === "file" && typeof storedUploadForField === 'function' ? storedUploadForField(pageId, fieldId) : null;
    const file = stored?.file || selectedFiles[0] || null;
    const prepared = file && wp.preparedInputSource?.(pageId, fieldId, file);
    const value=String(typeof harOriginalFieldValue === "function" ? harOriginalFieldValue(field, control) : control.value ?? ""), mathParameter=Boolean(mathIntegerFormat(field));
    // Same grouping and positive-sign spelling as P.math.integer. Only a
    // statistics copy is normalized; editable, copied and retained data stay exact.
    const compact=mathParameter&&value.length<=inspection.MAX_INSPECT_CHARACTERS?value.replace(/\s/g,''):value;
    const inspectionValue=mathParameter?compact.replace(/^\+(?=(?:0x)?[0-9a-f]+$)/i,''):value;
    return { control, pageId, value, inspectionValue, mathParameter,
      ignoredMathWhitespace:mathParameter?value.length-compact.length:0, format: inspectionFormat(field, control), file,
      storedFormat: stored?.format, displayValue: stored?.displayValue, preparedBytes: prepared?.bytes?.length,
      retained, fileName: stored?.name || selectedFiles[0]?.name || retained?.name || '',
      fileSize: stored?.size ?? retained?.size ?? (selectedFiles.length ? selectedFiles.reduce((sum, item) => sum + item.size, 0) : null), fileCount: selectedFiles.length || (file || retained ? 1 : 0) };
  }
  function same(a, b) { return a && b && Object.keys(a).every(key => a[key] === b[key]); }
  function current(field, item) { return field.isConnected && inspectableControl(field) === item.source.control && item === records.get(field) && same(item.source, snapshot(field, item.source.control)); }
  function render(field, item, result) {
    if (!current(field, item)) return;
    const element = item.element;
    if(item.source.mathParameter&&item.source.value.length<=inspection.MAX_INSPECT_CHARACTERS){
      const original=item.source.value;
      result={...result,characters:inspection.codePointLength(original),sourceCodeUnits:original.length,
        sourceUtf8Bytes:new TextEncoder().encode(original).length,
        ignoredCharacters:(result.ignoredCharacters||0)+item.source.ignoredMathWhitespace};
    }
    element.hidden = Boolean(result.empty) && !element.dataset.inline;
    element.dataset.state = result.empty ? "empty" : result.valid ? "valid" : "error";
    for (const key of ["bytes", "bits", "characters", "sourceUtf8Bytes", "hexCharacters", "base64Characters"]) {
      if (Number.isSafeInteger(result[key])) element.dataset[key] = String(result[key]); else delete element.dataset[key];
    }
    let message = inspection.describeInspection(result);
    if (item.source.file) message = `原文件 ${item.source.fileSize.toLocaleString("zh-CN")} 字节 · ${message}`;
    setText(element, message); item.done = true;
  }
  function cancel(item) {
    if (!item || item.cancelled) return;
    item.cancelled = true;
    if (item.worker) { item.worker.terminate(); item.worker = null; workers--; }
    clearTimeout(item.timeout); item.resolve?.(null); item.resolve = null;
  }
  function settle(field, item, result, error) {
    if (!item.cancelled && current(field, item)) {
      render(field, item, error ? { valid: false, error } : result);
    }
    cancel(item); pump();
  }
  function pump() {
    while (!disposed && workers < maxWorkers && queue.length) {
      const { field, item } = queue.shift();
      if (item.cancelled || !current(field, item)) { cancel(item); continue; }
      try {
        item.worker = new Worker(new URL('./workers/value-inspection-worker.js?v=20261024-detail1', document.baseURI)); workers++;
        item.timeout = setTimeout(() => settle(field, item, null, "长度统计超过45秒，未显示旧长度。"), 45000);
        item.worker.onmessage = event => {
          if (event.data?.id !== item.id) return;
          if (event.data.error) settle(field, item, null, event.data.error.message);
          else if (event.data.result?.lengthSchema !== 2) settle(field, item, null, "统计线程版本不一致，请刷新页面。");
          else settle(field, item, event.data.result);
        };
        item.worker.onerror = event => settle(field, item, null, event.message || "长度统计线程加载失败。");
        item.worker.addEventListener("messageerror", () => settle(field, item, null, "长度统计结果无法反序列化，未显示旧长度。"));
        item.worker.postMessage({ id: item.id, value: item.source.inspectionValue, format: item.source.format });
      } catch (error) { settle(field, item, null, error?.message || String(error)); }
    }
  }
  function inspectField(field) {
    if (disposed || !field?.isConnected) return Promise.resolve(null);
    const control = inspectableControl(field); if (!control) return Promise.resolve(null);
    const element = metadataElement(field, control), source = snapshot(field, control), previous = records.get(field);
    if (same(previous?.source, source) && (previous.done || !previous.cancelled)) return previous.promise || Promise.resolve(null);
    cancel(previous);
    const item = { source, element, id: ++jobSequence, done: false, cancelled: false };
    records.set(field, item);
    for (const key of ["bytes", "bits", "characters", "sourceUtf8Bytes", "hexCharacters", "base64Characters"]) delete element.dataset[key];
    // Physical file size is not the decoded PEM/Base64 size. Use the exact
    // prepared source or the real retained display, never read a large file just
    // to decorate an input footer and never count its filename as data.
    if ((source.file || source.retained) && (control.type === "file" || !source.displayValue)) {
      element.hidden = false; element.dataset.state = "valid";
      const decoded = source.fileCount === 1 && Number.isSafeInteger(source.preparedBytes) && source.preparedBytes !== source.fileSize ? ` · 已解析数据 ${source.preparedBytes.toLocaleString("zh-CN")} 字节` : "";
      setText(element, `${source.fileCount > 1 ? source.fileCount + " 个文件合计" : source.fileName || "本地文件"} ${source.fileSize.toLocaleString("zh-CN")} 字节${source.retained ? ' · 已保留，可再次解析' : ''}${decoded}`);
      element.dataset.fileBytes = String(source.fileSize); item.done = true; return Promise.resolve(null);
    }
    delete element.dataset.fileBytes;
    if (control.type === "file") { element.hidden = false; element.dataset.state = "empty"; setText(element, "等待选择文件"); item.done = true; return Promise.resolve(null); }
    if (source.value.length > inspection.MAX_INSPECT_CHARACTERS) { render(field, item, { valid: false, error: "源文本超过长度统计预算，未读取或截断部分数据。" }); pump(); return Promise.resolve(null); }
    if (source.value.length < workerThreshold || typeof Worker !== "function") {
      try { render(field, item, inspection.inspectValue(source.inspectionValue, source.format)); }
      catch (error) { render(field, item, { valid: false, error: error?.message || String(error) }); }
      pump(); return Promise.resolve(null);
    }
    element.hidden = false; element.dataset.state = "pending"; setText(element, "正在后台统计当前数据长度…");
    item.promise = new Promise(resolve => { item.resolve = resolve; }); queue.push({ field, item }); pump(); return item.promise;
  }
  function cleanup() {
    for (const [field, item] of records) if (!field.isConnected) { cancel(item); records.delete(field); }
    // Do not retain cancelled queued source strings after a tab closes.
    for (let i = queue.length - 1; i >= 0; i--) if (queue[i].item.cancelled || !queue[i].field.isConnected) queue.splice(i, 1);
    pump();
  }
  function enhanceFields(root = wp.activePage()) {
    cleanup(); if (disposed || !root) return;
    for (const field of root.querySelectorAll(".field")) void inspectField(field);
  }
  function scheduleInspection(field, delay = debounceMs) {
    const root = field?.closest?.(".tool-page") || wp.activePage();
    if (!root || disposed) return;
    for (const [target, item] of records) {
      if (!target.isConnected || (root.contains(target) && (inspectableControl(target) !== item.source.control || !same(item.source, snapshot(target, item.source.control))))) {
        cancel(item); item.done = false;
        for (const key of ["bytes", "bits", "characters", "sourceUtf8Bytes", "hexCharacters", "base64Characters"]) delete item.element.dataset[key];
        delete item.element.dataset.fileBytes;
        setText(item.element, "正在更新当前数据长度…"); item.element.dataset.state = "pending";
      }
    }
    clearTimeout(pageTimer); pageTimer = setTimeout(() => { pageTimer = null; enhanceFields(); }, delay);
  }
  const schedule = () => scheduleInspection(null, 0);
  document.addEventListener("input", event => { if (event.target.closest?.(".field")) scheduleInspection(event.target.closest(".field")); });
  document.addEventListener("change", schedule);
  document.addEventListener("reset", schedule);
  document.addEventListener("workspace:input-changed", schedule);
  document.addEventListener("workspace:output-changed", schedule);
  document.addEventListener("click", event => { if (event.target.closest?.(".segment,.option-button,[data-option-id],[data-run],[data-action]")) schedule(); });
  // Real legacy setters update counters programmatically without DOM input events.
  // Preserve their return values and validation; do not patch DOM prototypes.
  if (typeof updateByteCount === "function") { const original = updateByteCount; updateByteCount = function (...args) { const result = original.apply(this, args); schedule(); return result; }; }
  if (typeof setFieldValue === "function") { const original = setFieldValue; setFieldValue = function (...args) { const result = original.apply(this, args); schedule(); return result; }; }
  if (typeof setFieldSegmentActive === "function") { const original = setFieldSegmentActive; setFieldSegmentActive = function (...args) { const result = original.apply(this, args); schedule(); return result; }; }
  if (typeof finishOperation === "function") { const original = finishOperation; finishOperation = function (...args) { const result = original.apply(this, args); schedule(); return result; }; }
  const content = document.getElementById("content");
  const observer = new MutationObserver(mutations => {
    if (mutations.every(mutation => mutation.target.closest?.(".wp-field-inspection"))) return;
    schedule();
  });
  if (content) observer.observe(content, { childList: true, subtree: true, attributes: true, attributeFilter: ["class", "data-tool-id"] });
  window.addEventListener("pagehide", () => { disposed = true; clearTimeout(pageTimer); observer.disconnect(); for (const item of records.values()) cancel(item); records.clear(); queue.length = 0; });
  window.addEventListener("pageshow", event => { if (event.persisted) { disposed = false; if (content) observer.observe(content, { childList: true, subtree: true, attributes: true, attributeFilter: ["class", "data-tool-id"] }); schedule(); } });
  Object.assign(wp, { fieldInspectionVersion: 2, fieldInspectionWorkerThreshold: workerThreshold, inspectField,
    fieldInspectionFormat: inspectionFormat, scheduleFieldInspection: scheduleInspection, refreshFieldInspections: enhanceFields });
  enhanceFields();
})();
