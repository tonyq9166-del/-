(() => {
  "use strict";
  const wp = window.WorkspaceProductivity;
  if (!wp || typeof computeToolResult !== "function") return;
  wp.integratedMode = true;
  wp.integratedHandlers = new Map();
  const files = new Map(), prepared = new Map(), revisions = new Map();
  const MiB = 1024 * 1024;
  const limits = new Map([["hash-algo:input", 2048 * MiB], ["random:input", 2048 * MiB], ["asn1:input", 128 * MiB], ["har:file", 128 * MiB], ["pqc-container:input", 8 * MiB],
    ...['pdfRecipientCertificate','pdfRecipientPrivateKey'].map(id=>[`esign:${id}`,128*1024]),
    ...['input','scKey','scIV','scCertificate','scPrivateKey','scPeerCertificate','scPeerPrivateKey','scSignMaster','scEncryptMaster','scIdentity','scPeerIdentity'].map(id=>[`standard-container:${id}`,8*MiB]),['standard-container:ciphertext',16*MiB],
    ...["protocol-all", "tls", "ssh", "ipsec", "tcp"].map(id => [`${id}:file`, 4096 * MiB]), ["ukey:file", 128 * MiB]]);
  const key = (pageId, fieldId) => `${pageId}:${fieldId}`;
  const fieldAt = (pageId, fieldId) => document.querySelector(`.tool-page[data-tool-id="${CSS.escape(pageId)}"] .field[data-field-id="${CSS.escape(fieldId)}"]`);
  // A picker inside an upload button is not the editable material control.
  const inputControl = field => (field ? wp.fieldControl(field) : null) || field?.querySelector('input[type="file"]') || null;
  const abortError = () => new DOMException("已取消计算，未应用结果。", "AbortError");

  // One effective limit for accepting, describing and using the original file.
  // Retained files are never discarded merely because the algorithm changes.
  function inputCapability(pageId, fieldId) {
    let maximumBytes = limits.get(key(pageId, fieldId)) || 0;
    let completeAnalysisBytes = maximumBytes;
    let note = "";
    if (pageId === "hash-algo" && maximumBytes) {
      const digest = window.WorkspaceDigestCore;
      const chosen = wp.currentPageId() === pageId && typeof activeOption === "function" ? activeOption("algorithm") : "";
      const algorithm = chosen ? digest?.normalizeAlgorithm?.(chosen) || chosen : "";
      if (algorithm && !digest?.SUPPORTED_ALGORITHMS?.includes(algorithm)) maximumBytes = 128 * MiB;
      completeAnalysisBytes = maximumBytes;
      note = algorithm ? `${algorithm} 完整文件上限 ${maximumBytes / MiB} MiB` : "摘要文件上限取决于所选算法";
    } else if (pageId === "ukey") {
      note = "USB/HID/APDU完整材料上限128 MiB，不以IP索引替代";
    } else if (["tls", "ssh", "ipsec", "tcp"].includes(pageId)) {
      completeAnalysisBytes = 128 * MiB;
      note = "大文件自动后台扫描、分组并解析当前协议，无需再次选择范围";
    } else if (pageId === "asn1") {
      note = "完整语义解析上限128 MiB，辅助结构导航上限64 MiB/10万节点";
    }
    return Object.freeze({ maximumBytes, completeAnalysisBytes, note });
  }
  function inputSourceMatches(pageId, fieldId, snapshot) {
    if (!snapshot) return false;
    const record = getInputFile(pageId, fieldId);
    if (snapshot.file) return record?.file === snapshot.file && record.format === snapshot.format;
    if (record) return false;
    const field = fieldAt(pageId, fieldId), control = field && wp.fieldControl(field);
    if (!control) return false;
    return String(control.value || "") === String(snapshot.text || "") && wp.fieldFormat(field) === snapshot.format;
  }
  // A bounded header check avoids allocating a full UTF-16 string and a second
  // whitespace-stripped string for a complete binary DER envelope. This is only
  // encoding selection: the original parser still validates the whole object.
  function hasBinaryAsn1Envelope(bytes) {
    if (bytes.length < 2 || (bytes[0] >= 0x20 && bytes[0] < 0x80 && bytes[0] !== 0x30)) return false;
    let offset = 1;
    if ((bytes[0] & 31) === 31) {
      let count = 0;
      do { if (offset >= bytes.length || ++count > 8) return false; } while (bytes[offset++] & 0x80);
    }
    if (offset >= bytes.length) return false;
    const initial = bytes[offset++];
    let length = initial;
    if (initial & 0x80) {
      const count = initial & 0x7f;
      if (!count || count > 6 || offset + count > bytes.length) return false;
      length = 0;
      for (let i = 0; i < count; i++) length = length * 256 + bytes[offset++];
    }
    return Number.isSafeInteger(length) && offset + length === bytes.length;
  }
  function asn1FileTextSource(bytes) {
    if (hasBinaryAsn1Envelope(bytes)) return { pem: "", compact: "", base64: false };
    let text;
    try { text = new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
    catch { return { pem: "", compact: "", base64: false }; }
    const pem = firstPemBlock(text);
    const begins = text.match(/-----BEGIN /g) || [], ends = text.match(/-----END /g) || [];
    // The existing normalizer handles one PEM object. Do not hide an extra
    // block, preamble or suffix by selecting just firstPemBlock. Keep the file
    // retained on failure; this is an input-coverage limit, not a trust verdict.
    if ((begins.length || ends.length) && (!pem || begins.length !== 1 || ends.length !== 1 || text.trim() !== pem.trim())) {
      throw Object.assign(new Error("ASN.1文件包含多段PEM、块外内容或不匹配边界；本入口不会只分析第一段。请提供一个完整PEM对象，原文件未截取。"), { code: "ASN1_FILE_COVERAGE", fieldId: "input" });
    }
    const compact = text.replace(/\s+/g, "");
    const base64 = !pem && bytes[0] !== 0x30 && /^[A-Za-z0-9+/=]+$/.test(compact) && compact.length % 4 === 0;
    return { pem, compact, base64 };
  }
  function normalizeAsn1File(bytes, record) {
    const raw = () => ({ sourceKind: "file", fileName: record.name, mediaType: record.file.type, rawText: "", warnings: [], encoding: "hex_der", bytes });
    const { pem, compact, base64 } = asn1FileTextSource(bytes);
    return pem || base64 ? normalizeAsn1Input({ value: pem || compact, format: pem ? "PEM" : "Base64" }) : raw();
  }
  function preparedInputSource(pageId, fieldId, sourceFile) {
    const entry = prepared.get(key(pageId, fieldId));
    return entry?.file === sourceFile ? entry.result : null;
  }

  function clearInputFile(pageId, fieldId) {
    const id = key(pageId, fieldId);
    files.delete(id); prepared.delete(id); revisions.set(id, (revisions.get(id) || 0) + 1);
    const field = fieldAt(pageId, fieldId);
    field?.querySelector(".wp-input-file-source")?.remove();
    field?.querySelectorAll('[data-wp-file-format-locked]').forEach(button => { button.disabled = false; button.removeAttribute('data-wp-file-format-locked'); button.removeAttribute('title'); });
    if (field) { delete field.dataset.wpFileAttached; const control = inputControl(field); if (control?.dataset.wpFilePlaceholder) { control.placeholder = control.dataset.wpFilePlaceholder; delete control.dataset.wpFilePlaceholder; } }
  }
  function getInputFile(pageId, fieldId) {
    const id = key(pageId, fieldId), record = files.get(id);
    if (!record) return null;
    const control = inputControl(fieldAt(pageId, fieldId));
    // A retained file may outlive a tab's DOM, but never a replacement edit.
    if (control && control.type !== "file" && (control.value !== record.displayValue || (record.displayValue && wp.fieldFormat(fieldAt(pageId, fieldId)) !== record.format))) { clearInputFile(pageId, fieldId); return null; }
    return record;
  }
  function storeInputFile(pageId, fieldId, file, extra = {}) {
    const id = key(pageId, fieldId), maximum = inputCapability(pageId, fieldId).maximumBytes;
    if (!maximum) throw new Error("当前字段不支持延迟文件处理。");
    if (!(file instanceof Blob) || file.size > maximum) throw new Error(`文件超过本页 ${maximum / MiB} MiB 上限，请缩小材料；没有截取或分析部分文件。`);
    const record = { ...extra, file, name: String(file.name || "本地文件"), size: file.size, format: extra.format || "binary", displayValue: extra.displayValue ?? "" };
    files.set(id, record); prepared.delete(id);
    revisions.set(id, (revisions.get(id) || 0) + 1);
    return record;
  }
  function renderFileSource(pageId, fieldId) {
    const field = fieldAt(pageId, fieldId), record = getInputFile(pageId, fieldId);
    if (!field || !record) return;
    field.dataset.wpFileAttached = "true";
    let note = field.querySelector(".wp-input-file-source");
    if (!note) { note = document.createElement("p"); note.className = "wp-input-file-source"; note.setAttribute("role", "status"); field.append(note); }
    const control = inputControl(field);
    const capability = inputCapability(pageId, fieldId);
    const exceeds = record.size > capability.maximumBytes;
    const text = `${record.name} · ${record.size.toLocaleString()} 字节 · ${exceeds ? "超出当前算法的完整处理上限，原材料保留" : "使用本地原文件计算"}${control?.type === "file" ? "；重新选择文件可替换来源" : record.displayValue ? "；编辑输入将改用编辑后的内容" : "；输入文字将替换文件来源"}。${capability.note ? ` ${capability.note}。` : ""}`;
    note.dataset.state = exceeds ? "warning" : "idle";
    if (note.textContent !== text) note.textContent = text;
    if (control?.type === "file" && !control.files?.length && typeof DataTransfer === "function" && record.file instanceof File) {
      // Restore the same user-selected File after a tab/result re-render, without
      // dispatching a second upload/change or re-reading any file contents.
      const transfer = new DataTransfer(); transfer.items.add(record.file); control.files = transfer.files;
    }
    if (control && control.type !== "file" && !record.displayValue) {
      if (!control.dataset.wpFilePlaceholder) control.dataset.wpFilePlaceholder = control.placeholder || " ";
      control.placeholder = "文件已就绪，点击原来的执行按钮即可；不将大文件展开为文本。";
      field.querySelectorAll('.segmented .segment').forEach(button => {
        if (!button.disabled) { button.dataset.wpFileFormatLocked = "true"; button.disabled = true; button.title = "当前使用原始文件字节；清空文件或输入文字后可切换文本格式。"; }
      });
    }
    const counter = field.querySelector(".byte-count");
    const countText = `${record.size.toLocaleString()} 字节（文件）`;
    if (counter && counter.textContent !== countText) counter.textContent = countText;
  }
  async function acceptInputFile(pageId, field, file) {
    const fieldId = field.dataset.fieldId, id = key(pageId, fieldId), control = inputControl(field);
    const maximum = inputCapability(pageId, fieldId).maximumBytes;
    if (!maximum || !(file instanceof Blob) || file.size > maximum) throw new Error(`文件超过本页 ${maximum / MiB} MiB 上限，原材料保留。`);
    const revision = (revisions.get(id) || 0) + 1; revisions.set(id, revision);
    const previous = control?.value, previousFormat = wp.fieldFormat(field);
    let displayValue = "", format = "binary";
    if (control?.type !== "file" && file.size <= 256 * 1024) {
      // Use the shared pending-read lock so Execute cannot consume the old
      // editable value while this selected file is still being read.
      const bytes = await readLocalFile(file);
      if (revisions.get(id) !== revision || !field.isConnected || wp.currentPageId() !== pageId || control.value !== previous || wp.fieldFormat(field) !== previousFormat || activeOperation) return;
      if (bytes.length !== file.size) throw Object.assign(new Error("文件读取长度与原文件不一致，未替换当前输入。"), { code: "SHORT_FILE_READ", fieldId });
      if (pageId === "asn1") {
        const { pem, compact, base64 } = asn1FileTextSource(bytes);
        format = pem ? "PEM" : base64 ? "Base64" : "十六进制";
        displayValue = pem || (base64 ? compact : bytesToHex(bytes));
      } else { format = "十六进制"; displayValue = bytesToHex(bytes); }
    }
    if (!field.isConnected || wp.currentPageId() !== pageId || revisions.get(id) !== revision || activeOperation) return;
    if (control?.type !== "file") {
      clearInputFile(pageId, fieldId);
      if (format !== "binary") setFieldSegmentActive(field, format);
      setFieldValue(fieldId, displayValue);
    }
    const record = storeInputFile(pageId, fieldId, file, { format, displayValue });
    if (control?.type === "file") setStoredUploadForField(pageId, fieldId, { ...record });
    if (pageId === "asn1") { state.asn1UploadMeta = { fileName: file.name, byteLength: file.size, mediaType: file.type || "" }; state.asn1Analysis = null; }
    if (pageId === "random") setRandomAnalysis(null);
    clearFieldError(field); renderFileSource(pageId, fieldId); rememberFieldState(field, pageId);
    if (wp.recordInputChanged) wp.recordInputChanged(field.closest(".tool-page"));
    else document.dispatchEvent(new CustomEvent("workspace:input-changed", { detail: { pageId, fieldId } }));
    wp.scheduleFieldInspection?.(field, 0);
    setOperationStatus("idle", `${file.name} 已就绪，点击原来的执行按钮进行分析。`);
  }
  async function readInputSource(pageId, fieldId) {
    const record = getInputFile(pageId, fieldId);
    if (record) return { ...record };
    if (wp.currentPageId() !== pageId) throw new Error("输入页面已切换。");
    const field = fieldAt(pageId, fieldId), text = String(wp.fieldControl(field)?.value || ""), format = wp.fieldFormat(field);
    const bytes = bytesFromField(fieldId);
    return { bytes, text, format, name: "页面输入", size: bytes.length };
  }
  async function prepareOriginalInput(pageId) {
    if (pageId !== "asn1") return;
    const record = getInputFile(pageId, "input");
    if (!record) return;
    const existing = prepared.get(key(pageId, "input"));
    if (existing?.file === record.file) { checkOperationCancellation(); return; }
    const revision = revisions.get(key(pageId, "input"));
    const bytes = await readLocalFile(record.file);
    checkOperationCancellation();
    if (revisions.get(key(pageId, "input")) !== revision || getInputFile(pageId, "input")?.file !== record.file) throw abortError();
    if (!(bytes instanceof Uint8Array) || bytes.length !== record.size) throw Object.assign(new Error("ASN.1文件读取长度与原文件不一致，未缓存部分材料。"), { code: "SHORT_FILE_READ", fieldId: "input" });
    const result = normalizeAsn1File(bytes, record);
    prepared.set(key(pageId, "input"), { file: record.file, result });
  }
  function operationSignal(task) {
    if (!task) throw new Error("后台计算必须属于当前主操作。");
    task.abortController ||= new AbortController();
    if (task.cancelled) task.abortController.abort();
    return task.abortController.signal;
  }
  function reportTaskProgress(task, progress, message) {
    if (activeOperation !== task || task.cancelled) return;
    const banner = document.getElementById("operationProgress");
    const label = banner?.querySelector("span");
    if (label) label.textContent = `${message || task.label} · ${Math.round(Math.max(0, Math.min(1, Number(progress) || 0)) * 100)}%`;
  }
  function clearIntegratedPage(pageId) {
    for (const id of [...files.keys()]) if (id.startsWith(pageId + ":")) clearInputFile(pageId, id.slice(pageId.length + 1));
    wp.integratedHandlers.get(pageId)?.clear?.();
  }
  async function afterIntegratedResult(pageId, result) {
    await wp.integratedHandlers.get(pageId)?.afterRender?.(wp.activePage(), result);
  }
  function refresh() {
    const pageId = wp.currentPageId();
    for (const id of files.keys()) if (id.startsWith(pageId + ":")) renderFileSource(pageId, id.slice(pageId.length + 1));
  }
  let scheduled = false;
  const schedule = () => { if (!scheduled) { scheduled = true; requestAnimationFrame(() => { scheduled = false; refresh(); }); } };
  globalThis.WorkspaceSessionRegistry?.register('integrated-files', {
    capture({pageIds}={}) {
      const selected=pageIds&&new Set(pageIds), include=id=>!selected||selected.has(id.split(':')[0]);
      // File/Blob is the original material, not its display placeholder. The
      // session codec stores its bytes separately from learning previews.
      return {version:1,files:[...files].filter(([id])=>include(id)).map(([id,record])=>[id,{...record}]),
        prepared:[...prepared].filter(([id])=>include(id)&&files.get(id)?.file===prepared.get(id).file).map(([id,entry])=>[id,entry.result])};
    },
    validate(data) {
      if(data?.version!==1||!Array.isArray(data.files)||!Array.isArray(data.prepared))throw Error('工作区原文件记录无效。');
      const seen=new Set();for(const row of data.files){if(!Array.isArray(row)||row.length!==2)throw Error('工作区原文件条目无效。');const [id,r]=row;if(!limits.has(id)||seen.has(id)||!r||!(r.file instanceof Blob)||r.size!==r.file.size||r.file.size>limits.get(id)||typeof r.name!=='string'||typeof r.format!=='string'||typeof r.displayValue!=='string')throw Error('工作区原文件大小或来源记录不一致。');seen.add(id);}
      const cached=new Set();for(const row of data.prepared){if(!Array.isArray(row)||row.length!==2||!seen.has(row[0])||cached.has(row[0])||!row[1]||typeof row[1]!=='object'||!(row[1].bytes instanceof Uint8Array))throw Error('工作区预处理材料无效。');cached.add(row[0]);}
    },
    restore(data) {
      for(const id of new Set([...revisions.keys(),...files.keys(),...data.files.map(([id])=>id)]))revisions.set(id,(revisions.get(id)||0)+1);
      files.clear();prepared.clear();for(const [id,record] of data.files)files.set(id,{...record});
      for(const [id,result] of data.prepared)prepared.set(id,{file:files.get(id).file,result});
    },
    afterRender() { refresh(); }
  });
  const invalidateEditedSource = event => {
    // The initiating picker change may reach this listener after the app's
    // upload handler has already started reading. acceptInputFile owns file
    // selection revisions; do not invalidate that same upload on its event.
    if (event.target.type === "file") return;
    const field = event.target.closest?.(".field");
    if (!field) return;
    const pageId = field.closest(".tool-page")?.dataset.toolId || "", fieldId = field.dataset.fieldId || "", id = key(pageId, fieldId);
    if (!limits.has(id)) return;
    // Increment even before a file has been stored: an edit-and-revert must
    // invalidate an earlier asynchronous upload, not pass a value-only check.
    revisions.set(id, (revisions.get(id) || 0) + 1);
    getInputFile(pageId, fieldId);
  };
  document.addEventListener("input", invalidateEditedSource);
  document.addEventListener("change", event => { invalidateEditedSource(event); schedule(); });
  document.addEventListener("workspace:input-changed", schedule);
  document.addEventListener("click", event => { if (event.target.closest?.(".option-button,.segment")) { invalidateEditedSource(event); schedule(); } });
  new MutationObserver(schedule).observe(document.getElementById("content"), { childList: true, subtree: true });
  Object.assign(wp, { canUseInputFile: (pageId, fieldId) => limits.has(key(pageId, fieldId)), getInputFile, storeInputFile, acceptInputFile,
    clearInputFile, clearIntegratedPage, readInputSource, prepareOriginalInput, preparedAsn1Input: () => { const record = getInputFile("asn1", "input"); return record ? preparedInputSource("asn1", "input", record.file) : null; },
    inputCapability, inputSourceMatches, preparedInputSource,
    operationSignal, reportTaskProgress, afterIntegratedResult,
    analyzeAllProtocolFrames: async (frames, source, containerType, options = {}) => {
      checkOperationCancellation();
      const parsed = frames.map(frame => ({ ...frame, parsed: frame.parsed || parseLinkFrame(frame.data, frame.linkType) }));
      return window.WorkspaceProtocolDispatch.analyzeFrames(parsed, { ...options, source, containerType }, {
        checkCancelled: checkOperationCancellation,
        yield: () => new Promise(resolve => setTimeout(resolve, 0)),
        onProgress: options.onProgress,
        analyze: (id, input) => analyzeProtocolFrameScopes(id,
          input.filter(frame => packetMatchesProtocol(id, frame.parsed, frame.linkType)),
          source, containerType, options),
      });
    },
    analyzeProtocolFrames: async (pageId, frames, source, containerType, options = {}) => {
      checkOperationCancellation();
      const parsed = frames.map(frame => ({ ...frame, parsed: frame.parsed || parseLinkFrame(frame.data, frame.linkType) }));
      const analyze = { tls: analyzeTlsTraffic, ssh: analyzeSshTraffic, ipsec: analyzeIpsecTraffic, tcp: analyzeTcpTraffic, ukey: analyzeUkeyTraffic, sip: analyzeSipTraffic }[pageId];
      if (!analyze) throw new Error("此页面没有对应协议的完整分析器。");
      return await analyzeProtocolFrameScopes(pageId, parsed, source, containerType, options);
    },
    applyProtocolAnalysis: (pageId, analysis) => setProtocolAnalysis(pageId, analysis),
    mergeProtocolAnalyses: (pageId, analyses, source, containerType) => {
      let rows = analyses.flatMap((analysis, groupIndex) => analysis.rows.map(row => {
        const prefix = `group-${groupIndex}:`, previousId = row.sessionId, seen = new WeakSet();
        const visit = value => {
          if (!value || typeof value !== "object" || ArrayBuffer.isView(value) || value instanceof ArrayBuffer || seen.has(value)) return;
          seen.add(value);
          for (const [name, descriptor] of Object.entries(Object.getOwnPropertyDescriptors(value))) {
            if (!Object.hasOwn(descriptor, "value")) continue;
            const child = descriptor.value;
            if (["id", "certificateId", "certId", "sessionId"].includes(name) && typeof child === "string" && (child === previousId || child.startsWith(`${previousId}|`))) value[name] = prefix + child;
            else if (typeof child === "object") visit(child);
          }
        };
        visit(row); return row;
      }));
      if (["tls", "ipsec"].includes(pageId)) rows = sortProtocolRowsByCompleteness(rows, pageId === "tls" ? "tlsDetail" : "ipsecDetail");
      rows.forEach((row, index) => { row.sequence = index + 1; });
      const filters = readProtocolFilters(pageId);
      const boundaries = analyses.map(a => a.packetBoundaryEvidence).filter(Boolean), count = boundaries.reduce((n,e) => n + e.count, 0), entries = boundaries.flatMap(e => e.entries).slice(0,64);
      const usbParts=pageId==='ukey'?analyses.map(analysis=>analysis.usbCapture).filter(Boolean):[];
      return { pageId, source, containerType, rows, filters, filteredRows: rows.filter(row => protocolRowMatches(row, filters)), summary: summarizeProtocolRisks(rows), maxRisk: highestRisk(rows.map(row => row.riskLevel)), parseTime: localMinuteText(new Date()),
        ...(usbParts.length?{usbCapture:globalThis.WorkspaceUsbCaptureCore.compact(globalThis.WorkspaceUsbCaptureCore.merge(usbParts.map(part=>globalThis.WorkspaceUsbCaptureCore.expand(part))))}:{}),
        ...(count ? { packetBoundaryEvidence: { count, entries, omitted: count - entries.length, originalFramesRetainedInInput: true } } : {}) };
    },
    analyzeHarEntries: async (entries, options = {}) => {
      if (options.signal?.aborted) throw abortError();
      const result = await analyzeHarTraffic("har", new TextEncoder().encode(JSON.stringify({ log: { entries } })), options.name || "选中请求", { harAuxiliaryCertificates: harAuxiliaryCertificatesFromInput() });
      if (options.signal?.aborted) throw abortError();
      return result;
    }
  });
})();
