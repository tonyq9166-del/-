(() => {
  "use strict";
  const wp = window.WorkspaceProductivity;
  if (!wp) return;
  const escape = wp.escapeHtml;
  const revisions = new Map(), results = new Map(), running = new WeakMap(), activeTasks = new Set();
  const desktop = () => typeof nativeBridgeAvailable === "function" && nativeBridgeAvailable();
  const web = () => !desktop() && /^https?:$/.test(location.protocol);
  const pageId = () => wp.currentPageId() || (typeof state !== "undefined" ? state.activePage : "");
  const setText = (element, text) => { if (element.textContent !== text) element.textContent = text; };
  const auxiliary = ".wp-file-hash-panel,.wp-heavy-panel,.wp-compare-panel";
  const mainOutputs = page => [...page.querySelectorAll(".field-output")].filter(field => !field.closest(auxiliary));
  function outputChanged(page, fieldId, publication) {
    document.dispatchEvent(new CustomEvent("workspace:output-changed", { detail: { pageId: page.dataset.toolId, fieldId, ...publication } }));
  }
  // These legacy fields are both inputs and outputs. A field name or a success
  // banner alone cannot establish which role a particular write has.
  const actionOutputs = {
    sm2: { "generate-keypair": ["privateKey", "publicKey"], "parse-private": ["privateKey", "publicKey"], "compute-public": ["publicKey"], sign: ["signature", "publicKey"], "compute-e": ["za", "result"], encrypt: ["result"], decrypt: ["input"], "derive-secret": ["result"] },
    rsa: { "generate-keypair": ["privateKey", "publicKey"], "compute-public": ["publicKey"], sign: ["signature"], encrypt: ["result"] },
    ecdsa: { "generate-keypair": ["privateKey", "publicKey"], sign: ["signature", "publicKey"], encrypt: ["result"], decrypt: ["input"] },
    gcm: { encrypt: ["ciphertext", "tag"], decrypt: ["message"] },
    // The current MAC page consumes the separate expectedMac field and
    // publishes the actual MAC to result for both actions.
    mac: { mac: ["result"], verify: ["result"] },
    "cert-issue": { "generate-csr": ["csrData", "privateKeyData"] },
  };
  const pendingComputations = new Set();
  const directPublications = new Map();
  function registerComputation(id, action, task) {
    const record = task && running.get(task), owner = wp.activePage();
    const outputs = actionOutputs[id];
    const knownAction = outputs && (["sm2", "rsa", "ecdsa"].includes(id) || Object.hasOwn(outputs, action));
    if (record?.id === id && knownAction && owner === record.owner && owner?.dataset.toolId === id && !record.action) {
      record.action = action;
      record.outputIds = new Set(id === "rsa" && action === "decrypt"
        ? ["input"]
        : outputs[action] || []);
      record.initialPublicKey = wp.fieldControl(owner.querySelector('.field[data-field-id="publicKey"]'))?.value || "";
      record.writtenFields = new Set();
      record.guardedWrites = ["gcm", "mac", "cert-issue"].includes(id);
      pendingComputations.add(task);
    }
    return record;
  }
  if (typeof computeToolResult === "function") {
    const originalCompute = computeToolResult;
    computeToolResult = function (id, action, ...args) {
      const task = typeof activeOperation === "undefined" ? null : activeOperation;
      registerComputation(id, action, task);
      return originalCompute.call(this, id, action, ...args);
    };
  }
  // GCM writes inside its awaited calculation instead of the generic returned-
  // result dispatcher. Retain its exact task until the original Promise settles
  // so a late write cannot borrow a new task after page/workspace replacement.
  let gcmObserved = false;
  function observeGcm() {
    // Later page adapters install the final GCM entry. Resolve it when the
    // first real task starts, after those scripts and the learning observer.
    if (gcmObserved || typeof computeGcmResult !== "function") return;
    gcmObserved = true;
    const originalGcm = computeGcmResult;
    computeGcmResult = function (action, ...args) {
      const task = typeof activeOperation === "undefined" ? null : activeOperation;
      const record = registerComputation("gcm", action, task);
      if (record?.id === "gcm" && record.action === action && record.outputIds) directPublications.set(task, record);
      let returned;
      try { returned = originalGcm.call(this, action, ...args); }
      catch (error) { directPublications.delete(task); throw error; }
      if (returned?.then) returned.then(() => directPublications.delete(task), () => directPublications.delete(task));
      else directPublications.delete(task);
      return returned;
    };
  }
  function ownedPublication(task, record, page, id, before) {
    if (!record?.action || !record.outputIds?.has(id) || !pendingComputations.has(task)) return false;
    if (task.cancelled || record.owner !== page || !page?.isConnected || wp.activePage() !== page ||
        (revisions.get(record.id) || 0) !== record.revision || [...pendingComputations].some(pending => pending !== task)) return false;
    // sign derives a missing public key. A later representation conversion of
    // that same derived key is also a publication; an existing key is input.
    if (record.action === "sign" && id === "publicKey" &&
        (record.initialPublicKey.trim() || (String(before || "").trim() && !record.writtenFields.has(id)))) return false;
    return true;
  }
  function executionText(id) {
    const engine = desktop() ? "Windows客户端本机密码引擎" : web() ? "当前Web部署服务器密码引擎（输入会发送到服务器）" : "原生密码引擎（当前环境未提供）";
    if (["sm9", "mlkem", "attach-detach", "pqc-container"].includes(id)) return `执行位置：${engine}。`;
    if (id === "stream-cipher") return `执行位置：ZUC使用${engine}；其他已支持算法在当前浏览器执行。`;
    if (id === "sm2") return `执行位置：通常在当前浏览器执行；SM2密钥协商使用${engine}。`;
    return "执行位置：当前浏览器计算或解析。文件索引不上传服务器；主动在线查询除外。";
  }
  function httpNotice() {
    if (!web() || location.protocol !== "http:") return "";
    const local = ["localhost", "127.0.0.1", "[::1]", "::1"].includes(location.hostname);
    return local ? (window.isSecureContext ? "" : "当前使用本机HTTP；浏览器部分安全能力可能受限。") : "当前连接为HTTP：发送到服务器的私钥、口令等材料没有HTTPS传输保护。公网部署请通过HTTPS访问；仍然无需账号或口令。";
  }
  function inputChanged(page) {
    if (!page) return;
    const id = page.dataset.toolId;
    revisions.set(id, (revisions.get(id) || 0) + 1);
    if (results.has(id)) results.get(id).stale = true;
    renderResultState(page);
    document.dispatchEvent(new CustomEvent("workspace:input-changed", { detail: { pageId: id } }));
  }
  function renderResultState(page) {
    const result = results.get(page.dataset.toolId);
    let note = page.querySelector(".wp-result-freshness");
    const outputs = mainOutputs(page);
    outputs.forEach(field => field.classList.toggle("wp-stale-output", Boolean(result?.stale)));
    // Certificate results already show the overall verdict and each checked
    // item. Keep only meaningful freshness warnings above that result table.
    const currentCertificateResult = page.dataset.toolId === "cert-format" && result &&
      typeof result.label === "string" && typeof result.time === "string" &&
      !result.stale && !result.historical && !result.lastAttemptIncomplete;
    if (!result || currentCertificateResult) { note?.remove(); page.classList.remove("wp-has-stale-result"); return; }
    if (!note) { note = document.createElement("p"); note.className = "wp-result-freshness"; note.setAttribute("role", "status"); }
    const anchor = outputs[0];
    if (anchor && note.nextElementSibling !== anchor) anchor.before(note);
    else if (!anchor && !note.isConnected) page.append(note);
    page.classList.toggle("wp-has-stale-result", result.stale);
    const completed = typeof result.label === "string" && typeof result.time === "string";
    note.dataset.statusTone = result.historical || result.stale ? "history" : result.lastAttemptIncomplete ? "warning" : completed ? "info" : "idle";
    const heading = result.historical ? "恢复的历史记录，未重新执行" : completed ? result.stale ? "输入或参数已变化，当前显示上一次结果" : "本次运算结果" : "当前草稿，尚无已完成运算记录";
    const time = result.time && !Number.isNaN(Date.parse(result.time)) ? new Date(result.time).toLocaleString("zh-CN", { hour12: false }) : result.time;
    const details = [time, result.label, result.outcome || (completed ? "已完成" : "")].filter(Boolean).join(" · ");
    const message = `${heading}。${result.lastAttemptIncomplete ? "最近一次尝试未产生可用结果；保留已有记录。" : ""}${result.stale ? "重新执行可更新结果。" : ""}`;
    if (!note.querySelector(".wp-result-message")) {
      const primary = document.createElement("span"), metadata = document.createElement("span");
      primary.className = "wp-result-message"; metadata.className = "wp-result-detail";
      note.replaceChildren(primary, metadata);
    }
    setText(note.querySelector(".wp-result-message"), message);
    setText(note.querySelector(".wp-result-detail"), details);
    note.title = result.time || "";
  }
  // A completed negative verification is still a result. Error colour alone,
  // a validation failure or a cancelled task is NOT completion evidence.
  const returnedVerifications = new WeakMap();
  for (const [method, id] of Object.entries({ computeSm2Result: "sm2", computeRsaResult: "rsa", computeEcdsaResult: "ecdsa" })) {
    const compute = window[method];
    if (typeof compute !== "function") continue;
    window[method] = function (action, ...args) {
      const task = typeof activeOperation === "undefined" ? null : activeOperation;
      const result = compute.call(this, action, ...args);
      // Only the actual signature-verification entry returning normally is
      // execution evidence. Generic error HTML (such as malformed certificate
      // input) and exceptions do not create a completed verification.
      if (action === "verify" && task && running.get(task)?.id === id && result?.then) {
        result.then(value => {
          if (value && typeof value === "object" && value.statusType === "error" && typeof value.statusMessage === "string") returnedVerifications.set(value, task);
        }, () => {});
      }
      return result; // Preserve the original Promise and exception semantics.
    };
  }
  if (typeof wp.afterIntegratedResult === "function") {
    const afterResult = wp.afterIntegratedResult;
    wp.afterIntegratedResult = async function (id, result, ...args) {
      const task = typeof activeOperation === "undefined" ? null : activeOperation;
      const returned = await afterResult.call(this, id, result, ...args);
      const record = task && running.get(task);
      if (record?.id === id && activeOperation === task && typeof result?.resultCompleted === "boolean") {
        record.publishedCompletion = result.resultCompleted;
        record.publishedStatus = String(result.statusMessage || "");
      }
      // The generic dispatcher has already published this returned payload.
      // Text-only verifiers (SM2/RSA/ECDSA) have no .field-output write, but a
      // completed negative conclusion is still a current result. Require the
      // dispatcher's eventual status to match as well: a later publishing
      // exception must not be mistaken for this completed negative result.
      if (record?.id === id && activeOperation === task && !task.cancelled &&
          result && returnedVerifications.get(result) === task) {
        record.publishedNegative = String(result.statusMessage);
      }
      return returned;
    };
  }
  if (typeof beginOperation === "function" && typeof finishOperation === "function") {
    const begin = beginOperation, finish = finishOperation;
    beginOperation = function (...args) {
      if (args[0] === "gcm") observeGcm();
      const task = begin.apply(this, args);
      if (task && !running.has(task)) { running.set(task, { id: args[0], owner: wp.activePage(), label: String(args[1] || "运算"), revision: revisions.get(args[0]) || 0, outputWritten: false }); activeTasks.add(task); }
      return task;
    };
    finishOperation = function (task) {
      const record = task && running.get(task), page = wp.activePage();
      const status = page?.querySelector(".operation-status"), stateName = status?.dataset.state;
      const current = typeof activeOperation === "undefined" || activeOperation === task;
      const explicitlyCompleted = task?.resultCompleted === true || (record?.publishedCompletion === true && status?.textContent === record.publishedStatus);
      const hasFieldError = [...(page?.querySelectorAll(".field-error,.field.has-error") || [])].some(el => el.classList.contains("has-error") || (el.textContent.trim() && el.getClientRects().length));
      const publishedNegative = stateName === "error" && record?.publishedNegative && status?.textContent === record.publishedNegative;
      // Asymmetric direct writers can publish a key/signature before a later
      // encoding exception. Partial writes plus an error are not completion;
      // negative verification needs the actual returned-verifier evidence.
      const completed = record?.publishedCompletion !== false && (stateName === "success" || explicitlyCompleted || ((publishedNegative || (!record?.action && record?.outputWritten && ["error", "warning", "warn"].includes(stateName))) && !hasFieldError));
      const returned = finish.call(this, task);
      pendingComputations.delete(task);
      activeTasks.delete(task);
      if (record && current) {
        running.delete(task);
        if (completed && !record.publicationRejected && !task.cancelled && page?.dataset.toolId === record.id && (!record.action || (record.owner === page && page.isConnected))) {
          results.set(record.id, { label: record.label, time: new Date().toISOString(), outcome: stateName === "success" ? "已完成" : "已产生核验结果，结论见结果区", stale: (revisions.get(record.id) || 0) !== record.revision });
        } else if (results.has(record.id)) results.get(record.id).lastAttemptIncomplete = true;
        if (page?.dataset.toolId === record.id) renderResultState(page);
      }
      schedule(); return returned;
    };
  }
  if (typeof setFieldValue === "function") {
    const original = setFieldValue;
    setFieldValue = function (id, ...args) {
      const page = wp.activePage(), field = page?.querySelector(`.field[data-field-id="${CSS.escape(String(id))}"]`);
      const before = wp.fieldControl(field)?.value;
      const task = typeof activeOperation === "undefined" ? null : activeOperation;
      const record = task && running.get(task);
      const publication = field && !field.closest(auxiliary) && ownedPublication(task, record, page, String(id), before);
      const direct = [...directPublications].filter(([, pending]) => pending.outputIds.has(String(id)));
      const guardedWrite = record?.guardedWrites && record.outputIds?.has(String(id));
      if ((guardedWrite || direct.length) && (!publication || direct.some(([pending]) => pending !== task))) {
        if (record) record.publicationRejected = true;
        throw new DOMException("输入、页面或任务已变化，未应用上一次计算结果。", "AbortError");
      }
      const returned = original.call(this, id, ...args);
      if (publication) {
        record.writtenFields.add(String(id));
        // Publish the actual write before emitting a change notification. The
        // learning watcher independently checks the same task and its inputs.
        try { window.WorkspaceLearning?.publishedField?.(page.dataset.toolId, String(id), { task, action: record.action, before }); } catch { /* Observation must not change the original publication. */ }
      }
      if (field?.classList.contains("field-output") || publication) {
        // A fresh nonempty write is evidence; clearing a stale output is not.
        if (record?.action && record.outputIds?.has(String(id)) && !publication) record.publicationRejected = true;
        if (record && record.id === page.dataset.toolId && record.owner === page && !task.cancelled && !field.closest(auxiliary) && String(wp.fieldControl(field)?.value || "").trim()) record.outputWritten = true;
        if (!task && !field.closest(auxiliary)) {
          const controls = mainOutputs(page).map(output => wp.fieldControl(output));
          if (controls.length && controls.every(control => control && !String(control.value || "").trim())) { results.delete(page.dataset.toolId); renderResultState(page); }
        }
        if (before !== wp.fieldControl(field)?.value) outputChanged(page, String(id), publication ? { task, action: record.action, programmatic: true } : undefined);
      } else if (field && !field.closest(auxiliary) && before !== wp.fieldControl(field)?.value) inputChanged(page);
      return returned;
    };
  }
  globalThis.WorkspaceSessionRegistry?.register('runtime-results', {
    capture({pageIds}={}) { const selected=pageIds&&new Set(pageIds), included=id=>!selected||selected.has(id);return {version:1,results:[...results].filter(([id])=>included(id)).map(([id,value])=>[id,{...value}]),attempts:[...activeTasks].map(task=>running.get(task)).filter(r=>r&&included(r.id)).map(r=>({pageId:r.id,label:r.label,state:'running'}))}; },
    validate(data) { if(data?.version!==1||!Array.isArray(data.results)||!Array.isArray(data.attempts))throw Error('工作区结果状态无效。');const seen=new Set(),strings=new Set(['label','time','outcome','restoredAt']),booleans=new Set(['stale','edited','lastAttemptIncomplete','originalStale','historical']);for(const row of data.results){if(!Array.isArray(row)||row.length!==2||typeof row[0]!=='string'||seen.has(row[0])||!row[1]||typeof row[1]!=='object'||Array.isArray(row[1])||!Object.keys(row[1]).length)throw Error('工作区结果记录无效。');for(const [key,value] of Object.entries(row[1]))if(strings.has(key)?typeof value!=='string':booleans.has(key)?typeof value!=='boolean':true)throw Error('工作区结果记录字段无效。');seen.add(row[0]);}for(const r of data.attempts)if(!r||typeof r.pageId!=='string'||typeof r.label!=='string'||r.state!=='running')throw Error('工作区未完成任务记录无效。'); },
    restore(data,{restoredAt}={}) {
      for(const task of activeTasks){task.cancelled=true;task.abortController?.abort();running.delete(task);}activeTasks.clear();pendingComputations.clear();
      for(const id of revisions.keys())revisions.set(id,(revisions.get(id)||0)+1);
      results.clear();for(const [id,r] of data.results)results.set(id,{...r,originalStale:r.originalStale??r.stale??false,stale:true,historical:true,restoredAt:String(restoredAt||'')});
      for(const attempt of data.attempts){const previous=results.get(attempt.pageId);if(previous)previous.lastAttemptIncomplete=true;else results.set(attempt.pageId,{label:attempt.label,time:String(restoredAt||''),outcome:'保存时运行中，未完成',stale:true,historical:true,lastAttemptIncomplete:true});}
    },
    afterRender() { const page=wp.activePage();if(page)renderResultState(page); }
  });
  function kdfFields(algorithm) {
    if (/PBKDF2/i.test(algorithm)) return new Set(["salt", "iterations"]);
    if (/HKDF/i.test(algorithm)) return new Set(["salt", "info"]);
    return new Set(["info"]);
  }
  function updateKdf(page) {
    if (page.dataset.toolId !== "kdf") return;
    const algorithm = typeof activeOption === "function" ? activeOption("algorithm") || "HKDF-SHA256" : "HKDF-SHA256";
    const applicable = kdfFields(algorithm);
    for (const name of ["salt", "iterations", "info"]) {
      const field = page.querySelector(`.field[data-field-id="${name}"]`);
      if (!field) continue;
      const wasHidden = field.hidden;
      field.hidden = !applicable.has(name);
      for (const control of field.querySelectorAll("input,textarea,select,button")) {
        if (field.hidden && !control.disabled) { control.dataset.kdfHiddenDisabled = "true"; control.disabled = true; }
        else if (!field.hidden && control.dataset.kdfHiddenDisabled && !(typeof activeOperation !== "undefined" && activeOperation)) { control.disabled = false; delete control.dataset.kdfHiddenDisabled; }
      }
      if (field.hidden && !wasHidden && typeof clearFieldError === "function") clearFieldError(field);
    }
    let summary = page.querySelector(".wp-kdf-summary");
    if (!summary) { summary = document.createElement("p"); summary.className = "wp-kdf-summary"; page.querySelector(".operation-controls,.command-section")?.before(summary); }
    setText(summary, `当前算法 ${algorithm}；参与计算的可选参数：${[...applicable].map(x => ({ salt: "Salt", iterations: "迭代次数", info: "Info" })[x]).join("、")}。其他算法的参数仍保留，但本次不使用。`);
  }
  if (typeof bytesFromField === "function") {
    const original = bytesFromField;
    bytesFromField = function (name, ...args) {
      if (pageId() === "kdf" && ["salt", "info"].includes(name) && !kdfFields(typeof activeOption === "function" ? activeOption("algorithm") || "HKDF-SHA256" : "HKDF-SHA256").has(name)) return new Uint8Array();
      return original.call(this, name, ...args);
    };
  }
  const desktopCaptureActions = new Set(["detect", "start-capture", "stop-capture", "open-capture-folder", "delete-last-capture"]);
  if (typeof computeTls13CaptureResult === "function") {
    const original = computeTls13CaptureResult;
    computeTls13CaptureResult = async function (action, ...args) {
      if (!desktop() && desktopCaptureActions.has(action)) throw new Error("自动抓包操作仅支持Windows客户端；Web版请上传PCAP、HAR或Keylog材料进行解析。");
      return original.call(this, action, ...args);
    };
  }
  function enhancePage(page) {
    const id = page.dataset.toolId;
    if (id === "cert-issue") { const heading = page.querySelector("h1,h2"); if (heading) setText(heading, "CSR生成与测试证书签发"); }
    // Tabs and the active menu already identify the tool. Keep the heading for
    // assistive navigation, without repeating a large title/banner on every page.
    page.querySelector(".wp-execution-place")?.remove();
    const heading = page.querySelector("h1");
    if (heading) {
      const wrapper = heading.parentElement;
      (wrapper?.tagName === "HEADER" && wrapper.children.length === 1 ? wrapper : heading).classList.add("wp-page-heading-sr");
    }
    if (id === "tls13-capture" && !desktop()) {
      page.querySelectorAll("button").forEach(button => { if ([...button.attributes].some(attr => desktopCaptureActions.has(attr.value))) { if (!button.disabled) button.disabled = true; button.title = "仅Windows客户端可用"; } });
    }
    for (const panel of page.querySelectorAll(".wp-heavy-panel")) {
      if (panel.classList.contains("wp-integrated-results")) continue;
      if (!panel.dataset.runtimeEnhanced) {
        panel.dataset.runtimeEnhanced = "true"; panel.open = false;
        const summary = panel.querySelector("summary");
        if (summary && !summary.textContent.includes("大文件模式（高级）")) summary.prepend(document.createTextNode("大文件模式（高级）："));
        const note = panel.querySelector(".wp-heavy-note");
        if (note && !note.dataset.scopeNoted) { note.dataset.scopeNoted = "true"; note.append(" 此模式不替代普通页面的完整语义核验。"); }
      }
      const buttons = [...panel.querySelectorAll(".wp-heavy-actions button")];
      buttons.forEach(button => button.classList.remove("wp-primary-action"));
      const main = buttons.find(button => !button.disabled && [...button.attributes].some(attr => /-file-start$/.test(attr.name)) && panel.querySelector('input[type="file"]')?.files?.length) || buttons.find(button => !button.disabled && [...button.attributes].some(attr => /-current$/.test(attr.name))) || buttons.find(button => !button.disabled && button.hasAttribute("data-wp-packet-start"));
      main?.classList.add("wp-primary-action");
      buttons.filter(button => [...button.attributes].some(attr => /-cancel$/.test(attr.name))).forEach(button => { button.hidden = button.disabled; });
    }
    updateKdf(page); renderResultState(page);
  }
  function showHelp() {
    const id = pageId(), body = document.createElement("div");
    if (typeof genericHelpSidebar === "function") body.innerHTML = genericHelpSidebar(id);
    else body.textContent = wp.pageRecords().find(item => item.id === id)?.summary || "本页暂无补充说明。";
    const context = document.createElement("p");
    context.textContent = `${executionText(id)} ${httpNotice()}`.trim();
    body.prepend(context);
    globalThis.WorkspaceEngineDiagnostics?.mount(body);
    wp.createDialog({ title: "当前页面说明", body });
  }
  document.addEventListener("input", event => {
    const field = event.target.closest(".field");
    if (field?.classList.contains("field-output")) outputChanged(field.closest(".tool-page"), field.dataset.fieldId);
    else if (field && !field.closest(auxiliary)) inputChanged(field.closest(".tool-page"));
    schedule();
  });
  document.addEventListener("change", event => {
    if (event.target.closest(".field:not(.field-output),.tool-option,.algorithm-row") && !event.target.closest(`.field-output,${auxiliary}`) && (event.target.tagName === "SELECT" || ["file", "checkbox", "radio"].includes(event.target.type))) inputChanged(event.target.closest(".tool-page"));
    schedule();
  });
  document.addEventListener("click", event => {
    if (event.target.closest("[data-wp-page-help]")) { event.preventDefault(); showHelp(); return; }
    if (event.target.closest(".segment,.option-button")) {
      const page = event.target.closest(".tool-page"), field = event.target.closest(".field-output");
      if (page && field) outputChanged(page, field.dataset.fieldId);
      else if (page && !event.target.closest(auxiliary)) inputChanged(page);
      schedule();
    }
    const button = event.target.closest("button");
    if (button && results.get(pageId())?.stale && [...button.attributes].some(attr => /^export(?:-|$)/.test(attr.value))) {
      if (!window.confirm("下方是上一次输入的结果，并非当前输入的计算结果。是否继续导出这份历史结果？")) { event.preventDefault(); event.stopImmediatePropagation(); }
    }
  }, true);
  document.addEventListener("keydown", event => {
    if (event.key === "F1" && !event.ctrlKey && !event.metaKey && !event.altKey) { event.preventDefault(); showHelp(); }
  });
  function homeMarkup() {
    const records = new Map(wp.pageRecords().map(page => [page.id, page]));
    const button = page => `<button type="button" data-wp-task-open="${escape(page.id)}"><strong>${escape(page.title)}</strong><span>${escape(page.summary)}</span></button>`;
    const groups = (wp.taskGroups || []).map(group => `<article class="wp-task-card"><header><h3>${escape(group.title)}</h3><p>${escape(group.description)}</p></header><div class="wp-task-links">${group.pages.map(id => records.get(id)).filter(Boolean).map(button).join("")}</div></article>`).join("");
    return `<section class="wp-task-launcher home-page"><header class="wp-task-launcher-head"><div><h1>商用密码工具箱</h1><h2>按任务开始</h2><p>选择一项工作，或使用左侧菜单与顶部搜索直达工具。</p></div><button type="button" data-wp-home-search>搜索全部功能</button></header><div class="wp-task-grid">${groups}</div></section>`;
  }
  if (typeof renderHome === "function") renderHome = homeMarkup;
  if (typeof state !== "undefined") state.menuMode = "menu";
  document.querySelector(".mode-switch")?.remove();
  if (typeof renderSidebar === "function") renderSidebar();
  if (typeof renderTabs === "function") renderTabs();
  if (pageId() === "home" && typeof renderContent === "function") renderContent();
  let frame = 0, observedProgress = null, progressObserver = null;
  function schedule() { if (!frame) frame = requestAnimationFrame(update); }
  function update() {
    frame = 0;
    const page = wp.activePage(); if (page) enhancePage(page);
    const toolbar = document.querySelector(".wp-toolbar");
    if (toolbar && !toolbar.querySelector("[data-wp-page-help]")) {
      const help = document.createElement("button"); help.type = "button"; help.dataset.wpPageHelp = "";
      help.textContent = "帮助"; help.title = "当前页面说明（F1）"; toolbar.append(help);
    }
    const progress = document.getElementById("operationProgress"), content = document.getElementById("content");
    if (progress !== observedProgress) {
      progressObserver?.disconnect(); observedProgress = progress;
      progressObserver = progress && typeof ResizeObserver === "function" ? new ResizeObserver(schedule) : null;
      if (progressObserver) progressObserver.observe(progress);
    }
    const height = progress ? Math.ceil(progress.getBoundingClientRect().height) + 16 : 0;
    if (content) { const value = `${height}px`; if (content.style.getPropertyValue("--operation-clearance") !== value) content.style.setProperty("--operation-clearance", value); }
  }
  const content = document.getElementById("content");
  if (content) new MutationObserver(schedule).observe(content, { childList: true, subtree: true, attributes: true, attributeFilter: ["disabled"] });
  new MutationObserver(schedule).observe(document.body, { childList: true });
  window.addEventListener("resize", schedule);
  Object.assign(wp, { executionText, kdfFields, resultRecords: results, renderRuntimeUi: update, recordInputChanged: inputChanged });
  schedule();
})();
