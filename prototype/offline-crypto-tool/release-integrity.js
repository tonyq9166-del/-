(() => {
  "use strict";
  const isDesktop = window.location.hostname === "offline-crypto-tool.local";
  const isWebEngineHost = !isDesktop && /^https?:$/.test(window.location.protocol);
  const hasNativeBridge = Boolean(window.chrome?.webview?.postMessage);
  const originalNativeCryptoEngineRequest = typeof nativeCryptoEngineRequest === "function" ? nativeCryptoEngineRequest : null;
  const canProbeNativeEngine = Boolean(originalNativeCryptoEngineRequest && (hasNativeBridge || isWebEngineHost));
  const ZUC_AUTH_CONTRACT = "zuc-128-gxm-mur-byte-aligned-v1";
  const nativeEngineState = {
    status: canProbeNativeEngine ? "checking" : "unavailable",
    message: canProbeNativeEngine ? "正在验证本地密码引擎完整性和算法能力自检。" : "当前环境没有可验证的本地密码引擎。",
    details: null, checkedAt: null,
  };
  let nativeEngineSelfTestPromise = null;
  const capabilityDefinitions = Object.freeze({
    "stream-cipher": Object.freeze({ title: "ZUC 本地密码引擎", ready: "ZUC-128/ZUC-256 基础能力以及 ZUC-128 GXM/MUR 鉴别加密均由配套 gmsm 引擎执行；运行时能力自检已通过。", unavailable: "ZUC 必须使用已通过运行时自检的配套密码引擎；不会以旧版基础 ZUC 自检冒充 GXM/MUR 能力。" }),
    sm9: Object.freeze({ title: "SM9 本地密码引擎", ready: "SM9 主密钥、用户密钥、签名、加密、封装和协商由随安装包发布的 gmsm 引擎执行；运行时基础自检已通过。", unavailable: "SM9 必须使用已通过运行时自检的本地密码引擎；不会退回 JavaScript 自定义替代算法。" }),
    "attach-detach": Object.freeze({ title: "CMS/PKCS#7 本地密码引擎", ready: "SignedData 签名与验签由本地 gmsm/pkcs7 引擎执行；证书信任仍需结合用户提供的信任锚单独判断。", unavailable: "CMS/PKCS#7 签名验签必须使用已通过运行时自检的本地密码引擎；结构解析仍可独立使用。" }),
    "cert-issue": Object.freeze({ level: "test-only", title: "临时测试 CA：仅供比赛和互操作实验", message: "固定测试 CA 已从正式包移除。测试签发使用本次会话生成的临时 CA；CSR 经签名验证后沿用申请公钥和主题。测试证书不代表生产信任，正式证书请交由受控 CA 签发。" }),
    ecdsa: Object.freeze({ level: "restricted", title: "ECDSA 仅用于签名验签", message: "ECDSA 本身不是加密算法。若页面残留历史“加密/解密”入口，该入口已被停用；后续如需 ECIES 必须单独定义算法套件。" }),
    "tls13-capture": Object.freeze({ level: "sensitive", title: "TLS 1.3 抓包包含敏感解密材料", message: "抓包按目标主机/IP和端口严格过滤，并分别报告抓包、keylog和 tshark 分析状态。sslkeylog.log、pcap、tshark 明细和浏览器配置使用完成后应立即删除。" }),
  });
  window.CRYPTO_RELEASE_CAPABILITY_STATUS = capabilityDefinitions;
  window.CRYPTO_RELEASE_DESKTOP_MODE = isDesktop;
  window.CRYPTO_NATIVE_ENGINE_STATE = nativeEngineState;
  const actionOf = button => button.dataset.run || button.dataset.action || "";
  const buttons = (page, actions) => [...page.querySelectorAll("button[data-run], button[data-action]")].filter(b => actions.includes(actionOf(b)));
  const streamNeedsEngine = () => typeof activeOption === "function" && /^ZUC(?:-|$)/i.test(String(activeOption("algorithm") || ""));
  function setStatus(type, message) {
    if (typeof setOperationStatus === "function") setOperationStatus(type, message);
    else console[type === "error" ? "error" : "warn"](message);
  }
  function nativeControlRequest(command, payload = {}, timeoutMs = 60000) {
    if (typeof nativeBridgeRequest === "function") return nativeBridgeRequest(command, payload, timeoutMs);
    if (typeof nativeBridgeCall === "function") return nativeBridgeCall(command, payload, timeoutMs);
    return Promise.reject(new Error("当前环境没有桌面原生桥。"));
  }
  function setNativeEngineState(status, message, details = null) {
    Object.assign(nativeEngineState, { status, message, details, checkedAt: status === "checking" ? null : new Date().toISOString() });
    queueMicrotask(applyIntegrityState);
  }
  function validZucAuthenticatedCapability(data) {
    const c = data?.zucAuthenticated;
    return c && c.contract === ZUC_AUTH_CONTRACT && c.gxm === true && c.mur === true && c.byteAlignedOnly === true && c.tamperRejection === true && c.keyBytes === 16 && c.hashKeyBytes === 16 && c.ivBytes === 16 && Array.isArray(c.tagSizesBytes) && c.tagSizesBytes.length === 9 && c.tagSizesBytes.every((v, i) => v === i + 8);
  }
  async function ensureNativeEngineReady({ force = false } = {}) {
    if (!canProbeNativeEngine) throw new Error("当前环境没有可验证的密码引擎。请使用 Windows 桌面版或提供同源密码引擎接口的 Web 服务。");
    if (nativeEngineState.status === "ready" && !force) return nativeEngineState.details;
    if (nativeEngineSelfTestPromise) return nativeEngineSelfTestPromise;
    if (nativeEngineState.status === "failed" && !force) throw new Error(nativeEngineState.message || "本地密码引擎自检未通过。");
    setNativeEngineState("checking", "正在验证本地密码引擎完整性和算法能力自检。");
    nativeEngineSelfTestPromise = (async () => {
      try {
        const data = await originalNativeCryptoEngineRequest({ command: "selfTest" }, 65000, { task: null });
        const valid = data && data.engine === "gmsm" && data.version === "v0.43.0" && data.zuc === true && data.sm9 === true && validZucAuthenticatedCapability(data);
        if (!valid) throw new Error("本地密码引擎自检返回结构、版本或 ZUC-GXM/MUR 能力不符合发布要求。");
        setNativeEngineState("ready", `本地密码引擎自检通过：${data.engine} ${data.version}，ZUC/SM9 基础能力及 ZUC-GXM/MUR 能力通过。`, Object.freeze({ ...data }));
        return nativeEngineState.details;
      } catch (error) {
        setNativeEngineState("failed", `本地密码引擎自检失败：${error?.message || String(error)}`);
        throw new Error(nativeEngineState.message);
      } finally { nativeEngineSelfTestPromise = null; }
    })();
    return nativeEngineSelfTestPromise;
  }
  if (originalNativeCryptoEngineRequest) {
    nativeCryptoEngineRequest = async function releaseVerifiedNativeCryptoEngineRequest(payload, timeoutMs = 60000, trace = null) {
      const owner = trace && Object.hasOwn(trace, 'task') ? trace.task : (typeof activeOperation === 'undefined' ? null : activeOperation);
      const signal = trace?.signal ?? owner?.abortController?.signal;
      const cancelledError = () => Object.assign(Error("本地密码任务已取消或替换，未启动计算。"), { name: "AbortError" });
      const checkCurrent = () => {
        if (signal?.aborted || (owner && (owner.cancelled || owner.abortController?.signal.aborted || owner !== activeOperation))) throw cancelledError();
      };
      checkCurrent();
      if (!payload || payload.command !== "selfTest") {
        const ready = ensureNativeEngineReady();
        // Cancelling one caller releases its UI immediately. The shared probe
        // keeps running for other callers and never adopts this task's signal.
        if (signal) await new Promise((resolve, reject) => {
          let listening = true;
          const clean = () => { if (listening) { signal.removeEventListener("abort", abort); listening = false; } };
          const abort = () => { clean(); reject(cancelledError()); };
          signal.addEventListener("abort", abort, { once: true });
          ready.then(value => { clean(); resolve(value); }, error => { clean(); reject(error); });
          if (signal.aborted) abort();
        });
        else await ready;
      }
      checkCurrent();
      return originalNativeCryptoEngineRequest(payload, timeoutMs, { ...trace, task: owner });
    };
  }
  function capabilityEntry(pageId) {
    // RC4/ChaCha20/Salsa20 do not depend on the native ZUC engine.
    if (pageId === "stream-cipher" && !streamNeedsEngine()) return null;
    const d = capabilityDefinitions[pageId]; if (!d) return null;
    if (!["stream-cipher", "sm9", "attach-detach"].includes(pageId)) return null;
    if (["ready", "checking"].includes(nativeEngineState.status)) return null;
    return { level: "development-only", title: "密码引擎不可用", message: nativeEngineState.message };
  }
  function resetManagedButtons(page) {
    page.querySelectorAll("button[data-release-integrity-disabled]").forEach(button => {
      if (!(button instanceof HTMLButtonElement)) return;
      button.disabled = button.dataset.releaseIntegrityWasDisabled === "1";
      button.classList.remove("release-integrity-disabled");
      if (button.dataset.releaseIntegrityOriginalTitle) button.title = button.dataset.releaseIntegrityOriginalTitle;
      else button.removeAttribute("title");
      button.removeAttribute("aria-disabled");
      delete button.dataset.releaseIntegrityDisabled; delete button.dataset.releaseIntegrityWasDisabled; delete button.dataset.releaseIntegrityOriginalTitle;
    });
  }
  function disableButton(button, reason) {
    if (!(button instanceof HTMLButtonElement)) return;
    if (!button.dataset.releaseIntegrityDisabled) {
      button.dataset.releaseIntegrityDisabled = "1"; button.dataset.releaseIntegrityWasDisabled = button.disabled ? "1" : "0";
      button.dataset.releaseIntegrityOriginalTitle = button.getAttribute("title") || "";
    }
    button.disabled = true; button.classList.add("release-integrity-disabled"); button.title = reason; button.setAttribute("aria-disabled", "true");
  }
  function enforcePageActions(pageId, page) {
    resetManagedButtons(page);
    if (pageId === "ecdsa") buttons(page, ["encrypt", "decrypt"]).forEach(b => disableButton(b, "ECDSA 不提供标准加解密能力"));
    if (nativeEngineState.status === "ready") return;
    const reason = nativeEngineState.status === "checking" ? "本地密码引擎正在执行能力自检" : nativeEngineState.message || "本地密码引擎自检未通过";
    if (pageId === "sm9") [...page.querySelectorAll("button[data-run], button[data-action]")].filter(b => !["clear", "clean"].includes(actionOf(b))).forEach(b => disableButton(b, reason));
    if (pageId === "attach-detach") buttons(page, ["sign", "verify"]).forEach(b => disableButton(b, reason));
    if (pageId === "sm2") buttons(page, ["derive-secret"]).forEach(b => disableButton(b, reason));
    if (pageId === "stream-cipher" && streamNeedsEngine()) buttons(page, ["encrypt", "decrypt", "mac"]).forEach(b => disableButton(b, reason));
  }
  async function deleteLastCapture(button) {
    if (!hasNativeBridge) { setStatus("error", "删除抓包敏感数据仅在 Windows 桌面版可用。"); return; }
    const text = button.textContent; button.disabled = true; button.textContent = "正在删除...";
    try {
      const result = await nativeControlRequest("tls13CaptureDeleteLast", {}, 30000);
      const ok = Boolean(result?.ok), message = result?.message || (ok ? "本次抓包敏感数据已删除。" : "删除本次抓包敏感数据失败。");
      setStatus(ok ? "success" : "error", message); if (ok && typeof setOutputText === "function") setOutputText(message);
    } catch (error) { setStatus("error", `删除本次抓包敏感数据失败：${error?.message || String(error)}`); }
    finally { button.disabled = false; button.textContent = text; }
  }
  function renderBanner(pageId, page, entry) {
    let banner = page.querySelector(":scope > .release-integrity-banner");
    if (!banner) { banner = document.createElement("section"); banner.className = "release-integrity-banner"; page.prepend(banner); }
    banner.setAttribute("role", ["restricted", "development-only"].includes(entry.level) ? "alert" : "status");
    const key = `${pageId}|${entry.level}|${entry.title}|${entry.message}|${nativeEngineState.status}|${isDesktop}`;
    if (banner.dataset.renderKey !== key) {
      banner.dataset.renderKey = key;
      const title = document.createElement("strong"); title.textContent = entry.title;
      const copy = document.createElement("span"); copy.textContent = entry.message; banner.replaceChildren(title, copy);
      if (["stream-cipher", "sm9", "attach-detach"].includes(pageId) && canProbeNativeEngine && nativeEngineState.status === "failed") {
        const actions = document.createElement("div"); actions.className = "release-integrity-actions";
        const retry = document.createElement("button"); retry.type = "button"; retry.className = "release-integrity-action"; retry.textContent = "重新检测本地密码引擎";
        retry.addEventListener("click", async () => {
          retry.disabled = true;
          try { await ensureNativeEngineReady({ force: true }); setStatus("success", "密码引擎已恢复。"); }
          catch (error) { setStatus("error", error?.message || String(error)); }
          finally { retry.disabled = false; }
        });
        actions.append(retry); banner.append(actions);
      }
    }
    banner.dataset.level = entry.level; enforcePageActions(pageId, page);
  }
  function applyIntegrityState() {
    const page = document.querySelector(".tool-page[data-tool-id]"); if (!page) return;
    const id = page.dataset.toolId || "", entry = capabilityEntry(id);
    if (entry) renderBanner(id, page, entry);
    else { page.querySelector(":scope > .release-integrity-banner")?.remove(); enforcePageActions(id, page); }
    // Keep the existing cleanup operation with the other page actions after
    // removing the permanent capability banner that used to contain it.
    if (id === "tls13-capture" && isDesktop && !page.querySelector("[data-capture-cleanup]")) {
      const actions = page.querySelector(".command-bar");
      if (actions) {
        const del = document.createElement("button"); del.type = "button"; del.className = "command-action is-secondary"; del.dataset.captureCleanup = "1"; del.textContent = "删除本次抓包数据";
        del.addEventListener("click", () => deleteLastCapture(del)); actions.append(del);
      }
    }
  }
  function installStyles() {
    if (document.getElementById("release-integrity-style")) return;
    const style = document.createElement("style"); style.id = "release-integrity-style";
    style.textContent = `.release-integrity-banner{margin:0 0 14px;padding:12px 14px;border:1px solid rgba(31,171,145,.55);border-radius:10px;background:rgba(31,171,145,.09);line-height:1.6}.release-integrity-banner[data-level="restricted"],.release-integrity-banner[data-level="sensitive"],.release-integrity-banner[data-level="checking"]{border-color:rgba(245,158,11,.60);background:rgba(245,158,11,.11)}.release-integrity-banner[data-level="development-only"]{border-color:rgba(239,68,68,.62);background:rgba(239,68,68,.12)}.release-integrity-banner strong{display:block;margin-bottom:3px}.release-integrity-banner span{opacity:.94}.release-integrity-actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}.release-integrity-action{min-height:32px;padding:5px 12px;border:1px solid currentColor;border-radius:7px;background:transparent;color:inherit;cursor:pointer;font:inherit}.release-integrity-disabled{cursor:not-allowed!important;opacity:.5!important}`;
    document.head.appendChild(style);
  }
  document.addEventListener("click", event => {
    const button = event.target instanceof Element ? event.target.closest("button[data-action], button[data-run]") : null;
    if (!(button instanceof HTMLButtonElement)) return;
    const page = button.closest(".tool-page[data-tool-id]"); if (!page) return;
    if (page.dataset.toolId === "ecdsa" && ["encrypt", "decrypt"].includes(actionOf(button))) {
      event.preventDefault(); event.stopImmediatePropagation(); setStatus("error", "ECDSA 是签名算法，不提供标准加解密能力。");
    }
  }, true);
  installStyles(); const root = document.getElementById("content");
  if (root) new MutationObserver(applyIntegrityState).observe(root, { childList: true, subtree: true });
  document.addEventListener("change", () => queueMicrotask(applyIntegrityState), true);
  document.addEventListener("click", () => queueMicrotask(applyIntegrityState), true);
  window.OfflineCryptoEngineHealth = Object.freeze({check: () => ensureNativeEngineReady({force:true}), snapshot: () => structuredClone(nativeEngineState)});
  applyIntegrityState(); if (canProbeNativeEngine) ensureNativeEngineReady().catch(() => {});
})();
