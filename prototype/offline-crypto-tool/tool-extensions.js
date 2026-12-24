/* Additive tools. Algorithms reuse the existing offline engines; no eval or CDN. */
(() => {
  "use strict";
  const ids = new Set(["ccm", "mlkem", "capability-batch"]);
  const labFor = id => [window.ExtendedToolsUi, window.StandardContainerUi].find(lab => lab?.has(id));
  let batchReport = null;
  let batchSource = "";
  let batchEpoch = 0;
  // Presentation-only cache. Reports and exports remain owned by each tool and
  // keep their existing input-snapshot checks; switching views never computes.
  const reportViews = new Map();
  const reportLabels = {
    status: "结论类别", summary: "结论摘要", findings: "发现与建议", limitations: "成立条件与限制", notice: "使用边界", tool: "工具", generatedAt: "生成时间", schemaVersion: "报告版本",
    signature: "当前签名", beforeSignature: "替换前签名", afterSignature: "替换后签名", reason: "原因", trust: "信任结论", trusted: "是否可信", signatureVerified: "指定密钥下签名验证", claimsValidation: "声明验证", serverAcceptance: "服务端接受情况",
    pem: "构造证书 PEM", token: "测试 Token", publicKey: "公钥信息", spkiPem: "完整公钥 SPKI PEM", spkiSha256: "SPKI SHA-256", comparison: "公钥比较", samePublicKey: "公钥是否相同", algorithm: "算法", operation: "操作", header: "受保护头", payload: "载荷", stats: "统计", relations: "公钥关系", first: "第一份材料", second: "第二份材料", gcd: "公共因子", kind: "类别",
    evidence: "定位证据", evidenceCount: "观察项数", evidenceOmitted: "未列出证据数", title: "线索名称", valueHex: "完整值（Hex）", observations: "观察记录", excluded: "排除与无法确认项", detail: "说明", context: "密钥上下文", direction: "方向", sessionId: "会话", frameNumbers: "帧号", rowNumber: "台账行号", rowId: "记录编号", keyEpoch: "密钥时期", keyEpochBasis: "密钥时期依据", evidenceNote: "证据说明", retransmittedSegments: "重传段数", frames: "帧数", tcpFrames: "TCP 帧数", sessions: "会话数", keys: "公钥数", pairs: "比较对数", factorPairs: "共享因子对数", repeatedModuli: "重复模数数", excludedCount: "排除项数", findingsOmitted: "未列出发现组数",
    cases: "逐例完整结果", results: "逐例完整结果", id: "编号", label: "名称", actual: "实际值", expected: "预期值", error: "错误", message: "错误说明", total: "总例数", passed: "一致", failed: "不一致", errors: "错误", unverified: "无预期值", allPassed: "是否全部与预期一致", format: "格式", sources: "依据", warnings: "提醒",
    certificateDifference: "证书前后差异", signatureCoverage: "签名覆盖范围", constraintChecks: "局部约束检查", tbsChanged: "TBS 是否改变", spkiChanged: "SPKI 是否改变", beforeTbsSha256: "第一份 TBS SHA-256", afterTbsSha256: "第二份 TBS SHA-256", beforeSpkiSha256: "第一份 SPKI SHA-256", afterSpkiSha256: "第二份 SPKI SHA-256", signatureValueChanged: "签名值是否改变", outerSignatureAlgorithmChanged: "外层签名算法是否改变", beforeRange: "第一份字段范围", afterRange: "第二份字段范围", beforeSha256: "第一份字段 SHA-256", afterSha256: "第二份字段 SHA-256", signed: "是否被签名覆盖", change: "变化类别", includes: "签名覆盖字段", excludes: "签名未覆盖字段", signedRegion: "签名原文范围", items: "检查项", before: "第一份 / 修改前", after: "第二份 / 修改后", fields: "逐字段差异", extensions: "证书扩展", tbsRange: "TBS 范围", spkiRange: "SPKI 范围", offset: "字节偏移", length: "字节长度", critical: "是否关键扩展",
  };
  const reportStatuses = { verified: "局部回验通过（不代表可信）", invalid: "校验未通过", unsupported: "当前结构或算法暂不支持", constructed: "测试材料已构造（不等于可信）", inspected: "结构检查完成（不等于可信）", compared: "材料比较完成（不等于可信）", conditional: "仅在所述条件下成立", clues: "发现待验证线索", insufficient: "当前材料线索不足", "not-found": "本次范围内未发现", "not-checked": "未执行", "not-tested": "未测试", "not-performed": "未执行", PASS: "与预期一致", FAIL: "与预期不一致", ERROR: "计算错误", UNVERIFIED: "未提供预期" };
  function readableReport(value, depth = 0) {
    if (value == null) return "未确认 / 不适用";
    if (typeof value === "boolean") return value ? "是" : "否";
    if (typeof value !== "object") return Object.hasOwn(reportStatuses, value) ? reportStatuses[value] : String(value);
    const entries = Object.entries(value);
    if (!entries.length) return Array.isArray(value) ? "无" : "无附加字段";
    return entries.map(([key, item]) => `${"  ".repeat(depth)}${Array.isArray(value) ? `[${Number(key) + 1}]` : Object.hasOwn(reportLabels, key) ? reportLabels[key] : key}：${item !== null && typeof item === "object" ? "\n" + readableReport(item, depth + 1) : readableReport(item)}`).join("\n");
  }
  function presentReport(id, report, readableText, bounded = false) {
    const ordered = Object.fromEntries(["status", "summary", "notice", "limitations", ...Object.keys(report)].filter((key, index, keys) => Object.hasOwn(report, key) && keys.indexOf(key) === index).map(key => [key, report[key]]));
    reportViews.set(id, { report, text: readableText || readableReport(ordered), view: "text", bounded });
    return reportViewText(id);
  }
  function reportViewText(id) {
    const current = reportViews.get(id);
    if (!current) return "";
    const full = current.view === "json" ? JSON.stringify(current.report, null, 2) : current.text;
    const preview = current.bounded ? full.split("\n").slice(0, 2048).join("\n").slice(0, 160000) : full;
    return preview + (preview.length < full.length ? "\n…当前视图已截断。请导出 JSON 获取完整报告与证据。" : "");
  }
  function reportViewControls(id) {
    const current = reportViews.get(id);
    return `<div class="analysis-view-switch" role="group" aria-label="报告显示格式">${[["text", "分析报告"], ["json", "JSON 视图"]].map(([view, label]) => `<button type="button" class="small-button" data-analysis-view="${view}" aria-pressed="${(current?.view || "text") === view}" ${current ? "" : "disabled"}>${label}</button>`).join("")}</div>`;
  }
  function syncReportControls(id) {
    const current = reportViews.get(id);
    // An inactive tool may be cleared while another report is visible. Its
    // cache state must never disable or relabel controls owned by that page.
    for (const page of document.querySelectorAll(".tool-page")) {
      if (page.dataset.toolId !== id) continue;
      page.querySelectorAll("[data-analysis-view]").forEach(button => { button.disabled = !current; button.setAttribute("aria-pressed", String((current?.view || "text") === button.dataset.analysisView)); });
    }
  }
  function clearReportPresentation(id) { reportViews.delete(id); syncReportControls(id); }
  document.addEventListener("click", event => {
    const button = event.target.closest?.("[data-analysis-view]");
    if (!button || activeOperation) return;
    const id = state.activePage, current = reportViews.get(id);
    if (!current || !["text", "json"].includes(button.dataset.analysisView)) return;
    current.view = button.dataset.analysisView;
    setFieldValue("result", reportViewText(id));
    rememberFieldState(fieldById("result"));
    syncReportControls(id);
  });
  const bytes = (id) => bytesFromField(id);
  const encodedField = (id, value) => ({ fieldId: id, value: encodeBytes(value, getActiveSegment(fieldById(id))) });
  const binaryField = (id, label, help, options = {}) => specField(id, label, `请输入${label}`, help,
    { segments: ["十六进制", "Base64"], active: "十六进制", required: false, ...options });

  function configFor(id, base) {
    if (labFor(id)) return labFor(id).configFor(id, base);
    if (id === "ccm") return {
      ...base,
      options: [selectOptionGroup("algorithm", "分组算法", ["SM4", "AES-128", "AES-192", "AES-256"], "SM4"),
        selectOptionGroup("tagLength", "认证标签长度（字节）", ["4", "6", "8", "10", "12", "14", "16"], "16")],
      fields: [
        binaryField("plaintext", "明文", "允许空明文；加密读取此处，解密仅在认证成功后写回。", { segments: ["字符串", "十六进制", "Base64"], active: "字符串", size: "large" }),
        binaryField("ciphertext", "密文", "只填写密文部分；标签单独放在 Tag 字段。", { size: "large" }),
        binaryField("key", "密钥（Key）", "SM4/AES-128 为 16 字节，AES-192 为 24 字节，AES-256 为 32 字节。", { required: true }),
        binaryField("nonce", "Nonce", "长度 7–13 字节；同一密钥下不可重复使用。生成按钮产生 12 字节随机 Nonce。", { required: true }),
        binaryField("aad", "附加认证数据（AAD）", "可为空；不加密，但参与认证，双方必须一致。"),
        binaryField("tag", "认证标签（Tag）", "加密自动生成；解密必须提供，长度与上方选择一致。"),
      ],
      actions: [["encrypt", "加密"], ["decrypt", "解密并校验"], ["clear", "清空"]],
      help: ["SM4-CCM 使用 RFC 8998 公开向量核验；AES-CCM 使用 RFC 3610 向量核验。", "Nonce 长度决定单条消息上限；本工具另限制明文和 AAD 各不超过 1 MiB。", "本页完全在浏览器本地计算，普通 HTTP 也不上传密钥或明文。"],
    };
    if (id === "mlkem") return {
      ...base,
      options: [selectOptionGroup("parameterSet", "参数集", ["ML-KEM-768", "ML-KEM-1024"], "ML-KEM-768")],
      fields: [
        binaryField("seed", "私钥种子 d || z（64 字节）", "保密材料。空白时生成随机新密钥；填入时恢复该密钥。不是 2400/3168 字节的展开私钥。", { size: "large" }),
        binaryField("publicKey", "封装公钥", "768 参数集为 1184 字节，1024 参数集为 1568 字节；不支持旧 Kyber 编码。", { size: "large" }),
        binaryField("ciphertext", "封装密文", "768 参数集为 1088 字节，1024 参数集为 1568 字节。", { size: "large" }),
        binaryField("sharedSecret", "共享秘密（32 字节）", "仅代表计算结果。解封装不能单独证明密文有效或对方身份；实际协议还需要密钥确认。", { output: true, size: "large" }),
      ],
      actions: [["generate-keypair", "生成 / 恢复密钥"], ["encapsulate", "封装"], ["decapsulate", "解封装"], ["clear", "清空"]],
      help: ["依据 FIPS 203 最终版；本地引擎执行标准算法，学习记录来自同次执行。实现依赖见引擎诊断。", "KEM 建立共享秘密，不是消息加密或数字签名；参见 NIST SP 800-227。", "桌面使用本机引擎；Web 会把本页输入发往部署服务器，只应输入测试材料。不代表国密产品认证。"],
    };
    if (id === "capability-batch") return {
      ...base, options: [],
      fields: [
        specField("input", "测试向量 JSON / CSV", "可先载入演示，或导入用 Excel 填写的 CSV 模板", "最多 100 例、总计 1 MiB；CSV 导入后转为 JSON 并保留完整原文及行号。支持摘要、HMAC、AES/SM4、GCM/CCM、SM2/RSA/SM9 验签。",
          { segments: ["字符串"], active: "字符串", required: false, size: "large", wide: true,
            extraActions: [["import-batch", "导入 JSON / CSV"]], accept: ".json,.csv,application/json,text/csv" }),
        outputField("完整检查报告", "可切换分析报告 / JSON 视图。报告保留完整原始样本、参数与结果，可能包含密钥等敏感材料，请妥善保存。", { segments: ["字符串"], active: "字符串", wide: true, hideSegments: true }),
      ],
      actions: [["generate", "载入演示"], ["download-template", "JSON 模板"], ["download-csv", "CSV 模板"], ["verify", "批量比对"], ["export", "导出报告"], ["clear", "清空"]],
      help: ["请仅导入获准使用的自有材料；演示为 TEST ONLY 公开向量，不是官方赛题或能力验证合格证明。", "PASS 只表示与预期一致；验签 expected 为 true/false，缺预期为 UNVERIFIED，执行失败为 ERROR。AEAD 加密预期为密文||Tag，解密预期为原文；认证失败不输出明文。", "CSV 请以 UTF-8 保存；Hex 列按文本填写，防止 Excel 丢失前导零。空单元格表示未提供；Hex 列与 expected 的显式空字节填 hex:，含 HMAC 空密钥。RSA 当前为 SHA-256、PSS salt 32 字节。", "SM9 复用原生引擎：桌面在本机计算，Web 会将该例材料发送到部署服务器。其他操作在浏览器本地执行。可取消，输入变化后须重新比对。"],
    };
    return null;
  }

  function introFor(id) {
    if (labFor(id)) return labFor(id).introFor(id);
    if (!ids.has(id)) return "";
    const descriptions = {
      ccm: ["CCM 认证加密", "SM4 / AES · 密文与 Tag 分开显示 · 未通过认证不输出明文"],
      mlkem: ["ML-KEM 后量子密钥封装", "FIPS 203 · 768 / 1024 参数集 · 只表示计算完成，不表示身份认证通过"],
      "capability-batch": ["批量能力验证工作台", "自有样本复核与公开标准向量对照 · 不是官方考核或认证结论"],
    };
    const [title, subtitle] = descriptions[id];
    const networkNotice = id === "mlkem" ? "<p>桌面：本机密码引擎；Web：输入会发送到部署服务器。请仅使用测试密钥，本功能不要求访问口令。</p>" : "";
    return `<header class="extension-intro"><h1>${title}</h1><p>${subtitle}</p>${networkNotice}</header>`;
  }

  async function computeCcm(action) {
    if (!["encrypt", "decrypt"].includes(action)) throw new Error("不支持的 CCM 操作。");
    beforeAction("ccm", action);
    const algorithm = activeOption("algorithm") || "SM4";
    const key = bytes("key"), nonce = bytes("nonce"), aad = bytes("aad"), tagLength = Number(activeOption("tagLength"));
    const input = bytes(action === "encrypt" ? "plaintext" : "ciphertext"), tag = action === "decrypt" ? bytes("tag") : new Uint8Array();
    if (input.length > 1048576 || aad.length > 1048576) throw new Error("CCM 明文/密文和 AAD 各不能超过 1 MiB。");
    const cipher = await createBlockCipher(algorithm, key);
    let blockCount = 0;
    const encryptBlock = async (_key, block) => {
      if (++blockCount % 128 === 0) { await waitForUiPaint(); checkOperationCancellation(); }
      return cipher.encryptBlock(block);
    };
    const parameters = { key, nonce, aad, input, tagLength, encryptBlock };
    if (action === "encrypt") {
      const result = await window.OfflineCcm.encrypt(parameters);
      return { fieldValues: [encodedField("ciphertext", result.ciphertext), encodedField("tag", result.tag)],
        statusType: "success", statusMessage: `${algorithm}-CCM 加密完成：${input.length} 字节，Tag ${result.tag.length} 字节。请勿重复使用同一密钥和 Nonce。` };
    }
    const plaintext = await window.OfflineCcm.decrypt({ ...parameters, tag });
    return { fieldValues: [encodedField("plaintext", plaintext)], statusType: "success", statusMessage: `${algorithm}-CCM 认证通过，已恢复 ${plaintext.length} 字节明文。` };
  }

  async function computeMlkem(action) {
    const trace = typeof cryptoLearningContext === 'function' ? cryptoLearningContext(['mlkem']) : null;
    const parameterSet = activeOption("parameterSet") || "ML-KEM-768";
    const parameters = { parameterSet };
    const commands = { "generate-keypair": "mlkemGenerate", encapsulate: "mlkemEncapsulate", decapsulate: "mlkemDecapsulate" };
    if (!commands[action]) throw new Error("不支持的 ML-KEM 操作。");
    if (action === "generate-keypair" || action === "decapsulate") parameters.key = cryptoEngineBase64(bytes("seed"));
    if (action === "encapsulate") parameters.publicKey = cryptoEngineBase64(bytes("publicKey"));
    if (action === "decapsulate") parameters.ciphertext = cryptoEngineBase64(bytes("ciphertext"));
    setFieldValue("sharedSecret", "");
    if (action === "generate-keypair") { setFieldValue("publicKey", ""); setFieldValue("ciphertext", ""); }
    const result = await nativeCryptoEngineRequest({ command: commands[action], ...parameters }, 60000, trace);
    const values = [];
    for (const id of ["seed", "publicKey", "ciphertext", "sharedSecret"]) {
      if (result[id]) values.push(encodedField(id, cryptoEngineBytes(result[id], id)));
    }
    return { fieldValues: values, statusType: action === "decapsulate" ? "warn" : "success",
      statusMessage: action === "decapsulate" ? "解封装计算完成。ML-KEM 对等长错误密文采用隐式拒绝；此结果不能证明密文有效或对方身份，请在协议中进行密钥确认。"
        : action === "encapsulate" ? `${parameterSet} 封装完成，已生成密文和共享秘密；密钥尚未经双方确认。`
          : `${parameterSet} 密钥已生成 / 恢复。请保密保存 64 字节私钥种子。` };
  }

  function strictSm2Signature(item) {
    const value = hexToBytes(item.signatureHex);
    if (item.signatureFormat === "RAW") {
      if (value.length !== 64) throw new Error("SM2 RAW 签名必须为 64 字节。");
      return { r: scalarFromBytes(value.slice(0, 32)), s: scalarFromBytes(value.slice(32)) };
    }
    if (value.length < 8 || value.length > 72 || value[0] !== 0x30 || value[1] !== value.length - 2) throw new Error("SM2 签名不是完整的规范 DER 序列。");
    let offset = 2;
    const values = [];
    for (let index = 0; index < 2; index += 1) {
      if (value[offset++] !== 2) throw new Error("SM2 签名缺少 INTEGER。");
      const length = value[offset++];
      const integer = value.slice(offset, offset + length);
      if (!length || length > 33 || integer.length !== length || integer[0] >= 128 || (length > 1 && integer[0] === 0 && integer[1] < 128)) throw new Error("SM2 签名 INTEGER 非规范或为负数。");
      values.push(scalarFromBytes(integer)); offset += length;
    }
    if (offset !== value.length) throw new Error("SM2 签名存在多余数据。");
    return { r: values[0], s: values[1] };
  }

  const batchAdapters = {
    digest: async (item) => bytesToHex(await computeHashDigestBytes(item.algorithm, hexToBytes(item.inputHex))),
    hmac: async (item) => bytesToHex(await hmacDigestBytes(item.algorithm, hexToBytes(item.keyHex), hexToBytes(item.inputHex))),
    cipher: async (item) => bytesToHex(await computeClassicBlockCipherResult(item.algorithm, item.mode, hexToBytes(item.keyHex),
      hexToBytes(item.inputHex), hexToBytes(item.ivHex || ""), item.direction, item.padding === "NONE" ? "NoPadding" : "PKCS7")),
    sm2verify: async (item) => {
      const curve = EC_CURVES.SM2P256V1;
      const publicKey = parsePoint(item.publicKeyHex.length === 128 ? `04${item.publicKeyHex}` : item.publicKeyHex, "十六进制", curve);
      const signature = strictSm2Signature(item);
      const userId = item.userIdHex === undefined ? new TextEncoder().encode("1234567812345678") : hexToBytes(item.userIdHex);
      if (userId.length > 8191) throw new Error("SM2 用户 ID 长度不能超过 8191 字节。");
      const digest = sm3Digest(concatByteArrays([sm2Za(publicKey, userId, curve), hexToBytes(item.inputHex)]));
      return sm2VerifyDigest(digest, signature, publicKey, curve);
    },
    aead: async (item) => {
      const key = hexToBytes(item.keyHex), input = hexToBytes(item.inputHex), nonce = hexToBytes(item.nonceHex), aad = hexToBytes(item.aadHex), tag = hexToBytes(item.tagHex || "");
      if (item.mode === "CCM") {
        const cipher = await createBlockCipher(item.algorithm === "AES" ? `AES-${key.length * 8}` : "SM4", key);
        let blocks = 0;
        const encryptBlock = async (_key, block) => { if (++blocks % 128 === 0) { await waitForUiPaint(); checkOperationCancellation(); } return cipher.encryptBlock(block); };
        const args = { key, nonce, aad, input, tagLength: item.tagLength, encryptBlock };
        if (item.direction === "decrypt") return bytesToHex(await window.OfflineCcm.decrypt({ ...args, tag }));
        const result = await window.OfflineCcm.encrypt(args);
        return bytesToHex(concatByteArrays([result.ciphertext, result.tag]));
      }
      if (!window.WorkspaceCryptoContracts?.gcm) throw new Error("既有 GCM 核心未加载，未执行计算。");
      const algorithm = item.algorithm === "AES" ? `AES-${key.length * 8}` : "SM4";
      const result = await window.WorkspaceCryptoContracts.gcm(algorithm, { key, iv: nonce, input, aad, tagLength: item.tagLength, ...(item.direction === "decrypt" ? { tag } : {}) }, item.direction, checkOperationCancellation);
      return item.direction === "decrypt" ? bytesToHex(result) : bytesToHex(concatByteArrays([result.ciphertext,result.tag]));
    },
    rsaverify: async (item) => {
      if (!window.WorkspaceFileSignatureCore) throw new Error("文件签名核心未加载，未执行 RSA 验签。");
      const result = await window.WorkspaceFileSignatureCore.verify({ profile: item.profile, file: new File([hexToBytes(item.inputHex)], "batch-input.bin"), publicKey: hexToBytes(item.publicKeyHex), signatureBytes: hexToBytes(item.signatureHex) });
      if (!["passed","failed"].includes(result.checks.signatureMath.status) || typeof result.verified !== "boolean") throw new Error(result.checks.structure.detail || "RSA 未完成数学验签。");
      return result.verified;
    },
    sm9verify: async (item) => {
      const result = await nativeCryptoEngineRequest({ command: "sm9Verify", input: cryptoEngineBase64(hexToBytes(item.inputHex)), masterPublic: cryptoEngineBase64(hexToBytes(item.masterPublicHex)), signature: cryptoEngineBase64(hexToBytes(item.signatureHex)), identity: cryptoEngineBase64(hexToBytes(item.identityHex)) });
      if (typeof result.verified !== "boolean") throw new Error("SM9 引擎未返回布尔验签结果。");
      return result.verified;
    },
  };

  // Dedicated import preserves BOM/newline bytes before CSV canonicalization.
  // The existing generic text upload decoder intentionally strips UTF-8 BOM.
  document.addEventListener("click", async event => {
    const button = event.target.closest?.('[data-action="import-batch"]');
    if (!button || state.activePage !== "capability-batch") return;
    event.preventDefault(); event.stopImmediatePropagation();
    if (activeOperation) return;
    const field = button.closest('.field'), prior = fieldValue("input"), isCurrent = invalidateUpload("capability-batch", "input");
    const current = () => isCurrent() && state.activePage === "capability-batch" && field?.isConnected && fieldValue("input") === prior && !activeOperation;
    try {
      const picked = await chooseLocalDataFile(".json,.csv,application/json,text/csv", { deferRead: true });
      if (!current()) return;
      if (!picked) { setOperationStatus("warn", "未选择文件。"); return; }
      if (picked.file.size > window.CapabilityWorkbench.limits.totalBytes) throw new Error("样本文件超过 1 MiB，未读取或执行。");
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(await picked.file.arrayBuffer());
      if (!current()) return;
      const csv = /\.csv$/i.test(picked.file.name), source = csv ? window.CapabilityWorkbench.importCsv(text) : text.replace(/^\ufeff/, "");
      clear("capability-batch"); setFieldValue("result", ""); setFieldValue("input", source); rememberFieldState(fieldById("input"));
      getFieldControl(fieldById("input"))?.dispatchEvent(new Event("input", { bubbles: true }));
      setOperationStatus("warn", csv ? "CSV 已导入并转为 JSON，完整原文及行号已保留；尚未运行。" : "JSON 已导入；尚未运行。");
    } catch (error) { if (current()) setOperationStatus("error", error.message || String(error)); }
  }, true);

  async function downloadJson(value, filename) {
    await saveBytesToFile(new TextEncoder().encode(JSON.stringify(value, null, 2)), filename, "application/json", [".json"], "JSON 文件");
  }

  function batchOwner() {
    const id = "capability-batch", source = fieldValue("input"), epoch = batchEpoch;
    const page = document.querySelector('.tool-page[data-tool-id="capability-batch"]');
    const task = typeof activeOperation === "undefined" ? null : activeOperation;
    const check = () => {
      checkOperationCancellation();
      if (task?.cancelled || task !== (typeof activeOperation === "undefined" ? null : activeOperation) || epoch !== batchEpoch ||
          state.activePage !== id || !page?.isConnected || document.querySelector('.tool-page[data-tool-id="capability-batch"]') !== page || source !== fieldValue("input")) {
        throw Object.assign(new Error("批量输入、页面或任务已变化，未采用旧结果。"), { name: "AbortError" });
      }
    };
    return { source, check };
  }

  async function computeBatch(action) {
    if (action === "generate") {
      clear("capability-batch");
      return { fieldValues: [{ fieldId: "input", value: window.CapabilityWorkbench.example() }, { fieldId: "result", value: "" }],
        statusType: "warn", statusMessage: "已载入 TEST ONLY 公开标准向量演示，尚未运行；不是官方赛题或能力验证样品。" };
    }
    if (action === "download-template") {
      await downloadJson(JSON.parse(window.CapabilityWorkbench.example()), "TEST_ONLY_capability_template.json");
      return { statusType: "success", statusMessage: "演示模板已导出；请用自己的样本替换后再导入。" };
    }
    if (action === "download-csv") {
      await saveBytesToFile(new TextEncoder().encode(window.CapabilityWorkbench.csvTemplate()), "TEST_ONLY_capability_template.csv", "text/csv;charset=utf-8", [".csv"], "CSV 模板");
      return { statusType: "success", statusMessage: "CSV 模板已导出。请按文本填写 Hex 列，以 UTF-8 CSV 保存后导入；空 expected 不计通过。" };
    }
    if (action === "export") {
      if (!batchReport || batchSource !== fieldValue("input")) throw new Error("没有与当前输入一致的报告，请先完成批量比对。");
      const owner = batchOwner(), report = batchReport;
      owner.check();
      await downloadJson(report, "capability_verification_report.json");
      owner.check();
      return { statusType: "success", statusMessage: "已导出检查报告；计算结果及预期值可能含敏感数据，请妥善保存。报告不构成官方能力验证结论。" };
    }
    if (action !== "verify") throw new Error("不支持的批量操作。");
    if (!fieldValue("input").trimStart().startsWith("{") && fieldValue("input").includes(",")) {
      const canonical = window.CapabilityWorkbench.importCsv(fieldValue("input"));
      setFieldValue("input", canonical); rememberFieldState(fieldById("input"));
    }
    clear("capability-batch");
    setFieldValue("result", "");
    const owner = batchOwner(), source = owner.source;
    owner.check();
    const adapters = Object.fromEntries(Object.entries(batchAdapters).map(([name, fn]) => [name, async (item) => {
      owner.check();
      const result = await fn(item);
      owner.check();
      await waitForUiPaint(); owner.check();
      return result;
    }]));
    adapters.checkCancelled = owner.check;
    const report = await window.CapabilityWorkbench.run(source, adapters);
    owner.check();
    batchReport = report; batchSource = source;
    const rows = report.cases || report.results || [];
    const pass = rows.filter((row) => row.status === "PASS").length;
    return { fieldId: "result", value: presentReport("capability-batch", report), statusType: rows.length && pass === rows.length ? "success" : "warn",
      statusMessage: `批量比对完成：${pass}/${rows.length} 例与预期一致；未提供预期、错误和不匹配均不计为通过。` };
  }

  function reportHtml() {
    if (!batchReport) return "";
    const rows = batchReport.cases || batchReport.results || [];
    const labels = { PASS: "与预期一致", FAIL: "不一致", ERROR: "计算错误", UNVERIFIED: "未提供预期" };
    const value = (item) => item == null ? "—" : item === "" ? "（空）" : String(item);
    return `<details class="analysis-result-details"><summary>逐例比对表（${rows.length} 例，辅助视图）</summary><p class="extension-scroll-hint">表格可左右滚动查看完整列；长结果可在单元格内滚动。</p><div class="extension-table-wrap" tabindex="0" role="region" aria-label="逐例结果，可横向滚动"><table class="result-table"><thead><tr><th>编号</th><th>操作 / 算法</th><th>状态</th><th>实际值 / 错误</th><th>预期值</th></tr></thead><tbody>${rows.map((row) =>
      `<tr><td>${escapeHtml(row.id)}${row.csvRow ? `<br>CSV 第 ${row.csvRow} 行` : ""}</td><td>${escapeHtml(row.operation)} / ${escapeHtml(row.algorithm)}</td><td><span class="table-tag ${row.status === "PASS" ? "match" : ["FAIL", "ERROR"].includes(row.status) ? "mismatch" : "unverified"}">${labels[row.status] || escapeHtml(row.status)}</span></td><td><div class="extension-result-value" tabindex="0">${escapeHtml(value(row.error?.message || row.actual))}</div></td><td><div class="extension-result-value" tabindex="0">${escapeHtml(value(row.expected))}</div></td></tr>`).join("")}</tbody></table></div></details>`;
  }
  function resultsFor(id) { return labFor(id) ? labFor(id).resultsFor(id) : ""; }
  function auxiliaryFor(id) { return labFor(id)?.auxiliaryFor?.(id) || (id === "capability-batch" ? `<div class="extension-results analysis-result-auxiliary" aria-label="逐例比对辅助视图">${reportHtml()}</div>` : ""); }
  function afterResult(id) { labFor(id)?.afterResult(id); if (id === "capability-batch") { const node = document.querySelector(".extension-results"); if (node) node.innerHTML = reportHtml(); } syncReportControls(id); }
  function clear(id) { labFor(id)?.clear(id); if (id === "capability-batch") { batchEpoch++; batchReport = null; batchSource = ""; clearReportPresentation(id); afterResult(id); } }
  function fieldChanged(id, fieldId) {
    labFor(id)?.fieldChanged(id, fieldId);
    if (id === "capability-batch" && fieldId === "input" && batchSource !== fieldValue("input")) { clear(id); setFieldValue("result", ""); }
  }
  function beforeAction(id, action) {
    labFor(id)?.beforeAction(id, action);
    if (id === "ccm" && action === "decrypt") setFieldValue("plaintext", "");
    if (id === "ccm" && action === "encrypt") { setFieldValue("ciphertext", ""); setFieldValue("tag", ""); }
    if (id === "mlkem") setFieldValue("sharedSecret", "");
  }
  globalThis.WorkspaceSessionRegistry?.register('tool-reports', {
    capture({pageIds}) { return structuredClone({version:1,batchReport:pageIds.includes('capability-batch')?batchReport:null,batchSource:pageIds.includes('capability-batch')?batchSource:'',views:[...reportViews].filter(([id])=>pageIds.includes(id))}); },
    validate(data) { if(!data||data.version!==1||typeof data.batchSource!=='string'||!Array.isArray(data.views))throw Error('报告显示存档无效。');if(data.batchReport&&!Array.isArray(data.batchReport.cases||data.batchReport.results))throw Error('批量报告缺少逐例数据。');for(const row of data.views)if(!Array.isArray(row)||row.length!==2||typeof row[0]!=='string'||!row[1]?.report||typeof row[1].text!=='string'||!['text','json'].includes(row[1].view)||typeof row[1].bounded!=='boolean')throw Error('报告视图字段无效。'); },
    restore(data,{pageIds}) { batchEpoch++;batchReport=pageIds.includes('capability-batch')?structuredClone(data.batchReport):null;batchSource=data.batchSource;reportViews.clear();for(const [id,value]of data.views)if(pageIds.includes(id))reportViews.set(id,structuredClone(value)); },
    afterRender() { if(state.activePage==='capability-batch')afterResult(state.activePage);else syncReportControls(state.activePage); }
  });
  window.ToolExtensions = { configFor, introFor, resultsFor, afterResult, clear, fieldChanged, auxiliaryFor,
    getBatchSnapshot: () => structuredClone({report:batchReport,source:batchSource}),
    inputsFor: id => labFor(id)?.inputsFor?.(id) || "",
    presentReport, reportViewControls, clearReportPresentation,
    beforeAction,
    compute: (id, action) => id === "ccm" ? computeCcm(action) : id === "mlkem" ? computeMlkem(action) : computeBatch(action),
    batchAdapters };
})();
