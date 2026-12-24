/* Evidence classification, not an automatic commercial-cryptography assessment.
 * Policy owner: docs/ASSESSMENT_POLICY.md. Do not convert missing evidence into
 * nonconformity or reuse algorithm-strength bands as indicator risk grades. */
((scope) => {
  "use strict";
  const sources = Object.freeze({
    faq4: Object.freeze({ id: "FAQ4-202603", title: "商用密码应用安全性评估FAQ（第四版，2026年3月）", url: "https://www.jlpca.gov.cn/zxfw/zlxz/202605/t20260512_9600046.html", pdf: "https://www.jlpca.gov.cn/zxfw/zlxz/202605/P020260512701172114350.pdf" }),
    regulation: Object.freeze({ id: "SCA-2023-3", title: "商用密码应用安全性评估管理办法", url: "https://www.sca.gov.cn/sca/xxgk/2023-10/07/content_1061109.shtml" }),
  });
  const notice = "";
  const mitigationNotice = "";
  function reference(section) { return { ...sources.faq4, section }; }
  function finding(level, location, description, options = {}) {
    return { level, location, description, checkStatus: "", checkReason: description, kind: level === "无" ? "assessment-evidence" : "technical", indicatorRisk: "待核查", assessmentStatus: "context-required", references: [reference(options.section || "第31、35问"), { ...sources.regulation, section: "第2、11条" }], ...options };
  }
  const unknown = name => !name || /^(?:-|—|未知|未识别|未提供|NONE|UNKNOWN|N\/A)$/i.test(name.trim());
  const curveBits = Object.freeze({ "1.2.840.10045.3.1.1": 192, "1.3.132.0.33": 224, "1.2.840.10045.3.1.7": 256, "1.3.132.0.34": 384, "1.3.132.0.35": 521, "1.2.156.10197.1.301": 256 });
  function algorithmFacts(spec = {}) {
    const name = String(spec.name || "").trim(), compact = name.toUpperCase().replace(/[\s_-]/g, "");
    const usage = String(spec.usage || "unknown"), bits = Number(spec.keyBits) || 0;
    const base = { name, usage, family: "unknown", keyBits: bits || null, strengthBand: "待核查", nationalAlgorithm: false, technicalIssue: "" };
    if (usage === "encryption" && /^(?:NULL|NONE|ENCRNULL|无加密)$/.test(compact)) return { ...base, family: "无加密", technicalIssue: "未提供加密保护" };
    if (unknown(name)) return base;
    if (usage === "key-exchange" && /^DIFFIEHELLMANGROUP1SHA1$/.test(compact)) return { ...base, family: "SSH DH group1", keyBits: 1024, strengthBand: "约80比特（RFC9142）", technicalIssue: "DH group1 为1024比特；RFC9142不推荐使用", source: { id: "RFC9142", title: "SSH Key Exchange Method Updates", url: "https://www.rfc-editor.org/rfc/rfc9142.html", section: "第3.4、4节" } };
    if (usage === "signature" && /^(?:SSHRSA|SSHDSS)$/.test(compact)) return { ...base, family: compact === "SSHRSA" ? "RSA/SHA-1签名" : "DSA/SHA-1签名", strengthBand: "不足80比特（签名中的SHA-1杂凑）", technicalIssue: `${name}签名使用SHA-1`, source: { id: "RFC4253", title: "SSH Transport Layer Protocol", url: "https://www.rfc-editor.org/rfc/rfc4253.html", section: "第6.6节" } };
    if (/HMACSHA1(?!\d)/.test(compact) || (/^(?:SHA1|SHA)$/.test(compact) && ["mac", "prf"].includes(usage))) return { ...base, family: "HMAC-SHA1", strengthBand: "≥112比特（取决于密钥与输出长度）" };
    if (/HMACSHA(?:224|256|384|512)/.test(compact)) return { ...base, family: "HMAC-SHA2", strengthBand: "≥112比特（取决于密钥与输出长度）" };
    if (["signature", "digest"].includes(usage) && /MD5|SHA1(?:WITH|$)|WITHSHA1/.test(compact)) {
      const family = compact.includes("MD5") ? "MD5" : "SHA-1";
      return { ...base, family, strengthBand: "不足80比特（无密钥摘要/签名用途）", technicalIssue: `${family}摘要/签名强度不足` };
    }
    if (/RC4|ARCFOUR/.test(compact)) return { ...base, family: "RC4", technicalIssue: "RC4存在已知密码弱点；RFC7465禁止TLS使用", source: { id: "RFC7465", title: "Prohibiting RC4 Cipher Suites", url: "https://www.rfc-editor.org/rfc/rfc7465.html", section: "第2节" } };
    if (/SM2/.test(compact) || String(spec.oid || "") === "1.2.156.10197.1.301") return { ...base, family: "SM2", nationalAlgorithm: true, strengthBand: "待确认曲线参数" };
    if (/^SM3$/.test(compact) || String(spec.oid || "") === "1.2.156.10197.1.401") return { ...base, family: "SM3", nationalAlgorithm: true, strengthBand: "待确认用途" };
    if (/SM4/.test(compact)) return { ...base, family: "SM4", nationalAlgorithm: true, strengthBand: "待确认密钥与模式" };
    if (/RSA/.test(compact)) {
      const keyBits = bits || Number(compact.match(/RSA(?:KEY)?(\d{3,5})/)?.[1]) || 0;
      return { ...base, family: "RSA", keyBits: keyBits || null,
        strengthBand: keyBits >= 2048 ? "≥112比特" : keyBits === 1024 ? "80至不足112比特" : keyBits === 512 ? "不足80比特" : "待核查",
        technicalIssue: keyBits > 0 && keyBits < 2048 ? `RSA模数${keyBits}比特，不足2048比特` : "" };
    }
    if (/ECDSA|ECDH|P(?:192|224|256|384|521)/.test(compact)) {
      const keyBits = bits || curveBits[spec.curveOid] || Number(compact.match(/P(192|224|256|384|521)/)?.[1]) || 0;
      return { ...base, family: /ECDH/.test(compact) ? "ECDH" : "ECDSA", keyBits: keyBits || null, strengthBand: /ECDH/.test(compact) ? "待确认曲线与交换机制" : keyBits >= 224 ? "≥112比特" : keyBits === 192 ? "80至不足112比特" : "待核查" };
    }
    if (/AES/.test(compact)) {
      const keyBits = bits || Number(compact.match(/AES(128|192|256)/)?.[1]) || 0;
      return { ...base, family: "AES", keyBits: keyBits || null, strengthBand: [128, 192, 256].includes(keyBits) ? "≥112比特" : "待核查" };
    }
    if (/3DES|TDES|DESEDE/.test(compact)) {
      const keys = Number(spec.distinctKeys) || 0;
      return { ...base, family: "3DES", strengthBand: keys === 3 ? "≥112比特（3个不同密钥）" : keys === 2 ? "80至不足112比特（2个不同密钥）" : "待核查：需确认不同密钥数量" };
    }
    if (/^DES(?:CBC|ECB|CFB|OFB)?$/.test(compact)) return { ...base, family: "DES", strengthBand: "不足80比特", technicalIssue: "DES强度不足80比特" };
    if (/^(?:MD5|SHA1|SHA)$/.test(compact) || /^(?:MD5|SHA1)WITH/.test(compact)) {
      const family = compact.startsWith("MD5") ? "MD5" : "SHA-1";
      const rawHash = ["digest", "signature"].includes(usage);
      return { ...base, family, strengthBand: rawHash ? "不足80比特（无密钥摘要/签名用途）" : "待确认摘要、HMAC或PRF用途",
        technicalIssue: rawHash ? `${family}摘要/签名强度不足` : "" };
    }
    if (/SHA(?:224|256|384|512)/.test(compact)) return { ...base, family: "SHA-2", strengthBand: "≥112比特" };
    return base;
  }
  function algorithmFindings(spec = {}) {
    const fact = algorithmFacts(spec), location = spec.location || "密码算法", offered = spec.negotiated === false;
    const label = `${fact.name || "未识别"}${fact.keyBits ? `（${fact.keyBits}比特）` : ""}`;
    let checkStatus = "", checkReason = fact.technicalIssue || `${label}；${fact.strengthBand}`;
    if (!offered) {
      if (fact.technicalIssue) checkStatus = "不符合";
      else if ((fact.family === "RSA" && fact.keyBits >= 2048) || (fact.family === "AES" && [128, 192, 256].includes(fact.keyBits)) || (fact.family === "ECDSA" && fact.keyBits >= 224) || (fact.family === "SHA-2" && ["digest", "signature"].includes(fact.usage)) || (fact.family === "3DES" && Number(spec.distinctKeys) === 3)) checkStatus = "符合";
      else if (fact.family === "unknown") checkReason = `${label}；算法未识别`;
      else if (fact.family === "RSA" || fact.family === "AES") checkReason = `${label}；未取得有效密钥位数`;
      else if (/^HMAC-/.test(fact.family)) checkReason = `${label}；未取得密钥与输出长度`;
    } else checkReason = `仅提议${label}；未确认实际选用`;
    return [finding(fact.technicalIssue && !offered ? "高" : "无", location, checkReason, { algorithm: fact, checkStatus, checkReason, ...(fact.source ? { references: [fact.source, reference("第35问")] } : {}) })];
  }
  function protocolFindings(spec = {}) {
    const protocol = String(spec.protocol || "").toUpperCase().replace(/\s/g, "");
    const version = String(spec.version || "").toUpperCase().replace(/\s/g, "");
    const value = /^(?:SSH|SSL|TLS)/.test(version) ? version : protocol + version, offered = spec.negotiated === false;
    const sshVersion = value.match(/^SSH[-V]?(1(?:\.\d+)?)(?:-|$)/)?.[1];
    if (sshVersion === "1.99") return [finding("无", spec.location || "密码协议", "SSH-1.99兼容SSH2；实际版本未确认", { references: [{ id: "RFC4253", title: "SSH Transport Layer Protocol", url: "https://www.rfc-editor.org/rfc/rfc4253.html", section: "第5.1节" }] })];
    const legacy = Boolean(sshVersion) || /^SSL[-V]?[23](?:\.0)?(?:$|[^\d.])|^TLS[-V]?1\.0(?:$|[^\d.])/.test(value);
    if (/^TLS[-V]?1\.1(?:$|[^\d.])/.test(value)) return [finding(offered ? "无" : "高", spec.location || "密码协议", offered ? "仅提议TLS1.1；未确认实际使用" : "TLS1.1已被RFC8996废弃", { checkStatus: offered ? "" : "不符合", references: [{ id: "RFC8996", title: "Deprecating TLS 1.0 and TLS 1.1", url: "https://www.rfc-editor.org/rfc/rfc8996.html" }, reference("第35问")] })];
    return legacy ? [finding(offered ? "无" : "高", spec.location || "密码协议", `${offered ? "仅提议" : "已选用"}${value}旧协议${offered ? "；未确认实际使用" : ""}`, { checkStatus: offered ? "" : "不符合", section: "第35问（引用2021版高风险判定指引）" })] : [];
  }
  function isSm2Sm3Signature(summary = {}) {
    const oid = String(summary.signatureAlgorithmOid || "").trim();
    if (oid) return oid === "1.2.156.10197.1.501";
    const name = String(summary.signatureAlgorithm || "").toUpperCase().replace(/[\s_-]/g, "");
    return /^(?:SM2WITHSM3|SM3WITHSM2|SM2SM3)$/.test(name);
  }
  function certificateFindings(certs = [], role = "证书", options = {}) {
    const rows = [];
    if (options.require && !certs.length) rows.push(finding("无", `${role}证书`, `未取得${role}证书`, { section: "第13、35问" }));
    certs.forEach((cert, index) => {
      const summary = cert?.summary || {}, location = `${role}证书#${index + 1}`;
      if (!summary.validDer) { rows.push(finding("无", location, "未完成X.509结构解析")); return; }
      rows.push(...algorithmFindings({ name: summary.publicKeyAlgorithm, oid: summary.publicKeyAlgorithmOid, keyBits: summary.publicKeyBits, curveOid: summary.publicKeyCurveOid, usage: "public-key", location: `${location}公钥` }));
      if (isSm2Sm3Signature(summary)) rows.push(finding("无", `${location}签名`, "签名算法：SM2withSM3", { checkStatus: "符合" }));
      else {
        const name = String(summary.signatureAlgorithm || ""), oid = String(summary.signatureAlgorithmOid || "");
        const hashName = /MD5/i.test(name) || oid === "1.2.840.113549.1.1.4" ? "MD5" : /SHA[-_ ]?1(?!\d)/i.test(name) || oid === "1.2.840.113549.1.1.5" ? "SHA-1" : name;
        rows.push(...algorithmFindings({ name: hashName, usage: "signature", location: `${location}签名` }));
        if (/^SM3$/i.test(name)) rows.push(finding("无", `${location}签名`, "仅有SM3摘要名称；未取得完整签名算法OID"));
      }
      if (summary.isWithinValidity === false && summary.notBefore && summary.notAfter) rows.push(finding("中", `${location}有效期`, "证书不在当前有效期内；历史抓包按记录时间复核", { checkStatus: "不符合" }));
    });
    return rows;
  }
  function tlsFindings(options = {}) {
    const info = options.cipherSuiteInfo || {}, rows = [], selected = Boolean(options.hasServerHello && info.name && !info.isUnknown);
    rows.push(...protocolFindings({ protocol: "", version: options.protocolVersion || options.version || "", location: "TLS/TLCP协议版本", negotiated: Boolean(options.hasServerHello) }));
    if (!selected) rows.push(finding("无", "TLS/TLCP密码套件", "未取得服务端协商套件"));
    else {
      rows.push(...algorithmFindings({ name: info.bulkCipher || info.recordProtection || info.name, usage: "encryption", location: "TLS/TLCP记录保护" }));
      const mac = info.mac || info.digest || info.prf;
      if (mac && !/^AEAD$/i.test(mac)) rows.push(...algorithmFindings({ name: mac, usage: /HMAC|SHA/i.test(mac) ? "mac" : "prf", location: "TLS/TLCP摘要/MAC/PRF" }));
      if (!info.isTlcpStandard) rows.push(finding("无", "TLS/TLCP协议类型", "当前套件未识别为TLCP", { section: "第13.2问" }));
    }
    rows.push(...certificateFindings(options.serverCertificates || [], "服务端", { require: selected }), ...certificateFindings(options.clientCertificates || [], "客户端", { require: Boolean(options.requireClientCertificate) }));
    return rows;
  }
  function ipsecFindings(detail = {}) {
    const rows = [];
    for (const [field, usage, label] of [["encryptionAlgorithm", "encryption", "IPsec加密算法"], ["macAlgorithm", "mac", "IPsec完整性算法"], ["authAlgorithm", "unknown", "IPsec认证机制"], ["asymmetricAlgorithm", "key-exchange", "IPsec非对称算法"]]) rows.push(...algorithmFindings({ name: detail[field], usage, location: label, negotiated: detail.algorithmsNegotiated }));
    rows.push(...certificateFindings(detail.clientCertificates || [], "客户端"), ...certificateFindings(detail.serverCertificates || [], "服务端"));
    if (!(detail.clientCertificates?.length || detail.serverCertificates?.length)) rows.push(finding("无", "IPsec认证证据", "未取得证书；可核查PSK认证材料", { section: "第13、35问" }));
    return rows;
  }
  function summaryLabel(rows = []) {
    const failed = rows.find(row => row.checkStatus === "不符合");
    if (failed) return `不符合：${failed.checkReason || failed.description}`;
    const unresolved = rows.find(row => row.checkStatus !== "符合");
    if (unresolved) return unresolved.checkReason || unresolved.description || "未取得算法与参数";
    return rows.length ? "符合" : "";
  }
  function analyzeAlgorithmText(text) {
    const matches = String(text || "").match(/(?<![A-Za-z0-9])(?:HMAC[-_ ]?SHA[-_ ]?(?:1|224|256|384|512)|RSA[-_ ]?\d{3,5}|AES[-_ ]?(?:128|192|256)|ECDSA[-_ ]?P[-_ ]?(?:192|224|256|384|521)|SM2(?:withSM3)?|SM3|SM4|(?:3DES|TDES|DES)|MD5|SHA[-_ ]?(?:1|224|256|384|512))(?![A-Za-z0-9])/gi) || [];
    const facts = [...new Set(matches.map(name => name.toUpperCase()))].map(name => algorithmFacts({ name, usage: /^MD5$|^SHA[-_ ]?1$/i.test(name) ? "digest" : /HMAC/i.test(name) ? "mac" : "unknown" }));
    return { facts, findings: facts.flatMap(fact => algorithmFindings({ name: fact.name, usage: fact.usage, keyBits: fact.keyBits })), notice, mitigationNotice, score: null, indicatorRisk: "待核查" };
  }
  scope.WorkspaceAssessmentPolicy = Object.freeze({ sources, notice, mitigationNotice, finding, algorithmFacts, algorithmFindings, protocolFindings, isSm2Sm3Signature, certificateFindings, tlsFindings, ipsecFindings, summaryLabel, analyzeAlgorithmText });
})(globalThis);
