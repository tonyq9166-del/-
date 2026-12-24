(() => {
  "use strict";
  const root = typeof globalThis !== "undefined" ? globalThis : self;
  const integerFields = (ids, inspection, extra = {}) => Object.fromEntries(ids.map(id => [id, Object.freeze({ inspection, ...extra })]));
  // Contracts for legacy controls that deliberately have no encoding selector.
  // These IDs come from app.js; labels and substring matches are not authority.
  const fieldContracts = Object.freeze({
    "tls-key": Object.freeze({
      clientRandom: Object.freeze({ format: "十六进制", bytes: 32, roles: Object.freeze(["client-random"]) }),
      serverRandom: Object.freeze({ format: "十六进制", bytes: 32, roles: Object.freeze(["server-random"]) }),
      secret: Object.freeze({ roles: Object.freeze(["premaster-secret", "master-secret", "tls-secret"]) }),
    }),
    "cert-format": Object.freeze({ input: Object.freeze({ inspection: "certificate-auto" }) }),
  });
  const fieldContract = (pageId, fieldId) => fieldContracts[pageId]?.[fieldId] || null;
  function inspectionFormat(pageId, fieldId, readOption = () => "") {
    const contract = fieldContract(pageId, fieldId);
    if (!contract?.inspection) return contract?.format || "";
    return contract.baseOption && readOption(contract.baseOption) === "十进制" ? contract.inspection.replace("integer-hex", "integer-auto") : contract.inspection;
  }
  function sec1Matches(value, mode = "both") {
    const compact = String(value || "").replace(/\s/g, "").replace(/^0x/i, "");
    return /^[0-9a-f]{128}$/i.test(compact) || /^04[0-9a-f]{128}$/i.test(compact) || (mode === "both" && /^0[23][0-9a-f]{64}$/i.test(compact));
  }
  const certificateRoles = new Set(["root-certificate", "issuer-certificate", "leaf-certificate"]);
  function certificateNodeRole(nodeId) {
    return nodeId === "root" ? "root-certificate" : nodeId === "end" ? "leaf-certificate" : /^middle\d*$/.test(String(nodeId || "")) ? "issuer-certificate" : "";
  }
  function selectCertificateNode(profile, nodes, sourceNodeId = "") {
    const role = profile.roles.find(value => certificateRoles.has(value));
    if (!role) return null;
    const candidates = nodes.filter(id => certificateNodeRole(id) === role);
    if (candidates.includes(sourceNodeId)) return sourceNodeId;
    return candidates.length === 1 ? candidates[0] : null;
  }
  const labels = {
    certificate: "X.509 证书", csr: "PKCS#10 CSR", crl: "证书撤销列表 CRL", cms: "CMS / PKCS#7",
    timestamp: "时间戳材料", jwt: "JWT / JWS", "tls-secret": "TLS 密钥材料", "private-key": "私钥",
    "public-key": "公钥", signature: "签名值", random: "随机数 / Nonce / IV", digest: "摘要值",
    ciphertext: "密文", message: "原文 / 消息", der: "ASN.1 / DER 数据", binary: "二进制数据", text: "文本数据",
  };
  const route = (id, pageId, label, priority, kinds, targets, extra = {}) => Object.freeze({ id, pageId, label, priority, kinds, targets, ...extra });
  const routes = Object.freeze([
    route("certificate", "cert-format", "证书格式检查", 150, ["certificate"], {
      "leaf-certificate": ["leafCertificate", "leafCert", "endCertificate", "endCert", "serverCertificate", "certificate", "cert", "input"],
      "root-certificate": ["rootCertificate", "rootCert", "trustAnchor", "caCertificate", "certificate"],
      "issuer-certificate": ["intermediateCertificate", "intermediateCert", "issuerCertificate", "issuerCert", "caCertificate", "certificate"],
      certificate: ["leafCertificate", "endCertificate", "certificate", "cert", "input"],
    }, { labelPattern: /证书|certificate|cert/i }),
    route("cert-revoke", "cert-revoke", "证书撤销检查", 142, ["certificate", "crl"], { certificate: ["certificate", "cert", "input"], crl: ["crl", "crlData", "input"] }, { labelPattern: /证书|certificate|crl|撤销/i }),
    route("crl", "crl", "CRL 有效性校验", 145, ["crl"], { crl: ["crl", "input", "data"] }, { labelPattern: /crl|撤销列表/i }),
    route("cert-issue", "cert-issue", "CSR 与测试签发", 148, ["csr"], { csr: ["p10", "csr", "request", "certificateRequest", "input"] }, { labelPattern: /csr|p10|证书请求|申请/i }),
    route("pkcs7", "attach-detach", "PKCS#7 / CMS", 146, ["cms"], { cms: ["signature", "pkcs7", "p7", "container", "input"] }, { labelPattern: /pkcs|cms|p7|签名容器/i }),
    route("timestamp", "timestamp", "时间戳解析", 140, ["timestamp"], { timestamp: ["timestamp", "token", "input", "data"] }, { labelPattern: /时间戳|timestamp|token|tsp|tsa/i }),
    route("random", "random", "随机数检测", 138, ["random"], { random: ["input", "random", "sample", "data"] }, { labelPattern: /随机|random|nonce|\biv\b|challenge|salt|seed/i }),
    route("tls-key", "tls-key", "TLS 密钥生成", 144, ["tls-secret"], {
      "client-random": ["clientRandom", "client_random", "input"], "server-random": ["serverRandom", "server_random", "input"],
      "premaster-secret": ["secret"], "master-secret": ["secret"],
      keylog: [], "tls-secret": ["secret"],
    }, { labelPattern: /client.?random|server.?random|master.?secret|premaster|key.?log|tls/i }),
    route("recipe-lab", "recipe-lab", "本地解题操作链", 80, ["binary", "text", "message", "ciphertext", "digest"], { default: ["input"] }, { labelPattern: /输入|input/i }),
    ...["sm2", "rsa", "ecdsa"].map(algorithm => route(algorithm, algorithm, `${algorithm.toUpperCase()} 算法`, 139,
      ["public-key", "private-key", "signature", "message", "ciphertext", "certificate", "der"],
      { "public-key": ["publicKey", "public", "key"], "private-key": ["privateKey", "private"], signature: ["signature", "sign"], message: ["message", "input", "plaintext", "original"], ciphertext: ["ciphertext", "input"], certificate: ["certificate", "publicKey", "input"], der: ["input", "data"] },
      { algorithms: algorithm === "ecdsa" ? ["ecdsa", "ec"] : [algorithm], labelPattern: new RegExp(`${algorithm}|公钥|私钥|签名|消息|密文`, "i") })),
    route("point-compress", "point-compress", "点压缩和解压缩", 126, ["public-key"], { "public-key": ["publicKey", "point", "input", "data"] }, { algorithms: ["sm2", "ecdsa", "ec"], labelPattern: /公钥|point|点/i }),
    route("asn1", "asn1", "ASN.1 解析", 125, ["certificate", "csr", "crl", "cms", "timestamp", "public-key", "private-key", "signature", "der"], { default: ["input", "data", "asn1", "certificate"] }, { labelPattern: /asn|der|pem|证书|csr|crl|cms|p7|时间戳|公钥|私钥|签名/i }),
    route("hash", "hash-algo", "杂凑算法", 35, [], { default: ["message", "input", "data", "plaintext", "content"] }, { always: true, labelPattern: /消息|原文|输入|数据|内容/i }),
    route("encoding", "encoding", "编码转换", 30, [], { default: ["input", "source", "data", "text"] }, { always: true, labelPattern: /输入|原文|数据|内容/i }),
  ]);
  const order = ["csr", "certificate", "crl", "cms", "timestamp", "jwt", "tls-secret", "private-key", "public-key", "signature", "random", "digest", "ciphertext", "message", "der", "binary", "text"];
  const descriptor = item => `${item?.pageId || ""} ${item?.pageTitle || ""} ${item?.fieldId || ""} ${item?.label || ""} ${String(item?.value || "").slice(0, 512)}`;
  function classifyMaterial(item) {
    const value = String(item?.value || ""), lower = descriptor(item).toLocaleLowerCase("zh-CN"), kinds = new Set(), algorithms = new Set(), roles = new Set();
    const roleDescriptor = `${item?.pageId || ""} ${item?.fieldId || ""} ${item?.label || ""}`.toLocaleLowerCase("zh-CN");
    let confidence = 35, pemLabel = "";
    const pem = /^\s*-----BEGIN ([A-Z0-9][A-Z0-9 .#/_+-]{0,79})-----/i.exec(value);
    if (pem) {
      pemLabel = pem[1].trim().toUpperCase(); confidence = 98;
      if (/CERTIFICATE REQUEST/.test(pemLabel)) kinds.add("csr"); else if (/X509 CRL|CRL/.test(pemLabel)) kinds.add("crl");
      else if (/PKCS7|CMS/.test(pemLabel)) kinds.add("cms"); else if (/CERTIFICATE/.test(pemLabel)) kinds.add("certificate");
      else if (/PRIVATE KEY/.test(pemLabel)) kinds.add("private-key"); else if (/PUBLIC KEY/.test(pemLabel)) kinds.add("public-key");
      if (/RSA/.test(pemLabel)) algorithms.add("rsa"); if (/EC/.test(pemLabel)) algorithms.add("ecdsa");
    }
    if (/\bsm2\b/.test(lower)) algorithms.add("sm2"); if (/\brsa\b/.test(lower)) algorithms.add("rsa"); if (/\becdsa\b|\bec\s*(?:public|private|key)\b/.test(lower)) algorithms.add("ecdsa");
    if (/证书请求|certificate.?request|\bcsr\b|\bp10\b/.test(lower)) kinds.add("csr");
    if (/x\.?509|证书|certificate|\bcert\b/.test(lower) && !kinds.has("csr")) kinds.add("certificate");
    if (/撤销列表|\bcrl\b/.test(lower)) kinds.add("crl"); if (/pkcs\s*#?7|\bcms\b|\bp7\b|signeddata/.test(lower)) kinds.add("cms");
    if (/时间戳|timestamp|time.?stamp|\btsp\b|\btsa\b|message.?imprint/.test(lower)) kinds.add("timestamp");
    if (/\bjwt\b|\bjws\b/.test(lower) || /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(value.trim())) kinds.add("jwt");
    if (/client.?random|server.?random|master.?secret|premaster|sslkeylog|key.?log/.test(lower)) kinds.add("tls-secret");
    if (item?.pageId === "tls-key" && fieldContract(item.pageId, item.fieldId)) kinds.add("tls-secret");
    if (/私钥|private.?key|master.?private/.test(lower)) kinds.add("private-key"); if (/公钥|public.?key|subject.?public.?key|spki/.test(lower)) kinds.add("public-key");
    if (/签名值|signature|签名数据/.test(lower) && !kinds.has("cms")) kinds.add("signature");
    if (/随机|random|nonce|\biv\b|challenge|salt|seed/.test(lower) && !kinds.has("private-key")) kinds.add("random");
    if (/摘要|digest|hash|message.?imprint/.test(lower) && !kinds.has("timestamp")) kinds.add("digest");
    if (/密文|ciphertext|encrypted.?data/.test(lower)) kinds.add("ciphertext");
    if (/原文|明文|消息|message|plaintext|content|待签数据/.test(lower) && !kinds.has("certificate")) kinds.add("message");
    if (kinds.has("certificate")) {
      if (certificateRoles.has(item?.certificateRole)) roles.add(item.certificateRole);
      else if (/根证书|root.?cert|trust.?anchor/.test(roleDescriptor)) roles.add("root-certificate");
      else if (/中间证书|intermediate|签发者证书|issuer.?cert|ca证书/.test(roleDescriptor)) roles.add("issuer-certificate");
      else if (/终端证书|叶子证书|服务端证书|服务器证书|leaf.?cert|end.?cert|server.?cert/.test(roleDescriptor)) roles.add("leaf-certificate");
    }
    if (kinds.has("tls-secret")) {
      if (/sslkeylog|key.?log/.test(roleDescriptor)) roles.add("keylog");
      else {
        if (/client.?random|客户端随机/.test(roleDescriptor)) roles.add("client-random"); if (/server.?random|服务端随机|服务器随机/.test(roleDescriptor)) roles.add("server-random");
        if (/premaster|预主密钥/.test(roleDescriptor)) roles.add("premaster-secret"); else if (/master.?secret|主密钥/.test(roleDescriptor)) roles.add("master-secret");
      }
    }
    const compact = value.replace(/^\s*0x/i, "").replace(/[\s:_-]+/g, ""), format = String(item?.format || "").toLocaleLowerCase("zh-CN");
    if ((/十六|\bhex\b/.test(format) && compact.length >= 4 && compact.length % 2 === 0 && /^30[0-9a-f]+$/i.test(compact)) || (/base\s*64/.test(format) && /^M[A-Za-z0-9+/_-]{7,}/.test(value.trim())) || pemLabel) kinds.add("der");
    if (!kinds.size) kinds.add(/十六|base\s*64/.test(format) ? "binary" : "text");
    const primary = order.find(kind => kinds.has(kind)) || "text";
    if (kinds.size > 1) confidence = Math.max(confidence, 72);
    return Object.freeze({ primary, label: labels[primary] || primary, kinds: Object.freeze([...kinds]), algorithms: Object.freeze([...algorithms]), roles: Object.freeze([...roles]), confidence, pemLabel });
  }
  function routeCandidates(item) {
    const profile = item?.profile || classifyMaterial(item);
    return routes.filter(candidate => (candidate.always || (candidate.kinds.some(kind => profile.kinds.includes(kind)) && (!candidate.algorithms || candidate.algorithms.some(a => profile.algorithms.includes(a)))))
      && (!candidate.sec1 || (/^(?:十六进制|hex)$/i.test(String(item?.format || "")) && sec1Matches(item?.value, candidate.sec1))))
      .map(candidate => ({ candidate, score: candidate.priority + (candidate.kinds.includes(profile.primary) ? 20 : 0) + (candidate.algorithms?.some(a => profile.algorithms.includes(a)) ? 12 : 0) }))
      .sort((a, b) => b.score - a.score || a.candidate.label.localeCompare(b.candidate.label, "zh-CN")).map(entry => entry.candidate);
  }
  function preferredIds(candidate, profile) {
    for (const roleName of profile.roles || []) if (candidate.targets?.[roleName]) return candidate.targets[roleName];
    return candidate.targets?.[profile.primary] || candidate.targets?.default || [];
  }
  const generic = target => /\binput\b|\bdata\b|\bsource\b|输入|数据|内容/.test(`${target?.id || ""} ${target?.label || ""}`.toLocaleLowerCase("zh-CN"));
  function targetCompatible(profile, target) {
    const text = `${target?.id || ""} ${target?.label || ""}`.toLocaleLowerCase("zh-CN");
    if (target?.certificateRole && profile.roles.some(role => certificateRoles.has(role) && role !== target.certificateRole)) return false;
    if (profile.roles.includes("leaf-certificate") && /根证书|root|中间证书|intermediate|trust.?anchor/.test(text)) return false;
    if ((profile.roles.includes("root-certificate") || profile.roles.includes("issuer-certificate")) && /终端证书|叶子证书|服务端证书|server|leaf|end.?entity/.test(text)) return false;
    if (generic(target)) return true;
    if (profile.primary === "private-key" && /公钥|public/.test(text)) return false;
    if (profile.primary === "public-key" && /私钥|private/.test(text)) return false;
    if (profile.primary === "signature" && /私钥|private|公钥|public|证书|certificate/.test(text)) return false;
    if (profile.primary === "certificate" && /私钥|private|签名值|signature/.test(text)) return false;
    if (profile.primary === "message" && /私钥|private|公钥|public|密钥|\bkey\b|证书|certificate|签名值/.test(text)) return false;
    return !(profile.primary === "ciphertext" && /明文|plaintext/.test(text));
  }
  function scoreTarget(candidate, profile, target, item = {}) {
    if (!targetCompatible(profile, target)) return -Infinity;
    if (candidate.pageId === "tls-key") {
      const contract = fieldContract(candidate.pageId, target?.id);
      if (!contract || !preferredIds(candidate, profile).includes(target.id)) return -Infinity;
    }
    const id = String(target?.id || "").toLocaleLowerCase("zh-CN"), label = String(target?.label || "").toLocaleLowerCase("zh-CN"), ids = preferredIds(candidate, profile).map(v => String(v).toLocaleLowerCase("zh-CN"));
    let score = 0, exact = ids.indexOf(id), partial = ids.findIndex(v => v && (id.includes(v) || v.includes(id)));
    if (exact >= 0) score += 260 - exact * 12; if (partial >= 0) score += 90 - partial * 4; if (candidate.labelPattern?.test(`${id} ${label}`)) score += 100;
    const roleTokens = { "leaf-certificate": ["leaf", "end", "server", "终端", "叶子", "服务端"], "root-certificate": ["root", "trust", "根证书"], "issuer-certificate": ["intermediate", "issuer", "中间", "签发者"], "client-random": ["clientrandom", "client_random", "客户端随机"], "server-random": ["serverrandom", "server_random", "服务端随机"], "master-secret": ["mastersecret", "master_secret", "主密钥"], "premaster-secret": ["premaster", "预主密钥"], keylog: ["keylog", "sslkeylog"] };
    const targetText = `${id} ${label}`.replace(/\s+/g, "");
    for (const roleName of profile.roles) if ((roleTokens[roleName] || []).some(token => targetText.includes(token.replace(/\s+/g, "")))) score += 130;
    const source = `${item?.fieldId || ""} ${item?.label || ""}`.toLocaleLowerCase("zh-CN");
    for (const token of ["证书", "certificate", "crl", "csr", "签名", "signature", "公钥", "public", "私钥", "private", "密文", "ciphertext", "原文", "message", "随机", "nonce", "iv", "时间戳", "timestamp"]) if (source.includes(token) && `${id} ${label}`.includes(token)) score += 55;
    if (generic(target)) score += 18;
    return score;
  }
  function selectBestTarget(candidate, profile, targets, item = {}) {
    return (targets || []).map(target => ({ target, score: scoreTarget(candidate, profile, target, item) })).filter(entry => Number.isFinite(entry.score)).sort((a, b) => b.score - a.score)[0]?.target || null;
  }
  root.WorkspaceMaterialRouting = Object.freeze({ KIND_LABELS: labels, routes, classifyMaterial, routeCandidates, preferredIds, targetCompatible, scoreTarget, selectBestTarget, fieldContract, inspectionFormat, sec1Matches, certificateNodeRole, selectCertificateNode });
})();
