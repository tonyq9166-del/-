(() => {
  "use strict";

  const encoder = new TextEncoder();

  function bytes(value) {
    if (value instanceof Uint8Array) return value;
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    return Uint8Array.from(value || []);
  }

  function concat(...parts) {
    const values = parts.flat().map(bytes);
    const total = values.reduce((sum, item) => sum + item.length, 0);
    const output = new Uint8Array(total);
    let offset = 0;
    for (const item of values) {
      output.set(item, offset);
      offset += item.length;
    }
    return output;
  }

  function derLength(length) {
    if (!Number.isSafeInteger(length) || length < 0) throw new Error("DER 长度不合法。");
    if (length < 0x80) return Uint8Array.of(length);
    const out = [];
    let value = length;
    while (value > 0) {
      out.unshift(value & 0xff);
      value = Math.floor(value / 256);
    }
    if (out.length > 4) throw new Error("DER 对象长度超出当前 CSR 生成限制。");
    return Uint8Array.of(0x80 | out.length, ...out);
  }

  function der(tag, body = new Uint8Array()) {
    const value = bytes(body);
    return concat(Uint8Array.of(tag), derLength(value.length), value);
  }

  function sequence(...parts) {
    return der(0x30, concat(...parts));
  }

  function set(...parts) {
    return der(0x31, concat(...parts));
  }

  function integerZero() {
    return Uint8Array.of(0x02, 0x01, 0x00);
  }

  function nullValue() {
    return Uint8Array.of(0x05, 0x00);
  }

  function bitString(value) {
    return der(0x03, concat(Uint8Array.of(0), value));
  }

  function contextZero(value = new Uint8Array()) {
    return der(0xa0, value);
  }

  function base128(value) {
    let current = BigInt(value);
    if (current < 0n) throw new Error("OID 节点不能为负数。");
    const out = [Number(current & 0x7fn)];
    current >>= 7n;
    while (current > 0n) {
      out.unshift(Number(current & 0x7fn) | 0x80);
      current >>= 7n;
    }
    return out;
  }

  function oid(value) {
    const parts = String(value).split(".").map((item) => BigInt(item));
    if (parts.length < 2 || parts[0] < 0n || parts[0] > 2n || parts[1] < 0n || (parts[0] < 2n && parts[1] > 39n)) {
      throw new Error(`OID 不合法：${value}`);
    }
    const body = [
      ...base128(parts[0] * 40n + parts[1]),
      ...parts.slice(2).flatMap(base128),
    ];
    return der(0x06, Uint8Array.from(body));
  }

  function utf8(value) {
    return der(0x0c, encoder.encode(value));
  }

  function printable(value) {
    if (!/^[A-Za-z0-9 '()+,\-.\/:=?]*$/.test(value)) throw new Error(`PrintableString 包含不支持字符：${value}`);
    return der(0x13, encoder.encode(value));
  }

  function ia5(value) {
    if (!/^[\x20-\x7e]*$/.test(value)) throw new Error("邮箱地址必须使用 ASCII 字符。");
    return der(0x16, encoder.encode(value));
  }

  function unsignedInteger(value) {
    let body = bytes(value);
    let first = 0;
    while (first < body.length - 1 && body[first] === 0) first += 1;
    body = body.slice(first);
    if (body.length === 0) body = Uint8Array.of(0);
    if ((body[0] & 0x80) !== 0) body = concat(Uint8Array.of(0), body);
    return der(0x02, body);
  }

  // WebCrypto ECDSA sign returns fixed-width r||s, never ASN.1 DER.
  // Select that representation explicitly; a raw r can itself start with 30 xx.
  function ecdsaSignatureToDer(signature, format = "auto", size) {
    const value = new Uint8Array(bytes(signature));
    if (!["auto", "raw", "der"].includes(format)) throw new Error("ECDSA签名格式必须为auto、raw或der。");
    if (size !== undefined && ![32, 48, 66].includes(size)) throw new Error("ECDSA分量长度与支持曲线不匹配。");
    if (format !== "raw") {
      let isDer = false;
      try { signatureRaw(value, size || 66); isDer = true; } catch (error) { if (format === "der") throw error; }
      if (isDer) {
        if (format === "auto" && [64, 96, 132].includes(value.length)) throw new Error("ECDSA表示存在歧义，请显式指定raw或der，未根据前缀猜测。");
        return value;
      }
    }
    const width = size || value.length / 2;
    if (![32, 48, 66].includes(width) || value.length !== width * 2) throw new Error("ECDSA原始签名须为支持曲线的完整r||s。");
    const r = value.slice(0, width), t = value.slice(width);
    if (!r.some(Boolean) || !t.some(Boolean)) throw new Error("ECDSA签名分量不能为零。");
    return sequence(unsignedInteger(r), unsignedInteger(t));
  }

  function active(options) {
    if (options.signal?.aborted || options.cancelled?.()) throw Object.assign(new Error("CSR任务已取消，未采用结果。"), { name: "AbortError", code: "ABORT_ERR" });
    options.current?.();
  }
  function booleanResult(value) {
    if (typeof value !== "boolean") throw Object.assign(new Error("CSR验签引擎必须返回布尔值，未完成验证。"), { code: "CSR_ENGINE_RESULT" });
    return value;
  }

  function toBase64(value) {
    const input = bytes(value);
    if (typeof Buffer !== "undefined") return Buffer.from(input).toString("base64");
    let binary = "";
    const chunkSize = 0x8000;
    for (let offset = 0; offset < input.length; offset += chunkSize) {
      binary += String.fromCharCode(...input.subarray(offset, offset + chunkSize));
    }
    return btoa(binary);
  }

  function pem(value, label) {
    const body = toBase64(value).match(/.{1,64}/g)?.join("\n") || "";
    return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----`;
  }

  function cleanText(value, label, maxLength = 256) {
    if (value !== undefined && value !== null && typeof value !== "string") throw new Error(`${label}必须为字符串。`);
    const text = (value || "").trim();
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        const d = text.charCodeAt(++i);
        if (!(d >= 0xdc00 && d <= 0xdfff)) throw new Error(`${label}含未配对Unicode代理项，未替换输入。`);
      } else if (c >= 0xdc00 && c <= 0xdfff) throw new Error(`${label}含未配对Unicode代理项，未替换输入。`);
    }
    if (!text) return "";
    if (text.length > maxLength) throw new Error(`${label}长度不能超过 ${maxLength} 个字符。`);
    if (/[\u0000-\u001f\u007f]/.test(text)) throw new Error(`${label}包含控制字符。`);
    return text;
  }

  function normalizeSubject(subject = {}) {
    const normalized = {
      country: cleanText(subject.country, "国家/地区", 2).toUpperCase(),
      state: cleanText(subject.state, "省/州"),
      locality: cleanText(subject.locality, "城市"),
      organization: cleanText(subject.organization, "组织"),
      organizationalUnit: cleanText(subject.organizationalUnit, "组织单位"),
      commonName: cleanText(subject.commonName, "通用名称"),
      emailAddress: cleanText(subject.emailAddress, "邮箱地址"),
    };
    if (!normalized.commonName) throw new Error("生成 PKCS#10 CSR 必须填写通用名称（CN）。");
    if (normalized.country && !/^[A-Z]{2}$/.test(normalized.country)) throw new Error("国家/地区必须为两个英文字母，例如 CN。");
    if (normalized.emailAddress && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized.emailAddress)) throw new Error("邮箱地址格式不正确。");
    return normalized;
  }

  function subjectName(subject) {
    const definitions = [
      ["country", "2.5.4.6", printable],
      ["state", "2.5.4.8", utf8],
      ["locality", "2.5.4.7", utf8],
      ["organization", "2.5.4.10", utf8],
      ["organizationalUnit", "2.5.4.11", utf8],
      ["commonName", "2.5.4.3", utf8],
      ["emailAddress", "1.2.840.113549.1.9.1", ia5],
    ];
    const rdns = definitions
      .filter(([key]) => subject[key])
      .map(([key, typeOid, encode]) => set(sequence(oid(typeOid), encode(subject[key]))));
    return sequence(...rdns);
  }

  function normalizeAlgorithm(value) {
    const text = String(value || "").trim().toUpperCase();
    if (typeof value !== "string") throw new Error("CSR算法须为明确字符串。");
    if (text === "RSA") return "RSA";
    if (["ECDSA", "EC"].includes(text)) return "ECDSA";
    throw new Error("此生成器接受 RSA 与 ECDSA；SM2 使用应用的 SM2/SM3（含 ZA）CSR 路径。");
  }

  function rsaParameters(keySpec) {
    const value = keySpec == null ? "" : String(keySpec).trim();
    if (keySpec != null && typeof keySpec !== "string") throw new Error("RSA密钥规格须为字符串。");
    const match = /^(?:RSA[- ]?)?(1024|2048|3072|4096)(?:位| ?bits?)?$/i.exec(value);
    if (value && !match) throw new Error("RSA密钥规格仅支持1024/2048/3072/4096位；未截取数字或改用默认值。");
    const modulusLength = match ? Number(match[1]) : 2048;
    return {
      generate: {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength,
        publicExponent: Uint8Array.of(0x01, 0x00, 0x01),
        hash: "SHA-256",
      },
      sign: { name: "RSASSA-PKCS1-v1_5" },
      signatureAlgorithm: sequence(oid("1.2.840.113549.1.1.11"), nullValue()),
      signatureAlgorithmOid: "1.2.840.113549.1.1.11",
      hash: "SHA-256",
      label: `RSA-${modulusLength}`,
    };
  }

  function ecdsaParameters(keySpec) {
    if (keySpec != null && typeof keySpec !== "string") throw new Error("ECDSA曲线须为字符串。");
    const value = String(keySpec || "").trim().toUpperCase();
    const aliases = { "": "P-256", "P-256": "P-256", "P-384": "P-384", "P-521": "P-521", SECP256R1: "P-256", PRIME256V1: "P-256", SECP384R1: "P-384", SECP521R1: "P-521" };
    const curve = aliases[value];
    if (!curve) throw new Error("ECDSA曲线规格不支持；未更换曲线或改用P-256。");
    const map = {
      "P-256": ["SHA-256", "1.2.840.10045.4.3.2"],
      "P-384": ["SHA-384", "1.2.840.10045.4.3.3"],
      "P-521": ["SHA-512", "1.2.840.10045.4.3.4"],
    };
    const [hash, signatureAlgorithmOid] = map[curve];
    return {
      generate: { name: "ECDSA", namedCurve: curve },
      sign: { name: "ECDSA", hash: { name: hash } },
      signatureAlgorithm: sequence(oid(signatureAlgorithmOid)),
      signatureAlgorithmOid,
      hash,
      label: `ECDSA-${curve}`,
      curve,
    };
  }

  async function createRequest(options = {}) {
    active(options);
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) throw new Error("当前环境不支持 WebCrypto，无法安全生成密钥和 CSR。");

    const algorithm = normalizeAlgorithm(options.algorithm);
    const subject = normalizeSubject(options.subject);
    const parameters = algorithm === "RSA" ? rsaParameters(options.keySpec) : ecdsaParameters(options.keySpec);
    if (algorithm === "ECDSA" && globalThis.cryptoCompatibility?.active) {
      if (typeof createPkcs10Request !== "function") throw new Error("HTTP 模式的 ECDSA CSR 引擎不可用。");
      const pairs = [["C", subject.country], ["ST", subject.state], ["L", subject.locality], ["O", subject.organization], ["OU", subject.organizationalUnit], ["CN", subject.commonName], ["EmailAddress", subject.emailAddress]].filter(([, value]) => value);
      const generated = await createPkcs10Request(pairs, algorithm, parameters.curve);
      active(options);
      const verified = await verifyRequest(generated.requestDer, options);
      active(options);
      const fingerprint = new Uint8Array(await subtle.digest("SHA-256", generated.requestDer)); active(options);
      if (fingerprint.length !== 32) throw new Error("CSR指纹引擎返回长度错误。");
      return { algorithm, algorithmLabel: parameters.label, hash: parameters.hash, signatureAlgorithmOid: parameters.signatureAlgorithmOid,
        namedCurve: parameters.curve, subject, requestDer: generated.requestDer, privateKeyInfo: generated.privateKeyDer,
        certificationRequestInfo: verified.certificationRequestInfo, publicKeyInfo: verified.publicKeyInfo,
        csrPem: pem(generated.requestDer, "CERTIFICATE REQUEST"), privateKeyPem: pem(generated.privateKeyDer, "PRIVATE KEY"),
        sha256: Array.from(fingerprint, (item) => item.toString(16).padStart(2, "0")).join("") };
    }
    const keyPair = await subtle.generateKey(parameters.generate, true, ["sign", "verify"]); active(options);
    const publicKeyInfo = new Uint8Array(await subtle.exportKey("spki", keyPair.publicKey)); active(options);
    const privateKeyInfo = new Uint8Array(await subtle.exportKey("pkcs8", keyPair.privateKey)); active(options);
    const certificationRequestInfo = sequence(integerZero(), subjectName(subject), publicKeyInfo, contextZero());
    let signature = new Uint8Array(await subtle.sign(parameters.sign, keyPair.privateKey, certificationRequestInfo));
    active(options);
    // Verify with the same generated public key before packaging; this checks
    // the generated signature, not subject identity or certificate trust.
    const matches = await subtle.verify(parameters.sign, keyPair.publicKey, signature, certificationRequestInfo);
    active(options);
    if (!booleanResult(matches)) throw new Error("生成的CSR签名未通过本地核对，未输出请求。");
    if (algorithm === "ECDSA") signature = ecdsaSignatureToDer(signature, "raw", { "P-256": 32, "P-384": 48, "P-521": 66 }[parameters.curve]);
    const requestDer = sequence(certificationRequestInfo, parameters.signatureAlgorithm, bitString(signature));
    const fingerprint = new Uint8Array(await subtle.digest("SHA-256", requestDer)); active(options);
    if (fingerprint.length !== 32) throw new Error("CSR指纹引擎返回长度错误。");

    return {
      algorithm,
      algorithmLabel: parameters.label,
      hash: parameters.hash,
      signatureAlgorithmOid: parameters.signatureAlgorithmOid,
      namedCurve: parameters.curve || "",
      subject,
      requestDer,
      certificationRequestInfo,
      publicKeyInfo,
      privateKeyInfo,
      signature,
      csrPem: pem(requestDer, "CERTIFICATE REQUEST"),
      privateKeyPem: pem(privateKeyInfo, "PRIVATE KEY"),
      sha256: Array.from(fingerprint, (item) => item.toString(16).padStart(2, "0")).join(""),
    };
  }

  // Strict DER, not the application's permissive ASN.1 exploration parser.
  function readDer(input, offset = 0, limit = input.length, depth = 0) {
    if (depth > 20 || offset + 2 > limit) throw new Error("CSR DER 截断或嵌套过深。");
    const start = offset, tag = input[offset++];
    if ((tag & 31) === 31) throw new Error("CSR DER 不支持高位标签。");
    let length = input[offset++];
    if (length & 128) {
      const count = length & 127;
      if (!count || count > 4 || offset + count > limit || input[offset] === 0) throw new Error("CSR DER 长度编码无效。");
      length = 0;
      for (let i = 0; i < count; i++) length = length * 256 + input[offset++];
      if (length < 128) throw new Error("CSR DER 长度不是最短编码。");
    }
    const end = offset + length;
    if (end > limit) throw new Error("CSR DER 内容越界。");
    const node = { tag, raw: input.slice(start, end), body: input.slice(offset, end), end, children: [] };
    if (tag & 32) {
      while (offset < end) {
        const child = readDer(input, offset, end, depth + 1);
        node.children.push(child); offset = child.end;
      }
    }
    return node;
  }

  function oidText(node) {
    if (node?.tag !== 6 || !node.body.length) throw new Error("CSR 缺少算法 OID。");
    const arcs = []; let value = 0n, pending = false;
    for (const byte of node.body) {
      if (!pending && byte === 128) throw new Error("CSR OID 不是最短编码。");
      value = value * 128n + BigInt(byte & 127); pending = Boolean(byte & 128);
      if (!pending) { arcs.push(value); value = 0n; }
    }
    if (pending) throw new Error("CSR OID 截断。");
    const first = arcs.shift(), prefix = first < 40n ? 0n : first < 80n ? 1n : 2n;
    return [prefix, first - prefix * 40n, ...arcs].join(".");
  }

  function signatureRaw(input, size) {
    const root = readDer(input);
    if (root.tag !== 48 || root.end !== input.length || root.children.length !== 2) throw new Error("CSR 椭圆曲线签名格式无效。");
    const result = new Uint8Array(size * 2);
    root.children.forEach((node, index) => {
      let value = node.body;
      if (node.tag !== 2 || !value.length || (value[0] & 128) || (value.length > 1 && value[0] === 0 && !(value[1] & 128))) throw new Error("CSR 签名整数不是规范正整数。");
      if (value[0] === 0) value = value.slice(1);
      if (!value.length || value.length > size || value.every((item) => item === 0)) throw new Error("CSR 签名整数超出范围。");
      result.set(value, (index + 1) * size - value.length);
    });
    return result;
  }

  async function verifyRequest(input, options = {}) {
    active(options);
    const data = bytes(input);
    if (!data.length || data.length > 1024 * 1024) throw new Error("请输入完整 CSR（最大 1 MiB）。");
    const root = readDer(data);
    if (root.tag !== 48 || root.end !== data.length || root.children.length !== 3) throw new Error("CSR 必须是完整、唯一的 PKCS#10 请求。");
    const [info, algorithm, signature] = root.children;
    if (info.tag !== 48 || info.children.length !== 4 || algorithm.tag !== 48 || signature.tag !== 3 || signature.body[0] !== 0 || signature.body.length < 2) throw new Error("CSR 请求或签名结构无效。");
    const [version, subject, spki, attributes] = info.children;
    if (version.tag !== 2 || version.body.length !== 1 || version.body[0] !== 0 || subject.tag !== 48 || spki.tag !== 48 || attributes.tag !== 160) throw new Error("CSR 版本、主题、公钥或属性无效。");
    for (const rdn of subject.children) {
      if (rdn.tag !== 49 || !rdn.children.length || rdn.children.some((a) => a.tag !== 48 || a.children.length !== 2 || a.children[0].tag !== 6)) throw new Error("CSR 主题不是有效 RDNSequence。");
    }
    const ordered = nodes => nodes.every((node, i) => {
      if (!i) return true;
      const a = nodes[i - 1].raw, b = node.raw, n = Math.min(a.length, b.length);
      for (let j = 0; j < n; j++) if (a[j] !== b[j]) return a[j] < b[j];
      return a.length <= b.length;
    });
    if (!ordered(attributes.children)) throw new Error("CSR属性集合不是DER顺序，未重排签名原文。");
    for (const attribute of attributes.children) {
      const [type, values] = attribute.children;
      if (attribute.tag !== 48 || attribute.children.length !== 2 || type.tag !== 6 || values.tag !== 49 || !values.children.length || !ordered(values.children)) throw new Error("CSR属性必须为OID和非空SET OF值，且按DER编码。");
      oidText(type);
    }
    for (const rdn of subject.children) {
      if (!ordered(rdn.children)) throw new Error("CSR多值RDN不是DER顺序，未重排签名原文。");
      for (const a of rdn.children) oidText(a.children[0]);
    }
    if (spki.children.length !== 2 || spki.children[0].tag !== 48 || spki.children[1].tag !== 3 || spki.children[1].body[0] !== 0) throw new Error("CSR 公钥结构无效。");
    const signatureOid = oidText(algorithm.children[0]), publicOid = oidText(spki.children[0].children[0]);
    const rsaHashes = { "1.2.840.113549.1.1.11": "SHA-256", "1.2.840.113549.1.1.12": "SHA-384", "1.2.840.113549.1.1.13": "SHA-512" };
    const ecHashes = { "1.2.840.10045.4.3.2": "SHA-256", "1.2.840.10045.4.3.3": "SHA-384", "1.2.840.10045.4.3.4": "SHA-512" };
    const curves = { "1.2.840.10045.3.1.7": ["P-256", 32], "1.3.132.0.34": ["P-384", 48], "1.3.132.0.35": ["P-521", 66] };
    let keyAlgorithm, verifyAlgorithm, rawSignature = signature.body.slice(1), family, keySpec, valid;
    if (rsaHashes[signatureOid] && publicOid === "1.2.840.113549.1.1.1") {
      if (algorithm.children.length !== 2 || algorithm.children[1].tag !== 5 || algorithm.children[1].body.length) throw new Error("RSA CSR 签名参数必须为 NULL。");
      keyAlgorithm = { name: "RSASSA-PKCS1-v1_5", hash: rsaHashes[signatureOid] };
      verifyAlgorithm = { name: "RSASSA-PKCS1-v1_5" }; family = "RSA";
    } else if (ecHashes[signatureOid] && publicOid === "1.2.840.10045.2.1") {
      const curve = curves[oidText(spki.children[0].children[1])];
      if (!curve || algorithm.children.length !== 1) throw new Error("不支持的 CSR 曲线或 ECDSA 参数。");
      keyAlgorithm = { name: "ECDSA", namedCurve: curve[0] };
      verifyAlgorithm = { name: "ECDSA", hash: ecHashes[signatureOid] };
      rawSignature = signatureRaw(rawSignature, curve[1]); family = "ECDSA"; keySpec = curve[0];
    } else if (signatureOid === "1.2.156.10197.1.501" && publicOid === "1.2.840.10045.2.1" && oidText(spki.children[0].children[1]) === "1.2.156.10197.1.301") {
      if (algorithm.children.length !== 1 || typeof options.verifySm2 !== "function") throw new Error("当前环境未提供标准 SM2 CSR 验签能力。");
      signatureRaw(rawSignature, 32);
      valid = await options.verifySm2(spki.raw.slice(), info.raw.slice(), rawSignature.slice()); active(options); family = "SM2"; keySpec = "SM2P256V1";
    } else throw new Error(`尚未支持或不匹配的 CSR 签名/公钥算法：${signatureOid} / ${publicOid}。`);
    if (keyAlgorithm) {
      if (family === "ECDSA" && globalThis.cryptoCompatibility?.active) {
        if (typeof verifyEcdsaX509Signature !== "function") throw new Error("HTTP 模式的 ECDSA CSR 验签引擎不可用。");
        valid = await verifyEcdsaX509Signature(spki.raw.slice(), info.raw.slice(), signature.body.slice(1), signatureOid); active(options);
      } else {
        const key = await globalThis.crypto.subtle.importKey("spki", spki.raw, keyAlgorithm, false, ["verify"]);
        active(options);
        valid = await globalThis.crypto.subtle.verify(verifyAlgorithm, key, rawSignature, info.raw);
        if (family === "RSA") keySpec = `${key.algorithm.modulusLength}位`;
      }
    }
    active(options);
    if (!booleanResult(valid)) throw new Error("CSR 签名验证失败：请求可能被篡改，未签发证书。");
    return { verified: true, algorithm: family, keySpec, subjectDer: subject.raw, publicKeyInfo: spki.raw, certificationRequestInfo: info.raw, signatureOid, attributesPresent: attributes.body.length > 0 };
  }

  function readField(...ids) {
    for (const id of ids) {
      try {
        if (typeof fieldValue === "function") {
          const value = fieldValue(id);
          if (value !== undefined && value !== null && String(value).trim()) return String(value).trim();
        }
      } catch {
        // Fall through to direct DOM access.
      }
      const control = typeof document !== "undefined"
        ? document.querySelector(`.tool-page[data-tool-id="cert-issue"] .field[data-field-id="${id}"] textarea, .tool-page[data-tool-id="cert-issue"] .field[data-field-id="${id}"] input, .tool-page[data-tool-id="cert-issue"] .field[data-field-id="${id}"] select`)
        : null;
      if (control?.value?.trim()) return control.value.trim();
    }
    return "";
  }

  function readOption(id) {
    try {
      if (typeof activeOption === "function") return activeOption(id) || "";
    } catch {
      // Fall through to direct DOM access.
    }
    return readField(id);
  }

  function currentSubject() {
    return {
      commonName: readField("commonName", "cn"),
      organization: readField("organization", "org"),
      organizationalUnit: readField("organizationalUnit", "orgUnit", "ou"),
      country: readField("country"),
      state: readField("province", "state", "stateOrProvince"),
      locality: readField("locality", "city"),
      emailAddress: readField("emailAddress", "email"),
    };
  }

  function writeField(id, value) {
    if (typeof setFieldValue === "function") {
      setFieldValue(id, value);
      return;
    }
    const control = document.querySelector(`.tool-page[data-tool-id="cert-issue"] .field[data-field-id="${id}"] textarea, .tool-page[data-tool-id="cert-issue"] .field[data-field-id="${id}"] input`);
    if (!control) return;
    control.value = value;
    control.dispatchEvent(new Event("input", { bubbles: true }));
  }

  function setStatus(type, message) {
    if (typeof setOperationStatus === "function") {
      setOperationStatus(type, message);
      return;
    }
    const status = document.querySelector(".operation-status");
    if (status) {
      status.dataset.state = type;
      status.textContent = message;
    }
  }

  let formGeneration = 0;
  const formRevisions = new WeakMap();
  function formOwner() {
    const page = typeof document === "undefined" ? null : document.querySelector('.tool-page[data-tool-id="cert-issue"]');
    const generation = ++formGeneration, revision = page ? formRevisions.get(page) || 0 : 0;
    const inputs = page ? [...page.querySelectorAll('input,textarea,select')].map(e => [e, e.value, e.checked, [...(e.files || [])]]) : [];
    return () => {
      if (generation !== formGeneration || page && (!page.isConnected || document.querySelector('.tool-page[data-tool-id="cert-issue"]') !== page || (formRevisions.get(page) || 0) !== revision || inputs.some(([e, value, checked, files]) => !e.isConnected || e.value !== value || e.checked !== checked || (e.files?.length || 0) !== files.length || files.some((f, i) => e.files[i] !== f))))
        throw Object.assign(new Error("CSR页面或参数已变化，未覆盖当前材料。"), { name:"AbortError", code:"ABORT_ERR" });
    };
  }
  async function generateFromCurrentForm() {
    const current = formOwner();
    const algorithm = readOption("certAlgorithm");
    const keySpec = readOption("certKeySpec");
    const result = await createRequest({ algorithm, keySpec, subject: currentSubject(), current });
    current();

    try {
      if (typeof setFieldSegmentActive === "function" && typeof fieldById === "function") {
        setFieldSegmentActive(fieldById("csrData"), "PEM");
        setFieldSegmentActive(fieldById("privateKeyData"), "PEM");
      }
    } catch {
      // The fields still accept PEM even if segment helpers are unavailable.
    }
    writeField("csrData", result.csrPem);
    writeField("privateKeyData", result.privateKeyPem);
    if (typeof state !== "undefined") state.certIssueLastExport = null;
    if (typeof rememberCurrentFormState === "function") rememberCurrentFormState();
    setStatus("success", `${result.algorithmLabel} PKCS#10 CSR 已生成并完成本地签名；CSR SHA-256：${result.sha256}`);
    globalThis.StandardPkcs10.lastResult = result;
    return result;
  }

  function isSupportedCurrentAlgorithm() {
    try {
      normalizeAlgorithm(readOption("certAlgorithm"));
      return true;
    } catch {
      return false;
    }
  }

  const api = {
    createRequest,
    generateFromCurrentForm,
    isSupportedCurrentAlgorithm,
    normalizeAlgorithm,
    ecdsaSignatureToDer,
    verifyRequest,
  };
  globalThis.StandardPkcs10 = api;

  if (typeof document !== "undefined") {
    for (const type of ["input", "change"]) document.addEventListener(type, event => {
      const page = event.target.closest?.('.tool-page[data-tool-id="cert-issue"]');
      if (page) { formRevisions.set(page, (formRevisions.get(page) || 0) + 1); api.lastResult = null; }
    }, true);
    document.addEventListener("click", async (event) => {
      const target = event.target instanceof Element ? event.target.closest('.tool-page[data-tool-id="cert-issue"] button[data-action="generate-csr"]') : null;
      if (!target || !isSupportedCurrentAlgorithm()) return;

      event.preventDefault();
      event.stopImmediatePropagation();
      const originalText = target.textContent;
      target.disabled = true;
      target.textContent = "正在生成...";
      setStatus("info", "正在生成密钥并签署标准 PKCS#10 CSR...");
      try {
        await generateFromCurrentForm();
      } catch (error) {
        if (error?.name !== "AbortError") setStatus("error", error?.message || String(error));
      } finally {
        target.disabled = false;
        target.textContent = originalText;
      }
    }, true);
  }
})();
