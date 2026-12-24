/* Client-side compatibility for HTTP origins without SubtleCrypto.
 * node-forge is bundled locally; key material and plaintext never leave this page.
 * Existing native SubtleCrypto is always retained. This implements only APIs used by this app.
 */
(function installCryptoCompatibility(scope) {
  "use strict";
  const crypto = scope.crypto;
  if (crypto?.subtle) {
    scope.cryptoCompatibility = Object.freeze({ active: false, provider: "native" });
    return;
  }
  const forge = scope.forge;
  if (!crypto?.getRandomValues || !forge) {
    scope.cryptoCompatibility = Object.freeze({ active: false, provider: "unavailable" });
    return;
  }
  const keyMaterial = new WeakMap();
  const canonicalNames = new Map(["AES-CBC", "AES-GCM", "RSA-OAEP", "RSA-PSS", "RSASSA-PKCS1-v1_5", "SHA-1", "SHA-256", "SHA-384", "SHA-512"].map((name) => [name.toUpperCase(), name]));
  const hashes = { "SHA-1": "sha1", "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512" };
  const fail = (name, message) => { throw new DOMException(message, name); };
  const normalize = (algorithm) => {
    const name = canonicalNames.get(String(typeof algorithm === "string" ? algorithm : algorithm?.name || "").toUpperCase());
    if (!name) fail("NotSupportedError", "此兼容模式不支持所选算法。");
    return { ...(typeof algorithm === "object" ? algorithm : {}), name };
  };
  const copyBytes = (value) => {
    if (ArrayBuffer.isView(value)) return new Uint8Array(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
    if (Object.prototype.toString.call(value) === "[object ArrayBuffer]") return new Uint8Array(new Uint8Array(value));
    throw new TypeError("需要 ArrayBuffer 或 TypedArray 数据。");
  };
  const binary = (value) => {
    const bytes = copyBytes(value);
    let out = "";
    for (let start = 0; start < bytes.length; start += 0x8000) out += String.fromCharCode(...bytes.subarray(start, start + 0x8000));
    return out;
  };
  const buffer = (value) => Uint8Array.from(value, (character) => character.charCodeAt(0)).buffer;
  const hashName = (value) => {
    const name = normalize(value).name;
    if (!hashes[name]) fail("NotSupportedError", "不支持此摘要算法。");
    return name;
  };
  const digest = (hash, data = "") => {
    const md = forge.md[hashes[hash]].create();
    md.update(data);
    return md;
  };
  const secureBytes = (count) => {
    if (!Number.isSafeInteger(count) || count < 0) throw new TypeError("随机数长度无效。");
    const out = new Uint8Array(count);
    for (let offset = 0; offset < count; offset += 65536) crypto.getRandomValues(out.subarray(offset, offset + 65536));
    return binary(out);
  };
  // Never permit forge's browser entropy fallback to replace the platform CSPRNG.
  forge.options.usePureJavaScript = true;
  forge.random.getBytesSync = secureBytes;
  forge.random.getBytes = (count, callback) => {
    if (!callback) return secureBytes(count);
    try { const value = secureBytes(count); setTimeout(() => callback(null, value), 0); }
    catch (error) { setTimeout(() => callback(error), 0); }
  };
  const permitted = (name, type) => name.startsWith("AES-") ? ["encrypt", "decrypt"]
    : name === "RSA-OAEP" ? type === "public" ? ["encrypt"] : ["decrypt"]
      : type === "public" ? ["verify"] : ["sign"];
  function validateUsages(usages, allowed, requireNonempty = false) {
    if (!Array.isArray(usages) || usages.some((usage) => !allowed.includes(usage))) fail("SyntaxError", "密钥用途与算法或密钥类型不匹配。");
    if (requireNonempty && !usages.length) fail("SyntaxError", "私钥或对称密钥用途不能为空。");
  }
  const bigBytes = (value) => {
    let hex = value.toString(16);
    if (hex.length % 2) hex = `0${hex}`;
    return forge.util.hexToBytes(hex);
  };
  const urlEncode = (bytes) => forge.util.encode64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const urlDecode = (value) => {
    if (typeof value !== "string" || !/^[A-Za-z0-9_-]+={0,2}$/.test(value) || value.length % 4 === 1) fail("DataError", "JWK Base64Url 字段无效。");
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
    return forge.util.decode64(base64 + "=".repeat((4 - base64.length % 4) % 4));
  };
  const fromBigJwk = (value) => new forge.jsbn.BigInteger(forge.util.bytesToHex(urlDecode(value)), 16);
  const encodeDer = (node) => buffer(forge.asn1.toDer(node).getBytes());

  function makeKey(material, spec, type, extractable, usages) {
    validateUsages(usages, permitted(spec.name, type), type !== "public");
    const algorithm = spec.name.startsWith("AES-") ? { name: spec.name, length: material.length * 8 }
      : { name: spec.name, modulusLength: material.n.bitLength(), publicExponent: new Uint8Array(buffer(bigBytes(material.e))), hash: Object.freeze({ name: spec.hash }) };
    const key = Object.freeze({ type, extractable: Boolean(extractable), algorithm: Object.freeze(algorithm), usages: Object.freeze([...usages]) });
    keyMaterial.set(key, { material, spec: Object.freeze({ ...spec }), type });
    return key;
  }

  function useKey(key, operation, algorithm) {
    const record = keyMaterial.get(key);
    const spec = normalize(algorithm);
    if (!record || record.spec.name !== spec.name || !key.usages.includes(operation)) fail("InvalidAccessError", "密钥算法或用途不匹配。");
    return { ...record, operation: spec };
  }

  function rsaJwk(jwk) {
    if (jwk.kty !== "RSA" || jwk.oth) fail("DataError", "仅支持双素数 RSA JWK。");
    const n = fromBigJwk(jwk.n), e = fromBigJwk(jwk.e);
    if (n.signum() <= 0 || e.compareTo(new forge.jsbn.BigInteger("3", 10)) < 0 || e.isEven()) fail("DataError", "RSA 公钥参数无效。");
    if (!jwk.d) return { type: "public", material: forge.pki.setRsaPublicKey(n, e) };
    const fields = ["d", "p", "q", "dp", "dq", "qi"].map((name) => fromBigJwk(jwk[name]));
    if (fields.some((value) => value.signum() <= 0) || fields[1].multiply(fields[2]).compareTo(n) !== 0) fail("DataError", "RSA 私钥参数不一致。");
    return { type: "private", material: forge.pki.setRsaPrivateKey(n, e, ...fields) };
  }

  const subtle = {
    async digest(algorithm, data) { return buffer(digest(hashName(algorithm), binary(data)).digest().getBytes()); },

    async importKey(format, keyData, algorithm, extractable, usages) {
      const spec = normalize(algorithm);
      if (!spec.name.startsWith("AES-") && !spec.name.startsWith("RSA-") && spec.name !== "RSASSA-PKCS1-v1_5") fail("NotSupportedError", "不支持此密钥算法。");
      let type, material;
      if (format === "jwk") {
        if (!keyData || typeof keyData !== "object") fail("DataError", "JWK 格式无效。");
        if (keyData.ext === false && extractable) fail("DataError", "JWK 禁止导出。");
        if (keyData.key_ops && (!Array.isArray(keyData.key_ops) || usages.some((usage) => !keyData.key_ops.includes(usage)))) fail("DataError", "JWK 用途不匹配。");
      }
      try {
        if (spec.name.startsWith("AES-")) {
          if (format === "raw") material = binary(keyData);
          else if (format === "jwk" && keyData.kty === "oct") material = urlDecode(keyData.k);
          else fail("DataError", "AES 仅接受 raw 或 oct JWK。");
          if (![16, 24, 32].includes(material.length)) fail("DataError", "AES 密钥必须为 128/192/256 位。");
          type = "secret";
        } else {
          spec.hash = hashName(spec.hash);
          if (format === "jwk") ({ type, material } = rsaJwk(keyData));
          else {
            const node = forge.asn1.fromDer(binary(keyData), true);
            if (format === "spki") {
              if (node.type !== forge.asn1.Type.SEQUENCE || node.value.length !== 2 || node.value[0].type !== forge.asn1.Type.SEQUENCE) fail("DataError", "需要 SubjectPublicKeyInfo。");
              material = forge.pki.publicKeyFromAsn1(node); type = "public";
            } else if (format === "pkcs8") {
              if (node.type !== forge.asn1.Type.SEQUENCE || node.value.length < 3 || node.value[1].type !== forge.asn1.Type.SEQUENCE || node.value[2].type !== forge.asn1.Type.OCTETSTRING) fail("DataError", "需要 PKCS#8 PrivateKeyInfo。");
              material = forge.pki.privateKeyFromAsn1(node); type = "private";
            } else fail("NotSupportedError", "RSA 仅支持 spki、pkcs8 和 jwk。");
          }
        }
      } catch (error) {
        if (error instanceof DOMException) throw error;
        fail("DataError", `密钥解析失败：${error.message || error}`);
      }
      if (format === "jwk") {
        const expectedUse = spec.name.startsWith("AES-") || spec.name === "RSA-OAEP" ? "enc" : "sig";
        if (keyData.use && keyData.use !== expectedUse) fail("DataError", "JWK use 与算法用途不匹配。");
        const suffix = spec.hash?.replace("SHA-", "") || "";
        const expectedAlgorithm = spec.name.startsWith("AES-") ? `A${material.length * 8}${spec.name.slice(4)}`
          : spec.name === "RSA-OAEP" ? `RSA-OAEP${suffix === "1" ? "" : `-${suffix}`}`
            : `${spec.name === "RSA-PSS" ? "PS" : "RS"}${suffix}`;
        if (keyData.alg && keyData.alg !== expectedAlgorithm) fail("DataError", "JWK alg 与请求算法不匹配。");
      }
      return makeKey(material, spec, type, extractable, usages);
    },

    async exportKey(format, key) {
      const record = keyMaterial.get(key);
      if (!record || !key.extractable) fail("InvalidAccessError", "此密钥不允许导出。");
      const { material, type } = record;
      if (format === "raw" && type === "secret") return buffer(material);
      if (format === "spki" && type === "public") return encodeDer(forge.pki.publicKeyToAsn1(material));
      if (format === "pkcs8" && type === "private") return encodeDer(forge.pki.wrapRsaPrivateKey(forge.pki.privateKeyToAsn1(material)));
      if (format !== "jwk") fail("InvalidAccessError", "导出格式与密钥类型不匹配。");
      const jwk = { kty: type === "secret" ? "oct" : "RSA", key_ops: [...key.usages], ext: true };
      if (type === "secret") jwk.k = urlEncode(material);
      else {
        jwk.n = urlEncode(bigBytes(material.n)); jwk.e = urlEncode(bigBytes(material.e));
        if (type === "private") {
          for (const [jwkName, field] of [["d", "d"], ["p", "p"], ["q", "q"], ["dp", "dP"], ["dq", "dQ"], ["qi", "qInv"]]) jwk[jwkName] = urlEncode(bigBytes(material[field]));
        }
      }
      return jwk;
    },

    async generateKey(algorithm, extractable, usages) {
      const spec = normalize(algorithm);
      if (spec.name.startsWith("AES-")) {
        if (![128, 192, 256].includes(spec.length)) fail("OperationError", "AES 密钥长度无效。");
        return makeKey(secureBytes(spec.length / 8), spec, "secret", extractable, usages);
      }
      if (!["RSA-OAEP", "RSA-PSS", "RSASSA-PKCS1-v1_5"].includes(spec.name)) fail("NotSupportedError", "不支持生成此密钥。");
      validateUsages(usages, [...permitted(spec.name, "public"), ...permitted(spec.name, "private")], true);
      spec.hash = hashName(spec.hash);
      const exponentBytes = copyBytes(spec.publicExponent);
      let e = 0; for (const octet of exponentBytes) e = e * 256 + octet;
      if (!Number.isSafeInteger(e) || e < 3 || e > 0xffffffff || e % 2 === 0) fail("OperationError", "RSA 公共指数无效。");
      if (!Number.isInteger(spec.modulusLength) || spec.modulusLength < 1024 || spec.modulusLength > 4096 || spec.modulusLength % 8) fail("OperationError", "兼容模式支持 1024–4096 位 RSA。");
      // forge's callback API rewrites workers: 0 to two workers. Its default worker
      // asset is not bundled and is incompatible with the self-only Web CSP.
      // Step the same generator locally so rendering can continue without workers.
      const state = forge.pki.rsa.createKeyPairGenerationState(spec.modulusLength, e, { prng: forge.random });
      const pair = await new Promise((resolve, reject) => {
        const step = () => {
          try {
            if (forge.pki.rsa.stepKeyPairGenerationState(state, 10)) resolve(state.keys);
            else setTimeout(step, 0);
          } catch (error) { reject(error); }
        };
        setTimeout(step, 0);
      });
      return { publicKey: makeKey(pair.publicKey, spec, "public", true, usages.filter((usage) => permitted(spec.name, "public").includes(usage))),
        privateKey: makeKey(pair.privateKey, spec, "private", extractable, usages.filter((usage) => permitted(spec.name, "private").includes(usage))) };
    },

    async sign(algorithm, key, data) {
      const { material, spec, operation } = useKey(key, "sign", algorithm);
      if (!["RSASSA-PKCS1-v1_5", "RSA-PSS"].includes(spec.name)) fail("NotSupportedError", "不支持此签名算法。");
      const md = digest(spec.hash, binary(data));
      const scheme = spec.name === "RSA-PSS" ? pss(spec.hash, operation.saltLength) : undefined;
      try { return buffer(material.sign(md, scheme)); }
      catch { fail("OperationError", "RSA 签名失败，请检查密钥和填充参数。"); }
    },

    async verify(algorithm, key, signature, data) {
      const { material, spec, operation } = useKey(key, "verify", algorithm);
      if (!["RSASSA-PKCS1-v1_5", "RSA-PSS"].includes(spec.name)) fail("NotSupportedError", "不支持此验签算法。");
      const md = digest(spec.hash, binary(data));
      const scheme = spec.name === "RSA-PSS" ? pss(spec.hash, operation.saltLength) : undefined;
      const encoded = binary(signature);
      if (encoded.length !== Math.ceil(material.n.bitLength() / 8)) return false;
      try { return material.verify(md.digest().getBytes(), encoded, scheme); }
      catch { return false; }
    },

    async encrypt(algorithm, key, data) { return crypt("encrypt", algorithm, key, data); },
    async decrypt(algorithm, key, data) { return crypt("decrypt", algorithm, key, data); },
  };

  function pss(hash, saltLength) {
    if (!Number.isSafeInteger(saltLength) || saltLength < 0) throw new TypeError("RSA-PSS 需要非负整数 saltLength。");
    return forge.pss.create({ md: digest(hash), mgf: forge.mgf.mgf1.create(digest(hash)), saltLength, prng: forge.random });
  }

  function crypt(action, algorithm, key, data) {
    const { material, spec, operation } = useKey(key, action, algorithm);
    const input = binary(data);
    if (spec.name === "RSA-OAEP") {
      const label = operation.label === undefined ? "" : binary(operation.label);
      try { return buffer(material[action](input, "RSA-OAEP", { md: digest(spec.hash), mgf1: { md: digest(spec.hash) }, label })); }
      catch { fail("OperationError", "RSA-OAEP 运算失败：数据、密钥、标签或填充不匹配。"); }
    }
    if (!spec.name.startsWith("AES-")) fail("NotSupportedError", "不支持此加解密算法。");
    const iv = binary(operation.iv);
    if (spec.name === "AES-CBC" && iv.length !== 16) fail("OperationError", "AES-CBC IV 必须为 16 字节。");
    if (spec.name === "AES-GCM" && !iv.length) fail("OperationError", "AES-GCM IV 不能为空。");
    if (spec.name === "AES-CBC" && action === "decrypt" && (!input.length || input.length % 16)) fail("OperationError", "AES-CBC 密文长度无效。");
    const cipher = action === "encrypt" ? forge.cipher.createCipher(spec.name, material) : forge.cipher.createDecipher(spec.name, material);
    let payload = input;
    let tagBytes = 16;
    let expectedTag = "";
    const options = { iv };
    if (spec.name === "AES-GCM") {
      const tagLength = operation.tagLength === undefined ? 128 : operation.tagLength;
      if (![32, 64, 96, 104, 112, 120, 128].includes(tagLength)) fail("OperationError", "AES-GCM Tag 长度无效。");
      tagBytes = tagLength / 8;
      // Forge's short-tag truncation uses a remainder and leaves 32/64-bit tags untrimmed.
      // Always compute the full tag, then compare/append exactly the WebCrypto tag length.
      options.tagLength = 128;
      options.additionalData = operation.additionalData === undefined ? "" : binary(operation.additionalData);
      if (action === "decrypt") {
        if (input.length < tagLength / 8) fail("OperationError", "AES-GCM 密文缺少认证标签。");
        payload = input.slice(0, -tagBytes);
        expectedTag = input.slice(-tagBytes);
        options.tag = forge.util.createBuffer(expectedTag.padEnd(16, "\0"));
      }
    }
    cipher.start(options);
    cipher.update(forge.util.createBuffer(payload));
    const finished = spec.name === "AES-CBC" && action === "decrypt"
      ? cipher.finish((blockSize, output) => {
        const count = output.last();
        if (count < 1 || count > blockSize || count > output.length()) return false;
        let difference = 0;
        for (let index = 0; index < count; index += 1) difference |= output.at(output.length() - 1 - index) ^ count;
        if (difference) return false;
        output.truncate(count);
        return true;
      }) : cipher.finish();
    if (spec.name === "AES-GCM" && action === "decrypt") {
      const actualTag = cipher.mode.tag.bytes().slice(0, tagBytes);
      let difference = actualTag.length ^ expectedTag.length;
      for (let index = 0; index < tagBytes; index += 1) difference |= actualTag.charCodeAt(index) ^ expectedTag.charCodeAt(index);
      if (difference) fail("OperationError", "解密失败：认证标签校验未通过。");
    } else if (!finished) fail("OperationError", "解密失败：填充校验未通过。");
    let output = cipher.output.getBytes();
    if (spec.name === "AES-GCM" && action === "encrypt") output += cipher.mode.tag.getBytes().slice(0, tagBytes);
    return buffer(output);
  }

  Object.defineProperty(crypto, "subtle", { value: Object.freeze(subtle), configurable: true });
  scope.cryptoCompatibility = Object.freeze({ active: true, provider: "node-forge", clientSideOnly: true });
})(globalThis);
