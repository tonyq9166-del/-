/* TLS handshake signature mathematics, not certificate trust or Finished validation.
 * RFC 5246 7.4.3/7.4.8; RFC 8422 5.4; RFC 8446 4.4.3.
 * Inputs must be the exact signed bytes and the explicit signature scheme. */
((scope) => {
  "use strict";
  const MAX_MESSAGE = 16 * 1024 * 1024;
  const hex = value => Array.from(value || [], byte => byte.toString(16).padStart(2, "0")).join("");
  const schemes = {
    0x0201: ["RSASSA-PKCS1-v1_5", "SHA-1"], 0x0401: ["RSASSA-PKCS1-v1_5", "SHA-256"],
    0x0501: ["RSASSA-PKCS1-v1_5", "SHA-384"], 0x0601: ["RSASSA-PKCS1-v1_5", "SHA-512"],
    0x0203: ["ECDSA", "SHA-1"], 0x0403: ["ECDSA", "SHA-256"], 0x0503: ["ECDSA", "SHA-384"], 0x0603: ["ECDSA", "SHA-512"],
    0x0804: ["RSA-PSS", "SHA-256", 32], 0x0805: ["RSA-PSS", "SHA-384", 48], 0x0806: ["RSA-PSS", "SHA-512", 64],
    0x0809: ["RSA-PSS", "SHA-256", 32], 0x080a: ["RSA-PSS", "SHA-384", 48], 0x080b: ["RSA-PSS", "SHA-512", 64],
    0x0807: ["Ed25519"],
  };
  const curves = { "1.2.840.10045.3.1.7": ["P-256", 32], "1.3.132.0.34": ["P-384", 48], "1.3.132.0.35": ["P-521", 66] };
  function ecdsaRaw(signature, width) {
    let offset = 0;
    const length = () => {
      if (offset >= signature.length) throw new Error("ECDSA DER 长度缺失");
      let size = signature[offset++];
      if (size & 128) {
        const count = size & 127;
        if (!count || count > 2 || offset + count > signature.length || signature[offset] === 0) throw new Error("ECDSA DER 长度无效");
        size = 0; for (let i = 0; i < count; i++) size = size * 256 + signature[offset++];
        if (size < 128) throw new Error("ECDSA DER 长度不是最短编码");
      }
      return size;
    };
    if (signature[offset++] !== 48) throw new Error("ECDSA 签名不是 SEQUENCE");
    const total = length();
    if (offset + total !== signature.length) throw new Error("ECDSA 签名边界错误");
    const output = new Uint8Array(width * 2);
    for (let part = 0; part < 2; part++) {
      if (signature[offset++] !== 2) throw new Error("ECDSA 签名缺少 INTEGER");
      const size = length(), start = offset; offset += size;
      if (!size || offset > signature.length || (signature[start] & 128)) throw new Error("ECDSA INTEGER 不是非负整数");
      if (size > 1 && signature[start] === 0 && !(signature[start + 1] & 128)) throw new Error("ECDSA INTEGER 不是最短编码");
      const number = signature.subarray(start + (signature[start] === 0 ? 1 : 0), offset);
      if (!number.length || number.length > width || number.every(byte => byte === 0)) throw new Error("ECDSA r/s 无效");
      output.set(number, part * width + width - number.length);
    }
    if (offset !== signature.length) throw new Error("ECDSA 签名存在多余字段");
    return output;
  }
  const bufferLength = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get;
  function byteSize(value) {
    if (value == null) return 0;
    if (value instanceof Uint8Array) return value.byteLength;
    // Brand-check ArrayBuffer, including cross-realm values; do not trust
    // caller-supplied .length/.byteLength or coerce numbers into allocations.
    try { return bufferLength.call(value); } catch { return -1; }
  }
  function ownBytes(value) {
    if (value == null) return new Uint8Array();
    return value instanceof Uint8Array ? new Uint8Array(value) : new Uint8Array(new Uint8Array(value));
  }
  const RSA_OIDS = Object.freeze({ rsae: "2a864886f70d010101", pss: "2a864886f70d01010a" });
  const KEY_OIDS = Object.freeze({ ...RSA_OIDS, ec: "2a8648ce3d0201", ed25519: "2b6570" });
  const CURVE_OIDS = Object.freeze({ "2a8648ce3d030107": "1.2.840.10045.3.1.7", "2b81040022": "1.3.132.0.34", "2b81040023": "1.3.132.0.35" });
  function spkiInfo(der) {
    // Read the actual SPKI AlgorithmIdentifier, never a summary label. Keep
    // restricted PSS keys intact: changing their OID to rsaEncryption is not a
    // supported way to make a WebCrypto implementation accept them.
    function tlv(start, limit, tag) {
      let at = start;
      if (at + 2 > limit || der[at++] !== tag) throw Error("SPKI 结构错误。");
      let length = der[at++];
      if (length & 128) {
        const count = length & 127;
        if (!count || count > 4 || at + count > limit || !der[at]) throw Error("SPKI 长度错误。");
        length = 0; for (let i = 0; i < count; i++) length = length * 256 + der[at++];
        if (length < 128) throw Error("SPKI 长度不是最短编码。");
      }
      if (length > limit - at) throw Error("SPKI 内容截断。");
      return { start: at, end: at + length };
    }
    const root = tlv(0, der.length, 48);
    if (root.end !== der.length) throw Error("SPKI 存在尾随数据。");
    const algorithm = tlv(root.start, root.end, 48), oid = tlv(algorithm.start, algorithm.end, 6);
    const id = hex(der.subarray(oid.start, oid.end));
    if (!Object.values(KEY_OIDS).includes(id)) throw Error("实际 SPKI 公钥算法尚未支持。");
    let curveOid = "";
    if (id === KEY_OIDS.ec) {
      const params = tlv(oid.end, algorithm.end, 6);
      if (params.end !== algorithm.end) throw Error("EC命名曲线参数含额外字段。");
      const encoded = hex(der.subarray(params.start, params.end));
      curveOid = Object.hasOwn(CURVE_OIDS, encoded) ? CURVE_OIDS[encoded] : "";
    } else if (id === KEY_OIDS.ed25519) {
      if (oid.end !== algorithm.end) throw Error("Ed25519 SPKI参数必须省略。");
    } else if (oid.end !== algorithm.end) {
      const params = tlv(oid.end, algorithm.end, id === RSA_OIDS.rsae ? 5 : 48);
      if (params.end !== algorithm.end || (id === RSA_OIDS.rsae && params.start !== params.end)) throw Error("SPKI 算法参数错误。");
    }
    const bits = tlv(algorithm.end, root.end, 3);
    if (bits.end !== root.end || bits.end - bits.start < 2 || der[bits.start] !== 0) throw Error("SPKI 公钥 BIT STRING 错误。");
    const publicBytes = der.subarray(bits.start + 1, bits.end);
    if (id === KEY_OIDS.ed25519 && publicBytes.length !== 32) throw Error("Ed25519公钥须为32字节。");
    return { oid: id, curveOid, publicBytes };
  }
  function schemeNumber(value) {
    if (typeof value === "number") return value;
    if (typeof value === "string" && /^(?:[0-9]+|0x[0-9a-f]+)$/i.test(value.trim())) return Number(value.trim());
    return NaN;
  }
  async function verify(input = {}) {
    const invalid = () => ({ status: "材料格式错误", verified: null, executed: false,
      signature: "", publicKey: "", signedText: "", note: "签名、原文和SPKI须为Uint8Array或ArrayBuffer字节数据；未转换数字、文本或其他类型。", trust: "未执行证书链/信任验证" });
    if (!input || typeof input !== "object" || Array.isArray(input)) return invalid();
    const sizes = [input.signature, input.signedBytes, input.certificate?.summary?.spkiDer].map(byteSize);
    if (sizes.some(size => size < 0)) return invalid();
    if (sizes[0] > 16384 || sizes[1] > MAX_MESSAGE || sizes[2] > 65536) return { status: "待验证", verified: null, executed: false, signature: "", publicKey: "", signedText: "", note: "验签材料超过上限（原文16MiB、签名16KiB、公钥64KiB），未复制或展开大字段。", trust: "未执行证书链/信任验证" };
    input = { ...input };
    let signature, message, summary;
    try {
      signature = ownBytes(input.signature); message = ownBytes(input.signedBytes); summary = { ...input.certificate?.summary };
      if (summary.spkiDer != null) summary.spkiDer = ownBytes(summary.spkiDer);
    } catch { return invalid(); } // Detached buffers are not usable material.
    const schemeId = schemeNumber(input.scheme), validSchemeId = Number.isSafeInteger(schemeId) && schemeId >= 0 && schemeId <= 65535;
    const result = { status: "待验证", verified: null, executed: false, scheme: input.scheme === undefined ? "未识别" : validSchemeId ? `0x${schemeId.toString(16).padStart(4, "0")}` : "无效",
      signature: hex(signature), publicKey: "", signedText: hex(message).toUpperCase(), note: "", trust: "未执行证书链/信任验证" };
    if (input.reason) return { ...result, note: input.reason };
    if (!signature.length || !message.length || !summary.spkiDer?.length) return { ...result, note: "缺少签名、完整签名原文或签名者 SPKI，未执行密码学验签。" };
    if (message.length > MAX_MESSAGE || signature.length > 16384 || summary.spkiDer.length > 65536) return { ...result, note: "验签材料超过上限（原文16MiB、签名16KiB、公钥64KiB），未执行。" };
    const scheme = validSchemeId && Object.hasOwn(schemes, schemeId) ? schemes[schemeId] : null;
    if (!scheme) return { ...result, note: "当前签名方案未实现自动验签；保留提取材料，不能按字段非空判断成功。" };
    if (!scope.crypto?.subtle) return { ...result, note: "当前宿主没有 WebCrypto，未执行验签。" };
    const [algorithm, hash, saltLength] = scheme;
    let actualKey;
    try {
      actualKey = spkiInfo(summary.spkiDer);
      const expected = algorithm === "ECDSA" ? KEY_OIDS.ec : algorithm === "Ed25519" ? KEY_OIDS.ed25519 :
        [0x0809, 0x080a, 0x080b].includes(schemeId) ? RSA_OIDS.pss : RSA_OIDS.rsae;
      if (actualKey.oid !== expected) throw Error(`签名方案 ${result.scheme} 与实际SPKI公钥算法不匹配：需要 ${expected === RSA_OIDS.pss ? "id-RSASSA-PSS" : expected === RSA_OIDS.rsae ? "rsaEncryption" : algorithm}。`);
      // Display exactly the public key used for import/verification, not the
      // caller's independent summary label or cached public-key text.
      result.publicKey = hex(actualKey.publicBytes);
      result.publicKeySource = "spki";
      if (actualKey.curveOid) result.publicKeyCurveOid = actualKey.curveOid;
    } catch (error) {
      return { ...result, status: "材料格式错误", note: error.message };
    }
    let importAlgorithm = { name: algorithm, ...(hash ? { hash } : {}) }, verifyAlgorithm = { ...importAlgorithm, ...(saltLength ? { saltLength } : {}) }, encodedSignature = signature;
    if (algorithm === "ECDSA") {
      const curve = Object.hasOwn(curves, actualKey.curveOid) ? curves[actualKey.curveOid] : null;
      if (!curve) return { ...result, note: "实际SPKI中的EC曲线未知或暂不支持，未执行验签。" };
      importAlgorithm = { name: "ECDSA", namedCurve: curve[0] };
      try { encodedSignature = ecdsaRaw(signature, curve[1]); }
      catch (error) { return { ...result, status: "材料格式错误", verified: null, executed: false, note: error.message }; }
    }
    let key;
    try { key = await scope.crypto.subtle.importKey("spki", summary.spkiDer, importAlgorithm, false, ["verify"]); }
    catch (error) {
      if (error?.name === "AbortError") throw error;
      return { ...result, note: "签名方案与公钥不匹配、公钥无效或宿主暂不支持该方案，未能执行验签。" };
    }
    try {
      const ok = await scope.crypto.subtle.verify(verifyAlgorithm, key, encodedSignature, message);
      if (typeof ok !== "boolean") throw new Error("验签引擎未返回明确结果");
      return { ...result, attempted: true, status: ok ? "验证通过" : "验证失败", verified: ok, executed: true, note: `${algorithm}${hash ? ` / ${hash}` : ""} 原文与签名${ok ? "匹配" : "不匹配"}。` };
    } catch (error) {
      if (error?.name === "AbortError") throw error;
      return { ...result, status: "执行异常", attempted: true, verified: null, executed: false, note: "验签引擎未完成计算，不能据此判断签名不匹配：" + (error?.message || String(error)) };
    }
  }
  scope.WorkspaceTlsVerification = Object.freeze({ verify, maxMessageBytes: MAX_MESSAGE });
})(globalThis);
