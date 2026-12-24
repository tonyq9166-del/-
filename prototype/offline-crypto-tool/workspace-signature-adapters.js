/* Reuse the shipped SM2 implementation; no substitute algorithm or nonce recovery. */
(() => {
  'use strict';
  async function sm2Verify({ message, signature, key, userId, inputMode, signal }) {
    const check = () => { if (signal?.aborted) { const e = Error('验签已取消'); e.name = 'AbortError'; throw e; } }; check();
    if (typeof EC_CURVES === 'undefined' || typeof sm2VerifyDigest !== 'function' || typeof sm2Za !== 'function' || typeof sm3Digest !== 'function') throw Error('原SM2验签引擎未加载');
    const V = window.WorkspaceSignatureVerifier, curve = EC_CURVES.SM2P256V1;
    const point = parsePoint(V.hex(key), '十六进制', curve);
    const sig = { r: BigInt('0x' + V.hex(signature.subarray(0, 32))), s: BigInt('0x' + V.hex(signature.subarray(32))) };
    if (sig.r <= 0n || sig.s <= 0n || sig.r >= curve.n || sig.s >= curve.n) return { verified: false };
    if (!['message','sm2-digest'].includes(inputMode)) throw Error('SM2原语需要明确的消息或e输入模式');
    if (inputMode === 'sm2-digest' && message.length !== 32) throw Error('SM2 e值必须为32字节');
    let digest = message;
    if (inputMode === 'message') { const za = sm2Za(point, userId, curve), combined = new Uint8Array(za.length + message.length); combined.set(za); combined.set(message, za.length); digest = sm3Digest(combined); }
    check(); const verified = await sm2VerifyDigest(digest, sig, point, curve); check(); return { verified: Boolean(verified), digest };
  }
  window.WorkspaceSignatureAdapters = Object.freeze({ sm2Verify });
})();
