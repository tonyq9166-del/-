/* SM2 verification input semantics only. All cryptographic calculations are
 * supplied by the existing SM2 implementation; this module never signs, hashes,
 * guesses an ID, or replays a calculation to manufacture learning data. */
((scope) => {
  'use strict';
  const MAX_USER_IDS = 32, MAX_USER_ID_BYTES = 8191;
  const requireBytes = (value, label) => {
    if (!(value instanceof Uint8Array)) throw new TypeError(`${label}必须是字节数组。`);
    return new Uint8Array(value);
  };
  const digestBytes = value => {
    const bytes = requireBytes(value, 'SM2 摘要 e');
    if (bytes.length !== 32) throw new RangeError('SM2 摘要 e 必须是 32 字节。');
    return bytes;
  };
  const abort = () => { const error = new Error('SM2 验签任务已取消或输入已变化。'); error.name = 'AbortError'; throw error; };
  const copyAttempt = value => ({ ...value, userIdBytes: value.userIdBytes === null ? null : new Uint8Array(value.userIdBytes), e: new Uint8Array(value.e) });
  function normalizedIds(values) {
    if (!Array.isArray(values) || values.length === 0 || values.length > MAX_USER_IDS) throw new RangeError(`SM2 消息验签需要 1 至 ${MAX_USER_IDS} 个明确的用户标识候选。`);
    const result = [], seen = new Set();
    for (const value of values) {
      if (!value || typeof value !== 'object') throw new TypeError('SM2 用户标识候选无效。');
      const bytes = requireBytes(value.bytes, 'SM2 用户标识');
      if (bytes.length > MAX_USER_ID_BYTES) throw new RangeError('SM2 用户标识超过两字节 ENTL 的长度范围。');
      const key = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
      if (seen.has(key)) continue;
      seen.add(key);
      result.push({ bytes, label: String(value.label ?? '').slice(0, 160), source: String(value.source ?? '').slice(0, 160) });
    }
    return result;
  }
  /**
   * verify({input?: Uint8Array, inputBytesLength?: number,
   *         mode?: 'auto'|'message'|'digest', userIds?: [{bytes,label?,source?}], signal?},
   *        {digestMessage(inputOrUndefined, idBytes, meta), verifyDigest(e32, meta),
   *         readDigestInput?(), check?(), onAttempt?(receipt)})
   *
   * A streaming caller supplies only inputBytesLength and its existing streaming
   * digestMessage closure. readDigestInput is requested only for a 32-byte input
   * in auto/digest mode. check is synchronous and must throw or return false when
   * the operation is stale. Observers receive copies of actual attempt values.
   * All scheduled modes finish before success; errors/cancellation reject.
   */
  async function verify(options, hooks) {
    if (!options || !hooks || typeof hooks.verifyDigest !== 'function') throw new TypeError('缺少 SM2 验签输入或计算接口。');
    const mode = options.mode ?? 'auto', signal = options.signal;
    if (!['auto', 'message', 'digest'].includes(mode)) throw new RangeError('SM2 验签模式无效。');
    const input = options.input === undefined ? undefined : requireBytes(options.input, 'SM2 输入');
    const length = options.inputBytesLength ?? input?.length;
    if (!Number.isSafeInteger(length) || length < 0 || (input !== undefined && input.length !== length)) throw new RangeError('SM2 输入字节数无效或与输入不一致。');
    if (mode === 'digest' && length !== 32) throw new RangeError('按摘要 e 验签需要恰好 32 字节输入。');
    const messageMode = mode !== 'digest', digestMode = mode === 'digest' || (mode === 'auto' && length === 32);
    const ids = messageMode ? normalizedIds(options.userIds) : [];
    if (messageMode && typeof hooks.digestMessage !== 'function') throw new TypeError('缺少 SM2 原文摘要计算接口。');
    if (digestMode && input === undefined && typeof hooks.readDigestInput !== 'function') throw new TypeError('缺少 32 字节原始摘要读取接口。');
    const current = () => {
      if (signal?.aborted) abort();
      if (typeof hooks.check === 'function') {
        const state = hooks.check();
        if (state && typeof state.then === 'function') throw new TypeError('SM2 任务有效性检查必须同步完成。');
        if (state === false) abort();
      }
      if (signal?.aborted) abort();
    };
    const attempts = [];
    const run = async (e, id, actualMode) => {
      current();
      const meta = {
        index: attempts.length, mode: actualMode, inputBytesLength: length,
        userIdBytes: id ? new Uint8Array(id.bytes) : null,
        userIdLabel: id?.label ?? '', source: id?.source ?? '',
      };
      const actual = digestBytes(e), valid = await hooks.verifyDigest(new Uint8Array(actual), { ...meta, userIdBytes: meta.userIdBytes === null ? null : new Uint8Array(meta.userIdBytes) });
      current();
      if (typeof valid !== 'boolean') throw new TypeError('SM2 验签计算接口必须返回明确的布尔结果。');
      const attempt = { ...meta, e: actual, verified: valid };
      attempts.push(attempt);
      if (typeof hooks.onAttempt === 'function') { await hooks.onAttempt(copyAttempt(attempt)); current(); }
    };
    current();
    for (const id of ids) {
      current();
      const meta = { index: attempts.length, mode: 'message', inputBytesLength: length, userIdBytes: new Uint8Array(id.bytes), userIdLabel: id.label, source: id.source };
      const e = await hooks.digestMessage(input === undefined ? undefined : new Uint8Array(input), new Uint8Array(id.bytes), meta);
      current();
      await run(e, id, 'message');
      current();
    }
    if (digestMode) {
      current();
      const e = input === undefined ? await hooks.readDigestInput() : input;
      current();
      await run(e, null, 'digest');
      current();
    }
    const matches = attempts.filter(attempt => attempt.verified);
    current();
    return {
      verified: matches.length > 0, complete: true, inputBytesLength: length,
      mode: matches.length === 1 ? matches[0].mode : matches.length > 1 ? 'ambiguous' : 'none',
      ambiguous: matches.length > 1, selected: matches.length === 1 ? matches[0] : null,
      matches, attempts,
    };
  }
  scope.WorkspaceSm2VerifyMode = Object.freeze({ verify, MAX_USER_IDS, MAX_USER_ID_BYTES });
})(typeof globalThis === 'object' ? globalThis : this);
