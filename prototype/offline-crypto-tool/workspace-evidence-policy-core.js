/* Explicit review time is application policy, never a trusted time source. */
(() => {
  'use strict';
  const check = (ok, message) => { if (!ok) throw Error(message); };
  function time(value, fallback) {
    const source = String(value || fallback || '').trim();
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?(Z|[+-]\d{2}:\d{2})$/.exec(source);
    check(m, '复核时间须含秒和时区，例如 2026-10-23T12:00:00+08:00。');
    const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number);
    check(month >= 1 && month <= 12 && day >= 1 && day <= new Date(Date.UTC(year, month, 0)).getUTCDate() && hour < 24 && minute < 60 && second < 60, '复核时间包含无效日期或时分秒。');
    check(m[8] === 'Z' || Number(m[8].slice(1, 3)) <= 23 && Number(m[8].slice(4)) < 60, '复核时间的时区偏移无效。');
    const ms = Date.parse(source); check(Number.isFinite(ms), '无法读取复核时间。');
    return new Date(ms).toISOString();
  }
  function fixed(value = '', recordedAt = new Date().toISOString()) {
    return Object.freeze({ version: 1, reviewAt: time(value, recordedAt), recordedAt: time(recordedAt), source: value.trim() ? 'explicit' : 'local-clock',
      ocsp: Object.freeze({ clockSkewSeconds: 300, absentNextUpdateMaxAgeSeconds: 86400, nextUpdateGraceSeconds: 0 }),
      crl: Object.freeze({ clockSkewSeconds: 0, nextUpdateRequired: true }),
      timestamp: Object.freeze({ futureSkewSeconds: 300, maximumAgeSeconds: null }),
      boundary: '这是本软件的复核策略；本机或手工时间不是可信时间源。签名、绑定、新鲜度与系统信任分别判断。' });
  }
  function validate(policy) {
    check(policy?.version === 1 && ['explicit', 'local-clock'].includes(policy.source), '证据复核策略无效。');
    const expected = fixed(policy.source === 'explicit' ? policy.reviewAt : '', policy.recordedAt);
    check(policy.reviewAt === expected.reviewAt && policy.recordedAt === expected.recordedAt && JSON.stringify(policy.ocsp) === JSON.stringify(expected.ocsp) && JSON.stringify(policy.crl) === JSON.stringify(expected.crl) && JSON.stringify(policy.timestamp) === JSON.stringify(expected.timestamp) && policy.boundary === expected.boundary, '证据复核时间或策略不一致。');
    return true;
  }
  function timestampWindow(genTime, policy) {
    validate(policy);
    const maximum = Date.parse(policy.reviewAt) + policy.timestamp.futureSkewSeconds * 1000;
    let verified;
    if (typeof genTime === 'object' && typeof genTime.seconds === 'bigint') {
      const seconds = BigInt(Math.floor(maximum / 1000)), fraction = String(maximum % 1000).padStart(3, '0'), signedFraction = genTime.fraction || '';
      check(/^\d*$/.test(signedFraction), '时间戳小数秒无效。');
      const width = Math.max(3, signedFraction.length);
      verified = genTime.seconds < seconds || genTime.seconds === seconds && signedFraction.padEnd(width, '0') <= fraction.padEnd(width, '0');
    } else { const created = Date.parse(genTime); check(Number.isFinite(created), '时间戳 genTime 无效。'); verified = created <= maximum; }
    return { verified, detail: `以 ${policy.reviewAt} 复核 genTime；允许未来偏差 300 秒；历史时间戳不设置最大年龄，未证明时钟可信。` };
  }
  globalThis.WorkspaceEvidencePolicy = Object.freeze({ time, fixed, validate, timestampWindow });
})();
