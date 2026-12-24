((scope) => {
  "use strict";

  const DEFAULT_ALPHA = 0.01;
  const DEFAULT_BLOCK_BYTES = 128;
  const MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024;
  const MAX_MEMORY_BYTES = 64 * 1024 * 1024;
  const BYTE_META = Object.freeze(Array.from({ length: 256 }, (_, value) => {
    const bits = Array.from({ length: 8 }, (_, index) => (value >>> (7 - index)) & 1);
    let ones = 0;
    let transitions = 0;
    let longestZero = 0;
    let longestOne = 0;
    let currentBit = bits[0];
    let currentLength = 0;
    for (let index = 0; index < bits.length; index += 1) {
      const bit = bits[index];
      ones += bit;
      if (index && bit !== bits[index - 1]) transitions += 1;
      if (bit === currentBit) currentLength += 1;
      else {
        if (currentBit) longestOne = Math.max(longestOne, currentLength);
        else longestZero = Math.max(longestZero, currentLength);
        currentBit = bit;
        currentLength = 1;
      }
    }
    if (currentBit) longestOne = Math.max(longestOne, currentLength);
    else longestZero = Math.max(longestZero, currentLength);
    let prefix = 1;
    while (prefix < 8 && bits[prefix] === bits[0]) prefix += 1;
    let suffix = 1;
    while (suffix < 8 && bits[7 - suffix] === bits[7]) suffix += 1;
    return Object.freeze({ ones, transitions, firstBit: bits[0], lastBit: bits[7], prefix, suffix, allSame: transitions === 0, longestZero, longestOne });
  }));

  function toBytes(value) {
    if (value instanceof Uint8Array) return value;
    if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    if (Object.prototype.toString.call(value) === "[object ArrayBuffer]") return new Uint8Array(value);
    throw new TypeError("随机数样本必须是 Uint8Array、TypedArray 或 ArrayBuffer。");
  }

  function erfc(value) {
    const x = Number(value);
    if (!Number.isFinite(x)) return x === Infinity ? 0 : x === -Infinity ? 2 : NaN;
    const z = Math.abs(x);
    const t = 1 / (1 + 0.5 * z);
    const answer = t * Math.exp(-z * z - 1.26551223 + t * (1.00002368 + t * (0.37409196 + t * (0.09678418 + t * (-0.18628806 + t * (0.27886807 + t * (-1.13520398 + t * (1.48851587 + t * (-0.82215223 + t * 0.17087277)))))))));
    return x >= 0 ? Math.max(0, Math.min(1, answer)) : Math.max(1, Math.min(2, 2 - answer));
  }

  function logGamma(value) {
    const coefficients = [676.5203681218851, -1259.1392167224028, 771.32342877765313, -176.61502916214059, 12.507343278686905, -0.13857109526572012, 9.9843695780195716e-6, 1.5056327351493116e-7];
    let z = Number(value);
    if (!Number.isFinite(z) || z <= 0) return NaN;
    if (z < 0.5) return Math.log(Math.PI) - Math.log(Math.sin(Math.PI * z)) - logGamma(1 - z);
    z -= 1;
    let x = 0.99999999999980993;
    for (let index = 0; index < coefficients.length; index += 1) x += coefficients[index] / (z + index + 1);
    const t = z + coefficients.length - 0.5;
    return 0.5 * Math.log(2 * Math.PI) + (z + 0.5) * Math.log(t) - t + Math.log(x);
  }

  // Evaluate x^a exp(-x) / Gamma(a) without subtracting large log-Gamma
  // values near x=a. Stirling's correction is accurate here for a >= 16.
  function gammaLogPrefix(a, x) {
    if (a < 16) return -x + a * Math.log(x) - logGamma(a);
    const d = (x - a) / a;
    let logRatioMinusD;
    if (Math.abs(d) < 0.125) {
      let term = -d * d / 2;
      logRatioMinusD = term;
      for (let n = 3; n <= 40; n += 1) {
        term *= -d * (n - 1) / n;
        logRatioMinusD += term;
        if (Math.abs(term) < Math.abs(logRatioMinusD) * Number.EPSILON) break;
      }
    } else logRatioMinusD = Math.log(x / a) - d;
    const inverse = 1 / a, inverse2 = inverse * inverse;
    const correction = inverse * (1 / 12 + inverse2 * (-1 / 360 + inverse2 * (1 / 1260 + inverse2 * (-1 / 1680 + inverse2 / 1188))));
    return a * logRatioMinusD + 0.5 * Math.log(a / (2 * Math.PI)) - correction;
  }

  function regularizedGammaQ(shape, value) {
    const a = Number(shape), x = Number(value);
    if (!Number.isFinite(a) || !Number.isFinite(x) || a <= 0 || x < 0) return NaN;
    if (x === 0) return 1;
    const logPrefix = gammaLogPrefix(a, x);
    const epsilon = 3e-14, floor = 1e-300;
    // The central series needs O(sqrt(a)) terms, not a fixed 500 terms.
    // This covers 2 GiB / 1-byte blocks while keeping a hard work limit.
    const maximumIterations = Math.min(1_000_000, Math.max(1000, Math.ceil(128 + 12 * Math.sqrt(a))));
    const clamp = value => Number.isFinite(value) ? Math.max(0, Math.min(1, value)) : NaN;
    if (x < a + 1) {
      let ap = a, sum = 1 / a, delta = sum;
      for (let iteration = 1; iteration <= maximumIterations; iteration += 1) {
        ap += 1;
        delta *= x / ap;
        sum += delta;
        if (Math.abs(delta) <= Math.abs(sum) * epsilon) return clamp(1 - sum * Math.exp(logPrefix));
      }
      return NaN; // Never classify an unconverged approximation as a P value.
    }
    const nonzero = value => Math.abs(value) < floor ? (value < 0 ? -floor : floor) : value;
    let b = x + 1 - a, c = 1 / floor, d = 1 / nonzero(b), h = d;
    for (let iteration = 1; iteration <= maximumIterations; iteration += 1) {
      const an = -iteration * (iteration - a);
      b += 2;
      d = 1 / nonzero(an * d + b);
      c = nonzero(b + an / c);
      const delta = d * c;
      h *= delta;
      if (Math.abs(delta - 1) <= epsilon) return clamp(Math.exp(logPrefix) * h);
    }
    return NaN;
  }

  function result(id, name, status, details = {}) {
    if (status === "warning") details = { ...details, calculationError: true, pValue: null, details: `数值计算未完成，本项未判定。${details.details || ""}` };
    return Object.freeze({ id, name, status, ...details });
  }

  function statusFromPValue(pValue, alpha) {
    return !Number.isFinite(pValue) ? "warning" : pValue >= alpha ? "pass" : "fail";
  }

  class RandomAccumulator {
    constructor(options = {}) {
      const blockBytes = Number(options.blockBytes ?? DEFAULT_BLOCK_BYTES);
      if (!Number.isSafeInteger(blockBytes) || blockBytes < 1 || blockBytes > 1_048_576) throw new RangeError("分块频数检验的分块大小无效。");
      this.blockBytes = blockBytes;
      this.byteCounts = new Float64Array(256);
      this.nibbleCounts = new Float64Array(16);
      this.totalBytes = 0;
      this.ones = 0;
      this.runs = 0;
      this.longestZero = 0;
      this.longestOne = 0;
      this.trailingBit = null;
      this.trailingLength = 0;
      this.previousByte = null;
      this.adjacentEqual = 0;
      this.pairCount = 0;
      this.sumX = 0;
      this.sumY = 0;
      this.sumXX = 0;
      this.sumYY = 0;
      this.sumXY = 0;
      this.blockByteCount = 0;
      this.blockOnes = 0;
      this.blockDeviationSum = 0;
      this.blockCount = 0;
      this.finalized = false;
      this.cached = null;
    }

    update(value) {
      if (this.finalized) throw new Error("随机数统计已经完成，不能继续写入样本。");
      const bytes = toBytes(value);
      for (let index = 0; index < bytes.length; index += 1) {
        const byte = bytes[index];
        const meta = BYTE_META[byte];
        this.byteCounts[byte] += 1;
        this.nibbleCounts[byte >>> 4] += 1;
        this.nibbleCounts[byte & 0x0f] += 1;
        this.ones += meta.ones;
        this.longestZero = Math.max(this.longestZero, meta.longestZero);
        this.longestOne = Math.max(this.longestOne, meta.longestOne);
        if (this.trailingBit == null) {
          this.runs += meta.transitions + 1;
          this.trailingBit = meta.lastBit;
          this.trailingLength = meta.suffix;
        } else {
          this.runs += meta.transitions + (this.trailingBit === meta.firstBit ? 0 : 1);
          if (this.trailingBit === meta.firstBit) {
            const combined = this.trailingLength + meta.prefix;
            if (meta.firstBit) this.longestOne = Math.max(this.longestOne, combined);
            else this.longestZero = Math.max(this.longestZero, combined);
          }
          if (meta.allSame && this.trailingBit === meta.firstBit) this.trailingLength += 8;
          else {
            this.trailingBit = meta.lastBit;
            this.trailingLength = meta.suffix;
          }
        }
        if (this.previousByte != null) {
          const previous = this.previousByte;
          this.pairCount += 1;
          this.sumX += previous;
          this.sumY += byte;
          this.sumXX += previous * previous;
          this.sumYY += byte * byte;
          this.sumXY += previous * byte;
          if (previous === byte) this.adjacentEqual += 1;
        }
        this.previousByte = byte;
        this.blockByteCount += 1;
        this.blockOnes += meta.ones;
        if (this.blockByteCount === this.blockBytes) {
          const bits = this.blockBytes * 8;
          const ratio = this.blockOnes / bits;
          this.blockDeviationSum += (ratio - 0.5) ** 2;
          this.blockCount += 1;
          this.blockByteCount = 0;
          this.blockOnes = 0;
        }
      }
      this.totalBytes += bytes.length;
      return this;
    }

    finalize(options = {}) {
      if (this.cached) return this.cached;
      const alpha = Number(options.alpha ?? DEFAULT_ALPHA);
      if (!Number.isFinite(alpha) || alpha <= 0 || alpha >= 1) throw new RangeError("显著性水平必须位于 0 和 1 之间。");
      const totalBytes = this.totalBytes;
      const totalBits = totalBytes * 8;
      const zeros = totalBits - this.ones;
      const oneRatio = totalBits ? this.ones / totalBits : 0;
      const tests = [];
      if (totalBits >= 100) {
        const statistic = Math.abs(this.ones - zeros) / Math.sqrt(totalBits);
        const pValue = erfc(statistic / Math.sqrt(2));
        tests.push(result("monobit", "频数（单比特）", statusFromPValue(pValue, alpha), { pValue, statistic, alpha, details: `0=${zeros.toLocaleString("zh-CN")}，1=${this.ones.toLocaleString("zh-CN")}` }));
      } else tests.push(result("monobit", "频数（单比特）", "insufficient", { alpha, details: "至少需要100比特。" }));

      if (totalBits >= 100) {
        const tau = 2 / Math.sqrt(totalBits);
        if (Math.abs(oneRatio - 0.5) >= tau) {
          tests.push(result("runs", "游程", "fail", { pValue: 0, statistic: this.runs, alpha, details: `频数前置条件未满足：|π-0.5|=${Math.abs(oneRatio - 0.5).toExponential(3)}，阈值=${tau.toExponential(3)}。` }));
        } else {
          const denominator = 2 * Math.sqrt(2 * totalBits) * oneRatio * (1 - oneRatio);
          const expectedRuns = 2 * totalBits * oneRatio * (1 - oneRatio);
          const pValue = erfc(Math.abs(this.runs - expectedRuns) / denominator);
          tests.push(result("runs", "游程", statusFromPValue(pValue, alpha), { pValue, statistic: this.runs, alpha, details: `实际游程=${this.runs.toLocaleString("zh-CN")}，期望≈${expectedRuns.toFixed(2)}` }));
        }
      } else tests.push(result("runs", "游程", "insufficient", { alpha, details: "至少需要100比特。" }));

      const nibbleTotal = totalBytes * 2;
      if (nibbleTotal >= 80) {
        const expected = nibbleTotal / 16;
        let chiSquare = 0;
        for (const count of this.nibbleCounts) chiSquare += ((count - expected) ** 2) / expected;
        const pValue = regularizedGammaQ(7.5, chiSquare / 2);
        tests.push(result("poker4", "扑克（4比特）", statusFromPValue(pValue, alpha), { pValue, statistic: chiSquare, alpha, details: `样本块=${nibbleTotal.toLocaleString("zh-CN")}，自由度=15` }));
      } else tests.push(result("poker4", "扑克（4比特）", "insufficient", { alpha, details: "至少需要40字节。" }));

      if (totalBytes >= 1280) {
        const expected = totalBytes / 256;
        let chiSquare = 0;
        for (const count of this.byteCounts) chiSquare += ((count - expected) ** 2) / expected;
        const pValue = regularizedGammaQ(127.5, chiSquare / 2);
        tests.push(result("byte-frequency", "字节频数", statusFromPValue(pValue, alpha), { pValue, statistic: chiSquare, alpha, details: `样本字节=${totalBytes.toLocaleString("zh-CN")}，每个字节值期望=${expected.toFixed(2)}` }));
      } else tests.push(result("byte-frequency", "字节频数", "insufficient", { alpha, details: "至少需要1280字节。" }));

      if (this.blockCount >= 20) {
        const chiSquare = 4 * this.blockBytes * 8 * this.blockDeviationSum;
        const pValue = regularizedGammaQ(this.blockCount / 2, chiSquare / 2);
        tests.push(result("block-frequency", "分块频数", statusFromPValue(pValue, alpha), { pValue, statistic: chiSquare, alpha, details: `${this.blockCount.toLocaleString("zh-CN")}个完整分块，每块${this.blockBytes}字节；尾部忽略${this.blockByteCount}字节。` }));
      } else tests.push(result("block-frequency", "分块频数", "insufficient", { alpha, details: `至少需要${20 * this.blockBytes}字节。` }));

      let entropy = 0;
      let minimumCount = Infinity;
      let maximumCount = -Infinity;
      let minimumByte = 0;
      let maximumByte = 0;
      if (totalBytes) {
        for (let byte = 0; byte < 256; byte += 1) {
          const count = this.byteCounts[byte];
          if (count > 0) {
            const probability = count / totalBytes;
            entropy -= probability * Math.log2(probability);
          }
          if (count < minimumCount) { minimumCount = count; minimumByte = byte; }
          if (count > maximumCount) { maximumCount = count; maximumByte = byte; }
        }
      } else {
        minimumCount = 0;
        maximumCount = 0;
      }
      let serialCorrelation = null;
      if (this.pairCount > 1) {
        const left = this.pairCount * this.sumXX - this.sumX ** 2;
        const right = this.pairCount * this.sumYY - this.sumY ** 2;
        const denominator = Math.sqrt(Math.max(0, left * right));
        if (denominator > 0) serialCorrelation = (this.pairCount * this.sumXY - this.sumX * this.sumY) / denominator;
      }
      const applicable = tests.filter(test => test.status === "pass" || test.status === "fail").length;
      const failed = tests.filter(test => test.status === "fail").length;
      const insufficient = tests.filter(test => test.status === "insufficient").length;
      const errors = tests.filter(test => test.calculationError).length;
      const summaryStatus = failed ? "fail" : errors ? "warning" : applicable === 0 ? "insufficient" : insufficient ? "warning" : "pass";
      const labels = { pass: "未发现明显统计偏差", warning: "已完成部分筛查，部分检验未完成", fail: "发现统计异常", insufficient: "样本不足，无法执行有效筛查" };
      this.finalized = true;
      this.cached = Object.freeze({
        schema: "offline-crypto-tool.random-screening.v1",
        alpha,
        sample: Object.freeze({ bytes: totalBytes, bits: totalBits, zeros, ones: this.ones, oneRatio }),
        summary: Object.freeze({ status: summaryStatus, label: labels[summaryStatus] + (errors ? "；部分检验数值计算未完成，未判定" : ""), errors, applicable, passed: tests.filter(test => test.status === "pass").length, failed, insufficient }),
        tests: Object.freeze(tests),
        diagnostics: Object.freeze({ entropyBitsPerByte: entropy, serialCorrelation, adjacentEqualRatio: this.pairCount ? this.adjacentEqual / this.pairCount : null, runs: this.runs, longestZeroRun: this.longestZero, longestOneRun: this.longestOne, minimumByteFrequency: minimumCount, minimumByteValue: minimumByte, maximumByteFrequency: maximumCount, maximumByteValue: maximumByte, blockBytes: this.blockBytes, completeBlocks: this.blockCount, remainingBytes: this.blockByteCount }),
        note: "本结果是快速统计筛查，不等同于依据国家标准、行业标准或检测机构流程形成的随机性合格结论。",
      });
      return this.cached;
    }
  }

  function analyzeBytes(value, options = {}) {
    return new RandomAccumulator(options).update(value).finalize(options);
  }

  scope.WorkspaceRandomCore = Object.freeze({ DEFAULT_ALPHA, DEFAULT_BLOCK_BYTES, MAX_FILE_BYTES, MAX_MEMORY_BYTES, toBytes, erfc, regularizedGammaQ, RandomAccumulator, analyzeBytes });
})(globalThis);
