((scope) => {
  "use strict";
  const screening = scope.WorkspaceRandomCore;
  if (!screening) throw new Error("随机数基础统计模块缺失。");
  const MAX_SAMPLE_BITS = 64 * 1024 * 1024;
  // Bound complete calculations. Above these limits return no P value instead
  // of quietly testing a smaller prefix of a user-selected sample.
  const MAX_DFT_BITS = 1024 * 1024;
  const MAX_LINEAR_BLOCKS = 8192;
  // Validated single-template profile; the minimum is an application policy,
  // not a universal minimum imposed by NIST for every template configuration.
  const NON_OVERLAP_BLOCKS = 8, MIN_NON_OVERLAP_BITS = 1000000;
  const MAX_FILE_BYTES = screening.MAX_FILE_BYTES;
  const MAX_MEMORY_BYTES = screening.MAX_MEMORY_BYTES;
  const erfcApprox = screening.erfc, regularizedGammaQ = screening.regularizedGammaQ;
  const NOTE = "28项方法的统计诊断；不代表GB/T 32915-2026或完整NIST测试套件认证。各项实际参数、子项P值及未参与比特单独记录；FFT和线性复杂度完整处理所选范围内的适用样本，超出资源上限明确不执行。";
const RANDOM_TEST_METHODS = [
  { id: "monobit", code: "01", title: "单比特频数检测", desc: "用于检测 0/1 比特数量是否接近均衡，评估整体偏置。" },
  { id: "block-frequency", code: "02", title: "块内频数检测 m=128", desc: "用于检测固定长度子块内 1 的比例是否稳定。" },
  { id: "block-frequency-10000", code: "02-2", title: "块内频数检测 m=10000", desc: "用于在较大分块尺度下检测 1 的比例是否稳定。" },
  { id: "poker", code: "03", title: "扑克检测 m=4", desc: "用于检测 4 比特模式分布是否接近均匀。" },
  { id: "poker-8", code: "03-2", title: "扑克检测 m=8", desc: "用于检测字节级模式分布是否接近均匀。" },
  { id: "runs", code: "04", title: "游程总数检测", desc: "用于检测 0/1 交替变化次数是否符合随机序列期望。" },
  { id: "runs-distribution", code: "04-2", title: "游程分布检测", desc: "用于检测不同长度 0/1 游程的分布是否接近随机序列期望。" },
  { id: "longest-run", code: "05", title: "最长游程检测", desc: "用于检测各分块中最长连续 1 游程长度分布。" },
  { id: "matrix-rank", code: "06", title: "二元矩阵秩检测 32x32", desc: "用于检测固定矩阵块的线性相关性。" },
  { id: "autocorrelation", code: "07", title: "自相关检测 d=1", desc: "用于检测序列与延迟序列之间是否存在明显相关。" },
  { id: "autocorrelation-8", code: "07-2", title: "自相关检测 d=8", desc: "用于检测字节边界间隔上的延迟相关性。" },
  { id: "cusum-forward", code: "08", title: "累加和检测（正向）", desc: "用于检测随机游走路径的最大偏离程度。" },
  { id: "cusum-reverse", code: "09", title: "累加和检测（反向）", desc: "用于从反向序列检测随机游走路径偏离。" },
  { id: "serial-2", code: "10", title: "序列检测 m=2", desc: "用于检测重叠 m 位模式分布，覆盖低阶相邻结构。" },
  { id: "serial-3", code: "11", title: "序列检测 m=3", desc: "用于检测三比特重叠模式分布是否均匀。" },
  { id: "serial-5", code: "12", title: "序列检测 m=5", desc: "用于检测更长重叠模式分布是否均匀。" },
  { id: "non-overlap-template", code: "13", title: "非重叠模板检测 000000001", desc: "用于检测固定非周期模板的出现次数是否异常。" },
  { id: "overlap-template", code: "14", title: "重叠模板检测 111111111", desc: "用于检测连续 1 模板的重叠出现次数是否异常。" },
  { id: "approx-entropy-2", code: "15", title: "近似熵检测 m=2", desc: "用于较短样本的相邻模式熵估计。" },
  { id: "approx-entropy", code: "22", title: "近似熵检测 m=5", desc: "用于比较 m 位与 m+1 位模式频率之间的关系，评估序列复杂度。" },
  { id: "linear-500", code: "24", title: "线性复杂度检测 m=500", desc: "用于检测序列线性复杂度的分布是否符合随机序列期望，评估可预测性。" },
  { id: "linear-1000", code: "25", title: "线性复杂度检测 m=1000", desc: "用于在更长分块尺度下评估序列线性复杂度与预测难度。" },
  { id: "maurer", code: "27", title: "Maurer 通用统计检测 L=7，Q=1280", desc: "用于检测序列的通用统计特性，评估压缩性与信息熵水平。" },
  { id: "dft", code: "28", title: "离散傅里叶检测", desc: "用于检测序列在频域中的特性，识别是否存在明显周期性模式。" },
  { id: "byte-frequency", code: "29", title: "字节频数检测", desc: "用于检测 0x00-0xff 字节取值分布是否接近均匀。" },
  { id: "byte-serial", code: "30", title: "字节相邻相关检测", desc: "用于检测相邻字节之间是否存在明显线性相关。" },
  { id: "random-excursions", code: "31", title: "随机游走检测", desc: "用于检测累加随机游走各状态访问次数的分布。" },
  { id: "random-excursions-variant", code: "32", title: "随机游走变体检测", desc: "用于检测随机游走非零状态的总访问次数是否异常。" },
];

function selectedMethods(ids) {
  const selected = ids ?? RANDOM_TEST_METHODS.map(method => method.id);
  if (!Array.isArray(selected) || !selected.length || selected.length > RANDOM_TEST_METHODS.length) throw new Error("请选择至少一个有效检测方法。");
  const known = new Set(RANDOM_TEST_METHODS.map(method => method.id));
  if (selected.some(id => !known.has(id)) || new Set(selected).size !== selected.length) throw new Error("检测方法无效或重复。");
  return selected.slice();
}

function planSample(byteLength, requested = "all") {
  if (!Number.isSafeInteger(byteLength) || byteLength < 0 || byteLength > MAX_FILE_BYTES) throw new RangeError("输入长度无效或超过2 GiB上限。");
  const total = byteLength * 8;
  const target = requested === "all" ? total : positiveInteger(requested, "检测比特长度", Number.MAX_SAFE_INTEGER);
  if (!Number.isSafeInteger(target) || target < 1) throw new RangeError("检测比特长度无效。");
  const requestedBitLength = Math.min(total, target);
  const limited = requestedBitLength > MAX_SAMPLE_BITS;
  return { byteLength, bitLength: total, configuredBitLength: target, sampleShortfall: target > total, requestedBitLength, usedBitLength: limited ? 0 : requestedBitLength,
    resourceLimited: limited, truncated: requestedBitLength < total,
    resourceNote: limited ? `本次要求检测${requestedBitLength}比特，超过完整检测64 Mi比特上限；所选检测未执行。请在原“检测随机数序列长度”中选择不超过${MAX_SAMPLE_BITS}比特。全量快速统计仅作补充，不替代所选检测。` : "" };
}

function incompleteRows(ids, message) {
  return selectedMethods(ids).map(id => {
    const method = RANDOM_TEST_METHODS.find(item => item.id === id);
    return describeResult(id, 0, { code: method.code, name: method.title, statistic: "-", pValue: null, status: "未完成", message });
  });
}

function buildAnalysis(plan, rows, details = {}) {
  const passCount = rows.filter(row => row.status === "通过").length;
  const incompleteCount = rows.filter(row => row.status === "未完成").length;
  const insufficientCount = rows.filter(row => row.status === "样本不足").length;
  const partialMethodCount = rows.filter(row => row.sampling?.resourceTruncated).length;
  const complete = rows.length > 0 && incompleteCount === 0 && insufficientCount === 0 && !plan.resourceLimited && !plan.sampleShortfall && partialMethodCount === 0;
  return { ...plan, source: details.source || "页面输入", entropy: details.screening?.diagnostics?.entropyBitsPerByte ?? 0,
    rows, passCount, incompleteCount, insufficientCount, partialMethodCount, complete, overall: complete && passCount === rows.length,
    screening: details.screening || null, elapsedMs: details.elapsedMs ?? 0, note: NOTE };
}

function analyzeBytes(value, options = {}) {
  const bytes = screening.toBytes(value);
  if (!bytes.length) throw new Error("请输入或上传待检测随机数数据。");
  if (bytes.length > MAX_MEMORY_BYTES) throw new RangeError("当前输入超过64 MiB，请使用原上传文件入口。");
  const ids = selectedMethods(options.methods), plan = planSample(bytes.length, options.sampleBits ?? "all");
  const stats = screening.analyzeBytes(bytes);
  const rows = plan.resourceLimited ? incompleteRows(ids, plan.resourceNote) : (() => {
    const bits = bitsFromBytes(bytes, plan.usedBitLength);
    return ids.map(id => runRandomTest(id, bits));
  })();
  return buildAnalysis(plan, rows, { source: options.source, screening: stats });
}
function bitsFromBytes(bytes, requestedLength = bytes.length * 8) {
  const length = Math.min(bytes.length * 8, requestedLength);
  if (!Number.isSafeInteger(length) || length < 0 || length > MAX_SAMPLE_BITS) throw new RangeError("完整检测的展开样本超过64 Mi比特资源上限。");
  const bits = new Uint8Array(length);
  for (let offset = 0; offset < length; offset += 1) bits[offset] = (bytes[offset >>> 3] >>> (7 - (offset & 7))) & 1;
  return bits;
}

// Parameter identity is independent of the data-dependent statistic (e.g. J).
// A minimum of several P values is a display summary, never a uniformity input.
function positiveInteger(value, label, maximum) {
  const n = typeof value === 'number' ? value : typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : NaN;
  if (!Number.isSafeInteger(n) || n < 1 || n > maximum) throw new RangeError(`${label}无效：须为1至${maximum}的十进制整数。`);
  return n;
}
function subtestIds(id) {
  if (id.startsWith('serial-')) return ['p1', 'p2'];
  if (id === 'random-excursions') return [-4,-3,-2,-1,1,2,3,4].map(x => `x=${x}`);
  if (id === 'random-excursions-variant') return Array.from({length:19},(_,i)=>i-9).filter(Boolean).map(x=>`x=${x}`);
  return ['p'];
}
function methodParameters(id, n) {
  if (id === 'block-frequency') return {blockBits:128};
  if (id === 'block-frequency-10000') return {blockBits:10000};
  if (id === 'poker' || id === 'poker-8') return {blockBits:id === 'poker' ? 4 : 8};
  if (id.startsWith('serial-')) return {patternBits:Number(id.split('-')[1]),circular:true};
  if (id.startsWith('approx-entropy')) return {patternBits:id.endsWith('-2') ? 2 : 5,circular:true};
  if (id === 'matrix-rank') return {rows:32,columns:32,blockBits:1024};
  if (id === 'longest-run') return {blockBits:n < 6272 ? 8 : n < 750000 ? 128 : 10000};
  if (id === 'overlap-template') return {template:'111111111',blockBits:1032};
  if (id === 'non-overlap-template') return {template:'000000001',blockBits:Math.floor(n/NON_OVERLAP_BLOCKS),blocks:NON_OVERLAP_BLOCKS,minimumBits:MIN_NON_OVERLAP_BITS,profile:'non-overlap-m9-n8-20260918'};
  if (id.startsWith('linear-')) return {blockBits:Number(id.split('-')[1]),maximumBlocks:MAX_LINEAR_BLOCKS,coverage:'all-complete-blocks'};
  if (id === 'maurer') return {L:7,Q:1280,blockBits:7,correction:'nist-800-22r1a-2.9.4'};
  if (id === 'dft') return {maximumBits:MAX_DFT_BITS,transform:'radix2-or-bluestein',coverage:'entire-even-length-sample'};
  if (id.startsWith('autocorrelation')) return {distance:id.endsWith('-8') ? 8 : 1};
  if (id.startsWith('random-excursions')) return {virtualFinalZero:true,minimumCycles:500};
  if (id.startsWith('byte-')) return {blockBits:8};
  if (id === 'runs-distribution') return {maximumRunBucket:6,basis:'existing-diagnostic'};
  return {};
}
function describeResult(id, n, result) {
  const parameters = methodParameters(id, n), completed = ['通过','不通过'].includes(result.status);
  let used = n, resourceTruncated = false;
  if (parameters.blockBits) used = Math.floor(n / parameters.blockBits) * parameters.blockBits;

  if (!completed) used = 0;
  const channels = subtestIds(id).map(key => {
    const value = result.pValues ? result.pValues[key] : key === 'p' ? result.pValue : null;
    const p = completed && Number.isFinite(value) && value >= 0 && value <= 1 ? value : null;
    return {id:key,value:p,status:p === null ? result.status === '样本不足' ? 'insufficient' : 'uncompleted' : p >= 0.01 ? 'pass' : 'fail'};
  });
  return {...result, methodId:id, alpha:0.01, parameters, channels,
    sampling:{inputBits:n,usedBits:used,unusedBits:n-used,resourceTruncated:completed && resourceTruncated,resourceLimited:result.resourceLimited===true},
    pValueMeaning:channels.length > 1 ? 'minimum-for-display-only' : 'single-channel'};
}

function runRandomTest(methodId, bits) {
  const method = RANDOM_TEST_METHODS.find((item) => item.id === methodId);
  const fallback = method || { code: "-", title: methodId };
  try {
    if (!method) throw new Error("检测方法无效。");
    if (!(Array.isArray(bits) || bits instanceof Uint8Array) || bits.length > MAX_SAMPLE_BITS || bits.some(bit => bit !== 0 && bit !== 1)) throw new Error("检测输入必须是0/1比特序列且不超过资源上限。");
    const result =
      methodId === "monobit" ? randomMonobitTest(bits)
      : methodId === "block-frequency" ? randomBlockFrequencyTest(bits, 128)
      : methodId === "block-frequency-10000" ? randomBlockFrequencyTest(bits, 10000)
      : methodId === "poker" ? randomPokerTest(bits, 4)
      : methodId === "poker-8" ? randomPokerTest(bits, 8)
      : methodId === "runs" ? randomRunsTest(bits)
      : methodId === "runs-distribution" ? randomRunsDistributionTest(bits)
      : methodId === "longest-run" ? randomLongestRunTest(bits)
      : methodId === "matrix-rank" ? randomMatrixRankTest(bits)
      : methodId === "autocorrelation" ? randomAutocorrelationTest(bits, 1)
      : methodId === "autocorrelation-8" ? randomAutocorrelationTest(bits, 8)
      : methodId === "cusum-forward" ? randomCumulativeSumsTest(bits, false)
      : methodId === "cusum-reverse" ? randomCumulativeSumsTest(bits, true)
      : methodId === "serial-2" ? randomSerialTest(bits, 2)
      : methodId === "serial-3" ? randomSerialTest(bits, 3)
      : methodId === "serial-5" ? randomSerialTest(bits, 5)
      : methodId === "non-overlap-template" ? randomTemplateTest(bits, [0, 0, 0, 0, 0, 0, 0, 0, 1], false)
      : methodId === "overlap-template" ? randomOverlappingTemplateTest(bits)
      : methodId === "approx-entropy-2" ? randomApproxEntropyTest(bits, 2)
      : methodId === "approx-entropy" ? randomApproxEntropyTest(bits, 5)
      : methodId === "linear-500" ? randomLinearComplexityTest(bits, 500)
      : methodId === "linear-1000" ? randomLinearComplexityTest(bits, 1000)
      : methodId === "maurer" ? randomMaurerTest(bits, 7, 1280)
      : methodId === "dft" ? randomDftTest(bits)
      : methodId === "byte-frequency" ? randomByteFrequencyTest(bits)
      : methodId === "byte-serial" ? randomByteSerialTest(bits)
      : methodId === "random-excursions" ? randomExcursionsTest(bits)
      : methodId === "random-excursions-variant" ? randomExcursionsVariantTest(bits)
      : randomInsufficientResult(bits.length, 1, "暂不支持该检测方法。");
    return describeResult(methodId, bits.length, {code: fallback.code, name: fallback.title, ...result});
  } catch (error) {
    return describeResult(methodId, bits?.length || 0, {
      code: fallback.code,
      name: fallback.title,
      statistic: "-",
      pValue: null,
      status: "未完成",
      message: error.message || "检测计算失败，本项未判定。",
    });
  }
}

function randomInsufficientResult(actual, required, reason = "样本长度不足。") {
  return {
    statistic: `n=${actual}`,
    pValue: null,
    status: "样本不足",
    message: `${reason} 至少需要 ${required} 比特，当前 ${actual} 比特。`,
  };
}

function randomResult(statistic, pValue, message, pValues) {
  const normalizedP = Number.isFinite(pValue) && pValue >= 0 && pValue <= 1 ? pValue : null;
  return {
    statistic,
    ...(pValues ? {pValues:Object.fromEntries(Object.entries(pValues).map(([key,p]) => [key,Number.isFinite(p) && p >= 0 && p <= 1 ? p : null]))} : {}),
    pValue: normalizedP,
    status: normalizedP == null ? "未完成" : normalizedP >= 0.01 ? "通过" : "不通过",
    message,
  };
}

function randomMonobitTest(bits) {
  const n = bits.length;
  if (n < 100) return randomInsufficientResult(n, 100);
  const sum = bits.reduce((total, bit) => total + (bit ? 1 : -1), 0);
  const sobs = Math.abs(sum) / Math.sqrt(n);
  const p = erfcApprox(sobs / Math.SQRT2);
  return randomResult(`S=${sum}, Sobs=${sobs.toFixed(4)}`, p, "0/1 总体频数偏差检测。");
}

function randomBlockFrequencyTest(bits, blockSize) {
  const n = bits.length;
  const blocks = Math.floor(n / blockSize);
  if (blocks < 2) return randomInsufficientResult(n, blockSize * 2);
  let chi = 0;
  for (let block = 0; block < blocks; block += 1) {
    let ones = 0;
    const start = block * blockSize;
    for (let index = 0; index < blockSize; index += 1) ones += bits[start + index];
    const pi = ones / blockSize;
    chi += (pi - 0.5) ** 2;
  }
  const chiSquare = 4 * blockSize * chi;
  const p = regularizedGammaQ(blocks / 2, chiSquare / 2);
  return randomResult(`N=${blocks}, χ²=${chiSquare.toFixed(4)}`, p, "固定分块内 1 比例检测。");
}

function randomPokerTest(bits, patternLength) {
  const n = bits.length;
  const blocks = Math.floor(n / patternLength);
  const patterns = 1 << patternLength;
  if (blocks < 5 * patterns) return randomInsufficientResult(n, 5 * patterns * patternLength);
  const counts = new Array(patterns).fill(0);
  for (let block = 0; block < blocks; block += 1) {
    let value = 0;
    const start = block * patternLength;
    for (let index = 0; index < patternLength; index += 1) value = (value << 1) | bits[start + index];
    counts[value] += 1;
  }
  const sumSquares = counts.reduce((sum, count) => sum + count * count, 0);
  const x = (patterns / blocks) * sumSquares - blocks;
  const p = regularizedGammaQ((patterns - 1) / 2, x / 2);
  return randomResult(`m=${patternLength}, N=${blocks}, X=${x.toFixed(4)}`, p, "m 位模式分布均匀性检测。");
}

function randomRunsTest(bits) {
  const n = bits.length;
  if (n < 100) return randomInsufficientResult(n, 100);
  const ones = bits.reduce((sum, bit) => sum + bit, 0);
  const pi = ones / n;
  if (Math.abs(pi - 0.5) >= 2 / Math.sqrt(n)) {
    return randomResult(`π=${pi.toFixed(6)}`, 0, "频数偏差过大，游程检测前置条件不满足。");
  }
  let runs = 1;
  for (let index = 1; index < n; index += 1) {
    if (bits[index] !== bits[index - 1]) runs += 1;
  }
  const numerator = Math.abs(runs - 2 * n * pi * (1 - pi));
  const denominator = 2 * Math.sqrt(2 * n) * pi * (1 - pi);
  const p = erfcApprox(numerator / denominator);
  return randomResult(`Vn=${runs}, π=${pi.toFixed(6)}`, p, "0/1 游程总数检测。");
}

function randomRunsDistributionTest(bits) {
  const n = bits.length;
  if (n < 1000) return randomInsufficientResult(n, 1000);
  const maxRun = 6;
  const counts0 = new Array(maxRun).fill(0);
  const counts1 = new Array(maxRun).fill(0);
  let index = 0;
  while (index < n) {
    const bit = bits[index];
    let length = 1;
    while (index + length < n && bits[index + length] === bit) length += 1;
    const bucket = Math.min(length, maxRun) - 1;
    if (bit) counts1[bucket] += 1;
    else counts0[bucket] += 1;
    index += length;
  }
  let chi = 0;
  let categories = 0;
  for (let length = 1; length <= maxRun; length += 1) {
    const expected = length < maxRun ? (n - length + 3) / 2 ** (length + 2) : (n - maxRun + 3) / 2 ** (maxRun + 1);
    if (expected < 5) continue;
    chi += ((counts0[length - 1] - expected) ** 2) / expected;
    chi += ((counts1[length - 1] - expected) ** 2) / expected;
    categories += 2;
  }
  if (categories < 2) return randomInsufficientResult(n, 1000, "有效游程分布类别过少。");
  const p = regularizedGammaQ(Math.max(1, categories - 1) / 2, chi / 2);
  return randomResult(`χ²=${chi.toFixed(4)}, 0游程=${counts0.join("/")}, 1游程=${counts1.join("/")}`, p, "0/1 各长度游程分布检测。");
}

function randomCumulativeSumsTest(bits, reverse = false) {
  const source = reverse ? bits.slice().reverse() : bits;
  const n = source.length;
  if (n < 100) return randomInsufficientResult(n, 100);
  let sum = 0;
  let z = 0;
  for (const bit of source) {
    sum += bit ? 1 : -1;
    z = Math.max(z, Math.abs(sum));
  }
  if (!z) return randomResult("z=0", 1, reverse ? "反向累加和路径未发生偏离。" : "正向累加和路径未发生偏离。");
  let p = 1;
  const sqrtN = Math.sqrt(n);
  const lower1 = Math.floor((-n / z + 1) / 4);
  const upper1 = Math.floor((n / z - 1) / 4);
  let sum1 = 0;
  for (let k = lower1; k <= upper1; k += 1) {
    sum1 += normalCdf(((4 * k + 1) * z) / sqrtN) - normalCdf(((4 * k - 1) * z) / sqrtN);
  }
  const lower2 = Math.floor((-n / z - 3) / 4);
  const upper2 = Math.floor((n / z - 1) / 4);
  let sum2 = 0;
  for (let k = lower2; k <= upper2; k += 1) {
    sum2 += normalCdf(((4 * k + 3) * z) / sqrtN) - normalCdf(((4 * k + 1) * z) / sqrtN);
  }
  p = 1 - sum1 + sum2;
  return randomResult(`z=${z}, Sn=${sum}`, p, reverse ? "反向累加和随机游走检测。" : "正向累加和随机游走检测。");
}

function randomSerialTest(bits, m) {
  const n = bits.length;
  if (n < Math.max(100, 20 * (1 << m))) return randomInsufficientResult(n, Math.max(100, 20 * (1 << m)));
  const psiM = serialPsi2(bits, m);
  const psiM1 = serialPsi2(bits, m - 1);
  const psiM2 = serialPsi2(bits, m - 2);
  const delta1 = psiM - psiM1;
  const delta2 = psiM - 2 * psiM1 + psiM2;
  const p1 = regularizedGammaQ(2 ** (m - 2), delta1 / 2);
  const p2 = regularizedGammaQ(2 ** (m - 3), delta2 / 2);
  return randomResult(`m=${m}, Δ1=${delta1.toFixed(4)}, Δ2=${delta2.toFixed(4)}`, Math.min(p1, p2), `重叠 ${m} 位模式序列检测；P1=${p1.toFixed(6)}，P2=${p2.toFixed(6)}。`, {p1,p2});
}

function serialPsi2(bits, m) {
  if (m <= 0) return 0;
  const n = bits.length;
  const patterns = 1 << m;
  const counts = new Array(patterns).fill(0);
  for (let index = 0; index < n; index += 1) {
    let value = 0;
    for (let bit = 0; bit < m; bit += 1) value = (value << 1) | bits[(index + bit) % n];
    counts[value] += 1;
  }
  return (patterns / n) * counts.reduce((sum, count) => sum + count * count, 0) - n;
}

// Exact finite-block probabilities for the number of overlapping 1^9 matches
// in 1032 independent fair bits, grouped as 0,1,2,3,4,>=5. These agree with
// NIST SP 800-22r1a section 3.8 (not the obsolete rounded section 2.8 table).
// Independent finite-state enumeration and fixed expected P values are tested.
const OVERLAP_PROBABILITIES = Object.freeze([
  0.3640910532167274, 0.1856589001062402, 0.13938113045903278,
  0.10057114399877813, 0.07043232634639848, 0.1398654458728226,
]);
function randomOverlappingTemplateTest(bits) {
  const blockSize = 1032;
  // Pearson's six-bin approximation needs an expected count of at least five
  // in each bin. Do not label short inputs as passing from an invalid P value.
  const minimumBlocks = Math.ceil(5 / Math.min(...OVERLAP_PROBABILITIES));
  const blocks = Math.floor(bits.length / blockSize);
  if (blocks < minimumBlocks) return randomInsufficientResult(bits.length, blockSize * minimumBlocks, "重叠模板六类计数的每类期望次数须至少为5；建议使用不少于100万比特。");
  const counts = new Array(6).fill(0);
  for (let block = 0; block < blocks; block++) {
    let run = 0, matches = 0;
    for (let index = block * blockSize; index < (block + 1) * blockSize; index++) {
      run = bits[index] ? run + 1 : 0;
      if (run >= 9) matches++;
    }
    counts[Math.min(5, matches)]++;
  }
  const chi = counts.reduce((sum, count, index) => {
    const expected = blocks * OVERLAP_PROBABILITIES[index];
    return sum + (count - expected) ** 2 / expected;
  }, 0);
  return randomResult(`模板=111111111, M=${blockSize}, N=${blocks}, 频数=[${counts.join(",")}], χ²=${chi.toFixed(4)}`,
    regularizedGammaQ(2.5, chi / 2), `按重叠出现次数0、1、2、3、4、≥5分六类，χ²自由度5。实际使用${blocks * blockSize}比特${bits.length % blockSize ? `，不足整块的${bits.length % blockSize}比特不参与本项` : ""}；建议样本不少于100万比特。`);
}

function randomTemplateTest(bits, template, overlapping) {
  const n = bits.length, m = template.length;
  if (overlapping || m !== 9 || template.some((bit,i)=>bit !== (i===8?1:0)))
    throw new Error('本配置只支持非重叠模板000000001；未套用到其他模板。');
  if (n < MIN_NON_OVERLAP_BITS) return randomInsufficientResult(n, MIN_NON_OVERLAP_BITS,
    '当前非重叠m=9、N=8诊断配置仅对不少于100万比特的样本给出P值；短样本不使用未校准的近似判决。');
  // NIST SP 800-22r1a 2.7.4/2.7.7: N=8, M=floor(n/N).
  // M=1032 belongs to the separate overlapping-template method, not this one.
  const blocks = NON_OVERLAP_BLOCKS, blockSize = Math.floor(n / blocks), counts = [];
  for (let block = 0; block < blocks; block++) {
    const start = block * blockSize, end = start + blockSize;
    let count = 0;
    for (let index = start; index <= end - m;) {
      let matched = true;
      for (let offset = 0; offset < m; offset++) {
        if (bits[index + offset] !== template[offset]) { matched = false; break; }
      }
      if (matched) { count++; index += m; } else index++;
    }
    counts.push(count);
  }
  const mean = (blockSize - m + 1) / 2 ** m;
  const variance = blockSize * (1 / 2 ** m - (2 * m - 1) / 2 ** (2 * m));
  const chi = counts.reduce((sum,count)=>sum+(count-mean)**2/variance,0);
  const p = regularizedGammaQ(blocks / 2, chi / 2), used = blocks * blockSize;
  return {...randomResult(`模板=${template.join('')}, M=${blockSize}, N=${blocks}, χ²=${chi.toFixed(4)}`,p,
    `按8个完整分块计算；实际使用${used}比特，尾部${n-used}比特不参与本项。单模板诊断，不代表全部非周期模板或完整随机性认证。`),
    numeric:{blockBits:blockSize,blocks,counts,mean,variance,chiSquare:chi}};
}

function randomLongestRunTest(bits) {
  const n = bits.length;
  const params =
    n < 128 ? null
    : n < 6272 ? { m: 8, bounds: [1, 2, 3], probabilities: [0.2148, 0.3672, 0.2305, 0.1875] }
    : n < 750000 ? { m: 128, bounds: [4, 5, 6, 7, 8], probabilities: [0.1174, 0.2430, 0.2493, 0.1752, 0.1027, 0.1124] }
    : { m: 10000, bounds: [10, 11, 12, 13, 14, 15], probabilities: [0.0882, 0.2092, 0.2483, 0.1933, 0.1208, 0.0675, 0.0727] };
  if (!params) return randomInsufficientResult(n, 128);
  const blocks = Math.floor(n / params.m);
  if (!blocks) return randomInsufficientResult(n, params.m);
  const counts = new Array(params.probabilities.length).fill(0);
  for (let block = 0; block < blocks; block += 1) {
    let current = 0;
    let longest = 0;
    const start = block * params.m;
    for (let index = 0; index < params.m; index += 1) {
      if (bits[start + index]) {
        current += 1;
        longest = Math.max(longest, current);
      } else {
        current = 0;
      }
    }
    const bucket = longestRunBucket(longest, params.bounds);
    counts[bucket] += 1;
  }
  const chi = counts.reduce((sum, count, index) => {
    const expected = blocks * params.probabilities[index];
    return sum + ((count - expected) ** 2) / expected;
  }, 0);
  const p = regularizedGammaQ((counts.length - 1) / 2, chi / 2);
  return randomResult(`M=${params.m}, N=${blocks}, χ²=${chi.toFixed(4)}`, p, "分块最长连续 1 游程分布检测。");
}

function longestRunBucket(value, bounds) {
  for (let index = 0; index < bounds.length; index += 1) {
    if (value <= bounds[index]) return index;
  }
  return bounds.length;
}

function randomMatrixRankTest(bits) {
  const matrixBits = 32 * 32;
  const blocks = Math.floor(bits.length / matrixBits);
  if (blocks < 38) return randomInsufficientResult(bits.length, matrixBits * 38);
  const counts = [0, 0, 0];
  for (let block = 0; block < blocks; block += 1) {
    const rows = new Array(32).fill(0);
    const start = block * matrixBits;
    for (let row = 0; row < 32; row += 1) {
      let value = 0;
      for (let column = 0; column < 32; column += 1) value = (value << 1) | bits[start + row * 32 + column];
      rows[row] = value >>> 0;
    }
    const rank = binaryMatrixRank32(rows);
    if (rank === 32) counts[0] += 1;
    else if (rank === 31) counts[1] += 1;
    else counts[2] += 1;
  }
  const probabilities = [0.288788095, 0.577576190, 0.133635715];
  const chi = counts.reduce((sum, count, index) => {
    const expected = blocks * probabilities[index];
    return sum + ((count - expected) ** 2) / expected;
  }, 0);
  const p = regularizedGammaQ(1, chi / 2);
  return randomResult(`N=${blocks}, rank32/31/≤30=${counts.join("/")}`, p, "32x32 二元矩阵秩分布检测。");
}

function binaryMatrixRank32(rows) {
  let rank = 0;
  for (let column = 31; column >= 0; column -= 1) {
    let pivot = -1;
    for (let row = rank; row < 32; row += 1) {
      if ((rows[row] >>> column) & 1) {
        pivot = row;
        break;
      }
    }
    if (pivot < 0) continue;
    [rows[rank], rows[pivot]] = [rows[pivot], rows[rank]];
    for (let row = 0; row < 32; row += 1) {
      if (row !== rank && ((rows[row] >>> column) & 1)) rows[row] = (rows[row] ^ rows[rank]) >>> 0;
    }
    rank += 1;
  }
  return rank;
}

function randomAutocorrelationTest(bits, distance) {
  const n = bits.length;
  if (n <= distance + 100) return randomInsufficientResult(n, distance + 101);
  let different = 0;
  for (let index = 0; index < n - distance; index += 1) {
    if (bits[index] ^ bits[index + distance]) different += 1;
  }
  const m = n - distance;
  const statistic = Math.abs(2 * different - m) / Math.sqrt(m);
  const p = erfcApprox(statistic / Math.SQRT2);
  return randomResult(`d=${distance}, A=${different}, Z=${statistic.toFixed(4)}`, p, "延迟自相关检测。");
}

function randomApproxEntropyTest(bits, m) {
  const n = bits.length;
  if (n < Math.max(1000, 20 * (1 << m))) return randomInsufficientResult(n, Math.max(1000, 20 * (1 << m)));
  const phiM = approximateEntropyPhi(bits, m);
  const phiM1 = approximateEntropyPhi(bits, m + 1);
  const apen = phiM - phiM1;
  const chi = 2 * n * (Math.log(2) - apen);
  const p = regularizedGammaQ(1 << (m - 1), chi / 2);
  return randomResult(`m=${m}, ApEn=${apen.toFixed(6)}, χ²=${chi.toFixed(4)}`, p, "相邻模式近似熵检测。");
}

function approximateEntropyPhi(bits, m) {
  const n = bits.length;
  const patterns = 1 << m;
  const counts = new Array(patterns).fill(0);
  for (let index = 0; index < n; index += 1) {
    let value = 0;
    for (let bit = 0; bit < m; bit += 1) value = (value << 1) | bits[(index + bit) % n];
    counts[value] += 1;
  }
  return counts.reduce((sum, count) => {
    if (!count) return sum;
    const p = count / n;
    return sum + p * Math.log(p);
  }, 0);
}

function randomLinearComplexityTest(bits, blockSize) {
  const blocks = Math.floor(bits.length / blockSize);
  if (blocks < 200) return randomInsufficientResult(bits.length, blockSize * 200);
  if (blocks > MAX_LINEAR_BLOCKS) return {statistic:`M=${blockSize}, N=${blocks}`,pValue:null,status:'未完成',resourceLimited:true,
    message:`所选样本包含${blocks}个完整分块，超过本项${MAX_LINEAR_BLOCKS}块上限；未截取前缀或产生P值。`};
  const maxBlocks = blocks;
  const probabilities = [0.010417, 0.03125, 0.125, 0.5, 0.25, 0.0625, 0.020833];
  const counts = new Array(7).fill(0);
  const mean = blockSize / 2 + (9 + (blockSize % 2 === 0 ? -1 : 1)) / 36 - (blockSize / 3 + 2 / 9) / 2 ** blockSize;
  const sign = blockSize % 2 === 0 ? 1 : -1;
  for (let block = 0; block < maxBlocks; block += 1) {
    const segment = bits.slice(block * blockSize, (block + 1) * blockSize);
    const complexity = berlekampMasseyComplexity(segment);
    const t = sign * (complexity - mean) + 2 / 9;
    const bucket = t <= -2.5 ? 0 : t <= -1.5 ? 1 : t <= -0.5 ? 2 : t <= 0.5 ? 3 : t <= 1.5 ? 4 : t <= 2.5 ? 5 : 6;
    counts[bucket] += 1;
  }
  const chi = counts.reduce((sum, count, index) => {
    const expected = maxBlocks * probabilities[index];
    return sum + ((count - expected) ** 2) / expected;
  }, 0);
  const p = regularizedGammaQ(3, chi / 2);
  const tail = bits.length - blocks * blockSize;
  return {...randomResult(`M=${blockSize}, N=${blocks}, χ²=${chi.toFixed(4)}`, p,
    `全部${blocks}个完整分块参与计算；${tail}个不足整块的尾比特不参与本项。建议样本不少于100万比特。`),
    numeric:{blockBits:blockSize,blocks,counts,chiSquare:chi}};
}

function berlekampMasseyComplexity(bits) {
  const n = bits.length;
  const c = new Array(n).fill(0);
  const b = new Array(n).fill(0);
  c[0] = 1;
  b[0] = 1;
  let l = 0;
  let m = -1;
  for (let index = 0; index < n; index += 1) {
    let d = bits[index];
    for (let j = 1; j <= l; j += 1) d ^= c[j] & bits[index - j];
    if (!d) continue;
    const t = c.slice();
    for (let j = 0; j + index - m < n; j += 1) c[j + index - m] ^= b[j];
    if (l <= index / 2) {
      l = index + 1 - l;
      m = index;
      for (let j = 0; j < n; j += 1) b[j] = t[j];
    }
  }
  return l;
}

function randomMaurerTest(bits, l = 7, q = 1280) {
  const n = bits.length;
  const blocks = Math.floor(n / l);
  const k = blocks - q;
  if (n < 904960) return randomInsufficientResult(n, 904960, "Maurer L=7、Q=1280的样本条件不足。");
  const patterns = 1 << l;
  const table = new Array(patterns).fill(0);
  for (let block = 1; block <= q; block += 1) table[maurerPattern(bits, (block - 1) * l, l)] = block;
  let sum = 0;
  for (let block = q + 1; block <= blocks; block += 1) {
    const pattern = maurerPattern(bits, (block - 1) * l, l);
    sum += Math.log2(block - table[pattern]);
    table[pattern] = block;
  }
  const fn = sum / k;
  const expected = 6.1962507;
  const variance = 3.125;
  // NIST SP 800-22r1a, section 2.9.4 (5). Not the different section 3 approximation.
  const correction = 0.7 - 0.8 / l + (4 + 32 / l) * Math.pow(k, -3 / l) / 15;
  const sigma = correction * Math.sqrt(variance / k);
  const p = erfcApprox(Math.abs(fn - expected) / (Math.SQRT2 * sigma));
  return randomResult(`L=${l}, Q=${q}, K=${k}, fn=${fn.toFixed(6)}`, p, `通用统计压缩性检测；标准差修正c=${correction}。`);
}

function maurerPattern(bits, start, length) {
  let value = 0;
  for (let index = 0; index < length; index += 1) value = (value << 1) | bits[start + index];
  return value;
}

function randomDftTest(bits) {
  const n = bits.length;
  if (n < 1024) return randomInsufficientResult(n, 1024);
  if (n > MAX_DFT_BITS) return {statistic:`n=${n}`,pValue:null,status:'未完成',resourceLimited:true,
    message:`完整DFT所选样本超过${MAX_DFT_BITS}比特上限；未截取前缀或补零改变检测长度。`};
  if (n % 2) return {statistic:`n=${n}`,pValue:null,status:'未完成',
    message:'当前DFT诊断采用偶数长度的n/2半谱定义；请选择偶数比特数，未丢弃最后一比特。'};
  const magnitudes = spectralMagnitudes(bits);
  const threshold = Math.sqrt(Math.log(1 / 0.05) * n);
  let count = 0;
  for (const magnitude of magnitudes) if (magnitude < threshold) count++;
  const expected = 0.95 * n / 2;
  const d = (count - expected) / Math.sqrt(n * 0.95 * 0.05 / 4);
  const p = erfcApprox(Math.abs(d) / Math.SQRT2);
  return {...randomResult(`N=${n}, N1=${count}, d=${d.toFixed(4)}`, p,
    `完整${n}比特DFT；前n/2个谱峰用于判定。${(n & (n - 1)) === 0 ? '基2FFT' : 'Bluestein卷积'}只改变计算方式，不改变所选样本或统计长度。`),
    numeric:{sampleBits:n,peaksBelow:count,expectedPeaks:expected,threshold,normalizedDifference:d}};
}

// DFT of the ENTIRE real +/-1 sequence, returning the n/2 magnitudes used by
// the statistical test. Bluestein's internal zero padding is convolution work
// space, not additional sample bits. No substring/prefix substitution is used.
function spectralMagnitudes(bits) {
  const n = bits?.length;
  if (!(bits instanceof Uint8Array || Array.isArray(bits)) || !Number.isSafeInteger(n) ||
      n < 2 || n > MAX_DFT_BITS || n % 2 || bits.some(b => b !== 0 && b !== 1))
    throw new RangeError('DFT需要有界、偶数长度的0/1比特序列。');
  if ((n & (n - 1)) === 0) {
    const re = new Float64Array(n), im = new Float64Array(n);
    for (let i = 0; i < n; i++) re[i] = 2 * bits[i] - 1;
    fftInPlace(re, im);
    return Float64Array.from({length:n/2}, (_, k) => Math.hypot(re[k], im[k]));
  }
  let size = 1;
  while (size < 2 * n - 1) size *= 2;
  const ar = new Float64Array(size), ai = new Float64Array(size);
  const br = new Float64Array(size), bi = new Float64Array(size);
  for (let i = 0; i < n; i++) {
    // i*i is exact below 2^40 at the configured bound. Reducing the angle
    // before sin/cos avoids large-angle precision loss at million-bit lengths.
    const angle = Math.PI * ((i * i) % (2 * n)) / n;
    const c = Math.cos(angle), s = Math.sin(angle), x = 2 * bits[i] - 1;
    ar[i] = x * c; ai[i] = -x * s;
    br[i] = c; bi[i] = s;
    if (i) { br[size - i] = c; bi[size - i] = s; }
  }
  fftInPlace(ar, ai); fftInPlace(br, bi);
  for (let i = 0; i < size; i++) {
    const re = ar[i] * br[i] - ai[i] * bi[i];
    const im = ar[i] * bi[i] + ai[i] * br[i];
    ar[i] = re; ai[i] = -im; // conjugate for inverse FFT
  }
  fftInPlace(ar, ai);
  // Inverse conjugation and final unit-magnitude chirp do not change modulus.
  return Float64Array.from({length:n/2}, (_, k) => Math.hypot(ar[k], ai[k]) / size);
}

function randomByteFrequencyTest(bits) {
  const bytes = bytesFromBits(bits);
  const n = bytes.length;
  if (n < 1280) return randomInsufficientResult(bits.length, 10240);
  const counts = new Array(256).fill(0);
  for (const byte of bytes) counts[byte] += 1;
  const expected = n / 256;
  const chi = counts.reduce((sum, count) => sum + ((count - expected) ** 2) / expected, 0);
  const p = regularizedGammaQ(255 / 2, chi / 2);
  const min = Math.min(...counts);
  const max = Math.max(...counts);
  return randomResult(`N=${n}, χ²=${chi.toFixed(4)}, min/max=${min}/${max}`, p, "字节取值 0x00-0xff 均匀性检测。");
}

function randomByteSerialTest(bits) {
  const bytes = bytesFromBits(bits);
  const n = bytes.length;
  if (n < 128) return randomInsufficientResult(bits.length, 1024);
  let meanA = 0;
  let meanB = 0;
  for (let index = 0; index < n - 1; index += 1) {
    meanA += bytes[index];
    meanB += bytes[index + 1];
  }
  const pairs = n - 1;
  meanA /= pairs;
  meanB /= pairs;
  let numerator = 0;
  let varianceA = 0;
  let varianceB = 0;
  for (let index = 0; index < pairs; index += 1) {
    const a = bytes[index] - meanA;
    const b = bytes[index + 1] - meanB;
    numerator += a * b;
    varianceA += a * a;
    varianceB += b * b;
  }
  if (!(varianceA > 0) || !(varianceB > 0)) return { statistic: `N=${n}，相邻序列方差为0`, pValue: null, status: "未完成", message: "常量字节序列的相关系数未定义，不能据此判定通过；请结合频数等其他检测。" };
  const corr = numerator / Math.sqrt(varianceA * varianceB);
  const z = Math.abs(corr) * Math.sqrt(pairs);
  const p = erfcApprox(z / Math.SQRT2);
  return randomResult(`N=${n}, r=${corr.toFixed(6)}, Z=${z.toFixed(4)}`, p, "相邻字节线性相关性检测。");
}

function randomExcursionsTest(bits) {
  const cycles = randomWalkSummary(bits);
  const j = cycles.count;
  const requiredCycles = Math.max(500, Math.ceil(0.005 * Math.sqrt(bits.length)));
  if (j < requiredCycles) return {...randomInsufficientResult(bits.length, 1000000, `随机游走循环数J=${j}，要求至少${requiredCycles}；不产生可用于批量判决的P值。`), cycles:j};
  let worstP = 1;
  const stateSummaries = [], pValues = {};
  for (let index = 0; index < cycles.states.length; index += 1) {
    const state = cycles.states[index], counts = cycles.buckets[index];
    const probabilities = randomExcursionProbabilities(state);
    const chi = counts.reduce((sum, count, i) => {
      const expected = j * probabilities[i];
      return expected > 0 ? sum + ((count - expected) ** 2) / expected : sum;
    }, 0);
    const p = regularizedGammaQ(5 / 2, chi / 2);
    worstP = Math.min(worstP, p);
    pValues[`x=${state}`] = p;
    stateSummaries.push(`${state}:${p.toFixed(4)}`);
  }
  return randomResult(`J=${j}, minP=${worstP.toFixed(6)}`, worstP, `随机游走状态访问次数检测；${stateSummaries.join("，")}。`, pValues);
}

function randomExcursionsVariantTest(bits) {
  const cycles = randomWalkSummary(bits);
  const j = cycles.count;
  const requiredCycles = Math.max(500, Math.ceil(0.005 * Math.sqrt(bits.length)));
  if (j < requiredCycles) return {...randomInsufficientResult(bits.length, 1000000, `随机游走循环数J=${j}，要求至少${requiredCycles}；不产生可用于批量判决的P值。`), cycles:j};
  let worstP = 1;
  const stateSummaries = [], pValues = {};
  for (let state = -9; state <= 9; state += 1) {
    if (state === 0) continue;
    const count = cycles.visits[state + 9];
    const denominator = Math.sqrt(2 * j * (4 * Math.abs(state) - 2));
    const p = erfcApprox(Math.abs(count - j) / denominator);
    worstP = Math.min(worstP, p);
    pValues[`x=${state}`] = p;
    stateSummaries.push(`${state}:${p.toFixed(4)}`);
  }
  return randomResult(`J=${j}, minP=${worstP.toFixed(6)}`, worstP, `随机游走变体总访问次数检测；${stateSummaries.join("，")}。`, pValues);
}

function bytesFromBits(bits) {
  const length = Math.floor(bits.length / 8);
  const bytes = new Uint8Array(length);
  for (let index = 0; index < length; index += 1) {
    let value = 0;
    for (let bit = 0; bit < 8; bit += 1) value = (value << 1) | bits[index * 8 + bit];
    bytes[index] = value;
  }
  return bytes;
}

function randomWalkSummary(bits) {
  // NIST 2.14/2.15: S-prime has an initial and a final zero. Include the
  // nonzero final excursion once; never invent an extra empty cycle.
  const states = [-4, -3, -2, -1, 1, 2, 3, 4];
  const buckets = states.map(() => new Array(6).fill(0));
  const visits = new Float64Array(19), current = new Float64Array(19);
  let sum = 0, count = 0;
  for (const bit of bits) {
    sum += bit ? 1 : -1;
    if (sum !== 0 && Math.abs(sum) <= 9) current[sum + 9] += 1;
    if (sum === 0) {
      count += 1;
      for (let index = 0; index < states.length; index += 1) buckets[index][Math.min(current[states[index] + 9], 5)] += 1;
      for (let index = 0; index < visits.length; index += 1) visits[index] += current[index];
      current.fill(0);
    }
  }
  if (sum !== 0) {
    count++;
    for (let i = 0; i < states.length; i++) buckets[i][Math.min(current[states[i] + 9], 5)]++;
    for (let i = 0; i < visits.length; i++) visits[i] += current[i];
  }
  return { states, count, buckets, visits };
}

function randomExcursionProbabilities(state) {
  const x = Math.abs(state);
  const p0 = 1 - 1 / (2 * x);
  const probabilities = [p0];
  let total = p0;
  for (let k = 1; k <= 4; k += 1) {
    const p = (1 / (4 * x * x)) * (1 - 1 / (2 * x)) ** (k - 1);
    probabilities.push(p);
    total += p;
  }
  probabilities.push(Math.max(0, 1 - total));
  return probabilities;
}

function normalCdf(value) {
  return 0.5 * erfcApprox(-value / Math.SQRT2);
}

function largestPowerOfTwo(value) {
  let power = 1;
  while (power * 2 <= value) power *= 2;
  return power;
}

function fftInPlace(real, imaginary) {
  const n = real.length;
  for (let i = 1, j = 0; i < n; i += 1) {
    let bit = n >> 1;
    for (; j & bit; bit >>= 1) j ^= bit;
    j ^= bit;
    if (i < j) {
      [real[i], real[j]] = [real[j], real[i]];
      [imaginary[i], imaginary[j]] = [imaginary[j], imaginary[i]];
    }
  }
  for (let length = 2; length <= n; length <<= 1) {
    const angle = (-2 * Math.PI) / length;
    const wLengthReal = Math.cos(angle);
    const wLengthImaginary = Math.sin(angle);
    for (let i = 0; i < n; i += length) {
      let wReal = 1;
      let wImaginary = 0;
      for (let j = 0; j < length / 2; j += 1) {
        const uReal = real[i + j];
        const uImaginary = imaginary[i + j];
        const vReal = real[i + j + length / 2] * wReal - imaginary[i + j + length / 2] * wImaginary;
        const vImaginary = real[i + j + length / 2] * wImaginary + imaginary[i + j + length / 2] * wReal;
        real[i + j] = uReal + vReal;
        imaginary[i + j] = uImaginary + vImaginary;
        real[i + j + length / 2] = uReal - vReal;
        imaginary[i + j + length / 2] = uImaginary - vImaginary;
        const nextReal = wReal * wLengthReal - wImaginary * wLengthImaginary;
        wImaginary = wReal * wLengthImaginary + wImaginary * wLengthReal;
        wReal = nextReal;
      }
    }
  }
}


scope.WorkspaceRandomFullCore = Object.freeze({
  MAX_SAMPLE_BITS, MAX_FILE_BYTES, MAX_MEMORY_BYTES, MAX_DFT_BITS, MAX_LINEAR_BLOCKS, NOTE,
  METHODS: Object.freeze(RANDOM_TEST_METHODS.map(method => Object.freeze(method))),
  selectedMethods, planSample, bitsFromBytes, runRandomTest, incompleteRows, buildAnalysis, analyzeBytes,
  positiveInteger, subtestIds, methodParameters, spectralMagnitudes
});
})(globalThis);