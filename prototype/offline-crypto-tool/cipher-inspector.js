/* CipherInspector: bounded, local-only observations, not ciphertext identification.
 * Primary sources (reviewed 2026-09-10):
 * NIST SP 800-38A (2001), 6.1: ECB maps equal plaintext blocks to equal
 * ciphertext blocks under the same key. The converse is not an identification test.
 * https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf
 * NIST SP 800-22 Rev.1a (2010): statistical tests do not replace cryptanalysis.
 * https://csrc.nist.gov/pubs/sp/800/22/r1/upd1/final
 * Format markers only, not complete validation or encryption metadata:
 * https://github.com/openssl/openssl/blob/master/apps/enc.c ("Salted__")
 * https://datatracker.ietf.org/doc/html/rfc1952 (2.3.1, gzip fixed header)
 * https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT (4.3.7, 4.3.16)
 * https://www.w3.org/TR/png-3/#5PNG-file-signature
 * https://www.w3.org/Graphics/JPEG/itu-t81.pdf (Annex B, marker syntax)
 */
(function (scope) {
  "use strict";

  const MAX_BYTES = 1024 * 1024;
  const MAX_GROUPS = 8;
  const MAX_OFFSETS = 8;
  const SMALL_SAMPLE_BYTES = 1024; // Conservative UI warning, not a NIST threshold.
  const FORMAT_LIMITATIONS = [
    "仅匹配输入起始处的格式标记或固定头；未校验完整结构、校验和或内容，标记也可能被伪造。",
    "格式线索不证明数据已加密，也不确定内部的密码算法、模式、密钥长度或参数。",
  ];
  // The intrinsic tag supports genuine Uint8Array views from another realm,
  // without accepting plain objects that merely spoof Symbol.toStringTag.
  const typedArrayTag = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), Symbol.toStringTag).get;

  function inputBytes(value) {
    if (!ArrayBuffer.isView(value) || typedArrayTag.call(value) !== "Uint8Array") {
      throw new TypeError("密文线索分析只接受 Uint8Array 字节数组。");
    }
    if (value.byteLength === 0) throw new RangeError("请输入至少 1 字节，不能分析空数据。");
    if (value.byteLength > MAX_BYTES) throw new RangeError("单次分析最多 1 MiB（1048576 字节）。");
    // Work on this view only; a caller's larger backing buffer is out of scope.
    return new Uint8Array(value);
  }

  function entropy(bytes) {
    const counts = new Uint32Array(256);
    for (const byte of bytes) counts[byte]++;
    let result = 0;
    for (const count of counts) {
      if (!count) continue;
      const probability = count / bytes.length; // Empirical frequency, not an identification confidence.
      result -= probability * Math.log2(probability);
    }
    return Math.min(8, Math.max(0, result));
  }

  function blockPattern(bytes, size) {
    const fullBlockCount = Math.floor(bytes.length / size);
    const blocks = new Map();
    for (let index = 0; index < fullBlockCount; index++) {
      const offset = index * size;
      // Exact binary string equality; no hash collisions or probabilistic counts.
      let key = "";
      for (let part = 0; part < size; part++) key += String.fromCharCode(bytes[offset + part]);
      const previous = blocks.get(key);
      if (previous) {
        previous.occurrences++;
        if (!previous.byteOffsets) previous.byteOffsets = [previous.firstOffset];
        if (previous.byteOffsets.length < MAX_OFFSETS) previous.byteOffsets.push(offset);
      } else blocks.set(key, { occurrences: 1, firstOffset: offset, byteOffsets: null });
    }
    let repeatedBlockKindCount = 0;
    let duplicateBlockCount = 0;
    const topGroups = [];
    for (const block of blocks.values()) {
      if (block.occurrences < 2) continue;
      repeatedBlockKindCount++;
      duplicateBlockCount += block.occurrences - 1;
      // At most eight records are retained for presentation, not an unbounded sort.
      const before = topGroups.findIndex((other) => block.occurrences > other.occurrences
        || (block.occurrences === other.occurrences && block.firstOffset < other.firstOffset));
      topGroups.splice(before < 0 ? topGroups.length : before, 0, block);
      if (topGroups.length > MAX_GROUPS) topGroups.pop();
    }
    return {
      blockSizeBytes: size,
      alignmentOffsetBytes: 0,
      fullBlockCount,
      trailingByteCount: bytes.length % size,
      distinctBlockCount: blocks.size,
      repeatedBlockKindCount,
      duplicateBlockCount,
      repeatedGroups: topGroups.map((block) => ({
        occurrences: block.occurrences,
        byteOffsets: block.byteOffsets.slice(),
        omittedOffsets: block.occurrences - block.byteOffsets.length,
      })),
      omittedGroups: repeatedBlockKindCount - topGroups.length,
    };
  }

  function startsWith(bytes, signature) {
    return bytes.length >= signature.length && signature.every((byte, index) => bytes[index] === byte);
  }

  function formatClues(bytes) {
    const clues = [];
    function add(id, label, evidence, extra = []) {
      clues.push({ id, label, offsetBytes: 0, evidence, limitations: [...FORMAT_LIMITATIONS, ...extra] });
    }
    if (startsWith(bytes, [0x53, 0x61, 0x6c, 0x74, 0x65, 0x64, 0x5f, 0x5f])) {
      add("openssl-salted", "OpenSSL enc Salted__ 格式标记", "起始 8 字节严格匹配 ASCII Salted__。",
        ["此标记不携带具体算法或 KDF 参数；未假定 salt 长度、未解析后续字段，也不能确认这是完整可解密的容器。"]);
    }
    if (bytes.length >= 10 && startsWith(bytes, [0x1f, 0x8b, 0x08]) && (bytes[3] & 0xe0) === 0) {
      add("gzip", "gzip 固定头线索", "起始标记为 1F 8B，压缩方法为 08，10 字节固定头存在且保留标志位为零。",
        ["未展开压缩数据、未校验 CRC32/ISIZE，也未验证可选头部字段。"]);
    }
    if (bytes.length >= 30 && startsWith(bytes, [0x50, 0x4b, 0x03, 0x04])) {
      const nameLength = bytes[26] | (bytes[27] << 8);
      const extraLength = bytes[28] | (bytes[29] << 8);
      if (30 + nameLength + extraLength <= bytes.length) {
        add("zip-local", "ZIP 本地文件头线索", "起始标记为 50 4B 03 04，固定头及其声明的文件名/扩展字段未越界。",
          ["未解析中央目录、条目或加密标志；不能由 ZIP 标记认定文件被加密。"]);
      }
    }
    if (bytes.length >= 22 && startsWith(bytes, [0x50, 0x4b, 0x05, 0x06])) {
      const commentLength = bytes[20] | (bytes[21] << 8);
      if (22 + commentLength <= bytes.length) {
        add("zip-eocd", "ZIP 目录结束记录线索", "起始标记为 50 4B 05 06，22 字节固定记录及声明的注释未越界。",
          ["这也可能是空 ZIP 或一段目录记录；未确认完整归档及其条目。"]);
      }
    }
    if (startsWith(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
      add("png", "PNG 文件签名线索", "起始 8 字节严格匹配 PNG 签名 89 50 4E 47 0D 0A 1A 0A。",
        ["未验证 IHDR/IEND、图像数据或分块 CRC；只有签名不代表完整有效图片。"]);
    }
    // Do not treat two bytes FF D8, arbitrary FF D8 FF xx, or truncated
    // marker segments as a JPEG finding. Require SOI plus a recognized,
    // length-bearing first marker whose complete segment fits the sample.
    if (bytes.length >= 6 && startsWith(bytes, [0xff, 0xd8, 0xff])) {
      const marker = bytes[3];
      const firstMarkers = [0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xdb, 0xdd, 0xde, 0xdf, 0xfe];
      const recognized = firstMarkers.includes(marker) || (marker >= 0xe0 && marker <= 0xef);
      const segmentLength = (bytes[4] << 8) | bytes[5];
      if (recognized && segmentLength >= 2 && 4 + segmentLength <= bytes.length) {
        add("jpeg", "JPEG SOI 与首段标记线索", "起始为 FF D8（SOI），后接已知 JPEG 标记，首段声明长度未越界。",
          ["未验证首段参数、帧、扫描数据或 EOI；不覆盖所有合法 JPEG 变体，不等于图片解码成功。"]);
      }
    }
    return clues;
  }

  function analyze(value) {
    const bytes = inputBytes(value);
    const blockPatterns = [blockPattern(bytes, 8), blockPattern(bytes, 16)];
    const formats = formatClues(bytes);
    const repeated = blockPatterns.filter((pattern) => pattern.repeatedBlockKindCount > 0);
    const candidates = repeated.length ? [{
      id: "ecb-compatible",
      label: "ECB 相容重复模式（仅候选）",
      reasons: repeated.map((pattern) => "从偏移 0 按 " + pattern.blockSizeBytes + " 字节分块，发现 " + pattern.repeatedBlockKindCount + " 类重复完整块，首个以外合计 " + pattern.duplicateBlockCount + " 次重复。"),
      limitations: [
        "只有在这些块确属同一密钥、同一分组边界下的密文时，重复块才与 ECB 特性相容；不能据此确认 ECB。",
        "明文、填充、固定结构、压缩/图片内容和复制的数据片段也会重复；格式头会参与本次统计。",
        "8/16 字节只是检测窗口，不是已确定的算法分组大小；不能据此区分 AES、SM4 或其他算法。",
        "单个样本不能确定 IV/Nonce 重用、密钥恢复、解密可行性或安全合规状态。",
      ],
    }] : [];
    const limitations = [
      "裸字节通常不携带算法标识；长度、8/16 字节对齐和样本熵不足以确定 AES/SM4 或 CBC/CTR/GCM 等模式。",
      "这里的 Shannon 样本熵只描述本样本的单字节频率，不是最小熵、随机源认证、密码强度或算法识别概率。",
      "高样本熵也可能来自压缩或有规律的等频字节；低样本熵也不能证明未加密、已泄露密钥或能够解密。",
      "只检查从输入偏移 0 开始、不重叠的 8/16 字节完整块；不剥离文件头、不扫描其他对齐位置，末尾不足一块的字节不参与重复块比较。",
      "未发现重复块不能排除 ECB；没有格式线索也不代表没有封装。ASN.1/DER 没有本模块采用的强固定 magic，需使用结构解析器确认。",
      "所有块计数覆盖整个输入；仅展示重复次数最多的 8 组（并列按首次出现位置），每组最多展示 8 个零基字节偏移，不回显原始块。",
    ];
    if (bytes.length < SMALL_SAMPLE_BYTES) {
      limitations.push("小样本警告：只有 " + bytes.length + " 字节，经验熵受样本量和取样方式显著影响；本模块将少于 " + SMALL_SAMPLE_BYTES + " 字节作为保守提示阈值，不是标准合格界线。");
    }
    if (bytes.length < 256) {
      limitations.push("本样本的经验熵上限为 log2(" + bytes.length + ") ≈ " + Math.log2(bytes.length).toFixed(4) + " bit/byte，不能要求短样本接近 8 bit/byte。");
    }
    const hasClues = formats.length > 0 || repeated.length > 0;
    return {
      status: hasClues ? "clues" : "insufficient",
      summary: hasClues
        ? "发现 " + formats.length + " 项格式标记线索、" + repeated.length + " 种窗口尺寸的重复块线索；仍不能确认密码算法或模式。"
        : "当前样本没有发现所检查的强格式标记或对齐重复块；信息不足，不能确认密码算法或模式。",
      byteLength: bytes.length,
      entropyBitsPerByte: entropy(bytes),
      blockPatterns,
      formatClues: formats,
      candidates,
      limitations,
    };
  }

  scope.CipherInspector = Object.freeze({
    analyze,
    limits: Object.freeze({ maxBytes: MAX_BYTES, maxGroups: MAX_GROUPS, maxOffsets: MAX_OFFSETS, smallSampleWarningBelowBytes: SMALL_SAMPLE_BYTES }),
  });
})(typeof window === "undefined" ? globalThis : window);

