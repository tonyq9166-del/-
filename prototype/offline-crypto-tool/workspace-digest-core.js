((scope) => {
  "use strict";

  const SM3_IV = Object.freeze([
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
  ]);
  const FORGE_HASHES = Object.freeze({
    "MD5": "md5",
    "SHA-1": "sha1",
    "SHA-256": "sha256",
    "SHA-384": "sha384",
    "SHA-512": "sha512",
  });
  const SUPPORTED_ALGORITHMS = Object.freeze(["SM3", "SHA-256", "SHA-384", "SHA-512", "SHA-1", "MD5", "SHA-224", "SHA-512/224", "SHA-512/256", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128-256", "SHAKE256-512", "RIPEMD-160", "BLAKE2s-256", "BLAKE2b-512"]);

  function rotateLeft(value, count) {
    const bits = count & 31;
    if (!bits) return value >>> 0;
    return ((value << bits) | (value >>> (32 - bits))) >>> 0;
  }

  function p0(value) { return (value ^ rotateLeft(value, 9) ^ rotateLeft(value, 17)) >>> 0; }
  function p1(value) { return (value ^ rotateLeft(value, 15) ^ rotateLeft(value, 23)) >>> 0; }
  function ff(x, y, z, round) {
    return round < 16 ? (x ^ y ^ z) >>> 0 : ((x & y) | (x & z) | (y & z)) >>> 0;
  }
  function gg(x, y, z, round) {
    return round < 16 ? (x ^ y ^ z) >>> 0 : ((x & y) | ((~x) & z)) >>> 0;
  }

  function toBytes(value) {
    try {
      if (ArrayBuffer.isView(value)) {
        // Validate the backing store before reading length: detached or
        // out-of-bounds typed arrays otherwise look like valid empty input.
        try { Object.getPrototypeOf(Uint8Array.prototype).values.call(value); }
        catch { Object.getOwnPropertyDescriptor(DataView.prototype, "byteLength").get.call(value); }
        if (value instanceof Uint8Array) return value;
        return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
      }
      // An object's Symbol.toStringTag is not evidence of ArrayBuffer identity.
      Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get.call(value);
      return new Uint8Array(value);
    } catch {
      throw new TypeError("摘要输入必须是有效的 Uint8Array、TypedArray 或 ArrayBuffer，不能使用已转移或越界的数据视图。");
    }
  }

  function bytesToBinary(bytes) {
    let output = "";
    for (let offset = 0; offset < bytes.length; offset += 0x8000) {
      output += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
    }
    return output;
  }

  function bytesToHex(bytes) {
    return [...bytes].map(value => value.toString(16).padStart(2, "0")).join("");
  }

  function bytesToBase64(bytes) {
    if (typeof btoa !== "function") throw new Error("当前运行环境不支持 Base64 编码。");
    return btoa(bytesToBinary(bytes));
  }

  // Trace words are copied in big-endian order before a callback can see them.
  // Observers never receive the live chaining state or a caller-owned block.
  function traceWords(words) {
    const bytes = new Uint8Array(words.length * 4);
    for (let index = 0; index < words.length; index += 1) {
      const word = words[index] >>> 0;
      bytes[index * 4] = word >>> 24; bytes[index * 4 + 1] = word >>> 16;
      bytes[index * 4 + 2] = word >>> 8; bytes[index * 4 + 3] = word;
    }
    return bytes;
  }

  function publishTrace(observer, step) {
    try { observer(step); } catch { /* Learning cannot change a digest result. */ }
  }

  class Sm3Hasher {
    constructor(options) {
      this.state = new Uint32Array(SM3_IV);
      this.buffer = new Uint8Array(0);
      this.totalBytes = 0n;
      this.finalized = false;
      this.output = null;
      this.onStep = typeof options?.onStep === "function" ? options.onStep : null;
      this.traceBlocks = 0;
    }

    clone(options) {
      const copy = new Sm3Hasher(options);
      copy.state = new Uint32Array(this.state);
      copy.buffer = new Uint8Array(this.buffer);
      copy.totalBytes = this.totalBytes;
      copy.finalized = this.finalized;
      copy.output = this.output ? new Uint8Array(this.output) : null;
      // A clone never inherits the caller's operation observer. If explicitly
      // observing a prefix state, do not label its next block as input B0.
      copy.traceBlocks = copy.onStep && !this.onStep ? Number(this.totalBytes / 64n) : this.traceBlocks;
      return copy;
    }

    compress(block, paddingBlock = false) {
      const w = new Uint32Array(68);
      const wPrime = new Uint32Array(64);
      for (let index = 0; index < 16; index += 1) {
        const offset = index * 4;
        w[index] = ((block[offset] << 24) | (block[offset + 1] << 16) | (block[offset + 2] << 8) | block[offset + 3]) >>> 0;
      }
      for (let index = 16; index < 68; index += 1) {
        w[index] = (p1(w[index - 16] ^ w[index - 9] ^ rotateLeft(w[index - 3], 15)) ^ rotateLeft(w[index - 13], 7) ^ w[index - 6]) >>> 0;
      }
      for (let index = 0; index < 64; index += 1) wPrime[index] = (w[index] ^ w[index + 4]) >>> 0;

      const trace = this.onStep !== null && this.traceBlocks === 0;
      if (trace) publishTrace(this.onStep, {
        kind: "sm3-block", blockIndex: 0,
        title: "SM3 首个实际压缩分组与消息扩展",
        formula: "W[j]=P₁(W[j−16] XOR W[j−9] XOR ROTL(W[j−3],15)) XOR ROTL(W[j−13],7) XOR W[j−6]；W′[j]=W[j] XOR W[j+4]；P₁(X)=X XOR ROTL(X,15) XOR ROTL(X,23)",
        principle: "以下值直接来自本次正在执行的 compress；32 位字按大端排列。仅采集首个分组的 64 轮，后续分组继续实际计算，不重算教学副本。",
        values: [{ label: "压缩输入流范围", text: "[0, 64) 字节" }, { label: "分组来源", text: paddingBlock ? "本次实际尾部填充分组（含原消息余量）" : "本次实际输入的完整分组" },
          { label: "实际分组 B₀", bytes: new Uint8Array(block) }, { label: "压缩前链接值 V₀（A..H）", bytes: traceWords(this.state) },
          { label: "W[0..67]（每字 4 字节）", bytes: traceWords(w) }, { label: "W′[0..63]（每字 4 字节）", bytes: traceWords(wPrime) }],
      });

      let lastRoundStep;
      let [a, b, c, d, e, f, g, h] = this.state;
      for (let round = 0; round < 64; round += 1) {
        const before = trace ? traceWords([a, b, c, d, e, f, g, h]) : null;
        const tj = round < 16 ? 0x79cc4519 : 0x7a879d8a;
        const a12 = rotateLeft(a, 12);
        const ss1 = rotateLeft((a12 + e + rotateLeft(tj, round)) >>> 0, 7);
        const ss2 = (ss1 ^ a12) >>> 0;
        const ffValue = ff(a, b, c, round), ggValue = gg(e, f, g, round);
        const tt1 = (ffValue + d + ss2 + wPrime[round]) >>> 0;
        const tt2 = (ggValue + h + ss1 + w[round]) >>> 0;
        d = c;
        c = rotateLeft(b, 9);
        b = a;
        a = tt1;
        h = g;
        g = rotateLeft(f, 19);
        f = e;
        e = p0(tt2);
        if (trace) {
          const step = {
          kind: "sm3-round", blockIndex: 0, round,
          title: `SM3 首分组第 ${round + 1}/64 轮（j=${round}）`,
          formula: "SS1=ROTL((ROTL(A,12)+E+ROTL(Tj,j)) mod 2³²,7)；SS2=SS1 XOR ROTL(A,12)；TT1=(FFj(A,B,C)+D+SS2+W′j) mod 2³²；TT2=(GGj(E,F,G)+H+SS1+Wj) mod 2³²；A′=TT1,B′=A,C′=ROTL(B,9),D′=C,E′=P₀(TT2),F′=E,G′=ROTL(F,19),H′=G",
          principle: `j${round < 16 ? "<16：FFj=GGj=X XOR Y XOR Z，Tj=79CC4519" : "≥16：FFj=(X AND Y) OR (X AND Z) OR (Y AND Z)，GGj=(X AND Y) OR ((NOT X) AND Z)，Tj=7A879D8A"}。P₀(X)=X XOR ROTL(X,9) XOR ROTL(X,17)。轮状态是实际变量的只读副本。`,
          values: [{ label: "轮前 A..H", bytes: before }, { label: "Tj / Wj / W′j / FFj / GGj / SS1 / SS2 / TT1 / TT2（依次每字 4 字节）", bytes: traceWords([tj, w[round], wPrime[round], ffValue, ggValue, ss1, ss2, tt1, tt2]) }, { label: "轮后 A..H", bytes: traceWords([a, b, c, d, e, f, g, h]) }],
          };
          if (round === 63) lastRoundStep = step;
          else publishTrace(this.onStep, step);
        }
      }
      this.state[0] ^= a; this.state[1] ^= b; this.state[2] ^= c; this.state[3] ^= d;
      this.state[4] ^= e; this.state[5] ^= f; this.state[6] ^= g; this.state[7] ^= h;
      if (lastRoundStep) {
        lastRoundStep.formula += "；分组结束：V₁=V₀ XOR (A..H)₆₄";
        lastRoundStep.values.push({ label: "首分组压缩后实际链接值 V₁", bytes: traceWords(this.state) });
        publishTrace(this.onStep, lastRoundStep);
      }
      if (this.onStep) this.traceBlocks += 1;
    }

    update(value) {
      if (this.finalized) throw new Error("摘要已经完成，不能继续写入数据。");
      const bytes = toBytes(value);
      if (!bytes.length) return this;
      this.totalBytes += BigInt(bytes.length);
      let offset = 0;
      if (this.buffer.length) {
        const required = 64 - this.buffer.length;
        if (bytes.length < required) {
          const combined = new Uint8Array(this.buffer.length + bytes.length);
          combined.set(this.buffer);
          combined.set(bytes, this.buffer.length);
          this.buffer = combined;
          return this;
        }
        const block = new Uint8Array(64);
        block.set(this.buffer);
        block.set(bytes.subarray(0, required), this.buffer.length);
        this.compress(block);
        this.buffer = new Uint8Array(0);
        offset = required;
      }
      while (offset + 64 <= bytes.length) {
        this.compress(bytes.subarray(offset, offset + 64));
        offset += 64;
      }
      if (offset < bytes.length) this.buffer = new Uint8Array(bytes.subarray(offset));
      return this;
    }

    digest() {
      if (this.output) return new Uint8Array(this.output);
      const finalLength = this.buffer.length < 56 ? 64 : 128;
      const finalBlocks = new Uint8Array(finalLength);
      finalBlocks.set(this.buffer);
      finalBlocks[this.buffer.length] = 0x80;
      let bitLength = this.totalBytes * 8n;
      for (let index = 0; index < 8; index += 1) {
        finalBlocks[finalLength - 1 - index] = Number(bitLength & 0xffn);
        bitLength >>= 8n;
      }
      for (let offset = 0; offset < finalBlocks.length; offset += 64) this.compress(finalBlocks.subarray(offset, offset + 64), true);
      const output = new Uint8Array(32);
      for (let index = 0; index < this.state.length; index += 1) {
        const value = this.state[index];
        output[index * 4] = value >>> 24;
        output[index * 4 + 1] = value >>> 16;
        output[index * 4 + 2] = value >>> 8;
        output[index * 4 + 3] = value;
      }
      this.finalized = true;
      this.output = output;
      this.buffer = new Uint8Array(0);
      if (this.onStep) publishTrace(this.onStep, {
        kind: "sm3-final",
        title: "SM3 实际填充、链接与最终摘要",
        formula: "M′=M || 80 || 00…00 || BE64(8·len(M))；Vᵢ₊₁=Vᵢ XOR (A..H)₆₄；摘要=BE32(V_final[0]) || … || BE32(V_final[7])",
        principle: "填充字节来自 digest 本次实际处理的尾部块，最终摘要来自同一链接状态。仅首个压缩分组保存内部轮次；省略的是学习明细，不是消息字节或密码计算。",
        values: [{ label: "实际输入总字节数", text: String(this.totalBytes) }, { label: "实际输入总比特数", text: String(this.totalBytes * 8n) },
          { label: "尾部填充分组流范围", text: `[${(this.traceBlocks - finalLength / 64) * 64}, ${this.traceBlocks * 64}) 字节` }, { label: "本次实际尾部填充块（含原消息余量）", bytes: new Uint8Array(finalBlocks) },
          { label: "实际压缩分组总数", text: String(this.traceBlocks) }, { label: "已采集内部轮次的分组数", text: "1" }, { label: "未逐轮展开的后续分组数", text: String(Math.max(0, this.traceBlocks - 1)) },
          { label: "最终链接值 / 摘要", bytes: new Uint8Array(output) }],
      });
      return new Uint8Array(output);
    }
  }

  class ForgeHasher {
    constructor(factory, algorithm, options) { this.md = factory.create(); this.finalized = false; this.output = null; this.algorithm = algorithm; this.onStep = typeof options?.onStep === "function" ? options.onStep : null; this.traceBytes = 0n; }
    update(value) {
      if (this.finalized) throw new Error("摘要已经完成，不能继续写入数据。");
      const bytes = toBytes(value);
      this.md.update(bytesToBinary(bytes), "raw");
      if (this.onStep) this.traceBytes += BigInt(bytes.length);
      return this;
    }
    digest() {
      if (this.output) return new Uint8Array(this.output);
      const binary = this.md.digest().getBytes();
      this.output = Uint8Array.from(binary, character => character.charCodeAt(0));
      this.finalized = true;
      if (this.onStep) publishTrace(this.onStep, { kind: "digest-boundary", title: `${this.algorithm} 实际摘要与内部采集边界`, formula: "R=H(M)", principle: "本次使用现有 Forge 摘要实现；其压缩轮次为库内部实现，未采集填充、扩展字或轮状态，也未另算示例冒充真实执行。", values: [{ label: "实际输入总字节数", text: String(this.traceBytes) }, { label: "本次实际摘要", bytes: new Uint8Array(this.output) }] });
      return new Uint8Array(this.output);
    }
  }

  const SHA256_K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
  const SHA512_K = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
];
  const SHA512_224_INITIAL = [0x8c3d37c819544da2n, 0x73e1996689dcd4d6n, 0x1dfab7ae32ff9c82n, 0x679dd514582f9fcfn, 0x0f6d2b697bd44da8n, 0x77e36f7304c48942n, 0x3f9d85a86a1d36c8n, 0x1112e6ad91d692a1n];
  const SHA512_256_INITIAL = [0x22312194fc2bf72cn, 0x9f555fa3c84c64c2n, 0x2393b86b6f53b151n, 0x963877195940eabdn, 0x96283ee2a88effe3n, 0xbe5e1e2553863992n, 0x2b0199fc2c85b8aan, 0x0eb72ddc81c52ca2n];
  const MASK_64 = (1n << 64n) - 1n;
  const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
  const KECCAK_R = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
  const RIPEMD_R1 = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
  3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
  1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
  4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
  const RIPEMD_R2 = [
  5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
  6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
  15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
  8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
  12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];
  const RIPEMD_S1 = [
  11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
  7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
  11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
  11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
  9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
  const RIPEMD_S2 = [
  8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
  9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
  9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
  15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
  8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];
  const BLAKE2S_IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const BLAKE2_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];
  const BLAKE2B_IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];

  // Observable streaming digests. The observed state is the state producing the
  // returned result, never a second educational replay. Algorithm constants are
  // those already used by app.js; see the digest trace acceptance document.
  const HASH_LENGTHS = Object.freeze({SM3:32,MD5:16,'SHA-1':20,'SHA-224':28,'SHA-256':32,'SHA-384':48,'SHA-512':64,'SHA-512/224':28,'SHA-512/256':32,'SHA3-224':28,'SHA3-256':32,'SHA3-384':48,'SHA3-512':64,'SHAKE128-256':32,'SHAKE256-512':64,'RIPEMD-160':20,'BLAKE2s-256':32,'BLAKE2b-512':64});
  function hashBlockSize(algorithm) {
    if (['SHA-384','SHA-512','SHA-512/224','SHA-512/256','BLAKE2b-512'].includes(algorithm)) return 128;
    if (algorithm === 'SHA3-224') return 144;
    if (algorithm === 'SHA3-256' || algorithm === 'SHAKE256-512') return 136;
    if (algorithm === 'SHA3-384') return 104;
    if (algorithm === 'SHA3-512') return 72;
    if (algorithm === 'SHAKE128-256') return 168;
    return 64;
  }
  const MD5_S = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
  const MD5_K = Array.from({length:64}, (_,i)=>Math.floor(Math.abs(Math.sin(i+1))*2**32)>>>0);
  function wordsBytes(words, width = 4, little = false) {
    const out = new Uint8Array(words.length * width);
    for(let i=0;i<words.length;i++) for(let j=0;j<width;j++) {
      const shift=(little?j:width-1-j)*8;
      out[i*width+j]=width===8?Number((words[i]>>BigInt(shift))&255n):(words[i]>>>shift)&255;
    }
    return out;
  }
  function readWords(block, width = 4, little = false) {
    const out=new Array(block.length/width);
    for(let i=0;i<out.length;i++) {
      let word=width===8?0n:0;
      for(let j=0;j<width;j++) {
        const b=block[i*width+(little?width-1-j:j)];
        word=width===8?(word<<8n)|BigInt(b):((word<<8)|b)>>>0;
      }
      out[i]=word;
    }
    return out;
  }
  function rr32(x,n){return ((x>>>n)|(x<<(32-n)))>>>0;}
  function rr64(x,n){const b=BigInt(n);return ((x>>b)|(x<<(64n-b)))&MASK_64;}
  function rl64(x,n){const b=BigInt(n);return b===0n?x:((x<<b)|(x>>(64n-b)))&MASK_64;}
  function ripemdFunction(r,x,y,z){if(r===0)return (x^y^z)>>>0;if(r===1)return ((x&y)|(~x&z))>>>0;if(r===2)return ((x|~y)^z)>>>0;if(r===3)return ((x&z)|(y&~z))>>>0;return (x^(y|~z))>>>0;}

  class ObservableHasher {
    constructor(algorithm, options) {
      this.algorithm=algorithm; this.blockSize=hashBlockSize(algorithm);
      this.onStep=typeof options?.onStep==='function'?options.onStep:null;
      this.buffer=new Uint8Array(0);this.totalBytes=0n;this.blockCount=0;
      this.output=null;this.finalized=false;
      this.sponge=algorithm.startsWith('SHA3-')||algorithm.startsWith('SHAKE');
      this.blake=algorithm.startsWith('BLAKE2');
      this.wide=['SHA-384','SHA-512','SHA-512/224','SHA-512/256','BLAKE2b-512'].includes(algorithm);
      this.little=['MD5','RIPEMD-160','BLAKE2s-256','BLAKE2b-512'].includes(algorithm)||this.sponge;
      if(this.sponge)this.state=new Array(25).fill(0n);
      else if(algorithm==='MD5')this.state=[0x67452301,0xefcdab89,0x98badcfe,0x10325476];
      else if(['SHA-1','RIPEMD-160'].includes(algorithm))this.state=[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0];
      else if(algorithm==='SHA-224')this.state=[0xc1059ed8,0x367cd507,0x3070dd17,0xf70e5939,0xffc00b31,0x68581511,0x64f98fa7,0xbefa4fa4];
      else if(algorithm==='SHA-256')this.state=[...BLAKE2S_IV];
      else if(algorithm==='SHA-384')this.state=[0xcbbb9d5dc1059ed8n,0x629a292a367cd507n,0x9159015a3070dd17n,0x152fecd8f70e5939n,0x67332667ffc00b31n,0x8eb44a8768581511n,0xdb0c2e0d64f98fa7n,0x47b5481dbefa4fa4n];
      else if(algorithm==='SHA-512/224')this.state=[...SHA512_224_INITIAL];
      else if(algorithm==='SHA-512/256')this.state=[...SHA512_256_INITIAL];
      else if(algorithm==='SHA-512')this.state=[...BLAKE2B_IV];
      else if(algorithm==='BLAKE2s-256'){this.state=[...BLAKE2S_IV];this.state[0]^=0x01010020;}
      else if(algorithm==='BLAKE2b-512'){this.state=[...BLAKE2B_IV];this.state[0]^=0x01010040n;}
      else throw new Error(`当前摘要引擎不支持 ${algorithm}。`);
    }
    // Useful for PBKDF2/HMAC pad states: clones are independent and do not
    // silently inherit a learning operation's observer or replay earlier steps.
    clone(options) {
      const copy=new ObservableHasher(this.algorithm,options);
      copy.state=[...this.state];copy.buffer=new Uint8Array(this.buffer);
      copy.totalBytes=this.totalBytes;copy.blockCount=this.blockCount;
      copy.finalized=this.finalized;copy.output=this.output?new Uint8Array(this.output):null;
      return copy;
    }
    emit(kind,title,formula,principle,values,extra={}) {
      if(this.onStep)publishTrace(this.onStep,{kind,title,formula,principle,values,...extra});
    }
    stateBytes(state=this.state){return wordsBytes(state,this.wide||this.sponge?8:4);}
    update(value) {
      if(this.finalized)throw new Error('摘要已经完成，不能继续写入数据。');
      const bytes=toBytes(value);if(!bytes.length)return this;
      this.totalBytes+=BigInt(bytes.length);let offset=0;
      if(this.buffer.length) {
        const take=Math.min(this.blockSize-this.buffer.length,bytes.length);
        const combined=new Uint8Array(this.buffer.length+take);combined.set(this.buffer);combined.set(bytes.subarray(0,take),this.buffer.length);
        this.buffer=combined;offset=take;
        if(this.buffer.length===this.blockSize&&(!this.blake||offset<bytes.length)){this.compress(this.buffer);this.buffer=new Uint8Array(0);}
      }
      while(offset+this.blockSize<bytes.length||(!this.blake&&offset+this.blockSize===bytes.length)) {
        this.compress(bytes.subarray(offset,offset+this.blockSize));offset+=this.blockSize;
      }
      if(offset<bytes.length){const next=new Uint8Array(this.buffer.length+bytes.length-offset);next.set(this.buffer);next.set(bytes.subarray(offset),this.buffer.length);this.buffer=next;}
      return this;
    }
    compress(block,final=false) {
      const trace=!!this.onStep&&this.blockCount===0;
      if(trace)this.emit('digest-block',`${this.algorithm} 首个实际分组`,'V₁ = Compress(V₀, B₀)',this.sponge?'吸收字节按小端进入 A[x+5y] 的 64 位通道。下面展示本次实际吸收及首个 Keccak-f[1600] 置换。':'仅保存首个实际分组的内部运算。后续分组照常参与同一摘要，不重算教学副本；状态字的显示按大端数值排列。',[
        {label:'实际分组 B₀',bytes:new Uint8Array(block)},{label:'压缩前链接值 V₀',bytes:this.stateBytes()},
        {label:'分组来源',text:final?(this.blake?'本次实际最后分组（零补齐与 final 标志）':'本次实际尾部填充分组'):'本次实际完整输入分组'},
        {label:'输入流范围',text:`[0, ${this.blockSize}) 字节`}
      ],{algorithm:this.algorithm,blockIndex:0});
      if(this.sponge)this.keccak(block,trace);
      else if(this.blake)this.blakeBlock(block,final,trace);
      else if(this.algorithm==='MD5')this.md5(block,trace);
      else if(this.algorithm==='SHA-1')this.sha1(block,trace);
      else if(this.algorithm==='RIPEMD-160')this.ripemd(block,trace);
      else if(this.wide)this.sha512(block,trace);
      else this.sha256(block,trace);
      this.blockCount++;
      if(trace)this.emit('digest-link',`${this.algorithm} 首分组链接结果`,this.blake?'hᵢ ← hᵢ XOR vᵢ XOR vᵢ₊₈':this.sponge?'S ← Keccak-f[1600](S XOR (B₀ || 0ᶜ))':this.algorithm==='RIPEMD-160'?'V₁ ← 上一步列出的左右双路交叉合并结果':'V₁ ← V₀ + 本分组末轮状态（各字模 2ʷ）','此值直接复制自刚完成的实际摘要状态。后续分组继续从此值计算。',[{label:'首分组压缩后实际链接值 V₁',bytes:this.stateBytes()}],{algorithm:this.algorithm,blockIndex:0});
    }
    round(round,before,after,formula,principle,values=[]) {
      this.emit('digest-round',`${this.algorithm} 首分组第 ${round+1} 步`,formula,principle,[{label:'运算前实际状态',bytes:this.stateBytes(before)},...values,{label:'运算后实际状态',bytes:this.stateBytes(after)}],{algorithm:this.algorithm,blockIndex:0,round});
    }
    md5(block,trace) {
      const m=readWords(block,4,true);let [a,b,c,d]=this.state;
      for(let j=0;j<64;j++){
        const before=trace?[a,b,c,d]:null;let f,g;
        if(j<16){f=(b&c)|(~b&d);g=j;}else if(j<32){f=(d&b)|(~d&c);g=(5*j+1)%16;}else if(j<48){f=b^c^d;g=(3*j+5)%16;}else{f=c^(b|~d);g=(7*j)%16;}
        const sum=(a+f+MD5_K[j]+m[g])>>>0;const next=(b+rotateLeft(sum,MD5_S[j]))>>>0;
        a=d;d=c;c=b;b=next;
        if(trace)this.round(j,before,[a,b,c,d],'T=(A+F(B,C,D)+Kⱼ+M[g]) mod 2³²；(A,B,C,D)←(D,B+ROTL(T,sⱼ),B,C) mod 2³²',`第 ${Math.floor(j/16)+1} 组：F=${j<16?'(B AND C) OR (NOT B AND D)':j<32?'(D AND B) OR (NOT D AND C)':j<48?'B XOR C XOR D':'C XOR (B OR NOT D)'}；M 为小端 32 位消息字。`,[{label:'g / sⱼ',text:`${g} / ${MD5_S[j]}`},{label:'F / Kⱼ / M[g] / T',bytes:wordsBytes([f,MD5_K[j],m[g],sum])}]);
      }
      [a,b,c,d].forEach((v,i)=>this.state[i]=(this.state[i]+v)>>>0);
    }
    sha1(block,trace) {
      const w=readWords(block);for(let j=16;j<80;j++)w[j]=rotateLeft(w[j-3]^w[j-8]^w[j-14]^w[j-16],1);
      if(trace)this.emit('digest-schedule','SHA-1 实际消息扩展','Wⱼ=ROTL(Wⱼ₋₃ XOR Wⱼ₋₈ XOR Wⱼ₋₁₄ XOR Wⱼ₋₁₆,1)','前16字来自本分组大端消息字，其余直接来自本次扩展循环。',[{label:'W[0..79]',bytes:wordsBytes(w)}]);
      let [a,b,c,d,e]=this.state;
      for(let j=0;j<80;j++){
        const before=trace?[a,b,c,d,e]:null;
        const f=j<20?((b&c)|(~b&d)):j<40?(b^c^d):j<60?((b&c)|(b&d)|(c&d)):(b^c^d);
        const k=j<20?0x5a827999:j<40?0x6ed9eba1:j<60?0x8f1bbcdc:0xca62c1d6;
        const t=(rotateLeft(a,5)+f+e+k+w[j])>>>0;e=d;d=c;c=rotateLeft(b,30);b=a;a=t;
        if(trace)this.round(j,before,[a,b,c,d,e],'T=(ROTL(A,5)+Fⱼ(B,C,D)+E+Kⱼ+Wⱼ) mod 2³²；(A,B,C,D,E)←(T,A,ROTL(B,30),C,D)',`Fⱼ=${j<20?'(B AND C) OR (NOT B AND D)':j<40||j>=60?'B XOR C XOR D':'(B AND C) OR (B AND D) OR (C AND D)'}。`,[{label:'Fⱼ / Kⱼ / Wⱼ / T',bytes:wordsBytes([f,k,w[j],t])}]);
      }
      [a,b,c,d,e].forEach((v,i)=>this.state[i]=(this.state[i]+v)>>>0);
    }
    sha256(block,trace) {
      const w=readWords(block);
      for(let j=16;j<64;j++){const x=w[j-15],y=w[j-2];w[j]=(w[j-16]+(rr32(x,7)^rr32(x,18)^(x>>>3))+w[j-7]+(rr32(y,17)^rr32(y,19)^(y>>>10)))>>>0;}
      if(trace)this.emit('digest-schedule',`${this.algorithm} 实际消息扩展`,'Wⱼ=(Wⱼ₋₁₆+σ₀(Wⱼ₋₁₅)+Wⱼ₋₇+σ₁(Wⱼ₋₂)) mod 2³²','σ₀(x)=ROTR(x,7) XOR ROTR(x,18) XOR SHR(x,3)；σ₁(x)=ROTR(x,17) XOR ROTR(x,19) XOR SHR(x,10)。',[{label:'W[0..63]',bytes:wordsBytes(w)}]);
      let [a,b,c,d,e,f,g,h]=this.state;
      for(let j=0;j<64;j++){
        const before=trace?[a,b,c,d,e,f,g,h]:null;
        const s1=(rr32(e,6)^rr32(e,11)^rr32(e,25))>>>0,ch=((e&f)^(~e&g))>>>0;
        const t1=(h+s1+ch+SHA256_K[j]+w[j])>>>0;
        const s0=(rr32(a,2)^rr32(a,13)^rr32(a,22))>>>0,maj=((a&b)^(a&c)^(b&c))>>>0,t2=(s0+maj)>>>0;
        h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;
        if(trace)this.round(j,before,[a,b,c,d,e,f,g,h],'T1=H+Σ₁(E)+Ch(E,F,G)+Kⱼ+Wⱼ；T2=Σ₀(A)+Maj(A,B,C)；(A,B,C,D,E,F,G,H)←(T1+T2,A,B,C,D+T1,E,F,G) mod 2³²','Σ₀(x)=ROTR₂(x) XOR ROTR₁₃(x) XOR ROTR₂₂(x)；Σ₁(x)=ROTR₆(x) XOR ROTR₁₁(x) XOR ROTR₂₅(x)；Ch=(E AND F) XOR (NOT E AND G)；Maj=(A AND B) XOR (A AND C) XOR (B AND C)。',[{label:'Σ₀ / Σ₁ / Ch / Maj / Kⱼ / Wⱼ / T1 / T2',bytes:wordsBytes([s0,s1,ch,maj,SHA256_K[j],w[j],t1,t2])}]);
      }
      [a,b,c,d,e,f,g,h].forEach((v,i)=>this.state[i]=(this.state[i]+v)>>>0);
    }
    sha512(block,trace) {
      const w=readWords(block,8);for(let j=16;j<80;j++){const x=w[j-15],y=w[j-2];w[j]=(w[j-16]+(rr64(x,1)^rr64(x,8)^(x>>7n))+w[j-7]+(rr64(y,19)^rr64(y,61)^(y>>6n)))&MASK_64;}
      if(trace)this.emit('digest-schedule',`${this.algorithm} 实际消息扩展`,'Wⱼ=(Wⱼ₋₁₆+σ₀(Wⱼ₋₁₅)+Wⱼ₋₇+σ₁(Wⱼ₋₂)) mod 2⁶⁴','σ₀(x)=ROTR₁(x) XOR ROTR₈(x) XOR SHR₇(x)；σ₁(x)=ROTR₁₉(x) XOR ROTR₆₁(x) XOR SHR₆(x)。',[{label:'W[0..79]（每字8字节）',bytes:wordsBytes(w,8)}]);
      let [a,b,c,d,e,f,g,h]=this.state;
      for(let j=0;j<80;j++){
        const before=trace?[a,b,c,d,e,f,g,h]:null;
        const s1=rr64(e,14)^rr64(e,18)^rr64(e,41),ch=(e&f)^((~e&MASK_64)&g),t1=(h+s1+ch+SHA512_K[j]+w[j])&MASK_64;
        const s0=rr64(a,28)^rr64(a,34)^rr64(a,39),maj=(a&b)^(a&c)^(b&c),t2=(s0+maj)&MASK_64;
        h=g;g=f;f=e;e=(d+t1)&MASK_64;d=c;c=b;b=a;a=(t1+t2)&MASK_64;
        if(trace)this.round(j,before,[a,b,c,d,e,f,g,h],'T1=H+Σ₁(E)+Ch(E,F,G)+Kⱼ+Wⱼ；T2=Σ₀(A)+Maj(A,B,C)；(A,B,C,D,E,F,G,H)←(T1+T2,A,B,C,D+T1,E,F,G) mod 2⁶⁴','Σ₀(x)=ROTR₂₈(x) XOR ROTR₃₄(x) XOR ROTR₃₉(x)；Σ₁(x)=ROTR₁₄(x) XOR ROTR₁₈(x) XOR ROTR₄₁(x)；Ch、Maj 与 SHA-256 相同，但字宽64位。',[{label:'Σ₀ / Σ₁ / Ch / Maj / Kⱼ / Wⱼ / T1 / T2（64位字）',bytes:wordsBytes([s0,s1,ch,maj,SHA512_K[j],w[j],t1,t2],8)}]);
      }
      [a,b,c,d,e,f,g,h].forEach((v,i)=>this.state[i]=(this.state[i]+v)&MASK_64);
    }
    ripemd(block,trace) {
      const x=readWords(block,4,true),kl=[0,0x5a827999,0x6ed9eba1,0x8f1bbcdc,0xa953fd4e],kr=[0x50a28be6,0x5c4dd124,0x6d703ef3,0x7a6d76e9,0];
      let [al,bl,cl,dl,el]=this.state,[ar,br,cr,dr,er]=this.state;
      for(let j=0;j<80;j++){
        const before=trace?[al,bl,cl,dl,el,ar,br,cr,dr,er]:null,r=Math.floor(j/16),fl=ripemdFunction(r,bl,cl,dl),fr=ripemdFunction(4-r,br,cr,dr);
        const tl=(rotateLeft((al+fl+x[RIPEMD_R1[j]]+kl[r])>>>0,RIPEMD_S1[j])+el)>>>0;
        const tr=(rotateLeft((ar+fr+x[RIPEMD_R2[j]]+kr[r])>>>0,RIPEMD_S2[j])+er)>>>0;
        al=el;el=dl;dl=rotateLeft(cl,10);cl=bl;bl=tl;ar=er;er=dr;dr=rotateLeft(cr,10);cr=br;br=tr;
        if(trace)this.round(j,before,[al,bl,cl,dl,el,ar,br,cr,dr,er],'T=(ROTL(A+f(B,C,D)+X[rⱼ]+K,sⱼ)+E) mod 2³²；(A,B,C,D,E)←(E,T,B,ROTL(C,10),D)；左右两路并行执行',`状态依次为左路 A..E、右路 A′..E′；五种 f 依次为 x XOR y XOR z；(x AND y) OR (NOT x AND z)；(x OR NOT y) XOR z；(x AND z) OR (y AND NOT z)；x XOR (y OR NOT z)。本步左路使用第${r+1}种、右路使用第${5-r}种。`,[{label:'左r/s、右r/s',text:`${RIPEMD_R1[j]}/${RIPEMD_S1[j]}，${RIPEMD_R2[j]}/${RIPEMD_S2[j]}`},{label:'左f / 右f / 左K / 右K / 左消息字 / 右消息字 / 左T / 右T',bytes:wordsBytes([fl,fr,kl[r],kr[r],x[RIPEMD_R1[j]],x[RIPEMD_R2[j]],tl,tr])}]);
      }
      const h=this.state,t=(h[1]+cl+dr)>>>0;h[1]=(h[2]+dl+er)>>>0;h[2]=(h[3]+el+ar)>>>0;h[3]=(h[4]+al+br)>>>0;h[4]=(h[0]+bl+cr)>>>0;h[0]=t;
      if(trace)this.emit('digest-combine','RIPEMD-160 双路交叉合并','(h₀,h₁,h₂,h₃,h₄)←(h₁+C_L+D_R,h₂+D_L+E_R,h₃+E_L+A_R,h₄+A_L+B_R,h₀+B_L+C_R) mod 2³²','左右路交叉相加，不是同位置直接相加。',[{label:'实际交叉合并结果',bytes:this.stateBytes()}]);
    }
    blakeBlock(block,last,trace) {
      const wide=this.wide,width=wide?8:4,iv=wide?BLAKE2B_IV:BLAKE2S_IV,m=readWords(block,width,true),v=[...this.state,...iv],count=last?this.totalBytes:BigInt((this.blockCount+1)*this.blockSize);
      if(wide){v[12]^=count&MASK_64;v[13]^=(count>>64n)&MASK_64;if(last)v[14]^=MASK_64;}
      else{v[12]^=Number(count&0xffffffffn);v[13]^=Number((count>>32n)&0xffffffffn);if(last)v[14]^=0xffffffff;}
      if(trace)this.emit('digest-parameters',`${this.algorithm} 计数器与末块标志`,'v ← h || IV；v₁₂ XOR= t_low；v₁₃ XOR= t_high；末块 v₁₄ XOR= 全1','参数字已在初始 h₀ 异或：无密钥、摘要长度32/64字节、fanout=1、depth=1。此处计数器只计真实输入字节，不计末块补零。',[{label:'计数器 t（字节）',text:String(count)},{label:'末块标志',text:String(last)},{label:'小端消息字 m[0..15]（按数值显示）',bytes:wordsBytes(m,width)},{label:'实际初始化 v[0..15]',bytes:wordsBytes(v,width)}]);
      const add=wide?(a,b)=>(a+b)&MASK_64:(a,b)=>(a+b)>>>0,rr=wide?rr64:rr32,rot=wide?[32,24,16,63]:[16,12,8,7];
      const g=(a,b,c,d,x,y,round,slot)=>{
        const before=trace?[v[a],v[b],v[c],v[d]]:null;
        v[a]=add(add(v[a],v[b]),x);v[d]=rr(v[d]^v[a],rot[0]);v[c]=add(v[c],v[d]);v[b]=rr(v[b]^v[c],rot[1]);
        v[a]=add(add(v[a],v[b]),y);v[d]=rr(v[d]^v[a],rot[2]);v[c]=add(v[c],v[d]);v[b]=rr(v[b]^v[c],rot[3]);
        if(trace)this.round(round*8+slot,before,[v[a],v[b],v[c],v[d]],`a=a+b+x；d=ROTR(d XOR a,${rot[0]})；c=c+d；b=ROTR(b XOR c,${rot[1]})；a=a+b+y；d=ROTR(d XOR a,${rot[2]})；c=c+d；b=ROTR(b XOR c,${rot[3]})`,`轮${round+1}，G${slot+1}，实际 v 下标 ${a},${b},${c},${d}；加法模2${wide?'⁶⁴':'³²'}。`,[{label:'本次 G 的 x / y',bytes:wordsBytes([x,y],width)}]);
      };
      for(let r=0;r<(wide?12:10);r++){const s=BLAKE2_SIGMA[r%10];g(0,4,8,12,m[s[0]],m[s[1]],r,0);g(1,5,9,13,m[s[2]],m[s[3]],r,1);g(2,6,10,14,m[s[4]],m[s[5]],r,2);g(3,7,11,15,m[s[6]],m[s[7]],r,3);g(0,5,10,15,m[s[8]],m[s[9]],r,4);g(1,6,11,12,m[s[10]],m[s[11]],r,5);g(2,7,8,13,m[s[12]],m[s[13]],r,6);g(3,4,9,14,m[s[14]],m[s[15]],r,7);}
      for(let i=0;i<8;i++)this.state[i]=wide?(this.state[i]^v[i]^v[i+8]):(this.state[i]^v[i]^v[i+8])>>>0;
    }
    keccak(block,trace) {
      const s=this.state;for(let i=0;i<block.length;i++)s[Math.floor(i/8)]^=BigInt(block[i])<<BigInt((i%8)*8);
      if(trace)this.emit('digest-absorb',`${this.algorithm} 实际吸收`,'A[x+5y] XOR= LE64(本分组对应8字节)','速率之外的容量通道不直接异或消息；每个通道按数值大端显示，输入映射为小端。',[{label:'吸收后 A[0..24]',bytes:this.stateBytes()}]);
      for(let r=0;r<24;r++){
        const c=new Array(5),d=new Array(5);let before=trace?[...s]:null;
        for(let x=0;x<5;x++)c[x]=s[x]^s[x+5]^s[x+10]^s[x+15]^s[x+20];
        for(let x=0;x<5;x++)d[x]=c[(x+4)%5]^rl64(c[(x+1)%5],1);
        for(let x=0;x<5;x++)for(let y=0;y<5;y++)s[x+5*y]=(s[x+5*y]^d[x])&MASK_64;
        if(trace)this.round(r*5,before,s,'C[x]=XOR_y A[x,y]；D[x]=C[x−1] XOR ROTL(C[x+1],1)；A[x,y] XOR= D[x]',`Keccak-f 第${r+1}/24轮 θ（列校正）；x、y下标模5。`,[{label:'C[0..4] / D[0..4]',bytes:wordsBytes([...c,...d],8)}]);
        before=trace?[...s]:null;const rotated=new Array(25);for(let i=0;i<25;i++)rotated[i]=rl64(s[i],KECCAK_R[i]);
        if(trace)this.round(r*5+1,before,rotated,'B[x,y]=ROTL(A[x,y], r[x,y])',`Keccak-f 第${r+1}/24轮 ρ（通道旋转）；固定旋转表按x+5y排列。`,[{label:'r[0..24]',text:KECCAK_R.join(',')}]);
        const b=new Array(25).fill(0n);for(let x=0;x<5;x++)for(let y=0;y<5;y++)b[y+5*((2*x+3*y)%5)]=rotated[x+5*y];
        if(trace)this.round(r*5+2,rotated,b,'B[y, (2x+3y) mod5] ← A[x,y]',`Keccak-f 第${r+1}/24轮 π（位置置换）。`);
        for(let y=0;y<5;y++)for(let x=0;x<5;x++)s[x+5*y]=(b[x+5*y]^((~b[(x+1)%5+5*y]&MASK_64)&b[(x+2)%5+5*y]))&MASK_64;
        if(trace)this.round(r*5+3,b,s,'A[x,y]=B[x,y] XOR ((NOT B[x+1,y]) AND B[x+2,y])',`Keccak-f 第${r+1}/24轮 χ（行非线性变换）。`);
        before=trace?[...s]:null;s[0]^=KECCAK_RC[r];
        if(trace)this.round(r*5+4,before,s,'A[0,0] XOR= RC[round]',`Keccak-f 第${r+1}/24轮 ι（轮常数注入）；其他通道保持本轮χ输出。`,[{label:'本轮 RC',bytes:wordsBytes([KECCAK_RC[r]],8)}]);
      }
    }
    digest() {
      if(this.output)return new Uint8Array(this.output);
      let tail;
      if(this.blake){tail=new Uint8Array(this.blockSize);tail.set(this.buffer);this.compress(tail,true);}
      else if(this.sponge){tail=new Uint8Array(this.blockSize);tail.set(this.buffer);tail[this.buffer.length]^=this.algorithm.startsWith('SHAKE')?0x1f:0x06;tail[tail.length-1]^=0x80;this.compress(tail,true);}
      else {
        const lengthBytes=this.wide?16:8,size=this.buffer.length+1+lengthBytes<=this.blockSize?this.blockSize:2*this.blockSize;
        tail=new Uint8Array(size);tail.set(this.buffer);tail[this.buffer.length]=0x80;
        let bits=this.totalBytes*8n;for(let i=0;i<lengthBytes;i++){tail[this.little?size-lengthBytes+i:size-1-i]=Number(bits&255n);bits>>=8n;}
        for(let at=0;at<size;at+=this.blockSize)this.compress(tail.subarray(at,at+this.blockSize),true);
      }
      const all=wordsBytes(this.state,this.wide||this.sponge?8:4,this.little),output=all.slice(0,HASH_LENGTHS[this.algorithm]);
      this.output=output;this.finalized=true;this.buffer=new Uint8Array(0);
      this.emit('digest-final',`${this.algorithm} 实际填充与最终摘要`,this.blake?'末块补零；t=len(M)；f=全1；摘要=LE(h₀)||…||LE(h₇)':this.sponge?'M′=M || domain || 00…00（最后字节 XOR 80）；摘要=按小端从最终速率区挤出指定字节数':`M′=M || 80 || 00…00 || ${this.little?'LE':'BE'}${this.wide?'128':'64'}(8·len(M))；摘要=${this.little?'LE':'BE'}(V_final) 的前 ${output.length} 字节`,'填充、最后链接值与返回摘要来自同一实际执行。仅首分组展开内部运算，后续分组数量如实列出。'+(this.algorithm.startsWith('SHA-512/')?'SHA-512/t采用专用初始链接值，不能直接截断普通SHA-512。':this.algorithm==='SHA-224'?'SHA-224采用专用初始链接值，不能直接截断SHA-256。':''),[
        {label:'实际输入总字节数',text:String(this.totalBytes)},{label:'实际输入总比特数',text:String(this.totalBytes*8n)},
        {label:'本次实际尾部填充块（含原消息余量）',bytes:new Uint8Array(tail)},
        {label:'实际压缩分组总数',text:String(this.blockCount)},{label:'未逐轮展开的后续分组数',text:String(Math.max(0,this.blockCount-1))},
        {label:'最终实际链接值（数值按大端显示）',bytes:this.stateBytes()},{label:'本次实际摘要',bytes:new Uint8Array(output)}
      ],{algorithm:this.algorithm});
      return new Uint8Array(output);
    }
  }


  function normalizeAlgorithm(value) {
    const text = String(value || "").trim().toUpperCase().replace(/_/g, "-").replace(/^SHA(1|224|256|384|512)(?=$|\/)/, "SHA-$1");
    if (text === "SHA256") return "SHA-256";
    if (text === "SHA384") return "SHA-384";
    if (text === "SHA512") return "SHA-512";
    if (text === "SHA1") return "SHA-1";
    return SUPPORTED_ALGORITHMS.find(name => name.toUpperCase() === text) || text;
  }

  function createHasher(algorithm, forgeScope = scope.forge, options) {
    const normalized = normalizeAlgorithm(algorithm);
    if (normalized === "SM3") return new Sm3Hasher(options);
    if (!SUPPORTED_ALGORITHMS.includes(normalized)) throw new Error(`当前摘要引擎不支持 ${normalized || "所选算法"}。`);
    const factory = forgeScope?.md?.[FORGE_HASHES[normalized]];
    // Preserve the fast existing Forge route when no internal observer or
    // clonable production state was requested. Both routes are vector tested.
    if (typeof options?.onStep !== 'function' && options?.forceObservable !== true && factory?.create) return new ForgeHasher(factory, normalized, options);
    return new ObservableHasher(normalized, options);
  }

  scope.WorkspaceDigestCore = Object.freeze({
    SUPPORTED_ALGORITHMS,
    HASH_LENGTHS,
    hashBlockSize,
    ObservableHasher,
    normalizeAlgorithm,
    createHasher,
    Sm3Hasher,
    bytesToHex,
    bytesToBase64,
    toBytes,
  });
})(globalThis);
