((scope) => {
  "use strict";

  const MAX_BYTES = 64 * 1024 * 1024;
  const MAX_NODES = 100_000;
  const MAX_DEPTH = 128;
  const UNIVERSAL_NAMES = Object.freeze({
    0: "EOC", 1: "BOOLEAN", 2: "INTEGER", 3: "BIT STRING", 4: "OCTET STRING", 5: "NULL", 6: "OBJECT IDENTIFIER", 7: "ObjectDescriptor", 8: "EXTERNAL", 9: "REAL", 10: "ENUMERATED", 12: "UTF8String", 13: "RELATIVE-OID", 16: "SEQUENCE", 17: "SET", 18: "NumericString", 19: "PrintableString", 20: "T61String", 21: "VideotexString", 22: "IA5String", 23: "UTCTime", 24: "GeneralizedTime", 25: "GraphicString", 26: "VisibleString", 27: "GeneralString", 28: "UniversalString", 30: "BMPString",
  });
  const CLASS_NAMES = Object.freeze(["UNIVERSAL", "APPLICATION", "CONTEXT", "PRIVATE"]);

  function codedError(message, code, offset = null) {
    const error = new Error(message);
    error.code = code;
    if (offset != null) error.offset = offset;
    return error;
  }

  function toBytes(value) {
    if (value instanceof Uint8Array) return value;
    if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    // Brand-check buffers; a forged Symbol.toStringTag is not binary input.
    try {
      Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get.call(value);
      return new Uint8Array(value);
    } catch {}
    throw new TypeError("ASN.1输入必须是Uint8Array、TypedArray或ArrayBuffer。");
  }

  function readTag(bytes, offset, limit) {
    if (offset >= limit) throw codedError("ASN.1标签被截断。", "TRUNCATED_TAG", offset);
    const first = bytes[offset];
    const tagClass = first >>> 6;
    const constructed = Boolean(first & 0x20);
    let tagNumber = first & 0x1f;
    let cursor = offset + 1;
    if (tagNumber === 0x1f) {
      tagNumber = 0;
      let count = 0;
      let octet;
      do {
        if (cursor >= limit) throw codedError("高标签号被截断。", "TRUNCATED_HIGH_TAG", cursor);
        octet = bytes[cursor++];
        if (count === 0 && (octet & 0x7f) === 0) throw codedError("高标签号使用了非最短编码。", "NON_MINIMAL_TAG", offset);
        if (tagNumber > 0x1fffffff) throw codedError("标签号过大。", "TAG_TOO_LARGE", offset);
        tagNumber = tagNumber * 128 + (octet & 0x7f);
        count += 1;
        if (count > 6) throw codedError("高标签号编码过长。", "TAG_TOO_LONG", offset);
      } while (octet & 0x80);
      if (tagNumber < 31) throw codedError("小于31的标签号不能使用高标签号编码。", "NON_MINIMAL_TAG", offset);
    }
    return { tagClass, constructed, tagNumber, bytesRead: cursor - offset };
  }

  function readLength(bytes, offset, limit) {
    if (offset >= limit) throw codedError("ASN.1长度被截断。", "TRUNCATED_LENGTH", offset);
    const first = bytes[offset];
    if (first < 0x80) return { length: first, bytesRead: 1 };
    if (first === 0x80) throw codedError("当前大树索引不处理不定长BER，请先转换为定长DER。", "INDEFINITE_LENGTH", offset);
    const count = first & 0x7f;
    if (count === 0 || count > 6) throw codedError("ASN.1长度字段过长。", "LENGTH_TOO_LONG", offset);
    if (offset + 1 + count > limit) throw codedError("ASN.1长长度字段被截断。", "TRUNCATED_LENGTH", offset);
    if (bytes[offset + 1] === 0) throw codedError("ASN.1长度使用了非最短编码。", "NON_MINIMAL_LENGTH", offset);
    let length = 0;
    for (let index = 0; index < count; index += 1) {
      length = length * 256 + bytes[offset + 1 + index];
      if (!Number.isSafeInteger(length)) throw codedError("ASN.1内容长度超过安全整数范围。", "LENGTH_OVERFLOW", offset);
    }
    if (length < 0x80) throw codedError("ASN.1长长度使用了非最短编码。", "NON_MINIMAL_LENGTH", offset);
    return { length, bytesRead: 1 + count };
  }

  function bytesToHex(bytes, maximum = 20) {
    const limit = Math.min(bytes.length, maximum);
    let text = "";
    for (let index = 0; index < limit; index += 1) text += bytes[index].toString(16).padStart(2, "0");
    return bytes.length > maximum ? `${text}…` : text;
  }

  function decodeOid(bytes) {
    if (!bytes.length) return "OID为空";
    // Bounded display, not an ASN.1-wide maximum. BigInt avoids rounding valid
    // subidentifiers above 2^53 while still bounding work/output on large values.
    if (bytes.length > 4096) return "OID超过4096字节展示预算";
    const values = []; let value = 0n, initial = true;
    for (const octet of bytes) {
      if (initial && octet === 128) return "OID非最短编码";
      value = value * 128n + BigInt(octet & 127);
      if (value >= (1n << 128n)) return "OID分量超过128位展示预算";
      initial = !(octet & 128);
      if (initial) { values.push(value); value = 0n; }
    }
    if (!initial) return "OID被截断";
    const head = values.shift(), first = head < 40n ? 0n : head < 80n ? 1n : 2n;
    return [first, head - first * 40n, ...values].join(".");
  }

  function textPreview(bytes, tagNumber) {
    if (![12, 18, 19, 20, 22, 23, 24, 26, 27, 28, 30].includes(tagNumber)) return { text: "", previewNote: "" };
    const end = Math.min(bytes.length, 160), truncated = end < bytes.length;
    if ([20, 27].includes(tagNumber)) return { text: "", previewNote: "此字符串字符集未解码，保留十六进制" };
    let text = "";
    try {
      if (tagNumber === 12) {
        // Streaming mode holds back an incomplete final character introduced
        // solely by the preview boundary. Bad bytes within the prefix still fail.
        text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, end), { stream: truncated });
      } else if (tagNumber === 30 || tagNumber === 28) {
        const width = tagNumber === 30 ? 2 : 4;
        if (bytes.length % width) throw Error();
        for (let i = 0; i + width <= end; i += width) {
          let cp = 0; for (let j = 0; j < width; j++) cp = cp * 256 + bytes[i + j];
          if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) throw Error();
          text += String.fromCodePoint(cp);
        }
      } else {
        const slice = bytes.subarray(0, end);
        if (slice.some(b => b > 127)) throw Error();
        text = String.fromCharCode(...slice);
        if (tagNumber === 18 && !/^[0-9 ]*$/.test(text)) throw Error();
        if (tagNumber === 19 && !/^[A-Za-z0-9 '()+,\-./:=?]*$/.test(text)) throw Error();
        if (tagNumber === 26 && !/^[\x20-\x7e]*$/.test(text)) throw Error();
      }
      return { text, previewNote: truncated ? "仅前160字节内完整字符；后续字符未检查" : "" };
    } catch { return { text: "", previewNote: "字符编码无效，保留十六进制；未替换原字符" }; }
  }

  function previewLabel(node) {
    if (node.oid) return node.oid;
    if (!node.text && !node.previewNote) return "";
    // Use an escaped representation in existing UI slots. Keep node.text exact
    // for search/export, including whitespace, NUL and leading U+FEFF.
    const shown = JSON.stringify(node.text || "").replace(/[\u007f-\u009f\ufeff\u202a-\u202e\u2066-\u2069]/g,
      ch => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
    return shown + (node.previewNote ? `（${node.previewNote}）` : "");
  }

  function budget(value, fallback, maximum, label) {
    const n = value === undefined ? fallback : value;
    if (!Number.isSafeInteger(n) || n < 1 || n > maximum) throw new RangeError(`${label}须为1至${maximum}的整数。`);
    return n;
  }

  class DerIndexer {
    constructor(value, options = {}) {
      if (!options || typeof options !== "object" || Array.isArray(options)) throw new TypeError("ASN.1索引选项必须为对象。");
      const source = toBytes(value);
      if (!source.length) throw codedError("ASN.1输入不能为空。", "EMPTY_INPUT", 0);
      const maxBytes = budget(options.maxBytes, MAX_BYTES, MAX_BYTES, "字节上限");
      const maxNodes = budget(options.maxNodes, MAX_NODES, MAX_NODES, "节点上限");
      const maxDepth = budget(options.maxDepth, MAX_DEPTH, MAX_DEPTH, "深度上限");
      if (source.length > maxBytes) throw codedError(`ASN.1数据超过${maxBytes}字节上限。`, "INPUT_TOO_LARGE", 0);
      // Incremental callers may yield between steps. Pin the same bytes for
      // offsets, previews and all later chunks, only after checking the budget.
      this.bytes = new Uint8Array(source);
      this.maxBytes = maxBytes;
      this.maxNodes = maxNodes;
      this.maxDepthLimit = maxDepth;
      this.offset = 0;
      this.nodes = [];
      this.stack = [{ end: this.bytes.length, nodeId: null, depth: -1, path: "", childIndex: 0 }];
      this.done = false;
      this.truncated = false;
      this.maximumDepth = 0;
    }

    step(maximumNodes = 2048) {
      budget(maximumNodes, 2048, MAX_NODES, "单步节点数");
      if (this.done) return { done: true, parsedBytes: this.offset, nodes: this.nodes.length };
      let processed = 0;
      while (!this.done && processed < maximumNodes) {
        while (this.stack.length && this.offset >= this.stack[this.stack.length - 1].end) {
          const closed = this.stack.pop();
          if (this.offset > closed.end) throw codedError("ASN.1子节点越过父节点边界。", "CHILD_OUT_OF_BOUNDS", this.offset);
        }
        if (!this.stack.length || this.offset >= this.bytes.length) {
          this.done = true;
          break;
        }
        if (this.nodes.length >= this.maxNodes) {
          this.truncated = true;
          this.done = true;
          break;
        }
        const parent = this.stack[this.stack.length - 1];
        if (this.offset >= parent.end) continue;
        const start = this.offset;
        const tag = readTag(this.bytes, start, parent.end);
        const lengthInfo = readLength(this.bytes, start + tag.bytesRead, parent.end);
        const headerLength = tag.bytesRead + lengthInfo.bytesRead;
        const contentOffset = start + headerLength;
        const contentEnd = contentOffset + lengthInfo.length;
        if (!Number.isSafeInteger(contentEnd) || contentEnd > parent.end || contentEnd > this.bytes.length) throw codedError("ASN.1内容长度越过父节点或输入边界。", "CONTENT_OUT_OF_BOUNDS", start);
        const depth = parent.depth + 1;
        if (depth > this.maxDepthLimit) throw codedError(`ASN.1嵌套深度超过${this.maxDepthLimit}层。`, "DEPTH_LIMIT", start);
        const childIndex = parent.childIndex++;
        const path = parent.path ? `${parent.path}.${childIndex}` : String(childIndex);
        const content = this.bytes.subarray(contentOffset, contentEnd);
        const className = CLASS_NAMES[tag.tagClass] || `CLASS-${tag.tagClass}`;
        const universalName = tag.tagClass === 0 ? (UNIVERSAL_NAMES[tag.tagNumber] || `UNIVERSAL-${tag.tagNumber}`) : "";
        const label = universalName || `[${className} ${tag.tagNumber}]`;
        const node = {
          id: this.nodes.length,
          parentId: parent.nodeId,
          depth,
          path,
          offset: start,
          headerLength,
          contentOffset,
          length: lengthInfo.length,
          totalLength: headerLength + lengthInfo.length,
          tagClass: tag.tagClass,
          className,
          constructed: tag.constructed,
          tagNumber: tag.tagNumber,
          label,
          childCount: 0,
          previewHex: bytesToHex(content),
          oid: tag.tagClass === 0 && tag.tagNumber === 6 ? decodeOid(content) : "",
          ...(tag.tagClass === 0 && !tag.constructed ? textPreview(content, tag.tagNumber) : { text: "", previewNote: "" }),
        };
        this.nodes.push(node);
        if (parent.nodeId != null) this.nodes[parent.nodeId].childCount += 1;
        this.maximumDepth = Math.max(this.maximumDepth, depth);
        processed += 1;
        if (tag.constructed && lengthInfo.length > 0) {
          this.offset = contentOffset;
          this.stack.push({ end: contentEnd, nodeId: node.id, depth, path, childIndex: 0 });
        } else this.offset = contentEnd;
      }
      if (this.offset >= this.bytes.length && this.stack.length <= 1) this.done = true;
      return { done: this.done, parsedBytes: this.offset, nodes: this.nodes.length, truncated: this.truncated };
    }

    result() {
      while (!this.done) this.step(4096);
      for (const node of this.nodes) Object.freeze(node);
      return Object.freeze({ schema: "offline-crypto-tool.asn1-index.v1", bytes: this.bytes.length, parsedBytes: this.offset, nodes: Object.freeze(this.nodes), nodeCount: this.nodes.length, maximumDepth: this.maximumDepth, truncated: this.truncated, limits: Object.freeze({ maxBytes: this.maxBytes, maxNodes: this.maxNodes, maxDepth: this.maxDepthLimit }), note: "本结果是ASN.1结构索引，不代表证书、签名、时间戳或其他密码对象已经完成语义及可信性验证。" });
    }
  }

  function indexDer(value, options = {}) {
    return new DerIndexer(value, options).result();
  }

  scope.WorkspaceAsn1Core = Object.freeze({ MAX_BYTES, MAX_NODES, MAX_DEPTH, UNIVERSAL_NAMES, toBytes, readTag, readLength, decodeOid, previewLabel, DerIndexer, indexDer });
})(globalThis);
