/* CCM for a caller-supplied 128-bit block cipher (AES or SM4).
 * RFC 3610 section 2 / NIST SP 800-38C; SM4 profile: RFC 8998 appendix A.2.
 * All lengths are bytes. Never reuse a nonce with the same key.
 * This module does not select a cipher, generate nonces, or certify compliance.
 */
(function (scope) {
  "use strict";

  function bytes(value, name) {
    if (!(value instanceof Uint8Array)) throw new TypeError(`${name} must be a Uint8Array.`);
    return new Uint8Array(value);
  }

  function operationError(message) {
    const error = new Error(message);
    error.name = "OperationError";
    return error;
  }

  function putInteger(target, offset, length, value) {
    let remaining = BigInt(value);
    for (let index = offset + length - 1; index >= offset; index -= 1) {
      target[index] = Number(remaining & 255n);
      remaining >>= 8n;
    }
    if (remaining !== 0n) throw new RangeError("CCM length does not fit its encoded field.");
  }

  function parameters(options, decrypting) {
    if (!options || typeof options !== "object") throw new TypeError("CCM options are required.");
    if (options.cancelled !== undefined && typeof options.cancelled !== "function") throw new TypeError("CCM cancelled must be a function.");
    const signal = options.signal, cancelled = options.cancelled;
    const check = () => {
      if (signal?.aborted || cancelled?.() === true) {
        const error = new Error("CCM operation cancelled; no result was returned.");
        error.name = "AbortError"; error.code = "ABORT_ERR"; throw error;
      }
    };
    check();
    const nonce = bytes(options.nonce, "nonce");
    if (nonce.length < 7 || nonce.length > 13) throw new RangeError("CCM nonce must contain 7 to 13 bytes.");
    const tagLength = options.tagLength === undefined ? 16 : options.tagLength;
    if (!Number.isInteger(tagLength) || tagLength < 4 || tagLength > 16 || tagLength % 2) {
      throw new RangeError("CCM tagLength must be 4, 6, 8, 10, 12, 14 or 16 bytes.");
    }
    if (typeof options.encryptBlock !== "function") throw new TypeError("A 128-bit encryptBlock function is required.");
    if (!(options.input instanceof Uint8Array)) throw new TypeError("input must be a Uint8Array.");
    const lengthBytes = 15 - nonce.length;
    if (BigInt(options.input.length) >= (1n << BigInt(8 * lengthBytes))) {
      throw new RangeError(`CCM message is too long for a ${nonce.length}-byte nonce (L=${lengthBytes}).`);
    }
    const tag = decrypting ? bytes(options.tag, "tag") : null;
    if (tag && tag.length !== tagLength) throw new RangeError("CCM tag length must equal tagLength.");
    const key = bytes(options.key, "key");
    if (!key.length) throw new RangeError("CCM key must not be empty; the block adapter validates cipher-specific key lengths.");
    return {
      key, nonce, tag, tagLength, lengthBytes,
      input: bytes(options.input, "input"),
      aad: options.aad === undefined ? new Uint8Array() : bytes(options.aad, "aad"),
      encryptBlock: options.encryptBlock, check,
      learningStep: typeof options.learningStep === 'function' ? options.learningStep : null,
      learningSkip: typeof options.learningSkip === 'function' ? options.learningSkip : null,
    };
  }

  async function transform(p, decrypting) {
    // CCM obtains candidate plaintext before authentication. Keep its trace
    // private until the tag matches, with a bounded, explicitly reported budget.
    const pending=[],limits=scope.WorkspaceLearning?.traceLimits||{},maxSteps=limits.maxSteps||512,maxChars=limits.maxChars||2*1024*1024;
    let traceChars=0,omitted=0;const omissionReasons=new Set();
    const publish=payload=>{try{p.learningStep?.(payload);}catch{/* A lesson must not alter the operation. */}};
    const step=payload=>{
      if(!p.learningStep)return;
      if(!decrypting){publish(payload);return;}
      if(Object.hasOwn(payload,'omittedSteps')){
        if(Number.isSafeInteger(payload.omittedSteps)&&payload.omittedSteps>0){omitted=Math.min(Number.MAX_SAFE_INTEGER,omitted+payload.omittedSteps);if(typeof payload.omissionReason==='string'&&omissionReasons.size<4)omissionReasons.add(payload.omissionReason.slice(0,200));}
        return;
      }
      const cost=String(payload.title||'').length+String(payload.formula||'').length+String(payload.principle||'').length+(payload.values||[]).reduce((n,v)=>n+String(v.label||'').length+(v.bytes instanceof Uint8Array?v.bytes.length*2:String(v.text||'').length),0);
      if(pending.length>=maxSteps||traceChars+cost>maxChars){omitted++;return;}
      traceChars+=cost;pending.push({...payload,values:(payload.values||[]).map(v=>v.bytes instanceof Uint8Array?{...v,bytes:new Uint8Array(v.bytes)}:{...v})});
    };
    let workCount = 0;
    async function encryptBlock(block) {
      p.check();
      const value = await p.encryptBlock(p.key.slice(), new Uint8Array(block), p.learningStep ? step : null);
      p.check();
      if (!(value instanceof Uint8Array) || value.length !== 16) {
        throw new TypeError("encryptBlock must return exactly 16 bytes as a Uint8Array.");
      }
      // Own the block BEFORE yielding: a backend may reuse this storage from
      // another operation while this task lets the event loop run.
      const output = new Uint8Array(value);
      // A synchronous JS block adapter must not monopolize the UI for large inputs.
      workCount += 1;
      if (workCount % 256 === 0 && typeof setTimeout === "function") {
        await new Promise((resolve) => setTimeout(resolve, 0));
      }
      p.check();
      return output;
    }
    const counter = new Uint8Array(16);
    counter[0] = p.lengthBytes - 1;
    counter.set(p.nonce, 1);
    let plaintext = decrypting ? new Uint8Array(p.input.length) : p.input;
    let output = decrypting ? plaintext : new Uint8Array(p.input.length);
    try {
      const mask = await encryptBlock(counter);
      step({title:'CCM标签计数块',formula:'A₀ = Flags || Nonce || [0]L；S₀ = E_K(A₀)',principle:'L=15−Nonce字节数；S₀只用于保护认证标签，消息从计数器1开始。',values:[{label:'L（字节）',text:String(p.lengthBytes)},{label:'A₀',bytes:counter},{label:'S₀',bytes:mask}]});
      for (let offset = 0, index = 1; offset < p.input.length; offset += 16, index += 1) {
        putInteger(counter, 16 - p.lengthBytes, p.lengthBytes, index);
        const stream = await encryptBlock(counter);
        for (let byte = 0; byte < Math.min(16, p.input.length - offset); byte += 1) {
          output[offset + byte] = p.input[offset + byte] ^ stream[byte];
        }
        step({title:`CCM计数器第${index}块`,formula:'Aᵢ = Flags || Nonce || [i]L；Sᵢ=E_K(Aᵢ)；输出ᵢ=输入ᵢ XOR Sᵢ',principle:'最后一块只使用实际输入长度对应的密钥流。解密轨迹在标签验证通过后才发布。',values:[{label:'计数块Aᵢ',bytes:counter},{label:'密钥流Sᵢ',bytes:stream},{label:'输入块',bytes:p.input.subarray(offset,offset+16)},{label:'输出块',bytes:output.subarray(offset,offset+16)}]});
      }

      const initial = new Uint8Array(16);
      initial[0] = (p.aad.length ? 64 : 0) | (((p.tagLength - 2) / 2) << 3) | (p.lengthBytes - 1);
      initial.set(p.nonce, 1);
      putInteger(initial, 16 - p.lengthBytes, p.lengthBytes, plaintext.length);
      let state = await encryptBlock(initial);
      step({title:'CCM认证首块B₀',formula:'B₀=Flags(AAD,t,L) || Nonce || [len(M)]L；X₁=E_K(B₀)',principle:'Flags绑定是否存在AAD、Tag长度以及消息长度字段宽度。消息长度以字节表示。',values:[{label:'B₀',bytes:initial},{label:'X₁',bytes:state}]});
      let macIndex=1;
      async function macParts(parts,label) {
        let block = new Uint8Array(16);
        let used = 0;
        async function consume() {
          const original=new Uint8Array(block),previous=state;
          for (let index = 0; index < 16; index += 1) block[index] ^= state[index];
          state = await encryptBlock(block);
          step({title:`CCM ${label}认证第${++macIndex}块`,formula:'Xᵢ = E_K(Xᵢ₋₁ XOR Bᵢ)',principle:'AAD编码和明文分别按16字节补零；这是CCM内部编码，不是给消息添加PKCS#7填充。',values:[{label:'Bᵢ（不足16字节补零）',bytes:original},{label:'上一链值Xᵢ₋₁',bytes:previous},{label:'异或后分组',bytes:block},{label:'本轮链值Xᵢ',bytes:state}]});
          block = new Uint8Array(16);
          used = 0;
        }
        for (const part of parts) {
          for (let offset = 0; offset < part.length;) {
            const count = Math.min(16 - used, part.length - offset);
            block.set(part.subarray(offset, offset + count), used);
            offset += count;
            used += count;
            if (used === 16) await consume();
          }
        }
        if (used) await consume();
      }
      if (p.aad.length) {
        const prefixLength = p.aad.length < 0xff00 ? 2 : p.aad.length < 0x100000000 ? 6 : 10;
        const prefix = new Uint8Array(prefixLength);
        if (prefixLength > 2) { prefix[0] = 255; prefix[1] = prefixLength === 6 ? 254 : 255; }
        putInteger(prefix, prefixLength > 2 ? 2 : 0, prefixLength > 2 ? prefixLength - 2 : 2, p.aad.length);
        step({title:'编码CCM附加认证数据长度',formula:'AAD认证输入 = encode(len(AAD)) || AAD || 零填充',principle:'长度小于0xff00时使用2字节；较长AAD采用规定的扩展长度前缀。',values:[{label:'AAD长度（字节）',text:String(p.aad.length)},{label:'长度前缀',bytes:prefix}]});
        await macParts([prefix, p.aad],'AAD');
      }
      await macParts([plaintext],'明文');
      const tag = new Uint8Array(p.tagLength);
      for (let index = 0; index < tag.length; index += 1) tag[index] = state[index] ^ mask[index];
      step({title:'生成CCM认证标签',formula:'Tag = MSB_t(X_last XOR S₀)',principle:'认证链最后状态与标签密钥流异或，再保留所选t字节。',values:[{label:'最后认证状态',bytes:state},{label:'S₀',bytes:mask},{label:'计算Tag',bytes:tag}]});
      p.check();
      if (decrypting) {
        let difference = 0;
        for (let index = 0; index < tag.length; index += 1) difference |= tag[index] ^ p.tag[index];
        const comparison={title:'CCM认证标签比较',formula:'difference = ORᵢ(computedTag[i] XOR inputTag[i])',principle:'difference为0才发布明文和解密过程；不一致时丢弃候选明文。',values:[{label:'计算Tag',bytes:tag},{label:'输入Tag',bytes:p.tag},{label:'比较结果',text:difference===0?'一致':'不一致'}]};
        if(difference===0){for(const item of pending)publish(item);if(omitted)publish({omittedSteps:omitted,omissionReason:[...omissionReasons,'CCM解密轨迹仅保留采集范围内的步骤；完整认证通过后才发布'].join('；')});}
        publish(comparison);
        if (difference !== 0) throw operationError("CCM authentication failed: key, nonce, AAD, ciphertext or tag does not match.");
        return plaintext;
      }
      return { ciphertext: output, tag };
    } catch (error) {
      output.fill(0);
      throw error;
    } finally {
      for(const item of pending)for(const value of item.values||[])if(value.bytes instanceof Uint8Array)value.bytes.fill(0);
      pending.length=0;
      p.key.fill(0);
      p.input.fill(0);
      p.aad.fill(0);
    }
  }

  scope.OfflineCcm = Object.freeze({
    encrypt: async (options) => transform(parameters(options, false), false),
    decrypt: async (options) => transform(parameters(options, true), true),
  });
})(globalThis);
