/* GM/T 0129-2023 §8.3–8.5. Exact captured bytes, not a SSH port heuristic.
 * SSH-2.0 implementations using the 200/201/202 exchange are labelled as a
 * compatibility profile; their banner is never rewritten to CSSH-1.0.
 * Signature verification authenticates random-client || random-server only.
 */
((scope) => {
  'use strict';
  const hex = a => Array.from(a || [], b => b.toString(16).padStart(2, '0')).join('');
  const unhex = s => Uint8Array.from(s.match(/../g) || [], h => parseInt(h, 16));
  const need = (ok, message) => { if (!ok) throw Error(message); };
  const names = Object.freeze({200:'SSH_MSG_KEX_REQUEST',201:'SSH_MSG_KEX_REPLY',202:'SSH_MSG_KEX'});
  function derEnd(a, p) {
    need(p + 2 <= a.length && a[p] === 0x30, '需要完整 DER SEQUENCE');
    let n = a[p + 1], start = p + 2;
    if (n & 128) { const count = n & 127; need(count > 0 && count <= 4 && start + count <= a.length, 'DER 长度截断'); n = 0; for (let i = 0; i < count; i++) n = n * 256 + a[start++]; }
    need(n > 0 && start + n <= a.length, 'DER 内容截断'); return start + n;
  }
  function parseMessage(payload) {
    need(payload instanceof Uint8Array && payload.length <= 16 * 1048576, 'CSSH 消息类型或大小错误');
    const code = payload[0]; if (!names[code]) return null;
    const out = {code, name:names[code], fields:[], certificates:[], issues:[]}; let p = 1;
    const take = (name, n, encoding = 'Hex') => {
      need(Number.isSafeInteger(n) && n >= 0 && p + n <= payload.length, name + '截断');
      const start = p, bytes = payload.slice(p, p += n);
      out.fields.push({name, encoding, bytes:n, hex:hex(bytes), location:{coordinate:'ssh-payload',offset:start,length:n}}); return bytes;
    };
    const string = name => {
      need(p + 4 <= payload.length, name + '长度缺失');
      const n = payload[p] * 16777216 + payload[p+1] * 65536 + payload[p+2] * 256 + payload[p+3];
      take(name + '长度', 4, '无符号大端整数'); return take(name, n);
    };
    try {
      if (code === 200) out.clientRandom = hex(take('cssh_random_client', 8));
      if (code === 201) {
        const certs = string('cssh_certificate'), start = out.fields.at(-1).location.offset;
        let at = 0;
        while (at < certs.length) {
          need(out.certificates.length < 32, '证书条目过多'); const end = derEnd(certs, at), bytes = certs.slice(at, end);
          out.certificates.push(hex(bytes));
          out.fields.push({name:'cssh_certificate_' + out.certificates.length,encoding:'X.509 DER',bytes:bytes.length,hex:hex(bytes),location:{coordinate:'ssh-payload',offset:start+at,length:bytes.length}}); at = end;
        }
        need(out.certificates.length, '服务端证书为空');
        out.serverRandom = hex(take('cssh_random_server', 8));
        // Vendors encode the DER signature as an SSH string. Also accept the
        // unambiguous bare DER representation described by §8.5.3.
        const sig = payload[p] === 0x30 ? take('cssh_signature', derEnd(payload, p) - p, 'DER') : string('cssh_signature');
        need(derEnd(sig, 0) === sig.length, '签名 DER 尾部存在额外数据');
        out.signatureHex = hex(sig);
      }
      if (code === 202) {
        const cipher = payload[p] === 0x30 ? take('cssh_encrypted_key', derEnd(payload, p) - p) : string('cssh_encrypted_key');
        need(cipher.length > 0, '加密会话密钥为空'); out.encryptedKeyHex = hex(cipher);
      }
      need(p === payload.length, '扩展消息存在未消费的尾部字节');
    } catch (error) { out.issues.push(error.message); }
    return out;
  }
  function analyze(client, server, negotiated = {}) {
    const packets = [...client.packets, ...server.packets], advertised = /^CSSH-1\.0-/.test(client.banner) || /^CSSH-1\.0-/.test(server.banner);
    const extensions = packets.some(p => names[p.code]);
    if (!advertised && !(extensions && negotiated.kex === 'sm2-sm3')) return null;
    const out = {profile:advertised?'CSSH 1.0':'SSH 2.0（CSSH 国密扩展）', clientBanner:client.banner, serverBanner:server.banner, negotiated:{...negotiated}, messages:[], certificates:[], issues:[], established:false};
    for (const [role, stream] of [['client',client],['server',server]]) for (const packet of stream.packets) {
      const m = parseMessage(packet.payload); if (!m) continue;
      out.messages.push({...m,role,offset:packet.offset}); out.issues.push(...m.issues.map(s => m.name + '：' + s));
      if ((m.code === 201) !== (role === 'server')) out.issues.push(m.name + '发送方向不符');
    }
    const one = code => { const a = out.messages.filter(m => m.code === code); if (a.length > 1) out.issues.push(names[code] + '出现多条，不能绑定本轮签名'); return a.length === 1 && !a[0].issues.length ? a[0] : null; };
    const request = one(200), reply = one(201), key = one(202);
    out.clientRandom = request?.clientRandom || ''; out.serverRandom = reply?.serverRandom || '';
    out.certificates = reply?.certificates || []; out.signatureHex = reply?.signatureHex || ''; out.encryptedKeyHex = key?.encryptedKeyHex || '';
    out.signedText = out.clientRandom && out.serverRandom ? out.clientRandom + out.serverRandom : '';
    const ordered = (stream, codes) => { let at = -1; return codes.every(code => { const next = stream.packets.findIndex((p,i) => i > at && p.code === code); at = next; return next >= 0; }); };
    out.exchangeComplete = !!request && !!reply && !!key && !out.issues.length && ordered(client,[20,200,202,21]) && ordered(server,[20,201,21]);
    out.established = out.exchangeComplete && negotiated.kex === 'sm2-sm3' && ['sm2','ssh-sm2'].includes(negotiated.host) && ['clientCipher','serverCipher','clientMac','serverMac'].every(k=>!!negotiated[k]);
    out.status = out.established ? '传输层密钥交换完成（双方 NEWKEYS）' : out.issues.length ? '扩展消息解析异常' : '已识别 CSSH；本次捕获的建立消息不完整';
    return out;
  }
  async function verify(detail, backend) {
    const proof = {verified:null,executed:false,algorithm:'SM2/SM3',formula:'random-client（8 字节） || random-server（8 字节）',identity:'1234567812345678',signedText:detail.signedText,signatureHex:detail.signatureHex,certificateHex:detail.certificates?.[0] || '',note:''};
    if (!proof.signedText || !proof.signatureHex || !proof.certificateHex || detail.issues.length) { proof.note='本次捕获缺少完整、唯一的随机数与签名材料。'; return proof; }
    try {
      need(scope.WorkspaceEvidenceVerify, '签名核验组件未加载');
      const result = await scope.WorkspaceEvidenceVerify.verify({algorithm:'SM2',hash:'SM3',messageKind:'message',message:unhex(proof.signedText),signature:unhex(proof.signatureHex),signatureFormat:'der',key:unhex(proof.certificateHex),identity:new TextEncoder().encode(proof.identity)}, backend || scope.WorkspaceEvidenceVerifyUi?.backend(() => false));
      Object.assign(proof,{verified:result.verified ?? null,executed:result.executed === true,publicKey:hex(scope.WorkspaceEvidenceVerify.publicMaterial(unhex(proof.certificateHex)).publicBytes),note:result.executed ? (result.verified ? 'SM2 签名值验证通过。' : 'SM2 签名值验证失败。') + '原文为双方随机数；不包含证书链信任或加密会话密钥的校验。' : result.error || result.note || '签名核验未执行。'});
    } catch (error) { if(error.name==='AbortError')throw error; proof.note=error.message; }
    return proof;
  }
  scope.WorkspaceCssh = Object.freeze({parseMessage,analyze,verify,hex,unhex,names});
})(typeof window !== 'undefined' ? window : globalThis);
