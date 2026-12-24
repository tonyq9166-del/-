/* Reference stages are not captured events. Missing/ encrypted data never proves
 * handshake failure or success. RFC5246/8446/7296/2409; TLCP uses captured fields. */
((scope) => {
  'use strict';
  const stage = (name, sender, purpose, format, condition = '本握手分支适用时') => ({ name, sender, purpose, format, condition });
  const hello = [
    stage('ClientHello', 'client', '客户端提出协议版本、密码套件、随机数及扩展；提议不是服务端选择。', 'Handshake(type=1,uint24 length)；version/random/session_id/cipher_suites/extensions'),
    stage('ServerHello', 'server', '服务端选择版本、套件及相关扩展；包含独立的服务端随机数。', 'Handshake(type=2,uint24 length)；version/random/session_id/cipher_suite/extensions')
  ];
  const cert = role => stage('Certificate', role, '提供发送方证书材料；可解析不代表证书链受信任。', 'TLS证书列表；TLS1.3含request_context及每证书extensions', '证书认证分支；PSK和会话恢复可能省略');
  const cv = role => stage('CertificateVerify', role, '证明持有证书对应私钥，签名保护协议指定的握手输入。', 'SignatureScheme + uint16 signature长度 + signature；具体输入依版本确定', '发送证书且需要证明私钥持有时');
  const fin = role => stage('Finished', role, '通过协商密钥和握手摘要验证协商完整性；捕获消息不等于已校验verify_data。', 'verify_data；算法、长度及保护方式依协商版本/套件确定');
  function tlsStages(version) {
    if (/1\.3/.test(version)) return [hello[0], stage('HelloRetryRequest', 'server', '要求客户端重发带指定参数的ClientHello；线缆类型仍为ServerHello。', 'ServerHello结构和RFC8446指定的特殊random', '可选；不能由第二条消息的位置推断'), hello[1],
      stage('EncryptedExtensions', 'server', '服务端提交握手非密钥交换扩展；通常位于加密记录中。', 'Handshake type=8；extensions向量'),
      stage('CertificateRequest', 'server', '请求客户端认证并声明可接受签名算法等约束。', 'request_context + extensions', '可选，双向证书认证时'), cert('server'), cv('server'), fin('server'),
      stage('EndOfEarlyData', 'client', '结束已接受的0-RTT数据阶段。', 'Handshake type=5，空消息体', '仅已接受early_data时'), cert('client'), cv('client'), fin('client'),
      stage('NewSessionTicket', 'server', '为后续连接提供恢复会话材料，不是当前证书验签结果。', 'ticket_lifetime/age_add/nonce/ticket/extensions', '可选，握手后')];
    return [hello[0], hello[1], cert('server'), stage('ServerKeyExchange', 'server', '传递临时密钥交换参数；有签名时须核对精确参数和双方随机数。', '随套件变化；ECDHE包含曲线与ECPoint，DHE包含p/g/Ys及签名', '依协商套件；RSA密钥传输等分支可省略'),
      stage('CertificateRequest', 'server', '请求客户端证书认证。', 'certificate_types/signature_algorithms/authorities（依版本）', '可选'), stage('ServerHelloDone', 'server', '表示服务端本轮协商消息发送完毕。', 'Handshake type=14，空消息体'), cert('client'),
      stage('ClientKeyExchange', 'client', '提交客户端密钥交换数据，双方据此派生会话密钥。', 'RSA加密premaster或临时公钥等，依套件确定'), cv('client'), fin('client'), fin('server')];
  }
  function ikeStages(version, messages) {
    if (/IKEv2/i.test(version)) return [
      stage('IKE_SA_INIT', 'initiator', '发起方提出IKE SA算法，发送密钥交换值与随机数。', '28字节IKE头；SAi1 / KEi / Ni及可选Notify等'),
      stage('IKE_SA_INIT', 'responder', '响应方选择IKE SA参数，返回密钥交换值与随机数。', 'IKE头；SAr1 / KEr / Nr及可选CERTREQ等'),
      stage('IKE_AUTH', 'initiator', '提交身份、证书/认证数据和Child SA提议；EAP分支可能需要多轮。', 'SK或SKF内IDi / CERT / AUTH / SA / TSi / TSr等', 'EAP首轮可以没有AUTH；加密载荷须认证解密后解释'),
      stage('IKE_AUTH', 'responder', '响应方认证身份并选择Child SA或给出通知；IKE SA与Child SA结果分别判断。', 'SK或SKF内IDr / CERT / AUTH / SA / TSi / TSr或Notify/EAP等', 'EAP可能增加多轮交换')];
    if (messages.some(m => /Aggressive/i.test(m.exchange || m.name || ''))) return [stage('Aggressive Mode', 'initiator', '提出SA并发送密钥交换、随机数和身份。', 'SA / KE / NONCE / ID等'), stage('Aggressive Mode', 'responder', '响应SA并发送密钥交换、随机数、身份及认证材料。', 'SA / KE / NONCE / ID / HASH或SIG等'), stage('Aggressive Mode', 'initiator', '发起方发送最终认证材料。', 'HASH或SIG及协商的其他载荷')];
    return [stage('Main Mode', 'initiator', '提出SA参数（通常第1条）。', 'SA'), stage('Main Mode', 'responder', '选择SA参数（通常第2条）。', 'SA'), stage('Main Mode', 'initiator', '发起方密钥交换和随机数（通常第3条）。', 'KE / NONCE'), stage('Main Mode', 'responder', '响应方密钥交换和随机数（通常第4条）。', 'KE / NONCE'), stage('Main Mode', 'initiator', '发起方身份与认证材料（通常第5条，加密）。', 'ID / HASH或SIG及可选CERT'), stage('Main Mode', 'responder', '响应方身份与认证材料（通常第6条，加密）。', 'ID / HASH或SIG及可选CERT')];
  }
  function plain(v, depth = 0) {
    if (depth > 12) return '[嵌套字段过深，原始字节另列]';
    if (v instanceof Uint8Array) return Array.from(v, b => b.toString(16).padStart(2, '0')).join('');
    if (Array.isArray(v)) return v.map(x => plain(x, depth + 1));
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).filter(([k]) => !['frame', 'frames', 'group'].includes(k)).map(([k, value]) => [k, plain(value, depth + 1)]));
    return typeof v === 'bigint' ? v.toString() : v;
  }
  function fromRow(row) {
    if (!row) throw Error('会话不存在');
    const d = row.tlsDetail || row.ipsecDetail || {}, version = d.protocolVersion || row.protocol || '未知协议';
    const tls = !!row.tlsDetail;
    const messages = tls ? (row.sessionFlowEvidence?.messages || (d.authenticationMessages || []).map(m => ({ ...m, sender: m.role, name: m.name }))) : (d.messages || []).map(m => ({ ...m, name: m.exchange }));
    if (messages.length > 65536) throw Error('会话消息数超过展示预算');
    const normalized = messages.map((m, i) => ({ ...plain(m), evidenceIndex: i + 1 }));
    const reference = tls ? tlsStages(version) : ikeStages(version, normalized);
    const usesOrdinal = !tls && !/IKEv2/i.test(version), used = new Set();
    const steps = reference.map((s, i) => {
      let matches = normalized.filter(m => !used.has(m.evidenceIndex) && m.sender === s.sender && (m.name === s.name || m.exchange === s.name));
      if (usesOrdinal) matches = matches.slice(0, 1);
      matches.forEach(m => used.add(m.evidenceIndex));
      return { ...s, index: i + 1, observations: matches, observed: matches.length > 0, status: matches.length ? (matches.every(m => m.encrypted) ? '已捕获加密消息，内部字段待解密' : `已捕获 ${matches.length} 条`) : '未捕获可见材料；可能未采集、加密或本分支不适用' };
    });
    return { schema: 'oct.session-flow.v1', sessionId: row.sessionId || '', protocol: version,
      reference: tls ? (/1\.3/.test(version) ? 'RFC 8446 §2、§4；国密套件另见RFC8998' : /TLCP/i.test(version) ? 'TLCP：当前解析器捕获字段；参照通用握手阶段，不作TLS标准等同或符合性结论' : 'RFC 5246 §7.3、§7.4；实际版本差异以捕获字段为准') : /IKEv2/i.test(version) ? 'RFC7296 §1.2、§2.15、Appendix C' : 'RFC2409 §5（Main/Aggressive）',
      note: '左侧为参考阶段，不冒充捕获时间顺序；右侧仅列实际材料。条件步骤和重传可能改变消息数量。加密消息无法仅凭外层记录推出内部类型。',
      captureStatus: d.handshakeEvidence || row.sessionStatus || '未判定', authentication: 'not-inferred', steps, observations: normalized,
      unassigned: normalized.filter(m => !used.has(m.evidenceIndex)), records: plain(row.sessionFlowEvidence?.records || []), issues: row.sessionFlowEvidence?.issues || [] };
  }
  scope.WorkspaceSessionFlow = Object.freeze({ fromRow, plain, tlsStages, ikeStages });
})(globalThis);
