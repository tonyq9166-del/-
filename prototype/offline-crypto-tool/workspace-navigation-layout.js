/* Shared navigation taxonomy. Used by browser registry and inventory tooling.
 * Page IDs, hidden state and existing algorithm implementations never change.
 */
((scope) => {
  'use strict';
  const groups = [
    ['file-operations', '文件操作', ['file-cipher', 'file-signature', 'file-digest', 'file-compare', 'file-encoding', 'file-view']],
    ['symmetric', '对称加密', ['block-cipher', 'stream-cipher', 'gcm', 'ccm']],
    ['hash', '摘要与消息认证', ['hash-algo', 'mac']],
    ['asymmetric', '非对称与签名', ['sm2', 'sm2-collaborative', 'sm9', 'rsa', 'ecdsa', 'point-compress', 'attach-detach', 'mlkem', 'pqc-container']],
    ['capability', '密钥派生与运算', ['prf', 'kdf', 'password-kdf', 'tls-key', 'point-op']],
    ['certificate', '证书与密钥格式', ['cert-format', 'key-conversion', 'cert-issue', 'cert-revoke', 'crl']],
    ['structure', 'ASN.1与电子签章', ['asn1', 'asn1-builder', 'standard-container', 'esign', 'timestamp']],
    ['protocol', '协议与流量', ['protocol-all', 'tls', 'tls13-capture', 'ipsec', 'ssh', 'har', 'tcp', 'ukey', 'login-correlation']],
    ['validation', '随机数与批量测试', ['random', 'capability-batch']],
    ['extensions', '数据分析', ['code-analysis', 'cipher-length', 'mode-detect', 'hash-guess']],
    ['common-tools', '数据处理与数学', ['recipe-lab', 'encoding', 'byte-reverse', 'logic', 'big-number', 'mod']],
  ].map(([id, title, ids]) => Object.freeze({ id, title, ids: Object.freeze(ids) }));
  const overrides = {
    'cert-format': {
      title: '证书格式检查',
      summary: 'X.509检查及证书、密钥、P7B/PFX/JKS、国密与国际私钥保护格式互转',
      aliases: ['证书格式检查', '证书格式转换', '密钥格式转换', '国密私钥封装', '裸私钥', 'SM2EnvelopedKey', 'SMPBES', 'PBES2', 'JKS', 'COSE', 'OpenSSH', 'scrypt', 'bcrypt', 'PFX转换', 'P12转换'],
    },
    asn1: {
      title: 'ASN.1解析',
      summary: 'ASN.1结构解析、可视化节点编辑、模板组装、导入与DER/PEM/Hex/Base64生成',
      aliases: ['ASN.1解析', 'ASN1', 'ASN.1生成', 'ASN.1组装', 'DER生成', '节点编辑器'],
    },
  };
  for (const value of Object.values(overrides)) {
    Object.freeze(value.aliases); Object.freeze(value);
  }
  Object.freeze(overrides);
  const shortcuts = Object.freeze([
    Object.freeze({ id: 'formats', title: '证书／私钥格式互转', pageId: 'key-conversion', action: 'conversion' }),
    Object.freeze({ id: 'builder', title: 'ASN.1可视化组装', pageId: 'asn1-builder', action: 'builder' }),
  ]);
  const tasks = Object.freeze([
    Object.freeze({ id: 'files', title: '处理文件与核验完整性', description: '文件加解密、签名验签、摘要、比较、编码还原与内容提取。', pages: Object.freeze(['file-cipher', 'file-signature', 'file-digest', 'file-compare', 'file-encoding', 'file-view']) }),
    Object.freeze({ id: 'verify', title: '核验算法与批量结果', description: '算法计算、已知向量、批量结果和随机性检查。', pages: Object.freeze(['block-cipher', 'hash-algo', 'mac', 'sm2', 'rsa', 'capability-batch']) }),
    Object.freeze({ id: 'formats', title: '证书与密钥格式互转', description: '常见证书、密钥库、国密与国际加密私钥转换。', pages: Object.freeze(['key-conversion', 'cert-format', 'cert-issue', 'cert-revoke', 'crl']) }),
    Object.freeze({ id: 'structure', title: '组装ASN.1与检查签章', description: '解析已有数据、编辑节点、生成结构并核对签章和时间戳。', pages: Object.freeze(['asn1', 'asn1-builder', 'esign', 'timestamp', 'attach-detach']) }),
    Object.freeze({ id: 'traffic', title: '分析协议与流量', description: '抓包、HAR、UKey 与协议会话。', pages: Object.freeze(['tls', 'tls13-capture', 'har', 'ukey']) }),
    Object.freeze({ id: 'data', title: '处理数据与派生密钥', description: '操作链、编码、字节序、KDF和口令派生。', pages: Object.freeze(['recipe-lab', 'encoding', 'byte-reverse', 'kdf', 'password-kdf', 'tls-key']) }),
  ]);
  function organize(sourceGroups) {
    if (!Array.isArray(sourceGroups)) throw new TypeError('菜单定义必须是数组。');
    const byId = new Map();
    for (const group of sourceGroups) {
      for (const page of Array.isArray(group.children) ? group.children : [group]) {
        if (!page?.id) throw new Error('菜单项缺少页面ID。');
        if (byId.has(page.id)) throw new Error(`页面编号重复：${page.id}`);
        // Regrouping must not turn a child of a hidden source group visible.
        // Keep page metadata intact; this preserves an existing flag, not a new
        // policy hiding any built-in tool. Mixed groups retain visible siblings.
        byId.set(page.id, group.hidden ? { ...page, hidden: true } : page);
      }
    }
    // Keep fixture/third-party menus unchanged when no known product IDs exist.
    if (!groups.some(group => group.ids.some(id => byId.has(id)))) return sourceGroups;
    // Additive built-in metadata is shared with inventory extraction; no app.js fork.
    if (!byId.has('code-analysis')) byId.set('code-analysis', { id: 'code-analysis', title: '代码分析', summary: '上传/粘贴代码图片并本地识别；离线代码审查、密码接口与密钥生命周期核查及可确定的算法计算', aliases: ['代码审计', '算法分析', '代码图片', 'OCR', 'SDF', 'SKF', 'IV', '密钥生命周期'] });
    for(const page of [
      {id:'file-cipher',title:'文件加解密',summary:'SM4/AES-GCM 文件认证加解密；密钥或口令、工具封装与裸密文',aliases:['文件加密','文件解密','octenc']},
      {id:'file-signature',title:'文件签名验签',summary:'SM2、RSA、ECDSA 分离签名与 CMS 内嵌/分离签名核验',aliases:['文件签名','文件验签','p7s','p7m']},
      {id:'file-digest',title:'文件摘要与完整性校验',summary:'文件摘要、HMAC、多文件队列、摘要清单生成与核验',aliases:['文件哈希','批量摘要','摘要清单','文件完整性']},
      {id:'file-compare',title:'文件比较',summary:'按偏移比较原始字节、长度和差异区间，定位上下文并导出结果',aliases:['文件对比','二进制比较','字节差异','差异定位']},
      {id:'file-encoding',title:'文件编码与还原',summary:'原始文件与 Hex/Base64 文本互转，明确字符编码、空白与换行处理',aliases:['文件编码','文件还原','Hex文件','Base64文件','二进制还原']},
      {id:'file-view',title:'文件内容查看与提取',summary:'按偏移分页查看 Hex 和文本预览，按原始字节范围提取独立文件',aliases:['文件查看','十六进制查看','二进制查看','文件片段','字节提取']}
    ])if(!byId.has(page.id))byId.set(page.id,page);
    const used = new Set(), result = [];
    for (const group of groups) {
      const children = [];
      for (const id of group.ids) {
        const old = byId.get(id); if (!old) continue;
        const update = overrides[id];
        children.push(update ? { ...old, ...update, aliases: [...new Set([...(old.aliases || []), ...update.aliases])] } : { ...old });
        used.add(id);
      }
      if (children.length) result.push({ id: group.id, title: group.title, children });
    }
    // Future concurrently added pages remain accessible, not silently dropped.
    for (const old of sourceGroups) {
      const remainder = (Array.isArray(old.children) ? old.children : [old])
        .filter(page => !used.has(page.id)).map(page => byId.get(page.id));
      if (!remainder.length) continue;
      const existing = result.find(group => group.id === old.id);
      if (existing) existing.children.push(...remainder.map(page => ({ ...page })));
      else result.push(Array.isArray(old.children) ? { ...old, children: remainder.map(page => ({ ...page })) } : { ...old });
    }
    return result;
  }
  scope.WorkspaceNavigationLayout = Object.freeze({ groups: Object.freeze(groups), overrides, shortcuts, tasks, organize });
})(globalThis);
