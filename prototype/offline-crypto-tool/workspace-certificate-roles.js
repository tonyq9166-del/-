/* Certificate display semantics only. RFC 5280 4.2.1.3 / 4.2.1.9.
 * No certificate reordering, key selection, input rejection or trust verdict.
 * Uses the existing x509SummaryFromBytes isCa/keyUsageFlags contract.
 */
((scope) => {
  'use strict';
  if (scope.WorkspaceCertificateRoles) return;
  const usages = [
    ['digitalSignature', '数字签名'], ['nonRepudiation', '内容承诺'],
    ['keyEncipherment', '密钥加密'], ['dataEncipherment', '数据加密'],
    ['keyAgreement', '密钥协商'], ['keyCertSign', '证书签名'],
    ['cRLSign', 'CRL签名'], ['encipherOnly', '仅加密'], ['decipherOnly', '仅解密']
  ];
  function purpose(summary = {}) {
    const basic = String(summary.basicConstraints || '');
    const caText = /(?:^|[\s,;，；])CA\s*[:=]\s*(TRUE|FALSE)(?=$|[\s,;，；])/i.exec(basic);
    // A parsed false is not overridden by stale display text. Never infer a
    // CA/root/trust anchor from keyCertSign, subject==issuer, or list position.
    const ca = typeof summary.isCa === 'boolean' ? summary.isCa : caText ? /^true$/i.test(caText[1]) : null;
    if (ca === true) return { label: 'CA证书', known: true, ca,
      description: 'BasicConstraints 声明 CA=TRUE；属于CA证书，不据此认定为根证书、信任锚或已通过链验证。' };
    const flags = summary.keyUsageFlags || {};
    const tokens = String(summary.keyUsage || '').split(/[\s、,，;；|/]+/).filter(Boolean);
    const active = new Set();
    let known = false;
    for (const [key, label] of usages) {
      if (typeof flags[key] === 'boolean') {
        known = true;
        if (flags[key]) active.add(key);
      } else if (tokens.some(token => token.toLowerCase() === key.toLowerCase() || token === label || key === 'nonRepudiation' && token === 'contentCommitment')) {
        known = true; active.add(key);
      }
    }
    if (tokens.includes('未置位')) known = true;
    const sign = active.has('digitalSignature') || active.has('nonRepudiation');
    const encrypt = active.has('keyEncipherment') || active.has('dataEncipherment');
    const agreement = active.has('keyAgreement');
    const names = [sign && '签名', encrypt && '加密', agreement && '密钥协商',
      active.has('keyCertSign') && '证书签发', active.has('cRLSign') && 'CRL签名'].filter(Boolean);
    const issues = [];
    if ((active.has('encipherOnly') || active.has('decipherOnly')) && !agreement)
      issues.push('仅加密/仅解密位未同时声明密钥协商；不能将其单独解释为加密用途');
    if (active.has('keyCertSign')) issues.push(ca === false
      ? '证书签发用途与 CA=FALSE 不一致；不将该证书认定为CA'
      : '声明证书签发用途，但尚无 CA=TRUE 依据');
    // Keep the established dual-purpose label. Agreement is not encryption.
    let label = names.length === 2 && sign && encrypt ? '签名加密证书'
      : names.length ? `${names.join('/')}证书` : known ? '证书（KeyUsage未置位）' : '证书';
    if (issues.length && !names.length) label = '证书（KeyUsage需核查）';
    return { label, known, ca, description: [known
      ? `KeyUsage声明：${names.join('、') || '未确定可用用途'}。`
      : '未取得可判定用途的KeyUsage。', ...issues,
      '用途声明不等于协议实际使用或证书可信。'].join(' ') };
  }
  const oldTlcp = typeof tlsTlcpCertificatePurpose === 'function' ? tlsTlcpCertificatePurpose : null;
  function tlcpPurpose(context = {}, role, index, summary = {}) {
    const suite = context.cipherSuiteInfo?.name || context.cipherSuite || '';
    // An identity/algorithm container is not an X.509 certificate. Keep its
    // established interpretation; a real X.509 CA must still be labelled CA.
    if (/IBC|IBSDH/i.test(suite) && summary.validDer !== true) return oldTlcp
      ? oldTlcp(context, role, index, summary)
      : { label: 'TLCP标识密码字段', description: '基于标识密码套件的身份、公开参数或算法材料。' };
    const actual = purpose(summary);
    if (actual.known) {
      const hint = /ECC|ECDHE|RSA/i.test(suite) && actual.ca !== true && (index === 0 || index === 1)
        ? ` 捕获条目 #${index + 1} 通常用于${index === 0 ? '签名认证' : '加密或密钥交换'}；用途以证书声明显示，未重排或改变验签选材。` : '';
      return { label: `TLCP${actual.label}`, description: actual.description + hint };
    }
    if (/ECC|ECDHE|RSA/i.test(suite)) {
      if (index === 0 || index === 1) return {
        label: index === 0 ? 'TLCP签名用途候选' : 'TLCP加密/密钥交换用途候选',
        description: `未取得明确证书用途；仅按TLCP条目 #${index + 1} 标示${index === 0 ? '签名认证' : '加密或密钥交换'}位置候选，不把位置当成证书属性。未重排或改变验签选材。`
      };
      return { label: 'TLCP附加证书（用途未确定）', description: '附加证书条目；没有明确CA或用途依据，不按“第2张以后”统一标成加密证书。' };
    }
    return { label: 'TLCP证书（用途未确定）', description: actual.description };
  }
  if (typeof tlsTlcpCertificatePurpose === 'function') tlsTlcpCertificatePurpose = tlcpPurpose;
  if (typeof protocolCertificatePurposeName === 'function') protocolCertificatePurposeName = function (cert) {
    if (cert?.tlcpField?.fieldLabel && !cert?.summary?.validDer) return cert.tlcpField.fieldLabel;
    return purpose(cert?.summary || {}).label;
  };
  function validityNote(summary = {}) {
    if (summary.isWithinValidity === true) return '';
    // x509SummaryFromBytes stores both parsed times in this exact format.
    const validTime = value => {
      if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$/.test(value)) return false;
      const iso = value.replace(' ', 'T').replace(' UTC', 'Z');
      const ms = Date.parse(iso);
      return Number.isFinite(ms) && new Date(ms).toISOString().replace('.000Z', 'Z') === iso;
    };
    return summary.isWithinValidity === false && validTime(summary.notBefore) && validTime(summary.notAfter)
      && Date.parse(summary.notBefore.replace(' ', 'T').replace(' UTC', 'Z')) <= Date.parse(summary.notAfter.replace(' ', 'T').replace(' UTC', 'Z'))
      ? '证书不在有效期内' : '证书有效期状态未知';
  }
  if (typeof renderTlsCertificateCard === 'function') {
    // Keep the existing markup, raw-export ID and escaping. Refresh only the
    // explanatory copy, including old result objects that retained a bad label.
    renderTlsCertificateCard = function (cert, exportAttribute = 'data-tls-cert-export') {
      const summary = cert?.summary || {};
      if (cert?.tlcpField && !summary.validDer) return renderTlsTlcpCertificateFieldCard(cert, exportAttribute);
      const validity = validityNote(summary);
      const validityHtml = validity ? `，<span${validity === "证书不在有效期内" ? ' class="tls-cert-invalid"' : ""}>${escapeHtml(validity)}</span>` : '';
      const declared = purpose(summary);
      const tlcpText = declared.description;
      const tlcpLine = cert?.tlcpField ? `<div>TLCP字段: ${escapeHtml(tlcpText)}</div>` : '';
      return { __html: `
      <div class="tls-cert-card">
        ${tlcpLine}
        <div>证书版本: ${escapeHtml(summary.version || '未识别')}</div>
        <div>序列号: ${escapeHtml(summary.serial || '未识别')}</div>
        <div>使用者: ${escapeHtml(summary.subject || '未识别')}</div>
        <div>颁发者: ${escapeHtml(summary.issuer || '未识别')}</div>
        <div>有效期: ${escapeHtml(tlsFriendlyValidity(summary.validity))}${validityHtml}</div>
        <div>签名算法: ${escapeHtml(summary.signatureAlgorithm || '未识别')}</div>
        <div>密钥用法: ${escapeHtml(summary.keyUsage || '未识别')}</div>
        <button class="small-button tls-cert-export" ${exportAttribute}="${escapeHtml(cert.id)}" type="button">导出证书</button>
      </div>` };
    };
  }
  scope.WorkspaceCertificateRoles = Object.freeze({ purpose, tlcpPurpose, validityNote });
})(globalThis);
