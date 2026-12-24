/* Certificate Format Check scope, per the user's 2026-09-18 clarification.
 * KeyUsage and BasicConstraints keep the original category-specific checks.
 * Only extension processing and CRL distribution points are display-only.
 * The 2026-10-26 UI scope keeps signature verification in the chain action.
 */
(() => {
  'use strict';
  const display = (name, value, note) => ({ name, value, note, checked: false, ok: null });
  const checked = (name, value, note, ok) => ({ name, value, note, checked: true, ok: Boolean(ok) });
  const valueText = value => value === undefined || value === null || value === '' ? '-' : String(value);
  const verdict = row => row.checked ? row.ok ? '符合' : '不符合' : '-';

  function rowsFor(summary, kind) {
    const contentOk = certContentComplete(summary);
    const rsaSignature = /RSA/i.test(summary.signatureAlgorithm) || /^1\.2\.840\.113549\.1\.1\./.test(summary.signatureAlgorithmOid || '');
    const signatureOk = !rsaSignature && certSignatureAlgorithmOk(summary);
    const publicKeyOk = certPublicKeyAlgorithmOk(summary);
    const keyUsageOk = certKeyUsageOk(summary, kind);
    const basicOk = certBasicConstraintsOk(summary, kind);
    const extensionContent=[...new Set([...(summary.extensionIssues||[]),...(summary.criticalExtensionIssues||[])])].join('；');
    const hasCrl=typeof summary.crlPoints==='string'&&summary.crlPoints.trim()&&!/^(?:未识别|未提供|未知|无|-)$/u.test(summary.crlPoints.trim());
    return [
      checked('使用者', summary.subject, '-', !unknownValue(summary.subject)),
      checked('颁发者', summary.issuer, '-', !unknownValue(summary.issuer)),
      checked('有效期', summary.validity, summary.isWithinValidity ? '证书当前处于有效期内' : '证书不在有效期内或有效期字段不完整', summary.isWithinValidity),
      checked('签名算法', summary.signatureAlgorithm, rsaSignature || signatureOk ? '-' : '算法不符合或未识别', signatureOk),
      checked('公钥参数', `${summary.publicKeyAlgorithm} · ${summary.publicKeyBits || '未知'} 位`, /RSA/i.test(summary.publicKeyAlgorithm) || publicKeyOk ? '-' : '参数不符合或未识别', publicKeyOk),
      checked('密钥用法', summary.keyUsage, keyUsageOk ? '密钥用法符合当前证书类别' : '密钥用法缺失或不符合当前证书类别', keyUsageOk),
      checked('基本约束', summary.basicConstraints, basicOk ? '基本约束符合当前证书类别' : '基本约束缺失或不符合当前证书类别', basicOk),
      ...(extensionContent?[display('扩展处理',extensionContent,'仅展示解析信息。')]:[]),
      ...(hasCrl?[display('CRL分发点', summary.crlPoints, '仅显示地址。')]:[]),
      checked('证书内容完整', contentOk ? '完整' : '不完整', contentOk ? '证书主体、公钥和签名字段完整' : '证书关键字段缺失或无法解析', contentOk),
    ];
  }

  function render(rows, summary) {
    // A dash is not a passing check. Display-only rows do not affect overall.
    const overall = rows.filter(row => row.checked).every(row => row.ok);
    const text = [
      '证书格式检查结果',
      `总体结果：${overall ? '符合' : '不符合'}`,
      summary.error ? `解析提示：${summary.error}` : '',
      '检查项\t值\t说明\t检查结果',
      ...rows.map(row => [row.name, valueText(row.value), valueText(row.note), verdict(row)].join('\t')),
    ].filter(Boolean).join('\n');
    const html = `
      <div class="cert-analysis-heading">
        <strong>证书格式检查结果</strong>
        <span class="table-tag ${overall ? 'match' : 'mismatch'}">${overall ? '符合' : '不符合'}</span>
      </div>
      ${summary.error ? `<div class="cert-chain-alert">${escapeHtml(summary.error)}</div>` : ''}
      <table class="result-table cert-check-table">
        <thead><tr><th>检查项</th><th>值</th><th>说明</th><th>检查结果</th></tr></thead>
        <tbody>${rows.map(row => `
          <tr${row.checked ? ` class="${row.ok ? 'cert-row-pass' : 'cert-row-fail'}"` : ''}>
            <td>${escapeHtml(row.name)}</td>
            <td class="hash-value-cell">${escapeHtml(valueText(row.value))}</td>
            <td>${escapeHtml(valueText(row.note))}</td>
            <td>${row.checked ? `<span class="table-tag ${row.ok ? 'match' : 'mismatch'}">${verdict(row)}</span>` : '-'}</td>
          </tr>`).join('')}
        </tbody>
      </table>`;
    return { text, html, overall, checkScope: {
      keyUsage: true, basicConstraints: true, extensionProcessing: false, crlDistributionPoints: false,
    } };
  }

  // Only the format action calls this entry. Do not change the shared parser,
  // certificatePathConstraintIssues or the separate certificate-chain action.
  certComplianceResult = async function(bytes) {
    const summary = x509SummaryFromBytes(bytes);
    const kind = certNodeKind(activeCertFormatNode());
    return render(rowsFor(summary, kind), summary);
  };
})();
