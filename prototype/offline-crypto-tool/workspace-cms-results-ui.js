/* CMS facts are supplied by the parser/native verifier. This module never
 * verifies signatures, rebuilds signed bytes, or promotes a certificate to trust. */
(function (scope) {
  'use strict';
  const PAGE_SIZE = 20, VALUE_PAGE = 4096, mounts = new WeakMap();
  const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const text = value => typeof value === 'string' ? value : '';
  const integer = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;
  const statusNames = Object.freeze({ valid: '通过', passed: '通过', invalid: '不通过', failed: '不通过', unsupported: '不支持', 'not-checked': '未检查', 'not-run': '未执行', 'not-reported': '未报告', 'not-applicable': '不适用', 'missing-material': '缺少材料', 'non-der-compatible': 'BER 包装兼容', parsed: '已解析', computed: '已计算', generated: '已生成' });
  const tone = status => ['valid', 'passed'].includes(status) ? 'success' : ['invalid', 'failed'].includes(status) ? 'error' : ['unsupported', 'missing-material', 'non-der-compatible'].includes(status) ? 'warning' : 'neutral';
  function checkValue(value) { return { status: text(value?.status) || 'not-checked', detail: text(value?.detail), expected: text(value?.expected), actual: text(value?.actual) }; }
  function algorithm(value) { return { name: text(value?.name), oid: text(value?.oid) }; }
  function byteLength(value) {
    const s = text(value); if (!s) return 0;
    return Math.max(0, Math.floor(s.length * 3 / 4) - (s.endsWith('==') ? 2 : s.endsWith('=') ? 1 : 0));
  }
  function normalize(raw, options = {}) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new TypeError('CMS 结果须为结构化对象。');
    const certificates = (Array.isArray(raw.certificates) ? raw.certificates : []).map((item, i) => ({
      index: integer(item?.index) || i + 1, subject: text(item?.subject), issuer: text(item?.issuer),
      serialNumber: text(item?.serialNumber), notBefore: text(item?.notBefore), notAfter: text(item?.notAfter), der: text(item?.der)
    }));
    const signers = (Array.isArray(raw.signerDetails) ? raw.signerDetails : []).map((item, i) => ({
      index: integer(item?.index) || i + 1, subject: text(item?.subject), issuer: text(item?.issuer), serialNumber: text(item?.serialNumber),
      identifier: text(item?.identifier) || text(item?.subjectKeyIdentifier), certificateIndex: integer(item?.certificateIndex),
      certificateDER: text(item?.certificateDER), digestAlgorithm: algorithm(item?.digestAlgorithm), signatureAlgorithm: algorithm(item?.signatureAlgorithm),
      signature: text(item?.signature), signedAttributes: text(item?.signedAttributes), actualSignatureInput: text(item?.actualSignatureInput),
      signatureInputSource: text(item?.signatureInputSource), actualSignatureInputLength: Number.isSafeInteger(item?.actualSignatureInputLength) && item.actualSignatureInputLength >= 0 ? item.actualSignatureInputLength : null,
      digest: checkValue(item?.digest), mathematicalSignature: checkValue(item?.mathematicalSignature),
      attributes: checkValue(item?.attributes), attributesEncoding: checkValue(item?.attributesEncoding),
      signingTime: { ...checkValue(item?.signingTime), value: text(item?.signingTime?.value) },
      chain: checkValue(item?.chain), trust: checkValue(item?.trust), verified: item?.verified === true, detail: text(item?.detail)
    }));
    const knownCount = integer(raw.signers), contentPresent = raw.contentPresent === true;
    return {
      version: 1, action: ['parse', 'verify', 'sign'].includes(options.action) ? options.action : 'verify',
      parsed: raw.parsed === true, containerKind: text(raw.containerKind) || (certificates.length && !signers.length && !knownCount ? 'certificateBundle' : 'signedData'),
      contentPresent, content: text(raw.content), contentSource: text(raw.contentSource) || (contentPresent ? 'embedded' : 'missing'),
      contentSelection: checkValue(raw.contentSelection),
      certificateCount: certificates.length, signerCount: signers.length || knownCount, certificates, signers,
      verified: raw.verified === true && (signers.length > 0 || knownCount > 0), detail: text(raw.detail),
      source: text(options.source), rawSignerDetailsAvailable: Array.isArray(raw.signerDetails)
    };
  }
  function stateFor(value = {}) {
    const open = Array.isArray(value.open) ? value.open.filter(x => typeof x === 'string' && /^[a-z0-9-]{1,96}$/.test(x)).slice(0, 100) : [];
    const valuePages = {};
    for (const [key, page] of Object.entries(value.valuePages || {}).slice(0, 100)) if (/^[a-z0-9-]{1,96}$/.test(key)) valuePages[key] = integer(page);
    return { signerPage: integer(value.signerPage), certificatePage: integer(value.certificatePage), open, valuePages };
  }
  const labelStatus = status => statusNames[status] || '未确定';
  function statusLine(label, value) {
    return `<div class="cms-check cms-tone-${tone(value.status)}"><span class="cms-check-icon" aria-hidden="true"></span><span>${esc(label)}：${esc(labelStatus(value.status))}${value.detail ? `<span class="cms-secondary"> · ${esc(value.detail)}</span>` : ''}</span></div>`;
  }
  function algorithmHtml(value) { return `${esc(value.name || value.oid || '未识别')}${value.name && value.oid ? `<span class="cms-oid">${esc(value.oid)}</span>` : ''}`; }
  function preview(value, limit = 96) { const s = text(value); return s.length > limit ? s.slice(0, limit) + '…' : s; }
  function contentLabel(model) {
    if (model.containerKind === 'certificateBundle') return '不适用（仅证书）';
    return model.contentSource === 'embedded' ? '容器内嵌原文' : model.contentSource === 'external' ? '本次提供的外置原文' : '缺少外置原文';
  }
  function disclosure(key, label, state, meta = '') {
    return `<details class="cms-value" data-cms-value="${esc(key)}"${state.open.includes(key) ? ' open' : ''}><summary>${esc(label)}${meta ? `<span class="cms-secondary"> · ${esc(meta)}</span>` : ''}</summary><div class="cms-value-body" data-cms-value-body></div></details>`;
  }
  function pager(kind, total, index) {
    const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    return total > PAGE_SIZE ? `<nav class="cms-pagination" aria-label="${kind === 'signer' ? '签名者' : '证书'}分页"><span>第 ${index + 1} / ${pages} 页 · 共 ${total} 项</span><button type="button" data-cms-page="${kind}" data-cms-delta="-1"${index ? '' : ' disabled'}>上一页</button><button type="button" data-cms-page="${kind}" data-cms-delta="1"${index < pages - 1 ? '' : ' disabled'}>下一页</button></nav>` : '';
  }
  function safePage(page, total) { return Math.min(integer(page), Math.max(0, Math.ceil(total / PAGE_SIZE) - 1)); }
  function contentCell(model, signer, state) {
    if (model.contentSource === 'missing') return '<span class="cms-tone-warning">未提供</span><span class="cms-secondary">分离签名需要完整原文</span>';
    return `<span>${esc(contentLabel(model))}</span><span class="cms-secondary">${byteLength(model.content).toLocaleString()} 字节 · ${model.verified ? '整体校验通过' : '内容已取得，验证结论见右列'}</span>${disclosure(`signer-${signer.index}-content`, '查看原文', state)}`;
  }
  function signerTable(model, state) {
    if (!model.signers.length) return `<p class="cms-note">${model.containerKind === 'certificateBundle' ? '此 P7B 仅包含证书，没有签名者或可验签的签名值。' : model.signerCount ? '旧结果仅记录签名者数量，未保存逐项数据；完整历史报告仍保留。' : '未发现签名者。'}</p>`;
    const page = safePage(state.signerPage, model.signers.length), rows = model.signers.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
    return `<div class="cms-table-region" tabindex="0" role="region" aria-label="签名者、算法、证书、原文、签名值及验证结果"><table class="cms-signers-table"><caption class="cms-sr-only">P7 签名者明细</caption><thead><tr>${['签名者', '算法', '证书', '原文', '签名值', '验证结果'].map(x => `<th scope="col">${x}</th>`).join('')}</tr></thead><tbody>${rows.map(signer => {
      const certificate = model.certificates.find(item => item.index === signer.certificateIndex);
      return `<tr><td data-label="签名者"><strong>${esc(preview(signer.subject || signer.identifier || `签名者 ${signer.index}`))}</strong>${signer.serialNumber ? `<span class="cms-secondary cms-mono">序列号：${esc(signer.serialNumber)}</span>` : ''}${signer.issuer ? `<span class="cms-secondary">签发者：${esc(preview(signer.issuer, 64))}</span>` : ''}${signer.subject.length > 96 || signer.issuer.length > 64 || signer.identifier ? disclosure(`signer-${signer.index}-identity`, '完整签名者信息', state) : ''}</td>
        <td data-label="算法"><span class="cms-field-label">摘要</span>${algorithmHtml(signer.digestAlgorithm)}<span class="cms-field-label">签名</span>${algorithmHtml(signer.signatureAlgorithm)}</td>
        <td data-label="证书">${certificate ? `<span>证书 ${certificate.index}</span><span class="cms-secondary">${esc(preview(certificate.subject || '主题未报告', 72))}</span>${disclosure(`cert-${certificate.index}`, '查看证书', state, `${byteLength(certificate.der).toLocaleString()} 字节`)}` : signer.certificateDER ? disclosure(`signer-${signer.index}-certificate`, '查看签名证书', state) : '<span class="cms-tone-warning">未匹配到证书</span>'}</td>
        <td data-label="原文">${contentCell(model, signer, state)}</td>
        <td data-label="签名值">${signer.signature ? `<span class="cms-mono">${byteLength(signer.signature).toLocaleString()} 字节</span>${disclosure(`signer-${signer.index}-signature`, '查看签名值', state)}` : '未报告'}</td>
        <td data-label="验证结果">${statusLine('摘要', signer.digest)}${signer.attributes.status === 'invalid' ? statusLine('签名属性', signer.attributes) : ''}${['invalid', 'non-der-compatible'].includes(signer.attributesEncoding.status) ? statusLine('属性编码', signer.attributesEncoding) : ''}${statusLine('数学验签', signer.mathematicalSignature)}${statusLine('证书链', signer.chain)}${statusLine('信任', signer.trust)}${disclosure(`signer-${signer.index}-checks`, '检查数据', state)}</td></tr>`;
    }).join('')}</tbody></table></div>${pager('signer', model.signers.length, page)}`;
  }
  function renderCertificates(input, options = {}) {
    const certificates = Array.isArray(input) ? input : input.certificates || [], state = stateFor(options.state);
    if (!certificates.length) return '<p class="cms-note">容器中未报告证书。</p>';
    const page = safePage(state.certificatePage, certificates.length);
    return `<div class="cms-table-region" tabindex="0" role="region" aria-label="容器内证书明细"><table class="cms-certificates-table"><caption class="cms-sr-only">容器内证书</caption><thead><tr>${['证书', '主题 / 签发者', '序列号', '有效期', '原始证书'].map(x => `<th scope="col">${x}</th>`).join('')}</tr></thead><tbody>${certificates.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map(c => `<tr><td data-label="证书">${esc(c.index)}</td><td data-label="主题 / 签发者">${esc(c.subject || '未报告')}<span class="cms-secondary">签发者：${esc(c.issuer || '未报告')}</span></td><td data-label="序列号" class="cms-mono">${esc(c.serialNumber || '未报告')}</td><td data-label="有效期">${esc(c.notBefore || '未报告')}<span class="cms-secondary">至 ${esc(c.notAfter || '未报告')}</span></td><td data-label="原始证书">${c.der ? disclosure(`cert-${c.index}`, '查看 / 复制', state, `${byteLength(c.der).toLocaleString()} 字节`) : '未保存 DER'}</td></tr>`).join('')}</tbody></table></div>${pager('certificate', certificates.length, page)}`;
  }
  function render(input, options = {}) {
    const model = input.version === 1 && Array.isArray(input.signers) ? input : normalize(input, options), state = stateFor(options.state);
    const bundle = model.containerKind === 'certificateBundle', summary = bundle ? `已解析证书包 · ${model.certificateCount} 张证书 · 无签名者` : `${model.action === 'parse' ? 'P7 结构解析' : model.action === 'sign' ? 'P7 签名生成' : 'P7 验签'} · ${model.signerCount} 个签名者 · ${model.certificateCount} 张证书`;
    return `<section class="cms-results" data-cms-results aria-label="P7 结构与签名结果"><div class="cms-result-heading"><p>${esc(summary)}</p><div class="cms-report-actions"><button type="button" data-cms-copy-report>复制完整报告</button><button type="button" data-cms-download-report>保存完整报告</button></div></div>${model.source ? `<p class="cms-note">来源：${esc(model.source)}</p>` : ''}${!bundle && model.action === 'verify' ? `<p class="cms-overall cms-tone-${model.verified ? 'success' : 'warning'}">整体校验：${model.verified ? '通过' : '未通过或未完成，见各项检查'}</p>` : model.action === 'sign' ? '<p class="cms-note">已生成签名容器；下表展示实际封装，独立验签与信任另行执行。</p>' : ''}${model.contentSelection.status === 'invalid' ? `<p class="cms-overall cms-tone-error">原文对应：不通过 · ${esc(model.contentSelection.detail || '内嵌原文与明确提供的外置原文不同。')}</p>` : ''}${model.detail ? `<p class="cms-note">${esc(model.detail)}</p>` : ''}${signerTable(model, state)}${model.certificates.length ? `<details class="cms-certificate-list" data-cms-panel="certificates"${bundle || state.open.includes('certificates') ? ' open' : ''}><summary>容器内证书（${model.certificates.length} 张）</summary>${renderCertificates(model, { state })}</details>` : ''}<p class="cms-note">证书链与信任分别显示；证书可解析、摘要一致或数学验签通过，均不能单独证明签名者身份可信。</p><p class="cms-copy-feedback" data-cms-feedback role="status" aria-live="polite"></p></section>`;
  }
  function valueFor(model, key) {
    const signerMatch = /^signer-(\d+)-(content|signature|certificate|checks|identity)$/.exec(key), certMatch = /^cert-(\d+)$/.exec(key);
    if (certMatch) { const c = model.certificates.find(x => x.index === Number(certMatch[1])); return c ? { label: `证书 ${c.index} DER（Base64）`, value: c.der, certificate: true } : null; }
    if (!signerMatch) return null;
    const signer = model.signers.find(x => x.index === Number(signerMatch[1])); if (!signer) return null;
    const kind = signerMatch[2];
    if (kind === 'checks') return { label: `签名者 ${signer.index} 检查数据`, checks: signer };
    if (kind === 'identity') return { label: `签名者 ${signer.index} 完整信息`, plainText: true, value: [`主题：${signer.subject || '未报告'}`, `标识：${signer.identifier || '未报告'}`, `签发者：${signer.issuer || '未报告'}`, `序列号：${signer.serialNumber || '未报告'}`, `关联证书：${signer.certificateIndex || '未匹配'}`].join('\n') };
    if (kind === 'content') return { label: contentLabel(model), value: model.content, content: true };
    if (kind === 'certificate') return { label: `签名者 ${signer.index} 证书 DER（Base64）`, value: signer.certificateDER, certificate: true };
    return { label: `签名者 ${signer.index} 签名值（Base64）`, value: signer.signature };
  }
  const wrap64 = value => text(value).replace(/.{1,64}/g, '$&\n').trimEnd();
  function checksText(signer) {
    return [
      `摘要：${labelStatus(signer.digest.status)}${signer.digest.detail ? ' · ' + signer.digest.detail : ''}`,
      `期望摘要（Base64）：${signer.digest.expected || '未报告'}`, `实际摘要（Base64）：${signer.digest.actual || '未报告'}`,
      `数学验签：${labelStatus(signer.mathematicalSignature.status)}${signer.mathematicalSignature.detail ? ' · ' + signer.mathematicalSignature.detail : ''}`,
      `签名属性：${labelStatus(signer.attributes.status)}${signer.attributes.detail ? ' · ' + signer.attributes.detail : ''}`,
      `签名属性接收编码：${labelStatus(signer.attributesEncoding.status)}${signer.attributesEncoding.detail ? ' · ' + signer.attributesEncoding.detail : ''}`,
      `签名时间：${signer.signingTime.value || '未报告'} · ${labelStatus(signer.signingTime.status)}${signer.signingTime.detail ? ' · ' + signer.signingTime.detail : ''}`,
      `真实签名输入来源：${signer.signatureInputSource === 'signedAttributes' ? '原始签名属性 DER SET' : signer.signatureInputSource === 'content' ? '完整原文字节（共用原文，不重编码）' : '未报告'}`,
      `真实签名输入长度：${signer.actualSignatureInputLength === null ? '未报告' : signer.actualSignatureInputLength + ' 字节'}`,
      signer.actualSignatureInput ? `真实签名输入（Base64）：\n${wrap64(signer.actualSignatureInput)}` : '',
      signer.signedAttributes ? `原始签名属性（Base64）：\n${wrap64(signer.signedAttributes)}` : '',
      `证书链：${labelStatus(signer.chain.status)}${signer.chain.detail ? ' · ' + signer.chain.detail : ''}`,
      `信任：${labelStatus(signer.trust.status)}${signer.trust.detail ? ' · ' + signer.trust.detail : ''}`
    ].filter(Boolean).join('\n');
  }
  function toText(input, options = {}) {
    const model = input.version === 1 && Array.isArray(input.signers) ? input : normalize(input, options);
    return [
      `类型：${model.containerKind === 'certificateBundle' ? 'P7B 证书包（无签名者）' : 'CMS/PKCS#7 SignedData'}`,
      `结构解析：${model.parsed ? '已完成' : '未报告'}`, `签名者数量：${model.signerCount}`, `证书数量：${model.certificateCount}`, `原文对应：${labelStatus(model.contentSelection.status)}${model.contentSelection.detail ? ' · ' + model.contentSelection.detail : ''}`, model.source ? `来源：${model.source}` : '', model.detail,
      ...model.signers.flatMap(s => [`\n签名者 ${s.index}`, `主题：${s.subject || s.identifier || '未报告'}`, `签发者：${s.issuer || '未报告'}`, `序列号：${s.serialNumber || '未报告'}`, `证书编号：${s.certificateIndex || '未匹配'}`, `摘要算法：${s.digestAlgorithm.name} ${s.digestAlgorithm.oid}`, `签名算法：${s.signatureAlgorithm.name} ${s.signatureAlgorithm.oid}`, checksText(s), `签名值（Base64）：\n${wrap64(s.signature)}`, s.certificateDER ? `签名证书 DER（Base64）：\n${wrap64(s.certificateDER)}` : '']),
      `\n原文来源：${contentLabel(model)}`, `原文字节数：${byteLength(model.content)}`, model.containerKind === 'certificateBundle' ? '证书包不包含待验签原文。' : model.contentSource !== 'missing' ? `原文（Base64）：\n${wrap64(model.content)}` : '尚无原文，未把缺少材料视为内容为空。',
      ...model.certificates.flatMap(c => [`\n证书 ${c.index}`, `主题：${c.subject}`, `签发者：${c.issuer}`, `序列号：${c.serialNumber}`, `有效期：${c.notBefore} 至 ${c.notAfter}`, `证书 DER（Base64）：\n${wrap64(c.der)}`]),
      '\n证书链与信任分别显示；以上不构成标准认证或身份信任结论。'
    ].filter(Boolean).join('\n');
  }
  function modelToJson(model) { return JSON.stringify(model, null, 2); }
  function decodeSmallPreview(base64) {
    try {
      const raw = atob(base64.slice(0, 344)), bytes = Uint8Array.from(raw, c => c.charCodeAt(0));
      const decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes, { stream: true });
      return /[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(decoded) ? '' : decoded.slice(0, 240);
    } catch { return ''; }
  }
  function captureUiState(host) { return stateFor(mounts.get(host)?.state); }
  function mount(host, input, options = {}) {
    if (!host || typeof host.replaceChildren !== 'function') throw new TypeError('CMS 结果容器无效。');
    mounts.get(host)?.destroy();
    const model = input.version === 1 && Array.isArray(input.signers) ? input : normalize(input, options), state = stateFor(options.state);
    const notify = () => { try { options.onState?.(stateFor(state)); } catch { /* State observation cannot alter verification facts. */ } };
    const message = value => { const node = host.querySelector('[data-cms-feedback]'); if (node) node.textContent = value; };
    const copy = async value => {
      try {
        if (typeof options.onCopy === 'function') { if (await options.onCopy(value) === false) throw new Error('复制失败'); }
        else await navigator.clipboard.writeText(value);
        message('已复制完整数据。');
      } catch { message('复制失败，请保存完整报告或选中数据复制。'); }
    };
    function fillValue(details) {
      const key = details.dataset.cmsValue, value = valueFor(model, key), body = details.querySelector('[data-cms-value-body]');
      if (!value || !body) return;
      const full = value.checks ? checksText(value.checks) : value.value, pageCount = Math.max(1, Math.ceil(full.length / VALUE_PAGE));
      const page = Math.min(state.valuePages[key] || 0, pageCount - 1); state.valuePages[key] = page;
      const first = page * VALUE_PAGE, last = Math.min(full.length, first + VALUE_PAGE), preview = full.slice(first, last);
      const originalPreview = value.content && !page ? decodeSmallPreview(full) : '';
      body.innerHTML = `${originalPreview ? `<p class="cms-field-label">UTF-8 预览（最多 240 字符；完整原字节见 Base64）</p><pre class="cms-original-preview">${esc(originalPreview)}</pre>` : ''}<p class="cms-value-meta">${esc(value.label)}${value.checks || value.plainText ? '' : ` · ${byteLength(full).toLocaleString()} 字节`}${full.length > VALUE_PAGE ? ` · 当前显示第 ${first + 1}–${last} / ${full.length} 个编码字符` : ''}</p><pre class="cms-encoded-value" tabindex="0" aria-label="${esc(value.label)}">${esc(value.checks || value.plainText ? preview : wrap64(preview) || '（空原文，0 字节）')}</pre><div class="cms-value-actions"><button type="button" data-cms-copy-value="${esc(key)}">复制完整${value.checks ? '检查数据' : value.plainText ? '签名者信息' : value.content ? '原文 Base64' : value.certificate ? '证书 Base64' : '签名值 Base64'}</button>${full.length > VALUE_PAGE ? `<button type="button" data-cms-value-page="${esc(key)}" data-cms-delta="-1"${page ? '' : ' disabled'}>上一段</button><span>第 ${page + 1} / ${pageCount} 段</span><button type="button" data-cms-value-page="${esc(key)}" data-cms-delta="1"${page < pageCount - 1 ? '' : ' disabled'}>下一段</button>` : ''}</div>`;
    }
    function draw() {
      host.innerHTML = render(model, { state });
      for (const details of host.querySelectorAll('[data-cms-value][open]')) fillValue(details);
    }
    const toggle = event => {
      const details = event.target;
      if (details?.tagName !== 'DETAILS') return;
      const key = details.dataset.cmsValue || details.dataset.cmsPanel; if (!key) return;
      if (details.open) { if (!state.open.includes(key) && state.open.length < 100) state.open.push(key); if (details.dataset.cmsValue) fillValue(details); }
      else { state.open = state.open.filter(x => x !== key); if (details.dataset.cmsValue) details.querySelector('[data-cms-value-body]')?.replaceChildren(); }
      notify();
    };
    const click = event => {
      const button = event.target.closest('button'); if (!button || !host.contains(button) || button.disabled) return;
      if (button.hasAttribute('data-cms-copy-report')) void copy(toText(model));
      else if (button.hasAttribute('data-cms-download-report')) {
        if (typeof options.onDownload === 'function') {
          try { Promise.resolve(options.onDownload(toText(model), 'P7-完整报告.txt')).catch(() => message('报告保存未完成；完整结果仍保留。')); }
          catch { message('报告保存未完成；完整结果仍保留。'); }
          return;
        }
        const blob = new Blob([toText(model)], { type: 'text/plain;charset=utf-8' }), url = URL.createObjectURL(blob), anchor = document.createElement('a');
        anchor.href = url; anchor.download = 'P7-完整报告.txt'; anchor.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); message('已准备完整报告下载。');
      } else if (button.dataset.cmsCopyValue) { const value = valueFor(model, button.dataset.cmsCopyValue); if (value) void copy(value.checks ? checksText(value.checks) : value.plainText ? value.value : wrap64(value.value)); }
      else if (button.dataset.cmsPage) {
        const type = button.dataset.cmsPage, key = type === 'signer' ? 'signerPage' : 'certificatePage', length = type === 'signer' ? model.signers.length : model.certificates.length;
        state[key] = safePage(state[key] + Number(button.dataset.cmsDelta), length); draw(); notify();
        host.querySelector(`.cms-${type === 'signer' ? 'signers' : 'certificates'}-table`)?.closest('[role=region]')?.focus();
      } else if (button.dataset.cmsValuePage) {
        const key = button.dataset.cmsValuePage, value = valueFor(model, key), length = (value?.checks ? checksText(value.checks) : value?.value || '').length;
        state.valuePages[key] = Math.max(0, Math.min((state.valuePages[key] || 0) + Number(button.dataset.cmsDelta), Math.max(0, Math.ceil(length / VALUE_PAGE) - 1)));
        for (const node of host.querySelectorAll('[data-cms-value]')) if (node.dataset.cmsValue === key && node.open) fillValue(node);
        notify();
      }
    };
    host.addEventListener('toggle', toggle, true); host.addEventListener('click', click);
    const binding = { model, state, destroy() { host.removeEventListener('toggle', toggle, true); host.removeEventListener('click', click); mounts.delete(host); } };
    mounts.set(host, binding); draw(); return binding;
  }
  scope.WorkspaceCmsResultsUi = Object.freeze({ normalize, render, renderCertificates, mount, captureUiState, toText, modelToJson, limits: Object.freeze({ pageSize: PAGE_SIZE, valueCharacters: VALUE_PAGE }) });
})(globalThis);
