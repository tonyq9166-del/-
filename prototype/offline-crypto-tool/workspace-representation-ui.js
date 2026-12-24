/* Representation-only bindings for existing app.js functions. Load after the
 * correctness/encoding adapters. No new cryptography, page or source rewriting. */
(() => {
  'use strict';

cleanGenericWhitespace = function () {
  let changed = false; const failures=[];
  const page = document.querySelector('.tool-page[data-tool-id]');
  if (!page) return;
  const pageId = page.dataset.toolId;
  const compactFormats = /^(?:十六进制|hex|base16|base64(?:url)?|base32(?:hex)?|base58\(radix58\)|base58check|base62|base85\(ascii85\)|z85\(zeromq\))$/i;
  page.querySelectorAll('.field textarea, .field input:not([type="file"])').forEach(control => {
    const field = control.closest('.field');
    if (!field || field.classList.contains('field-output') || control.readOnly || control.disabled ||
        ['checkbox', 'radio', 'hidden', 'button', 'submit','password'].includes(control.type) || /password|passphrase|pin|口令/i.test(field.dataset.fieldId||'')) return;
    let format = getActiveSegment(field);
    if (pageId === 'encoding') {
      if (field.dataset.fieldId !== 'input') return;
      format = activeOption('sourceFormat') || 'UTF-8 字符串';
    }
    const mathScalar = (['big-number', 'logic'].includes(pageId) && ['numberA', 'numberB'].includes(field.dataset.fieldId)) ||
      (pageId === 'mod' && ['numberA', 'modulus', 'exponent'].includes(field.dataset.fieldId)) ||
      (pageId === 'point-op' && field.dataset.fieldId === 'pointQ' && activeOption('operation') === '点乘');
    // Decimal/binary/octal byte groups use whitespace as a delimiter. PEM,
    // JSON, message/password strings and unknown formats are not byte lists.
    let cleaned;
    try {
      cleaned = /^(?:base64(?:url)?|pem)$/i.test(format)&&globalThis.WorkspaceTextMaterial ? WorkspaceTextMaterial.format(control.value,{format:/pem/i.test(format)?'pem':/url/i.test(format)?'base64url':'base64',allowMultiple:true,lineLength:64,maxBytes:128*1048576,maxCharacters:192*1048576}).text :
        format === 'Base45' ? control.value.replace(/[^\S ]/g, '') :
        compactFormats.test(format) || (mathScalar && format === '十进制') ? normalizeText(control.value) : control.value;
    } catch(error) { failures.push(error.message||String(error)); return; }
    if (cleaned === control.value) return;
    control.value = cleaned; changed = true;
    control.dispatchEvent(new Event('input', { bubbles: true }));
  });
  setOperationStatus(failures.length?'warn':changed ? 'success' : 'warn', failures.length?`未格式化无效材料：${failures.join('；')}`:changed ?
    '编码数据已格式化。' : '编码数据无需调整。');
};

cleanWhitespaceInGcm = function () {
  return cleanGenericWhitespace();
};

function asn1SignedIntegerValue(bytes) {
  if (!bytes.length) throw new Error('ASN.1整数内容不能为空。');
  const value = scalarFromBytes(bytes);
  return (bytes[0] & 0x80) ? value - (1n << BigInt(bytes.length * 8)) : value;
}

asn1IntegerText = function (bytes) {
  if (!bytes.length) return '空整数内容（没有数值）';
  if (bytes.length <= 16) return `${asn1SignedIntegerValue(bytes).toString(10)} (0x${bytesToHex(bytes)})`;
  return `${bytes[0] & 0x80 ? '负数补码：' : ''}0x${bytesToHex(bytes)}`;
};

asn1IntegerFromNode = function (node) {
  if (!node?.valueHex) return "";
  try {
    return asn1SignedIntegerValue(hexToBytes(node.valueHex)).toString(10);
  } catch {
    return "";
  }
};

  const originalFullValue = typeof asn1FullValueText === 'function' ? asn1FullValueText : null;
  if (originalFullValue) asn1FullValueText = function (node, bytes, kb) {
    return !node.constructed && node.tagClass === 0 && node.tagNumber === 10
      ? asn1IntegerText(bytes) : originalFullValue(node, bytes, kb);
  };
  // The visible tree uses a separate friendly-value path from valueText. Use
  // the same signed interpretation there and retain every original content
  // byte (including a sign-protection 00); empty content has no numeric value.
  if (typeof asn1IntegerDisplay === 'function') asn1IntegerDisplay = function (node) {
    return asn1IntegerText(node?.valueHex ? hexToBytes(node.valueHex) : new Uint8Array());
  };
  const originalLeafValue = typeof asn1LeafFriendlyValue === 'function' ? asn1LeafFriendlyValue : null;
  if (originalLeafValue) asn1LeafFriendlyValue = function (node, ...args) {
    const universal = node?.tagClass === 0 || node?.tagClass === 'universal';
    return universal && !node.constructed && !node.children?.length && [2, 10].includes(node.tagNumber)
      ? asn1IntegerDisplay(node) : originalLeafValue.call(this, node, ...args);
  };
  const originalTagName = typeof asn1TagName === 'function' ? asn1TagName : null;
  if (originalTagName) asn1TagName = function (node, ...args) {
    return node?.tagClass === 0 && node.tagNumber === 10 ? 'ENUMERATED' : originalTagName.call(this, node, ...args);
  };
  const originalFieldState = fieldWithSavedState;
  fieldWithSavedState = function (field, ...args) {
    const value = originalFieldState.call(this, field, ...args);
    return field.output && field.segments?.length === 1 && field.segments[0] === '字符串'
      ? { ...value, active: '字符串' } : value;
  };
  // Capture a result's actual representation before publication not when a
  // later selection merely asks for a different future output format.
  const originalOutput = typeof setOutputText === 'function' ? setOutputText : null;
  if (originalOutput) setOutputText = function (text) {
    if (state.activePage !== 'encoding' || !fieldById('result')) return originalOutput.call(this, text);
    const form = formStateFor('encoding'), previous = form.encodingOutputView;
    form.encodingOutputView = { value: String(text), format: activeOption('targetFormat') || 'URL 编码' };
    try { const result = originalOutput.call(this, text);
      document.dispatchEvent(new CustomEvent('workspace:output-changed', { detail: { pageId: 'encoding', fieldId: 'result' } }));
      return result;
    } catch (error) {
      if (previous) form.encodingOutputView = previous; else delete form.encodingOutputView;
      throw error;
    }
  };
})();
