'use strict';
importScripts('../workspace-asn1-builder.js?v=20260919-planned-workflows1');
let started = false;
self.onmessage = event => {
  const { id, root } = event.data || {};
  if (typeof id !== 'string' || !id.length || id.length > 40 || started) return;
  started = true;
  try {
    const der = WorkspaceAsn1Builder.build(root), report = WorkspaceAsn1Builder.inspect(der);
    self.postMessage({ id, der, warnings: report.warnings }, [der.buffer]);
  } catch (error) {
    self.postMessage({ id, error: error?.message || 'ASN.1生成失败', path: error?.path, field: error?.field });
  }
};
