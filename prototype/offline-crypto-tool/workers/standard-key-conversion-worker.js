'use strict';
importScripts('../workspace-certificate-conversion-core.js?v=20261026-p7-material1', '../workspace-standard-key-formats.js?v=20260925-deep-combinations1');
let started = false;
self.onmessage = async event => {
  if (started) return;
  const {id, request} = event.data || {};
  if (typeof id !== 'string' || id.length > 40) return;
  started = true;
  try {
    const files = await WorkspaceStandardKeyFormats.convert(request);
    self.postMessage({id, files});
  } catch (error) {
    self.postMessage({id, error: error?.message || '标准密钥转换失败。'});
  }
};
