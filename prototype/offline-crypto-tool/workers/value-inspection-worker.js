"use strict";
importScripts("../workspace-value-inspection.js?v=20261024-detail1");
self.onmessage = event => {
  const { id, value, format } = event.data || {};
  try {
    const result = WorkspaceValueInspection.inspectValue(value, format);
    self.postMessage({ id, result: { ...result, execution: "worker" } });
  } catch (error) {
    self.postMessage({ id, error: { message: error?.message || String(error), code: error?.code || "INSPECTION_ERROR" } });
  }
};
