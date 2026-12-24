((scope) => {
  "use strict";
  const ids = Object.freeze(["tls", "ssh", "ipsec", "ukey", "tcp", "sip"]);
  function acceptsFrame(id, frame) {
    // Manual APDU inspection deliberately accepts heuristic byte candidates.
    // Automatic capture discovery needs an actual supported USB encapsulation;
    // TLS ciphertext that happens to resemble an APDU is not UKey traffic.
    return id !== "ukey" || frame.linkType === 249;
  }
  async function analyzeFrames(frames, context = {}, runtime = {}) {
    if (!Array.isArray(frames) || typeof runtime.analyze !== "function") throw new TypeError("缺少捕获帧或协议解析器。");
    const check = () => {
      if (context.signal?.aborted) throw new DOMException("已取消综合解析。", "AbortError");
      if (runtime.checkCancelled?.() === true) throw new DOMException("已取消综合解析。", "AbortError");
    };
    const snapshot = frames.slice(), analyses = Object.create(null), failures = [];
    const inventory = new Map();
    for (const frame of snapshot) {
      check();
      const label = frame.parsed?.layer4 || frame.parsed?.layer3 || frame.parsed?.layer2 || `链路类型 ${frame.linkType ?? "未知"}`;
      inventory.set(label, (inventory.get(label) || 0) + 1);
    }
    // Optional for historical standalone dispatch callers; the application
    // loads the pure original-frame classifier before this dispatcher.
    const packetProtocolInventory = scope.WorkspaceCaptureInventory?.summarize(snapshot, check) || [];
    for (let i = 0; i < ids.length; i++) {
      const id = ids[i];
      check();
      runtime.onProgress?.({ parser: id, completed: i, total: ids.length });
      check();
      try {
        // Adapters receive original frame objects from this one capture and
        // delegate to existing analyzers, not port-name-only substitutes.
        const result = await runtime.analyze(id, snapshot.filter(frame => acceptsFrame(id, frame)), context);
        check();
        if (!result || !Array.isArray(result.rows)) throw new Error("协议解析器未返回有效会话列表。");
        // A different open page's controls must not hide unified results.
        // Keep original row objects: certificate IDs and walkthrough WeakMaps
        // are associated with these exact objects by existing adapters.
        analyses[id] = { ...result, filters: {}, filteredRows: result.rows };
      } catch (error) {
        check();
        if (error?.name === "AbortError") throw error;
        failures.push({ parser: id, message: String(error?.message || error) });
      }
      await runtime.yield?.();
    }
    check();
    runtime.onProgress?.({ completed: ids.length, total: ids.length });
    check();
    return {
      source: context.source || "", containerType: context.containerType || "",
      analyses, failures, completedParsers: Object.keys(analyses),
      // Transport inventory is coverage evidence, NOT application recognition.
      frameInventory: [...inventory].map(([transport, count]) => ({ transport, count })),
      packetProtocolInventory,
      processedFrames: snapshot.length,
      status: failures.length ? "partial" : "parsed",
    };
  }
  scope.WorkspaceProtocolDispatch = Object.freeze({ ids, acceptsFrame, analyzeFrames });
})(typeof window !== "undefined" ? window : globalThis);
