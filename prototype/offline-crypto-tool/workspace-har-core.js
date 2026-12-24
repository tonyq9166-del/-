((scope) => {
  "use strict";

  const MAX_FILE_BYTES = 128 * 1024 * 1024;
  const MAX_ENTRIES = 200_000;
  const MAX_URL_LENGTH = 8_192;
  const MAX_SAFE = Number.MAX_SAFE_INTEGER;
  const isObject = value => value !== null && typeof value === "object" && !Array.isArray(value);
  // Unknown (-1), null, booleans and numeric strings are not measured zeroes.
  const measured = (value, integral = false) => typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= MAX_SAFE && (!integral || Number.isSafeInteger(value)) ? value : null;
  const add = (a, b) => a === null || b === null || a > MAX_SAFE - b ? null : a + b;
  const text = (value, maximum = 2048) => typeof value !== "string" ? "" : value.length <= maximum ? value : `${value.slice(0, maximum)}…`;

  function headerValue(headers, name) {
    const item = Array.isArray(headers) ? headers.find(h => typeof h?.name === "string" && h.name.toLowerCase() === name) : null;
    return typeof item?.value === "string" ? item.value : "";
  }

  function parseUrl(value) {
    const original = typeof value === "string" ? value : "", raw = text(original, MAX_URL_LENGTH);
    const result = { raw, truncated: original.length > MAX_URL_LENGTH, originalLength: original.length, scheme: "", host: "", hostname: "", port: "", path: raw };
    try {
      // Parse the real URL, not its shortened display. Never interpret an
      // ellipsis inserted into a long authority as part of the remote host.
      const url = new URL(original);
      return { ...result, scheme: url.protocol.replace(/:$/, ""), host: url.host, hostname: url.hostname, port: url.port, path: `${url.pathname}${url.search}` || "/" };
    } catch { return result; }
  }

  function startedTime(value) {
    if (typeof value !== "string" || value.length > 128) return null;
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})$/.exec(value);
    if (!m) return null;
    const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number);
    const d = new Date(0); d.setUTCFullYear(year, month - 1, day); d.setUTCHours(hour, minute, second, 0);
    if (d.getUTCFullYear() !== year || d.getUTCMonth() !== month - 1 || d.getUTCDate() !== day || hour > 23 || minute > 59 || second > 59) return null;
    if (m[7] !== "Z" && (+m[7].slice(1, 3) > 23 || +m[7].slice(4) > 59)) return null;
    const ms = Date.parse(value); return Number.isFinite(ms) ? ms : null;
  }

  function normalizeEntry(entry, index) {
    if (!isObject(entry)) throw new Error(`HAR第${index + 1}条请求必须是对象；未跳过或重编号。`);
    const request = isObject(entry.request) ? entry.request : {}, response = isObject(entry.response) ? entry.response : {};
    const timings = isObject(entry.timings) ? entry.timings : {};
    const parsedUrl = parseUrl(request.url), started = text(entry.startedDateTime, 128), startedMs = startedTime(entry.startedDateTime);
    const durationValue = measured(entry.time), duration = durationValue ?? 0;
    const end = startedMs !== null && durationValue !== null ? startedMs + durationValue : null;
    const endedMs = end !== null && Number.isFinite(end) && Math.abs(end) <= 8640000000000000 ? end : null;
    const requestHeaders = measured(request.headersSize, true), requestBody = measured(request.bodySize, true);
    const responseHeaders = measured(response.headersSize, true), responseBody = measured(response.bodySize, true);
    const contentSize = measured(response.content?.size, true);
    // content.size is decoded resource size, not a replacement for unknown
    // on-wire response.bodySize. Retain it separately for the original detail.
    const requestBytes = add(requestHeaders ?? 0, requestBody ?? 0), responseBytes = add(responseHeaders ?? 0, responseBody ?? 0);
    const fieldsKnown = [requestHeaders, requestBody, responseHeaders, responseBody].filter(v => v !== null).length;
    const requestBytesComplete = requestHeaders !== null && requestBody !== null && requestBytes !== null;
    const responseBytesComplete = responseHeaders !== null && responseBody !== null && responseBytes !== null;
    const status = Number.isInteger(response.status) && response.status >= 100 && response.status <= 599 ? response.status : 0;
    const method = text(request.method, 24); // HTTP method names are case-sensitive.
    return Object.freeze({
      id: index, startedDateTime: started, startedMs, endedMs,
      method, url: parsedUrl.raw, urlTruncated: parsedUrl.truncated, sourceUrlLength: parsedUrl.originalLength,
      scheme: parsedUrl.scheme, host: parsedUrl.host, hostname: parsedUrl.hostname, port: parsedUrl.port, path: text(parsedUrl.path, 4096),
      httpVersion: text(response.httpVersion || request.httpVersion || "", 32), status, statusText: text(response.statusText, 160),
      mimeType: text(response.content?.mimeType || headerValue(response.headers, "content-type"), 256),
      duration, durationKnown: durationValue !== null,
      timings: Object.freeze(Object.fromEntries(["blocked", "dns", "connect", "ssl", "send", "wait", "receive"].map(name => [name, measured(timings[name]) ?? -1]))),
      requestBytes, responseBytes, requestBytesComplete, responseBytesComplete, sizeFieldsKnown: fieldsKnown,
      sizes: Object.freeze({ requestHeaders, requestBody, responseHeaders, responseBody, decodedContent: contentSize }),
      serverIPAddress: text(entry.serverIPAddress, 128), connection: text(entry.connection, 128), pageref: text(entry.pageref, 256),
      hasRequestBody: (typeof request.postData?.text === "string" && request.postData.text.length > 0) || (Array.isArray(request.postData?.params) && request.postData.params.length > 0) || requestBody > 0,
      hasResponseBody: (typeof response.content?.text === "string" && response.content.text.length > 0) || contentSize > 0,
      redirectUrl: text(response.redirectURL, 2048),
    });
  }

  function topValues(map, maximum = 20) {
    return [...map.entries()].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))).slice(0, maximum).map(([value, count]) => Object.freeze({ value, count }));
  }

  function indexHarObject(value, options = {}) {
    const entries = Array.isArray(value?.log?.entries) ? value.log.entries : value?.entries;
    if (!Array.isArray(entries)) throw new Error("HAR必须包含log.entries或entries数组。");
    if (!isObject(options)) throw new Error("HAR索引选项必须是对象。");
    const maximum = options.maxEntries === undefined ? MAX_ENTRIES : options.maxEntries;
    if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > MAX_ENTRIES) throw new Error(`maxEntries必须为1至${MAX_ENTRIES}的整数；未截断或修改参数。`);
    const indexed = new Array(Math.min(entries.length, maximum));
    const methods = new Map(), hosts = new Map(), statusClasses = new Map(), mimeTypes = new Map();
    let requestBytes = 0, responseBytes = 0, totalDuration = 0, durationCount = 0, timedEntries = 0;
    let sizeFieldsKnown = 0, completeByteEntries = 0, slowestRequest = null, earliest = Infinity, latest = -Infinity;
    for (let index = 0; index < indexed.length; index += 1) {
      const item = normalizeEntry(entries[index], index); indexed[index] = item;
      methods.set(item.method || "未知", (methods.get(item.method || "未知") || 0) + 1);
      if (item.host) hosts.set(item.host, (hosts.get(item.host) || 0) + 1);
      const statusClass = item.status > 0 ? `${Math.floor(item.status / 100)}xx` : "无状态";
      statusClasses.set(statusClass, (statusClasses.get(statusClass) || 0) + 1);
      const mime = item.mimeType.split(";", 1)[0].trim().toLowerCase() || "未知";
      mimeTypes.set(mime, (mimeTypes.get(mime) || 0) + 1);
      requestBytes = add(requestBytes, item.requestBytes); responseBytes = add(responseBytes, item.responseBytes);
      sizeFieldsKnown += item.sizeFieldsKnown;
      if (item.requestBytesComplete && item.responseBytesComplete) completeByteEntries++;
      if (item.durationKnown) {
        durationCount++; totalDuration = add(totalDuration, item.duration);
        if (!slowestRequest || item.duration > slowestRequest.duration) slowestRequest = { id: item.id, url: item.url, duration: item.duration };
      }
      if (item.startedMs !== null && item.endedMs !== null) {
        timedEntries++; earliest = Math.min(earliest, item.startedMs); latest = Math.max(latest, item.endedMs);
      }
    }
    const timelineComplete = indexed.length > 0 && timedEntries === indexed.length;
    const knownSpan = timedEntries ? latest - earliest : null, totalBytes = add(requestBytes, responseBytes);
    return Object.freeze({
      schema: "offline-crypto-tool.har-index.v1", sourceEntries: entries.length, entryCount: indexed.length,
      truncated: entries.length > maximum, entries: Object.freeze(indexed),
      summary: Object.freeze({
        hosts: hosts.size, requestBytes, responseBytes, totalBytes,
        byteMeasurement: Object.freeze({ knownFields: sizeFieldsKnown, totalFields: indexed.length * 4, completeEntries: completeByteEntries, complete: completeByteEntries === indexed.length && totalBytes !== null, overflow: totalBytes === null }),
        totalDuration, cumulativeDuration: totalDuration, durationCount, durationComplete: durationCount === indexed.length,
        averageDuration: durationCount && totalDuration !== null ? totalDuration / durationCount : null,
        timedEntries, timelineComplete, knownElapsedDuration: knownSpan,
        elapsedDuration: timelineComplete ? knownSpan : null,
        slowestRequest: slowestRequest ? Object.freeze(slowestRequest) : null,
        allHosts: Object.freeze([...hosts.keys()].sort()),
        earliest: timedEntries ? new Date(earliest).toISOString() : "", latest: timedEntries ? new Date(latest).toISOString() : "",
        methods: Object.freeze(topValues(methods)), statusClasses: Object.freeze(topValues(statusClasses)), topHosts: Object.freeze(topValues(hosts)), topMimeTypes: Object.freeze(topValues(mimeTypes)),
      }),
      note: "索引只返回请求元数据。字节总量仅累加已记录的headersSize/bodySize，未知值不补零为完整统计，content.size不替代传输体积。未记录耗时不参与平均；截断URL只作预览。完整材料见原条目；不作密码或身份可信结论。",
    });
  }

  function durationLabel(value, known = true, precision = 1) {
    return !known ? "未记录" : value === null || !Number.isFinite(value) ? "超出精确汇总范围" : `${value.toFixed(precision)} ms`;
  }
  function byteLabel(value, known = true) {
    if (!known) return "未记录";
    if (value === null || !Number.isFinite(value)) return "超出精确汇总范围";
    return value < 1024 ? `${value} B` : value < 1048576 ? `${(value / 1024).toFixed(1)} KiB` : `${(value / 1048576).toFixed(2)} MiB`;
  }
  function summaryLabels(summary) {
    const m = summary.byteMeasurement;
    return [
      ["全部主机（已索引）", summary.hosts],
      ["累计已记录耗时（非墙钟跨度）", durationLabel(summary.cumulativeDuration, summary.durationCount > 0)],
      ["HAR时间跨度（已索引）", summary.elapsedDuration === null ? "时间信息不足" : durationLabel(summary.elapsedDuration)],
      [m?.complete ? "传输体积（已索引）" : "已知传输字节（不完整）", byteLabel(summary.totalBytes, m ? m.totalFields === 0 || m.knownFields > 0 : true)],
    ];
  }

  // Display only: no inferred charset conversion or decoding retry. Return the
  // original encoded text when unsupported/binary, with an explicit label.
  function bodyView(value, encoding) {
    if(scope.WorkspaceHarJson)return scope.WorkspaceHarJson.body(value,encoding);
    if (value == null) return { value: "", note: "正文未记录", decoded: false };
    if (typeof value !== "string") return { value: JSON.stringify(value), note: "正文text不是字符串；显示原字段", decoded: false };
    if (encoding === undefined || encoding === null || encoding === "") return { value, note: "HAR文本", decoded: false };
    if (typeof encoding!=="string"||encoding.trim().toLowerCase() !== "base64") return { value, note: "未支持的正文编码；保留原字段", decoded: false };
    try {
      let data,notes=[];
      const shared=scope.WorkspaceCertificateConversion;
      if(shared?.decodeBase64Material){const decoded=shared.decodeBase64Material(value,MAX_FILE_BYTES);data=decoded.bytes;notes=decoded.notes;}
      else{
        // Preserve the legacy standalone host. The page and HAR worker load
        // the shared material decoder; no request body is re-encoded for signing.
        const input=value.replace(/[\t\r\n ]/g,'');
        if(!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(input))throw Error();
        const binary=atob(input);if(btoa(binary)!==input)throw Error();data=Uint8Array.from(binary,c=>c.charCodeAt(0));
      }
      try { return { value:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(data),note:['Base64 → UTF-8（保留原字符）',...notes].join('；'),decoded:true,original:value,byteLength:data.length }; }
      catch { return {value,note:['二进制或非UTF-8正文；保留Base64',...notes].join('；'),decoded:false,byteLength:data.length}; }
    } catch { return { value, note: "Base64无效；保留原字段，未猜测修复", decoded: false }; }
  }

  function decodeTextFile(value){
    if(!(value instanceof Uint8Array)||value.length>MAX_FILE_BYTES)throw Error('HAR文件超过128 MiB或材料类型错误。');
    const shared=scope.WorkspaceCertificateConversion;
    if(!shared?.decodeTextFile)throw Error('HAR文本文件解码模块未加载。');
    return shared.decodeTextFile(value,MAX_FILE_BYTES);
  }
  scope.WorkspaceHarCore = Object.freeze({ decodeTextFile, MAX_FILE_BYTES, MAX_ENTRIES, normalizeEntry, indexHarObject, durationLabel, byteLabel, summaryLabels, bodyView });
})(globalThis);
