(() => {
  "use strict";
  // A view over the original parser results. No payload conversion or cryptographic work.
  const kinds = ["tls", "ssh", "ipsec", "ukey", "tcp", "sip"];
  const historicalAnalyses=new WeakSet(),topologies=new WeakMap();
  const text = value => typeof value === "string" || typeof value === "number" ? String(value) : "";
  const unique = values => [...new Set(values.filter(Boolean))];
  // Protocol identity is shared with filtering. Observation qualifiers belong to
  // the observation text, not to a second, incompatible filter key.
  const protocolName = (kind, row) => text(row[`${kind}Detail`]?.protocolName || row[`${kind}Detail`]?.protocolVersion || row.protocol || kind).replace(/（仅观察到提议）/g, "").trim();
  const transport = (kind, row) => kind === "ukey" ? "USB" : row.tlsDetail?.datagram || kind === "sip" ? "UDP" : kind === "ipsec" ? /^(ESP|AH)$/.test(text(row.protocol)) ? text(row.protocol) : "UDP" : text(row.tcpDetail?.transportProtocol) || "TCP";
  function frameIndices(kind, row) {
    const result = new Set(), add = n => { if (Number.isSafeInteger(n) && n > 0) result.add(n); };
    // Generic row.index can be a legacy session ordinal. Only explicit source
    // coordinates may establish a relation or determine capture ordering.
    for (const n of row.frameIndices || []) add(n);
    const detail = row[`${kind}Detail`] || {};
    for (const item of detail.observedFrames || []) add(item.index);
    for (const item of detail.packets || []) add(item.frameIndex);
    for (const item of detail.messages || []) {
      add(item.frameIndex); add(item.captureOrder);
      for (const n of item.frameIndices || []) add(n);
    }
    for (const item of detail.commands || []) add(item.frameIndex);
    for (const item of detail.datagram?.records || []) add(item.frameIndex);
    for (const item of detail.datagram?.messages || []) for (const fragment of item.fragments || []) add(fragment.frameIndex);
    return [...result].sort((a, b) => a - b);
  }
  function endpointKey(row) {
    const a = [row.sourceAddress, row.sourcePort].map(text), b = [row.destinationAddress, row.destinationPort].map(text);
    if ([...a, ...b].some(v => !v)) return "";
    return JSON.stringify([JSON.stringify(a), JSON.stringify(b)].sort());
  }
  function scope(row) {
    return text(row.captureScope) || "未记录";
  }
  const factsFor=row=>row.tlsDetail?.datagram?globalThis.WorkspaceDatagramTlsUi?.evidenceFor(row):globalThis.WorkspaceTlsPrivateRecoveryUi?.evidenceFor(row);
  function manualChecks(row,facts) {
    if(!facts)return [];
    const result=[],add=(label,category,verified,historical,detail,key="")=>result.push({label,category,state:historical?"history":verified===true?"pass":verified===false?"fail":"pending",detail,origin:"manual",comparisonKey:key});
    const handshake=facts.handshake;
    if(handshake){const historical=facts.handshakeHistorical??facts.historical,rounds=handshake.rounds?.length?handshake.rounds:[handshake];
      for(const round of rounds){const prefix=round.epoch===undefined?"":"epoch "+round.epoch+" · ";
        for(const role of ["client","server"]){const f=round.finished?.[role];if(f)add(prefix+(role==="client"?"客户端":"服务端")+" Finished","握手转录核验",f.verified,historical,f.status==="pending"?"缺少本轮Finished或派生材料。":"补充材料后的原始握手转录核验；证书信任未检查。");}
        for(const s of round.signatures||[]){if(s.status==="not-applicable")continue;const key=s.role+":"+s.type;add(prefix+(s.role==="client"?"客户端":"服务端")+(Number(s.type)===12?"密钥交换签名":Number(s.type)===15?" CertificateVerify":"签名材料"),"签名数学验证",s.verified,historical,text(s.note)||"补充材料后的原始签名核验；证书信任未检查。",key);}
      }
      if(handshake.recordCount!==undefined)add("记录认证（"+handshake.recordCount+" 条）","记录完整性",handshake.recordAuthenticated,historical,"原TCP记录逐条认证；明文和密钥仅在原证据明细中显示。");
    }
    if(facts.record){const r=facts.record;add("记录认证 · epoch "+r.epoch+" / seq "+r.sequence,"记录完整性",r.authenticated,facts.recordHistorical??facts.historical,"仅此条记录的完整性；来源帧 "+(r.frameIndex??"未记录")+"，不表示握手或身份可信。");}
    return result;
  }
  function checks(kind, row) {
    const detail = row[`${kind}Detail`] || {}, result = [];
    const add = (label, value, category = "签名数学验证") => {
      if (!value || typeof value !== "object") return;
      const explicit = typeof value.verified === "boolean" ? value.verified : typeof value.ok === "boolean" ? value.ok : null;
      const executed = value.executed === false || value.attempted === false ? false : explicit !== null;
      result.push({ label, category, state: executed ? explicit ? "pass" : "fail" : "pending",origin:"capture",
        detail: text(value.note || value.reason || value.error || value.status || value.scope), raw: value });
    };
    if (kind === "tls") { add("服务端密钥交换签名", detail.serverKeyExchangeVerify); add("客户端 CertificateVerify", detail.certificateVerify); }
    if (kind === "ssh") add("主机交换签名", detail.serverSignatureVerify);
    for (const [index, item] of (detail.signatureVerifications || []).entries()) add(`签名 ${index + 1}`, item);
    for (const [index, item] of (detail.messages || []).entries()) {
      add(`消息 ${index + 1} 签名`, item.signatureVerification);
      add(`消息 ${index + 1} 摘要`, item.hashVerification, "摘要一致性");
    }
    for (const [index, item] of (detail.operations || []).entries()) {
      add(`操作 ${index + 1} 签名/摘要`, item.videoVerification, /摘要|SM3/.test(text(item.videoVerification?.scope)) ? "摘要一致性" : "签名数学验证");
      add(`操作 ${index + 1} 密钥封装`, item.videoEnvelope, "解密及完整性");
      add(`操作 ${index + 1} 签名`, item.signatureVerification);
    }
    if(kind!=="tls")return result;
    const facts=factsFor(row),manual=manualChecks(row,facts),replaced=new Set(manual.filter(c=>c.state!=="history"&&c.comparisonKey).map(c=>c.comparisonKey));
    return [...result.filter(c=>{const key=c.label==="服务端密钥交换签名"?"server:12":c.label==="客户端 CertificateVerify"?"client:15":"";return !replaced.has(key)&&!(key&&c.state==="pending"&&facts?.handshake?.authenticated===true);}),...manual];
  }
  function certificates(kind, row) {
    const detail = row[`${kind}Detail`] || {}, result = [];
    for (const [role, list] of [["发起方", detail.clientCertificates], ["接收端", detail.serverCertificates], ["角色未定", detail.unknownCertificates], ["报文内", detail.certificates]]) {
      for (const item of list || []) {
        const s = item.summary || item;
        const b=item.bytes;
        const identity=ArrayBuffer.isView(b)||Array.isArray(b)?`der:${Array.from(b,n=>n.toString(16).padStart(2,"0")).join("")}`:text(item.der||item.certificateDER||s.fingerprintSha256||s.sha256);
        result.push({ role: text(item.role) || role, subject: text(s.subject), issuer: text(s.issuer), serial: text(s.serial || s.serialNumber), identity, raw: item });
      }
    }
    if (!result.length) for (const item of row.certificates || []) {
      if (item && typeof item === "object") result.push({ role: "角色未定", subject: text(item.subject), issuer: text(item.issuer), serial: text(item.serial || item.serialNumber), raw: item });
    }
    return result;
  }
  function issues(kind, row, verification) {
    const detail = row[`${kind}Detail`] || {}, result = [];
    const add = (tone, message) => { if (message && !result.some(v => v.message === message)) result.push({ tone, message }); };
    for (const item of verification) if (item.state === "fail") add("error", `${item.label}未通过${item.detail ? `：${item.detail}` : ""}`);
    for (const item of row.risks || []) if (item.kind !== "assessment-evidence" && item.level !== "无") add(item.level === "高" ? "error" : "warning", text(item.description));
    const evidence = row.transportEvidence || detail.transportEvidence;
    for (const [direction, value] of Object.entries(evidence || {})) {
      if (!value || typeof value !== "object") continue;
      if (value.conflictCount) add("error", `${direction === "client" ? "发起方" : direction === "server" ? "接收端" : direction}重组字节存在 ${value.conflictCount} 处冲突`);
      if (value.gapCount) add("warning", `${direction === "client" ? "发起方" : direction === "server" ? "接收端" : direction}重组流缺少 ${value.gapCount} 段`);
    }
    if (detail.gapCount && !result.some(v => /重组流缺少/.test(v.message))) add("warning", `TCP 重组流缺少 ${detail.gapCount} 段`);
    const reportedIssue = issue => {
      if (typeof issue === "string") add("warning", issue);
      else if (issue && typeof issue === "object") add(issue.tone === "error" || issue.level === "高" ? "error" : "warning", text(issue.message || issue.description || issue.error || issue.reason || issue.note));
    };
    // A capture stage or an unavailable mathematical check is not a damaged
    // record. Keep genuine parser/transport problems separate from observations.
    for (const item of detail.captureIssues || []) reportedIssue(item);
    for (const item of detail.datagram?.issues || []) reportedIssue(item);
    for (const item of detail.messages || []) for (const issue of item.issues || []) reportedIssue(issue);
    if (detail.evidenceParseStatus) add("warning", text(detail.evidenceParseStatus));
    if (detail.datagram?.records?.some(record => record.sequenceConflict)) add("error", "数据报相同 epoch/序号的记录字节存在冲突");
    if (detail.trailingBytes) add("warning", `剩余 ${detail.trailingBytes} 字节未组成完整报文`);
    for (const item of verification) if (item.state === "pending" && (item.raw?.error || /执行异常|引擎异常|执行失败/.test(text(item.raw?.status)))) add("warning", `${item.label}执行异常：${text(item.raw.error || item.detail)}`);
    return result;
  }
  function observations(kind, row, verification) {
    const detail = row[`${kind}Detail`] || {}, result = [];
    const add = (category, message, origin) => { if (message && !result.some(item => item.category === category && item.message === message)) result.push({ category, message, origin }); };
    add("捕获观察", text(detail.handshakeEvidence || row.sessionStatus), "capture");
    for (const item of verification) if (item.state === "pending") add("核验范围", `${item.label}未执行${item.detail ? `：${item.detail}` : ""}`, "verification");
    return result;
  }
  const presentBytes = value => (ArrayBuffer.isView(value) && value.BYTES_PER_ELEMENT === 1 && value.byteLength > 0) || (Array.isArray(value) && value.length > 0 && value.every(n=>Number.isInteger(n)&&n>=0&&n<=255));
  const presentHex = value => typeof value === "string" && value.length > 0 && value.length % 2 === 0 && /^[\da-f]+$/i.test(value);
  const material = value => presentBytes(value) || !!(value && typeof value === "object" && [value.bytes,value.normalizedBytes].some(presentBytes)) || !!(value && typeof value === "object" && [value.hex,value.signatureHex,value.publicKeyHex].some(presentHex));
  function certificateMaterial(entry) {
    const P=globalThis.WorkspaceProtocolEvidence;
    if(typeof P?.hasCertificate === "function") return P.hasCertificate(entry.row,entry.kind+"Detail");
    // Mirrors certificateFirst's already parsed validDer fallback. Certificate
    // names, summaries, candidate counts and arbitrary objects are not evidence.
    return [...(entry.row.certificates||[]),...entry.certificates.map(c=>c.raw)].some(c=>c?.validDer===true||c?.summary?.validDer===true);
  }
  function encryptedIkeRecord(entry) {
    if(entry.kind!=="ipsec")return false;
    // Display summaries omit ciphertext bytes. The existing source-row WeakMap
    // retains the original parsed record, including the authoritative header.
    const messages=globalThis.WorkspaceProtocolFacts?.getSessionGroup?.(entry.row)?.messages;
    return Array.isArray(messages)&&messages.some(message=>{
      const raw=message?.raw;
      if(!(raw instanceof Uint8Array)||raw.length<=28||raw.length>16*1048576||message.encrypted!==true||message.complete!==true||message.major!==1)return false;
      if(raw[17]>>>4!==1||message.version!==raw[17]||message.flags!==raw[19]||!(raw[19]&1)||!raw.subarray(0,8).some(byte=>byte!==0))return false;
      const declared=raw[24]*16777216+raw[25]*65536+raw[26]*256+raw[27];
      return declared===raw.length&&message.declaredLength===declared;
    });
  }
  function entryMaterial(entry) {
    const d=entry.detail||{},messages=d.authenticationMessages||[];
    const certificate=certificateMaterial(entry);
    const signature=[d.clientSignature,d.serverSignature,d.serverSignatureValue,d.signatureHex].some(presentHex)
      || (d.signatures||[]).some(material)
      || (d.authentication||[]).some(a=>a?.kind!=="invalid-auth"&&presentBytes(a?.bytes))
      || messages.some(m=>m.type===15&&presentHex(m.bodyHex))
      || (d.keyData||[]).some(item=>/^(?:Signature|MAC|SigningOriginal|Digest)$/i.test(text(item.type))&&(material(item)||presentHex(item.value)));
    const exchange=[d.clientDhParameter,d.serverDhParameter,d.preMasterSecret,d.publicKeyHex].some(presentHex)
      || messages.some(m=>[12,16].includes(m.type)&&presentHex(m.bodyHex))
      || (d.messages||[]).some(m=>(m.payloads||[]).some(p=>[4,34].includes(p.type)&&(presentBytes(p.body)||presentHex(p.bodyHex))))
      || (d.keyItems||[]).some(material)
      || (d.keyData||[]).some(item=>/^(?:PublicKey|PrivateKey|SymmetricKey|SharedSecret|SessionKey|Key)$/i.test(text(item.type))&&(material(item)||presentHex(item.value)));
    const handshake=[d.clientRandom,d.serverRandom].some(value=>presentHex(value)&&value.length===64)
      || messages.some(m=>[1,2,13].includes(m.type)&&presentHex(m.bodyHex))
      || (d.datagram?.messages||[]).some(m=>[1,2].includes(m.type)&&presentBytes(m.body))
      || (d.proposals||[]).some(p=>p&&typeof p==="object"&&!p.error&&Array.isArray(p.transforms)&&p.transforms.length>0)
      || [d.clientBanner,d.serverBanner].some(value=>typeof value==="string"&&/^SSH-\d+\.\d+-\S+/.test(value));
    const protectedRecord=(entry.kind==="tls"&&[...(d.records||[]),...(d.datagram?.records||[])].some(r=>[20,21,22,23,24].includes(r.contentType??r.type)&&Number.isSafeInteger(r.length)&&r.length>0))
      || (entry.kind==="ipsec"&&/^(?:ESP|AH)$/.test(text(entry.row.protocol)))
      || encryptedIkeRecord(entry)
      || (d.messages||[]).some(m=>m.encrypted===true&&(m.payloads||[]).some(p=>Number.isSafeInteger(p.length)&&p.length>0))
      || (entry.kind==="tcp"&&typeof d.protectionProtocol==="string"&&/^(?:TLS|TLCP|DTLS|DTLCP|SSH|CSSH)(?:\b|\s|\/)/.test(d.protectionProtocol));
    const protocol=text(d.businessProtocol||d.detectedProtocol||entry.row.protocol).trim();
    const discovery=/^(?:ARP|RARP|mDNS|LLMNR|NBNS|SSDP|DHCP(?:v[46])?|LLDP|CDP|STP)(?:$|\s|\/)/i.test(protocol);
    const address=text(entry.row.destinationAddress).toLowerCase(),ipv4=address.split('.');
    const broadcast=address==='255.255.255.255'||address==='ff:ff:ff:ff:ff:ff'||/^ff[\da-f]{2}:/.test(address)||(ipv4.length===4&&ipv4.every(n=>/^\d{1,3}$/.test(n)&&Number(n)<=255)&&Number(ipv4[0])>=224&&Number(ipv4[0])<=239);
    return {certificate,signature,exchange,handshake,protectedRecord,background:discovery||broadcast};
  }
  function priority(group) {
    const evidence=group.members.map(entryMaterial),has=key=>evidence.some(item=>item[key]);
    const executed=group.checks.some(check=>["pass","fail"].includes(check.state)),failed=group.checks.some(check=>check.state==="fail");
    const certificate=has("certificate"),signed=has("signature"),exchange=has("exchange"),handshake=has("handshake"),protectedRecord=has("protectedRecord");
    const tier=certificate||signed||exchange||executed?0:handshake?1:protectedRecord?2:has("background")?4:3;
    const materialRank=executed?0:certificate&&(signed||exchange)?1:certificate?2:signed||exchange?3:4;
    const reasons=[];
    if(certificate)reasons.push("已提取可解析证书");
    if(signed)reasons.push("已提取签名或认证值");
    if(exchange)reasons.push("已提取密钥交换或密钥参与值");
    if(executed)reasons.push("存在本次已执行密码学核验");
    if(tier===1)reasons.push("已捕获可分析的握手协商材料");
    if(tier===2)reasons.push("已捕获加密记录或受保护载荷");
    if(tier===3)reasons.push("普通业务或一般传输载荷");
    if(tier===4)reasons.push("广播或发现协议背景");
    return {tier,tierLabel:["身份与密码材料","握手协商","加密记录","业务载荷","广播与发现"][tier],materialRank,reasons,tuple:[tier,failed?0:1,materialRank,group.firstFrame,group.sourceOrder]};
  }
  function topology(analysis) {
    if(!analysis||typeof analysis!=="object")return{entries:[],groups:[],boundaries:[]};
    const previous=topologies.get(analysis),sources=[];
    for(const kind of kinds)for(const [index,row]of(analysis?.analyses?.[kind]?.rows||[]).entries())sources.push({kind,index,row,detail:row[`${kind}Detail`]});
    // Parsed capture geometry is immutable. Manual verification has its own
    // mutable facts and is deliberately never cached with frame/certificate data.
    if(previous&&previous.entries.length===sources.length&&sources.every((s,i)=>previous.entries[i].row===s.row&&previous.entries[i].detail===s.detail))return previous;
    const entries = [];
    for (const {kind,index,row,detail} of sources) {
      entries.push({ key: `${kind}:${index}`, kind, index, row, protocol: protocolName(kind, row),
        sourceId: text(row.sourceId || analysis.sourceId || analysis.source), scope: scope(row),
        transport: transport(kind, row), endpoints: endpointKey(row), frames: frameIndices(kind, row),
        certificates: certificates(kind, row),detail });
    }
    const parent = entries.map((_, i) => i), find = i => { while (parent[i] !== i) { parent[i] = parent[parent[i]]; i = parent[i]; } return i; };
    const frameOwners = new Map();
    entries.forEach((entry, index) => {
      // An endpoint or timestamp alone is never a relation. Require an original frame in common.
      if (!entry.endpoints || entry.transport === "USB" || entry.scope === "未记录") return;
      for (const frame of entry.frames) {
        const key = JSON.stringify([entry.sourceId, entry.scope, entry.transport, entry.endpoints, frame]);
        const previous = frameOwners.get(key);
        if (previous !== undefined) parent[find(index)] = find(previous);
        else frameOwners.set(key, index);
      }
    });
    const buckets = new Map();
    entries.forEach((entry, index) => { const root = find(index); if (!buckets.has(root)) buckets.set(root, []); buckets.get(root).push(index); });
    const groups=[...buckets.values()].map(indices=>({indices,frames:unique(indices.flatMap(i=>entries[i].frames)).sort((a,b)=>a-b)}));
    const boundaries=[...new Map(Object.values(analysis?.analyses||{}).flatMap(a=>a.packetBoundaryEvidence?.entries||[]).map(e=>[`${e.sectionId}/${e.interfaceId}/${e.frameIndex}`,e])).values()];
    const value={entries,groups,boundaries};topologies.set(analysis,value);return value;
  }
  function build(analysis) {
    const structure=topology(analysis),entries=structure.entries.map(e=>{const verification=checks(e.kind,e.row).map(c=>historicalAnalyses.has(analysis)&&c.origin==="capture"&&["pass","fail"].includes(c.state)?{...c,state:"history"}:c);return{...e,checks:verification,issues:issues(e.kind,e.row,verification),observations:observations(e.kind,e.row,verification)};});
    const groups = structure.groups.map(({indices,frames},sourceOrder) => {
      const members=indices.map(i=>entries[i]),first = members[0];
      const problems = [...new Map(members.flatMap(e => e.issues.map(issue => [issue.message, { ...issue, evidence: e.key }]))).values()];
      const verification = members.flatMap(e => e.checks.map(check => ({ ...check, evidence: e.key })));
      const observed = [...new Map(members.flatMap(e => e.observations.map(item => [JSON.stringify([item.category,item.message]), { ...item, evidence: e.key }]))).values()];
      const certMap=new Map();
      for(const member of members)for(const [index,cert]of member.certificates.entries()){
        const key=cert.identity||`unresolved:${member.key}:${index}`,previous=certMap.get(key);
        if(previous){previous.roles=unique([...previous.roles,cert.role]);previous.evidenceSources=unique([...previous.evidenceSources,member.key]);}
        else certMap.set(key,{...cert,evidence:member.key,roles:[cert.role],evidenceSources:[member.key]});
      }
      const certs = [...certMap.values()];
      const protocols = unique(members.filter(e => e.kind !== "tcp" || !members.some(other => ["tls", "ssh"].includes(other.kind))).map(e => e.protocol));
      return { id: `flow:${first.key}`, members, source: first.sourceId, scope: first.scope, transport: first.transport,
        row: first.row, protocols, frames, firstFrame: frames[0] ?? null, sourceOrder, certificates: certs, checks: verification, issues: problems, observations: observed,
        tone: problems.some(p => p.tone === "error") ? "error" : problems.length ? "warning" : "neutral",
        status: problems.length ? problems[0].message : verification.some(c=>c.origin==="manual"&&c.state!=="history") ? "已同步补充材料后的核验；信任未检查" : verification.some(c=>c.state==="history") ? "保留历史核验；当前材料未重新核验" : observed.find(item=>item.category==="捕获观察")?.message || text(first.row.sessionStatus) || "已提取报文",
        search: [first.sourceId, first.scope, ...members.flatMap(e => [e.row.search, e.protocol, e.row.sourceAddress, e.row.sourcePort, e.row.destinationAddress, e.row.destinationPort, ...e.certificates.flatMap(c => [c.subject, c.issuer, c.serial])])].join(" ").toLowerCase() };
    });
    for(const group of groups)group.priority=priority(group);
    // Product ordering follows cryptographic analysis value, without text-risk
    // weights or packet/byte volume. Real source order is the final stable tie.
    groups.sort((a,b)=>a.priority.tier-b.priority.tier||a.priority.tuple[1]-b.priority.tuple[1]||a.priority.materialRank-b.priority.materialRank||(a.firstFrame??Infinity)-(b.firstFrame??Infinity)||a.sourceOrder-b.sourceOrder);
    return { groups, entries, boundaries:structure.boundaries, failures: analysis?.failures || [],
      overview: { groups: groups.length, evidence: entries.length, endpoints: unique(entries.flatMap(e => [text(e.row.sourceAddress), text(e.row.destinationAddress)])).length,
        certificates: unique(groups.flatMap(g => g.certificates.map((c,index) => c.identity || `unresolved:${g.id}:${c.evidence}:${index}`))).length,
        passedChecks: groups.reduce((n,g) => n + g.checks.filter(c => c.state === "pass").length, 0),
        failedChecks: groups.reduce((n,g) => n + g.checks.filter(c => c.state === "fail").length, 0),
        historicalChecks: groups.reduce((n,g) => n + g.checks.filter(c => c.state === "history").length, 0),
        attentionGroups: groups.filter(g => g.issues.length).length } };
  }
  function filter(model, values = {}) {
    const query = text(values.query).trim().toLowerCase();
    return model.groups.filter(group => (!values.attention || group.issues.length) && (!query || group.search.includes(query)) &&
      (!values.protocol || group.members.some(e => values.protocol === e.kind || values.protocol === `${e.kind}:${e.protocol}`)));
  }
  globalThis.WorkspaceUnifiedFlowCore = Object.freeze({ build, filter, protocolName, frameIndices,markHistorical(analysis){if(analysis&&typeof analysis==="object")historicalAnalyses.add(analysis);} });
})();
