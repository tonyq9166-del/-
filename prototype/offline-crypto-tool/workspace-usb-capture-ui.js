/* Bounded views of original USB transport evidence; no APDU inference. */
(() => {
  'use strict';
  const size=25,esc=value=>escapeHtml(String(value??'')),hex=value=>'0x'+Number(value).toString(16).padStart(2,'0').toUpperCase();
  const expanded=new WeakMap();
  const captureFor=value=>{if(!value)return null;if(!expanded.has(value))expanded.set(value,globalThis.WorkspaceUsbCaptureCore.expand(value));return expanded.get(value);};
  const analysisFor=id=>id==='protocol-all'?state.protocolAnalyses[id]?.analyses?.ukey:state.protocolAnalyses[id];
  function render(analysis,owner) {
    const capture=captureFor(analysis?.usbCapture);
    if(!capture?.totals.usbFrames)return '';
    const view=analysis.usbCaptureView||{pages:{},open:[]};
    const devices=[...capture.devices].sort((a,b)=>Number(b.activityPacketCount>0)-Number(a.activityPacketCount>0)||Number(a.classification==='hid-mouse')-Number(b.classification==='hid-mouse')||a.frameIndexes[0]-b.frameIndexes[0]);
    return `<section class="protocol-results usb-capture-results" data-usb-capture-owner="${esc(owner)}" aria-label="USB设备与传输"><div class="section-title">USB设备与传输</div><p>${capture.totals.usbFrames.toLocaleString()} 个USB帧 · ${capture.totals.devices} 个设备 · ${capture.totals.activeDevices} 个设备有数据传输</p><div class="har-table-wrap"><table class="result-table"><thead><tr><th>设备</th><th>VID / PID</th><th>类型</th><th>端点</th><th>原始帧</th><th>数据载荷</th></tr></thead><tbody>${devices.map(d=>`<tr><td>总线 ${d.bus} / 地址 ${d.deviceAddress}<br><span class="field-help">捕获接口 ${esc(d.scope.section)}/${esc(d.scope.interface)}</span></td><td>${esc(d.vendorId||'未取得')} / ${esc(d.productId||'未取得')}</td><td>${esc(d.label)}${d.activityPacketCount?'':' · 仅枚举'}</td><td>${d.endpoints.map(e=>hex(e.address)).join('、')}</td><td>${d.packetCount.toLocaleString()}</td><td>${d.payloadBytes.toLocaleString()} 字节</td></tr>`).join('')}</tbody></table></div>${devices.map(d=>{
      const count=d.transfers.length,pages=Math.max(1,Math.ceil(count/size)),page=Math.max(1,Math.min(pages,view.pages[d.id]||1)),from=(page-1)*size;
      return `<details class="protocol-auxiliary" data-usb-capture-device="${esc(d.id)}"${view.open.includes(d.id)?' open':''}><summary>地址 ${d.deviceAddress} · ${esc(d.label)} · 查看原始传输</summary><div class="protocol-auxiliary-content"><div class="har-table-wrap" tabindex="0" role="region" aria-label="原始USB传输，可横向滚动"><table class="result-table usb-transfer-table"><colgroup><col><col><col><col><col></colgroup><thead><tr><th>原帧</th><th>端点 / 方向</th><th>传输</th><th>USB状态</th><th>载荷</th></tr></thead><tbody>${d.transfers.slice(from,from+size).map(t=>`<tr><td>${t.frameIndex}</td><td>${hex(t.endpoint)} · ${esc(t.direction)}</td><td>${esc(t.transferLabel)}${t.transferType===2?' · 枚举/控制':''}</td><td>${hex(t.status)}</td><td>${t.payload.length.toLocaleString()} 字节${t.payload.length?`<details><summary>查看Hex</summary><pre class="protocol-copy-value">${esc(bytesToHex(t.payload.subarray(0,2048)))}${t.payload.length>2048?'\n… 预览前2048字节；完整字节保留在原文件和工作区。':''}</pre></details>`:''}${t.complete?'':' · 载荷不完整'}</td></tr>`).join('')}</tbody></table></div><div class="protocol-pagination"><span>第 ${page} / ${pages} 页 · 共 ${count.toLocaleString()} 帧</span><button type="button" class="small-button" data-usb-capture-page="${page-1}" data-usb-device-id="${esc(d.id)}"${page===1?' disabled':''}>上一页</button><button type="button" class="small-button" data-usb-capture-page="${page+1}" data-usb-device-id="${esc(d.id)}"${page===pages?' disabled':''}>下一页</button></div></div></details>`;
    }).join('')}${capture.issues.length?`<details class="protocol-auxiliary"><summary>USB封装问题 · ${capture.issues.length} 项</summary><div class="protocol-auxiliary-content">${capture.issues.slice(0,64).map(e=>`<p>帧 ${Number(e.frameIndex)}：${esc(e.message)}</p>`).join('')}</div></details>`:''}</section>`;
  }
  document.addEventListener('toggle',event=>{
    const details=event.target;if(!details.matches?.('[data-usb-capture-device]'))return;
    const owner=details.closest('[data-usb-capture-owner]')?.dataset.usbCaptureOwner,analysis=analysisFor(owner);
    if(!analysis||state.activePage!==owner)return;
    const view=analysis.usbCaptureView??={pages:{},open:[]},id=details.dataset.usbCaptureDevice;
    view.open=details.open?[...new Set([...view.open,id])]:view.open.filter(value=>value!==id);
  },true);
  document.addEventListener('click',event=>{
    const button=event.target.closest?.('[data-usb-capture-page]');if(!button||activeOperation||button.disabled)return;
    const owner=button.closest('[data-usb-capture-owner]')?.dataset.usbCaptureOwner,analysis=analysisFor(owner),id=button.dataset.usbDeviceId;
    const device=captureFor(analysis?.usbCapture)?.devices.find(d=>d.id===id);if(state.activePage!==owner||!device)return;
    event.preventDefault();const page=Math.max(1,Math.min(Math.ceil(device.transfers.length/size)||1,Number(button.dataset.usbCapturePage)));
    const view=analysis.usbCaptureView??={pages:{},open:[]};view.pages[id]=page;if(!view.open.includes(id))view.open.push(id);
    updateProtocolAnalysisView(owner);
    document.querySelector(`[data-usb-capture-owner="${CSS.escape(owner)}"] [data-usb-capture-device="${CSS.escape(id)}"] summary`)?.focus({preventScroll:true});
  });
  globalThis.WorkspaceUsbCaptureUi=Object.freeze({render});
})();
