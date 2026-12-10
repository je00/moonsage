(() => {
  "use strict";
  // 新设备登记码（docs/client/客户端设计.md 7.4）在地址 # 后面：不发给服务器、不进日志。
  // 没登录时会先跳到登录页（# 跟着过去，但登录表单提交时会丢），所以先放进本标签页的 sessionStorage，
  // 再把 # 从地址栏抹掉，免得留在浏览记录里。到了批准页填进表单，用完就删。
  const KEY = "moonsage.deviceCode";
  const pattern = /^[A-Za-z0-9_-]{80,1024}$/;
  const fromHash = decodeURIComponent(location.hash.slice(1));
  try {
    if (pattern.test(fromHash)) {
      sessionStorage.setItem(KEY, fromHash);
      history.replaceState(null, "", location.pathname + location.search);
    }
  } catch (_) { /* 存不了就只用这一次的 # */ }
  const field = document.querySelector("[data-device-code]");
  if (!field) return;
  let code = pattern.test(fromHash) ? fromHash : "";
  try { code = code || sessionStorage.getItem(KEY) || ""; sessionStorage.removeItem(KEY); } catch (_) {}
  if (code && !field.value) field.value = code;
  const summary = document.querySelector("[data-device-summary]");
  const name = document.querySelector("[data-device-name]");
  function show() {
    // 只在本页解出名字给人看；真正的核对在服务端。
    let decoded = null;
    try {
      const text = atob(field.value.trim().replace(/-/g, "+").replace(/_/g, "/"));
      decoded = JSON.parse(new TextDecoder().decode(Uint8Array.from(text, c => c.charCodeAt(0))));
    } catch (_) { decoded = null; }
    if (decoded && decoded.format === "moonsage-device-v1" && typeof decoded.name === "string") {
      summary.textContent = `新设备自报名称：${decoded.name}`;
      summary.hidden = false;
      if (name && !name.value) name.placeholder = decoded.name;
    } else {
      summary.hidden = true;
    }
  }
  if (summary) { field.addEventListener("input", show); show(); }
})();
