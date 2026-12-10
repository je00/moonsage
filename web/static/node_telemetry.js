(() => {
  "use strict";
  const root = document.querySelector("[data-telemetry-url]");
  if (!root) return;
  const url = new URL(root.dataset.telemetryUrl, location.href);
  if (url.origin !== location.origin) return;
  const states = {active: "有流量", recent: "近期握手", idle: "暂无活动", never: "尚未握手", disabled: "已禁用", pending: "待接入", unknown: "未知", unsupported: "未开启统计"};
  const statuses = new Set(["ok", "warming_up", "unavailable", "reset"]);
  const sources = new Set(["awg", "xray", "none"]);
  let packet = null, samples = new Map(), sampledAt = 0, receivedAt = 0;
  let generation = 0, controller = null, timer = null, expiry = null, failures = 0, stopped = false;
  const interval = 2000, staleAfter = 8000;
  // 客户端每 60 秒、每次切换后报一次（设计 7.2）；3 分钟没新的就算停了：线路不再拿它当依据，那一行变灰。
  const clientFresh = 180;
  const platforms = {darwin: "macOS", linux: "Linux", windows: "Windows"};
  function valid(value) {
    if (!value || value.schema_version !== 1 || typeof value.sampled_at !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value.sampled_at) ||
      !Number.isFinite(Date.parse(value.sampled_at)) || !Number.isInteger(value.sample_age_ms) || value.sample_age_ms < 0 || value.sample_age_ms > 86400000 ||
      value.refresh_ms !== interval || value.stale_after_ms !== staleAfter || !Array.isArray(value.nodes) || value.nodes.length > 4096) return false;
    const ids = new Set();
    return value.nodes.every(node => {
      if (!node || typeof node.id !== "string" || !/^(awg|vless):[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(node.id) || ids.has(node.id) ||
        !Object.hasOwn(states, node.state) || !statuses.has(node.rate_status) || !sources.has(node.source) ||
        !(node.last_seen_at === null || Number.isFinite(node.last_seen_at) && node.last_seen_at >= 0)) return false;
      ids.add(node.id);
      // 线路只有 udp、tcp、空三种，只有 AWG 节点有
      const path = node.path ?? null;
      if (!(path === null || path === "udp" || path === "tcp") || path !== null && node.source !== "awg") return false;
      const rates = [node.upload_bps, node.download_bps];
      if (node.source === "awg" && !node.id.startsWith("awg:") || node.source === "xray" && !node.id.startsWith("vless:")) return false;
      return node.rate_status === "ok" ? node.source !== "none" && !["disabled", "pending", "unknown", "unsupported"].includes(node.state) &&
        rates.every(rate => Number.isFinite(rate) && rate >= 0 && rate <= 1e15) : rates.every(rate => rate === null);
    });
  }
  function rate(value, compact) {
    if (value === null || !Number.isFinite(value)) return "—";
    const units = compact ? ["B", "K", "M", "G", "T"] : ["B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"];
    let power = 0;
    while (value >= 1024 && power < units.length - 1) { value /= 1024; power += 1; }
    return `${value < 10 && power ? value.toFixed(1) : Math.round(value)}${compact ? "" : " "}${units[power]}`;
  }
  function stale() { return !packet || performance.now() - receivedAt >= staleAfter; }
  // 客户端自己报的那份：服务端已经核过，这里再核一遍形状；不对就当这台没装客户端，不连累整包。
  // 原因服务端按字符截到 200；JS 的 length 按 UTF-16 算，表情、生僻字算两个，所以这里放到 400。
  function clientOf(node) {
    const c = node?.client;
    const count = value => value === null || Number.isInteger(value) && value >= 0;
    const text = (value, limit) => value === null || typeof value === "string" && value.length > 0 && value.length <= limit;
    if (!c || typeof c !== "object" || !node.id.startsWith("awg:") || !text(c.version, 64) || c.version === null || !text(c.platform, 33) ||
      !(c.path === null || c.path === "udp" || c.path === "tcp") || !count(c.switches_24h) || !count(c.last_switch) || !text(c.last_switch_why, 400) ||
      !(c.probe_rtt_ms === null || Number.isFinite(c.probe_rtt_ms) && c.probe_rtt_ms >= 0) || !Number.isInteger(c.received_at) || c.received_at <= 0) return null;
    return c;
  }
  // 多久前报的：采样时刻和收到时刻都是 VPS 的钟，再加上这份采样到手后过了多久；不碰本机的钟。
  function clientAge(client) {
    return Math.max(0, Date.parse(packet.sampled_at) / 1000 - client.received_at + (performance.now() - receivedAt) / 1000);
  }
  function ago(seconds) {
    if (seconds < 60) return `${Math.floor(seconds)} 秒前`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟前`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)} 小时前`;
    return `${Math.floor(seconds / 86400)} 天前`;
  }
  function platformLabel(value) {
    const [os, ...arch] = value.split("-");
    return [platforms[os] || os, arch.join("-")].filter(Boolean).join(" ");
  }
  function moment(seconds) {
    return new Date(seconds * 1000).toLocaleString("zh-CN", {month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false});
  }
  function renderClient(container, client, age, fresh) {
    for (const line of container.querySelectorAll("[data-telemetry-client]")) {
      line.hidden = !client;
      if (!client) continue;
      line.dataset.fresh = fresh ? "true" : "false";
      const parts = {
        version: `客户端 ${client.version}${client.platform ? `（${platformLabel(client.platform)}）` : ""}`,
        switches: client.switches_24h === null ? "" : `24 小时切换 ${client.switches_24h} 次`,
        // 原因是客户端给的一句话，原样显示（textContent，不当 HTML）；时间是客户端的钟
        last: client.last_switch === null && client.last_switch_why === null ? "" :
          `上次切换${client.last_switch === null ? "" : ` ${moment(client.last_switch)}`}${client.last_switch_why === null ? "" : `：${client.last_switch_why}`}`,
        age: fresh ? `${ago(age)}上报` : `${ago(age)}上报 · 已停`,
      };
      for (const [key, value] of Object.entries(parts)) {
        const span = line.querySelector(`[data-client-${key}]`);
        if (span && span.textContent !== value) span.textContent = value;
      }
      const details = [
        client.platform ? `平台 ${client.platform}` : "",
        client.path ? `客户端报的线路 ${client.path.toUpperCase()}` : "",
        client.probe_rtt_ms === null ? "" : `探测往返 ${client.probe_rtt_ms} ms`,
        `VPS 收到于 ${new Date(client.received_at * 1000).toLocaleString("zh-CN", {hour12: false})}`,
        fresh ? "" : "超过 3 分钟没收到新的上报（客户端每分钟报一次）",
      ].filter(Boolean).join("；");
      line.title = `MoonSage 客户端自己报的线路状态：${details}`;
    }
  }
  function summary(state, node) {
    if (state === "stale") return "数据已过期";
    if (!node) return packet ? "暂无数据" : "采样中";
    if (node.rate_status === "reset") return "重新采样";
    if (node.rate_status === "warming_up") return "采样中";
    return states[node.state];
  }
  function render() {
    const expired = stale();
    root.querySelectorAll("[data-telemetry-node]").forEach(container => {
      const node = samples.get(container.dataset.telemetryNode);
      const state = packet && expired ? "stale" : node?.state || "unknown";
      container.dataset.telemetryState = state;
      const usable = !expired && node?.rate_status === "ok";
      const label = summary(state, node), up = usable ? node.upload_bps : null, down = usable ? node.download_bps : null;
      const scope = node?.source === "xray" ? "VLESS 有效数据（含该节点专属出口）" : node?.source === "awg" ? "AWG 隧道数据（不含隧道外的独立代理连接）" : "统计暂不可用";
      const compact = container.dataset.telemetryCompact === "true";
      const shortLabel = compact ? ({"未开启统计": "未开启", "尚未握手": "未握手", "数据已过期": "已过期"}[label] || label) : label;
      for (const status of container.querySelectorAll("[data-telemetry-state-label]")) status.textContent = shortLabel;
      const text = `↑${rate(up, compact)} ↓${rate(down, compact)}`;
      if (container.dataset.telemetryBaseLabel) container.setAttribute("aria-label", `${container.dataset.telemetryBaseLabel} ${label}；节点发往 VPS ${rate(up, false)}，从 VPS 接收 ${rate(down, false)}。`);
      for (const rates of container.querySelectorAll("[data-telemetry-rates]")) {
        if (rates.textContent !== text) rates.textContent = text;
        rates.title = `${label}；${scope}；节点 → VPS：${rate(up, false)}；VPS → 节点：${rate(down, false)}`;
        rates.setAttribute("aria-label", rates.title);
      }
      // 线路只标一处「经 TCP」。以 VPS 实时看到的为准（对端是本机回环＝经 443 前门的 wstunnel 进来，只在数据新鲜、节点在线时算）；
      // VPS 看不出来时，用客户端 3 分钟内报的。没装客户端的节点照旧只有 VPS 推断这一样。
      const client = packet ? clientOf(node) : null, age = client ? clientAge(client) : null;
      const fresh = client !== null && age <= clientFresh;
      const observed = !expired && node?.path && (node.state === "active" || node.state === "recent") ? node.path : null;
      const path = observed ?? (fresh ? client.path : null);
      for (const badge of container.querySelectorAll("[data-telemetry-path]")) {
        badge.hidden = path !== "tcp";
        badge.title = observed
          ? `VPS 看到它的对端是本机回环地址：这台设备正经 443 前门的 wstunnel（TCP）连着 VPS${fresh && client.path && client.path !== observed ? `；客户端 ${ago(age)}报的是 ${client.path.toUpperCase()}，刚切换时两边会差几秒` : ""}`
          : `客户端${fresh ? ` ${ago(age)}` : ""}上报：这台设备正经 443 前门的 wstunnel（TCP）连着 VPS`;
      }
      renderClient(container, client, age, fresh);
      const note = container.querySelector("[data-telemetry-status]");
      if (note) {
        note.title = container.dataset.telemetryNode?.startsWith("vless:")
          ? `${label}；根据流量变化判断活动，不代表在线检测。`
          : `${label}${node?.last_seen_at ? `；上次握手 ${new Date(node.last_seen_at * 1000).toLocaleString("zh-CN", {hour12: false})}` : ""}。近期握手不等于实时连通。`;
      }
    });
    const label = root.querySelector("[data-telemetry-update]");
    if (label) {
      const state = stopped || document.hidden ? "paused" : packet && expired ? "stale" : failures ? "retrying" : packet ? "ready" : "loading";
      label.dataset.state = state;
      label.textContent = {paused: "已暂停 · 返回页面自动更新", stale: "数据已过期 · 正在重试", retrying: "刷新暂不可用 · 正在重试", ready: "每 2 秒更新", loading: "正在采样…"}[state];
      if (packet) label.title = `最近采样 ${new Date(packet.sampled_at).toLocaleString("zh-CN", {hour12: false})}`;
    }
  }
  function armExpiry() {
    clearTimeout(expiry);
    if (packet && !stale() && !stopped && !document.hidden) expiry = setTimeout(render, Math.max(1, staleAfter - (performance.now() - receivedAt)));
  }
  function schedule(delay = interval) {
    clearTimeout(timer);
    if (!stopped && !document.hidden) timer = setTimeout(poll, delay);
  }
  async function poll() {
    if (controller || stopped || document.hidden) return;
    const active = new AbortController(), version = ++generation, requestedAt = performance.now();
    controller = active;
    const timeout = setTimeout(() => active.abort(), 5000);
    try {
      const response = await fetch(url.href, {method: "GET", credentials: "same-origin", cache: "no-store", headers: {Accept: "application/json"}, signal: active.signal});
      if (!response.ok || !response.headers.get("content-type")?.includes("application/json")) throw new Error("unavailable");
      const next = await response.json();
      if (version !== generation || active.signal.aborted) return;
      if (!valid(next) || Date.parse(next.sampled_at) < sampledAt) throw new Error("invalid-sample");
      const nextAt = Date.parse(next.sampled_at);
      // Age comes from the VPS, not the device's wall clock. Including the full
      // request duration is conservative: a delayed response cannot look new.
      const sampleReceivedAt = requestedAt - next.sample_age_ms;
      if (!packet || nextAt > sampledAt) {
        packet = next; sampledAt = nextAt; receivedAt = sampleReceivedAt;
        samples = new Map(next.nodes.map(node => [node.id, node]));
      } else {
        // A cached/repeated sample may get older, but must never renew its TTL.
        receivedAt = Math.min(receivedAt, sampleReceivedAt);
      }
      failures = 0;
      render(); armExpiry();
      root.dispatchEvent(new CustomEvent("node-telemetry-updated", {detail: {ids: [...samples.keys()]}}));
    } catch (_) {
      if (version !== generation) return;
      failures += 1; render(); armExpiry();
    } finally {
      clearTimeout(timeout);
      if (version === generation) { controller = null; schedule(failures ? Math.min(30000, interval * 2 ** Math.min(failures, 4)) : interval); }
    }
  }
  function pause() {
    generation += 1; controller?.abort(); controller = null;
    clearTimeout(timer); clearTimeout(expiry); render();
  }
  document.addEventListener("visibilitychange", () => { if (document.hidden) pause(); else { render(); armExpiry(); poll(); } });
  window.addEventListener("pagehide", () => { stopped = true; pause(); });
  window.addEventListener("pageshow", () => { stopped = false; render(); armExpiry(); poll(); });
  root.addEventListener("node-telemetry-bind", render);
  render(); poll();
})();
