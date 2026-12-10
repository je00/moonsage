// 内网访问页的架构图：悬停高亮一条访问（图上的线、入口和下面表格的那一行一起亮），
// 点击展开逐跳说明；每隔 data-refresh-seconds 秒从服务器换一次图（页面在后台或用户暂停时不刷新）。
(() => {
  const root = document.querySelector("[data-access-map]");
  if (!root) return;
  const endpoint = root.dataset.mapEndpoint;
  const interval = Math.max(10, Number(root.dataset.refreshSeconds) || 30) * 1000;
  const toggle = root.querySelector("[data-map-toggle]");
  const refreshButton = root.querySelector("[data-map-refresh]");
  const statusText = root.querySelector("[data-map-status-text]");
  const statusBox = root.querySelector("[data-map-status]");
  let selected = "";
  let paused = false;
  let timer = null;
  let loading = false;
  let lastOk = Date.now();

  const rows = () => document.querySelectorAll("[data-access-row]");
  const elementsFor = (key) => root.querySelectorAll(`[data-access="${CSS.escape(key)}"]`);
  const groupsFor = (key) => [...root.querySelectorAll("[data-access-group]")]
    .filter((node) => node.dataset.accessGroup.split(" ").includes(key));

  function mark(key, className) {
    root.querySelectorAll(`.${className}`).forEach((node) => node.classList.remove(className));
    document.querySelectorAll(`[data-access-row].${className}`).forEach((node) => node.classList.remove(className));
    if (!key) return;
    elementsFor(key).forEach((node) => node.classList.add(className));
    groupsFor(key).forEach((node) => node.classList.add(className));
    rows().forEach((row) => row.classList.toggle(className, row.dataset.accessRow === key));
  }

  function hover(key) {
    root.classList.toggle("is-hovering", Boolean(key));
    mark(key, "is-hover");
  }

  function select(key, { scroll = false } = {}) {
    selected = key;
    root.classList.toggle("has-selection", Boolean(key));
    mark(key, "is-selected");
    const hint = root.querySelector("[data-map-hint]");
    let shown = null;
    root.querySelectorAll("[data-access-detail]").forEach((card) => {
      card.hidden = card.dataset.accessDetail !== key;
      if (!card.hidden) shown = card;
    });
    if (hint) hint.hidden = Boolean(shown);
    if (scroll && shown) shown.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }

  function keyFrom(target) {
    const node = target.closest("[data-access]");
    if (node && root.contains(node)) return node.dataset.access;
    const group = target.closest("[data-access-group]");
    if (group && root.contains(group)) return group.dataset.accessGroup.split(" ")[0];
    const row = target.closest("[data-access-row]");
    return row ? row.dataset.accessRow : "";
  }

  root.addEventListener("mouseover", (event) => hover(keyFrom(event.target)));
  root.addEventListener("mouseleave", () => hover(""));
  root.addEventListener("click", (event) => {
    const key = keyFrom(event.target);
    if (key) select(key === selected ? "" : key, { scroll: true });
  });
  root.addEventListener("keydown", (event) => {
    if ((event.key === "Enter" || event.key === " ") && event.target.closest("[data-access]")) {
      event.preventDefault();
      const key = event.target.closest("[data-access]").dataset.access;
      select(key === selected ? "" : key, { scroll: true });
    }
  });
  root.addEventListener("focusin", (event) => hover(keyFrom(event.target)));
  root.addEventListener("focusout", () => hover(""));
  rows().forEach((row) => {
    row.addEventListener("mouseenter", () => hover(row.dataset.accessRow));
    row.addEventListener("mouseleave", () => hover(""));
    row.addEventListener("click", (event) => {
      if (event.target.closest("a, button")) return;
      select(row.dataset.accessRow);
      root.scrollIntoView({ block: "start", behavior: "smooth" });
    });
  });

  function stamp(text, failed = false) {
    statusText.textContent = text;
    statusBox.classList.toggle("is-failed", failed);
    statusBox.classList.toggle("is-paused", paused);
  }

  function clock(date) {
    return date.toLocaleTimeString("zh-CN", { hour12: false });
  }

  async function refresh() {
    if (loading) return;
    loading = true;
    statusBox.classList.add("is-loading");
    try {
      const response = await fetch(endpoint, { credentials: "same-origin", cache: "no-store", headers: { Accept: "text/html" } });
      if (!response.ok) throw new Error(String(response.status));
      const html = await response.text();
      const template = document.createElement("template");
      template.innerHTML = html.trim();
      const body = template.content.querySelector("[data-map-body]");
      if (!body) throw new Error("bad fragment");
      root.querySelector("[data-map-body]").replaceWith(body);
      lastOk = Date.now();
      select(selected && root.querySelector(`[data-access-detail="${CSS.escape(selected)}"]`) ? selected : "");
      stamp(`实时 · ${clock(new Date())} 更新${paused ? " · 已暂停" : ""}`);
    } catch (_error) {
      const minutes = Math.round((Date.now() - lastOk) / 60000);
      stamp(`刷新失败，图上是 ${minutes ? `${minutes} 分钟前` : "刚才"}的状态；稍后自动重试`, true);
    } finally {
      loading = false;
      statusBox.classList.remove("is-loading");
    }
  }

  function schedule() {
    window.clearInterval(timer);
    timer = window.setInterval(() => {
      if (!paused && !document.hidden) refresh();
    }, interval);
  }

  toggle.hidden = false;
  refreshButton.hidden = false;
  toggle.addEventListener("click", () => {
    paused = !paused;
    toggle.textContent = paused ? "继续刷新" : "暂停刷新";
    stamp(paused ? "已暂停自动刷新" : `实时 · 每 ${interval / 1000} 秒刷新`);
    if (!paused) refresh();
  });
  refreshButton.addEventListener("click", refresh);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !paused && Date.now() - lastOk > interval) refresh();
  });
  stamp(`实时 · 每 ${interval / 1000} 秒刷新`);
  schedule();
  const fromHash = window.location.hash.match(/^#access-(.+)$/);
  if (fromHash) {
    const key = decodeURIComponent(fromHash[1]);
    if (root.querySelector(`[data-access-detail="${CSS.escape(key)}"]`)) select(key);
  }
})();
