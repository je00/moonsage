"use strict";

// Draft rules exist only in this page. Persistent facts are saved by root tasks.
(() => {
  const initialized = new WeakSet();
  const drafts = new WeakMap();
  function refreshRow(row) {
    const kind = row.dataset.ruleRow;
    const match = row.querySelector(`[name="${kind}_match"]`).value;
    const input = row.querySelector(`[name="${kind}_value"]`);
    const ip = match === "cidr";
    let draft = drafts.get(row);
    if (!draft) {
      draft = {domain: {value: "", match: "suffix"}, cidr: {value: ""}};
      drafts.set(row, draft);
    }
    draft[ip ? "cidr" : "domain"] = {value: input.value, match};
    row.querySelector("[data-rule-match-fallback]").hidden = true;
    const picker = row.querySelector("[data-rule-type-picker]");
    if (picker) picker.hidden = false;
    row.querySelectorAll("[data-rule-type]").forEach(button => {
      button.setAttribute("aria-pressed", String(button.dataset.ruleType === (ip ? "cidr" : "domain")));
    });
    row.querySelector("[data-rule-subdomains]").hidden = ip;
    const subdomains = row.querySelector("[data-rule-subdomains-toggle]");
    subdomains.checked = match === "suffix";
    subdomains.disabled = ip;
    input.placeholder = ip ? "192.168.50.10" : "example.com";
    row.querySelector("[data-rule-value-label]").textContent = ip ? "IP / 网段" : "域名";
    row.querySelector("[data-rule-value-help]").textContent = ip
      ? "网段示例：192.168.50.0/24"
      : match === "exact" ? "只匹配填写的域名。" : "同时匹配此域名及其子域名。";
    if (kind === "route") {
      const nodes = row.querySelector("[data-rule-node-options]");
      nodes.hidden = row.querySelector('[name="route_scope"]').value === "all";
      nodes.disabled = nodes.hidden;
    }
    const notice = row.querySelector("[data-rule-route-notice]");
    if (notice) {
      const route = row.querySelector('[name="dns_route"]').value;
      if (notice.dataset.route !== route) {
        const paths = {
          PROXY: ["设备 → 所选出口 → DNS", "跟随客户端 PROXY 选择。"],
          MID: ["设备 → VPS → DNS", "VPS 直出，不走出口节点。"],
          DIRECT: ["设备 → DNS", "不经过客户端代理。"],
        };
        notice.dataset.route = route;
        notice.querySelector("[data-rule-route-preview]").textContent = paths[route][0];
        notice.querySelector("[data-rule-route-help]").textContent = paths[route][1];
      }
      row.querySelector('[name="dns_servers"]').placeholder = route === "MID"
        ? "https://1.1.1.1/dns-query" : route === "DIRECT"
          ? "https://223.5.5.5/dns-query" : "https://8.8.8.8/dns-query";
    }
  }
  function refreshForm(form, dirty = true) {
    form.querySelectorAll("[data-rule-list]").forEach(list => {
      const rows = list.querySelectorAll("[data-rule-row]");
      list.querySelector("[data-rule-empty]")?.remove();
      if (!rows.length) {
        const empty = document.createElement("p");
        empty.className = "subscription-rule-empty";
        empty.dataset.ruleEmpty = "";
        empty.textContent = {
          direct: "没有指定直连规则。",
          reject: "没有指定拦截规则。",
          route: "没有站点分流规则。",
        }[list.dataset.ruleList] || "没有自定义 DNS 规则，其余域名沿用现有策略。";
        list.append(empty);
      }
      const add = form.querySelector(`[data-rule-add="${list.dataset.ruleList}"]`);
      if (form.getAttribute("aria-busy") !== "true") add.disabled = rows.length >= 128;
    });
    if (dirty) {
      form.dataset.rulesDirty = "true";
      form.querySelector("[data-rules-feedback]").textContent = "有未保存的修改；确认预览后统一生效。";
      if (form.getAttribute("aria-busy") !== "true") form.querySelector("[data-rules-save]").disabled = false;
    }
  }
  function initialize() {
    document.querySelectorAll("[data-rules-form]").forEach(form => {
      if (initialized.has(form)) return;
      initialized.add(form);
      form.querySelectorAll("[data-rule-add], [data-rule-remove]").forEach(button => { button.hidden = false; });
      form.querySelectorAll("[data-rule-row]").forEach(refreshRow);
      form.querySelector("[data-rules-save]").disabled = true;
      refreshForm(form, false);
    });
  }
  document.addEventListener("click", event => {
    const type = event.target.closest("[data-rule-type]");
    if (type) {
      const row = type.closest("[data-rule-row]");
      const form = row?.closest("[data-rules-form]");
      if (!form || type.disabled || form.getAttribute("aria-busy") === "true") return;
      if (type.getAttribute("aria-pressed") === "true") return;
      refreshRow(row);
      const kind = row.dataset.ruleRow;
      const target = drafts.get(row)[type.dataset.ruleType];
      row.querySelector(`[name="${kind}_match"]`).value = type.dataset.ruleType === "cidr" ? "cidr" : target.match;
      row.querySelector(`[name="${kind}_value"]`).value = target.value;
      refreshRow(row);
      form.dispatchEvent(new Event("input", {bubbles: true}));
      return;
    }
    const add = event.target.closest("[data-rule-add]");
    const remove = event.target.closest("[data-rule-remove]");
    const button = add || remove;
    if (!button || button.disabled) return;
    const form = button.closest("[data-rules-form]");
    if (!form || form.getAttribute("aria-busy") === "true") return;
    if (add) {
      const kind = add.dataset.ruleAdd;
      const list = form.querySelector(`[data-rule-list="${kind}"]`);
      if (list.querySelectorAll("[data-rule-row]").length >= 128) return;
      const template = form.closest("[data-subscription-rules]").querySelector(`[data-rule-template="${kind}"]`);
      const row = template.content.firstElementChild.cloneNode(true);
      if (kind === "route") {
        const indexes = [...form.querySelectorAll('[name="route_index"]')].map(input => Number(input.value));
        const index = Math.max(-1, ...indexes) + 1;
        row.querySelector('[name="route_index"]').value = index;
        row.querySelectorAll("[data-rule-node]").forEach(input => { input.name = `route_nodes_${index}`; });
      }
      row.querySelector("[data-rule-remove]").hidden = false;
      list.append(row);
      refreshRow(row);
      row.querySelector(`[name="${kind}_value"]`).focus();
    } else {
      const kind = remove.closest("[data-rule-row]").dataset.ruleRow;
      remove.closest("[data-rule-row]").remove();
      form.querySelector(`[data-rule-add="${kind}"]`).focus();
    }
    refreshForm(form);
    form.dispatchEvent(new Event("input", {bubbles: true}));
  });
  for (const name of ["input", "change"]) document.addEventListener(name, event => {
    const form = event.target.closest("[data-rules-form]");
    if (!form || form.getAttribute("aria-busy") === "true") return;
    const row = event.target.closest("[data-rule-row]");
    if (row) {
      if (event.target.matches("[data-rule-subdomains-toggle]")) {
        row.querySelector(`[name="${row.dataset.ruleRow}_match"]`).value = event.target.checked ? "suffix" : "exact";
      }
      refreshRow(row);
    }
    refreshForm(form);
  });
  document.addEventListener("server-kit:content-updated", initialize);
  document.addEventListener("server-kit:form-unlocked", event => {
    const form = event.detail?.form;
    if (form?.matches("[data-rules-form]")) refreshForm(form, form.dataset.rulesDirty === "true");
  });
  initialize();
})();
