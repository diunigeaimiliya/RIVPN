"use strict";

const $ = id => document.getElementById(id);
const all = selector => [...document.querySelectorAll(selector)];
const clock = seconds => new Date(seconds * 1000).toLocaleTimeString("zh-CN", { hour12: false });
function text(id, value) {
  const element = $(id);
  if (element.textContent !== String(value)) element.textContent = value;
}
const visible = (id, show) => { $(id).hidden = !show; };
let state;
let currentPage = "overview";
let directory = true;
let order = "active";
let descending = true;
let link = "";
let pollTimer;
let toastTimer;
let requestNumber = 0;
let session = 0;
let statusTag = "";
let offline = false;
let pending = null;
let submitting = false;
let resultTimer;
let loadedSettings;
let settingsRevision;

function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  const use = document.createElementNS(ns, "use");
  use.setAttribute("href", "/icons.svg#" + name);
  svg.setAttribute("aria-hidden", "true");
  svg.append(use);
  return svg;
}
all("[data-icon]").forEach(el => el.replaceWith(icon(el.dataset.icon)));

function toast(message) {
  clearTimeout(toastTimer);
  text("toast", message);
  visible("toast", true);
  toastTimer = setTimeout(() => visible("toast", false), 3300);
}

async function api(path, body) {
  const started = session;
  const status = path === "status";
  const headers = { "X-Aimili": "1" };
  if (status && statusTag) headers["If-None-Match"] = statusTag;
  const options = { headers, signal: AbortSignal.timeout(12000) };
  if (body) {
    headers["Content-Type"] = "application/json";
    options.method = "POST";
    options.body = JSON.stringify(body);
  }
  const response = await fetch("/api/" + path, options);
  if (status && response.status === 304 && state) return null;
  const result = await response.json().catch(() => null);
  if (response.status === 401 && started === session) showLogin();
  if (!response.ok || !result) throw new Error(result?.error || "服务暂时不可用");
  return status ? { snapshot: result, tag: response.headers.get("ETag") } : result;
}

function showLogin() {
  clearTimeout(pollTimer);
  session++;
  requestNumber++;
  statusTag = "";
  state = undefined;
  offline = false;
  pending = null;
  submitting = false;
  link = "";
  $("qr").replaceChildren();
  visible("feedback", false);
  visible("toast", false);
  text("version", "");
  text("login-error", "");
  $("rows").replaceChildren();
  $("events").replaceChildren();
  $("query").value = "";
  $("country-filter").value = "all";
  $("settings-form").reset();
  $("theme-choice").value = themeChoice;
  loadedSettings = undefined;
  settingsRevision = undefined;
  setScope(true);
  all("dialog[open]").forEach(dialog => dialog.close());
  visible("console", false);
  visible("login", true);
  $("password").value = "";
  $("password").type = "password";
  $("reveal").setAttribute("aria-label", "显示密码");
  $("reveal").replaceChildren(icon("eye"));
}

$("login-form").onsubmit = async event => {
  event.preventDefault();
  const button = $("login-form").querySelector("[type=submit]");
  button.disabled = true;
  text("login-error", "");
  try {
    await api("login", { password: $("password").value });
    session++;
    $("password").value = "";
    await poll();
  } catch (error) {
    text("login-error", error.message);
  } finally {
    button.disabled = false;
  }
};

$("reveal").onclick = () => {
  const hidden = $("password").type === "password";
  $("password").type = hidden ? "text" : "password";
  $("reveal").replaceChildren(icon(hidden ? "eye-off" : "eye"));
  $("reveal").setAttribute("aria-label", hidden ? "隐藏密码" : "显示密码");
};
$("logout").onclick = async () => {
  try {
    await api("logout", {});
    showLogin();
  } catch (error) { toast(error.message); }
};

function navigate() {
  const hash = location.hash.slice(1);
  currentPage = ["nodes", "logs", "settings"].includes(hash) ? hash : "overview";
  all("nav a").forEach(a => {
    if (a.hash === "#" + currentPage) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  visible("overview", currentPage === "overview");
  visible("pool-heading", currentPage === "nodes");
  visible("pool-title", currentPage === "overview");
  visible("scope", currentPage === "nodes");
  visible("nodes", ["overview", "nodes"].includes(currentPage));
  visible("more", currentPage === "overview");
  visible("logs", currentPage === "logs");
  visible("settings", currentPage === "settings");
  $("query").value = "";
  if (state) render();
  window.scrollTo(0, 0);
}
window.addEventListener("hashchange", navigate);
$("more").onclick = () => { location.hash = "nodes"; };

const darkSystem = matchMedia("(prefers-color-scheme: dark)");
let themeChoice = "system";
function theme(choice) {
  themeChoice = choice;
  $("theme-choice").value = choice;
  const dark = choice === "dark" || (choice === "system" && darkSystem.matches);
  document.documentElement.classList.toggle("dark", dark);
  $("theme").replaceChildren(icon(dark ? "sun" : "moon"));
  try { localStorage.setItem("theme", choice); }
  catch { /* The theme is still usable in private browsing. */ }
  draw();
}
$("theme").onclick = () => theme(document.documentElement.classList.contains("dark") ? "light" : "dark");
$("theme-choice").onchange = () => theme($("theme-choice").value);
darkSystem.onchange = () => { if (themeChoice === "system") theme("system"); };

function renderTime() {
  if (!state || currentPage !== "overview" || document.hidden) return;
  if (!state.connected_at || offline) return text("duration", "—");
  const seconds = Math.max(0, Math.floor(Date.now() / 1000) - state.connected_at);
  const fields = [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60];
  text("duration", fields.map(value => String(value).padStart(2, "0")).join(":"));
}

const types = { ordinary: "普通网络", residential: "普通网络", proxy: "代理 IP", hosting: "机房 IP", mobile: "移动 IP" };
const networks = { Residential: "住宅 IP", Business: "企业网络", Wireless: "无线网络", Hosting: "机房 IP" };
const regions = new Intl.DisplayNames("zh-CN", { type: "region" });

function networkType(node) {
  if (Object.hasOwn(networks, node.network_type)) return networks[node.network_type];
  return Object.hasOwn(types, node.ip_type) ? types[node.ip_type] : "类型未知";
}

function originLabel(node) {
  if (node.nativeness === "native") {
    const verified = node.probe_status === "available" && (!node.active || (state.proxy_ok && !offline));
    return verified ? "原生 · 实测" : "归属一致";
  }
  if (node.nativeness === "mismatch") return "地区不符";
  return "资料不足";
}

function countryName(code) {
  if (!/^[A-Z]{2}$/.test(code)) return "未知";
  return regions.of(code).replace("特别行政区", "");
}

function flag(code) {
  if (!/^[A-Z]{2}$/.test(code)) return "";
  return String.fromCodePoint(...[...code].map(c => 127397 + c.charCodeAt(0)));
}

function regionName(code) {
  if (!/^[A-Z]{2}$/.test(code)) return "未知";
  return countryName(code) + " (" + code + ")";
}

function countryOptions(select, nodes, selected, keepSelected) {
  const counts = new Map();
  for (const { country_code: code } of nodes) {
    if (/^[A-Z]{2}$/.test(code)) counts.set(code, (counts.get(code) || 0) + 1);
  }
  if (keepSelected && /^[A-Z]{2}$/.test(selected) && !counts.has(selected)) counts.set(selected, 0);
  const countries = [...counts].sort(([a, x], [b, y]) => y - x || a.localeCompare(b));
  const key = JSON.stringify([nodes.length, countries]);
  if (select.dataset.options !== key) {
    const make = (name, value, count) => new Option(name + " (" + count + ")", value);
    select.replaceChildren(make("全世界", "all", nodes.length),
      ...countries.map(([code, count]) => make(flag(code) + " " + countryName(code), code, count)));
    select.dataset.options = key;
  }
  select.value = counts.has(selected) ? selected : "all";
}

function qualityLabels(node) {
  const label = element("span", originLabel(node), "origin");
  if (node.nativeness === "native" || node.nativeness === "mismatch") label.classList.add(node.nativeness);
  return [element("span", networkType(node)), label];
}

function speedLabel(node) {
  return node.speed_bps ? Math.max(1, Math.round(node.speed_bps / 1e6)) + " Mbps" : "—";
}

function delayLabel(node) {
  if (node.active && (offline || !state.proxy_ok)) return "待确认";
  if (node.probe_status === "unavailable") return "验证失败";
  const ms = node.active ? state.proxy_latency_ms : node.latency_ms;
  return ms ? ms + " ms" : "未检测";
}

function showQuality(node) {
  $("quality").dataset.id = node.id;
  visible("inspect-status", false);
  renderQuality();
  $("quality").showModal();
}

function inspectionMessage(id, message, failed) {
  if ($("quality").dataset.id !== id) return;
  text("inspect-status", message);
  $("inspect-status").classList.toggle("warn", failed);
  visible("inspect-status", true);
}

function renderQuality() {
  const node = state.nodes.find(n => n.id === $("quality").dataset.id);
  if (!node) {
    $("quality").close();
    toast("此节点已从目录移除");
    return;
  }
  const eligible = state.eligible.includes(node.id);
  const task = pending?.action || state.busy;
  const inspecting = task === "inspect" && (pending?.target || state.target) === node.id;
  $("inspect").disabled = !!task || submitting || offline;
  text("inspect-label", inspecting ? "检测中…" : "立即检测");
  let status = "未检测";
  if (node.active) status = state.proxy_ok && !offline ? "当前出口 · 验证通过" : "当前出口 · 待确认";
  else if (node.probe_status === "unavailable") status = "上次验证失败";
  else if (node.probe_status === "available") status = "上次验证通过";
  text("quality-ip", node.ip);
  $("quality-labels").replaceChildren(...qualityLabels(node));
  const date = seconds => seconds ? new Date(seconds * 1000).toLocaleString("zh-CN", { hour12: false }) : "暂无记录";
  const answer = value => value == null ? "未知" : value ? "是" : "否";
  const network = Object.hasOwn(networks, node.network_type)
    ? networks[node.network_type] + " (" + node.network_type + ")" : node.network_type || "未确认";
  const facts = [
    ["出口验证", status],
    ["出口实测时间", date(node.probed_at)],
    ["VPNGate 目录", regionName(node.country_code)],
    ["地址段登记地", [node.registry, regionName(node.registered_country)].filter(Boolean).join(" · ")],
    ["IP 定位 (ip-api)", regionName(node.geo_country)],
    ["ip-api 类型", Object.hasOwn(types, node.ip_type) ? types[node.ip_type] : "未知"],
    ["ProxyCheck 定位", regionName(node.network_country)],
    ["ProxyCheck 类型", network],
    ["代理 / VPN 标记", answer(node.is_proxy) + " / " + answer(node.is_vpn)],
    ["类型更新时间", date(node.quality_at)],
    ["运营商", node.isp || "未知"],
    ["ASN", node.asn || "未知"],
    ["隧道协议", "OpenVPN · " + node.proto.toUpperCase()],
    ["自动选点偏好", eligible ? "符合偏好" : "偏好以外，可手动选择"],
  ];
  $("quality-info").replaceChildren(...facts.flatMap(([label, value]) => [
    element("dt", label), element("dd", value),
  ]));
  text("quality-delay", delayLabel(node));
  text("quality-speed", speedLabel(node));
  text("quality-sessions", node.sessions ?? "—");
}

$("inspect").onclick = () => perform("inspect", $("quality").dataset.id);
$("quality").onclose = () => {
  delete $("quality").dataset.id;
  $("quality-info").replaceChildren();
  $("quality-labels").replaceChildren();
  text("quality-ip", "");
};

const actions = {
  check: "正在检测", refresh: "更新节点中", switch: "验证节点中", auto: "自动选点中",
  inspect: "检测 IP 中", settings: "正在保存", reselect: "按偏好重选中",
};
function render() {
  const active = state.nodes.find(n => n.active);
  const online = state.proxy_ok && !offline;
  const task = pending?.action || state.busy;
  text("version", state.version ? "v" + state.version : "");
  const code = state.exit_country || active?.country_code;
  const country = code ? countryName(code) : "";
  text("location", [country, active?.region].filter(Boolean).join(" · ") || "等待连接");
  $("location").title = $("location").textContent;
  visible("flag", !!code);
  $("flag").classList.toggle("other", code !== "JP");
  text("flag", code !== "JP" ? flag(code) : "");
  text("health", offline ? "数据已过期" : online ? "已连接" : state.busy ? "连接中" : "未连接");
  $("health").classList.toggle("bad", !online);
  text("ip", online ? state.proxy_ip : "—");
  visible("copy-ip", online);
  text("delay", online ? state.proxy_latency_ms + " ms" : "—");
  $("exit-quality").disabled = !online || !active;
  if (online && active) {
    $("type").replaceChildren(...qualityLabels(active));
    $("exit-quality").onclick = () => showQuality(active);
  } else {
    text("type", "—");
    $("exit-quality").onclick = null;
  }
  if ($("quality").open) renderQuality();
  text("mode", state.mode === "manual" ? "手动选择" : "自动选点");
  text("server", state.server + ":" + state.port);
  text("local-proxy", state.local_proxy);
  text("exit-name", country + "出口");
  const provider = active?.isp || active?.location || "等待连接";
  text("isp", provider.replace(/ (?:Corporation|Inc\.?|Co\.,? Ltd\.?)$/i, ""));
  $("isp").title = provider;
  text("out-proto", active ? "OpenVPN · " + active.proto.toUpperCase() : "OpenVPN");
  text("live", offline ? "连接中断" : actions[task] || "服务在线");
  $("live").classList.toggle("bad", offline);
  text("auto-label", state.mode === "manual" ? "恢复自动选点" : "自动选点已开启");
  $("open-link").disabled = offline;
  for (const button of all("[data-action]")) {
    const action = button.dataset.action;
    const refreshing = state.refreshing && action === "refresh";
    button.disabled = submitting || !!task || offline || refreshing
      || (action === "auto" && state.mode === "auto") || (action === "check" && !online);
    button.querySelector("svg").classList.toggle("spin", refreshing || action === task);
  }
  renderSettings();
  renderTime();
  renderNodes();
  draw();
  renderEvents();
}

function element(tag, label, style) {
  const el = document.createElement(tag);
  if (label != null) el.textContent = label;
  if (style) el.className = style;
  return el;
}

function renderNodes() {
  if (!state || $("nodes").hidden) return;
  const query = $("query").value.trim().toLowerCase();
  const eligible = new Set(state.eligible);
  const showAll = currentPage === "overview" || directory;
  const pool = showAll ? state.nodes : state.nodes.filter(node => eligible.has(node.id));
  const country = $("country-filter");
  countryOptions(country, pool, country.value, false);
  const rows = pool.filter(node => {
    if (country.value !== "all" && country.value !== node.country_code) return false;
    if (!query) return true;
    const fields = [node.ip, node.location, node.country, node.region, node.city, node.isp, node.asn,
      node.proto, node.ip_type, countryName(node.country_code), node.country_code,
      node.network_type, networkType(node), originLabel(node)];
    return fields.join(" ").toLowerCase().includes(query);
  });
  rows.sort((a, b) => {
    if (order === "latency_ms" && (!a[order] || !b[order])) {
      return Number(!a[order]) - Number(!b[order]);
    }
    return (a[order] - b[order]) * (descending ? -1 : 1);
  });
  text("count", rows.length);
  const results = currentPage === "overview" ? rows.slice(0, 5) : rows;
  const fragment = document.createDocumentFragment();
  for (const node of results) {
    const row = element("tr");
    const address = element("td");
    address.append(element("strong", node.ip), element("small", node.isp || "运营商未知"));
    const speed = speedLabel(node);
    const sessions = node.sessions ?? "—";
    address.append(element("span", speed + " · " + sessions + " 个会话", "mobile-info"));
    const quality = element("td");
    const details = element("button", null, "node-quality");
    details.setAttribute("aria-label", [node.ip, networkType(node), originLabel(node), "查看 IP 质量详情"].join("，"));
    details.setAttribute("aria-haspopup", "dialog");
    details.append(...qualityLabels(node), icon("arrow-right"));
    details.onclick = () => showQuality(node);
    quality.append(details);
    const area = [countryName(node.country_code), node.region || node.city].filter(Boolean).join(" · ");
    const location = element("td", flag(node.country_code) + " " + area, "node-location");
    location.title = area;
    const protocol = element("small", node.proto.toUpperCase());
    if (eligible.has(node.id)) protocol.append(element("span", " · 偏好候选", "preferred"));
    location.append(protocol);
    row.append(address, quality, location, element("td", speed), element("td", sessions),
      element("td", delayLabel(node), node.latency_ms ? "" : "muted"));
    const action = element("td");
    if (node.active) {
      action.append(element("span", offline || !state.proxy_ok ? "待确认" : "当前节点", "status pill"));
    } else {
      const target = (pending?.target || state.target) === node.id;
      const button = element("button", target ? "验证中" : "切换", "text");
      button.setAttribute("aria-label", "切换至 " + node.ip);
      button.disabled = submitting || !!pending || !!state.busy || offline;
      button.onclick = () => {
        const note = eligible.has(node.id) ? "" : "该节点在自动选点偏好以外。";
        text("confirm-text", "切换到 " + area + "（" + node.ip + "）？" + note + "出口验证通过后生效，现有连接可能需要重连。");
        $("accept").onclick = () => {
          $("confirm").close();
          perform("switch", node.id);
        };
        $("confirm").showModal();
      };
      action.append(button);
    }
    row.append(action);
    fragment.append(row);
  }
  $("rows").replaceChildren(fragment);
  visible("empty", !results.length);
  text("empty", query ? "没有匹配的节点" : state.busy ? "正在获取节点…" : "暂无符合条件的节点");
  const updated = state.refreshing ? "正在更新节点库" : state.refreshed_at ? clock(state.refreshed_at) + " 更新" : "等待更新";
  text("pool-info", updated + " · 点击 IP 质量查看判断依据");
}

$("query").oninput = renderNodes;
$("country-filter").onchange = renderNodes;
function setScope(showAll) {
  directory = showAll;
  $("directory").setAttribute("aria-pressed", String(directory));
  $("candidates").setAttribute("aria-pressed", String(!directory));
  renderNodes();
}
$("directory").onclick = () => setScope(true);
$("candidates").onclick = () => setScope(false);
function sortNodes(key, reverse) {
  order = key;
  descending = reverse;
  $("sort").value = order;
  for (const other of all("[data-sort]")) {
    const selected = order === other.dataset.sort;
    const next = selected ? (descending ? "arrow-down" : "arrow-up") : "arrow-down-up";
    other.closest("th").setAttribute("aria-sort", selected ? (descending ? "descending" : "ascending") : "none");
    other.querySelector("svg").replaceWith(icon(next));
  }
  renderNodes();
}
$("sort").onchange = () => {
  const key = $("sort").value;
  sortNodes(key, key === "active" || key === "speed_bps");
};
for (const button of all("[data-sort]")) {
  button.onclick = () => {
    const key = button.dataset.sort;
    sortNodes(key, order === key ? !descending : key === "speed_bps");
  };
}

const defaults = {
  country: "all", network: "all", strategy: "balanced", check_seconds: 30,
  refresh_minutes: 30, min_mbps: 0, max_sessions: 0, remark: "",
};
const controls = all("#settings-form [name]");
const countrySetting = $("settings-form").elements.country;

function readSettings() {
  return Object.fromEntries(controls.map(field =>
    [field.name, field.type === "number" ? field.valueAsNumber : field.value]));
}

function fillSettings(values) {
  countryOptions(countrySetting, state.nodes, values.country, true);
  for (const field of controls) field.value = values[field.name];
}

function hasChanges() {
  if (!loadedSettings) return false;
  const draft = readSettings();
  return controls.some(field => draft[field.name] !== loadedSettings[field.name]);
}

function updateSettingsButtons() {
  const changed = hasChanges();
  const conflict = settingsRevision !== state.settings_revision;
  const saving = pending?.action === "settings" || state.busy === "settings";
  const blocked = !loadedSettings || offline || submitting || !!pending || !!state.busy;
  const remark = $("settings-form").elements.remark;
  const length = [...remark.value].length;
  const tooLong = length > 64;
  text("remark-length", length + " / 64 字符");
  $("remark-length").classList.toggle("warn", tooLong);
  remark.setCustomValidity(tooLong ? "备注最多 64 个字符" : "");
  for (const field of controls) field.disabled = !loadedSettings || saving || submitting;
  $("save-settings").disabled = blocked || !changed || conflict || tooLong;
  $("reset-settings").disabled = !loadedSettings || saving || submitting || (!changed && !conflict);
  $("default-settings").disabled = !loadedSettings || saving || submitting;
  $("settings").querySelector('[data-action="reselect"]').disabled = blocked || changed;
  text("reset-settings", conflict ? "重新载入" : "撤销修改");
  text("preference-count", "已保存的偏好匹配 " + state.eligible.length + " 个节点");
  let message = changed ? "修改待保存" : "已同步";
  if (conflict) message = "设置已在其他窗口更新，请重新载入。";
  if (saving) message = "正在保存…";
  if (!loadedSettings) message = "设置暂不可用";
  text("settings-status", message);
  $("settings-status").classList.toggle("warn", conflict && !saving);
}

function renderSettings() {
  const available = typeof state.settings_revision === "string"
    && controls.every(field => typeof state.settings?.[field.name] === typeof defaults[field.name]);
  if (!available) {
    loadedSettings = undefined;
  } else if (!loadedSettings || (settingsRevision !== state.settings_revision && !hasChanges())) {
    loadedSettings = state.settings;
    settingsRevision = state.settings_revision;
    fillSettings(loadedSettings);
  } else {
    countryOptions(countrySetting, state.nodes, countrySetting.value, true);
  }
  updateSettingsButtons();
}

$("settings-form").oninput = () => {
  if (state) updateSettingsButtons();
};
$("reset-settings").onclick = () => {
  loadedSettings = undefined;
  renderSettings();
};
$("default-settings").onclick = () => {
  theme("system");
  fillSettings(defaults);
  updateSettingsButtons();
};
$("settings-form").onsubmit = event => {
  event.preventDefault();
  if (!$("save-settings").disabled) perform("settings");
};

function renderEvents() {
  if (currentPage !== "logs" || !state) return;
  const levels = { success: "成功", warn: "警告", info: "信息" };
  const events = state.events.filter(event => !$("level").value || event.level === $("level").value);
  $("events").replaceChildren(...events.reverse().map(event => {
    const row = element("div", "", "event");
    const date = new Date(event.time * 1000);
    row.append(element("time", date.toLocaleString("zh-CN", { hour12: false })),
      element("b", levels[event.level], event.level), element("span", event.text));
    return row;
  }));
  if (!events.length) $("events").append(element("p", "暂无匹配的日志", "empty"));
}
$("level").onchange = renderEvents;

const canvas = $("chart");
function draw(pointer) {
  if (!state || !canvas.clientWidth) return;
  const end = Math.max(state.history.at(-1)?.[0] || 0, Math.floor(Date.now() / 1000));
  const series = state.history.filter(([t]) => t >= end - Number($("interval").value));
  const successful = series.filter(point => point[1] != null);
  const values = successful.map(point => point[1]);
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  text("average", values.length ? "平均 " + Math.round(mean) + " ms" : "暂无数据");
  text("last", state.checked_at ? clock(state.checked_at) + " 更新" : "");
  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  const dpr = devicePixelRatio || 1;
  const pixelsX = Math.round(width * dpr), pixelsY = Math.round(height * dpr);
  if (canvas.width !== pixelsX) canvas.width = pixelsX;
  if (canvas.height !== pixelsY) canvas.height = pixelsY;
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);
  const style = getComputedStyle(document.documentElement);
  const color = key => style.getPropertyValue("--" + key).trim();
  const start = Math.min(end - 60, series[0]?.[0] || end);
  const max = Math.max(100, ...values);
  const min = Math.min(max, ...values);
  const step = Math.ceil(Math.max(max * .09, (max - min) * .32) / 25) * 25;
  const floor = Math.max(0, Math.round((max + min) / (step * 2)) - 2) * step;
  const top = Math.max(floor + 4 * step, Math.ceil(max / step) * step);
  const left = 44, right = width - 18, bottom = height - 23;
  const x = t => left + (t - start) / (end - start) * (right - left);
  const y = ms => bottom - (ms - floor) / (top - floor) * (bottom - 10);
  ctx.font = "11px Inter, Arial, sans-serif";
  ctx.fillStyle = color("sub");
  ctx.textAlign = "right";
  ctx.strokeStyle = color("border");
  ctx.lineWidth = 1;
  ctx.setLineDash([4, 4]);
  for (let i = 0; i <= 4; i++) {
    const value = floor + (top - floor) * i / 4;
    ctx.fillText(Math.round(value), left - 11, y(value) + 4);
    ctx.beginPath();
    ctx.moveTo(left, y(value));
    ctx.lineTo(right, y(value));
    ctx.stroke();
  }
  const ticks = Math.max(1, Math.min(width < 450 ? 3 : 6, Math.floor((end - start) / 60)));
  ctx.textAlign = "center";
  for (let i = 0; i <= ticks; i++) {
    const t = start + i / ticks * (end - start);
    ctx.fillText(clock(t).slice(0, 5), x(t), height - 2);
  }
  ctx.setLineDash([]);
  const gradient = ctx.createLinearGradient(0, 8, 0, bottom);
  gradient.addColorStop(0, color("blue") + "38");
  gradient.addColorStop(1, color("blue") + "04");
  ctx.lineWidth = 2.4;
  ctx.strokeStyle = color("blue");
  ctx.fillStyle = gradient;
  ctx.lineJoin = "round";
  let first, previous;
  function finish() {
    if (!previous) return;
    ctx.stroke();
    ctx.lineTo(x(previous[0]), bottom);
    ctx.lineTo(x(first[0]), bottom);
    ctx.fill();
    previous = null;
  }
  const gap = Math.max(90, (state.settings?.check_seconds || 30) * 2);
  for (const point of series) {
    const [t, value] = point;
    if (value === null || (previous && t - previous[0] > gap)) finish();
    if (value === null) continue;
    if (!previous) {
      ctx.beginPath();
      ctx.moveTo(x(t), y(value));
      first = point;
    } else {
      const middle = (x(previous[0]) + x(t)) / 2;
      ctx.bezierCurveTo(middle, y(previous[1]), middle, y(value), x(t), y(value));
    }
    previous = point;
  }
  finish();
  const hover = typeof pointer === "number" && successful.length;
  visible("tip", !!hover);
  if (!successful.length) return;
  let point = successful.at(-1);
  if (hover) {
    point = successful.reduce((a, b) => Math.abs(x(a[0]) - pointer) < Math.abs(x(b[0]) - pointer) ? a : b);
    text("tip", clock(point[0]) + " · " + point[1] + " ms");
    $("tip").style.left = Math.max(0, Math.min(width - 135, x(point[0]) - 60)) + "px";
  }
  ctx.fillStyle = color("blue");
  ctx.strokeStyle = color("paper");
  ctx.beginPath();
  ctx.arc(x(point[0]), y(point[1]), 4.7, 0, Math.PI * 2);
  ctx.fill();
  ctx.stroke();
}
new ResizeObserver(() => draw()).observe(canvas);
$("interval").onchange = () => draw();
canvas.onpointermove = event => draw(event.offsetX);
canvas.onpointerleave = () => draw();

async function copy(value) {
  try {
    await navigator.clipboard.writeText(value);
    toast("已复制到剪贴板");
    return true;
  } catch {
    window.prompt("请手动复制", value);
    return false;
  }
}
$("copy-ip").onclick = () => copy(state.proxy_ip);

function loadQr() {
  if (window.qrcode) return;
  return new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = "/qr.js";
    script.onload = resolve;
    script.onerror = () => reject(new Error("二维码加载失败，请重试"));
    document.head.append(script);
  });
}

$("open-link").onclick = async () => {
  const started = session;
  $("open-link").disabled = true;
  try {
    const [result] = await Promise.all([api("link"), loadQr()]);
    if (!state || started !== session || document.hidden) return;
    link = result.link;
    const code = qrcode(0, "M");
    code.addData(link);
    code.make();
    const image = new Image();
    image.alt = "Hysteria2 导入二维码";
    image.src = code.createDataURL(5, 20);
    $("qr").replaceChildren(image);
    text("endpoint", state.server + ":" + state.port + " · UDP");
    $("client").showModal();
  } catch (error) {
    if (started === session) toast(error.message);
  } finally {
    if (started === session) $("open-link").disabled = offline;
  }
};
$("client").onclose = () => {
  link = "";
  $("qr").replaceChildren();
};
$("copy-link").onclick = async () => {
  if (await copy(link)) $("client").close();
};
all(".close").forEach(button => { button.onclick = () => button.closest("dialog").close(); });

async function perform(action, id) {
  if (!state || pending || submitting || offline || state.busy) return;
  if (id && !state.nodes.some(n => n.id === id)) {
    toast("节点已更新，请重新选择");
    return;
  }
  const started = session;
  if (action === "inspect") inspectionMessage(id, "正在验证出口并查询网络类型…", false);
  submitting = true;
  visible("feedback", false);
  render();
  try {
    const result = action === "settings"
      ? await api("settings", { settings: readSettings(), revision: settingsRevision })
      : await api("action", { action, id });
    if (started !== session) return;
    pending = { id: result.action_id, action, target: id };
    toast(actions[action]);
  } catch (error) {
    if (started === session) {
      if (action === "inspect") inspectionMessage(id, error.message, true);
      toast(error.message);
    }
  } finally {
    if (started === session) {
      submitting = false;
      requestNumber++;
      statusTag = "";
      clearTimeout(pollTimer);
      render();
      if (!document.hidden) pollTimer = setTimeout(poll, 600);
    }
  }
}
all("[data-action]").forEach(button => { button.onclick = () => perform(button.dataset.action); });
$("dismiss").onclick = () => visible("feedback", false);

function showResult(next) {
  const result = next.last_action;
  if (!pending || next.action_id === pending.id) return;
  const complete = result?.id === pending.id;
  const { action, target } = pending;
  pending = null;
  visible("toast", false);
  clearTimeout(resultTimer);
  const message = complete ? result.message : "操作状态已更新，请查看运行日志";
  if (action === "inspect") inspectionMessage(target, message, !complete || !result.ok);
  if (complete && result.ok) {
    if (action === "settings") loadedSettings = undefined;
    toast(message);
    return;
  }
  text("result", message);
  $("feedback").classList.toggle("failed", true);
  visible("feedback", true);
  toast(message);
  resultTimer = setTimeout(() => visible("feedback", false), 30000);
}

async function poll() {
  const request = ++requestNumber;
  clearTimeout(pollTimer);
  try {
    const response = await api("status");
    if (request !== requestNumber) return;
    if (response) {
      state = response.snapshot;
      showResult(state);
      offline = false;
      visible("notice", false);
      visible("login", false);
      visible("console", true);
      render();
      statusTag = response.tag;
    }
  } catch (error) {
    if (request !== requestNumber) return;
    statusTag = "";
    offline = true;
    if (state) {
      text("notice", "无法读取最新状态，正在重新连接…");
      visible("notice", true);
      render();
    } else {
      visible("login", true);
      text("login-error", "服务暂时不可用，正在重试…");
    }
  }
  if (request === requestNumber && !document.hidden) {
    pollTimer = setTimeout(poll, state?.busy || pending ? 1600 : 6000);
  }
}
document.addEventListener("visibilitychange", () => {
  clearTimeout(pollTimer);
  if (document.hidden) $("client").close();
  else if (state || offline) poll();
});
try {
  const savedTheme = localStorage.getItem("theme");
  if (savedTheme === "light" || savedTheme === "dark") themeChoice = savedTheme;
}
catch { /* Storage may be disabled. */ }
theme(themeChoice);
navigate();
setInterval(renderTime, 1000);
poll();
