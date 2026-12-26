// Browser smoke test using only documentation IP ranges and a synthetic directory.
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const root = path.join(__dirname, "..");
const now = Math.floor(Date.now() / 1000);
const samples = [151, 148, 153, 165, 162, 151, 142, 147, 155, 151, 146, 150, 177, 154, 138,
  143, 148, 160, 164, 144, 148, 151, 143, 157, 167, 146, 138, 153, 149, 154, 143];
const nodes = [
  ["JP", "大阪府"], ["KR", "首尔"], ["US", "加利福尼亚州"], ["SG", ""], ["JP", "京都府"], ["TH", "曼谷"],
].map(([country_code, region], index) => ({
  id: country_code + "_" + index, country_code, region,
  ip: "192.0.2." + (102 + index), ip_type: "ordinary", isp: "Example Network " + (index + 1),
  network_type: ["Residential", "Business", "Wireless", "Residential", "Residential", "Business"][index],
  quality_at: now - 80, is_proxy: false, is_vpn: true,
  network_country: country_code, geo_country: country_code, registry: index === 2 ? "" : "APNIC",
  registered_country: ["JP", "US", "", "SG", "JP", "TH"][index],
  nativeness: ["native", "mismatch", "", "native", "native", "native"][index],
  probed_at: index < 3 ? now - index * 80 : 0,
  asn: "AS" + (64496 + index), probe_status: index < 3 ? "available" : "not_checked",
  proto: index % 2 ? "tcp" : "udp", active: !index, sessions: [15, 43, 21, 60, 2, 22][index],
  latency_ms: [143, 172, 203, 0, 0, 0][index], speed_bps: [165, 245, 180, 122, 159, 102][index] * 1e6,
}));
const directory = ["mobile", "hosting", "proxy", "", "residential"].map((ip_type, index) => ({
  id: "extra_" + index, ip: "192.0.2." + (120 + index), ip_type, country_code: "SG", proto: "tcp",
  probe_status: "not_checked", latency_ms: 0, speed_bps: 25e6, sessions: 14, active: false,
  asn: "", isp: "", registered_country: "", geo_country: "", nativeness: "",
}));
const defaults = {
  country: "all", network: "all", strategy: "balanced", check_seconds: 30,
  refresh_minutes: 30, min_mbps: 0, max_sessions: 0, remark: "",
};
const state = {
  nodes: [...nodes, ...directory], eligible: nodes.map(n => n.id),
  settings: { ...defaults, min_mbps: 100 }, settings_revision: "0000000000000001",
  version: fs.readFileSync(path.join(root, "VERSION"), "utf8").trim(),
  country: "日本", exit_country: "JP", proxy_ip: nodes[0].ip, proxy_ok: true, server: "198.51.100.10", port: 9990,
  local_proxy: "127.0.0.1:7928", mode: "auto", checked_at: now, refreshed_at: now - 120,
  connected_at: now - 8920, proxy_latency_ms: samples.at(-1), busy: "", target: "", action_id: "",
  history: samples.map((value, i) => [now - 30 * (samples.length - 1 - i), value]),
  events: [{ level: "success", text: "出口检测通过", time: now }],
};

async function run() {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || undefined });
  try {
    let loggedIn = false;
    let actions = 0;
    let revision = 0;
    let qrLoads = 0;
    let lastAction;
    let saved;
    const errors = [];
    const page = await browser.newPage({ viewport: { width: 1400, height: 980 }, locale: "zh-CN", colorScheme:"light" });
    page.setDefaultTimeout(7500);
    page.on("pageerror", error => errors.push(error.message));
    await page.route("https://rivpn.test/**", route => {
      const request = route.request();
      const url = new URL(request.url());
      if (!url.pathname.startsWith("/api/")) {
        const name = url.pathname === "/" ? "index.html" : path.basename(url.pathname);
        if (name === "qr.js") qrLoads++;
        return route.fulfill({ path: path.join(root, "web", name) });
      }
      assert.equal(request.headers()["x-aimili"], "1");
      if (url.pathname === "/api/login") loggedIn = request.postDataJSON().password === "demo";
      if (!loggedIn) return route.fulfill({ status: 401, json: { error: "密码错误" } });
      if (url.pathname === "/api/status") {
        const headers = { ETag: 'W/"rev-' + revision + '"', "Cache-Control": "no-store" };
        if (request.headers()["if-none-match"] === headers.ETag) {
          return route.fulfill({status: 304, headers});
        }
        return route.fulfill({ json: state, headers });
      }
      if (url.pathname === "/api/link") {
        return route.fulfill({ json: { link: "hysteria2://example@198.51.100.10:9990/?insecure=0" } });
      }
      if (url.pathname === "/api/logout") loggedIn = false;
      if (url.pathname === "/api/action" || url.pathname === "/api/settings") {
        assert.equal(request.method(), "POST");
        const payload = request.postDataJSON();
        const action = url.pathname === "/api/settings" ? "settings" : payload.action;
        lastAction = payload;
        const id = String(++actions);
        revision++;
        let message = "";
        if (action === "settings") {
          assert.equal(payload.revision, state.settings_revision);
          saved = payload.settings;
          state.settings = saved;
          state.settings_revision = "0000000000000003";
          state.eligible = [nodes[4].id];
          message = "偏好已保存";
        } else if (action === "inspect" && payload.id === nodes[0].id) {
          nodes[0].quality_at = now;
          message = "出口核验通过，网络类型已更新";
        } else if (action === "check") message = "检测通过";
        state.last_action = { id, ok: !!message, message: message || "节点不可用" };
        return route.fulfill({ json: { ok: true, action_id: id } });
      }
      return route.fulfill({ json: { ok: true } });
    });
    await page.goto("https://rivpn.test/");
    assert.equal(await page.title(), "RIVPN · VPNGate 控制台");
    assert.equal(await page.textContent("#login .brand"), "RIVPN");
    await page.fill("#password", "demo");
    await page.click("#login-form button[type=submit]");
    await page.waitForSelector("#console");
    assert.equal(await page.innerText("header .brand"), "RIVPN");
    assert.match(await page.innerText("footer"), /^RIVPN VPNGate/);
    await page.waitForSelector("#rows tr");
    assert.equal(await page.locator("#rows tr").count(), 5);
    assert.equal(await page.innerText("#version"), "v" + state.version);
    await page.waitForLoadState("networkidle");
    if (process.argv.includes("--screenshot")) {
      await page.screenshot({path: path.join(root, "docs", "dashboard.jpg"), fullPage: true, quality: 87});
    }
    assert.match(await page.innerText("#exit-quality"), /住宅 IP.*原生 · 实测/s);
    await page.click("#exit-quality");
    assert.match(await page.innerText("#quality"), /当前出口 · 验证通过/);
    assert.match(await page.innerText("#quality"), /日本 \(JP\)/);
    assert.match(await page.innerText("#quality"), /AS64496/);
    assert.match(await page.innerText("#quality-info"), /APNIC · 日本.*普通网络.*住宅 IP \(Residential\).*否 \/ 是/s);
    await page.click("#inspect");
    await page.locator("#inspect-status", {hasText: "出口核验通过"}).waitFor();
    assert.deepEqual(lastAction, {action: "inspect", id: nodes[0].id});
    await page.keyboard.press("Escape");
    // Repeated snapshots leave the DOM alone. Updates within the same second must still render.
    const first = await page.locator("#rows tr").first().elementHandle();
    const unchanged = page.waitForResponse(response => response.status() === 304);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await unchanged;
    assert(await first.evaluate(el => el.isConnected));
    state.proxy_latency_ms = 182;
    revision++;
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await page.locator("#delay", {hasText: "182 ms"}).waitFor();
    assert.equal(qrLoads, 0);
    await page.click('[data-action="check"]');
    await page.getByText("检测通过", {exact: true}).first().waitFor();
    await page.click("#open-link");
    await page.waitForFunction(() => document.querySelector("#qr img")?.naturalWidth > 100);
    assert.equal(qrLoads, 1);
    await page.keyboard.press("Escape");
    await page.waitForSelector("#qr img", {state:"detached"});
    await page.click("#theme");
    assert(await page.locator("html.dark").count());
    await page.click("#more");
    await page.locator("#pool-heading").waitFor();
    assert.equal(await page.locator("#rows tr").count(), 11);
    assert.equal(await page.locator("#rows .preferred").count(), 6);
    assert.match(await page.innerText("#rows"), /🇰🇷 韩国 · 首尔/);
    assert.match(await page.innerText("#rows"), /归属一致/);
    assert.match(await page.innerText("#country-filter"), /日本 \(2\)/);
    await page.selectOption("#country-filter", "JP");
    assert.equal(await page.locator("#rows tr").count(), 2);
    await page.selectOption("#country-filter", "all");
    await page.fill("#query", "as64497");
    assert.equal(await page.locator("#rows tr").count(), 1);
    await page.locator("#rows .node-quality").click();
    assert.match(await page.innerText("#quality"), /地区不符/);
    assert.match(await page.innerText("#quality"), /美国 \(US\)/);
    await page.keyboard.press("Escape");
    await page.fill("#query", "");
    for (const label of ["移动 IP", "机房 IP", "代理 IP", "普通网络", "类型未知"]) {
      await page.fill("#query", label);
      assert.equal(await page.locator("#rows tr").count(), 1);
      assert.equal(await page.locator("#rows [aria-label^=切换至]").count(), 1);
    }
    await page.locator("#rows .node-quality").click();
    assert.match(await page.innerText("#quality-labels"), /类型未知.*资料不足/s);
    assert.match(await page.innerText("#quality-info"), /未检测/);
    assert.match(await page.innerText("#quality-info"), /未确认.*未知 \/ 未知/s);
    await page.click("#inspect");
    await page.locator("#inspect-status.warn", {hasText: "节点不可用"}).waitFor();
    assert.deepEqual(lastAction, {action: "inspect", id: directory[3].id});
    await page.keyboard.press("Escape");
    await page.locator("#rows [aria-label^=切换至]").click();
    assert.match(await page.innerText("#confirm-text"), /偏好以外/);
    await page.click("#accept");
    await page.locator("#feedback").waitFor();
    assert.deepEqual(lastAction, {action: "switch", id: directory[3].id});
    await page.fill("#query", "");
    await page.click("#candidates");
    assert.equal(await page.locator("#rows tr").count(), 6);
    await page.fill("#query", "京都府");
    assert.equal(await page.locator("#rows tr").count(), 1);
    await page.fill("#query", "");
    await page.click('[data-sort="latency_ms"]');
    assert.match(await page.locator("#rows tr").first().innerText(), /192\.0\.2\.102/);
    await page.locator("#rows [aria-label^=切换至]").first().click();
    await page.click("#accept");
    await page.locator("#feedback").waitFor();
    assert.equal(await page.innerText("#result"), "节点不可用");
    const beforeRemoval = actions;
    await page.locator("#rows [aria-label^=切换至]").first().click();
    state.eligible = state.eligible.filter(id => id !== nodes[1].id);
    state.nodes = state.nodes.filter(node => node !== nodes[1]);
    revision++;
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await page.locator("#rows tr", {hasText: nodes[1].ip}).waitFor({state: "detached"});
    await page.click("#accept");
    await page.locator("#toast", {hasText: "节点已更新"}).waitFor();
    assert.equal(actions, beforeRemoval);
    // A healthy exit can rotate off the eligible list before the next refresh.
    state.eligible = state.eligible.slice(1);
    revision++;
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await page.locator("#rows tr", {hasText: nodes[0].ip}).waitFor({state: "detached"});
    await page.click("#directory");
    await page.locator("#rows .node-quality").first().click();
    await page.locator("#quality-info", {hasText:"偏好以外"}).waitFor();
    assert.match(await page.innerText("#quality-info"), /当前出口 · 验证通过/);
    await page.keyboard.press("Escape");
    for (const width of [320, 390, 768, 1024, 1440]) {
      await page.setViewportSize({width, height: 844});
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "Overflow at " + width);
      if (width === 320) {
        await page.locator("#rows .node-quality").first().click();
        assert(await page.locator("#quality").evaluate(dialog => dialog.scrollWidth <= dialog.clientWidth));
        await page.keyboard.press("Escape");
      }
      if (width === 390) {
        await page.selectOption("#sort", "sessions");
        assert.match(await page.locator("#rows tr").first().innerText(), /192\.0\.2\.106/);
      }
    }
    await page.click('nav a[href="#logs"]');
    await page.locator("#logs").waitFor();
    await page.selectOption("#level", "warn");
    assert(await page.locator("#events .empty").isVisible());
    await page.click('nav a[href="#settings"]');
    await page.locator("#settings").waitFor();
    for (const width of [320, 390, 768, 1024, 1440]) {
      await page.setViewportSize({width, height: 844});
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "Settings overflow at " + width);
    }
    assert.equal(await page.inputValue("#theme-choice"), "dark");
    await page.selectOption("#theme-choice", "light");
    assert.equal(await page.locator("html.dark").count(), 0);
    await page.click("#default-settings");
    assert.equal(await page.inputValue("#theme-choice"), "system");
    await page.emulateMedia({colorScheme:"dark"});
    await page.locator("html.dark").waitFor();
    assert.equal(await page.inputValue("[name=network]"), "all");
    assert.equal(await page.locator("#save-settings").isEnabled(), true);
    await page.click("#reset-settings");
    assert.equal(await page.inputValue("[name=min_mbps]"), "100");
    await page.fill("[name=remark]", "临时备注");
    state.settings_revision = "0000000000000002";
    state.settings = { ...defaults, country: "KR", network: "business" };
    revision++;
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await page.locator("#settings-status", {hasText:"重新载入"}).waitFor();
    assert.equal(await page.inputValue("[name=remark]"), "临时备注");
    assert(await page.locator("#save-settings").isDisabled());
    await page.click("#reset-settings");
    assert.equal(await page.inputValue("[name=country]"), "KR");
    assert.equal(await page.inputValue("[name=network]"), "business");
    assert.equal(await page.inputValue("[name=remark]"), "");
    await page.fill("[name=remark]", "🌍".repeat(65));
    assert(await page.locator("#save-settings").isDisabled());
    await page.fill("[name=remark]", "🌍".repeat(64));
    assert(await page.locator("#save-settings").isEnabled());
    await page.fill("[name=check_seconds]", "9");
    assert.equal(await page.locator("#settings-form").evaluate(form => form.checkValidity()), false);
    const preferences = {
      country: "JP", network: "residential", strategy: "sessions",
      check_seconds: 45, refresh_minutes: 75, min_mbps: 120, max_sessions: 10, remark: "家庭网络",
    };
    for (const name of ["country", "network", "strategy"]) await page.selectOption("[name=" + name + "]", preferences[name]);
    for (const name of ["check_seconds", "refresh_minutes", "min_mbps", "max_sessions", "remark"]) {
      await page.fill("[name=" + name + "]", String(preferences[name]));
    }
    state.proxy_latency_ms = 113;
    revision++;
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await page.waitForFunction(() => document.getElementById("delay").textContent === "113 ms");
    assert(await page.locator('#settings [data-action="reselect"]').isDisabled());
    await page.click("#save-settings");
    await page.locator("#settings-status", {hasText:"已同步"}).waitFor();
    assert.deepEqual(saved, preferences);
    assert.equal(await page.textContent("#ip"), nodes[0].ip);
    assert.match(await page.innerText("#preference-count"), /匹配 1 个节点/);
    await page.click('#settings [data-action="reselect"]');
    await page.locator("#feedback").waitFor();
    assert.deepEqual(lastAction, {action:"reselect"});
    assert.equal(await page.textContent("#ip"), nodes[0].ip);
    await page.click("#logout");
    await page.locator("#password").waitFor();
    assert.equal(await page.inputValue("[name=remark]"), "");
    assert.deepEqual(errors, []);
    console.log("Dashboard smoke test passed");
  } finally {
    await browser.close();
  }
}

run().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
