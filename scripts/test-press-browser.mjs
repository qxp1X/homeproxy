#!/usr/bin/env node
// Presses in real browser engines against the built interface with synthetic Tauri IPC.
//   npm run build
//   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright-core node scripts/test-press-browser.mjs [dist] [chromium,webkit]
// Chromium gets trusted touches through CDP. WebKit has no held touch, so its touch events are synthetic.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const [dist = "dist", engines = "chromium,webkit"] = process.argv.slice(2);
const playwright = createRequire(import.meta.url)(process.env.PLAYWRIGHT_MODULE ?? "playwright-core");
const A = "192.168.1.50", B = "192.168.1.60";
const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml" };
const server = http.createServer((request, response) => {
  const name = new URL(request.url, "http://localhost").pathname;
  const file = path.join(dist, name === "/" ? "index.html" : path.normalize(name));
  if (!fs.existsSync(file)) return response.writeHead(404).end();
  response.writeHead(200, { "content-type": types[path.extname(file)] ?? "application/octet-stream" }).end(fs.readFileSync(file));
});

function stub({ A, B, locale }) {
  localStorage.setItem("homeproxy-locale-v1", locale);
  const zero = (names) => Object.fromEntries(names.split(" ").map((name) => [name, 0]));
  const transfer = zero("uploadBytes downloadBytes uploadBytesPerSecond downloadBytesPerSecond");
  let revision = 1;
  const state = {
    revision: "t:1", running: true, availableAddresses: [{ interfaceName: "wlan0", ip: "192.168.1.2" }],
    proxyAddresses: [], socks5Addresses: [], lastError: null, listenerError: null, tlsInspectionReady: false,
    settings: { version: 1, enabled: true, automaticRecovery: true, lanEnabled: true, listenIp: "192.168.1.2", listenIps: ["192.168.1.2"],
      deviceLimits: [], proxyPort: 3128, socks5Enabled: true, socks5UdpEnabled: false, socks5Port: 1080, lanAuthEnabled: true,
      proxyUsername: "fixture", proxyPassword: "a".repeat(24), deniedClientIps: [], adblockMode: "off", compressionPreset: "off",
      httpsMode: "tunnel", dnsMode: "system", cacheEnabled: true, cacheLimitGib: 8, cacheMaxObjectMib: 1024,
      responseBufferLimitMib: 8, responseBufferBudgetMib: 64, filterFeeds: [] },
    stats: { ...transfer, ...zero("originBytes deliveredBytes cacheMisses cacheBypasses totalRequests blockedRequests cacheHits cacheBytesSaved compressedImages compressionBytesSaved connectTunnels socks5Connections authenticatedExternalRequests successfulExternalRequests uniqueClients savedBytes"),
      activity: [], clients: [A, B].map((ip, index) => ({ ip, lastSeenUnixMs: 9 - index, ...transfer })) },
  };
  window.calls = [];
  window.change = {
    deny: (ip, on) => { state.settings.deniedClientIps = on ? [ip] : []; state.revision = `t:${++revision}`; },
    run: (on) => { state.running = on; state.settings.enabled = on; },
    swap: () => { state.stats.clients.reverse().forEach((client, index) => { client.lastSeenUnixMs = 9 - index; }); },
    none: () => {},
  };
  // Refresh on demand instead of waiting for the 1.5 second timer.
  const interval = window.setInterval;
  window.setInterval = (callback, delay, ...rest) => { if (delay === 1500) { window.poll = callback; return 0; } return interval(callback, delay, ...rest); };
  window.__TAURI_INTERNALS__ = { invoke: async (name, args) => {
    if (name === "set_device_allowed") { window.calls.push(`${args.allowed ? "allow" : "deny"} ${args.ip}`); window.change.deny(args.ip, !args.allowed); }
    else if (name === "set_running") { window.calls.push(args.running ? "start" : "stop"); window.change.run(args.running); }
    else if (name === "apply_settings") { state.settings = args.settings; state.revision = `t:${++revision}`; }
    else if (name !== "get_snapshot") throw new Error(`unused ${name}`);
    return structuredClone(state);
  } };
}

const device = `.device-row[data-ip="${A}"] .device-action`, service = "#service-toggle";
const gestures = ["touch", "mouse", "space"];
const scenarios = [];
const add = (name, scenario) => scenarios.push({ name, locale: "en", calls: [], notice: false, ...scenario });
for (const how of gestures) {
  add(`${how}: block, unchanged`, { how, on: device, calls: [`deny ${A}`] });
  add(`${how}: stop, unchanged`, { how, on: service, calls: ["stop"] });
  for (const locale of ["cs", "en"]) {
    add(`${how}: stop becomes start (${locale})`, { how, locale, on: service, during: ["run", false], notice: true });
    add(`${how}: start becomes stop (${locale})`, { how, locale, on: service, before: ["run", false], during: ["run", true], notice: true });
  }
  add(`${how}: block becomes allow`, { how, on: device, during: ["deny", A, true], notice: true });
  add(`${how}: allow becomes block`, { how, on: device, before: ["deny", A, true], during: ["deny", A, false], notice: true });
}
// A touch does not focus the list before its release, so another row can move under the finger.
add("touch: rows change places", { how: "touch", on: device, during: ["swap"], notice: true });
// A mouse press focuses the button. The list then keeps its rows and the same device is blocked.
add("mouse: rows keep their places", { how: "mouse", on: device, during: ["swap"], calls: [`deny ${A}`] });
add("held Enter: block once", { how: "hold", on: device, calls: [`deny ${A}`] });
add("held Enter: allow once", { how: "hold", on: device, before: ["deny", A, true], calls: [`allow ${A}`] });
add("held Enter: stop once", { how: "hold", on: service, calls: ["stop"] });
add("two Enter presses: block, then allow", { how: "twice", on: device, calls: [`deny ${A}`, `allow ${A}`] });
add("click() without a press: block", { how: "script", on: device, calls: [`deny ${A}`] });
add("click() without a press: stop", { how: "script", on: service, calls: ["stop"] });
add("click() right after an abandoned press and a change", { how: "abandoned", on: device, during: ["deny", A, true], calls: [`allow ${A}`] });
// Of two inputs, only the newer one can send its own meaning. The next press works.
for (const [name, on, during, calls] of [["block", device, ["deny", A, true], [`deny ${A}`, `allow ${A}`]], ["stop", service, ["run", false], ["stop", "start"]]]) {
  for (const first of ["Enter", "Space"]) add(`Enter held elsewhere, Space on ${name}, ${first} released first`, { how: "keys", first, on, during, calls: calls.slice(1) });
  add(`Enter while Space holds ${name}`, { how: "both", on, during, calls });
  add(`touch while the mouse holds ${name}`, { how: "mouse+touch", only: "chromium", on, during, calls: calls.slice(1) });
  add(`Space holds ${name}, the window loses and regains focus`, { how: "blur", on, during, calls: calls.slice(1) });
}
add("two fingers, rows move, then click()", { how: "fingers", only: "chromium", on: device, during: ["swap"], calls: [`deny ${A}`] });
// Using a list leaves nothing behind that would block the buttons.
for (const open of ["mouse", "Space", "Enter"]) for (const close of ["Escape", "Enter", "outside"]) {
  add(`list opened by ${open}, closed by ${close}`, { how: "list", open, close, on: device, calls: [`deny ${A}`, `allow ${A}`, `deny ${A}`, `allow ${A}`] });
}
// The button stays where it was and the notice never lies over it, not even at the edges of the page.
for (const locale of ["cs", "en"]) for (const block of ["start", "center", "end"]) {
  add(`a notice leaves the button at the ${block} of the page alone (${locale})`, { how: "still", locale, block, on: device, during: ["deny", A, true], notice: true, size: { width: 760, height: 620 } });
}

const update = (page, change = ["none"]) => page.evaluate(async ([name, ...args]) => { window.change[name](...args); await window.poll(); }, change);

async function refused(page) {
  await page.waitForTimeout(80);
  const { calls, notice } = await page.evaluate(() => ({ calls: window.calls, notice: !document.querySelector("#notice").hidden }));
  if (calls.length || !notice) throw new Error(`expected a refusal with a notice, got ${JSON.stringify({ calls, notice })}`);
}

async function perform(page, engine, { how, on, during, first, open, close, block = "center" }) {
  const control = page.locator(on);
  await control.evaluate((node, block) => node.scrollIntoView({ block, behavior: "instant" }), block);
  const box = await control.boundingBox(), x = box.x + box.width / 2, y = box.y + box.height / 2;
  if (how === "touch" && engine === "chromium") {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y }] });
    await update(page, during);
    await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
  } else if (how === "touch") {
    const send = (names) => page.evaluate(([names, x, y]) => {
      for (const name of names) {
        const init = { bubbles: true, cancelable: true, clientX: x, clientY: y, detail: name === "click" ? 1 : 0, pointerType: "touch", pointerId: 2, buttons: name === "pointerdown" ? 1 : 0 };
        document.elementFromPoint(x, y).dispatchEvent(new (name === "click" ? MouseEvent : PointerEvent)(name, init));
      }
    }, [names, x, y]);
    await send(["pointerdown"]);
    await update(page, during);
    await send(["pointerup", "click"]);
  } else if (how === "mouse") {
    await page.mouse.move(x, y);
    await page.mouse.down();
    await update(page, during);
    await page.mouse.up();
  } else if (how === "space") {
    await control.focus();
    await page.keyboard.down("Space");
    await update(page, during);
    await page.keyboard.up("Space");
  } else if (how === "hold" || how === "twice") {
    await control.focus();
    for (let press = 0; press < 3; press++) {
      await page.keyboard.down("Enter");
      await page.waitForTimeout(60);
      await update(page);
      if (how === "twice") { await page.keyboard.up("Enter"); if (press === 1) break; }
    }
    if (how === "hold") await page.keyboard.up("Enter");
  } else if (how === "script") {
    await control.evaluate((node) => node.click());
  } else if (how === "abandoned") {
    await page.mouse.move(x, y);
    await page.mouse.down();
    await page.mouse.move(x - 200, y);
    await page.mouse.up();
    // Everything happens in one task, which leaves no time for a delayed cleanup.
    await page.evaluate(async ([on, [name, ...args]]) => {
      const label = () => document.querySelector(on).textContent, before = label();
      window.change[name](...args);
      window.poll();
      for (let turn = 0; turn < 1000 && label() === before; turn++) await null;
      document.querySelector(on).click();
    }, [on, during]);
  } else if (how === "keys") {
    await page.keyboard.down("Enter");
    await control.focus();
    await page.keyboard.down("Space");
    if (first === "Space") await update(page, during);
    await page.keyboard.up(first);
    await page.waitForTimeout(120);
    if (first === "Enter") await update(page, during);
    await page.keyboard.up(first === "Enter" ? "Space" : "Enter");
    await refused(page);
    await page.keyboard.press("Space");
  } else if (how === "both") {
    await control.focus();
    await page.keyboard.down("Space");
    await page.keyboard.down("Enter");
    await page.waitForTimeout(80);
    await update(page, during);
    await page.keyboard.up("Enter");
    await page.keyboard.up("Space");
    // Stopping disables the button for a moment, so the release of Space may not even click.
    await page.waitForTimeout(80);
    if (await page.evaluate(() => window.calls.length) !== 1) throw new Error("the release of Space sent a command");
    await control.focus();
    await page.keyboard.press("Space");
  } else if (how === "mouse+touch") {
    const cdp = await page.context().newCDPSession(page);
    await page.mouse.move(x, y);
    await page.mouse.down();
    await update(page, during);
    await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y }] });
    await page.mouse.up();
    await cdp.send("Input.dispatchTouchEvent", { type: "touchCancel", touchPoints: [] });
    await refused(page);
    await page.mouse.down();
    await page.mouse.up();
  } else if (how === "fingers") {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y, id: 1 }] });
    await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y, id: 1 }, { x: x + 4, y: y + 4, id: 2 }] });
    await update(page, during);
    await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    if ((await page.evaluate(() => window.calls)).length) throw new Error("two fingers sent a command");
    await page.locator(on).evaluate((node) => node.click());
  } else if (how === "blur") {
    // Playwright cannot move the window focus. This is what WebKitGTK reports for it.
    await control.focus();
    await page.keyboard.down("Space");
    await page.evaluate(() => window.dispatchEvent(new Event("blur")));
    await update(page, during);
    await page.keyboard.up("Space");
    await refused(page);
    await page.keyboard.press("Space");
  } else if (how === "list") {
    const list = page.locator("#dns-mode");
    if (open === "mouse") await list.click();
    else { await list.focus(); await page.keyboard.press(open); }
    await page.waitForTimeout(120);
    if (close === "outside") await page.mouse.click(4, 300);
    else { if (close === "Enter") await page.keyboard.press("ArrowDown"); await page.keyboard.press(close); }
    await page.waitForTimeout(120);
    const presses = [() => page.locator(on).click(), () => page.keyboard.press("Space"), () => page.keyboard.press("Enter"), () => page.locator(on).evaluate((node) => node.click())];
    for (let sent = 0; sent < presses.length; sent++) {
      await presses[sent]();
      await page.waitForTimeout(60);
      if (await page.evaluate(() => window.calls.length) !== sent + 1) throw new Error(`press ${sent + 1} was refused`);
      await page.locator(on).focus();
    }
  } else if (how === "still") {
    await page.mouse.move(x, y);
    await page.mouse.down();
    await update(page, during);
    await page.mouse.up();
    await page.waitForTimeout(120);
    const after = await page.locator(on).boundingBox();
    const hit = await page.evaluate(([x, y]) => document.elementFromPoint(x, y).className, [x, y]);
    if (await page.locator("#notice").isHidden() || Math.abs(after.y - box.y) > 1 || !hit.includes("device-action")) throw new Error(`button moved by ${after.y - box.y} px, ${hit} is in its place`);
  }
}

async function check(browser, engine, url, scenario) {
  const page = await browser.newPage({ viewport: scenario.size ?? { width: 1180, height: 760 }, hasTouch: true });
  try {
    page.setDefaultTimeout(8000);
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.addInitScript(stub, { A, B, locale: scenario.locale });
    await page.goto(url);
    await page.locator('[data-page="settings"]').click();
    await page.locator(device).waitFor();
    if (scenario.before) await update(page, scenario.before);
    // Playwright focuses what it clicks. A real touch starts with no focus in the list.
    await page.evaluate(() => document.activeElement?.blur());
    await perform(page, engine, scenario);
    await page.waitForTimeout(150);
    const result = await page.evaluate(() => ({ calls: window.calls, lang: document.documentElement.lang,
      notice: document.querySelector("#notice").hidden ? "" : document.querySelector("#notice").textContent }));
    const told = /^Nothing was sent|^Nic se neodeslalo/.test(result.notice);
    const passed = JSON.stringify(result.calls) === JSON.stringify(scenario.calls) && told === scenario.notice
      && result.lang === scenario.locale && !errors.length;
    return { passed, text: `${engine} ${scenario.name}${passed ? "" : ` ${JSON.stringify({ ...result, errors })}`}` };
  } catch (error) {
    return { passed: false, text: `${engine} ${scenario.name} ${error.message.split("\n")[0]}` };
  } finally { await page.close(); }
}

// The toggle and its neighbours must not move when the label changes.
async function checkWidth(browser, engine, url, locale, width) {
  const page = await browser.newPage({ viewport: { width, height: 760 } });
  try {
    await page.addInitScript(stub, { A, B, locale });
    await page.goto(url);
    await page.locator('[data-page="settings"]').click();
    const places = new Set();
    const measure = async () => places.add(await page.evaluate(() => JSON.stringify([...document.querySelectorAll(".topbar button")]
      .map((node) => { const { x, width } = node.getBoundingClientRect(); return [Math.round(x), Math.round(width)]; }))));
    for (const on of [true, false, true]) { await update(page, ["run", on]); await measure(); }
    const fits = await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);
    const passed = places.size === 1 && fits;
    return { passed, text: `${engine} header stays in place (${locale}, ${width} px)${passed ? "" : ` ${[...places].join(" / ")} fits=${fits}`}` };
  } finally { await page.close(); }
}

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const url = `http://127.0.0.1:${server.address().port}/`;
let failed = 0, total = 0;
for (const engine of engines.split(",")) {
  const browser = await playwright[engine].launch();
  const jobs = [...scenarios.filter(({ only = engine }) => only === engine).map((scenario) => () => check(browser, engine, url, scenario)),
    ...["cs", "en"].flatMap((locale) => [1180, 760, 390].map((width) => () => checkWidth(browser, engine, url, locale, width)))];
  await Promise.all(Array.from({ length: 4 }, async () => {
    for (let job = jobs.shift(); job; job = jobs.shift()) {
      const { passed, text } = await job();
      total += 1; failed += passed ? 0 : 1;
      console.log(`${passed ? "ok" : "not ok"} ${text}`);
    }
  }));
  await browser.close();
}
server.close();
console.log(`# ${total - failed}/${total} passed`);
process.exit(failed ? 1 : 0);
