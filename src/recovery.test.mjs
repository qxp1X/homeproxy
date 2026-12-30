import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import ts from "typescript";
import qrcode from "qrcode-generator";
import { phoneSetupSignature, phoneSetupState, qrModulePath } from "../target/ui-tests/device-setup.js";
import { availableGuideSelection, canLimitDevice, classifyLanAddress, connectionVerified, guideLanAddresses,
  MAX_DEVICE_LIMIT_KIB, parseDeviceLimitKib, recommendedLanAddress, selectedGuideEndpoint } from "../target/ui-tests/setup.js";
import { createTranslator, isServiceConflict, STOP_PERSISTENCE_MESSAGE, translateBackendMessage as translateCoreMessage } from "../target/ui-tests/i18n.js";
import * as httpsDevices from "../target/ui-tests/https-devices.js";
import { parsePolicyDomains, validateOfflineInputs } from "../target/ui-tests/offline-controls.js";
import { createProfile, renderProfileEditors, validProfiles } from "../target/ui-tests/profile-controls.js";
import { guardPresses, ignoreHeldEnter } from "../target/ui-tests/press-guard.js";
import { DEFAULT_PROXY_PORT, parseServicePort, serviceEndpoint, validateServicePorts } from "../target/ui-tests/service-ports.js";

const source = await readFile(new URL("./main.ts", import.meta.url), "utf8");
function section(start, end) {
  const from = source.indexOf(start);
  const to = source.indexOf(end, from + start.length);
  assert.ok(from >= 0 && to > from, start);
  return source.slice(from, to);
}
const fn = name => section("function " + name + "(", "\n}\n") + "\n}";
const A = "192.168.1.2", B = "192.168.1.3";
const snapshotFor = (revision, listenIp, cacheEnabled) => ({
  revision, running: false,
  stats: { clients: [], socks5Connections: 0, successfulExternalRequests: 0, authenticatedExternalRequests: 0, totalRequests: 0 },
  proxyAddresses: [], socks5Addresses: [],
  settings: { listenIp, listenIps: [listenIp], cacheEnabled, httpsMode: "tunnel", proxyPort: 3128, socks5Port: 1080,
    lanEnabled: false, lanAuthEnabled: true, proxyUsername: "fixture", proxyPassword: "a".repeat(24),
    deniedClientIps: [], deviceLimits: [], socks5Enabled: false, socks5UdpEnabled: false },
  availableAddresses: [A, B].map(ip => ({ interfaceName: "Wi-Fi", ip })),
});

function liveSnapshot(revision) {
  const live = snapshotFor(revision, B, true);
  live.running = true;
  live.httpsAuthority = { prepared: true, capability: true, sha256Fingerprint: "f".repeat(64) };
  Object.assign(live.settings, { enabled: true, lanEnabled: true, socks5Enabled: true, listenIps: [A, B] });
  live.proxyAddresses = ["127.0.0.1", A, B].map(ip => serviceEndpoint(ip, 3128));
  live.socks5Addresses = ["127.0.0.1", A, B].map(ip => serviceEndpoint(ip, 1080));
  return live;
}

// Execute the desktop handlers with synthetic adapters and a recording IPC boundary.
function desktop(extra = {}, elements = {}) {
  const calls = [], controls = new Map(), copied = [];
  const node = (tag = "") => ({
    tag, get options() { return this.children; },
    dataset: {}, classList: { contains: () => true, toggle() {} }, children: [],
    append(...items) { this.children.push(...items); },
    setAttribute(name, value) { this[name] = value; },
    removeAttribute(name) { this[name] = undefined; },
    toggleAttribute(name, value) { this[name] = value; },
    closest(selector) {
      const match = selector.startsWith(".") ? (this.className ?? "").split(" ").includes(selector.slice(1))
        : selector.startsWith("#") ? this === controls.get(selector.slice(1)) : false;
      return match ? this : null;
    }, setCustomValidity() {},
    replaceChildren(...items) { this.children = items; },
    contains(target) { return this === target || this.children.some(child => child.contains(target)); },
    querySelectorAll(selector) {
      const all = this.children.flatMap(child => [child, ...child.querySelectorAll("*")]);
      return selector === "*" ? all : all.filter(child => selector.startsWith(".")
        ? (child.className ?? "").split(" ").includes(selector.slice(1)) : child.tag === selector);
    },
    querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; },
    addEventListener(name, callback) { this[name] = callback; },
  });
  const byId = id => {
    if (elements[id]) return elements[id];
    if (!controls.has(id)) controls.set(id, node());
    return controls.get(id);
  };
  byId("copy-password").dataset.copy = "proxy-password";
  byId("copy-user").dataset.copy = "proxy-user";
  byId("proxy-password").type = "password";
  byId("copy-guide-key").dataset.guideCopy = "key";
  byId("copy-guide-host").dataset.guideHostCopy = "address";
  const windowEvents = {}, documentEvents = {};
  const document = { addEventListener(name, callback) { documentEvents[name] = callback; }, get activeElement() { return extra.focusDocument?.activeElement ?? null; }, createElement: node, querySelectorAll(selector) {
    if (selector === ".device-limits input") return byId("device-list").querySelectorAll("input");
    if (selector === "button[data-copy]") return [byId("copy-password"), byId("copy-user")];
    if (selector === "button[data-guide-copy]") return [byId("copy-guide-key")];
    if (selector === "button[data-guide-host-copy]") return [byId("copy-guide-host")];
    return [];
  } };
  const latest = snapshotFor("restored", B, true);
  const invoke = async (name, args) => {
    if (name !== "get_snapshot") calls.push({ name, args: structuredClone(args) });
    if (name === "apply_settings" || name === "configure_lan_and_start") {
      latest.settings = structuredClone(args.settings);
      latest.revision = "saved";
      if (name === "configure_lan_and_start") {
        Object.assign(latest.settings, { enabled: true, lanEnabled: true, listenIp: args.listenIp, cacheEnabled: args.cacheEnabled });
        latest.running = true;
        latest.proxyAddresses = latest.settings.listenIps.map(ip => serviceEndpoint(ip, latest.settings.proxyPort));
        latest.socks5Addresses = latest.settings.socks5Enabled
          ? latest.settings.listenIps.map(ip => serviceEndpoint(ip, latest.settings.socks5Port)) : [];
      }
    }
    return structuredClone(latest);
  };
  const env = { ...httpsDevices, byId, invoke, availableGuideSelection, classifyLanAddress, guideLanAddresses, recommendedLanAddress,
    canLimitDevice, connectionVerified, MAX_DEVICE_LIMIT_KIB, parseDeviceLimitKib, selectedGuideEndpoint,
    DEFAULT_PROXY_PORT, serviceEndpoint, phoneSetupSignature, phoneSetupState, qrModulePath, qrcode,
    isServiceConflict, STOP_PERSISTENCE_MESSAGE, translateCoreMessage,
    createProfile, renderProfileEditors, validProfiles, parsePolicyDomains, validateOfflineInputs, parseServicePort, validateServicePorts,
    guardPresses: (root, actions) => guardPresses(root, actions, (name, callback) => {
      (windowEvents[name] ??= []).push(callback);
    }), ignoreHeldEnter,
    extra, document, copyText: async value => copied.push(value), ...extra };
  const script = `
    ${section("let snapshotUnavailable =", "let settingsAddressRenderSignature")}
    const numberLocale = "en-US";
    let cacheInputsNeedReset, offlineInputsNeedReset, policyInputsNeedReset, profileEditorSignature;
    let routingInputsNeedReset, upstreamEditorSignature;
    let feedRenderSignature = "";
    const policyInputs = { blockDomains: byId("policy-block") };
    const offlineInputs = { inspectHosts: byId("inspect"), bypassHosts: byId("bypass"), endpoints: byId("endpoints"), staleHours: byId("hours") };
    const saveButton = byId("save");
    const serviceToggle = byId("service-toggle");
    ${section("const DEVICE_SETUP_QUIET_ZONE =", "let tlsStatusCheckedAt")}
    let tlsStatus = null;
    ${section('const guideCacheCheckbox =', 'document.querySelectorAll<HTMLButtonElement>("[data-locale]")')}
    ${section("const guidePrepareButton =", 'for (const id of ["https-mode"')}
    const proxyUserInput = byId("proxy-user"), proxyPasswordInput = byId("proxy-password");
    ${section('proxyUserInput.addEventListener("input"', 'listenSelect.addEventListener("change"')}
    const formatCount = String, formatBytes = String, formatLastActive = String;
    const loadSnapshotWhenReady = load => load(), refreshTlsStatus = async () => {};
    const inspectionSupported = () => true, focusGuideAccessEditor = () => {}, focusGuideStep = () => {}, focusGuideInstructions = () => {};
    const currentCacheValidation = () => ({ok:true, values:{}});
    ${fn("hasInvalidDeviceLimits")}
    ${fn("showPage")}
    const clearSuccessNotice = () => {}, renderDiagnostics = () => {}, renderTransferReset = () => {};
    const t = key => key, isLinux = extra.linux ?? true, window = { clearTimeout() {}, setTimeout() { return 1; } };
    ${fn("showNotice")}
    ${["renderGuide", "renderGuideVerification", "setGuideStepState", "guideIsVerified", "guideProxyAddress", "guideSocks5Address",
      "inspectionDrafted", "renderCertificateState", "renderDeviceScope", "renderHttpsDevices", "renderHttpsDeviceStatuses", "focusDeviceStatus", "formatActivityTime", "setTextIfChanged", "syncPortInput", "preferredProxyAddress", "settingsPreviewHost", "renderDevices", "renderDeviceSetup",
      "currentDeviceSetupState", "deviceSetupBlockerText", "draftKeyUnavailable", "concealKey", "appliedRevision",
      "showOutdatedPress", "clearOutdatedPress"].map(fn).join("\n")}
    const translateBackendMessage = m => m === STOP_PERSISTENCE_MESSAGE ? translateCoreMessage(m, locale) : m, locale = "en";
    ${["syncFromSnapshot", "syncGuideSelection", "guideRecommendation", "selectedLanIps", "isUnsafeGuideAddress", "isGuideAddressAllowed", "markDirty"].map(fn).join("\n")}
    ${["guideProxyDetails", "guideSocks5Details", "syncTextInput", "renderKeyEditors", "draftKeyCopyBlocked", "isAppliedRefreshFailure",
      "clearAppliedFailure", "renderGuideAddressChoices", "addressKindLabel", "renderServiceStatus", "setTextIfChanged"].map(fn).join("\n")}
    ${["toggleService", "prepareGuidedSetup", "runBusy", "setDeviceAllowed", "setDeviceInspection", "changeAccess", "refresh"].map(name => "async " + fn(name)).join("\n")}
    ${section('document.querySelectorAll<HTMLButtonElement>("button[data-copy]")', 'let preparationError')}
    ${section('const toggleGuidePasswordReveal =', 'guideFinishButton.addEventListener')}
    ${section('byId("device-setup-copy-address").addEventListener', 'byId("export-tls").addEventListener')}
    ${section('byId<HTMLButtonElement>("copy-address").addEventListener', 'function selectedLanIps(')}
    ${section('byId<HTMLButtonElement>("guide-hotspot-fallback").addEventListener', 'guidePrepareButton.addEventListener')}
    function chooseHotspot() {
      const input = byId("hotspot");
      input.checked = true;
      input.value = "hotspot";
      ${section('input.addEventListener("change", () => {\n    if (!input.checked || !snapshot || busy)', '\n});')}
      input.change();
    }
    ${section("ignoreHeldEnter(document", "function showOutdatedPress(")}
    ${section('byId("discard-settings").addEventListener', 'lanCheckbox.addEventListener')}
    ${section('byId("add-profile").addEventListener', "interface HistoryReport")}
    ${["currentOfflineValidation", "offlineErrorText", "hasInvalidPolicy", "applyPolicyDraft", "renderPolicyControls",
      "hasInvalidRouting", "applyRoutingDraft", "servicePortErrorMessage"].map(fn).join("\n")}
    ${fn("updateDraftPort")}
    ${section('guideCacheCheckbox.addEventListener', 'guideLanAuthCheckbox.addEventListener')}
    function pick(address) {
      const input = byId("radio"); input.checked = true;
      ${section('input.addEventListener("change", () => {\n        if (!input?.checked)', '\n    }')}
      input.change();
    }
    function renderSettings() {
      const portError = validateServicePorts(draft);
      ${section('  const previewHost = settingsPreviewHost();', '  byId("socks5-connection-count")')}
      ${section('  byId("pac-url")', '  const container=byId("upstream-editors")')}
      renderKeyEditors();
      renderPolicyControls();
      if (offlineInputsNeedReset) {
        offlineInputs.inspectHosts.value = draft.httpsInspectHosts.join(",");
        offlineInputs.bypassHosts.value = draft.httpsBypassHosts.join(",");
        offlineInputs.endpoints.value = draft.publicCacheEndpoints.map(e => e.host + e.pathPrefix).join("\\n");
        offlineInputs.staleHours.value = String(draft.offlineMaxStaleHours);
        offlineInputsNeedReset = false;
      }
      if (routingInputsNeedReset) {
        byId("lan-dns-port").value = String(draft.lanDnsPort);
        byId("lan-dns-upstream").value = draft.lanDnsUpstream;
        routingInputsNeedReset = false;
      }
    }
    ${fn("listenerBindFailureMessage")}
    function render() {
      renderServiceStatus();
      const running = snapshot.running;
      ${section('  const address = preferredProxyAddress();\n  byId("proxy-address")', '  byId("hero-copy")')}
      ${section('    : t("stoppedExplanation");', '  renderSettings();\n  renderDevices();').split(";").slice(1).join(";")}
      renderSettings();
      renderDevices();
      renderGuide();
    }
    return { sync: syncFromSnapshot, pick: ip => pick({ip}), start: toggleService, prepare: prepareGuidedSetup, edit: markDirty, runBusy,
      setDeviceAllowed, setDeviceInspection, renderHttpsDevices, renderHttpsDeviceStatuses, chooseHotspot, recommended: () => guideRecommendation(snapshot.availableAddresses),
      refresh, showPage, renderGuideAddressChoices, guideProxyDetails,
      save: applyDirtyDraft, read: () => ({draft, draftRevision, guideConnectionMode, guideSelectedIp, guideDirty, dirty, appliedRefreshFailed, stopNeedsRefresh}), render };
  `;
  const js = ts.transpileModule(script, { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText;
  // Events bubble to the parent that stays in place when its buttons are rendered again.
  const fire = (target, type, init = {}) => byId(target === controls.get("service-toggle") ? "service-panel" : "device-list")[type]({ target, detail: 0, ...init });
  // Presses are followed on the window, wherever they start.
  const page = node("body");
  const input = (type, init = {}, target = page) => windowEvents[type].forEach(callback => callback({ target, currentTarget: windowEvents, ...init }));
  const leaveWindow = () => input("blur", {}, windowEvents);
  return { ...new Function(...Object.keys(env), js)(...Object.values(env)), byId, calls, latest, copied, fire, input, leaveWindow, documentEvents };
}

test("lost choices of inspected devices are announced and the notice ends with them", () => {
  const ui = desktop();
  const state = (httpsMode, extra = {}) => {
    const next = snapshotFor("recovery", A, false);
    return { ...next, settings: { ...next.settings, httpsMode }, ...extra };
  };
  const undecided = { httpsDevices: [{ device: "all-devices", choice: "undecided", changedUnixMs: 0 }] };
  for (const [next, key] of [
    [state("inspect", undecided), "httpsDecisionsLost"],
    [state("tunnel", undecided), null],
    [state("tunnel", { httpsDeviceSelectionLost: true }), "httpsSelectionLost"],
    [state("inspect", { httpsDevices: [], httpsDeviceSelectionLost: false }), null],
  ]) {
    ui.sync(next);
    assert.equal(ui.byId("notice").hidden, !key, `${next.settings.httpsMode}/${key}`);
    if (key) assert.ok(ui.byId("notice").textContent.includes(key));
  }
});

test("a clean guide starts with only the recovered address and cache selection", async () => {
  for (const revision of [undefined, "recovery"]) {
    const ui = desktop();
    ui.sync(snapshotFor(revision, A, false));
    ui.sync(ui.latest);
    await ui.start();
    assert.equal(ui.calls.length, 1);
    const [{name, args}] = ui.calls;
    assert.equal(name, "configure_lan_and_start");
    assert.equal(args.listenIp, B);
    assert.deepEqual(args.settings.listenIps, [B]);
    assert.equal(args.cacheEnabled, true);
    assert.equal(args.expectedRevision, "restored");
  }
});

for (const field of ["address", "cache"]) {
  test(`a manual guide ${field} edit keeps its revision until explicit discard`, async () => {
    for (const revision of [undefined, "recovery"]) {
      const ui = desktop();
      ui.sync(snapshotFor(revision, B, true));
      if (field === "address") ui.pick(A);
      else {
        const cache = ui.byId("guide-cache-enabled");
        cache.checked = false;
        cache.change();
      }
      ui.sync(ui.latest);
      await ui.start();
      await ui.prepare();
      assert.equal(ui.calls.length, 0);
      assert.equal(ui.read().draftRevision, revision);
      assert.equal(ui.read().guideSelectedIp, field === "address" ? A : B);
      assert.equal(ui.read().draft.cacheEnabled, field !== "cache");
      assert.equal(ui.byId("notice").textContent, "serviceConflict");
      await ui.byId("discard-settings").click();
      await ui.prepare();
      assert.equal(ui.calls.length, 1);
      const [{args}] = ui.calls;
      assert.deepEqual([args.listenIp, args.cacheEnabled, args.expectedRevision], [B, true, "restored"]);
    }
  });
}

function profileDesktop(t) {
  class Field {
    dataset = {};
    children = [];
    append(...items) { for (const item of items) { item.parentElement = this; this.children.push(item); } }
    replaceChildren(...items) { this.children = []; this.append(...items); }
    contains(node) { return this === node || this.children.some(child => child.contains(node)); }
    addEventListener(name, callback) { this[name] = callback; }
    setAttribute() {}
    querySelectorAll(selector) {
      const fields = this.children.flatMap(child => [child, ...child.querySelectorAll("*")]);
      return selector === "input[data-editor-key]" ? fields.filter(f => f.dataset.editorKey) : fields;
    }
    querySelector() { return this.querySelectorAll("*").find(f => f.dataset.invalid === "true"); }
  }
  const doc = { createElement: () => new Field(), querySelectorAll: () => [], activeElement: null };
  const original = globalThis.document;
  globalThis.document = doc;
  t.after(() => { globalThis.document = original; });
  const container = new Field();
  const ui = desktop({ focusDocument: doc }, { "profile-editors": container });
  const daily = () => container.querySelectorAll("input[data-editor-key]").find(f => f.dataset.editorKey.endsWith(":profileDaily"));
  return { ui, container, daily };
}

test("discard replaces invalid profile inputs and binds edits to the restored profile", async t => {
  const { ui, container, daily } = profileDesktop(t);
  ui.sync(snapshotFor("recovery", A, false));
  ui.byId("add-profile").click();
  const invalid = daily();
  invalid.value = "-1";
  invalid.input();
  assert.equal(invalid.dataset.invalid, "true");
  ui.latest.settings.deviceProfiles = [{ ...createProfile(), name: "Restored", dailyQuotaMib: 8 }];
  ui.sync(ui.latest);
  assert.equal(daily(), invalid);
  await ui.byId("discard-settings").click();
  assert.equal(daily().value, "8");
  assert.equal(container.contains(invalid), false);
  assert.equal(ui.byId("policy-settings-error").textContent, "");
  daily().value = "17";
  daily().input();
  assert.equal(ui.read().draft.deviceProfiles[0].dailyQuotaMib, 17);
  assert.equal(ui.read().dirty, true);
  assert.equal(await ui.save(), true);
  assert.equal(ui.calls[0].name, "apply_settings");
  assert.equal(ui.calls[0].args.expectedRevision, "restored");
  assert.equal(ui.calls[0].args.settings.deviceProfiles[0].dailyQuotaMib, 17);
});

test("the recovered primary wins again after a temporary adapter fallback", async () => {
  for (const editCache of [false, true]) {
    const ui = desktop();
    ui.sync(snapshotFor("recovery", A, false));
    ui.sync(ui.latest);
    // Keep settings and revision identical across polls, including the legacy defaults.
    ui.latest.settings = structuredClone(ui.read().draft);
    ui.sync({ ...ui.latest, availableAddresses: ui.latest.availableAddresses.slice(0, 1) });
    assert.equal(ui.read().guideSelectedIp, A);
    if (editCache) {
      const cache = ui.byId("guide-cache-enabled");
      cache.checked = false;
      cache.change();
    }
    ui.sync(ui.latest);
    assert.equal(ui.read().guideSelectedIp, B);
    await ui.start();
    assert.equal(ui.calls.length, 1);
    const [{ name, args }] = ui.calls;
    assert.equal(name, "configure_lan_and_start");
    assert.deepEqual([args.listenIp, args.settings.listenIp, args.settings.listenIps], [B, B, [B]]);
    assert.equal(args.cacheEnabled, !editCache);
    assert.equal(args.expectedRevision, "restored");
  }
});

test("saving another field saves cache and keeps the pending guide address without opening it", async () => {
  const ui = desktop();
  ui.sync(ui.latest);
  ui.pick(A);
  const cache = ui.byId("guide-cache-enabled");
  cache.checked = false;
  cache.change();
  ui.byId("history-retention").value = "45";
  ui.edit();
  await ui.byId("save").click();
  assert.equal(ui.calls.length, 1);
  const [{ name, args }] = ui.calls;
  assert.equal(name, "apply_settings");
  assert.equal(args.expectedRevision, "restored");
  assert.equal(args.settings.historyRetentionDays, 45);
  assert.equal(args.settings.cacheEnabled, false);
  assert.deepEqual(args.settings.listenIps, [B]);
  assert.equal(ui.byId("notice").textContent, "settingsSaved guideAddressPending");
  ui.sync(ui.latest);
  assert.equal(ui.read().guideSelectedIp, A);
  assert.equal(ui.read().guideDirty, true);
  await ui.start();
  assert.equal(ui.calls[1].name, "configure_lan_and_start");
  assert.equal(ui.calls[1].args.listenIp, A);
  assert.equal(ui.calls[1].args.cacheEnabled, false);
  assert.equal(ui.calls[1].args.expectedRevision, "saved");
});

test("a later external revision cannot take over a guide selection kept after Save", async () => {
  const ui = desktop();
  ui.sync(ui.latest);
  ui.pick(A);
  ui.byId("history-retention").value = "45";
  ui.edit();
  assert.equal(await ui.save(), true);
  ui.sync(snapshotFor("external", B, true));
  await ui.prepare();
  assert.equal(ui.calls.length, 1);
  assert.equal(ui.read().draftRevision, "saved");
  assert.equal(ui.read().guideSelectedIp, A);
  assert.equal(ui.byId("notice").textContent, "serviceConflict");
});

test("guide start rejects invalid raw quota text and submits the corrected quota", async t => {
  const { ui, daily } = profileDesktop(t);
  ui.latest.settings.deviceProfiles = [{ ...createProfile(), name: "Restored", dailyQuotaMib: 8 }];
  ui.sync({ ...ui.latest, running: true, settings: { ...ui.latest.settings, enabled: true } });
  assert.equal(daily().value, "8");
  const active = daily();
  document.activeElement = active;
  ui.sync({ ...ui.latest, settings: { ...ui.latest.settings, enabled: false } });
  assert.equal(daily(), active);
  assert.equal(ui.read().draft.enabled, false);
  daily().value = "-1";
  daily().input();
  await ui.start();
  assert.equal(ui.calls.length, 0);
  assert.equal(ui.byId("notice").textContent, "policyInvalid");
  assert.equal(daily().value, "-1");
  assert.equal(ui.read().draft.deviceProfiles[0].dailyQuotaMib, 8);
  daily().value = "17";
  daily().input();
  assert.equal(ui.read().draft.deviceProfiles[0].dailyQuotaMib, 17);
  await ui.start();
  assert.equal(ui.calls.length, 1);
  assert.equal(ui.calls[0].name, "configure_lan_and_start");
  assert.equal(ui.calls[0].args.settings.deviceProfiles[0].dailyQuotaMib, 17);
  assert.equal(ui.calls[0].args.expectedRevision, "restored");
  assert.equal(ui.read().draftRevision, "saved");
  assert.equal(ui.read().dirty, false);
  assert.equal(ui.read().draft.deviceProfiles[0].dailyQuotaMib, 17);
  assert.equal(ui.read().draft.listenIp, B);
  assert.equal(ui.read().draft.lanEnabled, true);
});

test("a slow save or guide start keeps later edits pending on its own acknowledged revision", async () => {
  for (const guide of [false, true]) {
    let release;
    const calls = [];
    const ui = desktop({ invoke(name, args) {
      calls.push({ name, args: structuredClone(args) });
      const saved = snapshotFor("own", B, true);
      saved.settings = structuredClone(args.settings);
      if (guide) {
        saved.running = true;
        Object.assign(saved.settings, { enabled: true, lanEnabled: true });
      }
      if (calls.length > 1) return saved;
      return new Promise(resolve => { release = () => resolve(saved); });
    } });
    ui.sync(ui.latest);
    ui.pick(A);
    ui.byId("history-retention").value = "35";
    ui.edit();
    const pending = guide ? ui.start() : ui.byId("save").click();
    assert.equal(calls[0].args.settings.historyRetentionDays, 35);
    ui.byId("history-retention").value = "45";
    ui.edit();
    release();
    await pending;
    assert.equal(ui.read().draftRevision, "own");
    assert.equal(ui.read().dirty, true);
    assert.equal(ui.read().guideDirty, !guide);
    assert.equal(ui.read().guideSelectedIp, A);
    assert.equal(ui.byId("history-retention").value, "45");
    assert.equal(ui.byId("notice").textContent, "newerEditsPending");
    assert.equal(calls.length, 1);
    await ui.byId("save").click();
    assert.equal(calls[1].args.expectedRevision, "own");
    assert.equal(calls[1].args.settings.historyRetentionDays, 45);
    assert.equal(calls[1].args.settings.listenIp, guide ? A : B);
    assert.equal(ui.read().dirty, false);
  }
});

for (const command of ["rotate_proxy_password", "set_device_allowed"]) {
  const change = ui => command === "rotate_proxy_password"
    ? ui.byId("rotate-password").click() : ui.setDeviceAllowed("192.168.1.50", true);
  test(`${command} advances a manual guide choice only with its own verified revision`, async () => {
    const calls = [];
    const ui = desktop({ async invoke(name, args) {
      calls.push({ name, args: structuredClone(args) });
      const next = snapshotFor("own", B, true);
      next.settings.deniedClientIps = [];
      return next;
    } });
    ui.sync(ui.latest);
    ui.pick(A);
    await change(ui);
    assert.equal(calls[0].name, command);
    assert.equal(calls[0].args.expectedRevision, "restored");
    assert.equal(ui.read().draftRevision, "own");
    assert.deepEqual(ui.read().draft.deniedClientIps, []);
    assert.equal(ui.read().guideSelectedIp, A);
    assert.equal(ui.read().guideDirty, true);
    await ui.prepare();
    assert.equal(calls[1].name, "configure_lan_and_start");
    assert.equal(calls[1].args.expectedRevision, "own");
    assert.equal(calls[1].args.listenIp, A);
  });

  test(`${command} cannot rebase a manual choice on a competing revision`, async () => {
    const ui = desktop();
    ui.sync(ui.latest);
    ui.pick(A);
    ui.sync(snapshotFor("other", B, true));
    await change(ui);
    await ui.prepare();
    assert.equal(ui.calls.length, 0);
    assert.equal(ui.read().draftRevision, "restored");
    assert.equal(ui.read().guideSelectedIp, A);
    assert.equal(ui.byId("notice").textContent, "serviceConflict");
  });
}

test("a failed refresh after the preliminary save identifies the unsent access action", async () => {
  for (const [action, key, cs, en] of [
    [ui => ui.byId("rotate-password").click(), "settingsSavedWithoutRotation", "změně klíče", "key rotation"],
    [ui => ui.setDeviceAllowed(A, false), "settingsSavedWithoutBlock", "zákazu zařízení", "block the device"],
    [ui => ui.setDeviceAllowed(A, true), "settingsSavedWithoutAllow", "povolení zařízení", "allow the device"],
  ]) {
    const calls = [];
    const ui = desktop({ async invoke(name) {
      calls.push(name);
      throw new Error("HOMEPROXY_SERVICE:applied_refresh_failed:revision=saved");
    } });
    ui.sync(ui.latest);
    ui.byId("history-retention").value = "45";
    ui.edit();
    await action(ui);
    ui.sync(snapshotFor("saved", B, true));
    await action(ui);
    assert.deepEqual(calls, ["apply_settings"]);
    assert.equal(ui.byId("notice").textContent, key);
    const czech = createTranslator("cs", "linux")(key);
    const english = createTranslator("en", "linux")(key);
    assert.match(czech, /Nastavení se uložilo.*neodeslal/);
    assert.ok(czech.includes(cs));
    assert.match(english, /Settings were saved.*was not sent/);
    assert.ok(english.includes(en));
  }
});

test("a confirmed Stop is only sent again if a fresh snapshot shows the proxy running", async () => {
  for (const running of [false, true]) {
    const calls = [];
    const ui = desktop({ async invoke(name, args) {
      calls.push([name, args]);
      if (calls.length === 1) throw new Error("HOMEPROXY_SERVICE:applied_refresh_failed:revision=restored");
      if (calls.length === 2) throw new Error("unavailable");
      return { ...snapshotFor("restored", B, true), running: name === "get_snapshot" && running };
    } });
    ui.sync({ ...ui.latest, running: true });
    ui.byId("history-retention").value = "-1";
    ui.edit();
    await ui.start();
    assert.deepEqual(calls, [["set_running", { running: false }]]);
    assert.equal(ui.byId("notice").textContent, "stopAppliedRefreshFailed");
    assert.equal(ui.byId("service-toggle")["aria-pressed"], "mixed");
    assert.equal(ui.byId("service-toggle").disabled, false);
    assert.equal(ui.read().appliedRefreshFailed, false);
    await ui.start();
    assert.equal(ui.read().stopNeedsRefresh, true);
    await ui.start();
    const expected = [["set_running", { running: false }], ["get_snapshot", undefined], ["get_snapshot", undefined]];
    if (running) expected.push(["set_running", { running: false }]);
    assert.deepEqual(calls, expected);
    assert.equal(ui.read().stopNeedsRefresh, false);
    assert.equal(ui.byId("service-toggle")["aria-pressed"], "false");
    assert.equal(ui.byId("history-retention").value, "-1");
    assert.equal(ui.read().dirty, true);
  }
});

test("the active primary reaches Home, both protocols and QR without dropping the other listener", async () => {
  const ui = desktop();
  ui.sync(liveSnapshot("test:1"));
  assert.equal(ui.byId("proxy-address").textContent, B + ":3128");
  assert.equal(ui.recommended().ip, B);
  assert.equal(ui.byId("guide-proxy-address").textContent, B);
  assert.equal(ui.byId("guide-socks5-address").textContent, B);
  assert.equal(ui.byId("device-setup-address").textContent, B);
  assert.deepEqual(ui.byId("device-setup-address-select").options.map(option => option.value), [A, B]);
  for (const id of ["copy-address", "copy-http-endpoint", "copy-socks5-endpoint", "guide-copy-all", "guide-copy-socks5"]) {
    assert.equal(ui.byId(id).disabled, false, id);
    await ui.byId(id).click();
  }
  assert.deepEqual(ui.copied.slice(0, 3), [B + ":3128", B + ":3128", B + ":1080"]);
  assert.ok(ui.copied[3].includes(B) && ui.copied[3].includes("3128"));
  assert.ok(ui.copied[4].includes(B) && ui.copied[4].includes("1080"));
  const socks = ui.byId("guide-socks5-enabled");
  socks.checked = false;
  socks.change();
  assert.equal(ui.byId("guide-socks5-port").disabled, true);
  socks.checked = true;
  socks.change();
  for (const [id, value] of [["guide-proxy-port", "8080"], ["guide-socks5-port", "1081"]]) {
    const port = ui.byId(id);
    assert.equal(port.disabled, false);
    port.value = value;
    port.input();
  }
  for (const id of ["guide-copy-all", "guide-copy-socks5", "copy-http-endpoint", "copy-socks5-endpoint"]) {
    assert.equal(ui.byId(id).disabled, true, id);
    await ui.byId(id).click();
  }
  assert.equal(ui.copied.length, 5);
  await ui.prepare();
  assert.equal(ui.calls[0].args.listenIp, B);
  assert.deepEqual(ui.calls[0].args.settings.listenIps, [A, B]);
  assert.equal(ui.byId("guide-copy-all").disabled, false);
  assert.equal(ui.byId("guide-copy-socks5").disabled, false);
  await ui.byId("guide-copy-all").click();
  await ui.byId("guide-copy-socks5").click();
  assert.ok(ui.copied[5].includes(B) && ui.copied[5].includes("8080"));
  assert.ok(ui.copied[6].includes(B) && ui.copied[6].includes("1081"));
});

test("a confirmed Stop retires both protocols and QR until a fresh running snapshot", async () => {
  const calls = [];
  const ui = desktop({ async invoke(name) {
    calls.push(name);
    if (name === "set_running") throw new Error("HOMEPROXY_SERVICE:applied_refresh_failed:revision=test:2");
    return snapshotFor("test:2", B, true);
  } });
  ui.sync(liveSnapshot("test:1"));
  const path = ui.byId("device-setup-qr-path");
  assert.ok(path.d.length > 0);
  assert.equal(ui.byId("guide-prepare-state").dataset.state, "ready");
  await ui.start();
  assert.equal(ui.byId("guide-service-state").dataset.state, "pending");
  assert.equal(ui.byId("guide-prepare-state").dataset.state, "pending");
  assert.equal(ui.byId("guide-prepared-instructions").hidden, true);
  assert.equal(ui.byId("guide-verify").disabled, true);
  assert.equal(ui.byId("guide-prepare").disabled, true);
  assert.equal(ui.byId("phone-setup-url").textContent, "");
  assert.equal(path.d, "");
  ui.sync(liveSnapshot("recovery"));
  assert.equal(ui.read().stopNeedsRefresh, true);
  assert.equal(path.d, "");
  for (const id of ["copy-address", "copy-http-endpoint", "copy-socks5-endpoint", "guide-copy-all", "guide-copy-socks5",
    "copy-guide-host", "copy-guide-key", "copy-password", "copy-user", "phone-setup-copy-url", "device-setup-copy-address", "device-setup-copy-fingerprint"]) {
    assert.equal(ui.byId(id).disabled, true, id);
    await ui.byId(id).click();
  }
  assert.equal(ui.copied.length, 0);
  await assertKeyHidden(ui);
  await ui.start();
  assert.deepEqual(calls, ["set_running", "get_snapshot"]);
  assert.equal(path.d, "");
  ui.sync(liveSnapshot("test:3"));
  assert.ok(path.d.length > 0);
  assert.equal(ui.byId("guide-copy-socks5").disabled, false);
  assert.equal(ui.byId("guide-copy-all").disabled, false);
});

async function assertKeyHidden(ui) {
  for (const id of ["reveal-password", "guide-edit-reveal-key", "guide-reveal-key", "copy-password",
    "copy-guide-key", "guide-copy-all", "guide-copy-socks5"]) {
    assert.equal(ui.byId(id).disabled, true, id);
    await ui.byId(id).click();
  }
  for (const id of ["proxy-password", "guide-proxy-password-input"]) {
    assert.equal(ui.byId(id).disabled, true);
    assert.equal(ui.byId(id).type, "password");
    assert.ok(ui.byId(id).value === "");
  }
  assert.ok(!ui.byId("guide-proxy-key").textContent.includes("a".repeat(24)));
  assert.equal(ui.copied.length, 0);
}

test("Stop persistence failures retire live endpoints and keep the restart warning across a failed poll", async () => {
  for (const linux of [true, false]) {
    const error = "HOMEPROXY_SERVICE:stop_persistence:write failed";
    const calls = [];
    const ui = desktop({ linux, async invoke(name) {
      calls.push(name);
      if (name === "set_running") throw new Error(error);
      if (calls.length === 2) throw new Error("offline");
      return { ...snapshotFor("test:1", B, true), lastError: STOP_PERSISTENCE_MESSAGE };
    } });
    const live = liveSnapshot("test:1");
    live.settings.pacEnabled = true;
    ui.sync(live);
    assert.match(ui.byId("pac-url").textContent, /^PAC: http/);
    const path = ui.byId("device-setup-qr-path");
    assert.ok(path.d.length > 0);
    ui.byId("history-retention").value = "45";
    ui.edit();
    await ui.start();
    for (const afterPoll of [false, true]) {
      if (afterPoll) await ui.refresh();
      assert.equal(ui.read().stopNeedsRefresh, true);
      assert.match(ui.byId("notice").textContent, /may start again/);
      assert.equal(ui.byId("proxy-address").textContent, "turnOnFirst");
      assert.equal(ui.byId("http-endpoint-preview").textContent, "");
      assert.equal(ui.byId("socks5-endpoint-preview").textContent, "");
      assert.equal(ui.byId("pac-url").textContent, "");
      assert.equal(ui.byId("guide-prepared-instructions").hidden, true);
      assert.equal(ui.byId("phone-setup-url").textContent, "");
      assert.equal(path.d, "");
      for (const id of ["copy-address", "copy-http-endpoint", "copy-socks5-endpoint", "phone-setup-copy-url"]) {
        assert.equal(ui.byId(id).disabled, true, id);
        await ui.byId(id).click();
      }
      await assertKeyHidden(ui);
    }
    await ui.start();
    assert.deepEqual(calls, ["set_running", "get_snapshot", "get_snapshot"]);
    assert.equal(ui.read().stopNeedsRefresh, false);
    assert.match(ui.byId("notice").textContent, /may start again/);
    assert.equal(ui.byId("history-retention").value, "45");
  }
});

test("Settings edits reach the guide immediately without copying the previous login", async () => {
  const ui = desktop();
  ui.sync(liveSnapshot("test:1"));
  ui.byId("guide-edit-reveal-key").click();
  ui.byId("proxy-user").value = "changed";
  ui.byId("proxy-user").input();
  ui.showPage("guide");
  assert.ok(!ui.byId("guide-proxy-key").textContent.includes("a".repeat(24)));
  assert.equal(ui.byId("guide-proxy-user-input").value, "changed");
  assert.equal(ui.byId("guide-proxy-password-input").type, "password");
  assert.equal(ui.byId("guide-copy-all").disabled, true);
  ui.showPage("settings");
  ui.byId("proxy-password").value = "z".repeat(24);
  ui.byId("proxy-password").input();
  ui.showPage("guide");
  assert.ok(ui.byId("guide-proxy-password-input").value === ui.byId("proxy-password").value);
  assert.equal(ui.byId("guide-proxy-password-input").type, "password");
  assert.ok(!ui.byId("guide-proxy-key").textContent.includes("a".repeat(24)));
  for (const id of ["copy-guide-key", "guide-copy-all", "guide-copy-socks5"]) {
    assert.equal(ui.byId(id).disabled, true);
    await ui.byId(id).click();
  }
  assert.equal(ui.copied.length, 0);
  assert.equal(ui.calls.length, 0);
});

test("a rejected save hides the key before polling, through failures and obsolete replies", async () => {
  const current = liveSnapshot("test:2");
  current.settings.proxyPassword = "b".repeat(24);
  const calls = [];
  const ui = desktop({ async invoke(name) {
    calls.push(name);
    if (name === "apply_settings") throw new Error("HOMEPROXY_SERVICE:conflict:reload");
    if (calls.length === 2) throw new Error("offline");
    if (calls.length === 3) return liveSnapshot("test:1");
    return current;
  } });
  ui.sync(liveSnapshot("test:1"));
  ui.byId("reveal-password").click();
  ui.byId("guide-edit-reveal-key").click();
  ui.byId("history-retention").value = "45";
  ui.edit();
  await ui.byId("save").click();
  assert.equal(ui.byId("notice").textContent, "serviceConflict");
  await assertKeyHidden(ui);
  for (let poll = 0; poll < 3; poll++) {
    await ui.refresh();
    await assertKeyHidden(ui);
    assert.equal(ui.read().draftRevision, "test:1");
    assert.equal(ui.byId("history-retention").value, "45");
  }
  assert.deepEqual(calls, ["apply_settings", "get_snapshot", "get_snapshot", "get_snapshot"]);
  await ui.byId("discard-settings").click();
  await ui.byId("copy-password").click();
  assert.ok(ui.copied.length === 1 && ui.copied[0] === current.settings.proxyPassword);
});

test("a timed-out rotation ignores an earlier poll and never unlocks on its original revision", async () => {
  const current = liveSnapshot("test:2");
  current.settings.proxyPassword = "b".repeat(24);
  let release;
  const calls = [];
  const ui = desktop({ async invoke(name) {
    calls.push(name);
    if (name === "rotate_proxy_password") throw new Error("HOMEPROXY_SERVICE:timeout:unknown");
    if (calls.length === 1) return new Promise(resolve => { release = resolve; });
    return calls.length === 3 ? liveSnapshot("test:1") : current;
  } });
  ui.sync(liveSnapshot("test:1"));
  const earlier = ui.refresh();
  await ui.byId("rotate-password").click();
  await assertKeyHidden(ui);
  release(liveSnapshot("older:9"));
  await earlier;
  assert.equal(ui.read().draftRevision, "test:1");
  await assertKeyHidden(ui);
  await ui.refresh();
  await assertKeyHidden(ui);
  await ui.refresh();
  assert.deepEqual(calls, ["get_snapshot", "rotate_proxy_password", "get_snapshot", "get_snapshot"]);
  await ui.byId("copy-password").click();
  assert.ok(ui.copied.length === 1 && ui.copied[0] === current.settings.proxyPassword);
});

test("only an explicit retry can rotate again after a complete read of the unchanged revision", async () => {
  const calls = [];
  const ui = desktop({ async invoke(name, args) {
    calls.push([name, args?.expectedRevision]);
    if (name === "get_snapshot") return liveSnapshot("test:1");
    if (calls.length === 1) throw new Error("HOMEPROXY_SERVICE:timeout:unknown");
    throw new Error("HOMEPROXY_SERVICE:conflict:already rotated");
  } });
  ui.sync(liveSnapshot("test:1"));
  const rotate = ui.byId("rotate-password");
  await rotate.click();
  assert.equal(rotate.disabled, true);
  await ui.refresh();
  await assertKeyHidden(ui);
  assert.equal(rotate.disabled, false);
  await rotate.click();
  assert.deepEqual(calls, [["rotate_proxy_password", "test:1"], ["get_snapshot", undefined], ["rotate_proxy_password", "test:1"]]);
  assert.equal(rotate.disabled, true);
  await assertKeyHidden(ui);
});

test("an uncertain or foreign rotation hides both editors and preserves unrelated changes", async () => {
  for (const timeout of [true, false]) {
    const next = liveSnapshot("test:2");
    next.settings.proxyPassword = "b".repeat(24);
    const calls = [];
    const ui = desktop({ async invoke(name) {
      calls.push(name);
      if (name === "rotate_proxy_password") throw new Error("HOMEPROXY_SERVICE:timeout:unknown");
      return next;
    } });
    ui.sync(liveSnapshot("test:1"));
    ui.byId("reveal-password").click();
    ui.byId("guide-edit-reveal-key").click();
    assert.equal(ui.byId("proxy-password").type, "text");
    assert.equal(ui.byId("guide-proxy-password-input").type, "text");
    if (timeout) {
      await ui.byId("rotate-password").click();
      await assertKeyHidden(ui);
      await ui.byId("rotate-password").click();
      assert.deepEqual(calls, ["rotate_proxy_password"]);
    }
    ui.byId("history-retention").value = "45";
    ui.edit();
    if (timeout) {
      ui.sync(snapshotFor("recovery", A, false));
      await assertKeyHidden(ui);
    }
    await ui.refresh();
    await assertKeyHidden(ui);
    // The placeholder deliberately repeats the draft value after a foreign rotation.
    for (const revision of ["recovery", undefined]) {
      ui.sync(liveSnapshot(revision));
      await assertKeyHidden(ui);
    }
    await ui.refresh();
    await assertKeyHidden(ui);
    assert.equal(ui.byId("history-retention").value, "45");
    assert.equal(ui.read().draftRevision, "test:1");
    assert.equal(ui.read().dirty, true);
    await ui.byId("discard-settings").click();
    for (const id of ["proxy-password", "guide-proxy-password-input"]) {
      assert.equal(ui.byId(id).disabled, false);
      assert.ok(ui.byId(id).value === next.settings.proxyPassword);
    }
    await ui.byId("copy-password").click();
    await ui.byId("copy-guide-key").click();
    assert.equal(ui.copied.length, 2);
    assert.ok(ui.copied.every(value => value === next.settings.proxyPassword));
  }
});

for (const edited of [false, true]) {
  test(`focused device access follows a new revision with an ${edited ? "edited" : "untouched"} limit`, async () => {
    const ip = "192.168.1.50", focusDocument = { activeElement: null };
    const ui = desktop({ focusDocument });
    const live = liveSnapshot("test:1");
    live.stats.clients = [{ ip, lastSeenUnixMs: 1 }];
    ui.sync(live);
    const list = ui.byId("device-list");
    const input = list.querySelector("input"), action = list.querySelector(".device-action");
    assert.equal(action.textContent, "denyDevice");
    focusDocument.activeElement = input;
    if (edited) {
      input.value = "42";
      input.input();
      assert.equal(ui.read().dirty, true);
    }
    const blocked = structuredClone(live);
    blocked.revision = "test:2";
    blocked.settings.deniedClientIps = [ip];
    ui.sync(blocked);
    assert.equal(list.querySelector("input"), input);
    assert.equal(input.value, edited ? "42" : "0");
    assert.equal(list.querySelector(".device-status").textContent, "deviceDenied");
    assert.equal(action.textContent, "allowDevice");
    await ui.runBusy(async () => {
      assert.equal(action.disabled, true);
      await ui.fire(action, "click");
    });
    assert.equal(ui.calls.length, 0);
    assert.equal(action.disabled, false);
    await ui.fire(action, "click");
    if (edited) {
      assert.equal(ui.calls.length, 0);
      assert.equal(ui.byId("notice").textContent, "serviceConflict");
      assert.equal(ui.read().draftRevision, "test:1");
      assert.equal(ui.read().dirty, true);
      assert.equal(input.value, "42");
      assert.equal(ui.read().draft.deviceLimits[0].uploadBytesPerSecond, 42 * 1024);
    } else {
      assert.deepEqual(ui.calls, [{ name: "set_device_allowed", args: { ip, allowed: true, expectedRevision: "test:2" } }]);
    }
  });
}

const deviceA = "192.168.1.50", deviceB = "192.168.1.60";
const deviceState = (revision, denied = [], order = [deviceA, deviceB]) => {
  const next = liveSnapshot(revision);
  next.stats.clients = order.map((ip, index) => ({ ip, lastSeenUnixMs: 9 - index }));
  next.settings.deniedClientIps = denied;
  return next;
};
const actionFor = (ui, ip) => ui.byId("device-list").querySelectorAll(".device-action").find(node => node.dataset.ip === ip);
const key = (name, init) => ({ key: name === "Space" ? " " : name, ...init });
const pointer = (buttons, pointerId = 1, pointerType = "mouse") => ({ button: 0, buttons, pointerId, pointerType });
// The order and the detail are what browsers report: Space clicks after keyup, Enter during keypress.
const presses = {
  space: {
    down: (ui, node) => ui.input("keydown", key("Space"), node),
    up: (ui, node) => { ui.input("keyup", key("Space"), node); return ui.fire(node, "click"); },
  },
  enter: {
    down: (ui, node) => ui.input("keydown", key("Enter"), node),
    up: async (ui, node) => {
      ui.input("keypress", key("Enter"), node);
      const done = ui.fire(node, "click");
      ui.input("keyup", key("Enter"), node);
      await done;
    },
  },
  pointer: {
    down: (ui, node) => ui.input("pointerdown", pointer(1), node),
    up: (ui, node) => { ui.input("pointerup", pointer(0), node); return ui.fire(node, "click", { detail: 1 }); },
  },
};
const nextEvent = () => new Promise(resolve => setTimeout(resolve, 1));
const sent = ui => ui.calls.map(({ args }) => [args.ip, args.allowed]);
for (const [kind, { down, up }] of Object.entries(presses)) {
  test(`a ${kind} press never sends the opposite device access, even on a new button`, async () => {
    for (const focused of [true, false]) {
      for (const denied of [false, true]) {
        const focusDocument = { activeElement: null };
        const ui = desktop({ focusDocument });
        const was = denied ? [deviceA] : [], now = denied ? [] : [deviceA];
        ui.sync(deviceState("test:1", was));
        const before = actionFor(ui, deviceA);
        if (focused) focusDocument.activeElement = before;
        down(ui, before);
        ui.sync(deviceState("test:2", now));
        const after = actionFor(ui, deviceA);
        assert.equal(after === before, focused);
        // Holding the key repeats keydown. It must not adopt the new meaning.
        if (kind === "space") ui.input("keydown", key("Space", { repeat: true }), after);
        await up(ui, after);
        assert.deepEqual(ui.calls, []);
        assert.equal(ui.byId("notice").textContent, "pressOutdated");
        assert.equal(ui.byId("notice").hidden, false);
        // The cancelled press leaves nothing behind. Pressing again means the visible action.
        down(ui, after);
        ui.sync(deviceState("test:3", now));
        await up(ui, actionFor(ui, deviceA));
        assert.deepEqual(ui.calls, [{ name: "set_device_allowed",
          args: { ip: deviceA, allowed: !denied, expectedRevision: "test:3" } }]);
        assert.notEqual(ui.byId("notice").textContent, "pressOutdated");
      }
    }
  });

  test(`a ${kind} press never reaches another device after the rows move`, async () => {
    const ui = desktop();
    ui.sync(deviceState("test:1"));
    down(ui, actionFor(ui, deviceA));
    ui.sync(deviceState("test:1", [], [deviceB, deviceA]));
    // The other row is now under the finger and offers the same action.
    await up(ui, actionFor(ui, deviceB));
    assert.deepEqual(ui.calls, []);
    assert.equal(ui.byId("notice").textContent, "pressOutdated");
    // A rebuilt button for the same device and action still accepts the press.
    down(ui, actionFor(ui, deviceA));
    ui.sync(deviceState("test:1", [], [deviceA, deviceB]));
    await up(ui, actionFor(ui, deviceA));
    assert.deepEqual(sent(ui), [[deviceA, false]]);
  });

  test(`a ${kind} press never turns Stop into Start or back`, async () => {
    for (const running of [true, false]) {
      const calls = [];
      const state = on => on ? liveSnapshot("test:1") : snapshotFor("test:1", B, true);
      const ui = desktop({ async invoke(name, args) { calls.push([name, args]); return state(args.running); } });
      // Outside the guide, the toggle sends only the running flag.
      ui.byId("guide-page").classList.contains = () => false;
      const toggle = ui.byId("service-toggle");
      ui.sync(state(running));
      down(ui, toggle);
      ui.sync({ ...state(!running), lastError: running ? "stop not saved" : null });
      await up(ui, toggle);
      assert.deepEqual(calls, []);
      assert.equal(ui.byId("notice").textContent, running ? "pressOutdated stop not saved" : "pressOutdated");
      ui.sync(state(running));
      down(ui, toggle);
      await up(ui, toggle);
      assert.deepEqual(calls, [["set_running", { running: !running }]]);
      // The request to press again must not outlive the press that worked.
      assert.ok(ui.byId("notice").hidden || !ui.byId("notice").textContent.includes("pressOutdated"));
    }
  });
}

test("a click without a press is accepted only from assistive technology", async () => {
  for (const detail of [0, 1]) {
    const ui = desktop();
    ui.sync(deviceState("test:1"));
    // Other keys are not presses, not even while they are held.
    ui.input("keydown", key("Tab"));
    await ui.fire(actionFor(ui, deviceA), "click", { detail });
    assert.deepEqual(sent(ui), detail ? [] : [[deviceA, false]]);
    assert.equal(ui.byId("notice").textContent, detail ? "pressOutdated" : "deviceDeniedNotice");
  }
});

test("a press outside the button or its second click sends nothing", async () => {
  const ui = desktop();
  ui.sync(deviceState("test:1"));
  ui.input("pointerdown", pointer(1));
  await presses.pointer.up(ui, actionFor(ui, deviceA));
  assert.deepEqual(ui.calls, []);
  presses.pointer.down(ui, actionFor(ui, deviceA));
  await presses.pointer.up(ui, actionFor(ui, deviceA));
  assert.deepEqual(sent(ui), [[deviceA, false]]);
  // The same meaning is back, but the press was already used.
  ui.sync(deviceState("test:3"));
  await ui.fire(actionFor(ui, deviceA), "click", { detail: 1 });
  assert.deepEqual(sent(ui), [[deviceA, false]]);
});

test("a press is not cancelled when another field loses the focus or another touch is cancelled", async () => {
  const ui = desktop();
  ui.sync(deviceState("test:1"));
  presses.pointer.down(ui, actionFor(ui, deviceA));
  ui.input("blur", {}, ui.byId("history-retention"));
  ui.input("pointercancel", pointer(0, 2, "touch"));
  await presses.pointer.up(ui, actionFor(ui, deviceA));
  assert.deepEqual(sent(ui), [[deviceA, false]]);
});

test("a disabled or hidden button ignores a click", async () => {
  for (const state of ["disabled", "hidden"]) {
    const ui = desktop();
    ui.sync(deviceState("test:1"));
    const action = actionFor(ui, deviceA);
    action[state] = true;
    await ui.fire(action, "click");
    assert.deepEqual(ui.calls, []);
    assert.equal(ui.byId("notice").textContent, undefined);
  }
});

// Each input: how it starts and ends, and the click that browsers create for it.
const inputs = {
  space: { down: ["keydown", key("Space")], up: ["keyup", key("Space")], detail: 0 },
  enter: { down: ["keydown", key("Enter")], up: ["keyup", key("Enter")], detail: 0 },
  mouse: { down: ["pointerdown", pointer(1)], up: ["pointerup", pointer(0)], detail: 1 },
  touch: { down: ["pointerdown", pointer(1, 2, "touch")], up: ["pointerup", pointer(0, 2, "touch")], detail: 1 },
  finger: { down: ["pointerdown", pointer(1, 3, "touch")], up: ["pointerup", pointer(0, 3, "touch")], detail: 1 },
};
const press = async (ui, { down, up, detail }) => {
  ui.input(...down, actionFor(ui, deviceA));
  ui.input(...up, actionFor(ui, deviceA));
  await ui.fire(actionFor(ui, deviceA), "click", { detail });
};
for (const [first, second] of [["enter", "space"], ["space", "enter"], ["space", "mouse"], ["mouse", "space"], ["mouse", "touch"], ["touch", "finger"]]) {
  test(`only the newer of ${first} and ${second} on a button can send its own meaning`, async () => {
    for (const firstReleasedFirst of [true, false]) {
      for (const changed of ["never", "before", "between"]) {
        const ui = desktop();
        ui.sync(deviceState("test:1"));
        const change = when => { if (changed === when) ui.sync(deviceState("test:2", [deviceA])); };
        const up = async name => {
          ui.input(...inputs[name].up, actionFor(ui, deviceA));
          await ui.fire(actionFor(ui, deviceA), "click", { detail: inputs[name].detail });
          await nextEvent();
        };
        ui.input(...inputs[first].down, actionFor(ui, deviceA));
        ui.input(...inputs[second].down, actionFor(ui, deviceA));
        change("before");
        await up(firstReleasedFirst ? first : second);
        change("between");
        if (!ui.calls.length) assert.equal(ui.byId("notice").textContent, "pressOutdated");
        await up(firstReleasedFirst ? second : first);
        assert.deepEqual(sent(ui), firstReleasedFirst || changed === "before" ? [] : [[deviceA, false]]);
        ui.calls.length = 0;
        ui.sync(deviceState("test:3", [deviceA]));
        await press(ui, inputs[second]);
        assert.deepEqual(sent(ui), [[deviceA, true]]);
      }
    }
  });

  test(`${first} held outside the buttons does not touch ${second}`, async () => {
    for (const released of ["before", "after", "never"]) {
      for (const changed of [true, false]) {
        const ui = desktop();
        ui.sync(deviceState("test:1"));
        const { down, up, detail } = inputs[second];
        ui.input(...inputs[first].down);
        ui.input(...down, actionFor(ui, deviceA));
        if (released === "before") { ui.input(...inputs[first].up); await nextEvent(); }
        if (changed) ui.sync(deviceState("test:2", [deviceA]));
        ui.input(...up, actionFor(ui, deviceA));
        await ui.fire(actionFor(ui, deviceA), "click", { detail });
        if (released === "after") ui.input(...inputs[first].up);
        assert.deepEqual(sent(ui), changed ? [] : [[deviceA, false]]);
      }
    }
  });
}

test("a press whose release never arrives gives way to every next one", async () => {
  for (const lost of Object.keys(inputs)) {
    for (const where of ["button", "outside"]) {
      for (const next of [...Object.values(inputs), null]) {
        const ui = desktop();
        ui.sync(deviceState("test:1"));
        ui.input(...inputs[lost].down, where === "button" ? actionFor(ui, deviceA) : undefined);
        await nextEvent();
        ui.sync(deviceState("test:2", [deviceA]));
        if (next) await press(ui, next);
        else await ui.fire(actionFor(ui, deviceA), "click");
        assert.deepEqual(sent(ui), [[deviceA, true]], `${lost} ${where}`);
      }
    }
  }
});

test("the main button is followed even when it changes during a move", async () => {
  const ui = desktop();
  const secondary = { button: 2, buttons: 2, pointerId: 1, pointerType: "mouse" };
  for (const [stage, changed] of [["test:1", false], ["test:2", true]]) {
    ui.calls.length = 0;
    ui.sync(deviceState(stage));
    // Held together with another button, or after a menu took the last release, it reports no pointerdown.
    ui.input("pointerdown", secondary, actionFor(ui, deviceA));
    ui.input("pointermove", pointer(3), actionFor(ui, deviceA));
    if (changed) ui.sync(deviceState("test:3", [deviceA]));
    // An ordinary move neither starts nor ends a press.
    ui.input("pointermove", { ...pointer(3), button: -1 }, actionFor(ui, deviceA));
    ui.input("pointermove", pointer(2), actionFor(ui, deviceA));
    await ui.fire(actionFor(ui, deviceA), "click", { detail: 1 });
    ui.input("pointerup", { ...secondary, buttons: 0 }, actionFor(ui, deviceA));
    assert.deepEqual(sent(ui), changed ? [] : [[deviceA, false]]);
  }
});

test("a late click of a released touch is not taken for the next touch", async () => {
  const ui = desktop();
  ui.sync(deviceState("test:1"));
  ui.input(...inputs.touch.down, actionFor(ui, deviceA));
  ui.input(...inputs.touch.up, actionFor(ui, deviceA));
  ui.sync(deviceState("test:2", [deviceA]));
  ui.input(...inputs.finger.down, actionFor(ui, deviceA));
  await ui.fire(actionFor(ui, deviceA), "click", { detail: 1 });
  assert.deepEqual(ui.calls, []);
});

test("assistive technology is never blocked, not even by a held press", async () => {
  for (const { down, up, detail } of Object.values(inputs)) {
    const ui = desktop();
    ui.sync(deviceState("test:1"));
    ui.input(...down, actionFor(ui, deviceA));
    await nextEvent();
    ui.sync(deviceState("test:2", [deviceA]));
    await ui.fire(actionFor(ui, deviceA), "click");
    assert.deepEqual(sent(ui), [[deviceA, true]]);
    ui.sync(deviceState("test:3", [deviceA]));
    ui.input(...up, actionFor(ui, deviceA));
    await ui.fire(actionFor(ui, deviceA), "click", { detail });
    assert.deepEqual(sent(ui), [[deviceA, true]]);
  }
});

test("held Enter repeats are stopped on every button, a new press is not", () => {
  const ui = desktop();
  const button = { closest: selector => selector === "button" ? button : null }, field = { closest: () => null };
  const prevented = (target, init) => {
    let stopped = false;
    ui.documentEvents.keydown({ target, preventDefault: () => { stopped = true; }, ...init });
    return stopped;
  };
  assert.equal(prevented(button, { key: "Enter", repeat: true }), true);
  assert.equal(prevented(button, { key: "Enter", repeat: false }), false);
  assert.equal(prevented(button, { key: "Tab", repeat: true }), false);
  assert.equal(prevented(field, { key: "Enter", repeat: true }), false);
});

test("a press that ends without a click is forgotten and reported only after a change", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const [mouse, touch, space] = [inputs.mouse, inputs.touch, inputs.space];
  for (const [{ down, up }, delay] of [[mouse, 50], [touch, 700], [space, 50]]) {
    for (const change of ["access", "button", "none"]) {
      const ui = desktop();
      ui.sync(deviceState("test:1"));
      const action = actionFor(ui, deviceA);
      action.isConnected = true;
      ui.input(...down, action);
      ui.input(...up, action);
      if (change === "access") ui.sync(deviceState("test:2", [deviceA]));
      if (change === "button") action.isConnected = false;
      t.mock.timers.tick(delay - 1);
      assert.equal(ui.byId("notice").textContent, undefined);
      t.mock.timers.tick(1);
      assert.equal(ui.byId("notice").textContent, change === "none" ? undefined : "pressOutdated");
      await ui.fire(actionFor(ui, deviceA), "click", { detail: 1 });
      assert.deepEqual(ui.calls, []);
    }
  }
});

test("the end of an old press does not touch a newer one", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const ui = desktop();
  ui.sync(deviceState("test:1"));
  ui.input(...inputs.touch.down, actionFor(ui, deviceA));
  ui.input(...inputs.touch.up);
  ui.input(...inputs.finger.down, actionFor(ui, deviceA));
  t.mock.timers.tick(700);
  assert.equal(ui.byId("notice").textContent, undefined);
  ui.input(...inputs.finger.up, actionFor(ui, deviceA));
  await ui.fire(actionFor(ui, deviceA), "click", { detail: 1 });
  assert.deepEqual(sent(ui), [[deviceA, false]]);
});

test("a cancelled press does not block assistive technology", async () => {
  for (const name of ["mouse", "touch", "space", "pointercancel"]) {
    const ui = desktop();
    ui.sync(deviceState("test:1"));
    const { down, up } = inputs[name] ?? inputs.touch;
    ui.input(...down, actionFor(ui, deviceA));
    // Released elsewhere, so no click follows.
    ui.input(...(inputs[name] ? up : ["pointercancel", pointer(0, 2, "touch")]));
    ui.sync(deviceState("test:2", [deviceA]));
    if (name === "space") await nextEvent();
    await ui.fire(actionFor(ui, deviceA), "click");
    assert.deepEqual(sent(ui), [[deviceA, true]], name);
  }
});

test("a press that lost the focus or the window sends nothing, the next one works", async () => {
  for (const [name, { down, up, detail }] of Object.entries(inputs)) {
    for (const lost of ["window", "focus", "cancel"]) {
      // Losing the focus says nothing about a pointer, and only a pointer can be cancelled.
      if (detail ? lost === "focus" : lost === "cancel") continue;
      for (const changed of [true, false]) {
        const ui = desktop();
        ui.sync(deviceState("test:1"));
        ui.input(...down, actionFor(ui, deviceA));
        if (lost === "window") ui.leaveWindow();
        else ui.input(lost === "focus" ? "blur" : "pointercancel", down[1], actionFor(ui, deviceA));
        assert.equal(ui.byId("notice").textContent, undefined);
        if (changed) ui.sync(deviceState("test:2", [deviceA]));
        const finish = () => { ui.input(...up, actionFor(ui, deviceA)); return ui.fire(actionFor(ui, deviceA), "click", { detail }); };
        // A key that is still held repeats after the return. WebKitGTK clicks when it is released.
        if (!detail) ui.input("keydown", { ...down[1], repeat: true }, actionFor(ui, deviceA));
        await finish();
        assert.deepEqual(ui.calls, [], `${name} ${lost}`);
        assert.equal(ui.byId("notice").textContent, "pressOutdated");
        ui.input(...down, actionFor(ui, deviceA));
        await finish();
        assert.deepEqual(sent(ui), [[deviceA, changed]], `${name} ${lost}`);
      }
    }
  }
});

test("a key released outside the window does not block other presses", async () => {
  const ui = desktop();
  ui.sync(deviceState("test:1"));
  ui.input(...inputs.space.down, actionFor(ui, deviceA));
  ui.leaveWindow();
  await nextEvent();
  ui.input(...inputs.mouse.down, actionFor(ui, deviceA));
  await presses.pointer.up(ui, actionFor(ui, deviceA));
  ui.sync(deviceState("test:2", [deviceA]));
  await ui.fire(actionFor(ui, deviceA), "click");
  assert.deepEqual(sent(ui), [[deviceA, false], [deviceA, true]]);
});

test("a key held since before the window was left does not use or end a new press", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  for (const clicks of [true, false]) {
    const ui = desktop();
    ui.sync(deviceState("test:1"));
    ui.input(...inputs.space.down, actionFor(ui, deviceA));
    ui.leaveWindow();
    ui.input(...inputs.mouse.down, actionFor(ui, deviceA));
    ui.input(...inputs.space.up, actionFor(ui, deviceA));
    if (clicks) await ui.fire(actionFor(ui, deviceA), "click");
    assert.deepEqual(ui.calls, []);
    t.mock.timers.tick(50);
    await presses.pointer.up(ui, actionFor(ui, deviceA));
    assert.deepEqual(sent(ui), clicks ? [] : [[deviceA, false]]);
  }
});

test("a press that confirms a stopped service never starts it", async () => {
  const calls = [];
  const ui = desktop({ async invoke(name) {
    calls.push(name);
    if (name === "set_running") throw new Error("HOMEPROXY_SERVICE:stop_persistence:not saved");
    return snapshotFor("test:2", B, true);
  } });
  const toggle = ui.byId("service-toggle");
  ui.sync(liveSnapshot("test:1"));
  await ui.start();
  assert.equal(ui.read().stopNeedsRefresh, true);
  presses.pointer.down(ui, toggle);
  ui.sync(snapshotFor("test:2", B, true));
  assert.equal(ui.read().stopNeedsRefresh, false);
  await presses.pointer.up(ui, toggle);
  assert.deepEqual(calls, ["set_running"]);
  assert.equal(ui.byId("notice").textContent, "pressOutdated");
});

test("an accepted press hides only the request to press again", async () => {
  for (const replaced of [false, true]) {
    const ui = desktop();
    const notice = ui.byId("notice"), hides = [];
    ui.sync(deviceState("test:1"));
    await ui.fire(actionFor(ui, deviceA), "click", { detail: 1 });
    assert.equal(notice.textContent, "pressOutdated");
    // Another message can take its place in the meantime.
    if (replaced) notice.textContent = "keyCopied";
    Object.defineProperty(notice, "hidden", { get: () => hides.at(-1) ?? false, set: value => hides.push(value) });
    await ui.fire(actionFor(ui, deviceA), "click");
    assert.deepEqual(sent(ui), [[deviceA, false]]);
    assert.equal(hides.includes(true), !replaced);
  }
});

test("only a matching access receipt restores copying and allows a subsequent save with refreshed access data", async () => {
  for (const rotate of [true, false]) {
    const calls = [];
    const before = liveSnapshot("test:1");
    const after = liveSnapshot("test:2");
    const device = "192.168.1.50";
    Object.assign(before.settings, { lanAuthEnabled: true, proxyPassword: "a".repeat(24), deniedClientIps: [device] });
    Object.assign(after.settings, { lanAuthEnabled: true, proxyPassword: (rotate ? "b" : "a").repeat(24), deniedClientIps: rotate ? [device] : [] });
    const ui = desktop({ async invoke(name, args) {
      calls.push({ name, args: structuredClone(args) });
      if (name === "get_snapshot") return after;
      if (name === "apply_settings") return { ...after, settings: args.settings, revision: "test:3" };
      throw new Error("HOMEPROXY_SERVICE:applied_refresh_failed:revision=test:2");
    } });
    ui.sync(before);
    ui.pick(A);
    if (rotate) await ui.byId("rotate-password").click();
    else await ui.setDeviceAllowed(device, true);
    assert.equal(ui.read().appliedRefreshFailed, true);
    assert.equal(ui.byId("copy-password").disabled, true);
    assert.equal(ui.byId("proxy-password").value, "");
    assert.equal(ui.byId("guide-proxy-password-input").value, "");
    assert.equal(ui.guideProxyDetails().key, "");
    for (const id of ["copy-password", "copy-guide-key", "guide-copy-all", "guide-copy-socks5"]) {
      await ui.byId(id).click();
    }
    assert.equal(ui.copied.length, 0);
    ui.byId("history-retention").value = "45";
    ui.edit();
    await ui.refresh();
    assert.equal(ui.read().appliedRefreshFailed, false);
    assert.equal(ui.read().guideSelectedIp, A);
    assert.equal(ui.read().guideDirty, true);
    assert.equal(ui.read().dirty, true);
    assert.equal(ui.byId("history-retention").value, "45");
    assert.equal(ui.byId("copy-password").disabled, false);
    await ui.byId("copy-password").click();
    await ui.byId("copy-guide-key").click();
    assert.equal(ui.copied.length, 2);
    assert.ok(ui.copied.every(value => value === after.settings.proxyPassword));
    await ui.byId("save").click();
    assert.deepEqual(calls.map(c => c.name), [rotate ? "rotate_proxy_password" : "set_device_allowed", "get_snapshot", "apply_settings"]);
    const saved = calls[2].args;
    assert.equal(saved.expectedRevision, "test:2");
    assert.equal(saved.settings.historyRetentionDays, 45);
    assert.ok(saved.settings.proxyPassword === after.settings.proxyPassword);
    assert.deepEqual(saved.settings.deniedClientIps, after.settings.deniedClientIps);
    assert.deepEqual(saved.settings.listenIps, [A, B]);
    assert.equal(saved.settings.listenIp, B);
  }
});

test("a successful rotation and device block survive polling and the next settings write", async () => {
  const calls = [];
  const current = snapshotFor("test:1", B, true);
  Object.assign(current.settings, { lanAuthEnabled: true, proxyPassword: "a".repeat(24), deniedClientIps: [] });
  const device = "192.168.1.50";
  const ui = desktop({ async invoke(name, args) {
    calls.push({ name, args: structuredClone(args) });
    if (name === "rotate_proxy_password") {
      current.settings.proxyPassword = "b".repeat(24);
      current.revision = "test:2";
    } else if (name === "set_device_allowed") {
      current.settings.deniedClientIps = [device];
      current.revision = "test:3";
    } else if (name === "apply_settings") {
      current.settings = structuredClone(args.settings);
      current.revision = "test:4";
    }
    return structuredClone(current);
  } });
  ui.sync(structuredClone(current));
  ui.pick(A);
  await ui.byId("rotate-password").click();
  await ui.refresh();
  await ui.setDeviceAllowed(device, false);
  await ui.refresh();
  ui.byId("history-retention").value = "45";
  ui.edit();
  await ui.byId("save").click();
  assert.deepEqual(calls.map(c => c.name), ["rotate_proxy_password", "get_snapshot", "set_device_allowed", "get_snapshot", "apply_settings"]);
  assert.equal(calls[2].args.expectedRevision, "test:2");
  assert.equal(calls[4].args.expectedRevision, "test:3");
  assert.ok(calls[4].args.settings.proxyPassword === "b".repeat(24));
  assert.deepEqual(calls[4].args.settings.deniedClientIps, [device]);
  assert.equal(ui.read().guideSelectedIp, A);
  assert.equal(ui.read().draftRevision, "test:4");
  const other = structuredClone(current);
  other.revision = "test:5";
  other.settings.proxyPassword = "c".repeat(24);
  ui.sync(other);
  await ui.byId("copy-password").click();
  assert.equal(ui.copied.length, 0);
  assert.equal(ui.read().draftRevision, "test:4");
});

test("an intervening client cannot supply the access receipt or unlock stale key copying", async () => {
  const calls = [];
  const ui = desktop({ async invoke(name) {
    calls.push(name);
    throw new Error("HOMEPROXY_SERVICE:applied_refresh_failed:revision=test:2");
  } });
  ui.sync(ui.latest);
  ui.pick(A);
  await ui.byId("rotate-password").click();
  const other = snapshotFor("test:3", B, false);
  Object.assign(other.settings, { proxyPassword: "c".repeat(24), deniedClientIps: [] });
  ui.sync(other);
  await ui.byId("copy-password").click();
  await ui.prepare();
  assert.equal(ui.copied.length, 0);
  assert.equal(ui.read().draftRevision, "restored");
  assert.equal(ui.read().guideSelectedIp, A);
  assert.deepEqual(calls, ["rotate_proxy_password"]);
});

test("an applied write with no verified refresh survives polling and cannot be repeated", async () => {
  for (const action of ["save", "guide", "rotate"]) {
    const calls = [];
    const next = snapshotFor("other", B, true);
    let reload = snapshotFor("recovery", A, false);
    const ui = desktop({ async invoke(name) {
      if (name === "get_snapshot") return reload;
      calls.push(name);
      throw new Error("HOMEPROXY_SERVICE:applied_refresh_failed:refresh failed");
    } });
    ui.sync(ui.latest);
    ui.pick(A);
    if (action === "save") {
      ui.edit();
      await ui.byId("save").click();
    } else if (action === "guide") await ui.start();
    else await ui.byId("rotate-password").click();
    assert.equal(ui.read().appliedRefreshFailed, true);
    assert.equal(ui.byId("notice").textContent, "serviceAppliedRefreshFailed");
    ui.sync(next);
    await ui.byId("save").click();
    await ui.prepare();
    await ui.byId("rotate-password").click();
    await ui.setDeviceAllowed("192.168.1.50", true);
    assert.equal(ui.read().draftRevision, "restored");
    assert.equal(ui.read().guideSelectedIp, A);
    assert.equal(ui.byId("notice").textContent, "serviceAppliedRefreshFailed");
    assert.equal(calls.length, 1);
    await ui.byId("discard-settings").click();
    assert.equal(ui.read().appliedRefreshFailed, true);
    assert.equal(ui.read().draftRevision, "restored");
    reload = next;
    await ui.byId("discard-settings").click();
    assert.equal(ui.read().appliedRefreshFailed, false);
    assert.equal(ui.read().draftRevision, "other");
    assert.equal(ui.read().guideSelectedIp, B);
    assert.equal(calls.length, 1);
  }
});

test("the real Windows address renderer, recommendation and guide write all use the recovered second hotspot", async () => {
  const ui = desktop();
  const availableAddresses = [A, B].map((ip, index) => ({ip, interfaceName: `Local Area Connection* ${index + 1}`}));
  ui.latest.availableAddresses = availableAddresses;
  ui.sync({ ...snapshotFor("recovery", A, false), availableAddresses });
  ui.sync(ui.latest);
  const assertSecond = () => {
    ui.renderGuideAddressChoices();
    const options = ui.byId("guide-address-options").children;
    assert.equal(options.length, 1);
    assert.equal(options[0].children[0].children[0].textContent, B);
    assert.equal(ui.recommended().ip, B);
    assert.equal(ui.read().guideSelectedIp, B);
    assert.equal(ui.read().guideConnectionMode, "hotspot");
  };
  assertSecond();
  await ui.start();
  assert.equal(ui.calls[0].args.listenIp, B);
  assert.deepEqual(ui.calls[0].args.settings.listenIps, [B]);
  assertSecond();
});

test("Windows hotspot detection respects a manual fallback until it is explicitly closed", async () => {
  const manual = { interfaceName: "Network 12", ip: A };
  const hotspot = { interfaceName: "Local Area Connection* 12", ip: "192.168.137.1" };
  for (const close of [false, true]) {
    const ui = desktop();
    ui.sync({ ...ui.latest, availableAddresses: [manual] });
    ui.chooseHotspot();
    ui.byId("guide-hotspot-fallback").click();
    ui.pick(A);
    ui.sync({ ...ui.latest, availableAddresses: [hotspot] });
    await ui.prepare();
    assert.equal(ui.calls.length, 0);
    ui.latest.availableAddresses = [manual, hotspot];
    ui.sync(ui.latest);
    assert.equal(ui.read().guideSelectedIp, A);
    assert.equal(ui.recommended(), null);
    if (close) ui.byId("guide-hotspot-fallback").click();
    await ui.prepare();
    assert.equal(ui.calls.length, 1);
    assert.equal(ui.calls[0].args.listenIp, close ? hotspot.ip : A);
    ui.sync(ui.latest);
    assert.equal(ui.read().guideDirty, false);
    assert.equal(ui.read().guideConnectionMode, "hotspot");
    ui.renderGuideAddressChoices();
    const [option] = ui.byId("guide-address-options").children;
    if (!close) {
      assert.equal(option.children[0].checked, true);
      assert.equal(option.children[0].value, A);
      assert.equal(ui.recommended(), null);
      ui.byId("guide-hotspot-fallback").click();
      assert.equal(ui.recommended().ip, hotspot.ip);
      assert.equal(ui.read().guideSelectedIp, hotspot.ip);
    } else {
      assert.equal(option.children[0].children[0].textContent, hotspot.ip);
    }
  }
});

test("Save and guided Start allow upstream passwords up to 256 and usernames up to 128", async () => {
  for (const method of ["save", "prepare"]) {
    for (const field of ["username", "password"]) {
      for (const length of [128, 129, 256, 257]) {
        const ui = desktop();
        const parent = { host: "upstream.example", port: 3128, username: "test", password: "p".repeat(24) };
        parent[field] = "x".repeat(length);
        ui.latest.settings.upstreamProxies = [parent];
        ui.sync(ui.latest);
        ui.edit();
        await ui[method]();
        if (length <= (field === "username" ? 128 : 256)) {
          assert.equal(ui.calls.length, 1);
          assert.equal(ui.calls[0].args.settings.upstreamProxies[0][field].length, length);
        } else {
          assert.equal(ui.calls.length, 0);
          assert.equal(ui.byId("notice").textContent, "routingInvalid");
        }
      }
    }
  }
});

test("policy editors and profiles accept 256 domains and reject 257", async t => {
  const domains = Array.from({length: 257}, (_, i) => `host${i}.example`);
  const profile = { ...createProfile(), name: "TV", allowDomains: domains };
  assert.equal(validProfiles([profile], "shared"), false);
  profile.allowDomains = domains.slice(0, 256);
  assert.equal(validProfiles([profile], "shared"), true);
  const {ui, container} = profileDesktop(t);
  ui.latest.settings.deviceProfiles = [profile];
  ui.sync(ui.latest);
  const allow = container.querySelectorAll("input[data-editor-key]").find(f => f.dataset.editorKey.endsWith(":policyAllow"));
  allow.value = domains.join(",");
  allow.input();
  assert.equal(allow.dataset.invalid, "true");
  await ui.prepare();
  assert.equal(ui.calls.length, 0);
  allow.value = domains.slice(0, 256).join(",");
  allow.input();
  assert.equal(allow.dataset.invalid, "false");
  ui.byId("policy-block").value = domains.join(",");
  ui.edit();
  await ui.prepare();
  assert.equal(ui.calls.length, 0);
  ui.byId("policy-block").value = domains.slice(0, 256).join(",");
  ui.edit();
  await ui.prepare();
  assert.deepEqual(ui.calls[0].args.settings.blockDomains, domains.slice(0, 256));
  assert.deepEqual(ui.calls[0].args.settings.deviceProfiles[0].allowDomains, domains.slice(0, 256));
});

test("a missing manually selected adapter is not silently replaced on Start", async () => {
  const ui = desktop();
  ui.sync(ui.latest);
  ui.pick(A);
  ui.sync({ ...ui.latest, availableAddresses: ui.latest.availableAddresses.slice(1) });
  await ui.start();
  assert.equal(ui.calls.length, 0);
  ui.sync(ui.latest);
  await ui.start();
  assert.equal(ui.calls[0].args.listenIp, A);
});

test("Save and guided Start reject the same invalid editors and submit corrected values", async () => {
  for (const method of ["save", "prepare"]) {
    const ui = desktop();
    ui.sync(ui.latest);
    for (const [field, invalid, valid, message] of [
      ["policy-block", "bad..host", "Blocked.Example", "policyInvalid"],
      ["history-retention", "0", "45", "policyInvalid"],
      ["schedule-utc-offset", "841", "-60", "policyInvalid"],
      ["lan-dns-port", "0", "5354", "routingInvalid"],
      ["lan-dns-upstream", "127.0.0.1:53", "192.168.1.1:53", "routingInvalid"],
      ["inspect", "bad..host", "web.example", "offlineHostsError"],
      ["bypass", "a.example,a.example", "other.example", "offlineHostsError"],
      ["endpoints", "missing-path", "cdn.example/path", "offlineEndpointsError"],
      ["hours", "8761", "48", "offlineStaleError"],
    ]) {
      ui.byId(field).value = invalid;
      ui.edit();
      await ui[method]();
      assert.equal(ui.calls.length, 0, field);
      assert.equal(ui.byId("notice").textContent, message, field);
      ui.byId(field).value = valid;
    }
    await ui[method]();
    assert.equal(ui.calls.length, 1);
    const settings = ui.calls[0].args.settings;
    assert.deepEqual(settings.blockDomains, ["blocked.example"]);
    assert.equal(settings.historyRetentionDays, 45);
    assert.equal(settings.scheduleUtcOffsetMinutes, -60);
    assert.equal(settings.lanDnsPort, 5354);
    assert.equal(settings.lanDnsUpstream, "192.168.1.1:53");
    assert.deepEqual(settings.httpsInspectHosts, ["web.example"]);
    assert.deepEqual(settings.httpsBypassHosts, ["other.example"]);
    assert.deepEqual(settings.publicCacheEndpoints, [{ host: "cdn.example", pathPrefix: "/path" }]);
    assert.equal(settings.offlineMaxStaleHours, 48);
  }
});

test("a bind error and a revision conflict both survive busy renders", async () => {
  const ui = desktop();
  ui.sync(snapshotFor("recovery", A, false));
  ui.edit();
  ui.latest.listenerError = { service: "http", reason: "inUse", endpoint: "127.0.0.1:3128" };
  ui.latest.lastError = "bind failed";
  ui.sync(ui.latest);
  const notice = ui.byId("notice");
  for (const render of [ui.render, () => ui.runBusy(async () => {}), ui.start]) {
    await render();
    assert.match(notice.textContent, /listenerPortInUse/);
    assert.match(notice.textContent, /serviceConflict/);
  }
  await ui.byId("discard-settings").click();
  assert.equal(notice.textContent, "listenerPortInUse");
});

for (const linux of [true, false]) {
  const failure = linux ? "HOMEPROXY_SERVICE:operation_failed:Nastavení nelze uložit: disk full" : "Nastavení nelze uložit: disk full";
  test(`a refused rotation keeps its own error and the working key on ${linux ? "Linux" : "Windows"}`, async () => {
    const calls = [];
    const ui = desktop({ linux, async invoke(name) {
      calls.push(name);
      if (name === "rotate_proxy_password") throw new Error(failure);
      return liveSnapshot("test:1");
    } });
    ui.sync(liveSnapshot("test:1"));
    await ui.byId("rotate-password").click();
    // Polling after the refusal must not replace or hide the reason.
    for (let poll = 0; poll < 3; poll++) {
      assert.equal(ui.byId("notice").textContent, `${failure} keyUnchanged`);
      assert.equal(ui.byId("notice").dataset.kind, "error");
      assert.equal(ui.byId("notice").hidden, false);
      await ui.refresh();
    }
    assert.equal(ui.byId("rotate-password").disabled, false);
    await ui.byId("copy-password").click();
    assert.ok(ui.copied.length === 1 && ui.copied[0] === "a".repeat(24));
    assert.equal(calls.filter(name => name === "rotate_proxy_password").length, 1);
  });
}

test("a refused retry does not vouch for the key after an earlier unknown outcome", async () => {
  const replies = ["timeout:unknown", "unavailable:offline"];
  const next = liveSnapshot("test:2");
  next.settings.proxyPassword = "b".repeat(24);
  let reply = liveSnapshot("test:1");
  const ui = desktop({ async invoke(name) {
    if (name === "rotate_proxy_password") throw new Error(`HOMEPROXY_SERVICE:${replies.shift()}`);
    return reply;
  } });
  ui.sync(liveSnapshot("test:1"));
  await ui.byId("rotate-password").click();
  await ui.refresh();
  await ui.byId("rotate-password").click();
  assert.equal(replies.length, 0);
  assert.equal(ui.byId("notice").textContent, "rotationUnverified");
  await assertKeyHidden(ui);
  reply = next;
  await ui.refresh();
  assert.equal(ui.byId("notice").textContent, "newKeyActive");
});

test("a conflict in a clean window stays visible after the next poll", async () => {
  for (const [command, act] of [
    ["set_device_allowed", ui => ui.setDeviceAllowed(A, false)],
    ["rotate_proxy_password", ui => ui.byId("rotate-password").click()],
  ]) {
    const next = liveSnapshot("test:2");
    next.settings.proxyPassword = "b".repeat(24);
    const ui = desktop({ async invoke(name) {
      if (name === command) throw new Error("HOMEPROXY_SERVICE:conflict:reload");
      return next;
    } });
    ui.sync(liveSnapshot("test:1"));
    await act(ui);
    await assertKeyHidden(ui);
    for (let poll = 0; poll < 2; poll++) {
      assert.equal(ui.byId("notice").textContent, "actionConflict");
      assert.equal(ui.byId("notice").hidden, false);
      await ui.refresh();
    }
    assert.equal(ui.byId("notice").textContent, "actionConflict");
    assert.equal(ui.read().draftRevision, "test:2");
    await ui.byId("copy-password").click();
    assert.ok(ui.copied.length === 1 && ui.copied[0] === next.settings.proxyPassword);
  }
});

test("reloading after an uncertain rotation releases the unchanged key and says so", async () => {
  for (const code of ["timeout", "transport", "invalid_response"]) {
    const ui = desktop({ async invoke(name) {
      if (name === "rotate_proxy_password") throw new Error(`HOMEPROXY_SERVICE:${code}:unknown`);
      return liveSnapshot("test:1");
    } });
    ui.sync(liveSnapshot("test:1"));
    await ui.byId("rotate-password").click();
    await ui.refresh();
    await assertKeyHidden(ui);
    assert.equal(ui.byId("notice").textContent, "rotationUnverified");
    // The only way out must be on screen even without pending edits.
    ui.showPage("settings");
    assert.equal(ui.byId("settings-savebar").hidden, false);
    await ui.byId("discard-settings").click();
    assert.equal(ui.byId("notice").textContent, "keyUnchanged");
    await ui.refresh();
    assert.equal(ui.byId("notice").textContent, "keyUnchanged");
    assert.equal(ui.byId("notice").hidden, false);
    await ui.byId("copy-password").click();
    assert.ok(ui.copied.length === 1 && ui.copied[0] === "a".repeat(24));
  }
});

test("a reload cannot release the key from a recovery placeholder", async () => {
  let reply = liveSnapshot("recovery");
  const ui = desktop({ async invoke(name) {
    if (name === "rotate_proxy_password") throw new Error("HOMEPROXY_SERVICE:timeout:unknown");
    return reply;
  } });
  ui.sync(liveSnapshot("test:1"));
  await ui.byId("rotate-password").click();
  await ui.byId("discard-settings").click();
  await assertKeyHidden(ui);
  reply = liveSnapshot("test:1");
  await ui.byId("discard-settings").click();
  assert.equal(ui.byId("copy-password").disabled, false);
});

test("an uncertain rotation that was applied announces the new key once", async () => {
  for (const code of ["timeout:unknown", "applied_refresh_failed:revision=test:2"]) {
    const next = liveSnapshot("test:2");
    next.settings.proxyPassword = "b".repeat(24);
    const ui = desktop({ async invoke(name) {
      if (name === "rotate_proxy_password") throw new Error(`HOMEPROXY_SERVICE:${code}`);
      return next;
    } });
    ui.sync(liveSnapshot("test:1"));
    await ui.byId("rotate-password").click();
    await ui.refresh();
    assert.equal(ui.byId("notice").textContent, "newKeyActive");
    assert.equal(ui.byId("notice").dataset.kind, "warning");
    ui.byId("notice").hidden = true;
    await ui.refresh();
    assert.equal(ui.byId("notice").hidden, true);
  }
});

test("a key changed by another client arrives masked", () => {
  const ui = desktop();
  ui.sync(liveSnapshot("test:1"));
  ui.byId("reveal-password").click();
  ui.byId("guide-edit-reveal-key").click();
  const same = liveSnapshot("test:2");
  same.settings.cacheEnabled = false;
  ui.sync(same);
  assert.equal(ui.byId("proxy-password").type, "text");
  const next = liveSnapshot("test:3");
  next.settings.proxyPassword = "b".repeat(24);
  ui.sync(next);
  for (const id of ["proxy-password", "guide-proxy-password-input"]) {
    assert.equal(ui.byId(id).type, "password", id);
    assert.ok(ui.byId(id).value === next.settings.proxyPassword);
  }
  assert.ok(!ui.byId("guide-proxy-key").textContent.includes("b".repeat(24)));
});

test("a Start without a refresh releases the editors on the next complete read", async () => {
  let reply = liveSnapshot("recovery");
  const calls = [];
  const ui = desktop({ async invoke(name) {
    calls.push(name);
    if (name === "set_running") throw new Error("HOMEPROXY_SERVICE:applied_refresh_failed:revision=test:1");
    return reply;
  } });
  ui.sync(snapshotFor("test:1", B, true));
  ui.pick(A);
  // Outside the guide, Start sends only the running flag.
  ui.byId("guide-page").classList.contains = () => false;
  await ui.start();
  assert.deepEqual(calls, ["set_running"]);
  assert.equal(ui.read().appliedRefreshFailed, true);
  await ui.refresh();
  assert.equal(ui.read().appliedRefreshFailed, true);
  reply = snapshotFor("test:1", B, true);
  await ui.refresh();
  assert.equal(ui.read().appliedRefreshFailed, false);
  assert.equal(ui.read().guideSelectedIp, A);
  assert.equal(ui.read().guideDirty, true);
  assert.equal(ui.byId("copy-password").disabled, false);
});

test("recovery instructions stay visible after a confirmed Stop", async () => {
  const ui = desktop({ async invoke(name) {
    if (name === "set_running") throw new Error("HOMEPROXY_SERVICE:applied_refresh_failed:revision=test:1");
    return { ...liveSnapshot("recovery"), lastError: "repair settings.json" };
  } });
  ui.sync(liveSnapshot("test:1"));
  await ui.start();
  await ui.refresh();
  assert.equal(ui.read().stopNeedsRefresh, true);
  assert.match(ui.byId("notice").textContent, /stopAppliedRefreshFailed.*repair settings\.json/);
  assert.equal(ui.byId("device-setup-qr-path").d, "");
});

test("access changes warn while the last-good copy keeps older access data", async () => {
  for (const [act, done] of [
    [ui => ui.byId("rotate-password").click(), "newKeyActive"],
    [ui => ui.setDeviceAllowed(A, false), "deviceDeniedNotice"],
  ]) {
    for (const settingsBackupStale of [true, false]) {
      const ui = desktop({ async invoke() { return { ...liveSnapshot("test:2"), settingsBackupStale }; } });
      ui.sync(liveSnapshot("test:1"));
      await act(ui);
      assert.equal(ui.byId("notice").textContent, settingsBackupStale ? `${done} settingsBackupStale` : done);
    }
  }
});

test("the UI recognizes the exact Stop warning published by the core", async () => {
  const core = await readFile(new URL("../crates/homeproxy-core/src/lib.rs", import.meta.url), "utf8");
  assert.ok(core.includes(`pub const STOP_PERSISTENCE_MESSAGE: &str = "${STOP_PERSISTENCE_MESSAGE}";`)
    || core.includes(`pub const STOP_PERSISTENCE_MESSAGE: &str =\n    "${STOP_PERSISTENCE_MESSAGE}";`));
});

test("the guide asks for a certificate only while HTTPS inspection is on or being turned on", () => {
  const ui = desktop();
  const shown = () => ({ task: !ui.byId("device-setup-card").hidden, none: !ui.byId("certificate-not-needed").hidden,
    state: ui.byId("guide-certificate-state").textContent, scope: !ui.byId("guide-https-inspect-options").hidden });
  const without = { task: false, none: true, state: "certificateNotNeeded", scope: false };
  const withInspection = { task: true, none: false, state: "certificateNeeded", scope: true };
  const live = liveSnapshot("test:1");
  ui.sync(live);
  assert.deepEqual(shown(), without, "a prepared certificate alone is not a task");
  ui.read().draft.httpsMode = "inspect";
  ui.render();
  assert.deepEqual(shown(), withInspection, "a pending choice already offers the certificate");
  ui.sync(live, true);
  assert.deepEqual(shown(), without);
  const inspecting = liveSnapshot("test:2");
  inspecting.settings.httpsMode = "inspect";
  ui.sync(inspecting, true);
  assert.deepEqual(shown(), withInspection);
});

const movedPhone = choice => {
  const live = liveSnapshot("test:1");
  Object.assign(live.settings, { httpsMode: "inspect", httpsDeviceScope: "selectedDevices", httpsInspectProfiles: ["phone"],
    httpsInspectThisComputer: false, deviceProfiles: [{ ...createProfile(), id: "phone", name: "Phone", username: "phone_user" }] });
  live.httpsDevices = [{ device: "profile:phone", choice, changedUnixMs: 1_798_000_000_000 }];
  return live;
};

test("a device moved to the tunnel is shown and returning it keeps pending edits", async () => {
  const returned = movedPhone("inspect");
  const calls = [];
  const ui = desktop({ invoke: async (name, args) => { calls.push({ name, args }); return structuredClone(returned); }, renderProfileEditors() {} });
  ui.sync(movedPhone("autoTunnel"));
  ui.renderHttpsDeviceStatuses();
  const list = ui.byId("https-status-list");
  assert.equal(ui.byId("https-device-statuses").hidden, false);
  const [button] = list.querySelectorAll("button");
  assert.equal(button.textContent, "httpsStatusRetry");
  assert.equal(button.dataset.device, "profile:phone");
  assert.equal(button["aria-label"], "httpsStatusRetry: Phone (phone_user)");
  ui.renderHttpsDeviceStatuses();
  assert.equal(list.querySelectorAll("button")[0], button, "polling must not replace a pressed button");
  ui.read().draft.cacheEnabled = false;
  ui.edit();
  await ui.setDeviceInspection("profile:phone", true);
  assert.deepEqual(calls, [{ name: "set_device_inspection", args: { device: "profile:phone", inspect: true } }]);
  assert.equal(ui.read().dirty, true);
  assert.equal(ui.read().draft.cacheEnabled, false);
  ui.renderHttpsDeviceStatuses();
  assert.equal(list.querySelectorAll("button")[0].textContent, "httpsStatusToTunnel");
});

test("two devices with one name are told apart in the choice and in every action", async () => {
  const live = movedPhone("autoTunnel");
  const [phone] = live.settings.deviceProfiles;
  live.settings.deviceProfiles = [{ ...phone, id: "z", username: "first_user" }, { ...phone, id: "a", username: "second_user" },
    { ...phone, id: "this-computer", name: "Tablet", username: "tablet_user" }];
  live.settings.httpsInspectProfiles = ["z", "a", "this-computer"];
  live.httpsDevices = ["a", "z"].map((id) => ({ device: `profile:${id}`, choice: "autoTunnel", changedUnixMs: 1 }));
  const calls = [];
  const ui = desktop({ invoke: async (name, args) => { calls.push(args); return structuredClone(live); }, renderProfileEditors() {} });
  ui.sync(live);
  ui.renderHttpsDevices();
  const labels = ui.byId("https-status-list").querySelectorAll("button").map((button) => button["aria-label"]);
  assert.deepEqual(labels, ["httpsStatusRetry: Phone (second_user)", "httpsStatusRetry: Phone (first_user)"]);
  const boxes = ui.byId("https-device-list").querySelectorAll("input");
  assert.deepEqual(boxes.map((box) => [box.dataset.httpsDevice, box.checked]),
    [["this-computer", false], ["profile:z", true], ["profile:a", true], ["profile:this-computer", true]]);
});

test("the pressed device keeps the focus after the answer", async () => {
  const focusDocument = { activeElement: null };
  const after = movedPhone("inspect");
  const ui = desktop({ focusDocument, renderProfileEditors() {}, invoke: async () => {
    focusDocument.activeElement = null; // Browsers drop the focus of a button that gets disabled.
    return structuredClone(after);
  } });
  const focused = [];
  const scope = ui.byId("https-device-scope");
  scope.focus = () => focused.push("scope");
  const list = ui.byId("https-status-list");
  const replace = list.replaceChildren.bind(list);
  list.replaceChildren = (...rows) => {
    replace(...rows);
    for (const button of list.querySelectorAll("button")) button.focus = () => focused.push(button.dataset.device);
  };
  ui.sync(movedPhone("autoTunnel"));
  ui.renderHttpsDeviceStatuses();
  focusDocument.activeElement = list.querySelectorAll("button")[0];
  await ui.setDeviceInspection("profile:phone", true);
  ui.renderHttpsDeviceStatuses();
  assert.equal(focused.at(-1), "profile:phone");
  after.httpsDevices = [];
  // The window draws the list again before the command returns.
  list.replaceChildren();
  focusDocument.activeElement = list;
  await ui.setDeviceInspection("profile:phone", false);
  assert.equal(focused.at(-1), "scope", "the row is gone");
});

test("the guide asks only inspected devices for a certificate and their own sign-in", () => {
  const ui = desktop({ renderProfileEditors() {} });
  const shown = () => ({ verify: ui.byId("guide-verify-copy").textContent, setup: !ui.byId("device-setup-card").hidden,
    login: !ui.byId("guide-shared-login-note").hidden, none: ui.byId("certificate-not-needed-copy").textContent });
  const without = { verify: "step4TunnelCopy", setup: false, login: false, none: "certificateOthersNotNeededCopy" };
  const live = movedPhone("inspect");
  ui.sync(live, true);
  assert.deepEqual(shown(), { ...without, verify: "step4SelectedCopy", setup: true, login: true });
  ui.sync({ ...live, httpsDevices: movedPhone("autoTunnel").httpsDevices }, true);
  assert.deepEqual(shown(), without, "the phone uses a tunnel now");
  for (const httpsInspectThisComputer of [true, false]) {
    ui.sync({ ...live, settings: { ...live.settings, httpsInspectProfiles: [], httpsInspectThisComputer } }, true);
    assert.deepEqual(shown(), without);
    assert.equal(ui.byId("guide-certificate-state").textContent, httpsInspectThisComputer ? "certificateNeeded" : "certificateNotNeeded");
  }
  ui.sync({ ...live, settings: { ...live.settings, httpsDeviceScope: "allDevices" } }, true);
  assert.deepEqual(shown(), { ...without, verify: "step4Copy", setup: true });
});

test("a phone excepted from inspection of everyone is offered only its own sign-in", async () => {
  for (const choice of ["tunnel", "autoTunnel"]) {
    const live = movedPhone(choice);
    live.settings.httpsDeviceScope = "allDevices";
    const ui = desktop({ renderProfileEditors() {}, invoke: async () => structuredClone(live) });
    ui.sync(live, true);
    ui.renderHttpsDeviceStatuses();
    assert.equal(ui.byId("guide-shared-login-note").hidden, false);
    assert.equal(ui.byId("guide-shared-login-copy").textContent, "sharedLoginExceptions");
    assert.equal(ui.byId("guide-verify-copy").textContent, "step4ExceptionsCopy");
    assert.equal(ui.byId("shared-login-note").textContent, "sharedLoginExceptions", "beside the shared key in Settings");
    assert.equal(ui.byId("shared-login-note").hidden, false);
    const row = () => ui.byId("https-status-list").children[0].querySelectorAll("small").map((line) => line.textContent).join(" ");
    assert.match(row(), /httpsStatusOwnLogin$/);
    ui.byId("guide-copy-all").disabled = false;
    await ui.byId("guide-copy-all").click();
    assert.match(ui.copied.at(-1), /\nsharedLoginExceptions$/, "the copied text keeps the warning");
    await ui.setDeviceInspection("profile:phone", false);
    assert.match(ui.byId("notice").textContent, /^httpsStatusTunnelDone httpsStatusOwnLogin$/);

    live.settings.lanAuthEnabled = false;
    ui.sync(live, true);
    ui.renderHttpsDeviceStatuses();
    assert.equal(ui.byId("guide-shared-login-copy").textContent, "noLoginExceptions");
    assert.equal(ui.byId("shared-login-note").textContent, "noLoginExceptions");
    assert.match(row(), /httpsStatusNoLogin$/);
    ui.byId("guide-copy-all").disabled = false;
    await ui.byId("guide-copy-all").click();
    assert.match(ui.copied.at(-1), /\nloginNotRequired\nnoLoginExceptions$/, "the copied text says that the exception has no effect");
    await ui.setDeviceInspection("profile:phone", false);
    assert.equal(ui.byId("notice").textContent, "httpsStatusTunnelWaits", "one true statement, no confirmed tunnel");
    live.settings.lanAuthEnabled = true;
    live.settings.httpsDeviceScope = "selectedDevices";
    ui.sync(live, true);
    ui.renderHttpsDeviceStatuses();
    assert.equal(ui.byId("guide-shared-login-note").hidden, true, "shared details mean a tunnel here");
    assert.equal(ui.byId("shared-login-note").hidden, true);
    assert.doesNotMatch(row(), /Login$/);
  }
});

test("the guide offers certificate steps only for devices that are inspected", () => {
  const ui = desktop({ renderProfileEditors() {} });
  const live = movedPhone("inspect");
  live.tlsInspectionReady = true;
  ui.sync(live);
  assert.equal(ui.byId("guide-certificate-note").hidden, false);
  assert.equal(ui.byId("guide-host-certificate-state").hidden, true, "this computer is not inspected");
  live.settings.httpsInspectProfiles = [];
  live.settings.httpsInspectThisComputer = true;
  ui.sync(live, true);
  assert.equal(ui.byId("guide-certificate-note").hidden, true);
  assert.equal(ui.byId("guide-host-certificate-state").hidden, false);
  live.settings.httpsInspectThisComputer = false;
  ui.sync(live, true);
  assert.equal(ui.byId("guide-https-device-warning").textContent, "httpsDevicesNone");
});
