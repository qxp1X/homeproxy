import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { deviceActions, deviceChoiceSignature, deviceChoiceWarning, deviceName, deviceUsername, inspectedProfiles, isDeviceChosen,
  otherDevicesInspected, profileKey, pruneInspectedProfiles, relevantDeviceStatuses, sharedLoginNote,
  THIS_COMPUTER, toggleInspectedDevice } from "../target/ui-tests/https-devices.js";
import { cacheProfileLabel, httpsInspectionActive } from "../target/ui-tests/cache-controls.js";
import { createTranslator, translateBackendMessage } from "../target/ui-tests/i18n.js";

const selected = (extra = {}) => ({ httpsMode: "inspect", httpsDeviceScope: "selectedDevices", httpsInspectProfiles: [],
  httpsInspectThisComputer: false, lanAuthEnabled: true, ...extra });

test("ticking a device changes only that device and removed profiles are dropped", () => {
  const settings = selected({ httpsInspectProfiles: ["tablet"] });
  toggleInspectedDevice(settings, "profile:phone", true);
  toggleInspectedDevice(settings, "profile:phone", true);
  assert.deepEqual(settings.httpsInspectProfiles, ["tablet", "phone"]);
  assert.equal(settings.httpsInspectThisComputer, false);
  toggleInspectedDevice(settings, THIS_COMPUTER, true);
  toggleInspectedDevice(settings, "profile:tablet", false);
  assert.deepEqual([settings.httpsInspectProfiles, settings.httpsInspectThisComputer], [["phone"], true]);
  pruneInspectedProfiles(settings, [{ id: "tablet", name: "" }]);
  assert.deepEqual(settings.httpsInspectProfiles, []);
  const older = { httpsMode: "inspect" };
  pruneInspectedProfiles(older, []);
  assert.deepEqual(older, { httpsMode: "inspect" }, "an older service must not receive fields it rejects");
});

test("a profile may be called this-computer without choosing this computer", () => {
  const settings = selected();
  toggleInspectedDevice(settings, profileKey(THIS_COMPUTER), true);
  assert.deepEqual([settings.httpsInspectProfiles, settings.httpsInspectThisComputer], [[THIS_COMPUTER], false]);
  assert.equal(isDeviceChosen(settings, profileKey(THIS_COMPUTER)), true);
  assert.equal(isDeviceChosen(settings, THIS_COMPUTER), false);
  toggleInspectedDevice(settings, THIS_COMPUTER, true);
  toggleInspectedDevice(settings, profileKey(THIS_COMPUTER), false);
  assert.deepEqual([settings.httpsInspectProfiles, settings.httpsInspectThisComputer], [[], true]);
});

test("only devices whose HTTPS is really read need the certificate", () => {
  const deviceProfiles = [{ id: "phone", name: "Phone", username: "phone-user" }, { id: "tv", name: "TV", username: "tv-user" }];
  const names = (extra, statuses) => inspectedProfiles(selected({ deviceProfiles, ...extra }), statuses).map(({ id }) => id);
  const status = (choice, device = "profile:phone") => [{ device, choice, changedUnixMs: 1 }];
  const phone = { httpsInspectProfiles: ["phone"] };
  assert.deepEqual(names({}), []);
  assert.deepEqual(names({ httpsInspectThisComputer: true }), []);
  assert.deepEqual(names(phone), ["phone"]);
  for (const choice of ["autoTunnel", "tunnel"]) assert.deepEqual(names(phone, status(choice)), [], choice);
  for (const choice of ["inspect", "rejecting"]) assert.deepEqual(names(phone, status(choice)), ["phone"], choice);
  assert.deepEqual(names(phone, status("undecided", "all-devices")), []);
  assert.deepEqual(names({ ...phone, lanAuthEnabled: false }), []);
  assert.deepEqual(names({ ...phone, httpsMode: "tunnel" }), []);
  const everyone = selected({ httpsDeviceScope: "allDevices", lanAuthEnabled: false });
  assert.equal(otherDevicesInspected(everyone, []), true);
  assert.equal(otherDevicesInspected(everyone, status("undecided", "all-devices")), false);
  assert.equal(otherDevicesInspected(selected({ httpsInspectThisComputer: true }), []), false);
  assert.equal(deviceUsername("profile:tv", deviceProfiles), "tv-user");
  assert.equal(deviceUsername("ip:192.168.1.30", deviceProfiles), "");
});

test("the shared sign-in names exactly the devices that must not use it", () => {
  const deviceProfiles = [{ id: "phone", name: "Phone", username: "phone-user" }, { id: "tv", name: "TV", username: "tv-user" }];
  const note = (extra, choice, device = "profile:tv") => sharedLoginNote(selected({ deviceProfiles, ...extra }), choice ? [{ device, choice, changedUnixMs: 1 }] : []);
  const everyone = { httpsDeviceScope: "allDevices" };
  assert.deepEqual(note(everyone, "tunnel"), { key: "sharedLoginExceptions", devices: "TV (tv-user)" });
  assert.deepEqual(note({ ...everyone, lanAuthEnabled: false }, "autoTunnel"), { key: "noLoginExceptions", devices: "TV (tv-user)" });
  for (const choice of [undefined, "inspect", "rejecting"]) assert.equal(note(everyone, choice), null);
  assert.equal(note(everyone, "tunnel", "ip:192.168.1.30"), null);
  assert.equal(note({ ...everyone, httpsMode: "tunnel" }, "tunnel"), null);
  assert.deepEqual(note({ httpsInspectProfiles: ["phone", "tv"] }, "tunnel"), { key: "sharedLoginTunnel", devices: "Phone (phone-user)" });
  for (const [locale, own] of [["cs", /svého profilu: TV/], ["en", /own profile: TV/]]) {
    const t = createTranslator(locale, "windows");
    assert.match(t("sharedLoginExceptions", { devices: "TV" }), own);
    // Advice has to name an option that really exists in the window.
    const option = t("httpsDevicesSelected").replace(/ \(.*/, "");
    for (const key of ["httpsUndecidedDone", "httpsStatusNoLogin", "httpsStatusTunnelWaits", "noLoginExceptions"]) assert.ok(t(key, { devices: "TV" }).includes(option), `${locale}/${key}`);
  }
});

test("a device that keeps rejecting the certificate can be moved or kept", () => {
  assert.deepEqual(deviceActions("rejecting"), ["tunnel", "inspect"]);
  assert.deepEqual(deviceActions("inspect"), ["tunnel"]);
  for (const choice of ["autoTunnel", "tunnel", "undecided"]) assert.deepEqual(deviceActions(choice), ["inspect"]);
  assert.deepEqual(deviceActions(undefined), []);
});

test("choices that would leave everyone in the tunnel are explained", () => {
  assert.equal(deviceChoiceWarning(selected()), "httpsDevicesNone");
  assert.equal(deviceChoiceWarning(selected({ httpsInspectThisComputer: true })), null);
  const phone = { httpsInspectProfiles: ["phone"] };
  assert.equal(deviceChoiceWarning(selected(phone)), null);
  assert.equal(deviceChoiceWarning(selected({ ...phone, lanAuthEnabled: false })), "httpsDevicesNeedLogin");
  assert.equal(deviceChoiceWarning({ httpsDeviceScope: "allDevices", lanAuthEnabled: false }), null);
  assert.equal(deviceChoiceWarning({ lanAuthEnabled: true }), null);
});

test("the order of ticks is not a change, the devices are", () => {
  const signature = (...ids) => deviceChoiceSignature(selected({ httpsInspectProfiles: ids }));
  assert.equal(signature("a", "b"), signature("b", "a"));
  assert.notEqual(signature("a"), signature("a", "b"));
  assert.notEqual(signature("a"), deviceChoiceSignature(selected({ httpsInspectProfiles: ["a"], httpsInspectThisComputer: true })));
  assert.equal(deviceChoiceSignature({}), deviceChoiceSignature({ httpsDeviceScope: "allDevices" }));
});

test("only devices the saved settings would inspect are listed as moved", () => {
  const statuses = ["profile:phone", "ip:192.168.1.30", "this-computer"].map((device) => ({ device, choice: "autoTunnel", changedUnixMs: 1 }));
  const names = (settings) => relevantDeviceStatuses(settings, statuses).map(({ device }) => device);
  assert.deepEqual(names(selected({ httpsInspectProfiles: ["phone"] })), ["profile:phone"]);
  assert.deepEqual(names(selected({ httpsInspectThisComputer: true })), ["this-computer"]);
  assert.equal(names(selected({ httpsDeviceScope: "allDevices" })).length, 3);
  assert.deepEqual(names(selected({ httpsMode: "tunnel", httpsDeviceScope: "allDevices" })), []);
  assert.deepEqual(relevantDeviceStatuses(selected(), undefined), []);
  const profiles = [{ id: "phone", name: "Telefon" }];
  assert.deepEqual(["profile:phone", "profile:gone", "ip:192.168.1.30", "this-computer", "all-devices"]
    .map((device) => deviceName(device, profiles, { thisComputer: "PC", allDevices: "Vše" })),
    ["Telefon", "gone", "192.168.1.30", "PC", "Vše"]);
});

test("unreadable decisions are offered for confirmation whenever inspection is on", () => {
  const lost = [{ device: "all-devices", choice: "undecided", changedUnixMs: 0 }];
  assert.equal(relevantDeviceStatuses(selected({ httpsInspectProfiles: ["phone"] }), lost).length, 1);
  assert.equal(relevantDeviceStatuses(selected({ httpsDeviceScope: "allDevices" }), lost).length, 1);
  assert.equal(relevantDeviceStatuses(selected({ httpsMode: "tunnel" }), lost).length, 0);
});

test("HTTPS savings are promised only when a device is inspected", () => {
  const settings = selected({ cacheEnabled: true, cacheLimitGib: 8, httpsClientTrustAcknowledged: true,
    httpsInspectionScope: "allSupportedHosts", httpsInspectHosts: [] });
  assert.equal(httpsInspectionActive(settings), false);
  assert.equal(cacheProfileLabel(settings, true).key, "publicWithSizeHttpOnly");
  assert.equal(httpsInspectionActive({ ...settings, httpsInspectProfiles: ["phone"] }), true);
  assert.equal(httpsInspectionActive({ ...settings, httpsInspectThisComputer: true }), true);
  assert.equal(httpsInspectionActive({ ...settings, httpsDeviceScope: undefined }), true, "older services inspect everyone");
});

test("both languages say what inspection brings and what it takes, and that tunnels need no certificate", () => {
  for (const [locale, none, trust] of [["cs", /není potřeba|bez certifikátu/i, /důvěřovat certifikátu/], ["en", /no certificate/i, /trust the HomeProxy certificate/]]) {
    for (const platform of ["windows", "linux"]) {
      const t = createTranslator(locale, platform);
      for (const key of ["httpsTunnel", "certificateNotNeeded", "certificateNotNeededTitle", "step4TunnelCopy", "stageLimits"]) {
        assert.match(t(key), key === "stageLimits" ? /certifik|certificate/i : none, `${locale}/${platform}/${key}`);
      }
      assert.match(t("httpsInspectCopy"), trust);
      assert.match(t("httpsInspectCopy"), /cache|caching/);
    }
  }
  assert.doesNotMatch(createTranslator("cs", "linux")("httpsThisComputerHelp"), /Windows/);
  assert.equal(translateBackendMessage("Zařízení pro kontrolu HTTPS nebylo nalezeno.", "en"), "The device for HTTPS inspection was not found.");
});

test("Windows and Linux windows expose the same device command", async () => {
  for (const file of ["embedded", "linux"]) {
    const rust = await readFile(new URL(`../src-tauri/src/${file}.rs`, import.meta.url), "utf8");
    assert.equal(rust.match(/set_device_inspection,\n/g)?.length, 1, `${file} registers the command`);
    assert.match(rust, /async fn set_device_inspection\(\s*device: String,\s*inspect: bool/);
  }
});
