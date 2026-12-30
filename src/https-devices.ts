// Pure rules for choosing which devices HTTPS inspection covers.

export type HttpsDeviceScope = "selectedDevices" | "allDevices";
export const THIS_COMPUTER = "this-computer";
/** Every device without a readable decision; they wait in the tunnel. */
export const UNDECIDED_DEVICES = "all-devices";

export interface HttpsDeviceSettings {
  /** Missing in services without device selection, where inspection covers everyone. */
  httpsDeviceScope?: HttpsDeviceScope;
  httpsInspectProfiles?: string[];
  httpsInspectThisComputer?: boolean;
}

export interface HttpsDeviceStatus {
  /** `profile:ID`, `ip:ADDRESS`, `this-computer` or `all-devices`. */
  device: string;
  choice: "autoTunnel" | "tunnel" | "inspect" | "undecided" | "rejecting";
  changedUnixMs: number;
}

interface NamedProfile { id: string; name: string; username?: string }

/** A profile id may be any word, so it never shares a namespace with this computer. */
export function profileKey(id: string): string {
  return `profile:${id}`;
}

export function selectsDevices(settings: HttpsDeviceSettings): boolean {
  return settings.httpsDeviceScope === "selectedDevices";
}

/** A removed profile must not stay selected behind the owner's back. */
export function pruneInspectedProfiles(settings: HttpsDeviceSettings, profiles: readonly NamedProfile[]): void {
  if (!settings.httpsInspectProfiles) return;
  const known = new Set(profiles.map((profile) => profile.id));
  settings.httpsInspectProfiles = settings.httpsInspectProfiles.filter((id) => known.has(id));
}

export function toggleInspectedDevice(settings: HttpsDeviceSettings, device: string, on: boolean): void {
  if (device === THIS_COMPUTER) {
    settings.httpsInspectThisComputer = on;
    return;
  }
  const others = (settings.httpsInspectProfiles ?? []).filter((id) => profileKey(id) !== device);
  settings.httpsInspectProfiles = on ? [...others, device.replace(/^profile:/, "")] : others;
}

export function isDeviceChosen(settings: HttpsDeviceSettings, device: string): boolean {
  return device === THIS_COMPUTER ? Boolean(settings.httpsInspectThisComputer)
    : (settings.httpsInspectProfiles ?? []).some((id) => profileKey(id) === device);
}

/** Everything the saved comparison and the restart note depend on. */
export function deviceChoiceSignature(settings: HttpsDeviceSettings): string {
  return JSON.stringify([
    settings.httpsDeviceScope ?? "allDevices",
    settings.httpsInspectThisComputer ?? false,
    [...(settings.httpsInspectProfiles ?? [])].sort(),
  ]);
}

export type HttpsDeviceWarning = "httpsDevicesNone" | "httpsDevicesNeedLogin";

/** Why a saved choice would still leave the chosen devices in the tunnel. */
export function deviceChoiceWarning(settings: HttpsDeviceSettings & { lanAuthEnabled: boolean }): HttpsDeviceWarning | null {
  if (!selectsDevices(settings)) return null;
  const profiles = settings.httpsInspectProfiles?.length ?? 0;
  if (!profiles && !settings.httpsInspectThisComputer) return "httpsDevicesNone";
  return profiles && !settings.lanAuthEnabled ? "httpsDevicesNeedLogin" : null;
}

/** Remembered devices that the saved settings would otherwise inspect. */
export function relevantDeviceStatuses(
  settings: HttpsDeviceSettings & { httpsMode: string },
  statuses: readonly HttpsDeviceStatus[] | undefined,
): HttpsDeviceStatus[] {
  if (settings.httpsMode !== "inspect") return [];
  return (statuses ?? []).filter(({ device }) => !selectsDevices(settings) || device === UNDECIDED_DEVICES
    || isDeviceChosen(settings, device));
}

export type DeviceAction = "inspect" | "tunnel";

/** What the owner can do about a listed device. */
export function deviceActions(choice: HttpsDeviceStatus["choice"] | undefined): DeviceAction[] {
  if (!choice) return [];
  if (choice === "rejecting") return ["tunnel", "inspect"];
  return choice === "inspect" ? ["tunnel"] : ["inspect"];
}

/** Chosen profiles whose HTTPS is really read, so only these need the certificate. */
export function inspectedProfiles<T extends NamedProfile>(
  settings: HttpsDeviceSettings & { httpsMode: string; lanAuthEnabled: boolean; deviceProfiles?: T[] },
  statuses: readonly HttpsDeviceStatus[] | undefined,
): T[] {
  if (settings.httpsMode !== "inspect" || !settings.lanAuthEnabled) return [];
  const choices = new Map((statuses ?? []).map(({ device, choice }) => [device, choice]));
  return (settings.deviceProfiles ?? []).filter(({ id }) => {
    if (selectsDevices(settings) && !isDeviceChosen(settings, profileKey(id))) return false;
    const choice = choices.get(profileKey(id));
    return choice === undefined ? !choices.has(UNDECIDED_DEVICES) : choice === "inspect" || choice === "rejecting";
  });
}

/** With inspection of everyone, a device kept in the tunnel is known only by its own sign-in. */
export function exceptedProfiles<T extends NamedProfile>(
  settings: HttpsDeviceSettings & { httpsMode: string; deviceProfiles?: T[] },
  statuses: readonly HttpsDeviceStatus[] | undefined,
): T[] {
  if (settings.httpsMode !== "inspect" || selectsDevices(settings)) return [];
  return (settings.deviceProfiles ?? []).filter(({ id }) => (statuses ?? [])
    .some(({ device, choice }) => device === profileKey(id) && (choice === "tunnel" || choice === "autoTunnel")));
}

export type SharedLoginNote = "sharedLoginTunnel" | "sharedLoginExceptions" | "noLoginExceptions";

/** Who must not use the shared username and key, and what would happen if they did. */
export function sharedLoginNote(
  settings: Parameters<typeof inspectedProfiles>[0],
  statuses: readonly HttpsDeviceStatus[] | undefined,
): { key: SharedLoginNote; devices: string } | null {
  const names = (profiles: NamedProfile[]) => profiles.map(({ name, username }) => `${name.trim()} (${username})`).join(", ");
  const excepted = names(exceptedProfiles(settings, statuses));
  if (excepted) return { key: settings.lanAuthEnabled ? "sharedLoginExceptions" : "noLoginExceptions", devices: excepted };
  const inspected = selectsDevices(settings) ? names(inspectedProfiles(settings, statuses)) : "";
  return inspected ? { key: "sharedLoginTunnel", devices: inspected } : null;
}

/** Whether a phone, TV or another computer has to trust the certificate. */
export function otherDevicesInspected(
  settings: Parameters<typeof inspectedProfiles>[0],
  statuses: readonly HttpsDeviceStatus[] | undefined,
): boolean {
  if (settings.httpsMode !== "inspect") return false;
  if (inspectedProfiles(settings, statuses).length) return true;
  return !selectsDevices(settings) && !(statuses ?? []).some(({ choice }) => choice === "undecided");
}

/** Only a profile's current name is shown; an address is its own name. */
export function deviceName(device: string, profiles: readonly NamedProfile[], names: { thisComputer: string; allDevices: string }): string {
  if (device === THIS_COMPUTER) return names.thisComputer;
  if (device === UNDECIDED_DEVICES) return names.allDevices;
  if (device.startsWith("ip:")) return device.slice(3);
  const id = device.replace(/^profile:/, "");
  return profiles.find((profile) => profile.id === id)?.name.trim() || id;
}

/** Two profiles may share a name; their usernames never do. */
export function deviceUsername(device: string, profiles: readonly NamedProfile[]): string {
  return profiles.find((profile) => profileKey(profile.id) === device)?.username ?? "";
}
