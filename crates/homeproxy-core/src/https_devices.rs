//! Which devices HTTPS inspection applies to, and which of them turned out not to trust
//! the HomeProxy certificate.
//!
//! Both files live beside `settings.json` on purpose: older versions reject unknown
//! settings fields, so the main file keeps the exact format they understand.
use crate::config::{ConfigError, HttpsDeviceScope, HttpsInspectionScope, HttpsMode, Settings};
use crate::https_policy::normalized_host;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::Read,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(crate) const SELECTION_FILE: &str = "https-inspection-devices-v1.json";
pub(crate) const STATUS_FILE: &str = "https-device-status-v1.json";
const FILE_VERSION: u8 = 1;
const MAX_FILE_BYTES: u64 = 256 * 1024;
const MAX_DEVICES: usize = 256;
pub(crate) const MAX_HOST_EXCEPTIONS: usize = 256;
// A client that rejected (or never finished) our TLS for a host keeps doing so; a short
// window made such apps fail again on every expiry. Tunnels keep origin TLS intact.
const HOST_EXCEPTION_TTL: Duration = Duration::from_secs(6 * 60 * 60);
/// Rejections further apart than this are not one device without the certificate.
const REJECTION_WINDOW: Duration = Duration::from_secs(60 * 60);
/// A TLS alert about our certificate counts double, a bare disconnect once. One app
/// usually talks to a single site, so several different sites are required.
const REJECTION_SCORE: u32 = 6;
/// A device that read an inspected page trusts the certificate; later failures are apps.
const TRUST_VALID_SECONDS: u64 = 30 * 24 * 60 * 60;
const TRUST_REFRESH_SECONDS: u64 = 24 * 60 * 60;
/// How long a device that keeps rejecting the certificate is offered to the owner.
const REJECTING_SHOWN: Duration = Duration::from_secs(24 * 60 * 60);
const NO_ROOM: ConfigError = ConfigError::Invalid("Rozhodnutí o dalším zařízení se už nevejde.");

/// Identity of a proxy client. An address is never a stable identity: DHCP may hand it
/// to another device, so it can only keep a device in the tunnel, never select it.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum DeviceKey {
    /// Verified personal sign-in of a device profile.
    Profile(String),
    /// A loopback connection from the computer running HomeProxy.
    ThisComputer,
    Address(IpAddr),
}

impl DeviceKey {
    pub(crate) fn new(settings: &Settings, verified_username: Option<&str>, peer: IpAddr) -> Self {
        let profile = verified_username.and_then(|username| {
            settings
                .device_profiles
                .iter()
                .find(|profile| profile.username == username)
        });
        match profile {
            Some(profile) => Self::Profile(profile.id.clone()),
            None if peer.is_loopback() => Self::ThisComputer,
            None => Self::Address(peer),
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        if value == "this-computer" {
            return Some(Self::ThisComputer);
        }
        if let Some(id) = value.strip_prefix("profile:") {
            let valid = (1..=64).contains(&id.len())
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
            return valid.then(|| Self::Profile(id.to_owned()));
        }
        let ip = value.strip_prefix("ip:")?.parse::<Ipv4Addr>().ok()?;
        crate::config::is_private_lan_ip(ip).then_some(Self::Address(IpAddr::V4(ip)))
    }
}

impl std::fmt::Display for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Profile(id) => write!(f, "profile:{id}"),
            Self::ThisComputer => f.write_str("this-computer"),
            Self::Address(ip) => write!(f, "ip:{ip}"),
        }
    }
}

/// Whether the owner turned inspection on for this device. Unknown devices are tunnelled.
pub(crate) fn device_is_selected(settings: &Settings, device: &DeviceKey) -> bool {
    match settings.https_device_scope {
        HttpsDeviceScope::AllDevices => true,
        HttpsDeviceScope::SelectedDevices => match device {
            DeviceKey::Profile(id) => settings.https_inspect_profiles.contains(id),
            DeviceKey::ThisComputer => settings.https_inspect_this_computer,
            DeviceKey::Address(_) => false,
        },
    }
}

/// Only a device chosen by name may leave inspection by itself. "All devices" keeps its
/// word, also after an update: the owner is shown the device and decides.
pub(crate) fn moves_by_itself(settings: &Settings) -> bool {
    settings.https_device_scope == HttpsDeviceScope::SelectedDevices
}

/// Without any chosen device, inspection is saved but every connection stays a tunnel.
pub(crate) fn any_device_selected(settings: &Settings) -> bool {
    settings.https_device_scope == HttpsDeviceScope::AllDevices
        || settings.https_inspect_this_computer
        || !settings.https_inspect_profiles.is_empty()
}

/// Only inspection of this computer needs its own trust store changed.
pub(crate) fn needs_local_trust(settings: &Settings) -> bool {
    settings.https_mode == HttpsMode::Inspect
        && (settings.https_device_scope == HttpsDeviceScope::AllDevices
            || settings.https_inspect_this_computer)
}

/// The per-device choice stored beside `settings.json`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DeviceSelection {
    version: u8,
    device_scope: HttpsDeviceScope,
    /// `settings.json` says tunnel, but inspection is on in this version.
    inspection_hidden: bool,
    /// The file with decisions keeps some device in the tunnel, so it must not be missing.
    exceptions: bool,
    this_computer: bool,
    profiles: Vec<String>,
}

impl Default for DeviceSelection {
    fn default() -> Self {
        Self {
            version: FILE_VERSION,
            device_scope: HttpsDeviceScope::SelectedDevices,
            inspection_hidden: false,
            exceptions: false,
            this_computer: false,
            profiles: Vec::new(),
        }
    }
}

impl DeviceSelection {
    pub(crate) fn of(settings: &Settings, exceptions: bool) -> Self {
        Self {
            version: FILE_VERSION,
            device_scope: settings.https_device_scope,
            inspection_hidden: hidden_from_older_versions(settings, exceptions),
            exceptions,
            this_computer: settings.https_inspect_this_computer,
            profiles: settings.https_inspect_profiles.clone(),
        }
    }

    /// A missing file is the normal state of a profile that never chose devices.
    pub(crate) fn load(directory: &Path) -> Result<Self, ConfigError> {
        let Some(bytes) = read_limited(&directory.join(SELECTION_FILE))? else {
            return Ok(Self::default());
        };
        let selection: Self = serde_json::from_slice(&bytes)?;
        if selection.version != FILE_VERSION {
            return Err(ConfigError::Invalid("Neznámá verze nastavení."));
        }
        Ok(selection)
    }

    pub(crate) fn save(&self, directory: &Path) -> Result<(), ConfigError> {
        let bytes = serde_json::to_vec_pretty(self)?;
        crate::config::write_atomic(&directory.join(SELECTION_FILE), &bytes)
    }

    /// Whether the owner made any choice; exceptions are not a part of it.
    pub(crate) fn chooses_nothing(&self) -> bool {
        Self {
            exceptions: false,
            ..self.clone()
        } == Self::default()
    }

    pub(crate) fn has_exceptions(&self) -> bool {
        self.exceptions
    }

    /// Completes settings read from the main file. `inspect` there always means every
    /// device: that is the only meaning older versions can write.
    pub(crate) fn restore_into(self, settings: &mut Settings) {
        // A hand-written main file may already carry the narrower choice; never widen it.
        if settings.https_mode == HttpsMode::Inspect
            && settings.https_device_scope == HttpsDeviceScope::SelectedDevices
        {
            settings.prune_inspected_profiles();
            return;
        }
        settings.https_inspect_this_computer = self.this_computer;
        settings.https_inspect_profiles = self.profiles;
        settings.prune_inspected_profiles();
        if settings.https_mode == HttpsMode::Inspect {
            return;
        }
        settings.https_device_scope = self.device_scope;
        // An older version may have cleared the consent or the domain list meanwhile.
        if self.inspection_hidden
            && settings.https_client_trust_acknowledged
            && (settings.https_inspection_scope == HttpsInspectionScope::AllSupportedHosts
                || !settings.https_inspect_hosts.is_empty())
        {
            settings.https_mode = HttpsMode::Inspect;
        }
    }
}

/// Older versions know only "inspect everyone". A narrower choice, or a device that has to
/// stay in the tunnel, therefore reads as a tunnel for everyone there.
pub(crate) fn hidden_from_older_versions(settings: &Settings, exceptions: bool) -> bool {
    settings.https_mode == HttpsMode::Inspect
        && (exceptions || settings.https_device_scope == HttpsDeviceScope::SelectedDevices)
}

fn read_limited(path: &Path) -> Result<Option<Vec<u8>>, ConfigError> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
    }
    Ok(Some(bytes))
}

/// How a client ended the handshake after it received our certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Rejection {
    /// An explicit TLS alert about the certificate.
    Certificate,
    /// The connection just closed; some systems never send an alert.
    Disconnected,
    /// Not evidence about the certificate, for example a timeout or another protocol.
    Other,
}

impl Rejection {
    pub(crate) fn from_handshake(error: &std::io::Error) -> Self {
        use rustls::AlertDescription::{
            BadCertificate, CertificateUnknown, UnknownCA, UnsupportedCertificate,
        };
        if let Some(rustls::Error::AlertReceived(alert)) = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        {
            return match alert {
                BadCertificate | CertificateUnknown | UnknownCA | UnsupportedCertificate => {
                    Self::Certificate
                }
                _ => Self::Other,
            };
        }
        match error.kind() {
            std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe => Self::Disconnected,
            _ => Self::Other,
        }
    }

    fn score(self) -> u32 {
        match self {
            Self::Certificate => 2,
            Self::Disconnected => 1,
            Self::Other => 0,
        }
    }
}

/// Remembered decision about one device. Sites are never written down.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeviceRecord {
    /// `null` is written out: a missing choice means a damaged record, not "undecided yet".
    #[serde(deserialize_with = "Option::deserialize")]
    choice: Option<DeviceChoice>,
    changed_at: u64,
    trusted_at: u64,
}

impl DeviceRecord {
    /// `None` for a combination this program never writes.
    fn consistent(self) -> Option<Self> {
        let valid = match self.choice {
            Some(DeviceChoice::AutoTunnel | DeviceChoice::Tunnel | DeviceChoice::Inspect) => {
                self.changed_at > 0
            }
            Some(DeviceChoice::Undecided | DeviceChoice::Rejecting) => false,
            None => self.changed_at == 0 && self.trusted_at > 0,
        };
        valid.then_some(self)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DeviceChoice {
    /// HomeProxy moved the device to the tunnel; it does not trust the certificate.
    AutoTunnel,
    /// The owner keeps the device in the tunnel.
    Tunnel,
    /// The owner wants inspection; HomeProxy no longer switches the device by itself.
    Inspect,
    /// Saved decisions could not be read, so devices wait in the tunnel for the owner.
    Undecided,
    /// Still inspected, but it keeps rejecting the certificate; the owner may move it.
    Rejecting,
}

/// Stands for every device without a readable decision.
pub(crate) const UNDECIDED_DEVICES: &str = "all-devices";

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpsDeviceStatus {
    /// `profile:ID`, `ip:ADDRESS`, `this-computer`, or `all-devices` when undecided.
    pub device: String,
    pub choice: DeviceChoice,
    pub changed_unix_ms: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StatusFile {
    version: u8,
    /// Earlier decisions were lost and the owner has not confirmed inspection since.
    undecided: bool,
    devices: BTreeMap<String, DeviceRecord>,
}

#[derive(Clone, Default)]
struct Decisions {
    /// An unreadable file may have held an owner's "keep in the tunnel".
    undecided: bool,
    records: BTreeMap<DeviceKey, DeviceRecord>,
}

impl Decisions {
    fn tunnelled(&self, device: &DeviceKey) -> bool {
        match self.records.get(device).and_then(|record| record.choice) {
            Some(DeviceChoice::Inspect) => false,
            Some(_) => true,
            None => self.undecided,
        }
    }

    fn tunnels_any(&self) -> bool {
        self.undecided || self.records.keys().any(|device| self.tunnelled(device))
    }

    fn choose(&mut self, device: &DeviceKey, choice: DeviceChoice, unix: u64) -> bool {
        self.store(device, |record| {
            record.choice = Some(choice);
            record.changed_at = unix;
        })
    }

    /// Bounded: the least useful record goes first. An owner's choice is never dropped,
    /// because that could turn inspection on; `false` when only such choices are left.
    fn store(&mut self, device: &DeviceKey, update: impl FnOnce(&mut DeviceRecord)) -> bool {
        if !self.records.contains_key(device) && self.records.len() >= MAX_DEVICES {
            let evicted = self
                .records
                .iter()
                .filter(|(_, record)| {
                    matches!(record.choice, None | Some(DeviceChoice::AutoTunnel))
                })
                .min_by_key(|(_, record)| {
                    (
                        record.choice.is_some(),
                        record.changed_at.max(record.trusted_at),
                    )
                })
                .map(|(key, _)| key.clone());
            let Some(key) = evicted else {
                return false;
            };
            self.records.remove(&key);
        }
        update(self.records.entry(device.clone()).or_default());
        true
    }
}

#[derive(Default)]
struct State {
    loaded: bool,
    damaged_file_kept: bool,
    decisions: Decisions,
    /// Differs from the saved one while a decision is not on the disk yet.
    revision: u64,
    saved_revision: u64,
    rejecting: HashMap<DeviceKey, (Instant, u64)>,
    evidence: HashMap<DeviceKey, HashMap<String, (Instant, u32)>>,
    host_exceptions: HashMap<(DeviceKey, String), Instant>,
}

/// Runtime memory shared by every proxy generation of one engine, so saving unrelated
/// settings does not make a device without the certificate fail again.
#[derive(Clone, Default)]
pub(crate) struct InspectionDevices {
    path: Option<PathBuf>,
    state: Arc<Mutex<State>>,
    writer: Arc<Mutex<()>>,
    exceptions: Arc<AtomicBool>,
    /// Wakes inspected connections of a device that has to use the tunnel from now on.
    moved: tokio::sync::watch::Sender<()>,
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |elapsed| elapsed.as_secs().max(1))
}

/// Approximates the registrable domain without a public-suffix list. Merging two sites is
/// safe: it only takes longer to conclude that the whole device lacks the certificate.
fn site(host: &str) -> String {
    let host = normalized_host(host);
    if host.parse::<IpAddr>().is_ok() {
        return host;
    }
    let labels = host.split('.').collect::<Vec<_>>();
    // Short domains such as `ab.zz` are one site; only generic labels make it longer.
    let keep = match labels.as_slice() {
        [.., "co" | "com" | "net" | "org" | "gov" | "edu" | "ac" | "or" | "ne" | "go", top]
            if top.len() == 2 =>
        {
            3
        }
        _ => 2,
    };
    labels[labels.len().saturating_sub(keep)..].join(".")
}

impl InspectionDevices {
    pub(crate) fn new(directory: Option<&Path>) -> Self {
        Self {
            path: directory.map(|directory| directory.join(STATUS_FILE)),
            ..Self::default()
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.loaded {
            state.loaded = true;
            match self.load() {
                Some(decisions) => {
                    state.decisions = decisions;
                    state.damaged_file_kept = true;
                }
                None => {
                    eprintln!("HomeProxy could not read {STATUS_FILE}; devices use tunnels");
                    state.decisions.undecided = true;
                }
            }
            self.exceptions
                .store(state.decisions.tunnels_any(), Ordering::Relaxed);
        }
        state
    }

    /// `None` when saved decisions exist but cannot be read; that never stops the proxy.
    fn load(&self) -> Option<Decisions> {
        let Some(path) = &self.path else {
            return Some(Decisions::default());
        };
        let Some(bytes) = read_limited(path).ok()? else {
            return Some(Decisions::default());
        };
        let file = serde_json::from_slice::<StatusFile>(&bytes).ok()?;
        if file.version != FILE_VERSION || file.devices.len() > MAX_DEVICES {
            return None;
        }
        // One incomplete record may have been an owner's tunnel, so nothing is guessed.
        let records = file
            .devices
            .into_iter()
            .map(|(key, record)| Some((DeviceKey::parse(&key)?, record.consistent()?)))
            .collect::<Option<_>>()?;
        Some(Decisions {
            undecided: file.undecided,
            records,
        })
    }

    /// Set while some device has to stay in the tunnel although others are inspected.
    pub(crate) fn exceptions(&self) -> Arc<AtomicBool> {
        drop(self.state());
        self.exceptions.clone()
    }

    /// A missing file means lost decisions when one of them kept a device in the tunnel.
    pub(crate) fn expect_saved_decisions(&self) {
        let missing = |path: &PathBuf| matches!(path.try_exists(), Ok(false));
        if self.path.as_ref().is_some_and(missing) {
            let mut state = self.state();
            state.decisions.undecided = true;
            self.changed(&mut state);
        }
    }

    fn changed(&self, state: &mut State) {
        state.revision += 1;
        self.exceptions
            .store(state.decisions.tunnels_any(), Ordering::Relaxed);
    }

    /// Writes decisions that are not on the disk yet. Serialized by its own lock, so a slow
    /// disk never blocks new connections and an older state can never replace a newer one.
    pub(crate) fn save_pending(&self) -> Result<(), ConfigError> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let (decisions, revision) = {
            let state = self.state();
            if state.revision == state.saved_revision {
                return Ok(());
            }
            (state.decisions.clone(), state.revision)
        };
        self.write(&decisions)?;
        self.state().saved_revision = revision;
        Ok(())
    }

    /// Applies a change that allows inspection only after it is safely on the disk.
    fn save_first(&self, change: impl Fn(&mut Decisions) -> bool) -> Result<(), ConfigError> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = self.state().decisions.clone();
        if !change(&mut next) {
            return Err(NO_ROOM);
        }
        self.write(&next)?;
        let mut state = self.state();
        change(&mut state.decisions);
        self.changed(&mut state);
        Ok(())
    }

    fn write(&self, decisions: &Decisions) -> Result<(), ConfigError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let bytes = serde_json::to_vec_pretty(&StatusFile {
            version: FILE_VERSION,
            undecided: decisions.undecided,
            devices: decisions
                .records
                .iter()
                .map(|(key, record)| (key.to_string(), *record))
                .collect(),
        })?;
        if !self.state().damaged_file_kept {
            match fs::copy(path, path.with_extension("unreadable.json")) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(error.into())
                }
                // The owner may have removed the damaged file meanwhile.
                _ => {}
            }
        }
        crate::config::write_atomic(path, &bytes)?;
        self.state().damaged_file_kept = true;
        Ok(())
    }

    /// Proxy tasks must not wait for the disk. Engine maintenance repeats a failed write.
    fn persist_in_background(&self) {
        if self.path.is_none() {
            return;
        }
        let devices = self.clone();
        let write = move || {
            if devices.save_pending().is_err() {
                eprintln!("HomeProxy could not save {STATUS_FILE}");
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(write)),
            Err(_) => write(),
        }
    }

    pub(crate) fn should_tunnel(&self, device: &DeviceKey, host: &str) -> bool {
        let now = Instant::now();
        let mut state = self.state();
        if state.decisions.tunnelled(device) {
            return true;
        }
        state
            .host_exceptions
            .retain(|_, expires_at| *expires_at > now);
        state
            .host_exceptions
            .contains_key(&(device.clone(), normalized_host(host)))
    }

    /// Remembers the host for this device and returns whether the whole device moved to
    /// the tunnel because of it. Without `may_move` it is only shown to the owner.
    pub(crate) fn rejected(
        &self,
        device: &DeviceKey,
        host: &str,
        rejection: Rejection,
        may_move: bool,
    ) -> bool {
        let (now, unix) = (Instant::now(), unix_seconds());
        self.rejected_at(device, host, rejection, may_move, now, unix)
    }

    fn rejected_at(
        &self,
        device: &DeviceKey,
        host: &str,
        rejection: Rejection,
        may_move: bool,
        now: Instant,
        unix: u64,
    ) -> bool {
        let mut state = self.state();
        state
            .host_exceptions
            .retain(|_, expires_at| *expires_at > now);
        let key = (device.clone(), normalized_host(host));
        if !state.host_exceptions.contains_key(&key)
            && state.host_exceptions.len() >= MAX_HOST_EXCEPTIONS
        {
            if let Some(oldest) = state
                .host_exceptions
                .iter()
                .min_by_key(|(_, expires_at)| **expires_at)
                .map(|(key, _)| key.clone())
            {
                state.host_exceptions.remove(&oldest);
            }
        }
        state.host_exceptions.insert(key, now + HOST_EXCEPTION_TTL);

        let record = state
            .decisions
            .records
            .get(device)
            .copied()
            .unwrap_or_default();
        let trusted =
            record.trusted_at > 0 && unix.saturating_sub(record.trusted_at) < TRUST_VALID_SECONDS;
        if rejection == Rejection::Other || record.choice.is_some() {
            return false;
        }
        for sites in state.evidence.values_mut() {
            sites.retain(|_, (seen, _)| now.saturating_duration_since(*seen) < REJECTION_WINDOW);
        }
        state.evidence.retain(|_, sites| !sites.is_empty());
        if !state.evidence.contains_key(device) && state.evidence.len() >= MAX_DEVICES {
            return false;
        }
        let sites = state.evidence.entry(device.clone()).or_default();
        let entry = sites.entry(site(host)).or_insert((now, 0));
        *entry = (now, entry.1.max(rejection.score()));
        if sites.values().map(|(_, score)| score).sum::<u32>() < REJECTION_SCORE {
            return false;
        }
        state.evidence.remove(device);
        // An app that verifies no certificates looks like trust too, so the owner sees it.
        if trusted
            || !may_move
            || !state
                .decisions
                .choose(device, DeviceChoice::AutoTunnel, unix)
        {
            state
                .rejecting
                .retain(|_, (seen, _)| now.saturating_duration_since(*seen) < REJECTING_SHOWN);
            if state.rejecting.len() < MAX_DEVICES || state.rejecting.contains_key(device) {
                state.rejecting.insert(device.clone(), (now, unix));
            }
            return false;
        }
        state.rejecting.remove(device);
        self.changed(&mut state);
        drop(state);
        self.moved.send_replace(());
        self.persist_in_background();
        true
    }

    /// An inspected request arrived, so something on the device accepts the certificate.
    pub(crate) fn trusted(&self, device: &DeviceKey) {
        self.trusted_at(device, unix_seconds());
    }

    fn trusted_at(&self, device: &DeviceKey, unix: u64) {
        let mut state = self.state();
        let known = state
            .decisions
            .records
            .get(device)
            .map_or(0, |record| record.trusted_at);
        if known > 0 && unix.saturating_sub(known) < TRUST_REFRESH_SECONDS {
            return;
        }
        if state
            .decisions
            .store(device, |record| record.trusted_at = unix)
        {
            self.changed(&mut state);
            drop(state);
            self.persist_in_background();
        }
    }

    /// The owner's decision wins over anything learned. "Do not read" applies even when it
    /// cannot be saved; inspection starts only after it is saved.
    pub(crate) fn choose(&self, device: &DeviceKey, inspect: bool) -> Result<(), ConfigError> {
        let unix = unix_seconds();
        if inspect {
            self.save_first(|decisions| decisions.choose(device, DeviceChoice::Inspect, unix))?;
        }
        let mut state = self.state();
        if !inspect {
            if !state.decisions.choose(device, DeviceChoice::Tunnel, unix) {
                return Err(NO_ROOM);
            }
            self.changed(&mut state);
        }
        state.evidence.remove(device);
        state.rejecting.remove(device);
        state.host_exceptions.retain(|(key, _), _| key != device);
        drop(state);
        self.moved.send_replace(());
        if inspect {
            Ok(())
        } else {
            self.save_pending()
        }
    }

    /// The owner knows that earlier decisions are gone and wants inspection again.
    pub(crate) fn confirm_undecided(&self) -> Result<(), ConfigError> {
        self.save_first(|decisions| {
            decisions.undecided = false;
            true
        })
    }

    /// Completes when the device has to leave inspection, so an open connection cannot
    /// keep being read after the owner's decision.
    pub(crate) async fn moved_to_tunnel(&self, device: &DeviceKey) {
        let mut moved = self.moved.subscribe();
        while !self.state().decisions.tunnelled(device) {
            if moved.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    /// Choosing a device again is a request to try it again.
    pub(crate) fn selection_changed(&self, previous: &Settings, next: &Settings) {
        let newly = next
            .https_inspect_profiles
            .iter()
            .filter(|id| !previous.https_inspect_profiles.contains(id))
            .map(|id| DeviceKey::Profile(id.clone()))
            .chain(
                (next.https_inspect_this_computer && !previous.https_inspect_this_computer)
                    .then_some(DeviceKey::ThisComputer),
            )
            .collect::<Vec<_>>();
        let mut state = self.state();
        let mut changed = false;
        for device in newly {
            changed |= state.decisions.records.remove(&device).is_some();
            state.evidence.remove(&device);
            state.rejecting.remove(&device);
            state.host_exceptions.retain(|(key, _), _| *key != device);
        }
        if changed {
            self.changed(&mut state);
        }
        drop(state);
        if changed {
            self.persist_in_background();
        }
        self.retain_profiles(next);
    }

    /// Forgets devices whose profile no longer exists.
    fn retain_profiles(&self, settings: &Settings) {
        let ids = settings
            .device_profiles
            .iter()
            .map(|profile| profile.id.as_str())
            .collect::<HashSet<_>>();
        let known = |key: &DeviceKey| match key {
            DeviceKey::Profile(id) => ids.contains(id.as_str()),
            _ => true,
        };
        let mut state = self.state();
        let before = state.decisions.records.len();
        state.decisions.records.retain(|key, _| known(key));
        state.rejecting.retain(|key, _| known(key));
        state.evidence.retain(|key, _| known(key));
        state.host_exceptions.retain(|(key, _), _| known(key));
        let changed = state.decisions.records.len() != before;
        if changed {
            self.changed(&mut state);
        }
        drop(state);
        if changed {
            self.persist_in_background();
        }
    }

    pub(crate) fn statuses(&self) -> Vec<HttpsDeviceStatus> {
        let state = self.state();
        let undecided = state.decisions.undecided.then(|| HttpsDeviceStatus {
            device: UNDECIDED_DEVICES.into(),
            choice: DeviceChoice::Undecided,
            changed_unix_ms: 0,
        });
        let rejecting = state
            .rejecting
            .iter()
            .filter(|(device, (seen, _))| {
                seen.elapsed() < REJECTING_SHOWN && !state.decisions.tunnelled(device)
            })
            .map(|(device, (_, unix))| HttpsDeviceStatus {
                device: device.to_string(),
                choice: DeviceChoice::Rejecting,
                changed_unix_ms: unix.saturating_mul(1000),
            });
        let decided = state.decisions.records.iter().filter_map(|(key, record)| {
            Some(HttpsDeviceStatus {
                device: key.to_string(),
                choice: record.choice?,
                changed_unix_ms: record.changed_at.saturating_mul(1000),
            })
        });
        let mut statuses = decided.chain(rejecting).collect::<Vec<_>>();
        statuses.sort_by(|a, b| a.device.cmp(&b.device));
        undecided.into_iter().chain(statuses).collect()
    }
}

#[cfg(test)]
#[path = "https_devices_tests.rs"]
mod tests;
