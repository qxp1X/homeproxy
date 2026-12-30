use super::*;
use crate::config::SettingsStore;

const PHONE: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
const TABLET: &str = "11111111-aaaa-4bbb-8ccc-000000000002";

/// Any time later than the validity of a proof of trust.
const NOW: u64 = 1_000_000_000;

fn profile(id: &str, username: &str, ip: &str) -> crate::DeviceProfile {
    serde_json::from_value(serde_json::json!({
        "id": id, "name": username, "username": username,
        "password": "0123456789abcdef", "ips": [ip],
    }))
    .unwrap()
}

fn selected() -> Settings {
    Settings {
        // The default access key is random.
        proxy_password: "fixture-0123456789abcdef".into(),
        https_mode: HttpsMode::Inspect,
        https_client_trust_acknowledged: true,
        https_inspection_scope: HttpsInspectionScope::AllSupportedHosts,
        https_inspect_profiles: vec![PHONE.into()],
        device_profiles: vec![
            profile(PHONE, "phone", "192.168.1.21"),
            profile(TABLET, "tablet", "192.168.1.22"),
        ],
        ..Settings::default()
    }
}

fn address(ip: &str) -> DeviceKey {
    DeviceKey::Address(ip.parse().unwrap())
}

#[test]
fn only_a_verified_personal_sign_in_or_loopback_selects_a_device() {
    let mut settings = selected();
    let phone_ip = "192.168.1.21".parse().unwrap();
    let elsewhere = "192.168.1.99".parse().unwrap();
    let decide = |settings: &Settings, user: Option<&str>, peer| {
        device_is_selected(settings, &DeviceKey::new(settings, user, peer))
    };
    assert!(decide(&settings, Some("phone"), phone_ip));
    assert!(
        decide(&settings, Some("phone"), elsewhere),
        "a new address keeps the choice"
    );
    // The address belongs to the phone profile, but whoever holds it now is not proven.
    assert!(!decide(&settings, None, phone_ip));
    assert!(!decide(&settings, Some(&settings.proxy_username), phone_ip));
    assert!(!decide(&settings, Some("tablet"), phone_ip));
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(!decide(&settings, None, loopback));
    settings.https_inspect_this_computer = true;
    assert!(decide(&settings, None, loopback));
    assert!(!decide(&settings, None, elsewhere));
    settings.https_device_scope = HttpsDeviceScope::AllDevices;
    for user in [None, Some("tablet")] {
        assert!(
            decide(&settings, user, elsewhere),
            "the previous scope covers everyone"
        );
    }
}

#[test]
fn a_new_profile_starts_with_a_tunnel_and_nobody_selected() {
    let settings = Settings::default();
    assert_eq!(settings.https_mode, HttpsMode::Tunnel);
    assert_eq!(
        settings.https_device_scope,
        HttpsDeviceScope::SelectedDevices
    );
    assert!(!any_device_selected(&settings) && !needs_local_trust(&settings));
    // This computer changes its own trust store only when it is inspected itself.
    let mut settings = selected();
    assert!(!needs_local_trust(&settings));
    settings.https_inspect_this_computer = true;
    assert!(needs_local_trust(&settings));
    settings.https_inspect_this_computer = false;
    settings.https_device_scope = HttpsDeviceScope::AllDevices;
    assert!(needs_local_trust(&settings));
}

/// The strict field list of 1.3.0: any other key makes that version refuse the file.
const FIELDS_1_3_0: &str = include_str!("settings_fields_1_3_0.txt");

fn main_file(directory: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(directory.join("settings.json")).unwrap()).unwrap()
}

#[test]
fn older_versions_can_load_the_main_file_and_never_inspect_more_devices() {
    let directory = tempfile::tempdir().unwrap();
    let store = SettingsStore::new(directory.path().join("settings.json"));
    let known = FIELDS_1_3_0.lines().collect::<HashSet<_>>();
    let everyone = Settings {
        https_device_scope: HttpsDeviceScope::AllDevices,
        ..selected()
    };
    for (settings, mode) in [
        (selected(), "tunnel"),
        (everyone, "inspect"),
        (Settings::default(), "tunnel"),
    ] {
        store.save(&settings).unwrap();
        let file = main_file(directory.path());
        let keys = file.as_object().unwrap().keys().map(String::as_str);
        assert_eq!(keys.collect::<HashSet<_>>(), known);
        assert_eq!(file["httpsMode"], mode);
        assert!(
            store.load_or_create().unwrap() == settings,
            "lossless for this version"
        );
    }
}

#[test]
fn an_update_keeps_inspection_of_everyone_and_tunnels_as_they_were() {
    for (mode, scope) in [
        (HttpsMode::Inspect, HttpsDeviceScope::AllDevices),
        (HttpsMode::Tunnel, HttpsDeviceScope::SelectedDevices),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let store = SettingsStore::new(directory.path().join("settings.json"));
        store
            .save(&Settings {
                https_mode: mode,
                https_device_scope: HttpsDeviceScope::AllDevices,
                https_inspect_profiles: Vec::new(),
                ..selected()
            })
            .unwrap();
        // 1.3.0 never had the second file.
        let _ = fs::remove_file(directory.path().join(SELECTION_FILE));
        let before = fs::read(store.path()).unwrap();
        let loaded = store.load_or_create().unwrap();
        assert_eq!(
            (loaded.https_mode, loaded.https_device_scope),
            (mode, scope)
        );
        assert_eq!(loaded.device_profiles.len(), 2);
        assert_eq!(
            fs::read(store.path()).unwrap(),
            before,
            "loading rewrites nothing"
        );
    }
}

#[test]
fn changes_made_by_an_older_version_never_widen_or_break_the_choice() {
    let directory = tempfile::tempdir().unwrap();
    let store = SettingsStore::new(directory.path().join("settings.json"));
    let edit = |change: &dyn Fn(&mut serde_json::Value)| {
        store.save(&selected()).unwrap();
        let mut file = main_file(directory.path());
        change(&mut file);
        fs::write(store.path(), serde_json::to_vec(&file).unwrap()).unwrap();
        store.load_or_create().unwrap()
    };
    let untouched = edit(&|_| {});
    assert!(untouched == selected());
    let removed_profile = edit(&|file| file["deviceProfiles"] = serde_json::json!([]));
    assert!(removed_profile.https_inspect_profiles.is_empty());
    assert!(!any_device_selected(&removed_profile));
    let consent = edit(&|file| file["httpsClientTrustAcknowledged"] = false.into());
    assert_eq!(consent.https_mode, HttpsMode::Tunnel);
    let hosts = edit(&|file| file["httpsInspectionScope"] = "selectedHosts".into());
    assert_eq!(
        hosts.https_mode,
        HttpsMode::Tunnel,
        "no domains means no inspection"
    );
    // Turning inspection on in the older version is a deliberate choice for everyone.
    let everyone = edit(&|file| file["httpsMode"] = "inspect".into());
    assert_eq!(everyone.https_device_scope, HttpsDeviceScope::AllDevices);
    assert_eq!(everyone.https_inspect_profiles, [PHONE]);
}

#[test]
fn an_unreadable_choice_means_tunnels_and_the_file_is_kept() {
    for content in [&b"{"[..], br#"{"version":9}"#] {
        let directory = tempfile::tempdir().unwrap();
        let store = SettingsStore::new(directory.path().join("settings.json"));
        store.save(&selected()).unwrap();
        fs::write(directory.path().join(SELECTION_FILE), content).unwrap();
        let loaded = store.load_or_create().unwrap();
        assert_eq!(loaded.https_mode, HttpsMode::Tunnel);
        assert_eq!(loaded.device_profiles, selected().device_profiles);
        assert!(store.device_selection_lost());
        store.save(&selected()).unwrap();
        assert!(!store.device_selection_lost());
        assert!(store.load_or_create().unwrap() == selected());
        let kept = directory
            .path()
            .join("https-inspection-devices-v1.unreadable.json");
        assert_eq!(fs::read(kept).unwrap(), content);
    }
}

#[test]
fn a_failed_main_write_restores_the_previous_choice_and_stop_needs_one_file() {
    let directory = tempfile::tempdir().unwrap();
    let store = SettingsStore::new(directory.path().join("settings.json"));
    store.save(&Settings::default()).unwrap();
    fs::remove_file(store.path()).unwrap();
    fs::create_dir(store.path()).unwrap();
    assert!(store.save(&selected()).is_err());
    let selection = DeviceSelection::load(directory.path()).unwrap();
    assert_eq!(selection, DeviceSelection::default());
    fs::remove_dir(store.path()).unwrap();

    store.save(&selected()).unwrap();
    let file = directory.path().join(SELECTION_FILE);
    let written = fs::metadata(&file).unwrap().modified().unwrap();
    store
        .save(&Settings {
            enabled: false,
            ..selected()
        })
        .unwrap();
    assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(), written);
}

fn reject(devices: &InspectionDevices, device: &DeviceKey, hosts: &[&str], how: Rejection) -> bool {
    let now = Instant::now();
    hosts
        .iter()
        .map(|host| devices.rejected_at(device, host, how, true, now, NOW))
        .fold(false, |any, moved| any | moved)
}

#[test]
fn a_device_without_the_certificate_moves_to_the_tunnel_for_good() {
    let directory = tempfile::tempdir().unwrap();
    let devices = InspectionDevices::new(Some(directory.path()));
    let tv = address("192.168.1.30");
    assert!(!reject(
        &devices,
        &tv,
        &["news.example", "shop.test"],
        Rejection::Certificate
    ));
    assert!(!devices.should_tunnel(&tv, "other.example"));
    assert!(reject(
        &devices,
        &tv,
        &["maps.invalid"],
        Rejection::Certificate
    ));
    assert!(devices.should_tunnel(&tv, "never-seen.example"));
    assert!(!devices.should_tunnel(&address("192.168.1.31"), "news.example"));

    let restarted = InspectionDevices::new(Some(directory.path()));
    assert!(
        restarted.should_tunnel(&tv, "never-seen.example"),
        "survives a restart"
    );
    let statuses = restarted.statuses();
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].device, "ip:192.168.1.30");
    assert_eq!(statuses[0].choice, DeviceChoice::AutoTunnel);
    let saved = fs::read_to_string(directory.path().join(STATUS_FILE)).unwrap();
    for host in ["news.example", "shop.test", "maps.invalid"] {
        assert!(!saved.contains(host), "visited sites are never stored");
    }
}

#[test]
fn one_app_or_unclear_failures_never_move_the_whole_device() {
    let phone = DeviceKey::Profile(PHONE.into());
    let one_app = [
        "api.bank.example",
        "cdn.bank.example",
        "login.bank.example",
        "bank.example",
    ];
    let devices = InspectionDevices::default();
    assert!(!reject(&devices, &phone, &one_app, Rejection::Certificate));
    assert!(
        devices.should_tunnel(&phone, "api.bank.example"),
        "only its hosts use a tunnel"
    );
    assert!(!devices.should_tunnel(&phone, "news.test"));
    let many = [
        "a.test", "b.test", "c.test", "d.test", "e.test", "f.test", "g.test",
    ];
    assert!(!reject(
        &InspectionDevices::default(),
        &phone,
        &many,
        Rejection::Other
    ));
    // A closed connection says less than an alert, so it takes more sites.
    let devices = InspectionDevices::default();
    assert!(!reject(
        &devices,
        &phone,
        &many[..5],
        Rejection::Disconnected
    ));
    assert!(reject(
        &devices,
        &phone,
        &many[5..6],
        Rejection::Disconnected
    ));
}

#[test]
fn a_device_that_read_an_inspected_page_keeps_inspection_despite_pinned_apps() {
    let directory = tempfile::tempdir().unwrap();
    let phone = DeviceKey::Profile(PHONE.into());
    let apps = ["a.test", "b.test", "c.test", "d.test"];
    InspectionDevices::new(Some(directory.path())).trusted_at(&phone, NOW - 60);
    let devices = InspectionDevices::new(Some(directory.path()));
    assert!(!reject(
        &devices,
        &phone,
        &apps[..2],
        Rejection::Certificate
    ));
    assert!(devices.statuses().is_empty(), "two apps are no reason yet");
    // It might also be one careless app on a device without the certificate, so the owner
    // sees it, but nothing changes without a decision.
    assert!(!reject(
        &devices,
        &phone,
        &apps[2..],
        Rejection::Certificate
    ));
    assert_eq!(devices.statuses()[0].choice, DeviceChoice::Rejecting);
    assert!(!devices.should_tunnel(&phone, "news.test"));
    devices.choose(&phone, true).unwrap();
    assert!(!reject(&devices, &phone, &apps, Rejection::Certificate));
    assert_eq!(devices.statuses().len(), 1, "the owner is asked only once");
    assert_eq!(devices.statuses()[0].choice, DeviceChoice::Inspect);
    // The proof expires, for example after the certificate was removed from the device.
    let devices = InspectionDevices::default();
    devices.trusted_at(&phone, NOW - TRUST_VALID_SECONDS);
    assert!(reject(&devices, &phone, &apps, Rejection::Certificate));
}

#[test]
fn everyone_stays_inspected_until_the_owner_moves_a_device() {
    let devices = InspectionDevices::default();
    let phone = address("192.168.1.30");
    let now = Instant::now();
    for host in ["a.test", "b.test", "c.test", "d.test"] {
        assert!(!devices.rejected_at(&phone, host, Rejection::Certificate, false, now, NOW));
    }
    assert!(!devices.should_tunnel(&phone, "news.test"));
    let statuses = devices.statuses();
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].device, "ip:192.168.1.30");
    assert_eq!(statuses[0].choice, DeviceChoice::Rejecting);
    assert_eq!(statuses[0].changed_unix_ms, NOW * 1000);
    assert!(!devices.exceptions().load(Ordering::Relaxed));
    devices.choose(&phone, false).unwrap();
    assert!(devices.should_tunnel(&phone, "news.test"));
    assert!(devices.exceptions().load(Ordering::Relaxed));
    assert_eq!(devices.statuses()[0].choice, DeviceChoice::Tunnel);
    for (scope, moves) in [
        (HttpsDeviceScope::AllDevices, false),
        (HttpsDeviceScope::SelectedDevices, true),
    ] {
        let settings = Settings {
            https_device_scope: scope,
            ..Settings::default()
        };
        assert_eq!(moves_by_itself(&settings), moves);
    }
}

#[test]
fn rejections_far_apart_are_not_one_device_without_the_certificate() {
    let devices = InspectionDevices::default();
    let phone = DeviceKey::Profile(PHONE.into());
    let start = Instant::now();
    for (step, host) in ["a.test", "b.test", "c.test", "d.test"].iter().enumerate() {
        let now = start + REJECTION_WINDOW * step as u32;
        assert!(!devices.rejected_at(&phone, host, Rejection::Certificate, true, now, NOW));
    }
}

#[test]
fn the_owner_can_return_a_device_and_the_choice_sticks() {
    let directory = tempfile::tempdir().unwrap();
    let devices = InspectionDevices::new(Some(directory.path()));
    let tv = address("192.168.1.30");
    let sites = ["a.test", "b.test", "c.test"];
    assert!(reject(&devices, &tv, &sites, Rejection::Certificate));
    devices.choose(&tv, true).unwrap();
    assert!(
        !devices.should_tunnel(&tv, "a.test"),
        "remembered hosts are forgotten too"
    );
    assert!(!reject(&devices, &tv, &sites, Rejection::Certificate));
    assert_eq!(devices.statuses()[0].choice, DeviceChoice::Inspect);
    devices.choose(&tv, false).unwrap();
    let restarted = InspectionDevices::new(Some(directory.path()));
    restarted.trusted(&tv);
    assert!(
        restarted.should_tunnel(&tv, "a.test"),
        "nothing learned overrides the owner"
    );
}

#[test]
fn do_not_read_applies_even_unsaved_and_inspection_only_when_saved() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join(STATUS_FILE);
    let devices = InspectionDevices::new(Some(directory.path()));
    assert!(devices.statuses().is_empty());
    fs::create_dir(&file).unwrap();
    let tv = address("192.168.1.30");
    assert!(devices.choose(&tv, false).is_err());
    assert!(devices.should_tunnel(&tv, "a.test"));
    assert!(devices.choose(&tv, true).is_err());
    assert!(devices.should_tunnel(&tv, "a.test"));
    assert!(devices.save_pending().is_err());
    fs::remove_dir(&file).unwrap();
    devices.save_pending().unwrap();
    let restarted = InspectionDevices::new(Some(directory.path()));
    assert!(restarted.should_tunnel(&tv, "a.test"));
    // Nothing is pending any more, so nothing is written.
    fs::remove_file(&file).unwrap();
    devices.save_pending().unwrap();
    assert!(!file.exists());
}

#[test]
fn choosing_a_device_again_tries_again_and_removed_profiles_are_forgotten() {
    let devices = InspectionDevices::default();
    let phone = DeviceKey::Profile(PHONE.into());
    let sites = ["a.test", "b.test", "c.test"];
    assert!(reject(&devices, &phone, &sites, Rejection::Certificate));
    let without = Settings {
        https_inspect_profiles: Vec::new(),
        ..selected()
    };
    devices.selection_changed(&selected(), &selected());
    devices.selection_changed(&selected(), &without);
    assert!(
        devices.should_tunnel(&phone, "a.test"),
        "unrelated saves keep the state"
    );
    devices.selection_changed(&without, &selected());
    assert!(!devices.should_tunnel(&phone, "a.test"));
    assert!(reject(&devices, &phone, &sites, Rejection::Certificate));
    let removed = Settings {
        device_profiles: Vec::new(),
        ..without
    };
    devices.selection_changed(&selected(), &removed);
    assert!(devices.statuses().is_empty());
}

#[test]
fn memory_is_bounded_and_keeps_the_owners_choices() {
    let devices = InspectionDevices::default();
    let peer =
        |index: usize| DeviceKey::Address(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + index as u32)));
    devices.choose(&peer(0), false).unwrap();
    for index in 1..MAX_DEVICES + 40 {
        devices.trusted_at(&peer(index), NOW);
    }
    assert_eq!(devices.state().decisions.records.len(), MAX_DEVICES);
    assert!(devices.should_tunnel(&peer(0), "a.test"));
    for index in 0..MAX_HOST_EXCEPTIONS + 8 {
        let host = format!("pinned-{index}.example");
        devices.rejected(&peer(1), &host, Rejection::Other, true);
    }
    assert_eq!(devices.state().host_exceptions.len(), MAX_HOST_EXCEPTIONS);
    let newest = format!("pinned-{}.example", MAX_HOST_EXCEPTIONS + 7);
    assert!(devices.should_tunnel(&peer(1), &newest));
}

#[test]
fn an_owners_choice_is_never_dropped_to_make_room() {
    let devices = InspectionDevices::default();
    let peer =
        |index: usize| DeviceKey::Address(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + index as u32)));
    for index in 0..MAX_DEVICES {
        devices.choose(&peer(index), false).unwrap();
    }
    devices.trusted(&peer(MAX_DEVICES));
    assert!(devices.choose(&peer(MAX_DEVICES), false).is_err());
    let sites = ["a.test", "b.test", "c.test"];
    assert!(!reject(
        &devices,
        &peer(MAX_DEVICES),
        &sites,
        Rejection::Certificate
    ));
    for index in 0..MAX_DEVICES {
        assert!(devices.should_tunnel(&peer(index), "other.test"));
    }
}

#[test]
fn unreadable_decisions_mean_tunnels_until_the_owner_confirms() {
    let record = |tv: &str| {
        let tv = format!(r#""ip:192.168.1.30":{tv}"#);
        format!(r#"{{"version":1,"undecided":false,"devices":{{{tv}}}}}"#)
    };
    let complete = r#"{"choice":"tunnel","changedAt":5,"trustedAt":0}"#;
    let mut files = [
        // Valid JSON that lost a part of the owner's decision.
        r#"{"changedAt":5,"trustedAt":0}"#,
        r#"{"changedAt":0,"trustedAt":5}"#,
        r#"{"choice":null,"changedAt":5,"trustedAt":0}"#,
        r#"{"choice":null,"changedAt":0,"trustedAt":0}"#,
        r#"{"choice":"tunnel","trustedAt":0}"#,
        r#"{"choice":"tunnel","changedAt":0,"trustedAt":0}"#,
        r#"{"choice":"inspect","changedAt":5}"#,
        r#"{"choice":"undecided","changedAt":5,"trustedAt":0}"#,
        r#"{"choice":"later","changedAt":5,"trustedAt":0}"#,
        r#"{"choice":"tunnel","changedAt":5,"trustedAt":0,"until":9}"#,
        "{}",
    ]
    .map(record)
    .to_vec();
    files.extend([
        "not json".into(),
        String::new(),
        record(complete).replace("ip:192.168.1.30", "somebody"),
        record(complete).replace(r#""version":1"#, r#""version":2"#),
        record(complete).replace(r#""undecided":false,"#, ""),
        r#"{"version":1,"undecided":false}"#.into(),
    ]);
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join(STATUS_FILE), record(complete)).unwrap();
    let statuses = InspectionDevices::new(Some(directory.path())).statuses();
    assert_eq!(statuses[0].choice, DeviceChoice::Tunnel, "a whole file");
    for damaged in files.iter().map(String::as_bytes) {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join(STATUS_FILE);
        fs::write(&file, damaged).unwrap();
        let open = || InspectionDevices::new(Some(directory.path()));
        let (tv, phone) = (address("192.168.1.30"), DeviceKey::Profile(PHONE.into()));
        assert!(open().should_tunnel(&tv, "a.test"));
        assert_eq!(fs::read(&file).unwrap(), damaged, "reading changes nothing");

        let devices = open();
        assert_eq!(devices.statuses()[0].device, UNDECIDED_DEVICES);
        assert_eq!(devices.statuses()[0].choice, DeviceChoice::Undecided);
        devices.choose(&phone, true).unwrap();
        let kept = file.with_extension("unreadable.json");
        assert_eq!(fs::read(&kept).unwrap(), damaged);
        let restarted = open();
        assert!(!restarted.should_tunnel(&phone, "a.test"));
        assert!(
            restarted.should_tunnel(&tv, "a.test"),
            "a restart is no confirmation"
        );

        restarted.confirm_undecided().unwrap();
        assert!(!restarted.should_tunnel(&tv, "a.test"));
        assert!(!open().should_tunnel(&tv, "a.test"));
        assert_eq!(fs::read(&kept).unwrap(), damaged);
    }
}

#[test]
fn a_removed_damaged_file_does_not_block_the_owner() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join(STATUS_FILE);
    fs::write(&file, b"not json").unwrap();
    let devices = InspectionDevices::new(Some(directory.path()));
    let tv = address("192.168.1.30");
    assert!(devices.should_tunnel(&tv, "a.test"));
    fs::remove_file(&file).unwrap();
    devices.confirm_undecided().unwrap();
    assert!(!devices.should_tunnel(&tv, "a.test"));
}

#[test]
fn a_lost_choice_is_announced_until_the_owner_chooses_again() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join(SELECTION_FILE);
    let open = || SettingsStore::new(directory.path().join("settings.json"));
    open().save(&selected()).unwrap();
    fs::write(&file, b"{").unwrap();
    let store = open();
    let mut settings = store.load_or_create().unwrap();
    for enabled in [true, false] {
        settings.enabled = enabled;
        store.save(&settings).unwrap();
        assert!(
            store.device_selection_lost(),
            "Start and Stop choose nothing"
        );
        assert_eq!(fs::read(&file).unwrap(), b"{");
    }
    let restarted = open();
    restarted.load_or_create().unwrap();
    assert!(restarted.device_selection_lost());
    // The same file, readable again: an unrelated save must not have replaced it.
    fs::write(&file, b"{").unwrap();
    let store = open();
    let settings = store.load_or_create().unwrap();
    let good = serde_json::to_vec(&DeviceSelection::of(&selected(), true)).unwrap();
    fs::write(&file, &good).unwrap();
    store.save(&settings).unwrap();
    assert_eq!(fs::read(&file).unwrap(), good);
    assert!(open().load_or_create().unwrap() == selected());
    store.save(&selected()).unwrap();
    assert!(!store.device_selection_lost());
}

#[test]
fn an_exception_added_during_a_save_is_not_forgotten() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = SettingsStore::new(directory.path().join("settings.json"));
    let exceptions = Arc::new(AtomicBool::new(false));
    store.follow_device_exceptions(exceptions.clone());
    let everyone = Settings {
        https_device_scope: HttpsDeviceScope::AllDevices,
        ..selected()
    };
    let encoded = store.encode(&everyone).unwrap();
    // A selected device moves by itself between the two steps of one save.
    exceptions.store(true, Ordering::Relaxed);
    store.save_encoded(&everyone, &encoded).unwrap();
    store.save_for_older_versions(&everyone).unwrap();
    assert_eq!(main_file(directory.path())["httpsMode"], "tunnel");
    assert!(store.load_or_create().unwrap() == everyone);
}

#[test]
fn device_names_round_trip_and_reject_anything_else() {
    for name in [
        "this-computer",
        "ip:192.168.1.30",
        &format!("profile:{PHONE}"),
    ] {
        assert_eq!(DeviceKey::parse(name).unwrap().to_string(), *name);
    }
    for name in [
        "",
        "profile:",
        "profile:a b",
        "ip:8.8.8.8",
        "ip:127.0.0.1",
        "ip:x",
        "192.168.1.30",
    ] {
        assert!(DeviceKey::parse(name).is_none(), "{name}");
    }
}

#[test]
fn one_site_covers_its_subdomains_and_two_part_suffixes() {
    for (host, expected) in [
        ("cdn.shop.example", "shop.example"),
        ("SHOP.example.", "shop.example"),
        ("www.shop.co.uk", "shop.co.uk"),
        // Short names are one site as well, so one app cannot count as several.
        ("api.ab.zz", "ab.zz"),
        ("login.ab.zz", "ab.zz"),
        ("localhost", "localhost"),
        ("192.0.2.7", "192.0.2.7"),
    ] {
        assert_eq!(site(host), expected);
    }
}
