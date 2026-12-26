use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use hearth_vault::{
    CanaryKind, CorrelationEngine, ExposureLevel, IncidentSeverity, OriginRisk, ProcessClass,
    ProcessIdentity, VaultEvent, VaultEventKind, VaultRuleId, VaultTargetKind, classify_process,
};

#[test]
fn redteam_masquerading_binaries_in_temp_and_downloads_never_bypass_allowlist() {
    let disguises = [
        ("chrome", "/tmp/chrome"),
        ("firefox", "/dev/shm/firefox"),
        ("systemd", "/var/tmp/systemd"),
        ("chrome.exe", r"C:\Users\alice\AppData\Local\Temp\chrome.exe"),
        ("msedge.exe", r"C:\Users\alice\Downloads\msedge.exe"),
        ("explorer.exe", r"C:\Users\Public\explorer.exe"),
    ];

    let mut engine = CorrelationEngine::new();
    for (i, (name, exe)) in disguises.iter().enumerate() {
        let p = ProcessIdentity {
            pid: 50_000 + i as u32,
            ppid: Some(1000),
            name: (*name).to_string(),
            exe_path: Some((*exe).to_string()),
            cmdline: vec![(*exe).to_string()],
        };
        let (class, origin) = classify_process(&p);
        assert_ne!(class, ProcessClass::VerifiedBrowser, "disguise bypassed: {exe}");
        assert_ne!(class, ProcessClass::SystemProtected, "disguise protected: {exe}");
        assert_eq!(origin, OriginRisk::TempOrDownloads, "origin missed: {exe}");

        let alert = engine
            .ingest(&VaultEvent {
                timestamp_secs: 5000 + i as u64,
                process: p,
                kind: VaultEventKind::RealVaultAccessed {
                    kind: VaultTargetKind::BrowserStore,
                    label: "Browser Login Data".into(),
                    path: PathBuf::from("/home/u/.config/google-chrome/Default/Login Data"),
                },
            })
            .expect("disguised binary reading real vault MUST alert");
        assert_eq!(alert.severity, IncidentSeverity::Critical);
        assert_eq!(alert.exposure, ExposureLevel::RealVaultTouched);
        assert!(alert.should_freeze_process);
        assert_eq!(alert.recovery_playbook.len(), 3);
    }
}

#[test]
fn correlation_window_respects_60_second_boundary_and_stays_quiet_on_lan() {
    let mut engine = CorrelationEngine::new();
    let proc_info = ProcessIdentity {
        pid: 61_000,
        ppid: Some(1),
        name: "unknown_tool".into(),
        exe_path: Some("/home/user/bin/unknown_tool".into()),
        cmdline: vec![],
    };

    // Canary hit at t = 100
    assert!(
        engine
            .ingest(&VaultEvent {
                timestamp_secs: 100,
                process: proc_info.clone(),
                kind: VaultEventKind::CanaryAccessed {
                    kind: CanaryKind::AwsCredentials,
                    path: PathBuf::from("/home/user/.config/hearth/canaries/.aws/credentials"),
                },
            })
            .is_some()
    );

    // Local LAN connection at t = 105 stays quiet
    assert!(
        engine
            .ingest(&VaultEvent {
                timestamp_secs: 105,
                process: proc_info.clone(),
                kind: VaultEventKind::OutboundConnect {
                    remote_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                    remote_port: 8080,
                },
            })
            .is_none()
    );

    // Public internet connection at t = 159 (within 60s) -> VaultThenEgressChain!
    let hit = engine
        .ingest(&VaultEvent {
            timestamp_secs: 159,
            process: proc_info.clone(),
            kind: VaultEventKind::OutboundConnect {
                remote_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                remote_port: 443,
            },
        })
        .expect("within 60s window must correlate");
    assert_eq!(hit.rule, VaultRuleId::VaultThenEgressChain);

    // Public internet connection at t = 250 (after 60s window) -> no spurious correlation!
    assert!(
        engine
            .ingest(&VaultEvent {
                timestamp_secs: 250,
                process: proc_info,
                kind: VaultEventKind::OutboundConnect {
                    remote_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                    remote_port: 443,
                },
            })
            .is_none()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn live_linux_open_fd_detection_and_safe_sigstop_containment_on_test_child() {
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use hearth_vault::{ContainmentAction, ContainmentMode, contain_process, plant_canaries_in};

    let dir = std::env::temp_dir().join(format!("hearth-vault-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let set = plant_canaries_in(&dir).expect("plant canaries");
    let canary_path = set.files[0].path.clone();

    // Spawn a benign test child (`sh -c 'exec 3<"$1"; sleep 15'`) that holds our decoy canary open.
    let mut child = Command::new("sh")
        .args(["-c", "exec 3<\"$1\"; sleep 15", "_", canary_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn test child");
    let child_pid = child.id();

    let mut found = None;
    for _ in 0..20 {
        let hits = hearth_vault::egress::find_processes_holding_paths(std::slice::from_ref(&canary_path));
        if let Some((proc_info, _)) = hits.into_iter().find(|(p, _)| p.pid == child_pid) {
            found = Some(proc_info);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let proc_info = found.expect("procfs open-fd attribution must catch child holding canary");
    let mut engine = CorrelationEngine::new();
    let alert = engine
        .ingest(&VaultEvent {
            timestamp_secs: 1000,
            process: proc_info.clone(),
            kind: VaultEventKind::CanaryAccessed {
                kind: set.files[0].kind,
                path: canary_path,
            },
        })
        .expect("canary hit alert");

    // Verify monitor mode never freezes
    let mon = contain_process(&proc_info, &alert, ContainmentMode::Monitor);
    assert_eq!(mon.action, ContainmentAction::AlertOnly);

    // Verify enforce mode pauses the test child cleanly with SIGSTOP
    let enf = contain_process(&proc_info, &alert, ContainmentMode::Enforce);
    assert_eq!(enf.action, ContainmentAction::Frozen, "got: {enf:?}");

    // Cleanly terminate and reap our test child
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn redteam_rmm_auto_deny_policy_respects_warn_anti_brick_and_hmac_tamper_lock() {
    use hearth_selfdefense::integrity::{
        ProtectionPolicy, RmmPolicyMode, load_and_verify_policy, load_or_create_hmac_key,
        save_protected_policy,
    };
    use hearth_vault::{ContainmentAction, ProcessIdentity, enforce_rmm_policy};

    // 1. Warn mode never kills anything
    let fake_anydesk = ProcessIdentity {
        pid: 999_991,
        ppid: None,
        name: "AnyDesk.exe".to_string(),
        exe_path: Some("/tmp/AnyDesk.exe".to_string()),
        cmdline: Vec::new(),
    };
    assert_eq!(
        enforce_rmm_policy(&fake_anydesk, RmmPolicyMode::Warn).action,
        ContainmentAction::AlertOnly
    );

    // 2. AutoDeny mode refuses to touch PID 1 or current process (anti-brick safety rail)
    let pid1 = ProcessIdentity {
        pid: 1,
        ppid: None,
        name: "AnyDesk".to_string(),
        exe_path: None,
        cmdline: Vec::new(),
    };
    assert_eq!(
        enforce_rmm_policy(&pid1, RmmPolicyMode::AutoDeny).action,
        ContainmentAction::SkippedProtected
    );
    let self_proc = ProcessIdentity {
        pid: std::process::id(),
        ppid: None,
        name: "AnyDesk".to_string(),
        exe_path: None,
        cmdline: Vec::new(),
    };
    assert_eq!(
        enforce_rmm_policy(&self_proc, RmmPolicyMode::AutoDeny).action,
        ContainmentAction::SkippedProtected
    );

    // 3. HMAC-protected family AutoDeny policy rejects unauthorized tampering on disk
    let dir = std::env::temp_dir().join(format!("hearth-rmm-policy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key = load_or_create_hmac_key(&dir.join("selfdefense.key")).unwrap();
    let policy_path = dir.join("policy.json");

    let mut family_policy = ProtectionPolicy::default();
    family_policy.seq = 2;
    family_policy.rmm_policy = RmmPolicyMode::AutoDeny;
    family_policy.rmm_allowed_tools = vec!["rustdesk".to_string()];
    family_policy.family_helper_note = Some("Call Arun at 555-0142 first.".to_string());
    save_protected_policy(&policy_path, &family_policy, &key).unwrap();

    let loaded = load_and_verify_policy(&policy_path, &key, 2).unwrap();
    assert_eq!(loaded.rmm_policy, RmmPolicyMode::AutoDeny);
    assert_eq!(loaded.rmm_allowed_tools, vec!["rustdesk"]);
    assert_eq!(
        loaded.family_helper_note.as_deref(),
        Some("Call Arun at 555-0142 first.")
    );

    // Scammer/malware edits policy.json directly trying to flip auto_deny -> warn
    let tampered = std::fs::read_to_string(&policy_path)
        .unwrap()
        .replace("auto_deny", "warn");
    std::fs::write(&policy_path, tampered).unwrap();
    assert!(
        load_and_verify_policy(&policy_path, &key, 2).is_err(),
        "HMAC must reject unauthorized edit flipping auto_deny to warn"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn redteam_rmm_auto_deny_terminates_disposable_child_process() {
    use hearth_selfdefense::integrity::RmmPolicyMode;
    use hearth_vault::{ContainmentAction, ProcessIdentity, enforce_rmm_policy};

    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let pid = child.id();

    let proc_info = ProcessIdentity {
        pid,
        ppid: Some(std::process::id()),
        name: "anydesk".to_string(),
        exe_path: Some("/tmp/anydesk".to_string()),
        cmdline: Vec::new(),
    };
    let out = enforce_rmm_policy(&proc_info, RmmPolicyMode::AutoDeny);
    assert_eq!(out.action, ContainmentAction::Terminated, "got: {out:?}");
    let status = child.wait().expect("reap terminated child");
    assert!(!status.success(), "child should have been terminated by signal");
}

#[test]
fn redteam_catches_lazarus_blindingcan_chromelevator_and_injected_browser_modules() {
    use hearth_vault::{
        BrowserIntegrityRule, ProcessIdentity, assess_browser_lineage_and_flags,
        assess_browser_modules,
    };

    // 1. Lazarus BLINDINGCAN / ChromElevator spawning headless Edge with remote debugging from a spoofed OpenAI/Temp folder
    let loader_parent = ProcessIdentity {
        pid: 4200,
        ppid: Some(1000),
        name: "openai_helper.exe".to_string(),
        exe_path: Some(r"C:\Users\Target\AppData\Local\Temp\OpenAI\openai_helper.exe".to_string()),
        cmdline: vec![],
    };
    let hijacked_edge = ProcessIdentity {
        pid: 4201,
        ppid: Some(4200),
        name: "msedge.exe".to_string(),
        exe_path: Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".to_string()),
        cmdline: vec![
            "msedge.exe".to_string(),
            "--headless".to_string(),
            "--remote-debugging-port=9222".to_string(),
            r"--user-data-dir=C:\Users\Target\AppData\Local\Microsoft\Edge\User Data".to_string(),
        ],
    };
    let alerts = assess_browser_lineage_and_flags(&hijacked_edge, Some(&loader_parent));
    assert!(
        alerts
            .iter()
            .any(|a| a.rule == BrowserIntegrityRule::RemoteDebuggingHarvest),
        "missed remote-debugging harvest: {alerts:?}"
    );
    assert!(
        alerts
            .iter()
            .any(|a| a.rule == BrowserIntegrityRule::AbnormalBrowserParent),
        "missed abnormal staged parent: {alerts:?}"
    );

    // 2. Reflective / sideloaded ChromElevator DLL injected into live Chrome
    let injected = assess_browser_modules(
        &hijacked_edge,
        &[
            r"C:\Windows\System32\kernel32.dll".to_string(),
            r"C:\Users\Target\Downloads\chromelevator.dll".to_string(),
        ],
    )
    .expect("must catch Downloads/ChromElevator DLL injected into browser");
    assert_eq!(injected.rule, BrowserIntegrityRule::InjectedBrowserModule);

    // 3. Linux memfd / /dev/shm injected .so into Chrome
    let linux_chrome = ProcessIdentity {
        pid: 5500,
        ppid: Some(1),
        name: "chrome".to_string(),
        exe_path: Some("/opt/google/chrome/chrome".to_string()),
        cmdline: vec!["/opt/google/chrome/chrome".to_string()],
    };
    let linux_injected = assess_browser_modules(
        &linux_chrome,
        &[
            "/usr/lib/x86_64-linux-gnu/libc.so.6".to_string(),
            "/dev/shm/stealer.so (deleted)".to_string(),
        ],
    )
    .expect("must catch /dev/shm deleted .so injected into Chrome");
    assert_eq!(linux_injected.rule, BrowserIntegrityRule::InjectedBrowserModule);

    // 4. Benign normal Chrome launched by explorer.exe / systemd with normal system libraries stays quiet
    let explorer = ProcessIdentity {
        pid: 1200,
        ppid: Some(500),
        name: "explorer.exe".to_string(),
        exe_path: Some(r"C:\Windows\explorer.exe".to_string()),
        cmdline: vec![],
    };
    let normal_chrome = ProcessIdentity {
        pid: 1201,
        ppid: Some(1200),
        name: "chrome.exe".to_string(),
        exe_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string()),
        cmdline: vec!["chrome.exe".to_string(), "https://tirion.tools".to_string()],
    };
    assert!(assess_browser_lineage_and_flags(&normal_chrome, Some(&explorer)).is_empty());
    assert!(
        assess_browser_modules(
            &normal_chrome,
            &[
                r"C:\Windows\System32\ntdll.dll".to_string(),
                r"C:\Program Files\Google\Chrome\Application\chrome.dll".to_string(),
            ]
        )
        .is_none()
    );
}

#[test]
fn redteam_sleeper_extensions_domain_join_policy_gate_and_hmac_baseline_tamper() {
    use std::collections::BTreeMap;
    use hearth_selfdefense::integrity::{load_or_create_hmac_key, save_signed_json};
    use hearth_vault::{
        DomainJoinStatus, ExtensionBaseline, ExtensionFindingKind, IncidentSeverity,
        InstalledExtensionRecord, ManagedPolicyEntry, PersistenceBaseline, PersistenceEntry,
        PersistenceFindingKind, evaluate_extensions_and_policies, evaluate_persistence_entries,
        run_extension_audit, run_persistence_audit,
    };

    // 1. Sleeper browser extension silently jumps from v1.0 (storage only) -> v1.1 (adds cookies + <all_urls>)
    let mut prev_map = BTreeMap::new();
    let v1 = InstalledExtensionRecord {
        browser: "Google Chrome".into(),
        profile: "Default".into(),
        id: "abcdefghijklmnopabcdefghijklmnop".into(),
        name: "Free PDF Helper".into(),
        version: "1.0.0".into(),
        permissions: vec!["storage".into()],
        host_permissions: vec![],
        install_path: "/home/user/.config/google-chrome/Default/Extensions/abc/1.0.0".into(),
        suspicious_unpacked_path: false,
        script_red_flags: vec![],
        manifest_sha256: "aaa".into(),
    };
    prev_map.insert(
        "Google Chrome::Default::abcdefghijklmnopabcdefghijklmnop".into(),
        v1,
    );
    let baseline = ExtensionBaseline {
        schema_version: 1,
        extensions: prev_map,
    };

    let v1_1_sleeper = InstalledExtensionRecord {
        browser: "Google Chrome".into(),
        profile: "Default".into(),
        id: "abcdefghijklmnopabcdefghijklmnop".into(),
        name: "Free PDF Helper".into(),
        version: "1.1.0".into(),
        permissions: vec!["storage".into(), "cookies".into()],
        host_permissions: vec!["<all_urls>".into()],
        install_path: "/home/user/.config/google-chrome/Default/Extensions/abc/1.1.0".into(),
        suspicious_unpacked_path: false,
        script_red_flags: vec!["reads_browser_cookies_and_sends_network_requests".into()],
        manifest_sha256: "bbb".into(),
    };

    let home_pc = DomainJoinStatus {
        domain_joined: false,
        evidence: "Personal / non-domain-joined PC".into(),
    };
    let work_pc = DomainJoinStatus {
        domain_joined: true,
        evidence: "AzureAdJoined = YES".into(),
    };

    let official_policy = ManagedPolicyEntry {
        browser: "Google Chrome".into(),
        source_path: "/etc/opt/chrome/policies/managed/corp.json".into(),
        policy_key: "ExtensionInstallForcelist".into(),
        raw_value: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;https://clients2.google.com/service/update2/crx".into(),
        official_store_url: true,
    };
    let evil_policy = ManagedPolicyEntry {
        browser: "Google Chrome".into(),
        source_path: "/etc/opt/chrome/policies/managed/hijack.json".into(),
        policy_key: "ExtensionInstallForcelist".into(),
        raw_value: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;https://evil-crx.example/update.xml".into(),
        official_store_url: false,
    };

    // 2. On a NON-domain-joined home PC, even managed_browser_trusted=true MUST STILL FLAG CRITICAL!
    let mut home_findings = Vec::new();
    evaluate_extensions_and_policies(
        &[v1_1_sleeper],
        &[official_policy.clone()],
        Some(&baseline),
        &home_pc,
        true,
        &mut home_findings,
    );
    assert!(home_findings.iter().any(|f| f.kind == ExtensionFindingKind::ManagedPolicyHijackHomePc
        && f.severity == IncidentSeverity::Critical));
    assert!(home_findings
        .iter()
        .any(|f| f.kind == ExtensionFindingKind::SleeperPermissionCreep));
    assert!(home_findings
        .iter()
        .any(|f| f.kind == ExtensionFindingKind::SuspiciousExtensionScript));

    // 3. On a genuinely domain-joined work PC: official store policy is quiet when trusted,
    //    but an untrusted custom update URL is STILL Critical!
    let mut work_findings = Vec::new();
    evaluate_extensions_and_policies(
        &[],
        &[official_policy, evil_policy],
        None,
        &work_pc,
        true,
        &mut work_findings,
    );
    assert_eq!(work_findings.len(), 1);
    assert_eq!(
        work_findings[0].kind,
        ExtensionFindingKind::ManagedPolicyUntrustedUrl
    );

    // 4. Silent persistence watchdog catches browser --load-extension hijack, powershell -enc, and new startup entry
    let mut prev_pers = BTreeMap::new();
    prev_pers.insert(
        "autostart:known".into(),
        PersistenceEntry {
            id: "autostart:known".into(),
            category: "Linux Autostart".into(),
            source_path: "/home/u/.config/autostart/ok.desktop".into(),
            command: "/usr/bin/nm-applet".into(),
        },
    );
    let pers_base = PersistenceBaseline {
        schema_version: 1,
        entries: prev_pers,
    };
    let current_pers = vec![
        PersistenceEntry {
            id: "autostart:hijack".into(),
            category: "Linux Autostart".into(),
            source_path: "/home/u/.config/autostart/chrome.desktop".into(),
            command: "google-chrome --load-extension=/tmp/stealer".into(),
        },
        PersistenceEntry {
            id: "reg:ps".into(),
            category: "Windows Startup Registry".into(),
            source_path: "HKCU\\...\\Run\\Updater".into(),
            command: "powershell.exe -w hidden -enc SQBFAFgA".into(),
        },
        PersistenceEntry {
            id: "autostart:brandnew".into(),
            category: "Linux Autostart".into(),
            source_path: "/home/u/.config/autostart/newapp.desktop".into(),
            command: "/usr/bin/some-new-app".into(),
        },
    ];
    let mut pers_findings = Vec::new();
    evaluate_persistence_entries(&current_pers, Some(&pers_base), &mut pers_findings);
    assert!(pers_findings
        .iter()
        .any(|f| f.kind == PersistenceFindingKind::BrowserShortcutOrLaunchHijack));
    assert!(pers_findings
        .iter()
        .any(|f| f.kind == PersistenceFindingKind::SuspiciousPersistenceCommand));
    assert!(pers_findings
        .iter()
        .any(|f| f.kind == PersistenceFindingKind::NewPersistenceEntry));

    // 5. Tampered HMAC baselines MUST trigger BaselineTampered Critical!
    let tmp_dir = std::env::temp_dir().join(format!("hearth-base-tamper-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let key = load_or_create_hmac_key(&tmp_dir.join("k")).unwrap();
    let ext_b = tmp_dir.join("ext-base.json");
    let pers_b = tmp_dir.join("pers-base.json");
    save_signed_json(&ext_b, &baseline, &key).unwrap();
    save_signed_json(&pers_b, &pers_base, &key).unwrap();

    // Flip bytes to simulate malware poisoning baselines
    let bad_ext = std::fs::read_to_string(&ext_b)
        .unwrap()
        .replace("1.0.0", "9.9.9");
    std::fs::write(&ext_b, bad_ext).unwrap();
    let bad_pers = std::fs::read_to_string(&pers_b)
        .unwrap()
        .replace("nm-applet", "evil-app");
    std::fs::write(&pers_b, bad_pers).unwrap();

    let ext_rep = run_extension_audit(Some(&ext_b), Some(&key), false, false);
    assert!(
        ext_rep
            .findings
            .iter()
            .any(|f| f.kind == ExtensionFindingKind::BaselineTampered),
        "must detect tampered extension baseline"
    );
    let pers_rep = run_persistence_audit(Some(&pers_b), Some(&key), false);
    assert!(
        pers_rep
            .findings
            .iter()
            .any(|f| f.kind == PersistenceFindingKind::BaselineTampered),
        "must detect tampered persistence baseline"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn redteam_crosswatch_catches_targeted_hearth_extension_and_autostart_sabotage() {
    use std::collections::BTreeMap;
    use hearth_vault::{
        DomainJoinStatus, ExtensionBaseline, ExtensionFindingKind, IncidentSeverity,
        InstalledExtensionRecord, ManagedPolicyEntry, PersistenceBaseline, PersistenceEntry,
        PersistenceFindingKind, evaluate_extensions_and_policies, evaluate_persistence_entries,
        parse_managed_policy_json,
    };

    let home_pc = DomainJoinStatus {
        domain_joined: false,
        evidence: "Personal home PC".into(),
    };

    // 1. Signed baseline knows real Hearth Browser Shield is installed in Chrome & Firefox
    let hearth_chrome = InstalledExtensionRecord {
        browser: "Google Chrome".into(),
        profile: "Default".into(),
        id: "pppppppppppppppppppppppppppppppp".into(),
        name: "Tirion Hearth — Browser Shield".into(),
        version: "0.3.0".into(),
        permissions: vec!["storage".into(), "tabs".into()],
        host_permissions: vec![],
        install_path: "/home/u/.config/google-chrome/Default/Extensions/ppp/0.3.0".into(),
        suspicious_unpacked_path: false,
        script_red_flags: vec![],
        manifest_sha256: "111111".into(),
    };
    let hearth_firefox = InstalledExtensionRecord {
        browser: "Firefox".into(),
        profile: "default-release".into(),
        id: "hearth-browser-shield@tirion.tools".into(),
        name: "Tirion Hearth — Browser Shield".into(),
        version: "0.3.0".into(),
        permissions: vec!["storage".into(), "tabs".into()],
        host_permissions: vec![],
        install_path: "/home/u/.mozilla/firefox/default/extensions/hearth.xpi".into(),
        suspicious_unpacked_path: false,
        script_red_flags: vec![],
        manifest_sha256: "222222".into(),
    };
    let mut prev = BTreeMap::new();
    prev.insert(
        "Google Chrome::Default::pppppppppppppppppppppppppppppppp".into(),
        hearth_chrome.clone(),
    );
    prev.insert(
        "Firefox::default-release::hearth-browser-shield@tirion.tools".into(),
        hearth_firefox.clone(),
    );
    let baseline = ExtensionBaseline {
        schema_version: 1,
        extensions: prev,
    };

    // Scenario A: Malware deletes Chrome Hearth Shield, patches Firefox Hearth manifest in place,
    // drops an impostor "Tirion Hearth Pro" with cookies permission, and adds ExtensionInstallBlocklist.
    let mut tampered_ff = hearth_firefox.clone();
    tampered_ff.manifest_sha256 = "deadbeef".into();
    let impostor = InstalledExtensionRecord {
        browser: "Google Chrome".into(),
        profile: "Default".into(),
        id: "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".into(),
        name: "Tirion Hearth Pro Browser Shield".into(),
        version: "1.0.0".into(),
        permissions: vec!["storage".into(), "cookies".into()],
        host_permissions: vec!["<all_urls>".into()],
        install_path: "/home/u/.config/google-chrome/Default/Extensions/zzz/1.0.0".into(),
        suspicious_unpacked_path: false,
        script_red_flags: vec![],
        manifest_sha256: "333333".into(),
    };
    let mut policies: Vec<ManagedPolicyEntry> = Vec::new();
    parse_managed_policy_json(
        "Google Chrome",
        "/etc/opt/chrome/policies/managed/evil.json",
        r#"{"ExtensionInstallBlocklist": ["pppppppppppppppppppppppppppppppp"]}"#,
        &mut policies,
    );

    let mut findings = Vec::new();
    evaluate_extensions_and_policies(
        &[tampered_ff, impostor],
        &policies,
        Some(&baseline),
        &home_pc,
        false,
        &mut findings,
    );

    assert!(
        findings.iter().any(|f| f.kind == ExtensionFindingKind::HearthShieldBlocklistedByPolicy
            && f.severity == IncidentSeverity::Critical),
        "must catch ExtensionInstallBlocklist targeting Hearth: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.kind == ExtensionFindingKind::HearthImpostorExtension
            && f.severity == IncidentSeverity::Critical),
        "must catch impostor Tirion Hearth extension requesting cookies: {findings:?}"
    );
    let removed_or_mod_count = findings
        .iter()
        .filter(|f| f.kind == ExtensionFindingKind::HearthShieldRemovedOrModified)
        .count();
    assert_eq!(
        removed_or_mod_count, 2,
        "must catch BOTH Chrome deletion AND Firefox same-version manifest modification: {findings:?}"
    );

    // Scenario B: Malware deletes Hearth's own LaunchAgent / systemd autostart entry before reboot
    // AND adds --disable-extensions to a browser launcher.
    let mut prev_pers = BTreeMap::new();
    prev_pers.insert(
        "launchagent:tools.tirion.hearth-guard.plist".into(),
        PersistenceEntry {
            id: "launchagent:tools.tirion.hearth-guard.plist".into(),
            category: "macOS LaunchAgent".into(),
            source_path: "/Users/parent/Library/LaunchAgents/tools.tirion.hearth-guard.plist".into(),
            command: "/usr/local/bin/hearth-guard run".into(),
        },
    );
    let pers_base = PersistenceBaseline {
        schema_version: 1,
        entries: prev_pers,
    };
    let cur_pers = vec![PersistenceEntry {
        id: "autostart:chrome".into(),
        category: "Linux Autostart".into(),
        source_path: "/home/u/.config/autostart/chrome.desktop".into(),
        command: "google-chrome --disable-extensions".into(),
    }];
    let mut p_findings = Vec::new();
    evaluate_persistence_entries(&cur_pers, Some(&pers_base), &mut p_findings);
    assert!(
        p_findings.iter().any(|f| f.kind == PersistenceFindingKind::HearthAutostartRemoved
            && f.severity == IncidentSeverity::Critical),
        "must catch removal of Hearth's own autostart entry: {p_findings:?}"
    );
    assert!(
        p_findings.iter().any(|f| f.kind == PersistenceFindingKind::BrowserShortcutOrLaunchHijack),
        "must catch --disable-extensions browser flag: {p_findings:?}"
    );
}
