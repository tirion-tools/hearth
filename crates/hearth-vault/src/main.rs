use std::collections::HashSet;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use hearth_selfdefense::integrity::{
    ProtectionPolicy, RmmPolicyMode, generate_guardian_ed25519_keypair,
    load_and_verify_policy, load_and_verify_policy_full, load_or_create_hmac_key,
    save_guardian_passphrase_policy, save_protected_policy, verify_guardian_passphrase_on_policy,
};
use hearth_vault::{
    ContainmentMode, CorrelationEngine, ProcessIdentity, VaultAlert, VaultEvent, VaultEventKind,
    contain_process, discover_real_vault_paths, egress, enforce_rmm_policy,
    list_outbound_connections, plant_default_canaries, record_rmm_incident,
};
use notify::{EventKind, RecursiveMode, Watcher};

#[derive(Parser)]
#[command(
    name = "hearth-vault",
    version,
    about = "Silent post-execution infostealer containment & endpoint egress guard"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliRmmMode {
    Warn,
    AutoDeny,
}

impl From<CliRmmMode> for RmmPolicyMode {
    fn from(m: CliRmmMode) -> Self {
        match m {
            CliRmmMode::Warn => RmmPolicyMode::Warn,
            CliRmmMode::AutoDeny => RmmPolicyMode::AutoDeny,
        }
    }
}

#[derive(Subcommand)]
enum RmmPolicyCommand {
    /// Display the current HMAC-verified remote-control policy.
    Show {
        #[arg(long)]
        json: bool,
    },
    /// Configure remote-control app protection (warn or auto-deny, trusted allowlist, family helper note).
    Set {
        /// Policy mode: `warn` (alert only) or `auto-deny` (immediately close unrecognized remote-control apps).
        #[arg(long, value_enum)]
        mode: CliRmmMode,
        /// Comma-separated trusted LOLRMM tool IDs (e.g. `rustdesk,teamviewer`). Omit or pass empty to allow none.
        #[arg(long, value_delimiter = ',')]
        allow: Vec<String>,
        /// Optional plain-English note shown if a remote-control app is blocked (e.g. family phone number).
        #[arg(long)]
        helper_note: Option<String>,
        /// Clear any saved family helper note.
        #[arg(long)]
        clear_helper_note: bool,
    },
}

#[derive(Subcommand)]
enum GuardianLockCommand {
    /// Show whether Guardian Lock is active on this computer's protection policy.
    Status,
    /// Enable Guardian Passphrase Lock (reads passphrase from HEARTH_GUARDIAN_PASSPHRASE or stdin).
    Enable,
    /// Disable Guardian Passphrase Lock (requires the current passphrase via HEARTH_GUARDIAN_PASSPHRASE or stdin).
    Disable,
    /// Generate an offline Ed25519 Guardian keypair for managing a family member's policy from another device.
    Keygen,
}

#[derive(Subcommand)]
enum Commands {
    /// Plant or verify Hearth's decoy browser/AWS/SSH/wallet canary tripwires.
    Plant,
    /// Show current canary files, discovered real vaults, and active outbound connections.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Watch canaries, real browser/SSH vaults, active LOLRMM remote-access apps, and outbound egress live.
    Watch {
        /// Actively freeze confirmed infostealer processes (default: monitor & alert only).
        #[arg(long)]
        enforce: bool,
        /// Polling interval in milliseconds for open-fd and outbound socket correlation.
        #[arg(long, default_value_t = 500)]
        poll_ms: u64,
        /// Override remote-control policy mode for this run (`warn` or `auto-deny`).
        #[arg(long, value_enum)]
        rmm_mode: Option<CliRmmMode>,
        /// Extra comma-separated LOLRMM tool IDs trusted for this run (merged with saved policy).
        #[arg(long, value_delimiter = ',')]
        allow_rmm: Vec<String>,
    },
    /// Check currently running processes for scam-abused remote-control software (LOLRMM).
    ScanRmm {
        #[arg(long)]
        json: bool,
        /// Comma-separated LOLRMM tool IDs explicitly trusted by the user.
        #[arg(long, value_delimiter = ',')]
        allow_rmm: Vec<String>,
    },
    /// Check currently running browser processes for App-Bound Encryption bypass, remote-debug harvesting, or DLL/.so injection.
    ScanBrowsers {
        #[arg(long)]
        json: bool,
    },
    /// Audit installed Chrome/Brave/Edge/Firefox extensions for sleeper permission creep, sideloads, and managed policy hijacks.
    AuditExtensions {
        #[arg(long)]
        json: bool,
        /// Accept the current extension list as the new HMAC-signed baseline after reviewing findings.
        #[arg(long)]
        accept_baseline: bool,
        /// Acknowledge an official-store corporate browser policy (strictly refused on non-domain-joined home PCs).
        #[arg(long)]
        trust_managed_policy: bool,
    },
    /// Audit user startup items, systemd user units, crontabs, Run keys, scheduled tasks, and shell rc hijacks.
    AuditPersistence {
        #[arg(long)]
        json: bool,
        /// Accept the current startup/persistence list as the new HMAC-signed baseline after reviewing findings.
        #[arg(long)]
        accept_baseline: bool,
    },
    /// View or update the HMAC-signed remote-control policy (ideal for protecting a parent's PC).
    RmmPolicy {
        #[command(subcommand)]
        action: RmmPolicyCommand,
    },
    /// Lock or unlock Hearth's policy with an off-disk Guardian Passphrase or offline Ed25519 key.
    GuardianLock {
        #[command(subcommand)]
        action: GuardianLockCommand,
    },
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Plant => match plant_default_canaries() {
            Ok(set) => {
                println!(
                    "Planted {} decoy canary tripwire file(s) (root: {}):",
                    set.files.len(),
                    set.root_dir.display()
                );
                for f in &set.files {
                    println!("  - [{}] {}", f.kind.label(), f.path.display());
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Failed to plant canaries: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::Status { json } => {
            // Strictly read-only: list existing vaults and live outbound sockets without writing files.
            let real_vaults = discover_real_vault_paths();
            let outbound = list_outbound_connections();

            if json {
                let doc = serde_json::json!({
                    "real_vaults": real_vaults,
                    "outbound_connections": outbound,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
                );
                return ExitCode::SUCCESS;
            }

            println!("Hearth Password & Cookie Vault Guard");
            println!("====================================");
            println!("Real browser/SSH/cloud vaults found: {}", real_vaults.len());
            for v in &real_vaults {
                println!("  - {} ({})", v.label, v.path.display());
            }
            println!("Live public outbound connections observed: {}", outbound.len());
            ExitCode::SUCCESS
        }
        Commands::Watch {
            enforce,
            poll_ms,
            rmm_mode,
            allow_rmm,
        } => {
            let mode = if enforce {
                ContainmentMode::Enforce
            } else {
                ContainmentMode::Monitor
            };
            if let Err(e) = run_watch_loop(
                mode,
                Duration::from_millis(poll_ms.clamp(200, 5000)),
                rmm_mode.map(Into::into),
                &allow_rmm,
            ) {
                eprintln!("hearth-vault watch error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Commands::ScanRmm { json, allow_rmm } => {
            let hits = scan_running_rmm_processes(&allow_rmm);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&hits).unwrap_or_else(|_| "[]".to_string())
                );
            } else if hits.is_empty() {
                println!("No unrecognized remote-control (RMM) apps are currently running.");
            } else {
                println!("Warning: {} remote-control app(s) detected:", hits.len());
                for (proc_info, hit) in &hits {
                    println!(
                        "  - PID {} ({}): {} — {}",
                        proc_info.pid, hit.display_name, hit.alert.title, hit.alert.action
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Commands::ScanBrowsers { json } => {
            let alerts = scan_running_browser_integrity();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&alerts).unwrap_or_else(|_| "[]".to_string())
                );
            } else if alerts.is_empty() {
                println!("All running browser processes look clean (no hidden debug harvest or injected modules).");
            } else {
                println!("Warning: {} browser integrity alert(s) detected:", alerts.len());
                for a in &alerts {
                    println!("  - [PID {}] {}: {}", a.pid, a.title, a.plain_summary);
                    println!("    Action: {}", a.action);
                }
            }
            ExitCode::SUCCESS
        }
        Commands::AuditExtensions {
            json,
            accept_baseline,
            trust_managed_policy,
        } => match handle_audit_extensions(json, accept_baseline, trust_managed_policy) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("audit-extensions error: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::AuditPersistence {
            json,
            accept_baseline,
        } => match handle_audit_persistence(json, accept_baseline) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("audit-persistence error: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::RmmPolicy { action } => match handle_rmm_policy_cmd(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("rmm-policy error: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::GuardianLock { action } => match handle_guardian_lock_cmd(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("guardian-lock error: {e}");
                ExitCode::FAILURE
            }
        },
    }
}

fn hearth_config_dir() -> Result<PathBuf, String> {
    directories::ProjectDirs::from("tools", "tirion", "hearth")
        .map(|d| d.config_dir().to_path_buf())
        .ok_or_else(|| "cannot resolve Hearth config dir".to_string())
}

fn handle_audit_extensions(
    json: bool,
    accept_baseline: bool,
    trust_managed_policy: bool,
) -> Result<(), String> {
    let cfg_dir = hearth_config_dir()?;
    let key_path = cfg_dir.join("selfdefense.key");
    let policy_path = cfg_dir.join("policy.json");
    let baseline_path = cfg_dir.join("extensions-baseline.json");
    let hmac_key = load_or_create_hmac_key(&key_path)?;

    let mut policy = if policy_path.exists() {
        load_and_verify_policy(&policy_path, &hmac_key, 0)
            .map_err(|t| format!("tampered policy file detected: {}", t.plain_summary))?
    } else {
        ProtectionPolicy::default()
    };

    if trust_managed_policy {
        let dom = hearth_vault::is_machine_domain_joined();
        if !dom.domain_joined {
            return Err(format!(
                "refusing --trust-managed-policy on a non-domain-joined home PC ({}). Hidden organization browser policies on personal computers are a common browser hijack.",
                dom.evidence
            ));
        }
        policy.seq = policy.seq.saturating_add(1);
        policy.managed_browser_trusted = true;
        save_protected_policy(&policy_path, &policy, &hmac_key)?;
    }

    let report = hearth_vault::run_extension_audit(
        Some(&baseline_path),
        Some(&hmac_key),
        policy.managed_browser_trusted,
        accept_baseline,
    );

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        );
        return Ok(());
    }

    println!("Hearth Sleeper Browser Extension & Policy Audit");
    println!("===============================================");
    println!(
        "Machine mode: {} ({})",
        if report.domain_status.domain_joined {
            "Domain-joined / MDM"
        } else {
            "Personal Home PC"
        },
        report.domain_status.evidence
    );
    println!(
        "Extensions checked: {} | Managed browser policies found: {}",
        report.extensions_scanned, report.managed_policies_found
    );
    if report.baseline_initialized {
        println!("Saved initial HMAC-protected extension baseline.");
    }
    if report.findings.is_empty() {
        println!("[OK] No sleeper permission jumps, sideloads, or browser policy hijacks found.");
    } else {
        println!();
        for f in &report.findings {
            println!("[{:?}] {}", f.severity, f.title);
            println!("  Why: {}", f.plain_summary);
            println!("  Action: {}", f.action);
            println!();
        }
    }
    Ok(())
}

fn handle_audit_persistence(json: bool, accept_baseline: bool) -> Result<(), String> {
    let cfg_dir = hearth_config_dir()?;
    let key_path = cfg_dir.join("selfdefense.key");
    let baseline_path = cfg_dir.join("persistence-baseline.json");
    let hmac_key = load_or_create_hmac_key(&key_path)?;

    let report = hearth_vault::run_persistence_audit(
        Some(&baseline_path),
        Some(&hmac_key),
        accept_baseline,
    );

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        );
        return Ok(());
    }

    println!("Hearth Silent Persistence Watchdog");
    println!("==================================");
    println!("Startup & scheduled entries checked: {}", report.entries_scanned);
    if report.baseline_initialized {
        println!("Saved initial HMAC-protected startup baseline.");
    }
    if report.findings.is_empty() {
        println!("[OK] No suspicious startup items, browser launch hijacks, or unexpected additions found.");
    } else {
        println!();
        for f in &report.findings {
            println!("[{:?}] {}", f.severity, f.title);
            println!("  Why: {}", f.plain_summary);
            println!("  Action: {}", f.action);
            println!();
        }
    }
    Ok(())
}

fn read_guardian_passphrase(prompt: &str) -> Result<String, String> {
    if let Ok(env_val) = std::env::var("HEARTH_GUARDIAN_PASSPHRASE") {
        let trimmed = env_val.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    use std::io::{self, Write};
    eprint!("{prompt}: ");
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("failed reading passphrase from stdin: {e}"))?;
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        return Err("Guardian passphrase cannot be empty (set HEARTH_GUARDIAN_PASSPHRASE or enter via stdin)".to_string());
    }
    Ok(trimmed)
}

fn handle_guardian_lock_cmd(action: GuardianLockCommand) -> Result<(), String> {
    let cfg_dir = hearth_config_dir()?;
    let key_path = cfg_dir.join("selfdefense.key");
    let policy_path = cfg_dir.join("policy.json");
    let hmac_key = load_or_create_hmac_key(&key_path)?;

    match action {
        GuardianLockCommand::Status => {
            if !policy_path.exists() {
                println!("Guardian Lock: inactive (no saved policy yet).");
                return Ok(());
            }
            let verified = load_and_verify_policy_full(&policy_path, &hmac_key, 0, None)
                .map_err(|t| format!("tampered policy file detected: {}", t.plain_summary))?;
            if verified.policy.guardian_locked {
                println!(
                    "Guardian Lock: ACTIVE (seq={}, rmm_policy={:?}). Policy edits require the off-disk Guardian secret.",
                    verified.policy.seq, verified.policy.rmm_policy
                );
            } else {
                println!(
                    "Guardian Lock: inactive (HMAC-SHA256 only, seq={}). Run `hearth-vault guardian-lock enable` to add an off-disk passphrase lock.",
                    verified.policy.seq
                );
            }
            Ok(())
        }
        GuardianLockCommand::Enable => {
            let mut policy = if policy_path.exists() {
                let existing = load_and_verify_policy(&policy_path, &hmac_key, 0)
                    .map_err(|t| format!("tampered policy file detected: {}", t.plain_summary))?;
                if existing.guardian_locked {
                    return Err("Guardian Lock is already active on this policy. Disable it first with the current passphrase to rotate.".to_string());
                }
                existing
            } else {
                ProtectionPolicy::default()
            };
            let pass = read_guardian_passphrase("Enter new Guardian passphrase (min 8 chars)")?;
            policy.seq = policy.seq.saturating_add(1);
            save_guardian_passphrase_policy(&policy_path, &policy, &hmac_key, &pass)?;
            println!(
                "Guardian Passphrase Lock enabled (seq={}). Keep this passphrase off this computer.",
                policy.seq
            );
            Ok(())
        }
        GuardianLockCommand::Disable => {
            if !policy_path.exists() {
                println!("Guardian Lock is already inactive.");
                return Ok(());
            }
            let pass = read_guardian_passphrase("Enter current Guardian passphrase to unlock")?;
            let mut policy = verify_guardian_passphrase_on_policy(&policy_path, &hmac_key, &pass)?;
            policy.guardian_locked = false;
            policy.seq = policy.seq.saturating_add(1);
            save_protected_policy(&policy_path, &policy, &hmac_key)?;
            println!("Guardian Lock disabled (seq={}).", policy.seq);
            Ok(())
        }
        GuardianLockCommand::Keygen => {
            let (priv_b64, pub_b64) = generate_guardian_ed25519_keypair()?;
            println!("Generated offline Ed25519 Guardian keypair.");
            println!("  PUBLIC KEY (safe to record on protected PC):  {pub_b64}");
            println!("  PRIVATE KEY (keep OFFLINE on helper device):  {priv_b64}");
            Ok(())
        }
    }
}

fn handle_rmm_policy_cmd(action: RmmPolicyCommand) -> Result<(), String> {
    let cfg_dir = hearth_config_dir()?;
    let key_path = cfg_dir.join("selfdefense.key");
    let policy_path = cfg_dir.join("policy.json");
    let hmac_key = load_or_create_hmac_key(&key_path)?;

    let existing = if policy_path.exists() {
        load_and_verify_policy(&policy_path, &hmac_key, 0)
            .map_err(|t| format!("tampered policy file detected: {}", t.plain_summary))?
    } else {
        ProtectionPolicy::default()
    };

    match action {
        RmmPolicyCommand::Show { json } => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "rmm_policy": existing.rmm_policy,
                        "rmm_allowed_tools": existing.rmm_allowed_tools,
                        "family_helper_note": existing.family_helper_note,
                        "seq": existing.seq,
                    }))
                    .unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!("Hearth Remote-Control (RMM) Policy (HMAC-SHA256 locked)");
                println!("  Mode: {:?}", existing.rmm_policy);
                println!(
                    "  Allowed tools: {}",
                    if existing.rmm_allowed_tools.is_empty() {
                        "none".to_string()
                    } else {
                        existing.rmm_allowed_tools.join(", ")
                    }
                );
                if let Some(note) = &existing.family_helper_note {
                    println!("  Family helper note: {note}");
                }
            }
            Ok(())
        }
        RmmPolicyCommand::Set {
            mode,
            allow,
            helper_note,
            clear_helper_note,
        } => {
            let guardian_pass = if existing.guardian_locked {
                let pass = read_guardian_passphrase(
                    "Policy is Guardian-locked. Enter Guardian passphrase to modify",
                )?;
                let _ = verify_guardian_passphrase_on_policy(&policy_path, &hmac_key, &pass)?;
                Some(pass)
            } else {
                None
            };
            let mut next = existing;
            next.seq = next.seq.saturating_add(1);
            next.rmm_policy = mode.into();
            next.rmm_allowed_tools = allow
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            if clear_helper_note {
                next.family_helper_note = None;
            } else if let Some(note) = helper_note {
                let clean = note.trim().to_string();
                next.family_helper_note = if clean.is_empty() { None } else { Some(clean) };
            }
            if let Some(pass) = guardian_pass {
                save_guardian_passphrase_policy(&policy_path, &next, &hmac_key, &pass)?;
            } else {
                save_protected_policy(&policy_path, &next, &hmac_key)?;
            }
            println!(
                "Saved {} remote-control policy (mode={:?}, allowed={:?}, seq={}).",
                if next.guardian_locked {
                    "Guardian-locked"
                } else {
                    "HMAC-verified"
                },
                next.rmm_policy,
                next.rmm_allowed_tools,
                next.seq
            );
            Ok(())
        }
    }
}

fn scan_running_browser_integrity() -> Vec<hearth_vault::BrowserIntegrityAlert> {
    let mut sys = sysinfo::System::new();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    let mut alerts = Vec::new();
    for (pid, proc_) in sys.processes() {
        let name = proc_.name().to_string_lossy().into_owned();
        if !hearth_vault::is_browser_process_name(&name) {
            continue;
        }
        let browser = ProcessIdentity {
            pid: pid.as_u32(),
            ppid: proc_.parent().map(|p| p.as_u32()),
            name,
            exe_path: proc_.exe().map(|p| p.to_string_lossy().into_owned()),
            cmdline: proc_
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect(),
        };
        let parent = proc_.parent().and_then(|ppid| {
            sys.process(ppid).map(|p| ProcessIdentity {
                pid: ppid.as_u32(),
                ppid: p.parent().map(|gp| gp.as_u32()),
                name: p.name().to_string_lossy().into_owned(),
                exe_path: p.exe().map(|e| e.to_string_lossy().into_owned()),
                cmdline: p
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy().into_owned())
                    .collect(),
            })
        });

        alerts.extend(hearth_vault::assess_browser_lineage_and_flags(
            &browser,
            parent.as_ref(),
        ));
        let modules = hearth_vault::list_process_module_paths(browser.pid);
        if let Some(mod_alert) = hearth_vault::assess_browser_modules(&browser, &modules) {
            alerts.push(mod_alert);
        }
    }
    alerts
}

fn scan_running_rmm_processes(
    allowed_ids: &[String],
) -> Vec<(ProcessIdentity, hearth_intel::RmmAlert)> {
    let mut sys = sysinfo::System::new();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    let mut hits = Vec::new();
    for (pid, proc_) in sys.processes() {
        let name = proc_.name().to_string_lossy().into_owned();
        let exe_str = proc_.exe().map(|p| p.to_string_lossy().into_owned());
        if let Some(alert) =
            hearth_intel::assess_rmm_process(&name, exe_str.as_deref(), allowed_ids)
        {
            hits.push((
                ProcessIdentity {
                    pid: pid.as_u32(),
                    ppid: proc_.parent().map(|p| p.as_u32()),
                    name,
                    exe_path: exe_str,
                    cmdline: Vec::new(),
                },
                alert,
            ));
        }
    }
    hits
}

fn run_watch_loop(
    mode: ContainmentMode,
    poll_interval: Duration,
    rmm_mode_override: Option<RmmPolicyMode>,
    cli_allowed_rmm: &[String],
) -> Result<(), String> {
    // Apply OS-level anti-tamper self-defense (Linux PR_SET_DUMPABLE=0 / Windows Process DACL)
    let _sd = hearth_selfdefense::process::harden_current_process();
    let self_exe = std::env::current_exe().ok();
    let startup_sha256 = hearth_selfdefense::integrity::compute_self_exe_sha256().unwrap_or_default();

    let cfg_dir = hearth_config_dir()?;
    let policy_path = cfg_dir.join("policy.json");
    let hmac_key = load_or_create_hmac_key(&cfg_dir.join("selfdefense.key"))?;
    let (mut active_policy, mut guardian_anchor) = if policy_path.exists() {
        match load_and_verify_policy_full(&policy_path, &hmac_key, 0, None) {
            Ok(v) => (v.policy, v.guardian_anchor),
            Err(tamper) => {
                eprintln!("[HEARTH SELF-DEFENSE] {} — {}", tamper.title, tamper.plain_summary);
                (ProtectionPolicy::default(), None)
            }
        }
    } else {
        let default_policy = ProtectionPolicy::default();
        let _ = save_protected_policy(&policy_path, &default_policy, &hmac_key);
        (default_policy, None)
    };
    let mut min_policy_seq = active_policy.seq;
    let run_dir = cfg_dir.join("run");
    let signal_guard = hearth_selfdefense::signal_guard::SignalGuard::install(
        run_dir.join("hearth-vault.shutdown.token"),
    )?;

    let mut canaries = plant_default_canaries()?;
    let real_vaults = discover_real_vault_paths();

    let mut watch_dirs: HashSet<PathBuf> = HashSet::new();
    for c in &canaries.files {
        if let Some(p) = c.path.parent() {
            watch_dirs.insert(p.to_path_buf());
        }
    }
    for v in &real_vaults {
        if let Some(p) = v.path.parent() {
            watch_dirs.insert(p.to_path_buf());
        }
    }

    let (tx, rx) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    })
    .map_err(|e| format!("init filesystem watcher: {e}"))?;

    for dir in &watch_dirs {
        let _ = watcher.watch(dir, RecursiveMode::NonRecursive);
    }

    let watched_paths: Vec<PathBuf> = canaries
        .files
        .iter()
        .map(|c| c.path.clone())
        .chain(real_vaults.iter().map(|v| v.path.clone()))
        .collect();

    println!(
        "Hearth Vault Guard active (mode={mode:?}, {} canary file(s), {} real vault(s)).",
        canaries.files.len(),
        real_vaults.len()
    );

    let mut engine = CorrelationEngine::new();
    let mut seen_alerts: HashSet<(u32, String)> = HashSet::new();
    let mut seen_rmm_pids: HashSet<u32> = HashSet::new();
    let mut seen_browser_alerts: HashSet<(u32, hearth_vault::BrowserIntegrityRule)> = HashSet::new();
    let mut last_self_check_secs: u64 = 0;

    loop {
        let now = now_unix_secs();
        engine.prune(now);

        // 0. Self-defense checks: authenticated signal trap, peer heartbeat, binary & canary integrity
        match signal_guard.poll() {
            hearth_selfdefense::signal_guard::SignalAction::Continue => {}
            hearth_selfdefense::signal_guard::SignalAction::AuthorizedShutdown => {
                println!("Hearth Vault Guard received authorized shutdown token; exiting cleanly.");
                return Ok(());
            }
            hearth_selfdefense::signal_guard::SignalAction::TamperDetected(tamper) => {
                eprintln!("[HEARTH SELF-DEFENSE] {} — {}", tamper.title, tamper.plain_summary);
            }
        }
        if now.saturating_sub(last_self_check_secs) >= 5 {
            last_self_check_secs = now;
            let _ = hearth_selfdefense::watchdog::write_heartbeat(
                &run_dir,
                "hearth-vault",
                &startup_sha256,
                &hmac_key,
            );
            if let Some(exe) = &self_exe {
                if let Err(tamper) =
                    hearth_selfdefense::watchdog::verify_binary_unchanged(exe, &startup_sha256)
                {
                    eprintln!("[HEARTH SELF-DEFENSE] {} — {}", tamper.title, tamper.plain_summary);
                }
            }
            let canary_paths: Vec<PathBuf> = canaries.files.iter().map(|c| c.path.clone()).collect();
            if let Err(tamper) = hearth_selfdefense::watchdog::check_canaries_present(&canary_paths) {
                eprintln!("[HEARTH SELF-DEFENSE] {} — {}", tamper.title, tamper.plain_summary);
                // Automatically self-heal deleted canaries!
                if let Ok(healed) = plant_default_canaries() {
                    canaries = healed;
                }
            }
            // Reload HMAC + Guardian-verified policy (fail closed on tampering, rollback, or stripped Guardian Lock!)
            if policy_path.exists() {
                match load_and_verify_policy_full(
                    &policy_path,
                    &hmac_key,
                    min_policy_seq,
                    guardian_anchor.as_deref(),
                ) {
                    Ok(v) => {
                        min_policy_seq = v.policy.seq;
                        if v.guardian_anchor.is_some() {
                            guardian_anchor = v.guardian_anchor;
                        }
                        active_policy = v.policy;
                    }
                    Err(tamper) => {
                        eprintln!(
                            "[HEARTH SELF-DEFENSE] {} — {} (keeping previous policy locked)",
                            tamper.title, tamper.plain_summary
                        );
                    }
                }
            }

            // LOLRMM remote-access scam interrupter check (warn or auto-deny)
            let effective_rmm_mode = rmm_mode_override.unwrap_or(active_policy.rmm_policy);
            let mut effective_allowed = active_policy.rmm_allowed_tools.clone();
            effective_allowed.extend(cli_allowed_rmm.iter().cloned());

            for (proc_info, hit) in scan_running_rmm_processes(&effective_allowed) {
                if seen_rmm_pids.insert(proc_info.pid) {
                    let outcome = enforce_rmm_policy(&proc_info, effective_rmm_mode);
                    let _ = record_rmm_incident(
                        proc_info.pid,
                        &hit,
                        &outcome,
                        active_policy.family_helper_note.as_deref(),
                    );
                    eprintln!(
                        "[HEARTH RMM GUARD · {:?}] {} (PID {} -> {:?})",
                        effective_rmm_mode, hit.alert.title, proc_info.pid, outcome.action
                    );
                    eprintln!("  {}", hit.alert.summary);
                    if let Some(note) = &active_policy.family_helper_note {
                        eprintln!("  Family Helper Note: {note}");
                    }
                    eprintln!("  Action: {}", hit.alert.action);
                }
            }

            // Browser App-Bound Encryption & injected-module integrity check (BLINDINGCAN / ChromElevator)
            for b_alert in scan_running_browser_integrity() {
                if seen_browser_alerts.insert((b_alert.pid, b_alert.rule)) {
                    eprintln!(
                        "[HEARTH BROWSER INTEGRITY · {:?}] {} (PID {})",
                        b_alert.severity, b_alert.title, b_alert.pid
                    );
                    eprintln!("  {}", b_alert.plain_summary);
                    eprintln!("  Action: {}", b_alert.action);
                }
            }
        }

        // 1. Drain any filesystem access/open/modify events from `notify`
        let mut fs_triggered = false;
        while let Ok(Ok(ev)) = rx.try_recv() {
            if matches!(ev.kind, EventKind::Access(_) | EventKind::Modify(_)) {
                fs_triggered = true;
            }
        }

        // 2. Attribute open file descriptors on watched canaries & real vaults
        if fs_triggered || now % 2 == 0 {
            for (proc_info, path) in egress::find_processes_holding_paths(&watched_paths) {
                if let Some(canary) = canaries.find_by_path(&path) {
                    if let Some(alert) = engine.ingest(&VaultEvent {
                        timestamp_secs: now,
                        process: proc_info.clone(),
                        kind: VaultEventKind::CanaryAccessed {
                            kind: canary.kind,
                            path: canary.path.clone(),
                        },
                    }) {
                        handle_alert(&proc_info, &alert, mode, &mut seen_alerts);
                    }
                } else if let Some(vault) = real_vaults.iter().find(|v| v.path == path) {
                    if let Some(alert) = engine.ingest(&VaultEvent {
                        timestamp_secs: now,
                        process: proc_info.clone(),
                        kind: VaultEventKind::RealVaultAccessed {
                            kind: vault.kind,
                            label: vault.label.clone(),
                            path: vault.path.clone(),
                        },
                    }) {
                        handle_alert(&proc_info, &alert, mode, &mut seen_alerts);
                    }
                }
            }
        }

        // 3. Process-attributed outbound egress correlation
        for conn in list_outbound_connections() {
            if let Some(alert) = engine.ingest(&VaultEvent {
                timestamp_secs: now,
                process: conn.process.clone(),
                kind: VaultEventKind::OutboundConnect {
                    remote_ip: conn.remote_ip,
                    remote_port: conn.remote_port,
                },
            }) {
                handle_alert(&conn.process, &alert, mode, &mut seen_alerts);
            }
        }

        std::thread::sleep(poll_interval);
    }
}

fn handle_alert(
    proc_info: &hearth_vault::ProcessIdentity,
    alert: &VaultAlert,
    mode: ContainmentMode,
    seen_alerts: &mut HashSet<(u32, String)>,
) {
    let key = (alert.pid, format!("{:?}", alert.rule));
    if !seen_alerts.insert(key) {
        return;
    }
    let outcome = contain_process(proc_info, alert, mode);
    let _ = hearth_vault::contain::record_incident(alert, &outcome);

    eprintln!("[HEARTH VAULT · {:?}] {}", alert.severity, alert.title);
    eprintln!("  {}", alert.plain_summary);
    eprintln!("  Action: {}", alert.action);
    eprintln!("  Containment: {:?} ({})", outcome.action, outcome.detail);
    for step in &alert.recovery_playbook {
        eprintln!("  Step {}: {} — {}", step.step_number, step.headline, step.detail);
    }
}
