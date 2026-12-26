#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use hearth_desktop::family::{
    self, DEFAULT_FAMILY_RELAY_URL, DEFAULT_OFFLINE_AFTER_HOURS, FamilyTransport,
    WatchedFamilyMember,
};
use hearth_desktop::{LoopbackServer, collect_snapshot, publish_family_status_if_configured};
use hearth_selfdefense::integrity::{
    load_and_verify_policy, load_or_create_hmac_key, verify_guardian_passphrase_on_policy,
};

#[derive(Parser)]
#[command(
    name = "hearth-desktop",
    version,
    about = "Unified calm plain-English dashboard & E2EE Family Status for Tirion Hearth"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Print a calm plain-English status summary in the terminal and exit.
    #[arg(long)]
    status: bool,

    /// Emit machine-readable JSON status and exit.
    #[arg(long)]
    json: bool,

    /// Do not automatically launch the system web browser when serving the local dashboard.
    #[arg(long)]
    no_open: bool,

    /// Skip LAN radar probe during initial startup (faster; click Rescan in the UI anytime).
    #[arg(long)]
    fast: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Set up or inspect zero-knowledge, read-only Family Status sharing.
    Family {
        #[command(subcommand)]
        action: FamilyCommand,
    },
}

#[derive(Subcommand)]
enum FamilyCommand {
    /// Opt this computer into sharing encrypted, read-only status with a trusted family helper.
    InitShare {
        /// Friendly nickname shown to your family helper (e.g. "Mom's Windows PC").
        #[arg(long)]
        name: String,
        /// Name of the trusted family helper (displayed transparently on your dashboard).
        #[arg(long)]
        helper: String,
        /// Zero-knowledge HTTPS relay URL (default: https://hearth-relay.tirion.tools).
        #[arg(long, conflicts_with = "folder")]
        relay: Option<String>,
        /// Synced shared folder path (iCloud Drive, OneDrive, Syncthing, NAS) instead of a relay.
        #[arg(long, conflicts_with = "relay")]
        folder: Option<PathBuf>,
    },
    /// Encrypt and publish this computer's current read-only status beacon now.
    Publish {
        /// Skip LAN radar scan when publishing (faster check-in).
        #[arg(long)]
        fast: bool,
    },
    /// Add a family member's device to your read-only Family Status view using their pairing code.
    AddMember {
        /// Pairing code printed by `hearth-desktop family init-share` (`hearth-family-v1:...`).
        pairing_code: String,
        /// Flag the device as Offline if no check-in arrives within this many hours.
        #[arg(long, default_value_t = DEFAULT_OFFLINE_AFTER_HOURS)]
        offline_hours: u64,
    },
    /// Check the live decrypted read-only status of all paired family devices.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Remove a device from your watched Family Status list.
    RemoveMember {
        /// Device ID or friendly device name to remove.
        target: String,
    },
    /// Stop sharing this computer's status with a family helper (requires Guardian passphrase if Guardian Lock is active).
    StopSharing,
}

fn hearth_config_dir() -> Result<PathBuf, String> {
    directories::ProjectDirs::from("tools", "tirion", "hearth")
        .map(|d| d.config_dir().to_path_buf())
        .ok_or_else(|| "cannot resolve Hearth config directory".to_string())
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
        .map_err(|e| format!("failed reading passphrase: {e}"))?;
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        return Err("Guardian passphrase required (set HEARTH_GUARDIAN_PASSPHRASE or enter via stdin)".to_string());
    }
    Ok(trimmed)
}

fn handle_family_cmd(action: FamilyCommand) -> Result<(), String> {
    let cfg_dir = hearth_config_dir()?;
    let hmac_key = load_or_create_hmac_key(&cfg_dir.join("selfdefense.key"))?;

    match action {
        FamilyCommand::InitShare {
            name,
            helper,
            relay,
            folder,
        } => {
            let transport = if let Some(dir) = folder {
                FamilyTransport::SharedFolder {
                    dir_path: dir.display().to_string(),
                }
            } else {
                let url = relay.unwrap_or_else(|| DEFAULT_FAMILY_RELAY_URL.to_string());
                FamilyTransport::Relay {
                    base_url: family::validate_relay_url(&url)?,
                }
            };
            let share = family::generate_share_credentials(&name, &helper, transport)?;
            let code = family::encode_pairing_code(&share)?;
            let mut fcfg = family::load_family_config(&cfg_dir, &hmac_key)?;
            fcfg.sharing = Some(share);
            family::save_family_config(&cfg_dir, &fcfg, &hmac_key)?;

            println!("Read-only Family Status sharing enabled for \"{name}\" (helper: {helper}).");
            println!("Only shield status and short sanitized alert titles are ever shared.");
            println!("Websites, passwords, IP addresses, and clipboard contents NEVER leave this computer.");
            println!();
            println!("Give this private pairing code to {helper} to run on their computer:");
            println!("  hearth-desktop family add-member {code}");
            println!();

            // Best-effort initial publish so the helper sees status right away when reachable.
            let snap = collect_snapshot(false);
            match publish_family_status_if_configured(&snap) {
                Ok(true) => println!("Published initial encrypted check-in."),
                Ok(false) => {}
                Err(e) => eprintln!("Note: initial publish deferred ({e}). Run `hearth-desktop family publish` when connected."),
            }
            Ok(())
        }
        FamilyCommand::Publish { fast } => {
            let snap = collect_snapshot(!fast);
            if publish_family_status_if_configured(&snap)? {
                println!("Published encrypted read-only Family Status check-in.");
                Ok(())
            } else {
                Err("Family Status sharing is not enabled on this computer. Run `hearth-desktop family init-share` first.".to_string())
            }
        }
        FamilyCommand::AddMember {
            pairing_code,
            offline_hours,
        } => {
            let payload = family::decode_pairing_code(&pairing_code)?;
            let mut fcfg = family::load_family_config(&cfg_dir, &hmac_key)?;
            fcfg.watched_members
                .retain(|m| m.device_id != payload.device_id);
            fcfg.watched_members.push(WatchedFamilyMember {
                device_id: payload.device_id.clone(),
                device_name: payload.device_name.clone(),
                circle_key_b64: payload.circle_key_b64,
                transport: payload.transport,
                offline_after_hours: offline_hours.max(1),
                last_seen_seq: 0,
            });
            family::save_family_config(&cfg_dir, &fcfg, &hmac_key)?;
            println!(
                "Added \"{}\" to your read-only Family Status list (offline alert after {}h).",
                payload.device_name,
                offline_hours.max(1)
            );
            println!("Run `hearth-desktop family status` or open `hearth-desktop` to view.");
            Ok(())
        }
        FamilyCommand::Status { json } => {
            let mut fcfg = family::load_family_config(&cfg_dir, &hmac_key)?;
            let now = family::now_unix_secs();
            let mut seq_changed = false;
            let mut views = Vec::new();
            for m in &mut fcfg.watched_members {
                let before = m.last_seen_seq;
                views.push(family::evaluate_member_view(m, now));
                if m.last_seen_seq != before {
                    seq_changed = true;
                }
            }
            if seq_changed {
                let _ = family::save_family_config(&cfg_dir, &fcfg, &hmac_key);
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&views).unwrap_or_else(|_| "[]".to_string())
                );
                return Ok(());
            }
            if views.is_empty() {
                println!("No family devices configured yet.");
                println!("Run `hearth-desktop family add-member <pairing-code>` to watch a family member's device (read-only).");
                return Ok(());
            }
            println!("Tirion Hearth Family Status (Read-Only, End-to-End Encrypted)");
            println!("=============================================================");
            for v in &views {
                let lock_tag = if v.guardian_locked { " [Guardian Locked]" } else { "" };
                println!(
                    "  [{:?}] {} ({}) — {}{lock_tag}",
                    v.status_color, v.device_name, v.status_label, v.age_label
                );
                println!("      {}", v.headline);
                for a in &v.alerts {
                    println!(
                        "      - [{}] {}",
                        if a.urgent { "URGENT" } else { "Notice" },
                        a.title
                    );
                }
                if let Some(err) = &v.error {
                    println!("      Detail: {err}");
                }
            }
            Ok(())
        }
        FamilyCommand::RemoveMember { target } => {
            let mut fcfg = family::load_family_config(&cfg_dir, &hmac_key)?;
            let before = fcfg.watched_members.len();
            let target_lower = target.trim().to_ascii_lowercase();
            fcfg.watched_members.retain(|m| {
                m.device_id.to_ascii_lowercase() != target_lower
                    && m.device_name.to_ascii_lowercase() != target_lower
            });
            if fcfg.watched_members.len() == before {
                return Err(format!("no watched family member matching '{target}'"));
            }
            family::save_family_config(&cfg_dir, &fcfg, &hmac_key)?;
            println!("Removed '{target}' from your Family Status list.");
            Ok(())
        }
        FamilyCommand::StopSharing => {
            let policy_path = cfg_dir.join("policy.json");
            if policy_path.exists() {
                if let Ok(pol) = load_and_verify_policy(&policy_path, &hmac_key, 0) {
                    if pol.guardian_locked {
                        let pass = read_guardian_passphrase(
                            "Guardian Lock is active. Enter Guardian passphrase to stop Family Status sharing",
                        )?;
                        let _ = verify_guardian_passphrase_on_policy(&policy_path, &hmac_key, &pass)?;
                    }
                }
            }
            let mut fcfg = family::load_family_config(&cfg_dir, &hmac_key)?;
            fcfg.sharing = None;
            family::save_family_config(&cfg_dir, &fcfg, &hmac_key)?;
            println!("Stopped sharing Family Status from this computer.");
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let _sd = hearth_selfdefense::process::harden_current_process();
    let cli = Cli::parse();

    if let Some(Commands::Family { action }) = cli.command {
        return match handle_family_cmd(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("hearth-desktop family error: {e}");
                ExitCode::FAILURE
            }
        };
    }

    let snapshot = collect_snapshot(!cli.fast);
    let _ = publish_family_status_if_configured(&snapshot);

    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&snapshot).unwrap_or_else(|_| "{}".to_string())
        );
        return ExitCode::SUCCESS;
    }

    if cli.status {
        println!("Tirion Hearth — {}", snapshot.overall_headline);
        println!("================================================");
        for p in &snapshot.pillars {
            println!("  [{:?}] {}: {} — {}", p.color, p.name, p.status_label, p.plain_summary);
        }
        if !snapshot.family_members.is_empty() {
            println!();
            println!("Family Status (Read-Only):");
            for m in &snapshot.family_members {
                println!(
                    "  [{:?}] {} ({}) — {} ({})",
                    m.status_color, m.device_name, m.status_label, m.headline, m.age_label
                );
            }
        }
        return ExitCode::SUCCESS;
    }

    let server = match LoopbackServer::bind() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to start local dashboard server: {e}");
            return ExitCode::FAILURE;
        }
    };

    let url = server.url();
    println!("Tirion Hearth dashboard running locally (zero cloud):");
    println!("  {url}");
    if !cli.no_open {
        open_in_browser(&url);
    }

    if let Err(e) = server.serve_forever(snapshot) {
        eprintln!("Dashboard server error: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
}
