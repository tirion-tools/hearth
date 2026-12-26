//! Silent Persistence Watchdog (zero root required, cross-platform).
//!
//! Audits user-level startup entries, systemd user timers/services, crontabs, shell rc hijacks,
//! Windows Run keys / Startup / Scheduled Tasks, and macOS LaunchAgents directly from disk.
//!
//! Self-defense & threat-model invariants:
//! - Strict `symlink_metadata()` check + `<= 128 KiB` read cap per file + max 256 entries.
//! - Diffs against an HMAC-SHA256 tamper-locked baseline (`hearth-selfdefense`) so malware
//!   cannot silently poison the baseline before installing persistence.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
#[cfg(any(target_os = "windows", target_os = "macos"))]
use std::path::PathBuf;
#[cfg(any(target_os = "linux", windows))]
use std::process::Command;

use hearth_selfdefense::integrity::{load_and_verify_signed_json, save_signed_json};
use serde::{Deserialize, Serialize};

use crate::correlate::IncidentSeverity;
use crate::extensions::read_regular_file_capped;

const MAX_PERSISTENCE_FILE_BYTES: usize = 128 * 1024;
const MAX_PERSISTENCE_ENTRIES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceEntry {
    pub id: String,
    pub category: String,
    pub source_path: String,
    pub command: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceFindingKind {
    SuspiciousPersistenceCommand,
    BrowserShortcutOrLaunchHijack,
    NewPersistenceEntry,
    HearthAutostartRemoved,
    BaselineTampered,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceFinding {
    pub kind: PersistenceFindingKind,
    pub severity: IncidentSeverity,
    pub title: String,
    pub plain_summary: String,
    pub action: String,
    pub technical_detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistenceBaseline {
    pub schema_version: u32,
    pub entries: BTreeMap<String, PersistenceEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceAuditReport {
    pub entries_scanned: usize,
    pub baseline_initialized: bool,
    pub findings: Vec<PersistenceFinding>,
    pub entries: Vec<PersistenceEntry>,
}

/// Run a full local persistence audit with HMAC-protected baseline diffing.
pub fn run_persistence_audit(
    baseline_path: Option<&Path>,
    hmac_key: Option<&[u8; 32]>,
    update_baseline: bool,
) -> PersistenceAuditReport {
    let entries = discover_persistence_entries();
    let (previous, mut findings, mut baseline_initialized) =
        load_previous_baseline(baseline_path, hmac_key);

    evaluate_persistence_entries(&entries, previous.as_ref(), &mut findings);

    if let (Some(bpath), Some(key)) = (baseline_path, hmac_key) {
        if (previous.is_none()
            && findings
                .iter()
                .all(|f| f.kind != PersistenceFindingKind::BaselineTampered))
            || update_baseline
        {
            let snap = build_baseline(&entries);
            if save_signed_json(bpath, &snap, key).is_ok() && previous.is_none() {
                baseline_initialized = true;
            }
        }
    }

    PersistenceAuditReport {
        entries_scanned: entries.len(),
        baseline_initialized,
        findings,
        entries,
    }
}

fn load_previous_baseline(
    baseline_path: Option<&Path>,
    hmac_key: Option<&[u8; 32]>,
) -> (Option<PersistenceBaseline>, Vec<PersistenceFinding>, bool) {
    let (Some(path), Some(key)) = (baseline_path, hmac_key) else {
        return (None, Vec::new(), false);
    };
    if fs::symlink_metadata(path).is_err() {
        return (None, Vec::new(), false);
    }
    match load_and_verify_signed_json::<PersistenceBaseline>(path, key) {
        Ok(b) => (Some(b), Vec::new(), false),
        Err(tamper) => (
            None,
            vec![PersistenceFinding {
                kind: PersistenceFindingKind::BaselineTampered,
                severity: IncidentSeverity::Critical,
                title: "Hearth's startup persistence baseline was tampered with".to_string(),
                plain_summary: "An unrecognized change broke the cryptographic seal on Hearth's saved startup list. Malware sometimes tampers with baselines before adding a startup task.".to_string(),
                action: "Review all startup apps and scheduled tasks below, then run `hearth-vault audit-persistence --accept-baseline` once verified.".to_string(),
                technical_detail: tamper.technical_detail,
            }],
            false,
        ),
    }
}

fn build_baseline(entries: &[PersistenceEntry]) -> PersistenceBaseline {
    let mut map = BTreeMap::new();
    for e in entries {
        map.insert(e.id.clone(), e.clone());
    }
    PersistenceBaseline {
        schema_version: 1,
        entries: map,
    }
}

/// Identify whether a persistence entry belongs to Tirion Hearth's own autostart protection.
pub fn is_hearth_autostart_entry(entry: &PersistenceEntry) -> bool {
    let combined = format!("{} {} {}", entry.id, entry.source_path, entry.command).to_ascii_lowercase();
    combined.contains("hearth-guard")
        || combined.contains("hearth-vault")
        || combined.contains("hearth-desktop")
        || combined.contains("tirionhearthguard")
        || combined.contains("tirionhearthvault")
        || combined.contains("tools.tirion.hearth")
}

/// Pure, deterministic evaluator for startup/persistence entries and baseline diffs.
pub fn evaluate_persistence_entries(
    entries: &[PersistenceEntry],
    previous_baseline: Option<&PersistenceBaseline>,
    out: &mut Vec<PersistenceFinding>,
) {
    let mut current_by_id: BTreeMap<&str, &PersistenceEntry> = BTreeMap::new();
    for entry in entries {
        current_by_id.insert(entry.id.as_str(), entry);
    }

    // Self-defense check: if one of Hearth's own startup entries disappeared from the signed
    // baseline (malware disabling Hearth before next reboot), raise a Critical tamper alert.
    if let Some(prev) = previous_baseline {
        for (id, prev_entry) in &prev.entries {
            if !is_hearth_autostart_entry(prev_entry) {
                continue;
            }
            let still_intact = current_by_id
                .get(id.as_str())
                .map(|cur| is_hearth_autostart_entry(cur))
                .unwrap_or(false);
            if !still_intact {
                out.push(PersistenceFinding {
                    kind: PersistenceFindingKind::HearthAutostartRemoved,
                    severity: IncidentSeverity::Critical,
                    title: format!(
                        "Hearth's automatic startup protection was removed ({})",
                        prev_entry.category
                    ),
                    plain_summary: "A Hearth background startup entry was removed or altered so Hearth would not start automatically after your next reboot. Malware sometimes disables security autostart entries to survive restarts.".to_string(),
                    action: format!(
                        "Re-enable Hearth startup protection (missing entry: {}) and run a full antivirus scan.",
                        prev_entry.source_path
                    ),
                    technical_detail: format!(
                        "missing_hearth_autostart id={} category={} path={}",
                        prev_entry.id, prev_entry.category, prev_entry.source_path
                    ),
                });
            }
        }
    }

    for entry in entries {
        let reasons = inspect_persistence_command(&entry.command);
        let is_browser_hijack = reasons.iter().any(|r| r.starts_with("browser_flag_"));
        let is_new = previous_baseline
            .map(|b| b.entries.get(&entry.id).map(|p| &p.command) != Some(&entry.command))
            .unwrap_or(false);

        if is_browser_hijack {
            out.push(PersistenceFinding {
                kind: PersistenceFindingKind::BrowserShortcutOrLaunchHijack,
                severity: IncidentSeverity::Critical,
                title: format!(
                    "Startup item launches a browser with hidden hijack flags ({})",
                    entry.category
                ),
                plain_summary: "A startup entry passes hidden developer or extension-sideloading flags to your browser. Attackers use this to load spyware extensions or read your logged-in cookies every time you start your computer.".to_string(),
                action: format!("Inspect and remove the unexpected entry at {}.", entry.source_path),
                technical_detail: format!(
                    "category={} path={} reasons=[{}] cmd={}",
                    entry.category,
                    entry.source_path,
                    reasons.join(","),
                    entry.command.chars().take(180).collect::<String>()
                ),
            });
        } else if !reasons.is_empty() {
            out.push(PersistenceFinding {
                kind: PersistenceFindingKind::SuspiciousPersistenceCommand,
                severity: IncidentSeverity::Critical,
                title: format!(
                    "Suspicious program set to run automatically ({})",
                    entry.category
                ),
                plain_summary: format!(
                    "An automatic startup item runs a suspicious command or temporary-folder script ({}). Legitimate consumer apps rarely launch hidden scripts from Temp or Downloads at login.",
                    reasons.join(", ")
                ),
                action: format!(
                    "Check {} and remove this entry if you did not intentionally set it up.",
                    entry.source_path
                ),
                technical_detail: format!(
                    "category={} path={} reasons=[{}] cmd={}",
                    entry.category,
                    entry.source_path,
                    reasons.join(","),
                    entry.command.chars().take(180).collect::<String>()
                ),
            });
        } else if is_new {
            out.push(PersistenceFinding {
                kind: PersistenceFindingKind::NewPersistenceEntry,
                severity: IncidentSeverity::Suspicious,
                title: format!("New startup item added ({})", entry.category),
                plain_summary: format!(
                    "A new program was added to run automatically at login ({}).",
                    entry.source_path
                ),
                action: "If you just installed this app yourself, run `hearth-vault audit-persistence --accept-baseline`. Otherwise remove it.".to_string(),
                technical_detail: format!(
                    "category={} path={} cmd={}",
                    entry.category,
                    entry.source_path,
                    entry.command.chars().take(180).collect::<String>()
                ),
            });
        }
    }
}

/// Inspect a startup/scheduled-task command line for high-signal malware persistence smells.
pub fn inspect_persistence_command(cmd: &str) -> Vec<String> {
    let lower = cmd.to_ascii_lowercase();
    let mut reasons = Vec::new();

    if lower.contains("--load-extension") {
        reasons.push("browser_flag_load_extension".to_string());
    }
    if lower.contains("--disable-extensions") {
        reasons.push("browser_flag_disable_extensions".to_string());
    }
    if lower.contains("--remote-debugging-port") {
        reasons.push("browser_flag_remote_debugging".to_string());
    }
    if lower.contains("--disable-web-security") {
        reasons.push("browser_flag_disable_web_security".to_string());
    }

    if lower.contains("/tmp/")
        || lower.contains("/dev/shm/")
        || lower.contains("/var/tmp/")
        || lower.contains("\\temp\\")
        || lower.contains("%temp%")
        || lower.contains("/downloads/")
        || lower.contains("\\downloads\\")
    {
        reasons.push("executes_from_temp_or_downloads".to_string());
    }

    if (lower.contains("powershell") || lower.contains("pwsh"))
        && (lower.contains(" -enc")
            || lower.contains(" -encodedcommand")
            || lower.contains("downloadstring")
            || lower.contains("iex ")
            || lower.contains("iex(")
            || lower.contains(" -w hidden")
            || lower.contains("windowstyle hidden"))
    {
        reasons.push("obfuscated_or_hidden_powershell".to_string());
    }

    if lower.contains("mshta ")
        || lower.contains("mshta.exe")
        || lower.contains("wscript ")
        || lower.contains("wscript.exe")
        || lower.contains("regsvr32 ")
    {
        reasons.push("windows_lolbin_script_host".to_string());
    }

    if ((lower.contains("curl ") || lower.contains("wget "))
        && (lower.contains("| sh") || lower.contains("| bash") || lower.contains("|sh")))
        || (lower.contains("base64 -d") && lower.contains('|'))
    {
        reasons.push("download_or_base64_pipe_to_shell".to_string());
    }

    reasons
}

/// Discover unprivileged user-level persistence entries across Linux, Windows, and macOS.
pub fn discover_persistence_entries() -> Vec<PersistenceEntry> {
    let mut out = Vec::new();
    let Some(home) = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()) else {
        return out;
    };

    #[cfg(target_os = "linux")]
    {
        collect_linux_autostart(&home, &mut out);
        collect_linux_systemd_user(&home, &mut out);
        collect_linux_crontab(&mut out);
        collect_unix_shell_rc_hijacks(&home, &mut out);
    }

    #[cfg(target_os = "windows")]
    {
        collect_windows_run_keys(&mut out);
        collect_windows_startup_folder(&home, &mut out);
        collect_windows_scheduled_tasks(&mut out);
    }

    #[cfg(target_os = "macos")]
    {
        collect_macos_launch_agents(&home, &mut out);
        collect_unix_shell_rc_hijacks(&home, &mut out);
    }

    out.truncate(MAX_PERSISTENCE_ENTRIES);
    out
}

#[cfg(target_os = "linux")]
fn collect_linux_autostart(home: &Path, out: &mut Vec<PersistenceEntry>) {
    let dir = home.join(".config/autostart");
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    for f in entries.flatten().take(64) {
        let p = f.path();
        if p.extension().and_then(|e| e.to_str()) != Some("desktop") {
            continue;
        }
        let Some(raw) = read_regular_file_capped(&p, MAX_PERSISTENCE_FILE_BYTES) else {
            continue;
        };
        if let Some(exec_line) = raw
            .lines()
            .find_map(|l| l.trim().strip_prefix("Exec="))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.push(PersistenceEntry {
                id: format!("autostart:{}", p.display()),
                category: "Linux Autostart".to_string(),
                source_path: p.display().to_string(),
                command: exec_line.chars().take(300).collect(),
            });
        }
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_systemd_user(home: &Path, out: &mut Vec<PersistenceEntry>) {
    let dir = home.join(".config/systemd/user");
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    for f in entries.flatten().take(64) {
        let p = f.path();
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "service" && ext != "timer" {
            continue;
        }
        let Some(raw) = read_regular_file_capped(&p, MAX_PERSISTENCE_FILE_BYTES) else {
            continue;
        };
        let cmd = raw
            .lines()
            .find_map(|l| l.trim().strip_prefix("ExecStart="))
            .map(str::trim)
            .unwrap_or("(timer unit)");
        out.push(PersistenceEntry {
            id: format!("systemd-user:{}", p.display()),
            category: "systemd User Unit".to_string(),
            source_path: p.display().to_string(),
            command: cmd.chars().take(300).collect(),
        });
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_crontab(out: &mut Vec<PersistenceEntry>) {
    let Ok(output) = Command::new("crontab").arg("-l").output() else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for (idx, line) in text.lines().enumerate().take(64) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        out.push(PersistenceEntry {
            id: format!("crontab:line-{idx}"),
            category: "User Crontab".to_string(),
            source_path: "crontab -l".to_string(),
            command: trimmed.chars().take(300).collect(),
        });
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn collect_unix_shell_rc_hijacks(home: &Path, out: &mut Vec<PersistenceEntry>) {
    for rc in [".bashrc", ".profile", ".zshrc"] {
        let p = home.join(rc);
        let Some(raw) = read_regular_file_capped(&p, MAX_PERSISTENCE_FILE_BYTES) else {
            continue;
        };
        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !inspect_persistence_command(trimmed).is_empty() {
                out.push(PersistenceEntry {
                    id: format!("shellrc:{}:{idx}", p.display()),
                    category: "Shell Startup Script".to_string(),
                    source_path: format!("{}:{}", p.display(), idx + 1),
                    command: trimmed.chars().take(300).collect(),
                });
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn collect_windows_run_keys(out: &mut Vec<PersistenceEntry>) {
    for key in [
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ] {
        let Ok(output) = Command::new("reg").args(["query", key]).output() else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines().take(64) {
            if let Some((left, right)) = line.split_once("REG_SZ")
                .or_else(|| line.split_once("REG_EXPAND_SZ"))
            {
                let name = left.trim();
                let cmd = right.trim();
                if !name.is_empty() && !cmd.is_empty() {
                    out.push(PersistenceEntry {
                        id: format!("reg:{key}\\{name}"),
                        category: "Windows Startup Registry".to_string(),
                        source_path: format!("{key}\\{name}"),
                        command: cmd.chars().take(300).collect(),
                    });
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn collect_windows_startup_folder(home: &Path, out: &mut Vec<PersistenceEntry>) {
    let appdata = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("AppData/Roaming"));
    let dir = appdata.join(r"Microsoft\Windows\Start Menu\Programs\Startup");
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    for f in entries.flatten().take(64) {
        let p = f.path();
        if fs::symlink_metadata(&p)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(true)
        {
            continue;
        }
        // Best-effort printable string scan on `.lnk` / script files to spot injected browser/LOLBin args
        let cmd = read_regular_file_capped(&p, MAX_PERSISTENCE_FILE_BYTES)
            .map(|s| {
                s.chars()
                    .filter(|c| c.is_ascii_graphic() || *c == ' ')
                    .take(300)
                    .collect()
            })
            .unwrap_or_else(|| p.display().to_string());
        out.push(PersistenceEntry {
            id: format!("startup:{}", p.display()),
            category: "Windows Startup Folder".to_string(),
            source_path: p.display().to_string(),
            command: cmd,
        });
    }
}

#[cfg(target_os = "windows")]
fn collect_windows_scheduled_tasks(out: &mut Vec<PersistenceEntry>) {
    let Ok(output) = Command::new("schtasks")
        .args(["/query", "/fo", "LIST", "/v"])
        .output()
    else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut cur_name = String::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("TaskName:") {
            cur_name = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("Task To Run:") {
            let cmd = v.trim();
            if !cur_name.is_empty()
                && !cur_name.starts_with(r"\Microsoft\")
                && !cmd.is_empty()
                && !inspect_persistence_command(cmd).is_empty()
            {
                out.push(PersistenceEntry {
                    id: format!("schtask:{cur_name}"),
                    category: "Windows Scheduled Task".to_string(),
                    source_path: cur_name.clone(),
                    command: cmd.chars().take(300).collect(),
                });
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn collect_macos_launch_agents(home: &Path, out: &mut Vec<PersistenceEntry>) {
    for dir in [
        home.join("Library/LaunchAgents"),
        PathBuf::from("/Library/LaunchAgents"),
    ] {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for f in entries.flatten().take(64) {
            let p = f.path();
            if p.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            let Some(raw) = read_regular_file_capped(&p, MAX_PERSISTENCE_FILE_BYTES) else {
                continue;
            };
            let compact: String = raw
                .lines()
                .map(str::trim)
                .filter(|l| l.starts_with("<string>"))
                .map(|l| l.trim_start_matches("<string>").trim_end_matches("</string>"))
                .collect::<Vec<_>>()
                .join(" ");
            if !compact.is_empty() {
                out.push(PersistenceEntry {
                    id: format!("launchagent:{}", p.display()),
                    category: "macOS LaunchAgent".to_string(),
                    source_path: p.display().to_string(),
                    command: compact.chars().take(300).collect(),
                });
            }
        }
    }
}
