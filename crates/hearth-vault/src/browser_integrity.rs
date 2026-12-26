//! Browser App-Bound Encryption (ABE) & Process-Injection Guard.
//!
//! Defends against late-2026 Lazarus `BLINDINGCAN` / `ChromElevator`-style browser credential
//! theft, where attackers bypass OS-level App-Bound Encryption by:
//!   1. Spawning a hidden/headless `chrome.exe` or `msedge.exe` with `--remote-debugging-port`
//!      / `--remote-debugging-pipe` / `--load-extension` against the user's real profile.
//!   2. Spawning a browser process from a staged binary in `Temp`/`Downloads` or a LOLBin
//!      (`powershell`, `mshta`, `wscript`, `rundll32`) to inject code into it.
//!   3. Injecting or DLL-sideloading an untrusted `.dll` / `.so` from `Temp`, `Downloads`,
//!      `/tmp`, `/dev/shm`, or a deleted memfd directly into a live browser process.

#[cfg(any(target_os = "linux", windows))]
use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::allowlist::{OriginRisk, ProcessIdentity, classify_process};
use crate::correlate::{IncidentSeverity, RecoveryStep, build_recovery_playbook};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserIntegrityRule {
    /// Browser launched with `--remote-debugging-port` / `--remote-debugging-pipe` / `--load-extension`
    /// in headless mode, against a real user profile, or by an untrusted parent.
    RemoteDebuggingHarvest,
    /// Browser spawned directly from a staging/temp binary or script LOLBin (`ChromElevator` / `BLINDINGCAN`).
    AbnormalBrowserParent,
    /// Untrusted or unlinked DLL / shared object loaded inside a live browser process.
    InjectedBrowserModule,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserIntegrityAlert {
    pub rule: BrowserIntegrityRule,
    pub severity: IncidentSeverity,
    pub pid: u32,
    pub browser_name: String,
    pub title: String,
    pub plain_summary: String,
    pub action: String,
    pub technical_detail: String,
    pub recovery_playbook: Vec<RecoveryStep>,
}

/// Returns `true` if the executable name looks like a Chromium/Firefox desktop browser.
pub fn is_browser_process_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    matches!(
        stem,
        "chrome"
            | "google-chrome"
            | "google chrome"
            | "chromium"
            | "chromium-browser"
            | "msedge"
            | "microsoft-edge"
            | "microsoft edge"
            | "brave"
            | "brave-browser"
            | "brave browser"
            | "firefox"
            | "firefox-bin"
            | "safari"
            | "vivaldi"
            | "vivaldi-bin"
            | "opera"
    )
}

fn looks_like_real_profile_arg(arg_lower: &str) -> bool {
    arg_lower.contains("user data")
        || arg_lower.contains(".config/google-chrome")
        || arg_lower.contains(".config/microsoft-edge")
        || arg_lower.contains(".config/bravesoftware")
        || arg_lower.contains(".mozilla/firefox")
        || arg_lower.contains("application support/google/chrome")
}

fn is_suspicious_parent_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    matches!(
        stem,
        "powershell"
            | "pwsh"
            | "mshta"
            | "wscript"
            | "cscript"
            | "regsvr32"
            | "rundll32"
            | "certutil"
            | "bitsadmin"
            | "msiexec"
    )
}

/// Evaluate a running browser process's command-line flags and parent lineage for
/// `BLINDINGCAN` / `ChromElevator`-style App-Bound Encryption harvesting.
pub fn assess_browser_lineage_and_flags(
    browser: &ProcessIdentity,
    parent: Option<&ProcessIdentity>,
) -> Vec<BrowserIntegrityAlert> {
    if !is_browser_process_name(&browser.name) {
        return Vec::new();
    }

    let mut alerts = Vec::new();
    let joined_lower = browser
        .cmdline
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect::<Vec<_>>();

    let has_remote_debug = joined_lower.iter().any(|a| {
        a.starts_with("--remote-debugging-port")
            || a.starts_with("--remote-debugging-pipe")
            || a.starts_with("--remote-allow-origins")
    });
    let has_headless = joined_lower
        .iter()
        .any(|a| a == "--headless" || a.starts_with("--headless="));
    let has_load_ext = joined_lower
        .iter()
        .any(|a| a.starts_with("--load-extension=") || a.starts_with("--disable-extensions-except="));
    let touches_real_profile = joined_lower
        .iter()
        .any(|a| a.starts_with("--user-data-dir") && looks_like_real_profile_arg(a));
    // Also flag default profile (no `--user-data-dir` passed at all) when paired with headless remote-debug
    let uses_default_profile = !joined_lower.iter().any(|a| a.starts_with("--user-data-dir"));

    let parent_origin = parent.map(|p| classify_process(p).1);
    let parent_is_staged = matches!(
        parent_origin,
        Some(OriginRisk::TempOrDownloads | OriginRisk::DeletedOrUnknown)
    );
    let parent_is_lolbin = parent
        .map(|p| is_suspicious_parent_name(&p.name))
        .unwrap_or(false);
    let parent_spoofed_dir = parent
        .and_then(|p| p.exe_path.as_deref())
        .map(|p| {
            let norm = p.replace('\\', "/").to_ascii_lowercase();
            norm.contains("/appdata/local/temp/")
                || norm.contains("/appdata/roaming/openai/")
                || norm.contains("/appdata/local/openai/")
                || norm.contains("/appdata/roaming/line/")
                || norm.contains("/dnscache/")
                || norm.contains("/public/")
        })
        .unwrap_or(false);

    // Rule 1: Remote debugging or forced extension load aimed at decrypting real cookies/passwords
    if (has_remote_debug && (has_headless || touches_real_profile || uses_default_profile || parent_is_staged || parent_is_lolbin))
        || (has_load_ext && (has_headless || parent_is_staged || parent_is_lolbin))
    {
        alerts.push(BrowserIntegrityAlert {
            rule: BrowserIntegrityRule::RemoteDebuggingHarvest,
            severity: IncidentSeverity::Critical,
            pid: browser.pid,
            browser_name: browser.name.clone(),
            title: format!(
                "Stopped hidden password extraction inside {}",
                browser.name
            ),
            plain_summary: format!(
                "A program launched {} in hidden debugging mode to read your decrypted passwords and sign-in cookies directly from inside the browser.",
                browser.name
            ),
            action: "Close the hidden browser window and follow the recovery steps from your phone if you did not start a developer debugger yourself.".to_string(),
            technical_detail: format!(
                "pid={} browser={} remote_debug={has_remote_debug} headless={has_headless} load_ext={has_load_ext} parent={}",
                browser.pid,
                browser.name,
                parent.map(|p| p.name.as_str()).unwrap_or("unknown")
            ),
            recovery_playbook: build_recovery_playbook(
                crate::correlate::ExposureLevel::RealVaultTouched,
            ),
        });
    }

    // Rule 2: Browser spawned by a staged temp/Downloads binary or LOLBin (classic ChromElevator hollowing/injection)
    if parent_is_staged || parent_is_lolbin || parent_spoofed_dir {
        let pname = parent.map(|p| p.name.as_str()).unwrap_or("unknown");
        let pexe = parent
            .and_then(|p| p.exe_path.as_deref())
            .unwrap_or("unknown");
        alerts.push(BrowserIntegrityAlert {
            rule: BrowserIntegrityRule::AbnormalBrowserParent,
            severity: IncidentSeverity::Critical,
            pid: browser.pid,
            browser_name: browser.name.clone(),
            title: format!(
                "Suspicious program launched {} ({})",
                browser.name, pname
            ),
            plain_summary: format!(
                "An unrecognized program ({pname}) started {} directly, which is a common trick attackers use to inject code and steal browser passwords.",
                browser.name
            ),
            action: "Close this program and review the recovery steps below from your phone.".to_string(),
            technical_detail: format!(
                "pid={} browser={} parent_name={pname} parent_exe={pexe}",
                browser.pid, browser.name
            ),
            recovery_playbook: build_recovery_playbook(
                crate::correlate::ExposureLevel::RealVaultTouched,
            ),
        });
    }

    alerts
}

/// Evaluate loaded DLL / `.so` module paths inside a live browser process for untrusted
/// injection or DLL sideloading (`ChromElevator` / `BLINDINGCAN`).
pub fn assess_browser_modules(
    browser: &ProcessIdentity,
    module_paths: &[String],
) -> Option<BrowserIntegrityAlert> {
    if !is_browser_process_name(&browser.name) {
        return None;
    }

    let mut suspicious: Vec<String> = Vec::new();
    for raw in module_paths {
        let norm = raw.replace('\\', "/").to_ascii_lowercase();
        let is_lib = norm.ends_with(".dll")
            || norm.ends_with(".so")
            || norm.contains(".so.")
            || norm.ends_with(" (deleted)");
        if !is_lib {
            continue;
        }
        // Ignore harmless deleted shm/font/gpu mappings on Linux (`/memfd:`, `/dev/shm/.org.chromium`)
        if norm.contains("/.org.chromium.")
            || norm.contains("mesa_shader_cache")
            || norm.contains("/fontconfig/")
        {
            continue;
        }
        let untrusted_location = norm.starts_with("/tmp/")
            || norm.starts_with("/var/tmp/")
            || norm.starts_with("/dev/shm/")
            || norm.contains("/downloads/")
            || norm.contains("/appdata/local/temp/")
            || norm.contains("/appdata/roaming/openai/")
            || norm.contains("/appdata/local/line/")
            || norm.contains("/users/public/")
            || norm.contains("chromelevator")
            || (norm.ends_with(" (deleted)") && (norm.contains(".so") || norm.starts_with("/tmp/") || norm.starts_with("/dev/shm/")));

        if untrusted_location && !suspicious.contains(raw) {
            suspicious.push(raw.clone());
        }
    }

    if suspicious.is_empty() {
        return None;
    }

    Some(BrowserIntegrityAlert {
        rule: BrowserIntegrityRule::InjectedBrowserModule,
        severity: IncidentSeverity::Critical,
        pid: browser.pid,
        browser_name: browser.name.clone(),
        title: format!(
            "Untrusted code injected into {}",
            browser.name
        ),
        plain_summary: format!(
            "Hearth spotted an untrusted library loaded directly inside {}. Attackers inject code into browsers to bypass password and cookie encryption.",
            browser.name
        ),
        action: "Close your browser right away and change your important passwords from your phone.".to_string(),
        technical_detail: format!(
            "pid={} browser={} injected_modules={}",
            browser.pid,
            browser.name,
            suspicious.join(",")
        ),
        recovery_playbook: build_recovery_playbook(
            crate::correlate::ExposureLevel::RealVaultTouched,
        ),
    })
}

/// Enumerate loaded shared libraries inside `pid` (Linux `/proc/<pid>/maps`, Windows ToolHelp).
#[cfg(target_os = "linux")]
pub fn list_process_module_paths(pid: u32) -> Vec<String> {
    let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in maps.lines() {
        // Format: addr perms offset dev inode pathname
        let mut parts = line.splitn(6, ' ');
        let _ = (parts.next(), parts.next(), parts.next(), parts.next(), parts.next());
        if let Some(rest) = parts.next() {
            let path = rest.trim();
            if path.starts_with('/') && seen.insert(path.to_string()) {
                out.push(path.to_string());
            }
        }
    }
    out
}

#[cfg(windows)]
pub fn list_process_module_paths(pid: u32) -> Vec<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW,
        TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
    };

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return Vec::new();
    }

    let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    if unsafe { Module32FirstW(snap, &mut entry) } != 0 {
        loop {
            let len = entry
                .szExePath
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExePath.len());
            let path = String::from_utf16_lossy(&entry.szExePath[..len]);
            if !path.is_empty() && seen.insert(path.clone()) {
                out.push(path);
            }
            if unsafe { Module32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe {
        CloseHandle(snap);
    }
    out
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn list_process_module_paths(_pid: u32) -> Vec<String> {
    Vec::new()
}
