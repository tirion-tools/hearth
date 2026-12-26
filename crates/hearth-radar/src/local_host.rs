//! Local host fingerprinting: OS family/version, kernel, and high-risk installed
//! consumer browsers/tools (Chrome, Edge, Firefox, Brave, OpenSSH, 7-Zip, VLC).

use std::process::Command;

use hearth_intel::{DeviceFingerprint, InstalledSoftware};
use sysinfo::System;

/// Fingerprint the computer running `hearth-radar` (zero root/admin privileges required).
pub fn fingerprint_local_host() -> DeviceFingerprint {
    let os_name = System::name().unwrap_or_else(|| std::env::consts::OS.to_string());
    let os_version = System::os_version();
    let long_os = System::long_os_version().unwrap_or_else(|| os_name.clone());
    let host = System::host_name().unwrap_or_else(|| "this-computer".to_string());

    let os_family = canonical_os_family(&os_name);
    let installed_apps = discover_installed_apps();
    let mut legacy_signals = Vec::new();
    if let Some(wifi_sig) = detect_weak_wifi_security() {
        legacy_signals.push(wifi_sig.to_string());
    }

    DeviceFingerprint {
        id: "local-host".to_string(),
        label: format!("This computer ({host} · {long_os})"),
        ip: None,
        mac_vendor: None,
        is_gateway: false,
        is_local_host: true,
        os_family: Some(os_family),
        os_version,
        model: None,
        firmware_version: None,
        firmware_build_year: None,
        kernel_version: None,
        legacy_signals,
        installed_apps,
        services: Vec::new(),
        upnp_forwarded_ports: Vec::new(),
    }
}

/// Unprivileged local Wi-Fi security mode check (zero network packets): flags WEP, WPA1/TKIP,
/// or Open Wi-Fi so users on ancient 2005-2012 routers or misconfigured hotspots get warned.
fn detect_weak_wifi_security() -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    {
        let out = Command::new("nmcli")
            .args(["-t", "-f", "ACTIVE,SECURITY", "dev", "wifi"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(sec) = line.strip_prefix("yes:") {
                return classify_wifi_security(sec);
            }
        }
        None
    }

    #[cfg(target_os = "windows")]
    {
        let out = Command::new("netsh")
            .args(["wlan", "show", "interfaces"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut auth = String::new();
        let mut cipher = String::new();
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                if kl == "authentication" {
                    auth = v.trim().to_string();
                } else if kl == "cipher" {
                    cipher = v.trim().to_string();
                }
            }
        }
        if auth.is_empty() && cipher.is_empty() {
            return None;
        }
        return classify_wifi_security(&format!("{auth} {cipher}"));
    }

    #[cfg(target_os = "macos")]
    {
        let out = Command::new("system_profiler")
            .arg("SPAirPortDataType")
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("Security") {
                    return classify_wifi_security(v.trim());
                }
            }
        }
        None
    }
}

/// Classify a Wi-Fi security string (`"WPA2"`, `"WPA3"`, `"WEP"`, `"WPA1 TKIP"`, `"Open"`).
/// Returns `Some("wifi_wep" | "wifi_wpa1" | "wifi_open")` for unsafe modes, `None` for WPA2/WPA3.
pub fn classify_wifi_security(raw: &str) -> Option<&'static str> {
    let up = raw.trim().to_ascii_uppercase();
    if up.is_empty() || up == "--" || up == "NONE" || up == "OPEN" {
        return Some("wifi_open");
    }
    if up.contains("WPA3") || up.contains("SAE") || up.contains("WPA2") {
        // Modern WPA2/WPA3 unless exclusively TKIP with no CCMP/AES
        if up.contains("TKIP") && !up.contains("CCMP") && !up.contains("AES") && !up.contains("WPA3") {
            return Some("wifi_wpa1");
        }
        return None;
    }
    if up.contains("WEP") {
        return Some("wifi_wep");
    }
    if up.contains("WPA") || up.contains("TKIP") {
        return Some("wifi_wpa1");
    }
    None
}

fn canonical_os_family(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("windows") {
        "windows".to_string()
    } else if lower.contains("ubuntu") {
        "ubuntu".to_string()
    } else if lower.contains("debian") {
        "debian".to_string()
    } else if lower.contains("fedora") {
        "fedora".to_string()
    } else if lower.contains("mac") || lower.contains("darwin") {
        "macos".to_string()
    } else {
        std::env::consts::OS.to_string()
    }
}

fn discover_installed_apps() -> Vec<InstalledSoftware> {
    let mut out = Vec::new();

    #[cfg(target_os = "linux")]
    let candidates: &[(&str, &[&str], &[&str])] = &[
        ("chrome", &["google-chrome", "google-chrome-stable"], &["--version"]),
        ("chromium", &["chromium", "chromium-browser"], &["--version"]),
        ("firefox", &["firefox"], &["--version"]),
        ("brave", &["brave-browser"], &["--version"]),
        ("edge", &["microsoft-edge", "microsoft-edge-stable"], &["--version"]),
        ("openssh", &["ssh"], &["-V"]),
        ("7zip", &["7z", "7zz"], &["--help"]),
        ("vlc", &["vlc"], &["--version"]),
    ];

    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &[&str], &[&str])] = &[
        (
            "chrome",
            &["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"],
            &["--version"],
        ),
        (
            "firefox",
            &["/Applications/Firefox.app/Contents/MacOS/firefox"],
            &["--version"],
        ),
        (
            "brave",
            &["/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"],
            &["--version"],
        ),
        ("openssh", &["ssh"], &["-V"]),
    ];

    #[cfg(target_os = "windows")]
    let candidates: &[(&str, &[&str], &[&str])] = &[
        ("openssh", &["ssh.exe"], &["-V"]),
    ];

    for (app_name, bins, args) in candidates {
        for bin in *bins {
            if let Some(ver) = probe_command_version(bin, args) {
                out.push(InstalledSoftware {
                    name: (*app_name).to_string(),
                    version: ver,
                });
                break;
            }
        }
    }

    #[cfg(target_os = "windows")]
    discover_windows_browsers(&mut out);

    out
}

fn probe_command_version(bin: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(bin).args(args).output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}\n{stderr}");
    extract_first_version(&combined)
}

#[cfg(target_os = "windows")]
fn discover_windows_browsers(out: &mut Vec<InstalledSoftware>) {
    // Read browser versions from standard Windows install paths via directory names
    // (Chrome/Edge/Brave store their exact version as the subfolder name inside `Application\`).
    let roots = [
        std::env::var("PROGRAMFILES").ok(),
        std::env::var("PROGRAMFILES(X86)").ok(),
        std::env::var("LOCALAPPDATA").ok(),
    ];
    let browsers = [
        ("chrome", "Google\\Chrome\\Application"),
        ("edge", "Microsoft\\Edge\\Application"),
        ("brave", "BraveSoftware\\Brave-Browser\\Application"),
    ];
    for (name, rel) in browsers {
        if out.iter().any(|a| a.name == name) {
            continue;
        }
        'root: for root in roots.iter().flatten() {
            let dir = std::path::Path::new(root).join(rel);
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                        let fname = entry.file_name().to_string_lossy().to_string();
                        if fname.split('.').count() >= 3
                            && fname.chars().all(|c| c.is_ascii_digit() || c == '.')
                        {
                            out.push(InstalledSoftware {
                                name: name.to_string(),
                                version: fname,
                            });
                            break 'root;
                        }
                    }
                }
            }
        }
    }
}

/// Extract the first `major.minor[.patch...]` version token from a CLI `--version` string.
pub fn extract_first_version(text: &str) -> Option<String> {
    for tok in text.split(|c: char| {
        !(c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    }) {
        let trimmed = tok
            .trim_start_matches("OpenSSH_")
            .trim_start_matches(['v', 'V']);
        let core = trimmed.split(['-', ',']).next().unwrap_or(trimmed);
        if core.contains('.')
            && core.chars().next().is_some_and(|c| c.is_ascii_digit())
            && core
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.' || c == 'p')
        {
            return Some(core.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_versions_from_common_cli_outputs() {
        assert_eq!(
            extract_first_version("Google Chrome 134.0.6998.89 "),
            Some("134.0.6998.89".to_string())
        );
        assert_eq!(
            extract_first_version("Mozilla Firefox 136.0.1"),
            Some("136.0.1".to_string())
        );
        assert_eq!(
            extract_first_version("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13"),
            Some("9.6p1".to_string())
        );
    }

    #[test]
    fn classifies_weak_and_modern_wifi_security_modes() {
        assert_eq!(classify_wifi_security("WPA2"), None);
        assert_eq!(classify_wifi_security("WPA2 WPA3"), None);
        assert_eq!(classify_wifi_security("WPA3-Personal"), None);
        assert_eq!(classify_wifi_security("WPA2-Personal CCMP"), None);
        assert_eq!(classify_wifi_security("WEP"), Some("wifi_wep"));
        assert_eq!(classify_wifi_security("WPA1"), Some("wifi_wpa1"));
        assert_eq!(classify_wifi_security("WPA-Personal TKIP"), Some("wifi_wpa1"));
        assert_eq!(classify_wifi_security("Open"), Some("wifi_open"));
        assert_eq!(classify_wifi_security("--"), Some("wifi_open"));
    }
}
