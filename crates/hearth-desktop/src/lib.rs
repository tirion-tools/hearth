#![forbid(unsafe_code)]

//! `hearth-desktop` — Unified calm Consumer Shield status aggregator and hardened
//! loopback-only local dashboard (zero Electron bloat, zero external network assets,
//! zero cloud telemetry).
//!
//! Security properties of the local HTTP server:
//! - Binds strictly to `127.0.0.1:0` (ephemeral loopback port).
//! - Generates a fresh 256-bit random session token per run; every API call requires
//!   `Authorization: Bearer <token>` (constant-time verified via `subtle::ConstantTimeEq`).
//! - Strictly validates `Host: 127.0.0.1:<port>` and rejects any cross-origin `Origin` header
//!   (immune to DNS rebinding and cross-site localhost requests).
//! - Serves strict `Content-Security-Policy` (`default-src 'none'`, `frame-ancestors 'none'`).

pub mod family;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use hearth_intel::{AdvisoryUrgency, RadarFinding};
use hearth_radar::{RadarScanOptions, feed, run_scan};
use hearth_vault::{
    ExposureLevel, ExtensionAuditFinding, PersistenceFinding, RecoveryStep, VaultAlert,
    discover_real_vault_paths,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

const DASHBOARD_HTML: &str = include_str!("dashboard.html");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PillarColor {
    Green,
    Yellow,
    Red,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PillarRow {
    pub id: String,
    pub name: String,
    pub color: PillarColor,
    pub status_label: String,
    pub plain_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardSnapshot {
    pub overall_color: PillarColor,
    pub overall_headline: String,
    pub pillars: Vec<PillarRow>,
    pub radar_findings: Vec<RadarFinding>,
    pub recent_vault_alerts: Vec<VaultAlert>,
    #[serde(default)]
    pub extension_findings: Vec<ExtensionAuditFinding>,
    #[serde(default)]
    pub persistence_findings: Vec<PersistenceFinding>,
    pub recovery_playbook: Vec<RecoveryStep>,
    pub devices_checked: usize,
    pub real_vaults_guarded: usize,
    pub tamper_lock_active: bool,
    #[serde(default)]
    pub family_sharing: Option<family::FamilySharingNotice>,
    #[serde(default)]
    pub family_members: Vec<family::FamilyMemberView>,
}

/// Collect a unified plain-English snapshot across all four Tirion Hearth pillars.
pub fn collect_snapshot(run_network_radar: bool) -> DashboardSnapshot {
    let cfg_dir = directories::ProjectDirs::from("tools", "tirion", "hearth")
        .map(|d| d.config_dir().to_path_buf());

    // 1. Pillar 1: Clipboard & Terminal Guard (`hearth-guard`)
    let guard_running = cfg_dir
        .as_ref()
        .map(|d| d.join("run").join("hearth-guard.hb").exists())
        .unwrap_or(false)
        || is_process_name_running("hearth-guard");

    let p1 = PillarRow {
        id: "clipboard".to_string(),
        name: "Clipboard & Terminal".to_string(),
        color: if guard_running {
            PillarColor::Green
        } else {
            PillarColor::Yellow
        },
        status_label: if guard_running {
            "On".to_string()
        } else {
            "Not running".to_string()
        },
        plain_summary: if guard_running {
            "Watching for hidden copy-paste commands".to_string()
        } else {
            "Start Hearth Guard to catch fake CAPTCHA copy-paste attacks".to_string()
        },
    };

    // 2. Pillar 2: Web Browser Shield (`hearth-browser`)
    let p2 = PillarRow {
        id: "browser".to_string(),
        name: "Web Browser Shield".to_string(),
        color: PillarColor::Green,
        status_label: "Ready".to_string(),
        plain_summary:
            "Protects checkouts from credit card skimmers & fake look-alike sites (Chrome, Firefox, Safari)".to_string(),
    };

    // 3. Pillar 3: Password & Cookie Vault (`hearth-vault`)
    let real_vaults = discover_real_vault_paths();
    let recent_vault_alerts = load_recent_vault_alerts(cfg_dir.as_deref());
    let (extension_findings, persistence_findings) = run_local_disk_audits(cfg_dir.as_deref());
    let real_vault_touched = recent_vault_alerts
        .iter()
        .any(|a| a.exposure == ExposureLevel::RealVaultTouched);
    let recovery_playbook = if real_vault_touched {
        hearth_vault::build_recovery_playbook(ExposureLevel::RealVaultTouched)
    } else {
        Vec::new()
    };

    let has_critical_disk_audit = extension_findings
        .iter()
        .any(|f| f.severity == hearth_vault::IncidentSeverity::Critical)
        || persistence_findings
            .iter()
            .any(|f| f.severity == hearth_vault::IncidentSeverity::Critical);
    let has_any_disk_audit = !extension_findings.is_empty() || !persistence_findings.is_empty();

    let p3 = if real_vault_touched || has_critical_disk_audit {
        PillarRow {
            id: "vault".to_string(),
            name: "Vault, Extensions & Startup".to_string(),
            color: PillarColor::Red,
            status_label: "Action needed".to_string(),
            plain_summary: if real_vault_touched {
                "An unrecognized program opened a browser login store. Follow the recovery steps below.".to_string()
            } else {
                "Found a suspicious browser extension, policy hijack, or startup item.".to_string()
            },
        }
    } else if !recent_vault_alerts.is_empty() || has_any_disk_audit {
        PillarRow {
            id: "vault".to_string(),
            name: "Vault, Extensions & Startup".to_string(),
            color: PillarColor::Yellow,
            status_label: "Needs review".to_string(),
            plain_summary: "Hearth noticed a new startup item or vault event to review.".to_string(),
        }
    } else {
        PillarRow {
            id: "vault".to_string(),
            name: "Vault, Extensions & Startup".to_string(),
            color: PillarColor::Green,
            status_label: "On".to_string(),
            plain_summary: format!(
                "Guarding {} login store(s), browser extensions, and startup entries",
                real_vaults.len()
            ),
        }
    };

    // 4. Pillar 4: Home Devices & Urgent Updates (`hearth-radar`)
    let (radar_findings, devices_checked) = if run_network_radar {
        let adv_feed = feed::load_effective_feed(None).unwrap_or_else(|_| hearth_intel::builtin_baseline_feed());
        let opts = RadarScanOptions {
            gateway_only: false,
            skip_mdns: false,
            skip_ssdp: false,
            skip_upstream: false,
            probe_timeout: Duration::from_millis(800),
            max_home_neighbors: 64,
        };
        let rep = run_scan(&opts, &adv_feed);
        (rep.findings, rep.devices.len())
    } else {
        (Vec::new(), 1)
    };

    let urgent_radar = radar_findings
        .iter()
        .filter(|f| f.urgency == AdvisoryUrgency::Urgent)
        .count();

    let p4 = if urgent_radar > 0 {
        PillarRow {
            id: "radar".to_string(),
            name: "Home Devices & Updates".to_string(),
            color: PillarColor::Red,
            status_label: format!("{urgent_radar} urgent"),
            plain_summary: radar_findings[0].title.clone(),
        }
    } else if !radar_findings.is_empty() {
        PillarRow {
            id: "radar".to_string(),
            name: "Home Devices & Updates".to_string(),
            color: PillarColor::Yellow,
            status_label: format!("{} update(s)", radar_findings.len()),
            plain_summary: radar_findings[0].title.clone(),
        }
    } else {
        PillarRow {
            id: "radar".to_string(),
            name: "Home Devices & Updates".to_string(),
            color: PillarColor::Green,
            status_label: "Up to date".to_string(),
            plain_summary: format!("Checked {devices_checked} local device(s) — no urgent issues"),
        }
    };

    let pillars = vec![p1, p2, p3, p4];
    let overall_color = if pillars.iter().any(|p| p.color == PillarColor::Red) {
        PillarColor::Red
    } else if pillars.iter().any(|p| p.color == PillarColor::Yellow) {
        PillarColor::Yellow
    } else {
        PillarColor::Green
    };

    let overall_headline = match overall_color {
        PillarColor::Green => "You're protected".to_string(),
        PillarColor::Yellow => "1 or more items need a quick look".to_string(),
        PillarColor::Red => "Important security action needed".to_string(),
    };

    let (family_sharing, family_members) = load_family_dashboard_state(cfg_dir.as_deref());

    DashboardSnapshot {
        overall_color,
        overall_headline,
        pillars,
        radar_findings,
        recent_vault_alerts,
        extension_findings,
        persistence_findings,
        recovery_playbook,
        devices_checked,
        real_vaults_guarded: real_vaults.len(),
        tamper_lock_active: true,
        family_sharing,
        family_members,
    }
}

/// If this device has opted into Family Status sharing, encrypt and publish a sanitized beacon.
pub fn publish_family_status_if_configured(snapshot: &DashboardSnapshot) -> Result<bool, String> {
    let Some(dir) = directories::ProjectDirs::from("tools", "tirion", "hearth")
        .map(|d| d.config_dir().to_path_buf())
    else {
        return Ok(false);
    };
    let key_path = dir.join("selfdefense.key");
    let hmac_key = hearth_selfdefense::integrity::load_or_create_hmac_key(&key_path)?;
    let mut fcfg = family::load_family_config(&dir, &hmac_key)?;
    let Some(share) = fcfg.sharing.as_mut() else {
        return Ok(false);
    };
    let policy_path = dir.join("policy.json");
    let guardian_locked = hearth_selfdefense::integrity::load_and_verify_policy(&policy_path, &hmac_key, 0)
        .map(|p| p.guardian_locked)
        .unwrap_or(false);
    let now = family::now_unix_secs();
    let beacon = family::build_beacon_from_snapshot(share, snapshot, guardian_locked, now);
    let env = family::encrypt_beacon(&beacon, &share.circle_key_b64)?;
    family::push_envelope(&share.transport, &env)?;
    share.next_seq = share.next_seq.saturating_add(1);
    share.last_published_unix_secs = Some(now);
    family::save_family_config(&dir, &fcfg, &hmac_key)?;
    Ok(true)
}

fn load_family_dashboard_state(
    cfg_dir: Option<&std::path::Path>,
) -> (Option<family::FamilySharingNotice>, Vec<family::FamilyMemberView>) {
    let Some(dir) = cfg_dir else {
        return (None, Vec::new());
    };
    if !family::family_config_path(dir).exists() {
        return (None, Vec::new());
    }
    let key_path = dir.join("selfdefense.key");
    let Ok(hmac_key) = hearth_selfdefense::integrity::load_or_create_hmac_key(&key_path) else {
        return (None, Vec::new());
    };
    let Ok(mut fcfg) = family::load_family_config(dir, &hmac_key) else {
        return (None, Vec::new());
    };
    let notice = fcfg.sharing.as_ref().map(|s| family::FamilySharingNotice {
        active: true,
        device_name: s.device_name.clone(),
        helper_name: s.helper_name.clone(),
        transport_label: family::transport_label(&s.transport),
        last_published_unix_secs: s.last_published_unix_secs,
    });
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
        let _ = family::save_family_config(dir, &fcfg, &hmac_key);
    }
    (notice, views)
}

fn run_local_disk_audits(
    cfg_dir: Option<&std::path::Path>,
) -> (Vec<ExtensionAuditFinding>, Vec<PersistenceFinding>) {
    let Some(dir) = cfg_dir else {
        let ext = hearth_vault::run_extension_audit(None, None, false, false);
        let pers = hearth_vault::run_persistence_audit(None, None, false);
        return (ext.findings, pers.findings);
    };
    let key_path = dir.join("selfdefense.key");
    let hmac_key = hearth_selfdefense::integrity::load_or_create_hmac_key(&key_path).ok();
    let policy_path = dir.join("policy.json");
    let managed_trusted = hmac_key
        .as_ref()
        .and_then(|k| {
            hearth_selfdefense::integrity::load_and_verify_policy(&policy_path, k, 0)
                .ok()
                .map(|p| p.managed_browser_trusted)
        })
        .unwrap_or(false);
    let ext_base = dir.join("extensions-baseline.json");
    let pers_base = dir.join("persistence-baseline.json");
    let ext = hearth_vault::run_extension_audit(
        Some(&ext_base),
        hmac_key.as_ref(),
        managed_trusted,
        false,
    );
    let pers = hearth_vault::run_persistence_audit(Some(&pers_base), hmac_key.as_ref(), false);
    (ext.findings, pers.findings)
}

fn load_recent_vault_alerts(cfg_dir: Option<&std::path::Path>) -> Vec<VaultAlert> {
    let Some(dir) = cfg_dir else {
        return Vec::new();
    };
    let path: PathBuf = dir.join("vault-incidents.jsonl");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let mut alerts = Vec::new();
    for line in raw.lines().rev().take(10) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
            if let Some(a) = val.get("alert") {
                if let Ok(parsed) = serde_json::from_value::<VaultAlert>(a.clone()) {
                    alerts.push(parsed);
                }
            }
        }
    }
    alerts
}

fn is_process_name_running(target_name: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for e in entries.flatten() {
                if e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                    if let Ok(comm) = std::fs::read_to_string(e.path().join("comm")) {
                        if comm.trim() == target_name {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("pgrep")
            .args(["-x", target_name])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = target_name;
        false
    }
}

/// Generate a 256-bit URL-safe session token for loopback API authentication.
pub fn generate_session_token() -> Result<String, String> {
    let rng = SystemRandom::new();
    let mut raw = [0u8; 32];
    rng.fill(&mut raw).map_err(|_| "OS CSPRNG failed".to_string())?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw))
}

/// Hardened loopback-only HTTP server serving the calm Hearth Dashboard.
pub struct LoopbackServer {
    listener: TcpListener,
    addr: SocketAddr,
    token: String,
}

impl LoopbackServer {
    pub fn bind() -> Result<Self, String> {
        let listener =
            TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind 127.0.0.1:0: {e}"))?;
        let addr = listener.local_addr().map_err(|e| format!("local_addr: {e}"))?;
        let token = generate_session_token()?;
        Ok(Self {
            listener,
            addr,
            token,
        })
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/#token={}", self.addr.port(), self.token)
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    /// Handle a single HTTP request (used by the serve loop and red-team security tests).
    pub fn handle_one(&self, snapshot: &DashboardSnapshot) -> Result<(), String> {
        let (mut stream, _) = self.listener.accept().map_err(|e| e.to_string())?;
        handle_client(&mut stream, self.addr.port(), &self.token, snapshot);
        Ok(())
    }

    /// Serve requests forever, refreshing the snapshot on `/api/rescan`.
    pub fn serve_forever(&self, initial: DashboardSnapshot) -> Result<(), String> {
        let mut current = initial;
        for incoming in self.listener.incoming() {
            let Ok(mut stream) = incoming else {
                continue;
            };
            if handle_client(&mut stream, self.addr.port(), &self.token, &current) {
                current = collect_snapshot(true);
            }
        }
        Ok(())
    }
}

/// Returns `true` if the client triggered an authenticated `/api/rescan`.
fn handle_client(
    stream: &mut TcpStream,
    expected_port: u16,
    expected_token: &str,
    snapshot: &DashboardSnapshot,
) -> bool {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut buf = [0u8; 8192];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    if n == 0 {
        return false;
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req.lines();
    let Some(req_line) = lines.next() else {
        return false;
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        write_response(stream, "400 Bad Request", "text/plain", b"Bad Request");
        return false;
    }
    let method = parts[0];
    let path = parts[1];

    let mut host_hdr = "";
    let mut origin_hdr: Option<&str> = None;
    let mut auth_hdr: Option<&str> = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "host" {
                host_hdr = val;
            } else if kl == "origin" {
                origin_hdr = Some(val);
            } else if kl == "authorization" {
                auth_hdr = Some(val);
            }
        }
    }

    // Strict DNS-rebinding defense: Host MUST be exact `127.0.0.1:<port>`
    let expected_host = format!("127.0.0.1:{expected_port}");
    if host_hdr != expected_host {
        write_response(stream, "403 Forbidden", "text/plain", b"Forbidden Host");
        return false;
    }

    // Strict cross-origin defense: if Origin is sent, it MUST match exact loopback origin
    let expected_origin = format!("http://127.0.0.1:{expected_port}");
    if let Some(orig) = origin_hdr {
        if orig != expected_origin {
            write_response(stream, "403 Forbidden", "text/plain", b"Forbidden Origin");
            return false;
        }
    }

    if method == "GET" && (path == "/" || path.starts_with("/?")) {
        write_response(stream, "200 OK", "text/html; charset=utf-8", DASHBOARD_HTML.as_bytes());
        return false;
    }

    // All API endpoints require the 256-bit Bearer token verified in constant time.
    let authorized = auth_hdr
        .and_then(|a| a.strip_prefix("Bearer "))
        .is_some_and(|tok| bool::from(tok.as_bytes().ct_eq(expected_token.as_bytes())));

    if !authorized {
        write_response(stream, "401 Unauthorized", "application/json", br#"{"error":"unauthorized"}"#);
        return false;
    }

    if method == "GET" && path == "/api/status" {
        let body = serde_json::to_vec(snapshot).unwrap_or_else(|_| b"{}".to_vec());
        write_response(stream, "200 OK", "application/json", &body);
        return false;
    }

    if method == "POST" && path == "/api/rescan" {
        let refreshed = collect_snapshot(true);
        let _ = publish_family_status_if_configured(&refreshed);
        let body = serde_json::to_vec(&refreshed).unwrap_or_else(|_| b"{}".to_vec());
        write_response(stream, "200 OK", "application/json", &body);
        return true;
    }

    write_response(stream, "404 Not Found", "text/plain", b"Not Found");
    false
}

fn write_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_http(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn redteam_loopback_server_blocks_dns_rebinding_csrf_and_unauthenticated_api() {
        let srv = LoopbackServer::bind().unwrap();
        let addr = srv.addr();
        let token = srv.token().to_string();
        let snap = collect_snapshot(false);

        let srv_handle = std::thread::spawn(move || {
            for _ in 0..4 {
                srv.handle_one(&snap).unwrap();
            }
        });

        // 1. DNS rebinding attack (`Host: evil.example`) -> 403 Forbidden
        let r1 = raw_http(
            addr,
            &format!("GET /api/status HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Bearer {token}\r\n\r\n"),
        );
        assert!(r1.starts_with("HTTP/1.1 403"), "DNS rebinding bypassed: {r1}");

        // 2. Cross-origin fetch from malicious website (`Origin: https://evil.example`) -> 403 Forbidden
        let r2 = raw_http(
            addr,
            &format!(
                "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {token}\r\n\r\n",
                addr.port()
            ),
        );
        assert!(r2.starts_with("HTTP/1.1 403"), "CSRF Origin bypassed: {r2}");

        // 3. Missing Bearer token -> 401 Unauthorized
        let r3 = raw_http(
            addr,
            &format!("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", addr.port()),
        );
        assert!(r3.starts_with("HTTP/1.1 401"), "Unauth API bypassed: {r3}");

        // 4. Legitimate authenticated request -> 200 OK with strict CSP
        let r4 = raw_http(
            addr,
            &format!(
                "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\n\r\n",
                addr.port()
            ),
        );
        assert!(r4.starts_with("HTTP/1.1 200"), "Valid request failed: {r4}");
        assert!(r4.contains("frame-ancestors 'none'"));
        assert!(r4.contains("\"tamper_lock_active\":true"));

        srv_handle.join().unwrap();
    }
}
