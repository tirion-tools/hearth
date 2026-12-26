#![forbid(unsafe_code)]

//! Zero-Knowledge End-to-End Encrypted Family Status (Strictly Read-Only).
//!
//! Lets a family helper (e.g. an adult child checking on their parents' PC/Mac/Linux machine
//! in another home) see a calm read-only overview:
//!   - Protected / Needs Attention / Urgent / Offline (> N hours without check-in)
//!   - Short sanitized alert titles (e.g. "AnyDesk blocked", "Router update needed")
//!   - NEVER shares visited URLs, clipboard text, file paths, passwords, or IP addresses.
//!   - Strictly read-only: ZERO remote control or remote policy modification surface.
//!
//! Cryptography & Self-Defense:
//! - Per-device 256-bit random `circle_key` exchanged out-of-band via pairing code.
//! - Anonymous relay mailbox ID = `hex(HMAC-SHA256(circle_key, "hearth-family-mailbox-v1:" + device_id))[..32]`.
//! - Authenticated encryption = `AES-256-GCM` (`ring::aead`) with a derived 256-bit key,
//!   fresh 96-bit OS CSPRNG nonce per publish, and AAD binding `(mailbox_id, device_id, schema)`.
//! - Monotonic sequence number (`seq`) checked by the helper against replay/rollback attacks.
//! - Config stored under HMAC-SHA256 tamper lock (`hearth-selfdefense::integrity`).
//! - Supports both a stateless HTTPS zero-knowledge relay (`https://hearth-relay.tirion.tools`
//!   or any self-hosted URL) AND a synced shared folder (iCloud Drive, OneDrive, Syncthing, NAS).

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use hearth_selfdefense::integrity::{load_and_verify_signed_json, save_signed_json};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{DashboardSnapshot, PillarColor};

pub const DEFAULT_FAMILY_RELAY_URL: &str = "https://hearth-relay.tirion.tools";
pub const PAIRING_CODE_PREFIX: &str = "hearth-family-v1:";
pub const FAMILY_SCHEMA_VERSION: u32 = 1;
pub const MAX_BEACON_CIPHERTEXT_BYTES: usize = 16 * 1024;
pub const MAX_FAMILY_ALERTS: usize = 8;
pub const DEFAULT_OFFLINE_AFTER_HOURS: u64 = 24;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FamilyTransport {
    /// Stateless zero-knowledge HTTPS relay (Tirion-hosted or self-hosted).
    Relay { base_url: String },
    /// Local or cloud-synced shared folder (iCloud Drive, OneDrive, Dropbox, Syncthing, NAS).
    SharedFolder { dir_path: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyShareConfig {
    pub device_id: String,
    pub device_name: String,
    pub helper_name: String,
    pub circle_key_b64: String,
    pub transport: FamilyTransport,
    pub next_seq: u64,
    #[serde(default)]
    pub last_published_unix_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchedFamilyMember {
    pub device_id: String,
    pub device_name: String,
    pub circle_key_b64: String,
    pub transport: FamilyTransport,
    #[serde(default = "default_offline_hours")]
    pub offline_after_hours: u64,
    #[serde(default)]
    pub last_seen_seq: u64,
}

fn default_offline_hours() -> u64 {
    DEFAULT_OFFLINE_AFTER_HOURS
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyConfig {
    pub schema_version: u32,
    /// Present if this computer is sharing its read-only status with a trusted family helper.
    #[serde(default)]
    pub sharing: Option<FamilyShareConfig>,
    /// Family members this helper is watching (strictly read-only).
    #[serde(default)]
    pub watched_members: Vec<WatchedFamilyMember>,
}

/// Out-of-band pairing code payload (`hearth-family-v1:<base64url>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyPairingPayload {
    pub v: u32,
    pub device_id: String,
    pub device_name: String,
    pub circle_key_b64: String,
    pub transport: FamilyTransport,
}

/// Strictly sanitized short alert summary — NEVER carries URLs, paths, IPs, or clipboard text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyAlertSummary {
    pub category: String,
    pub urgent: bool,
    pub title: String,
}

/// Plaintext payload encrypted end-to-end inside `EncryptedBeaconEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyStatusBeacon {
    pub schema_version: u32,
    pub device_id: String,
    pub device_name: String,
    pub os_family: String,
    pub hearth_version: String,
    pub seq: u64,
    pub published_unix_secs: u64,
    pub overall_color: PillarColor,
    pub overall_headline: String,
    pub shield_active: bool,
    pub tamper_lock_active: bool,
    pub guardian_locked: bool,
    pub urgent_count: usize,
    pub warning_count: usize,
    pub alerts: Vec<FamilyAlertSummary>,
}

/// Opaque authenticated ciphertext stored on the zero-knowledge relay or shared folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBeaconEnvelope {
    pub v: u32,
    pub mailbox_id: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Read-only transparency notice displayed on a device that is sharing its status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilySharingNotice {
    pub active: bool,
    pub device_name: String,
    pub helper_name: String,
    pub transport_label: String,
    pub last_published_unix_secs: Option<u64>,
}

/// Decrypted & staleness-evaluated status card rendered in the helper's Family view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyMemberView {
    pub device_id: String,
    pub device_name: String,
    pub status_color: PillarColor,
    pub status_label: String,
    pub headline: String,
    pub offline: bool,
    pub last_seen_unix_secs: Option<u64>,
    pub age_label: String,
    pub os_family: Option<String>,
    pub hearth_version: Option<String>,
    pub guardian_locked: bool,
    pub alerts: Vec<FamilyAlertSummary>,
    pub error: Option<String>,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Validate a relay URL (HTTPS required; HTTP allowed strictly for loopback testing).
pub fn validate_relay_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed).map_err(|e| format!("invalid relay URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("relay URL must not contain embedded credentials".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "relay URL missing host".to_string())?
        .to_ascii_lowercase();
    match parsed.scheme() {
        "https" => Ok(trimmed.to_string()),
        "http" if host == "127.0.0.1" || host == "localhost" || host == "::1" => {
            Ok(trimmed.to_string())
        }
        other => Err(format!(
            "relay URL must use https:// (refusing insecure scheme '{other}')"
        )),
    }
}

/// Structurally sanitize any alert title before it can leave the device in a Family Status beacon.
/// Strips URLs, file paths, email addresses, and raw IPv4 addresses, and caps at 120 characters.
pub fn sanitize_family_title(raw: &str) -> String {
    let mut cleaned_tokens = Vec::new();
    for tok in raw.split_whitespace() {
        let low = tok.to_ascii_lowercase();
        let trimmed = tok.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';'));
        if low.contains("http://")
            || low.contains("https://")
            || low.contains("file://")
            || trimmed.starts_with('/')
            || trimmed.starts_with("~/")
            || (trimmed.len() >= 3 && trimmed.as_bytes()[1] == b':' && (trimmed.as_bytes()[2] == b'\\' || trimmed.as_bytes()[2] == b'/'))
            || trimmed.contains('\\')
            || (trimmed.contains('@') && trimmed.contains('.'))
            || trimmed.parse::<std::net::Ipv4Addr>().is_ok()
        {
            continue;
        }
        cleaned_tokens.push(tok);
    }
    let joined = cleaned_tokens.join(" ");
    let compact: String = joined
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    if compact.trim().is_empty() {
        "Security alert needs review".to_string()
    } else {
        compact.trim().to_string()
    }
}

/// Generate a fresh random 128-bit device ID and 256-bit circle key.
pub fn generate_share_credentials(
    device_name: &str,
    helper_name: &str,
    transport: FamilyTransport,
) -> Result<FamilyShareConfig, String> {
    if let FamilyTransport::Relay { ref base_url } = transport {
        let _ = validate_relay_url(base_url)?;
    }
    let clean_name = device_name.trim();
    if clean_name.is_empty() || clean_name.len() > 64 {
        return Err("device name must be 1 to 64 characters".to_string());
    }
    let clean_helper = helper_name.trim();
    if clean_helper.is_empty() || clean_helper.len() > 64 {
        return Err("helper name must be 1 to 64 characters".to_string());
    }

    let rng = SystemRandom::new();
    let mut id_bytes = [0u8; 16];
    let mut key_bytes = [0u8; 32];
    rng.fill(&mut id_bytes)
        .map_err(|_| "OS CSPRNG failed generating device ID".to_string())?;
    rng.fill(&mut key_bytes)
        .map_err(|_| "OS CSPRNG failed generating circle key".to_string())?;

    Ok(FamilyShareConfig {
        device_id: hex_encode(&id_bytes),
        device_name: clean_name.to_string(),
        helper_name: clean_helper.to_string(),
        circle_key_b64: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key_bytes),
        transport,
        next_seq: 1,
        last_published_unix_secs: None,
    })
}

pub fn encode_pairing_code(share: &FamilyShareConfig) -> Result<String, String> {
    let payload = FamilyPairingPayload {
        v: FAMILY_SCHEMA_VERSION,
        device_id: share.device_id.clone(),
        device_name: share.device_name.clone(),
        circle_key_b64: share.circle_key_b64.clone(),
        transport: share.transport.clone(),
    };
    let json = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes());
    Ok(format!("{PAIRING_CODE_PREFIX}{b64}"))
}

pub fn decode_pairing_code(code: &str) -> Result<FamilyPairingPayload, String> {
    let trimmed = code.trim();
    let b64 = trimmed
        .strip_prefix(PAIRING_CODE_PREFIX)
        .ok_or_else(|| format!("pairing code must start with '{PAIRING_CODE_PREFIX}'"))?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| format!("invalid pairing code base64: {e}"))?;
    if raw.len() > 4096 {
        return Err("pairing code exceeds maximum allowed size".to_string());
    }
    let payload: FamilyPairingPayload =
        serde_json::from_slice(&raw).map_err(|e| format!("invalid pairing code JSON: {e}"))?;
    if payload.v != FAMILY_SCHEMA_VERSION {
        return Err(format!("unsupported pairing code version {}", payload.v));
    }
    let _ = decode_circle_key(&payload.circle_key_b64)?;
    if let FamilyTransport::Relay { ref base_url } = payload.transport {
        let _ = validate_relay_url(base_url)?;
    }
    if payload.device_id.is_empty() || payload.device_id.len() > 64 {
        return Err("invalid device_id in pairing code".to_string());
    }
    if payload.device_name.trim().is_empty() || payload.device_name.len() > 64 {
        return Err("invalid device_name in pairing code".to_string());
    }
    Ok(payload)
}

fn decode_circle_key(b64: &str) -> Result<[u8; 32], String> {
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64.trim())
        .map_err(|e| format!("invalid circle key base64: {e}"))?;
    raw.try_into()
        .map_err(|_| "circle key must be exactly 32 bytes".to_string())
}

/// Derive the anonymous 32-hex relay mailbox identifier for `(circle_key, device_id)`.
pub fn derive_mailbox_id(circle_key_b64: &str, device_id: &str) -> Result<String, String> {
    let ck = decode_circle_key(circle_key_b64)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &ck);
    let mut msg = Vec::with_capacity(32 + device_id.len());
    msg.extend_from_slice(b"hearth-family-mailbox-v1:");
    msg.extend_from_slice(device_id.as_bytes());
    let tag = hmac::sign(&key, &msg);
    Ok(hex_encode(&tag.as_ref()[..16]))
}

fn derive_aead_key(circle_key: &[u8; 32], device_id: &str) -> Result<LessSafeKey, String> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, circle_key);
    let mut msg = Vec::with_capacity(32 + device_id.len());
    msg.extend_from_slice(b"hearth-family-aead-v1:");
    msg.extend_from_slice(device_id.as_bytes());
    let derived = hmac::sign(&k, &msg);
    let unbound = UnboundKey::new(&AES_256_GCM, derived.as_ref())
        .map_err(|_| "failed initializing AES-256-GCM key".to_string())?;
    Ok(LessSafeKey::new(unbound))
}

fn beacon_aad(mailbox_id: &str, device_id: &str) -> Vec<u8> {
    format!("hearth-family-beacon-v{FAMILY_SCHEMA_VERSION}:{mailbox_id}:{device_id}").into_bytes()
}

/// Encrypt a sanitized `FamilyStatusBeacon` into an opaque authenticated `AES-256-GCM` envelope.
pub fn encrypt_beacon(
    beacon: &FamilyStatusBeacon,
    circle_key_b64: &str,
) -> Result<EncryptedBeaconEnvelope, String> {
    let ck = decode_circle_key(circle_key_b64)?;
    let mailbox_id = derive_mailbox_id(circle_key_b64, &beacon.device_id)?;
    let aead_key = derive_aead_key(&ck, &beacon.device_id)?;

    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| "OS CSPRNG failed generating AES-GCM nonce".to_string())?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = serde_json::to_vec(beacon).map_err(|e| e.to_string())?;
    if in_out.len() > MAX_BEACON_CIPHERTEXT_BYTES - 128 {
        return Err("beacon payload exceeds maximum allowed size".to_string());
    }
    let aad = beacon_aad(&mailbox_id, &beacon.device_id);
    aead_key
        .seal_in_place_append_tag(nonce, Aad::from(&aad), &mut in_out)
        .map_err(|_| "AES-256-GCM encryption failed".to_string())?;

    Ok(EncryptedBeaconEnvelope {
        v: FAMILY_SCHEMA_VERSION,
        mailbox_id,
        nonce_b64: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce_bytes),
        ciphertext_b64: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&in_out),
    })
}

/// Decrypt and authenticate an `EncryptedBeaconEnvelope`, enforcing mailbox/device binding and
/// anti-replay `min_seq` verification.
pub fn decrypt_beacon(
    env: &EncryptedBeaconEnvelope,
    circle_key_b64: &str,
    expected_device_id: &str,
    min_seq: u64,
) -> Result<FamilyStatusBeacon, String> {
    if env.v != FAMILY_SCHEMA_VERSION {
        return Err(format!("unsupported beacon envelope version {}", env.v));
    }
    let ck = decode_circle_key(circle_key_b64)?;
    let expected_mailbox = derive_mailbox_id(circle_key_b64, expected_device_id)?;
    if env.mailbox_id != expected_mailbox {
        return Err("beacon mailbox_id does not match expected family device".to_string());
    }

    let nonce_raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(env.nonce_b64.trim())
        .map_err(|e| format!("invalid beacon nonce base64: {e}"))?;
    let nonce_arr: [u8; 12] = nonce_raw
        .try_into()
        .map_err(|_| "beacon nonce must be 12 bytes".to_string())?;
    let mut ct = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(env.ciphertext_b64.trim())
        .map_err(|e| format!("invalid beacon ciphertext base64: {e}"))?;
    if ct.len() > MAX_BEACON_CIPHERTEXT_BYTES {
        return Err("beacon ciphertext exceeds maximum allowed size".to_string());
    }

    let aead_key = derive_aead_key(&ck, expected_device_id)?;
    let aad = beacon_aad(&expected_mailbox, expected_device_id);
    let plaintext = aead_key
        .open_in_place(Nonce::assume_unique_for_key(nonce_arr), Aad::from(&aad), &mut ct)
        .map_err(|_| "beacon authentication failed (wrong key or tampered ciphertext)".to_string())?;

    let beacon: FamilyStatusBeacon =
        serde_json::from_slice(plaintext).map_err(|e| format!("invalid beacon JSON: {e}"))?;
    if beacon.device_id != expected_device_id {
        return Err("beacon device_id mismatch".to_string());
    }
    if beacon.seq < min_seq {
        return Err(format!(
            "replayed or rolled-back beacon rejected (seq {} < last seen {})",
            beacon.seq, min_seq
        ));
    }
    Ok(beacon)
}

/// Build a strictly privacy-sanitized `FamilyStatusBeacon` from a local `DashboardSnapshot`.
pub fn build_beacon_from_snapshot(
    share: &FamilyShareConfig,
    snapshot: &DashboardSnapshot,
    guardian_locked: bool,
    now_secs: u64,
) -> FamilyStatusBeacon {
    let mut alerts: Vec<FamilyAlertSummary> = Vec::new();
    let mut urgent_count = 0usize;
    let mut warning_count = 0usize;

    for a in &snapshot.recent_vault_alerts {
        let urgent = a.severity == hearth_vault::IncidentSeverity::Critical;
        if urgent {
            urgent_count += 1;
        } else {
            warning_count += 1;
        }
        if alerts.len() < MAX_FAMILY_ALERTS {
            alerts.push(FamilyAlertSummary {
                category: "vault".to_string(),
                urgent,
                title: sanitize_family_title(&a.title),
            });
        }
    }
    for f in &snapshot.extension_findings {
        let urgent = f.severity == hearth_vault::IncidentSeverity::Critical;
        if urgent {
            urgent_count += 1;
        } else {
            warning_count += 1;
        }
        if alerts.len() < MAX_FAMILY_ALERTS {
            alerts.push(FamilyAlertSummary {
                category: "extension".to_string(),
                urgent,
                title: sanitize_family_title(&f.title),
            });
        }
    }
    for f in &snapshot.persistence_findings {
        let urgent = f.severity == hearth_vault::IncidentSeverity::Critical;
        if urgent {
            urgent_count += 1;
        } else {
            warning_count += 1;
        }
        if alerts.len() < MAX_FAMILY_ALERTS {
            alerts.push(FamilyAlertSummary {
                category: "startup".to_string(),
                urgent,
                title: sanitize_family_title(&f.title),
            });
        }
    }
    for f in &snapshot.radar_findings {
        let urgent = f.urgency == hearth_intel::AdvisoryUrgency::Urgent;
        if urgent {
            urgent_count += 1;
        } else {
            warning_count += 1;
        }
        if alerts.len() < MAX_FAMILY_ALERTS {
            alerts.push(FamilyAlertSummary {
                category: "device_update".to_string(),
                urgent,
                title: sanitize_family_title(&f.title),
            });
        }
    }

    let shield_active = snapshot
        .pillars
        .iter()
        .any(|p| p.id == "clipboard" && p.color == PillarColor::Green);

    FamilyStatusBeacon {
        schema_version: FAMILY_SCHEMA_VERSION,
        device_id: share.device_id.clone(),
        device_name: share.device_name.clone(),
        os_family: std::env::consts::OS.to_string(),
        hearth_version: env!("CARGO_PKG_VERSION").to_string(),
        seq: share.next_seq,
        published_unix_secs: now_secs,
        overall_color: snapshot.overall_color,
        overall_headline: sanitize_family_title(&snapshot.overall_headline),
        shield_active,
        tamper_lock_active: snapshot.tamper_lock_active,
        guardian_locked,
        urgent_count,
        warning_count,
        alerts,
    }
}

/// Push an encrypted beacon envelope to the configured zero-knowledge transport.
pub fn push_envelope(
    transport: &FamilyTransport,
    env: &EncryptedBeaconEnvelope,
) -> Result<(), String> {
    let body = serde_json::to_vec(env).map_err(|e| e.to_string())?;
    if body.len() > MAX_BEACON_CIPHERTEXT_BYTES {
        return Err("serialized beacon exceeds maximum allowed size".to_string());
    }
    match transport {
        FamilyTransport::SharedFolder { dir_path } => {
            let dir = Path::new(dir_path);
            fs::create_dir_all(dir)
                .map_err(|e| format!("create shared folder {}: {e}", dir.display()))?;
            let target = dir.join(format!("hearth-family-{}.enc", env.mailbox_id));
            if let Ok(meta) = fs::symlink_metadata(&target) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to write beacon through symlink {}",
                        target.display()
                    ));
                }
            }
            let tmp = dir.join(format!(
                ".hearth-family-{}.{}.tmp",
                env.mailbox_id,
                std::process::id()
            ));
            fs::write(&tmp, &body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
            fs::rename(&tmp, &target).map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("rename to {}: {e}", target.display())
            })?;
            Ok(())
        }
        FamilyTransport::Relay { base_url } => {
            let clean = validate_relay_url(base_url)?;
            let url = format!("{clean}/v1/box/{}", env.mailbox_id);
            let agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(5)))
                .build()
                .new_agent();
            let resp = agent
                .put(&url)
                .header("Content-Type", "application/json")
                .send(&body[..])
                .map_err(|e| format!("relay PUT failed: {e}"))?;
            let status = resp.status().as_u16();
            if !(200..300).contains(&status) {
                return Err(format!("relay PUT returned HTTP {status}"));
            }
            Ok(())
        }
    }
}

/// Fetch an encrypted beacon envelope from the configured zero-knowledge transport.
/// Returns `Ok(None)` if the device has not published its first check-in yet (404 / file not found).
pub fn fetch_envelope(
    transport: &FamilyTransport,
    mailbox_id: &str,
) -> Result<Option<EncryptedBeaconEnvelope>, String> {
    match transport {
        FamilyTransport::SharedFolder { dir_path } => {
            let target = Path::new(dir_path).join(format!("hearth-family-{mailbox_id}.enc"));
            let meta = match fs::symlink_metadata(&target) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(format!("stat {}: {e}", target.display())),
            };
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err(format!("refusing non-regular or symlink beacon {}", target.display()));
            }
            if meta.len() > MAX_BEACON_CIPHERTEXT_BYTES as u64 {
                return Err("beacon file exceeds 16 KiB size cap".to_string());
            }
            let raw = fs::read(&target).map_err(|e| format!("read {}: {e}", target.display()))?;
            let env: EncryptedBeaconEnvelope = serde_json::from_slice(&raw)
                .map_err(|e| format!("corrupted beacon JSON: {e}"))?;
            Ok(Some(env))
        }
        FamilyTransport::Relay { base_url } => {
            let clean = validate_relay_url(base_url)?;
            let url = format!("{clean}/v1/box/{mailbox_id}");
            let agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(5)))
                .http_status_as_error(false)
                .build()
                .new_agent();
            let resp = agent
                .get(&url)
                .call()
                .map_err(|e| format!("relay GET failed: {e}"))?;
            let status = resp.status().as_u16();
            if status == 404 {
                return Ok(None);
            }
            if !(200..300).contains(&status) {
                return Err(format!("relay GET returned HTTP {status}"));
            }
            let mut buf = Vec::new();
            resp.into_body()
                .into_reader()
                .take((MAX_BEACON_CIPHERTEXT_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| format!("read relay response: {e}"))?;
            if buf.len() > MAX_BEACON_CIPHERTEXT_BYTES {
                return Err("relay beacon response exceeded 16 KiB size cap".to_string());
            }
            let env: EncryptedBeaconEnvelope = serde_json::from_slice(&buf)
                .map_err(|e| format!("corrupted relay beacon JSON: {e}"))?;
            Ok(Some(env))
        }
    }
}

/// Evaluate a watched family member into a calm `FamilyMemberView` (handles offline staleness,
/// missing first check-in, and decryption/replay errors gracefully).
pub fn evaluate_member_view(
    member: &mut WatchedFamilyMember,
    now_secs: u64,
) -> FamilyMemberView {
    let mailbox_id = match derive_mailbox_id(&member.circle_key_b64, &member.device_id) {
        Ok(m) => m,
        Err(e) => {
            return FamilyMemberView {
                device_id: member.device_id.clone(),
                device_name: member.device_name.clone(),
                status_color: PillarColor::Yellow,
                status_label: "Config error".to_string(),
                headline: "Could not derive mailbox ID for this family device".to_string(),
                offline: true,
                last_seen_unix_secs: None,
                age_label: "Never".to_string(),
                os_family: None,
                hearth_version: None,
                guardian_locked: false,
                alerts: Vec::new(),
                error: Some(e),
            };
        }
    };

    match fetch_envelope(&member.transport, &mailbox_id) {
        Ok(None) => FamilyMemberView {
            device_id: member.device_id.clone(),
            device_name: member.device_name.clone(),
            status_color: PillarColor::Yellow,
            status_label: "Waiting".to_string(),
            headline: "Waiting for first encrypted check-in from this device".to_string(),
            offline: true,
            last_seen_unix_secs: None,
            age_label: "Not yet checked in".to_string(),
            os_family: None,
            hearth_version: None,
            guardian_locked: false,
            alerts: Vec::new(),
            error: None,
        },
        Err(e) => FamilyMemberView {
            device_id: member.device_id.clone(),
            device_name: member.device_name.clone(),
            status_color: PillarColor::Yellow,
            status_label: "Unreachable".to_string(),
            headline: "Could not check status right now".to_string(),
            offline: true,
            last_seen_unix_secs: None,
            age_label: "Check connection".to_string(),
            os_family: None,
            hearth_version: None,
            guardian_locked: false,
            alerts: Vec::new(),
            error: Some(e),
        },
        Ok(Some(env)) => {
            match decrypt_beacon(&env, &member.circle_key_b64, &member.device_id, member.last_seen_seq)
            {
                Err(e) => FamilyMemberView {
                    device_id: member.device_id.clone(),
                    device_name: member.device_name.clone(),
                    status_color: PillarColor::Red,
                    status_label: "Tamper warning".to_string(),
                    headline: "Status check failed cryptographic verification".to_string(),
                    offline: true,
                    last_seen_unix_secs: None,
                    age_label: "Verification failed".to_string(),
                    os_family: None,
                    hearth_version: None,
                    guardian_locked: false,
                    alerts: Vec::new(),
                    error: Some(e),
                },
                Ok(beacon) => {
                    if beacon.seq > member.last_seen_seq {
                        member.last_seen_seq = beacon.seq;
                    }
                    let age_secs = now_secs.saturating_sub(beacon.published_unix_secs);
                    let threshold_secs = member.offline_after_hours.max(1) * 3600;
                    let offline = age_secs > threshold_secs;
                    let age_label = format_age_label(age_secs);

                    let (status_color, status_label, headline) = if offline {
                        (
                            if beacon.overall_color == PillarColor::Red {
                                PillarColor::Red
                            } else {
                                PillarColor::Yellow
                            },
                            "Offline".to_string(),
                            format!(
                                "No check-in for {age_label}. Check if the computer is off or if Hearth stopped."
                            ),
                        )
                    } else {
                        let label = match beacon.overall_color {
                            PillarColor::Green => "Protected".to_string(),
                            PillarColor::Yellow => "Needs look".to_string(),
                            PillarColor::Red => "Needs attention".to_string(),
                        };
                        (beacon.overall_color, label, beacon.overall_headline.clone())
                    };

                    FamilyMemberView {
                        device_id: member.device_id.clone(),
                        device_name: member.device_name.clone(),
                        status_color,
                        status_label,
                        headline,
                        offline,
                        last_seen_unix_secs: Some(beacon.published_unix_secs),
                        age_label,
                        os_family: Some(beacon.os_family),
                        hearth_version: Some(beacon.hearth_version),
                        guardian_locked: beacon.guardian_locked,
                        alerts: beacon.alerts,
                        error: None,
                    }
                }
            }
        }
    }
}

pub fn format_age_label(age_secs: u64) -> String {
    if age_secs < 60 {
        "Just now".to_string()
    } else if age_secs < 3600 {
        format!("{} min ago", age_secs / 60)
    } else if age_secs < 86_400 {
        let hrs = age_secs / 3600;
        if hrs == 1 {
            "1 hour ago".to_string()
        } else {
            format!("{hrs} hours ago")
        }
    } else {
        let days = age_secs / 86_400;
        if days == 1 {
            "1 day ago".to_string()
        } else {
            format!("{days} days ago")
        }
    }
}

pub fn family_config_path(cfg_dir: &Path) -> PathBuf {
    cfg_dir.join("family.json")
}

pub fn load_family_config(
    cfg_dir: &Path,
    hmac_key: &[u8; 32],
) -> Result<FamilyConfig, String> {
    let path = family_config_path(cfg_dir);
    if fs::symlink_metadata(&path).is_err() {
        return Ok(FamilyConfig {
            schema_version: FAMILY_SCHEMA_VERSION,
            sharing: None,
            watched_members: Vec::new(),
        });
    }
    load_and_verify_signed_json::<FamilyConfig>(&path, hmac_key)
        .map_err(|t| format!("family config tamper detected: {}", t.plain_summary))
}

pub fn save_family_config(
    cfg_dir: &Path,
    cfg: &FamilyConfig,
    hmac_key: &[u8; 32],
) -> Result<(), String> {
    save_signed_json(&family_config_path(cfg_dir), cfg, hmac_key)
}

pub fn transport_label(t: &FamilyTransport) -> String {
    match t {
        FamilyTransport::Relay { base_url } => format!("Encrypted relay ({base_url})"),
        FamilyTransport::SharedFolder { dir_path } => format!("Encrypted shared folder ({dir_path})"),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_family_title_strips_urls_paths_ips_and_emails() {
        let raw = "Blocked stealer from https://evil.example/steal touching /home/mom/.ssh/id_rsa and 192.168.1.50 for mom@example.com";
        let clean = sanitize_family_title(raw);
        assert!(!clean.contains("https://"));
        assert!(!clean.contains("/home/mom"));
        assert!(!clean.contains("192.168.1.50"));
        assert!(!clean.contains("mom@example.com"));
        assert!(clean.contains("Blocked stealer"));
    }

    #[test]
    fn e2ee_beacon_roundtrip_anti_replay_offline_and_shared_folder() {
        let dir = std::env::temp_dir().join(format!("hearth-family-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let transport = FamilyTransport::SharedFolder {
            dir_path: dir.display().to_string(),
        };
        let mut share =
            generate_share_credentials("Mom's Windows PC", "Arun", transport.clone()).unwrap();
        let code = encode_pairing_code(&share).unwrap();
        let decoded = decode_pairing_code(&code).unwrap();
        assert_eq!(decoded.device_name, "Mom's Windows PC");

        let mut watcher = WatchedFamilyMember {
            device_id: decoded.device_id,
            device_name: decoded.device_name,
            circle_key_b64: decoded.circle_key_b64,
            transport: decoded.transport,
            offline_after_hours: 24,
            last_seen_seq: 0,
        };

        // Before first check-in -> Waiting
        let v0 = evaluate_member_view(&mut watcher, 1_700_000_000);
        assert_eq!(v0.status_label, "Waiting");
        assert!(v0.offline);

        // Publish seq=1 encrypted beacon
        let beacon_v1 = FamilyStatusBeacon {
            schema_version: FAMILY_SCHEMA_VERSION,
            device_id: share.device_id.clone(),
            device_name: share.device_name.clone(),
            os_family: "windows".to_string(),
            hearth_version: "0.3.0".to_string(),
            seq: share.next_seq,
            published_unix_secs: 1_700_000_000,
            overall_color: PillarColor::Red,
            overall_headline: "Blocked AnyDesk remote-control scam".to_string(),
            shield_active: true,
            tamper_lock_active: true,
            guardian_locked: true,
            urgent_count: 1,
            warning_count: 0,
            alerts: vec![FamilyAlertSummary {
                category: "rmm".to_string(),
                urgent: true,
                title: "Blocked AnyDesk remote-control app".to_string(),
            }],
        };
        let env1 = encrypt_beacon(&beacon_v1, &share.circle_key_b64).unwrap();
        push_envelope(&share.transport, &env1).unwrap();

        // Check ciphertext on disk contains zero plaintext leakage
        let enc_file = dir.join(format!("hearth-family-{}.enc", env1.mailbox_id));
        let on_disk = fs::read_to_string(&enc_file).unwrap();
        assert!(!on_disk.contains("AnyDesk"));
        assert!(!on_disk.contains("Mom"));

        // Helper decrypts fresh beacon (10 minutes later) -> Online + Red alert
        let v1 = evaluate_member_view(&mut watcher, 1_700_000_600);
        assert_eq!(v1.status_color, PillarColor::Red);
        assert!(!v1.offline);
        assert!(v1.guardian_locked);
        assert_eq!(v1.alerts.len(), 1);
        assert_eq!(watcher.last_seen_seq, 1);

        // 48 hours later without a new check-in -> Offline flagged!
        let v_stale = evaluate_member_view(&mut watcher, 1_700_000_000 + 48 * 3600);
        assert!(v_stale.offline);
        assert_eq!(v_stale.status_label, "Offline");

        // Publish seq=2 (all green), then attempt replay of older env1 -> REJECTED!
        share.next_seq = 2;
        let mut beacon_v2 = beacon_v1.clone();
        beacon_v2.seq = 2;
        beacon_v2.overall_color = PillarColor::Green;
        beacon_v2.overall_headline = "You're protected".to_string();
        beacon_v2.alerts.clear();
        let env2 = encrypt_beacon(&beacon_v2, &share.circle_key_b64).unwrap();
        push_envelope(&share.transport, &env2).unwrap();
        let v2 = evaluate_member_view(&mut watcher, 1_700_000_900);
        assert_eq!(v2.status_color, PillarColor::Green);
        assert_eq!(watcher.last_seen_seq, 2);

        // Attacker replays env1 -> caught by monotonic seq check!
        push_envelope(&share.transport, &env1).unwrap();
        let v_replay = evaluate_member_view(&mut watcher, 1_700_001_000);
        assert_eq!(v_replay.status_color, PillarColor::Red);
        assert_eq!(v_replay.status_label, "Tamper warning");

        // Wrong key cannot decrypt
        let other = generate_share_credentials("Other", "Other", transport).unwrap();
        assert!(decrypt_beacon(&env2, &other.circle_key_b64, &share.device_id, 0).is_err());

        // Insecure http:// non-loopback relay URL refused
        assert!(validate_relay_url("http://evil-relay.example").is_err());
        assert!(validate_relay_url("https://hearth-relay.tirion.tools").is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn redteam_http_relay_end_to_end_ciphertext_tamper_and_zero_plaintext_on_wire() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let store: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
        let wire_capture: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let store_bg = Arc::clone(&store);
        let wire_bg = Arc::clone(&wire_capture);

        let srv = std::thread::spawn(move || {
            // Serve 3 requests: GET (404), PUT (200), GET (200)
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut hdr_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = stream.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if hdr_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            hdr_end = Some(pos + 4);
                            let hdr_str = String::from_utf8_lossy(&raw[..pos]);
                            for line in hdr_str.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(he) = hdr_end {
                        if raw.len() >= he + content_len {
                            break;
                        }
                    }
                }
                if raw.starts_with(b"PUT ") {
                    if let Some(he) = hdr_end {
                        let body = raw[he..(he + content_len).min(raw.len())].to_vec();
                        *wire_bg.lock().unwrap() = body.clone();
                        *store_bg.lock().unwrap() = Some(body);
                    }
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                } else if raw.starts_with(b"GET ") {
                    if let Some(body) = store_bg.lock().unwrap().clone() {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(&body);
                    } else {
                        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                }
            }
        });

        let transport = FamilyTransport::Relay {
            base_url: format!("http://127.0.0.1:{port}"),
        };
        let share = generate_share_credentials("Dad's MacBook", "Arun", transport.clone()).unwrap();
        let mut watcher = WatchedFamilyMember {
            device_id: share.device_id.clone(),
            device_name: share.device_name.clone(),
            circle_key_b64: share.circle_key_b64.clone(),
            transport: transport.clone(),
            offline_after_hours: 24,
            last_seen_seq: 0,
        };

        // 1. 404 before first publish -> Waiting
        let v0 = evaluate_member_view(&mut watcher, 1_700_000_000);
        assert_eq!(v0.status_label, "Waiting");

        // 2. PUT encrypted beacon over HTTP relay
        let beacon = FamilyStatusBeacon {
            schema_version: FAMILY_SCHEMA_VERSION,
            device_id: share.device_id.clone(),
            device_name: share.device_name.clone(),
            os_family: "macos".to_string(),
            hearth_version: "0.3.1".to_string(),
            seq: 1,
            published_unix_secs: 1_700_000_000,
            overall_color: PillarColor::Green,
            overall_headline: "You're protected".to_string(),
            shield_active: true,
            tamper_lock_active: true,
            guardian_locked: true,
            urgent_count: 0,
            warning_count: 0,
            alerts: vec![],
        };
        let env = encrypt_beacon(&beacon, &share.circle_key_b64).unwrap();
        push_envelope(&transport, &env).unwrap();

        // Relay server only saw opaque ciphertext (zero device name / OS / status plaintext!)
        let wire_str = String::from_utf8_lossy(&wire_capture.lock().unwrap()).into_owned();
        assert!(!wire_str.contains("MacBook"));
        assert!(!wire_str.contains("macos"));
        assert!(!wire_str.contains("protected"));

        // 3. GET and decrypt cleanly on helper side
        let v1 = evaluate_member_view(&mut watcher, 1_700_000_120);
        assert_eq!(v1.status_color, PillarColor::Green);
        assert_eq!(v1.status_label, "Protected");
        assert!(!v1.offline);
        assert!(v1.guardian_locked);

        // 4. Bit-flip tampering on ciphertext fails AES-256-GCM authentication immediately
        let mut tampered = env.clone();
        tampered.ciphertext_b64 = format!("A{}", &tampered.ciphertext_b64[1..]);
        assert!(decrypt_beacon(&tampered, &share.circle_key_b64, &share.device_id, 0).is_err());

        let _ = srv.join();
    }
}
