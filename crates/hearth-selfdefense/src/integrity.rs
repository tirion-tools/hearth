//! Cryptographic integrity for Hearth binaries and tamper-protected protection policies.
//!
//! Prevents malware from silently modifying `~/.config/hearth/policy.json` to set
//! `paused = true` or rolling back to an older policy file. Every write carries an HMAC-SHA256
//! tag (`ring::hmac`) and a monotonic sequence number (`seq`); tampering fails closed (keeps
//! protection ON) and raises [`TamperKind::ConfigTampered`].

use std::fs;
use std::io::Read;
use std::path::Path;

use base64::Engine as _;
use ring::digest::{Context, SHA256};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::{TamperAlert, TamperKind};

/// Compute the lowercase hex SHA-256 digest of a file on disk (streaming, bounded RAM).
pub fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut ctx = Context::new(&SHA256);
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    let digest = ctx.finish();
    Ok(hex_encode(digest.as_ref()))
}

/// Compute the SHA-256 hex digest of the currently executing binary (`std::env::current_exe()`).
pub fn compute_self_exe_sha256() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    sha256_file_hex(&exe)
}

/// Policy for unrecognized remote-control / RMM apps (AnyDesk, ScreenConnect, Quick Assist, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RmmPolicyMode {
    /// Warn in plain English when an unrecognized remote-control app starts.
    #[default]
    Warn,
    /// Automatically terminate unrecognized remote-control apps (ideal for protecting parents' PCs).
    AutoDeny,
}

/// Protection state persisted under HMAC-SHA256 tamper protection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionPolicy {
    pub seq: u64,
    pub guard_enabled: bool,
    pub vault_enabled: bool,
    pub vault_enforce: bool,
    pub radar_enabled: bool,
    pub tamper_lock: bool,
    #[serde(default)]
    pub rmm_policy: RmmPolicyMode,
    #[serde(default)]
    pub rmm_allowed_tools: Vec<String>,
    #[serde(default)]
    pub family_helper_note: Option<String>,
    /// Strictly domain-joined/MDM-only acknowledgment for corporate-managed browser policies.
    #[serde(default)]
    pub managed_browser_trusted: bool,
}

impl Default for ProtectionPolicy {
    fn default() -> Self {
        Self {
            seq: 1,
            guard_enabled: true,
            vault_enabled: true,
            vault_enforce: false,
            radar_enabled: true,
            tamper_lock: true,
            rmm_policy: RmmPolicyMode::Warn,
            rmm_allowed_tools: Vec::new(),
            family_helper_note: None,
            managed_browser_trusted: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedPolicyEnvelope {
    payload_json: String,
    hmac_b64: String,
}

/// Load or generate a per-installation 256-bit HMAC key stored at `key_path` (`0600` perms).
pub fn load_or_create_hmac_key(key_path: &Path) -> Result<[u8; 32], String> {
    if key_path.exists() {
        let text = fs::read_to_string(key_path)
            .map_err(|e| format!("read key {}: {e}", key_path.display()))?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .map_err(|e| format!("decode key: {e}"))?;
        let key: [u8; 32] = raw
            .try_into()
            .map_err(|_| "HMAC key must be 32 bytes".to_string())?;
        return Ok(key);
    }

    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create key dir: {e}"))?;
    }
    let rng = SystemRandom::new();
    let mut key = [0u8; 32];
    rng.fill(&mut key)
        .map_err(|_| "OS CSPRNG failed generating HMAC key".to_string())?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(key);
    fs::write(key_path, format!("{encoded}\n"))
        .map_err(|e| format!("write key {}: {e}", key_path.display()))?;
    set_private_perms(key_path);
    Ok(key)
}

/// Save `policy` wrapped in an HMAC-SHA256 envelope to `policy_path` (`0600` perms).
pub fn save_protected_policy(
    policy_path: &Path,
    policy: &ProtectionPolicy,
    hmac_key: &[u8; 32],
) -> Result<(), String> {
    save_signed_json(policy_path, policy, hmac_key)
}

/// Save any JSON-serializable state wrapped in an HMAC-SHA256 envelope (`0600` perms).
/// Refuses to overwrite symlinks to prevent symlink-redirect tampering.
pub fn save_signed_json<T: Serialize>(
    path: &Path,
    value: &T,
    hmac_key: &[u8; 32],
) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to write through symlink {}", path.display()));
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
    }
    let payload_json = serde_json::to_string(value).map_err(|e| e.to_string())?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
    let tag = hmac::sign(&key, payload_json.as_bytes());
    let env = SignedPolicyEnvelope {
        payload_json,
        hmac_b64: base64::engine::general_purpose::STANDARD.encode(tag.as_ref()),
    };
    let out = serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?;
    fs::write(path, format!("{out}\n")).map_err(|e| format!("write {}: {e}", path.display()))?;
    set_private_perms(path);
    Ok(())
}

/// Load and cryptographically verify any HMAC-SHA256 signed JSON envelope on disk.
/// Rejects symlinks, oversized files (> 2 MiB), corrupted JSON, and invalid HMAC tags.
pub fn load_and_verify_signed_json<T: serde::de::DeserializeOwned>(
    path: &Path,
    hmac_key: &[u8; 32],
) -> Result<T, TamperAlert> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        TamperAlert::new(
            TamperKind::ConfigTampered,
            format!("signed state file missing or unreadable ({}): {e}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(TamperAlert::new(
            TamperKind::ConfigTampered,
            format!("signed state file replaced with symlink: {}", path.display()),
        ));
    }
    if meta.len() > 2 * 1024 * 1024 {
        return Err(TamperAlert::new(
            TamperKind::ConfigTampered,
            format!("signed state file exceeds size cap: {}", path.display()),
        ));
    }
    let raw = fs::read_to_string(path).map_err(|e| {
        TamperAlert::new(
            TamperKind::ConfigTampered,
            format!("signed state file unreadable ({}): {e}", path.display()),
        )
    })?;
    let env: SignedPolicyEnvelope = serde_json::from_str(&raw).map_err(|e| {
        TamperAlert::new(
            TamperKind::ConfigTampered,
            format!("signed state envelope corrupted: {e}"),
        )
    })?;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(env.hmac_b64.trim())
        .map_err(|_| {
            TamperAlert::new(
                TamperKind::ConfigTampered,
                "signed state HMAC base64 corrupted",
            )
        })?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
    hmac::verify(&key, env.payload_json.as_bytes(), &sig_bytes).map_err(|_| {
        TamperAlert::new(
            TamperKind::ConfigTampered,
            format!(
                "HMAC verification failed on {} (possible malware tampering)",
                path.display()
            ),
        )
    })?;
    serde_json::from_str(&env.payload_json).map_err(|e| {
        TamperAlert::new(
            TamperKind::ConfigTampered,
            format!("signed state payload JSON corrupted: {e}"),
        )
    })
}

/// Load and cryptographically verify `policy_path` against `hmac_key` and `min_seq`.
///
/// On ANY tampering (invalid JSON, bad HMAC, deleted file when `min_seq > 0`, or rollback
/// `policy.seq < min_seq`), returns `Err(TamperAlert)` so callers fail closed (keep protection ON).
pub fn load_and_verify_policy(
    policy_path: &Path,
    hmac_key: &[u8; 32],
    min_seq: u64,
) -> Result<ProtectionPolicy, TamperAlert> {
    let raw = match fs::read_to_string(policy_path) {
        Ok(s) => s,
        Err(e) => {
            return Err(TamperAlert::new(
                TamperKind::ConfigTampered,
                format!("policy file missing or unreadable ({}): {e}", policy_path.display()),
            ));
        }
    };

    let env: SignedPolicyEnvelope = serde_json::from_str(&raw).map_err(|e| {
        TamperAlert::new(
            TamperKind::ConfigTampered,
            format!("policy envelope corrupted: {e}"),
        )
    })?;

    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(env.hmac_b64.trim())
        .map_err(|_| {
            TamperAlert::new(
                TamperKind::ConfigTampered,
                "policy HMAC base64 corrupted",
            )
        })?;

    let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
    hmac::verify(&key, env.payload_json.as_bytes(), &sig_bytes).map_err(|_| {
        TamperAlert::new(
            TamperKind::ConfigTampered,
            "policy HMAC-SHA256 verification failed (unauthorized edit detected)",
        )
    })?;

    let policy: ProtectionPolicy = serde_json::from_str(&env.payload_json).map_err(|e| {
        TamperAlert::new(
            TamperKind::ConfigTampered,
            format!("policy JSON corrupted after HMAC: {e}"),
        )
    })?;

    if policy.seq < min_seq {
        return Err(TamperAlert::new(
            TamperKind::ConfigTampered,
            format!("policy rollback detected (seq {} < min {})", policy.seq, min_seq),
        ));
    }

    Ok(policy)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(unix)]
fn set_private_perms(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_private_perms(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_hmac_rejects_malware_pause_edit_and_rollback() {
        let dir = std::env::temp_dir().join(format!("hearth-sd-policy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let key_path = dir.join("selfdefense.key");
        let pol_path = dir.join("policy.json");

        let key = load_or_create_hmac_key(&key_path).unwrap();
        let pol_v1 = ProtectionPolicy {
            seq: 1,
            ..Default::default()
        };
        save_protected_policy(&pol_path, &pol_v1, &key).unwrap();
        let v1_bytes = fs::read_to_string(&pol_path).unwrap();

        let pol_v2 = ProtectionPolicy {
            seq: 2,
            vault_enforce: true,
            ..Default::default()
        };
        save_protected_policy(&pol_path, &pol_v2, &key).unwrap();
        assert_eq!(load_and_verify_policy(&pol_path, &key, 2).unwrap(), pol_v2);

        // Simulated malware flips `guard_enabled` to `false` inside policy.json
        let tampered = fs::read_to_string(&pol_path)
            .unwrap()
            .replace("guard_enabled\\\":true", "guard_enabled\\\":false");
        fs::write(&pol_path, tampered).unwrap();
        let err = load_and_verify_policy(&pol_path, &key, 2).unwrap_err();
        assert_eq!(err.kind, TamperKind::ConfigTampered);

        // Simulated malware rolls back to signed v1 file -> rejected by monotonic seq!
        fs::write(&pol_path, v1_bytes).unwrap();
        let err_rb = load_and_verify_policy(&pol_path, &key, 2).unwrap_err();
        assert_eq!(err_rb.kind, TamperKind::ConfigTampered);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn self_exe_sha256_is_deterministic() {
        let h1 = compute_self_exe_sha256().unwrap();
        let h2 = compute_self_exe_sha256().unwrap();
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, h2);
    }
}
