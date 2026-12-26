//! Cryptographic integrity for Hearth binaries and tamper-protected protection policies.
//!
//! Prevents malware from silently modifying `~/.config/hearth/policy.json` to set
//! `paused = true` or rolling back to an older policy file. Every write carries an HMAC-SHA256
//! tag (`ring::hmac`) and a monotonic sequence number (`seq`); tampering fails closed (keeps
//! protection ON) and raises [`TamperKind::ConfigTampered`].

use std::fs;
use std::io::Read;
use std::num::NonZeroU32;
use std::path::Path;

use base64::Engine as _;
use ring::digest::{Context, SHA256};
use ring::hmac;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{self, ED25519, Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};

use crate::{TamperAlert, TamperKind};

/// OWASP-recommended PBKDF2-HMAC-SHA256 iteration count for Guardian Passphrase derivation.
pub const GUARDIAN_PBKDF2_ITERS: u32 = 600_000;
const GUARDIAN_VERIFIER_DOMAIN: &[u8] = b"tirion-hearth-guardian-verifier-v1";
const GUARDIAN_POLICY_ED25519_DOMAIN: &[u8] = b"tirion-hearth-guardian-policy-v1\n";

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
    /// When `true`, policy changes (e.g. weakening RMM auto-deny or pausing Hearth) require the
    /// off-disk Guardian Passphrase or offline Ed25519 Guardian key.
    #[serde(default)]
    pub guardian_locked: bool,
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
            guardian_locked: false,
        }
    }
}

/// Cryptographic Guardian Lock attached to a policy envelope so same-user malware cannot
/// re-sign a weakened policy even if it reads `selfdefense.key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum GuardianLockSeal {
    /// Passphrase-derived HMAC-SHA256 (PBKDF2-HMAC-SHA256, 600,000 rounds).
    /// Neither the passphrase nor the derived key is ever written to disk.
    Passphrase {
        salt_b64: String,
        iterations: u32,
        verifier_b64: String,
        policy_mac_b64: String,
    },
    /// Offline Ed25519 signature held by a family helper on a separate device.
    OfflineEd25519 {
        public_key_b64: String,
        signature_b64: String,
    },
}

impl GuardianLockSeal {
    /// Stable identifier stored in daemon RAM so same-user malware cannot strip or swap the
    /// Guardian Lock on disk while Hearth is running.
    pub fn anchor_fingerprint(&self) -> String {
        match self {
            Self::Passphrase {
                salt_b64,
                verifier_b64,
                ..
            } => format!("passphrase:{salt_b64}:{verifier_b64}"),
            Self::OfflineEd25519 { public_key_b64, .. } => format!("ed25519:{public_key_b64}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedPolicyEnvelope {
    payload_json: String,
    hmac_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    guardian: Option<GuardianLockSeal>,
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
        guardian: None,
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

/// Result of loading a policy, including any Guardian Lock anchor fingerprint for daemon RAM pinning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPolicy {
    pub policy: ProtectionPolicy,
    pub guardian_anchor: Option<String>,
}

fn derive_guardian_key(passphrase: &str, salt: &[u8], iterations: u32) -> Result<[u8; 32], String> {
    let iters = NonZeroU32::new(iterations.max(10_000))
        .ok_or_else(|| "invalid PBKDF2 iteration count".to_string())?;
    let mut out = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        salt,
        passphrase.as_bytes(),
        &mut out,
    );
    Ok(out)
}

/// Save `policy` sealed with BOTH the installation HMAC key AND an off-disk Guardian Passphrase.
/// Requires `passphrase.len() >= 8`. Neither the passphrase nor its derived key is ever saved to disk.
pub fn save_guardian_passphrase_policy(
    policy_path: &Path,
    policy: &ProtectionPolicy,
    hmac_key: &[u8; 32],
    passphrase: &str,
) -> Result<String, String> {
    if passphrase.len() < 8 {
        return Err("Guardian passphrase must be at least 8 characters".to_string());
    }
    if let Ok(meta) = fs::symlink_metadata(policy_path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to write through symlink {}", policy_path.display()));
        }
    }
    if let Some(parent) = policy_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
    }

    let mut locked_policy = policy.clone();
    locked_policy.guardian_locked = true;
    let payload_json = serde_json::to_string(&locked_policy).map_err(|e| e.to_string())?;

    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    rng.fill(&mut salt)
        .map_err(|_| "OS CSPRNG failed generating Guardian salt".to_string())?;
    let gkey = derive_guardian_key(passphrase, &salt, GUARDIAN_PBKDF2_ITERS)?;
    let g_hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &gkey);
    let verifier = hmac::sign(&g_hmac_key, GUARDIAN_VERIFIER_DOMAIN);
    let policy_mac = hmac::sign(&g_hmac_key, payload_json.as_bytes());

    let seal = GuardianLockSeal::Passphrase {
        salt_b64: base64::engine::general_purpose::STANDARD.encode(salt),
        iterations: GUARDIAN_PBKDF2_ITERS,
        verifier_b64: base64::engine::general_purpose::STANDARD.encode(verifier.as_ref()),
        policy_mac_b64: base64::engine::general_purpose::STANDARD.encode(policy_mac.as_ref()),
    };
    let anchor = seal.anchor_fingerprint();

    let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
    let tag = hmac::sign(&key, payload_json.as_bytes());
    let env = SignedPolicyEnvelope {
        payload_json,
        hmac_b64: base64::engine::general_purpose::STANDARD.encode(tag.as_ref()),
        guardian: Some(seal),
    };
    let out = serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?;
    fs::write(policy_path, format!("{out}\n"))
        .map_err(|e| format!("write {}: {e}", policy_path.display()))?;
    set_private_perms(policy_path);
    Ok(anchor)
}

/// Generate a fresh offline Ed25519 Guardian keypair `(pkcs8_private_b64, raw_public_b64)`.
/// The private key stays offline with the family helper; only the public key goes on the protected PC.
pub fn generate_guardian_ed25519_keypair() -> Result<(String, String), String> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "OS CSPRNG failed generating Ed25519 Guardian keypair".to_string())?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| "generated Ed25519 PKCS#8 invalid".to_string())?;
    let priv_b64 = base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref());
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());
    Ok((priv_b64, pub_b64))
}

/// Save `policy` sealed with an offline Ed25519 Guardian private key (PKCS#8 base64).
pub fn save_guardian_ed25519_policy(
    policy_path: &Path,
    policy: &ProtectionPolicy,
    hmac_key: &[u8; 32],
    pkcs8_private_b64: &str,
) -> Result<String, String> {
    let pkcs8 = base64::engine::general_purpose::STANDARD
        .decode(pkcs8_private_b64.trim())
        .map_err(|e| format!("invalid Ed25519 private key base64: {e}"))?;
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
        .map_err(|_| "invalid Ed25519 PKCS#8 private key".to_string())?;

    if let Ok(meta) = fs::symlink_metadata(policy_path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to write through symlink {}", policy_path.display()));
        }
    }
    if let Some(parent) = policy_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
    }

    let mut locked_policy = policy.clone();
    locked_policy.guardian_locked = true;
    let payload_json = serde_json::to_string(&locked_policy).map_err(|e| e.to_string())?;

    let mut msg = Vec::with_capacity(GUARDIAN_POLICY_ED25519_DOMAIN.len() + payload_json.len());
    msg.extend_from_slice(GUARDIAN_POLICY_ED25519_DOMAIN);
    msg.extend_from_slice(payload_json.as_bytes());
    let sig = kp.sign(&msg);

    let seal = GuardianLockSeal::OfflineEd25519 {
        public_key_b64: base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref()),
        signature_b64: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
    };
    let anchor = seal.anchor_fingerprint();

    let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
    let tag = hmac::sign(&key, payload_json.as_bytes());
    let env = SignedPolicyEnvelope {
        payload_json,
        hmac_b64: base64::engine::general_purpose::STANDARD.encode(tag.as_ref()),
        guardian: Some(seal),
    };
    let out = serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?;
    fs::write(policy_path, format!("{out}\n"))
        .map_err(|e| format!("write {}: {e}", policy_path.display()))?;
    set_private_perms(policy_path);
    Ok(anchor)
}

/// Verify that `passphrase` unlocks the Guardian Lock on `policy_path` and matches the sealed policy.
pub fn verify_guardian_passphrase_on_policy(
    policy_path: &Path,
    hmac_key: &[u8; 32],
    passphrase: &str,
) -> Result<ProtectionPolicy, String> {
    let raw = fs::read_to_string(policy_path)
        .map_err(|e| format!("read {}: {e}", policy_path.display()))?;
    let env: SignedPolicyEnvelope =
        serde_json::from_str(&raw).map_err(|e| format!("policy envelope invalid: {e}"))?;
    let verified = load_and_verify_policy_full(policy_path, hmac_key, 0, None)
        .map_err(|t| t.plain_summary)?;
    let Some(seal) = env.guardian else {
        return Ok(verified.policy);
    };
    match seal {
        GuardianLockSeal::Passphrase {
            salt_b64,
            iterations,
            verifier_b64,
            policy_mac_b64,
        } => {
            let salt = base64::engine::general_purpose::STANDARD
                .decode(salt_b64.trim())
                .map_err(|_| "corrupted Guardian salt".to_string())?;
            let expected_verifier = base64::engine::general_purpose::STANDARD
                .decode(verifier_b64.trim())
                .map_err(|_| "corrupted Guardian verifier".to_string())?;
            let expected_mac = base64::engine::general_purpose::STANDARD
                .decode(policy_mac_b64.trim())
                .map_err(|_| "corrupted Guardian MAC".to_string())?;
            let gkey = derive_guardian_key(passphrase, &salt, iterations)?;
            let g_hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &gkey);
            if hmac::verify(&g_hmac_key, GUARDIAN_VERIFIER_DOMAIN, &expected_verifier).is_err() {
                return Err("Incorrect Guardian passphrase".to_string());
            }
            hmac::verify(&g_hmac_key, env.payload_json.as_bytes(), &expected_mac).map_err(|_| {
                "Guardian policy MAC verification failed (possible targeted policy tampering)"
                    .to_string()
            })?;
            Ok(verified.policy)
        }
        GuardianLockSeal::OfflineEd25519 { .. } => Err(
            "Policy is locked with an offline Ed25519 Guardian key; provide the signed update instead of a passphrase."
                .to_string(),
        ),
    }
}

/// Load and verify `policy_path`, enforcing HMAC-SHA256, monotonic `min_seq`, offline Ed25519
/// signature verification (when present), AND optional RAM-pinned `expected_guardian_anchor` so
/// same-user malware cannot strip or swap a Guardian Lock on disk while Hearth is running.
pub fn load_and_verify_policy_full(
    policy_path: &Path,
    hmac_key: &[u8; 32],
    min_seq: u64,
    expected_guardian_anchor: Option<&str>,
) -> Result<VerifiedPolicy, TamperAlert> {
    let meta = fs::symlink_metadata(policy_path).map_err(|e| {
        TamperAlert::new(
            TamperKind::ConfigTampered,
            format!("policy file missing or unreadable ({}): {e}", policy_path.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(TamperAlert::new(
            TamperKind::ConfigTampered,
            format!("policy file replaced with symlink: {}", policy_path.display()),
        ));
    }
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

    // Verify Guardian Lock seal consistency and offline Ed25519 signature (if present).
    if policy.guardian_locked && env.guardian.is_none() {
        return Err(TamperAlert::new(
            TamperKind::ConfigTampered,
            "policy marked guardian_locked=true but Guardian seal was stripped",
        ));
    }
    if let Some(GuardianLockSeal::OfflineEd25519 {
        public_key_b64,
        signature_b64,
    }) = &env.guardian
    {
        let pub_bytes = base64::engine::general_purpose::STANDARD
            .decode(public_key_b64.trim())
            .map_err(|_| {
                TamperAlert::new(
                    TamperKind::ConfigTampered,
                    "Guardian Ed25519 public key corrupted",
                )
            })?;
        let sig = base64::engine::general_purpose::STANDARD
            .decode(signature_b64.trim())
            .map_err(|_| {
                TamperAlert::new(
                    TamperKind::ConfigTampered,
                    "Guardian Ed25519 signature corrupted",
                )
            })?;
        let mut msg =
            Vec::with_capacity(GUARDIAN_POLICY_ED25519_DOMAIN.len() + env.payload_json.len());
        msg.extend_from_slice(GUARDIAN_POLICY_ED25519_DOMAIN);
        msg.extend_from_slice(env.payload_json.as_bytes());
        let peer_pub = signature::UnparsedPublicKey::new(&ED25519, &pub_bytes);
        peer_pub.verify(&msg, &sig).map_err(|_| {
            TamperAlert::new(
                TamperKind::ConfigTampered,
                "Guardian Ed25519 signature verification failed (forged policy detected)",
            )
        })?;
    }

    let current_anchor = env.guardian.as_ref().map(GuardianLockSeal::anchor_fingerprint);
    if let Some(expected) = expected_guardian_anchor {
        if current_anchor.as_deref() != Some(expected) {
            return Err(TamperAlert::new(
                TamperKind::ConfigTampered,
                "Guardian Lock anchor was stripped or replaced by an unauthorized same-user edit",
            ));
        }
    }

    Ok(VerifiedPolicy {
        policy,
        guardian_anchor: current_anchor,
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
    load_and_verify_policy_full(policy_path, hmac_key, min_seq, None).map(|v| v.policy)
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

    #[test]
    fn guardian_passphrase_and_offline_ed25519_defeat_same_user_hmac_forgery() {
        let dir = std::env::temp_dir().join(format!("hearth-sd-guardian-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let key = load_or_create_hmac_key(&dir.join("selfdefense.key")).unwrap();
        let pol_path = dir.join("policy.json");

        // 1. Family helper locks parent's PC policy with a Guardian Passphrase
        let locked = ProtectionPolicy {
            seq: 2,
            rmm_policy: RmmPolicyMode::AutoDeny,
            ..Default::default()
        };
        let anchor =
            save_guardian_passphrase_policy(&pol_path, &locked, &key, "family-safe-pass-2026")
                .unwrap();

        // Correct passphrase unlocks; wrong passphrase is rejected
        assert!(verify_guardian_passphrase_on_policy(&pol_path, &key, "wrong-pass").is_err());
        let ok = verify_guardian_passphrase_on_policy(&pol_path, &key, "family-safe-pass-2026")
            .unwrap();
        assert_eq!(ok.rmm_policy, RmmPolicyMode::AutoDeny);
        assert!(ok.guardian_locked);

        // Targeted same-user malware reads `selfdefense.key`, strips Guardian Lock, weakens
        // `rmm_policy = Warn`, increments seq=3, and re-signs with `selfdefense.key`!
        let forged = ProtectionPolicy {
            seq: 3,
            rmm_policy: RmmPolicyMode::Warn,
            guardian_locked: false,
            ..Default::default()
        };
        save_protected_policy(&pol_path, &forged, &key).unwrap();
        // Daemon RAM has pinned `anchor` -> IMMEDIATELY catches the same-user HMAC forgery!
        let err = load_and_verify_policy_full(&pol_path, &key, 2, Some(&anchor)).unwrap_err();
        assert_eq!(err.kind, TamperKind::ConfigTampered);

        // 2. Offline Ed25519 Guardian keypair: malware with full read access to `selfdefense.key`
        //    cannot forge an offline Ed25519 signature at all!
        let (priv_b64, _pub_b64) = generate_guardian_ed25519_keypair().unwrap();
        let ed_anchor =
            save_guardian_ed25519_policy(&pol_path, &locked, &key, &priv_b64).unwrap();
        let verified = load_and_verify_policy_full(&pol_path, &key, 2, Some(&ed_anchor)).unwrap();
        assert_eq!(verified.policy.rmm_policy, RmmPolicyMode::AutoDeny);

        // Malware swaps in its own Ed25519 keypair to sign a weakened policy -> caught by anchor!
        let (attacker_priv, _) = generate_guardian_ed25519_keypair().unwrap();
        save_guardian_ed25519_policy(&pol_path, &forged, &key, &attacker_priv).unwrap();
        let err_ed = load_and_verify_policy_full(&pol_path, &key, 2, Some(&ed_anchor)).unwrap_err();
        assert_eq!(err_ed.kind, TamperKind::ConfigTampered);

        let _ = fs::remove_dir_all(&dir);
    }
}
