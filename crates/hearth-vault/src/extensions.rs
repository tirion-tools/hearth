//! Local "Sleeper" Browser Extension Auditor & Domain-Joined Managed Policy Guard.
//!
//! Unprivileged, 100% local disk inspection across Chrome, Brave, Edge, Chromium, and Firefox.
//!
//! Self-defense & threat-model invariants:
//! - Refuses symlinks on every manifest, script, policy, and baseline file (`symlink_metadata`).
//! - Enforces strict byte and count caps (`<= 128 KiB` manifests, `<= 256 KiB` scripts,
//!   `<= 128` extensions per profile) so malicious extensions cannot OOM or DoS Hearth.
//! - Stores extension baselines under an HMAC-SHA256 tamper lock (`hearth-selfdefense`) so
//!   malware cannot silently poison the baseline before dropping a sleeper extension.
//! - Gates `ExtensionInstallForcelist` trust strictly on OS domain-join / MDM verification so
//!   home PCs never get a social-engineering "Yes, this is my work computer" bypass button.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use hearth_selfdefense::integrity::{
    load_and_verify_signed_json, save_signed_json, sha256_file_hex,
};
use serde::{Deserialize, Serialize};

use crate::correlate::IncidentSeverity;

/// Hard cap on a single `manifest.json` or managed policy JSON file (128 KiB).
pub const MAX_MANIFEST_BYTES: usize = 128 * 1024;
/// Hard cap on each extension JS file scanned for sleeper exfil patterns (256 KiB).
pub const MAX_SCRIPT_SCAN_BYTES: usize = 256 * 1024;
/// Hard cap on extensions inspected per browser profile.
pub const MAX_EXTENSIONS_PER_PROFILE: usize = 128;

const HIGH_RISK_PERMISSIONS: &[&str] = &[
    "cookies",
    "debugger",
    "nativemessaging",
    "proxy",
    "webrequest",
    "webrequestblocking",
    "declarativenetrequestwithhostaccess",
    "clipboardread",
    "management",
    "privacy",
    "<all_urls>",
    "http://*/*",
    "https://*/*",
    "*://*/*",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainJoinStatus {
    pub domain_joined: bool,
    pub evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledExtensionRecord {
    pub browser: String,
    pub profile: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub install_path: String,
    pub suspicious_unpacked_path: bool,
    pub script_red_flags: Vec<String>,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedPolicyEntry {
    pub browser: String,
    pub source_path: String,
    pub policy_key: String,
    pub raw_value: String,
    pub official_store_url: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionFindingKind {
    ManagedPolicyHijackHomePc,
    ManagedPolicyUntrustedUrl,
    ManagedPolicyOnDomainPc,
    SleeperPermissionCreep,
    SuspiciousExtensionScript,
    UnpackedSideloadedExtension,
    HearthShieldRemovedOrModified,
    HearthShieldBlocklistedByPolicy,
    HearthImpostorExtension,
    BaselineTampered,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionAuditFinding {
    pub kind: ExtensionFindingKind,
    pub severity: IncidentSeverity,
    pub title: String,
    pub plain_summary: String,
    pub action: String,
    pub technical_detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtensionBaseline {
    pub schema_version: u32,
    pub extensions: BTreeMap<String, InstalledExtensionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionAuditReport {
    pub domain_status: DomainJoinStatus,
    pub extensions_scanned: usize,
    pub managed_policies_found: usize,
    pub baseline_initialized: bool,
    pub findings: Vec<ExtensionAuditFinding>,
    pub extensions: Vec<InstalledExtensionRecord>,
    pub managed_policies: Vec<ManagedPolicyEntry>,
}

/// Check whether this machine is genuinely enterprise domain-joined or MDM-enrolled.
/// Used to prevent "Managed by your organization" browser hijacks from getting a casual
/// "trust work computer" bypass on home PCs.
pub fn is_machine_domain_joined() -> DomainJoinStatus {
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("dsregcmd").arg("/status").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("AzureAdJoined : YES") || text.contains("DomainJoined : YES") {
                return DomainJoinStatus {
                    domain_joined: true,
                    evidence: "Windows dsregcmd reports DomainJoined/AzureAdJoined = YES".to_string(),
                };
            }
        }
        if let Ok(out) = Command::new("wmic")
            .args(["computersystem", "get", "partofdomain"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout).to_ascii_uppercase();
            if text.contains("TRUE") {
                return DomainJoinStatus {
                    domain_joined: true,
                    evidence: "Windows WMI PartOfDomain = TRUE".to_string(),
                };
            }
        }
        DomainJoinStatus {
            domain_joined: false,
            evidence: "Personal / non-domain-joined Windows PC".to_string(),
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("realm").arg("list").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            if out.status.success() && !text.trim().is_empty() {
                return DomainJoinStatus {
                    domain_joined: true,
                    evidence: "Linux realmd Active Directory / IPA realm enrolled".to_string(),
                };
            }
        }
        let has_sssd = is_real_regular_file(Path::new("/etc/sssd/sssd.conf"));
        let has_krb5_keytab = is_real_regular_file(Path::new("/etc/krb5.keytab"));
        if has_sssd && has_krb5_keytab {
            return DomainJoinStatus {
                domain_joined: true,
                evidence: "Linux SSSD + Kerberos host keytab detected".to_string(),
            };
        }
        DomainJoinStatus {
            domain_joined: false,
            evidence: "Personal / non-domain-joined Linux computer".to_string(),
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("profiles")
            .args(["status", "-type", "enrollment"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("MDM enrollment: Yes") {
                return DomainJoinStatus {
                    domain_joined: true,
                    evidence: "macOS MDM enterprise enrollment active".to_string(),
                };
            }
        }
        if let Ok(out) = Command::new("dsconfigad").arg("-show").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            if out.status.success() && text.contains("Active Directory Domain") {
                return DomainJoinStatus {
                    domain_joined: true,
                    evidence: "macOS Active Directory bound".to_string(),
                };
            }
        }
        DomainJoinStatus {
            domain_joined: false,
            evidence: "Personal / non-MDM macOS computer".to_string(),
        }
    }
}

/// Run a full local browser extension + managed policy audit with HMAC-protected baseline diffing.
pub fn run_extension_audit(
    baseline_path: Option<&Path>,
    hmac_key: Option<&[u8; 32]>,
    managed_browser_trusted: bool,
    update_baseline: bool,
) -> ExtensionAuditReport {
    let domain_status = is_machine_domain_joined();
    let extensions = discover_installed_extensions();
    let managed_policies = discover_managed_browser_policies();

    let (previous_baseline, mut findings, mut baseline_initialized) =
        load_previous_baseline(baseline_path, hmac_key);

    evaluate_extensions_and_policies(
        &extensions,
        &managed_policies,
        previous_baseline.as_ref(),
        &domain_status,
        managed_browser_trusted,
        &mut findings,
    );

    if let (Some(bpath), Some(key)) = (baseline_path, hmac_key) {
        if (previous_baseline.is_none() && findings.iter().all(|f| f.kind != ExtensionFindingKind::BaselineTampered))
            || update_baseline
        {
            let snap = build_baseline(&extensions);
            if save_signed_json(bpath, &snap, key).is_ok() && previous_baseline.is_none() {
                baseline_initialized = true;
            }
        }
    }

    ExtensionAuditReport {
        domain_status,
        extensions_scanned: extensions.len(),
        managed_policies_found: managed_policies.len(),
        baseline_initialized,
        findings,
        extensions,
        managed_policies,
    }
}

fn load_previous_baseline(
    baseline_path: Option<&Path>,
    hmac_key: Option<&[u8; 32]>,
) -> (Option<ExtensionBaseline>, Vec<ExtensionAuditFinding>, bool) {
    let (Some(path), Some(key)) = (baseline_path, hmac_key) else {
        return (None, Vec::new(), false);
    };
    if fs::symlink_metadata(path).is_err() {
        return (None, Vec::new(), false);
    }
    match load_and_verify_signed_json::<ExtensionBaseline>(path, key) {
        Ok(b) => (Some(b), Vec::new(), false),
        Err(tamper) => (
            None,
            vec![ExtensionAuditFinding {
                kind: ExtensionFindingKind::BaselineTampered,
                severity: IncidentSeverity::Critical,
                title: "Hearth's browser extension baseline was tampered with".to_string(),
                plain_summary: "An unrecognized change broke the cryptographic seal on Hearth's saved browser extension list. Malware sometimes edits security baselines to hide a newly installed extension.".to_string(),
                action: "Review every installed browser extension carefully and run `hearth-vault audit-extensions --accept-baseline` once verified.".to_string(),
                technical_detail: tamper.technical_detail,
            }],
            false,
        ),
    }
}

fn build_baseline(extensions: &[InstalledExtensionRecord]) -> ExtensionBaseline {
    let mut map = BTreeMap::new();
    for ext in extensions {
        map.insert(extension_key(ext), ext.clone());
    }
    ExtensionBaseline {
        schema_version: 1,
        extensions: map,
    }
}

fn extension_key(ext: &InstalledExtensionRecord) -> String {
    format!("{}::{}::{}", ext.browser, ext.profile, ext.id)
}

/// Official Firefox Gecko add-on ID for Tirion Hearth Browser Shield.
pub const OFFICIAL_HEARTH_GECKO_ID: &str = "hearth-browser-shield@tirion.tools";

/// Identify whether an extension record represents Tirion Hearth Browser Shield itself.
pub fn is_hearth_browser_shield(ext: &InstalledExtensionRecord) -> bool {
    if ext.id.eq_ignore_ascii_case(OFFICIAL_HEARTH_GECKO_ID) {
        return true;
    }
    let name_lower = ext.name.to_ascii_lowercase();
    name_lower.contains("tirion hearth") && name_lower.contains("browser shield")
}

/// Real Tirion Hearth Browser Shield strictly uses minimal permissions (`storage`, `tabs`)
/// and NEVER requests cookies, clipboardRead, debugger, webRequest, proxy, or host wildcards.
fn looks_like_hearth_impostor(ext: &InstalledExtensionRecord) -> bool {
    let name_lower = ext.name.to_ascii_lowercase();
    let claims_hearth_brand = (name_lower.contains("tirion") && name_lower.contains("hearth"))
        || name_lower.contains("hearth browser shield")
        || name_lower.contains("hearth security shield");
    if !claims_hearth_brand {
        return false;
    }
    !high_risk_perm_set(ext).is_empty()
        || !ext.script_red_flags.is_empty()
        || ext.suspicious_unpacked_path
}

/// Pure, deterministic evaluator for browser extensions, permission creep diffs, and managed
/// browser policies (strictly gated by `domain_status.domain_joined`).
pub fn evaluate_extensions_and_policies(
    extensions: &[InstalledExtensionRecord],
    managed_policies: &[ManagedPolicyEntry],
    previous_baseline: Option<&ExtensionBaseline>,
    domain_status: &DomainJoinStatus,
    managed_browser_trusted: bool,
    out: &mut Vec<ExtensionAuditFinding>,
) {
    let mut known_hearth_ids: BTreeSet<String> = BTreeSet::new();
    known_hearth_ids.insert(OFFICIAL_HEARTH_GECKO_ID.to_string());
    for ext in extensions {
        if is_hearth_browser_shield(ext) {
            known_hearth_ids.insert(ext.id.to_ascii_lowercase());
        }
    }
    if let Some(prev_map) = previous_baseline {
        for ext in prev_map.extensions.values() {
            if is_hearth_browser_shield(ext) {
                known_hearth_ids.insert(ext.id.to_ascii_lowercase());
            }
        }
    }

    // 1. Managed browser policies ("Managed by your organization" / Forcelist / Blocklist)
    for pol in managed_policies {
        if pol.policy_key == "ExtensionInstallBlocklist" {
            let val_lower = pol.raw_value.trim().to_ascii_lowercase();
            let blocks_hearth = known_hearth_ids.contains(&val_lower)
                || (!domain_status.domain_joined && val_lower == "*");
            if blocks_hearth {
                out.push(ExtensionAuditFinding {
                    kind: ExtensionFindingKind::HearthShieldBlocklistedByPolicy,
                    severity: IncidentSeverity::Critical,
                    title: format!(
                        "A browser policy is blocking Hearth Browser Shield in {}",
                        pol.browser
                    ),
                    plain_summary: "An ExtensionInstallBlocklist policy entry blocks Tirion Hearth Browser Shield from running. Targeted malware uses browser blocklist policies to silently disable security extensions.".to_string(),
                    action: format!(
                        "Remove the unexpected ExtensionInstallBlocklist entry from {} and restart {}.",
                        pol.source_path, pol.browser
                    ),
                    technical_detail: format!(
                        "browser={} key={} path={} value={}",
                        pol.browser, pol.policy_key, pol.source_path, pol.raw_value
                    ),
                });
            }
            continue;
        }
        if !domain_status.domain_joined {
            // HARD GUARDRAIL: Home PCs NEVER get a casual "trust work policy" bypass.
            out.push(ExtensionAuditFinding {
                kind: ExtensionFindingKind::ManagedPolicyHijackHomePc,
                severity: IncidentSeverity::Critical,
                title: format!(
                    "Hidden organization policy is forcing a {} extension on your home computer",
                    pol.browser
                ),
                plain_summary: "Your computer is not joined to a workplace domain, yet a hidden enterprise browser policy is forcing an extension onto your browser. Browser hijackers and infostealers use this trick so you cannot click Remove.".to_string(),
                action: format!(
                    "Remove the unexpected policy entry ({}) from {} and restart {}.",
                    pol.policy_key, pol.source_path, pol.browser
                ),
                technical_detail: format!(
                    "browser={} key={} path={} value={} domain_joined=false",
                    pol.browser, pol.policy_key, pol.source_path, pol.raw_value
                ),
            });
        } else if !pol.official_store_url {
            out.push(ExtensionAuditFinding {
                kind: ExtensionFindingKind::ManagedPolicyUntrustedUrl,
                severity: IncidentSeverity::Critical,
                title: format!(
                    "{} policy is force-installing an extension from an unofficial server",
                    pol.browser
                ),
                plain_summary: "Even on a managed work computer, a browser policy is pointing to a non-standard update server instead of the official Chrome or Edge Web Store.".to_string(),
                action: "Confirm this extension URL with your IT helpdesk immediately before trusting it.".to_string(),
                technical_detail: format!(
                    "browser={} key={} path={} value={} official_store=false",
                    pol.browser, pol.policy_key, pol.source_path, pol.raw_value
                ),
            });
        } else if !managed_browser_trusted {
            out.push(ExtensionAuditFinding {
                kind: ExtensionFindingKind::ManagedPolicyOnDomainPc,
                severity: IncidentSeverity::Suspicious,
                title: format!(
                    "{} has an organization-managed extension policy",
                    pol.browser
                ),
                plain_summary: format!(
                    "This computer is enrolled in an organization domain ({}), and a browser policy installs an extension from the official store.",
                    domain_status.evidence
                ),
                action: "If this is your work computer and IT manages your browser, run `hearth-vault audit-extensions --trust-managed-policy` to acknowledge it.".to_string(),
                technical_detail: format!(
                    "browser={} key={} path={} value={} domain_joined=true",
                    pol.browser, pol.policy_key, pol.source_path, pol.raw_value
                ),
            });
        }
    }

    // 2. Installed extensions: impostor check, sleeper permission-creep diff, and red flags
    let mut current_keys: BTreeMap<String, &InstalledExtensionRecord> = BTreeMap::new();
    for ext in extensions {
        current_keys.insert(extension_key(ext), ext);
        if looks_like_hearth_impostor(ext) {
            out.push(ExtensionAuditFinding {
                kind: ExtensionFindingKind::HearthImpostorExtension,
                severity: IncidentSeverity::Critical,
                title: format!(
                    "Possible fake Tirion Hearth extension \"{}\" in {}",
                    ext.name, ext.browser
                ),
                plain_summary: "An extension claiming to be Tirion Hearth requests dangerous permissions or contains suspicious code. Real Hearth Browser Shield only needs storage and tabs permissions.".to_string(),
                action: format!(
                    "Remove \"{}\" from {} immediately and install Hearth Browser Shield only from https://tirion.tools/hearth.",
                    ext.name, ext.browser
                ),
                technical_detail: format!(
                    "browser={} id={} version={} high_risk_perms=[{}] flags=[{}]",
                    ext.browser,
                    ext.id,
                    ext.version,
                    high_risk_perm_set(ext).into_iter().collect::<Vec<_>>().join(","),
                    ext.script_red_flags.join(",")
                ),
            });
            continue;
        }
        if ext.suspicious_unpacked_path {
            out.push(ExtensionAuditFinding {
                kind: ExtensionFindingKind::UnpackedSideloadedExtension,
                severity: IncidentSeverity::Critical,
                title: format!(
                    "Sideloaded browser extension \"{}\" loaded from a temporary folder",
                    ext.name
                ),
                plain_summary: format!(
                    "The {} extension \"{}\" is running unpacked from {} rather than the official extension store. Info-stealers use sideloaded extensions to steal saved logins and session cookies.",
                    ext.browser, ext.name, ext.install_path
                ),
                action: format!(
                    "Open {} Extensions, turn off Developer Mode, and remove \"{}\".",
                    ext.browser, ext.name
                ),
                technical_detail: format!(
                    "browser={} id={} version={} path={}",
                    ext.browser, ext.id, ext.version, ext.install_path
                ),
            });
        }

        if !ext.script_red_flags.is_empty() {
            out.push(ExtensionAuditFinding {
                kind: ExtensionFindingKind::SuspiciousExtensionScript,
                severity: IncidentSeverity::Critical,
                title: format!(
                    "Browser extension \"{}\" contains suspicious cookie or remote-exfil code",
                    ext.name
                ),
                plain_summary: format!(
                    "Hearth's local audit found high-risk behavior inside \"{}\" ({}): {}. Compromised extensions often quietly add this code in an overnight update.",
                    ext.name,
                    ext.browser,
                    ext.script_red_flags.join(", ")
                ),
                action: format!(
                    "Remove \"{}\" from {} unless you explicitly recognize and trust why it needs that capability, then review active account sessions.",
                    ext.name, ext.browser
                ),
                technical_detail: format!(
                    "browser={} id={} version={} flags=[{}]",
                    ext.browser,
                    ext.id,
                    ext.version,
                    ext.script_red_flags.join(",")
                ),
            });
        }

        // Compare against HMAC-verified baseline for silent sleeper permission jumps
        if let Some(prev_map) = previous_baseline {
            if let Some(prev) = prev_map.extensions.get(&extension_key(ext)) {
                let prev_high = high_risk_perm_set(prev);
                let cur_high = high_risk_perm_set(ext);
                let newly_added: Vec<String> = cur_high.difference(&prev_high).cloned().collect();
                if !newly_added.is_empty() {
                    out.push(ExtensionAuditFinding {
                        kind: ExtensionFindingKind::SleeperPermissionCreep,
                        severity: IncidentSeverity::Critical,
                        title: format!(
                            "Browser extension \"{}\" silently gained sensitive permissions after updating",
                            ext.name
                        ),
                        plain_summary: format!(
                            "\"{}\" in {} updated from version {} to {} and newly requested sensitive access: {}. Attackers often buy popular extensions and quietly push an update to steal cookies or passwords.",
                            ext.name,
                            ext.browser,
                            prev.version,
                            ext.version,
                            newly_added.join(", ")
                        ),
                        action: format!(
                            "Open {} Extensions and disable or remove \"{}\" until you confirm this update is legitimate.",
                            ext.browser, ext.name
                        ),
                        technical_detail: format!(
                            "browser={} id={} old_ver={} new_ver={} added_perms=[{}]",
                            ext.browser,
                            ext.id,
                            prev.version,
                            ext.version,
                            newly_added.join(",")
                        ),
                    });
                }
            }
        }
    }

    // 3. Cross-watch Hearth Browser Shield itself against the HMAC-signed baseline:
    //    catch silent uninstallation, deletion, or same-version on-disk tampering.
    if let Some(prev_map) = previous_baseline {
        for (key, prev) in &prev_map.extensions {
            if !is_hearth_browser_shield(prev) {
                continue;
            }
            match current_keys.get(key) {
                None => {
                    out.push(ExtensionAuditFinding {
                        kind: ExtensionFindingKind::HearthShieldRemovedOrModified,
                        severity: IncidentSeverity::Critical,
                        title: format!(
                            "Hearth Browser Shield disappeared from {} ({})",
                            prev.browser, prev.profile
                        ),
                        plain_summary: "Hearth Browser Shield was installed previously but is no longer present in your browser profile. Targeted malware sometimes deletes security extensions from disk.".to_string(),
                        action: format!(
                            "Check {} Extensions. If you did not uninstall Hearth Browser Shield, reinstall it and run a full antivirus scan.",
                            prev.browser
                        ),
                        technical_detail: format!(
                            "browser={} profile={} id={} prev_version={}",
                            prev.browser, prev.profile, prev.id, prev.version
                        ),
                    });
                }
                Some(cur) => {
                    if cur.version == prev.version
                        && !prev.manifest_sha256.is_empty()
                        && !cur.manifest_sha256.is_empty()
                        && cur.manifest_sha256 != prev.manifest_sha256
                    {
                        out.push(ExtensionAuditFinding {
                            kind: ExtensionFindingKind::HearthShieldRemovedOrModified,
                            severity: IncidentSeverity::Critical,
                            title: format!(
                                "Hearth Browser Shield files were modified on disk in {}",
                                cur.browser
                            ),
                            plain_summary: "Hearth Browser Shield's manifest changed without a version update. Malware sometimes patches installed security extensions to neutralize them.".to_string(),
                            action: format!(
                                "Remove and reinstall Hearth Browser Shield in {} from the official store or signed release.",
                                cur.browser
                            ),
                            technical_detail: format!(
                                "browser={} id={} version={} prev_sha256={} cur_sha256={}",
                                cur.browser, cur.id, cur.version, prev.manifest_sha256, cur.manifest_sha256
                            ),
                        });
                    }
                }
            }
        }
    }
}

fn high_risk_perm_set(ext: &InstalledExtensionRecord) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for p in ext.permissions.iter().chain(ext.host_permissions.iter()) {
        let lower = p.trim().to_ascii_lowercase();
        if HIGH_RISK_PERMISSIONS.iter().any(|hp| lower == *hp) {
            set.insert(lower);
        }
    }
    set
}

/// Inspect a single extension JS buffer for sleeper exfiltration / debugger / obfuscated eval smells.
pub fn scan_extension_script_red_flags(js_source: &str) -> Vec<String> {
    let lower = js_source.to_ascii_lowercase();
    let mut flags = Vec::new();

    let accesses_cookies = lower.contains("chrome.cookies.getall")
        || lower.contains("browser.cookies.getall")
        || lower.contains("chrome.cookies.get(");
    let sends_outbound = lower.contains("fetch(")
        || lower.contains("xmlhttprequest")
        || lower.contains("new websocket(")
        || lower.contains("navigator.sendbeacon(");
    if accesses_cookies && sends_outbound {
        flags.push("reads_browser_cookies_and_sends_network_requests".to_string());
    }

    if lower.contains("chrome.debugger.attach") {
        flags.push("attaches_chrome_debugger_protocol".to_string());
    }

    let has_dynamic_exec = lower.contains("eval(") || lower.contains("new function(");
    let has_decode_obf = lower.contains("atob(") && lower.contains("fromcharcode");
    if has_dynamic_exec && has_decode_obf {
        flags.push("obfuscated_dynamic_code_execution".to_string());
    }

    for (needle, label) in [
        ("api.telegram.org/bot", "telegram_bot_exfil_endpoint"),
        ("discord.com/api/webhooks", "discord_webhook_exfil_endpoint"),
        (".surge.sh", "surge_sh_drop_domain"),
    ] {
        if lower.contains(needle) {
            flags.push(label.to_string());
        }
    }

    flags
}

/// Parse a Chromium `manifest.json` string (bounded, safe JSON) into an [`InstalledExtensionRecord`].
pub fn parse_chromium_manifest(
    browser: &str,
    profile: &str,
    ext_id: &str,
    version_dir: &str,
    install_path: &Path,
    manifest_json: &str,
    manifest_sha256: String,
    script_red_flags: Vec<String>,
) -> Option<InstalledExtensionRecord> {
    let val: serde_json::Value = serde_json::from_str(manifest_json).ok()?;
    let raw_name = val
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(ext_id)
        .trim();
    let name = if raw_name.starts_with("__MSG_") || raw_name.is_empty() {
        ext_id.to_string()
    } else {
        raw_name.chars().take(120).collect()
    };
    let version = val
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or(version_dir)
        .chars()
        .take(48)
        .collect();

    let permissions = extract_string_array(&val, "permissions");
    let mut host_permissions = extract_string_array(&val, "host_permissions");
    if let Some(scripts) = val.get("content_scripts").and_then(|v| v.as_array()) {
        for cs in scripts.iter().take(16) {
            for m in extract_string_array(cs, "matches") {
                if !host_permissions.contains(&m) {
                    host_permissions.push(m);
                }
            }
        }
    }

    let path_str = install_path.display().to_string();
    let suspicious_unpacked_path = is_suspicious_unpacked_path(&path_str);

    Some(InstalledExtensionRecord {
        browser: browser.to_string(),
        profile: profile.to_string(),
        id: ext_id.to_string(),
        name,
        version,
        permissions,
        host_permissions,
        install_path: path_str,
        suspicious_unpacked_path,
        script_red_flags,
        manifest_sha256,
    })
}

fn extract_string_array(val: &serde_json::Value, key: &str) -> Vec<String> {
    val.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .take(64)
                .filter_map(|x| x.as_str())
                .map(|s| s.chars().take(120).collect())
                .collect()
        })
        .unwrap_or_default()
}

fn is_suspicious_unpacked_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    (lower.contains("/tmp/")
        || lower.contains("\\temp\\")
        || lower.contains("/downloads/")
        || lower.contains("\\downloads\\")
        || lower.contains("/var/tmp/")
        || lower.contains("\\appdata\\local\\temp\\"))
        && !lower.contains("/extensions/")
        && !lower.contains("\\extensions\\")
}

/// Discover installed Chrome/Brave/Edge/Chromium & Firefox extensions locally on disk.
pub fn discover_installed_extensions() -> Vec<InstalledExtensionRecord> {
    let mut out = Vec::new();
    let Some(home) = user_home_dir() else {
        return out;
    };

    let chromium_roots = chromium_profile_roots(&home);
    for (browser, root) in chromium_roots {
        if !root.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for prof_entry in entries.flatten().take(16) {
            let prof_path = prof_entry.path();
            if !prof_path.is_dir() {
                continue;
            }
            let prof_name = prof_entry.file_name().to_string_lossy().to_string();
            if prof_name != "Default" && !prof_name.starts_with("Profile ") {
                continue;
            }
            let ext_root = prof_path.join("Extensions");
            if !ext_root.is_dir() {
                continue;
            }
            scan_chromium_extensions_dir(browser, &prof_name, &ext_root, &mut out);
        }
    }

    // Also audit Firefox `extensions.json` in user profiles
    scan_firefox_profiles(&home, &mut out);
    out
}

fn scan_chromium_extensions_dir(
    browser: &str,
    profile: &str,
    ext_root: &Path,
    out: &mut Vec<InstalledExtensionRecord>,
) {
    let Ok(ids) = fs::read_dir(ext_root) else {
        return;
    };
    for id_entry in ids.flatten().take(MAX_EXTENSIONS_PER_PROFILE) {
        let id_path = id_entry.path();
        if fs::symlink_metadata(&id_path)
            .map(|m| m.file_type().is_symlink() || !m.is_dir())
            .unwrap_or(true)
        {
            continue;
        }
        let ext_id = id_entry.file_name().to_string_lossy().to_string();
        if ext_id == "Temp" {
            continue;
        }
        // Pick the lexicographically newest version directory inside `<ext_id>/`
        let Ok(vers) = fs::read_dir(&id_path) else {
            continue;
        };
        let mut ver_dirs: Vec<PathBuf> = vers
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                fs::symlink_metadata(p)
                    .map(|m| !m.file_type().is_symlink() && m.is_dir())
                    .unwrap_or(false)
            })
            .collect();
        ver_dirs.sort();
        let Some(latest_dir) = ver_dirs.pop() else {
            continue;
        };
        let ver_name = latest_dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let manifest_path = latest_dir.join("manifest.json");
        let Some(manifest_str) = read_regular_file_capped(&manifest_path, MAX_MANIFEST_BYTES) else {
            continue;
        };
        let sha = sha256_file_hex(&manifest_path).unwrap_or_default();
        let script_flags = scan_extension_dir_scripts(&latest_dir, &manifest_str);
        if let Some(rec) = parse_chromium_manifest(
            browser,
            profile,
            &ext_id,
            &ver_name,
            &latest_dir,
            &manifest_str,
            sha,
            script_flags,
        ) {
            out.push(rec);
        }
    }
}

fn scan_extension_dir_scripts(ext_dir: &Path, manifest_json: &str) -> Vec<String> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(manifest_json) else {
        return Vec::new();
    };
    let mut script_rel_paths = Vec::new();
    if let Some(sw) = val
        .get("background")
        .and_then(|b| b.get("service_worker"))
        .and_then(|s| s.as_str())
    {
        script_rel_paths.push(sw.to_string());
    }
    if let Some(arr) = val
        .get("background")
        .and_then(|b| b.get("scripts"))
        .and_then(|a| a.as_array())
    {
        for s in arr.iter().take(4).filter_map(|v| v.as_str()) {
            script_rel_paths.push(s.to_string());
        }
    }
    if let Some(cs_arr) = val.get("content_scripts").and_then(|v| v.as_array()) {
        for cs in cs_arr.iter().take(4) {
            for s in extract_string_array(cs, "js").into_iter().take(2) {
                script_rel_paths.push(s);
            }
        }
    }

    let mut flags = Vec::new();
    for rel in script_rel_paths.into_iter().take(6) {
        if rel.contains("..") || Path::new(&rel).is_absolute() {
            continue;
        }
        let full = ext_dir.join(&rel);
        if let Some(code) = read_regular_file_capped(&full, MAX_SCRIPT_SCAN_BYTES) {
            for f in scan_extension_script_red_flags(&code) {
                if !flags.contains(&f) {
                    flags.push(f);
                }
            }
        }
    }
    flags
}

fn scan_firefox_profiles(home: &Path, out: &mut Vec<InstalledExtensionRecord>) {
    let ff_roots = firefox_profile_roots(home);
    for root in ff_roots {
        if !root.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for prof in entries.flatten().take(16) {
            let ppath = prof.path();
            if !ppath.is_dir() {
                continue;
            }
            let ext_json = ppath.join("extensions.json");
            let Some(raw) = read_regular_file_capped(&ext_json, 512 * 1024) else {
                continue;
            };
            let Ok(doc) = serde_json::from_str::<serde_json::Value>(&raw) else {
                continue;
            };
            let Some(addons) = doc.get("addons").and_then(|a| a.as_array()) else {
                continue;
            };
            let prof_name = prof.file_name().to_string_lossy().to_string();
            for addon in addons.iter().take(MAX_EXTENSIONS_PER_PROFILE) {
                if addon.get("type").and_then(|v| v.as_str()) != Some("extension") {
                    continue;
                }
                if addon.get("location").and_then(|v| v.as_str()) == Some("app-builtin") {
                    continue;
                }
                let id = addon
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let name = addon
                    .get("defaultLocale")
                    .and_then(|l| l.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(&id)
                    .chars()
                    .take(120)
                    .collect();
                let version = addon
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("0")
                    .chars()
                    .take(48)
                    .collect();
                let perms_obj = addon.get("userPermissions");
                let permissions = perms_obj
                    .map(|p| extract_string_array(p, "permissions"))
                    .unwrap_or_default();
                let host_permissions = perms_obj
                    .map(|p| extract_string_array(p, "origins"))
                    .unwrap_or_default();
                let install_path = addon
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let suspicious_unpacked_path = is_suspicious_unpacked_path(&install_path);
                out.push(InstalledExtensionRecord {
                    browser: "Firefox".to_string(),
                    profile: prof_name.clone(),
                    id,
                    name,
                    version,
                    permissions,
                    host_permissions,
                    install_path,
                    suspicious_unpacked_path,
                    script_red_flags: Vec::new(),
                    manifest_sha256: String::new(),
                });
            }
        }
    }
}

/// Discover OS-level managed browser policies (`ExtensionInstallForcelist`, `ExtensionInstallSources`).
pub fn discover_managed_browser_policies() -> Vec<ManagedPolicyEntry> {
    let mut out = Vec::new();

    #[cfg(target_os = "linux")]
    {
        let policy_dirs: &[(&str, &str)] = &[
            ("Google Chrome", "/etc/opt/chrome/policies/managed"),
            ("Chromium", "/etc/chromium/policies/managed"),
            ("Chromium", "/etc/chromium-browser/policies/managed"),
            ("Brave", "/etc/brave/policies/managed"),
            ("Microsoft Edge", "/etc/opt/edge/policies/managed"),
        ];
        for (browser, dir) in policy_dirs {
            let p = Path::new(dir);
            if !p.is_dir() {
                continue;
            }
            let Ok(entries) = fs::read_dir(p) else {
                continue;
            };
            for f in entries.flatten().take(32) {
                let fp = f.path();
                if fp.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                if let Some(raw) = read_regular_file_capped(&fp, MAX_MANIFEST_BYTES) {
                    parse_managed_policy_json(browser, &fp.display().to_string(), &raw, &mut out);
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let reg_paths: &[(&str, &str, &str)] = &[
            ("Google Chrome", "ExtensionInstallForcelist", r"HKLM\Software\Policies\Google\Chrome\ExtensionInstallForcelist"),
            ("Google Chrome", "ExtensionInstallForcelist", r"HKCU\Software\Policies\Google\Chrome\ExtensionInstallForcelist"),
            ("Google Chrome", "ExtensionInstallBlocklist", r"HKLM\Software\Policies\Google\Chrome\ExtensionInstallBlocklist"),
            ("Google Chrome", "ExtensionInstallBlocklist", r"HKCU\Software\Policies\Google\Chrome\ExtensionInstallBlocklist"),
            ("Microsoft Edge", "ExtensionInstallForcelist", r"HKLM\Software\Policies\Microsoft\Edge\ExtensionInstallForcelist"),
            ("Microsoft Edge", "ExtensionInstallForcelist", r"HKCU\Software\Policies\Microsoft\Edge\ExtensionInstallForcelist"),
            ("Microsoft Edge", "ExtensionInstallBlocklist", r"HKLM\Software\Policies\Microsoft\Edge\ExtensionInstallBlocklist"),
            ("Microsoft Edge", "ExtensionInstallBlocklist", r"HKCU\Software\Policies\Microsoft\Edge\ExtensionInstallBlocklist"),
            ("Brave", "ExtensionInstallForcelist", r"HKLM\Software\Policies\BraveSoftware\Brave\ExtensionInstallForcelist"),
            ("Brave", "ExtensionInstallForcelist", r"HKCU\Software\Policies\BraveSoftware\Brave\ExtensionInstallForcelist"),
            ("Brave", "ExtensionInstallBlocklist", r"HKLM\Software\Policies\BraveSoftware\Brave\ExtensionInstallBlocklist"),
            ("Brave", "ExtensionInstallBlocklist", r"HKCU\Software\Policies\BraveSoftware\Brave\ExtensionInstallBlocklist"),
        ];
        for (browser, policy_key, key) in reg_paths {
            if let Ok(output) = Command::new("reg").args(["query", key]).output() {
                if output.status.success() {
                    let text = String::from_utf8_lossy(&output.stdout);
                    for line in text.lines() {
                        if line.contains("REG_SZ") {
                            let val = line
                                .split("REG_SZ")
                                .nth(1)
                                .unwrap_or("")
                                .trim()
                                .to_string();
                            if !val.is_empty() {
                                out.push(ManagedPolicyEntry {
                                    browser: (*browser).to_string(),
                                    source_path: (*key).to_string(),
                                    policy_key: (*policy_key).to_string(),
                                    official_store_url: *policy_key == "ExtensionInstallForcelist"
                                        && is_official_extension_update_url(&val),
                                    raw_value: val,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let plist_paths: &[(&str, &str)] = &[
            ("Google Chrome", "/Library/Managed Preferences/com.google.Chrome.plist"),
            ("Brave", "/Library/Managed Preferences/com.brave.Browser.plist"),
            ("Microsoft Edge", "/Library/Managed Preferences/com.microsoft.Edge.plist"),
        ];
        for (browser, p) in plist_paths {
            if let Some(raw) = read_regular_file_capped(Path::new(p), MAX_MANIFEST_BYTES) {
                if raw.contains("ExtensionInstallForcelist") {
                    out.push(ManagedPolicyEntry {
                        browser: (*browser).to_string(),
                        source_path: (*p).to_string(),
                        policy_key: "ExtensionInstallForcelist".to_string(),
                        official_store_url: is_official_extension_update_url(&raw),
                        raw_value: "ExtensionInstallForcelist (managed plist)".to_string(),
                    });
                }
                if raw.contains("ExtensionInstallBlocklist") {
                    out.push(ManagedPolicyEntry {
                        browser: (*browser).to_string(),
                        source_path: (*p).to_string(),
                        policy_key: "ExtensionInstallBlocklist".to_string(),
                        official_store_url: false,
                        raw_value: "*".to_string(),
                    });
                }
            }
        }
    }

    out
}

/// Parse a Chromium JSON managed policy file for `ExtensionInstallForcelist`,
/// `ExtensionInstallSources`, and `ExtensionInstallBlocklist`.
pub fn parse_managed_policy_json(
    browser: &str,
    source_path: &str,
    raw_json: &str,
    out: &mut Vec<ManagedPolicyEntry>,
) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return;
    };
    for key in [
        "ExtensionInstallForcelist",
        "ExtensionInstallSources",
        "ExtensionInstallBlocklist",
    ] {
        if let Some(arr) = val.get(key).and_then(|v| v.as_array()) {
            for item in arr.iter().take(64).filter_map(|x| x.as_str()) {
                out.push(ManagedPolicyEntry {
                    browser: browser.to_string(),
                    source_path: source_path.to_string(),
                    policy_key: key.to_string(),
                    official_store_url: key == "ExtensionInstallForcelist"
                        && is_official_extension_update_url(item),
                    raw_value: item.chars().take(200).collect(),
                });
            }
        }
    }
}

/// Return `true` only when a force-install entry points to the official Chrome or Edge store URL
/// (or uses a bare 32-char extension ID with no custom update URL).
pub fn is_official_extension_update_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if let Some((_, url_part)) = trimmed.split_once(';') {
        let u = url_part.trim().to_ascii_lowercase();
        return u.starts_with("https://clients2.google.com/service/update2/crx")
            || u.starts_with("https://edge.microsoft.com/extensionwebstorebase/v1/crx");
    }
    trimmed.len() == 32 && trimmed.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

fn chromium_profile_roots(home: &Path) -> Vec<(&'static str, PathBuf)> {
    #[cfg(target_os = "linux")]
    {
        vec![
            ("Google Chrome", home.join(".config/google-chrome")),
            ("Brave", home.join(".config/BraveSoftware/Brave-Browser")),
            ("Microsoft Edge", home.join(".config/microsoft-edge")),
            ("Chromium", home.join(".config/chromium")),
        ]
    }
    #[cfg(target_os = "macos")]
    {
        vec![
            ("Google Chrome", home.join("Library/Application Support/Google/Chrome")),
            ("Brave", home.join("Library/Application Support/BraveSoftware/Brave-Browser")),
            ("Microsoft Edge", home.join("Library/Application Support/Microsoft Edge")),
            ("Chromium", home.join("Library/Application Support/Chromium")),
        ]
    }
    #[cfg(target_os = "windows")]
    {
        let local = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData/Local"));
        vec![
            ("Google Chrome", local.join("Google/Chrome/User Data")),
            ("Brave", local.join("BraveSoftware/Brave-Browser/User Data")),
            ("Microsoft Edge", local.join("Microsoft/Edge/User Data")),
            ("Chromium", local.join("Chromium/User Data")),
        ]
    }
}

fn firefox_profile_roots(home: &Path) -> Vec<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        vec![
            home.join(".mozilla/firefox"),
            home.join("snap/firefox/common/.mozilla/firefox"),
        ]
    }
    #[cfg(target_os = "macos")]
    {
        vec![home.join("Library/Application Support/Firefox/Profiles")]
    }
    #[cfg(target_os = "windows")]
    {
        let appdata = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData/Roaming"));
        vec![appdata.join("Mozilla/Firefox/Profiles")]
    }
}

fn user_home_dir() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf())
}

#[cfg(target_os = "linux")]
fn is_real_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.is_file() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Read a regular (non-symlink) UTF-8 file strictly capped at `max_bytes`.
pub(crate) fn read_regular_file_capped(path: &Path, max_bytes: usize) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return None;
    }
    let mut f = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    (&mut f).take(max_bytes as u64).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}
