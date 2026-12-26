//! `hearth-vault` — Silent post-execution infostealer containment & process-attributed
//! endpoint egress guard (no router access, no custom Windows kernel driver, zero firewall popups).
//!
//! Architecture:
//! - [`canary`]: Plants realistic, non-destructive decoy browser/AWS/SSH/wallet canary files
//!   that zero legitimate apps ever touch (~0% FP tripwire).
//! - [`vault_paths`]: Auto-discovers real Chromium/Firefox/SSH/AWS/Kube credential stores.
//! - [`allowlist`]: Canonical executable path verification + hard anti-brick system guardrails.
//! - [`egress`]: Cross-platform process-attributed live outbound socket observer (Linux `procfs`,
//!   Windows `GetExtendedTcpTable`).
//! - [`correlate`]: Behavioral infostealer kill-switch rules (`CanaryHit`, `VaultThenEgress`,
//!   `StealerDropChannel`, `TempDirRawEgress`) with honest post-breach recovery playbooks.
//! - [`contain`]: Safe process freeze (`monitor` dry-run vs `enforce` active freeze) with
//!   hard protection against ever freezing OS/desktop/browser processes.

pub mod allowlist;
pub mod browser_integrity;
pub mod canary;
pub mod contain;
pub mod correlate;
pub mod egress;
pub mod extensions;
pub mod persistence;
pub mod vault_paths;

pub use allowlist::{OriginRisk, ProcessClass, ProcessIdentity, classify_process, is_anti_brick_protected};
pub use browser_integrity::{
    BrowserIntegrityAlert, BrowserIntegrityRule, assess_browser_lineage_and_flags,
    assess_browser_modules, is_browser_process_name, list_process_module_paths,
};
pub use canary::{CanaryFile, CanaryKind, CanarySet, plant_default_canaries, plant_canaries_in};
pub use contain::{
    ContainmentAction, ContainmentMode, ContainmentOutcome, contain_process, enforce_rmm_policy,
    record_rmm_incident,
};
pub use correlate::{
    CorrelationEngine, ExposureLevel, IncidentSeverity, RecoveryStep, VaultAlert, VaultEvent,
    VaultEventKind, VaultRuleId, build_recovery_playbook,
};
pub use egress::{OutboundConnection, list_outbound_connections};
pub use extensions::{
    DomainJoinStatus, ExtensionAuditFinding, ExtensionAuditReport, ExtensionBaseline,
    ExtensionFindingKind, InstalledExtensionRecord, ManagedPolicyEntry,
    discover_installed_extensions, discover_managed_browser_policies,
    evaluate_extensions_and_policies, is_hearth_browser_shield, is_machine_domain_joined,
    parse_managed_policy_json, run_extension_audit,
};
pub use persistence::{
    PersistenceAuditReport, PersistenceBaseline, PersistenceEntry, PersistenceFinding,
    PersistenceFindingKind, discover_persistence_entries, evaluate_persistence_entries,
    inspect_persistence_command, is_hearth_autostart_entry, run_persistence_audit,
};
pub use vault_paths::{VaultTarget, VaultTargetKind, discover_real_vault_paths};
