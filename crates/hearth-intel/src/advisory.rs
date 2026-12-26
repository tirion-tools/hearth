//! Signed consumer advisory feed (`hearth-advisories-v1.json` + Ed25519 `.sig`) and
//! pre-emptive zero-day posture matcher for local PCs, phones, routers, cameras, and IoT.
//!
//! Pure Rust (`#![forbid(unsafe_code)]`), zero network calls, zero device telemetry.

use std::io::Read;

use ed25519_dalek::{Signature, SigningKey, VerifyingKey, ed25519::signature::Signer};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use version_compare::{Cmp, compare};

/// Domain-separation prefix for Ed25519 signatures over `hearth-advisories-v1.json`.
pub const ADVISORY_SIGNATURE_DOMAIN: &[u8] = b"tirion-advisories-v1\n";
/// Hard cap on decompressed advisory JSON size (4 MiB).
pub const MAX_ADVISORY_BYTES: usize = 4 * 1024 * 1024;

/// How urgently a non-technical user should act on a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryUrgency {
    Info,
    Recommended,
    Urgent,
}

/// Software installed on the local computer (browser, archive tool, media player, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledSoftware {
    pub name: String,
    pub version: String,
}

/// Service banner observed locally on the gateway router or home LAN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedService {
    pub port: u16,
    pub protocol: String,
    /// Canonical lowercase product name: `"dropbear"`, `"openssh"`, `"dnsmasq"`,
    /// `"miniupnpd"`, `"boa"`, `"goahead"`, `"rompager"`, `"telnet"`, `"rtsp"`, `"http"`.
    pub product: String,
    pub version: Option<String>,
    pub raw_banner: String,
    #[serde(default)]
    pub unauthenticated: bool,
}

/// Read-only UPnP IGD port mapping discovered on the home router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpnpPortForward {
    pub external_port: u16,
    pub internal_port: u16,
    pub protocol: String,
    pub internal_client: String,
    pub description: String,
}

/// Local device fingerprint produced by `hearth-radar` (stays 100% on the user's machine).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceFingerprint {
    pub id: String,
    pub label: String,
    pub ip: Option<String>,
    pub mac_vendor: Option<String>,
    pub is_gateway: bool,
    pub is_local_host: bool,
    pub os_family: Option<String>,
    pub os_version: Option<String>,
    pub model: Option<String>,
    #[serde(default)]
    pub firmware_version: Option<String>,
    /// Estimated firmware/software build year from HTTP `Last-Modified`, HTML copyright, or TLS cert.
    #[serde(default)]
    pub firmware_build_year: Option<u16>,
    /// Embedded Linux kernel version observed in UPnP/SSDP or HTTP banners (e.g. `"2.6.36"`).
    #[serde(default)]
    pub kernel_version: Option<String>,
    /// Legacy cryptographic, protocol, or Wi-Fi security fossil tags (`"tls_1_0"`, `"cert_sha1"`,
    /// `"cert_rsa_1024"`, `"ssh_legacy_kex_only"`, `"smbv1"`, `"tr069"`, `"ftp"`, `"http_only_admin"`,
    /// `"wifi_wep"`, `"wifi_wpa1"`, `"wifi_open"`).
    #[serde(default)]
    pub legacy_signals: Vec<String>,
    #[serde(default)]
    pub installed_apps: Vec<InstalledSoftware>,
    #[serde(default)]
    pub services: Vec<ObservedService>,
    #[serde(default)]
    pub upnp_forwarded_ports: Vec<UpnpPortForward>,
}

/// Rule specifying which local device or service an advisory applies to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AdvisoryMatch {
    /// Matches a locally observed network service banner (e.g., `dropbear` `< 2026.95`,
    /// `openssh` `< 9.8`, `dnsmasq` `< 2.83`, or any version of `boa` when `affected_below` is `None`).
    ServiceBanner {
        product: String,
        #[serde(default)]
        affected_below: Option<String>,
    },
    /// Matches an OS family (`ios`, `ipados`, `macos`, `windows`, `ubuntu`, `openwrt`, `synology`)
    /// running below `affected_below`.
    OsVersion {
        os_family: String,
        affected_below: String,
    },
    /// Matches an installed consumer app/browser (`chrome`, `edge`, `firefox`, `brave`, `7zip`, `vlc`)
    /// running below `affected_below`.
    AppVersion {
        app: String,
        affected_below: String,
    },
    /// Matches a router / NAS / camera / baby monitor vendor + model substring.
    DeviceModel {
        vendor_contains: String,
        #[serde(default)]
        model_contains: Option<String>,
        #[serde(default)]
        affected_firmware_below: Option<String>,
        /// Optional OS families to skip (for example `["openwrt"]` when a user already replaced
        /// compromised stock firmware with clean official OpenWrt).
        #[serde(default)]
        exclude_os_families: Vec<String>,
    },
}

/// One plain-English consumer advisory entry inside `hearth-advisories-v1.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryEntry {
    pub id: String,
    #[serde(default)]
    pub cve: Option<String>,
    pub urgency: AdvisoryUrgency,
    #[serde(default)]
    pub actively_exploited: bool,
    pub matcher: AdvisoryMatch,
    pub title: String,
    pub plain_summary: String,
    pub steps: Vec<String>,
    #[serde(default)]
    pub unpatchable_workaround: Option<String>,
    #[serde(default)]
    pub source_url: Option<String>,
}

/// Signed static consumer advisory feed (`hearth-advisories-v1.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryFeed {
    pub schema_version: u32,
    pub created_unix: u64,
    pub advisories: Vec<AdvisoryEntry>,
}

/// Errors returned while verifying or parsing an [`AdvisoryFeed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvisoryError {
    InvalidPublicKey,
    InvalidSignature,
    DecompressionFailed,
    TooLarge,
    InvalidJson(String),
    UnsupportedSchema(u32),
    RollbackDetected {
        found_unix: u64,
        min_required_unix: u64,
    },
}

impl std::fmt::Display for AdvisoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPublicKey => write!(f, "invalid Ed25519 verifying key"),
            Self::InvalidSignature => write!(f, "advisory feed Ed25519 signature invalid"),
            Self::DecompressionFailed => write!(f, "advisory feed gzip decompression failed"),
            Self::TooLarge => write!(f, "advisory feed exceeds size limit"),
            Self::InvalidJson(e) => write!(f, "invalid advisory feed JSON: {e}"),
            Self::UnsupportedSchema(v) => write!(f, "unsupported advisory schema_version {v}"),
            Self::RollbackDetected {
                found_unix,
                min_required_unix,
            } => write!(
                f,
                "advisory feed rollback rejected ({found_unix} < {min_required_unix})"
            ),
        }
    }
}

impl std::error::Error for AdvisoryError {}

impl AdvisoryFeed {
    /// Strictly verify RFC 8032 Ed25519 signature over `ADVISORY_SIGNATURE_DOMAIN || raw_json`,
    /// enforce monotonic `created_unix >= min_created_unix`, and parse the feed.
    pub fn verify_and_load(
        raw_or_gzip: &[u8],
        signature_64: &[u8; 64],
        pubkey_32: &[u8; 32],
        min_created_unix: u64,
    ) -> Result<Self, AdvisoryError> {
        let raw = maybe_gunzip(raw_or_gzip)?;
        verify_advisory_signature(&raw, signature_64, pubkey_32)?;
        let feed = Self::parse_raw(&raw)?;
        if feed.created_unix < min_created_unix {
            return Err(AdvisoryError::RollbackDetected {
                found_unix: feed.created_unix,
                min_required_unix: min_created_unix,
            });
        }
        Ok(feed)
    }

    /// Parse a local trusted/test advisory JSON buffer without checking a signature.
    pub fn load_unsigned(raw_or_gzip: &[u8]) -> Result<Self, AdvisoryError> {
        let raw = maybe_gunzip(raw_or_gzip)?;
        Self::parse_raw(&raw)
    }

    fn parse_raw(raw: &[u8]) -> Result<Self, AdvisoryError> {
        let feed: Self =
            serde_json::from_slice(raw).map_err(|e| AdvisoryError::InvalidJson(e.to_string()))?;
        if feed.schema_version != 1 {
            return Err(AdvisoryError::UnsupportedSchema(feed.schema_version));
        }
        Ok(feed)
    }
}

/// Sign raw advisory JSON bytes with domain separation (`ADVISORY_SIGNATURE_DOMAIN || raw`).
pub fn sign_advisory_raw(raw: &[u8], signing_key: &SigningKey) -> [u8; 64] {
    let mut msg = Vec::with_capacity(ADVISORY_SIGNATURE_DOMAIN.len() + raw.len());
    msg.extend_from_slice(ADVISORY_SIGNATURE_DOMAIN);
    msg.extend_from_slice(raw);
    signing_key.sign(&msg).to_bytes()
}

/// Strictly verify an RFC 8032 Ed25519 signature over `ADVISORY_SIGNATURE_DOMAIN || raw`.
pub fn verify_advisory_signature(
    raw: &[u8],
    signature_64: &[u8; 64],
    pubkey_32: &[u8; 32],
) -> Result<(), AdvisoryError> {
    let vk = VerifyingKey::from_bytes(pubkey_32).map_err(|_| AdvisoryError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(signature_64);
    let mut msg = Vec::with_capacity(ADVISORY_SIGNATURE_DOMAIN.len() + raw.len());
    msg.extend_from_slice(ADVISORY_SIGNATURE_DOMAIN);
    msg.extend_from_slice(raw);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| AdvisoryError::InvalidSignature)
}

/// Actionable plain-English finding generated for one discovered home device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadarFinding {
    pub advisory_id: String,
    pub cve: Option<String>,
    pub urgency: AdvisoryUrgency,
    pub actively_exploited: bool,
    pub device_id: String,
    pub device_label: String,
    pub title: String,
    pub plain_summary: String,
    pub steps: Vec<String>,
    pub unpatchable_workaround: Option<String>,
    pub technical_detail: String,
    pub source_url: Option<String>,
    /// Automatic official OpenWrt firmware selector & flashing how-to when the affected router
    /// hardware is confirmed OpenWrt-compatible.
    #[serde(default)]
    pub openwrt_upgrade: Option<crate::openwrt::OpenWrtUpgradeGuide>,
}

/// Match discovered home devices against BOTH pre-emptive zero-day posture rules (zero CVE needed)
/// AND the signed [`AdvisoryFeed`], returning findings sorted highest-urgency first.
pub fn evaluate_devices(devices: &[DeviceFingerprint], feed: &AdvisoryFeed) -> Vec<RadarFinding> {
    let mut out = Vec::new();
    let reference_year = (1970 + feed.created_unix / 31_557_600).max(2026) as u16;
    let primary_gw_openwrt = devices
        .iter()
        .find(|d| d.is_gateway)
        .and_then(crate::openwrt::lookup_openwrt_upgrade);

    for dev in devices {
        let start_idx = out.len();

        // 1. Pre-emptive zero-day & fossil-age posture checks (catches exposed or abandoned devices
        //    even when no CVE entry exists for that specific model)
        evaluate_device_posture(dev, reference_year, &mut out);

        // 2. Signed advisory feed matching
        for adv in &feed.advisories {
            if let Some(detail) = matches_advisory(dev, &adv.matcher) {
                out.push(RadarFinding {
                    advisory_id: adv.id.clone(),
                    cve: adv.cve.clone(),
                    urgency: adv.urgency,
                    actively_exploited: adv.actively_exploited,
                    device_id: dev.id.clone(),
                    device_label: dev.label.clone(),
                    title: adv.title.clone(),
                    plain_summary: adv.plain_summary.clone(),
                    steps: adv.steps.clone(),
                    unpatchable_workaround: adv.unpatchable_workaround.clone(),
                    technical_detail: detail,
                    source_url: adv.source_url.clone(),
                    openwrt_upgrade: None,
                });
            }
        }

        // 3. Automatically attach official OpenWrt firmware + flashing how-to links whenever
        //    an affected router (or a local Wi-Fi security alert's gateway) is OpenWrt-compatible.
        let dev_openwrt = if dev.is_gateway {
            crate::openwrt::lookup_openwrt_upgrade(dev)
        } else {
            None
        };
        for finding in &mut out[start_idx..] {
            let guide = if dev.is_gateway {
                dev_openwrt.clone()
            } else if finding.advisory_id == "HRT-POSTURE-WIFI-SECURITY" {
                primary_gw_openwrt.clone()
            } else {
                None
            };
            if let Some(owrt) = guide {
                let mut tip = format!(
                    "Good news: your {} supports {} firmware for extended security updates. Firmware database/download: {} | Model How-To guide: {} | Beginner flashing guide: {}",
                    owrt.matched_device,
                    owrt.firmware_project,
                    owrt.firmware_selector_url,
                    owrt.device_howto_url,
                    owrt.quick_start_url
                );
                if let Some(warn) = &owrt.revision_warning {
                    tip.push_str(&format!(" ({warn})"));
                }
                finding.unpatchable_workaround = Some(tip);
                finding.openwrt_upgrade = Some(owrt);
            }
        }
    }

    // Highest urgency & actively-exploited first, stable tie-break by advisory_id.
    out.sort_by(|a, b| {
        b.urgency
            .cmp(&a.urgency)
            .then_with(|| b.actively_exploited.cmp(&a.actively_exploited))
            .then_with(|| a.advisory_id.cmp(&b.advisory_id))
    });
    out
}

/// Plain-English OpenWrt longevity recommendation shown when replacing an abandoned or backdoored router.
const OPENWRT_REPLACEMENT_TIP: &str = "When replacing a router, look for an OpenWrt-compatible router or one that ships pre-flashed with OpenWrt (such as OpenWrt One or GL.iNet models). Many consumer router brands stop releasing security updates after 1 to 2 years, while OpenWrt keeps providing security updates for many years.";

/// Pre-emptive zero-day hygiene & fossil-age checks that require NO CVE to protect a home user.
fn evaluate_device_posture(
    dev: &DeviceFingerprint,
    reference_year: u16,
    out: &mut Vec<RadarFinding>,
) {
    // P1: Telnet open on any router, camera, or home gadget
    if let Some(svc) = dev
        .services
        .iter()
        .find(|s| s.product.eq_ignore_ascii_case("telnet") || s.port == 23)
    {
        out.push(RadarFinding {
            advisory_id: "HRT-POSTURE-TELNET".to_string(),
            cve: None,
            urgency: AdvisoryUrgency::Urgent,
            actively_exploited: true,
            device_id: dev.id.clone(),
            device_label: dev.label.clone(),
            title: format!("{} has an unsafe old remote-login service (Telnet) turned on", dev.label),
            plain_summary: "Telnet sends passwords without encryption and is one of the top ways automated internet botnets take over home routers and cameras.".to_string(),
            steps: vec![
                "Open the device's settings page and disable Telnet / remote administration.".to_string(),
                "Install the latest firmware update from the manufacturer.".to_string(),
            ],
            unpatchable_workaround: Some(
                "If this gadget has no setting to turn off Telnet, move it to your Guest Wi-Fi network or replace it.".to_string(),
            ),
            technical_detail: format!(
                "ip={} port={} banner={}",
                dev.ip.as_deref().unwrap_or("unknown"),
                svc.port,
                svc.raw_banner
            ),
            source_url: None,
            openwrt_upgrade: None,
        });
    }

    // P2: SSH open on the home router (pre-empts Dropbear / OpenSSH router zero-days!)
    if dev.is_gateway {
        if let Some(svc) = dev
            .services
            .iter()
            .find(|s| s.port == 22 || s.product == "dropbear" || s.product == "openssh")
        {
            out.push(RadarFinding {
                advisory_id: "HRT-POSTURE-ROUTER-SSH".to_string(),
                cve: None,
                urgency: AdvisoryUrgency::Recommended,
                actively_exploited: false,
                device_id: dev.id.clone(),
                device_label: dev.label.clone(),
                title: format!("{} has remote command-line access (SSH) turned on", dev.label),
                plain_summary: "Most people never need SSH enabled on their home router. Turning it off protects your router from future SSH security bugs automatically.".to_string(),
                steps: vec![
                    format!(
                        "Open your router settings page (usually http://{}) and sign in.",
                        dev.ip.as_deref().unwrap_or("192.168.1.1")
                    ),
                    "Look under Administration / System and turn off SSH access (especially WAN/internet SSH).".to_string(),
                ],
                unpatchable_workaround: None,
                technical_detail: format!(
                    "gateway_ip={} port={} product={} version={} banner={}",
                    dev.ip.as_deref().unwrap_or("unknown"),
                    svc.port,
                    svc.product,
                    svc.version.as_deref().unwrap_or("unknown"),
                    svc.raw_banner
                ),
                source_url: None,
                openwrt_upgrade: None,
            });
        }
    }

    // P3: Risky UPnP port forwards exposing internal services to the public internet
    const RISKY_PORTS: &[u16] = &[22, 23, 80, 445, 554, 3389, 5900, 8080, 8443];
    for pf in &dev.upnp_forwarded_ports {
        if RISKY_PORTS.contains(&pf.external_port) || RISKY_PORTS.contains(&pf.internal_port) {
            out.push(RadarFinding {
                advisory_id: format!("HRT-POSTURE-UPNP-{}", pf.external_port),
                cve: None,
                urgency: AdvisoryUrgency::Urgent,
                actively_exploited: false,
                device_id: dev.id.clone(),
                device_label: dev.label.clone(),
                title: format!(
                    "Your router is exposing port {} to the public internet automatically",
                    pf.external_port
                ),
                plain_summary: format!(
                    "An automatic router rule (UPnP) opened external port {} directly to {} inside your home.",
                    pf.external_port, pf.internal_client
                ),
                steps: vec![
                    format!(
                        "Open your router settings page (http://{}).",
                        dev.ip.as_deref().unwrap_or("192.168.1.1")
                    ),
                    "Turn off UPnP (Universal Plug and Play) unless a specific app requires it, and delete unknown port forwards.".to_string(),
                ],
                unpatchable_workaround: None,
                technical_detail: format!(
                    "upnp_forward={} {}:{} -> {}:{} desc={}",
                    pf.protocol,
                    dev.ip.as_deref().unwrap_or("gateway"),
                    pf.external_port,
                    pf.internal_client,
                    pf.internal_port,
                    pf.description
                ),
                source_url: None,
                openwrt_upgrade: None,
            });
        }
    }

    // P4: Unauthenticated RTSP camera / baby-monitor video feed on local network
    if let Some(svc) = dev
        .services
        .iter()
        .find(|s| s.product.eq_ignore_ascii_case("rtsp") && s.unauthenticated)
    {
        out.push(RadarFinding {
            advisory_id: "HRT-POSTURE-RTSP-UNAUTH".to_string(),
            cve: None,
            urgency: AdvisoryUrgency::Urgent,
            actively_exploited: false,
            device_id: dev.id.clone(),
            device_label: dev.label.clone(),
            title: format!("{} appears to share a camera stream without a password", dev.label),
            plain_summary: "A video streaming service responded without asking for a password. Anyone on your Wi-Fi (or through a router port forward) could view it.".to_string(),
            steps: vec![
                "Open the camera or baby monitor app and set a strong device password.".to_string(),
                "Turn off RTSP / local streaming if you don't use it, and keep the device on Guest Wi-Fi.".to_string(),
            ],
            unpatchable_workaround: Some(
                "Move the camera or baby monitor to an isolated Guest Wi-Fi network with internet remote viewing disabled.".to_string(),
            ),
            technical_detail: format!(
                "ip={} port={} rtsp_unauth=true banner={}",
                dev.ip.as_deref().unwrap_or("unknown"),
                svc.port,
                svc.raw_banner
            ),
            source_url: None,
            openwrt_upgrade: None,
        });
    }

    // P5: Unsafe Wi-Fi encryption (WEP / WPA1-TKIP / Open Wi-Fi) observed on this computer
    if dev.is_local_host {
        let weak_wifi = dev.legacy_signals.iter().find(|s| {
            matches!(s.as_str(), "wifi_wep" | "wifi_wpa1" | "wifi_open")
        });
        if let Some(sig) = weak_wifi {
            let (mode_label, summary) = match sig.as_str() {
                "wifi_wep" => (
                    "WEP",
                    "Your Wi-Fi network uses WEP, a 1990s security standard that can be broken in minutes. This usually means the router is very old or misconfigured.",
                ),
                "wifi_wpa1" => (
                    "WPA / TKIP",
                    "Your Wi-Fi network uses older WPA1/TKIP encryption, which is no longer secure and is common on routers from before 2012.",
                ),
                _ => (
                    "Open (no password)",
                    "Your current Wi-Fi network has no encryption password, so nearby devices can read traffic on the network.",
                ),
            };
            out.push(RadarFinding {
                advisory_id: "HRT-POSTURE-WIFI-SECURITY".to_string(),
                cve: None,
                urgency: AdvisoryUrgency::Urgent,
                actively_exploited: false,
                device_id: dev.id.clone(),
                device_label: dev.label.clone(),
                title: format!("Your Wi-Fi is using unsafe security ({mode_label})"),
                plain_summary: summary.to_string(),
                steps: vec![
                    "Open your router's Wi-Fi settings and switch security to WPA3-Personal or WPA2-Personal (AES).".to_string(),
                    "If your router is too old to support WPA2 (AES) or WPA3, plan to replace it.".to_string(),
                ],
                unpatchable_workaround: Some(OPENWRT_REPLACEMENT_TIP.to_string()),
                technical_detail: format!("wifi_security={sig}"),
                source_url: None,
                openwrt_upgrade: None,
            });
        }
    }

    // P6: Comprehensive Fossil & Staleness Detector (catches unpatched 2008-2020 routers and
    //     abandoned gadgets without needing a per-model CVE entry)
    evaluate_fossil_posture(dev, reference_year, out);
}

fn evaluate_fossil_posture(
    dev: &DeviceFingerprint,
    reference_year: u16,
    out: &mut Vec<RadarFinding>,
) {
    let mut urgent_reasons: Vec<String> = Vec::new();
    let mut recommended_reasons: Vec<String> = Vec::new();
    let mut tech_tags: Vec<String> = Vec::new();
    let mut oldest_year_hint: Option<u16> = None;

    // 1. Embedded Linux kernel age from UPnP/SSDP banners (`Linux/2.4.x`, `2.6.x`, `3.x`, `4.4-4.14`)
    if let Some(kver) = &dev.kernel_version {
        let parts: Vec<u32> = kver
            .split('.')
            .take(2)
            .filter_map(|p| p.parse().ok())
            .collect();
        if let Some(&major) = parts.first() {
            let minor = parts.get(1).copied().unwrap_or(0);
            if major <= 2 {
                urgent_reasons.push(format!("very old Linux {kver} system software"));
                tech_tags.push(format!("kernel={kver}(eol_2011_2016)"));
            } else if major == 3 {
                urgent_reasons.push(format!("end-of-life Linux {kver} system software (unsupported since 2020)"));
                tech_tags.push(format!("kernel={kver}(eol_2020)"));
            } else if major == 4 && minor <= 14 {
                recommended_reasons.push(format!("aging Linux {kver} system software (no longer receiving kernel security fixes)"));
                tech_tags.push(format!("kernel={kver}(eol_4x)"));
            }
        }
    }

    // 2. Firmware build / TLS certificate creation year (`Last-Modified`, copyright, X.509 NotBefore)
    if let Some(year) = dev.firmware_build_year {
        if year >= 1998 && year <= reference_year {
            let age = reference_year.saturating_sub(year);
            if age >= 6 {
                urgent_reasons.push(format!("software or security certificate dated {year} ({age} years old)"));
                tech_tags.push(format!("build_year={year}"));
                oldest_year_hint = Some(year);
            } else if age >= 4 {
                recommended_reasons.push(format!("software or certificate dated {year} ({age} years old)"));
                tech_tags.push(format!("build_year={year}"));
                oldest_year_hint = Some(year);
            }
        }
    }

    // 3. Discontinued / prehistoric embedded web servers (beyond Boa, which has its own CVE rule)
    const ABANDONED_WEB_SERVERS: &[(&str, &str)] = &[
        ("rompager", "RomPager (discontinued router web server linked to Misfortune Cookie)"),
        ("mini_httpd", "mini_httpd (legacy embedded web server)"),
        ("thttpd", "thttpd (legacy embedded web server)"),
        ("micro_httpd", "micro_httpd (legacy embedded web server)"),
        ("mathopd", "Mathopd (legacy embedded web server)"),
    ];
    for svc in &dev.services {
        for (prod, desc) in ABANDONED_WEB_SERVERS {
            if svc.product.eq_ignore_ascii_case(prod) {
                urgent_reasons.push((*desc).to_string());
                tech_tags.push(format!("web_server={}", svc.product));
            }
        }
    }

    // 4. Cryptographic & legacy protocol fossils
    for sig in &dev.legacy_signals {
        match sig.as_str() {
            "tls_1_0" | "tls_1_1" => {
                urgent_reasons.push("outdated HTTPS encryption (TLS 1.0/1.1)".to_string());
                tech_tags.push(sig.clone());
            }
            "cert_md5" | "cert_sha1" | "cert_rsa_1024" => {
                urgent_reasons.push("weak legacy HTTPS certificate (SHA-1/MD5 or 1024-bit RSA)".to_string());
                tech_tags.push(sig.clone());
            }
            "ssh_legacy_kex_only" => {
                urgent_reasons.push("obsolete SSH cryptography (1024-bit SHA-1 key exchange only)".to_string());
                tech_tags.push(sig.clone());
            }
            "smbv1" => {
                urgent_reasons.push("unsafe legacy SMBv1 file sharing (WannaCry/EternalBlue era)".to_string());
                tech_tags.push(sig.clone());
            }
            "tr069" => {
                recommended_reasons.push("ISP remote-management port (TR-069 / port 7547) is reachable".to_string());
                tech_tags.push(sig.clone());
            }
            "ftp" => {
                recommended_reasons.push("unencrypted FTP file service (port 21) is turned on".to_string());
                tech_tags.push(sig.clone());
            }
            "http_only_admin" => {
                // Corroborating signal only so modern LAN-only HTTP ISP routers do not false-alarm
                tech_tags.push(sig.clone());
            }
            _ => {}
        }
    }

    if urgent_reasons.is_empty() && recommended_reasons.is_empty() {
        return;
    }

    let is_urgent = !urgent_reasons.is_empty();
    let mut all_reasons = urgent_reasons;
    all_reasons.extend(recommended_reasons);
    if dev.legacy_signals.iter().any(|s| s == "http_only_admin") {
        all_reasons.push("admin login page uses unencrypted HTTP without HTTPS".to_string());
    }

    let noun = if dev.is_gateway { "router" } else { "device" };
    let title = if let Some(yr) = oldest_year_hint {
        format!(
            "{} appears severely outdated (software from around {yr})",
            dev.label
        )
    } else if is_urgent {
        format!(
            "{} is running outdated, unsupported software",
            dev.label
        )
    } else {
        format!(
            "{} shows signs of aging software or legacy services",
            dev.label
        )
    };

    let plain_summary = format!(
        "Hearth found outdated security components on this {noun}: {}. Older {noun}s that no longer receive security updates are frequent targets for automated home-network attacks.",
        all_reasons.join("; ")
    );

    let steps = if dev.is_gateway {
        vec![
            format!(
                "Open your router settings page (http://{}) and check for an official firmware update.",
                dev.ip.as_deref().unwrap_or("192.168.1.1")
            ),
            "If your internet provider supplied this router, call them and ask for a free modern replacement.".to_string(),
            "If you bought this router yourself and updates are no longer offered, replace it with a modern router.".to_string(),
        ]
    } else {
        vec![
            "Check the manufacturer's app or website for a firmware update for this device.".to_string(),
            "Turn off legacy services you do not need (such as SMBv1 file sharing or FTP).".to_string(),
            "If the vendor no longer releases updates, move this device to an isolated Guest Wi-Fi network or replace it.".to_string(),
        ]
    };

    out.push(RadarFinding {
        advisory_id: if dev.is_gateway {
            "HRT-POSTURE-FOSSIL-ROUTER".to_string()
        } else {
            "HRT-POSTURE-FOSSIL-DEVICE".to_string()
        },
        cve: None,
        urgency: if is_urgent {
            AdvisoryUrgency::Urgent
        } else {
            AdvisoryUrgency::Recommended
        },
        actively_exploited: false,
        device_id: dev.id.clone(),
        device_label: dev.label.clone(),
        title,
        plain_summary,
        steps,
        unpatchable_workaround: if dev.is_gateway {
            Some(OPENWRT_REPLACEMENT_TIP.to_string())
        } else {
            Some("Keep unsupported home gadgets isolated on Guest Wi-Fi with remote internet access disabled.".to_string())
        },
        technical_detail: format!(
            "ip={} fossils=[{}]",
            dev.ip.as_deref().unwrap_or("unknown"),
            tech_tags.join(",")
        ),
        source_url: None,
        openwrt_upgrade: None,
    });
}

fn matches_advisory(dev: &DeviceFingerprint, matcher: &AdvisoryMatch) -> Option<String> {
    match matcher {
        AdvisoryMatch::ServiceBanner {
            product,
            affected_below,
        } => {
            for svc in &dev.services {
                if !svc.product.eq_ignore_ascii_case(product) {
                    continue;
                }
                match affected_below {
                    None => {
                        return Some(format!(
                            "ip={} port={} product={} banner={}",
                            dev.ip.as_deref().unwrap_or("local"),
                            svc.port,
                            svc.product,
                            svc.raw_banner
                        ));
                    }
                    Some(fixed) => {
                        if let Some(obs_ver) = &svc.version {
                            if version_is_below(obs_ver, fixed) {
                                return Some(format!(
                                    "ip={} port={} product={} observed={} fixed={}",
                                    dev.ip.as_deref().unwrap_or("local"),
                                    svc.port,
                                    svc.product,
                                    obs_ver,
                                    fixed
                                ));
                            }
                        }
                    }
                }
            }
            None
        }
        AdvisoryMatch::OsVersion {
            os_family,
            affected_below,
        } => {
            let fam = dev.os_family.as_deref()?;
            let ver = dev.os_version.as_deref()?;
            if fam.eq_ignore_ascii_case(os_family) && version_is_below(ver, affected_below) {
                Some(format!(
                    "os_family={fam} observed={ver} fixed={affected_below}"
                ))
            } else {
                None
            }
        }
        AdvisoryMatch::AppVersion {
            app,
            affected_below,
        } => {
            for sw in &dev.installed_apps {
                if sw.name.eq_ignore_ascii_case(app)
                    && version_is_below(&sw.version, affected_below)
                {
                    return Some(format!(
                        "app={} observed={} fixed={}",
                        sw.name, sw.version, affected_below
                    ));
                }
            }
            None
        }
        AdvisoryMatch::DeviceModel {
            vendor_contains,
            model_contains,
            affected_firmware_below,
            exclude_os_families,
        } => {
            if let Some(os_fam) = dev.os_family.as_deref() {
                if exclude_os_families
                    .iter()
                    .any(|ex| ex.eq_ignore_ascii_case(os_fam))
                {
                    return None;
                }
            }
            let vendor_hay = format!(
                "{} {} {}",
                dev.mac_vendor.as_deref().unwrap_or(""),
                dev.model.as_deref().unwrap_or(""),
                dev.label
            )
            .to_ascii_lowercase();
            if !vendor_hay.contains(&vendor_contains.to_ascii_lowercase()) {
                return None;
            }
            if let Some(m_sub) = model_contains {
                let model_hay = format!(
                    "{} {}",
                    dev.model.as_deref().unwrap_or(""),
                    dev.label
                )
                .to_ascii_lowercase();
                if !model_hay.contains(&m_sub.to_ascii_lowercase()) {
                    return None;
                }
            }
            if let Some(fixed) = affected_firmware_below {
                let obs = dev
                    .firmware_version
                    .as_deref()
                    .or(dev.os_version.as_deref())?;
                if !version_is_below(obs, fixed) {
                    return None;
                }
                return Some(format!(
                    "vendor={vendor_contains} model={} observed_fw={obs} fixed={fixed}",
                    dev.model.as_deref().unwrap_or("unknown")
                ));
            }
            Some(format!(
                "vendor={vendor_contains} model={}",
                dev.model.as_deref().unwrap_or("unknown")
            ))
        }
    }
}

/// Compare two software version strings cleanly (`2025.88 < 2026.95`, `9.7p1 < 9.8`, `18.3.1 < 18.4`).
pub fn version_is_below(observed: &str, fixed: &str) -> bool {
    let norm = |s: &str| {
        s.trim()
            .trim_start_matches(['v', 'V'])
            .replace("p", ".")
    };
    matches!(compare(norm(observed), norm(fixed)), Ok(Cmp::Lt))
}

/// Built-in offline baseline consumer advisories (used when offline or merged with the
/// live signed `hearth-advisories-v1.json` feed).
pub fn builtin_baseline_feed() -> AdvisoryFeed {
    AdvisoryFeed {
        schema_version: 1,
        created_unix: 1_798_156_800,
        advisories: vec![
            AdvisoryEntry {
                id: "HRT-ADV-DROPBEAR-001".to_string(),
                cve: Some("CVE-2025-14282".to_string()),
                urgency: AdvisoryUrgency::Urgent,
                actively_exploited: true,
                matcher: AdvisoryMatch::ServiceBanner {
                    product: "dropbear".to_string(),
                    affected_below: Some("2025.89".to_string()),
                },
                title: "Your router or home device is running a vulnerable Dropbear SSH service".to_string(),
                plain_summary: "An older version of Dropbear SSH was detected on your network. Known flaws in older Dropbear releases allow attackers to bypass security protections or compromise embedded routers.".to_string(),
                steps: vec![
                    "Open your router's admin settings page and install the latest firmware update.".to_string(),
                    "Disable SSH access on your router unless you actively need it.".to_string(),
                    "If this is an ISP-provided router you cannot update, reboot it and ask your ISP for a firmware update.".to_string(),
                ],
                unpatchable_workaround: Some(
                    "Turn off remote management and SSH in your router settings so the vulnerable service cannot be reached.".to_string(),
                ),
                source_url: Some("https://matt.ucc.asn.au/dropbear/CHANGES".to_string()),
            },
            AdvisoryEntry {
                id: "HRT-ADV-OPENSSH-001".to_string(),
                cve: Some("CVE-2024-6387".to_string()),
                urgency: AdvisoryUrgency::Urgent,
                actively_exploited: true,
                matcher: AdvisoryMatch::ServiceBanner {
                    product: "openssh".to_string(),
                    affected_below: Some("9.8".to_string()),
                },
                title: "A device on your network is running an outdated OpenSSH server".to_string(),
                plain_summary: "Older OpenSSH servers have critical remote-takeover vulnerabilities (including regreSSHion).".to_string(),
                steps: vec![
                    "Install OS or firmware updates on this device.".to_string(),
                    "Make sure port 22 is not forwarded from your router to the internet.".to_string(),
                ],
                unpatchable_workaround: None,
                source_url: Some("https://www.openssh.com/security.html".to_string()),
            },
            AdvisoryEntry {
                id: "HRT-ADV-DNSMASQ-001".to_string(),
                cve: Some("CVE-2020-25681".to_string()),
                urgency: AdvisoryUrgency::Urgent,
                actively_exploited: true,
                matcher: AdvisoryMatch::ServiceBanner {
                    product: "dnsmasq".to_string(),
                    affected_below: Some("2.83".to_string()),
                },
                title: "Your router's DNS service (dnsmasq) is severely out of date".to_string(),
                plain_summary: "Your router is running an old version of dnsmasq affected by DNSpooq flaws that can redirect web traffic or crash the router.".to_string(),
                steps: vec![
                    "Install the latest firmware update for your router.".to_string(),
                    "If no update exists from the manufacturer, consider replacing the router with an OpenWrt-compatible or pre-flashed OpenWrt model.".to_string(),
                ],
                unpatchable_workaround: Some(format!(
                    "Enable DNS-over-HTTPS (Secure DNS) inside Chrome, Firefox, or your phone settings so your browser does not rely on the router's DNS. {OPENWRT_REPLACEMENT_TIP}"
                )),
                source_url: Some("https://thekelleys.org.uk/dnsmasq/CHANGELOG".to_string()),
            },
            AdvisoryEntry {
                id: "HRT-ADV-BOA-001".to_string(),
                cve: Some("CISA-BOA-EOL".to_string()),
                urgency: AdvisoryUrgency::Urgent,
                actively_exploited: true,
                matcher: AdvisoryMatch::ServiceBanner {
                    product: "boa".to_string(),
                    affected_below: None,
                },
                title: "A router or camera on your Wi-Fi runs an abandoned web server (Boa)".to_string(),
                plain_summary: "Boa has been discontinued since 2005 and is heavily targeted by automated router and camera attacks.".to_string(),
                steps: vec![
                    "Check whether the manufacturer offers a newer firmware update.".to_string(),
                    "Turn off remote viewing / WAN management immediately.".to_string(),
                ],
                unpatchable_workaround: Some(format!(
                    "Move this device to an isolated Guest Wi-Fi network and plan to replace it. {OPENWRT_REPLACEMENT_TIP}"
                )),
                source_url: Some("https://www.cisa.gov/news-events/alerts".to_string()),
            },
            AdvisoryEntry {
                id: "HRT-ADV-ZBT-ENDLESSDOORS".to_string(),
                cve: Some("CVE-2026-66747".to_string()),
                urgency: AdvisoryUrgency::Urgent,
                actively_exploited: true,
                matcher: AdvisoryMatch::DeviceModel {
                    vendor_contains: "zbtlink".to_string(),
                    model_contains: None,
                    affected_firmware_below: None,
                    exclude_os_families: vec!["openwrt".to_string()],
                },
                title: "Your router matches Zbtlink hardware affected by a factory backdoor (ENDLESSDOORS)".to_string(),
                plain_summary: "Security researchers found a factory-installed remote-control backdoor across 20+ Zbtlink router models (also sold under white-label names such as Wiflyer). Changing your password or doing a factory reset does not remove it.".to_string(),
                steps: vec![
                    "Unplug or isolate this router from sensitive home devices as soon as possible.".to_string(),
                    "Replace the router with a trusted model (ideally an OpenWrt-compatible or pre-flashed OpenWrt router so you receive long-term security updates).".to_string(),
                    "Advanced option: if your exact board is supported, flash clean official OpenWrt firmware from openwrt.org to wipe the factory software.".to_string(),
                ],
                unpatchable_workaround: Some(OPENWRT_REPLACEMENT_TIP.to_string()),
                source_url: Some("https://nvd.nist.gov/vuln/detail/CVE-2026-66747".to_string()),
            },
            AdvisoryEntry {
                id: "HRT-ADV-GOAHEAD-001".to_string(),
                cve: Some("CVE-2021-42342".to_string()),
                urgency: AdvisoryUrgency::Urgent,
                actively_exploited: true,
                matcher: AdvisoryMatch::ServiceBanner {
                    product: "goahead".to_string(),
                    affected_below: Some("5.1.5".to_string()),
                },
                title: "A camera, baby monitor, or IoT device runs an outdated GoAhead web server".to_string(),
                plain_summary: "Older GoAhead embedded web servers have well-known remote takeover flaws actively abused against IP cameras and home gadgets.".to_string(),
                steps: vec![
                    "Update the device's firmware through its official mobile app.".to_string(),
                    "Disable UPnP and remote internet viewing on your router.".to_string(),
                ],
                unpatchable_workaround: Some(
                    "Keep this device strictly on Guest Wi-Fi without port forwarding.".to_string(),
                ),
                source_url: None,
            },
            AdvisoryEntry {
                id: "HRT-ADV-MINIUPNPD-001".to_string(),
                cve: Some("CVE-2020-12695".to_string()),
                urgency: AdvisoryUrgency::Recommended,
                actively_exploited: false,
                matcher: AdvisoryMatch::ServiceBanner {
                    product: "miniupnpd".to_string(),
                    affected_below: Some("2.1.20200510".to_string()),
                },
                title: "Your router's UPnP service (MiniUPnPd) is out of date".to_string(),
                plain_summary: "Older versions of MiniUPnPd have security bugs (including CallStranger) that can be abused to leak data or open ports.".to_string(),
                steps: vec![
                    "Update your router firmware.".to_string(),
                    "Turn off UPnP in your router settings if you don't specifically need it.".to_string(),
                ],
                unpatchable_workaround: None,
                source_url: None,
            },
        ],
    }
}

fn maybe_gunzip(bytes: &[u8]) -> Result<Vec<u8>, AdvisoryError> {
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        let mut dec = GzDecoder::new(bytes);
        let mut out = Vec::new();
        let mut limited = (&mut dec).take((MAX_ADVISORY_BYTES + 1) as u64);
        limited
            .read_to_end(&mut out)
            .map_err(|_| AdvisoryError::DecompressionFailed)?;
        if out.len() > MAX_ADVISORY_BYTES {
            return Err(AdvisoryError::TooLarge);
        }
        Ok(out)
    } else {
        if bytes.len() > MAX_ADVISORY_BYTES {
            return Err(AdvisoryError::TooLarge);
        }
        Ok(bytes.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_advisory_feed_roundtrip_and_tamper_rollback_rejection() {
        let sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let vk = sk.verifying_key().to_bytes();
        let feed = builtin_baseline_feed();
        let raw = serde_json::to_vec(&feed).unwrap();
        let sig = sign_advisory_raw(&raw, &sk);

        let loaded = AdvisoryFeed::verify_and_load(&raw, &sig, &vk, feed.created_unix)
            .expect("valid signed advisory feed");
        assert_eq!(loaded.advisories.len(), feed.advisories.len());

        // Rollback rejected
        assert_eq!(
            AdvisoryFeed::verify_and_load(&raw, &sig, &vk, feed.created_unix + 1).unwrap_err(),
            AdvisoryError::RollbackDetected {
                found_unix: feed.created_unix,
                min_required_unix: feed.created_unix + 1
            }
        );

        // Tampered JSON rejected
        let mut bad = raw.clone();
        bad[0] ^= 0x20;
        assert_eq!(
            AdvisoryFeed::verify_and_load(&bad, &sig, &vk, 0).unwrap_err(),
            AdvisoryError::InvalidSignature
        );
    }

    #[test]
    fn catches_vulnerable_router_dropbear_upnp_and_unauth_baby_monitor() {
        let router = DeviceFingerprint {
            id: "gw-1".into(),
            label: "Your ASUS router (RT-AX86U)".into(),
            ip: Some("192.168.1.1".into()),
            mac_vendor: Some("ASUSTeK".into()),
            is_gateway: true,
            services: vec![ObservedService {
                port: 22,
                protocol: "tcp".into(),
                product: "dropbear".into(),
                version: Some("2025.88".into()),
                raw_banner: "SSH-2.0-dropbear_2025.88".into(),
                unauthenticated: false,
            }],
            upnp_forwarded_ports: vec![UpnpPortForward {
                external_port: 22,
                internal_port: 22,
                protocol: "TCP".into(),
                internal_client: "192.168.1.10".into(),
                description: "ssh".into(),
            }],
            ..Default::default()
        };

        let baby_cam = DeviceFingerprint {
            id: "lan-cam".into(),
            label: "Baby monitor (192.168.1.44)".into(),
            ip: Some("192.168.1.44".into()),
            services: vec![
                ObservedService {
                    port: 80,
                    protocol: "tcp".into(),
                    product: "boa".into(),
                    version: Some("0.94.14rc21".into()),
                    raw_banner: "Server: Boa/0.94.14rc21".into(),
                    unauthenticated: false,
                },
                ObservedService {
                    port: 554,
                    protocol: "tcp".into(),
                    product: "rtsp".into(),
                    version: None,
                    raw_banner: "RTSP/1.0 200 OK".into(),
                    unauthenticated: true,
                },
            ],
            ..Default::default()
        };

        let findings = evaluate_devices(&[router, baby_cam], &builtin_baseline_feed());
        let ids: Vec<&str> = findings.iter().map(|f| f.advisory_id.as_str()).collect();
        assert!(ids.contains(&"HRT-ADV-DROPBEAR-001"), "missing dropbear: {ids:?}");
        assert!(ids.contains(&"HRT-POSTURE-ROUTER-SSH"), "missing router ssh posture: {ids:?}");
        assert!(ids.contains(&"HRT-POSTURE-UPNP-22"), "missing upnp 22: {ids:?}");
        assert!(ids.contains(&"HRT-ADV-BOA-001"), "missing boa: {ids:?}");
        assert!(ids.contains(&"HRT-POSTURE-RTSP-UNAUTH"), "missing rtsp unauth: {ids:?}");
    }

    #[test]
    fn patched_dropbear_and_clean_router_stay_quiet_on_cves() {
        let patched_router = DeviceFingerprint {
            id: "gw-2".into(),
            label: "Your router".into(),
            ip: Some("192.168.1.1".into()),
            is_gateway: true,
            services: vec![ObservedService {
                port: 22,
                protocol: "tcp".into(),
                product: "dropbear".into(),
                version: Some("2026.95".into()),
                raw_banner: "SSH-2.0-dropbear_2026.95".into(),
                unauthenticated: false,
            }],
            ..Default::default()
        };
        let findings = evaluate_devices(&[patched_router], &builtin_baseline_feed());
        assert!(
            !findings.iter().any(|f| f.advisory_id == "HRT-ADV-DROPBEAR-001"),
            "patched dropbear must not trigger CVE"
        );
    }

    #[test]
    fn device_model_alerts_only_households_that_own_the_affected_appliance() {
        let feed = AdvisoryFeed {
            schema_version: 1,
            created_unix: 1_798_156_800,
            advisories: vec![
                AdvisoryEntry {
                    id: "HRT-IOT-BABYMON-001".into(),
                    cve: Some("CVE-2026-0001".into()),
                    urgency: AdvisoryUrgency::Urgent,
                    actively_exploited: true,
                    matcher: AdvisoryMatch::DeviceModel {
                        vendor_contains: "vtech".into(),
                        model_contains: Some("vm901".into()),
                        affected_firmware_below: Some("1.4.0".into()),
                        exclude_os_families: Vec::new(),
                    },
                    title: "Update your VTech VM901 baby monitor".into(),
                    plain_summary: "Fixes remote stream access issue.".into(),
                    steps: vec!["Open the MyVTech app and install firmware 1.4.0.".into()],
                    unpatchable_workaround: None,
                    source_url: None,
                },
                AdvisoryEntry {
                    id: "HRT-IOT-DISHWASHER-001".into(),
                    cve: Some("CVE-2026-0002".into()),
                    urgency: AdvisoryUrgency::Recommended,
                    actively_exploited: false,
                    matcher: AdvisoryMatch::DeviceModel {
                        vendor_contains: "bosch".into(),
                        model_contains: Some("home connect".into()),
                        affected_firmware_below: Some("2.5.0".into()),
                        exclude_os_families: Vec::new(),
                    },
                    title: "Update your Bosch Home Connect dishwasher".into(),
                    plain_summary: "Fixes local Wi-Fi provisioning bug.".into(),
                    steps: vec!["Install the update in the Home Connect app.".into()],
                    unpatchable_workaround: None,
                    source_url: None,
                },
            ],
        };

        // Household A: owns vulnerable VTech baby monitor + patched Bosch dishwasher
        let vtech_vuln = DeviceFingerprint {
            id: "lan-192.168.1.40".into(),
            label: "Nursery Camera (192.168.1.40)".into(),
            ip: Some("192.168.1.40".into()),
            mac_vendor: Some("VTech".into()),
            model: Some("VM901".into()),
            firmware_version: Some("1.2.4".into()),
            ..Default::default()
        };
        let bosch_patched = DeviceFingerprint {
            id: "lan-192.168.1.41".into(),
            label: "Bosch Home Connect Dishwasher (192.168.1.41)".into(),
            ip: Some("192.168.1.41".into()),
            mac_vendor: Some("BSH / Bosch".into()),
            model: Some("Home Connect SHP878".into()),
            firmware_version: Some("2.5.0".into()),
            ..Default::default()
        };
        let findings_a = evaluate_devices(&[vtech_vuln, bosch_patched], &feed);
        assert_eq!(findings_a.len(), 1);
        assert_eq!(findings_a[0].advisory_id, "HRT-IOT-BABYMON-001");

        // Household B: only owns an ASUS router & iPhone -> ZERO appliance noise
        let asus_router = DeviceFingerprint {
            id: "gw-1".into(),
            label: "Your ASUSTeK router".into(),
            mac_vendor: Some("ASUSTeK".into()),
            is_gateway: true,
            ..Default::default()
        };
        let iphone = DeviceFingerprint {
            id: "lan-192.168.1.20".into(),
            label: "iPhone".into(),
            mac_vendor: Some("Apple".into()),
            os_family: Some("ios".into()),
            os_version: Some("27.3.1".into()),
            ..Default::default()
        };
        assert!(evaluate_devices(&[asus_router, iphone], &feed).is_empty());

        // Household C: owns VTech VM901 but firmware version is unknown -> no false positive
        let vtech_unknown_fw = DeviceFingerprint {
            id: "lan-192.168.1.42".into(),
            label: "VTech VM901".into(),
            mac_vendor: Some("VTech".into()),
            model: Some("VM901".into()),
            firmware_version: None,
            ..Default::default()
        };
        assert!(evaluate_devices(&[vtech_unknown_fw], &feed).is_empty());
    }

    #[test]
    fn fossil_detector_catches_2008_router_and_zbtlink_with_openwrt_advice() {
        // 1. 2008 unpatched router with ZERO CVE entry for its model: caught via fossil age + Linux 2.6 + TLS 1.0 + RomPager
        let router_2008 = DeviceFingerprint {
            id: "gw-2008".into(),
            label: "Your Linksys router (192.168.1.1)".into(),
            ip: Some("192.168.1.1".into()),
            mac_vendor: Some("Linksys".into()),
            is_gateway: true,
            firmware_build_year: Some(2008),
            kernel_version: Some("2.6.22".into()),
            legacy_signals: vec!["tls_1_0".into(), "cert_sha1".into(), "http_only_admin".into()],
            services: vec![ObservedService {
                port: 80,
                protocol: "tcp".into(),
                product: "rompager".into(),
                version: Some("4.07".into()),
                raw_banner: "Server: RomPager/4.07".into(),
                unauthenticated: false,
            }],
            ..Default::default()
        };
        let findings_2008 = evaluate_devices(&[router_2008], &builtin_baseline_feed());
        let fossil = findings_2008
            .iter()
            .find(|f| f.advisory_id == "HRT-POSTURE-FOSSIL-ROUTER")
            .expect("must flag 2008 router as urgent fossil");
        assert_eq!(fossil.urgency, AdvisoryUrgency::Urgent);
        assert!(fossil.title.contains("2008"));
        assert!(
            fossil
                .unpatchable_workaround
                .as_deref()
                .unwrap_or("")
                .contains("OpenWrt")
        );

        // 2. Zbtlink white-label router (OUI vendor Zbtlink) -> urgent ENDLESSDOORS alert + OpenWrt guidance
        let zbt_stock = DeviceFingerprint {
            id: "gw-zbt".into(),
            label: "Your Zbtlink router (Wiflyer WE826)".into(),
            ip: Some("192.168.1.1".into()),
            mac_vendor: Some("Zbtlink".into()),
            is_gateway: true,
            ..Default::default()
        };
        let findings_zbt = evaluate_devices(&[zbt_stock], &builtin_baseline_feed());
        let zbt_finding = findings_zbt
            .iter()
            .find(|f| f.advisory_id == "HRT-ADV-ZBT-ENDLESSDOORS"
                && f.urgency == AdvisoryUrgency::Urgent)
            .expect("must flag Zbtlink ENDLESSDOORS");
        let owrt_guide = zbt_finding
            .openwrt_upgrade
            .as_ref()
            .expect("WE826 must automatically attach OpenWrt firmware & how-to links");
        assert!(owrt_guide
            .firmware_selector_url
            .contains("firmware-selector.openwrt.org/?target=ramips/mt7620&id=zbtlink_zbt-we826-16m"));
        assert!(owrt_guide.device_howto_url.contains("openwrt.org"));
        assert!(!owrt_guide.flash_steps.is_empty());

        // 3. Same Zbtlink hardware AFTER user flashed clean official OpenWrt -> stays quiet!
        let zbt_openwrt = DeviceFingerprint {
            id: "gw-zbt-owrt".into(),
            label: "Your Zbtlink router (192.168.1.1)".into(),
            ip: Some("192.168.1.1".into()),
            mac_vendor: Some("Zbtlink".into()),
            os_family: Some("openwrt".into()),
            is_gateway: true,
            ..Default::default()
        };
        let findings_owrt = evaluate_devices(&[zbt_openwrt], &builtin_baseline_feed());
        assert!(
            !findings_owrt
                .iter()
                .any(|f| f.advisory_id == "HRT-ADV-ZBT-ENDLESSDOORS"),
            "clean OpenWrt on Zbtlink hardware must not false-alarm"
        );

        // 4. Local host on WEP Wi-Fi -> urgent Wi-Fi security alert
        let wep_host = DeviceFingerprint {
            id: "local-host".into(),
            label: "This computer".into(),
            is_local_host: true,
            legacy_signals: vec!["wifi_wep".into()],
            ..Default::default()
        };
        let findings_wep = evaluate_devices(&[wep_host], &builtin_baseline_feed());
        assert!(
            findings_wep
                .iter()
                .any(|f| f.advisory_id == "HRT-POSTURE-WIFI-SECURITY"
                    && f.urgency == AdvisoryUrgency::Urgent)
        );
    }
}
