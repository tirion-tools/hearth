#![forbid(unsafe_code)]

//! `hearth-radar` — Unprivileged local device discovery, surgical read-only service
//! fingerprinting (Dropbear/OpenSSH/dnsmasq/UPnP/Boa/GoAhead/RTSP/mDNS), and signed
//! offline consumer advisory matching.
//!
//! Zero root/admin required, zero home inventory ever leaves the machine.

pub mod feed;
pub mod fingerprint;
pub mod lan;
pub mod local_host;
pub mod oui;

use std::net::Ipv4Addr;
use std::time::Duration;

use hearth_intel::{AdvisoryFeed, DeviceFingerprint, RadarFinding, evaluate_devices};
use serde::{Deserialize, Serialize};

/// Configuration for a local home-network radar scan.
#[derive(Debug, Clone)]
pub struct RadarScanOptions {
    /// Only fingerprint the local computer and routers (skip other LAN devices).
    pub gateway_only: bool,
    /// Skip mDNS listening (faster in tests or headless environments).
    pub skip_mdns: bool,
    /// Skip LAN-wide SSDP / UPnP device discovery.
    pub skip_ssdp: bool,
    /// Skip upstream ISP router / double-NAT & bridge-mode modem discovery.
    pub skip_upstream: bool,
    /// Socket connect/read timeout for gentle local fingerprinting.
    pub probe_timeout: Duration,
    /// Maximum ARP neighbors before assuming a public/office/hotel network and pausing LAN probes.
    pub max_home_neighbors: usize,
}

impl Default for RadarScanOptions {
    fn default() -> Self {
        Self {
            gateway_only: false,
            skip_mdns: false,
            skip_ssdp: false,
            skip_upstream: false,
            probe_timeout: Duration::from_millis(900),
            max_home_neighbors: 64,
        }
    }
}

/// Complete local scan output (stored strictly on the user's own machine).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadarReport {
    pub home_network_eligible: bool,
    pub home_network_note: String,
    pub gateway_ip: Option<String>,
    #[serde(default)]
    pub upstream_gateways: Vec<lan::UpstreamGateway>,
    #[serde(default)]
    pub double_nat_detected: bool,
    pub devices: Vec<DeviceFingerprint>,
    pub findings: Vec<RadarFinding>,
}

/// Run a complete unprivileged local scan and evaluate all discovered devices against `feed`.
pub fn run_scan(opts: &RadarScanOptions, feed: &AdvisoryFeed) -> RadarReport {
    let mut devices = Vec::new();

    // 1. This machine (OS, kernel, installed browsers & high-risk consumer apps)
    devices.push(local_host::fingerprint_local_host());

    // 2. Discover default gateway + RFC 1918 home-network check
    let net_ctx = lan::discover_network_context(opts.max_home_neighbors);
    let gateway_ip_str = net_ctx.gateway_ip.map(|ip| ip.to_string());

    if !net_ctx.home_network_eligible {
        let findings = evaluate_devices(&devices, feed);
        return RadarReport {
            home_network_eligible: false,
            home_network_note: net_ctx.note,
            gateway_ip: gateway_ip_str,
            upstream_gateways: Vec::new(),
            double_nat_detected: false,
            devices,
            findings,
        };
    }

    // 3. Passive mDNS + LAN-wide SSDP discovery concurrently (smart TVs, Matter appliances,
    //    Apple iOS/macOS, HomeKit, Sonos, Roku, printers, NAS, cameras)
    let (mdns_map, ssdp_map) = std::thread::scope(|s| {
        let mdns_handle = s.spawn(|| {
            if opts.skip_mdns {
                std::collections::HashMap::new()
            } else {
                lan::discover_mdns_devices(Duration::from_millis(1600))
            }
        });
        let ssdp_handle = s.spawn(|| {
            if opts.gateway_only || opts.skip_ssdp {
                std::collections::HashMap::new()
            } else {
                lan::discover_ssdp_devices(
                    Duration::from_millis(1200),
                    opts.probe_timeout,
                    opts.max_home_neighbors,
                )
            }
        });
        (
            mdns_handle.join().unwrap_or_default(),
            ssdp_handle.join().unwrap_or_default(),
        )
    });

    // 4. Default gateway router (hop 1: home Wi-Fi router)
    let mut upstream_gateways = Vec::new();
    if let Some(gw_ip) = net_ctx.gateway_ip {
        let gw_dev = build_device_fingerprint(
            gw_ip,
            net_ctx.gateway_mac.as_deref(),
            true,
            mdns_map.get(&gw_ip),
            ssdp_map.get(&gw_ip),
            opts.probe_timeout,
        );
        devices.push(gw_dev);

        // 4b. Upstream ISP router / bridge-mode modem discovery (computer -> Wi-Fi router -> ISP router)
        if !opts.skip_upstream {
            upstream_gateways = lan::discover_upstream_gateways(gw_ip, opts.probe_timeout);
            for up in &upstream_gateways {
                let mut up_dev = fingerprint::fingerprint_lan_device(up.ip, true, opts.probe_timeout);
                up_dev.id = format!("upstream-gateway-{}", up.ip);
                up_dev.label = friendly_upstream_label(
                    up,
                    up_dev.mac_vendor.as_deref(),
                    up_dev.model.as_deref(),
                );
                devices.push(up_dev);
            }
        }
    }

    let double_nat_detected = upstream_gateways
        .iter()
        .any(|g| g.kind == lan::UpstreamGatewayKind::CascadedIspRouter);

    // 5. Other household LAN devices (from OS ARP cache + passive mDNS, capped at max_home_neighbors)
    if !opts.gateway_only {
        let mut seen: std::collections::HashSet<Ipv4Addr> = std::collections::HashSet::new();
        if let Some(gw) = net_ctx.gateway_ip {
            seen.insert(gw);
        }
        for up in &upstream_gateways {
            seen.insert(up.ip);
        }
        if let Some(local_ip) = net_ctx.local_ip {
            seen.insert(local_ip);
        }

        // Merge ARP neighbors, passive mDNS, and LAN SSDP-discovered private LAN IPs.
        let mut targets: Vec<(Ipv4Addr, Option<String>)> = Vec::new();
        for n in &net_ctx.neighbors {
            if seen.insert(n.ip) {
                targets.push((n.ip, n.mac.clone()));
            }
        }
        for &ip in mdns_map.keys() {
            if fingerprint::is_private_home_ipv4(ip) && seen.insert(ip) {
                targets.push((ip, None));
            }
        }
        for &ip in ssdp_map.keys() {
            if fingerprint::is_private_home_ipv4(ip) && seen.insert(ip) {
                targets.push((ip, None));
            }
        }

        for (ip, mac) in targets.into_iter().take(opts.max_home_neighbors) {
            let dev = build_device_fingerprint(
                ip,
                mac.as_deref(),
                false,
                mdns_map.get(&ip),
                ssdp_map.get(&ip),
                opts.probe_timeout,
            );
            devices.push(dev);
        }
    }

    let findings = evaluate_devices(&devices, feed);
    let note = if double_nat_detected {
        let hops: Vec<String> = upstream_gateways
            .iter()
            .map(|g| format!("{} (hop {})", g.ip, g.hop))
            .collect();
        format!(
            "{} Cascaded ISP router detected upstream: {}.",
            net_ctx.note,
            hops.join(", ")
        )
    } else if !upstream_gateways.is_empty() {
        let modems: Vec<String> = upstream_gateways.iter().map(|g| g.ip.to_string()).collect();
        format!(
            "{} Bridge-mode ISP modem detected at {}.",
            net_ctx.note,
            modems.join(", ")
        )
    } else {
        net_ctx.note
    };

    RadarReport {
        home_network_eligible: true,
        home_network_note: note,
        gateway_ip: gateway_ip_str,
        upstream_gateways,
        double_nat_detected,
        devices,
        findings,
    }
}

fn friendly_upstream_label(
    up: &lan::UpstreamGateway,
    vendor: Option<&str>,
    model: Option<&str>,
) -> String {
    match up.kind {
        lan::UpstreamGatewayKind::CascadedIspRouter => match (vendor, model) {
            (Some(v), Some(m)) => format!("Your {v} ISP router ({m}, upstream hop {}, {})", up.hop, up.ip),
            (Some(v), None) => format!("Your {v} ISP router (upstream hop {}, {})", up.hop, up.ip),
            (None, Some(m)) => format!("Your ISP router ({m}, upstream hop {}, {})", up.hop, up.ip),
            (None, None) => format!("Your ISP router (upstream hop {}, {})", up.hop, up.ip),
        },
        lan::UpstreamGatewayKind::BridgeModeModem => match (vendor, model) {
            (Some(v), Some(m)) => format!("Your {v} ISP modem ({m}, bridge mode, {})", up.ip),
            (Some(v), None) => format!("Your {v} ISP modem (bridge mode, {})", up.ip),
            (None, Some(m)) => format!("Your ISP modem ({m}, bridge mode, {})", up.ip),
            (None, None) => format!("Your ISP modem (bridge mode, {})", up.ip),
        },
    }
}

fn build_device_fingerprint(
    ip: Ipv4Addr,
    mac: Option<&str>,
    is_gateway: bool,
    mdns: Option<&lan::MdnsDeviceInfo>,
    ssdp: Option<&lan::SsdpDeviceInfo>,
    timeout: Duration,
) -> DeviceFingerprint {
    let mac_vendor = mac.and_then(oui::lookup_vendor).map(String::from);
    let mut fp = fingerprint::fingerprint_lan_device(ip, is_gateway, timeout);

    if fp.mac_vendor.is_none() {
        fp.mac_vendor = mac_vendor.clone();
    }

    // Enrich with LAN SSDP / UPnP device metadata (smart TVs, Sonos, Roku, printers, NAS, IoT)
    if let Some(s) = ssdp {
        if fp.mac_vendor.is_none() {
            fp.mac_vendor = s.manufacturer.clone();
        }
        if fp.model.is_none() {
            fp.model = s.model_name.clone().or_else(|| s.model_number.clone());
        }
        if fp.firmware_version.is_none() {
            fp.firmware_version = s.firmware_version.clone();
        }
        if fp.kernel_version.is_none() {
            fp.kernel_version = s.kernel_version.clone();
        }
        if !is_gateway {
            if let Some(friendly) = &s.friendly_name {
                if !friendly.is_empty() {
                    fp.label = format!("{friendly} ({ip})");
                }
            }
        }
    }

    // Enrich with passive mDNS metadata (Apple iPhone/iPad/Mac, Matter appliances, HomeKit, printers)
    if let Some(m) = mdns {
        if fp.mac_vendor.is_none() {
            fp.mac_vendor = m.vendor.clone();
        }
        if fp.model.is_none() {
            fp.model = m.model.clone();
        }
        if fp.os_family.is_none() {
            fp.os_family = m.os_family.clone();
        }
        if fp.os_version.is_none() {
            fp.os_version = m.os_version.clone();
        }
        if fp.firmware_version.is_none() {
            fp.firmware_version = m.firmware_version.clone();
        }
        if !m.friendly_name.is_empty()
            && !is_gateway
            && (fp.label.is_empty() || fp.label == ip.to_string())
        {
            fp.label = format!("{} ({ip})", m.friendly_name);
        }
    }

    // Build a friendly plain-English label when we know the vendor or model.
    if fp.label.is_empty() || fp.label == ip.to_string() {
        fp.label = friendly_device_label(
            ip,
            is_gateway,
            fp.mac_vendor.as_deref(),
            fp.model.as_deref(),
        );
    }

    fp
}

fn friendly_device_label(
    ip: Ipv4Addr,
    is_gateway: bool,
    vendor: Option<&str>,
    model: Option<&str>,
) -> String {
    if is_gateway {
        match (vendor, model) {
            (Some(v), Some(m)) => format!("Your {v} router ({m})"),
            (Some(v), None) => format!("Your {v} router ({ip})"),
            (None, Some(m)) => format!("Your router ({m})"),
            (None, None) => format!("Your home router ({ip})"),
        }
    } else {
        match (vendor, model) {
            (Some(v), Some(m)) => format!("{v} {m} ({ip})"),
            (Some(v), None) => format!("{v} device ({ip})"),
            (None, Some(m)) => format!("{m} ({ip})"),
            (None, None) => format!("Home network device ({ip})"),
        }
    }
}
