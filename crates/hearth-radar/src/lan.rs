//! Unprivileged home LAN discovery:
//! - Default gateway & interface via `netdev` (Linux, Windows, macOS)
//! - OS ARP neighbor table (`/proc/net/arp` on Linux, `arp -a` on Windows/macOS)
//! - Passive mDNS/DNS-SD discovery via `mdns-sd` (Apple iOS/macOS models & OS versions,
//!   HomeKit, printers, Sonos, Chromecasts, advertised `_ssh._tcp` & `_http._tcp`)

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent};
use serde::{Deserialize, Serialize};

use crate::fingerprint::is_private_home_ipv4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamGatewayKind {
    /// Cascaded ISP router/gateway behind a personal Wi-Fi router (double-NAT, hop 2+).
    CascadedIspRouter,
    /// Bridge-mode DOCSIS/fiber ISP modem reachable on its standard management IP (`192.168.100.1`).
    BridgeModeModem,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamGateway {
    pub ip: Ipv4Addr,
    pub hop: u8,
    pub kind: UpstreamGatewayKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanNeighbor {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NetworkContext {
    pub home_network_eligible: bool,
    pub note: String,
    pub local_ip: Option<Ipv4Addr>,
    pub gateway_ip: Option<Ipv4Addr>,
    pub gateway_mac: Option<String>,
    pub neighbors: Vec<LanNeighbor>,
}

#[derive(Debug, Clone, Default)]
pub struct MdnsDeviceInfo {
    pub friendly_name: String,
    pub model: Option<String>,
    pub os_family: Option<String>,
    pub os_version: Option<String>,
}

/// Discover the default gateway, local IPv4, and ARP neighbors while enforcing the
/// household private-network guardrail (pauses on public/airport/large corporate Wi-Fi).
pub fn discover_network_context(max_home_neighbors: usize) -> NetworkContext {
    let gw = netdev::get_default_gateway().ok();
    let iface = netdev::get_default_interface().ok();

    let gateway_ip = gw.as_ref().and_then(|g| g.ipv4.first().copied());
    let gateway_mac = gw.as_ref().map(|g| g.mac_addr.address());
    let local_ip = iface
        .as_ref()
        .and_then(|i| i.ipv4.first().map(|n| n.addr()));

    let Some(gw_ip) = gateway_ip else {
        return NetworkContext {
            home_network_eligible: false,
            note: "No IPv4 default gateway detected (offline or IPv6-only).".to_string(),
            local_ip,
            gateway_ip: None,
            gateway_mac,
            neighbors: Vec::new(),
        };
    };

    if !is_private_home_ipv4(gw_ip) {
        return NetworkContext {
            home_network_eligible: false,
            note: format!(
                "Default gateway {gw_ip} is not a private RFC 1918 home router; skipping LAN scan."
            ),
            local_ip,
            gateway_ip: Some(gw_ip),
            gateway_mac,
            neighbors: Vec::new(),
        };
    }

    let neighbors = read_os_arp_neighbors();
    if neighbors.len() > max_home_neighbors {
        return NetworkContext {
            home_network_eligible: false,
            note: format!(
                "Detected {} network neighbors (>{max_home_neighbors}); pausing LAN scan because this looks like a public, hotel, or office network.",
                neighbors.len()
            ),
            local_ip,
            gateway_ip: Some(gw_ip),
            gateway_mac,
            neighbors: Vec::new(),
        };
    }

    NetworkContext {
        home_network_eligible: true,
        note: format!(
            "Home private network detected (gateway {gw_ip}, {} cached neighbor(s)).",
            neighbors.len()
        ),
        local_ip,
        gateway_ip: Some(gw_ip),
        gateway_mac,
        neighbors,
    }
}

/// Read the OS ARP / neighbor cache without sending any network packets.
pub fn read_os_arp_neighbors() -> Vec<LanNeighbor> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/net/arp") {
            return parse_proc_net_arp(&text);
        }
        Vec::new()
    }

    #[cfg(not(target_os = "linux"))]
    {
        let Ok(out) = std::process::Command::new("arp").arg("-a").output() else {
            return Vec::new();
        };
        let text = String::from_utf8_lossy(&out.stdout);
        parse_arp_a_output(&text)
    }
}

/// Parse Linux `/proc/net/arp` table rows (skipping incomplete `0x0` entries and non-RFC-1918 IPs).
pub fn parse_proc_net_arp(content: &str) -> Vec<LanNeighbor> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Ok(ip) = cols[0].parse::<Ipv4Addr>() else {
            continue;
        };
        if !is_private_home_ipv4(ip) {
            continue;
        }
        // Flags `0x0` = incomplete ARP entry
        if cols[2] == "0x0" {
            continue;
        }
        let mac = cols[3].to_string();
        if mac == "00:00:00:00:00:00" {
            continue;
        }
        out.push(LanNeighbor { ip, mac: Some(mac) });
    }
    out
}

/// Parse Windows / macOS `arp -a` output lines cleanly.
pub fn parse_arp_a_output(content: &str) -> Vec<LanNeighbor> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Interface:") {
            continue;
        }
        let mut ip: Option<Ipv4Addr> = None;
        let mut mac: Option<String> = None;
        for raw_tok in trimmed.split_whitespace() {
            let tok = raw_tok.trim_matches(|c| c == '(' || c == ')');
            if ip.is_none() {
                if let Ok(parsed) = tok.parse::<Ipv4Addr>() {
                    if is_private_home_ipv4(parsed) {
                        ip = Some(parsed);
                    }
                }
            } else if mac.is_none() && looks_like_mac(tok) {
                mac = Some(tok.to_string());
            }
        }
        if let (Some(ip), Some(mac)) = (ip, mac) {
            if !mac.eq_ignore_ascii_case("ff-ff-ff-ff-ff-ff")
                && !mac.eq_ignore_ascii_case("ff:ff:ff:ff:ff:ff")
            {
                out.push(LanNeighbor { ip, mac: Some(mac) });
            }
        }
    }
    out
}

fn looks_like_mac(tok: &str) -> bool {
    let parts: Vec<&str> = tok.split([':', '-']).collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Passively browse common home mDNS/DNS-SD service types for `listen_duration` to identify
/// Apple iPhones/iPads/Macs (with exact model & OS build TXT records), HomeKit, Sonos, printers,
/// Chromecasts, and advertised SSH/HTTP devices.
pub fn discover_mdns_devices(listen_duration: Duration) -> HashMap<Ipv4Addr, MdnsDeviceInfo> {
    let mut devices: HashMap<Ipv4Addr, MdnsDeviceInfo> = HashMap::new();
    let Ok(mdns) = ServiceDaemon::new() else {
        return devices;
    };

    const SERVICES: &[&str] = &[
        "_companion-link._tcp.local.",
        "_airplay._tcp.local.",
        "_hap._tcp.local.",
        "_ipp._tcp.local.",
        "_googlecast._tcp.local.",
        "_sonos._tcp.local.",
        "_ssh._tcp.local.",
        "_http._tcp.local.",
    ];

    let receivers: Vec<_> = SERVICES
        .iter()
        .filter_map(|svc| mdns.browse(svc).ok())
        .collect();

    let deadline = Instant::now() + listen_duration;
    while Instant::now() < deadline {
        for rx in &receivers {
            while let Ok(ev) = rx.try_recv() {
                if let ServiceEvent::ServiceResolved(info) = ev {
                    let v4s: Vec<Ipv4Addr> = info
                        .get_addresses()
                        .iter()
                        .filter_map(|ip| match ip {
                            IpAddr::V4(v4) if is_private_home_ipv4(*v4) => Some(*v4),
                            _ => None,
                        })
                        .collect();
                    if v4s.is_empty() {
                        continue;
                    }

                    let friendly = info
                        .get_fullname()
                        .split('.')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string();

                    let props = info.get_properties();
                    let model = props
                        .get_property_val_str("model")
                        .or_else(|| props.get_property_val_str("md"))
                        .or_else(|| props.get_property_val_str("ty"))
                        .map(String::from);

                    let os_version = props
                        .get_property_val_str("osvers")
                        .or_else(|| props.get_property_val_str("rpOS"))
                        .map(String::from);

                    let os_family = infer_mdns_os_family(model.as_deref(), info.get_type());

                    for ip in v4s {
                        let entry = devices.entry(ip).or_default();
                        if entry.friendly_name.is_empty() && !friendly.is_empty() {
                            entry.friendly_name = friendly.clone();
                        }
                        if entry.model.is_none() && model.is_some() {
                            entry.model = model.clone();
                        }
                        if entry.os_family.is_none() && os_family.is_some() {
                            entry.os_family = os_family.clone();
                        }
                        if entry.os_version.is_none() && os_version.is_some() {
                            entry.os_version = os_version.clone();
                        }
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(60));
    }

    let _ = mdns.shutdown();
    devices
}

fn infer_mdns_os_family(model: Option<&str>, service_type: &str) -> Option<String> {
    if let Some(m) = model {
        let lower = m.to_ascii_lowercase();
        if lower.starts_with("iphone") {
            return Some("ios".to_string());
        }
        if lower.starts_with("ipad") {
            return Some("ipados".to_string());
        }
        if lower.starts_with("mac") || lower.starts_with("imac") {
            return Some("macos".to_string());
        }
        if lower.starts_with("appletv") {
            return Some("tvos".to_string());
        }
    }
    if service_type.contains("_companion-link") {
        return Some("apple".to_string());
    }
    None
}

/// Discover upstream private home routers / ISP gateways in cascaded ("double-NAT") setups:
/// `Computer -> Home Wi-Fi Router (hop 1) -> ISP Router / Modem (hop 2) -> Internet`.
///
/// Safety invariants:
/// - 100% unprivileged (`tracepath`/`traceroute` on Unix, `tracert` on Windows; max 4 hops).
/// - Stops IMMEDIATELY at the first non-RFC-1918 hop (CGNAT `100.64.0.0/10` or public IP).
/// - Discards upstream hops if hop 4 is still RFC 1918 (looks like a corporate/ISP internal WAN).
/// - Also gently checks the standard DOCSIS/fiber bridge-mode modem IP (`192.168.100.1`) if
///   the local subnet is different and it responds within `<= 400 ms`.
pub fn discover_upstream_gateways(
    local_gateway: Ipv4Addr,
    probe_timeout: Duration,
) -> Vec<UpstreamGateway> {
    if !is_private_home_ipv4(local_gateway) {
        return Vec::new();
    }

    let mut out = run_short_ttl_trace(local_gateway);

    // Bridge-mode cable/fiber modem fallback (`192.168.100.1` is standard DOCSIS management IP)
    let modem_ip = Ipv4Addr::new(192, 168, 100, 1);
    let local_is_100_subnet = local_gateway.octets()[0] == 192
        && local_gateway.octets()[1] == 168
        && local_gateway.octets()[2] == 100;
    let already_found = out.iter().any(|g| g.ip == modem_ip) || local_gateway == modem_ip;
    if !local_is_100_subnet && !already_found {
        let quick = probe_timeout.min(Duration::from_millis(400));
        let reachable = TcpStream::connect_timeout(&SocketAddr::from((modem_ip, 80)), quick).is_ok()
            || TcpStream::connect_timeout(&SocketAddr::from((modem_ip, 443)), quick).is_ok();
        if reachable {
            out.push(UpstreamGateway {
                ip: modem_ip,
                hop: 2,
                kind: UpstreamGatewayKind::BridgeModeModem,
            });
        }
    }

    out
}

fn run_short_ttl_trace(local_gateway: Ipv4Addr) -> Vec<UpstreamGateway> {
    #[cfg(target_os = "linux")]
    {
        // `tracepath` ships by default on Ubuntu/Debian and uses unprivileged UDP sockets.
        if let Ok(out) = std::process::Command::new("tracepath")
            .args(["-n", "-m", "4", "1.1.1.1"])
            .output()
        {
            if out.status.success() || !out.stdout.is_empty() {
                let text = String::from_utf8_lossy(&out.stdout);
                let parsed = parse_private_upstream_hops(&text, local_gateway);
                if !parsed.is_empty() {
                    return parsed;
                }
            }
        }
        if let Ok(out) = std::process::Command::new("traceroute")
            .args(["-n", "-m", "4", "-w", "1", "-q", "1", "1.1.1.1"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return parse_private_upstream_hops(&text, local_gateway);
        }
        Vec::new()
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = std::process::Command::new("tracert")
            .args(["-d", "-h", "4", "-w", "600", "1.1.1.1"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return parse_private_upstream_hops(&text, local_gateway);
        }
        Vec::new()
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("traceroute")
            .args(["-n", "-m", "4", "-w", "1", "-q", "1", "1.1.1.1"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return parse_private_upstream_hops(&text, local_gateway);
        }
        Vec::new()
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = local_gateway;
        Vec::new()
    }
}

/// Parse Linux `tracepath`, Unix `traceroute`, or Windows `tracert` output and return ONLY
/// private RFC 1918 upstream household routers (`hop >= 2`) before the first ISP/public hop.
///
/// Hard safety rails:
/// - Stops immediately upon encountering ANY non-RFC-1918 IP (including CGNAT `100.64.0.0/10`
///   and public IPs) so nothing beyond the home boundary is ever returned.
/// - If hop 4 is still an RFC 1918 IP (4+ consecutive private hops), returns empty because
///   the machine appears to be on a corporate or ISP-private multi-hop WAN rather than a home
///   double-NAT setup.
pub fn parse_private_upstream_hops(output: &str, local_gateway: Ipv4Addr) -> Vec<UpstreamGateway> {
    let mut hops: Vec<(u8, Ipv4Addr)> = Vec::new();
    let mut seen_hop_nums = std::collections::HashSet::new();

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Hop lines start with a hop index: `1:`, `2`, `1?:`, etc.
        let mut tokens = trimmed.split_whitespace();
        let Some(first_tok) = tokens.next() else {
            continue;
        };
        let hop_digits = first_tok.trim_end_matches([':', '?']);
        let Ok(hop_num) = hop_digits.parse::<u8>() else {
            continue;
        };
        if hop_num == 0 || hop_num > 4 {
            continue;
        }
        // Skip duplicate `1:` summary lines emitted by `tracepath`
        let rest_tokens: Vec<&str> = tokens.collect();
        let mut found_ip: Option<Ipv4Addr> = None;
        for tok in rest_tokens {
            let cleaned = tok.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
            if let Ok(ip) = cleaned.parse::<Ipv4Addr>() {
                found_ip = Some(ip);
                break;
            }
        }
        if let Some(ip) = found_ip {
            if seen_hop_nums.insert(hop_num) {
                hops.push((hop_num, ip));
            }
        }
    }

    hops.sort_by_key(|(h, _)| *h);

    let mut upstream = Vec::new();
    let mut seen_ips = std::collections::HashSet::new();
    seen_ips.insert(local_gateway);

    for (hop_num, ip) in hops {
        // Hard boundary stop: the first CGNAT (100.64.0.0/10) or public IP marks the ISP edge.
        if !is_private_home_ipv4(ip) {
            break;
        }
        if hop_num >= 4 {
            // 4+ consecutive private hops looks like a corporate or ISP-internal RFC1918 WAN.
            return Vec::new();
        }
        if hop_num >= 2 && seen_ips.insert(ip) {
            upstream.push(UpstreamGateway {
                ip,
                hop: hop_num,
                kind: UpstreamGatewayKind::CascadedIspRouter,
            });
        }
    }

    upstream
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_proc_net_arp_and_windows_arp_a() {
        let proc_arp = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         04:d4:c4:11:22:33     *        wlan0
192.168.1.55     0x1         0x0         00:00:00:00:00:00     *        wlan0
8.8.8.8          0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlan0
";
        let rows = parse_proc_net_arp(proc_arp);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ip, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(rows[0].mac.as_deref(), Some("04:d4:c4:11:22:33"));

        let win_arp = "\
Interface: 192.168.1.10 --- 0x6
  Internet Address      Physical Address      Type
  192.168.1.1           04-d4-c4-11-22-33     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
";
        let win_rows = parse_arp_a_output(win_arp);
        assert_eq!(win_rows.len(), 1);
        assert_eq!(win_rows[0].ip, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(win_rows[0].mac.as_deref(), Some("04-d4-c4-11-22-33"));
    }
}
