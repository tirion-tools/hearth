//! Surgical, strictly read-only local LAN & gateway fingerprinter.
//!
//! Security & safety invariants:
//! - Refuses any non-RFC-1918 IPv4 address before opening any socket.
//! - Zero credentials, zero brute force, zero exploit payloads — only standard single-request
//!   protocol handshakes (SSH greeting, HTTP `GET /`, RTSP `OPTIONS`, DNS `version.bind`, UPnP).
//! - Strict timeouts (default 900 ms) and strict byte caps (`<= 16 KiB` for HTTP/XML) so cheap
//!   routers and baby monitors are never stressed and malicious local banners cannot OOM Hearth.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

use hearth_intel::{DeviceFingerprint, ObservedService, UpnpPortForward};

/// Maximum HTTP/XML bytes read from any local router or gadget.
const MAX_LOCAL_HTTP_BYTES: usize = 16 * 1024;
const MAX_UPNP_XML_BYTES: usize = 64 * 1024;

/// Returns `true` strictly for private RFC 1918 home LAN IPv4 addresses
/// (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), excluding loopback, link-local,
/// CGNAT (`100.64.0.0/10`), multicast, broadcast, and all public internet IPs.
pub fn is_private_home_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[3] == 0 || o[3] == 255 {
        return false;
    }
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
}

/// Fingerprint a single private-LAN device (gateway router or home gadget).
pub fn fingerprint_lan_device(
    ip: Ipv4Addr,
    is_gateway: bool,
    timeout: Duration,
) -> DeviceFingerprint {
    let mut fp = DeviceFingerprint {
        id: if is_gateway {
            format!("gateway-{ip}")
        } else {
            format!("lan-{ip}")
        },
        label: ip.to_string(),
        ip: Some(ip.to_string()),
        is_gateway,
        is_local_host: false,
        ..Default::default()
    };

    if !is_private_home_ipv4(ip) {
        return fp;
    }

    // 1. SSH banner grab + KEXINIT legacy-crypto check (`TCP :22`) -> Dropbear, OpenSSH, ancient SSH
    if let Some((ssh, legacy_kex)) = probe_ssh_banner(ip, 22, timeout) {
        fp.services.push(ssh);
        if legacy_kex {
            push_unique_signal(&mut fp.legacy_signals, "ssh_legacy_kex_only");
        }
    }

    // 2. Telnet exposure check (`TCP :23`)
    if let Some(telnet) = probe_telnet(ip, 23, timeout) {
        fp.services.push(telnet);
    }

    // 3. HTTP admin banner (`TCP :80`, plus `:8080` on gateway) + static firmware build date
    let mut http_responded = false;
    let http_ports: &[u16] = if is_gateway { &[80, 8080] } else { &[80] };
    for &port in http_ports {
        if let Some(info) = probe_http_banner(ip, port, timeout) {
            http_responded = true;
            if let Some(svc) = info.service {
                fp.services.push(svc);
            }
            if fp.mac_vendor.is_none() {
                fp.mac_vendor = info.inferred_vendor;
            }
            if fp.model.is_none() {
                fp.model = info.inferred_model;
            }
            if fp.os_family.is_none() {
                fp.os_family = info.inferred_os_family;
            }
            if let Some(yr) = info.build_year {
                fp.firmware_build_year = Some(
                    fp.firmware_build_year
                        .map_or(yr, |prev| prev.min(yr)),
                );
            }
        }
    }
    if is_gateway && http_responded && fp.firmware_build_year.is_none() {
        if let Some(yr) = probe_http_favicon_build_year(ip, 80, timeout) {
            fp.firmware_build_year = Some(yr);
        }
    }

    // 4. Non-gateway LAN gadgets: RTSP camera / baby-monitor check (`TCP :554`)
    if !is_gateway {
        if let Some(rtsp) = probe_rtsp(ip, 554, timeout) {
            fp.services.push(rtsp);
        }
    }

    // 5. Gateway-only checks: DNS `version.bind`, UPnP IGD + kernel age, HTTPS TLS/X.509 fossils,
    //    and legacy protocol exposure (SMBv1 :445, TR-069 :7547, FTP :21)
    if is_gateway {
        if let Some(dns) = probe_dns_version_bind(ip, timeout) {
            fp.services.push(dns);
        }
        if let Some(upnp) = probe_gateway_upnp(ip, timeout) {
            if let Some(svc) = upnp.server_service {
                fp.services.push(svc);
            }
            if fp.mac_vendor.is_none() {
                fp.mac_vendor = upnp.manufacturer;
            }
            if fp.model.is_none() {
                fp.model = upnp.model_name;
            }
            if fp.kernel_version.is_none() {
                fp.kernel_version = upnp.kernel_version;
            }
            fp.upnp_forwarded_ports = upnp.forwarded_ports;
        }

        // HTTPS TLS version & X.509 certificate fossil check (`:443`, fallback `:8443`)
        let tls_info = probe_tls_fossils(ip, 443, timeout)
            .or_else(|| probe_tls_fossils(ip, 8443, timeout));
        if let Some(tls) = tls_info {
            for sig in tls.legacy_signals {
                push_unique_signal(&mut fp.legacy_signals, &sig);
            }
            if let Some(yr) = tls.cert_not_before_year {
                fp.firmware_build_year = Some(
                    fp.firmware_build_year
                        .map_or(yr, |prev| prev.min(yr)),
                );
            }
        } else if http_responded {
            push_unique_signal(&mut fp.legacy_signals, "http_only_admin");
        }

        // Legacy router protocol exposure (SMBv1, TR-069, FTP)
        let quick = timeout.min(Duration::from_millis(450));
        if probe_smbv1(ip, quick) {
            push_unique_signal(&mut fp.legacy_signals, "smbv1");
        }
        if probe_tcp_port_open(ip, 7547, quick) {
            push_unique_signal(&mut fp.legacy_signals, "tr069");
        }
        if probe_ftp_banner(ip, 21, quick) {
            push_unique_signal(&mut fp.legacy_signals, "ftp");
        }
    }

    fp
}

fn push_unique_signal(signals: &mut Vec<String>, tag: &str) {
    if !signals.iter().any(|s| s == tag) {
        signals.push(tag.to_string());
    }
}

// =========================================================================
// 1. SSH Banner Probe & Parser (Dropbear / OpenSSH / MikroTik / libssh)
// =========================================================================

fn probe_ssh_banner(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<(ObservedService, bool)> {
    if !is_private_home_ipv4(ip) {
        return None;
    }
    let addr = SocketAddr::from((ip, port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    let line = String::from_utf8_lossy(&buf[..n])
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let svc = parse_ssh_banner(&line, port)?;

    // Gently exchange client identification to read the server's unauthenticated SSH_MSG_KEXINIT
    // so we can spot 2008-era SSH daemons that only offer 1024-bit SHA-1 key exchange.
    let mut legacy_kex = false;
    let mut kex_bytes = Vec::new();
    if let Some(lf) = buf[..n].iter().position(|&b| b == b'\n') {
        if lf + 1 < n {
            kex_bytes.extend_from_slice(&buf[lf + 1..n]);
        }
    }
    if kex_bytes.len() < 24 && stream.write_all(b"SSH-2.0-HearthRadar_0.5\r\n").is_ok() {
        let _ = stream.set_read_timeout(Some(timeout.min(Duration::from_millis(300))));
        let mut kbuf = [0u8; 2048];
        if let Ok(kn) = stream.read(&mut kbuf) {
            kex_bytes.extend_from_slice(&kbuf[..kn]);
        }
    }
    if !kex_bytes.is_empty() {
        legacy_kex = parse_ssh_kexinit_is_legacy_only(&kex_bytes);
    }

    Some((svc, legacy_kex))
}

/// Inspect an RFC 4253 binary `SSH_MSG_KEXINIT` packet and return `true` when the server
/// offers only legacy SHA-1 Diffie-Hellman KEX (`group1-sha1` / `group14-sha1`) with zero
/// modern elliptic-curve or SHA-256 KEX algorithms.
pub fn parse_ssh_kexinit_is_legacy_only(raw: &[u8]) -> bool {
    // Packet framing: 4-byte packet_length, 1-byte padding_length, 1-byte msg_type (20), 16-byte cookie,
    // followed by 4-byte length + ASCII comma-separated `kex_algorithms` name-list.
    if raw.len() < 26 {
        return false;
    }
    let pkt_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if pkt_len < 22 || pkt_len > 32_768 {
        return false;
    }
    let msg_type = raw[5];
    if msg_type != 20 {
        return false;
    }
    let kex_len = u32::from_be_bytes([raw[22], raw[23], raw[24], raw[25]]) as usize;
    let end = match 26usize.checked_add(kex_len) {
        Some(e) if e <= raw.len() && kex_len <= 4096 => e,
        _ => return false,
    };
    let kex_list = String::from_utf8_lossy(&raw[26..end]).to_ascii_lowercase();
    let has_legacy_sha1 = kex_list.contains("diffie-hellman-group1-sha1")
        || kex_list.contains("diffie-hellman-group14-sha1");
    let has_modern = kex_list.contains("curve25519")
        || kex_list.contains("ecdh-sha2")
        || kex_list.contains("sha256")
        || kex_list.contains("sha512")
        || kex_list.contains("sntrup")
        || kex_list.contains("mlkem");
    has_legacy_sha1 && !has_modern
}

/// Parse an RFC 4253 SSH identification line (`SSH-2.0-dropbear_2025.88`, `SSH-2.0-OpenSSH_9.6p1 ...`).
pub fn parse_ssh_banner(banner: &str, port: u16) -> Option<ObservedService> {
    let trimmed = banner.trim();
    if !trimmed.starts_with("SSH-") {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    let (product, version) = if let Some(idx) = lower.find("dropbear") {
        let rest = &trimmed[idx + "dropbear".len()..];
        let ver = extract_banner_version(rest);
        ("dropbear".to_string(), ver)
    } else if let Some(idx) = lower.find("openssh") {
        let rest = &trimmed[idx + "openssh".len()..];
        let ver = extract_banner_version(rest);
        ("openssh".to_string(), ver)
    } else if let Some(idx) = lower.find("libssh") {
        let rest = &trimmed[idx + "libssh".len()..];
        let ver = extract_banner_version(rest);
        ("libssh".to_string(), ver)
    } else if lower.contains("rosssh") {
        ("mikrotik_ssh".to_string(), None)
    } else {
        ("ssh".to_string(), None)
    };

    Some(ObservedService {
        port,
        protocol: "tcp".to_string(),
        product,
        version,
        raw_banner: trimmed.chars().take(160).collect(),
        unauthenticated: false,
    })
}

// =========================================================================
// 2. Telnet Exposure Probe
// =========================================================================

fn probe_telnet(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<ObservedService> {
    if !is_private_home_ipv4(ip) {
        return None;
    }
    let addr = SocketAddr::from((ip, port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(350)));
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).unwrap_or(0);
    let readable: String = buf[..n]
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || b == b' ')
        .map(|&b| b as char)
        .take(120)
        .collect();
    Some(ObservedService {
        port,
        protocol: "tcp".to_string(),
        product: "telnet".to_string(),
        version: None,
        raw_banner: if readable.is_empty() {
            "TCP :23 Telnet port open".to_string()
        } else {
            readable
        },
        unauthenticated: false,
    })
}

// =========================================================================
// 3. HTTP Admin Banner Probe & Parser (Boa / GoAhead / ASUS / Netgear / LuCI)
// =========================================================================

#[derive(Debug, Default, PartialEq, Eq)]
pub struct HttpFingerprint {
    pub service: Option<ObservedService>,
    pub inferred_vendor: Option<String>,
    pub inferred_model: Option<String>,
    pub inferred_os_family: Option<String>,
    pub build_year: Option<u16>,
}

fn probe_http_banner(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<HttpFingerprint> {
    if !is_private_home_ipv4(ip) {
        return None;
    }
    let addr = SocketAddr::from((ip, port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!("GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: HearthRadar/0.5\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;

    let mut raw = Vec::new();
    let _ = (&mut stream).take(MAX_LOCAL_HTTP_BYTES as u64).read_to_end(&mut raw);
    if raw.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(&raw);
    parse_http_response(&text, port)
}

/// Issue a tiny `HEAD /favicon.ico` on the home router to read its SquashFS `Last-Modified` year
/// when the dynamic CGI homepage omitted `Last-Modified`.
fn probe_http_favicon_build_year(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<u16> {
    if !is_private_home_ipv4(ip) {
        return None;
    }
    let mut stream =
        TcpStream::connect_timeout(&SocketAddr::from((ip, port)), timeout.min(Duration::from_millis(450)))
            .ok()?;
    let _ = stream.set_read_timeout(Some(timeout.min(Duration::from_millis(450))));
    let _ = stream.set_write_timeout(Some(timeout.min(Duration::from_millis(450))));
    let req = format!("HEAD /favicon.ico HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = [0u8; 2048];
    let n = stream.read(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw[..n]);
    for line in text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("last-modified") {
                return parse_http_date_year(v.trim());
            }
        }
    }
    None
}

/// Parse an HTTP response from a local router, NAS, camera, or baby monitor.
pub fn parse_http_response(raw: &str, port: u16) -> Option<HttpFingerprint> {
    if !raw.starts_with("HTTP/") {
        return None;
    }
    let (headers, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or((raw, ""));

    let mut server_hdr: Option<String> = None;
    let mut auth_realm: Option<String> = None;
    let mut last_modified_year: Option<u16> = None;

    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "server" && !val.is_empty() {
                server_hdr = Some(val.to_string());
            } else if kl == "www-authenticate" {
                if let Some(r) = extract_quoted_value(val, "realm=") {
                    auth_realm = Some(r);
                }
            } else if kl == "last-modified" && last_modified_year.is_none() {
                last_modified_year = parse_http_date_year(val);
            }
        }
    }

    let title = extract_html_tag(body, "title");
    let mut fp = HttpFingerprint::default();

    if let Some(srv) = &server_hdr {
        let lower = srv.to_ascii_lowercase();
        let (product, version) = if let Some(i) = lower.find("boa") {
            ("boa".to_string(), extract_banner_version(&srv[i + 3..]))
        } else if let Some(i) = lower.find("goahead") {
            ("goahead".to_string(), extract_banner_version(&srv[i + 7..]))
        } else if let Some(i) = lower.find("rompager") {
            ("rompager".to_string(), extract_banner_version(&srv[i + 8..]))
        } else if let Some(i) = lower.find("lighttpd") {
            ("lighttpd".to_string(), extract_banner_version(&srv[i + 8..]))
        } else if let Some(i) = lower.find("mini_httpd") {
            ("mini_httpd".to_string(), extract_banner_version(&srv[i + 10..]))
        } else if let Some(i) = lower.find("micro_httpd") {
            ("micro_httpd".to_string(), extract_banner_version(&srv[i + 11..]))
        } else if let Some(i) = lower.find("thttpd") {
            ("thttpd".to_string(), extract_banner_version(&srv[i + 6..]))
        } else if let Some(i) = lower.find("mathopd") {
            ("mathopd".to_string(), extract_banner_version(&srv[i + 7..]))
        } else if let Some(i) = lower.find("appweb") {
            ("appweb".to_string(), extract_banner_version(&srv[i + 6..]))
        } else if lower.contains("uhttpd") {
            ("uhttpd".to_string(), None)
        } else if let Some(i) = lower.find("nginx") {
            ("nginx".to_string(), extract_banner_version(&srv[i + 5..]))
        } else {
            ("http".to_string(), None)
        };
        fp.service = Some(ObservedService {
            port,
            protocol: "tcp".to_string(),
            product,
            version,
            raw_banner: format!("Server: {}", srv.chars().take(120).collect::<String>()),
            unauthenticated: false,
        });
    }

    // Infer router/NAS/camera vendor & model from realm + HTML title + Server header
    let clue = format!(
        "{} {} {}",
        auth_realm.as_deref().unwrap_or(""),
        title.as_deref().unwrap_or(""),
        server_hdr.as_deref().unwrap_or("")
    );
    let clue_lower = clue.to_ascii_lowercase();

    if clue_lower.contains("openwrt") || clue_lower.contains("luci") {
        fp.inferred_os_family = Some("openwrt".to_string());
    } else if clue_lower.contains("dd-wrt") || clue_lower.contains("ddwrt") {
        fp.inferred_os_family = Some("ddwrt".to_string());
    }

    for (needle, vendor) in [
        ("zbtlink", "Zbtlink"),
        ("zhibotong", "Zbtlink"),
        ("wiflyer", "Zbtlink"),
        ("we826", "Zbtlink"),
        ("we1326", "Zbtlink"),
        ("we2805", "Zbtlink"),
        ("wg3526", "Zbtlink"),
        ("wg1608", "Zbtlink"),
        ("cpe2801", "Zbtlink"),
        ("asus", "ASUSTeK"),
        ("rt-ax", "ASUSTeK"),
        ("rt-ac", "ASUSTeK"),
        ("netgear", "Netgear"),
        ("tp-link", "TP-Link"),
        ("archer ", "TP-Link"),
        ("synology", "Synology"),
        ("diskstation", "Synology"),
        ("qnap", "QNAP"),
        ("openwrt", "OpenWrt"),
        ("luci", "OpenWrt"),
        ("mikrotik", "MikroTik"),
        ("hikvision", "Hikvision"),
        ("reolink", "Reolink"),
        ("ubiquiti", "Ubiquiti"),
        ("unifi", "Ubiquiti"),
        ("fritz!box", "AVM Fritz!Box"),
        ("d-link", "D-Link"),
        ("linksys", "Linksys"),
        ("bell ", "Bell"),
        ("home hub", "Bell"),
        ("giga hub", "Bell"),
        ("rogers", "Rogers"),
        ("ignite", "Rogers"),
        ("xfinity", "Xfinity"),
        ("comcast", "Xfinity"),
        ("at&t", "AT&T"),
        ("bgw", "AT&T"),
        ("arris", "Arris"),
        ("surfboard", "Arris"),
        ("hitron", "Hitron"),
        ("technicolor", "Technicolor"),
        ("sagemcom", "Sagemcom"),
        ("motorola", "Motorola"),
        ("nokia", "Nokia"),
        ("huawei", "Huawei"),
        ("zte", "ZTE"),
        ("eero", "eero"),
    ] {
        if clue_lower.contains(needle) {
            fp.inferred_vendor = Some(vendor.to_string());
            break;
        }
    }

    fp.inferred_model = auth_realm
        .filter(|r| r.len() >= 3 && r.len() <= 64)
        .or_else(|| title.filter(|t| t.len() >= 3 && t.len() <= 64));
    fp.build_year = last_modified_year.or_else(|| extract_max_copyright_year(body));

    Some(fp)
}

/// Extract a 4-digit year (`1995..=2035`) from an HTTP `Last-Modified` date header.
pub fn parse_http_date_year(date_val: &str) -> Option<u16> {
    for tok in date_val.split(|c: char| !c.is_ascii_digit()) {
        if tok.len() == 4 {
            if let Ok(yr) = tok.parse::<u16>() {
                if (1995..=2035).contains(&yr) {
                    return Some(yr);
                }
            }
        }
    }
    None
}

/// Extract the newest 4-digit year (`1995..=2035`) mentioned near a copyright notice in HTML.
fn extract_max_copyright_year(html: &str) -> Option<u16> {
    let lower = html.to_ascii_lowercase();
    let mut newest: Option<u16> = None;
    for marker in ["copyright", "&copy;", "\u{00a9}"] {
        let mut offset = 0usize;
        while let Some(pos) = lower[offset..].find(marker) {
            let start = offset + pos + marker.len();
            let end = (start + 48).min(lower.len());
            let slice = &lower[start..end];
            for tok in slice.split(|c: char| !c.is_ascii_digit()) {
                if tok.len() == 4 {
                    if let Ok(yr) = tok.parse::<u16>() {
                        if (1995..=2035).contains(&yr) {
                            newest = Some(newest.map_or(yr, |prev| prev.max(yr)));
                        }
                    }
                }
            }
            offset = start;
        }
    }
    newest
}

// =========================================================================
// 4. RTSP Camera / Baby-Monitor Probe (`TCP :554`)
// =========================================================================

fn probe_rtsp(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<ObservedService> {
    if !is_private_home_ipv4(ip) {
        return None;
    }
    let addr = SocketAddr::from((ip, port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!("OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 1\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;

    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    parse_rtsp_response(&text, port)
}

/// Parse an RTSP `OPTIONS` response from a local IP camera or baby monitor.
pub fn parse_rtsp_response(resp: &str, port: u16) -> Option<ObservedService> {
    let first_line = resp.lines().next()?.trim();
    if !first_line.starts_with("RTSP/") {
        return None;
    }
    let unauthenticated = first_line.contains(" 200 ");
    let server = resp
        .lines()
        .skip(1)
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("server").then(|| v.trim().to_string())
        })
        .unwrap_or_else(|| first_line.to_string());

    Some(ObservedService {
        port,
        protocol: "tcp".to_string(),
        product: "rtsp".to_string(),
        version: None,
        raw_banner: server.chars().take(120).collect(),
        unauthenticated,
    })
}

// =========================================================================
// 5. Router DNS `version.bind` CHAOS TXT Query (Catches `dnsmasq`!)
// =========================================================================

fn probe_dns_version_bind(gateway_ip: Ipv4Addr, timeout: Duration) -> Option<ObservedService> {
    if !is_private_home_ipv4(gateway_ip) {
        return None;
    }
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let query = build_version_bind_query(0x4D4B);
    sock.send_to(&query, SocketAddr::from((gateway_ip, 53))).ok()?;
    let mut resp = [0u8; 512];
    let (n, src) = sock.recv_from(&mut resp).ok()?;
    if src.ip() != gateway_ip {
        return None;
    }
    let txt = parse_dns_txt_answer(&resp[..n], 0x4D4B)?;
    parse_dns_version_string(&txt)
}

/// Build an RFC 1035 CHAOS TXT query for `version.bind`.
pub fn build_version_bind_query(txid: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(30);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // Standard query, RD=1
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // QDCOUNT=1
    // QNAME: 7 "version" 4 "bind" 0
    pkt.push(7);
    pkt.extend_from_slice(b"version");
    pkt.push(4);
    pkt.extend_from_slice(b"bind");
    pkt.push(0);
    pkt.extend_from_slice(&16u16.to_be_bytes()); // QTYPE = TXT (16)
    pkt.extend_from_slice(&3u16.to_be_bytes()); // QCLASS = CH (3)
    pkt
}

/// Extract the first TXT character-string from an RFC 1035 DNS response packet.
pub fn parse_dns_txt_answer(pkt: &[u8], expected_txid: u16) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return None;
    }
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount == 0 {
        return None;
    }
    // Skip question section
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        pos = pos.checked_add(4)?;
        if pos > pkt.len() {
            return None;
        }
    }
    // Parse answer records looking for TXT (type 16)
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return None;
        }
        if rtype == 16 && rdlen >= 2 {
            let slen = pkt[pos] as usize;
            if 1 + slen <= rdlen {
                let s = String::from_utf8_lossy(&pkt[pos + 1..pos + 1 + slen])
                    .trim()
                    .to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
        pos += rdlen;
    }
    None
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0;
    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return pos.checked_add(2).filter(|&p| p <= pkt.len());
        }
        pos = pos.checked_add(1 + len as usize)?;
        jumps += 1;
        if jumps > 64 {
            return None;
        }
    }
    None
}

/// Parse a `version.bind` TXT response (`dnsmasq-2.80`, `unbound 1.19.0`, etc.).
pub fn parse_dns_version_string(txt: &str) -> Option<ObservedService> {
    let lower = txt.to_ascii_lowercase();
    let (product, version) = if let Some(i) = lower.find("dnsmasq") {
        ("dnsmasq".to_string(), extract_banner_version(&txt[i + 7..]))
    } else if let Some(i) = lower.find("unbound") {
        ("unbound".to_string(), extract_banner_version(&txt[i + 7..]))
    } else if let Some(i) = lower.find("bind") {
        ("bind".to_string(), extract_banner_version(&txt[i + 4..]))
    } else {
        return None;
    };
    Some(ObservedService {
        port: 53,
        protocol: "udp".to_string(),
        product,
        version,
        raw_banner: txt.chars().take(120).collect(),
        unauthenticated: false,
    })
}

// =========================================================================
// 6. Gateway UPnP / SSDP Audit (`rootDesc.xml` + `GetGenericPortMappingEntry`)
// =========================================================================

#[derive(Debug, Default)]
pub struct UpnpGatewayInfo {
    pub server_service: Option<ObservedService>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub kernel_version: Option<String>,
    pub forwarded_ports: Vec<UpnpPortForward>,
}

fn probe_gateway_upnp(gateway_ip: Ipv4Addr, timeout: Duration) -> Option<UpnpGatewayInfo> {
    if !is_private_home_ipv4(gateway_ip) {
        return None;
    }
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sock.set_read_timeout(Some(timeout));
    let msearch = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 1\r\n",
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n",
        "\r\n"
    );
    // Send unicast directly to the gateway first (reliable even if multicast is filtered)
    let _ = sock.send_to(msearch.as_bytes(), SocketAddr::from((gateway_ip, 1900)));
    let _ = sock.send_to(msearch.as_bytes(), "239.255.255.250:1900");

    let mut buf = [0u8; 2048];
    let mut location: Option<String> = None;
    let mut server_hdr: Option<String> = None;

    for _ in 0..4 {
        let Ok((n, src)) = sock.recv_from(&mut buf) else {
            break;
        };
        if src.ip() != gateway_ip {
            continue;
        }
        let resp = String::from_utf8_lossy(&buf[..n]);
        for line in resp.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                if kl == "location" {
                    location = Some(v.trim().to_string());
                } else if kl == "server" {
                    server_hdr = Some(v.trim().to_string());
                }
            }
        }
        if location.is_some() {
            break;
        }
    }

    let mut info = UpnpGatewayInfo::default();
    if let Some(srv) = &server_hdr {
        info.server_service = parse_upnp_server_header(srv);
        info.kernel_version = extract_linux_kernel_version(srv);
    }

    // SSRF guardrail: ONLY fetch LOCATION XML if it points to the exact private gateway IP!
    if let Some(loc) = location {
        if let Ok(parsed) = url::Url::parse(&loc) {
            let host_matches = parsed
                .host_str()
                .and_then(|h| h.parse::<Ipv4Addr>().ok())
                .is_some_and(|h| h == gateway_ip && is_private_home_ipv4(h));
            if host_matches && parsed.scheme() == "http" {
                let port = parsed.port().unwrap_or(80);
                let path = parsed.path();
                if let Some(xml) =
                    fetch_local_http_get_limited(gateway_ip, port, path, timeout, MAX_UPNP_XML_BYTES)
                {
                    let desc = parse_upnp_root_desc(&xml);
                    info.manufacturer = desc.manufacturer;
                    info.model_name = desc.model_name;
                    if let Some((ctrl_path, svc_type)) = desc.wan_control {
                        info.forwarded_ports =
                            query_upnp_port_mappings(gateway_ip, port, &ctrl_path, &svc_type, timeout);
                    }
                }
            }
        }
    }

    if info.server_service.is_none()
        && info.manufacturer.is_none()
        && info.model_name.is_none()
        && info.kernel_version.is_none()
        && info.forwarded_ports.is_empty()
    {
        None
    } else {
        Some(info)
    }
}

/// Extract an embedded Linux kernel version (`2.6.36`, `3.10.14`, `4.14.180`) from a UPnP/SSDP
/// `SERVER:` banner such as `Linux/2.6.36 UPnP/1.1 MiniUPnPd/1.9`.
pub fn extract_linux_kernel_version(server: &str) -> Option<String> {
    let lower = server.to_ascii_lowercase();
    let idx = lower.find("linux/")?;
    extract_banner_version(&server[idx + 6..])
}

// =========================================================================
// 7. Pure-Rust HTTPS TLS & X.509 Certificate Fossil Probe (`:443` / `:8443`)
// =========================================================================

#[derive(Debug, Default, PartialEq, Eq)]
pub struct TlsFossilInfo {
    pub legacy_signals: Vec<String>,
    pub cert_not_before_year: Option<u16>,
}

fn probe_tls_fossils(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<TlsFossilInfo> {
    if !is_private_home_ipv4(ip) {
        return None;
    }
    let mut stream = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let ch = build_tls_probe_client_hello();
    stream.write_all(&ch).ok()?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let max_read = 16 * 1024;
    while raw.len() < max_read {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() >= 1024 && has_tls_server_hello_done_or_cert(&raw) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if raw.len() < 5 || raw[0] != 0x16 {
        return None;
    }
    Some(parse_tls_server_records(&raw))
}

fn build_tls_probe_client_hello() -> Vec<u8> {
    // Minimal RFC 5246 TLS 1.2 ClientHello offering modern + legacy RSA/ECDHE ciphers
    // so both modern routers and 2008 OpenSSL 0.9.8 boxes respond with ServerHello + Certificate.
    let ciphers: &[u16] = &[
        0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xC030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xC013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
        0x009C, // TLS_RSA_WITH_AES_128_GCM_SHA256
        0x002F, // TLS_RSA_WITH_AES_128_CBC_SHA
        0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
        0x000A, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
    ];
    let mut body = Vec::with_capacity(96);
    body.extend_from_slice(&[0x03, 0x03]); // Client version TLS 1.2
    body.extend_from_slice(&[0x48; 32]); // Deterministic non-secret client random
    body.push(0x00); // Session ID length = 0
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // Compression methods: null

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // HandshakeType::ClientHello
    let blen = body.len();
    hs.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16); // ContentType::Handshake
    rec.extend_from_slice(&[0x03, 0x01]); // Record version TLS 1.0 for max backwards compat
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn has_tls_server_hello_done_or_cert(raw: &[u8]) -> bool {
    let mut pos = 0usize;
    let mut saw_cert = false;
    while pos + 5 <= raw.len() {
        let ctype = raw[pos];
        let rlen = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
        pos += 5;
        if pos + rlen > raw.len() {
            break;
        }
        if ctype == 0x16 {
            let mut hpos = pos;
            let rend = pos + rlen;
            while hpos + 4 <= rend {
                let htype = raw[hpos];
                let hlen = ((raw[hpos + 1] as usize) << 16)
                    | ((raw[hpos + 2] as usize) << 8)
                    | (raw[hpos + 3] as usize);
                if htype == 0x0B && hpos + 4 + hlen <= rend {
                    saw_cert = true;
                }
                if htype == 0x0E {
                    return true;
                }
                hpos = match hpos.checked_add(4 + hlen) {
                    Some(v) => v,
                    None => break,
                };
            }
        }
        pos += rlen;
    }
    saw_cert
}

/// Parse TLS Handshake records (`ServerHello` + leaf `Certificate`) to detect TLS 1.0/1.1,
/// SHA-1/MD5 certificate signatures, RSA-1024 keys, and certificate `notBefore` year.
pub fn parse_tls_server_records(raw: &[u8]) -> TlsFossilInfo {
    let mut info = TlsFossilInfo::default();
    let mut handshake_stream = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= raw.len() {
        let ctype = raw[pos];
        let rlen = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
        pos += 5;
        let end = (pos + rlen).min(raw.len());
        if ctype == 0x16 {
            handshake_stream.extend_from_slice(&raw[pos..end]);
        }
        pos = end;
        if handshake_stream.len() >= 16 * 1024 {
            break;
        }
    }

    let mut hpos = 0usize;
    while hpos + 4 <= handshake_stream.len() {
        let htype = handshake_stream[hpos];
        let hlen = ((handshake_stream[hpos + 1] as usize) << 16)
            | ((handshake_stream[hpos + 2] as usize) << 8)
            | (handshake_stream[hpos + 3] as usize);
        hpos += 4;
        if hpos + hlen > handshake_stream.len() {
            break;
        }
        let body = &handshake_stream[hpos..hpos + hlen];
        if htype == 0x02 && body.len() >= 2 {
            // ServerHello negotiated version
            match (body[0], body[1]) {
                (0x03, 0x00) | (0x03, 0x01) => push_unique_signal(&mut info.legacy_signals, "tls_1_0"),
                (0x03, 0x02) => push_unique_signal(&mut info.legacy_signals, "tls_1_1"),
                _ => {}
            }
        } else if htype == 0x0B && body.len() >= 6 {
            // Certificate message: 3-byte total list len, then 3-byte first cert len + DER bytes
            let cert_len =
                ((body[3] as usize) << 16) | ((body[4] as usize) << 8) | (body[5] as usize);
            if 6 + cert_len <= body.len() {
                let cert_der = &body[6..6 + cert_len];
                let cert_info = parse_x509_cert_fossils(cert_der);
                for sig in cert_info.legacy_signals {
                    push_unique_signal(&mut info.legacy_signals, &sig);
                }
                if info.cert_not_before_year.is_none() {
                    info.cert_not_before_year = cert_info.cert_not_before_year;
                }
            }
        }
        hpos += hlen;
    }
    info
}

/// Minimal bounds-checked DER X.509 certificate fossil inspector (zero `unsafe`, zero panics):
/// detects MD5/SHA-1 signatures, RSA-1024 keys, and `notBefore` year.
pub fn parse_x509_cert_fossils(der: &[u8]) -> TlsFossilInfo {
    let mut info = TlsFossilInfo::default();
    let Some((0x30, cert_seq, _)) = read_der_tlv(der) else {
        return info;
    };
    let Some((0x30, tbs, _)) = read_der_tlv(cert_seq) else {
        return info;
    };

    let mut cur = tbs;
    // Optional [0] EXPLICIT version
    if let Some((0xA0, _, rest)) = read_der_tlv(cur) {
        cur = rest;
    }
    // serialNumber
    let Some((_, _, rest)) = read_der_tlv(cur) else {
        return info;
    };
    cur = rest;
    // signature AlgorithmIdentifier SEQUENCE
    let Some((0x30, sig_alg, rest)) = read_der_tlv(cur) else {
        return info;
    };
    cur = rest;
    if let Some((0x06, oid, _)) = read_der_tlv(sig_alg) {
        // 1.2.840.113549.1.1.4 = md5WithRSAEncryption
        if oid == [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04] {
            push_unique_signal(&mut info.legacy_signals, "cert_md5");
        }
        // 1.2.840.113549.1.1.5 = sha1WithRSAEncryption, 1.2.840.10045.4.1 = ecdsa-with-SHA1
        if oid == [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05]
            || oid == [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01]
        {
            push_unique_signal(&mut info.legacy_signals, "cert_sha1");
        }
    }
    // issuer
    let Some((_, _, rest)) = read_der_tlv(cur) else {
        return info;
    };
    cur = rest;
    // validity SEQUENCE { notBefore, notAfter }
    let Some((0x30, validity, rest)) = read_der_tlv(cur) else {
        return info;
    };
    cur = rest;
    if let Some((tag, nb_bytes, _)) = read_der_tlv(validity) {
        info.cert_not_before_year = parse_asn1_time_year(tag, nb_bytes);
    }
    // subject
    let Some((_, _, rest)) = read_der_tlv(cur) else {
        return info;
    };
    cur = rest;
    // subjectPublicKeyInfo SEQUENCE { algorithm, subjectPublicKey BIT STRING }
    if let Some((0x30, spki, _)) = read_der_tlv(cur) {
        if let Some((0x30, alg_seq, spki_rest)) = read_der_tlv(spki) {
            // 1.2.840.113549.1.1.1 = rsaEncryption
            let is_rsa = read_der_tlv(alg_seq)
                .is_some_and(|(t, oid, _)| {
                    t == 0x06 && oid == [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]
                });
            if is_rsa {
                if let Some((0x03, bit_str, _)) = read_der_tlv(spki_rest) {
                    // First byte of BIT STRING is unused-bits count (must be 0)
                    if bit_str.len() > 2 && bit_str[0] == 0 {
                        if let Some((0x30, rsa_pub, _)) = read_der_tlv(&bit_str[1..]) {
                            if let Some((0x02, modulus, _)) = read_der_tlv(rsa_pub) {
                                let trimmed = modulus.strip_prefix(&[0x00]).unwrap_or(modulus);
                                if !trimmed.is_empty() && trimmed.len() <= 128 {
                                    push_unique_signal(&mut info.legacy_signals, "cert_rsa_1024");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    info
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, header_len) = if (first_len & 0x80) == 0 {
        (first_len as usize, 2usize)
    } else {
        let count = (first_len & 0x7F) as usize;
        if count == 0 || count > 3 || 2 + count > input.len() {
            return None;
        }
        let mut l = 0usize;
        for &b in &input[2..2 + count] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + count)
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[header_len..end], &input[end..]))
}

fn parse_asn1_time_year(tag: u8, bytes: &[u8]) -> Option<u16> {
    let s = std::str::from_utf8(bytes).ok()?;
    match tag {
        // UTCTime: YYMMDD... (RFC 5280: >=50 -> 19xx, <50 -> 20xx)
        0x17 if s.len() >= 6 => {
            let yy: u16 = s[0..2].parse().ok()?;
            let yr = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (1995..=2035).contains(&yr).then_some(yr)
        }
        // GeneralizedTime: YYYYMMDD...
        0x18 if s.len() >= 8 => {
            let yr: u16 = s[0..4].parse().ok()?;
            (1995..=2035).contains(&yr).then_some(yr)
        }
        _ => None,
    }
}

// =========================================================================
// 8. Legacy Router Protocol Exposure (SMBv1 :445, TR-069 :7547, FTP :21)
// =========================================================================

fn probe_smbv1(ip: Ipv4Addr, timeout: Duration) -> bool {
    if !is_private_home_ipv4(ip) {
        return false;
    }
    let Ok(mut stream) = TcpStream::connect_timeout(&SocketAddr::from((ip, 445)), timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    // Standard 47-byte NetBIOS + SMBv1-only SMB_COM_NEGOTIATE (`NT LM 0.12`)
    const SMBV1_NEGOTIATE: &[u8] = &[
        0x00, 0x00, 0x00, 0x2F, // NetBIOS session length = 47
        0xFF, b'S', b'M', b'B', // SMBv1 magic
        0x72, // SMB_COM_NEGOTIATE
        0x00, 0x00, 0x00, 0x00, // Status
        0x18, // Flags
        0x53, 0xC8, // Flags2
        0x00, 0x00, // PIDHigh
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Signature
        0x00, 0x00, // Reserved
        0x00, 0x00, // TID
        0xFE, 0xFF, // PIDLow
        0x00, 0x00, // UID
        0x00, 0x00, // MID
        0x00, // WordCount = 0
        0x0C, 0x00, // ByteCount = 12
        0x02, b'N', b'T', b' ', b'L', b'M', b' ', b'0', b'.', b'1', b'2', 0x00,
    ];
    if stream.write_all(SMBV1_NEGOTIATE).is_err() {
        return false;
    }
    let mut resp = [0u8; 128];
    let Ok(n) = stream.read(&mut resp) else {
        return false;
    };
    parse_smbv1_negotiate_response(&resp[..n])
}

/// Return `true` when an SMB server accepts the SMBv1 (`NT LM 0.12`) dialect.
pub fn parse_smbv1_negotiate_response(resp: &[u8]) -> bool {
    // NetBIOS (4 bytes) + SMB header (32 bytes) + WordCount (1 byte) + DialectIndex (2 bytes) = 39 bytes
    if resp.len() < 39 {
        return false;
    }
    if &resp[4..8] != b"\xFFSMB" || resp[8] != 0x72 {
        return false;
    }
    let status = u32::from_le_bytes([resp[9], resp[10], resp[11], resp[12]]);
    let word_count = resp[36];
    let dialect_idx = u16::from_le_bytes([resp[37], resp[38]]);
    status == 0 && word_count >= 1 && dialect_idx != 0xFFFF
}

fn probe_tcp_port_open(ip: Ipv4Addr, port: u16, timeout: Duration) -> bool {
    is_private_home_ipv4(ip)
        && TcpStream::connect_timeout(&SocketAddr::from((ip, port)), timeout).is_ok()
}

fn probe_ftp_banner(ip: Ipv4Addr, port: u16, timeout: Duration) -> bool {
    if !is_private_home_ipv4(ip) {
        return false;
    }
    let Ok(mut stream) = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let mut buf = [0u8; 128];
    let n = stream.read(&mut buf).unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).trim_start().starts_with("220")
}

/// Parse a UPnP `SERVER:` header (`Linux/4.14 UPnP/1.1 MiniUPnPd/2.1`).
pub fn parse_upnp_server_header(server: &str) -> Option<ObservedService> {
    let lower = server.to_ascii_lowercase();
    let idx = lower.find("miniupnpd")?;
    let version = extract_banner_version(&server[idx + "miniupnpd".len()..]);
    Some(ObservedService {
        port: 1900,
        protocol: "udp".to_string(),
        product: "miniupnpd".to_string(),
        version,
        raw_banner: server.chars().take(120).collect(),
        unauthenticated: false,
    })
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct UpnpRootDesc {
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub firmware_version: Option<String>,
    pub wan_control: Option<(String, String)>,
}

/// Extract friendlyName, manufacturer, modelName, modelNumber, firmwareVersion, and
/// WANIPConnection/WANPPPConnection controlURL from UPnP device description XML.
pub fn parse_upnp_root_desc(xml: &str) -> UpnpRootDesc {
    let friendly_name = extract_html_tag(xml, "friendlyName");
    let manufacturer = extract_html_tag(xml, "manufacturer");
    let model_number = extract_html_tag(xml, "modelNumber");
    let model_name = extract_html_tag(xml, "modelName")
        .or_else(|| model_number.clone())
        .or_else(|| friendly_name.clone());
    let firmware_version = extract_html_tag(xml, "firmwareVersion")
        .or_else(|| extract_html_tag(xml, "softwareVersion"))
        .or_else(|| extract_html_tag(xml, "swVersion"));

    let mut wan_control = None;
    for chunk in xml.split("<service>") {
        let svc_type = extract_html_tag(chunk, "serviceType");
        let ctrl_url = extract_html_tag(chunk, "controlURL");
        if let (Some(st), Some(cu)) = (svc_type, ctrl_url) {
            if st.contains("WANIPConnection") || st.contains("WANPPPConnection") {
                let clean_path = if cu.starts_with('/') {
                    cu
                } else {
                    format!("/{cu}")
                };
                wan_control = Some((clean_path, st));
                break;
            }
        }
    }

    UpnpRootDesc {
        friendly_name,
        manufacturer,
        model_name,
        model_number,
        firmware_version,
        wan_control,
    }
}

pub(crate) fn fetch_local_http_get_limited(
    ip: Ipv4Addr,
    port: u16,
    path: &str,
    timeout: Duration,
    max_bytes: usize,
) -> Option<String> {
    if !is_private_home_ipv4(ip) {
        return None;
    }
    if path.contains('\r') || path.contains('\n') || !path.starts_with('/') || path.len() > 256 {
        return None;
    }
    let mut stream = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!("GET {path} HTTP/1.0\r\nHost: {ip}:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    let _ = (&mut stream).take(max_bytes as u64).read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let (_, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))?;
    Some(body.to_string())
}

fn query_upnp_port_mappings(
    ip: Ipv4Addr,
    port: u16,
    control_path: &str,
    service_type: &str,
    timeout: Duration,
) -> Vec<UpnpPortForward> {
    let mut out = Vec::new();
    for idx in 0..16u32 {
        let soap = format!(
            "<?xml version=\"1.0\"?>\
             <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
             s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
             <s:Body><u:GetGenericPortMappingEntry xmlns:u=\"{service_type}\">\
             <NewPortMappingIndex>{idx}</NewPortMappingIndex>\
             </u:GetGenericPortMappingEntry></s:Body></s:Envelope>"
        );
        let req = format!(
            "POST {control_path} HTTP/1.0\r\n\
             Host: {ip}:{port}\r\n\
             Content-Type: text/xml; charset=\"utf-8\"\r\n\
             SOAPAction: \"{service_type}#GetGenericPortMappingEntry\"\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{soap}",
            soap.len()
        );
        let Ok(mut stream) = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), timeout)
        else {
            break;
        };
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        if stream.write_all(req.as_bytes()).is_err() {
            break;
        }
        let mut raw = Vec::new();
        let _ = (&mut stream).take(8192).read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw);
        if !text.starts_with("HTTP/1.0 200") && !text.starts_with("HTTP/1.1 200") {
            break;
        }
        if let Some(pf) = parse_upnp_port_mapping_xml(&text) {
            out.push(pf);
        } else {
            break;
        }
    }
    out
}

/// Parse one `GetGenericPortMappingEntryResponse` SOAP XML body.
pub fn parse_upnp_port_mapping_xml(xml: &str) -> Option<UpnpPortForward> {
    let ext_port: u16 = extract_html_tag(xml, "NewExternalPort")?.parse().ok()?;
    let int_port: u16 = extract_html_tag(xml, "NewInternalPort")
        .and_then(|s| s.parse().ok())
        .unwrap_or(ext_port);
    let protocol = extract_html_tag(xml, "NewProtocol").unwrap_or_else(|| "TCP".to_string());
    let internal_client =
        extract_html_tag(xml, "NewInternalClient").unwrap_or_else(|| "unknown".to_string());
    let description = extract_html_tag(xml, "NewPortMappingDescription").unwrap_or_default();
    Some(UpnpPortForward {
        external_port: ext_port,
        internal_port: int_port,
        protocol,
        internal_client,
        description,
    })
}

// =========================================================================
// Helpers
// =========================================================================

fn extract_banner_version(after_product: &str) -> Option<String> {
    let trimmed = after_product.trim_start_matches(['_', '/', '-', ' ', ':']);
    let tok: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '.')
        .collect();
    if tok.contains('.') && tok.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        Some(tok)
    } else {
        None
    }
}

fn extract_html_tag(doc: &str, tag: &str) -> Option<String> {
    let lower = doc.to_ascii_lowercase();
    let open = format!("<{}", tag.to_ascii_lowercase());
    let close = format!("</{}>", tag.to_ascii_lowercase());
    let start = lower.find(&open)?;
    let after_open = doc[start..].find('>')? + start + 1;
    let end = lower[after_open..].find(&close)? + after_open;
    let val = doc[after_open..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.chars().take(120).collect())
    }
}

fn extract_quoted_value(header: &str, key: &str) -> Option<String> {
    let lower = header.to_ascii_lowercase();
    let idx = lower.find(&key.to_ascii_lowercase())? + key.len();
    let rest = header[idx..].trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        Some(stripped[..end].trim().to_string())
    } else {
        let tok = rest.split([',', ';', ' ']).next()?.trim();
        (!tok.is_empty()).then(|| tok.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_strict_rfc1918_private_lan_guardrail() {
        assert!(is_private_home_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(is_private_home_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_private_home_ipv4(Ipv4Addr::new(172, 16, 5, 42)));

        // Rejects public, loopback, link-local, CGNAT, multicast, broadcast
        assert!(!is_private_home_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_private_home_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_private_home_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_private_home_ipv4(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(!is_private_home_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_private_home_ipv4(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(!is_private_home_ipv4(Ipv4Addr::new(192, 168, 1, 0)));
    }

    #[test]
    fn parses_dropbear_openssh_http_rtsp_dnsmasq_and_upnp_banners() {
        let db = parse_ssh_banner("SSH-2.0-dropbear_2025.88", 22).unwrap();
        assert_eq!(db.product, "dropbear");
        assert_eq!(db.version.as_deref(), Some("2025.88"));

        let ossh = parse_ssh_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1", 22).unwrap();
        assert_eq!(ossh.product, "openssh");
        assert_eq!(ossh.version.as_deref(), Some("8.9p1"));

        let http = parse_http_response(
            "HTTP/1.1 401 Unauthorized\r\nServer: Boa/0.94.14rc21\r\nWWW-Authenticate: Basic realm=\"RT-AX86U\"\r\n\r\n<title>ASUS Wireless Router</title>",
            80,
        )
        .unwrap();
        assert_eq!(http.service.as_ref().unwrap().product, "boa");
        assert_eq!(http.service.as_ref().unwrap().version.as_deref(), Some("0.94.14rc21"));
        assert_eq!(http.inferred_vendor.as_deref(), Some("ASUSTeK"));
        assert_eq!(http.inferred_model.as_deref(), Some("RT-AX86U"));

        let rtsp_open = parse_rtsp_response("RTSP/1.0 200 OK\r\nServer: Hipcam RealServer/V1.0\r\n\r\n", 554).unwrap();
        assert!(rtsp_open.unauthenticated);
        let rtsp_auth = parse_rtsp_response("RTSP/1.0 401 Unauthorized\r\n\r\n", 554).unwrap();
        assert!(!rtsp_auth.unauthenticated);

        let dns = parse_dns_version_string("dnsmasq-2.80").unwrap();
        assert_eq!(dns.product, "dnsmasq");
        assert_eq!(dns.version.as_deref(), Some("2.80"));

        let upnp_srv = parse_upnp_server_header("Linux/4.14.180 UPnP/1.1 MiniUPnPd/2.1").unwrap();
        assert_eq!(upnp_srv.product, "miniupnpd");
        assert_eq!(upnp_srv.version.as_deref(), Some("2.1"));

        let desc = parse_upnp_root_desc(
            "<root><device><manufacturer>ASUSTeK Computer Inc.</manufacturer>\
             <modelName>RT-AX86U</modelName><serviceList><service>\
             <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
             <controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>",
        );
        assert_eq!(desc.manufacturer.as_deref(), Some("ASUSTeK Computer Inc."));
        assert_eq!(desc.model_name.as_deref(), Some("RT-AX86U"));
        assert_eq!(desc.wan_control.unwrap().0, "/ctl/IPConn");

        let pf = parse_upnp_port_mapping_xml(
            "<NewExternalPort>22</NewExternalPort><NewProtocol>TCP</NewProtocol>\
             <NewInternalPort>22</NewInternalPort><NewInternalClient>192.168.1.50</NewInternalClient>\
             <NewPortMappingDescription>ssh-fwd</NewPortMappingDescription>",
        )
        .unwrap();
        assert_eq!(pf.external_port, 22);
        assert_eq!(pf.internal_client, "192.168.1.50");
    }
}
