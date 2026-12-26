//! Process-attributed endpoint egress observer ("Endpoint BeeEye without router access").
//!
//! Powered by `netstat2` across Linux, Windows, and macOS (native OS socket tables, zero
//! kernel driver, zero TLS MITM, zero `unsafe` in Hearth).

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use netstat2::{
    AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState, get_sockets_info,
};
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::allowlist::ProcessIdentity;

/// One active outbound network connection attributed to a local process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundConnection {
    pub pid: u32,
    pub process: ProcessIdentity,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub local_port: u16,
}

/// Returns `true` if `ip` is a public routable internet address (not loopback, RFC 1918 LAN,
/// link-local, or unspecified).
pub fn is_public_internet_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (o[0] == 100 && (64..=127).contains(&o[1])))
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// Returns `true` when `ip` falls inside Telegram's well-known Bot API / DC IPv4 ranges
/// (frequently abused by Lumma, Vidar, RedLine, and StealC infostealers to exfiltrate stolen
/// browser vaults from non-Telegram processes!).
pub fn is_telegram_drop_channel_ip(ip: IpAddr) -> bool {
    let IpAddr::V4(v4) = ip else {
        return false;
    };
    let o = v4.octets();
    let in_149 = o[0] == 149 && o[1] == 154 && (160..=175).contains(&o[2]);
    let in_91_4 = o[0] == 91 && o[1] == 108 && (4..=7).contains(&o[2]);
    let in_91_56 = o[0] == 91 && o[1] == 108 && (56..=59).contains(&o[2]);
    in_149 || in_91_4 || in_91_56
}

/// Returns `true` if `proc_info` appears to be an official Telegram client binary.
pub fn is_official_telegram_client(proc_info: &ProcessIdentity) -> bool {
    let exe_l = proc_info
        .exe_path
        .as_deref()
        .unwrap_or("")
        .replace('\\', "/")
        .to_ascii_lowercase();
    let base = Path::new(&exe_l)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches!(base, "telegram" | "telegram-desktop" | "telegram.exe" | "ayugram")
        && !exe_l.contains("/tmp/")
        && !exe_l.contains("/downloads/")
        && !exe_l.contains("/temp/")
}

/// Snapshot current process identities indexed by PID using `sysinfo`.
pub fn snapshot_processes() -> HashMap<u32, ProcessIdentity> {
    let mut sys = System::new();
    let kind = ProcessRefreshKind::nothing()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);

    let mut map = HashMap::new();
    for (pid, proc_) in sys.processes() {
        let p = pid.as_u32();
        map.insert(
            p,
            ProcessIdentity {
                pid: p,
                ppid: proc_.parent().map(Pid::as_u32),
                name: proc_.name().to_string_lossy().to_string(),
                exe_path: proc_.exe().map(|e| e.to_string_lossy().to_string()),
                cmdline: proc_
                    .cmd()
                    .iter()
                    .take(12)
                    .map(|a| a.to_string_lossy().to_string())
                    .collect(),
            },
        );
    }
    map
}

/// List currently active outbound internet TCP connections with process attribution
/// across Linux, Windows, and macOS via `netstat2`.
pub fn list_outbound_connections() -> Vec<OutboundConnection> {
    let procs = snapshot_processes();
    let af = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let Ok(sockets) = get_sockets_info(af, ProtocolFlags::TCP) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for si in sockets {
        let ProtocolSocketInfo::Tcp(tcp) = si.protocol_socket_info else {
            continue;
        };
        if !matches!(tcp.state, TcpState::Established | TcpState::SynSent) {
            continue;
        }
        if !is_public_internet_ip(tcp.remote_addr) {
            continue;
        }
        for pid in si.associated_pids {
            let proc_info = procs.get(&pid).cloned().unwrap_or(ProcessIdentity {
                pid,
                ppid: None,
                name: "unknown".to_string(),
                exe_path: None,
                cmdline: Vec::new(),
            });
            out.push(OutboundConnection {
                pid,
                process: proc_info,
                remote_ip: tcp.remote_addr,
                remote_port: tcp.remote_port,
                local_port: tcp.local_port,
            });
        }
    }
    out
}

/// On Linux, scan `/proc/<pid>/fd` for processes owned by the current user that currently hold
/// an open file descriptor pointing to any path in `watched_paths`.
pub fn find_processes_holding_paths(
    watched_paths: &[std::path::PathBuf],
) -> Vec<(ProcessIdentity, std::path::PathBuf)> {
    #[cfg(target_os = "linux")]
    {
        let canon_targets: HashMap<std::path::PathBuf, std::path::PathBuf> = watched_paths
            .iter()
            .map(|p| {
                let c = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
                (c, p.clone())
            })
            .collect();
        if canon_targets.is_empty() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        let Ok(all) = procfs::process::all_processes() else {
            return hits;
        };
        for entry in all.flatten() {
            let pid = entry.pid as u32;
            if pid == std::process::id() {
                continue;
            }
            let Ok(fds) = entry.fd() else {
                continue;
            };
            let mut matched_path = None;
            for fd in fds.flatten() {
                if let procfs::process::FDTarget::Path(p) = fd.target {
                    if let Some(orig) = canon_targets.get(&p) {
                        matched_path = Some(orig.clone());
                        break;
                    }
                    if let Ok(canon_fd) = std::fs::canonicalize(&p) {
                        if let Some(orig) = canon_targets.get(&canon_fd) {
                            matched_path = Some(orig.clone());
                            break;
                        }
                    }
                }
            }
            if let Some(orig_path) = matched_path {
                let exe = entry.exe().ok().map(|p| p.to_string_lossy().to_string());
                let stat = entry.stat().ok();
                let name = stat
                    .as_ref()
                    .map(|s| s.comm.clone())
                    .unwrap_or_else(|| "unknown".to_string());
                let ppid = stat.map(|s| s.ppid as u32);
                let cmdline = entry.cmdline().unwrap_or_default();
                hits.push((
                    ProcessIdentity {
                        pid,
                        ppid,
                        name,
                        exe_path: exe,
                        cmdline,
                    },
                    orig_path,
                ));
            }
        }
        hits
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = watched_paths;
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn classifies_public_vs_private_ips_and_telegram_drop_channels() {
        assert!(!is_public_internet_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_public_internet_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!is_public_internet_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_public_internet_ip(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220))));

        assert!(is_telegram_drop_channel_ip(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220))));
        assert!(is_telegram_drop_channel_ip(IpAddr::V4(Ipv4Addr::new(91, 108, 4, 5))));
        assert!(!is_telegram_drop_channel_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }
}
