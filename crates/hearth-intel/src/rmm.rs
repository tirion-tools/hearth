//! LOLRMM-derived Remote Monitoring & Management (RMM) scam interrupter.
//!
//! Tech-support and bank-impersonation scammers routinely talk everyday users and
//! older adults into installing validly signed remote-access software (AnyDesk,
//! ScreenConnect, Quick Assist, TeamViewer, RustDesk, UltraViewer, etc.). Because
//! every binary is digitally signed by a legitimate vendor, traditional consumer
//! antivirus allows them 100% of the time.
//!
//! Catalog structure follows the open-source `magicsword-io/LOLRMM` project.

use serde::{Deserialize, Serialize};

use crate::reputation::PlainAlert;

/// Known remote-access / RMM tool commonly abused in consumer scams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RmmToolInfo {
    /// Stable lowercase identifier for user allowlisting (e.g. `"anydesk"`).
    pub id: &'static str,
    /// Human-readable product name shown in plain-English alerts.
    pub display_name: &'static str,
    /// Lowercase process/executable name stems (without `.exe`).
    pub process_stems: &'static [&'static str],
    /// High-abuse scam risk tier (`true` = top FBI IC3 tech-support scam tool).
    pub high_scam_abuse: bool,
}

/// Curated LOLRMM catalog of the most commonly scam-abused remote-control tools.
pub const KNOWN_RMM_TOOLS: &[RmmToolInfo] = &[
    RmmToolInfo {
        id: "anydesk",
        display_name: "AnyDesk",
        process_stems: &["anydesk"],
        high_scam_abuse: true,
    },
    RmmToolInfo {
        id: "screenconnect",
        display_name: "ConnectWise ScreenConnect",
        process_stems: &[
            "screenconnect.client",
            "screenconnect.windowsclient",
            "screenconnect.clientservice",
            "connectwisecontrol.client",
        ],
        high_scam_abuse: true,
    },
    RmmToolInfo {
        id: "teamviewer",
        display_name: "TeamViewer",
        process_stems: &["teamviewer", "teamviewer_service", "teamviewerqs"],
        high_scam_abuse: true,
    },
    RmmToolInfo {
        id: "quickassist",
        display_name: "Microsoft Quick Assist",
        process_stems: &["quickassist"],
        high_scam_abuse: true,
    },
    RmmToolInfo {
        id: "ultraviewer",
        display_name: "UltraViewer",
        process_stems: &["ultraviewer_desktop", "ultraviewer_service", "ultraviewer"],
        high_scam_abuse: true,
    },
    RmmToolInfo {
        id: "rustdesk",
        display_name: "RustDesk",
        process_stems: &["rustdesk"],
        high_scam_abuse: true,
    },
    RmmToolInfo {
        id: "gotoassist",
        display_name: "GoTo Assist / GoTo Resolve",
        process_stems: &["g2ax_customer", "gotoassist", "gotoresolve", "g2a_rs"],
        high_scam_abuse: true,
    },
    RmmToolInfo {
        id: "zohoassist",
        display_name: "Zoho Assist",
        process_stems: &["zohoassist", "za_connect", "zohours"],
        high_scam_abuse: true,
    },
    RmmToolInfo {
        id: "splashtop",
        display_name: "Splashtop",
        process_stems: &["strwinclt", "splashtop-streamer", "sos", "splashtopsos"],
        high_scam_abuse: true,
    },
    RmmToolInfo {
        id: "supremo",
        display_name: "SupRemo Remote Desktop",
        process_stems: &["supremo", "supremoservice"],
        high_scam_abuse: true,
    },
    RmmToolInfo {
        id: "ammyy",
        display_name: "Ammyy Admin",
        process_stems: &["aa_v3", "ammyy"],
        high_scam_abuse: true,
    },
    RmmToolInfo {
        id: "aeroadmin",
        display_name: "AeroAdmin",
        process_stems: &["aeroadmin"],
        high_scam_abuse: true,
    },
    RmmToolInfo {
        id: "logmein",
        display_name: "LogMeIn Rescue",
        process_stems: &["logmein", "lmi_rescue", "support-logmeinrescue"],
        high_scam_abuse: true,
    },
    RmmToolInfo {
        id: "netsupport",
        display_name: "NetSupport Manager",
        process_stems: &["client32", "pcicfgui", "netsupport"],
        high_scam_abuse: true,
    },
    RmmToolInfo {
        id: "atera",
        display_name: "Atera Agent",
        process_stems: &["ateraagent", "ticketingagent"],
        high_scam_abuse: false,
    },
    RmmToolInfo {
        id: "ninjarmm",
        display_name: "NinjaOne RMM",
        process_stems: &["ninjarmmagent", "ninjarmm"],
        high_scam_abuse: false,
    },
    RmmToolInfo {
        id: "action1",
        display_name: "Action1 RMM",
        process_stems: &["action1_agent"],
        high_scam_abuse: false,
    },
    RmmToolInfo {
        id: "meshagent",
        display_name: "MeshCentral Agent",
        process_stems: &["meshagent"],
        high_scam_abuse: false,
    },
    RmmToolInfo {
        id: "dwagent",
        display_name: "DWService Agent",
        process_stems: &["dwagent", "dwagsvc"],
        high_scam_abuse: false,
    },
    RmmToolInfo {
        id: "simplehelp",
        display_name: "SimpleHelp Remote Support",
        process_stems: &["remote access", "simplehelp"],
        high_scam_abuse: false,
    },
    RmmToolInfo {
        id: "tacticalrmm",
        display_name: "Tactical RMM",
        process_stems: &["tacticalrmm"],
        high_scam_abuse: false,
    },
    RmmToolInfo {
        id: "remotepc",
        display_name: "RemotePC",
        process_stems: &["remotepc", "rpcservice"],
        high_scam_abuse: false,
    },
    RmmToolInfo {
        id: "vnc",
        display_name: "VNC Remote Desktop",
        process_stems: &["tvnserver", "winvnc", "vncserver", "x11vnc"],
        high_scam_abuse: false,
    },
    RmmToolInfo {
        id: "chrome_rdp",
        display_name: "Chrome Remote Desktop",
        process_stems: &["remoting_host", "chrome-remote-desktop-host"],
        high_scam_abuse: false,
    },
];

/// Returns the static LOLRMM tool catalog.
pub fn known_rmm_tools() -> &'static [RmmToolInfo] {
    KNOWN_RMM_TOOLS
}

/// Structured result of evaluating a running process against the LOLRMM catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RmmAlert {
    pub tool_id: String,
    pub display_name: String,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub high_scam_abuse: bool,
    pub alert: PlainAlert,
}

fn normalize_stem(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    base.strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".bin"))
        .or_else(|| base.strip_suffix(".app"))
        .unwrap_or(&base)
        .to_string()
}

/// Check whether `process_name` / `exe_path` corresponds to a known LOLRMM remote-control tool
/// that has not been explicitly allowlisted by the user.
pub fn assess_rmm_process(
    process_name: &str,
    exe_path: Option<&str>,
    allowed_tool_ids: &[String],
) -> Option<RmmAlert> {
    let proc_stem = normalize_stem(process_name);
    let path_stem = exe_path.map(normalize_stem).unwrap_or_default();

    for tool in KNOWN_RMM_TOOLS {
        if allowed_tool_ids
            .iter()
            .any(|a| a.eq_ignore_ascii_case(tool.id))
        {
            continue;
        }
        let matched = tool.process_stems.iter().any(|&stem| {
            proc_stem == stem
                || proc_stem.starts_with(&format!("{stem}-"))
                || proc_stem.starts_with(&format!("{stem}_"))
                || (!path_stem.is_empty()
                    && (path_stem == stem
                        || path_stem.starts_with(&format!("{stem}-"))
                        || path_stem.starts_with(&format!("{stem}_"))))
        });
        if matched {
            let detail_path = exe_path.unwrap_or("unknown");
            return Some(RmmAlert {
                tool_id: tool.id.to_string(),
                display_name: tool.display_name.to_string(),
                process_name: process_name.to_string(),
                exe_path: exe_path.map(ToString::to_string),
                high_scam_abuse: tool.high_scam_abuse,
                alert: PlainAlert {
                    title: format!("Remote-control app started ({})", tool.display_name),
                    summary: format!(
                        "{} gives another person live control of your screen, mouse, and bank tabs. Real banks, Microsoft, Apple, Amazon, and government agencies will NEVER ask you to install remote-control software.",
                        tool.display_name
                    ),
                    action: "If someone on the phone or a pop-up asked you to run this, hang up now and close the app. Only allow it if you personally invited a trusted friend or family member.".to_string(),
                    technical_detail: format!(
                        "lolrmm_id={} process={} path={}",
                        tool.id, process_name, detail_path
                    ),
                },
            });
        }
    }
    None
}
