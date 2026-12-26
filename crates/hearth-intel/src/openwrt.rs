//! Offline OpenWrt hardware compatibility catalog and plain-English flashing guide generator.
//!
//! All profile IDs and targets are verified directly against official OpenWrt release metadata
//! (`downloads.openwrt.org`). Zero telemetry and zero network calls: lookups run 100% locally.

use serde::{Deserialize, Serialize};

use crate::advisory::DeviceFingerprint;

/// Official OpenWrt beginner flashing guide.
pub const OPENWRT_QUICK_START_URL: &str = "https://openwrt.org/docs/guide-quick-start/start";
/// Official DD-WRT Router Database URL.
pub const DDWRT_DATABASE_URL: &str = "https://dd-wrt.com/support/router-database/";
/// Official DD-WRT general installation how-to guide.
pub const DDWRT_INSTALL_GUIDE_URL: &str = "https://wiki.dd-wrt.com/wiki/index.php/Installation";
/// Official DD-WRT latest builds archive (newer than the legacy router database listings).
pub const DDWRT_LATEST_BUILDS_URL: &str =
    "https://download1.dd-wrt.com/dd-wrtv2/downloads/betas/";

fn default_firmware_project() -> String {
    "OpenWrt".to_string()
}

/// Actionable OpenWrt (preferred) or DD-WRT (fallback for Broadcom routers unsupported by OpenWrt)
/// firmware download & step-by-step flashing guide attached to router findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenWrtUpgradeGuide {
    /// Firmware project name (`"OpenWrt"` or `"DD-WRT"`).
    #[serde(default = "default_firmware_project")]
    pub firmware_project: String,
    /// Human-readable supported router name (e.g. `"Zbtlink ZBT-WE826"` or `"NETGEAR Nighthawk R7000"`).
    pub matched_device: String,
    /// Official profile ID (`"zbtlink_zbt-we826-16m"` for OpenWrt, `"ddwrt-netgear-r7000"` for DD-WRT).
    pub profile_id: String,
    /// Official target/platform (`"ramips/mt7620"` for OpenWrt, `"broadcom"` for DD-WRT).
    pub target: String,
    /// Direct link to `firmware-selector.openwrt.org` or `dd-wrt.com/support/router-database/`.
    pub firmware_selector_url: String,
    /// Link to the official device-specific install how-to page.
    pub device_howto_url: String,
    /// Link to the official beginner flashing guide.
    pub quick_start_url: String,
    /// Hardware revision / flash-size safety warning when multiple board variants exist.
    #[serde(default)]
    pub revision_warning: Option<String>,
    /// Concise plain-English flashing checklist.
    pub flash_steps: Vec<String>,
}

/// Alias for [`OpenWrtUpgradeGuide`] representing either an OpenWrt or DD-WRT firmware upgrade path.
pub type FirmwareUpgradeGuide = OpenWrtUpgradeGuide;

struct OpenWrtEntry {
    /// Lowercase vendor hint required if `Some(...)` (prevents cross-brand model collisions).
    vendor_hint: Option<&'static str>,
    /// Lowercase model match token (checked on alphanumeric token boundaries).
    model_token: &'static str,
    display_name: &'static str,
    profile_id: &'static str,
    target: &'static str,
    toh_search_query: &'static str,
    revision_warning: Option<&'static str>,
}

/// Verified OpenWrt 25.12+ official hardware profiles for popular consumer routers, travel routers,
/// and white-label Zbtlink models.
const OPENWRT_CATALOG: &[OpenWrtEntry] = &[
    // Zbtlink / Wiflyer (directly remediates CVE-2026-66747 ENDLESSDOORS)
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "we826",
        display_name: "Zbtlink ZBT-WE826",
        profile_id: "zbtlink_zbt-we826-16m",
        target: "ramips/mt7620",
        toh_search_query: "ZBT-WE826",
        revision_warning: Some("Check whether your board has 16MB or 32MB flash (or WE826-E) and select the exact variant in the Firmware Selector before downloading."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "we1326",
        display_name: "Zbtlink ZBT-WE1326",
        profile_id: "zbtlink_zbt-we1326",
        target: "ramips/mt7621",
        toh_search_query: "ZBT-WE1326",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "wg3526",
        display_name: "Zbtlink ZBT-WG3526",
        profile_id: "zbtlink_zbt-wg3526-16m",
        target: "ramips/mt7621",
        toh_search_query: "ZBT-WG3526",
        revision_warning: Some("Verify whether your WG3526 has 16MB or 32MB flash before downloading."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "wg1608",
        display_name: "Zbtlink ZBT-WG1608",
        profile_id: "zbtlink_zbt-wg1608-16m",
        target: "ramips/mt7621",
        toh_search_query: "ZBT-WG1608",
        revision_warning: Some("Verify whether your WG1608 has 16MB or 32MB flash before downloading."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "z8102ax",
        display_name: "Zbtlink ZBT-Z8102AX",
        profile_id: "zbtlink_zbt-z8102ax",
        target: "mediatek/filogic",
        toh_search_query: "ZBT-Z8102AX",
        revision_warning: Some("Check the label for v1 vs v2 before choosing your image."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "z8106ax",
        display_name: "Zbtlink ZBT-Z8106AX",
        profile_id: "zbtlink_zbt-z8106ax-s",
        target: "mediatek/filogic",
        toh_search_query: "ZBT-Z8106AX",
        revision_warning: Some("Check whether your hardware is Z8106AX-S or Z8106AX-T."),
    },
    // TP-Link
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "archer c7",
        display_name: "TP-Link Archer C7",
        profile_id: "tplink_archer-c7-v5",
        target: "ath79/generic",
        toh_search_query: "TP-Link+Archer+C7",
        revision_warning: Some("Check the hardware version sticker on the bottom of your router (v1, v2, v4, or v5) and select that exact version in the Firmware Selector."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "archer a7",
        display_name: "TP-Link Archer A7 v5",
        profile_id: "tplink_archer-a7-v5",
        target: "ath79/generic",
        toh_search_query: "TP-Link+Archer+A7",
        revision_warning: Some("Confirm the bottom sticker says Ver: 5.x before flashing."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "archer c6",
        display_name: "TP-Link Archer C6",
        profile_id: "tplink_archer-c6-v3",
        target: "ramips/mt7621",
        toh_search_query: "TP-Link+Archer+C6",
        revision_warning: Some("Check the bottom sticker for v2 (EU/US) vs v3 vs C6U and select that exact variant in the Firmware Selector."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "archer ax23",
        display_name: "TP-Link Archer AX23 v1",
        profile_id: "tplink_archer-ax23-v1",
        target: "ramips/mt7621",
        toh_search_query: "TP-Link+Archer+AX23",
        revision_warning: Some("Confirm the bottom sticker says Ver: 1.x before flashing."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "archer c2600",
        display_name: "TP-Link Archer C2600",
        profile_id: "tplink_c2600",
        target: "ipq806x/generic",
        toh_search_query: "TP-Link+Archer+C2600",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "tl-wr1043",
        display_name: "TP-Link TL-WR1043N/ND",
        profile_id: "tplink_tl-wr1043n-v5",
        target: "ath79/generic",
        toh_search_query: "TP-Link+TL-WR1043ND",
        revision_warning: Some("Check the bottom sticker for exact hardware version (v2, v3, v4, or v5) and pick that exact version in the Firmware Selector."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "tl-wdr4300",
        display_name: "TP-Link TL-WDR4300",
        profile_id: "tplink_tl-wdr4300-v1",
        target: "ath79/generic",
        toh_search_query: "TP-Link+TL-WDR4300",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "tl-wdr3600",
        display_name: "TP-Link TL-WDR3600",
        profile_id: "tplink_tl-wdr3600-v1",
        target: "ath79/generic",
        toh_search_query: "TP-Link+TL-WDR3600",
        revision_warning: None,
    },
    // Netgear
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "r7800",
        display_name: "NETGEAR Nighthawk X4S R7800",
        profile_id: "netgear_r7800",
        target: "ipq806x/generic",
        toh_search_query: "NETGEAR+R7800",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "r6220",
        display_name: "NETGEAR R6220",
        profile_id: "netgear_r6220",
        target: "ramips/mt7621",
        toh_search_query: "NETGEAR+R6220",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "r6260",
        display_name: "NETGEAR R6260",
        profile_id: "netgear_r6260",
        target: "ramips/mt7621",
        toh_search_query: "NETGEAR+R6260",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: Some("netgear"),
        model_token: "r6350",
        display_name: "NETGEAR R6350",
        profile_id: "netgear_r6350",
        target: "ramips/mt7621",
        toh_search_query: "NETGEAR+R6350",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "wax202",
        display_name: "NETGEAR WAX202",
        profile_id: "netgear_wax202",
        target: "ramips/mt7621",
        toh_search_query: "NETGEAR+WAX202",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "wax206",
        display_name: "NETGEAR WAX206",
        profile_id: "netgear_wax206",
        target: "mediatek/mt7622",
        toh_search_query: "NETGEAR+WAX206",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "wndr3700",
        display_name: "NETGEAR WNDR3700",
        profile_id: "netgear_wndr3700-v2",
        target: "ath79/generic",
        toh_search_query: "NETGEAR+WNDR3700",
        revision_warning: Some("Check the bottom sticker for exact revision (v1, v2, v4, or v5) because v5 uses a different chipset."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "wndr3800",
        display_name: "NETGEAR WNDR3800",
        profile_id: "netgear_wndr3800",
        target: "ath79/generic",
        toh_search_query: "NETGEAR+WNDR3800",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "wndr4300",
        display_name: "NETGEAR WNDR4300",
        profile_id: "netgear_wndr4300",
        target: "ath79/nand",
        toh_search_query: "NETGEAR+WNDR4300",
        revision_warning: Some("Check the bottom sticker for v1 vs v2 before downloading."),
    },
    // Linksys & Belkin
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "e8450",
        display_name: "Linksys E8450",
        profile_id: "linksys_e8450-ubi",
        target: "mediatek/mt7622",
        toh_search_query: "Linksys+E8450",
        revision_warning: Some("Follow the official OpenWrt UBI installer steps carefully on the device guide page before flashing."),
    },
    OpenWrtEntry {
        vendor_hint: Some("belkin"),
        model_token: "rt3200",
        display_name: "Belkin RT3200",
        profile_id: "linksys_e8450-ubi",
        target: "mediatek/mt7622",
        toh_search_query: "Belkin+RT3200",
        revision_warning: Some("Belkin RT3200 shares hardware with Linksys E8450; follow the UBI installer guide on the OpenWrt device page carefully."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "rt1800",
        display_name: "Belkin RT1800",
        profile_id: "belkin_rt1800",
        target: "ramips/mt7621",
        toh_search_query: "Belkin+RT1800",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "wrt1900acs",
        display_name: "Linksys WRT1900ACS",
        profile_id: "linksys_wrt1900acs",
        target: "mvebu/cortexa9",
        toh_search_query: "Linksys+WRT1900ACS",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "wrt3200acm",
        display_name: "Linksys WRT3200ACM",
        profile_id: "linksys_wrt3200acm",
        target: "mvebu/cortexa9",
        toh_search_query: "Linksys+WRT3200ACM",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "wrt32x",
        display_name: "Linksys WRT32X",
        profile_id: "linksys_wrt32x",
        target: "mvebu/cortexa9",
        toh_search_query: "Linksys+WRT32X",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "wrt1200ac",
        display_name: "Linksys WRT1200AC",
        profile_id: "linksys_wrt1200ac",
        target: "mvebu/cortexa9",
        toh_search_query: "Linksys+WRT1200AC",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "ea8300",
        display_name: "Linksys EA8300",
        profile_id: "linksys_ea8300",
        target: "ipq40xx/generic",
        toh_search_query: "Linksys+EA8300",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "ea8500",
        display_name: "Linksys EA8500",
        profile_id: "linksys_ea8500",
        target: "ipq806x/generic",
        toh_search_query: "Linksys+EA8500",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "mr8300",
        display_name: "Linksys MR8300",
        profile_id: "linksys_mr8300",
        target: "ipq40xx/generic",
        toh_search_query: "Linksys+MR8300",
        revision_warning: None,
    },
    // ASUS
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "rt-ax53u",
        display_name: "ASUS RT-AX53U",
        profile_id: "asus_rt-ax53u",
        target: "ramips/mt7621",
        toh_search_query: "ASUS+RT-AX53U",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "rt-ax59u",
        display_name: "ASUS RT-AX59U",
        profile_id: "asus_rt-ax59u",
        target: "mediatek/filogic",
        toh_search_query: "ASUS+RT-AX59U",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "tuf-ax4200",
        display_name: "ASUS TUF-AX4200",
        profile_id: "asus_tuf-ax4200",
        target: "mediatek/filogic",
        toh_search_query: "ASUS+TUF-AX4200",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "tuf-ax6000",
        display_name: "ASUS TUF-AX6000",
        profile_id: "asus_tuf-ax6000",
        target: "mediatek/filogic",
        toh_search_query: "ASUS+TUF-AX6000",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "rt-ac58u",
        display_name: "ASUS RT-AC58U",
        profile_id: "asus_rt-ac58u",
        target: "ipq40xx/generic",
        toh_search_query: "ASUS+RT-AC58U",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "rt-n56u",
        display_name: "ASUS RT-N56U",
        profile_id: "asus_rt-n56u-b1",
        target: "ramips/mt7621",
        toh_search_query: "ASUS+RT-N56U",
        revision_warning: Some("Check the bottom sticker for hardware revision A1 vs B1 before downloading."),
    },
    // D-Link
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "dir-878",
        display_name: "D-Link DIR-878",
        profile_id: "dlink_dir-878-a1",
        target: "ramips/mt7621",
        toh_search_query: "D-Link+DIR-878",
        revision_warning: Some("Check the bottom sticker for revision A1 vs R1 before downloading."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "dir-882",
        display_name: "D-Link DIR-882",
        profile_id: "dlink_dir-882-a1",
        target: "ramips/mt7621",
        toh_search_query: "D-Link+DIR-882",
        revision_warning: Some("Check the bottom sticker for revision A1 vs R1 before downloading."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "dir-860l",
        display_name: "D-Link DIR-860L B1",
        profile_id: "dlink_dir-860l-b1",
        target: "ramips/mt7621",
        toh_search_query: "D-Link+DIR-860L",
        revision_warning: Some("Confirm the sticker says H/W Ver: B1 before flashing."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "dir-1960",
        display_name: "D-Link DIR-1960",
        profile_id: "dlink_dir-1960-a1",
        target: "ramips/mt7621",
        toh_search_query: "D-Link+DIR-1960",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "dir-2640",
        display_name: "D-Link DIR-2640",
        profile_id: "dlink_dir-2640-a1",
        target: "ramips/mt7621",
        toh_search_query: "D-Link+DIR-2640",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "covr-x1860",
        display_name: "D-Link COVR-X1860",
        profile_id: "dlink_covr-x1860-a1",
        target: "ramips/mt7621",
        toh_search_query: "D-Link+COVR-X1860",
        revision_warning: None,
    },
    // Ubiquiti
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "edgerouter x",
        display_name: "Ubiquiti EdgeRouter X",
        profile_id: "ubnt_edgerouter-x",
        target: "ramips/mt7621",
        toh_search_query: "Ubiquiti+EdgeRouter+X",
        revision_warning: Some("Check whether you have the standard EdgeRouter X or EdgeRouter X SFP."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "unifi ac lite",
        display_name: "Ubiquiti UniFi AC Lite",
        profile_id: "ubnt_unifiac-lite",
        target: "ath79/generic",
        toh_search_query: "Ubiquiti+UniFi+AC+Lite",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "unifi ac pro",
        display_name: "Ubiquiti UniFi AC Pro",
        profile_id: "ubnt_unifiac-pro",
        target: "ath79/generic",
        toh_search_query: "Ubiquiti+UniFi+AC+Pro",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "unifi 6 lite",
        display_name: "Ubiquiti UniFi U6 Lite",
        profile_id: "ubnt_unifi-6-lite",
        target: "ramips/mt7621",
        toh_search_query: "Ubiquiti+UniFi+6+Lite",
        revision_warning: None,
    },
    // GL.iNet (ships OpenWrt-based firmware, also supported by vanilla OpenWrt)
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "gl-mt3000",
        display_name: "GL.iNet GL-MT3000 (Beryl AX)",
        profile_id: "glinet_gl-mt3000",
        target: "mediatek/filogic",
        toh_search_query: "GL.iNet+GL-MT3000",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "gl-mt6000",
        display_name: "GL.iNet GL-MT6000 (Flint 2)",
        profile_id: "glinet_gl-mt6000",
        target: "mediatek/filogic",
        toh_search_query: "GL.iNet+GL-MT6000",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "gl-ax1800",
        display_name: "GL.iNet GL-AX1800 (Flint)",
        profile_id: "glinet_gl-ax1800",
        target: "qualcommax/ipq60xx",
        toh_search_query: "GL.iNet+GL-AX1800",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "gl-mt1300",
        display_name: "GL.iNet GL-MT1300 (Beryl)",
        profile_id: "glinet_gl-mt1300",
        target: "ramips/mt7621",
        toh_search_query: "GL.iNet+GL-MT1300",
        revision_warning: None,
    },
    // Zyxel
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "nbg6817",
        display_name: "Zyxel NBG6817",
        profile_id: "zyxel_nbg6817",
        target: "ipq806x/generic",
        toh_search_query: "Zyxel+NBG6817",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "nbg6617",
        display_name: "Zyxel NBG6617",
        profile_id: "zyxel_nbg6617",
        target: "ipq40xx/generic",
        toh_search_query: "Zyxel+NBG6617",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "ex5601",
        display_name: "Zyxel EX5601-T0",
        profile_id: "zyxel_ex5601-t0-stock",
        target: "mediatek/filogic",
        toh_search_query: "Zyxel+EX5601-T0",
        revision_warning: Some("Follow the Zyxel EX5601-T0 OpenWrt wiki guide carefully (stock layout vs U-Boot mod)."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "wsm20",
        display_name: "Zyxel WSM20",
        profile_id: "zyxel_wsm20",
        target: "ramips/mt7621",
        toh_search_query: "Zyxel+WSM20",
        revision_warning: None,
    },
    // MikroTik
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "hap ac2",
        display_name: "MikroTik hAP ac2",
        profile_id: "mikrotik_hap-ac2",
        target: "ipq40xx/mikrotik",
        toh_search_query: "MikroTik+hAP+ac2",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "hap ac3",
        display_name: "MikroTik hAP ac3",
        profile_id: "mikrotik_hap-ac3",
        target: "ipq40xx/mikrotik",
        toh_search_query: "MikroTik+hAP+ac3",
        revision_warning: None,
    },
    // Xiaomi, Cudy, Mercusys
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "ax3000t",
        display_name: "Xiaomi Mi Router AX3000T",
        profile_id: "xiaomi_mi-router-ax3000t",
        target: "mediatek/filogic",
        toh_search_query: "Xiaomi+AX3000T",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "mi router 4a gigabit",
        display_name: "Xiaomi Mi Router 4A Gigabit",
        profile_id: "xiaomi_mi-router-4a-gigabit",
        target: "ramips/mt7621",
        toh_search_query: "Xiaomi+Mi+Router+4A+Gigabit",
        revision_warning: Some("Verify v1 vs v2 and Gigabit Edition (not 100M edition) before downloading."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "wr3000",
        display_name: "Cudy WR3000",
        profile_id: "cudy_wr3000-v1",
        target: "mediatek/filogic",
        toh_search_query: "Cudy+WR3000",
        revision_warning: Some("Cudy requires flashing their official intermediate firmware first; check the OpenWrt device guide."),
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "mr70x",
        display_name: "MERCUSYS MR70X",
        profile_id: "mercusys_mr70x-v1",
        target: "ramips/mt7621",
        toh_search_query: "MERCUSYS+MR70X",
        revision_warning: None,
    },
    OpenWrtEntry {
        vendor_hint: None,
        model_token: "mr90x",
        display_name: "MERCUSYS MR90X",
        profile_id: "mercusys_mr90x-v1",
        target: "mediatek/filogic",
        toh_search_query: "MERCUSYS+MR90X",
        revision_warning: None,
    },
];

struct DdWrtEntry {
    vendor_hint: Option<&'static str>,
    model_token: &'static str,
    display_name: &'static str,
    profile_id: &'static str,
    wiki_url: &'static str,
    revision_warning: Option<&'static str>,
}

/// Curated DD-WRT fallback catalog for popular Broadcom and legacy consumer routers that lack
/// full official OpenWrt Wi-Fi support but are actively supported by DD-WRT.
const DDWRT_CATALOG: &[DdWrtEntry] = &[
    // Netgear Nighthawk Broadcom series
    DdWrtEntry {
        vendor_hint: None,
        model_token: "r7000p",
        display_name: "NETGEAR Nighthawk R7000P",
        profile_id: "ddwrt-netgear-r7000p",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Netgear_R7000",
        revision_warning: Some("Confirm you download the R7000P image (not plain R7000) and flash the initial factory-to-ddwrt.chk file first."),
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "r7000",
        display_name: "NETGEAR Nighthawk R7000",
        profile_id: "ddwrt-netgear-r7000",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Netgear_R7000",
        revision_warning: Some("Flash the initial factory-to-ddwrt.chk file via the Netgear firmware page first, then upgrade to the latest .bin build."),
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "r6400",
        display_name: "NETGEAR R6400",
        profile_id: "ddwrt-netgear-r6400",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Netgear_R6400",
        revision_warning: Some("Check the bottom sticker for v1 vs v2 before downloading because v1 and v2 use different images."),
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "r6700",
        display_name: "NETGEAR Nighthawk R6700",
        profile_id: "ddwrt-netgear-r6700",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Supported_Devices#Netgear",
        revision_warning: Some("Check the bottom sticker for exact revision (v1 vs v3) before downloading; v2 is not Broadcom."),
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "r6900",
        display_name: "NETGEAR Nighthawk R6900",
        profile_id: "ddwrt-netgear-r6900",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Supported_Devices#Netgear",
        revision_warning: Some("Check the bottom sticker for v1 vs R6900P before selecting the image."),
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "r7900",
        display_name: "NETGEAR Nighthawk X6 R7900",
        profile_id: "ddwrt-netgear-r7900",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Supported_Devices#Netgear",
        revision_warning: Some("Verify R7900 vs R7900P on the bottom sticker before downloading."),
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "r8000",
        display_name: "NETGEAR Nighthawk X6 R8000",
        profile_id: "ddwrt-netgear-r8000",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Netgear_R8000",
        revision_warning: Some("Verify R8000 vs R8000P on the bottom sticker and use the initial factory-to-ddwrt.chk file first."),
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "r8500",
        display_name: "NETGEAR Nighthawk X8 R8500",
        profile_id: "ddwrt-netgear-r8500",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Supported_Devices#Netgear",
        revision_warning: None,
    },
    // ASUS Broadcom routers
    DdWrtEntry {
        vendor_hint: None,
        model_token: "rt-ac68u",
        display_name: "ASUS RT-AC68U",
        profile_id: "ddwrt-asus-rt-ac68u",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Asus_RT-AC68U",
        revision_warning: Some("Check hardware revision (A1/A2/B1/C1/E1) on the bottom sticker before flashing."),
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "rt-ac66u",
        display_name: "ASUS RT-AC66U",
        profile_id: "ddwrt-asus-rt-ac66u",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Asus_RT-AC66U",
        revision_warning: Some("Confirm RT-AC66U (MIPS) vs RT-AC66U_B1 (ARM) on the bottom sticker because they use different images."),
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "rt-ac87u",
        display_name: "ASUS RT-AC87U",
        profile_id: "ddwrt-asus-rt-ac87u",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Supported_Devices#Asus",
        revision_warning: None,
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "rt-ac88u",
        display_name: "ASUS RT-AC88U",
        profile_id: "ddwrt-asus-rt-ac88u",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Supported_Devices#Asus",
        revision_warning: None,
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "rt-ac3100",
        display_name: "ASUS RT-AC3100",
        profile_id: "ddwrt-asus-rt-ac3100",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Supported_Devices#Asus",
        revision_warning: None,
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "rt-ac3200",
        display_name: "ASUS RT-AC3200",
        profile_id: "ddwrt-asus-rt-ac3200",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Supported_Devices#Asus",
        revision_warning: None,
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "rt-ac5300",
        display_name: "ASUS RT-AC5300",
        profile_id: "ddwrt-asus-rt-ac5300",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Supported_Devices#Asus",
        revision_warning: None,
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "rt-n66u",
        display_name: "ASUS RT-N66U",
        profile_id: "ddwrt-asus-rt-n66u",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Asus_RT-N66U",
        revision_warning: None,
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "rt-n16",
        display_name: "ASUS RT-N16",
        profile_id: "ddwrt-asus-rt-n16",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Asus_RT-N16",
        revision_warning: None,
    },
    // Linksys Broadcom routers (including 2008-era WRT54G/GL/GS classics)
    DdWrtEntry {
        vendor_hint: None,
        model_token: "wrt54gl",
        display_name: "Linksys WRT54GL",
        profile_id: "ddwrt-linksys-wrt54gl",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Linksys_WRT54GL",
        revision_warning: Some("Flash the mini_generic initial build first over Ethernet before upgrading to the standard build. Note that WRT54GL is 802.11g-only; replacing with a modern OpenWrt router is still recommended."),
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "wrt54gs",
        display_name: "Linksys WRT54GS",
        profile_id: "ddwrt-linksys-wrt54gs",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Linksys_WRT54G/GL/GS/GX",
        revision_warning: Some("Check the exact hardware version (v1 through v7) on the bottom sticker; v5-v7 have tiny 2MB flash and require the micro build. Replacing with a modern OpenWrt router is strongly recommended."),
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "wrt54g",
        display_name: "Linksys WRT54G",
        profile_id: "ddwrt-linksys-wrt54g",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Linksys_WRT54G/GL/GS/GX",
        revision_warning: Some("Check the exact hardware version (v1 through v8) on the bottom sticker; v5-v8 require the micro build and v7 is unsupported. Replacing with a modern OpenWrt router is strongly recommended."),
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "e4200",
        display_name: "Linksys E4200",
        profile_id: "ddwrt-linksys-e4200",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Linksys_E4200",
        revision_warning: Some("Only E4200 v1 (Broadcom) is supported by DD-WRT; E4200 v2 uses Marvell hardware."),
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "ea6400",
        display_name: "Linksys EA6400",
        profile_id: "ddwrt-linksys-ea6400",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Linksys_EA6400",
        revision_warning: None,
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "ea6500",
        display_name: "Linksys EA6500",
        profile_id: "ddwrt-linksys-ea6500",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Linksys_EA6500_v2",
        revision_warning: Some("Check bottom sticker for EA6500 v1 vs v2 before downloading."),
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "ea6700",
        display_name: "Linksys EA6700",
        profile_id: "ddwrt-linksys-ea6700",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Linksys_EA6700",
        revision_warning: None,
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "ea6900",
        display_name: "Linksys EA6900",
        profile_id: "ddwrt-linksys-ea6900",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Linksys_EA6900",
        revision_warning: Some("Check bottom sticker for EA6900 v1.0 vs v1.1 before downloading."),
    },
    // D-Link & TP-Link Broadcom models
    DdWrtEntry {
        vendor_hint: None,
        model_token: "dir-880l",
        display_name: "D-Link DIR-880L",
        profile_id: "ddwrt-dlink-dir-880l",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/D-Link_DIR-880L",
        revision_warning: None,
    },
    DdWrtEntry {
        vendor_hint: None,
        model_token: "dir-890l",
        display_name: "D-Link DIR-890L",
        profile_id: "ddwrt-dlink-dir-890l",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Supported_Devices#D-Link",
        revision_warning: None,
    },
    DdWrtEntry {
        vendor_hint: Some("tp-link"),
        model_token: "archer c9",
        display_name: "TP-Link Archer C9",
        profile_id: "ddwrt-tplink-archer-c9",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/TP_Link_Archer_C9",
        revision_warning: Some("Check the bottom sticker for v1 vs v2/v3 before downloading."),
    },
    DdWrtEntry {
        vendor_hint: Some("tp-link"),
        model_token: "archer c8",
        display_name: "TP-Link Archer C8",
        profile_id: "ddwrt-tplink-archer-c8",
        wiki_url: "https://wiki.dd-wrt.com/wiki/index.php/Supported_Devices#TP-Link",
        revision_warning: Some("Check the bottom sticker for exact hardware version before downloading."),
    },
];

/// Look up whether a discovered router has a verified official OpenWrt (preferred) or DD-WRT
/// (fallback for Broadcom/legacy hardware) firmware image and installation guide.
/// Returns `None` if the device is already running OpenWrt or DD-WRT, or has no match.
pub fn lookup_openwrt_upgrade(dev: &DeviceFingerprint) -> Option<OpenWrtUpgradeGuide> {
    if dev.os_family.as_deref().is_some_and(|os| {
        os.eq_ignore_ascii_case("openwrt") || os.eq_ignore_ascii_case("ddwrt")
    }) {
        return None;
    }

    let vendor_hay = format!(
        "{} {}",
        dev.mac_vendor.as_deref().unwrap_or(""),
        dev.label
    )
    .to_ascii_lowercase();

    let model_hay = format!(
        "{} {}",
        dev.model.as_deref().unwrap_or(""),
        dev.label
    )
    .to_ascii_lowercase();

    if model_hay.trim().is_empty() {
        return None;
    }

    // 1. Prefer official OpenWrt whenever supported
    for entry in OPENWRT_CATALOG {
        if let Some(vh) = entry.vendor_hint {
            if !vendor_hay.contains(vh) {
                continue;
            }
        }
        if contains_model_token(&model_hay, entry.model_token) {
            return Some(build_openwrt_guide(entry));
        }
    }

    // 2. Fall back to DD-WRT for routers unsupported by OpenWrt (such as Broadcom Nighthawk/ASUS/WRT54G)
    for entry in DDWRT_CATALOG {
        if let Some(vh) = entry.vendor_hint {
            if !vendor_hay.contains(vh) {
                continue;
            }
        }
        if contains_model_token(&model_hay, entry.model_token) {
            return Some(build_ddwrt_guide(entry));
        }
    }

    None
}

/// Alias for [`lookup_openwrt_upgrade`] (checks OpenWrt first, then DD-WRT fallback).
pub fn lookup_firmware_upgrade(dev: &DeviceFingerprint) -> Option<FirmwareUpgradeGuide> {
    lookup_openwrt_upgrade(dev)
}

fn contains_model_token(haystack: &str, token: &str) -> bool {
    let mut offset = 0usize;
    let bytes = haystack.as_bytes();
    while let Some(rel) = haystack[offset..].find(token) {
        let start = offset + rel;
        let end = start + token.len();
        let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn build_openwrt_guide(entry: &OpenWrtEntry) -> OpenWrtUpgradeGuide {
    let firmware_selector_url = format!(
        "https://firmware-selector.openwrt.org/?target={}&id={}",
        entry.target, entry.profile_id
    );
    let device_howto_url = format!(
        "https://openwrt.org/start?do=search&id=toh&q={}+%40toh",
        entry.toh_search_query
    );

    let mut flash_steps = vec![
        format!(
            "Read the model-specific install instructions first: {device_howto_url}"
        ),
        format!(
            "Download the official OpenWrt FACTORY image for {} here: {firmware_selector_url}",
            entry.display_name
        ),
        "Connect your computer to the router with an Ethernet cable (do not flash over Wi-Fi) and back up your current router settings.".to_string(),
        "Open your router's Firmware Upgrade page, upload the FACTORY image, and do not unplug power while it restarts (about 3 to 5 minutes).".to_string(),
        format!(
            "After reboot, open http://192.168.1.1 to set a strong admin password and WPA2/WPA3 Wi-Fi password (beginner guide: {OPENWRT_QUICK_START_URL})."
        ),
    ];
    if let Some(warn) = entry.revision_warning {
        flash_steps.insert(0, format!("Check hardware revision first: {warn}"));
    }

    OpenWrtUpgradeGuide {
        firmware_project: "OpenWrt".to_string(),
        matched_device: entry.display_name.to_string(),
        profile_id: entry.profile_id.to_string(),
        target: entry.target.to_string(),
        firmware_selector_url,
        device_howto_url,
        quick_start_url: OPENWRT_QUICK_START_URL.to_string(),
        revision_warning: entry.revision_warning.map(String::from),
        flash_steps,
    }
}

fn build_ddwrt_guide(entry: &DdWrtEntry) -> OpenWrtUpgradeGuide {
    let mut flash_steps = vec![
        format!(
            "Read the model-specific DD-WRT wiki install page first: {}",
            entry.wiki_url
        ),
        format!(
            "Search for \"{}\" in the official DD-WRT Router Database ({DDWRT_DATABASE_URL}) and check the newest official builds folder ({DDWRT_LATEST_BUILDS_URL}) for your exact model.",
            entry.display_name
        ),
        "Connect your computer to the router with an Ethernet cable (never flash over Wi-Fi) and back up your current router settings.".to_string(),
        "Upload the initial factory-to-ddwrt image through your router's Firmware Upgrade page and wait 5 minutes without unplugging power.".to_string(),
        format!(
            "After reboot, open http://192.168.1.1, set a strong admin password and WPA2/WPA3 Wi-Fi password, then upgrade to the latest DD-WRT build (general guide: {DDWRT_INSTALL_GUIDE_URL})."
        ),
    ];
    if let Some(warn) = entry.revision_warning {
        flash_steps.insert(0, format!("Check hardware revision first: {warn}"));
    }

    OpenWrtUpgradeGuide {
        firmware_project: "DD-WRT".to_string(),
        matched_device: entry.display_name.to_string(),
        profile_id: entry.profile_id.to_string(),
        target: "dd-wrt".to_string(),
        firmware_selector_url: DDWRT_DATABASE_URL.to_string(),
        device_howto_url: entry.wiki_url.to_string(),
        quick_start_url: DDWRT_INSTALL_GUIDE_URL.to_string(),
        revision_warning: entry.revision_warning.map(String::from),
        flash_steps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_known_openwrt_routers_and_respects_boundaries_and_openwrt_os() {
        let zbt = DeviceFingerprint {
            id: "gw-1".into(),
            label: "Your Zbtlink router (Wiflyer WE826-T3)".into(),
            mac_vendor: Some("Zbtlink".into()),
            model: Some("Wiflyer WE826".into()),
            is_gateway: true,
            ..Default::default()
        };
        let guide = lookup_openwrt_upgrade(&zbt).expect("WE826 must match OpenWrt catalog");
        assert_eq!(guide.profile_id, "zbtlink_zbt-we826-16m");
        assert!(guide
            .firmware_selector_url
            .starts_with("https://firmware-selector.openwrt.org/?target=ramips/mt7620&id=zbtlink_zbt-we826-16m"));
        assert!(guide.revision_warning.is_some());

        // Token boundary: "Archer C70" must NOT falsely match "Archer C7"!
        let c70 = DeviceFingerprint {
            id: "gw-2".into(),
            label: "Your TP-Link router (Archer C70)".into(),
            mac_vendor: Some("TP-Link".into()),
            model: Some("Archer C70".into()),
            is_gateway: true,
            ..Default::default()
        };
        assert!(lookup_openwrt_upgrade(&c70).is_none());

        // Already running OpenWrt -> no redundant install guide
        let already_owrt = DeviceFingerprint {
            id: "gw-3".into(),
            label: "Your Linksys router (WRT1900ACS)".into(),
            mac_vendor: Some("Linksys".into()),
            model: Some("WRT1900ACS".into()),
            os_family: Some("openwrt".into()),
            is_gateway: true,
            ..Default::default()
        };
        assert!(lookup_openwrt_upgrade(&already_owrt).is_none());

        // Broadcom router unsupported by OpenWrt -> falls back cleanly to DD-WRT!
        let r7000 = DeviceFingerprint {
            id: "gw-4".into(),
            label: "Your Netgear router (R7000)".into(),
            mac_vendor: Some("Netgear".into()),
            model: Some("R7000".into()),
            is_gateway: true,
            ..Default::default()
        };
        let ddwrt = lookup_firmware_upgrade(&r7000).expect("R7000 must match DD-WRT fallback");
        assert_eq!(ddwrt.firmware_project, "DD-WRT");
        assert_eq!(ddwrt.firmware_selector_url, DDWRT_DATABASE_URL);
        assert!(ddwrt.device_howto_url.contains("wiki.dd-wrt.com"));

        // Classic 2008 Linksys WRT54G -> DD-WRT fallback with revision warning
        let wrt54g = DeviceFingerprint {
            id: "gw-5".into(),
            label: "Your Linksys router (WRT54G)".into(),
            mac_vendor: Some("Linksys".into()),
            model: Some("WRT54G".into()),
            is_gateway: true,
            ..Default::default()
        };
        let ddwrt_54g = lookup_firmware_upgrade(&wrt54g).expect("WRT54G must match DD-WRT");
        assert_eq!(ddwrt_54g.firmware_project, "DD-WRT");
        assert!(ddwrt_54g.revision_warning.is_some());

        // Already running DD-WRT -> stays quiet
        let already_ddwrt = DeviceFingerprint {
            id: "gw-6".into(),
            label: "Your ASUS router (RT-AC68U)".into(),
            mac_vendor: Some("ASUSTeK".into()),
            model: Some("RT-AC68U".into()),
            os_family: Some("ddwrt".into()),
            is_gateway: true,
            ..Default::default()
        };
        assert!(lookup_firmware_upgrade(&already_ddwrt).is_none());
    }
}
