#![forbid(unsafe_code)]

//! `hearth-intel` — Pure-Rust, zero-network, `wasm32-unknown-unknown`-ready threat intelligence
//! crate shared across Hearth CLI, Hearth Browser Shield (Chrome/Edge/Firefox/Safari), and
//! future mobile/desktop components.
//!
//! Built directly on `tirion-tools/libmaillookalike` for Mozilla Public Suffix List (PSL),
//! strict WHATWG URL parsing, Chromium 156 IDN spoof detection, lookalike analysis, and
//! redirector unwrapping.

pub mod advisory;
pub mod blocklist;
pub mod clickfix;
pub mod openwrt;
pub mod reputation;
pub mod rmm;

use std::io::Read;
use std::sync::OnceLock;

use flate2::read::GzDecoder;
pub use maillookalike;
pub use maillookalike::{Engine as LookalikeEngine, LinkLists, Psl};

pub use advisory::{
    ADVISORY_SIGNATURE_DOMAIN, AdvisoryEntry, AdvisoryError, AdvisoryFeed, AdvisoryMatch,
    AdvisoryUrgency, DeviceFingerprint, InstalledSoftware, ObservedService, RadarFinding,
    UpnpPortForward, builtin_baseline_feed, evaluate_devices,
};
pub use openwrt::{
    DDWRT_DATABASE_URL, DDWRT_INSTALL_GUIDE_URL, DDWRT_LATEST_BUILDS_URL, FirmwareUpgradeGuide,
    OPENWRT_QUICK_START_URL, OpenWrtUpgradeGuide, lookup_firmware_upgrade, lookup_openwrt_upgrade,
};
pub use blocklist::{
    Blocklist, BlocklistBuilder, BlocklistError, BlocklistHit, Category, SIGNATURE_DOMAIN,
};
pub use clickfix::{
    AitmAssessment, CardLeakEncoding, ClipboardAssessment, ClipboardVerdict, ConsentFixAssessment,
    ScarewareAssessment, ScriptAssessment, inspect_aitm_login_page, inspect_checkout_script,
    inspect_clipboard_text, inspect_consentfix_paste, inspect_fake_captcha_dom,
    inspect_scareware_page, is_high_entropy_ciphertext_blob, luhn_valid, payload_contains_card,
};
pub use reputation::{
    CardReaderAssessment, CheckoutAssessment, CheckoutVerdict, NavigationAssessment,
    NavigationVerdict, PaymentAllowlist, PlainAlert, WebRtcAssessment, assess_card_reader_script,
    assess_checkout_destination, assess_navigation_url, assess_webrtc_checkout,
    default_brand_engine, default_link_lists, is_blockchain_skimmer_rpc,
};
pub use rmm::{KNOWN_RMM_TOOLS, RmmAlert, RmmToolInfo, assess_rmm_process, known_rmm_tools};

static EMBEDDED_PSL_GZ: &[u8] = include_bytes!("../data/public_suffix_list.dat.gz");
static EMBEDDED_PSL: OnceLock<Psl> = OnceLock::new();

/// Returns the embedded Mozilla Public Suffix List (ICANN + private sections, MPL-2.0),
/// decompressed once and cached for the process/Wasm instance lifetime.
pub fn embedded_psl() -> &'static Psl {
    EMBEDDED_PSL.get_or_init(|| {
        let mut dec = GzDecoder::new(EMBEDDED_PSL_GZ);
        let mut text = String::new();
        dec.read_to_string(&mut text)
            .expect("embedded public_suffix_list.dat.gz must be valid gzip UTF-8");
        Psl::load(&text, Vec::new()).expect("embedded public_suffix_list.dat must parse")
    })
}
