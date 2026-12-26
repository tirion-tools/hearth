//! Full embedded official IEEE OUI (40,000+ hardware vendor) lookup table.
//!
//! Compiled from `https://standards-oui.ieee.org/oui/oui.csv` via `scripts/update_oui_db.py`
//! into `data/oui.tsv.gz` (~385 KiB gzipped), decompressed lazily once into a `OnceLock`
//! with O(log n) binary search and friendly consumer-brand overrides for obscure OEM legal names.

use std::io::Read;
use std::sync::OnceLock;

use flate2::read::GzDecoder;

const OUI_TSV_GZ: &[u8] = include_bytes!("../data/oui.tsv.gz");

struct OuiDb {
    text: String,
    /// Sorted `(6-byte uppercase hex prefix, start_byte_offset, end_byte_offset)` into `text`.
    index: Vec<([u8; 6], usize, usize)>,
}

static OUI_DB: OnceLock<OuiDb> = OnceLock::new();

fn load_oui_db() -> &'static OuiDb {
    OUI_DB.get_or_init(|| {
        let mut dec = GzDecoder::new(OUI_TSV_GZ);
        let mut text = String::with_capacity(1_300_000);
        let _ = dec.read_to_string(&mut text);

        let mut index = Vec::with_capacity(42_000);
        let mut offset = 0usize;
        for line in text.split('\n') {
            let line_len = line.len();
            if let Some(tab) = line.find('\t') {
                if tab == 6 && line.as_bytes()[..6].iter().all(u8::is_ascii_hexdigit) {
                    let mut prefix = [0u8; 6];
                    prefix.copy_from_slice(&line.as_bytes()[..6]);
                    let val_start = offset + tab + 1;
                    let val_end = offset + line_len;
                    if val_end > val_start {
                        index.push((prefix, val_start, val_end));
                    }
                }
            }
            offset += line_len + 1;
        }
        OuiDb { text, index }
    })
}

/// Friendly consumer-facing overrides where the official IEEE legal name hides the retail brand
/// (e.g. Shenzhen Zhibotong -> Zbtlink, BSH Hausgeraete -> BSH / Bosch).
const FRIENDLY_OVERRIDES: &[(&str, &str)] = &[
    ("04D4C4", "ASUSTeK"),
    ("2CAA8E", "Wyze Camera"),
    ("446132", "Ecobee"),
    ("547068", "VTech"),
    ("54E019", "Ring"),
    ("68A40E", "BSH / Bosch"),
    ("78A351", "Zbtlink"),
    ("88E712", "Whirlpool"),
    ("F85E3C", "Zbtlink"),
];

/// Look up a hardware vendor from a MAC address string (`"aa:bb:cc:dd:ee:ff"` or
/// `"AA-BB-CC-DD-EE-FF"`). Returns `None` for locally administered/randomized MACs or unknown OUIs.
pub fn lookup_vendor(mac: &str) -> Option<&'static str> {
    let hex: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(6)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex.len() != 6 {
        return None;
    }
    // Check locally administered bit (bit 1 of first octet): iOS/Android/Windows MAC randomization.
    if let Ok(first_byte) = u8::from_str_radix(&hex[0..2], 16) {
        if (first_byte & 0x02) != 0 {
            return None;
        }
    }

    if let Ok(idx) = FRIENDLY_OVERRIDES.binary_search_by_key(&hex.as_str(), |(p, _)| *p) {
        return Some(FRIENDLY_OVERRIDES[idx].1);
    }

    let db = load_oui_db();
    let mut key = [0u8; 6];
    key.copy_from_slice(hex.as_bytes());
    let idx = db.index.binary_search_by_key(&key, |(p, _, _)| *p).ok()?;
    let (_, start, end) = db.index[idx];
    db.text.get(start..end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_ieee_oui_table_is_loaded_and_resolves_vendors() {
        let db = load_oui_db();
        assert!(
            db.index.len() > 35_000,
            "expected full IEEE OUI table (>35k entries), got {}",
            db.index.len()
        );
        for w in db.index.windows(2) {
            assert!(w[0].0 < w[1].0, "IEEE OUI table must be strictly sorted");
        }

        assert_eq!(lookup_vendor("04:d4:c4:11:22:33"), Some("ASUSTeK"));
        assert!(lookup_vendor("00-11-32-aa-bb-cc").unwrap_or("").contains("Synology"));
        assert_eq!(lookup_vendor("2c:aa:8e:00:01:02"), Some("Wyze Camera"));
        assert_eq!(lookup_vendor("68:a4:0e:11:22:33"), Some("BSH / Bosch"));
        assert_eq!(lookup_vendor("88:e7:12:44:55:66"), Some("Whirlpool"));
        assert_eq!(lookup_vendor("54:70:68:aa:bb:cc"), Some("VTech"));
        assert_eq!(lookup_vendor("44:61:32:01:02:03"), Some("Ecobee"));
        assert_eq!(lookup_vendor("54:e0:19:de:ad:be"), Some("Ring"));
        assert_eq!(lookup_vendor("78:a3:51:00:11:22"), Some("Zbtlink"));
        assert_eq!(lookup_vendor("f8:5e:3c:33:44:55"), Some("Zbtlink"));
        // Apple / Raspberry Pi from full IEEE DB (not in overrides!)
        assert!(lookup_vendor("00:03:93:11:22:33").unwrap_or("").contains("Apple"));
        assert!(lookup_vendor("b8:27:eb:11:22:33").unwrap_or("").contains("Raspberry Pi"));
        // Randomized locally-administered MAC (0x02 bit set) -> None
        assert_eq!(lookup_vendor("02:d4:c4:11:22:33"), None);
    }
}
