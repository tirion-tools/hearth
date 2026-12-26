#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut policies = Vec::new();
    hearth_vault::parse_managed_policy_json("Google Chrome", "fuzz.json", &text, &mut policies);
    let _ = hearth_vault::extensions::is_official_extension_update_url(&text);
    let _ = hearth_vault::inspect_persistence_command(&text);
});
