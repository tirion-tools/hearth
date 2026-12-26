#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = hearth_intel::inspect_clipboard_text(&text);
    let _ = hearth_intel::inspect_fake_captcha_dom(&text);
    let _ = hearth_intel::inspect_checkout_script(&text);
    let _ = hearth_intel::inspect_scareware_page("https://example.test", &text, true, true, true);
    let _ = hearth_intel::inspect_consentfix_paste(&text, "https://example.test/verify");
    let _ = hearth_intel::inspect_aitm_login_page(
        "https://login-check.example.test",
        &text,
        &text,
        true,
        true,
    );
    let _ = hearth_intel::is_high_entropy_ciphertext_blob(&text);
    let _ = hearth_intel::is_blockchain_skimmer_rpc(&text, &text);
});
