//! Red-team regression tests for Tirion Hearth Tier 1 consumer defenses:
//!   1. Fullscreen/audio scareware ("browlock") tech-support scams
//!   2. ConsentFix OAuth authorization-code paste hijacking (bypasses MFA & Passkeys)
//!   3. LOLRMM signed remote-access scam interrupter

use hearth_intel::{assess_rmm_process, inspect_consentfix_paste, inspect_scareware_page};

#[test]
fn blocks_tech_support_scareware_browlock_and_allows_real_vendor_docs() {
    let scam_text = "Windows Defender Security Alert! Access to this PC has been blocked due to Trojan Spyware. Error code: 0x80070422. Do not restart your computer. Call Microsoft Support immediately: 1-888-555-0199.";
    let r = inspect_scareware_page(
        "https://win-alert-992.example/scan",
        scam_text,
        true,
        true,
        true,
    );
    assert!(r.blocked, "expected browlock scareware block: {r:?}");
    assert!(r.alert.is_some());

    // Official Microsoft support article mentioning Windows Defender + phone should never trigger
    let official = inspect_scareware_page(
        "https://support.microsoft.com/en-us/windows/defender",
        scam_text,
        false,
        false,
        false,
    );
    assert!(!official.blocked, "false positive on official microsoft.com");

    // Ordinary security news blog mentioning Windows Defender without trap API or phone should stay quiet
    let blog = inspect_scareware_page(
        "https://securitynews.example/article/defender-update",
        "Microsoft released a Windows Defender update today addressing common malware.",
        false,
        false,
        false,
    );
    assert!(!blog.blocked, "false positive on benign news article");
}

#[test]
fn blocks_consentfix_oauth_code_paste_and_allows_local_dev() {
    let entra_redirect =
        "http://localhost:8400/?code=0.AXEA_fake_auth_code_payload_for_testing_only_1234567890&session_state=abc-123";
    let r = inspect_consentfix_paste(entra_redirect, "https://verify-account.example/step2");
    assert!(r.blocked, "missed ConsentFix localhost redirect paste: {r:?}");
    assert!(r.alert.is_some());

    let native_redirect =
        "https://login.microsoftonline.com/common/oauth2/nativeclient?code=0.AXEA_fake_token_999&state=xyz";
    let r2 = inspect_consentfix_paste(native_redirect, "https://docs-viewer.example/open");
    assert!(r2.blocked, "missed ConsentFix nativeclient redirect paste: {r2:?}");

    // Local developer pasting into their own localhost app must NOT be blocked
    let dev = inspect_consentfix_paste(entra_redirect, "http://localhost:3000/callback");
    assert!(!dev.blocked, "false positive on localhost dev target");

    // Normal URL paste must NOT be blocked
    let normal = inspect_consentfix_paste(
        "https://tirion.tools/hearth",
        "https://notes.example/bookmarks",
    );
    assert!(!normal.blocked, "false positive on ordinary URL paste");
}

#[test]
fn detects_lolrmm_scam_tools_and_respects_user_allowlist() {
    for (proc_name, path, expected_id) in [
        ("AnyDesk.exe", Some(r"C:\Users\Mom\Downloads\AnyDesk.exe"), "anydesk"),
        (
            "ScreenConnect.Client.exe",
            Some(r"C:\Users\Dad\Downloads\ScreenConnect.Client.exe"),
            "screenconnect",
        ),
        ("QuickAssist.exe", None, "quickassist"),
        ("rustdesk", Some("/usr/bin/rustdesk"), "rustdesk"),
        ("TeamViewerQS.exe", None, "teamviewer"),
        ("UltraViewer_Desktop.exe", None, "ultraviewer"),
    ] {
        let hit = assess_rmm_process(proc_name, path, &[])
            .unwrap_or_else(|| panic!("missed LOLRMM process: {proc_name}"));
        assert_eq!(hit.tool_id, expected_id);
        assert!(hit.high_scam_abuse);
        assert!(hit.alert.summary.contains("NEVER"));
    }

    // Explicitly allowlisted family IT tool stays quiet
    assert!(assess_rmm_process("rustdesk", None, &["rustdesk".to_string()]).is_none());

    // Normal everyday apps stay quiet
    for safe in ["firefox.exe", "chrome", "hearth-desktop", "libreoffice"] {
        assert!(assess_rmm_process(safe, None, &[]).is_none(), "false positive: {safe}");
    }
}

#[test]
fn blocks_hearth_brand_impersonation_scareware_and_aitm_reverse_proxy_clones() {
    use hearth_intel::{inspect_aitm_login_page, inspect_scareware_page};

    // 1. Fake "Tirion Hearth" tech-support scam page spoofing Hearth itself
    let fake_hearth = inspect_scareware_page(
        "https://hearth-fix-alert.example/scan",
        "Tirion Hearth Security Alert: Your computer is infected! Call Support Immediately 1-888-555-0199. Do not restart.",
        true,
        false,
        false,
    );
    assert!(fake_hearth.blocked, "must catch fake Hearth brand scareware");
    assert!(
        fake_hearth
            .alert
            .as_ref()
            .unwrap()
            .summary
            .contains("Real Hearth alerts never show a phone number")
    );

    // 2. Evilginx / Tycoon2FA AiTM reverse-proxy Microsoft login clone on unofficial domain
    let aitm_ms = inspect_aitm_login_page(
        "https://login-office-verify.example/oauth2/signin",
        "Sign in to your account",
        "Microsoft account Sign in to your account. Approve sign in request in Open your Microsoft Authenticator app.",
        true,
        true,
    );
    assert!(aitm_ms.blocked, "must block Evilginx Microsoft login clone");
    assert_eq!(aitm_ms.impersonated_provider.as_deref(), Some("Microsoft"));

    // 3. Official Microsoft & Google sign-in pages stay completely quiet
    let real_ms = inspect_aitm_login_page(
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "Sign in to your account",
        "Microsoft account Sign in to your account. Open your Microsoft Authenticator app.",
        true,
        true,
    );
    assert!(!real_ms.blocked, "must never block real login.microsoftonline.com");

    let real_google = inspect_aitm_login_page(
        "https://accounts.google.com/v3/signin",
        "Sign in - Google Accounts",
        "Use your Google Account. 2-Step Verification.",
        true,
        true,
    );
    assert!(!real_google.blocked, "must never block real accounts.google.com");
}
