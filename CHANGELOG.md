# Changelog

## v0.1.0 — Initial Release

Tirion Hearth launches as its own dedicated open-source consumer guardian (split cleanly out of `tirion-tools/minuki`, which remains focused on `libminuki`, CLI/shell hooks, and GitHub repository protection).

### Highlights
- **Hearth Browser Shield (MV3, pure-Rust Wasm):**
  - Scareware / "Browlock" fullscreen, keyboard-lock, and audio-siren tech-support scam killer.
  - 5-crew checkout credit-card skimmer defense (WebRTC/TURN smuggling, blockchain `eth_call` RPC kill-switch, RSA/AES encrypted post-card-read exfiltration correlation, third-party/`jsDelivr` card-input reader attribution, hidden Stripe/Adyen/Braintree/PayPal iframe swap detection, multi-skimmer banner accumulation).
  - ConsentFix OAuth authorization-code paste-back blocker (defends against MFA & Passkey bypasses).
  - Structural Browser-in-the-Browser (BitB) fake login-popup detector.
  - ClickFix / FileFix clipboard & fake-CAPTCHA DOM guard.
  - Offline Chromium-156 IDN spoof & brand look-alike warnings via `libmaillookalike`.
  - Dynamic toolbar status icon: gold (watching), grey (paused), red (alert).
- **Hearth Clipboard Guard (`hearth-guard`):** 100% offline Linux (X11/Wayland) and Windows clipboard quarantine powered by `libminuki`.
- **Hearth Password Vault & Remote-Access Scam Guard (`hearth-vault`):** Canary credential tripwires, real vault protection, process-attributed outbound egress correlation, and `LOLRMM`-backed signed remote-control app scam alerts (`AnyDesk`, `ScreenConnect`, `Quick Assist`, `TeamViewer`, `RustDesk`, etc.).
- **Hearth Home Device Radar (`hearth-radar`):** Local PC, mDNS Apple/iOS, ARP/OUI, and surgical read-only LAN fingerprinting matched locally against the 6-hourly Ed25519-signed advisory feed (`advisories-latest`).
- **Hearth Desktop & Self-Defense (`hearth-desktop`, `hearth-selfdefense`):** Calm plain-English loopback dashboard with OS process hardening, HMAC-SHA256 config integrity, and canary self-healing.
- **Installers:** Ubuntu `.deb`, user-scope Windows `.exe`, and portable `hearth-browser-shield-v0.1.0.zip`.
