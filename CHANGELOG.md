# Changelog

## v0.3.0: Proactive Skimmer & Browser Hardening, Router Fossil Detector, OpenWrt/DD-WRT Guides, & Extension/Persistence Audits (GPL-3.0)

- **Proactive Browser Shield Hardening (Ahead of Next-Gen Skimmers, PCI-Validated):**
  - Closes `about:blank` / `srcdoc` iframe realm escapes (`match_about_blank: true`, `match_origin_as_fallback: true`) and non-configurably locks critical browser network sinks (`fetch`, `sendBeacon`, `RTCPeerConnection`, `WebTransport`, `EventSource`, `Worker`, `SharedWorker`, `ServiceWorkerContainer.register`).
  - Blocks `WebTransport` (HTTP/3 QUIC) checkout exfiltration, stash-and-exfil writes to `localStorage`/`sessionStorage`/`document.cookie`, covert `<link rel="dns-prefetch|preconnect">`/`setAttribute`/`FontFace`/`Speculation Rules` exfiltration, `FormData` harvesting, `form.requestSubmit`, untrusted `Worker.postMessage`, and third-party Service Worker installs during checkout.
  - Extends encrypted post-card-read ciphertext blocking (`CompatSkim`/`Payhijack`) across `XHR`, `sendBeacon`, and `WebSocket`, and adds offscreen payment-iframe swap detection (explicitly excluding benign Stripe/PayPal/Adyen controller/3DS2 frames).
  - Wires **AiTM reverse-proxy login clone detection** (`Evilginx`/`Tycoon2FA`) and **Tirion Hearth brand impersonation** scareware blocking into the extension Wasm bundle.
  - Validated with a 25-provider PCI compatibility suite (Stripe, Shopify, Shop Pay, Etsy, Adyen, PayPal, Braintree, Square, Klarna, BigCommerce, WooCommerce, Wix, Squarespace, Amazon Pay, Spreedly, VGS, Basis Theory, CardinalCommerce 3DS2, Forter, Signifyd, Riskified, Sift, Kount).
- **Comprehensive Home Device & Router Fossil Radar (`hearth-radar`):**
  - **Double-NAT / Cascaded ISP Router & Bridge-Mode Modem Discovery:** Unprivileged hop tracing (hard stop at CGNAT/public IPs) plus `192.168.100.1` bridge-mode modem fallback and ISP HTTP vendor inference.
  - **Household Gadget Discovery:** Concurrent LAN-wide SSDP (`ssdp:all`, strict RFC 1918 + sender-IP SSRF validation), expanded passive mDNS (`_matter._tcp`, `_smb._tcp`, `_printer._tcp`, `_esphomelib._tcp`), 279 IEEE-verified household OUIs, and targeted `DeviceModel` firmware matching.
  - **CVE-Free Router Fossil & Staleness Detector:** Measures firmware build age (`Last-Modified` on `/` & `/favicon.ico`, HTML copyright), UPnP Linux kernel age (`2.4`/`2.6`/`3.x`/`4.x`), pure-Rust TLS 1.0/1.1 & X.509 cert crypto/age (`SHA-1`/`MD5`/`RSA-1024`), SSH `KEXINIT` legacy crypto, `RomPager`/`mini_httpd`/`thttpd`, SMBv1/TR-069/FTP exposure, and local WEP/WPA1/Open Wi-Fi security checks.
  - **Zbtlink / Wiflyer Supply-Chain Rule (`CVE-2026-66747` / ENDLESSDOORS)** with automatic OpenWrt-flashed exclusion.
  - **Automatic OpenWrt & DD-WRT Firmware + How-To Links:** Matches 90+ popular OpenWrt (verified against official OpenWrt 25.12.7) and DD-WRT Broadcom routers directly to official firmware selectors and step-by-step flashing guides.
- **Sleeper Browser Extension Auditor, Persistence Watchdog, & Self Threat Model (`hearth-vault`, `hearth-guard`):**
  - Audits Chrome/Brave/Edge/Chromium/Firefox extensions for silent permission creep, sideloads, and managed `ExtensionInstallForcelist` policy hijacks (with OS domain-join / MDM verification so home PCs cannot be tricked into trusting fake work policies).
  - Audits Linux/Windows/macOS startup items, systemd user units, crontabs, Run keys, scheduled tasks, and shell rc hijacks against HMAC-SHA256 tamper-locked baselines.
  - Adds OS-level ConsentFix clipboard quarantine to `hearth-guard` and publishes [THREAT_MODEL.md](THREAT_MODEL.md).
- **License:** Licensed under **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**.

## v0.2.0: Family RMM Auto-Deny & Browser App-Bound Encryption / Injection Guard

- **Configurable HMAC-locked Remote-Control Auto-Deny (`hearth-vault rmm-policy`):** Allows families to switch remote-control protection from `warn` to `auto-deny` (immediately closing unrecognized AnyDesk, ScreenConnect, Quick Assist, TeamViewer, RustDesk, UltraViewer, etc. processes), allowlist a trusted family support tool, and attach a plain-English helper note. Sealed under HMAC-SHA256 in `policy.json` so tampering fails closed.
- **Browser App-Bound Encryption & Injection Guard (`hearth-vault scan-browsers` + live `watch`):** Defends against Lazarus `BLINDINGCAN` / `ChromElevator`-style attacks by detecting browsers launched with `--remote-debugging-port` / `--remote-debugging-pipe` / `--load-extension` against real profiles or in headless mode, abnormal staged/LOLBin parent processes, and untrusted or deleted `.dll`/`.so` modules injected into live Chrome/Edge/Brave/Firefox processes.
- **Documentation:** Added concise consumer [README.md](README.md) and at-a-glance [TECHNICAL.md](TECHNICAL.md) engineering reference.

## v0.1.0: Initial Release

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
