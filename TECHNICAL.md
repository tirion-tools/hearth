# Tirion Hearth: Technical Reference

This document summarizes Hearth's crate layout, detection mechanisms, cryptography, self-defense controls, and threat model at a glance for security engineers and auditors.

## Workspace Layout

| Component | Language / Target | Role |
| --- | --- | --- |
| `crates/hearth-intel` | Rust (`#![forbid(unsafe_code)]`, `wasm32`-ready) | Offline threat intelligence: Mozilla PSL, Chromium-156 IDN & look-alike checks (`maillookalike v0.2.0`), Ed25519-signed `TBLK\x01` blocklist, ClickFix, ConsentFix, scareware/browlock, 5-crew checkout skimmer heuristics, and `LOLRMM` catalog. |
| `crates/hearth-wasm-browser` | Rust -> `wasm32-unknown-unknown` (`cdylib`) | Zero-tooling WebAssembly build (`opt-level = "z"`, LTO, stripped, no `npm`/`webpack`/`wasm-pack`) consumed by `browser-extension/`. |
| `browser-extension/` | Portable Manifest V3 (Chrome, Edge, Brave, Firefox) | Dual-world (`MAIN` + `ISOLATED`) runtime sentinel with closed Shadow-DOM warning banner, zero `cookies`/`history` permissions, and zero cloud lookups. |
| `crates/hearth-guard` | Rust (Linux X11/Wayland + Windows Win32) | 100% offline (`PrivateNetwork=yes`) clipboard guard powered by `libminuki` + air-gapped POSIX Wasm sandbox. |
| `crates/hearth-vault` | Rust (Linux `procfs` + Windows IP Helper / ToolHelp) | Infostealer canary tripwires, real vault monitoring (`Login Data`, `Cookies`, `Local State`, Firefox, SSH, AWS, Kube), process-attributed egress correlation, `LOLRMM` auto-deny policy, and browser App-Bound Encryption / DLL-injection guard. |
| `crates/hearth-radar` | Rust (`mdns-sd`, `netdev`, `sysinfo`, `ureq` + `ring`) | Unprivileged local PC, double-NAT upstream ISP router / bridge-mode modem (`tracepath`/`tracert` max 4 hops with strict RFC-1918/CGNAT boundary stop + `192.168.100.1`), and private-LAN fingerprinter matched locally against the 6-hourly Ed25519-signed advisory feed (`advisories-latest`). |
| `crates/hearth-selfdefense` | Rust (`ring::hmac`, `subtle`, `libc`/`windows-sys`) | Process hardening, HMAC-SHA256 anti-tamper policy with monotonic `seq` anti-rollback, authenticated shutdown signal trap, binary SHA-256 verification, and canary self-healing. |
| `crates/hearth-desktop` | Rust (loopback HTTP `127.0.0.1:0`) | Plain-English status dashboard secured with a per-session 256-bit Bearer token, strict `Host`/`Origin` DNS-rebinding & CSRF checks, and strict CSP. |

## Browser Shield Detection Mechanisms

1. **Checkout Credit-Card Skimmers (Magecart & Late-2026 5-Crew Campaigns):**
   - Enters Sensitive Form Mode only when Luhn-valid card inputs are present; holds digits strictly in closure-private volatile RAM and wipes on `pagehide`/`beforeunload`.
   - Synchronously intercepts `fetch`, `XMLHttpRequest`, `navigator.sendBeacon`, `WebSocket`, `Image.src`, `HTMLFormElement.submit`, and `EventSource`.
   - **WebRTC & TURN Credential Smuggling (`KghRtc`/`QuickFetch`/`RTCGnaw`):** Wraps `RTCPeerConnection` and `RTCDataChannel.prototype.send` at `document_start`, blocking WebRTC creation/send on checkout pages and flagging high-entropy hex/base64 TURN `username` smuggling.
   - **Blockchain RPC Loaders (`RTCGnaw`):** Synchronously blocks `eth_call` / `eth_getStorageAt` / `eth_getCode` and public BNB/Sepolia/Polygon/Infura/Alchemy/Ankr RPC calls from retail checkouts.
   - **Encrypted Exfiltration & Third-Party Widget Readers (`CompatSkim`/`Payhijack`/`ChatSDK`/`MasB`):** Wraps `HTMLInputElement.prototype.value` getter on card inputs to attribute third-party/shared-CDN (`cdn.jsdelivr.net`, `unpkg.com`) script readers before encryption, and correlates `crypto.subtle.encrypt` + Shannon high-entropy ciphertext POST blobs sent within 3 seconds of a card read.
   - **Hidden Payment Iframe Swaps & Multi-Skimmer Accumulation:** Parses payment `<iframe>` URLs strictly via `new URL(...).hostname` (`js.stripe.com`, `checkoutshopper-live.adyen.com`, `assets.braintreegateway.com`, `paypal.com/smart/buttons`) to flag hidden real frames under fake host forms, and accumulates simultaneous skimmer alerts in the Shadow-DOM banner.
2. **Scareware / "Browlock" Tech-Support Scams:**
   - Intercepts `requestFullscreen()`, `navigator.keyboard.lock()`, and `speechSynthesis.speak()`, canceling fullscreen/keyboard traps and muting alarm audio when paired with impersonated support brands and urgent fake-infection/phone lures (excluding official vendor domains).
3. **ClickFix, FileFix & ConsentFix:**
   - Intercepts `navigator.clipboard.writeText`, `navigator.clipboard.write`, `copy` `setData`, and fake-CAPTCHA DOM overlays.
   - Intercepts `paste` events to block ConsentFix OAuth authorization-code redirects (`http://localhost.../?code=...`, Microsoft Entra `0.A...`, Google `4/0A...`) pasted into untrusted third-party origins, while allowing `localhost` developer targets.
4. **Browser-in-the-Browser (BitB) & Look-Alike Domains:**
   - Detects high-`z-index` fixed/absolute overlays mimicking brand URL bars (`accounts.google.com`, `login.microsoftonline.com`, `appleid.apple.com`, `www.paypal.com`) alongside password/iframe sinks on non-brand origins.
   - Evaluates top-level navigations offline via `maillookalike` (Chromium-156 IDN spoofs, brand confusables, and signed `TBLK\x01` blocklist) in ~0.05 ms/call.

## Endpoint Vault, RMM Auto-Deny & Browser Integrity (`hearth-vault`)

- **Canary Tripwires & Real Vault Protection:** Plants decoy 4 KiB SQLite 3 `Login Data`/`Cookies`, AWS, SSH, and wallet files. Watches real Chromium (`Local State`, `Login Data`, `Cookies`, `Web Data`), Firefox (`logins.json`, `key4.db`, `cookies.sqlite`), SSH, AWS, Kube, and Git stores. Allowlists processes strictly by canonical on-disk executable path (never `argv[0]`).
- **Browser App-Bound Encryption & Injection Guard (`BLINDINGCAN` / `ChromElevator`):**
  - Monitors running browser processes for `--remote-debugging-port` / `--remote-debugging-pipe` / `--load-extension` combined with `--headless`, real user profiles, or staged parents.
  - Flags browsers spawned directly from `Temp`, `Downloads`, `/tmp`, `/dev/shm`, LOLBins (`powershell`, `mshta`, `wscript`, `rundll32`), or spoofed staging directories.
  - Inspects loaded modules inside live browser processes (Linux `/proc/<pid>/maps`, Windows `CreateToolhelp32Snapshot` `TH32CS_SNAPMODULE`) for untrusted or deleted `.dll`/`.so` injections.
- **Configurable `LOLRMM` Scam Interrupter:** Matches running processes against a curated `magicsword-io/LOLRMM` catalog (24+ high-abuse remote-control tools). Supports `warn` (default) and `auto-deny` (immediately terminates unrecognized RMM tools with anti-brick guardrails and optional family helper note), persisted in HMAC-SHA256 sealed `policy.json`.

## Cryptography, Privacy & Self-Defense

- **Ed25519 Advisory Feed (`advisories-latest`):** Refreshed every 6 hours via GitHub Actions from Apple `gdmf`, Chrome VersionHistory, Mozilla Firefox, and CISA KEV consumer watchlist. Signed with domain separation (`hearth-advisories-v1`) using a dedicated Hearth Ed25519 keypair (verifying pubkey embedded in `hearth-radar`). Matching runs 100% locally; no device inventory is ever transmitted.
- **Process Self-Defense (`hearth-selfdefense`):**
  - Linux: `prctl(PR_SET_DUMPABLE, 0)`, `PR_SET_NO_NEW_PRIVS`, auto-resurrecting `systemd --user` units (`Restart=always`, `RestartSec=1`), `PrivateNetwork=yes` on `hearth-guard`.
  - Windows: Protected Process DACL via `SetSecurityInfo` stripping `PROCESS_TERMINATE` and `PROCESS_VM_WRITE` for non-admin callers.
  - Config integrity: `ring::hmac` HMAC-SHA256 envelope + monotonic `seq` anti-rollback (tampering fails closed and keeps protection active).
- **Supply Chain:** Every release publishes SHA-256 checksums (`SHA256SUMS.txt`) and SLSA build provenance attestations (`actions/attest-build-provenance`).
