<p align="center">
  <img src="assets/icon-badge.svg" alt="Tirion Hearth" width="96" height="96">
</p>

# Tirion Hearth

*The most important part of a house: associated with warmth, comfort, and keeping watch over what's inside.*

Most security software is built like a moat — keep threats outside, and everything collapses the moment something slips in. **Hearth** is an open-source, zero-telemetry guardian built for everyday people that keeps quiet watch over your **browser**, **saved passwords**, **clipboard**, and **home devices** — without scary pop-ups, accounts, or paid upsells.

- **Gold dot** = Hearth is lit and watching
- **Grey dot** = Paused on this site
- **Red dot** = Hearth stopped something or a home device needs an update

---

## What Hearth Protects You From

Traditional consumer antivirus scans downloaded executables, so it routinely misses modern malware-free and browser-layer attacks that enterprise security teams pay $50–$200/seat/year to stop. Hearth brings those defenses to regular people for free under the MIT license:

### 1. Browser Shield (`browser-extension/` + pure-Rust Wasm)
Works offline inside **Chrome, Edge, Brave, and Firefox** (Manifest V3, zero `cookies`/`history` permissions, zero cloud URL tracking):
- **Fake Virus Alarms ("Browlock" Scareware):** Kills fullscreen & keyboard-lock traps and mutes fake Microsoft Defender / Apple Support siren tabs before anyone calls a scammer.
- **Credit Card Skimmers at Checkout:** Synchronously stops Magecart and late-2026 evasive skimmer crews — including WebRTC/TURN smuggling (`KghRtc`), blockchain `eth_call` RPC loaders (`RTCGnaw`), RSA/AES encrypted post-card-read exfiltration (`CompatSkim`/`Payhijack`), compromised `jsDelivr`/chat widget card readers (`ChatSDK`/`MasB`), hidden Stripe/Adyen/Braintree iframe swaps, and simultaneous dual-skimmer infections.
- **Fake "Verify You Are Human" Scams (ClickFix & FileFix):** Blocks malicious copy-paste commands before they reach your clipboard and warns on fake CAPTCHA overlays.
- **Account-Takeover Paste Traps (ConsentFix):** Blocks pasting `localhost` / OAuth authorization codes into untrusted pages (which otherwise bypass 2FA and Passkeys).
- **Fake Sign-In Popups (Browser-in-the-Browser) & Look-Alike Websites:** Detects fake in-page Google/Microsoft/Apple/PayPal login popups and flags look-alike & Chromium-156 IDN spoof domains locally via [`libmaillookalike`](https://github.com/tirion-tools/libmaillookalike).

### 2. Offline Clipboard Guard (`hearth-guard`)
- Runs 100% offline (`PrivateNetwork=yes` on Linux `systemd`) using [`libminuki`](https://github.com/tirion-tools/minuki) + air-gapped Wasm verification.
- Quarantines malicious ClickFix commands on Linux (X11 + Wayland) and Windows before you can paste them, with timed restore and password-manager exclusion awareness.

### 3. Password Vault & Remote-Access Scam Guard (`hearth-vault`)
- **Infostealer Canary Tripwires:** Plants decoy SQLite browser `Login Data`/`Cookies`, AWS, SSH, and wallet files beside real vaults; correlates unauthorized access with process-attributed outbound network connections, freezes confirmed stealers (opt-in `--enforce`), and walks you through a calm 3-step recovery checklist from your phone.
- **Remote-Access Scam Interrupter (`LOLRMM`):** Alerts immediately in plain English if a legitimately signed remote-control app (*AnyDesk, ScreenConnect, Quick Assist, TeamViewer, RustDesk, UltraViewer, GoTo Assist, Splashtop*, etc.) starts unexpectedly — interrupting the #1 tech-support & bank-impersonation scam kill chain while supporting an allowlist for trusted family helpers.

### 4. Home Device Update Radar (`hearth-radar`)
- Quietly checks your PC, browsers, and local home Wi-Fi devices (Apple/iOS via mDNS, routers via Dropbear/OpenSSH/Boa/GoAhead/DNS/UPnP read-only checks, cameras, baby monitors) against an **Ed25519-signed** static advisory feed refreshed every 6 hours from Apple `gdmf`, Chrome, Firefox, and CISA KEV — zero telemetry leaves your house.

### 5. Calm Desktop Dashboard & Self-Defense (`hearth-desktop` + `hearth-selfdefense`)
- Loopback-only (`127.0.0.1:0`) plain-English dashboard with a per-session 256-bit Bearer token and strict `Host`/`Origin` DNS-rebinding defenses.
- Process hardening (Linux `PR_SET_DUMPABLE=0` + auto-resurrecting `systemd` units; Windows Protected Process DACL stripping `PROCESS_TERMINATE`/`PROCESS_VM_WRITE`), HMAC-SHA256 anti-tamper config integrity, and canary self-healing.

---

## Install

Download signed installers and the Browser Shield zip from [**GitHub Releases**](https://github.com/tirion-tools/hearth/releases) or [**tirion.tools/hearth**](https://tirion.tools/hearth):

- **Ubuntu / Debian:** `hearth_<version>_amd64.deb` (`sudo apt install ./hearth_<version>_amd64.deb`)
- **Windows 10/11 (no admin required):** `hearth-<version>-windows-x86_64-setup.exe`
- **Browser Shield (Chrome, Edge, Brave, Firefox):** `hearth-browser-shield-v<version>.zip`

## Build From Source

```bash
# Run all Rust unit & red-team tests
cargo test --workspace --release

# Build the zero-tooling pure-Rust Wasm browser engine & run end-to-end JS tests
rustup target add wasm32-unknown-unknown
./browser-extension/build.sh
node browser-extension/test-wasm.mjs
```

## Privacy & Security

- **Zero telemetry, zero accounts, zero cloud browsing history.**
- All URL, checkout, clipboard, and vault checks run locally on your machine.
- The only outbound check Hearth performs is `hearth-radar` fetching the static, Ed25519-signed public advisory list from GitHub Releases every 6 hours (no device inventory is ever uploaded).

## Related Tirion Projects

- [**Tirion Minuki**](https://github.com/tirion-tools/minuki) — Static command behavior engine (`libminuki`), CLI, shell hooks, and GitHub Repo Shield Action (powers Hearth's offline clipboard guard).
- [**libmaillookalike**](https://github.com/tirion-tools/libmaillookalike) — Pure-Rust Mozilla PSL, WHATWG URL, and Chromium-156 IDN/lookalike engine.
- [**Tirion Graphein**](https://tirion.tools/graphein) — Fast, free desktop email client with built-in phishing protection.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
