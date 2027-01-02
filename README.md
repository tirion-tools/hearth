<p align="center">
  <img src="assets/icon-badge.svg" alt="Tirion Hearth" width="96" height="96">
</p>

# Tirion Hearth

Local, free protection for your web browser, saved passwords, clipboard, and home devices. Runs on Linux, Windows, and macOS, with Browser Shield for Chrome, Edge, Brave, Firefox, and Safari (macOS and iOS). No account, no ads, and no tracking.

This repository hosts official releases, signed security feeds, verification keys, documentation, and issue tracking for Tirion Hearth.

- **Gold dot:** Hearth is on and watching.
- **Grey dot:** Paused on the current site.
- **Red dot:** Hearth stopped something, or a device on your Wi-Fi needs a security update.

## What it catches

- **Browser scams, deceptive search ads, checkout skimmers, and local site reputation:** Defangs misleading Sponsored search ads in-place on Google, Bing, DuckDuckGo, Yahoo, and Brave Search when an ad displays one website while linking elsewhere, and catches cloaked ad redirects on landing. Stops fake fullscreen virus alarms, hidden credit-card skimmers (including hijacked tag-manager scripts and steganographic font/pixel exfiltration), drive-by web exploit loaders, HTML/SVG smuggling and malvertising downloads, fake "Click Allow" notification traps, malicious QR codes, fake "Verify you are human" copy-paste traps, OAuth ConsentFix and Device Code phishing, fake login popups, free-hosting phishing, and look-alike websites using signed local reputation feeds (`TBLK` + `TGOOD`) with zero per-URL cloud lookups.
- **Remote-control scams and Guardian Lock:** Warns or automatically blocks remote-access apps (AnyDesk, ScreenConnect, Quick Assist, TeamViewer, RustDesk, UltraViewer) when they start unexpectedly. Ideal for protecting a parent's PC while allowlisting your own trusted support tool (`hearth-vault rmm-policy set --mode auto-deny --allow rustdesk --helper-note "Call me before letting anyone onto this computer."`).
- **Password stealers, script droppers, vulnerable drivers, abandoned OEM helpers, and stealth implants:** Plants decoy login files beside your real browser, Keychain/Keyring, crypto wallet, SSH, and developer vaults. Catches browser debugger-attach and DLL/module injection, fake macOS password prompts, Office/browser LOLBin dropper chains, loaded and dormant abused Windows kernel drivers (`loldrivers.io`), abandoned or vulnerable OEM co-installers and helpers ([LOLOEM](https://github.com/tirion-tools/loloem)), generic Windows service privilege-escalation misconfigurations (`hearth-vault scan-drivers`), silent persistence changes, and obfuscated background implants (`hearth-vault scan-implants`).
- **Unpatched home devices:** Checks your PC, browsers, iPhones, iPads, routers, upstream ISP router, and cameras on your local Wi-Fi against a signed security advisory list updated every 6 hours. Correlates outdated devices with known active exploits and links supported routers to official OpenWrt or DD-WRT firmware guides.
- **Optional encrypted family status:** Check that a parent's or family member's device is safe without ever seeing their browsing, files, or alerts in the clear, powered by [Tirion Ember](https://tirion.tools/ember) (`ember.tirion.tools` or your own self-hosted relay). See [docs/FAMILY_RELAY.md](docs/FAMILY_RELAY.md).

## Install

Download checksum-verified, SLSA-attested builds from [GitHub Releases](https://github.com/tirion-tools/hearth/releases) or [tirion.tools/hearth](https://tirion.tools/hearth):

- **Ubuntu / Debian:** `hearth_<version>_amd64.deb` (`sudo apt install ./hearth_<version>_amd64.deb`)
- **Windows 10 / 11:** `hearth-<version>-windows-x86_64-setup.exe` (no admin required)
- **macOS (Apple Silicon / Intel):** `hearth-v<version>-macos-<arch>.tar.gz`
- **Browser extension (Chrome, Edge, Brave, Firefox):** `hearth-browser-shield-v<version>.zip`

## Privacy and Verification

Everything runs locally on your computer. Hearth never uploads your browsing history, passwords, card numbers, or home device list. Its automatic network checks fetch only static, post-quantum ML-DSA-65-signed (NIST FIPS 204) public security advisory and local reputation lists (`advisories`, `TBLK`, `TGOOD`, `TLOLD`, `LOLOEM`) over post-quantum TLS (`X25519MLKEM768`) every 6 hours, with zero per-URL or device telemetry. If you turn on Ember family status, only an end-to-end encrypted status summary leaves your device.

- **Feed signing public key (NIST FIPS 204 ML-DSA-65):** [keys/hearth-mldsa65.pub](keys/hearth-mldsa65.pub) (raw base64 in [keys/hearth-mldsa65.b64](keys/hearth-mldsa65.b64))
- **Raw public key SHA-256 fingerprint:** `5ead858e4b2dbb6e8e1fb17e55364acf345726be6305651e80ece1ee2fd2ddfc`

## Related Tirion projects

- [Tirion LOLOEM](https://github.com/tirion-tools/loloem): Open, Apache-2.0 catalog of vulnerable and abandoned OEM driver co-installers, updaters, and hardware helpers.
- [Tirion Ember](https://tirion.tools/ember): Zero-knowledge encrypted family status protocol (`libember`), stateless relay (`ember-relay`), and mobile helper apps (`ember-mobile`).
- [Tirion Minuki](https://github.com/tirion-tools/minuki): Static command behavior engine (`libminuki`), CLI, shell hooks, and GitHub Repo Shield Action.
- [libmaillookalike](https://github.com/tirion-tools/libmaillookalike): Pure-Rust Mozilla PSL, URL, and look-alike domain library.
- [Tirion Graphein](https://tirion.tools/graphein): Fast, free desktop email client with built-in phishing protection.

## License

Tirion Hearth is freeware, free for personal and family use. See [LICENSE](LICENSE).
