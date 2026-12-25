<p align="center">
  <img src="assets/icon-badge.svg" alt="Tirion Hearth" width="96" height="96">
</p>

# Tirion Hearth

Local, free, open-source protection for your web browser, saved passwords, clipboard, and home devices. Runs on Linux, Windows, and Chrome, Edge, Brave, and Firefox, with no account and no tracking.

- **Gold dot:** Hearth is on and watching.
- **Grey dot:** Paused on the current site.
- **Red dot:** Hearth stopped something, or a device on your Wi-Fi needs a security update.

## What it catches

- **Browser scams and checkout skimmers:** Stops fake fullscreen virus alarms, hidden credit-card skimmers at checkout, fake "Verify you are human" copy-paste traps, fake in-page login popups, and look-alike websites.
- **Remote-control scams:** Warns or automatically blocks remote-access apps (AnyDesk, ScreenConnect, Quick Assist, TeamViewer, RustDesk, UltraViewer) when they start unexpectedly. Ideal for protecting a parent's PC while allowlisting your own trusted support tool (`hearth-vault rmm-policy set --mode auto-deny --allow rustdesk --helper-note "Call me before letting anyone onto this computer."`).
- **Password stealers:** Plants decoy login files beside your real browser and SSH vaults to catch infostealers immediately, and walks you through clear recovery steps from your phone if a real vault is touched.
- **Unpatched home devices:** Checks your PC, browsers, iPhones, routers, and cameras on your local Wi-Fi against a signed security advisory list updated every 6 hours.

## Install

Download signed builds from [GitHub Releases](https://github.com/tirion-tools/hearth/releases) or [tirion.tools/hearth](https://tirion.tools/hearth):

- **Ubuntu / Debian:** `hearth_<version>_amd64.deb` (`sudo apt install ./hearth_<version>_amd64.deb`)
- **Windows 10 / 11:** `hearth-<version>-windows-x86_64-setup.exe` (no admin required)
- **Browser extension (Chrome, Edge, Brave, Firefox):** `hearth-browser-shield-v<version>.zip`

## Privacy

Everything runs locally on your computer. Hearth never uploads your browsing history, passwords, card numbers, or home device list. Its only network check is downloading a static, Ed25519-signed list of public security advisories every 6 hours.

## Build from source

```bash
cargo test --workspace --release
rustup target add wasm32-unknown-unknown
./browser-extension/build.sh
node browser-extension/test-wasm.mjs
```

Want the architecture, detection mechanisms, cryptography, and threat model at a glance? See [TECHNICAL.md](TECHNICAL.md).

## Related Tirion projects

- [Tirion Minuki](https://github.com/tirion-tools/minuki): Static command behavior engine (`libminuki`), CLI, shell hooks, and GitHub Repo Shield Action.
- [libmaillookalike](https://github.com/tirion-tools/libmaillookalike): Pure-Rust Mozilla PSL, URL, and look-alike domain library.
- [Tirion Graphein](https://tirion.tools/graphein): Fast, free desktop email client with built-in phishing protection.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
