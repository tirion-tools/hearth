# Tirion Hearth Threat Model

This document models both the external threats Hearth defends against and **Hearth itself as a future attack surface and social-engineering target** across Linux, macOS, Windows, and the Browser Shield extension.

## 1. Core Trust Boundaries

- **Zero accounts, zero telemetry:** No clipboard contents, visited URLs, installed extensions, startup entries, or LAN device inventories ever leave the user's machine.
- **Unprivileged runtime execution:** Hearth daemons run strictly as the normal signed-in user without root, Administrator, or kernel drivers.
- **Memory safety:** All core crates (`hearth-intel`, `hearth-radar`, `hearth-guard`, `hearth-vault`, `hearth-desktop`) enforce `#![forbid(unsafe_code)]` (only narrow OS FFI bindings in `hearth-selfdefense` / platform bridges where strictly required).

## 2. Hearth Desktop Daemons as an Attack Vector

As Hearth gains adoption, attackers will target both Hearth's code and Hearth's users directly.

### A. Process Termination, Memory Injection & DLL Hijacking
- **Threat:** Local malware tries to kill Hearth (`pkill`, `taskkill`), attach a debugger to inspect/patch RAM, or side-load a poisoned DLL next to Hearth on Windows.
- **Controls:**
  - **Linux:** `prctl(PR_SET_DUMPABLE, 0)` + `PR_SET_NO_NEW_PRIVS` + `/proc/self/status` `TracerPid` detection + authenticated `SIGTERM`/`SIGHUP` trap.
  - **macOS:** `ptrace(PT_DENY_ATTACH)` + `setrlimit(RLIMIT_CORE, 0)` + `sysctl(KERN_PROC_PID)` `P_TRACED` debugger detection + authenticated signal trap + `NSPasteboard` concealed/transient password-manager exclusion.
  - **Windows:** Restrictive `PROTECTED_DACL_SECURITY_INFORMATION` process DACL stripping `PROCESS_TERMINATE`, `PROCESS_SUSPEND_RESUME`, `PROCESS_VM_WRITE`, and `WRITE_DAC` from non-elevated malware; `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` at startup; `/DEPENDENTLOADFLAG:0x800` MSVC linker flag in `.cargo/config.toml`; `Program Files` default install directory (`packaging/windows/hearth.iss`) so standard-user malware cannot overwrite binaries on disk.
  - **Mutual Peer Watchdog:** Detects killed peers, on-disk binary SHA-256 changes, and deleted decoy canary tripwires (auto-restoring canaries immediately).

### B. Same-User Policy Tampering & Guardian Lock (Defeating Same-User HMAC Key Theft)
- **Threat:** Generic malware edits `~/.config/hearth/policy.json` to weaken protection (`rmm_policy = warn`). Advanced targeted malware reads the same-user `selfdefense.key` file and re-signs a forged `policy.json` with `seq + 1`.
- **Controls:**
  - **Baseline layer:** All policies and baselines are sealed with per-installation 256-bit **HMAC-SHA256** (`ring::hmac`, `0600` permissions), symlink refusal, and monotonic sequence numbers (`seq`) against rollback.
  - **Guardian Lock (targeted malware & family protection):** Users can lock `policy.json` with either an **off-disk Guardian Passphrase** (PBKDF2-HMAC-SHA256, 600,000 rounds; neither passphrase nor derived key is ever written to disk) or an **offline Ed25519 Guardian keypair** held on a separate device (`hearth-vault guardian-lock enable` / `keygen`).
  - **RAM-pinned anchor:** Running Hearth daemons pin the Guardian Lock anchor fingerprint in protected process RAM. Even if targeted same-user malware reads `selfdefense.key`, strips the Guardian Lock, and re-signs a weakened policy on disk, Hearth detects the anchor mismatch immediately, raises a `Critical` tamper alert, and fails closed (keeping `rmm_policy = AutoDeny` active).

### C. Reboot-Survival Sabotage (Autostart Removal)
- **Threat:** Malware cannot kill Hearth live, so it quietly deletes Hearth's `systemd --user` unit, macOS LaunchAgent (`tools.tirion.hearth-*.plist`), or Windows `HKCU\...\Run` entry so Hearth fails to start after the next reboot.
- **Controls:**
  - `hearth-vault`'s persistence watchdog explicitly self-monitors Hearth's own autostart entries against the HMAC-signed baseline and raises `HearthAutostartRemoved` (`Critical`) if any Hearth startup entry disappears or is altered.
  - Flags `--disable-extensions`, `--load-extension`, `--remote-debugging-port`, and `--disable-web-security` injected into browser shortcuts or startup items.

### D. Social Engineering & Fake "Hearth" Scareware
- **Threat:** A scam webpage mimics Hearth's gold ring icon and claims *"Tirion Hearth Critical Alert: Call Support at 1-888-XXX-XXXX or install AnyDesk."*
- **Controls:**
  - `inspect_scareware_page` explicitly watches for `tirion hearth`, `hearth security`, `hearth support`, and `tirion support` brand impersonation alongside toll-free phone numbers or fullscreen/keyboard-lock traps.
  - Real Hearth alerts never show a support phone number, never ask for payment, and never ask users to install remote-control software.
  - The local dashboard binds strictly to `127.0.0.1:0` with a per-session 256-bit random Bearer token verified in constant time, strict `Host` / `Origin` checks against DNS rebinding, and `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`.

### E. Malicious Local / LAN Inputs Targeting Hearth's Parsers (DoS, OOM, Symlink, SSRF)
- **Threat:** A malicious browser extension, startup file, rogue LAN gadget, or compromised router feeds Hearth a 500 MB JSON/XML payload, symlink to `/dev/zero`, CRLF HTTP smuggling, truncated DER X.509 certificate, DNS compression loop, or SSRF redirect (`LOCATION: http://169.254.169.254/...`).
- **Controls:**
  - **Symlink refusal:** Extension manifests, scripts, managed policies, persistence files, and signed baselines are checked with `symlink_metadata()` and rejected if symlinks or non-regular files.
  - **Strict byte & count caps:** Manifests/policies/persistence files capped at 128 KiB, extension scripts at 256 KiB, SSDP XML at 16 KiB, HTTP admin responses at 16 KiB, extension count at 128 per profile, persistence entries at 256, SSDP LAN devices at 32.
  - **SSRF & RFC 1918 LAN guardrails:** `hearth-radar` refuses non-RFC-1918 IPs, rejects SSDP `LOCATION:` URLs containing control characters, DNS names, non-`http` schemes, credentials, or IPs that do not match the exact private UDP sender. Upstream double-NAT tracing stops immediately at CGNAT (`100.64.0.0/10`) or public IPs and refuses 4-hop corporate RFC 1918 WANs.
  - **Continuous fuzzing:** `fuzz/` provides `cargo-fuzz` targets (`radar_parsers`, `vault_parsers`, `intel_parsers`) backed by deterministic adversarial parser tests run on every CI build.

### F. "Fake Work Policy" Bypass Abuse on Home PCs
- **Threat:** Browser hijackers drop `ExtensionInstallForcelist` ("Managed by your organization") onto a personal home PC and coach the victim to click *"Trust my work computer"* to silence the warning.
- **Controls:**
  - `hearth-vault` verifies OS-level domain join / MDM enrollment (`dsregcmd` / WMI on Windows, `realmd` / SSSD + Kerberos keytab on Linux, MDM `profiles` / `dsconfigad` on macOS).
  - On non-domain-joined home PCs, `ExtensionInstallForcelist` is always flagged as `Critical` and `--trust-managed-policy` is hard-refused.
  - Even on domain-joined work PCs, force-installed policies pointing outside the official Chrome or Edge Web Store update URLs remain `Critical`.

## 3. Hearth Browser Shield Extension as an Attack Vector

### A. Extension Fingerprinting & Evasion
- **Threat:** A skimmer or scam page probes `window` properties, wrapped function names (`fetch.name`), `chrome-extension://` URLs, or thrown error strings to detect Hearth Browser Shield and either go dormant or display a tailored *"Pause Hearth"* social-engineering lure.
- **Controls:**
  - `web_accessible_resources` is strictly empty (`[]`).
  - `content-main.js` defines zero named `__hearth*` globals on `globalThis`, preserves native `.name` properties on wrapped sinks (`fetch`, `RTCPeerConnection`, `sendBeacon`, `XMLHttpRequest.prototype.send`, etc.), and emits generic browser-style error messages (while showing full plain-English explanations exclusively inside the isolated Shadow DOM banner).
  - All JS clipboard/text heuristics enforce explicit input length caps (preventing ReDoS).

### B. Synchronous Blank-Iframe Sink Escape
- **Threat:** A checkout skimmer appends a fresh same-origin `about:blank` `<iframe>` and immediately grabs pristine `iframe.contentWindow.fetch` or `RTCPeerConnection` before MV3 `content_scripts` inject into the new frame.
- **Controls:**
  - `content-main.js` hooks `HTMLIFrameElement.prototype.contentWindow` and `contentDocument` getters so freshly accessed same-origin / `about:blank` frames synchronously inherit the parent's hardened sinks (`fetch`, `XHR`, `sendBeacon`, `WebSocket`, `RTCPeerConnection`, `WebTransport`, `Worker`, `EventSource`) while leaving cross-origin PCI frames (Stripe, Adyen, PayPal, 3DS2) untouched.

### C. Internal Message Hardening
- **Threat:** Unprivileged context attempts to invoke `hearth_toggle_pause` or read popup state.
- **Controls:**
  - `background.js` restricts `hearth_toggle_pause` and `hearth_get_popup_state` strictly to senders matching our own `popup.html` origin with no `sender.tab`, and validates pause hostnames strictly against `[a-z0-9.-]{1,253}`.

### D. Desktop <-> Extension Cross-Watch & Fake Store Clones
- **Threat:** Local malware deletes Hearth Browser Shield from disk, patches its manifest in place, adds Hearth's ID to `ExtensionInstallBlocklist`, or tricks a user into installing a fake "Tirion Hearth Pro" clone requesting `cookies` / `<all_urls>`.
- **Controls:**
  - `hearth-vault` cross-monitors Hearth Browser Shield against the HMAC-signed extension baseline: detects silent removal or same-version manifest modification (`HearthShieldRemovedOrModified`), detects `ExtensionInstallBlocklist` policies targeting Hearth (`HearthShieldBlocklistedByPolicy`), and flags any extension claiming the Tirion Hearth brand while requesting high-risk permissions real Hearth never uses (`HearthImpostorExtension`).

### E. Read-Only End-to-End Encrypted Family Status
- **Threat:** A compromised relay server tries to read family alerts, replay an old "green" status beacon to hide an active compromise, or abuse the Family feature for remote control; or a phone scammer coaches a parent into disabling Family Status sharing; or an attacker abuses arbitrary shared-folder/UNC paths.
- **Controls:**
  - **Zero-knowledge HTTPS relay only:** Uses `https://hearth-relay.tirion.tools` by default (or a user-specified self-hosted `https://` relay) and intentionally rejects non-HTTPS URLs, embedded credentials, and arbitrary shared-folder/SMB paths.
  - **End-to-end encryption:** Every beacon is encrypted with `AES-256-GCM` using a key derived from the per-device 256-bit Circle Key, fresh 96-bit CSPRNG nonce, and AAD bound to `(mailbox_id, device_id, schema_version)`. Even the relay mailbox ID is an anonymous HMAC-SHA256 hash.
  - **Structural privacy sanitizer:** URLs, file paths, email addresses, and raw IPv4 addresses are stripped from alert titles before encryption; browsing history, clipboard contents, and credentials are never included.
  - **Strictly read-only:** Zero remote control or remote policy modification endpoints exist in the Family protocol.
  - **Anti-replay & offline detection:** Monotonic `seq` rejects replayed older beacons; staleness checks flag devices that stop checking in after the configured window (default 24 hours).
  - **Guardian Lock protection:** When Guardian Lock is active, `hearth-desktop family stop-sharing` requires the off-disk Guardian passphrase.

## 4. Supply Chain & Update Integrity

- Advisory feeds (`hearth-advisories-v1.json`) and blocklists are strictly verified with RFC 8032 Ed25519 domain-separated signatures against Hearth's pinned public key, plus monotonic timestamp anti-rollback checks.
- Release artifacts carry SHA-256 checksums and SLSA build provenance attestations via GitHub Actions.
- Local dashboard firmware upgrade links are allowlisted strictly to `https://firmware-selector.openwrt.org/`, `https://openwrt.org/`, `https://dd-wrt.com/`, `https://wiki.dd-wrt.com/`, and `https://download1.dd-wrt.com/`.
