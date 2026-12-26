# Tirion Hearth Threat Model

This document models both the external threats Hearth defends against and **Hearth itself as a future attack surface and social-engineering target**.

## 1. Core Trust Boundaries

- **Zero accounts, zero telemetry:** No clipboard contents, visited URLs, installed extensions, startup entries, or LAN device inventories ever leave the user's machine.
- **Unprivileged execution:** Hearth runs strictly as the normal user without root, Administrator, or kernel drivers.
- **Memory safety:** All core crates (`hearth-intel`, `hearth-radar`, `hearth-guard`, `hearth-vault`, `hearth-desktop`) enforce `#![forbid(unsafe_code)]` (only narrow OS FFI bindings where strictly required).

## 2. Hearth Itself as an Attack Vector

As Hearth gains adoption, attackers will target both Hearth's code and Hearth's users directly.

### A. Social Engineering & Fake "Hearth" Scareware
- **Threat:** A scam webpage mimics Hearth's gold ring icon and claims *"Tirion Hearth Critical Alert: Call Support at 1-888-XXX-XXXX or install AnyDesk."*
- **Controls:**
  - `inspect_scareware_page` explicitly watches for `tirion hearth`, `hearth security`, `hearth support`, and `tirion support` brand impersonation alongside toll-free phone numbers or fullscreen/keyboard-lock traps.
  - Real Hearth alerts never show a support phone number, never ask for payment, and never ask users to install remote-control software. This invariant is stated directly in the local dashboard and scareware warnings.
  - The local dashboard binds strictly to `127.0.0.1:0` with a per-session 256-bit random Bearer token verified in constant time, strict `Host` / `Origin` checks against DNS rebinding, and `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`.

### B. Malicious Local Inputs Targeting Hearth's Parsers (DoS, OOM, Symlink, SSRF)
- **Threat:** A malicious browser extension, startup file, rogue LAN gadget, or compromised router feeds Hearth a 500 MB JSON/XML payload, symlink to `/dev/zero` or `/etc/shadow`, CRLF HTTP smuggling, or SSRF redirect (`LOCATION: http://169.254.169.254/...`).
- **Controls:**
  - **Symlink refusal:** Extension manifests, extension JS scripts, managed browser policies, persistence files, and signed baselines are checked with `symlink_metadata()` and rejected if they are symlinks or non-regular files.
  - **Strict byte & count caps:** Manifests/policies/persistence files capped at 128 KiB, extension scripts at 256 KiB, SSDP XML at 16 KiB, HTTP admin responses at 16 KiB, extension count at 128 per profile, persistence entries at 256, SSDP LAN devices at 32.
  - **SSRF & RFC 1918 LAN guardrails:** `hearth-radar` refuses non-RFC-1918 IPs, rejects SSDP `LOCATION:` URLs containing control characters, DNS names, non-`http` schemes, credentials, or IPs that do not match the exact private UDP sender. Upstream double-NAT tracing stops immediately at CGNAT (`100.64.0.0/10`) or public IPs and refuses 4-hop corporate RFC 1918 WANs.

### C. Baseline & Policy Tampering by Local Malware
- **Threat:** Malware running as the same user edits `~/.config/hearth/policy.json` to set `rmm_policy = warn` or poisons `extensions-baseline.json` / `persistence-baseline.json` before dropping a malicious extension or startup entry.
- **Controls:**
  - Policies and baselines are sealed with per-installation 256-bit **HMAC-SHA256** (`ring::hmac`, `0600` file permissions) and monotonic sequence numbers (`seq`) against rollback.
  - Tampered, corrupted, symlink-replaced, or deleted files fail closed (keeping protection active) and raise an immediate `Critical` tamper alert.

### D. "Fake Work Policy" Bypass Abuse on Home PCs
- **Threat:** Browser hijackers drop `ExtensionInstallForcelist` ("Managed by your organization") onto a personal home PC and coach the victim to click *"Trust my work computer"* to silence the warning.
- **Controls:**
  - `hearth-vault` verifies OS-level domain join / MDM enrollment (`dsregcmd` / WMI on Windows, `realmd` / SSSD + Kerberos keytab on Linux, MDM `profiles` / `dsconfigad` on macOS).
  - On non-domain-joined home PCs, `ExtensionInstallForcelist` is always flagged as `Critical` and `--trust-managed-policy` is hard-refused.
  - Even on domain-joined work PCs, force-installed policies pointing outside the official Chrome or Edge Web Store update URLs remain `Critical`.

### E. Supply Chain & Update Integrity
- **Threat:** Attacker tampers with downloaded advisory feeds, blocklists, or release binaries, or tries to serve an outdated feed (rollback attack).
- **Controls:**
  - Advisory feeds (`hearth-advisories-v1.json`) and blocklists are strictly verified with RFC 8032 Ed25519 domain-separated signatures against Hearth's pinned public key, plus monotonic timestamp anti-rollback checks.
  - GitHub Actions dependencies are pinned to full 40-character commit SHAs.
  - Local dashboard firmware upgrade links are allowlisted strictly to `https://firmware-selector.openwrt.org/`, `https://openwrt.org/`, `https://dd-wrt.com/`, `https://wiki.dd-wrt.com/`, and `https://download1.dd-wrt.com/`.
