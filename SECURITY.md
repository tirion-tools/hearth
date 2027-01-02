# Security Policy

## Reporting a vulnerability

Please report security vulnerabilities privately rather than opening a public issue:

- **GitHub Private Vulnerability Reporting (preferred):** [Submit a private advisory](https://github.com/tirion-tools/hearth/security/advisories/new)
- **Email:** `hearth@tirion.tools`
- **Security policy & verification details:** [tirion.tools/security](https://tirion.tools/security)

## Scope

In scope:
- Hearth desktop daemons (`hearth-guard`, `hearth-vault`, `hearth-radar`, `hearth-desktop`), self-defense, and IPC boundaries
- Hearth Browser Shield (detection bypasses, skimmer/phishing false negatives, MAIN/ISOLATED isolation)
- Signed advisory and local reputation feed verification (`ML-DSA-65`) and update integrity
- Release signing, provenance, and installer integrity

Out of scope:
- Third-party websites, devices, or external threat feeds outside Tirion infrastructure
- Social engineering or denial-of-service attacks against shared infrastructure

## Safe harbour

We welcome good-faith security research within scope. If you test only against your own accounts, devices, and local instances, avoid accessing or exfiltrating third-party data, and report findings privately first, Tirion will not pursue legal action for your research.

We aim to acknowledge reports promptly, coordinate a 90-day disclosure window (or shorter once a fix ships), and publish advisories and credits when fixes are released.
