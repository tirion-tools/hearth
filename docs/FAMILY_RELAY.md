# Tirion Ember: Zero-Knowledge Family Status Relay

Tirion Hearth's **Family Status** feature uses [`libember`](https://github.com/tirion-tools/libember) and [`ember-relay`](https://github.com/tirion-tools/ember-relay). It is strictly **read-only** and **end-to-end encrypted (`AES-256-GCM`)**, shared across Tirion Hearth and Graphein so one family view can watch both.

- **Default relay:** `https://ember.tirion.tools`
- **Self-hosted relay:** Pass `--relay https://your-relay.example` to point at your own deployment of [`tirion-tools/ember-relay`](https://github.com/tirion-tools/ember-relay).
- Arbitrary local/SMB/shared folder paths are intentionally unsupported to avoid UNC-path, symlink, and synced-folder attack vectors.

## Quick Start

On a parent's or family member's computer:

```bash
# Uses https://ember.tirion.tools by default:
hearth-desktop family init-share --name "Mom's PC" --helper "Arun"

# Or use your own self-hosted HTTPS relay:
hearth-desktop family init-share --name "Mom's PC" --helper "Arun" --relay https://relay.example.com
```

Copy the printed `ember-v1:...` pairing code to the family helper's computer (works in both Hearth and Graphein):

```bash
hearth-desktop family add-member ember-v1:... --offline-hours 24
hearth-desktop family status
```

## Privacy & Security Guarantees

- **Zero surveillance:** Embers contain only overall color (`green`/`yellow`/`red`), short sanitized alert titles (URLs, file paths, emails, and IP addresses are stripped before encryption), app name/version, OS family, lock state, and timestamp.
- **Relay-enforced read-only:** Each sharing device keeps a local-only 256-bit `write_token` (never included in pairing codes) sent as `X-Write-Token` (TOFU SHA-256 locked at the relay).
- **Anti-replay:** Monotonic sequence numbers (`seq`) reject replayed older embers.
- **Gone cold detection:** If a device stops checking in past its configured threshold, it is marked **Gone cold**.
- **Anti-scammer disable lock:** When Guardian Lock is active, `hearth-desktop family stop-sharing` requires the off-disk Guardian passphrase.
