# Tirion Hearth Zero-Knowledge Family Status Relay

Tirion Hearth's **Family Status** feature is strictly **read-only** and **end-to-end encrypted (`AES-256-GCM`)**.

It works with two transports out of the box:

1. **Zero-Knowledge HTTPS Relay** (default `https://hearth-relay.tirion.tools`, or any self-hosted URL passed via `--relay`).
2. **Encrypted Shared Folder** (`--folder`, e.g. iCloud Drive, OneDrive, Dropbox, Syncthing, or a home NAS) with zero servers required.

## Quick Start

On a parent's or family member's computer:

```bash
# Option A: Using an HTTPS zero-knowledge relay
hearth-desktop family init-share --name "Mom's PC" --helper "Arun"

# Option B: Using a synced shared folder (zero servers)
hearth-desktop family init-share --name "Mom's PC" --helper "Arun" --folder ~/iCloud/HearthFamily
```

Copy the printed `hearth-family-v1:...` pairing code to the family helper's computer:

```bash
hearth-desktop family add-member hearth-family-v1:... --offline-hours 24
hearth-desktop family status
```

Or simply open `hearth-desktop` to see the calm **Family Status** section alongside your own protection pillars.

## Deploying the Tirion Relay or Self-Hosting

The default relay (`https://hearth-relay.tirion.tools`) is used automatically whenever you run `hearth-desktop family init-share` without `--relay` or `--folder`, so users who cannot or do not want to self-host get zero-knowledge Family Status out of the box.

The exact production Cloudflare Worker code lives in `relay/worker.js` and `relay/wrangler.jsonc`. Anyone can deploy it to Cloudflare Workers in two commands:

```bash
cd relay
npx wrangler kv namespace create BOXES
# Paste the returned KV namespace id into relay/wrangler.jsonc
npx wrangler deploy
```

The relay stores only an opaque 32-hex `mailbox_id` and at most **16 KiB** of validated ciphertext envelope with an automatic 7-day TTL (`604,800` seconds). It has zero accounts, zero keys, zero IP logging, and cannot read device names, OS versions, or alerts.

## Privacy & Security Guarantees

- **Zero surveillance:** Beacons contain only overall color (`green`/`yellow`/`red`), short sanitized alert titles (URLs, file paths, emails, and IP addresses are stripped before encryption), OS family, Hearth version, Guardian Lock status, and timestamp.
- **Strictly read-only:** The Family view cannot pause Hearth, run commands, or alter remote policies.
- **Anti-replay:** Monotonic sequence numbers (`seq`) reject replayed older beacons.
- **Anti-scammer disable lock:** When Guardian Lock is active, `hearth-desktop family stop-sharing` requires the off-disk Guardian passphrase.
- **Always visible:** Devices sharing status always display a clear banner naming the helper and what is shared.
