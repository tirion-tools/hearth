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

## Self-Hosting the Stateless Relay (~35 Lines of Cloudflare Worker)

The relay stores only an opaque 32-hex `mailbox_id` and at most **16 KiB** of authenticated ciphertext with an automatic 7-day TTL. It has zero accounts, zero keys, and cannot read device names, OS versions, or alerts.

```javascript
// Cloudflare Worker with a KV namespace bound as `BOXES`
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const m = url.pathname.match(/^\/v1\/box\/([0-9a-f]{32})$/);
    if (!m) return new Response("Not Found", { status: 404 });
    const key = m[1];

    if (request.method === "PUT") {
      const buf = await request.arrayBuffer();
      if (buf.byteLength === 0 || buf.byteLength > 16384) {
        return new Response("Payload Too Large", { status: 413 });
      }
      await env.BOXES.put(key, buf, { expirationTtl: 604800 }); // 7 days
      return new Response("OK", { status: 200 });
    }

    if (request.method === "GET") {
      const val = await env.BOXES.get(key, { type: "arrayBuffer" });
      if (!val) return new Response("Not Found", { status: 404 });
      return new Response(val, {
        status: 200,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }

    return new Response("Method Not Allowed", { status: 405 });
  },
};
```

## Privacy & Security Guarantees

- **Zero surveillance:** Beacons contain only overall color (`green`/`yellow`/`red`), short sanitized alert titles (URLs, file paths, emails, and IP addresses are stripped before encryption), OS family, Hearth version, Guardian Lock status, and timestamp.
- **Strictly read-only:** The Family view cannot pause Hearth, run commands, or alter remote policies.
- **Anti-replay:** Monotonic sequence numbers (`seq`) reject replayed older beacons.
- **Anti-scammer disable lock:** When Guardian Lock is active, `hearth-desktop family stop-sharing` requires the off-disk Guardian passphrase.
- **Always visible:** Devices sharing status always display a clear banner naming the helper and what is shared.
