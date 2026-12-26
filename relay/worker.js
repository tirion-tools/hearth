// Tirion Hearth — Zero-Knowledge Family Status Relay (Cloudflare Worker)
// Deployed at: https://hearth-relay.tirion.tools (or self-hosted anywhere)
//
// Zero-knowledge guarantees:
//   - Stores only an anonymous 32-hex mailbox ID (HMAC-SHA256 of device_id under the user's
//     private Circle Key) and an opaque AES-256-GCM ciphertext envelope (<= 16 KiB).
//   - Automatically expires every entry after 7 days (604,800 s).
//   - Zero accounts, zero IP logging, zero analytics, strictly read-only beacon storage.

const MAX_BYTES = 16384;
const TTL_SECS = 604800; // 7 days

const SECURITY_HEADERS = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Referrer-Policy": "no-referrer",
};

function isValidEnvelope(obj, expectedMailbox) {
  if (!obj || typeof obj !== "object") return false;
  if (obj.v !== 1) return false;
  if (obj.mailbox_id !== expectedMailbox) return false;
  if (typeof obj.nonce_b64 !== "string" || obj.nonce_b64.length < 12 || obj.nonce_b64.length > 32) {
    return false;
  }
  if (
    typeof obj.ciphertext_b64 !== "string" ||
    obj.ciphertext_b64.length < 24 ||
    obj.ciphertext_b64.length > 22000
  ) {
    return false;
  }
  return true;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return new Response(
        JSON.stringify({ ok: true, service: "hearth-relay", zero_knowledge: true }),
        {
          status: 200,
          headers: { ...SECURITY_HEADERS, "Content-Type": "application/json" },
        }
      );
    }

    const match = url.pathname.match(/^\/v1\/box\/([0-9a-f]{32})$/);
    if (!match) {
      return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
    }
    const mailboxId = match[1];

    if (request.method === "PUT") {
      const contentLen = Number(request.headers.get("content-length") || "0");
      if (contentLen > MAX_BYTES) {
        return new Response("Payload Too Large", { status: 413, headers: SECURITY_HEADERS });
      }
      const raw = await request.text();
      if (raw.length === 0 || raw.length > MAX_BYTES) {
        return new Response("Invalid Payload Size", { status: 413, headers: SECURITY_HEADERS });
      }
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch {
        return new Response("Invalid JSON", { status: 400, headers: SECURITY_HEADERS });
      }
      if (!isValidEnvelope(parsed, mailboxId)) {
        return new Response("Invalid Envelope", { status: 400, headers: SECURITY_HEADERS });
      }

      // Store strictly the validated 4-field envelope; drop any extra unrequested fields.
      const clean = JSON.stringify({
        v: 1,
        mailbox_id: mailboxId,
        nonce_b64: parsed.nonce_b64,
        ciphertext_b64: parsed.ciphertext_b64,
      });
      await env.BOXES.put(mailboxId, clean, { expirationTtl: TTL_SECS });
      return new Response("OK", { status: 200, headers: SECURITY_HEADERS });
    }

    if (request.method === "GET") {
      const stored = await env.BOXES.get(mailboxId);
      if (!stored) {
        return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
      }
      return new Response(stored, {
        status: 200,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json" },
      });
    }

    return new Response("Method Not Allowed", { status: 405, headers: SECURITY_HEADERS });
  },
};
