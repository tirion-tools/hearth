// Unit tests for the Cloudflare Worker zero-knowledge Family Status relay (`relay/worker.js`).
import assert from "node:assert/strict";
import worker from "./worker.js";

function makeEnv() {
  const map = new Map();
  return {
    BOXES: {
      async put(k, v, opts) {
        map.set(k, { v, opts });
      },
      async get(k) {
        return map.get(k)?.v ?? null;
      },
    },
    _map: map,
  };
}

const env = makeEnv();
const box = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

// 1. Health check
{
  const res = await worker.fetch(new Request("https://hearth-relay.tirion.tools/health"), env);
  assert.equal(res.status, 200);
  const j = await res.json();
  assert.equal(j.zero_knowledge, true);
}

// 2. Unknown mailbox -> 404
{
  const res = await worker.fetch(new Request(`https://hearth-relay.tirion.tools/v1/box/${box}`), env);
  assert.equal(res.status, 404);
}

// 3. Reject invalid mailbox ID format (path traversal / wrong length)
{
  const res = await worker.fetch(new Request("https://hearth-relay.tirion.tools/v1/box/not-hex"), env);
  assert.equal(res.status, 404);
}

// 4. Reject oversized payload (> 16 KiB)
{
  const big = "x".repeat(17000);
  const res = await worker.fetch(
    new Request(`https://hearth-relay.tirion.tools/v1/box/${box}`, {
      method: "PUT",
      body: big,
    }),
    env
  );
  assert.equal(res.status, 413);
}

// 5. Reject mismatched mailbox_id inside JSON envelope
{
  const res = await worker.fetch(
    new Request(`https://hearth-relay.tirion.tools/v1/box/${box}`, {
      method: "PUT",
      body: JSON.stringify({
        v: 1,
        mailbox_id: "00000000000000000000000000000000",
        nonce_b64: "ABCDEFGHIJKLMNOP",
        ciphertext_b64: "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
      }),
    }),
    env
  );
  assert.equal(res.status, 400);
}

// 6. Valid PUT + GET roundtrip strips extra fields and enforces 7-day TTL
{
  const putRes = await worker.fetch(
    new Request(`https://hearth-relay.tirion.tools/v1/box/${box}`, {
      method: "PUT",
      body: JSON.stringify({
        v: 1,
        mailbox_id: box,
        nonce_b64: "ABCDEFGHIJKLMNOP",
        ciphertext_b64: "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
        extra_junk: "should_be_stripped",
      }),
    }),
    env
  );
  assert.equal(putRes.status, 200);
  assert.equal(env._map.get(box).opts.expirationTtl, 604800);

  const getRes = await worker.fetch(new Request(`https://hearth-relay.tirion.tools/v1/box/${box}`), env);
  assert.equal(getRes.status, 200);
  assert.equal(getRes.headers.get("cache-control"), "no-store");
  const body = await getRes.json();
  assert.equal(body.mailbox_id, box);
  assert.equal("extra_junk" in body, false);
}

console.log("PASS: relay/worker.js zero-knowledge Cloudflare Worker tests");
