import { test } from "node:test";
import assert from "node:assert/strict";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { geofence } from "../src/index.js";

const BASE = "http://localhost:3000";
function makeAuth(plugin) {
  return betterAuth({
    baseURL: BASE,
    secret: "test-secret-test-secret-test-secret-0123",
    database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
    emailAndPassword: { enabled: true },
    advanced: { ipAddress: { ipAddressHeaders: ["x-forwarded-for"] } },
    rateLimit: { enabled: false },
    plugins: [plugin],
    logger: { disabled: true },
  });
}
let n = 0;
const signUp = (auth, ip) => auth.handler(new Request(`${BASE}/api/auth/sign-up/email`, {
  method: "POST",
  headers: { "content-type": "application/json", origin: BASE, ...(ip ? { "x-forwarded-for": ip } : {}) },
  body: JSON.stringify({ email: `u${++n}@example.com`, password: "correct-horse-battery", name: "U" }),
}));

test("free tier: North Korea and Iran blocked at sign-up, US allowed, Crimea passes (country tier)", async () => {
  const seen = [];
  const auth = makeAuth(geofence({ key: null, onCheck: (r) => seen.push(r) }));
  const nk = await signUp(auth, "175.45.176.10");
  assert.equal(nk.status, 451);
  assert.equal((await nk.json()).region, "north-korea");
  assert.equal((await signUp(auth, "2.144.0.1")).status, 451); // Iran (RIPE NCC delegation)
  assert.equal((await signUp(auth, "8.8.8.8")).status, 200);
  const crimea = await signUp(auth, "5.3.41.7");
  assert.equal(crimea.status, 200);
  assert.equal(seen.at(-1).regionCheck, "required");
});

test("region tier: Crimea / LNR blocked, IPv6 too", async () => {
  const auth = makeAuth(geofence({ regions: { crimea: ["5.3.41.0/24"], lnr: ["185.149.196.0/22"], dnr: ["2a00:1:2::/48"] } }));
  const r = await signUp(auth, "5.3.41.7");
  assert.equal(r.status, 451);
  assert.deepEqual(await r.json(), { message: "Service not available in your region", code: "GEOFENCE_BLOCKED", region: "crimea" });
  assert.equal((await signUp(auth, "185.149.199.1")).status, 451);
  assert.equal((await signUp(auth, "2a00:1:2:ffff::9")).status, 451);
  assert.equal((await signUp(auth, "1.1.1.1")).status, 200);
});

test("missing IP: allowed by default, blocked when onMissingIp=block; unguarded paths untouched", async () => {
  assert.equal((await signUp(makeAuth(geofence({ key: null })), null)).status, 200);
  assert.equal((await signUp(makeAuth(geofence({ key: null, onMissingIp: "block" })), null)).status, 451);
  const auth = makeAuth(geofence({ key: null }));
  const ok = await auth.handler(new Request(`${BASE}/api/auth/ok`, { headers: { "x-forwarded-for": "175.45.176.10" } }));
  assert.equal(ok.status, 200);
});

test("feed failure falls back to country level (default) or fails closed", async () => {
  const broken = async () => ({ ok: false, status: 503 });
  const open = makeAuth(geofence({ key: "k", fetch: broken }));
  assert.equal((await signUp(open, "8.8.8.8")).status, 200);
  assert.equal((await signUp(open, "175.45.176.10")).status, 451);
  const closed = makeAuth(geofence({ key: "k", fetch: broken, onFeedError: "block" }));
  assert.equal((await signUp(closed, "8.8.8.8")).status, 451);
});
