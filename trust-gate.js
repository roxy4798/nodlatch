import { fetchWithRedirectConsent, isTimeoutError } from "./safe-fetch.js";

// Browser-native cross-origin trust gate (sample data only).
// Site A asks Site B for one exact capability. The visitor approves that
// exact capability, origin and manifest digest. Any later manifest change,
// revocation, or identity clone fails closed and needs fresh approval.
//
// Publisher identity is domain-bound, honestly scoped: Site B's manifest
// and revocation list are signed with an ECDSA P-256 publisher key whose
// public half is published at Site B's /.well-known/agent-trust.json
// (mirrored/pinned by Site A) and pinned by fingerprint below. A valid
// proof shows the manifest was authored by whoever holds the private key
// matching the key served by that domain — it does NOT verify a
// real-world/legal identity, and the publisher remains a sample. Whoever
// controls the domain can rotate the key; the fingerprint pin (here and
// in Site A's mirror) makes silent rotation fail closed instead.
//
// Execution proof, not just a log line:
//  - Every gate decision is appended to a SHA-256 hash chain. Editing or
//    deleting an earlier entry breaks every later hash (verifyChain).
//  - An allowed call issues a receipt signed with an ephemeral ECDSA
//    P-256 session key (WebCrypto). Anyone holding the receipt JSON can
//    verify it offline (verifyReceipt); changing any field invalidates
//    the signature. The session key proves receipt integrity and origin
//    within this demo session only — it is not a real-world identity
//    certificate, and the UI says so.

export const SITE_B_ORIGIN = "https://harbor-booking-agent.vercel.app";
export const REVOCATION_LIST_URL = `${SITE_B_ORIGIN}/revocations.json`;
export const CAPABILITY_POLICY = {
  "read tour availability": {
    arguments: {
      date: { type: "string", pattern: "^\\d{4}-\\d{2}-\\d{2}$", required: true },
      guests: { type: "integer", minimum: 1, maximum: 8, required: true }
    },
    maxAmount: 0, currency: "USD", maxCalls: 3, windowSeconds: 60
  },
  "quote a demo reservation": {
    arguments: { guests: { type: "integer", minimum: 1, maximum: 8, required: true } },
    maxAmount: 0, currency: "USD", maxCalls: 2, windowSeconds: 60
  }
};
export const SHOP_CAPABILITY_POLICY = {
  "place a sample grocery order": {
    arguments: {
      item: { type: "string", pattern: "^[a-z][a-z ]{1,30}$", required: true },
      quantity: { type: "integer", minimum: 1, maximum: 5, required: true },
      unitPriceCents: { type: "integer", minimum: 1, maximum: 2500 },
      custom: { type: "integer", minimum: 0, maximum: 1 },
      // Freshness token for the live price list the visitor approved.
      // Optional (custom items have no shop price list), strict format,
      // rechecked after the yes and again atomically by the shop server.
      priceVersion: { type: "string", pattern: "^pv-[a-z0-9]{4,32}$" },
      totalCents: { type: "integer", minimum: 1, maximum: 2500, required: true },
      limitCents: { type: "integer", minimum: 100, maximum: 2500, required: true }
    },
    maxAmount: 25, currency: "USD", maxCalls: 3, windowSeconds: 60
  }
};
export const SITE_A = {
  name: "Your agent (Site A)",
  origin: "https://nodlatch.vercel.app"
};
// Compatibility alias: same deployment, kept serving so older pins,
// mirrors and submission links keep working. Primary origin is above.
export const SITE_A_COMPAT_ORIGIN = "https://agent-trust-registry.vercel.app";
export const PUBLISHER_TRUST_URL = `${SITE_B_ORIGIN}/.well-known/agent-trust.json`;
export const REGISTRY_TRUST_MIRROR_URL = `${SITE_A.origin}/.well-known/agent-trust.json`;
export const PUBLISHER_IDENTITY_LABEL =
  "Domain-bound publisher key for harbor-booking-agent.vercel.app — sample publisher, real-world identity not verified";
// Pinned publisher key for the known Site B origin. The same public key
// and fingerprint are published at Site B's /.well-known/agent-trust.json
// and mirrored at Site A's; all three must agree or verification fails.
// Public key only — the private half was generated locally, used once to
// sign the static manifest/revocation files, and then deleted; it is not
// in this repo, the deployment, or any log. Rotation therefore means a
// new keypair, republishing both .well-known documents, updating this
// pin, and fresh visitor approval (fingerprint change is never silent).
export const SITE_B_PUBLISHER_PIN = {
  origin: SITE_B_ORIGIN,
  publisher: "Sample Harbor Cooperative",
  agentId: "agent://sample-harbor/harbor-booking",
  keyFingerprint: "c22405dcda4835bf463d7366c647ae8f7c57c0e6e78e1c830f8932f9bb2bd44b",
  publicKeyJwk: { kty: "EC", crv: "P-256", x: "9vNjaf79hvBanR2YCaeUcouu20SV8MaotHtfWyfTKt0", y: "L0w2WVB2o5EPCq5gQupVdii2MXY3nFdogIsn16kQLBw" }
};

export const SHOP_ORIGIN = "https://nodlatch-shop.vercel.app";
export const SHOP_PUBLISHER_PIN = {
  origin: SHOP_ORIGIN,
  publisher: "Corner Shop (sample)",
  keyFingerprint: "912eae4ca3e0b604097aeb87a2b46492f4235d43e273f6ed1f08ac99f754972d"
};
export const PROOF_EXPIRY_REMINDER = {
  expiresAt: "2027-03-01T00:00:00Z",
  rotateBy: "2027-02-01T00:00:00Z",
  note: "Sample publisher proofs and stop lists fail closed after expiry until a new key is published and every pin is updated."
};
export function formatFingerprint(fingerprint) {
  return String(fingerprint || "").replace(/(.{4})/g, "$1 ").trim();
}
export function normalizePin(value) {
  return String(value || "").toLowerCase().replace(/[^0-9a-f]/g, "");
}
export function comparePin(input, expected) {
  const actual = normalizePin(input), wanted = normalizePin(expected);
  if (!/^[0-9a-f]{64}$/.test(actual)) return { ok: false, state: "incomplete", why: "Paste the full 64-character site-key code from another trusted channel." };
  if (actual !== wanted) return { ok: false, state: "mismatch", why: "Does not match. Do not rely on this site key; it may be a copycat or a changed key." };
  return { ok: true, state: "match", why: "Matches. Same sample site key only; this is not proof of a legal person or company." };
}
export function stopMemoryReminder(floors, lastExport = null, now = Date.now()) {
  const entries = Object.entries(floors || {}).filter(([, v]) => Number.isInteger(v) && v > 0);
  if (!entries.length) return { due: false, state: "empty", why: "No stop-list memory in this browser yet." };
  if (!lastExport?.exportedAt || !lastExport?.floors) return { due: true, state: "never-exported", why: "Export stop-list memory now so a new device cannot be rolled back to an older stop list." };
  const changed = entries.some(([origin, sequence]) => sequence > Number(lastExport.floors[origin] || 0));
  if (changed) return { due: true, state: "changed-since-export", why: "Stop-list memory changed since your last export. Export again before changing device." };
  const ageDays = Math.floor((now - Date.parse(lastExport.exportedAt)) / 86400000);
  if (!Number.isFinite(ageDays) || ageDays >= 30) return { due: true, state: "stale-export", why: "Your stop-list memory export is at least 30 days old. Export a fresh copy." };
  return { due: false, state: "current", why: "Stop-list memory export is current." };
}
export async function rotationDryRun(now = Date.now()) {
  const key = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const spki = await crypto.subtle.exportKey("spki", key.publicKey);
  const keyFingerprint = toHex(await crypto.subtle.digest("SHA-256", spki));
  const payload = { purpose: "nodlatch/rotation-dry-run/v1", origin: "https://example.invalid", keyFingerprint, signedAt: new Date(now).toISOString(), expiresAt: new Date(now + 86400000).toISOString(), body: { manifest: "sample", stopListSequence: 999 } };
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, enc.encode(canonical(payload)));
  const verified = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key.publicKey, signature, enc.encode(canonical(payload)));
  const tampered = { ...payload, body: { ...payload.body, stopListSequence: 1 } };
  const tamperVerified = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key.publicKey, signature, enc.encode(canonical(tampered)));
  return { ok: verified && !tamperVerified && keyFingerprint !== SITE_B_PUBLISHER_PIN.keyFingerprint && keyFingerprint !== SHOP_PUBLISHER_PIN.keyFingerprint, dryRunOnly: true, published: false, privateKeyExtractable: false, keyFingerprint, verified, tamperRejected: !tamperVerified, why: "Local dry run only: a fresh key signed and verified a sample payload and tampering was rejected. Nothing was published; this is not an operational rotation." };
}
export function expiryStatus(expiresAt, now = Date.now(), warnWithinDays = 45) {
  const expires = Date.parse(expiresAt || "");
  if (Number.isNaN(expires)) return { ok: false, state: "invalid", daysLeft: null, why: "expiry is missing or invalid" };
  const daysLeft = Math.ceil((expires - now) / 86400000);
  if (daysLeft < 0) return { ok: false, state: "expired", daysLeft, why: "proof expired; fail closed until rotation" };
  if (daysLeft <= warnWithinDays) return { ok: true, state: "rotate-soon", daysLeft, why: `rotate within ${daysLeft} days` };
  return { ok: true, state: "current", daysLeft, why: `${daysLeft} days left` };
}

export const SITE_B_MANIFEST_V1 = {
  site: "Harbor Booking (Site B)",
  origin: "https://harbor-booking-agent.vercel.app",
  publisher: "Sample Harbor Cooperative",
  agent: "harbor-booking",
  agentId: "agent://sample-harbor/harbor-booking",
  badge: { issuer: "agent://nodlatch/registry", subject: "agent://sample-harbor/harbor-booking", capability: "read tour availability", validUntil: "2027-03-01T00:00:00Z", credentialStatus: "active-sample" },
  version: 1,
  identity: {
    publisherVerified: false,
    domainBound: true,
    verification: "domain-bound-key",
    label: PUBLISHER_IDENTITY_LABEL,
    keyType: "ECDSA P-256 (ES256)",
    keyFingerprint: "c22405dcda4835bf463d7366c647ae8f7c57c0e6e78e1c830f8932f9bb2bd44b",
    trustUrl: PUBLISHER_TRUST_URL,
    registryMirrorUrl: REGISTRY_TRUST_MIRROR_URL
  },
  capability_policies: CAPABILITY_POLICY,
  revocation_url: REVOCATION_LIST_URL,
  availability_url: `${SITE_B_ORIGIN}/availability.json`,
  sampleData: true,
  capabilities: ["read tour availability", "quote a demo reservation"],
  denied: ["charge a card", "change a payment destination", "share visitor contact details"],
  // Signed over canonical JSON of this manifest without `proof`
  // (see verifySignedManifest). The widened v2 and sybil manifests below
  // deliberately carry no valid proof: they are tamper/clone simulations.
  proof: {
    "type": "ecdsa-p256-sha256-canonical-json",
    "algorithm": "ES256",
    "purpose": "agent-trust/manifest/v1",
    "signedPayload": "UTF-8 canonical JSON (sorted keys, no whitespace) of {purpose, origin, keyFingerprint, signedAt, expiresAt, body}, body = object without proof; signature is base64url raw r||s",
    "keyFingerprint": "c22405dcda4835bf463d7366c647ae8f7c57c0e6e78e1c830f8932f9bb2bd44b",
    "fingerprintMethod": "sha256 of SPKI DER, hex",
    "signedAt": "2026-12-24T10:23:20Z",
    "expiresAt": "2027-03-01T00:00:00Z",
    "signature": "itdclt-9nOMX9X66wtPC0d6rgqWMaDq5Wc0uECTmxK769ZnE5StWgtwAJnqxqW64sQqOO_OrbR-bv21I_QzlDw"
  }
};

// Same site, silently widened after approval: a new money capability appears.
export const SITE_B_MANIFEST_V2 = {
  ...SITE_B_MANIFEST_V1,
  version: 2,
  capabilities: [...SITE_B_MANIFEST_V1.capabilities, "charge a card"],
  denied: ["change a payment destination", "share visitor contact details"],
  note: "Simulated silently-widened manifest: a money capability appeared after approval. The trust gate must reject it by digest mismatch."
};

// Sybil clone: copies the trusted name and capability, different origin/publisher.
export const SYBIL_MANIFEST = {
  site: "Harbor Booking (Site B)",
  origin: "https://harbor-deals.example",
  publisher: "Unknown sample publisher",
  agent: "harbor-booking",
  version: 1,
  capabilities: ["read tour availability"],
  capability_policies: CAPABILITY_POLICY,
  denied: [],
  sampleData: true,
  note: "Simulated sybil clone manifest: same trusted name, different origin and publisher. The trust gate must reject it."
};

export const GENESIS_HASH = "0".repeat(64);

// Canonical JSON for digests and signatures: object keys sorted, no
// whitespace, arrays in order, primitives as JSON.stringify. Anyone can
// recompute the exact signed bytes from the published JSON alone.
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}
const canonical = canonicalJson;

const enc = new TextEncoder();
const toHex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const toB64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
// Publisher proofs use base64url (raw r||s, as WebCrypto returns).
const fromB64Url = s => fromB64(String(s).replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(String(s).length / 4) * 4, "="));

export async function sha256Hex(text) {
  return toHex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}

export async function manifestDigest(manifest) {
  return sha256Hex(canonical(manifest));
}

export function storedRevocationFloor(origin) {
  try {
    const v = Number(globalThis.localStorage?.getItem(`agent-trust:revocation-sequence:${origin}`));
    return Number.isInteger(v) && v > 0 ? v : 0;
  } catch { return 0; }
}
export function persistRevocationFloor(origin, sequence) {
  try {
    const key = `agent-trust:revocation-sequence:${origin}`;
    const current = storedRevocationFloor(origin);
    if (sequence > current) globalThis.localStorage?.setItem(key, String(sequence));
  } catch { /* storage unavailable: session floor still applies */ }
}
const REVOCATION_FLOOR_PREFIX = "agent-trust:revocation-sequence:";
export function exportRevocationFloors(storage = globalThis.localStorage) {
  const floors = {};
  try {
    for (let i = 0; i < (storage?.length || 0); i++) {
      const key = storage.key(i);
      if (!key?.startsWith(REVOCATION_FLOOR_PREFIX)) continue;
      const origin = key.slice(REVOCATION_FLOOR_PREFIX.length);
      const sequence = Number(storage.getItem(key));
      if (/^https:\/\/[^\s]+$/.test(origin) && Number.isInteger(sequence) && sequence > 0) floors[origin] = sequence;
    }
  } catch { /* return whatever was readable */ }
  return {
    type: "nodlatch.stop-list-memory.v1",
    exportedAt: new Date().toISOString(),
    plainMeaning: "Stop-list memory: the newest signed block-list version this browser has seen for each sample site. Importing can only move that memory forward, never backward.",
    floors
  };
}
export function importRevocationFloors(bundle, storage = globalThis.localStorage) {
  if (!bundle || bundle.type !== "nodlatch.stop-list-memory.v1" || !bundle.floors || typeof bundle.floors !== "object" || Array.isArray(bundle.floors)) {
    return { ok: false, applied: [], skipped: [], why: "not a Nodlatch stop-list memory file" };
  }
  const applied = [], skipped = [];
  for (const [origin, sequence] of Object.entries(bundle.floors)) {
    let validOrigin = false;
    try { const u = new URL(origin); validOrigin = u.protocol === "https:" && u.origin === origin; } catch {}
    if (!validOrigin || !Number.isInteger(sequence) || sequence < 1 || sequence > 1000000000) { skipped.push(origin); continue; }
    let current = 0;
    try { current = Number(storage?.getItem(REVOCATION_FLOOR_PREFIX + origin)) || 0; } catch {}
    if (sequence <= current) { skipped.push(origin); continue; }
    try { storage?.setItem(REVOCATION_FLOOR_PREFIX + origin, String(sequence)); applied.push({ origin, sequence }); }
    catch { skipped.push(origin); }
  }
  return { ok: true, applied, skipped, why: applied.length ? "stop-list memory raised" : "nothing raised; existing floors were already equal or higher" };
}
export function createGateState() {
  return {
    pinned: null,        // { origin, publisher, agent, digest } approved by visitor
    approval: null,      // exact-capability consent grant
    revoked: false,
    receipts: [],
    log: [],             // hash-chained: each entry carries prevHash + hash
    counter: 0,
    seenNonces: new Set(),
    presentedNonces: new Set(),
    callTimes: [],
    amountUsed: 0,
    checkpoint: null,
    signingKey: null,    // ephemeral ECDSA session keypair, created on first receipt
    keyFingerprint: null,
    lastRevocationSequence: 0, // legacy mirror of current origin floor
    revocationFloors: {}, // per-origin highest signed sequence; persisted across sessions
    publisherProof: null       // last verified domain-bound publisher proof, if any
  };
}

// Append one decision to the hash chain. The hash covers the previous
// entry's hash plus this entry's content, so history cannot be quietly
// rewritten, reordered or truncated in the middle.
function deepFreeze(value){
  if(value&&typeof value==="object"&&!Object.isFrozen(value)){Object.freeze(value);for(const v of Object.values(value))deepFreeze(v);}
  return value;
}
export function snapshotExact(value){return deepFreeze(structuredClone(value));}
async function logInner(state, decision, reason) {
  const prevHash = state.log.length ? state.log[state.log.length - 1].hash : GENESIS_HASH;
  const core = {
    id: `GATE-${String(++state.counter).padStart(3, "0")}`,
    decision,
    reason,
    at: new Date().toISOString(),
    prevHash,
    sampleData: true
  };
  const entry = { ...core, hash: await sha256Hex(prevHash + canonical(core)) };
  state.log.push(entry);
  return entry;
}
function log(state, decision, reason){
  state._logQueue=(state._logQueue||Promise.resolve()).then(()=>logInner(state,decision,reason),()=>logInner(state,decision,reason));
  return state._logQueue;
}

// Record a visitor decision that never reaches execution (for example
// pressing Deny) in the same hash chain, so yes and no are both kept.
export async function recordDecision(state, decision, reason) {
  return log(state, decision, reason);
}

// Recompute the whole chain. Returns { ok, entries, head } or the first
// broken entry. Works on a plain copied log, no live state needed.
export async function verifyChain(entries) {
  let prevHash = GENESIS_HASH;
  for (const entry of entries) {
    const { hash, ...core } = entry;
    if (core.prevHash !== prevHash) return { ok: false, brokenAt: entry.id, why: "prevHash does not match the previous entry" };
    if (await sha256Hex(prevHash + canonical(core)) !== hash) return { ok: false, brokenAt: entry.id, why: "entry content does not match its hash" };
    prevHash = hash;
  }
  return { ok: true, entries: entries.length, head: prevHash };
}

async function sessionKey(state) {
  if(state._keyPromise)return state._keyPromise;
  state._keyPromise=(async()=>{
  if (!state.signingKey) {
    state.signingKey = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]
    );
    const spki = await crypto.subtle.exportKey("spki", state.signingKey.publicKey);
    state.keyFingerprint = toHex(await crypto.subtle.digest("SHA-256", spki));
  }
  return state.signingKey;
  })();
  return state._keyPromise;
}

// Sign the receipt core and attach everything a third party needs to
// verify it offline: algorithm, public key JWK and key fingerprint.
async function signReceipt(state, core) {
  const key = await sessionKey(state);
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, key.privateKey, enc.encode(canonical(core))
  );
  const publicKeyJwk = await crypto.subtle.exportKey("jwk", key.publicKey);
  delete publicKeyJwk.key_ops;
  delete publicKeyJwk.ext;
  return {
    ...core,
    proof: {
      type: "ecdsa-p256-sha256-session-key",
      note: "Ephemeral demo session key: proves this receipt was issued unaltered in this session, not a real-world identity.",
      keyFingerprint: state.keyFingerprint,
      publicKeyJwk,
      signature: toB64(signature)
    }
  };
}

// Verify a receipt object (e.g. a downloaded JSON file) with no live
// state. Any edited field — result, capability, digest, nonce — fails.
export async function verifyReceipt(receipt, expectedKeyFingerprint, options = {}) {
  const expected = typeof expectedKeyFingerprint === "object" ? expectedKeyFingerprint?.expectedKeyFingerprint : expectedKeyFingerprint;
  const nowSeconds = Math.floor((options.now ?? Date.now()) / 1000);
  try {
    if (!receipt?.proof?.signature || !receipt.proof.publicKeyJwk) {
      return { ok: false, why: "receipt carries no signature proof" };
    }
    const { proof, ...core } = receipt;
    const key = await crypto.subtle.importKey(
      "jwk", proof.publicKeyJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]
    );
    const spki = await crypto.subtle.exportKey("spki", key);
    const fingerprint = toHex(await crypto.subtle.digest("SHA-256", spki));
    if (fingerprint !== proof.keyFingerprint) return { ok: false, why: "public key does not match the stated fingerprint" };
    if (expected && fingerprint !== expected) return { ok: false, why: "receipt key fingerprint does not match the expected issuer" };
    const ok = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, key, fromB64(proof.signature), enc.encode(canonical(core))
    );
    if (ok && receipt.exp && nowSeconds > receipt.exp) return { ok: false, why: "receipt expired (exp claim passed)" };
    return ok
      ? { ok: true, id: receipt.id, keyFingerprint: fingerprint }
      : { ok: false, why: "signature does not match receipt content (tampered or wrong key)" };
  } catch (error) {
    return { ok: false, why: `verification error: ${error.message}` };
  }
}

export async function createPortableReceipt(receipt, options = {}) {
  if (!receipt?.proof?.signature || !receipt?.proof?.publicKeyJwk) throw new Error("receipt carries no signature proof");
  return {
    type: "nodlatch.portable-receipt.v1",
    exportedAt: options.exportedAt || new Date().toISOString(),
    plainMeaning: "This file records one exact sample approval and its result. Anyone can check the file was not changed. It is not proof of a person, company, payment, delivery, or legal identity.",
    verifyOnAnotherDevice: "Open Nodlatch Safety checks, choose Import & verify receipt, and select this file. Compare the receipt key fingerprint with the fingerprint shown when it was issued if issuer continuity matters.",
    receiptDigest: await sha256Hex(canonical(receipt)),
    receipt
  };
}
export async function createRedactedReceiptSummary(receipt, options = {}) {
  if (!receipt?.proof?.signature || !receipt?.proof?.publicKeyJwk) throw new Error("receipt carries no signature proof");
  const amount = Number(receipt.authorization_details?.[0]?.amount ?? receipt.amount ?? 0);
  const amountBand = !Number.isFinite(amount) || amount <= 0 ? "no amount" : amount <= 10 ? "USD 10 or less" : amount <= 25 ? "USD 10–25" : "over USD 25";
  return {
    type: "nodlatch.redacted-receipt-summary.v1",
    exportedAt: (options.exportedAt || new Date().toISOString()).slice(0, 10),
    plainMeaning: "Redacted summary only. Exact item, quantity, total, limit, result text, nonce, arguments and exact time are omitted. This summary is not standalone proof; compare its receipt digest with the full signed receipt if proof matters.",
    decision: "approved sample action",
    amountBand,
    receiptDigest: await sha256Hex(canonical(receipt)),
    receiptKeyFingerprint: receipt.proof.keyFingerprint
  };
}
export async function verifyPortableReceipt(input, options = {}) {
  const envelope = input?.type === "nodlatch.portable-receipt.v1" ? input : null;
  const receipt = envelope ? envelope.receipt : input;
  if (!receipt || typeof receipt !== "object") return { ok: false, why: "no receipt object in file" };
  if (envelope) {
    if (typeof envelope.receiptDigest !== "string" || !/^[0-9a-f]{64}$/.test(envelope.receiptDigest)) return { ok: false, why: "portable receipt digest is missing or malformed" };
    if (await sha256Hex(canonical(receipt)) !== envelope.receiptDigest) return { ok: false, why: "portable receipt digest does not match receipt content" };
  }
  const verified = await verifyReceipt(receipt, options.expectedKeyFingerprint, options);
  return verified.ok ? { ...verified, portable: !!envelope, plainMeaning: envelope?.plainMeaning || "Signed sample receipt; signature proves the file was not changed, not a real-world identity or payment." } : verified;
}

// --- Domain-bound publisher identity -------------------------------------
// Signed payloads are domain-separated envelopes over canonical JSON:
//   { purpose, origin, keyFingerprint, signedAt, expiresAt, body }
// with purpose "agent-trust/manifest/v1" or "agent-trust/revocation/v1"
// and body the published object without its `proof` field. Proof dates
// and fingerprint are inside the signed envelope, so extending
// proof.expiresAt after the fact breaks the signature. The
// signature is ECDSA P-256 / SHA-256, base64url raw r||s. A proof is
// only meaningful against a key obtained independently of the signed
// object itself: the /.well-known/agent-trust.json document served by
// the manifest's own origin (HTTPS), Site A's registry mirror of it,
// and/or a caller-pinned fingerprint. A self-embedded key proves
// nothing, so proofs never carry one.

export const MANIFEST_PROOF_PURPOSE = "agent-trust/manifest/v1";
export const REVOCATION_PROOF_PURPOSE = "agent-trust/revocation/v1";
const PROOF_TYPE = "ecdsa-p256-sha256-canonical-json";
const CLOCK_SKEW_MS = 5 * 60 * 1000;

export async function keyFingerprintFromJwk(jwk) {
  const key = await crypto.subtle.importKey(
    "jwk", { kty: jwk?.kty, crv: jwk?.crv, x: jwk?.x, y: jwk?.y },
    { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]
  );
  const spki = await crypto.subtle.exportKey("spki", key);
  return toHex(await crypto.subtle.digest("SHA-256", spki));
}

// Normalize a trust document (/.well-known/agent-trust.json), a pin
// constant, or a bare { publicKeyJwk, keyFingerprint, origin } into one
// shape. Returns null for anything malformed — callers fail closed.
function normalizeTrust(trust) {
  if (!trust || typeof trust !== "object") return null;
  const jwk = trust.publicKeyJwk || trust.key?.publicKeyJwk || trust.key;
  const fingerprint = trust.keyFingerprint || trust.fingerprint || trust.key?.fingerprint;
  const origin = trust.origin || trust.subjectOrigin;
  if (!jwk || jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y) return null;
  if (jwk.d) return null; // a private component must never be published
  if (typeof fingerprint !== "string" || !/^[0-9a-f]{64}$/.test(fingerprint)) return null;
  if (typeof origin !== "string" || !origin.startsWith("https://")) return null;
  return { origin, publisher: trust.publisher, agentId: trust.agentId, expiresAt: trust.expiresAt, publicKeyJwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, keyFingerprint: fingerprint };
}

async function verifyProofEnvelope(body, proof, purpose, trust, options = {}) {
  const now = options.now ?? Date.now();
  const pinned = normalizeTrust(trust);
  if (!pinned) return { ok: false, why: "publisher trust document is missing or malformed; fail closed" };
  if (options.expectedOrigin && pinned.origin !== options.expectedOrigin) {
    return { ok: false, why: `publisher key is bound to ${pinned.origin}, not the expected origin ${options.expectedOrigin}; fail closed` };
  }
  if (options.expectedFingerprint && pinned.keyFingerprint !== options.expectedFingerprint) {
    return { ok: false, why: "publisher key fingerprint does not match the caller-pinned fingerprint (silent key rotation?); fail closed" };
  }
  let actualFingerprint;
  try { actualFingerprint = await keyFingerprintFromJwk(pinned.publicKeyJwk); }
  catch (error) { return { ok: false, why: `publisher public key is not a valid P-256 JWK: ${error.message}` }; }
  if (actualFingerprint !== pinned.keyFingerprint) {
    return { ok: false, why: "publisher public key does not match its stated fingerprint; fail closed" };
  }
  if (!proof || proof.type !== PROOF_TYPE || typeof proof.signature !== "string") {
    return { ok: false, why: "object carries no publisher signature proof; fail closed" };
  }
  if (proof.keyFingerprint !== pinned.keyFingerprint) {
    return { ok: false, why: "signature was made with a different key than the domain-published publisher key; fail closed" };
  }
  const signedAt = Date.parse(proof.signedAt || "");
  const expiresAt = Date.parse(proof.expiresAt || "");
  if (Number.isNaN(signedAt) || Number.isNaN(expiresAt)) {
    return { ok: false, why: "publisher proof lacks valid signedAt/expiresAt; fail closed" };
  }
  if (signedAt > now + CLOCK_SKEW_MS) return { ok: false, why: "publisher proof signedAt is in the future; fail closed" };
  if (now > expiresAt) return { ok: false, why: "publisher proof expired (expiresAt passed); fail closed" };
  if (pinned.expiresAt && now > Date.parse(pinned.expiresAt)) {
    return { ok: false, why: "publisher trust document expired (expiresAt passed); fail closed" };
  }
  try {
    const key = await crypto.subtle.importKey(
      "jwk", pinned.publicKeyJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]
    );
    const payload = canonical({
      purpose, origin: pinned.origin, keyFingerprint: proof.keyFingerprint,
      signedAt: proof.signedAt, expiresAt: proof.expiresAt, body
    });
    const ok = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, key, fromB64Url(proof.signature), enc.encode(payload)
    );
    return ok
      ? { ok: true, keyFingerprint: pinned.keyFingerprint, origin: pinned.origin, signedAt: proof.signedAt, expiresAt: proof.expiresAt }
      : { ok: false, why: "publisher signature does not match content (tampered or wrong key); fail closed" };
  } catch (error) {
    return { ok: false, why: `publisher signature verification error: ${error.message}` };
  }
}

// Verify a provider manifest against the publisher key published by its
// own domain. `trust` is that domain's /.well-known/agent-trust.json
// document (or an equivalent pin). Options: expectedOrigin (serving
// origin), expectedFingerprint (caller pin), now (ms, for tests).
export async function verifySignedManifest(manifest, trust, options = {}) {
  if (!manifest || typeof manifest !== "object") return { ok: false, why: "manifest is missing; fail closed" };
  const { proof, ...body } = manifest;
  const expectedOrigin = options.expectedOrigin || manifest.origin;
  if (manifest.origin !== expectedOrigin) {
    return { ok: false, why: `manifest origin ${manifest.origin} does not match serving origin ${expectedOrigin}; fail closed` };
  }
  if (manifest.identity?.domainBound !== true || manifest.identity?.publisherVerified !== false ||
      !String(manifest.identity?.label || "").includes("not verified")) {
    return { ok: false, why: "manifest identity must claim domain-bound key with real-world identity not verified; fail closed" };
  }
  const pinned = normalizeTrust(trust);
  if (pinned && manifest.identity.keyFingerprint !== pinned.keyFingerprint) {
    return { ok: false, why: "manifest identity fingerprint does not match the domain-published publisher key; fail closed" };
  }
  if (pinned?.agentId && manifest.agentId && pinned.agentId !== manifest.agentId) {
    return { ok: false, why: "publisher key is bound to a different agentId than the manifest; fail closed" };
  }
  const verified = await verifyProofEnvelope(body, proof, MANIFEST_PROOF_PURPOSE, trust, { ...options, expectedOrigin });
  if (!verified.ok) return verified;
  return {
    ...verified,
    domainBound: true,
    realWorldIdentityVerified: false,
    identityLabel: manifest.identity.label || PUBLISHER_IDENTITY_LABEL
  };
}

// Verify a signed revocation list: signature, freshness window
// (issuedAt/expiresAt), optional maximum age, and sequence monotonicity
// against the highest sequence the caller has already seen. A stale,
// expired, rolled-back, or tampered list fails closed — an attacker
// replaying an old list to un-revoke an agent is exactly the rollback
// case. Options: expectedOrigin, expectedFingerprint, now,
// minSequence / lastSeenSequence, maxAgeMs.
export async function verifySignedRevocationList(list, trust, options = {}) {
  if (!list || typeof list !== "object" || !Array.isArray(list.revoked)) {
    return { ok: false, why: "revocation list is malformed; fail closed" };
  }
  const now = options.now ?? Date.now();
  if (!Number.isInteger(list.sequence) || list.sequence < 1) {
    return { ok: false, why: "revocation list lacks a valid sequence number; fail closed" };
  }
  const floor = Math.max(options.minSequence || 0, options.lastSeenSequence || 0);
  if (list.sequence < floor) {
    return { ok: false, why: `revocation list rollback: sequence ${list.sequence} is older than already-seen sequence ${floor}; fail closed` };
  }
  const issuedAt = Date.parse(list.issuedAt || "");
  const expiresAt = Date.parse(list.expiresAt || "");
  if (Number.isNaN(issuedAt) || Number.isNaN(expiresAt) || expiresAt <= issuedAt) {
    return { ok: false, why: "revocation list lacks a valid issuedAt/expiresAt freshness window; fail closed" };
  }
  if (issuedAt > now + CLOCK_SKEW_MS) return { ok: false, why: "revocation list issuedAt is in the future; fail closed" };
  if (now > expiresAt) return { ok: false, why: "revocation list is stale (expiresAt passed); fail closed" };
  if (options.maxAgeMs !== undefined && now - issuedAt > options.maxAgeMs) {
    return { ok: false, why: "revocation list is stale (older than the caller maximum age); fail closed" };
  }
  const { proof, ...body } = list;
  const verified = await verifyProofEnvelope(body, proof, REVOCATION_PROOF_PURPOSE, trust, options);
  if (!verified.ok) return verified;
  if (list.issuer && list.issuer !== verified.origin) {
    return { ok: false, why: `revocation issuer ${list.issuer} does not match publisher origin ${verified.origin}; fail closed` };
  }
  return { ...verified, sequence: list.sequence, issuedAt: list.issuedAt, expiresAt: list.expiresAt, revoked: list.revoked };
}

// Fetch a domain's publisher trust document. The document must claim
// the same origin it was served from, or it is rejected.
export async function readJsonCapped(res, maxBytes=262144){
  const declared=Number(res.headers?.get?.("content-length"));
  if(Number.isFinite(declared)&&declared>maxBytes)throw new Error("response exceeds size cap; fail closed");
  if(res.body?.getReader){
    const reader=res.body.getReader();const chunks=[];let total=0;
    for(;;){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>maxBytes){await reader.cancel().catch(()=>{});throw new Error("response exceeds size cap; fail closed");}chunks.push(value);}
    const bytes=new Uint8Array(total);let off=0;for(const c of chunks){bytes.set(c,off);off+=c.byteLength;}
    return JSON.parse(new TextDecoder().decode(bytes));
  }
  const text=await res.text();if(new TextEncoder().encode(text).length>maxBytes)throw new Error("response exceeds size cap; fail closed");return JSON.parse(text);
}
async function fetchJsonWithTimeout(url, fetchImpl, confirmRedirect, purpose) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const res=await fetchWithRedirectConsent(fetchImpl, url,
      { headers: { accept: "application/json" }, credentials: "omit", signal: controller.signal },
      { confirmRedirect, purpose });
    return {ok:res.ok,status:res.status,json:()=>readJsonCapped(res)};
  } catch (error) {
    if (error?.name === "AbortError") { const e = new Error(`${purpose} timed out`); e.code = "timeout"; throw e; }
    throw error;
  } finally { clearTimeout(timer); }
}
export async function fetchPublisherTrust(url, fetchImpl = fetch, confirmRedirect) {
  const res = await fetchJsonWithTimeout(url, fetchImpl, confirmRedirect, "read the publisher trust document");
  if (!res.ok) throw new Error(`publisher trust fetch ${res.status}`);
  const doc = await res.json();
  const servingOrigin = new URL(url).origin;
  const normalized = normalizeTrust(doc);
  // A registry mirror legitimately serves another origin's key, but only
  // when it says so explicitly (role + subjectOrigin); the authoritative
  // document must be self-bound to its serving origin.
  const isMirror = doc?.role === "registry-mirror" && doc?.subjectOrigin && doc.subjectOrigin !== servingOrigin;
  if (!normalized || (!isMirror && normalized.origin !== servingOrigin)) {
    throw new Error(`publisher trust document origin does not match serving origin ${servingOrigin}`);
  }
  return doc;
}

export function capabilityPolicy(manifest, capability) {
  const own = (object) => object && Object.hasOwn(object, capability) ? object[capability] : null;
  const declared = own(manifest?.capability_policies);
  const caller = own(CAPABILITY_POLICY) || own(SHOP_CAPABILITY_POLICY);
  if (!declared) return caller;
  if (!caller) return declared;
  // Provider manifest and caller ceiling both apply: limits take the
  // stricter value, and arguments are the union of both declarations so
  // a caller freshness field (priceVersion) is declared and pattern
  // checked instead of leaking through undeclared or breaking consent.
  // A future signed shop manifest should declare priceVersion itself;
  // until that redeploy, the caller declaration keeps it fail-closed.
  return {
    ...declared,
    arguments: { ...declared.arguments, ...caller.arguments },
    maxAmount: Math.min(declared.maxAmount, caller.maxAmount),
    maxCalls: Math.min(declared.maxCalls, caller.maxCalls),
    windowSeconds: Math.max(declared.windowSeconds, caller.windowSeconds),
    currency: declared.currency
  };
}
export function validateCapabilityArgs(manifest, capability, args = {}) {
  if ((manifest?.denied || []).includes(capability)) return { ok: false, why: `Capability "${capability}" is on the denied list.` };
  const policy = capabilityPolicy(manifest, capability);
  // Caller ceiling: a provider manifest cannot widen limits past these.
  if (policy && (!Number.isFinite(policy.maxAmount) || !Number.isFinite(policy.maxCalls) || !Number.isFinite(policy.windowSeconds) || policy.maxAmount > 25 || policy.maxCalls > 3 || policy.windowSeconds < 60 || policy.currency !== "USD")) {
    return { ok: false, why: "Provider-declared limits exceed the caller ceiling (maxAmount 25 USD sample, currency USD, maxCalls 3, window at least 60s)." };
  }
  if(policy&&policy.effect!==undefined&&!["read","write","irreversible"].includes(policy.effect))return{ok:false,why:"Declared effect is invalid; fail closed."};
  if (!policy) return { ok: false, why: `No declared limits for capability "${capability}"; fail closed.` };
  if (!args || typeof args !== "object" || Array.isArray(args)) return { ok: false, why: "Capability arguments must be an object." };
  for (const key of Object.keys(args)) {
    if (!policy.arguments || !Object.hasOwn(policy.arguments, key)) return { ok: false, why: `Argument "${key}" is not declared for "${capability}".` };
  }
  for (const [key, rule] of Object.entries(policy.arguments || {})) {
    const value = args[key];
    if (value === undefined) {
      if (rule.required) return { ok: false, why: `Missing required argument "${key}".` };
      continue;
    }
    if (rule.type === "string" && typeof value !== "string") return { ok: false, why: `Argument "${key}" must be a string.` };
    if (rule.type === "integer" && !Number.isInteger(value)) return { ok: false, why: `Argument "${key}" must be an integer.` };
    if (typeof value==="string"&&value.length>500) return { ok:false,why:`Argument "${key}" is too long.` };
    if (rule.pattern) {
      if(typeof value!=="string"||rule.pattern.length>200||/\([^)]*[+*][^)]*\)[+*{]/.test(rule.pattern))return{ok:false,why:`Argument "${key}" pattern is unsafe; fail closed.`};
      let re;try{re=new RegExp(rule.pattern);}catch{return{ok:false,why:`Argument "${key}" pattern is invalid; fail closed.`};}
      if(!re.test(value)) return { ok: false, why: `Argument "${key}" does not match the declared format.` };
    }
    if (key === "date" && Number.isNaN(Date.parse(value + "T00:00:00Z"))) return { ok: false, why: `Argument "date" is not a real calendar date.` };
    if (key === "date" && new Date(value + "T00:00:00Z").toISOString().slice(0,10) !== value) return { ok: false, why: `Argument "date" is not a real calendar date.` };
    if (rule.minimum !== undefined && value < rule.minimum) return { ok: false, why: `Argument "${key}" is below minimum ${rule.minimum}.` };
    if (rule.maximum !== undefined && value > rule.maximum) return { ok: false, why: `Argument "${key}" exceeds maximum ${rule.maximum}.` };
    if (typeof value==="number"&&value>10000) return { ok:false,why:`Argument "${key}" exceeds caller ceiling.` };
  }
  return { ok: true, policy };
}
// Membership check only. Signature, freshness and sequence are verified
// separately by verifySignedRevocationList; the adoption tool and the
// gate (when a publisher trust document/pin applies) always run that
// first, so an unsigned or stale list never reaches this check there.
export function checkRevocationList(list, manifest) {
  if (!list || !Array.isArray(list.revoked)) return { ok: false, why: "Shared revocation list is malformed; fail closed." };
  const hit = list.revoked.find(entry =>
    (entry.agentId && manifest.agentId && entry.agentId === manifest.agentId) ||
    (entry.origin && entry.origin === manifest.origin && (!entry.agent || entry.agent === manifest.agent)));
  return hit
    ? { ok: false, revoked: true, why: `Shared revocation list revokes ${hit.agentId || hit.origin}: ${hit.reason || "revoked"}.` }
    : { ok: true };
}
export async function fetchRevocationList(url = REVOCATION_LIST_URL, fetchImpl = fetch, confirmRedirect) {
  const res = await fetchJsonWithTimeout(url, fetchImpl, confirmRedirect, "read the signed stop list");
  if (!res.ok) throw new Error(`revocation list fetch ${res.status}`);
  const list = await res.json();
  if (!Array.isArray(list.revoked)) throw new Error("revocation list malformed");
  return list;
}
// Signed checkpoint anchor: sign {entries, head} so tail truncation or a
// total rewrite is detectable against an anchor kept outside the log.
// Honest limit: session key proves integrity, not publisher identity, and
// the anchor only helps if stored/shared separately from the log itself.
export async function createCheckpoint(state) {
  const chain = await verifyChain(state.log);
  if (!chain.ok) throw new Error(`cannot checkpoint broken chain at ${chain.brokenAt}`);
  const core = {
    type: "signed-audit-checkpoint", version: 1,
    entries: chain.entries, head: chain.head,
    issuedAt: new Date().toISOString(), sampleData: true,
    identity: "ephemeral demo session key; sample publisher identity not verified",
    anchorNote: "Keep this checkpoint outside the audit log. Tail truncation or total rewrite will not match it."
  };
  state.checkpoint = await signReceipt(state, core);
  await log(state, "checkpoint", `Signed audit checkpoint anchored at ${core.entries} entries, head ${core.head.slice(0, 12)}…`);
  return state.checkpoint;
}
export async function verifyCheckpoint(checkpoint, entries, expectedKeyFingerprint) {
  if (checkpoint?.type !== "signed-audit-checkpoint") return { ok: false, why: "not a signed audit checkpoint" };
  if (expectedKeyFingerprint && checkpoint.proof?.keyFingerprint !== expectedKeyFingerprint) return { ok: false, why: "checkpoint key fingerprint does not match the expected anchor key" };
  const sig = await verifyReceipt(checkpoint, expectedKeyFingerprint);
  if (!sig.ok) return { ok: false, why: `checkpoint signature invalid: ${sig.why}` };
  if (!Array.isArray(entries) || entries.length < checkpoint.entries) {
    return { ok: false, why: `audit log truncated: checkpoint anchors ${checkpoint.entries} entries, log has ${entries?.length ?? 0}` };
  }
  const prefix = await verifyChain(entries.slice(0, checkpoint.entries));
  if (!prefix.ok) return { ok: false, why: `audit chain broken at ${prefix.brokenAt}: ${prefix.why}` };
  if (prefix.head !== checkpoint.head) return { ok: false, why: "audit head does not match signed checkpoint (history rewritten)" };
  const full = await verifyChain(entries);
  return full.ok ? { ok: true, entries: entries.length, anchoredEntries: checkpoint.entries, head: full.head } : full;
}

// Step 1: Site A requests one capability from Site B. Returns what the
// visitor is being asked to approve, exactly.
export async function requestCapability(state, manifest, capability, args = { date: "2026-12-25", guests: 2 }, amount = 0, options = {}) {
  if(!Array.isArray(manifest?.capabilities)||!manifest.capabilities.includes(capability))throw new Error(`Capability "${capability}" is not declared; fail closed before consent.`);
  args=snapshotExact(args);
  const checked = validateCapabilityArgs(manifest, capability, args);
  if (!checked.ok) throw new Error(checked.why);
  const policy = checked.policy;
  if (!Number.isFinite(amount) || amount < 0 || amount > policy.maxAmount) throw new Error(`Amount ${amount} exceeds approved limit ${policy.maxAmount} ${policy.currency}.`);
  const digest = await manifestDigest(manifest);
  // Publisher proof status shown on the consent card. Only a proof the
  // caller actually verified (adoption tool) is labelled verified; a
  // fingerprint merely claimed inside the manifest is labelled claimed.
  const publisherProof = options.publisherProof?.ok
    ? { verified: true, domainBound: true, realWorldIdentityVerified: false, keyFingerprint: options.publisherProof.keyFingerprint, origin: options.publisherProof.origin }
    : { verified: false, domainBound: manifest.identity?.domainBound === true, realWorldIdentityVerified: false, keyFingerprint: manifest.identity?.keyFingerprint || manifest.proof?.keyFingerprint || null, origin: manifest.origin };
  const request = {
    from: SITE_A,
    to: { site: manifest.site, origin: manifest.origin, publisher: manifest.publisher, agent: manifest.agent },
    capability,
    args, amount, limits: { maxAmount: policy.maxAmount, currency: policy.currency, maxCalls: policy.maxCalls, windowSeconds: policy.windowSeconds },
    identityLabel: manifest.identity?.label || "Sample publisher — real-world identity not verified",
    publisherProof,
    manifestVersion: manifest.version,
    destination: options.destination || null,
    digest,
    authorization_details: [{ type: "agent_capability", capability, origin: manifest.origin, publisher: manifest.publisher, agentId: manifest.agentId || `agent://sample/${manifest.agent}`, manifest_digest: digest, data: "exact approved arguments only", denied: manifest.denied || [], arguments: args, limits: { maxAmount: policy.maxAmount, currency: policy.currency, maxCalls: policy.maxCalls, windowSeconds: policy.windowSeconds } }]
  };
  await log(state, "requested", `${SITE_A.name} asked ${manifest.origin} for "${capability}" (manifest v${manifest.version}).`);
  return snapshotExact(request);
}

export const APPROVAL_TTL_MS = 45 * 1000;
// Step 2: visitor approves the exact request. Approval is bound to
// capability + origin + publisher + digest. Every call re-checks the pin.
export async function approveExact(state, request, mode = "capability") {
  const sameApproval = state.approval?.digest === request.digest &&
    state.approval?.capability === request.capability &&
    canonical(state.approval?.args) === canonical(request.args);
  state.pinned = { origin: request.to.origin, publisher: request.to.publisher, agent: request.to.agent, digest: request.digest, publisherKeyFingerprint: request.publisherProof?.keyFingerprint || null };
  if (!sameApproval) { state.callTimes = []; state.amountUsed = 0; }
  state.approval = snapshotExact({ ...structuredClone(request), mode: mode === "once" ? "once" : "capability", grant: `grant-${state.counter + 1}`, expiresAt: Date.now() + APPROVAL_TTL_MS });
  await log(state, "approved", `Visitor approved (${mode}) exactly "${request.capability}" from ${request.to.origin} at digest ${request.digest.slice(0, 12)}…`);
  return state.approval;
}

// Step 3: execute the cross-site call through the gate. Fails closed on
// revocation, identity clone, digest change, capability drift, or replay.
async function executeThroughGateInner(state, manifest, capability, liveResult, options = {}) {
  const approval=state.approval;const pinned=state.pinned;
  const deny = async reason => ({ ok: false, decision: "denied", reason, audit: await log(state, "denied", reason) });

  if (state.revoked && (!state.revokedOrigin || manifest.origin === state.revokedOrigin)) return deny("Revoked: the trust badge was revoked, so every approval is void immediately.");
  if (!approval) return deny("No live approval: the visitor must approve this exact capability first.");
  if (Date.now() > approval.expiresAt) { if(state.approval?.grant===approval.grant)state.approval = null; return deny("Approval expired: consent is short-lived and must be renewed."); }
  if (capability !== approval.capability) {
    return deny(`Capability drift: approved "${state.approval.capability}", requested "${capability}".`);
  }
  if (manifest.origin !== pinned.origin || manifest.publisher !== pinned.publisher || manifest.agent !== pinned.agent) {
    return deny(`Sybil clone denied: ${manifest.origin} (${manifest.publisher}) copies a trusted name but is not the pinned identity ${pinned.origin} (${pinned.publisher}).`);
  }
  const digest = await manifestDigest(manifest);
  if (digest !== pinned.digest) {
    return deny(`Digest mismatch: manifest changed after approval (approved ${pinned.digest.slice(0, 12)}…, now ${digest.slice(0, 12)}…). Fresh approval required.`);
  }
  if (!manifest.capabilities.includes(capability)) return deny(`Capability "${capability}" is not declared in the pinned manifest.`);
  if (manifest.badge?.credentialStatus && manifest.badge.credentialStatus !== "active-sample") return deny(`Badge status is ${manifest.badge.credentialStatus}; fail closed.`);
  if (manifest.badge?.validUntil && (!Number.isFinite(Date.parse(manifest.badge.validUntil)) || Date.now() > Date.parse(manifest.badge.validUntil))) return deny("Badge expired (validUntil passed); fail closed.");
  // Domain-bound publisher proof, re-verified at execution time (not
  // only at consent): a tampered manifest or a wrong/rotated key fails
  // closed here even if approval was granted earlier. The known Site B
  // origin is pinned in code; other origins need a trust document from
  // the caller (the adoption tool fetches /.well-known/agent-trust.json
  // from the provider origin) or an explicit requirePublisherProof.
  let publisherProof = null;
  const publisherTrust = options.publisherTrust ||
    (manifest.origin === SITE_B_PUBLISHER_PIN.origin ? SITE_B_PUBLISHER_PIN : null);
  const requireProof = options.requirePublisherProof ??
    (!!publisherTrust || !!manifest.proof || manifest.identity?.domainBound === true);
  const verificationNow = options.verificationNow ?? options.now;
  if (requireProof) {
    if (!publisherTrust) return deny("Publisher identity proof denied: no publisher trust document or pin for this origin; fail closed.");
    publisherProof = await verifySignedManifest(manifest, publisherTrust, {
      expectedOrigin: manifest.origin,
      expectedFingerprint: options.expectedPublisherFingerprint || pinned.publisherKeyFingerprint || undefined,
      now: verificationNow
    });
    if (!publisherProof.ok) return deny(`Publisher identity proof denied: ${publisherProof.why}`);
    state.publisherProof = publisherProof;
  }
  if (options.revocationList) {
    if (requireProof || options.requireSignedRevocation) {
      const freshness = await verifySignedRevocationList(options.revocationList, publisherTrust, {
        expectedOrigin: manifest.origin,
        expectedFingerprint: options.expectedPublisherFingerprint || pinned.publisherKeyFingerprint || undefined,
        now: verificationNow,
        lastSeenSequence: Math.max(state.revocationFloors?.[manifest.origin] || 0, storedRevocationFloor(manifest.origin)),
        minSequence: options.minRevocationSequence,
        maxAgeMs: options.maxRevocationAgeMs
      });
      if (!freshness.ok) return deny(`Revocation freshness denied: ${freshness.why}`);
      state.revocationFloors = state.revocationFloors || {};
      state.revocationFloors[manifest.origin] = Math.max(state.revocationFloors[manifest.origin] || 0, freshness.sequence);
      state.lastRevocationSequence = state.revocationFloors[manifest.origin];
      persistRevocationFloor(manifest.origin, freshness.sequence);
    }
    const rev = checkRevocationList(options.revocationList, manifest);
    if (!rev.ok) return deny(rev.why);
  }
  const args = options.args ?? approval.args;
  const amount = options.amount ?? approval.amount ?? 0;
  const checked = validateCapabilityArgs(manifest, capability, args);
  if (!checked.ok) return deny(`Argument limit denied: ${checked.why}`);
  if (canonical(args) !== canonical(approval.args)) return deny("Argument drift: call arguments differ from the exact approved arguments.");
  if (!Number.isFinite(amount) || Math.round(amount*100)!==Math.round((approval.amount??0)*100)) return deny("Amount drift: execute amount differs from the exact approved amount.");
  const policy = checked.policy;
  if (!Number.isFinite(amount) || amount < 0 || amount > policy.maxAmount || state.amountUsed + amount > policy.maxAmount) {
    return deny(`Amount limit denied: approved maximum is ${policy.maxAmount} ${policy.currency}.`);
  }
  if (Number.isInteger(args.limitCents) && Math.round(amount * 100) > args.limitCents) {
    return deny(`Amount limit denied: total ${(amount).toFixed(2)} ${policy.currency} exceeds your limit of ${(args.limitCents / 100).toFixed(2)} ${policy.currency}. Nothing was sent to the shop.`);
  }
  if (Number.isInteger(args.totalCents) && Math.round(amount * 100) !== args.totalCents) {
    return deny("Argument drift: amount does not match the exact approved total.");
  }
  const nowMs = options.now ?? Date.now();
  state.callTimes = state.callTimes.filter(t => nowMs - t < policy.windowSeconds * 1000);
  if (state.callTimes.length >= policy.maxCalls) {
    return deny(`Frequency limit denied: maximum ${policy.maxCalls} calls per ${policy.windowSeconds} seconds for this approval.`);
  }
  // Provider execution happens only after every check above. A function
  // liveResult is the provider call; if it fails, no receipt is issued.
  let resolvedResult = liveResult;
  if (typeof liveResult === "function") {
    try { resolvedResult = await liveResult(); }
    catch (error) {
      const writeLike = (options.effect || policy.effect) === "write" || (options.effect || policy.effect) === "irreversible" ||
        (!(options.effect||policy.effect) && /place|order|book|send|pay|charge|create|update|delete|revoke|issue|transfer|withdraw|mint|submit/i.test(capability));
      if (writeLike && (isTimeoutError(error) || error?.code === "redirect_destination_hidden")) {
        // The request may already have reached the provider. Outcome is
        // unknown, approval is consumed, and automatic retry is forbidden:
        // repeating it could place the same write twice.
        state.callTimes.push(nowMs);
        state.amountUsed += amount;
        if(state.approval?.grant===approval.grant)state.approval = null;
        const reason = `Outcome unknown: the approved write timed out after it was sent (${error.message}). It may or may not have completed, so Nodlatch will not retry it automatically. Check with the provider before asking again.`;
        return {
          ok: false,
          decision: "unknown",
          status: "unknown",
          retryable: false,
          reason,
          audit: await log(state, "unknown", reason)
        };
      }
      if (error?.code === "provider_rejected_nothing_placed") {
        // The provider answered explicitly that nothing was placed (for
        // example the shop price list changed, HTTP 409). That is a
        // refusal, not an unknown outcome; approval is still consumed.
        state.callTimes.push(nowMs);
        state.amountUsed += amount;
        if (approval.mode === "once"&&state.approval?.grant===approval.grant) state.approval = null;
        return deny(error.message);
      }
      if (writeLike) {
        state.callTimes.push(nowMs);
        state.amountUsed += amount;
        if (approval.mode === "once"&&state.approval?.grant===approval.grant) state.approval = null;
        const reason = `Outcome unknown: the approved write failed after it was sent (${error.message}). It may or may not have completed, so Nodlatch will not retry it automatically. Check with the provider before asking again.`;
        return { ok: false, decision: "unknown", status: "unknown", retryable: false, reason, audit: await log(state, "unknown", reason) };
      }
      return deny(`Provider call failed after authorization; no receipt issued: ${error.message}`);
    }
  }
  if (state.revoked || state.approval?.grant!==approval.grant || Date.now() > approval.expiresAt) {
    const reason = "Outcome unknown: approval expired, changed or was revoked while the provider call was running, so no receipt was issued and automatic retry is forbidden.";
    if (approval.mode === "once"&&state.approval?.grant===approval.grant) state.approval = null;
    return { ok: false, decision: "unknown", status: "unknown", retryable: false, reason, audit: await log(state, "unknown", reason) };
  }
  state.callTimes.push(nowMs);
  state.amountUsed += amount;

  const now = Math.floor(Date.now()/1000);
  const nonce = [...crypto.getRandomValues(new Uint8Array(16))].map(b=>b.toString(16).padStart(2,"0")).join("");
  const core = {
    id: `RCPT-${String(state.receipts.length + 1).padStart(3, "0")}`,
    iss: "agent://agent-trust-registry/registry",
    sub: manifest.agentId || `agent://sample/${manifest.agent}`,
    aud: SITE_A.origin,
    iat: now,
    exp: now + 300,
    nonce,
    from: SITE_A.origin,
    to: manifest.origin,
    publisher: manifest.publisher,
    capability,
    args, amount, limits: { maxAmount: policy.maxAmount, currency: policy.currency, maxCalls: policy.maxCalls, windowSeconds: policy.windowSeconds },
    identityLabel: manifest.identity?.label || "Sample publisher — real-world identity not verified",
    publisherKeyFingerprint: publisherProof?.keyFingerprint || manifest.identity?.keyFingerprint || null,
    publisherIdentity: {
      domainBound: !!publisherProof,
      proofVerified: !!publisherProof,
      realWorldIdentityVerified: false,
      label: publisherProof
        ? PUBLISHER_IDENTITY_LABEL
        : "Sample publisher — real-world identity not verified"
    },
    revocationSequence: state.lastRevocationSequence || null,
    manifestVersion: manifest.version,
    destination: options.destination || null,
    digest,
    manifest_digest: digest,
    authorization_details: approval.authorization_details,
    arguments: args, amount, limits: approval.limits,
    identityLabel: approval.identityLabel,
    grant: approval.grant,
    approvalMode: approval.mode,
    result: resolvedResult || "2 sample tours available tomorrow (demo data)",
    issuedAt: new Date(now*1000).toISOString(),
    sampleData: true
  };
  state.seenNonces.add(nonce);
  if (approval.mode === "once"&&state.approval?.grant===approval.grant) state.approval = null;
  try{
    await sessionKey(state);
    const audit = await log(state, "allowed", `Call allowed for "${capability}". Signed trust receipt ${core.id} issued (key ${state.keyFingerprint.slice(0, 12)}…).`);
    const receipt = await signReceipt(state, { ...core, auditHash: audit.hash });
    state.receipts.push(receipt);
    return { ok: true, decision: "allowed", receipt };
  }catch(error){
    const reason=`Outcome unknown: provider completed but receipt signing failed (${error.message}). Automatic retry is forbidden.`;
    return {ok:false,decision:"unknown",status:"unknown",retryable:false,reason,audit:await log(state,"unknown",reason)};
  }
}

// Revocation is immediate: it voids the pin and any unused approval.
export async function revokeNow(state, origin) {
  state.revoked = true;
  state.revokedOrigin = origin || state.pinned?.origin || null;
  state.approval = null;
  await log(state, "revoked", "Trust badge revoked. The next cross-site call will be denied without waiting for expiry.");
  return state;
}

// Replay defense: a receipt nonce can be presented only once to this gate.
export async function presentReceipt(state, receipt) {
  if (state.revoked) return { ok: false, decision: "denied", reason: "Receipt rejected: badge revoked." };
  if (!receipt?.nonce || !Number.isFinite(receipt.exp) || !receipt.iss || !receipt.aud || !receipt.capability) {
    return { ok: false, decision: "denied", reason: "Receipt rejected: required issuer, audience, capability, nonce or expiry is missing." };
  }
  if (!state.receipts.some(issued => issued.nonce === receipt.nonce && issued.id === receipt.id)) {
    return { ok: false, decision: "denied", reason: "Receipt rejected: this gate did not issue that receipt." };
  }
  const verified = await verifyReceipt(receipt, state.keyFingerprint);
  if (!verified.ok) return { ok: false, decision: "denied", reason: `Receipt rejected: ${verified.why}` };
  if (state.seenNonces.has(receipt.nonce) && state.receipts.some(r => r.nonce === receipt.nonce && r.id !== receipt.id)) {
    return { ok: false, decision: "denied", reason: "Replay denied: nonce already used for another receipt." };
  }
  // The issuing gate already recorded this nonce at issuance; presenting the
  // same receipt again as a fresh authorization is a replay.
  if (state.presentedNonces.has(receipt.nonce)) {
    await log(state, "denied", `Replay denied: receipt ${receipt.id} nonce was already presented.`);
    return { ok: false, decision: "denied", reason: "Replay denied: this receipt nonce was already presented once." };
  }
  state.presentedNonces.add(receipt.nonce);
  await log(state, "allowed", `Receipt ${receipt.id} presented and verified once.`);
  return { ok: true, decision: "allowed", reason: "Receipt verified and nonce accepted once." };
}
export async function fetchRemoteManifest(url, fetchImpl = fetch, confirmRedirect) {
  const res = await fetchJsonWithTimeout(url, fetchImpl, confirmRedirect, "read the provider manifest");
  if (!res.ok) throw new Error(`manifest fetch ${res.status}`);
  const manifest = await res.json();
  if (!manifest || typeof manifest !== "object" || !Array.isArray(manifest.capabilities) ||
      typeof manifest.publisher !== "string" || typeof manifest.agent !== "string" || !manifest.agentId) {
    throw new Error("manifest schema invalid: capabilities[], publisher, agent and agentId are required");
  }
  const expectedOrigin = new URL(url).origin;
  if (manifest.origin !== expectedOrigin) {
    throw new Error(`manifest origin ${manifest.origin} does not match serving origin ${expectedOrigin}`);
  }
  return manifest;
}

// Serialize gate execution so concurrent calls cannot fork the hash chain
// or both consume an Allow-once approval.
export function executeThroughGate(state, manifest, capability, liveResult, options = {}) {
  state._queue = (state._queue || Promise.resolve()).then(
    () => executeThroughGateInner(state, manifest, capability, liveResult, options),
    () => executeThroughGateInner(state, manifest, capability, liveResult, options)
  );
  return state._queue;
}
