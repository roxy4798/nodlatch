// Pure helpers for UI state resilience. No approval is ever restored from
// storage: snapshots only restore context and require a fresh exact review.
export const UI_SNAPSHOT_KEY = "nodlatch-ui-state-v1";
export const UI_SNAPSHOT_TTL_MS = 10 * 60 * 1000;
export const UI_SNAPSHOT_EXTENDED_TTL_MS = 30 * 60 * 1000;

export function parseStoredJson(raw, fallback) {
  if (raw == null || raw === "") return { value: fallback, corrupt: false };
  try { return { value: JSON.parse(raw), corrupt: false }; }
  catch { return { value: fallback, corrupt: true }; }
}

export function probeStorage(storage) {
  if (!storage) return { ok: false, reason: "unavailable" };
  const key = "__nodlatch_probe__";
  try {
    storage.setItem(key, "1");
    const ok = storage.getItem(key) === "1";
    storage.removeItem(key);
    return { ok, reason: ok ? "ok" : "blocked" };
  } catch (error) {
    const full = /quota|full|exceeded/i.test(String(error?.name || error?.message || error));
    return { ok: false, reason: full ? "full" : "blocked" };
  }
}

export function safeStorage(storage) {
  const memory = new Map();
  let fallbackReason = null;
  const probe = probeStorage(storage);
  if (!probe.ok) fallbackReason = probe.reason;
  return {
    get fallbackReason() { return fallbackReason; },
    getItem(key) {
      if (!fallbackReason) {
        try { return storage.getItem(key); }
        catch { fallbackReason = "blocked"; }
      }
      return memory.has(key) ? memory.get(key) : null;
    },
    setItem(key, value) {
      if (!fallbackReason) {
        try { storage.setItem(key, value); return true; }
        catch (error) {
          fallbackReason = /quota|full|exceeded/i.test(String(error?.name || error?.message || error)) ? "full" : "blocked";
        }
      }
      memory.set(key, String(value));
      return false;
    },
    removeItem(key) {
      memory.delete(key);
      if (!fallbackReason) { try { storage.removeItem(key); } catch { fallbackReason = "blocked"; } }
    }
  };
}

const PHASES = new Set(["consent", "paused", "allowed", "denied", "unknown", "refused"]);
// One reference per exact request. It is the idempotency key sent with the
// write and the handle used to reconcile an unknown outcome. It is not an
// approval and carries no secret.
export function makeReference(entropy) {
  let raw = "";
  if (entropy) raw = String(entropy);
  else if (globalThis.crypto?.getRandomValues) {
    const bytes = new Uint8Array(9);
    globalThis.crypto.getRandomValues(bytes);
    raw = [...bytes].map(b => b.toString(36).padStart(2, "0")).join("");
  } else raw = Math.random().toString(36).slice(2) + Date.now().toString(36);
  return "nl-" + raw.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 18).padEnd(12, "0");
}
export function validReference(reference) {
  return typeof reference === "string" && /^nl-[a-z0-9]{12,18}(-[a-z0-9]{6})?$/.test(reference);
}
export function snapshotRemainingMs(snapshot, now = Date.now()) {
  if (!snapshot || !Number.isFinite(snapshot.expiresAt)) return 0;
  return Math.max(0, snapshot.expiresAt - now);
}
export function describeSnapshotExpiry(snapshot, now = Date.now()) {
  const remainingMs = snapshotRemainingMs(snapshot, now);
  if (!remainingMs) return "This saved context has expired and will be cleared.";
  const minutes = Math.ceil(remainingMs / 60000);
  const until = new Date(snapshot.expiresAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return `Saved in this tab only until ${until} (about ${minutes} minute${minutes === 1 ? "" : "s"}), then cleared automatically.`;
}
export function storageHealthLabel(reason) {
  if (!reason) return "Browser storage is working in this tab.";
  if (reason === "full") return "Browser storage is full, so pattern and refresh recovery stay in page memory only for this visit. Approving, denying and receipts still work; refresh will not restore context.";
  return "Browser storage is blocked or private, so pattern and refresh recovery stay in page memory only for this visit. Approving, denying and receipts still work; refresh will not restore context.";
}
export function reconcileGuidance(reference) {
  const ref = validReference(reference) ? reference : "the reference shown with the request";
  return `Do not send the order again. Check the outcome by reference ${ref} with the shop, or start a brand new exact review only after the shop confirms nothing was placed.`;
}
export function makeUiSnapshot({ phase, args, guided = [], receipt = null, result = null, reference = null, now = Date.now(), ttlMs = UI_SNAPSHOT_TTL_MS }) {
  if (!PHASES.has(phase) || !args) return null;
  return {
    version: 1,
    savedAt: now,
    expiresAt: now + Math.min(UI_SNAPSHOT_EXTENDED_TTL_MS, Math.max(UI_SNAPSHOT_TTL_MS, ttlMs || UI_SNAPSHOT_TTL_MS)),
    extendedOptIn: ttlMs > UI_SNAPSHOT_TTL_MS,
    phase,
    args: {
      item: String(args.item || "oats"),
      quantity: Math.max(1, Math.min(5, Number(args.quantity) || 1)),
      unitPriceCents: Math.max(0, Number(args.unitPriceCents) || 0),
      custom: args.custom ? 1 : 0,
      totalCents: Math.max(0, Number(args.totalCents) || 0),
      limitCents: Math.max(0, Number(args.limitCents) || 0)
    },
    guided: [...new Set(guided)].filter(step => ["allow", "receipt", "over", "tamper"].includes(step)),
    reference: validReference(reference) ? reference : null,
    receipt: phase === "allowed" ? receipt : null,
    result: result ? { title: String(result.title || ""), body: String(result.body || "") } : null,
    approvalRestored: false
  };
}

export function validateUiSnapshot(raw, now = Date.now()) {
  const parsed = typeof raw === "string" ? parseStoredJson(raw, null) : { value: raw, corrupt: false };
  const s = parsed.value;
  if (parsed.corrupt || !s || s.version !== 1 || !PHASES.has(s.phase) || !s.args) {
    return { ok: false, reason: parsed.corrupt ? "corrupt" : "invalid" };
  }
  if (!Number.isFinite(s.expiresAt) || now > s.expiresAt) return { ok: false, reason: "expired" };
  if (Number.isFinite(s.savedAt) && s.expiresAt - s.savedAt > UI_SNAPSHOT_EXTENDED_TTL_MS + 60000) return { ok: false, reason: "ttl-too-long" };
  if (s.approvalRestored !== false) return { ok: false, reason: "approval-not-restorable" };
  if (s.reference != null && !validReference(s.reference)) return { ok: false, reason: "invalid-reference" };
  return { ok: true, snapshot: s };
}

export function clockSkew(serverDateHeader, now = Date.now(), thresholdMs = 5 * 60 * 1000) {
  const server = Date.parse(serverDateHeader || "");
  if (!Number.isFinite(server)) return { known: false, skewed: false, deltaMs: null, serverMs: null, deviceMs: now };
  const deltaMs = now - server;
  return { known: true, skewed: Math.abs(deltaMs) > thresholdMs, deltaMs, serverMs: server, deviceMs: now };
}

export function expiryWarning(secondsLeft) {
  if (secondsLeft <= 0) return "closed";
  if (secondsLeft <= 10) return "closing-soon";
  if (secondsLeft <= 30) return "under-30-seconds";
  return "open";
}

export function retryPolicy({ phase, online = true, reference = null } = {}) {
  if (phase === "unknown") return { retryable: false, label: null, reconcile: true, reason: `Outcome unknown — never retry automatically. ${reconcileGuidance(reference)}` };
  if (!online) return { retryable: true, label: "Retry when back online", reason: "Offline. Nothing was sent." };
  return { retryable: true, label: "Try the same step again", reason: "Transport failed before approval was used." };
}

// Round 3: portable context, bound references, reconcile wizard helpers.
// Exported context is never an approval. Import always forces a fresh
// exact review for consent/paused phases and keeps unknown unknown.
export function simpleChecksum(text) {
  let h1 = 0x811c9dc5, h2 = 0x01000193;
  const s = String(text);
  for (let i = 0; i < s.length; i++) {
    h1 = Math.imul(h1 ^ s.charCodeAt(i), 0x01000193) >>> 0;
    h2 = Math.imul(h2 + s.charCodeAt(i) * (i + 1), 0x85ebca6b) >>> 0;
  }
  return (h1.toString(36) + h2.toString(36)).replace(/[^a-z0-9]/g, "").padStart(10, "0").slice(0, 10);
}
export function orderFingerprint(args) {
  if (!args) return "";
  return [args.item, args.quantity, args.totalCents ?? args.total_cents, args.limitCents ?? args.limit_cents, "USD", args.custom ? "custom" : "catalog", args.unitPriceCents ?? args.unit_price_cents ?? ""].join("|");
}
// Bound reference: checksum ties the reference to one exact order, so reuse
// for a different order is rejected statelessly even if the sample shop
// instance restarts and forgets its in-memory duplicate table. This is a
// checksum, not a signature or a secret.
export function makeBoundReference(args, entropy) {
  const base = makeReference(entropy);
  return `${base}-${simpleChecksum(base + "|" + orderFingerprint(args)).slice(0, 6)}`;
}
export function referenceMatchesOrder(reference, args) {
  if (typeof reference !== "string") return false;
  const m = reference.match(/^(nl-[a-z0-9]{12,18})-([a-z0-9]{6})$/);
  if (!m) return validReference(reference); // legacy unbound reference
  return m[2] === simpleChecksum(m[1] + "|" + orderFingerprint(args)).slice(0, 6);
}
export function exportSnapshot(snapshot, now = Date.now()) {
  const checked = validateUiSnapshot(snapshot, now);
  if (!checked.ok) return null;
  const body = {
    kind: "nodlatch-context-export", version: 1, exportedAt: now,
    warning: "Context only, never an approval. Contains the sample order, reference and receipt if present. Keep it private; importing it still requires a fresh exact review.",
    snapshot: { ...checked.snapshot, approvalRestored: false }
  };
  return { ...body, checksum: simpleChecksum(JSON.stringify(body)) };
}
export function validateSnapshotExport(raw, now = Date.now()) {
  const parsed = typeof raw === "string" ? parseStoredJson(raw, null) : { value: raw, corrupt: false };
  const e = parsed.value;
  if (parsed.corrupt || !e || e.kind !== "nodlatch-context-export" || e.version !== 1 || !e.snapshot) {
    return { ok: false, reason: parsed.corrupt ? "corrupt" : "invalid-export" };
  }
  const { checksum, ...body } = e;
  if (checksum !== simpleChecksum(JSON.stringify(body))) return { ok: false, reason: "checksum-mismatch" };
  // Move context is short-lived: an old code/link must not revive an
  // order context days later. Export age cap 30 minutes, fail closed.
  if (!Number.isFinite(e.exportedAt) || now - e.exportedAt > 30 * 60 * 1000 || e.exportedAt - now > 5 * 60 * 1000) {
    return { ok: false, reason: "export-expired" };
  }
  // Imported context gets a fresh 10 minute tab window; the phase and
  // reference survive, approval never does.
  const revived = { ...e.snapshot, savedAt: now, expiresAt: now + UI_SNAPSHOT_TTL_MS, approvalRestored: false };
  if (revived.phase !== "allowed") revived.receipt = null;
  const checked = validateUiSnapshot(revived, now);
  if (!checked.ok) return checked;
  return { ok: true, snapshot: checked.snapshot, exportedAt: e.exportedAt || null };
}
export function encodeSnapshotCode(exported) {
  const json = JSON.stringify(exported);
  const b64 = typeof Buffer !== "undefined" ? Buffer.from(json, "utf8").toString("base64") : btoa(unescape(encodeURIComponent(json)));
  return "NLCTX1." + b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function decodeSnapshotCode(code) {
  const text = String(code || "").trim();
  if (!text.startsWith("NLCTX1.")) return { ok: false, reason: "invalid-code" };
  try {
    const b64 = text.slice(7).replace(/-/g, "+").replace(/_/g, "/");
    const json = typeof Buffer !== "undefined" ? Buffer.from(b64, "base64").toString("utf8") : decodeURIComponent(escape(atob(b64)));
    return validateSnapshotExport(json);
  } catch { return { ok: false, reason: "invalid-code" }; }
}
export function reconcileSteps(reference) {
  const ref = validReference(reference) || /^nl-[a-z0-9]{12,18}-[a-z0-9]{6}$/.test(reference || "") ? reference : "your reference";
  return [
    `Copy reference ${ref}.`,
    "Ask the shop for the outcome of that reference only. Do not send the order again.",
    "If the shop confirms it was placed, keep the reference as your record.",
    "Only if the shop confirms nothing was placed may you start a brand new exact review with a new reference."
  ];
}
export function serverClockOffsetMs(serverDateHeader, now = Date.now()) {
  const server = Date.parse(serverDateHeader || "");
  return Number.isFinite(server) ? server - now : 0;
}
export function compactReviewSummary(args, moneyFn) {
  if (!args) return "";
  const money = moneyFn || (c => "$" + (c / 100).toFixed(2));
  return `${args.quantity} × ${args.item} · ${money(args.totalCents)} · limit ${money(args.limitCents)} · Corner Shop (sample) · once`;
}

// Round 4: Safari/iOS fallbacks, lay wizard copy, move link, reminders,
// shared idle warning, and a stateless shop proof code. The proof code is a
// checksum bound to reference+exact order+result, not a signature and not a
// durable store; it only lets reconcile confirm a placed sample order after
// the sample instance restarts, when the user kept the code from the reply.
export function safariFallbackPlan({ userAgent = "", hasClipboard = true, hasShare = false, hasBroadcastChannel = true, storageReason = null } = {}) {
  const ios = /iPhone|iPad|iPod/i.test(userAgent);
  const safari = /Safari/i.test(userAgent) && !/Chrome|Chromium|CriOS|FxiOS|EdgiOS/i.test(userAgent);
  return {
    ios, safari,
    copy: hasClipboard ? "clipboard" : "manual-select",
    share: hasShare ? "share-sheet" : "copy-link",
    sync: hasBroadcastChannel ? "broadcast-channel" : "storage-event",
    storage: storageReason ? "page-memory-export" : "browser-storage",
    note: ios || safari
      ? "On iPhone or Safari, private browsing can block storage and copy can need a tap. Nodlatch falls back to page memory, manual copy, a move link, and storage-event sync. Export before closing the tab."
      : "If storage or copy is blocked, Nodlatch falls back to page memory, manual copy, a move link, and storage-event sync."
  };
}
export function layWizardSteps(phase) {
  if (phase === "unknown") return ["Do not tap approve again.", "Copy the reference code.", "Ask the shop what happened to that reference only.", "Only start again if the shop says nothing was placed."];
  if (phase === "consent" || phase === "paused") return ["Check the item, amount and limit in one line.", "Your old yes never moves to another device.", "Tap Review exact order again and decide fresh."];
  if (phase === "allowed") return ["This is proof of one sample order.", "Keep the receipt or reference if you may need to ask the shop.", "No new order is sent by importing it."];
  return ["Nothing is sent by moving this context.", "Importing never approves anything.", "Start a fresh exact review when ready."];
}
export function approvalReviewChecklist(args, moneyFn) {
  return [`Item and amount: ${compactReviewSummary(args, moneyFn)}`, "Shop: Corner Shop (sample, no real money)", "Once only. A changed order needs a new yes.", "Card, address and subscription are never sent."];
}
export function snapshotExportReminder(snapshot, now = Date.now(), exportedAt = 0) {
  if (!snapshot) return { remind: false, reason: "none" };
  const left = snapshotRemainingMs(snapshot, now);
  if (!left) return { remind: false, reason: "expired" };
  if (exportedAt && exportedAt >= (snapshot.savedAt || 0)) return { remind: false, reason: "exported" };
  if (left <= 2 * 60 * 1000) return { remind: true, reason: "expiring", message: "This tab context clears in about 2 minutes. Export a file, copy the code, or copy the move link now if you need it on another device. Exporting never approves anything." };
  return { remind: false, reason: "fresh" };
}
export function sharedIdleWarning(idleMs, limitMs = 5 * 60 * 1000) {
  const left = Math.max(0, limitMs - idleMs);
  return { warn: left > 0 && left <= 60 * 1000, clear: left <= 0, secondsLeft: Math.ceil(left / 1000),
    message: left <= 0 ? "Shared session cleared." : `Shared session clears in about ${Math.ceil(left / 1000)} seconds unless you tap Keep this session.` };
}
export function contextMoveLink(origin, exported) {
  if (!exported) return "";
  return `${String(origin).replace(/\/$/, "")}/#move=${encodeSnapshotCode(exported)}`;
}
export function parseContextMoveHash(hash) {
  const m = String(hash || "").match(/#move=(NLCTX1\.[A-Za-z0-9_-]+)/);
  return m ? decodeSnapshotCode(m[1]) : { ok: false, reason: "no-move-code" };
}
export function makeProofCode(reference, args, result = "confirmed") {
  return "nlp-" + simpleChecksum([reference, orderFingerprint(args), result].join("|"));
}
export function verifyProofCode(code, reference, args, result = "confirmed") {
  return typeof code === "string" && code === makeProofCode(reference, args, result);
}

// Round 5: local QR move link, autosave, signed-receipt reconcile,
// live shared countdown, and server-clock labelling. QR is generated on
// this device only; a move link still carries context, never a yes.
export function qrMovePlan(link) {
  const bytes = new TextEncoder().encode(String(link || "")).length;
  // QR byte capacity at low error correction tops out near 2,953 bytes.
  if (!bytes) return { ok: false, bytes, reason: "empty", message: "Nothing to move yet. Review an order first." };
  if (bytes > 2900) return { ok: false, bytes, reason: "too-long", message: "This context is too long for one QR code. Use Export context file or Copy context code instead; nothing was sent." };
  return { ok: true, bytes, reason: "fits", message: "Scan with the other device camera. It opens context only and still needs a fresh exact review. Keep the QR private." };
}
export function autosavePlan({ phase, sharedDeviceMode = false, storageReason = null } = {}) {
  if (sharedDeviceMode) return { save: false, reason: "shared", message: "Shared-device mode: context is not autosaved. Export only if you accept keeping a private file." };
  if (!phase) return { save: false, reason: "none", message: "Nothing to autosave yet." };
  if (storageReason) return { save: false, reason: storageReason, message: "Storage is blocked or full, so autosave stays in page memory. Export a file, copy the code, copy the move link, or show the QR before closing this tab." };
  return { save: true, reason: "tab-session", message: "Autosaved in this tab session for 10 minutes. Approval is never autosaved." };
}
export function sharedIdleCountdown(idleMs, limitMs = 5 * 60 * 1000) {
  const leftMs = Math.max(0, limitMs - idleMs);
  const seconds = Math.ceil(leftMs / 1000);
  return { secondsLeft: seconds, warn: seconds > 0 && seconds <= 60, clear: seconds <= 0,
    label: seconds <= 0 ? "Shared session cleared." : `Shared session clears in ${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")} unless you keep using this page or tap Keep this session.` };
}
export function serverClockLabel(offsetMs = 0, now = Date.now()) {
  const server = new Date(now + offsetMs);
  const skewSeconds = Math.round(Math.abs(offsetMs) / 1000);
  return { serverTime: server.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }), skewSeconds,
    label: skewSeconds < 5 ? `Expiry clock checked against the shop server (${server.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}).` : `Device clock differs from the shop server by about ${skewSeconds} seconds. Expiry uses shop server time (${server.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}); approvals still fail closed.` };
}
export function signedProofReconcileSummary(verification, reference) {
  if (!verification?.ok) return { placed: false, message: "That signed receipt could not be verified, so it does not prove placement. Nothing was resent." };
  const receiptReference = verification.receipt?.reference || verification.receipt?.claims?.reference || null;
  if (reference && receiptReference && receiptReference !== reference) return { placed: false, message: "That signed receipt is for a different reference, so it does not prove this order. Nothing was resent." };
  return { placed: true, message: "Signed receipt verified. This sample order was confirmed; do not send it again. The receipt proves one exact sample approval and result, not payment or delivery." };
}

// Round 6: QR scan fallback, honest idempotency limits, opt-in snapshot
// extension, lay recovery wizard, calmer shared idle, clock freshness,
// and storage recovery. None of this creates or restores an approval.
export function qrScanFallbackPlan({ userAgent = "", hasBarcodeDetector = false } = {}) {
  const ios = /iPhone|iPad|iPod/i.test(userAgent);
  return {
    ios, inPageScan: !!hasBarcodeDetector,
    steps: [
      ios ? "On iPhone, point the built-in Camera app at the QR and tap the link banner. No app install is needed." : "Point the other device camera at the QR and tap the link banner. No app install is needed.",
      "Too dark or blurry? Raise screen brightness, hold steady, and keep the whole white border in frame.",
      "Still stuck? Do not upload the QR image anywhere. Use Copy move link, Copy context code, or Export context file instead.",
      "On the other device you can also paste the whole move link into the Import box; Nodlatch reads the code from it.",
      "However it arrives, it is context only and still needs a fresh exact review."
    ],
    message: "QR will not scan? Use the camera app, brighter screen, or copy link/code/file. Never upload the QR image to a website."
  };
}
export function parsePastedContext(text) {
  const t = String(text || "").trim();
  if (!t) return { ok: false, reason: "empty" };
  const move = t.match(/#move=(NLCTX1\.[A-Za-z0-9_-]+)/);
  if (move) return decodeSnapshotCode(move[1]);
  const code = t.match(/NLCTX1\.[A-Za-z0-9_-]+/);
  if (code) return decodeSnapshotCode(code[0]);
  if (t.startsWith("{")) return validateSnapshotExport(t);
  return { ok: false, reason: "invalid-code" };
}
export function idempotencyHonesty({ known = false, proofKnown = false } = {}) {
  return {
    durable: false,
    label: known || proofKnown ? "Reference recognised. Duplicate prevented for this sample." : "Reference not recognised by this sample instance.",
    message: "Honest limit: the sample shop duplicate table lives in one server instance memory, so it is not a durable store. The bound reference still rejects a different exact order after a restart, and a kept proof code or signed receipt can still confirm placement. A real shop must store references durably; never resend on unknown."
  };
}
export function snapshotExtendPlan(snapshot, now = Date.now(), { sharedDeviceMode = false, storageReason = null } = {}) {
  if (sharedDeviceMode) return { ok: false, reason: "shared", message: "Shared-device mode never extends saved context. Export only if you accept keeping a private file." };
  if (storageReason) return { ok: false, reason: storageReason, message: "Storage is blocked or full, so extension cannot be saved. Export a file, copy the code, or show the QR before closing this tab." };
  if (!snapshot) return { ok: false, reason: "none", message: "Nothing to extend yet. Review an order first." };
  if (!snapshotRemainingMs(snapshot, now)) return { ok: false, reason: "expired", message: "This context already expired and was cleared. Start a fresh exact review." };
  return { ok: true, reason: "opt-in", message: "Opt-in only: this tab context will be kept for 30 minutes instead of 10. Approval is still never saved, and shared-device mode still clears it." };
}
export function extendSnapshot(snapshot, now = Date.now(), options = {}) {
  const plan = snapshotExtendPlan(snapshot, now, options);
  if (!plan.ok) return { ok: false, reason: plan.reason, message: plan.message };
  const extended = { ...snapshot, savedAt: now, expiresAt: now + UI_SNAPSHOT_EXTENDED_TTL_MS, extendedOptIn: true, approvalRestored: false };
  const checked = validateUiSnapshot(extended, now);
  return checked.ok ? { ok: true, snapshot: checked.snapshot, message: plan.message } : { ok: false, reason: checked.reason, message: plan.message };
}
export function layRecoveryWizard(phase) {
  if (phase === "unknown") return ["Step 1: stop. Do not approve or send again.", "Step 2: copy the reference code.", "Step 3: ask the shop about that reference only, or verify the signed receipt file.", "Step 4: only start fresh if the shop confirms nothing was placed."];
  if (phase === "allowed") return ["Step 1: this receipt is your proof of one sample order.", "Step 2: export it if you may need it later.", "Step 3: importing it never sends a new order.", "Step 4: start over only when you want a new exact review."];
  if (phase === "consent" || phase === "paused") return ["Step 1: check item, amount and limit in one line.", "Step 2: your old yes never moves or restores.", "Step 3: tap Review exact order again.", "Step 4: approve or deny that exact order, once."];
  return ["Step 1: nothing is sent by moving or recovering context.", "Step 2: choose QR, move link, code, or file.", "Step 3: import on the other device.", "Step 4: do a fresh exact review there."];
}
export function sharedIdlePlan(idleMs, limitMs = 5 * 60 * 1000) {
  const cd = sharedIdleCountdown(idleMs, limitMs);
  return { ...cd, calm: !cd.warn && !cd.clear,
    label: cd.clear ? "Shared session cleared." : cd.warn ? cd.label : "Shared-device mode: clears after 5 minutes idle. Using the page or tapping Keep this session resets the timer; the countdown appears in the last minute." };
}
export function clockFreshness(offsetMs = 0, checkedAt = 0, now = Date.now()) {
  const base = serverClockLabel(offsetMs, now);
  if (!checkedAt) return { ...base, stale: true, label: base.label + " It is rechecked when you review an order; expiry still fails closed." };
  const ageSeconds = Math.max(0, Math.round((now - checkedAt) / 1000));
  const stale = ageSeconds > 120;
  return { ...base, stale, ageSeconds, label: base.label + (stale ? ` Last checked ${Math.round(ageSeconds / 60)} minutes ago; review an order to recheck. Approvals still fail closed.` : ` Checked ${ageSeconds} seconds ago.`) };
}
export function storageRecoveryPlan(reason, estimate = null) {
  const used = estimate && Number.isFinite(estimate.usage) && Number.isFinite(estimate.quota) && estimate.quota > 0
    ? ` Browser reports about ${Math.round((estimate.usage / estimate.quota) * 100)}% of its storage quota used.` : "";
  if (!reason) return { ok: true, steps: ["Storage is working in this tab.", "Export before closing if you need context on another device."], message: "Browser storage is working in this tab." + used };
  return { ok: false, steps: [
    reason === "full" ? "Storage is full: free space or use Export context file now." : "Storage is blocked or private: leave private browsing or use Export context file now.",
    "Copy the context code or move link, or show the QR, before closing this tab.",
    "Approving, denying and receipts still work in page memory; refresh will not restore context."
  ], message: storageHealthLabel(reason) + used };
}

// TOCTOU round 2: optional passphrase-encrypted move context (AES-GCM,
// PBKDF2), proof-code binding to the signed receipt, and plain catalog
// mismatch wording. Encryption is optional and local: the passphrase is
// never stored or sent, and encrypted context still carries no approval.
function b64urlEncode(bytes){ let s=""; for(const b of bytes) s+=String.fromCharCode(b); return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,""); }
function b64urlDecode(text){ const b64=String(text).replace(/-/g,"+").replace(/_/g,"/"); const bin=atob(b64+"=".repeat((4-b64.length%4)%4)); return Uint8Array.from(bin,c=>c.charCodeAt(0)); }
async function moveKey(passphrase, salt){
  const base=await crypto.subtle.importKey("raw",new TextEncoder().encode(String(passphrase)),"PBKDF2",false,["deriveKey"]);
  return crypto.subtle.deriveKey({name:"PBKDF2",salt,iterations:150000,hash:"SHA-256"},base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
}
export function isEncryptedContextCode(text){ return /NLCTX2\.[A-Za-z0-9_-]+/.test(String(text||"")); }
export async function encryptSnapshotCode(exported, passphrase){
  if(!exported || !passphrase) return { ok:false, reason:"passphrase-required" };
  if(!globalThis.crypto?.subtle) return { ok:false, reason:"crypto-unavailable", message:"This browser cannot encrypt locally. Use the plain code and keep it private, or use a newer browser." };
  const salt=crypto.getRandomValues(new Uint8Array(16));
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const key=await moveKey(passphrase,salt);
  const cipher=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv},key,new TextEncoder().encode(JSON.stringify(exported))));
  const payload=new Uint8Array(salt.length+iv.length+cipher.length);
  payload.set(salt,0); payload.set(iv,salt.length); payload.set(cipher,salt.length+iv.length);
  return { ok:true, code:"NLCTX2."+b64urlEncode(payload), message:"Encrypted context code created on this device. The other device needs the same passphrase; it is never stored or sent. Context only, never your yes." };
}
export async function decryptSnapshotCode(code, passphrase){
  const m=String(code||"").match(/NLCTX2\.([A-Za-z0-9_-]+)/);
  if(!m) return { ok:false, reason:"invalid-code" };
  if(!passphrase) return { ok:false, reason:"passphrase-required", message:"This context is encrypted. Type the passphrase used on the other device, then import again. Nothing was imported or sent." };
  if(!globalThis.crypto?.subtle) return { ok:false, reason:"crypto-unavailable" };
  try{
    const payload=b64urlDecode(m[1]);
    const salt=payload.slice(0,16), iv=payload.slice(16,28), cipher=payload.slice(28);
    const key=await moveKey(passphrase,salt);
    const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv},key,cipher);
    return validateSnapshotExport(new TextDecoder().decode(plain));
  }catch{ return { ok:false, reason:"decrypt-failed", message:"That passphrase did not open this context, or the code was changed. Nothing was approved, imported or sent." }; }
}
export async function parsePastedContextAsync(text, passphrase=""){
  const t=String(text||"").trim();
  if(isEncryptedContextCode(t)) return decryptSnapshotCode(t,passphrase);
  return parsePastedContext(t);
}
export function contextMoveLinkFromCode(origin, code){
  if(!code) return "";
  return `${String(origin).replace(/\/$/,"")}/#move=${code}`;
}
// Binding ties the shop proof code to the signed receipt id + exact order,
// so a proof copied from another order does not reconcile this receipt.
// It is a checksum binding; the signed receipt remains the strong proof.
export function proofReceiptBinding(proofCode, receipt, args){
  if(!proofCode || !receipt?.id) return null;
  return "nlb-"+simpleChecksum([proofCode,receipt.id,orderFingerprint(args||{})].join("|"));
}
export function verifyProofReceiptBinding(binding, proofCode, receipt, args){
  return typeof binding==="string" && binding===proofReceiptBinding(proofCode,receipt,args);
}
export function catalogMismatchMessage({item="item",livePriceCents=null,catalogPriceCents=null,unitPriceCents=null,quantity=1,totalCents=null}={}){
  const money=c=>Number.isInteger(c)?"$"+(c/100).toFixed(2):"unknown";
  if(!Number.isInteger(livePriceCents)) return `Blocked before sending: the shop server price for ${item} could not be checked just now, so nothing was sent. Refresh prices and review the exact total again.`;
  if(livePriceCents!==unitPriceCents) return `Blocked before sending: ${item} changed from ${money(unitPriceCents)} to ${money(livePriceCents)} each after you reviewed it. Nothing was sent; check the new exact total (${money(livePriceCents*quantity)} for ${quantity}) and approve that, or deny.`;
  if(!Number.isInteger(catalogPriceCents) || catalogPriceCents*quantity!==totalCents) return `Blocked before sending: the shop signed catalog says ${money(catalogPriceCents)} each for ${item}, which does not match this exact order total ${money(totalCents)}. Nothing was sent; this can mean the shop catalog is updating. Refresh prices and review again.`;
  return "";
}
export const APPROVAL_WINDOW_SECONDS = 45;

// Client reconcile ledger: the reference/status pair survives refresh and
// a serverless cold restart on the client, so an unknown outcome is never
// resent just because the sample shop instance forgot it. Approval itself
// is never stored here.
export const RECONCILE_LEDGER_KEY = "nodlatch-reconcile-ledger-v1";
export const RECONCILE_STATUSES = Object.freeze(["consumed", "unknown", "confirmed", "placed", "not-placed", "blocked-not-sent"]);
export function parseReconcileLedger(raw) {
  const parsed = typeof raw === "string" ? parseStoredJson(raw, []) : { value: raw, corrupt: false };
  if (parsed.corrupt || !Array.isArray(parsed.value)) return [];
  return parsed.value.filter(r => r && validReference(r.reference) &&
    RECONCILE_STATUSES.includes(r.status) && Number.isFinite(r.at)).slice(-30);
}
export function upsertReconcileRecord(ledger, { reference, status, at = Date.now() } = {}) {
  const rows = parseReconcileLedger(ledger).filter(r => r.reference !== reference);
  if (!validReference(reference) || !RECONCILE_STATUSES.includes(status)) return rows;
  rows.push({ reference, status, at });
  return rows.slice(-30);
}
export function reconcileRecordFor(ledger, reference) {
  return parseReconcileLedger(ledger).find(r => r.reference === reference) || null;
}
export function referenceSyncToken(reference) {
  return validReference(reference) ? simpleChecksum(`nodlatch-sync|${reference}`) : "";
}
