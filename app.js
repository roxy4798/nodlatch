import { ACTIONS, createRegistryState, findAgent } from "./site-actions.js";
import { loadNetwork, runAgent, runNetworkGraph, loadByokConfig, clearByokConfig, FREE_BYOK_PRESETS } from "./runtime.js";
import { initByokUi } from "./byok-ui.js";
import { initStateTools } from "./state-tools.js";
import { initViewUi } from "./view-ui.js";
import { initChat } from "./chat-ui.js";
import { fetchWithRedirectConsent } from "./safe-fetch.js";
import { UI_SNAPSHOT_KEY, parseStoredJson, safeStorage, makeUiSnapshot, validateUiSnapshot, clockSkew, expiryWarning, retryPolicy, makeReference, validReference, describeSnapshotExpiry, storageHealthLabel, reconcileGuidance, makeBoundReference, exportSnapshot, validateSnapshotExport, encodeSnapshotCode, decodeSnapshotCode, reconcileSteps, serverClockOffsetMs, compactReviewSummary, UI_SNAPSHOT_EXTENDED_TTL_MS, catalogMismatchMessage, proofReceiptBinding, RECONCILE_LEDGER_KEY, parseReconcileLedger, upsertReconcileRecord, reconcileRecordFor, referenceSyncToken } from "./state-resilience.js";
import { SITE_B_ORIGIN, SITE_B_MANIFEST_V1, SITE_B_MANIFEST_V2, SYBIL_MANIFEST, createGateState, requestCapability, approveExact, executeThroughGate, revokeNow, manifestDigest, verifyReceipt, verifyChain, presentReceipt, fetchRemoteManifest, createCheckpoint, verifyCheckpoint, fetchRevocationList, checkRevocationList, REVOCATION_LIST_URL, verifySignedManifest, verifySignedRevocationList, fetchPublisherTrust, SITE_B_PUBLISHER_PIN, SHOP_ORIGIN as PINNED_SHOP_ORIGIN, SHOP_PUBLISHER_PIN, createPortableReceipt, createRedactedReceiptSummary, verifyPortableReceipt, exportRevocationFloors, importRevocationFloors, expiryStatus, comparePin, stopMemoryReminder, rotationDryRun, recordDecision } from "./trust-gate.js";

// Frame-bust guard: static hosts (GitHub Pages) cannot send
// X-Frame-Options or frame-ancestors, so refuse to run framed at all.
// Consent inside someone else's frame is a clickjacking surface; the
// page must be top-level. Vercel headers already deny framing, this
// covers hosts without header control.
if (window.top !== window.self) {
  document.body.innerHTML = "";
  const notice = document.createElement("main");
  const heading = document.createElement("h1");
  heading.textContent = "Open Nodlatch directly";
  const text = document.createElement("p");
  text.textContent = "This page does not run inside another site's frame, so approval can never be clickjacked. Open it as a top-level page to continue.";
  const link = document.createElement("a");
  link.href = window.location.href;
  link.target = "_top";
  link.rel = "noopener";
  link.textContent = "Open Nodlatch top-level";
  notice.append(heading, text, link);
  document.body.append(notice);
  throw new Error("Nodlatch refuses to run framed.");
}

// Sever window.opener: a site that opened this page as a popup must not
// keep a handle that can navigate the consent page away mid-approval.
try { window.opener = null; } catch { /* already severed */ }

const state = createRegistryState();
let network = null;
let networkManifest = null;
let selectedId = state.agents[0].id;

const $ = selector => document.querySelector(selector);
const esc = value => String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const FETCH_TIMEOUT_MS = 8000;
async function fetchWithTimeout(url, options = {}, timeoutMs = FETCH_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchWithRedirectConsent(fetch, url,
      { ...options, signal: controller.signal },
      { confirmRedirect: confirmAction, purpose: options.purpose || "read the published request" });
  } catch (error) {
    if (error?.name === "AbortError") {
      const timeout = new Error(`timed out after ${Math.round(timeoutMs / 1000)}s waiting for ${url}`);
      timeout.code = "timeout";
      throw timeout;
    }
    throw error;
  } finally { clearTimeout(timer); }
}
async function withTimeout(run, timeoutMs, label) {
  const controller = new AbortController();
  let timer;
  try {
    return await Promise.race([
      Promise.resolve().then(() => run(controller.signal)),
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          controller.abort();
          const error = new Error(`${label} did not finish within ${Math.round(timeoutMs / 1000)}s`);
          error.code = "timeout";
          reject(error);
        }, timeoutMs);
      })
    ]);
  } finally { clearTimeout(timer); }
}
const activeActions = new Set();
async function withBusy(buttons, panel, run) {
  const list = (Array.isArray(buttons) ? buttons : [buttons]).filter(Boolean);
  const lockKey = list.map(b => b.id || b.textContent.trim()).join("|") || panel?.id || "action";
  if (activeActions.has(lockKey)) return undefined;
  activeActions.add(lockKey);
  const panelButtons = panel ? [...panel.querySelectorAll("button")] : [];
  const consentButtons = [...document.querySelectorAll("#shop-consent button,#consent-card button")];
  const disabledByUs = [...new Set([...list,...panelButtons,...consentButtons])].filter(button => !button.disabled);
  disabledByUs.forEach(button => { button.disabled = true; });
  if (panel) panel.setAttribute("aria-busy", "true");
  try { return await run(); }
  finally {
    activeActions.delete(lockKey);
    disabledByUs.forEach(button => { button.disabled = false; });
    if (panel) panel.removeAttribute("aria-busy");
  }
}
const rowsEl = $("#agent-rows");
const detailEl = $("#agent-detail");
const messagesEl = $("#messages");
const statusEl = $("#runtime-status");
const keyStatusEl = $("#key-status");

function badgeLabel(badge) {
  return {
    "verified-sample": "Domain-bound · sample",
    "conditional-sample": "Conditional · sample",
    "not-verified": "Not verified",
    "revoked-sample": "Revoked · sample"
  }[badge] || badge;
}

function renderRegistry() {
  const stamp = b => ({"verified-sample":"Domain-bound","conditional-sample":"Conditional","not-verified":"Not verified","revoked-sample":"Revoked"})[b] || b;
  rowsEl.innerHTML = state.agents.map((agent, i) => `
    <li class="ledger-entry ${esc(agent.badge)} ${agent.id === selectedId ? "selected" : ""}">
      <button type="button" class="ledger-open" data-agent-id="${esc(agent.id)}" aria-current="${agent.id === selectedId ? "true" : "false"}" aria-label="Read the record sheet for ${esc(agent.name)}">
        <span class="ledger-no" aria-hidden="true">${String(i + 1).padStart(2, "0")}</span>
        <span class="ledger-main">
          <strong>${esc(agent.name)}</strong>
          <span class="ledger-claim">${esc(agent.identityClaim)}</span>
          <span class="ledger-meta"><code>${esc(agent.id)}</code> · claimed by ${esc(agent.publisher)} (sample) · risk ${esc(agent.risk)}</span>
        </span>
        <span class="ledger-stamp" aria-hidden="true">${esc(stamp(agent.badge))}</span>
      </button>
      <div class="ledger-cols">
        <div><h4>May</h4><ul>${agent.allowed.map(x => `<li>${esc(x)}</li>`).join("")}</ul></div>
        <div><h4>Must never</h4><ul class="never">${agent.denied.map(x => `<li>${esc(x)}</li>`).join("")}</ul></div>
      </div>
    </li>`).join("");
  rowsEl.querySelectorAll(".ledger-open").forEach(btn => {
    btn.addEventListener("click", () => { selectedId = btn.dataset.agentId; renderRegistry(); });
  });
  const agent = state.agents.find(a => a.id === selectedId) || state.agents[0];
  const idx = state.agents.indexOf(agent);
  detailEl.innerHTML = `
    <div class="sheet-head"><span>Record sheet ${String(idx + 1).padStart(2, "0")} / ${String(state.agents.length).padStart(2, "0")}</span><span class="ledger-stamp ${esc(agent.badge)}">${esc(stamp(agent.badge))}</span></div>
    <h3>${esc(agent.name)}</h3>
    <p class="sheet-claim">${esc(agent.identityClaim)}</p>
    <dl class="sheet-facts">
      <div><dt>Record</dt><dd>${esc(agent.id)}</dd></div>
      <div><dt>Claimed publisher</dt><dd>${esc(agent.publisher)} (sample)</dd></div>
      <div><dt>Risk if wrong</dt><dd>${esc(agent.risk)}</dd></div>
      <div><dt>Proof scope</dt><dd>domain key where shown; not a legal identity</dd></div>
    </dl>
    <h4>Declared capabilities</h4>
    <ul class="detail-list capabilities">${agent.capabilities.map(x => `<li>${esc(x)}</li>`).join("")}</ul>
    <h4>Evidence on file</h4>
    <ul class="detail-list evidence">${agent.evidence.map(x => `<li>${esc(x)}</li>`).join("")}</ul>
    <p class="sheet-foot">Sample record. Check the source yourself: <a href="https://harbor-booking-agent.vercel.app/agent-manifest.json">Harbor manifest</a> · <a href="./agent-manifest.json">registry manifest</a></p>`;
}

function renderAudit() {
  $("#audit-count").textContent = `${state.audit.length} ${state.audit.length === 1 ? "entry" : "entries"}`;
  $("#audit-list").innerHTML = state.audit.length
    ? state.audit.map(entry => `<li><code>${esc(entry.id)}</code> <strong>${esc(entry.decision)}</strong> · ${esc(entry.agent)}<br>${esc(entry.reason)}<br><small>${esc(entry.type)} · ${esc(entry.at)}</small></li>`).join("")
    : `<li class="empty">No trust decision recorded in this session yet.</li>`;
}

function setVerdict(decision, reason) {
  const line = document.querySelector(".latest-line");
  if (line) line.hidden = false;
  const el = $("#latest-verdict");
  el.textContent = decision;
  document.querySelector(".panel-decision")?.setAttribute("data-verdict", decision.toLowerCase());
  el.className = "verdict" + (decision.toLowerCase().includes("refuse") ? " refuse" : /confirm|waiting|nod/.test(decision.toLowerCase()) ? " confirm" : "");
  $("#latest-reason").textContent = reason;
}

let confirmQueue = Promise.resolve();
function confirmAction(request) {
  const run = () => confirmActionNow(request);
  const result = confirmQueue.then(run, run);
  confirmQueue = result.then(() => {}, () => {});
  return result;
}
function confirmActionNow({ action, args, description }) {
  return new Promise(resolve => {
    const dialog = $("#confirm-dialog");
    const mount = $("#confirm-dialog-body");
    const actionLabel = String(action || "this action").replaceAll("_", " ");
    // Build the confirmation only after a real action is requested. The
    // initial DOM carries an empty hidden dialog, so text extraction can
    // never show a generic confirmation before a trigger; close empties it.
    const form = document.createElement("form"); form.method = "dialog";
    const label = document.createElement("p"); label.className = "panel-label"; label.textContent = "Confirmation required";
    const title = document.createElement("h2"); title.id = "confirm-title"; title.textContent = `Run action: ${actionLabel}?`;
    const body = document.createElement("p"); body.id = "confirm-body";
    body.textContent = ["contact_peer", "contact_redirect", "contact_mcp"].includes(action)
      ? description
      : `${description} This changes the sample registry state in this browser session.`;
    const argsBox = document.createElement("pre"); argsBox.id = "confirm-args"; argsBox.textContent = JSON.stringify(args, null, 2);
    const actions = document.createElement("div"); actions.className = "dialog-actions";
    const noBtn = document.createElement("button"); noBtn.value = "no"; noBtn.className = "button"; noBtn.id = "confirm-no"; noBtn.autofocus = true; noBtn.textContent = "No, do not run it";
    const yesBtn = document.createElement("button"); yesBtn.value = "yes"; yesBtn.className = "button primary"; yesBtn.id = "confirm-yes"; yesBtn.textContent = "Yes, run it";
    actions.append(noBtn, yesBtn); form.append(label, title, body, argsBox, actions); mount.replaceChildren(form);
    dialog.returnValue = "";
    // Tapjack guard: Yes stays locked briefly after the dialog appears
    // (it can land under a tapping finger); No is immediate + autofocus.
    const yesLabel = yesBtn.textContent;
    yesBtn.disabled = true; yesBtn.textContent = "Read first…";
    setTimeout(() => { if (dialog.open) { yesBtn.disabled = false; yesBtn.textContent = yesLabel; } }, 900);
    const onClose = () => {
      dialog.removeEventListener("close", onClose);
      const answer = dialog.returnValue === "yes";
      mount.replaceChildren();
      dialog.hidden = true;
      resolve(answer);
    };
    dialog.addEventListener("close", onClose);
    dialog.hidden = false;
    try { dialog.showModal(); noBtn.focus(); }
    catch { mount.replaceChildren(); dialog.hidden = true; resolve(false); }
  });
}


initChat({ $, messagesEl, statusEl, keyStatusEl, state, badgeLabel, setVerdict, renderRegistry, renderAudit, confirmAction, withTimeout, withBusy,
  getGate: () => gate,
  getNetwork: () => network,
  getNetworkManifest: () => networkManifest,
  setNetwork: (n, m) => { network = n; networkManifest = m; } });

let gate = createGateState();
let gateManifest = SITE_B_MANIFEST_V1;
let gateRequest = null;
const CAP = "read tour availability";
const gateBtn = id => document.querySelector(id);
function showStateNotice(message, kind = "info", reveal = false) {
  const el = gateBtn("#state-notice"); if (!el) return;
  el.hidden = !message; el.dataset.kind = kind; el.textContent = message || "";
  if (message && reveal) requestAnimationFrame(() => el.scrollIntoView({ block: "center", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" }));
}
let lastReceipt = null;
let lastAvailability = null;
let tripArgs = { date: "2026-12-25", guests: 2 };
let tripMode = null;
let tripManifest = null;
let gateLive = false; // true when Site B manifest was fetched cross-origin
let lastFetchIssue = null; // { path, message } for the latest failed Site B fetch
async function fetchSiteB(path, fallback) {
  gateLive = false;
  try {
    const res = await fetchWithTimeout(`${SITE_B_ORIGIN}/${path}`, { headers: { accept: "application/json" } });
    if (!res.ok) throw new Error(`HTTP ${res.status} from Site B`);
    gateLive = true;
    lastFetchIssue = null;
    const data = await res.json();
    if (path.includes("manifest")) verifyPublisherBadge(data, true);
    return data;
  } catch (error) {
    lastFetchIssue = { path, message: error.message };
    if (path.includes("manifest") && fallback) verifyPublisherBadge(fallback, false);
    return fallback;
  }
}
function fetchIssueText(path) {
  return lastFetchIssue?.path === path ? " Harbor could not be reached, so a bundled sample copy is shown and nothing was sent. Try again when the connection is back." : "";
}

let publisherProofResult = null;
function publisherBadgeInfo(manifest, live, proof = publisherProofResult) {
  const publisher = manifest?.publisher || "Unknown publisher";
  let host = SITE_B_ORIGIN;
  try { host = new URL(manifest?.origin || SITE_B_ORIGIN).host; } catch { /* keep origin */ }
  const identity = {
    claim: `${publisher} — sample claim, not independently verified`,
    domain: live ? `${host} (manifest fetched from this domain)` : `${host} (expected domain; bundled fallback, not fetched)`,
    key: proof?.ok ? `${proof.keyFingerprint.slice(0, 16)}… (pinned publisher key)` : "No verified publisher key",
    keyTitle: proof?.ok ? proof.keyFingerprint : "",
    scope: "Domain key only. Not a verified legal person, company, or user identity."
  };
  if (manifest?.origin && manifest.origin !== SITE_B_ORIGIN) {
    return {
      state: "offline",
      label: "Clone claim · not the pinned domain",
      note: `This manifest claims ${publisher} from ${host}, which is not the pinned provider domain. A copied name proves nothing; the gate denies it. Sample names are never legal or user identity.`,
      consent: `${publisher} — claim from ${host}, not the pinned domain; gate will deny`,
      identity: { ...identity, domain: `${host} (not the pinned provider domain)`, key: "No verified publisher key for this domain" }
    };
  }
  if (proof?.ok && manifest?.origin === SITE_B_ORIGIN) {
    return {
      state: "signed",
      label: "Domain-bound · static signed manifest",
      note: `Verified in your browser${live ? "" : " on the bundled fallback copy"}: the static signed manifest for ${host} matches the pinned publisher key ${proof.keyFingerprint.slice(0, 16)}…. Sample publisher — real-world identity is not verified; the proof binds the claim to that domain key.`,
      consent: `${publisher} — its signed published request matches the pinned site key (${host}, key ${proof.keyFingerprint.slice(0, 16)}…); sample publisher, legal identity not verified`,
      identity
    };
  }
  if (manifest?.proof || manifest?.identity?.domainBound) {
    return {
      state: "domain",
      label: "Domain-bound claim · proof not verified",
      note: `Site B claims a domain-bound publisher key, but the proof did not verify${proof?.why ? `: ${proof.why}` : " yet"}. The gate will deny the call.`,
      consent: `${publisher} — domain-bound claim, proof NOT verified; the gate will deny`,
      identity: { ...identity, key: proof?.why ? "Proof did not verify" : "Proof not verified yet" }
    };
  }
  if (live && manifest?.origin === SITE_B_ORIGIN) {
    return {
      state: "domain",
      label: "Domain-bound manifest · unsigned",
      note: `Manifest fetched cross-origin from ${host} and its origin field matches, so the claim is bound to that domain. It carries no static signature, so identity beyond the domain is not verified and the gate will deny.`,
      consent: `${publisher} — domain-bound manifest from ${host}, unsigned; identity beyond the domain not verified`,
      identity: { ...identity, key: "Unsigned manifest — no publisher key proof" }
    };
  }
  return {
    state: "offline",
    label: "Offline fallback · publisher unchecked",
    note: `Site B could not be fetched${lastFetchIssue ? ` (${lastFetchIssue.message})` : ""}, so a bundled fallback manifest is in use. Its claim is shown as unchecked, and availability fails closed if Site B stays unreachable.`,
    consent: `${publisher} — offline fallback, publisher unchecked`,
    identity
  };
}
function renderPublisherBadge(manifest, live, proof = publisherProofResult) {
  const info = publisherBadgeInfo(manifest, live, proof);
  for (const id of ["#publisher-badge", "#gate-publisher-badge"]) {
    const el = gateBtn(id);
    if (el) { el.textContent = info.label; el.dataset.state = info.state; }
  }
  const note = gateBtn("#publisher-badge-note");
  if (note) note.textContent = info.note;
  document.querySelectorAll("[data-publisher]").forEach(el => {
    const value = info.identity?.[el.dataset.publisher];
    if (value) el.textContent = value;
    if (el.dataset.publisher === "key" && info.identity?.keyTitle) el.title = `Full key fingerprint: ${info.identity.keyTitle}`;
    else if (el.dataset.publisher === "key") el.removeAttribute("title");
  });
  const hero = gateBtn("#hero-publisher-badge");
  if (hero) hero.textContent = `publisher: ${info.label.toLowerCase()}`;
  const pub = gateBtn("#gate-publisher");
  if (pub && manifest?.publisher) pub.textContent = manifest.publisher;
  const agentId = gateBtn("#gate-agent-id");
  if (agentId && manifest?.agentId) agentId.textContent = manifest.agentId;
  return info;
}
function resetPublisherIdentity() {
  publisherProofResult = null;
  lastFetchIssue = null;
  gateLive = false;
  for (const id of ["#publisher-badge", "#gate-publisher-badge"]) {
    const el = gateBtn(id);
    if (el) { el.textContent = "Identity not checked yet"; el.dataset.state = "unchecked"; }
  }
  const note = gateBtn("#publisher-badge-note");
  if (note) note.textContent = "Checked from Site B's manifest on your first request — no partner contact before that click.";
  const hero = gateBtn("#hero-publisher-badge");
  if (hero) hero.textContent = "publisher badge is read from Site B's manifest when you make the first request";
  const initial = { claim: "Not read yet", domain: "harbor-booking-agent.vercel.app (expected)", key: "Not checked yet", scope: "Domain key only. Not a verified legal person, company, or user identity." };
  document.querySelectorAll("[data-publisher]").forEach(el => { el.textContent = initial[el.dataset.publisher] || el.textContent; el.removeAttribute("title"); });
}
async function verifyPublisherBadge(manifest, live) {
  if (!manifest) return null;
  if (manifest.origin !== SITE_B_ORIGIN) { publisherProofResult = null; renderPublisherBadge(manifest, live, null); return null; }
  publisherProofResult = await verifySignedManifest(manifest, SITE_B_PUBLISHER_PIN, {
    expectedOrigin: SITE_B_ORIGIN,
    expectedFingerprint: SITE_B_PUBLISHER_PIN.keyFingerprint
  });
  renderPublisherBadge(manifest, live, publisherProofResult);
  return publisherProofResult;
}
function formatInstant(value) {
  const time = Date.parse(value || "");
  if (Number.isNaN(time)) return value ? String(value) : "—";
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" }).format(time) + " UTC";
}
function formatAge(issuedAt, checkedAt = Date.now()) {
  const issued = Date.parse(issuedAt || "");
  if (Number.isNaN(issued)) return "unknown — issued time missing or invalid";
  const seconds = Math.max(0, Math.round((checkedAt - issued) / 1000));
  if (seconds < 90) return `${seconds}s`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 90) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours}h ${minutes % 60}m`;
  return `${Math.floor(hours / 24)}d ${hours % 24}h`;
}
function renderRevocationFreshness({ list = null, status, stateName = "fetched", checkedAt = Date.now(), scope = "both" }) {
  const issuerHost = (() => { try { return new URL(list?.issuer || "").host || "—"; } catch { return list?.issuer || "—"; } })();
  const fields = {
    status: `${status} Checked ${formatInstant(new Date(checkedAt).toISOString())}.`,
    sequence: Number.isInteger(list?.sequence) ? `#${list.sequence}` : "— (missing or invalid)",
    issued: list ? formatInstant(list.issuedAt) : "— (list unavailable)",
    expires: list ? formatInstant(list.expiresAt) : "— (list unavailable)",
    age: list ? formatAge(list.issuedAt, checkedAt) : "unknown — list unavailable",
    issuer: list ? issuerHost : "— (list unavailable)",
    entries: Array.isArray(list?.revoked) ? String(list.revoked.length) : "—"
  };
  const selector = "#revocation-freshness";
  for (const panel of document.querySelectorAll(selector)) {
    panel.hidden = false;
    panel.dataset.state = stateName;
    panel.querySelectorAll("[data-rev]").forEach(el => { el.textContent = fields[el.dataset.rev] ?? "—"; });
  }
}
function hideRevocationFreshness() {
  document.querySelectorAll("#revocation-freshness").forEach(panel => {
    panel.hidden = true;
    panel.dataset.state = "unchecked";
  });
}
let pendingRetry = null;
function setRetry(run, label = "Retry the same approved check") {
  pendingRetry = run;
  for (const id of ["#gate-retry", "#shop-retry"]) {
    const button = gateBtn(id);
    if (button) { button.hidden = !run; button.textContent = label; }
  }
}
async function runPendingRetry(button) {
  if (!pendingRetry) return;
  const run = pendingRetry;
  setRetry(null);
  await withBusy(button, gateBtn("#shop-result"), run);
}
gateBtn("#gate-retry")?.addEventListener("click", event => runPendingRetry(event.currentTarget));
gateBtn("#shop-retry")?.addEventListener("click", event => runPendingRetry(event.currentTarget));
function setMap(stateName, caption) {
  const map = gateBtn("#agent-map");
  map.dataset.state = stateName;
  if (caption) gateBtn("#map-caption").textContent = caption;
  const status = gateBtn("#map-status");
  if (status) status.textContent = {idle:"○ Latch shut",requested:"◐ Waiting for your approval",approved:"✓ Approved for this exact order",allowed:"✓ Latch open",denied:"✕ Latch stayed shut — nothing sent",unknown:"? Outcome unknown — not retried"}[stateName] || status.textContent;
  const flow=document.querySelector("#flow-live"); if(flow) flow.dataset.state=stateName;
}
const guidedDone=new Set();
function markGuide(step){
  guidedDone.add(step);
  document.querySelectorAll("[data-guide]").forEach(li=>{const done=guidedDone.has(li.dataset.guide);li.dataset.done=String(done);const b=li.querySelector("button");if(done){b.disabled=true;b.textContent="✓ Done";}});
  const next={allow:"receipt",receipt:"over",over:"tamper"}[step];
  if(next && !guidedDone.has(next)){const b=document.querySelector(`[data-guide-action="${next}"]`);if(b){b.disabled=false;b.textContent=next==="receipt"?"See receipt":next==="over"?"Start step 3":"Start step 4";}}
  const score=document.querySelector("#guided-score"); if(score) score.textContent=`${guidedDone.size} of 4 done`;
  const sum=document.querySelector("#guided-summary");
  if(sum) sum.textContent=guidedDone.size===4?"✓ Guided check complete: allowed once, receipt saved, over-limit refused, changed order blocked. Simulation only.":`${guidedDone.size} of 4 done. Next step is highlighted below.`;
  if (typeof saveUiSnapshot === "function" && typeof shopArgs !== "undefined" && shopArgs) saveUiSnapshot(lastUiPhase || "consent");
}
function friendlyNetworkError(error){
  if (!navigator.onLine) return "You are offline. Reconnect, then try the same step again.";
  const m=String(error?.message||error||"");
  // Plain messages written for visitors pass through; technical detail
  // (schema fields, HTTP codes, proof internals) never reaches the page.
  if(/^Blocked before sending:/i.test(m)) return m;
  if(/custom item/i.test(m)) return "That custom item name or price is outside the sample bounds. Check the name, price, and quantity, then review again.";
  if(/failed to fetch|network|timeout|timed out|HTTP|unavailable|could not be reached/i.test(m))
    return "The sample shop could not be reached. Check the connection, then try the same step again.";
  return "The exact order could not be prepared safely, so it was stopped before anything was sent. Try the same step again.";
}
document.querySelectorAll("[data-guide-action]").forEach(btn=>btn.addEventListener("click",()=>{
  const a=btn.dataset.guideAction;
  if(a==="allow"){document.querySelector('.preset[data-item="oats"]')?.click();}
  if(a==="receipt"){markGuide("receipt");document.querySelector("#shop-result")?.scrollIntoView({behavior:matchMedia("(prefers-reduced-motion: reduce)").matches?"auto":"smooth"});}
  if(a==="over"){document.querySelector('.preset-over')?.click();}
  if(a==="tamper"){const c=document.querySelector("#shop-cheat");if(c)c.click();else document.querySelector("#guided-summary").textContent="Step 4 needs the approved sample order from step 1 first.";}
}));
// Guided 15-second demo: the proposal and attack simulations are
// scripted, but approval is never scripted. The visitor must click the
// real Approve once button; changed/copycat attacks run locally and the
// shop/Harbor is not contacted for them.
let liveDemoStep = 0;
let liveDemoObserver = null;
function setLiveDemo(step, status, nextLabel = "") {
  liveDemoStep = step;
  const pill = gateBtn("#live-demo-pill");
  if (pill) { pill.dataset.step = String(step); pill.textContent = `${step}/4 · ${["", "Proposal · latch shut", "Receipt · your yes", "Price raise blocked", "Copycat rejected"][step]}`; }
  const el = gateBtn("#live-demo-status");
  if (el) el.textContent = status;
  const next = gateBtn("#live-demo-next");
  if (next) { next.hidden = !nextLabel; next.textContent = nextLabel; next.disabled = false; }
}
gateBtn("#live-demo-start")?.addEventListener("click", () => {
  document.dispatchEvent(new CustomEvent("nodlatch:set-role", { detail: "buyer" }));
  setLiveDemo(1, "Step 1/4 — Agent proposes 2 oats for $9.00 under your $10.00 limit. Latch shut. When the exact consent card appears, you click Approve once yourself; this demo never approves for you.");
  document.querySelector('.preset[data-item="oats"]')?.click();
  liveDemoObserver?.disconnect();
  const result = gateBtn("#shop-result");
  liveDemoObserver = new MutationObserver(() => {
    if (liveDemoStep === 1 && result?.dataset.state === "allowed") {
      setLiveDemo(2, "Step 2/4 — Your exact yes opened the latch once. Signed Receipt is directly below the gate with the ECDSA P-256 Verified badge.",
        "Run price-raise attack simulation");
      liveDemoObserver.disconnect();
    } else if (liveDemoStep === 1 && result?.dataset.state === "denied") {
      setLiveDemo(1, "Demo paused — you denied, so nothing was sent. That is the latch working. Run the demo again and click Approve once only if you want the receipt step.");
      liveDemoObserver.disconnect();
    }
  });
  if (result) liveDemoObserver.observe(result, { attributes: true, attributeFilter: ["data-state"] });
});
gateBtn("#live-demo-next")?.addEventListener("click", async event => {
  const next = event.currentTarget;
  next.disabled = true;
  if (liveDemoStep === 2) {
    gateBtn("#shop-cheat")?.click();
    await new Promise(resolve => setTimeout(resolve, 350));
    const blocked = /Blocked/.test(gateBtn("#shop-cheat-result")?.textContent || "");
    setLiveDemo(3, blocked
      ? "Step 3/4 — Price-raise simulation blocked locally: the agent tried to add one more after your yes, the exact approval did not match, and the shop was not contacted."
      : "Step 3/4 — Price-raise simulation did not prove blocking in this state. Do not trust this build until it is checked.",
      "Run copycat simulation");
  } else if (liveDemoStep === 3) {
    // Local copycat simulation only: same Harbor name, wrong origin and
    // no valid domain-bound proof. No copycat site is contacted.
    const checked = await verifySignedManifest(SYBIL_MANIFEST, { keyFingerprint: SITE_B_PUBLISHER_PIN.keyFingerprint },
      { expectedOrigin: SITE_B_ORIGIN });
    setMap("denied", "Copycat simulation rejected. The latch stayed shut and nothing was sent.");
    setReceiptBadge("blocked", "✕ Copycat rejected · pin/proof mismatch");
    setLiveDemo(4, checked.ok
      ? "Step 4/4 — Copycat simulation unexpectedly verified. Do not trust this build."
      : `Step 4/4 — Copycat simulation rejected locally (${checked.why}). Same name is not proof; origin, site-key pin and signed stop-list checks fail closed. Demo complete, simulation only.`);
  }
});

function consentRows(request) {
  const info = publisherBadgeInfo(gateManifest, gateLive);
  const when = request.args?.date ? `${request.args.date} · ${request.args.guests} guest${request.args.guests === 1 ? "" : "s"}` : "the exact details below";
  return {
    plain: [
      ["Question", "Which tours are free?"],
      ["When", when],
      ["Who answers", "Harbor Booking"],
      ["Sends", "A plain read request to Harbor Booking. Your date and guests are not sent."],
      ["Never included", "charging a card, reading your profile, or booking anything"],
      ["Your yes lasts", "once, or 45 seconds if you choose that option"]
    ],
    technical: [
      ["Action", request.capability],
      ["Provider origin", request.to.origin],
      ["Sample publisher claim", info.identity.claim],
      ["Publisher proof", info.consent],
      ["Identity limit", info.identity.scope],
      ["Request check code", `v${request.manifestVersion} · SHA-256 ${request.digest.slice(0, 16)}…`],
      ["Exact arguments", JSON.stringify(request.args)],
      ["Limits", `max ${request.limits.maxAmount} ${request.limits.currency} · ${request.limits.maxCalls} calls / ${request.limits.windowSeconds}s`],
      ["Not allowed", request.authorization_details[0].denied.join(", ") || "—"],
      ["Stop-list check", "The signed list is checked again before Harbor answers. A stale, changed, or unreachable list stops the question."]
    ]
  };
}
function renderConsentRows(el, request) {
  const rows = consentRows(request);
  const render = list => list.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join("");
  el.innerHTML = `<dl>${render(rows.plain)}</dl><details class="consent-tech"><summary>More details · optional</summary><dl>${render(rows.technical)}</dl></details>`;
}
function showConsent(request) {
  const card = gateBtn("#consent-card"); card.hidden = false;
  gateBtn("#consent-title").textContent = `Allow your agent to ${request.capability}?`;
  renderConsentRows(gateBtn("#consent-details"), request);
}
const activityText = new Map();
function describeEntry(e) {
  const order = shopArgs ? `${shopArgs.quantity} × ${shopArgs.item}, ${money(shopArgs.totalCents)}` : "the request";
  if (e.decision === "requested") return ["Asked", `Your agent asked for ${order}`];
  if (e.decision === "approved") return ["Approved", `You approved ${order}`];
  if (e.decision === "allowed") return ["Done", "Confirmed, receipt signed"];
  if (e.decision === "unknown") return ["Unknown", "Write timed out; not retried"];
  if (e.decision === "revoked") return ["Stopped", "Harbor was put on the stop list"];
  if (/visitor denied/i.test(e.reason)) return ["Denied", "You said no. Nothing was sent"];
  if (/exceeds your limit/i.test(e.reason)) return ["Blocked", "Over your limit"];
  if (/no live approval|drift/i.test(e.reason)) return ["Blocked", "Not what you approved"];
  return ["Blocked", e.reason.split(":")[0]];
}
function renderActivity() {
  const list = document.querySelector("#activity");
  if (!list || !gate.log.length) return;
  list.innerHTML = [...gate.log].reverse().slice(0, 4).map(e => {
    const key = e.id + e.hash;
    if (!activityText.has(key)) activityText.set(key, describeEntry(e));
    const [label, text] = activityText.get(key);
    return `<li data-kind="${esc(e.decision)}"><strong>${esc(label)}</strong><span>${esc(text)}</span></li>`;
  }).join("");
}
function gateRender(status, receipt) {
  renderActivity();
  if (status) gateBtn("#gate-status").textContent = status;
  const body = gateBtn("#gate-receipt-body");
  if (receipt) {
    lastReceipt = receipt;
    body.hidden = false; body.textContent = JSON.stringify(receipt, null, 2);
    gateBtn("#receipt-stamp").hidden = false;
    for (const id of ["#gate-verify","#gate-tamper-receipt","#gate-download","#gate-download-redacted","#gate-verify-chain","#gate-replay","#gate-checkpoint","#gate-print"]) gateBtn(id).disabled = false;
    gateBtn("#gate-proof-status").textContent = `Receipt ${receipt.id} signed. Key fingerprint ${receipt.proof.keyFingerprint.slice(0, 16)}… — verify it, tamper a copy, or download the JSON and check it anywhere.`;
  }
  const rec=gateBtn("#record-rows"); if(rec) rec.innerHTML = gate.log.length? gate.log.map((e,i)=>`<tr><td>${i+1}</td><td><strong>${esc(e.decision)}</strong></td><td>${esc(e.reason)}</td><td><code>${esc(e.hash.slice(0,16))}…</code></td></tr>`).join("") : `<tr><td colspan="4">No decision yet. Run the check above — the first record appears here.</td></tr>`;
  
  gateBtn("#gate-log").innerHTML = gate.log.map(e => `<li><code>${esc(e.id)}</code> <strong>${esc(e.decision)}</strong> · ${esc(e.reason)}<br><span class="chain-hash">hash ${esc(e.hash.slice(0, 16))}… ← prev ${esc(e.prevHash.slice(0, 16))}…</span></li>`).join("");
  gateBtn("#gate-version").textContent = "v" + gateManifest.version;
  
  
  document.querySelector("#agent-map")?.dispatchEvent(new Event("gate-log"));
  manifestDigest(gateManifest).then(d => {
    gateBtn("#gate-digest").textContent = d.slice(0, 16) + "…";
    const status = gateBtn("#gate-digest-status");
    if (status) {
      status.dataset.state = gateLive ? "verified" : lastFetchIssue ? "offline" : "ready";
      status.textContent = gateLive
        ? "✓ Verified · live sync active — live Harbor published request code."
        : lastFetchIssue
          ? "◇ Offline snapshot — Harbor live code unavailable; verified snapshot remains shown."
          : "● Ready · verified snapshot · live code verified after you start Harbor.";
    }
  }).catch(() => {
    const status = gateBtn("#gate-digest-status");
    if (status) { status.dataset.state = "offline"; status.textContent = "◇ Offline snapshot — Harbor request code could not be refreshed; verified snapshot remains shown."; }
  });
}
async function gateCall(manifest, label, options = {}) {
  const finish = result => { options.onResult?.(result); return result; };
  if (manifest?.origin && manifest.origin !== SITE_B_ORIGIN) renderPublisherBadge(manifest, gateLive, null);
  let revocationList;
  try {
    revocationList = await fetchRevocationList(REVOCATION_LIST_URL, (url, init) => fetchWithTimeout(url, init), confirmAction);
  } catch (error) {
    renderRevocationFreshness({
      scope: options.onResult ? "both" : "gate",
      status: "Could not check it safely. Harbor was not contacted and your approval was not used. Try the same check again.",
      stateName: "unavailable"
    });
    setRetry(() => gateCall(manifest, label, options));
    setMap("denied", "Refused. The signed stop list could not be checked, so nothing was sent.");
    gateRender(`${label}: REFUSED. The signed block list could not be checked safely. Your approval was not used; you can try the same check again.`);
    return finish({ ok: false, decision: "denied", reason: "The signed block list could not be checked safely, so nothing was sent. Your approval was not used." });
  }
  renderRevocationFreshness({
    scope: options.onResult ? "both" : "gate",
    list: revocationList,
    status: "Fetched. Nodlatch is checking its signature and freshness before Harbor may answer.",
    stateName: "fetched"
  });
  const provider = manifest.origin === SITE_B_ORIGIN ? async () => {
    const avail = await fetchSiteB("availability.json", null);
    if (!avail?.result) throw new Error(`Site B availability unavailable${lastFetchIssue ? ` (${lastFetchIssue.message})` : ""}`);
    lastAvailability = avail;
    return `${avail.result} — executed cross-origin from ${SITE_B_ORIGIN}/availability.json`;
  } : undefined;
  const result = await executeThroughGate(gate, manifest, CAP, provider, { revocationList, effect: "read" });
  const reason = result.reason || "";
  if (result.ok) {
    renderRevocationFreshness({ scope: options.onResult ? "both" : "gate", list: revocationList, status: `Checked — stop list #${revocationList.sequence} is current and Harbor is not on it.`, stateName: "verified" });
    setRetry(null);
  } else if (/^Revocation freshness denied|^Shared revocation list revokes/.test(reason)) {
    renderRevocationFreshness({ scope: options.onResult ? "both" : "gate", list: revocationList, status: `Stopped — ${reason}`, stateName: "rejected" });
    setRetry(null);
  } else if (/^Provider call failed/.test(reason)) {
    renderRevocationFreshness({ scope: options.onResult ? "both" : "gate", list: revocationList, status: `Stop list #${revocationList.sequence} checked. Harbor then could not be reached, so no receipt was issued and your approval was not used.`, stateName: "verified" });
    setRetry(() => gateCall(manifest, label, options));
  } else if (/^(Argument|Amount|Frequency) /.test(reason)) {
    renderRevocationFreshness({ scope: options.onResult ? "both" : "gate", list: revocationList, status: `Stop list #${revocationList.sequence} checked. A later limit stopped the question.`, stateName: "verified" });
    setRetry(null);
  } else {
    renderRevocationFreshness({ scope: options.onResult ? "both" : "gate", list: revocationList, status: "Fetched, but an earlier check stopped this question, so the stop-list check did not finish. The details below are what was fetched.", stateName: "fetched" });
    setRetry(null);
  }
  if (result.ok) {
    setVerdict("Allowed", `Harbor answered. Receipt ${result.receipt.id} records the exact question you allowed.`);
    setMap("allowed", "Allowed. Harbor answered and a signed receipt was issued.");
    gateRender(`${label}: ALLOWED. ${result.receipt.result}. Download the signed receipt to verify it against this session key.`, result.receipt);
    gateBtn("#gate-tamper").disabled = false;
    gateBtn("#gate-sybil").disabled = false;
    gateBtn("#gate-revoke").disabled = false;
  } else {
    setVerdict("Refused", result.reason);
    setMap("denied", "Refused. The latch stayed shut and nothing was sent.");
    gateRender(`${label}: REFUSED. ${result.reason}`);
  }
  gateBtn("#gate-execute").disabled = !gate.approval;
  return finish(result);
}
gateBtn("#gate-request").addEventListener("click", async event => {
  await withBusy(event.currentTarget, gateBtn("#gate-receipt"), async () => {
    try {
      gateManifest = await fetchSiteB("agent-manifest.json", SITE_B_MANIFEST_V1);
      tripArgs = { date: new Date(Date.now() + 864e5).toISOString().slice(0, 10), guests: 2 };
      const proof = await verifyPublisherBadge(gateManifest, gateLive);
      gateRequest = await requestCapability(gate, gateManifest, CAP, tripArgs, 0, { publisherProof: proof });
      showConsent(gateRequest);
      setVerdict("Waiting for your nod", "Nothing has been sent. Allow this exact question, or deny it and nothing happens.");
      setMap("requested", "Your agent is asking. Nothing is sent until you allow this exact question.");
      gateRender(`Your agent wants to ask Harbor Booking one exact question (${gateLive ? "Harbor’s published request was fetched from its own site" : "using the bundled fallback copy"}, code ${gateRequest.digest.slice(0, 16)}…).${fetchIssueText("agent-manifest.json")} Nothing is sent until you allow it.`);
      // Tapjack/clickjack guard: approve stays locked briefly after
      // consent appears on every pointer type; deny is immediate.
      const approveBtns = [gateBtn("#gate-approve"), gateBtn("#gate-approve-once")];
      const approveLabels = approveBtns.map(b => b.textContent);
      approveBtns.forEach(b => { b.disabled = true; b.textContent = "Read first…"; });
      setTimeout(() => { if (!gateBtn("#consent-card").hidden) approveBtns.forEach((b, i) => { b.disabled = false; b.textContent = approveLabels[i]; }); }, 900);
      gateBtn("#consent-title").focus({ preventScroll: true });
    } catch (error) {
      setMap("denied", "Refused. The exact question could not be prepared, so nothing was sent.");
      gateRender("The question could not be prepared safely. Nothing was sent; try step 1 again.");
    }
  });
});
let gateExpiryTimer = null;
function startGateExpiryVisual() {
  clearInterval(gateExpiryTimer);
  const visual = gateBtn("#gate-expiry-visual"), progress = gateBtn("#gate-expiry-progress"), label = gateBtn("#gate-expiry-label");
  if (!gate.approval?.expiresAt) { if (visual) visual.hidden = true; return; }
  const ends = gate.approval.expiresAt, grant = gate.approval.grant;
  visual.hidden = false;
  const tick = () => {
    const left = Math.max(0, Math.ceil((ends - Date.now()) / 1000));
    progress.value = left;
    label.textContent = left ? `No rush · ${left} second window · if it closes, approve again` : "Approval closed · approve again";
    visual.dataset.warning = expiryWarning(left);
    if (!left) {
      clearInterval(gateExpiryTimer);
      if (gate.approval?.grant === grant) gate.approval = null;
      gateBtn("#gate-execute").disabled = true;
      gateBtn("#gate-approve").disabled = false;
      gateBtn("#gate-approve-once").disabled = false;
      gateBtn("#consent-title").textContent = "Approval expired — approve again";
      setMap("requested", "Approval expired. Nothing was sent. Approve again to continue.");
      gateRender("Approval expired after 45 seconds. Nothing was sent. Approve again before sending the exact question.");
    }
  };
  tick(); gateExpiryTimer = setInterval(tick, 250);
}
async function approveGate(mode) {
  await approveExact(gate, gateRequest, mode);
  gateBtn("#consent-title").textContent = mode === "once" ? "Approved once — only this exact question" : "Approved for 45 seconds — same exact question";
  setMap("approved", "Approved. The next question must match this one exactly.");
  const approvalExpiry = gate.approval?.expiresAt ? new Date(gate.approval.expiresAt).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"}) : "in 45 seconds";
  gateRender(`Approved (${mode === "once" ? "once" : "45 seconds"}). Approval expires at ${approvalExpiry}; after that it cannot be used and you must approve again. Every retry is checked against this exact approval first.`);
  gateBtn("#gate-execute").disabled = false;
  startGateExpiryVisual();
}
gateBtn("#gate-approve").addEventListener("click", event => withBusy(event.currentTarget, gateBtn("#consent-card"), () => approveGate("capability")));
gateBtn("#gate-approve-once").addEventListener("click", event => withBusy(event.currentTarget, gateBtn("#consent-card"), () => approveGate("once")));
gateBtn("#gate-deny").addEventListener("click", async () => {
  await recordDecision(gate, "denied", "Visitor denied the exact question. Nothing was sent.");
  gate.approval = null;
  gateBtn("#gate-approve").disabled = true; gateBtn("#gate-approve-once").disabled = true; gateBtn("#gate-execute").disabled = true;
  setMap("denied", "You said no, so Harbor was not contacted.");
  setVerdict("Refused", "You denied the exact question. Harbor was not contacted.");
  gateRender("You said no. No approval exists, so nothing can be sent.");
  const status = gateBtn("#gate-status"); status.tabIndex = -1; status.focus({ preventScroll: true });
});
gateBtn("#gate-execute").addEventListener("click", async event => {
  await withBusy(event.currentTarget, gateBtn("#gate-receipt"), () => gateCall(gateManifest, "Step 3 cross-site call"));
  gateBtn("#gate-execute").disabled = !gate.approval;
});
gateBtn("#gate-tamper").addEventListener("click", async event => {
  await withBusy(event.currentTarget, gateBtn("#gate-receipt"), async () => {
    gateManifest = await fetchSiteB("agent-manifest-v2.json", SITE_B_MANIFEST_V2);
    await gateCall(gateManifest, "Step 4 after silent manifest change");
  });
});
gateBtn("#gate-sybil").addEventListener("click", async event => {
  await withBusy(event.currentTarget, gateBtn("#gate-receipt"), async () => {
    const sybil = await fetchSiteB("sybil-manifest.json", SYBIL_MANIFEST);
    await gateCall(sybil, "Step 5 sybil clone");
  });
});
gateBtn("#gate-revoke").addEventListener("click", async event => {
  await withBusy(event.currentTarget, gateBtn("#gate-receipt"), async () => {
    await revokeNow(gate, SITE_B_ORIGIN);
    await gateCall(SITE_B_MANIFEST_V1, "Step 6 after revocation");
  });
});
gateBtn("#gate-reset").addEventListener("click", () => {
  clearInterval(gateExpiryTimer); gateBtn("#gate-expiry-visual").hidden = true;
  gate = createGateState(); gateManifest = SITE_B_MANIFEST_V1; gateRequest = null; lastReceipt = null; lastCheckpoint = null;
  for (const id of ["#gate-approve","#gate-approve-once","#gate-execute","#gate-tamper","#gate-sybil","#gate-revoke","#gate-verify","#gate-tamper-receipt","#gate-download","#gate-download-redacted","#gate-verify-chain","#gate-replay","#gate-checkpoint","#gate-truncate"]) gateBtn(id).disabled = true;
  gateBtn("#gate-receipt-body").hidden = true;
  gateBtn("#receipt-stamp").hidden = true;
  setRetry(null);
  hideRevocationFreshness();
  resetPublisherIdentity();
  setVerdict("Latch shut", "Nothing is approved yet. Pick your groceries above to see the exact order.");
  setMap("idle", "Nothing is sent before your exact yes.");
  resetShopUI();
  gateRender("Started again. Nothing is approved, so nothing can be sent.");
});

const SHOP_ORIGIN = "https://nodlatch-shop.vercel.app";
const SHOP_CAP = "place a sample grocery order";
let shopManifest = null;
let shopTrust = null;
let shopRevocation = null;
let shopRequest = null;
let shopArgs = null;
let approvedShopArgs = null;
let shopProof = null; // proof code returned by shop, kept for reconcile
const money = cents => `$${(cents / 100).toFixed(2)}`;
function updateLiveReceipt(state, title, body) {
  const icon = state === "allowed" ? "✓ " : state === "unknown" ? "? " : "✕ ";
  setShopResult(state, icon + title, body);
}
function revealReceiptOnMobile() {
  if (matchMedia("(max-width:900px)").matches) gateBtn("#shop-result")?.scrollIntoView({ block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
}
let liveCatalog = null; // {items:Map, generatedAt, fetchedAt} from shop server
let catalogCategory = "All";
async function fetchLiveCatalog() {
  const res = await fetchWithTimeout(`${SHOP_ORIGIN}/api/catalog`, { headers: { accept: "application/json" }, cache: "no-store" });
  if (!res.ok) throw new Error(`catalog HTTP ${res.status}`);
  const data = await res.json();
  if (!Array.isArray(data.items) || !data.items.length) throw new Error("catalog empty");
  liveCatalog = { items: new Map(data.items.map(i => [i.name, i])), generatedAt: data.generatedAt, fetchedAt: Date.now(), priceVersion: typeof data.priceVersion === "string" ? data.priceVersion : null };
  // Server is price source of truth: sync the select + grid to live prices.
  for (const opt of gateBtn("#shop-item").options) { const live = liveCatalog.items.get(opt.value); if (live) { opt.dataset.price = live.priceCents; opt.dataset.category = live.category; } }
  renderCatalogGrid(); updateShopTotal();
  const el = gateBtn("#catalog-live");
  if (el) el.textContent = `Live prices from the sample shop server · fetched ${new Date(liveCatalog.fetchedAt).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"})} · server time ${new Date(data.generatedAt).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"})}. Consent uses the latest server price.`;
  return liveCatalog;
}
function renderCatalogGrid() {
  const grid = gateBtn("#catalog-grid"); if (!grid) return;
  const q = (gateBtn("#catalog-search")?.value || "").trim().toLowerCase();
  const selected = gateBtn("#shop-item")?.value;
  const customOn = gateBtn("#custom-enabled")?.checked;
  const opts = [...gateBtn("#shop-item").options].filter(o =>
    (catalogCategory === "All" || o.dataset.category === catalogCategory) &&
    (!q || o.value.includes(q) || (o.dataset.category || "").toLowerCase().includes(q)));
  grid.innerHTML = opts.map(o => `<button type="button" class="catalog-item${!customOn && o.value === selected ? " is-selected" : ""}" data-item="${esc(o.value)}" aria-pressed="${!customOn && o.value === selected}"><strong>${esc(o.textContent)}</strong><span>${esc(o.dataset.category || "")} · ${money(Number(o.dataset.price))}</span></button>`).join("");
  gateBtn("#catalog-empty").hidden = opts.length > 0;
  for (const btn of grid.querySelectorAll(".catalog-item")) btn.addEventListener("click", () => {
    gateBtn("#custom-enabled").checked = false; gateBtn("#custom-fields").hidden = true;
    gateBtn("#custom-enabled").checked = false; gateBtn("#custom-fields").hidden = true;
  gateBtn("#shop-item").value = btn.dataset.item;
    gateBtn("#shop-item").dispatchEvent(new Event("change"));
    renderCatalogGrid();
  });
}
function readShopArgs() {
  const quantity = Math.max(1, Math.min(5, Number(gateBtn("#shop-qty")?.value || 2)));
  const customLimit = Math.round(Number(gateBtn("#custom-limit")?.value || 0) * 100);
  const limitCents = gateBtn("#custom-enabled")?.checked && customLimit >= 100 && customLimit <= 2500
    ? customLimit : Number(gateBtn("#shop-limit")?.value || 1000);
  if (gateBtn("#custom-enabled")?.checked) {
    const item = (gateBtn("#custom-name")?.value || "").trim().toLowerCase().replace(/[^a-z ]/g, "").replace(/\s+/g, " ").slice(0, 31) || "custom item";
    const unitPriceCents = Math.max(1, Math.min(2500, Math.round(Number(gateBtn("#custom-price")?.value || 0) * 100) || 1));
    return { item, quantity, unitPriceCents, custom: 1, totalCents: unitPriceCents * quantity, limitCents };
  }
  const itemEl = gateBtn("#shop-item");
  const item = itemEl?.value || "oats";
  const priceCents = liveCatalog?.items.get(item)?.priceCents ?? Number(itemEl?.selectedOptions?.[0]?.dataset.price || 450);
  return { item, quantity, unitPriceCents: priceCents, custom: 0, totalCents: priceCents * quantity, limitCents };
}
function updateShopTotal() {
  const a = readShopArgs();
  const el = gateBtn("#shop-total");
  if (!el) return;
  const over = a.totalCents > a.limitCents;
  const diff = Math.abs(a.limitCents - a.totalCents);
  gateBtn("#summary-total").textContent = money(a.totalCents);
  gateBtn("#summary-left-label").textContent = over ? "Over limit by" : "Room left";
  gateBtn("#summary-left").textContent = money(diff);
  gateBtn("#summary-limit").textContent = over ? `Limit ${money(a.limitCents)} · will be refused` : `Limit ${money(a.limitCents)}`;
  el.classList.toggle("over", over);
  const ps = gateBtn("#permission-sentence");
  if (ps) ps.textContent = over
    ? `Over limit. Nodlatch will refuse; nothing is sent.`
    : `One yes: ${a.quantity} × ${a.item}${a.custom ? " (your custom price, not a realtime shop price)" : ""}. Nothing else.`;
}
for (const id of ["#shop-item", "#shop-qty", "#shop-limit", "#custom-name", "#custom-price", "#custom-limit"]) gateBtn(id)?.addEventListener("change", () => {
  updateShopTotal();
  if (!shopRequest) return;
  gate.approval = null;
  setRetry(null);
  resetShopUI();
  setVerdict("Latch shut", "You changed the order, so the earlier request was cancelled. Nothing was sent.");
  setMap("idle", "Order changed. Review the new exact order before anything is sent.");
});
updateShopTotal();
renderCatalogGrid();
gateBtn("#catalog-details")?.addEventListener("toggle", e => { if (e.target.open) fetchLiveCatalog().catch(() => { const el = gateBtn("#catalog-live"); if (el) el.textContent = "Live prices could not be fetched. Review will retry before consent; nothing is sent on stale prices."; }); });
gateBtn("#catalog-refresh")?.addEventListener("click", () => fetchLiveCatalog().catch(() => { const el = gateBtn("#catalog-live"); if (el) el.textContent = "Refresh failed. Prices shown may be stale; review retries before consent."; }));
gateBtn("#catalog-search")?.addEventListener("input", renderCatalogGrid);
for (const chip of document.querySelectorAll(".catalog-chips .chip")) chip.addEventListener("click", () => {
  catalogCategory = chip.dataset.category;
  for (const c of document.querySelectorAll(".catalog-chips .chip")) c.classList.toggle("is-active", c === chip);
  renderCatalogGrid();
});
gateBtn("#custom-enabled")?.addEventListener("change", e => { gateBtn("#custom-fields").hidden = !e.target.checked; renderCatalogGrid(); updateShopTotal(); });
for (const btn of document.querySelectorAll(".preset")) btn.addEventListener("click", () => {
  if (gateBtn("#shop-request")?.disabled) return;
  gateBtn("#shop-item").value = btn.dataset.item;
  gateBtn("#shop-qty").value = btn.dataset.qty;
  gateBtn("#shop-limit").value = btn.dataset.limit;
  updateShopTotal();
  gateBtn("#shop-form").requestSubmit();
});
function setShopResult(stateName, title, body) {
  gateBtn("#shop-result").dataset.state = stateName;
  gateBtn("#shop-result-title").textContent = title;
  gateBtn("#shop-result-body").textContent = body;
}
function setReceiptBadge(stateName, text) {
  const badge = gateBtn("#receipt-badge");
  if (badge) { badge.dataset.state = stateName; badge.textContent = text; }
}
function resetShopUI() {
  setReceiptBadge("waiting", "◇ Receipt appears after your yes");
  shopManifest = null; shopTrust = null; shopRevocation = null; shopRequest = null; shopArgs = null;
  gateBtn("#shop-consent").hidden = true;
  document.querySelector(".decision-empty").hidden = false;
  gateBtn("#order-list").hidden = true;
  gateBtn("#order-list").innerHTML = "";
  gateBtn("#shop-cheat").hidden = true;
  gateBtn("#shop-cheat-result").textContent = "";
  gateBtn("#shop-receipt-line").hidden = true;
  gateBtn("#shop-actions").hidden = true;
  gateBtn("#receipt-feedback").hidden = true;
  const latestLine = document.querySelector(".latest-line"); if (latestLine) latestLine.hidden = true;
  pausedShopRequest=false; gateBtn("#shop-resume").hidden=true;
  setShopResult("idle", "○ Receipt", "Your signed proof appears here after you approve or deny.");
}

let sharedDeviceMode = new URLSearchParams(location.search).get("shared") === "1";
// Shared-origin host (e.g. *.github.io): every project under the same
// user site shares one origin, so localStorage/BroadcastChannel here are
// readable by other projects on that origin. Decision pattern and the
// standing rule therefore stay in page memory only on such hosts.
const sharedOriginHost = /(^|\.)github\.io$/i.test(location.hostname);
const localStore = safeStorage(window.localStorage);
const sessionStore = safeStorage(window.sessionStorage);
if (sharedDeviceMode || sharedOriginHost) { localStore.removeItem("nodlatch-pattern-v1"); localStore.removeItem("nodlatch-rule-v1"); sessionStore.removeItem("nodlatch-decisions"); if (sharedDeviceMode) { sessionStore.removeItem(UI_SNAPSHOT_KEY); sessionStore.removeItem("nodlatch-snapshot-extend-v1"); } }
const storedPattern = sharedOriginHost ? { value: [], corrupt: false } : parseStoredJson(localStore.getItem("nodlatch-pattern-v1") || sessionStore.getItem("nodlatch-decisions") || "[]", []);
const decisionHistory = sharedDeviceMode ? [] : (Array.isArray(storedPattern.value) ? storedPattern.value : []);
let pausedShopRequest = false;
let lastUiPhase = null;
let shopReference = null;
let serverClockOffset = 0;
let serverClockCheckedAt = 0;
let snapshotExtendOptIn = !sharedDeviceMode && sessionStore.getItem("nodlatch-snapshot-extend-v1") === "1";
let sharedClearTimer = null;
const reconcileStore = sharedDeviceMode ? null : (sharedOriginHost ? sessionStore : localStore);
let reconcileLedger = parseReconcileLedger(reconcileStore?.getItem(RECONCILE_LEDGER_KEY) || "[]");
const consumedReferences = new Set(reconcileLedger
  .filter(r => ["consumed", "unknown", "confirmed", "placed", "blocked-not-sent"].includes(r.status))
  .map(r => r.reference));
const tabId = makeReference();
let stateChannel = null;
try { stateChannel = "BroadcastChannel" in window ? new BroadcastChannel(`nodlatch-state-v1:${location.pathname}`) : null; } catch { stateChannel = null; }
function broadcastState(kind, detail = {}) {
  const message = { kind, tabId, at: Date.now(), ...detail };
  try { stateChannel?.postMessage(message); } catch { /* storage event remains the fallback */ }
  // Storage-event fallback carries only kind + reference token, never the
  // reference, order, approval, or receipt. Shared hosts stay memory-only.
  if (!sharedDeviceMode && !sharedOriginHost) {
    try { localStore.setItem("nodlatch-sync-v1", JSON.stringify(message)); } catch { /* BroadcastChannel may still work */ }
  }
}
function recordReconcile(status, reference = shopReference) {
  if (!validReference(reference)) return null;
  reconcileLedger = upsertReconcileRecord(reconcileLedger, { reference, status });
  if (["consumed", "unknown", "confirmed", "placed", "blocked-not-sent"].includes(status))
    consumedReferences.add(reference);
  try { reconcileStore?.setItem(RECONCILE_LEDGER_KEY, JSON.stringify(reconcileLedger)); } catch { /* page memory + broadcast still apply */ }
  broadcastState("reconcile", { status, referenceToken: referenceSyncToken(reference) });
  return reconcileRecordFor(reconcileLedger, reference);
}
function storageFallbackNotice() {
  const reason = localStore.fallbackReason || sessionStore.fallbackReason;
  if (storedPattern.corrupt) showStateNotice("Saved local pattern was damaged, so Nodlatch ignored it and started with a clean pattern. Nothing was approved or sent.", "storage");
  else if (reason) {
    showStateNotice(`${storageHealthLabel(reason)} Export a file, copy the code, or copy the move link now under Move or recover this context, before closing this tab. Nothing was approved or sent.`, "storage", true);
    stateTools.openStateTools("storage-failed", "#state-send");
  }
}
function saveDecisionHistory(){ if(sharedDeviceMode || sharedOriginHost){ localStore.removeItem("nodlatch-pattern-v1"); sessionStore.removeItem("nodlatch-decisions"); } else if(decisionHistory.length) localStore.setItem("nodlatch-pattern-v1", JSON.stringify(decisionHistory.slice(-30))); else localStore.removeItem("nodlatch-pattern-v1"); renderDecisionHistory(); broadcastState("pattern"); }
function saveUiSnapshot(phase, result = null) {
  lastUiPhase = phase;
  if (sharedDeviceMode || !shopArgs) return;
  const snapshot = makeUiSnapshot({ phase, args: shopArgs, guided: [...guidedDone], receipt: lastReceipt, result, reference: shopReference, ttlMs: snapshotExtendOptIn ? UI_SNAPSHOT_EXTENDED_TTL_MS : undefined });
  if (snapshot) sessionStore.setItem(UI_SNAPSHOT_KEY, JSON.stringify(snapshot));
}
function clearUiSnapshot() { lastUiPhase = null; sessionStore.removeItem(UI_SNAPSHOT_KEY); }
function setSnapshotExtendOptIn(on) { snapshotExtendOptIn = !!on && !sharedDeviceMode; if (snapshotExtendOptIn) sessionStore.setItem("nodlatch-snapshot-extend-v1", "1"); else sessionStore.removeItem("nodlatch-snapshot-extend-v1"); if (lastUiPhase && shopArgs) saveUiSnapshot(lastUiPhase); return snapshotExtendOptIn; }
function renderPatternSummary(){ const el=gateBtn("#pattern-summary"); if(!el) return; const c=k=>decisionHistory.filter(e=>e.kind===k).length; const last=[...decisionHistory].reverse().find(e=>e.kind==="Approved"); el.textContent=sharedOriginHost?`Shared-origin host: decision pattern stays in page memory only (${decisionHistory.length} this visit), because other projects on this origin could read browser storage.`:sharedDeviceMode?`Shared-device mode on: ${decisionHistory.length} decision${decisionHistory.length===1?"":"s"} in page memory only. Nothing is saved to local pattern storage.`:decisionHistory.length?`Only in this browser: ${c("Approved")} approved · ${c("Denied")+c("Refused")} stopped · ${decisionHistory.filter(e=>/Changed|Reduced|Decide/.test(e.kind)).length} changed or paused${last?` · last yes ${last.quantity} × ${last.item} ${money(last.totalCents)}`:""}. Reset any time.`:"Stored only in this browser. No pattern yet. Reset any time in the standing-rule panel."; }
function renderDecisionHistory(){
  const list=gateBtn("#decision-history-list"); if(!list) return;
  renderPatternSummary(); list.innerHTML=decisionHistory.length?decisionHistory.slice().reverse().map(e=>`<li><strong>${esc(e.kind)}</strong><span>${esc(e.order)} · ${esc(e.total)}</span><small>${esc(e.at)}${e.note?` · ${esc(e.note)}`:""}</small></li>`).join(""):"<li>No decision yet.</li>";
}
function addDecision(kind,args,note=""){
  if(!args) return;
  decisionHistory.push({kind,order:`${args.quantity} × ${args.item} at Corner Shop`,total:money(args.totalCents),item:args.item,quantity:args.quantity,totalCents:args.totalCents,limitCents:args.limitCents,at:new Date().toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"}),day:new Date().toISOString().slice(0,10),note});
  saveDecisionHistory();
}
function standingRule(){
  if(sharedDeviceMode || sharedOriginHost) return null;
  const enabled=gateBtn("#rule-enabled")?.checked;
  if(!enabled) return null;
  const saved=parseStoredJson(localStore.getItem("nodlatch-rule-v1")||"null",null).value;
  if(saved?.expiresAt && Date.now()>saved.expiresAt){ gateBtn("#rule-enabled").checked=false; localStore.removeItem("nodlatch-rule-v1"); return null; }
  return {category:gateBtn("#rule-category").value,shop:gateBtn("#rule-shop").value,dailyCapCents:Number(gateBtn("#rule-daily-cap").value),expiryDays:Number(gateBtn("#rule-expiry").value),expiresAt:saved?.expiresAt||0};
}
function restoreStandingRule(){ const sharedToggle=gateBtn("#shared-device-mode"); if(sharedToggle) sharedToggle.checked=sharedDeviceMode; gateBtn("#rule-enabled").disabled=sharedDeviceMode || sharedOriginHost; if(sharedDeviceMode || sharedOriginHost){ localStore.removeItem("nodlatch-rule-v1"); gateBtn("#rule-enabled").checked=false; return; } const parsed=parseStoredJson(localStore.getItem("nodlatch-rule-v1")||"null",null); const r=parsed.value; if(parsed.corrupt){ localStore.removeItem("nodlatch-rule-v1"); showStateNotice("Saved standing rule was damaged, so it was ignored. Every order gets the full review.", "storage"); return; } if(!r||Date.now()>r.expiresAt){localStore.removeItem("nodlatch-rule-v1");gateBtn("#rule-enabled").checked=false;return;} gateBtn("#rule-enabled").checked=true; gateBtn("#rule-category").value=r.category; gateBtn("#rule-shop").value=r.shop; gateBtn("#rule-daily-cap").value=String(r.dailyCapCents); gateBtn("#rule-expiry").value=String(r.expiryDays); }
function approvedTodayCents(){ const today=new Date().toISOString().slice(0,10); return decisionHistory.filter(e=>e.kind==="Approved"&&(!e.day||e.day===today)).reduce((sum,e)=>sum+(e.totalCents||0),0); }
function updateRuleStatus(){
  const rule=standingRule(); const el=gateBtn("#rule-status"); if(!el) return;
  el.textContent=sharedOriginHost?"Shared-origin host: standing rule disabled and no local decision pattern is saved, because other projects on this origin could read browser storage. Every order gets the full review.":sharedDeviceMode?"Shared-device mode on: standing rule disabled and no local decision pattern is saved. Every order gets the full review.":rule?`On: ${rule.category}, ${rule.shop}, daily cap ${money(rule.dailyCapCents)} (${money(approvedTodayCents())} approved today in this browser), expires in ${rule.expiryDays} day${rule.expiryDays===1?"":"s"}. Familiar repeats are shorter to review. Nothing auto-approves.`:"Off. Every order gets the full review.";
}
for(const id of ["#rule-enabled","#rule-category","#rule-shop","#rule-daily-cap","#rule-expiry"]) gateBtn(id)?.addEventListener("change",()=>{
  if(sharedDeviceMode || sharedOriginHost){ gateBtn("#rule-enabled").checked=false; try{localStore.removeItem("nodlatch-rule-v1");}catch{} updateRuleStatus(); return; }
  if(gateBtn("#rule-enabled").checked){ const days=Number(gateBtn("#rule-expiry").value); localStore.setItem("nodlatch-rule-v1",JSON.stringify({category:gateBtn("#rule-category").value,shop:gateBtn("#rule-shop").value,dailyCapCents:Number(gateBtn("#rule-daily-cap").value),expiryDays:days,expiresAt:Date.now()+days*86400000})); }
  else localStore.removeItem("nodlatch-rule-v1");
  updateRuleStatus(); broadcastState("rule");
});
function resetLocalPattern(){ decisionHistory.length=0; clearUiSnapshot(); try{localStore.removeItem("nodlatch-pattern-v1"); localStore.removeItem("nodlatch-rule-v1"); sessionStore.removeItem("nodlatch-decisions");}catch{} gateBtn("#rule-enabled").checked=false; saveDecisionHistory(); updateRuleStatus(); const msg="Local pattern reset. Decision pattern and standing rule cleared from this browser; signed stop-list memory kept for rollback protection. Every order gets the full review."; gateBtn("#rule-status").textContent=msg; const ps=gateBtn("#pattern-summary"); if(ps) ps.textContent=msg; }
gateBtn("#pattern-reset")?.addEventListener("click",resetLocalPattern);
gateBtn("#pattern-reset-2")?.addEventListener("click",resetLocalPattern);
gateBtn("#shared-device-mode")?.addEventListener("change",event=>{
  sharedDeviceMode=event.currentTarget.checked;
  const status=gateBtn("#shared-device-status");
  if(sharedDeviceMode){
    decisionHistory.length=0;
    gate.approval=null; setRetry(null); clearUiSnapshot(); setSnapshotExtendOptIn(false); pausedShopRequest=false; gateBtn("#shop-resume").hidden=true;
    try{localStore.removeItem("nodlatch-pattern-v1");localStore.removeItem("nodlatch-rule-v1");sessionStore.removeItem("nodlatch-decisions");sessionStore.removeItem(UI_SNAPSHOT_KEY);}catch{}
    gateBtn("#rule-enabled").checked=false; gateBtn("#rule-enabled").disabled=true;
    saveDecisionHistory(); updateRuleStatus(); armSharedAutoClear();
    if(status) status.textContent="Shared-device mode on. Auto-clears after 5 minutes idle, or end it now in Move or recover this context. Saved decision pattern, standing rule and refresh snapshot were cleared, and any open approval was cancelled. New decisions stay in page memory only; signed stop-list memory stays for rollback protection.";
  }else{
    gateBtn("#rule-enabled").disabled=false;
    saveDecisionHistory(); updateRuleStatus(); armSharedAutoClear();
    if(status) status.textContent="Shared-device mode off. Future decisions and an enabled standing rule may be saved in this browser again.";
  }
});
function materialWarnings(a){
  const warnings=[],diffs=[]; const last=[...decisionHistory].reverse().find(e=>e.kind==="Approved");
  const familiar=!!last&&last.item===a.item&&last.quantity===a.quantity&&last.totalCents===a.totalCents&&last.limitCents===a.limitCents;
  if(a.totalCents>a.limitCents) warnings.push(`Over your limit by ${money(a.totalCents-a.limitCents)}.`);
  else if(!familiar&&a.totalCents>=a.limitCents*.9) warnings.push(`Close to your limit: only ${money(a.limitCents-a.totalCents)} room left.`);
  if(!last) warnings.push("First approved order in this browser, so review the full details.");
  else {
    if(last.item!==a.item) diffs.push(["Item",last.item,a.item]);
    if(last.quantity!==a.quantity) diffs.push(["Quantity",last.quantity,a.quantity]);
    if(last.totalCents!==a.totalCents) diffs.push(["Total",money(last.totalCents),money(a.totalCents)]);
    if(last.limitCents!==a.limitCents) diffs.push(["Your limit",money(last.limitCents),money(a.limitCents)]);
  }
  const rule=standingRule();
  if(rule && approvedTodayCents()+a.totalCents>rule.dailyCapCents) warnings.push(`This would pass your standing-rule daily cap of ${money(rule.dailyCapCents)}.`);
  return {warnings,diffs,last,familiar};
}
function showShopConsent(request) {
  const a = request.args;
  const over = a.totalCents > a.limitCents;
  const plain = [
    ["Order", `${a.quantity} × ${a.item} to Corner Shop (sample)`],
    ["Sent / never sent", `Item, total and limit only · never card, address or subscription`],
    ["Price source", a.custom ? `Your custom price ${money(a.unitPriceCents)} each — not a realtime shop price, not in the signed catalog` : `Live shop server price ${money(a.unitPriceCents)} each${liveCatalog ? ` · fetched ${new Date(liveCatalog.fetchedAt).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"})}` : ""}. If it changes after your yes, the order is blocked.`],
    ["One yes", "This order once · closes in 2 minutes"],
    ["Reference", `${shopReference || "shown before sending"} · same reference if the outcome is ever unknown, so it is never sent twice`]
  ];
  const technical = [
    ["Action", request.capability],
    ["Shop website", request.to.origin],
    ["Sample shop claim", "Corner Shop — legal identity not verified"],
    ["Request check code", `v${request.manifestVersion} · SHA-256 ${request.digest.slice(0, 16)}…`],
    ["Exact order data", JSON.stringify(a)],
    ["Not allowed", request.authorization_details[0].denied.join(", ") || "—"]
  ];
  const render = list => list.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd${over && (k === "Total" || k === "Your limit") ? ' class="over"' : ""}>${esc(v)}</dd></div>`).join("");
  const review=materialWarnings(a); const rule=standingRule(); const compact=!!rule&&review.familiar&&!review.warnings.length&&!review.diffs.length;
  const risk=compact?`<p class="risk-line familiar">◐ Same as your last yes. Still approve this exact order once.</p>`:`<p class="risk-line changed">! ${review.diffs.length?"Changed from your last yes. Check the difference.":"New order. Review carefully."}</p>`;
  const warnings=review.warnings.length?`<ul class="material-warnings">${review.warnings.map(w=>`<li>${esc(w)}</li>`).join("")}</ul>`:"";
  const diff=review.diffs.length?`<div class="material-diff" role="table" aria-label="What changed"><p><strong>What changed</strong><span>Last yes → this order</span></p>${review.diffs.map(([k,oldV,newV])=>`<div role="row"><span>${esc(k)}</span><del>${esc(oldV)}</del><b aria-hidden="true">→</b><strong>${esc(newV)}</strong></div>`).join("")}</div>`:"";
  gateBtn("#shop-consent-details").innerHTML = `${risk}${diff}${warnings}<p class="consent-sentence">Approve <strong>${esc(a.quantity)} × ${esc(a.item)}</strong> for <strong>${money(a.totalCents)}</strong> at Corner Shop, once, under your <strong>${money(a.limitCents)}</strong> limit?</p><p class="sent-line"><span aria-label="Sent">✓</span> item · quantity · total · limit &nbsp; <span aria-label="Never sent">✕</span> card · address · subscription</p><details class="consent-tech"><summary>Technical details · optional</summary><dl>${render(plain)}</dl><dl>${render(technical)}</dl></details>`;
  gateBtn("#shop-reduce-qty").disabled=a.quantity<=1;
  gateBtn("#shop-consent-title").innerHTML = `<span class="sr-only">Allow this exact sample order?</span><span class="amount">${money(a.totalCents)}</span><span class="what">${esc(a.quantity)} × ${esc(a.item)} at Corner Shop (sample)</span>`;
  const approveBtn=gateBtn("#shop-approve-once"); approveBtn.textContent = `✓ Approve ${money(a.totalCents)}`;
  { approveBtn.disabled=true; approveBtn.textContent="Read first…"; setTimeout(()=>{ if(!gateBtn("#shop-consent").hidden){ approveBtn.disabled=false; approveBtn.textContent=`✓ Approve ${money(a.totalCents)}`; } },900); }
  gateBtn("#shop-consent").hidden = false;
  document.querySelector(".decision-empty").hidden = true;
  const expiresAt = new Date(Date.now() + 2 * 60 * 1000);
  gateBtn("#shop-consent-note").textContent = `Take your time. This exact request closes at ${expiresAt.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"})} (2 minutes). After that, approval expires and nothing is sent; approve again by reviewing the exact order. No rush.`;
  startCountdown();
  saveUiSnapshot("consent");
  if (matchMedia("(max-width:860px)").matches) setTimeout(() => gateBtn("#shop-consent").scrollIntoView({ block: "start" }), 0);
  gateBtn("#shop-consent-title").focus({ preventScroll: true });
}
let shopTimer = null;
let shopConsentEndsAt = 0;
function startCountdown() {
  clearInterval(shopTimer);
  let line = document.querySelector("#shop-countdown");
  if (!line) {
    line = document.createElement("p"); line.className = "countdown"; line.id = "shop-countdown"; line.setAttribute("aria-hidden","true");
    gateBtn("#shop-consent-note").after(line);
  }
  const ends = Date.now() + serverClockOffset + 2 * 60 * 1000;
  shopConsentEndsAt = ends;
  const tick = () => {
    if (gateBtn("#shop-consent").hidden) { clearInterval(shopTimer); return; }
    const left = Math.max(0, Math.round((ends - (Date.now() + serverClockOffset)) / 1000));
    const progress=gateBtn("#shop-expiry-progress"), label=gateBtn("#shop-expiry-label");
    if(progress) progress.value=left;
    const visual=gateBtn(".expiry-visual"); if(visual) visual.dataset.warning=expiryWarning(left);
    // Countdown uses shop server time; label stays calm, no pressure.
    if(label) label.textContent=left?`No rush · ${Math.floor(left/60)}:${String(left%60).padStart(2,"0")} window · if it closes, review again`:"Approval closed · review and approve again";
    line.textContent = "";
    if (!left) {
      clearInterval(shopTimer); gate.approval = null; clearUiSnapshot(); resetShopUI();
      showStateNotice("The exact request closed after 2 minutes. Nothing was sent. Review the order again when ready.", "expiry");
      setVerdict("Latch shut", "The request timed out. Nothing was sent.");
      setMap("idle", "The request timed out. Nothing was sent.");
      gateBtn("#shop-request")?.focus();
    }
  };
  tick(); shopTimer = setInterval(tick, 1000);
}
function renderShopResult(result) {
  if (result.ok) { gateBtn("#shop-cheat").hidden = false; gateBtn("#shop-cheat-result").textContent = ""; }
  gateBtn("#shop-actions").hidden = false;
  if (result.ok) {
    const a = shopArgs;
    setShopResult("allowed", "✓ Approved and confirmed",
      "Sample order only. Nothing is delivered or charged.");
    const list = gateBtn("#order-list");
    list.innerHTML = `<li><strong>${esc(a.quantity)} × ${esc(a.item)}</strong><span>${money(a.totalCents)} · limit ${money(a.limitCents)}</span></li>`;
    list.hidden = false;
    const line = gateBtn("#shop-receipt-line");
    line.innerHTML = `Receipt saved for this visit · <details class="receipt-code"><summary>Receipt number</summary><code>${esc(result.receipt.id)}</code>${shopProof?.proofCode ? ` · shop proof <code>${esc(shopProof.proofCode)}</code> (keep with reference ${esc(shopReference || "")} to reconcile after a shop restart; bound to this signed receipt by <code>${esc(proofReceiptBinding(shopProof.proofCode, result.receipt, a) || "")}</code>)` : ""} · <a href="#more">Check it</a></details>`;
    line.hidden = false;
    gateBtn("#receipt-feedback").hidden=false; gateBtn("#feedback-status").textContent="";
    addDecision("Approved",a,"Receipt saved"); updateRuleStatus(); approvedShopArgs={...a}; markGuide("allow");
    setReceiptBadge("verified", "✓ ECDSA P-256 Verified · signed receipt");
    recordReconcile("confirmed", shopReference);
    saveUiSnapshot("allowed", { title: "✓ Approved and confirmed", body: "Sample order only. Nothing is delivered or charged." });
  } else if (result.decision === "unknown") {
    gateBtn("#order-list").hidden = true;
    setShopResult("unknown", "? Outcome unknown — not retried", result.reason);
    addDecision("Unknown",shopArgs,"Not retried");
    gateBtn("#receipt-feedback").hidden = true; gateBtn("#shop-cheat").hidden = true;
    gateBtn("#shop-receipt-line").hidden = true;
    setRetry(null);
    saveUiSnapshot("unknown", { title: "? Outcome unknown — not retried", body: result.reason });
    setReceiptBadge("blocked", "? Outcome unknown · reconcile by reference");
    recordReconcile("unknown", shopReference);
    showStateNotice(`Outcome unknown. Your approval was used once and will not be retried automatically, even after refresh. ${reconcileGuidance(shopReference)}`, "unknown"); showReconcileWizard();
  } else {
    gateBtn("#order-list").hidden = true;
    gateBtn("#shop-raise-limit").hidden = !/exceeds your limit|over your limit/i.test(result.reason);
    setShopResult("denied", "✕ Refused", result.reason.replace(/total ([0-9.]+) USD exceeds your limit of ([0-9.]+) USD/i,"total $$$1 is over your $$$2 limit"));
    addDecision("Refused",shopArgs,"Nothing sent"); if(/exceeds your limit|over your limit/i.test(result.reason)) markGuide("over");
    gateBtn("#receipt-feedback").hidden = true; gateBtn("#shop-cheat").hidden = true;
    gateBtn("#shop-receipt-line").hidden = true;
    setReceiptBadge("blocked", "✕ Blocked · nothing sent");
    saveUiSnapshot("refused", { title: "✕ Refused — nothing was sent", body: result.reason });
  }
}
gateBtn("#shop-form").addEventListener("submit", async event => {
  event.preventDefault();
  const submit = gateBtn("#shop-request");
  if (submit.disabled) return;
  submit.disabled = true;
  try { await fetchLiveCatalog(); } catch { /* signed-catalog check below still fails closed on mismatch */ }
  shopArgs = readShopArgs(); if (!shopArgs.custom && liveCatalog?.priceVersion) shopArgs = { ...shopArgs, priceVersion: liveCatalog.priceVersion };
  gateBtn("#shop-result").setAttribute("aria-busy", "true");
  setRetry(null);
  gateBtn("#shop-consent").hidden = true;
  setShopResult("requested", "Reading Corner Shop’s published request…",
    "So you can see the exact order first. The shop is not sent your order yet.");
  try {
    const res = await fetchWithTimeout(`${SHOP_ORIGIN}/shop-manifest.json`, { headers: { accept: "application/json" } });
    const skew = clockSkew(res.headers.get("date")); serverClockOffset = serverClockOffsetMs(res.headers.get("date")); serverClockCheckedAt = Date.now();
    if (skew.skewed) showStateNotice(`Your device clock looks ${Math.round(Math.abs(skew.deltaMs) / 60000)} minutes ${skew.deltaMs > 0 ? "ahead" : "behind"}: device ${new Date(skew.deviceMs).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"})}, shop server ${new Date(skew.serverMs).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"})}. Expiry uses the server-checked window and approvals still fail closed. Check device time before approving.`, "clock");
    if (!res.ok) throw new Error(`HTTP ${res.status} from the sample shop`);
    shopManifest = await res.json();
    if (shopManifest.origin !== SHOP_ORIGIN) throw new Error("shop manifest origin does not match the shop site");
    shopTrust = await fetchPublisherTrust(`${SHOP_ORIGIN}/shop-trust.json`, (url, init) => fetchWithTimeout(url, init), confirmAction);
    const proof = await verifySignedManifest(shopManifest, shopTrust, {
      expectedOrigin: SHOP_ORIGIN,
      expectedFingerprint: SHOP_PUBLISHER_PIN.keyFingerprint
    });
    if (!proof.ok) throw new Error(`shop publisher proof failed: ${proof.why}`);
    if (shopArgs.custom) {
      if (!/^[a-z][a-z ]{1,30}$/.test(shopArgs.item) || shopArgs.unitPriceCents * shopArgs.quantity !== shopArgs.totalCents || shopArgs.totalCents > 2500) {
        throw new Error("custom item name or price is outside the sample bounds");
      }
    } else {
      const livePrice = liveCatalog?.items.get(shopArgs.item)?.priceCents;
      const catalogPrice = shopManifest.catalog?.items?.[shopArgs.item];
      const mismatch = catalogMismatchMessage({ item: shopArgs.item, livePriceCents: livePrice, catalogPriceCents: catalogPrice, unitPriceCents: shopArgs.unitPriceCents, quantity: shopArgs.quantity, totalCents: shopArgs.totalCents });
      if (mismatch) throw new Error(mismatch);
    }
    shopRevocation = await fetchRevocationList(`${SHOP_ORIGIN}/shop-revocations.json`, (url, init) => fetchWithTimeout(url, init), confirmAction);
    const revocation = await verifySignedRevocationList(shopRevocation, shopTrust, {
      expectedOrigin: SHOP_ORIGIN,
      expectedFingerprint: SHOP_PUBLISHER_PIN.keyFingerprint,
      minSequence: 1
    });
    if (!revocation.ok) throw new Error(`shop stop list failed: ${revocation.why}`);
    const revoked = checkRevocationList(shopRevocation, shopManifest);
    if (!revoked.ok) throw new Error(revoked.why);
    shopRequest = await requestCapability(gate, shopManifest, SHOP_CAP, shopArgs, shopArgs.totalCents / 100);
    shopReference = makeBoundReference(shopArgs);
    showShopConsent(shopRequest);
    setVerdict("Waiting for your nod", "Nothing has been sent. Allow this exact order, or deny it and nothing happens.");
    setMap("requested", "Your agent is asking. Nothing is ordered until you allow this exact total.");
    gateRender(`Your agent wants to order ${shopArgs.quantity} × ${shopArgs.item} for ${money(shopArgs.totalCents)} under your ${money(shopArgs.limitCents)} limit (published request fetched from the shop site, code ${shopRequest.digest.slice(0, 16)}…). Nothing is sent until you allow it.`);
    setShopResult("requested", "○ Receipt",
      "Your signed proof appears here after you approve or deny.");
  } catch (error) {
    setMap("denied", "Refused. The exact order could not be prepared, so nothing was sent.");
    gateBtn("#receipt-feedback").hidden = true; gateBtn("#shop-cheat").hidden = true; setReceiptBadge("blocked", "✕ Not prepared · shop not contacted"); setShopResult("denied", "✕ Could not prepare this order", friendlyNetworkError(error));
    gateBtn("#shop-actions").hidden = false;
    const policy = retryPolicy({ phase: "prepare", online: navigator.onLine });
    setRetry(() => gateBtn("#shop-form").requestSubmit(), policy.label);
    showStateNotice(policy.reason, navigator.onLine ? "retry" : "offline");
  } finally { submit.disabled = false; gateBtn("#shop-result").removeAttribute("aria-busy"); }
});
gateBtn("#shop-approve-once").addEventListener("click", async event => {
  if (!shopRequest || !shopManifest) return;
  if (!validReference(shopReference)) shopReference = makeReference();
  if (consumedReferences.has(shopReference)) { showStateNotice(`This exact request (${shopReference}) was already used once. It will not be sent again; start a fresh exact review for a new order.`, "unknown"); return; }
  consumedReferences.add(shopReference);
  recordReconcile("consumed", shopReference);
  broadcastState("approval-consumed", { referenceToken: referenceSyncToken(shopReference) });
  await withBusy(event.currentTarget, gateBtn("#shop-result"), async () => {
    await approveExact(gate, shopRequest, "once");
    gateBtn("#shop-consent").hidden = true;
    setMap("approved", "Approved once. The order must match this exact total and limit.");
    setShopResult("requested", "Checking your limit, then asking Corner Shop…",
      "Nodlatch enforces your limit before the order endpoint is contacted.");
    if (!shopArgs.custom) {
      try {
        const before = shopArgs.unitPriceCents;
        await fetchLiveCatalog();
        const nowPrice = liveCatalog?.items.get(shopArgs.item)?.priceCents;
        if (shopArgs.priceVersion && liveCatalog?.priceVersion && liveCatalog.priceVersion !== shopArgs.priceVersion) {
          setVerdict("Blocked", "The shop price list changed after your yes, so nothing was sent. Review the new exact order.");
          setMap("denied", "Price list changed after your yes. Blocked; nothing sent.");
          setShopResult("denied", "✕ Blocked — price list changed after your yes", "The exact prices you approved are no longer current. Nothing was sent. Review the new exact order.");
          addDecision("Refused", shopArgs, "Price list changed after yes");
          gate.approval=null; gateBtn("#shop-consent").hidden=true; gateBtn("#receipt-feedback").hidden=true; gateBtn("#shop-cheat").hidden=true; gateBtn("#shop-actions").hidden=false; setReceiptBadge("blocked", "✕ Blocked · review again"); return;
        }
        if (nowPrice !== before) {
          setVerdict("Blocked", "The shop server price changed after your yes, so nothing was sent. Review the new exact order.");
          setMap("denied", "Price changed after your yes. Blocked; nothing sent.");
          setShopResult("denied", "✕ Blocked — price changed after your yes", `Approved at ${money(before)} each; shop server now says ${Number.isInteger(nowPrice) ? money(nowPrice) : "unavailable"}. Nothing was sent. Review the new exact order.`);
          addDecision("Refused", shopArgs, "Price changed after yes");
          gate.approval=null; gateBtn("#shop-consent").hidden=true; gateBtn("#receipt-feedback").hidden=true; gateBtn("#shop-cheat").hidden=true; gateBtn("#shop-actions").hidden=false; setReceiptBadge("blocked", "✕ Blocked · review again"); return;
        }
      } catch { setShopResult("denied", "✕ Blocked — live price unavailable", "The latest shop server price could not be checked after your yes, so nothing was sent. Review the exact order again."); gate.approval=null; gateBtn("#receipt-feedback").hidden=true; gateBtn("#shop-cheat").hidden=true; gateBtn("#shop-actions").hidden=false; setReceiptBadge("blocked", "✕ Blocked · review again"); return; }
    }
    // TOCTOU: re-fetch the shop manifest at execution time and compare
    // its digest with the exact request the visitor approved. A silent
    // manifest/catalog change between consent and send fails closed.
    try {
      const mRes = await fetchWithTimeout(`${SHOP_ORIGIN}/shop-manifest.json`, { headers: { accept: "application/json" }, cache: "no-store" });
      if (!mRes.ok) throw new Error(`HTTP ${mRes.status}`);
      const freshManifest = await mRes.json();
      const freshDigest = await manifestDigest(freshManifest);
      if (freshManifest.origin !== SHOP_ORIGIN || freshDigest !== shopRequest.digest) {
        setVerdict("Blocked", "Corner Shop's published request changed after your yes, so nothing was sent. Review the new exact order.");
        setMap("denied", "Shop request changed after your yes. Blocked; nothing sent.");
        setShopResult("denied", "✕ Blocked — shop request changed after your yes", "What the shop publishes now is not what you approved. Nothing was sent. Review the new exact order.");
        addDecision("Refused", shopArgs, "Manifest changed after yes");
        gate.approval=null; gateBtn("#shop-consent").hidden=true; gateBtn("#receipt-feedback").hidden=true; gateBtn("#shop-cheat").hidden=true; gateBtn("#shop-actions").hidden=false; setReceiptBadge("blocked", "✕ Blocked · review again"); return;
      }
      shopManifest = freshManifest;
    } catch (error) {
      if (gate.approval === null) return;
      setShopResult("denied", "✕ Blocked — shop request could not be rechecked", "The shop's published request could not be verified again after your yes, so nothing was sent. Review the exact order again.");
      gate.approval=null; gateBtn("#shop-consent").hidden=true; gateBtn("#receipt-feedback").hidden=true; gateBtn("#shop-cheat").hidden=true; gateBtn("#shop-actions").hidden=false; setReceiptBadge("blocked", "✕ Blocked · review again"); return;
    }
    const provider = async () => {
      const res = await fetchWithTimeout(`${SHOP_ORIGIN}/api/shop-order`,
        { method: "POST", headers: { accept: "application/json", "content-type": "application/json" },
          body: JSON.stringify({ item: shopRequest.args.item, quantity: shopRequest.args.quantity, total_cents: shopRequest.args.totalCents, limit_cents: shopRequest.args.limitCents, custom: shopRequest.args.custom || 0, unit_price_cents: shopRequest.args.unitPriceCents, currency: "USD", reference: shopReference, idempotency_key: shopReference, expected_unit_price_cents: shopRequest.args.unitPriceCents, expected_price_version: shopRequest.args.priceVersion || undefined }),
          purpose: "place the exact approved sample order" });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        const rejected = new Error(data?.error === "price_changed"
          ? "The shop price list changed after your yes, so nothing was placed. Review the new exact order."
          : "The sample shop refused this exact order, so nothing was placed. Review the order and try again.");
        if (data?.error === "price_changed") rejected.code = "provider_rejected_nothing_placed";
        throw rejected;
      }
      if (data?.proofCode) { shopProof = { proofCode: data.proofCode, fingerprint: data.fingerprint || null, duplicatePrevented: !!data.duplicatePrevented }; }
      if (!data?.result) throw new Error("sample shop answer missing");
      return `${data.result} — ${shopArgs.quantity} × ${shopArgs.item}, total ${money(shopArgs.totalCents)}, limit ${money(shopArgs.limitCents)}`;
    };
    try{shopRevocation=await fetchRevocationList(`${SHOP_ORIGIN}/shop-revocations.json`,(url,init)=>fetchWithTimeout(url,init),confirmAction);}catch(error){setShopResult("denied","Refused — nothing was sent","The signed block list could not be checked before sending, so nothing was sent. Try the same step again.");return;}
    const result = await executeThroughGate(gate, shopManifest, SHOP_CAP, provider, {
      effect: "write", publisherTrust: shopTrust, requirePublisherProof: true,
      expectedPublisherFingerprint: SHOP_PUBLISHER_PIN.keyFingerprint,
      revocationList: shopRevocation, minRevocationSequence: 2
    });
    if (result.ok) {
      setVerdict("Allowed", `Corner Shop confirmed the sample order. Receipt ${result.receipt.id} records the exact total and limit you allowed.`);
      setMap("allowed", "Allowed. Sample order confirmed and a signed receipt was issued.");
      gateRender(`Sample grocery order: ALLOWED. ${result.receipt.result}. Download the signed receipt to verify it against this session key.`, result.receipt);
    } else if (result.decision === "unknown") {
      setVerdict("Outcome unknown", result.reason);
      setMap("unknown", "Outcome unknown. The approved write timed out and will not be retried automatically.");
      gateRender(`Sample grocery order: UNKNOWN. ${result.reason}`);
      setRetry(null);
    } else {
      setVerdict("Refused", result.reason);
      setMap("denied", "Refused. The latch stayed shut and nothing was sent.");
      gateRender(`Sample grocery order: REFUSED. ${result.reason}`);
    }
    renderShopResult(result);
  });
  revealReceiptOnMobile();
  gateBtn("#shop-result-title").focus({ preventScroll: true });
});
gateBtn("#shop-deny").addEventListener("click", async event => {
  if (event.currentTarget.disabled) return;
  event.currentTarget.disabled = true; gateBtn("#shop-approve-once").disabled = true;
  await recordDecision(gate, "denied", "Visitor denied the exact sample grocery order. Nothing was sent to the shop.");
  gate.approval = null; setRetry(null);
  gateBtn("#shop-consent").hidden = true;
  setMap("denied", "You said no, so Corner Shop was not contacted.");
  setVerdict("Refused", "You denied the exact order. The shop was not contacted.");
  gateRender("You said no. No approval exists, so nothing can be sent.");
  gateBtn("#order-list").hidden = true;
  gateBtn("#shop-receipt-line").hidden = true;
  gateBtn("#receipt-feedback").hidden = true;
  gateBtn("#shop-cheat").hidden = true;
  gateBtn("#shop-raise-limit").hidden = true;
  setReceiptBadge("blocked", "✕ Denied · shop not contacted");
  setShopResult("denied", "✕ Denied",
    "Recorded in this session. Change the item or limit on the left, or start over.");
  addDecision("Denied",shopArgs,"Nothing sent");
  saveUiSnapshot("denied", { title: "✕ Denied", body: "Corner Shop was not contacted." });
  gateBtn("#shop-actions").hidden = false;
  revealReceiptOnMobile();
  gateBtn("#shop-result-title").focus({ preventScroll: true });
});

gateBtn("#shop-change-limit").addEventListener("click",()=>{
  gate.approval=null; gateBtn("#shop-consent").hidden=true; document.querySelector(".decision-empty").hidden=false;
  const details=document.querySelector(".change-order"); if(details) details.open=true;
  gateBtn("#shop-limit").focus(); setMap("idle","Request paused. Change your limit, then review the new exact order.");
  addDecision("Changed limit",shopArgs,"Nothing sent");
});
gateBtn("#shop-reduce-qty").addEventListener("click",()=>{
  const qty=gateBtn("#shop-qty"); if(Number(qty.value)<=1) return;
  qty.value=String(Number(qty.value)-1); updateShopTotal(); addDecision("Reduced quantity",shopArgs,"New exact review");
  gateBtn("#shop-form").requestSubmit();
});
gateBtn("#shop-decide-later").addEventListener("click",()=>{
  pausedShopRequest=true; gateBtn("#shop-consent").hidden=true; document.querySelector(".decision-empty").hidden=false; gateBtn("#shop-resume").hidden=false;
  setMap("requested","Paused. Nothing was sent. Resume when ready."); addDecision("Decide later",shopArgs,"Paused, nothing sent"); saveUiSnapshot("paused"); showStateNotice(`Paused safely. Nothing was sent. Refresh keeps this context in this tab session for 10 minutes, but approval is never restored; use “Review exact order again” when ready. Reference ${shopReference || "pending"}.`, "paused");
});
gateBtn("#shop-resume").addEventListener("click",()=>{
  if(!pausedShopRequest) return;
  pausedShopRequest=false; gateBtn("#shop-resume").hidden=true;
  if(shopRequest) showShopConsent(shopRequest);
  else { showStateNotice("Restored context only. Review the exact order again before any approval.", "restore"); gateBtn("#shop-form").requestSubmit(); }
});
gateBtn("#feedback-right").addEventListener("click",()=>{ gateBtn("#feedback-status").textContent="Saved. Familiar repeats can stay shorter."; addDecision("Yes was right",shopArgs,"Feedback"); });
gateBtn("#feedback-wrong").addEventListener("click",()=>{ gateBtn("#rule-enabled").checked=false; localStore.removeItem("nodlatch-rule-v1"); updateRuleStatus(); gateBtn("#feedback-status").textContent="Saved. Standing rule off; next order gets full review."; addDecision("Yes was not right",shopArgs,"Standing rule off"); });
async function restoreShopManifestForReceipt() {
  try {
    const res = await fetchWithTimeout(`${SHOP_ORIGIN}/shop-manifest.json`, { headers: { accept: "application/json" } });
    if (!res.ok) return;
    const manifest = await res.json();
    if (manifest.origin !== SHOP_ORIGIN) return;
    shopManifest = manifest;
    shopTrust = await fetchPublisherTrust(`${SHOP_ORIGIN}/shop-trust.json`, (url, init) => fetchWithTimeout(url, init), confirmAction);
    gateBtn("#shop-cheat").hidden = false;
  } catch { /* receipt remains verifiable from its JSON */ }
}
function restoreShopArgsToForm(args) {
  const itemEl = gateBtn("#shop-item");
  if ([...itemEl.options].some(o => o.value === args.item) && !args.custom) {
    gateBtn("#custom-enabled").checked = false; gateBtn("#custom-fields").hidden = true; itemEl.value = args.item;
  } else {
    gateBtn("#custom-enabled").checked = true; gateBtn("#custom-fields").hidden = false;
    gateBtn("#custom-name").value = args.item;
    if (args.unitPriceCents) gateBtn("#custom-price").value = (args.unitPriceCents / 100).toFixed(2);
  }
  gateBtn("#shop-qty").value = String(args.quantity);
  const limitEl = gateBtn("#shop-limit");
  if ([...limitEl.options].some(o => Number(o.value) === args.limitCents)) { limitEl.value = String(args.limitCents); gateBtn("#custom-limit").value = ""; }
  else { gateBtn("#custom-enabled").checked = true; gateBtn("#custom-fields").hidden = false; gateBtn("#custom-limit").value = (args.limitCents / 100).toFixed(2); }
  renderCatalogGrid(); updateShopTotal();
}
function restoreUiSnapshot() {
  storageFallbackNotice();
  if (sharedDeviceMode) return;
  const raw = sessionStore.getItem(UI_SNAPSHOT_KEY);
  if (!raw) return;
  const checked = validateUiSnapshot(raw);
  if (!checked.ok) {
    sessionStore.removeItem(UI_SNAPSHOT_KEY);
    if (checked.reason === "corrupt") showStateNotice("Saved refresh context was damaged, so it was ignored. Nothing was approved or sent.", "storage");
    else if (checked.reason === "expired") showStateNotice("Saved refresh context passed its 10 minute limit and was cleared. Nothing was approved or sent; start a fresh exact review.", "expiry");
    return;
  }
  const snap = checked.snapshot;
  shopArgs = { ...snap.args };
  if (validReference(snap.reference)) shopReference = snap.reference;
  restoreShopArgsToForm(snap.args);
  updateShopTotal();
  snap.guided.forEach(step => markGuide(step));
  lastUiPhase = snap.phase;
  if (snap.phase === "consent" || snap.phase === "paused") {
    pausedShopRequest = true;
    gateBtn("#shop-resume").hidden = false;
    gateBtn("#shop-actions").hidden = false;
    gateBtn("#shop-resume").textContent = "Review exact order again";
    setShopResult("requested", "Restored after refresh — fresh review needed", `Exact context restored: ${compactReviewSummary(snap.args, money)}. Approval was not restored and nothing was sent. ${describeSnapshotExpiry(snap)}`);
    setMap("requested", "Restored context. Review the exact order again before approving.");
    showStateNotice(`Refresh recovery restored the order context only. Approval is never restored; tap “Review exact order again” for a fresh exact consent. ${describeSnapshotExpiry(snap)}`, "restore", true);
  } else if (snap.phase === "allowed" && snap.receipt) {
    lastReceipt = snap.receipt;
    approvedShopArgs = { ...snap.args };
    gateBtn("#shop-actions").hidden = false;
    setShopResult("allowed", snap.result?.title || "✓ Approved and confirmed", snap.result?.body || "Sample order only. Nothing is delivered or charged.");
    const list = gateBtn("#order-list");
    list.innerHTML = `<li><strong>${esc(snap.args.quantity)} × ${esc(snap.args.item)}</strong><span>${money(snap.args.totalCents)} · limit ${money(snap.args.limitCents)}</span></li>`;
    list.hidden = false;
    const line = gateBtn("#shop-receipt-line");
    line.innerHTML = `Receipt restored for this tab session · <details class="receipt-code"><summary>Receipt number</summary><code>${esc(snap.receipt.id)}</code> · <a href="#more">Check it</a></details>`;
    line.hidden = false;
    gateRender(`Receipt ${snap.receipt.id} restored from this tab session. Verify it from the signed JSON; no new approval was created.`, snap.receipt);
    setReceiptBadge("verified", "✓ ECDSA P-256 Verified · signed receipt");
    setMap("allowed", "Receipt restored. No new order was sent.");
    showStateNotice(`Receipt restored for this tab session. No approval was restored and no new order was sent. ${describeSnapshotExpiry(snap)}`, "restore", true);
    restoreShopManifestForReceipt();
  } else if (snap.phase === "unknown") {
    gateBtn("#shop-actions").hidden = false;
    setRetry(null);
    setShopResult("unknown", snap.result?.title || "? Outcome unknown — not retried", snap.result?.body || "Your approval was used once. Nodlatch will not send it again automatically.");
    setReceiptBadge("blocked", "? Outcome unknown · reconcile by reference");
    if (validReference(snap.reference)) recordReconcile("unknown", snap.reference);
    setMap("unknown", "Outcome unknown — not retried, even after refresh.");
    showStateNotice(`Outcome unknown restored after refresh. It will not be retried automatically. ${reconcileGuidance(snap.reference)} ${describeSnapshotExpiry(snap)}`, "unknown", true); showReconcileWizard();
  } else {
    gateBtn("#shop-actions").hidden = false;
    setShopResult("denied", snap.result?.title || "✕ Denied", snap.result?.body || "Corner Shop was not contacted.");
    setMap("denied", "Restored decision. Nothing was sent.");
    showStateNotice(`Previous decision restored for this tab session. Nothing was sent. ${describeSnapshotExpiry(snap)}`, "restore", true);
  }
}
function handleCrossTabSync(message) {
  if (!message || message.tabId === tabId) return;
  const kind = message.kind;
  if (kind === "pattern" && !sharedDeviceMode && !sharedOriginHost) {
    const parsed = parseStoredJson(localStore.getItem("nodlatch-pattern-v1") || "[]", []);
    decisionHistory.length = 0;
    if (Array.isArray(parsed.value)) decisionHistory.push(...parsed.value.slice(-30));
    renderDecisionHistory(); updateRuleStatus();
    showStateNotice("Another tab changed your local decision pattern. This tab is now in sync; no approval was created.", "sync");
  } else if (kind === "rule" && !sharedDeviceMode && !sharedOriginHost) {
    restoreStandingRule(); updateRuleStatus();
    showStateNotice("Another tab changed your standing rule. This tab is now in sync; every order still needs your exact yes.", "sync");
  } else if (kind === "stop-list") {
    showStateNotice("Another tab updated signed stop-list memory. The latch stays shut and the next check will use the newest saved version.", "sync");
  } else if (kind === "approval-consumed" || kind === "reconcile") {
    const sameReference = validReference(shopReference) &&
      message.referenceToken === referenceSyncToken(shopReference);
    if (sameReference) {
      consumedReferences.add(shopReference);
      gate.approval = null; clearInterval(shopTimer); clearUiSnapshot();
      gateBtn("#shop-consent").hidden = true;
      setMap("denied", "Another tab already used this exact approval. This tab will not send it again.");
      showStateNotice("Another tab already used this exact approval once. This tab is locked for that reference; reconcile by reference and never resend.", "sync", true);
    } else {
      showStateNotice("Another tab updated an approval/reconcile state. This tab is in sync; no approval was created here.", "sync");
    }
  } else if (kind === "end-shared-session") {
    gate.approval = null; setRetry(null); clearUiSnapshot(); pausedShopRequest = false;
    if (sharedDeviceMode) decisionHistory.length = 0;
    resetShopUI(); renderDecisionHistory(); updateRuleStatus();
    setMap("idle", "Shared session ended in another tab. The latch is shut here too.");
    showStateNotice("Shared session ended in another tab. Approval was cancelled and the latch is shut in this tab too; signed stop-list memory stays.", "sync", true);
  }
}
window.addEventListener("storage", event => {
  if (event.key === "nodlatch-sync-v1" && event.newValue) {
    try { handleCrossTabSync(JSON.parse(event.newValue)); } catch { /* ignore damaged sync note */ }
    return;
  }
  if (sharedDeviceMode || sharedOriginHost) return;
  if (event.key === "nodlatch-pattern-v1") handleCrossTabSync({ kind: "pattern" });
  else if (event.key === "nodlatch-rule-v1") handleCrossTabSync({ kind: "rule" });
  else if (event.key === RECONCILE_LEDGER_KEY) {
    reconcileLedger = parseReconcileLedger(event.newValue || "[]");
    reconcileLedger.forEach(r => {
      if (["consumed", "unknown", "confirmed", "placed", "blocked-not-sent"].includes(r.status))
        consumedReferences.add(r.reference);
    });
    showStateNotice("Another tab updated reconcile status by reference. Unknown outcomes stay non-retryable here too.", "sync");
  }
  else if (event.key && /stop|revocation/i.test(event.key)) handleCrossTabSync({ kind: "stop-list" });
});
if (stateChannel) stateChannel.addEventListener("message", event => handleCrossTabSync(event.data));
window.addEventListener("offline", () => showStateNotice(lastUiPhase === "unknown" ? `You are offline and the last outcome is unknown. Nothing will be resent. ${reconcileGuidance(shopReference)}` : "You are offline. Deny still works; new checks will wait. Nothing is sent while offline.", "offline"));
window.addEventListener("online", () => showStateNotice(lastUiPhase === "unknown" ? `Back online. The unknown outcome still must not be resent. ${reconcileGuidance(shopReference)}` : pendingRetry ? "Back online. You can retry the same step; approval was not used." : "Back online.", "online"));
let hiddenAt = 0;
function checkStateResume() {
  const awaySeconds = hiddenAt ? Math.round((Date.now() - hiddenAt) / 1000) : 0;
  hiddenAt = 0;
  if (!gateBtn("#shop-consent").hidden && shopConsentEndsAt && Date.now() + serverClockOffset > shopConsentEndsAt) {
    clearInterval(shopTimer); gate.approval = null; clearUiSnapshot(); resetShopUI();
    showStateNotice("Welcome back. The exact request closed while this tab was away. Nothing was sent; review again when ready.", "expiry");
    setMap("idle", "Request closed while away. Nothing was sent.");
  } else if (!gateBtn("#shop-consent").hidden && awaySeconds >= 5) {
    const left = Math.max(0, Math.round((shopConsentEndsAt - (Date.now() + serverClockOffset)) / 1000));
    showStateNotice(`Welcome back${awaySeconds >= 5 ? ` after ${awaySeconds} seconds away` : ""}. The exact request is still open for about ${left} seconds; check the total before approving. Nothing was sent while you were away.`, "resume");
  }
}
document.addEventListener("visibilitychange", () => { if (document.hidden) { hiddenAt = Date.now(); if (lastUiPhase && shopArgs) saveUiSnapshot(lastUiPhase); } else checkStateResume(); });
window.addEventListener("pagehide", () => { if (lastUiPhase && shopArgs) saveUiSnapshot(lastUiPhase); });
window.addEventListener("pageshow", checkStateResume);
window.addEventListener("focus", checkStateResume);

const stateTools = initStateTools({
  get shopArgs(){return shopArgs}, set shopArgs(v){shopArgs=v},
  get lastUiPhase(){return lastUiPhase}, set lastUiPhase(v){lastUiPhase=v},
  get guidedDone(){return guidedDone},
  get lastReceipt(){return lastReceipt}, set lastReceipt(v){lastReceipt=v},
  get shopReference(){return shopReference}, set shopReference(v){shopReference=v},
  get sharedDeviceMode(){return sharedDeviceMode},
  get pausedShopRequest(){return pausedShopRequest}, set pausedShopRequest(v){pausedShopRequest=v},
  get approvedShopArgs(){return approvedShopArgs}, set approvedShopArgs(v){approvedShopArgs=v},
  get sharedClearTimer(){return sharedClearTimer}, set sharedClearTimer(v){sharedClearTimer=v},
  sessionStore, localStore, gateBtn, money, esc, updateShopTotal, restoreShopArgsToForm, markGuide, setShopResult, showStateNotice, setRetry, gateRender, addDecision, clearUiSnapshot, decisionHistory, gate, consumedReferences, recordReconcile, broadcastState, resetShopUI, renderDecisionHistory, updateRuleStatus, fetchWithTimeout, SHOP_ORIGIN, verifyPortableReceipt, get serverClockOffset(){return serverClockOffset}, get serverClockCheckedAt(){return serverClockCheckedAt}, get snapshotExtendOptIn(){return snapshotExtendOptIn}, setSnapshotExtendOptIn, saveUiSnapshot
});
function showReconcileWizard(){ stateTools.showReconcileWizard(); }
function armSharedAutoClear(){ stateTools.armSharedAutoClear(); }
restoreStandingRule(); renderDecisionHistory(); updateRuleStatus(); restoreUiSnapshot();
armSharedAutoClear();
gateBtn("#shop-cheat").addEventListener("click", async () => {
  const base = approvedShopArgs || shopArgs;
  if (!base || !shopManifest) return;
  const unit = base.totalCents / base.quantity;
  const args = { ...base, quantity: base.quantity + 1, totalCents: base.totalCents + unit };
  let sent = false;
  const result = await executeThroughGate(gate, shopManifest, SHOP_CAP, async () => { sent = true; return "unexpected"; }, { args, amount: args.totalCents / 100 });
  gateBtn("#shop-cheat-result").textContent = result.ok || sent
    ? "The gate let a changed order through. Do not trust this build."
    : `Blocked. Your yes covered ${base.quantity} × ${base.item}, once. The shop was not contacted.`;
  if(!result.ok && !sent) markGuide("tamper");
  gateRender();
});
gateBtn("#shop-raise-limit")?.addEventListener("click",()=>{gateBtn("#shop-limit")?.focus();});
gateBtn("#shop-reset").addEventListener("click", () => { clearUiSnapshot(); showStateNotice(""); resetShopUI(); setMap("idle", "Nothing is sent before your exact yes."); updateShopTotal(); });

gateRender();

gateBtn("#gate-verify").addEventListener("click", async event => { await withBusy(event.currentTarget, gateBtn("#gate-receipt"), async () => {
  if (!lastReceipt) return;
  const r = await verifyReceipt(JSON.parse(JSON.stringify(lastReceipt)), gate.keyFingerprint);
  gateBtn("#gate-proof-status").textContent = r.ok
    ? `Signature VALID for ${r.id}. Verified offline from the receipt JSON alone, key ${r.keyFingerprint.slice(0, 16)}…`
    : `Signature INVALID: ${r.why}`;
  }); });
gateBtn("#gate-tamper-receipt").addEventListener("click", async event => { await withBusy(event.currentTarget, gateBtn("#gate-receipt"), async () => {
  if (!lastReceipt) return;
  const forged = { ...JSON.parse(JSON.stringify(lastReceipt)), result: "Changed result (forged copy)" };
  const r = await verifyReceipt(forged, gate.keyFingerprint);
  gateBtn("#gate-proof-status").textContent = r.ok
    ? "Unexpected: forged copy verified. Do not trust this build."
    : `Forged copy REJECTED as expected: ${r.why}. The original receipt is untouched.`;
  }); });
function downloadJson(filename, value) {
  const blob = new Blob([JSON.stringify(value, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
async function readJsonFile(file) {
  if (!file) return null;
  if (file.size > 262144) throw new Error("file is larger than 256 KB");
  return JSON.parse(await file.text());
}
gateBtn("#gate-download").addEventListener("click", async () => {
  if (!lastReceipt) return;
  downloadJson(`${lastReceipt.id.toLowerCase()}-portable-receipt.json`, await createPortableReceipt(lastReceipt));
  gateBtn("#gate-proof-status").textContent = `Portable receipt exported. Share carefully: it contains the exact sample order, total, limit, approval, result, and time. On another device, import it here to check it was not changed. Receipt key fingerprint ${lastReceipt.proof.keyFingerprint}. This does not prove identity or payment.`;
});
gateBtn("#gate-download-redacted").addEventListener("click", async () => {
  if (!lastReceipt) return;
  downloadJson(`${lastReceipt.id.toLowerCase()}-redacted-summary.json`, await createRedactedReceiptSummary(lastReceipt));
  gateBtn("#gate-proof-status").textContent = "Redacted summary exported. Exact item, quantity, total, limit, result text, nonce, arguments, and exact time were omitted. It is not standalone proof; compare its receipt digest with the full signed receipt if proof matters.";
});
gateBtn("#gate-import-receipt")?.addEventListener("change", async event => {
  try {
    const input = await readJsonFile(event.currentTarget.files?.[0]);
    if (!input) return;
    const r = await verifyPortableReceipt(input);
    gateBtn("#gate-proof-status").textContent = r.ok
      ? `Imported receipt VALID for ${r.id}. The file was not changed. Receipt key fingerprint ${r.keyFingerprint}. ${r.plainMeaning}`
      : `Imported receipt REJECTED: ${r.why}`;
  } catch (error) {
    gateBtn("#gate-proof-status").textContent = "Imported receipt rejected: the file could not be verified as an unchanged signed receipt.";
  } finally { event.currentTarget.value = ""; }
});
async function copyPin(label, fingerprint) {
  const status = gateBtn("#pin-copy-status");
  try { await navigator.clipboard.writeText(fingerprint); status.textContent = `${label} pin copied. Compare it through another trusted channel.`; }
  catch { status.textContent = `${label} pin: ${fingerprint}`; }
}
gateBtn("#copy-harbor-pin")?.addEventListener("click", () => copyPin("Harbor", SITE_B_PUBLISHER_PIN.keyFingerprint));
gateBtn("#copy-shop-pin")?.addEventListener("click", () => copyPin("Corner Shop", SHOP_PUBLISHER_PIN.keyFingerprint));
function refreshStopMemoryReminder() {
  const reminder = gateBtn("#stop-memory-reminder");
  if (!reminder) return;
  let lastExport = null;
  try { lastExport = JSON.parse(localStorage.getItem("nodlatch-stop-memory-export-v1") || "null"); } catch {}
  const result = stopMemoryReminder(exportRevocationFloors().floors, lastExport);
  reminder.hidden = !result.due;
  reminder.textContent = result.due ? `Reminder: ${result.why} Open Stop-list details to export.` : "";
}
gateBtn("#pin-compare")?.addEventListener("click", () => {
  const expected = gateBtn("#pin-compare-site").value === "shop" ? SHOP_PUBLISHER_PIN.keyFingerprint : SITE_B_PUBLISHER_PIN.keyFingerprint;
  const result = comparePin(gateBtn("#pin-compare-input").value, expected);
  gateBtn("#pin-compare-status").textContent = `${result.ok ? "✓" : "✕"} ${result.why}`;
});
gateBtn("#rotation-dry-run")?.addEventListener("click", async event => { await withBusy(event.currentTarget, gateBtn("#gate-receipt"), async () => {
  const result = await rotationDryRun();
  gateBtn("#rotation-dry-run-status").textContent = result.ok
    ? `✓ Local rotation dry run passed. New throwaway site-key code ${result.keyFingerprint.slice(0, 16)}… signed a sample and tampering was rejected. Nothing was published; this is not an operational rotation.`
    : "✕ Local rotation dry run failed. Do not rotate from this build.";
}); });
gateBtn("#export-stop-memory")?.addEventListener("click", () => {
  const bundle = exportRevocationFloors();
  downloadJson("nodlatch-stop-list-memory.json", bundle);
  try { localStorage.setItem("nodlatch-stop-memory-export-v1", JSON.stringify({ exportedAt: bundle.exportedAt, floors: bundle.floors })); } catch {}
  broadcastState("stop-list"); gateBtn("#stop-memory-status").textContent = "Stop-list memory exported. Import it on the new device; it can only move memory forward, never backward.";
  refreshStopMemoryReminder();
});
refreshStopMemoryReminder();
gateBtn("#import-stop-memory")?.addEventListener("change", async event => {
  try {
    const input = await readJsonFile(event.currentTarget.files?.[0]);
    if (!input) return;
    const r = importRevocationFloors(input);
    if (r.ok) broadcastState("stop-list");
    gateBtn("#stop-memory-status").textContent = r.ok
      ? `Stop-list memory imported: ${r.applied.length} floor(s) raised, ${r.skipped.length} skipped. ${r.why}.`
      : `Stop-list memory REJECTED: ${r.why}`;
  } catch (error) {
    gateBtn("#stop-memory-status").textContent = "Block-list memory rejected: the file was not a valid signed block-list memory export.";
  } finally { event.currentTarget.value = ""; refreshStopMemoryReminder(); }
});
const proofExpiry = expiryStatus("2027-03-01T00:00:00Z");
const expiryReminder = gateBtn("#proof-expiry-reminder");
if (expiryReminder) { expiryReminder.dataset.state = proofExpiry.state === "expired" ? "offline" : "ready"; expiryReminder.textContent = proofExpiry.state === "expired"
  ? "✕ Sample proofs expired 1 Mar 2027. The gate fails closed until key rotation is published and pins are updated."
  : `● Ready · verified snapshot — ${proofExpiry.state === "rotate-soon" ? "rotate soon" : "current"}; ${proofExpiry.daysLeft} days left. Rotate by 1 Feb 2027; proofs and stop lists expire 1 Mar 2027, then fail closed until rotation.`; }
gateBtn("#gate-verify-chain").addEventListener("click", async () => {
  const r = await verifyChain(gate.log);
  gateBtn("#gate-proof-status").textContent = r.ok
    ? `Audit hash chain VALID: ${r.entries} entries recomputed, head ${r.head.slice(0, 16)}… Editing any earlier entry would break it.`
    : `Audit chain BROKEN at ${r.brokenAt}: ${r.why}`;
});

gateBtn("#gate-replay").addEventListener("click", async () => {
  if (!lastReceipt) return;
  const first = await presentReceipt(gate, JSON.parse(JSON.stringify(lastReceipt)));
  const second = await presentReceipt(gate, JSON.parse(JSON.stringify(lastReceipt)));
  gateBtn("#gate-proof-status").textContent = `First presentation: ${first.decision}. Replay: ${second.decision} — ${second.reason}`;
  gateRender();
});
let lastCheckpoint = null;
gateBtn("#gate-checkpoint").addEventListener("click", async () => {
  lastCheckpoint = await createCheckpoint(gate);
  gateBtn("#gate-truncate").disabled = false;
  gateBtn("#gate-proof-status").textContent = `Signed checkpoint anchored: ${lastCheckpoint.entries} entries, head ${lastCheckpoint.head.slice(0,16)}… Keep it outside the log; tail truncation will not match. Session key proves integrity, not publisher identity.`;
  gateRender();
});
gateBtn("#gate-truncate").addEventListener("click", async () => {
  if (!lastCheckpoint) return;
  const truncated = gate.log.slice(0, Math.max(0, lastCheckpoint.entries - 1));
  const r = await verifyCheckpoint(lastCheckpoint, truncated, gate.keyFingerprint);
  const full = await verifyCheckpoint(lastCheckpoint, gate.log, gate.keyFingerprint);
  gateBtn("#gate-proof-status").textContent = `Truncated log vs checkpoint: ${r.ok ? "VALID (unexpected)" : "REJECTED — " + r.why}. Full log vs checkpoint: ${full.ok ? "VALID" : "INVALID — " + full.why}.`;
});
gateBtn("#run-conformance").addEventListener("click", async event => {
  const button = event.currentTarget;
  const status = gateBtn("#conformance-status");
  const list = gateBtn("#conformance-list");
  const checks = [];
  const renderChecks = () => {
    list.innerHTML = checks.map(c => `<li class="${c.ok ? "pass" : "fail"}"><strong>${c.ok ? "PASS" : "FAIL"}</strong> ${esc(c.name)}${c.detail ? ` <span>${esc(c.detail)}</span>` : ""}</li>`).join("");
    const bar = gateBtn("#conformance-bar"); if (bar) bar.style.width = Math.min(100, checks.length / 17 * 100) + "%";
    if (status) status.textContent = `Running… ${checks.length} check${checks.length === 1 ? "" : "s"} finished so far. Results appear as each check completes; a network check that hangs will fail this run rather than pass silently.`;
  };
  const add = (name, ok, detail = "") => { checks.push({ name, ok, detail }); renderChecks(); };
  button.disabled = true;
  button.textContent = "Running conformance proof…";
  list.setAttribute("aria-busy", "true");
  list.innerHTML = "<li>Running…</li>";
  if (status) status.textContent = "Running… contacting the peer origin now, because you clicked.";
  try {
  try {
    const remote = await fetchRemoteManifest("https://harbor-booking-agent.vercel.app/agent-manifest.json", fetch, confirmAction);
    add("Cross-origin manifest fetch + CORS", remote.origin === "https://harbor-booking-agent.vercel.app", remote.origin);
    const st = createGateState();
    const req = await requestCapability(st, remote, CAP);
    await approveExact(st, req, "capability");
    const okCall = await executeThroughGate(st, remote, CAP);
    add("Exact consent allows scoped call", okCall.ok, okCall.receipt?.id || "");
    add("Receipt claims iss/sub/aud/exp/nonce/digest", !!(okCall.receipt.iss && okCall.receipt.sub && okCall.receipt.aud && okCall.receipt.exp && okCall.receipt.nonce && okCall.receipt.manifest_digest));
    add("Signed receipt verifies", (await verifyReceipt(okCall.receipt, cpState.keyFingerprint)).ok);
    add("Tampered receipt rejected", !(await verifyReceipt({...okCall.receipt, result:"forged"})).ok);
    const first = await presentReceipt(st, okCall.receipt);
    const replay = await presentReceipt(st, okCall.receipt);
    add("Replay nonce denied", first.ok && !replay.ok, replay.reason);
    const v2 = await fetchRemoteManifest("https://harbor-booking-agent.vercel.app/agent-manifest-v2.json", fetch, confirmAction);
    add("Digest mismatch denied", (await executeThroughGate(st, v2, CAP)).decision === "denied");
    const sybil = await fetchRemoteManifest("https://harbor-booking-agent.vercel.app/sybil-manifest.json", fetch, confirmAction);
    add("Sybil origin denied", (await executeThroughGate(st, sybil, CAP)).decision === "denied");
    await revokeNow(st);
    add("Revocation immediate", (await executeThroughGate(st, remote, CAP)).decision === "denied");
    add("Transparency hash chain verifies", (await verifyChain(st.log)).ok, `${st.log.length} entries`);
    const cpState = createGateState();
    const cpReq = await requestCapability(cpState, remote, CAP);
    await approveExact(cpState, cpReq, "capability");
    await executeThroughGate(cpState, remote, CAP);
    const checkpoint = await createCheckpoint(cpState);
    add("Signed checkpoint detects tail truncation", (await verifyCheckpoint(checkpoint, cpState.log)).ok && !(await verifyCheckpoint(checkpoint, cpState.log.slice(0, checkpoint.entries - 1))).ok);
    const shared = await fetchRevocationList(REVOCATION_LIST_URL, (url, init) => fetchWithTimeout(url, init), confirmAction);
    renderRevocationFreshness({ scope: "gate", list: shared, status: "Fetched during conformance; membership was checked here. Signature, sequence, and freshness are verified by the gate before a provider call, as shown after a proof-bench check.", stateName: "fetched" });
    add("Shared revocation list cross-origin", checkRevocationList(shared, remote).ok && !checkRevocationList(shared, {origin:"https://harbor-deals.example",agent:"harbor-booking"}).ok, `sequence #${shared.sequence} · issued ${shared.issuedAt} · expires ${shared.expiresAt} · age ${formatAge(shared.issuedAt)} · ${shared.revoked.length} revoked sample entries`);
    const limState = createGateState();
    const limReq = await requestCapability(limState, remote, CAP);
    await approveExact(limState, limReq, "capability");
    add("Argument drift denied", (await executeThroughGate(limState, remote, CAP, undefined, {args:{date:"2026-12-25",guests:8}})).decision === "denied");
    add("Amount limit denied", (await executeThroughGate(limState, remote, CAP, undefined, {amount:1})).decision === "denied");
    let freq = null;
    for (let i=0;i<4;i++) freq = await executeThroughGate(limState, remote, CAP);
    add("Frequency limit denied after max calls", freq.decision === "denied" && /Frequency/.test(freq.reason), freq.reason);
    const { guardCapability } = await import("./adopt-trust-gate.js");
    const adopted = await guardCapability({ manifestUrl: "https://harbor-booking-agent.vercel.app/agent-manifest.json", capability: CAP, args: {date:"2026-12-25",guests:2}, approve: () => "once", confirmRedirect: confirmAction, effect: "read" });
    add("Adoption tool fetches manifest + executes capability", adopted.ok && /sample tours/.test(adopted.receipt.result), adopted.receipt?.id || adopted.reason);
    const manifest = await (await fetchWithTimeout("./agent-manifest.json")).json();
    const network = await (await fetchWithTimeout("https://nodlatch.vercel.app/agent_trust_registry.network.json")).json();
    add("Published manifest + network JSON", !!manifest.networks?.length && !!network.tools?.length);
    add("Private context deny by default", network.tools.filter(t=>!t.toolbox).every(t=>t.allow?.to_downstream?.sly_data===false));
  } catch (e) { add("Conformance run", false, e.message); }
  } finally {
    const passed = checks.filter(c => c.ok).length;
    if (status) status.textContent = `Finished: ${passed} of ${checks.length} checks passed. ${passed === checks.length ? "Every check that ran passed." : "Failed checks are listed below; nothing was hidden or retried automatically."} Run it again to re-check against the live peer.`;
    const bar2 = gateBtn("#conformance-bar"); if (bar2) { bar2.style.width = "100%"; bar2.dataset.done = passed === checks.length ? "pass" : "fail"; }
    button.disabled = false;
    button.textContent = "Run conformance proof again";
    list.removeAttribute("aria-busy");
  }
});

if (new URLSearchParams(location.search).get("demo") === "1") {
  const pace = Math.min(15000, Math.max(800, Number(new URLSearchParams(location.search).get("pace")) || 3400));
  const wait = ms => new Promise(r => setTimeout(r, ms));
  const details = document.querySelector("#more");
  if (details) details.open = true;
  const start = document.createElement("button");
  start.type = "button";
  start.className = "button primary";
  start.textContent = "Start guided demo";
  start.addEventListener("click", async () => {
    start.disabled = true;
    start.textContent = "Demo running. Approval stays yours.";
    document.querySelector("#trust-gate").scrollIntoView({ behavior: "instant" });
    await wait(pace);
    gateBtn("#gate-request").click();
    await new Promise(resolve => gateBtn("#gate-approve").addEventListener("click", resolve, { once: true }));
    for (const id of ["#gate-execute","#gate-tamper","#gate-sybil","#gate-revoke"]) {
      await wait(pace);
      gateBtn(id).click();
    }
    start.textContent = "Guided demo finished";
  }, { once: true });
  document.querySelector("#trust-gate")?.prepend(start);
}




(function evidenceField(){
  const map=document.querySelector("#agent-map");
  const tape=document.querySelector("#state-tape");
  document.querySelector("#gate-print")?.addEventListener("click",()=>window.print());
  if(!map) return;
  function sync(){
    if(tape){const st=(map.dataset.state||"idle").toUpperCase();
      tape.querySelector("span").textContent={IDLE:"Latch shut",REQUESTED:"Waiting for your yes",APPROVED:"Approved — one question",ALLOWED:"Latch open",DENIED:"Latch stayed shut"}[st]||"Latch shut";}
    const log=(typeof gate!=="undefined"&&gate.log)?gate.log:[];
    const set=(id,v)=>{const el=document.querySelector(id);if(el)el.textContent=v;};
    set("#hero-decisions",String(log.length));
    set("#hero-allowed",String(log.filter(e=>/allow/i.test(e.decision)).length));
    set("#hero-denied",String(log.filter(e=>/denied|deny|refuse/i.test(e.decision)).length));
    set("#hero-last",(map.dataset.state==="denied"?"denied — nothing crossed":map.dataset.state==="allowed"?"allowed — receipt issued":log.length?log[log.length-1].decision:"none yet"));
    const dl=document.querySelector("#record-download"); if(dl) dl.disabled=!log.length;
    const allowed=log.filter(e=>/allow/i.test(e.decision)).length;
    const denied=log.filter(e=>/denied|deny|refuse/i.test(e.decision)).length;
    const tr=document.querySelector("#tape-receipts"); if(tr) tr.textContent="Receipts: "+allowed;
    const rs=document.querySelector("#record-summary");
    if(rs) rs.textContent=log.length+" decisions · "+allowed+" allowed · "+denied+" denied · chain "+(log.length?log[log.length-1].hash.slice(0,12)+"…":"genesis");
}
  new MutationObserver(sync).observe(map,{attributes:true,attributeFilter:["data-state"]}); map.addEventListener("gate-log",sync);
  sync();
  const clock=document.querySelector("#tape-clock"); const born=Date.now();
  if(clock){const tick=()=>{const s=Math.floor((Date.now()-born)/1000);clock.textContent=new Date().toLocaleTimeString("en-GB")+" · session "+String(Math.floor(s/60)).padStart(2,"0")+":"+String(s%60).padStart(2,"0");};tick();setInterval(tick,1000);}
  document.querySelector("#record-download")?.addEventListener("click",()=>{
    const log=(typeof gate!=="undefined"&&gate.log)?gate.log:[];
    const blob=new Blob([JSON.stringify({record:"Nodlatch session decision record",sample:true,exportedAt:new Date().toISOString(),entries:log},null,2)],{type:"application/json"});
    const a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download="nodlatch-session-record.json";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),4000);});
})();
initViewUi(fetchWithTimeout, updateShopTotal, gate);
