# Nodlatch — your agent shops. You approve.

Live: https://nodlatch.vercel.app — guided demo: https://nodlatch.vercel.app/?demo=1
(Compatibility alias: https://agent-trust-registry.vercel.app)

See the exact order. Nothing is bought until you say yes.
The latch waits for your yes. Nodlatch shows you the exact item, total, and your limit first, and the latch opens only on your yes.
You say yes to that one order, or no.
If you say yes, you get a signed receipt.
If the total is over your limit, the answer is no — before the shop order endpoint
is contacted. The demo shop is a sample: no real money moves.

That is the whole idea. The proof underneath is serious:
the answering site publishes a signed manifest, your yes is pinned to
that exact site, publisher claim, key and manifest fingerprint, a signed
stop list is checked before anything runs, and every yes and no is
written to a record you can download and verify.

| Generic registry | Nodlatch |
| --- | --- |
| Lists agents and claimed capabilities | Binds consent to one exact capability |
| Trusts the name a site presents | Verifies a domain-bound signed manifest, then pins origin + publisher + key fingerprint + digest; clones denied after pinning |
| Capability list can change silently | Editing a signed field breaks the signature; a re-signed change breaks the digest pin until re-approval |
| "Verified" badge with no proof | Signed receipt JSON that verifies offline; tamper breaks it |
| Logs you must take on faith | Hash-chained audit; editing history breaks verification |
| Revocation waits for expiry or a server | Signed revocation list with monotonic sequence and freshness window, checked before delegation; stale or rolled-back lists fail closed |

The site also publishes a portable agent network as JSON and runs it in
the visitor's browser. Four agents work together:

- `trust_registry` is the front agent. It explains the decision and keeps
  the boundary clear.
- `identity_verifier` checks the sample identity claim, publisher,
  declared capabilities and badge state.
- `policy_guard` evaluates a proposed action against least-privilege
  permissions and refuses money movement, secret disclosure,
  impersonation, confirmation bypass and unconsented third-party contact.
- `audit_keeper` reads the session audit trail so every decision can be
  inspected with the rule that decided it.

## Cross-origin trust gate demo

The headline demo is a sample grocery order under your limit: your
agent requests one exact capability, "place a sample grocery order",
from Corner Shop (sample, https://nodlatch-shop.vercel.app), fetches
its signed published manifest, signed catalog prices and signed stop
list cross-origin, verifies the shop site key, and only after you approve the
exact item, total, and limit does it call the shop's sample order
endpoint. Over your limit, the gate refuses before the shop order endpoint is
contacted. No real money, delivery, card, or account.

The safety bench below it runs the same gate across two real origins
with a second consumer. Your agent (Site A, on nodlatch.vercel.app)
requests one exact capability, "read tour availability", from
Harbor Booking (Site B), fetches Site B's signed manifest and signed
revocation list from Site B's separate origin,
https://harbor-booking-agent.vercel.app, verifies both signatures in the
browser, and only after consent calls Site B's availability endpoint
cross-origin. Nothing in that path is a local copy of the provider: the
manifest, the revocation state and the availability result all come from
the provider origin at call time. The data itself is sample data, and no
booking or payment happens.

Verification order matters. First the consumer checks the manifest
signature against the publisher key the provider domain itself publishes
in its well-known trust document, and that the signed origin equals the
serving origin, which is what makes the publisher claim domain-bound. Then it checks the signed
revocation list: signature valid, sequence number not lower than the
highest sequence already seen, and the current time inside the list's
freshness window. Only then does it ask the visitor to approve that exact
capability, pinned to Site B's origin, publisher, publisher key
fingerprint and the SHA-256 digest of the signed manifest. The call then
runs and issues a signed trust receipt with issuer, subject, audience,
expiry, nonce and manifest-digest claims. Consent can be Allow once
(consumed by one call) or Allow this capability for 45 seconds;
presenting the same receipt nonce twice is denied as replay. A live
conformance panel executes cross-origin fetch, signed-manifest and
signed-revocation verification, consent, receipt verification, tamper,
replay, digest, sybil, revocation and audit-chain checks in the browser.
If a signed manifest field is edited, signature verification fails and
the call is denied. If Site B re-signs a widened manifest, the digest no
longer matches the pin and the next call is denied until fresh approval.
A sybil clone with the same name on another origin is denied, a stale or
rolled-back revocation list is denied, and revoking the badge denies the
next call immediately. Open `?demo=1` for the guided proof. Logic lives
in `trust-gate.js` and is covered by `node test.mjs`.

### A second consumer, concretely

Trip Planner above is the first consumer. Here is a second one — a
worked example, not a claimed adopter: a community museum weekend
planner (any static page) that wants the same Harbor Booking capability
for its own visitors, with stricter freshness than the demo default. It
pins the publisher fingerprint it approved on first use, cross-checks
the registry mirror, refuses a revocation list older than one hour even
though the publisher window is longer, and renders the denial reason
instead of failing silently:

```js
import { guardCapability } from "./nodlatch.js";

const HARBOR_FINGERPRINT =
  "c22405dcda4835bf463d7366c647ae8f7c57c0e6e78e1c830f8932f9bb2bd44b";
// Publisher proof and revocation window expire 2027-03-01T00:00:00Z;
// after that the gate fails closed until the key is rotated.

async function planMuseumWeekend(date, guests) {
  const call = await guardCapability({
    manifestUrl:
      "https://harbor-booking-agent.vercel.app/agent-manifest.json",
    capability: "read tour availability",   // exactly this, nothing else
    args: { date, guests },                 // bound into the approval
    expectedPublisherFingerprint: HARBOR_FINGERPRINT,
    registryTrustUrl:
      "https://nodlatch.vercel.app/.well-known/agent-trust.json",
    maxRevocationAgeMs: 60 * 60 * 1000,     // stricter than the window
    approve: req => showExactConsent(req) // origin, capability, exact args, expiry; Deny equally clear
  });
  if (!call.ok) {
    // Consent declined, tampered or drifted manifest, stale or
    // rolled-back revocation list, rotated key, provider down:
    // nothing ran, and the reason is safe to show the visitor.
    showNotice(`Not delegated: ${call.reason}`);
    return null;
  }
  showTours(call.receipt.result);
  saveReceipt(call.receipt);  // signed JSON; verifies offline later
  return call;                // call.revoke() ends the grant at once
}
```

What the second consumer did **not** need: a backend, an account with
the provider, a shared secret, or trust in the provider's name. What it
still does not get: proof of the provider's legal identity
(domain-bound is not identity-verified, see Honest limits), or a
guarantee that a revocation issued seconds ago is already in the list
it fetched — the sequence number, the freshness window and its own
`maxRevocationAgeMs` bound that gap, they do not erase it. A consumer
that needs a tighter bound shortens `maxRevocationAgeMs` and accepts
failing closed more often; that trade-off is the consumer's to set,
which is the point of putting the check in the consumer's browser.

Execution proof, verifiable by anyone: the receipt is signed with an
ephemeral ECDSA P-256 session key (WebCrypto) and carries its public key
JWK and fingerprint, so the downloaded JSON verifies offline and any
edited field invalidates the signature. The session key proves receipt
integrity within the demo, not a real-world identity. Every gate decision
is also appended to a SHA-256 hash chain; editing, reordering or
deleting an entry breaks verification. The page exposes Verify
signature, Tamper a copy, Download signed receipt JSON, and Verify audit
hash chain controls, plus a live agent-to-agent map (idle / requested /
approved / allowed / denied).

All registry records are clearly labelled sample data. The demo does not
certify real agents, move money, or collect visitor credentials. The
cross-site requests it makes are fetching Site B's public signed
manifest, signed revocation list and, after consent, its public sample
availability result; no private data leaves the browser. Private context
(`sly_data`) is deny-by-default in the published network.

## Portable receipt, pins, and stop-list memory

Export portable receipt downloads one JSON file containing the signed
receipt, its digest, and plain-language limits. On another device, open
Safety checks and use Import & verify receipt. Verification proves the
file was not changed and shows the receipt key fingerprint. It does not
prove a person, company, payment, delivery, or legal identity. If issuer
continuity matters, compare that fingerprint with the one shown at issue.

First use is trust-on-first-use. The page pins the Harbor and Corner Shop
sample site-key fingerprints in code and shows copy buttons so they can be
compared through another trusted channel. A changed fingerprint fails
closed. A matching fingerprint proves the same domain key only; it is not
a CA certificate, DID, or verified legal identity.

Stop-list memory export contains the highest signed stop-list sequence
this browser has seen per sample origin. Import it on a new device before
relying on rollback protection there. Import can only raise a sequence
floor, never lower it. Clearing browser data without an export loses that
local floor.

Rotation runbook: generate a new ECDSA P-256 keypair offline, re-sign the
manifest/catalog/stop list with a higher sequence and new expiry, publish
the new public key in the trust document and mirror, update every consumer
pin in the same release, run tamper/replay/rollback/expiry/clone checks,
redeploy, verify live hashes, then delete the private signing key. Current
sample proofs expire 2027-03-01T00:00:00Z; rotate by 2027-02-01. After
expiry the gate fails closed until rotation. This internal adversarial
testing is not an independent cryptographic audit.

## Adopt it on your agent site (one call)

Developer quickstart (5 minutes), error taxonomy, TypeScript types,
JSON schema, MCP/WebMCP fallback matrix, unknown-write cookbook,
second local sample shop, timed scripted walkthrough and test kit:
`DEVELOPER.md` (live at https://nodlatch.vercel.app/DEVELOPER.md),
`nodlatch.d.ts`, `nodlatch.schema.json`, `developer-test-kit.mjs`,
`quickstart-walkthrough.mjs`, `examples/webmcp-fallback.js`,
`examples/unknown-cookbook.js`, `examples/second-sample-shop.js`,
`CHANGELOG.md` (version 0.2.1, local; not published to npm).
`PUBLISH-READINESS.md` and `FEEDBACK-TEMPLATE.md` are local drafts
only; no public repository, issue tracker or adopter is claimed.

Any static site can gate a cross-site capability with the same pattern.
Copy `nodlatch.js`, `trust-gate.js`, `adopt-trust-gate.js` and
`safe-fetch.js` (no dependencies; no Nodlatch backend on the consumer side), then:

```js
import { guardCapability } from "./nodlatch.js";

const call = await guardCapability({
  manifestUrl: "https://harbor-booking-agent.vercel.app/agent-manifest.json",
  capability: "read tour availability",       // exactly one capability
  args: { date: "2026-12-25", guests: 2 },
  approve: req => showExactConsent(req) // origin, capability, exact args, expiry; Deny equally clear
});
if (call.ok) show(call.receipt); else show(call.reason);
call.revoke();                 // next call fails closed immediately
await call.retry(newManifest); // re-checks the pin; drift is denied
```

The wrapper fetches and verifies the signed manifest and the signed,
sequence-checked revocation list before it asks for consent, so a
consumer site adopts the whole check, not only the consent prompt.
Consent declined means nothing runs and no receipt exists. That behavior,
plus tamper, stale-revocation and revoke denial through the wrapper, is
covered by `node test.mjs`.

Adoption has two sides. The agent or consumer site copies the four
module files, supplies the exact-consent screen, and calls
`guardCapability`. The shop or provider publishes a signed manifest,
catalog and stop list over HTTPS with CORS, protects its signing key,
rotates it deliberately, and verifies the approved total again in its
own checkout. The shop keeps its prices, stock, delivery and payment
rules; Nodlatch does not replace payment enforcement.

## Threat model

| Threat | What Nodlatch does | Honest boundary |
| --- | --- | --- |
| Agent changes item, quantity, total or capability after approval | Approval is pinned to the exact request and manifest digest; drift is denied | The receiving shop must still validate its own order and total |
| Total exceeds the person's limit | Refused before the shop order endpoint is contacted | Sample prices only in this demo; no real money moves |
| Copycat site uses the same name | Origin, site key fingerprint and manifest digest must match the pin | First visit is trust-on-first-use; a site key is not legal identity |
| Provider is revoked or proof goes stale | Signed, sequence-checked stop list is checked before contact; stale or rolled-back proof fails closed | A very recent revocation can remain unseen inside the freshness window |
| Redirect sends the request to another origin | The new origin is a new destination and needs fresh consent; a hidden destination fails closed | Consent cannot make an untrusted destination trustworthy |
| Approved write times out | Outcome is recorded as unknown, approval is consumed, automatic retry is refused | The provider may or may not have completed the write; reconciliation is still required |
| Receipt or audit record is edited, replayed or truncated | Signed receipt, nonce replay check, hash chain and signed checkpoint expose the change | The demo receipt key proves integrity, not a real-world person or company |
| Private context or model key leaks to a peer | Private context is deny-by-default; the optional key stays in the tab and goes only to the visitor-selected router | A compromised browser or a router the visitor chose is outside this boundary |
| Consumer page itself is compromised | Exact consent is rendered by the consumer page and approval is bound to the shown request | A compromised consumer page can lie to its visitor; Nodlatch is not a substitute for page security |
| Provider endpoint is called directly | Approval, limit and receipt checks run before the gated call | The provider must enforce authorization at its own endpoint; a public sample endpoint cannot stop direct calls |
| Publisher key or domain is lost or taken over | Fingerprint pinning makes silent rotation fail closed | Recovery needs a new key, a new pin and fresh visitor approval; domain control is not legal identity |
| Receipt reveals order details | Receipts stay in the visitor session unless downloaded | A downloaded or shared receipt can reveal item, total, timing and site; share it deliberately |
| Agent proposes a poor purchase under the limit | The exact item, total and limit are shown before approval | Nodlatch limits authority; it does not judge whether the purchase is wise |
| Tax, shipping or substitution changes the total | A changed total no longer matches the approval and needs fresh consent | The shop must quote the final total and enforce it at checkout |
| Consent fatigue | Purchases are Allow once; standing approval is only for low-risk reads | Cancellation, refund and partial fulfilment remain shop policy |

## Reproducible checks, honestly (sample, local)

No users, traffic or adoption are claimed; this is a challenge demo with
sample data. What is reproducible locally:

- Fail-closed coverage: the denial modes exercised end to end in tests
  (no approval, capability drift, signed-manifest tamper, digest
  mismatch, sybil clone, stale or rolled-back revocation list, revoked),
  plus signed-receipt tamper and audit-chain edit/truncation rejection.
- Test suite: `node test.mjs`, no network, no key needed.
- Adoption cost: one dependency-free module entry (`nodlatch.js`) with its small local files, static hosting, no Nodlatch backend on the consumer side; the provider still runs its own endpoint. Consent, not compute, is the
  bottleneck by design.
- Judge verification path: `?demo=1` runs the cross-origin manifest
  fetch, request, exact approval, allowed call with signed receipt,
  digest-mismatch denial, sybil denial and revoke denial in about
  20 seconds; `?demo=1&pace=6000` slows it for recording.

## Honest limits

Domain-bound is not the same as identity-verified. The signed manifest
proves that the manifest contents, origin and publisher label were signed
by the holder of the publisher key and were not edited afterwards, and
the consent pin binds later calls to that same origin, key fingerprint
and digest. It does not prove the publisher's legal or real-world
identity: the publisher here is a sample, the first visit is
trust-on-first-use at the consent prompt, and there is no certificate
authority, DID registry or other external trust anchor behind the key. A
clone on another domain can sign its own manifest; it is denied because
its origin and key fingerprint do not match the pin, not because signing
is restricted.

The signed revocation list narrows, but does not erase, the freshness
gap. The sequence number stops rollback to an older list the consumer
has already passed, and the freshness window bounds how old a list may
be before the consumer fails closed. Within that window a very recent
revocation may not be visible yet, the check depends on the visitor's
clock, and the highest-sequence memory is browser-local, so a first
visit has no earlier sequence to compare against. A consumer that
wants a tighter bound than the publisher's window sets
`maxRevocationAgeMs` in the adoption call and fails closed when the
list is older than that, at the cost of refusing delegation whenever
the publisher is slow to re-issue.

The receipt signing key is an ephemeral demo session key, so receipt
signatures prove receipt integrity, not real-world identity. All
registry records and availability results are sample data; the consumer
and provider origins, the cross-origin fetches and the gate decisions
are real. A production version still needs an external publisher
identity anchor (WebPKI or DID), a revocation service with tighter
freshness, and server-side enforcement for capabilities that move money.
The pattern — signed domain-bound manifest, exact consent, pinning,
signed sequence-checked revocation, fail-closed re-checks, signed
receipts, hash-chained audit — is what transfers.

## Published agent files

- `agent-manifest.json` names the network, front agent, router, closed
  peer policy and grounded site actions.
- `agent_trust_registry.network.json` is the resolved, data-only agent
  network.
- `links.json` binds the network to its one allowlisted peer,
  `harbor_booking`, on the provider origin.
- `runtime.js` loads and validates the manifest and network. Without a
  key it walks the published network graph itself: front agent, declared
  child agents, declared `website_*` toolbox actions, the declared MCP
  descriptor and the declared peer URL. Removing a node or edge from the
  JSON removes that path. With a visitor-selected router key, the same
  graph can run through that model. It asks before irreversible actions,
  peer contact, third-party MCP contact and redirects to a new origin.
- `api/mcp.js` is the public MCP baseline: JSON-RPC `initialize`, `ping`,
  `tools/list` and `tools/call` over streamable HTTP. Sample registry
  reads execute; badge state changes are listed for discovery but never
  execute there because visitor consent belongs in the browser.
- `safe-fetch.js` makes a redirect to another origin a new destination:
  fresh consent naming that origin is required, and a browser-hidden
  redirect destination fails closed.
- `site-actions.js` contains the sample registry and grounded actions:
  list, verify, evaluate, audit, issue badge and revoke badge.

## Run locally

Serve the folder over HTTP so the browser can fetch the JSON files:

```sh
python3 -m http.server 8080 --directory .
```

Then open `http://127.0.0.1:8080/`.

Without a key, the page runs the published network graph locally. To run
the published network through a router, choose a free preset (OpenRouter, Groq, Gemini, Cohere trial, Z.ai GLM Flash, or Cloudflare Workers AI) or add a custom free OpenAI-compatible service, complete the key safety checklist, paste your own key in the
router settings, keep or change the router base URL and model name, then
select **Save in memory only**. Memory-only is the default: reload loses
the key. Keeping it in `sessionStorage` for that tab is an explicit
opt-in, and legacy tab configs without that opt-in are cleared. The key
is sent only to the router base URL you selected and is never written
into the published files. Use a limited free key, never a main, billing,
or production key: a compromised page could read a key while it lives in
the page, and a leaked key must be revoked at the provider. The page
names the exact destination origin. A custom endpoint also requires
typing that exact origin and explicitly allowing only that origin in CSP
through a reload; the key is not carried across that reload. Auto-clear
after one model call is the default, with tab-hidden and tab-close
options, plus a prominent Clear key now control. Decision pattern and
standing rule normally live in localStorage in that browser and can be
reset; shared-device mode clears them, disables the standing rule, and
keeps new decisions in page memory only. Signed stop-list memory is kept
separately for rollback protection. Full portable receipts contain order,
total, limit, approval, result, and time, so share them only with someone
who should see those details; the redacted summary omits exact item,
quantity, total, limit, result text, nonce, arguments, and exact time,
and is not standalone proof. Capability approvals expire after 90
seconds and shop consent requests close after 2 minutes; both show a
visual countdown and require approval again after expiry. CSP
`connect-src` allows self, the free preset origins, and the known peer
origins only. On Vercel, middleware adds one validated custom origin only
when the visitor explicitly confirms it; a purely static host using
`_headers` gets the preset/peer allowlist and needs equivalent middleware
for custom origins. Script, style, image, font, frame, worker, media,
and object sources stay locked to self/none.

## Test

```sh
node test.mjs
node conformance.mjs
```

`node conformance.mjs` is the local, offline mirror of the published
Stage One check list: the same S/M/L/N/F/P check codes, evaluated from
the published files alone (manifest, network, links, runtime, page
markers, CORS and cache headers, plus the sibling Site B bundle when it
is present). It re-verifies the signed manifest and signed revocation
list independently instead of importing the site's own verifier, and it
checks the cache policy that keeps a revocation list from being served
stale. Page-execution checks are static proxies locally and are
labelled as such in the output; a live page check remains the authority
for what the page actually does.

The test validates the manifest, network references, front agent,
private context rules, grounded actions, confirmation marks, absence of
secret-like values in published files, and the core allow/refuse/audit
behavior.

## Deploy notes

The page and published JSON are static; `api/mcp.js` is one small
serverless function for the MCP baseline. Deploy both to an HTTPS host
that supports that function shape, or serve the static files alone and
remove the MCP descriptor if the host cannot run it.
Serve `agent-manifest.json`, `agent_trust_registry.network.json` and
`links.json` with `Access-Control-Allow-Origin: *` so browsers on other
agent sites can read the public artifacts — the same mechanism the demo
uses to fetch Site B's manifest from harbor-booking-agent.vercel.app.
The included `_headers` file does this on hosts that support it, such as
Cloudflare Pages and Netlify; `vercel.json` does the same on Vercel,
where the live demo is hosted.

Cache policy is part of the trust story, and both header files encode
the same one: the revocation list is `Cache-Control: no-store`, the
agent manifest and the `/.well-known/agent-trust.json` document are
`public, max-age=0, must-revalidate` so every delegation revalidates
them, and slower-moving JSON (network, links, sample availability)
gets a short bounded age with `must-revalidate`. A cached revocation
list would be a stale revocation list, so freshness is enforced at
the HTTP layer as well as by the signed sequence and window checks.

Do not add a real API key to the site. Visitors bring their own key, or
use the local network graph without one. If an approved write times out,
the outcome is recorded as unknown, approval is consumed, and automatic
retry is forbidden because the write may already have completed.

## License

MIT. See `LICENSE`.


Plain-language crypto helpers: fingerprint means site-key code, digest
means file-change code, and stop list means signed block list. The pin
compare guide accepts a full code pasted from another trusted channel
and reports match, mismatch, or incomplete. The page reminds the visitor
to export stop-list memory when it was never exported, changed since the
last export, or is at least 30 days old. A local rotation dry run creates
a throwaway non-extractable key, signs a sample payload, verifies it, and
checks tamper rejection; it publishes nothing and is not an operational
rotation, live signing, CA, DID, legal-identity proof, or independent
cryptographic audit. Expiry status shows days left and rotate-soon or
expired state; after expiry the gate fails closed.


## State resilience and edge cases

Refresh recovery keeps consent, paused, unknown, denied, and receipt
context in the same tab session for 10 minutes. It never restores an
approval: a restored request needs a fresh exact review, and an unknown
write is never retried. Other tabs changing the local pattern or standing
rule show a sync notice. Corrupt, full, private, or blocked storage falls
back to page memory with a plain notice. Device clock skew over five
minutes, offline state, background-tab resume after expiry, and closing
approval windows are shown plainly; double-click actions are race-locked.
