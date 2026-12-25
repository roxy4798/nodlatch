# Nodlatch developer quickstart (5 minutes)

Version 0.2.1, local copy. Not published to npm and no public repository
is claimed. Copy four dependency-free files to your static site:
`nodlatch.js`, `adopt-trust-gate.js`, `trust-gate.js`, `safe-fetch.js`.
Optional: `nodlatch.d.ts` for TypeScript, `nodlatch.schema.json` for
shape validation. Live docs: https://nodlatch.vercel.app/DEVELOPER.md

## 1. One guarded call (copy-paste)

```js
import { guardCapability } from "./nodlatch.js";

const call = await guardCapability({
  manifestUrl: "https://harbor-booking-agent.vercel.app/agent-manifest.json",
  capability: "read tour availability",   // exactly one capability
  args: { date: "2026-12-25", guests: 2 }, // bound into the approval
  effect: "read",                          // "write" for orders/actions
  approve: request => showExactConsent(request)
  // Show origin, capability, exact args, amount/limit and expiry.
  // Deny must be as clear as Approve. Return true, "once",
  // "capability" (short read grant), or false.
});

if (call.ok) {
  showResult(call.receipt.result);
  saveReceipt(call.receipt);        // signed JSON, verifies offline
} else {
  showRefusal(call.code, call.reason, call.nextAction);
}
call.revoke(); // next call fails closed immediately
```

That is the whole consumer integration. Before asking consent the
wrapper fetches the provider manifest cross-origin, verifies the
domain-bound signed manifest and the signed, sequence-checked stop
list, and pins approval to origin + publisher key + manifest digest.
Consent declined, drift, revocation, stale proof and redirect refusal
fail closed: nothing runs.

For a shop write, use `effect: "write"`, pass `amount`, and make the
provider verify the approved total again in its own checkout.
Nodlatch does not replace stock, delivery or payment enforcement,
and a domain-bound key is not verified legal identity.

## 2. Branch on `code`, not on reason text

Every result has `ok`, stable `code`, human `reason`, `retryable`,
and `nextAction`. Reason text may be reworded; codes keep their
meaning within a major version.

| code | Meaning | Retry? |
| --- | --- | --- |
| `ok` | Approved and executed; signed receipt returned | n/a |
| `consent_denied` | Person said no; nothing ran | New exact request only |
| `over_limit` | Total above the person's limit; provider order endpoint not contacted | Reduce total, or person raises own limit |
| `changed_after_yes` | Item, quantity, total, capability or manifest changed after approval | Show changed request for a fresh yes |
| `expired` | Approval, proof or stop list expired/stale/rolled back | Re-check freshness, fresh yes |
| `revoked` | Provider/capability on the signed stop list | No, until a newer signed list clears it |
| `origin_mismatch` | Origin, key pin or digest mismatch; possible copycat | No; re-pin deliberately |
| `proof_unverified` | Signed manifest/stop list signature failed | No; fix provider proof |
| `provider_unavailable` | Manifest, trust doc or stop list could not be fetched | Later |
| `invalid_request` | Bad options (capability, https URL, write endpoint) | Fix options first |
| `unknown` | Approved write timed out; may or may not have completed | **Never auto-retry; reconcile with provider** |
| `denied` | Other fail-closed denial; read `reason` | After cause is fixed |

## 3. Provider side (shop or service)

Publish over HTTPS with CORS: a signed `agent-manifest.json`
(capabilities, origin, endpoint, `revocation_url`), a trust document
at `/.well-known/agent-trust.json` with the public key, and a signed
stop list with a monotonic sequence and freshness window. Protect
the private signing key offline, rotate deliberately (new key, new
pin, fresh approval), and enforce your own prices, stock and payment
rules at your endpoint. A public sample endpoint cannot stop direct
calls; real providers must authorize at their own endpoint.

Returning consumers should pin `expectedPublisherFingerprint`,
optionally cross-check `registryTrustUrl`, and may tighten
`maxRevocationAgeMs`. First use is trust-on-first-use.

## 4. MCP baseline (agents)

Public sample endpoint: `POST https://nodlatch.vercel.app/api/mcp`
(JSON-RPC 2.0, protocol `2025-03-26`). Methods: `initialize`, `ping`,
`tools/list`, `tools/call`. Read tools (`list_agents`, `verify_agent`,
`evaluate_request`, `get_audit_log`) run on labelled sample records.
State-changing tools (`issue_trust_badge`, `revoke_trust_badge`) are
listed for discovery but return `consent_required` and never execute
here: this endpoint has no consent channel. Descriptor:
`/.well-known/agent-mcp.json`.

External-client smoke test from your machine (no key, no account):

```sh
node developer-test-kit.mjs --mcp https://nodlatch.vercel.app/api/mcp
```

## 5. WebMCP fallback compatibility matrix

WebMCP is an optional staging channel, never the consent channel.
Feature-detect it and keep the normal visible page flow working in
every row. There is deliberately no approve tool in any mode.
Copy-paste helper: `examples/webmcp-fallback.js`.

| Browser shape | Detection | Registered tools | Person flow |
| --- | --- | --- | --- |
| No WebMCP | neither `document.modelContext` nor `navigator.modelContext` | none | Normal page form and exact consent |
| `document.modelContext.registerTool` | function present | `propose_grocery_order`, `get_decision_record` | Agent stages; person approves/denies on page |
| `navigator.modelContext.registerTool` | function present | same two tools | Agent stages; person approves/denies on page |
| Partial support | one `registerTool` call throws | whichever tool registered | Normal page remains visible and usable |
| Shape changes later | missing/non-function `registerTool` | none | Normal page fallback; do not block the page |

Never expose approve, deny, limit-change, key entry or receipt-export
as agent tools. A proposal is not consent.

## 6. Unknown-write cookbook

`unknown` means an approved write timed out after it may have reached
the provider. It is not a denial and it is not safe to retry.
Copy-paste handler: `examples/unknown-cookbook.js`.

1. Show pending, not failed: "We do not know yet whether the provider
   completed this exact order. Checking by reference; no second order
   will be sent."
2. Reconcile by the stable reference/idempotency id with the provider.
3. If completed, show that receipt/order. If not found, that is
   provider evidence, not permission to auto-retry: ask the person
   again with a fresh exact request only if they still want it.
4. If the provider cannot confirm yet, keep the same reference and
   reconcile later. Never call the write again automatically.

Providers should make the reference lookup boring and exact: same
reference returns the same order, a changed total is refused, and a
duplicate reference never creates a second order.

## 7. Second Sample Shop (local example only)

`examples/second-sample-shop.js` is a second local sample shop. It is
not a third-party adopter, not a real shop, and moves no money. It
shows provider-side enforcement after approval: catalog quote, exact
approved total, limit check, duplicate-reference prevention, and
reconcile-by-reference for unknown writes.

## 8. Timed quickstart walkthrough (scripted)

```sh
node quickstart-walkthrough.mjs
```

This times the mechanical copy-paste steps and prints each step. It is
scripted only and not a first-time human developer trial, so it does
not prove a human finishes in 5 minutes.

## 9. Publish readiness and feedback (local drafts)

`PUBLISH-READINESS.md` is a draft approval checklist. The package
stays private; do not publish to npm, create a public repository, or
announce adopters without explicit owner approval of exact name,
version, files, license and release text. `FEEDBACK-TEMPLATE.md` is a
local copy template only; no public issue tracker, telemetry or
feedback endpoint is claimed. These two drafts are local files and are
not part of the live curated deployment.

## 10. Test kit

```sh
node developer-test-kit.mjs            # offline: taxonomy, schema, examples, fallback, cookbook
node quickstart-walkthrough.mjs        # timed scripted walkthrough, honest label
node developer-test-kit.mjs --mcp https://nodlatch.vercel.app/api/mcp
node test.mjs                          # full local suite, no network, no key
node conformance.mjs                   # local conformance checks
```

Honest limits: sample providers, no real money, no claimed adopters,
no independent audit. Safari/iPhone and first-time developer trials
are not yet proven.
