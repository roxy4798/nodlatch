// Nodlatch public module. Version 0.2.1. npm: nodlatch · Source: github.com/roxy4798/nodlatch (MIT).
//
// One import for a site that wants exact, revocable approval before an
// agent calls another site. Copy this file plus adopt-trust-gate.js,
// trust-gate.js and safe-fetch.js to static hosting. No dependencies.
//
//   import { guardCapability } from "./nodlatch.js";
//
//   const call = await guardCapability({
//     manifestUrl: "https://shop.example/agent-manifest.json",
//     capability: "place a grocery order",
//     args: { item: "oats", quantity: 2 },
//     amount: 9,
//     effect: "write",
//     approve: request => showExactConsent(request)
//   });
//   if (call.ok) showReceipt(call.receipt);
//   else showRefusal(call.code, call.reason, call.nextAction);
//
// guardCapability resolves, it does not throw for provider, network or
// verification problems. Every result carries a stable `code` (below),
// a human `reason`, `retryable`, and `nextAction`. Denial, drift,
// revocation, stale proof and redirect refusal fail closed: nothing
// runs. An approved write that times out is `unknown`, never retried
// automatically. See DEVELOPER.md for the 5-minute quickstart.
import { guardCapability as guardInner } from "./adopt-trust-gate.js";

export const NODLATCH_VERSION = "0.2.1";

// Stable developer error taxonomy. Codes never change meaning within a
// major version; `reason` text may be reworded, so branch on `code`.
export const NODLATCH_ERRORS = Object.freeze({
  ok:                 { retryable: false, nextAction: "Show the signed receipt. Keep it for offline verification." },
  consent_denied:     { retryable: true,  nextAction: "Nothing ran. Ask again only with a new exact request the person can review." },
  over_limit:         { retryable: true,  nextAction: "Nothing was sent to the provider. Reduce the total or ask the person to raise their own limit." },
  changed_after_yes:  { retryable: true,  nextAction: "Nothing ran. The request no longer matches the approval; show the changed request for a fresh yes." },
  expired:            { retryable: true,  nextAction: "Nothing ran. Approvals and proofs expire; re-check proof freshness and ask for a fresh yes." },
  revoked:            { retryable: false, nextAction: "Nothing ran. The provider or capability is on the signed stop list; do not retry until a newer signed list clears it." },
  origin_mismatch:    { retryable: false, nextAction: "Nothing ran. Origin, key pin or manifest digest does not match; treat as a possible copycat and re-pin deliberately." },
  proof_unverified:   { retryable: false, nextAction: "Nothing ran. Signed manifest or stop list could not be verified; fix the provider proof, do not bypass." },
  provider_unavailable:{ retryable: true, nextAction: "Nothing ran. Provider manifest, trust document or stop list could not be fetched; retry later." },
  invalid_request:    { retryable: false, nextAction: "Nothing ran. Fix the guardCapability options (one capability, https manifestUrl, provider endpoint for writes)." },
  unknown:            { retryable: false, nextAction: "The approved write may or may not have completed. Do not retry; reconcile with the provider first." },
  denied:             { retryable: false, nextAction: "Nothing ran. Read `reason`; run guardCapability again only after the cause is fixed." }
});

const RULES = [
  [/visitor did not approve|no approval exists/i, "consent_denied"],
  [/over (the|your) limit|exceeds.*limit|above.*limit/i, "over_limit"],
  [/does not match the approval|drift|changed|digest mismatch|no longer matches/i, "changed_after_yes"],
  [/expired|expiry|stale|freshness|too old|rollback/i, "expired"],
  [/revok|stop list.*listed|is revoked/i, "revoked"],
  [/origin does not match|origin-mismatched|fingerprint does not match|bound to .*not the expected origin|does not match serving origin|copycat|sybil/i, "origin_mismatch"],
  [/could not be verified|identity proof denied|signature/i, "proof_unverified"],
  [/unavailable|timed out|timeout|fetch failed|network/i, "provider_unavailable"],
  [/exactly one named capability|not a valid url|must use https|needs manifest|no provider endpoint/i, "invalid_request"]
];

export function classifyGuardResult(result) {
  if (!result || typeof result !== "object") return "denied";
  if (result.ok) return "ok";
  if (result.decision === "unknown" || result.status === "unknown") return "unknown";
  const reason = String(result.reason || "");
  for (const [pattern, code] of RULES) if (pattern.test(reason)) return code;
  return "denied";
}

export async function guardCapability(options = {}) {
  const result = await guardInner(options);
  const code = classifyGuardResult(result);
  const meta = NODLATCH_ERRORS[code];
  return { ...result, code, retryable: code === "unknown" ? false : meta.retryable, nextAction: meta.nextAction };
}

export {
  verifyReceipt,
  verifyChain,
  verifyCheckpoint,
  verifySignedManifest,
  verifySignedRevocationList
} from "./trust-gate.js";
