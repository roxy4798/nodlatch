// Copy-paste example: one guarded cross-site call.
// Copy nodlatch.js, adopt-trust-gate.js, trust-gate.js and safe-fetch.js
// beside this file (or fix the import path). Replace showExactConsent
// with your own consent screen: origin, capability, exact args,
// amount/limit and expiry, with Deny as clear as Approve.
import { guardCapability } from "../nodlatch.js";

export async function readHarborAvailability(date, guests, showExactConsent) {
  const call = await guardCapability({
    manifestUrl: "https://harbor-booking-agent.vercel.app/agent-manifest.json",
    capability: "read tour availability",
    args: { date, guests },
    effect: "read",
    approve: request => showExactConsent(request)
  });
  if (!call.ok) {
    // Branch on the stable code, show the human reason and next step.
    return { ok: false, code: call.code, message: call.reason, nextAction: call.nextAction };
  }
  return { ok: true, result: call.receipt.result, receipt: call.receipt, revoke: call.revoke };
}

// Shop write variant: same shape, effect "write", amount set, and the
// shop must verify the approved total again in its own checkout.
//   const call = await guardCapability({
//     manifestUrl: "https://shop.example/agent-manifest.json",
//     capability: "place a grocery order",
//     args: { item: "oats", quantity: 2 },
//     amount: 9,
//     effect: "write",
//     approve: request => showExactConsent(request)
//   });
//   if (call.code === "unknown") reconcileWithShopFirst(); // never auto-retry
