// Unknown-write cookbook. Local sample only.
//
// `unknown` means an approved write timed out after it may have reached
// the provider. It is not a denial and it is not safe to retry. The only
// safe next step is reconciliation by a stable idempotency/reference id.
export async function handleGuardResult(call, { reconcile, showReceipt, showRefusal, showPending }) {
  if (call.ok) return showReceipt(call.receipt);
  if (call.code !== "unknown") return showRefusal(call.code, call.reason, call.nextAction);

  // Do not call guardCapability again here. Do not create a second order.
  showPending({
    code: "unknown",
    retryable: false,
    message: "We do not know yet whether the provider completed this exact order. Checking by reference; no second order will be sent."
  });
  const found = await reconcile({
    reference: call.reference || call.receipt?.nonce || call.nonce || null,
    capability: call.capability || null,
    amount: call.amount ?? null
  });
  if (found?.status === "completed") {
    return showReceipt(found.receipt || found);
  }
  if (found?.status === "not_found") {
    // Even not_found is provider evidence, not permission to auto-retry.
    // Ask the person again with a fresh exact request if they still want it.
    return showRefusal("unknown", "Provider has no record for this reference. Nothing was retried.", "Ask the person again with a fresh exact request only if they still want it.");
  }
  return showRefusal("unknown", "Provider could not confirm the outcome yet. Nothing was retried.", "Reconcile again later by the same reference; never auto-retry the write.");
}
