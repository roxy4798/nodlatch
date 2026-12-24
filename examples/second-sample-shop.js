// Second sample shop, local only. This is NOT a third-party adopter,
// NOT a real shop, and moves no money. It shows the provider-side checks
// a real shop must still enforce after Nodlatch approval: exact catalog
// price, exact approved total, one idempotency reference, and lookup for
// unknown-write reconciliation.
export const SECOND_SAMPLE_SHOP = Object.freeze({
  label: "Second Sample Shop (local example only)",
  sample: true,
  realMoney: false,
  catalog: Object.freeze({
    notebooks: { name: "Notebooks", priceCents: 650 },
    pencils: { name: "Pencils", priceCents: 280 },
    envelopes: { name: "Envelopes", priceCents: 410 }
  })
});

export function createSecondSampleShop() {
  const ordersByReference = new Map();
  return {
    label: SECOND_SAMPLE_SHOP.label,
    quote({ item, quantity }) {
      const product = SECOND_SAMPLE_SHOP.catalog[item];
      if (!product || ![1, 2, 3].includes(quantity)) return { ok: false, code: "invalid_request" };
      return { ok: true, item, quantity, totalCents: product.priceCents * quantity };
    },
    placeApprovedOrder({ reference, item, quantity, approvedTotalCents, limitCents }) {
      if (!reference) return { ok: false, code: "invalid_request", reason: "reference required" };
      if (ordersByReference.has(reference)) {
        return { ok: true, duplicatePrevented: true, order: ordersByReference.get(reference) };
      }
      const quote = this.quote({ item, quantity });
      if (!quote.ok) return quote;
      if (quote.totalCents !== approvedTotalCents) {
        return { ok: false, code: "changed_after_yes", reason: "Approved total does not match catalog total." };
      }
      if (quote.totalCents > limitCents) {
        return { ok: false, code: "over_limit", reason: "Total is above the person's limit." };
      }
      const order = { reference, item, quantity, totalCents: quote.totalCents, sample: true, status: "completed" };
      ordersByReference.set(reference, order);
      return { ok: true, duplicatePrevented: false, order };
    },
    reconcile(reference) {
      const order = ordersByReference.get(reference);
      return order ? { status: "completed", receipt: order } : { status: "not_found" };
    }
  };
}
