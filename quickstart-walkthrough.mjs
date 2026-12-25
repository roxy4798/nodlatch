// Timed scripted quickstart walkthrough. Honest label: this is a script,
// not a first-time human developer and not proof of a 5-minute human trial.
// It times the mechanical steps a developer copies: read quickstart markers,
// import the module, classify errors, exercise WebMCP fallback shapes,
// run the unknown cookbook, and place/reconcile a second-sample-shop order.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { performance } from "node:perf_hooks";
import { classifyGuardResult, NODLATCH_ERRORS, NODLATCH_VERSION } from "./nodlatch.js";
import { registerWebMcpFallback } from "./examples/webmcp-fallback.js";
import { handleGuardResult } from "./examples/unknown-cookbook.js";
import { createSecondSampleShop, SECOND_SAMPLE_SHOP } from "./examples/second-sample-shop.js";

const started = performance.now();
const steps = [];
async function step(name, fn) {
  const t0 = performance.now();
  const detail = await fn();
  steps.push({ name, ms: Math.round(performance.now() - t0), detail });
}

await step("read quickstart markers", async () => {
  const dev = await readFile(new URL("./DEVELOPER.md", import.meta.url), "utf8");
  for (const mark of ["compatibility matrix", "Unknown-write cookbook", "Second Sample Shop", "scripted", "not a first-time human"]) {
    assert.ok(dev.includes(mark), `DEVELOPER.md missing ${mark}`);
  }
  return `${dev.length} chars`;
});
await step("import module and classify unknown", async () => {
  assert.equal(NODLATCH_VERSION, "0.2.1");
  assert.equal(classifyGuardResult({ ok: false, decision: "unknown" }), "unknown");
  assert.equal(NODLATCH_ERRORS.unknown.retryable, false);
  return "unknown non-retryable";
});
await step("webmcp absent fallback", async () => {
  let shown = null;
  const result = registerWebMcpFallback({
    document: {}, navigator: {}, propose: () => {}, readRecord: () => [],
    showNormalFlow: info => { shown = info.reason; }
  });
  assert.equal(result.mode, "normal_page");
  assert.equal(result.approveTool, null);
  assert.equal(shown, "webmcp_unavailable");
  return "normal page kept";
});
await step("webmcp partial registration fallback", async () => {
  const registered = [];
  const result = registerWebMcpFallback({
    document: { modelContext: { registerTool(tool) {
      if (tool.name === "get_decision_record") throw new Error("partial");
      registered.push(tool.name);
    } } },
    navigator: {}, propose: () => {}, readRecord: () => [], showNormalFlow: () => {}
  });
  assert.deepEqual(registered, ["propose_grocery_order"]);
  assert.equal(result.mode, "webmcp_plus_normal_page");
  assert.equal(result.approveTool, null);
  return "propose only, no approve";
});
await step("second sample shop exact total and reconcile", async () => {
  assert.equal(SECOND_SAMPLE_SHOP.sample, true);
  assert.equal(SECOND_SAMPLE_SHOP.realMoney, false);
  const shop = createSecondSampleShop();
  const quote = shop.quote({ item: "notebooks", quantity: 2 });
  assert.equal(quote.totalCents, 1300);
  const placed = shop.placeApprovedOrder({
    reference: "sample-ref-1", item: "notebooks", quantity: 2,
    approvedTotalCents: 1300, limitCents: 1500
  });
  assert.equal(placed.ok, true);
  const duplicate = shop.placeApprovedOrder({
    reference: "sample-ref-1", item: "notebooks", quantity: 2,
    approvedTotalCents: 1300, limitCents: 1500
  });
  assert.equal(duplicate.duplicatePrevented, true);
  const changed = shop.placeApprovedOrder({
    reference: "sample-ref-2", item: "notebooks", quantity: 2,
    approvedTotalCents: 1299, limitCents: 1500
  });
  assert.equal(changed.code, "changed_after_yes");
  return "exact total, duplicate prevented";
});
await step("unknown cookbook reconciles without retry", async () => {
  const shop = createSecondSampleShop();
  shop.placeApprovedOrder({
    reference: "sample-ref-unknown", item: "pencils", quantity: 1,
    approvedTotalCents: 280, limitCents: 1000
  });
  let pending = null, receipt = null, refusal = null;
  await handleGuardResult(
    { ok: false, code: "unknown", reference: "sample-ref-unknown" },
    {
      reconcile: ({ reference }) => shop.reconcile(reference),
      showPending: info => { pending = info; },
      showReceipt: value => { receipt = value; },
      showRefusal: (...args) => { refusal = args; }
    }
  );
  assert.equal(pending.retryable, false);
  assert.equal(receipt.reference, "sample-ref-unknown");
  assert.equal(refusal, null);
  return "reconciled by reference";
});

const totalMs = Math.round(performance.now() - started);
for (const s of steps) console.log(`STEP ${s.ms}ms ${s.name} — ${s.detail}`);
console.log(`PASS scripted quickstart walkthrough in ${totalMs}ms (scripted only; not a first-time human developer trial)`);
assert.ok(totalMs < 5 * 60 * 1000, "scripted walkthrough exceeded 5 minutes");
