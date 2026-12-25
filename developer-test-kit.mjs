// Nodlatch developer test kit. No dependencies, no key, Rp0.
//   node developer-test-kit.mjs
//     Offline: error taxonomy, schema shape, example and docs markers.
//   node developer-test-kit.mjs --mcp https://nodlatch.vercel.app/api/mcp
//     Also acts as an external MCP client over HTTP: initialize,
//     tools/list, one read tools/call, one consent tool refused.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { guardCapability, classifyGuardResult, NODLATCH_ERRORS, NODLATCH_VERSION } from "./nodlatch.js";
import { registerWebMcpFallback } from "./examples/webmcp-fallback.js";
import { handleGuardResult } from "./examples/unknown-cookbook.js";
import { createSecondSampleShop, SECOND_SAMPLE_SHOP } from "./examples/second-sample-shop.js";

const here = new URL(".", import.meta.url);
const read = rel => readFile(new URL(rel, here), "utf8");

// Taxonomy: every code has retryable + nextAction; unknown never retries.
assert.equal(NODLATCH_VERSION, "0.2.1");
for (const [code, meta] of Object.entries(NODLATCH_ERRORS)) {
  assert.equal(typeof meta.retryable, "boolean", code);
  assert.ok(meta.nextAction.length > 10, code);
}
assert.equal(NODLATCH_ERRORS.unknown.retryable, false);
const cases = [
  [{ ok: true }, "ok"],
  [{ ok: false, reason: "Visitor did not approve this exact capability, so nothing ran." }, "consent_denied"],
  [{ ok: false, reason: "Total is over your limit." }, "over_limit"],
  [{ ok: false, reason: "Manifest digest mismatch after approval." }, "changed_after_yes"],
  [{ ok: false, reason: "Revocation freshness denied: revocation list is stale (expiresAt passed); fail closed" }, "expired"],
  [{ ok: false, reason: "Provider is revoked on the signed stop list." }, "revoked"],
  [{ ok: false, reason: "Execution URL origin does not match provider origin; fail closed." }, "origin_mismatch"],
  [{ ok: false, reason: "Publisher identity proof could not be verified; fail closed." }, "proof_unverified"],
  [{ ok: false, reason: "Provider manifest unavailable; fail closed." }, "provider_unavailable"],
  [{ ok: false, reason: "manifestUrl must use https; fail closed." }, "invalid_request"],
  [{ ok: false, decision: "unknown", reason: "Outcome unknown after the approved write timed out." }, "unknown"]
];
for (const [input, code] of cases) assert.equal(classifyGuardResult(input), code, JSON.stringify(input));

// Wrapper attaches code/retryable/nextAction and still fails closed.
const denied = await guardCapability({ capability: "", approve: () => true });
assert.equal(denied.ok, false);
assert.equal(denied.code, "invalid_request");
assert.equal(typeof denied.retryable, "boolean");
assert.ok(denied.nextAction.length > 10);

// Schema parses and agrees with the taxonomy.
const schema = JSON.parse(await read("nodlatch.schema.json"));
assert.deepEqual(schema.$defs.errorCode.enum, Object.keys(NODLATCH_ERRORS));
assert.ok(schema.$defs.guardOptions.required.includes("capability"));
assert.ok(schema.$defs.guardResult.required.includes("code"));

// Types, quickstart, changelog, example agree on version and flow.
const dts = await read("nodlatch.d.ts");
for (const mark of ["GuardOptions", "GuardResult", "NodlatchErrorCode", "guardCapability"]) assert.ok(dts.includes(mark), mark);
const dev = await read("DEVELOPER.md");
for (const mark of ["5 minutes", "guardCapability", "unknown", "consent_required", "propose_grocery_order", "developer-test-kit.mjs", "compatibility matrix", "Unknown-write cookbook", "Second Sample Shop", "not a first-time human", "PUBLISH-READINESS.md", "FEEDBACK-TEMPLATE.md"]) assert.ok(dev.includes(mark), mark);
assert.ok((await read("CHANGELOG.md")).includes("0.2.1"));
assert.ok((await read("examples/guard-example.js")).includes("guardCapability"));
assert.ok((await read("PUBLISH-READINESS.md")).includes("DRAFT ONLY"));
assert.ok((await read("PUBLISH-READINESS.md")).includes("private: true"));
assert.ok((await read("FEEDBACK-TEMPLATE.md")).includes("no public issue tracker"));
assert.ok((await read("quickstart-walkthrough.mjs")).includes("not a first-time human"));

// WebMCP fallback: absent and partial shapes keep normal page, no approve.
const absent = registerWebMcpFallback({ document: {}, navigator: {}, propose: () => {}, readRecord: () => [], showNormalFlow: () => {} });
assert.equal(absent.mode, "normal_page");
assert.equal(absent.approveTool, null);
const partial = registerWebMcpFallback({
  document: { modelContext: { registerTool(tool) { if (tool.name === "get_decision_record") throw new Error("partial"); } } },
  navigator: {}, propose: () => {}, readRecord: () => [], showNormalFlow: () => {}
});
assert.equal(partial.mode, "webmcp_plus_normal_page");
assert.equal(partial.approveTool, null);

// Second sample shop + unknown cookbook reconcile without retry.
assert.equal(SECOND_SAMPLE_SHOP.sample, true);
assert.equal(SECOND_SAMPLE_SHOP.realMoney, false);
const shop = createSecondSampleShop();
assert.equal(shop.placeApprovedOrder({ reference: "kit-1", item: "pencils", quantity: 2, approvedTotalCents: 560, limitCents: 1000 }).ok, true);
assert.equal(shop.placeApprovedOrder({ reference: "kit-1", item: "pencils", quantity: 2, approvedTotalCents: 560, limitCents: 1000 }).duplicatePrevented, true);
assert.equal(shop.placeApprovedOrder({ reference: "kit-2", item: "pencils", quantity: 2, approvedTotalCents: 559, limitCents: 1000 }).code, "changed_after_yes");
let receipt = null;
await handleGuardResult({ ok: false, code: "unknown", reference: "kit-1" }, {
  reconcile: ({ reference }) => shop.reconcile(reference),
  showPending: info => assert.equal(info.retryable, false),
  showReceipt: value => { receipt = value; },
  showRefusal: () => assert.fail("unknown completed order must reconcile")
});
assert.equal(receipt.reference, "kit-1");
console.log("PASS developer test kit (offline): taxonomy, wrapper, schema, types, quickstart, WebMCP fallback, unknown cookbook, second sample shop");

const mcpIndex = process.argv.indexOf("--mcp");
if (mcpIndex !== -1) {
  const endpoint = process.argv[mcpIndex + 1];
  assert.ok(endpoint?.startsWith("https://"), "--mcp needs an https endpoint");
  let id = 0;
  const rpc = async (method, params = {}) => {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params })
    });
    assert.equal(res.status, 200, `${method} HTTP ${res.status}`);
    return res.json();
  };
  const init = await rpc("initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "nodlatch-developer-test-kit", version: NODLATCH_VERSION } });
  assert.equal(init.result.serverInfo.name, "nodlatch");
  assert.equal(init.result.protocolVersion, "2025-03-26");
  const listed = await rpc("tools/list");
  const names = listed.result.tools.map(t => t.name);
  for (const name of ["list_agents", "verify_agent", "evaluate_request", "get_audit_log", "issue_trust_badge", "revoke_trust_badge"]) assert.ok(names.includes(name), name);
  const readCall = await rpc("tools/call", { name: "list_agents", arguments: {} });
  assert.notEqual(readCall.result.isError, true, "read tool must execute on sample data");
  const writeCall = await rpc("tools/call", { name: "issue_trust_badge", arguments: {} });
  assert.equal(writeCall.result.isError, true);
  assert.equal(writeCall.result.structuredContent.status, "consent_required");
  assert.equal(writeCall.result.structuredContent.executed, false);
  console.log(`PASS MCP external-client smoke: initialize, tools/list (${names.length} tools), read call, consent tool refused at ${endpoint}`);
}
