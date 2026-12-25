# Changelog

Local versioning only. Nodlatch is not published to npm and no public
repository release is claimed. Versions follow semver intent: error
codes keep their meaning within a major version.

## Unreleased — state resilience

- Refresh recovery restores consent/paused/unknown/receipt context in the
  same tab session for 10 minutes; approval is never restored.
- Multi-tab pattern/rule sync notice, corrupt/full/private storage
  fallback, clock-skew warning, offline/retry consistency, background
  resume expiry check, gentle expiry warning, and double-click race lock.

## 0.2.1 — 2026-12-25

- WebMCP fallback compatibility matrix and copy-paste helper
  (`examples/webmcp-fallback.js`): absent, document, navigator,
  partial and changed-shape browsers all keep the normal page flow;
  no approve tool in any mode.
- Unknown-write cookbook (`examples/unknown-cookbook.js`): pending
  copy, reconcile by reference, never auto-retry.
- Second Sample Shop local example (`examples/second-sample-shop.js`),
  clearly sample only, no third-party adopter and no real money.
- Timed scripted quickstart walkthrough
  (`quickstart-walkthrough.mjs`), honestly labelled not a first-time
  human developer trial.
- Local draft publish-readiness approval checklist and feedback
  template; package remains private, nothing published.

## 0.2.0 — 2026-12-25

- Developer quickstart (`DEVELOPER.md`, 5 minutes, copy-paste guard).
- TypeScript declarations (`nodlatch.d.ts`).
- JSON Schema for guard options/results and provider manifests
  (`nodlatch.schema.json`).
- Stable error taxonomy: every `guardCapability` result now carries
  `code`, `retryable`, and `nextAction`; `classifyGuardResult` and
  `NODLATCH_ERRORS` exported. `unknown` writes stay non-retryable.
- Developer test kit (`developer-test-kit.mjs`) with offline checks
  and an external MCP client smoke mode.
- Copy-paste example (`examples/guard-example.js`).

## 0.1.0 — 2026-12-24

- Exact-consent latch: signed manifest, signed stop list, pinned
  approval, signed receipt, hash-chained decision record.
- Sample Shop write demo and Harbor Booking read-only second example.
- MCP baseline at `/api/mcp`; WebMCP propose/record tools, no approve
  tool. BYOK free presets with memory-only key default.
