# Nodlatch

Exact-consent latch for agent actions. Your agent wants to buy. You say
yes — once, for that exact order, under your limit. Anything changed,
over limit, revoked or copycat fails closed: nothing runs.

Live sample: https://nodlatch.vercel.app
Source: https://github.com/roxy4798/nodlatch

## Install

```sh
npm install nodlatch
```

No runtime dependencies. Or copy `nodlatch.js`, `adopt-trust-gate.js`,
`trust-gate.js` and `safe-fetch.js` to static hosting.

## One guarded call

```js
import { guardCapability } from "nodlatch";

const call = await guardCapability({
  manifestUrl: "https://harbor-booking-agent.vercel.app/agent-manifest.json",
  capability: "read tour availability",
  args: { date: "2026-12-25", guests: 2 },
  effect: "read",
  approve: request => showExactConsent(request)
});

if (call.ok) showResult(call.receipt.result);
else showRefusal(call.code, call.reason, call.nextAction);
call.revoke();
```

Full 5-minute quickstart, error codes, provider side, WebMCP fallback
and the unknown-write cookbook: see `DEVELOPER.md` and `examples/`.

## Honest limits

- The live demo is a sample shop: no real money, card, account or
  delivery. This package does not move money or enforce payment.
- A domain-bound publisher key proves control of that domain's key,
  not legal identity. It is not a CA or DID.
- A signed receipt proves one exact sample approval and its result
  were not changed. It does not prove a person, company, payment or
  delivery.
- First visit is trust-on-first-use; pin the publisher fingerprint
  and compare it through a trusted channel.
- No adopter is claimed and there has been no independent audit.
- Providers must still enforce their own prices, stock, payment and
  endpoint authorization.

## Support

GitHub Issues, best effort, no SLA:
https://github.com/roxy4798/nodlatch/issues
Never paste API keys, private keys or receipts with personal data in
a public issue.

## License

MIT, Copyright (c) 2026 Nexo. See `LICENSE`.
