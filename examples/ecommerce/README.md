# E-commerce Example

Demonstrates protecting a session-based Express storefront using:

- `fromExpressSession()` identity adapter (`@ztfjs/express-mw/adapters`)
- `reportLoginFailure()`, `reportLoginSuccess()`, and `sendRateLimit()` brute-force hooks (`HTTP 429` + `Retry-After`)
- Keyed HMAC-SHA256 account hashing (`ZTF_ACCOUNT_HASH_KEY`)
- Configurable `RiskConfig` (`riskActions: { low: "allow", medium: "step-up", high: "deny", critical: "deny" }`)
- Single-use step-up grant protection for `POST /api/account/security`

> Synthetic demo data only. Never use these demo passwords in real systems.

## Run

```bash
npm run build:libs
node examples/ecommerce/server.mjs
```

Demo accounts (loopback only, port `3102` by default):

- `buyer@shop.example` / `demo-buyer-pw` (`customer`)
- `admin@shop.example` / `demo-admin-pw` (`store-admin`)
