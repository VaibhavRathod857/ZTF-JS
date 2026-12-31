# SaaS / FinTech Example

Demonstrates protecting an OIDC-authenticated Express API using:

- **Upstream RS256 signature, issuer, audience, and expiry verification** via `jsonwebtoken` **before** calling `fromOidcClaims({ claimsVerified: true, ... })`
- Configurable `RiskConfig` + `maxRiskLevel` / `minRiskLevel` policies in [policies.json](policies.json)
- `sensitiveActions` (`transfers:approve` with `{ requireStepUp: true, points: 35 }`) + single-use `X-ZTF-Step-Up-Grant`
- Real audit summary endpoint (`GET /api/audit-summary`) reading from `auditStore`

> **Important:** `fromOidcClaims()` does **not** verify JWT signatures. Production apps must verify tokens against their IdP's JWKS before invoking `fromOidcClaims()`. Synthetic demo data and ephemeral RS256 keys only.

## Run

```bash
npm run build:libs
node examples/saas-fintech/server.mjs
```

Listens on `http://127.0.0.1:3103` by default. Mint a synthetic demo RS256 ID token via `POST /demo/oidc-token` (demo only — never expose such an endpoint in production).
