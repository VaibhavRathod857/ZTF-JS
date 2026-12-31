# Implementation report (2026-12-22)

## Results
| Check | Before | After |
|---|---|---|
| `tsc -b` + dashboard build | pass | pass |
| Vitest (with Redis + MongoDB 7.0) | 98 passed | 155 passed, 0 skipped |
| Without MongoDB | 94 passed, 4 skipped | MongoDB tests skip |
| Consumer install from packed tarballs | pass | pass (includes `ztf-js`) |
| Dashboard browser smoke test | pass | pass (includes devices, sessions, events) |
| `npm audit --omit=dev` | 0 | 0 |
Not run: Docker / docker compose, linting (no linter configured), penetration test.

## Behaviour changes to existing code
- New risk level `critical` (score >= 90); policies allowing access now lose to it.
- `FailureLimiter` moved to `ztf-sdk` (still exported by `ztf-policy-service`).
- Audit events gain type `security`.
- Node requirement for `ztf-express-mw` / `ztf-js` is now >= 20.19.
- docker-compose Redis now persists data and never evicts.

## Implemented
Token/session verification and revocation, device registration and trust, TOTP step-up, risk gates, XSS headers/detection/
sanitizing/validation, CSRF, distributed brute-force protection, admin API, CLI commands, dashboard pages, `ztf-js` package.

## Not implemented
WebAuthn/hardware-bound device keys, MFA recovery codes, user notifications, database migrations (none needed: new state is in
Redis, and the MongoDB schema change only widens allowed values). See SECURITY_FEATURES.md for limitations.

## Run
    npm ci && npm run build && npx vitest run
    JWT_SECRET=$(openssl rand -hex 32) DEMO_PASSWORD=choose-one npm run start:secure -w ztf-express-demo

## Files
- modified: .env.example
- modified: README.md
- modified: docker-compose.yml
- modified: docs/ARCHITECTURE.md
- new: docs/IMPLEMENTATION_REPORT.md
- modified: docs/SECURITY.md
- new: docs/SECURITY_FEATURES.md
- modified: docs/TESTING.md
- modified: examples/express-demo/package.json
- new: examples/express-demo/src/secure-server.ts
- modified: examples/express-demo/tsconfig.json
- modified: package-lock.json
- modified: package.json
- modified: packages/ztf-cli/src/index.ts
- modified: packages/ztf-cli/src/templates.ts
- modified: packages/ztf-dashboard/src/App.tsx
- modified: packages/ztf-dashboard/src/api.ts
- modified: packages/ztf-dashboard/src/styles.css
- modified: packages/ztf-express-mw/package.json
- modified: packages/ztf-express-mw/src/index.ts
- modified: packages/ztf-express-mw/src/jwt.ts
- new: packages/ztf-express-mw/src/security.ts
- new: packages/ztf-js
- modified: packages/ztf-policy-service/src/audit.ts
- modified: packages/ztf-policy-service/src/auth.ts
- modified: packages/ztf-policy-service/src/bin.ts
- modified: packages/ztf-policy-service/src/context-collector.ts
- modified: packages/ztf-policy-service/src/decision-service.ts
- modified: packages/ztf-policy-service/src/index.ts
- modified: packages/ztf-policy-service/src/risk-assessor.ts
- new: packages/ztf-policy-service/src/security
- modified: packages/ztf-policy-service/src/server.ts
- modified: packages/ztf-sdk/src/errors.ts
- new: packages/ztf-sdk/src/failure-limiter.ts
- modified: packages/ztf-sdk/src/index.ts
- new: packages/ztf-sdk/src/security.ts
- modified: packages/ztf-sdk/src/server.ts
- modified: packages/ztf-sdk/src/types.ts
- modified: scripts/consumer-test.mjs
- modified: scripts/dashboard-smoke.mjs
- modified: tests/mongo.integration.test.ts
- new: tests/security.attacks.test.ts
- new: tests/security.distributed.test.ts
- new: tests/security.helpers.ts
- new: tests/security.verification.test.ts
- modified: tsconfig.json
- modified: vitest.config.ts
