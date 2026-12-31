# Testing

| Command | What it runs |
|---|---|
| `npm run build:libs` | `tsc -b` for sdk, middleware, policy service, CLI, demo (type-checks everything) |
| `npm run build -w ztf-dashboard` | Type-check + Vite build of the dashboard |
| `npm test` | Vitest: all suites below (needs `redis-server` on PATH for the Redis suite) |
| `npm run test:consumer` | Packs the five publishable packages, installs the tarballs into a clean temp project, checks exports, runs `ztf init`, runs an app + PDS from the installed packages |
| `bash scripts/demo.sh` | Real processes (Redis, PDS, demo app); asserts the ten required behaviours |
| `node scripts/dashboard-smoke.mjs` | Real Chromium against a real PDS and the built dashboard |
| `npm run bench` | Measurements → `docs/BENCHMARKS.md` |
| `MONGODB_TEST_URI=mongodb://localhost:27017/ztf_test npx vitest run tests/mongo` | Real-MongoDB audit store tests (skipped without the variable) |

## Coverage by area
- **Policy schema** (`packages/ztf-sdk/test`): valid/invalid policies, unknown keys, injection-shaped values, `__proto__`, duplicate IDs, request IDs.
- **Engine** (`packages/ztf-policy-service/test`): RBAC, ABAC, ownership, risk bounds, default-deny, DENY-overrides-ALLOW, priority, disabled policies, wildcard matching; ContextCollector validation; cache-key determinism and sensitivity; risk escalation and window expiry; policy-store versioning and rollback on persist failure.
- **PEP + PDS integration** (`tests/pep.integration.test.ts`, real HTTP): 401/403/200, malformed identity, self-asserted roles ignored, default-deny, policy change flips decisions, cache hits audited, no cross-principal cache leakage, no secrets in audit, request-ID handling, and every fail-closed path (PDS down, wrong key, garbage reply, mismatched request ID, timeout, 5xx claiming ALLOW, guard without `ztf()`, throwing resolver, custom error handler).
- **PDS server** (`tests/pds.server.test.ts`): service vs admin key separation, auditor read-only, brute-force throttling, input validation and size limit, policy administration with audit, audit filtering/pagination/injection rejection, stats, audit-store failure in both modes, risk feedback loop.
- **Redis** (`tests/redis.test.ts`, real `redis-server`): caching, invalidation on policy change, outage (killed mid-test) with correct decisions, recovery, corrupted entries ignored.
- **CLI** (`tests/cli.test.ts`): `init` non-clobbering, validation exit codes, status/list/audit/doctor against a live PDS, no secret output, failure messages, admin key never sent to config-file or plain-http targets, terminal-escape stripping.
- **Startup hardening** (`tests/bin.test.ts`, needs a prior build): the real `ztf-pds` binary refuses short/placeholder/malformed keys.
- **Regression tests from the independent review**: valid keys survive lock-out attempts and spoofed `X-Forwarded-For`; DENY attribute type leniency; stalled-body timeout; bounded risk-assessor cost; control characters rejected in `/v1/events`.
- **Consumer install** (`scripts/consumer-test.mjs`), **demo** (`scripts/demo.sh`), **dashboard in a browser** (`scripts/dashboard-smoke.mjs`).

## Known gaps (not verified)
- **Multi-replica behavior** and **load beyond the single-machine benchmark** are untested.
- **`scripts/demo.sh`** is bash-only and was not run directly on Windows (its full flow was verified via Node and Docker Compose).
- No browser tests beyond the smoke script (no visual-regression or accessibility audit).
- No dedicated penetration test or third-party review has been performed.
- No linter is configured; strict `tsc -b` is the static check.

## Security feature tests
`npx vitest run` includes `tests/security.verification|attacks|distributed.test.ts` (needs `redis-server` on PATH).
MongoDB tests run when `MONGODB_TEST_URI` is set. Also: `npm run build`, `npm run test:consumer`,
`node scripts/dashboard-smoke.mjs`, and `docker compose up --build`.
Latest run (2026-12-22, Node 22.19.0, Vitest 4.1.12, Redis, MongoDB 8.0.13 local + MongoDB 7 Docker Compose, Chromium 131): 155 passed, 0 failed, 0 skipped; Docker Compose stack and dashboard smoke test passed; `npm audit` and `npm audit --omit=dev` both reported 0 vulnerabilities.
