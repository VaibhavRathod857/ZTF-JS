# ZTF-JS

A reusable, fail-closed **Zero-Trust authorization framework for Express applications**.

You keep your own authentication. ZTF-JS adds a Policy Enforcement Point (Express middleware) and a
Policy Decision Service (PDS) that evaluates declarative RBAC/ABAC policies with default-deny, explainable
rule-based risk scoring, optional Redis decision caching and MongoDB audit logging, plus a CLI and an admin dashboard.

> **Scope, honestly.** Installing the packages does **not** secure your app by itself. Only routes you guard with
> `requireZtfAccess()` are protected, your authentication middleware must be trustworthy, and the PDS, Redis and
> MongoDB must be deployed correctly. See [docs/SECURITY.md](docs/SECURITY.md) for what is and is not covered.
> ZTF-JS is **inspired by** the research paper "ZTF-JS: A Lightweight Zero-Trust Framework for JavaScript Full-Stack
> Applications"; it is an independent implementation and nothing here claims to reproduce the paper's results.
> No external penetration testing or formal security certification has been performed.

## Continuous verification, XSS, CSRF and brute force
Sessions, token revocation, device trust, TOTP step-up, XSS/CSRF middleware and distributed login limiting are
documented in [docs/SECURITY_FEATURES.md](docs/SECURITY_FEATURES.md), with the single-package `@ztfjs/core` setup.

## Packages

| Package | Purpose |
|---|---|
| `@ztfjs/sdk` | Types, strict policy validation, typed errors, request IDs. `@ztfjs/sdk` is browser-safe; `@ztfjs/sdk/server` has the Node clients |
| `@ztfjs/express-mw` | The PEP: `ztf()`, `requireZtfAccess()`; subpaths `@ztfjs/express-mw/jwt`, `@ztfjs/express-mw/security`, `@ztfjs/express-mw/adapters` |
| `@ztfjs/policy-service` | The PDS: ContextCollector, RiskAssessor, PolicyEngine, DecisionCache (Redis), AuditLogger (MongoDB), admin API, `ztf-pds` binary |
| `@ztfjs/core` | One-package facade: `new ZTF()` plus all middleware |
| `@ztfjs/cli` | `ztf init | status | doctor | policy validate | policy list | audit` |
| `ztf-dashboard` | React + Vite admin console (private workspace, not published) |
| `examples/express-demo` | An ordinary Express app with a small JWT login, protected with ZTF-JS |
| `examples/campus-erp` | Custom user schema + `fromExpressUser()`, RBAC/ownerOnly, device approval, step-up grade update |
| `examples/ecommerce` | Session-based storefront + `fromExpressSession()`, brute-force hooks, `RiskConfig`, step-up account change |
| `examples/saas-fintech` | Upstream RS256 OIDC verification + `fromOidcClaims()`, risk policies, `sensitiveActions`, audit summary |

## Install

The packages are not published to npm. Use the workspace (development) or pack tarballs:

```bash
git clone <this repo> && cd ztf-js
npm install && npm run build:libs
# in your own project, install from tarballs produced by `npm pack` in each packages/* directory:
npm install ./ztfjs-sdk-0.1.0.tgz ./ztfjs-express-mw-0.1.0.tgz ./ztfjs-cli-0.1.0.tgz   # + @ztfjs/policy-service to run the PDS
npm install express@^5 jsonwebtoken@^9      # peer dependencies (jsonwebtoken only for @ztfjs/express-mw/jwt)
```

Requirements: Node ≥ 20.19, Express 5. `scripts/consumer-test.mjs` verifies exactly this flow in a clean directory.

## Quick start

**1. Scaffold** (never overwrites existing files without `--force`):

```bash
npx ztf init        # ztf.config.json, policies/policies.json (customer/employee/manager/admin examples), .env.example
```

**2. Run the policy service** (see [environment variables](#policy-service-configuration)):

```bash
ZTF_SERVICE_KEYS=<32+ char key> ZTF_ADMIN_KEYS=ops:admin:<32+ char key> \
ZTF_POLICY_FILE=policies/policies.json ZTF_PDS_PORT=4000 npx ztf-pds
```

**3. Integrate** (this is the whole integration):

```ts
import express from "express";
import { ztf, requireZtfAccess } from "@ztfjs/express-mw";

const app = express();
app.use(express.json());
app.use(yourAuthenticationMiddleware);          // MUST set req.user from VERIFIED credentials
app.use(ztf({                                   // mount once, after authentication
  policyServiceUrl: process.env.ZTF_PDS_URL,
  serviceApiKey: process.env.ZTF_SERVICE_KEY
}));

app.get("/api/orders",
  requireZtfAccess({ resource: "orders", action: "read" }),
  ordersController);
```

**4. Verify**: `npx ztf doctor`, then `npx ztf audit`.

A runnable end-to-end walkthrough with curl and expected statuses: `npm run build:libs && bash scripts/demo.sh`
(see [Demo](#demo)).

## Public API

### `ztf(options?) → RequestHandler` (`@ztfjs/express-mw`)
Installs request context (`req.ztf`) and a validated `X-Request-Id`. It never blocks by itself.

| Option | Meaning |
|---|---|
| `policyServiceUrl`, `serviceApiKey` | PDS location and service key (fallback env: `ZTF_PDS_URL`, `ZTF_SERVICE_KEY`). Missing → throws at startup |
| `timeoutMs` | Per-decision timeout, default 2000 |
| `getPrincipal(req)` | Extract the principal. Default reads `req.user` (`{ id \| sub \| userId, roles \| role, attributes? }`). Read only data set by **trusted** auth code |
| `reportAuthFailures` | Forward "credentials presented but no principal" events to the PDS risk engine and audit log |
| `requestIdHeader` | Default `x-request-id`; malformed inbound values are replaced |
| `client` | Inject a custom `DecisionClient` (tests) |
| `onDecision` | Observer hook; errors in it are ignored |

### `requireZtfAccess({ resource, action, resourceAttributes? })`
Route guard. `resourceAttributes(req)` supplies attributes of the object being accessed **from your own data**
(e.g. `{ ownerId }` after loading the record). Never derive them from the request body or query.

| Outcome | Status | Body `error.code` |
|---|---|---|
| No valid authenticated principal | **401** | `ZTF_AUTHENTICATION_REQUIRED` / `ZTF_INVALID_IDENTITY` |
| PDS decided DENY (incl. default deny) | **403** | `ZTF_ACCESS_DENIED` (+ `reasonCode`) |
| No decision obtainable: PDS down, timeout, bad credentials, malformed/mismatched reply, PDS 4xx/5xx | **503** | `ZTF_DECISION_UNAVAILABLE` |
| `ztf()` not mounted before the guard, or an unexpected error | **500** (still blocked) | `ZTF_NOT_CONFIGURED` / `ZTF_INTERNAL` |
| Explicit ALLOW | calls `next()`; `req.ztf.decision` has `{ policyId, riskLevel, cached, … }` | |

Only a well-formed `ALLOW` whose `requestId` matches the request passes. The guard sends its own responses, so an
application error handler cannot turn a failure into access. Responses carry `X-Request-Id`.

### `jwtAuth({ secret, algorithms, issuer?, audience?, rolesClaim?, attributeClaims? })` (`@ztfjs/express-mw/jwt`)
Optional convenience for apps that use JWTs. `algorithms` is **required** (and `none` is rejected). Invalid tokens leave
`req.user` unset, so the guard returns 401. On its own, `jwtAuth()` performs stateless signature/claim verification
(no JWKS/key rotation); enable continuous verification via `ZTF` (or `ztf({ verification })`) for session and token revocation,
see [docs/SECURITY_FEATURES.md](docs/SECURITY_FEATURES.md).

### SDK
`@ztfjs/sdk`: `validatePolicy`, `validatePolicies`, `parsePolicyDocument`, types (`Policy`, `DecisionRequest`, …), `ZtfError` family,
`resolveRequestId`. `@ztfjs/sdk/server`: `PdsClient`, `PdsAdminClient`, `probeReadiness`, `readPolicyFile`.

## Middleware order

1. `express.json()` etc. · 2. **your authentication** · 3. **`ztf()`** · 4. routes with **`requireZtfAccess()`**.
Putting `ztf()` before authentication means guarded routes see no principal and return 401. Omitting `ztf()` makes guards return 500 (blocked).

## Policies

Declarative JSON, validated strictly (unknown fields are rejected). **Explicit DENY always beats ALLOW; no match = DENY.**
Full schema, resolution rules and examples: [docs/POLICIES.md](docs/POLICIES.md).

```json
{ "id": "orders-read", "name": "Authorized users can read orders", "enabled": true, "effect": "ALLOW",
  "resource": "orders", "actions": ["read"], "conditions": { "roles": ["customer", "admin"] } }
```

## Policy service configuration

| Variable | Default | Meaning |
|---|---|---|
| `ZTF_SERVICE_KEYS` | **required** | Comma-separated keys PEPs use for `/v1/*`. **≥32 chars**; placeholders such as `change-me…` are refused at startup (`openssl rand -hex 32`) |
| `ZTF_ADMIN_KEYS` | **required** | Comma-separated `id:role:key` (role `admin` or `auditor`; key ≥32 chars, same checks) for `/admin/*` |
| `ZTF_POLICY_FILE` | `./policies.json` | Policy file; invalid file → refuses to start; missing → no policies (deny all) |
| `MONGODB_URI` | unset | Audit storage. Unset → **in-memory, lost on restart** (warning logged) |
| `REDIS_URL` | unset | Decision cache. Unset → caching disabled |
| `ZTF_CACHE_TTL` | 30 | Cache TTL (seconds) |
| `ZTF_AUDIT_MODE` | `best-effort` | `required` = no decision unless the audit write succeeds (503); `best-effort` = buffer and continue |
| `ZTF_PDS_PORT` | 4000 | Listen port |
| `ZTF_TRUST_PROXY` | unset | Express `trust proxy` (set when behind a reverse proxy so source IPs are right). Only trust proxies that **overwrite** `X-Forwarded-For` |
| `ZTF_CORS_ORIGIN` | unset | Exact origin allowed to call `/admin` from a browser |
| `ZTF_LOG_LEVEL` | `info` | `debug|info|warn|error` (secrets are redacted) |

Endpoints: `POST /v1/decide`, `POST /v1/events` (service key) · `GET /healthz`, `GET /readyz` (public) ·
`GET /admin/{status,policies,audit,stats}` (admin or auditor) · `POST|PUT|PATCH|DELETE /admin/policies…` (admin only).

## CLI

```
ztf init [--force]          ztf status                 ztf doctor
ztf policy validate [file]  ztf policy list
ztf audit [--decision ALLOW|DENY] [--principal id] [--resource name] [--risk level] [--q text] [--limit n] [--json]
ztf sessions list|revoke|revoke-user    ztf devices list|approve|revoke
ztf security status|events|reset-mfa
```
Reads `ZTF_PDS_URL` and `ZTF_ADMIN_KEY`. The admin key is only sent over https (or to loopback), and a URL from `ztf.config.json` is honored only for loopback targets; for any other host set `ZTF_PDS_URL` explicitly (`ZTF_ALLOW_INSECURE_HTTP=1` overrides the https rule on a trusted network). Exit codes: 0 ok, 1 failure, 2 usage. Keys are never printed.

## Dashboard

```bash
ZTF_PDS_URL=http://localhost:4000 npm run dev -w ztf-dashboard     # http://localhost:5173
```
Pages: Overview, Access decisions, Audit logs, Policies (validate/create/edit/enable/disable/delete), Risk monitoring,
Service health, Configuration. Every number comes from the admin API; there is no placeholder data. Permissions are enforced by
the service (an `auditor` key can read but gets 403 on changes), not by hiding buttons. The key is kept in `sessionStorage`.

## Demo

`bash scripts/demo.sh` starts Redis, the PDS and the example app and asserts: unauthenticated → 401, authenticated-but-unauthorized → 403,
authorized → 200, unmatched → default DENY, explicit DENY beats admin ALLOW, a policy change flips the decision, audit events are queryable,
repeat decisions hit the Redis cache, and **PDS outage → 503 (never 200)**, plus a second endpoint using the same middleware.
Manual curl equivalents:

```bash
TOKEN=$(curl -s -X POST localhost:3000/login -H 'content-type: application/json' -d '{"username":"alice","password":"alice-pw"}' | jq -r .token)
curl -i localhost:3000/api/orders                                   # 401
curl -i localhost:3000/api/orders/o2 -H "authorization: Bearer $TOKEN"   # 403 (bob's order; ownerOnly policy)
curl -i localhost:3000/api/orders/o1 -H "authorization: Bearer $TOKEN"   # 200
ZTF_PDS_URL=http://localhost:4000 ZTF_ADMIN_KEY=… npx ztf audit --principal alice
```
Demo users: alice/bob (customer), erin (employee), mia (manager), root (admin), sam (suspended admin, password `<name>-pw`). **Demo credentials only.**

## Universal integration guides
- Complete guide (install, quick start, adapters, env vars, checklist, migration, troubleshooting, diagrams): [docs/UNIVERSAL_INTEGRATION.md](docs/UNIVERSAL_INTEGRATION.md)
- Brute-force protection (`reportLoginFailure` / `reportLoginSuccess`, `ZTF_BF_*`, `ZTF_ACCOUNT_HASH_KEY`): [docs/BRUTE_FORCE.md](docs/BRUTE_FORCE.md)
- Step-up authentication (`Policy.requireStepUp`, `sensitiveActions`, `X-ZTF-Step-Up-Grant`): [docs/STEP_UP.md](docs/STEP_UP.md)
- Configurable risk engine & identity adapters (`RiskConfig`, `fromExpressUser`, `fromExpressSession`, `fromOidcClaims`): [docs/RISK_AND_ADAPTERS.md](docs/RISK_AND_ADAPTERS.md)

## Tests, benchmarks, deployment

- `npm test` (unit + integration + real-Redis + CLI), `npm run test:consumer`, `bash scripts/demo.sh`, `node scripts/dashboard-smoke.mjs`: [docs/TESTING.md](docs/TESTING.md)
- `npm run bench` writes [docs/BENCHMARKS.md](docs/BENCHMARKS.md) from real measurements only.
- Docker Compose reference stack and production guidance: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- Diagrams: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · Threat model and limitations: [docs/SECURITY.md](docs/SECURITY.md)

## What is built, what you configure, what is future

| | |
|---|---|
| **Built in** | Fail-closed PEP; RBAC + ABAC (roles, principal/resource attributes, ownership, risk bounds); default-deny and DENY-overrides; strict policy validation; rule-based explainable risk scoring (incl. `critical` gate); Redis decision cache with policy-version-aware keys; audit logging with required/best-effort modes; admin API with admin/auditor roles and throttling of failed authentication; JWT helper; continuous verification, session and token revocation; device trust (`HttpOnly` bearer cookie, not hardware-bound); TOTP MFA step-up; XSS headers/detection/DOMPurify/encoding/validation helpers, CSRF protection, and distributed login brute-force protection (opt-in middleware or `ZTF` defaults); unified `@ztfjs/core` facade; CLI; dashboard |
| **You configure / integrate** | Your authentication/password verification (any provider, via `req.user` or `getPrincipal`); TLS and network isolation; MongoDB and persistent Redis (`appendonly yes`, `maxmemory-policy noeviction`); secrets management; reverse proxy / `trust proxy`; mounting XSS/CSRF/rate-limit middleware and output encoding; backups of the policy file |
| **Not implemented (future)** | WebAuthn / hardware-bound device keys, MFA recovery codes, security notifications (e-mail/SMS), SIEM export, JWKS/key rotation (OIDC signature verification must run upstream before `fromOidcClaims()`), shared (multi-replica) policy store, shared risk state (risk counters are process-local per PDS replica), per-user admin accounts/SSO, multi-tenant isolation |

## Real application integration example

An isolated Hostel Management integration copy is available at [`integrations/hostel-management`](integrations/hostel-management/README.md). It upgrades the original backend to Express 5, keeps MongoDB/JWT authentication host-owned, adds the `fromExpressUser()` adapter and ZTF policy guards to the existing protected routes, and includes local integration tests. Follow that guide from the monorepo root; it uses the local unpublished `@ztfjs/core` workspace package.
#   Z T F - J S  
 