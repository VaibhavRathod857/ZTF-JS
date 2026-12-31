# ZTF-JS Universal Integration Guide

ZTF-JS is an application-independent Zero Trust authorization framework for Express 5 applications (Node.js `>= 20.19`). The host application keeps full ownership of registration, passwords, primary authentication, roles, and business data.

---

## 1. Architecture & Responsibility Matrix

```mermaid
flowchart LR
  subgraph Host["Host Express Application"]
    Auth["Primary Auth\n(passwords / session / IdP / OIDC)"]
    Adapter["Identity Adapter\n(@ztfjs/express-mw/adapters)"]
    PEP["PEP: ztf() + requireZtfAccess()\n+ login hooks + /ztf routes"]
  end
  subgraph PDS["Policy Decision Service (ztf-pds or embedded @ztfjs/core)"]
    CC["ContextCollector"]
    SS["SecurityService\n(sessions, devices, challenges,\ngrants, MFA, HMAC brute-force)"]
    RE["Configurable RiskAssessor\n(process-local per replica)"]
    PE["PolicyEngine\n(DENY > ALLOW, default-deny,\nrequireStepUp)"]
    AL["AuditLogger"]
  end
  Auth --> Adapter --> PEP
  PEP -- "service key: /v1/*" --> PDS
  SS <--> Redis["Redis (ztf:sec:*)\nLua: ATTEMPT_CHECK, DECR_IF_POSITIVE,\nCONSUME_CHALLENGE, CONSUME_GRANT"]
  AL <--> Mongo["MongoDB (ztf_audit_events)"]
  UI["Optional Dashboard\n(ztf-dashboard)"] -. "admin/auditor key: /admin/*" .-> PDS
```

```mermaid
sequenceDiagram
  participant C as Client
  participant H as Host App (PEP)
  participant P as PDS (SecurityService + PolicyEngine)
  participant R as Redis
  C->>H: POST /resource/action (no grant)
  H->>P: POST /v1/decide
  P-->>H: DENY (DENY_STEP_UP_REQUIRED)
  H-->>C: 403 ZTF_STEP_UP_REQUIRED
  C->>H: POST /ztf/step-up/challenges { resource, action, resourceAttributes }
  H->>P: requestStepUpChallenge()
  P->>R: SET schal:<id> (SHA-256 only, TTL 300s)
  P-->>C: { challengeId, challengeToken, resourceHash }
  C->>H: POST /ztf/step-up/challenges/:id/verify { method, code | cookie }
  H->>P: verifyStepUpChallenge()
  P->>R: Lua CONSUME_CHALLENGE + SET sgrant:<id> (SHA-256 only, TTL 60s)
  P-->>C: { grant }
  C->>H: POST /resource/action + X-ZTF-Step-Up-Grant: <grant>
  H->>P: POST /v1/decide (bypasses cache)
  P->>P: Re-evaluate identity, session, device, policy, risk
  alt ALLOW and non-critical risk
    P->>R: Lua CONSUME_GRANT (checks secretHash + user/session/action/resource/resourceHash/device)
    P-->>H: ALLOW
    H-->>C: 200 OK
  else DENY or critical risk
    P-->>H: DENY (grant NOT consumed)
    H-->>C: 403
  end
```

### Who Owns What

| Component | Responsible For |
|---|---|
| **Host Application** | User registration, password hashing & verification, primary login, upstream OIDC/JWT signature verification, role names, database schemas, business logic, output encoding, TLS termination, accurate Express `trust proxy` |
| **ZTF-JS** | Fail-closed PEP (`ztf()`, `requireZtfAccess()`), identity normalization adapters, RBAC/ABAC default-deny `PolicyEngine` (`DENY` > `ALLOW`), `Policy.requireStepUp`, configurable `RiskAssessor`, session/token revocation, trusted-device management & approval challenges, single-use step-up grants, keyed HMAC-SHA256 brute-force protection, TOTP MFA (AES-256-GCM), XSS/CSRF helpers, CLI, audit logging |
| **Redis (required for multi-instance / production)** | Distributed sessions, revocation markers, device status, pairing/step-up challenges, single-use grants, brute-force counters/lockouts (all atomic Lua scripts under `ztf:sec:*`), and optional decision cache |
| **MongoDB (required for durable audit)** | Persistent, append-only `ztf_audit_events` collection (`ZTF_AUDIT_MODE=required` fails closed if MongoDB is unreachable) |
| **Dashboard (optional)** | Read/manage policies, audit logs, decisions, risk monitoring, devices, and sessions over `/admin/*`. Headless deployments support 100% of core security features without running `ztf-dashboard` |

---

## 2. Installation Guide

Requirements: **Node.js `>= 20.19`**, **Express `^5.0.0`**. Packages are not yet published to npm; build and pack locally:

```bash
npm install && npm run build:libs
# Pack the 5 publishable packages into ./packs/
mkdir -p packs
for pkg in ztf-sdk ztf-express-mw ztf-policy-service ztf-cli ztf-js; do
  npm pack ./packages/$pkg --pack-destination ./packs
done
# Install into your independent Express app
npm install ./packs/*.tgz express@^5 jsonwebtoken@^9
```

`jsonwebtoken` is optional (required only for `@ztfjs/express-mw/jwt` or your own JWT verification).

---

## 3. Quick-Start Guide

**Option A — Single-package embedded mode (`@ztfjs/core`):** Best for monoliths or local evaluation.

```js
import express from "express";
import { ZTF, fromExpressUser, requireZtfAccess } from "@ztfjs/core";

const ztf = new ZTF({
  jwtSecret: process.env.JWT_SECRET,            // >= 32 chars
  accountHashKey: process.env.ZTF_ACCOUNT_HASH_KEY, // dedicated HMAC key >= 32 chars
  mfaKey: process.env.ZTF_MFA_KEY,              // optional >= 32 chars (enables TOTP)
  redisUrl: process.env.REDIS_URL,              // recommended in production
  policies: [
    { id: "read-items", name: "Read items", enabled: true, effect: "ALLOW", resource: "items", actions: ["read"], conditions: { roles: ["member"] } }
  ]
});
```

**Option B — Remote Policy Decision Service (`ztf-pds` + `@ztfjs/express-mw`):** Best for microservices and central policy management.

```bash
ZTF_SERVICE_KEYS=<32+ chars> ZTF_ADMIN_KEYS=ops:admin:<32+ chars> \
ZTF_ACCOUNT_HASH_KEY=<32+ chars> REDIS_URL=redis://127.0.0.1:6379 \
MONGODB_URI=mongodb://127.0.0.1:27017/ztf ZTF_POLICY_FILE=./policies.json \
npx ztf-pds
```

---

## 4. Express Integration & Middleware Order

1. Body parser (`express.json()`)
2. Security headers / CSRF / XSS helpers (`xssProtection()`, `csrfProtection()` if cookie-based)
3. **Host authentication middleware** (verifies password/session/OIDC token)
4. **Identity adapter** (`fromExpressUser()`, `fromExpressSession()`, `fromOidcClaims()`, or `identityAdapter()`)
5. **`ztf()`** (or when using embedded `ZTF` with your own host auth + identity adapter, mount only the PEP handler via `const [, pep] = ztf.middleware(); app.use(pep);` so `jwtAuth()` does not overwrite `req.user`)
6. Optional self-service routes (`app.use("/ztf", ztf.routes())`)
7. Routes guarded by **`requireZtfAccess({ resource, action, resourceAttributes?, stepUp?, requireStepUpGrant? })`**

Always compute `resourceAttributes(req)` from trusted server data (never raw `req.body` or `req.query`).

---

## 5. Topic Guides

- **Identity Adapters:** [docs/RISK_AND_ADAPTERS.md](RISK_AND_ADAPTERS.md) — `VerifiedIdentity`, `fromExpressUser()`, `fromExpressSession()`, `fromOidcClaims()`, and `identityAdapter()`. **OIDC warning:** `fromOidcClaims()` does **not** verify JWT signatures; validate signature, `iss`, `aud`, `exp`, `nbf`, and `nonce` upstream before calling it.
- **Policies:** [docs/POLICIES.md](POLICIES.md) — JSON schema, `ALLOW`/`DENY`, `ownerOnly`, `maxRiskLevel`/`minRiskLevel`, and `Policy.requireStepUp` (valid on `ALLOW` policies only; strictly rejected on `DENY`).
- **Brute-Force Protection:** [docs/BRUTE_FORCE.md](BRUTE_FORCE.md) — `reportLoginFailure()`, `reportLoginSuccess()`, `sendRateLimit()`, atomic Lua `ATTEMPT_CHECK` & `DECR_IF_POSITIVE`, keyed HMAC-SHA256 `ZTF_ACCOUNT_HASH_KEY`, canonical identifiers, case sensitivity, and secret rotation.
- **Device Approval:** [docs/SECURITY_FEATURES.md](SECURITY_FEATURES.md) — TOFU first device, `pending` subsequent devices, `POST /ztf/devices/:id/approval-challenge`, trusted-device approval with HMAC-protected 6-digit pairing code, TOTP fallback, and atomic `CONSUME_CHALLENGE`.
- **Step-Up Authentication:** [docs/STEP_UP.md](STEP_UP.md) — `Policy.requireStepUp`, `sensitiveActions`, `X-ZTF-Step-Up-Grant`, `resourceHash`, atomic `CONSUME_GRANT`, and `DENY`/`CRITICAL` precedence.
- **Risk Configuration:** [docs/RISK_AND_ADAPTERS.md](RISK_AND_ADAPTERS.md) — `RiskConfig`, weights, strictly ordered thresholds, and `riskActions` (`critical` locked to `"deny"`). **Limitation:** `RiskAssessor` sliding-window counters are currently process-local per PDS replica.
- **Runnable Examples:**
  - [examples/campus-erp](../examples/campus-erp/README.md) (`fromExpressUser`, RBAC, device approval, step-up grade updates)
  - [examples/ecommerce](../examples/ecommerce/README.md) (`fromExpressSession`, brute-force hooks, risk escalation, account step-up)
  - [examples/saas-fintech](../examples/saas-fintech/README.md) (upstream RS256 OIDC verification + `fromOidcClaims`, risk policies, `sensitiveActions`, audit summary)

---

## 6. Complete Environment-Variable Reference (`ztf-pds`)

| Variable | Default | Notes |
|---|---|---|
| `ZTF_SERVICE_KEYS` | **required** | Comma-separated PEP keys (`>= 32` non-whitespace chars, non-placeholder) |
| `ZTF_ADMIN_KEYS` | **required** | Comma-separated `id:admin\|auditor:key` (`>= 32` chars, non-placeholder) |
| `ZTF_ACCOUNT_HASH_KEY` | ephemeral (mem only) | **Required when `REDIS_URL` is set** (`>= 32` chars, non-placeholder); HMAC-SHA256 account hashing |
| `ZTF_MFA_KEY` | unset | `>= 32` chars; enables AES-256-GCM TOTP MFA |
| `ZTF_CHALLENGE_KEY` | falls back to `ZTF_MFA_KEY` | `>= 32` chars; HMAC key for device-approval pairing codes |
| `ZTF_POLICY_FILE` | `./policies.json` | Policy JSON path |
| `MONGODB_URI` | unset (in-memory) | Audit storage URI |
| `REDIS_URL` | unset (in-memory) | Shared security state + decision cache |
| `ZTF_CACHE_TTL` | `30` | Decision cache TTL (seconds) |
| `ZTF_AUDIT_MODE` | `best-effort` | `required` (fail closed `503`) or `best-effort` |
| `ZTF_PDS_PORT` | `4000` | Listen port |
| `ZTF_TRUST_PROXY` | unset | Express `trust proxy` value (only trust proxies that overwrite `X-Forwarded-For`) |
| `ZTF_CORS_ORIGIN` | unset | Exact allowed browser origin for `/admin` |
| `ZTF_LOG_LEVEL` | `info` | `debug \| info \| warn \| error` |
| `ZTF_SESSION_IDLE` / `ZTF_SESSION_ABSOLUTE` / `ZTF_SESSION_MAX` | `1800` / `28800` / `5` | Session timeouts (seconds) and max concurrent sessions |
| `ZTF_DEVICE_APPROVAL_TTL` / `CODE` / `MAX_ATTEMPTS` | `300` / `true` / `5` | Trusted-device approval settings |
| `ZTF_STEP_UP_CHALLENGE_TTL` / `GRANT_TTL` / `GRANT_MODE` | `300` / `60` / `optional` | Step-up challenge/grant TTLs and mode (`optional \| required`) |
| `ZTF_SENSITIVE_ACTIONS` | `{}` | JSON map `"resource:action": { requireStepUp?, points? }` |
| `ZTF_BF_WINDOW` / `LOCKOUT` | `900` / `900` | Brute-force window & lockout duration (seconds) |
| `ZTF_BF_MAX_PAIR` / `MAX_ACCOUNT` / `MAX_IP` | `5` / `20` / `50` | Failure thresholds |
| `ZTF_BF_DELAY_AFTER` / `BASE_DELAY_MS` / `MAX_DELAY_MS` | `3` / `250` / `4000` | Progressive delay settings |
| `ZTF_BF_STUFFING_ACCOUNTS` / `DISTRIBUTED_IPS` | `10` / `10` | Credential stuffing & distributed guessing thresholds |
| `ZTF_RISK_ENABLED` / `WINDOW_MS` / `MAX_TRACKED_KEYS` | `true` / `60000` / `10000` | Risk engine toggle, window, and memory bound |
| `ZTF_RISK_RATE_MEDIUM` / `HIGH` | `60` / `120` | Request-rate thresholds |
| `ZTF_RISK_DENIALS_MEDIUM` / `HIGH` | `3` / `10` | Denial thresholds |
| `ZTF_RISK_AUTH_FAILURES_MEDIUM` / `HIGH` | `3` / `5` | Auth-failure thresholds |
| `ZTF_RISK_PROBING_RESOURCES` | `5` | Distinct denied resources threshold |
| `ZTF_RISK_LEVEL_MEDIUM` / `HIGH` / `CRITICAL` | `30` / `60` / `90` | Score-to-level boundaries (`medium < high < critical`) |
| `ZTF_RISK_WEIGHT_RATE_MEDIUM` / `HIGH` | `20` / `40` | Request-rate weights (`0..100`) |
| `ZTF_RISK_WEIGHT_DENIALS_MEDIUM` / `HIGH` | `20` / `40` | Denial weights (`0..100`) |
| `ZTF_RISK_WEIGHT_AUTH_FAILURES_MEDIUM` / `HIGH` | `20` / `40` | Auth-failure weights (`0..100`) |
| `ZTF_RISK_WEIGHT_PROBING` | `25` | Probing weight (`0..100`) |
| `ZTF_RISK_ACTION_LOW` / `MEDIUM` / `HIGH` / `CRITICAL` | `allow` / `allow` / `step-up` / `deny` | Escalation action (`CRITICAL` must remain `deny`) |

PEP env vars: `ZTF_PDS_URL`, `ZTF_SERVICE_KEY`. CLI env vars: `ZTF_PDS_URL`, `ZTF_ADMIN_KEY`.

---

## 7. Production Deployment Checklist

- [ ] Terminate TLS at the ingress/reverse proxy; never expose Redis or MongoDB publicly.
- [ ] Configure Express `trust proxy` and `ZTF_TRUST_PROXY` to match proxies that **overwrite** `X-Forwarded-For`.
- [ ] Run Redis with `--appendonly yes` and `--maxmemory-policy noeviction` so lockouts, sessions, and revocation markers survive restarts and memory pressure.
- [ ] Configure MongoDB with `ZTF_AUDIT_MODE=required` when compliance requires strict audit durability.
- [ ] Generate distinct random `>= 32`-char secrets (`openssl rand -hex 32`) for `ZTF_SERVICE_KEYS`, `ZTF_ADMIN_KEYS`, `ZTF_ACCOUNT_HASH_KEY`, `ZTF_MFA_KEY`, `ZTF_CHALLENGE_KEY`, and `JWT_SECRET`.
- [ ] Issue separate `auditor` (read-only) and `admin` keys; never embed admin or service keys in frontend code.
- [ ] Back up the policy file and MongoDB audit collection regularly.
- [ ] Account for process-local `RiskAssessor` counters when running multiple PDS replicas (use sticky routing if exact per-principal sliding windows are required).
- [ ] Note: This project has been verified with automated unit, integration, concurrency, and smoke tests; **no external penetration test or formal security certification has been performed.**

---

## 8. Migration Guide (Upgrading to Universal ZTF-JS)

- **Existing `ZTF` / `ztf()` apps:** Backward-compatible. Defaults for risk thresholds/weights/`riskActions`, `stepUpGrantMode: "optional"`, `deviceApprovalRequireCode: true`, and `ZTF_BF_*` preserve existing behavior.
- **`ztf-pds` with `REDIS_URL`:** Now requires `ZTF_ACCOUNT_HASH_KEY` (`>= 32` non-whitespace chars, non-placeholder) at startup so all replicas share one HMAC-SHA256 account-hashing key.
- **Direct `new SecurityService(redisStore, ...)` callers:** Must now pass `accountHashKey` for non-memory stores.
- **Direct `accountTag()` callers:** Signature changed from `(account)` to `(account, secret, canonical?)` (no plain SHA-256 fallback).
- **Opt-in features:** Add `Policy.requireStepUp: true`, `sensitiveActions`, `ZTF_STEP_UP_GRANT_MODE=required`, `RiskConfig`, or `@ztfjs/express-mw/adapters` incrementally.

---

## 9. Troubleshooting Guide

| Symptom | Likely Cause & Fix |
|---|---|
| `ztf-pds` exits `1`: `ZTF_ACCOUNT_HASH_KEY is required` | Set `ZTF_ACCOUNT_HASH_KEY` (`openssl rand -hex 32`) whenever `REDIS_URL` is configured |
| `ztf-pds` exits `1`: `placeholder` or `too short` | Replace example secrets with real random `>= 32`-char values |
| All guarded routes return `401` | `ztf()` mounted before auth middleware, missing identity adapter, or invalid/expired `VerifiedIdentity` |
| Guarded routes return `500 ZTF_NOT_CONFIGURED` | `ztf()` was not mounted before `requireZtfAccess()`, or `stepUp` / `requireStepUpGrant` used without `verification` |
| `403 ZTF_STEP_UP_REQUIRED` after `mfa/verify` | Operation uses `Policy.requireStepUp`, `sensitiveActions`, `requireStepUpGrant: true`, or `stepUpGrantMode: "required"`; request a challenge and send `X-ZTF-Step-Up-Grant` |
| `403` on retry with a valid `X-ZTF-Step-Up-Grant` | `DENY` policy or `high`/`critical` risk overrode the grant, grant expired (`60s` default), already consumed, or `userId`/`sessionId`/`deviceId`/`resource`/`action`/`resourceAttributes` changed |
| `429` affecting all users behind a proxy | `trust proxy` / `ZTF_TRUST_PROXY` is unset so all clients share the proxy's IP |
| `503` on guarded routes or login hooks | PDS, Redis, or MongoDB (in `required` audit mode) is unreachable; check `GET /readyz` and run `npx ztf doctor` |
| Dashboard browser requests fail CORS | Set `ZTF_CORS_ORIGIN` to the exact dashboard origin (e.g. `http://localhost:5173`) |
