# ZTF-JS Universal Zero Trust Framework — Phase A Architecture Audit & Design

- **Date:** 2026-12-23
- **Status:** **Design complete — awaiting approval to begin Phase B**
- **Scope:** Zero source files modified in Phase A. Zero mock data. Existing atomic Lua brute-force fix, RBAC, Redis prefix (`ztf:sec:`), MongoDB audit compatibility, and fail-closed behavior preserved.

---

## 1. Current Baseline Audit (Verified from Source)

| Area | Already Implemented | Gaps to Close for Universal Framework |
|---|---|---|
| **Architecture & Separation** | Clean monorepo: `ztf-sdk` (`.` + `./server`), `ztf-express-mw` (`.` + `./jwt` + `./security`), `ztf-policy-service` (`ztf-pds`), `ztf-cli`, `ztf-js`, optional `ztf-dashboard`. Zero password/user DB. | Needs universal integration adapters (`ztf-express-mw/adapters`) and multi-domain configuration examples. |
| **Trusted Device Management** | Registration (`HttpOnly; Secure; SameSite=Strict` 256-bit cookie, SHA-256 stored), TOFU first device, `pending` subsequent devices, admin approve/revoke, `verifyDeviceCredential()` (`timingSafeEqual` + ownership), `os`/`browser` parsing (descriptive only), `s:<id>:device` verified linking, per-device `riskScore`/`anomalyCount`/`suspicious`, deduplicated `DEVICE_SUSPICIOUS`. | Missing **self-service pending-device approval challenges** (existing trusted-device approval + TOTP fallback, short expiry, optional pairing code, atomic single-use consumption, replay/concurrency protection). |
| **Brute-Force Protection** | Atomic Redis Lua `ATTEMPT_CHECK` (10/10 distributed runs passed), `windowSeconds`/`lockoutSeconds`/`maxPerPair`/`maxPerAccount`/`maxPerIp`/`delayAfter`/`stuffingAccounts`/`distributedIps`, SHA-256 `acct:<hash>`, `LOGIN_SUCCEEDED` + privacy-safe `LOGIN_FAILED`, fail-closed `503` or `local` fallback. | Missing env-var configuration in `ztf-pds` (`ZTF_BF_*`) and clean host-app helper hooks (`reportLoginSuccess()` / `reportLoginFailure()`). |
| **Step-Up Authentication** | `stepUp: true` on `requireZtfAccess()` checks session-level `mfaAt` freshness (`stepUpTtlSeconds`, default `300s`). TOTP RFC 6238 (`AES-256-GCM` sealed, replay-protected, rate-limited). | Missing **declarative policy `requireStepUp`**, **action-sensitivity config**, **challenge issuance**, and **atomic single-use authorization grants** bound strictly to `(userId, sessionId, action, resource, resourceHash, deviceId)`. |
| **Risk Engine** | `RiskAssessor` (`low\|medium\|high\|critical`, bounded O(1) sliding counters, `critical` always denied, rule explanations stored in `AuditEvent.riskReasons`). Ignores client-provided risk scores. | Weights, thresholds, `riskActions` escalation policy, env vars (`ZTF_RISK_*`), and configurable `sensitiveActions` weights are currently hardcoded in `DEFAULT_RISK_CONFIG` / `SecurityService`. |
| **Identity Adapters** | `getPrincipal(req)` hook reading `req.user` + optional `jwtAuth()` (`algorithms` required, `"none"` refused). | Missing typed `VerifiedIdentity` contract (incl. `authState`, `authenticatedAt`, `mfaVerified`/`mfaAt`) and reusable adapters for Passport/custom `req.user`, `express-session`, and OIDC/OAuth2 claims. |
| **Users & Identity API / Dashboard** | `GET /admin/security/{status,devices,sessions}`, `POST /admin/security/users/:id/{revoke-sessions,reset-mfa}`. Dashboard optional; Phase A/B fixes applied (`0` React errors, server-side `minRiskLevel`). | Missing `GET /admin/security/users` & `/:id` (observed identities only), pagination/filters on devices & sessions, `Users & Identity` page, enriched `Devices`/`Sessions` columns, dedicated `Security events` table/tabs, and step-up/approval visibility. |

---

## 2. Universal Architecture & Trust Boundaries

```mermaid
flowchart LR
  subgraph Host["Any Host App (ERP / E-commerce / FinTech / Healthcare / SaaS)"]
    Auth["Host Primary Auth\n(passwords, SSO, OIDC, sessions)"]
    Adapters["ztf-express-mw/adapters\nVerifiedIdentity → req.user + req.ztfAuth"]
    PEP["PEP: ztf() + requireZtfAccess()\n+ stepUp + login hooks"]
  end
  subgraph PDS["Policy Decision Service (optional remote / embedded via ztf-js)"]
    CC["ContextCollector"]
    SS["SecurityService\n(sessions, devices, challenges,\ngrants, MFA, Lua brute-force)"]
    RE["Configurable RiskEngine"]
    PE["PolicyEngine\n(DENY > ALLOW, default-deny,\nrequireStepUp)"]
    AL["AuditLogger"]
  end
  Auth --> Adapters --> PEP
  PEP -- "service key: /v1/decide, /v1/events, /v1/security/*" --> PDS
  SS <--> Redis["Redis (ztf:sec:*)\nAtomic Lua scripts"]
  AL <--> Mongo["MongoDB (ztf_audit_events)\nAppend-only audit"]
  UI["Optional Dashboard\n(admin / auditor keys)"] -. "/admin/*" .-> PDS
```

**Hard invariants (preserved across all phases):**
- Host app owns registration, password hashing/verification, primary auth, roles, and business logic.
- ZTF-JS never stores passwords or creates a duplicate user database.
- Explicit `DENY` always beats `ALLOW` (even with a valid step-up grant).
- Risk can only escalate restriction (`allow → step-up → deny`), never grant access.
- Every missing/corrupt/unreachable security-state read fails closed (`503` / `401` / `403`).
- `ztf-dashboard` remains strictly optional; headless deployments get 100% of core security features.
- Existing package names, public exports, Redis prefix `ztf:sec:`, MongoDB schema compatibility, and `ATTEMPT_CHECK` Lua script stay intact.

---

## 3. Detailed Design by Phase

### Phase B — Trusted Device Approval (Single-Use Challenges)

**New Redis keys (under `ztf:sec:`):**
- `dchal:<challengeId>` → JSON `{ challengeId, userId, pendingDeviceId, method, codeHash?, expiresAt, createdAt }`, TTL = `deviceApprovalTtlSeconds` (default `300s`).
- `udchal:<userId>` → Set of active challenge IDs for `userId` (cleaned lazily on read/consume).

**Atomic Redis Lua script (`CONSUME_CHALLENGE`):**
- Atomically verifies key exists, matches `userId`, matches optional `pendingDeviceId`, matches optional `codeHash` (SHA-256 of pairing code), and deletes `dchal:<challengeId>` in one single-threaded Redis operation — prevents concurrent double-approval and replay.
- `MemorySecurityStore` provides an equivalent non-yielding fallback.

**Workflows:**
1. Pending device registers (`POST /ztf/devices`) → receives `status: "pending"` + `HttpOnly` cookie.
2. Client requests approval challenge (`POST /ztf/devices/:id/approval-challenge`) → issues `challengeId`, `expiresAt`, and optional 6-digit pairing `code` (only `sha256(code)` stored in Redis).
3. Approver completes **either**:
   - **Existing trusted-device approval:** `POST /ztf/devices/approvals/:challengeId/approve` from a session presenting a **different, verified, `trusted` device cookie** belonging to the same `userId` (+ matching pairing code if required).
   - **TOTP authenticator fallback:** `POST /ztf/devices/approvals/:challengeId/verify-totp` with a 6-digit RFC 6238 code (rate-limited via `BruteForceGuard`, replay-protected via `mfaused:<userId>:<step>`).
4. On success, challenge is atomically consumed, `d:<pendingDeviceId>:status` moves `"pending" → "trusted"`, and `DEVICE_APPROVED` is audited. On failure, `DEVICE_APPROVAL_FAILED` is audited (never logging cookie secrets, TOTP codes, or pairing codes).
5. Expired, revoked, wrong-user, self-approved (using the pending device itself), or replayed challenges are rejected (`403`/`404`/`409`).

**Config (`SecurityConfig` + env vars):**
- `deviceApprovalTtlSeconds` / `ZTF_DEVICE_APPROVAL_TTL` (default `300`)
- `deviceApprovalRequireCode` / `ZTF_DEVICE_APPROVAL_CODE` (default `true` for trusted-device approval)
- `deviceApprovalMethods` (default `["trusted-device", "totp"]`)

---

### Phase C — Brute-Force Protection Improvements

- Preserve existing `ATTEMPT_CHECK` Lua script and `BruteForceGuard` hashing **verbatim**.
- Add reusable Express/SDK hooks for any host authentication flow:
  - `reportLoginSuccess(req, { scope?, account?, userId? })` → resets `(ip+account)` & `account` failure counters, refunds IP counter, emits `LOGIN_SUCCEEDED` (no secrets).
  - `reportLoginFailure(req, { scope?, account?, reason? })` → runs atomic `attemptCheck` (returns `AttemptVerdict` with `Retry-After` / `delayMs`), emits privacy-safe `LOGIN_FAILED` (SHA-256 `acct:<hash>` only — never raw password or mistyped username).
- Add strict positive-integer startup env vars in `ztf-pds` (`bin.ts`):
  - `ZTF_BF_WINDOW`, `ZTF_BF_LOCKOUT`, `ZTF_BF_MAX_PAIR`, `ZTF_BF_MAX_ACCOUNT`, `ZTF_BF_MAX_IP`, `ZTF_BF_DELAY_AFTER`, `ZTF_BF_STUFFING_ACCOUNTS`, `ZTF_BF_DISTRIBUTED_IPS`.

---

### Phase D — Generic Step-Up Authentication & Single-Use Authorization Grants

**Domain-agnostic sensitivity declaration (zero hardcoded actions/roles):**
1. Route guard: `requireZtfAccess({ resource, action, stepUp: true })` *(existing)*.
2. Policy field: optional top-level `requireStepUp?: boolean` on `ALLOW` policies in `packages/ztf-sdk/src/policy.ts` (strictly rejected on `DENY` policies; default `false`).
3. Config map: `sensitiveActions?: Record<string, { points?: number; requireStepUp?: boolean }>` matching `resource:action` or wildcards (`*:delete`, `admin.*:*`).

**New Redis keys (under `ztf:sec:`):**
- `schal:<challengeId>` → `{ userId, sessionId, resource, action, resourceHash, deviceId?, methods, expiresAt }`, TTL = `stepUpChallengeTtlSeconds` (default `300s`).
- `sgrant:<grantId>` → `{ secretHash, userId, sessionId, resource, action, resourceHash, deviceId?, expiresAt }`, TTL = `stepUpGrantTtlSeconds` (default `60s`).

**Atomic Redis Lua script (`CONSUME_GRANT`):**
- Atomically verifies in one Redis operation: key exists, `secretHash`, `userId`, `sessionId`, `resource`, `action`, `resourceHash`, and `deviceId` (when bound) all match, then executes `DEL`. Prevents concurrent double-use, wrong-action replay, wrong-resource/record swap, wrong-user, and wrong-session reuse.

**12-Step Runtime Flow:**
1. Host request hits `requireZtfAccess({ resource, action, resourceAttributes })`.
2. PDS evaluates identity → session → device → policy → risk.
3. If `ALLOW` policy/route/config/risk requires step-up and no valid grant (and MFA is not fresh under legacy mode when `grantRequired` is set), PDS returns `403 ZTF_STEP_UP_REQUIRED` (`DENY_STEP_UP_REQUIRED`).
4. Original operation stays blocked.
5. Client/host calls `POST /ztf/step-up/challenges` with `{ resource, action, resourceAttributes? }` → receives `{ challengeId, methods, expiresAt }`.
6. User completes verification via `POST /ztf/step-up/challenges/:id/verify` (`{ method: "totp", code }` OR `{ method: "trusted-device" }` presenting a verified trusted device cookie).
7. Server atomically consumes `schal:<id>` via `CONSUME_CHALLENGE`.
8. Server issues opaque single-use grant `<grantId>.<256-bit-random>` (only `sha256` stored).
9. Grant is strictly bound to `(userId, sessionId, action, resource, resourceHash, deviceId)`.
10. Client retries original request with header `X-ZTF-Step-Up-Grant` (never query string, never cached, never logged).
11. `DecisionService` re-evaluates identity, session, device, **policy**, and risk fresh; only if policy still says `ALLOW` and risk is not `CRITICAL` does it atomically consume the grant (`CONSUME_GRANT`).
12. Emits `STEP_UP_CHALLENGE_ISSUED`, `STEP_UP_VERIFIED`, `STEP_UP_FAILED`, `STEP_UP_GRANT_ISSUED`, `STEP_UP_GRANT_CONSUMED`, `STEP_UP_GRANT_REJECTED` (never logging grant secret or TOTP code).

*Backwards compatibility:* Existing `mfaAt` freshness continues working for apps not requiring explicit grants; apps opt into strict single-use action-bound grants via `stepUpGrant: "required"` (or `requireStepUpGrant: true` on `requireZtfAccess()`).

---

### Phase E — Configurable Risk Engine & Universal Identity Adapters

**Risk Engine (`packages/ztf-policy-service/src/risk-assessor.ts` + `bin.ts`):**
- Make all thresholds, window, signal weights, `sensitiveActions` weights, and `riskActions` escalation mapping configurable via `RiskConfig` / `ZTFOptions.risk` / env vars (`ZTF_RISK_ENABLED`, `ZTF_RISK_WINDOW_MS`, `ZTF_RISK_LEVEL_MEDIUM/HIGH/CRITICAL`, `ZTF_RISK_STEP_UP_AT`, etc.).
- Add session anomaly detection (rapid IP/UA shifts) and abnormal sensitive-operation frequency rule.
- Enforce invariant: risk engine **never** overrides an explicit `DENY` policy into `ALLOW`, and **never** accepts client-supplied risk scores.

**Universal Identity Adapters (`packages/ztf-express-mw/src/adapters.ts` + `./adapters` export):**
- Generic `VerifiedIdentity` interface:
  `{ userId, roles, authState?, authenticatedAt?, sessionId?, tokenId?, tokenExpiresAt?, mfaVerified?, mfaAt?, attributes? }`.
- `identityAdapter(resolveFn)` middleware converting any trusted host identity into `req.user` + `req.ztfAuth` (explicitly rejecting `authState` in `["locked", "disabled", "revoked", "unauthenticated"]` with `401`/`403` fail-closed).
- Built-in documented adapter helpers:
  - `fromExpressUser(extractor)` (Passport / custom auth)
  - `fromExpressSession(extractor)` (`express-session` / server-side sessions)
  - `fromOidcClaims(claimsExtractor)` (OIDC / OAuth2 / Keycloak / Auth0 / Entra verified claims)
- `jwtAuth()` preserved unchanged.

---

### Phase F — Universal Express Integration Examples & Documentation

- Add `docs/UNIVERSAL_INTEGRATION.md` demonstrating the **exact same ZTF-JS packages** configured for 3 independent domains (e.g., Campus ERP, E-commerce, FinTech/SaaS) with different role names, action names, risk weights, and step-up policies — zero framework code changes.
- Add env-var reference, migration notes (100% backwards compatible), Mermaid sequence diagrams for device approval & step-up grants, and adapter recipes.
- Keep `examples/express-demo` intact.

---

### Phase G — Optional Dashboard Integration & Full Regression

- Add `GET /admin/security/users` and `GET /admin/security/users/:id` (observed identities only — zero passwords, zero mock data; `auditor` read / `admin` write) + pagination/filters on devices and sessions.
- Update `ztf-sdk/server` (`PdsAdminClient` / `securityAdminRequest`).
- Add `Users & Identity` section, enriched `Devices` (`os`, `browser`, `riskScore`, `suspicious`, `anomalyCount`) & `Sessions` (`deviceId`, `deviceName`, `deviceStatus`, `idleExpiresAt`), and dedicated `Security events` table + tabs (logins, suspicious devices, step-up/grants, attacks, policy violations).
- Confirm dashboard remains optional (all core APIs verified headless).
- Run complete test suite with real Redis + MongoDB, `10x` distributed brute-force runs, `test:consumer`, `dashboard-smoke.mjs`, `npm audit`, and `docker compose build` (when Docker Desktop is running).

---

## 4. Planned Test Matrix (Phases B–G)

- **Device approval:** challenge creation, pairing-code mismatch, TOTP fallback, trusted-device approval, self-approval rejected, cross-user rejected, expired rejected, revoked rejected, concurrent double-approval (`Promise.all`), replay rejected.
- **Brute-force:** env-var validation, `reportLoginSuccess`/`reportLoginFailure` privacy (no raw passwords/usernames), `10x` distributed Redis concurrency.
- **Step-up grants:** `STEP_UP_REQUIRED` blocks original op, challenge issuance, TOTP & trusted-device verification, grant bound to `(userId, sessionId, action, resource, resourceHash, deviceId)`, wrong-action / wrong-resource / wrong-record / wrong-user / wrong-session rejected, single-use concurrent replay (`Promise.all` allows exactly `1`), expired grant rejected, policy `DENY` still beats valid grant, grant secrets never logged/cached.
- **Risk & adapters:** custom thresholds/weights/`riskActions`, spoofed client risk ignored, `DENY` never overridden, `fromExpressUser` / `fromExpressSession` / `fromOidcClaims` / `authState` fail-closed.
- **Infrastructure & regression:** Redis outage fail-closed (`503`), MongoDB audit compatibility, existing `180/180` tests preserved intact, `test:consumer`, `dashboard-smoke.mjs`, `npm audit`, Docker Compose.

---

## 5. Design Decisions to Confirm Before Starting Phase B

1. **Lua SHA-256 grant/challenge comparison:** `CONSUME_CHALLENGE` and `CONSUME_GRANT` compare `sha256` hex of 256-bit CSPRNG secrets atomically inside single-threaded Redis Lua to prevent TOCTOU replay races. Confirm this is approved.
2. **Declarative `Policy.requireStepUp`:** Optional top-level boolean allowed only on `ALLOW` policies (strictly rejected on `DENY` policies). Confirm this schema addition.
3. **Approval pairing code default:** `deviceApprovalRequireCode` defaults to `true` for trusted-device approval challenges (extra anti-phishing confirmation). Confirm this default.
4. **No user/password DB:** `Users & Identity` (Phase G) aggregates *observed* verified identities from Redis/MongoDB telemetry only.
