# Configurable Risk Engine & Universal Identity Adapters

Phase E makes ZTF-JS risk scoring/escalation and host-application identity integration fully configurable and domain-independent.

## 1. Configurable Risk Engine (`RiskConfig`)

Every score (`0..100`) maps deterministically to named rules, bounded weights, strictly ordered thresholds (`medium < high < critical <= 100`), and per-level `riskActions`.

- **Default behavior (backward compatible):**
  - `levels`: `{ medium: 30, high: 60, critical: 90 }`
  - `weights`: `{ requestRateMedium: 20, requestRateHigh: 40, denialsMedium: 20, denialsHigh: 40, authFailuresMedium: 20, authFailuresHigh: 40, probing: 25 }`
  - `riskActions`: `{ low: "allow", medium: "allow", high: "step-up", critical: "deny" }`
- **Hard invariants:**
  - `riskActions.critical` MUST remain `"deny"`; any attempt to loosen it fails validation.
  - Explicit `DENY` policies, default-deny, and `critical` / `riskActions[level] === "deny"` **always override** a valid Phase D step-up grant without consuming it.
  - Negative or non-finite external risk points are ignored so risk can never be artificially lowered.
  - Risk reasons are stripped of control characters, whitespace-normalized, capped at 160 chars, and limited to 20 entries.
- **Programmatic configuration:** Pass `risk: Partial<RiskConfig>` to `new ZTF({ risk: { ... } })` or `new RiskAssessor(config)`.

### Environment Variables (`ztf-pds`)

| Variable | Default | Validation |
|---|---|---|
| `ZTF_RISK_ENABLED` | `true` | `true` / `false` |
| `ZTF_RISK_WINDOW_MS` | `60000` | integer `1..86400000` |
| `ZTF_RISK_MAX_TRACKED_KEYS` | `10000` | integer `1..1000000` |
| `ZTF_RISK_RATE_MEDIUM` / `ZTF_RISK_RATE_HIGH` | `60` / `120` | positive integers, `medium <= high` |
| `ZTF_RISK_DENIALS_MEDIUM` / `ZTF_RISK_DENIALS_HIGH` | `3` / `10` | positive integers, `medium <= high` |
| `ZTF_RISK_AUTH_FAILURES_MEDIUM` / `ZTF_RISK_AUTH_FAILURES_HIGH` | `3` / `5` | positive integers, `medium <= high` |
| `ZTF_RISK_PROBING_RESOURCES` | `5` | integer `1..100000` |
| `ZTF_RISK_LEVEL_MEDIUM` / `HIGH` / `CRITICAL` | `30` / `60` / `90` | integers `1..100`, `medium < high < critical` |
| `ZTF_RISK_WEIGHT_RATE_MEDIUM` / `HIGH` | `20` / `40` | integers `0..100`, `medium <= high` |
| `ZTF_RISK_WEIGHT_DENIALS_MEDIUM` / `HIGH` | `20` / `40` | integers `0..100`, `medium <= high` |
| `ZTF_RISK_WEIGHT_AUTH_FAILURES_MEDIUM` / `HIGH` | `20` / `40` | integers `0..100`, `medium <= high` |
| `ZTF_RISK_WEIGHT_PROBING` | `25` | integer `0..100` |
| `ZTF_RISK_ACTION_LOW` / `MEDIUM` / `HIGH` / `CRITICAL` | `allow` / `allow` / `step-up` / `deny` | `allow \| step-up \| deny` (`CRITICAL` must be `deny`) |

Active non-secret risk configuration is reported under `risk` in `GET /admin/status`.

## 2. Universal Identity Adapters (`@ztfjs/express-mw/adapters`)

All adapters validate and normalize host identities into `req.user`, `req.ztfAuth`, and `req.ztfIdentity` without assuming any user schema, role names, or password database.

- `VerifiedIdentity`: `{ userId, roles, authState, authenticatedAt?, sessionId?, tokenId?, tokenExpiresAt?, deviceId?, mfaVerified?, mfaAt?, authMethod?, attributes? }`
- Accepted `authState` values: `"authenticated"` and `"mfa_verified"` (rejected: `"unauthenticated"` with `401`; `"locked"`, `"disabled"`, `"revoked"` with `403`).
- `fromExpressUser(mapUser, options?)` — adapts Passport or custom `req.user`.
- `fromExpressSession(mapSession, options?)` — adapts `express-session` / custom `req.session`.
- `fromOidcClaims(options)` — adapts **already-verified** OIDC / OAuth2 claims (`claimsVerified: true` is mandatory at setup).
- `identityAdapter(resolve, options?)` — core adapter middleware accepting sync or async resolvers.

> **Security Requirement for `fromOidcClaims()`:** OIDC/JWT **signature, issuer (`iss`), audience (`aud`), expiry (`exp`), `nbf`, and `nonce` verification MUST be performed by your trusted OIDC/JWT library before adapting claims**. Raw JWT strings are rejected. `expectedIssuer`, `expectedAudience`, and unexpired `exp` checks in `fromOidcClaims()` provide defense-in-depth only.

- Note: `deviceId` in `VerifiedIdentity` is descriptive metadata only and **never** replaces `HttpOnly` device cookie verification (`verifyDeviceCredential()`).
- Any malformed, expired, inconsistent, or blocked identity clears `req.user`, `req.ztfAuth`, and `req.ztfIdentity` and fails closed immediately.
