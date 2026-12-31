# Generic Step-Up Authentication

ZTF-JS supports application-independent step-up authentication backed by short-lived, single-use authorization grants. No application-specific roles, routes, or business actions are hardcoded.

## How Sensitivity Is Declared

Any combination of the following triggers step-up verification (all default to off for backward compatibility):

1. **Policy-level (`Policy.requireStepUp`):** Optional boolean permitted **only** on `ALLOW` policies (`validatePolicy()` rejects `requireStepUp` on `DENY` policies). If any matching `ALLOW` policy sets `requireStepUp: true` (and no `DENY` matches), a single-use grant is required.
2. **Configuration-level (`sensitiveActions` / `ZTF_SENSITIVE_ACTIONS`):** JSON map of `"resourcePattern:actionPattern"` -> `{ requireStepUp?: boolean; points?: number }` (supports trailing `*` wildcards such as `"*:delete"` or `"admin.*:*"`). Matching `points` add server-side risk score points (`0..100`).
3. **Route-level (`requireZtfAccess({ requireStepUpGrant: true })`):** Forces a single-use action-bound grant on a route.
4. **Legacy route `stepUp: true` and risk escalation:** Preserves session-level `mfaFresh` behavior when `stepUpGrantMode` is `"optional"` (default). Set `stepUpGrantMode: "required"` (`ZTF_STEP_UP_GRANT_MODE=required`) to require single-use grants for all step-up prompts.

## Flow & Security Properties

1. Client calls the protected endpoint without a grant -> PDS returns `403 ZTF_STEP_UP_REQUIRED` (`DENY_STEP_UP_REQUIRED`). The original operation remains blocked.
2. Client requests a challenge via `POST /ztf/step-up/challenges` with `{ resource, action, resourceAttributes? }` (or configure `securityRoutes({ resolveStepUpResourceAttributes })` to compute attributes server-side).
3. User completes verification via `POST /ztf/step-up/challenges/:challengeId/verify`:
   - `method: "totp"` reuses existing AES-256-GCM RFC 6238 MFA, rate limiting, and single-step replay protection (`mfaused:<userId>:<step>`).
   - `method: "trusted-device"` requires the verified, non-revoked, trusted device bound to the challenge (rate-limited via `BruteForceGuard`).
4. The challenge is atomically consumed (`CONSUME_CHALLENGE`), and a single-use grant `<grantId>.<secret>` (256-bit CSPRNG, only SHA-256 stored in Redis `sgrant:<grantId>`) is returned once.
5. Client retries the protected request with header `X-ZTF-Step-Up-Grant: <grant>`.
6. `DecisionService` bypasses cache, re-evaluates identity, session, device, **policy**, and risk fresh:
   - Explicit `DENY`, default-deny, and `critical` risk **always override** a valid grant without consuming it.
   - Only on `ALLOW` (non-critical) does `CONSUME_GRANT` atomically verify `secretHash`, `expiresAt`, `userId`, `sessionId`, `action`, `resource`, `resourceHash`, and `deviceId` before deleting the grant.
   - `resourceHash` is `sha256(canonicalJson({ resource, action, resourceAttributes }))`, so changing any server-computed resource attribute invalidates the grant.
   - Storage outages propagate as HTTP `503` (fail closed).

## Environment Variables (`ztf-pds`)

| Variable | Default | Validation |
|---|---|---|
| `ZTF_STEP_UP_CHALLENGE_TTL` | `300` | positive integer (seconds) |
| `ZTF_STEP_UP_GRANT_TTL` | `60` | positive integer (seconds) |
| `ZTF_STEP_UP_GRANT_MODE` | `optional` | `optional` or `required` |
| `ZTF_SENSITIVE_ACTIONS` | `{}` | JSON object of `"resource:action": { requireStepUp?, points? }` (`points` integer `0..100`) |

## Privacy & Audit Events

Raw grant secrets, challenge tokens, TOTP codes, and `mfaKey` are never stored in plaintext, logged, cached, or included in audit events. Emitted event codes: `STEP_UP_CHALLENGE_ISSUED`, `STEP_UP_VERIFIED`, `STEP_UP_FAILED`, `STEP_UP_GRANT_ISSUED`, `STEP_UP_GRANT_CONSUMED`, and `STEP_UP_GRANT_REJECTED`.
