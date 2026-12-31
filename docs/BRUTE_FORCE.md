# Universal Brute-Force Protection

ZTF-JS provides application-independent, Redis-backed brute-force protection for any authentication endpoint (login, OTP, password reset, API key exchange). It preserves the atomic Redis Lua `ATTEMPT_CHECK` script so concurrent requests across multiple replicas cannot bypass configured thresholds, and uses a separate atomic Lua `DECR_IF_POSITIVE` script so concurrent successful logins can never drive an IP counter negative.

## Environment Variables (`ztf-pds`)

All values are strictly validated at startup (defaults match `DEFAULT_ATTEMPT_LIMITS`). Invalid values cause `ztf-pds` to refuse to start.

| Variable | Default | Validation | Meaning |
|---|---|---|---|
| `ZTF_ACCOUNT_HASH_KEY` | ephemeral in memory-only dev mode | `>= 32` non-whitespace chars, non-placeholder; **required when `REDIS_URL` is set** | Dedicated secret for keyed HMAC-SHA256 account identifier hashing |
| `ZTF_BF_WINDOW` | `900` | positive integer | Sliding counter window (seconds) |
| `ZTF_BF_LOCKOUT` | `900` | positive integer | Lockout duration once exceeded (seconds) |
| `ZTF_BF_MAX_PAIR` | `5` | positive integer | Max attempts per `(IP + account)` |
| `ZTF_BF_MAX_ACCOUNT` | `20` | positive integer | Max attempts per `account` across all IPs |
| `ZTF_BF_MAX_IP` | `50` | positive integer | Max attempts per `IP` across all accounts |
| `ZTF_BF_DELAY_AFTER` | `3` | non-negative integer | Attempts allowed before progressive delay begins |
| `ZTF_BF_BASE_DELAY_MS` | `250` | non-negative integer | Initial progressive delay (ms) |
| `ZTF_BF_MAX_DELAY_MS` | `4000` | non-negative integer, `>= ZTF_BF_BASE_DELAY_MS` | Maximum progressive delay (ms) |
| `ZTF_BF_STUFFING_ACCOUNTS` | `10` | positive integer | Distinct accounts per IP before stuffing lockout |
| `ZTF_BF_DISTRIBUTED_IPS` | `10` | positive integer | Distinct IPs per account that raises `DISTRIBUTED_GUESSING` |

Generate a dedicated key with `openssl rand -hex 32` and store it only on the policy service / server (never in client code or shared with untrusted PEPs in remote mode).

## Integration Option 1: Middleware (`rateLimitProtection`)

Mount on any authentication endpoint after body parsing:

```ts
import { rateLimitProtection } from "@ztfjs/express-mw/security";

app.post("/auth/login", rateLimitProtection({ scope: "login" }), yourLoginHandler);
```

If your host application already canonicalizes identifiers (or uses case-sensitive IDs), pass `canonicalAccount: true`:

```ts
app.post(
  "/auth/login",
  rateLimitProtection({
    scope: "login",
    canonicalAccount: true,
    account: (req) => typeof req.body?.accountId === "string" ? req.body.accountId : undefined
  }),
  yourLoginHandler
);
```

## Integration Option 2: Explicit Host-Application Hooks

Use `reportLoginFailure()`, `reportLoginSuccess()`, and `sendRateLimit()` when your application manages authentication responses directly (for example, Passport, OIDC callbacks, GraphQL resolvers, or multi-step flows):

```ts
import { reportLoginFailure, reportLoginSuccess, sendRateLimit } from "@ztfjs/express-mw/security";

app.post("/auth/login", async (req, res) => {
  const account = typeof req.body?.identifier === "string" ? req.body.identifier : undefined;
  const user = await yourVerifyCredentials(account, req.body?.password); // YOUR auth logic

  try {
    if (!user) {
      const verdict = await reportLoginFailure(req, {
        scope: "login",
        account,
        // Set canonical: true if `account` is a pre-canonicalized / case-sensitive host ID.
        reason: "invalid_credentials"
      });
      if (sendRateLimit(res, verdict)) return; // HTTP 429 + Retry-After
      if (verdict.delayMs > 0) await new Promise((r) => setTimeout(r, verdict.delayMs));
      return res.status(401).json({ error: "Invalid credentials" });
    }

    await reportLoginSuccess(req, { scope: "login", account, userId: user.id });
    const session = await ztf.startSession(req, user.id);
    return res.json({ sessionId: session.sessionId });
  } catch {
    // Fail closed when the security store (Redis / PDS) is unavailable.
    return res.status(503).json({ error: "Authentication protection unavailable" });
  }
});
```

With the single-package `ZTF` facade, pass a dedicated `accountHashKey` in production; `ztf.reportLoginFailure(req, opts)` and `ztf.reportLoginSuccess(req, opts)` bind the configured `SecurityClient` automatically. When `accountHashKey` is omitted in embedded `ZTF`, a domain-separated HMAC key is derived from `jwtSecret` (a warning is emitted for non-memory stores so production deployments configure an independent secret).

## Account Normalization & Case-Sensitivity Assumptions

- **Default (`canonical: false` / omitted):** Identifiers are trimmed and lowercased (`account.trim().toLowerCase()`) before keyed HMAC-SHA256 hashing. This fits case-insensitive identifiers such as e-mail addresses and most usernames, ensuring `"Alice@Example.test"` and `" alice@example.test "` share one budget.
- **Canonical (`canonical: true`):** Identifiers are hashed verbatim (case and whitespace preserved, truncated to 320 chars in the Express middleware/hooks). Use this when the host application enforces case-sensitive usernames or supplies pre-canonicalized IDs (for example, opaque account IDs, case-sensitive slugs, or SSO `sub` values).
- Whitespace-only identifiers in default mode are treated as absent so they do not collapse unrelated empty submissions into one shared account bucket.

## Secret Rotation Implications

- Account tags are computed as `acct:<first 32 hex chars of HMAC-SHA256(subkey, normalizedAccount)>`, where `subkey = HMAC-SHA256(accountHashKey, "ztf:bf:account:v1")`.
- The raw `accountHashKey` is never stored in Redis, logs, audit events, `SecurityService.config`, or `/admin/security/status` (which exposes only the boolean `accountHashConfigured`).
- **Rotating `ZTF_ACCOUNT_HASH_KEY` / `accountHashKey` changes every account tag immediately.** Existing per-account and `(IP + account)` counters, active lockouts, and distributed-guessing sets keyed by the previous HMAC tag become unreachable until their Redis TTL expires (IP-level counters and IP lockouts remain active because they do not depend on the account tag).
- Because brute-force state is short-lived, rotate during a low-traffic window, update all replicas simultaneously so they agree on one key, and expect per-account budgets/lockouts to reset for up to `max(ZTF_BF_WINDOW, ZTF_BF_LOCKOUT)` seconds after rotation.

## Security & Privacy Guarantees

- **Never stores raw passwords, raw usernames, or hashing secrets:** Offline dictionary guesses against leaked Redis keys or `BRUTE_FORCE_LOCKOUT` audit events cannot recover account identifiers without `accountHashKey`. `LOGIN_FAILED` events record only `scope`, `allowed`, and sanitized `reason`.
- **Atomic Redis Lua enforcement:** `ATTEMPT_CHECK` checks locks, increments counters, applies TTLs, and creates lockouts atomically without deleting active counters.
- **Atomic success resets:** `reportLoginSuccess()` clears pair/account failure counters and calls the atomic Lua `DECR_IF_POSITIVE` script (or synchronous equivalent in `MemorySecurityStore`) to refund the IP counter only when `> 0`, deleting the key at `0` while preserving remaining TTL and never lifting an active lockout.
- **Fail-closed:** Distributed stores and `ztf-pds` with `REDIS_URL` refuse to start without a valid `accountHashKey` / `ZTF_ACCOUNT_HASH_KEY`, and store errors propagate from both hooks so callers return HTTP `503`.
- **Reverse proxies:** Configure Express `trust proxy` accurately so `req.ip` reflects the real client IP.
