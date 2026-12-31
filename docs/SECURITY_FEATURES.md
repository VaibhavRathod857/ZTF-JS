# Continuous verification and attack protection

Everything described here is implemented and covered by `tests/security.*.test.ts` unless marked **not implemented**.

## Architecture

```mermaid
flowchart LR
  C[Client] --> M["Your Express app<br/>jwtAuth → xss → csrf → rate limit → requireZtfAccess"]
  M -- "/v1/decide + verification evidence" --> D["DecisionService"]
  D --> S["SecurityService<br/>session, token, device, MFA"]
  S --> R[(Redis: security state)]
  D --> K["RiskAssessor → cache → PolicyEngine"]
  K --> G["Gates: session, device, step-up, critical"]
  G --> A[(MongoDB audit)]
  M -- "/v1/security/*" --> S
  O["Dashboard / CLI"] -- "/admin/security/*" --> S
```

Order per request: verify session/token/device → score risk (with device and context signals) → evaluate policy (cached) →
apply gates. Gates run on **every** request, are never cached, and can only turn ALLOW into DENY.

## Install and integrate

The packages are **not published to npm**. `npm install ztf-js` will only work after you publish all five libraries.
Until then: `npm install && npm run build:libs`, then `npm pack` in `ztf-sdk`, `ztf-express-mw`, `ztf-policy-service`,
`ztf-cli`, `ztf-js` and install the tarballs together with `express@^5`. Node >= 20.19.

```js
import express from "express";
import { ZTF, requireZtfAccess, xssProtection, csrfProtection, rateLimitProtection } from "ztf-js";

const ztf = new ZTF({
  jwtSecret: process.env.JWT_SECRET,          // >= 32 chars
  redisUrl: process.env.REDIS_URL,            // omit only for development
  mfaKey: process.env.ZTF_MFA_KEY,            // >= 32 chars; omit to disable MFA
  policies: [{ id: "dash", name: "Users", enabled: true, effect: "ALLOW",
               resource: "dashboard", actions: ["read"], conditions: { roles: ["user"] } }]
  // or remote mode: policyServiceUrl + serviceApiKey instead of policies
});

const app = express();
app.use(express.json());                       // before XSS, CSRF and rate limiting
app.use(ztf.middleware());                     // JWT verification + ZTF
app.use(xssProtection());
app.use(csrfProtection({ ignorePaths: ["/login"] }));
app.use("/ztf", ztf.routes());                 // devices, sessions, MFA, logout, csrf-token

app.post("/login", rateLimitProtection(), async (req, res) => {
  const user = await checkPassword(req.body);  // YOUR code (store salted hashes: scrypt/argon2/bcrypt)
  if (!user) return res.status(401).end();
  const s = await ztf.startSession(req, user.id);
  res.json({ token: signJwt({ sub: user.id, roles: user.roles, sid: s.sessionId }) }); // include exp and jti
});
app.get("/dashboard", requireZtfAccess({ resource: "dashboard", action: "read" }), handler);
app.post("/transfer", requireZtfAccess({ resource: "dashboard", action: "update", stepUp: true }), handler);
```
A runnable version is `examples/express-demo/src/secure-server.ts`.

**First-request behaviour (default `deviceTrust: true` = step-up):** a new client gets `403 ZTF_STEP_UP_REQUIRED`
until it registers a device (`POST /ztf/devices {"name":"..."}`) or verifies MFA. Your UI must handle this code.

## Configuration

| `ZTF` option | Default | Turning it off means |
|---|---|---|
| `security.continuousVerification` | true | A JWT is trusted until it expires; no revocation |
| `security.sessionSecurity` | true | Tokens without `sid` pass; logout cannot stop them |
| `security.deviceTrust` | true (`"step-up"`); also `"require"`, `"monitor"`, false | Stolen tokens work from any device |
| `sessions.idleTimeoutSeconds` / `absoluteTimeoutSeconds` | 1800 / 28800 | |
| `sessions.maxConcurrentSessions` | 5 (oldest revoked) | |
| `sessions.stepUpTtlSeconds` / `stepUpAt` | 300 / `"high"` | |

The original `ztf()` function is unchanged: it verifies nothing extra unless you pass `verification`.
XSS, CSRF and brute-force protection are middleware you mount; unmounted routes are not protected.

Policy service environment: `REDIS_URL`, `ZTF_MFA_KEY`, `ZTF_SESSION_IDLE`, `ZTF_SESSION_ABSOLUTE`, `ZTF_SESSION_MAX`.

## Sessions and tokens
Each request checks: token not revoked, issued after the last credential change, `sid` exists, belongs to this user,
not revoked, idle or expired. Call `ztf.security.credentialsChanged(userId)` after a password change or reset
(timestamps have one-second resolution). Expired state returns `401 ZTF_SESSION_INVALID`.

## Devices
Registration issues a random 256-bit credential in an `HttpOnly; Secure; SameSite=Strict` cookie; only its SHA-256
is stored. A user's first device is trusted on first use. Later devices are trusted only with recent MFA, otherwise
`pending` until an administrator approves. Revoked devices are always denied; register again to recover.

The cookie is a **bearer credential, not hardware binding**: malware that copies the cookie jar can reuse it.
**WebAuthn / hardware-bound keys are not implemented.** User-Agent and IP are only risk signals, never identity.

## MFA and risk
TOTP (RFC 6238), secrets encrypted with AES-256-GCM, each code accepted once, attempts rate limited.
`POST /ztf/mfa/enroll` (needs a token under 5 minutes old) → `/mfa/confirm` → `/mfa/verify`.

| Level | Default score | Behaviour |
|---|---|---|
| low | < 30 | allow if other checks pass |
| medium | 30–59 | policy conditions decide (`stepUpAt: "medium"` adds step-up) |
| high | 60–89 | step-up or deny |
| critical | >= 90 | always denied, `CRITICAL_RISK` event |

Added signals: unknown/pending device +25, device or session browser/OS change +35, IP change +10.
The sample policy `deny-high-risk` from `ztf init` denies outright at high risk; remove it if you want step-up instead.

## XSS
`xssProtection()` sets Helmet headers with a CSP and **detects** suspicious input. Modes: `monitor` (default, log only),
`block` (400), `off`. It never rewrites input. Heuristics have false positives (e.g. "JavaScript: The Good Parts")
and can be bypassed. **Detection is not the defence.** You still must:
- encode on output (`escapeHtml`, `jsonForScript`, `safeUrl`, or your template engine / React's default escaping);
- sanitize intentional HTML with `sanitizeHtml` (list the field in `allowHtmlFields`);
- validate shape with `validateBody(zodSchema)` (install `zod` in your app).
The default CSP blocks inline scripts; pass your own Helmet options to adjust it.

## CSRF
- **Cookie authentication** (including `jwtAuth({ cookieName })`): required. Get a token from `GET /ztf/csrf-token`
  and send it as `X-CSRF-Token`. Tokens are HMAC-signed, expire, are bound to the session, and Origin/Referer are checked.
- **Bearer header only**: not needed; requests with a Bearer header and no other cookies are skipped.
- SameSite is defence in depth, not the whole protection.
- Behind a proxy set `app.set("trust proxy", ...)` or `allowedOrigins`.
- `ignorePaths: ["/login"]` leaves login open to login-CSRF in cookie apps. There, do not ignore it: fetch a token first.

## Brute force
`rateLimitProtection()` for login, reset, OTP and MFA endpoints. Defaults per 15 minutes: 5 per IP+account,
20 per account, 50 per IP; progressive delay after 3 (max 4 s); 15-minute lockouts that expire by themselves;
`429` with `Retry-After`; stuffing alert and IP block at 10 distinct accounts; alert at 10 distinct IPs per account.
Use `countAll: true` where the endpoint always answers 200 (password reset, sending an OTP).
If the counter store fails: `onStoreError: "deny"` (default, 503) or `"local"` (stricter per-process fallback).
Trade-off: an attacker using many IPs can temporarily lock one account.

## API reference
| Export | Purpose |
|---|---|
| `new ZTF(options)`: `.middleware()`, `.routes()`, `.startSession()`, `.security`, `.close()` | one-object setup |
| `requireZtfAccess({ resource, action, stepUp?, resourceAttributes? })` | guard |
| `xssProtection`, `detectXss`, `escapeHtml`, `jsonForScript`, `safeUrl`, `sanitizeHtml`, `validateBody` | XSS |
| `csrfProtection(options)`, `req.csrfToken()` | CSRF |
| `rateLimitProtection(options)` | brute force |
| `securityRoutes`, `startSession` | routes / session helper |

Self-service (authenticated): `GET /csrf-token`, `POST /logout`, `GET|DELETE /sessions[/:id]`, `GET|POST|DELETE /devices[/:id]`,
`POST /mfa/{enroll,confirm,verify}`. Admin (policy service; auditor reads, admin writes):
`GET /admin/security/{status,sessions,devices}`, `POST /admin/security/sessions/:id/revoke`,
`devices/:id/{approve,revoke}`, `users/:id/{revoke-sessions,reset-mfa}`.
CLI: `ztf sessions list|revoke|revoke-user`, `ztf devices list|approve|revoke`, `ztf security status|events|reset-mfa`.

## Deployment and limitations
- Redis must be private, authenticated, persistent (`appendonly yes`) and `maxmemory-policy noeviction`. Losing it
  ends all sessions and **forgets devices and MFA enrollments**. There is no MongoDB copy of this state.
- Embedded mode keeps policies and audit in memory unless you pass `auditStore`; admin API, dashboard and CLI need the
  policy service (remote mode).
- Risk counters remain per process. Lists in the dashboard are unpaginated and meant for small deployments.
- Trust on first use: whoever first registers a device or enrols MFA for an account (with a valid fresh token) wins.
- Verification protects guarded routes and `/ztf` routes only.
- Rate limiting by IP depends on a correct `trust proxy`; IPv6 address rotation weakens per-IP limits.
- Not implemented: WebAuthn, recovery codes, e-mail/SMS notifications, SIEM export, multi-tenant isolation.
- No independent penetration test or review of these new features has been performed.
