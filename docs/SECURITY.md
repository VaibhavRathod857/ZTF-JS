# Security model, threat model and limitations

## What ZTF-JS protects
Routes guarded by `requireZtfAccess()`: every request is checked against policy at the time of the request, default-deny, and the route is
**not** reachable unless the PDS returns a well-formed explicit ALLOW. It also provides auditable, explainable decisions and rule-based
risk signals.

## What it does not automatically protect
- Routes you did not guard (there is no global "deny unless guarded" switch; guarding is explicit).
- **Authentication.** ZTF-JS trusts the principal your auth middleware puts on `req.user` (or returns from `getPrincipal`). If your
  authentication is weak or bypassable, so is authorization.
- Application bugs inside an allowed handler (injection, IDOR beyond what your policies/resource attributes express, business logic).
- Transport security, host security, secrets storage, DoS at the network edge. You provide TLS and network isolation.
- Data at rest in Redis/MongoDB (decisions and audit events are stored; no encryption at rest is added by ZTF-JS).

## Trust boundaries
| Boundary | Trust |
|---|---|
| Client → your app | Untrusted. Roles/identity in headers, bodies or query strings are ignored; the PDS only sees what the PEP derives from `req.user` |
| Your app (PEP) → PDS | The app is **trusted to assert the principal** and is authenticated by a service key. A compromised app (or leaked service key) can assert any role. Keep the PDS on a private network |
| Admin tools → PDS | Static admin/auditor keys. `auditor` is read-only |
| PDS → Redis / MongoDB | Internal network only (the compose file publishes neither) |

## Failure behavior (verified by automated tests unless noted)
| Failure | Result |
|---|---|
| No / invalid principal | 401, controller not run |
| Policy says DENY / no policy matches | 403 |
| PDS down, timeout, 4xx/5xx, bad service key, malformed JSON, decision for a different request ID | **503**, controller not run |
| `ztf()` not mounted before a guard; `resourceAttributes()` throws; unexpected exception | 500, controller not run |
| App-level error handler returns 200 | Cannot help: the guard responds itself and never calls `next()` on failure |
| Redis down or corrupted cache entry | Treated as a miss; decisions stay correct (slower). Recovery verified against a real Redis killed and restarted mid-test |
| Audit store down, `best-effort` | Decisions continue; events buffered (bounded, 1000) and retried; overflow drops oldest and is counted |
| PDS sends headers then stalls mid-body | 503 at the PEP within `timeoutMs` (timeout covers the whole exchange) |
| Audit store down, `required` | No decision (503) and `/readyz` reports not ready |
| Invalid policy file at startup | Service refuses to start. Missing file = no policies = deny everything |
| Policy file cannot be written during an admin change | Change is rejected; in-memory state is rolled back |
| MongoDB failure with the **real** `MongoAuditStore` | Logic tested only through the in-memory store here; real-MongoDB tests exist but were **not run** in the build environment (see TESTING.md) |

## Threat model (STRIDE-oriented summary)
| Threat | Mitigation | Residual risk |
|---|---|---|
| Spoofed identity / role claims from clients | Principal comes only from trusted middleware; PDS ignores `clientMetadata` for decisions | Depends entirely on your authentication |
| Forged PEP calls to the PDS | Service-key bearer auth, constant-time comparison, per-IP failure throttling (429) | Static shared secret; use TLS + private network; rotate by deploying new keys |
| Tampering with policies | Admin API requires `admin` role; auditors read-only; every change audited; atomic writes | Anyone with filesystem access to the policy file or an admin key can change policy |
| Cache poisoning / stale decisions | Key includes policy version, principal id/roles/attributes, resource, action, resource attributes, risk level; entries re-validated on read; malformed entries ignored | Anyone with write access to Redis can plant entries: keep Redis private/authenticated |
| Repudiation | Audit events with request ID, principal, resource, action, decision, policy, risk, reason; policy changes record the admin key **id** | Audit store integrity is your storage's; best-effort mode can lose events during outages |
| Information disclosure | No tokens/passwords/bodies logged; logger redacts secret-like fields; 403 body carries only a reason code; health endpoints expose no secrets | Audit events contain principal IDs and resource names (PII considerations are yours) |
| NoSQL injection via audit filters | Query parameters are strictly validated (strings only, unknown keys rejected, regex-escaped search); filters use `$eq` | Tested for validation; real-MongoDB execution not run here |
| DoS on the PDS | 64 KB body limit, bounded in-memory state, timeouts at the PEP | No global rate limit on `/v1/decide` for valid keys; single process |
| Privilege escalation via policy mistakes | DENY overrides ALLOW; default deny; strict schema | Overbroad wildcards are your responsibility |
| Brute-forcing service/admin keys | Constant-time comparison; per-IP throttling of *failed* attempts (429); startup rejects keys shorter than 32 chars or placeholders | Throttling is per source IP and spoofable if `trust proxy` is misconfigured, so **key entropy is the real protection** |
| Lock-out of legitimate clients by an attacker | A request with a valid key is never throttled, even from an IP with many failures or a spoofed `X-Forwarded-For` (verified by test) | An attacker can still make *invalid-key* attempts from that IP see 429 instead of 401 |

## Known limitations (read before production use)
1. **Policy store is a single-writer JSON file.** With several PDS replicas, an admin change reaches only the replica that received it (and its file). Run one PDS writer, or distribute the same file to all replicas via your deployment pipeline. A shared policy store is future work.
2. **Risk state is per process and in memory.** Replicas do not share counters; restarts reset them. Risk scoring is simple, configurable rules (request rate, denials, probing across resources, auth failures), **not** machine learning, and has not been evaluated for detection accuracy.
3. **Admin authentication is static API keys**, no per-user accounts, SSO, rotation tooling or MFA. The dashboard keeps the key in `sessionStorage`; an XSS in the dashboard origin would expose it (the provided nginx config sets a restrictive CSP).
4. **`jwtAuth` is minimal**: explicit algorithms and issuer/audience checks, but no JWKS/rotation. Revocation requires continuous verification.
5. **Source IP signals** depend on Express `trust proxy` being configured correctly; otherwise all clients look like the proxy, and with it enabled behind a proxy that *appends* to a client-supplied `X-Forwarded-For`, clients can choose the IP the PDS sees (affecting throttling and IP-based risk). The provided nginx config overwrites the header; compose sets `ZTF_TRUST_PROXY=uniquelocal`.
6. **Missing attributes are invisible to DENY rules** (see POLICIES.md). A DENY on `suspended: true` cannot apply to a principal whose identity layer omits the attribute.
7. **Auth-failure risk can be poisoned.** With `reportAuthFailures: true`, a few unauthenticated requests carrying an `Authorization` header raise risk for everyone behind the same source IP (up to *medium* with default thresholds). This matters only to policies using `maxRiskLevel: low|medium`.
8. **The CLI sends the admin key only** over https or to loopback, and never to a host taken from `./ztf.config.json`; this prevents a cloned repo's config from exfiltrating the key, but you must still trust `ZTF_PDS_URL`.
9. **No request-level authorization for non-guarded routes** and no automatic route discovery.
10. **Performance**: guarded routes pay a network round trip to the PDS (see BENCHMARKS.md). The Redis cache showed no throughput gain with a one-policy set.
11. The decision and audit paths are not transactional: with `best-effort` auditing a crash can lose buffered events; in `required` mode a policy-change audit failure is logged but does not roll back the change.

## Optional security features: status
| Feature | Status |
|---|---|
| JWT validation, session and token revocation | Built |
| Device trust (HttpOnly cookie credential), TOTP step-up | Built |
| XSS detection/headers, CSRF, login brute-force protection | Built; must be mounted |
| WebAuthn, security notifications, SIEM export | **Not implemented** |

Details and limitations: [SECURITY_FEATURES.md](SECURITY_FEATURES.md). The review described below predates these
features and does not cover them.

## Review status
An independent adversarial review (a separate reviewer with no access to the development reasoning, who ran exploit experiments) found six issues, all reproduced or confirmed and fixed with regression tests: failure-limiter lock-out/bypass, a DENY attribute disabled by a type mismatch, PEP hang on a stalled response body, super-linear risk-assessor cost per principal, admin key sent to a config-file URL over http, and control characters stored from `/v1/events`. The review found no way to reach a guarded handler without an explicit ALLOW and no decision-cache key collision in 60,000 randomized comparisons. This is **not** a penetration test or formal audit.

## Relationship to the reference paper
ZTF-JS is inspired by the architecture described by the title "ZTF-JS: A Lightweight Zero-Trust Framework for JavaScript Full-Stack
Applications" (PEP middleware + central decision service with risk assessment, policy evaluation, caching and auditing). The implementation was
written independently from the project brief; the paper's text was not available during development, so no claim is made about matching its
design details or results. No benchmark number from the paper is used anywhere; all measurements in this repository come from `npm run bench`.
