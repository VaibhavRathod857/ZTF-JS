# Deployment

## Reference stack (Docker Compose)
```bash
cp .env.example .env      # set ZTF_SERVICE_KEY, ZTF_ADMIN_KEY, JWT_SECRET to long random values (compose refuses to start otherwise)
docker compose up --build
```
Starts MongoDB, Redis, the PDS (`:4000`), the demo app (`:3000`) and the dashboard (`:8080`, nginx proxying `/pds/` to the PDS).
Only loopback ports are published; MongoDB and Redis are internal. The PDS seeds `/data/policies.json` from the demo policies on first run and
keeps it in a named volume.

> **Verification status:** the Dockerfile and compose file were written and the compose file's syntax was validated with `docker compose config`,
> but **the containers were never built or run** (no Docker daemon was available in the build environment). Treat them as an unverified starting
> point. The same components were verified as plain processes by `scripts/demo.sh`, with Redis but with an in-memory audit store.

## Production guidance
- **TLS everywhere** between app ↔ PDS, admin tools ↔ PDS and the dashboard. The service keys are bearer secrets.
- Put the PDS on a **private network**; expose `/admin` only to operators. Set `ZTF_TRUST_PROXY` only for proxies you control that **overwrite** `X-Forwarded-For` (e.g. nginx `proxy_set_header X-Forwarded-For $remote_addr;`); never trust a header a client can set.
- Generate keys with a CSPRNG (`openssl rand -hex 32`). The service refuses to start with keys under 32 chars or that look like placeholders. Use separate service and admin keys; give humans `auditor` unless they must change policy.
- **MongoDB:** set `MONGODB_URI` (otherwise audit is in memory and lost on restart; `ztf doctor` warns). Restrict network access and enable auth. Consider a TTL/retention policy for `ztf_audit_events`.
- **Redis:** optional. Keep it private and authenticated; anyone who can write keys can influence cached decisions.
- **Audit mode:** `required` for environments where an unaudited decision is unacceptable (the PDS then becomes unavailable if MongoDB is down and `/readyz` returns 503); `best-effort` where availability matters more.
- **Scaling:** capacity depends heavily on your hardware, policy set and audit store; BENCHMARKS.md has the measurements from one run on one small shared machine (in-memory audit, one principal), which are not a capacity guarantee and do not include MongoDB. For more capacity run several PDS replicas **with the same policy file distributed by your pipeline and no admin policy edits against individual replicas**; risk counters are per replica.
- **Health:** `GET /healthz` (liveness), `GET /readyz` (readiness; cache state is informational only). Run `ztf doctor` in CI/CD.
- **Policy changes:** manage the policy file in version control, validate with `ztf policy validate` in CI, deploy, restart (or use the admin API on a single-writer setup).
- **App side:** keep `ztf()` timeouts low (default 2 s) and monitor 503s: they mean the PDS is unreachable and protected routes are closed.
