# ZTF-JS npm Publication Readiness Report (`@ztfjs`)

- **Project:** ZTF-JS (Zero Trust Framework for Express 5)
- **npm Organization Scope:** `@ztfjs`
- **Workspace:** `c:\Users\VICTUS\Downloads\ztf-js-hostel-integration\ztf-js`
- **Date:** `2026-12-31`
- **Node.js / npm:** `v22.19.0` / `10.9.3` (Windows PowerShell 5.1, `npm.cmd`)
- **Docker Engine:** `29.10.2` (Docker Desktop)
- **Overall Status:** **`READY FOR HUMAN PRE-PUBLISH SIGN-OFF`**

> **Strict compliance:** No `npm publish` command was executed. No security implementation, authentication logic, OTP/MFA/CSRF/step-up/policy code, package version (`0.1.0`), or Hostel Management business logic was modified. No GitHub URLs or copyright owners were invented.

---

## 1. Publishable Package Manifest Audit

All five publishable packages passed manifest inspection with `"type": "module"`, `"license": "MIT"`, `"engines": { "node": ">=20.19" }`, `"version": "0.1.0"`, and newly added `"publishConfig": { "access": "public" }`.

| Package | Folder | Exports | Bin | Runtime Dependencies | Peer Dependencies | `files` | `publishConfig.access` |
|---|---|---|---|---|---|---|---|
| `@ztfjs/sdk` | `packages/ztf-sdk` | `.`, `./server` | — | *(none)* | *(none)* | `dist`, `README.md`, `LICENSE` | `public` |
| `@ztfjs/express-mw` | `packages/ztf-express-mw` | `.`, `./jwt`, `./security`, `./adapters` | — | `dompurify@^3.5.2`, `helmet@^8.3.1`, `jsdom@^27.4.0`, `@ztfjs/sdk@^0.1.0` | `express@^5.0.0`, `jsonwebtoken@^9.0.0` (optional) | `dist`, `README.md`, `LICENSE` | `public` |
| `@ztfjs/policy-service` | `packages/ztf-policy-service` | `.` | `ztf-pds`: `./dist/bin.js` | `express@^5.0.0`, `ioredis@^5.4.0`, `mongoose@^9.0.0`, `@ztfjs/sdk@^0.1.0` | *(none)* | `dist`, `README.md`, `LICENSE` | `public` |
| `@ztfjs/cli` | `packages/ztf-cli` | `.` | `ztf`: `./dist/bin.js` | `@ztfjs/sdk@^0.1.0` | *(none)* | `dist`, `README.md`, `LICENSE` | `public` |
| `@ztfjs/core` | `packages/ztf-js` | `.` | — | `jsonwebtoken@^9.0.2`, `@ztfjs/express-mw@^0.1.0`, `@ztfjs/policy-service@^0.1.0`, `@ztfjs/sdk@^0.1.0` | `express@^5.0.0` | `dist`, `README.md`, `LICENSE` | `public` |

- **No local protocol dependencies:** `0` occurrences of `file:`, `link:`, or `workspace:` in any of the 5 manifests.
- **No circular dependencies:** Strict 3-tier DAG verified via `npm ls --workspaces --depth=0 --all`.
- **Changes made during this audit:**
  - Added `"publishConfig": { "access": "public" }` to all 5 `packages/*/package.json` manifests.
  - Added `## Install` sections with exact scoped `npm install @ztfjs/...` commands and `Node.js >=20.19` note to all 5 `packages/*/README.md` files.

---

## 2. README, License, Metadata & Registry Verification

### README Scoped Installation Commands
| Package README | Scoped Install Command Verified |
|---|---|
| `packages/ztf-sdk/README.md` | `npm install @ztfjs/sdk` |
| `packages/ztf-express-mw/README.md` | `npm install @ztfjs/express-mw express@^5` (+ optional `jsonwebtoken@^9`) |
| `packages/ztf-policy-service/README.md` | `npm install @ztfjs/policy-service` |
| `packages/ztf-cli/README.md` | `npm install -D @ztfjs/cli` / `npm install -g @ztfjs/cli` |
| `packages/ztf-js/README.md` | `npm install @ztfjs/core express@^5` |

### MIT LICENSE Consistency
All 6 license files (`LICENSE`, `packages/ztf-sdk/LICENSE`, `packages/ztf-express-mw/LICENSE`, `packages/ztf-policy-service/LICENSE`, `packages/ztf-cli/LICENSE`, `packages/ztf-js/LICENSE`) are **byte-for-byte identical**:
- **SHA-256:** `F4CF1BD4A32B1B8B72A9EA5365C50B9E420C928AC55AC7F433BE1D8BB507B961`
- **Copyright line:** `Copyright (c) 2026 ZTF-JS Contributors`
- **Action required:** Confirm with the project owner/contributors whether to keep `ZTF-JS Contributors` or substitute an individual/organization legal name before publishing.

### Repository Metadata
No `.git` directory or remote repository exists in this workspace. Accordingly, `repository`, `homepage`, `bugs`, and `keywords` were **intentionally omitted** rather than fabricated. Add real URLs after pushing to your source-control host.

### npm Scope & Auth Status (Read-Only Check)
- **`npm.cmd whoami`:** `ENEEDAUTH` (machine is not logged into npm; no account settings were changed).
- **Registry queries (`npm.cmd view <pkg> version`):**
  - `@ztfjs/sdk` → `E404` (not published)
  - `@ztfjs/express-mw` → `E404` (not published)
  - `@ztfjs/policy-service` → `E404` (not published)
  - `@ztfjs/cli` → `E404` (not published)
  - `@ztfjs/core` → `E404` (not published)
- **Action required:** After running `npm.cmd login`, confirm you have publish permissions for the `@ztfjs` organization on npmjs.com (a scoped `E404` cannot distinguish between an unclaimed org and a private/uncreated org).

---

## 3. Build, Test & Security Audit Results

| Check | Status | Result |
|---|---|---|
| `npm.cmd run build` (`tsc -b && npm run build -w ztf-dashboard`) | **PASS** | Exit `0`; Vite `7.3.8` built dashboard in `1.04s` |
| Hostel frontend `vite build` (`8.3.1`) | **PASS** | Exit `0`; built in `1.07s` *(no unit test script in frontend)* |
| Hostel backend syntax check (`run check`) | **PASS** | Exit `0` |
| Monorepo Vitest (`npm.cmd test`, real MongoDB + real Redis DB 15) | **PASS** | **`20/20` files, `218/218` tests** (`20.19s`; temp DB dropped) |
| Hostel backend tests (`security` + `device-otp` integration) | **PASS** | **`34/34` tests** (`5.53s`) |
| Dashboard smoke tests (`node scripts/dashboard-smoke.mjs`) | **PASS** | **`21/21` checks** (`0` uncaught errors) |
| Consumer tarball install (`npm.cmd run test:consumer`) | **PASS** | **`33/33` checks** (clean external install, deduplicated `@ztfjs/sdk`, browser-safe check, `ztf` & `ztf-pds` shims) |
| Docker `npm ci` audit (`node:22-slim`, excludes Hostel backend) | **PASS** | **`found 0 vulnerabilities`** |
| Docker `npm prune --omit=dev` audit | **PASS** | **`found 0 vulnerabilities`** |
| Root `npm.cmd audit --omit=dev` / `npm.cmd audit` | **FLAGGED (nested private app)** | `2 critical` strictly in `integrations/hostel-management/backend/node_modules/{mongodb,mongoose}` (`mongoose@8`). **Zero advisories** in the 5 publishable `@ztfjs/*` packages (`@ztfjs/policy-service` uses `mongoose@9`). |

---

## 4. Docker Compose Verification (Post-Rename)

- **Image build (`docker compose up --build -d --wait`):** All 3 images built cleanly (`ztf-js-pds`, `ztf-js-demo`, `ztf-js-dashboard`). `npm ci` (`added 334 packages, found 0 vulnerabilities`) and `npm prune --omit=dev` (`found 0 vulnerabilities`) passed inside `node:22-slim`.
- **Finding #1 — `ZTF_MFA_KEY` empty string quirk:** Running `docker compose up` *without* `ZTF_MFA_KEY` in the environment exited `1`:
  - `pds-1 | startup failed: mfaKey must be at least 32 characters`
  - Cause: `docker-compose.yml` line 30 writes `ZTF_MFA_KEY: ${ZTF_MFA_KEY:-}`, passing `""` instead of omitting the variable. `SecurityService` rejects `mfaKey !== undefined && mfaKey.length < 32`. Security validation was **not** weakened.
- **Finding #2 — Orphan container notice:** Docker warned `Found orphan containers (ztf-js-policy-service-1)` from a prior Compose project layout (clean up with `docker compose down --remove-orphans` if desired).
- **Live runtime check (with ephemeral random `ZTF_MFA_KEY`, `ZTF_SERVICE_KEY`, `ZTF_ADMIN_KEY`, `ZTF_ACCOUNT_HASH_KEY`, `JWT_SECRET`):** **PASS** — all **5/5** containers healthy/up (`mongo`, `redis`, `pds`, `demo`, `dashboard`):
  - `GET http://127.0.0.1:4000/healthz` → `200`
  - `GET http://127.0.0.1:4000/readyz` → `200 {"status":"ready","checks":{"policies":"loaded","audit":"up","cache":"up"}}`
  - `GET http://127.0.0.1:4000/admin/status` → `401` (no key) / `200` (with key; `service: "ztf-policy-service"`, `audit.store: "mongodb"`, `cache.status: "up"`, `policyCount: 7`)
  - `GET http://127.0.0.1:3000/public/health` → `200 {"ok":true}`
  - `GET http://127.0.0.1:3000/api/orders` → `401` (no token)
  - `GET http://127.0.0.1:8080/` → `200` (`X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'`)
  - `GET http://127.0.0.1:8080/pds/readyz` → `200 {"status":"ready","checks":{"policies":"loaded","audit":"up","cache":"up"}}`
  - Clean teardown: `docker compose down -v` completed with exit `0`.

---

## 5. `npm pack --dry-run` & Tarball Content / Secret Scan

Every tarball was inspected both via `npm pack --dry-run --json` and by extracting a temporary copy into `%TEMP%` to scan for `.ts` sources, `test/` directories, `.env*` files, `.tgz` files, `node_modules/`, and secret patterns (AWS keys, private keys, GitHub tokens, Slack tokens, MongoDB SRV credentials). Temporary folders were deleted immediately after scanning.

| Package | Version | Tarball Filename | Size / Unpacked | Entries | `LICENSE` | `README.md` | `localDeps` | `badFiles` | `secretHits` |
|---|---|---|---|---:|---|---|---:|---:|---:|
| `@ztfjs/sdk` | `0.1.0` | `ztfjs-sdk-0.1.0.tgz` | `23,698 B` / `93,148 B` | 35 | Yes | Yes | `0` | `0` | `0` |
| `@ztfjs/express-mw` | `0.1.0` | `ztfjs-express-mw-0.1.0.tgz` | `30,302 B` / `120,580 B` | 19 | Yes | Yes | `0` | `0` | `0` |
| `@ztfjs/policy-service` | `0.1.0` | `ztfjs-policy-service-0.1.0.tgz` | `95,888 B` / `481,585 B` | 75 | Yes | Yes | `0` | `0` | `0` |
| `@ztfjs/cli` | `0.1.0` | `ztfjs-cli-0.1.0.tgz` | `12,535 B` / `45,260 B` | 15 | Yes | Yes | `0` | `0` | `0` |
| `@ztfjs/core` | `0.1.0` | `ztfjs-core-0.1.0.tgz` | `5,323 B` / `16,512 B` | 7 | Yes | Yes | `0` | `0` | `0` |

No unintended files, secrets, `.env` files, source `.ts` files, test files, or local dependencies were found in any tarball.

---

## 6. Dependency Publication Order

Publish strictly in this order so each dependent package can resolve its `"^0.1.0"` `@ztfjs/*` dependency on npm:

1. **`@ztfjs/sdk`** (`packages/ztf-sdk`) — zero internal dependencies
2. **`@ztfjs/express-mw`** (`packages/ztf-express-mw`) — depends on `@ztfjs/sdk`
3. **`@ztfjs/policy-service`** (`packages/ztf-policy-service`) — depends on `@ztfjs/sdk`
4. **`@ztfjs/cli`** (`packages/ztf-cli`) — depends on `@ztfjs/sdk`
5. **`@ztfjs/core`** (`packages/ztf-js`) — depends on `@ztfjs/sdk`, `@ztfjs/express-mw`, `@ztfjs/policy-service`

---

## 7. Exact PowerShell Publish Commands (Do Not Run Until Approved)

Run from `c:\Users\VICTUS\Downloads\ztf-js-hostel-integration\ztf-js` after authenticating and confirming ownership of `@ztfjs`, copyright line, and repository metadata:

```powershell
# 0. Authenticate and verify scope access
npm.cmd login
npm.cmd whoami

# Optional clean rebuild before publishing
npm.cmd run build:libs

# 1. Publish @ztfjs/sdk
Push-Location "packages\ztf-sdk"
npm.cmd publish --access public
Pop-Location

# 2. Publish @ztfjs/express-mw
Push-Location "packages\ztf-express-mw"
npm.cmd publish --access public
Pop-Location

# 3. Publish @ztfjs/policy-service
Push-Location "packages\ztf-policy-service"
npm.cmd publish --access public
Pop-Location

# 4. Publish @ztfjs/cli
Push-Location "packages\ztf-cli"
npm.cmd publish --access public
Pop-Location

# 5. Publish @ztfjs/core
Push-Location "packages\ztf-js"
npm.cmd publish --access public
Pop-Location
```

*(Each manifest already declares `"publishConfig": { "access": "public" }`; passing `--access public` explicitly is safe defense in depth.)*

---

## 8. Post-Publication Verification Commands

```powershell
# 1. Verify metadata and published versions on npmjs.com
foreach ($pkg in @("@ztfjs/sdk","@ztfjs/express-mw","@ztfjs/policy-service","@ztfjs/cli","@ztfjs/core")) {
  npm.cmd view $pkg name version license engines.node bin exports dist.tarball
}

# 2. Clean external install smoke test from the public npm registry
$verifyDir = Join-Path $env:TEMP "ztfjs-postpublish-verify"
if (Test-Path $verifyDir) { Remove-Item $verifyDir -Recurse -Force }
New-Item -ItemType Directory -Path $verifyDir | Out-Null
Push-Location $verifyDir
npm.cmd init -y
npm.cmd pkg set type=module
npm.cmd install @ztfjs/core @ztfjs/cli express@^5 jsonwebtoken@^9
npx.cmd ztf --help
npx.cmd ztf-pds --help 2>&1 | Select-Object -First 5
node -e "import('@ztfjs/sdk').then(m => console.log('sdk ok:', typeof m.validatePolicy, 'PdsAdminClient leaked:', 'PdsAdminClient' in m))"
node -e "import('@ztfjs/core').then(m => console.log('core ok:', typeof m.ZTF, typeof m.ZtfError, typeof m.requireZtfAccess))"
node -e "import('@ztfjs/express-mw/adapters').then(m => console.log('adapters ok:', typeof m.fromExpressUser))"
Pop-Location
Remove-Item $verifyDir -Recurse -Force
```

---

## 9. Unresolved Issues & Pre-Publish Checklist

1. **npm auth & `@ztfjs` org ownership:** Machine is not logged in (`ENEEDAUTH`); confirm ownership/2FA on `@ztfjs` before publishing.
2. **Git repo & package metadata:** Initialize/push repository and add `repository`, `homepage`, `bugs`, and `keywords` fields to all 5 manifests before publishing if public discoverability is desired.
3. **Copyright holder confirmation:** Verify `Copyright (c) 2026 ZTF-JS Contributors` in `LICENSE` and all 5 package copies.
4. **`docker-compose.yml` empty `ZTF_MFA_KEY`:** Change `ZTF_MFA_KEY: ${ZTF_MFA_KEY:-}` (or require it in `.env.example` / Compose) so running Compose without `ZTF_MFA_KEY` does not pass `""` and fail startup.
5. **Orphan Docker container:** `ztf-js-policy-service-1` remains from a prior Compose layout (`docker compose down --remove-orphans`).
6. **Nested Hostel backend dependency advisories:** Upgrade `mongoose@8` → `mongoose@9` in `integrations/hostel-management/backend` separately (with full MongoDB regression tests) to clear the 2 critical advisories reported by root `npm audit`; this does **not** affect the 5 publishable `@ztfjs/*` packages.
7. **Preserved API field:** `GET /admin/status` still returns `"service": "ztf-policy-service"` (preserved for API compatibility).
8. **Scope of this audit:** External SMTP delivery, formal third-party penetration testing, multi-replica production load testing, and npm 11+ `npm install` without lockfile remain untested.
