// Installs the PACKED packages into a clean project outside the monorepo and uses only public entry points.
//   npm run build:libs && node scripts/consumer-test.mjs
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const work = mkdtempSync(join(tmpdir(), "ztf-consumer-"));
const packs = join(work, "packs"); mkdirSync(packs);
const app = join(work, "app"); mkdirSync(app);
let failures = 0;
const check = (n, ok, extra = "") => { console.log(`  ${ok ? "PASS" : "FAIL"}  ${n}${ok ? "" : " " + extra}`); if (!ok) failures++; };
const IS_WIN = process.platform === "win32";
const NPM = IS_WIN ? "npm.cmd" : "npm";
const run = (cmd, args, opts = {}) => execFileSync(cmd, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], ...(IS_WIN && cmd.endsWith(".cmd") ? { shell: true } : {}), ...opts });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

console.log("== npm pack ==");
const PACKAGES = [
  { dir: "ztf-sdk", name: "@ztfjs/sdk" },
  { dir: "ztf-express-mw", name: "@ztfjs/express-mw" },
  { dir: "ztf-policy-service", name: "@ztfjs/policy-service" },
  { dir: "ztf-cli", name: "@ztfjs/cli" },
  { dir: "ztf-js", name: "@ztfjs/core" }
];
const tarballs = [];
for (const pkg of PACKAGES) {
  const out = run(NPM, ["pack", "--pack-destination", packs, "--json"], { cwd: join(ROOT, "packages", pkg.dir) });
  const info = JSON.parse(out)[0];
  tarballs.push(join(packs, info.filename));
  const files = info.files.map((f) => f.path);
  check(`${pkg.name}: tarball contains dist + package.json, no sources/tests`, files.includes("dist/index.js") || files.includes("dist/bin.js"));
  check(`${pkg.name}: ships TypeScript declarations`, files.includes("dist/index.d.ts") || files.includes("dist/bin.d.ts"));
  if (pkg.name === "@ztfjs/express-mw") {
    check("@ztfjs/express-mw: tarball ships dist/adapters.js + dist/adapters.d.ts", files.includes("dist/adapters.js") && files.includes("dist/adapters.d.ts"));
  }
  check(`${pkg.name}: no .ts sources or test files shipped`, !files.some((f) => (f.endsWith(".ts") && !f.endsWith(".d.ts")) || f.includes("test")));
}

console.log("== clean install (peer deps declared by the consumer, as documented) ==");
writeFileSync(join(app, "package.json"), JSON.stringify({ name: "consumer-app", version: "1.0.0", type: "module", private: true, dependencies: { express: "^5.0.0", jsonwebtoken: "^9.0.2" } }));
run(NPM, ["install", "--no-audit", "--no-fund", ...tarballs], { cwd: app });
for (const pkg of PACKAGES) check(`${pkg.name} installed from tarball`, existsSync(join(app, "node_modules", ...pkg.name.split("/"), "package.json")));
check("exactly one copy of @ztfjs/sdk (no duplicate nested install)", !existsSync(join(app, "node_modules/@ztfjs/express-mw/node_modules/@ztfjs/sdk")));

console.log("== public entry points resolve and export what the docs say ==");
writeFileSync(join(app, "exports.mjs"), `
import * as mw from "@ztfjs/express-mw";
import * as jwtmod from "@ztfjs/express-mw/jwt";
import * as adapters from "@ztfjs/express-mw/adapters";
import * as sdk from "@ztfjs/sdk";
import * as sdkServer from "@ztfjs/sdk/server";
import * as pds from "@ztfjs/policy-service";
const need = (o, names, label) => { const missing = names.filter((n) => !(n in o)); if (missing.length) { console.log("MISSING " + label + ": " + missing); process.exit(3); } };
need(mw, ["ztf", "requireZtfAccess", "PdsClient"], "@ztfjs/express-mw");
need(jwtmod, ["jwtAuth"], "@ztfjs/express-mw/jwt");
need(adapters, ["identityAdapter", "fromExpressUser", "fromExpressSession", "fromOidcClaims", "normalizeVerifiedIdentity"], "@ztfjs/express-mw/adapters");
need(sdk, ["validatePolicy", "parsePolicyDocument", "ZtfError", "resolveRequestId", "RISK_LEVELS"], "@ztfjs/sdk");
need(sdkServer, ["PdsClient", "PdsAdminClient", "probeReadiness", "readPolicyFile", "validatePolicy"], "@ztfjs/sdk/server");
need(pds, ["createPdsApp", "PolicyEngine", "RiskAssessor", "ContextCollector", "RedisDecisionCache", "MongoAuditStore", "AuditLogger", "FilePolicyStore"], "@ztfjs/policy-service");
if ("PdsAdminClient" in sdk) { console.log("browser-safe entry leaked server code"); process.exit(4); }
console.log("exports ok");
`);
try { check("all documented exports exist; browser-safe entry has no server code", run("node", ["exports.mjs"], { cwd: app }).includes("exports ok")); }
catch (e) { check("exports", false, (e.stdout || "") + (e.stderr || "")); }

writeFileSync(join(app, "unified.mjs"), `
import express from "express";
import { ZTF, requireZtfAccess, xssProtection, csrfProtection, rateLimitProtection } from "@ztfjs/core";
const ztf = new ZTF({ jwtSecret: "x".repeat(40), security: { deviceTrust: "monitor" }, policies: [{ id: "p", name: "p", enabled: true, effect: "ALLOW", resource: "dashboard", actions: ["read"] }] });
const app = express();
app.use(express.json()); app.use(ztf.middleware()); app.use(xssProtection()); app.use(csrfProtection({ ignorePaths: ["/login"] }));
app.post("/login", rateLimitProtection(), async (req, res) => { const s = await ztf.startSession(req, "u"); const { default: jwt } = await import("jsonwebtoken"); res.json({ token: jwt.sign({ sid: s.sessionId }, "x".repeat(40), { subject: "u", expiresIn: "5m" }) }); });
app.get("/dashboard", requireZtfAccess({ resource: "dashboard", action: "read" }), (_q, r) => r.send("ok"));
const server = app.listen(0, async () => {
  const base = "http://127.0.0.1:" + server.address().port;
  const { token } = await (await fetch(base + "/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "u" }) })).json();
  const a = (await fetch(base + "/dashboard")).status, b = (await fetch(base + "/dashboard", { headers: { authorization: "Bearer " + token } })).status;
  console.log("unified", a, b); server.close(); process.exit(0);
});
`);
check("@ztfjs/core single package: 401 without token, 200 with session", run("node", ["unified.mjs"], { cwd: app }).includes("unified 401 200"));

console.log("== npx ztf init (installed bin) ==");
const ztfBin = join(app, IS_WIN ? "node_modules/.bin/ztf.cmd" : "node_modules/.bin/ztf");
const initOut = run(ztfBin, ["init"], { cwd: app });
check("init creates config + sample policies", initOut.includes("created  ztf.config.json") && existsSync(join(app, "policies/policies.json")));
check("sample policies validate", run(ztfBin, ["policy", "validate"], { cwd: app }).includes("OK"));

console.log("== a real app using only the installed packages ==");
writeFileSync(join(app, "server.mjs"), `
import express from "express";
import { ztf, requireZtfAccess } from "@ztfjs/express-mw";
import { fromExpressUser } from "@ztfjs/express-mw/adapters";
const app = express();
app.use((req, _res, next) => { const h = req.headers["x-user"]; if (h) req.user = JSON.parse(h); next(); }); // stand-in for your auth
app.use(fromExpressUser((u) => ({ userId: u.id, roles: u.roles, authState: "authenticated" })));
app.use(ztf({ policyServiceUrl: process.env.ZTF_PDS_URL, serviceApiKey: process.env.ZTF_SERVICE_KEY }));
app.get("/orders", requireZtfAccess({ resource: "orders", action: "read" }), (_q, r) => r.json({ ok: true }));
app.listen(Number(process.env.PORT));
`);
const PDS = 4310, APP = 3310, SVC = "consumer-service-key-0123456789-abcdefghijkl", ADM = "consumer-admin-key-01234567890-abcdef";
const procs = [];
const spawnP = (cmd, args, env) => { const p = spawn(cmd, args, { cwd: app, env: { ...process.env, ...env }, stdio: "ignore" }); procs.push(p); return p; };
try {
  check("ztf-pds bin shim installed", existsSync(join(app, IS_WIN ? "node_modules/.bin/ztf-pds.cmd" : "node_modules/.bin/ztf-pds")));
  spawnP("node", [join(app, "node_modules/@ztfjs/policy-service/dist/bin.js")], { ZTF_PDS_PORT: PDS, ZTF_SERVICE_KEYS: SVC, ZTF_ADMIN_KEYS: `ops:admin:${ADM}`, ZTF_POLICY_FILE: join(app, "policies/policies.json"), ZTF_LOG_LEVEL: "error" });
  spawnP("node", ["server.mjs"], { PORT: APP, ZTF_PDS_URL: `http://127.0.0.1:${PDS}`, ZTF_SERVICE_KEY: SVC });
  for (let i = 0; i < 50; i++) { try { await fetch(`http://127.0.0.1:${PDS}/healthz`); await fetch(`http://127.0.0.1:${APP}/orders`); break; } catch { await sleep(200); } }
  const get = async (user) => (await fetch(`http://127.0.0.1:${APP}/orders`, { headers: user ? { "x-user": JSON.stringify(user) } : {} })).status;
  check("unauthenticated -> 401", (await get()) === 401);
  check("guest -> 403", (await get({ id: "g", roles: ["guest"] })) === 403);
  check("employee (sample policy) -> 200", (await get({ id: "e", roles: ["employee"] })) === 200);
  const cli = (args) => run(ztfBin, args, { cwd: app, env: { ...process.env, ZTF_PDS_URL: `http://127.0.0.1:${PDS}`, ZTF_ADMIN_KEY: ADM } });
  check("ztf policy list against the live service", cli(["policy", "list"]).includes("employee-read-orders"));
  check("ztf audit shows the decisions", cli(["audit"]).includes("orders:read"));
  check("ztf doctor passes", cli(["doctor"]).includes("All checks passed"));
} catch (e) { check("consumer app run", false, (e.stdout || "") + (e.stderr || "") + e.message); }
finally { for (const p of procs) p.kill(); }

console.log(failures ? `\n${failures} FAILED` : "\nCONSUMER INSTALL TEST PASSED");
process.exit(failures ? 1 : 0);
