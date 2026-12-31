// Browser smoke test for the dashboard against a real policy service. Run: node scripts/dashboard-smoke.mjs
import { spawn } from "node:child_process";
import { mkdtempSync, copyFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const PDS = 4210, UI = 5210;
const SVC = "smoke-service-key-0123456789-abcdefghijkl", ADMIN = "smoke-admin-key-0123456789-abcdefghijkl", AUDITOR = "smoke-auditor-key-012345678-abcdefgh";
const work = mkdtempSync(join(tmpdir(), "ztf-smoke-"));
copyFileSync(join(ROOT, "examples/express-demo/policies/policies.json"), join(work, "policies.json"));
const procs = [];
const start = (cmd, args, env) => { const p = spawn(cmd, args, { cwd: ROOT, env: { ...process.env, ...env }, stdio: "ignore" }); procs.push(p); return p; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
const check = (name, ok) => { console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}`); if (!ok) failures++; };

try {
  start("node", ["packages/ztf-policy-service/dist/bin.js"], { ZTF_PDS_PORT: PDS, ZTF_SERVICE_KEYS: SVC, ZTF_ADMIN_KEYS: `ops:admin:${ADMIN},viewer:auditor:${AUDITOR}`, ZTF_POLICY_FILE: join(work, "policies.json"), ZTF_LOG_LEVEL: "error" });
  const ui = spawn(process.execPath, [join(ROOT, "node_modules/vite/bin/vite.js"), "preview", "--port", String(UI), "--strictPort", "--host", "127.0.0.1"], { cwd: join(ROOT, "packages/ztf-dashboard"), env: { ...process.env, ZTF_PDS_URL: `http://127.0.0.1:${PDS}` }, stdio: "ignore" });
  procs.push(ui);
  for (let i = 0; i < 50; i++) { try { await fetch(`http://127.0.0.1:${PDS}/healthz`); await fetch(`http://127.0.0.1:${UI}/`); break; } catch { await sleep(200); } }

  // seed real decisions through the real API
  const decide = (principal, roles, resource, action, attrs, n = 1) => Promise.all(Array.from({ length: n }, async (_, i) =>
    (await fetch(`http://127.0.0.1:${PDS}/v1/decide`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${SVC}` },
      body: JSON.stringify({ requestId: `seed-${principal}-${resource}-${Math.random().toString(16).slice(2, 10)}`, principal: { id: principal, roles, attributes: attrs }, resource, action }) })).status));
  const rpc = (op, ...args) => fetch(`http://127.0.0.1:${PDS}/v1/security/${op}`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${SVC}` }, body: JSON.stringify({ args }) }).then((r) => r.json());
  const { result: sess } = await rpc("createSession", { userId: "smoke-user", ip: "10.0.0.1", userAgent: "smoke" });
  await rpc("registerDevice", { userId: "smoke-user", sessionId: sess.sessionId }, "smoke-laptop");
  await decide("mia", ["manager"], "invoices", "read", undefined);
  await decide("mia", ["manager"], "invoices", "read", undefined);
  await decide("erin", ["employee"], "invoices", "read", undefined, 4);
  await decide("alice", ["customer"], "orders", "update", undefined, 2);

  const browser = await chromium.launch({ executablePath: "/opt/pw-browsers/chromium", args: ["--no-sandbox"] }).catch(() => chromium.launch({ args: ["--no-sandbox"] }));
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  const pageErrors = [];
  page.on("pageerror", (e) => pageErrors.push(e.message));
  const url = `http://127.0.0.1:${UI}/`;

  console.log("== sign-in ==");
  await page.goto(url);
  await page.fill('input[type=password]', "wrong-key-xxxxxxxxxxxxxxxx");
  await page.click("button:has-text('Sign in')");
  await page.waitForSelector("[role=alert]");
  check("bad key shows an error and stays on the login form", (await page.textContent("[role=alert]")).includes("not accepted"));
  await page.fill('input[type=password]', ADMIN);
  await page.click("button:has-text('Sign in')");
  await page.waitForSelector("text=Overview");

  console.log("== overview ==");
  await page.waitForSelector(".stat");
  const stats = (await page.locator(".stat b").allTextContents());
  check("overview shows real totals (8 decisions seeded)", stats[0] === "8");
  check("deny count = 6", stats[2] === "6");
  check("cache share reflects the repeated decisions", stats[3] !== "—");
  await page.screenshot({ path: join(work, "overview.png") });

  console.log("== access decisions / filters / pagination ==");
  await page.click("nav button:has-text('Access decisions')");
  await page.waitForSelector("table");
  check("decisions table lists rows", (await page.locator("tbody tr").count()) === 8);
  await page.fill('input[aria-label=Principal]', "erin");
  await page.click("button:has-text('Apply')");
  await page.waitForFunction(() => document.querySelectorAll("tbody tr").length === 4);
  check("principal filter narrows to erin's 4 events", true);
  await page.fill('input[aria-label=Principal]', "nobody");
  await page.click("button:has-text('Apply')");
  await page.waitForSelector("text=No events match these filters.");
  check("empty state shown for no matches", true);

  console.log("== policies: disable, then confirm effect via API ==");
  await page.click("nav button:has-text('Policies')");
  await page.waitForSelector("text=manager-read-invoices");
  const row = page.locator("tr", { hasText: "manager-read-invoices" });
  await row.locator("button:has-text('Disable')").click();
  await page.waitForSelector("tr:has-text('manager-read-invoices') >> text=disabled");
  const after = await (await fetch(`http://127.0.0.1:${PDS}/v1/decide`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${SVC}` }, body: JSON.stringify({ requestId: "seed-after-disable-1", principal: { id: "mia", roles: ["manager"] }, resource: "invoices", action: "read" }) })).json();
  check("disabling in the UI flips the real decision to DENY", after.decision === "DENY");
  await page.click("button:has-text('New policy')");
  await page.fill('textarea[aria-label="Policy JSON"]', '{"id":"bad","effect":"MAYBE"}');
  await page.click("button:has-text('Validate')");
  await page.waitForSelector(".banner.bad");
  check("validation errors from the service are displayed", (await page.textContent(".banner.bad")).includes("effect"));
  await page.screenshot({ path: join(work, "policies.png") });
  await page.click("button:has-text('Cancel')");

  console.log("== audit logs show the policy change ==");
  await page.click("nav button:has-text('Audit logs')");
  await page.waitForSelector("text=policy change");
  check("policy_change event visible in audit logs", true);

  console.log("== risk, health, config ==");
  await page.click("nav button:has-text('Risk monitoring')");
  await page.waitForSelector("text=Risk monitoring");
  await page.click("nav button:has-text('Service health')");
  await page.waitForSelector("text=GET /readyz");
  check("health page reports ready", (await page.textContent("main")).includes("ready"));
  await page.click("nav button:has-text('Configuration')");
  await page.waitForSelector("text=Audit mode");
  check("config page warns the memory audit store is not durable", (await page.textContent("main")).includes("NOT durable"));

  console.log("== devices, sessions, security events ==");
  page.on("dialog", (d) => d.accept());
  await page.click("nav button:has-text('Devices')");
  await page.waitForSelector("text=smoke-laptop");
  check("registered device listed", true);
  await page.click("tr:has-text('smoke-laptop') button:has-text('Revoke')");
  await page.waitForSelector("tr:has-text('smoke-laptop') .pill:has-text('revoked')");
  check("device revoked from the console", true);
  await page.click("nav button:has-text('Sessions')");
  await page.click("tr:has-text('smoke-user') button:has-text('Revoke')");
  await page.waitForSelector("tr:has-text('smoke-user') .pill:has-text('revoked by administrator')");
  check("session revoked from the console", true);
  await page.click("nav button:has-text('Security events')");
  await page.waitForSelector("text=DEVICE_REVOKED");
  check("security events visible", true);
  await page.click(".tabs button:has-text('Logins')");
  await page.waitForSelector("text=LOGIN_SUCCEEDED");
  check("security events Logins tab filters server-side", true);
  await page.click("nav button:has-text('Users & Identity')");
  await page.waitForSelector("tr:has-text('smoke-user')");
  await page.click("tr:has-text('smoke-user') button:has-text('Inspect')");
  await page.waitForSelector("text=Identity detail:");
  check("Users & Identity lists real observed users and detail", true);
  check("zero uncaught page errors across dashboard navigation", pageErrors.length === 0);
  console.log("== read-only auditor key ==");
  await page.click("nav button:has-text('Sign out')");
  await page.fill('input[type=password]', AUDITOR);
  await page.click("button:has-text('Sign in')");
  await page.waitForSelector("text=Overview");
  await page.click("nav button:has-text('Policies')");
  await page.waitForSelector("text=employee-read-orders");
  await page.locator("tr", { hasText: "employee-read-orders" }).locator("button:has-text('Disable')").click();
  await page.waitForSelector("[role=alert]");
  check("auditor can view but the SERVICE refuses changes (403 surfaced in UI)", (await page.textContent("[role=alert]")).includes("read-only"));

  console.log("== service outage shows error + retry ==");
  procs[0].kill(); await sleep(500);
  await page.click("button:has-text('Refresh')");
  await page.waitForSelector("text=Cannot reach the policy service");
  check("outage renders an error state with a Retry button", (await page.locator("button:has-text('Retry')").count()) > 0);
  await browser.close();
} catch (e) {
  console.error("SMOKE TEST ERROR:", e.message); failures++;
} finally {
  for (const p of procs) p.kill();
}
console.log(failures ? `\n${failures} FAILED` : "\nDASHBOARD SMOKE TEST PASSED");
process.exit(failures ? 1 : 0);
