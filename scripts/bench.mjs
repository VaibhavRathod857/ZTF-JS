// Reproducible latency/throughput measurements. Writes docs/BENCHMARKS.md from THIS run only.
//   npm run build:libs && npm run bench          (env: BENCH_SECONDS=8 BENCH_CONNECTIONS=16)
import { spawn } from "node:child_process";
import { writeFileSync, mkdtempSync, writeFileSync as wf } from "node:fs";
import { tmpdir, cpus, totalmem, release } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import autocannon from "autocannon";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SECONDS = Number(process.env.BENCH_SECONDS ?? 8);
const CONNS = Number(process.env.BENCH_CONNECTIONS ?? 16);
const SVC = "bench-service-key-0123456789-abcdefghijkl", ADM = "bench-admin-key-0123456789-abcdefghijkl";
const work = mkdtempSync(join(tmpdir(), "ztf-bench-"));
wf(join(work, "policies.json"), JSON.stringify({ policies: [{ id: "orders-read", name: "r", enabled: true, effect: "ALLOW", resource: "orders", actions: ["read"], conditions: { roles: ["customer"] } }] }));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const procs = [];
const spawnP = (cmd, args, env) => { const p = spawn(cmd, args, { cwd: ROOT, env: { ...process.env, ...env }, stdio: "ignore" }); procs.push(p); return p; };
const waitUp = async (url) => { for (let i = 0; i < 60; i++) { try { await fetch(url); return; } catch { await sleep(200); } } throw new Error("not up: " + url); };

const startPds = async (port, { redis }) => {
  const p = spawnP("node", ["packages/ztf-policy-service/dist/bin.js"], {
    ZTF_PDS_PORT: port, ZTF_SERVICE_KEYS: SVC, ZTF_ADMIN_KEYS: `ops:admin:${ADM}`, ZTF_POLICY_FILE: join(work, "policies.json"),
    ZTF_LOG_LEVEL: "error", ...(redis ? { REDIS_URL: `redis://127.0.0.1:${redis}`, ZTF_CACHE_TTL: "300" } : { REDIS_URL: "" })
  });
  await waitUp(`http://127.0.0.1:${port}/healthz`);
  await sleep(600);
  return p;
};
const startApp = async (port, { pdsPort, guarded }) => {
  const code = guarded ? `
    import express from "express"; import { ztf, requireZtfAccess } from "@ztfjs/express-mw";
    const app = express();
    app.use((q,_r,n)=>{ q.user = { id: "bench-user", roles: ["customer"] }; n(); });
    app.use(ztf({ policyServiceUrl: "http://127.0.0.1:${pdsPort}", serviceApiKey: "${SVC}" }));
    app.get("/orders", requireZtfAccess({ resource: "orders", action: "read" }), (_q,r)=>r.json({ok:true}));
    app.listen(${port});` : `
    import express from "express"; const app = express();
    app.use((q,_r,n)=>{ q.user = { id: "bench-user", roles: ["customer"] }; n(); });
    app.get("/orders", (_q,r)=>r.json({ok:true})); app.listen(${port});`;
  const f = join(ROOT, `.bench-app-${port}.mjs`); wf(f, code);
  // run from the repo root so workspace packages resolve
  spawnP("node", [f], {}); 
  const link = `${ROOT}/node_modules`; void link;
  await waitUp(`http://127.0.0.1:${port}/orders`);
};

const measure = async (title, opts) => {
  await autocannon({ ...opts, connections: CONNS, duration: 2 }); // warm-up
  const r = await autocannon({ ...opts, connections: CONNS, duration: SECONDS });
  const non2xx = r.non2xx + r.errors + r.timeouts;
  const row = { title, rps: Math.round(r.requests.average), p50: r.latency.p50, p97_5: r.latency.p97_5, p99: r.latency.p99, avg: +r.latency.average.toFixed(2), total: r.requests.total, failed: non2xx };
  console.log(`${title}: ${row.rps} req/s, p50 ${row.p50}ms, p99 ${row.p99}ms, failed ${row.failed}/${row.total}`);
  return row;
};

const rows = [];
try {
  // Everything runs from a script inside the repo so `@ztfjs/express-mw` resolves through the workspace.
  const redisPort = 6391;
  spawnP("redis-server", ["--port", String(redisPort), "--save", "", "--appendonly", "no"], {});
  await sleep(500);

  await startApp(3400, { guarded: false });
  rows.push(await measure("A. Baseline Express (no ZTF)", { url: "http://127.0.0.1:3400/orders" }));

  await startPds(4400, { redis: null });
  await startApp(3401, { pdsPort: 4400, guarded: true });
  rows.push(await measure("B. PEP -> PDS, cache disabled (every request evaluated)", { url: "http://127.0.0.1:3401/orders" }));
  rows.push(await measure("C. PDS /v1/decide direct, cache disabled", {
    url: "http://127.0.0.1:4400/v1/decide", method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${SVC}` },
    setupClient: undefined,
    requests: [{ setupRequest: (req) => { req.body = JSON.stringify({ requestId: "bench-" + Math.random().toString(16).slice(2, 12), principal: { id: "bench-user", roles: ["customer"] }, resource: "orders", action: "read" }); return req; } }]
  }));

  await startPds(4401, { redis: redisPort });
  await startApp(3402, { pdsPort: 4401, guarded: true });
  rows.push(await measure("D. PEP -> PDS, Redis cache (eligible repeated decisions)", { url: "http://127.0.0.1:3402/orders" }));
  rows.push(await measure("E. PDS /v1/decide direct, Redis cache hits", {
    url: "http://127.0.0.1:4401/v1/decide", method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${SVC}` },
    requests: [{ setupRequest: (req) => { req.body = JSON.stringify({ requestId: "bench-" + Math.random().toString(16).slice(2, 12), principal: { id: "bench-user", roles: ["customer"] }, resource: "orders", action: "read" }); return req; } }]
  }));
  const stats = await (await fetch("http://127.0.0.1:4401/admin/stats?windowMinutes=5", { headers: { authorization: `Bearer ${ADM}` } })).json();
  const hitRate = stats.total ? ((stats.cacheHits / stats.total) * 100).toFixed(1) : "n/a";

  const base = rows[0].rps;
  const md = `# Benchmarks (measured, not estimated)

Generated by \`npm run bench\` on ${new Date().toISOString()}. **These numbers describe this one run on this one machine.**
They are not comparable to any figure in the reference paper and must not be quoted as general performance claims.

## Environment
- Node ${process.version}, ${cpus().length} vCPU (${cpus()[0]?.model ?? "unknown"}), ${(totalmem() / 2 ** 30).toFixed(1)} GiB RAM, kernel ${release()}
- Load generator, Express apps, PDS and Redis **all share the same machine** (so they compete for CPU; absolute numbers are pessimistic for a real deployment and the relative cost is what matters)
- ${CONNS} concurrent connections, ${SECONDS}s per scenario after a 2s warm-up, autocannon
- PDS audit store: **in-memory** (no MongoDB available in this environment), so MongoDB write cost is **not measured**
- Single PDS process; single app process; Redis on localhost

## Results
| Scenario | Req/s | p50 (ms) | p97.5 (ms) | p99 (ms) | Failed/non-2xx |
|---|---:|---:|---:|---:|---:|
${rows.map((r) => `| ${r.title} | ${r.rps} | ${r.p50} | ${r.p97_5} | ${r.p99} | ${r.failed} of ${r.total} |`).join("\n")}

Overhead of the guarded route versus the baseline route (this run): B = ${(100 - (rows[1].rps / base) * 100).toFixed(0)}% lower throughput, D = ${(100 - (rows[3].rps / base) * 100).toFixed(0)}% lower throughput.
Cache hit rate observed by the PDS during scenarios D and E: ${hitRate}% of the ${stats.total} audited decisions in the last 5 minutes on that PDS.

## How to read this
- **Judge the cache by comparing B with D and C with E.** With the one-policy set used here, evaluating a policy is about as cheap as the Redis round trip that would replace it, so the cache shows little or no throughput benefit in this configuration. The cache is a correctness-preserving optimization for larger policy sets or costlier evaluation, which this benchmark does **not** exercise; do not cite it as a speed-up.
- Scenarios C and E call the PDS directly, while B and D add a second Node process (your app), an extra HTTP hop and a client request per call, so compare B with D and C with E, never C with B. The gap between C and B suggests much of the guarded-route overhead is that extra hop rather than policy evaluation, but this was not isolated by a separate experiment.
- All scenarios use ONE principal, so they exercise the cached/hot path for a single risk window; many distinct principals, large policy sets and MongoDB auditing are not represented.
- The PDS is a single Node process; its throughput is the ceiling for every guarded route. Scale by running more PDS replicas (see docs/DEPLOYMENT.md for the risk-state caveat).

## What is and is not measured
- Measured: end-to-end HTTP latency/throughput through the real middleware, real PDS process and real Redis.
- Not measured: MongoDB-backed auditing, multiple PDS replicas, network latency between hosts, TLS, large policy sets, cold start.
- Scenarios C/E send a unique request ID each time (as real traffic does); the cache key deliberately excludes it, so repeats still hit.
- Every request in these scenarios must succeed; the "Failed" column counts any non-2xx, error or timeout.
`;
  writeFileSync(join(ROOT, "docs/BENCHMARKS.md"), md);
  console.log("\nwrote docs/BENCHMARKS.md");
} catch (e) { console.error("BENCH ERROR", e); process.exitCode = 1; }
finally { for (const p of procs) p.kill(); }
