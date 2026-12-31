/** Real Redis (distributed state) and the remote PEP -> PDS path with the admin API and CLI. */
import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { run } from "../packages/ztf-cli/src/index.js";
import { AuditLogger, MemoryAuditStore, MemoryDecisionCache, MemoryPolicyStore, RedisSecurityStore, RiskAssessor, SecurityService, createPdsApp } from "@ztfjs/policy-service";
import { build, get, login } from "./security.helpers.js";
import { ADMIN_KEY, AUDITOR_KEY, SERVICE_KEY, pol } from "./helpers.js";

const port = () => new Promise<number>((res) => { const s = createServer().listen(0, () => { const p = (s.address() as AddressInfo).port; s.close(() => res(p)); }); });
let proc: ChildProcess, url: string;
beforeAll(async () => {
  const p = await port();
  proc = spawn("redis-server", ["--port", String(p), "--save", "", "--appendonly", "no"], { stdio: "ignore" });
  url = `redis://127.0.0.1:${p}`;
  await new Promise((r) => setTimeout(r, 400));
});
afterAll(() => { proc.kill("SIGKILL"); });

const redis = async () => { const s = new RedisSecurityStore(url); await s.ready(); return s; };

describe("Redis-backed security state", () => {
  it("shares sessions, revocation and lockouts between two instances", async () => {
    const s1 = await redis(), s2 = await redis();
    const a = build({ securityStore: s1 }), b = build({ securityStore: s2 });
    const { token, sessionId } = await login(a.app);
    await get(b.app, "/dashboard", token).expect(200);
    await (a.z.security as any).adminRevokeSession(sessionId);
    await get(b.app, "/dashboard", token).expect(401);

    const key = { scope: "login", ip: "9.9.9.9", account: "x" };
    const limits = { maxPerPair: 4, delayAfter: 100 };
    const verdicts = await Promise.all(Array.from({ length: 12 }, (_, i) => (i % 2 ? a : b).z.security.attemptCheck(key, limits)));
    expect(verdicts.filter((v) => v.allowed)).toHaveLength(4);
    expect(verdicts.filter((v) => !v.allowed)).toHaveLength(8);
    expect((await a.z.security.attemptCheck(key, limits)).allowed).toBe(false);
    expect((await b.z.security.attemptCheck(key, limits)).allowed).toBe(false);
    await s1.close(); await s2.close();
  });
  it("enforces lockout expiry, counter expiry, and burst resistance across two Redis instances", async () => {
    const s1 = await redis(), s2 = await redis();
    const a = build({ securityStore: s1 }), b = build({ securityStore: s2 });
    const burstKey = { scope: "login-burst", ip: "9.9.9.10", account: "burst-user" };
    const burstLimits = { maxPerPair: 4, maxPerAccount: 20, maxPerIp: 50, windowSeconds: 2, lockoutSeconds: 2, delayAfter: 100 };
    const burst = await Promise.all(Array.from({ length: 24 }, (_, i) => (i % 2 ? a : b).z.security.attemptCheck(burstKey, burstLimits)));
    expect(burst.filter((v) => v.allowed)).toHaveLength(4);
    expect(burst.filter((v) => !v.allowed).every((v) => v.retryAfterSeconds > 0 && v.retryAfterSeconds <= 2)).toBe(true);

    // Remains blocked during lockout window even from the peer instance.
    const during = await b.z.security.attemptCheck(burstKey, burstLimits);
    expect(during.allowed).toBe(false);

    // After lockout + counter TTL expire, a fresh budget is allowed again.
    await new Promise((r) => setTimeout(r, 2300));
    const afterExpiry = await a.z.security.attemptCheck(burstKey, burstLimits);
    expect(afterExpiry.allowed).toBe(true);

    // Counter window expiration without hitting lockout resets count cleanly.
    const winKey = { scope: "login-window", ip: "9.9.9.11", account: "win-user" };
    const winLimits = { maxPerPair: 3, windowSeconds: 1, lockoutSeconds: 5, delayAfter: 100 };
    expect((await a.z.security.attemptCheck(winKey, winLimits)).allowed).toBe(true);
    expect((await b.z.security.attemptCheck(winKey, winLimits)).allowed).toBe(true);
    await new Promise((r) => setTimeout(r, 1200));
    const afterWin = await Promise.all(Array.from({ length: 4 }, (_, i) => (i % 2 ? a : b).z.security.attemptCheck(winKey, winLimits)));
    expect(afterWin.filter((v) => v.allowed)).toHaveLength(3);
    expect(afterWin.filter((v) => !v.allowed)).toHaveLength(1);

    // Privacy check: raw account names never appear in Redis keys.
    const { Redis } = await import("ioredis");
    const raw = new Redis(url);
    const allKeys = await raw.keys("ztf:sec:bf:*");
    expect(allKeys.length).toBeGreaterThan(0);
    expect(allKeys.some((k) => k.includes("burst-user") || k.includes("win-user"))).toBe(false);
    raw.disconnect();
    await s1.close(); await s2.close();
  });
  it("fails closed when Redis is unreachable", async () => {
    const store = new RedisSecurityStore("redis://127.0.0.1:1");
    const { app } = build({ securityStore: store });
    await get(app, "/dashboard", (await import("./security.helpers.js")).sign("alice", "00000000-0000-0000-0000-000000000000")).expect(503);
    await store.close();
  });
});

describe("remote PDS, admin API and CLI", () => {
  it("verifies over HTTP, protects admin actions by role, and manages state from the CLI", async () => {
    const store = await redis();
    const auditStore = new MemoryAuditStore(), audit = new AuditLogger(auditStore), risk = new RiskAssessor();
    const security = new SecurityService(store, audit, risk, { accountHashKey: "dist-test-account-hash-key-0123456789" });
    const pds = createPdsApp({
      store: new MemoryPolicyStore([pol({ id: "d", resource: "dashboard", conditions: { roles: ["user"] } })]),
      cache: new MemoryDecisionCache(30), audit, risk, security,
      serviceKeys: [SERVICE_KEY], adminKeys: [{ id: "root", role: "admin", key: ADMIN_KEY }, { id: "v", role: "auditor", key: AUDITOR_KEY }]
    });
    const server = pds.listen(0, "127.0.0.1");
    await new Promise((r) => server.once("listening", r));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const { app } = build({ policyServiceUrl: base, serviceApiKey: SERVICE_KEY });
    const { token, sessionId } = await login(app, "remote");
    await get(app, "/dashboard", token).expect(200);

    const cli = async (args: string[], key = ADMIN_KEY) => {
      let out = "";
      const code = await run(args, { cwd: "/tmp", env: { ZTF_PDS_URL: base, ZTF_ADMIN_KEY: key }, out: (s) => (out += s + "\n"), err: (s) => (out += s + "\n") });
      return { code, out };
    };
    expect((await cli(["sessions", "list", "--user", "remote"])).out).toContain(sessionId);
    expect((await cli(["security", "status"])).out).toContain("redis");
    expect((await cli(["sessions", "revoke", sessionId], AUDITOR_KEY)).code).toBe(1);
    await get(app, "/dashboard", token).expect(200);
    expect((await cli(["sessions", "revoke", sessionId])).code).toBe(0);
    await get(app, "/dashboard", token).expect(401);
    expect((await cli(["security", "events"])).out).toContain("SESSION_REVOKED");
    expect((await cli(["devices", "list"], AUDITOR_KEY)).code).toBe(0);

    server.closeAllConnections(); server.close();
    await get(app, "/dashboard", token).expect(503); // PDS down: nothing passes
    await store.close();
  });
});
