import { spawn, spawnSync } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import express from "express";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ZTF, reportLoginFailure, reportLoginSuccess, sendRateLimit } from "@ztfjs/core";
import {
  AuditLogger, BruteForceGuard, DEFAULT_ATTEMPT_LIMITS, MemoryAuditStore, MemorySecurityStore,
  RedisSecurityStore, RiskAssessor, SecurityService, accountTag
} from "@ztfjs/policy-service";
import type { SecurityStore } from "@ztfjs/policy-service";

const freePort = () => new Promise<number>((res) => { const s = createServer().listen(0, () => { const p = (s.address() as AddressInfo).port; s.close(() => res(p)); }); });
const BIN = join(process.cwd(), "packages/ztf-policy-service/dist/bin.js");
const SVC = "bf-test-service-key-0123456789-abcdefghij";
const ADM = "bf-test-admin-key-0123456789-abcdefghijkl";
const HASH_KEY = "bf-test-hmac-account-hash-key-0123456789-xyz";
const HASH_KEY_ROTATED = "bf-test-hmac-rotated-hash-key-9876543210-abc";

function makeHookApp(store: SecurityStore, limits = {}, accountHashKey: string | undefined = HASH_KEY) {
  const auditStore = new MemoryAuditStore();
  const z = new ZTF({
    jwtSecret: "bf-test-jwt-secret-0123456789-abcdefghij",
    accountHashKey,
    securityStore: store,
    auditStore,
    policies: [],
    sessions: { attempts: { windowSeconds: 60, maxPerPair: 3, maxPerAccount: 6, maxPerIp: 8, lockoutSeconds: 2, delayAfter: 100, baseDelayMs: 0, maxDelayMs: 0, stuffingAccounts: 10, distributedIps: 10, ...limits } }
  });
  const app = express();
  app.set("trust proxy", true);
  app.use(express.json());
  app.use(z.middleware());
  app.post("/auth/sign-in", async (req, res) => {
    const account = req.body?.identifier;
    const password = req.body?.password;
    const canonical = req.body?.canonical === true;
    try {
      if (password !== "correct-pw") {
        const verdict = await reportLoginFailure(req, { scope: "auth", account, canonical, reason: "invalid_credentials" });
        if (sendRateLimit(res, verdict)) return;
        return void res.status(401).json({ error: "invalid" });
      }
      await reportLoginSuccess(req, { scope: "auth", account, canonical, userId: "u-1" });
      return void res.json({ ok: true });
    } catch {
      return void res.status(503).json({ error: "unavailable" });
    }
  });
  return { app, z, auditStore };
}

describe("Reusable host-application login hooks (reportLoginFailure / reportLoginSuccess)", () => {
  it("handles first failure, repeated failures, lockout with Retry-After, IP limit, success reset (never negative or lifting lock) and privacy", async () => {
    const store = new MemorySecurityStore();
    const { app, auditStore } = makeHookApp(store);
    const badUser = "MistypedSecretUser!42";
    const badPw = "PlaintextPassword!99";

    // First failed login -> 401 allowed
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.0.0.1").send({ identifier: badUser, password: badPw }).expect(401);
    // Second and third failed logins -> 401
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.0.0.1").send({ identifier: badUser, password: badPw }).expect(401);
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.0.0.1").send({ identifier: badUser, password: badPw }).expect(401);
    // Fourth triggers lockout -> 429 with Retry-After
    const locked = await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.0.0.1").send({ identifier: badUser, password: badPw }).expect(429);
    expect(Number(locked.headers["retry-after"])).toBeGreaterThan(0);

    // Success call does NOT lift an active lock for that pair.
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.0.0.1").send({ identifier: badUser, password: "correct-pw" }).expect(200);
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.0.0.1").send({ identifier: badUser, password: badPw }).expect(429);

    // Successful login resets failures for a non-locked normalized account (case/whitespace insensitive).
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.0.0.2").send({ identifier: "Alice@Example.test", password: badPw }).expect(401);
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.0.0.2").send({ identifier: "  alice@example.test ", password: badPw }).expect(401);
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.0.0.2").send({ identifier: "alice@example.test", password: "correct-pw" }).expect(200);
    // 10 more successes must NOT drive IP counter negative!
    for (let i = 0; i < 10; i++) {
      await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.0.0.2").send({ identifier: "alice@example.test", password: "correct-pw" }).expect(200);
    }
    // IP limit (8) still triggers cleanly without extra free attempts.
    const statuses: number[] = [];
    for (let i = 0; i < 9; i++) {
      const r = await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.0.0.2").send({ identifier: `acct-${i}`, password: badPw });
      statuses.push(r.status);
    }
    expect(statuses.filter((s) => s === 429).length).toBeGreaterThanOrEqual(1);
    expect(statuses.filter((s) => s === 401)).toHaveLength(8);

    // Privacy check: raw mistyped username, password, and hashing secret never appear in audit logs.
    const log = JSON.stringify(auditStore.events);
    expect(log).not.toContain(badUser);
    expect(log).not.toContain(badPw);
    expect(log).not.toContain("correct-pw");
    expect(log).not.toContain(HASH_KEY);
    expect(auditStore.events.some((e) => e.reasonCode === "LOGIN_FAILED")).toBe(true);
    expect(auditStore.events.some((e) => e.reasonCode === "LOGIN_SUCCEEDED" && e.principalId === "u-1")).toBe(true);
  });

  it("supports canonical case-sensitive account identifiers separately from default lowercase normalization", async () => {
    const store = new MemorySecurityStore();
    const { app } = makeHookApp(store, { maxPerPair: 2, maxPerAccount: 10, maxPerIp: 20 });

    // Canonical mode: "User_ABC" and "user_abc" occupy separate buckets.
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.2.0.1").send({ identifier: "User_ABC", canonical: true, password: "wrong" }).expect(401);
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.2.0.1").send({ identifier: "User_ABC", canonical: true, password: "wrong" }).expect(401);
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.2.0.1").send({ identifier: "User_ABC", canonical: true, password: "wrong" }).expect(429);
    // Different case canonical ID still has its own fresh budget.
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.2.0.1").send({ identifier: "user_abc", canonical: true, password: "wrong" }).expect(401);

    // Default mode: "User_DEF" and " user_def " share the same bucket.
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.2.0.2").send({ identifier: "User_DEF", password: "wrong" }).expect(401);
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.2.0.2").send({ identifier: " user_def ", password: "wrong" }).expect(401);
    await request(app).post("/auth/sign-in").set("x-forwarded-for", "10.2.0.2").send({ identifier: "user_def", password: "wrong" }).expect(429);

    // Keyed HMAC tags differ by case when canonical=true, match when canonical=false, differ across keys, and never match plain SHA-256.
    const plainSha = createHash("sha256").update("user_abc").digest("hex");
    expect(accountTag("User_ABC", HASH_KEY, true)).not.toBe(accountTag("user_abc", HASH_KEY, true));
    expect(accountTag(" User_ABC ", HASH_KEY, false)).toBe(accountTag("user_abc", HASH_KEY, false));
    expect(accountTag("user_abc", HASH_KEY, false)).not.toBe(accountTag("user_abc", HASH_KEY_ROTATED, false));
    expect(accountTag("user_abc", HASH_KEY, false)).not.toContain(plainSha.slice(0, 24));
  });

  it("enforces atomic MemorySecurityStore.decrIfPositive() under concurrent successes", async () => {
    const store = new MemorySecurityStore();
    await store.set("cnt", "3", 60);
    const results = await Promise.all(Array.from({ length: 40 }, () => store.decrIfPositive("cnt", 1)));
    expect(results.every((r) => r >= 0)).toBe(true);
    expect(results.filter((r) => r === 2)).toHaveLength(1);
    expect(results.filter((r) => r === 1)).toHaveLength(1);
    expect(await store.get("cnt")).toBeUndefined();
    expect(await store.decrIfPositive("missing", 1)).toBe(0);
    expect(await store.get("missing")).toBeUndefined();
    await store.set("neg", "-5", 60);
    expect(await store.decrIfPositive("neg", 1)).toBe(0);
    expect(await store.get("neg")).toBe("-5");
    await store.set("bad", "abc", 60);
    expect(await store.decrIfPositive("bad", 1)).toBe(0);
    await expect(store.decrIfPositive("cnt", 0)).rejects.toThrow(RangeError);
    await expect(store.decrIfPositive("cnt", -2)).rejects.toThrow(RangeError);
    await expect(store.decrIfPositive("cnt", 1.5)).rejects.toThrow(RangeError);

    // Preserves existing TTL when value stays > 0.
    await store.set("ttlkey", "5", 30);
    expect(await store.decrIfPositive("ttlkey", 2)).toBe(3);
    expect(await store.ttl("ttlkey")).toBeGreaterThan(20);

    // Concurrent BruteForceGuard.success() calls never push IP counter below zero.
    const guard = new BruteForceGuard(store, { ...DEFAULT_ATTEMPT_LIMITS, maxPerIp: 2, maxPerPair: 10 }, async () => {}, HASH_KEY);
    const ipKey = { scope: "login", ip: "10.3.0.1", account: "alice" };
    await guard.check(ipKey);
    await Promise.all(Array.from({ length: 30 }, () => guard.success(ipKey)));
    expect((await guard.check(ipKey)).allowed).toBe(true);
    expect((await guard.check(ipKey)).allowed).toBe(true);
    expect((await guard.check(ipKey)).allowed).toBe(false);
  });

  it("validates accountHashKey strictly and never exposes it via config or status()", async () => {
    const mem = new MemorySecurityStore();
    expect(() => new BruteForceGuard(mem, DEFAULT_ATTEMPT_LIMITS, async () => {})).toThrow(/accountHashKey/);
    expect(() => new BruteForceGuard(mem, DEFAULT_ATTEMPT_LIMITS, async () => {}, "short")).toThrow(/32/);
    expect(() => new BruteForceGuard(mem, DEFAULT_ATTEMPT_LIMITS, async () => {}, " ".repeat(40))).toThrow(/32/);
    expect(() => new BruteForceGuard(mem, DEFAULT_ATTEMPT_LIMITS, async () => {}, "change-me-".repeat(5))).toThrow(/placeholder/);
    expect(() => accountTag("alice", "")).toThrow(/accountHashKey/);

    const audit = new AuditLogger(new MemoryAuditStore());
    const svc = new SecurityService(mem, audit, new RiskAssessor(), { accountHashKey: HASH_KEY });
    expect(JSON.stringify(svc.config)).not.toContain(HASH_KEY);
    const st = await svc.status();
    expect(st.accountHashConfigured).toBe(true);
    expect(JSON.stringify(st)).not.toContain(HASH_KEY);

    // Invalid keys fail even on memory stores.
    expect(() => new SecurityService(mem, audit, new RiskAssessor(), { accountHashKey: "short" })).toThrow(/32/);
    expect(() => new SecurityService(mem, audit, new RiskAssessor(), { accountHashKey: "replace-with-random-secret-padding-1234" })).toThrow(/placeholder/);

    // Distributed store without accountHashKey must refuse to start (prevents split HMAC keys across replicas).
    const fakeRedis = { ...mem, name: "redis" } as unknown as SecurityStore;
    expect(() => new SecurityService(fakeRedis, audit, new RiskAssessor())).toThrow(/accountHashKey is required/);
  });

  it("fails closed (503) when the security store errors during login hooks", async () => {
    const store = new MemorySecurityStore();
    const { app } = makeHookApp(store);
    store.ttl = async () => { throw new Error("down"); };
    await request(app).post("/auth/sign-in").send({ identifier: "u", password: "wrong" }).expect(503);
    store.del = async () => { throw new Error("down"); };
    await request(app).post("/auth/sign-in").send({ identifier: "u", password: "correct-pw" }).expect(503);
  });
});

describe("Distributed hooks across multiple Redis-backed instances + atomic refund + lockout expiry", () => {
  let proc: ChildProcess;
  let url: string;
  beforeAll(async () => {
    const p = await freePort();
    proc = spawn("redis-server", ["--port", String(p), "--save", "", "--appendonly", "no"], { stdio: "ignore" });
    url = `redis://127.0.0.1:${p}`;
    await new Promise((r) => setTimeout(r, 400));
  });
  afterAll(() => { proc.kill("SIGKILL"); });

  it("prevents concurrent bypass across two instances, recovers after lockout TTL, and keeps HMAC secret and raw account out of Redis", async () => {
    const s1 = new RedisSecurityStore(url);
    const s2 = new RedisSecurityStore(url);
    await Promise.all([s1.ready(), s2.ready()]);
    const a = makeHookApp(s1, { maxPerPair: 3, lockoutSeconds: 2, windowSeconds: 2 });
    const b = makeHookApp(s2, { maxPerPair: 3, lockoutSeconds: 2, windowSeconds: 2 });

    const burst = await Promise.all(
      Array.from({ length: 12 }, (_, i) =>
        request(i % 2 ? a.app : b.app).post("/auth/sign-in")
          .set("x-forwarded-for", "10.9.0.1")
          .send({ identifier: "VictimAccount@Test", password: "wrong" })
      )
    );
    expect(burst.filter((r) => r.status === 401)).toHaveLength(3);
    expect(burst.filter((r) => r.status === 429)).toHaveLength(9);

    // Wait for lockout expiration and verify recovery.
    await new Promise((r) => setTimeout(r, 2300));
    await request(a.app).post("/auth/sign-in").set("x-forwarded-for", "10.9.0.1").send({ identifier: "victimaccount@test", password: "wrong" }).expect(401);

    // Verify Redis keys contain only the keyed HMAC tag (never raw account, plain SHA-256, or secret).
    const { Redis } = await import("ioredis");
    const raw = new Redis(url);
    const keys = await raw.keys("ztf:sec:bf:*");
    const plainSha = createHash("sha256").update("victimaccount@test").digest("hex").slice(0, 24);
    const expectedTag = accountTag("victimaccount@test", HASH_KEY);
    expect(keys.some((k) => k.includes(expectedTag))).toBe(true);
    expect(keys.some((k) => k.toLowerCase().includes("victimaccount") || k.includes(plainSha) || k.includes(HASH_KEY))).toBe(false);
    for (const k of keys) {
      const t = await raw.type(k);
      if (t === "string") expect(await raw.get(k)).not.toContain(HASH_KEY);
      if (t === "set") expect((await raw.smembers(k)).join(",")).not.toContain("victimaccount");
    }
    raw.disconnect();

    // Redis outage fails closed (503).
    const dead = new RedisSecurityStore("redis://127.0.0.1:1");
    const c = makeHookApp(dead);
    await request(c.app).post("/auth/sign-in").send({ identifier: "x", password: "wrong" }).expect(503);
    await Promise.all([s1.close(), s2.close(), dead.close()]);
  });

  it("refunds Redis IP counters atomically across three concurrent clients without ever going negative", async () => {
    const s1 = new RedisSecurityStore(url);
    const s2 = new RedisSecurityStore(url);
    const s3 = new RedisSecurityStore(url);
    await Promise.all([s1.ready(), s2.ready(), s3.ready()]);
    const clients = [s1, s2, s3];

    // Direct Lua decrIfPositive() stress test + TTL preservation + edge cases.
    await s1.set("bf:atomic-test", "3", 30);
    const direct = await Promise.all(
      Array.from({ length: 60 }, (_, i) => clients[i % 3]!.decrIfPositive("bf:atomic-test", 1))
    );
    expect(direct.every((v) => v >= 0)).toBe(true);
    expect(direct.filter((v) => v === 2)).toHaveLength(1);
    expect(direct.filter((v) => v === 1)).toHaveLength(1);
    expect(await s1.get("bf:atomic-test")).toBeUndefined();
    expect(await s2.decrIfPositive("bf:atomic-missing", 1)).toBe(0);
    expect(await s3.get("bf:atomic-missing")).toBeUndefined();
    await s1.set("bf:atomic-ttl", "4", 30);
    expect(await s2.decrIfPositive("bf:atomic-ttl", 2)).toBe(2);
    expect(await s3.ttl("bf:atomic-ttl")).toBeGreaterThan(20);
    await expect(s1.decrIfPositive("bf:atomic-ttl", 0)).rejects.toThrow(RangeError);

    // End-to-end concurrent reportLoginSuccess() across 3 instances sharing Redis.
    const apps = clients.map((s) => makeHookApp(s, { maxPerIp: 2, maxPerPair: 10, windowSeconds: 60 }).app);
    await request(apps[0]!).post("/auth/sign-in").set("x-forwarded-for", "10.9.9.1").send({ identifier: "user-r", password: "wrong" }).expect(401);
    await request(apps[1]!).post("/auth/sign-in").set("x-forwarded-for", "10.9.9.1").send({ identifier: "user-r", password: "wrong" }).expect(401);
    // 45 simultaneous valid logins across 3 instances must reduce IP counter from 2 -> 0 (deleted), never negative.
    await Promise.all(
      Array.from({ length: 45 }, (_, i) =>
        request(apps[i % 3]!).post("/auth/sign-in").set("x-forwarded-for", "10.9.9.1").send({ identifier: "user-r", password: "correct-pw" }).expect(200)
      )
    );
    // Exactly maxPerIp (2) subsequent failures across distinct accounts are allowed before 429.
    const ipStatuses = [
      (await request(apps[0]!).post("/auth/sign-in").set("x-forwarded-for", "10.9.9.1").send({ identifier: "other-1", password: "wrong" })).status,
      (await request(apps[1]!).post("/auth/sign-in").set("x-forwarded-for", "10.9.9.1").send({ identifier: "other-2", password: "wrong" })).status,
      (await request(apps[2]!).post("/auth/sign-in").set("x-forwarded-for", "10.9.9.1").send({ identifier: "other-3", password: "wrong" })).status
    ];
    expect(ipStatuses).toEqual([401, 401, 429]);
    await Promise.all([s1.close(), s2.close(), s3.close()]);
  });
});

describe("ztf-pds ZTF_BF_* and ZTF_ACCOUNT_HASH_KEY environment variable configuration", () => {
  it("applies valid config, hides ZTF_ACCOUNT_HASH_KEY from status, and rejects missing/invalid secrets and bounds", async () => {
    const port = await freePort();
    const proc = spawn("node", [BIN], {
      env: {
        ...process.env,
        ZTF_PDS_PORT: String(port),
        ZTF_SERVICE_KEYS: SVC,
        ZTF_ADMIN_KEYS: `ops:admin:${ADM}`,
        ZTF_ACCOUNT_HASH_KEY: HASH_KEY,
        ZTF_POLICY_FILE: join(process.cwd(), "nonexistent-bf-test-policies.json"),
        ZTF_LOG_LEVEL: "error",
        ZTF_BF_WINDOW: "120",
        ZTF_BF_LOCKOUT: "180",
        ZTF_BF_MAX_PAIR: "3",
        ZTF_BF_MAX_ACCOUNT: "9",
        ZTF_BF_MAX_IP: "25",
        ZTF_BF_DELAY_AFTER: "0",
        ZTF_BF_BASE_DELAY_MS: "100",
        ZTF_BF_MAX_DELAY_MS: "1000",
        ZTF_BF_STUFFING_ACCOUNTS: "6",
        ZTF_BF_DISTRIBUTED_IPS: "7"
      },
      stdio: "ignore"
    });
    try {
      for (let i = 0; i < 40; i++) {
        try { const r = await fetch(`http://127.0.0.1:${port}/healthz`); if (r.ok) break; } catch {}
        await new Promise((r) => setTimeout(r, 150));
      }
      const res = await fetch(`http://127.0.0.1:${port}/admin/security/status`, { headers: { authorization: `Bearer ${ADM}` } });
      expect(res.status).toBe(200);
      const rawBody = await res.text();
      expect(rawBody).not.toContain(HASH_KEY);
      const body = JSON.parse(rawBody) as any;
      expect(body.accountHashConfigured).toBe(true);
      expect(body.config.attempts).toEqual({
        windowSeconds: 120, lockoutSeconds: 180, maxPerPair: 3, maxPerAccount: 9, maxPerIp: 25,
        delayAfter: 0, baseDelayMs: 100, maxDelayMs: 1000, stuffingAccounts: 6, distributedIps: 7
      });
    } finally {
      proc.kill();
    }

    const baseEnv = { ...process.env, ZTF_SERVICE_KEYS: SVC, ZTF_ADMIN_KEYS: `ops:admin:${ADM}` };
    const expectFail = (extra: Record<string, string>) => {
      const r = spawnSync("node", [BIN], { env: { ...baseEnv, ...extra }, encoding: "utf8", timeout: 8000 });
      expect(r.status).toBe(1);
    };
    // Invalid ZTF_BF_* values.
    expectFail({ ZTF_BF_MAX_PAIR: "0" });
    expectFail({ ZTF_BF_BASE_DELAY_MS: "500", ZTF_BF_MAX_DELAY_MS: "100" });
    // Missing ZTF_ACCOUNT_HASH_KEY with REDIS_URL set, or invalid values in any mode.
    expectFail({ REDIS_URL: "redis://127.0.0.1:6379" });
    expectFail({ ZTF_ACCOUNT_HASH_KEY: "" });
    expectFail({ ZTF_ACCOUNT_HASH_KEY: "too-short" });
    expectFail({ ZTF_ACCOUNT_HASH_KEY: " ".repeat(40) });
    expectFail({ ZTF_ACCOUNT_HASH_KEY: "replace-with-a-random-hmac-key-32-plus-chars" });
  }, 30_000);
});
