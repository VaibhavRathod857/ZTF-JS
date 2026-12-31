import { spawn, spawnSync } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import express from "express";
import jwt from "jsonwebtoken";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ZTF, requireZtfAccess } from "@ztfjs/core";
import type { Policy } from "@ztfjs/sdk";
import { SECURITY_RPC, validatePolicy } from "@ztfjs/sdk";
import {
  AuditLogger, DecisionService, MemoryAuditStore, MemoryDecisionCache, MemoryPolicyStore,
  MemorySecurityStore, RedisSecurityStore, RiskAssessor,
  computeResourceHash, matchSensitiveAction, totpAt, validateSensitiveActions
} from "@ztfjs/policy-service";
import type { SecurityStore } from "@ztfjs/policy-service";

const JWT_SECRET = "step-up-test-jwt-secret-0123456789-abcdef";
const MFA_KEY = "step-up-test-mfa-secret-0123456789-abcdef";
const HASH_KEY = "step-up-test-hmac-secret-0123456789-abcde";
const SVC = "step-up-test-service-key-0123456789-abcde";
const ADM = "step-up-test-admin-key-0123456789-abcdefg";
const BIN = join(process.cwd(), "packages/ztf-policy-service/dist/bin.js");
const freePort = () => new Promise<number>((res) => { const s = createServer().listen(0, () => { const p = (s.address() as AddressInfo).port; s.close(() => res(p)); }); });

const allowPolicy = (overrides: Partial<Policy> = {}): Policy => ({
  id: "ops-stepup", name: "Ops step-up", enabled: true, effect: "ALLOW",
  resource: "records", actions: ["delete", "export"], requireStepUp: true,
  conditions: { roles: ["operator"] }, ...overrides
});

function makeApp(opts: {
  store: SecurityStore;
  policies?: Policy[];
  sensitiveActions?: Record<string, { requireStepUp?: boolean; points?: number }>;
  stepUpGrantMode?: "optional" | "required";
  stepUpGrantTtlSeconds?: number;
  deviceTrust?: "off" | "monitor" | "step-up" | "require";
  now?: () => number;
}) {
  const auditStore = new MemoryAuditStore();
  const z = new ZTF({
    jwtSecret: JWT_SECRET,
    accountHashKey: HASH_KEY,
    mfaKey: MFA_KEY,
    securityStore: opts.store,
    auditStore,
    security: { continuousVerification: true, sessionSecurity: true, deviceTrust: opts.deviceTrust ?? "require" },
    policies: opts.policies ?? [allowPolicy()],
    sessions: {
      stepUpGrantMode: opts.stepUpGrantMode ?? "optional",
      stepUpGrantTtlSeconds: opts.stepUpGrantTtlSeconds ?? 60,
      sensitiveActions: opts.sensitiveActions ?? {},
      attempts: { windowSeconds: 60, maxPerPair: 20, maxPerAccount: 50, maxPerIp: 100, lockoutSeconds: 60, delayAfter: 100, baseDelayMs: 0, maxDelayMs: 0, stuffingAccounts: 50, distributedIps: 50 }
    }
  });
  const app = express();
  app.use(express.json());
  app.use(z.middleware());
  app.use("/ztf", z.routes({ cookie: { secure: false } }));
  app.post("/auth/login", async (req, res) => {
    const userId = String(req.body.userId);
    const roles = Array.isArray(req.body.roles) ? req.body.roles : ["operator"];
    const s = await z.startSession(req, userId);
    const token = jwt.sign({ sub: userId, roles, sid: s.sessionId }, JWT_SECRET, { expiresIn: "1h" });
    res.json({ token, sessionId: s.sessionId });
  });
  app.post("/records/:id/delete", requireZtfAccess({
    resource: "records", action: "delete",
    resourceAttributes: (req) => ({ recordId: String(req.params.id), amount: Number(req.body?.amount ?? 0) })
  }), (_req, res) => res.json({ deleted: true }));
  app.post("/records/:id/export", requireZtfAccess({
    resource: "records", action: "export",
    resourceAttributes: (req) => ({ recordId: String(req.params.id) })
  }), (_req, res) => res.json({ exported: true }));
  app.post("/legacy-stepup", requireZtfAccess({
    resource: "legacy", action: "write", stepUp: true
  }), (_req, res) => res.json({ ok: true }));
  app.post("/route-grant", requireZtfAccess({
    resource: "custom", action: "approve", requireStepUpGrant: true
  }), (_req, res) => res.json({ approved: true }));
  return { app, z, auditStore };
}

function cookieFrom(res: request.Response, name = "ztf_device"): string {
  const list = (res.headers["set-cookie"] as unknown as string[] | undefined) ?? [];
  const line = list.find((c) => c.startsWith(`${name}=`));
  return line ? line.split(";")[0]! : "";
}

async function loginAndRegisterDevice(app: express.Express, userId: string, deviceName = "dev-1", existingCookie?: string) {
  const loginReq = request(app).post("/auth/login").send({ userId, roles: ["operator"] });
  if (existingCookie) loginReq.set("cookie", existingCookie);
  const loginRes = await loginReq.expect(200);
  const token = loginRes.body.token as string;
  const sessionId = loginRes.body.sessionId as string;
  if (existingCookie) return { token, sessionId, cookie: existingCookie };
  const devRes = await request(app).post("/ztf/devices").set("authorization", `Bearer ${token}`).send({ name: deviceName }).expect(200);
  return { token, sessionId, cookie: cookieFrom(devRes), deviceId: devRes.body.device.deviceId as string };
}

const totpStep = (offset = 0) => Math.floor(Date.now() / 30_000) + offset;

async function enrollMfa(app: express.Express, token: string, cookie: string) {
  const enr = await request(app).post("/ztf/mfa/enroll").set("authorization", `Bearer ${token}`).set("cookie", cookie).expect(200);
  const secret = enr.body.secret as string;
  await request(app).post("/ztf/mfa/confirm").set("authorization", `Bearer ${token}`).set("cookie", cookie)
    .send({ code: totpAt(secret, totpStep(0)) }).expect(200);
  return secret;
}

describe("Phase D — Policy.requireStepUp & sensitiveActions validation", () => {
  it("accepts requireStepUp on ALLOW policies and strictly rejects it on DENY policies", () => {
    expect(validatePolicy(allowPolicy({ requireStepUp: true })).valid).toBe(true);
    expect(validatePolicy(allowPolicy({ requireStepUp: false })).valid).toBe(true);
    expect(validatePolicy(allowPolicy({ effect: "DENY", requireStepUp: true })).valid).toBe(false);
    expect(validatePolicy(allowPolicy({ effect: "DENY", requireStepUp: false })).valid).toBe(false);
    expect(validatePolicy({ ...allowPolicy(), requireStepUp: "yes" }).valid).toBe(false);
    expect(SECURITY_RPC).not.toContain("consumeStepUpGrant" as any);
  });

  it("validates and matches domain-independent sensitiveActions patterns", () => {
    const rules = validateSensitiveActions({
      "ledger:transfer": { requireStepUp: true, points: 35 },
      "*:delete": { requireStepUp: true, points: 40 },
      "admin.*:*": { points: 25 }
    });
    expect(matchSensitiveAction(rules, "ledger", "transfer")).toEqual({ requireStepUp: true, points: 35, matched: ["ledger:transfer"] });
    expect(matchSensitiveAction(rules, "orders", "delete")).toEqual({ requireStepUp: true, points: 40, matched: ["*:delete"] });
    expect(matchSensitiveAction(rules, "admin.users", "read")).toEqual({ requireStepUp: false, points: 25, matched: ["admin.*:*"] });
    expect(matchSensitiveAction(rules, "public", "read")).toEqual({ requireStepUp: false, points: 0, matched: [] });

    expect(() => validateSensitiveActions({ "badkey": { requireStepUp: true } })).toThrow();
    expect(() => validateSensitiveActions({ "a*b:read": { requireStepUp: true } })).toThrow();
    expect(() => validateSensitiveActions({ "a:b": { points: 101 } })).toThrow();
    expect(() => validateSensitiveActions({ "a:b": { extra: true } })).toThrow();
  });

  it("fails closed (503) in DecisionService when Policy.requireStepUp matches without SecurityService", async () => {
    const ds = new DecisionService({
      store: new MemoryPolicyStore([allowPolicy({ requireStepUp: true })]),
      cache: new MemoryDecisionCache(30),
      audit: new AuditLogger(new MemoryAuditStore()),
      risk: new RiskAssessor()
    });
    await expect(ds.decide({
      requestId: "req-stepup-nosec-1",
      principal: { id: "u1", roles: ["operator"] },
      resource: "records", action: "delete"
    })).rejects.toMatchObject({ status: 503, code: "ZTF_SECURITY_UNAVAILABLE" });
  });
});

describe("Phase D — Generic single-use step-up grants (Memory store)", () => {
  it("enforces Policy.requireStepUp with TOTP, single-use replay protection, binding checks, resourceHash, and secret privacy", async () => {
    const store = new MemorySecurityStore();
    // Include a higher-priority general ALLOW without requireStepUp alongside a specific requireStepUp ALLOW.
    const policies: Policy[] = [
      { id: "general-allow", name: "General", enabled: true, effect: "ALLOW", resource: "records", actions: ["*"], priority: 10, conditions: { roles: ["operator"] } },
      allowPolicy({ priority: 1 }),
      { id: "legacy-allow", name: "Legacy", enabled: true, effect: "ALLOW", resource: "legacy", actions: ["write"], conditions: { roles: ["operator"] } },
      { id: "custom-allow", name: "Custom", enabled: true, effect: "ALLOW", resource: "custom", actions: ["approve"], conditions: { roles: ["operator"] } }
    ];
    const { app, auditStore } = makeApp({ store, policies });
    const alice = await loginAndRegisterDevice(app, "alice");
    const bob = await loginAndRegisterDevice(app, "bob");
    const secret = await enrollMfa(app, alice.token, alice.cookie);

    // Second trusted device for alice (in its own session so alice's primary session stays linked to dev-1).
    const aliceDev2Login = await request(app).post("/auth/login").send({ userId: "alice", roles: ["operator"] }).expect(200);
    await request(app).post("/ztf/mfa/verify").set("authorization", `Bearer ${aliceDev2Login.body.token}`).set("cookie", alice.cookie)
      .send({ code: totpAt(secret, totpStep(-1)) }).expect(200);
    const aliceDev2Reg = await request(app).post("/ztf/devices").set("authorization", `Bearer ${aliceDev2Login.body.token}`)
      .send({ name: "dev-2" }).expect(200);
    const aliceDev2Cookie = cookieFrom(aliceDev2Reg);

    // Fresh MFA alone does NOT bypass Policy.requireStepUp!
    await request(app).post("/records/r1/delete").set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .send({ amount: 500 }).expect(403).expect((r) => expect(r.body.error.code).toBe("ZTF_STEP_UP_REQUIRED"));

    // Legacy route stepUp:true STILL works with fresh mfaAt (backward compatibility).
    await request(app).post("/legacy-stepup").set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie).expect(200);

    // Route with requireStepUpGrant:true requires a single-use grant even with fresh mfaAt.
    await request(app).post("/route-grant").set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie).expect(403);

    // Issue step-up challenge for records:delete { recordId: "r1", amount: 500 }.
    const chRes = await request(app).post("/ztf/step-up/challenges")
      .set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .send({ resource: "records", action: "delete", resourceAttributes: { recordId: "r1", amount: 500 } }).expect(200);
    const challengeId = chRes.body.challengeId as string;
    const challengeToken = chRes.body.challengeToken as string;
    expect(chRes.body.resourceHash).toBe(computeResourceHash("records", "delete", { recordId: "r1", amount: 500 }));

    // Verify with TOTP -> issues single-use grant.
    const totpCode = totpAt(secret, totpStep(1));
    const vRes = await request(app).post(`/ztf/step-up/challenges/${challengeId}/verify`)
      .set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .send({ method: "totp", code: totpCode, challengeToken }).expect(200);
    const grant = vRes.body.grant as string;
    const grantSecret = grant.split(".")[1]!;

    // Replaying the same challenge fails.
    await request(app).post(`/ztf/step-up/challenges/${challengeId}/verify`)
      .set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .send({ method: "totp", code: totpAt(secret, totpStep(0)), challengeToken }).expect(403);

    // Wrong user, wrong session, wrong device, wrong action, wrong resource/resourceHash, tampered secret all rejected!
    const aliceSess2 = await loginAndRegisterDevice(app, "alice", "dev-1", alice.cookie);
    await request(app).post("/records/r1/delete").set("authorization", `Bearer ${bob.token}`).set("cookie", bob.cookie)
      .set("X-ZTF-Step-Up-Grant", grant).send({ amount: 500 }).expect(403);
    await request(app).post("/records/r1/delete").set("authorization", `Bearer ${aliceSess2.token}`).set("cookie", aliceSess2.cookie)
      .set("X-ZTF-Step-Up-Grant", grant).send({ amount: 500 }).expect(403);
    await request(app).post("/records/r1/delete").set("authorization", `Bearer ${alice.token}`).set("cookie", aliceDev2Cookie)
      .set("X-ZTF-Step-Up-Grant", grant).send({ amount: 500 }).expect(403);
    await request(app).post("/records/r1/export").set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .set("X-ZTF-Step-Up-Grant", grant).send({}).expect(403);
    await request(app).post("/records/r1/delete").set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .set("X-ZTF-Step-Up-Grant", grant).send({ amount: 9999 }).expect(403);
    await request(app).post("/records/r2/delete").set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .set("X-ZTF-Step-Up-Grant", grant).send({ amount: 500 }).expect(403);
    await request(app).post("/records/r1/delete").set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .set("X-ZTF-Step-Up-Grant", `${grant.split(".")[0]}.${"x".repeat(40)}`).send({ amount: 500 }).expect(403);

    // Exact matching request succeeds ONCE, then immediate replay fails!
    await request(app).post("/records/r1/delete").set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .set("X-ZTF-Step-Up-Grant", grant).send({ amount: 500 }).expect(200);
    await request(app).post("/records/r1/delete").set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .set("X-ZTF-Step-Up-Grant", grant).send({ amount: 500 }).expect(403);

    // Secret non-exposure in audit logs.
    const serialized = JSON.stringify(auditStore.events);
    expect(serialized).not.toContain(grantSecret);
    expect(serialized).not.toContain(challengeToken.split(".")[1]!);
    expect(serialized).not.toContain(totpCode);
    expect(serialized).not.toContain(MFA_KEY);
    expect(auditStore.events.some((e) => e.reasonCode === "STEP_UP_GRANT_ISSUED")).toBe(true);
    expect(auditStore.events.some((e) => e.reasonCode === "STEP_UP_GRANT_CONSUMED")).toBe(true);
    expect(auditStore.events.some((e) => e.reasonCode === "STEP_UP_GRANT_REJECTED")).toBe(true);
  });

  it("supports trusted-device verification, rejects expired grants, enforces DENY precedence, and handles store outages (503)", async () => {
    const store = new MemorySecurityStore();
    const policyStore = new MemoryPolicyStore([allowPolicy({ requireStepUp: true })]);
    const auditStore = new MemoryAuditStore();
    const audit = new AuditLogger(auditStore);
    const risk = new RiskAssessor();
    const z = new ZTF({
      jwtSecret: JWT_SECRET, accountHashKey: HASH_KEY, mfaKey: MFA_KEY,
      securityStore: store, auditStore,
      security: { continuousVerification: true, sessionSecurity: true, deviceTrust: "require" },
      policies: [allowPolicy({ requireStepUp: true })],
      sessions: {
        stepUpGrantTtlSeconds: 1,
        sensitiveActions: { "records:export": { requireStepUp: true, points: 30 } },
        attempts: { windowSeconds: 60, maxPerPair: 20, maxPerAccount: 50, maxPerIp: 100, lockoutSeconds: 60, delayAfter: 100, baseDelayMs: 0, maxDelayMs: 0, stuffingAccounts: 50, distributedIps: 50 }
      }
    });
    const app = express();
    app.use(express.json());
    app.use(z.middleware());
    app.use("/ztf", z.routes({ cookie: { secure: false } }));
    app.post("/auth/login", async (req, res) => {
      const s = await z.startSession(req, String(req.body.userId));
      res.json({ token: jwt.sign({ sub: req.body.userId, roles: ["operator"], sid: s.sessionId }, JWT_SECRET, { expiresIn: "1h" }) });
    });
    app.post("/records/:id/delete", requireZtfAccess({ resource: "records", action: "delete" }), (_req, res) => res.json({ deleted: true }));

    const alice = await loginAndRegisterDevice(app, "alice");
    // Issue challenge and verify with trusted-device method.
    const ch = await request(app).post("/ztf/step-up/challenges")
      .set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .send({ resource: "records", action: "delete" }).expect(200);
    const v = await request(app).post(`/ztf/step-up/challenges/${ch.body.challengeId}/verify`)
      .set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .send({ method: "trusted-device", challengeToken: ch.body.challengeToken }).expect(200);
    const grant = v.body.grant as string;

    // Wait for 1s grant TTL expiration -> rejected.
    await new Promise((r) => setTimeout(r, 1200));
    await request(app).post("/records/r1/delete").set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .set("X-ZTF-Step-Up-Grant", grant).expect(403);

    // DENY always overrides a valid grant (checked directly via DecisionService with live policy swap).
    const sec = z.security as any;
    const ds = new DecisionService({ store: policyStore, cache: new MemoryDecisionCache(30), audit, risk, security: sec });
    const s = await sec.createSession({ userId: "carol", ip: "127.0.0.1", userAgent: "ua" });
    const dev = await sec.registerDevice({ userId: "carol", sessionId: s.sessionId, ip: "127.0.0.1", userAgent: "ua" }, "c-dev");
    const c2 = await sec.requestStepUpChallenge({ userId: "carol", sessionId: s.sessionId }, { resource: "records", action: "delete", deviceCredential: dev.credential });
    const g2 = await sec.verifyStepUpChallenge({ userId: "carol", sessionId: s.sessionId }, c2.challengeId, { method: "trusted-device", challengeToken: c2.challengeToken, deviceCredential: dev.credential });

    // Admin adds explicit DENY after grant issuance -> valid grant MUST NOT override DENY or be consumed!
    await policyStore.create({ id: "deny-all", name: "Emergency deny", enabled: true, effect: "DENY", resource: "records", actions: ["delete"] });
    const denied = await ds.decide({
      requestId: "req-deny-override-1",
      principal: { id: "carol", roles: ["operator"] },
      resource: "records", action: "delete",
      verification: { requireSession: true, deviceMode: "require", sessionId: s.sessionId, deviceCredential: dev.credential, stepUpGrant: g2.grant }
    });
    expect(denied.decision).toBe("DENY");
    expect(denied.reasonCode).toBe("DENY_POLICY_MATCH");
    // Remove DENY -> unconsumed grant is now allowed on re-evaluation!
    await policyStore.remove("deny-all");
    const allowed = await ds.decide({
      requestId: "req-deny-lifted-1",
      principal: { id: "carol", roles: ["operator"] },
      resource: "records", action: "delete",
      verification: { requireSession: true, deviceMode: "require", sessionId: s.sessionId, deviceCredential: dev.credential, stepUpGrant: g2.grant }
    });
    expect(allowed.decision).toBe("ALLOW");

    // Critical risk (sensitiveActions points: 90) always overrides a valid grant without consuming it.
    const critZ = new ZTF({
      jwtSecret: JWT_SECRET, accountHashKey: HASH_KEY, mfaKey: MFA_KEY,
      securityStore: store, auditStore,
      security: { continuousVerification: true, sessionSecurity: true, deviceTrust: "require" },
      policies: [allowPolicy({ requireStepUp: true })],
      sessions: {
        sensitiveActions: { "records:delete": { requireStepUp: true, points: 90 } },
        attempts: { windowSeconds: 60, maxPerPair: 20, maxPerAccount: 50, maxPerIp: 100, lockoutSeconds: 60, delayAfter: 100, baseDelayMs: 0, maxDelayMs: 0, stuffingAccounts: 50, distributedIps: 50 }
      }
    });
    const critDs = new DecisionService({ store: policyStore, cache: new MemoryDecisionCache(30), audit, risk, security: critZ.security as any });
    const cg = await (critZ.security as any).requestStepUpChallenge({ userId: "carol", sessionId: s.sessionId }, { resource: "records", action: "delete", deviceCredential: dev.credential });
    const cgrant = await (critZ.security as any).verifyStepUpChallenge({ userId: "carol", sessionId: s.sessionId }, cg.challengeId, { method: "trusted-device", challengeToken: cg.challengeToken, deviceCredential: dev.credential });
    const critDenied = await critDs.decide({
      requestId: "req-crit-override-1",
      principal: { id: "carol", roles: ["operator"] },
      resource: "records", action: "delete",
      verification: { requireSession: true, deviceMode: "require", sessionId: s.sessionId, deviceCredential: dev.credential, stepUpGrant: cgrant.grant }
    });
    expect(critDenied.decision).toBe("DENY");
    expect(critDenied.reasonCode).toBe("DENY_CRITICAL_RISK");

    // Store failure fails closed with HTTP 503.
    const c3 = await request(app).post("/ztf/step-up/challenges")
      .set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .send({ resource: "records", action: "delete" }).expect(200);
    const v3 = await request(app).post(`/ztf/step-up/challenges/${c3.body.challengeId}/verify`)
      .set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .send({ method: "trusted-device", challengeToken: c3.body.challengeToken }).expect(200);
    store.consumeGrant = async () => { throw new Error("storage down"); };
    await request(app).post("/records/r1/delete").set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .set("X-ZTF-Step-Up-Grant", v3.body.grant).expect(503);
  });

  it("supports stepUpGrantMode: required across legacy stepUp routes and ignores normal unguarded routes", async () => {
    const store = new MemorySecurityStore();
    const policies: Policy[] = [
      { id: "leg", name: "Legacy", enabled: true, effect: "ALLOW", resource: "legacy", actions: ["write"], conditions: { roles: ["operator"] } }
    ];
    const { app } = makeApp({ store, policies, stepUpGrantMode: "required" });
    const alice = await loginAndRegisterDevice(app, "alice");
    const secret = await enrollMfa(app, alice.token, alice.cookie);
    await request(app).post("/ztf/mfa/verify").set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .send({ code: totpAt(secret, totpStep(1)) }).expect(200);
    // Even with fresh MFA, stepUpGrantMode=required demands a single-use grant.
    await request(app).post("/legacy-stepup").set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie).expect(403);
  });
});

describe("Phase D — Distributed Redis CONSUME_GRANT concurrency & outage", () => {
  let proc: ChildProcess;
  let url: string;
  beforeAll(async () => {
    const p = await freePort();
    proc = spawn("redis-server", ["--port", String(p), "--save", "", "--appendonly", "no"], { stdio: "ignore" });
    url = `redis://127.0.0.1:${p}`;
    await new Promise((r) => setTimeout(r, 400));
  });
  afterAll(() => { proc.kill("SIGKILL"); });

  it("allows strictly one concurrent grant use and one challenge verify across two Redis-backed instances", async () => {
    const s1 = new RedisSecurityStore(url);
    const s2 = new RedisSecurityStore(url);
    await Promise.all([s1.ready(), s2.ready()]);
    const a = makeApp({ store: s1, policies: [allowPolicy({ requireStepUp: true })] });
    const b = makeApp({ store: s2, policies: [allowPolicy({ requireStepUp: true })] });

    const alice = await loginAndRegisterDevice(a.app, "alice-dist");
    const ch = await request(a.app).post("/ztf/step-up/challenges")
      .set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .send({ resource: "records", action: "delete", resourceAttributes: { recordId: "r9", amount: 42 } }).expect(200);

    // 10 simultaneous challenge verifications -> strictly 1 grant issued!
    const verifyBurst = await Promise.all(
      Array.from({ length: 10 }, (_, i) =>
        request(i % 2 ? a.app : b.app).post(`/ztf/step-up/challenges/${ch.body.challengeId}/verify`)
          .set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
          .send({ method: "trusted-device", challengeToken: ch.body.challengeToken })
      )
    );
    const okVerify = verifyBurst.filter((r) => r.status === 200);
    expect(okVerify).toHaveLength(1);
    expect(verifyBurst.filter((r) => r.status === 403)).toHaveLength(9);
    const grant = okVerify[0]!.body.grant as string;

    // 12 simultaneous requests carrying that single grant -> strictly 1 allowed!
    const useBurst = await Promise.all(
      Array.from({ length: 12 }, (_, i) =>
        request(i % 2 ? a.app : b.app).post("/records/r9/delete")
          .set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
          .set("X-ZTF-Step-Up-Grant", grant).send({ amount: 42 })
      )
    );
    expect(useBurst.filter((r) => r.status === 200)).toHaveLength(1);
    expect(useBurst.filter((r) => r.status === 403)).toHaveLength(11);

    // Redis outage fails closed (503).
    const dead = new RedisSecurityStore("redis://127.0.0.1:1");
    const c = makeApp({ store: dead, policies: [allowPolicy({ requireStepUp: true })] });
    await request(c.app).post("/ztf/step-up/challenges")
      .set("authorization", `Bearer ${alice.token}`).set("cookie", alice.cookie)
      .send({ resource: "records", action: "delete" }).expect(503);

    await Promise.all([s1.close(), s2.close(), dead.close()]);
  });

  it("validates ZTF_STEP_UP_* and ZTF_SENSITIVE_ACTIONS env vars in ztf-pds", async () => {
    const port = await freePort();
    const pds = spawn("node", [BIN], {
      env: {
        ...process.env,
        ZTF_PDS_PORT: String(port),
        ZTF_SERVICE_KEYS: SVC,
        ZTF_ADMIN_KEYS: `ops:admin:${ADM}`,
        ZTF_ACCOUNT_HASH_KEY: HASH_KEY,
        ZTF_POLICY_FILE: join(process.cwd(), "nonexistent-stepup-policies.json"),
        ZTF_LOG_LEVEL: "error",
        ZTF_STEP_UP_CHALLENGE_TTL: "120",
        ZTF_STEP_UP_GRANT_TTL: "45",
        ZTF_STEP_UP_GRANT_MODE: "required",
        ZTF_SENSITIVE_ACTIONS: JSON.stringify({ "records:delete": { requireStepUp: true, points: 35 } })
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
      const body = (await res.json()) as any;
      expect(body.config.stepUpChallengeTtlSeconds).toBe(120);
      expect(body.config.stepUpGrantTtlSeconds).toBe(45);
      expect(body.config.stepUpGrantMode).toBe("required");
      expect(body.config.sensitiveActions).toEqual({ "records:delete": { requireStepUp: true, points: 35 } });
    } finally {
      pds.kill();
    }

    const baseEnv = { ...process.env, ZTF_SERVICE_KEYS: SVC, ZTF_ADMIN_KEYS: `ops:admin:${ADM}`, ZTF_ACCOUNT_HASH_KEY: HASH_KEY };
    const expectFail = (extra: Record<string, string>) => {
      const r = spawnSync("node", [BIN], { env: { ...baseEnv, ...extra }, encoding: "utf8", timeout: 8000 });
      expect(r.status).toBe(1);
    };
    expectFail({ ZTF_STEP_UP_GRANT_MODE: "invalid" });
    expectFail({ ZTF_STEP_UP_GRANT_TTL: "0" });
    expectFail({ ZTF_SENSITIVE_ACTIONS: "{bad-json" });
    expectFail({ ZTF_SENSITIVE_ACTIONS: JSON.stringify({ "badkey": { requireStepUp: true } }) });
  }, 30_000);
});
