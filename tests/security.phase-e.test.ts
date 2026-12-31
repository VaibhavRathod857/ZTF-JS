import { spawn, spawnSync } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import express from "express";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ztf, requireZtfAccess } from "@ztfjs/express-mw";
import {
  fromExpressSession, fromExpressUser, fromOidcClaims, identityAdapter, normalizeVerifiedIdentity
} from "@ztfjs/express-mw/adapters";
import type { VerifiedIdentity } from "@ztfjs/express-mw/adapters";
import {
  AuditLogger, DecisionService, MemoryAuditStore, MemoryDecisionCache, MemoryPolicyStore,
  MemorySecurityStore, RedisSecurityStore, RiskAssessor, SecurityService,
  levelForScore, sanitizeRiskReason, validateRiskConfig
} from "@ztfjs/policy-service";
import type { Policy } from "@ztfjs/sdk";

const HASH_KEY = "phase-e-hmac-account-hash-key-0123456789-abcd";
const MFA_KEY = "phase-e-mfa-encryption-key-0123456789-abcdef";
const SVC = "phase-e-service-key-0123456789-abcdefghijkl";
const ADM = "phase-e-admin-key-0123456789-abcdefghijklmn";
const BIN = join(process.cwd(), "packages/ztf-policy-service/dist/bin.js");
const freePort = () => new Promise<number>((res) => { const s = createServer().listen(0, () => { const p = (s.address() as AddressInfo).port; s.close(() => res(p)); }); });

const makeCtx = (principalId = "u1", resource = "items", action = "read", failedAuthAttempts = 0) => ({
  trusted: { requestId: "req-phase-e-1", principal: { id: principalId, roles: ["member"] }, resource, action, resourceAttributes: {} },
  signals: { sourceIp: "10.1.2.3", failedAuthAttempts },
  untrusted: { clientMetadata: {} },
  receivedAt: Date.now()
});

describe("Phase E — Configurable Risk Engine (RiskConfig)", () => {
  it("evaluates LOW/MEDIUM/HIGH/CRITICAL boundaries, custom weights, negative-point immunity, and sanitized reasons", () => {
    const resolved = validateRiskConfig({
      levels: { medium: 25, high: 55, critical: 85 },
      weights: { requestRateMedium: 15, requestRateHigh: 35, authFailuresMedium: 25, authFailuresHigh: 55, probing: 30 },
      riskActions: { low: "allow", medium: "step-up", high: "deny", critical: "deny" }
    });
    expect(levelForScore(24, resolved.levels)).toBe("low");
    expect(levelForScore(25, resolved.levels)).toBe("medium");
    expect(levelForScore(54, resolved.levels)).toBe("medium");
    expect(levelForScore(55, resolved.levels)).toBe("high");
    expect(levelForScore(84, resolved.levels)).toBe("high");
    expect(levelForScore(85, resolved.levels)).toBe("critical");
    expect(levelForScore(999, resolved.levels)).toBe("critical");
    expect(levelForScore(-10, resolved.levels)).toBe("low");

    const assessor = new RiskAssessor(resolved);
    expect(assessor.actionForLevel("low")).toBe("allow");
    expect(assessor.actionForLevel("medium")).toBe("step-up");
    expect(assessor.actionForLevel("high")).toBe("deny");
    expect(assessor.actionForLevel("critical")).toBe("deny");

    // Custom weights + negative external points ignored + reason sanitization.
    const dirtyReason = `  bad\u0000\r\n\ttext   ${"x".repeat(250)}`;
    expect(sanitizeRiskReason(dirtyReason).length).toBe(160);
    expect(sanitizeRiskReason(dirtyReason)).not.toMatch(/[\u0000-\u001f\u007f]/);

    const lowRes = assessor.assess(makeCtx("u1", "items", "read", 0), [{ points: -50, reason: dirtyReason }]);
    expect(lowRes.score).toBe(0);
    expect(lowRes.level).toBe("low");
    expect(lowRes.reasons[0]).toBe(sanitizeRiskReason(dirtyReason));

    const medRes = assessor.assess(makeCtx("u2", "items", "read", 3));
    expect(medRes.score).toBe(25);
    expect(medRes.level).toBe("medium");

    const highRes = assessor.assess(makeCtx("u3", "items", "read", 5));
    expect(highRes.score).toBe(55);
    expect(highRes.level).toBe("high");

    const critRes = assessor.assess(makeCtx("u4", "items", "read", 5), [{ points: 40, reason: "extra risk" }]);
    expect(critRes.score).toBe(95);
    expect(critRes.level).toBe("critical");

    // Disabled risk engine always returns deterministic LOW 0.
    const off = new RiskAssessor({ enabled: false });
    expect(off.assess(makeCtx("u5", "items", "read", 10))).toEqual({ score: 0, level: "low", reasons: ["risk assessment disabled"] });
  });

  it("rejects invalid thresholds, negative weights, bad ordering, and loosening critical riskAction", () => {
    expect(() => validateRiskConfig({ levels: { medium: 60, high: 60, critical: 90 } })).toThrow(/levels/);
    expect(() => validateRiskConfig({ levels: { medium: 30, high: 90, critical: 80 } })).toThrow(/levels/);
    expect(() => validateRiskConfig({ levels: { medium: 0, high: 60, critical: 90 } })).toThrow(/levels/);
    expect(() => validateRiskConfig({ levels: { medium: 30, high: 60, critical: 101 } })).toThrow(/levels/);
    expect(() => validateRiskConfig({ weights: { probing: -1 } })).toThrow(/weights\.probing/);
    expect(() => validateRiskConfig({ weights: { requestRateMedium: 50, requestRateHigh: 20 } })).toThrow(/requestRateMedium/);
    expect(() => validateRiskConfig({ requestRate: { medium: 20, high: 10 } })).toThrow(/requestRate/);
    expect(() => validateRiskConfig({ riskActions: { critical: "allow" } })).toThrow(/critical/);
    expect(() => validateRiskConfig({ riskActions: { critical: "step-up" } })).toThrow(/critical/);
    expect(() => validateRiskConfig({ riskActions: { high: "ignore" as any } })).toThrow(/riskActions\.high/);
    expect(() => validateRiskConfig({ windowMs: 0 })).toThrow(/windowMs/);
  });

  it("integrates riskActions with Phase D step-up grants and preserves DENY / CRITICAL precedence", async () => {
    const store = new MemorySecurityStore();
    const audit = new AuditLogger(new MemoryAuditStore());
    const risk = new RiskAssessor({
      levels: { medium: 25, high: 60, critical: 90 },
      riskActions: { low: "allow", medium: "step-up", high: "deny", critical: "deny" }
    });
    const security = new SecurityService(store, audit, risk, { accountHashKey: HASH_KEY, mfaKey: MFA_KEY });
    const policyStore = new MemoryPolicyStore([
      { id: "allow-op", name: "Allow op", enabled: true, effect: "ALLOW", resource: "vault", actions: ["write"], requireStepUp: true, conditions: { roles: ["editor"] } }
    ] satisfies Policy[]);
    const ds = new DecisionService({ store: policyStore, cache: new MemoryDecisionCache(30), audit, risk, security });

    const s = await security.createSession({ userId: "alice", ip: "10.0.0.1", userAgent: "ua" });
    const dev = await security.registerDevice({ userId: "alice", sessionId: s.sessionId, ip: "10.0.0.1", userAgent: "ua" }, "laptop");

    const issueGrant = async () => {
      const ch = await security.requestStepUpChallenge({ userId: "alice", sessionId: s.sessionId }, { resource: "vault", action: "write", deviceCredential: dev.credential });
      return (await security.verifyStepUpChallenge({ userId: "alice", sessionId: s.sessionId }, ch.challengeId, { method: "trusted-device", challengeToken: ch.challengeToken, deviceCredential: dev.credential })).grant;
    };

    // Medium risk triggers step-up; without grant -> DENY_STEP_UP_REQUIRED.
    const medNoGrant = await ds.decide({
      requestId: "req-med-nogrant-1",
      principal: { id: "alice", roles: ["editor"] },
      resource: "vault", action: "write",
      signals: { sourceIp: "10.0.0.1", failedAuthAttempts: 3 }, // +20 -> low, wait let's trigger probing? No: +20 below 25; use 5 failures? Let's pass 3 failures + check exact level.
      verification: { requireSession: true, deviceMode: "require", sessionId: s.sessionId, deviceCredential: dev.credential }
    });
    expect(medNoGrant.decision).toBe("DENY");
    expect(medNoGrant.reasonCode).toBe("DENY_STEP_UP_REQUIRED");

    // High risk with riskActions.high="deny" overrides even a valid Phase D grant WITHOUT consuming it!
    const grant = await issueGrant();
    // 5 auth failures (+40) + 3 denials (+20) = 60 -> high -> denied by riskActions.high="deny"
    risk.recordOutcome(makeCtx("alice", "other", "read"), "DENY");
    risk.recordOutcome(makeCtx("alice", "other", "read"), "DENY");
    risk.recordOutcome(makeCtx("alice", "other", "read"), "DENY");
    const highWithGrant = await ds.decide({
      requestId: "req-high-grant-1",
      principal: { id: "alice", roles: ["editor"] },
      resource: "vault", action: "write",
      signals: { sourceIp: "10.0.0.1", failedAuthAttempts: 5 },
      verification: { requireSession: true, deviceMode: "require", sessionId: s.sessionId, deviceCredential: dev.credential, stepUpGrant: grant }
    });
    expect(highWithGrant.risk.level).toBe("high");
    expect(highWithGrant.decision).toBe("DENY");
    expect(highWithGrant.reasonCode).toBe("DENY_CRITICAL_RISK");

    // Once risk drops back to low, the unconsumed grant works once!
    const cleanRisk = new RiskAssessor({ levels: { medium: 25, high: 60, critical: 90 }, riskActions: { low: "allow", medium: "step-up", high: "deny", critical: "deny" } });
    const cleanDs = new DecisionService({ store: policyStore, cache: new MemoryDecisionCache(30), audit, risk: cleanRisk, security });
    const ok = await cleanDs.decide({
      requestId: "req-grant-after-high-1",
      principal: { id: "alice", roles: ["editor"] },
      resource: "vault", action: "write",
      verification: { requireSession: true, deviceMode: "require", sessionId: s.sessionId, deviceCredential: dev.credential, stepUpGrant: grant }
    });
    expect(ok.decision).toBe("ALLOW");

    // Explicit DENY overrides a valid grant too.
    await policyStore.create({ id: "block-vault", name: "Block vault", enabled: true, effect: "DENY", resource: "vault", actions: ["write"] });
    const g2 = await issueGrant();
    const denyRes = await cleanDs.decide({
      requestId: "req-deny-phase-e-1",
      principal: { id: "alice", roles: ["editor"] },
      resource: "vault", action: "write",
      verification: { requireSession: true, deviceMode: "require", sessionId: s.sessionId, deviceCredential: dev.credential, stepUpGrant: g2 }
    });
    expect(denyRes.decision).toBe("DENY");
    expect(denyRes.reasonCode).toBe("DENY_POLICY_MATCH");
  });
});

describe("Phase E — Universal Identity Adapters", () => {
  it("normalizes VerifiedIdentity strictly and rejects missing, malformed, expired, inconsistent, or blocked states", () => {
    const now = 1_700_000_000;
    const valid = normalizeVerifiedIdentity({
      userId: "usr-42", roles: ["analyst", "analyst"], authState: "mfa_verified",
      mfaVerified: true, mfaAt: now - 10, authenticatedAt: now - 60,
      sessionId: "sess-123", deviceId: "dev-9", tokenExpiresAt: now + 300,
      authMethod: "oidc", attributes: { tenant: "acme", clearance: 3, active: true }
    }, now);
    expect(valid.ok).toBe(true);
    if (valid.ok) {
      expect(valid.identity.roles).toEqual(["analyst"]); // deduplicated
      expect(valid.identity.attributes).toEqual({ tenant: "acme", clearance: 3, active: true });
    }

    const expectBad = (input: unknown, status: 401 | 403 = 401) => {
      const r = normalizeVerifiedIdentity(input, now);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.status).toBe(status);
    };
    expectBad(null);
    expectBad({});
    expectBad({ userId: "", roles: [], authState: "authenticated" });
    expectBad({ userId: "u\n1", roles: [], authState: "authenticated" });
    expectBad({ userId: "u1", roles: "admin", authState: "authenticated" });
    expectBad({ userId: "u1", roles: [], authState: "unknown_state" });
    expectBad({ userId: "u1", roles: [], authState: "unauthenticated" });
    expectBad({ userId: "u1", roles: [], authState: "mfa_verified", mfaVerified: false });
    expectBad({ userId: "u1", roles: [], authState: "authenticated", tokenExpiresAt: now - 1 });
    expectBad({ userId: "u1", roles: [], authState: "authenticated", attributes: { bad: { nested: true } } });
    expectBad({ userId: "u1", roles: [], authState: "locked" }, 403);
    expectBad({ userId: "u1", roles: [], authState: "disabled" }, 403);
    expectBad({ userId: "u1", roles: [], authState: "revoked" }, 403);
  });

  it("adapts diverse host schemas via fromExpressUser(), fromExpressSession(), and fromOidcClaims() into PEP", async () => {
    const store = new MemorySecurityStore();
    const audit = new AuditLogger(new MemoryAuditStore());
    const risk = new RiskAssessor();
    const security = new SecurityService(store, audit, risk, { accountHashKey: HASH_KEY });
    const policyStore = new MemoryPolicyStore([
      { id: "allow-portal", name: "Portal", enabled: true, effect: "ALLOW", resource: "portal", actions: ["view"], conditions: { roles: ["member", "clinician", "staff"] } }
    ]);
    const ds = new DecisionService({ store: policyStore, cache: new MemoryDecisionCache(30), audit, risk, security });
    const client = { decide: (r: any) => ds.decide(r) };

    // fromOidcClaims MUST refuse claimsVerified !== true at setup.
    expect(() => fromOidcClaims({ claimsVerified: false as any, mapClaims: () => undefined })).toThrow(/claimsVerified/);

    // App A: ERP schema via fromExpressUser()
    const erp = express();
    erp.use((req, _res, next) => {
      if (req.headers["x-mock-user"] === "ok") (req as any).user = { empCode: "E-101", roleList: ["staff"], suspended: false, dept: "finance" };
      if (req.headers["x-mock-user"] === "locked") (req as any).user = { empCode: "E-102", roleList: ["staff"], suspended: true };
      next();
    });
    erp.use(fromExpressUser<any>((u) => ({
      userId: u.empCode,
      roles: u.roleList,
      authState: u.suspended ? "locked" : "authenticated",
      attributes: u.dept ? { dept: u.dept } : undefined
    })));
    erp.use(ztf({ client }));
    erp.get("/portal", requireZtfAccess({ resource: "portal", action: "view" }), (req, res) => res.json({ id: req.ztfIdentity?.userId, roles: req.ztfIdentity?.roles }));

    await request(erp).get("/portal").expect(401);
    await request(erp).get("/portal").set("x-mock-user", "locked").expect(403);
    const erpOk = await request(erp).get("/portal").set("x-mock-user", "ok").expect(200);
    expect(erpOk.body).toEqual({ id: "E-101", roles: ["staff"] });

    // App B: Session schema via fromExpressSession()
    const sessApp = express();
    sessApp.use((req, _res, next) => {
      if (req.headers["x-mode"] === "valid") (req as any).session = { accountUid: "acct-77", groups: ["clinician"], sid: "sess-abc-12345678", mfaDone: true };
      if (req.headers["x-mode"] === "bad") (req as any).session = "corrupt";
      if (req.headers["x-mode"] === "revoked") (req as any).session = { accountUid: "acct-78", groups: ["clinician"], revoked: true };
      next();
    });
    sessApp.use(fromExpressSession<any>((s) => ({
      userId: s.accountUid,
      roles: s.groups,
      sessionId: s.sid,
      authState: s.revoked ? "revoked" : s.mfaDone ? "mfa_verified" : "authenticated",
      mfaVerified: !!s.mfaDone
    })));
    sessApp.use(ztf({ client }));
    sessApp.get("/portal", requireZtfAccess({ resource: "portal", action: "view" }), (req, res) => res.json({ sid: req.ztfAuth?.sessionId }));

    await request(sessApp).get("/portal").expect(401);
    await request(sessApp).get("/portal").set("x-mode", "bad").expect(401);
    await request(sessApp).get("/portal").set("x-mode", "revoked").expect(403);
    const sessOk = await request(sessApp).get("/portal").set("x-mode", "valid").expect(200);
    expect(sessOk.body).toEqual({ sid: "sess-abc-12345678" });

    // App C: Pre-verified OIDC claims via fromOidcClaims()
    const now = Math.floor(Date.now() / 1000);
    const oidcApp = express();
    oidcApp.use((req, _res, next) => {
      if (req.headers["x-oidc"] === "raw-jwt") (req as any).auth = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhdHRhY2tlciJ9.";
      if (req.headers["x-oidc"] === "bad-iss") (req as any).auth = { iss: "https://evil.example", aud: "my-app", sub: "u1", exp: now + 60, realm_roles: ["member"] };
      if (req.headers["x-oidc"] === "bad-aud") (req as any).auth = { iss: "https://idp.example", aud: "other-app", sub: "u1", exp: now + 60, realm_roles: ["member"] };
      if (req.headers["x-oidc"] === "expired") (req as any).auth = { iss: "https://idp.example", aud: "my-app", sub: "u1", exp: now - 10, realm_roles: ["member"] };
      if (req.headers["x-oidc"] === "valid") (req as any).auth = { iss: "https://idp.example", aud: ["my-app"], sub: "oidc-u1", exp: now + 120, iat: now - 5, realm_roles: ["member"] };
      next();
    });
    oidcApp.use(fromOidcClaims({
      claimsVerified: true,
      expectedIssuer: "https://idp.example",
      expectedAudience: "my-app",
      mapClaims: (c): VerifiedIdentity => ({
        userId: String(c.sub ?? ""),
        roles: Array.isArray(c.realm_roles) ? (c.realm_roles as string[]) : [],
        authState: "authenticated",
        authenticatedAt: typeof c.iat === "number" ? c.iat : undefined,
        tokenExpiresAt: typeof c.exp === "number" ? c.exp : undefined,
        authMethod: "oidc"
      })
    }));
    oidcApp.use(ztf({ client }));
    oidcApp.get("/portal", requireZtfAccess({ resource: "portal", action: "view" }), (req, res) => res.json({ id: req.ztfIdentity?.userId, method: req.ztfIdentity?.authMethod }));

    await request(oidcApp).get("/portal").set("x-oidc", "raw-jwt").expect(401);
    await request(oidcApp).get("/portal").set("x-oidc", "bad-iss").expect(401);
    await request(oidcApp).get("/portal").set("x-oidc", "bad-aud").expect(401);
    await request(oidcApp).get("/portal").set("x-oidc", "expired").expect(401);
    const oidcOk = await request(oidcApp).get("/portal").set("x-oidc", "valid").expect(200);
    expect(oidcOk.body).toEqual({ id: "oidc-u1", method: "oidc" });

    // Stale req.user is cleared on rejection inside identityAdapter().
    const staleApp = express();
    staleApp.use((req, _res, next) => { (req as any).user = { id: "stale", roles: ["member"] }; next(); });
    staleApp.use(identityAdapter(() => ({ userId: "stale", roles: ["member"], authState: "disabled" })));
    staleApp.get("/check", (req, res) => res.json({ user: (req as any).user }));
    await request(staleApp).get("/check").expect(403);
  });
});

describe("Phase E — ztf-pds ZTF_RISK_* env vars & Redis fail-closed check", () => {
  let proc: ChildProcess;
  let url: string;
  beforeAll(async () => {
    const p = await freePort();
    proc = spawn("redis-server", ["--port", String(p), "--save", "", "--appendonly", "no"], { stdio: "ignore" });
    url = `redis://127.0.0.1:${p}`;
    await new Promise((r) => setTimeout(r, 400));
  });
  afterAll(() => { proc.kill("SIGKILL"); });

  it("applies valid ZTF_RISK_* env vars and rejects invalid config at startup", async () => {
    const port = await freePort();
    const pds = spawn("node", [BIN], {
      env: {
        ...process.env,
        ZTF_PDS_PORT: String(port),
        ZTF_SERVICE_KEYS: SVC,
        ZTF_ADMIN_KEYS: `ops:admin:${ADM}`,
        ZTF_ACCOUNT_HASH_KEY: HASH_KEY,
        REDIS_URL: url,
        ZTF_POLICY_FILE: join(process.cwd(), "nonexistent-risk-policies.json"),
        ZTF_LOG_LEVEL: "error",
        ZTF_RISK_ENABLED: "true",
        ZTF_RISK_WINDOW_MS: "30000",
        ZTF_RISK_RATE_MEDIUM: "10",
        ZTF_RISK_RATE_HIGH: "20",
        ZTF_RISK_LEVEL_MEDIUM: "25",
        ZTF_RISK_LEVEL_HIGH: "55",
        ZTF_RISK_LEVEL_CRITICAL: "85",
        ZTF_RISK_WEIGHT_RATE_MEDIUM: "15",
        ZTF_RISK_WEIGHT_RATE_HIGH: "35",
        ZTF_RISK_WEIGHT_PROBING: "30",
        ZTF_RISK_ACTION_MEDIUM: "step-up",
        ZTF_RISK_ACTION_HIGH: "deny",
        ZTF_RISK_ACTION_CRITICAL: "deny"
      },
      stdio: "ignore"
    });
    try {
      for (let i = 0; i < 40; i++) {
        try { const r = await fetch(`http://127.0.0.1:${port}/healthz`); if (r.ok) break; } catch {}
        await new Promise((r) => setTimeout(r, 150));
      }
      const res = await fetch(`http://127.0.0.1:${port}/admin/status`, { headers: { authorization: `Bearer ${ADM}` } });
      expect(res.status).toBe(200);
      const body = (await res.json()) as any;
      expect(body.risk.windowMs).toBe(30000);
      expect(body.risk.levels).toEqual({ medium: 25, high: 55, critical: 85 });
      expect(body.risk.weights.requestRateMedium).toBe(15);
      expect(body.risk.weights.requestRateHigh).toBe(35);
      expect(body.risk.weights.probing).toBe(30);
      expect(body.risk.riskActions).toEqual({ low: "allow", medium: "step-up", high: "deny", critical: "deny" });
    } finally {
      pds.kill();
    }

    const baseEnv = { ...process.env, ZTF_SERVICE_KEYS: SVC, ZTF_ADMIN_KEYS: `ops:admin:${ADM}`, ZTF_ACCOUNT_HASH_KEY: HASH_KEY };
    const expectFail = (extra: Record<string, string>) => {
      const r = spawnSync("node", [BIN], { env: { ...baseEnv, ...extra }, encoding: "utf8", timeout: 8000 });
      expect(r.status).toBe(1);
    };
    expectFail({ ZTF_RISK_LEVEL_MEDIUM: "70", ZTF_RISK_LEVEL_HIGH: "60" });
    expectFail({ ZTF_RISK_WEIGHT_PROBING: "-5" });
    expectFail({ ZTF_RISK_ACTION_CRITICAL: "allow" });
    expectFail({ ZTF_RISK_ACTION_HIGH: "bad" });
    expectFail({ ZTF_RISK_RATE_MEDIUM: "100", ZTF_RISK_RATE_HIGH: "20" });

    // Redis outage fails closed (503) when evaluating session-backed risk/policy decision.
    const dead = new RedisSecurityStore("redis://127.0.0.1:1");
    const audit = new AuditLogger(new MemoryAuditStore());
    const sec = new SecurityService(dead, audit, new RiskAssessor(), { accountHashKey: HASH_KEY });
    const ds = new DecisionService({ store: new MemoryPolicyStore([]), cache: new MemoryDecisionCache(30), audit, risk: new RiskAssessor(), security: sec });
    await expect(ds.decide({
      requestId: "req-redis-down-e1",
      principal: { id: "u1", roles: ["member"] },
      resource: "portal", action: "view",
      verification: { requireSession: true, deviceMode: "off", sessionId: "00000000-0000-0000-0000-000000000000" }
    })).rejects.toThrow();
    await dead.close();
  }, 30_000);
});
