import { afterEach, describe, expect, it, vi } from "vitest";
import request from "supertest";
import express from "express";
import jwt from "jsonwebtoken";
import { ztf, requireZtfAccess } from "@ztfjs/express-mw";
import { MemorySecurityStore, RiskAssessor, totpAt, base32Encode } from "@ztfjs/policy-service";
import { SECRET, UA_OTHER, build, enrollMfa, get, login, post, sign } from "./security.helpers.js";

afterEach(() => { vi.useRealTimers(); });
const reason = (r: any) => r.body.error.reasonCode;

describe("TOTP", () => {
  it("matches the RFC 6238 SHA-1 test vectors", () => {
    const s = base32Encode(Buffer.from("12345678901234567890"));
    for (const [t, code] of [[59, "94287082"], [1111111109, "07081804"], [2000000000, "69279037"]] as const) {
      expect(totpAt(s, Math.floor(t / 30), 8)).toBe(code);
    }
  });
});

describe("identity and session verification", () => {
  it("allows a valid user and enforces authorization", async () => {
    const { app } = build();
    const { token } = await login(app);
    await get(app, "/dashboard", token).expect(200);
    await get(app, "/admin", token).expect(403);
  });
  it("rejects invalid, expired and expiry-less JWTs", async () => {
    const { app } = build();
    const { sessionId } = await login(app);
    await get(app, "/dashboard", "not.a.jwt").expect(401);
    const expired = jwt.sign({ roles: ["user"], sid: sessionId, exp: 1000 }, SECRET, { subject: "alice" });
    await get(app, "/dashboard", expired).expect(401);
    await get(app, "/dashboard", jwt.sign({ roles: ["user"], sid: sessionId }, SECRET, { subject: "alice" })).expect(401);
  });
  it("rejects a wrong issuer/audience when configured", async () => {
    const { app } = build({ jwt: { issuer: "me", audience: "app" } });
    const { sessionId } = await login(app);
    await get(app, "/dashboard", sign("alice", sessionId)).expect(401);
    await get(app, "/dashboard", sign("alice", sessionId, { iss: "me", aud: "app" })).expect(200);
  });
  it("rejects a token with no session, an unknown session, or another user's session", async () => {
    const { app } = build();
    const { sessionId } = await login(app);
    expect(reason(await get(app, "/dashboard", sign("alice")).expect(401))).toBe("DENY_SESSION_REQUIRED");
    await get(app, "/dashboard", sign("alice", "00000000-0000-0000-0000-000000000000")).expect(401);
    await get(app, "/dashboard", sign("mallory", sessionId)).expect(401);
  });
  it("logout revokes the session even though the JWT is still valid", async () => {
    const { app } = build();
    const { token } = await login(app);
    await get(app, "/dashboard", token).expect(200); // decision is now cached
    await post(app, "/ztf/logout", token).expect(200);
    await get(app, "/dashboard", token).expect(401);
    await get(app, "/ztf/sessions", token).expect(401);
  });
  it("credential change invalidates every session; a new login works", async () => {
    const { app, z } = build();
    const a = await login(app);
    await z.security.credentialsChanged("alice");
    await get(app, "/dashboard", a.token).expect(401);
    await new Promise((r) => setTimeout(r, 1100));
    await get(app, "/dashboard", (await login(app)).token).expect(200);
  });
  it("enforces idle and absolute timeouts", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { app } = build({ sessions: { idleTimeoutSeconds: 60, absoluteTimeoutSeconds: 150 } });
    const a = await login(app);
    const b = await login(app, "bob");
    vi.advanceTimersByTime(50_000); await get(app, "/dashboard", a.token).expect(200);
    vi.advanceTimersByTime(20_000);
    await get(app, "/dashboard", a.token).expect(200);   // active within idle window
    await get(app, "/dashboard", b.token).expect(401);   // idle for 70 s
    vi.advanceTimersByTime(55_000); await get(app, "/dashboard", a.token).expect(200);
    vi.advanceTimersByTime(30_000); await get(app, "/dashboard", a.token).expect(401); // absolute
  });
  it("revokes the oldest session beyond the concurrency limit", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { app } = build({ sessions: { maxConcurrentSessions: 2 } });
    const s = [];
    for (let i = 0; i < 3; i++) { s.push(await login(app)); vi.advanceTimersByTime(1000); }
    await get(app, "/dashboard", s[0]!.token).expect(401);
    await get(app, "/dashboard", s[2]!.token).expect(200);
  });
  it("fails closed (503) when the security store is down", async () => {
    const store = new MemorySecurityStore();
    const { app } = build({ securityStore: store });
    const { token } = await login(app);
    store.get = async () => { throw new Error("down"); };
    await get(app, "/dashboard", token).expect(503);
  });
  it("refuses an ALLOW from a policy service that ignored the evidence", async () => {
    const app = express();
    app.use((q: any, _r, n) => { q.user = { id: "u", roles: [] }; n(); });
    app.use(ztf({
      verification: { requireSession: true, deviceMode: "off" },
      client: { decide: async (r) => ({ requestId: r.requestId, decision: "ALLOW", reasonCode: "ALLOW_POLICY_MATCH", reason: "", policyId: null, matchedPolicyIds: [], policyVersion: "1", cached: false, risk: { score: 0, level: "low", reasons: [] } }) }
    }));
    app.get("/x", requireZtfAccess({ resource: "x", action: "read" }), (_q, r) => r.send("leak"));
    await request(app).get("/x").expect(503);
  });
});

describe("device trust", () => {
  const register = async (app: express.Express, token: string) => {
    const r = await post(app, "/ztf/devices", token, { name: "laptop" }).expect(200);
    const set = ([] as string[]).concat(r.headers["set-cookie"] ?? []).find((c) => c.startsWith("ztf_device="))!;
    expect(set).toMatch(/HttpOnly/);
    expect(set).toMatch(/SameSite=Strict/);
    expect(JSON.stringify(r.body)).not.toContain("credential");
    return { cookie: set.split(";")[0]!, device: r.body.device };
  };

  it("require mode: unknown device denied, registered allowed, revoked denied, re-registration works", async () => {
    const { app, z } = build({ security: { deviceTrust: "require" } });
    const { token } = await login(app);
    expect(reason(await get(app, "/dashboard", token).expect(403))).toBe("DENY_DEVICE_UNTRUSTED");
    const d = await register(app, token);
    expect(d.device.status).toBe("trusted");
    await get(app, "/dashboard", token).set("cookie", d.cookie).expect(200);
    await get(app, "/dashboard", token).set("cookie", `ztf_device=${d.device.deviceId}.forged`).expect(403);
    await (z.security as any).adminRevokeDevice(d.device.deviceId);
    expect(reason(await get(app, "/dashboard", token).set("cookie", d.cookie).expect(403))).toBe("DENY_DEVICE_REVOKED");
  });
  it("a second device without MFA waits for approval, so a stolen token cannot self-trust", async () => {
    const { app, z } = build({ security: { deviceTrust: "require" } });
    const { token } = await login(app);
    await register(app, token);
    const second = await register(app, token);
    expect(second.device.status).toBe("pending");
    await get(app, "/dashboard", token).set("cookie", second.cookie).expect(403);
    await (z.security as any).adminApproveDevice(second.device.deviceId);
    await get(app, "/dashboard", token).set("cookie", second.cookie).expect(200);
  });
  it("a device cookie cannot be used by another user", async () => {
    const { app } = build({ security: { deviceTrust: "require" } });
    const a = await login(app), b = await login(app, "bob");
    const d = await register(app, a.token);
    await get(app, "/dashboard", b.token).set("cookie", d.cookie).expect(403);
  });
  it("step-up mode: unknown device needs MFA", async () => {
    const { app } = build({ security: { deviceTrust: "step-up" } });
    const { token } = await login(app);
    expect((await get(app, "/dashboard", token).expect(403)).body.error.code).toBe("ZTF_STEP_UP_REQUIRED");
    await enrollMfa(app, token);
    await get(app, "/dashboard", token).expect(200);
  });
  it("a changed device/session context triggers step-up, and MFA clears it", async () => {
    const { app, auditStore } = build();
    const { token } = await login(app);
    const d = await register(app, token);
    await get(app, "/dashboard", token).set("cookie", d.cookie).expect(200);
    expect(reason(await get(app, "/dashboard", token, UA_OTHER).set("cookie", d.cookie).expect(403))).toBe("DENY_STEP_UP_REQUIRED");
    expect(auditStore.events.some((e) => e.reasonCode === "SESSION_CONTEXT_CHANGED")).toBe(true);
    // browser version updates are not a context change
    await get(app, "/dashboard", token, "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0").set("cookie", d.cookie).expect(200);
  });
});

describe("self-service hardening", () => {
  it("with MFA enrolled, removing another session needs a recent code", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { app } = build({ sessions: { stepUpTtlSeconds: 60 } });
    const a = await login(app), b = await login(app);
    await enrollMfa(app, a.token);
    vi.advanceTimersByTime(90_000);
    const del = (id: string) => request(app).delete(`/ztf/sessions/${id}`).set("authorization", `Bearer ${a.token}`);
    await del(b.sessionId).expect(403);
    await del("aaaaaaaaaaaaaaaa:seen").expect(403);
    await del(a.sessionId).expect(200); // ending your own session is always allowed
  });
  it("ids cannot address other storage keys", async () => {
    const { app } = build();
    const { token, sessionId } = await login(app);
    await request(app).delete(`/ztf/devices/${sessionId}:status`).set("authorization", `Bearer ${token}`).expect(404);
    await request(app).delete(`/ztf/sessions/${sessionId}:revoked`).set("authorization", `Bearer ${token}`).expect(404);
  });
});

describe("MFA step-up and risk", () => {
  it("sensitive route needs recent MFA, which expires; codes cannot be replayed", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { app } = build({ sessions: { stepUpTtlSeconds: 60 } });
    const { token } = await login(app);
    await get(app, "/sensitive", token).expect(403);
    const mfa = await enrollMfa(app, token);
    await get(app, "/sensitive", token).expect(200);
    vi.advanceTimersByTime(90_000);
    await get(app, "/sensitive", token).expect(403);
    const code = mfa.next();
    await post(app, "/ztf/mfa/verify", token, { code }).expect(200);
    await post(app, "/ztf/mfa/verify", token, { code }).expect(401);
    await get(app, "/sensitive", token).expect(200);
  });
  it("repeated wrong codes are rate limited", async () => {
    const { app } = build();
    const { token } = await login(app);
    await enrollMfa(app, token);
    const statuses = [];
    for (let i = 0; i < 7; i++) statuses.push((await post(app, "/ztf/mfa/verify", token, { code: "000000" })).status);
    expect(statuses).toContain(429);
  });
  it("an old token cannot enrol MFA", async () => {
    const { app } = build();
    const { sessionId } = await login(app);
    const old = sign("alice", sessionId, { iat: Math.floor(Date.now() / 1000) - 900 });
    await post(app, "/ztf/mfa/enroll", old).expect(403);
  });
  it("critical risk is blocked and raises an alert", async () => {
    const assess = vi.spyOn(RiskAssessor.prototype, "assess").mockReturnValue({ score: 95, level: "critical", reasons: ["test"] });
    const { app, auditStore } = build();
    const { token } = await login(app);
    expect(reason(await get(app, "/dashboard", token).expect(403))).toBe("DENY_CRITICAL_RISK");
    expect(auditStore.events.some((e) => e.reasonCode === "CRITICAL_RISK")).toBe(true);
    assess.mockRestore();
  });
  it("high risk requires step-up even with a valid JWT", async () => {
    const assess = vi.spyOn(RiskAssessor.prototype, "assess").mockReturnValue({ score: 70, level: "high", reasons: ["test"] });
    const { app } = build();
    const { token } = await login(app);
    expect(reason(await get(app, "/dashboard", token).expect(403))).toBe("DENY_STEP_UP_REQUIRED");
    assess.mockRestore();
  });
  it("maps scores to the four levels", async () => {
    const { levelForScore, DEFAULT_RISK_CONFIG: c } = await import("@ztfjs/policy-service");
    expect([0, 30, 60, 90].map((s) => levelForScore(s, c.levels))).toEqual(["low", "medium", "high", "critical"]);
  });
  it("never writes tokens, device credentials or MFA secrets to the audit log", async () => {
    const { app, auditStore } = build();
    const { token } = await login(app);
    const mfa = await enrollMfa(app, token);
    await get(app, "/dashboard", token).set("cookie", "ztf_device=abc.topsecretvalue").expect(200);
    const log = JSON.stringify(auditStore.events);
    for (const secret of [token, mfa.secret, "topsecretvalue", "right"]) expect(log).not.toContain(`${secret}"`);
  });
});
