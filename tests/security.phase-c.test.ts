import { afterEach, describe, expect, it, vi } from "vitest";
import request from "supertest";
import {
  AuditLogger,
  MemoryAuditStore,
  MemoryDecisionCache,
  MemoryPolicyStore,
  MemorySecurityStore,
  RiskAssessor,
  SecurityService,
  createPdsApp,
  parseUserAgent,
  uaFamily
} from "@ztfjs/policy-service";
import { ADMIN_KEY, AUDITOR_KEY, SERVICE_KEY, pol } from "./helpers.js";
import { UA_OTHER, build, get, login, post } from "./security.helpers.js";

afterEach(() => { vi.useRealTimers(); });

const register = async (app: any, token: string, name = "laptop", ua = "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0") => {
  const r = await post(app, "/ztf/devices", token, { name }).set("user-agent", ua).expect(200);
  const set = ([] as string[]).concat(r.headers["set-cookie"] ?? []).find((c) => c.startsWith("ztf_device="))!;
  return { cookie: set.split(";")[0]!, device: r.body.device };
};

describe("User-Agent parsing (descriptive metadata only)", () => {
  it.each([
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36", "Windows", "Chrome"],
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", "Windows", "Edge"],
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15", "macOS", "Safari"],
    ["Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "Linux", "Firefox"],
    ["Mozilla/5.0 (Linux; Android 14; Pixel 9) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36", "Android", "Chrome"],
    ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Version/18.1 Mobile Safari/604.1", "iOS", "Safari"],
    ["Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36", "ChromeOS", "Chrome"],
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0 Safari/537.36 OPR/114.0.0.0", "Windows", "Opera"],
    ["curl/8.7.1", null, "curl"],
    ["node", null, "Node"],
    ["undici", null, "Node"]
  ])("parses %s -> os=%s browser=%s", (ua, os, browser) => {
    expect(parseUserAgent(ua)).toEqual({ os, browser });
  });

  it("handles empty, malformed, control-char and oversized strings safely and preserves uaFamily()", () => {
    expect(parseUserAgent(undefined)).toEqual({ os: null, browser: null });
    expect(parseUserAgent("")).toEqual({ os: null, browser: null });
    expect(parseUserAgent("Windows\u0000\u001b\nChrome/131.0" + "x".repeat(500))).toEqual({ os: "Windows", browser: "Chrome" });
    expect(uaFamily("Mozilla/5.0 (Windows NT 10.0) Chrome/130.0")).toBe(uaFamily("Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"));
  });
});

describe("Historical compatibility (legacy Redis records)", () => {
  it("reads legacy device and session records missing Phase C fields", async () => {
    const store = new MemorySecurityStore();
    const audit = new AuditLogger(new MemoryAuditStore());
    const sec = new SecurityService(store, audit, new RiskAssessor(), { idleTimeoutSeconds: 600, absoluteTimeoutSeconds: 3600 });
    const now = Date.now();
    const devId = "11111111-1111-4111-8111-111111111111";
    const sid = "22222222-2222-4222-8222-222222222222";
    await store.set(`d:${devId}`, JSON.stringify({ userId: "alice", name: "old-dev", userAgent: "Mozilla/5.0 (Linux) Firefox/120.0", createdAt: now, secretHash: "a".repeat(64) }));
    await store.set(`d:${devId}:status`, "trusted");
    await store.addMember("devices", devId);
    await store.set(`s:${sid}`, JSON.stringify({ userId: "alice", createdAt: now, absoluteExp: now + 3_600_000, ip: "10.0.0.1", userAgent: "Mozilla/5.0 (Linux) Firefox/120.0" }));
    await store.set(`s:${sid}:seen`, String(now));
    await store.addMember("us:alice", sid);
    await store.addMember("users", "alice");

    const devs = await sec.adminDevices();
    expect(devs[0]).toMatchObject({ deviceId: devId, os: "Linux", browser: "Firefox", riskScore: 0, anomalyCount: 0, suspicious: false });

    const sessions = await sec.adminSessions("alice");
    expect(sessions[0]).toMatchObject({ sessionId: sid, deviceId: null, deviceName: null, deviceStatus: null });
    expect(Date.parse(sessions[0]!.idleExpiresAt!)).toBeLessThan(Date.parse(sessions[0]!.expiresAt));
    expect(Date.parse(sessions[0]!.idleExpiresAt!) - now).toBe(600_000);
  });
});

describe("Verified session-device linking", () => {
  it("links sessions on registerDevice, login with valid cookie, and verified requests; exposes deviceName/deviceStatus/idleExpiresAt", async () => {
    const { app, z } = build({ security: { deviceTrust: "require" } });
    const a1 = await login(app, "alice");
    const d = await register(app, a1.token, "alice-laptop");
    expect(d.device).toMatchObject({ os: "Windows", browser: "Chrome", riskScore: 0, suspicious: false, anomalyCount: 0 });

    const s1 = (await (z.security as SecurityService).adminSessions("alice")).find((s) => s.sessionId === a1.sessionId)!;
    expect(s1).toMatchObject({ deviceId: d.device.deviceId, deviceName: "alice-laptop", deviceStatus: "trusted" });
    expect(s1.idleExpiresAt).toBeTruthy();
    expect(Date.parse(s1.idleExpiresAt!)).toBeLessThan(Date.parse(s1.expiresAt));

    // New login presenting the valid device cookie links immediately.
    const r2 = await request(app).post("/login").set("cookie", d.cookie).send({ username: "alice", password: "right" }).expect(200);
    const s2 = (await (z.security as SecurityService).adminSessions("alice")).find((s) => s.sessionId === r2.body.sessionId)!;
    expect(s2).toMatchObject({ deviceId: d.device.deviceId, deviceName: "alice-laptop", deviceStatus: "trusted" });
  });

  it("never links forged, malformed, missing, cross-user or revoked device credentials", async () => {
    const { app, z } = build({ security: { deviceTrust: "monitor" } });
    const alice = await login(app, "alice");
    const d = await register(app, alice.token, "alice-mac", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Safari/18.0");
    expect(d.device).toMatchObject({ os: "macOS", browser: "Safari" });

    // Missing cookie
    const sMissing = await login(app, "bob");
    await get(app, "/dashboard", sMissing.token).expect(200);
    expect((await (z.security as SecurityService).adminSessions("bob")).find((s) => s.sessionId === sMissing.sessionId)?.deviceId).toBeNull();

    // Forged secret & extra dot
    for (const badCookie of [`ztf_device=${d.device.deviceId}.forgedsecret`, `ztf_device=${d.device.deviceId}.a.b`]) {
      const s = await request(app).post("/login").set("cookie", badCookie).send({ username: "alice", password: "right" }).expect(200);
      await get(app, "/dashboard", s.body.token).set("cookie", badCookie).expect(200);
      expect((await (z.security as SecurityService).adminSessions("alice")).find((x) => x.sessionId === s.body.sessionId)?.deviceId).toBeNull();
    }

    // Cross-user credential
    const bob = await request(app).post("/login").set("cookie", d.cookie).send({ username: "bob", password: "right" }).expect(200);
    await get(app, "/dashboard", bob.body.token).set("cookie", d.cookie).expect(200);
    expect((await (z.security as SecurityService).adminSessions("bob")).find((x) => x.sessionId === bob.body.sessionId)?.deviceId).toBeNull();

    // Revoked device is never linked and is denied with high risk recorded.
    await (z.security as SecurityService).adminRevokeDevice(d.device.deviceId);
    const afterRevoke = await request(app).post("/login").set("cookie", d.cookie).send({ username: "alice", password: "right" }).expect(200);
    expect((await (z.security as SecurityService).adminSessions("alice")).find((x) => x.sessionId === afterRevoke.body.sessionId)?.deviceId).toBeNull();
    const denied = await get(app, "/dashboard", afterRevoke.body.token).set("cookie", d.cookie).expect(403);
    expect(denied.body.error.reasonCode).toBe("DENY_DEVICE_REVOKED");
    const devAfter = (await (z.security as SecurityService).adminDevices("alice")).find((x) => x.deviceId === d.device.deviceId)!;
    expect(devAfter.riskScore).toBe(90);
    expect(devAfter.suspicious).toBe(true);
    expect(devAfter.anomalyCount).toBeGreaterThanOrEqual(1);
  });
});

describe("Device anomaly detection, deduplication, and risk boundaries", () => {
  it("detects pending-device and UA-change anomalies, deduplicates DEVICE_SUSPICIOUS, and clamps risk 0..100", async () => {
    const { app, z, auditStore } = build({ security: { deviceTrust: "step-up" } });
    const svc = z.security as SecurityService;
    const alice = await login(app, "alice");
    const first = await register(app, alice.token, "first");
    const pending = await register(app, alice.token, "second-pending");
    expect(pending.device.status).toBe("pending");

    // Repeated pending-device use triggers anomaly counter each time, but emits one deduplicated DEVICE_SUSPICIOUS event.
    await get(app, "/dashboard", alice.token).set("cookie", pending.cookie).expect(403);
    await get(app, "/dashboard", alice.token).set("cookie", pending.cookie).expect(403);
    const pendInfo = (await svc.adminDevices("alice")).find((d) => d.deviceId === pending.device.deviceId)!;
    expect(pendInfo.anomalyCount).toBe(2);
    expect(pendInfo.suspicious).toBe(true);
    expect(auditStore.events.filter((e) => e.reasonCode === "DEVICE_SUSPICIOUS" && e.detail?.includes(pending.device.deviceId))).toHaveLength(1);

    // UA change on trusted device emits deduplicated DEVICE_SUSPICIOUS and updates riskScore.
    await get(app, "/dashboard", alice.token, UA_OTHER).set("cookie", first.cookie).expect(403);
    await get(app, "/dashboard", alice.token, UA_OTHER).set("cookie", first.cookie).expect(403);
    const firstInfo = (await svc.adminDevices("alice")).find((d) => d.deviceId === first.device.deviceId)!;
    expect(firstInfo.anomalyCount).toBe(2);
    expect(firstInfo.riskScore).toBeGreaterThanOrEqual(35);
    expect(auditStore.events.filter((e) => e.reasonCode === "DEVICE_SUSPICIOUS" && e.detail?.includes(first.device.deviceId))).toHaveLength(1);

    // Risk score bounds clamping.
    await svc.recordDeviceRisk(first.device.deviceId, 250, "overflow", false, "alice");
    expect((await svc.adminDevices("alice")).find((d) => d.deviceId === first.device.deviceId)!.riskScore).toBe(100);
    await svc.recordDeviceRisk(first.device.deviceId, -25, "underflow", false, "alice");
    expect((await svc.adminDevices("alice")).find((d) => d.deviceId === first.device.deviceId)!.riskScore).toBe(0);
    await svc.recordDeviceRisk(first.device.deviceId, Number.NaN, "nan", false, "alice");
    expect((await svc.adminDevices("alice")).find((d) => d.deviceId === first.device.deviceId)!.riskScore).toBe(0);
  });

  it("ignores client-provided risk scores and keeps admin/auditor RBAC + fields intact", async () => {
    const secStore = new MemorySecurityStore();
    const auditStore = new MemoryAuditStore();
    const audit = new AuditLogger(auditStore);
    const risk = new RiskAssessor();
    const security = new SecurityService(secStore, audit, risk);
    const pds = createPdsApp({
      store: new MemoryPolicyStore([pol({ id: "d", resource: "dashboard", conditions: { roles: ["user"] } })]),
      cache: new MemoryDecisionCache(30), audit, risk, security,
      serviceKeys: [SERVICE_KEY], adminKeys: [{ id: "root", role: "admin", key: ADMIN_KEY }, { id: "v", role: "auditor", key: AUDITOR_KEY }]
    });
    const sess = await security.createSession({ userId: "alice", ip: "127.0.0.1", userAgent: "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" });
    const reg = await security.registerDevice({ userId: "alice", sessionId: sess.sessionId, ip: "127.0.0.1", userAgent: "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" }, "work-pc");

    // Client tries to spoof riskScore=0 / risk.score=0 on a UA-changed request.
    const res = await request(pds).post("/v1/decide").set("authorization", `Bearer ${SERVICE_KEY}`).send({
      requestId: "req-spoof-risk-1",
      principal: { id: "alice", roles: ["user"] },
      resource: "dashboard", action: "read",
      riskScore: 0, risk: { score: 0, level: "low" },
      verification: { requireSession: true, deviceMode: "step-up", sessionId: sess.sessionId, deviceCredential: reg.credential },
      signals: { sourceIp: "127.0.0.1", userAgent: "Mozilla/5.0 (Linux) Firefox/130.0" }
    }).expect(200);
    expect(res.body.risk.score).toBeGreaterThanOrEqual(35);
    expect(res.body.decision).toBe("DENY");

    // Auditor can read enriched devices/sessions; mutations remain 403.
    const devs = await request(pds).get("/admin/security/devices").set("authorization", `Bearer ${AUDITOR_KEY}`).expect(200);
    expect(devs.body.devices[0]).toMatchObject({ os: "Windows", browser: "Chrome", suspicious: true });
    expect(JSON.stringify(devs.body)).not.toContain("secretHash");
    expect(JSON.stringify(devs.body)).not.toContain(reg.credential.split(".")[1]);

    const sessions = await request(pds).get("/admin/security/sessions").set("authorization", `Bearer ${AUDITOR_KEY}`).expect(200);
    expect(sessions.body.sessions[0]).toMatchObject({ deviceId: reg.device.deviceId, deviceName: "work-pc", deviceStatus: "trusted" });
    expect(sessions.body.sessions[0].idleExpiresAt).toBeTruthy();

    await request(pds).post(`/admin/security/devices/${reg.device.deviceId}/revoke`).set("authorization", `Bearer ${AUDITOR_KEY}`).expect(403);
  });
});

describe("Login events privacy and Redis outage fail-closed", () => {
  it("emits LOGIN_SUCCEEDED on session creation and privacy-safe LOGIN_FAILED without raw username/password", async () => {
    const { app, auditStore } = build();
    const secretLikeUser = "SuperSecretMistypedPw!99";
    await request(app).post("/login").send({ username: secretLikeUser, password: "wrong-password-123" }).expect(401);
    await new Promise((r) => setTimeout(r, 20));
    const log = JSON.stringify(auditStore.events);
    expect(auditStore.events.some((e) => e.reasonCode === "LOGIN_FAILED")).toBe(true);
    expect(log).not.toContain(secretLikeUser);
    expect(log).not.toContain("wrong-password-123");

    await login(app, "alice");
    expect(auditStore.events.some((e) => e.reasonCode === "LOGIN_SUCCEEDED" && e.principalId === "alice")).toBe(true);
  });

  it("fails closed (503) when the security store fails while recording device risk", async () => {
    const store = new MemorySecurityStore();
    const { app } = build({ securityStore: store, security: { deviceTrust: "require" } });
    const { token } = await login(app, "alice");
    const d = await register(app, token, "pc");
    const origSet = store.set.bind(store);
    store.set = async (k, v, ttl) => {
      if (k.endsWith(":risk")) throw new Error("redis down");
      return origSet(k, v, ttl);
    };
    await get(app, "/dashboard", token).set("cookie", d.cookie).expect(503);
  });
});
