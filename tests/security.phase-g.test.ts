import request from "supertest";
import { describe, expect, it } from "vitest";
import {
  AuditLogger, MemoryAuditStore, MemoryDecisionCache, MemoryPolicyStore,
  MemorySecurityStore, RiskAssessor, SecurityService, createPdsApp
} from "@ztfjs/policy-service";
import { ADMIN_KEY, AUDITOR_KEY, SERVICE_KEY, pol } from "./helpers.js";

const HASH_KEY = "phase-g-hmac-account-hash-key-0123456789-abcd";
const MFA_KEY = "phase-g-mfa-encryption-key-0123456789-abcdef";

describe("Phase G — Observed Users API, device/session filters, reasonCodes, and RBAC", () => {
  it("exposes observed users/detail without secrets, supports filters/pagination, and enforces auditor read / admin write RBAC", async () => {
    const store = new MemorySecurityStore();
    const auditStore = new MemoryAuditStore();
    const audit = new AuditLogger(auditStore);
    const risk = new RiskAssessor();
    const security = new SecurityService(store, audit, risk, { accountHashKey: HASH_KEY, mfaKey: MFA_KEY });
    const app = createPdsApp({
      store: new MemoryPolicyStore([pol({ id: "p1", resource: "docs", actions: ["read"], conditions: { roles: ["editor"] } })]),
      cache: new MemoryDecisionCache(30), audit, risk, security,
      serviceKeys: [SERVICE_KEY],
      adminKeys: [{ id: "root", role: "admin", key: ADMIN_KEY }, { id: "view", role: "auditor", key: AUDITOR_KEY }]
    });

    // Seed real session, trusted device, pending device, and decision events (no mock records).
    const s1 = await security.createSession({ userId: "alice", ip: "10.0.0.1", userAgent: "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" });
    await security.registerDevice({ userId: "alice", sessionId: s1.sessionId, ip: "10.0.0.1", userAgent: "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" }, "alice-pc");
    const s2 = await security.createSession({ userId: "alice", ip: "10.0.0.2", userAgent: "Mozilla/5.0 (Linux) Firefox/130.0" });
    const pending = await security.registerDevice({ userId: "alice", sessionId: s2.sessionId, ip: "10.0.0.2", userAgent: "Mozilla/5.0 (Linux) Firefox/130.0" }, "alice-tab");
    await security.recordDeviceRisk(pending.device.deviceId, 65, "pending device probe", true, "alice", "10.0.0.2");

    await request(app).post("/v1/decide").set("authorization", `Bearer ${SERVICE_KEY}`).send({
      requestId: "req-phase-g-1", principal: { id: "alice", roles: ["editor"] }, resource: "docs", action: "read"
    }).expect(200);
    // Stateless observed user (no ZTF session, only decision telemetry).
    await request(app).post("/v1/decide").set("authorization", `Bearer ${SERVICE_KEY}`).send({
      requestId: "req-phase-g-2", principal: { id: "stateless-bob", roles: ["viewer"] }, resource: "docs", action: "read"
    }).expect(200);

    // Unauthenticated rejected.
    await request(app).get("/admin/security/users").expect(401);

    // Auditor can read observed users and detail (no secret leakage).
    const usersRes = await request(app).get("/admin/security/users").set("authorization", `Bearer ${AUDITOR_KEY}`).expect(200);
    expect(usersRes.body.total).toBe(2);
    expect(JSON.stringify(usersRes.body)).not.toContain(MFA_KEY);
    expect(JSON.stringify(usersRes.body)).not.toContain(HASH_KEY);
    const alice = usersRes.body.items.find((u: any) => u.userId === "alice");
    expect(alice.roles).toEqual(["editor"]);
    expect(alice.sessionCount).toBe(2);
    expect(alice.deviceCount).toBe(2);
    expect(alice.trustedDeviceCount).toBe(1);
    expect(alice.pendingDeviceCount).toBe(1);
    expect(alice.lastLoginAt).toBeTruthy();

    const qRes = await request(app).get("/admin/security/users?q=stateless").set("authorization", `Bearer ${AUDITOR_KEY}`).expect(200);
    expect(qRes.body.items.map((u: any) => u.userId)).toEqual(["stateless-bob"]);

    const detail = await request(app).get("/admin/security/users/alice").set("authorization", `Bearer ${AUDITOR_KEY}`).expect(200);
    expect(detail.body.user.userId).toBe("alice");
    expect(detail.body.devices).toHaveLength(2);
    expect(detail.body.sessions).toHaveLength(2);

    await request(app).get("/admin/security/users/never-seen").set("authorization", `Bearer ${AUDITOR_KEY}`).expect(404);

    // Devices & sessions filtering and pagination metadata.
    const suspDevs = await request(app).get("/admin/security/devices?status=pending&suspicious=true").set("authorization", `Bearer ${AUDITOR_KEY}`).expect(200);
    expect(suspDevs.body.total).toBe(1);
    expect(suspDevs.body.devices[0].name).toBe("alice-tab");
    await request(app).get("/admin/security/devices?status=invalid").set("authorization", `Bearer ${AUDITOR_KEY}`).expect(400);

    const sessFiltered = await request(app).get("/admin/security/sessions?revoked=false&page=1&pageSize=1").set("authorization", `Bearer ${AUDITOR_KEY}`).expect(200);
    expect(sessFiltered.body.total).toBe(2);
    expect(sessFiltered.body.sessions).toHaveLength(1);
    await request(app).get("/admin/security/sessions?revoked=maybe").set("authorization", `Bearer ${AUDITOR_KEY}`).expect(400);

    // reasonCodes server-side filter on /admin/audit.
    const logins = await request(app).get("/admin/audit?eventType=security&reasonCodes=LOGIN_SUCCEEDED,LOGIN_FAILED").set("authorization", `Bearer ${AUDITOR_KEY}`).expect(200);
    expect(logins.body.total).toBe(2);
    expect(logins.body.items.every((e: any) => e.reasonCode === "LOGIN_SUCCEEDED")).toBe(true);
    await request(app).get("/admin/audit?reasonCodes=bad-lower").set("authorization", `Bearer ${AUDITOR_KEY}`).expect(400);

    // Auditor cannot perform write actions (403); admin can.
    await request(app).post("/admin/security/users/alice/revoke-sessions").set("authorization", `Bearer ${AUDITOR_KEY}`).expect(403);
    await request(app).post("/admin/security/users/alice/revoke-sessions").set("authorization", `Bearer ${ADMIN_KEY}`).expect(200);
  });
});
