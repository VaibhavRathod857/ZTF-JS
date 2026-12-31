import request from "supertest";
import { describe, expect, it } from "vitest";
import { createCampusErpApp } from "../examples/campus-erp/app.mjs";
import { createEcommerceApp } from "../examples/ecommerce/app.mjs";
import { createSaasFintechApp } from "../examples/saas-fintech/app.mjs";

function cookieLine(res: request.Response, name: string): string {
  const list = (res.headers["set-cookie"] as unknown as string[] | undefined) ?? [];
  const hit = list.find((c) => c.startsWith(`${name}=`));
  return hit ? hit.split(";")[0]! : "";
}

describe("Phase F — Three independent Express integration examples", () => {
  it("Campus ERP: host auth + fromExpressUser + RBAC/ownerOnly + device approval + step-up grade update", async () => {
    const { app } = createCampusErpApp({ secureCookies: false });

    // Student login + first trusted device (TOFU) -> reads own record only.
    const stuLogin = await request(app).post("/auth/login").send({ userId: "stu-101", password: "demo-student-pw" }).expect(200);
    const stuDev = await request(app).post("/ztf/devices").set("authorization", `Bearer ${stuLogin.body.token}`).send({ name: "stu-laptop" }).expect(200);
    const stuCookie = cookieLine(stuDev, "ztf_device");
    await request(app).get("/api/students/stu-101").set("authorization", `Bearer ${stuLogin.body.token}`).set("cookie", stuCookie).expect(200);
    await request(app).get("/api/students/stu-102").set("authorization", `Bearer ${stuLogin.body.token}`).set("cookie", stuCookie).expect(403);
    await request(app).post("/api/students/stu-101/grades").set("authorization", `Bearer ${stuLogin.body.token}`).set("cookie", stuCookie).send({ grade: "A+" }).expect(403);

    // Registrar registers first trusted device, then a second pending device approved via pairing code.
    const regLogin1 = await request(app).post("/auth/login").send({ userId: "reg-301", password: "demo-registrar-pw" }).expect(200);
    const regDev1 = await request(app).post("/ztf/devices").set("authorization", `Bearer ${regLogin1.body.token}`).send({ name: "reg-desk" }).expect(200);
    const regCookie1 = cookieLine(regDev1, "ztf_device");

    const regLogin2 = await request(app).post("/auth/login").send({ userId: "reg-301", password: "demo-registrar-pw" }).expect(200);
    const regDev2 = await request(app).post("/ztf/devices").set("authorization", `Bearer ${regLogin2.body.token}`).send({ name: "reg-tablet" }).expect(200);
    const regCookie2 = cookieLine(regDev2, "ztf_device");
    expect(regDev2.body.device.status).toBe("pending");
    await request(app).get("/api/students/stu-101").set("authorization", `Bearer ${regLogin2.body.token}`).set("cookie", regCookie2).expect(403);

    const apChal = await request(app).post(`/ztf/devices/${regDev2.body.device.deviceId}/approval-challenge`)
      .set("authorization", `Bearer ${regLogin2.body.token}`).set("cookie", regCookie2).expect(200);
    await request(app).post(`/ztf/devices/approvals/${apChal.body.challengeId}/approve`)
      .set("authorization", `Bearer ${regLogin1.body.token}`).set("cookie", regCookie1)
      .send({ pairingCode: apChal.body.pairingCode, challengeToken: apChal.body.challengeToken }).expect(200);
    await request(app).get("/api/students/stu-101").set("authorization", `Bearer ${regLogin2.body.token}`).set("cookie", regCookie2).expect(200);

    // Sensitive grade update requires single-use step-up grant bound to { studentId, grade }.
    await request(app).post("/api/students/stu-101/grades").set("authorization", `Bearer ${regLogin1.body.token}`).set("cookie", regCookie1)
      .send({ grade: "A" }).expect(403);
    const ch = await request(app).post("/ztf/step-up/challenges").set("authorization", `Bearer ${regLogin1.body.token}`).set("cookie", regCookie1)
      .send({ resource: "student-records", action: "grade:update", resourceAttributes: { studentId: "stu-101", grade: "A" } }).expect(200);
    const gr = await request(app).post(`/ztf/step-up/challenges/${ch.body.challengeId}/verify`)
      .set("authorization", `Bearer ${regLogin1.body.token}`).set("cookie", regCookie1)
      .send({ method: "trusted-device", challengeToken: ch.body.challengeToken }).expect(200);
    await request(app).post("/api/students/stu-101/grades").set("authorization", `Bearer ${regLogin1.body.token}`).set("cookie", regCookie1)
      .set("X-ZTF-Step-Up-Grant", gr.body.grant).send({ grade: "A" }).expect(200);
    // Replay rejected.
    await request(app).post("/api/students/stu-101/grades").set("authorization", `Bearer ${regLogin1.body.token}`).set("cookie", regCookie1)
      .set("X-ZTF-Step-Up-Grant", gr.body.grant).send({ grade: "A" }).expect(403);
  });

  it("E-commerce: fromExpressSession + brute-force hooks + RiskConfig + step-up account change", async () => {
    const { app } = createEcommerceApp({ secureCookies: false, trustProxy: true });
    const attackerIp = "203.0.113.10";
    const adminIp = "198.51.100.20";

    // 3 failures -> 401; 4th -> 429 with Retry-After (from attacker IP).
    for (let i = 0; i < 3; i++) {
      await request(app).post("/auth/login").set("x-forwarded-for", attackerIp).send({ email: "buyer@shop.example", password: "wrong" }).expect(401);
    }
    const locked = await request(app).post("/auth/login").set("x-forwarded-for", attackerIp).send({ email: "buyer@shop.example", password: "wrong" }).expect(429);
    expect(Number(locked.headers["retry-after"])).toBeGreaterThan(0);

    // Valid admin login from a clean IP: unregistered device (+25) hits medium riskActions="step-up" -> 403.
    const adminLogin = await request(app).post("/auth/login").set("x-forwarded-for", adminIp).send({ email: "admin@shop.example", password: "demo-admin-pw" }).expect(200);
    const sidCookie = cookieLine(adminLogin, "shop_sid");
    await request(app).get("/api/orders/ord-1").set("x-forwarded-for", adminIp).set("cookie", sidCookie).expect(403);

    // Once the admin registers a trusted device, risk drops to low -> 200.
    const dev = await request(app).post("/ztf/devices").set("x-forwarded-for", adminIp).set("cookie", sidCookie).send({ name: "adm-mac" }).expect(200);
    const cookies = `${sidCookie}; ${cookieLine(dev, "ztf_device")}`;
    await request(app).get("/api/orders/ord-1").set("x-forwarded-for", adminIp).set("cookie", cookies).expect(200);
    await request(app).get("/api/orders/ord-2").set("x-forwarded-for", adminIp).set("cookie", cookies).expect(200);

    // Same session arriving from the flagged attacker IP hits medium risk (authFailures) -> step-up required (403)!
    await request(app).get("/api/orders/ord-1").set("x-forwarded-for", attackerIp).set("cookie", cookies).expect(403);

    // Sensitive account-security change requires single-use step-up grant (via trusted device).
    await request(app).post("/api/account/security").set("x-forwarded-for", adminIp).set("cookie", cookies).send({ field: "payout", newValue: "bank-2" }).expect(403);
    const ch = await request(app).post("/ztf/step-up/challenges").set("x-forwarded-for", adminIp).set("cookie", cookies)
      .send({ resource: "account-security", action: "update", resourceAttributes: { field: "payout", newValue: "bank-2" } }).expect(200);
    const gr = await request(app).post(`/ztf/step-up/challenges/${ch.body.challengeId}/verify`).set("x-forwarded-for", adminIp).set("cookie", cookies)
      .send({ method: "trusted-device", challengeToken: ch.body.challengeToken }).expect(200);
    await request(app).post("/api/account/security").set("x-forwarded-for", adminIp).set("cookie", cookies).set("X-ZTF-Step-Up-Grant", gr.body.grant)
      .send({ field: "payout", newValue: "bank-2" }).expect(200);
  });

  it("SaaS/FinTech: upstream RS256 OIDC verification + fromOidcClaims + risk policies + sensitiveActions + audit", async () => {
    const { app, issueDemoIdToken } = createSaasFintechApp({ secureCookies: false });

    // Reject unverified / wrong-issuer / wrong-audience / expired tokens upstream.
    await request(app).get("/api/transfers").set("authorization", "Bearer eyJhbGciOiJub25lIn0.e30.").expect(401);
    const badIss = issueDemoIdToken({ sub: "u1", realm_roles: ["analyst"] }, { issuer: "https://evil.example" });
    await request(app).get("/api/transfers").set("authorization", `Bearer ${badIss}`).expect(401);
    const badAud = issueDemoIdToken({ sub: "u1", realm_roles: ["analyst"] }, { audience: "wrong-api" });
    await request(app).get("/api/transfers").set("authorization", `Bearer ${badAud}`).expect(401);
    const expired = issueDemoIdToken({ sub: "u1", realm_roles: ["analyst"] }, { expiresIn: -10 });
    await request(app).get("/api/transfers").set("authorization", `Bearer ${expired}`).expect(401);

    // Valid RS256 treasury-admin token -> reads transfers, approves tx-1001 with single-use grant, reads audit summary.
    const tok = await request(app).post("/demo/oidc-token").send({ sub: "fin-admin-1", roles: ["treasury-admin"], tenant: "acme" }).expect(200);
    const auth = `Bearer ${tok.body.token}`;
    const dev = await request(app).post("/ztf/devices").set("authorization", auth).send({ name: "fin-workstation" }).expect(200);
    const devCookie = cookieLine(dev, "ztf_device");

    await request(app).get("/api/transfers").set("authorization", auth).set("cookie", devCookie).expect(200);
    await request(app).post("/api/transfers/tx-1001/approve").set("authorization", auth).set("cookie", devCookie).expect(403);
    const ch = await request(app).post("/ztf/step-up/challenges").set("authorization", auth).set("cookie", devCookie)
      .send({ resource: "transfers", action: "approve", resourceAttributes: { transferId: "tx-1001", amount: 1500 } }).expect(200);
    const gr = await request(app).post(`/ztf/step-up/challenges/${ch.body.challengeId}/verify`)
      .set("authorization", auth).set("cookie", devCookie)
      .send({ method: "trusted-device", challengeToken: ch.body.challengeToken }).expect(200);
    await request(app).post("/api/transfers/tx-1001/approve").set("authorization", auth).set("cookie", devCookie)
      .set("X-ZTF-Step-Up-Grant", gr.body.grant).expect(200);

    const summary = await request(app).get("/api/audit-summary").set("authorization", auth).set("cookie", devCookie).expect(200);
    expect(summary.body.total).toBeGreaterThan(0);
    expect(summary.body.recent.some((e: any) => e.decision === "ALLOW" && e.resource === "transfers")).toBe(true);
  });
});
