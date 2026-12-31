import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import request from "supertest";
import {
  AuditLogger,
  DEFAULT_ATTEMPT_LIMITS,
  MemoryAuditStore,
  MemorySecurityStore,
  RedisSecurityStore,
  RiskAssessor,
  SecurityService,
  totpAt
} from "@ztfjs/policy-service";
import { build, enrollMfa, get, login, post, sign } from "./security.helpers.js";

afterEach(() => { vi.useRealTimers(); });

const freePort = () => new Promise<number>((res) => { const s = createServer().listen(0, () => { const p = (s.address() as AddressInfo).port; s.close(() => res(p)); }); });
const CHALLENGE_KEY = "test-challenge-hmac-key-0123456789-abcdef";

const register = async (app: any, token: string, name: string) => {
  const r = await post(app, "/ztf/devices", token, { name }).expect(200);
  const set = ([] as string[]).concat(r.headers["set-cookie"] ?? []).find((c) => c.startsWith("ztf_device="))!;
  return { cookie: set.split(";")[0]!, device: r.body.device };
};

describe("Trusted device approval (single-use challenges)", () => {
  it("keeps pending device blocked, approves via trusted device + HMAC pairing code, blocks replay, and hides secrets", async () => {
    const store = new MemorySecurityStore();
    const { app, auditStore, z } = build({
      securityStore: store,
      security: { deviceTrust: "require" },
      challengeKey: CHALLENGE_KEY
    });
    const alice = await login(app, "alice");
    const trusted = await register(app, alice.token, "primary-laptop");
    const pending = await register(app, alice.token, "new-phone");
    expect(trusted.device.status).toBe("trusted");
    expect(pending.device.status).toBe("pending");

    // Pending device cannot access protected routes before verification.
    expect((await get(app, "/dashboard", alice.token).set("cookie", pending.cookie).expect(403)).body.error.reasonCode).toBe("DENY_DEVICE_UNTRUSTED");

    // Request approval challenge from the pending device.
    const issued = await post(app, `/ztf/devices/${pending.device.deviceId}/approval-challenge`, alice.token)
      .set("cookie", pending.cookie)
      .expect(200);
    const { challengeId, challengeToken, pairingCode, requireCode, methods } = issued.body;
    expect(requireCode).toBe(true);
    expect(methods).toEqual(["trusted-device", "totp"]);
    expect(challengeToken.startsWith(`${challengeId}.`)).toBe(true);
    const rawSecret = challengeToken.split(".")[1]!;
    expect(rawSecret.length).toBeGreaterThanOrEqual(43); // >= 256 bits base64url
    expect(pairingCode).toMatch(/^\d{6}$/);

    // Stored record contains only hashes/HMACs — no raw secret, no pairing code, no server HMAC key.
    const rawStored = (await store.get(`dchal:${challengeId}`))!;
    expect(rawStored).not.toContain(rawSecret);
    expect(rawStored).not.toContain(`"${pairingCode}"`);
    expect(rawStored).not.toContain("codeKey");
    expect(rawStored).not.toContain(CHALLENGE_KEY);

    // Self-service listing omits sensitive fields.
    const listed = await get(app, "/ztf/devices/approvals", alice.token).set("cookie", trusted.cookie).expect(200);
    expect(listed.body.approvals).toHaveLength(1);
    const listedJson = JSON.stringify(listed.body);
    expect(listedJson).not.toContain(rawSecret);
    expect(listedJson).not.toContain("secretHash");
    expect(listedJson).not.toContain("codeMac");
    expect(listedJson).not.toContain(`"${pairingCode}"`);

    // Admin status endpoint never exposes challengeKey.
    expect(JSON.stringify(await (z.security as SecurityService).status())).not.toContain(CHALLENGE_KEY);

    // Self-approval (pending device approving itself) is denied.
    await post(app, `/ztf/devices/approvals/${challengeId}/approve`, alice.token, { pairingCode })
      .set("cookie", pending.cookie).expect(403);

    // Wrong pairing code denied.
    const wrongCode = pairingCode === "000000" ? "111111" : "000000";
    await post(app, `/ztf/devices/approvals/${challengeId}/approve`, alice.token, { pairingCode: wrongCode })
      .set("cookie", trusted.cookie).expect(403);

    // Wrong challengeToken secret denied.
    await post(app, `/ztf/devices/approvals/${challengeId}/approve`, alice.token, { pairingCode, challengeToken: `${challengeId}.wrong` })
      .set("cookie", trusted.cookie).expect(403);

    // Cross-user approval denied and does NOT burn Alice's challenge.
    const bob = await login(app, "bob");
    const bobDev = await register(app, bob.token, "bob-laptop");
    await post(app, `/ztf/devices/approvals/${challengeId}/approve`, bob.token, { pairingCode })
      .set("cookie", bobDev.cookie).expect(403);

    // Legitimate trusted device with valid pairing code succeeds.
    const approved = await post(app, `/ztf/devices/approvals/${challengeId}/approve`, alice.token, { pairingCode, challengeToken })
      .set("cookie", trusted.cookie).expect(200);
    expect(approved.body.device.status).toBe("trusted");

    // Newly approved device can now access protected routes.
    await get(app, "/dashboard", alice.token).set("cookie", pending.cookie).expect(200);

    // Replay of consumed challenge fails.
    await post(app, `/ztf/devices/approvals/${challengeId}/approve`, alice.token, { pairingCode })
      .set("cookie", trusted.cookie).expect(403);

    // Audit log never contains raw secret, pairing code or HMAC key.
    const log = JSON.stringify(auditStore.events);
    expect(log).not.toContain(rawSecret);
    expect(log).not.toContain(CHALLENGE_KEY);
    expect(auditStore.events.some((e) => e.reasonCode === "DEVICE_APPROVED" && e.detail?.includes("method=trusted-device"))).toBe(true);
    expect(auditStore.events.some((e) => e.reasonCode === "DEVICE_APPROVAL_REQUESTED")).toBe(true);
    expect(auditStore.events.some((e) => e.reasonCode === "DEVICE_APPROVAL_FAILED")).toBe(true);
    for (const e of auditStore.events) {
      if (e.reasonCode?.startsWith("DEVICE_APPROV")) expect(e.detail ?? "").not.toContain(pairingCode);
    }
  });

  it("burns the challenge after exceeding max pairing-code attempts and blocks revoked approvers", async () => {
    const { app, z } = build({
      security: { deviceTrust: "require" },
      challengeKey: CHALLENGE_KEY,
      sessions: { deviceApprovalMaxAttempts: 3, attempts: { windowSeconds: 900, maxPerPair: 30, maxPerAccount: 50, maxPerIp: 50, lockoutSeconds: 900, delayAfter: 100, baseDelayMs: 0, maxDelayMs: 0, stuffingAccounts: 20, distributedIps: 20 } }
    });
    const alice = await login(app, "alice");
    const d1 = await register(app, alice.token, "d1");
    const d2 = await register(app, alice.token, "d2");
    const { body: ch } = await post(app, `/ztf/devices/${d2.device.deviceId}/approval-challenge`, alice.token).set("cookie", d2.cookie).expect(200);
    const bad = ch.pairingCode === "123456" ? "654321" : "123456";

    await post(app, `/ztf/devices/approvals/${ch.challengeId}/approve`, alice.token, { pairingCode: bad }).set("cookie", d1.cookie).expect(403);
    await post(app, `/ztf/devices/approvals/${ch.challengeId}/approve`, alice.token, { pairingCode: bad }).set("cookie", d1.cookie).expect(403);
    await post(app, `/ztf/devices/approvals/${ch.challengeId}/approve`, alice.token, { pairingCode: bad }).set("cookie", d1.cookie).expect(403);
    await post(app, `/ztf/devices/approvals/${ch.challengeId}/approve`, alice.token, { pairingCode: bad }).set("cookie", d1.cookie).expect(429);
    // Challenge is burned — even the real pairing code is now rejected.
    await post(app, `/ztf/devices/approvals/${ch.challengeId}/approve`, alice.token, { pairingCode: ch.pairingCode }).set("cookie", d1.cookie).expect(403);

    // Revoked approver cannot approve a new challenge.
    const { body: ch2 } = await post(app, `/ztf/devices/${d2.device.deviceId}/approval-challenge`, alice.token).set("cookie", d2.cookie).expect(200);
    await (z.security as SecurityService).adminRevokeDevice(d1.device.deviceId);
    await post(app, `/ztf/devices/approvals/${ch2.challengeId}/approve`, alice.token, { pairingCode: ch2.pairingCode }).set("cookie", d1.cookie).expect(403);
  });

  it("enforces expiration, prevents resurrecting a revoked pending device, rejects wrong purpose, and supports cancel", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const store = new MemorySecurityStore();
    const { app, z } = build({ securityStore: store, challengeKey: CHALLENGE_KEY, sessions: { deviceApprovalTtlSeconds: 60 } });
    const alice = await login(app, "alice");
    const d1 = await register(app, alice.token, "d1");
    const d2 = await register(app, alice.token, "d2");

    // Expiration
    const { body: c1 } = await post(app, `/ztf/devices/${d2.device.deviceId}/approval-challenge`, alice.token).set("cookie", d2.cookie).expect(200);
    vi.advanceTimersByTime(61_000);
    await post(app, `/ztf/devices/approvals/${c1.challengeId}/approve`, alice.token, { pairingCode: c1.pairingCode }).set("cookie", d1.cookie).expect(403);

    // Revoke pending device after issuing challenge: challenge must NOT resurrect it.
    const { body: c2 } = await post(app, `/ztf/devices/${d2.device.deviceId}/approval-challenge`, alice.token).set("cookie", d2.cookie).expect(200);
    await (z.security as SecurityService).adminRevokeDevice(d2.device.deviceId);
    await post(app, `/ztf/devices/approvals/${c2.challengeId}/approve`, alice.token, { pairingCode: c2.pairingCode }).set("cookie", d1.cookie).expect(403);
    expect((await (z.security as SecurityService).adminDevices("alice")).find((d) => d.deviceId === d2.device.deviceId)?.status).toBe("revoked");

    // Wrong purpose rejected atomically without deleting record.
    const fakeId = "33333333-3333-4333-8333-333333333333";
    await store.set(`dchal:${fakeId}`, JSON.stringify({ challengeId: fakeId, purpose: "step-up", userId: "alice", pendingDeviceId: d2.device.deviceId, expiresAt: Date.now() + 60_000 }));
    const wrong = await store.consumeChallenge({ key: `dchal:${fakeId}`, purpose: "device-approval", userId: "alice", checkCode: false, nowMs: Date.now() });
    expect(wrong).toEqual({ ok: false, reason: "wrong_purpose" });
    expect(await store.get(`dchal:${fakeId}`)).toBeTruthy();

    // Cancel challenge removes it.
    const d3 = await register(app, alice.token, "d3");
    const { body: c3 } = await post(app, `/ztf/devices/${d3.device.deviceId}/approval-challenge`, alice.token).set("cookie", d3.cookie).expect(200);
    await request(app).delete(`/ztf/devices/approvals/${c3.challengeId}`).set("authorization", `Bearer ${alice.token}`).expect(200);
    await post(app, `/ztf/devices/approvals/${c3.challengeId}/approve`, alice.token, { pairingCode: c3.pairingCode }).set("cookie", d1.cookie).expect(403);
  });

  it("supports TOTP fallback with replay protection and never logs OTP codes", async () => {
    const { app, auditStore } = build({ security: { deviceTrust: "require" }, challengeKey: CHALLENGE_KEY });
    const alice = await login(app, "alice");
    await register(app, alice.token, "d1");
    const d2 = await register(app, alice.token, "d2");
    const mfa = await enrollMfa(app, alice.token);
    const { body: ch } = await post(app, `/ztf/devices/${d2.device.deviceId}/approval-challenge`, alice.token).set("cookie", d2.cookie).expect(200);

    // Wrong OTP fails.
    await post(app, `/ztf/devices/approvals/${ch.challengeId}/verify-totp`, alice.token, { code: "000000" }).expect(401);
    await get(app, "/dashboard", alice.token).set("cookie", d2.cookie).expect(403);

    // Valid fresh OTP approves pending device.
    const nextCode = totpAt(mfa.secret, Math.floor(Date.now() / 30_000) + 1);
    const ok = await post(app, `/ztf/devices/approvals/${ch.challengeId}/verify-totp`, alice.token, { code: nextCode }).expect(200);
    expect(ok.body.device.status).toBe("trusted");
    await get(app, "/dashboard", alice.token).set("cookie", d2.cookie).expect(200);

    // Replaying the same challenge or OTP fails.
    await post(app, `/ztf/devices/approvals/${ch.challengeId}/verify-totp`, alice.token, { code: nextCode }).expect(403);
    await post(app, "/ztf/mfa/verify", alice.token, { code: nextCode }).expect(401);

    const log = JSON.stringify(auditStore.events);
    expect(log).not.toContain(mfa.secret);
    expect(log).not.toContain(`"${nextCode}"`);
    expect(auditStore.events.some((e) => e.reasonCode === "DEVICE_APPROVED" && e.detail?.includes("method=totp"))).toBe(true);
  });

  it("fails closed (503) when the security store fails during challenge operations", async () => {
    const store = new MemorySecurityStore();
    const { app } = build({ securityStore: store, challengeKey: CHALLENGE_KEY });
    const alice = await login(app, "alice");
    const d1 = await register(app, alice.token, "d1");
    const d2 = await register(app, alice.token, "d2");
    const { body: ch } = await post(app, `/ztf/devices/${d2.device.deviceId}/approval-challenge`, alice.token).set("cookie", d2.cookie).expect(200);
    store.consumeChallenge = async () => { throw new Error("redis down"); };
    await post(app, `/ztf/devices/approvals/${ch.challengeId}/approve`, alice.token, { pairingCode: ch.pairingCode }).set("cookie", d1.cookie).expect(503);
    const s2 = new MemorySecurityStore();
    const sec = new SecurityService(s2, new AuditLogger(new MemoryAuditStore()), new RiskAssessor(), { challengeKey: CHALLENGE_KEY });
    s2.get = async () => { throw new Error("redis down"); };
    await expect(sec.requestDeviceApproval({ userId: "alice" }, d2.device.deviceId)).rejects.toThrow(/redis down/);
  });
});

describe("Atomic Redis Lua CONSUME_CHALLENGE (concurrent double-approval)", () => {
  let proc: ChildProcess;
  let url: string;
  beforeAll(async () => {
    const p = await freePort();
    proc = spawn("redis-server", ["--port", String(p), "--save", "", "--appendonly", "no"], { stdio: "ignore" });
    url = `redis://127.0.0.1:${p}`;
    await new Promise((r) => setTimeout(r, 400));
  });
  afterAll(() => { proc.kill("SIGKILL"); });

  it("allows exactly one concurrent approval across two Redis-backed instances", async () => {
    const s1 = new RedisSecurityStore(url);
    const s2 = new RedisSecurityStore(url);
    await Promise.all([s1.ready(), s2.ready()]);
    // Raise attempt budgets in this test so all 10 concurrent approvals reach Lua CONSUME_CHALLENGE directly.
    const highLimit = { deviceApprovalMaxAttempts: 20, attempts: { ...DEFAULT_ATTEMPT_LIMITS, maxPerPair: 20, maxPerAccount: 30, maxPerIp: 30, delayAfter: 100 } };
    const a = build({ securityStore: s1, security: { deviceTrust: "require" }, challengeKey: CHALLENGE_KEY, sessions: highLimit });
    const b = build({ securityStore: s2, security: { deviceTrust: "require" }, challengeKey: CHALLENGE_KEY, sessions: highLimit });

    const alice = await login(a.app, "alice");
    const trusted = await register(a.app, alice.token, "trusted-pc");
    const pending = await register(b.app, alice.token, "pending-tablet");
    const { body: ch } = await post(b.app, `/ztf/devices/${pending.device.deviceId}/approval-challenge`, alice.token)
      .set("cookie", pending.cookie).expect(200);

    const results = await Promise.all(
      Array.from({ length: 10 }, (_, i) =>
        post(i % 2 ? a.app : b.app, `/ztf/devices/approvals/${ch.challengeId}/approve`, alice.token, { pairingCode: ch.pairingCode })
          .set("cookie", trusted.cookie)
      )
    );
    expect(results.filter((r) => r.status === 200)).toHaveLength(1);
    expect(results.filter((r) => r.status === 403)).toHaveLength(9);

    const approvals = [...a.auditStore.events, ...b.auditStore.events].filter((e) => e.reasonCode === "DEVICE_APPROVED");
    expect(approvals).toHaveLength(1);

    await s1.close();
    await s2.close();
  });

  it("fails closed with 503 when Redis is unreachable during challenge issuance", async () => {
    const dead = new RedisSecurityStore("redis://127.0.0.1:1");
    const { app } = build({ securityStore: dead, challengeKey: CHALLENGE_KEY });
    await post(app, "/ztf/devices/11111111-1111-4111-8111-111111111111/approval-challenge", sign("alice", "00000000-0000-0000-0000-000000000000")).expect(503);
    await dead.close();
  });
});
