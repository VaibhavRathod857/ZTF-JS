import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { afterAll, describe, expect, it } from "vitest";
import {
  AuditLogger,
  DEFAULT_SECURITY_CONFIG,
  MemoryAuditStore,
  MemorySecurityStore,
  RedisSecurityStore,
  RiskAssessor,
  SecurityService,
  createPdsApp,
  MemoryPolicyStore,
  MemoryDecisionCache,
  totpAt
} from "@ztfjs/policy-service";
import { createPdsSecurityClient } from "@ztfjs/sdk/server";

const CHALLENGE_KEY = "test-device-otp-challenge-key-0123456789abcdef";
const MFA_KEY = "test-device-otp-mfa-key-0123456789abcdefghijkl";
const ACCOUNT_HASH_KEY = "test-device-otp-account-hash-0123456789abcdef";
const UA_A = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36";
const UA_B = "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/125.0";
const UA_HEADLESS = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/125.0.0.0 Safari/537.36";

function makeSvc(over: {
  store?: MemorySecurityStore | RedisSecurityStore;
  now?: () => number;
  deviceOtpTtlSeconds?: number;
  deviceOtpMaxAttempts?: number;
  deviceOtpResendCooldownSeconds?: number;
  deviceOtpMaxResends?: number;
  deviceOtpMaxRequestsPerWindow?: number;
} = {}) {
  const store = over.store ?? new MemorySecurityStore(over.now);
  const auditStore = new MemoryAuditStore();
  const audit = new AuditLogger(auditStore, "best-effort");
  const risk = new RiskAssessor();
  const svc = new SecurityService(
    store,
    audit,
    risk,
    {
      ...DEFAULT_SECURITY_CONFIG,
      challengeKey: CHALLENGE_KEY,
      mfaKey: MFA_KEY,
      accountHashKey: ACCOUNT_HASH_KEY,
      ...(over.deviceOtpTtlSeconds !== undefined ? { deviceOtpTtlSeconds: over.deviceOtpTtlSeconds } : {}),
      ...(over.deviceOtpMaxAttempts !== undefined ? { deviceOtpMaxAttempts: over.deviceOtpMaxAttempts } : {}),
      ...(over.deviceOtpResendCooldownSeconds !== undefined ? { deviceOtpResendCooldownSeconds: over.deviceOtpResendCooldownSeconds } : {}),
      ...(over.deviceOtpMaxResends !== undefined ? { deviceOtpMaxResends: over.deviceOtpMaxResends } : {}),
      ...(over.deviceOtpMaxRequestsPerWindow !== undefined ? { deviceOtpMaxRequestsPerWindow: over.deviceOtpMaxRequestsPerWindow } : {})
    },
    over.now
  );
  return { store, auditStore, svc, risk };
}

describe("New-device login OTP verification", () => {
  it("handles first-time login, trusted login, and second unrecognized device across locations without leaking secrets", async () => {
    let t = Date.parse("2026-06-01T10:00:00Z");
    const { store, auditStore, svc } = makeSvc({ now: () => t });

    // Scenario 1: first-time device is unknown until OTP succeeds.
    const check1 = await svc.checkLoginDevice({ userId: "student-1", ip: "203.0.113.10", userAgent: UA_A, location: "Mumbai, IN" });
    expect(check1.status).toBe("unknown");

    const issuedA = await svc.issueDeviceOtpChallenge({
      userId: "student-1",
      ip: "203.0.113.10",
      userAgent: UA_A,
      deviceName: "Device A",
      location: "Mumbai, IN"
    });
    expect(issuedA.otpCode).toMatch(/^\d{6}$/);
    expect(issuedA.maxAttempts).toBe(5);

    // No plaintext OTP, challenge secret, or HMAC key in store.
    const rawChallenge = (await store.get(`dotp:${issuedA.challengeId}`))!;
    expect(rawChallenge).not.toContain(`"${issuedA.otpCode}"`);
    expect(rawChallenge).not.toContain(issuedA.challengeToken.split(".")[1]!);
    expect(rawChallenge).not.toContain(CHALLENGE_KEY);
    expect(rawChallenge).not.toContain("codeKey");

    const verifiedA = await svc.verifyDeviceOtpChallenge(issuedA.challengeId, {
      challengeToken: issuedA.challengeToken,
      code: issuedA.otpCode,
      ip: "203.0.113.10",
      userAgent: UA_A,
      location: "Mumbai, IN"
    });
    expect(verifiedA.device.status).toBe("trusted");
    expect(verifiedA.device.name).toBe("Device A");
    expect(verifiedA.device.browser).toBe("Chrome");
    expect(verifiedA.device.os).toBe("Windows");
    expect(verifiedA.device.lastIp).toBe("203.0.113.10");
    expect(verifiedA.device.lastLocation).toBe("Mumbai, IN");
    expect(verifiedA.device.firstLoginAt).toBe(new Date(t).toISOString());
    expect(verifiedA.device.lastLoginAt).toBe(new Date(t).toISOString());
    expect(verifiedA.session.deviceId).toBe(verifiedA.device.deviceId);
    expect(verifiedA.deviceCredential.startsWith(`${verifiedA.device.deviceId}.`)).toBe(true);

    // Scenario 2: trusted login 5 minutes later does not require OTP and updates lastLoginAt while keeping firstLoginAt.
    const firstLoginAt = verifiedA.device.firstLoginAt;
    t += 5 * 60_000;
    const checkTrusted = await svc.checkLoginDevice({
      userId: "student-1",
      deviceCredential: verifiedA.deviceCredential,
      ip: "203.0.113.11",
      userAgent: UA_A,
      location: "Mumbai, IN"
    });
    expect(checkTrusted.status).toBe("trusted");
    expect(checkTrusted.device?.firstLoginAt).toBe(firstLoginAt);
    expect(checkTrusted.device?.lastLoginAt).toBe(new Date(t).toISOString());
    expect(checkTrusted.device?.lastIp).toBe("203.0.113.11");

    // Scenario 3: 10 minutes later, same user attempts login from Nagpur on Device B (unrecognized).
    t += 10 * 60_000;
    const checkB = await svc.checkLoginDevice({
      userId: "student-1",
      deviceCredential: undefined,
      ip: "198.51.100.22",
      userAgent: UA_B,
      location: "Nagpur, IN"
    });
    expect(checkB.status).toBe("unknown");

    const issuedB = await svc.issueDeviceOtpChallenge({
      userId: "student-1",
      ip: "198.51.100.22",
      userAgent: UA_B,
      location: "Nagpur, IN"
    });
    const verifiedB = await svc.verifyDeviceOtpChallenge(issuedB.challengeId, {
      challengeToken: issuedB.challengeToken,
      code: issuedB.otpCode,
      ip: "198.51.100.22",
      userAgent: UA_B,
      location: "Nagpur, IN"
    });
    expect(verifiedB.device.deviceId).not.toBe(verifiedA.device.deviceId);
    expect(verifiedB.device.browser).toBe("Firefox");
    expect(verifiedB.device.os).toBe("Linux");
    expect(verifiedB.device.lastLocation).toBe("Nagpur, IN");

    // HeadlessChrome maps cleanly to Chrome (not Safari).
    const issuedH = await svc.issueDeviceOtpChallenge({ userId: "student-1", ip: "198.51.100.23", userAgent: UA_HEADLESS });
    const verifiedH = await svc.verifyDeviceOtpChallenge(issuedH.challengeId, {
      challengeToken: issuedH.challengeToken,
      code: issuedH.otpCode,
      ip: "198.51.100.23",
      userAgent: UA_HEADLESS
    });
    expect(verifiedH.device.browser).toBe("Chrome");

    // Audit log contains OTP lifecycle events and NEVER any raw OTP code or token secret.
    const events = (await auditStore.query({ eventType: "security", page: 1, pageSize: 100 })).items;
    const serialized = JSON.stringify(events);
    expect(events.some((e) => e.reasonCode === "DEVICE_OTP_REQUESTED")).toBe(true);
    expect(events.some((e) => e.reasonCode === "DEVICE_OTP_VERIFIED")).toBe(true);
    expect(serialized).not.toContain(issuedA.otpCode);
    expect(serialized).not.toContain(issuedB.otpCode);
    expect(serialized).not.toContain(issuedA.challengeToken.split(".")[1]!);
    expect(serialized).not.toContain(verifiedA.deviceCredential.split(".")[1]!);
  });

  it("enforces 5-minute expiry, 5-attempt limit, replay prevention, and unauthenticated token isolation", async () => {
    let t = Date.parse("2026-06-01T12:00:00Z");
    const { auditStore, svc } = makeSvc({ now: () => t });

    // Expiry (5 minutes = 300s)
    const expChal = await svc.issueDeviceOtpChallenge({ userId: "alice", ip: "10.0.0.1", userAgent: UA_A });
    t += 300_001;
    await expect(svc.verifyDeviceOtpChallenge(expChal.challengeId, {
      challengeToken: expChal.challengeToken,
      code: expChal.otpCode,
      ip: "10.0.0.1"
    })).rejects.toMatchObject({ status: 403, code: "ZTF_CHALLENGE_INVALID" });
    const expiredEvents = (await auditStore.query({ eventType: "security", reasonCodes: ["DEVICE_OTP_EXPIRED"] })).items;
    expect(expiredEvents.length).toBeGreaterThanOrEqual(1);

    // Wrong challengeToken must NOT burn legitimate OTP attempts.
    const bfChal = await svc.issueDeviceOtpChallenge({ userId: "alice", ip: "10.0.0.2", userAgent: UA_A });
    for (let i = 0; i < 6; i++) {
      await expect(svc.verifyDeviceOtpChallenge(bfChal.challengeId, {
        challengeToken: `${bfChal.challengeId}.wrong-secret-01234567890123456789`,
        code: "000000",
        ip: "10.0.0.99"
      })).rejects.toMatchObject({ status: 403 });
    }
    const wrongOtp = bfChal.otpCode === "000000" ? "111111" : "000000";

    // 4 wrong attempts fail with 403; 5th wrong attempt burns challenge with 429.
    for (let i = 0; i < 4; i++) {
      await expect(svc.verifyDeviceOtpChallenge(bfChal.challengeId, {
        challengeToken: bfChal.challengeToken,
        code: wrongOtp,
        ip: "10.0.0.2"
      })).rejects.toMatchObject({ status: 403, code: "ZTF_CHALLENGE_INVALID" });
    }
    await expect(svc.verifyDeviceOtpChallenge(bfChal.challengeId, {
      challengeToken: bfChal.challengeToken,
      code: wrongOtp,
      ip: "10.0.0.2"
    })).rejects.toMatchObject({ status: 429, code: "ZTF_RATE_LIMITED" });

    // Even the real code cannot work after the challenge is burned.
    await expect(svc.verifyDeviceOtpChallenge(bfChal.challengeId, {
      challengeToken: bfChal.challengeToken,
      code: bfChal.otpCode,
      ip: "10.0.0.2"
    })).rejects.toMatchObject({ status: 403, code: "ZTF_CHALLENGE_INVALID" });

    // Replay race: parallel verify with exact OTP succeeds exactly once.
    const raceChal = await svc.issueDeviceOtpChallenge({ userId: "alice", ip: "10.0.0.3", userAgent: UA_A });
    const results = await Promise.allSettled([
      svc.verifyDeviceOtpChallenge(raceChal.challengeId, { challengeToken: raceChal.challengeToken, code: raceChal.otpCode, ip: "10.0.0.3" }),
      svc.verifyDeviceOtpChallenge(raceChal.challengeId, { challengeToken: raceChal.challengeToken, code: raceChal.otpCode, ip: "10.0.0.3" })
    ]);
    expect(results.filter((r) => r.status === "fulfilled").length).toBe(1);
    expect(results.filter((r) => r.status === "rejected").length).toBe(1);
  });

  it("enforces resend cooldown, invalidates old OTP on resend, preserves attempt budget, and blocks revoked devices", async () => {
    let t = Date.parse("2026-06-01T14:00:00Z");
    const { svc } = makeSvc({ now: () => t, deviceOtpResendCooldownSeconds: 60, deviceOtpMaxResends: 2 });

    const issued = await svc.issueDeviceOtpChallenge({ userId: "bob", ip: "10.1.0.1", userAgent: UA_A });
    // Immediate resend hits 60s cooldown.
    await expect(svc.resendDeviceOtpChallenge(issued.challengeId, {
      challengeToken: issued.challengeToken,
      ip: "10.1.0.1"
    })).rejects.toMatchObject({ status: 429, code: "ZTF_RATE_LIMITED" });

    // Consume 3 wrong attempts BEFORE resend; resend must NOT reset the cumulative attempt counter.
    const bad = issued.otpCode === "123456" ? "654321" : "123456";
    for (let i = 0; i < 3; i++) {
      await expect(svc.verifyDeviceOtpChallenge(issued.challengeId, {
        challengeToken: issued.challengeToken,
        code: bad,
        ip: "10.1.0.1"
      })).rejects.toMatchObject({ status: 403 });
    }

    t += 60_000;
    const resent1 = await svc.resendDeviceOtpChallenge(issued.challengeId, {
      challengeToken: issued.challengeToken,
      ip: "10.1.0.1"
    });
    expect(resent1.attemptsRemaining).toBe(2);
    expect(resent1.resendsRemaining).toBe(1);

    // Second resend succeeds after cooldown; third resend is denied.
    t += 60_000;
    const resent2 = await svc.resendDeviceOtpChallenge(issued.challengeId, {
      challengeToken: issued.challengeToken,
      ip: "10.1.0.1"
    });
    expect(resent2.resendsRemaining).toBe(0);
    t += 60_000;
    await expect(svc.resendDeviceOtpChallenge(issued.challengeId, {
      challengeToken: issued.challengeToken,
      ip: "10.1.0.1"
    })).rejects.toMatchObject({ status: 429, code: "ZTF_RATE_LIMITED" });

    // Previous OTP codes (if different) must fail; latest OTP succeeds on remaining budget.
    if (issued.otpCode !== resent2.otpCode) {
      await expect(svc.verifyDeviceOtpChallenge(issued.challengeId, {
        challengeToken: issued.challengeToken,
        code: issued.otpCode,
        ip: "10.1.0.1"
      })).rejects.toMatchObject({ status: 403 });
    }

    const done = await svc.verifyDeviceOtpChallenge(issued.challengeId, {
      challengeToken: issued.challengeToken,
      code: resent2.otpCode,
      ip: "10.1.0.1"
    });
    expect(done.device.status).toBe("trusted");

    // Revoking device prevents trusted login and forces a brand-new device ID upon re-verification.
    await svc.revokeOwnDevice({ userId: "bob", sessionId: done.session.sessionId, ip: "10.1.0.1" }, done.device.deviceId);
    const revokedCheck = await svc.checkLoginDevice({
      userId: "bob",
      deviceCredential: done.deviceCredential,
      ip: "10.1.0.1"
    });
    expect(revokedCheck.status).toBe("revoked");

    const reIssued = await svc.issueDeviceOtpChallenge({ userId: "bob", ip: "10.1.0.1", userAgent: UA_A });
    const reVerified = await svc.verifyDeviceOtpChallenge(reIssued.challengeId, {
      challengeToken: reIssued.challengeToken,
      code: reIssued.otpCode,
      ip: "10.1.0.1"
    });
    expect(reVerified.device.deviceId).not.toBe(done.device.deviceId);
    expect(reVerified.device.status).toBe("trusted");
    const stillRevoked = await svc.checkLoginDevice({ userId: "bob", deviceCredential: done.deviceCredential });
    expect(stillRevoked.status).toBe("revoked");
  });

  it("preserves existing TOTP MFA and works over remote PDS SECURITY_RPC", async () => {
    const { svc } = makeSvc();
    const s = await svc.createSession({ userId: "mfa-user", ip: "10.2.0.1", userAgent: UA_A });
    const actor = { userId: "mfa-user", sessionId: s.sessionId, tokenIssuedAt: Math.floor(Date.now() / 1000), ip: "10.2.0.1", userAgent: UA_A };
    const enrolled = await svc.mfaEnroll(actor);
    const step = Math.floor(Date.now() / 30_000);
    await svc.mfaConfirm(actor, totpAt(enrolled.secret, step - 1));
    await svc.mfaVerify(actor, totpAt(enrolled.secret, step));

    // Remote PDS RPC
    const pdsApp = createPdsApp({
      store: new MemoryPolicyStore([]),
      cache: new MemoryDecisionCache(30),
      audit: new AuditLogger(new MemoryAuditStore(), "best-effort"),
      risk: new RiskAssessor(),
      security: svc,
      serviceKeys: ["svc-key-0123456789abcdefghijklmnopqrstuvwxyz"],
      adminKeys: [{ id: "adm", role: "admin", key: "adm-key-0123456789abcdefghijklmnopqrstuvwxyz" }]
    });
    const server = pdsApp.listen(0);
    const port = (server.address() as AddressInfo).port;
    try {
      const remote = createPdsSecurityClient({
        policyServiceUrl: `http://127.0.0.1:${port}`,
        serviceApiKey: "svc-key-0123456789abcdefghijklmnopqrstuvwxyz"
      });
      expect((await remote.checkLoginDevice({ userId: "rpc-user" })).status).toBe("unknown");
      const chal = await remote.issueDeviceOtpChallenge({ userId: "rpc-user", ip: "10.3.0.1", userAgent: UA_A, location: "Mumbai, IN" });
      const verified = await remote.verifyDeviceOtpChallenge(chal.challengeId, {
        challengeToken: chal.challengeToken,
        code: chal.otpCode,
        ip: "10.3.0.1",
        userAgent: UA_A,
        location: "Mumbai, IN"
      });
      expect(verified.device.status).toBe("trusted");
      expect(verified.device.lastLocation).toBe("Mumbai, IN");
      expect((await remote.checkLoginDevice({ userId: "rpc-user", deviceCredential: verified.deviceCredential })).status).toBe("trusted");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  const redisUrl = process.env.REDIS_TEST_URL || "redis://127.0.0.1:6379/15";
  const prefix = `ztf:dotp-test:${Date.now()}:`;
  let redisStore: RedisSecurityStore | undefined;

  afterAll(async () => {
    await redisStore?.close();
  });

  it("enforces atomic OTP consumption and absence of plaintext OTP in real Redis (when available)", async () => {
    const canConnect = await new Promise<boolean>((resolve) => {
      const sock = createServer();
      sock.close();
      const s = new RedisSecurityStore(redisUrl, prefix);
      s.ready(800).then(() => { redisStore = s; resolve(true); }).catch(async () => { await s.close(); resolve(false); });
    });
    if (!canConnect || !redisStore) return;

    const { svc } = makeSvc({ store: redisStore, deviceOtpResendCooldownSeconds: 1 });
    const chal = await svc.issueDeviceOtpChallenge({ userId: "redis-user", ip: "10.4.0.1", userAgent: UA_A, location: "Pune, IN" });
    const raw = (await redisStore.get(`dotp:${chal.challengeId}`))!;
    expect(raw).not.toContain(`"${chal.otpCode}"`);
    expect(raw).not.toContain(CHALLENGE_KEY);

    const race = await Promise.allSettled([
      svc.verifyDeviceOtpChallenge(chal.challengeId, { challengeToken: chal.challengeToken, code: chal.otpCode, ip: "10.4.0.1", userAgent: UA_A }),
      svc.verifyDeviceOtpChallenge(chal.challengeId, { challengeToken: chal.challengeToken, code: chal.otpCode, ip: "10.4.0.1", userAgent: UA_A })
    ]);
    expect(race.filter((r) => r.status === "fulfilled").length).toBe(1);
    const dev = (race.find((r) => r.status === "fulfilled") as PromiseFulfilledResult<any>).value.device;
    // Clean up only keys created by this test prefix.
    await redisStore.del(
      `dotp:${chal.challengeId}`,
      `d:${dev.deviceId}`, `d:${dev.deviceId}:status`, `d:${dev.deviceId}:seen`, `d:${dev.deviceId}:login`,
      `ud:redis-user`, `us:redis-user`, `ufirst:redis-user`, "devices", "users"
    );
  });

  it("handles concurrent resend/verify, simultaneous challenges, wrong-user swap, cancel cleanup, and Redis outage fail-closed", async () => {
    let t = Date.parse("2026-06-02T09:00:00Z");
    const { store, svc } = makeSvc({ now: () => t, deviceOtpResendCooldownSeconds: 10 });

    // Multiple simultaneous login challenges remain independent.
    const c1 = await svc.issueDeviceOtpChallenge({ userId: "multi-user", ip: "10.5.0.1", userAgent: UA_A });
    const c2 = await svc.issueDeviceOtpChallenge({ userId: "multi-user", ip: "10.5.0.2", userAgent: UA_B });
    // Swapping c1's token against c2's challengeId fails without burning c2.
    await expect(svc.verifyDeviceOtpChallenge(c2.challengeId, {
      challengeToken: c1.challengeToken,
      code: c2.otpCode,
      ip: "10.5.0.99"
    })).rejects.toMatchObject({ status: 403 });

    // Cancel removes orphan challenge completely (used when SMTP delivery fails).
    await svc.cancelDeviceOtpChallenge(c1.challengeId, { challengeToken: c1.challengeToken });
    expect(await store.get(`dotp:${c1.challengeId}`)).toBeUndefined();
    expect(await store.get(`dotp:${c1.challengeId}:rcool`)).toBeUndefined();

    // Concurrent resend + verify with old OTP after cooldown: never allows old OTP if resend already rotated it.
    t += 10_000;
    const oldCode = c2.otpCode;
    const race = await Promise.allSettled([
      svc.resendDeviceOtpChallenge(c2.challengeId, { challengeToken: c2.challengeToken, ip: "10.5.0.2" }),
      svc.verifyDeviceOtpChallenge(c2.challengeId, { challengeToken: c2.challengeToken, code: oldCode, ip: "10.5.0.2" })
    ]);
    // Either verify won (and resend rejected) or resend won (and verify rejected or consumed before rotation).
    const fulfilledResend = race[0].status === "fulfilled";
    const fulfilledVerify = race[1].status === "fulfilled";
    expect(!(fulfilledResend && fulfilledVerify)).toBe(true);
    if (fulfilledResend) {
      const latest = (race[0] as PromiseFulfilledResult<any>).value.otpCode;
      const done = await svc.verifyDeviceOtpChallenge(c2.challengeId, { challengeToken: c2.challengeToken, code: latest, ip: "10.5.0.2" });
      expect(done.device.status).toBe("trusted");
    }

    // Store outage fails closed (no silent bypass, no trusted device or session created).
    const downStore = new RedisSecurityStore("redis://127.0.0.1:1/0", "ztf:down:");
    try {
      const { svc: downSvc } = makeSvc({ store: downStore });
      await expect(downSvc.issueDeviceOtpChallenge({ userId: "outage-user", ip: "10.5.0.3" })).rejects.toThrow();
      await expect(downSvc.verifyDeviceOtpChallenge(c2.challengeId, {
        challengeToken: c2.challengeToken,
        code: "123456",
        ip: "10.5.0.3"
      })).rejects.toThrow();
    } finally {
      await downStore.close();
    }
  });
});
