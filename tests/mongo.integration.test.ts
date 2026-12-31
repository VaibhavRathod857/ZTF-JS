/**
 * Runs only when MONGODB_TEST_URI is set, e.g.
 *   docker run -d -p 27017:27017 mongo:7 && MONGODB_TEST_URI=mongodb://localhost:27017/ztf_test npx vitest run tests/mongo
 * NOT executed in the original build sandbox (no MongoDB available there).
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { AuditEvent } from "@ztfjs/sdk";
import { AuditLogger, MongoAuditStore, normalizeAuditQuery } from "@ztfjs/policy-service";

const uri = process.env.MONGODB_TEST_URI;
const ev = (o: Partial<AuditEvent>): AuditEvent => ({
  requestId: "req-" + Math.random().toString(16).slice(2, 12), timestamp: new Date().toISOString(), eventType: "decision",
  principalId: "u1", resource: "orders", action: "read", decision: "ALLOW", policyId: "p1", reasonCode: "ALLOW_POLICY_MATCH",
  riskLevel: "low", riskScore: 0, cached: false, ...o
});

describe.skipIf(!uri)("MongoAuditStore (real MongoDB)", () => {
  let store: MongoAuditStore;
  const tag = "mongo-test-" + Date.now();
  beforeAll(async () => { store = await MongoAuditStore.connect(uri!); });
  afterAll(async () => { await store.close(); });

  it("persists and queries events with filters, search and pagination", async () => {
    const logger = new AuditLogger(store, "required");
    await logger.record(ev({ principalId: tag, decision: "ALLOW" }));
    await logger.record(ev({ principalId: tag, decision: "DENY", resource: "invoices", reasonCode: "DENY_NO_MATCHING_POLICY", riskLevel: "high" }));
    await logger.record(ev({ principalId: tag, decision: "DENY", cached: true }));
    const all = await store.query(normalizeAuditQuery({ principalId: tag }));
    expect(all.total).toBe(3);
    expect(all.items[0]!.timestamp >= all.items[2]!.timestamp).toBe(true);
    expect((await store.query(normalizeAuditQuery({ principalId: tag, decision: "DENY" }))).total).toBe(2);
    expect((await store.query(normalizeAuditQuery({ principalId: tag, q: "invoices" }))).total).toBe(1);
    expect((await store.query(normalizeAuditQuery({ principalId: tag, pageSize: "1", page: "3" }))).items).toHaveLength(1);
    const stats = await store.stats(60_000);
    expect(stats.total).toBeGreaterThanOrEqual(3);
    expect(await store.ping()).toBe(true);
  });
  it("treats regex metacharacters in search text literally", async () => {
    expect((await store.query(normalizeAuditQuery({ q: ".*" }))).items.every((e) => JSON.stringify(e).includes(".*"))).toBe(true);
  });
  it("persists security events and the critical risk level", async () => {
    await store.write(ev({ eventType: "security", principalId: tag + "-s", riskLevel: "critical", reasonCode: "CSRF_REJECTED", decision: null }));
    expect((await store.query(normalizeAuditQuery({ eventType: "security", principalId: tag + "-s", riskLevel: "critical" }))).total).toBe(1);
  });
  it("rejects operator-injection before it reaches the database", () => {
    expect(() => normalizeAuditQuery({ principalId: { $ne: "x" } })).toThrow();
  });
  it("required mode fails the write when the connection is closed", async () => {
    const s2 = await MongoAuditStore.connect(uri!);
    const l2 = new AuditLogger(s2, "required");
    await s2.close();
    await expect(l2.record(ev({}))).rejects.toMatchObject({ code: "ZTF_AUDIT_UNAVAILABLE" });
  });
  it("filters by minRiskLevel and eventTypes, preserves riskReasons/roles, and reads historical docs", async () => {
    const scope = tag + "-phaseb";
    await store.write(ev({ principalId: scope, eventType: "decision", riskLevel: "low", riskScore: 0, riskReasons: ["no risk rules triggered"], roles: ["customer"] }));
    await store.write(ev({ principalId: scope, eventType: "decision", riskLevel: "medium", riskScore: 40, riskReasons: ["3 recent denials >= medium threshold 3"], roles: ["employee"] }));
    await store.write(ev({ principalId: scope, eventType: "decision", riskLevel: "critical", riskScore: 95, riskReasons: ["anomaly"], roles: ["admin"] }));
    await store.write(ev({ principalId: scope, eventType: "security", riskLevel: null, riskScore: null, decision: null, reasonCode: "CSRF_REJECTED" }));
    await store.write(ev({ principalId: scope, eventType: "auth_failure", riskLevel: null, riskScore: null, decision: null, reasonCode: "AUTHENTICATION_FAILED" }));

    const medPlus = await store.query(normalizeAuditQuery({ principalId: scope, eventType: "decision", minRiskLevel: "medium" }));
    expect(medPlus.total).toBe(2);
    expect(medPlus.items.map((e) => e.riskLevel).sort()).toEqual(["critical", "medium"]);
    expect(medPlus.items.find((e) => e.riskLevel === "medium")?.riskReasons).toEqual(["3 recent denials >= medium threshold 3"]);
    expect(medPlus.items.find((e) => e.riskLevel === "medium")?.roles).toEqual(["employee"]);

    const secAndAuth = await store.query(normalizeAuditQuery({ principalId: scope, eventTypes: "security,auth_failure" }));
    expect(secAndAuth.total).toBe(2);

    const emptyRisk = await store.query(normalizeAuditQuery({ principalId: scope, riskLevel: "low", minRiskLevel: "high" }));
    expect(emptyRisk.total).toBe(0);
    const emptyTypes = await store.query(normalizeAuditQuery({ principalId: scope, eventType: "decision", eventTypes: "security" }));
    expect(emptyTypes.total).toBe(0);

    expect(() => normalizeAuditQuery({ minRiskLevel: { $gte: "medium" } })).toThrow();
    expect(() => normalizeAuditQuery({ eventTypes: ["security"] })).toThrow();
    expect(() => normalizeAuditQuery({ eventTypes: "security,$where" })).toThrow();

    // Historical document without riskReasons / roles fields remains readable with null defaults.
    const legacyId = "legacy-" + Date.now();
    await (store as any).conn.db.collection("ztf_audit_events").insertOne({
      requestId: legacyId, timestamp: new Date(), eventType: "decision", principalId: scope + "-legacy",
      resource: "orders", action: "read", decision: "ALLOW", policyId: "p1", reasonCode: "ALLOW_POLICY_MATCH",
      riskLevel: "low", riskScore: 0, cached: false, sourceIp: null, detail: null
    });
    const legacy = await store.query(normalizeAuditQuery({ principalId: scope + "-legacy" }));
    expect(legacy.total).toBe(1);
    expect(legacy.items[0]!.requestId).toBe(legacyId);
    expect(legacy.items[0]!.riskReasons).toBeNull();
    expect(legacy.items[0]!.roles).toBeNull();
  });
});
