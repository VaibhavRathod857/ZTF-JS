import { afterEach, beforeEach, describe, expect, it } from "vitest";
import request from "supertest";
import * as mw from "@ztfjs/express-mw";
import { ADMIN_KEY, AUDITOR_KEY, SERVICE_KEY, buildApp, pol, startPds, user } from "./helpers.js";
import type { Pds } from "./helpers.js";

let pds: Pds;
const decide = (body: any, key = SERVICE_KEY) =>
  fetch(`${pds.url}/v1/decide`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${key}` }, body: JSON.stringify(body) });
const admin = (path: string, init: any = {}, key = ADMIN_KEY) =>
  fetch(`${pds.url}${path}`, { ...init, headers: { authorization: `Bearer ${key}`, "content-type": "application/json", ...(init.headers ?? {}) } });
const good = { requestId: "req-00000001", principal: { id: "u", roles: ["customer"] }, resource: "orders", action: "read" };

beforeEach(async () => { pds = await startPds({ policies: [pol({ id: "orders-read", conditions: { roles: ["customer"] } })] }); });
afterEach(async () => { await pds.close(); });

describe("authentication boundaries", () => {
  it("/v1/decide requires the service key; admin keys do not work there", async () => {
    expect((await fetch(`${pds.url}/v1/decide`, { method: "POST" })).status).toBe(401);
    expect((await decide(good, "nope")).status).toBe(401);
    expect((await decide(good, ADMIN_KEY)).status).toBe(401);
    expect((await decide(good)).status).toBe(200);
  });
  it("/admin requires admin credentials; the service key does not work there", async () => {
    expect((await fetch(`${pds.url}/admin/policies`)).status).toBe(401);
    expect((await admin("/admin/policies", {}, SERVICE_KEY)).status).toBe(401);
    expect((await admin("/admin/policies")).status).toBe(200);
  });
  it("auditor role is read-only: can read policies/audit/stats, cannot change anything", async () => {
    for (const p of ["/admin/status", "/admin/policies", "/admin/audit", "/admin/stats"]) {
      expect((await admin(p, {}, AUDITOR_KEY)).status, p).toBe(200);
    }
    const mutations: [string, any][] = [
      ["/admin/policies", { method: "POST", body: JSON.stringify(pol({ id: "x" })) }],
      ["/admin/policies/orders-read", { method: "PUT", body: JSON.stringify(pol({ id: "orders-read" })) }],
      ["/admin/policies/orders-read/enabled", { method: "PATCH", body: JSON.stringify({ enabled: false }) }],
      ["/admin/policies/orders-read", { method: "DELETE" }],
      ["/admin/policies/validate", { method: "POST", body: "{}" }]
    ];
    for (const [p, init] of mutations) expect((await admin(p, init, AUDITOR_KEY)).status, p).toBe(403);
    expect(pds.store.list()).toHaveLength(1);
  });
  it("throttles repeated BAD credentials (429) but never locks out a VALID key", async () => {
    let last = 0;
    for (let i = 0; i < 25; i++) last = (await decide(good, `bad-key-${i}`)).status;
    expect(last).toBe(429);
    expect((await decide(good, "another-bad-key")).status).toBe(429);
    // the legitimate PEP / admin from the same IP keep working: an attacker cannot lock them out
    expect((await decide(good)).status).toBe(200);
    expect((await admin("/admin/status")).status).toBe(200);
  });
  it("spoofed X-Forwarded-For cannot lock out a victim's valid key, even with trust proxy on", async () => {
    await pds.close();
    pds = await startPds({ trustProxy: true, policies: [pol({ id: "orders-read", conditions: { roles: ["customer"] } })] });
    for (let i = 0; i < 25; i++) {
      await fetch(`${pds.url}/v1/decide`, { method: "POST", headers: { authorization: `Bearer bad-${i}`, "x-forwarded-for": "10.9.9.9" } });
    }
    const victim = await fetch(`${pds.url}/v1/decide`, {
      method: "POST", body: JSON.stringify(good),
      headers: { "content-type": "application/json", authorization: `Bearer ${SERVICE_KEY}`, "x-forwarded-for": "10.9.9.9" }
    });
    expect(victim.status).toBe(200);
  });
  it("bounds limiter memory without resetting counters wholesale", async () => {
    await pds.close();
    pds = await startPds({ trustProxy: true });
    // 30 distinct spoofed IPs only exercise the code path; the invariant is that nothing throws
    for (let i = 0; i < 30; i++) await fetch(`${pds.url}/admin/status`, { headers: { authorization: "Bearer nope", "x-forwarded-for": `10.1.1.${i}` } });
    expect((await admin("/admin/status")).status).toBe(200);
  });
  it("health endpoints are public and leak nothing sensitive", async () => {
    expect((await fetch(`${pds.url}/healthz`)).status).toBe(200);
    const r = await (await fetch(`${pds.url}/readyz`)).text();
    expect(r).not.toContain(SERVICE_KEY);
  });
});

describe("input validation", () => {
  it("rejects malformed decision requests with 400, never a decision", async () => {
    for (const bad of [{}, { ...good, resource: "*" }, { ...good, principal: { id: "u", roles: "admin" } }, { ...good, requestId: "x" }]) {
      expect((await decide(bad)).status).toBe(400);
    }
    const res = await fetch(`${pds.url}/v1/decide`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${SERVICE_KEY}` }, body: "{bad json" });
    expect(res.status).toBe(400);
    const big = await decide({ ...good, clientMetadata: { a: "x".repeat(200_000) } });
    expect(big.status).toBe(413);
  });
  it("unknown routes 404 and errors do not leak stack traces", async () => {
    const r = await fetch(`${pds.url}/nope`);
    expect(r.status).toBe(404);
    expect(await r.text()).not.toMatch(/at .*\(.*:\d+:\d+\)/);
  });
});

describe("policy administration", () => {
  it("validate / create / update / disable / delete, with audit of each change", async () => {
    const bad = await (await admin("/admin/policies/validate", { method: "POST", body: JSON.stringify({ id: "x", effect: "MAYBE" }) })).json();
    expect(bad.valid).toBe(false);
    expect((await admin("/admin/policies", { method: "POST", body: JSON.stringify({ id: "x", effect: "MAYBE" }) })).status).toBe(400);

    const v0 = pds.store.version();
    const created = await admin("/admin/policies", { method: "POST", body: JSON.stringify(pol({ id: "inv", resource: "invoices", conditions: { roles: ["admin"] } })) });
    expect(created.status).toBe(201);
    expect((await admin("/admin/policies", { method: "POST", body: JSON.stringify(pol({ id: "inv" })) })).status).toBe(409);
    expect(pds.store.version()).not.toBe(v0);

    expect((await admin("/admin/policies/inv", { method: "PUT", body: JSON.stringify(pol({ id: "inv", resource: "invoices", actions: ["read", "write"] })) })).status).toBe(200);
    expect((await admin("/admin/policies/inv/enabled", { method: "PATCH", body: JSON.stringify({ enabled: "no" }) })).status).toBe(400);
    expect((await admin("/admin/policies/inv/enabled", { method: "PATCH", body: JSON.stringify({ enabled: false }) })).status).toBe(200);
    expect((await admin("/admin/policies/inv", { method: "DELETE" })).status).toBe(200);
    expect((await admin("/admin/policies/inv", { method: "DELETE" })).status).toBe(404);

    const changes = pds.auditStore.events.filter((e) => e.eventType === "policy_change");
    expect(changes.map((c) => c.detail)).toEqual(["create inv", "update inv", "disable inv", "delete inv"]);
    expect(changes[0]!.principalId).toBe("admin:root");
    expect(JSON.stringify(changes)).not.toContain(ADMIN_KEY);
  });
});

describe("audit API", () => {
  beforeEach(async () => {
    const app = buildApp(mw, { policyServiceUrl: pds.url, serviceApiKey: SERVICE_KEY });
    await request(app).get("/orders").set("x-test-user", user("c1", ["customer"]));
    await request(app).get("/orders").set("x-test-user", user("g1", ["guest"]));
    await request(app).get("/invoices").set("x-test-user", user("g1", ["guest"]));
  });
  it("filters, searches and paginates", async () => {
    const q = async (qs: string) => (await (await admin(`/admin/audit?${qs}`)).json());
    expect((await q("decision=DENY")).total).toBe(2);
    expect((await q("principalId=c1")).items[0].decision).toBe("ALLOW");
    expect((await q("q=invoices")).total).toBe(1);
    const page = await q("pageSize=1&page=2");
    expect(page.items).toHaveLength(1);
    expect(page.total).toBe(3);
  });
  it("rejects operator-injection and malformed query params", async () => {
    for (const qs of ["principalId[$ne]=x", "decision[$gt]=", "decision=MAYBE", "pageSize=100000", "page=-1", "from=notadate"]) {
      expect((await admin(`/admin/audit?${qs}`)).status, qs).toBe(400);
    }
  });
  it("stats aggregate real events", async () => {
    const s = await (await admin("/admin/stats?windowMinutes=5")).json();
    expect(s).toMatchObject({ total: 3, allow: 1, deny: 2 });
    expect(s.topDeniedPrincipals[0]).toEqual({ principalId: "g1", count: 2 });
  });
  it("supports minRiskLevel and eventTypes filtering and persists riskReasons/roles", async () => {
    const all = await (await admin("/admin/audit?eventType=decision")).json();
    expect(all.items[0].riskReasons).toBeTruthy();
    expect(Array.isArray(all.items[0].roles)).toBe(true);
    expect(JSON.stringify(all.items)).not.toContain(SERVICE_KEY);

    const low = await (await admin("/admin/audit?eventType=decision&minRiskLevel=medium")).json();
    expect(low.total).toBe(0);
    await pds.auditStore.write({
      requestId: "req-phaseb-med-1", timestamp: new Date().toISOString(), eventType: "decision",
      principalId: "m1", resource: "orders", action: "read", decision: "DENY", policyId: null,
      reasonCode: "DENY_NO_MATCHING_POLICY", riskLevel: "medium", riskScore: 40, cached: false,
      sourceIp: "127.0.0.1", detail: null, riskReasons: ["3 recent denials >= medium threshold 3"], roles: ["guest"]
    });
    await pds.auditStore.write({
      requestId: "req-phaseb-sec-1", timestamp: new Date().toISOString(), eventType: "security",
      principalId: "m1", resource: null, action: null, decision: null, policyId: null,
      reasonCode: "CSRF_REJECTED", riskLevel: null, riskScore: null, cached: false, sourceIp: "127.0.0.1", detail: "missing-token"
    });
    const med = await (await admin("/admin/audit?eventType=decision&minRiskLevel=medium")).json();
    expect(med.total).toBe(1);
    expect(med.items[0].riskReasons).toEqual(["3 recent denials >= medium threshold 3"]);
    const multi = await (await admin("/admin/audit?eventTypes=security,auth_failure")).json();
    expect(multi.total).toBe(1);
    expect(multi.items[0].eventType).toBe("security");
    expect((await admin("/admin/audit?minRiskLevel=bogus")).status).toBe(400);
    expect((await admin("/admin/audit?eventTypes=security,invalid")).status).toBe(400);
    expect((await admin("/admin/audit?minRiskLevel[$ne]=low")).status).toBe(400);
  });
});

describe("audit store failure modes", () => {
  it("best-effort: decisions continue, events are buffered, then flushed on recovery", async () => {
    pds.auditStore.failWrites = true;
    expect((await decide(good)).status).toBe(200);
    expect(pds.audit.buffered()).toBe(1);
    pds.auditStore.failWrites = false;
    expect((await decide({ ...good, requestId: "req-00000002" })).status).toBe(200);
    await pds.audit.flush();
    expect(pds.audit.buffered()).toBe(0);
    expect(pds.auditStore.events).toHaveLength(2);
  });
  it("required: no decision when the audit store is down (503), and /readyz reports not ready", async () => {
    await pds.close();
    pds = await startPds({ policies: [pol({ id: "orders-read", conditions: { roles: ["customer"] } })], auditMode: "required" });
    pds.auditStore.failWrites = true;
    expect((await decide(good)).status).toBe(503);
    expect((await fetch(`${pds.url}/readyz`)).status).toBe(503);
    const app = buildApp(mw, { policyServiceUrl: pds.url, serviceApiKey: SERVICE_KEY });
    await request(app).get("/orders").set("x-test-user", user("c1", ["customer"])).expect(503);
    pds.auditStore.failWrites = false;
    await request(app).get("/orders").set("x-test-user", user("c1", ["customer"])).expect(200);
  });
});

describe("auth-failure events", () => {
  it("rejects control characters instead of storing them (terminal-escape injection)", async () => {
    const r = await fetch(`${pds.url}/v1/events`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${SERVICE_KEY}` },
      body: JSON.stringify({ type: "auth_failure", requestId: "req-00000009", principalId: "\u001b[2J\u001b[31mFAKE\nline2", sourceIp: "1.2.3.4\r\nX" }) });
    expect(r.status).toBe(202);
    const ev = pds.auditStore.events.find((e) => e.eventType === "auth_failure")!;
    expect(ev.principalId).toBeNull();
    expect(ev.sourceIp).toBeNull();
  });
});

describe("audit query normalization", () => {
  it("refuses object-valued filters (what an extended query parser would produce)", async () => {
    const { normalizeAuditQuery } = await import("@ztfjs/policy-service");
    expect(() => normalizeAuditQuery({ principalId: { $ne: "x" } })).toThrow();
    expect(() => normalizeAuditQuery({ decision: ["ALLOW", "DENY"] })).toThrow();
    expect(() => normalizeAuditQuery({ $where: "1" })).toThrow(/unknown query parameter/);
    expect(() => normalizeAuditQuery({ minRiskLevel: { $gte: "medium" } })).toThrow();
    expect(() => normalizeAuditQuery({ eventTypes: ["security"] })).toThrow();
    expect(() => normalizeAuditQuery({ eventTypes: "security, " })).toThrow();
  });
  it("normalizes and deduplicates minRiskLevel and eventTypes", async () => {
    const { normalizeAuditQuery } = await import("@ztfjs/policy-service");
    const q = normalizeAuditQuery({ minRiskLevel: "medium", eventTypes: "security, auth_failure,security" });
    expect(q.minRiskLevel).toBe("medium");
    expect(q.eventTypes).toEqual(["security", "auth_failure"]);
  });
});

describe("risk feedback loop", () => {
  it("repeated denials raise risk and a risk-conditioned DENY policy then blocks an otherwise-allowed user", async () => {
    await pds.store.create(pol({ id: "block-high-risk", effect: "DENY", resource: "*", actions: ["*"], conditions: { minRiskLevel: "medium" } }));
    const app = buildApp(mw, { policyServiceUrl: pds.url, serviceApiKey: SERVICE_KEY, reportAuthFailures: true });
    const h = user("c9", ["customer"]);
    await request(app).get("/orders").set("x-test-user", h).expect(200);
    for (let i = 0; i < 12; i++) await request(app).get(`/invoices`).set("x-test-user", h).expect(403);
    const res = await request(app).get("/orders").set("x-test-user", h);
    expect(res.status).toBe(403);
    const last = pds.auditStore.events.filter((e) => e.eventType === "decision").at(-1)!;
    // 12 denials >= the "high" denial threshold (10) adds 40 points => "medium" overall (high needs 60).
    expect(last.riskLevel).toBe("medium");
  });
  it("forwards authentication failures from the PEP and audits them", async () => {
    const app = buildApp(mw, { policyServiceUrl: pds.url, serviceApiKey: SERVICE_KEY, reportAuthFailures: true });
    await request(app).get("/orders").set("authorization", "Bearer garbage").expect(401);
    await new Promise((r) => setTimeout(r, 100));
    expect(pds.auditStore.events.some((e) => e.eventType === "auth_failure")).toBe(true);
  });
});
