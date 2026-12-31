import { describe, expect, it } from "vitest";
import type { Policy } from "@ztfjs/sdk";
import {
  ContextCollector, MemoryPolicyStore, PolicyEngine, RiskAssessor, buildCacheKey
} from "@ztfjs/policy-service";

const collector = new ContextCollector();
const engine = new PolicyEngine();
const low = { score: 0, level: "low" as const, reasons: [] };

const ctxOf = (over: any = {}) => collector.collect({
  requestId: "req-00000001",
  principal: { id: "u1", roles: ["customer"], attributes: { dept: "sales" } },
  resource: "orders", action: "read", ...over
});
const P = (o: Partial<Policy>): Policy => ({
  id: "p", name: "p", enabled: true, effect: "ALLOW", resource: "orders", actions: ["read"], ...o
});

describe("PolicyEngine", () => {
  it("default-denies when nothing matches", () => {
    const r = engine.evaluate([], ctxOf(), low);
    expect(r).toMatchObject({ decision: "DENY", reasonCode: "DENY_NO_MATCHING_POLICY", policyId: null });
  });
  it("RBAC allow / role mismatch deny", () => {
    const pol = [P({ conditions: { roles: ["admin"] } })];
    expect(engine.evaluate(pol, ctxOf(), low).decision).toBe("DENY");
    expect(engine.evaluate(pol, ctxOf({ principal: { id: "a", roles: ["admin"] } }), low).decision).toBe("ALLOW");
  });
  it("ignores disabled policies", () => {
    expect(engine.evaluate([P({ enabled: false })], ctxOf(), low).decision).toBe("DENY");
  });
  it("matches wildcard resource/action but not other resources", () => {
    expect(engine.evaluate([P({ resource: "*", actions: ["*"] })], ctxOf({ resource: "x", action: "y" }), low).decision).toBe("ALLOW");
    expect(engine.evaluate([P({})], ctxOf({ resource: "invoices" }), low).decision).toBe("DENY");
  });
  it("explicit DENY beats ALLOW even with lower priority", () => {
    const r = engine.evaluate([P({ id: "a", priority: 100 }), P({ id: "d", effect: "DENY", priority: 0 })], ctxOf(), low);
    expect(r).toMatchObject({ decision: "DENY", policyId: "d", reasonCode: "DENY_POLICY_MATCH" });
  });
  it("priority only picks the reported policy among equals", () => {
    const r = engine.evaluate([P({ id: "a", priority: 1 }), P({ id: "b", priority: 5 })], ctxOf(), low);
    expect(r.policyId).toBe("b");
    expect(r.matchedPolicyIds).toEqual(["b", "a"]);
  });
  it("ABAC: principal attributes, resource attributes and ownership", () => {
    const pol = [P({ conditions: { attributes: { dept: ["sales", "ops"] }, resourceAttributes: { tier: "gold" } } })];
    expect(engine.evaluate(pol, ctxOf({ resourceAttributes: { tier: "gold" } }), low).decision).toBe("ALLOW");
    expect(engine.evaluate(pol, ctxOf({ resourceAttributes: { tier: "silver" } }), low).decision).toBe("DENY");
    expect(engine.evaluate(pol, ctxOf(), low).decision).toBe("DENY"); // missing attribute never matches
    const own = [P({ conditions: { ownerOnly: true } })];
    expect(engine.evaluate(own, ctxOf({ resourceAttributes: { ownerId: "u1" } }), low).decision).toBe("ALLOW");
    expect(engine.evaluate(own, ctxOf({ resourceAttributes: { ownerId: "u2" } }), low).decision).toBe("DENY");
    expect(engine.evaluate(own, ctxOf(), low).decision).toBe("DENY");
  });
  it("DENY on an attribute still applies when the identity layer emits another type; ALLOW stays strict", () => {
    const pol = [
      P({ id: "admin", resource: "*", actions: ["*"], conditions: { roles: ["admin"] } }),
      P({ id: "susp", effect: "DENY", resource: "*", actions: ["*"], conditions: { attributes: { suspended: true, tier: 2 } } })
    ];
    const as = (attrs: any) => engine.evaluate(pol, ctxOf({ resource: "x", action: "y", principal: { id: "a", roles: ["admin"], attributes: attrs } }), low).decision;
    expect(as({ suspended: true, tier: 2 })).toBe("DENY");
    expect(as({ suspended: "true", tier: "2" })).toBe("DENY");     // lenient on DENY
    expect(as({ suspended: " TRUE ", tier: 2 })).toBe("DENY");
    expect(as({ suspended: "false", tier: 2 })).toBe("ALLOW");     // genuinely different value: not denied
    expect(as({ tier: 2 })).toBe("ALLOW");                           // a MISSING attribute cannot match (documented)
    const strictAllow = [P({ conditions: { attributes: { vip: true } } })];
    expect(engine.evaluate(strictAllow, ctxOf({ principal: { id: "u", roles: [], attributes: { vip: "true" } } }), low).decision).toBe("DENY"); // strict on ALLOW
    expect(engine.evaluate(strictAllow, ctxOf({ principal: { id: "u", roles: [], attributes: { vip: true } } }), low).decision).toBe("ALLOW");
  });
  it("risk conditions gate policies", () => {
    const pol = [P({ conditions: { maxRiskLevel: "medium" } }), P({ id: "block", effect: "DENY", conditions: { minRiskLevel: "high" } })];
    expect(engine.evaluate(pol, ctxOf(), low).decision).toBe("ALLOW");
    const high = { score: 90, level: "high" as const, reasons: [] };
    expect(engine.evaluate(pol, ctxOf(), high)).toMatchObject({ decision: "DENY", policyId: "block" });
  });
});

describe("ContextCollector", () => {
  it("rejects malformed input", () => {
    for (const bad of [null, [], {}, { requestId: "short" }, { ...ctxOf().trusted, requestId: "req-00000001", principal: { id: "", roles: [] } }]) {
      expect(() => collector.collect(bad)).toThrow();
    }
    expect(() => ctxOf({ resource: "*" })).toThrow();
    expect(() => ctxOf({ principal: { id: "u", roles: "admin" } })).toThrow();
    expect(() => ctxOf({ principal: { id: "u\n", roles: [] } })).toThrow();
    expect(() => ctxOf({ resourceAttributes: { a: { $gt: 1 } } })).toThrow();
  });
  it("keeps client metadata out of the trusted context", () => {
    const c = ctxOf({ clientMetadata: { role: "admin" }, signals: { userAgent: "x" } });
    expect(c.trusted.principal.roles).toEqual(["customer"]);
    expect(c.untrusted.clientMetadata).toEqual({ role: "admin" });
  });
});

describe("cache keys", () => {
  const k = (ctx: any, v = "v1", r = "low") => buildCacheKey(ctx, v, r);
  it("are deterministic and ignore request id / role order / attribute order", () => {
    const a = ctxOf({ requestId: "req-aaaaaaaa", principal: { id: "u", roles: ["a", "b"], attributes: { x: 1, y: 2 } } });
    const b = ctxOf({ requestId: "req-bbbbbbbb", principal: { id: "u", roles: ["b", "a"], attributes: { y: 2, x: 1 } } });
    expect(k(a)).toBe(k(b));
  });
  it("differ when any decision-relevant input differs", () => {
    const base = ctxOf();
    const keys = new Set([
      k(base), k(base, "v2"), k(base, "v1", "high"),
      k(ctxOf({ principal: { id: "u2", roles: ["customer"], attributes: { dept: "sales" } } })),
      k(ctxOf({ principal: { id: "u1", roles: ["admin"], attributes: { dept: "sales" } } })),
      k(ctxOf({ principal: { id: "u1", roles: ["customer"], attributes: { dept: "ops" } } })),
      k(ctxOf({ action: "write" })), k(ctxOf({ resource: "invoices" })),
      k(ctxOf({ resourceAttributes: { ownerId: "u1" } }))
    ]);
    expect(keys.size).toBe(9);
  });
});

describe("RiskAssessor", () => {
  it("is explainable and escalates on denials, probing, auth failures and rate", () => {
    let t = 1_000_000;
    const ra = new RiskAssessor({ requestRate: { medium: 5, high: 8 } }, () => t);
    const ctx = ctxOf();
    expect(ra.assess(ctx)).toMatchObject({ level: "low", reasons: ["no risk rules triggered"] });
    for (const res of ["a", "b", "c", "d", "e"]) ra.recordOutcome(ctxOf({ resource: res }), "DENY");
    const r = ra.assess(ctx);
    expect(r.level).toBe("medium");
    expect(r.reasons.join()).toMatch(/denials|probing/);
    ra.recordAuthFailure("1.2.3.4", "u1"); ra.recordAuthFailure("1.2.3.4", "u1"); ra.recordAuthFailure("1.2.3.4", "u1");
    expect(ra.assess(ctxOf({ signals: { sourceIp: "1.2.3.4" } })).level).toBe("high");
  });
  it("per-request cost stays bounded under a flood (no quadratic growth) and memory is capped", () => {
    const ra = new RiskAssessor();
    const ctx = ctxOf();
    const t = performance.now();
    for (let i = 0; i < 40_000; i++) ra.assess(ctx);
    expect(performance.now() - t).toBeLessThan(4000); // the old implementation took ~20s for this
    expect(ra.assess(ctx).reasons.join()).toMatch(/request rate/);
  });
  it("forgets events outside the window", () => {
    let t = 0;
    const ra = new RiskAssessor({ windowMs: 1000 }, () => t);
    for (let i = 0; i < 4; i++) ra.recordOutcome(ctxOf(), "DENY");
    expect(ra.assess(ctxOf()).score).toBeGreaterThan(0);
    t = 5000;
    expect(ra.assess(ctxOf()).score).toBe(0);
  });
});

describe("MemoryPolicyStore", () => {
  it("changes version on every mutation and rolls back on persist failure", async () => {
    class Flaky extends MemoryPolicyStore {
      fail = false;
      protected override async persist() { if (this.fail) throw new Error("disk full"); }
    }
    const s = new Flaky();
    const v0 = s.version();
    await s.create(P({ id: "a" }));
    const v1 = s.version();
    expect(v1).not.toBe(v0);
    await s.setEnabled("a", false);
    expect(s.version()).not.toBe(v1);
    s.fail = true;
    const before = s.version();
    await expect(s.create(P({ id: "b" }))).rejects.toThrow("disk full");
    expect(s.get("b")).toBeUndefined();
    expect(s.version()).toBe(before);
  });
  it("rejects duplicates, invalid policies and mismatched update ids", async () => {
    const s = new MemoryPolicyStore([P({ id: "a" })]);
    await expect(s.create(P({ id: "a" }))).rejects.toMatchObject({ status: 409 });
    await expect(s.create({ id: "x" })).rejects.toMatchObject({ code: "ZTF_INVALID_POLICY" });
    await expect(s.update("a", P({ id: "zzz" }))).rejects.toMatchObject({ code: "ZTF_INVALID_POLICY" });
    await expect(s.remove("nope")).rejects.toMatchObject({ status: 404 });
  });
});
