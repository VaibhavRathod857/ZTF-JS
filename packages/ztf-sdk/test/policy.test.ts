import { describe, expect, it } from "vitest";
import { parsePolicyDocument, validatePolicies, validatePolicy, resolveRequestId } from "@ztfjs/sdk";

const base = { id: "orders-read", name: "Read orders", enabled: true, effect: "ALLOW", resource: "orders", actions: ["read"] };

describe("policy schema validation", () => {
  it("accepts a valid policy and returns a normalized copy", () => {
    const r = validatePolicy({ ...base, conditions: { roles: ["customer", "admin"] } });
    expect(r.valid).toBe(true);
    expect(r.value?.conditions?.roles).toEqual(["customer", "admin"]);
  });
  it("rejects unknown top-level and condition keys (typos must not silently widen access)", () => {
    expect(validatePolicy({ ...base, role: "admin" }).errors).toContain("role: unknown field");
    expect(validatePolicy({ ...base, conditions: { role: ["admin"] } }).errors.join()).toContain("unknown condition");
  });
  it.each([
    ["bad effect", { effect: "PERMIT" }],
    ["empty actions", { actions: [] }],
    ["non-boolean enabled", { enabled: "yes" }],
    ["bad id", { id: "../etc/passwd" }],
    ["non-integer priority", { priority: 1.5 }],
    ["bad risk level", { conditions: { maxRiskLevel: "extreme" } }],
    ["min above max", { conditions: { minRiskLevel: "high", maxRiskLevel: "low" } }],
    ["empty roles", { conditions: { roles: [] } }],
    ["object attribute value", { conditions: { attributes: { dept: { $ne: 1 } } } }]
  ])("rejects %s", (_n, patch) => {
    expect(validatePolicy({ ...base, ...patch }).valid).toBe(false);
  });
  it("never treats code-like strings as anything but data", () => {
    const r = validatePolicy({ ...base, conditions: { attributes: { dept: "process.exit(1)" } } });
    expect(r.valid).toBe(true); // it's just a string compared by equality
  });
  it("rejects __proto__ attribute keys", () => {
    const evil = JSON.parse('{"__proto__": "x"}');
    expect(validatePolicy({ ...base, conditions: { attributes: evil } }).valid).toBe(false);
  });
  it("detects duplicate ids and accepts both document shapes", () => {
    expect(validatePolicies([base, base]).errors.join()).toContain("duplicate id");
    expect(parsePolicyDocument({ policies: [base] }).valid).toBe(true);
    expect(parsePolicyDocument([base]).valid).toBe(true);
    expect(parsePolicyDocument({ nope: 1 }).valid).toBe(false);
  });
});

describe("request ids", () => {
  it("keeps well-formed inbound ids and replaces malicious ones", () => {
    expect(resolveRequestId("abc-12345678")).toBe("abc-12345678");
    expect(resolveRequestId("x\nINJECT")).not.toContain("INJECT");
    expect(resolveRequestId(undefined)).toMatch(/^[0-9a-f-]{36}$/);
  });
});
