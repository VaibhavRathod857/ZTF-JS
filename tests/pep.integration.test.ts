import { afterEach, beforeEach, describe, expect, it } from "vitest";
import request from "supertest";
import express from "express";
import * as mw from "@ztfjs/express-mw";
import { SERVICE_KEY, buildApp, pol, startPds, user } from "./helpers.js";
import type { Pds } from "./helpers.js";

let pds: Pds;
const policies = [
  pol({ id: "orders-read", conditions: { roles: ["customer", "admin"] } }),
  pol({ id: "invoices-admin", resource: "invoices", conditions: { roles: ["admin"] } })
];
const appFor = (over: any = {}) => buildApp(mw, { policyServiceUrl: pds.url, serviceApiKey: SERVICE_KEY, ...over });

beforeEach(async () => { pds = await startPds({ policies }); });
afterEach(async () => { await pds.close(); });

describe("PEP + PDS end to end", () => {
  it("public routes are untouched", async () => {
    await request(appFor()).get("/public").expect(200);
  });
  it("401: unauthenticated request to a protected route", async () => {
    const res = await request(appFor()).get("/orders").expect(401);
    expect(res.body.error.code).toBe("ZTF_AUTHENTICATION_REQUIRED");
  });
  it("401: malformed identity (roles not an array of strings)", async () => {
    await request(appFor()).get("/orders").set("x-test-user", JSON.stringify({ id: "u", roles: "admin" })).expect(401);
    await request(appFor()).get("/orders").set("x-test-user", JSON.stringify({ roles: ["admin"] })).expect(401);
  });
  it("403: authenticated but unauthorized", async () => {
    const res = await request(appFor()).get("/orders").set("x-test-user", user("u1", ["guest"])).expect(403);
    expect(res.body.error).toMatchObject({ code: "ZTF_ACCESS_DENIED", reasonCode: "DENY_NO_MATCHING_POLICY" });
  });
  it("200: authorized, and a second endpoint reuses the same middleware", async () => {
    const app = appFor();
    await request(app).get("/orders").set("x-test-user", user("c1", ["customer"])).expect(200);
    await request(app).get("/invoices").set("x-test-user", user("c1", ["customer"])).expect(403);
    await request(app).get("/invoices").set("x-test-user", user("a1", ["admin"])).expect(200);
  });
  it("default-deny: unknown resource has no policy", async () => {
    const app = express();
    app.use((q: any, _r, n) => { q.user = { id: "a1", roles: ["admin"] }; n(); });
    app.use(mw.ztf({ policyServiceUrl: pds.url, serviceApiKey: SERVICE_KEY }));
    app.get("/secret", mw.requireZtfAccess({ resource: "secrets", action: "read" }), (_q, r) => r.send("x"));
    await request(app).get("/secret").expect(403);
  });
  it("a policy change changes the decision immediately (cache invalidated by version)", async () => {
    const app = appFor();
    const h = user("c1", ["customer"]);
    await request(app).get("/orders").set("x-test-user", h).expect(200);
    await request(app).get("/orders").set("x-test-user", h).expect(200); // now cached
    await pds.store.setEnabled("orders-read", false);
    await request(app).get("/orders").set("x-test-user", h).expect(403);
    await pds.store.setEnabled("orders-read", true);
    await request(app).get("/orders").set("x-test-user", h).expect(200);
  });
  it("explicit DENY overrides ALLOW", async () => {
    await pds.store.create(pol({ id: "ban", effect: "DENY", conditions: { attributes: { banned: true } } }));
    const app = appFor();
    await request(app).get("/orders").set("x-test-user", user("c1", ["customer"], { banned: true })).expect(403);
    await request(app).get("/orders").set("x-test-user", user("c2", ["customer"])).expect(200);
  });
  it("repeated eligible decisions hit the cache and are still audited", async () => {
    const app = appFor();
    for (let i = 0; i < 3; i++) await request(app).get("/orders").set("x-test-user", user("c1", ["customer"])).expect(200);
    const ev = pds.auditStore.events.filter((e) => e.eventType === "decision");
    expect(ev.map((e) => e.cached)).toEqual([false, true, true]);
    expect(pds.cache.hits).toBe(2);
  });
  it("cache never leaks one principal's decision to another", async () => {
    const app = appFor();
    await request(app).get("/orders").set("x-test-user", user("c1", ["customer"])).expect(200);
    await request(app).get("/orders").set("x-test-user", user("g1", ["guest"])).expect(403);
  });
  it("client cannot self-assert roles via headers/body/query", async () => {
    const app = appFor();
    await request(app).get("/orders?role=admin&roles=admin").set("x-roles", "admin").set("x-user-role", "admin").expect(401);
    await request(app).get("/orders").set("x-test-user", user("g", ["guest"])).set("x-roles", "admin").expect(403);
  });
  it("audit events record the decision without secrets", async () => {
    const app = appFor();
    await request(app).get("/orders").set("x-test-user", user("c1", ["customer"])).set("authorization", "Bearer SECRET-TOKEN-VALUE").expect(200);
    const e = pds.auditStore.events[0]!;
    expect(e).toMatchObject({ principalId: "c1", resource: "orders", action: "read", decision: "ALLOW", policyId: "orders-read", riskLevel: "low" });
    expect(JSON.stringify(pds.auditStore.events)).not.toContain("SECRET-TOKEN-VALUE");
    expect(JSON.stringify(pds.auditStore.events)).not.toContain(SERVICE_KEY);
  });
  it("propagates a well-formed inbound request id and replaces malformed ones", async () => {
    const app = appFor();
    const ok = await request(app).get("/orders").set("x-request-id", "trace-12345678").set("x-test-user", user("c1", ["customer"]));
    expect(ok.headers["x-request-id"]).toBe("trace-12345678");
    const bad = await request(app).get("/public").set("x-request-id", "a b;c");
    expect(bad.headers["x-request-id"]).not.toBe("a b;c");
  });
});

describe("fail-closed behavior", () => {
  it("503 when the PDS is down", async () => {
    const app = appFor();
    await pds.close();
    const res = await request(app).get("/orders").set("x-test-user", user("c1", ["customer"])).expect(503);
    expect(res.body.error.code).toBe("ZTF_DECISION_UNAVAILABLE");
    await request(app).get("/public").expect(200); // unprotected routes keep working
  });
  it("503 when the service key is rejected", async () => {
    const app = appFor({ serviceApiKey: "wrong-key-0123456789" });
    await request(app).get("/orders").set("x-test-user", user("c1", ["customer"])).expect(503);
  });
  it("503 when the PDS replies with garbage or an ALLOW for a different request", async () => {
    for (const reply of [{ decision: "ALLOW" }, "not json", { decision: "ALLOW", requestId: "other", reasonCode: "x", policyVersion: "v", risk: {} }]) {
      const fake = express();
      fake.post("/v1/decide", (_q, r) => { typeof reply === "string" ? r.send(reply) : r.json(reply); });
      const srv = await new Promise<any>((res) => { const s = fake.listen(0, "127.0.0.1", () => res(s)); });
      const app = buildApp(mw, { policyServiceUrl: `http://127.0.0.1:${srv.address().port}`, serviceApiKey: SERVICE_KEY });
      await request(app).get("/orders").set("x-test-user", user("c1", ["customer"])).expect(503);
      srv.close();
    }
  });
  it("503 on timeout", async () => {
    const slow = express();
    slow.post("/v1/decide", () => { /* never answers */ });
    const srv = await new Promise<any>((res) => { const s = slow.listen(0, "127.0.0.1", () => res(s)); });
    const app = buildApp(mw, { policyServiceUrl: `http://127.0.0.1:${srv.address().port}`, serviceApiKey: SERVICE_KEY, timeoutMs: 150 });
    await request(app).get("/orders").set("x-test-user", user("c1", ["customer"])).expect(503);
    srv.closeAllConnections(); srv.close();
  });
  it("503 within the timeout when the PDS sends headers then stalls mid-body", async () => {
    const http = await import("node:http");
    const srv = http.createServer((_q, r) => { r.writeHead(200, { "content-type": "application/json" }); r.write('{"decision":"AL'); });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
    const port = (srv.address() as any).port;
    const app = buildApp(mw, { policyServiceUrl: `http://127.0.0.1:${port}`, serviceApiKey: SERVICE_KEY, timeoutMs: 300 });
    const t = Date.now();
    await request(app).get("/orders").set("x-test-user", user("c1", ["customer"])).expect(503);
    expect(Date.now() - t).toBeLessThan(2500);
    srv.closeAllConnections(); srv.close();
  });
  it("a PDS 500 or non-ALLOW never lets the request through", async () => {
    const bad = express();
    bad.post("/v1/decide", (_q, r) => r.status(500).json({ decision: "ALLOW" }));
    const srv = await new Promise<any>((res) => { const s = bad.listen(0, "127.0.0.1", () => res(s)); });
    const app = buildApp(mw, { policyServiceUrl: `http://127.0.0.1:${srv.address().port}`, serviceApiKey: SERVICE_KEY });
    await request(app).get("/orders").set("x-test-user", user("c1", ["customer"])).expect(503);
    srv.close();
  });
  it("500 (blocked) when ztf() was not mounted before the guard", async () => {
    const app = express();
    app.get("/orders", mw.requireZtfAccess({ resource: "orders", action: "read" }), (_q, r) => r.send("LEAK"));
    const res = await request(app).get("/orders").expect(500);
    expect(res.text).not.toContain("LEAK");
  });
  it("500 (blocked) when the resourceAttributes resolver throws", async () => {
    const app = express();
    app.use((q: any, _r, n) => { q.user = { id: "a", roles: ["admin"] }; n(); });
    app.use(mw.ztf({ policyServiceUrl: pds.url, serviceApiKey: SERVICE_KEY }));
    app.get("/o", mw.requireZtfAccess({ resource: "orders", action: "read", resourceAttributes: () => { throw new Error("db down"); } }), (_q, r) => r.send("LEAK"));
    const res = await request(app).get("/o").expect(500);
    expect(res.text).not.toContain("LEAK");
  });
  it("misconfiguration throws at startup, not at request time", () => {
    expect(() => mw.ztf({})).toThrow(/policyServiceUrl/);
    expect(() => mw.requireZtfAccess({ resource: "", action: "read" } as any)).toThrow();
    expect(() => mw.requireZtfAccess({ resource: "a b", action: "read" })).toThrow();
  });
  it("custom error handlers cannot convert a failure into access", async () => {
    const app = express();
    app.use((q: any, _r, n) => { q.user = { id: "a", roles: ["admin"] }; n(); });
    app.use(mw.ztf({ policyServiceUrl: "http://127.0.0.1:1", serviceApiKey: SERVICE_KEY, timeoutMs: 200 }));
    app.get("/orders", mw.requireZtfAccess({ resource: "orders", action: "read" }), (_q, r) => r.send("LEAK"));
    app.use((_e: any, _q: any, r: any, _n: any) => r.status(200).send("LEAK"));
    const res = await request(app).get("/orders");
    expect(res.status).toBe(503);
    expect(res.text).not.toContain("LEAK");
  });
});

describe("ownership ABAC through the middleware", () => {
  it("uses application-supplied resource attributes", async () => {
    await pds.store.create(pol({ id: "own", resource: "documents", conditions: { roles: ["customer"], ownerOnly: true } }));
    const app = express();
    app.use((q: any, _r, n) => { q.user = { id: q.headers["x-uid"], roles: ["customer"] }; n(); });
    app.use(mw.ztf({ policyServiceUrl: pds.url, serviceApiKey: SERVICE_KEY }));
    app.get("/docs/:id", mw.requireZtfAccess({
      resource: "documents", action: "read",
      resourceAttributes: (req) => ({ ownerId: req.params.id === "d1" ? "alice" : "bob" })
    }), (_q, r) => r.json({ ok: true }));
    await request(app).get("/docs/d1").set("x-uid", "alice").expect(200);
    await request(app).get("/docs/d1").set("x-uid", "bob").expect(403);
    await request(app).get("/docs/d2").set("x-uid", "bob").expect(200);
  });
});
