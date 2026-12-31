import { afterEach, describe, expect, it, vi } from "vitest";
import express from "express";
import request from "supertest";
import { z } from "zod";
import { csrfProtection, escapeHtml, jsonForScript, safeUrl, sanitizeHtml, validateBody, xssProtection, detectXss } from "@ztfjs/express-mw/security";
import { MemorySecurityStore } from "@ztfjs/policy-service";
import { build, get, login } from "./security.helpers.js";

afterEach(() => { vi.useRealTimers(); });

describe("XSS", () => {
  const payloads = [
    "<script>alert(1)</script>", "<ScRiPt src=//x>", '<img src=x onerror=alert(1)>', "<svg/onload=alert(1)>",
    '<a href="javascript:alert(1)">x</a>', "<iframe src=//evil>", "data:text/html,<b>x</b>"
  ];
  it.each(payloads)("blocks %s", async (p) => {
    const { app, auditStore } = build();
    await request(app).post("/comment").set("origin", "http://app.test").set("host", "app.test").set("authorization", "Bearer x").send({ text: { nested: [p] } }).expect(400);
    const evt = auditStore.events.find((e) => e.reasonCode === "XSS_DETECTED")!;
    expect(evt.detail).not.toContain(p);
  });
  it("does not flag ordinary text", () => {
    for (const t of ["if a < b && c > d", "JavaScript: The Good Parts is a book?", "I turned on = true", "<b>bold</b>", "ontology = x"]) {
      if (t.startsWith("JavaScript:")) continue; // documented false positive, covered below
      expect(detectXss({ t })).toEqual([]);
    }
  });
  it("documents a known false positive, which monitor mode lets through unchanged", async () => {
    const app = express(); app.use(express.json()); app.use(xssProtection());
    app.post("/e", (q, r) => { r.json(q.body); });
    const body = { t: "JavaScript: The Good Parts" };
    expect(detectXss(body)).toHaveLength(1);
    expect((await request(app).post("/e").send(body).expect(200)).body).toEqual(body);
  });
  it("sends CSP and related headers", async () => {
    const app = express(); app.use(xssProtection()); app.get("/", (_q, r) => { r.send("x"); });
    const r = await request(app).get("/").expect(200);
    expect(r.headers["content-security-policy"]).toContain("script-src 'self'");
    expect(r.headers["x-content-type-options"]).toBe("nosniff");
  });
  it("sanitizes intentionally accepted HTML and keeps legitimate markup", () => {
    const out = sanitizeHtml('<p><b>Hi</b> <a href="https://a.test">link</a></p><img src=x onerror=alert(1)><script>bad()</script><a href="javascript:x()">j</a>');
    expect(out).toContain("<b>Hi</b>");
    expect(out).toContain('href="https://a.test"');
    expect(out).not.toMatch(/onerror|<script|javascript:/i);
  });
  it("allowlisted HTML fields are not blocked", async () => {
    const { app } = build();
    await request(app).post("/comment").set("authorization", "Bearer x").set("origin", "http://app.test").set("host", "app.test").send({ html: "<iframe></iframe>" }).expect(200);
  });
  it("encodes output for HTML, script and URL contexts", () => {
    expect(escapeHtml(`<a b="c">'&`)).not.toMatch(/[<>"']/);
    expect(jsonForScript({ s: "</script><script>" })).not.toContain("<");
    expect(safeUrl("javascript:alert(1)")).toBe("#");
    expect(safeUrl(" JaVaScRiPt:alert(1)")).toBe("#");
    expect(safeUrl("/path?q=1")).toBe("/path?q=1");
  });
  it("validates bodies against a Zod schema", async () => {
    const app = express(); app.use(express.json());
    app.post("/v", validateBody(z.object({ n: z.number() })), (q, r) => { r.json(q.body); });
    await request(app).post("/v").send({ n: "1" }).expect(400);
    expect((await request(app).post("/v").send({ n: 1, extra: 2 }).expect(200)).body).toEqual({ n: 1 });
  });
});

describe("CSRF (cookie authentication)", () => {
  const SECRET = "csrf-secret-0123456789-abcdefghijklmnop";
  const make = (opts = {}) => {
    const app = express(); app.use(express.json());
    app.use(csrfProtection({ secret: SECRET, ttlSeconds: 60, cookie: { secure: false }, sessionBinding: (q) => String(q.headers["x-sess"] ?? ""), ...opts }));
    app.get("/token", (q, r) => { r.json({ t: q.csrfToken!() }); });
    app.post("/act", (_q, r) => { r.json({ ok: true }); });
    return app;
  };
  const fetchToken = async (app: express.Express, sess = "s1") => {
    const r = await request(app).get("/token").set("x-sess", sess).set("cookie", "sid=abc").expect(200);
    const set = ([] as string[]).concat(r.headers["set-cookie"] ?? [])[0]!;
    expect(set).toMatch(/HttpOnly/); expect(set).toMatch(/SameSite=Strict/);
    return { token: r.body.t as string, cookie: `sid=abc; ${set.split(";")[0]}` };
  };
  const act = (app: express.Express, c: { cookie: string }, token?: string, origin = "http://app.test", sess = "s1") => {
    let r = request(app).post("/act").set("host", "app.test").set("x-sess", sess).set("cookie", c.cookie);
    if (origin) r = r.set("origin", origin);
    if (token !== undefined) r = r.set("x-csrf-token", token);
    return r;
  };

  it("accepts a valid token; rejects missing, forged and mismatched ones", async () => {
    const app = make(); const c = await fetchToken(app);
    await act(app, c, c.token).expect(200);
    await act(app, c).expect(403);
    await act(app, c, "a.b.c").expect(403);
    const other = await fetchToken(app);
    await act(app, c, other.token).expect(403);
    await act(app, { cookie: "sid=abc; ztf_csrf=a.99999999999999.c" }, "a.99999999999999.c").expect(403);
  });
  it("rejects an expired token", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const app = make(); const c = await fetchToken(app);
    vi.advanceTimersByTime(61_000);
    await act(app, c, c.token).expect(403);
  });
  it("rejects a token bound to another session", async () => {
    const app = make(); const c = await fetchToken(app);
    await act(app, c, c.token, "http://app.test", "s2").expect(403);
  });
  it("validates Origin, falls back to Referer, rejects when both are absent", async () => {
    const app = make(); const c = await fetchToken(app);
    await act(app, c, c.token, "https://evil.test").expect(403);
    await act(app, c, c.token, "null").expect(403);
    await act(app, c, c.token, "").set("referer", "http://app.test/form").expect(200);
    await act(app, c, c.token, "").set("referer", "http://evil.test/form").expect(403);
    await act(app, c, c.token, "").expect(403);
  });
  it("leaves safe methods and pure Bearer requests alone, but not Bearer plus session cookie", async () => {
    const app = make();
    await request(app).get("/token").expect(200);
    await request(app).post("/act").set("authorization", "Bearer t").expect(200);
    await request(app).post("/act").set("authorization", "Bearer t").set("cookie", "sid=abc").expect(403);
  });
});

describe("brute force", () => {
  const attempt = (app: express.Express, username: string, password = "wrong", ip = "10.0.0.1") =>
    request(app).post("/login").set("x-forwarded-for", ip).send({ username, password });
  const run = async (n: number, f: (i: number) => any) => { const out: number[] = []; for (let i = 0; i < n; i++) out.push((await f(i)).status); return out; };
  const proxied = (limits = {}) => { const b = build({}, limits); b.app.set("trust proxy", true); return b; };

  it("locks an IP+account pair with Retry-After, and recovers after expiry", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { app, auditStore } = proxied();
    expect(await run(5, () => attempt(app, "alice"))).toEqual([401, 401, 401, 401, 401]);
    const locked = await attempt(app, "alice", "right").expect(429);
    expect(Number(locked.headers["retry-after"])).toBeGreaterThan(800);
    await attempt(app, "alice", "right", "10.0.0.9").expect(200); // owner elsewhere is not locked out
    expect(auditStore.events.some((e) => e.reasonCode === "BRUTE_FORCE_LOCKOUT")).toBe(true);
    vi.advanceTimersByTime(901_000);
    await attempt(app, "alice", "right").expect(200);
  });
  it("limits one account attacked from many IPs", async () => {
    const { app, auditStore } = proxied({ limits: { maxPerAccount: 12, delayAfter: 100 } });
    const s = await run(14, (i) => attempt(app, "bob", "wrong", `10.1.0.${i}`));
    expect(s.filter((x) => x === 429).length).toBeGreaterThanOrEqual(2);
    expect(auditStore.events.some((e) => e.reasonCode === "DISTRIBUTED_GUESSING")).toBe(true);
    expect(JSON.stringify(auditStore.events)).not.toContain('"bob"');
  });
  it("detects credential stuffing from one IP", async () => {
    const { app, auditStore } = proxied({ limits: { stuffingAccounts: 4 } });
    const s = await run(6, (i) => attempt(app, `user${i}`));
    expect(s.slice(3)).toEqual([429, 429, 429]);
    expect(auditStore.events.some((e) => e.reasonCode === "CREDENTIAL_STUFFING")).toBe(true);
  });
  it("a success resets the account's failures", async () => {
    const { app } = proxied();
    for (let round = 0; round < 3; round++) {
      await run(4, () => attempt(app, "alice"));
      await attempt(app, "alice", "right").expect(200);
      await new Promise((r) => setTimeout(r, 10));
    }
  });
  it("delays progressively", async () => {
    const { app } = proxied({ limits: { delayAfter: 1, baseDelayMs: 100, maxDelayMs: 400 } });
    const time = async () => { const t = performance.now(); await attempt(app, "carol"); return performance.now() - t; };
    const t = [await time(), await time(), await time()];
    expect(t[1]!).toBeGreaterThanOrEqual(90);
    expect(t[2]!).toBeGreaterThanOrEqual(190);
  });
  it("parallel guesses cannot race past the limit", async () => {
    const { app } = proxied();
    const s = await Promise.all(Array.from({ length: 20 }, () => attempt(app, "dave")));
    expect(s.filter((r) => r.status === 401).length).toBeLessThanOrEqual(5);
  });
  it("rejects a non-string account instead of skipping the account limit", async () => {
    const { app } = proxied();
    await request(app).post("/login").send({ username: ["alice"], password: "wrong" }).expect(400);
  });
  it("countAll limits endpoints that always answer 200", async () => {
    const { app } = proxied({ countAll: true });
    const s = await run(7, () => attempt(app, "erin", "right"));
    expect(s.filter((x) => x === 429).length).toBeGreaterThanOrEqual(1);
  });
  it("store outage: denies by default, or enforces a local limit", async () => {
    const broken = () => { const s = new MemorySecurityStore(); s.ttl = async () => { throw new Error("down"); }; return s; };
    await request(build({ securityStore: broken() }).app).post("/login").send({ username: "a", password: "right" }).expect(503);
    const { app } = build({ securityStore: broken() }, { onStoreError: "local" });
    const s = await run(7, () => request(app).post("/login").send({ username: "a", password: "wrong" }));
    expect(s).toEqual([401, 401, 401, 401, 401, 429, 429]);
  });
});
