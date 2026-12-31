import express from "express";
import jwt from "jsonwebtoken";
import request from "supertest";
import { ZTF, csrfProtection, rateLimitProtection, requireZtfAccess, xssProtection } from "@ztfjs/core";
import type { ZTFOptions } from "@ztfjs/core";
import { MemoryAuditStore, totpAt } from "@ztfjs/policy-service";
import type { RateLimitOptions } from "@ztfjs/express-mw/security";

export const SECRET = "test-jwt-secret-0123456789-abcdefghij";
export const UA = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0";
export const UA_OTHER = "Mozilla/5.0 (X11; Linux) Firefox/121.0";

export function build(over: Partial<ZTFOptions> = {}, limits: RateLimitOptions = {}) {
  const auditStore = new MemoryAuditStore();
  const z = new ZTF({
    jwtSecret: SECRET, auditStore, mfaKey: "mfa-key-0123456789-abcdefghijklmnop",
    policies: [{ id: "dash", name: "dash", enabled: true, effect: "ALLOW", resource: "dashboard", actions: ["read", "update"], conditions: { roles: ["user"] } }],
    security: { deviceTrust: "monitor" }, ...over
  });
  const app = express();
  app.use(express.json());
  app.use(z.middleware());
  app.use(csrfProtection({ ignorePaths: ["/login"] }));
  app.use("/ztf", z.routes({ cookie: { secure: false } }));
  app.post("/login", rateLimitProtection({ limits: { baseDelayMs: 1, maxDelayMs: 5 }, ...limits }), async (req, res) => {
    if (req.body?.password !== "right") return void res.status(401).json({ error: "bad credentials" });
    const s = await z.startSession(req, req.body.username);
    res.json({ token: sign(req.body.username, s.sessionId), sessionId: s.sessionId });
  });
  const ok = (_q: express.Request, r: express.Response) => { r.json({ ok: true }); };
  app.get("/dashboard", requireZtfAccess({ resource: "dashboard", action: "read" }), ok);
  app.post("/dashboard", requireZtfAccess({ resource: "dashboard", action: "update" }), ok);
  app.get("/sensitive", requireZtfAccess({ resource: "dashboard", action: "read", stepUp: true }), ok);
  app.get("/admin", requireZtfAccess({ resource: "admin", action: "read" }), ok);
  app.post("/comment", xssProtection({ mode: "block", allowHtmlFields: ["body.html"] }), ok);
  return { app, z, auditStore };
}

let n = 0;
export const sign = (sub: string, sid?: string, extra: Record<string, unknown> = {}) =>
  jwt.sign({ roles: ["user"], ...(sid ? { sid } : {}), ...extra }, SECRET, { subject: sub, algorithm: "HS256", expiresIn: "1h", jwtid: `jti-${++n}-${Math.random()}` });

export async function login(app: express.Express, username = "alice", ua = UA) {
  const r = await request(app).post("/login").set("user-agent", ua).send({ username, password: "right" }).expect(200);
  return { token: r.body.token as string, sessionId: r.body.sessionId as string };
}
export const get = (app: express.Express, path: string, token: string, ua = UA) =>
  request(app).get(path).set("authorization", `Bearer ${token}`).set("user-agent", ua);
export const post = (app: express.Express, path: string, token: string, body: object = {}, ua = UA) =>
  request(app).post(path).set("authorization", `Bearer ${token}`).set("user-agent", ua).set("origin", "http://app.test").set("host", "app.test").send(body);

export async function enrollMfa(app: express.Express, token: string) {
  const r = await post(app, "/ztf/mfa/enroll", token).expect(200);
  const step = Math.floor(Date.now() / 30_000);
  await post(app, "/ztf/mfa/confirm", token, { code: totpAt(r.body.secret, step - 1) }).expect(200);
  return { secret: r.body.secret as string, next: () => totpAt(r.body.secret, Math.floor(Date.now() / 30_000)) };
}
