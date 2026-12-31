/**
 * Secured example using the single `@ztfjs/core` package (embedded policy service).
 *   JWT_SECRET=... DEMO_PASSWORD=... [ZTF_MFA_KEY=...] [REDIS_URL=...] npm run start:secure -w ztf-express-demo
 */
import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import express from "express";
import jwt from "jsonwebtoken";
import { ZTF, csrfProtection, rateLimitProtection, requireZtfAccess, xssProtection } from "@ztfjs/core";

const need = (k: string) => { const v = process.env[k]; if (!v) { console.error(`${k} is required`); process.exit(1); } return v; };
const jwtSecret = need("JWT_SECRET");

// Demo user "alice". Real apps keep salted password hashes in their database.
const salt = randomBytes(16);
const hash = scryptSync(need("DEMO_PASSWORD"), salt, 32);

const ztf = new ZTF({
  jwtSecret,
  redisUrl: process.env.REDIS_URL,
  mfaKey: process.env.ZTF_MFA_KEY,
  policies: [{ id: "user-dashboard", name: "Users use the dashboard", enabled: true, effect: "ALLOW", resource: "dashboard", actions: ["read", "update"], conditions: { roles: ["user"] } }]
});

const app = express();
app.use(express.json({ limit: "64kb" }));
app.use(ztf.middleware());
app.use(xssProtection());
app.use(csrfProtection({ ignorePaths: ["/login"] })); // pure Bearer requests are exempt; cookie requests need a token
app.use("/ztf", ztf.routes({ cookie: { secure: process.env.NODE_ENV === "production" } }));

app.post("/login", rateLimitProtection({ scope: "login" }), async (req, res) => {
  // Non-browser clients send no Origin; browsers on another site cannot send a JSON POST without CORS.
  if (!req.is("application/json")) return void res.status(415).json({ error: "send JSON" });
  const { username, password } = req.body ?? {};
  const good = typeof password === "string" && timingSafeEqual(scryptSync(password, salt, 32), hash);
  if (username !== "alice" || !good) return void res.status(401).json({ error: "bad credentials" });
  const session = await ztf.startSession(req, "alice");
  res.json({ token: jwt.sign({ roles: ["user"], sid: session.sessionId }, jwtSecret, { subject: "alice", expiresIn: "1h", algorithm: "HS256", jwtid: randomBytes(16).toString("hex") }) });
});

app.get("/dashboard", requireZtfAccess({ resource: "dashboard", action: "read" }), (req, res) => { res.json({ ok: true, decision: req.ztf?.decision }); });
app.post("/transfer", requireZtfAccess({ resource: "dashboard", action: "update", stepUp: true }), (_req, res) => { res.json({ ok: true }); });

const port = Number(process.env.PORT ?? 3000);
app.listen(port, () => console.log(`secure demo listening on :${port}`));
