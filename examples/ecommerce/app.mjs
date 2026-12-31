/**
 * E-commerce example (synthetic demo data only — no real credentials or payment data).
 *
 * Demonstrates protecting a session-based storefront with:
 *   - Host-owned login & session store (in-memory demo Map; stand-in for express-session)
 *   - fromExpressSession() identity adapter
 *   - reportLoginFailure() / reportLoginSuccess() / sendRateLimit() brute-force hooks
 *   - Configurable RiskConfig (custom thresholds/weights + riskActions)
 *   - Step-up protection for sensitive account security changes
 */
import { randomBytes, randomUUID, scryptSync, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import {
  ZTF, fromExpressSession, readCookie, reportLoginFailure, reportLoginSuccess,
  requireZtfAccess, sendRateLimit
} from "@ztfjs/core";

const DIR = dirname(fileURLToPath(import.meta.url));
const hashPw = (pw, salt) => scryptSync(pw, salt, 32).toString("hex");
const verifyPw = (pw, salt, expected) => {
  const a = Buffer.from(hashPw(pw, salt), "hex");
  const b = Buffer.from(expected, "hex");
  return a.length === b.length && timingSafeEqual(a, b);
};

export function createEcommerceApp(opts = {}) {
  const jwtSecret = opts.jwtSecret ?? process.env.JWT_SECRET ?? randomBytes(32).toString("hex");
  const mfaKey = opts.mfaKey ?? process.env.ZTF_MFA_KEY ?? randomBytes(32).toString("hex");
  const accountHashKey = opts.accountHashKey ?? process.env.ZTF_ACCOUNT_HASH_KEY ?? randomBytes(32).toString("hex");
  const policyDoc = JSON.parse(readFileSync(join(DIR, "policies.json"), "utf8"));

  // Host application's own accounts and server-side sessions.
  const salt = randomBytes(16).toString("hex");
  const accounts = new Map([
    ["buyer@shop.example", { accountId: "cust-1", groups: ["customer"], locked: false, pwHash: hashPw("demo-buyer-pw", salt) }],
    ["admin@shop.example", { accountId: "adm-1", groups: ["store-admin"], locked: false, pwHash: hashPw("demo-admin-pw", salt) }]
  ]);
  const orders = new Map([
    ["ord-1", { ownerId: "cust-1", total: 49.99, status: "paid" }],
    ["ord-2", { ownerId: "cust-2", total: 120.0, status: "paid" }]
  ]);
  const hostSessions = new Map();

  const ztf = new ZTF({
    jwtSecret,
    mfaKey,
    accountHashKey,
    securityStore: opts.securityStore,
    auditStore: opts.auditStore,
    policies: policyDoc.policies,
    security: { continuousVerification: true, sessionSecurity: true, deviceTrust: "monitor" },
    risk: opts.risk ?? {
      levels: { medium: 25, high: 60, critical: 90 },
      weights: { authFailuresMedium: 25, authFailuresHigh: 60 },
      riskActions: { low: "allow", medium: "step-up", high: "deny", critical: "deny" }
    },
    sessions: {
      sensitiveActions: { "account-security:update": { requireStepUp: true, points: 20 } },
      attempts: opts.attempts ?? {
        windowSeconds: 60, maxPerPair: 3, maxPerAccount: 10, maxPerIp: 20, lockoutSeconds: 60,
        delayAfter: 100, baseDelayMs: 0, maxDelayMs: 0, stuffingAccounts: 10, distributedIps: 10
      }
    }
  });

  const app = express();
  if (opts.trustProxy) app.set("trust proxy", opts.trustProxy);
  app.use(express.json());

  // Stand-in for express-session middleware reading host session cookie.
  app.use((req, _res, next) => {
    const sid = readCookie(req, "shop_sid");
    if (sid && hostSessions.has(sid)) req.session = hostSessions.get(sid);
    next();
  });

  // Map host session schema into ZTF VerifiedIdentity.
  app.use(fromExpressSession((s) => ({
    userId: s.accountId,
    roles: s.groups,
    sessionId: s.ztfSessionId,
    authState: s.locked ? "locked" : "authenticated",
    authMethod: "session"
  })));

  // Skip ZTF's built-in jwtAuth since host session auth + fromExpressSession already ran.
  const [, ztfPep] = ztf.middleware();
  app.use(ztfPep);
  app.use("/ztf", ztf.routes({ cookie: { secure: opts.secureCookies ?? (process.env.NODE_ENV === "production") } }));

  app.post("/auth/login", async (req, res) => {
    const email = typeof req.body?.email === "string" ? req.body.email : undefined;
    const password = typeof req.body?.password === "string" ? req.body.password : undefined;
    const acct = email ? accounts.get(email.trim().toLowerCase()) : undefined;

    try {
      if (!acct || !password || !verifyPw(password, salt, acct.pwHash)) {
        const verdict = await reportLoginFailure(req, { scope: "shop-login", account: email, reason: "invalid_credentials", client: ztf.security });
        if (sendRateLimit(res, verdict)) return;
        return res.status(401).json({ error: "Invalid credentials" });
      }
      await reportLoginSuccess(req, { scope: "shop-login", account: email, userId: acct.accountId, client: ztf.security });
      const ztfSession = await ztf.startSession(req, acct.accountId);
      const hostSid = randomUUID();
      hostSessions.set(hostSid, { accountId: acct.accountId, groups: acct.groups, locked: acct.locked, ztfSessionId: ztfSession.sessionId });
      res.cookie("shop_sid", hostSid, { httpOnly: true, sameSite: "strict", secure: opts.secureCookies ?? (process.env.NODE_ENV === "production") });
      res.json({ ok: true, userId: acct.accountId, sessionId: ztfSession.sessionId });
    } catch {
      res.status(503).json({ error: "Authentication protection unavailable" });
    }
  });

  app.get("/api/orders/:id",
    requireZtfAccess({
      resource: "orders",
      action: "read",
      resourceAttributes: (req) => {
        const ord = orders.get(String(req.params.id));
        return ord ? { ownerId: ord.ownerId, orderId: String(req.params.id) } : { orderId: String(req.params.id) };
      }
    }),
    (req, res) => {
      const ord = orders.get(String(req.params.id));
      if (!ord) return res.status(404).json({ error: "Order not found" });
      res.json(ord);
    });

  app.post("/api/account/security",
    requireZtfAccess({
      resource: "account-security",
      action: "update",
      resourceAttributes: (req) => ({ field: String(req.body?.field ?? ""), newValue: String(req.body?.newValue ?? "") })
    }),
    (req, res) => res.json({ updated: true, field: String(req.body?.field ?? "") }));

  return { app, ztf };
}
