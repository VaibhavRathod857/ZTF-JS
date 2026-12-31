/**
 * SaaS / FinTech-style example (synthetic demo data only — no real accounts or funds).
 *
 * Demonstrates:
 *   - UPSTREAM RS256 OIDC ID-token verification (signature, issuer, audience, exp)
 *     BEFORE calling fromOidcClaims({ claimsVerified: true, ... })
 *   - Configurable RiskConfig + risk-bounded policies (maxRiskLevel / minRiskLevel)
 *   - sensitiveActions step-up protection for transfers:approve
 *   - Real audit integration via MemoryAuditStore (replace with MongoAuditStore in production)
 *
 * NOTE: fromOidcClaims() does NOT verify JWT signatures. In production, verify tokens
 * using your IdP's JWKS / OIDC library (e.g. openid-client, jose, passport-openidconnect).
 */
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import jwt from "jsonwebtoken";
import { ZTF, fromOidcClaims, requireZtfAccess } from "@ztfjs/core";
import { MemoryAuditStore } from "@ztfjs/policy-service";

const DIR = dirname(fileURLToPath(import.meta.url));
const ISSUER = "https://demo-idp.example.invalid";
const AUDIENCE = "saas-fintech-api";

export function createSaasFintechApp(opts = {}) {
  const jwtSecret = opts.jwtSecret ?? process.env.JWT_SECRET ?? randomBytes(32).toString("hex");
  const mfaKey = opts.mfaKey ?? process.env.ZTF_MFA_KEY ?? randomBytes(32).toString("hex");
  const accountHashKey = opts.accountHashKey ?? process.env.ZTF_ACCOUNT_HASH_KEY ?? randomBytes(32).toString("hex");
  const policyDoc = JSON.parse(readFileSync(join(DIR, "policies.json"), "utf8"));
  const auditStore = opts.auditStore ?? new MemoryAuditStore();

  // Ephemeral RS256 keypair simulating an external OIDC Identity Provider (demo only).
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const issueDemoIdToken = (claims, signOpts = {}) =>
    jwt.sign(claims, privateKey, { algorithm: "RS256", issuer: ISSUER, audience: AUDIENCE, expiresIn: "15m", ...signOpts });

  const transfers = new Map([
    ["tx-1001", { transferId: "tx-1001", amount: 1500, currency: "USD", status: "pending" }],
    ["tx-1002", { transferId: "tx-1002", amount: 42000, currency: "USD", status: "pending" }]
  ]);

  const ztf = new ZTF({
    jwtSecret,
    mfaKey,
    accountHashKey,
    securityStore: opts.securityStore,
    auditStore,
    policies: policyDoc.policies,
    security: { continuousVerification: true, sessionSecurity: true, deviceTrust: "monitor" },
    risk: opts.risk ?? {
      levels: { medium: 30, high: 60, critical: 90 },
      riskActions: { low: "allow", medium: "allow", high: "deny", critical: "deny" }
    },
    sessions: {
      sensitiveActions: { "transfers:approve": { requireStepUp: true, points: 35 } }
    }
  });

  const app = express();
  app.use(express.json());

  // 1. UPSTREAM OIDC VERIFICATION — signature, algorithm allowlist, issuer, audience, and expiry.
  //    In production, replace `publicKey` with your IdP's verified JWKS key resolver.
  app.use((req, res, next) => {
    const h = req.headers.authorization;
    const m = typeof h === "string" ? /^Bearer\s+(\S+)$/i.exec(h) : null;
    if (!m) return next();
    try {
      req.auth = jwt.verify(m[1], publicKey, { algorithms: ["RS256"], issuer: ISSUER, audience: AUDIENCE });
      next();
    } catch {
      res.status(401).json({ error: { code: "ZTF_INVALID_IDENTITY", message: "Upstream OIDC token verification failed" } });
    }
  });

  // 2. Adapt ONLY already-verified OIDC claims into VerifiedIdentity.
  app.use(fromOidcClaims({
    claimsVerified: true,
    expectedIssuer: ISSUER,
    expectedAudience: AUDIENCE,
    mapClaims: (c) => ({
      userId: typeof c.sub === "string" ? c.sub : "",
      roles: Array.isArray(c.realm_roles) ? c.realm_roles : [],
      authState: c.acr === "mfa" ? "mfa_verified" : "authenticated",
      mfaVerified: c.acr === "mfa",
      sessionId: typeof c.sid === "string" ? c.sid : undefined,
      tokenId: typeof c.jti === "string" ? c.jti : undefined,
      authenticatedAt: typeof c.iat === "number" ? c.iat : undefined,
      tokenExpiresAt: typeof c.exp === "number" ? c.exp : undefined,
      authMethod: "oidc",
      attributes: typeof c.tenant === "string" ? { tenant: c.tenant } : undefined
    })
  }));

  // Skip ZTF's built-in jwtAuth since upstream RS256 OIDC verification + fromOidcClaims already ran.
  const [, ztfPep] = ztf.middleware();
  app.use(ztfPep);
  app.use("/ztf", ztf.routes({ cookie: { secure: opts.secureCookies ?? (process.env.NODE_ENV === "production") } }));

  // Demo-only endpoint minting a synthetic RS256 ID token + ZTF session (do NOT expose in real apps).
  app.post("/demo/oidc-token", async (req, res) => {
    const sub = String(req.body?.sub ?? "oidc-user-1");
    const roles = Array.isArray(req.body?.roles) ? req.body.roles : ["analyst"];
    const tenant = String(req.body?.tenant ?? "acme");
    const session = await ztf.startSession(req, sub);
    const token = issueDemoIdToken({ sub, realm_roles: roles, tenant, sid: session.sessionId, acr: "mfa" });
    res.json({ token, sessionId: session.sessionId, issuer: ISSUER, audience: AUDIENCE });
  });

  app.get("/api/transfers",
    requireZtfAccess({ resource: "transfers", action: "read" }),
    (_req, res) => res.json({ transfers: [...transfers.values()] }));

  app.post("/api/transfers/:id/approve",
    requireZtfAccess({
      resource: "transfers",
      action: "approve",
      resourceAttributes: (req) => {
        const tx = transfers.get(String(req.params.id));
        return tx ? { transferId: tx.transferId, amount: tx.amount } : { transferId: String(req.params.id) };
      }
    }),
    (req, res) => {
      const tx = transfers.get(String(req.params.id));
      if (!tx) return res.status(404).json({ error: "Transfer not found" });
      tx.status = "approved";
      res.json({ approved: true, transfer: tx });
    });

  app.get("/api/audit-summary",
    requireZtfAccess({ resource: "audit", action: "read" }),
    async (_req, res) => {
      const events = auditStore.events ?? [];
      res.json({
        total: events.length,
        recent: events.slice(-10).map((e) => ({
          eventType: e.eventType,
          resource: e.resource,
          action: e.action,
          decision: e.decision,
          reasonCode: e.reasonCode,
          riskLevel: e.riskLevel
        }))
      });
    });

  return { app, ztf, auditStore, issueDemoIdToken, issuer: ISSUER, audience: AUDIENCE };
}
