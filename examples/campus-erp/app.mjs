/**
 * Campus ERP example (synthetic demo data only — no real credentials or user records).
 *
 * Demonstrates protecting an existing Express app's custom user schema using:
 *   - Host-owned authentication & user directory (NOT stored by ZTF-JS)
 *   - fromExpressUser() identity adapter
 *   - Role-based + ownerOnly policies with Policy.requireStepUp
 *   - Trusted device approval (pairing code or TOTP fallback)
 *   - Single-use X-ZTF-Step-Up-Grant for sensitive grade updates
 */
import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import jwt from "jsonwebtoken";
import { ZTF, fromExpressUser, requireZtfAccess } from "@ztfjs/core";

const DIR = dirname(fileURLToPath(import.meta.url));

const hashPw = (pw, salt) => scryptSync(pw, salt, 32).toString("hex");
const verifyPw = (pw, salt, expected) => {
  const a = Buffer.from(hashPw(pw, salt), "hex");
  const b = Buffer.from(expected, "hex");
  return a.length === b.length && timingSafeEqual(a, b);
};

export function createCampusErpApp(opts = {}) {
  const jwtSecret = opts.jwtSecret ?? process.env.JWT_SECRET ?? randomBytes(32).toString("hex");
  const mfaKey = opts.mfaKey ?? process.env.ZTF_MFA_KEY ?? randomBytes(32).toString("hex");
  const challengeKey = opts.challengeKey ?? process.env.ZTF_CHALLENGE_KEY ?? randomBytes(32).toString("hex");
  const accountHashKey = opts.accountHashKey ?? process.env.ZTF_ACCOUNT_HASH_KEY ?? randomBytes(32).toString("hex");
  const policyDoc = JSON.parse(readFileSync(join(DIR, "policies.json"), "utf8"));

  // Host application's own synthetic user directory (ZTF-JS never stores passwords).
  const salt = randomBytes(16).toString("hex");
  const users = new Map([
    ["stu-101", { empId: "stu-101", roleTags: ["student"], dept: "cs", suspended: false, pwHash: hashPw("demo-student-pw", salt) }],
    ["fac-201", { empId: "fac-201", roleTags: ["faculty"], dept: "cs", suspended: false, pwHash: hashPw("demo-faculty-pw", salt) }],
    ["reg-301", { empId: "reg-301", roleTags: ["registrar"], dept: "records", suspended: false, pwHash: hashPw("demo-registrar-pw", salt) }]
  ]);
  // Host application's own student records.
  const studentRecords = new Map([
    ["stu-101", { ownerId: "stu-101", name: "Demo Student A", grade: "B+" }],
    ["stu-102", { ownerId: "stu-102", name: "Demo Student B", grade: "A-" }]
  ]);

  const ztf = new ZTF({
    jwtSecret,
    mfaKey,
    challengeKey,
    accountHashKey,
    securityStore: opts.securityStore,
    auditStore: opts.auditStore,
    policies: policyDoc.policies,
    security: { continuousVerification: true, sessionSecurity: true, deviceTrust: "require" },
    sessions: opts.sessions
  });

  const app = express();
  app.use(express.json());

  // 1. Existing host authentication verifies JWT and attaches host-shaped req.user.
  app.use((req, _res, next) => {
    const h = req.headers.authorization;
    const m = typeof h === "string" ? /^Bearer\s+(\S+)$/i.exec(h) : null;
    if (!m) return next();
    try {
      const claims = jwt.verify(m[1], jwtSecret, { algorithms: ["HS256"] });
      const record = users.get(claims.sub);
      if (record) req.user = { ...record, sid: claims.sid, jti: claims.jti, iat: claims.iat, exp: claims.exp };
    } catch { /* leave req.user unset */ }
    next();
  });

  // 2. Adapt host-specific user schema into ZTF-JS VerifiedIdentity.
  app.use(fromExpressUser((u) => ({
    userId: u.empId,
    roles: u.roleTags,
    authState: u.suspended ? "locked" : "authenticated",
    sessionId: u.sid,
    tokenId: u.jti,
    authenticatedAt: u.iat,
    tokenExpiresAt: u.exp,
    attributes: { dept: u.dept }
  })));

  // 3. Install ZTF PEP (skip ZTF's built-in jwtAuth since host auth + fromExpressUser already ran)
  //    and self-service security routes (sessions, devices, device approvals, MFA, step-up).
  const [, ztfPep] = ztf.middleware();
  app.use(ztfPep);
  app.use("/ztf", ztf.routes({ cookie: { secure: opts.secureCookies ?? (process.env.NODE_ENV === "production") } }));

  // Host login endpoint: verifies host password, then starts a ZTF-managed session.
  app.post("/auth/login", async (req, res) => {
    const { userId, password } = req.body ?? {};
    const record = typeof userId === "string" ? users.get(userId) : undefined;
    if (!record || typeof password !== "string" || !verifyPw(password, salt, record.pwHash)) {
      return res.status(401).json({ error: "Invalid credentials" });
    }
    const session = await ztf.startSession(req, record.empId);
    const token = jwt.sign({ sub: record.empId, sid: session.sessionId }, jwtSecret, { algorithm: "HS256", expiresIn: "1h" });
    res.json({ token, sessionId: session.sessionId, roles: record.roleTags });
  });

  app.get("/api/students/:id",
    requireZtfAccess({
      resource: "student-records",
      action: "read",
      resourceAttributes: (req) => {
        const rec = studentRecords.get(String(req.params.id));
        return rec ? { ownerId: rec.ownerId, studentId: String(req.params.id) } : { studentId: String(req.params.id) };
      }
    }),
    (req, res) => {
      const rec = studentRecords.get(String(req.params.id));
      if (!rec) return res.status(404).json({ error: "Not found" });
      res.json(rec);
    });

  // Sensitive operation protected by Policy.requireStepUp (single-use X-ZTF-Step-Up-Grant).
  app.post("/api/students/:id/grades",
    requireZtfAccess({
      resource: "student-records",
      action: "grade:update",
      resourceAttributes: (req) => ({ studentId: String(req.params.id), grade: String(req.body?.grade ?? "") })
    }),
    (req, res) => {
      const rec = studentRecords.get(String(req.params.id));
      if (!rec) return res.status(404).json({ error: "Not found" });
      rec.grade = String(req.body.grade);
      res.json({ updated: true, studentId: String(req.params.id), grade: rec.grade });
    });

  return { app, ztf };
}
