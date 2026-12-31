import express from "express";
import type { NextFunction, Request, Response } from "express";
import type { AuditEvent } from "@ztfjs/sdk";
import { ZtfError, ZtfValidationError, validatePolicy } from "@ztfjs/sdk";
import type { AdminKey } from "./auth.js";
import { adminOf, createAuthenticator } from "./auth.js";
import type { AuditLogger } from "./audit.js";
import { normalizeAuditQuery } from "./audit.js";
import type { DecisionCache } from "./decision-cache.js";
import { DecisionService } from "./decision-service.js";
import type { SecurityService } from "./security/service.js";
import { SECURITY_RPC } from "@ztfjs/sdk";
import type { Logger } from "./logger.js";
import { silentLogger } from "./logger.js";
import type { PolicyStore } from "./policy-store.js";
import type { RiskAssessor } from "./risk-assessor.js";

export const SERVICE_VERSION = "0.1.0";

export interface PdsAppOptions {
  store: PolicyStore;
  cache: DecisionCache;
  audit: AuditLogger;
  risk: RiskAssessor;
  /** Keys the PEPs (your applications) use for /v1/*. */
  serviceKeys: string[];
  /** Keys for /admin/* (CLI, dashboard). */
  adminKeys: AdminKey[];
  logger?: Logger;
  /** Exact origin allowed for browser access to /admin (e.g. the dashboard). Omit to disable CORS. */
  corsOrigin?: string;
  trustProxy?: boolean | number | string;
  security?: SecurityService;
}

export function createPdsApp(opts: PdsAppOptions) {
  const logger = opts.logger ?? silentLogger;
  const startedAt = Date.now();
  const service = new DecisionService({ store: opts.store, cache: opts.cache, audit: opts.audit, risk: opts.risk, logger, security: opts.security });
  const auth = createAuthenticator(opts.serviceKeys, opts.adminKeys);

  const app = express();
  app.disable("x-powered-by");
  if (opts.trustProxy !== undefined) app.set("trust proxy", opts.trustProxy);

  app.use((_req, res, next) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    next();
  });

  if (opts.corsOrigin) {
    const origin = opts.corsOrigin;
    app.use("/admin", (req, res, next) => {
      if (req.headers.origin === origin) {
        res.setHeader("Access-Control-Allow-Origin", origin);
        res.setHeader("Vary", "Origin");
        res.setHeader("Access-Control-Allow-Headers", "authorization, content-type");
        res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
      }
      if (req.method === "OPTIONS") { res.status(204).end(); return; }
      next();
    });
  }

  app.use(express.json({ limit: "64kb" }));

  // ---- health (unauthenticated, no sensitive data) -------------------------------------
  app.get("/healthz", (_req, res) => { res.json({ status: "ok" }); });

  app.get("/readyz", async (_req, res) => {
    const auditOk = await opts.audit.ping();
    const cache = opts.cache.status();
    // Required-mode audit means we cannot serve decisions without it, so we are not ready.
    const ready = auditOk || opts.audit.getMode() === "best-effort";
    res.status(ready ? 200 : 503).json({
      status: ready ? "ready" : "not_ready",
      checks: {
        policies: "loaded",
        audit: auditOk ? "up" : "down",
        cache: cache.status // informational: a cache outage never blocks readiness
      }
    });
  });

  // ---- PEP-facing API (service key) ----------------------------------------------------
  app.post("/v1/decide", auth.service, async (req, res) => {
    res.json(await service.decide(req.body));
  });

  app.post("/v1/events", auth.service, async (req, res) => {
    const body = req.body ?? {};
    if (body.type !== "auth_failure") throw new ZtfValidationError("Unsupported event type");
    await service.recordAuthFailure(body);
    res.status(202).json({ accepted: true });
  });

  const security = () => {
    if (!opts.security) throw new ZtfError("ZTF_SECURITY_UNAVAILABLE", "Security features are not configured", 503);
    return opts.security;
  };
  app.post("/v1/security/:op", auth.service, async (req, res) => {
    const op = SECURITY_RPC.find((o) => o === req.params.op);
    const args = req.body?.args;
    if (!op || !Array.isArray(args) || args.length > 3) throw new ZtfValidationError("Unknown security operation");
    const svc = security() as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    res.json({ result: (await svc[op]!.apply(svc, args)) ?? null });
  });

  // ---- admin API -----------------------------------------------------------------------
  const readers = auth.admin("auditor");
  const writers = auth.admin("admin");

  const userParam = (req: Request) => (typeof req.query.userId === "string" && req.query.userId ? req.query.userId : undefined);
  const strParam = (req: Request, key: string) => (typeof req.query[key] === "string" && (req.query[key] as string).trim() ? (req.query[key] as string).trim().slice(0, 128) : undefined);
  const pageParams = (req: Request) => {
    const rawPage = req.query.page === undefined || req.query.page === "" ? 1 : Number(req.query.page);
    const rawSize = req.query.pageSize === undefined || req.query.pageSize === "" ? 50 : Number(req.query.pageSize);
    if (!Number.isInteger(rawPage) || rawPage < 1 || rawPage > 100_000) throw new ZtfValidationError("page must be a positive integer");
    if (!Number.isInteger(rawSize) || rawSize < 1 || rawSize > 200) throw new ZtfValidationError("pageSize must be between 1 and 200");
    return { page: rawPage, pageSize: rawSize };
  };
  app.get("/admin/security/status", readers, async (_req, res) => { res.json(await security().status()); });
  app.get("/admin/security/users", readers, async (req, res) => {
    const { page, pageSize } = pageParams(req);
    res.json(await security().adminUsers({ q: strParam(req, "q"), page, pageSize }));
  });
  app.get("/admin/security/users/:id", readers, async (req, res) => {
    res.json(await security().adminUser(String(req.params.id)));
  });
  app.get("/admin/security/sessions", readers, async (req, res) => {
    const { page, pageSize } = pageParams(req);
    const revokedParam = strParam(req, "revoked");
    if (revokedParam !== undefined && revokedParam !== "true" && revokedParam !== "false") {
      throw new ZtfValidationError('revoked must be "true" or "false"');
    }
    const deviceId = strParam(req, "deviceId");
    const q = strParam(req, "q")?.toLowerCase();
    const all = (await security().adminSessions(userParam(req))).filter((s) => {
      if (revokedParam !== undefined && s.revoked !== (revokedParam === "true")) return false;
      if (deviceId && s.deviceId !== deviceId) return false;
      if (q && ![s.sessionId, s.userId, s.ip, s.deviceId, s.deviceName, s.userAgent].filter(Boolean).join(" ").toLowerCase().includes(q)) return false;
      return true;
    });
    res.json({ sessions: all.slice((page - 1) * pageSize, page * pageSize), total: all.length, page, pageSize });
  });
  app.get("/admin/security/devices", readers, async (req, res) => {
    const { page, pageSize } = pageParams(req);
    const statusParam = strParam(req, "status");
    if (statusParam !== undefined && !["trusted", "pending", "revoked"].includes(statusParam)) {
      throw new ZtfValidationError('status must be "trusted", "pending", or "revoked"');
    }
    const suspParam = strParam(req, "suspicious");
    if (suspParam !== undefined && suspParam !== "true" && suspParam !== "false") {
      throw new ZtfValidationError('suspicious must be "true" or "false"');
    }
    const q = strParam(req, "q")?.toLowerCase();
    const all = (await security().adminDevices(userParam(req))).filter((d) => {
      if (statusParam && d.status !== statusParam) return false;
      if (suspParam !== undefined && !!d.suspicious !== (suspParam === "true")) return false;
      if (q && ![d.deviceId, d.userId, d.name, d.os, d.browser, d.lastIp, d.userAgent].filter(Boolean).join(" ").toLowerCase().includes(q)) return false;
      return true;
    });
    res.json({ devices: all.slice((page - 1) * pageSize, page * pageSize), total: all.length, page, pageSize });
  });
  const action = (path: string, run: (id: string) => Promise<unknown>) =>
    app.post(path, writers, async (req, res) => {
      const id = String(req.params.id);
      await run(id);
      await security().recordEvent({ type: path.includes("devices") ? (path.endsWith("approve") ? "DEVICE_APPROVED" : "DEVICE_REVOKED") : path.includes("reset-mfa") ? "MFA_RESET" : "SESSION_REVOKED", ip: req.ip, detail: `by admin:${adminOf(req).id} target=${id}` });
      res.json({ ok: true });
    });
  action("/admin/security/sessions/:id/revoke", (id) => security().adminRevokeSession(id));
  action("/admin/security/devices/:id/approve", (id) => security().adminApproveDevice(id));
  action("/admin/security/devices/:id/revoke", (id) => security().adminRevokeDevice(id));
  action("/admin/security/users/:id/revoke-sessions", (id) => security().revokeAllSessions(id, "revoked by administrator"));
  action("/admin/security/users/:id/reset-mfa", (id) => security().adminResetMfa(id));

  const policyChange = async (req: Request, detail: string, policyId: string) => {
    const evt: AuditEvent = {
      requestId: typeof req.headers["x-request-id"] === "string" && /^[A-Za-z0-9._-]{8,128}$/.test(req.headers["x-request-id"])
        ? req.headers["x-request-id"] : `admin-${Date.now()}`,
      timestamp: new Date().toISOString(),
      eventType: "policy_change",
      principalId: `admin:${adminOf(req).id}`,
      resource: "policies",
      action: detail.split(" ")[0] ?? null,
      decision: null,
      policyId,
      reasonCode: "POLICY_CHANGED",
      riskLevel: null,
      riskScore: null,
      cached: false,
      sourceIp: req.ip ?? null,
      detail
    };
    try { await opts.audit.record(evt); } catch (e) { logger.error("failed to audit policy change", { error: (e as Error).message }); }
  };

  app.get("/admin/status", readers, async (_req, res) => {
    const policies = opts.store.list();
    const auditOk = await opts.audit.ping();
    res.json({
      service: "ztf-policy-service",
      version: SERVICE_VERSION,
      policyVersion: opts.store.version(),
      policyCount: policies.length,
      enabledPolicyCount: policies.filter((p) => p.enabled).length,
      cache: opts.cache.status(),
      audit: {
        store: opts.audit.storeName(),
        status: auditOk ? "up" : "down",
        mode: opts.audit.getMode(),
        buffered: opts.audit.buffered()
      },
      adminKeys: opts.adminKeys.length,
      risk: opts.risk.describe(),
      uptimeSeconds: Math.round((Date.now() - startedAt) / 1000)
    });
  });

  app.get("/admin/policies", readers, (_req, res) => {
    res.json({ policyVersion: opts.store.version(), policies: opts.store.list() });
  });

  app.post("/admin/policies/validate", writers, (req, res) => {
    const r = validatePolicy(req.body);
    res.json({ valid: r.valid, errors: r.errors });
  });

  app.post("/admin/policies", writers, async (req, res) => {
    const policy = await opts.store.create(req.body);
    await policyChange(req, `create ${policy.id}`, policy.id);
    res.status(201).json({ policyVersion: opts.store.version(), policy });
  });

  app.put("/admin/policies/:id", writers, async (req, res) => {
    const policy = await opts.store.update(String(req.params.id), req.body);
    await policyChange(req, `update ${policy.id}`, policy.id);
    res.json({ policyVersion: opts.store.version(), policy });
  });

  app.patch("/admin/policies/:id/enabled", writers, async (req, res) => {
    const id = String(req.params.id);
    const policy = await opts.store.setEnabled(id, req.body?.enabled);
    await policyChange(req, `${policy.enabled ? "enable" : "disable"} ${id}`, id);
    res.json({ policyVersion: opts.store.version(), policy });
  });

  app.delete("/admin/policies/:id", writers, async (req, res) => {
    const id = String(req.params.id);
    await opts.store.remove(id);
    await policyChange(req, `delete ${id}`, id);
    res.json({ policyVersion: opts.store.version() });
  });

  app.get("/admin/audit", readers, async (req, res) => {
    const q = normalizeAuditQuery(req.query as Record<string, unknown>);
    res.json(await opts.audit.query(q));
  });

  app.get("/admin/stats", readers, async (req, res) => {
    const minutes = req.query.windowMinutes === undefined ? 60 : Number(req.query.windowMinutes);
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > 7 * 24 * 60) {
      throw new ZtfValidationError("windowMinutes must be an integer between 1 and 10080");
    }
    res.json(await opts.audit.stats(minutes * 60_000));
  });

  app.use((_req, _res, next) => next(new ZtfError("ZTF_INVALID_REQUEST", "Not found", 404)));

  // ---- errors: never leak internals, never turn a failure into an ALLOW ----------------
  app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof ZtfError) {
      res.status(err.status).json({ error: { code: err.code, message: err.message, ...(err.details ? { details: err.details } : {}) } });
      return;
    }
    if (err?.type === "entity.parse.failed" || err?.type === "entity.too.large") {
      res.status(err.status ?? 400).json({ error: { code: "ZTF_INVALID_REQUEST", message: "Malformed or oversized JSON body" } });
      return;
    }
    logger.error("unhandled error", { error: err?.message });
    res.status(500).json({ error: { code: "ZTF_INTERNAL", message: "Internal error" } });
  });

  return app;
}
