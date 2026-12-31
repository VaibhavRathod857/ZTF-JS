import type { NextFunction, Request, RequestHandler, Response } from "express";
import type {
  AttrPrimitive, DecisionRequest, DecisionResponse, DeviceMode, Principal, RiskLevel, SecurityClient, VerificationEvidence
} from "@ztfjs/sdk";
import { resolveRequestId } from "@ztfjs/sdk";
import type { DecisionClient } from "@ztfjs/sdk/server";
import { PdsClient, ZtfConfigError } from "@ztfjs/sdk/server";

export type { DecisionClient };

/** Safe, non-sensitive decision metadata exposed to application code. */
export interface ZtfDecisionInfo {
  decision: "ALLOW" | "DENY";
  policyId: string | null;
  reasonCode: string;
  riskLevel: RiskLevel;
  cached: boolean;
  policyVersion: string;
}

export interface ZtfRequestState {
  requestId: string;
  client: DecisionClient;
  options: ResolvedOptions;
  /** Set once requireZtfAccess has ALLOWED the request. */
  decision?: ZtfDecisionInfo;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      ztf?: ZtfRequestState;
      /** Token/session facts set by VERIFIED authentication (jwtAuth, or your own middleware). */
      ztfAuth?: ZtfAuthContext;
    }
  }
}

export interface ZtfAuthContext {
  sessionId?: string;
  tokenId?: string;
  /** Seconds since the epoch. */
  issuedAt?: number;
  expiresAt?: number;
}

export interface VerificationOptions {
  /** Require a live server-side session on every guarded request. */
  requireSession: boolean;
  deviceMode: DeviceMode;
  /** Device cookie name. Default "ztf_device". */
  deviceCookie?: string;
}

export interface ZtfOptions {
  /** Enables continuous verification on every guarded route. */
  verification?: VerificationOptions;
  /** Used by the security middleware and routes in "@ztfjs/express-mw/security". */
  security?: SecurityClient;
  /** Secret for CSRF tokens (>= 32 chars). */
  csrfSecret?: string;
  /** Base URL of the Policy Decision Service. Required unless `client` is given. */
  policyServiceUrl?: string;
  /** Service key for /v1/* on the PDS. Falls back to process.env.ZTF_SERVICE_KEY. */
  serviceApiKey?: string;
  /** Per-decision timeout. Default 2000 ms. */
  timeoutMs?: number;
  /** Inject a custom DecisionClient (tests, or an in-process engine). */
  client?: DecisionClient;
  /**
   * Extract the authenticated principal from the request. Must read ONLY data set by your
   * trusted authentication middleware, never raw client input. Default: req.user.
   */
  getPrincipal?: (req: Request) => unknown;
  /** Header used to correlate requests. Default "x-request-id". */
  requestIdHeader?: string;
  /** Forward failed-authentication signals (requests with credentials but no principal) to the PDS. */
  reportAuthFailures?: boolean;
  /** Called after every enforcement outcome. Errors thrown here are ignored. */
  onDecision?: (info: { req: Request; outcome: "allow" | "deny" | "unauthenticated" | "unavailable"; requestId: string }) => void;
}

interface ResolvedOptions {
  getPrincipal: (req: Request) => unknown;
  requestIdHeader: string;
  reportAuthFailures: boolean;
  onDecision?: ZtfOptions["onDecision"];
  verification?: VerificationOptions;
  security?: SecurityClient;
  csrfSecret?: string;
}

export interface RequireAccessOptions {
  /** Logical resource name, e.g. "orders". */
  resource: string;
  /** Action name, e.g. "read". */
  action: string;
  /**
   * Attributes of the resource being accessed, computed by YOUR code (e.g. { ownerId } after
   * loading a record). Never copy these from the request body or query string.
   */
  /** Sensitive route: require recent MFA. Needs `verification` to be configured on ztf(). */
  stepUp?: boolean;
  /** Require a short-lived, single-use X-ZTF-Step-Up-Grant bound to user/session/action/resource/resourceHash/device. */
  requireStepUpGrant?: boolean;
  resourceAttributes?: (req: Request) => Record<string, AttrPrimitive> | Promise<Record<string, AttrPrimitive>>;
}

/** HTTP header used to present a single-use step-up authorization grant. */
export const STEP_UP_GRANT_HEADER = "x-ztf-step-up-grant";

/** First value of a cookie, without pulling in a parser dependency. */
export function readCookie(req: Request, name: string): string | undefined {
  for (const part of (req.headers.cookie ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) {
      try { return decodeURIComponent(part.slice(i + 1).trim()); } catch { return undefined; }
    }
  }
  return undefined;
}

function evidence(req: Request, v: VerificationOptions, stepUp?: boolean, requireStepUpGrant?: boolean): VerificationEvidence {
  const a = req.ztfAuth;
  const device = readCookie(req, v.deviceCookie ?? "ztf_device");
  const grantHeader = req.headers[STEP_UP_GRANT_HEADER];
  const stepUpGrant = typeof grantHeader === "string" && grantHeader.length > 0 && grantHeader.length <= 256 ? grantHeader : undefined;
  return {
    requireSession: v.requireSession,
    deviceMode: v.deviceMode,
    ...(stepUp ? { stepUp } : {}),
    ...(requireStepUpGrant ? { requireStepUpGrant: true } : {}),
    ...(a?.sessionId ? { sessionId: a.sessionId.slice(0, 256) } : {}),
    ...(a?.tokenId ? { tokenId: a.tokenId.slice(0, 256) } : {}),
    ...(a?.issuedAt ? { tokenIssuedAt: a.issuedAt } : {}),
    ...(device && device.length <= 256 ? { deviceCredential: device } : {}),
    ...(stepUpGrant ? { stepUpGrant } : {})
  };
}

const SESSION_CODES = new Set(["DENY_SESSION_REQUIRED", "DENY_SESSION_INVALID", "DENY_TOKEN_REVOKED"]);

const NAME_RE = /^[A-Za-z0-9:_./-]{1,100}$/;

function errorBody(code: string, message: string, requestId: string, extra?: Record<string, unknown>) {
  return { error: { code, message, requestId, ...extra } };
}

/** Accepts { id | sub | userId, roles | role, attributes } and returns a strict Principal, or undefined. */
export function defaultGetPrincipal(req: Request): unknown {
  return (req as any).user;
}

function normalizePrincipal(raw: unknown): Principal | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const r = raw as Record<string, unknown>;
  const id = r.id ?? r.sub ?? r.userId;
  if (typeof id !== "string" || id.length === 0 || id.length > 256) return undefined;
  const rolesRaw = r.roles ?? (r.role !== undefined ? [r.role] : []);
  if (!Array.isArray(rolesRaw) || rolesRaw.length > 100) return undefined;
  if (!rolesRaw.every((x) => typeof x === "string" && x.length > 0 && x.length <= 128)) return undefined;
  const principal: Principal = { id, roles: rolesRaw as string[] };
  if (r.attributes !== undefined) {
    if (typeof r.attributes !== "object" || r.attributes === null || Array.isArray(r.attributes)) return undefined;
    const attrs: Record<string, AttrPrimitive> = {};
    for (const [k, v] of Object.entries(r.attributes)) {
      if (typeof v === "string" || typeof v === "boolean" || (typeof v === "number" && Number.isFinite(v))) attrs[k] = v;
      else return undefined; // unusable attribute value: treat the identity as invalid rather than guess
    }
    principal.attributes = attrs;
  }
  return principal;
}

/**
 * Installs ZTF-JS on an Express app. Mount it AFTER your authentication middleware and
 * BEFORE any route guarded by requireZtfAccess(). It does not block anything by itself.
 */
export function ztf(options: ZtfOptions = {}): RequestHandler {
  let client: DecisionClient;
  if (options.client) {
    client = options.client;
  } else {
    const url = options.policyServiceUrl ?? process.env.ZTF_PDS_URL;
    const key = options.serviceApiKey ?? process.env.ZTF_SERVICE_KEY;
    if (!url) throw new ZtfConfigError("ztf(): policyServiceUrl (or ZTF_PDS_URL) is required");
    if (!key) throw new ZtfConfigError("ztf(): serviceApiKey (or ZTF_SERVICE_KEY) is required");
    client = new PdsClient({ policyServiceUrl: url, serviceApiKey: key, timeoutMs: options.timeoutMs });
  }
  const resolved: ResolvedOptions = {
    getPrincipal: options.getPrincipal ?? defaultGetPrincipal,
    requestIdHeader: (options.requestIdHeader ?? "x-request-id").toLowerCase(),
    reportAuthFailures: options.reportAuthFailures ?? false,
    onDecision: options.onDecision,
    verification: options.verification,
    security: options.security,
    csrfSecret: options.csrfSecret
  };

  return (req: Request, res: Response, next: NextFunction) => {
    const requestId = resolveRequestId(req.headers[resolved.requestIdHeader]);
    req.ztf = { requestId, client, options: resolved };
    res.setHeader("X-Request-Id", requestId);
    next();
  };
}

function notify(req: Request, outcome: "allow" | "deny" | "unauthenticated" | "unavailable", requestId: string) {
  try { req.ztf?.options.onDecision?.({ req, outcome, requestId }); } catch { /* observer errors must not affect enforcement */ }
}

/**
 * Route guard. Allows the request to reach the next handler ONLY when the PDS returns an
 * explicit, well-formed ALLOW for (principal, resource, action).
 *
 *   401  no valid authenticated principal
 *   403  the PDS decided DENY (including default-deny)
 *   503  no decision could be obtained (PDS down, timeout, bad credentials, malformed reply)
 *   500  misconfiguration (ztf() not installed) or an unexpected error: still blocked
 */
export function requireZtfAccess(opts: RequireAccessOptions): RequestHandler {
  if (!opts || !NAME_RE.test(opts.resource ?? "") || !NAME_RE.test(opts.action ?? "")) {
    throw new ZtfConfigError("requireZtfAccess(): `resource` and `action` are required and must be simple names");
  }
  const { resource, action } = opts;

  return async (req: Request, res: Response, _next: NextFunction) => {
    const next = _next;
    const state = req.ztf;
    if (!state) {
      // The guard was reached without ztf() mounted before it: refuse rather than pass through.
      res.status(500).json(errorBody("ZTF_NOT_CONFIGURED", "Authorization is not configured for this route", "unknown"));
      return;
    }
    const { requestId } = state;

    try {
      const rawPrincipal = state.options.getPrincipal(req);
      const principal = normalizePrincipal(rawPrincipal);
      if (!principal) {
        if (state.options.reportAuthFailures && req.headers.authorization && state.client.reportAuthFailure) {
          state.client.reportAuthFailure({ requestId, sourceIp: req.ip }).catch(() => undefined);
        }
        notify(req, "unauthenticated", requestId);
        res.status(401).json(errorBody(
          rawPrincipal ? "ZTF_INVALID_IDENTITY" : "ZTF_AUTHENTICATION_REQUIRED",
          "Authentication required", requestId
        ));
        return;
      }

      const v = state.options.verification;
      if ((opts.stepUp || opts.requireStepUpGrant) && !v) {
        res.status(500).json(errorBody("ZTF_NOT_CONFIGURED", "Step-up requires continuous verification", requestId));
        return;
      }
      const resourceAttributes = opts.resourceAttributes ? await opts.resourceAttributes(req) : undefined;

      const decisionRequest: DecisionRequest = {
        requestId,
        principal,
        resource,
        action,
        ...(resourceAttributes ? { resourceAttributes } : {}),
        ...(v ? { verification: evidence(req, v, opts.stepUp, opts.requireStepUpGrant) } : {}),
        signals: {
          ...(req.ip ? { sourceIp: req.ip } : {}),
          ...(typeof req.headers["user-agent"] === "string" ? { userAgent: req.headers["user-agent"] } : {})
        }
      };

      let decision: DecisionResponse;
      try {
        decision = await state.client.decide(decisionRequest);
        // A PDS that ignored the evidence must not be mistaken for one that checked it.
        if (v && decision.decision === "ALLOW" && decision.verified !== true) throw new Error("verification not performed");
      } catch {
        notify(req, "unavailable", requestId);
        res.status(503).json(errorBody("ZTF_DECISION_UNAVAILABLE", "Authorization decision unavailable; request not permitted", requestId));
        return;
      }

      // Only an explicit ALLOW passes. Anything else, however odd, is treated as DENY.
      if (decision.decision !== "ALLOW") {
        notify(req, "deny", requestId);
        const [status, code, message] = SESSION_CODES.has(decision.reasonCode)
          ? [401, "ZTF_SESSION_INVALID", "Session is not valid"] as const
          : decision.reasonCode === "DENY_STEP_UP_REQUIRED"
            ? [403, "ZTF_STEP_UP_REQUIRED", "Additional verification is required"] as const
            : [403, "ZTF_ACCESS_DENIED", "Access denied"] as const;
        res.status(status).json(errorBody(code, message, requestId, { reasonCode: decision.reasonCode }));
        return;
      }

      state.decision = {
        decision: "ALLOW",
        policyId: decision.policyId,
        reasonCode: decision.reasonCode,
        riskLevel: decision.risk.level,
        cached: decision.cached,
        policyVersion: decision.policyVersion
      };
      notify(req, "allow", requestId);
    } catch {
      res.status(500).json(errorBody("ZTF_INTERNAL", "Authorization failed; request not permitted", requestId));
      return;
    }
    next();
  };
}

export { PdsClient };
