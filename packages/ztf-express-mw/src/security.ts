/**
 * "@ztfjs/express-mw/security": XSS, CSRF, brute-force middleware and the
 * self-service routes for sessions, devices and MFA.
 */
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import express from "express";
import type { CookieOptions, NextFunction, Request, RequestHandler, Response, Router } from "express";
import helmet from "helmet";
import type { HelmetOptions } from "helmet";
import createDOMPurify from "dompurify";
import { JSDOM } from "jsdom";
import type { Actor, AttemptKey, AttemptLimits, AttemptVerdict, AttrPrimitive, SecurityClient, SecurityEventType, SessionInfo } from "@ztfjs/sdk";
import { FailureLimiter, ZtfError, resolveRequestId } from "@ztfjs/sdk";
import { readCookie } from "./index.js";

const fail = (res: Response, status: number, code: string, message: string, extra?: Record<string, unknown>) =>
  void res.status(status).json({ error: { code, message, ...extra } });

function report(req: Request, type: SecurityEventType, detail: string, client = req.ztf?.options.security) {
  client?.recordEvent({ type, detail, ip: req.ip, userId: (req as any).user?.id, requestId: req.ztf?.requestId })
    .catch(() => undefined); // the request is already being handled; reporting must not change the outcome
}

// ====================================================================== XSS
export type XssMode = "off" | "monitor" | "block";

export interface XssOptions {
  /** "monitor" (default) logs suspicious input; "block" rejects it with 400. Input is never rewritten. */
  mode?: XssMode;
  /** Helmet options, or false if you already set security headers. */
  headers?: HelmetOptions | false;
  /** Dot paths where markup is expected, e.g. "body.articleHtml". Sanitize those yourself. */
  allowHtmlFields?: string[];
}

const SUSPICIOUS: [string, RegExp][] = [
  ["script-tag", /<\s*\/?\s*script\b/i],
  ["event-handler", /<[a-z][^>]*[\s/"']on[a-z]{3,}\s*=/i],
  ["script-url", /(?:^|["'=(\s])\s*(?:javascript|vbscript)\s*:\s*\S/i],
  ["active-content", /<\s*(?:iframe|object|embed|base|meta)\b/i],
  ["data-html-url", /data\s*:\s*text\/html/i]
];

/** Heuristic DETECTION only. It is not an XSS defence: encode on output and keep CSP on. */
export function detectXss(value: unknown, allow: ReadonlySet<string> = new Set(), path = "", depth = 0): { field: string; rule: string }[] {
  if (depth > 8) return [{ field: path, rule: "excessive-nesting" }];
  if (typeof value === "string") {
    const hit = SUSPICIOUS.find(([, re]) => re.test(value));
    return hit ? [{ field: path, rule: hit[0] }] : [];
  }
  if (!value || typeof value !== "object") return [];
  return Object.entries(value).slice(0, 500).flatMap(([k, v]) => {
    const p = path ? `${path}.${k}` : k;
    return allow.has(p) ? [] : detectXss(v, allow, p, depth + 1);
  });
}

/** Security headers (CSP via Helmet) plus suspicious-input detection. Mount after body parsers. */
export function xssProtection(options: XssOptions = {}): RequestHandler {
  const mode = options.mode ?? "monitor";
  if (!["off", "monitor", "block"].includes(mode)) throw new ZtfError("ZTF_NOT_CONFIGURED", "invalid XSS mode");
  const allow = new Set(options.allowHtmlFields ?? []);
  const headers = options.headers === false ? undefined : helmet(options.headers ?? {
    contentSecurityPolicy: {
      directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'"], objectSrc: ["'none'"], baseUri: ["'none'"], frameAncestors: ["'none'"] }
    }
  });
  const inspect = (req: Request, res: Response, next: NextFunction) => {
    if (mode === "off") return next();
    const found = detectXss({ body: req.body, query: req.query }, allow);
    if (!found.length) return next();
    // Field names and rule ids only: never the submitted value.
    report(req, "XSS_DETECTED", `mode=${mode} ${found.slice(0, 5).map((f) => `${f.field.slice(0, 40)}:${f.rule}`).join(",")}`);
    if (mode === "block") return fail(res, 400, "ZTF_XSS_BLOCKED", "Request contains disallowed content");
    next();
  };
  return (req, res, next) => (headers ? headers(req, res, (err) => (err ? next(err) : inspect(req, res, next))) : inspect(req, res, next));
}

/** Encode untrusted text for HTML element content and QUOTED attribute values. */
export function escapeHtml(s: unknown): string {
  return String(s).replace(/[&<>"'`]/g, (c) => `&#${c.charCodeAt(0)};`);
}
/** Embed data inside a <script> block without allowing it to close the block. */
export function jsonForScript(v: unknown): string {
  return (JSON.stringify(v) ?? "null").replace(/[<>&\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}
/** Allow only http(s), mailto and same-site relative URLs; everything else becomes "#". */
export function safeUrl(url: string): string {
  try {
    const u = new URL(url, "https://relative.invalid");
    return ["http:", "https:", "mailto:"].includes(u.protocol) ? url : "#";
  } catch { return "#"; }
}

let purifier: ReturnType<typeof createDOMPurify> | undefined;
/** For fields where HTML is intentionally accepted (DOMPurify on jsdom). */
export function sanitizeHtml(dirty: string): string {
  purifier ??= createDOMPurify(new JSDOM("").window as any);
  return purifier.sanitize(String(dirty), { USE_PROFILES: { html: true }, FORBID_TAGS: ["style", "form", "input", "button"], FORBID_ATTR: ["style"] });
}

/** Schema validation with Zod (or any object with safeParse). Replaces req.body with the parsed value. */
export function validateBody(schema: { safeParse(v: unknown): any }): RequestHandler {
  return (req, res, next) => {
    const r = schema.safeParse(req.body);
    if (!r.success) {
      return fail(res, 400, "ZTF_INVALID_REQUEST", "Request body is invalid",
        { fields: r.error.issues.map((i: any) => ({ path: i.path.join("."), message: i.message })) });
    }
    req.body = r.data;
    next();
  };
}

// ====================================================================== CSRF
export interface CsrfOptions {
  /** >= 32 chars. Defaults to the csrfSecret given to ztf(). */
  secret?: string;
  cookieName?: string;
  headerName?: string;
  ttlSeconds?: number;
  methods?: string[];
  /** Exact origins allowed. Default: the request's own origin (set "trust proxy" behind a proxy). */
  allowedOrigins?: string[];
  /** Accept requests with neither Origin nor Referer (the token is still required). Default false. */
  allowMissingOrigin?: boolean;
  /** Exact paths to skip, e.g. signature-verified webhooks. */
  ignorePaths?: string[];
  /** Skip requests authenticated by a Bearer header that carry no other cookies. Default true. */
  skipBearer?: boolean;
  /** Ties a token to a session; a new value rotates the token. Default: the verified token's session id. */
  sessionBinding?: (req: Request) => string;
  cookie?: CookieOptions;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      /** Returns a valid CSRF token (setting the cookie). Send it back in the X-CSRF-Token header. */
      csrfToken?: () => string;
    }
  }
}

const eq = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const originOf = (u: string) => { try { return new URL(u).origin; } catch { return "invalid"; } };

export function csrfProtection(options: CsrfOptions = {}): RequestHandler {
  if (options.secret !== undefined && options.secret.length < 32) throw new ZtfError("ZTF_NOT_CONFIGURED", "CSRF secret must be at least 32 characters");
  const cookieName = options.cookieName ?? "ztf_csrf";
  const headerName = (options.headerName ?? "x-csrf-token").toLowerCase();
  const ttl = options.ttlSeconds ?? 3600;
  const methods = new Set((options.methods ?? ["POST", "PUT", "PATCH", "DELETE"]).map((m) => m.toUpperCase()));
  const cookie: CookieOptions = { httpOnly: true, secure: true, sameSite: "strict", path: "/", ...options.cookie, maxAge: ttl * 1000 };
  const binding = options.sessionBinding ?? ((req: Request) => req.ztfAuth?.sessionId ?? "");

  return (req, res, next) => {
    const secret = options.secret ?? req.ztf?.options.csrfSecret;
    if (!secret || secret.length < 32) return fail(res, 500, "ZTF_NOT_CONFIGURED", "CSRF protection has no secret");
    const mac = (nonce: string, exp: string, bind: string) => createHmac("sha256", secret).update(JSON.stringify([nonce, exp, bind])).digest("base64url");
    const valid = (token: string, bind: string) => {
      const [nonce, exp, sig] = token.split(".");
      return !!nonce && !!exp && !!sig && eq(sig, mac(nonce, exp, bind)) && Number(exp) > Date.now();
    };
    let issued: string | undefined;
    req.csrfToken = () => {
      const bind = binding(req);
      const current = issued ?? readCookie(req, cookieName);
      // Reuse while it has over half its life left, so parallel tabs keep working.
      if (current && valid(current, bind) && Number(current.split(".")[1]) - Date.now() > ttl * 500) return current;
      const nonce = randomBytes(18).toString("base64url");
      const exp = String(Date.now() + ttl * 1000);
      issued = `${nonce}.${exp}.${mac(nonce, exp, bind)}`;
      res.cookie(cookieName, issued, cookie);
      return issued;
    };

    if (!methods.has(req.method) || options.ignorePaths?.includes(req.path)) return next();
    const otherCookies = (req.headers.cookie ?? "").split(";")
      .map((c) => c.split("=")[0]!.trim()).filter((n) => n && n !== cookieName && n !== "ztf_device");
    if ((options.skipBearer ?? true) && /^Bearer\s+\S+$/i.test(req.headers.authorization ?? "") && otherCookies.length === 0) return next();

    const reject = (why: string) => {
      report(req, "CSRF_REJECTED", `${why} ${req.method} ${req.path}`);
      fail(res, 403, "ZTF_CSRF_INVALID", "CSRF validation failed", { reason: why });
    };
    const source = req.headers.origin ?? (req.headers.referer ? originOf(req.headers.referer) : undefined);
    if (source === undefined) {
      if (!options.allowMissingOrigin) return reject("missing-origin");
    } else {
      const allowed = options.allowedOrigins ?? [`${req.protocol}://${req.get("host")}`];
      if (!allowed.includes(source)) return reject("bad-origin");
    }
    const sent = req.headers[headerName] ?? (req.body as any)?._csrf;
    const stored = readCookie(req, cookieName);
    if (typeof sent !== "string" || !stored) return reject("missing-token");
    if (!eq(sent, stored) || !valid(sent, binding(req))) return reject("invalid-or-expired-token");
    next();
  };
}

// ====================================================================== brute force
export interface RateLimitOptions {
  /** Separate budget per endpoint family. Default: the request path. */
  scope?: string;
  /** The account being targeted. Default: body.username / body.email. Mount a body parser first. */
  account?: (req: Request) => string | undefined;
  /** When true, treat the returned account identifier as already canonicalized (case preserved). Default false. */
  canonicalAccount?: boolean;
  limits?: Partial<AttemptLimits>;
  /** Response statuses that mean "attempt failed". Default [401, 403]. Success is any status < 400. */
  failureStatuses?: number[];
  /** Count every request, even successful ones. Use for password reset / OTP sending endpoints. */
  countAll?: boolean;
  /** If the shared counter is unreachable: "deny" (503, default) or "local" (stricter per-process limit). */
  onStoreError?: "deny" | "local";
  /** Emit privacy-safe LOGIN_FAILED security events on failure statuses. Defaults true for login/signin/auth scopes. */
  emitLoginFailed?: boolean;
  client?: SecurityClient;
}

export function rateLimitProtection(options: RateLimitOptions = {}): RequestHandler {
  const local = new FailureLimiter(options.limits?.maxPerPair ?? 5, (options.limits?.windowSeconds ?? 900) * 1000);
  const failures = new Set(options.failureStatuses ?? [401, 403]);
  return async (req, res, next) => {
    const client = options.client ?? req.ztf?.options.security;
    if (!client) return fail(res, 500, "ZTF_NOT_CONFIGURED", "Rate limiting is not configured");
    const account = options.account ? options.account(req) : (req.body as any)?.username ?? (req.body as any)?.email;
    // A non-string account must not slip past the per-account limit (apps often coerce it back to a string).
    if (account !== undefined && account !== null && typeof account !== "string") {
      return fail(res, 400, "ZTF_INVALID_REQUEST", "Account field must be a string");
    }
    const key: AttemptKey = {
      scope: options.scope ?? req.baseUrl + (req.route?.path ?? req.path), ip: req.ip ?? "unknown",
      ...(typeof account === "string" && account
        ? { account: account.slice(0, 320), ...(options.canonicalAccount ? { canonical: true } : {}) }
        : {})
    };
    const tooMany = (seconds: number) => {
      res.setHeader("Retry-After", String(seconds));
      fail(res, 429, "ZTF_RATE_LIMITED", "Too many attempts", { retryAfterSeconds: seconds });
    };
    let degraded = false;
    let delayMs = 0;
    try {
      const v = await client.attemptCheck(key, options.limits);
      if (!v.allowed) return tooMany(v.retryAfterSeconds);
      delayMs = v.delayMs;
    } catch {
      if ((options.onStoreError ?? "deny") === "deny") return fail(res, 503, "ZTF_SECURITY_UNAVAILABLE", "Cannot verify attempt limits; try again later");
      degraded = true;
    }
    const localKeys = [`${key.scope}|${key.ip}`, ...(key.account ? [`${key.scope}|a|${key.canonical ? key.account : key.account.toLowerCase()}`] : [])];
    if (degraded) {
      const wait = Math.max(...localKeys.map((k) => local.retryAfterSeconds(k)));
      if (wait > 0) return tooMany(wait);
      localKeys.forEach((k) => local.fail(k)); // counted up front, like the shared guard
    }
    const emitLoginFailed = options.emitLoginFailed ?? /login|signin|auth/i.test(key.scope);
    res.once("finish", () => {
      if (failures.has(res.statusCode)) {
        req.ztf?.client.reportAuthFailure?.({ requestId: resolveRequestId(req.ztf.requestId), sourceIp: req.ip }).catch(() => undefined);
        // Never include raw submitted username/password so mistyped passwords cannot leak into audit logs.
        if (emitLoginFailed) report(req, "LOGIN_FAILED", `scope=${key.scope.slice(0, 60)} status=${res.statusCode}`, client);
      } else if (res.statusCode < 400 && !options.countAll) {
        if (degraded) localKeys.forEach((k) => local.reset(k));
        else client.attemptSuccess(key).catch(() => undefined);
      }
    });
    if (delayMs > 0) await new Promise((r) => setTimeout(r, delayMs));
    next();
  };
}

export interface LoginFailureHookOptions {
  /** Endpoint family budget (e.g. "login", "otp", "password-reset"). Default: "login". */
  scope?: string;
  /** Account identifier (username/email/canonical ID). Keyed HMAC-SHA256 hashed server-side; never logged raw. */
  account?: string;
  /** When true, `account` is already canonicalized by the host app (case preserved). Default false (trimmed & lowercased). */
  canonical?: boolean;
  /** Optional limit overrides for this call. */
  limits?: Partial<AttemptLimits>;
  /** Optional non-sensitive reason code (e.g. "bad_credentials"). Never pass passwords or raw usernames. */
  reason?: string;
  client?: SecurityClient;
}

export interface LoginSuccessHookOptions {
  /** Endpoint family budget matching the failure hook. Default: "login". */
  scope?: string;
  /** Account identifier used in failed-attempt tracking (hashed server-side). */
  account?: string;
  /** When true, `account` is already canonicalized by the host app (case preserved). Default false (trimmed & lowercased). */
  canonical?: boolean;
  /** Verified user ID (set only AFTER primary authentication succeeded). */
  userId?: string;
  /** Emit a LOGIN_SUCCEEDED security event. Default true. */
  emitEvent?: boolean;
  client?: SecurityClient;
}

const safeTag = (v: string, max: number) => v.replace(/[^A-Za-z0-9._:/-]/g, "").slice(0, max);

function loginAttemptKey(req: Request, scope: string | undefined, account: unknown, canonical = false): AttemptKey {
  if (account !== undefined && account !== null && typeof account !== "string") {
    throw new ZtfError("ZTF_INVALID_REQUEST", "Account identifier must be a string", 400);
  }
  const normalized = typeof account === "string"
    ? (canonical ? account : account.trim().toLowerCase()).slice(0, 320)
    : "";
  return {
    scope: safeTag(scope ?? "login", 64) || "login",
    ip: req.ip ?? "unknown",
    ...(normalized ? { account: normalized, ...(canonical ? { canonical: true } : {}) } : {})
  };
}

/** Sends HTTP 429 with Retry-After when an AttemptVerdict denies further attempts. Returns true if response was sent. */
export function sendRateLimit(res: Response, verdict: AttemptVerdict): boolean {
  if (verdict.allowed) return false;
  res.setHeader("Retry-After", String(verdict.retryAfterSeconds));
  fail(res, 429, "ZTF_RATE_LIMITED", "Too many attempts", { retryAfterSeconds: verdict.retryAfterSeconds });
  return true;
}

/**
 * Reusable host-application hook for failed authentication attempts.
 * Atomically checks/increments Redis counters (errors propagate so callers fail closed),
 * emits a privacy-safe LOGIN_FAILED event (never raw passwords/usernames), and returns the verdict.
 */
export async function reportLoginFailure(req: Request, options: LoginFailureHookOptions = {}): Promise<AttemptVerdict> {
  const client = options.client ?? req.ztf?.options.security;
  if (!client) throw new ZtfError("ZTF_NOT_CONFIGURED", "Brute-force protection is not configured", 500);
  const key = loginAttemptKey(req, options.scope, options.account, options.canonical);
  const verdict = await client.attemptCheck(key, options.limits);
  const reason = options.reason ? ` reason=${safeTag(options.reason, 40)}` : "";
  req.ztf?.client.reportAuthFailure?.({ requestId: resolveRequestId(req.ztf.requestId), sourceIp: req.ip }).catch(() => undefined);
  report(req, "LOGIN_FAILED", `scope=${key.scope} allowed=${verdict.allowed}${reason}`, client);
  return verdict;
}

/**
 * Reusable host-application hook for successful authentication.
 * Resets pair/account failure counters (never lifting an active lockout and never pushing IP counters below 0),
 * emits LOGIN_SUCCEEDED (when emitEvent !== false), and propagates store errors so callers fail closed.
 */
export async function reportLoginSuccess(req: Request, options: LoginSuccessHookOptions = {}): Promise<void> {
  const client = options.client ?? req.ztf?.options.security;
  if (!client) throw new ZtfError("ZTF_NOT_CONFIGURED", "Brute-force protection is not configured", 500);
  const key = loginAttemptKey(req, options.scope, options.account, options.canonical);
  await client.attemptSuccess(key);
  if (options.emitEvent !== false) {
    await client.recordEvent({
      type: "LOGIN_SUCCEEDED",
      ...(typeof options.userId === "string" && options.userId ? { userId: options.userId.slice(0, 256) } : {}),
      ip: req.ip,
      detail: `scope=${key.scope}`,
      requestId: req.ztf?.requestId
    });
  }
}

// ====================================================================== sessions, devices, MFA
export interface SecurityRoutesOptions {
  client?: SecurityClient;
  deviceCookie?: string;
  cookie?: CookieOptions;
  /** Optional server-side resolver for canonical resourceAttributes during step-up challenge issuance. */
  resolveStepUpResourceAttributes?: (
    req: Request,
    input: { resource: string; action: string }
  ) => Record<string, AttrPrimitive> | Promise<Record<string, AttrPrimitive>>;
}

export function actorFrom(req: Request): Actor | undefined {
  const user = (req as any).user;
  const userId = user?.id ?? user?.sub ?? user?.userId;
  if (typeof userId !== "string" || !userId) return undefined;
  return {
    userId, sessionId: req.ztfAuth?.sessionId, tokenId: req.ztfAuth?.tokenId, tokenIssuedAt: req.ztfAuth?.issuedAt,
    ip: req.ip, userAgent: req.headers["user-agent"]
  };
}

/** Call AFTER verifying the password; put the returned sessionId in your token as `sid`. */
export function startSession(req: Request, userId: string, client = req.ztf?.options.security, deviceCookie = "ztf_device"): Promise<SessionInfo> {
  if (!client) return Promise.reject(new ZtfError("ZTF_NOT_CONFIGURED", "Session security is not configured"));
  const rawDevice = readCookie(req, deviceCookie);
  const deviceCredential = rawDevice && rawDevice.length <= 256 ? rawDevice : undefined;
  return client.createSession({ userId, ip: req.ip, userAgent: req.headers["user-agent"], ...(deviceCredential ? { deviceCredential } : {}) });
}

export function securityRoutes(options: SecurityRoutesOptions = {}): Router {
  const router = express.Router();
  router.use(express.json({ limit: "16kb" }));
  const deviceCookie = options.deviceCookie ?? "ztf_device";

  const handle = (run: (c: SecurityClient, actor: Actor, req: Request, res: Response) => Promise<unknown>): RequestHandler =>
    async (req, res) => {
      const client = options.client ?? req.ztf?.options.security;
      const actor = actorFrom(req);
      if (!client) return fail(res, 500, "ZTF_NOT_CONFIGURED", "Security features are not configured");
      if (!actor) return fail(res, 401, "ZTF_AUTHENTICATION_REQUIRED", "Authentication required");
      res.setHeader("Cache-Control", "no-store");
      try {
        res.json((await run(client, actor, req, res)) ?? { ok: true });
      } catch (e) {
        if (e instanceof ZtfError && e.status < 500) return fail(res, e.status, e.code, e.message);
        fail(res, 503, "ZTF_SECURITY_UNAVAILABLE", "Security service unavailable");
      }
    };

  router.get("/csrf-token", (req, res) => {
    if (!req.csrfToken) return fail(res, 404, "ZTF_NOT_CONFIGURED", "csrfProtection() is not mounted");
    res.setHeader("Cache-Control", "no-store");
    res.json({ csrfToken: req.csrfToken() });
  });
  router.post("/logout", handle(async (c, a, req) => { await c.logout({ ...a, tokenExpiresAt: req.ztfAuth?.expiresAt }); }));
  router.get("/sessions", handle(async (c, a) => ({ sessions: await c.listOwnSessions(a) })));
  router.delete("/sessions/:id", handle(async (c, a, req) => { await c.revokeOwnSession(a, String(req.params.id)); }));
  router.get("/devices", handle(async (c, a) => ({ devices: await c.listOwnDevices(a) })));
  router.get("/devices/approvals", handle(async (c, a) => ({ approvals: await c.listDeviceApprovals(a) })));
  router.post("/devices/approvals/:challengeId/approve", handle(async (c, a, req) => {
    const approverDeviceCredential = readCookie(req, deviceCookie);
    return {
      device: await c.approveDeviceWithChallenge(a, String(req.params.challengeId), {
        ...(typeof req.body?.pairingCode === "string" ? { pairingCode: req.body.pairingCode } : {}),
        ...(typeof req.body?.challengeToken === "string" ? { challengeToken: req.body.challengeToken } : {}),
        ...(approverDeviceCredential ? { approverDeviceCredential } : {})
      })
    };
  }));
  router.post("/devices/approvals/:challengeId/verify-totp", handle(async (c, a, req) => ({
    device: await c.verifyDeviceApprovalTotp(a, String(req.params.challengeId), {
      code: String(req.body?.code ?? ""),
      ...(typeof req.body?.challengeToken === "string" ? { challengeToken: req.body.challengeToken } : {})
    })
  })));
  router.delete("/devices/approvals/:challengeId", handle(async (c, a, req) => {
    await c.cancelDeviceApproval(a, String(req.params.challengeId));
  }));
  router.post("/devices", handle(async (c, a, req, res) => {
    const { device, credential } = await c.registerDevice(a, req.body?.name);
    // The credential goes ONLY into an HttpOnly cookie, never into the response body.
    res.cookie(deviceCookie, credential, { httpOnly: true, secure: true, sameSite: "strict", path: "/", maxAge: 365 * 86_400_000, ...options.cookie });
    return { device };
  }));
  router.post("/devices/:id/approval-challenge", handle(async (c, a, req) => {
    const pendingCred = readCookie(req, deviceCookie);
    return c.requestDeviceApproval(a, String(req.params.id), pendingCred);
  }));
  router.delete("/devices/:id", handle(async (c, a, req) => { await c.revokeOwnDevice(a, String(req.params.id)); }));
  router.post("/step-up/challenges", handle(async (c, a, req) => {
    const deviceCredential = readCookie(req, deviceCookie);
    const resource = String(req.body?.resource ?? "");
    const action = String(req.body?.action ?? "");
    const resourceAttributes = options.resolveStepUpResourceAttributes
      ? await options.resolveStepUpResourceAttributes(req, { resource, action })
      : req.body?.resourceAttributes;
    return c.requestStepUpChallenge(a, {
      resource,
      action,
      ...(resourceAttributes !== undefined ? { resourceAttributes } : {}),
      ...(deviceCredential ? { deviceCredential } : {})
    });
  }));
  router.post("/step-up/challenges/:challengeId/verify", handle(async (c, a, req) => {
    const deviceCredential = readCookie(req, deviceCookie);
    return c.verifyStepUpChallenge(a, String(req.params.challengeId), {
      method: req.body?.method,
      ...(typeof req.body?.code === "string" ? { code: req.body.code } : {}),
      ...(typeof req.body?.challengeToken === "string" ? { challengeToken: req.body.challengeToken } : {}),
      ...(deviceCredential ? { deviceCredential } : {})
    });
  }));
  router.delete("/step-up/challenges/:challengeId", handle(async (c, a, req) => {
    await c.cancelStepUpChallenge(a, String(req.params.challengeId));
  }));
  router.post("/mfa/enroll", handle((c, a) => c.mfaEnroll(a)));
  router.post("/mfa/confirm", handle(async (c, a, req) => { await c.mfaConfirm(a, String(req.body?.code)); }));
  router.post("/mfa/verify", handle(async (c, a, req) => { await c.mfaVerify(a, String(req.body?.code)); }));
  return router;
}
