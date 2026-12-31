/**
 * "@ztfjs/express-mw/adapters": Universal, domain-independent identity adapters.
 *
 * Host applications remain authoritative for primary authentication, user storage,
 * password verification, and role definitions. These adapters strictly validate and
 * normalize verified identities into req.user, req.ztfAuth, and req.ztfIdentity.
 *
 * IMPORTANT: For OIDC / OAuth2 / JWT claims, cryptographic signature verification,
 * issuer (`iss`), audience (`aud`), expiry (`exp`), `nbf`, and `nonce` validation
 * MUST be performed by your trusted OIDC/JWT library BEFORE calling fromOidcClaims().
 */
import type { NextFunction, Request, RequestHandler, Response } from "express";
import type { AttrPrimitive } from "@ztfjs/sdk";
import { ZtfConfigError, ZtfError } from "@ztfjs/sdk";

export type AuthState =
  | "authenticated"
  | "mfa_verified"
  | "unauthenticated"
  | "locked"
  | "disabled"
  | "revoked";

export interface VerifiedIdentity {
  /** Host-authoritative user identifier (non-empty string, max 256 chars). */
  userId: string;
  /** Host-defined roles (no hardcoded role names). */
  roles: string[];
  /** Explicit lifecycle state. Only "authenticated" and "mfa_verified" are permitted. */
  authState: AuthState;
  /** Host authentication timestamp in epoch seconds (maps to req.ztfAuth.issuedAt). */
  authenticatedAt?: number;
  /** Optional server-side session identifier (maps to req.ztfAuth.sessionId). */
  sessionId?: string;
  /** Optional token identifier (maps to req.ztfAuth.tokenId). */
  tokenId?: string;
  /** Optional expiry in epoch seconds (maps to req.ztfAuth.expiresAt). */
  tokenExpiresAt?: number;
  /** Optional device association metadata (never replaces HttpOnly device cookie verification). */
  deviceId?: string;
  /** Whether MFA was completed for this authentication. */
  mfaVerified?: boolean;
  /** Optional MFA verification timestamp in epoch seconds. */
  mfaAt?: number;
  /** Optional method/provider tag (e.g. "password", "session", "oidc"). */
  authMethod?: string;
  /** Optional primitive-only ABAC attributes. */
  attributes?: Record<string, AttrPrimitive>;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      /** Normalized, validated identity snapshot populated by an identity adapter. */
      ztfIdentity?: VerifiedIdentity;
    }
  }
}

export interface IdentityAdapterOptions {
  /** Return 401 when no identity is present on the request. Default false (defer to requireZtfAccess). */
  rejectMissing?: boolean;
  /** Clock helper returning epoch seconds (for testing expiry). */
  nowSeconds?: () => number;
  /** Optional observer invoked when an identity is rejected (errors are ignored). */
  onRejected?: (req: Request, reason: string, status: 401 | 403) => void;
}

export interface OidcClaimsAdapterOptions extends IdentityAdapterOptions {
  /**
   * Required explicit attestation that the upstream middleware ALREADY verified the
   * token signature, issuer, audience, and expiry. Setting anything other than `true`
   * throws at startup.
   */
  claimsVerified: true;
  /** Extracts verified claims from the request. Default: req.auth ?? req.oidc?.user. */
  getClaims?: (req: Request) => unknown;
  /** Maps verified host OIDC claims into a VerifiedIdentity (or null/undefined to ignore). */
  mapClaims: (claims: Record<string, unknown>, req: Request) => VerifiedIdentity | null | undefined;
  /** Defense-in-depth issuer check (`claims.iss === expectedIssuer`). */
  expectedIssuer?: string;
  /** Defense-in-depth audience check (`claims.aud` equals or includes `expectedAudience`). */
  expectedAudience?: string;
  /** Require a numeric, unexpired `exp` claim. Default true. */
  requireExpiry?: boolean;
}

const VALID_STATES = new Set<AuthState>(["authenticated", "mfa_verified", "unauthenticated", "locked", "disabled", "revoked"]);
const BLOCKED_STATES = new Set<AuthState>(["locked", "disabled", "revoked"]);
const ATTR_KEY_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
// eslint-disable-next-line no-control-regex
const CTRL_RE = /[\u0000-\u001f\u007f]/;

const isPlainObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const cleanStr = (v: unknown, max: number): string | undefined =>
  typeof v === "string" && v.length > 0 && v.length <= max && !CTRL_RE.test(v) ? v : undefined;

export type IdentityNormalizationResult =
  | { ok: true; identity: VerifiedIdentity }
  | { ok: false; status: 401 | 403; code: "ZTF_INVALID_IDENTITY" | "ZTF_ACCESS_DENIED"; reason: string };

/** Strictly validates and normalizes a VerifiedIdentity payload. Fails closed on any anomaly. */
export function normalizeVerifiedIdentity(
  raw: unknown,
  nowSeconds: number = Math.floor(Date.now() / 1000)
): IdentityNormalizationResult {
  const invalid = (reason: string): IdentityNormalizationResult =>
    ({ ok: false, status: 401, code: "ZTF_INVALID_IDENTITY", reason });

  if (!isPlainObj(raw)) return invalid("identity must be an object");

  const userId = cleanStr(raw.userId, 256);
  if (!userId) return invalid("userId is missing or invalid");

  if (!Array.isArray(raw.roles) || raw.roles.length > 100) return invalid("roles must be an array (max 100)");
  const rolesSet = new Set<string>();
  for (const r of raw.roles) {
    const clean = cleanStr(r, 128);
    if (!clean) return invalid("roles contains an invalid entry");
    rolesSet.add(clean);
  }

  const state = raw.authState;
  if (typeof state !== "string" || !VALID_STATES.has(state as AuthState)) {
    return invalid("authState is missing or invalid");
  }
  if (BLOCKED_STATES.has(state as AuthState)) {
    return { ok: false, status: 403, code: "ZTF_ACCESS_DENIED", reason: `auth-state-${state}` };
  }
  if (state === "unauthenticated") return invalid("identity is unauthenticated");

  if (raw.mfaVerified !== undefined && typeof raw.mfaVerified !== "boolean") {
    return invalid("mfaVerified must be a boolean");
  }
  if (state === "mfa_verified" && raw.mfaVerified === false) {
    return invalid("inconsistent mfa_verified state with mfaVerified=false");
  }

  const out: VerifiedIdentity = {
    userId,
    roles: [...rolesSet],
    authState: state as AuthState
  };

  for (const k of ["sessionId", "tokenId", "deviceId", "authMethod"] as const) {
    if (raw[k] !== undefined) {
      const s = cleanStr(raw[k], 256);
      if (!s) return invalid(`${k} is invalid`);
      out[k] = s;
    }
  }
  for (const k of ["authenticatedAt", "tokenExpiresAt", "mfaAt"] as const) {
    if (raw[k] !== undefined) {
      const n = raw[k];
      if (typeof n !== "number" || !Number.isFinite(n) || n <= 0) return invalid(`${k} must be a positive epoch-seconds number`);
      out[k] = n;
    }
  }
  if (out.tokenExpiresAt !== undefined && out.tokenExpiresAt <= nowSeconds) {
    return invalid("identity token has expired");
  }
  if (raw.mfaVerified !== undefined) out.mfaVerified = raw.mfaVerified;

  if (raw.attributes !== undefined) {
    if (!isPlainObj(raw.attributes)) return invalid("attributes must be an object");
    const keys = Object.keys(raw.attributes);
    if (keys.length > 50) return invalid("attributes has too many keys (max 50)");
    const attrs: Record<string, AttrPrimitive> = Object.create(null);
    for (const k of keys) {
      if (!ATTR_KEY_RE.test(k) || k === "__proto__") return invalid(`invalid attribute key "${k}"`);
      const v = raw.attributes[k];
      if (typeof v === "string" && v.length <= 256 && !CTRL_RE.test(v)) attrs[k] = v;
      else if (typeof v === "boolean") attrs[k] = v;
      else if (typeof v === "number" && Number.isFinite(v)) attrs[k] = v;
      else return invalid(`attribute "${k}" must be a primitive value`);
    }
    out.attributes = { ...attrs };
  }

  return { ok: true, identity: out };
}

function clearIdentity(req: Request) {
  delete (req as any).user;
  delete req.ztfAuth;
  delete req.ztfIdentity;
}

function applyIdentity(req: Request, id: VerifiedIdentity) {
  (req as any).user = { id: id.userId, roles: [...id.roles], attributes: { ...(id.attributes ?? {}) } };
  req.ztfAuth = {
    sessionId: id.sessionId,
    tokenId: id.tokenId,
    issuedAt: id.authenticatedAt,
    expiresAt: id.tokenExpiresAt
  };
  req.ztfIdentity = id;
}

function reject(req: Request, res: Response, status: 401 | 403, code: string, message: string, reason: string, options: IdentityAdapterOptions) {
  clearIdentity(req);
  try { options.onRejected?.(req, reason, status); } catch { /* observer errors must not affect enforcement */ }
  res.status(status).json({ error: { code, message } });
}

/**
 * Core Express middleware adapting any trusted host identity resolver into
 * `req.user`, `req.ztfAuth`, and `req.ztfIdentity` with strict fail-closed validation.
 */
export function identityAdapter(
  resolve: (req: Request) => unknown | Promise<unknown>,
  options: IdentityAdapterOptions = {}
): RequestHandler {
  if (typeof resolve !== "function") throw new ZtfConfigError("identityAdapter(): resolve function is required");
  const nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));

  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const raw = await resolve(req);
      if (raw === undefined || raw === null) {
        if (options.rejectMissing) {
          return void reject(req, res, 401, "ZTF_AUTHENTICATION_REQUIRED", "Authentication required", "missing-identity", options);
        }
        clearIdentity(req);
        return next();
      }
      const result = normalizeVerifiedIdentity(raw, nowSeconds());
      if (!result.ok) {
        return void reject(req, res, result.status, result.code, result.status === 403 ? "Access denied" : "Invalid identity", result.reason, options);
      }
      applyIdentity(req, result.identity);
      next();
    } catch (err) {
      clearIdentity(req);
      if (err instanceof ZtfError && err.status >= 500) {
        res.status(503).json({ error: { code: "ZTF_SECURITY_UNAVAILABLE", message: "Identity verification unavailable" } });
        return;
      }
      reject(req, res, 401, "ZTF_INVALID_IDENTITY", "Invalid identity", err instanceof ZtfError ? err.message : "adapter-error", options);
    }
  };
}

/** Adapts an existing `req.user` populated by Passport or custom host auth middleware. */
export function fromExpressUser<T = unknown>(
  mapUser: (user: T, req: Request) => VerifiedIdentity | null | undefined,
  options: IdentityAdapterOptions = {}
): RequestHandler {
  if (typeof mapUser !== "function") throw new ZtfConfigError("fromExpressUser(): mapUser function is required");
  return identityAdapter((req) => {
    const user = (req as any).user;
    if (user === undefined || user === null) return undefined;
    return mapUser(user as T, req);
  }, options);
}

/** Adapts a server-side `req.session` (e.g. express-session) via a host-supplied mapper. */
export function fromExpressSession<T = Record<string, unknown>>(
  mapSession: (session: T, req: Request) => VerifiedIdentity | null | undefined,
  options: IdentityAdapterOptions = {}
): RequestHandler {
  if (typeof mapSession !== "function") throw new ZtfConfigError("fromExpressSession(): mapSession function is required");
  return identityAdapter((req) => {
    const session = (req as any).session;
    if (session === undefined || session === null) return undefined;
    if (!isPlainObj(session)) throw new ZtfError("ZTF_INVALID_IDENTITY", "session must be an object", 401);
    return mapSession(session as T, req);
  }, options);
}

/**
 * Adapts ALREADY-VERIFIED OIDC / OAuth2 claims into a VerifiedIdentity.
 *
 * SECURITY: Issuer (`iss`), audience (`aud`), signature, `exp`, `nbf`, and `nonce`
 * MUST be validated by your OIDC/JWT library before this adapter runs. Raw JWT strings
 * and unverified claims are strictly rejected.
 */
export function fromOidcClaims(options: OidcClaimsAdapterOptions): RequestHandler {
  if (options?.claimsVerified !== true) {
    throw new ZtfConfigError(
      "fromOidcClaims(): claimsVerified must be explicitly true; verify OIDC signature, issuer, audience and expiry first"
    );
  }
  if (typeof options.mapClaims !== "function") {
    throw new ZtfConfigError("fromOidcClaims(): mapClaims function is required");
  }
  const getClaims = options.getClaims ?? ((req: Request) => (req as any).auth ?? (req as any).oidc?.user);
  const nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  const requireExpiry = options.requireExpiry ?? true;

  return identityAdapter((req) => {
    const raw = getClaims(req);
    if (raw === undefined || raw === null) return undefined;
    if (!isPlainObj(raw)) throw new ZtfError("ZTF_INVALID_IDENTITY", "unverified or malformed OIDC claims", 401);
    if (options.expectedIssuer !== undefined && raw.iss !== options.expectedIssuer) {
      throw new ZtfError("ZTF_INVALID_IDENTITY", "OIDC issuer mismatch", 401);
    }
    if (options.expectedAudience !== undefined) {
      const aud = raw.aud;
      const matched = aud === options.expectedAudience || (Array.isArray(aud) && aud.includes(options.expectedAudience));
      if (!matched) throw new ZtfError("ZTF_INVALID_IDENTITY", "OIDC audience mismatch", 401);
    }
    if (requireExpiry) {
      if (typeof raw.exp !== "number" || !Number.isFinite(raw.exp) || raw.exp <= nowSeconds()) {
        throw new ZtfError("ZTF_INVALID_IDENTITY", "OIDC claims missing or expired exp", 401);
      }
    }
    return options.mapClaims(raw, req);
  }, options);
}
