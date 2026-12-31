/**
 * Optional helper: verify a Bearer JWT and expose it as `req.user` for ztf().
 * Requires the optional peer dependency `jsonwebtoken`. Any authentication system
 * works with ZTF-JS; this is just a convenience for apps that use JWTs.
 */
import type { NextFunction, Request, RequestHandler, Response } from "express";
import jwt from "jsonwebtoken";
import type { Algorithm, Secret } from "jsonwebtoken";
import { ZtfConfigError } from "@ztfjs/sdk";
import { readCookie } from "./index.js";

export interface JwtAuthOptions {
  /** HMAC secret or PEM public key. */
  secret: Secret;
  /** Accepted algorithms. REQUIRED (no default) so "alg" confusion is impossible by omission. */
  algorithms: Algorithm[];
  issuer?: string;
  audience?: string;
  /** Claim holding roles (string or array). Default "roles". */
  rolesClaim?: string;
  /** Claims copied into principal.attributes (primitives only). */
  attributeClaims?: string[];
  /** Called with a reason when a presented token is rejected. */
  onFailure?: (req: Request, reason: string) => void;
  /** Also accept the token from this cookie (set it HttpOnly + Secure + SameSite, and use csrfProtection()). */
  cookieName?: string;
  /** Reject tokens without `exp`. Default false for backward compatibility. */
  requireExpiry?: boolean;
}

export function jwtAuth(options: JwtAuthOptions): RequestHandler {
  if (!options?.secret) throw new ZtfConfigError("jwtAuth(): secret is required");
  if (!options.algorithms?.length) throw new ZtfConfigError("jwtAuth(): algorithms must be listed explicitly");
  if (options.algorithms.some((a) => (a as string) === "none")) throw new ZtfConfigError('jwtAuth(): "none" is not allowed');
  const rolesClaim = options.rolesClaim ?? "roles";

  return (req: Request, _res: Response, next: NextFunction) => {
    const header = req.headers.authorization;
    const m = typeof header === "string" ? /^Bearer\s+(\S+)$/i.exec(header) : null;
    const token = m?.[1] ?? (options.cookieName ? readCookie(req, options.cookieName) : undefined);
    if (!token) return next(); // no credentials presented: leave unauthenticated (ztf guard will return 401)
    try {
      const claims = jwt.verify(token, options.secret, {
        algorithms: options.algorithms,
        issuer: options.issuer,
        audience: options.audience
      }) as Record<string, unknown>;
      const rolesRaw = claims[rolesClaim];
      const roles = Array.isArray(rolesRaw) ? rolesRaw : typeof rolesRaw === "string" ? [rolesRaw] : [];
      const attributes: Record<string, string | number | boolean> = {};
      for (const k of options.attributeClaims ?? []) {
        const v = claims[k];
        if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") attributes[k] = v;
      }
      if (options.requireExpiry && typeof claims.exp !== "number") throw Object.assign(new Error(), { name: "MissingExpiry" });
      (req as any).user = { id: claims.sub, roles, attributes };
      req.ztfAuth = {
        sessionId: typeof claims.sid === "string" ? claims.sid : undefined,
        tokenId: typeof claims.jti === "string" ? claims.jti : undefined,
        issuedAt: typeof claims.iat === "number" ? claims.iat : undefined,
        expiresAt: typeof claims.exp === "number" ? claims.exp : undefined
      };
    } catch (err) {
      options.onFailure?.(req, (err as Error).name);
      // Invalid token: req.user stays unset.
    }
    next();
  };
}
