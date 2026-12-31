import { createHash, timingSafeEqual } from "node:crypto";
import type { NextFunction, Request, Response } from "express";
import { FailureLimiter, ZtfError } from "@ztfjs/sdk";

export { FailureLimiter };

export type AdminRole = "admin" | "auditor";

export interface AdminKey {
  /** Stable label recorded in audit events (never the secret). */
  id: string;
  key: string;
  /** "auditor" = read-only (policies, audit, stats). "admin" = everything incl. policy changes. */
  role: AdminRole;
}

const digest = (s: string) => createHash("sha256").update(s).digest();

function constantTimeMatch(candidate: string, expected: Buffer): boolean {
  return timingSafeEqual(digest(candidate), expected);
}

export function bearerToken(req: Request): string | undefined {
  const h = req.headers.authorization;
  if (typeof h !== "string") return undefined;
  const m = /^Bearer\s+(\S{1,512})$/i.exec(h);
  return m?.[1];
}

export interface Authenticator {
  service: (req: Request, res: Response, next: NextFunction) => void;
  admin: (minRole: AdminRole) => (req: Request, res: Response, next: NextFunction) => void;
}

export function createAuthenticator(serviceKeys: string[], adminKeys: AdminKey[]): Authenticator {
  const svc = serviceKeys.map(digest);
  const adm = adminKeys.map((k) => ({ id: k.id, role: k.role, d: digest(k.key) }));
  const limiter = new FailureLimiter();
  const ipOf = (req: Request) => req.ip ?? req.socket.remoteAddress ?? "unknown";

  return {
    service(req, _res, next) {
      const ip = ipOf(req);
      const token = bearerToken(req);
      // Compare against every key without short-circuiting on the first match.
      const ok = token !== undefined && svc.map((d) => constantTimeMatch(token, d)).some(Boolean);
      if (ok) return next(); // a valid key is never throttled
      if (limiter.blocked(ip)) return next(new ZtfError("ZTF_RATE_LIMITED", "Too many failed attempts", 429));
      limiter.fail(ip);
      next(new ZtfError("ZTF_AUTHENTICATION_REQUIRED", "Valid service credentials required", 401));
    },
    admin(minRole) {
      return (req, _res, next) => {
        const ip = ipOf(req);
        const token = bearerToken(req);
        const found = token === undefined ? undefined : adm.filter((k) => constantTimeMatch(token, k.d))[0];
        if (!found) {
          if (limiter.blocked(ip)) return next(new ZtfError("ZTF_RATE_LIMITED", "Too many failed attempts", 429));
          limiter.fail(ip);
          return next(new ZtfError("ZTF_AUTHENTICATION_REQUIRED", "Valid admin credentials required", 401));
        }
        if (minRole === "admin" && found.role !== "admin") {
          return next(new ZtfError("ZTF_FORBIDDEN", "This operation requires the admin role", 403));
        }
        (req as any).ztfAdmin = { id: found.id, role: found.role };
        next();
      };
    }
  };
}

export function adminOf(req: Request): { id: string; role: AdminRole } {
  return (req as any).ztfAdmin as { id: string; role: AdminRole };
}
