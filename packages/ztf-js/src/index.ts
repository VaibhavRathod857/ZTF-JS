/**
 * The `ZTF` facade. It wires the existing PEP and Policy Decision Service together
 * with secure defaults; it contains no second authentication or policy engine.
 */
import { createHmac } from "node:crypto";
import type { RequestHandler, Request, Router } from "express";
import { ztf } from "@ztfjs/express-mw";
import type { ZtfOptions } from "@ztfjs/express-mw";
import { jwtAuth } from "@ztfjs/express-mw/jwt";
import type { JwtAuthOptions } from "@ztfjs/express-mw/jwt";
import { reportLoginFailure, reportLoginSuccess, securityRoutes, startSession } from "@ztfjs/express-mw/security";
import type { LoginFailureHookOptions, LoginSuccessHookOptions } from "@ztfjs/express-mw/security";
import {
  AuditLogger, DecisionService, MemoryAuditStore, MemoryDecisionCache, MemoryPolicyStore, MemorySecurityStore,
  RedisSecurityStore, RiskAssessor, SecurityService
} from "@ztfjs/policy-service";
import type { AuditStore, RiskConfig, SecurityConfig, SecurityStore } from "@ztfjs/policy-service";
import type { DeviceMode, Policy, SecurityClient } from "@ztfjs/sdk";
import { ZtfConfigError, parsePolicyDocument } from "@ztfjs/sdk";
import { PdsClient, createPdsSecurityClient } from "@ztfjs/sdk/server";

export * from "@ztfjs/express-mw";
export * from "@ztfjs/express-mw/security";
export * from "@ztfjs/express-mw/adapters";
export { jwtAuth } from "@ztfjs/express-mw/jwt";
export type { JwtAuthOptions } from "@ztfjs/express-mw/jwt";
export { ZtfError } from "@ztfjs/sdk";

export interface ZTFSecurityToggles {
  /** Master switch for per-request session and device verification. Default true. */
  continuousVerification?: boolean;
  /** true = "step-up" for unregistered devices. Default true. */
  deviceTrust?: boolean | DeviceMode;
  /** Require a server-side session (`sid` claim). Default true. */
  sessionSecurity?: boolean;
}

export interface ZTFOptions {
  jwtSecret: string;
  jwt?: Partial<Omit<JwtAuthOptions, "secret">>;
  security?: ZTFSecurityToggles;
  /** Remote mode: use a running policy service. */
  policyServiceUrl?: string;
  serviceApiKey?: string;
  /** Embedded mode (no policyServiceUrl): policies are required; default deny applies. */
  policies?: Policy[];
  redisUrl?: string;
  securityStore?: SecurityStore;
  auditStore?: AuditStore;
  sessions?: Partial<SecurityConfig>;
  /** Optional configurable risk engine thresholds, weights, and riskActions (defaults preserve existing behavior). */
  risk?: Partial<RiskConfig>;
  mfaKey?: string;
  challengeKey?: string;
  /** Dedicated HMAC-SHA256 secret for brute-force account hashing (>= 32 chars). Derived via HMAC from jwtSecret when omitted. */
  accountHashKey?: string;
  /** Default: derived from jwtSecret. */
  csrfSecret?: string;
}

export class ZTF {
  /** Sessions, devices, MFA and rate limits (in-process service or remote client). */
  readonly security: SecurityClient;
  private readonly chain: RequestHandler[];
  private readonly closers: (() => Promise<void>)[] = [];

  constructor(options: ZTFOptions) {
    if (!options.jwtSecret || options.jwtSecret.length < 32) throw new ZtfConfigError("jwtSecret must be at least 32 characters");
    const t = options.security ?? {};
    const on = t.continuousVerification !== false;
    const deviceMode: DeviceMode = !on || t.deviceTrust === false ? "off"
      : t.deviceTrust === true || t.deviceTrust === undefined ? "step-up" : t.deviceTrust;
    const pep: ZtfOptions = {
      csrfSecret: options.csrfSecret ?? `csrf:${options.jwtSecret}`,
      ...(on ? { verification: { requireSession: t.sessionSecurity !== false, deviceMode } } : {})
    };

    if (options.policyServiceUrl) {
      if (!options.serviceApiKey) throw new ZtfConfigError("serviceApiKey is required with policyServiceUrl");
      const cfg = { policyServiceUrl: options.policyServiceUrl, serviceApiKey: options.serviceApiKey };
      pep.client = new PdsClient(cfg);
      this.security = createPdsSecurityClient(cfg);
    } else {
      const parsed = parsePolicyDocument({ policies: options.policies ?? [] });
      if (!parsed.valid) throw new ZtfConfigError(`invalid policies: ${parsed.errors.join("; ")}`);
      let store = options.securityStore;
      if (!store && options.redisUrl) {
        const redis = new RedisSecurityStore(options.redisUrl);
        this.closers.push(() => redis.close());
        store = redis;
      }
      if (!store) {
        process.emitWarning("ZTF: no redisUrl; sessions, devices and rate limits are in memory (single process, lost on restart)");
        store = new MemorySecurityStore();
      }
      const audit = new AuditLogger(options.auditStore ?? new MemoryAuditStore());
      const risk = new RiskAssessor(options.risk);
      let accountHashKey = options.accountHashKey;
      if (accountHashKey === undefined) {
        if (store.name !== "memory") {
          process.emitWarning("ZTF: accountHashKey not set; deriving HMAC key from jwtSecret. Set a dedicated accountHashKey in production for independent rotation.");
        }
        accountHashKey = createHmac("sha256", options.jwtSecret).update("ztf:account-hash:v1").digest("hex");
      }
      const security = new SecurityService(store, audit, risk, {
        ...options.sessions,
        mfaKey: options.mfaKey,
        challengeKey: options.challengeKey ?? options.mfaKey ?? `dchal:${options.jwtSecret}`,
        accountHashKey
      });
      const service = new DecisionService({
        store: new MemoryPolicyStore(parsed.value ?? []), cache: new MemoryDecisionCache(30), audit, risk, security
      });
      pep.client = {
        decide: (r) => service.decide(r),
        reportAuthFailure: (e) => service.recordAuthFailure(e)
      };
      this.security = security;
    }
    pep.security = this.security;

    const auth = jwtAuth({ algorithms: ["HS256"], requireExpiry: true, ...options.jwt, secret: options.jwtSecret });
    this.chain = [auth, ztf(pep)];
  }

  /** Verified JWT authentication followed by the ZTF enforcement point. */
  middleware(): RequestHandler[] { return this.chain; }
  /** Sessions, devices, MFA, logout and CSRF token endpoints. */
  routes(options: Parameters<typeof securityRoutes>[0] = {}): Router { return securityRoutes(options); }
  startSession(req: Request, userId: string) { return startSession(req, userId, this.security); }
  reportLoginFailure(req: Request, options: LoginFailureHookOptions = {}) {
    return reportLoginFailure(req, { ...options, client: options.client ?? this.security });
  }
  reportLoginSuccess(req: Request, options: LoginSuccessHookOptions = {}) {
    return reportLoginSuccess(req, { ...options, client: options.client ?? this.security });
  }
  async close(): Promise<void> { await Promise.all(this.closers.map((c) => c())); }
}
