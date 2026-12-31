#!/usr/bin/env node
/**
 * ztf-pds: starts the Policy Decision Service from environment variables.
 *
 *   ZTF_SERVICE_KEYS   comma-separated keys PEPs use for /v1/*           (>=32 chars, required)
 *   ZTF_ADMIN_KEYS     comma-separated "id:role:key" (role admin|auditor, key >=32 chars, required)
 *   ZTF_POLICY_FILE    policy JSON file             (default ./policies.json)
 *   MONGODB_URI        audit storage; unset = in-memory (NOT durable)
 *   REDIS_URL          decision cache; unset = caching disabled
 *   ZTF_CACHE_TTL      cache TTL seconds (default 30)
 *   ZTF_AUDIT_MODE     required | best-effort (default best-effort)
 *   ZTF_PDS_PORT       default 4000
 *   ZTF_ACCOUNT_HASH_KEY  secret for HMAC-SHA256 brute-force account hashing (>=32 chars; required when REDIS_URL is set)
 *   ZTF_BF_WINDOW      brute-force window seconds (default 900)
 *   ZTF_BF_LOCKOUT     brute-force lockout seconds (default 900)
 *   ZTF_BF_MAX_PAIR    max attempts per IP+account (default 5)
 *   ZTF_BF_MAX_ACCOUNT max attempts per account across IPs (default 20)
 *   ZTF_BF_MAX_IP      max attempts per IP across accounts (default 50)
 *   ZTF_BF_DELAY_AFTER attempts before progressive delay (default 3)
 *   ZTF_BF_BASE_DELAY_MS initial delay ms (default 250)
 *   ZTF_BF_MAX_DELAY_MS  maximum delay ms (default 4000)
 *   ZTF_BF_STUFFING_ACCOUNTS distinct accounts per IP before stuffing lockout (default 10)
 *   ZTF_BF_DISTRIBUTED_IPS   distinct IPs per account for guessing alert (default 10)
 *   ZTF_STEP_UP_CHALLENGE_TTL  step-up challenge TTL seconds (default 300)
 *   ZTF_STEP_UP_GRANT_TTL      single-use step-up grant TTL seconds (default 60)
 *   ZTF_STEP_UP_GRANT_MODE     optional | required (default optional)
 *   ZTF_DEVICE_OTP_TTL         new-device email OTP TTL seconds (default 300)
 *   ZTF_DEVICE_OTP_MAX_ATTEMPTS max new-device OTP verification attempts (default 5)
 *   ZTF_DEVICE_OTP_RESEND_COOLDOWN cooldown seconds between OTP resends (default 60)
 *   ZTF_DEVICE_OTP_MAX_RESENDS max resends per OTP challenge (default 3)
 *   ZTF_DEVICE_OTP_MAX_REQUESTS max OTP issue requests per IP+account window (default 10)
 *   ZTF_SENSITIVE_ACTIONS      JSON map of "resource:action" -> { requireStepUp?, points? }
 *   ZTF_RISK_ENABLED           true | false (default true)
 *   ZTF_RISK_WINDOW_MS         sliding window ms (default 60000)
 *   ZTF_RISK_MAX_TRACKED_KEYS  max tracked keys per counter (default 10000)
 *   ZTF_RISK_RATE_MEDIUM|HIGH, ZTF_RISK_DENIALS_MEDIUM|HIGH, ZTF_RISK_AUTH_FAILURES_MEDIUM|HIGH, ZTF_RISK_PROBING_RESOURCES
 *   ZTF_RISK_LEVEL_MEDIUM|HIGH|CRITICAL (default 30|60|90, strictly ordered)
 *   ZTF_RISK_WEIGHT_RATE_MEDIUM|HIGH, ZTF_RISK_WEIGHT_DENIALS_MEDIUM|HIGH, ZTF_RISK_WEIGHT_AUTH_FAILURES_MEDIUM|HIGH, ZTF_RISK_WEIGHT_PROBING
 *   ZTF_RISK_ACTION_LOW|MEDIUM|HIGH|CRITICAL (allow|step-up|deny; CRITICAL must be deny)
 *   ZTF_CORS_ORIGIN    exact dashboard origin allowed to call /admin
 *   ZTF_TRUST_PROXY    express "trust proxy" value (e.g. 1)
 *   ZTF_LOG_LEVEL      debug|info|warn|error
 */
import { AuditLogger, MemoryAuditStore, MongoAuditStore } from "./audit.js";
import type { AdminKey, AdminRole } from "./auth.js";
import type { DecisionCache } from "./decision-cache.js";
import { NullDecisionCache, RedisDecisionCache } from "./decision-cache.js";
import { createLogger } from "./logger.js";
import { FilePolicyStore } from "./policy-store.js";
import { DEFAULT_RISK_ACTIONS, DEFAULT_RISK_CONFIG, DEFAULT_RISK_WEIGHTS, RiskAssessor } from "./risk-assessor.js";
import type { RiskAction } from "./risk-assessor.js";
import { createPdsApp } from "./server.js";
import { DEFAULT_ATTEMPT_LIMITS } from "./security/brute-force.js";
import { SecurityService, validateSensitiveActions } from "./security/service.js";
import { MemorySecurityStore, RedisSecurityStore } from "./security/store.js";

const env = process.env;
const logger = createLogger((env.ZTF_LOG_LEVEL as any) ?? "info");

function fatal(msg: string, details?: unknown): never {
  logger.error(msg, details ? { details } : undefined);
  process.exit(1);
}

const MIN_KEY = 32;
const PLACEHOLDER = /change-?me|replace-?with|example|placeholder/i;
function checkKey(label: string, key: string) {
  if (key.trim().length < MIN_KEY) fatal(`${label} is too short (min ${MIN_KEY} characters; generate one with: openssl rand -hex 32)`);
  if (PLACEHOLDER.test(key)) fatal(`${label} looks like an unchanged placeholder; set a real random secret`);
}

function parseAdminKeys(raw: string | undefined): AdminKey[] {
  if (!raw) return [];
  return raw.split(",").map((s) => s.trim()).filter(Boolean).map((entry) => {
    const [id, role, ...rest] = entry.split(":");
    const key = rest.join(":");
    if (!id || (role !== "admin" && role !== "auditor") || !key) {
      fatal('ZTF_ADMIN_KEYS entries must look like "id:admin|auditor:key"');
    }
    checkKey(`admin key "${id}"`, key);
    return { id, role: role as AdminRole, key };
  });
}

async function main() {
  const serviceKeys = (env.ZTF_SERVICE_KEYS ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  if (serviceKeys.length === 0) fatal("ZTF_SERVICE_KEYS is required");
  serviceKeys.forEach((k, i) => checkKey(`service key #${i + 1}`, k));
  const adminKeys = parseAdminKeys(env.ZTF_ADMIN_KEYS);
  if (adminKeys.length === 0) fatal("ZTF_ADMIN_KEYS is required");

  const auditMode = (env.ZTF_AUDIT_MODE ?? "best-effort") as "required" | "best-effort";
  if (auditMode !== "required" && auditMode !== "best-effort") fatal("ZTF_AUDIT_MODE must be required or best-effort");

  let store;
  try {
    store = await FilePolicyStore.open(env.ZTF_POLICY_FILE ?? "./policies.json", logger);
  } catch (e: any) {
    fatal(`cannot load policies: ${e.message}`, e.details);
  }

  let auditStore;
  if (env.MONGODB_URI) {
    try {
      auditStore = await MongoAuditStore.connect(env.MONGODB_URI, logger);
    } catch (e: any) {
      fatal(`cannot connect to MongoDB: ${e.message}`);
    }
  } else {
    logger.warn("MONGODB_URI not set: audit events are kept in memory only and will be lost on restart");
    auditStore = new MemoryAuditStore();
  }

  const ttl = Number(env.ZTF_CACHE_TTL ?? 30);
  const cache: DecisionCache = env.REDIS_URL ? new RedisDecisionCache(env.REDIS_URL, ttl, logger) : new NullDecisionCache();
  if (!env.REDIS_URL) logger.info("REDIS_URL not set: decision caching disabled");

  const trustProxy = env.ZTF_TRUST_PROXY === undefined ? undefined
    : /^\d+$/.test(env.ZTF_TRUST_PROXY) ? Number(env.ZTF_TRUST_PROXY) : env.ZTF_TRUST_PROXY;

  if (env.ZTF_MFA_KEY) checkKey("ZTF_MFA_KEY", env.ZTF_MFA_KEY);
  if (env.ZTF_CHALLENGE_KEY) checkKey("ZTF_CHALLENGE_KEY", env.ZTF_CHALLENGE_KEY);
  if (env.ZTF_ACCOUNT_HASH_KEY !== undefined) {
    checkKey("ZTF_ACCOUNT_HASH_KEY", env.ZTF_ACCOUNT_HASH_KEY);
  } else if (env.REDIS_URL) {
    fatal("ZTF_ACCOUNT_HASH_KEY is required when REDIS_URL is configured (min 32 characters; generate one with: openssl rand -hex 32)");
  } else {
    logger.warn("ZTF_ACCOUNT_HASH_KEY not set: using an ephemeral HMAC key for in-memory brute-force account hashing (set ZTF_ACCOUNT_HASH_KEY in production)");
  }
  const num = (name: string, fallback: number) => {
    const v = env[name] === undefined ? fallback : Number(env[name]);
    if (!Number.isInteger(v) || v <= 0) fatal(`${name} must be a positive integer`);
    return v;
  };
  const nonNeg = (name: string, fallback: number) => {
    const v = env[name] === undefined ? fallback : Number(env[name]);
    if (!Number.isInteger(v) || v < 0) fatal(`${name} must be a non-negative integer`);
    return v;
  };
  const bool = (name: string, fallback: boolean) => {
    const v = env[name];
    if (v === undefined) return fallback;
    if (v === "true" || v === "1") return true;
    if (v === "false" || v === "0") return false;
    fatal(`${name} must be true or false`);
  };
  const baseDelayMs = nonNeg("ZTF_BF_BASE_DELAY_MS", DEFAULT_ATTEMPT_LIMITS.baseDelayMs);
  const maxDelayMs = nonNeg("ZTF_BF_MAX_DELAY_MS", DEFAULT_ATTEMPT_LIMITS.maxDelayMs);
  if (maxDelayMs < baseDelayMs) fatal("ZTF_BF_MAX_DELAY_MS must be >= ZTF_BF_BASE_DELAY_MS");
  const attempts = {
    windowSeconds: num("ZTF_BF_WINDOW", DEFAULT_ATTEMPT_LIMITS.windowSeconds),
    lockoutSeconds: num("ZTF_BF_LOCKOUT", DEFAULT_ATTEMPT_LIMITS.lockoutSeconds),
    maxPerPair: num("ZTF_BF_MAX_PAIR", DEFAULT_ATTEMPT_LIMITS.maxPerPair),
    maxPerAccount: num("ZTF_BF_MAX_ACCOUNT", DEFAULT_ATTEMPT_LIMITS.maxPerAccount),
    maxPerIp: num("ZTF_BF_MAX_IP", DEFAULT_ATTEMPT_LIMITS.maxPerIp),
    delayAfter: nonNeg("ZTF_BF_DELAY_AFTER", DEFAULT_ATTEMPT_LIMITS.delayAfter),
    baseDelayMs,
    maxDelayMs,
    stuffingAccounts: num("ZTF_BF_STUFFING_ACCOUNTS", DEFAULT_ATTEMPT_LIMITS.stuffingAccounts),
    distributedIps: num("ZTF_BF_DISTRIBUTED_IPS", DEFAULT_ATTEMPT_LIMITS.distributedIps)
  };
  if (!env.REDIS_URL) logger.warn("REDIS_URL not set: sessions, devices and rate limits are in memory, single-process and lost on restart");
  const securityStore = env.REDIS_URL ? new RedisSecurityStore(env.REDIS_URL) : new MemorySecurityStore();
  const auditLogger = new AuditLogger(auditStore, auditMode, logger);
  const actionEnv = (name: string, fallback: RiskAction): RiskAction => {
    const v = env[name];
    if (v === undefined) return fallback;
    if (v === "allow" || v === "step-up" || v === "deny") return v;
    fatal(`${name} must be "allow", "step-up", or "deny"`);
  };
  let risk: RiskAssessor;
  try {
    risk = new RiskAssessor({
      enabled: bool("ZTF_RISK_ENABLED", DEFAULT_RISK_CONFIG.enabled),
      windowMs: num("ZTF_RISK_WINDOW_MS", DEFAULT_RISK_CONFIG.windowMs),
      maxTrackedKeys: num("ZTF_RISK_MAX_TRACKED_KEYS", DEFAULT_RISK_CONFIG.maxTrackedKeys),
      requestRate: {
        medium: num("ZTF_RISK_RATE_MEDIUM", DEFAULT_RISK_CONFIG.requestRate.medium),
        high: num("ZTF_RISK_RATE_HIGH", DEFAULT_RISK_CONFIG.requestRate.high)
      },
      denials: {
        medium: num("ZTF_RISK_DENIALS_MEDIUM", DEFAULT_RISK_CONFIG.denials.medium),
        high: num("ZTF_RISK_DENIALS_HIGH", DEFAULT_RISK_CONFIG.denials.high)
      },
      authFailures: {
        medium: num("ZTF_RISK_AUTH_FAILURES_MEDIUM", DEFAULT_RISK_CONFIG.authFailures.medium),
        high: num("ZTF_RISK_AUTH_FAILURES_HIGH", DEFAULT_RISK_CONFIG.authFailures.high)
      },
      probing: {
        distinctResources: num("ZTF_RISK_PROBING_RESOURCES", DEFAULT_RISK_CONFIG.probing.distinctResources)
      },
      levels: {
        medium: num("ZTF_RISK_LEVEL_MEDIUM", DEFAULT_RISK_CONFIG.levels.medium),
        high: num("ZTF_RISK_LEVEL_HIGH", DEFAULT_RISK_CONFIG.levels.high),
        critical: num("ZTF_RISK_LEVEL_CRITICAL", DEFAULT_RISK_CONFIG.levels.critical ?? 90)
      },
      weights: {
        requestRateMedium: nonNeg("ZTF_RISK_WEIGHT_RATE_MEDIUM", DEFAULT_RISK_WEIGHTS.requestRateMedium),
        requestRateHigh: nonNeg("ZTF_RISK_WEIGHT_RATE_HIGH", DEFAULT_RISK_WEIGHTS.requestRateHigh),
        denialsMedium: nonNeg("ZTF_RISK_WEIGHT_DENIALS_MEDIUM", DEFAULT_RISK_WEIGHTS.denialsMedium),
        denialsHigh: nonNeg("ZTF_RISK_WEIGHT_DENIALS_HIGH", DEFAULT_RISK_WEIGHTS.denialsHigh),
        authFailuresMedium: nonNeg("ZTF_RISK_WEIGHT_AUTH_FAILURES_MEDIUM", DEFAULT_RISK_WEIGHTS.authFailuresMedium),
        authFailuresHigh: nonNeg("ZTF_RISK_WEIGHT_AUTH_FAILURES_HIGH", DEFAULT_RISK_WEIGHTS.authFailuresHigh),
        probing: nonNeg("ZTF_RISK_WEIGHT_PROBING", DEFAULT_RISK_WEIGHTS.probing)
      },
      riskActions: {
        low: actionEnv("ZTF_RISK_ACTION_LOW", DEFAULT_RISK_ACTIONS.low),
        medium: actionEnv("ZTF_RISK_ACTION_MEDIUM", DEFAULT_RISK_ACTIONS.medium),
        high: actionEnv("ZTF_RISK_ACTION_HIGH", DEFAULT_RISK_ACTIONS.high),
        critical: actionEnv("ZTF_RISK_ACTION_CRITICAL", DEFAULT_RISK_ACTIONS.critical)
      }
    });
  } catch (e: any) {
    fatal(e.message);
  }
  let sensitiveActions = {};
  if (env.ZTF_SENSITIVE_ACTIONS !== undefined) {
    try {
      sensitiveActions = validateSensitiveActions(JSON.parse(env.ZTF_SENSITIVE_ACTIONS));
    } catch (e: any) {
      fatal(`ZTF_SENSITIVE_ACTIONS is invalid: ${e.message}`);
    }
  }
  const stepUpGrantMode = (env.ZTF_STEP_UP_GRANT_MODE ?? "optional") as "optional" | "required";
  if (stepUpGrantMode !== "optional" && stepUpGrantMode !== "required") {
    fatal('ZTF_STEP_UP_GRANT_MODE must be "optional" or "required"');
  }
  const security = new SecurityService(securityStore, auditLogger, risk, {
    mfaKey: env.ZTF_MFA_KEY,
    challengeKey: env.ZTF_CHALLENGE_KEY,
    accountHashKey: env.ZTF_ACCOUNT_HASH_KEY,
    idleTimeoutSeconds: num("ZTF_SESSION_IDLE", 1800),
    absoluteTimeoutSeconds: num("ZTF_SESSION_ABSOLUTE", 28_800),
    maxConcurrentSessions: num("ZTF_SESSION_MAX", 5),
    deviceApprovalTtlSeconds: num("ZTF_DEVICE_APPROVAL_TTL", 300),
    deviceApprovalRequireCode: bool("ZTF_DEVICE_APPROVAL_CODE", true),
    deviceApprovalMaxAttempts: num("ZTF_DEVICE_APPROVAL_MAX_ATTEMPTS", 5),
    deviceOtpTtlSeconds: num("ZTF_DEVICE_OTP_TTL", 300),
    deviceOtpMaxAttempts: num("ZTF_DEVICE_OTP_MAX_ATTEMPTS", 5),
    deviceOtpResendCooldownSeconds: num("ZTF_DEVICE_OTP_RESEND_COOLDOWN", 60),
    deviceOtpMaxResends: num("ZTF_DEVICE_OTP_MAX_RESENDS", 3),
    deviceOtpMaxRequestsPerWindow: num("ZTF_DEVICE_OTP_MAX_REQUESTS", 10),
    stepUpChallengeTtlSeconds: num("ZTF_STEP_UP_CHALLENGE_TTL", 300),
    stepUpGrantTtlSeconds: num("ZTF_STEP_UP_GRANT_TTL", 60),
    stepUpGrantMode,
    sensitiveActions,
    attempts
  });

  const app = createPdsApp({
    security,
    store, cache, serviceKeys, adminKeys, logger,
    audit: auditLogger,
    risk,
    corsOrigin: env.ZTF_CORS_ORIGIN,
    trustProxy
  });

  const port = Number(env.ZTF_PDS_PORT ?? 4000);
  const server = app.listen(port, () => logger.info("ztf policy service listening", { port, auditMode, policies: store.list().length }));
  const shutdown = () => { server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 3000).unref(); };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

main().catch((e) => fatal(`startup failed: ${e.message}`));
