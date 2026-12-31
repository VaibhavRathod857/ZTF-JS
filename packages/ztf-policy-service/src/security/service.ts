/**
 * Sessions, token revocation, device trust and MFA, used by the DecisionService
 * on every verified request. Store errors propagate: no state, no access.
 */
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomInt, randomUUID, timingSafeEqual } from "node:crypto";
import type {
  Actor, AttemptKey, AttemptLimits, AttemptVerdict, AttrPrimitive, AuditEvent,
  DeviceApprovalChallengeInfo, DeviceApprovalChallengeIssued, DeviceApprovalMethod,
  DeviceInfo, DeviceLoginCheckResult, DeviceOtpChallengeIssued, DeviceOtpResendIssued, DeviceOtpVerifyResult, DeviceRegistration, DeviceStatus,
  MfaEnrollment, ObservedUserDetail, ObservedUserSummary, ReasonCode, SecurityClient, SecurityEventType, SensitiveActionRule, SessionInfo,
  StepUpChallengeInfo, StepUpChallengeInput, StepUpChallengeIssued, StepUpGrantIssued, StepUpGrantMode, StepUpMethod, StepUpVerifyInput,
  VerificationEvidence
} from "@ztfjs/sdk";
import { ZtfError, ZtfValidationError } from "@ztfjs/sdk";
import type { AuditLogger } from "../audit.js";
import { canonicalJson, sha256Hex } from "../canonical.js";
import type { RiskAssessor } from "../risk-assessor.js";
import { BruteForceGuard, DEFAULT_ATTEMPT_LIMITS, validateAccountHashKey } from "./brute-force.js";
import type { SecurityStore } from "./store.js";
import { matchTotp, newTotpSecret } from "./totp.js";
import { parseUserAgent } from "./ua.js";

export interface SecurityConfig {
  idleTimeoutSeconds: number;
  absoluteTimeoutSeconds: number;
  maxConcurrentSessions: number;
  /** How long one MFA verification satisfies step-up. */
  stepUpTtlSeconds: number;
  /** Risk level from which step-up is required. */
  stepUpAt: "medium" | "high";
  /** A token this recent may enrol MFA for the first time. */
  freshLoginSeconds: number;
  /** Encrypts TOTP secrets at rest (>= 32 chars). MFA is unavailable without it. */
  mfaKey?: string;
  /** Optional HMAC key for pairing codes (>= 32 chars). Falls back to mfaKey; strongly recommended in production. */
  challengeKey?: string;
  /** Dedicated HMAC-SHA256 secret for brute-force account identifier hashing (>= 32 chars, required for distributed stores). */
  accountHashKey?: string;
  /** Lifetime of a single-use device approval challenge in seconds. Default 300. */
  deviceApprovalTtlSeconds: number;
  /** Require a 6-digit HMAC-protected pairing code on trusted-device approval. Default true. */
  deviceApprovalRequireCode: boolean;
  /** Max pairing-code verification attempts before the challenge is burned. Default 5. */
  deviceApprovalMaxAttempts: number;
  /** Allowed self-service device approval methods. */
  deviceApprovalMethods: DeviceApprovalMethod[];
  /** Lifetime of a pre-auth new-device email OTP challenge in seconds. Default 300 (5 minutes). */
  deviceOtpTtlSeconds: number;
  /** Maximum OTP verification attempts before the challenge is burned. Default 5. */
  deviceOtpMaxAttempts: number;
  /** Cooldown between OTP resends in seconds. Default 60. */
  deviceOtpResendCooldownSeconds: number;
  /** Maximum resends allowed per OTP challenge. Default 3. */
  deviceOtpMaxResends: number;
  /** Maximum OTP generation requests per IP+account window. Default 10. */
  deviceOtpMaxRequestsPerWindow: number;
  /** Lifetime of a step-up verification challenge in seconds. Default 300. */
  stepUpChallengeTtlSeconds: number;
  /** Lifetime of a single-use step-up authorization grant in seconds. Default 60. */
  stepUpGrantTtlSeconds: number;
  /** Allowed step-up verification methods. Default ["totp", "trusted-device"]. */
  stepUpMethods: StepUpMethod[];
  /** "optional" preserves legacy mfaFresh behavior for route stepUp/risk; "required" forces single-use grants everywhere. */
  stepUpGrantMode: StepUpGrantMode;
  /** Domain-independent sensitivity map keyed by "resourcePattern:actionPattern". */
  sensitiveActions: Record<string, SensitiveActionRule>;
  attempts: AttemptLimits;
}

export const DEFAULT_SECURITY_CONFIG: SecurityConfig = {
  idleTimeoutSeconds: 1800, absoluteTimeoutSeconds: 28_800, maxConcurrentSessions: 5,
  stepUpTtlSeconds: 300, stepUpAt: "high", freshLoginSeconds: 300,
  deviceApprovalTtlSeconds: 300, deviceApprovalRequireCode: true, deviceApprovalMaxAttempts: 5,
  deviceApprovalMethods: ["trusted-device", "totp"],
  deviceOtpTtlSeconds: 300, deviceOtpMaxAttempts: 5, deviceOtpResendCooldownSeconds: 60,
  deviceOtpMaxResends: 3, deviceOtpMaxRequestsPerWindow: 10,
  stepUpChallengeTtlSeconds: 300, stepUpGrantTtlSeconds: 60,
  stepUpMethods: ["totp", "trusted-device"], stepUpGrantMode: "optional",
  sensitiveActions: {},
  attempts: DEFAULT_ATTEMPT_LIMITS
};

export interface Verdict {
  deny?: { code: ReasonCode; reason: string };
  signals: { points: number; reason: string }[];
  stepUp: boolean;
  mfaFresh: boolean;
  /** Populated only after device ownership and credential hash pass verification. */
  deviceId?: string;
  deviceAnomaly?: boolean;
  deviceAnomalyReason?: string;
}

interface SessionRecord {
  userId: string; createdAt: number; absoluteExp: number; ip: string | null; userAgent: string;
}
interface DeviceRecord {
  userId: string; name: string; userAgent: string; os?: string | null; browser?: string | null; createdAt: number; secretHash: string;
}

interface DeviceApprovalRecord {
  challengeId: string;
  purpose: "device-approval";
  userId: string;
  pendingDeviceId: string;
  secretHash: string;
  requireCode: boolean;
  codeMac?: string;
  codeKey?: string;
  methods: DeviceApprovalMethod[];
  createdAt: number;
  expiresAt: number;
}

interface DeviceLoginOtpRecord {
  challengeId: string;
  purpose: "device-login-otp";
  userId: string;
  secretHash: string;
  requireCode: true;
  codeMac: string;
  codeKey?: string;
  deviceName?: string;
  userAgent: string;
  ip: string | null;
  location: string | null;
  resends: number;
  createdAt: number;
  expiresAt: number;
  resendAvailableAt: number;
}

interface DeviceLoginMeta {
  firstLoginAt: number;
  lastLoginAt: number;
  lastLocation: string | null;
}

interface StepUpChallengeRecord {
  challengeId: string;
  purpose: "step-up";
  userId: string;
  sessionId: string;
  deviceId: string;
  resource: string;
  action: string;
  resourceHash: string;
  secretHash: string;
  methods: StepUpMethod[];
  createdAt: number;
  expiresAt: number;
}

interface StepUpGrantRecord {
  grantId: string;
  secretHash: string;
  userId: string;
  sessionId: string;
  action: string;
  resource: string;
  resourceHash: string;
  deviceId: string;
  createdAt: number;
  expiresAt: number;
}

const STEP_UP_NAME_RE = /^[A-Za-z0-9:_./-]{1,100}$/;
const SENSITIVE_SEG_RE = /^[A-Za-z0-9:_./*-]{1,100}$/;
const ATTR_KEY_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
// eslint-disable-next-line no-control-regex
const CTRL_RE = /[\u0000-\u001f\u007f]/;

/** Deterministic hash binding a step-up grant to resource, action, and server-computed attributes. */
export function computeResourceHash(
  resource: string,
  action: string,
  resourceAttributes: Record<string, AttrPrimitive> = {}
): string {
  return sha256Hex(canonicalJson({ resource, action, resourceAttributes }));
}

function matchesGlob(pattern: string, value: string): boolean {
  if (pattern === "*") return true;
  if (pattern.endsWith("*")) return value.startsWith(pattern.slice(0, -1));
  return pattern === value;
}

/** Validates a domain-independent sensitiveActions rule map. */
export function validateSensitiveActions(input: unknown): Record<string, SensitiveActionRule> {
  if (input === undefined) return {};
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new ZtfValidationError("sensitiveActions must be a JSON object");
  }
  const entries = Object.entries(input as Record<string, unknown>);
  if (entries.length > 200) throw new ZtfValidationError("sensitiveActions has too many entries (max 200)");
  const out: Record<string, SensitiveActionRule> = {};
  for (const [pattern, rule] of entries) {
    const colon = pattern.lastIndexOf(":");
    if (colon <= 0 || colon >= pattern.length - 1) {
      throw new ZtfValidationError(`sensitiveActions key "${pattern}" must look like "resourcePattern:actionPattern"`);
    }
    const resPat = pattern.slice(0, colon);
    const actPat = pattern.slice(colon + 1);
    const validSeg = (s: string) => SENSITIVE_SEG_RE.test(s) && (s.indexOf("*") === -1 || s.indexOf("*") === s.length - 1);
    if (!validSeg(resPat) || !validSeg(actPat)) {
      throw new ZtfValidationError(`sensitiveActions pattern "${pattern}" is invalid`);
    }
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) {
      throw new ZtfValidationError(`sensitiveActions["${pattern}"] must be an object`);
    }
    const r = rule as Record<string, unknown>;
    for (const k of Object.keys(r)) {
      if (k !== "requireStepUp" && k !== "points") {
        throw new ZtfValidationError(`sensitiveActions["${pattern}"].${k}: unknown field`);
      }
    }
    const clean: SensitiveActionRule = {};
    if ("requireStepUp" in r) {
      if (typeof r.requireStepUp !== "boolean") throw new ZtfValidationError(`sensitiveActions["${pattern}"].requireStepUp must be a boolean`);
      clean.requireStepUp = r.requireStepUp;
    }
    if ("points" in r) {
      if (typeof r.points !== "number" || !Number.isInteger(r.points) || r.points < 0 || r.points > 100) {
        throw new ZtfValidationError(`sensitiveActions["${pattern}"].points must be an integer between 0 and 100`);
      }
      clean.points = r.points;
    }
    out[pattern] = clean;
  }
  return out;
}

/** Matches configured sensitiveActions rules against (resource, action). */
export function matchSensitiveAction(
  rules: Readonly<Record<string, SensitiveActionRule>> | undefined,
  resource: string,
  action: string
): { requireStepUp: boolean; points: number; matched: string[] } {
  if (!rules) return { requireStepUp: false, points: 0, matched: [] };
  let requireStepUp = false;
  let points = 0;
  const matched: string[] = [];
  for (const [pattern, rule] of Object.entries(rules)) {
    const colon = pattern.lastIndexOf(":");
    if (colon <= 0) continue;
    if (matchesGlob(pattern.slice(0, colon), resource) && matchesGlob(pattern.slice(colon + 1), action)) {
      matched.push(pattern);
      if (rule.requireStepUp === true) requireStepUp = true;
      if (typeof rule.points === "number" && rule.points > points) points = rule.points;
    }
  }
  return { requireStepUp, points, matched };
}

function cleanResourceAttrs(v: unknown): Record<string, AttrPrimitive> {
  if (v === undefined) return {};
  if (!v || typeof v !== "object" || Array.isArray(v)) {
    throw new ZtfValidationError("resourceAttributes must be an object");
  }
  const keys = Object.keys(v as Record<string, unknown>);
  if (keys.length > 50) throw new ZtfValidationError("resourceAttributes has too many keys");
  const out: Record<string, AttrPrimitive> = Object.create(null);
  for (const k of keys) {
    if (!ATTR_KEY_RE.test(k) || k === "__proto__") throw new ZtfValidationError(`resourceAttributes.${k} is invalid`);
    const val = (v as Record<string, unknown>)[k];
    if (typeof val === "string" && val.length <= 256 && !CTRL_RE.test(val)) out[k] = val;
    else if (typeof val === "boolean") out[k] = val;
    else if (typeof val === "number" && Number.isFinite(val)) out[k] = val;
    else throw new ZtfValidationError(`resourceAttributes.${k} must be a short string, number or boolean`);
  }
  return { ...out };
}

const eqHex = (a: string, b: string) => {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
};
const invalidChallenge = (msg = "Challenge is invalid, expired, or already used") =>
  new ZtfError("ZTF_CHALLENGE_INVALID", msg, 403);
const DEVICE_RISK_TTL_SECONDS = 86_400;
const DEVICE_FLAG_TTL_SECONDS = 300;
const clampRisk = (score: number) => (Number.isFinite(score) ? Math.max(0, Math.min(100, Math.round(score))) : 0);
const safeJson = <T>(raw: string | undefined): T | undefined => {
  if (!raw) return undefined;
  try { return JSON.parse(raw) as T; } catch { return undefined; }
};

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const iso = (ms: number) => new Date(ms).toISOString();
/** Browser/OS family: version numbers are removed so routine updates are not "changes". */
export const uaFamily = (ua: string | undefined) => (ua ?? "").replace(/[\d._]+/g, "").slice(0, 200);
const SID = /^[A-Za-z0-9-]{16,64}$/;
const invalidSession = (why: string) => new ZtfError("ZTF_SESSION_INVALID", why, 401);

export class SecurityService implements SecurityClient {
  readonly config: SecurityConfig;
  private readonly guard: BruteForceGuard;
  private readonly accountHashConfigured: boolean;

  constructor(
    readonly store: SecurityStore,
    private readonly audit: AuditLogger,
    private readonly risk: RiskAssessor,
    config: Partial<SecurityConfig> = {},
    private readonly now: () => number = Date.now
  ) {
    const { accountHashKey: rawAccountHashKey, ...publicConfig } = {
      ...DEFAULT_SECURITY_CONFIG,
      ...config,
      sensitiveActions: validateSensitiveActions(config.sensitiveActions),
      attempts: { ...DEFAULT_ATTEMPT_LIMITS, ...config.attempts }
    };
    this.config = publicConfig;
    if (this.config.stepUpGrantMode !== "optional" && this.config.stepUpGrantMode !== "required") {
      throw new ZtfError("ZTF_NOT_CONFIGURED", 'stepUpGrantMode must be "optional" or "required"', 500);
    }
    if (this.config.mfaKey !== undefined && this.config.mfaKey.length < 32) {
      throw new ZtfError("ZTF_NOT_CONFIGURED", "mfaKey must be at least 32 characters", 500);
    }
    if (this.config.challengeKey !== undefined && this.config.challengeKey.length < 32) {
      throw new ZtfError("ZTF_NOT_CONFIGURED", "challengeKey must be at least 32 characters", 500);
    }
    let resolvedAccountHashKey: string;
    if (rawAccountHashKey !== undefined) {
      resolvedAccountHashKey = validateAccountHashKey(rawAccountHashKey);
      this.accountHashConfigured = true;
    } else if (store.name === "memory") {
      // Single-process dev/test fallback: still keyed HMAC-SHA256, never plain SHA-256.
      resolvedAccountHashKey = randomBytes(32).toString("hex");
      this.accountHashConfigured = false;
    } else {
      throw new ZtfError("ZTF_NOT_CONFIGURED", "accountHashKey is required for distributed security stores (min 32 characters)", 500);
    }
    this.guard = new BruteForceGuard(
      store,
      this.config.attempts,
      (type, ip, detail) => this.recordEvent({ type, ip, detail }),
      resolvedAccountHashKey
    );
  }

  // ------------------------------------------------------------------ events
  async recordEvent(e: { type: SecurityEventType; userId?: string; ip?: string; detail?: string; requestId?: string }): Promise<void> {
    // eslint-disable-next-line no-control-regex
    const clean = (v: unknown, max: number) => (typeof v === "string" ? v.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, max) : null);
    const event: AuditEvent = {
      requestId: e.requestId && /^[A-Za-z0-9._-]{8,128}$/.test(e.requestId) ? e.requestId : randomUUID(),
      timestamp: iso(this.now()), eventType: "security", principalId: clean(e.userId, 256),
      resource: null, action: null, decision: null, policyId: null, reasonCode: clean(e.type, 40),
      riskLevel: null, riskScore: null, cached: false, sourceIp: clean(e.ip, 64), detail: clean(e.detail, 300)
    };
    await this.audit.record(event);
  }

  // ------------------------------------------------------------------ sessions
  async createSession(input: { userId: string; ip?: string; userAgent?: string; deviceCredential?: string }): Promise<SessionInfo> {
    this.requireUser(input?.userId);
    const id = randomUUID();
    const t = this.now();
    const rec: SessionRecord = {
      userId: input.userId, createdAt: t, absoluteExp: t + this.config.absoluteTimeoutSeconds * 1000,
      ip: input.ip ?? null, userAgent: (input.userAgent ?? "").slice(0, 200)
    };
    const ttl = this.config.absoluteTimeoutSeconds;
    await this.store.set(`s:${id}`, JSON.stringify(rec), ttl);
    await this.store.set(`s:${id}:seen`, String(t), ttl);
    const verified = await this.verifyDeviceCredential(input.userId, input.deviceCredential);
    if (verified && verified.status !== "revoked") {
      await this.store.set(`s:${id}:device`, verified.deviceId, ttl);
    }
    await this.store.addMember(`us:${input.userId}`, id);
    await this.store.addMember("users", input.userId);

    // Enforce the concurrency limit by revoking the oldest sessions.
    const live = (await this.sessionsOf(input.userId)).filter((s) => !s.revoked);
    live.sort((a, b) => (a.createdAt < b.createdAt ? -1 : 1));
    for (const s of live.filter((x) => x.sessionId !== id).slice(0, Math.max(0, live.length - this.config.maxConcurrentSessions))) {
      await this.revokeSession(s.sessionId, "concurrent session limit");
    }
    const detail = verified && verified.status !== "revoked" ? `device=${verified.deviceId}` : undefined;
    await this.recordEvent({ type: "SESSION_CREATED", userId: input.userId, ip: input.ip });
    await this.recordEvent({ type: "LOGIN_SUCCEEDED", userId: input.userId, ip: input.ip, detail });
    return (await this.sessionInfo(id))!;
  }

  private async sessionInfo(id: string): Promise<SessionInfo | undefined> {
    if (!SID.test(id)) return undefined; // ids are never allowed to address other keys
    const raw = await this.store.get(`s:${id}`);
    if (!raw) return undefined;
    const r = JSON.parse(raw) as SessionRecord;
    const [seen, revoked, mfa, ctx, linkedDeviceId] = await Promise.all(
      ["seen", "revoked", "mfa", "ctx", "device"].map((k) => this.store.get(`s:${id}:${k}`)));
    const base = ctx ? (JSON.parse(ctx) as { ip: string | null; userAgent: string }) : r;
    const lastSeen = Number(seen ?? r.createdAt);
    const idleDeadline = lastSeen + this.config.idleTimeoutSeconds * 1000;
    const idle = idleDeadline <= this.now();
    const expired = r.absoluteExp <= this.now();
    const reason = revoked ?? (expired ? "absolute timeout" : idle ? "idle timeout" : undefined);
    const linked = linkedDeviceId && SID.test(linkedDeviceId) ? await this.deviceInfo(linkedDeviceId) : undefined;
    const device = linked && linked.userId === r.userId ? linked : undefined;
    return {
      sessionId: id, userId: r.userId, createdAt: iso(r.createdAt), lastSeenAt: iso(lastSeen),
      expiresAt: iso(r.absoluteExp), idleExpiresAt: iso(idleDeadline),
      ip: base.ip, userAgent: base.userAgent, revoked: reason !== undefined, revokedReason: reason ?? null,
      mfaAt: mfa ? iso(Number(mfa)) : null,
      deviceId: device ? device.deviceId : null,
      deviceName: device ? device.name : null,
      deviceStatus: device ? device.status : null
    };
  }

  private async sessionsOf(userId: string): Promise<SessionInfo[]> {
    const out: SessionInfo[] = [];
    for (const id of await this.store.members(`us:${userId}`)) {
      const s = await this.sessionInfo(id);
      if (s) out.push(s); else await this.store.removeMember(`us:${userId}`, id);
    }
    return out;
  }

  /** Writes a separate marker, so a concurrent activity update can never resurrect a session. */
  private async revokeSession(id: string, reason: string): Promise<void> {
    const s = await this.sessionInfo(id);
    if (!s) return;
    await this.store.set(`s:${id}:revoked`, reason, this.config.absoluteTimeoutSeconds);
    await this.recordEvent({ type: "SESSION_REVOKED", userId: s.userId, detail: reason });
  }

  /** Why this actor's token/session is unusable, or undefined when it is good. */
  private async sessionProblem(a: Actor, requireSession: boolean): Promise<{ code: ReasonCode; reason: string; session?: SessionInfo } | { session?: SessionInfo; code?: undefined; reason?: undefined }> {
    if (a.tokenId && (await this.store.get(`jti:${sha(a.tokenId)}`))) return { code: "DENY_TOKEN_REVOKED", reason: "Token has been revoked" };
    const nbf = await this.store.get(`nbf:${a.userId}`);
    if (nbf && (a.tokenIssuedAt === undefined || a.tokenIssuedAt * 1000 < Number(nbf))) {
      return { code: "DENY_TOKEN_REVOKED", reason: "Token predates a credential change" };
    }
    if (!a.sessionId) return requireSession ? { code: "DENY_SESSION_REQUIRED", reason: "A server-side session is required" } : {};
    const s = SID.test(a.sessionId) ? await this.sessionInfo(a.sessionId) : undefined;
    if (!s || s.userId !== a.userId) return { code: "DENY_SESSION_INVALID", reason: "Unknown session" };
    if (s.revoked) return { code: "DENY_SESSION_INVALID", reason: `Session ended: ${s.revokedReason}` };
    return { session: s };
  }

  async verifyActor(actor: Actor): Promise<SessionInfo> {
    this.requireUser(actor?.userId);
    const r = await this.sessionProblem(actor, true);
    if (r.code || !r.session) throw invalidSession(r.reason ?? "A server-side session is required");
    await this.touch(r.session);
    return r.session;
  }

  private async touch(s: SessionInfo) {
    await this.store.set(`s:${s.sessionId}:seen`, String(this.now()), this.config.absoluteTimeoutSeconds);
  }

  async logout(actor: Actor & { tokenExpiresAt?: number }): Promise<void> {
    const s = await this.verifyActor(actor);
    await this.revokeSession(s.sessionId, "logout");
    if (actor.tokenId) await this.revokeToken(actor.tokenId, actor.tokenExpiresAt);
  }

  async revokeToken(tokenId: string, expiresAtSeconds?: number): Promise<void> {
    const ttl = expiresAtSeconds ? Math.ceil(expiresAtSeconds - this.now() / 1000) : 7 * 86_400;
    if (ttl > 0) await this.store.set(`jti:${sha(tokenId)}`, "1", ttl);
  }

  async listOwnSessions(actor: Actor) { await this.verifyActor(actor); return this.sessionsOf(actor.userId); }

  /** A user with MFA must use it before removing OTHER sessions or devices (stolen-token defence). */
  private async requireMfaIfEnrolled(session: SessionInfo) {
    if ((await this.store.get(`mfa:${session.userId}`)) && !this.fresh(session)) {
      throw new ZtfError("ZTF_STEP_UP_REQUIRED", "Verify MFA first", 403);
    }
  }

  async revokeOwnSession(actor: Actor, sessionId: string) {
    const current = await this.verifyActor(actor);
    if (sessionId !== current.sessionId) await this.requireMfaIfEnrolled(current);
    const s = await this.sessionInfo(String(sessionId));
    if (!s || s.userId !== actor.userId) throw new ZtfError("ZTF_INVALID_REQUEST", "Session not found", 404);
    await this.revokeSession(s.sessionId, "revoked by user");
  }

  /** Call after a password change/reset: ends every session and rejects older tokens. */
  async credentialsChanged(userId: string): Promise<void> {
    this.requireUser(userId);
    // `iat` has one-second resolution, so round down: a token issued right after this call stays valid.
    await this.store.set(`nbf:${userId}`, String(Math.floor(this.now() / 1000) * 1000));
    await this.revokeAllSessions(userId, "credentials changed");
    await this.recordEvent({ type: "CREDENTIALS_CHANGED", userId });
  }

  async revokeAllSessions(userId: string, reason: string): Promise<number> {
    const live = (await this.sessionsOf(userId)).filter((s) => !s.revoked);
    for (const s of live) await this.revokeSession(s.sessionId, reason);
    return live.length;
  }

  // ------------------------------------------------------------------ devices
  private async verifyDeviceCredential(userId: string, credential: string | undefined): Promise<(DeviceInfo & { secretHash: string }) | undefined> {
    if (typeof credential !== "string" || credential.length > 256) return undefined;
    const parts = credential.split(".");
    if (parts.length !== 2) return undefined;
    const [id, secret] = parts;
    if (!id || !secret || !SID.test(id)) return undefined;
    const found = await this.deviceInfo(id);
    if (!found || found.userId !== userId) return undefined;
    const expected = Buffer.from(found.secretHash);
    const actual = Buffer.from(sha(secret));
    if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) return undefined;
    return found;
  }

  private async deviceInfo(deviceId: string): Promise<(DeviceInfo & { secretHash: string }) | undefined> {
    if (!SID.test(deviceId)) return undefined;
    const raw = await this.store.get(`d:${deviceId}`);
    if (!raw) return undefined;
    const r = JSON.parse(raw) as DeviceRecord;
    // Status lives apart from the record so activity updates can never undo a revocation.
    const [statusRaw, seen, riskRaw, anomaliesRaw, loginRaw] = await Promise.all([
      this.store.get(`d:${deviceId}:status`),
      this.store.get(`d:${deviceId}:seen`),
      this.store.get(`d:${deviceId}:risk`),
      this.store.get(`d:${deviceId}:anomalies`),
      this.store.get(`d:${deviceId}:login`)
    ]);
    const status = (statusRaw ?? "pending") as DeviceStatus;
    const last = safeJson<{ at: number; ip: string | null }>(seen);
    const riskRec = safeJson<{ score: number; updatedAt: number; reason?: string }>(riskRaw);
    const loginMeta = safeJson<DeviceLoginMeta>(loginRaw);
    const parsedUa = r.os === undefined || r.browser === undefined ? parseUserAgent(r.userAgent) : undefined;
    const riskScore = riskRec ? clampRisk(Number(riskRec.score)) : 0;
    const anomalyCount = anomaliesRaw ? Math.max(0, Math.floor(Number(anomaliesRaw) || 0)) : 0;
    return {
      deviceId, userId: r.userId, name: r.name, status, userAgent: r.userAgent,
      os: r.os !== undefined ? r.os : (parsedUa?.os ?? null),
      browser: r.browser !== undefined ? r.browser : (parsedUa?.browser ?? null),
      createdAt: iso(r.createdAt),
      lastSeenAt: last ? iso(last.at) : null, lastIp: last?.ip ?? null,
      firstLoginAt: loginMeta ? iso(loginMeta.firstLoginAt) : null,
      lastLoginAt: loginMeta ? iso(loginMeta.lastLoginAt) : null,
      lastLocation: loginMeta?.lastLocation ?? null,
      riskScore, anomalyCount, suspicious: riskScore >= 60 || anomalyCount > 0,
      secretHash: r.secretHash
    };
  }

  async recordDeviceRisk(deviceId: string, score: number, reason: string, isAnomaly: boolean, userId: string, ip?: string): Promise<void> {
    if (!SID.test(deviceId)) return;
    const clamped = clampRisk(score);
    // eslint-disable-next-line no-control-regex
    const cleanReason = reason.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 160);
    await this.store.set(`d:${deviceId}:risk`, JSON.stringify({ score: clamped, updatedAt: this.now(), reason: cleanReason }), DEVICE_RISK_TTL_SECONDS);
    if (isAnomaly) {
      await this.store.incr(`d:${deviceId}:anomalies`, DEVICE_RISK_TTL_SECONDS);
      if (await this.store.setIfAbsent(`d:${deviceId}:flagged`, "1", DEVICE_FLAG_TTL_SECONDS)) {
        await this.recordEvent({ type: "DEVICE_SUSPICIOUS", userId, ip, detail: `device=${deviceId} reason=${cleanReason}` });
      }
    }
  }

  private async devicesOf(userId?: string): Promise<DeviceInfo[]> {
    const ids = await this.store.members(userId ? `ud:${userId}` : "devices");
    const all = await Promise.all(ids.map((id) => this.deviceInfo(id)));
    return all.filter((d) => d !== undefined).map(({ secretHash: _secret, ...d }) => d);
  }

  /**
   * First device of a user is trusted on first use. Later devices are trusted only
   * if this session has recent MFA; otherwise they wait for an administrator.
   */
  async registerDevice(actor: Actor, name: string): Promise<DeviceRegistration> {
    const session = await this.verifyActor(actor);
    if (typeof name !== "string" || !name.trim() || name.length > 80) throw new ZtfValidationError("name must be 1-80 characters");
    if ((await this.store.members(`ud:${actor.userId}`)).length >= 20) throw new ZtfValidationError("Device limit reached");
    const mfa = this.fresh(session);
    if ((await this.store.get(`mfa:${actor.userId}`)) && !mfa) {
      throw new ZtfError("ZTF_STEP_UP_REQUIRED", "Verify MFA before registering a device", 403);
    }
    // Atomic claim: two parallel first registrations cannot both be trusted.
    const first = await this.store.setIfAbsent(`ufirst:${actor.userId}`, "1");
    const id = randomUUID();
    const secret = randomBytes(32).toString("base64url");
    const ua = (actor.userAgent ?? "").slice(0, 200);
    const parsedUa = parseUserAgent(ua);
    const rec: DeviceRecord = { userId: actor.userId, name: name.trim(), userAgent: ua, os: parsedUa.os, browser: parsedUa.browser, createdAt: this.now(), secretHash: sha(secret) };
    await this.store.set(`d:${id}`, JSON.stringify(rec));
    await this.store.set(`d:${id}:status`, first || mfa ? "trusted" : "pending");
    await this.store.set(`s:${session.sessionId}:device`, id, this.config.absoluteTimeoutSeconds);
    await this.store.addMember(`ud:${actor.userId}`, id);
    await this.store.addMember("devices", id);
    await this.recordEvent({ type: "DEVICE_REGISTERED", userId: actor.userId, ip: actor.ip, detail: `device=${id} status=${first || mfa ? "trusted" : "pending"}` });
    const { secretHash: _h, ...device } = (await this.deviceInfo(id))!;
    return { device, credential: `${id}.${secret}` };
  }

  async listOwnDevices(actor: Actor) { await this.verifyActor(actor); return this.devicesOf(actor.userId); }

  async revokeOwnDevice(actor: Actor, deviceId: string) {
    await this.requireMfaIfEnrolled(await this.verifyActor(actor));
    await this.setDeviceStatus(String(deviceId), "revoked", actor.userId);
  }

  private async setDeviceStatus(deviceId: string, status: DeviceStatus, onlyUser?: string): Promise<void> {
    const d = await this.deviceInfo(deviceId);
    if (!d || (onlyUser && d.userId !== onlyUser)) throw new ZtfError("ZTF_INVALID_REQUEST", "Device not found", 404);
    if (status === "trusted" && d.status === "revoked") throw new ZtfValidationError("A revoked device must be registered again");
    await this.store.set(`d:${deviceId}:status`, status);
    await this.recordEvent({ type: status === "revoked" ? "DEVICE_REVOKED" : "DEVICE_APPROVED", userId: d.userId, detail: `device=${deviceId}` });
  }

  // ------------------------------------------------------------------ device approval challenges
  private serverPairingKey(): Buffer | undefined {
    const base = this.config.challengeKey ?? this.config.mfaKey;
    return base ? createHash("sha256").update(`ztf:dchal:code:${base}`).digest() : undefined;
  }

  private pairingMac(key: Buffer, challengeId: string, userId: string, deviceId: string, code: string): string {
    return createHmac("sha256", key)
      .update(JSON.stringify(["device-approval", challengeId, userId, deviceId, code]))
      .digest("hex");
  }

  private parseChallengeSecretHash(challengeId: string, token: string | undefined): string | undefined {
    if (token === undefined) return undefined;
    if (typeof token !== "string" || token.length > 256) return "";
    const parts = token.split(".");
    if (parts.length !== 2 || parts[0] !== challengeId || !parts[1]) return "";
    return sha(parts[1]);
  }

  private toChallengeInfo(r: DeviceApprovalRecord): DeviceApprovalChallengeInfo {
    return {
      challengeId: r.challengeId,
      pendingDeviceId: r.pendingDeviceId,
      methods: [...r.methods],
      requireCode: r.requireCode,
      createdAt: iso(r.createdAt),
      expiresAt: iso(r.expiresAt)
    };
  }

  private async failApproval(userId: string, ip: string | undefined, reason: string, deviceId?: string) {
    await this.recordEvent({
      type: "DEVICE_APPROVAL_FAILED", userId, ip,
      detail: `${deviceId ? `device=${deviceId} ` : ""}reason=${reason}`
    });
  }

  async requestDeviceApproval(actor: Actor, deviceId: string, deviceCredential?: string): Promise<DeviceApprovalChallengeIssued> {
    const session = await this.verifyActor(actor);
    if (typeof deviceId !== "string" || !SID.test(deviceId)) throw new ZtfError("ZTF_INVALID_REQUEST", "Device not found", 404);
    const pending = await this.deviceInfo(deviceId);
    if (!pending || pending.userId !== actor.userId) throw new ZtfError("ZTF_INVALID_REQUEST", "Device not found", 404);
    if (pending.status === "revoked") throw new ZtfValidationError("A revoked device must be registered again");
    if (pending.status === "trusted") throw new ZtfError("ZTF_INVALID_REQUEST", "Device is already trusted", 409);

    // Proof that the requester holds this pending device (cookie secret or the session that just registered it).
    const credDevice = await this.verifyDeviceCredential(actor.userId, deviceCredential);
    if (credDevice?.deviceId !== deviceId && session.deviceId !== deviceId) {
      await this.failApproval(actor.userId, actor.ip, "pending-device-proof-missing", deviceId);
      throw invalidChallenge("Pending device verification proof required");
    }

    const ttl = this.config.deviceApprovalTtlSeconds;
    const now = this.now();
    const challengeId = randomUUID();
    const secret = randomBytes(32).toString("base64url"); // 256 bits of CSPRNG entropy
    const requireCode = this.config.deviceApprovalRequireCode;
    const methods: DeviceApprovalMethod[] = [...this.config.deviceApprovalMethods];
    const rec: DeviceApprovalRecord = {
      challengeId, purpose: "device-approval", userId: actor.userId, pendingDeviceId: deviceId,
      secretHash: sha(secret), requireCode, methods, createdAt: now, expiresAt: now + ttl * 1000
    };
    let pairingCode: string | undefined;
    if (requireCode) {
      pairingCode = String(randomInt(0, 1_000_000)).padStart(6, "0");
      const serverKey = this.serverPairingKey();
      const key = serverKey ?? randomBytes(32);
      rec.codeMac = this.pairingMac(key, challengeId, actor.userId, deviceId, pairingCode);
      // Only store per-challenge key when no server challengeKey/mfaKey was supplied (documented limitation).
      if (!serverKey) rec.codeKey = key.toString("base64url");
    }

    await this.store.set(`dchal:${challengeId}`, JSON.stringify(rec), ttl);
    await this.store.addMember(`udchal:${actor.userId}`, challengeId, ttl);
    await this.recordEvent({ type: "DEVICE_APPROVAL_REQUESTED", userId: actor.userId, ip: actor.ip, detail: `device=${deviceId} challenge=${challengeId}` });
    return {
      ...this.toChallengeInfo(rec),
      challengeToken: `${challengeId}.${secret}`,
      ...(pairingCode !== undefined ? { pairingCode } : {})
    };
  }

  async listDeviceApprovals(actor: Actor): Promise<DeviceApprovalChallengeInfo[]> {
    await this.verifyActor(actor);
    const ids = await this.store.members(`udchal:${actor.userId}`);
    const out: DeviceApprovalChallengeInfo[] = [];
    for (const id of ids) {
      if (!SID.test(id)) { await this.store.removeMember(`udchal:${actor.userId}`, id); continue; }
      const raw = await this.store.get(`dchal:${id}`);
      const rec = safeJson<DeviceApprovalRecord>(raw);
      if (!rec || rec.purpose !== "device-approval" || rec.userId !== actor.userId || rec.expiresAt <= this.now()) {
        await this.store.removeMember(`udchal:${actor.userId}`, id);
        continue;
      }
      const dev = await this.deviceInfo(rec.pendingDeviceId);
      if (!dev || dev.userId !== actor.userId || dev.status !== "pending") {
        await this.store.removeMember(`udchal:${actor.userId}`, id);
        continue;
      }
      out.push(this.toChallengeInfo(rec));
    }
    return out;
  }

  async approveDeviceWithChallenge(
    actor: Actor,
    challengeId: string,
    input: { pairingCode?: string; challengeToken?: string; approverDeviceCredential?: string }
  ): Promise<DeviceInfo> {
    await this.verifyActor(actor);
    const rateKey: AttemptKey = { scope: "device-approval", ip: actor.ip ?? "unknown", account: actor.userId };
    const gate = await this.guard.check(rateKey);
    if (!gate.allowed) throw new ZtfError("ZTF_RATE_LIMITED", `Too many attempts; retry in ${gate.retryAfterSeconds}s`, 429);

    const approver = await this.verifyDeviceCredential(actor.userId, input?.approverDeviceCredential);
    if (!approver || approver.status !== "trusted") {
      await this.failApproval(actor.userId, actor.ip, approver ? `approver-${approver.status}` : "approver-untrusted");
      throw new ZtfError("ZTF_ACCESS_DENIED", "An existing trusted device belonging to this user is required", 403);
    }

    if (typeof challengeId !== "string" || !SID.test(challengeId)) {
      await this.failApproval(actor.userId, actor.ip, "invalid-id");
      throw invalidChallenge();
    }
    const raw = await this.store.get(`dchal:${challengeId}`);
    const rec = safeJson<DeviceApprovalRecord>(raw);
    if (!rec || rec.purpose !== "device-approval" || rec.userId !== actor.userId || rec.expiresAt <= this.now()) {
      await this.failApproval(actor.userId, actor.ip, "not-found-or-expired");
      throw invalidChallenge();
    }
    if (!rec.methods.includes("trusted-device")) {
      await this.failApproval(actor.userId, actor.ip, "method-not-allowed", rec.pendingDeviceId);
      throw invalidChallenge();
    }
    if (approver.deviceId === rec.pendingDeviceId) {
      await this.failApproval(actor.userId, actor.ip, "self-approval", rec.pendingDeviceId);
      throw invalidChallenge("A pending device cannot approve itself");
    }

    const secretHash = this.parseChallengeSecretHash(challengeId, input?.challengeToken);
    if (secretHash === "" || (secretHash !== undefined && !eqHex(secretHash, rec.secretHash))) {
      await this.failApproval(actor.userId, actor.ip, "bad-token", rec.pendingDeviceId);
      throw invalidChallenge();
    }

    const pending = await this.deviceInfo(rec.pendingDeviceId);
    if (!pending || pending.userId !== actor.userId || pending.status !== "pending") {
      await this.failApproval(actor.userId, actor.ip, "device-not-pending", rec.pendingDeviceId);
      throw invalidChallenge();
    }

    let codeMac: string | undefined;
    if (rec.requireCode) {
      const remTtl = Math.max(1, Math.ceil((rec.expiresAt - this.now()) / 1000));
      const tries = await this.store.incr(`dchal:${challengeId}:tries`, remTtl);
      if (tries > this.config.deviceApprovalMaxAttempts) {
        await this.store.del(`dchal:${challengeId}`, `dchal:${challengeId}:tries`);
        await this.store.removeMember(`udchal:${actor.userId}`, challengeId);
        await this.failApproval(actor.userId, actor.ip, "max-attempts", rec.pendingDeviceId);
        throw new ZtfError("ZTF_RATE_LIMITED", "Too many pairing-code attempts; request a new challenge", 429);
      }
      const key = this.serverPairingKey() ?? (rec.codeKey ? Buffer.from(rec.codeKey, "base64url") : undefined);
      const code = typeof input?.pairingCode === "string" ? input.pairingCode.trim() : "";
      if (!key || !rec.codeMac || !/^\d{6}$/.test(code)) {
        await this.failApproval(actor.userId, actor.ip, "bad-code", rec.pendingDeviceId);
        throw invalidChallenge("Invalid pairing code");
      }
      codeMac = this.pairingMac(key, challengeId, actor.userId, rec.pendingDeviceId, code);
      if (!eqHex(codeMac, rec.codeMac)) {
        await this.failApproval(actor.userId, actor.ip, "bad-code", rec.pendingDeviceId);
        throw invalidChallenge("Invalid pairing code");
      }
    }

    const consumed = await this.store.consumeChallenge({
      key: `dchal:${challengeId}`,
      purpose: "device-approval",
      userId: actor.userId,
      deviceId: rec.pendingDeviceId,
      ...(secretHash !== undefined ? { secretHash } : {}),
      checkCode: true,
      ...(codeMac !== undefined ? { codeMac } : {}),
      nowMs: this.now(),
      stateKey: `d:${rec.pendingDeviceId}:status`,
      expectedState: "pending",
      nextState: "trusted"
    });
    if (!consumed.ok) {
      await this.failApproval(actor.userId, actor.ip, consumed.reason ?? "consume-failed", rec.pendingDeviceId);
      throw invalidChallenge();
    }
    await this.store.del(`dchal:${challengeId}:tries`);
    await this.store.removeMember(`udchal:${actor.userId}`, challengeId);
    await this.guard.success(rateKey);
    await this.recordEvent({ type: "DEVICE_APPROVED", userId: actor.userId, ip: actor.ip, detail: `device=${rec.pendingDeviceId} method=trusted-device approver=${approver.deviceId}` });
    const { secretHash: _h, ...device } = (await this.deviceInfo(rec.pendingDeviceId))!;
    return device;
  }

  async verifyDeviceApprovalTotp(
    actor: Actor,
    challengeId: string,
    input: { code: string; challengeToken?: string }
  ): Promise<DeviceInfo> {
    await this.verifyActor(actor);
    if (typeof challengeId !== "string" || !SID.test(challengeId)) {
      await this.failApproval(actor.userId, actor.ip, "invalid-id");
      throw invalidChallenge();
    }
    const raw = await this.store.get(`dchal:${challengeId}`);
    const rec = safeJson<DeviceApprovalRecord>(raw);
    if (!rec || rec.purpose !== "device-approval" || rec.userId !== actor.userId || rec.expiresAt <= this.now()) {
      await this.failApproval(actor.userId, actor.ip, "not-found-or-expired");
      throw invalidChallenge();
    }
    if (!rec.methods.includes("totp")) {
      await this.failApproval(actor.userId, actor.ip, "method-not-allowed", rec.pendingDeviceId);
      throw invalidChallenge();
    }
    const secretHash = this.parseChallengeSecretHash(challengeId, input?.challengeToken);
    if (secretHash === "" || (secretHash !== undefined && !eqHex(secretHash, rec.secretHash))) {
      await this.failApproval(actor.userId, actor.ip, "bad-token", rec.pendingDeviceId);
      throw invalidChallenge();
    }
    const pending = await this.deviceInfo(rec.pendingDeviceId);
    if (!pending || pending.userId !== actor.userId || pending.status !== "pending") {
      await this.failApproval(actor.userId, actor.ip, "device-not-pending", rec.pendingDeviceId);
      throw invalidChallenge();
    }

    // Reuses existing RFC 6238 TOTP, AES-256-GCM decryption, rate limit and single-step replay protection.
    await this.useCode(actor, `mfa:${actor.userId}`, String(input?.code ?? ""));

    const consumed = await this.store.consumeChallenge({
      key: `dchal:${challengeId}`,
      purpose: "device-approval",
      userId: actor.userId,
      deviceId: rec.pendingDeviceId,
      ...(secretHash !== undefined ? { secretHash } : {}),
      checkCode: false,
      nowMs: this.now(),
      stateKey: `d:${rec.pendingDeviceId}:status`,
      expectedState: "pending",
      nextState: "trusted"
    });
    if (!consumed.ok) {
      await this.failApproval(actor.userId, actor.ip, consumed.reason ?? "consume-failed", rec.pendingDeviceId);
      throw invalidChallenge();
    }
    await this.store.del(`dchal:${challengeId}:tries`);
    await this.store.removeMember(`udchal:${actor.userId}`, challengeId);
    await this.recordEvent({ type: "DEVICE_APPROVED", userId: actor.userId, ip: actor.ip, detail: `device=${rec.pendingDeviceId} method=totp` });
    const { secretHash: _h, ...device } = (await this.deviceInfo(rec.pendingDeviceId))!;
    return device;
  }

  async cancelDeviceApproval(actor: Actor, challengeId: string): Promise<void> {
    await this.verifyActor(actor);
    if (typeof challengeId !== "string" || !SID.test(challengeId)) throw invalidChallenge();
    const raw = await this.store.get(`dchal:${challengeId}`);
    const rec = safeJson<DeviceApprovalRecord>(raw);
    if (!rec || rec.purpose !== "device-approval" || rec.userId !== actor.userId) {
      throw new ZtfError("ZTF_INVALID_REQUEST", "Challenge not found", 404);
    }
    await this.store.del(`dchal:${challengeId}`, `dchal:${challengeId}:tries`);
    await this.store.removeMember(`udchal:${actor.userId}`, challengeId);
  }

  // ------------------------------------------------------------------ new-device login OTP verification
  private cleanLocation(v: unknown): string | null {
    if (typeof v !== "string") return null;
    // eslint-disable-next-line no-control-regex
    const cleaned = v.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 120);
    return cleaned || null;
  }

  private cleanDeviceName(requested: unknown, ua: string | undefined): string {
    if (typeof requested === "string") {
      // eslint-disable-next-line no-control-regex
      const trimmed = requested.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 80);
      if (trimmed) return trimmed;
    }
    const parsed = parseUserAgent(ua);
    if (parsed.browser && parsed.os) return `${parsed.browser} on ${parsed.os}`;
    if (parsed.browser) return parsed.browser;
    if (parsed.os) return `${parsed.os} device`;
    return "Unrecognized device";
  }

  private deviceOtpMac(key: Buffer, challengeId: string, userId: string, code: string): string {
    return createHmac("sha256", key)
      .update(JSON.stringify(["device-login-otp", challengeId, userId, code]))
      .digest("hex");
  }

  private deviceOtpRateLimits(): Partial<AttemptLimits> {
    const base = this.config.deviceOtpMaxRequestsPerWindow;
    return {
      windowSeconds: 900,
      maxPerPair: base,
      maxPerAccount: base * 2,
      maxPerIp: base * 5,
      lockoutSeconds: 900,
      delayAfter: base + 1
    };
  }

  private deviceOtpRecordTtl(): number {
    // Keep slightly past expiry so expired codes can be logged as DEVICE_OTP_EXPIRED while returning a generic error.
    return this.config.deviceOtpTtlSeconds + 60;
  }

  private deviceOtpTriesTtl(): number {
    // Preserve cumulative attempt budget across resends so resending never resets brute-force limits.
    return this.deviceOtpRecordTtl() * (this.config.deviceOtpMaxResends + 1);
  }

  private async updateDeviceLoginMeta(deviceId: string, ip: string | undefined, location: string | null): Promise<void> {
    const now = this.now();
    const existing = safeJson<DeviceLoginMeta>(await this.store.get(`d:${deviceId}:login`));
    const next: DeviceLoginMeta = {
      firstLoginAt: existing?.firstLoginAt ?? now,
      lastLoginAt: now,
      lastLocation: location ?? existing?.lastLocation ?? null
    };
    await this.store.set(`d:${deviceId}:login`, JSON.stringify(next));
    await this.store.set(`d:${deviceId}:seen`, JSON.stringify({ at: now, ip: ip ?? null }));
  }

  async checkLoginDevice(input: {
    userId: string;
    deviceCredential?: string;
    ip?: string;
    userAgent?: string;
    location?: string;
  }): Promise<DeviceLoginCheckResult> {
    this.requireUser(input?.userId);
    const verified = await this.verifyDeviceCredential(input.userId, input.deviceCredential);
    if (!verified) return { status: "unknown" };
    const loc = this.cleanLocation(input.location);
    if (verified.status === "revoked") {
      await this.recordDeviceRisk(verified.deviceId, 90, "revoked device login attempt", true, input.userId, input.ip);
      const { secretHash: _h, ...device } = verified;
      return { status: "revoked", device };
    }
    if (verified.status === "pending") {
      const { secretHash: _h, ...device } = verified;
      return { status: "pending", device };
    }
    await this.updateDeviceLoginMeta(verified.deviceId, input.ip, loc);
    const { secretHash: _h, ...device } = (await this.deviceInfo(verified.deviceId))!;
    return { status: "trusted", device };
  }

  async issueDeviceOtpChallenge(input: {
    userId: string;
    ip?: string;
    userAgent?: string;
    deviceName?: string;
    location?: string;
  }): Promise<DeviceOtpChallengeIssued> {
    this.requireUser(input?.userId);
    const rateKey: AttemptKey = { scope: "device-otp-issue", ip: input.ip ?? "unknown", account: input.userId };
    const gate = await this.guard.check(rateKey, this.deviceOtpRateLimits());
    if (!gate.allowed) {
      await this.recordEvent({
        type: "DEVICE_OTP_RATE_LIMITED", userId: input.userId, ip: input.ip,
        detail: "phase=issue"
      });
      throw new ZtfError("ZTF_RATE_LIMITED", `Too many attempts; retry in ${gate.retryAfterSeconds}s`, 429);
    }

    const ttl = this.config.deviceOtpTtlSeconds;
    const cooldown = this.config.deviceOtpResendCooldownSeconds;
    const now = this.now();
    const challengeId = randomUUID();
    const secret = randomBytes(32).toString("base64url");
    const otpCode = String(randomInt(0, 1_000_000)).padStart(6, "0");
    const serverKey = this.serverPairingKey();
    const key = serverKey ?? randomBytes(32);
    const ua = (input.userAgent ?? "").slice(0, 200);
    const location = this.cleanLocation(input.location);
    const deviceName = typeof input.deviceName === "string" && input.deviceName.trim()
      ? this.cleanDeviceName(input.deviceName, ua)
      : undefined;

    const rec: DeviceLoginOtpRecord = {
      challengeId,
      purpose: "device-login-otp",
      userId: input.userId,
      secretHash: sha(secret),
      requireCode: true,
      codeMac: this.deviceOtpMac(key, challengeId, input.userId, otpCode),
      ...(!serverKey ? { codeKey: key.toString("base64url") } : {}),
      ...(deviceName ? { deviceName } : {}),
      userAgent: ua,
      ip: input.ip ?? null,
      location,
      resends: 0,
      createdAt: now,
      expiresAt: now + ttl * 1000,
      resendAvailableAt: now + cooldown * 1000
    };

    await this.store.set(`dotp:${challengeId}`, JSON.stringify(rec), this.deviceOtpRecordTtl());
    await this.store.set(`dotp:${challengeId}:rcool`, "1", cooldown);
    await this.recordEvent({
      type: "DEVICE_OTP_REQUESTED", userId: input.userId, ip: input.ip,
      detail: `challenge=${challengeId}${location ? ` location=${location}` : ""}`
    });

    return {
      challengeId,
      purpose: "device-login-otp",
      challengeToken: `${challengeId}.${secret}`,
      otpCode,
      expiresAt: iso(rec.expiresAt),
      resendAvailableAt: iso(rec.resendAvailableAt),
      maxAttempts: this.config.deviceOtpMaxAttempts,
      maxResends: this.config.deviceOtpMaxResends
    };
  }

  async resendDeviceOtpChallenge(
    challengeId: string,
    input: { challengeToken: string; ip?: string }
  ): Promise<DeviceOtpResendIssued> {
    if (typeof challengeId !== "string" || !SID.test(challengeId)) {
      throw invalidChallenge("Verification challenge is invalid or expired");
    }
    const raw = await this.store.get(`dotp:${challengeId}`);
    const rec = safeJson<DeviceLoginOtpRecord>(raw);
    const secretHash = this.parseChallengeSecretHash(challengeId, input?.challengeToken);
    if (!rec || rec.purpose !== "device-login-otp" || !secretHash || !eqHex(secretHash, rec.secretHash)) {
      throw invalidChallenge("Verification challenge is invalid or expired");
    }
    const now = this.now();
    if (rec.expiresAt <= now) {
      await this.store.del(`dotp:${challengeId}`, `dotp:${challengeId}:tries`, `dotp:${challengeId}:rcool`);
      await this.recordEvent({
        type: "DEVICE_OTP_EXPIRED", userId: rec.userId, ip: input.ip ?? rec.ip ?? undefined,
        detail: `challenge=${challengeId} phase=resend`
      });
      throw invalidChallenge("Verification challenge is invalid or expired");
    }
    if (rec.resends >= this.config.deviceOtpMaxResends) {
      await this.recordEvent({
        type: "DEVICE_OTP_RATE_LIMITED", userId: rec.userId, ip: input.ip ?? rec.ip ?? undefined,
        detail: `challenge=${challengeId} phase=resend_limit`
      });
      throw new ZtfError("ZTF_RATE_LIMITED", `Too many attempts; retry in ${this.config.deviceOtpTtlSeconds}s`, 429);
    }

    const triesNow = Number((await this.store.get(`dotp:${challengeId}:tries`)) ?? "0");
    if (triesNow >= this.config.deviceOtpMaxAttempts) {
      await this.store.del(`dotp:${challengeId}`, `dotp:${challengeId}:tries`, `dotp:${challengeId}:rcool`);
      await this.recordEvent({
        type: "DEVICE_OTP_RATE_LIMITED", userId: rec.userId, ip: input.ip ?? rec.ip ?? undefined,
        detail: `challenge=${challengeId} phase=max_attempts`
      });
      throw new ZtfError("ZTF_RATE_LIMITED", "Too many verification attempts; sign in again", 429);
    }

    const cooldown = this.config.deviceOtpResendCooldownSeconds;
    const coolRemaining = rec.resendAvailableAt > now ? Math.ceil((rec.resendAvailableAt - now) / 1000) : 0;
    if (coolRemaining > 0 || !(await this.store.setIfAbsent(`dotp:${challengeId}:rcool`, "1", cooldown))) {
      const wait = coolRemaining > 0 ? coolRemaining : (await this.store.ttl(`dotp:${challengeId}:rcool`)) || cooldown;
      await this.recordEvent({
        type: "DEVICE_OTP_RATE_LIMITED", userId: rec.userId, ip: input.ip ?? rec.ip ?? undefined,
        detail: `challenge=${challengeId} phase=cooldown`
      });
      throw new ZtfError("ZTF_RATE_LIMITED", `Please wait; retry in ${wait}s`, 429);
    }

    const rateKey: AttemptKey = { scope: "device-otp-issue", ip: input.ip ?? rec.ip ?? "unknown", account: rec.userId };
    const gate = await this.guard.check(rateKey, this.deviceOtpRateLimits());
    if (!gate.allowed) {
      await this.recordEvent({
        type: "DEVICE_OTP_RATE_LIMITED", userId: rec.userId, ip: input.ip ?? rec.ip ?? undefined,
        detail: `challenge=${challengeId} phase=resend_budget`
      });
      throw new ZtfError("ZTF_RATE_LIMITED", `Too many attempts; retry in ${gate.retryAfterSeconds}s`, 429);
    }

    const otpCode = String(randomInt(0, 1_000_000)).padStart(6, "0");
    const serverKey = this.serverPairingKey();
    const key = serverKey ?? (rec.codeKey ? Buffer.from(rec.codeKey, "base64url") : randomBytes(32));
    const ttl = this.config.deviceOtpTtlSeconds;
    const updated: DeviceLoginOtpRecord = {
      ...rec,
      codeMac: this.deviceOtpMac(key, challengeId, rec.userId, otpCode),
      ...(!serverKey ? { codeKey: key.toString("base64url") } : {}),
      resends: rec.resends + 1,
      expiresAt: now + ttl * 1000,
      resendAvailableAt: now + cooldown * 1000
    };
    const replaced = this.store.replaceIfMatch
      ? await this.store.replaceIfMatch(`dotp:${challengeId}`, raw!, JSON.stringify(updated), this.deviceOtpRecordTtl())
      : false;
    if (!replaced) {
      throw invalidChallenge("Verification challenge is invalid or expired");
    }
    await this.recordEvent({
      type: "DEVICE_OTP_RESENT", userId: rec.userId, ip: input.ip ?? rec.ip ?? undefined,
      detail: `challenge=${challengeId} resend=${updated.resends}`
    });

    return {
      challengeId,
      userId: rec.userId,
      otpCode,
      expiresAt: iso(updated.expiresAt),
      resendAvailableAt: iso(updated.resendAvailableAt),
      resendsRemaining: Math.max(0, this.config.deviceOtpMaxResends - updated.resends),
      attemptsRemaining: Math.max(0, this.config.deviceOtpMaxAttempts - triesNow)
    };
  }

  async verifyDeviceOtpChallenge(
    challengeId: string,
    input: { challengeToken: string; code: string; deviceName?: string; ip?: string; userAgent?: string; location?: string }
  ): Promise<DeviceOtpVerifyResult> {
    const ip = input?.ip ?? "unknown";
    if (typeof challengeId !== "string" || !SID.test(challengeId)) {
      await this.recordEvent({ type: "DEVICE_OTP_FAILED", ip: input?.ip, detail: "reason=invalid-id" });
      this.risk.recordAuthFailure(input?.ip, undefined);
      throw invalidChallenge("Verification code is invalid or expired");
    }

    const raw = await this.store.get(`dotp:${challengeId}`);
    const rec = safeJson<DeviceLoginOtpRecord>(raw);
    const secretHash = this.parseChallengeSecretHash(challengeId, input?.challengeToken);
    // Validate the HttpOnly challenge token BEFORE burning OTP attempts, preventing unauthenticated DoS.
    if (!rec || rec.purpose !== "device-login-otp" || !secretHash || !eqHex(secretHash, rec.secretHash)) {
      const gate = await this.guard.check({ scope: "device-otp-verify", ip }, { maxPerIp: 30, windowSeconds: 900, lockoutSeconds: 900, delayAfter: 10 });
      await this.recordEvent({ type: "DEVICE_OTP_FAILED", ip: input?.ip, detail: "reason=invalid-challenge" });
      this.risk.recordAuthFailure(input?.ip, undefined);
      if (!gate.allowed) throw new ZtfError("ZTF_RATE_LIMITED", `Too many attempts; retry in ${gate.retryAfterSeconds}s`, 429);
      throw invalidChallenge("Verification code is invalid or expired");
    }

    const now = this.now();
    if (rec.expiresAt <= now) {
      await this.store.del(`dotp:${challengeId}`, `dotp:${challengeId}:tries`, `dotp:${challengeId}:rcool`);
      await this.recordEvent({ type: "DEVICE_OTP_EXPIRED", userId: rec.userId, ip: input.ip, detail: `challenge=${challengeId}` });
      this.risk.recordAuthFailure(input.ip, rec.userId);
      throw invalidChallenge("Verification code is invalid or expired");
    }

    const maxAttempts = this.config.deviceOtpMaxAttempts;
    const tries = await this.store.incr(`dotp:${challengeId}:tries`, this.deviceOtpTriesTtl());
    if (tries > maxAttempts) {
      await this.store.del(`dotp:${challengeId}`, `dotp:${challengeId}:tries`, `dotp:${challengeId}:rcool`);
      await this.recordEvent({ type: "DEVICE_OTP_RATE_LIMITED", userId: rec.userId, ip: input.ip, detail: `challenge=${challengeId} reason=max-attempts` });
      this.risk.recordAuthFailure(input.ip, rec.userId);
      throw new ZtfError("ZTF_RATE_LIMITED", "Too many verification attempts; retry in 900s", 429);
    }

    const code = typeof input?.code === "string" ? input.code.trim() : "";
    const key = this.serverPairingKey() ?? (rec.codeKey ? Buffer.from(rec.codeKey, "base64url") : undefined);
    const codeMac = key && /^\d{6}$/.test(code) ? this.deviceOtpMac(key, challengeId, rec.userId, code) : undefined;
    if (!codeMac || !eqHex(codeMac, rec.codeMac)) {
      this.risk.recordAuthFailure(input.ip, rec.userId);
      await this.recordEvent({
        type: "DEVICE_OTP_FAILED", userId: rec.userId, ip: input.ip,
        detail: `challenge=${challengeId} reason=bad-code attempt=${tries}/${maxAttempts}`
      });
      if (tries >= maxAttempts) {
        await this.store.del(`dotp:${challengeId}`, `dotp:${challengeId}:tries`, `dotp:${challengeId}:rcool`);
        await this.recordEvent({ type: "DEVICE_OTP_RATE_LIMITED", userId: rec.userId, ip: input.ip, detail: `challenge=${challengeId} reason=max-attempts` });
        throw new ZtfError("ZTF_RATE_LIMITED", "Too many verification attempts; retry in 900s", 429);
      }
      throw invalidChallenge("Verification code is invalid or expired");
    }

    if ((await this.store.members(`ud:${rec.userId}`)).length >= 20) {
      throw new ZtfValidationError("Device limit reached; revoke an unused device first");
    }

    const consumed = await this.store.consumeChallenge({
      key: `dotp:${challengeId}`,
      purpose: "device-login-otp",
      userId: rec.userId,
      secretHash,
      checkCode: true,
      codeMac,
      nowMs: now
    });
    if (!consumed.ok) {
      await this.recordEvent({
        type: "DEVICE_OTP_FAILED", userId: rec.userId, ip: input.ip,
        detail: `challenge=${challengeId} reason=${consumed.reason ?? "consume-failed"}`
      });
      throw invalidChallenge("Verification code is invalid or expired");
    }
    await this.store.del(`dotp:${challengeId}:tries`, `dotp:${challengeId}:rcool`);

    // Never re-trust a previously revoked device ID: always issue a brand-new 256-bit device credential.
    const ua = (input.userAgent ?? rec.userAgent ?? "").slice(0, 200);
    const parsedUa = parseUserAgent(ua);
    const deviceId = randomUUID();
    const deviceSecret = randomBytes(32).toString("base64url");
    const deviceCredential = `${deviceId}.${deviceSecret}`;
    const name = this.cleanDeviceName(input.deviceName ?? rec.deviceName, ua);
    const location = this.cleanLocation(input.location) ?? rec.location ?? null;
    const deviceRec: DeviceRecord = {
      userId: rec.userId,
      name,
      userAgent: ua,
      os: parsedUa.os,
      browser: parsedUa.browser,
      createdAt: now,
      secretHash: sha(deviceSecret)
    };
    const loginMeta: DeviceLoginMeta = { firstLoginAt: now, lastLoginAt: now, lastLocation: location };

    await this.store.set(`d:${deviceId}`, JSON.stringify(deviceRec));
    await this.store.set(`d:${deviceId}:status`, "trusted");
    await this.store.set(`d:${deviceId}:seen`, JSON.stringify({ at: now, ip: input.ip ?? rec.ip ?? null }));
    await this.store.set(`d:${deviceId}:login`, JSON.stringify(loginMeta));
    await this.store.setIfAbsent(`ufirst:${rec.userId}`, "1");
    await this.store.addMember(`ud:${rec.userId}`, deviceId);
    await this.store.addMember("devices", deviceId);

    await this.recordEvent({
      type: "DEVICE_OTP_VERIFIED", userId: rec.userId, ip: input.ip,
      detail: `challenge=${challengeId} device=${deviceId}${location ? ` location=${location}` : ""}`
    });
    await this.recordEvent({
      type: "DEVICE_REGISTERED", userId: rec.userId, ip: input.ip,
      detail: `device=${deviceId} status=trusted method=email-otp`
    });

    const session = await this.createSession({
      userId: rec.userId,
      ip: input.ip ?? rec.ip ?? undefined,
      userAgent: ua,
      deviceCredential
    });
    const { secretHash: _h, ...device } = (await this.deviceInfo(deviceId))!;
    return { device, deviceCredential, session };
  }

  async cancelDeviceOtpChallenge(challengeId: string, input: { challengeToken: string }): Promise<void> {
    if (typeof challengeId !== "string" || !SID.test(challengeId)) return;
    const raw = await this.store.get(`dotp:${challengeId}`);
    const rec = safeJson<DeviceLoginOtpRecord>(raw);
    const secretHash = this.parseChallengeSecretHash(challengeId, input?.challengeToken);
    if (!rec || rec.purpose !== "device-login-otp" || !secretHash || !eqHex(secretHash, rec.secretHash)) {
      return;
    }
    await this.store.del(`dotp:${challengeId}`, `dotp:${challengeId}:tries`, `dotp:${challengeId}:rcool`);
  }

  // ------------------------------------------------------------------ generic step-up challenges & single-use grants
  private async failStepUp(userId: string, ip: string | undefined, reason: string, extra?: string) {
    await this.recordEvent({
      type: "STEP_UP_FAILED", userId, ip,
      detail: `${extra ? `${extra} ` : ""}reason=${reason}`
    });
  }

  async requestStepUpChallenge(actor: Actor, input: StepUpChallengeInput): Promise<StepUpChallengeIssued> {
    const session = await this.verifyActor(actor);
    if (!input || typeof input.resource !== "string" || !STEP_UP_NAME_RE.test(input.resource)) {
      throw new ZtfValidationError("resource is required and must be a simple name");
    }
    if (typeof input.action !== "string" || !STEP_UP_NAME_RE.test(input.action)) {
      throw new ZtfValidationError("action is required and must be a simple name");
    }
    const resourceAttributes = cleanResourceAttrs(input.resourceAttributes);

    let boundDeviceId = session.deviceId ?? "";
    if (input.deviceCredential !== undefined) {
      const dev = await this.verifyDeviceCredential(actor.userId, input.deviceCredential);
      if (!dev) {
        await this.failStepUp(actor.userId, actor.ip, "invalid-device-credential", `resource=${input.resource} action=${input.action}`);
        throw new ZtfError("ZTF_ACCESS_DENIED", "Device credential is invalid", 403);
      }
      if (dev.status === "revoked") {
        await this.failStepUp(actor.userId, actor.ip, "device-revoked", `device=${dev.deviceId}`);
        throw new ZtfError("ZTF_ACCESS_DENIED", "This device has been revoked", 403);
      }
      if (session.deviceId && session.deviceId !== dev.deviceId) {
        await this.failStepUp(actor.userId, actor.ip, "device-session-mismatch", `device=${dev.deviceId}`);
        throw new ZtfError("ZTF_ACCESS_DENIED", "Device does not match the active session", 403);
      }
      boundDeviceId = dev.deviceId;
    }

    const ttl = this.config.stepUpChallengeTtlSeconds;
    const now = this.now();
    const challengeId = randomUUID();
    const secret = randomBytes(32).toString("base64url"); // 256 bits CSPRNG entropy
    const resourceHash = computeResourceHash(input.resource, input.action, resourceAttributes);
    const methods: StepUpMethod[] = [...this.config.stepUpMethods];
    const rec: StepUpChallengeRecord = {
      challengeId, purpose: "step-up", userId: actor.userId, sessionId: session.sessionId,
      deviceId: boundDeviceId, resource: input.resource, action: input.action, resourceHash,
      secretHash: sha(secret), methods, createdAt: now, expiresAt: now + ttl * 1000
    };
    await this.store.set(`schal:${challengeId}`, JSON.stringify(rec), ttl);
    await this.recordEvent({
      type: "STEP_UP_CHALLENGE_ISSUED", userId: actor.userId, ip: actor.ip,
      detail: `challenge=${challengeId} resource=${rec.resource} action=${rec.action}`
    });
    return {
      challengeId, resource: rec.resource, action: rec.action, resourceHash: rec.resourceHash,
      methods, createdAt: iso(rec.createdAt), expiresAt: iso(rec.expiresAt),
      challengeToken: `${challengeId}.${secret}`
    };
  }

  async verifyStepUpChallenge(actor: Actor, challengeId: string, input: StepUpVerifyInput): Promise<StepUpGrantIssued> {
    const session = await this.verifyActor(actor);
    if (!input || (input.method !== "totp" && input.method !== "trusted-device")) {
      throw new ZtfValidationError('method must be "totp" or "trusted-device"');
    }
    if (input.method === "trusted-device") {
      const rateKey: AttemptKey = { scope: "step-up-device", ip: actor.ip ?? "unknown", account: actor.userId };
      const gate = await this.guard.check(rateKey);
      if (!gate.allowed) throw new ZtfError("ZTF_RATE_LIMITED", `Too many attempts; retry in ${gate.retryAfterSeconds}s`, 429);
    }
    if (typeof challengeId !== "string" || !SID.test(challengeId)) {
      await this.failStepUp(actor.userId, actor.ip, "invalid-id");
      throw invalidChallenge("Step-up challenge is invalid, expired, or already used");
    }
    const raw = await this.store.get(`schal:${challengeId}`);
    const rec = safeJson<StepUpChallengeRecord>(raw);
    if (!rec || rec.purpose !== "step-up" || rec.userId !== actor.userId || rec.expiresAt <= this.now()) {
      await this.failStepUp(actor.userId, actor.ip, "not-found-or-expired");
      throw invalidChallenge("Step-up challenge is invalid, expired, or already used");
    }
    if (rec.sessionId !== session.sessionId) {
      await this.failStepUp(actor.userId, actor.ip, "wrong-session", `challenge=${challengeId}`);
      throw invalidChallenge("Step-up challenge belongs to a different session");
    }
    if (!rec.methods.includes(input.method)) {
      await this.failStepUp(actor.userId, actor.ip, "method-not-allowed", `challenge=${challengeId}`);
      throw invalidChallenge("Verification method is not allowed for this challenge");
    }

    const secretHash = this.parseChallengeSecretHash(challengeId, input.challengeToken);
    if (secretHash === "" || (secretHash !== undefined && !eqHex(secretHash, rec.secretHash))) {
      await this.failStepUp(actor.userId, actor.ip, "bad-token", `challenge=${challengeId}`);
      throw invalidChallenge("Step-up challenge is invalid, expired, or already used");
    }

    if (input.method === "trusted-device") {
      const approver = await this.verifyDeviceCredential(actor.userId, input.deviceCredential);
      if (!approver || approver.status !== "trusted") {
        await this.failStepUp(actor.userId, actor.ip, approver ? `device-${approver.status}` : "device-untrusted", `challenge=${challengeId}`);
        throw new ZtfError("ZTF_ACCESS_DENIED", "A verified, trusted device belonging to this user is required", 403);
      }
      if (!rec.deviceId || approver.deviceId !== rec.deviceId) {
        await this.failStepUp(actor.userId, actor.ip, "wrong-device", `challenge=${challengeId}`);
        throw new ZtfError("ZTF_ACCESS_DENIED", "Verification must come from the bound trusted device", 403);
      }
    } else {
      if (input.deviceCredential !== undefined) {
        const dev = await this.verifyDeviceCredential(actor.userId, input.deviceCredential);
        if (!dev || dev.status === "revoked" || dev.deviceId !== rec.deviceId) {
          await this.failStepUp(actor.userId, actor.ip, dev ? `device-${dev.status}-or-mismatch` : "invalid-device", `challenge=${challengeId}`);
          throw new ZtfError("ZTF_ACCESS_DENIED", "Device does not match the step-up challenge", 403);
        }
      } else if (rec.deviceId && session.deviceId !== rec.deviceId) {
        await this.failStepUp(actor.userId, actor.ip, "wrong-device", `challenge=${challengeId}`);
        throw new ZtfError("ZTF_ACCESS_DENIED", "Device does not match the step-up challenge", 403);
      }
      // Reuses existing RFC 6238 TOTP, AES-256-GCM decryption, rate limiting, and single-step replay protection.
      await this.useCode(actor, `mfa:${actor.userId}`, String(input.code ?? ""));
    }

    const consumed = await this.store.consumeChallenge({
      key: `schal:${challengeId}`,
      purpose: "step-up",
      userId: actor.userId,
      ...(secretHash !== undefined ? { secretHash } : {}),
      checkCode: false,
      nowMs: this.now()
    });
    if (!consumed.ok) {
      await this.failStepUp(actor.userId, actor.ip, consumed.reason ?? "consume-failed", `challenge=${challengeId}`);
      throw invalidChallenge("Step-up challenge is invalid, expired, or already used");
    }

    if (input.method === "trusted-device") {
      await this.guard.success({ scope: "step-up-device", ip: actor.ip ?? "unknown", account: actor.userId });
    }

    const ttl = this.config.stepUpGrantTtlSeconds;
    const now = this.now();
    const grantId = randomUUID();
    const grantSecret = randomBytes(32).toString("base64url"); // 256 bits CSPRNG entropy
    const grantRec: StepUpGrantRecord = {
      grantId, secretHash: sha(grantSecret), userId: rec.userId, sessionId: rec.sessionId,
      action: rec.action, resource: rec.resource, resourceHash: rec.resourceHash,
      deviceId: rec.deviceId, createdAt: now, expiresAt: now + ttl * 1000
    };
    await this.store.set(`sgrant:${grantId}`, JSON.stringify(grantRec), ttl);
    await this.recordEvent({
      type: "STEP_UP_VERIFIED", userId: actor.userId, ip: actor.ip,
      detail: `challenge=${challengeId} method=${input.method} resource=${rec.resource} action=${rec.action}`
    });
    await this.recordEvent({
      type: "STEP_UP_GRANT_ISSUED", userId: actor.userId, ip: actor.ip,
      detail: `grant=${grantId} resource=${rec.resource} action=${rec.action}`
    });
    return {
      grantId, grant: `${grantId}.${grantSecret}`,
      resource: rec.resource, action: rec.action, resourceHash: rec.resourceHash,
      expiresAt: iso(grantRec.expiresAt)
    };
  }

  async cancelStepUpChallenge(actor: Actor, challengeId: string): Promise<void> {
    await this.verifyActor(actor);
    if (typeof challengeId !== "string" || !SID.test(challengeId)) {
      throw invalidChallenge("Step-up challenge is invalid, expired, or already used");
    }
    const raw = await this.store.get(`schal:${challengeId}`);
    const rec = safeJson<StepUpChallengeRecord>(raw);
    if (!rec || rec.purpose !== "step-up" || rec.userId !== actor.userId) {
      throw new ZtfError("ZTF_INVALID_REQUEST", "Challenge not found", 404);
    }
    await this.store.del(`schal:${challengeId}`);
  }

  /**
   * Atomically consumes a single-use step-up grant strictly bound to
   * (userId, sessionId, action, resource, resourceHash, deviceId).
   * Store errors propagate so callers fail closed with HTTP 503.
   * Deliberately NOT exposed on SECURITY_RPC: only DecisionService calls this after policy ALLOW.
   */
  async consumeStepUpGrant(input: {
    grant: string;
    userId: string;
    sessionId: string;
    action: string;
    resource: string;
    resourceAttributes: Record<string, AttrPrimitive>;
    deviceId: string;
    ip?: string;
    requestId?: string;
  }): Promise<{ ok: boolean; reason?: string }> {
    const parts = typeof input.grant === "string" && input.grant.length <= 256 ? input.grant.split(".") : [];
    const [grantId, secret] = parts.length === 2 ? parts : [];
    if (!grantId || !secret || !SID.test(grantId) || secret.length < 16) {
      await this.recordEvent({
        type: "STEP_UP_GRANT_REJECTED", userId: input.userId, ip: input.ip, requestId: input.requestId,
        detail: `resource=${input.resource} action=${input.action} reason=malformed`
      });
      return { ok: false, reason: "malformed" };
    }
    const resourceHash = computeResourceHash(input.resource, input.action, input.resourceAttributes);
    const res = await this.store.consumeGrant({
      key: `sgrant:${grantId}`,
      secretHash: sha(secret),
      userId: input.userId,
      sessionId: input.sessionId,
      action: input.action,
      resource: input.resource,
      resourceHash,
      deviceId: input.deviceId,
      nowMs: this.now()
    });
    if (!res.ok) {
      await this.recordEvent({
        type: "STEP_UP_GRANT_REJECTED", userId: input.userId, ip: input.ip, requestId: input.requestId,
        detail: `grant=${grantId} resource=${input.resource} action=${input.action} reason=${res.reason ?? "rejected"}`
      });
      return { ok: false, reason: res.reason };
    }
    await this.recordEvent({
      type: "STEP_UP_GRANT_CONSUMED", userId: input.userId, ip: input.ip, requestId: input.requestId,
      detail: `grant=${grantId} resource=${input.resource} action=${input.action}`
    });
    return { ok: true };
  }

  // ------------------------------------------------------------------ MFA
  private cipherKey(): Buffer {
    if (!this.config.mfaKey) throw new ZtfError("ZTF_NOT_CONFIGURED", "MFA is not configured (set mfaKey / ZTF_MFA_KEY)", 500);
    return createHash("sha256").update(this.config.mfaKey).digest();
  }
  private seal(plain: string): string {
    const iv = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", this.cipherKey(), iv);
    const data = Buffer.concat([c.update(plain, "utf8"), c.final()]);
    return Buffer.concat([iv, c.getAuthTag(), data]).toString("base64");
  }
  private open(sealed: string): string {
    const b = Buffer.from(sealed, "base64");
    const d = createDecipheriv("aes-256-gcm", this.cipherKey(), b.subarray(0, 12));
    d.setAuthTag(b.subarray(12, 28));
    return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8");
  }
  private fresh(s: SessionInfo | undefined): boolean {
    return !!s?.mfaAt && this.now() - Date.parse(s.mfaAt) <= this.config.stepUpTtlSeconds * 1000;
  }

  async mfaEnroll(actor: Actor): Promise<MfaEnrollment> {
    const session = await this.verifyActor(actor);
    if (await this.store.get(`mfa:${actor.userId}`)) {
      if (!this.fresh(session)) throw new ZtfError("ZTF_STEP_UP_REQUIRED", "Verify the current MFA code before replacing it", 403);
    } else if (actor.tokenIssuedAt === undefined || this.now() / 1000 - actor.tokenIssuedAt > this.config.freshLoginSeconds) {
      throw new ZtfError("ZTF_STEP_UP_REQUIRED", "Sign in again before enrolling MFA", 403);
    }
    const secret = newTotpSecret();
    await this.store.set(`mfapending:${actor.userId}`, this.seal(secret), 600);
    return { secret, otpauthUrl: `otpauth://totp/ZTF-JS:${encodeURIComponent(actor.userId)}?secret=${secret}&issuer=ZTF-JS` };
  }

  private async useCode(actor: Actor, secretKey: string, code: string): Promise<SessionInfo> {
    const session = await this.verifyActor(actor);
    const key: AttemptKey = { scope: "mfa", ip: actor.ip ?? "unknown", account: actor.userId };
    const gate = await this.guard.check(key);
    if (!gate.allowed) throw new ZtfError("ZTF_RATE_LIMITED", `Too many attempts; retry in ${gate.retryAfterSeconds}s`, 429);
    const sealed = await this.store.get(secretKey);
    const step = sealed ? matchTotp(this.open(sealed), String(code), this.now()) : undefined;
    // Each time-step is accepted once (replay protection).
    if (step === undefined || !(await this.store.setIfAbsent(`mfaused:${actor.userId}:${step}`, "1", 120))) {
      this.risk.recordAuthFailure(undefined, actor.userId);
      await this.recordEvent({ type: "MFA_FAILED", userId: actor.userId, ip: actor.ip });
      throw new ZtfError("ZTF_MFA_INVALID", "Invalid or already used code", 401);
    }
    await this.guard.success(key);
    await this.store.set(`s:${session.sessionId}:mfa`, String(this.now()), this.config.absoluteTimeoutSeconds);
    // The verified user re-baselines the session context.
    await this.store.set(`s:${session.sessionId}:ctx`, JSON.stringify({ ip: actor.ip ?? session.ip, userAgent: actor.userAgent ?? session.userAgent }), this.config.absoluteTimeoutSeconds);
    return session;
  }

  async mfaConfirm(actor: Actor, code: string): Promise<void> {
    await this.useCode(actor, `mfapending:${actor.userId}`, code);
    await this.store.set(`mfa:${actor.userId}`, (await this.store.get(`mfapending:${actor.userId}`))!);
    await this.store.del(`mfapending:${actor.userId}`);
    await this.recordEvent({ type: "MFA_ENROLLED", userId: actor.userId, ip: actor.ip });
  }

  async mfaVerify(actor: Actor, code: string): Promise<void> {
    await this.useCode(actor, `mfa:${actor.userId}`, code);
    await this.recordEvent({ type: "MFA_VERIFIED", userId: actor.userId, ip: actor.ip });
  }

  // ------------------------------------------------------------------ brute force
  attemptCheck(key: AttemptKey, limits?: Partial<AttemptLimits>): Promise<AttemptVerdict> {
    this.requireKey(key);
    return this.guard.check(key, limits);
  }
  async attemptSuccess(key: AttemptKey): Promise<void> { this.requireKey(key); await this.guard.success(key); }

  private requireKey(k: AttemptKey) {
    if (!k || typeof k.scope !== "string" || typeof k.ip !== "string" || (k.account !== undefined && typeof k.account !== "string")) {
      throw new ZtfValidationError("scope and ip are required");
    }
  }
  private requireUser(id: unknown): asserts id is string {
    if (typeof id !== "string" || !id || id.length > 256) throw new ZtfValidationError("userId is required");
  }

  // ------------------------------------------------------------------ per-request verification
  async evaluate(userId: string, v: VerificationEvidence, signals: { sourceIp?: string; userAgent?: string }): Promise<Verdict> {
    const out: Verdict = { signals: [], stepUp: !!v.stepUp, mfaFresh: false };
    const actor: Actor = { userId, sessionId: v.sessionId, tokenId: v.tokenId, tokenIssuedAt: v.tokenIssuedAt };
    const s = await this.sessionProblem(actor, v.requireSession);
    if (s.code) return { ...out, deny: { code: s.code, reason: s.reason } };
    const session = s.session;

    let device: (DeviceInfo & { secretHash: string }) | undefined;
    if (v.deviceMode !== "off") {
      device = await this.verifyDeviceCredential(userId, v.deviceCredential);
      if (device?.status === "revoked") {
        await this.recordDeviceRisk(device.deviceId, 90, "revoked device used", true, userId, signals.sourceIp);
        return { ...out, deny: { code: "DENY_DEVICE_REVOKED", reason: "This device has been revoked" } };
      }
      if (!device || device.status !== "trusted") {
        if (device) {
          out.deviceId = device.deviceId;
          out.deviceAnomaly = true;
          out.deviceAnomalyReason = "device awaiting approval";
          if (session) await this.store.set(`s:${session.sessionId}:device`, device.deviceId, this.config.absoluteTimeoutSeconds);
        }
        if (v.deviceMode === "require") {
          if (device) await this.recordDeviceRisk(device.deviceId, 60, "device awaiting approval", true, userId, signals.sourceIp);
          return { ...out, deny: { code: "DENY_DEVICE_UNTRUSTED", reason: "A registered, trusted device is required" } };
        }
        out.signals.push({ points: 25, reason: device ? "device awaiting approval" : "unknown device" });
        if (v.deviceMode === "step-up") out.stepUp = true;
      } else {
        out.deviceId = device.deviceId;
        if (signals.userAgent && uaFamily(device.userAgent) !== uaFamily(signals.userAgent)) {
          out.signals.push({ points: 35, reason: "device context changed (browser/OS differs from registration)" });
          out.stepUp = true;
          out.deviceAnomaly = true;
          out.deviceAnomalyReason = "device context changed (browser/OS differs)";
        }
        await this.store.set(`d:${device.deviceId}:seen`, JSON.stringify({ at: this.now(), ip: signals.sourceIp ?? null }));
        if (session) await this.store.set(`s:${session.sessionId}:device`, device.deviceId, this.config.absoluteTimeoutSeconds);
      }
    }

    if (session) {
      out.mfaFresh = this.fresh(session);
      const uaChanged = !!signals.userAgent && !!session.userAgent && uaFamily(session.userAgent) !== uaFamily(signals.userAgent);
      if (uaChanged) out.signals.push({ points: 35, reason: "session context changed (browser/OS differs)" });
      if (signals.sourceIp && session.ip && session.ip !== signals.sourceIp) out.signals.push({ points: 10, reason: "session source IP changed" });
      if (uaChanged) {
        out.stepUp = true;
        if (await this.store.setIfAbsent(`s:${session.sessionId}:flagged`, "1", 300)) {
          await this.recordEvent({ type: "SESSION_CONTEXT_CHANGED", userId, ip: signals.sourceIp });
        }
      }
      await this.touch(session);
    }
    return out;
  }

  // ------------------------------------------------------------------ administration
  async adminSessions(userId?: string): Promise<SessionInfo[]> {
    if (userId) return this.sessionsOf(userId);
    const users = (await this.store.members("users")).slice(0, 500);
    return (await Promise.all(users.map((u) => this.sessionsOf(u)))).flat().sort((a, b) => (a.lastSeenAt < b.lastSeenAt ? 1 : -1)).slice(0, 500);
  }
  async adminRevokeSession(id: string) {
    if (!(await this.sessionInfo(id))) throw new ZtfError("ZTF_INVALID_REQUEST", "Session not found", 404);
    await this.revokeSession(id, "revoked by administrator");
  }
  adminDevices(userId?: string) { return this.devicesOf(userId); }
  adminApproveDevice(id: string) { return this.setDeviceStatus(id, "trusted"); }
  adminRevokeDevice(id: string) { return this.setDeviceStatus(id, "revoked"); }
  async adminResetMfa(userId: string) {
    this.requireUser(userId);
    await this.store.del(`mfa:${userId}`, `mfapending:${userId}`);
    await this.revokeAllSessions(userId, "MFA reset by administrator");
    await this.recordEvent({ type: "MFA_RESET", userId });
  }
  private async buildObservedUser(
    userId: string,
    rolesMap: Map<string, string[]>,
    lastLoginMap: Map<string, string>,
    lastIpMap: Map<string, string>,
    lastDecisionSeenMap: Map<string, string>
  ): Promise<{ user: ObservedUserSummary; sessions: SessionInfo[]; devices: DeviceInfo[] }> {
    const [sessions, devices, mfaRaw] = await Promise.all([
      this.sessionsOf(userId),
      this.devicesOf(userId),
      this.store.get(`mfa:${userId}`)
    ]);
    sessions.sort((a, b) => (a.lastSeenAt < b.lastSeenAt ? 1 : -1));
    let lastSeenAt: string | null = lastDecisionSeenMap.get(userId) ?? null;
    let lastIp: string | null = lastIpMap.get(userId) ?? null;
    for (const s of sessions) {
      if (!lastSeenAt || s.lastSeenAt > lastSeenAt) {
        lastSeenAt = s.lastSeenAt;
        if (s.ip) lastIp = s.ip;
      }
    }
    for (const d of devices) {
      if (d.lastSeenAt && (!lastSeenAt || d.lastSeenAt > lastSeenAt)) {
        lastSeenAt = d.lastSeenAt;
        if (d.lastIp) lastIp = d.lastIp;
      }
    }
    const user: ObservedUserSummary = {
      userId,
      roles: rolesMap.get(userId) ?? [],
      mfaEnrolled: !!mfaRaw,
      sessionCount: sessions.length,
      activeSessionCount: sessions.filter((s) => !s.revoked).length,
      deviceCount: devices.length,
      trustedDeviceCount: devices.filter((d) => d.status === "trusted").length,
      pendingDeviceCount: devices.filter((d) => d.status === "pending").length,
      revokedDeviceCount: devices.filter((d) => d.status === "revoked").length,
      lastSeenAt,
      lastLoginAt: lastLoginMap.get(userId) ?? null,
      lastIp
    };
    return { user, sessions, devices };
  }
  private async collectAuditUserSignals() {
    const rolesMap = new Map<string, string[]>();
    const lastLoginMap = new Map<string, string>();
    const lastIpMap = new Map<string, string>();
    const lastSeenMap = new Map<string, string>();
    const ids = new Set<string>();
    try {
      const [decisions, secEvents] = await Promise.all([
        this.audit.query({ eventType: "decision", page: 1, pageSize: 200 }),
        this.audit.query({ eventType: "security", page: 1, pageSize: 200 })
      ]);
      for (const e of decisions.items) {
        if (!e.principalId) continue;
        ids.add(e.principalId);
        if (!rolesMap.has(e.principalId) && e.roles?.length) rolesMap.set(e.principalId, [...e.roles]);
        if (!lastSeenMap.has(e.principalId)) lastSeenMap.set(e.principalId, e.timestamp);
        if (!lastIpMap.has(e.principalId) && e.sourceIp) lastIpMap.set(e.principalId, e.sourceIp);
      }
      for (const e of secEvents.items) {
        if (!e.principalId) continue;
        ids.add(e.principalId);
        if (e.reasonCode === "LOGIN_SUCCEEDED" && !lastLoginMap.has(e.principalId)) {
          lastLoginMap.set(e.principalId, e.timestamp);
        }
        if (!lastIpMap.has(e.principalId) && e.sourceIp) lastIpMap.set(e.principalId, e.sourceIp);
      }
    } catch {
      // Keep Redis-observed identities visible even if the audit store is temporarily unavailable.
    }
    return { ids, rolesMap, lastLoginMap, lastIpMap, lastSeenMap };
  }
  async adminUsers(opts: { q?: string; page?: number; pageSize?: number } = {}): Promise<{ items: ObservedUserSummary[]; total: number; page: number; pageSize: number }> {
    const redisUsers = (await this.store.members("users")).slice(0, 500);
    const signals = await this.collectAuditUserSignals();
    const allIds = [...new Set([...redisUsers, ...signals.ids])].slice(0, 500);
    const built = await Promise.all(
      allIds.map((id) => this.buildObservedUser(id, signals.rolesMap, signals.lastLoginMap, signals.lastIpMap, signals.lastSeenMap))
    );
    const needle = opts.q?.trim().toLowerCase();
    const filtered = built
      .map((b) => b.user)
      .filter((u) => !needle || u.userId.toLowerCase().includes(needle) || u.roles.some((r) => r.toLowerCase().includes(needle)))
      .sort((a, b) => ((a.lastSeenAt ?? "") < (b.lastSeenAt ?? "") ? 1 : (a.lastSeenAt ?? "") > (b.lastSeenAt ?? "") ? -1 : a.userId < b.userId ? -1 : 1));
    const page = Math.max(1, opts.page ?? 1);
    const pageSize = Math.max(1, Math.min(200, opts.pageSize ?? 50));
    return { items: filtered.slice((page - 1) * pageSize, page * pageSize), total: filtered.length, page, pageSize };
  }
  async adminUser(userId: string): Promise<ObservedUserDetail> {
    this.requireUser(userId);
    const signals = await this.collectAuditUserSignals();
    const detail = await this.buildObservedUser(userId, signals.rolesMap, signals.lastLoginMap, signals.lastIpMap, signals.lastSeenMap);
    const knownInRedis = (await this.store.members("users")).includes(userId);
    if (!knownInRedis && !signals.ids.has(userId) && detail.sessions.length === 0 && detail.devices.length === 0 && !detail.user.mfaEnrolled) {
      throw new ZtfError("ZTF_INVALID_REQUEST", "User not found", 404);
    }
    return detail;
  }
  async status() {
    const { mfaKey, challengeKey: _ck, accountHashKey: _ak, ...config } = this.config;
    return {
      store: this.store.name,
      storeUp: await this.store.ping(),
      mfaConfigured: !!mfaKey,
      accountHashConfigured: this.accountHashConfigured,
      config
    };
  }
}
