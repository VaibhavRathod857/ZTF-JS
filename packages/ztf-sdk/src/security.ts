/** Browser-safe types for continuous verification and attack protection. */
import type { AttrPrimitive } from "./types.js";

/** How an unregistered device is treated. A revoked device is ALWAYS denied. */
export type DeviceMode = "off" | "monitor" | "step-up" | "require";

/** Evidence the PEP (service-authenticated) attaches to a decision request. */
export interface VerificationEvidence {
  requireSession: boolean;
  deviceMode: DeviceMode;
  /** The route is sensitive: require recent MFA regardless of risk. */
  stepUp?: boolean;
  sessionId?: string;
  tokenId?: string;
  /** Token `iat`, seconds since the epoch. */
  tokenIssuedAt?: number;
  /** Secret from the HttpOnly device cookie ("<deviceId>.<secret>"). Never logged or cached. */
  deviceCredential?: string;
  /** Single-use step-up grant from X-ZTF-Step-Up-Grant ("<grantId>.<secret>"). Never logged or cached. */
  stepUpGrant?: string;
  /** Require a single-use action-bound step-up grant rather than session-level MFA freshness. */
  requireStepUpGrant?: boolean;
}

export type DeviceStatus = "trusted" | "pending" | "revoked";

export interface DeviceInfo {
  deviceId: string;
  userId: string;
  name: string;
  status: DeviceStatus;
  userAgent: string;
  /** Descriptive metadata parsed from User-Agent (never used as identity). */
  os?: string | null;
  /** Descriptive metadata parsed from User-Agent (never used as identity). */
  browser?: string | null;
  createdAt: string;
  lastSeenAt: string | null;
  lastIp: string | null;
  /** Timestamp of first successful login completed on this device (when tracked). */
  firstLoginAt?: string | null;
  /** Timestamp of most recent successful login completed on this device (when tracked). */
  lastLoginAt?: string | null;
  /** Approximate login location supplied only by a trusted server-side source (never fabricated). */
  lastLocation?: string | null;
  /** Bounded server-computed risk score (0..100). */
  riskScore?: number;
  /** True when recent anomalies or high risk were recorded for this device. */
  suspicious?: boolean;
  /** Rolling count of recent device anomalies (bounded TTL). */
  anomalyCount?: number;
}

export interface SessionInfo {
  sessionId: string;
  userId: string;
  createdAt: string;
  lastSeenAt: string;
  /** Absolute session expiration timestamp. */
  expiresAt: string;
  /** Idle expiration timestamp derived from lastSeenAt + idleTimeoutSeconds. */
  idleExpiresAt?: string;
  ip: string | null;
  userAgent: string;
  revoked: boolean;
  revokedReason: string | null;
  mfaAt: string | null;
  /** Verified linked device ID (null when unlinked or unverified). */
  deviceId?: string | null;
  deviceName?: string | null;
  deviceStatus?: DeviceStatus | null;
}

/** Observed identity summary aggregated strictly from Redis/audit telemetry (never passwords or mock data). */
export interface ObservedUserSummary {
  userId: string;
  roles: string[];
  mfaEnrolled: boolean;
  sessionCount: number;
  activeSessionCount: number;
  deviceCount: number;
  trustedDeviceCount: number;
  pendingDeviceCount: number;
  revokedDeviceCount: number;
  lastSeenAt: string | null;
  lastLoginAt: string | null;
  lastIp: string | null;
}

export interface ObservedUserDetail {
  user: ObservedUserSummary;
  sessions: SessionInfo[];
  devices: DeviceInfo[];
}

export type DeviceApprovalMethod = "trusted-device" | "totp";

export interface DeviceApprovalChallengeInfo {
  challengeId: string;
  pendingDeviceId: string;
  methods: DeviceApprovalMethod[];
  requireCode: boolean;
  createdAt: string;
  expiresAt: string;
}

export interface DeviceApprovalChallengeIssued extends DeviceApprovalChallengeInfo {
  /** Opaque challenge token ("<challengeId>.<secret>"). Shown ONCE; only SHA-256 is stored. */
  challengeToken: string;
  /** Six-digit pairing code for trusted-device approval. Shown ONCE; only HMAC is stored. */
  pairingCode?: string;
}

export type StepUpMethod = "totp" | "trusted-device";
export type StepUpGrantMode = "optional" | "required";

export interface SensitiveActionRule {
  /** Require a single-use action-bound step-up grant when this pattern matches. */
  requireStepUp?: boolean;
  /** Additional server-side risk score points (0..100) for matching operations. */
  points?: number;
}

export interface StepUpChallengeInput {
  resource: string;
  action: string;
  resourceAttributes?: Record<string, AttrPrimitive>;
  deviceCredential?: string;
}

export interface StepUpChallengeInfo {
  challengeId: string;
  resource: string;
  action: string;
  resourceHash: string;
  methods: StepUpMethod[];
  createdAt: string;
  expiresAt: string;
}

export interface StepUpChallengeIssued extends StepUpChallengeInfo {
  /** Opaque challenge token ("<challengeId>.<secret>"). Shown ONCE; only SHA-256 is stored. */
  challengeToken: string;
}

export interface StepUpVerifyInput {
  method: StepUpMethod;
  code?: string;
  challengeToken?: string;
  deviceCredential?: string;
}

export interface StepUpGrantIssued {
  grantId: string;
  /** Opaque single-use grant ("<grantId>.<secret>"). Present via X-ZTF-Step-Up-Grant. Shown ONCE. */
  grant: string;
  resource: string;
  action: string;
  resourceHash: string;
  expiresAt: string;
}

export type SecurityEventType =
  | "CSRF_REJECTED" | "XSS_DETECTED" | "BRUTE_FORCE_LOCKOUT" | "CREDENTIAL_STUFFING" | "DISTRIBUTED_GUESSING"
  | "LOGIN_SUCCEEDED" | "LOGIN_FAILED"
  | "SESSION_CREATED" | "SESSION_REVOKED" | "SESSION_CONTEXT_CHANGED" | "TOKEN_REVOKED" | "CREDENTIALS_CHANGED"
  | "DEVICE_REGISTERED" | "DEVICE_APPROVED" | "DEVICE_REVOKED" | "DEVICE_SUSPICIOUS"
  | "DEVICE_APPROVAL_REQUESTED" | "DEVICE_APPROVAL_FAILED"
  | "DEVICE_OTP_REQUESTED" | "DEVICE_OTP_RESENT" | "DEVICE_OTP_VERIFIED"
  | "DEVICE_OTP_FAILED" | "DEVICE_OTP_EXPIRED" | "DEVICE_OTP_RATE_LIMITED"
  | "STEP_UP_CHALLENGE_ISSUED" | "STEP_UP_VERIFIED" | "STEP_UP_FAILED"
  | "STEP_UP_GRANT_ISSUED" | "STEP_UP_GRANT_CONSUMED" | "STEP_UP_GRANT_REJECTED"
  | "MFA_ENROLLED" | "MFA_VERIFIED" | "MFA_FAILED" | "MFA_RESET" | "CRITICAL_RISK";

export interface AttemptKey {
  /** Endpoint family, e.g. "login", "password-reset", "otp". */
  scope: string;
  ip: string;
  /** Account identifier being targeted. Keyed HMAC-SHA256 hashed by the service before storage. */
  account?: string;
  /** When true, `account` is already canonicalized by the host app (case preserved). Default false (trimmed & lowercased). */
  canonical?: boolean;
}

export interface AttemptLimits {
  windowSeconds: number;
  /** Failures per (IP + account) before a temporary lockout. */
  maxPerPair: number;
  /** Failures per account across all IPs. */
  maxPerAccount: number;
  /** Failures per IP across all accounts. */
  maxPerIp: number;
  lockoutSeconds: number;
  /** Failures allowed before progressive delay starts. */
  delayAfter: number;
  baseDelayMs: number;
  maxDelayMs: number;
  /** Distinct accounts from one IP that indicates credential stuffing. */
  stuffingAccounts: number;
  /** Distinct IPs against one account that indicates distributed guessing. */
  distributedIps: number;
}

export interface AttemptVerdict {
  allowed: boolean;
  retryAfterSeconds: number;
  delayMs: number;
}

export interface DeviceRegistration {
  device: DeviceInfo;
  /** Store ONLY in an HttpOnly cookie. Shown once. */
  credential: string;
}

export type DeviceLoginStatus = "trusted" | "pending" | "revoked" | "unknown";

export interface DeviceLoginCheckResult {
  status: DeviceLoginStatus;
  /** Present when the credential matched a device owned by this user (never includes secretHash). */
  device?: DeviceInfo;
}

export interface DeviceOtpChallengeIssued {
  challengeId: string;
  purpose: "device-login-otp";
  /** Opaque challenge token ("<challengeId>.<secret>"). Place ONLY in an HttpOnly cookie; only SHA-256 is stored. */
  challengeToken: string;
  /** Six-digit CSPRNG OTP returned ONLY to the trusted host backend for email delivery; never stored plaintext or sent to clients. */
  otpCode: string;
  expiresAt: string;
  resendAvailableAt: string;
  maxAttempts: number;
  maxResends: number;
}

export interface DeviceOtpResendIssued {
  challengeId: string;
  /** Verified owner ID returned strictly to the trusted host backend so it can email the registered address without storing PII in PDS. */
  userId: string;
  /** Freshly rotated 6-digit CSPRNG OTP returned ONLY to the trusted host backend for email delivery. */
  otpCode: string;
  expiresAt: string;
  resendAvailableAt: string;
  resendsRemaining: number;
  attemptsRemaining: number;
}

export interface DeviceOtpVerifyResult {
  device: DeviceInfo;
  /** Store ONLY in an HttpOnly cookie. Shown once. */
  deviceCredential: string;
  session: SessionInfo;
}

export interface MfaEnrollment {
  secret: string;
  otpauthUrl: string;
}

export interface Actor {
  userId: string;
  sessionId?: string;
  tokenId?: string;
  tokenIssuedAt?: number;
  ip?: string;
  userAgent?: string;
}

/** Implemented in-process by SecurityService and remotely by PdsSecurityClient. */
export interface SecurityClient {
  createSession(input: { userId: string; ip?: string; userAgent?: string; deviceCredential?: string }): Promise<SessionInfo>;
  verifyActor(actor: Actor): Promise<SessionInfo>;
  logout(actor: Actor & { tokenExpiresAt?: number }): Promise<void>;
  listOwnSessions(actor: Actor): Promise<SessionInfo[]>;
  revokeOwnSession(actor: Actor, sessionId: string): Promise<void>;
  credentialsChanged(userId: string): Promise<void>;
  registerDevice(actor: Actor, name: string): Promise<DeviceRegistration>;
  listOwnDevices(actor: Actor): Promise<DeviceInfo[]>;
  revokeOwnDevice(actor: Actor, deviceId: string): Promise<void>;
  checkLoginDevice(input: { userId: string; deviceCredential?: string; ip?: string; userAgent?: string; location?: string }): Promise<DeviceLoginCheckResult>;
  issueDeviceOtpChallenge(input: { userId: string; ip?: string; userAgent?: string; deviceName?: string; location?: string }): Promise<DeviceOtpChallengeIssued>;
  resendDeviceOtpChallenge(challengeId: string, input: { challengeToken: string; ip?: string }): Promise<DeviceOtpResendIssued>;
  verifyDeviceOtpChallenge(
    challengeId: string,
    input: { challengeToken: string; code: string; deviceName?: string; ip?: string; userAgent?: string; location?: string }
  ): Promise<DeviceOtpVerifyResult>;
  cancelDeviceOtpChallenge(challengeId: string, input: { challengeToken: string }): Promise<void>;
  requestDeviceApproval(actor: Actor, deviceId: string, deviceCredential?: string): Promise<DeviceApprovalChallengeIssued>;
  listDeviceApprovals(actor: Actor): Promise<DeviceApprovalChallengeInfo[]>;
  approveDeviceWithChallenge(
    actor: Actor,
    challengeId: string,
    input: { pairingCode?: string; challengeToken?: string; approverDeviceCredential?: string }
  ): Promise<DeviceInfo>;
  verifyDeviceApprovalTotp(
    actor: Actor,
    challengeId: string,
    input: { code: string; challengeToken?: string }
  ): Promise<DeviceInfo>;
  cancelDeviceApproval(actor: Actor, challengeId: string): Promise<void>;
  requestStepUpChallenge(actor: Actor, input: StepUpChallengeInput): Promise<StepUpChallengeIssued>;
  verifyStepUpChallenge(actor: Actor, challengeId: string, input: StepUpVerifyInput): Promise<StepUpGrantIssued>;
  cancelStepUpChallenge(actor: Actor, challengeId: string): Promise<void>;
  mfaEnroll(actor: Actor): Promise<MfaEnrollment>;
  mfaConfirm(actor: Actor, code: string): Promise<void>;
  mfaVerify(actor: Actor, code: string): Promise<void>;
  attemptCheck(key: AttemptKey, limits?: Partial<AttemptLimits>): Promise<AttemptVerdict>;
  attemptSuccess(key: AttemptKey): Promise<void>;
  recordEvent(event: { type: SecurityEventType; userId?: string; ip?: string; detail?: string; requestId?: string }): Promise<void>;
}

/** Methods the PDS exposes over POST /v1/security/:op (service key required). */
export const SECURITY_RPC = [
  "createSession", "verifyActor", "logout", "listOwnSessions", "revokeOwnSession", "credentialsChanged",
  "registerDevice", "listOwnDevices", "revokeOwnDevice",
  "checkLoginDevice", "issueDeviceOtpChallenge", "resendDeviceOtpChallenge", "verifyDeviceOtpChallenge", "cancelDeviceOtpChallenge",
  "requestDeviceApproval", "listDeviceApprovals", "approveDeviceWithChallenge", "verifyDeviceApprovalTotp", "cancelDeviceApproval",
  "requestStepUpChallenge", "verifyStepUpChallenge", "cancelStepUpChallenge",
  "mfaEnroll", "mfaConfirm", "mfaVerify",
  "attemptCheck", "attemptSuccess", "recordEvent"
] as const satisfies readonly (keyof SecurityClient)[];
