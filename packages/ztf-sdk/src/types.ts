/**
 * Shared, browser-safe types for ZTF-JS. Nothing in this file touches Node APIs.
 */

import type { VerificationEvidence } from "./security.js";

export type Effect = "ALLOW" | "DENY";
export type Decision = Effect;
export type RiskLevel = "low" | "medium" | "high" | "critical";
export const RISK_LEVELS: readonly RiskLevel[] = ["low", "medium", "high", "critical"] as const;

export type AttrPrimitive = string | number | boolean;
export type AttrValue = AttrPrimitive | AttrPrimitive[];

/** Declarative conditions. ALL specified conditions must hold for a policy to apply. */
export interface PolicyConditions {
  /** Principal must have at least one of these roles. */
  roles?: string[];
  /** Principal attributes (from the trusted authentication layer). Scalar = equals, array = one-of. */
  attributes?: Record<string, AttrValue>;
  /** Resource attributes (supplied by the application's own code, never by the client). */
  resourceAttributes?: Record<string, AttrValue>;
  /** Requires resourceAttributes.ownerId === principal.id. */
  ownerOnly?: boolean;
  /** Policy only applies while the assessed risk level is at or below this level. */
  maxRiskLevel?: RiskLevel;
  /** Policy only applies once the assessed risk level reaches at least this level. */
  minRiskLevel?: RiskLevel;
}

export interface Policy {
  id: string;
  name: string;
  description?: string;
  enabled: boolean;
  effect: Effect;
  /** Resource name, or "*" for every resource. */
  resource: string;
  /** Action names, or ["*"] for every action. */
  actions: string[];
  /** Higher wins when choosing which policy to report. Does NOT let ALLOW beat DENY. Default 0. */
  priority?: number;
  /** Optional step-up requirement; permitted ONLY on ALLOW policies (rejected on DENY). */
  requireStepUp?: boolean;
  conditions?: PolicyConditions;
}

/** The authenticated principal as established by the application's trusted auth layer. */
export interface Principal {
  id: string;
  roles: string[];
  attributes?: Record<string, AttrPrimitive>;
}

/** Signals the PEP (a trusted, service-authenticated caller) may attach. */
export interface DecisionSignals {
  /** Source IP as seen by the application (depends on its `trust proxy` setting). */
  sourceIp?: string;
  userAgent?: string;
  /** Failed authentication attempts the application observed recently for this principal/session. */
  failedAuthAttempts?: number;
}

/** Normalized authorization request sent from the PEP to the PDS. */
export interface DecisionRequest {
  requestId: string;
  principal: Principal;
  resource: string;
  action: string;
  resourceAttributes?: Record<string, AttrPrimitive>;
  signals?: DecisionSignals;
  /**
   * Untrusted, client-derived metadata. Stored for audit/forensics only.
   * It is NEVER used for policy conditions.
   */
  clientMetadata?: Record<string, string>;
  /** Continuous-verification evidence. Omit to use authorization only. */
  verification?: VerificationEvidence;
}

export type ReasonCode =
  | "ALLOW_POLICY_MATCH"
  | "DENY_POLICY_MATCH"
  | "DENY_NO_MATCHING_POLICY"
  | "DENY_SESSION_REQUIRED"
  | "DENY_SESSION_INVALID"
  | "DENY_TOKEN_REVOKED"
  | "DENY_DEVICE_REVOKED"
  | "DENY_DEVICE_UNTRUSTED"
  | "DENY_STEP_UP_REQUIRED"
  | "DENY_CRITICAL_RISK";

export interface RiskAssessment {
  score: number; // 0..100
  level: RiskLevel;
  reasons: string[];
}

export interface DecisionResponse {
  requestId: string;
  decision: Decision;
  reasonCode: ReasonCode;
  reason: string;
  policyId: string | null;
  matchedPolicyIds: string[];
  policyVersion: string;
  risk: RiskAssessment;
  cached: boolean;
  /** True when the request's `verification` evidence was actually evaluated. */
  verified?: boolean;
}

export type AuditEventType = "decision" | "auth_failure" | "policy_change" | "security";

export interface AuditEvent {
  requestId: string;
  timestamp: string; // ISO-8601
  eventType: AuditEventType;
  principalId: string | null;
  resource: string | null;
  action: string | null;
  decision: Decision | null;
  policyId: string | null;
  reasonCode: string | null;
  riskLevel: RiskLevel | null;
  riskScore: number | null;
  cached: boolean;
  sourceIp?: string | null;
  detail?: string | null;
  /** Optional rule explanations captured at decision time (null on historical records). */
  riskReasons?: string[] | null;
  /** Optional snapshot of evaluated principal roles (null on historical records). */
  roles?: string[] | null;
}

export interface AuditQuery {
  eventType?: AuditEventType;
  /** Restrict to multiple event types (comma-separated on the wire). */
  eventTypes?: AuditEventType[];
  decision?: Decision;
  principalId?: string;
  resource?: string;
  action?: string;
  riskLevel?: RiskLevel;
  /** Include decisions/events at or above this risk level. */
  minRiskLevel?: RiskLevel;
  /** Restrict to specific reason codes (comma-separated on the wire). */
  reasonCodes?: string[];
  from?: string;
  to?: string;
  q?: string;
  page?: number;
  pageSize?: number;
}

export interface AuditPage {
  items: AuditEvent[];
  total: number;
  page: number;
  pageSize: number;
}

export interface AuditStats {
  windowMs: number;
  total: number;
  allow: number;
  deny: number;
  cacheHits: number;
  byRiskLevel: Record<RiskLevel, number>;
  topResources: { resource: string; count: number }[];
  topDeniedPrincipals: { principalId: string; count: number }[];
}

export interface ZtfPolicyServiceConfig {
  policyServiceUrl: string;
  serviceApiKey: string;
  timeoutMs?: number;
}
