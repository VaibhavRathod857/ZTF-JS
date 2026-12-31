import type { AuditEvent, DecisionResponse, ReasonCode } from "@ztfjs/sdk";
import { ZtfError } from "@ztfjs/sdk";
import { matchSensitiveAction } from "./security/service.js";
import type { SecurityService, Verdict } from "./security/service.js";
import type { AuditLogger } from "./audit.js";
import { ContextCollector } from "./context-collector.js";
import type { DecisionCache } from "./decision-cache.js";
import { buildCacheKey } from "./decision-cache.js";
import type { Logger } from "./logger.js";
import { silentLogger } from "./logger.js";
import { PolicyEngine } from "./policy-engine.js";
import type { PolicyStore } from "./policy-store.js";
import type { RiskAssessor } from "./risk-assessor.js";

export interface DecisionServiceDeps {
  store: PolicyStore;
  cache: DecisionCache;
  audit: AuditLogger;
  risk: RiskAssessor;
  logger?: Logger;
  /** Sessions, devices and MFA. Required to serve requests that carry `verification`. */
  security?: SecurityService;
}

/**
 * The Policy Decision Service core. Pipeline for every request:
 *
 *   validate/normalize (ContextCollector)
 *     -> assess risk (RiskAssessor)
 *     -> cache lookup (key includes policy version + risk level)
 *     -> on miss: evaluate policies (PolicyEngine, default deny) and store result
 *     -> feed outcome back to risk rules
 *     -> persist audit event (AuditLogger)
 *     -> return decision
 *
 * Anything that throws here (invalid input, audit failure in required mode)
 * produces an error response, never an implicit ALLOW.
 */
export class DecisionService {
  private readonly collector = new ContextCollector();
  private readonly engine = new PolicyEngine();
  private readonly logger: Logger;

  constructor(private readonly deps: DecisionServiceDeps) {
    this.logger = deps.logger ?? silentLogger;
  }

  async decide(raw: unknown): Promise<DecisionResponse> {
    const ctx = this.collector.collect(raw);
    const { store, cache, audit, risk: assessor } = this.deps;

    let verdict: Verdict | undefined;
    if (ctx.verification) {
      // Asked to verify but unable to: refuse rather than skip the check.
      if (!this.deps.security) throw new ZtfError("ZTF_SECURITY_UNAVAILABLE", "Continuous verification is not configured on the policy service", 503);
      verdict = await this.deps.security.evaluate(ctx.trusted.principal.id, ctx.verification,
        { sourceIp: ctx.signals.sourceIp, userAgent: ctx.untrusted.userAgent });
    }
    const sensitive = matchSensitiveAction(this.deps.security?.config.sensitiveActions, ctx.trusted.resource, ctx.trusted.action);
    const extraSignals = [
      ...(verdict?.signals ?? []),
      ...(sensitive.points > 0 ? [{ points: sensitive.points, reason: "sensitive operation" }] : [])
    ];
    const risk = assessor.assess(ctx, extraSignals.length ? extraSignals : undefined);
    // Policy list and version are read synchronously together, so they always match.
    const policyVersion = store.version();
    const policies = store.list();
    const key = buildCacheKey(ctx, policyVersion, risk.level);

    let cached = false;
    let result: Pick<DecisionResponse, "decision" | "reasonCode" | "reason" | "policyId" | "matchedPolicyIds"> & { requireStepUp?: boolean };

    // Always re-evaluate policy fresh when a single-use step-up grant is presented.
    const hasGrant = !!ctx.verification?.stepUpGrant;
    const hit = hasGrant ? undefined : await cache.get(key);
    if (hit && hit.policyVersion === policyVersion) {
      cached = true;
      result = hit;
    } else {
      result = this.engine.evaluate(policies, ctx, risk);
      if (!hasGrant) await cache.set(key, { ...result, policyVersion, risk });
    }

    // Verification gates run AFTER the cache and are never cached. They can only turn ALLOW into DENY.
    const gate = await this.gate(ctx, result.decision, result.requireStepUp === true, sensitive.requireStepUp, risk.level, verdict);
    if (gate) result = { ...result, decision: "DENY", reasonCode: gate.code, reason: gate.reason };
    // A step-up prompt is not misbehaviour, so it does not feed the denial/probing rules.
    if (gate?.code !== "DENY_STEP_UP_REQUIRED") assessor.recordOutcome(ctx, result.decision);
    if (verdict?.deviceId && this.deps.security) {
      await this.deps.security.recordDeviceRisk(
        verdict.deviceId, risk.score, verdict.deviceAnomalyReason ?? risk.reasons[0] ?? "assessed",
        !!verdict.deviceAnomaly, ctx.trusted.principal.id, ctx.signals.sourceIp
      );
    }
    if (risk.level === "critical") {
      await this.deps.security?.recordEvent({ type: "CRITICAL_RISK", userId: ctx.trusted.principal.id, ip: ctx.signals.sourceIp, detail: risk.reasons.join("; "), requestId: ctx.trusted.requestId });
    }

    const response: DecisionResponse = {
      requestId: ctx.trusted.requestId,
      decision: result.decision,
      reasonCode: result.reasonCode,
      reason: result.reason,
      policyId: result.policyId,
      matchedPolicyIds: result.matchedPolicyIds,
      policyVersion,
      risk,
      cached,
      ...(verdict ? { verified: true } : {})
    };

    // eslint-disable-next-line no-control-regex
    const stripCtrl = (s: string, max: number) => s.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, max);
    const event: AuditEvent = {
      requestId: response.requestId,
      timestamp: new Date().toISOString(),
      eventType: "decision",
      principalId: ctx.trusted.principal.id,
      resource: ctx.trusted.resource,
      action: ctx.trusted.action,
      decision: response.decision,
      policyId: response.policyId,
      reasonCode: response.reasonCode,
      riskLevel: risk.level,
      riskScore: risk.score,
      cached,
      sourceIp: ctx.signals.sourceIp ?? null,
      detail: null,
      riskReasons: risk.reasons.slice(0, 10).map((r) => stripCtrl(r, 160)),
      roles: ctx.trusted.principal.roles.slice(0, 20).map((r) => stripCtrl(r, 128))
    };
    await audit.record(event); // throws in "required" mode when the store is down
    return response;
  }

  private async gate(
    ctx: ReturnType<ContextCollector["collect"]>,
    decision: string,
    policyStepUp: boolean,
    configStepUp: boolean,
    level: string,
    v: Verdict | undefined
  ): Promise<{ code: ReasonCode; reason: string } | undefined> {
    const presentedGrant = ctx.verification?.stepUpGrant;
    if (v?.deny) return v.deny;
    if (decision !== "ALLOW") {
      // Explicit DENY or default-deny always overrides a valid grant without consuming it.
      if (presentedGrant && this.deps.security) {
        await this.deps.security.recordEvent({
          type: "STEP_UP_GRANT_REJECTED",
          userId: ctx.trusted.principal.id,
          ip: ctx.signals.sourceIp,
          requestId: ctx.trusted.requestId,
          detail: `resource=${ctx.trusted.resource} action=${ctx.trusted.action} reason=policy-denied`
        });
      }
      return undefined;
    }
    const riskAction = this.deps.risk.actionForLevel(level as any);
    if (level === "critical" || riskAction === "deny") {
      if (presentedGrant && this.deps.security) {
        await this.deps.security.recordEvent({
          type: "STEP_UP_GRANT_REJECTED",
          userId: ctx.trusted.principal.id,
          ip: ctx.signals.sourceIp,
          requestId: ctx.trusted.requestId,
          detail: `resource=${ctx.trusted.resource} action=${ctx.trusted.action} reason=${level === "critical" ? "critical-risk" : "risk-denied"}`
        });
      }
      return {
        code: "DENY_CRITICAL_RISK",
        reason: level === "critical" ? "Blocked: critical risk" : `Blocked: risk level "${level}" denied by risk policy`
      };
    }

    const routeGrantRequired = ctx.verification?.requireStepUpGrant === true;
    const security = this.deps.security;
    if ((policyStepUp || configStepUp || routeGrantRequired) && !security) {
      throw new ZtfError("ZTF_SECURITY_UNAVAILABLE", "Step-up authentication is not configured on the policy service", 503);
    }
    const grantModeRequired = security?.config.stepUpGrantMode === "required";
    const legacyMediumStepUp = security?.config.stepUpAt === "medium" && level === "medium";
    const risky = !!v && (riskAction === "step-up" || legacyMediumStepUp);
    const requiresGrant = policyStepUp || configStepUp || routeGrantRequired || grantModeRequired;
    const needsStepUp = policyStepUp || configStepUp || routeGrantRequired || (!!v && (v.stepUp || risky));
    if (!needsStepUp) return undefined;

    if (presentedGrant && security) {
      if (!v || !ctx.verification?.sessionId) {
        await security.recordEvent({
          type: "STEP_UP_GRANT_REJECTED",
          userId: ctx.trusted.principal.id,
          ip: ctx.signals.sourceIp,
          requestId: ctx.trusted.requestId,
          detail: `resource=${ctx.trusted.resource} action=${ctx.trusted.action} reason=session-required`
        });
        return { code: "DENY_STEP_UP_REQUIRED", reason: "A valid session is required to use a step-up grant" };
      }
      const consumed = await security.consumeStepUpGrant({
        grant: presentedGrant,
        userId: ctx.trusted.principal.id,
        sessionId: ctx.verification.sessionId,
        action: ctx.trusted.action,
        resource: ctx.trusted.resource,
        resourceAttributes: ctx.trusted.resourceAttributes,
        deviceId: v.deviceId ?? "",
        ip: ctx.signals.sourceIp,
        requestId: ctx.trusted.requestId
      });
      return consumed.ok ? undefined : { code: "DENY_STEP_UP_REQUIRED", reason: "Step-up authorization grant is invalid, expired, already used, or does not match this request" };
    }

    if (requiresGrant) {
      return { code: "DENY_STEP_UP_REQUIRED", reason: "Single-use step-up authorization grant required" };
    }
    return !v || !v.mfaFresh ? { code: "DENY_STEP_UP_REQUIRED", reason: "Additional verification is required" } : undefined;
  }

  async recordAuthFailure(body: { requestId?: unknown; sourceIp?: unknown; principalId?: unknown }): Promise<void> {
    // eslint-disable-next-line no-control-regex
    const clean = (v: unknown, max: number) => (typeof v === "string" && v.length > 0 && v.length <= max && !/[\u0000-\u001f\u007f]/.test(v) ? v : undefined);
    const ip = clean(body.sourceIp, 64);
    const pid = clean(body.principalId, 256);
    const rid = typeof body.requestId === "string" && /^[A-Za-z0-9._-]{8,128}$/.test(body.requestId) ? body.requestId : "unknown-request";
    this.deps.risk.recordAuthFailure(ip, pid);
    await this.deps.audit.record({
      requestId: rid,
      timestamp: new Date().toISOString(),
      eventType: "auth_failure",
      principalId: pid ?? null,
      resource: null,
      action: null,
      decision: null,
      policyId: null,
      reasonCode: "AUTHENTICATION_FAILED",
      riskLevel: null,
      riskScore: null,
      cached: false,
      sourceIp: ip ?? null,
      detail: null
    });
  }
}
