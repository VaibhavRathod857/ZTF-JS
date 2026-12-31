import type { AttrValue, Decision, Policy, ReasonCode, RiskAssessment, RiskLevel } from "@ztfjs/sdk";
import { RISK_LEVELS } from "@ztfjs/sdk";
import type { DecisionContext } from "./context-collector.js";

export interface EvaluationResult {
  decision: Decision;
  reasonCode: ReasonCode;
  reason: string;
  policyId: string | null;
  matchedPolicyIds: string[];
  requireStepUp?: boolean;
}

/** Canonical text form used for lenient comparison: "true", 1 vs "1", case/whitespace-insensitive. */
function canon(v: unknown): string {
  return String(v).trim().toLowerCase();
}

/**
 * Attribute comparison.
 *  - ALLOW policies are STRICT (type and value must be identical): a mistyped value fails to grant access.
 *  - DENY policies are LENIENT (compared by canonical text, so true matches "true", 1 matches "1"): an
 *    identity layer that emits a different type than the policy author expected must not silently
 *    disable a restriction. Both choices err toward denying. A MISSING attribute never matches either way.
 */
function matchesValue(actual: unknown, expected: AttrValue, lenient: boolean): boolean {
  if (actual === undefined) return false;
  const eq = (e: unknown) => (lenient ? canon(e) === canon(actual) : e === actual);
  return Array.isArray(expected) ? expected.some(eq) : eq(expected);
}

function riskIndex(level: RiskLevel): number {
  return RISK_LEVELS.indexOf(level);
}

/**
 * Evaluates declarative policies. Policies are data: nothing here evaluates
 * strings as code.
 *
 * Resolution rules:
 *  1. Only enabled policies whose resource, action and ALL conditions match apply.
 *  2. If any applicable policy is DENY, the result is DENY (explicit DENY always
 *     overrides ALLOW, regardless of priority).
 *  3. Otherwise, if any applicable policy is ALLOW, the result is ALLOW.
 *  4. Otherwise the result is DENY (default deny).
 *  `priority` (higher first, then id) only decides which of several equally
 *  decisive policies is reported as the deciding policy.
 */
export class PolicyEngine {
  evaluate(policies: readonly Policy[], ctx: DecisionContext, risk: RiskAssessment): EvaluationResult {
    const applicable = policies.filter((p) => this.applies(p, ctx, risk));
    const order = (a: Policy, b: Policy) =>
      (b.priority ?? 0) - (a.priority ?? 0) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
    const denies = applicable.filter((p) => p.effect === "DENY").sort(order);
    const allows = applicable.filter((p) => p.effect === "ALLOW").sort(order);
    const matchedPolicyIds = [...denies, ...allows].map((p) => p.id);
    const { resource, action } = ctx.trusted;

    const deny = denies[0];
    if (deny) {
      return {
        decision: "DENY",
        reasonCode: "DENY_POLICY_MATCH",
        reason: `Denied by policy "${deny.id}"`,
        policyId: deny.id,
        matchedPolicyIds
      };
    }
    const allow = allows[0];
    if (allow) {
      return {
        decision: "ALLOW",
        reasonCode: "ALLOW_POLICY_MATCH",
        reason: `Allowed by policy "${allow.id}"`,
        policyId: allow.id,
        matchedPolicyIds,
        ...(allows.some((p) => p.requireStepUp === true) ? { requireStepUp: true } : {})
      };
    }
    return {
      decision: "DENY",
      reasonCode: "DENY_NO_MATCHING_POLICY",
      reason: `No enabled policy allows "${action}" on "${resource}" (default deny)`,
      policyId: null,
      matchedPolicyIds: []
    };
  }

  private applies(p: Policy, ctx: DecisionContext, risk: RiskAssessment): boolean {
    if (!p.enabled) return false;
    const { resource, action, principal, resourceAttributes } = ctx.trusted;
    if (p.resource !== "*" && p.resource !== resource) return false;
    if (!p.actions.includes("*") && !p.actions.includes(action)) return false;

    const c = p.conditions;
    if (!c) return true;

    if (c.roles && !c.roles.some((r) => principal.roles.includes(r))) return false;

    if (c.attributes) {
      for (const [k, expected] of Object.entries(c.attributes)) {
        if (!matchesValue(principal.attributes?.[k], expected, p.effect === "DENY")) return false;
      }
    }
    if (c.resourceAttributes) {
      for (const [k, expected] of Object.entries(c.resourceAttributes)) {
        if (!matchesValue(resourceAttributes[k], expected, p.effect === "DENY")) return false;
      }
    }
    if (c.ownerOnly) {
      const owner = resourceAttributes.ownerId;
      if (owner === undefined || String(owner) !== principal.id) return false;
    }
    if (c.maxRiskLevel && riskIndex(risk.level) > riskIndex(c.maxRiskLevel)) return false;
    if (c.minRiskLevel && riskIndex(risk.level) < riskIndex(c.minRiskLevel)) return false;
    return true;
  }
}
