import type { Decision, RiskAssessment, RiskLevel } from "@ztfjs/sdk";
import { ZtfError } from "@ztfjs/sdk";
import type { DecisionContext } from "./context-collector.js";

/**
 * Explainable, rule-based risk scoring. There is no machine learning here:
 * every point of score maps to a named rule, weight, threshold, and risk action
 * you can configure.
 *
 * State is held in process memory (sliding windows). With several PDS replicas
 * each replica sees only its own traffic; see docs/ for this limitation.
 */
export type RiskAction = "allow" | "step-up" | "deny";

export interface RiskWeights {
  requestRateMedium: number;
  requestRateHigh: number;
  denialsMedium: number;
  denialsHigh: number;
  authFailuresMedium: number;
  authFailuresHigh: number;
  probing: number;
}

export interface RiskActionsConfig {
  low: RiskAction;
  medium: RiskAction;
  high: RiskAction;
  critical: RiskAction;
}

export interface RiskConfig {
  enabled: boolean;
  windowMs: number;
  /** Requests by one principal inside the window. */
  requestRate: { medium: number; high: number };
  /** DENY decisions for one principal inside the window. */
  denials: { medium: number; high: number };
  /** Authentication failures reported for one source IP or principal inside the window. */
  authFailures: { medium: number; high: number };
  /** Distinct resources a principal was denied on inside the window. */
  probing: { distinctResources: number };
  /** Score thresholds for level mapping. */
  levels: { medium: number; high: number; critical?: number };
  /** Optional scoring weights (0..100 integers; defaults match historical behavior). */
  weights?: Partial<RiskWeights>;
  /** Optional per-level escalation actions. `critical` MUST remain "deny". */
  riskActions?: Partial<RiskActionsConfig>;
  maxTrackedKeys: number;
}

export interface ResolvedRiskConfig extends Omit<RiskConfig, "levels" | "weights" | "riskActions"> {
  levels: { medium: number; high: number; critical: number };
  weights: RiskWeights;
  riskActions: RiskActionsConfig;
}

export const DEFAULT_RISK_WEIGHTS: RiskWeights = {
  requestRateMedium: 20,
  requestRateHigh: 40,
  denialsMedium: 20,
  denialsHigh: 40,
  authFailuresMedium: 20,
  authFailuresHigh: 40,
  probing: 25
};

export const DEFAULT_RISK_ACTIONS: RiskActionsConfig = {
  low: "allow",
  medium: "allow",
  high: "step-up",
  critical: "deny"
};

export const DEFAULT_RISK_CONFIG: RiskConfig = {
  enabled: true,
  windowMs: 60_000,
  requestRate: { medium: 60, high: 120 },
  denials: { medium: 3, high: 10 },
  authFailures: { medium: 3, high: 5 },
  probing: { distinctResources: 5 },
  levels: { medium: 30, high: 60, critical: 90 },
  weights: DEFAULT_RISK_WEIGHTS,
  riskActions: DEFAULT_RISK_ACTIONS,
  maxTrackedKeys: 10_000
};

const VALID_ACTIONS = new Set<RiskAction>(["allow", "step-up", "deny"]);
const MAX_REASONS = 20;
const MAX_REASON_LEN = 160;
// eslint-disable-next-line no-control-regex
const CTRL_RE = /[\u0000-\u001f\u007f]+/g;

const badRiskConfig = (msg: string) => new ZtfError("ZTF_NOT_CONFIGURED", `Invalid RiskConfig: ${msg}`, 500);

function assertIntRange(val: unknown, label: string, min: number, max: number): number {
  if (typeof val !== "number" || !Number.isInteger(val) || val < min || val > max) {
    throw badRiskConfig(`${label} must be an integer between ${min} and ${max}`);
  }
  return val;
}

/** Validates and resolves a partial RiskConfig into strict defaults. */
export function validateRiskConfig(input: Partial<RiskConfig> = {}): ResolvedRiskConfig {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw badRiskConfig("config must be an object");
  }
  const enabled = input.enabled ?? DEFAULT_RISK_CONFIG.enabled;
  if (typeof enabled !== "boolean") throw badRiskConfig("enabled must be a boolean");

  const windowMs = assertIntRange(input.windowMs ?? DEFAULT_RISK_CONFIG.windowMs, "windowMs", 1, 86_400_000);
  const maxTrackedKeys = assertIntRange(input.maxTrackedKeys ?? DEFAULT_RISK_CONFIG.maxTrackedKeys, "maxTrackedKeys", 1, 1_000_000);

  const pair = (
    raw: Partial<{ medium: number; high: number }> | undefined,
    def: { medium: number; high: number },
    name: string
  ) => {
    const medium = assertIntRange(raw?.medium ?? def.medium, `${name}.medium`, 1, 1_000_000);
    const high = assertIntRange(raw?.high ?? def.high, `${name}.high`, 1, 1_000_000);
    if (medium > high) throw badRiskConfig(`${name}.medium (${medium}) must be <= ${name}.high (${high})`);
    return { medium, high };
  };

  const requestRate = pair(input.requestRate, DEFAULT_RISK_CONFIG.requestRate, "requestRate");
  const denials = pair(input.denials, DEFAULT_RISK_CONFIG.denials, "denials");
  const authFailures = pair(input.authFailures, DEFAULT_RISK_CONFIG.authFailures, "authFailures");
  const probing = {
    distinctResources: assertIntRange(
      input.probing?.distinctResources ?? DEFAULT_RISK_CONFIG.probing.distinctResources,
      "probing.distinctResources", 1, 100_000
    )
  };

  const lvMedium = assertIntRange(input.levels?.medium ?? DEFAULT_RISK_CONFIG.levels.medium, "levels.medium", 1, 100);
  const lvHigh = assertIntRange(input.levels?.high ?? DEFAULT_RISK_CONFIG.levels.high, "levels.high", 1, 100);
  const lvCritical = assertIntRange(input.levels?.critical ?? DEFAULT_RISK_CONFIG.levels.critical ?? 90, "levels.critical", 1, 100);
  if (!(lvMedium < lvHigh && lvHigh < lvCritical)) {
    throw badRiskConfig(`levels must satisfy medium (${lvMedium}) < high (${lvHigh}) < critical (${lvCritical})`);
  }

  const wIn = input.weights ?? {};
  const weights: RiskWeights = {
    requestRateMedium: assertIntRange(wIn.requestRateMedium ?? DEFAULT_RISK_WEIGHTS.requestRateMedium, "weights.requestRateMedium", 0, 100),
    requestRateHigh: assertIntRange(wIn.requestRateHigh ?? DEFAULT_RISK_WEIGHTS.requestRateHigh, "weights.requestRateHigh", 0, 100),
    denialsMedium: assertIntRange(wIn.denialsMedium ?? DEFAULT_RISK_WEIGHTS.denialsMedium, "weights.denialsMedium", 0, 100),
    denialsHigh: assertIntRange(wIn.denialsHigh ?? DEFAULT_RISK_WEIGHTS.denialsHigh, "weights.denialsHigh", 0, 100),
    authFailuresMedium: assertIntRange(wIn.authFailuresMedium ?? DEFAULT_RISK_WEIGHTS.authFailuresMedium, "weights.authFailuresMedium", 0, 100),
    authFailuresHigh: assertIntRange(wIn.authFailuresHigh ?? DEFAULT_RISK_WEIGHTS.authFailuresHigh, "weights.authFailuresHigh", 0, 100),
    probing: assertIntRange(wIn.probing ?? DEFAULT_RISK_WEIGHTS.probing, "weights.probing", 0, 100)
  };
  if (weights.requestRateMedium > weights.requestRateHigh) throw badRiskConfig("weights.requestRateMedium must be <= weights.requestRateHigh");
  if (weights.denialsMedium > weights.denialsHigh) throw badRiskConfig("weights.denialsMedium must be <= weights.denialsHigh");
  if (weights.authFailuresMedium > weights.authFailuresHigh) throw badRiskConfig("weights.authFailuresMedium must be <= weights.authFailuresHigh");

  const aIn = input.riskActions ?? {};
  const actionOf = (val: unknown, fallback: RiskAction, name: string): RiskAction => {
    const out = (val ?? fallback) as RiskAction;
    if (!VALID_ACTIONS.has(out)) throw badRiskConfig(`riskActions.${name} must be "allow", "step-up", or "deny"`);
    return out;
  };
  const riskActions: RiskActionsConfig = {
    low: actionOf(aIn.low, DEFAULT_RISK_ACTIONS.low, "low"),
    medium: actionOf(aIn.medium, DEFAULT_RISK_ACTIONS.medium, "medium"),
    high: actionOf(aIn.high, DEFAULT_RISK_ACTIONS.high, "high"),
    critical: actionOf(aIn.critical, DEFAULT_RISK_ACTIONS.critical, "critical")
  };
  if (riskActions.critical !== "deny") {
    throw badRiskConfig('riskActions.critical must remain "deny"');
  }

  return {
    enabled, windowMs, requestRate, denials, authFailures, probing,
    levels: { medium: lvMedium, high: lvHigh, critical: lvCritical },
    weights, riskActions, maxTrackedKeys
  };
}

/** Strips control characters, collapses whitespace, and bounds length on risk reason text. */
export function sanitizeRiskReason(reason: unknown): string {
  if (typeof reason !== "string") return "";
  return reason.replace(CTRL_RE, " ").replace(/\s+/g, " ").trim().slice(0, MAX_REASON_LEN);
}

/** Per-key event log capped so one noisy principal cannot grow memory or per-request cost without bound. */
const MAX_EVENTS_PER_KEY = 5_000;

interface Window { ts: number[]; head: number }

class SlidingCounter {
  private readonly hits = new Map<string, Window>();
  constructor(private readonly windowMs: number, private readonly maxKeys: number, private readonly now: () => number) {}

  /** Advances the head past expired events: amortized O(1) (timestamps are appended in order). */
  private prune(key: string): Window | undefined {
    const w = this.hits.get(key);
    if (!w) return undefined;
    const cutoff = this.now() - this.windowMs;
    while (w.head < w.ts.length && w.ts[w.head]! <= cutoff) w.head++;
    if (w.head >= w.ts.length) { this.hits.delete(key); return undefined; }
    if (w.head > 1024 && w.head > w.ts.length / 2) { w.ts = w.ts.slice(w.head); w.head = 0; }
    return w;
  }

  add(key: string): number {
    if (!this.hits.has(key) && this.hits.size >= this.maxKeys) {
      // Bounded memory: evict the oldest tracked key rather than grow without limit.
      const first = this.hits.keys().next().value;
      if (first !== undefined) this.hits.delete(first);
    }
    const w = this.prune(key) ?? { ts: [], head: 0 };
    if (w.ts.length - w.head < MAX_EVENTS_PER_KEY) w.ts.push(this.now()); // count saturates at the cap (>> any threshold)
    this.hits.set(key, w);
    return w.ts.length - w.head;
  }

  count(key: string): number {
    const w = this.prune(key);
    return w ? w.ts.length - w.head : 0;
  }
}

class DistinctTracker {
  private readonly seen = new Map<string, Map<string, number>>();
  constructor(private readonly windowMs: number, private readonly maxKeys: number, private readonly now: () => number) {}

  add(key: string, value: string): number {
    if (!this.seen.has(key) && this.seen.size >= this.maxKeys) {
      const first = this.seen.keys().next().value;
      if (first !== undefined) this.seen.delete(first);
    }
    const m = this.seen.get(key) ?? new Map<string, number>();
    m.set(value, this.now());
    this.seen.set(key, m);
    return this.count(key);
  }

  count(key: string): number {
    const m = this.seen.get(key);
    if (!m) return 0;
    const cutoff = this.now() - this.windowMs;
    for (const [v, t] of m) if (t <= cutoff) m.delete(v);
    if (m.size === 0) this.seen.delete(key);
    return m.size;
  }
}

export function levelForScore(score: number, levels: RiskConfig["levels"]): RiskLevel {
  const s = Number.isFinite(score) ? Math.max(0, Math.min(100, Math.round(score))) : 0;
  if (s >= (levels.critical ?? 90)) return "critical";
  if (s >= levels.high) return "high";
  if (s >= levels.medium) return "medium";
  return "low";
}

export class RiskAssessor {
  private readonly cfg: ResolvedRiskConfig;
  private readonly requests: SlidingCounter;
  private readonly denials: SlidingCounter;
  private readonly authFailures: SlidingCounter;
  private readonly deniedResources: DistinctTracker;

  constructor(config: Partial<RiskConfig> = {}, private readonly now: () => number = Date.now) {
    this.cfg = validateRiskConfig(config);
    this.requests = new SlidingCounter(this.cfg.windowMs, this.cfg.maxTrackedKeys, now);
    this.denials = new SlidingCounter(this.cfg.windowMs, this.cfg.maxTrackedKeys, now);
    this.authFailures = new SlidingCounter(this.cfg.windowMs, this.cfg.maxTrackedKeys, now);
    this.deniedResources = new DistinctTracker(this.cfg.windowMs, this.cfg.maxTrackedKeys, now);
  }

  /** Returns a defensive copy of the resolved, non-secret risk configuration. */
  describe(): ResolvedRiskConfig {
    return {
      ...this.cfg,
      requestRate: { ...this.cfg.requestRate },
      denials: { ...this.cfg.denials },
      authFailures: { ...this.cfg.authFailures },
      probing: { ...this.cfg.probing },
      levels: { ...this.cfg.levels },
      weights: { ...this.cfg.weights },
      riskActions: { ...this.cfg.riskActions }
    };
  }

  /** Configured escalation action for a risk level (critical always returns "deny"). */
  actionForLevel(level: RiskLevel): RiskAction {
    if (level === "critical") return "deny";
    return this.cfg.riskActions[level] ?? DEFAULT_RISK_ACTIONS[level];
  }

  /** Scores the request. Counts the request toward the principal's rate window. */
  assess(ctx: DecisionContext, extra: readonly { points: number; reason: string }[] = []): RiskAssessment {
    if (!this.cfg.enabled) return { score: 0, level: "low", reasons: ["risk assessment disabled"] };

    const pKey = `p:${ctx.trusted.principal.id}`;
    const reasons: string[] = [];
    const pushReason = (raw: string) => {
      if (reasons.length >= MAX_REASONS) return;
      const clean = sanitizeRiskReason(raw);
      if (clean) reasons.push(clean);
    };
    const w = this.cfg.weights;
    let score = 0;

    const rate = this.requests.add(pKey);
    if (rate >= this.cfg.requestRate.high) {
      score += w.requestRateHigh; pushReason(`request rate ${rate}/window >= high threshold ${this.cfg.requestRate.high}`);
    } else if (rate >= this.cfg.requestRate.medium) {
      score += w.requestRateMedium; pushReason(`request rate ${rate}/window >= medium threshold ${this.cfg.requestRate.medium}`);
    }

    const denials = this.denials.count(pKey);
    if (denials >= this.cfg.denials.high) {
      score += w.denialsHigh; pushReason(`${denials} recent denials >= high threshold ${this.cfg.denials.high}`);
    } else if (denials >= this.cfg.denials.medium) {
      score += w.denialsMedium; pushReason(`${denials} recent denials >= medium threshold ${this.cfg.denials.medium}`);
    }

    const probed = this.deniedResources.count(pKey);
    if (probed >= this.cfg.probing.distinctResources) {
      score += w.probing; pushReason(`denied on ${probed} distinct resources (possible probing)`);
    }

    const ip = ctx.signals.sourceIp;
    const failures = Math.max(
      this.authFailures.count(pKey),
      ip ? this.authFailures.count(`ip:${ip}`) : 0,
      ctx.signals.failedAuthAttempts ?? 0
    );
    if (failures >= this.cfg.authFailures.high) {
      score += w.authFailuresHigh; pushReason(`${failures} recent authentication failures >= high threshold ${this.cfg.authFailures.high}`);
    } else if (failures >= this.cfg.authFailures.medium) {
      score += w.authFailuresMedium; pushReason(`${failures} recent authentication failures >= medium threshold ${this.cfg.authFailures.medium}`);
    }

    for (const s of extra) {
      // Negative/non-finite external points are ignored so risk can never be artificially lowered.
      const pts = typeof s.points === "number" && Number.isFinite(s.points) ? Math.max(0, Math.min(100, Math.round(s.points))) : 0;
      if (pts > 0) score += pts;
      pushReason(s.reason);
    }

    score = Math.max(0, Math.min(100, Math.round(score)));
    if (reasons.length === 0) reasons.push("no risk rules triggered");
    return { score, level: levelForScore(score, this.cfg.levels), reasons };
  }

  /** Feed the outcome back so denial/probing rules see it on later requests. */
  recordOutcome(ctx: DecisionContext, decision: Decision): void {
    if (!this.cfg.enabled || decision !== "DENY") return;
    const pKey = `p:${ctx.trusted.principal.id}`;
    this.denials.add(pKey);
    this.deniedResources.add(pKey, ctx.trusted.resource);
  }

  recordAuthFailure(sourceIp?: string, principalId?: string): void {
    if (!this.cfg.enabled) return;
    if (sourceIp) this.authFailures.add(`ip:${sourceIp}`);
    if (principalId) this.authFailures.add(`p:${principalId}`);
  }
}
