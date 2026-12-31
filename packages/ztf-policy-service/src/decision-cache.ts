import { Redis } from "ioredis";
import type { DecisionResponse, Principal, AttrPrimitive } from "@ztfjs/sdk";
import { canonicalJson, sha256Hex } from "./canonical.js";
import type { DecisionContext } from "./context-collector.js";
import type { Logger } from "./logger.js";
import { silentLogger } from "./logger.js";

export type CachedDecision = Pick<
  DecisionResponse,
  "decision" | "reasonCode" | "reason" | "policyId" | "matchedPolicyIds" | "policyVersion" | "risk"
> & { requireStepUp?: boolean };

export interface CacheStatus {
  enabled: boolean;
  status: "disabled" | "up" | "down";
  ttlSeconds: number;
}

export interface DecisionCache {
  get(key: string): Promise<CachedDecision | undefined>;
  set(key: string, value: CachedDecision): Promise<void>;
  status(): CacheStatus;
  close(): Promise<void>;
}

/**
 * Deterministic, context-sensitive cache key.
 *
 * Everything that can change the decision is part of the key: the policy-set
 * version (so any policy change makes old entries unreachable), the principal's
 * id, roles and attributes, resource, action, resource attributes and the
 * assessed risk level. The request ID and other pure-telemetry fields are not,
 * so identical situations share an entry.
 */
export function buildCacheKey(ctx: DecisionContext, policyVersion: string, riskLevel: string): string {
  const p: Principal = ctx.trusted.principal;
  const attrs: Record<string, AttrPrimitive> = p.attributes ?? {};
  const material = canonicalJson({
    v: policyVersion,
    pid: p.id,
    roles: [...p.roles].sort(),
    attrs,
    res: ctx.trusted.resource,
    act: ctx.trusted.action,
    rattrs: ctx.trusted.resourceAttributes,
    risk: riskLevel
  });
  return `ztf:decision:${policyVersion}:${sha256Hex(material)}`;
}

export class NullDecisionCache implements DecisionCache {
  async get(): Promise<undefined> { return undefined; }
  async set(): Promise<void> {}
  status(): CacheStatus { return { enabled: false, status: "disabled", ttlSeconds: 0 }; }
  async close(): Promise<void> {}
}

/** In-memory cache for tests and single-process setups. */
export class MemoryDecisionCache implements DecisionCache {
  private readonly map = new Map<string, { value: CachedDecision; expires: number }>();
  hits = 0;
  constructor(private readonly ttlSeconds = 30, private readonly now: () => number = Date.now) {}
  async get(key: string) {
    const e = this.map.get(key);
    if (!e) return undefined;
    if (e.expires <= this.now()) { this.map.delete(key); return undefined; }
    this.hits++;
    return e.value;
  }
  async set(key: string, value: CachedDecision) {
    this.map.set(key, { value, expires: this.now() + this.ttlSeconds * 1000 });
  }
  status(): CacheStatus { return { enabled: true, status: "up", ttlSeconds: this.ttlSeconds }; }
  async close() {}
  get size() { return this.map.size; }
}

function isCachedDecision(v: any): v is CachedDecision {
  return (
    v && (v.decision === "ALLOW" || v.decision === "DENY") &&
    typeof v.reasonCode === "string" && typeof v.reason === "string" &&
    typeof v.policyVersion === "string" && Array.isArray(v.matchedPolicyIds) &&
    (v.requireStepUp === undefined || typeof v.requireStepUp === "boolean") &&
    v.risk && typeof v.risk.score === "number" && typeof v.risk.level === "string"
  );
}

/**
 * Redis-backed cache.
 *
 * Outage behavior: every Redis failure is swallowed and reported as a cache
 * MISS (get) or a no-op (set). The PDS then evaluates policies directly, so a
 * Redis outage only costs latency. It can never produce an ALLOW. Commands fail
 * fast (no offline queue) so a dead Redis cannot stall request handling.
 */
export class RedisDecisionCache implements DecisionCache {
  private readonly redis: Redis;
  private state: "up" | "down" = "down";

  constructor(
    url: string,
    private readonly ttlSeconds: number,
    private readonly logger: Logger = silentLogger,
    redisOverride?: Redis
  ) {
    this.redis = redisOverride ?? new Redis(url, {
      lazyConnect: false,
      enableOfflineQueue: false,
      maxRetriesPerRequest: 1,
      connectTimeout: 1000,
      commandTimeout: 250,
      retryStrategy: (times) => Math.min(times * 200, 2000)
    });
    this.redis.on("ready", () => { this.state = "up"; this.logger.info("redis cache connected"); });
    this.redis.on("error", () => {
      if (this.state !== "down") this.logger.warn("redis cache unavailable; serving without cache");
      this.state = "down";
    });
    this.redis.on("end", () => { this.state = "down"; });
    this.redis.on("close", () => { this.state = "down"; });
  }

  async get(key: string): Promise<CachedDecision | undefined> {
    try {
      const raw = await this.redis.get(key);
      this.state = "up";
      if (!raw) return undefined;
      const parsed = JSON.parse(raw);
      return isCachedDecision(parsed) ? parsed : undefined;
    } catch {
      this.state = "down";
      return undefined;
    }
  }

  async set(key: string, value: CachedDecision): Promise<void> {
    try {
      await this.redis.set(key, JSON.stringify(value), "EX", this.ttlSeconds);
      this.state = "up";
    } catch {
      this.state = "down";
    }
  }

  status(): CacheStatus { return { enabled: true, status: this.state, ttlSeconds: this.ttlSeconds }; }

  async close(): Promise<void> {
    try { await this.redis.quit(); } catch { this.redis.disconnect(); }
  }
}
