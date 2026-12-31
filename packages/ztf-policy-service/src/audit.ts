import mongoose from "mongoose";
import type { AuditEvent, AuditPage, AuditQuery, AuditStats, RiskLevel } from "@ztfjs/sdk";
import { AuditUnavailableError, ZtfValidationError } from "@ztfjs/sdk";
import type { Logger } from "./logger.js";
import { silentLogger } from "./logger.js";

/** Storage behind the AuditLogger. MongoDB in production; in-memory for tests. */
export interface AuditStore {
  name(): string;
  write(event: AuditEvent): Promise<void>;
  query(q: AuditQuery): Promise<AuditPage>;
  stats(windowMs: number): Promise<AuditStats>;
  ping(): Promise<boolean>;
  close(): Promise<void>;
}

const LEVELS: RiskLevel[] = ["low", "medium", "high", "critical"];
const EVENT_TYPES = ["decision", "auth_failure", "policy_change", "security"];
const RISK_FLOOR: Record<RiskLevel, RiskLevel[]> = {
  low: ["low", "medium", "high", "critical"],
  medium: ["medium", "high", "critical"],
  high: ["high", "critical"],
  critical: ["critical"]
};

/** Strict, injection-safe normalization of audit query parameters (strings only, never operators). */
export function normalizeAuditQuery(raw: Record<string, unknown>): Required<Pick<AuditQuery, "page" | "pageSize">> & AuditQuery {
  const str = (k: string, max = 200): string | undefined => {
    const v = raw[k];
    if (v === undefined || v === "") return undefined;
    if (typeof v !== "string" || v.length > max) throw new ZtfValidationError(`${k} must be a string up to ${max} characters`);
    return v;
  };
  const ALLOWED = new Set(["eventType", "eventTypes", "decision", "riskLevel", "minRiskLevel", "reasonCodes", "principalId", "resource", "action", "q", "from", "to", "page", "pageSize"]);
  for (const k of Object.keys(raw)) {
    if (!ALLOWED.has(k)) throw new ZtfValidationError(`unknown query parameter "${k}"`);
  }
  const out: AuditQuery = {};
  const eventType = str("eventType");
  if (eventType) {
    if (!EVENT_TYPES.includes(eventType)) throw new ZtfValidationError("eventType is invalid");
    out.eventType = eventType as AuditQuery["eventType"];
  }
  const eventTypesRaw = str("eventTypes", 100);
  if (eventTypesRaw) {
    const parts = eventTypesRaw.split(",").map((s) => s.trim());
    if (parts.some((p) => !EVENT_TYPES.includes(p))) throw new ZtfValidationError("eventTypes contains an invalid event type");
    out.eventTypes = [...new Set(parts)] as NonNullable<AuditQuery["eventTypes"]>;
  }
  const decision = str("decision");
  if (decision) {
    if (decision !== "ALLOW" && decision !== "DENY") throw new ZtfValidationError("decision must be ALLOW or DENY");
    out.decision = decision;
  }
  const riskLevel = str("riskLevel");
  if (riskLevel) {
    if (!LEVELS.includes(riskLevel as RiskLevel)) throw new ZtfValidationError("riskLevel is invalid");
    out.riskLevel = riskLevel as RiskLevel;
  }
  const minRiskLevel = str("minRiskLevel");
  if (minRiskLevel) {
    if (!LEVELS.includes(minRiskLevel as RiskLevel)) throw new ZtfValidationError("minRiskLevel is invalid");
    out.minRiskLevel = minRiskLevel as RiskLevel;
  }
  const reasonCodesRaw = str("reasonCodes", 500);
  if (reasonCodesRaw) {
    const parts = reasonCodesRaw.split(",").map((s) => s.trim()).filter(Boolean);
    if (parts.length > 20 || parts.some((p) => !/^[A-Z0-9_]{1,64}$/.test(p))) {
      throw new ZtfValidationError("reasonCodes must be comma-separated uppercase codes (max 20)");
    }
    out.reasonCodes = [...new Set(parts)];
  }
  for (const k of ["principalId", "resource", "action", "q"] as const) {
    const v = str(k);
    if (v) out[k] = v;
  }
  for (const k of ["from", "to"] as const) {
    const v = str(k, 40);
    if (v) {
      if (Number.isNaN(Date.parse(v))) throw new ZtfValidationError(`${k} must be an ISO-8601 date`);
      out[k] = v;
    }
  }
  const page = raw.page === undefined || raw.page === "" ? 1 : Number(raw.page);
  const pageSize = raw.pageSize === undefined || raw.pageSize === "" ? 25 : Number(raw.pageSize);
  if (!Number.isInteger(page) || page < 1 || page > 100_000) throw new ZtfValidationError("page must be a positive integer");
  if (!Number.isInteger(pageSize) || pageSize < 1 || pageSize > 200) throw new ZtfValidationError("pageSize must be between 1 and 200");
  return { ...out, page, pageSize };
}

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// ---------------------------------------------------------------- memory store
export class MemoryAuditStore implements AuditStore {
  readonly events: AuditEvent[] = [];
  failWrites = false;
  constructor(private readonly max = 100_000) {}
  name() { return "memory"; }
  async write(event: AuditEvent) {
    if (this.failWrites) throw new Error("simulated audit store failure");
    this.events.push(event);
    if (this.events.length > this.max) this.events.shift();
  }
  private filter(q: AuditQuery): AuditEvent[] {
    const needle = q.q?.toLowerCase();
    return this.events.filter((e) => {
      if (q.eventType && e.eventType !== q.eventType) return false;
      if (q.eventTypes?.length && !q.eventTypes.includes(e.eventType)) return false;
      if (q.decision && e.decision !== q.decision) return false;
      if (q.principalId && e.principalId !== q.principalId) return false;
      if (q.resource && e.resource !== q.resource) return false;
      if (q.action && e.action !== q.action) return false;
      if (q.riskLevel && e.riskLevel !== q.riskLevel) return false;
      if (q.minRiskLevel && (!e.riskLevel || !RISK_FLOOR[q.minRiskLevel].includes(e.riskLevel))) return false;
      if (q.reasonCodes?.length && (!e.reasonCode || !q.reasonCodes.includes(e.reasonCode))) return false;
      if (q.from && e.timestamp < new Date(q.from).toISOString()) return false;
      if (q.to && e.timestamp > new Date(q.to).toISOString()) return false;
      if (needle) {
        const hay = [e.principalId, e.resource, e.action, e.policyId, e.reasonCode, e.requestId, e.detail]
          .filter(Boolean).join(" ").toLowerCase();
        if (!hay.includes(needle)) return false;
      }
      return true;
    });
  }
  async query(q: AuditQuery): Promise<AuditPage> {
    const page = q.page ?? 1, pageSize = q.pageSize ?? 25;
    const all = this.filter(q).sort((a, b) => (a.timestamp < b.timestamp ? 1 : -1));
    return { items: all.slice((page - 1) * pageSize, page * pageSize), total: all.length, page, pageSize };
  }
  async stats(windowMs: number): Promise<AuditStats> {
    const from = new Date(Date.now() - windowMs).toISOString();
    return computeStats(this.events.filter((e) => e.eventType === "decision" && e.timestamp >= from), windowMs);
  }
  async ping() { return !this.failWrites; }
  async close() {}
}

export function computeStats(decisions: AuditEvent[], windowMs: number): AuditStats {
  const byRiskLevel: Record<RiskLevel, number> = { low: 0, medium: 0, high: 0, critical: 0 };
  const res = new Map<string, number>();
  const den = new Map<string, number>();
  let allow = 0, deny = 0, cacheHits = 0;
  for (const e of decisions) {
    if (e.decision === "ALLOW") allow++; else if (e.decision === "DENY") deny++;
    if (e.cached) cacheHits++;
    if (e.riskLevel) byRiskLevel[e.riskLevel]++;
    if (e.resource) res.set(e.resource, (res.get(e.resource) ?? 0) + 1);
    if (e.decision === "DENY" && e.principalId) den.set(e.principalId, (den.get(e.principalId) ?? 0) + 1);
  }
  const top = <K extends string>(m: Map<string, number>, key: K) =>
    [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([k, count]) => ({ [key]: k, count })) as any[];
  return {
    windowMs, total: decisions.length, allow, deny, cacheHits, byRiskLevel,
    topResources: top(res, "resource"), topDeniedPrincipals: top(den, "principalId")
  };
}

// ---------------------------------------------------------------- mongo store
const auditSchema = new mongoose.Schema(
  {
    requestId: { type: String, required: true, index: true },
    timestamp: { type: Date, required: true, index: true },
    eventType: { type: String, required: true, enum: EVENT_TYPES, index: true },
    principalId: { type: String, default: null, index: true },
    resource: { type: String, default: null, index: true },
    action: { type: String, default: null },
    decision: { type: String, enum: ["ALLOW", "DENY", null], default: null },
    policyId: { type: String, default: null },
    reasonCode: { type: String, default: null },
    riskLevel: { type: String, enum: [...LEVELS, null], default: null },
    riskScore: { type: Number, default: null },
    cached: { type: Boolean, default: false },
    sourceIp: { type: String, default: null },
    detail: { type: String, default: null },
    riskReasons: { type: [String], default: null },
    roles: { type: [String], default: null }
  },
  { collection: "ztf_audit_events", versionKey: false, strict: true }
);
auditSchema.index({ timestamp: -1, decision: 1 });
auditSchema.index({ eventType: 1, riskLevel: 1, timestamp: -1 });

export class MongoAuditStore implements AuditStore {
  private readonly conn: mongoose.Connection;
  private readonly Model: mongoose.Model<any>;

  private constructor(conn: mongoose.Connection) {
    this.conn = conn;
    this.Model = conn.model("AuditEvent", auditSchema);
  }

  static async connect(uri: string, logger: Logger = silentLogger): Promise<MongoAuditStore> {
    const conn = mongoose.createConnection(uri, { serverSelectionTimeoutMS: 3000, connectTimeoutMS: 3000, maxPoolSize: 10 });
    conn.on("error", (e) => logger.warn("mongodb connection error", { error: e.message }));
    await conn.asPromise();
    const store = new MongoAuditStore(conn);
    await store.Model.init();
    return store;
  }

  name() { return "mongodb"; }

  async write(event: AuditEvent): Promise<void> {
    await this.Model.create({ ...event, timestamp: new Date(event.timestamp) });
  }

  private buildFilter(q: AuditQuery): Record<string, unknown> {
    const f: Record<string, unknown> = {};
    // Every value below is a validated string/enum literal: user input is never merged as an operator object.
    if (q.eventType && q.eventTypes?.length) {
      f.eventType = { $in: q.eventTypes.includes(q.eventType) ? [q.eventType] : [] };
    } else if (q.eventType) {
      f.eventType = q.eventType;
    } else if (q.eventTypes?.length) {
      f.eventType = { $in: [...q.eventTypes] };
    }
    if (q.decision) f.decision = q.decision;
    if (q.principalId) f.principalId = { $eq: q.principalId };
    if (q.resource) f.resource = { $eq: q.resource };
    if (q.action) f.action = { $eq: q.action };
    if (q.riskLevel && q.minRiskLevel) {
      f.riskLevel = { $in: RISK_FLOOR[q.minRiskLevel].includes(q.riskLevel) ? [q.riskLevel] : [] };
    } else if (q.riskLevel) {
      f.riskLevel = q.riskLevel;
    } else if (q.minRiskLevel) {
      f.riskLevel = { $in: [...RISK_FLOOR[q.minRiskLevel]] };
    }
    if (q.reasonCodes?.length) {
      f.reasonCode = { $in: [...q.reasonCodes] };
    }
    if (q.from || q.to) {
      f.timestamp = {
        ...(q.from ? { $gte: new Date(q.from) } : {}),
        ...(q.to ? { $lte: new Date(q.to) } : {})
      };
    }
    if (q.q) {
      const rx = new RegExp(escapeRegex(q.q), "i");
      f.$or = ["principalId", "resource", "action", "policyId", "reasonCode", "requestId", "detail"].map((k) => ({ [k]: rx }));
    }
    return f;
  }

  async query(q: AuditQuery): Promise<AuditPage> {
    const page = q.page ?? 1, pageSize = q.pageSize ?? 25;
    const filter = this.buildFilter(q);
    const [docs, total] = await Promise.all([
      this.Model.find(filter).sort({ timestamp: -1 }).skip((page - 1) * pageSize).limit(pageSize).lean(),
      this.Model.countDocuments(filter)
    ]);
    const items = docs.map((d: any): AuditEvent => ({
      requestId: d.requestId, timestamp: new Date(d.timestamp).toISOString(), eventType: d.eventType,
      principalId: d.principalId ?? null, resource: d.resource ?? null, action: d.action ?? null,
      decision: d.decision ?? null, policyId: d.policyId ?? null, reasonCode: d.reasonCode ?? null,
      riskLevel: d.riskLevel ?? null, riskScore: d.riskScore ?? null, cached: !!d.cached,
      sourceIp: d.sourceIp ?? null, detail: d.detail ?? null,
      riskReasons: Array.isArray(d.riskReasons) ? d.riskReasons : null,
      roles: Array.isArray(d.roles) ? d.roles : null
    }));
    return { items, total, page, pageSize };
  }

  async stats(windowMs: number): Promise<AuditStats> {
    const from = new Date(Date.now() - windowMs);
    const docs = await this.Model.find({ eventType: "decision", timestamp: { $gte: from } })
      .select("decision cached riskLevel resource principalId").limit(200_000).lean();
    return computeStats(docs.map((d: any) => ({ ...d, timestamp: "" })) as AuditEvent[], windowMs);
  }

  async ping(): Promise<boolean> {
    try {
      if (this.conn.readyState !== 1) return false;
      await this.conn.db!.admin().ping();
      return true;
    } catch { return false; }
  }

  async close(): Promise<void> { await this.conn.close(); }
}

// ---------------------------------------------------------------- logger
export type AuditMode = "required" | "best-effort";

/**
 * Records security events.
 *
 *  - "required":    a failed audit write makes the decision unavailable (503). No unaudited access.
 *  - "best-effort": failed writes go to a bounded in-memory buffer and are retried; the
 *                   decision is still returned. Buffer overflow drops the oldest event and
 *                   counts the loss. Choose this when availability outranks audit completeness.
 */
export class AuditLogger {
  private buffer: AuditEvent[] = [];
  dropped = 0;
  private flushing = false;

  constructor(
    private readonly store: AuditStore,
    private readonly mode: AuditMode = "best-effort",
    private readonly logger: Logger = silentLogger,
    private readonly maxBuffer = 1000
  ) {}

  getMode(): AuditMode { return this.mode; }
  storeName(): string { return this.store.name(); }
  buffered(): number { return this.buffer.length; }

  async record(event: AuditEvent): Promise<void> {
    if (this.mode === "required") {
      try {
        await this.store.write(event);
      } catch (err) {
        this.logger.error("audit write failed (required mode)", { error: (err as Error).message });
        throw new AuditUnavailableError("Audit store unavailable; decision withheld");
      }
      return;
    }
    try {
      await this.store.write(event);
      if (this.buffer.length) void this.flush();
    } catch (err) {
      this.logger.warn("audit write failed; buffering", { error: (err as Error).message });
      this.buffer.push(event);
      if (this.buffer.length > this.maxBuffer) { this.buffer.shift(); this.dropped++; }
    }
  }

  async flush(): Promise<void> {
    if (this.flushing) return;
    this.flushing = true;
    try {
      while (this.buffer.length) {
        await this.store.write(this.buffer[0]!);
        this.buffer.shift();
      }
    } catch { /* still down; keep buffer */ } finally { this.flushing = false; }
  }

  query(q: AuditQuery) { return this.store.query(q); }
  stats(windowMs: number) { return this.store.stats(windowMs); }
  ping() { return this.store.ping(); }
  close() { return this.store.close(); }
}
