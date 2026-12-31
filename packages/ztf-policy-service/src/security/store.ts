/**
 * State behind continuous verification. Every operation that guards against a
 * race (counters, one-time codes) is atomic in both implementations.
 */
import { Redis } from "ioredis";

export interface SecurityStore {
  readonly name: string;
  get(key: string): Promise<string | undefined>;
  set(key: string, value: string, ttlSeconds?: number): Promise<void>;
  /** Set only if absent. Returns false when the key already exists. */
  setIfAbsent(key: string, value: string, ttlSeconds?: number): Promise<boolean>;
  /** Atomically replaces a key only when its current value strictly equals expectedValue (CAS). */
  replaceIfMatch?(key: string, expectedValue: string, nextValue: string, ttlSeconds?: number): Promise<boolean>;
  del(...keys: string[]): Promise<void>;
  /** Atomic increment; the TTL starts with the first increment. */
  incr(key: string, ttlSeconds: number, by?: number): Promise<number>;
  /**
   * Atomically decrements a numeric counter only while its current value is > 0.
   * Deletes the key when it reaches 0, preserves existing TTL, and never creates missing keys.
   */
  decrIfPositive(key: string, by?: number): Promise<number>;
  ttl(key: string): Promise<number>;
  addMember(key: string, member: string, ttlSeconds?: number): Promise<number>;
  members(key: string): Promise<string[]>;
  removeMember(key: string, member: string): Promise<void>;
  /**
   * Optional atomic lock-check + counter-increment + lockout script used by BruteForceGuard.
   * Returns whether the attempt is allowed, Retry-After seconds, worst non-IP count, and the
   * target label that triggered a fresh lockout (empty string if already locked or allowed).
   */
  atomicAttemptCheck?(
    targets: { key: string; max: number; what: string }[],
    windowSeconds: number,
    lockoutSeconds: number
  ): Promise<{ allowed: boolean; retryAfterSeconds: number; worst: number; lockedWhat: string }>;
  /**
   * Atomically validates and consumes a single-use challenge (and optionally transitions
   * a target key such as a pending device status in the same atomic operation).
   */
  consumeChallenge(input: {
    key: string;
    purpose: string;
    userId: string;
    deviceId?: string;
    secretHash?: string;
    checkCode: boolean;
    codeMac?: string;
    nowMs: number;
    stateKey?: string;
    expectedState?: string;
    nextState?: string;
  }): Promise<{ ok: boolean; reason?: string; record?: string }>;
  /**
   * Atomically validates secret hash, expiration, and strict binding
   * (userId, sessionId, action, resource, resourceHash, deviceId) before deleting a single-use grant.
   */
  consumeGrant(input: {
    key: string;
    secretHash: string;
    userId: string;
    sessionId: string;
    action: string;
    resource: string;
    resourceHash: string;
    deviceId: string;
    nowMs: number;
  }): Promise<{ ok: boolean; reason?: string; record?: string }>;
  ping(): Promise<boolean>;
  close(): Promise<void>;
}

/** Single-process store for development and tests. State is lost on restart. */
export class MemorySecurityStore implements SecurityStore {
  readonly name = "memory";
  private readonly data = new Map<string, { v: string | Set<string>; exp: number }>();
  constructor(private readonly now: () => number = Date.now) {}
  private live(key: string) {
    const e = this.data.get(key);
    if (e && e.exp <= this.now()) { this.data.delete(key); return undefined; }
    return e;
  }
  private expiry(ttl?: number) { return ttl ? this.now() + ttl * 1000 : Number.POSITIVE_INFINITY; }
  async get(key: string) { const v = this.live(key)?.v; return typeof v === "string" ? v : undefined; }
  async set(key: string, value: string, ttl?: number) { this.data.set(key, { v: value, exp: this.expiry(ttl) }); }
  async setIfAbsent(key: string, value: string, ttl?: number) {
    if (this.live(key)) return false;
    this.data.set(key, { v: value, exp: this.expiry(ttl) });
    return true;
  }
  async replaceIfMatch(key: string, expectedValue: string, nextValue: string, ttl?: number) {
    const e = this.live(key);
    if (!e || typeof e.v !== "string" || e.v !== expectedValue) return false;
    this.data.set(key, { v: nextValue, exp: this.expiry(ttl) });
    return true;
  }
  async del(...keys: string[]) { for (const k of keys) this.data.delete(k); }
  async incr(key: string, ttl: number, by = 1) {
    const e = this.live(key);
    const n = (e ? Number(e.v) : 0) + by;
    this.data.set(key, { v: String(n), exp: e?.exp ?? this.expiry(ttl) });
    return n;
  }
  async decrIfPositive(key: string, by = 1) {
    if (!Number.isInteger(by) || by <= 0) throw new RangeError("by must be a positive integer");
    // Runs synchronously with no awaits between read, check, and update/delete.
    const e = this.live(key);
    if (!e || typeof e.v !== "string") return 0;
    const cur = Number(e.v);
    if (!Number.isFinite(cur) || cur <= 0) return 0;
    if (cur <= by) {
      this.data.delete(key);
      return 0;
    }
    const next = cur - by;
    this.data.set(key, { v: String(next), exp: e.exp });
    return next;
  }
  async ttl(key: string) {
    const e = this.live(key);
    return e && Number.isFinite(e.exp) ? Math.max(1, Math.ceil((e.exp - this.now()) / 1000)) : 0;
  }
  async addMember(key: string, member: string, ttl?: number) {
    const e = this.live(key);
    const set = e?.v instanceof Set ? e.v : new Set<string>();
    set.add(member);
    this.data.set(key, { v: set, exp: e?.exp ?? this.expiry(ttl) });
    return set.size;
  }
  async members(key: string) { const v = this.live(key)?.v; return v instanceof Set ? [...v] : []; }
  async removeMember(key: string, member: string) { const v = this.live(key)?.v; if (v instanceof Set) v.delete(member); }
  async consumeChallenge(input: {
    key: string; purpose: string; userId: string; deviceId?: string; secretHash?: string;
    checkCode: boolean; codeMac?: string; nowMs: number;
    stateKey?: string; expectedState?: string; nextState?: string;
  }) {
    // Runs synchronously with no awaits between read, validate, delete and state transition.
    const entry = this.live(input.key);
    if (!entry || typeof entry.v !== "string") return { ok: false, reason: "not_found" };
    let obj: Record<string, unknown>;
    try { obj = JSON.parse(entry.v) as Record<string, unknown>; } catch { this.data.delete(input.key); return { ok: false, reason: "corrupt" }; }
    if (typeof obj.expiresAt !== "number" || obj.expiresAt <= input.nowMs) { this.data.delete(input.key); return { ok: false, reason: "expired" }; }
    if (obj.purpose !== input.purpose) return { ok: false, reason: "wrong_purpose" };
    if (obj.userId !== input.userId) return { ok: false, reason: "wrong_user" };
    if (input.deviceId !== undefined && obj.pendingDeviceId !== input.deviceId) return { ok: false, reason: "wrong_device" };
    if (input.secretHash !== undefined && obj.secretHash !== input.secretHash) return { ok: false, reason: "bad_secret" };
    if (input.checkCode && obj.requireCode === true && obj.codeMac !== input.codeMac) return { ok: false, reason: "bad_code" };
    if (input.stateKey !== undefined && input.expectedState !== undefined && input.nextState !== undefined) {
      const st = this.live(input.stateKey)?.v;
      if (st !== input.expectedState) return { ok: false, reason: "invalid_state" };
      this.data.set(input.stateKey, { v: input.nextState, exp: Number.POSITIVE_INFINITY });
    }
    this.data.delete(input.key);
    return { ok: true, record: entry.v };
  }
  async consumeGrant(input: {
    key: string; secretHash: string; userId: string; sessionId: string;
    action: string; resource: string; resourceHash: string; deviceId: string; nowMs: number;
  }) {
    // Runs synchronously with no awaits between read, binding checks, and delete.
    const entry = this.live(input.key);
    if (!entry || typeof entry.v !== "string") return { ok: false, reason: "not_found" };
    let obj: Record<string, unknown>;
    try { obj = JSON.parse(entry.v) as Record<string, unknown>; } catch { this.data.delete(input.key); return { ok: false, reason: "corrupt" }; }
    if (typeof obj.expiresAt !== "number" || obj.expiresAt <= input.nowMs) { this.data.delete(input.key); return { ok: false, reason: "expired" }; }
    if (obj.secretHash !== input.secretHash) return { ok: false, reason: "bad_secret" };
    if (obj.userId !== input.userId) return { ok: false, reason: "wrong_user" };
    if (obj.sessionId !== input.sessionId) return { ok: false, reason: "wrong_session" };
    if (obj.action !== input.action) return { ok: false, reason: "wrong_action" };
    if (obj.resource !== input.resource) return { ok: false, reason: "wrong_resource" };
    if (obj.resourceHash !== input.resourceHash) return { ok: false, reason: "resource_changed" };
    if (obj.deviceId !== input.deviceId) return { ok: false, reason: "wrong_device" };
    this.data.delete(input.key);
    return { ok: true, record: entry.v };
  }
  async ping() { return true; }
  async close() {}
}

// Atomically decrements a counter only when its current value is > 0.
// Deletes the key on reaching 0, preserves existing TTL via DECRBY, and never creates missing keys.
const DECR_IF_POSITIVE = `local raw = redis.call('GET', KEYS[1])
if not raw then return 0 end
local cur = tonumber(raw)
if not cur or cur <= 0 then return 0 end
local by = tonumber(ARGV[1])
if not by or by <= 0 or math.floor(by) ~= by then return cur end
if cur <= by then
  redis.call('DEL', KEYS[1])
  return 0
end
return redis.call('DECRBY', KEYS[1], by)`;
const INCR = `local n = redis.call('INCRBY', KEYS[1], ARGV[2])
if redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return n`;
const REPLACE_IF_MATCH = `local cur = redis.call('GET', KEYS[1])
if not cur or cur ~= ARGV[1] then return 0 end
if tonumber(ARGV[3]) > 0 then
  redis.call('SET', KEYS[1], ARGV[2], 'EX', ARGV[3])
else
  redis.call('SET', KEYS[1], ARGV[2])
end
return 1`;
const SADD = `redis.call('SADD', KEYS[1], ARGV[2])
if tonumber(ARGV[1]) > 0 and redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return redis.call('SCARD', KEYS[1])`;
// Atomically checks all locks, increments each counter, applies window TTL on first hit,
// and on threshold breach sets the lock + extends the counter TTL to lockoutSeconds (never deleting it).
const ATTEMPT_CHECK = `local window = tonumber(ARGV[1])
local lockout = tonumber(ARGV[2])
local count = tonumber(ARGV[3])
for i = 1, count do
  local lttl = redis.call('TTL', KEYS[i * 2])
  if lttl > 0 then
    return {0, lttl, 0, ''}
  end
end
local worst = 0
for i = 1, count do
  local ckey = KEYS[i * 2 - 1]
  local lkey = KEYS[i * 2]
  local what = ARGV[3 + i * 2 - 1]
  local max = tonumber(ARGV[3 + i * 2])
  local n = redis.call('INCR', ckey)
  if redis.call('TTL', ckey) < 0 then
    redis.call('EXPIRE', ckey, window)
  end
  if what ~= 'ip' and n > worst then
    worst = n
  end
  if n > max then
    redis.call('SET', lkey, '1', 'EX', lockout)
    redis.call('EXPIRE', ckey, lockout)
    return {0, lockout, worst, what}
  end
end
return {1, 0, worst, ''}`;
// Atomically validates ownership, purpose, expiration, secret hash, optional pairing-code HMAC,
// and optional target state precondition before deleting the challenge and applying the new state.
const CONSUME_CHALLENGE = `local raw = redis.call('GET', KEYS[1])
if not raw then return {0, 'not_found'} end
local ok, obj = pcall(cjson.decode, raw)
if not ok or type(obj) ~= 'table' then
  redis.call('DEL', KEYS[1])
  return {0, 'corrupt'}
end
local nowMs = tonumber(ARGV[6])
if type(obj.expiresAt) ~= 'number' or obj.expiresAt <= nowMs then
  redis.call('DEL', KEYS[1])
  return {0, 'expired'}
end
if obj.purpose ~= ARGV[1] then return {0, 'wrong_purpose'} end
if obj.userId ~= ARGV[2] then return {0, 'wrong_user'} end
if ARGV[3] ~= '' and obj.pendingDeviceId ~= ARGV[3] then return {0, 'wrong_device'} end
if ARGV[4] ~= '' and obj.secretHash ~= ARGV[4] then return {0, 'bad_secret'} end
if ARGV[5] == '1' and obj.requireCode == true and obj.codeMac ~= ARGV[7] then return {0, 'bad_code'} end
if #KEYS >= 2 and ARGV[8] ~= '' then
  local cur = redis.call('GET', KEYS[2])
  if cur ~= ARGV[8] then return {0, 'invalid_state'} end
  redis.call('SET', KEYS[2], ARGV[9])
end
redis.call('DEL', KEYS[1])
return {1, raw}`;
// Atomically validates expiration, SHA-256 secret hash, and strict grant binding
// (userId, sessionId, action, resource, resourceHash, deviceId) before deleting the grant.
const CONSUME_GRANT = `local raw = redis.call('GET', KEYS[1])
if not raw then return {0, 'not_found'} end
local ok, obj = pcall(cjson.decode, raw)
if not ok or type(obj) ~= 'table' then
  redis.call('DEL', KEYS[1])
  return {0, 'corrupt'}
end
local nowMs = tonumber(ARGV[8])
if type(obj.expiresAt) ~= 'number' or obj.expiresAt <= nowMs then
  redis.call('DEL', KEYS[1])
  return {0, 'expired'}
end
if obj.secretHash ~= ARGV[1] then return {0, 'bad_secret'} end
if obj.userId ~= ARGV[2] then return {0, 'wrong_user'} end
if obj.sessionId ~= ARGV[3] then return {0, 'wrong_session'} end
if obj.action ~= ARGV[4] then return {0, 'wrong_action'} end
if obj.resource ~= ARGV[5] then return {0, 'wrong_resource'} end
if obj.resourceHash ~= ARGV[6] then return {0, 'resource_changed'} end
if obj.deviceId ~= ARGV[7] then return {0, 'wrong_device'} end
redis.call('DEL', KEYS[1])
return {1, raw}`;

/**
 * Shared store for production. Errors PROPAGATE (unlike the decision cache):
 * if session or revocation state cannot be read, the request must be refused.
 */
export class RedisSecurityStore implements SecurityStore {
  readonly name = "redis";
  private readonly redis: Redis;
  constructor(url: string, private readonly prefix = "ztf:sec:") {
    this.redis = new Redis(url, {
      enableOfflineQueue: false, maxRetriesPerRequest: 1, connectTimeout: 1000, commandTimeout: 500,
      retryStrategy: (times) => Math.min(times * 200, 2000)
    });
    this.redis.on("error", () => { /* surfaced by the failing command */ });
  }
  /** Resolves once connected (the offline queue is off, so early commands would fail). */
  async ready(timeoutMs = 3000): Promise<void> {
    if (this.redis.status === "ready") return;
    await new Promise<void>((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("redis not ready")), timeoutMs);
      this.redis.once("ready", () => { clearTimeout(t); resolve(); });
    });
  }
  private k(key: string) { return this.prefix + key; }
  async get(key: string) { return (await this.redis.get(this.k(key))) ?? undefined; }
  async set(key: string, value: string, ttl?: number) {
    if (ttl) await this.redis.set(this.k(key), value, "EX", ttl);
    else await this.redis.set(this.k(key), value);
  }
  async setIfAbsent(key: string, value: string, ttl?: number) {
    const r = ttl ? await this.redis.set(this.k(key), value, "EX", ttl, "NX") : await this.redis.set(this.k(key), value, "NX");
    return r === "OK";
  }
  async replaceIfMatch(key: string, expectedValue: string, nextValue: string, ttl?: number) {
    const r = await this.redis.eval(REPLACE_IF_MATCH, 1, this.k(key), expectedValue, nextValue, ttl ?? 0);
    return Number(r) === 1;
  }
  async del(...keys: string[]) { if (keys.length) await this.redis.del(...keys.map((k) => this.k(k))); }
  async incr(key: string, ttl: number, by = 1) { return Number(await this.redis.eval(INCR, 1, this.k(key), ttl, by)); }
  async decrIfPositive(key: string, by = 1) {
    if (!Number.isInteger(by) || by <= 0) throw new RangeError("by must be a positive integer");
    return Number(await this.redis.eval(DECR_IF_POSITIVE, 1, this.k(key), by));
  }
  async ttl(key: string) { return Math.max(0, await this.redis.ttl(this.k(key))); }
  async addMember(key: string, member: string, ttl = 0) { return Number(await this.redis.eval(SADD, 1, this.k(key), ttl, member)); }
  async members(key: string) { return this.redis.smembers(this.k(key)); }
  async removeMember(key: string, member: string) { await this.redis.srem(this.k(key), member); }
  async atomicAttemptCheck(
    targets: { key: string; max: number; what: string }[],
    windowSeconds: number,
    lockoutSeconds: number
  ) {
    const keys = targets.flatMap((t) => [this.k(t.key), this.k(`${t.key}:lock`)]);
    const args: (string | number)[] = [windowSeconds, lockoutSeconds, targets.length];
    for (const t of targets) args.push(t.what, t.max);
    const res = (await this.redis.eval(ATTEMPT_CHECK, keys.length, ...keys, ...args)) as [number, number, number, string];
    return { allowed: Number(res[0]) === 1, retryAfterSeconds: Number(res[1]), worst: Number(res[2]), lockedWhat: String(res[3] ?? "") };
  }
  async consumeChallenge(input: {
    key: string; purpose: string; userId: string; deviceId?: string; secretHash?: string;
    checkCode: boolean; codeMac?: string; nowMs: number;
    stateKey?: string; expectedState?: string; nextState?: string;
  }) {
    const keys = [this.k(input.key)];
    if (input.stateKey !== undefined) keys.push(this.k(input.stateKey));
    const args = [
      input.purpose, input.userId, input.deviceId ?? "", input.secretHash ?? "",
      input.checkCode ? "1" : "0", String(input.nowMs), input.codeMac ?? "",
      input.expectedState ?? "", input.nextState ?? ""
    ];
    const res = (await this.redis.eval(CONSUME_CHALLENGE, keys.length, ...keys, ...args)) as [number, string];
    if (Number(res[0]) === 1) return { ok: true, record: res[1] };
    return { ok: false, reason: res[1] };
  }
  async consumeGrant(input: {
    key: string; secretHash: string; userId: string; sessionId: string;
    action: string; resource: string; resourceHash: string; deviceId: string; nowMs: number;
  }) {
    const res = (await this.redis.eval(
      CONSUME_GRANT, 1, this.k(input.key),
      input.secretHash, input.userId, input.sessionId,
      input.action, input.resource, input.resourceHash, input.deviceId,
      String(input.nowMs)
    )) as [number, string];
    if (Number(res[0]) === 1) return { ok: true, record: res[1] };
    return { ok: false, reason: res[1] };
  }
  async ping() { try { return (await this.redis.ping()) === "PONG"; } catch { return false; } }
  async close() { try { await this.redis.quit(); } catch { this.redis.disconnect(); } }
}
