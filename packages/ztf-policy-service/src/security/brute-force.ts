/**
 * Distributed brute-force protection. Attempts are counted BEFORE the password
 * is checked, so parallel guesses cannot race past a limit; a success clears
 * the account's counters afterwards. Lockouts always expire.
 */
import { createHash, createHmac } from "node:crypto";
import type { AttemptKey, AttemptLimits, AttemptVerdict, SecurityEventType } from "@ztfjs/sdk";
import { ZtfError } from "@ztfjs/sdk";
import type { SecurityStore } from "./store.js";

export const DEFAULT_ATTEMPT_LIMITS: AttemptLimits = {
  windowSeconds: 900, maxPerPair: 5, maxPerAccount: 20, maxPerIp: 50, lockoutSeconds: 900,
  delayAfter: 3, baseDelayMs: 250, maxDelayMs: 4000, stuffingAccounts: 10, distributedIps: 10
};

export const MIN_ACCOUNT_HASH_KEY_LENGTH = 32;
const PLACEHOLDER_KEY = /change-?me|replace-?with|example|placeholder/i;

/** Validates the dedicated secret used for keyed HMAC-SHA256 account hashing. */
export function validateAccountHashKey(key: unknown, label = "accountHashKey"): string {
  if (typeof key !== "string" || key.trim().length < MIN_ACCOUNT_HASH_KEY_LENGTH) {
    throw new ZtfError("ZTF_NOT_CONFIGURED", `${label} must be at least ${MIN_ACCOUNT_HASH_KEY_LENGTH} characters`, 500);
  }
  if (PLACEHOLDER_KEY.test(key)) {
    throw new ZtfError("ZTF_NOT_CONFIGURED", `${label} looks like an unchanged placeholder; set a real random secret`, 500);
  }
  return key;
}

const deriveAccountKey = (secret: string) =>
  createHmac("sha256", secret).update("ztf:bf:account:v1").digest();
const h = (s: string) => createHash("sha256").update(s).digest("hex").slice(0, 24);
const tagFromDerivedKey = (normalized: string, key: Buffer) =>
  `acct:${createHmac("sha256", key).update(normalized).digest("hex").slice(0, 32)}`;

/** Produces a privacy-preserving keyed HMAC-SHA256 account tag (never plain SHA-256). */
export function accountTag(account: string, secret: string, canonical = false): string {
  const key = deriveAccountKey(validateAccountHashKey(secret));
  const normalized = canonical ? account : account.trim().toLowerCase();
  return tagFromDerivedKey(normalized, key);
}

export class BruteForceGuard {
  private readonly accountKey: Buffer;

  constructor(
    private readonly store: SecurityStore,
    private readonly defaults: AttemptLimits = DEFAULT_ATTEMPT_LIMITS,
    private readonly alert: (type: SecurityEventType, ip: string, detail: string) => Promise<void> = async () => {},
    accountHashKey?: string
  ) {
    this.accountKey = deriveAccountKey(validateAccountHashKey(accountHashKey));
  }

  private keys(k: AttemptKey) {
    const scope = h(k.scope), ip = h(k.ip);
    const normalized = k.account === undefined ? "" : (k.canonical ? k.account : k.account.trim().toLowerCase());
    const acct = normalized ? tagFromDerivedKey(normalized, this.accountKey) : undefined;
    return {
      ip: `bf:${scope}:ip:${ip}`,
      acct: acct ? `bf:${scope}:a:${acct}` : undefined,
      pair: acct ? `bf:${scope}:p:${ip}:${acct}` : undefined,
      ipAccounts: `bf:${scope}:ipset:${ip}`,
      acctIps: acct ? `bf:${scope}:aset:${acct}` : undefined,
      tag: acct
    };
  }

  async check(k: AttemptKey, override: Partial<AttemptLimits> = {}): Promise<AttemptVerdict> {
    const cfg = { ...this.defaults, ...override };
    const keys = this.keys(k);
    const targets = [
      { key: keys.pair, max: cfg.maxPerPair, what: "ip+account" },
      { key: keys.acct, max: cfg.maxPerAccount, what: "account" },
      { key: keys.ip, max: cfg.maxPerIp, what: "ip" }
    ].filter((t): t is { key: string; max: number; what: string } => !!t.key);

    let worst = 0;
    if (this.store.atomicAttemptCheck) {
      const r = await this.store.atomicAttemptCheck(targets, cfg.windowSeconds, cfg.lockoutSeconds);
      if (!r.allowed) {
        if (r.lockedWhat) await this.alert("BRUTE_FORCE_LOCKOUT", k.ip, `scope=${k.scope} limit=${r.lockedWhat} ${keys.tag ?? ""}`.trim());
        return { allowed: false, retryAfterSeconds: r.retryAfterSeconds, delayMs: 0 };
      }
      worst = r.worst;
    } else {
      for (const t of targets) {
        const retry = await this.store.ttl(`${t.key}:lock`);
        if (retry > 0) return { allowed: false, retryAfterSeconds: retry, delayMs: 0 };
      }
      for (const t of targets) {
        const n = await this.store.incr(t.key, cfg.windowSeconds);
        if (t.what !== "ip") worst = Math.max(worst, n);
        if (n > t.max) {
          // Never delete the counter while concurrent requests may already have passed the lock check.
          const lockedNow = await this.store.setIfAbsent(`${t.key}:lock`, "1", cfg.lockoutSeconds);
          if (lockedNow) {
            await this.store.set(t.key, String(n), cfg.lockoutSeconds);
            await this.alert("BRUTE_FORCE_LOCKOUT", k.ip, `scope=${k.scope} limit=${t.what} ${keys.tag ?? ""}`.trim());
          }
          const retry = (await this.store.ttl(`${t.key}:lock`)) || cfg.lockoutSeconds;
          return { allowed: false, retryAfterSeconds: retry, delayMs: 0 };
        }
      }
    }

    if (keys.tag && keys.acctIps) {
      const accounts = await this.store.addMember(keys.ipAccounts, keys.tag, cfg.windowSeconds);
      if (accounts >= cfg.stuffingAccounts) {
        const lockedNow = await this.store.setIfAbsent(`${keys.ip}:lock`, "1", cfg.lockoutSeconds);
        if (lockedNow) await this.alert("CREDENTIAL_STUFFING", k.ip, `scope=${k.scope} distinctAccounts=${accounts}`);
        const retry = (await this.store.ttl(`${keys.ip}:lock`)) || cfg.lockoutSeconds;
        return { allowed: false, retryAfterSeconds: retry, delayMs: 0 };
      }
      const ips = await this.store.addMember(keys.acctIps, h(k.ip), cfg.windowSeconds);
      if (ips === cfg.distributedIps) {
        await this.alert("DISTRIBUTED_GUESSING", k.ip, `scope=${k.scope} ${keys.tag} distinctIps=${ips}`);
      }
    }

    const over = worst - cfg.delayAfter;
    const delayMs = over > 0 ? Math.min(cfg.maxDelayMs, cfg.baseDelayMs * 2 ** (over - 1)) : 0;
    return { allowed: true, retryAfterSeconds: 0, delayMs };
  }

  /** Clears the account's counters and atomically refunds the IP attempt (never below 0). Never lifts an existing lock. */
  async success(k: AttemptKey): Promise<void> {
    const keys = this.keys(k);
    if (keys.pair && keys.acct) await this.store.del(keys.pair, keys.acct);
    await this.store.decrIfPositive(keys.ip, 1);
    if (keys.tag) await this.store.removeMember(keys.ipAccounts, keys.tag);
  }
}
