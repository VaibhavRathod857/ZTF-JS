/**
 * In-process sliding-window limiter. Used by the PDS for key guessing and by the
 * middleware as a local fallback.
 *
 * Per-IP limiter for FAILED authentication attempts. It only ever throttles requests that
 * present an invalid key: a request carrying a valid key is always accepted, so an attacker
 * (including one spoofing X-Forwarded-For) cannot lock legitimate clients out. It reduces
 * noise and cheap guessing; the real protection against guessing is key entropy (>= 32 chars).
 */
export class FailureLimiter {
  private readonly hits = new Map<string, number[]>();
  constructor(private readonly max = 20, private readonly windowMs = 60_000) {}
  blocked(ip: string): boolean {
    const cutoff = Date.now() - this.windowMs;
    const arr = (this.hits.get(ip) ?? []).filter((t) => t > cutoff);
    this.hits.set(ip, arr);
    return arr.length >= this.max;
  }
  /** Seconds until the oldest counted failure leaves the window (0 when not blocked). */
  retryAfterSeconds(ip: string): number {
    if (!this.blocked(ip)) return 0;
    return Math.max(1, Math.ceil((this.hits.get(ip)![0]! + this.windowMs - Date.now()) / 1000));
  }
  reset(ip: string) { this.hits.delete(ip); }
  fail(ip: string) {
    // Bounded memory: evict the oldest entries, never reset everyone's counters at once.
    while (this.hits.size >= 10_000) {
      const oldest = this.hits.keys().next().value;
      if (oldest === undefined) break;
      this.hits.delete(oldest);
    }
    const arr = this.hits.get(ip) ?? [];
    arr.push(Date.now());
    this.hits.set(ip, arr);
  }
}

