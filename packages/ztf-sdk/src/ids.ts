/** Request / correlation ID utilities (browser- and Node-safe). */

const ID_PATTERN = /^[A-Za-z0-9._-]{8,128}$/;

export function generateRequestId(): string {
  return globalThis.crypto.randomUUID();
}

export function isValidRequestId(value: unknown): value is string {
  return typeof value === "string" && ID_PATTERN.test(value);
}

/**
 * Returns the inbound correlation ID only if it is well formed; otherwise a
 * fresh one. Prevents log injection through attacker-controlled header values.
 */
export function resolveRequestId(inbound: unknown): string {
  return isValidRequestId(inbound) ? inbound : generateRequestId();
}
