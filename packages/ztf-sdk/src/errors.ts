/** Typed errors shared across ZTF-JS packages. */

export type ZtfErrorCode =
  | "ZTF_NOT_CONFIGURED"
  | "ZTF_AUTHENTICATION_REQUIRED"
  | "ZTF_INVALID_IDENTITY"
  | "ZTF_ACCESS_DENIED"
  | "ZTF_DECISION_UNAVAILABLE"
  | "ZTF_PDS_UNAVAILABLE"
  | "ZTF_PDS_AUTH_FAILED"
  | "ZTF_PDS_INVALID_RESPONSE"
  | "ZTF_AUDIT_UNAVAILABLE"
  | "ZTF_INVALID_REQUEST"
  | "ZTF_INVALID_POLICY"
  | "ZTF_POLICY_CONFLICT"
  | "ZTF_POLICY_NOT_FOUND"
  | "ZTF_RATE_LIMITED"
  | "ZTF_FORBIDDEN"
  | "ZTF_INTERNAL"
  | "ZTF_SESSION_INVALID"
  | "ZTF_STEP_UP_REQUIRED"
  | "ZTF_CHALLENGE_INVALID"
  | "ZTF_MFA_INVALID"
  | "ZTF_CSRF_INVALID"
  | "ZTF_XSS_BLOCKED"
  | "ZTF_SECURITY_UNAVAILABLE";

export class ZtfError extends Error {
  readonly code: ZtfErrorCode;
  readonly status: number;
  readonly details?: unknown;

  constructor(code: ZtfErrorCode, message: string, status = 500, details?: unknown) {
    super(message);
    this.name = new.target.name;
    this.code = code;
    this.status = status;
    this.details = details;
  }
}

export class ZtfConfigError extends ZtfError {
  constructor(message: string) {
    super("ZTF_NOT_CONFIGURED", message, 500);
  }
}

export class ZtfValidationError extends ZtfError {
  constructor(message: string, details?: unknown) {
    super("ZTF_INVALID_REQUEST", message, 400, details);
  }
}

export class PolicyValidationError extends ZtfError {
  constructor(message: string, details?: unknown) {
    super("ZTF_INVALID_POLICY", message, 400, details);
  }
}

/** The decision service could not be reached, timed out, or returned 5xx. */
export class PdsUnavailableError extends ZtfError {
  constructor(message: string, details?: unknown) {
    super("ZTF_PDS_UNAVAILABLE", message, 503, details);
  }
}

/** The PDS rejected our service credentials. Treated as "no decision", never as ALLOW. */
export class PdsAuthError extends ZtfError {
  constructor(message: string) {
    super("ZTF_PDS_AUTH_FAILED", message, 503);
  }
}

/** The PDS answered, but not with a well-formed decision. */
export class PdsInvalidResponseError extends ZtfError {
  constructor(message: string) {
    super("ZTF_PDS_INVALID_RESPONSE", message, 503);
  }
}

export class AuditUnavailableError extends ZtfError {
  constructor(message: string) {
    super("ZTF_AUDIT_UNAVAILABLE", message, 503);
  }
}
