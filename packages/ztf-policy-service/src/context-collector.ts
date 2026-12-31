import type { AttrPrimitive, DecisionRequest, Principal, VerificationEvidence } from "@ztfjs/sdk";
import { ZtfValidationError } from "@ztfjs/sdk";

/**
 * Normalized decision context.
 *
 *  - `trusted`   : asserted by the PEP, which authenticates to the PDS with a service key.
 *                  Principal/roles/attributes come from the application's own auth layer.
 *  - `signals`   : PEP-observed operational signals; used only by the RiskAssessor.
 *  - `untrusted` : client-derived metadata. Recorded for forensics, never used for decisions.
 */
export interface DecisionContext {
  trusted: {
    requestId: string;
    principal: Principal;
    resource: string;
    action: string;
    resourceAttributes: Record<string, AttrPrimitive>;
  };
  signals: { sourceIp?: string; failedAuthAttempts?: number };
  untrusted: { userAgent?: string; clientMetadata: Record<string, string> };
  receivedAt: number;
  /** Present only when the PEP asked for continuous verification. Holds a secret: never log or cache. */
  verification?: VerificationEvidence;
}

const NAME_RE = /^[A-Za-z0-9:_./*-]{1,100}$/;
const REQUEST_ID_RE = /^[A-Za-z0-9._-]{8,128}$/;
const ATTR_KEY_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/;

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function cleanString(v: unknown, field: string, max: number): string {
  if (typeof v !== "string" || v.length === 0 || v.length > max || CONTROL_RE.test(v)) {
    throw new ZtfValidationError(`${field} must be a non-empty string up to ${max} characters without control characters`);
  }
  return v;
}

/** Strict: a malformed verification block is rejected, never silently dropped. */
function cleanVerification(v: unknown): VerificationEvidence {
  if (!isObj(v) || typeof v.requireSession !== "boolean" || !["off", "monitor", "step-up", "require"].includes(v.deviceMode as string)) {
    throw new ZtfValidationError("verification is malformed");
  }
  const out: VerificationEvidence = {
    requireSession: v.requireSession,
    deviceMode: v.deviceMode as VerificationEvidence["deviceMode"],
    stepUp: v.stepUp === true,
    ...(v.requireStepUpGrant === true ? { requireStepUpGrant: true } : {})
  };
  for (const k of ["sessionId", "tokenId", "deviceCredential", "stepUpGrant"] as const) {
    if (v[k] !== undefined) out[k] = cleanString(v[k], `verification.${k}`, 256);
  }
  if (typeof v.tokenIssuedAt === "number" && Number.isFinite(v.tokenIssuedAt)) out.tokenIssuedAt = v.tokenIssuedAt;
  return out;
}

function cleanAttrs(v: unknown, field: string): Record<string, AttrPrimitive> {
  if (v === undefined) return {};
  if (!isObj(v)) throw new ZtfValidationError(`${field} must be an object`);
  const keys = Object.keys(v);
  if (keys.length > 50) throw new ZtfValidationError(`${field} has too many keys`);
  const out: Record<string, AttrPrimitive> = Object.create(null);
  for (const k of keys) {
    if (!ATTR_KEY_RE.test(k) || k === "__proto__") throw new ZtfValidationError(`${field}.${k} is not a valid attribute name`);
    const val = v[k];
    if (typeof val === "string" && val.length <= 256) out[k] = val;
    else if (typeof val === "boolean") out[k] = val;
    else if (typeof val === "number" && Number.isFinite(val)) out[k] = val;
    else throw new ZtfValidationError(`${field}.${k} must be a short string, number or boolean`);
  }
  return { ...out };
}

export class ContextCollector {
  /**
   * Validates and normalizes a raw request body. Unknown fields are dropped, never
   * forwarded. Only what the engine needs is retained (no device fingerprints, no
   * precise location, no request bodies).
   */
  collect(raw: unknown, now: number = Date.now()): DecisionContext {
    if (!isObj(raw)) throw new ZtfValidationError("Request body must be a JSON object");

    const requestId = raw.requestId;
    if (typeof requestId !== "string" || !REQUEST_ID_RE.test(requestId)) {
      throw new ZtfValidationError("requestId is missing or malformed");
    }
    const resource = raw.resource;
    if (typeof resource !== "string" || !NAME_RE.test(resource) || resource === "*") {
      throw new ZtfValidationError("resource is missing or malformed");
    }
    const action = raw.action;
    if (typeof action !== "string" || !NAME_RE.test(action) || action === "*") {
      throw new ZtfValidationError("action is missing or malformed");
    }

    const p = raw.principal;
    if (!isObj(p)) throw new ZtfValidationError("principal is required");
    const id = cleanString(p.id, "principal.id", 256);
    if (!Array.isArray(p.roles) || p.roles.length > 100) {
      throw new ZtfValidationError("principal.roles must be an array (max 100)");
    }
    const roles = [...new Set(p.roles.map((r, i) => cleanString(r, `principal.roles[${i}]`, 128)))];
    const principal: Principal = { id, roles, attributes: cleanAttrs(p.attributes, "principal.attributes") };

    const resourceAttributes = cleanAttrs(raw.resourceAttributes, "resourceAttributes");

    const signalsIn = isObj(raw.signals) ? raw.signals : {};
    const signals: DecisionContext["signals"] = {};
    if (typeof signalsIn.sourceIp === "string" && signalsIn.sourceIp.length <= 64 && !CONTROL_RE.test(signalsIn.sourceIp)) {
      signals.sourceIp = signalsIn.sourceIp;
    }
    if (
      typeof signalsIn.failedAuthAttempts === "number" &&
      Number.isInteger(signalsIn.failedAuthAttempts) &&
      signalsIn.failedAuthAttempts >= 0 && signalsIn.failedAuthAttempts <= 10_000
    ) {
      signals.failedAuthAttempts = signalsIn.failedAuthAttempts;
    }

    const untrusted: DecisionContext["untrusted"] = { clientMetadata: {} };
    if (typeof signalsIn.userAgent === "string") untrusted.userAgent = signalsIn.userAgent.slice(0, 200).replace(CONTROL_RE, "");
    if (isObj(raw.clientMetadata)) {
      for (const [k, v] of Object.entries(raw.clientMetadata).slice(0, 10)) {
        if (ATTR_KEY_RE.test(k) && typeof v === "string") untrusted.clientMetadata[k] = v.slice(0, 200).replace(CONTROL_RE, "");
      }
    }

    return {
      trusted: { requestId, principal, resource, action, resourceAttributes },
      signals,
      untrusted,
      receivedAt: now,
      ...(raw.verification !== undefined ? { verification: cleanVerification(raw.verification) } : {})
    };
  }
}

export type { DecisionRequest };
