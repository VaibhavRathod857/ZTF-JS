/**
 * Policy schema validation. Pure data validation: policies are JSON and are
 * never evaluated as code. Unknown keys are rejected so a typo such as `role`
 * instead of `roles` fails loudly instead of silently widening or narrowing access.
 */
import type { AttrValue, Policy, PolicyConditions, RiskLevel } from "./types.js";
import { RISK_LEVELS } from "./types.js";

export interface ValidationResult<T> {
  valid: boolean;
  errors: string[];
  value?: T;
}

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const NAME_RE = /^[A-Za-z0-9:_./*-]{1,100}$/; // resources, actions and roles
const ATTR_KEY_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;

const POLICY_KEYS = new Set([
  "id", "name", "description", "enabled", "effect", "resource", "actions", "priority", "requireStepUp", "conditions"
]);
const CONDITION_KEYS = new Set([
  "roles", "attributes", "resourceAttributes", "ownerOnly", "maxRiskLevel", "minRiskLevel"
]);

export const MAX_POLICIES = 5000;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isPrimitive(v: unknown): v is string | number | boolean {
  return (
    typeof v === "string" ||
    typeof v === "boolean" ||
    (typeof v === "number" && Number.isFinite(v))
  );
}

function validateAttrMap(map: unknown, path: string, errors: string[]): Record<string, AttrValue> | undefined {
  if (!isPlainObject(map)) {
    errors.push(`${path} must be an object`);
    return undefined;
  }
  const out: Record<string, AttrValue> = {};
  const keys = Object.keys(map);
  if (keys.length > 50) errors.push(`${path} has too many keys (max 50)`);
  for (const key of keys) {
    if (!ATTR_KEY_RE.test(key) || key === "__proto__") {
      errors.push(`${path}.${key}: invalid attribute name`);
      continue;
    }
    const v = map[key];
    if (isPrimitive(v)) {
      out[key] = v;
    } else if (Array.isArray(v) && v.length > 0 && v.length <= 100 && v.every(isPrimitive)) {
      out[key] = [...v] as AttrValue;
    } else {
      errors.push(`${path}.${key}: must be a string/number/boolean or a non-empty array of them`);
    }
  }
  return out;
}

function validateConditions(input: unknown, errors: string[]): PolicyConditions | undefined {
  if (!isPlainObject(input)) {
    errors.push("conditions must be an object");
    return undefined;
  }
  for (const key of Object.keys(input)) {
    if (!CONDITION_KEYS.has(key)) errors.push(`conditions.${key}: unknown condition`);
  }
  const out: PolicyConditions = {};

  if ("roles" in input) {
    const roles = input.roles;
    if (
      !Array.isArray(roles) || roles.length === 0 || roles.length > 100 ||
      !roles.every((r) => typeof r === "string" && NAME_RE.test(r))
    ) {
      errors.push("conditions.roles must be a non-empty array of role names");
    } else {
      out.roles = [...(roles as string[])];
    }
  }
  if ("attributes" in input) {
    const a = validateAttrMap(input.attributes, "conditions.attributes", errors);
    if (a) out.attributes = a;
  }
  if ("resourceAttributes" in input) {
    const a = validateAttrMap(input.resourceAttributes, "conditions.resourceAttributes", errors);
    if (a) out.resourceAttributes = a;
  }
  if ("ownerOnly" in input) {
    if (typeof input.ownerOnly !== "boolean") errors.push("conditions.ownerOnly must be a boolean");
    else out.ownerOnly = input.ownerOnly;
  }
  for (const key of ["maxRiskLevel", "minRiskLevel"] as const) {
    if (key in input) {
      const v = input[key];
      if (typeof v !== "string" || !RISK_LEVELS.includes(v as RiskLevel)) {
        errors.push(`conditions.${key} must be one of ${RISK_LEVELS.join(", ")}`);
      } else {
        out[key] = v as RiskLevel;
      }
    }
  }
  if (
    out.maxRiskLevel && out.minRiskLevel &&
    RISK_LEVELS.indexOf(out.minRiskLevel) > RISK_LEVELS.indexOf(out.maxRiskLevel)
  ) {
    errors.push("conditions.minRiskLevel must not be higher than conditions.maxRiskLevel");
  }
  return out;
}

/** Validate a single policy object. Returns a normalized copy on success. */
export function validatePolicy(input: unknown): ValidationResult<Policy> {
  const errors: string[] = [];
  if (!isPlainObject(input)) {
    return { valid: false, errors: ["policy must be a JSON object"] };
  }
  for (const key of Object.keys(input)) {
    if (!POLICY_KEYS.has(key)) errors.push(`${key}: unknown field`);
  }

  const { id, name, description, enabled, effect, resource, actions, priority, requireStepUp, conditions } = input;

  if (typeof id !== "string" || !ID_RE.test(id)) {
    errors.push("id must match /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/");
  }
  if (typeof name !== "string" || name.trim().length === 0 || name.length > 200) {
    errors.push("name must be a non-empty string (max 200 chars)");
  }
  if (description !== undefined && (typeof description !== "string" || description.length > 1000)) {
    errors.push("description must be a string (max 1000 chars)");
  }
  if (typeof enabled !== "boolean") errors.push("enabled must be a boolean");
  if (effect !== "ALLOW" && effect !== "DENY") errors.push('effect must be "ALLOW" or "DENY"');
  if (typeof resource !== "string" || !NAME_RE.test(resource)) {
    errors.push("resource must be a resource name or \"*\"");
  }
  if (
    !Array.isArray(actions) || actions.length === 0 || actions.length > 100 ||
    !actions.every((a) => typeof a === "string" && NAME_RE.test(a))
  ) {
    errors.push("actions must be a non-empty array of action names (or [\"*\"])");
  }
  if (priority !== undefined && (typeof priority !== "number" || !Number.isInteger(priority) || Math.abs(priority) > 1_000_000)) {
    errors.push("priority must be an integer");
  }
  if ("requireStepUp" in input) {
    if (typeof requireStepUp !== "boolean") {
      errors.push("requireStepUp must be a boolean");
    } else if (effect === "DENY") {
      errors.push("requireStepUp is only permitted on ALLOW policies");
    }
  }
  const cond = conditions === undefined ? undefined : validateConditions(conditions, errors);

  if (errors.length > 0) return { valid: false, errors };

  const value: Policy = {
    id: id as string,
    name: (name as string).trim(),
    enabled: enabled as boolean,
    effect: effect as Policy["effect"],
    resource: resource as string,
    actions: [...(actions as string[])]
  };
  if (description !== undefined) value.description = description as string;
  if (priority !== undefined) value.priority = priority as number;
  if (requireStepUp !== undefined) value.requireStepUp = requireStepUp as boolean;
  if (cond !== undefined) value.conditions = cond;
  return { valid: true, errors: [], value };
}

/** Validate a list of policies, including duplicate-ID detection. */
export function validatePolicies(input: unknown): ValidationResult<Policy[]> {
  if (!Array.isArray(input)) return { valid: false, errors: ["policies must be an array"] };
  if (input.length > MAX_POLICIES) return { valid: false, errors: [`too many policies (max ${MAX_POLICIES})`] };
  const errors: string[] = [];
  const seen = new Set<string>();
  const out: Policy[] = [];
  input.forEach((p, i) => {
    const r = validatePolicy(p);
    if (!r.valid || !r.value) {
      const label = isPlainObject(p) && typeof p.id === "string" ? p.id : `#${i}`;
      for (const e of r.errors) errors.push(`policy ${label}: ${e}`);
      return;
    }
    if (seen.has(r.value.id)) errors.push(`policy ${r.value.id}: duplicate id`);
    seen.add(r.value.id);
    out.push(r.value);
  });
  return errors.length ? { valid: false, errors } : { valid: true, errors: [], value: out };
}

/** Accepts either `[...]` or `{ "policies": [...] }` (the file format used by ZTF-JS). */
export function parsePolicyDocument(json: unknown): ValidationResult<Policy[]> {
  const list = Array.isArray(json) ? json : isPlainObject(json) ? json.policies : undefined;
  if (list === undefined) {
    return { valid: false, errors: ['expected a JSON array or an object with a "policies" array'] };
  }
  return validatePolicies(list);
}
