# Policies

Policies are **data**, never code. The PDS never evaluates strings as JavaScript. The schema is validated on load, on every admin
write, and by `ztf policy validate`. Unknown fields are rejected so a typo (`role` instead of `roles`) fails loudly instead of silently
changing who has access.

## Schema

```jsonc
{
  "id": "orders-read",            // required, /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/, unique
  "name": "Authorized users can read orders",   // required
  "description": "optional text",
  "enabled": true,                // required; disabled policies are ignored
  "effect": "ALLOW",              // required: "ALLOW" | "DENY"
  "resource": "orders",           // required: a resource name, or "*" for all
  "actions": ["read"],            // required: non-empty; ["*"] = all actions
  "priority": 0,                  // optional integer (default 0); see resolution
  "conditions": {                 // optional; ALL present conditions must hold
    "roles": ["customer", "admin"],            // principal has at least one of these roles
    "attributes": { "dept": ["sales", "ops"], "suspended": true },   // principal attributes: scalar = equals, array = one-of
    "resourceAttributes": { "tier": "gold" },  // supplied by the app's resourceAttributes()
    "ownerOnly": true,                         // resourceAttributes.ownerId must equal principal.id
    "maxRiskLevel": "medium",                  // applies only while assessed risk <= this
    "minRiskLevel": "high"                     // applies only once assessed risk >= this
  }
}
```
`minRiskLevel` may not exceed `maxRiskLevel`.

### How attribute conditions compare values
- **ALLOW policies are strict**: type and value must be identical (`true` does not match `"true"`), so a mistyped value fails to *grant* access.
- **DENY policies are lenient**: values are compared by canonical text (case- and whitespace-insensitive), so `suspended: true` also matches `"true"`/`"TRUE"` and `tier: 2` matches `"2"`. A restriction is not silently disabled because your identity layer emitted a different type. `1` does **not** match `true`.
- **A missing attribute never matches**, for either effect. A DENY rule on `suspended` cannot fire for a principal whose identity layer omits `suspended` entirely. Make sure the attribute is always populated (or deny by role/other means) for anyone who must be restricted.
- `ownerOnly` compares `String(resourceAttributes.ownerId)` to `principal.id`, so numeric ID `7` matches principal `"7"`; both values come from your own code.
Policy files are `{ "policies": [ … ] }` (a bare array is also accepted).

## Resolution (how multiple policies interact)

For a request `(principal, resource, action)` with an assessed risk level:

1. Collect **applicable** policies: enabled, resource and action match, and every condition holds.
2. If **any** applicable policy is `DENY` → **DENY**. Explicit DENY overrides ALLOW **regardless of priority**.
3. Else if any applicable policy is `ALLOW` → **ALLOW**.
4. Else → **DENY** (`DENY_NO_MATCHING_POLICY`, default deny).

`priority` (higher first, then `id`) only chooses which policy is reported as the deciding `policyId` among equals; it cannot let an
ALLOW beat a DENY. `matchedPolicyIds` in the response/audit lists every applicable policy.

Reason codes: `ALLOW_POLICY_MATCH`, `DENY_POLICY_MATCH`, `DENY_NO_MATCHING_POLICY`.

## Lifecycle and caching

- Create/update/enable/disable/delete happen through the admin API (`admin` role), the dashboard, or by editing the file and restarting.
- Each change is applied atomically (rolled back if the file cannot be written), written to the policy file with an atomic rename, and recorded as a `policy_change` audit event.
- Changing the policy set changes `policyVersion`, which is part of every cache key, so **cached decisions from before the change are never reused**.
- Invalid policies are rejected with HTTP 400 and per-field errors; an invalid policy **file** makes the service refuse to start.

## Examples

See `examples/express-demo/policies/policies.json` (also what `ztf init` generates):

| Persona | Policy |
|---|---|
| Customer | read `orders` where `ownerOnly` (own orders only) |
| Employee | read all `orders` |
| Manager | read/update `orders`, read `invoices` |
| Administrator | `*` / `*`, priority 100 |
| Suspended account | DENY `*` / `*` when attribute `suspended: true` (priority 1000; beats the admin ALLOW) |
| High risk | DENY `*` / `*` when `minRiskLevel: "high"` |

## Writing safe policies
- Resource attributes must come from your own data (`resourceAttributes(req)`), not from the request.
- Prefer a narrow ALLOW plus targeted DENYs over broad wildcards. `resource: "*"` with `actions: ["*"]` is powerful; reserve it for administrators.
- Remember the engine only knows what the PEP tells it. Authorization for routes you did not guard does not exist.
