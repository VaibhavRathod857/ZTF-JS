import type { Policy } from "@ztfjs/sdk";

/** Example policies for the four common personas. Resource "orders" is just an example name. */
export const SAMPLE_POLICIES: Policy[] = [
  {
    id: "customer-read-own-orders", name: "Customers can read their own orders", enabled: true, effect: "ALLOW",
    resource: "orders", actions: ["read"], conditions: { roles: ["customer"], ownerOnly: true }
  },
  {
    id: "employee-read-orders", name: "Employees can read all orders", enabled: true, effect: "ALLOW",
    resource: "orders", actions: ["read"], conditions: { roles: ["employee"] }
  },
  {
    id: "manager-manage-orders", name: "Managers can read and update orders", enabled: true, effect: "ALLOW",
    resource: "orders", actions: ["read", "update"], conditions: { roles: ["manager"] }
  },
  {
    id: "admin-full-access", name: "Administrators can do anything (unless denied)", enabled: true, effect: "ALLOW",
    resource: "*", actions: ["*"], priority: 100, conditions: { roles: ["admin"] }
  },
  {
    id: "deny-suspended-accounts", name: "Suspended accounts are always denied", enabled: true, effect: "DENY",
    resource: "*", actions: ["*"], priority: 1000, conditions: { attributes: { suspended: true } }
  },
  {
    id: "deny-high-risk", name: "Deny everything while assessed risk is high", enabled: true, effect: "DENY",
    resource: "*", actions: ["*"], priority: 900, conditions: { minRiskLevel: "high" }
  }
];

export const DEFAULT_CONFIG = {
  policyServiceUrl: "http://localhost:4000",
  policyFile: "policies/policies.json"
};

export const ENV_EXAMPLE = `# Copy to .env and replace every value. Never commit .env.
# --- used by your application (the PEP) ---
ZTF_PDS_URL=http://localhost:4000
ZTF_SERVICE_KEY=change-me-service-key-min-16-chars
# --- used by the ZTF CLI / dashboard (admin API) ---
ZTF_ADMIN_KEY=change-me-admin-key-min-16-chars
# --- used by the policy service itself ---
ZTF_SERVICE_KEYS=change-me-service-key-min-16-chars
ZTF_ADMIN_KEYS=ops:admin:change-me-admin-key-min-16-chars
ZTF_POLICY_FILE=policies/policies.json
MONGODB_URI=mongodb://localhost:27017/ztf
REDIS_URL=redis://localhost:6379
ZTF_AUDIT_MODE=best-effort
# --- continuous verification (policy service) ---
# Encrypts MFA secrets at rest; generate with: openssl rand -hex 32
ZTF_MFA_KEY=change-me-mfa-key-min-32-chars-xxxxxxx
ZTF_SESSION_IDLE=1800
ZTF_SESSION_ABSOLUTE=28800
ZTF_SESSION_MAX=5
`;
