# ZTF-JS — Zero Trust Framework for JavaScript Applications

**ZTF-JS** is a modular Zero Trust security framework designed to bring centralized, policy-based access control and request verification to JavaScript full-stack applications.

It follows the principle of **Never Trust, Always Verify**, helping developers secure existing applications without rebuilding their authentication systems or changing their entire backend architecture.

ZTF-JS integrates with existing Express.js applications and provides centralized policy evaluation through a Policy Decision Service (PDS).

---

## 🚀 Key Features

- **Policy-Based Access Control (PBAC):** Control access to application resources using configurable security policies.
- **Centralized Policy Decision Service:** Evaluate authorization requests through a dedicated service.
- **Express.js Middleware:** Integrate Zero Trust authorization into existing Express routes.
- **Risk-Based Access Evaluation:** Consider request and user context during access decisions.
- **Default Deny:** Deny access when no applicable policy grants permission.
- **Fail-Closed Security:** Block protected requests when a trustworthy authorization decision cannot be obtained.
- **Audit Logging:** Record access decisions and security-related events.
- **Redis Caching:** Improve policy decision performance with optional Redis caching.
- **MongoDB Integration:** Store audit records when configured.
- **CLI Support:** Initialize, validate, diagnose, and manage ZTF configurations.
- **Additional Security Features:** Device trust, TOTP MFA, session revocation, CSRF protection, and brute-force protection.

---

## 🏗️ Architecture

ZTF-JS uses a centralized authorization architecture.

```text
        Client Request
              |
              v
     Existing Authentication
              |
              v
      Express Middleware
        (PEP)
              |
              v
     Policy Decision Service
        (PDP)
              |
       +------+------+
       |             |
       v             v
  Risk Assessment  Policy Engine
       |             |
       +------+------+
              |
              v
       Access Decision
         ALLOW / DENY
              |
              v
      Express Route Guard
         /          \
      ALLOW         DENY
        |             |
        v             v
   Route Handler   Block Request
```

### How It Works

1. A client sends a request to the application.
2. The existing authentication system verifies the user.
3. ZTF-JS middleware obtains the authenticated user's identity.
4. The middleware sends an authorization request to the Policy Decision Service.
5. The PDS evaluates configured policies and request context.
6. The PDS returns an `ALLOW` or `DENY` decision.
7. The Express middleware enforces the decision and allows or blocks access.

---

## 📦 Project Packages

ZTF-JS is organized as a modular npm-workspaces monorepo.

| Package | Responsibility |
|---|---|
| `@ztfjs/sdk` | Shared types, policy validation, errors, and utilities |
| `@ztfjs/express-mw` | Express middleware and route authorization |
| `@ztfjs/policy-service` | Policy evaluation, risk assessment, and audit logging |
| `@ztfjs/core` | Unified framework interface |
| `@ztfjs/cli` | Project initialization and security management |

**Additional component:** `ztf-dashboard` provides a React and Vite administration interface. It is a private workspace, not a published npm package.

---

## 🛠️ Technology Stack

- Node.js
- JavaScript / TypeScript declarations
- Express.js
- MongoDB
- Redis
- JWT
- React.js
- Vite
- npm Workspaces

---

# ⚡ Getting Started

## 1. Requirements

Before integrating ZTF-JS, make sure you have:

- Node.js 20.19 or later
- npm
- An existing Node.js and Express.js application
- Express 5 for the documented integration
- MongoDB and Redis when their optional capabilities are required

## 2. Install ZTF-JS

Inside your existing application's backend directory, install the required packages:

```bash
npm install @ztfjs/sdk @ztfjs/express-mw @ztfjs/policy-service @ztfjs/cli
```

Install the documented peer dependencies:

```bash
npm install express@^5 jsonwebtoken@^9
```

You can also install `@ztfjs/core` if you want to use the unified framework interface.

## 3. Initialize ZTF-JS

Run the following command inside your backend directory:

```bash
npx ztf init
```

This creates the initial configuration files:

```text
server/
├── ztf.config.json
├── policies/
│   └── policies.json
└── .env.example
```

The initializer does not overwrite existing files unless `--force` is provided.

## 4. Configure Environment Variables

Configure the Policy Decision Service and application credentials.

Example:

```env
ZTF_PDS_URL=http://localhost:4000
ZTF_SERVICE_KEY=your_strong_service_key

ZTF_SERVICE_KEYS=your_strong_service_key
ZTF_ADMIN_KEYS=ops:admin:your_strong_admin_key

ZTF_POLICY_FILE=policies/policies.json
ZTF_PDS_PORT=4000

REDIS_URL=redis://localhost:6379
MONGODB_URI=mongodb://localhost:27017/ztf_audit
```

Use strong, unique secrets in your actual environment. Never commit real credentials to GitHub.

## 5. Start the Policy Decision Service

Start the PDS using the environment variables configured for your application.

For example:

```bash
npx ztf-pds
```

The Policy Decision Service evaluates authorization requests and returns access decisions to the Express middleware.

---

# 🔐 Integrating ZTF-JS into an Existing Express Application

One of the main goals of ZTF-JS is to integrate Zero Trust authorization into an existing application without replacing its authentication system.

### Step 1: Import ZTF-JS Middleware

In your Express backend:

```javascript
import express from "express";

import {
  ztf,
  requireZtfAccess
} from "@ztfjs/express-mw";
```

### Step 2: Keep Your Existing Authentication

ZTF-JS works with your existing authentication mechanism.

For example, if your application already uses JWT authentication, continue verifying the JWT and attaching the authenticated user to `req.user`.

```javascript
app.use(yourAuthenticationMiddleware);
```

The authentication middleware must establish a trusted user identity before ZTF authorization runs.

### Step 3: Initialize ZTF Middleware

Add ZTF middleware after authentication:

```javascript
app.use(
  ztf({
    policyServiceUrl: process.env.ZTF_PDS_URL,
    serviceApiKey: process.env.ZTF_SERVICE_KEY
  })
);
```

### Step 4: Protect Your Application Routes

Use `requireZtfAccess()` to protect the routes that require authorization.

Example:

```javascript
app.get(
  "/api/profile",
  requireZtfAccess({
    resource: "profile",
    action: "read"
  }),
  (req, res) => {
    res.json({
      message: "Profile accessed successfully"
    });
  }
);
```

Another example:

```javascript
app.post(
  "/api/orders",
  requireZtfAccess({
    resource: "orders",
    action: "create"
  }),
  (req, res) => {
    res.json({
      message: "Order created successfully"
    });
  }
);
```

**Important:** `ztf()` initializes the request context and middleware. Actual route authorization is enforced by `requireZtfAccess()`.

Keep public routes such as registration and login outside protected authorization guards.

---

## 📋 Policy Configuration

ZTF-JS uses JSON policy documents to define which users can access specific resources and perform specific actions.

Example policy:

```json
{
  "id": "orders-read",
  "name": "Allow customers and admins to read orders",
  "enabled": true,
  "effect": "ALLOW",
  "resource": "orders",
  "actions": ["read"],
  "conditions": {
    "roles": ["customer", "admin"]
  }
}
```

### Understanding the Policy

| Property | Description |
|---|---|
| `id` | Unique policy identifier |
| `name` | Policy description |
| `enabled` | Enables or disables the policy |
| `effect` | ALLOW or DENY |
| `resource` | Application resource |
| `actions` | Permitted actions |
| `conditions` | Conditions required for access |

### Authorization Rules

- **Default Deny:** Access is denied if no applicable policy grants permission.
- **Deny Overrides:** An explicit DENY takes precedence over an ALLOW.
- **Fail Closed:** Protected requests are blocked if a trustworthy decision cannot be obtained.
- **Validated Decisions:** Only a valid ALLOW decision with a matching request ID can pass the authorization guard.

---

## 🔍 Verify Your Integration

After configuring the middleware and policies, run:

```bash
npx ztf status
npx ztf doctor
npx ztf policy validate
```

You can also inspect audit information:

```bash
npx ztf audit
```

Test your protected endpoints with authorized and unauthorized users to verify that the policies are being enforced correctly.

---

## 🧩 Identity Adapters

ZTF-JS provides adapters for different authentication and identity sources:

- `fromExpressUser()`
- `fromExpressSession()`
- `fromOidcClaims()`

These adapters help map an application's existing identity information into the format expected by ZTF-JS.

OIDC claims must be verified upstream before using `fromOidcClaims()`.

---

## 🔒 Additional Security Capabilities

Beyond basic policy-based authorization, the project includes additional security functionality:

| Feature | Purpose |
|---|---|
| Risk Assessment | Evaluate request risk |
| Device Trust | Manage device approval and trust |
| TOTP MFA | Additional verification for sensitive actions |
| Session Revocation | Revoke active sessions |
| Token Revocation | Invalidate tokens |
| CSRF Protection | Protect against cross-site request forgery |
| Brute-Force Protection | Detect repeated login failures |
| Audit Logging | Maintain security event records |
| Step-Up Authentication | Require additional verification for sensitive operations |

Some features require additional configuration and application-level integration. Refer to the relevant documentation before enabling them.

---

## 🖥️ Example Integrations

The repository includes example applications demonstrating different integration approaches:

- `examples/express-demo` — Basic Express and JWT integration.
- `examples/campus-erp` — Custom user identity, RBAC, ownership checks, and step-up verification.
- `examples/ecommerce` — Session-based authentication and risk configuration.
- `examples/saas-fintech` — OIDC identity integration and sensitive operations.
- `integrations/hostel-management` — Integration with an existing Hostel Management application.

These examples demonstrate how ZTF-JS can be added while keeping application-owned authentication and business logic.

---

## 📚 Documentation

For detailed technical information, refer to:

| Document | Description |
|---|---|
| [Universal Integration](docs/UNIVERSAL_INTEGRATION.md) | Installation and integration guide |
| [Architecture](docs/ARCHITECTURE.md) | System architecture and request flow |
| [Policies](docs/POLICIES.md) | Policy schema and evaluation |
| [Security](docs/SECURITY.md) | Security model and limitations |
| [Security Features](docs/SECURITY_FEATURES.md) | Additional security functionality |
| [Risk and Adapters](docs/RISK_AND_ADAPTERS.md) | Risk configuration and identity adapters |
| [Brute Force Protection](docs/BRUTE_FORCE.md) | Login protection |
| [Step-Up Authentication](docs/STEP_UP.md) | Additional verification |
| [Testing](docs/TESTING.md) | Testing instructions |
| [Deployment](docs/DEPLOYMENT.md) | Deployment guidance |

---

## 🧪 Testing

Run the project's tests from the monorepo root:

```bash
npm test
npm run test:consumer
```

Run the end-to-end demonstration:

```bash
bash scripts/demo.sh
```

---

## 🚧 Project Status

ZTF-JS is an actively developed final-year engineering project focused on making Zero Trust authorization easier to integrate into JavaScript applications.

The framework is intended to provide reusable security components while allowing developers to retain their existing application authentication and business logic.

Production use requires appropriate configuration, infrastructure security, testing, and an independent security review.

---

## 👨‍💻 Project Information

**Project Name:** ZTF-JS  
**Full Name:** Zero Trust Framework for JavaScript Full-Stack Applications  
**Project Type:** Final Year Engineering Project  
**Category:** Cybersecurity / Application Security  
**Backend:** Node.js and Express.js  
**Architecture:** Modular npm-workspaces monorepo

---

## 📄 License

See the [LICENSE](LICENSE) file for licensing information.

---

**ZTF-JS — Bringing Zero Trust Security to JavaScript Applications.**
