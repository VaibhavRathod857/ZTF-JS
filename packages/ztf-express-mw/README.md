# @ztfjs/express-mw

The ZTF-JS Policy Enforcement Point for Express 5.

## Install

```bash
npm install @ztfjs/express-mw express@^5
# Optional, only if using @ztfjs/express-mw/jwt:
npm install jsonwebtoken@^9
```

Requires Node.js `>=20.19`.

```ts
import { ztf, requireZtfAccess } from "@ztfjs/express-mw";
app.use(yourAuthMiddleware);                       // sets req.user from VERIFIED credentials
app.use(ztf({ policyServiceUrl: process.env.ZTF_PDS_URL, serviceApiKey: process.env.ZTF_SERVICE_KEY }));
app.get("/api/orders", requireZtfAccess({ resource: "orders", action: "read" }), handler);
```

Responses: `401` unauthenticated, `403` denied, `503` no decision obtainable (fail-closed), `500` misconfiguration (still blocked).
Optional subpaths: `@ztfjs/express-mw/jwt`, `@ztfjs/express-mw/security`, `@ztfjs/express-mw/adapters`.
See the repository README for details.
