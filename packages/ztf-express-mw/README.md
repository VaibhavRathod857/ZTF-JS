# ztf-express-mw

The ZTF-JS Policy Enforcement Point for Express 5.

```ts
import { ztf, requireZtfAccess } from "ztf-express-mw";
app.use(yourAuthMiddleware);                       // sets req.user from VERIFIED credentials
app.use(ztf({ policyServiceUrl: process.env.ZTF_PDS_URL, serviceApiKey: process.env.ZTF_SERVICE_KEY }));
app.get("/api/orders", requireZtfAccess({ resource: "orders", action: "read" }), handler);
```

Responses: `401` unauthenticated, `403` denied, `503` no decision obtainable (fail-closed), `500` misconfiguration (still blocked).
Optional `ztf-express-mw/jwt` provides `jwtAuth()` (requires the optional peer `jsonwebtoken`).
See the repository README for details.
