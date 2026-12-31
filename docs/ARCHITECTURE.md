# Architecture

## 1. Framework integration architecture

Who installs what. Solid boxes are ZTF-JS packages; dashed boxes are infrastructure you operate or integrations you provide.

```mermaid
flowchart LR
  subgraph APP["Your application (any Express 5 app)"]
    AUTH["Your authentication middleware<br/>(session / JWT / IdP). Sets req.user"]
    MW["@ztfjs/express-mw<br/>ztf() + requireZtfAccess()  = PEP"]
    CTRL["Your controllers"]
    AUTH --> MW --> CTRL
  end
  SDK["@ztfjs/sdk<br/>types, policy validation,<br/>PdsClient"]
  MW -. uses .-> SDK

  subgraph PDS["@ztfjs/policy-service (PDS)"]
    API["/v1/decide  /v1/events<br/>(service key)"]
    CC["ContextCollector"]
    RA["RiskAssessor<br/>(in-memory windows)"]
    PE["PolicyEngine"]
    PS[("Policy store<br/>JSON file")]
    DC["DecisionCache"]
    AL["AuditLogger"]
    ADM["/admin/*<br/>(admin / auditor keys)"]
    API --> CC --> RA --> DC
    DC -- miss --> PE
    PE --- PS
    API --> AL
    ADM --- PS
    ADM --- AL
  end
  MW -- "HTTPS + service key" --> API

  REDIS[("Redis<br/>optional")]:::infra
  MONGO[("MongoDB<br/>audit events")]:::infra
  DC --- REDIS
  AL --- MONGO

  CLI["@ztfjs/cli"] -- "admin key" --> ADM
  DASH["ztf-dashboard<br/>(React, via same-origin /pds proxy)"] -- "admin key" --> ADM
  classDef infra stroke-dasharray: 5 5;
```

Trust boundaries: (1) client → your app: **untrusted**; (2) your app → PDS: the app is trusted to assert the authenticated principal, authenticated by a service key; (3) admin tools → PDS: admin/auditor keys; (4) PDS → Redis/MongoDB: internal network only.

## 2. Runtime request lifecycle (matches the code)

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant A as Your auth middleware
  participant P as @ztfjs/express-mw (PEP)
  participant D as PDS /v1/decide
  participant K as Redis cache
  participant M as MongoDB audit
  participant H as Controller

  C->>A: request (+ credentials)
  A->>A: verify credentials, set req.user (or leave unset)
  A->>P: ztf(): validate/assign X-Request-Id, create req.ztf
  P->>P: requireZtfAccess(): normalize principal (invalid/missing → 401)
  P->>P: resourceAttributes(req) from YOUR data
  P->>D: POST {requestId, principal, resource, action, resourceAttributes, signals} + service key
  D->>D: authenticate service key (failure limiter)
  D->>D: ContextCollector.collect → validate/normalize (bad input → 400)
  D->>D: RiskAssessor.assess → score, level, reasons
  D->>K: GET key = H(policyVersion, principal, roles, attrs, resource, action, resourceAttrs, riskLevel)
  alt cache hit (same policyVersion)
    K-->>D: cached decision
  else miss, or Redis down (treated as miss)
    D->>D: PolicyEngine.evaluate (DENY overrides ALLOW, default DENY)
    D->>K: SET with TTL (errors ignored)
  end
  D->>D: RiskAssessor.recordOutcome (denials feed later risk)
  D->>M: AuditLogger.record (required mode: failure → 503, no decision)
  D-->>P: {decision, reasonCode, policyId, risk, policyVersion, cached, requestId}
  P->>P: validate response shape and requestId match
  alt explicit ALLOW
    P->>H: next(), req.ztf.decision set
    H-->>C: 200 ...
  else DENY
    P-->>C: 403 ZTF_ACCESS_DENIED
  else PDS unreachable / timeout / 4xx-5xx / malformed / wrong key
    P-->>C: 503 ZTF_DECISION_UNAVAILABLE (never ALLOW)
  end
```

Notes that match the implementation:
- Risk is assessed **before** the cache lookup and its level is part of the cache key, so risk-conditioned policies are always evaluated against current risk.
- The cache key contains the policy-set content hash. Any create/update/enable/disable/delete changes it, so old entries become unreachable immediately; a hit is additionally rejected if its stored `policyVersion` differs.
- There is no cache in the PEP. All caching is in the PDS.
- Cache hits are still audited (`cached: true`) and still update the risk counters.

## Continuous verification
See the diagram and request order in [SECURITY_FEATURES.md](SECURITY_FEATURES.md).
