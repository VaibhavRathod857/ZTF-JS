# @ztfjs/policy-service

The ZTF-JS Policy Decision Service (PDS): ContextCollector, RiskAssessor, PolicyEngine, Redis DecisionCache,
MongoDB AuditLogger and the admin API.

## Install

```bash
npm install @ztfjs/policy-service
```

Requires Node.js `>=20.19`. Run it with the `ztf-pds` binary (configuration is by environment
variables, documented in the repository README) or embed it with `createPdsApp()`.
