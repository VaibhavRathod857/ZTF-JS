# @ztfjs/sdk

Shared building blocks for ZTF-JS: policy and decision types, strict policy validation, typed errors,
request-ID helpers, and PDS clients.

## Install

```bash
npm install @ztfjs/sdk
```

Requires Node.js `>=20.19`.

- `@ztfjs/sdk` - **browser-safe** (types, `validatePolicy`, `parsePolicyDocument`, errors, ID helpers).
- `@ztfjs/sdk/server` - Node-only (`PdsClient`, `PdsAdminClient`, `probeReadiness`, `readPolicyFile`).

See the repository README for the full framework documentation.
