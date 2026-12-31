# Campus ERP Example

Demonstrates protecting an existing Express app with a custom host user schema (`empId`, `roleTags`, `dept`, `suspended`) using:

- `fromExpressUser()` identity adapter (`@ztfjs/express-mw/adapters`)
- Declarative RBAC + `ownerOnly` policies in [policies.json](policies.json)
- Trusted device approval (`POST /ztf/devices`, `POST /ztf/devices/:id/approval-challenge`, `POST /ztf/devices/approvals/:challengeId/approve` or `/verify-totp`)
- Step-up grant protection (`Policy.requireStepUp: true`) for `POST /api/students/:id/grades`

> Synthetic demo data only. Never use these demo passwords in real systems.

## Run

```bash
npm run build:libs
node examples/campus-erp/server.mjs
```

Demo accounts (loopback only, port `3101` by default):

- `stu-101` / `demo-student-pw` (`student` — can read only `stu-101`)
- `fac-201` / `demo-faculty-pw` (`faculty` — can read student records)
- `reg-301` / `demo-registrar-pw` (`registrar` — can update grades only with a single-use `X-ZTF-Step-Up-Grant`)
