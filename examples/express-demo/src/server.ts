import { createDemoApp } from "./app.js";

const need = (k: string) => { const v = process.env[k]; if (!v) { console.error(`${k} is required`); process.exit(1); } return v; };

const app = createDemoApp({
  jwtSecret: need("JWT_SECRET"),
  policyServiceUrl: need("ZTF_PDS_URL"),
  serviceApiKey: need("ZTF_SERVICE_KEY")
});
const port = Number(process.env.PORT ?? 3000);
app.listen(port, () => console.log(`express-demo listening on :${port}`));
