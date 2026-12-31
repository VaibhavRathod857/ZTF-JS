import { createSaasFintechApp } from "./app.mjs";

const port = Number(process.env.PORT ?? 3103);
const { app } = createSaasFintechApp();
app.listen(port, "127.0.0.1", () => {
  console.log(`SaaS/FinTech example listening on http://127.0.0.1:${port} (synthetic demo data only)`);
});
