import { createCampusErpApp } from "./app.mjs";

const port = Number(process.env.PORT ?? 3101);
const { app } = createCampusErpApp();
app.listen(port, "127.0.0.1", () => {
  console.log(`Campus ERP example listening on http://127.0.0.1:${port} (synthetic demo data only)`);
});
