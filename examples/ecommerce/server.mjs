import { createEcommerceApp } from "./app.mjs";

const port = Number(process.env.PORT ?? 3102);
const { app } = createEcommerceApp();
app.listen(port, "127.0.0.1", () => {
  console.log(`E-commerce example listening on http://127.0.0.1:${port} (synthetic demo data only)`);
});
