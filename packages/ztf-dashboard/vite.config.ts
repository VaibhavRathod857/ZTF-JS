import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The dashboard calls the policy service through a same-origin "/pds" prefix, so the browser
// never needs CORS and the admin key only ever travels to your own origin.
const target = process.env.ZTF_PDS_URL ?? "http://localhost:4000";
const proxy = { "/pds": { target, changeOrigin: true, rewrite: (p: string) => p.replace(/^\/pds/, "") } };

export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy },
  preview: { port: 5173, proxy }
});
