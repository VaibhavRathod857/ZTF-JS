/**
 * A deliberately ordinary Express app with its OWN authentication (a tiny JWT login).
 * ZTF-JS is added with three small changes, marked [ZTF] below.
 */
import express from "express";
import jwt from "jsonwebtoken";
import { ztf, requireZtfAccess } from "@ztfjs/express-mw";            // [ZTF] 1/3: import
import { jwtAuth } from "@ztfjs/express-mw/jwt";

export interface DemoConfig {
  jwtSecret: string;
  policyServiceUrl: string;
  serviceApiKey: string;
}

// Demo "database". Real apps would query their own store.
const USERS: Record<string, { password: string; roles: string[]; attributes?: Record<string, string | boolean> }> = {
  alice: { password: "alice-pw", roles: ["customer"] },
  bob: { password: "bob-pw", roles: ["customer"] },
  erin: { password: "erin-pw", roles: ["employee"] },
  mia: { password: "mia-pw", roles: ["manager"] },
  root: { password: "root-pw", roles: ["admin"] },
  sam: { password: "sam-pw", roles: ["admin"], attributes: { suspended: true } }
};
const ORDERS: Record<string, { id: string; ownerId: string; item: string; status: string }> = {
  o1: { id: "o1", ownerId: "alice", item: "keyboard", status: "paid" },
  o2: { id: "o2", ownerId: "bob", item: "monitor", status: "shipped" }
};

export function createDemoApp(cfg: DemoConfig) {
  const app = express();
  app.use(express.json());

  // ---- your existing authentication (unchanged by ZTF-JS) ------------------------------
  app.post("/login", (req, res) => {
    const u = USERS[String(req.body?.username)];
    if (!u || u.password !== req.body?.password) return void res.status(401).json({ error: "bad credentials" });
    const token = jwt.sign({ roles: u.roles, ...(u.attributes ?? {}) }, cfg.jwtSecret, { subject: String(req.body.username), expiresIn: "1h", algorithm: "HS256" });
    res.json({ token });
  });
  app.use(jwtAuth({ secret: cfg.jwtSecret, algorithms: ["HS256"], attributeClaims: ["suspended"] })); // sets req.user from a *verified* token

  // ---- [ZTF] 2/3: mount once, after authentication ------------------------------------
  app.use(ztf({ policyServiceUrl: cfg.policyServiceUrl, serviceApiKey: cfg.serviceApiKey, reportAuthFailures: true }));

  app.get("/public/health", (_req, res) => { res.json({ ok: true }); });

  // ---- [ZTF] 3/3: guard routes. The same one-liner protects every endpoint. -----------
  app.get("/api/orders", requireZtfAccess({ resource: "orders", action: "read" }), (req, res) => {
    // Customers are limited to their own orders by the policy (ownerOnly) on the single-order route;
    // listing all orders requires a role whose policy has no ownerOnly condition.
    res.json({ orders: Object.values(ORDERS), decision: req.ztf?.decision });
  });

  app.get("/api/orders/:id", requireZtfAccess({
    resource: "orders", action: "read",
    // Resource attributes come from OUR database, never from the request.
    resourceAttributes: (req) => ({ ownerId: ORDERS[String(req.params.id)]?.ownerId ?? "" })
  }), (req, res) => {
    const order = ORDERS[String(req.params.id)];
    if (!order) return void res.status(404).json({ error: "not found" });
    res.json({ order, decision: req.ztf?.decision });
  });

  app.patch("/api/orders/:id", requireZtfAccess({ resource: "orders", action: "update" }), (req, res) => {
    const order = ORDERS[String(req.params.id)];
    if (!order) return void res.status(404).json({ error: "not found" });
    if (typeof req.body?.status === "string") order.status = req.body.status.slice(0, 32);
    res.json({ order });
  });

  app.get("/api/invoices", requireZtfAccess({ resource: "invoices", action: "read" }), (_req, res) => {
    res.json({ invoices: [{ id: "i1", total: 120 }] });
  });

  return app;
}
