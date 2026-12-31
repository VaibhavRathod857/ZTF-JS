import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import express from "express";
import type { Policy } from "@ztfjs/sdk";
import {
  AuditLogger, MemoryAuditStore, MemoryDecisionCache, MemoryPolicyStore, RiskAssessor, createPdsApp
} from "@ztfjs/policy-service";
import type { AuditMode, DecisionCache, PolicyStore } from "@ztfjs/policy-service";

export const SERVICE_KEY = "service-key-0123456789";
export const ADMIN_KEY = "admin-key-0123456789ab";
export const AUDITOR_KEY = "auditor-key-0123456789";

export interface Pds {
  url: string;
  store: PolicyStore;
  cache: DecisionCache & { hits?: number };
  auditStore: MemoryAuditStore;
  audit: AuditLogger;
  close(): Promise<void>;
}

export async function startPds(opts: {
  policies?: Policy[]; auditMode?: AuditMode; cache?: DecisionCache; risk?: RiskAssessor; port?: number; trustProxy?: boolean | number | string;
} = {}): Promise<Pds> {
  const store = new MemoryPolicyStore(opts.policies ?? []);
  const cache = opts.cache ?? new MemoryDecisionCache(30);
  const auditStore = new MemoryAuditStore();
  const audit = new AuditLogger(auditStore, opts.auditMode ?? "best-effort");
  const app = createPdsApp({
    store, cache, audit, risk: opts.risk ?? new RiskAssessor(),
    trustProxy: opts.trustProxy,
    serviceKeys: [SERVICE_KEY],
    adminKeys: [{ id: "root", role: "admin", key: ADMIN_KEY }, { id: "viewer", role: "auditor", key: AUDITOR_KEY }]
  });
  const server: Server = await new Promise((r) => { const s = app.listen(opts.port ?? 0, "127.0.0.1", () => r(s)); });
  const port = (server.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}`, store, cache: cache as any, auditStore, audit,
    close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); })
  };
}

export const pol = (o: Partial<Policy> & { id: string }): Policy => ({
  name: o.id, enabled: true, effect: "ALLOW", resource: "orders", actions: ["read"], ...o
});

/** A minimal app: fake auth (x-test-user header, standing in for real authentication) + ZTF guards. */
export function buildApp(mw: any, ztfOptions: any) {
  const { ztf, requireZtfAccess } = mw;
  const app = express();
  app.use(express.json());
  app.use((req: any, _res: any, next: any) => {
    const h = req.headers["x-test-user"];
    if (typeof h === "string") req.user = JSON.parse(h);
    next();
  });
  app.use(ztf(ztfOptions));
  app.get("/public", (_q, r) => r.json({ ok: true }));
  app.get("/orders", requireZtfAccess({ resource: "orders", action: "read" }), (_q, r) => r.json({ data: "orders" }));
  app.get("/invoices", requireZtfAccess({ resource: "invoices", action: "read" }), (_q, r) => r.json({ data: "invoices" }));
  return app;
}
export const user = (id: string, roles: string[], attributes?: any) => JSON.stringify({ id, roles, attributes });
