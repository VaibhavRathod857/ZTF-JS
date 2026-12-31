import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { PdsAdminClient } from "@ztfjs/sdk/server";

describe("PdsAdminClient.audit query serialization", () => {
  it("serializes minRiskLevel and eventTypes and omits empty arrays", async () => {
    let seenUrl = "";
    const srv = createServer((req, res) => {
      seenUrl = req.url ?? "";
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ items: [], total: 0, page: 1, pageSize: 25 }));
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    try {
      const client = new PdsAdminClient({
        policyServiceUrl: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
        adminKey: "test-admin-key-0123456789-abcdefgh"
      });
      await client.audit({ eventTypes: ["security", "auth_failure"], minRiskLevel: "medium", page: 1 });
      const u1 = new URL(seenUrl, "http://127.0.0.1");
      expect(u1.pathname).toBe("/admin/audit");
      expect(u1.searchParams.get("eventTypes")).toBe("security,auth_failure");
      expect(u1.searchParams.get("minRiskLevel")).toBe("medium");
      expect(u1.searchParams.get("page")).toBe("1");

      await client.audit({ eventTypes: [], minRiskLevel: undefined });
      const u2 = new URL(seenUrl, "http://127.0.0.1");
      expect(u2.searchParams.has("eventTypes")).toBe(false);
      expect(u2.searchParams.has("minRiskLevel")).toBe(false);
    } finally {
      srv.close();
    }
  });
});
