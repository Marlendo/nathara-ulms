import { Hono } from "hono";
import { describe, expect, it } from "vitest";
import type { Env } from "./env";
import { mountV1ContractGuard } from "./v1-contract-guard";

/**
 * Bukti F-3/AC PM 0002 §6 tanpa bergantung pada API yang sudah deploy:
 * /v1/* tanpa token = 401 JSON dari backend (bukan HTML/307), dengan token
 * tetap 503 stub sampai B-1 tertulis.
 */
function appWithGuard() {
  const app = new Hono<{ Bindings: Env }>();
  mountV1ContractGuard(app);
  return app;
}

const ENV = {
  NODE_ENV: "production",
  APP_URL: "https://ulms.nathara.ac.id",
  API_URL: "https://ulms.nathara.ac.id/api",
  PORTAL_APP_URL: "https://ulms.nathara.ac.id/portal",
} as Env;

describe("/v1/* gerbang bebas-kontrak (SEC 0005 F-3)", () => {
  it("menjawab 401 JSON bila kredensial header Bearer tidak ada", async () => {
    const app = appWithGuard();
    for (const path of ["/v1/sesuatu-tak-ada", "/v1"]) {
      const res = await app.request(path, {}, ENV);
      expect(res.status).toBe(401);
      expect(res.headers.get("content-type")).toContain("application/json");
      expect(await res.json()).toMatchObject({
        error: { code: "SSO_UNAUTHORIZED" },
      });
    }
  });

  it("menolak header Bearer malformed tetap sebagai 401", async () => {
    const res = await appWithGuard().request(
      "/v1/sesuatu",
      { headers: { authorization: "Bearer" } },
      ENV,
    );
    expect(res.status).toBe(401);
  });

  it("dengan token tetap 503 SSO_CONTRACT_PENDING (NOL validasi/mapping)", async () => {
    const res = await appWithGuard().request(
      "/v1/sesuatu",
      { headers: { authorization: "Bearer token-dari-contract-berikutnya" } },
      ENV,
    );
    expect(res.status).toBe(503);
    expect(res.headers.get("content-type")).toContain("application/json");
    expect(await res.json()).toMatchObject({
      error: { code: "SSO_CONTRACT_PENDING" },
    });
  });

  it("cookie ambient tidak pernah cukup untuk /v1/*", async () => {
    const res = await appWithGuard().request(
      "/v1/sesuatu",
      { headers: { cookie: "ulms-sso=abc" } },
      ENV,
    );
    expect(res.status).toBe(401);
  });
});
