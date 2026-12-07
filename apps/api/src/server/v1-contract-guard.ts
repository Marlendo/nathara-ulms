import { ssoRefuseBody } from "@calibra-facil/auth/sso";
import type { Hono, MiddlewareHandler } from "hono";
import type { Env } from "./env";

/**
 * SEC 0005 F-3 opsi (a) + PM-ULMS 0002 §6: `/v1/*` = API berversi yang
 * dilayani api:3000 (BUKAN halaman FE, BUKAN 307, BUKAN HTML).
 *
 * Ini BUKAN guard kanonis. Ini gerbang keberadaan kredensial yang sengaja
 * bebas-kontrak:
 *
 * - Tanpa `Authorization: Bearer <JWT>` (hilang/malformed) → 401 JSON
 *   `{ error: { code: "SSO_UNAUTHORIZED" } }` (harfiah AC PM 0002 §6).
 * - Dengan token → 503 `SSO_CONTRACT_PENDING` (stub tetap, NOL parsing JWT,
 *   NOL validasi `iss`/`exp`/`kid`, NOL mapping role/scope, NOL provision,
 *   NOL sesi). B-1 belum tiba → tidak ada tebak-tebakan kontrak.
 *
 * Jenis kredensial yang diterima: HEADER `Authorization: Bearer <JWT>`.
 * Cookie ambient (`ulms-sso`, `*session_token`) TIDAK pernah cukup di sini;
 * origin-guard/rate-limit turut dipasang di prefix ini (S-2) sebagai
 * pertahanan lapis-2 untuk method mengubah-state.
 *
 * Saat B-1 tiba, modul ini diganti guard `getRequestContext()` kanonis:
 * 401 (token hilang/expired/malformed) → 403 + audit (klaim/mapping tak cocok)
 * → 404 JSON backend (token valid, path tak-terdaftar).
 */
export function mountV1ContractGuard(app: Hono<{ Bindings: Env }>) {
  const refuse: MiddlewareHandler<{ Bindings: Env }> = async (c) => {
      const authorization = c.req.header("authorization");
      if (!authorization || !/^Bearer\s+\S+$/i.test(authorization)) {
        return c.json(
          {
            error: {
              code: "SSO_UNAUTHORIZED",
              message: "Kredensial header Bearer diperlukan untuk /v1/*.",
            },
          },
          401,
        );
      }
      return c.json(ssoRefuseBody(), 503);
    };

  // Kedua bentuk: /v1/sesuatu (wildcard) dan /v1 persis.
  app.all("/v1/*", refuse);
  app.all("/v1", refuse);
}
