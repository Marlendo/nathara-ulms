/**
 * SSO (B) F-8 — penolakan PORTAL eksplisit di BACKEND, sebelum FE.
 *
 * TODO-SSO-6 = penahan SERVER-SIDE: portal tetap selalu-403 sampai klaim
 * portal tertulis (sa_ulms_0002_portal_mapping.md + adendum §8). Klien FE
 * TIDAK boleh menjadi satu-satunya penahan.
 *
 * - `/api/portal/*` (endpoint portal) dan `/v1/portal*` → 403
 *   `{ error: { code: "sso.portal.denied_nomapping" } }` + audit.
 * - Callback portal = path SAMA `/auth/callback` (TANPA path kedua).
 * - TANPA klaim/token/body/email yang dicetak ke log (F-9).
 */
import type { Hono, MiddlewareHandler } from "hono";
import { log } from "../lib/logger";
import type { Env } from "./env";

export const PORTAL_DENIED_CODE = "sso.portal.denied_nomapping";

export function mountPortalContractGuard(app: Hono<{ Bindings: Env }>) {
  const deny: MiddlewareHandler<{ Bindings: Env }> = async (c) => {
    log("warn", PORTAL_DENIED_CODE, {
      reason: "todo-sso-6-hold",
      phase: "portal-backend",
    });
    return c.json(
      {
        error: {
          code: PORTAL_DENIED_CODE,
          message:
            "Akses portal belum tersedia: hubungi admin setelah klaim portal ditetapkan.",
        },
      },
      403,
    );
  };

  app.use("/api/portal", deny);
  app.use("/api/portal/*", deny);
  app.use("/v1/portal", deny);
  app.use("/v1/portal/*", deny);
}
