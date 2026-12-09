import type { Hono } from "hono";
import { ssoRefuseBody } from "@calibra-facil/auth/sso";
import type { Env } from "./env";
import { mountSsoLoginRoute } from "./sso-login-route";
import { mountSsoCallbackRoute } from "./sso-callback-route";

/**
 * SSO-MIGRATION (Model B final).
 *
 * Seluruh jalur login lokal Better Auth (`/api/auth/lab/*`,
 * `/api/auth/portal/*`) DICABUT dan diganti stub refuse fail-closed:
 * `503 { error: { code: "SSO_CONTRACT_PENDING" } }` — tanpa secret = tanpa
 * bypass; tanpa kontrak = tanpa sesi. NOL parsing JWT, NOL provision, NOL
 * guard, NOL sesi di tahap ini (plan/sa_ulms_0003_model_b_final.md §3).
 *
 * SSO (B) 0003: `GET /api/auth/sso/login` (302 + 3 cookie) dan kerangka
 * `GET /auth/callback` (validasi cookie + claimState) ditambahkan di sini;
 * tukar token/JWT/provision/guard-sesi/apikey TETAP 503 sampai B-1 tertulis.
 */
export function mountAuthRoutes(app: Hono<{ Bindings: Env }>) {
  // Dua endpoint struktur yang DIKHUSUSKAN (F-1/F-4): penerbit 302 dan
  // kerangka callback. Keduanya fail-closed bila kontrak B-1 belum ada.
  mountSsoLoginRoute(app);
  mountSsoCallbackRoute(app);

  // Sisanya (/api/auth/sso/logout, /api/auth/sso/me, jalur lama) tetap stub.
  app.all("/api/auth/*", (c) => c.json(ssoRefuseBody(), 503));
}
