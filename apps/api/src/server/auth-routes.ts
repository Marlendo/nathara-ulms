import type { Hono } from "hono";
import { ssoRefuseBody } from "@calibra-facil/auth/sso";
import type { Env } from "./env";

/**
 * SSO-MIGRATION (Model B final).
 *
 * Seluruh jalur login lokal Better Auth (`/api/auth/lab/*`,
 * `/api/auth/portal/*`) DICABUT dan diganti stub refuse fail-closed:
 * `503 { error: { code: "SSO_CONTRACT_PENDING" } }` — tanpa secret = tanpa
 * bypass; tanpa kontrak = tanpa sesi. NOL parsing JWT, NOL provision, NOL
 * guard, NOL sesi di tahap ini (plan/sa_ulms_0003_model_b_final.md §3).
 */
export function mountAuthRoutes(app: Hono<{ Bindings: Env }>) {
  app.all("/api/auth/*", (c) => c.json(ssoRefuseBody(), 503));
}
