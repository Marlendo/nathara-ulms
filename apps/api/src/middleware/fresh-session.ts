import { createMiddleware } from "hono/factory";
import { getRequestContext } from "./permission";
import type { AuthVariables } from "./permission";

/**
 * SSO-MIGRATION L-1 (Model B final): re-validasi sesi = STUB REFUSE.
 * Tanpa kontrak SSO tidak ada sesi untuk divalidasi ulang — selalu
 * `503 { error: { code: "SSO_CONTRACT_PENDING" } }` + audit
 * `sso.refused_no_contract` (lihat getRequestContext). NOL parsing JWT.
 */
export const requireFreshSession = createMiddleware<{
  Variables: AuthVariables;
}>(async (c) => {
  return getRequestContext(c);
});
