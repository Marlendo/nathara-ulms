import type { Hono } from "hono";
import { ssoRefuseBody } from "@calibra-facil/auth/sso";
import type { Env } from "./env";
import { mountSsoLoginRoute } from "./sso-login-route";
import { mountSsoCallbackRoute } from "./sso-callback-route";
import { handleSsoLogout } from "./sso-logout-route";
import {
  ssoFailedBody,
  sessionContractFromEnv,
} from "./sso-contract";
import { readSessionCookie } from "./sso-session";

/**
 * SSO-MIGRATION (Model B final, B-1 auth-penuh).
 *
 * Jalur login lokal Better Auth (`/api/auth/lab/*`, `/api/auth/portal/*`)
 * TETAP dicabut dan menjadi stub refuse 503. Endpoint yang HIDUP:
 * - `GET /api/auth/sso/login` → 302 authorize (tanpa `scope`) + 3 cookie;
 *   `createClaimOnce` dipanggil di sini (F-1).
 * - `GET /auth/callback` → tukar sso-token + JWT + guard + provision + sesi.
 * - `GET|POST /api/auth/sso/logout` → hapus cookie + edge `sso-logout` + UX.
 * - `GET /api/auth/sso/me` → identitas sesi (dilindungi guard kanonis).
 *
 * NOL jalur login lokal, NOL service_role, NOL retry code.
 */
export function mountAuthRoutes(app: Hono<{ Bindings: Env }>) {
  mountSsoLoginRoute(app);
  mountSsoCallbackRoute(app);

  app.get("/api/auth/sso/me", (c) => {
    const contract = sessionContractFromEnv(c.env);
    if (!contract) return c.json(ssoRefuseBody(), 503);
    const session = readSessionCookie(c, contract.secret);
    // Guard kanonis sudah berjalan di prefix ini.
    if (!session) return c.json(ssoFailedBody(), 401);
    return c.json({
      data: {
        role: session.role,
        scopes: session.scopes,
        needsReview: session.needsReview,
        expiresAt: new Date(session.exp * 1000).toISOString(),
      },
    });
  });

  app.get("/api/auth/sso/logout", handleSsoLogout);
  app.post("/api/auth/sso/logout", handleSsoLogout);

  // Sisanya (/api/auth/* lama, jalur login lokal) tetap stub fail-closed.
  app.all("/api/auth/*", (c) => c.json(ssoRefuseBody(), 503));
}
