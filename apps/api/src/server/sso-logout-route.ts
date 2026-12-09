/**
 * SSO (B-1.5) — logout: HAPUS cookie sesi DULU → panggil edge `sso-logout`
 * POST `{client_id}` (revoke family refresh + back-channel di sisi IdP) →
 * redirect portal UX `/logout?client_id=...&post_logout_redirect_uri=...`.
 *
 * App TIDAK pernah menyimpan/me-refresh `sso_refresh` (milik IdP, 7 hari).
 * Edge dipanggil SATU kali (TANPA retry). Kegagalan edge dicatat jujur,
 * logout lokal tetap selesai. Log HANYA reason — TANPA token/code/key.
 */
import { getCookie } from "hono/cookie";
import type { Context } from "hono";
import { ssoRefuseBody } from "@calibra-facil/auth/sso";
import { log } from "../lib/logger";
import {
  logoutContractFromEnv,
  sessionContractFromEnv,
} from "./sso-contract";
import type { Env } from "./env";
import {
  clearSessionCookie,
  SSO_SESSION_COOKIE,
  unsealSession,
} from "./sso-session";
import { clearFlowCookies } from "./sso-callback-route";

const LOGOUT_TIMEOUT_MS = 5_000;

export async function handleSsoLogout(c: Context<{ Bindings: Env }>) {
  // Baca kredensial SEBELUM cookie dihapus (dipakai untuk otorisasi edge).
  const contract = logoutContractFromEnv(c.env);
  const sessionContract = sessionContractFromEnv(c.env);
  const rawSession = getCookie(c, SSO_SESSION_COOKIE);
  const session = sessionContract
    ? unsealSession(rawSession, sessionContract.secret)
    : null;
  const authorization = c.req.header("authorization");

  // Urutan mengikat (SIMRS (a)): cookie lokal dihapus DULU.
  clearSessionCookie(c);
  clearFlowCookies(c);

  if (!contract) {
    log("warn", "sso-auth-reject", {
      reason: "logout-contract-pending",
      phase: "logout",
    });
    return c.json(ssoRefuseBody(), 503);
  }

  const headers: Record<string, string> = {
    "content-type": "application/json",
  };
  if (contract.anonKey) headers.apikey = contract.anonKey;
  if (authorization && /^Bearer\s+\S+$/i.test(authorization)) {
    headers.authorization = authorization;
  } else if (session) {
    headers.authorization = `Bearer ${session.accessToken}`;
  }

  try {
    const response = await fetch(contract.edgeUrl, {
      method: "POST",
      headers,
      body: JSON.stringify({ client_id: contract.clientId }),
      signal: AbortSignal.timeout(LOGOUT_TIMEOUT_MS),
    });
    if (!response.ok) {
      log("warn", "sso.logout.edge_failed", {
        reason: response.status >= 500 ? "transport" : "reject",
        phase: "logout",
      });
    } else {
      log("info", "sso.logout.revoked", { reason: "family", phase: "logout" });
    }
  } catch {
    log("warn", "sso.logout.edge_failed", { reason: "transport", phase: "logout" });
  }

  const portal = new URL("/logout", contract.portalBase);
  portal.searchParams.set("client_id", contract.clientId);
  portal.searchParams.set("post_logout_redirect_uri", contract.postLogoutUri);
  return c.redirect(portal.toString(), 302);
}
