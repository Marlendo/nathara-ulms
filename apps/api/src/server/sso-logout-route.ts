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
  ssoForbiddenBody,
  type LogoutContract,
} from "./sso-contract";
import type { Env } from "./env";
import {
  clearSessionCookie,
  SSO_SESSION_COOKIE,
  unsealSession,
} from "./sso-session";
import { clearFlowCookies } from "./sso-callback-route";

const LOGOUT_TIMEOUT_MS = 5_000;

/**
 * F-5b (SA-0008 §5): host sah untuk POST = TURUNAN env/kontrak, BUKAN daftar
 * hardcode (audit butir 10: allowlist hardcode DILARANG). NOL header Origin/
 * Referer = klien non-browser (curl) → diperbolehkan; bila ada tapi tak dikenal
 * atau tak ter-parse → 403 sebelum cookie disentuh.
 */
function logoutOriginAllowed(
  c: Context<{ Bindings: Env }>,
  contract: LogoutContract | null,
): boolean {
  const raw = c.req.header("origin") || c.req.header("referer");
  if (!raw) return true;
  const hosts = new Set<string>();
  for (const value of [
    c.env.APP_URL,
    c.env.API_URL,
    c.env.PORTAL_APP_URL,
    contract?.portalBase,
    contract?.postLogoutUri,
  ]) {
    if (typeof value !== "string" || !value) continue;
    try {
      hosts.add(new URL(value).host);
    } catch {
      // kandidat tak ter-parse → abaikan (fail-closed di pengecekan akhir).
    }
  }
  try {
    return hosts.has(new URL(raw).host);
  } catch {
    return false;
  }
}

export async function handleSsoLogout(c: Context<{ Bindings: Env }>) {
  const contract = logoutContractFromEnv(c.env);

  // Guard CSRF ringan HANYA untuk POST — GET navigasi top-level tetap sah.
  if (c.req.method === "POST" && !logoutOriginAllowed(c, contract)) {
    log("warn", "sso-auth-reject", { reason: "logout.bad_origin", phase: "logout" });
    return c.json(ssoForbiddenBody(), 403);
  }

  // Baca kredensial SEBELUM cookie dihapus (dipakai untuk otorisasi edge).
  const sessionContract = sessionContractFromEnv(c.env);
  const rawSession = getCookie(c, SSO_SESSION_COOKIE);
  const session = sessionContract
    ? unsealSession(rawSession, sessionContract.secret)
    : null;
  const authorization = c.req.header("authorization");
  const hasBearer = /^Bearer\s+\S+$/i.test(authorization ?? "");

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
  if (hasBearer && authorization) {
    headers.authorization = authorization;
  } else if (session) {
    headers.authorization = `Bearer ${session.accessToken}`;
  }

  // F-5b: tanpa sesi valid DAN tanpa Bearer → TIDAK ada yang di-revoke.
  // Langsung 302 portal, TANPA fetch edge (menghindari revoke anonim).
  if (!session && !hasBearer) {
    log("info", "sso.logout.skipped", { reason: "no-credentials", phase: "logout" });
  } else {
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
  }

  const portal = new URL("/logout", contract.portalBase);
  portal.searchParams.set("client_id", contract.clientId);
  portal.searchParams.set("post_logout_redirect_uri", contract.postLogoutUri);
  return c.redirect(portal.toString(), 302);
}
