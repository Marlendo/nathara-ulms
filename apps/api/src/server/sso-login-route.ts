/**
 * SSO (B) F-1 —SATU-SATUNYA penerbit 302 authorize berkonteks penuh.
 *
 * `GET /api/auth/sso/login?next=<safeNext>` di api:3000 (server-only).
 * FE `/login` hanya tombol yang menavigasi ke sini — NOL PKCE di browser.
 *
 * PKCE S256 memakai `node:crypto` (stdlib, allow-list). Path authorize,
 * `client_id` dan `redirect_uri` HANYA dari env (file VPS 600). Kosong =
 * `503 SSO_CONTRACT_PENDING` yang jujur — DILARANG mengarang nilai kontrak
 * B-1 (sa_ulms_0006_adendum.md §1 + PM-ULMS 0003 §9).
 *
 * 3 cookie flow: nama exact `ulms-sso-state/verifier/next`,
 * `Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600` (F-5).
 * Log HANYA event + reason tetap — TANPA state/verifier/next/query/email (F-9).
 */
import { createHash, randomBytes } from "node:crypto";
import { ssoRefuseBody, safeNextPath } from "@calibra-facil/auth/sso";
import { setCookie } from "hono/cookie";
import type { Context, Hono } from "hono";
import { log } from "../lib/logger";
import { createClaimOnce, preTokenClaimKey } from "./sso-claim-state";
import { contractRedirectUri, ssoForbiddenBody } from "./sso-contract";
import type { Env } from "./env";

export const SSO_FLOW_COOKIE_NAMES = [
  "ulms-sso-state",
  "ulms-sso-verifier",
  "ulms-sso-next",
] as const;

export const SSO_FLOW_COOKIE_OPTIONS = {
  path: "/",
  httpOnly: true,
  secure: true,
  sameSite: "Lax",
  maxAge: 600,
} as const;

/** Logo korelasi debug: prefix hash, BUKAN nilai state/verifier. */
function fingerprint(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 8);
}

function contractFromEnv(env: Env): {
  authorize: string;
  clientId: string;
  redirectUri: string;
} | null {
  const base = typeof env.ULMS_SSO_BASE === "string" ? env.ULMS_SSO_BASE.trim() : "";
  const path =
    typeof env.ULMS_SSO_AUTHORIZE_PATH === "string"
      ? env.ULMS_SSO_AUTHORIZE_PATH.trim()
      : "";
  const clientId =
    typeof env.ULMS_SSO_CLIENT_ID === "string" ? env.ULMS_SSO_CLIENT_ID.trim() : "";
  // redirect_uri = SUMBER TUNGGAL yang dipakai authorize DAN tukar token
  // (`contractRedirectUri`) — beda 1 char = invalid_grant.
  const redirectUri = contractRedirectUri(env);
  if (!base || !path || !clientId || !redirectUri) return null;
  if (!path.startsWith("/")) return null; // path relatif dari kontrak B-1
  // F-1 (SA-0008 §1): path B-1 adalah path RELATIF MURNI. Query/param di dalamnya
  // = salah konfigurasi (duplikat `response_type`) → fail-closed 503, JANGAN diam-diam
  // mengandalkan sisipan operator (kontrak tak terverifikasi).
  if (path.includes("?") || path.includes("response_type")) return null;
  try {
    const authorize = new URL(path, base.endsWith("/") ? base : `${base}/`);
    if (authorize.protocol !== "https:") return null; // NOL downgrade http
    return { authorize: authorize.toString(), clientId, redirectUri };
  } catch {
    return null;
  }
}

/** Handler murni: mudah dipanggil test tanpa menyalakan seluruh API. */
export async function handleSsoLogin(c: Context<{ Bindings: Env }>) {
  const rawNext = c.req.query("next");
  const next = safeNextPath(rawNext, "/dashboard");
  if (rawNext !== undefined && rawNext !== next) {
    log("warn", "sso.next.rejected", { reason: "unsafe-next" });
  }

  const contract = contractFromEnv(c.env);
  if (!contract) {
    // NOL nilai env, NOL authorize URL — kontrak B-1 belum tertulis.
    log("warn", "sso-auth-reject", { reason: "contract-pending", phase: "login" });
    return c.json(ssoRefuseBody(), 503);
  }

  const verifier = randomBytes(64).toString("base64url"); // 86 char (43–128)
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const state = randomBytes(32).toString("base64url");

  // F-1 (Medium): `createClaimOnce` DIPANGGIL di sini, SEBELUM 302/cookie.
  // Kunci = `preTokenClaimKey(state)` — SAMA PERSIS dengan GETDEL callback;
  // berupa hash SHA-256, TANPA state/sub mentah (F-4/F-9).
  const claim = await createClaimOnce(
    c.env.ULMS_REDIS_URL,
    preTokenClaimKey(state),
  );
  if (claim === "replay") {
    return c.json(ssoForbiddenBody(), 403);
  }
  if (claim === "unavailable") {
    return c.json(ssoRefuseBody(), 503);
  }

  const authorize = new URL(contract.authorize);
  // F-1 (SA-0008 §1): `response_type=code` WAJIB diproduksi KODE, param PERTAMA
  // (sebelum client_id). Kontrak B-1.2: TANPA parameter `scope` sama sekali
  // (bukan `scope=""`), dan daftar param lain TIDAK diubah.
  authorize.searchParams.set("response_type", "code");
  authorize.searchParams.set("client_id", contract.clientId);
  authorize.searchParams.set("redirect_uri", contract.redirectUri);
  authorize.searchParams.set("code_challenge", challenge);
  authorize.searchParams.set("code_challenge_method", "S256");
  authorize.searchParams.set("state", state);

  setCookie(c, "ulms-sso-state", state, SSO_FLOW_COOKIE_OPTIONS);
  setCookie(c, "ulms-sso-verifier", verifier, SSO_FLOW_COOKIE_OPTIONS);
  setCookie(c, "ulms-sso-next", next, SSO_FLOW_COOKIE_OPTIONS);

  // Korelasi via prefix hash — `next` (dari query) TIDAK ikut dicetak (F-9).
  log("info", "sso.login.initiated", { statePrefix: fingerprint(state) });

  // `setCookie` menulis ke prepared headers Hono, ikut serta di Response ini.
  return c.redirect(authorize.toString(), 302);
}

export function mountSsoLoginRoute(app: Hono<{ Bindings: Env }>) {
  app.get("/api/auth/sso/login", handleSsoLogin);
}
