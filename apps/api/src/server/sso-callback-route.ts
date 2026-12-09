/**
 * SSO (B) — `/auth/callback` (BFF), backend JSON + 302 ke `next`.
 *
 * Alur penuh B-1 (dulu stub 503):
 *  1. validasi 3 cookie flow + `state`, HAPUS ketiga cookie DULU (SIMRS (a));
 *  2. `claimState` GETDEL atomik dengan kunci SAMA dengan `createClaimOnce`
 *     di login (F-1) — replay 403, Redis kosong 503;
 *  3. TUKAR code sekali pakai via edge `sso-token` (body exact + apikey anon,
 *     TANPA service_role, TANPA retry);
 *  4. baca HANYA `access_token` (F-2, `id_token` ditolak);
 *  5. verifikasi RS256 via JWKS (iss exact, expiry ±60 dtk, kid pin);
 *  6. guard `admin` + `ULMS ∈ scopes` (array-contains) → 403 + audit;
 *  7. provision mapping + binding `client_id` (anti auto-merge);
 *  8. set cookie sesi `ulms-sso` (HMAC, TTL 300–900 dtk) → 302 `next`.
 *
 * Log HANYA reason tetap. `code`/`state`/`verifier`/token/key/sub/email/query/
 * body TIDAK PERNAH ikut ke log (F-9). Pesan klien: 401 `sso-failed`,
 * 403 `forbidden`; detail alasan HANYA di log (SIMRS (c)).
 */
import { ssoRefuseBody, safeNextPath } from "@calibra-facil/auth/sso";
import { deleteCookie, getCookie } from "hono/cookie";
import type { Context, Hono } from "hono";
import { log } from "../lib/logger";
import { authorizeLabClaims } from "./sso-claims";
import {
  consumeClaimOnce,
  preTokenClaimKey,
} from "./sso-claim-state";
import {
  ssoExchangeFailedBody,
  ssoFailedBody,
  ssoForbiddenBody,
  sessionContractFromEnv,
} from "./sso-contract";
import { exchangeFromEnv } from "./sso-token-exchange";
import { provisionLabIdentity } from "./sso-provision";
import { verifyFromEnv } from "./sso-jwt";
import { readAccessToken } from "./sso-token-field";
import {
  setSessionCookie,
  type SessionPayload,
} from "./sso-session";
import {
  SSO_FLOW_COOKIE_NAMES,
  SSO_FLOW_COOKIE_OPTIONS,
} from "./sso-login-route";
import type { Env } from "./env";

type Ctx = Context<{ Bindings: Env }>;

function deny(c: Ctx, code: string, reason: string) {
  log("warn", "sso-auth-reject", { reason, phase: "callback" });
  return c.json({ error: { code, message: "forbidden" } }, 403);
}

function fail(c: Ctx) {
  log("warn", "sso-auth-reject", { reason: "credential-failed", phase: "callback" });
  return c.json(ssoFailedBody(), 401);
}

function unavailable(c: Ctx, reason: string) {
  log("warn", "sso-auth-reject", { reason, phase: "callback" });
  return c.json(ssoExchangeFailedBody(), 503);
}

/** Hapus KETIGA cookie flow sekaligus (F-5 poin 3), bukan sebagian. */
export function clearFlowCookies(c: Ctx) {
  for (const name of SSO_FLOW_COOKIE_NAMES) {
    deleteCookie(c, name, { ...SSO_FLOW_COOKIE_OPTIONS, maxAge: 0 });
  }
}

export async function handleSsoCallback(c: Ctx) {
  const [state, verifier, rawNext] = SSO_FLOW_COOKIE_NAMES.map((name) =>
    getCookie(c, name),
  );
  if (!state || !verifier || !rawNext) {
    clearFlowCookies(c);
    return deny(c, "sso.callback.bad_state", "callback.bad_state");
  }

  const queryState = c.req.query("state");
  if (!queryState || queryState !== state) {
    clearFlowCookies(c);
    return deny(c, "sso.callback.bad_state", "callback.state_mismatch");
  }
  // SIMRS (a): flow-cookie dibersihkan DULU, baru claim/sesi.
  clearFlowCookies(c);

  // F-1: konsumsi atomik GETDEL dengan kunci SAMA seperti createClaimOnce
  // di `handleSsoLogin` (preTokenClaimKey(state) = hash, tanpa sub mentah).
  const claim = await consumeClaimOnce(c.env.ULMS_REDIS_URL, preTokenClaimKey(state));
  if (claim === "replay") {
    return deny(c, "sso.callback.replay", "callback.replay");
  }
  if (claim === "unavailable") {
    return c.json(ssoRefuseBody(), 503);
  }

  const code = c.req.query("code");
  if (!code) {
    return deny(c, "sso.callback.bad_state", "callback.code_missing");
  }

  // Satu exchange, TANPA retry/double-exchange (code sekali pakai, F-11).
  const exchange = await exchangeFromEnv(c, code, verifier);
  if (!exchange.ok) {
    if (exchange.reason === "contract-pending") {
      log("warn", "sso-auth-reject", {
        reason: "exchange.contract-pending",
        phase: "callback",
      });
      return c.json(ssoRefuseBody(), 503);
    }
    return unavailable(c, `exchange.${exchange.reason}`);
  }

  // F-2: HANYA `access_token`; `id_token` ditolak; tanpa nilai di log.
  const token = readAccessToken(exchange.body);
  if (!token.ok) {
    // `readAccessToken` sudah mengaudit `sso.token.no_access_token` sekali.
    return unavailable(c, `token.${token.reason}`);
  }

  const jwt = await verifyFromEnv(c.env, token.accessToken);
  // F-3 (SA-0008 §3): jangan buang `jwt.http` — dependensi (JWKS/contract)
  // gagal = 503, kredensial salah = 401 (selaras dengan sso-guard.ts:56).
  // reason tetap dari union tertutup, TANPA token/nilai/claim di log/body.
  if (!jwt.ok) return jwt.http === 503 ? unavailable(c, `jwt.${jwt.reason}`) : fail(c);

  const sessionContract = sessionContractFromEnv(c.env);
  if (!sessionContract) return c.json(ssoRefuseBody(), 503);
  const decision = authorizeLabClaims(jwt.claims, sessionContract.clientId);
  if (!decision.ok) {
    log("warn", "sso.login.denied", { reason: decision.reason, phase: "callback" });
    return deny(c, "forbidden", `claims.${decision.reason}`);
  }

  const provision = await provisionLabIdentity(
    c.env,
    jwt.claims.sub,
    sessionContract.clientId,
  );
  if (!provision.ok) {
    if (provision.reason === "conflict") {
      return deny(c, "forbidden", "provision.client-binding-conflict");
    }
    return c.json(ssoRefuseBody(), 503);
  }

  const now = Math.floor(Date.now() / 1000);
  const payload: SessionPayload = {
    v: 1,
    subHash: provision.subHash,
    clientId: sessionContract.clientId,
    role: decision.role,
    scopes: decision.scopes,
    accessToken: token.accessToken,
    iat: now,
    exp: now + sessionContract.accessTtlS,
    needsReview: provision.needsReview,
  };
  setSessionCookie(
    c,
    payload,
    sessionContract.secret,
    sessionContract.accessTtlS,
  );

  const next = safeNextPath(rawNext, "/dashboard");
  return c.redirect(next, 302);
}

export function mountSsoCallbackRoute(app: Hono<{ Bindings: Env }>) {
  app.get("/auth/callback", handleSsoCallback);
}
