/**
 * SSO (B) — KERANGKA `/auth/callback` (BFF), backend JSON (BUKAN halaman FE).
 *
 * Porsi AMAN yang dikerjakan di PR ini: validasi 3 cookie flow + `state`,
 * hapus-atomik ketiga cookie, `claimState` server-side consume-atomik, dan
 * penolakan jujur. Tukar sso-token, validasi JWT, provision `supabase_sub`,
 * guard sesi dan apikey = STOP (B-1 + 4 butir Worker belum ada) → tetap
 * `503 SSO_CONTRACT_PENDING` (PM-ULMS 0003 §9).
 *
 * Log: event + reason TETAP saja. `code`/`state`/`verifier`/`sub`/email/query/
 * body exchange TIDAK PERNAH dicetak (F-9).
 */
import { ssoRefuseBody } from "@calibra-facil/auth/sso";
import { deleteCookie, getCookie } from "hono/cookie";
import type { Context, Hono } from "hono";
import { log } from "../lib/logger";
import {
  consumeClaimOnce,
  preTokenClaimKey,
} from "./sso-claim-state";
import {
  SSO_FLOW_COOKIE_NAMES,
  SSO_FLOW_COOKIE_OPTIONS,
} from "./sso-login-route";
import type { Env } from "./env";

function deny(c: Context<{ Bindings: Env }>, code: string, reason: string) {
  log("warn", "sso-auth-reject", { reason, phase: "callback" });
  return c.json(
    {
      error: {
        code,
        message: "Kembali ke ULMS gagal. Mulai lagi dari halaman masuk.",
      },
    },
    403,
  );
}

/** Hapus KETIGA cookie flow sekaligus (F-5 poin 3), bukan sebagian. */
function clearFlowCookies(c: Context<{ Bindings: Env }>) {
  for (const name of SSO_FLOW_COOKIE_NAMES) {
    deleteCookie(c, name, { ...SSO_FLOW_COOKIE_OPTIONS, maxAge: 0 });
  }
}

export async function handleSsoCallback(c: Context<{ Bindings: Env }>) {
  const [state, verifier, next] = SSO_FLOW_COOKIE_NAMES.map((name) =>
    getCookie(c, name),
  );
  if (!state || !verifier || !next) {
    clearFlowCookies(c);
    return deny(c, "sso.callback.bad_state", "callback.bad_state");
  }

  const queryState = c.req.query("state");
  if (!queryState || queryState !== state) {
    clearFlowCookies(c);
    return deny(c, "sso.callback.bad_state", "callback.state_mismatch");
  }
  clearFlowCookies(c);

  // claimState consume-atomik (GETDEL) SEBELUM tukar code (SIMRS (a)).
  // Kunci = hash; `sub` belum tersedia sebelum JWT (STOP B-1).
  const claim = await consumeClaimOnce(c.env.ULMS_REDIS_URL, preTokenClaimKey(state));
  if (claim === "replay") {
    return deny(c, "sso.callback.replay", "callback.replay");
  }
  if (claim === "unavailable") {
    // Redis sentral kosong = 503 jujur, BUKAN lanjut ke exchange.
    return c.json(ssoRefuseBody(), 503);
  }

  // Di sini (setelah B-1) akan dipanggil readAccessToken() + BFF sso-token +
  // JWKS + provision + cookie sesi. Semua itu STOP sekarang.
  log("warn", "sso-auth-reject", { reason: "contract-pending", phase: "exchange" });
  return c.json(ssoRefuseBody(), 503);
}

export function mountSsoCallbackRoute(app: Hono<{ Bindings: Env }>) {
  app.get("/auth/callback", handleSsoCallback);
}
