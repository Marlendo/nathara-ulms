/**
 * SSO (B-1.3) — TUKAR sso-code via EDGE RESMI di server (BFF).
 *
 * Body EXACT: `{ grant_type:"authorization_code", code, code_verifier,
 * client_id:"ulms", redirect_uri:<sama-persis dengan authorize> }`.
 * Header `apikey` WAJIB dari `ULMS_SUPABASE_ANON_KEY` (file VPS 600).
 * TANPA `service_role`, TANPA GoTrue langsung, TANPA retry/double-exchange
 * (code sekali pakai — F-11). Timeout ≤5 dtk.
 *
 * Log HANYA reason tetap (`transport`/`reject`/`invalid_response`) —
 * TIDAK ADA code/verifier/token/key/body di log (F-9/F-11).
 */
import { log } from "../lib/logger";
import {
  tokenExchangeContractFromEnv,
  type Env,
  type TokenExchangeContract,
} from "./sso-contract";
import type { Context } from "hono";

const EXCHANGE_TIMEOUT_MS = 5_000;

export type ExchangeResult =
  | { ok: true; body: unknown }
  | {
      ok: false;
      reason:
        | "contract-pending"
        | "transport"
        | "reject"
        | "invalid_response";
    };

function refuse(
  reason: "contract-pending" | "transport" | "reject" | "invalid_response",
): ExchangeResult {
  log("warn", "sso.token.exchange_failed", { reason, phase: "exchange" });
  return { ok: false, reason };
}

/**
 * Satu pemanggilan `fetch` — TIDAK ada loop retry. `redirect_uri` memakai
 * satu sumber env yang sama dengan authorize (`contractRedirectUri`).
 */
export async function exchangeCodeForAccessToken(
  contract: TokenExchangeContract | null,
  code: string,
  codeVerifier: string,
): Promise<ExchangeResult> {
  if (!contract || !code || !codeVerifier) return refuse("contract-pending");

  let response: Response;
  try {
    response = await fetch(contract.tokenUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        apikey: contract.anonKey,
      },
      body: JSON.stringify({
        grant_type: "authorization_code",
        code,
        code_verifier: codeVerifier,
        client_id: contract.clientId,
        redirect_uri: contract.redirectUri,
      }),
      signal: AbortSignal.timeout(EXCHANGE_TIMEOUT_MS),
    });
  } catch {
    // Bedakan transport vs reject TANPA menulis code (F-11).
    return refuse("transport");
  }

  if (!response.ok) return refuse("reject");
  try {
    const body: unknown = await response.json();
    return { ok: true, body };
  } catch {
    return refuse("invalid_response");
  }
}

/** Helper pemanggil: kontrak dari env (refuse-boot bila anon kosong). */
export function exchangeFromEnv(
  c: Context<{ Bindings: Env }>,
  code: string,
  codeVerifier: string,
): Promise<ExchangeResult> {
  return exchangeCodeForAccessToken(
    tokenExchangeContractFromEnv(c.env),
    code,
    codeVerifier,
  );
}
