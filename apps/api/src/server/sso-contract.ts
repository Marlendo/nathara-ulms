/**
 * SSO (B-1) — pembaca kontrak ENV-driven (fail-closed).
 *
 * NOL nilai hardcode untuk iss/JWKS/kid/redirect/client/anon. Semua berasal
 * dari file VPS 600 yang di-inject sebagai env; kosong = `null` → 503 jujur
 * (`SSO_CONTRACT_PENDING`). TIDAK ada fallback ke kontrak karangan.
 *
 * Log HANYA nama reason — TIDAK pernah nilai env/secret/token (F-9).
 */
import type { Env } from "./env";

export type { Env } from "./env";

export function trimmed(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

/** Clamp TTL env-driven; invalid/kosong → default. Bukan nilai rahasia. */
export function clampInt(
  raw: unknown,
  min: number,
  max: number,
  fallback: number,
): number {
  const parsed = typeof raw === "string" ? Number(raw.trim()) : Number.NaN;
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(max, Math.max(min, Math.floor(parsed)));
}

/**
 * redirect_uri yang DIPAKAI BERSAMA oleh authorize dan tukar token.
 * Harus https + path `/auth/callback` persis (kontrak B-1.2). Menghindari
 * perbedaan 1 karakter yang menyebabkan `invalid_grant`.
 */
export function contractRedirectUri(env: Env): string | null {
  const raw = trimmed(env.ULMS_SSO_REDIRECT_URI);
  if (!raw) return null;
  try {
    const url = new URL(raw);
    if (url.protocol !== "https:" || url.pathname !== "/auth/callback") {
      return null;
    }
    if (url.search || url.hash) return null;
    return raw;
  } catch {
    return null;
  }
}

export interface TokenExchangeContract {
  tokenUrl: string;
  clientId: string;
  redirectUri: string;
  anonKey: string;
}

/**
 * Refuse-boot untuk jalur tukar token: `apikey` WAJIB dari
 * `ULMS_SUPABASE_ANON_KEY`; kosong = TIDAK ada exchange (503).
 * `service_role` TIDAK punya slot di sini dan DILARANG total.
 */
export function tokenExchangeContractFromEnv(
  env: Env,
): TokenExchangeContract | null {
  const tokenUrl = trimmed(env.ULMS_SSO_TOKEN_URL);
  const clientId = trimmed(env.ULMS_SSO_CLIENT_ID);
  const redirectUri = contractRedirectUri(env);
  const anonKey = trimmed(env.ULMS_SUPABASE_ANON_KEY);
  if (!tokenUrl || !clientId || !redirectUri || !anonKey) return null;
  try {
    const url = new URL(tokenUrl);
    if (url.protocol !== "https:") return null;
  } catch {
    return null;
  }
  return { tokenUrl, clientId, redirectUri, anonKey };
}

export interface JwtVerificationContract {
  jwksUrl: string;
  issuer: string;
  kidPin: string;
  clientId: string;
  anonKey: string;
  jwksTtlMs: number;
  clockSkewS: number;
}

export function jwtContractFromEnv(env: Env): JwtVerificationContract | null {
  const jwksUrl = trimmed(env.ULMS_SSO_JWKS_URL);
  // F-2 (SA-0008 §2): namespace KANONIK = ULMS_SSO_ISS. `SSO_ISSUER` hanya
  // alias transisi 1 rilis di compose, BUKAN slot kedua di tipe Env.
  const issuer = trimmed(env.ULMS_SSO_ISS);
  const kidPin = trimmed(env.ULMS_SSO_KID_PIN);
  const clientId = trimmed(env.ULMS_SSO_CLIENT_ID);
  const anonKey = trimmed(env.ULMS_SUPABASE_ANON_KEY);
  if (!jwksUrl || !issuer || !kidPin || !clientId || !anonKey) return null;
  try {
    const url = new URL(jwksUrl);
    if (url.protocol !== "https:") return null;
  } catch {
    return null;
  }
  return {
    jwksUrl,
    issuer,
    kidPin,
    clientId,
    anonKey,
    // JWKS cache TTL 10 menit; skew ±60 detik (kontrak B-1/SA-0007 §3).
    jwksTtlMs: clampInt(env.ULMS_JWKS_TTL_MS, 60_000, 3_600_000, 600_000),
    clockSkewS: clampInt(env.ULMS_CLOCK_SKEW_S, 0, 300, 60),
  };
}

export interface SessionContract {
  secret: string;
  clientId: string;
  accessTtlS: number;
  recheckTtlS: number;
}

/**
 * Access TTL `min(900,max(300))` default 900; re-check mapping 5–15 menit
 * (TTL TERSEPARAH dari `ULMS_CLAIM_STATE_TTL_S=60` anti-replay).
 */
export function sessionContractFromEnv(env: Env): SessionContract | null {
  const secret = trimmed(env.ULMS_APP_SECRET);
  const clientId = trimmed(env.ULMS_SSO_CLIENT_ID);
  if (!secret || !clientId) return null;
  return {
    secret,
    clientId,
    accessTtlS: clampInt(env.ULMS_ACCESS_TTL_S, 300, 900, 900),
    recheckTtlS: clampInt(env.ULMS_RECHECK_TTL_S, 300, 900, 300),
  };
}

export interface LogoutContract {
  edgeUrl: string;
  portalBase: string;
  clientId: string;
  postLogoutUri: string;
  anonKey: string;
}

export function logoutContractFromEnv(env: Env): LogoutContract | null {
  const edgeUrl = trimmed(env.ULMS_SSO_LOGOUT_EDGE_URL);
  const portalBase = trimmed(env.ULMS_SSO_PORTAL_LOGOUT_BASE);
  const clientId = trimmed(env.ULMS_SSO_CLIENT_ID);
  const postLogoutUri = trimmed(env.ULMS_SSO_POST_LOGOUT_URI);
  if (!edgeUrl || !portalBase || !clientId || !postLogoutUri) return null;
  try {
    if (new URL(edgeUrl).protocol !== "https:") return null;
    if (new URL(portalBase).protocol !== "https:") return null;
    if (new URL(postLogoutUri).protocol !== "https:") return null;
  } catch {
    return null;
  }
  return {
    edgeUrl,
    portalBase,
    clientId,
    postLogoutUri,
    anonKey: trimmed(env.ULMS_SUPABASE_ANON_KEY),
  };
}

/** Body untuk kegagalan tukar token — TANPA code/token/key di dalamnya. */
export function ssoExchangeFailedBody() {
  return {
    error: {
      code: "SSO_EXCHANGE_FAILED",
      message: "Penukaran login SSO gagal. Silakan mulai lagi dari halaman masuk.",
    },
  };
}

/** 401/403 pesan klien kanonis (SIMRS (c) — alasan detail HANYA di log). */
export function ssoFailedBody() {
  return {
    error: {
      code: "sso-failed",
      message: "Autentikasi SSO gagal. Silakan masuk ulang.",
    },
  };
}

export function ssoForbiddenBody() {
  return {
    error: {
      code: "forbidden",
      message: "Akses ditolak. Hubungi admin.",
    },
  };
}
