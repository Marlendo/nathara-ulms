/**
 * SSO (B-1.5) — sesi app `ulms-sso` (HMAC signed, httpOnly) + sliding app.
 *
 * - AccessTTL = `min(900,max(300))` default 900 (env `ULMS_ACCESS_TTL_S`).
 * - Re-check PER-REQUEST: verifikasi ulang JWT access + guard klaim + binding
 *   mapping. Cache HANYA data mapping (TTL 5–15 mnt, env-driven); DECISION
 *   tidak pernah di-cache.
 * - Sliding: perpanjang cookie HANYA setelah re-check sukses. App TIDAK
 *   pernah menyimpan/me-refresh token IdP (`sso_refresh` milik IdP, 7 hari).
 *
 * Cookie berisi access token (bukan refresh), di-seal HMAC. TIDAK ADA nilai
 * token/sub/email/key yang dicetak ke log — reason tetap saja (F-9).
 */
import { createHmac, timingSafeEqual } from "node:crypto";
import { getCookie, setCookie, deleteCookie } from "hono/cookie";
import type { Context } from "hono";
import { log } from "../lib/logger";
import { authorizeLabClaims } from "./sso-claims";
import {
  jwtContractFromEnv,
  sessionContractFromEnv,
  type Env,
  type SessionContract,
} from "./sso-contract";
import { readIdentity } from "./sso-identity-store";
import { verifySsoAccessToken } from "./sso-jwt";

export const SSO_SESSION_COOKIE = "ulms-sso";
export const SSO_SESSION_COOKIE_OPTIONS = {
  path: "/",
  httpOnly: true,
  secure: true,
  sameSite: "Lax",
} as const;

export interface SessionPayload {
  v: 1;
  subHash: string;
  clientId: string;
  role: string;
  scopes: string[];
  accessToken: string;
  iat: number;
  exp: number;
  needsReview: boolean;
}

export type SessionCheck =
  | { ok: true; payload: SessionPayload }
  | { ok: false; reason: string; http: 401 | 403 | 503 };

export function sealSession(payload: SessionPayload, secret: string): string {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const mac = createHmac("sha256", secret).update(body).digest("base64url");
  return `${body}.${mac}`;
}

export function unsealSession(
  raw: string | undefined,
  secret: string,
): SessionPayload | null {
  if (!raw || !secret) return null;
  const parts = raw.split(".");
  if (parts.length !== 2) return null;
  const [body, mac] = parts as [string, string];
  const expected = createHmac("sha256", secret).update(body).digest("base64url");
  const a = Buffer.from(expected);
  const b = Buffer.from(mac);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    const parsed: unknown = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (typeof parsed !== "object" || parsed === null) return null;
    const value = parsed as Record<string, unknown>;
    if (
      value.v !== 1 ||
      typeof value.subHash !== "string" ||
      typeof value.clientId !== "string" ||
      typeof value.role !== "string" ||
      !Array.isArray(value.scopes) ||
      typeof value.accessToken !== "string" ||
      typeof value.exp !== "number" ||
      typeof value.iat !== "number"
    ) {
      return null;
    }
    return {
      v: 1,
      subHash: value.subHash,
      clientId: value.clientId,
      role: value.role,
      scopes: value.scopes.filter(
        (item): item is string => typeof item === "string",
      ),
      accessToken: value.accessToken,
      iat: value.iat,
      exp: value.exp,
      needsReview: value.needsReview === true,
    };
  } catch {
    return null;
  }
}

export function readSessionCookie(
  c: Context<{ Bindings: Env }>,
  secret: string,
): SessionPayload | null {
  return unsealSession(getCookie(c, SSO_SESSION_COOKIE), secret);
}

export function setSessionCookie(
  c: Context<{ Bindings: Env }>,
  payload: SessionPayload,
  secret: string,
  accessTtlS: number,
): void {
  setCookie(c, SSO_SESSION_COOKIE, sealSession(payload, secret), {
    ...SSO_SESSION_COOKIE_OPTIONS,
    maxAge: accessTtlS,
  });
}

export function clearSessionCookie(c: Context<{ Bindings: Env }>): void {
  deleteCookie(c, SSO_SESSION_COOKIE, {
    ...SSO_SESSION_COOKIE_OPTIONS,
    maxAge: 0,
  });
}

/** Cache mapping DATA 5–15 mnt — bukan cache keputusan guard. */
const bindingCache = new Map<string, { clientId: string; at: number }>();

/**
 * F-6 (SA-0008 §6): batas jumlah entri. 5000 dipilih sebagai pagu memori
 * modul-level; TIDAK mengubah TTL kontrak (data 5–15 mnt) dan TIDAK menyimpan
 * keputusan guard (decision tetap dihitung per-request).
 */
const BINDING_CACHE_MAX = 5_000;

export function resetBindingCacheForTests(): void {
  bindingCache.clear();
}

/** Test-only: ukuran cache (baca saja, TIDAK menambah titik tulis). */
export function bindingCacheSizeForTests(): number {
  return bindingCache.size;
}

/** Test-only: pembaca binding tanpa verifikasi JWT (isolasi F-6). */
export const readBindingForTests = async (
  env: Env,
  subHash: string,
  ttlMs: number,
) => currentBinding(env, subHash, ttlMs);

/** Buang entri kedaluwarsa; urutan insert Map → iterasi = terlama dulu. */
function pruneBindingCache(now: number, ttlMs: number): void {
  for (const [key, value] of bindingCache) {
    if (now - value.at >= ttlMs) bindingCache.delete(key);
  }
}

async function currentBinding(
  env: Env,
  subHash: string,
  ttlMs: number,
): Promise<{ ok: true; clientId: string } | { ok: false }> {
  const now = Date.now();
  // Prune saat akses: entri kedaluwarsa dibaca ulang dari store, bukan cache.
  pruneBindingCache(now, ttlMs);
  const cached = bindingCache.get(subHash);
  if (cached && now - cached.at < ttlMs) {
    return { ok: true, clientId: cached.clientId };
  }
  const found = await readIdentity(env.ULMS_REDIS_URL, subHash);
  if (!found.ok) {
    log("warn", "sso.recheck.unavailable", { reason: found.reason });
    return { ok: false };
  }
  // Pagu penuh → buang lagi yang expired, lalu entri terlama secukupnya.
  if (bindingCache.size >= BINDING_CACHE_MAX) {
    pruneBindingCache(now, ttlMs);
    let excess = bindingCache.size - BINDING_CACHE_MAX + 1;
    for (const key of bindingCache.keys()) {
      if (excess <= 0) break;
      bindingCache.delete(key);
      excess -= 1;
    }
  }
  bindingCache.set(subHash, { clientId: found.record.clientId, at: now });
  return { ok: true, clientId: found.record.clientId };
}

/**
 * Re-check penuh per-request. Cookie yang sudah lewat `exp` → 401.
 * Sliding dilakukan caller SETELAH fungsi ini sukses.
 */
export async function recheckSession(
  env: Env,
  session: SessionPayload,
): Promise<SessionCheck> {
  const contract: SessionContract | null = sessionContractFromEnv(env);
  if (!contract) return { ok: false, reason: "contract-pending", http: 503 };
  if (Math.floor(Date.now() / 1000) >= session.exp) {
    return { ok: false, reason: "expired", http: 401 };
  }

  const jwt = await verifySsoAccessToken(
    jwtContractFromEnv(env),
    session.accessToken,
  );
  if (!jwt.ok) {
    return { ok: false, reason: jwt.reason, http: jwt.http };
  }
  const decision = authorizeLabClaims(jwt.claims, contract.clientId);
  if (!decision.ok) return { ok: false, reason: decision.reason, http: 403 };

  const binding = await currentBinding(env, session.subHash, contract.recheckTtlS * 1000);
  if (!binding.ok) return { ok: false, reason: "binding-unavailable", http: 503 };
  if (binding.clientId !== session.clientId) {
    return { ok: false, reason: "client-binding-conflict", http: 403 };
  }

  return { ok: true, payload: session };
}
