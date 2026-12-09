/**
 * SSO (B-1.4) — guard kanonis & pembanding audiens (default deny).
 *
 * Guard: `role == 'admin' && 'ULMS' ∈ scopes` (array-contains exact,
 * case-sensitive, trim per elemen). `super_admin` DITOLAK 403.
 *
 * `aud` DICABUT sebagai alasan tolak (D-1). `azp`/`client_id`/`aud` HANYA
 * PEMBANDING bila tersedia — harus `ulms`; mismatch → 403 `aud-mismatch`.
 * Bila ketiganya absen → lanjut + audit `sso.aud_absent` (observability).
 *
 * Log HANYA reason — TIDAK ADA sub/email/token/claim value di log (F-9).
 */
import { log } from "../lib/logger";
import type { VerifiedClaims } from "./sso-jwt";

export type ClaimDecision =
  | {
      ok: true;
      role: string;
      scopes: string[];
      needsReview: boolean;
    }
  | {
      ok: false;
      reason: "role" | "scopes" | "super_admin" | "aud-mismatch";
    };

function audienceMatches(value: unknown, clientId: string): boolean | null {
  if (typeof value === "string") return value.trim() === clientId;
  if (Array.isArray(value)) {
    return value.some(
      (item) => typeof item === "string" && item.trim() === clientId,
    );
  }
  return null; // absen / bentuk lain → bukan pembanding
}

export function authorizeLabClaims(
  claims: VerifiedClaims,
  clientId: string,
): ClaimDecision {
  // Pembanding audiens bila tersedia (D-1: bukan penolakan aud-mentah).
  const comparisons = [
    audienceMatches(claims.azp, clientId),
    audienceMatches(claims.clientId, clientId),
    audienceMatches(claims.aud, clientId),
  ].filter((result): result is boolean => result !== null);
  if (comparisons.length === 0) {
    log("warn", "sso.aud_absent", { reason: "no-audience-claim" });
  } else if (comparisons.some((match) => !match)) {
    return { ok: false, reason: "aud-mismatch" };
  }

  const role = typeof claims.role === "string" ? claims.role.trim() : "";
  if (role === "super_admin") return { ok: false, reason: "super_admin" };
  if (role !== "admin") return { ok: false, reason: "role" };

  if (!Array.isArray(claims.scopes)) return { ok: false, reason: "scopes" };
  const scopes = claims.scopes
    .filter((item): item is string => typeof item === "string")
    .map((item) => item.trim());
  if (!scopes.includes("ULMS")) return { ok: false, reason: "scopes" };

  return { ok: true, role, scopes, needsReview: false };
}
