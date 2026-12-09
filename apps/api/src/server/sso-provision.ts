/**
 * SSO (B-1.4/B-1.6) — auto-provision identitas lab (tanpa DB migrasi baru).
 *
 * Menyimpan `supabase_sub` (SEBAGAI HASH, unique via SET NX di Redis sentral)
 * + binding `client_id`. TIDAK menyimpan password/hash kredensial.
 *
 * Email TIDAK ada di JWT (B-1.4): satu-satunya sumber email adalah respons
 * grant portal yang belum final (TODO-SSO-6) → `emailPresent=false`, nama
 * fallback = prefix hash, `needsReview=true`. DILARANG mengarang email dan
 * DILARANG memblokir login lab yang guard-nya lolos hanya karena email null.
 */
import { log } from "../lib/logger";
import type { Env } from "./env";
import {
  bindIdentityOnce,
  identityKeyHash,
  readIdentity,
  type IdentityRecord,
} from "./sso-identity-store";

export type ProvisionResult =
  | {
      ok: true;
      subHash: string;
      record: IdentityRecord;
      needsReview: boolean;
    }
  | { ok: false; reason: "conflict" | "unavailable" };

export async function provisionLabIdentity(
  env: Env,
  sub: string,
  clientId: string,
): Promise<ProvisionResult> {
  const subHash = identityKeyHash(sub);
  const record: IdentityRecord = {
    clientId,
    emailPresent: false,
    name: `ulms-${subHash.slice(0, 12)}`,
    needsReview: true,
  };

  const bound = await bindIdentityOnce(env.ULMS_REDIS_URL, subHash, record);
  if (!bound.ok) {
    log("warn", "sso.provision.unavailable", { reason: bound.reason });
    return { ok: false, reason: "unavailable" };
  }
  if (bound.conflict) {
    // Binding lintas-client = needs_review, JANGAN auto-merge.
    log("warn", "sso-auth-reject", {
      reason: "client-binding-conflict",
      phase: "provision",
    });
    log("warn", "sso.provision.needs_review", {
      reason: "client-binding-conflict",
    });
    return { ok: false, reason: "conflict" };
  }

  // Audit tanpa nilai email (hash/prefix saja).
  log("info", "sso.provision.linked", {
    reason: bound.record.emailPresent ? "email-present" : "email-null",
    needsReview: bound.record.needsReview,
  });
  return {
    ok: true,
    subHash,
    record: bound.record,
    needsReview: bound.record.needsReview,
  };
}

/** Re-check binding per-request/per-TTL (bukan cache decision). */
export async function recheckBinding(
  env: Env,
  subHash: string,
  clientId: string,
): Promise<"ok" | "conflict" | "unavailable"> {
  const found = await readIdentity(env.ULMS_REDIS_URL, subHash);
  if (!found.ok) return "unavailable";
  return found.record.clientId === clientId ? "ok" : "conflict";
}
