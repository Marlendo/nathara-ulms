/**
 * SSO (B-1) — mapping identitas server-side di Redis SENTRAL (ULMS_REDIS_URL).
 *
 * NOL migrasi DB baru (butuh approve PM), NOL hardcode allowlist, NOL
 * `supabase_sub`/`sub`/email/column value di log. Key = hash SHA-256(sub)
 * (bukan sub mentah). Binding `client_id` = anti auto-merge lintas-client.
 *
 * Media sama dengan claimState (Redis sentral `~/staging/docker`), client RESP
 * `node:net` (stdlib, allow-list supply-chain 0003).
 */
import { createHash } from "node:crypto";
import { redisSendCommand } from "./sso-claim-state";
import { log } from "../lib/logger";

const IDENTITY_KEY_PREFIX = "ulms:sso:identity:";

export interface IdentityRecord {
  clientId: string;
  emailPresent: boolean;
  name: string;
  needsReview: boolean;
}

export type IdentityResult =
  | { ok: true; record: IdentityRecord }
  | { ok: false; reason: "unavailable" };

/** hash(sub) — dipakai sebagai kunci & korelasi; sub mentah TIDAK keluar. */
export function identityKeyHash(sub: string): string {
  return createHash("sha256").update(sub).digest("hex");
}

function keyFor(subHash: string): string {
  return `${IDENTITY_KEY_PREFIX}${subHash}`;
}

function parseRecord(text: string): IdentityRecord | null {
  try {
    const value: unknown = JSON.parse(text);
    if (typeof value !== "object" || value === null) return null;
    const record = value as Record<string, unknown>;
    if (typeof record.clientId !== "string" || !record.clientId) return null;
    return {
      clientId: record.clientId,
      emailPresent: record.emailPresent === true,
      name: typeof record.name === "string" ? record.name : "",
      needsReview: record.needsReview === true,
    };
  } catch {
    return null;
  }
}

export async function readIdentity(
  redisUrl: string | undefined,
  subHash: string,
): Promise<IdentityResult> {
  try {
    const reply = await redisSendCommand(redisUrl, ["GET", keyFor(subHash)]);
    if (reply.reply === "nil") return { ok: false, reason: "unavailable" };
    const record = parseRecord(reply.text);
    if (!record) return { ok: false, reason: "unavailable" };
    return { ok: true, record };
  } catch {
    return { ok: false, reason: "unavailable" };
  }
}

/**
 * `SET key value NX` — atomik. Sudah ada → baca untuk pembanding client_id.
 * `clientId` lain = conflict (JANGAN auto-merge). Tidak pernah menulis/melakukan
 * log nilai email/sub; hanya flag `emailPresent` yang dicatat.
 */
export async function bindIdentityOnce(
  redisUrl: string | undefined,
  subHash: string,
  record: IdentityRecord,
): Promise<
  | { ok: true; conflict: boolean; record: IdentityRecord }
  | { ok: false; reason: "unavailable" }
> {
  const key = keyFor(subHash);
  try {
    const created = await redisSendCommand(redisUrl, [
      "SET",
      key,
      JSON.stringify(record),
      "NX",
    ]);
    if (created.reply === "value") {
      return { ok: true, conflict: false, record };
    }
    const existing = await readIdentity(redisUrl, subHash);
    if (!existing.ok) return existing;
    return {
      ok: true,
      conflict: existing.record.clientId !== record.clientId,
      record: existing.record,
    };
  } catch {
    log("warn", "sso.identity.unavailable", { reason: "redis-error" });
    return { ok: false, reason: "unavailable" };
  }
}
