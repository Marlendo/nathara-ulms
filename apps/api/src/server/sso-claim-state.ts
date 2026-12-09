/**
 * SSO (B) F-4 — `claimState` SERVER-SIDE (bukan cookie).
 *
 * Media: Redis SENTRAL (`ULMS_REDIS_URL`, `${ULMS_REDIS_URL:-}` di compose),
 * BUKAN service Redis per-app. Client RESP memakai `node:net` (stdlib) —
 * NOL dependency baru (allow-list supply-chain 0003, SA-0006 §8).
 *
 * Aturan mengikat (sa_ulms_0006_adendum.md §4):
 * - key = `ulms:sso:claim:{hash}` — hash SHA-256(state + sub), TANPA nilai
 *   mentah di key maupun di log;
 * - pembuatan atomik `SET <key> 1 NX EX 60` → sudah ada = replay (403);
 * - konsumsi atomik `GETDEL <key>` SEBELUM tukar code → ada = klaim sekali
 *   pakai (ok), tidak ada = replay (403).
 *
 * SELuruh log di file ini memakai reason dari daftar TETAP. TIDAK ADA
 * `state`/`sub`/`supabase_sub`/query/body/email/key/token yang dicetak (F-9).
 */
import { createHash } from "node:crypto";
import { createConnection } from "node:net";
import { log } from "../lib/logger";

export const CLAIM_KEY_PREFIX = "ulms:sso:claim:";
export const CLAIM_TTL_SECONDS = 60;
const REDIS_COMMAND_TIMEOUT_MS = 3000;

export type ClaimOutcome = "ok" | "replay" | "unavailable";

type Reply = "value" | "nil" | "error";

/** Balasan RESP + teks (teks HANYA dipakai internally, TIDAK pernah di-log). */
export type RedisReply = { reply: Reply; text: string };

/** Korelasi debug HANYA via hash — keduanya tidak pernah ikut ke log. */
export function claimStorageKey(state: string, sub: string): string {
  const digest = createHash("sha256")
    .update(state)
    .update("\u0000")
    .update(sub)
    .digest("hex");
  return `${CLAIM_KEY_PREFIX}${digest}`;
}

/**
 * Key saat callback belum punya `sub` (validasi JWT masih STOP B-1).
 * Marker ini BUKAN klaim kontrak: setelah B-1 tertulis, pakai
 * `claimStorageKey(state, sub)` — jangan pernah menyimpan `sub` ke log.
 */
export function preTokenClaimKey(state: string): string {
  return claimStorageKey(state, "pre-token");
}

function encodeCommand(args: readonly string[]): string {
  const parts = args.map(
    (arg) => `$${Buffer.byteLength(arg)}\r\n${arg}\r\n`,
  );
  return `*${args.length}\r\n${parts.join("")}`;
}

/** Parser RESP minimal: +simple, -error, :integer, $bulk (termasuk `$-1`). */
function firstReply(
  buffer: Buffer,
): (RedisReply & { consumed: number }) | null {
  const end = buffer.indexOf("\r\n");
  if (end === -1) return null;
  const marker = buffer[0];
  if (marker === 0x2b || marker === 0x3a) {
    return {
      reply: "value",
      text: buffer.subarray(1, end).toString("utf8"),
      consumed: end + 2,
    };
  }
  if (marker === 0x2d) return { reply: "error", text: "", consumed: end + 2 };
  if (marker === 0x24) {
    const length = Number(buffer.subarray(1, end).toString("ascii"));
    if (!Number.isFinite(length) || length < 0) {
      return { reply: "nil", text: "", consumed: end + 2 };
    }
    const total = end + 2 + length + 2;
    if (buffer.length < total) return null;
    return {
      reply: "value",
      text: buffer.subarray(end + 2, end + 2 + length).toString("utf8"),
      consumed: total,
    };
  }
  return { reply: "error", text: "", consumed: end + 2 };
}

type RedisTarget = { host: string; port: number; password?: string };

function redisTarget(url: string): RedisTarget {
  const parsed = new URL(url);
  if (parsed.protocol !== "redis:") throw new Error("unsupported-protocol");
  if (!parsed.hostname) throw new Error("invalid-target");
  return {
    host: parsed.hostname,
    port: parsed.port ? Number(parsed.port) : 6379,
    ...(parsed.password
      ? { password: decodeURIComponent(parsed.password) }
      : {}),
  };
}

/** Satu perintah per koneksi: atomik, tanpa pipeline, tanpa state bersama. */
export function redisSendCommand(
  url: string | undefined,
  args: readonly string[],
): Promise<RedisReply> {
  if (!url || url.trim() === "") {
    return Promise.reject(new Error("redis-unconfigured"));
  }
  let target: RedisTarget;
  try {
    target = redisTarget(url);
  } catch {
    return Promise.reject(new Error("invalid-target"));
  }

  return new Promise<RedisReply>((resolve, reject) => {
    const socket = createConnection({
      host: target.host,
      port: target.port,
    });
    let buffer = Buffer.alloc(0);
    let authPending = target.password ? 1 : 0;
    let settled = false;

    const finish = (kind: "resolve" | "reject", value: RedisReply | Error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (kind === "resolve") resolve(value as RedisReply);
      else reject(value as Error);
    };

    socket.setTimeout(REDIS_COMMAND_TIMEOUT_MS);
    socket.on("connect", () => {
      const commands = target.password
        ? [["AUTH", target.password], [...args]]
        : [[...args]];
      socket.write(commands.map(encodeCommand).join(""));
    });
    socket.on("data", (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      for (;;) {
        const parsed = firstReply(buffer);
        if (!parsed) return;
        buffer = buffer.subarray(parsed.consumed);
        if (parsed.reply === "error") {
          finish("reject", new Error("redis-error"));
          return;
        }
        if (authPending > 0) {
          authPending -= 1;
          continue;
        }
        finish("resolve", { reply: parsed.reply, text: parsed.text });
        return;
      }
    });
    socket.on("timeout", () => finish("reject", new Error("redis-timeout")));
    socket.on("error", () => finish("reject", new Error("redis-error")));
    socket.on("close", () => finish("reject", new Error("redis-closed")));
  });
}

/** Daftar tertutup reason — TIDAK pernah menyalin pesan error mentah. */
function reasonOf(error: unknown): string {
  const allowed = new Set([
    "redis-unconfigured",
    "invalid-target",
    "unsupported-protocol",
    "redis-timeout",
    "redis-error",
    "redis-closed",
  ]);
  const raw = error instanceof Error ? error.message : "";
  return allowed.has(raw) ? raw : "redis-error";
}

function unavailable(reason: string): ClaimOutcome {
  log("warn", "sso.claim.unavailable", { reason, keyPrefix: CLAIM_KEY_PREFIX });
  return "unavailable";
}

/** `SET key 1 NX EX 60` — gagal-set = replay; Redis kosong = 503 jujur. */
export async function createClaimOnce(
  redisUrl: string | undefined,
  key: string,
): Promise<ClaimOutcome> {
  try {
    const reply = await redisSendCommand(redisUrl, [
      "SET",
      key,
      "1",
      "NX",
      "EX",
      String(CLAIM_TTL_SECONDS),
    ]);
    if (reply.reply === "value") return "ok";
    log("warn", "sso.callback.replay", {
      reason: "claim-exists",
      keyPrefix: CLAIM_KEY_PREFIX,
    });
    return "replay";
  } catch (error) {
    return unavailable(reasonOf(error));
  }
}

/**
 * `GETDEL key` — konsumsi atomik SEBELUM tukar code (SIMRS (a)).
 * F-1: login sudah `SET NX EX 60` dengan kunci ini. ADA = klaim valid,
 * dihapus sekali pakai; TIDAK ADA (sudah dikonsumsi / kedua kalinya) = replay.
 */
export async function consumeClaimOnce(
  redisUrl: string | undefined,
  key: string,
): Promise<ClaimOutcome> {
  try {
    const reply = await redisSendCommand(redisUrl, ["GETDEL", key]);
    if (reply.reply === "value") return "ok";
    log("warn", "sso.callback.replay", {
      reason: "claim-absent",
      keyPrefix: CLAIM_KEY_PREFIX,
    });
    return "replay";
  } catch (error) {
    return unavailable(reasonOf(error));
  }
}
