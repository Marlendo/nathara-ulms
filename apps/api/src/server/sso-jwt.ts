/**
 * SSO (B-1.4 / D-1) — verifikasi `access_token` RS256 via JWKS pusat.
 *
 * - HANYA access_token yang diverifikasi di sini (`id_token` DITOLAK di
 *   `sso-token-field.ts` sebelum sampai ke modul ini — F-2).
 * - Cache HANYA KUNCI (JWKS, TTL env-driven 10 mnt). DECISION identitas
 *   DIHITUNG ULANG per-request (JANGAN cache decision).
 * - `iss` exact · `exp` dengan skew ±60 dtk · `kid` == pin · RS256 ·
 *   `sub` wajib. `aud` TIDAK dipakai sebagai alasan tolak (D-1); pembandingan
 *   `azp`/`client_id`/`aud` ada di `sso-claims.ts` (403, bukan 401).
 *
 * TIDAK ADA token/key/sub/email/iss/kid yang ditulis ke log — reason tetap.
 */
import { createPublicKey, verify, type KeyObject } from "node:crypto";
import { log } from "../lib/logger";
import {
  jwtContractFromEnv,
  type Env,
  type JwtVerificationContract,
} from "./sso-contract";

interface Jwk {
  kty?: string;
  kid?: string;
  alg?: string;
  use?: string;
  n?: string;
  e?: string;
}

export interface VerifiedClaims {
  sub: string;
  role: unknown;
  scopes: unknown;
  azp: unknown;
  clientId: unknown;
  aud: unknown;
  accessToken: string;
}

export type JwtResult =
  | { ok: true; claims: VerifiedClaims }
  | {
      ok: false;
      reason:
        | "contract-pending"
        | "jwks-fetch-fail"
        | "malformed"
        | "alg"
        | "kid"
        | "issuer"
        | "expired"
        | "not-yet-valid"
        | "signature"
        | "sub-missing"
        | "key-unavailable";
      http: 401 | 503;
    };

type CachedKeys = { url: string; keys: Map<string, KeyObject>; at: number };
let keyCache: CachedKeys | null = null;
const JWKS_TIMEOUT_MS = 5_000;

function fail(
  reason: Exclude<JwtResult, { ok: true }>["reason"],
  http: 401 | 503,
): JwtResult {
  log("warn", "sso-auth-reject", {
    reason: `jwt-invalid:${reason}`,
    phase: "jwt",
  });
  return { ok: false, reason, http };
}

function decodePart(part: string): Buffer | null {
  try {
    return Buffer.from(part, "base64url");
  } catch {
    return null;
  }
}

function parseJson(buffer: Buffer): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(buffer.toString("utf8"));
    if (typeof value !== "object" || value === null) return null;
    return value as Record<string, unknown>;
  } catch {
    return null;
  }
}

/** DER SPKI fallback bila runtime tidak menerima `format:"jwk"` (tetap stdlib). */
function derLength(size: number): Buffer {
  if (size < 0x80) return Buffer.from([size]);
  const bytes: number[] = [];
  let remaining = size;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derInteger(value: Buffer): Buffer {
  let start = 0;
  while (start < value.length - 1 && value[start] === 0) start += 1;
  let body = value.subarray(start);
  if ((body[0] ?? 0) & 0x80) body = Buffer.concat([Buffer.from([0]), body]);
  return Buffer.concat([
    Buffer.from([0x02]),
    derLength(body.length),
    body,
    // `body` sudah Buffer;concat di atas — tidak ada trailer tambahan.
  ]);
}

function publicKeyFromJwk(jwk: Jwk): KeyObject | null {
  if (!jwk.n || !jwk.e) return null;
  try {
    return createPublicKey({
      key: { kty: "RSA", n: jwk.n, e: jwk.e },
      format: "jwk",
    });
  } catch {
    try {
      const n = derInteger(Buffer.from(jwk.n, "base64url"));
      const e = derInteger(Buffer.from(jwk.e, "base64url"));
      const rsaSequence = Buffer.concat([n, e]);
      const bitString = Buffer.concat([
        Buffer.from([0x03]),
        derLength(rsaSequence.length + 1),
        Buffer.from([0x00]),
        rsaSequence,
      ]);
      const algorithm = Buffer.from(
        "300d06092a864886f70d0101010500",
        "hex",
      );
      const outer = Buffer.concat([algorithm, bitString]);
      return createPublicKey({
        key: Buffer.concat([
          Buffer.from([0x30]),
          derLength(outer.length),
          outer,
        ]),
        format: "der",
        type: "spki",
      });
    } catch {
      return null;
    }
  }
}

async function loadKeys(contract: JwtVerificationContract): Promise<Map<string, KeyObject> | null> {
  const now = Date.now();
  if (keyCache && keyCache.url === contract.jwksUrl && now - keyCache.at < contract.jwksTtlMs) {
    return keyCache.keys;
  }
  let response: Response;
  try {
    response = await fetch(contract.jwksUrl, {
      headers: contract.anonKey ? { apikey: contract.anonKey } : {},
      signal: AbortSignal.timeout(JWKS_TIMEOUT_MS),
    });
  } catch {
    return null;
  }
  if (!response.ok) return null;
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    return null;
  }
  if (typeof body !== "object" || body === null) return null;
  const list = Reflect.get(body as Record<string, unknown>, "keys");
  if (!Array.isArray(list)) return null;
  const keys = new Map<string, KeyObject>();
  for (const item of list) {
    if (typeof item !== "object" || item === null) continue;
    const jwk = item as Jwk;
    if (jwk.kty !== "RSA" || !jwk.kid) continue;
    const key = publicKeyFromJwk(jwk);
    if (key) keys.set(jwk.kid, key);
  }
  if (keys.size === 0) return null;
  keyCache = { url: contract.jwksUrl, keys, at: now };
  return keys;
}

/** Dipakai test untuk isolasi cache antar-skenario. */
export function resetJwksCacheForTests() {
  keyCache = null;
}

export async function verifySsoAccessToken(
  contract: JwtVerificationContract | null,
  token: string,
): Promise<JwtResult> {
  if (!contract || !token) return fail("contract-pending", 503);

  const parts = token.split(".");
  if (parts.length !== 3) return fail("malformed", 401);
  const [headerPart, payloadPart, signaturePart] = parts as [string, string, string];
  const headerBuffer = decodePart(headerPart);
  const payloadBuffer = decodePart(payloadPart);
  const signature = decodePart(signaturePart);
  if (!headerBuffer || !payloadBuffer || !signature || signature.length === 0) {
    return fail("malformed", 401);
  }
  const header = parseJson(headerBuffer);
  const payload = parseJson(payloadBuffer);
  if (!header || !payload) return fail("malformed", 401);

  // `kid` pin: tolak SEBELUM fetch JWKS (kompensasi D-1).
  if (header.alg !== "RS256") return fail("alg", 401);
  if (header.kid !== contract.kidPin) return fail("kid", 401);

  if (payload.iss !== contract.issuer) return fail("issuer", 401);
  const exp = payload.exp;
  if (typeof exp !== "number" || !Number.isFinite(exp)) {
    return fail("malformed", 401);
  }
  const skew = contract.clockSkewS;
  const nowS = Math.floor(Date.now() / 1000);
  if (nowS - skew >= exp) return fail("expired", 401);
  const nbf = payload.nbf;
  if (typeof nbf === "number" && nowS + skew < nbf) {
    return fail("not-yet-valid", 401);
  }
  const sub = payload.sub;
  if (typeof sub !== "string" || sub.length === 0) {
    return fail("sub-missing", 401);
  }

  const keys = await loadKeys(contract);
  if (!keys) return fail("jwks-fetch-fail", 503);
  const key = keys.get(contract.kidPin);
  if (!key) return fail("key-unavailable", 401);

  const signed = Buffer.from(`${headerPart}.${payloadPart}`, "ascii");
  let valid = false;
  try {
    valid = verify("RSA-SHA256", signed, key, signature);
  } catch {
    valid = false;
  }
  if (!valid) return fail("signature", 401);

  return {
    ok: true,
    claims: {
      sub,
      role: payload.role,
      scopes: payload.scopes,
      azp: payload.azp,
      clientId: payload.client_id,
      aud: payload.aud,
      accessToken: token,
    },
  };
}

/** Helper pemanggil: kontrak dari env (kosong = 503 jujur). */
export async function verifyFromEnv(env: Env, token: string): Promise<JwtResult> {
  return verifySsoAccessToken(jwtContractFromEnv(env), token);
}
