/**
 * SSO (B) F-2 — ekstraksi field token hasil `POST {SSO_TOKEN_URL}`.
 *
 * Putusan mengikat (sa_ulms_0006_adendum.md §2): baca HANYA
 * `body.access_token`. `id_token` DITOLAK untuk keputusan otorisasi (JWT OIDC
 * untuk klien, bukan access token; desain D-1 TANPA AUD tidak mengikatnya).
 * Alias field lain HANYA boleh dibaca bila B-1 tertulis menyebutnya resmi —
 * sampai itu kode ini TIDAK membacanya (fail-closed).
 *
 * NOL nilai di log: audit hanya event + reason tetap (F-9).
 */
import { log } from "../lib/logger";

export type AccessTokenRead =
  | { ok: true; accessToken: string }
  | { ok: false; reason: "id_token_only" | "missing_access_token" | "invalid_body" };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

export function readAccessToken(body: unknown): AccessTokenRead {
  if (!isRecord(body)) {
    log("warn", "sso.token.no_access_token", { reason: "invalid_body" });
    return { ok: false, reason: "invalid_body" };
  }

  const accessToken = Reflect.get(body, "access_token");
  if (typeof accessToken === "string" && accessToken.length > 0) {
    return { ok: true, accessToken };
  }

  // TANPA `service_role`, TANPA fallback ke field lain, TANPA nilai di log.
  const idToken = Reflect.get(body, "id_token");
  const reason = typeof idToken === "string" ? "id_token_only" : "missing_access_token";
  log("warn", "sso.token.no_access_token", { reason });
  return { ok: false, reason };
}
