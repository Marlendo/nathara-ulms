/**
 * SEC 0005 F-3 / PM-ULMS 0002 §6 — `/v1/*` = backend JSON (BUKAN HTML/307).
 *
 * Gerbang lama (401 tanpa token, 503 stub dengan token) DIGANTI guard
 * kanonis B-1 (`sso-guard.ts`): verifikasi JWT per-request, klaim
 * `admin` + `ULMS`, binding `client_id`, 401 `sso-failed` / 403 `forbidden`.
 * File ini dipertahankan sebagai titik impor kompatibilitas saja.
 */
export { mountSsoGuard as mountV1ContractGuard } from "./sso-guard";
