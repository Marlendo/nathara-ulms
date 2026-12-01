/**
 * SSO-MIGRATION (Model B final — redirect murni SSO Pusat).
 *
 * Tahap ini = KONSTANTA + STUB REFUSE saja (per plan/sa_ulms_0003_model_b_final.md
 * §3 + plan/sec_ulms_0003_model_b.md §2):
 * - NOL parsing/validasi JWT, NOL provision `supabase_sub`, NOL guard,
 *   NOL sesi `ulms-sso`. Semua endpoint validasi/provision/guard menjawab
 *   `503 { error: { code: "SSO_CONTRACT_PENDING" } }` sampai kontrak tertulis
 *   TODO-SSO-1..5 (+TODO-SSO-6 portal) tiba dari PM Production.
 * - `/login` (web + portal) = redirect MURNI ke SSO pusat. Satu-satunya bawaan
 *   app = parameter pulang `next` yang divalidasi murni-string via `safeNextPath`
 *   (regex exact S-06 adendum 0001; TANPA menyentuh token/klaim/sesi apa pun).
 */

export const SSO_PORTAL_URL = "https://sso.nathara.ac.id/";

export const SSO_CONTRACT_PENDING = "SSO_CONTRACT_PENDING" as const;

/** S-06 adendum 0001: pola exact path internal yang diizinkan sebagai `next`. */
export const SAFE_NEXT_RE = /^\/([A-Za-z0-9._~/-]*)$/;

/**
 * Validasi murni-string untuk parameter pulang `next` (S-06 + §2 sec_0003:
 * validasi DUA KALI — saat menempelkan ke redirect SSO DAN saat landing
 * pasca-handoff; fungsi ini dipakai di kedua titik, tanpa audit di sini
 * karena audit `sso.next.rejected` ditulis di sisi server saat kontrak tiba).
 * Input tak-valid → fallback (default `/dashboard` lab, `/portal` portal).
 */
export function safeNextPath(raw: unknown, fallback = "/dashboard"): string {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 2048) {
    return fallback;
  }
  if (raw.startsWith("//") || raw.includes("\\")) return fallback;
  const firstSlash = raw.indexOf("/", 1);
  const head = firstSlash === -1 ? raw : raw.slice(0, firstSlash);
  if (head.includes(":")) return fallback;
  if (!SAFE_NEXT_RE.test(raw)) return fallback;
  try {
    if (!SAFE_NEXT_RE.test(decodeURIComponent(raw))) return fallback;
  } catch {
    return fallback;
  }
  if (raw === "/") return fallback;
  return raw;
}

/** Body 503 statis untuk seluruh endpoint validasi/provision/guard (fail-closed). */
export function ssoRefuseBody() {
  return {
    error: {
      code: SSO_CONTRACT_PENDING,
      message:
        "Login SSO belum tersedia: kontrak SSO pusat belum final. Hubungi admin.",
    },
  };
}

/** URL redirect murni ke SSO pusat dengan `next` yang sudah divalidasi. */
export function ssoLoginUrl(next: unknown, fallback = "/dashboard"): string {
  const safe = safeNextPath(next, fallback);
  return `${SSO_PORTAL_URL}?next=${encodeURIComponent(safe)}`;
}
