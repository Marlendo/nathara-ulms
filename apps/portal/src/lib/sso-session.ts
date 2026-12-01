/**
 * SSO-MIGRATION L-3 (Model B final): STUB SESI APP (portal klien).
 *
 * Satu-satunya sumber session-read dan fungsi identitas di portal —
 * pengganti `@calibra-facil/auth/client` + `@calibra-facil/auth/error-messages`
 * (DILARANG impor keduanya dari kode app; sisa impornya = fail grep §1c).
 * NOL parsing/validasi JWT, NOL sesi, NOL provision:
 * - setiap baca sesi = tidak ada sesi (`data: null`, `isPending: false`),
 * - setiap aksi identitas = refuse `{ error: { message } }`,
 *   guard `_authenticated/route.tsx` = selalu redirect `/login`.
 *
 * Siap disambung ke sesi `ulms-sso` saat kontrak TODO-SSO-1..5
 * (+TODO-SSO-6 portal) tiba dari PM Production.
 */
export const SSO_SESSION_MESSAGE =
  "Login SSO belum tersedia: kontrak SSO pusat belum final. Hubungi admin.";

export interface StubApiError {
  message: string;
}

export interface StubResult<T> {
  data: T | null;
  error: StubApiError | null;
}

async function refuse<T>(): Promise<StubResult<T>> {
  return { data: null, error: { message: SSO_SESSION_MESSAGE } };
}

export interface StubPortalUser {
  id: string;
  name: string;
  email: string;
  image?: string | null;
}

export interface StubPortalSession {
  id: string;
  userId: string;
  activeOrganizationId: string | null;
  expiresAt: string;
}

export interface StubPortalSessionData {
  user: StubPortalUser;
  session: StubPortalSession;
}

export interface StubPortalOrganization {
  id: string;
  name: string;
  slug: string;
  type: string;
}

/** Hook sesi portal: selalu tanpa sesi sampai kontrak SSO tiba. */
export function usePortalSession(): {
  data: StubPortalSessionData | null;
  isPending: boolean;
  error: null;
} {
  return { data: null, isPending: false, error: null };
}

/** Hook organisasi aktif portal: selalu tanpa organisasi. */
export function usePortalActiveOrganization(): {
  data: StubPortalOrganization | null;
  isPending: boolean;
  error: null;
} {
  return { data: null, isPending: false, error: null };
}

/** Hook daftar organisasi portal: selalu kosong. */
export function usePortalListOrganizations(): {
  data: StubPortalOrganization[] | null;
  isPending: boolean;
  error: null;
} {
  return { data: null, isPending: false, error: null };
}

/** Scope organisasi portal: selalu refuse (guard = redirect /login). */
export const portalOrganization = {
  setActive: (...args: unknown[]) => { void args; return refuse<StubPortalOrganization>(); },
};

/**
 * Klien identitas portal stub: SEMUA metode = refuse (tanpa sesi tidak ada
 * operasi identitas). Bentuk return = kontrak error-first call-site.
 */
export const ssoPortalClient = {
  updateUser: (...args: unknown[]) => { void args; return refuse<StubPortalUser>(); },
};

/** Satu baca sesi tanpa React (route guard): selalu tanpa sesi. */
export function getPortalSession() {
  return refuse<StubPortalSessionData>();
}

/** Keluar portal: tidak ada sesi — pemanggil navigasi ke /login. */
export function portalSignOut(...args: unknown[]) {
  void args;
  return refuse<null>();
}

/** Pesan error auth untuk toast: semua kondisi = kontrak SSO pending. */
export function translateAuthErrorMessage(
  message: string | null | undefined,
  fallback: string,
): string {
  void message;
  void fallback;
  return SSO_SESSION_MESSAGE;
}
