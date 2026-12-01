/**
 * SSO-MIGRATION L-3 (Model B final): STUB SESI APP (web/lab).
 *
 * Satu-satunya sumber session-read dan fungsi identitas di app — pengganti
 * `@calibra-facil/auth/client` + `@calibra-facil/auth/error-messages`
 * (DILARANG impor keduanya dari kode app; sisa impornya = fail grep §1c).
 * NOL parsing/validasi JWT, NOL sesi, NOL provision:
 * - setiap baca sesi = tidak ada sesi (`data: null`, `isPending: false`),
 * - setiap aksi identitas (signOut, setActive, inviteMember, ...) = refuse
 *   `{ error: { message: SSO_SESSION_MESSAGE } }`,
 * - `checkRolePermission` = evaluasi murni via `/access` (otorisasi lapis-2,
 *   satu-satunya logika yang KEEP).
 *
 * Siap disambung ke sesi `ulms-sso` saat kontrak TODO-SSO-1..5 tiba dari
 * PM Production. Pengecualian tetap: `@calibra-facil/auth/access`
 * (otorisasi lapis-2) dan `@calibra-facil/auth/sso` (redirect + safeNext).
 */
import {
  roles,
  type PermissionCheck,
  type RoleName,
} from "@calibra-facil/auth/access";

/** Copy refuse tunggal: tanpa kontrak = tanpa sesi. */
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

export interface StubSessionUser {
  id: string;
  name: string;
  email: string;
  image?: string | null;
  emailVerified?: boolean | null;
}

export interface StubSession {
  id: string;
  userId: string;
  activeOrganizationId: string | null;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
}

export interface StubSessionData {
  user: StubSessionUser;
  session: StubSession;
}

export interface StubOrganizationMember {
  id: string;
  userId: string;
  role: string;
  createdAt: string;
  user?: {
    id: string;
    name: string;
    email: string;
    image?: string | null;
  } | null;
}

export interface StubOrganization {
  id: string;
  name: string;
  slug: string;
  type: string;
  members?: StubOrganizationMember[] | null;
  email?: string | null;
  phone?: string | null;
  cnpj?: string | null;
  logo?: string | null;
  accreditationActive?: boolean | null;
  accreditationNumber?: string | null;
  accreditationValidFrom?: string | null;
  accreditationValidUntil?: string | null;
}

export interface StubSessionRow {
  id: string;
  userId: string;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
  userAgent?: string | null;
  ipAddress?: string | null;
}

export interface StubInvitation {
  id: string;
  email: string;
  role: string;
  status: string;
  expiresAt: string;
  inviterId: string;
}

export interface StubMemberList {
  members: StubOrganizationMember[];
  total: number;
}

export interface SessionHookResult {
  data: StubSessionData | null;
  isPending: boolean;
  error: null;
}

/** Hook sesi: selalu tanpa sesi sampai kontrak SSO tiba. */
export function useSession(): SessionHookResult {
  return { data: null, isPending: false, error: null };
}

/** Hook organisasi aktif: selalu tanpa organisasi sampai kontrak SSO tiba. */
export function useActiveOrganization(): {
  data: StubOrganization | null;
  isPending: boolean;
  error: null;
} {
  return { data: null, isPending: false, error: null };
}

/** Hook daftar organisasi: selalu kosong sampai kontrak SSO tiba. */
export function useListOrganizations(): {
  data: StubOrganization[] | null;
  isPending: boolean;
  error: null;
} {
  return { data: null, isPending: false, error: null };
}

/** Scope organisasi aktif (switch-scope, cross-tab): selalu refuse. */
export const organization = {
  setActive: (...args: unknown[]) => { void args; return refuse<StubOrganization>(); },
};

/**
 * Klien identitas stub: SEMUA metode = refuse (tanpa sesi tidak ada operasi
 * identitas). Bentuk return = `{ data: null, error: { message } }` seperti
 * kontrak error-first yang dipakai call-site (`if (result.error) ...`).
 */
export const ssoAuthClient = {
  $store: {
    notify(_signal: string) {},
  },
  readAppSession: (...args: unknown[]) => { void args; return refuse<StubSessionData>(); },
  listSessions: (...args: unknown[]) => { void args; return refuse<StubSessionRow[]>(); },
  updateUser: (...args: unknown[]) => { void args; return refuse<StubSessionUser>(); },
  revokeSessions: (...args: unknown[]) => { void args; return refuse<null>(); },
  revokeOtherSessions: (...args: unknown[]) => { void args; return refuse<null>(); },
  organization: {
    update: (...args: unknown[]) => { void args; return refuse<StubOrganization>(); },
    removeMember: (...args: unknown[]) => { void args; return refuse<StubOrganizationMember>(); },
    listMembers: (...args: unknown[]) => { void args; return refuse<StubMemberList>(); },
    listInvitations: (...args: unknown[]) => { void args; return refuse<StubInvitation[]>(); },
    inviteMember: (...args: unknown[]) => { void args; return refuse<StubInvitation>(); },
    cancelInvitation: (...args: unknown[]) => { void args; return refuse<StubInvitation>(); },
    checkRolePermission: (input: {
      role: RoleName;
      permissions: PermissionCheck;
    }) => checkRolePermission(input.role, input.permissions),
  },
};

/** Satu baca sesi tanpa React (route guard): selalu tanpa sesi. */
export function readAppSession() {
  return refuse<StubSessionData>();
}

/** Keluar: tidak ada sesi untuk diakhiri — pemanggil navigasi ke /login. */
export function signOut() {
  return refuse<null>();
}

/**
 * Evaluasi izin murni via tabel peran `/access` (KEEP — otorisasi lapis-2,
 * tanpa sesi/identitas). Ganti 1:1 `checkRolePermission` Better Auth yang
 * hanya mengevaluasi peta peran statis.
 */
export function checkRolePermission(
  role: RoleName,
  permissions: PermissionCheck,
): boolean {
  try {
    switch (role) {
      case "owner":
        return roles.owner.authorize(permissions).success;
      case "admin":
        return roles.admin.authorize(permissions).success;
      case "technician":
        return roles.technician.authorize(permissions).success;
      case "operator":
        return roles.operator.authorize(permissions).success;
      case "client_user":
        return roles.client_user.authorize(permissions).success;
      case "member":
        return roles.member.authorize(permissions).success;
    }
  } catch {
    return false;
  }
}

/**
 * Pesan error auth untuk toast: semua kondisi = kontrak SSO pending
 * (tidak ada lagi kode alur login lama — semua rute login mati fase-1).
 */
export function translateAuthErrorMessage(
  message: string | null | undefined,
  fallback: string,
): string {
  void message;
  void fallback;
  return SSO_SESSION_MESSAGE;
}
