/**
 * SSO-MIGRATION L-4 (Model B final): PORTAL SERVICE ACCOUNT — pure-DB.
 *
 * NOL impor `@calibra-facil/auth` root / `lab-access` / `auth-emails`
 * (jalur login lama mati fase-1). Semua operasi = tulis DB langsung:
 * - ensurePortalServiceUser: insert user service bila belum ada (KEEP),
 * - createClientOrganizationAsServiceOwner: insert organization CLIENT +
 *   membership owner service langsung via drizzle (ganti
 *   `labAuth.api.createOrganization` Better Auth),
 * - createPortalInvitationAsService: tulis invitation row + LOG (email
 *   magic-link Better Auth MATI; kirim undangan nyata menunggu kontrak
 *   TODO-SSO-6 portal dari PM Production),
 * - enforce/cancel/remove: murni-DB (KEEP, tanpa perubahan perilaku).
 *
 * NOL parsing/validasi JWT, NOL sesi, NOL provision via auth.
 */
import { readAuthConfig, readOriginsConfig } from "@calibra-facil/config";
import {
  INTERNAL_ROLES,
  PORTAL_MANAGEABLE_MEMBER_ROLES,
  isPortalManageableMemberRole,
} from "@calibra-facil/auth/access";
// `db` below only touches the GLOBAL identity tables `user` and `organization`
// (no organization column, no policy); every statement on a tenant table of a
// CLIENT organization (`member`, `invitation`) goes through `orgDb(...).transaction`.
import { db } from "@calibra-facil/db";
import {
  invitation,
  member,
  organization,
  user,
} from "@calibra-facil/db/schema";
import { and, eq, lt, ne, or, type SQL } from "drizzle-orm";
import { getPortalBaseUrlForClientOrganization } from "../org";
import { portalBaseUrl } from "@calibra-facil/shared/public-urls";
import { orgDb } from "../../lib/org-db";
import { PortalServiceAccountError } from "../../lib/portal-service-account-error";
import { log } from "../../lib/logger";

const DEFAULT_INVITATION_EXPIRATION_SECONDS = 60 * 60 * 24 * 7; // 7 days

/**
 * Create the portal service account if it does not exist yet. Client
 * organizations are owned by this user, so the portal cannot work without it;
 * `init` calls this so no install inserts it by hand.
 */
export async function ensurePortalServiceUser(): Promise<{
  id: string;
  created: boolean;
}> {
  const userId = getPortalServiceUserId();
  const inserted = await db
    .insert(user)
    .values({
      id: userId,
      name: "Conta de serviço do portal",
      // .invalid is reserved (RFC 2606): this account can never receive mail,
      // so nobody can sign in as it.
      email: `${userId}@calibrafacil.invalid`,
      emailVerified: true,
    })
    .onConflictDoNothing()
    .returning();

  return { id: userId, created: inserted.length > 0 };
}

function getPortalServiceUserId(): string {
  const userId = readAuthConfig().portalServiceUserId;
  if (!userId) {
    throw new PortalServiceAccountError(
      "PORTAL_SERVICE_USER_ID nao configurado",
      500,
      "PORTAL_SERVICE_USER_NOT_CONFIGURED",
    );
  }
  return userId;
}

function getInvitationExpirationSeconds(): number {
  return (
    readAuthConfig().portalInvitationExpiresIn ??
    DEFAULT_INVITATION_EXPIRATION_SECONDS
  );
}

function getPortalAppUrlFallback(): string {
  const origins = readOriginsConfig();
  const explicit = origins.portalAppUrl;
  if (explicit) {
    return explicit.replace(/\/+$/, "");
  }

  const appUrl = origins.appUrl;
  if (appUrl) {
    try {
      const url = new URL(appUrl);
      const isLocalHost =
        url.hostname === "localhost" ||
        url.hostname === "127.0.0.1" ||
        /^\d{1,3}(?:\.\d{1,3}){3}$/.test(url.hostname);

      if (!isLocalHost) {
        // Convention: the portal lives on the "portal." subdomain of the app.
        return `${url.protocol}//portal.${url.hostname.replace(/^www\./, "")}`;
      }

      url.port = "5174";
      return url.toString().replace(/\/+$/, "");
    } catch {
      // Fall through to the environment default below.
    }
  }

  return portalBaseUrl();
}

async function getInvitationUrl(
  organizationId: string,
  invitationId: string,
): Promise<string> {
  const baseUrl =
    (await getPortalBaseUrlForClientOrganization(organizationId).catch(
      () => null,
    )) ?? getPortalAppUrlFallback();

  return `${baseUrl}/accept-invite?token=${invitationId}`;
}

async function getPortalServiceUser() {
  const serviceUserId = getPortalServiceUserId();
  const [serviceUser] = await db
    .select({ id: user.id, name: user.name, email: user.email })
    .from(user)
    .where(eq(user.id, serviceUserId))
    .limit(1);

  if (!serviceUser) {
    throw new PortalServiceAccountError(
      "Usuario de servico do portal nao encontrado",
      500,
      "PORTAL_SERVICE_USER_NOT_FOUND",
    );
  }

  return serviceUser;
}

async function sendPortalInvitationEmail(params: {
  invitationId: string;
  organizationId: string;
  recipientEmail: string;
  organizationName: string;
  role: string;
  inviterName: string;
  inviterEmail: string;
}) {
  // SSO-MIGRATION L-4: pengiriman undangan via jalur login lama DIMATIKAN
  // fase-1. Baris invitation sudah tertulis di DB oleh pemanggil; tautan
  // klaim dicatat untuk operator sampai kontrak TODO-SSO-6 tiba (saat itu
  // email SSO portal dikirim via SMTP real, bukan via penyedia login lama).
  const invitationUrl = await getInvitationUrl(
    params.organizationId,
    params.invitationId,
  );
  log("warn", "sso.refused_no_contract", {
    surface: "portal-service-account",
    reason: "portal invitation email skipped until TODO-SSO-6",
    organizationId: params.organizationId,
    invitationId: params.invitationId,
  });
  void invitationUrl;
}

/**
 * Pure-DB CLIENT organization creation owned by the portal service account.
 * Mengganti `labAuth.api.createOrganization` (jalur login lama, mati fase-1):
 * insert langsung ke tabel `organization` + membership `owner` service.
 */
export async function createClientOrganizationAsServiceOwner(params: {
  name: string;
  slug: string;
  /** Stored with the organization (`metadata` column, JSON string). */
  metadata?: Record<string, unknown>;
}) {
  // Validasi service account ada (membership owner ditulis enforce di bawah).
  await getPortalServiceUser();

  // Slug unik: coba slug awal lalu suffix sampai 50x (pola yang sama dengan
  // provisioning lab lama, tanpa memanggil penyedia login).
  let resolvedSlug = params.slug;
  let organizationId: string | null = null;
  for (let attempt = 1; attempt <= 50; attempt += 1) {
    const candidate =
      attempt === 1 ? resolvedSlug : `${params.slug}-${attempt}`;
    // oxlint-disable-next-line eslint(no-await-in-loop) -- slug unik dicek sekuensial, suffix berikut tergantung hasil cek ini.
    const existing = await db.query.organization.findFirst({
      where: eq(organization.slug, candidate),
    });
    if (existing) continue;
    resolvedSlug = candidate;
    organizationId = crypto.randomUUID();
    // oxlint-disable-next-line eslint(no-await-in-loop) -- insert setelah cek unik lolos, satu kali per percobaan.
    await db.insert(organization).values({
      id: organizationId,
      name: params.name,
      slug: resolvedSlug,
      type: "CLIENT",
      metadata: params.metadata ? JSON.stringify(params.metadata) : null,
      createdAt: new Date(),
    });
    break;
  }

  if (!organizationId) {
    throw new PortalServiceAccountError(
      "Nao foi possivel gerar um slug disponivel para a organizacao",
      409,
      "CLIENT_ORG_SLUG_CONFLICT",
    );
  }

  const created = { id: organizationId };

  await enforceClientPortalMembershipBoundary(created.id);

  // Bentuk return kompatibel pemanggil lama (`orgResult.id` + `.type`).
  return { id: created.id, type: "CLIENT" as const };
}

export async function enforceClientPortalMembershipBoundary(
  organizationId: string,
) {
  const serviceUser = await getPortalServiceUser();

  const [org] = await db
    .select({ id: organization.id, type: organization.type })
    .from(organization)
    .where(eq(organization.id, organizationId))
    .limit(1);

  if (!org || org.type !== "CLIENT") {
    return {
      serviceOwnerAdded: false,
      serviceOwnerPromoted: false,
      removedInternalMembers: 0,
    };
  }

  // `member` rows of a CLIENT organization carry that organization as their own
  // tenant column, so the client organization is the one the transaction names.
  return orgDb(organizationId).transaction(async (clientOrg) => {
    const [existingServiceMembership] = await clientOrg
      .select({ id: member.id, role: member.role })
      .from(member)
      .where(eq(member.userId, serviceUser.id))
      .limit(1);

    let serviceOwnerAdded = false;
    let serviceOwnerPromoted = false;

    if (!existingServiceMembership) {
      await clientOrg.insert(member).values({
        id: crypto.randomUUID(),
        organizationId,
        userId: serviceUser.id,
        role: "owner",
        createdAt: new Date(),
      });
      serviceOwnerAdded = true;
    } else if (existingServiceMembership.role !== "owner") {
      await clientOrg
        .update(member)
        .set({ role: "owner" })
        .where(eq(member.id, existingServiceMembership.id));
      serviceOwnerPromoted = true;
    }

    const removableInternalRoleConditions: Array<SQL<unknown>> =
      INTERNAL_ROLES.map((role) => eq(member.role, role));

    const removedMembers = await clientOrg
      .delete(member)
      .where(
        and(
          ne(member.userId, serviceUser.id),
          or(...removableInternalRoleConditions),
        ),
      )
      .returning();

    return {
      serviceOwnerAdded,
      serviceOwnerPromoted,
      removedInternalMembers: removedMembers.length,
    };
  });
}

export async function createPortalInvitationAsService(params: {
  organizationId: string;
  email: string;
  role?: string | null;
}) {
  const serviceUser = await getPortalServiceUser();
  const normalizedEmail = params.email.trim().toLowerCase();
  const role = params.role || PORTAL_MANAGEABLE_MEMBER_ROLES[0];

  if (!isPortalManageableMemberRole(role)) {
    throw new PortalServiceAccountError(
      "Funcao de convite invalida para portal",
      400,
      "INVALID_PORTAL_INVITE_ROLE",
    );
  }

  const [org] = await db
    .select({
      id: organization.id,
      name: organization.name,
      type: organization.type,
    })
    .from(organization)
    .where(eq(organization.id, params.organizationId))
    .limit(1);

  if (!org || org.type !== "CLIENT") {
    throw new PortalServiceAccountError(
      "Organizacao de cliente nao encontrada",
      404,
      "CLIENT_ORG_NOT_FOUND",
    );
  }

  // The membership and invitation rows of a CLIENT organization carry that
  // organization as their tenant column; the e-mail goes out after the commit.
  const { invitationId, expiresAt } = await orgDb(
    params.organizationId,
  ).transaction(async (clientOrg) => {
    const [existingMember] = await clientOrg
      .select({ id: member.id })
      .from(member)
      .innerJoin(user, eq(member.userId, user.id))
      .where(eq(user.email, normalizedEmail))
      .limit(1);

    if (existingMember) {
      throw new PortalServiceAccountError(
        "Usuario ja e membro do portal",
        409,
        "PORTAL_USER_ALREADY_MEMBER",
      );
    }

    await clientOrg
      .update(invitation)
      .set({ status: "expired" })
      .where(
        and(
          eq(invitation.email, normalizedEmail),
          eq(invitation.status, "pending"),
          lt(invitation.expiresAt, new Date()),
        ),
      );

    const [pendingInvitation] = await clientOrg
      .select({ id: invitation.id })
      .from(invitation)
      .where(
        and(
          eq(invitation.email, normalizedEmail),
          eq(invitation.status, "pending"),
        ),
      )
      .limit(1);

    if (pendingInvitation) {
      throw new PortalServiceAccountError(
        "Ja existe um convite pendente para este email",
        409,
        "INVITATION_ALREADY_PENDING",
      );
    }

    const createdInvitationId = crypto.randomUUID();
    const createdAt = new Date();
    const invitationExpiresAt = new Date(
      createdAt.getTime() + getInvitationExpirationSeconds() * 1000,
    );

    await clientOrg.insert(invitation).values({
      id: createdInvitationId,
      organizationId: params.organizationId,
      email: normalizedEmail,
      role,
      status: "pending",
      expiresAt: invitationExpiresAt,
      createdAt,
      inviterId: serviceUser.id,
    });

    return {
      invitationId: createdInvitationId,
      expiresAt: invitationExpiresAt,
    };
  });

  await sendPortalInvitationEmail({
    invitationId,
    organizationId: params.organizationId,
    recipientEmail: normalizedEmail,
    organizationName: org.name,
    role,
    inviterName: serviceUser.name,
    inviterEmail: serviceUser.email,
  });

  return {
    id: invitationId,
    email: normalizedEmail,
    role,
    expiresAt,
  };
}

export async function cancelPortalInvitationAsService(params: {
  invitationId: string;
  organizationId: string;
}) {
  const [updated] = await orgDb(params.organizationId).transaction((tx) =>
    tx
      .update(invitation)
      .set({ status: "canceled" })
      .where(
        and(
          eq(invitation.id, params.invitationId),
          eq(invitation.status, "pending"),
        ),
      )
      .returning(),
  );

  if (!updated) {
    throw new PortalServiceAccountError(
      "Convite nao encontrado ou ja finalizado",
      400,
      "INVITATION_NOT_PENDING",
    );
  }

  return updated;
}

export async function removePortalMemberAsService(params: {
  memberId: string;
  organizationId: string;
}) {
  return orgDb(params.organizationId).transaction(async (clientOrg) => {
    const [target] = await clientOrg
      .select({ id: member.id, role: member.role })
      .from(member)
      .where(eq(member.id, params.memberId))
      .limit(1);

    if (!target) {
      throw new PortalServiceAccountError(
        "Membro nao encontrado",
        404,
        "MEMBER_NOT_FOUND",
      );
    }

    if (!isPortalManageableMemberRole(target.role)) {
      throw new PortalServiceAccountError(
        "Apenas usuarios externos do portal podem ser removidos por esta operacao",
        403,
        "MEMBER_NOT_MANAGEABLE",
      );
    }

    const [deleted] = await clientOrg
      .delete(member)
      .where(eq(member.id, target.id))
      .returning();

    if (!deleted) {
      throw new PortalServiceAccountError(
        "Membro nao encontrado",
        404,
        "MEMBER_NOT_FOUND",
      );
    }

    return deleted;
  });
}
