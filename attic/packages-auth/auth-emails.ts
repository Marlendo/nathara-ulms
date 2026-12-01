/**
 * SSO-MIGRATION M-2 (K14): seluruh mail-untuk-login (OTP/magic-link/
 * setup/claim/reset/konfirmasi/invite-bertoken) DIMATIKAN di bawah —
 * tiap `deliver*` melempar refuse fail-closed. Helper brand lab
 * (`createLabEmailBrand`, dipakai alur notifikasi pasca-login) KEEP.
 */

import { type EmailBrand } from "@calibra-facil/email";
import { readEnv } from "./auth-env";
import { readOriginsConfig } from "@calibra-facil/config";

// Sender used when neither RESEND_FROM_EMAIL nor EMAIL_FROM is configured. The
// SSO-MIGRATION: tidak ada pengirim default di lapisan identitas fase-1 —
// alamat pengirim diputuskan di lapisan notifikasi (SMTP real, M-4).

function getEmailLogoSrc(): string {
  const explicitLogoUrl = readEnv("EMAIL_LOGO_URL");
  if (explicitLogoUrl) return explicitLogoUrl;

  return `${readOriginsConfig().appBaseUrl}/logo192.png`;
}

export function emailNotConfiguredError(what: string): Error {
  return new Error(
    `E-mail is not configured (set SMTP_HOST or RESEND_API_KEY); cannot send ${what}`,
  );
}

function formatLabAddress(lab: {
  street: string | null;
  number: string | null;
  complement: string | null;
  neighbourhood: string | null;
  city: string | null;
  state: string | null;
  cep: string | null;
}): string | undefined {
  const streetLine = [lab.street, lab.number, lab.complement]
    .filter(Boolean)
    .join(", ");
  const cityLine = [
    lab.neighbourhood,
    [lab.city, lab.state].filter(Boolean).join(" - "),
    lab.cep ? `CEP ${lab.cep}` : undefined,
  ]
    .filter(Boolean)
    .join(", ");
  const address = [streetLine, cityLine].filter(Boolean).join(" · ");

  return address || undefined;
}

export function createLabEmailBrand(lab: {
  name: string;
  logo: string | null;
  cnpj: string | null;
  accreditationNumber: string | null;
  accreditationBody: string | null;
  street: string | null;
  number: string | null;
  complement: string | null;
  neighbourhood: string | null;
  city: string | null;
  state: string | null;
  cep: string | null;
  phone: string | null;
  email: string | null;
  website: string | null;
}): EmailBrand {
  const accreditation = [lab.accreditationBody, lab.accreditationNumber]
    .filter(Boolean)
    .join(" ");
  const legalLines = [
    lab.cnpj ? `CNPJ ${lab.cnpj}` : undefined,
    accreditation ? `Acreditação ${accreditation}` : undefined,
    formatLabAddress(lab),
    lab.phone ? `Telefone: ${lab.phone}` : undefined,
  ].filter((line): line is string => Boolean(line));

  return {
    name: lab.name,
    logoSrc: lab.logo ?? getEmailLogoSrc(),
    footerLegalLines: legalLines,
    supportEmail: lab.email ?? undefined,
    website: lab.website ?? undefined,
    isWhiteLabel: true,
  };
}

/**
 * SSO-MIGRATION M-2 (K14): seluruh mail-untuk-login (OTP/magic-link/
 * setup/claim/reset/konfirmasi/invite-bertoken) DIMATIKAN — panggilannya
 * melempar refuse fail-closed. Mail notifikasi pasca-login (SMTP real)
 * TIDAK lewat fungsi-fungsi ini.
 */
function ssoMailRefuse(what: string): never {
  throw new Error(
    `[SSO_CONTRACT_PENDING] mail-untuk-login dimatikan fase-1: ${what}`,
  );
}

/* SSO-MIGRATION: stub refuse — dokumentasi perilaku lama dihapus bersama
 * kode pengirimnya (fase auth akan menghapus fungsi ini bila tak dipakai). */
export async function deliverPortalInvitationEmail(input: Record<string, unknown>): Promise<void> {
  void input;
  ssoMailRefuse("deliverPortalInvitationEmail");
}

/**
 * The portal login link stays on the platform sender on purpose: auth mail is
 * the most deliverability-sensitive.
 */
export async function deliverPortalMagicLinkEmail(input: Record<string, unknown>): Promise<void> {
  void input;
  ssoMailRefuse("deliverPortalMagicLinkEmail");
}

export async function deliverLabMagicLinkEmail(input: Record<string, unknown>): Promise<void> {
  void input;
  ssoMailRefuse("deliverLabMagicLinkEmail");
}

export async function deliverLabOtpEmail(input: Record<string, unknown>): Promise<void> {
  void input;
  ssoMailRefuse("deliverLabOtpEmail");
}

export async function deliverLabAccountSetupEmail(input: Record<string, unknown>): Promise<void> {
  void input;
  ssoMailRefuse("deliverLabAccountSetupEmail");
}

export async function deliverOrganizationInvitationEmail(input: Record<string, unknown>): Promise<void> {
  void input;
  ssoMailRefuse("deliverOrganizationInvitationEmail");
}

export async function deliverPasswordResetEmail(input: Record<string, unknown>): Promise<void> {
  void input;
  ssoMailRefuse("deliverPasswordResetEmail");
}

export async function deliverEmailConfirmationEmail(input: Record<string, unknown>): Promise<void> {
  void input;
  ssoMailRefuse("deliverEmailConfirmationEmail");
}
