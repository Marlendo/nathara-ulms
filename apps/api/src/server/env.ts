/**
 * The bindings the Hono app receives with every request: the environment
 * variables the routes read through `c.env`, plus what the runtime injects.
 * Every name here is a variable of the API schema in `packages/config`, which
 * owns its type, default and description; the Bun entry fills the
 * bag from the (validated) process environment.
 */
export interface Env {
  NODE_ENV: string;
  /**
   * The address of the peer of this request's connection (the client, or the
   * reverse proxy in front of the API), set per request by the Bun entry from the
   * socket. Never read from a header. See lib/client-ip.ts.
   */
  REMOTE_ADDRESS?: string;
  API_URL: string;
  APP_URL: string;
  /**
   * LEGACY (S-08a, Model B final): warisan pra-SSO, DILARANG di production
   * (boot DITOLAK bila terdeteksi — refuse-if-present). Opsional: dev lokal
   * masih memakainya untuk cookie seed.
   */
  BETTER_AUTH_SECRET?: string;
  /** S-04: secret sesi app, production WAJIB ≥32 karakter. */
  ULMS_APP_SECRET: string;
  RESEND_FROM_EMAIL?: string;
  EMAIL_FROM?: string;
  /** Platform e-mail: SMTP_* or RESEND_API_KEY (packages/email-sender/src/transport.ts). */
  EMAIL_TRANSPORT?: string;
  SMTP_HOST?: string;
  RESEND_API_KEY?: string;
  /**
   * 256-bit base64 key encrypting lab-owned Resend API keys at rest.
   * Optional: without it the email-domain settings routes refuse key intake
   * and every send uses the platform sender. NEVER reuse SIGNING_MASTER_KEY.
   */
  EMAIL_DOMAIN_MASTER_KEY?: string;
  PORTAL_SERVICE_USER_ID: string;
  PORTAL_APP_URL?: string;
  PORTAL_INVITATION_EXPIRES_IN?: string;
  DATABASE_URL: string;
  /**
   * SSO (B) slot — NILAI HANYA dari file VPS 600. Kosong = fail-closed
   * (`503 SSO_CONTRACT_PENDING`), DILARANG mengarang nilai kontrak (B-1).
   */
  ULMS_SSO_BASE?: string;
  /** Path authorize exact = kontrak B-1; JANGAN pakai default karangan. */
  ULMS_SSO_AUTHORIZE_PATH?: string;
  ULMS_SSO_CLIENT_ID?: string;
  ULMS_SSO_REDIRECT_URI?: string;
  /** Redis SENTRAL (`~/staging/docker`), BUKAN service per-app. */
  ULMS_REDIS_URL?: string;
  /** Slot kontrak anti-replay; nilai tetap 60 dtk (adendum §3.4). */
  ULMS_CLAIM_STATE_TTL_S?: string;
}
