-- M-3 SSO identity link + S-03 defense-in-depth (adendum 0001).
--
-- 1. `"user".supabase_sub` (nullable tahap-1): tautan identitas SSO pusat.
--    Provisioning (lookup + ON CONFLICT + audit) terjadi di fase auth; migrasi
--    ini hanya menyiapkan kolom + indeks unik parsial (NULL dikecualikan).
-- 2. S-03: `account.password` stop-tulis tahap-1 — mekanisme pengganti yang
--    TERBUKTI di PG18.7 (kolom-REVOKE void, diverifikasi): cabut UPDATE
--    level-tabel + GRANT UPDATE enumeratif semua kolom KECUALI password.
--    Tahap-2 (hapus kolom via pg_dump + human approve) menyusul via eskalasi.
-- Idempotent: IF NOT EXISTS di semua pernyataan; upgrade path untuk database
-- lama (database baru: bootstrap push schema + sql/schema-extras.sql).
SET LOCAL lock_timeout = '5s';

ALTER TABLE public."user" ADD COLUMN IF NOT EXISTS "supabase_sub" text;
CREATE UNIQUE INDEX IF NOT EXISTS "user_supabase_sub_uidx" ON public."user" USING btree ("supabase_sub") WHERE supabase_sub IS NOT NULL;

REVOKE UPDATE ON public.account FROM ulms_app;
REVOKE UPDATE ON public.account FROM calibra_app;
GRANT UPDATE (id, account_id, provider_id, user_id, access_token, refresh_token, id_token, access_token_expires_at, refresh_token_expires_at, scope, created_at, updated_at) ON public.account TO ulms_app;
GRANT UPDATE (id, account_id, provider_id, user_id, access_token, refresh_token, id_token, access_token_expires_at, refresh_token_expires_at, scope, created_at, updated_at) ON public.account TO calibra_app;
