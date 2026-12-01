/**
 * SSO-MIGRATION M-3 syarat (a): GRANT UPDATE enumeratif `account` DIBANGKITKAN
 * dari skema drizzle (bukan hardcode buta).
 *
 * Mekanisme S-03 (diratifikasi SA-0004 §2): cabut UPDATE level-tabel +
 * GRANT UPDATE enumeratif semua kolom KECUALI `password` (fail-closed: kolom
 * baru TIDAK otomatis dapat UPDATE sampai ditinjau).
 *
 *   bun run gen:account-grants        cetak blok GRANT untuk migrasi
 *   bun run gen:account-grants --check
 *     fail (exit 1) bila kolom skema != kolom di migrasi 0143
 *     (dipakai CI: kolom baru account tanpa grant-review = FAIL)
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { getTableColumns } from "drizzle-orm";
import { account } from "../src/schema/identity";

const MIGRATION_PATH = join(
  dirname(fileURLToPath(import.meta.url)),
  "../drizzle/0143_supabase_sub.sql",
);

function updatableColumns(): string[] {
  const cols = getTableColumns(account);
  return Object.values(cols)
    .map((c) => c.name)
    .filter((name) => name !== "password")
    .sort();
}

function migrationColumns(): string[] | null {
  const sql = readFileSync(MIGRATION_PATH, "utf8");
  const m = sql.match(/GRANT UPDATE \(([^)]+)\) ON public\.account TO ulms_app/);
  if (!m) return null;
  return m[1]
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .sort();
}

function grantBlock(cols: string[]): string {
  const list = cols.join(", ");
  return [
    `REVOKE UPDATE ON public.account FROM ulms_app;`,
    `REVOKE UPDATE ON public.account FROM calibra_app;`,
    `GRANT UPDATE (${list}) ON public.account TO ulms_app;`,
    `GRANT UPDATE (${list}) ON public.account TO calibra_app;`,
  ].join("\n");
}

const cols = updatableColumns();

if (process.argv.includes("--check")) {
  const migrated = migrationColumns();
  if (!migrated) {
    console.error("M-3 check FAIL: blok GRANT account tidak ditemukan di 0143");
    process.exit(1);
  }
  const missing = cols.filter((c) => !migrated.includes(c));
  const extra = migrated.filter((c) => !cols.includes(c));
  if (missing.length > 0 || extra.length > 0) {
    console.error("M-3 check FAIL: kolom skema != kolom GRANT 0143.");
    if (missing.length > 0)
      console.error(`  kolom baru tanpa grant-review: ${missing.join(", ")}`);
    if (extra.length > 0)
      console.error(`  kolom GRANT tak ada di skema: ${extra.join(", ")}`);
    console.error(
      "  Tambahkan kolom baru ke tinjauan grant S-03 lalu regenerasi via `bun run gen:account-grants`.",
    );
    process.exit(1);
  }
  console.log(
    `M-3 check OK: ${cols.length} kolom skema == GRANT 0143 (password dikecualikan, fail-closed).`,
  );
} else {
  console.log(`-- M-3 generated (${cols.length} kolom, password dikecualikan):`);
  console.log(grantBlock(cols));
}
