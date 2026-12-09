import { createFileRoute } from '@tanstack/react-router'
import { sanitizeLabRedirect } from '@/lib/auth-redirect'

// SSO (B) F-1 (adendum §1): `/login` = halaman static SATU TOMBOL, NOL input.
// Tombol hanya menavigasi ke endpoint backend — seluruh material kunci dan
// cookie flow dibuat di server, bukan di browser (adendum §1.1.2).
export const Route = createFileRoute('/login')({
  validateSearch: (search: Record<string, unknown>) => ({
    redirect: typeof search.redirect === 'string' ? search.redirect : undefined,
  }),
  component: LabLogin,
})

function LabLogin() {
  const { redirect } = Route.useSearch()
  // Backend memvalidasi `next` ulang (safeNextPath S-06) saat membuat 302.
  const next = sanitizeLabRedirect(redirect)
  const target = `/api/auth/sso/login?next=${encodeURIComponent(next)}`

  return (
    <main className="flex min-h-screen items-center justify-center">
      <div className="w-full max-w-sm space-y-4 px-6 text-center">
        <h1 className="text-xl font-semibold">Nathara ULMS</h1>
        <p className="text-sm text-muted-foreground">
          Masuk dengan akun SSO Nathara.
        </p>
        <button
          type="button"
          className="w-full rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground"
          onClick={() => {
            window.location.assign(target)
          }}
        >
          Lanjutkan ke SSO Nathara
        </button>
      </div>
    </main>
  )
}
