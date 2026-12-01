import { createFileRoute } from '@tanstack/react-router'
import { useMountEffect } from '@calibra-facil/ui/use-mount-effect'
import { ssoLoginUrl } from '@calibra-facil/auth/sso'

// SSO-MIGRATION M-2 (Model B final): /login = redirect MURNI ke SSO pusat.
// Satu-satunya bawaan app = parameter pulang `redirect` yang divalidasi
// murni-string (safeNext S-06) sebelum ditempelkan — dan divalidasi LAGI
// saat landing pasca-handoff (sec_0003 §2). NOL input password di sini.
export const Route = createFileRoute('/login')({
  validateSearch: (search: Record<string, unknown>) => ({
    redirect:
      typeof search.redirect === 'string' ? search.redirect : undefined,
  }),
  component: LabLoginRedirect,
})

function LabLoginRedirect() {
  const { redirect } = Route.useSearch()
  useMountEffect(() => {
    window.location.replace(ssoLoginUrl(redirect, '/dashboard'))
  })
  return (
    <main className="flex min-h-screen items-center justify-center">
      <p className="text-sm text-muted-foreground">
        Mengalihkan ke SSO Nathara…
      </p>
    </main>
  )
}
