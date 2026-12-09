import { createFileRoute } from "@tanstack/react-router";

// SSO (B) F-1 (adendum §1): `/login` portal = SATU TOMBOL, NOL input.
// Tombol menavigasi ke endpoint backend yang sama dengan lab; backend yang
// membuat material kunci/cookie dan memvalidasi `next` (prefix `/portal/*`).
export const Route = createFileRoute("/login")({
  validateSearch: (search: Record<string, unknown>) => ({
    redirect:
      typeof search.redirect === "string" ? search.redirect : undefined,
  }),
  component: PortalLogin,
});

function PortalLogin() {
  const { redirect } = Route.useSearch();
  const next =
    typeof redirect === "string" &&
    redirect.startsWith("/portal/") &&
    !redirect.startsWith("/portal//")
      ? redirect
      : "/portal";
  const target = `/api/auth/sso/login?next=${encodeURIComponent(next)}`;

  return (
    <main className="flex min-h-screen items-center justify-center">
      <div className="w-full max-w-sm space-y-4 px-6 text-center">
        <h1 className="text-xl font-semibold">Portal Nathara ULMS</h1>
        <p className="text-sm text-muted-foreground">
          Masuk dengan akun SSO Nathara.
        </p>
        <button
          type="button"
          className="w-full rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground"
          onClick={() => {
            window.location.assign(target);
          }}
        >
          Lanjutkan ke SSO Nathara
        </button>
      </div>
    </main>
  );
}
