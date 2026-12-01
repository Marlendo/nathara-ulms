import { createFileRoute } from "@tanstack/react-router";

import { useMountEffect } from "@calibra-facil/ui/use-mount-effect";

import { ssoLoginUrl } from "@calibra-facil/auth/sso";

// SSO-MIGRATION M-2 (Model B final): /login portal = redirect MURNI ke SSO
// pusat (jalur yang sama dengan lab). Allowlist pulang portal = `/portal/*`
// (silang ke `/dashboard/*` ditolak + fallback `/portal`); NOL parsing JWT.
export const Route = createFileRoute("/login")({
  validateSearch: (search: Record<string, unknown>) => ({
    redirect:
      typeof search.redirect === "string" ? search.redirect : undefined,
  }),
  component: PortalLoginRedirect,
});

function PortalLoginRedirect() {
  const { redirect } = Route.useSearch();
  useMountEffect(() => {
    // Allowlist pulang portal = `/portal/*` (S-06 + silang-ditolak §0003).
    const portalSafe =
      typeof redirect === "string" &&
      redirect.startsWith("/portal/") &&
      !redirect.startsWith("/portal//")
        ? redirect
        : "/portal";
    window.location.replace(ssoLoginUrl(portalSafe, "/portal"));
  });
  return (
    <main className="flex min-h-screen items-center justify-center">
      <p className="text-sm text-muted-foreground">
        Mengalihkan ke SSO Nathara…
      </p>
    </main>
  );
}
