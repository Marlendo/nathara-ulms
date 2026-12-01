// Mount entry of the "org" domain: the routers server/route-mounts mounts.
// Extend it by adding the name another module needs.
export { apiKeysRouter } from "./api-keys";
export { emailDomainsRouter } from "./email-domains";
// SSO-MIGRATION L-2 (Model B final): invitations + lab-setup DIARSIP ke attic/
// (route non-mount fase-1, alur claim mati sampai kontrak TODO-SSO-1..5).
export { magicLinkRouter } from "./magic-link";
export { onboardingRouter } from "./onboarding";
export { organizationLifecycleRouter } from "./organization-lifecycle";
export { organizationMediaRouter } from "./organization-media";
export { organizationProfileRouter } from "./organization-profile";
export { portalDomainsRouter } from "./portal-domains";
export { profileMediaRouter } from "./profile-media";
export { sessionsRouter } from "./sessions";
export { signaturesRouter } from "./signatures";
export { signingRouter } from "./signing";
// SSO-MIGRATION L-2/L-4: ssoRouter (enterprise-SSO per-lab, BUKAN SSO pusat)
// DIARSIP ke attic/api-org-routes/ — non-mount fase-1, NOL jalur login.
export { unitsRouter } from "./units";
