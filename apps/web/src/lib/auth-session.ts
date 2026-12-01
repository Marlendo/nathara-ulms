import { ssoAuthClient } from '@/lib/sso-session'

let inflightSession: ReturnType<typeof ssoAuthClient.readAppSession> | null = null

// Deduped one-off session read shared across route guards. Concurrent guards
// during a single navigation reuse one /get-session request instead of each
// firing its own.
export function getClientSession() {
  inflightSession ??= ssoAuthClient.readAppSession().finally(() => {
    inflightSession = null
  })
  return inflightSession
}
