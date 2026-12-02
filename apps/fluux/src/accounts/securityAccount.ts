// @scope.file app.accounts.security_account
// @hash sha256:46e61f9177009838
// Module-scoped pointer holding the foregrounded account bare JID (`undefined` before multi-account boot, `null` when signed out) for security and E2EE stores.
// Lets non-React persistence modules scope localStorage keys to the active account without importing React context.

let foreground: string | null | undefined

export function getSecurityAccount(): string | null | undefined {
  return foreground
}

export function setSecurityAccount(jid: string | null | undefined): void {
  foreground = jid
}
