// @scope.file app.utils.startup_reconnect
// @hash sha256:2bdb885c595855a6
// @ref default app.platform.index sha256:449319cfdb324843
// @ref default app.utils.keychain sha256:32bb8e83485a4a1c
// @ref default sdk.core.fast_token_storage sha256:7ec5d990f613e97c
// @ref default sdk.core.jid sha256:c00739073e04c890
// Synchronously determine on cold start without a tab session whether automatic reconnect can proceed via a remembered XEP-0484 FAST token or native OS keychain credentials, allowing useSessionPersistence to suppress flashing the login form.

import { getDomain, hasFastToken } from '@fluux/sdk'
import { platform } from '@/platform'
import { hasSavedCredentials } from '@/utils/keychain'

/**
 * What a cold start that has no tab session (the tab or the app was reopened)
 * can still reconnect with, without asking the user anything.
 *
 * `useSessionPersistence` performs that reconnect and reports it as pending
 * from the first render, so the login form is never painted ahead of it.
 */
export type StandaloneStartupReconnect =
  | { kind: 'fast-token'; jid: string; server: string }
  | { kind: 'keychain' }

export function standaloneStartupReconnect(): StandaloneStartupReconnect | null {
  // FAST token (XEP-0484) remembered with "Remember Me": valid up to 14 days.
  const rememberMe = localStorage.getItem('xmpp-remember-me') === 'true'
  const savedJid = localStorage.getItem('xmpp-last-jid')
  const savedServer = localStorage.getItem('xmpp-last-server')
  // Fallback: derive server from JID domain when savedServer is empty
  // (backward compat with older sessions that stored '' for the server field)
  const effectiveServer = savedServer || (savedJid ? getDomain(savedJid) : null)
  if (rememberMe && savedJid && effectiveServer && hasFastToken(savedJid)) {
    return { kind: 'fast-token', jid: savedJid, server: effectiveServer }
  }
  // Password saved in the OS keychain (desktop, iOS), no FAST token.
  if (platform().nativeKeychain && hasSavedCredentials()) return { kind: 'keychain' }
  return null
}
