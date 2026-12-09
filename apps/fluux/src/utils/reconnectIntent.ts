// @scope.file app.startup.reconnect_intent
// @hash sha256:13d5b75542612959
// @implements spec.connection sha256:695901b5840f8b1c
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// Logout intent survives credential cleanup and WebView reloads.

import { getBareJid } from '@fluux/sdk'
import { platform } from '@/platform'

/**
 * Logout must survive process restarts and credential-cleanup races. Cancellation
 * only stops automatic startup in this desktop webview, including its reload;
 * it must not suppress other tabs, a fresh launch, or an explicitly started retry.
 */
export type ReconnectIntent = 'active' | 'logged-out'

export const RECONNECT_INTENT_KEY = 'fluux:reconnect-intent'
const CANCELLED_STARTUP_KEY = 'fluux:startup-reconnect-cancelled'

function intentKey(jid: string | null): string {
  return jid ? `${RECONNECT_INTENT_KEY}:${getBareJid(jid)}` : RECONNECT_INTENT_KEY
}

/**
 * Returns the stored connection intent.
 *
 * Defaults to `'active'` when absent (backward compatibility: existing installs
 * with a valid session keep auto-reconnecting) and for any unrecognised value
 * (fail-open — never strand a remembered user on the login screen). The only
 * value that suppresses auto-reconnect is the explicit `'logged-out'` marker.
 */
export function getReconnectIntent(jid: string | null = null): ReconnectIntent {
  return localStorage.getItem(intentKey(jid)) === 'logged-out'
    ? 'logged-out'
    : 'active'
}

export function isStartupReconnectAllowed(jid: string | null = null): boolean {
  return getReconnectIntent(jid) === 'active' &&
    !(platform().shell === 'desktop' && sessionStorage.getItem(CANCELLED_STARTUP_KEY) === '1')
}

/** Must precede logout's asynchronous cleanup and any resulting reload. */
export function markLoggedOut(jid: string | null = null): void {
  localStorage.setItem(intentKey(jid), 'logged-out')
}

/** Must precede cancelReconnect: its disconnected transition can reload login. */
export function markReconnectCancelled(): void {
  if (platform().shell === 'desktop') sessionStorage.setItem(CANCELLED_STARTUP_KEY, '1')
}

/** Explicit submission restores the saved-password fallback before Online. */
export function clearStartupReconnectCancellation(): void {
  sessionStorage.removeItem(CANCELLED_STARTUP_KEY)
}

/**
 * Record that the user is connected on purpose, re-arming auto-reconnect for
 * future reloads. Call this when a connection reaches `online`, regardless of
 * how it got there (manual login, keychain auto-connect, reload reconnect).
 */
export function markConnectActive(jid: string | null = null): void {
  clearStartupReconnectCancellation()
  localStorage.setItem(intentKey(jid), 'active')
}
