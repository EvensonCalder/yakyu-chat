// @scope.file app.utils.keychain
// @hash sha256:32bb8e83485a4a1c
// @ref default app.platform.index sha256:449319cfdb324843
// @ref default sdk.core.jid sha256:c00739073e04c890
// Native OS keychain credential storage wrapper via dynamic Tauri invokes that serializes writes, caches per-launch unavailability to avoid repeated unlock prompts, and bounds deletion timeouts while always clearing local flags.
/**
 * Keychain utilities for storing credentials securely
 * Uses the native OS keychain through Tauri commands (macOS and iOS Keychain, Windows Credential Manager, etc.)
 */

// Note: invoke is imported dynamically inside functions to avoid loading Tauri APIs in web mode

import { platform } from '@/platform'
import { getBareJid } from '@fluux/sdk'

export interface StoredCredentials {
  jid: string
  password: string
  server: string | null
}

export interface DeleteCredentialsOptions {
  /**
   * Force a keychain deletion attempt even when the local "has credentials" flag
   * is missing. Useful for full data wipes where localStorage may be cleared first.
   * On macOS, explicit erase also retries a cached startup denial once.
   */
  force?: boolean
  /** Only explicit macOS logout gets time to answer old-item authorization. */
  purpose?: 'logout'
  jid?: string
}

// Flag to track if credentials exist without triggering keychain prompt
const STORAGE_KEY_HAS_CREDENTIALS = 'xmpp-has-saved-credentials'
const KEYCHAIN_DELETE_TIMEOUT_MS = 2500
const MACOS_LOGOUT_AUTHORIZATION_TIMEOUT_MS = 120_000

/**
 * Starts a native credential error raised because the keychain could not be
 * reached: locked, its unlock prompt dismissed, or (Linux) no Secret Service
 * running. Set by the desktop credential commands outside macOS
 * (`credential_error` in `src-tauri/src/main.rs`).
 */
const KEYCHAIN_UNAVAILABLE_PREFIX = 'keychain-unavailable:'

// Set once this launch could not reach the keychain. Later reads in the same
// launch answer null without asking again, so a locked keyring prompts once
// per launch instead of again when the login form opens. A save that reaches
// the keychain clears it.
let keychainUnavailableThisLaunch = false

/** Reset the per-launch keychain state between tests. */
export function resetKeychainLaunchStateForTesting(): void {
  keychainUnavailableThisLaunch = false
}

function isKeychainUnavailable(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error)
  return message.startsWith(KEYCHAIN_UNAVAILABLE_PREFIX)
}

/**
 * Check if credentials might be saved (without triggering keychain prompt)
 * This allows showing the login form immediately on first run
 */
function credentialsKey(jid?: string): string {
  return jid ? `${STORAGE_KEY_HAS_CREDENTIALS}:${getBareJid(jid)}` : STORAGE_KEY_HAS_CREDENTIALS
}

export function markAccountCredentialsSaved(jid: string): void {
  localStorage.setItem(credentialsKey(jid), 'true')
}

export function hasSavedCredentials(jid?: string): boolean {
  return localStorage.getItem(credentialsKey(jid)) === 'true'
}

// The latest keychain save, settled either way (see credentialSaveSettled).
let latestSave: Promise<unknown> = Promise.resolve()

/**
 * Resolves once the latest keychain save has finished, whether it worked or
 * not; `hasSavedCredentials()` then says whether a password is saved.
 *
 * The login form saves the password ("Remember me") when the server accepts
 * the sign-in, and that save can still be running when a password change is
 * accepted: waiting for it lets the new password replace the old one, instead
 * of the old one landing last.
 */
export async function credentialSaveSettled(): Promise<void> {
  await latestSave
}

/**
 * Save credentials to the OS keychain (native apps only)
 */
export function saveCredentials(
  jid: string,
  password: string,
  server: string | null,
  accountScoped = false,
): Promise<void> {
  const save = latestSave.then(() => writeCredentials(jid, password, server, accountScoped))
  latestSave = save.catch(() => {})
  return save
}

async function writeCredentials(
  jid: string,
  password: string,
  server: string | null,
  accountScoped: boolean,
): Promise<void> {
  if (!platform().nativeKeychain) {
    console.warn('Keychain storage is only available in the native apps')
    return
  }

  console.log('[Fluux] Keychain: saving credentials')
  const { invoke } = await import('@tauri-apps/api/core')
  await invoke('save_credentials', { jid, password, server })
  // Set flag so we know to check keychain on next launch
  if (accountScoped) markAccountCredentialsSaved(jid)
  else localStorage.setItem(STORAGE_KEY_HAS_CREDENTIALS, 'true')
  keychainUnavailableThisLaunch = false
  console.log('[Fluux] Keychain: credentials saved')
}

/**
 * Stop using the saved password, without asking the keychain again.
 *
 * For when a new password could not be saved over it: the keychain then still
 * holds the old password, which no longer signs in. With the flag cleared,
 * startup and the login form no longer read it, so nothing tries it; the next
 * successful save replaces it.
 */
export function forgetStaleSavedCredentials(jid?: string): void {
  localStorage.removeItem(credentialsKey(jid))
}

/**
 * Get credentials from the OS keychain (native apps only)
 * Returns null if no credentials are stored or if no keychain is available
 */
export async function getCredentials(jid?: string): Promise<StoredCredentials | null> {
  if (!platform().nativeKeychain) {
    return null
  }
  if (keychainUnavailableThisLaunch) {
    console.log('[Fluux] Keychain: unavailable earlier in this launch, not asking again')
    return null
  }

  try {
    console.log('[Fluux] Keychain: loading credentials')
    const { invoke } = await import('@tauri-apps/api/core')
    const result = jid
      ? await invoke<StoredCredentials | null>('get_credentials', { jid: getBareJid(jid) })
      : await invoke<StoredCredentials | null>('get_credentials')
    // If credentials were expected but not found, clear the flag to stay in sync
    if (result === null) {
      console.log('[Fluux] Keychain: no credentials found, clearing flag')
      forgetStaleSavedCredentials(jid)
    } else if (jid && getBareJid(result.jid) !== getBareJid(jid)) {
      console.warn('[Fluux] Keychain: ignoring credentials for a different account')
      return null
    } else {
      console.log('[Fluux] Keychain: credentials loaded')
    }
    return result
  } catch (error) {
    if (isKeychainUnavailable(error)) {
      // A locked or missing keychain says nothing about what it holds: keep
      // the flag so a later launch with the keychain available signs in.
      keychainUnavailableThisLaunch = true
      console.warn('[Fluux] Keychain: unavailable, keeping saved credentials for a later launch:', error)
      return null
    }
    console.error('[Fluux] Keychain: failed to get credentials:', error)
    // Clear flag on error to prevent repeated failed attempts
    forgetStaleSavedCredentials(jid)
    return null
  }
}

/**
 * Delete credentials from the OS keychain (native apps only).
 * Skips the keychain call if no credentials were previously saved,
 * avoiding unnecessary macOS auth dialogs.
 */
export async function deleteCredentials(options: DeleteCredentialsOptions = {}): Promise<void> {
  const { force = false, purpose, jid } = options
  if (jid) await credentialSaveSettled()
  const host = platform()
  const timeoutMs = purpose === 'logout' && host.shell === 'desktop' && host.os === 'macos'
    ? MACOS_LOGOUT_AUTHORIZATION_TIMEOUT_MS
    : KEYCHAIN_DELETE_TIMEOUT_MS
  // If no credentials were saved, skip the keychain call to avoid unnecessary
  // macOS auth dialogs. Clear the local flag in this skip path to recover from
  // stale local state.
  const hadCredentials = hasSavedCredentials(jid)

  if (!host.nativeKeychain || (!hadCredentials && !force)) {
    forgetStaleSavedCredentials(jid)
    console.log('[Fluux] Keychain: delete skipped (no credentials flag, not Tauri, or not forced)')
    return
  }

  try {
    console.log('[Fluux] Keychain: deleting credentials')
    const { invoke } = await import('@tauri-apps/api/core')

    const erase = jid
      ? invoke('delete_credentials', { jid: getBareJid(jid), ...(force ? { force: true } : {}) })
      : force ? invoke('delete_credentials', { force: true }) : invoke('delete_credentials')
    const deleteOp = erase.then(
      () => ({ ok: true as const }),
      (error) => ({ ok: false as const, error })
    )

    const timeoutSentinel = Symbol('keychain-delete-timeout')
    const result = await Promise.race([
      deleteOp,
      new Promise<typeof timeoutSentinel>((resolve) => {
        setTimeout(() => resolve(timeoutSentinel), timeoutMs)
      }),
    ])

    if (result === timeoutSentinel) {
      throw new Error(`delete_credentials timed out after ${timeoutMs}ms`)
    }

    if (!result.ok) {
      throw result.error
    }

    console.log('[Fluux] Keychain: credentials deleted')
  } catch (error) {
    console.error('[Fluux] Keychain: failed to delete credentials:', error)
  } finally {
    // Clear the local flag even when native keychain access fails/times out.
    // This prevents the app from repeatedly waiting on a broken keychain backend.
    forgetStaleSavedCredentials(jid)
  }
}
