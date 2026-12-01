import { create } from 'zustand'
import { buildScopedStorageKey, setSavedSealing, type E2EEErrorKind } from '@fluux/sdk'
import { getSecurityAccount } from '@/accounts/securityAccount'

/**
 * Typed snapshot of why E2EE plugin registration failed — mirrors
 * `E2EEPluginError`'s `kind`/`code` pair so the settings UI can react to
 * specific causes (e.g. `pep-unsupported`) without string-matching
 * error messages.
 */
export interface E2EERegistrationFailure {
  kind: E2EEErrorKind
  code: string
}

/**
 * User preference for end-to-end encryption, scoped per account.
 *
 * E2EE is currently **opt-in and off by default** because:
 * - The OpenPGP backend has not been independently audited.
 * - First-time users should not silently have a key generated and
 *   published to their server without consent.
 *
 * When the user flips this flag on, the app registers the OpenPGP plugin
 * (desktop only) on the next `online` event or immediately if already
 * online. Flipping it off unregisters the plugin; the Rust-side key stays
 * in memory so a subsequent re-enable reuses the same fingerprint within
 * the same process.
 */
interface EncryptionSettingsState {
  openpgpEnabled: boolean
  setOpenpgpEnabled: (enabled: boolean, account?: string | null) => void
  /**
   * Incremented each time a plugin finishes registering. Used as a reactive
   * dependency in `useConversationEncryptionState` so the probe effect
   * re-runs reliably after async plugin init — avoiding the race between
   * `status === 'online'` and `registerE2EEPlugins` completing.
   */
  pluginRegisteredAt: number
  notifyPluginRegistered: () => void
  /**
   * Why the last `registerE2EEPlugins` attempt failed, or `null` when
   * registration never failed (or succeeded since). Lets the settings UI
   * surface a specific explanation immediately instead of waiting for the
   * key-generation poll to time out. Cleared on successful registration
   * and whenever the user flips the toggle (a new attempt starts fresh).
   */
  registrationError: E2EERegistrationFailure | null
  notifyPluginRegistrationFailed: (failure: E2EERegistrationFailure) => void
  rehydrate: () => void
}

const STORAGE_KEY_BASE = 'fluux-e2ee-openpgp-enabled'

function getScopedKey(account = getSecurityAccount()): string {
  return buildScopedStorageKey(STORAGE_KEY_BASE, account)
}

function loadOpenpgpEnabled(account = getSecurityAccount()): boolean {
  if (account === null) return false
  try {
    const scopedKey = getScopedKey(account)
    let raw = localStorage.getItem(scopedKey)
    // Migration: copy from base key if scoped key is empty
    if (account === undefined && raw === null && scopedKey !== STORAGE_KEY_BASE) {
      const legacy = localStorage.getItem(STORAGE_KEY_BASE)
      if (legacy !== null) {
        localStorage.setItem(scopedKey, legacy)
        localStorage.removeItem(STORAGE_KEY_BASE)
        raw = legacy
      }
    }
    return raw === '1'
  } catch {
    return false
  }
}

export const useEncryptionSettingsStore = create<EncryptionSettingsState>((set) => ({
  openpgpEnabled: loadOpenpgpEnabled(),
  setOpenpgpEnabled: (enabled, account = getSecurityAccount()) => {
    if (account === null) return
    try {
      localStorage.setItem(getScopedKey(account), enabled ? '1' : '0')
      if (account !== undefined) {
        const sealKey = buildScopedStorageKey('fluux-saved-sealing', account)
        if (enabled) localStorage.setItem(sealKey, '1')
        else localStorage.removeItem(sealKey)
      }
    } catch {
      // localStorage unavailable — still update in-memory state so the
      // rest of the session behaves consistently.
    }
    if (account === undefined) setSavedSealing(enabled)
    if (account === getSecurityAccount()) set({ openpgpEnabled: enabled, registrationError: null })
  },
  pluginRegisteredAt: 0,
  notifyPluginRegistered: () =>
    set((s) => ({ pluginRegisteredAt: s.pluginRegisteredAt + 1, registrationError: null })),
  registrationError: null,
  notifyPluginRegistrationFailed: (failure) => set({ registrationError: failure }),
  rehydrate: () => {
    const enabled = loadOpenpgpEnabled()
    if (getSecurityAccount() === undefined) setSavedSealing(enabled)
    set({ openpgpEnabled: enabled, registrationError: null })
  },
}))

/**
 * Imperative read — for non-React code paths like `registerE2EEPlugins`
 * that run on the `online` event and need the current preference without
 * subscribing.
 */
export function isOpenpgpEnabled(account?: string): boolean {
  return account === undefined
    ? useEncryptionSettingsStore.getState().openpgpEnabled
    : loadOpenpgpEnabled(account)
}

export function rehydrateEncryptionSettings(): void {
  useEncryptionSettingsStore.getState().rehydrate()
}
