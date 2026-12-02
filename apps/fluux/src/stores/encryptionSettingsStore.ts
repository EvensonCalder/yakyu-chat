// @scope.file app.stores.encryption_settings_store
// @hash sha256:5116cba3961c7570
// @ref default app.accounts.security_account sha256:46e61f9177009838
// @ref default sdk.utils.storage_scope sha256:c427c4508b0b188c
// Account-scoped Zustand store persisting opt-in OpenPGP enablement (off by default) and tracking per-account plugin registration nonces and typed failures.
// Reconciles foreground state against background runtime completions on account switch and synchronizes saved-message sealing preference.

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
interface RehydrateEncryptionSettingsOptions {
  /**
   * Live OpenPGP registration status on the newly foregrounded client's E2EE
   * manager, when known. Reconciles `pluginRegisteredAt` against the actual
   * runtime so a background-registered plugin never leaves the UI spinning on
   * "Decrypting…" and an unregistered client never inherits another account's
   * registration count.
   */
  pluginRegistered?: boolean
}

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
  /** Per-account registration nonces so background completions survive foreground switches. */
  pluginRegisteredAtByAccount: Record<string, number>
  notifyPluginRegistered: (account?: string) => void
  /** Record registration for `account` only if it is not yet marked registered. */
  ensurePluginRegistered: (account?: string) => void
  notifyPluginUnregistered: (account?: string) => void
  /**
   * Why the last `registerE2EEPlugins` attempt failed, or `null` when
   * registration never failed (or succeeded since). Lets the settings UI
   * surface a specific explanation immediately instead of waiting for the
   * key-generation poll to time out. Cleared on successful registration
   * and whenever the user flips the toggle (a new attempt starts fresh).
   */
  registrationError: E2EERegistrationFailure | null
  /** Per-account registration failures so background failures surface on foreground switch. */
  registrationErrorByAccount: Record<string, E2EERegistrationFailure | null>
  notifyPluginRegistrationFailed: (failure: E2EERegistrationFailure, account?: string) => void
  rehydrate: (options?: RehydrateEncryptionSettingsOptions) => void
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

function resolveTargetAccount(account?: string): { target: string | undefined; isForeground: boolean } {
  const foreground = getSecurityAccount()
  const target = account ?? (typeof foreground === 'string' ? foreground : undefined)
  const isForeground = account === undefined || foreground === undefined || account === foreground
  return { target, isForeground }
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
    set((s) => {
      const nextRegisteredByAccount = !enabled && account !== undefined
        ? { ...s.pluginRegisteredAtByAccount, [account]: 0 }
        : s.pluginRegisteredAtByAccount
      const nextErrorByAccount = account !== undefined && account in s.registrationErrorByAccount
        ? { ...s.registrationErrorByAccount, [account]: null }
        : s.registrationErrorByAccount
      const isForeground = account === getSecurityAccount()
      return {
        pluginRegisteredAtByAccount: nextRegisteredByAccount,
        registrationErrorByAccount: nextErrorByAccount,
        ...(isForeground
          ? { openpgpEnabled: enabled, registrationError: null, ...(!enabled ? { pluginRegisteredAt: 0 } : {}) }
          : {}),
      }
    })
  },
  pluginRegisteredAt: 0,
  pluginRegisteredAtByAccount: {},
  notifyPluginRegistered: (account) =>
    set((s) => {
      const { target, isForeground } = resolveTargetAccount(account)
      const prev = isForeground
        ? s.pluginRegisteredAt
        : (target ? (s.pluginRegisteredAtByAccount[target] ?? 0) : s.pluginRegisteredAt)
      const next = prev + 1
      const nextRegisteredByAccount = target
        ? { ...s.pluginRegisteredAtByAccount, [target]: next }
        : s.pluginRegisteredAtByAccount
      const nextErrorByAccount = target && target in s.registrationErrorByAccount
        ? { ...s.registrationErrorByAccount, [target]: null }
        : s.registrationErrorByAccount
      return {
        pluginRegisteredAtByAccount: nextRegisteredByAccount,
        registrationErrorByAccount: nextErrorByAccount,
        ...(isForeground ? { pluginRegisteredAt: next, registrationError: null } : {}),
      }
    }),
  ensurePluginRegistered: (account) =>
    set((s) => {
      const { target, isForeground } = resolveTargetAccount(account)
      const alreadyTracked = target ? (s.pluginRegisteredAtByAccount[target] ?? 0) > 0 : false
      const alreadyForeground = !isForeground || (s.pluginRegisteredAt > 0 && s.registrationError === null)
      if ((target ? alreadyTracked : true) && alreadyForeground) return s
      const next = Math.max(
        1,
        isForeground ? s.pluginRegisteredAt : 0,
        target ? (s.pluginRegisteredAtByAccount[target] ?? 0) : 0,
      )
      const nextRegisteredByAccount = target
        ? { ...s.pluginRegisteredAtByAccount, [target]: next }
        : s.pluginRegisteredAtByAccount
      const nextErrorByAccount = target && target in s.registrationErrorByAccount
        ? { ...s.registrationErrorByAccount, [target]: null }
        : s.registrationErrorByAccount
      return {
        pluginRegisteredAtByAccount: nextRegisteredByAccount,
        registrationErrorByAccount: nextErrorByAccount,
        ...(isForeground ? { pluginRegisteredAt: next, registrationError: null } : {}),
      }
    }),
  notifyPluginUnregistered: (account) =>
    set((s) => {
      const { target, isForeground } = resolveTargetAccount(account)
      const nextRegisteredByAccount = target
        ? { ...s.pluginRegisteredAtByAccount, [target]: 0 }
        : s.pluginRegisteredAtByAccount
      const nextErrorByAccount = target && target in s.registrationErrorByAccount
        ? { ...s.registrationErrorByAccount, [target]: null }
        : s.registrationErrorByAccount
      return {
        pluginRegisteredAtByAccount: nextRegisteredByAccount,
        registrationErrorByAccount: nextErrorByAccount,
        ...(isForeground ? { pluginRegisteredAt: 0, registrationError: null } : {}),
      }
    }),
  registrationError: null,
  registrationErrorByAccount: {},
  notifyPluginRegistrationFailed: (failure, account) =>
    set((s) => {
      const { target, isForeground } = resolveTargetAccount(account)
      const nextErrorByAccount = target
        ? { ...s.registrationErrorByAccount, [target]: failure }
        : s.registrationErrorByAccount
      return {
        registrationErrorByAccount: nextErrorByAccount,
        ...(isForeground ? { registrationError: failure } : {}),
      }
    }),
  rehydrate: (options) => {
    const account = getSecurityAccount()
    const enabled = loadOpenpgpEnabled(account)
    if (account === undefined) {
      setSavedSealing(enabled)
      set({ openpgpEnabled: enabled, registrationError: null })
      return
    }
    if (account === null) {
      set({ openpgpEnabled: false, pluginRegisteredAt: 0, registrationError: null })
      return
    }
    set((s) => {
      if (options?.pluginRegistered === true) {
        const nextRegisteredAt = Math.max(1, s.pluginRegisteredAtByAccount[account] ?? 0)
        return {
          openpgpEnabled: enabled,
          pluginRegisteredAt: nextRegisteredAt,
          registrationError: null,
          pluginRegisteredAtByAccount: { ...s.pluginRegisteredAtByAccount, [account]: nextRegisteredAt },
          registrationErrorByAccount: account in s.registrationErrorByAccount
            ? { ...s.registrationErrorByAccount, [account]: null }
            : s.registrationErrorByAccount,
        }
      }
      if (options?.pluginRegistered === false) {
        return {
          openpgpEnabled: enabled,
          pluginRegisteredAt: 0,
          registrationError: s.registrationErrorByAccount[account] ?? null,
          pluginRegisteredAtByAccount: { ...s.pluginRegisteredAtByAccount, [account]: 0 },
        }
      }
      return {
        openpgpEnabled: enabled,
        pluginRegisteredAt: s.pluginRegisteredAtByAccount[account] ?? 0,
        registrationError: s.registrationErrorByAccount[account] ?? null,
      }
    })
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

export function rehydrateEncryptionSettings(options?: RehydrateEncryptionSettingsOptions): void {
  useEncryptionSettingsStore.getState().rehydrate(options)
}

export function clearAccountEncryptionState(account?: string): void {
  useEncryptionSettingsStore.setState((s) => {
    if (account === undefined) {
      return {
        openpgpEnabled: false,
        pluginRegisteredAt: 0,
        registrationError: null,
        pluginRegisteredAtByAccount: {},
        registrationErrorByAccount: {},
      }
    }
    const { [account]: _reg, ...restRegistered } = s.pluginRegisteredAtByAccount
    const { [account]: _err, ...restErrors } = s.registrationErrorByAccount
    const isForeground = getSecurityAccount() === account
    return {
      pluginRegisteredAtByAccount: restRegistered,
      registrationErrorByAccount: restErrors,
      ...(isForeground ? { openpgpEnabled: false, pluginRegisteredAt: 0, registrationError: null } : {}),
    }
  })
}
