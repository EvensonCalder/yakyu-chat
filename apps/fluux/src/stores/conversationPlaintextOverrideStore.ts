// @scope.file app.stores.conversation_plaintext_override_store
// @hash sha256:1af8ee749a4962b5
// @ref default app.accounts.security_account sha256:46e61f9177009838
// @ref default sdk.utils.storage_scope sha256:c427c4508b0b188c
// Account-scoped localStorage-backed Zustand store tracking direct conversations where the user explicitly forced plaintext sending.
// Migrates legacy unscoped keys on first read and supports account rehydration and non-reactive per-account lookup.

import { create } from 'zustand'
import { buildScopedStorageKey } from '@fluux/sdk'
import { getSecurityAccount } from '@/accounts/securityAccount'

const STORAGE_KEY_BASE = 'fluux-e2ee-plaintext-overrides'

function getScopedKey(account = getSecurityAccount()): string {
  return buildScopedStorageKey(STORAGE_KEY_BASE, account)
}

function loadFromStorage(account = getSecurityAccount()): Record<string, true> {
  if (account === null) return {}
  try {
    const scopedKey = getScopedKey(account)
    let raw = localStorage.getItem(scopedKey)
    // Migration: copy from base key if scoped key is empty
    if (account === undefined && !raw && scopedKey !== STORAGE_KEY_BASE) {
      const oldRaw = localStorage.getItem(STORAGE_KEY_BASE)
      if (oldRaw) {
        localStorage.setItem(scopedKey, oldRaw)
        localStorage.removeItem(STORAGE_KEY_BASE)
        raw = oldRaw
      }
    }
    if (!raw) return {}
    const parsed = JSON.parse(raw) as unknown
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return {}
    const result: Record<string, true> = {}
    for (const [k, v] of Object.entries(parsed)) {
      if (v === true) result[k] = true
    }
    return result
  } catch {
    return {}
  }
}

function persist(jids: Record<string, true>): void {
  if (getSecurityAccount() === null) return
  try {
    localStorage.setItem(getScopedKey(), JSON.stringify(jids))
  } catch {
    // localStorage unavailable — in-memory state stays consistent.
  }
}

interface ConversationPlaintextOverrideState {
  plaintextJids: Record<string, true>
  setForcedPlaintext: (jid: string, forced: boolean) => void
  isForcedPlaintext: (jid: string) => boolean
  rehydrate: () => void
}

export const useConversationPlaintextOverrideStore = create<ConversationPlaintextOverrideState>(
  (set, get) => ({
    plaintextJids: loadFromStorage(),

    setForcedPlaintext: (jid, forced) => {
      set((s) => {
        const next = { ...s.plaintextJids }
        if (forced) next[jid] = true
        else delete next[jid]
        persist(next)
        return { plaintextJids: next }
      })
    },

    isForcedPlaintext: (jid) => jid in get().plaintextJids,

    rehydrate: () => set({ plaintextJids: loadFromStorage() }),
  }),
)

export function rehydratePlaintextOverrides(): void {
  useConversationPlaintextOverrideStore.getState().rehydrate()
}

export function getAccountPlaintextOverrides(account: string): Record<string, true> {
  return loadFromStorage(account)
}
