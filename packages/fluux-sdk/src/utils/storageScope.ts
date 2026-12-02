// @scope.file sdk.utils.storage_scope
// @hash sha256:c427c4508b0b188c
// @ref default sdk.accounts.storage_scope sha256:357f042466b757da
// @ref default sdk.core.jid sha256:c00739073e04c890
// Manages the active bare-JID storage scope and monotonic generation counter so asynchronous persistence operations can capture, check, or abort across account switches, plus JID-scoped storage key construction.

import { getBareJid } from '../core/jid'
import { resetCacheMigration } from '../stores/cacheMigrationStore'

function normalizeScopeJid(jid: string | null | undefined): string | null {
  if (!jid) return null
  const bare = getBareJid(jid).trim()
  return bare.length > 0 ? bare : null
}

// @scope sdk.accounts.storage_scope
// @hash sha256:357f042466b757da
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// Bind asynchronous persistence to an explicit account and generation.
export function createStorageScope(onChange?: () => void) {
  let currentJid: string | null = null
  let generation = 0
  return {
    getJid: () => currentJid,
    invalidate() { generation++ },
    setJid(jid: string | null | undefined): string | null {
      const next = normalizeScopeJid(jid)
      if (next !== currentJid) {
        generation++
        onChange?.()
        currentJid = next
      }
      return currentJid
    },
    capture() {
      const jid = currentJid
      const capturedGeneration = generation
      const isCurrent = () => capturedGeneration === generation
      return {
        jid,
        isCurrent,
        assertCurrent() {
          if (!isCurrent()) throw new DOMException('Storage account changed', 'AbortError')
        },
      }
    },
  }
}

export type StorageScope = ReturnType<typeof createStorageScope>
export const defaultStorageScope = createStorageScope(resetCacheMigration)

/**
 * Get the current account storage scope (bare JID), if any.
 */
export function getStorageScopeJid(): string | null {
  return defaultStorageScope.getJid()
}

/**
 * Set the active account storage scope.
 * Returns the normalized bare JID that was stored.
 */
export function setStorageScopeJid(jid: string | null | undefined): string | null {
  return defaultStorageScope.setJid(jid)
}

export function captureStorageScope() {
  return defaultStorageScope.capture()
}

/**
 * Build a storage key scoped to a JID.
 * If no scope is available, returns the base key unchanged for backwards compatibility.
 */
export function buildScopedStorageKey(baseKey: string, jid?: string | null): string {
  const scope = normalizeScopeJid(jid === undefined ? defaultStorageScope.getJid() : jid)
  return scope ? `${baseKey}:${scope}` : baseKey
}

/**
 * Testing helper: clear the in-memory storage scope.
 * @internal
 */
export function _resetStorageScopeForTesting(): void {
  setStorageScopeJid(null)
}
