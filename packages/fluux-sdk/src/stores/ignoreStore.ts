// @scope.file sdk.stores.ignore_store
// @hash sha256:8f4c4896b2649d74
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.utils.storage_scope sha256:c427c4508b0b188c
// Persists account-scoped per-room ignored user lists and provides message, reply, and reaction filters keyed by occupant ID, bare JID, or nick priority. Returns an explicit empty payload on missing storage keys so account switches clear prior in-memory lists instead of retaining stale state.

import { createStore } from 'zustand/vanilla'
import { persist, type PersistStorage } from 'zustand/middleware'
import { getResource } from '../core/jid'
import { buildScopedStorageKey } from '../utils/storageScope'

const STORAGE_KEY_BASE = 'fluux-ignored-users'
const EMPTY_IGNORED_ARRAY: IgnoredUser[] = []

/**
 * Persisted payload for a scope with nothing stored. `persist` keeps the
 * in-memory state when `getItem` returns null, so returning null after an
 * account switch would leave the previous account's list in place.
 */
function emptyPersistedIgnoreState() {
  return { state: { ignoredUsers: {} }, version: 0 }
}

/**
 * An ignored user entry, stored per room.
 *
 * @category Stores
 */
export interface IgnoredUser {
  /**
   * Stable identifier for matching messages.
   * Priority: occupantId (XEP-0421) > bareJid > nick.
   */
  identifier: string
  /** Display name for the UI */
  displayName: string
  /** Real JID if known (for display purposes) */
  jid?: string
}

/**
 * Ignore state for managing per-room ignored users.
 *
 * Ignored users' messages are hidden client-side in the room view.
 * State is persisted to localStorage so it survives page reloads.
 *
 * @category Stores
 */
interface IgnoreState {
  /** Map of roomJid → list of ignored users */
  ignoredUsers: Record<string, IgnoredUser[]>

  addIgnored: (roomJid: string, user: IgnoredUser) => void
  removeIgnored: (roomJid: string, identifier: string) => void
  /** Replace the full ignore list for a single room (used for server sync) */
  setIgnoredForRoom: (roomJid: string, users: IgnoredUser[]) => void
  isIgnored: (roomJid: string, identifier: string) => boolean
  getIgnoredForRoom: (roomJid: string) => IgnoredUser[]
  rehydrate: () => void
  reset: () => void
}

function createIgnoreStorage(scope?: string | (() => string | null)): PersistStorage<IgnoreState> {
  const fixedKey = typeof scope === 'string' ? buildScopedStorageKey(STORAGE_KEY_BASE, scope) : undefined
  if (fixedKey === STORAGE_KEY_BASE) throw new Error('Ignore store account scope must not be empty')
  const getScopedStorageKey = () => {
    if (typeof scope !== 'function') return fixedKey ?? buildScopedStorageKey(STORAGE_KEY_BASE)
    const jid = scope()
    return jid ? buildScopedStorageKey(STORAGE_KEY_BASE, jid) : null
  }

  return {
    getItem: () => {
      const scopedKey = getScopedStorageKey()
      if (!scopedKey) return emptyPersistedIgnoreState()
      try {
        let str = localStorage.getItem(scopedKey)
        // Migration: copy from base key if scoped key is empty
        if (scope === undefined && !str && scopedKey !== STORAGE_KEY_BASE) {
          const legacy = localStorage.getItem(STORAGE_KEY_BASE)
          if (legacy) {
            localStorage.setItem(scopedKey, legacy)
            localStorage.removeItem(STORAGE_KEY_BASE)
            str = legacy
          }
        }
        if (!str) return emptyPersistedIgnoreState()
        return JSON.parse(str)
      } catch {
        localStorage.removeItem(scopedKey)
        return emptyPersistedIgnoreState()
      }
    },
    setItem: (_, value) => {
      try {
        const key = getScopedStorageKey()
        if (key) localStorage.setItem(key, JSON.stringify(value))
      } catch {
        // Storage quota exceeded or other error, continue without persistence
      }
    },
    removeItem: () => {
      try {
        const key = getScopedStorageKey()
        if (key) localStorage.removeItem(key)
      } catch {
        // Ignore storage errors
      }
    },
  }
}

export const createIgnoreStore = (scope?: string | (() => string | null)) => createStore<IgnoreState>()(
  persist(
    (set, get, api) => ({
      ignoredUsers: {},

      addIgnored: (roomJid, user) => {
        set((state) => {
          const existing = state.ignoredUsers[roomJid] || []
          // Don't add duplicates
          if (existing.some(u => u.identifier === user.identifier)) return state
          return {
            ignoredUsers: {
              ...state.ignoredUsers,
              [roomJid]: [...existing, user],
            },
          }
        })
      },

      setIgnoredForRoom: (roomJid, users) => {
        set((state) => {
          const newIgnored = { ...state.ignoredUsers }
          if (users.length === 0) {
            delete newIgnored[roomJid]
          } else {
            newIgnored[roomJid] = users
          }
          return { ignoredUsers: newIgnored }
        })
      },

      removeIgnored: (roomJid, identifier) => {
        set((state) => {
          const existing = state.ignoredUsers[roomJid]
          if (!existing) return state
          const filtered = existing.filter(u => u.identifier !== identifier)
          if (filtered.length === existing.length) return state
          const newIgnored = { ...state.ignoredUsers }
          if (filtered.length === 0) {
            delete newIgnored[roomJid]
          } else {
            newIgnored[roomJid] = filtered
          }
          return { ignoredUsers: newIgnored }
        })
      },

      isIgnored: (roomJid, identifier) => {
        const users = get().ignoredUsers[roomJid]
        return users?.some(u => u.identifier === identifier) ?? false
      },

      getIgnoredForRoom: (roomJid) => {
        return get().ignoredUsers[roomJid] ?? EMPTY_IGNORED_ARRAY
      },

      rehydrate: () => {
        api.persist.rehydrate()
      },

      reset: () => {
        set({ ignoredUsers: {} })
        api.persist.clearStorage()
      },
    }),
    {
      name: STORAGE_KEY_BASE,
      storage: createIgnoreStorage(scope),
    }
  )
)

export const ignoreStore = createIgnoreStore()

export function clearIgnoreStoreLocalData(jid: string): void {
  localStorage.removeItem(buildScopedStorageKey(STORAGE_KEY_BASE, jid))
}

/**
 * Check whether a room message was sent by an ignored user.
 *
 * Matching priority: occupantId (XEP-0421) > JID via nickToJidCache > nick.
 * Also cross-matches the stored `jid` field against `nickToJidCache` so that
 * messages without occupantId (e.g., MAM history) are still caught when the
 * identifier is an occupantId.
 */
export function isMessageFromIgnoredUser(
  ignoredUsers: IgnoredUser[],
  msg: { occupantId?: string; nick: string },
  nickToJidCache?: Map<string, string>,
): boolean {
  if (ignoredUsers.length === 0) return false
  const ignoredIds = new Set(ignoredUsers.map(u => u.identifier))
  const ignoredJids = new Set(ignoredUsers.map(u => u.jid).filter(Boolean))

  // Check occupantId first (XEP-0421, most reliable)
  if (msg.occupantId && ignoredIds.has(msg.occupantId)) return true
  // Check by JID via nickToJidCache (matches when identifier is bareJid OR occupantId with stored jid)
  if (nickToJidCache) {
    const jid = nickToJidCache.get(msg.nick)
    if (jid && (ignoredIds.has(jid) || ignoredJids.has(jid))) return true
  }
  // Check by nick (least reliable, last resort)
  if (ignoredIds.has(msg.nick)) return true
  return false
}

/**
 * Check whether a room message is a reply quoting an ignored user.
 *
 * When `replyTo.to` is present (XEP-0461), the value is the full occupant JID
 * (e.g. `room@conference/nick`).  We extract the nick and run the same
 * matching logic used for direct messages from ignored users.
 */
export function isReplyToIgnoredUser(
  ignoredUsers: IgnoredUser[],
  replyTo: { to?: string } | undefined,
  nickToJidCache?: Map<string, string>,
): boolean {
  if (!replyTo?.to || ignoredUsers.length === 0) return false

  const nick = getResource(replyTo.to)
  if (!nick) return false

  return isMessageFromIgnoredUser(ignoredUsers, { nick }, nickToJidCache)
}

/**
 * Strip reactions (XEP-0444) contributed by ignored users from a reactions map.
 *
 * Reactions are stored on the *target* message keyed by reactor nick. Because
 * the target is usually authored by a non-ignored user, the message survives
 * the message-level ignore filter — so an ignored user's emoji would still be
 * shown unless its reactor entry is removed here. Reactors are matched by nick
 * with the same logic used for messages (nick > JID via nickToJidCache).
 *
 * Returns the original `reactions` reference when nothing is removed, so
 * callers can rely on referential equality to skip re-renders. Returns
 * `undefined` when every reaction came from ignored users.
 */
export function filterIgnoredReactions(
  reactions: Record<string, string[]> | undefined,
  ignoredUsers: IgnoredUser[],
  nickToJidCache?: Map<string, string>,
): Record<string, string[]> | undefined {
  if (!reactions || ignoredUsers.length === 0) return reactions

  let changed = false
  const result: Record<string, string[]> = {}
  for (const [emoji, reactors] of Object.entries(reactions)) {
    const kept = reactors.filter(
      nick => !isMessageFromIgnoredUser(ignoredUsers, { nick }, nickToJidCache),
    )
    if (kept.length !== reactors.length) changed = true
    if (kept.length > 0) result[emoji] = kept
  }

  if (!changed) return reactions
  return Object.keys(result).length > 0 ? result : undefined
}

export type { IgnoreState }
