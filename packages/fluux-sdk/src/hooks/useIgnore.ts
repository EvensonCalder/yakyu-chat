// @scope.file sdk.hooks.use_ignore
// @hash sha256:d4cfa49618551cd8
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Expose client-side per-room ignored user state and mutation/lookup callbacks backed by ignoreStore (matching by occupantId, bare JID, or nick).

import { useCallback } from 'react'
import { useShallow } from 'zustand/react/shallow'
import type { IgnoredUser } from '../stores/ignoreStore'
import { useSDKStores } from '../provider/SDKStoresContext'
import { useIgnoreStore } from '../react/storeHooks'

/**
 * Hook for managing per-room ignored users (client-side).
 *
 * Ignored users' messages are hidden in the room view.
 * State is persisted to localStorage.
 *
 * Identifier priority for matching: occupantId (XEP-0421) > bareJid > nick.
 *
 * @returns An object containing ignore state and actions
 *
 * @example Ignoring an occupant in a room
 * ```tsx
 * function OccupantActions({ roomJid, occupant }: { roomJid: string; occupant: RoomOccupant }) {
 *   const { isIgnored, addIgnored, removeIgnored } = useIgnore()
 *   const identifier = occupant.occupantId || occupant.jid || occupant.nick
 *   const ignored = isIgnored(roomJid, identifier)
 *
 *   return (
 *     <button onClick={() => ignored
 *       ? removeIgnored(roomJid, identifier)
 *       : addIgnored(roomJid, { identifier, displayName: occupant.nick })
 *     }>
 *       {ignored ? 'Stop ignoring' : 'Ignore'}
 *     </button>
 *   )
 * }
 * ```
 *
 * @category Hooks
 */
export function useIgnore() {
  const { ignore: ignoreStore } = useSDKStores()
  const ignoredUsers = useIgnoreStore(useShallow((s) => s.ignoredUsers))

  const addIgnored = useCallback(
    (roomJid: string, user: IgnoredUser) => {
      ignoreStore.getState().addIgnored(roomJid, user)
    },
    [ignoreStore]
  )

  const removeIgnored = useCallback(
    (roomJid: string, identifier: string) => {
      ignoreStore.getState().removeIgnored(roomJid, identifier)
    },
    [ignoreStore]
  )

  const isIgnored = useCallback(
    (roomJid: string, identifier: string): boolean => {
      return ignoreStore.getState().isIgnored(roomJid, identifier)
    },
    [ignoreStore]
  )

  const getIgnoredForRoom = useCallback(
    (roomJid: string): IgnoredUser[] => {
      return ignoreStore.getState().getIgnoredForRoom(roomJid)
    },
    [ignoreStore]
  )

  return {
    ignoredUsers,
    addIgnored,
    removeIgnored,
    isIgnored,
    getIgnoredForRoom,
  }
}
