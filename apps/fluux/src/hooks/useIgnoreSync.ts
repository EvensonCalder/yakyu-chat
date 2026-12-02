// @scope.file app.hooks.use_ignore_sync
// @hash sha256:a540ac1c943a1979
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.modules.ignore sha256:3bbf737c26de1ee4
// @ref default sdk.hooks.use_xmpp sha256:76968f310001964f
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Lazily syncs per-room ignored-user lists with XMPP PEP (XEP-0223), fetching once per room on first activation per session and debouncing subsequent local mutations.
// Preserves edits made while an initial fetch is in flight and rolls back the tracked server baseline on publish failure so the next mutation retries.
import { useEffect, useMemo, useRef } from 'react'
import { getBareJid, useSDKStores, useXMPP } from '@fluux/sdk'
import { useConnectionStore, useRoomStore } from '@fluux/sdk/react'

const PUBLISH_DEBOUNCE_MS = 1000

type IgnoreStore = ReturnType<typeof useSDKStores>['ignore']

function serializeRoom(ignoreStore: IgnoreStore, roomJid: string): string {
  return JSON.stringify(ignoreStore.getState().ignoredUsers[roomJid] || [])
}

type IgnoreClient = ReturnType<typeof useXMPP>['client']

/**
 * Publish a room's list when it differs from the last list known to match the
 * server. `serverState` has no entry for a room whose fetch has not settled.
 */
function publishIfChanged(client: IgnoreClient, ignoreStore: IgnoreStore, serverState: Record<string, string>, roomJid: string): void {
  const previousJson = serverState[roomJid]
  if (previousJson === undefined) return
  const currentJson = serializeRoom(ignoreStore, roomJid)
  if (currentJson === previousJson) return

  const users = ignoreStore.getState().ignoredUsers[roomJid]
  const request = !users || users.length === 0
    ? client.ignore.removeIgnoredUsers(roomJid)
    : client.ignore.setIgnoredUsers(roomJid, users)
  serverState[roomJid] = currentJson
  request.catch((err: unknown) => {
    // Restore the baseline so the next change retries the publish.
    if (serverState[roomJid] === currentJson) serverState[roomJid] = previousJson
    console.warn('[Fluux] Failed to publish ignored users for room', roomJid, err)
  })
}

/**
 * Syncs ignored users with PEP (XEP-0223) when connected.
 *
 * Lazy strategy: fetches from server only on first room activation per session.
 * Saves per-room changes to PEP when ignoreStore mutates (debounced).
 */
export function useIgnoreSync() {
  const status = useConnectionStore((s) => s.status)
  const account = useConnectionStore((s) => getBareJid(s.jid ?? ''))
  const activeRoomJid = useRoomStore((s) => s.activeRoomJid)
  const { client } = useXMPP()
  const { ignore: ignoreStore, connection } = useSDKStores()

  const session = useMemo(() => ({
    fetchedRooms: new Set<string>(),
    serverState: Object.create(null) as Record<string, string>,
  }), [account, client, ignoreStore, status])
  const active = useRef(session)
  active.current = session

  // Lazy fetch: load ignored users from PEP on first room activation
  useEffect(() => {
    if (status !== 'online' || !activeRoomJid || session.fetchedRooms.has(activeRoomJid)) return
    session.fetchedRooms.add(activeRoomJid)

    const roomJid = activeRoomJid
    const current = () => active.current === session && getBareJid(connection.getState().jid ?? '') === account
    const localAtFetch = serializeRoom(ignoreStore, roomJid)

    client.ignore.fetchIgnoredUsersForRoom(roomJid).then((serverUsers) => {
      if (!current()) return
      const changedDuringFetch = serializeRoom(ignoreStore, roomJid) !== localAtFetch
      if (serverUsers.length > 0 && !changedDuringFetch) {
        // Server wins over data that only came from localStorage.
        ignoreStore.getState().setIgnoredForRoom(roomJid, serverUsers)
      }
      // A local list the server does not have stays local until it changes;
      // an edit made while the fetch was in flight is newer than both.
      session.serverState[roomJid] = serverUsers.length > 0
        ? JSON.stringify(serverUsers)
        : localAtFetch
      publishIfChanged(client, ignoreStore, session.serverState, roomJid)
    }).catch(() => {
      if (!current()) return
      // Server fetch failed: keep local data as the baseline.
      session.serverState[roomJid] = localAtFetch
      publishIfChanged(client, ignoreStore, session.serverState, roomJid)
    })
  }, [account, status, activeRoomJid, client, connection, ignoreStore, session])

  // Save on change (debounced)
  useEffect(() => {
    if (status !== 'online') return

    let debounceTimer: ReturnType<typeof setTimeout> | null = null

    const unsubscribe = ignoreStore.subscribe(() => {
      if (debounceTimer) clearTimeout(debounceTimer)
      debounceTimer = setTimeout(() => {
        if (active.current !== session || getBareJid(connection.getState().jid ?? '') !== account) return
        for (const roomJid of Object.keys(session.serverState)) {
          publishIfChanged(client, ignoreStore, session.serverState, roomJid)
        }
      }, PUBLISH_DEBOUNCE_MS)
    })

    return () => {
      unsubscribe()
      if (debounceTimer) clearTimeout(debounceTimer)
    }
  }, [account, status, client, connection, ignoreStore, session])
}
