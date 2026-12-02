// @scope.file sdk.hooks.use_room_message_snapshots
// @hash sha256:b03260f8bde7f2cf
// @ref default sdk.hooks.shared.can_read_account_cache sha256:b7dbc0db2fb5db24
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// @ref default sdk.utils.room_message_snapshots sha256:3b3b6cbebc2e9799
// Reconcile an ordered list of room message snapshots (such as search or saved items) against live roomStore updates and account-scoped IndexedDB cache. Preserves account-scope isolation and avoids unnecessary state churn when consumer arrays are re-allocated with identical elements.

import { useEffect, useMemo, useState } from 'react'
import { useShallow } from 'zustand/react/shallow'
import type { RoomMessage } from '../core/types'
import { useSDKStores } from '../provider/SDKStoresContext'
import { useConnectionStore, useRoomStore } from '../react/storeHooks'
import { createRoomMessageSnapshotSelector, reconcileRoomMessageSnapshots, resolveRoomMessageSnapshot } from '../utils/roomMessageSnapshots'
import type { StorageScope } from '../utils/storageScope'
import { canReadAccountCache } from './shared/canReadAccountCache'

const selectMessages = (messages: RoomMessage[]) => messages

export function useRoomMessageSnapshots(roomJid: string | undefined, inputMessages: RoomMessage[]): RoomMessage[] {
  const { room: roomStore, captureAccountScope } = useSDKStores()
  // Array allocation by a consumer does not change the ordered message snapshots.
  const messages = useShallow(selectMessages)(inputMessages)
  const account = useConnectionStore(() => captureAccountScope().jid)
  const lookup = useMemo(() => ({ roomJid, messages, account, roomStore, captureAccountScope }),
    [roomJid, messages, account, roomStore, captureAccountScope])
  const selector = useMemo(() => createRoomMessageSnapshotSelector(lookup.messages, lookup.roomJid), [lookup])
  const observed = useRoomStore(useShallow(selector))
  const [cached, setCached] = useState<{
    lookup: typeof lookup
    scope: ReturnType<StorageScope['capture']>
    messages: RoomMessage[]
  }>()
  const source = cached?.lookup === lookup && cached.scope.isCurrent() ? cached.messages : messages
  const resolved = useMemo(() => reconcileRoomMessageSnapshots(source, observed), [source, observed])

  useEffect(() => {
    if (messages.length === 0) return
    const scope = lookup.captureAccountScope()
    setCached(previous => {
      const current = previous?.lookup === lookup && previous.scope.isCurrent() ? previous.messages : messages
      const next = reconcileRoomMessageSnapshots(current, observed)
      return next === current && previous?.lookup === lookup ? previous : { lookup, scope, messages: next }
    })
  }, [lookup, messages, observed])

  useEffect(() => {
    if (messages.length === 0) return
    const scope = lookup.captureAccountScope()
    if (!canReadAccountCache(lookup.captureAccountScope, scope.jid)) return
    let cancelled = false
    void Promise.all(messages.map(message => !roomJid || message.roomJid === roomJid
      ? resolveRoomMessageSnapshot(message, { scope, roomStore: lookup.roomStore }) : message)).then(next => {
      if (!cancelled && scope.isCurrent()) setCached(previous => ({ lookup, scope,
        messages: reconcileRoomMessageSnapshots(previous?.lookup === lookup ? previous.messages : messages, next),
      }))
    }).catch(() => undefined)
    return () => { cancelled = true }
  }, [roomJid, messages, lookup])

  return resolved
}
