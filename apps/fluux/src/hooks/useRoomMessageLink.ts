// @scope.file app.hooks.use_room_message_link
// @hash sha256:d3d5ae5ca3ec859f
// @ref default app.hooks.use_navigate_to_target sha256:f5e1364cb2dca0f6
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.messages.room_authority sha256:24f2bb357b1444bb
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.provider.xmppprovider sha256:f2a95463cbf09024
// Resolves room message links across a deliberate room join while chaining behind any in-flight archive catch-up bridge so earlier pages cannot displace the target. Preserves pending links across transient disconnects and StrictMode replays, clears them on account change, and bridges gaps only for freshly fetched archive hits.

import { useCallback, useLayoutEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { getLocalPart, getBareJid, messageRowRef, useSDKStores, useXMPPContext, type RoomMessageLink } from '@fluux/sdk'
import { useNavigateToTarget } from './useNavigateToTarget'
import { useToastStore } from '@/stores/toastStore'

/** One pending link survives a deliberate room join, but never an account change. */
export function useRoomMessageLink() {
  const { client } = useXMPPContext()
  const { connection: connectionStore, room: roomStore } = useSDKStores()
  const { navigateToRoom } = useNavigateToTarget()
  const { t } = useTranslation()
  const addToast = useToastStore(state => state.addToast)
  const pending = useRef<(RoomMessageLink & { client: typeof client; account: string; running: boolean; onFailure?: (kind: 'absent' | 'unknown') => void; owns?: () => boolean }) | null>(null)
  const mounted = useRef(false)
  const bridges = useRef(new Map<string, Promise<void>>())
  const live = useRef({ client, navigateToRoom, t, addToast })
  live.current = { client, navigateToRoom, t, addToast }

  const resolve = useCallback(async () => {
    const target = pending.current
    if (!target || live.current.client !== target.client || target.running || !roomStore.getState().rooms.get(target.roomJid)?.joined) return
    const account = () => getBareJid(connectionStore.getState().jid ?? '')
    if (account() !== target.account || target.owns?.() === false) { pending.current = null; return }
    target.running = true
    const current = () => mounted.current && live.current.client === target.client && pending.current === target
      && account() === target.account && target.owns?.() !== false
    const bridgeKey = JSON.stringify([target.account, target.roomJid])
    try {
      // An earlier archive link may still be filling this room. Position the
      // next target only after those pages, rather than letting them displace it.
      const earlierBridge = bridges.current.get(bridgeKey)
      if (earlierBridge) await earlierBridge
      if (!current()) return
      const result = await client.messages.locateRoomMessage(target.roomJid, target.stanzaId)
      if (!current()) return
      if (result.kind === 'found') {
        pending.current = null
        live.current.navigateToRoom(target.roomJid, messageRowRef(result.message))
        // Only freshly fetched archive context needs a seam walk. A held gap
        // must not make resident/cache hits download the same history again.
        if (result.source === 'archive' && roomStore.getState().roomGaps.get(target.roomJid)?.length) {
          const bridge = client.messages.catchUpTo(target.roomJid, result.message.timestamp.toISOString())
            .catch(error => console.warn('Could not bridge room message history', error))
          bridges.current.set(bridgeKey, bridge)
          void bridge.finally(() => {
            if (bridges.current.get(bridgeKey) === bridge) bridges.current.delete(bridgeKey)
          })
        }
      } else {
        roomStore.getState().setTargetMessageId(null)
        await roomStore.getState().recenterToLatest(target.roomJid)
        if (!current()) return
        pending.current = null
        live.current.navigateToRoom(target.roomJid)
        target.onFailure?.(result.kind)
        live.current.addToast('error', result.kind === 'absent'
          ? live.current.t('chat.linkedMessageUnavailable', 'This message is no longer available')
          : live.current.t('chat.linkedMessageLoadFailed', 'Could not load this message'))
      }
    } catch (error) {
      if (!current()) return
      pending.current = null
      roomStore.getState().setTargetMessageId(null)
      live.current.navigateToRoom(target.roomJid)
      target.onFailure?.('unknown')
      live.current.addToast('error', live.current.t('chat.linkedMessageLoadFailed', 'Could not load this message'))
      console.warn('Could not resolve room message link', error)
    }
  }, [client, connectionStore, roomStore])

  useLayoutEffect(() => {
    mounted.current = true
    // Losing membership can be a network reset, not a cancelled request. Let an
    // in-flight lookup settle so it can report failure once instead of vanishing.
    const unsubscribeRoom = roomStore.subscribe(() => { void resolve() })
    const unsubscribeAccount = connectionStore.subscribe(state => {
      if (pending.current && getBareJid(state.jid ?? '') !== pending.current.account) pending.current = null
    })
    void resolve()
    // Keep the target through StrictMode's effect replay. Actual unmounts lose
    // authority via mounted; a later mount owns a different ref.
    return () => { mounted.current = false; unsubscribeRoom(); unsubscribeAccount() }
  }, [connectionStore, roomStore, resolve])

  return useCallback((link: RoomMessageLink, onFailure?: (kind: 'absent' | 'unknown') => void, owns?: () => boolean) => {
    const account = getBareJid(connectionStore.getState().jid ?? '')
    if (!account || live.current.client !== client) return
    pending.current = { ...link, client, account, running: false, onFailure, owns }
    const rooms = roomStore.getState()
    let room = rooms.rooms.get(link.roomJid)
    if (!room) {
      room = { jid: link.roomJid, name: getLocalPart(link.roomJid), nickname: getLocalPart(account),
        joined: false, isBookmarked: false, occupants: new Map(), unreadCount: 0, mentionsCount: 0, typingUsers: new Set() }
      rooms.addRoom(room)
    }
    if (!room.joined) live.current.navigateToRoom(link.roomJid)
    void resolve()
  }, [resolve])
}
