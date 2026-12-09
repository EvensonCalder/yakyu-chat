// @scope.file app.hooks.use_easter_egg_notifications
// @hash sha256:2366e4ebb167889b
// @ref default app.hooks.easter_egg_notification_decision sha256:4c7908cf07946c9a
// @ref default app.hooks.use_navigate_to_target sha256:f5e1364cb2dca0f6
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.xmppclient sha256:8d39640eb7d3e6ab
// @ref default sdk.hooks.use_xmpp sha256:76968f310001964f
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// Subscribes to chat:animation and room:animation client events to show clickable toasts and queue pending Replay markers for easter eggs received in inactive conversations.
// Verifies account ownership both on event arrival and when the toast action navigates.
import { useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { getBareJid, getLocalPart, useSDKStores, useXMPP } from '@fluux/sdk'
import { useToastStore } from '@/stores/toastStore'
import { useEasterEggMentionStore } from '@/stores/easterEggMentionStore'
import { useNavigateToTarget } from './useNavigateToTarget'
import { decideEasterEggNotification } from './easterEggNotificationDecision'

/**
 * Surfaces easter eggs received while their conversation is inactive:
 * a clickable toast (navigate + play on open) plus a transient pending-egg
 * marker that drives the Replay chip. Active-conversation and own-send eggs
 * are handled by the store binding (immediate play), so this hook ignores them.
 *
 * Call once in ChatLayout alongside useReactionNotifications.
 */
export function useEasterEggNotifications(): void {
  const { client } = useXMPP()
  const stores = useSDKStores()
  const { chat: chatStore, room: roomStore, connection: connectionStore } = stores
  const live = useRef(stores)
  live.current = stores
  const { t } = useTranslation()
  const { navigateToConversation, navigateToRoom } = useNavigateToTarget()

  useEffect(() => {
    if (!client?.subscribe) return
    const account = () => getBareJid(connectionStore.getState().jid ?? '')
    const owns = (jid: string) => !!jid && live.current === stores && account() === jid

    const unsubChat = client.subscribe('chat:animation', ({ conversationId, animation, senderJid }) => {
      const myJid = account()
      if (!owns(myJid)) return
      const isOwn = getBareJid(senderJid) === myJid
      const isActive = chatStore.getState().activeConversationId === conversationId
      if (decideEasterEggNotification({ isOwn, isActive }).kind !== 'notify') return

      const senderName = getLocalPart(senderJid)
      useToastStore.getState().addToast('info', t('easterEgg.mention', { name: senderName }), 6000, () => {
        if (owns(myJid)) navigateToConversation(conversationId)
      })
      useEasterEggMentionStore.getState().add({ id: conversationId, conversationId, animation, senderName })
    })

    const unsubRoom = client.subscribe('room:animation', ({ roomJid, animation, senderNick }) => {
      const myJid = account()
      if (!owns(myJid)) return
      const room = roomStore.getState().rooms.get(roomJid)
      if (!room) return
      const isOwn = senderNick === room.nickname
      const isActive = roomStore.getState().activeRoomJid === roomJid
      if (decideEasterEggNotification({ isOwn, isActive }).kind !== 'notify') return

      useToastStore.getState().addToast('info', t('easterEgg.mention', { name: senderNick }), 6000, () => {
        if (owns(myJid)) navigateToRoom(roomJid)
      })
      useEasterEggMentionStore.getState().add({ id: roomJid, conversationId: roomJid, animation, senderName: senderNick })
    })

    return () => {
      unsubChat()
      unsubRoom()
    }
  }, [client, stores, chatStore, roomStore, connectionStore, t, navigateToConversation, navigateToRoom])
}
