// @scope.file app.hooks.use_reaction_notifications
// @hash sha256:90d83b30c572b7dd
// @ref default app.hooks.reaction_notification_decision sha256:9e7fc1a45e300c6b
// @ref default app.hooks.use_navigate_to_target sha256:f5e1364cb2dca0f6
// @ref default app.utils.reaction_notification_text sha256:c622a18d6598d5f9
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.xmppclient sha256:18694a358663fb4d
// @ref default sdk.hooks.use_xmpp sha256:76968f310001964f
// @ref default sdk.messages.identity sha256:73f8b6573882476f
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// Subscribes to live chat and room reaction events, resolving non-resident reacted messages from the conversation-scoped durable cache and normalizing stanza IDs to canonical client IDs. Dispatches clickable navigation toasts or in-flow mention chips guarded by current account ownership.

import { useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { findMessageById, getBareJid, getLocalPart, useSDKStores, useXMPP } from '@fluux/sdk'
import { getMessage, getMessageByStanzaId } from '@fluux/sdk/cache'
import { useToastStore } from '@/stores/toastStore'
import { useReactionMentionStore } from '@/stores/reactionMentionStore'
import { formatReactionNotification, reactionPreviewText } from '@/utils/reactionNotificationText'
import { useNavigateToTarget } from './useNavigateToTarget'
import { decideReactionNotification, type ReactionDecision } from './reactionNotificationDecision'

/**
 * Subscribes to reaction events and surfaces them as:
 * - A clickable toast (conversation not active) that navigates + scrolls to the message
 * - An in-flow mention chip (conversation active, message not last)
 * - Nothing (MAM replay, own reaction, not our message, or active + last message)
 *
 * Should be called once in GlobalEffects alongside other top-level effect hooks.
 */
export function useReactionNotifications(): void {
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

    const dispatchDecision = (
      decision: ReactionDecision,
      m: {
        conversationId: string
        messageId: string
        reactorName: string
        emoji: string
        preview: string
        isRoom: boolean
        account: string
      },
    ) => {
      if (decision.kind === 'none' || !owns(m.account)) return

      const label = formatReactionNotification(t, { name: m.reactorName, emoji: m.emoji, preview: m.preview })

      if (decision.kind === 'toast') {
        useToastStore.getState().addToast('info', label, 6000, () => {
          if (!owns(m.account)) return
          // Navigate by message reference: navigateToConversation/navigateToRoom set the
          // target's `targetMessageId` before activating, so the message list loads the
          // history slice around it (getMessagesAround) and scrolls — even when the reacted
          // message is far outside the loaded window. A DOM-query jump would silently no-op
          // there (#923).
          if (m.isRoom) {
            navigateToRoom(m.conversationId, m.messageId)
          } else {
            navigateToConversation(m.conversationId, m.messageId)
          }
        })
      } else {
        // decision.kind === 'mention'
        useReactionMentionStore.getState().addMention({
          id: `${m.conversationId}:${m.messageId}`,
          conversationId: m.conversationId,
          messageId: m.messageId,
          reactorName: m.reactorName,
          emoji: m.emoji,
          preview: m.preview,
        })
      }
    }

    const unsubChat = client.subscribe('chat:reactions', async ({ conversationId, messageId, reactorJid, emojis, isLive }) => {
      // Only live reactions notify. Bail before any store/cache work so a MAM or
      // replayed reaction never triggers a durable-cache read we'd discard.
      if (!isLive) return

      // Skip own reactions
      const myJid = account()
      if (!owns(myJid) || getBareJid(reactorJid) === myJid) return

      // Only notify for our own outgoing messages. The resident array holds only
      // the active conversation's messages (deactivation evicts the rest), and even
      // the active conversation keeps only its latest window. When the reacted
      // message isn't resident — the toast case (conversation not active) or a
      // reaction on an off-screen older message — fall back to the durable cache.
      const residentMessages = chatStore.getState().messages.get(conversationId)
      let message = residentMessages ? findMessageById([...residentMessages], messageId) : undefined
      if (!message) {
        // Both lookups are conversation-scoped: a client id names a message in ONE
        // stream and repeats across them, so an unscoped read can answer with another
        // conversation's row (see docs/MESSAGE_IDENTIFIERS.md).
        message = (await getMessage('chat', conversationId, messageId, myJid))
          ?? (await getMessageByStanzaId('chat', conversationId, messageId, myJid))
          ?? undefined
      }
      if (!message?.isOutgoing) return

      // The reactor references the message by whatever id tier its client used —
      // for archived messages that's the server stanza-id, not our client id. The
      // navigation/scroll machinery (targetMessageId → getIndexForMessageId /
      // data-message-id) resolves only the client id, so normalize to it here.
      const canonicalMessageId = message.id

      // "Last message" only applies while the conversation is active and the message
      // is resident; a cache-recovered message is either non-active (→ toast) or
      // off-screen in the active conversation (→ mention), never the last message.
      const isLastMessage =
        residentMessages && residentMessages.length > 0 ? residentMessages[residentMessages.length - 1].id === canonicalMessageId : false

      const reactorName = getLocalPart(reactorJid)
      const decision = decideReactionNotification(
        { conversationId, messageId: canonicalMessageId, reactorName, emojis, isLive },
        {
          activeConversationId: chatStore.getState().activeConversationId,
          isLastMessage,
          isOwnOutgoing: true,
        },
      )

      dispatchDecision(decision, {
        conversationId,
        messageId: canonicalMessageId,
        reactorName,
        emoji: emojis[0] ?? '',
        preview: reactionPreviewText(message, t),
        isRoom: false,
        account: myJid,
      })
    })

    const unsubRoom = client.subscribe('room:reactions', async ({ roomJid, messageId, reactorNick, emojis, isLive }) => {
      // Only live reactions notify — bail before any store/cache work.
      if (!isLive) return
      const myJid = account()
      if (!owns(myJid)) return

      // Only act if we know the room
      const state = roomStore.getState()
      const room = state.rooms.get(roomJid)
      if (!room) return

      // Skip own reactions (by nick)
      if (reactorNick === room.nickname) return

      // Only notify for our own messages (identified by nick). Rooms keep just the
      // resident window in RAM, so a reaction to an own message that has scrolled
      // out of the window isn't found there — fall back to the durable cache, same
      // as the 1:1 path.
      const roomMessages = roomStore.getState().messages.get(roomJid) ?? []
      let message = state.getMessage(roomJid, messageId)
      if (!message) {
        message = (await getMessage('room', roomJid, messageId, myJid)) ?? (await getMessageByStanzaId('room', roomJid, messageId, myJid)) ?? undefined
      }
      if (!message || message.nick !== room.nickname) return

      // MUC reactions reference the server stanza-id; navigation needs the client id
      // (same normalization as the 1:1 path above).
      const canonicalMessageId = message.id

      const isActive = state.activeRoomJid === roomJid
      const isLastMessage = roomMessages.length > 0 ? roomMessages[roomMessages.length - 1].id === canonicalMessageId : false

      const decision = decideReactionNotification(
        { conversationId: roomJid, messageId: canonicalMessageId, reactorName: reactorNick, emojis, isLive },
        {
          activeConversationId: isActive ? roomJid : null,
          isLastMessage,
          isOwnOutgoing: true,
        },
      )

      dispatchDecision(decision, {
        conversationId: roomJid,
        messageId: canonicalMessageId,
        reactorName: reactorNick,
        emoji: emojis[0] ?? '',
        preview: reactionPreviewText(message, t),
        isRoom: true,
        account: myJid,
      })
    })

    return () => {
      unsubChat()
      unsubRoom()
    }
  }, [client, stores, chatStore, roomStore, connectionStore, t, navigateToConversation, navigateToRoom])
}
