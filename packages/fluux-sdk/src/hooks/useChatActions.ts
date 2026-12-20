// @scope.file sdk.hooks.use_chat_actions
// @hash sha256:5005efa911f468a7
// @ref default sdk.hooks.shared.capture_history_target sha256:bb3bfca194039bc5
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// Provide stable 1:1 chat action callbacks (messaging, reactions, corrections, retractions, read pointers, drafts, and backward history) with zero Zustand store subscriptions. Reads stores imperatively via getState() so action-only components do not re-render during sync.

import type { ChatMessageTarget, DataReference } from '../core/types/chat'
import type { MessageRowRef } from '../utils/messageIdentity'
import { useCallback, useMemo } from 'react'
import { useXMPPContext } from '../provider'
import { useSDKStores } from '../provider/SDKStoresContext'
import type { Conversation, ChatStateNotification, FileAttachment, SendMessageOptions } from '../core'
import { createFetchOlderHistory, pickOldestArchiveId } from './shared'
import { captureHistoryTarget } from './shared/captureHistoryTarget'

/**
 * Action-only counterpart to `useChat()`.
 *
 * Returns the same actions as `useChat()` but performs ZERO store subscriptions.
 * Use this in components that only need to invoke chat actions and do not need
 * to react to chat state changes.
 *
 * Calling `useChat()` subscribes the component to many chat store values
 * (`conversations`, `activeMessages`, `typingStates`, `drafts`, MAM state, etc.).
 * `useChatActions()` reads actions directly via `chatStore.getState()`, avoiding
 * any subscription.
 *
 * @returns A stable object of chat action callbacks
 *
 * @category Hooks
 */
export function useChatActions() {
  const { client } = useXMPPContext()
  const { chat: chatStore, connection: connectionStore, captureAccountScope, chatReadStateGeneration } = useSDKStores()

  const sendMessage = useCallback(
    async (
      to: string,
      body: string,
      // A 1:1 message carries no mentions (those address room occupants), only data references.
      options?: Omit<SendMessageOptions, 'references'> & { references?: DataReference[] }
    ): Promise<string> => {
      return await client.messages.sendMessage(to, body, options)
    },
    [client]
  )

  // Hydrates the message cache before marking active (see chatStore.activateConversation)
  const setActiveConversation = useCallback(async (id: string | null) => {
    await chatStore.getState().activateConversation(id)
  }, [chatStore])

  const addConversation = useCallback((conv: Conversation) => {
    chatStore.getState().addConversation(conv)
  }, [chatStore])

  const deleteConversation = useCallback((id: string) => {
    chatStore.getState().deleteConversation(id)
  }, [chatStore])

  const markAsRead = useCallback((conversationId: string) => {
    chatStore.getState().markAsRead(conversationId)
  }, [chatStore])

  const markReadToNewest = useCallback((conversationId: string) => {
    chatStore.getState().markReadToNewest(conversationId)
  }, [chatStore])

  const archiveConversation = useCallback((id: string) => {
    chatStore.getState().archiveConversation(id)
  }, [chatStore])

  const unarchiveConversation = useCallback((id: string) => {
    chatStore.getState().unarchiveConversation(id)
  }, [chatStore])

  const isArchived = useCallback((id: string) => {
    return chatStore.getState().isArchived(id)
  }, [chatStore])

  const sendChatState = useCallback(
    async (to: string, state: ChatStateNotification, onWritten?: () => void) => {
      await client.messages.sendChatState(to, state, onWritten)
    },
    [client]
  )

  const sendReaction = useCallback(
    async (to: string, messageId: ChatMessageTarget, emojis: string[]) => {
      await client.messages.sendReaction(to, messageId, emojis)
    },
    [client]
  )

  const sendCorrection = useCallback(
    async (conversationId: string, messageId: ChatMessageTarget, newBody: string, attachment?: FileAttachment) => {
      await client.messages.sendCorrection(conversationId, messageId, newBody, attachment)
    },
    [client]
  )

  const retractMessage = useCallback(
    async (conversationId: string, messageId: ChatMessageTarget) => {
      await client.messages.sendRetraction(conversationId, messageId)
    },
    [client]
  )

  const sendEasterEgg = useCallback(
    async (to: string, animation: string) => {
      await client.messages.sendEasterEgg(to, animation)
    },
    [client]
  )

  const clearAnimation = useCallback(() => {
    chatStore.getState().clearAnimation()
  }, [chatStore])

  const setDraft = useCallback((conversationId: string, text: string) => {
    chatStore.getState().setDraft(conversationId, text)
  }, [chatStore])

  const getDraft = useCallback((conversationId: string) => {
    return chatStore.getState().getDraft(conversationId)
  }, [chatStore])

  const clearDraft = useCallback((conversationId: string) => {
    chatStore.getState().clearDraft(conversationId)
  }, [chatStore])

  const clearFirstNewMessageId = useCallback((conversationId: string) => {
    chatStore.getState().clearFirstNewMessageId(conversationId)
  }, [chatStore])

  const resyncDividerToReadPointer = useCallback((conversationId: string) => {
    chatStore.getState().resyncDividerToReadPointer(conversationId)
  }, [chatStore])

  const advanceReadPointer = useCallback((conversationId: string, row: MessageRowRef) => {
    chatStore.getState().advanceReadPointer(conversationId, row)
  }, [chatStore])

  const fetchHistory = useCallback(
    async (conversationId?: string): Promise<void> => {
      const connectionStatus = connectionStore.getState().status
      if (connectionStatus !== 'online') return

      const targetId = conversationId ?? chatStore.getState().activeConversationId
      if (!targetId) return

      const conversation = chatStore.getState().conversations.get(targetId)
      if (!conversation || conversation.type !== 'chat') return

      const mamState = chatStore.getState().getMAMQueryState(targetId)
      if (mamState.isLoading) return

      const ownsTarget = captureHistoryTarget(targetId, captureAccountScope, chatReadStateGeneration)
      chatStore.getState().setMAMLoading(targetId, true)

      try {
        const cachedMessages = chatStore.getState().messages.get(targetId)
        if (!cachedMessages || cachedMessages.length === 0) {
          await chatStore.getState().loadMessagesFromCache(targetId, { limit: 100 })
        }

        // Latest-first orchestrator (same as chatSideEffects' active-conversation
        // catch-up). The ACTIVE conversation must not stitch: Phase B's
        // keep-oldest-evict would trim its resident live edge out from under the
        // open view. A NON-active target (e.g. background prefetch for a conversation
        // the user isn't looking at) SHOULD stitch, so its unread region becomes
        // contiguous with the read pointer instead of leaving a gap.
        const isActive = targetId === chatStore.getState().activeConversationId
        if (!ownsTarget() || connectionStore.getState().status !== 'online' || (conversationId === undefined && !isActive)) return
        await client.messages.refreshHistory(conversation.id, {
          stitchReadPointer: !isActive,
        })
      } catch (error) {
        console.error('Failed to fetch history:', error)
      } finally {
        if (ownsTarget()) chatStore.getState().setMAMLoading(targetId, false)
      }
    },
    [client, chatStore, connectionStore, captureAccountScope, chatReadStateGeneration]
  )

  const fetchOlderHistory = useMemo(
    () =>
      createFetchOlderHistory({
        getConnectionStatus: () => connectionStore.getState().status,
        captureScope: captureAccountScope,
        getTargetGeneration: chatReadStateGeneration,
        getActiveId: () => chatStore.getState().activeConversationId,
        isValidTarget: (id) => {
          const conversation = chatStore.getState().conversations.get(id)
          return !!conversation && conversation.type === 'chat'
        },
        getMAMState: (id) => chatStore.getState().getMAMQueryState(id),
        setMAMLoading: (id, loading) => chatStore.getState().setMAMLoading(id, loading),
        loadFromCache: (id, limit) => chatStore.getState().loadOlderMessagesFromCache(id, limit),
        getOldestMessageId: (id) => pickOldestArchiveId(chatStore.getState().messages.get(id) ?? []),
        clearInvalidArchiveCursor: (id, cursor) => chatStore.getState().clearMessageStanzaId(id, cursor),
        getOldestTimestamp: (id) => chatStore.getState().messages.get(id)?.[0]?.timestamp,
        queryMAM: async (id, beforeId) => {
          const conversation = chatStore.getState().conversations.get(id)
          if (conversation) {
            await client.messages.queryMAM({ with: conversation.id, before: beforeId })
          }
        },
        queryMAMByEndTime: async (id, endIso) => {
          const conversation = chatStore.getState().conversations.get(id)
          if (conversation) {
            await client.messages.queryMAM({ with: conversation.id, end: endIso, before: '' })
          }
        },
        errorLogPrefix: 'Failed to fetch older chat history',
      }),
    [client, chatStore, connectionStore, captureAccountScope, chatReadStateGeneration]
  )

  return useMemo(
    () => ({
      sendMessage,
      setActiveConversation,
      addConversation,
      deleteConversation,
      markAsRead,
      markReadToNewest,
      archiveConversation,
      unarchiveConversation,
      isArchived,
      sendChatState,
      sendReaction,
      sendCorrection,
      retractMessage,
      sendEasterEgg,
      clearAnimation,
      setDraft,
      getDraft,
      clearDraft,
      clearFirstNewMessageId,
      resyncDividerToReadPointer,
      advanceReadPointer,
      fetchHistory,
      fetchOlderHistory,
    }),
    [
      sendMessage,
      setActiveConversation,
      addConversation,
      deleteConversation,
      markAsRead,
      markReadToNewest,
      archiveConversation,
      unarchiveConversation,
      isArchived,
      sendChatState,
      sendReaction,
      sendCorrection,
      retractMessage,
      sendEasterEgg,
      clearAnimation,
      setDraft,
      getDraft,
      clearDraft,
      clearFirstNewMessageId,
      resyncDividerToReadPointer,
      advanceReadPointer,
      fetchHistory,
      fetchOlderHistory,
    ]
  )
}
