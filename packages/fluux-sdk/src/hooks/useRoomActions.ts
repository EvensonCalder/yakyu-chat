// @scope.file sdk.hooks.use_room_actions
// @hash sha256:f869612ddfcb37f7
// @ref default sdk.hooks.use_polls sha256:92e7cf87426b09fc
// @ref default sdk.hooks.use_room_management sha256:a93886e1aca7eaa7
// @ref default sdk.hooks.use_room_moderation sha256:39e0e09ae306441d
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.utils.moderation sha256:6c7dbeba89c352aa
// Provide stable MUC room action callbacks (join/leave, messaging, reactions, corrections, retractions, read pointers, drafts, backward history, plus composed poll, moderation, and management slices) with zero store subscriptions.

import { isSpamModerated } from '../utils/moderation'
import type { MessageRowRef } from '../utils/messageIdentity'
import { useCallback, useMemo } from 'react'
import { useXMPPContext } from '../provider'
import { useSDKStores } from '../provider/SDKStoresContext'
import type {
  ChatStateNotification,
  FileAttachment,
  RoomFeatures,
  SendMessageOptions,
  ReplyTarget,
} from '../core/types'
import { createFetchOlderHistory, pickOldestArchiveId } from './shared'
import { usePolls } from './usePolls'
import { useRoomModeration } from './useRoomModeration'
import { useRoomManagement } from './useRoomManagement'

/** {@link SendMessageOptions} with the room reply rule applied. */
type RoomSendMessageOptions = Omit<SendMessageOptions, 'replyTo'> & {
  replyTo?: ReplyTarget & { to: string }
}

/**
 * Action-only counterpart to `useRoom()`.
 *
 * Returns the same actions as `useRoom()` but performs ZERO store subscriptions.
 * Use this in components that only need to invoke room actions and do not need
 * to react to room state changes (e.g. modals that fire-and-close).
 *
 * Calling `useRoom()` subscribes the component to ~15 room store values
 * (`activeRoom`, `activeMessages`, `joinedRooms`, `roomsWithUnreadCount`, etc.),
 * causing it to re-render on every room store update. During background MAM
 * sync this can produce hundreds of re-renders per second. `useRoomActions()`
 * avoids this by reading actions directly via `roomStore.getState()`.
 *
 * The poll / moderation / management slices are the FOCUSED hooks
 * (`usePolls`, `useRoomModeration`, `useRoomManagement`) composed here; prefer
 * those directly in components that only work with one slice.
 *
 * @returns A stable object of room action callbacks
 *
 * @example
 * ```tsx
 * function InviteModal({ room }: { room: Room }) {
 *   const { inviteMultipleToRoom } = useRoomActions()
 *   // No re-render when other rooms update during sync
 * }
 * ```
 *
 * @category Hooks
 */
export function useRoomActions() {
  const { client } = useXMPPContext()
  const { room: roomStore, connection: connectionStore, captureAccountScope, roomReadStateGeneration } = useSDKStores()

  // Focused action slices (each subscribes to nothing).
  const polls = usePolls()
  const moderation = useRoomModeration()
  const management = useRoomManagement()

  const joinRoom = useCallback(
    async (roomJid: string, nickname: string, options?: { maxHistory?: number; password?: string; knownFeatures?: RoomFeatures | null }) => {
      await client.rooms.joinRoom(roomJid, nickname, options)
    },
    [client]
  )

  const joinResult = useCallback(
    async (roomJid: string): Promise<void> => {
      await client.rooms.joinResult(roomJid)
    },
    [client]
  )

  const changeNick = useCallback(
    async (roomJid: string, newNick: string): Promise<void> => {
      await client.rooms.changeNick(roomJid, newNick)
    },
    [client]
  )

  /**
   * Inspect a room via disco#info WITHOUT joining (no side effects). Use before
   * joining to decide whether to warn about real-JID exposure (issue #37). The
   * returned object can be passed back to `joinRoom` as `knownFeatures` to avoid
   * a second disco query. Returns null if the room cannot be reached.
   */
  const getRoomInfo = useCallback(
    async (roomJid: string): Promise<RoomFeatures | null> => {
      return await client.rooms.queryRoomFeatures(roomJid)
    },
    [client]
  )

  /** Record that the user accepted joining a room that exposes their real JID. */
  const acknowledgeNonAnonymousRoom = useCallback((roomJid: string) => {
    roomStore.getState().acknowledgeNonAnonymousRoom(roomJid)
  }, [roomStore])

  /** Whether the user has already acknowledged this room's real-JID exposure. */
  const isNonAnonymousRoomAcknowledged = useCallback((roomJid: string) => {
    return roomStore.getState().isNonAnonymousRoomAcknowledged(roomJid)
  }, [roomStore])

  const createQuickChat = useCallback(
    async (nickname: string, topic?: string, invitees?: string[], locale?: string): Promise<string> => {
      return await client.rooms.createQuickChat(nickname, topic, invitees, locale)
    },
    [client]
  )

  const leaveRoom = useCallback(
    async (roomJid: string) => {
      await client.rooms.leaveRoom(roomJid)
    },
    [client]
  )

  const getRoom = useCallback(
    (roomJid: string) => roomStore.getState().rooms.get(roomJid),
    [roomStore]
  )

  // Hydrates the message cache before marking active (see roomStore.activateRoom)
  const setActiveRoom = useCallback(async (roomJid: string | null) => {
    await roomStore.getState().activateRoom(roomJid)
  }, [roomStore])

  const markAsRead = useCallback((roomJid: string) => {
    roomStore.getState().markAsRead(roomJid)
  }, [roomStore])

  const markReadToNewest = useCallback((roomJid: string) => {
    roomStore.getState().markReadToNewest(roomJid)
  }, [roomStore])

  const markAllRoomsRead = useCallback(() => {
    roomStore.getState().markAllRoomsRead()
  }, [roomStore])

  const sendMessage = useCallback(
    async (
      roomJid: string,
      body: string,
      // XEP-0461 §4: a reply in a room names the occupant it answers, so `to`
      // is required here even though the protocol leaves it optional.
      options?: RoomSendMessageOptions
    ): Promise<string> => {
      return await client.messages.sendMessage(roomJid, body, options)
    },
    [client]
  )

  const sendReaction = useCallback(
    async (roomJid: string, messageId: string, emojis: string[]) => {
      await client.messages.sendReaction(roomJid, messageId, emojis)
    },
    [client]
  )

  const sendCorrection = useCallback(
    async (roomJid: string, messageId: string, newBody: string, attachment?: FileAttachment) => {
      await client.messages.sendCorrection(roomJid, messageId, newBody, attachment)
    },
    [client]
  )

  const retractMessage = useCallback(
    async (roomJid: string, messageId: string) => {
      await client.messages.sendRetraction(roomJid, messageId)
    },
    [client]
  )

  const sendChatState = useCallback(
    async (roomJid: string, state: ChatStateNotification) => {
      await client.messages.sendChatState(roomJid, state)
    },
    [client]
  )

  const sendWhisperChatState = useCallback(
    async (roomJid: string, nick: string, state: ChatStateNotification) => {
      await client.rooms.sendWhisperChatState(roomJid, nick, state)
    },
    [client]
  )

  const sendEasterEgg = useCallback(
    async (roomJid: string, animation: string) => {
      await client.messages.sendEasterEgg(roomJid, animation)
    },
    [client]
  )

  const clearAnimation = useCallback(() => {
    roomStore.getState().clearAnimation()
  }, [roomStore])

  const setDraft = useCallback((roomJid: string, text: string) => {
    roomStore.getState().setDraft(roomJid, text)
  }, [roomStore])

  const getDraft = useCallback((roomJid: string) => {
    return roomStore.getState().getDraft(roomJid)
  }, [roomStore])

  const clearDraft = useCallback((roomJid: string) => {
    roomStore.getState().clearDraft(roomJid)
  }, [roomStore])

  const clearFirstNewMessageId = useCallback((roomJid: string) => {
    roomStore.getState().clearFirstNewMessageId(roomJid)
  }, [roomStore])

  const resyncDividerToReadPointer = useCallback((roomJid: string) => {
    roomStore.getState().resyncDividerToReadPointer(roomJid)
  }, [roomStore])

  const advanceReadPointer = useCallback((roomJid: string, row: MessageRowRef) => {
    roomStore.getState().advanceReadPointer(roomJid, row)
  }, [roomStore])

  const fetchOlderHistory = useMemo(
    () =>
      createFetchOlderHistory({
        getConnectionStatus: () => connectionStore.getState().status,
        captureScope: captureAccountScope,
        getActiveId: () => roomStore.getState().activeRoomJid,
        isValidTarget: (id) => {
          const room = roomStore.getState().rooms.get(id)
          return !!room && !room.isQuickChat
        },
        getTargetGeneration: roomReadStateGeneration,
        getMAMState: (id) => roomStore.getState().getRoomMAMQueryState(id),
        setMAMLoading: (id, loading) => roomStore.getState().setRoomMAMLoading(id, loading),
        loadFromCache: (id, limit) => roomStore.getState().loadOlderMessagesFromCache(id, limit),
        isVisible: message => !isSpamModerated(message),
        getOldestTimestamp: id => roomStore.getState().messages.get(id)?.[0]?.timestamp,
        getOldestMessageId: (id) => pickOldestArchiveId(roomStore.getState().messages.get(id) ?? []),
        clearInvalidArchiveCursor: (id, cursor) => roomStore.getState().clearMessageStanzaId(id, cursor),
        queryMAM: async (id, beforeId) => {
          return client.messages.queryRoomMAM({ roomJid: id, before: beforeId })
        },
        errorLogPrefix: 'Failed to fetch older room history',
      }),
    [client, connectionStore, roomStore, captureAccountScope, roomReadStateGeneration]
  )

  return useMemo(
    () => ({
      // Core: messaging / lifecycle / read-state / drafts / history
      joinRoom,
      joinResult,
      changeNick,
      getRoomInfo,
      acknowledgeNonAnonymousRoom,
      isNonAnonymousRoomAcknowledged,
      createQuickChat,
      leaveRoom,
      getRoom,
      setActiveRoom,
      markAsRead,
      markReadToNewest,
      markAllRoomsRead,
      sendMessage,
      sendReaction,
      sendCorrection,
      retractMessage,
      sendChatState,
      sendWhisperChatState,
      sendEasterEgg,
      clearAnimation,
      setDraft,
      getDraft,
      clearDraft,
      clearFirstNewMessageId,
      resyncDividerToReadPointer,
      advanceReadPointer,
      fetchOlderHistory,
      // Focused slices (composed)
      ...polls,
      ...moderation,
      ...management,
    }),
    [
      joinRoom,
      joinResult,
      changeNick,
      getRoomInfo,
      acknowledgeNonAnonymousRoom,
      isNonAnonymousRoomAcknowledged,
      createQuickChat,
      leaveRoom,
      getRoom,
      setActiveRoom,
      markAsRead,
      markReadToNewest,
      markAllRoomsRead,
      sendMessage,
      sendReaction,
      sendCorrection,
      retractMessage,
      sendChatState,
      sendWhisperChatState,
      sendEasterEgg,
      clearAnimation,
      setDraft,
      getDraft,
      clearDraft,
      clearFirstNewMessageId,
      resyncDividerToReadPointer,
      advanceReadPointer,
      fetchOlderHistory,
      polls,
      moderation,
      management,
    ]
  )
}
