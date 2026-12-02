// @scope.file app.hooks.use_navigate_to_target
// @hash sha256:f5e1364cb2dca0f6
// @ref default app.hooks.use_is_mobile_web sha256:dad0b8d9b0b8fa50
// @ref default app.utils.dismiss_notification sha256:8f26189cd9864d28
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Provides React Router navigation helpers for conversations, rooms, contacts, contact requests, and room invitations using ref-stabilized store actions. Sets targetMessageId and hydrates the store via activateConversation/activateRoom while dismissing matching notifications so target views never render empty.

/**
 * Shared navigation utility for switching to conversations and rooms.
 *
 * Used by:
 * - useDeepLink: when opening xmpp: URIs
 * - useDesktopNotifications, useEventsDesktopNotifications and
 *   useServiceWorkerNavigation: when clicking notifications
 *
 * Uses React Router for navigation instead of callback handlers.
 */
import { useSDKStores, type MessageRowRef } from '@fluux/sdk'
import { useRef, useEffect } from 'react'
import { useNavigate } from 'react-router'
import { useChatStore, useRoomStore } from '@fluux/sdk/react'
import { dismissNotification } from '@/utils/dismissNotification'
import { isSmallScreen } from './useIsMobileWeb'

/**
 * Hook that provides navigation functions for switching to conversations and rooms.
 * Uses React Router for URL-based navigation.
 */
export function useNavigateToTarget() {
  const navigate = useNavigate()
  const { room: roomStore, captureAccountScope } = useSDKStores()
  // NOTE: Use direct store subscriptions instead of useChat()/useRoom() hooks.
  // Those hooks subscribe to conversations/rooms which change during MAM loading,
  // causing unnecessary re-renders. We only need the activation actions here.
  // activateConversation/activateRoom hydrate the message cache before setting
  // active, so the navigated-to view never renders empty.
  const activateConversation = useChatStore((s) => s.activateConversation)
  const setChatTargetMessageId = useChatStore((s) => s.setTargetMessageId)
  const activateRoom = useRoomStore((s) => s.activateRoom)
  const setRoomTargetMessageId = useRoomStore((s) => s.setTargetMessageId)

  // Use refs to avoid stale closures in async callbacks
  const navigateRef = useRef(navigate)
  const activateConversationRef = useRef(activateConversation)
  const setChatTargetMessageIdRef = useRef(setChatTargetMessageId)
  const activateRoomRef = useRef(activateRoom)
  const setRoomTargetMessageIdRef = useRef(setRoomTargetMessageId)

  useEffect(() => {
    navigateRef.current = navigate
    activateConversationRef.current = activateConversation
    setChatTargetMessageIdRef.current = setChatTargetMessageId
    activateRoomRef.current = activateRoom
    setRoomTargetMessageIdRef.current = setRoomTargetMessageId
  }, [navigate, activateConversation, setChatTargetMessageId, activateRoom, setRoomTargetMessageId])

  /**
   * Navigate to a 1:1 conversation.
   * Uses URL-based navigation (/messages/:jid) and sets active conversation.
   * Optionally scrolls to a specific message.
   * Dismisses this conversation's notification.
   */
  const navigateToConversation = (conversationId: string, messageId?: string | MessageRowRef) => {
    if (messageId) {
      setChatTargetMessageIdRef.current(messageId)
    }
    // Navigate via URL (this updates sidebarView via useRouteSync)
    void navigateRef.current(`/messages/${encodeURIComponent(conversationId)}`)
    // Also set active conversation in state
    void activateConversationRef.current(conversationId)
    void dismissNotification('conversation', conversationId, { accountId: captureAccountScope().jid })
  }

  /**
   * Navigate to a contact's profile.
   * Uses URL-based navigation (/contacts/:jid) and clears active conversation/room.
   */
  const navigateToContact = (jid: string) => {
    void activateConversationRef.current(null)
    void activateRoomRef.current(null)
    void navigateRef.current(`/contacts/${encodeURIComponent(jid)}`)
  }

  /**
   * Navigate to the contact list, where pending contact requests are listed.
   * Clears the active conversation/room so a narrow layout shows the list.
   */
  const navigateToContactRequests = () => {
    void activateConversationRef.current(null)
    void activateRoomRef.current(null)
    void navigateRef.current('/contacts')
  }

  /**
   * Navigate to the rooms view, where pending room invitations head the list.
   * A wide layout keeps the open room beside the list; a narrow one closes it
   * so the list is what shows.
   */
  const navigateToRoomInvitations = () => {
    const openRoom = isSmallScreen() ? null : roomStore.getState().activeRoomJid
    void activateConversationRef.current(null)
    if (openRoom) {
      void navigateRef.current(`/rooms/${encodeURIComponent(openRoom)}`)
      return
    }
    void activateRoomRef.current(null)
    void navigateRef.current('/rooms')
  }

  /**
   * Navigate to a MUC room.
   * Uses URL-based navigation (/rooms/:jid) and sets active room.
   * Optionally scrolls to a specific message.
   * Dismisses this room's notification.
   */
  const navigateToRoom = (roomJid: string, messageId?: string | MessageRowRef) => {
    if (messageId) {
      setRoomTargetMessageIdRef.current(messageId)
    }
    // Navigate via URL (this updates sidebarView via useRouteSync)
    void navigateRef.current(`/rooms/${encodeURIComponent(roomJid)}`)
    // Also set active room in state
    void activateRoomRef.current(roomJid)
    void dismissNotification('room', roomJid, { accountId: captureAccountScope().jid })
  }

  return {
    navigateToConversation,
    navigateToContact,
    navigateToContactRequests,
    navigateToRoom,
    navigateToRoomInvitations,
  }
}
