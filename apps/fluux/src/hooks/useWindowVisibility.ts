// @scope.file app.hooks.use_window_visibility
// @hash sha256:6f26fc77427e12e0
// @ref default app.stores.current_day_store sha256:4c16a763ef4a2f48
// @ref default app.utils.badge_diagnostics sha256:3918d38834e57499
// @ref default app.utils.dismiss_notification sha256:8f26189cd9864d28
// @ref default app.utils.viewport_at_bottom sha256:ea51c80c74409da9
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// Tracks true foreground visibility for the connection store and decorative animations without React state re-renders. Refreshes day labels and dismisses OS notifications on return, gating markAsRead on the viewport position.

import { recordBadgeDiagnostic } from '@/utils/badgeDiagnostics'
import { useLayoutEffect } from 'react'
import { getBareJid, useSDKStores } from '@fluux/sdk'
import { dismissNotification } from '@/utils/dismissNotification'
import { refreshCurrentDay } from '@/stores/currentDayStore'
import { isViewportAtBottom } from '@/utils/viewportAtBottom'

export function isWindowForeground(): boolean {
  return typeof document !== 'undefined' && document.hasFocus() && document.visibilityState === 'visible'
}

/**
 * Hook to track window focus and update the SDK store.
 *
 * Uses document.hasFocus() to detect when the app is in the foreground.
 * This allows notifications to fire when the window is visible but the
 * user is working in another app (window not focused).
 *
 * When the window regains focus, active entities (conversation/room) are
 * marked as read since the user is now seeing the messages.
 *
 * This hook is intentionally minimal and doesn't return any values
 * to avoid causing re-renders.
 */
export function useWindowVisibility(): void {
  const { chat: chatStore, room: roomStore, connection: connectionStore } = useSDKStores()
  useLayoutEffect(() => {
    const handleFocusChange = () => {
      // Coming back to the window may be the first render opportunity since the day
      // rolled over; re-read it here so relative labels ("Today" / "Yesterday") are
      // not left frozen at last night's answer. A no-op when the day is unchanged.
      refreshCurrentDay()

      const { jid, windowVisible: wasFocused } = connectionStore.getState()
      const accountScope = getBareJid(jid ?? '')
      // ⌘H hides the page without a blur: hasFocus() stays true, so a hidden
      // page must also count as not-in-front or its messages are marked read
      // and its notifications suppressed.
      const isFocused = isWindowForeground()

      recordBadgeDiagnostic({ phase: 'visibility', status: 'observed', visible: isFocused, accountScope,
        focused: document.hasFocus(), pageVisible: document.visibilityState === 'visible' })

      // Update store directly without going through React state
      connectionStore.getState().setWindowVisible(isFocused)
      document.documentElement.toggleAttribute('data-window-inactive', !isFocused)

      // When the window regains focus, mark active entities as read — but ONLY when
      // their viewport is actually showing the newest message (issue #1076).
      //
      // Focusing the app is not evidence of reading: the last-open view is usually
      // just whatever was open when the user left. markAsRead advances the read
      // pointer to the live edge, which drops the "new messages" divider and gets
      // published over XEP-0490, so an unconditional call here silently discards a
      // read position the user never caught up to. Gajim gates the same transition
      // on view_is_at_bottom(); this is that gate.
      //
      // The notification dismissal stays unconditional — the user IS at the app now,
      // so the OS-level alert has served its purpose either way.
      if (!wasFocused && isFocused) {
        const activeConversationId = chatStore.getState().activeConversationId
        if (activeConversationId) {
          const atEdge = isViewportAtBottom('conversation', activeConversationId)
          recordBadgeDiagnostic({ phase: 'visibility', status: 'observed', entityKind: 'chat', entityId: activeConversationId, active: true, visible: isFocused, viewportAtEdge: atEdge, accountScope })
          if (atEdge) {
            chatStore.getState().markAsRead(activeConversationId)
          }
          void dismissNotification('conversation', activeConversationId)
        }
        const activeRoomJid = roomStore.getState().activeRoomJid
        if (activeRoomJid) {
          const atEdge = isViewportAtBottom('room', activeRoomJid)
          recordBadgeDiagnostic({ phase: 'visibility', status: 'observed', entityKind: 'room', entityId: activeRoomJid, active: true, visible: isFocused, viewportAtEdge: atEdge, accountScope })
          if (atEdge) {
            roomStore.getState().markAsRead(activeRoomJid)
          }
          void dismissNotification('room', activeRoomJid)
        }
      }
    }

    // Set initial state
    handleFocusChange()

    // Listen to multiple events for reliable focus detection:
    // - visibilitychange: fires when page becomes hidden/visible (minimize, tab switch)
    // - focus/blur: fires when window gains/loses focus (app switch)
    document.addEventListener('visibilitychange', handleFocusChange)
    window.addEventListener('focus', handleFocusChange)
    window.addEventListener('blur', handleFocusChange)

    return () => {
      document.removeEventListener('visibilitychange', handleFocusChange)
      window.removeEventListener('focus', handleFocusChange)
      window.removeEventListener('blur', handleFocusChange)
      document.documentElement.removeAttribute('data-window-inactive')
      connectionStore.getState().setWindowVisible(false)
    }
  }, [chatStore, roomStore, connectionStore])
}
