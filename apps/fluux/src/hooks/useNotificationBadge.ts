// @scope.file app.hooks.use_notification_badge
// @hash sha256:f51c2d6868ce136e
// @ref default app.accounts.account_runtime_context sha256:3ce2ba3bf59c3347
// @ref default app.platform.index sha256:449319cfdb324843
// @ref default app.utils.app_badge sha256:f8fe60f65303097a
// @ref default app.utils.badge_diagnostics sha256:3918d38834e57499
// @ref default app.utils.push_badge sha256:256777c6b49fb7b2
// @ref default app.utils.unread_widget sha256:3ff219f6b2b611b9
// @ref default sdk.hooks.use_events sha256:bccd4e72aee7cc41
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// @ref default sdk.stores.shared.notification_state sha256:da5b6f127af2681c
// Mirrors store-maintained unread chat, room, and pending event counts to the platform's badge target (Tauri dock/taskbar, iOS/macOS widget publisher or native push badge, or browser canvas favicon + Badging API) without independent focus tracking.

import { recordBadgeDiagnostic } from '@/utils/badgeDiagnostics'
import { useEffect, useRef } from 'react'
import { useEvents, computeBadgeCount, useSDKStores } from '@fluux/sdk'
import { useChatStore, useRoomStore } from '@fluux/sdk/react'
import { useAccountRuntime } from '@/accounts/AccountRuntimeContext'
import { notificationDebug } from '@/utils/notificationDebug'
import { setWebAppBadge } from '@/utils/appBadge'
import { pushBadgeState, sharePushBadge } from '@/utils/pushBadge'
import { DESKTOP_WIDGET_HEARTBEAT_MS, startUnreadWidgetPublisher } from '@/utils/unreadWidget'
import { platform } from '@/platform'

// Set Tauri dock/taskbar badge
async function setTauriBadge(count: number, requestId: string, accountScope: string): Promise<void> {
  if (!platform().hasNativeAppBadge) return

  try {
    const { getCurrentWindow } = await import('@tauri-apps/api/window')
    const window = getCurrentWindow()
    // Pass undefined to clear badge, number to set it
    await window.setBadgeCount(count > 0 ? count : undefined)
    recordBadgeDiagnostic({ phase: 'badge-result', status: 'succeeded', accountScope, count, requestId, badgeTarget: 'desktop-native' })
  } catch {
    recordBadgeDiagnostic({ phase: 'badge-result', status: 'failed', accountScope, count, requestId, badgeTarget: 'desktop-native' })
    // Badge API may not be available on all platforms
  }
}

let badgeRequestSequence = 0

// Browser favicon badge implementation
class FaviconBadge {
  private originalFavicon: string | null = null
  private canvas: HTMLCanvasElement | null = null
  private ctx: CanvasRenderingContext2D | null = null
  private faviconLink: HTMLLinkElement | null = null
  private faviconImage: HTMLImageElement | null = null
  private isReady = false
  private lastCount = 0

  constructor() {
    if (typeof document === 'undefined') return

    this.canvas = document.createElement('canvas')
    this.canvas.width = 32
    this.canvas.height = 32
    this.ctx = this.canvas.getContext('2d')

    // Prefer the PNG favicon link so <img> decoding works reliably across all browsers
    this.faviconLink =
      document.querySelector<HTMLLinkElement>('link[rel="icon"][type="image/png"]') ??
      document.querySelector<HTMLLinkElement>('link[rel="icon"]')
    if (!this.faviconLink) {
      this.faviconLink = document.createElement('link')
      this.faviconLink.rel = 'icon'
      document.head.appendChild(this.faviconLink)
    }

    // Store original favicon
    this.originalFavicon = this.faviconLink.href || '/favicon.png'

    // Load the original favicon image and re-render badge if an unread count arrived first
    this.faviconImage = new Image()
    this.faviconImage.crossOrigin = 'anonymous'
    this.faviconImage.onload = () => {
      this.isReady = true
      if (this.lastCount > 0) {
        this.setBadge(this.lastCount)
      }
    }
    this.faviconImage.src = this.originalFavicon
  }

  setBadge(count: number): void {
    this.lastCount = count
    if (!this.faviconLink) return

    // When there are no unread items, restore the crisp original favicon directly
    if (count <= 0) {
      this.reset()
      return
    }

    // Wait for the real favicon image instead of painting a solid fallback square
    if (!this.isReady || !this.faviconImage || !this.ctx || !this.canvas) return

    this.ctx.clearRect(0, 0, 32, 32)
    this.ctx.drawImage(this.faviconImage, 0, 0, 32, 32)

    // Red circle
    this.ctx.beginPath()
    this.ctx.arc(24, 8, 8, 0, 2 * Math.PI)
    this.ctx.fillStyle = '#ED4245'
    this.ctx.fill()

    // Badge text
    if (count < 100) {
      this.ctx.fillStyle = '#FFFFFF'
      this.ctx.font = 'bold 10px sans-serif'
      this.ctx.textAlign = 'center'
      this.ctx.textBaseline = 'middle'
      this.ctx.fillText(count.toString(), 24, 9)
    }

    // Update favicon
    this.faviconLink.href = this.canvas.toDataURL('image/png')
  }

  reset(): void {
    if (this.faviconLink && this.originalFavicon) {
      this.faviconLink.href = this.originalFavicon
    }
  }
}

/**
 * Hook to manage notification badges for unread messages and inbox events.
 * - In Tauri: Sets the dock/taskbar badge count
 * - On iOS: Sets the app icon badge through the push plugin and keeps the
 *   widget's unread list current
 * - In Browser: Updates the favicon with a notification indicator
 *
 * Badge count is a simple sum of store-maintained unread counts.
 * The stores keep unreadCounts accurate via onWindowBecameVisible transitions
 * (triggered by useWindowVisibility), so no independent focus tracking is needed.
 */
export function useNotificationBadge(): void {
  const stores = useSDKStores()
  const ownedStores = useAccountRuntime() ? stores : undefined
  const { chat: chatStore, room: roomStore } = stores
  const { pendingCount: eventsPendingCount } = useEvents()
  const roomsWithUnreadCount = useRoomStore((s) => s.roomsWithUnreadCount())

  // Count conversations with unread messages
  const conversationsUnreadCount = useChatStore((s) => {
    let count = 0
    for (const conv of s.conversations.values()) {
      if (conv.unreadCount > 0) count++
    }
    return count
  })

  const faviconBadgeRef = useRef<FaviconBadge | null>(null)

  // The home-screen widget lists the conversations this badge counts. It reads
  // the stores itself, since a new message in a listed conversation changes the
  // list without changing any count above.
  useEffect(() => {
    if (!platform().publishesUnreadWidget) return
    return startUnreadWidgetPublisher(() => eventsPendingCount, platform().os === 'macos' ? DESKTOP_WIDGET_HEARTBEAT_MS : undefined, ownedStores)
  }, [eventsPendingCount, ownedStores])

  // Initialize favicon badge handler (browser only)
  useEffect(() => {
    if (!platform().hasNativeAppBadge && !platform().usesNativePush && typeof document !== 'undefined') {
      faviconBadgeRef.current = new FaviconBadge()
    }

    return () => {
      faviconBadgeRef.current?.reset()
    }
  }, [])

  // Update badge when any unread count changes
  useEffect(() => {
    const totalCount = computeBadgeCount({
      conversationsUnreadCount,
      roomsWithUnreadCount,
      eventsPendingCount,
    })

    notificationDebug.dockBadge({
      count: totalCount,
      reason: 'badge-update',
      breakdown: {
        conversationsUnread: conversationsUnreadCount,
        eventsPending: eventsPendingCount,
        roomsUnread: roomsWithUnreadCount,
      },
    })

    const requestId = String(++badgeRequestSequence)
    const accountScope = stores.captureAccountScope().jid ?? ''
    recordBadgeDiagnostic({ phase: 'badge-request', status: 'pending', accountScope, requestId, count: totalCount,
      chats: conversationsUnreadCount, rooms: roomsWithUnreadCount, events: eventsPendingCount,
      badgeTarget: platform().hasNativeAppBadge ? 'desktop-native' : platform().publishesUnreadWidget ? 'widget-publisher' : platform().usesNativePush ? 'native-push' : 'web' })
    if (platform().hasNativeAppBadge) {
      void setTauriBadge(totalCount, requestId, accountScope)
    } else if (platform().publishesUnreadWidget) {
      // The store publisher sends badge membership and widget rows from the same snapshot,
      // including same-total membership changes and the end of wake catch-up.
    } else if (platform().usesNativePush) {
      // Native push platforms without the widget publisher own their badge here.
      void sharePushBadge(pushBadgeState(
        chatStore.getState().conversations.values(),
        roomStore.getState(),
        eventsPendingCount,
      ))
    } else {
      faviconBadgeRef.current?.setBadge(totalCount)
      // Installed-PWA icon badge (Badging API): exact count while the app runs.
      void setWebAppBadge(totalCount)
    }
  }, [stores, chatStore, roomStore, conversationsUnreadCount, eventsPendingCount, roomsWithUnreadCount])
}
