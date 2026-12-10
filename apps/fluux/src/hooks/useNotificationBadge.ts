// @scope.file app.hooks.use_notification_badge
// @hash sha256:9948990a17870d98
// @ref default app.accounts.account_runtime_context sha256:3ce2ba3bf59c3347
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.utils.app_badge sha256:f8fe60f65303097a
// @ref default app.utils.push_badge sha256:256777c6b49fb7b2
// @ref default app.utils.unread_widget sha256:11b2a5d6288c4a7b
// @ref default fluux.core_bridge.adapter.client sha256:6e83dceef5b87453
// @ref default fluux.core_bridge.index sha256:1439f9524931c2cd
// @ref default sdk.hooks.use_events sha256:bccd4e72aee7cc41
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// @ref default sdk.stores.shared.notification_state sha256:7dd6a7fa58ab41b0
// Mirrors store-maintained unread chat, room, and pending event counts to the platform's badge target (Tauri dock/taskbar, iOS/macOS widget publisher or native push badge, or browser canvas favicon + Badging API) without independent focus tracking.

import { useEffect, useRef } from 'react'
import { useEvents, computeBadgeCount, useSDKStores } from '@fluux/sdk'
import { useChatStore, useRoomStore } from '@fluux/sdk/react'
import { useAccountRuntime } from '@/accounts/AccountRuntimeContext'
import { notificationDebug } from '@/utils/notificationDebug'
import { setWebAppBadge } from '@/utils/appBadge'
import { pushBadgeState, sharePushBadge } from '@/utils/pushBadge'
import { DESKTOP_WIDGET_HEARTBEAT_MS, rescheduleUnreadWidgetPublisher, startUnreadWidgetPublisher } from '@/utils/unreadWidget'
import { platform } from '@/platform'
import { isCoreBridgeClientAdapter, isTauriRuntime } from '@/core-bridge'

// Set Tauri dock/taskbar badge
async function setTauriBadge(count: number): Promise<void> {
  if (!platform().hasNativeAppBadge) return

  try {
    const { getCurrentWindow } = await import('@tauri-apps/api/window')
    const window = getCurrentWindow()
    // Pass undefined to clear badge, number to set it
    await window.setBadgeCount(count > 0 ? count : undefined)
  } catch {
    // Badge API may not be available on all platforms
  }
}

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
  const accountRuntime = useAccountRuntime()
  const ownedStores = accountRuntime ? stores : undefined
  const activeClient = accountRuntime?.runtime?.client
  const rustCoreOwnsDesktopBadge =
    isTauriRuntime() && isCoreBridgeClientAdapter(activeClient)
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
  const eventsPendingCountRef = useRef(eventsPendingCount)
  eventsPendingCountRef.current = eventsPendingCount

  // The home-screen widget lists the conversations this badge counts. It reads
  // the stores itself, since a new message in a listed conversation changes the
  // list without changing any count above.
  useEffect(() => {
    if (!platform().publishesUnreadWidget) return
    return startUnreadWidgetPublisher(() => eventsPendingCountRef.current, platform().os === 'macos' ? DESKTOP_WIDGET_HEARTBEAT_MS : undefined, ownedStores)
  }, [ownedStores])

  const didMountEventsRef = useRef(false)
  useEffect(() => {
    if (!didMountEventsRef.current) {
      didMountEventsRef.current = true
      return
    }
    if (!platform().publishesUnreadWidget) return
    rescheduleUnreadWidgetPublisher()
  }, [eventsPendingCount])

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

    if (platform().hasNativeAppBadge) {
      // On Tauri desktop running Rust Core, `src-tauri/src/core_host.rs` is the
      // single multi-account OS badge authority; skip single-account frontend writes.
      if (!rustCoreOwnsDesktopBadge) {
        void setTauriBadge(totalCount)
      }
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
  }, [stores, chatStore, roomStore, conversationsUnreadCount, eventsPendingCount, roomsWithUnreadCount, rustCoreOwnsDesktopBadge])
}
