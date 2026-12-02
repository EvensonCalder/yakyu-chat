// @scope.file app.hooks.use_service_worker_navigation
// @hash sha256:56617b1da07b3787
// Bridges service-worker notification-navigate postMessages to the app's React Router and multi-account registry for warm/backgrounded PWA clicks, avoiding unreliable Android WindowClient.navigate hash routing. Also reports active account scope and count back to the service worker on account changes.

import { useEffect, useRef } from 'react'
import { useNavigateToTarget } from './useNavigateToTarget'
import { connectionStore, useSDKStores } from '@fluux/sdk'
import { useAccountRuntime } from '@/accounts/AccountRuntimeContext'
import {
  handleNotificationNavigateMessage,
  notificationClientAccountMessage,
  NOTIFICATION_NAVIGATE,
  resolveNotificationTarget,
  type NotificationNavigateMessage,
} from '@/utils/notificationNavigation'
import { currentAccountId } from '@/utils/nativeNotification'

/**
 * Route the app when the user clicks a web-push notification while the app is
 * already running (warm or backgrounded/frozen).
 *
 * The service worker (`sw.ts`) posts a `notification-navigate` message to the
 * focused client; this hook forwards it to `useNavigateToTarget`, which routes
 * via React Router AND hydrates the message cache so the target view never
 * renders empty. Going through the app's own router is reliable on Android,
 * where `WindowClient.navigate()` to a hash route is not.
 *
 * The cold-start case (app was killed, no live client) is handled separately by
 * the URL the service worker opens via `clients.openWindow()`.
 */
export function useServiceWorkerNavigation(): void {
  const nav = useNavigateToTarget()
  const view = useAccountRuntime()
  const registry = view?.registry
  const accountCount = view?.accounts.length
  const stores = useSDKStores()
  const connection = registry ? stores.connection : connectionStore

  // Keep the latest navigation functions in a ref so the message listener is
  // attached once (they are new identities each render).
  const navRef = useRef(nav)
  useEffect(() => {
    navRef.current = nav
  })

  useEffect(() => {
    if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return
    const container = navigator.serviceWorker
    const onMessage = (event: MessageEvent) => {
      const message = event.data as Partial<NotificationNavigateMessage> | null
      if (message?.type === NOTIFICATION_NAVIGATE && typeof message.accountId === 'string') {
        const target = resolveNotificationTarget({ from: message.target, type: message.navType })
        if (registry && target) {
          registry.navigate(message.accountId, target.hashPath.slice(1))
          return
        }
        if (currentAccountId() !== message.accountId) return
      }
      if (message?.type === NOTIFICATION_NAVIGATE && !message.accountId &&
        (registry?.getSnapshot().accounts.length ?? 0) > 1) return
      handleNotificationNavigateMessage(event.data, {
        navigateToConversation: (jid) => navRef.current.navigateToConversation(jid),
        navigateToRoom: (jid) => navRef.current.navigateToRoom(jid),
        navigateToContactRequests: () => navRef.current.navigateToContactRequests(),
        navigateToRoomInvitations: () => navRef.current.navigateToRoomInvitations(),
      })
    }
    container.addEventListener('message', onMessage)
    return () => container.removeEventListener('message', onMessage)
  }, [registry])

  useEffect(() => {
    if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return
    const container = navigator.serviceWorker
    const report = () => {
      const message = notificationClientAccountMessage(registry ? stores.captureAccountScope().jid : currentAccountId(), accountCount)
      container.controller?.postMessage(message)
      if (typeof container.getRegistration === 'function') {
        void container.getRegistration().then((registration) => registration?.active?.postMessage(message))
      }
    }
    report()
    return connection.subscribe((state, previous) => {
      if (state.jid !== previous.jid) report()
    })
  }, [accountCount, connection, registry, stores])
}
