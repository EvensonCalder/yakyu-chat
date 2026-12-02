// @scope.file app.hooks.use_events_desktop_notifications
// @hash sha256:d9af606ef722f0a5
// @ref default app.accounts.account_runtime_context sha256:3ce2ba3bf59c3347
// @ref default app.hooks.use_navigate_to_target sha256:f5e1364cb2dca0f6
// @ref default app.hooks.use_notification_permission sha256:6856f4917ae8617b
// @ref default app.utils.actionable_event_notification sha256:1c4efba9770cf329
// @ref default app.utils.dismiss_notification sha256:8f26189cd9864d28
// @ref default app.utils.native_notification sha256:395520af320ae6d7
// @ref default app.utils.notification_navigation sha256:c4e532a55a743711
// @ref default app.utils.notification_routing sha256:9ab6768102a9f693
// @ref default app.utils.notified_event_memory sha256:cbd4f4d31150a842
// @ref default sdk.hooks.use_presence sha256:c39054f1392d78fa
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Posts and dismisses system notifications for actionable account events (contact requests, room invitations, and moderator voice requests) while deduplicating redeliveries across sessions via notifiedEventMemory.
// Tracks in-flight deliveries to avoid racing dismissal when an event is resolved before OS submission completes.
import { useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { usePresence, useSDKStores } from '@fluux/sdk'
import { useEventsStore } from '@fluux/sdk/react'
import { useAccountRuntime } from '@/accounts/AccountRuntimeContext'
import {
  useNotificationPermission,
  getNotificationPermissionGranted,
} from './useNotificationPermission'
import { useNavigateToTarget } from './useNavigateToTarget'
import {
  collectActionableEvents,
  postActionableEventNotification,
  voiceRequestWasResolved,
  type ActionableEvent,
} from '@/utils/actionableEventNotification'
import { notifiedEventMemory } from '@/utils/notifiedEventMemory'
import { currentAccountId } from '@/utils/nativeNotification'
import { dismissNotification } from '@/utils/dismissNotification'
import { resolveNotificationTarget } from '@/utils/notificationNavigation'
import { routeNotificationTarget } from '@/utils/notificationRouting'

/**
 * System notifications for pending events the user must act on: contact
 * requests, room invitations, and voice requests (which the SDK delivers only
 * to moderators of the room).
 *
 * - One notification per new event. An event observed while this hook is
 *   mounted never alerts twice, and one that already alerted in an earlier
 *   session of the same account does not alert again when redelivered.
 * - Events arriving during Do Not Disturb or without permission are skipped,
 *   and do not alert later when that changes.
 * - When an event leaves the store (accepted, declined, granted, denied), its
 *   notification is dismissed where the platform allows it.
 */
export function useEventsDesktopNotifications(): void {
  const registry = useAccountRuntime()?.registry
  const stores = useSDKStores()
  const account = registry ? stores.captureAccountScope().jid : currentAccountId()
  const subscriptionRequests = useEventsStore((s) => s.subscriptionRequests)
  const mucInvitations = useEventsStore((s) => s.mucInvitations)
  const voiceRequests = useEventsStore((s) => s.voiceRequests)
  const { presenceStatus } = usePresence()
  const { t } = useTranslation()
  const nav = useNavigateToTarget()
  useNotificationPermission()

  const navRef = useRef(nav)
  useEffect(() => {
    navRef.current = nav
  })

  const mountedRef = useRef(false)
  useEffect(() => {
    mountedRef.current = true
    return () => { mountedRef.current = false }
  }, [])

  const observedRef = useRef(new Map<string, ActionableEvent>())
  const inFlightDeliveriesRef = useRef(new Set<string>())

  useEffect(() => {
    if (registry && !account) return
    const memory = account ? notifiedEventMemory(account) : null
    const { getRoom } = stores.room.getState()
    const observed = observedRef.current
    const events = collectActionableEvents({ subscriptionRequests, mucInvitations, voiceRequests }, t, getRoom)
    const current = new Map(events.map((event) => [event.key, event]))

    for (const [key, event] of observed) {
      if (current.has(key)) continue
      observed.delete(key)
      if (event.navType !== 'voice-request' || voiceRequestWasResolved(event.navTarget, getRoom)) {
        memory?.forget(key)
      }
      // A delivery that has not reached the platform yet dismisses itself when
      // it completes. Dismissing here as well can race that completion.
      if (!inFlightDeliveriesRef.current.has(key)) {
        void dismissNotification(event.navType, event.navTarget, { accountId: account })
      }
    }

    const suppressed = presenceStatus === 'dnd' || !getNotificationPermissionGranted()
    for (const event of events) {
      if (observed.has(event.key)) continue
      observed.set(event.key, event)
      if (suppressed || memory?.has(event.key)) continue
      inFlightDeliveriesRef.current.add(event.key)
      const isCurrent = () => mountedRef.current && observed.has(event.key) &&
        (registry ? stores.captureAccountScope().jid : currentAccountId()) === account
      void postActionableEventNotification(event, account, () => {
        if (registry && account) {
          const target = resolveNotificationTarget({ from: event.navTarget, type: event.navType })
          if (target) registry.navigate(account, target.hashPath.slice(1))
        } else if (currentAccountId() === account) {
          routeNotificationTarget(event.navType, event.navTarget, navRef.current)
        }
      }, isCurrent).finally(() => {
        inFlightDeliveriesRef.current.delete(event.key)
        if (!observed.has(event.key)) {
          void dismissNotification(event.navType, event.navTarget, { accountId: account })
        } else if (isCurrent()) {
          memory?.remember(event.key)
        }
      })
    }
  }, [account, registry, stores, subscriptionRequests, mucInvitations, voiceRequests, presenceStatus, t])
}
