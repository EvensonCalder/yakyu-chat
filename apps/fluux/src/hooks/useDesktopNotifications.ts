// @scope.file app.hooks.use_desktop_notifications
// @hash sha256:c1446194acc5e6b1
// @ref default app.accounts.account_runtime_context sha256:3ce2ba3bf59c3347
// @ref default app.accounts.apns_tap_route sha256:6d80a4c83ed4bcd7
// @ref default app.hooks.notification_coalescer sha256:c49044307b7a03ff
// @ref default app.hooks.use_native_push sha256:834b6bf1069a0edf
// @ref default app.hooks.use_navigate_to_target sha256:f5e1364cb2dca0f6
// @ref default app.hooks.use_notification_permission sha256:6856f4917ae8617b
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.platform.ios.haptics sha256:bc1e7c7ac1d52018
// @ref default app.utils.attention sha256:28c13f979acb3bc4
// @ref default app.utils.dismiss_notification sha256:8f26189cd9864d28
// @ref default app.utils.local_message_notification sha256:efa91e52ae677d9a
// @ref default app.utils.native_notification sha256:395520af320ae6d7
// @ref default app.utils.notification_avatar sha256:ab44dac7e8ec55f7
// @ref default app.utils.notification_navigation sha256:c4e532a55a743711
// @ref default app.utils.notification_routing sha256:9ab6768102a9f693
// @ref default app.utils.post_plugin_notification sha256:558a01a71c1837c4
// @ref default app.utils.tauri_platform sha256:b816102598c3e0bb
// @ref default app.utils.web_notification sha256:8b6e91f8d1ff4e17
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.mention_detection sha256:cf8853a68a9c70cd
// @ref default sdk.core.notify_level sha256:aa8f886f98b4081b
// @ref default sdk.hooks.use_connection_status sha256:19dba8850c91c38a
// @ref default sdk.hooks.use_presence sha256:c39054f1392d78fa
// @ref default sdk.messages.room_authority sha256:24f2bb357b1444bb
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.stores.ignore_store sha256:8f4c4896b2649d74
// @ref default sdk.stores.settled_read_events sha256:070acda61f1454ca
// @ref default sdk.stores.shared.notification_state sha256:7dd6a7fa58ab41b0
// @ref default sdk.utils.notification_message sha256:ba609246f9096aa1
// @ref default fluux.core_bridge.index sha256:1439f9524931c2cd
// @ref default fluux.core_bridge.adapter.client sha256:85ebab1e0c85343d
// Coordinates incoming chat and room notifications across OS native backends, mobile push/action plugins, web Notification API, and foreground in-app banners, including post-reconnect coalescing and read-sync dismissal.
// Revalidates session generation, DND status, foreground visibility, and message identity across async avatar/platform steps so stale or retracted notifications never surface.
import { useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { chatStore as standaloneChat, isMessageFromIgnoredUser, isReplyToIgnoredUser, connectionStore as standaloneConnection, roomStore as standaloneRoom, rosterStore as standaloneRoster, checkForMention, isNotificationMessageUnread, shouldNotifyConversation, shouldNotifyRoom, resolveNotifyLevel, resolveNotificationMessage, usePresence, useConnectionStatus, getBareJid, subscribeSettledReads, messageRowRef, useSDKStores } from '@fluux/sdk'
import type { Conversation, Message, Room, RoomMessage } from '@fluux/sdk'
import { ignoreStore as standaloneIgnore } from '@fluux/sdk/stores'
import { useAccountRuntime } from '@/accounts/AccountRuntimeContext'
import { addPluginListener, invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { onAction } from '@tauri-apps/plugin-notification'
import { isMobileTauri } from '@/utils/tauriPlatform'
import { useNotificationEvents } from './useNotificationEvents'
import { useNavigateToTarget } from './useNavigateToTarget'
import {
  useNotificationPermission,
  getNotificationPermissionGranted,
} from './useNotificationPermission'
import { getNotificationAvatarUrl } from '@/utils/notificationAvatar'
import { buildLocalMessageNotification, systemMessageNotificationTitle, communicationMetadata, type LocalMessageNotification } from '@/utils/localMessageNotification'
import { notificationDebug } from '@/utils/notificationDebug'
import { showWebNotification } from '@/utils/webNotification'
import { resolveNotificationTarget, webTag } from '@/utils/notificationNavigation'
import { routeNotificationTarget } from '@/utils/notificationRouting'
import { pushTapRecipient, pushTapTarget } from '@/utils/pushTapTarget'
import { useArrivalJumpStore } from '@/stores/arrivalJumpStore'
import { announcedByPush } from './useNativePush'
import { dismissNotification } from '@/utils/dismissNotification'
import { postPluginNotification } from '@/utils/postPluginNotification'
import { currentAccountId, postNativeDesktopNotification } from '@/utils/nativeNotification'
import { createNotificationCoalescer } from './notificationCoalescer'
import { requestAttention } from '@/utils/attention'
import { useToastStore, type RoomBanner } from '@/stores/toastStore'
import { useSettingsStore } from '@/stores/settingsStore'
import { iosHaptic } from '@/platform/ios/haptics'
import { platform } from '@/platform'
import { isCoreBridgeClientAdapter, isTauriRuntime } from '@/core-bridge'

/** Duration of the post-reconnect window during which offline-delivery
 *  notifications are coalesced to one per conversation. */
const CATCHUP_WINDOW_MS = 3000

/** How long the in-app banner for a message in another conversation stays up. */
const IN_APP_BANNER_MS = 5000

/**
 * Hook to show system notifications for new messages and room mentions.
 * - Requests permission on mount (after login)
 * - Shows notification for messages in non-active conversations
 * - Shows notification for mentions in MUC rooms
 * - Clicking notification focuses the conversation/room and switches view
 * - Desktop: native platform backends route clicks through 'notification-activated'
 * - Android: the notification plugin routes actions through onAction()
 * - iOS: the push plugin retains both local and remote taps
 * - Falls back to web Notification API for non-Tauri environments
 */
export function useDesktopNotifications(background = false, suppressNativeDesktopPosting = false): void {
  const accountRuntime = useAccountRuntime()
  const registry = accountRuntime?.registry
  const rustCoreHandlesNativeDesktop =
    suppressNativeDesktopPosting ||
    (!background && isTauriRuntime() && isCoreBridgeClientAdapter(accountRuntime?.runtime?.client))
  const stores = useSDKStores()
  const chatStore = registry ? stores.chat : standaloneChat
  const connectionStore = registry ? stores.connection : standaloneConnection
  const roomStore = registry ? stores.room : standaloneRoom
  const rosterStore = registry ? stores.roster : standaloneRoster
  const ignoreStore = registry ? stores.ignore : standaloneIgnore
  const getAccountId = () => registry ? stores.captureAccountScope().jid : currentAccountId()
  const windowVisible = () => !background && connectionStore.getState().windowVisible
  const pushAlreadyAnnounced = (message: Message) => registry
    ? announcedByPush(message, undefined, getAccountId())
    : announcedByPush(message)
  const {
    navigateToConversation,
    navigateToRoom,
    navigateToContactRequests,
    navigateToRoomInvitations,
  } = useNavigateToTarget()
  useNotificationPermission()
  const { presenceStatus } = usePresence()
  const { t, i18n } = useTranslation()

  // Refs for stable access in async callbacks (useNavigateToTarget uses refs internally)
  const navigateToConversationRef = useRef(navigateToConversation)
  const navigateToRoomRef = useRef(navigateToRoom)
  const navigateToContactRequestsRef = useRef(navigateToContactRequests)
  const navigateToRoomInvitationsRef = useRef(navigateToRoomInvitations)
  const presenceStatusRef = useRef(presenceStatus)

  const accountGenerationRef = useRef(0)
  const { status } = useConnectionStatus()
  const prevStatusRef = useRef(status)
  const windowTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const coalescerRef = useRef(
    createNotificationCoalescer<LocalMessageNotification>(),
  )
  const showNotifRef = useRef<(target: LocalMessageNotification, arrival?: number) => Promise<boolean>>(
    () => Promise.resolve(false),
  )
  const hideBannerRef = useRef<() => void>(() => {})

  useEffect(() => {
    const accountGeneration = accountGenerationRef
    let account = getAccountId()
    const clearAccount = (accountId: string | null) => {
      if (accountId && platform().shell === 'desktop') {
        void invoke('clear_communication_account', { accountId }).catch(() => {})
      }
    }
    const unsubscribe = connectionStore.subscribe?.(state => {
      const next = state.jid ? getBareJid(state.jid) : null
      if (next === account) return
      if (!registry) clearAccount(account)
      accountGeneration.current++
      account = next
      if (windowTimerRef.current) clearTimeout(windowTimerRef.current)
      windowTimerRef.current = null
      coalescerRef.current.drop()
      hideBannerRef.current()
    })
    return () => {
      unsubscribe?.()
      hideBannerRef.current()
      accountGeneration.current++
      if (!registry) clearAccount(account)
    }
  }, [connectionStore, registry])

  useEffect(() => {
    navigateToConversationRef.current = navigateToConversation
    navigateToRoomRef.current = navigateToRoom
    navigateToContactRequestsRef.current = navigateToContactRequests
    navigateToRoomInvitationsRef.current = navigateToRoomInvitations
  }, [navigateToConversation, navigateToRoom, navigateToContactRequests, navigateToRoomInvitations])

  useEffect(() => {
    presenceStatusRef.current = presenceStatus
  }, [presenceStatus])

  // Handle notification clicks.
  //
  // Desktop: a native Rust backend emits "notification-activated" and stashes
  // a target until this listener is ready. Android uses the notification
  // plugin's onAction(); iOS retains userInfo through the push plugin below.
  // Web routes clicks in sw.ts and is untouched here.
  useEffect(() => {
    if (background || !platform().notificationsManagedByOS) return

    const route = (payload: unknown) => {
      const p = (payload ?? {}) as {
        navType?: string
        navTarget?: string
        messageId?: string
        accountId?: string
      }
      if (!p.accountId && (registry?.getSnapshot().accounts.length ?? 0) > 1) return
      if (p.accountId && getAccountId() !== getBareJid(p.accountId)) {
        const target = resolveNotificationTarget({ from: p.navTarget, type: p.navType })
        if (registry && target) {
          if (p.messageId) {
            const targetAccountBare = getBareJid(p.accountId)
            const targetRuntime = registry.getSnapshot().accounts.find(
              (runtime) => runtime.jid === targetAccountBare,
            )
            if (targetRuntime) {
              if (target.navType === 'room') {
                targetRuntime.client.sdkStores.room.getState().setTargetMessageId(p.messageId)
              } else if (target.navType === 'conversation') {
                targetRuntime.client.sdkStores.chat.getState().setTargetMessageId(p.messageId)
              }
            }
          }
          registry.navigate(p.accountId, target.hashPath.slice(1))
          return
        }
        console.warn('[Notifications] Ignoring activation for a different account')
        return
      }
      routeNotificationTarget(p.navType, p.navTarget, {
        navigateToConversation: navigateToConversationRef.current,
        navigateToRoom: navigateToRoomRef.current,
        navigateToContactRequests: navigateToContactRequestsRef.current,
        navigateToRoomInvitations: navigateToRoomInvitationsRef.current,
      }, p.messageId)
    }

    const desktop = platform().shell === 'desktop'
    let cancelled = false
    let unlisten: (() => void) | undefined

    // Desktop: Tauri event + cold-start drain. Register the listener, tell the
    // native side it's ready, THEN drain any target stashed before readiness
    // (cold start: the delegate fires before this effect mounts).
    if (desktop) {
      void listen('notification-activated', (e) => route(e.payload)).then((un) => {
        if (cancelled) {
          un()
          return
        }
        unlisten = un
        void invoke('set_notification_listener_ready', { ready: true })
          .then(() => invoke('take_pending_notification_target'))
          .then((target) => {
            if (!cancelled && target) route(target)
          })
          .catch((error) => {
            console.warn('[Notifications] Failed to initialize native click routing:', error)
          })
      })
    } else if (platform().os === 'android') {
      // Android actions include the original extra payload in the notification.
      void onAction((event) => {
        route(event.notification?.extra)
      }).then((listener) => {
        if (cancelled) void listener.unregister()
        else unlisten = () => { void listener.unregister() }
      })
    }

    // iOS: retain the raw userInfo of both local and remote taps until taken,
    // including a tap that arrives before this hook mounts.
    let unlistenPushTap: (() => void) | undefined
    if (platform().usesNativePush) {
      // @scope app.accounts.apns_tap_route
      // @hash sha256:6d80a4c83ed4bcd7
      // @implements spec.account_runtime sha256:e1dcaf1748eefa02
      // @ref app.accounts.apns_recipient sha256:e901dabe6134db1d : Distinguish missing legacy ownership from malformed ownership.
      // @ref app.accounts.registry sha256:831725c41894777d : Route only to the runtime that owns the notification recipient.
      // @ref.ignore sdk.connection.sm_session : getState here reads the recipient's room store.
      // @ref default app.utils.native_notification sha256:395520af320ae6d7
      // @ref default app.utils.notification_navigation sha256:c4e532a55a743711
      // @ref default app.utils.push_tap_target sha256:31a323aef85527a9
      // Resolve and classify a retained tap against the recipient's account.
      const takePushTap = () => {
        void invoke<{ payload?: Record<string, unknown> | null }>('plugin:push|take_pending_tap')
          .then(({ payload }) => {
            if (cancelled) return
            // The notification plugin stores local navigation in userInfo, not
            // in its iOS actionPerformed envelope. Local messages already have
            // a messageId; only remote taps need an arrival jump after catch-up.
            if (payload?.__EXTRA__) {
              route(payload.__EXTRA__)
              return
            }
            const recipient = pushTapRecipient(payload)
            if (recipient === null) return
            const accounts = registry?.getSnapshot().accounts
            const accountId = recipient ?? (accounts
              ? (accounts.length === 1 ? accounts[0].jid : undefined)
              : currentAccountId())
            if (!accountId) return
            const owner = accounts?.find((runtime) => runtime.jid === accountId && !runtime.loggingOut)
            if (registry ? !owner : accountId !== currentAccountId()) return
            const rooms = owner?.client.sdkStores.room ?? roomStore
            const target = pushTapTarget(payload, (jid) => rooms.getState().getRoom(jid) !== undefined)
            if (!target) return
            if (registry) {
              const destination = resolveNotificationTarget({ from: target.navTarget, type: target.navType })
              if (!destination || !registry.navigate(accountId, destination.hashPath.slice(1))) return
            } else {
              route(target)
            }
            useArrivalJumpStore.getState().request(target.navTarget, registry ? accountId : undefined)
          })
          .catch((error) => console.warn('[Notifications] Failed to read the tapped push notification:', error))
      }
      void addPluginListener('push', 'tap', takePushTap)
        .then((listener) => {
          if (cancelled) void listener.unregister()
          else {
            unlistenPushTap = () => { void listener.unregister() }
            // Register before draining so a tap during setup cannot be missed.
            takePushTap()
          }
        })
        .catch((error) => {
          console.warn('[Notifications] Push tap listener unavailable:', error)
          // A retained tap can still be read if live event registration fails.
          if (!cancelled) takePushTap()
        })
    }

    return () => {
      cancelled = true
      if (desktop) void invoke('set_notification_listener_ready', { ready: false }).catch(() => {})
      unlisten?.()
      unlistenPushTap?.()
    }
  }, [background, connectionStore, registry, roomStore])

  const resolveTarget = async (target: LocalMessageNotification): Promise<LocalMessageNotification | undefined> => {
    const message = registry
      ? await resolveNotificationMessage(target.message, { chatStore, roomStore, scope: stores.captureAccountScope() })
      : await resolveNotificationMessage(target.message)
    if (!message || (!target.message.isRetracted && message.isRetracted)) return undefined
    const visible = windowVisible()
    if (target.kind === 'chat' && message.type === 'chat') {
      const state = chatStore.getState()
      const entity = state.conversations.get(target.entity.id)
      if (!entity || pushAlreadyAnnounced(message) || !isNotificationMessageUnread(message, entity.readPointer) ||
        !shouldNotifyConversation(message, { isActive: entity.id === state.activeConversationId, windowVisible: visible, unreadCount: entity.unreadCount, readPointer: entity.readPointer })) return undefined
      return { kind: 'chat', entity, message }
    }
    if (target.kind === 'room' && message.type === 'groupchat') {
      const state = roomStore.getState()
      const entity = state.rooms.get(target.entity.jid)
      if (!entity?.joined || !isNotificationMessageUnread(message, entity.readPointer)) return undefined
      const ignored = ignoreStore.getState().getIgnoredForRoom(entity.jid)
      if (isMessageFromIgnoredUser(ignored, message, entity.nickToJidCache) ||
        isReplyToIgnoredUser(ignored, message.replyTo, entity.nickToJidCache)) return undefined
      const isMention = message.isMentionAll || checkForMention(message.body, entity.nickname) || /@all\b/i.test(message.body)
      const current = { ...message, isMention }
      if (!shouldNotifyRoom(current, { isActive: entity.jid === state.activeRoomJid, windowVisible: visible }, resolveNotifyLevel(entity)).shouldNotify) return undefined
      return { kind: 'room', entity, message: current }
    }
    return undefined
  }

  // Only one in-app banner at a time; a newer message replaces it.
  const bannerRef = useRef<{ toastId: string; navType: string; navTarget: string } | null>(null)
  const arrivalSeqRef = useRef(0)
  const bannerSeqRef = useRef(0)
  const hideBanner = (navType?: string, navTarget?: string) => {
    const banner = bannerRef.current
    if (!banner || (navTarget && (banner.navType !== navType || banner.navTarget !== navTarget))) return
    bannerRef.current = null
    useToastStore.getState().removeToast(banner.toastId)
  }
  const isDnd = () => presenceStatusRef.current === 'dnd'

  // With Fluux in front, its own banner replaces the system one. It is in-app, so it needs
  // neither notification permission nor an avatar file, and an older arrival never replaces a newer one.
  const showInAppBanner = (
    { title, body, navType, navTarget, messageId, isSummary }: NonNullable<ReturnType<typeof buildLocalMessageNotification>>,
    arrival: number,
    accountId: string | null,
    target: LocalMessageNotification,
  ) => {
    if (!useSettingsStore.getState().inAppBannerEnabled || arrival < bannerSeqRef.current) return
    bannerSeqRef.current = arrival
    hideBanner()
    // The WebView draws its own blob or data picture, so the banner needs no prepared file.
    const roomBanner: RoomBanner | undefined = target.kind === 'room'
      ? { roomJid: target.entity.jid, roomName: target.entity.name, avatarUrl: target.entity.avatar, body,
        ...(isSummary ? { kind: 'summary' } : { kind: 'message', sender: target.message.nick }) }
      : undefined
    const toastId = useToastStore.getState().addToast('info', `${title}: ${body}`, IN_APP_BANNER_MS, () => {
      if (getAccountId() !== accountId) return
      if (navType === 'conversation') navigateToConversationRef.current(navTarget, messageId)
      else navigateToRoomRef.current(navTarget, messageId)
    }, roomBanner)
    bannerRef.current = { toastId, navType, navTarget }
    iosHaptic('selection')
  }

  /** Resolves false only when the arrival is no longer eligible, so a burst can try an older one. */
  const showMessageNotification = async (original: LocalMessageNotification, arrival = ++arrivalSeqRef.current): Promise<boolean> => {
    const accountId = getAccountId()
    const generation = accountGenerationRef.current
    const desktop = platform().notificationsManagedByOS
    let target = await resolveTarget(original)
    if (!target) return false
    if (isDnd() || getAccountId() !== accountId || accountGenerationRef.current !== generation) return true
    let notification = buildLocalMessageNotification(target, t, i18n?.language ?? 'en', !desktop)
    if (!notification) return false
    if (registry) requestAttention(document.hasFocus() && document.visibilityState === 'visible')
    else requestAttention()
    if (windowVisible()) {
      showInAppBanner(notification, arrival, accountId, target)
      return true
    }
    // On Tauri desktop running Rust Core, `src-tauri/src/core_host.rs` already posts
    // native OS notifications from the resident core (including when WebView is destroyed).
    // Short-circuit before avatar temp-file I/O and async focus re-checks.
    if (platform().shell === 'desktop' && rustCoreHandlesNativeDesktop) {
      return true
    }
    if (!getNotificationPermissionGranted()) {
      notificationDebug.desktopNotification({ title: notification.title, body: '(permission not granted)',
        ...(target.kind === 'chat' ? { conversationId: target.entity.id } : { roomJid: target.entity.jid }) })
      return true
    }
    const avatar = target.kind === 'chat'
      ? rosterStore.getState().getContact(target.entity.id)
      : target.entity
    const avatarUrl = await getNotificationAvatarUrl(avatar?.avatar, avatar?.avatarHash)
    const mobile = desktop && await isMobileTauri()
    // Avatar/platform work may outlive a decrypt repair, edit, read or account change.
    target = await resolveTarget(original)
    if (!target) return false
    if (isDnd() || getAccountId() !== accountId || accountGenerationRef.current !== generation) return true
    notification = buildLocalMessageNotification(target, t, i18n?.language ?? 'en', !desktop)
    if (!notification) return false
    // Fluux may come to the front during the avatar or platform work, including the waits inside
    // the posting helpers, so each of them asks once more at final submission.
    // Late callbacks revalidate the session and the current target and text before any banner or haptic.
    const frontNow = async () => {
      if (!windowVisible()) return false
      const latest = await resolveTarget(original)
      if (isDnd() || getAccountId() !== accountId || accountGenerationRef.current !== generation) return true
      const current = latest && buildLocalMessageNotification(latest, t, i18n?.language ?? 'en', !desktop)
      if (!windowVisible()) return false
      if (current) showInAppBanner(current, arrival, accountId, latest)
      return true
    }
    if (windowVisible()) {
      showInAppBanner(notification, arrival, accountId, target)
      return true
    }
    if (!getNotificationPermissionGranted()) return true
    const { title, body, navType, navTarget, messageId, count } = notification
    notificationDebug.desktopNotification({ title, body: '(message preview)',
      ...(target.kind === 'chat' ? { conversationId: navTarget } : { roomJid: navTarget }) })
    if (desktop) {
      if (!mobile) {
        // On Tauri desktop running Rust Core, `src-tauri/src/core_host.rs` already posts
        // native OS notifications from the resident core (including when WebView is destroyed).
        if (rustCoreHandlesNativeDesktop) return true
        const communication = communicationMetadata(target)
        const systemTitle = systemMessageNotificationTitle(target, title, platform().os)
        await postNativeDesktopNotification({ title: systemTitle, body, navType, navTarget, messageId, accountId,
          avatarPath: avatarUrl?.startsWith('file://') ? avatarUrl.replace(/^file:\/\//, '') : null,
          communication }, async () => {
          const latest = await resolveTarget(original)
          if (!latest || isDnd() || getAccountId() !== accountId || accountGenerationRef.current !== generation || !getNotificationPermissionGranted()) return false
          if (await frontNow()) return false
          // Keep the prepared count: unread growth remains eligible, not a content edit.
          const current = buildLocalMessageNotification(latest, t, i18n?.language ?? 'en', false, count)
          const latestCommunication = communicationMetadata(latest)
          if (!current || !communication || !latestCommunication || current.body !== body ||
            current.navType !== navType || current.navTarget !== navTarget || current.messageId !== messageId) return false
          // F5/R2: names can refresh and recipients stay as donated; message/sender identity must still match.
          const identity = (metadata: NonNullable<typeof communication>) => Object.fromEntries(
            Object.entries(metadata).filter(([key]) => !['senderName', 'roomName', 'participants', 'participantIds'].includes(key)))
          if (JSON.stringify(identity(latestCommunication)) !== JSON.stringify(identity(communication))) return false
          if (latestCommunication.senderName !== communication.senderName || latestCommunication.roomName !== communication.roomName) {
            return { title: systemMessageNotificationTitle(latest, current.title, platform().os), senderName: latestCommunication.senderName,
              ...(latestCommunication.roomName !== undefined ? { roomName: latestCommunication.roomName } : {}) }
          }
          return true
        }, frontNow)
      } else {
        const scopedStores: [] | [typeof stores] = registry ? [stores] : []
        await postPluginNotification({ title: systemMessageNotificationTitle(target, title, platform().os), body,
          attachments: avatarUrl ? [{ id: 'avatar', url: avatarUrl }] : undefined,
          extra: { navType, navTarget, messageId, accountId } }, messageRowRef(target.message), frontNow, ...scopedStores)
      }
    } else {
      const webAccount = registry ? accountId : undefined
      await showWebNotification(title, { body, icon: avatarUrl || './icon-512.png', tag: webTag(navType, navTarget, webAccount),
        onClick: () => {
          if (registry && webAccount) {
            const target = resolveNotificationTarget({ from: navTarget, type: navType })
            if (target) registry.navigate(webAccount, target.hashPath.slice(1))
          } else if (navType === 'conversation') navigateToConversation(navTarget)
          else navigateToRoom(navTarget)
        },
      }, { from: navTarget, type: navType, count, ...(webAccount && { accountId: webAccount }) }, frontNow)
    }
    return true
  }

  const showConversationNotification = (conv: Conversation, message: Message) =>
    showMessageNotification({ kind: 'chat', entity: conv, message })

  // While Fluux is in front a room arrival waits for the reconnect window like a chat does.
  const showRoomNotification = (room: Room, message: RoomMessage) => {
    const target: LocalMessageNotification = { kind: 'room', entity: room, message }
    if (coalescerRef.current.isOpen() && windowVisible()) {
      coalescerRef.current.add(`room:${room.jid}`, target)
      return
    }
    return showMessageNotification(target)
  }

  // Keep a ref to the latest dispatcher so the window-close timer is never stale.
  useEffect(() => {
    showNotifRef.current = showMessageNotification
    hideBannerRef.current = () => hideBanner()
  })

  // Open a catch-up window on each transition INTO 'online' from a non-online
  // status. This covers every path that carries a real reconnect backlog:
  // fresh connect (login), socket-died/SM-resume, and long-sleep reconnect —
  // all of which transit 'reconnecting' first. It intentionally does NOT cover
  // the verify-pass short-sleep path (connected → verifying → connected), where
  // the connection never dropped: the state machine maps 'verifying' to 'online'
  // (status never leaves 'online'), no online/resumed event fires, and there is
  // no backlog flush — messages arrive live. Coalescing that path would require
  // a wake-triggered window that delays every live notification after each
  // unlock, which is not worth it for a typically-empty trickle. See the design
  // doc's Non-goals.
  // Buffer per-conversation during the window; flush one notification per
  // conversation when it closes. Drop the buffer if the connection leaves
  // 'online' before flushing.
  useEffect(() => {
    const prev = prevStatusRef.current
    prevStatusRef.current = status
    const coalescer = coalescerRef.current

    if (status === 'online' && prev !== 'online') {
      coalescer.open()
      if (windowTimerRef.current) clearTimeout(windowTimerRef.current)
      windowTimerRef.current = setTimeout(() => {
        windowTimerRef.current = null
        const entries = coalescer.flush().map(({ value }) => value)
        // In front there is one banner, so only the newest arrival gets one (and its haptic).
        if (windowVisible() && entries.length > 1) {
          // Newest first; the first one still eligible gets the banner.
          // Arrival numbers follow message order, so a fallback never outranks a later live banner.
          entries.sort((a, b) => b.message.timestamp.getTime() - a.message.timestamp.getTime())
          const numbered = entries.map(target => ({ target, arrival: 0 })).reverse()
          for (const item of numbered) item.arrival = ++arrivalSeqRef.current
          void (async () => {
            for (const { target, arrival } of numbered.reverse()) if (await showNotifRef.current(target, arrival)) return
          })()
          return
        }
        for (const target of entries) void showNotifRef.current(target)
      }, CATCHUP_WINDOW_MS)
    }

    if (status !== 'online' && prev === 'online') {
      if (windowTimerRef.current) {
        clearTimeout(windowTimerRef.current)
        windowTimerRef.current = null
      }
      coalescer.drop()
    }
  }, [status])

  // Drop any pending buffer on unmount.
  useEffect(
    () => () => {
      if (windowTimerRef.current) clearTimeout(windowTimerRef.current)
      coalescerRef.current.drop()
    },
    [],
  )

  // Route conversation notifications through the coalescer while the window is open.
  const handleConversationMessage = async (conv: Conversation, message: Message) => {
    if (pushAlreadyAnnounced(message)) return
    const coalescer = coalescerRef.current
    if (coalescer.isOpen()) {
      coalescer.add(conv.id, { kind: 'chat', entity: conv, message })
      return
    }
    await showConversationNotification(conv, message)
  }

  // Dismiss the native notification when an entity is read — including a
  // synced cross-device read marker (MDS), which the navigation/focus paths
  // never see. Also drop any still-buffered catch-up notification so the
  // post-reconnect flush does not re-post a banner for a conversation the user
  // has since read/opened.
  const handleConversationRead = (conversationId: string) => {
    coalescerRef.current.delete(conversationId)
    hideBanner('conversation', conversationId)
    void dismissNotification('conversation', conversationId, { read: true, ...(registry && { accountId: getAccountId() }) })
  }

  const handleRoomRead = (roomJid: string) => {
    coalescerRef.current.delete(`room:${roomJid}`)
    hideBanner('room', roomJid)
    void dismissNotification('room', roomJid, { read: true, ...(registry && { accountId: getAccountId() }) })
  }

  // A read that settled during catch-up never crosses unread > 0 → 0: the message and a
  // XEP-0490 marker from another client arrive together after a fresh session.
  useEffect(
    () => subscribeSettledReads(({ kind, conversationId, accountJid }) => {
      if (registry && accountJid !== getAccountId()) return
      if (kind === 'chat') handleConversationRead(conversationId)
      else handleRoomRead(conversationId)
    }),
    [registry, stores],
  )

  // Subscribe to notification events
  useNotificationEvents({
    onConversationMessage: handleConversationMessage,
    onRoomMessage: showRoomNotification,
    onConversationRead: handleConversationRead,
    onRoomRead: handleRoomRead,
  })
}
