// @scope.file app.utils.unread_widget
// @hash sha256:11b2a5d6288c4a7b
// @ref default app.platform.apple.widget_support sha256:8aab67be8870b529
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.utils.push_badge sha256:256777c6b49fb7b2
// @ref default app.utils.unread_widget_diagnostic sha256:00192c220838dfda
// @ref default sdk.stores.unread_conversations sha256:fd3ba4f8a000da3b
// Project unread conversations and pending events into an App Group UnreadWidgetList (without message text) and serialize native widget/badge writes in order, coordinating macOS heartbeats, iOS extension-safe rechecks, and sign-out publication blocks.

import { chatStore, connectionStore, roomStore, unreadConversations } from '@fluux/sdk'
import type { UnreadConversation } from '@fluux/sdk'
import { platform } from '@/platform'
import { observeWidgetSupport, resetWidgetSupportForTesting, widgetSessionSupported, type WidgetWriteResult } from '@/platform/apple/widgetSupport'
import { pushBadgeState, sharePushBadge, type PushBadgeState } from './pushBadge'
import { observeWidgetBadge, resetWidgetPublisherDiagnostic, widgetPublisherDiagnostic } from './unreadWidgetDiagnostic'

/**
 * What the home-screen widget shows, written into the shared App Group folder.
 *
 * No message text: a row holds the conversation's name, counts and time, so the
 * file reveals no more than the app icon badge and the conversation list names.
 * The rows are the conversations the app icon badge counts and `total` equals
 * the badge, including pending events, which get no row.
 */
export interface UnreadWidgetList {
  /** Bare JID of the signed-in account; the widget's links name it. */
  account: string
  total: number
  rows: UnreadWidgetRow[]
  /** When this state snapshot was built, in milliseconds since the epoch. */
  updated: number
}

export interface UnreadWidgetRow {
  id: string
  kind: 'chat' | 'groupchat'
  name: string
  unread: number
  mentions: number
  /** Time of the latest message in milliseconds since the epoch; 0 when unknown. */
  last: number
}

/** Rows the largest widget can show, with a few to spare; the list stays small. */
const MAX_ROWS = 12

export function unreadWidgetList(
  account: string,
  conversations: Parameters<typeof unreadConversations>[0],
  rooms: Parameters<typeof unreadConversations>[1],
  events: number,
  now = Date.now(),
): UnreadWidgetList {
  const all = unreadConversations(conversations, rooms)
  return {
    account,
    total: all.length + events,
    rows: all.slice(0, MAX_ROWS).map(toRow),
    updated: now,
  }
}

function toRow(row: UnreadConversation): UnreadWidgetRow {
  return {
    id: row.id,
    kind: row.kind,
    name: row.name,
    unread: row.unreadCount,
    mentions: row.mentionsCount,
    last: row.lastActivity,
  }
}

// Writes reach native code in order, so a stale list cannot land after a newer one or after a clear.
// The desktop writer owns its file; only iOS has extension-side membership mutations.
let shared: string | null = null
let sharedHasList = false
let writes: Promise<void> = Promise.resolve()
let consecutiveErrors = 0
let retryNotBefore = 0
const MAX_CONSECUTIVE_ERRORS = 3
const BASE_BACKOFF_MS = 2_000
const MAX_BACKOFF_MS = 60_000

function isPermanentWidgetStorageUnavailable(err: unknown): boolean {
  const message = typeof err === 'string' ? err : err instanceof Error ? err.message : String(err ?? '')
  return /widget storage unavailable/i.test(message)
}
const standaloneStores = () => ({ chat: chatStore, connection: connectionStore, room: roomStore })
let active: { stop: () => void; cancel: () => void; schedule: (refresh?: boolean) => void; connection: typeof connectionStore } | undefined
// The account being signed out: nothing is published for it until the app has another one.
let clearedAccount: string | null = null
// Ends the block when the session itself ends, however the publisher was stopped by then.
let releaseBlock: (() => void) | undefined

async function write(list: UnreadWidgetList | null, refresh = false, badge?: PushBadgeState): Promise<void> {
  if (!widgetSessionSupported()) return
  const desktop = platform().os === 'macos'
  const serialized = JSON.stringify({
    list: list && { ...list, updated: 0 },
    badge: badge && { ...badge, updated: 0 },
  })
  const initial = list !== null && (shared === null || !sharedHasList)
  const renew = refresh || (initial && desktop && platform().publishesUnreadWidget)
  // Deduplicate unchanged snapshots across both macOS and iOS unless explicitly renewed (foreground/wake/heartbeat).
  if (!renew && serialized === shared) return
  shared = serialized
  sharedHasList = list !== null
  try {
    // One projection owns membership even when the number of unread conversations is unchanged.
    // The extension also writes both files: native code, not our last call, decides what is current.
    if (badge) await sharePushBadge(badge, { force: true, observe: observeWidgetBadge(list?.account ?? null) })
    const { invoke } = await import('@tauri-apps/api/core')
    const result = await invoke<WidgetWriteResult | undefined>('plugin:widgets|set_unread_list', {
      list, ...(renew ? { heartbeat: true } : {}),
    })
    consecutiveErrors = 0
    retryNotBefore = 0
    if (!observeWidgetSupport(result)) active?.stop()
  } catch (err) {
    if (isPermanentWidgetStorageUnavailable(err)) {
      observeWidgetSupport({ supported: false })
      active?.stop()
      console.warn('[Widgets] Unread list disabled for session:', err)
      return
    }
    consecutiveErrors += 1
    shared = null
    sharedHasList = false
    if (desktop && consecutiveErrors >= MAX_CONSECUTIVE_ERRORS) {
      observeWidgetSupport({ supported: false })
      active?.stop()
      console.warn('[Widgets] Unread list disabled after repeated failures:', err)
      return
    }
    const backoffMs = Math.min(BASE_BACKOFF_MS * (2 ** Math.min(consecutiveErrors - 1, 10)), MAX_BACKOFF_MS)
    retryNotBefore = Date.now() + backoffMs
    console.warn('[Widgets] Unread list not shared:', err)
  }
}

/** Rechecks the iOS file; desktop retains its session deduplication and refresh policy. */
export function shareUnreadWidgetList(list: UnreadWidgetList | null, refresh = false, badge?: PushBadgeState): Promise<void> {
  const next = writes.then(() => write(list, refresh, badge))
  writes = next
  return next
}

/**
 * Empties the widget's list: drops the publisher's pending publication and
 * keeps it silent for this account, so nothing can bring the account back while
 * the sign-out is still running. Another account is published as usual.
 */
export function clearUnreadWidgetList(): Promise<void> {
  const connection = active?.connection ?? connectionStore
  active?.cancel()
  resetWidgetPublisherDiagnostic()
  const account = connection.getState().jid?.split('/')[0] ?? null
  releaseBlock?.()
  clearedAccount = account
  if (account) {
    // The block belongs to this session: once the connection no longer is this account's, signing back in is allowed.
    const unsubscribe = connection.subscribe(() => {
      if (connection.getState().jid?.split('/')[0] === account) return
      clearedAccount = null
      releaseBlock?.()
    })
    releaseBlock = () => { releaseBlock = undefined; unsubscribe() }
  }
  return shareUnreadWidgetList(null, false, platform().usesNativePush ? { unread: [], events: 0, notifyAllRooms: [] } : undefined)
}

/** Resets the publisher, session block and publication queue. For tests. */
export function resetSharedUnreadWidgetList(): void {
  active?.stop()
  resetWidgetSupportForTesting()
  shared = null
  sharedHasList = false
  writes = Promise.resolve()
  consecutiveErrors = 0
  retryNotBefore = 0
  active = undefined
  releaseBlock?.()
  clearedAccount = null
  resetWidgetPublisherDiagnostic()
}

/** Only fixed states leave this module; no account or conversation identity is exported. */
export function unreadWidgetDiagnosticContext() {
  const connection = (active?.connection ?? connectionStore).getState()
  const owner = connection.jid?.split('/')[0] ?? null
  return widgetPublisherDiagnostic({
    active: !!active && !(owner && owner === clearedAccount), owner,
    online: typeof connection.status === 'string' ? connection.status === 'online' : null,
    verifying: typeof connection.isVerifying === 'boolean' ? connection.isVerifying : null,
    catchingUp: typeof connection.isCatchingUp === 'boolean' ? connection.isCatchingUp : null,
    replaying: typeof connection.replayOwners === 'number' ? connection.replayOwners > 0 : null,
  })
}

const PUBLISH_DELAY_MS = 500
// Desktop policy uses a fifteen-minute heartbeat; the shared stale window adds five minutes of grace.
export const DESKTOP_WIDGET_HEARTBEAT_MS = 15 * 60_000

/** Trigger a debounced publish on the currently active widget publisher, if any. */
export function rescheduleUnreadWidgetPublisher(refresh = false): void {
  active?.schedule(refresh)
}

/**
 * Keeps the widget's list current while the app runs. Returns a function that
 * stops it. `events` reads the pending-event count the badge adds.
 */
export function startUnreadWidgetPublisher(events: () => number, heartbeatMs?: number, {
  chat: chatStore, connection: connectionStore, room: roomStore,
} = standaloneStores()): () => void {
  if (!widgetSessionSupported()) return () => {}
  let timer: ReturnType<typeof setTimeout> | undefined
  let pendingRefresh = false
  let stopped = false
  const publish = (refresh = false) => {
    const effectiveRefresh = refresh || pendingRefresh
    clearTimeout(timer)
    timer = undefined
    if (stopped) return
    if (!widgetSessionSupported()) { stop(); return }
    const connection = connectionStore.getState()
    const account = connection.jid?.split('/')[0]
    if (account && account === clearedAccount) return
    // Wait for the session to be online, verified and not replaying: those take seconds. Archive catch-up is not
    // waited for: it can take minutes, and until the app writes, the icon shows the number the notification
    // extension saved, which can already be read elsewhere. Catch-up changes publish again as they land.
    if (platform().usesNativePush && account && (connection.status !== 'online' || connection.isVerifying || connection.replayOwners > 0)) {
      if (effectiveRefresh) pendingRefresh = true
      return
    }
    pendingRefresh = false
    if (account !== clearedAccount) clearedAccount = null
    const conversations = chatStore.getState().conversations
    const rooms = roomStore.getState()
    const pending = events()
    const now = Date.now()
    const list = account ? unreadWidgetList(account, conversations.values(), rooms, pending, now) : null
    const badge = platform().usesNativePush
      ? account ? { ...pushBadgeState(conversations.values(), rooms, pending), account, updated: now }
        : { unread: [], events: 0, notifyAllRooms: [] }
      : undefined
    void shareUnreadWidgetList(list, effectiveRefresh, badge)
  }
  const schedule = (refresh = false) => {
    if (stopped) return
    if (refresh) pendingRefresh = true
    if (timer !== undefined) return
    const delay = Math.max(PUBLISH_DELAY_MS, retryNotBefore - Date.now())
    timer = setTimeout(() => publish(), delay)
  }
  let diagnosticOwner = connectionStore.getState().jid?.split('/')[0] ?? null
  let prevWindowVisible = connectionStore.getState().windowVisible
  const unsubscribe = [chatStore.subscribe(() => schedule()), roomStore.subscribe(() => schedule()), connectionStore.subscribe(() => {
    const state = connectionStore.getState()
    const owner = state.jid?.split('/')[0] ?? null
    if (owner !== diagnosticOwner) { resetWidgetPublisherDiagnostic(); diagnosticOwner = owner }
    const woke = state.windowVisible === true && prevWindowVisible !== true
    prevWindowVisible = state.windowVisible
    schedule(woke)
  })]
  const cancel = () => { clearTimeout(timer); timer = undefined; pendingRefresh = false }
  const heartbeat = heartbeatMs ? setInterval(() => publish(true), heartbeatMs) : undefined
  // Do not leave a known snapshot waiting on a JS timer when iOS suspends the webview,
  // and force a refresh on foreground wake so extension-side mutations are reconciled.
  const handleVisibilityChange = () => {
    if (!platform().usesNativePush) return
    if (document.visibilityState === 'visible') {
      schedule(true)
      return
    }
    if (document.visibilityState === 'hidden' && timer !== undefined) {
      const refresh = pendingRefresh
      cancel()
      publish(refresh)
    }
  }
  document.addEventListener('visibilitychange', handleVisibilityChange)
  const stop = () => {
    clearInterval(heartbeat)
    stopped = true
    cancel()
    document.removeEventListener('visibilitychange', handleVisibilityChange)
    unsubscribe.forEach(unsubscribeOne => unsubscribeOne())
    if (active?.stop === stop) { active = undefined; resetWidgetPublisherDiagnostic() }
  }
  active?.stop()
  active = { stop, cancel, schedule, connection: connectionStore }
  schedule()
  return stop
}
