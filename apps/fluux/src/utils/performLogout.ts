// @scope.file app.utils.perform_logout
// @hash sha256:1c6c30fe2fb7241c
// @ref default app.components.conversation.message_height_cache sha256:df49f7d9e543c5fe
// @ref default app.components.conversation.room_mention_identities sha256:bae153444e30acd4
// @ref default app.hooks.pending_attachment_drafts sha256:f8f05a734aa1de2b
// @ref default app.hooks.use_native_push sha256:834b6bf1069a0edf
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.startup.reconnect_intent sha256:13d5b75542612959
// @ref default app.utils.clear_local_data sha256:bbf8e8e49309b6a9
// @ref default app.utils.deep_link_router sha256:e0988055073b9c68
// @ref default app.utils.keychain sha256:32bb8e83485a4a1c
// @ref default app.utils.media_autoload sha256:254bbefd46b34346
// @ref default app.utils.media_failure_cache sha256:f8f6835f3bc2a987
// @ref default app.utils.message_height.predict_message_text_height sha256:4b90818f88ae524f
// @ref default app.utils.scroll_state_manager sha256:8358860f8df010f1
// @ref default app.utils.session_storage sha256:151a493be1bd7444
// @ref default openpgp.unlock_lease sha256:b5f56ed110305946
// @ref default openpgp.web_passphrase_cache sha256:95500b0e4384707c
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default ui.static_image_frame sha256:702ab599a55d08df
// @ref default ui.video_first_frame sha256:2671930bbda2c040
// Execute the single idempotent logout sequence, synchronously recording logout intent before any await so auto-reconnect engines cannot race cleanup, then bounding disconnect, FAST token invalidation, push teardown, and keychain deletion with timeouts so stalled I/O never traps the user.

import { connectionStore, getBareJid } from '@fluux/sdk'
import { clearSession } from '@/utils/sessionStorage'
import { deleteCredentials } from '@/utils/keychain'
import { clearLocalData, clearAutoReconnectCredentials } from '@/utils/clearLocalData'
import { endPushSession, type PushRegistrar } from '@/hooks/useNativePush'
import { markLoggedOut } from '@/utils/reconnectIntent'
import { clearQueuedDeepLinks } from '@/utils/deepLinkRouter'
import { clearCachedPassphrase, webPassphraseSession } from '@fluux/openpgp-plugin'
import { platform } from '@/platform'
import { clearHeightCache } from '@/components/conversation/messageHeightCache'
import { clearRoomMentionIdentities } from '@/components/conversation/roomMentionIdentities'
import { clearAttachmentDrafts } from '@/hooks/pendingAttachmentDrafts'
import { clearPredictionCache } from '@/utils/messageHeight/predictMessageTextHeight'
import { clearVideoFrameCache } from '@/utils/videoFirstFrame'
import { clearStaticFrameCache } from '@/utils/staticImageFrame'
import { clearMediaAutoloadCache } from '@/utils/mediaAutoload'
import { clearMediaFailureCache } from '@/utils/mediaFailureCache'
import { scrollStateManager } from '@/utils/scrollStateManager'

const LOGOUT_DISCONNECT_TIMEOUT_MS = 2500
const LOGOUT_KEYCHAIN_TIMEOUT_MS = 2500

export interface PerformLogoutDeps {
  /** Disconnect the live client. Resolves once the server round-trip settles. */
  disconnect: (options?: { invalidateFastToken?: boolean; purgeData?: boolean }) => Promise<void>
  /** Push module belonging to the account being logged out. */
  push?: PushRegistrar
  stopWebPush?: () => Promise<void>
  /** Capture the account before disconnect and session removal so cleanup stays scoped. */
  jid: string | null
  /** When true, wipe all local account data; otherwise keep messages/cache. */
  shouldCleanLocalData: boolean
  accountScoped?: boolean
}

/**
 * Single, idempotent logout operation.
 *
 * The first thing it does — synchronously, before any await, cleanup, or the
 * post-logout webview reload — is record the logout intent. The auto-reconnect
 * engines (`useSessionPersistence`, LoginScreen's keychain auto-connect) refuse
 * to reconnect while that intent is set, so logout sticks even if a credential
 * survives cleanup or a reload races the deletions. The credential deletions
 * below are now defense-in-depth rather than the load-bearing prevention.
 *
 * Every step is bounded by a timeout so a stalled keychain or socket can never
 * trap the user in ChatLayout: the reactive `disconnected` status (set by
 * `disconnect()`) routes to LoginScreen regardless of cleanup progress.
 */
export async function performLogout({ disconnect, push, stopWebPush, jid, shouldCleanLocalData, accountScoped = false }: PerformLogoutDeps): Promise<void> {
  const scopedJid = accountScoped && jid ? getBareJid(jid) : undefined
  // 1. Record logout intent FIRST — see module docstring. Must precede any await.
  markLoggedOut(scopedJid)
  if (scopedJid) {
    clearSession({ jid: scopedJid })
  }
  // Navigation links still waiting for this account must not replay for the next one.
  clearQueuedDeepLinks()
  // Forget any 24h-cached web passphrase: a deliberate logout should not leave
  // the key unlockable without re-entry. Best-effort; never blocks logout. On
  // desktop there is no record, so this is a harmless no-op.
  if (jid) {
    const accountJid = getBareJid(jid)
    webPassphraseSession(accountJid).clear()
    void clearCachedPassphrase(accountJid)
  }
  await Promise.all([endPushSession(push, scopedJid), stopWebPush?.()])

  // 2. Always attempt disconnect first. Request FAST token invalidation
  //    (XEP-0484 §6) so the server drops any stored token instead of leaving
  //    it usable until expiry.
  const disconnected = disconnect({
    invalidateFastToken: true,
    ...(shouldCleanLocalData ? { purgeData: true } : {}),
  })
    .then(() => 'done' as const)
    .catch(() => 'error' as const)
  if (scopedJid) clearAutoReconnectCredentials(scopedJid)
  let disconnectTimer: ReturnType<typeof setTimeout> | undefined
  const disconnectSettled = await Promise.race([
    disconnected,
    new Promise<'timeout'>((resolve) => {
      disconnectTimer = setTimeout(() => resolve('timeout'), LOGOUT_DISCONNECT_TIMEOUT_MS)
    }),
  ]).finally(() => clearTimeout(disconnectTimer))
  if (disconnectSettled === 'timeout') {
    console.warn(
      `[Fluux] Logout: disconnect timed out after ${LOGOUT_DISCONNECT_TIMEOUT_MS}ms, continuing cleanup`
    )
  } else if (disconnectSettled === 'error') {
    console.warn('[Fluux] Logout: disconnect failed; continuing credential cleanup')
  }

  // 3. Clear persisted session immediately so the UI can leave ChatLayout even
  //    if OS keychain or storage cleanup stalls on this platform.
  // Clear in-memory UI caches and cancel any deferred height-snapshot writes queued
  // during disconnect/unmount so logout never leaks or resurrects conversation state.
  clearHeightCache({ clearStorage: false })
  clearAttachmentDrafts(scopedJid)
  clearPredictionCache()
  clearVideoFrameCache()
  clearStaticFrameCache()
  clearMediaAutoloadCache()
  clearMediaFailureCache()
  scrollStateManager.reset()
  clearRoomMentionIdentities()
  if (scopedJid) {
    clearAutoReconnectCredentials(scopedJid)
    await deleteCredentials({ jid: scopedJid, purpose: 'logout' }).catch(() => {})
    return
  }
  clearSession()

  if (shouldCleanLocalData) {
    // clearLocalData() clears session at the end of cleanup.
    await clearLocalData({ accountJid: jid }).catch(() => {})
    return
  }

  // 4. Keep-data path: drop the FAST token synchronously (defense-in-depth
  //    alongside the intent flag) and reset connection store state so the next
  //    login starts fresh. (App's route to LoginScreen is driven by the
  //    'disconnected' status from disconnect() above, not by this reset.)
  clearAutoReconnectCredentials(jid)
  connectionStore.getState().reset()

  const host = platform()
  if (host.shell === 'desktop' && host.os === 'macos') {
    // Only explicit macOS logout uses the longer authorization deadline.
    await deleteCredentials({ purpose: 'logout' }).catch(() => {})
  } else {
    // Preserve the previous outer bound on other platforms, including import/IPC stalls.
    const settled = await Promise.race([
      deleteCredentials().then(() => 'done' as const).catch(() => 'error' as const),
      new Promise<'timeout'>(resolve => { setTimeout(() => resolve('timeout'), LOGOUT_KEYCHAIN_TIMEOUT_MS) }),
    ])
    if (settled === 'timeout') console.warn(`[Fluux] Logout: keychain cleanup timed out after ${LOGOUT_KEYCHAIN_TIMEOUT_MS}ms`)
  }
}
