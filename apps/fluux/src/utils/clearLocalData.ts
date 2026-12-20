// @scope.file app.utils.clear_local_data
// @hash sha256:894969bc7dcc096c
// @ref default app.encryption.erase_room_preferences sha256:f77c9eef4125f08e
// @ref default app.hooks.use_native_push sha256:834b6bf1069a0edf
// @ref default app.hooks.pending_attachment_drafts sha256:f8f05a734aa1de2b
// @ref default app.openpgp.passkeys sha256:4c662008c8874073
// @ref default app.privacy.erase_chat_state_preferences sha256:c5373b8c41df6178
// @ref default app.stores.encryption_settings_store sha256:5116cba3961c7570
// @ref default app.utils.keychain sha256:32bb8e83485a4a1c
// @ref default app.utils.media_autoload sha256:254bbefd46b34346
// @ref default app.utils.media_cache sha256:1219a595d6ba0bf7
// @ref default app.utils.media_failure_cache sha256:f8f6835f3bc2a987
// @ref default app.utils.message_height.predict_message_text_height sha256:4b90818f88ae524f
// @ref default app.utils.notified_event_memory sha256:cbd4f4d31150a842
// @ref default app.utils.session_storage sha256:151a493be1bd7444
// @ref default openpgp.web_passphrase_cache sha256:95500b0e4384707c
// @ref default sdk.core.fast_token_storage sha256:7ec5d990f613e97c
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.modules.room_read_markers sha256:7688fea4f62f6c1e
// @ref default sdk.core.user_agent sha256:438d8be9614c6b25
// @ref default sdk.stores.saved_store sha256:5c3e77ca4891c35d
// @ref default sdk.stores.pinned_store sha256:7d10fe7885571bb7
// @ref default sdk.utils.avatar_cache sha256:5cb3af3ed1bcba78
// @ref default sdk.utils.search_index sha256:21f18d310d5688b8
// @ref default sdk.utils.storage_scope sha256:c427c4508b0b188c
// @ref default app.components.conversation.message_height_cache sha256:df49f7d9e543c5fe
// @ref default app.components.conversation.room_mention_identities sha256:bae153444e30acd4
// @ref default app.utils.scroll_state_manager sha256:8358860f8df010f1
// @ref default fluux.core_bridge.runtime_singleton sha256:43b6aaa0a661c65e
// @ref default ui.static_image_frame sha256:702ab599a55d08df
// @ref default ui.video_first_frame sha256:2671930bbda2c040
// Orchestrates account-scoped and full local-data wipes across SDK stores, caches, web passkeys, OpenPGP state, push registrations, keychain credentials, and browser storage while preserving app-wide UI preferences.
import {
  chatStore,
  roomStore,
  connectionStore,
  rosterStore,
  eventsStore,
  consoleStore,
  adminStore,
  blockingStore,
  buildScopedStorageKey,
  clearSavedLocalData,
  clearPinnedLocalData,
  clearRoomReadMarkersLocalData,
  getBareJid,
  deleteFastToken,
  clearSearchIndex,
  clearUserAgentIdentity,
} from '@fluux/sdk'
import { clearAllAvatarData, clearAllMessages } from '@fluux/sdk/cache'
import { clearChatStoreLocalData, clearIgnoreStoreLocalData, clearRoomStoreLocalData, ignoreStore } from '@fluux/sdk/stores'
import { clearSession, getSession } from '@/utils/sessionStorage'
import { deleteCredentials } from '@/utils/keychain'
import { clearMediaCache } from '@/utils/mediaCache'
import { clearCachedPassphrase, clearAllCachedPassphrases } from '@fluux/openpgp-plugin'
import { removeAllWebPasskeys, removeWebPasskey } from '@/e2ee/webPasskey'
import { endPushSession, type PushRegistrar } from '@/hooks/useNativePush'
import { clearAttachmentDrafts } from '@/hooks/pendingAttachmentDrafts'
import { clearNotifiedEventMemory } from '@/utils/notifiedEventMemory'
import { clearChatStatePreferences } from '@/accounts/chatStatePreference'
import { clearRoomOpenPgpPreferences } from '@/accounts/roomOpenPgpPreference'
import { clearAccountEncryptionState } from '@/stores/encryptionSettingsStore'
import { clearHeightCache } from '@/components/conversation/messageHeightCache'
import { clearRoomMentionIdentities } from '@/components/conversation/roomMentionIdentities'
import { clearPredictionCache } from '@/utils/messageHeight/predictMessageTextHeight'
import { clearVideoFrameCache } from '@/utils/videoFirstFrame'
import { clearStaticFrameCache } from '@/utils/staticImageFrame'
import { clearMediaAutoloadCache } from '@/utils/mediaAutoload'
import { clearMediaFailureCache } from '@/utils/mediaFailureCache'
import { scrollStateManager } from '@/utils/scrollStateManager'
import { getActiveCoreBridge, getCoreBridge, isRustCoreEnabled } from '@/core-bridge/runtimeSingleton'

const CORE_PURGE_TIMEOUT_MS = 2000
const CORE_TRUST_MIGRATED_PREFIX = 'yakyu-core-trust-migrated:'
const OPENPGP_BACKED_UP_FP_PREFIX = 'fluux:openpgp:backed-up-fp:'

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T | undefined> {
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([
      promise,
      new Promise<undefined>((resolve) => {
        timer = setTimeout(() => resolve(undefined), timeoutMs)
      }),
    ])
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}

async function purgeRustCoreAccounts(options: {
  accountJid?: string | null
  allAccounts?: boolean
}): Promise<void> {
  const bridge = getActiveCoreBridge() ?? (isRustCoreEnabled() ? getCoreBridge() : null)
  if (!bridge) return

  await withTimeout(bridge.init().catch(() => {}), CORE_PURGE_TIMEOUT_MS)

  const targets = new Set<string>()
  if (options.accountJid) {
    targets.add(getBareJid(options.accountJid).trim().toLowerCase())
  }

  if (options.allAccounts) {
    const snap = await withTimeout(bridge.getSnapshot().catch(() => null), CORE_PURGE_TIMEOUT_MS)
    for (const acc of snap?.accounts ?? []) {
      targets.add(getBareJid(acc.accountJid).trim().toLowerCase())
    }
  }

  if (targets.size === 0) return

  await withTimeout(
    Promise.allSettled(
      [...targets].map((jid) =>
        bridge.dispatch({
          type: 'removeAccount',
          account_jid: jid,
          purge_data: true,
          preserve_openpgp_keys: true,
        }),
      ),
    ),
    CORE_PURGE_TIMEOUT_MS,
  )
}

const SCOPED_E2EE_LOCAL_STORAGE_BASES = [
  'fluux-e2ee-openpgp-enabled',
  'fluux-saved-sealing',
  'fluux-e2ee-plaintext-overrides',
] as const
const E2EE_PLUGIN_STORE_PREFIX = 'fluux-e2ee-store:'

/** localStorage keys containing user data (not app preferences) */
const USER_DATA_KEYS = [
  'xmpp-last-jid',
  'xmpp-last-server',
  'xmpp-remember-me',
  'xmpp-has-saved-credentials',
]

/**
 * Drop the credential that enables silent auto-reconnection for one account
 * (the XEP-0484 FAST token).
 *
 * Synchronous and reload-safe by design: the logout flow must run this BEFORE
 * the Tauri webview reload triggered by LoginScreen (the WRY event-delivery
 * workaround). That reload resets `useSessionPersistence`'s once-per-startup
 * guard, so without dropping the token first the post-reload auto-connect path
 * would silently re-authenticate the user we just logged out.
 *
 * Unlike `clearLocalData`, this preserves messages, cache, roster, and the
 * `xmpp-last-jid` / `xmpp-last-server` login-form prefill.
 */
export function clearAutoReconnectCredentials(jid: string | null): void {
  if (!jid) return
  deleteFastToken(getBareJid(jid))
}

interface ClearLocalDataOptions {
  /** Logout may have removed the session before cleanup starts. */
  accountJid?: string | null
  /** Live client push module, when clearing data before disconnect. */
  push?: PushRegistrar
  /**
   * When true, clears all local account data.
   * Use for CLI --clear-storage and explicit full wipes only.
   */
  allAccounts?: boolean
}

// @scope app.accounts.erasure
// @hash sha256:fd61239b59f7002a
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @ref app.openpgp.passkeys sha256:4c662008c8874073 : Revoke the erased account's browser enrollment.
// @ref default app.components.conversation.message_height_cache sha256:df49f7d9e543c5fe
// @ref default app.hooks.pending_attachment_drafts sha256:f8f05a734aa1de2b
// @ref default app.privacy.erase_chat_state_preferences sha256:c5373b8c41df6178
// @ref default app.encryption.erase_room_preferences sha256:f77c9eef4125f08e
// @ref default app.utils.media_autoload sha256:254bbefd46b34346
// @ref default app.utils.media_failure_cache sha256:f8f6835f3bc2a987
// @ref default app.utils.message_height.predict_message_text_height sha256:4b90818f88ae524f
// @ref default app.utils.notified_event_memory sha256:cbd4f4d31150a842
// @ref default app.utils.session_storage sha256:151a493be1bd7444
// @ref default openpgp.web_passphrase_cache sha256:95500b0e4384707c
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.modules.room_read_markers sha256:7688fea4f62f6c1e
// @ref default sdk.stores.chat_store sha256:a03a35ed56162615
// @ref default sdk.stores.ignore_store sha256:8f4c4896b2649d74
// @ref default sdk.stores.room_store sha256:441e3f8e99a9330a
// @ref default sdk.stores.saved_store sha256:5c3e77ca4891c35d
// @ref default sdk.stores.pinned_store sha256:7d10fe7885571bb7
// @ref default sdk.utils.message_cache sha256:ed33eca78c922179
// @ref default sdk.utils.search_index sha256:21f18d310d5688b8
// @ref default ui.static_image_frame sha256:702ab599a55d08df
// @ref default ui.video_first_frame sha256:2671930bbda2c040
// Remove the retired account's session, store, message, read-marker, passkey, cached-passphrase, E2EE settings/overrides/trust-store, chat-state, and room-OpenPGP data from explicit storage namespaces while preserving its OpenPGP private key storage.
export async function clearAccountLocalData(jid: string): Promise<void> {
  const bareJid = getBareJid(jid)
  clearScopedFluuxSessionStorageKeys(bareJid)
  try {
    sessionStorage.removeItem(`fluux:presence-machine:${bareJid}`)
    sessionStorage.removeItem(`xmpp-account-route:${bareJid}`)
  } catch {
    // sessionStorage unavailable
  }
  clearSession({ jid: bareJid })
  clearChatStoreLocalData(bareJid)
  clearRoomStoreLocalData(bareJid)
  clearIgnoreStoreLocalData(bareJid)
  clearSavedLocalData(bareJid, false)
  clearPinnedLocalData(bareJid, false)
  clearNotifiedEventMemory(bareJid)
  clearAttachmentDrafts(bareJid)
  clearE2EELocalStorage(bareJid)
  clearHeightCache()
  clearPredictionCache()
  clearVideoFrameCache()
  clearStaticFrameCache()
  clearMediaAutoloadCache()
  clearMediaFailureCache()
  const [readMarkers, ...others] = await Promise.allSettled([
    clearRoomReadMarkersLocalData(bareJid),
    clearAllMessages(bareJid).then(() => clearSearchIndex(bareJid)),
    clearCachedPassphrase(bareJid),
    clearChatStatePreferences(bareJid),
    clearRoomOpenPgpPreferences(bareJid),
    typeof indexedDB === 'undefined' ? undefined : removeWebPasskey(bareJid),
    purgeRustCoreAccounts({ accountJid: bareJid }),
  ])
  if (readMarkers.status === 'rejected' || !readMarkers.value || others.some((result) => result.status === 'rejected')) {
    console.warn('[Fluux] Could not clear all account-local data')
  }
}

/**
 * Clear all local user data (localStorage, sessionStorage, IndexedDB).
 * Preserves app preferences (theme, language, time format).
 *
 * Call on disconnect when the user opts to clean local data.
 */
export async function clearLocalData(options: ClearLocalDataOptions = {}): Promise<void> {
  const accountJid = options.accountJid === undefined ? getSession()?.jid : options.accountJid
  const scopedJid = accountJid ? getBareJid(accountJid) : null
  await endPushSession(options.push)
  const allAccounts = options.allAccounts ?? false

  console.log(`[Fluux] clearLocalData: starting (${allAccounts ? 'all accounts' : (scopedJid ?? 'current account')})`)

  try {
    // 1. Clear SDK sessionStorage keys
    // - account-scoped on regular logout
    // - all accounts for CLI --clear-storage
    if (allAccounts) {
      clearAllFluuxSessionStorageKeys()
    } else {
      clearScopedFluuxSessionStorageKeys(scopedJid)
    }

    // 2. Reset Zustand stores (clears in-memory state + their localStorage)
    //    chatStore.reset() clears 'xmpp-chat-storage' localStorage + IndexedDB messages
    //    roomStore.reset() clears 'fluux-room-drafts' localStorage
    chatStore.getState().reset()
    roomStore.getState().reset()
    connectionStore.getState().reset()
    rosterStore.getState().reset()
    eventsStore.getState().reset()
    consoleStore.getState().reset()
    adminStore.getState().reset()
    blockingStore.getState().reset()
    ignoreStore.getState().reset()
    // Saved messages and their unsent queue are message text kept on this device too.
    clearSavedLocalData(scopedJid, allAccounts)
    clearPinnedLocalData(scopedJid, allAccounts)
    if (await clearRoomReadMarkersLocalData(scopedJid, allAccounts) === false) {
      console.warn('[Fluux] Room read-position data removal could not be coordinated')
    }
    // Clear search index (IndexedDB)
    await clearSearchIndex()
    console.log('[Fluux] clearLocalData: stores reset')

    // 3. Clear FAST tokens (XEP-0484) from localStorage
    if (allAccounts) {
      const fastTokenKeys: string[] = []
      for (let i = 0; i < localStorage.length; i++) {
        const key = localStorage.key(i)
        if (key?.startsWith('fluux:fast-token:')) {
          fastTokenKeys.push(key)
        }
      }
      fastTokenKeys.forEach((key) => localStorage.removeItem(key))
      // A keychain keeps the token outside localStorage; this device only
      // remembers one account.
      const lastJid = localStorage.getItem('xmpp-last-jid')
      if (lastJid) deleteFastToken(getBareJid(lastJid))
      if (scopedJid) deleteFastToken(scopedJid)
      // Full wipe: also reset the SASL2 user-agent identity so the next
      // login presents a fresh device to the server. On per-account logout
      // we keep the id (same device, tokens are already scoped by JID).
      clearUserAgentIdentity()
    } else if (scopedJid) {
      deleteFastToken(scopedJid)
    }

    // 4. Clear app-specific localStorage user data keys
    USER_DATA_KEYS.forEach((key) => localStorage.removeItem(key))
    if (allAccounts || scopedJid) await clearChatStatePreferences(allAccounts ? undefined : scopedJid ?? undefined)
    if (allAccounts || scopedJid) await clearRoomOpenPgpPreferences(allAccounts ? undefined : scopedJid ?? undefined)
    if (allAccounts) clearNotifiedEventMemory()
    else if (scopedJid) clearNotifiedEventMemory(scopedJid)
    if (allAccounts) clearAttachmentDrafts()
    else if (scopedJid) clearAttachmentDrafts(scopedJid)
    if (allAccounts) clearE2EELocalStorage()
    else if (scopedJid) clearE2EELocalStorage(scopedJid)
    clearHeightCache()
    clearPredictionCache()
    clearVideoFrameCache()
    clearStaticFrameCache()
    clearMediaAutoloadCache()
    clearMediaFailureCache()
    scrollStateManager.reset()
    clearRoomMentionIdentities()

    // 5. Delete OS keychain credentials (desktop only, no-op on web)
    // Force deletion even if localStorage flags were already cleared above.
    await deleteCredentials({ force: true })
    console.log('[Fluux] clearLocalData: keychain done')

    // 6. Clear avatar cache only for explicit full wipe.
    //    Avatar cache is currently global; account-scoped deletion is not supported yet.
    //    Note: chatStore.reset() already handles clearing the message cache.
    if (allAccounts) {
      await clearAllAvatarData()
      await clearMediaCache()
      await clearAllCachedPassphrases()
    } else if (scopedJid) {
      await clearCachedPassphrase(scopedJid)
    }
    if (typeof indexedDB !== 'undefined') {
      const removePasskeys = allAccounts ? removeAllWebPasskeys() : scopedJid ? removeWebPasskey(scopedJid) : null
      await removePasskeys?.catch((error) => console.warn('[Fluux] Could not remove OpenPGP passkey registrations', error))
    }

    // 7. Purge persisted Rust Core SQLite / WASM IndexedDB account stores (preserving OpenPGP keys).
    await purgeRustCoreAccounts({ accountJid: scopedJid, allAccounts }).catch(() => {})
    console.log('[Fluux] clearLocalData: complete')
  } finally {
    // 7. Reset URL to clear any stale conversation/room JID from the hash.
    // After clearing all data, the URL may still contain a JID (e.g., #/messages/user@example.com)
    // that no longer exists in the empty stores, causing a blank screen on re-login.
    if (window.location.hash && window.location.hash !== '#/' && window.location.hash !== '#/messages') {
      window.location.hash = '#/messages'
    }

    // Clear app-level session keys last so the logout transition happens
    // after cleanup has run.
    clearSession(allAccounts ? { allAccounts: true } : undefined)
  }
}

/**
 * Clear account-scoped E2EE settings, contact plaintext overrides, and local
 * OpenPGP trust-store entries without touching OpenPGP private key storage.
 */
function clearE2EELocalStorage(jid?: string): void {
  const bareJid = jid ? getBareJid(jid) : undefined
  try {
    if (bareJid) {
      for (const base of SCOPED_E2EE_LOCAL_STORAGE_BASES) {
        localStorage.removeItem(buildScopedStorageKey(base, bareJid))
      }
      localStorage.removeItem(`${CORE_TRUST_MIGRATED_PREFIX}${bareJid.trim().toLowerCase()}`)
      localStorage.removeItem(`${OPENPGP_BACKED_UP_FP_PREFIX}${bareJid.trim().toLowerCase()}`)
      const storePrefix = `${E2EE_PLUGIN_STORE_PREFIX}${bareJid}:`
      const keysToRemove: string[] = []
      for (let i = 0; i < localStorage.length; i++) {
        const key = localStorage.key(i)
        if (key?.startsWith(storePrefix)) keysToRemove.push(key)
      }
      keysToRemove.forEach((key) => localStorage.removeItem(key))
    } else {
      const keysToRemove: string[] = []
      for (let i = 0; i < localStorage.length; i++) {
        const key = localStorage.key(i)
        if (!key) continue
        if (
          key.startsWith(E2EE_PLUGIN_STORE_PREFIX) ||
          key.startsWith(CORE_TRUST_MIGRATED_PREFIX) ||
          key.startsWith(OPENPGP_BACKED_UP_FP_PREFIX) ||
          SCOPED_E2EE_LOCAL_STORAGE_BASES.some((base) => key === base || key.startsWith(`${base}:`))
        ) {
          keysToRemove.push(key)
        }
      }
      keysToRemove.forEach((key) => localStorage.removeItem(key))
    }
  } catch {
    // localStorage unavailable — continue clearing remaining storage namespaces.
  }
  clearAccountEncryptionState(bareJid)
}

/**
 * Clear scoped SDK sessionStorage keys for one account.
 */
function clearScopedFluuxSessionStorageKeys(jid: string | null): void {
  if (!jid) return

  const keys = [
    `fluux:session:${jid}`,
    `fluux:roster:${jid}`,
    `fluux:rooms:${jid}`,
    `fluux:server-info:${jid}`,
    `fluux:profile:${jid}`,
  ]

  try {
    keys.forEach((key) => sessionStorage.removeItem(key))
  } catch {
    // sessionStorage unavailable
  }
}

/**
 * Clear all fluux: prefixed keys from sessionStorage (all accounts).
 */
function clearAllFluuxSessionStorageKeys(): void {
  const keysToRemove: string[] = []
  for (let i = 0; i < sessionStorage.length; i++) {
    const key = sessionStorage.key(i)
    if (key?.startsWith('fluux:')) {
      keysToRemove.push(key)
    }
  }
  keysToRemove.forEach((key) => sessionStorage.removeItem(key))
}
