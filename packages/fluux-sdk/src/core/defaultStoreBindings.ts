// @scope.file sdk.core.default_store_bindings
// @hash sha256:7bd0be6d9a335f6a
// @ref default sdk.stores.shared.mam_gap sha256:cc78958bdf71e01d
// @ref default sdk.utils.message_cache sha256:4b2314673b853059
// Build the default StoreBindings implementation backed by the SDK's Zustand stores, late-binding store methods so delegates remain valid across store resets. Coordinates account-scoped archive-signal reaction persistence and intentionally excludes presence, which is supplied separately via PresenceReader.

/**
 * Default store bindings using global Zustand stores.
 *
 * This module provides the default StoreBindings implementation using
 * the SDK's global Zustand stores. XMPPClient uses it for its single supported
 * store topology.
 *
 * @packageDocumentation
 * @module Core
 */

import { getMessageByReference, getArchiveSignal, rememberArchiveSignal, rememberArchiveSignalForRecovery } from '../utils/messageCache'
import type { MessageImplState } from './types/message-internal'
import type { ArchiveSignal } from '../utils/archiveSignal'
import { defaultStorageScope, type StorageScope } from '../utils/storageScope'
import { defaultStores, type SDKStores } from '../stores/sdkStores'
import { getGapList } from '../stores/shared/mamGap'
import type { StoreBindings } from './types/client'
import type { Message } from './types/chat'
import {
  connectionBindingMethodKeys,
  chatBindingMethodKeys,
  rosterBindingMethodKeys,
  consoleBindingMethodKeys,
  eventsBindingMethodKeys,
  roomBindingMethodKeys,
  adminBindingMethodKeys,
  blockingBindingMethodKeys,
} from './storeBindingKeys'

async function syncArchiveReactions(signal: ArchiveSignal, chatStore: SDKStores['chat'], scope: ReturnType<StorageScope['capture']>): Promise<void> {
  if (signal.effect.type !== 'reactions') return
  const recorded = await getArchiveSignal(signal.conversationId, signal.archiveId, signal.from, scope.jid)
  scope.assertCurrent()
  if (!recorded) return
  const message = await getMessageByReference('chat', signal.conversationId, signal.effect.targetId, scope.jid)
  scope.assertCurrent()
  if (message) {
    const emojis = Object.entries(message.reactions ?? {})
      .filter(([, reactors]) => reactors.includes(signal.from)).map(([emoji]) => emoji)
    chatStore.getState().updateReactions(signal.conversationId, message, signal.from, emojis,
      (message as MessageImplState).reactionTimestamps?.[signal.from] ?? signal.timestamp)
  }
}

/**
 * Bind the listed store methods as late-bound delegates: each call reads the
 * CURRENT store state, so bindings stay valid across store resets. The key
 * lists live in storeBindingKeys.ts (single source of truth shared with the
 * StoreBindings interface and the test mock).
 */
function bindStoreMethods<S, K extends keyof S>(
  store: { getState(): S },
  keys: readonly K[]
): Pick<S, K> {
  const bound = {} as Record<K, unknown>
  for (const key of keys) {
    bound[key] = (...args: unknown[]) =>
      (store.getState()[key] as (...a: unknown[]) => unknown)(...args)
  }
  return bound as Pick<S, K>
}

/**
 * Create default StoreBindings using the global Zustand stores.
 *
 * This is the standard way to create store bindings for XMPPClient. Presence
 * is not part of the store bindings — it is a separate PresenceReader
 * dependency (see `presenceReader.ts`), since presence is machine state, not
 * connection-store state.
 *
 * @returns StoreBindings object for XMPPClient
 *
 * @example
 * ```typescript
 * const client = new XMPPClient()
 * // Uses createDefaultStoreBindings() internally
 * ```
 */
export function createDefaultStoreBindings(stores: SDKStores = defaultStores, accountScope: StorageScope = defaultStorageScope): StoreBindings {
  const {
    connection: connectionStore,
    chat: chatStore,
    roster: rosterStore,
    console: consoleStore,
    events: eventsStore,
    room: roomStore,
    admin: adminStore,
    blocking: blockingStore,
  } = stores
  return {
    connection: {
      ...bindStoreMethods(connectionStore, connectionBindingMethodKeys),
      // State getters
      getStatus: () => connectionStore.getState().status,
      getOwnNickname: () => connectionStore.getState().ownNickname,
      getJid: () => connectionStore.getState().jid,
      getHttpUploadService: () => connectionStore.getState().httpUploadService,
      getWebPushServices: () => connectionStore.getState().webPushServices,
      getWebPushEnabled: () => connectionStore.getState().webPushEnabled,
      getServerInfo: () => connectionStore.getState().serverInfo,
    },
    chat: {
      resolveReactionTarget: (jid, reference) => getMessageByReference('chat', jid, reference, accountScope.getJid()),
      getArchiveSignal: (jid, archiveId, from, scopeJid = accountScope.getJid()) => getArchiveSignal(jid, archiveId, from, scopeJid),
      rememberArchiveSignal: async (...args) => {
        const scope = accountScope.capture()
        await rememberArchiveSignal(args[0], args[1] === undefined ? scope.jid : args[1])
        scope.assertCurrent()
        await syncArchiveReactions(args[0], chatStore, scope)
      },
      rememberArchiveSignalForRecovery: async (...args) => {
        const scope = accountScope.capture()
        if (!await rememberArchiveSignalForRecovery(...args)) return false
        scope.assertCurrent()
        await syncArchiveReactions(args[0], chatStore, scope)
        return true
      },
      ...bindStoreMethods(chatStore, chatBindingMethodKeys),
      // Composite getters
      getAllConversations: () => {
        const state = chatStore.getState()
        // Use activeConversations() which efficiently returns only non-archived
        return state.activeConversations().map(conv => ({
          id: conv.id,
          messages: state.messages.get(conv.id) || [],
        }))
      },
      getConversationGaps: (conversationId: string) => getGapList(chatStore.getState().conversationGaps, conversationId),
      getConversationCoverageUnproven: (conversationId: string) => chatStore.getState().getMAMQueryState(conversationId).coverageBottomUnproven,
      getConversationPendingStanzaId: (conversationId: string) => chatStore.getState().conversationMeta.get(conversationId)?.pendingRemoteDisplayedStanzaId,
      getActiveConversationId: () => chatStore.getState().activeConversationId,
      getArchivedConversations: () => {
        const state = chatStore.getState()
        const result = []
        for (const id of state.archivedConversations) {
          const conv = state.conversations.get(id)
          if (conv) {
            result.push({ id: conv.id, messages: state.messages.get(conv.id) || [] })
          }
        }
        return result
      },
      getLastMessage: (conversationId: string) => {
        const meta = chatStore.getState().conversationMeta.get(conversationId)
        return meta?.lastMessage
      },
      getAllStoredMessages: () =>
        Array.from(chatStore.getState().messages, ([id, messages]) => ({ id, messages })),
      getConversationMessages: (conversationId: string) =>
        chatStore.getState().messages.get(conversationId) ?? [],
      getEncryptedPreviews: () => {
        const result: Array<{ conversationId: string; lastMessage: Message }> = []
        for (const [conversationId, meta] of chatStore.getState().conversationMeta) {
          if (meta.lastMessage?.encryptedPayload) {
            result.push({ conversationId, lastMessage: meta.lastMessage })
          }
        }
        return result
      },
    },
    roster: bindStoreMethods(rosterStore, rosterBindingMethodKeys),
    console: bindStoreMethods(consoleStore, consoleBindingMethodKeys),
    events: bindStoreMethods(eventsStore, eventsBindingMethodKeys),
    room: {
      ...bindStoreMethods(roomStore, roomBindingMethodKeys),
      // Composite getter
      getRoomGaps: (roomJid: string) => getGapList(roomStore.getState().roomGaps, roomJid),
      getRoomCoverageUnproven: (roomJid: string) => roomStore.getState().getRoomMAMQueryState(roomJid).coverageBottomUnproven,
      getRoomPendingStanzaId: (roomJid: string) => roomStore.getState().roomMeta.get(roomJid)?.pendingRemoteDisplayedStanzaId,
      getAllRoomMessages: () =>
        Array.from(roomStore.getState().messages, ([jid, messages]) => ({ jid, messages })),
    },
    admin: {
      ...bindStoreMethods(adminStore, adminBindingMethodKeys),
      // State getters
      getCommands: () => adminStore.getState().commands,
      getCurrentSession: () => adminStore.getState().currentSession,
      getMucServiceJid: () => adminStore.getState().mucServiceJid,
      get selectedVhost() { return adminStore.getState().selectedVhost },
    },
    blocking: bindStoreMethods(blockingStore, blockingBindingMethodKeys),
  }
}
