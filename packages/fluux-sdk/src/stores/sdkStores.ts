// @scope.file sdk.stores.sdk_stores
// @hash sha256:85d7e607ae7f8e65
// Aggregates the default singleton SDK store bundle (defaultStores / SDKStores) and exposes createSDKStores to instantiate isolated per-account store graphs bound to a StorageScope and client with coordinated scope refresh and disposal.

import { adminStore, captureAdminStoreRequest, createAdminStore } from './adminStore'
import { blockingStore, createBlockingStore } from './blockingStore'
import { chatReadStateGeneration, chatReadTracker, chatStore, createChatStore } from './chatStore'
import { connectionStore, createConnectionStore } from './connectionStore'
import { consoleStore, createConsoleStore } from './consoleStore'
import { eventsStore, createEventsStore } from './eventsStore'
import { ignoreStore, createIgnoreStore } from './ignoreStore'
import { roomReadStateGeneration, roomReadTracker, roomStore, createAccountRoomStore } from './roomStore'
import { rosterStore, createRosterStore } from './rosterStore'
import { savedStore, createSavedStore } from './savedStore'
import { searchStore, createSearchStore, type SearchStoreOptions } from './searchStore'
import { buildScopedStorageKey, captureStorageScope, type StorageScope } from '../utils/storageScope'

export const defaultStores = {
  admin: adminStore,
  blocking: blockingStore,
  chat: chatStore,
  connection: connectionStore,
  console: consoleStore,
  events: eventsStore,
  ignore: ignoreStore,
  room: roomStore,
  roster: rosterStore,
  saved: savedStore,
  search: searchStore,
  captureAccountScope: captureStorageScope,
  captureAdminRequest: captureAdminStoreRequest,
  chatReadTracker,
  roomReadTracker,
  chatReadStateGeneration,
  roomReadStateGeneration,
}

export type SDKStores = typeof defaultStores

// @scope sdk.accounts.stores
// @hash sha256:7c3bae85629957cf
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @ref sdk.accounts.storage_scope sha256:357f042466b757da : The client's scope supplies the account and generation.
// @ref.ignore sdk.connection.sm_session : getState here reads a Zustand store, not the SM session.
// Instantiate independent stores using the client's storage owner.
export function createSDKStores(scope: StorageScope, client: SearchStoreOptions['client']) {
  const connection = createConnectionStore(() => {
    const jid = scope.getJid()
    return jid ? buildScopedStorageKey('fluux-webpush-enabled', jid) : undefined
  })
  const admin = createAdminStore(connection)
  const ignore = createIgnoreStore(scope.getJid)
  const saved = createSavedStore(scope.getJid)
  const chat = createChatStore({ storage: scope, connection, saved })
  const room = createAccountRoomStore({ storage: scope, connection, ignore, saved })
  const search = createSearchStore({
    captureScope: scope.capture,
    client,
    stores: { chat: chat.store, connection, room: room.store },
  })
  const stores: SDKStores = {
    admin: admin.store,
    blocking: createBlockingStore(),
    chat: chat.store,
    connection,
    console: createConsoleStore(),
    events: createEventsStore(),
    ignore,
    room: room.store,
    roster: createRosterStore(),
    saved,
    search,
    captureAccountScope: scope.capture,
    captureAdminRequest: admin.captureRequest,
    chatReadTracker: chat.runtime.readTracker,
    roomReadTracker: room.readTracker,
    chatReadStateGeneration: chat.runtime.readStateGeneration,
    roomReadStateGeneration: room.readStateGeneration,
  }
  return {
    stores,
    refreshScope() {
      search.refreshScope()
      connection.getState().loadWebPushPreference()
    },
    dispose() {
      admin.dispose()
      search.dispose()
      chat.runtime.dispose()
      room.dispose()
      connection.getState().reset()
    },
  }
}
