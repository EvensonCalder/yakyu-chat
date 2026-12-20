// @scope.file sdk.stores.sdk_stores
// @hash sha256:d9849331b45ba3b6
// Aggregates the default singleton SDK store bundle (defaultStores / SDKStores) and exposes createSDKStores to instantiate isolated per-account store graphs bound to a StorageScope and client with coordinated scope refresh and disposal.

import { adminStore, captureAdminStoreRequest, createAdminStore } from './adminStore'
import { blockingStore, createBlockingStore } from './blockingStore'
import { chatReadStateGeneration, chatReadTracker, chatStore, createChatStore } from './chatStore'
import { connectionStore, createConnectionStore } from './connectionStore'
import { consoleStore, createConsoleStore } from './consoleStore'
import { eventsStore, createEventsStore } from './eventsStore'
import { ignoreStore, createIgnoreStore } from './ignoreStore'
import { pinnedStore, createPinnedStore } from './pinnedStore'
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
  pinned: pinnedStore,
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
// @hash sha256:fd4bb5097c447da9
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @ref sdk.accounts.storage_scope sha256:357f042466b757da : The client's scope supplies the account and generation.
// @ref.ignore sdk.connection.sm_session : getState here reads a Zustand store, not the SM session.
// @ref.ignore sdk.core.modules.room_read_consent_controller : roomStore.dispose() lifecycle teardown, unrelated to consent controller
// @ref default sdk.stores.admin_store sha256:a9f351adaafd0428
// @ref default sdk.stores.blocking_store sha256:92f31d244549c60d
// @ref default sdk.stores.chat_store sha256:a03a35ed56162615
// @ref default sdk.stores.connection_store sha256:178d72392c9f5316
// @ref default sdk.stores.console_store sha256:3af7819013fe72f7
// @ref default sdk.stores.events_store sha256:bdf807895dc148bf
// @ref default sdk.stores.ignore_store sha256:8f4c4896b2649d74
// @ref default sdk.stores.pinned_store sha256:7d10fe7885571bb7
// @ref default sdk.stores.room_store sha256:441e3f8e99a9330a
// @ref default sdk.stores.roster_store sha256:58ec42640e3236c0
// @ref default sdk.stores.saved_store sha256:5c3e77ca4891c35d
// @ref default sdk.stores.search_store sha256:60261ba2ee299414
// @ref default sdk.utils.storage_scope sha256:c427c4508b0b188c
// Instantiate independent stores using the client's storage owner.
export function createSDKStores(scope: StorageScope, client: SearchStoreOptions['client']) {
  const connection = createConnectionStore(() => {
    const jid = scope.getJid()
    return jid ? buildScopedStorageKey('fluux-webpush-enabled', jid) : undefined
  })
  const admin = createAdminStore(connection)
  const ignore = createIgnoreStore(scope.getJid)
  const pinned = createPinnedStore(scope.getJid)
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
    pinned,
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
