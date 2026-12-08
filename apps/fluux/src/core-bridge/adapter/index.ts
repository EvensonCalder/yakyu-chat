// @scope.file fluux.core_bridge.adapter.index
// @hash sha256:1087cb356cc55e7d
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.adapter.project_to_sdk_stores sha256:82e36f875cbc163e
// @ref default fluux.core_bridge.adapter.e2ee sha256:3fa5d14d705c2b25
// @ref default fluux.core_bridge.adapter.client sha256:2fc3cc517967cb30
// Barrel re-exporting the 2-layer strangler-fig `CoreBridge` adapter (`projectSnapshotToSdkStores`, `applyEventToSdkStores`, `CoreBridgeE2EEAdapter`, `CoreBridgeClientAdapter`, and `isCoreBridgeClientAdapter`).

export {
  applyEventToSdkStores,
  mapAttachmentRecord,
  mapChatMessageRecord,
  mapCoreConnectionStatus,
  mapMessageSecurity,
  mapMucOccupant,
  mapReactionRecords,
  mapRoomMessageRecord,
  mapRoomMessageRecordWithOwnNick,
  mapRosterEntry,
  mapSavedMessageItem,
  projectSnapshotToSdkStores,
  type SDKStores,
} from './projectToSdkStores'

export {
  CoreBridgeE2EEAdapter,
  type CoreBridgeE2EEAdapterOptions,
  type CoreBridgeOpenPgpPlugin,
  type E2EESendPolicy,
} from './CoreBridgeE2EEAdapter'

export {
  CoreBridgeClientAdapter,
  buildAccountConfig,
  isCoreBridgeClientAdapter,
  parseServerAddress,
  parseTzoMinutes,
  type CoreBridgeClientAdapterOptions,
  type ParsedServerAddress,
  type WebSocketDiscoveryFn,
} from './CoreBridgeClientAdapter'
