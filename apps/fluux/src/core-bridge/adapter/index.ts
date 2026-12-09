// @scope.file fluux.core_bridge.adapter.index
// @hash sha256:1087cb356cc55e7d
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.adapter.project_to_sdk_stores sha256:785859f385d692a1
// @ref default fluux.core_bridge.adapter.e2ee sha256:651c372e9ee9b3d4
// @ref default fluux.core_bridge.adapter.client sha256:7123910d5fc57d01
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
