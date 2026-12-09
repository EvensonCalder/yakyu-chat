// @scope.file fluux.core_bridge.adapter.index
// @hash sha256:eaa8ebbd7098b8da
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.adapter.project_to_sdk_stores sha256:bed62e11cc7b8855
// @ref default fluux.core_bridge.adapter.e2ee sha256:651c372e9ee9b3d4
// @ref default fluux.core_bridge.adapter.client sha256:85ebab1e0c85343d
// Barrel re-exporting the 2-layer strangler-fig `CoreBridge` adapter (`projectSnapshotToSdkStores`, `applyEventToSdkStores`, `CoreBridgeE2EEAdapter`, `CoreBridgeClientAdapter`, and `isCoreBridgeClientAdapter`).

export {
  applyEventToSdkStores,
  classifyCoreConnectionError,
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
