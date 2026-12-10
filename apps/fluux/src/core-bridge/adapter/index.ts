// @scope.file fluux.core_bridge.adapter.index
// @hash sha256:eaa8ebbd7098b8da
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.adapter.project_to_sdk_stores sha256:a448a4f981125871
// @ref default fluux.core_bridge.adapter.e2ee sha256:a02f059ac4a3c64f
// @ref default fluux.core_bridge.adapter.client sha256:915221238dcd0611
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
