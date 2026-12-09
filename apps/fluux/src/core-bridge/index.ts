// @scope.file fluux.core_bridge.index
// @hash sha256:1439f9524931c2cd
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.types sha256:e17110b358732e8e
// @ref default fluux.core_bridge.tauri_bridge sha256:90ebbefaac5408a7
// @ref default fluux.core_bridge.wasm_worker_bridge sha256:be56b81cc52190a4
// @ref default fluux.core_bridge.hydrate sha256:759edad038e40bea
// @ref default fluux.core_bridge.runtime_singleton sha256:43b6aaa0a661c65e
// @ref default fluux.core_bridge.adapter.index sha256:eaa8ebbd7098b8da
// Unified `CoreBridge` entrypoint auto-detecting Tauri (`window.__TAURI_INTERNALS__`) vs Browser Web Worker (`WasmWorkerCoreBridge`) and re-exporting all bridge types, transports, state hydration helpers, runtime singleton, and strangler-fig SDK adapters.

import { TauriCoreBridge, type TauriCoreBridgeOptions } from './tauriBridge'
import { WasmWorkerCoreBridge, type WasmWorkerBridgeOptions } from './wasmWorkerBridge'
import type { CoreBridge } from './types'

export * from './types'
export {
  TAURI_CORE_EVENT_NAME,
  TauriCoreBridge,
  type TauriCoreBridgeOptions,
  type TauriInvokeFn,
  type TauriListenFn,
} from './tauriBridge'
export {
  WasmWorkerCoreBridge,
  type WasmWorkerBridgeOptions,
  type WorkerLike,
} from './wasmWorkerBridge'
export {
  OUTER_SIGNATURE_NOTE,
  applyCoreEvent,
  createCoreBridgeStore,
  createEmptyCoreViewState,
  hasOuterSignatureWarning,
  hydrateSnapshot,
  isPostQuantumMessage,
  type CoreBridgeErrorNotice,
  type CoreBridgeStoreState,
  type CoreBridgeViewState,
  type HydrateSnapshotOptions,
  type NormalizedAccountState,
  type PeerPresenceState,
} from './hydrate'
export {
  CORE_ENGINE_STORAGE_KEY,
  getActiveCoreBridge,
  getCoreBridge,
  getLastCoreSnapshot,
  initCoreBridge,
  isRustCoreEnabled,
  resetCoreBridgeSingleton,
  setCoreBridgeSingleton,
  setRustCoreEnabledForTesting,
} from './runtimeSingleton'
export {
  CoreBridgeClientAdapter,
  CoreBridgeE2EEAdapter,
  applyEventToSdkStores,
  buildAccountConfig,
  classifyCoreConnectionError,
  isCoreBridgeClientAdapter,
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
  parseServerAddress,
  parseTzoMinutes,
  projectSnapshotToSdkStores,
  type CoreBridgeClientAdapterOptions,
  type CoreBridgeE2EEAdapterOptions,
  type CoreBridgeOpenPgpPlugin,
  type E2EESendPolicy,
  type ParsedServerAddress,
  type SDKStores,
  type WebSocketDiscoveryFn,
} from './adapter'

export interface CreateCoreBridgeOptions {
  /** Override runtime auto-detection (useful in tests or forced Web/PWA preview). */
  forceKind?: 'tauri' | 'wasm-worker'
  tauri?: TauriCoreBridgeOptions
  wasm?: WasmWorkerBridgeOptions
}

/** Detect whether the current JS environment is running inside a Tauri WebView. */
export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window
}

/**
 * Instantiate the unified `CoreBridge` for the active platform:
 * - Tauri Desktop/Mobile -> `TauriCoreBridge`
 * - Web/PWA Browser -> `WasmWorkerCoreBridge`
 */
export function createCoreBridge(options: CreateCoreBridgeOptions = {}): CoreBridge {
  const kind = options.forceKind ?? (isTauriRuntime() ? 'tauri' : 'wasm-worker')
  if (kind === 'tauri') {
    return new TauriCoreBridge(options.tauri)
  }
  return new WasmWorkerCoreBridge(options.wasm)
}
