// @scope.file fluux.core_bridge.runtime_singleton
// @hash sha256:43b6aaa0a661c65e
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.types sha256:6edcd29376e9017b
// @ref default fluux.core_bridge.tauri_bridge sha256:90ebbefaac5408a7
// @ref default fluux.core_bridge.wasm_worker_bridge sha256:be56b81cc52190a4
// Process-wide `CoreBridge` singleton and runtime engine selector defaulting to Rust `yakyu-core` on Tauri desktop/mobile and Web/PWA browsers with clean fallback when explicitly disabled (`yakyu:core-engine=legacy`), running in Vitest jsdom, or when `yakyu-core-wasm` is not built.

import { TauriCoreBridge } from './tauriBridge'
import { WasmWorkerCoreBridge } from './wasmWorkerBridge'
import { CoreBridgeError, type CoreBridge, type UiSnapshot } from './types'

export const CORE_ENGINE_STORAGE_KEY = 'yakyu:core-engine'

let singletonBridge: CoreBridge | null = null
let initPromise: Promise<UiSnapshot | null> | null = null
let cachedSnapshot: UiSnapshot | null = null
let wasmUnavailable = false
let testingOverride: boolean | null = null

function isTauriWebview(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window
}

function isVitestEnv(): boolean {
  try {
    if (import.meta.env?.MODE === 'test') return true
  } catch {
    // ignore
  }
  return Boolean(
    typeof globalThis !== 'undefined' &&
      (globalThis as { __vitest_worker__?: unknown }).__vitest_worker__,
  )
}

function readEngineOverride(): 'rust' | 'legacy' | null {
  try {
    if (typeof localStorage === 'undefined') return null
    const raw = localStorage.getItem(CORE_ENGINE_STORAGE_KEY)?.trim().toLowerCase()
    if (raw === 'legacy' || raw === 'rust') return raw
  } catch {
    // Storage may be unavailable in restricted contexts.
  }
  return null
}

/**
 * Whether the application should route live XMPP/OpenPGP execution through Rust `yakyu-core`
 * via `CoreBridge`:
 * - `false` if `localStorage.getItem('yakyu:core-engine') === 'legacy'`
 * - `true` if `localStorage.getItem('yakyu:core-engine') === 'rust'`
 * - `false` by default in Vitest jsdom so legacy unit tests stay isolated unless opted in
 * - `true` on Tauri Desktop/Mobile (`__TAURI_INTERNALS__`)
 * - `true` on Web/PWA when Web Workers are supported and `yakyu-core-wasm` has not failed to load
 */
export function isRustCoreEnabled(): boolean {
  if (testingOverride !== null) return testingOverride

  const override = readEngineOverride()
  if (override === 'legacy') return false
  if (override === 'rust') return true

  if (isVitestEnv()) return false
  if (isTauriWebview()) return true
  if (wasmUnavailable) return false
  return typeof Worker !== 'undefined'
}

/** Return (or lazily create) the process-wide `CoreBridge` singleton. */
export function getCoreBridge(): CoreBridge {
  if (!singletonBridge) {
    singletonBridge = isTauriWebview() ? new TauriCoreBridge() : new WasmWorkerCoreBridge()
  }
  return singletonBridge
}

/** Return the already-instantiated `CoreBridge` singleton without lazily creating one. */
export function getActiveCoreBridge(): CoreBridge | null {
  return singletonBridge
}

/** Most recent `UiSnapshot` hydrated by `initCoreBridge()` (null before init). */
export function getLastCoreSnapshot(): UiSnapshot | null {
  return cachedSnapshot
}

/**
 * Initialize the shared `CoreBridge` singleton idempotently and return the initial `UiSnapshot`
 * (allowing instant Tauri WebView rehydration after 30s idle destruction).
 * Returns `null` if Rust Core is disabled or if `yakyu-core-wasm` is not built in local dev.
 */
export async function initCoreBridge(): Promise<UiSnapshot | null> {
  if (!isRustCoreEnabled()) return null
  if (initPromise) return initPromise

  initPromise = (async () => {
    const bridge = getCoreBridge()
    try {
      await bridge.init()
      if (bridge instanceof TauriCoreBridge && bridge.lastSnapshot) {
        cachedSnapshot = bridge.lastSnapshot
        return cachedSnapshot
      }
      const snapshot = await bridge.getSnapshot()
      cachedSnapshot = snapshot
      return snapshot
    } catch (err) {
      if (err instanceof CoreBridgeError && err.code === 'wasm_not_built') {
        wasmUnavailable = true
        try {
          bridge.dispose()
        } catch {
          // ignore teardown errors
        }
        if (singletonBridge === bridge) {
          singletonBridge = null
        }
        console.warn('[CoreBridge] yakyu-core-wasm bundle unavailable; falling back to legacy engine')
        return null
      }
      console.warn('[CoreBridge] Failed to initialize CoreBridge:', err)
      return null
    }
  })()

  try {
    return await initPromise
  } finally {
    initPromise = null
  }
}

/** Inject a custom or mock `CoreBridge` singleton (for tests and previews). */
export function setCoreBridgeSingleton(bridge: CoreBridge | null): void {
  singletonBridge = bridge
  initPromise = null
  cachedSnapshot = null
}

/** Explicitly override `isRustCoreEnabled()` in unit tests (`null` restores auto-detection). */
export function setRustCoreEnabledForTesting(enabled: boolean | null): void {
  testingOverride = enabled
}

/** Dispose and reset the process-wide singleton state. */
export function resetCoreBridgeSingleton(): void {
  if (singletonBridge) {
    try {
      singletonBridge.dispose()
    } catch {
      // ignore teardown errors
    }
    singletonBridge = null
  }
  initPromise = null
  cachedSnapshot = null
  wasmUnavailable = false
  testingOverride = null
}
