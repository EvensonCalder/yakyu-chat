// @scope.file fluux.core_bridge.tauri_bridge
// @hash sha256:eb414c099b201734
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.types sha256:a992fe7517f10ba2
// @ref default tauri.core_host sha256:f7651cd063d0ed03
// Tauri desktop/mobile `CoreBridge` implementation over IPC commands (`yakyu_core_dispatch`, `yakyu_core_snapshot`, `yakyu_core_webview_ready`, `yakyu_core_idle_status`) and `yakyu-core://event` streaming. Handles seamless rehydration after 30-second idle WebView destruction.

import {
  CoreBridgeError,
  parseCoreBridgeError,
  type CoreBridge,
  type CoreCommand,
  type CoreEvent,
  type TauriIdleStatus,
  type TauriWebviewReadyResponse,
  type UiSnapshot,
} from './types'

export const TAURI_CORE_EVENT_NAME = 'yakyu-core://event'

export type TauriInvokeFn = <T = unknown>(
  command: string,
  args?: Record<string, unknown>,
) => Promise<T>

export type TauriListenFn = <T = unknown>(
  event: string,
  handler: (event: { payload: T }) => void,
) => Promise<() => void>

export interface TauriCoreBridgeOptions {
  /** Optional custom `invoke` adapter (defaults to `@tauri-apps/api/core`). */
  invoke?: TauriInvokeFn
  /** Optional custom `listen` adapter (defaults to `@tauri-apps/api/event`). */
  listen?: TauriListenFn
  /** Whether `init()` immediately hydrates and broadcasts a fresh `UiSnapshot` (default: `true`). */
  hydrateOnInit?: boolean
}

function assertAllowedBridgeCommand(command: CoreCommand): void {
  const commandType = (command as { type?: unknown }).type
  if (typeof commandType !== 'string' || commandType.length === 0) {
    throw new CoreBridgeError('invalid_argument', 'CoreCommand is missing a valid type')
  }
  // Defense-in-depth: plaintext history export is strictly CLI-only.
  if (commandType.toLowerCase().includes('exporthistory')) {
    throw new CoreBridgeError(
      'unsupported_command',
      'Plaintext chat history export is only available in the native CLI',
    )
  }
}

function parseJsonResponse<T>(raw: unknown, context: string): T {
  if (typeof raw === 'string') {
    if (raw.length === 0) {
      return undefined as T
    }
    try {
      return JSON.parse(raw) as T
    } catch (err) {
      throw new CoreBridgeError('parse_error', `Invalid JSON from ${context}`, err)
    }
  }
  return raw as T
}

export class TauriCoreBridge implements CoreBridge {
  readonly kind = 'tauri' as const

  private readonly customInvoke?: TauriInvokeFn
  private readonly customListen?: TauriListenFn
  private readonly hydrateOnInit: boolean

  private invokeFn: TauriInvokeFn | null = null
  private listenFn: TauriListenFn | null = null
  private unlisten: (() => void) | null = null
  private readonly listeners = new Set<(event: CoreEvent) => void>()
  private initialized = false
  private disposed = false
  private initPromise: Promise<void> | null = null
  private lastSnapshotValue: UiSnapshot | null = null
  private lastReadyResponse: TauriWebviewReadyResponse | null = null

  constructor(options: TauriCoreBridgeOptions = {}) {
    this.customInvoke = options.invoke
    this.customListen = options.listen
    this.hydrateOnInit = options.hydrateOnInit ?? true
  }

  /** Most recent `UiSnapshot` fetched during `init()` or `getSnapshot()`. */
  get lastSnapshot(): UiSnapshot | null {
    return this.lastSnapshotValue
  }

  /** Lifecycle summary returned by the last `yakyu_core_webview_ready` handshake. */
  get lastReadyStatus(): TauriWebviewReadyResponse | null {
    return this.lastReadyResponse
  }

  async init(): Promise<void> {
    if (this.disposed) {
      throw new CoreBridgeError('disposed', 'TauriCoreBridge has been disposed')
    }
    if (this.initialized) {
      return
    }
    if (this.initPromise) {
      return this.initPromise
    }

    this.initPromise = this.performInit()
    try {
      await this.initPromise
    } finally {
      this.initPromise = null
    }
  }

  private async performInit(): Promise<void> {
    const { invoke, listen } = await this.resolveAdapters()

    if (!this.unlisten) {
      const unlisten = await listen<string | CoreEvent>(TAURI_CORE_EVENT_NAME, ({ payload }) => {
        if (this.disposed) return
        try {
          const parsed =
            typeof payload === 'string' ? (JSON.parse(payload) as CoreEvent) : payload
          this.emit(parsed)
        } catch (err) {
          this.emit({
            type: 'error',
            code: 'parse_error',
            message: `Failed to parse CoreEvent from Tauri host: ${String(err)}`,
          })
        }
      })

      if (this.disposed) {
        unlisten()
        return
      }
      this.unlisten = unlisten
    }

    // Signal Rust host that the WebView is mounted (cancels any pending 30s idle destruction
    // timer and resynchronizes OS Dock / Tray unread badge counts).
    try {
      try {
        this.lastReadyResponse = await invoke<TauriWebviewReadyResponse>('yakyu_core_webview_ready')
      } catch (err) {
        throw parseCoreBridgeError(err, 'tauri_webview_ready_failed')
      }

      if (this.hydrateOnInit && !this.disposed) {
        if (this.lastReadyResponse?.residentAccounts === 0) {
          const emptySnapshot: UiSnapshot = {
            generatedAtMs: Date.now(),
            accounts: [],
            unreadTotal: 0,
          }
          this.lastSnapshotValue = emptySnapshot
          if (!this.disposed) {
            this.emit({ type: 'snapshotReady', snapshot: emptySnapshot })
          }
        } else {
          const snapshot = await this.getSnapshot()
          if (!this.disposed) {
            this.emit({ type: 'snapshotReady', snapshot })
          }
        }
      }

      if (!this.disposed) {
        this.initialized = true
      }
    } catch (err) {
      if (this.unlisten) {
        try {
          this.unlisten()
        } catch {
          // Ignore listener cleanup errors during failed init.
        }
        this.unlisten = null
      }
      throw err
    }
  }

  async dispatch<T = unknown>(command: CoreCommand): Promise<T> {
    this.ensureNotDisposed()
    assertAllowedBridgeCommand(command)
    const { invoke } = await this.resolveAdapters()
    const commandJson = JSON.stringify(command)
    try {
      const raw = await invoke<string>('yakyu_core_dispatch', { commandJson })
      return parseJsonResponse<T>(raw, 'yakyu_core_dispatch')
    } catch (err) {
      throw parseCoreBridgeError(err, 'tauri_dispatch_failed')
    }
  }

  async getSnapshot(accountJid?: string): Promise<UiSnapshot> {
    this.ensureNotDisposed()
    const { invoke } = await this.resolveAdapters()
    try {
      const raw = await invoke<string>('yakyu_core_snapshot', {
        accountJid: accountJid ?? null,
      })
      const snapshot = parseJsonResponse<UiSnapshot>(raw, 'yakyu_core_snapshot')
      if (!accountJid) {
        this.lastSnapshotValue = snapshot
      }
      return snapshot
    } catch (err) {
      throw parseCoreBridgeError(err, 'tauri_snapshot_failed')
    }
  }

  /** Query desktop idle WebView destruction status and resident account counts from Rust host. */
  async getIdleStatus(): Promise<TauriIdleStatus> {
    this.ensureNotDisposed()
    const { invoke } = await this.resolveAdapters()
    try {
      return await invoke<TauriIdleStatus>('yakyu_core_idle_status')
    } catch (err) {
      throw parseCoreBridgeError(err, 'tauri_idle_status_failed')
    }
  }

  subscribe(listener: (event: CoreEvent) => void): () => void {
    this.listeners.add(listener)
    return () => {
      this.listeners.delete(listener)
    }
  }

  dispose(): void {
    if (this.disposed) return
    this.disposed = true
    this.initialized = false
    if (this.unlisten) {
      try {
        this.unlisten()
      } catch {
        // Ignore teardown race when WebView is closing.
      }
      this.unlisten = null
    }
    this.listeners.clear()
  }

  private emit(event: CoreEvent): void {
    if (event.type === 'snapshotReady') {
      this.lastSnapshotValue = event.snapshot
    }
    for (const listener of this.listeners) {
      try {
        listener(event)
      } catch {
        // Never allow one subscriber failure to break fan-out to other listeners.
      }
    }
  }

  private ensureNotDisposed(): void {
    if (this.disposed) {
      throw new CoreBridgeError('disposed', 'TauriCoreBridge has been disposed')
    }
  }

  private async resolveAdapters(): Promise<{ invoke: TauriInvokeFn; listen: TauriListenFn }> {
    if (this.invokeFn && this.listenFn) {
      return { invoke: this.invokeFn, listen: this.listenFn }
    }
    const [invoke, listen] = await Promise.all([
      this.customInvoke
        ? Promise.resolve(this.customInvoke)
        : import('@tauri-apps/api/core').then(m => m.invoke as TauriInvokeFn),
      this.customListen
        ? Promise.resolve(this.customListen)
        : import('@tauri-apps/api/event').then(m => m.listen as TauriListenFn),
    ])
    this.invokeFn = invoke
    this.listenFn = listen
    return { invoke, listen }
  }
}
