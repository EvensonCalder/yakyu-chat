// @scope.file fluux.core_bridge.wasm_worker_bridge
// @hash sha256:196b8036b0c7404e
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.types sha256:a992fe7517f10ba2
// @ref default fluux.core_bridge.worker sha256:527fbf839388a74c
// Web/PWA `CoreBridge` implementation backed by a dedicated `yakyu-core-wasm` Web Worker over correlated `postMessage` RPC with per-request timeouts, `CoreEvent` fan-out, and read-only legacy IndexedDB key-slot probing for Passkey/passphrase migration. Intentionally omits plaintext history export.

import {
  CoreBridgeError,
  type AccountConfig,
  type AddAccountWasmResult,
  type CoreBridge,
  type CoreCommand,
  type CoreEvent,
  type UiSnapshot,
  type WasmBridgeVersion,
  type WorkerMessageToMain,
  type WorkerRpcRequest,
} from './types'

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000
const UPLOAD_FILE_REQUEST_TIMEOUT_MS = 120_000
const DISPOSE_GRACE_TIMEOUT_MS = 250

/** Minimal Worker surface needed by `WasmWorkerCoreBridge`, enabling deterministic mock tests. */
export interface WorkerLike {
  postMessage(message: unknown, transfer?: Transferable[]): void
  terminate(): void
  addEventListener(type: string, listener: (event: unknown) => void): void
  removeEventListener(type: string, listener: (event: unknown) => void): void
}

export interface WasmWorkerBridgeOptions {
  /** Optional factory to instantiate the underlying Worker (defaults to `./worker.ts`). */
  workerFactory?: () => WorkerLike
  /** Optional explicit URL/specifier for the compiled `yakyu-core-wasm` JS glue module. */
  wasmModuleUrl?: string
  /** Per-RPC timeout in milliseconds (default: 30000). */
  requestTimeoutMs?: number
  /** Whether `addAccount` uses per-account IndexedDB persistence on WASM (default: `true`). */
  useIndexedDb?: boolean
}

interface PendingRpc {
  resolve: (value: unknown) => void
  reject: (reason: CoreBridgeError) => void
  timer: ReturnType<typeof setTimeout>
}

function defaultWorkerFactory(): WorkerLike {
  return new Worker(new URL('./worker.ts', import.meta.url), {
    type: 'module',
  }) as unknown as WorkerLike
}

function assertAllowedWasmCommand(command: CoreCommand): void {
  const commandType = (command as { type?: unknown }).type
  if (typeof commandType !== 'string' || commandType.length === 0) {
    throw new CoreBridgeError('invalid_argument', 'CoreCommand is missing a valid type')
  }
  if (commandType.toLowerCase().includes('exporthistory')) {
    throw new CoreBridgeError(
      'unsupported_command',
      'Plaintext chat history export is strictly CLI-only and unavailable in Web/PWA',
    )
  }
}

export class WasmWorkerCoreBridge implements CoreBridge {
  readonly kind = 'wasm-worker' as const

  private readonly workerFactory: () => WorkerLike
  private readonly wasmModuleUrl?: string
  private readonly requestTimeoutMs: number
  private readonly defaultUseIndexedDb: boolean

  private worker: WorkerLike | null = null
  private readonly pending = new Map<string, PendingRpc>()
  private readonly listeners = new Set<(event: CoreEvent) => void>()
  private nextRequestId = 1
  private initialized = false
  private hasInitializedOnce = false
  private pendingRestartEmit = false
  private disposed = false
  private initPromise: Promise<void> | null = null
  private versionInfo: WasmBridgeVersion | null = null

  private readonly boundOnMessage = (rawEvent: unknown): void => {
    const data = (rawEvent as { data?: WorkerMessageToMain } | null)?.data
    if (!data || typeof data !== 'object') return

    if (data.kind === 'event') {
      try {
        const parsed =
          'event' in data ? data.event : (JSON.parse(data.eventJson) as CoreEvent)
        this.emit(parsed)
      } catch (err) {
        this.emit({
          type: 'error',
          code: 'parse_error',
          message: `Failed to parse CoreEvent from WASM worker: ${String(err)}`,
        })
      }
      return
    }

    if (data.kind === 'response') {
      const entry = this.pending.get(data.id)
      if (!entry) return
      this.pending.delete(data.id)
      clearTimeout(entry.timer)
      if (data.ok) {
        const rawJson = (data as { resultJson?: unknown }).resultJson
        if (typeof rawJson === 'string') {
          try {
            entry.resolve(rawJson.length === 0 ? undefined : JSON.parse(rawJson))
          } catch (err) {
            entry.reject(
              new CoreBridgeError(
                'parse_error',
                `Failed to parse response JSON from WASM worker: ${String(err)}`,
                err,
              ),
            )
          }
        } else {
          entry.resolve(data.result)
        }
      } else {
        entry.reject(new CoreBridgeError(data.code, data.message))
      }
    }
  }

  private readonly boundOnError = (rawEvent: unknown): void => {
    const message =
      (rawEvent as { message?: string } | null)?.message || 'WASM Core Worker encountered an error'
    const error = new CoreBridgeError('worker_crashed', message, rawEvent)
    const wasInitialized = this.initialized
    const hadInitializedOnce = this.hasInitializedOnce
    this.initialized = false
    this.versionInfo = null
    this.terminateWorkerImmediate()
    this.rejectAllPending(error)
    this.emit({ type: 'error', code: error.code, message: error.message })
    if (hadInitializedOnce && !this.disposed) {
      this.pendingRestartEmit = true
      if (wasInitialized) {
        void this.init().catch(() => {})
      }
    }
  }

  constructor(options: WasmWorkerBridgeOptions = {}) {
    this.workerFactory = options.workerFactory ?? defaultWorkerFactory
    this.wasmModuleUrl = options.wasmModuleUrl
    this.requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS
    this.defaultUseIndexedDb = options.useIndexedDb ?? true
  }

  /** Build version and capabilities reported by `YakyuCoreWasm.version()` after `init()`. */
  get version(): WasmBridgeVersion | null {
    return this.versionInfo
  }

  async init(): Promise<void> {
    if (this.disposed) {
      throw new CoreBridgeError('disposed', 'WasmWorkerCoreBridge has been disposed')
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
    const isRespawn = this.pendingRestartEmit
    if (!this.worker) {
      const worker = this.workerFactory()
      worker.addEventListener('message', this.boundOnMessage)
      worker.addEventListener('error', this.boundOnError)
      worker.addEventListener('messageerror', this.boundOnError)
      this.worker = worker
    }

    try {
      const version = await this.sendRequest<WasmBridgeVersion>({
        kind: 'request',
        id: this.allocateId(),
        op: 'init',
        wasmModuleUrl: this.wasmModuleUrl,
      })

      if (this.disposed) {
        throw new CoreBridgeError('disposed', 'WasmWorkerCoreBridge was disposed during init')
      }

      this.versionInfo = version ?? null
      this.initialized = true
      this.hasInitializedOnce = true
      if (isRespawn) {
        this.pendingRestartEmit = false
        this.emit({ type: 'workerRestarted' })
      }
    } catch (err) {
      this.initialized = false
      this.versionInfo = null
      this.terminateWorkerImmediate()
      throw err
    }
  }

  /**
   * Register an account in the WASM worker backed by IndexedDB (or in-memory store),
   * probing legacy private-key/Passkey slots read-only for seamless migration.
   */
  addAccount(
    config: AccountConfig,
    useIndexedDb: boolean = this.defaultUseIndexedDb,
  ): Promise<AddAccountWasmResult> {
    return this.withReadyWorker(() =>
      this.sendRequest<AddAccountWasmResult>({
        kind: 'request',
        id: this.allocateId(),
        op: 'addAccount',
        config,
        useIndexedDb,
      }),
    )
  }

  /** Connect a registered account over RFC 7395 WebSocket inside the WASM worker. */
  connectAccount<T = unknown>(accountJid: string): Promise<T> {
    return this.withReadyWorker(() =>
      this.sendRequest<T>({
        kind: 'request',
        id: this.allocateId(),
        op: 'connectAccount',
        accountJid,
      }),
    )
  }

  dispatch<T = unknown>(command: CoreCommand): Promise<T> {
    return this.withReadyWorker(() => {
      assertAllowedWasmCommand(command)

      if (command.type === 'addAccount') {
        return this.addAccount(command.config, this.defaultUseIndexedDb) as Promise<T>
      }
      if (command.type === 'connect') {
        return this.connectAccount<T>(command.account_jid)
      }

      const timeoutMs =
        command.type === 'uploadFile'
          ? Math.max(this.requestTimeoutMs, UPLOAD_FILE_REQUEST_TIMEOUT_MS)
          : this.requestTimeoutMs

      return this.sendRequest<T>(
        {
          kind: 'request',
          id: this.allocateId(),
          op: 'dispatch',
          command,
        },
        timeoutMs,
      )
    })
  }

  getSnapshot(accountJid?: string): Promise<UiSnapshot> {
    return this.withReadyWorker(() =>
      this.sendRequest<UiSnapshot>({
        kind: 'request',
        id: this.allocateId(),
        op: 'snapshot',
        accountJid,
      }),
    )
  }

  /**
   * Read-only probe for a legacy IndexedDB private-key or Passkey slot (`fluux-e2ee-*`)
   * so existing Web/PWA accounts migrate seamlessly without losing local key material.
   */
  readLegacyKeySlot(
    dbName: string,
    storeName: string,
    key: string,
  ): Promise<Uint8Array | null> {
    return this.withReadyWorker(async () => {
      const result = await this.sendRequest<Uint8Array | ArrayBuffer | null>({
        kind: 'request',
        id: this.allocateId(),
        op: 'readLegacyKeySlot',
        dbName,
        storeName,
        key,
      })
      if (result === null || result === undefined) {
        return null
      }
      if (result instanceof Uint8Array) {
        return result
      }
      if (result instanceof ArrayBuffer) {
        return new Uint8Array(result)
      }
      return null
    })
  }

  /**
   * Verify via WASM Sequoia that an armored TSK exclusively belongs to `expectedUid`
   * (supports RFC 9980 v6 PQC keys). Returns `null` when the worker bundle doesn't
   * expose `verify_exclusive_tsk_uid` so callers can fall back cleanly.
   */
  verifyExclusiveTskUid(armored: string, expectedUid: string): Promise<boolean | null> {
    return this.withReadyWorker(async () => {
      const result = await this.sendRequest<{ supported?: boolean; valid?: boolean } | boolean | null>({
        kind: 'request',
        id: this.allocateId(),
        op: 'verifyExclusiveTskUid',
        armored,
        expectedUid,
      })
      if (typeof result === 'boolean') {
        return result
      }
      if (result && typeof result === 'object' && result.supported === true) {
        return Boolean(result.valid)
      }
      return null
    })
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
    this.pendingRestartEmit = false

    const error = new CoreBridgeError('disposed', 'WasmWorkerCoreBridge was disposed')
    this.rejectAllPending(error)

    const worker = this.worker
    this.worker = null
    this.listeners.clear()

    if (worker) {
      let finalized = false
      let timer: ReturnType<typeof setTimeout> | null = null
      const disposeId = this.allocateId()
      const finalize = (): void => {
        if (finalized) return
        finalized = true
        if (timer !== null) {
          clearTimeout(timer)
          timer = null
        }
        try {
          worker.removeEventListener('message', onDisposeMessage)
          worker.removeEventListener('message', this.boundOnMessage)
          worker.removeEventListener('error', this.boundOnError)
          worker.removeEventListener('messageerror', this.boundOnError)
          worker.terminate()
        } catch {
          // Ignore termination failures during teardown.
        }
      }
      const onDisposeMessage = (rawEvent: unknown): void => {
        const data = (rawEvent as { data?: WorkerMessageToMain } | null)?.data
        if (data && data.kind === 'response' && data.id === disposeId) {
          finalize()
        }
      }
      try {
        worker.removeEventListener('message', this.boundOnMessage)
        worker.removeEventListener('error', this.boundOnError)
        worker.removeEventListener('messageerror', this.boundOnError)
        worker.addEventListener('message', onDisposeMessage)
        timer = setTimeout(finalize, DISPOSE_GRACE_TIMEOUT_MS)
        worker.postMessage({
          kind: 'request',
          id: disposeId,
          op: 'dispose',
        } satisfies WorkerRpcRequest)
      } catch {
        finalize()
      }
    }
  }

  private terminateWorkerImmediate(): void {
    if (!this.worker) return
    try {
      this.worker.removeEventListener('message', this.boundOnMessage)
      this.worker.removeEventListener('error', this.boundOnError)
      this.worker.removeEventListener('messageerror', this.boundOnError)
      this.worker.terminate()
    } catch {
      // Ignore termination failures on an already-crashed or dead worker.
    }
    this.worker = null
  }

  private withReadyWorker<T>(fn: () => Promise<T>): Promise<T> {
    if (this.disposed) {
      return Promise.reject(
        new CoreBridgeError('disposed', 'WasmWorkerCoreBridge has been disposed'),
      )
    }
    if (!this.worker || !this.initialized) {
      if (this.hasInitializedOnce) {
        return this.init().then(fn)
      }
      return Promise.reject(
        new CoreBridgeError(
          'not_initialized',
          'WasmWorkerCoreBridge is not initialized; call init() first',
        ),
      )
    }
    try {
      return fn()
    } catch (err) {
      return Promise.reject(err)
    }
  }

  private allocateId(): string {
    const id = `req-${this.nextRequestId}`
    this.nextRequestId += 1
    return id
  }

  private sendRequest<T>(request: WorkerRpcRequest, timeoutMs = this.requestTimeoutMs): Promise<T> {
    const worker = this.worker
    if (!worker) {
      return Promise.reject(
        new CoreBridgeError('not_initialized', 'WASM worker has not been started'),
      )
    }

    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        if (!this.pending.delete(request.id)) return
        reject(
          new CoreBridgeError(
            'timeout',
            `WASM Core Worker RPC '${request.op}' (${request.id}) timed out after ${timeoutMs}ms`,
          ),
        )
      }, timeoutMs)

      this.pending.set(request.id, {
        resolve: value => resolve(value as T),
        reject,
        timer,
      })

      try {
        worker.postMessage(request)
      } catch (err) {
        if (this.pending.delete(request.id)) {
          clearTimeout(timer)
        }
        reject(new CoreBridgeError('post_message_failed', String(err), err))
      }
    })
  }

  private rejectAllPending(error: CoreBridgeError): void {
    for (const [id, entry] of this.pending) {
      clearTimeout(entry.timer)
      this.pending.delete(id)
      entry.reject(error)
    }
  }

  private emit(event: CoreEvent): void {
    for (const listener of this.listeners) {
      try {
        listener(event)
      } catch {
        // Isolate subscriber exceptions so all other listeners still receive events.
      }
    }
  }
}
