// @scope.file sequoia_wasm.js_bridge
// @hash sha256:3413a7d7b6f176a4
// @ref default sequoia_wasm.kdf_worker sha256:f9ebf3d5e30062fe
// Lazy-initialized TypeScript wrapper around the compiled Sequoia-PGP WebAssembly module, transparently supporting Vite browser asset loading, off-main-thread Web Worker KDF execution with automatic fallback, and Node.js/Vitest filesystem loading.

import type { SequoiaWorkerOp, SequoiaWorkerRequest, SequoiaWorkerResponse } from './worker'

export type SequoiaKeyProfile =
  | 'v4-cv25519'
  | 'v6-cv25519'
  | 'v6-pqc'
  | 'v6-pqc-high'

export interface WasmKeyBundle {
  fingerprint: string
  publicArmored: string
  secretArmored: string
  createdAt: string
  version: number
  primaryAlgorithm: string
  encryptionAlgorithms: string[]
  isPostQuantum: boolean
  hasEncryptionSubkey: boolean
}

export interface WasmCertValidation {
  fingerprint: string
  createdAt: string
  encryptionSubkeyCount: number
  hasEncryptionSubkey: boolean
  userIds: string[]
  subkeyFingerprints: string[]
  version: number
  primaryAlgorithm: string
  encryptionAlgorithms: string[]
  isPostQuantum: boolean
  hasExpiration: boolean
}

export interface WasmDecryptOutput {
  plaintext: string
  signatureVerified: boolean
  signerFingerprint: string | null
  signaturePresent: boolean
  signatureStatus: 'verified' | 'missing-key' | 'bad' | 'outer-signature' | 'none'
  signatureNotYetValid?: boolean
  decryptedByFingerprint?: string
  decryptedWithPqc: boolean
}

interface RawSequoiaWasm {
  default: (moduleOrPath?: unknown) => Promise<unknown>
  generate_key: (userId: string, profile: string) => string
  encrypt_and_sign: (ownSecretArmored: string, recipientPublicsJson: string, plaintext: string) => string
  encrypt_and_sign_at: (ownSecretArmored: string, recipientPublicsJson: string, plaintext: string, signTimeMs: number) => string
  encrypt_unsigned: (recipientPublicsJson: string, plaintext: string) => string
  decrypt_and_verify: (secretArmoredsJson: string, ciphertext: string, senderPublicsJson: string, clockSkewMs: number) => string
  validate_cert: (publicArmored: string) => string
  inspect_key_fingerprint: (armored: string) => string
  lock_secret_key: (secretArmored: string, passphrase: string) => string
  unlock_secret_key: (lockedArmored: string, passphrase: string) => string
  ensure_account_user_id_and_clear_expiry: (secretArmored: string, expectedUserId: string) => string
  rotate_encryption_subkey: (secretArmored: string) => string
  backup_encrypt: (secretArmoredsJson: string, passphrase: string, useAead: boolean) => string
  backup_decrypt_all: (armored: string, passphrase: string) => string
}

let cachedModule: Promise<RawSequoiaWasm> | null = null

const isNodeRuntime =
  typeof process !== 'undefined' && typeof process.versions?.node === 'string'

interface PendingWorkerCall {
  resolve: (value: string) => void
  reject: (reason: unknown) => void
}

class WorkerUnavailableError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'WorkerUnavailableError'
  }
}

let kdfWorker: Worker | null = null
let kdfWorkerFailed = false
let nextWorkerCallId = 1
const pendingWorkerCalls = new Map<number, PendingWorkerCall>()

function failAllWorkerCalls(reason: Error): void {
  kdfWorkerFailed = true
  if (kdfWorker) {
    try {
      kdfWorker.terminate()
    } catch {
      // Ignore termination errors.
    }
    kdfWorker = null
  }
  for (const [, pending] of pendingWorkerCalls) {
    pending.reject(reason)
  }
  pendingWorkerCalls.clear()
}

function getKdfWorker(): Worker | null {
  if (isNodeRuntime || kdfWorkerFailed) return null
  if (typeof Worker !== 'function') return null
  if (kdfWorker) return kdfWorker
  try {
    const worker = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' })
    worker.onmessage = (event: MessageEvent<SequoiaWorkerResponse>) => {
      const msg = event.data
      const pending = pendingWorkerCalls.get(msg.id)
      if (!pending) return
      pendingWorkerCalls.delete(msg.id)
      if (msg.ok) {
        pending.resolve(msg.result)
      } else {
        pending.reject(new Error(msg.error))
      }
    }
    worker.onerror = (event) => {
      failAllWorkerCalls(
        new WorkerUnavailableError(event.message || 'Sequoia WASM KDF worker failed'),
      )
    }
    worker.onmessageerror = () => {
      failAllWorkerCalls(new WorkerUnavailableError('Sequoia WASM KDF worker message error'))
    }
    kdfWorker = worker
    return worker
  } catch {
    kdfWorkerFailed = true
    return null
  }
}

async function runInWorkerOrFallback(
  op: SequoiaWorkerOp,
  args: unknown[],
  fallback: (mod: RawSequoiaWasm) => string,
): Promise<string> {
  const worker = getKdfWorker()
  if (worker) {
    try {
      return await new Promise<string>((resolve, reject) => {
        const id = nextWorkerCallId++
        pendingWorkerCalls.set(id, { resolve, reject })
        const request: SequoiaWorkerRequest = { id, op, args }
        try {
          worker.postMessage(request)
        } catch (err) {
          pendingWorkerCalls.delete(id)
          reject(new WorkerUnavailableError(err instanceof Error ? err.message : String(err)))
        }
      })
    } catch (err) {
      if (!(err instanceof WorkerUnavailableError)) {
        throw err
      }
      // Worker init/crash failed — transparently fall back to main-thread WASM.
    }
  }
  const mod = await loadWasm()
  return fallback(mod)
}

async function loadWasm(): Promise<RawSequoiaWasm> {
  if (cachedModule) return cachedModule
  cachedModule = (async () => {
    // Static-analyzable dynamic import so Vite emits a lazy JS chunk + .wasm asset.
    // eslint-disable-next-line @typescript-eslint/ban-ts-comment
    // @ts-ignore generated at build time by `npm run build:wasm`
    const mod = (await import('../dist/wasm/sequoia_wasm.js')) as unknown as RawSequoiaWasm

    if (isNodeRuntime) {
      const wasmUrl = new URL('../dist/wasm/sequoia_wasm_bg.wasm', import.meta.url)
      const fsModuleName = 'node:fs/promises'
      const { readFile } = (await import(/* @vite-ignore */ fsModuleName)) as typeof import('node:fs/promises')
      const bytes =
        wasmUrl.protocol === 'file:'
          ? await readFile(wasmUrl)
          : await readFile(decodeURIComponent(wasmUrl.pathname.replace(/^\/@fs/, '')))
      await mod.default({ module_or_path: bytes })
    } else {
      // Browser / Vite: `sequoia_wasm.js` resolves `new URL('sequoia_wasm_bg.wasm', import.meta.url)`.
      await mod.default()
    }
    return mod
  })().catch((err) => {
    cachedModule = null
    throw err
  })
  return cachedModule
}

export async function generateKey(userId: string, profile: SequoiaKeyProfile): Promise<WasmKeyBundle> {
  const json = await runInWorkerOrFallback(
    'generate_key',
    [userId, profile],
    (mod) => mod.generate_key(userId, profile),
  )
  return JSON.parse(json) as WasmKeyBundle
}

export async function encryptAndSign(
  ownSecretArmored: string,
  recipientPublics: string[],
  plaintext: string,
): Promise<string> {
  const mod = await loadWasm()
  return mod.encrypt_and_sign(ownSecretArmored, JSON.stringify(recipientPublics), plaintext)
}

export async function encryptAndSignAt(
  ownSecretArmored: string,
  recipientPublics: string[],
  plaintext: string,
  signTimeMs: number,
): Promise<string> {
  const mod = await loadWasm()
  return mod.encrypt_and_sign_at(
    ownSecretArmored,
    JSON.stringify(recipientPublics),
    plaintext,
    signTimeMs,
  )
}

export async function encryptUnsigned(
  recipientPublics: string[],
  plaintext: string,
): Promise<string> {
  const mod = await loadWasm()
  return mod.encrypt_unsigned(JSON.stringify(recipientPublics), plaintext)
}

export async function decryptAndVerify(
  secretArmoreds: string[],
  ciphertext: string,
  senderPublics: string[],
  clockSkewMs = 3_600_000,
): Promise<WasmDecryptOutput> {
  const mod = await loadWasm()
  return JSON.parse(
    mod.decrypt_and_verify(
      JSON.stringify(secretArmoreds),
      ciphertext,
      JSON.stringify(senderPublics),
      clockSkewMs,
    ),
  ) as WasmDecryptOutput
}

export async function validateCert(publicArmored: string): Promise<WasmCertValidation> {
  const mod = await loadWasm()
  return JSON.parse(mod.validate_cert(publicArmored)) as WasmCertValidation
}

export async function inspectKeyFingerprint(armored: string): Promise<string> {
  const mod = await loadWasm()
  return mod.inspect_key_fingerprint(armored)
}

export async function lockSecretKey(secretArmored: string, passphrase: string): Promise<string> {
  return runInWorkerOrFallback(
    'lock_secret_key',
    [secretArmored, passphrase],
    (mod) => mod.lock_secret_key(secretArmored, passphrase),
  )
}

export async function unlockSecretKey(lockedArmored: string, passphrase: string): Promise<WasmKeyBundle> {
  const json = await runInWorkerOrFallback(
    'unlock_secret_key',
    [lockedArmored, passphrase],
    (mod) => mod.unlock_secret_key(lockedArmored, passphrase),
  )
  return JSON.parse(json) as WasmKeyBundle
}

export async function ensureAccountUserIdAndClearExpiry(
  secretArmored: string,
  expectedUserId: string,
): Promise<WasmKeyBundle> {
  const mod = await loadWasm()
  return JSON.parse(
    mod.ensure_account_user_id_and_clear_expiry(secretArmored, expectedUserId),
  ) as WasmKeyBundle
}

export async function rotateEncryptionSubkey(secretArmored: string): Promise<WasmKeyBundle> {
  const json = await runInWorkerOrFallback(
    'rotate_encryption_subkey',
    [secretArmored],
    (mod) => mod.rotate_encryption_subkey(secretArmored),
  )
  return JSON.parse(json) as WasmKeyBundle
}

export async function backupEncrypt(
  secretArmoreds: string[],
  passphrase: string,
  useAead: boolean,
): Promise<string> {
  const payload = JSON.stringify(secretArmoreds)
  return runInWorkerOrFallback(
    'backup_encrypt',
    [payload, passphrase, useAead],
    (mod) => mod.backup_encrypt(payload, passphrase, useAead),
  )
}

export async function backupDecryptAll(
  armored: string,
  passphrase: string,
): Promise<WasmKeyBundle[]> {
  const json = await runInWorkerOrFallback(
    'backup_decrypt_all',
    [armored, passphrase],
    (mod) => mod.backup_decrypt_all(armored, passphrase),
  )
  return JSON.parse(json) as WasmKeyBundle[]
}
