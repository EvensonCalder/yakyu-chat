// @scope.file sequoia_wasm.kdf_worker
// @hash sha256:f9ebf3d5e30062fe
// Dedicated module Web Worker executing KDF-heavy Sequoia-PGP WASM operations (Argon2id 32 MiB t=3 key lock/unlock, backups, key generation, and subkey rotation) off the browser UI thread.

interface RawWorkerSequoiaWasm {
  default: (moduleOrPath?: unknown) => Promise<unknown>
  generate_key: (userId: string, profile: string) => string
  lock_secret_key: (secretArmored: string, passphrase: string) => string
  unlock_secret_key: (lockedArmored: string, passphrase: string) => string
  rotate_encryption_subkey: (secretArmored: string) => string
  backup_encrypt: (secretArmoredsJson: string, passphrase: string, useAead: boolean) => string
  backup_decrypt_all: (armored: string, passphrase: string) => string
}

export type SequoiaWorkerOp =
  | 'generate_key'
  | 'lock_secret_key'
  | 'unlock_secret_key'
  | 'rotate_encryption_subkey'
  | 'backup_encrypt'
  | 'backup_decrypt_all'

export interface SequoiaWorkerRequest {
  id: number
  op: SequoiaWorkerOp
  args: unknown[]
}

export type SequoiaWorkerResponse =
  | { id: number; ok: true; result: string }
  | { id: number; ok: false; error: string }

let cachedModule: Promise<RawWorkerSequoiaWasm> | null = null

async function loadWorkerWasm(): Promise<RawWorkerSequoiaWasm> {
  if (cachedModule) return cachedModule
  cachedModule = (async () => {
    // eslint-disable-next-line @typescript-eslint/ban-ts-comment
    // @ts-ignore generated at build time by `npm run build:wasm`
    const mod = (await import('../dist/wasm/sequoia_wasm.js')) as unknown as RawWorkerSequoiaWasm
    await mod.default()
    return mod
  })().catch((err) => {
    cachedModule = null
    throw err
  })
  return cachedModule
}

const workerScope = self as unknown as {
  onmessage: ((event: MessageEvent<SequoiaWorkerRequest>) => void) | null
  postMessage: (message: SequoiaWorkerResponse) => void
}

workerScope.onmessage = async (event: MessageEvent<SequoiaWorkerRequest>) => {
  const { id, op, args } = event.data
  try {
    const mod = await loadWorkerWasm()
    let result: string
    switch (op) {
      case 'generate_key':
        result = mod.generate_key(args[0] as string, args[1] as string)
        break
      case 'lock_secret_key':
        result = mod.lock_secret_key(args[0] as string, args[1] as string)
        break
      case 'unlock_secret_key':
        result = mod.unlock_secret_key(args[0] as string, args[1] as string)
        break
      case 'rotate_encryption_subkey':
        result = mod.rotate_encryption_subkey(args[0] as string)
        break
      case 'backup_encrypt':
        result = mod.backup_encrypt(args[0] as string, args[1] as string, args[2] as boolean)
        break
      case 'backup_decrypt_all':
        result = mod.backup_decrypt_all(args[0] as string, args[1] as string)
        break
      default:
        throw new Error(`unsupported worker operation: ${String(op)}`)
    }
    workerScope.postMessage({ id, ok: true, result })
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    workerScope.postMessage({ id, ok: false, error: message })
  }
}
