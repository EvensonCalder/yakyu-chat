// @scope.file sequoia_wasm.js_bridge
// @hash sha256:51db82308aa43ed9
// Lazy-initialized TypeScript wrapper around the compiled Sequoia-PGP WebAssembly module, transparently supporting Vite browser asset loading and Node.js/Vitest filesystem loading.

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
  signatureStatus: 'verified' | 'missing-key' | 'bad' | 'none'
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

async function loadWasm(): Promise<RawSequoiaWasm> {
  if (cachedModule) return cachedModule
  cachedModule = (async () => {
    // Static-analyzable dynamic import so Vite emits a lazy JS chunk + .wasm asset.
    // eslint-disable-next-line @typescript-eslint/ban-ts-comment
    // @ts-ignore generated at build time by `npm run build:wasm`
    const mod = (await import('../dist/wasm/sequoia_wasm.js')) as unknown as RawSequoiaWasm

    const isNode =
      typeof process !== 'undefined' && typeof process.versions?.node === 'string'

    if (isNode) {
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
  const mod = await loadWasm()
  return JSON.parse(mod.generate_key(userId, profile)) as WasmKeyBundle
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
  const mod = await loadWasm()
  return mod.lock_secret_key(secretArmored, passphrase)
}

export async function unlockSecretKey(lockedArmored: string, passphrase: string): Promise<WasmKeyBundle> {
  const mod = await loadWasm()
  return JSON.parse(mod.unlock_secret_key(lockedArmored, passphrase)) as WasmKeyBundle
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
  const mod = await loadWasm()
  return JSON.parse(mod.rotate_encryption_subkey(secretArmored)) as WasmKeyBundle
}

export async function backupEncrypt(
  secretArmoreds: string[],
  passphrase: string,
  useAead: boolean,
): Promise<string> {
  const mod = await loadWasm()
  return mod.backup_encrypt(JSON.stringify(secretArmoreds), passphrase, useAead)
}

export async function backupDecryptAll(
  armored: string,
  passphrase: string,
): Promise<WasmKeyBundle[]> {
  const mod = await loadWasm()
  return JSON.parse(mod.backup_decrypt_all(armored, passphrase)) as WasmKeyBundle[]
}
