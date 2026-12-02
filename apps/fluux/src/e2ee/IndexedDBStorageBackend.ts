// @scope.file app.e2ee.indexed_dbstorage_backend
// @hash sha256:81cbc2dc0ddb0b6f
// @ref default openpgp.armor_detect sha256:784f386613a11de4
// @ref default openpgp.openpgp_user_id sha256:b5d2921f4b1292ad
// @ref default openpgp.unlock_lease sha256:b5f56ed110305946
// @ref default sdk.core.e2ee.errors sha256:a61985abf09cb7c7
// Browser IndexedDB implementation of `StorageBackend` persisting OpenPGP key material and trust state across reloads.
// Isolates per-account databases by exact bare JID while allowing authenticated recovery of legacy sanitized-name databases without cross-account leakage.

/**
 * IndexedDB-backed implementation of the SDK's {@link StorageBackend}
 * interface. Used on web (browser) where the Rust/native keychain is
 * unavailable and `InMemoryStorageBackend` would lose key material on
 * page reload.
 *
 * A legacy name without `_` already identifies exactly one JID: the old
 * sanitizer preserved everything in that name and replaced other characters
 * only with `_`. Reuse those databases in place, including keys and trust.
 * Otherwise, use the exact JID in a namespace no legacy name can reach.
 * An occupied legacy database leaves a recovery marker in the new database.
 * The normal unlock flow can recover the legacy key after proving its exact
 * signed account UID and possession of its usable secret material. Other
 * legacy records have no verified ownership and stay in the legacy database.
 */

import { E2EEPluginError, type StorageBackend } from '@fluux/sdk'
import { accountUserId, detectArmorKind, OPENPGP_DESCRIPTOR, webPassphraseSession } from '@fluux/openpgp-plugin'

const STORE_NAME = 'kv'
const PRIVATE_KEY = `e2ee/${OPENPGP_DESCRIPTOR.id}${String.fromCharCode(0)}private-key`
const LEGACY_KEY_PENDING = 0

function storageUnavailable(reason: string): Error {
  return new Error(`openpgp-storage-unavailable: ${reason}`)
}

function openDatabase(name: string, create: true, legacyKeyPending?: boolean): Promise<IDBDatabase>
function openDatabase(name: string, create: false): Promise<IDBDatabase | null>
function openDatabase(name: string, create: boolean, legacyKeyPending = false): Promise<IDBDatabase | null> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(name)
    let cancelledCreation = false
    request.onupgradeneeded = () => {
      if (create) {
        const store = request.result.createObjectStore(STORE_NAME)
        if (legacyKeyPending) store.add(true, LEGACY_KEY_PENDING)
      } else {
        cancelledCreation = true
        request.transaction!.abort()
      }
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => {
      if (cancelledCreation && request.error?.name === 'AbortError') resolve(null)
      else reject(request.error)
    }
  })
}

function committed<Result>(tx: IDBTransaction, request: IDBRequest<Result>): Promise<Result> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve(request.result)
    tx.onabort = () => reject(tx.error ?? new DOMException('IndexedDB transaction aborted', 'AbortError'))
  })
}

async function hasLegacyRecords(name: string): Promise<boolean> {
  const legacy = await openDatabase(name, false)
  if (!legacy) return false
  try {
    if (!legacy.objectStoreNames.contains(STORE_NAME)) return true
    const tx = legacy.transaction(STORE_NAME, 'readonly')
    return (await committed(tx, tx.objectStore(STORE_NAME).count())) > 0
  } finally {
    legacy.close()
  }
}

async function readLegacyKey(name: string): Promise<Uint8Array | null> {
  const legacy = await openDatabase(name, false)
  if (!legacy) return null
  try {
    if (!legacy.objectStoreNames.contains(STORE_NAME)) return null
    const tx = legacy.transaction(STORE_NAME, 'readonly')
    const value: unknown = await committed(tx, tx.objectStore(STORE_NAME).get(PRIVATE_KEY))
    return value instanceof Uint8Array ? value : null
  } finally {
    legacy.close()
  }
}

/**
 * Read the same single armored key the web plugin would load. A matching UID
 * string is only a candidate until its self-certification verifies. Decrypt
 * the secret packets and prove the key can sign and decrypt before copying
 * the original encrypted bytes into the account's database.
 */
async function verifyLegacyKey(bytes: Uint8Array, accountJid: string, passphrase: string): Promise<void> {
  const { config, createMessage, decrypt, decryptKey, encrypt, readPrivateKeys, readMessage, SecretKeyPacket } = await import('openpgp')
  const armoredKeys = new TextDecoder('utf-8', { fatal: true }).decode(bytes).trim()
  const footer = '-----END PGP PRIVATE KEY BLOCK-----'
  if (detectArmorKind(armoredKeys) !== 'private-key' || !armoredKeys.endsWith(footer) ||
    armoredKeys.split('-----BEGIN PGP ').length !== 2) {
    throw new Error('Expected one armored private key')
  }
  const keys = await readPrivateKeys({ armoredKeys })
  const key = keys[0]
  const user = key?.users[0]
  if (keys.length !== 1 || key.users.length !== 1 || user?.userID?.userID !== accountUserId(accountJid) ||
    !(key.keyPacket instanceof SecretKeyPacket) || key.keyPacket.isMissingSecretKeyMaterial()) {
    throw new Error('Legacy private key has no exclusive account binding')
  }
  const now = new Date()
  await key.verifyPrimaryKey(now)
  await user.verify(now, config)

  const decrypted = await decryptKey({ privateKey: key, passphrase })
  const publicKey = key.toPublic()
  const challenge = crypto.getRandomValues(new Uint8Array(32))
  const proof = await encrypt({
    message: await createMessage({ binary: challenge }),
    encryptionKeys: publicKey,
    signingKeys: decrypted,
    format: 'binary',
  })
  const { data, signatures } = await decrypt({
    message: await readMessage({ binaryMessage: proof }),
    decryptionKeys: decrypted,
    verificationKeys: publicKey,
    expectSigned: true,
    format: 'binary',
  })
  if (signatures.length !== 1 || !(await signatures[0].verified) || !(data instanceof Uint8Array) ||
    data.length !== challenge.length || data.some((byte, index) => byte !== challenge[index])) {
    throw new Error('Could not prove possession of the legacy key')
  }
}

export class IndexedDBStorageBackend implements StorageBackend {
  private readonly dbName: string
  private readonly ambiguousLegacyName: string | null
  private db: IDBDatabase | null = null
  private opening: Promise<void> | null = null

  constructor(private readonly accountJid: string) {
    const sanitizedJid = accountJid.replace(/[^a-zA-Z0-9@._-]/g, '_')
    const legacyName = `fluux-e2ee-${sanitizedJid}`
    this.ambiguousLegacyName = sanitizedJid.includes('_') ? legacyName : null
    this.dbName = this.ambiguousLegacyName ? `fluux-e2ee:v2:${accountJid}` : legacyName
  }

  async open(): Promise<void> {
    if (this.db) return
    this.opening ??= this.initialize().finally(() => {
      this.opening = null
    })
    await this.opening
  }

  private async initialize(): Promise<void> {
    let db: IDBDatabase | null = null
    let legacyKeyPending = false
    if (this.ambiguousLegacyName) {
      db = await openDatabase(this.dbName, false)
      if (!db) legacyKeyPending = await hasLegacyRecords(this.ambiguousLegacyName)
    }
    db ??= await openDatabase(this.dbName, true, legacyKeyPending)
    if (!db.objectStoreNames.contains(STORE_NAME)) {
      db.close()
      throw storageUnavailable('E2EE database is missing its key store')
    }
    db.onversionchange = () => {
      db.close()
      this.forget(db)
    }
    db.onclose = () => this.forget(db)
    this.db = db
  }

  async get(key: string): Promise<Uint8Array | null> {
    const db = await this.requireDb()
    const tx = db.transaction(STORE_NAME, 'readonly')
    const store = tx.objectStore(STORE_NAME)
    const pending = this.ambiguousLegacyName && key === PRIVATE_KEY ? store.count(LEGACY_KEY_PENDING) : null
    const cursor = await committed(tx, store.openCursor(key))
    if (!cursor) {
      if (pending?.result && this.ambiguousLegacyName) {
        await this.recoverLegacyKey(db, this.ambiguousLegacyName)
        return this.get(key)
      }
      return null
    }
    const value: unknown = cursor.value
    if (!(value instanceof Uint8Array)) {
      throw storageUnavailable('Stored E2EE record is not a byte array')
    }
    return value
  }

  async put(key: string, value: Uint8Array): Promise<void> {
    const db = await this.requireDb()
    const tx = db.transaction(STORE_NAME, 'readwrite')
    const store = tx.objectStore(STORE_NAME)
    const write = store.put(value, key)
    if (this.ambiguousLegacyName && key === PRIVATE_KEY) store.delete(LEGACY_KEY_PENDING)
    await committed(tx, write)
  }

  async delete(key: string): Promise<void> {
    const db = await this.requireDb()
    const tx = db.transaction(STORE_NAME, 'readwrite')
    await committed(tx, tx.objectStore(STORE_NAME).delete(key))
  }

  async list(prefix: string): Promise<string[]> {
    const db = await this.requireDb()
    const tx = db.transaction(STORE_NAME, 'readonly')
    const keys = await committed(tx, tx.objectStore(STORE_NAME).getAllKeys())
    return keys.filter((key): key is string => typeof key === 'string' && key.startsWith(prefix))
  }

  /**
   * Enter through WebOpenPGPPlugin's ordinary unlock. The pending record
   * prevents silent generation; an unavailable legacy key takes the existing
   * backup and file recovery path. A competing import or unlock wins if it
   * already resolved the marker in the scoped database.
   */
  private async recoverLegacyKey(db: IDBDatabase, legacyName: string): Promise<void> {
    const session = webPassphraseSession(this.accountJid)
    const lease = session.get()
    const locked = () => new E2EEPluginError('transient', 'key-locked', 'Unlock OpenPGP to check the legacy browser key')
    if (!lease) throw locked()

    const bytes = await readLegacyKey(legacyName)
    try {
      if (!bytes) throw new Error('Legacy private key is missing or malformed')
      await verifyLegacyKey(bytes, this.accountJid, lease.passphrase)
    } catch (cause) {
      if (session.get() !== lease) throw locked()
      throw new E2EEPluginError(
        'permanent', 'wrong-passphrase',
        'Could not verify the legacy browser key for this account. Restore its server backup or import a key file.',
        cause,
      )
    }
    if (session.get() !== lease) throw locked()

    const tx = db.transaction(STORE_NAME, 'readwrite')
    const store = tx.objectStore(STORE_NAME)
    const pending = store.count(LEGACY_KEY_PENDING)
    pending.onsuccess = () => {
      if (session.get() !== lease) {
        tx.abort()
      } else if (pending.result) {
        store.add(bytes, PRIVATE_KEY)
        store.delete(LEGACY_KEY_PENDING)
      }
    }
    await committed(tx, pending)
  }

  private forget(db: IDBDatabase): void {
    if (this.db === db) this.db = null
  }

  private async requireDb(): Promise<IDBDatabase> {
    if (!this.db) await this.open()
    if (!this.db) throw new Error('IndexedDBStorageBackend: database not open')
    return this.db
  }
}
