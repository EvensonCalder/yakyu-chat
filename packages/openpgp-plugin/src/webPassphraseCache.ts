// @scope.file openpgp.web_passphrase_cache
// @hash sha256:95500b0e4384707c
// @ref default openpgp.cached_lease sha256:7afc266fb2f97f96
// @ref default openpgp.save_cached_lease sha256:aed3a8166e9048e4
// Manage browser-local IndexedDB caching of explicitly remembered web OpenPGP unlock passphrases encrypted under a non-extractable AES-GCM CryptoKey per bare JID. Operates strictly best-effort so cache errors degrade cleanly to prompting the user without blocking unlock.

/**
 * Browser-local cache for explicitly remembered OpenPGP unlocks.
 *
 * The passphrase is encrypted with a NON-EXTRACTABLE AES-GCM CryptoKey and
 * stored (with its IV, ciphertext, and a fixed expiry) in a dedicated
 * IndexedDB database, keyed per bare JID. The CryptoKey object persists via
 * structured clone, but its raw bytes cannot be read back by JS, so a passive
 * storage dump yields only ciphertext it cannot decrypt. A live-JS (XSS)
 * attacker on the page is NOT mitigated. Trusted-browser entries have no
 * deadline and require explicit consent.
 *
 * Every operation is best-effort: failures are swallowed so the cache can
 * never block login or logout. The plaintext passphrase still lives only in
 * module memory (see webPassphraseStore.ts) once unlocked; this cache only
 * shortcuts re-entry across page reloads within the expiry window.
 *
 */

import { WEB_UNLOCK_DURATION_MS, type WebUnlockLease } from './webPassphraseStore'

const DB_NAME = 'fluux-e2ee-passphrase-cache'
const STORE_NAME = 'cache'
const DB_VERSION = 1
const REMEMBER_PREF_KEY = 'fluux:openpgp:remember-passphrase'

interface CacheRecord {
  jid: string
  wrapKey: CryptoKey
  iv: Uint8Array<ArrayBuffer>
  ciphertext: ArrayBuffer
  expiresAt: number | null
  version?: 2
}

const unlockBinding = (jid: string, expiresAt: number | null) => new TextEncoder().encode(JSON.stringify([2, jid, expiresAt]))

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION)
    req.onupgradeneeded = () => {
      const db = req.result
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'jid' })
      }
    }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
}

async function readRecord(jid: string): Promise<CacheRecord | null> {
  const db = await openDb()
  try {
    return await new Promise<CacheRecord | null>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly')
      const req = tx.objectStore(STORE_NAME).get(jid)
      req.onsuccess = () => resolve((req.result as CacheRecord | undefined) ?? null)
      req.onerror = () => reject(req.error)
    })
  } finally {
    db.close()
  }
}

async function writeRecord(record: CacheRecord, isCurrent: () => boolean): Promise<boolean> {
  const db = await openDb()
  try {
    if (!isCurrent()) return false
    return await new Promise<boolean>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite')
      tx.objectStore(STORE_NAME).put(record)
      tx.oncomplete = () => resolve(true)
      tx.onerror = () => reject(tx.error)
      tx.onabort = () => reject(tx.error)
    })
  } finally {
    db.close()
  }
}

async function deleteRecord(jid: string): Promise<void> {
  const db = await openDb()
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite')
      tx.objectStore(STORE_NAME).delete(jid)
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error)
    })
  } finally {
    db.close()
  }
}

/** Encrypt and cache the passphrase for `jid`, expiring `ttlMs` from now. */
export async function cachePassphrase(
  jid: string,
  passphrase: string,
  ttlMs: number = WEB_UNLOCK_DURATION_MS,
): Promise<void> {
  await saveCachedUnlock(jid, { passphrase, expiresAt: Date.now() + ttlMs })
}

// @scope openpgp.save_cached_lease
// @hash sha256:aed3a8166e9048e4
// @implements spec.openpgp_unlock sha256:184d69f9b5ca3872
// Bind the stored passphrase to its account and explicit expiry policy.
export async function saveCachedUnlock(
  jid: string,
  { passphrase, expiresAt }: WebUnlockLease,
  isCurrent: () => boolean = () => true,
): Promise<boolean> {
  if (expiresAt !== null && !Number.isFinite(expiresAt)) return false
  try {
    const wrapKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false, // non-extractable
      ['encrypt', 'decrypt'],
    )
    const iv = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12)))
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: unlockBinding(jid, expiresAt) },
      wrapKey,
      new TextEncoder().encode(passphrase),
    )
    return await writeRecord({ jid, wrapKey, iv, ciphertext, expiresAt, version: 2 }, isCurrent)
  } catch (err) {
    console.warn('[Fluux] webPassphraseCache: cache failed', err)
    return false
  }
}

/** Load and decrypt the cached passphrase for `jid`, or null if absent/expired/invalid. */
export async function loadCachedPassphrase(jid: string): Promise<string | null> {
  return (await loadCachedUnlock(jid))?.passphrase ?? null
}

// @scope openpgp.cached_lease
// @hash sha256:7afc266fb2f97f96
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @implements spec.openpgp_unlock sha256:184d69f9b5ca3872
// Authenticate v2 account and expiry AAD before returning an unlock lease; reject expired records and legacy v1 indefinite records.
export async function loadCachedUnlock(jid: string): Promise<WebUnlockLease | null> {
  try {
    const record = await readRecord(jid)
    if (!record || record.jid !== jid) return null
    if (record.expiresAt === null ? record.version !== 2 : (!(Number.isFinite(record.expiresAt)) || Date.now() >= record.expiresAt)) return null
    const additionalData = record.version === 2 ? unlockBinding(jid, record.expiresAt) : undefined
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: record.iv, additionalData },
      record.wrapKey,
      record.ciphertext,
    )
    if (record.expiresAt !== null && Date.now() >= record.expiresAt) return null
    return { passphrase: new TextDecoder().decode(plain), expiresAt: record.expiresAt }
  } catch (err) {
    console.warn('[Fluux] webPassphraseCache: load failed', err)
    return null
  }
}

/** Remove the cached passphrase for one account. */
export async function clearCachedPassphrase(jid: string): Promise<boolean> {
  try {
    await deleteRecord(jid)
    return true
  } catch (err) {
    console.warn('[Fluux] webPassphraseCache: clear failed', err)
    return false
  }
}

/** Delete every cached passphrase whose expiry has passed (best-effort sweep). */
export async function sweepExpiredPassphrases(): Promise<void> {
  try {
    const db = await openDb()
    try {
      const now = Date.now()
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite')
        const req = tx.objectStore(STORE_NAME).openCursor()
        req.onsuccess = () => {
          const cursor = req.result
          if (!cursor) return
          const record = cursor.value as CacheRecord
          if (record.expiresAt !== null && now >= record.expiresAt) cursor.delete()
          cursor.continue()
        }
        req.onerror = () => reject(req.error)
        tx.oncomplete = () => resolve()
        tx.onerror = () => reject(tx.error)
      })
    } finally {
      db.close()
    }
  } catch (err) {
    console.warn('[Fluux] webPassphraseCache: sweep failed', err)
  }
}

/** Remove all cached passphrases (full local-data wipe). */
export async function clearAllCachedPassphrases(): Promise<void> {
  try {
    const db = await openDb()
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite')
        tx.objectStore(STORE_NAME).clear()
        tx.oncomplete = () => resolve()
        tx.onerror = () => reject(tx.error)
      })
    } finally {
      db.close()
    }
  } catch (err) {
    console.warn('[Fluux] webPassphraseCache: clearAll failed', err)
  }
}

/** Whether the user last opted to remember the passphrase. Defaults to false. */
export function getRememberPassphrasePreference(): boolean {
  try {
    return localStorage.getItem(REMEMBER_PREF_KEY) === 'true'
  } catch {
    return false
  }
}

/** Persist the user's remember-passphrase checkbox choice (boolean only). */
export function setRememberPassphrasePreference(value: boolean): void {
  try {
    localStorage.setItem(REMEMBER_PREF_KEY, value ? 'true' : 'false')
  } catch {
    // ignore storage failures
  }
}
