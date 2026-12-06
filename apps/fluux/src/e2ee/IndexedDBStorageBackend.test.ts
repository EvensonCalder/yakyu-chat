import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import 'fake-indexeddb/auto'
import { IDBFactory } from 'fake-indexeddb'
import { armor, enums, generateKey, readPrivateKey } from 'openpgp'
import { createPluginStorage, InMemoryStorageBackend } from '@fluux/sdk'
import { accountUserId, NoRecoveryAvailableError, OPENPGP_DESCRIPTOR, webPassphraseSession } from '@fluux/openpgp-plugin'
import { makeContext } from '@fluux/openpgp-plugin/testing/sequoiaTestKit'
import { WebOpenPGPPlugin } from '@fluux/openpgp-plugin/web'
import { IndexedDBStorageBackend } from './IndexedDBStorageBackend'

// Each test gets a fresh in-memory IndexedDB so writes from one test
// don't leak into the next via the shared global.
beforeEach(() => {
  globalThis.indexedDB = new IDBFactory()
})

afterEach(() => {
  for (const jid of COLLIDING_JIDS) webPassphraseSession(jid).clear()
  vi.restoreAllMocks()
  globalThis.indexedDB = new IDBFactory()
})

const PLUGIN_PREFIX = `e2ee/${OPENPGP_DESCRIPTOR.id}\u0000`
const PRIVATE_KEY = `${PLUGIN_PREFIX}private-key`
const TRUST_RECORDS = `${PLUGIN_PREFIX}trust-records`
const UNAMBIGUOUS_LEGACY_NAME = 'fluux-e2ee-alice@example.com'
const COLLIDING_JIDS = ['alice+work@example.com', 'alice_work@example.com'] as const
const AMBIGUOUS_LEGACY_NAME = 'fluux-e2ee-alice_work@example.com'
const SCOPED_NAME = `fluux-e2ee:v2:${COLLIDING_JIDS[0]}`
const PASSPHRASE = 'legacy fixture passphrase'
const encode = (value: string) => new TextEncoder().encode(value)

async function generateLegacyKey(jid: string, extraJids: string[] = []): Promise<Uint8Array> {
  const { privateKey } = await generateKey({
    type: 'ecc',
    curve: 'curve25519Legacy',
    userIDs: [jid, ...extraJids].map(jid => ({ name: accountUserId(jid) })),
    passphrase: PASSPHRASE,
  })
  return encode(privateKey)
}

function openRawDatabase(name: string, records: Record<string, unknown> = {}, storeName = 'kv'): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(name)
    request.onupgradeneeded = () => {
      const store = request.result.createObjectStore(storeName)
      for (const [key, value] of Object.entries(records)) store.put(value, key)
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })
}

async function readLegacyRecords(name: string): Promise<unknown[]> {
  const db = await openRawDatabase(name)
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction('kv', 'readonly')
      const request = tx.objectStore('kv').getAll()
      tx.oncomplete = () => resolve(request.result)
      tx.onabort = () => reject(tx.error)
    })
  } finally {
    db.close()
  }
}

function observeNextTransaction(observe: (tx: IDBTransaction) => void): void {
  const transaction = IDBDatabase.prototype.transaction
  vi.spyOn(IDBDatabase.prototype, 'transaction').mockImplementationOnce(function (this: IDBDatabase, ...args) {
    const tx = transaction.apply(this, args)
    observe(tx)
    return tx
  })
}

describe('IndexedDBStorageBackend', () => {
  it('round-trips a value through put / get', async () => {
    const backend = new IndexedDBStorageBackend('alice@example.com')
    await backend.open()

    const value = new TextEncoder().encode('hello world')
    await backend.put('greeting', value)

    const got = await backend.get('greeting')
    expect(got).not.toBeNull()
    expect(new TextDecoder().decode(got!)).toBe('hello world')
  })

  it('returns null for missing keys', async () => {
    const backend = new IndexedDBStorageBackend('alice@example.com')
    await backend.open()

    const got = await backend.get('missing-key')
    expect(got).toBeNull()
  })

  it('overwrites existing values on put', async () => {
    const backend = new IndexedDBStorageBackend('alice@example.com')
    await backend.open()

    await backend.put('k', new TextEncoder().encode('first'))
    await backend.put('k', new TextEncoder().encode('second'))

    const got = await backend.get('k')
    expect(new TextDecoder().decode(got!)).toBe('second')
  })

  it('removes a value via delete', async () => {
    const backend = new IndexedDBStorageBackend('alice@example.com')
    await backend.open()

    await backend.put('k', new TextEncoder().encode('value'))
    expect(await backend.get('k')).not.toBeNull()

    await backend.delete('k')
    expect(await backend.get('k')).toBeNull()
  })

  it('delete is a no-op for missing keys', async () => {
    const backend = new IndexedDBStorageBackend('alice@example.com')
    await backend.open()

    await expect(backend.delete('not-there')).resolves.toBeUndefined()
  })

  it('list returns only keys matching the prefix', async () => {
    const backend = new IndexedDBStorageBackend('alice@example.com')
    await backend.open()

    const v = new TextEncoder().encode('x')
    await backend.put('peer/bob@example.com/key', v)
    await backend.put('peer/carol@example.com/key', v)
    await backend.put('own/private-key', v)
    await backend.put('verifications', v)

    const peerKeys = (await backend.list('peer/')).sort()
    expect(peerKeys).toEqual([
      'peer/bob@example.com/key',
      'peer/carol@example.com/key',
    ])

    const own = await backend.list('own/')
    expect(own).toEqual(['own/private-key'])

    const all = await backend.list('')
    expect(all.sort()).toEqual(
      [
        'own/private-key',
        'peer/bob@example.com/key',
        'peer/carol@example.com/key',
        'verifications',
      ].sort(),
    )
  })

  it('list returns empty when nothing matches', async () => {
    const backend = new IndexedDBStorageBackend('alice@example.com')
    await backend.open()

    expect(await backend.list('peer/')).toEqual([])
  })

  it('isolates data between different account JIDs (separate databases)', async () => {
    const alice = new IndexedDBStorageBackend('alice@example.com')
    const bob = new IndexedDBStorageBackend('bob@example.com')
    await alice.open()
    await bob.open()

    await alice.put('private-key', new TextEncoder().encode('alice-secret'))
    await bob.put('private-key', new TextEncoder().encode('bob-secret'))

    expect(new TextDecoder().decode((await alice.get('private-key'))!)).toBe('alice-secret')
    expect(new TextDecoder().decode((await bob.get('private-key'))!)).toBe('bob-secret')

    // Deleting from one account must not affect the other.
    await alice.delete('private-key')
    expect(await alice.get('private-key')).toBeNull()
    expect(new TextDecoder().decode((await bob.get('private-key'))!)).toBe('bob-secret')
  })

  it('open() is idempotent — calling twice does not error', async () => {
    const backend = new IndexedDBStorageBackend('alice@example.com')
    await backend.open()
    await expect(backend.open()).resolves.toBeUndefined()

    await backend.put('k', new TextEncoder().encode('v'))
    expect(await backend.get('k')).not.toBeNull()
  })

  it('auto-opens on first operation when open() was not called', async () => {
    const backend = new IndexedDBStorageBackend('alice@example.com')
    // No explicit open() — get/put should still work via requireDb.
    await backend.put('k', new TextEncoder().encode('v'))
    const got = await backend.get('k')
    expect(new TextDecoder().decode(got!)).toBe('v')
  })

  it('persists data across backend instances on the same JID', async () => {
    const first = new IndexedDBStorageBackend('alice@example.com')
    await first.open()
    await first.put('persistent', new TextEncoder().encode('survives-reopen'))

    // New instance, same JID → same database.
    const second = new IndexedDBStorageBackend('alice@example.com')
    await second.open()
    const got = await second.get('persistent')
    expect(new TextDecoder().decode(got!)).toBe('survives-reopen')
  })

  it('isolates valid bare JIDs that previously shared a database without creating the legacy database', async () => {
    const plus = new IndexedDBStorageBackend(COLLIDING_JIDS[0])
    const underscore = new IndexedDBStorageBackend(COLLIDING_JIDS[1])
    await Promise.all([plus.open(), underscore.open()])

    const plusKey = new Uint8Array([1, 2])
    const underscoreKey = new Uint8Array([3, 4])
    await plus.put(PRIVATE_KEY, plusKey)
    await underscore.put(PRIVATE_KEY, underscoreKey)

    expect(await plus.get(PRIVATE_KEY)).toEqual(plusKey)
    expect(await underscore.get(PRIVATE_KEY)).toEqual(underscoreKey)
    expect((await indexedDB.databases()).map(({ name }) => name).sort()).toEqual(
      COLLIDING_JIDS.map((jid) => `fluux-e2ee:v2:${jid}`).sort(),
    )
  })

  it('keeps the key and trust records of an unambiguous legacy database in place', async () => {
    const key = new Uint8Array([0, 255, 17])
    const trust = new Uint8Array([0, 3, 254])
    const legacy = await openRawDatabase(UNAMBIGUOUS_LEGACY_NAME, { [PRIVATE_KEY]: key, [TRUST_RECORDS]: trust })
    legacy.close()

    const backend = new IndexedDBStorageBackend('alice@example.com')
    expect(await backend.get(PRIVATE_KEY)).toEqual(key)
    expect(await backend.get(TRUST_RECORDS)).toEqual(trust)
    expect(await indexedDB.databases()).toEqual([{ name: UNAMBIGUOUS_LEGACY_NAME, version: 1 }])
  })

  it('does not treat malformed OpenPGP bytes in an unambiguous database as an absent key', async () => {
    const malformed = new Uint8Array()
    const legacy = await openRawDatabase(UNAMBIGUOUS_LEGACY_NAME, { [PRIVATE_KEY]: malformed })
    legacy.close()

    const backend = new IndexedDBStorageBackend('alice@example.com')
    expect(await backend.get(PRIVATE_KEY)).toEqual(malformed)
  })

  it.each([undefined, null, 'not bytes'])('rejects a present non-byte legacy key (%s) instead of reporting it missing', async (value) => {
    const legacy = await openRawDatabase(UNAMBIGUOUS_LEGACY_NAME, { [PRIVATE_KEY]: value })
    legacy.close()

    const backend = new IndexedDBStorageBackend('alice@example.com')
    await expect(backend.get(PRIVATE_KEY)).rejects.toThrow('Stored E2EE record is not a byte array')
    expect(await backend.list('')).toEqual([PRIVATE_KEY])
    expect(await readLegacyRecords(UNAMBIGUOUS_LEGACY_NAME)).toEqual([value])
  })

  it('allows both accounts to open when the ambiguous database exists but is empty', async () => {
    const legacy = await openRawDatabase(AMBIGUOUS_LEGACY_NAME)
    legacy.close()

    await Promise.all(COLLIDING_JIDS.map((jid) => new IndexedDBStorageBackend(jid).open()))
    expect(await readLegacyRecords(AMBIGUOUS_LEGACY_NAME)).toEqual([])
    expect(await indexedDB.databases()).toHaveLength(3)
  })

  it.each([
    { kind: 'key and trust records', records: { [PRIVATE_KEY]: new Uint8Array([1]), [TRUST_RECORDS]: new Uint8Array([2]) } },
    { kind: 'trust records only', records: { [TRUST_RECORDS]: new Uint8Array([2]) } },
    { kind: 'a malformed key', records: { [PRIVATE_KEY]: null } },
  ])('preserves ambiguous legacy storage with $kind and keeps recovery available', async ({ records }) => {
    const legacy = await openRawDatabase(AMBIGUOUS_LEGACY_NAME, records)
    legacy.close()
    const [plus, underscore] = COLLIDING_JIDS.map((jid) => new IndexedDBStorageBackend(jid))

    await Promise.all([plus.open(), underscore.open()])
    await expect(plus.get(PRIVATE_KEY)).rejects.toMatchObject({ code: 'key-locked' })
    expect(await plus.get(TRUST_RECORDS)).toBeNull()
    expect(await plus.list('')).toEqual([])
    webPassphraseSession(COLLIDING_JIDS[0]).set(PASSPHRASE, null)
    await expect(plus.get(PRIVATE_KEY)).rejects.toMatchObject({ code: 'wrong-passphrase' })
    await expect(underscore.get(PRIVATE_KEY)).rejects.toMatchObject({ code: 'key-locked' })
    expect(await readLegacyRecords(AMBIGUOUS_LEGACY_NAME)).toEqual(Object.values(records))
  })

  it('allows explicit recovery when the legacy database has an unexpected schema', async () => {
    const legacy = await openRawDatabase(AMBIGUOUS_LEGACY_NAME, {}, 'unexpected')
    legacy.close()

    const backend = new IndexedDBStorageBackend(COLLIDING_JIDS[0])
    webPassphraseSession(COLLIDING_JIDS[0]).set(PASSPHRASE, null)
    await expect(backend.get(PRIVATE_KEY)).rejects.toMatchObject({ code: 'wrong-passphrase' })
    const recovered = await generateLegacyKey(COLLIDING_JIDS[0])
    await backend.put(PRIVATE_KEY, recovered)
    expect(await new IndexedDBStorageBackend(COLLIDING_JIDS[0]).get(PRIVATE_KEY)).toEqual(recovered)
    const stillLegacy = await openRawDatabase(AMBIGUOUS_LEGACY_NAME)
    expect(Array.from(stillLegacy.objectStoreNames)).toEqual(['unexpected'])
    stillLegacy.close()
  })

  it.each(COLLIDING_JIDS)('recovers the original encrypted key for %s and leaves unknown trust in legacy storage', async (owner) => {
    const other = COLLIDING_JIDS.find(jid => jid !== owner)!
    const key = await generateLegacyKey(owner)
    const trust = encode('unverified trust records')
    const legacy = await openRawDatabase(AMBIGUOUS_LEGACY_NAME, { [PRIVATE_KEY]: key, [TRUST_RECORDS]: trust })
    legacy.close()
    const backend = new IndexedDBStorageBackend(owner)
    const racingBackend = new IndexedDBStorageBackend(owner)
    const otherBackend = new IndexedDBStorageBackend(other)

    webPassphraseSession(other).set(PASSPHRASE, null)
    await expect(otherBackend.get(PRIVATE_KEY)).rejects.toMatchObject({ code: 'wrong-passphrase' })
    webPassphraseSession(owner).set('incorrect passphrase', null)
    await expect(backend.get(PRIVATE_KEY)).rejects.toMatchObject({ code: 'wrong-passphrase' })
    expect(await backend.list('')).toEqual([])
    webPassphraseSession(owner).set(PASSPHRASE, null)
    await expect(Promise.all([backend.get(PRIVATE_KEY), racingBackend.get(PRIVATE_KEY)])).resolves.toEqual([key, key])
    expect(await backend.get(TRUST_RECORDS)).toBeNull()
    expect(await readLegacyRecords(AMBIGUOUS_LEGACY_NAME)).toEqual([key, trust])

    webPassphraseSession(owner).clear()
    const reopened = new IndexedDBStorageBackend(owner)
    expect(await reopened.get(PRIVATE_KEY)).toEqual(key)
    await reopened.delete(PRIVATE_KEY)
    expect(await new IndexedDBStorageBackend(owner).get(PRIVATE_KEY)).toBeNull()
    await expect(otherBackend.get(PRIVATE_KEY)).rejects.toMatchObject({ code: 'wrong-passphrase' })
  })

  it('rejects a matching UID whose self-signature was created over a different UID', async () => {
    const foreign = await generateLegacyKey(COLLIDING_JIDS[1])
    const key = await readPrivateKey({ armoredKey: new TextDecoder().decode(foreign) })
    const forged = encode(accountUserId(COLLIDING_JIDS[0]))
    const original = encode(accountUserId(COLLIDING_JIDS[1]))
    const packets = key.write()
    const offset = packets.findIndex((_, index) => original.every((byte, part) => packets[index + part] === byte))
    expect(offset).toBeGreaterThan(0)
    packets.set(forged, offset)
    const tampered = encode(armor(enums.armor.privateKey, packets))
    const parsed = await readPrivateKey({ armoredKey: new TextDecoder().decode(tampered) })
    expect(parsed.getUserIDs()).toEqual([accountUserId(COLLIDING_JIDS[0])])
    const legacy = await openRawDatabase(AMBIGUOUS_LEGACY_NAME, { [PRIVATE_KEY]: tampered })
    legacy.close()
    webPassphraseSession(COLLIDING_JIDS[0]).set(PASSPHRASE, null)

    const backend = new IndexedDBStorageBackend(COLLIDING_JIDS[0])
    await expect(backend.get(PRIVATE_KEY)).rejects.toMatchObject({ code: 'wrong-passphrase' })
    expect(await backend.list('')).toEqual([])
    expect(await readLegacyRecords(AMBIGUOUS_LEGACY_NAME)).toEqual([tampered])
  })

  it('keeps a key certified for both colliding JIDs out of both accounts', async () => {
    const key = await generateLegacyKey(COLLIDING_JIDS[0], [COLLIDING_JIDS[1]])
    const legacy = await openRawDatabase(AMBIGUOUS_LEGACY_NAME, { [PRIVATE_KEY]: key })
    legacy.close()
    for (const jid of COLLIDING_JIDS) {
      webPassphraseSession(jid).set(PASSPHRASE, null)
      await expect(new IndexedDBStorageBackend(jid).get(PRIVATE_KEY)).rejects.toMatchObject({ code: 'wrong-passphrase' })
    }
    expect(await readLegacyRecords(AMBIGUOUS_LEGACY_NAME)).toEqual([key])
  })

  it('unlocks an occupied legacy key through the web plugin with its original fingerprint', async () => {
    const [jid] = COLLIDING_JIDS
    const key = await generateLegacyKey(jid)
    const fingerprint = (await readPrivateKey({ armoredKey: new TextDecoder().decode(key) })).getFingerprint()
    const legacy = await openRawDatabase(AMBIGUOUS_LEGACY_NAME, { [PRIVATE_KEY]: key })
    legacy.close()
    const backend = new IndexedDBStorageBackend(jid)
    const { ctx } = makeContext(jid, { storage: createPluginStorage(backend, `e2ee/${OPENPGP_DESCRIPTOR.id}`) })
    const plugin = new WebOpenPGPPlugin(jid)
    try {
      await plugin.init(ctx)
      expect(plugin.isLocked()).toBe(true)
      await expect(plugin.unlock(PASSPHRASE)).resolves.toEqual({ recovered: false })
      expect(await plugin.getLocalFingerprint()).toBe(fingerprint)
      expect(await backend.get(PRIVATE_KEY)).toEqual(key)
    } finally {
      await plugin.shutdown()
    }
  })

  it('restores the account backup when a colliding key belongs to the other account', async () => {
    const [jid, foreignJid] = COLLIDING_JIDS
    const foreign = await generateLegacyKey(foreignJid)
    const legacy = await openRawDatabase(AMBIGUOUS_LEGACY_NAME, { [PRIVATE_KEY]: foreign })
    legacy.close()
    const backend = new IndexedDBStorageBackend(jid)
    const { ctx, published } = makeContext(jid)
    const writer = new WebOpenPGPPlugin(jid)
    const reader = new WebOpenPGPPlugin(jid)
    try {
      await writer.init({ ...ctx, storage: createPluginStorage(new InMemoryStorageBackend(), `e2ee/${OPENPGP_DESCRIPTOR.id}`) })
      await writer.unlock(PASSPHRASE)
      const fingerprint = await writer.getLocalFingerprint()
      await writer.backupSecretKey(PASSPHRASE)
      await writer.shutdown()

      await reader.init({ ...ctx, storage: createPluginStorage(backend, `e2ee/${OPENPGP_DESCRIPTOR.id}`) })
      const previousPublications = published.length
      await expect(reader.unlock(PASSPHRASE, null, true)).rejects.toMatchObject({ code: 'wrong-passphrase' })
      expect(published).toHaveLength(previousPublications)
      await expect(reader.unlock(PASSPHRASE)).resolves.toEqual({ recovered: true })
      expect(await reader.getLocalFingerprint()).toBe(fingerprint)
      expect(await readLegacyRecords(AMBIGUOUS_LEGACY_NAME)).toEqual([foreign])
    } finally {
      await Promise.all([writer.shutdown(), reader.shutdown()])
    }
  }, 20_000)

  it('offers file recovery without generating a replacement when no usable legacy key or backup exists', async () => {
    const [jid] = COLLIDING_JIDS
    const legacy = await openRawDatabase(AMBIGUOUS_LEGACY_NAME, { [PRIVATE_KEY]: encode('malformed') })
    legacy.close()
    const backend = new IndexedDBStorageBackend(jid)
    const { ctx, published } = makeContext(jid, { storage: createPluginStorage(backend, `e2ee/${OPENPGP_DESCRIPTOR.id}`) })
    const plugin = new WebOpenPGPPlugin(jid)
    try {
      await plugin.init(ctx)
      await expect(plugin.unlock(PASSPHRASE)).rejects.toBeInstanceOf(NoRecoveryAvailableError)
      expect(published).toEqual([])
      const key = await generateLegacyKey(jid)
      const fingerprint = (await readPrivateKey({ armoredKey: new TextDecoder().decode(key) })).getFingerprint()
      await expect(plugin.importKeyFromFile(new TextDecoder().decode(key), PASSPHRASE)).resolves.toMatchObject({ fingerprint })
      expect(await plugin.getLocalFingerprint()).toBe(fingerprint)
      expect(await readLegacyRecords(AMBIGUOUS_LEGACY_NAME)).toEqual([encode('malformed')])
    } finally {
      await plugin.shutdown()
    }
  })

  it('uses existing scoped storage without falling back to a legacy database that appeared later', async () => {
    const scopedKey = new Uint8Array([1])
    await new IndexedDBStorageBackend(COLLIDING_JIDS[0]).put(PRIVATE_KEY, scopedKey)
    const legacyKey = new Uint8Array([2])
    const legacy = await openRawDatabase(AMBIGUOUS_LEGACY_NAME, { [PRIVATE_KEY]: legacyKey })
    legacy.close()

    expect(await new IndexedDBStorageBackend(COLLIDING_JIDS[0]).get(PRIVATE_KEY)).toEqual(scopedKey)
    await expect(new IndexedDBStorageBackend(COLLIDING_JIDS[1]).get(PRIVATE_KEY)).rejects.toMatchObject({ code: 'key-locked' })
    expect(await readLegacyRecords(AMBIGUOUS_LEGACY_NAME)).toEqual([legacyKey])
  })

  it.each(['put', 'delete'] as const)('%s resolves only after the transaction completes', async (operation) => {
    const backend = new IndexedDBStorageBackend('alice@example.com')
    await backend.open()
    const events: string[] = []
    observeNextTransaction((tx) => {
      tx.addEventListener('success', () => events.push('request success'), true)
      tx.addEventListener('complete', () => events.push('transaction complete'))
    })

    if (operation === 'put') await backend.put(PRIVATE_KEY, new Uint8Array([1]))
    else await backend.delete(PRIVATE_KEY)
    events.push('resolved')

    expect(events).toEqual(['request success', 'transaction complete', 'resolved'])
  })

  it.each(['put', 'delete'] as const)('%s rejects if the transaction aborts after request success', async (operation) => {
    const backend = new IndexedDBStorageBackend('alice@example.com')
    const original = new Uint8Array([1])
    await backend.put(PRIVATE_KEY, original)
    observeNextTransaction((tx) => {
      tx.addEventListener('success', () => tx.abort(), true)
    })

    const write = operation === 'put' ? backend.put(PRIVATE_KEY, new Uint8Array([2])) : backend.delete(PRIVATE_KEY)
    await expect(write).rejects.toMatchObject({ name: 'AbortError' })
    expect(await backend.get(PRIVATE_KEY)).toEqual(original)
  })

  it('preserves the exact bytes of binary values (no encoding side-effects)', async () => {
    const backend = new IndexedDBStorageBackend('alice@example.com')
    await backend.open()

    const original = new Uint8Array([0, 1, 2, 254, 255, 128, 0xff, 0xab, 0xcd])
    await backend.put('binary', original)

    const got = await backend.get('binary')
    expect(got).not.toBeNull()
    expect(Array.from(got!)).toEqual(Array.from(original))
  })

  it('does not block another tab upgrading the database after concurrent opens', async () => {
    const backend = new IndexedDBStorageBackend(COLLIDING_JIDS[0])
    await Promise.all([backend.open(), backend.open()])
    await backend.put(PRIVATE_KEY, new Uint8Array([1]))

    const upgraded = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open(SCOPED_NAME, 2)
      request.onsuccess = () => resolve(request.result)
      request.onerror = () => reject(request.error)
    })

    expect(upgraded.version).toBe(2)
    upgraded.close()
    expect(await backend.get(PRIVATE_KEY)).toEqual(new Uint8Array([1]))
  })

  it('reopens after another tab deletes the database', async () => {
    const backend = new IndexedDBStorageBackend('alice@example.com')
    await backend.open()
    await backend.put('identity', new Uint8Array([1, 2, 3]))

    await new Promise<void>((resolve, reject) => {
      const request = indexedDB.deleteDatabase(UNAMBIGUOUS_LEGACY_NAME)
      request.onsuccess = () => resolve()
      request.onerror = () => reject(request.error)
    })

    expect(await backend.get('identity')).toBeNull()
    await backend.put('identity', new Uint8Array([4]))
    expect(await backend.get('identity')).toEqual(new Uint8Array([4]))
  })
})
