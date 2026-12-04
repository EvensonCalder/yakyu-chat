import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import type { PluginContext, StorageBackend, PEPItem, XMLElementData } from '@fluux/sdk'
import { E2EEPluginError } from '@fluux/sdk'
import * as wasm from '@fluux/sequoia-wasm'
import { WebOpenPGPPlugin } from './WebOpenPGPPlugin'
import { deleteOwnKey } from './deleteOwnKey'
import { setSessionPassphrase, clearSessionPassphrase } from './webPassphraseStore'
import { toXep0373Fingerprint } from './fingerprintCompare'
import { mergePublicKeysList } from './oxPublicKeysList'

function armorToRawBase64(armored: string): string {
  const normalized = armored.replace(/\r\n/g, '\n')
  const blankIdx = normalized.indexOf('\n\n')
  const body = (blankIdx >= 0 ? normalized.slice(blankIdx + 2) : normalized)
    .split('\n')
    .filter((line) => line && !line.startsWith('=') && !line.startsWith('-----END '))
    .join('')
  return body
}

class InMemoryStorage implements StorageBackend {
  readonly data = new Map<string, Uint8Array>()
  async get(key: string) {
    return this.data.get(key) ?? null
  }
  async put(key: string, value: Uint8Array) {
    this.data.set(key, new Uint8Array(value))
  }
  async delete(key: string) {
    this.data.delete(key)
  }
  async list(prefix?: string) {
    return [...this.data.keys()].filter((k) => !prefix || k.startsWith(prefix))
  }
  async clear() {
    this.data.clear()
  }
}

function makeMockCtx(
  jid: string,
  storage = new InMemoryStorage(),
  pep = new Map<string, PEPItem[]>(),
) {
  const pepKey = (target: string, node: string) => `${target}::${node}`
  const ctx: PluginContext = {
    account: { jid },
    storage,
    reportSecurityContextUpdate: () => {},
    logger: {
      debug: () => {},
      info: () => {},
      warn: () => {},
      error: () => {},
    },
    xmpp: {
      queryDisco: async () => ({
        features: ['http://jabber.org/protocol/pubsub#publish-options'],
        identities: [{ category: 'pubsub', type: 'pep' }],
      }),
      queryPEP: async (target: string, node: string) => pep.get(pepKey(target, node)) ?? [],
      publishPEP: async (
        node: string,
        item: { id: string; payload: XMLElementData },
      ) => {
        pep.set(pepKey(jid, node), [{ id: item.id, payload: item.payload }])
      },
      retractPEP: async (node: string, itemId: string) => {
        const list = pep.get(pepKey(jid, node)) ?? []
        pep.set(
          pepKey(jid, node),
          list.filter((i) => i.id !== itemId),
        )
      },
      deletePEP: async (node: string) => {
        pep.delete(pepKey(jid, node))
      },
      subscribePEP: () => () => {},
    } as unknown as PluginContext['xmpp'],
  }
  return { ctx, storage, pep, pepKey }
}

function makePublicKeyDataPayload(publicArmored: string): XMLElementData {
  return {
    name: 'pubkey',
    attrs: { xmlns: 'urn:xmpp:openpgp:0' },
    children: [
      {
        name: 'data',
        attrs: {},
        children: [armorToRawBase64(publicArmored)],
      },
    ],
  }
}

describe('PQC upgrade, server published keys manager, and anti-downgrade (TDD Milestone 4)', () => {
  beforeEach(() => {
    clearSessionPassphrase()
    localStorage.clear()
  })
  afterEach(() => {
    clearSessionPassphrase()
    localStorage.clear()
  })

  it('upgrades a classical v4 primary key to v6 PQC, demotes v4 to decrypt-only vault, and replaces PEP publication', async () => {
    const { ctx, storage, pep, pepKey } = makeMockCtx('alice@example.com')
    const pass = 'alice-upgrade-pass'
    setSessionPassphrase(pass)

    // Seed an existing classical v4 primary key in IndexedDB storage (as an upgrading user has)
    const v4Key = await wasm.generateKey('xmpp:alice@example.com', 'v4-cv25519')
    const v4Fp = toXep0373Fingerprint(v4Key.fingerprint)
    const lockedV4 = await wasm.lockSecretKey(v4Key.secretArmored, pass)
    await storage.put('private-key', new TextEncoder().encode(lockedV4))

    // Seed Bob (classical or PQC) who sent an old message encrypted to Alice's v4 key
    const bobKey = await wasm.generateKey('xmpp:bob@example.com', 'v6-pqc')
    const bobFp = toXep0373Fingerprint(bobKey.fingerprint)
    pep.set(pepKey('bob@example.com', `urn:xmpp:openpgp:0:public-keys:${bobFp}`), [
      { id: '2026-01-01T00:00:00Z', payload: makePublicKeyDataPayload(bobKey.publicArmored) },
    ])
    pep.set(pepKey('bob@example.com', 'urn:xmpp:openpgp:0:public-keys'), [
      {
        id: 'current',
        payload: mergePublicKeysList({
          existing: [],
          own: { fingerprint: bobFp, date: '2026-01-01T00:00:00Z' },
        }),
      },
    ])
    const oldCiphertext = await wasm.encryptAndSign(
      bobKey.secretArmored,
      [v4Key.publicArmored],
      'historical v4 message',
    )

    const plugin = new WebOpenPGPPlugin()
    await plugin.init(ctx)
    const before = await plugin.ensureIdentity()
    expect(before.fingerprint.toUpperCase()).toBe(v4Fp)
    expect(plugin.isOwnKeyPostQuantum()).toBe(false)

    // Pre-upgrade PEP advertises the v4 key
    expect(pep.get(pepKey('alice@example.com', `urn:xmpp:openpgp:0:public-keys:${v4Fp}`))).toHaveLength(1)

    // Record a peer trust decision and wait for the initial trust-state seal under the old v4 key
    await plugin.probePeer('bob@example.com')
    await plugin.setIdentityTrust('bob@example.com', toXep0373Fingerprint(bobKey.fingerprint), 'verified')
    await new Promise((r) => setTimeout(r, 600))
    expect(plugin.getTrustState().status).toBe('sealed')

    // Execute PQC upgrade — trust state must stay sealed (never show compromised red banner)
    const upgraded = await plugin.upgradeToPostQuantum()
    await new Promise((r) => setTimeout(r, 150))
    expect(plugin.getTrustState().status).toBe('sealed')
    const newFp = toXep0373Fingerprint(upgraded.fingerprint)
    expect(newFp).not.toBe(v4Fp)
    expect(newFp.length).toBe(64)
    expect(plugin.isOwnKeyPostQuantum()).toBe(true)
    expect(plugin.getOwnKeyInfo()?.primaryAlgorithm).toBe('ML-DSA-65+Ed25519')

    // Old v4 key is safely archived in the decrypt-only vault
    const vault = await plugin.listDecryptOnlyKeys()
    expect(vault.map((k) => k.fingerprint.toUpperCase())).toEqual([v4Fp])
    expect(vault[0].isPostQuantum).toBe(false)

    // PEP now advertises the new v6 PQC key and dropped/retracted the old v4 key
    const serverKeys = await plugin.listServerPublishedKeys()
    expect(serverKeys.map((k) => k.fingerprint.toUpperCase())).toEqual([newFp])
    expect(serverKeys[0].isLocalPrimary).toBe(true)
    expect(serverKeys[0].isPostQuantum).toBe(true)
    expect(pep.get(pepKey('alice@example.com', `urn:xmpp:openpgp:0:public-keys:${v4Fp}`)) ?? []).toHaveLength(0)

    // Historical message encrypted to the old v4 key still decrypts seamlessly!
    const decrypted = await (plugin as unknown as {
      decryptWithOwnKey(jid: string, ct: string, senders: string[]): Promise<{ plaintext: string; decryptedWithPqc?: boolean }>
    }).decryptWithOwnKey('alice@example.com', oldCiphertext, [bobKey.publicArmored])
    expect(decrypted.plaintext).toBe('historical v4 message')
    expect(decrypted.decryptedWithPqc).toBe(false)

    // Calling upgradeToPostQuantum() again is idempotent
    const second = await plugin.upgradeToPostQuantum()
    expect(toXep0373Fingerprint(second.fingerprint)).toBe(newFp)

    // Promote the archived v4 key back to primary — demotes PQC key into vault,
    // updates PEP, and keeps trust state sealed (never compromised)!
    const switchedBack = await plugin.promoteDecryptOnlyKeyToPrimary(v4Fp)
    expect(toXep0373Fingerprint(switchedBack.fingerprint)).toBe(v4Fp)
    await new Promise((r) => setTimeout(r, 150))
    expect(plugin.getTrustState().status).toBe('sealed')
    expect(plugin.isOwnKeyPostQuantum()).toBe(false)
    const vaultAfterSwitch = await plugin.listDecryptOnlyKeys()
    expect(vaultAfterSwitch.map((k) => k.fingerprint.toUpperCase())).toEqual([newFp])
    const serverKeysAfterSwitch = await plugin.listServerPublishedKeys()
    expect(serverKeysAfterSwitch.map((k) => k.fingerprint.toUpperCase())).toEqual([v4Fp])
  }, 30_000)

  it('lists all server-published PEP public keys and allows retracting stale keys while protecting local primary', async () => {
    const { ctx, pep, pepKey } = makeMockCtx('alice@example.com')
    setSessionPassphrase('alice-server-keys-pass')
    const plugin = new WebOpenPGPPlugin()
    await plugin.init(ctx)
    const own = await plugin.ensureIdentity()
    const ownFp = toXep0373Fingerprint(own.fingerprint)

    // Simulate a stale v4 key and an orphan fingerprint (no data node) left on PEP from older devices
    const staleV4 = await wasm.generateKey('xmpp:alice@example.com', 'v4-cv25519')
    const staleFp = toXep0373Fingerprint(staleV4.fingerprint)
    const orphanFp = '0123456789ABCDEF0123456789ABCDEF01234567'

    pep.set(pepKey('alice@example.com', `urn:xmpp:openpgp:0:public-keys:${staleFp}`), [
      { id: '2025-01-01T00:00:00Z', payload: makePublicKeyDataPayload(staleV4.publicArmored) },
    ])
    const existingList = pep.get(pepKey('alice@example.com', 'urn:xmpp:openpgp:0:public-keys')) ?? []
    let merged = mergePublicKeysList({
      existing: existingList,
      own: { fingerprint: staleFp, date: '2025-01-01T00:00:00Z' },
    })
    merged = mergePublicKeysList({
      existing: [{ id: 'current', payload: merged }],
      own: { fingerprint: orphanFp, date: '2024-01-01T00:00:00Z' },
    })
    pep.set(pepKey('alice@example.com', 'urn:xmpp:openpgp:0:public-keys'), [
      { id: 'current', payload: merged },
    ])

    const listed = await plugin.listServerPublishedKeys()
    expect(listed).toHaveLength(3)

    const ownEntry = listed.find((k) => k.fingerprint.toUpperCase() === ownFp)
    const staleEntry = listed.find((k) => k.fingerprint.toUpperCase() === staleFp)
    const orphanEntry = listed.find((k) => k.fingerprint.toUpperCase() === orphanFp)

    expect(ownEntry).toMatchObject({
      isLocalPrimary: true,
      isPostQuantum: true,
      dataNodePresent: true,
    })
    expect(staleEntry).toMatchObject({
      isLocalPrimary: false,
      isPostQuantum: false,
      version: 4,
      dataNodePresent: true,
    })
    expect(orphanEntry).toMatchObject({
      isLocalPrimary: false,
      isPostQuantum: false,
      dataNodePresent: false,
    })

    // Retracting active local primary is refused
    await expect(plugin.retractServerPublishedKey(ownFp)).rejects.toBeInstanceOf(E2EEPluginError)

    // Retracting stale v4 key drops it from the metadata list and clears its data node
    await plugin.retractServerPublishedKey(staleFp)
    expect(pep.get(pepKey('alice@example.com', `urn:xmpp:openpgp:0:public-keys:${staleFp}`)) ?? []).toHaveLength(0)

    const afterRetract = await plugin.listServerPublishedKeys()
    expect(afterRetract.map((k) => k.fingerprint.toUpperCase()).sort()).toEqual([orphanFp, ownFp].sort())
  }, 30_000)

  it('blocks silent PQC-to-classical downgrade for a pinned PQC peer until explicitly cleared', async () => {
    const sharedPep = new Map<string, PEPItem[]>()
    const { ctx: aliceCtx, pepKey } = makeMockCtx('alice@example.com', new InMemoryStorage(), sharedPep)
    setSessionPassphrase('alice-downgrade-pass')

    const bobPqc = await wasm.generateKey('xmpp:bob@example.com', 'v6-pqc')
    const bobV4 = await wasm.generateKey('xmpp:bob@example.com', 'v4-cv25519')
    const bobPqcFp = toXep0373Fingerprint(bobPqc.fingerprint)
    const bobV4Fp = toXep0373Fingerprint(bobV4.fingerprint)

    // Initially Bob advertises his PQC key
    sharedPep.set(pepKey('bob@example.com', `urn:xmpp:openpgp:0:public-keys:${bobPqcFp}`), [
      { id: '2026-01-01T00:00:00Z', payload: makePublicKeyDataPayload(bobPqc.publicArmored) },
    ])
    sharedPep.set(pepKey('bob@example.com', 'urn:xmpp:openpgp:0:public-keys'), [
      {
        id: 'current',
        payload: mergePublicKeysList({
          existing: [],
          own: { fingerprint: bobPqcFp, date: '2026-01-01T00:00:00Z' },
        }),
      },
    ])

    const plugin = new WebOpenPGPPlugin()
    await plugin.init(aliceCtx)
    await plugin.ensureIdentity()
    const handle = await plugin.openConversation({ kind: 'direct', peer: 'bob@example.com' })

    // First send to Bob succeeds with PQC and pins Bob as PQC-capable
    const ct1 = await plugin.encrypt(handle, new TextEncoder().encode('hello pqc bob'))
    expect(ct1).toBeTruthy()
    expect(plugin.getPeerEncryptionStrength('bob@example.com')).toBe('post-quantum')

    // Now an attacker / downgrade replaces Bob's PEP list with ONLY a classical v4 key
    sharedPep.set(pepKey('bob@example.com', `urn:xmpp:openpgp:0:public-keys:${bobV4Fp}`), [
      { id: '2026-01-02T00:00:00Z', payload: makePublicKeyDataPayload(bobV4.publicArmored) },
    ])
    sharedPep.set(pepKey('bob@example.com', 'urn:xmpp:openpgp:0:public-keys'), [
      {
        id: 'current',
        payload: mergePublicKeysList({
          existing: [],
          own: { fingerprint: bobV4Fp, date: '2026-01-02T00:00:00Z' },
        }),
      },
    ])

    // PEP notification arrives that Bob's keys changed -> triggers live refetch
    plugin.onPeerKeysChanged('bob@example.com')
    await new Promise((r) => setTimeout(r, 50))
    await expect(
      plugin.encrypt(handle, new TextEncoder().encode('should fail downgrade')),
    ).rejects.toMatchObject({
      code: 'pqc-downgrade',
    })

    // After user explicitly acknowledges & clears the PQC pin, sending succeeds with classical fallback
    plugin.clearPeerPostQuantumPin('bob@example.com')
    const ct2 = await plugin.encrypt(
      handle,
      new TextEncoder().encode('allowed after explicit override'),
    )
    expect(ct2).toBeTruthy()
    expect(plugin.getPeerEncryptionStrength('bob@example.com')).toBe('classical')
  }, 30_000)

  it('rotatePrimaryKey archives current key to decrypt-only, generates new PQC primary, keeps trust sealed, and targeted delete never wipes other keys', async () => {
    const { ctx, pep, pepKey } = makeMockCtx('alice@example.com')
    setSessionPassphrase('alice-rotate-delete-pass')

    const bobKey = await wasm.generateKey('xmpp:bob@example.com', 'v6-pqc')
    const bobFp = toXep0373Fingerprint(bobKey.fingerprint)
    pep.set(pepKey('bob@example.com', `urn:xmpp:openpgp:0:public-keys:${bobFp}`), [
      { id: '2026-01-01T00:00:00Z', payload: makePublicKeyDataPayload(bobKey.publicArmored) },
    ])
    pep.set(pepKey('bob@example.com', 'urn:xmpp:openpgp:0:public-keys'), [
      {
        id: 'current',
        payload: mergePublicKeysList({
          existing: [],
          own: { fingerprint: bobFp, date: '2026-01-01T00:00:00Z' },
        }),
      },
    ])

    const plugin = new WebOpenPGPPlugin()
    await plugin.init(ctx)
    const getOwnPub = () =>
      (plugin as unknown as { ownBundle?: { publicArmored: string } }).ownBundle!.publicArmored

    const k1 = await plugin.ensureIdentity()
    const k1Fp = toXep0373Fingerprint(k1.fingerprint)
    const k1Pub = getOwnPub()
    const ct1 = await wasm.encryptAndSign(bobKey.secretArmored, [k1Pub], 'msg-for-k1')

    await plugin.probePeer('bob@example.com')
    await plugin.setIdentityTrust('bob@example.com', bobFp, 'verified')
    await new Promise((r) => setTimeout(r, 600))
    expect(plugin.getTrustState().status).toBe('sealed')

    // Rotate 1: k1 -> archive, fresh k2 -> primary, trust stays sealed!
    const k2 = await plugin.rotatePrimaryKey()
    const k2Fp = toXep0373Fingerprint(k2.fingerprint)
    expect(k2Fp).not.toBe(k1Fp)
    await new Promise((r) => setTimeout(r, 150))
    expect(plugin.getTrustState().status).toBe('sealed')
    expect((await plugin.listDecryptOnlyKeys()).map((k) => k.fingerprint.toUpperCase())).toEqual([k1Fp])
    const k2Pub = getOwnPub()
    const ct2 = await wasm.encryptAndSign(bobKey.secretArmored, [k2Pub], 'msg-for-k2')

    // Rotate 2: k2 -> archive (k1 stays archived too), fresh k3 -> primary!
    const k3 = await plugin.rotatePrimaryKey()
    const k3Fp = toXep0373Fingerprint(k3.fingerprint)
    expect(k3Fp).not.toBe(k2Fp)
    const k3Pub = getOwnPub()
    const ct3 = await wasm.encryptAndSign(bobKey.secretArmored, [k3Pub], 'msg-for-k3')
    expect((await plugin.listDecryptOnlyKeys()).map((k) => k.fingerprint.toUpperCase()).sort()).toEqual(
      [k1Fp, k2Fp].sort(),
    )

    // Defence in depth: full deleteOwnKey MUST REFUSE while archived keys exist!
    await expect(
      deleteOwnKey(plugin, { deleteBackup: false, unregister: async () => {} }),
    ).rejects.toThrow(/archived decrypt-only keys exist/)

    // Targeted primary deletion: delete ONLY k3 and promote k1; k2 stays archived!
    const deleted = await plugin.deletePrimaryKeyPromotingSecondary(k1Fp)
    expect(toXep0373Fingerprint(deleted.deletedFingerprint)).toBe(k3Fp)
    expect(toXep0373Fingerprint(deleted.promotedFingerprint)).toBe(k1Fp)
    await new Promise((r) => setTimeout(r, 150))
    expect(plugin.getTrustState().status).toBe('sealed')
    expect(toXep0373Fingerprint(plugin.getOwnFingerprint()!)).toBe(k1Fp)
    expect((await plugin.listDecryptOnlyKeys()).map((k) => k.fingerprint.toUpperCase())).toEqual([k2Fp])

    // Server PEP now advertises k1 and dropped k3
    const serverKeys = await plugin.listServerPublishedKeys()
    expect(serverKeys.map((k) => k.fingerprint.toUpperCase())).toEqual([k1Fp])

    // k1 and k2 messages remain decryptable; deleted k3 cannot be decrypted
    const dec = (plugin as unknown as {
      decryptWithOwnKey(jid: string, ct: string, senders: string[]): Promise<{ plaintext: string }>
    })
    expect((await dec.decryptWithOwnKey('alice@example.com', ct1, [bobKey.publicArmored])).plaintext).toBe('msg-for-k1')
    expect((await dec.decryptWithOwnKey('alice@example.com', ct2, [bobKey.publicArmored])).plaintext).toBe('msg-for-k2')
    await expect(dec.decryptWithOwnKey('alice@example.com', ct3, [bobKey.publicArmored])).rejects.toThrow()
  }, 30_000)

  it('retractPublicKeys removes ONLY own fingerprint and preserves other devices keys on PEP', async () => {
    const { ctx, pep, pepKey } = makeMockCtx('alice@example.com')
    setSessionPassphrase('alice-retract-pass')
    const plugin = new WebOpenPGPPlugin()
    await plugin.init(ctx)
    const own = await plugin.ensureIdentity()
    const ownFp = toXep0373Fingerprint(own.fingerprint)

    // Another device also published a key on Alice's PEP public-keys list
    const otherKey = await wasm.generateKey('xmpp:alice@example.com', 'v4-cv25519')
    const otherFp = toXep0373Fingerprint(otherKey.fingerprint)
    pep.set(pepKey('alice@example.com', `urn:xmpp:openpgp:0:public-keys:${otherFp}`), [
      { id: '2026-01-01T00:00:00Z', payload: makePublicKeyDataPayload(otherKey.publicArmored) },
    ])
    const existingList = pep.get(pepKey('alice@example.com', 'urn:xmpp:openpgp:0:public-keys')) ?? []
    const merged = mergePublicKeysList({
      existing: existingList,
      own: { fingerprint: otherFp, date: '2026-01-01T00:00:00Z' },
    })
    pep.set(pepKey('alice@example.com', 'urn:xmpp:openpgp:0:public-keys'), [
      { id: 'current', payload: merged },
    ])

    await plugin.retractPublicKeys()

    // Own data node retracted; other device's entry & data node MUST remain intact!
    expect(pep.get(pepKey('alice@example.com', `urn:xmpp:openpgp:0:public-keys:${ownFp}`)) ?? []).toHaveLength(0)
    expect(pep.get(pepKey('alice@example.com', `urn:xmpp:openpgp:0:public-keys:${otherFp}`))).toHaveLength(1)
    const remaining = await plugin.listServerPublishedKeys()
    expect(remaining.map((k) => k.fingerprint.toUpperCase())).toEqual([otherFp])
  }, 30_000)

  it('restoreSecretKey with a different key auto-archives local primary into decrypt-only, keeps trust sealed, and single-key export isolates that key', async () => {
    const sharedPep = new Map<string, PEPItem[]>()
    const { ctx: ctxA, pepKey } = makeMockCtx('alice@example.com', new InMemoryStorage(), sharedPep)
    setSessionPassphrase('device-a-pass')

    const bobKey = await wasm.generateKey('xmpp:bob@example.com', 'v6-pqc')
    const bobFp = toXep0373Fingerprint(bobKey.fingerprint)
    sharedPep.set(pepKey('bob@example.com', `urn:xmpp:openpgp:0:public-keys:${bobFp}`), [
      { id: '2026-01-01T00:00:00Z', payload: makePublicKeyDataPayload(bobKey.publicArmored) },
    ])
    sharedPep.set(pepKey('bob@example.com', 'urn:xmpp:openpgp:0:public-keys'), [
      {
        id: 'current',
        payload: mergePublicKeysList({
          existing: [],
          own: { fingerprint: bobFp, date: '2026-01-01T00:00:00Z' },
        }),
      },
    ])

    // Device A creates a server backup for serverKey
    const pluginA = new WebOpenPGPPlugin()
    await pluginA.init(ctxA)
    const serverKey = await pluginA.ensureIdentity()
    const serverFp = toXep0373Fingerprint(serverKey.fingerprint)
    await pluginA.backupSecretKey('ABCD-EFGH-JKLM-NPQR-STUV-WXYZ')

    // Device B starts with its OWN distinct local key and sealed trust state
    const { ctx: ctxB } = makeMockCtx('alice@example.com', new InMemoryStorage(), sharedPep)
    const localKey = await wasm.generateKey('xmpp:alice@example.com', 'v6-pqc')
    const localFp = toXep0373Fingerprint(localKey.fingerprint)
    const lockedLocal = await wasm.lockSecretKey(localKey.secretArmored, 'device-b-pass')
    await ctxB.storage.put('private-key', new TextEncoder().encode(lockedLocal))
    setSessionPassphrase('device-b-pass')

    const pluginB = new WebOpenPGPPlugin()
    await pluginB.init(ctxB)
    const localBefore = await pluginB.ensureIdentity()
    expect(toXep0373Fingerprint(localBefore.fingerprint)).toBe(localFp)
    const localCt = await wasm.encryptAndSign(bobKey.secretArmored, [localKey.publicArmored], 'before-server-restore')

    await pluginB.probePeer('bob@example.com')
    await pluginB.setIdentityTrust('bob@example.com', bobFp, 'verified')
    await new Promise((r) => setTimeout(r, 600))
    expect(pluginB.getTrustState().status).toBe('sealed')

    // Restore serverKey on Device B -> localKey MUST be auto-archived into decrypt-only!
    const restored = await pluginB.restoreSecretKey('ABCD-EFGH-JKLM-NPQR-STUV-WXYZ')
    expect('fingerprint' in restored && toXep0373Fingerprint(restored.fingerprint)).toBe(serverFp)
    await new Promise((r) => setTimeout(r, 150))
    expect(pluginB.getTrustState().status).toBe('sealed')

    const vault = await pluginB.listDecryptOnlyKeys()
    expect(vault.map((k) => k.fingerprint.toUpperCase())).toEqual([localFp])

    // Message encrypted to Device B's previous local key still decrypts seamlessly!
    const dec = pluginB as unknown as {
      decryptWithOwnKey(jid: string, ct: string, senders: string[]): Promise<{ plaintext: string }>
      buildSingleKeyExportArmor(fp: string, pp: string): Promise<string>
    }
    expect((await dec.decryptWithOwnKey('alice@example.com', localCt, [bobKey.publicArmored])).plaintext).toBe(
      'before-server-restore',
    )

    // Single-key export of the archived localKey exports ONLY localKey (not serverKey)!
    const singleArmor = await dec.buildSingleKeyExportArmor(localFp, 'WXYZ-STUV-NPQR-JKLM-EFGH-ABCD')
    const decryptedSingle = await wasm.backupDecryptAll(singleArmor, 'WXYZ-STUV-NPQR-JKLM-EFGH-ABCD')
    expect(decryptedSingle.map((k) => toXep0373Fingerprint(k.fingerprint))).toEqual([localFp])
  }, 30_000)
})
