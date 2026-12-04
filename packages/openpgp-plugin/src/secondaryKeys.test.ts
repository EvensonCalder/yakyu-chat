import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import type { PluginContext, StorageBackend, PEPItem, XMLElementData } from '@fluux/sdk'
import * as wasm from '@fluux/sequoia-wasm'
import { WebOpenPGPPlugin } from './WebOpenPGPPlugin'
import { setSessionPassphrase, clearSessionPassphrase } from './webPassphraseStore'
import { toXep0373Fingerprint } from './fingerprintCompare'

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

function makeMockCtx(jid: string, storage = new InMemoryStorage(), pep = new Map<string, PEPItem[]>()) {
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
      publishPEP: async (node: string, itemId: string, payload: XMLElementData) => {
        pep.set(pepKey(jid, node), [{ id: itemId, payload }])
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

class ExposedWebPlugin extends WebOpenPGPPlugin {
  callEnsureKeyMaterial(jid: string) {
    return this.ensureKeyMaterial(jid)
  }
  callDecrypt(jid: string, ct: string, senders: string[]) {
    return this.decryptWithOwnKey(jid, ct, senders)
  }
  callEncrypt(jid: string, recipients: string[], pt: string) {
    return this.encryptToRecipients(jid, recipients, pt)
  }
  callBackupEncrypt(jid: string, pp: string) {
    return this.backupEncrypt(jid, pp)
  }
  callBackupImport(jid: string, msg: string, pp: string) {
    return this.backupImport(jid, msg, pp)
  }
}

describe('Decrypt-only secondary key vault (TDD Milestone 3)', () => {
  beforeEach(() => clearSessionPassphrase())
  afterEach(() => clearSessionPassphrase())

  it('imports multiple legacy v4 keys as decrypt-only without changing primary or advertising them', async () => {
    const { ctx, pep, pepKey } = makeMockCtx('alice@example.com')
    setSessionPassphrase('alice-session-pass')
    const plugin = new ExposedWebPlugin()
    await plugin.init(ctx)
    const primary = await plugin.callEnsureKeyMaterial('alice@example.com')
    expect(primary.isPostQuantum).toBe(true)

    // Create two legacy v4 keys (simulating historical v4 keys from older devices)
    const legacy1 = await wasm.generateKey('xmpp:alice@example.com', 'v4-cv25519')
    const legacy2 = await wasm.generateKey('xmpp:alice@example.com', 'v4-cv25519')
    const lockedLegacy1 = await wasm.lockSecretKey(legacy1.secretArmored, 'legacy-pass-1')
    const backupLegacy2 = await wasm.backupEncrypt([legacy2.secretArmored], 'legacy-pass-2', false)

    // Import both into the decrypt-only vault
    const added1 = await plugin.importDecryptOnlyKey(lockedLegacy1, 'legacy-pass-1')
    expect(added1).toHaveLength(1)
    expect(toXep0373Fingerprint(added1[0].fingerprint)).toBe(toXep0373Fingerprint(legacy1.fingerprint))
    expect(added1[0].isPostQuantum).toBe(false)

    const added2 = await plugin.importDecryptOnlyKey(backupLegacy2, 'legacy-pass-2')
    expect(added2).toHaveLength(1)
    expect(toXep0373Fingerprint(added2[0].fingerprint)).toBe(toXep0373Fingerprint(legacy2.fingerprint))

    // Vault lists both secondary keys, primary is UNCHANGED, PEP only advertises primary!
    const vault = await plugin.listDecryptOnlyKeys()
    expect(vault).toHaveLength(2)
    expect(plugin.getOwnFingerprint()?.toUpperCase()).toBe(primary.fingerprint.toUpperCase())

    const metaItems = pep.get(pepKey('alice@example.com', 'urn:xmpp:openpgp:0:public-keys')) ?? []
    const metaPayload = JSON.stringify(metaItems)
    expect(metaPayload).toContain(primary.fingerprint.toUpperCase())
    expect(metaPayload).not.toContain(legacy1.fingerprint.toUpperCase())
    expect(metaPayload).not.toContain(legacy2.fingerprint.toUpperCase())

    // Decrypt messages encrypted to legacy1, legacy2, AND primary!
    const bob = await wasm.generateKey('xmpp:bob@example.com', 'v4-cv25519')
    const ctLegacy1 = await wasm.encryptAndSign(bob.secretArmored, [legacy1.publicArmored], 'old history 1')
    const ctLegacy2 = await wasm.encryptAndSign(bob.secretArmored, [legacy2.publicArmored], 'old history 2')
    const ctPrimary = await wasm.encryptAndSign(bob.secretArmored, [primary.publicArmored], 'new pqc msg')

    const d1 = await plugin.callDecrypt('alice@example.com', ctLegacy1, [bob.publicArmored])
    expect(d1.plaintext).toBe('old history 1')
    expect(d1.signatureVerified).toBe(true)
    expect(d1.decryptedByFingerprint?.toUpperCase()).toBe(legacy1.fingerprint.toUpperCase())
    expect(d1.decryptedWithPqc).toBe(false)

    const d2 = await plugin.callDecrypt('alice@example.com', ctLegacy2, [bob.publicArmored])
    expect(d2.plaintext).toBe('old history 2')
    expect(d2.decryptedByFingerprint?.toUpperCase()).toBe(legacy2.fingerprint.toUpperCase())

    const dp = await plugin.callDecrypt('alice@example.com', ctPrimary, [bob.publicArmored])
    expect(dp.plaintext).toBe('new pqc msg')
    expect(dp.decryptedByFingerprint?.toUpperCase()).toBe(primary.fingerprint.toUpperCase())
    expect(dp.decryptedWithPqc).toBe(true)

    // Removing legacy1 stops decrypting legacy1 while legacy2 and primary continue working!
    await plugin.removeDecryptOnlyKey(legacy1.fingerprint)
    expect(await plugin.listDecryptOnlyKeys()).toHaveLength(1)
    await expect(
      plugin.callDecrypt('alice@example.com', ctLegacy1, [bob.publicArmored]),
    ).rejects.toThrow()
    const d2Again = await plugin.callDecrypt('alice@example.com', ctLegacy2, [bob.publicArmored])
    expect(d2Again.plaintext).toBe('old history 2')
  }, 30_000)

  it('persists decrypt-only keys across session reload and bundles them into XEP-0373 §5 backup', async () => {
    const storage = new InMemoryStorage()
    const { ctx } = makeMockCtx('alice@example.com', storage)
    setSessionPassphrase('session-pp')
    const plugin1 = new ExposedWebPlugin()
    await plugin1.init(ctx)
    const primary = await plugin1.callEnsureKeyMaterial('alice@example.com')

    const legacy = await wasm.generateKey('xmpp:alice@example.com', 'v4-cv25519')
    await plugin1.importDecryptOnlyKey(legacy.secretArmored, '')

    // Reload fresh plugin over same IndexedDB storage -> vault survives reload!
    clearSessionPassphrase()
    setSessionPassphrase('session-pp')
    const plugin2 = new ExposedWebPlugin()
    const { ctx: ctx2 } = makeMockCtx('alice@example.com', storage)
    await plugin2.init(ctx2)
    await plugin2.callEnsureKeyMaterial('alice@example.com')
    const reloadedVault = await plugin2.listDecryptOnlyKeys()
    expect(reloadedVault).toHaveLength(1)
    expect(reloadedVault[0].fingerprint.toUpperCase()).toBe(legacy.fingerprint.toUpperCase())

    // Backup bundles primary + secondary; restoring on a brand-new device recovers BOTH!
    const backup = await plugin2.callBackupEncrypt('alice@example.com', 'backup-pass-eight-words-ok')
    clearSessionPassphrase()
    const freshPlugin = new ExposedWebPlugin()
    const { ctx: freshCtx } = makeMockCtx('alice@example.com')
    await freshPlugin.init(freshCtx)
    const restoredPrimary = await freshPlugin.callBackupImport(
      'alice@example.com',
      backup,
      'backup-pass-eight-words-ok',
    )
    expect(restoredPrimary.fingerprint.toUpperCase()).toBe(primary.fingerprint.toUpperCase())
    const restoredVault = await freshPlugin.listDecryptOnlyKeys()
    expect(restoredVault).toHaveLength(1)
    expect(restoredVault[0].fingerprint.toUpperCase()).toBe(legacy.fingerprint.toUpperCase())

    // Fresh device immediately decrypts historical legacy v4 message!
    const bob = await wasm.generateKey('xmpp:bob@example.com', 'v4-cv25519')
    const ctLegacy = await wasm.encryptAndSign(bob.secretArmored, [legacy.publicArmored], 'restored history')
    const dec = await freshPlugin.callDecrypt('alice@example.com', ctLegacy, [bob.publicArmored])
    expect(dec.plaintext).toBe('restored history')
  }, 30_000)

  it('normalizes backup passphrase whitespace on restore so session and IndexedDB reload stay in sync', async () => {
    const srcStorage = new InMemoryStorage()
    const { ctx: srcCtx } = makeMockCtx('alice@example.com', srcStorage)
    setSessionPassphrase('local-src-pass')
    const srcPlugin = new ExposedWebPlugin()
    await srcPlugin.init(srcCtx)
    const primary = await srcPlugin.callEnsureKeyMaterial('alice@example.com')
    const legacy = await wasm.generateKey('xmpp:alice@example.com', 'v4-cv25519')
    await srcPlugin.importDecryptOnlyKey(legacy.secretArmored, '')
    const backup = await srcPlugin.callBackupEncrypt('alice@example.com', 'ABCD-EFGH-JKLM-NPQR-STUV-WXYZ')

    // Restore on a second device with pasted leading/trailing whitespace
    clearSessionPassphrase()
    const dstStorage = new InMemoryStorage()
    const { ctx: dstCtx } = makeMockCtx('alice@example.com', dstStorage)
    const dstPlugin = new ExposedWebPlugin()
    await dstPlugin.init(dstCtx)
    await dstPlugin.callBackupImport(
      'alice@example.com',
      backup,
      '  ABCD-EFGH-JKLM-NPQR-STUV-WXYZ  ',
    )

    // Cold reload using the trimmed canonical backup code must unlock BOTH primary and secondary keys
    clearSessionPassphrase()
    setSessionPassphrase('ABCD-EFGH-JKLM-NPQR-STUV-WXYZ')
    const reloaded = new ExposedWebPlugin()
    const { ctx: reloadCtx } = makeMockCtx('alice@example.com', dstStorage)
    await reloaded.init(reloadCtx)
    const reloadedPrimary = await reloaded.callEnsureKeyMaterial('alice@example.com')
    expect(reloadedPrimary.fingerprint.toUpperCase()).toBe(primary.fingerprint.toUpperCase())
    const reloadedVault = await reloaded.listDecryptOnlyKeys()
    expect(reloadedVault).toHaveLength(1)
    expect(reloadedVault[0].fingerprint.toUpperCase()).toBe(legacy.fingerprint.toUpperCase())
  }, 30_000)
})
