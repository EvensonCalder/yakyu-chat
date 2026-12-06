import { describe, expect, it } from 'vitest'
import {
  E2EEPluginError,
  InMemoryStorageBackend,
  createPluginStorage,
  wrapForSigncrypt,
  type PluginContext,
  type XMLElementData,
} from '@fluux/sdk'
import {
  SequoiaPgpPlugin,
  OUTER_SIGNATURE_NOTE,
  VERIFICATION_SETS_NODE,
  type DecryptOutput,
  type KeyBundle,
  type TrustRecordStore,
} from './index'

const ALICE = 'alice@example.com'
const BOB = 'bob@example.com'
const ALICE_FP = 'AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555'
const BOB_FP = 'BBBB1111CCCC2222DDDD3333EEEE4444FFFF6666'

const ALICE_BUNDLE: KeyBundle = {
  fingerprint: ALICE_FP,
  publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nALICE\n-----END PGP PUBLIC KEY BLOCK-----',
  keychainBacked: true,
  createdAt: '2026-01-01T00:00:00Z',
}

function makeHarnessPlugin() {
  let nextDecryptOutput: DecryptOutput | null = null

  const invoke = async <T>(cmd: string, args?: Record<string, unknown>): Promise<T> => {
    switch (cmd) {
      case 'openpgp_has_persisted_key':
        return true as T
      case 'openpgp_ensure_key':
        return ALICE_BUNDLE as T
      case 'openpgp_encrypt':
        return (args?.plaintext ?? '') as T
      case 'openpgp_decrypt':
        if (nextDecryptOutput) return nextDecryptOutput as T
        return {
          plaintext: String(args?.ciphertext ?? ''),
          signatureVerified: true,
          signerFingerprint: ALICE_FP,
          signaturePresent: true,
          signatureStatus: 'verified',
        } satisfies DecryptOutput as T
      case 'openpgp_validate_cert':
        return {
          fingerprint: BOB_FP,
          createdAt: '2026-01-01T00:00:00Z',
          encryptionSubkeyCount: 1,
          hasEncryptionSubkey: true,
          userIds: [`xmpp:${BOB}`],
          subkeyFingerprints: [],
        } as T
      default:
        return undefined as T
    }
  }

  const plugin = new SequoiaPgpPlugin({
    invoke,
    macosDesktop: false,
    fileIO: {
      saveFile: async () => false,
      pickFile: async () => null,
    },
  })
  return {
    plugin,
    setNextDecryptOutput(output: DecryptOutput | null) {
      nextDecryptOutput = output
    },
    getTrustRecords(): TrustRecordStore {
      return (plugin as unknown as { trustRecords: TrustRecordStore }).trustRecords
    },
    applySnapshot(snapshot: {
      sets: Record<string, string[]>
      version: number
      held?: Record<string, string[]>
      pqcPeers?: Record<string, string>
    }) {
      ;(
        plugin as unknown as { applyVerificationSnapshot: (s: typeof snapshot) => void }
      ).applyVerificationSnapshot(snapshot)
    },
  }
}

function makeOxElement() {
  // Base64 of "DUMMY-PGP"
  return {
    protocolId: 'openpgp' as const,
    stanzaElement: {
      name: 'openpgp',
      attrs: { xmlns: 'urn:xmpp:openpgp:0' },
      children: ['RFVNTVktUEdQ'],
    },
  }
}

function makePluginContext(): {
  ctx: PluginContext
  pepNodes: Map<string, { id: string; payload: XMLElementData }[]>
} {
  const pepNodes = new Map<string, { id: string; payload: XMLElementData }[]>()
  const storage = createPluginStorage(new InMemoryStorageBackend(), 'openpgp-security-test')
  const ctx = {
    account: { jid: ALICE },
    storage,
    logger: {
      debug: () => {},
      info: () => {},
      warn: () => {},
      error: () => {},
    },
    xmpp: {
      publishPEP: async (node: string, item: { id: string; payload: XMLElementData }) => {
        pepNodes.set(node, [item])
      },
      queryPEP: async (_jid: string, node: string) => pepNodes.get(node) ?? [],
      subscribePEP: () => () => {},
      retractPEP: async () => {},
      deletePEPNode: async () => {},
      queryDisco: async () => ({
        features: ['http://jabber.org/protocol/pubsub#publish-options'],
        identities: [{ category: 'pubsub', type: 'pep' }],
      }),
    },
    reportPeerIdentitiesChanged: () => {},
    reportTrustStateChanged: () => {},
  } as unknown as PluginContext
  return { ctx, pepNodes }
}

const BOB_HANDLE = {
  conversationId: BOB,
  protocolId: 'openpgp',
  state: { peer: BOB },
}

describe('OpenPGP security hardening invariants', () => {
  it('delivers outer-signature messages as untrusted with OUTER_SIGNATURE_NOTE and no authenticated fingerprint', async () => {
    const { plugin, setNextDecryptOutput } = makeHarnessPlugin()
    const { ctx } = makePluginContext()
    await plugin.init(ctx)

    const validEnvelope = wrapForSigncrypt({
      payloadXml: '<payload><body xmlns="jabber:client">forged outer sig</body></payload>',
      peerJid: ALICE,
      timestamp: new Date(),
    })
    setNextDecryptOutput({
      plaintext: validEnvelope,
      signatureVerified: false,
      signerFingerprint: null,
      signaturePresent: true,
      signatureStatus: 'outer-signature',
    })

    const res = await plugin.decrypt(BOB_HANDLE, makeOxElement(), { messageId: 'msg-outer-1' })
    expect(new TextDecoder().decode(res.plaintext)).toContain('forged outer sig')
    expect(res.securityContext).toEqual({
      protocolId: 'openpgp',
      trust: 'untrusted',
      notes: [OUTER_SIGNATURE_NOTE],
    })
    expect(res.securityContext.fingerprint).toBeUndefined()
    expect(res.senderDevice?.deviceId).toBe('unknown')
  })

  it('rejects unsigned (none) and forged (bad) ciphertexts BEFORE parsing XML', async () => {
    const { plugin, setNextDecryptOutput } = makeHarnessPlugin()
    const { ctx } = makePluginContext()
    await plugin.init(ctx)

    // Intentionally invalid XML — if unwrapOrRethrow ran first, it would throw
    // `envelope-malformed` instead of `signature-missing` / `signature-failed`.
    setNextDecryptOutput({
      plaintext: '<<<NOT-VALID-XML-ATTACK-PAYLOAD>>>',
      signatureVerified: false,
      signerFingerprint: null,
      signaturePresent: false,
      signatureStatus: 'none',
    })
    await expect(plugin.decrypt(BOB_HANDLE, makeOxElement())).rejects.toMatchObject({
      name: 'E2EEPluginError',
      code: 'signature-missing',
    } satisfies Partial<E2EEPluginError>)

    setNextDecryptOutput({
      plaintext: '<<<NOT-VALID-XML-ATTACK-PAYLOAD>>>',
      signatureVerified: false,
      signerFingerprint: null,
      signaturePresent: true,
      signatureStatus: 'bad',
    })
    await expect(plugin.decrypt(BOB_HANDLE, makeOxElement())).rejects.toMatchObject({
      name: 'E2EEPluginError',
      code: 'signature-failed',
    } satisfies Partial<E2EEPluginError>)
  })

  it('bounds signcrypt <time/> on archive messages without <delay/> (rejects future & pre-2000, accepts 2020)', async () => {
    const { plugin, setNextDecryptOutput } = makeHarnessPlugin()
    const { ctx } = makePluginContext()
    await plugin.init(ctx)

    // 1. Valid historical 2020 message with no archiveTimestamp -> accepted!
    const validOld = wrapForSigncrypt({
      payloadXml: '<payload><body xmlns="jabber:client">old 2020 msg</body></payload>',
      peerJid: ALICE,
      timestamp: new Date('2020-06-15T12:00:00Z'),
    })
    setNextDecryptOutput({
      plaintext: validOld,
      signatureVerified: false,
      signerFingerprint: null,
      signaturePresent: true,
      signatureStatus: 'outer-signature',
    })
    const ok = await plugin.decrypt(BOB_HANDLE, makeOxElement(), { fromArchive: true })
    expect(new TextDecoder().decode(ok.plaintext)).toContain('old 2020 msg')

    // 2. Future-dated (+14 days) archive message with no archiveTimestamp -> rejected!
    const farFuture = wrapForSigncrypt({
      payloadXml: '<payload><body xmlns="jabber:client">future msg</body></payload>',
      peerJid: ALICE,
      timestamp: new Date(Date.now() + 14 * 24 * 60 * 60 * 1000),
    })
    setNextDecryptOutput({
      plaintext: farFuture,
      signatureVerified: false,
      signerFingerprint: null,
      signaturePresent: true,
      signatureStatus: 'outer-signature',
    })
    await expect(
      plugin.decrypt(BOB_HANDLE, makeOxElement(), { fromArchive: true }),
    ).rejects.toMatchObject({ code: 'envelope-stale' })

    // 3. Pre-2000 (1999) archive message with no archiveTimestamp -> rejected!
    const pre2000 = wrapForSigncrypt({
      payloadXml: '<payload><body xmlns="jabber:client">epoch 0</body></payload>',
      peerJid: ALICE,
      timestamp: new Date('1999-12-31T23:59:59Z'),
    })
    setNextDecryptOutput({
      plaintext: pre2000,
      signatureVerified: false,
      signerFingerprint: null,
      signaturePresent: true,
      signatureStatus: 'outer-signature',
    })
    await expect(
      plugin.decrypt(BOB_HANDLE, makeOxElement(), { fromArchive: true }),
    ).rejects.toMatchObject({ code: 'envelope-stale' })
  })

  it('syncs pqcPeers across devices via verification snapshots while staying backward-compatible with older clients', async () => {
    const { plugin, getTrustRecords, applySnapshot } = makeHarnessPlugin()
    const { ctx, pepNodes } = makePluginContext()
    await plugin.init(ctx)
    const records = getTrustRecords()

    // 1. Newer snapshot with pqcPeers applies pins locally.
    applySnapshot({
      sets: { [BOB]: [BOB_FP] },
      version: 2,
      pqcPeers: { [BOB]: '2026-10-01T00:00:00.000Z' },
    })
    expect(records.hasPeerPostQuantum(BOB)).toBe(true)

    // 2. Older-client snapshot (higher version, NO pqcPeers field) NEVER wipes local pqcPeers!
    applySnapshot({
      sets: { [BOB]: [BOB_FP] },
      version: 3,
    })
    expect(records.hasPeerPostQuantum(BOB)).toBe(true)

    // 3. Equal-version concurrent snapshot monotonically merges pqcPeers.
    applySnapshot({
      sets: { [BOB]: [BOB_FP] },
      version: 3,
      pqcPeers: { 'carol@example.com': '2026-10-02T00:00:00.000Z' },
    })
    expect(records.hasPeerPostQuantum(BOB)).toBe(true)
    expect(records.hasPeerPostQuantum('carol@example.com')).toBe(true)

    // 4. Newer snapshot with explicit `{}` clears PQC pins.
    applySnapshot({
      sets: { [BOB]: [BOB_FP] },
      version: 4,
      pqcPeers: {},
    })
    expect(records.hasPeerPostQuantum(BOB)).toBe(false)
    expect(records.hasPeerPostQuantum('carol@example.com')).toBe(false)
    expect(pepNodes.has(VERIFICATION_SETS_NODE)).toBe(false)
  })
})
