// @scope.file app.demo.demo_open_pgpplugin
// @hash sha256:5786e7188d0f43c5
// In-memory demo implementation of E2EEPlugin plus the extra OpenPGP settings and conflict-resolution methods expected by UI panels, using simulated delays instead of IndexedDB, keychain, or PEP.
// Pre-verifies Ava's fingerprint so verified badges appear immediately, and supports ?e2ee=conflict to force a missing-local-key server conflict state.

import type {
  E2EEPlugin,
  E2EEProtocolDescriptor,
  PluginContext,
  PeerSupport,
  IdentityInfo,
  ConversationTarget,
  ConversationHandle,
  EncryptedPayload,
  DecryptResult,
  PeerIdentity,
  IdentityTrustDecision,
} from '@fluux/sdk'
import type {
  KeyBundle,
  BackupProbeResult,
  BackupStatus,
  KeyDecision,
  OwnKeyConflict,
  SecondaryKeyInfo,
  ServerPublishedKeyInfo,
  TrustStateVerdict,
} from '@fluux/openpgp-plugin'

const OPENPGP_DESCRIPTOR: E2EEProtocolDescriptor = {
  id: 'openpgp',
  displayName: 'OpenPGP',
  securityLevel: 30,
  features: {
    forwardSecrecy: false,
    postCompromiseSecurity: false,
    multiDevice: true,
    groupChat: false,
    asynchronous: true,
    deniability: false,
  },
}

const DEMO_FINGERPRINT = 'BAF0DF7BE3E7B61C891E7FEB3E37798300000001'
const DEMO_PQC_FINGERPRINT =
  '9F4E8C21A7B3056D1C2E3F4A5B6C7D8E90123456789ABCDEF0123456789ABCDE'
const DEMO_STALE_SERVER_FINGERPRINT = '7C1D2E3F4A5B6C7D8E9F00112233445566778899'
const DEMO_AVA_FINGERPRINT = 'A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2'
const DEMO_BACKUP_PASSPHRASE = 'correct horse battery staple demo phrase two three'
const NO_DECISIONS: Readonly<Record<string, KeyDecision>> = Object.freeze({})

function randomFingerprint(): string {
  const hex = '0123456789ABCDEF'
  let fp = ''
  for (let i = 0; i < 40; i++) fp += hex[Math.floor(Math.random() * 16)]
  return fp
}

function delay(ms = 300): Promise<void> {
  return new Promise((r) => setTimeout(r, ms))
}

interface DemoE2EEState {
  fingerprint: string | null
  hasBackup: boolean
  backupPassphrase: string | null
  backupFingerprint: string | null
  forceNoLocalKey: boolean
}

/**
 * In-memory OpenPGP plugin for demo mode.
 *
 * Implements both the SDK's E2EEPlugin interface and all the extra
 * methods that EncryptionSettings.tsx / OwnKeyConflictBanner.tsx call
 * via casts on `client.e2ee.getPlugin('openpgp')`.
 *
 * State lives in memory — no IndexedDB, no keychain, no PEP. Every
 * operation simulates a short delay so loading states are visible. Ava's key
 * starts verified so the verified badge shows on her conversation.
 *
 * URL param `?e2ee=conflict` starts the plugin with no local key but
 * an existing "server" identity, triggering the IdentityChoiceDialog.
 */
export class DemoOpenPGPPlugin implements E2EEPlugin {
  readonly descriptor = OPENPGP_DESCRIPTOR

  private state: DemoE2EEState
  private isPostQuantum = false
  private secondaryKeys: SecondaryKeyInfo[] = []
  private serverKeys: ServerPublishedKeyInfo[] = [
    {
      fingerprint: DEMO_FINGERPRINT,
      isLocalPrimary: true,
      dataNodePresent: true,
      version: 4,
      primaryAlgorithm: 'EdDSA (legacy)',
      encryptionAlgorithms: ['ECDH (legacy)'],
      isPostQuantum: false,
    },
    {
      fingerprint: DEMO_STALE_SERVER_FINGERPRINT,
      isLocalPrimary: false,
      dataNodePresent: true,
      version: 4,
      primaryAlgorithm: 'RSA',
      encryptionAlgorithms: ['RSA'],
      isPostQuantum: false,
    },
  ]
  private ctx: PluginContext | null = null
  private avaDecisions: Readonly<Record<string, KeyDecision>> = Object.freeze({ [DEMO_AVA_FINGERPRINT]: 'verified' })
  private readonly trustListeners = new Set<(peers: readonly string[] | null) => void>()
  private readonly trustState: TrustStateVerdict = { status: 'sealed' }

  constructor(opts?: { forceConflict?: boolean }) {
    this.state = {
      fingerprint: opts?.forceConflict ? null : DEMO_FINGERPRINT,
      hasBackup: opts?.forceConflict ? true : false,
      backupPassphrase: opts?.forceConflict ? DEMO_BACKUP_PASSPHRASE : null,
      backupFingerprint: opts?.forceConflict ? DEMO_FINGERPRINT : null,
      forceNoLocalKey: opts?.forceConflict ?? false,
    }
  }

  // --- E2EEPlugin interface ---

  async init(ctx: PluginContext) {
    this.ctx = ctx
  }
  async shutdown() {}

  async ensureIdentity(): Promise<IdentityInfo> {
    if (!this.state.fingerprint) {
      this.state.fingerprint = DEMO_FINGERPRINT
      this.state.forceNoLocalKey = false
    }
    return { fingerprint: this.state.fingerprint }
  }

  async probePeer(peer: string): Promise<PeerSupport> {
    return {
      supported: peer === 'ava@fluux.chat',
      ttl: 3600,
      fingerprint: peer === 'ava@fluux.chat' ? DEMO_AVA_FINGERPRINT : undefined,
    }
  }

  getPeerFingerprint(peer: string): string | null {
    return peer === 'ava@fluux.chat' ? DEMO_AVA_FINGERPRINT : null
  }

  async openConversation(_target: ConversationTarget): Promise<ConversationHandle> {
    return { protocolId: 'openpgp', state: null }
  }

  async closeConversation() {}

  async encrypt(
    _handle: ConversationHandle,
    _plaintext: Uint8Array,
  ): Promise<EncryptedPayload> {
    return {
      protocolId: 'openpgp',
      stanzaElement: {
        name: 'openpgp',
        attrs: { xmlns: 'urn:xmpp:openpgp:0' },
        children: [],
      },
      fallbackBody: '[OpenPGP-encrypted message]',
    }
  }

  async decrypt(): Promise<DecryptResult> {
    return {
      plaintext: new Uint8Array(),
      senderDevice: { jid: '', deviceId: '' },
      securityContext: { protocolId: 'openpgp', trust: 'tofu' },
    }
  }

  getVerificationMethods() {
    return []
  }

  async startVerification() {
    return {
      method: { id: '', displayName: '' },
      cancel: async () => {},
      result: Promise.resolve('unknown' as const),
    }
  }

  async getPeerTrust(peer?: string) {
    if (peer !== 'ava@fluux.chat') return 'unknown' as const
    return this.avaVerified() ? ('verified' as const) : ('tofu' as const)
  }

  private avaVerified(): boolean {
    return this.avaDecisions[DEMO_AVA_FINGERPRINT] === 'verified'
  }

  async listPeerIdentities(peer: string): Promise<PeerIdentity[]> {
    if (peer !== 'ava@fluux.chat') return []
    return [{
      id: DEMO_AVA_FINGERPRINT,
      fingerprint: DEMO_AVA_FINGERPRINT,
      trust: this.avaVerified() ? 'verified' : 'tofu',
      usedForEncryption: true,
      allowedDecisions: this.avaVerified() ? ['tofu'] : ['verified'],
    }]
  }

  async setIdentityTrust(peer: string, _id: string, decision: IdentityTrustDecision) {
    if (peer !== 'ava@fluux.chat') return
    this.avaDecisions = Object.freeze({ [DEMO_AVA_FINGERPRINT]: decision })
    for (const listener of [...this.trustListeners]) listener([peer])
    this.ctx?.reportPeerIdentitiesChanged?.(peer)
  }

  // --- Trust view read by the app (see e2ee/openpgpTrustView.ts) ---

  getTrustState(): TrustStateVerdict {
    return this.trustState
  }

  getOwnKeyConflict(): OwnKeyConflict | null {
    return null
  }

  getKeyDecisions(peer: string): Readonly<Record<string, KeyDecision>> {
    return peer === 'ava@fluux.chat' ? this.avaDecisions : NO_DECISIONS
  }

  subscribeTrustView(listener: (peers: readonly string[] | null) => void): () => void {
    this.trustListeners.add(listener)
    return () => {
      this.trustListeners.delete(listener)
    }
  }

  async getDeviceTrust() {
    return 'unknown' as const
  }

  tryClaimInbound() {
    return null
  }

  // --- Settings-panel methods (called via casts) ---

  getOwnFingerprint(): string | null {
    return this.state.fingerprint
  }

  async hasNoLocalKey(): Promise<boolean> {
    return this.state.forceNoLocalKey
  }

  async probeSecretKeyBackup(): Promise<BackupProbeResult> {
    await delay(200)
    // Demo mode has no failing transport, so the probe is always definitive.
    return this.state.hasBackup ? 'present' : 'absent'
  }

  /** Demo mode confirms a backup only when it was made or checked for the current key. */
  async inspectSecretKeyBackup(): Promise<BackupStatus> {
    await delay(200)
    if (!this.state.hasBackup) return 'absent'
    return this.state.backupFingerprint !== null && this.state.backupFingerprint === this.state.fingerprint ? 'confirmed' : 'unconfirmed'
  }

  async checkBackupWithCode(passphrase: string): Promise<{ outcome: 'confirmed' | 'other-key'; status: BackupStatus }> {
    await delay(300)
    if (!this.state.hasBackup) throw new Error('No backup on the server')
    if (passphrase !== this.state.backupPassphrase) throw new Error('Wrong backup code')
    this.state.backupFingerprint = this.state.fingerprint
    return { outcome: 'confirmed', status: 'confirmed' }
  }

  getBackedUpFingerprint(): string | null {
    return this.state.backupFingerprint
  }

  async backupSecretKey(passphrase: string): Promise<void> {
    await delay(500)
    this.state.hasBackup = true
    this.state.backupPassphrase = passphrase
    this.state.backupFingerprint = this.state.fingerprint
  }

  async restoreSecretKey(
    passphrase: string,
  ): Promise<
    | { fingerprint: string }
    | { needsPicker: true; candidates: KeyBundle[]; backupContext: { message: string; passphrase: string } }
  > {
    await delay(500)
    if (passphrase !== this.state.backupPassphrase) {
      throw new Error('Incorrect passphrase')
    }
    const fp = this.state.backupFingerprint ?? DEMO_FINGERPRINT
    this.state.fingerprint = fp
    this.state.forceNoLocalKey = false
    this.ctx?.notifyKeyUnlocked?.()
    return { fingerprint: fp }
  }

  async installSelectedKey(
    _msg: string,
    _passphrase: string,
    selectedFingerprint: string,
  ): Promise<{ fingerprint: string }> {
    await delay(500)
    this.state.fingerprint = selectedFingerprint
    this.state.forceNoLocalKey = false
    this.ctx?.notifyKeyUnlocked?.()
    return { fingerprint: selectedFingerprint }
  }

  async rotateEncryptionKey(passphrase?: string): Promise<{ fingerprint: string }> {
    return this.rotatePrimaryKey(passphrase)
  }

  async rotatePrimaryKey(passphrase?: string): Promise<{ fingerprint: string }> {
    await delay(500)
    const prevFp = this.state.fingerprint
    const nextFp = randomFingerprint()
    if (prevFp) {
      this.secondaryKeys = [
        {
          fingerprint: prevFp,
          version: this.isPostQuantum ? 6 : 4,
          primaryAlgorithm: this.isPostQuantum ? 'ML-DSA-65+Ed25519' : 'EdDSA (legacy)',
          isPostQuantum: this.isPostQuantum,
        },
        ...this.secondaryKeys.filter((k) => k.fingerprint.toUpperCase() !== prevFp.toUpperCase()),
      ]
    }
    this.isPostQuantum = true
    this.state.fingerprint = nextFp
    this.serverKeys = [
      {
        fingerprint: nextFp,
        isLocalPrimary: true,
        dataNodePresent: true,
        version: 6,
        primaryAlgorithm: 'ML-DSA-65+Ed25519',
        encryptionAlgorithms: ['ML-KEM-768+X25519'],
        isPostQuantum: true,
      },
      ...this.serverKeys.filter((k) => k.fingerprint !== prevFp),
    ]
    if (passphrase && this.state.hasBackup) {
      this.state.backupPassphrase = passphrase
      this.state.backupFingerprint = nextFp
    }
    return { fingerprint: nextFp }
  }

  async deletePrimaryKeyPromotingSecondary(
    promoteFingerprint?: string,
  ): Promise<{ deletedFingerprint: string; promotedFingerprint: string }> {
    await delay(300)
    const deletedFingerprint = this.state.fingerprint ?? ''
    const target = promoteFingerprint
      ? this.secondaryKeys.find(
          (k) => k.fingerprint.toUpperCase() === promoteFingerprint.toUpperCase(),
        )
      : this.secondaryKeys[0]
    if (!target) {
      throw new Error('No archived decrypt-only key available to promote')
    }
    this.secondaryKeys = this.secondaryKeys.filter(
      (k) => k.fingerprint.toUpperCase() !== target.fingerprint.toUpperCase(),
    )
    this.isPostQuantum = Boolean(target.isPostQuantum)
    this.state.fingerprint = target.fingerprint
    this.serverKeys = [
      {
        fingerprint: target.fingerprint,
        isLocalPrimary: true,
        dataNodePresent: true,
        version: target.version,
        primaryAlgorithm: target.primaryAlgorithm,
        encryptionAlgorithms: target.encryptionAlgorithms,
        isPostQuantum: Boolean(target.isPostQuantum),
      },
      ...this.serverKeys.filter(
        (k) => k.fingerprint !== deletedFingerprint && k.fingerprint !== target.fingerprint,
      ),
    ]
    return { deletedFingerprint, promotedFingerprint: target.fingerprint }
  }

  async retractPublicKeys(): Promise<void> {
    await delay(200)
  }

  async retractSecretKeyBackup(): Promise<void> {
    await delay(200)
    this.state.hasBackup = false
    this.state.backupPassphrase = null
    this.state.backupFingerprint = null
  }

  async deleteIdentity(): Promise<void> {
    await delay(200)
    this.state.fingerprint = null
    this.state.forceNoLocalKey = false
  }

  async retireAndGenerateIdentity(): Promise<{ fingerprint: string }> {
    await delay(500)
    const fp = randomFingerprint()
    this.state.fingerprint = fp
    this.state.forceNoLocalKey = false
    this.ctx?.notifyKeyUnlocked?.()
    return { fingerprint: fp }
  }

  // File operations — not available in web demo
  async exportKeyToFile(_passphrase: string): Promise<boolean> {
    return false
  }

  async exportSingleKeyToFile(_fingerprint: string, _passphrase: string): Promise<boolean> {
    return false
  }

  async pickKeyFile(): Promise<string | null> {
    return null
  }

  async importKeyFromFile(
    _armored: string,
    _passphrase: string,
  ): Promise<
    | { fingerprint: string }
    | { needsPicker: true; candidates: KeyBundle[]; backupContext: { message: string; passphrase: string } }
  > {
    throw new Error('File import not available in demo mode')
  }

  // OwnKeyConflictBanner methods
  async resolveOwnKeyConflict_overwriteServer(): Promise<void> {
    await delay(300)
  }

  async resolveOwnKeyConflict_importFromServer(passphrase: string): Promise<unknown> {
    return this.restoreSecretKey(passphrase)
  }

  async unlock(_passphrase: string): Promise<void> {
    await delay(300)
    if (!this.state.fingerprint) {
      this.state.fingerprint = DEMO_FINGERPRINT
    }
    this.state.forceNoLocalKey = false
  }

  getOwnKeyInfo() {
    if (!this.state.fingerprint) return null
    return this.isPostQuantum
      ? {
          fingerprint: this.state.fingerprint,
          version: 6,
          primaryAlgorithm: 'ML-DSA-65+Ed25519',
          encryptionAlgorithms: ['ML-KEM-768+X25519'],
          isPostQuantum: true,
        }
      : {
          fingerprint: this.state.fingerprint,
          version: 4,
          primaryAlgorithm: 'EdDSA (legacy)',
          encryptionAlgorithms: ['ECDH (legacy)'],
          isPostQuantum: false,
        }
  }

  async upgradeToPostQuantum(): Promise<{ fingerprint: string }> {
    await delay(350)
    if (!this.isPostQuantum && this.state.fingerprint) {
      const oldFp = this.state.fingerprint
      this.secondaryKeys = [
        ...this.secondaryKeys,
        {
          fingerprint: oldFp,
          version: 4,
          primaryAlgorithm: 'EdDSA (legacy)',
          encryptionAlgorithms: ['ECDH (legacy)'],
          isPostQuantum: false,
        },
      ]
      this.isPostQuantum = true
      this.state.fingerprint = DEMO_PQC_FINGERPRINT
      this.serverKeys = [
        {
          fingerprint: DEMO_PQC_FINGERPRINT,
          isLocalPrimary: true,
          dataNodePresent: true,
          version: 6,
          primaryAlgorithm: 'ML-DSA-65+Ed25519',
          encryptionAlgorithms: ['ML-KEM-768+X25519'],
          isPostQuantum: true,
        },
        ...this.serverKeys.filter((k) => k.fingerprint !== oldFp),
      ]
      this.ctx?.notifyKeyUnlocked?.()
    }
    return { fingerprint: this.state.fingerprint ?? DEMO_PQC_FINGERPRINT }
  }

  async listDecryptOnlyKeys(): Promise<SecondaryKeyInfo[]> {
    return [...this.secondaryKeys]
  }

  async removeDecryptOnlyKey(fingerprint: string): Promise<void> {
    await delay(150)
    this.secondaryKeys = this.secondaryKeys.filter((k) => k.fingerprint !== fingerprint)
  }

  async promoteDecryptOnlyKeyToPrimary(fingerprint: string): Promise<{ fingerprint: string }> {
    await delay(250)
    const target = this.secondaryKeys.find((k) => k.fingerprint === fingerprint)
    if (!target || !this.state.fingerprint) {
      return { fingerprint: this.state.fingerprint ?? fingerprint }
    }
    const oldInfo = this.getOwnKeyInfo()
    const oldFp = this.state.fingerprint
    this.secondaryKeys = [
      ...this.secondaryKeys.filter((k) => k.fingerprint !== fingerprint),
      ...(oldInfo
        ? [
            {
              fingerprint: oldInfo.fingerprint,
              version: oldInfo.version,
              primaryAlgorithm: oldInfo.primaryAlgorithm,
              encryptionAlgorithms: oldInfo.encryptionAlgorithms,
              isPostQuantum: oldInfo.isPostQuantum,
            },
          ]
        : []),
    ]
    this.state.fingerprint = target.fingerprint
    this.isPostQuantum = Boolean(target.isPostQuantum)
    this.serverKeys = [
      {
        fingerprint: target.fingerprint,
        isLocalPrimary: true,
        dataNodePresent: true,
        version: target.version,
        primaryAlgorithm: target.primaryAlgorithm,
        encryptionAlgorithms: target.encryptionAlgorithms,
        isPostQuantum: Boolean(target.isPostQuantum),
      },
      ...this.serverKeys.filter((k) => k.fingerprint !== oldFp && k.fingerprint !== target.fingerprint),
    ]
    this.ctx?.notifyKeyUnlocked?.()
    return { fingerprint: target.fingerprint }
  }

  async listServerPublishedKeys(): Promise<ServerPublishedKeyInfo[]> {
    return [...this.serverKeys]
  }

  async retractServerPublishedKey(fingerprint: string): Promise<void> {
    await delay(150)
    this.serverKeys = this.serverKeys.filter((k) => k.fingerprint !== fingerprint)
  }
}

export { DEMO_AVA_FINGERPRINT }
