// @scope.file openpgp.web_open_pgpplugin
// @hash sha256:4419f414c75a4881
// @ref default openpgp.armor_detect sha256:784f386613a11de4
// @ref default openpgp.backup_passphrase sha256:64cbb7babb895a2d
// @ref default openpgp.fingerprint_compare sha256:afbf11e45ab427ef
// @ref default openpgp.key_export_naming sha256:3179153e36461acd
// @ref default openpgp.local_unlock_gate sha256:1fb61df2bc29bcc8
// @ref default openpgp.openpgp_user_id sha256:b5d2921f4b1292ad
// @ref default openpgp.recovery_errors sha256:4a8041789a730559
// @ref default openpgp.save_cached_lease sha256:aed3a8166e9048e4
// @ref default openpgp.unlock_lease sha256:b5f56ed110305946
// @ref default sdk.core.e2ee.errors sha256:a61985abf09cb7c7
// @ref default sequoia_wasm.js_bridge sha256:51db82308aa43ed9
// Browser OpenPGP plugin subclass of OpenPGPPluginBase backed by lazily loaded Sequoia-PGP WebAssembly (`@fluux/sequoia-wasm`), giving Web/PWA full RFC 4880, RFC 9580 v6, and RFC 9980 post-quantum parity with native desktop and mobile apps. Keys are stored encrypted in IndexedDB under a session passphrase, with full backward compatibility for existing OpenPGP.js-encrypted keys and backups.

/**
 * Web (browser) OpenPGP plugin for XEP-0373 (OpenPGP for XMPP, "OX").
 *
 * Concrete subclass of {@link OpenPGPPluginBase} that implements all crypto
 * operations using the lazily loaded `@fluux/sequoia-wasm` engine (excluded
 * from native Tauri builds). Key material is stored in IndexedDB encrypted
 * under a session passphrase the user enters at login.
 *
 * # Key model
 *
 * - One primary identity key per account (plus optional decrypt-only legacy
 *   keys added in later milestones). The key version is controlled by
 *   {@link USE_V6_KEYS} — matching the native Rust backend.
 * - The private key is stored encrypted-under-passphrase in IndexedDB
 *   (via the plugin's namespaced {@link StorageBackend}), transparently
 *   unlocking both Sequoia-locked and legacy OpenPGP.js-locked blobs.
 * - The decrypted private key is held in module memory for the session;
 *   a page reload requires re-entry of the passphrase.
 */

import type { WasmKeyBundle } from '@fluux/sequoia-wasm'
import { E2EEPluginError, isE2EEPluginError, type PluginContext } from '@fluux/sdk'
import { OpenPGPPluginBase } from './OpenPGPPluginBase'
import { fingerprintsEqual } from './fingerprintCompare'
import {
  accountUserId,
  keyExportFilename,
  singleKeyExportFilename,
  USE_V6_KEYS,
  USE_PQC_KEYS,
  prepareBackupPassphrase,
  detectArmorKind,
  KeyPickerRequiredError,
  NoRecoveryAvailableError,
  type CertValidation,
  type DecryptOutput,
  type KeyBundle,
  type RestoreResult,
  type SecondaryKeyInfo,
} from './index'
import { saveCachedUnlock } from './webPassphraseCache'
import { WEB_UNLOCK_DURATION_MS, webPassphraseSession, type WebUnlockLease } from './webPassphraseStore'

const PRIVATE_KEY_STORAGE_KEY = 'private-key'
const DECRYPT_ONLY_KEYS_STORAGE_KEY = 'decrypt-only-keys'

interface PasskeyUnlockGuard {
  fingerprint: string
  signal: AbortSignal
  isCurrent?: () => Promise<boolean>
}

/**
 * Clock-skew tolerance applied when verifying a signature's creation time.
 * Allows modest forward clock skew without spurious signature rejections;
 * message replay freshness is enforced separately by the signcrypt `<time>`
 * envelope check.
 */
const SIGNATURE_CLOCK_SKEW_TOLERANCE_MS = 60 * 60 * 1000 // 1 hour

function isRecoverableLocalFailure(err: unknown): boolean {
  return (
    isE2EEPluginError(err) &&
    (err.code === 'wrong-passphrase' || err.code === 'needs-identity-decision')
  )
}

function classifyRecoveryFailure(localErr: unknown, recoverErr: unknown): Error {
  const localCode = isE2EEPluginError(localErr) ? localErr.code : undefined
  const recoverCode = isE2EEPluginError(recoverErr) ? recoverErr.code : undefined
  if (recoverCode === 'no-backup') {
    if (localCode === 'needs-identity-decision') {
      return localErr instanceof Error ? localErr : new Error(String(localErr))
    }
    return new NoRecoveryAvailableError(localCode === 'wrong-passphrase', recoverErr)
  }
  if (recoverCode === 'wrong-passphrase') {
    return new E2EEPluginError(
      'permanent',
      'wrong-passphrase',
      'WebOpenPGPPlugin: wrong passphrase — neither the local key nor the server backup could be decrypted',
      recoverErr,
    )
  }
  return recoverErr instanceof Error ? recoverErr : new Error(String(recoverErr))
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

function isWrongPassphraseMessage(msg: string): boolean {
  return /wrong passphrase|decrypt.*secret|session key|bad password|invalid password/i.test(msg)
}

function triggerBrowserDownload(content: string, filename: string): void {
  const blob = new Blob([content], { type: 'text/plain' })
  const url = URL.createObjectURL(blob)
  try {
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
  } finally {
    URL.revokeObjectURL(url)
  }
}

export class WebOpenPGPPlugin extends OpenPGPPluginBase {
  private readonly session: ReturnType<typeof webPassphraseSession>
  private readonly scopedAccountJid: string | undefined
  private cachedUnlockLease: WebUnlockLease | null = null
  private passkeyUnlock: (PasskeyUnlockGuard & { lease: WebUnlockLease }) | null = null

  constructor(accountJid?: string) {
    super()
    this.scopedAccountJid = accountJid
    this.session = webPassphraseSession(accountJid)
  }

  /** In-memory decrypted primary secret key bundle. Cleared on shutdown / lock. */
  private ownSecretKey: WasmKeyBundle | null = null

  /** In-memory decrypted decrypt-only secondary keys (never published or used to sign). */
  private decryptOnlyKeys: WasmKeyBundle[] = []

  /** Transient cache of parsed keys from backupImportAll, keyed by fingerprint. */
  private pendingImportKeys: Map<string, WasmKeyBundle> = new Map()

  protected pluginName(): string {
    return 'WebOpenPGPPlugin'
  }

  // ---------------------------------------------------------------------------
  // Abstract crypto method implementations (Sequoia WASM)
  // ---------------------------------------------------------------------------

  protected async ensureKeyMaterial(accountJid: string): Promise<KeyBundle> {
    const lease = this.session.get()
    if (!lease) throw this.keyLockedError()
    const { passphrase } = lease
    const passkeyUnlock = this.passkeyUnlock?.lease === lease ? this.passkeyUnlock : null
    passkeyUnlock?.signal.throwIfAborted()

    if (!passkeyUnlock && this.ownSecretKey && this.ownBundle) {
      return this.ownBundle
    }

    const ctx = this.requireCtx()
    const wasm = await import('@fluux/sequoia-wasm')

    const storedBytes = await ctx.storage.get(PRIVATE_KEY_STORAGE_KEY)
    if (storedBytes) {
      const armoredKey = new TextDecoder().decode(storedBytes)
      if (passkeyUnlock) {
        const localFp = await wasm.inspectKeyFingerprint(armoredKey)
        if (!fingerprintsEqual(localFp, passkeyUnlock.fingerprint)) {
          throw this.keyLockedError()
        }
      }
      let decrypted: WasmKeyBundle
      try {
        decrypted = await wasm.unlockSecretKey(armoredKey, passphrase)
      } catch (err) {
        this.requireCtx().logger.warn(
          `WebOpenPGPPlugin: stored private key did not decrypt: ${errorMessage(err)}`,
        )
        throw new E2EEPluginError(
          'permanent',
          'wrong-passphrase',
          'WebOpenPGPPlugin: could not decrypt stored private key — wrong passphrase',
          err,
        )
      }
      const healed = await this.clearKeyExpiration(decrypted, accountJid, passphrase)
      const secondary = await this.loadDecryptOnlyKeys(ctx.storage, passphrase, healed.fingerprint)
      if (passkeyUnlock?.isCurrent && !(await passkeyUnlock.isCurrent())) {
        throw this.keyLockedError()
      }
      this.assertUnlockLease(lease)
      passkeyUnlock?.signal.throwIfAborted()
      this.ownSecretKey = healed
      this.decryptOnlyKeys = secondary
      return this.bundleFromKey(healed)
    }

    if (this.cachedUnlockLease === lease) throw this.keyLockedError()
    await this.assertSilentGenerationAllowed(accountJid)

    return this.generateAndStoreKey(accountJid, lease, ctx.storage)
  }

  protected async encryptToRecipients(
    _accountJid: string,
    recipientPublics: string[],
    plaintext: string,
  ): Promise<string> {
    const own = this.requireUnlocked()
    const wasm = await import('@fluux/sequoia-wasm')
    const encrypted = await wasm.encryptAndSign(own.secretArmored, recipientPublics, plaintext)
    if (this.requireUnlocked() !== own) throw this.keyLockedError()
    return encrypted
  }

  protected async decryptWithOwnKey(
    _accountJid: string,
    ciphertext: string,
    senderPublics: string[],
  ): Promise<DecryptOutput> {
    const own = this.requireUnlocked()
    const wasm = await import('@fluux/sequoia-wasm')
    const secretArmoreds = [
      own.secretArmored,
      ...this.decryptOnlyKeys.map((k) => k.secretArmored),
    ]
    const result = await wasm.decryptAndVerify(
      secretArmoreds,
      ciphertext,
      senderPublics,
      SIGNATURE_CLOCK_SKEW_TOLERANCE_MS,
    )
    if (this.requireUnlocked() !== own) throw this.keyLockedError()
    if (!result.signatureVerified && result.signaturePresent) {
      this.requireCtx().logger.warn(
        `WebOpenPGPPlugin: signature verify failed (status ${result.signatureStatus}, now ${new Date().toISOString()})`,
      )
    }
    return {
      plaintext: result.plaintext,
      signatureVerified: result.signatureVerified,
      signerFingerprint: result.signerFingerprint,
      signaturePresent: result.signaturePresent,
      signatureStatus: result.signatureStatus,
      ...(result.signatureNotYetValid && { signatureNotYetValid: true }),
      ...(result.decryptedByFingerprint && { decryptedByFingerprint: result.decryptedByFingerprint }),
      decryptedWithPqc: result.decryptedWithPqc,
    }
  }

  protected async validateCert(publicArmored: string): Promise<CertValidation> {
    const wasm = await import('@fluux/sequoia-wasm')
    const validated = await wasm.validateCert(publicArmored)
    return {
      fingerprint: validated.fingerprint.toLowerCase(),
      createdAt: validated.createdAt,
      encryptionSubkeyCount: validated.encryptionSubkeyCount,
      hasEncryptionSubkey: validated.hasEncryptionSubkey,
      userIds: validated.userIds,
      subkeyFingerprints: validated.subkeyFingerprints.map((fp) => fp.toLowerCase()),
      version: validated.version,
      primaryAlgorithm: validated.primaryAlgorithm,
      encryptionAlgorithms: validated.encryptionAlgorithms,
      isPostQuantum: validated.isPostQuantum,
    }
  }

  protected async rotateKeyMaterial(_accountJid: string): Promise<KeyBundle> {
    const lease = this.session.get()
    if (!lease) throw this.keyLockedError()
    const own = this.requireUnlocked()
    const wasm = await import('@fluux/sequoia-wasm')
    const rotated = await wasm.rotateEncryptionSubkey(own.secretArmored)
    const locked = await wasm.lockSecretKey(rotated.secretArmored, lease.passphrase)
    this.assertUnlockLease(lease)
    await this.requireCtx().storage.put(
      PRIVATE_KEY_STORAGE_KEY,
      new TextEncoder().encode(locked),
    )
    this.assertUnlockLease(lease)
    this.ownSecretKey = rotated
    return this.bundleFromKey(rotated)
  }

  protected async backupEncrypt(_accountJid: string, passphrase: string): Promise<string> {
    const own = this.requireUnlocked()
    const wasm = await import('@fluux/sequoia-wasm')
    const secretArmoreds = [
      own.secretArmored,
      ...this.decryptOnlyKeys.map((k) => k.secretArmored),
    ]
    const encrypted = await wasm.backupEncrypt(
      secretArmoreds,
      prepareBackupPassphrase(passphrase),
      USE_V6_KEYS,
    )
    if (this.requireUnlocked() !== own) throw this.keyLockedError()
    return encrypted
  }

  protected async backupImport(
    accountJid: string,
    backupMessage: string,
    passphrase: string,
  ): Promise<KeyBundle> {
    const wasm = await import('@fluux/sequoia-wasm')
    const effectivePassphrase = prepareBackupPassphrase(passphrase)
    let parsed: WasmKeyBundle[]
    try {
      parsed = await wasm.backupDecryptAll(backupMessage, effectivePassphrase)
    } catch (err) {
      const msg = errorMessage(err)
      if (isWrongPassphraseMessage(msg)) {
        throw new E2EEPluginError(
          'permanent',
          'wrong-passphrase',
          'WebOpenPGPPlugin: backup decryption failed — wrong passphrase',
          err,
        )
      }
      throw new E2EEPluginError(
        'permanent',
        'malformed-data',
        `WebOpenPGPPlugin: backup parse failed — ${msg}`,
        err,
      )
    }

    const first = parsed[0]
    if (!first) {
      throw new E2EEPluginError(
        'permanent',
        'malformed-data',
        'WebOpenPGPPlugin: backup contains no secret key material',
      )
    }
    const canonical = await wasm.ensureAccountUserIdAndClearExpiry(
      first.secretArmored,
      accountUserId(accountJid),
    )
    const locked = await wasm.lockSecretKey(canonical.secretArmored, effectivePassphrase)
    const ctx = this.requireCtx()

    // Never silently destroy a distinct unlocked local primary key: archive it
    // into the decrypt-only vault FIRST so historical local messages stay readable.
    const previousOwn =
      this.ownSecretKey && !fingerprintsEqual(this.ownSecretKey.fingerprint, canonical.fingerprint)
        ? [this.ownSecretKey]
        : []
    const extras = parsed
      .slice(1)
      .filter((k) => !fingerprintsEqual(k.fingerprint, canonical.fingerprint))
    const mergedSecondary = this.dedupSecondaryKeys(
      [...this.decryptOnlyKeys, ...previousOwn, ...extras],
      canonical.fingerprint,
    )
    await this.persistDecryptOnlyKeys(ctx.storage, effectivePassphrase, mergedSecondary)
    await ctx.storage.put(PRIVATE_KEY_STORAGE_KEY, new TextEncoder().encode(locked))

    if (this.ctx !== ctx) throw this.keyLockedError()
    this.ownSecretKey = canonical
    this.decryptOnlyKeys = mergedSecondary
    this.syncSessionAfterRestore(effectivePassphrase)

    return this.bundleFromKey(canonical)
  }

  protected async backupImportAll(
    _accountJid: string,
    backupMessage: string,
    passphrase: string,
    stageForInstall = true,
  ): Promise<KeyBundle[]> {
    const kind = detectArmorKind(backupMessage)
    if (kind !== 'private-key' && kind !== 'message') {
      throw new E2EEPluginError(
        'permanent',
        'malformed-data',
        'WebOpenPGPPlugin: file is neither an OpenPGP message nor a private key block',
      )
    }

    const wasm = await import('@fluux/sequoia-wasm')
    let keys: WasmKeyBundle[]
    try {
      const effectivePassphrase =
        kind === 'message' ? prepareBackupPassphrase(passphrase) : passphrase
      keys = await wasm.backupDecryptAll(backupMessage, effectivePassphrase)
    } catch (err) {
      const msg = errorMessage(err)
      if (isWrongPassphraseMessage(msg)) {
        throw new E2EEPluginError(
          'permanent',
          'wrong-passphrase',
          kind === 'private-key'
            ? 'WebOpenPGPPlugin: private key decryption failed — wrong passphrase'
            : 'WebOpenPGPPlugin: backup decryption failed — wrong passphrase',
          err,
        )
      }
      throw new E2EEPluginError(
        'permanent',
        'malformed-data',
        `WebOpenPGPPlugin: could not parse backup or private key block — ${msg}`,
        err,
      )
    }

    if (stageForInstall) this.pendingImportKeys.clear()
    const bundles: KeyBundle[] = []
    let unsupportedKeyFp: string | null = null
    for (const key of keys) {
      if (stageForInstall) this.pendingImportKeys.set(key.fingerprint, key)
      if (!key.hasEncryptionSubkey) {
        unsupportedKeyFp ??= key.fingerprint
        continue
      }
      bundles.push(this.bundleFromKey(key))
    }
    if (bundles.length === 0 && unsupportedKeyFp) {
      if (stageForInstall) this.pendingImportKeys.clear()
      throw new E2EEPluginError(
        'permanent',
        'unsupported-key-algorithm',
        `WebOpenPGPPlugin: imported key ${unsupportedKeyFp} has no usable encryption subkey`,
      )
    }
    return bundles
  }

  protected async backupImportSelected(
    accountJid: string,
    _backupMessage: string,
    passphrase: string,
    selectedFingerprint: string,
  ): Promise<KeyBundle> {
    let pending = this.pendingImportKeys.get(selectedFingerprint)
    if (!pending) {
      for (const [fp, candidate] of this.pendingImportKeys.entries()) {
        if (fingerprintsEqual(fp, selectedFingerprint)) {
          pending = candidate
          break
        }
      }
    }
    if (!pending) {
      this.pendingImportKeys.clear()
      throw new E2EEPluginError(
        'permanent',
        'not-found',
        `WebOpenPGPPlugin: no pending import key for fingerprint ${selectedFingerprint}`,
      )
    }

    const wasm = await import('@fluux/sequoia-wasm')
    const effectivePassphrase = prepareBackupPassphrase(passphrase)
    const canonical = await wasm.ensureAccountUserIdAndClearExpiry(
      pending.secretArmored,
      accountUserId(accountJid),
    )
    const locked = await wasm.lockSecretKey(canonical.secretArmored, effectivePassphrase)
    const ctx = this.requireCtx()

    // Never silently destroy a distinct unlocked local primary key: archive it
    // into the decrypt-only vault FIRST so historical local messages stay readable.
    const previousOwn =
      this.ownSecretKey && !fingerprintsEqual(this.ownSecretKey.fingerprint, canonical.fingerprint)
        ? [this.ownSecretKey]
        : []
    const extras = [...this.pendingImportKeys.values()].filter(
      (k) => !fingerprintsEqual(k.fingerprint, canonical.fingerprint),
    )
    const mergedSecondary = this.dedupSecondaryKeys(
      [...this.decryptOnlyKeys, ...previousOwn, ...extras],
      canonical.fingerprint,
    )
    await this.persistDecryptOnlyKeys(ctx.storage, effectivePassphrase, mergedSecondary)
    await ctx.storage.put(PRIVATE_KEY_STORAGE_KEY, new TextEncoder().encode(locked))

    if (this.ctx !== ctx) throw this.keyLockedError()
    this.ownSecretKey = canonical
    this.decryptOnlyKeys = mergedSecondary
    this.syncSessionAfterRestore(effectivePassphrase)
    this.pendingImportKeys.clear()

    return this.bundleFromKey(canonical)
  }

  protected async listDecryptOnlyKeyMaterial(_accountJid: string): Promise<SecondaryKeyInfo[]> {
    this.requireUnlocked()
    return this.decryptOnlyKeys.map((k) => this.secondaryInfoFromKey(k))
  }

  protected async importDecryptOnlyKeyMaterial(
    _accountJid: string,
    armoredOrBackup: string,
    passphrase: string,
  ): Promise<SecondaryKeyInfo[]> {
    const lease = this.session.get()
    if (!lease) throw this.keyLockedError()
    const own = this.requireUnlocked()

    const kind = detectArmorKind(armoredOrBackup)
    if (kind !== 'private-key' && kind !== 'message') {
      throw new E2EEPluginError(
        'permanent',
        'malformed-data',
        'WebOpenPGPPlugin: file is neither an OpenPGP message nor a private key block',
      )
    }

    const wasm = await import('@fluux/sequoia-wasm')
    let parsed: WasmKeyBundle[]
    try {
      const effectivePassphrase =
        kind === 'message' ? prepareBackupPassphrase(passphrase) : passphrase
      parsed = await wasm.backupDecryptAll(armoredOrBackup, effectivePassphrase)
    } catch (err) {
      const msg = errorMessage(err)
      if (isWrongPassphraseMessage(msg)) {
        throw new E2EEPluginError(
          'permanent',
          'wrong-passphrase',
          'WebOpenPGPPlugin: decrypt-only key decryption failed — wrong passphrase',
          err,
        )
      }
      throw new E2EEPluginError(
        'permanent',
        'malformed-data',
        `WebOpenPGPPlugin: could not parse decrypt-only key — ${msg}`,
        err,
      )
    }

    const added: WasmKeyBundle[] = []
    for (const candidate of parsed) {
      if (fingerprintsEqual(candidate.fingerprint, own.fingerprint)) continue
      if (this.decryptOnlyKeys.some((k) => fingerprintsEqual(k.fingerprint, candidate.fingerprint))) {
        continue
      }
      if (added.some((k) => fingerprintsEqual(k.fingerprint, candidate.fingerprint))) continue
      added.push(candidate)
    }
    if (added.length === 0) return []

    const next = [...this.decryptOnlyKeys, ...added]
    await this.persistDecryptOnlyKeys(this.requireCtx().storage, lease.passphrase, next)
    this.assertUnlockLease(lease)
    this.decryptOnlyKeys = next
    return added.map((k) => this.secondaryInfoFromKey(k))
  }

  protected async removeDecryptOnlyKeyMaterial(
    _accountJid: string,
    fingerprint: string,
  ): Promise<void> {
    const lease = this.session.get()
    if (!lease) throw this.keyLockedError()
    this.requireUnlocked()
    const next = this.decryptOnlyKeys.filter((k) => !fingerprintsEqual(k.fingerprint, fingerprint))
    if (next.length === this.decryptOnlyKeys.length) return
    await this.persistDecryptOnlyKeys(this.requireCtx().storage, lease.passphrase, next)
    this.assertUnlockLease(lease)
    this.decryptOnlyKeys = next
  }

  protected async upgradeKeyMaterialToPqc(accountJid: string): Promise<KeyBundle> {
    const lease = this.session.get()
    if (!lease) throw this.keyLockedError()
    const own = this.requireUnlocked()
    if (own.isPostQuantum) {
      return this.bundleFromKey(own)
    }

    const wasm = await import('@fluux/sequoia-wasm')
    const upgraded = await wasm.generateKey(accountUserId(accountJid), 'v6-pqc')
    const lockedNew = await wasm.lockSecretKey(upgraded.secretArmored, lease.passphrase)

    const ctx = this.requireCtx()
    // Persist the old primary into the decrypt-only vault FIRST so an
    // interrupted upgrade never loses the ability to read historical messages.
    const nextSecondary = this.dedupSecondaryKeys(
      [...this.decryptOnlyKeys, own],
      upgraded.fingerprint,
    )
    await this.persistDecryptOnlyKeys(ctx.storage, lease.passphrase, nextSecondary)
    this.assertUnlockLease(lease)

    await ctx.storage.put(PRIVATE_KEY_STORAGE_KEY, new TextEncoder().encode(lockedNew))
    this.assertUnlockLease(lease)

    this.ownSecretKey = upgraded
    this.decryptOnlyKeys = nextSecondary
    return this.bundleFromKey(upgraded)
  }

  protected override async promoteDecryptOnlyKeyMaterial(
    accountJid: string,
    fingerprint: string,
  ): Promise<KeyBundle> {
    const lease = this.session.get()
    if (!lease) throw this.keyLockedError()
    const own = this.requireUnlocked()
    if (fingerprintsEqual(own.fingerprint, fingerprint)) {
      return this.bundleFromKey(own)
    }

    const idx = this.decryptOnlyKeys.findIndex((k) => fingerprintsEqual(k.fingerprint, fingerprint))
    if (idx === -1) {
      throw new E2EEPluginError(
        'permanent',
        'not-found',
        `WebOpenPGPPlugin: decrypt-only key not found for fingerprint ${fingerprint}`,
      )
    }

    const candidate = this.decryptOnlyKeys[idx]
    const wasm = await import('@fluux/sequoia-wasm')
    const canonical = await wasm.ensureAccountUserIdAndClearExpiry(
      candidate.secretArmored,
      accountUserId(accountJid),
    )
    const lockedNew = await wasm.lockSecretKey(canonical.secretArmored, lease.passphrase)

    const ctx = this.requireCtx()
    // Persist the updated secondary vault (now holding the previous primary) FIRST!
    const remaining = this.decryptOnlyKeys.filter((_, i) => i !== idx)
    const nextSecondary = this.dedupSecondaryKeys([...remaining, own], canonical.fingerprint)
    await this.persistDecryptOnlyKeys(ctx.storage, lease.passphrase, nextSecondary)
    this.assertUnlockLease(lease)

    await ctx.storage.put(PRIVATE_KEY_STORAGE_KEY, new TextEncoder().encode(lockedNew))
    this.assertUnlockLease(lease)

    this.ownSecretKey = canonical
    this.decryptOnlyKeys = nextSecondary
    return this.bundleFromKey(canonical)
  }

  protected override async deletePrimaryKeyPromotingSecondaryMaterial(
    accountJid: string,
    promoteFingerprint: string,
  ): Promise<KeyBundle> {
    const lease = this.session.get()
    if (!lease) throw this.keyLockedError()
    const own = this.requireUnlocked()
    if (fingerprintsEqual(own.fingerprint, promoteFingerprint)) {
      throw new E2EEPluginError(
        'permanent',
        'invalid-argument',
        'WebOpenPGPPlugin: cannot promote the primary key that is being deleted',
      )
    }

    const idx = this.decryptOnlyKeys.findIndex((k) =>
      fingerprintsEqual(k.fingerprint, promoteFingerprint),
    )
    if (idx === -1) {
      throw new E2EEPluginError(
        'permanent',
        'not-found',
        `WebOpenPGPPlugin: decrypt-only key not found for fingerprint ${promoteFingerprint}`,
      )
    }

    const candidate = this.decryptOnlyKeys[idx]
    const wasm = await import('@fluux/sequoia-wasm')
    const canonical = await wasm.ensureAccountUserIdAndClearExpiry(
      candidate.secretArmored,
      accountUserId(accountJid),
    )
    const lockedNew = await wasm.lockSecretKey(canonical.secretArmored, lease.passphrase)

    const ctx = this.requireCtx()
    // Keep all remaining archived keys intact; do NOT add the deleted primary key back.
    const nextSecondary = this.decryptOnlyKeys.filter((_, i) => i !== idx)
    await ctx.storage.put(PRIVATE_KEY_STORAGE_KEY, new TextEncoder().encode(lockedNew))
    this.assertUnlockLease(lease)

    await this.persistDecryptOnlyKeys(ctx.storage, lease.passphrase, nextSecondary)
    this.assertUnlockLease(lease)

    this.ownSecretKey = canonical
    this.decryptOnlyKeys = nextSecondary
    return this.bundleFromKey(canonical)
  }

  protected override async rotatePrimaryKeyMaterial(accountJid: string): Promise<KeyBundle> {
    const lease = this.session.get()
    if (!lease) throw this.keyLockedError()
    const own = this.requireUnlocked()

    const wasm = await import('@fluux/sequoia-wasm')
    const rotated = await wasm.generateKey(
      accountUserId(accountJid),
      USE_V6_KEYS ? (USE_PQC_KEYS ? 'v6-pqc' : 'v6-cv25519') : 'v4-cv25519',
    )
    const lockedNew = await wasm.lockSecretKey(rotated.secretArmored, lease.passphrase)

    const ctx = this.requireCtx()
    // Persist the previous primary into the decrypt-only vault FIRST so an
    // interrupted rotation never loses the ability to read historical messages.
    const nextSecondary = this.dedupSecondaryKeys(
      [...this.decryptOnlyKeys, own],
      rotated.fingerprint,
    )
    await this.persistDecryptOnlyKeys(ctx.storage, lease.passphrase, nextSecondary)
    this.assertUnlockLease(lease)

    await ctx.storage.put(PRIVATE_KEY_STORAGE_KEY, new TextEncoder().encode(lockedNew))
    this.assertUnlockLease(lease)

    this.ownSecretKey = rotated
    this.decryptOnlyKeys = nextSecondary
    return this.bundleFromKey(rotated)
  }

  protected async forgetAccount(_accountJid: string): Promise<void> {
    const ctx = this.requireCtx()
    await ctx.storage.delete(PRIVATE_KEY_STORAGE_KEY).catch(() => {})
    await ctx.storage.delete(DECRYPT_ONLY_KEYS_STORAGE_KEY).catch(() => {})
    this.ownSecretKey = null
    this.decryptOnlyKeys = []
    this.pendingImportKeys.clear()
    if (this.scopedAccountJid) this.session.clear()
  }

  // ---------------------------------------------------------------------------
  // Platform-specific file I/O (browser download / file input)
  // ---------------------------------------------------------------------------

  async exportKeyToFile(passphrase: string): Promise<boolean> {
    const ctx = this.requireCtx()
    if (!this.ownBundle) {
      throw new E2EEPluginError(
        'permanent',
        'no-identity',
        'WebOpenPGPPlugin: no identity to export',
      )
    }
    const armoredMessage = await this.buildExportArmor(passphrase)
    triggerBrowserDownload(armoredMessage, keyExportFilename(ctx.account.jid))
    return true
  }

  protected override async backupEncryptSingleKey(
    _accountJid: string,
    fingerprint: string,
    passphrase: string,
  ): Promise<string> {
    const own = this.requireUnlocked()
    const target = fingerprintsEqual(own.fingerprint, fingerprint)
      ? own
      : this.decryptOnlyKeys.find((k) => fingerprintsEqual(k.fingerprint, fingerprint))
    if (!target) {
      throw new E2EEPluginError(
        'permanent',
        'not-found',
        `WebOpenPGPPlugin: key not found for fingerprint ${fingerprint}`,
      )
    }
    const wasm = await import('@fluux/sequoia-wasm')
    return wasm.backupEncrypt(
      [target.secretArmored],
      prepareBackupPassphrase(passphrase),
      USE_V6_KEYS,
    )
  }

  async exportSingleKeyToFile(fingerprint: string, passphrase: string): Promise<boolean> {
    const ctx = this.requireCtx()
    if (!this.ownBundle) {
      throw new E2EEPluginError(
        'permanent',
        'no-identity',
        'WebOpenPGPPlugin: no identity to export',
      )
    }
    const armoredMessage = await this.buildSingleKeyExportArmor(fingerprint, passphrase)
    triggerBrowserDownload(armoredMessage, singleKeyExportFilename(ctx.account.jid, fingerprint))
    return true
  }

  async pickKeyFile(): Promise<string | null> {
    return new Promise((resolve) => {
      const input = document.createElement('input')
      input.type = 'file'
      input.accept = '.asc,.pgp,.gpg'
      input.style.display = 'none'
      document.body.appendChild(input)

      input.onchange = () => {
        const file = input.files?.[0]
        document.body.removeChild(input)
        if (!file) {
          resolve(null)
          return
        }
        const reader = new FileReader()
        reader.onload = () => resolve(reader.result as string)
        reader.onerror = () => resolve(null)
        reader.readAsText(file)
      }

      input.oncancel = () => {
        document.body.removeChild(input)
        resolve(null)
      }

      input.click()
    })
  }

  // ---------------------------------------------------------------------------
  // Lifecycle overrides
  // ---------------------------------------------------------------------------

  isLocked(): boolean {
    return this.session.get() === null
  }

  private unsubscribeKeyLockState: (() => void) | null = null

  async init(ctx: PluginContext): Promise<void> {
    if (this.scopedAccountJid && this.scopedAccountJid !== ctx.account.jid) {
      throw new Error('OpenPGP session account mismatch')
    }
    this.unsubscribeKeyLockState?.()
    this.unsubscribeKeyLockState = this.session.subscribe(() => {
      if (this.scopedAccountJid && this.isLocked()) {
        this.ownSecretKey = null
        this.decryptOnlyKeys = []
      }
      ctx.reportLocalKeyStateChanged?.()
    })
    if (this.scopedAccountJid && typeof window !== 'undefined') {
      const unsubscribe = this.unsubscribeKeyLockState
      window.addEventListener('pageshow', this.session.expire)
      document.addEventListener('visibilitychange', this.session.expire)
      this.unsubscribeKeyLockState = () => {
        unsubscribe()
        window.removeEventListener('pageshow', this.session.expire)
        document.removeEventListener('visibilitychange', this.session.expire)
      }
    }
    await super.init(ctx)
  }

  async shutdown(): Promise<void> {
    this.unsubscribeKeyLockState?.()
    this.unsubscribeKeyLockState = null
    this.ownSecretKey = null
    this.decryptOnlyKeys = []
    this.pendingImportKeys.clear()
    if (this.scopedAccountJid) this.session.clear()
    await super.shutdown()
  }

  // ---------------------------------------------------------------------------
  // Web-specific public API
  // ---------------------------------------------------------------------------

  async unlock(
    passphrase: string,
    expiresAt: number | null = Date.now() + WEB_UNLOCK_DURATION_MS,
    localOnly = false,
  ): Promise<{ recovered: boolean }> {
    return this.unlockPrivateKey(passphrase, expiresAt, localOnly)
  }

  // @scope openpgp.passkey_local_unlock
  // @hash sha256:3af8f0ad5429a540
  // @implements spec.openpgp_unlock sha256:184d69f9b5ca3872
  // @ref openpgp.local_unlock_gate sha256:1fb61df2bc29bcc8 : Enforce local-only unlock, enrollment currency, and abort guards under a 24h timed lease.
  // Use a passkey only to open the existing local key under a timed lease.
  async unlockWithPasskey(passphrase: string, guard: PasskeyUnlockGuard): Promise<void> {
    await this.unlockPrivateKey(passphrase, Date.now() + WEB_UNLOCK_DURATION_MS, true, guard)
  }

  async getLocalFingerprint(): Promise<string | null> {
    const bytes = await this.requireCtx().storage.get(PRIVATE_KEY_STORAGE_KEY)
    if (!bytes) return null
    const wasm = await import('@fluux/sequoia-wasm')
    return (await wasm.inspectKeyFingerprint(new TextDecoder().decode(bytes))).toLowerCase()
  }

  // @scope openpgp.local_unlock_gate
  // @hash sha256:1fb61df2bc29bcc8
  // @implements spec.openpgp_unlock sha256:184d69f9b5ca3872
  // @ref default openpgp.backup_passphrase sha256:64cbb7babb895a2d
  // @ref default openpgp.recovery_errors sha256:4a8041789a730559
  // Gate private-key unlock and subscription activation on active lease ownership, passkey abort/currency checks, and localOnly non-recovery rules.
  private async unlockPrivateKey(
    passphrase: string,
    expiresAt: number | null,
    localOnly: boolean,
    passkey?: PasskeyUnlockGuard,
  ): Promise<{ recovered: boolean }> {
    passkey?.signal.throwIfAborted()
    const ctx = this.requireCtx()
    if (this.scopedAccountJid && this.session.get()?.passphrase !== passphrase) {
      this.ownSecretKey = null
    }
    const lease = this.session.set(passphrase, expiresAt)
    if (!lease) throw this.keyLockedError()
    if (localOnly) this.cachedUnlockLease = lease
    const abortUnlock = () => {
      if (this.session.get() === lease) this.session.clear()
    }
    if (passkey) {
      this.passkeyUnlock = { lease, ...passkey }
      passkey.signal.addEventListener('abort', abortUnlock, { once: true })
    }
    try {
      await this.ensureIdentity()
      if (passkey?.isCurrent && !(await passkey.isCurrent())) throw this.keyLockedError()
      this.assertUnlockLease(lease)
      passkey?.signal.throwIfAborted()
      if (this.passkeyUnlock?.lease === lease) this.passkeyUnlock = null
      this.activateSubscriptions()
      ctx.notifyKeyUnlocked?.()
      void this.verifyTrustStateOnInit()
      return { recovered: false }
    } catch (err) {
      if (localOnly || !isRecoverableLocalFailure(err) || this.session.get() !== lease) {
        if (this.session.get() === lease) this.session.clear()
        throw err
      }
      let result: RestoreResult
      try {
        result = await this.restoreSecretKey(passphrase)
      } catch (recoverErr) {
        if (this.session.get() === lease) this.session.clear()
        throw classifyRecoveryFailure(err, recoverErr)
      }
      if ('needsPicker' in result) {
        if (this.session.get() === lease) this.session.clear()
        throw new KeyPickerRequiredError(result.candidates, result.backupContext)
      }
      const restoredPassphrase = this.session.get()?.passphrase ?? prepareBackupPassphrase(passphrase)
      if (this.scopedAccountJid && !this.session.set(restoredPassphrase, expiresAt)) {
        throw this.keyLockedError()
      }
      return { recovered: true }
    } finally {
      if (this.cachedUnlockLease === lease) this.cachedUnlockLease = null
      if (this.passkeyUnlock?.lease === lease) this.passkeyUnlock = null
      passkey?.signal.removeEventListener('abort', abortUnlock)
    }
  }

  async hasNoLocalKey(): Promise<boolean> {
    if (!this.ctx) return true
    const stored = await this.ctx.storage.get(PRIVATE_KEY_STORAGE_KEY)
    return stored === null
  }

  // ---------------------------------------------------------------------------
  // Private helpers
  // ---------------------------------------------------------------------------

  private async generateAndStoreKey(
    accountJid: string,
    lease: WebUnlockLease,
    storage: { put(key: string, value: Uint8Array): Promise<void> },
  ): Promise<KeyBundle> {
    const wasm = await import('@fluux/sequoia-wasm')
    const generated = await wasm.generateKey(
      accountUserId(accountJid),
      USE_V6_KEYS ? (USE_PQC_KEYS ? 'v6-pqc' : 'v6-cv25519') : 'v4-cv25519',
    )
    const locked = await wasm.lockSecretKey(generated.secretArmored, lease.passphrase)
    this.assertUnlockLease(lease)
    await storage.put(PRIVATE_KEY_STORAGE_KEY, new TextEncoder().encode(locked))
    this.assertUnlockLease(lease)
    this.ownSecretKey = generated
    return this.bundleFromKey(generated)
  }

  private async clearKeyExpiration(
    key: WasmKeyBundle,
    accountJid: string,
    passphrase: string,
  ): Promise<WasmKeyBundle> {
    const wasm = await import('@fluux/sequoia-wasm')
    try {
      const healed = await wasm.ensureAccountUserIdAndClearExpiry(
        key.secretArmored,
        accountUserId(accountJid),
      )
      if (healed.secretArmored !== key.secretArmored) {
        const locked = await wasm.lockSecretKey(healed.secretArmored, passphrase)
        await this.requireCtx().storage.put(
          PRIVATE_KEY_STORAGE_KEY,
          new TextEncoder().encode(locked),
        )
        this.requireCtx().logger.info(
          'WebOpenPGPPlugin: cleared key expiration so the backup can be restored elsewhere',
        )
      }
      return healed
    } catch (err) {
      this.requireCtx().logger.warn(
        `WebOpenPGPPlugin: could not clear key expiration: ${errorMessage(err)}`,
      )
      return key
    }
  }

  private secondaryInfoFromKey(key: WasmKeyBundle): SecondaryKeyInfo {
    return {
      fingerprint: key.fingerprint.toLowerCase(),
      createdAt: key.createdAt,
      version: key.version,
      primaryAlgorithm: key.primaryAlgorithm,
      encryptionAlgorithms: key.encryptionAlgorithms,
      isPostQuantum: key.isPostQuantum,
    }
  }

  private dedupSecondaryKeys(
    keys: WasmKeyBundle[],
    primaryFingerprint: string,
  ): WasmKeyBundle[] {
    const out: WasmKeyBundle[] = []
    for (const k of keys) {
      if (fingerprintsEqual(k.fingerprint, primaryFingerprint)) continue
      if (out.some((existing) => fingerprintsEqual(existing.fingerprint, k.fingerprint))) continue
      out.push(k)
    }
    return out
  }

  private async loadDecryptOnlyKeys(
    storage: { get(key: string): Promise<Uint8Array | null> },
    passphrase: string,
    primaryFingerprint: string,
  ): Promise<WasmKeyBundle[]> {
    const bytes = await storage.get(DECRYPT_ONLY_KEYS_STORAGE_KEY)
    if (!bytes) return []
    let lockedList: unknown
    try {
      lockedList = JSON.parse(new TextDecoder().decode(bytes))
    } catch {
      return []
    }
    if (!Array.isArray(lockedList)) return []
    const wasm = await import('@fluux/sequoia-wasm')
    const unlocked: WasmKeyBundle[] = []
    for (const entry of lockedList) {
      if (typeof entry !== 'string') continue
      try {
        unlocked.push(await wasm.unlockSecretKey(entry, passphrase))
      } catch (err) {
        this.requireCtx().logger.warn(
          `WebOpenPGPPlugin: could not unlock a stored decrypt-only key: ${errorMessage(err)}`,
        )
      }
    }
    return this.dedupSecondaryKeys(unlocked, primaryFingerprint)
  }

  private async persistDecryptOnlyKeys(
    storage: { put(key: string, value: Uint8Array): Promise<void>; delete(key: string): Promise<void> },
    passphrase: string,
    keys: WasmKeyBundle[],
  ): Promise<void> {
    if (keys.length === 0) {
      await storage.delete(DECRYPT_ONLY_KEYS_STORAGE_KEY).catch(() => {})
      return
    }
    const wasm = await import('@fluux/sequoia-wasm')
    const locked: string[] = []
    for (const key of keys) {
      locked.push(await wasm.lockSecretKey(key.secretArmored, passphrase))
    }
    await storage.put(
      DECRYPT_ONLY_KEYS_STORAGE_KEY,
      new TextEncoder().encode(JSON.stringify(locked)),
    )
  }

  private syncSessionAfterRestore(effectivePassphrase: string): void {
    const existing = this.session.get()
    const expiresAt = existing ? existing.expiresAt : Date.now() + WEB_UNLOCK_DURATION_MS
    const lease = this.session.set(effectivePassphrase, expiresAt)
    if (lease && existing?.remembered && this.scopedAccountJid) {
      this.session.updatePolicy(lease, expiresAt, true)
      const accountJid = this.scopedAccountJid
      void saveCachedUnlock(
        accountJid,
        { passphrase: effectivePassphrase, expiresAt },
        () => this.session.get() === lease,
      ).catch(() => {})
    }
  }

  private bundleFromKey(key: WasmKeyBundle): KeyBundle {
    return {
      fingerprint: key.fingerprint.toLowerCase(),
      publicArmored: key.publicArmored,
      keychainBacked: false,
      createdAt: key.createdAt,
      version: key.version,
      primaryAlgorithm: key.primaryAlgorithm,
      encryptionAlgorithms: key.encryptionAlgorithms,
      isPostQuantum: key.isPostQuantum,
    }
  }

  private keyLockedError(): E2EEPluginError {
    return new E2EEPluginError('transient', 'key-locked', 'WebOpenPGPPlugin: unlock the private key first')
  }

  private assertUnlockLease(lease: WebUnlockLease): void {
    if (this.session.get() !== lease) throw this.keyLockedError()
  }

  private requireUnlocked(): WasmKeyBundle {
    this.session.expire()
    if (this.isLocked() || !this.ownSecretKey || this.passkeyUnlock?.lease === this.session.get()) {
      throw this.keyLockedError()
    }
    return this.ownSecretKey
  }
}
