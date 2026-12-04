// @scope.file openpgp.sequoia_pgp_plugin
// @hash sha256:6d8e4208e112653f
// @ref default openpgp.classify_boundary_error sha256:fda43640881253ec
// @ref default openpgp.key_export_naming sha256:3179153e36461acd
// @ref default openpgp.openpgp_user_id sha256:b5d2921f4b1292ad
// @ref default sdk.core.e2ee.errors sha256:a61985abf09cb7c7
// Desktop OpenPGP plugin subclass of OpenPGPPluginBase that delegates all cryptographic and secret-key persistence operations to the Rust Sequoia-PGP backend over Tauri IPC. Wraps native invocations with per-operation timeouts, error classification, and injected host file I/O so no Tauri dialog or filesystem modules leak into the package.

/**
 * Sequoia-PGP plugin for XEP-0373 (OpenPGP for XMPP, "OX") — Tauri desktop.
 *
 * Thin subclass of {@link OpenPGPPluginBase} that delegates all crypto
 * operations to the Rust backend via Tauri IPC commands. Key generation,
 * encryption, decryption, and signature verification all execute in Rust;
 * PEP publication, conversation state, and peer key management live in the
 * base class and are shared with the web plugin.
 *
 * Key persistence is owned by the Rust side: the secret key is written to
 * an ASCII-armored file under the app data dir, encrypted under a per-account
 * passphrase stored in the OS keychain (with a 0600 file fallback).
 * `openpgp_ensure_key` is idempotent — the first call per account per process
 * generates or loads; subsequent calls are served from an in-memory cache.
 */

import { E2EEPluginError } from '@fluux/sdk'
import { OpenPGPPluginBase } from './OpenPGPPluginBase'
import { accountUserId } from './openpgpUserId'
import { keyExportFilename, singleKeyExportFilename } from './keyExportNaming'
import { classifyBoundaryError } from './classifyBoundaryError'
import type { OpenPGPFileIO } from './hostFileIO'
import type {
  BackupRecoveryMode,
  CertValidation,
  DecryptOutput,
  KeyBundle,
  KeychainRetryAvailability,
  SecondaryKeyInfo,
} from './types'

/**
 * Typed wrapper over Tauri's `invoke`. Abstracted so tests can inject a
 * fake implementation without dynamically importing `@tauri-apps/api/core`.
 */
export type InvokeFn = <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>

export interface SequoiaPgpPluginOptions {
  /** Native save and open dialogs for key-file export and import. */
  fileIO: OpenPGPFileIO
  /**
   * True on the macOS desktop app, where key-material commands wait on the
   * Keychain and a restore keeps a pending marker (see
   * {@link SequoiaPgpPlugin.backupImportSelected}). False on other desktops and iOS.
   */
  macosDesktop: boolean
  /** Tauri command dispatcher. Tests pass a mock; app code passes the real one. */
  invoke: InvokeFn
  /** Bounds on native calls, in milliseconds. Defaults to {@link NATIVE_CALL_TIMEOUTS_MS}. */
  timeouts?: Partial<NativeCallTimeouts>
}

interface NativeCallTimeouts {
  /** Encrypt, decrypt, cert validation, key-file probe and non-macOS forget. */
  routineMs: number
  /** Commands listed in {@link KEY_MATERIAL_COMMANDS}. */
  keyMaterialMs: number
}

/**
 * Every native call is bounded because iOS suspends the WKWebView web process
 * about a second after the app is backgrounded, and an `invoke` in flight at
 * that moment may never settle. An unbounded call would hold its caller
 * forever: plugin registration never completes, or a decrypt never returns.
 *
 * Routine commands finish in milliseconds; 30 s only fires for a lost call.
 * Key-material commands run the Argon2id at-rest KDF (once or twice per call),
 * key generation, and an OS keychain read that can wait on an unlock prompt
 * answered by the user (macOS keychain, Linux Secret Service), so they get two
 * minutes. Expiry rejects with a "timeout" message, which
 * `classifyBoundaryError` reads as transient: the caller keeps the work
 * retryable. The Rust side finishes the abandoned command and caches the
 * unlocked key, so the retry is fast.
 */
const NATIVE_CALL_TIMEOUTS_MS: NativeCallTimeouts = {
  routineMs: 30_000,
  keyMaterialMs: 120_000,
}

const KEY_MATERIAL_COMMANDS = new Set([
  'openpgp_ensure_key',
  'openpgp_rotate_encryption_subkey',
  'openpgp_upgrade_to_pqc',
  'openpgp_promote_decrypt_only_key',
  'openpgp_delete_primary_key_promoting_secondary',
  'openpgp_rotate_primary_key',
  'openpgp_import_decrypt_only_keys',
  'openpgp_remove_decrypt_only_key',
  'openpgp_backup_encrypt',
  'openpgp_backup_encrypt_single_key',
  'openpgp_backup_import',
  'openpgp_backup_import_all',
  'openpgp_backup_import_selected',
  // Waits on the keychain prompt the user's retry opens, then the KDF.
  'openpgp_retry_keychain_access',
])

class NativeCallTimeoutError extends Error {
  constructor(cmd: string, ms: number) {
    super(`SequoiaPgpPlugin: native call ${cmd} timeout after ${ms} ms`)
    this.name = 'NativeCallTimeoutError'
  }
}

/** Rejects with {@link NativeCallTimeoutError} when `invoke` has not settled within the bound; a late outcome is dropped. */
function boundedInvoke(invoke: InvokeFn, timeouts: NativeCallTimeouts, macosDesktop: boolean): InvokeFn {
  return <T>(cmd: string, args?: Record<string, unknown>) => {
    const macosForget = cmd === 'openpgp_forget_account' && macosDesktop
    const ms = KEY_MATERIAL_COMMANDS.has(cmd) || macosForget ? timeouts.keyMaterialMs : timeouts.routineMs
    let timer: ReturnType<typeof setTimeout> | undefined
    const expiry = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new NativeCallTimeoutError(cmd, ms)), ms)
    })
    return Promise.race([invoke<T>(cmd, args), expiry]).finally(() => clearTimeout(timer))
  }
}

// A lost IPC result may still be writing. Keep the guard across plugin replacement
// and WebView reload until a new application window can load the durable outcome.
const uncertainImports = new Set<string>()
const PENDING_IMPORT_PREFIX = '__wry_pending_native_restore:'

/** @internal Test isolation only; never clears a running app's restore guard. */
export function resetUncertainImportsForTesting(): void {
  uncertainImports.clear()
  if (typeof window === 'undefined') return
  const session = window.sessionStorage
  for (let i = session.length - 1; i >= 0; i--) {
    const key = session.key(i)
    if (key?.startsWith(PENDING_IMPORT_PREFIX)) session.removeItem(key)
  }
}

export class SequoiaPgpPlugin extends OpenPGPPluginBase {
  private readonly invoke: InvokeFn
  private readonly fileIO: OpenPGPFileIO
  private readonly macosDesktop: boolean

  constructor(options: SequoiaPgpPluginOptions) {
    super()
    this.fileIO = options.fileIO
    this.macosDesktop = options.macosDesktop
    this.invoke = boundedInvoke(options.invoke, { ...NATIVE_CALL_TIMEOUTS_MS, ...options.timeouts }, options.macosDesktop)
  }

  protected pluginName(): string {
    return 'SequoiaPgpPlugin'
  }

  // ---------------------------------------------------------------------------
  // Abstract crypto method implementations (Rust via Tauri IPC)
  // ---------------------------------------------------------------------------

  protected async ensureKeyMaterial(accountJid: string): Promise<KeyBundle> {
    // Defence in depth (mirrors WebOpenPGPPlugin): refuse silent
    // generation when the server already holds an OpenPGP identity for
    // this account AND we have no local key on disk. Without this
    // guard, `openpgp_ensure_key` would generate a fresh key and the
    // base class would then publish it, overwriting whatever metadata
    // is on the server — silently forking the identity for any
    // sibling device (other desktop, web browser) that still holds
    // the matching private key.
    //
    // The probe runs only when no local key is persisted, so the
    // common case (returning user, key on disk) pays no extra IPC.
    // `_allowSilentRegenerate` (set by retireAndGenerateIdentity)
    // skips both the local-key check and the probe.
    if (!this._allowSilentRegenerate && (await this.hasNoLocalKey())) {
      await this.assertSilentGenerationAllowed(accountJid)
    }
    try {
      return await this.invoke<KeyBundle>('openpgp_ensure_key', {
        accountJid,
        userId: accountUserId(accountJid),
      })
    } catch (err) {
      throw this.toPluginError('ensureKeyMaterial', err)
    }
  }

  /**
   * Inverse of {@link hasPersistedKey}, exposed for parity with the web
   * subclass so consumers (App.tsx auto-init, EncryptionSettings
   * toggle handler, the identity-choice dialog router) can probe with
   * a uniform method name regardless of platform. Returns `true` when
   * the OS keychain / on-disk store has no key for this account.
   */
  async hasNoLocalKey(): Promise<boolean> {
    return !(await this.hasPersistedKey())
  }

  protected async encryptToRecipients(
    accountJid: string,
    recipientPublics: string[],
    plaintext: string,
  ): Promise<string> {
    return this.invoke<string>('openpgp_encrypt', {
      senderAccountJid: accountJid,
      recipientPublicArmored: recipientPublics,
      plaintext,
    })
  }

  protected async decryptWithOwnKey(
    accountJid: string,
    ciphertext: string,
    senderPublics: string[],
  ): Promise<DecryptOutput> {
    return this.invoke<DecryptOutput>('openpgp_decrypt', {
      accountJid,
      ciphertext,
      senderPublicArmored: senderPublics,
    })
  }

  protected async validateCert(
    publicArmored: string,
  ): Promise<CertValidation> {
    return this.invoke<CertValidation>(
      'openpgp_validate_cert',
      { publicArmored },
    )
  }

  protected async rotateKeyMaterial(accountJid: string): Promise<KeyBundle> {
    return this.invoke<KeyBundle>('openpgp_rotate_encryption_subkey', { accountJid })
  }

  protected override async listDecryptOnlyKeyMaterial(
    accountJid: string,
  ): Promise<SecondaryKeyInfo[]> {
    return this.invoke<SecondaryKeyInfo[]>('openpgp_list_decrypt_only_keys', { accountJid })
  }

  protected override async importDecryptOnlyKeyMaterial(
    accountJid: string,
    armoredOrBackup: string,
    passphrase: string,
  ): Promise<SecondaryKeyInfo[]> {
    return this.invoke<SecondaryKeyInfo[]>('openpgp_import_decrypt_only_keys', {
      accountJid,
      armoredOrBackup,
      passphrase,
    })
  }

  protected override async removeDecryptOnlyKeyMaterial(
    accountJid: string,
    fingerprint: string,
  ): Promise<void> {
    await this.invoke<void>('openpgp_remove_decrypt_only_key', {
      accountJid,
      fingerprint,
    })
  }

  protected override async upgradeKeyMaterialToPqc(accountJid: string): Promise<KeyBundle> {
    return this.invoke<KeyBundle>('openpgp_upgrade_to_pqc', {
      accountJid,
      userId: accountUserId(accountJid),
    })
  }

  protected override async promoteDecryptOnlyKeyMaterial(
    accountJid: string,
    fingerprint: string,
  ): Promise<KeyBundle> {
    return this.invoke<KeyBundle>('openpgp_promote_decrypt_only_key', {
      accountJid,
      fingerprint,
    })
  }

  protected override async deletePrimaryKeyPromotingSecondaryMaterial(
    accountJid: string,
    promoteFingerprint: string,
  ): Promise<KeyBundle> {
    return this.invoke<KeyBundle>('openpgp_delete_primary_key_promoting_secondary', {
      accountJid,
      promoteFingerprint,
    })
  }

  protected override async rotatePrimaryKeyMaterial(accountJid: string): Promise<KeyBundle> {
    return this.invoke<KeyBundle>('openpgp_rotate_primary_key', {
      accountJid,
      userId: accountUserId(accountJid),
    })
  }

  protected async backupEncrypt(accountJid: string, passphrase: string): Promise<string> {
    return this.invoke<string>('openpgp_backup_encrypt', { accountJid, passphrase })
  }

  protected override async backupEncryptSingleKey(
    accountJid: string,
    fingerprint: string,
    passphrase: string,
  ): Promise<string> {
    return this.invoke<string>('openpgp_backup_encrypt_single_key', {
      accountJid,
      fingerprint,
      passphrase,
    })
  }

  protected async backupImport(
    accountJid: string,
    backupMessage: string,
    passphrase: string,
  ): Promise<KeyBundle> {
    return this.invoke<KeyBundle>('openpgp_backup_import', {
      accountJid,
      backupMessage,
      passphrase,
    })
  }

  protected async backupImportAll(
    _accountJid: string,
    backupMessage: string,
    passphrase: string,
  ): Promise<KeyBundle[]> {
    return this.invoke<KeyBundle[]>('openpgp_backup_import_all', {
      backupMessage,
      passphrase,
    })
  }

  protected async backupImportSelected(
    accountJid: string,
    backupMessage: string,
    passphrase: string,
    selectedFingerprint: string,
    recovery?: BackupRecoveryMode,
  ): Promise<KeyBundle> {
    // Session storage survives a WebView reload, but not a new application
    // window. This marker contains no key material and must be retained before
    // dispatch: an unavailable browser store must fail before a native write.
    const session = this.macosDesktop && typeof window !== 'undefined' ? window.sessionStorage : null
    const marker = `${PENDING_IMPORT_PREFIX}${accountJid}`
    if (uncertainImports.has(accountJid) || session?.getItem(marker)) {
      throw new E2EEPluginError('permanent', 'restore-outcome-uncertain', '')
    }
    session?.setItem(marker, '1')
    uncertainImports.add(accountJid)
    const clearGuard = () => {
      try {
        session?.removeItem(marker)
        uncertainImports.delete(accountJid)
      } catch {
        // Keep the guard if cleanup fails; do not hide the known native result.
      }
    }
    try {
      const result = await this.invoke<KeyBundle>('openpgp_backup_import_selected', {
        accountJid,
        backupMessage,
        passphrase,
        selectedFingerprint,
        ...(recovery && this.macosDesktop ? { withoutMigration: true } : {}),
      })
      clearGuard()
      return result
    } catch (error) {
      const uncertain = error instanceof NativeCallTimeoutError
        || String(error).includes('openpgp-restore-outcome-uncertain:')
      if (!uncertain) clearGuard()
      if (uncertain) throw new E2EEPluginError('permanent', 'restore-outcome-uncertain', error instanceof Error ? error.message : String(error))
      throw error
    }
  }

  override isBackupRestoreUncertain(): boolean {
    const accountJid = this.ctx?.account.jid
    if (!accountJid) return false
    if (uncertainImports.has(accountJid)) return true
    if (!this.macosDesktop || typeof window === 'undefined') return false
    try {
      return window.sessionStorage.getItem(`${PENDING_IMPORT_PREFIX}${accountJid}`) !== null
    } catch {
      // An unreadable guard cannot establish that dispatch is safe.
      return true
    }
  }

  protected override async keychainRetryAvailability(accountJid: string): Promise<KeychainRetryAvailability> {
    return this.invoke<KeychainRetryAvailability>('openpgp_keychain_retry_available', { accountJid })
  }

  protected override async retryRefusedKeychainAccess(accountJid: string): Promise<KeyBundle> {
    return this.invoke<KeyBundle>('openpgp_retry_keychain_access', { accountJid })
  }

  protected async forgetAccount(accountJid: string): Promise<void> {
    await this.invoke<void>('openpgp_forget_account', { accountJid })
  }

  // ---------------------------------------------------------------------------
  // File I/O (native dialogs supplied by the host)
  // ---------------------------------------------------------------------------

  async exportKeyToFile(passphrase: string): Promise<boolean> {
    const ctx = this.requireCtx()
    if (!this.ownBundle) {
      throw new E2EEPluginError(
        'permanent',
        'no-identity',
        'SequoiaPgpPlugin: no identity to export — call ensureIdentity first',
      )
    }
    let armoredMessage: string
    try {
      armoredMessage = await this.buildExportArmor(passphrase)
    } catch (err) {
      throw this.toPluginError('exportKeyToFile', err)
    }
    return this.fileIO.saveFile(keyExportFilename(ctx.account.jid), armoredMessage)
  }

  async exportSingleKeyToFile(fingerprint: string, passphrase: string): Promise<boolean> {
    const ctx = this.requireCtx()
    if (!this.ownBundle) {
      throw new E2EEPluginError(
        'permanent',
        'no-identity',
        'SequoiaPgpPlugin: no identity to export — call ensureIdentity first',
      )
    }
    let armoredMessage: string
    try {
      armoredMessage = await this.buildSingleKeyExportArmor(fingerprint, passphrase)
    } catch (err) {
      throw this.toPluginError('exportSingleKeyToFile', err)
    }
    return this.fileIO.saveFile(
      singleKeyExportFilename(ctx.account.jid, fingerprint),
      armoredMessage,
    )
  }

  async pickKeyFile(): Promise<string | null> {
    return this.fileIO.pickFile()
  }

  // ---------------------------------------------------------------------------
  // Tauri-specific extras (not part of E2EEPlugin interface)
  // ---------------------------------------------------------------------------

  /** @internal Used by the settings UI to check if a key already exists on disk. */
  async hasPersistedKey(): Promise<boolean> {
    const ctx = this.requireCtx()
    // Neither a failed nor a lost call establishes absence. In particular it
    // must not grant the silent-generation path access to an unknown identity.
    return this.invoke<boolean>('openpgp_has_persisted_key', {
      accountJid: ctx.account.jid,
    })
  }

  // ---------------------------------------------------------------------------
  // Classify errors at the Tauri boundary (kept for backward compat with tests)
  // ---------------------------------------------------------------------------

  /** @internal */
  static classifyBoundaryError(err: unknown) {
    return classifyBoundaryError(err)
  }
}
