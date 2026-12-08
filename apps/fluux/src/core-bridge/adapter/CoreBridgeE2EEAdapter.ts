// @scope.file fluux.core_bridge.adapter.e2ee
// @hash sha256:651c372e9ee9b3d4
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @implements spec.openpgp_unlock sha256:184d69f9b5ca3872
// @ref default fluux.core_bridge.types sha256:451de549786872be
// @ref default fluux.core_bridge.wasm_worker_bridge sha256:061ed1e3de709828
// @ref default app.e2ee.openpgp_trust_view sha256:a9135c2f7ef2ce69
// @ref default app.e2ee.local_storage_storage_backend sha256:f160550c7e0eec1e
// @ref default openpgp.recovery_errors sha256:4a8041789a730559
// @ref default openpgp.unlock_lease sha256:b5f56ed110305946
// @ref default sdk.core.e2ee.errors sha256:a61985abf09cb7c7
// @ref default sdk.e2ee.manager sha256:15de94aa550e19ae
// @ref default app.stores.encryption_settings_store sha256:5116cba3961c7570
// E2EE manager + OpenPGP plugin adapter implementing `OpenPGPTrustView`, `ConversationSecuritySource`, and every OpenPGP lifecycle/PQC/trust/backup/conflict UI action over `CoreBridge` commands, plus Web/PWA legacy `fluux-e2ee-*` IndexedDB private-key migration.

import {
  E2EEPluginError,
  type BareJID,
  type ConversationSecurity,
  type ConversationTarget,
  type E2EELogger,
  type E2EEProtocolDescriptor,
  type IdentityInfo,
  type IdentityTrustDecision,
  type PeerIdentity,
  type PeerIdentityGroup,
  type SecurityContextUpdate,
  type TrustState,
} from '@fluux/sdk'

export type E2EESendPolicy = 'opportunistic' | 'strict'
import {
  NoRecoveryAvailableError,
  OPENPGP_DESCRIPTOR,
  webPassphraseSession,
  type BackupProbeResult,
  type BackupRecoveryMode,
  type BackupStatus,
  type KeyBundle,
  type KeychainRetryAvailability,
  type KeychainRetryState,
  type KeyDecision,
  type KeyInstallOptions,
  type OwnKeyConflict,
  type RestoreResult,
  type SecondaryKeyInfo as PluginSecondaryKeyInfo,
  type ServerPublishedKeyInfo,
  type TrustStateVerdict,
} from '@fluux/openpgp-plugin'
import type { ConversationSecuritySource, OpenPGPTrustView } from '@/e2ee/openpgpTrustView'
import { LocalStorageStorageBackend } from '@/e2ee/LocalStorageStorageBackend'
import { isOpenpgpEnabled } from '@/stores/encryptionSettingsStore'
import { WasmWorkerCoreBridge } from '../wasmWorkerBridge'
import type {
  AccountSnapshot,
  BackupDestination,
  BackupSource,
  CoreBridge,
  CoreEvent,
  KeyProfile,
  OpenPgpAccountStatus,
  OwnKeyConflictInfo,
  PeerKeySummary,
  ProbeRemoteIdentityResult,
  PublicKeyInfo,
  SecondaryKeyInfo,
  ServerPublishedKeyEntry,
  TrustAction,
  VerifyBackupCodeResult,
} from '../types'

const NO_DECISIONS: Readonly<Record<string, KeyDecision>> = Object.freeze({})
const WEB_UNLOCK_DURATION_MS = 24 * 60 * 60 * 1000

export interface PasskeyUnlockGuard {
  fingerprint?: string
  signal?: AbortSignal
  isCurrent?: () => boolean | Promise<boolean>
}

const LEGACY_KEY_STORE_CANDIDATES: ReadonlyArray<{ storeName: string; keys: readonly string[] }> = [
  {
    storeName: 'kv',
    keys: [
      'e2ee/openpgp\0private-key',
      'e2ee/openpgp/private-key',
      'private-key',
      'openpgp/private-key',
    ],
  },
  {
    storeName: 'e2ee',
    keys: [
      'e2ee/openpgp\0private-key',
      'e2ee/openpgp/private-key',
      'private-key',
    ],
  },
]

const KEY_PROFILES = new Set<KeyProfile>(['v4-cv25519', 'v6-cv25519', 'v6-pqc', 'v6-pqc-high'])
const PEP_BACKUP_SENTINEL = '__yakyu_core_pep_backup__'
const LEGACY_TRUST_MIGRATION_PREFIX = 'yakyu-core-trust-migrated:'
const LEGACY_LOCAL_STORE_BASE = 'fluux-e2ee-store'

function isKeyProfile(value: unknown): value is KeyProfile {
  return typeof value === 'string' && KEY_PROFILES.has(value as KeyProfile)
}

interface LegacyDbCandidate {
  dbName: string
  ambiguous: boolean
}

function legacyIndexedDbCandidates(accountJid: string): LegacyDbCandidate[] {
  const sanitized = accountJid.replace(/[^a-zA-Z0-9@._-]/g, '_')
  const legacyName = `fluux-e2ee-${sanitized}`
  const v2Name = `fluux-e2ee:v2:${accountJid}`
  return sanitized.includes('_')
    ? [
        { dbName: v2Name, ambiguous: false },
        { dbName: legacyName, ambiguous: true },
      ]
    : [
        { dbName: legacyName, ambiguous: false },
        { dbName: v2Name, ambiguous: false },
      ]
}

function isAmbiguousLegacyDbName(dbName: string, accountJid: string): boolean {
  const sanitized = accountJid.replace(/[^a-zA-Z0-9@._-]/g, '_')
  return sanitized.includes('_') && dbName === `fluux-e2ee-${sanitized}`
}

function extractLegacyArmoredKey(rawBytes: Uint8Array): string | null {
  const text = new TextDecoder('utf-8', { fatal: false }).decode(rawBytes).trim()
  if (!text) return null
  if (text.startsWith('{')) {
    try {
      const parsed = JSON.parse(text) as {
        armored?: unknown
        privateKeyArmored?: unknown
        secretArmored?: unknown
      }
      const candidate = parsed.privateKeyArmored ?? parsed.secretArmored ?? parsed.armored
      if (typeof candidate === 'string' && candidate.includes('-----BEGIN PGP ')) {
        return candidate.trim()
      }
    } catch {
      // Fall through to raw decoded text.
    }
  }
  return text.includes('-----BEGIN PGP ') ? text : null
}

const LEGACY_DECRYPT_ONLY_KEYS = [
  'e2ee/openpgp\0decrypt-only-keys',
  'e2ee/openpgp/decrypt-only-keys',
  'decrypt-only-keys',
] as const

const LEGACY_TRUST_RECORDS_KEYS = [
  'e2ee/openpgp\0trust-records',
  'e2ee/openpgp/trust-records',
  'trust-records',
] as const

const LEGACY_TRUST_SEAL_KEYS = [
  'e2ee/openpgp\0trust-seal',
  'e2ee/openpgp/trust-seal',
  'trust-seal',
] as const

const LEGACY_TRUST_SEAL_WRITTEN_KEYS = [
  'e2ee/openpgp\0trust-seal-written',
  'e2ee/openpgp/trust-seal-written',
  'trust-seal-written',
] as const

function extractLegacySecondaryArmoredKeys(rawBytes: Uint8Array): string[] {
  const text = new TextDecoder('utf-8', { fatal: false }).decode(rawBytes).trim()
  if (!text) return []
  const out: string[] = []
  const pushFromValue = (val: unknown) => {
    if (typeof val === 'string') {
      const trimmed = val.trim()
      if (trimmed.includes('-----BEGIN PGP ')) out.push(trimmed)
      return
    }
    if (val && typeof val === 'object') {
      const obj = val as { armored?: unknown; privateKeyArmored?: unknown; secretArmored?: unknown }
      const candidate = obj.privateKeyArmored ?? obj.secretArmored ?? obj.armored
      if (typeof candidate === 'string' && candidate.includes('-----BEGIN PGP ')) {
        out.push(candidate.trim())
      }
    }
  }
  if (text.startsWith('[') || text.startsWith('{')) {
    try {
      const parsed = JSON.parse(text) as unknown
      if (Array.isArray(parsed)) {
        for (const item of parsed) pushFromValue(item)
      } else {
        pushFromValue(parsed)
      }
      return out
    } catch {
      // Fall through to raw armored text check.
    }
  }
  if (text.includes('-----BEGIN PGP ')) {
    out.push(text)
  }
  return out
}

async function readFirstLegacySlot(
  bridge: WasmWorkerCoreBridge,
  dbName: string,
  storeName: string,
  keys: readonly string[],
): Promise<Uint8Array | null> {
  for (const key of keys) {
    try {
      const bytes = await bridge.readLegacyKeySlot(dbName, storeName, key)
      if (bytes && bytes.byteLength > 0) return bytes
    } catch {
      // Probe next key variant cleanly.
    }
  }
  return null
}

/**
 * Cryptographically verify that an armored private key read from an ambiguous
 * `_`-colliding legacy `fluux-e2ee-*` database exclusively belongs to `accountJid`
 * (single private key, single self-certified User ID matching `xmpp:<bareJid>`).
 * Prefers WASM Sequoia (`verify_exclusive_tsk_uid`) so RFC 9980 v6 PQC keys validate
 * cleanly, falling back to OpenPGP.js ONLY when the bridge does not expose it.
 */
async function verifyAmbiguousLegacyKeyOwnership(
  rawBytes: Uint8Array,
  accountJid: string,
  bridge?: CoreBridge,
): Promise<boolean> {
  const armored = extractLegacyArmoredKey(rawBytes)
  if (!armored) return false
  const header = '-----BEGIN PGP PRIVATE KEY BLOCK-----'
  const footer = '-----END PGP PRIVATE KEY BLOCK-----'
  if (
    !armored.startsWith(header) ||
    !armored.endsWith(footer) ||
    armored.split('-----BEGIN PGP ').length !== 2
  ) {
    return false
  }
  const expectedUid = `xmpp:${bareJid(accountJid)}`
  if (
    bridge instanceof WasmWorkerCoreBridge &&
    typeof bridge.verifyExclusiveTskUid === 'function'
  ) {
    try {
      const wasmVerdict = await bridge.verifyExclusiveTskUid(armored, expectedUid)
      if (typeof wasmVerdict === 'boolean') {
        return wasmVerdict
      }
    } catch {
      // Legacy mock worker may not implement `verifyExclusiveTskUid`; fall through to OpenPGP.js.
    }
  }
  try {
    const { config, readPrivateKeys, SecretKeyPacket } = await import('openpgp')
    const keys = await readPrivateKeys({ armoredKeys: armored })
    const key = keys[0]
    const user = key?.users[0]
    if (
      keys.length !== 1 ||
      key.users.length !== 1 ||
      (user?.userID?.userID ?? '').toLowerCase() !== expectedUid ||
      !(key.keyPacket instanceof SecretKeyPacket) ||
      key.keyPacket.isMissingSecretKeyMaterial()
    ) {
      return false
    }
    const now = new Date()
    await key.verifyPrimaryKey(now)
    await user.verify(now, config)
    return true
  } catch {
    return false
  }
}

function decodeLegacyFallbackValue(raw: string, kind: 'json-or-armor' | 'flag'): string {
  const trimmed = raw.trim()
  if (kind === 'flag') {
    const lower = trimmed.toLowerCase()
    if (lower === '1' || lower === '0' || lower === 'true' || lower === 'false') {
      return trimmed
    }
  } else if (
    trimmed.startsWith('{') ||
    trimmed.startsWith('[') ||
    trimmed.startsWith('-----BEGIN ')
  ) {
    return trimmed
  }
  try {
    const binary = atob(trimmed)
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  } catch {
    return trimmed
  }
}

async function readLegacyLocalStorageTrustEntry(
  backend: LocalStorageStorageBackend,
  jid: string,
  pluginKey: string,
  plainFallbackKeys: readonly string[],
  kind: 'json-or-armor' | 'flag',
): Promise<string | undefined> {
  try {
    const bytes = await backend.get(pluginKey)
    if (bytes && bytes.byteLength > 0) {
      return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
    }
  } catch {
    // Fall through to plain fallback keys.
  }
  if (typeof localStorage === 'undefined') return undefined
  const prefix = `${LEGACY_LOCAL_STORE_BASE}:${jid}:`
  try {
    for (const fallbackKey of plainFallbackKeys) {
      const val = localStorage.getItem(prefix + fallbackKey)
      if (val !== null && val.length > 0) {
        return decodeLegacyFallbackValue(val, kind)
      }
    }
  } catch {
    // localStorage may be unavailable in restricted contexts.
  }
  return undefined
}

function isTauriDesktopEnv(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window
}

function sanitizeFilenameSegment(value: string): string {
  return value.replace(/[^a-zA-Z0-9@._-]/g, '_')
}

async function saveTextFile(content: string, defaultFilename: string): Promise<boolean> {
  if (isTauriDesktopEnv()) {
    try {
      const { save } = await import('@tauri-apps/plugin-dialog')
      const { writeTextFile } = await import('@tauri-apps/plugin-fs')
      const filePath = await save({
        defaultPath: defaultFilename,
        filters: [{ name: 'OpenPGP Armored', extensions: ['asc', 'pgp', 'gpg'] }],
      })
      if (!filePath) return false
      await writeTextFile(filePath, content)
      return true
    } catch {
      // Fall through to browser download when Tauri plugins are unavailable (e.g. unit tests).
    }
  }
  if (typeof document === 'undefined' || typeof URL === 'undefined') return false
  const blob = new Blob([content], { type: 'application/pgp-keys;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  try {
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = defaultFilename
    anchor.style.display = 'none'
    document.body.appendChild(anchor)
    anchor.click()
    document.body.removeChild(anchor)
    return true
  } finally {
    URL.revokeObjectURL(url)
  }
}

async function pickArmoredKeyFile(): Promise<string | null> {
  if (isTauriDesktopEnv()) {
    try {
      const { open } = await import('@tauri-apps/plugin-dialog')
      const { readTextFile } = await import('@tauri-apps/plugin-fs')
      const selected = await open({
        multiple: false,
        filters: [{ name: 'OpenPGP Key / Backup', extensions: ['asc', 'pgp', 'gpg'] }],
      })
      const path = typeof selected === 'string' ? selected : Array.isArray(selected) ? selected[0] : null
      if (!path) return null
      return await readTextFile(path)
    } catch {
      // Fall through to browser file picker when Tauri dialog plugin is unavailable.
    }
  }
  if (typeof document === 'undefined') return null
  return new Promise<string | null>((resolve) => {
    const input = document.createElement('input')
    input.type = 'file'
    input.accept = '.asc,.pgp,.gpg'
    input.style.display = 'none'
    document.body.appendChild(input)

    const cleanup = () => {
      if (input.parentNode) input.parentNode.removeChild(input)
    }

    input.onchange = () => {
      const file = input.files?.[0]
      cleanup()
      if (!file) {
        resolve(null)
        return
      }
      const reader = new FileReader()
      reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : null)
      reader.onerror = () => resolve(null)
      reader.readAsText(file)
    }

    input.oncancel = () => {
      cleanup()
      resolve(null)
    }

    input.click()
  })
}

function bareJid(jid: string): string {
  const idx = jid.indexOf('/')
  return (idx >= 0 ? jid.slice(0, idx) : jid).trim().toLowerCase()
}

function defaultOpenPgpStatus(): OpenPgpAccountStatus {
  return {
    hasKey: false,
    secondaryKeys: [],
    trustVerdict: { status: 'uninitialized' },
    publishedOnServer: false,
    pqcPinnedPeers: [],
    isLocked: false,
    ownKeyConflict: null,
    keychainBacked: false,
  }
}

function toTrustAction(decision: IdentityTrustDecision | TrustAction): TrustAction {
  if (decision === 'untrusted' || decision === 'distrusted') return 'distrusted'
  if (decision === 'verified') return 'verified'
  return 'tofu'
}

function toIdentityDecisions(
  allowed: readonly KeyDecision[],
): IdentityTrustDecision[] {
  const out: IdentityTrustDecision[] = []
  for (const d of allowed) {
    if (d === 'verified' || d === 'tofu' || d === 'untrusted') {
      out.push(d)
    }
  }
  return out
}

function formatKeyAlgorithm(key: {
  primaryAlgorithm?: string
  encryptionAlgorithms?: string[]
}): string | undefined {
  const parts = [key.primaryAlgorithm, ...(key.encryptionAlgorithms ?? [])].filter(
    (s): s is string => Boolean(s && s.trim().length > 0),
  )
  return parts.length > 0 ? parts.join(' · ') : undefined
}

function mapPeerKeySummaryToIdentity(key: PeerKeySummary): PeerIdentity {
  return {
    id: key.fingerprint.toUpperCase(),
    fingerprint: key.fingerprint.toUpperCase(),
    trust: key.standing.trust,
    usedForEncryption: key.standing.used,
    ...(key.standing.used ? {} : { notUsedReason: key.standing.notUsedReason }),
    algorithm: formatKeyAlgorithm(key),
    isPostQuantum: key.isPostQuantum,
    allowedDecisions: toIdentityDecisions(key.standing.allowedDecisions),
  }
}

function normalizeConflict(conflict: OwnKeyConflictInfo | null | undefined): OwnKeyConflict | null {
  if (!conflict) return null
  const kind: OwnKeyConflict['kind'] =
    conflict.kind === 'subkey-mismatch' ? 'subkey-mismatch' : 'primary-mismatch'
  return {
    kind,
    localFingerprint: conflict.localFingerprint,
    publishedFingerprint: conflict.publishedFingerprint,
    publishedDate: conflict.publishedDate ?? '',
  }
}

function mapServerPublishedEntry(
  entry: ServerPublishedKeyEntry,
  localPrimaryFp: string | null,
): ServerPublishedKeyInfo {
  const fp = entry.fingerprint.toUpperCase()
  const isLocalPrimary =
    entry.isLocalPrimary ??
    Boolean(localPrimaryFp && localPrimaryFp.toUpperCase() === fp)
  const inferredPqc = entry.isPostQuantum === true || entry.is_v6 === true
  const inferredVersion = entry.version ?? (entry.is_v6 === true ? 6 : entry.is_v6 === false ? 4 : undefined)
  return {
    fingerprint: fp,
    isLocalPrimary,
    dataNodePresent: entry.dataNodePresent ?? true,
    createdAt: entry.createdAt ?? entry.date ?? undefined,
    version: inferredVersion,
    primaryAlgorithm: entry.primaryAlgorithm ?? (inferredPqc ? 'Ed25519 / ML-KEM' : undefined),
    encryptionAlgorithms: entry.encryptionAlgorithms ?? undefined,
    isPostQuantum: inferredPqc,
  }
}

const silentLogger: E2EELogger = {
  debug: () => {},
  info: () => {},
  warn: () => {},
  error: () => {},
}

export interface CoreBridgeE2EEAdapterOptions {
  bridge: CoreBridge
  accountJid: string
  logger?: E2EELogger
  onEmitKeyUnlocked?: () => void
}

/**
 * OpenPGP plugin view returned by `CoreBridgeE2EEAdapter.getPlugin('openpgp')`.
 * Implements `OpenPGPTrustView` plus every method consumed by OpenPGP settings,
 * PQC controls, verification, conflict resolution, unlock, and backup dialogs.
 */
export interface CoreBridgeOpenPgpPlugin extends OpenPGPTrustView {
  readonly descriptor: E2EEProtocolDescriptor
  getOwnKeyInfo(): {
    fingerprint: string
    version?: number
    primaryAlgorithm?: string
    encryptionAlgorithms?: string[]
    isPostQuantum?: boolean
    createdAt?: string
    keychainBacked?: boolean
  } | null
  getOwnFingerprint(): string | null
  getLocalFingerprint(): Promise<string | null>
  isKeychainBacked(): boolean | null
  isKeyRecoveryNeeded(): boolean
  isBackupRestoreUncertain(): boolean
  hasNoLocalKey(): Promise<boolean>
  generateOrUpgradeKey(profile?: KeyProfile, publish?: boolean, passphrase?: string): Promise<PublicKeyInfo>
  upgradeToPostQuantum(): Promise<{ fingerprint: string }>
  rotateEncryptionSubkey(publish?: boolean): Promise<PublicKeyInfo>
  rotateEncryptionKey(passphraseOrPublish?: string | boolean, publish?: boolean): Promise<PublicKeyInfo>
  rotatePrimaryKey(passphraseOrProfile?: string, publish?: boolean): Promise<PublicKeyInfo>
  isLocked(): boolean
  retireAndGenerateIdentity(passphrase?: string): Promise<IdentityInfo>
  publishPublicKey(): Promise<OpenPgpAccountStatus>
  retractPublicKeys(): Promise<void>
  retractSecretKeyBackup(): Promise<void>
  deleteIdentity(): Promise<void>
  deletePrimaryKeyPromotingSecondary(
    promoteFingerprint?: string,
  ): Promise<{ deletedFingerprint: string; promotedFingerprint: string }>
  runOwnKeyChange<T>(flow: () => Promise<T>): Promise<T>
  exportPublicKey(): Promise<string>
  exportSecretKey(passphrase: string, fingerprint?: string): Promise<string>
  exportKeyToFile(passphrase: string): Promise<boolean>
  exportSingleKeyToFile(fingerprint: string, passphrase: string): Promise<boolean>
  pickKeyFile(): Promise<string | null>
  pickBackupFile(): Promise<string | null>
  importSecretKey(armored: string, passphrase: string, asSecondary?: boolean): Promise<PublicKeyInfo>
  listSecondaryKeys(): Promise<SecondaryKeyInfo[]>
  getCachedDecryptOnlyKeys(): PluginSecondaryKeyInfo[]
  listDecryptOnlyKeys(): Promise<PluginSecondaryKeyInfo[]>
  importDecryptOnlyKey(armored: string, passphrase: string): Promise<PluginSecondaryKeyInfo[]>
  removeSecondaryKey(fingerprint: string): Promise<void>
  removeDecryptOnlyKey(fingerprint: string): Promise<void>
  promoteSecondaryKey(fingerprint: string, publish?: boolean): Promise<PublicKeyInfo>
  promoteDecryptOnlyKeyToPrimary(fingerprint: string): Promise<{ fingerprint: string }>
  listServerPublishedKeys(): Promise<ServerPublishedKeyInfo[]>
  retractServerPublishedKey(fingerprint: string): Promise<void>
  discoverPeerKeys(peerJid: string): Promise<PeerKeySummary[]>
  createBackup(
    passphrase: string,
    options?: { useAead?: boolean; destination?: BackupDestination },
  ): Promise<{ published: boolean; armored?: string; node?: string }>
  backupSecretKey(
    passphrase: string,
    options?: { useAead?: boolean; destination?: BackupDestination },
  ): Promise<{ published: boolean; armored?: string; node?: string }>
  restoreBackup(
    passphrase: string,
    source?: BackupSource,
  ): Promise<IdentityInfo>
  restoreSecretKey(passphrase: string, recovery?: BackupRecoveryMode): Promise<RestoreResult>
  importKeyFromFile(armored: string, passphrase: string, recovery?: BackupRecoveryMode): Promise<RestoreResult>
  installSelectedKey(
    backupMessage: string,
    passphrase: string,
    fingerprint: string,
    options?: KeyInstallOptions,
  ): Promise<IdentityInfo>
  checkBackupWithCode(passphrase: string): Promise<{ outcome: 'confirmed' | 'other-key'; status: BackupStatus }>
  probeRemoteIdentity(): Promise<ProbeRemoteIdentityResult>
  probeSecretKeyBackup(): Promise<BackupProbeResult>
  inspectSecretKeyBackup(): Promise<BackupStatus>
  getBackedUpFingerprint(): string | null
  backupHoldsOtherKey(): boolean
  setKeyTrust(peerJid: string, fingerprint: string, trust: TrustAction | IdentityTrustDecision): Promise<void>
  resealTrustState(): Promise<TrustStateVerdict>
  syncVerifications(push?: boolean): Promise<unknown>
  resolveOwnKeyConflict(strategy: 'overwriteServer' | 'importFromServer', passphrase?: string): Promise<OpenPgpAccountStatus>
  resolveOwnKeyConflict_overwriteServer(): Promise<void>
  resolveOwnKeyConflict_importFromServer(passphrase: string): Promise<OpenPgpAccountStatus>
  unlockOpenPgp(passphrase: string, expiresAt?: number | null): Promise<OpenPgpAccountStatus>
  unlock(passphrase: string, expiresAt?: number | null, localOnly?: boolean): Promise<{ recovered: boolean }>
  unlockWithPasskey(passphrase: string, guard?: PasskeyUnlockGuard): Promise<void>
  lockOpenPgp(): Promise<OpenPgpAccountStatus>
  lock(): Promise<void>
  isKeyStorageUnavailable(): boolean
  keychainRetryState(): Promise<KeychainRetryState>
  retryKeychainAccess(): Promise<IdentityInfo>
  notificationVerifierSnapshot(
    accountJid: string,
  ): Record<string, { fingerprint: string; publicArmored: string }[]> | null
  checkLegacyWebKeySlot(): Promise<{ found: boolean; dbName: string; storeName?: string; key?: string }>
  migrateLegacyWebKeySlot(passphrase: string): Promise<boolean>
}

/**
 * Strangler-fig `E2EEManager` + OpenPGP plugin adapter backed by `CoreBridge`.
 */
const BACKED_UP_FP_STORAGE_PREFIX = 'fluux:openpgp:backed-up-fp:'

function readPersistedBackedUpFingerprint(accountJid: string): string | null {
  if (!accountJid || typeof localStorage === 'undefined') return null
  try {
    const val = localStorage.getItem(`${BACKED_UP_FP_STORAGE_PREFIX}${accountJid}`)
    return val ? val.trim().toUpperCase() || null : null
  } catch {
    return null
  }
}

function writePersistedBackedUpFingerprint(accountJid: string, fp: string | null): void {
  if (!accountJid || typeof localStorage === 'undefined') return
  try {
    const key = `${BACKED_UP_FP_STORAGE_PREFIX}${accountJid}`
    if (fp && fp.trim()) {
      localStorage.setItem(key, fp.trim().toUpperCase())
    } else {
      localStorage.removeItem(key)
    }
  } catch {
    // Ignore storage quota/availability errors.
  }
}

export class CoreBridgeE2EEAdapter implements ConversationSecuritySource {
  private readonly bridge: CoreBridge
  private accountJid: string
  private readonly bridgeLogger: E2EELogger
  private readonly onEmitKeyUnlocked?: () => void

  private status: OpenPgpAccountStatus = defaultOpenPgpStatus()
  private cachedVerdict: TrustStateVerdict = Object.freeze({ status: 'uninitialized' })
  private cachedConflict: OwnKeyConflict | null = null
  private readonly peerKeys = new Map<string, PeerKeySummary[]>()
  private readonly confirmedInactivePeers = new Set<string>()
  private readonly cachedDecisions = new Map<string, Readonly<Record<string, KeyDecision>>>()
  private readonly forcedPlaintext = new Set<string>()
  private readonly roomOpenPgpRequired = new Set<string>()
  private bridgeSendPolicy: E2EESendPolicy = 'strict'
  private lastBackupProbe: {
    probed: boolean
    hasSecretKeyBackup: boolean
    backedUpFingerprint: string | null
  } = {
    probed: false,
    hasSecretKeyBackup: false,
    backedUpFingerprint: null,
  }

  private readonly trustViewListeners = new Set<(peers: readonly string[] | null) => void>()
  private readonly bridgeConversationSecurityListeners = new Set<(peer: BareJID | null) => void>()
  private readonly bridgeSecurityContextListeners = new Set<(update: SecurityContextUpdate) => void>()
  private bridgePluginRegisteredCallback: ((pluginId: string) => void) | null = null
  private bridgePluginUnregisteredCallback: ((pluginId: string) => void) | null = null
  private bridgePeerKeysChangedCallback: ((peer: BareJID) => void) | null = null
  private bridgeKeyUnlockedCallback: (() => void) | null = null
  private suppressingEventKeyUnlocked = 0
  private lockingFromAdapter = false
  private hadActivePassphraseLease = false
  private unsubscribePassphraseSession: (() => void) | null = null
  private detachBrowserExpiryListeners: (() => void) | null = null
  private pendingNativeIdentity: Promise<void> | null = null
  private backupRestoreUncertain = false
  private lastProbeError: unknown = null
  private keyStorageError: string | null = null

  readonly openpgpPlugin: CoreBridgeOpenPgpPlugin

  constructor(options: CoreBridgeE2EEAdapterOptions) {
    this.bridge = options.bridge
    this.accountJid = bareJid(options.accountJid)
    this.bridgeLogger = options.logger ?? silentLogger
    this.onEmitKeyUnlocked = options.onEmitKeyUnlocked
    const persistedFp = readPersistedBackedUpFingerprint(this.accountJid)
    if (persistedFp) {
      this.lastBackupProbe = {
        probed: false,
        hasSecretKeyBackup: true,
        backedUpFingerprint: persistedFp,
      }
    }
    this.openpgpPlugin = this.createPluginView()
    this.bindPassphraseSessionWatcher()
  }

  private resetAccountState(): void {
    this.status = defaultOpenPgpStatus()
    this.cachedVerdict = Object.freeze({ status: 'uninitialized' })
    this.cachedConflict = null
    this.lastBackupProbe = {
      probed: false,
      hasSecretKeyBackup: false,
      backedUpFingerprint: null,
    }
    this.pendingNativeIdentity = null
    this.backupRestoreUncertain = false
    this.lastProbeError = null
    this.keyStorageError = null
    this.peerKeys.clear()
    this.confirmedInactivePeers.clear()
    this.cachedDecisions.clear()
    this.forcedPlaintext.clear()
    this.roomOpenPgpRequired.clear()
    this.peerRefreshTimestamps.clear()
    this.peerRefreshInFlight.clear()
  }

  /** Update the account JID once login / hydration binds a bare JID. */
  setAccountJid(jid: string): void {
    const next = bareJid(jid)
    if (next === this.accountJid) return
    this.resetAccountState()
    this.accountJid = next
    const persistedFp = readPersistedBackedUpFingerprint(next)
    if (persistedFp) {
      this.lastBackupProbe = {
        probed: false,
        hasSecretKeyBackup: true,
        backedUpFingerprint: persistedFp,
      }
    }
    this.bindPassphraseSessionWatcher()
    this.notifyTrustView(null)
    this.notifySecurityChanged(null)
  }

  private detachPassphraseSessionWatcher(): void {
    this.unsubscribePassphraseSession?.()
    this.unsubscribePassphraseSession = null
    this.detachBrowserExpiryListeners?.()
    this.detachBrowserExpiryListeners = null
    this.hadActivePassphraseLease = false
  }

  private bindPassphraseSessionWatcher(): void {
    this.detachPassphraseSessionWatcher()
    if (this.bridge.kind !== 'wasm-worker' || !this.accountJid) return

    const watchedJid = this.accountJid
    const session = webPassphraseSession(watchedJid)
    this.hadActivePassphraseLease = session.get() !== null

    this.unsubscribePassphraseSession = session.subscribe(() => {
      if (this.accountJid !== watchedJid) return
      const nowHasLease = session.get() !== null
      const transitionedToNull = this.hadActivePassphraseLease && !nowHasLease
      this.hadActivePassphraseLease = nowHasLease
      if (!transitionedToNull || this.lockingFromAdapter) return
      if (!this.status.hasKey || this.status.isLocked) return

      this.lockingFromAdapter = true
      void this.bridge
        .dispatch<OpenPgpAccountStatus>({
          type: 'lockOpenPgp',
          account_jid: watchedJid,
        })
        .then(status => {
          if (this.accountJid !== watchedJid || session.get() !== null) return
          if (status && typeof status === 'object' && 'hasKey' in status) {
            this.applyOpenPgpStatus(status, true, null, true)
          } else {
            this.applyOpenPgpStatus(
              {
                ...this.status,
                hasKey: false,
                isLocked: true,
                lockedFingerprint: this.status.primaryKey?.fingerprint ?? this.status.lockedFingerprint,
                primaryKey: undefined,
              },
              true,
              null,
              true,
            )
          }
        })
        .catch(() => {})
        .finally(() => {
          this.lockingFromAdapter = false
        })
    })

    const onBrowserWake = () => {
      if (this.accountJid !== watchedJid) return
      webPassphraseSession(watchedJid).expire()
    }
    const cleanups: Array<() => void> = []
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('pageshow', onBrowserWake)
      cleanups.push(() => window.removeEventListener('pageshow', onBrowserWake))
    }
    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
      document.addEventListener('visibilitychange', onBrowserWake)
      cleanups.push(() => document.removeEventListener('visibilitychange', onBrowserWake))
    }
    if (cleanups.length > 0) {
      this.detachBrowserExpiryListeners = () => {
        for (const fn of cleanups) {
          try {
            fn()
          } catch {
            // Isolate listener removal failures.
          }
        }
      }
    }
  }

  /**
   * Idempotent native Keychain auto-initialization (Tauri desktop):
   * generates a brand-new `v6-pqc` key ONLY when the device has no local key
   * AND the server probe confirms zero published public keys and no PEP backup.
   */
  async ensureNativeIdentity(): Promise<void> {
    if (this.bridge.kind === 'wasm-worker' || !this.accountJid) return
    if (this.pendingNativeIdentity) return this.pendingNativeIdentity

    const run = (async () => {
      const noLocalKey = await this.openpgpPlugin.hasNoLocalKey()
      if (!noLocalKey) return
      let probe: ProbeRemoteIdentityResult
      try {
        probe = await this.openpgpPlugin.probeRemoteIdentity()
      } catch {
        // Server unreachable or probe failed — never silently fork identity.
        return
      }
      if (
        probe.hasSecretKeyBackup ||
        (Array.isArray(probe.publicKeys) && probe.publicKeys.length > 0)
      ) {
        return
      }
      this.suppressingEventKeyUnlocked += 1
      try {
        await this.openpgpPlugin.generateOrUpgradeKey('v6-pqc', true)
      } finally {
        this.suppressingEventKeyUnlocked -= 1
      }
      if (this.status.hasKey && !this.status.isLocked) {
        this.bridgeKeyUnlockedCallback?.()
        this.onEmitKeyUnlocked?.()
      }
    })().finally(() => {
      if (this.pendingNativeIdentity === run) {
        this.pendingNativeIdentity = null
      }
    })
    this.pendingNativeIdentity = run
    return run
  }

  private pluginEnabled = true
  private readonly peerRefreshTimestamps = new Map<string, number>()
  private readonly peerRefreshInFlight = new Map<string, Promise<PeerKeySummary[]>>()

  getAccountJid(): BareJID {
    return this.accountJid
  }

  getDiagnosticLogger(): E2EELogger {
    return this.bridgeLogger
  }

  getPlugin(id: string): CoreBridgeOpenPgpPlugin | null {
    if (!this.pluginEnabled) return null
    return id === OPENPGP_DESCRIPTOR.id ? this.openpgpPlugin : null
  }

  listPlugins(): E2EEProtocolDescriptor[] {
    return this.pluginEnabled ? [OPENPGP_DESCRIPTOR] : []
  }

  getDiscoFeatures(): string[] {
    return this.pluginEnabled ? [...(OPENPGP_DESCRIPTOR.discoFeatures ?? [])] : []
  }

  hasPlugins(): boolean {
    return this.pluginEnabled
  }

  hasDeclaredPlugins(): boolean {
    return this.pluginEnabled
  }

  expectsPlugin(id: string): boolean {
    return this.pluginEnabled && id === OPENPGP_DESCRIPTOR.id
  }

  registerPlugin(): void {
    this.pluginEnabled = true
    this.notifySecurityChanged(null)
  }

  unregisterPlugin(id?: string): void {
    if (!id || id === OPENPGP_DESCRIPTOR.id) {
      this.pluginEnabled = false
      this.notifySecurityChanged(null)
    }
  }

  selfSealState(): 'unavailable' | 'locked' | 'ready' {
    if (!this.pluginEnabled) return 'unavailable'
    if (this.status.hasKey) {
      return this.status.isLocked || this.status.ownKeyConflict != null ? 'locked' : 'ready'
    }
    return this.status.isLocked || this.status.recoveryNeeded ? 'locked' : 'unavailable'
  }

  setStorage(): void {
    // Rust yakyu-core owns durable key & trust storage.
  }

  async register(): Promise<void> {
    this.bridgePluginRegisteredCallback?.(OPENPGP_DESCRIPTOR.id)
    this.notifySecurityChanged(null)
  }

  async unregister(): Promise<void> {
    this.bridgePluginUnregisteredCallback?.(OPENPGP_DESCRIPTOR.id)
    this.notifySecurityChanged(null)
  }

  async shutdown(): Promise<void> {
    this.detachPassphraseSessionWatcher()
    this.trustViewListeners.clear()
    this.bridgeConversationSecurityListeners.clear()
    this.bridgeSecurityContextListeners.clear()
  }

  setSendPolicy(policy: E2EESendPolicy): void {
    this.bridgeSendPolicy = policy
  }

  getSendPolicy(): E2EESendPolicy {
    return this.bridgeSendPolicy
  }

  onPluginRegistered(cb: (pluginId: string) => void): void {
    this.bridgePluginRegisteredCallback = cb
  }

  onPluginUnregistered(cb: (pluginId: string) => void): void {
    this.bridgePluginUnregisteredCallback = cb
  }

  onPeerKeysChanged(cb: (peer: BareJID) => void): void {
    this.bridgePeerKeysChangedCallback = cb
  }

  onKeyUnlocked(cb: () => void): void {
    this.bridgeKeyUnlockedCallback = cb
  }

  onSecurityContextUpdated(listener: (update: SecurityContextUpdate) => void): () => void {
    this.bridgeSecurityContextListeners.add(listener)
    return () => {
      this.bridgeSecurityContextListeners.delete(listener)
    }
  }

  onConversationSecurityChanged(listener: (peer: BareJID | null) => void): () => void {
    this.bridgeConversationSecurityListeners.add(listener)
    return () => {
      this.bridgeConversationSecurityListeners.delete(listener)
    }
  }

  /** Hydrate internal E2EE cache from a full `AccountSnapshot`. */
  applyAccountSnapshot(snapshot: AccountSnapshot): void {
    const nextJid = bareJid(snapshot.accountJid)
    if (nextJid !== this.accountJid) {
      this.resetAccountState()
      this.accountJid = nextJid
      this.bindPassphraseSessionWatcher()
    }
    this.applyOpenPgpStatus(snapshot.openpgp, false)

    this.peerKeys.clear()
    this.cachedDecisions.clear()
    this.confirmedInactivePeers.clear()
    for (const [peer, keys] of Object.entries(snapshot.peerKeys)) {
      this.setPeerKeysInternal(peer, keys, false)
    }
    this.forcedPlaintext.clear()
    this.roomOpenPgpRequired.clear()
    for (const conv of snapshot.conversations) {
      const convJid = bareJid(conv.jid)
      if (conv.forcedPlaintext) {
        this.forcedPlaintext.add(convJid)
      }
      if (conv.room_require_openpgp) {
        this.roomOpenPgpRequired.add(convJid)
      }
    }

    this.notifyTrustView(null)
    this.notifySecurityChanged(null)
  }

  /** Apply an incremental `CoreEvent` to the cached E2EE state. */
  applyCoreEvent(event: CoreEvent): void {
    if (event.type === 'snapshotReady') {
      const match = event.snapshot.accounts.find(a => bareJid(a.accountJid) === this.accountJid)
      if (match) this.applyAccountSnapshot(match)
      return
    }

    if (event.type === 'conversationUpdated') {
      if (bareJid(event.account_jid) !== this.accountJid) return
      const convJid = bareJid(event.conversation.jid)
      if (event.conversation.forcedPlaintext) this.forcedPlaintext.add(convJid)
      else if (event.conversation.forcedPlaintext === false) this.forcedPlaintext.delete(convJid)
      if (event.conversation.room_require_openpgp) this.roomOpenPgpRequired.add(convJid)
      else this.roomOpenPgpRequired.delete(convJid)
      return
    }

    if (
      event.type !== 'openPgpStatusChanged' &&
      event.type !== 'peerKeysUpdated' &&
      event.type !== 'trustStateChanged'
    ) {
      return
    }

    if (bareJid(event.account_jid) !== this.accountJid) return

    switch (event.type) {
      case 'openPgpStatusChanged':
        this.applyOpenPgpStatus(event.status, true, null, this.suppressingEventKeyUnlocked > 0)
        break
      case 'peerKeysUpdated':
        this.setPeerKeysInternal(event.peer_jid, event.keys, true)
        this.bridgePeerKeysChangedCallback?.(bareJid(event.peer_jid))
        break
      case 'trustStateChanged':
        this.applyOpenPgpStatus(
          { ...this.status, trustVerdict: event.verdict },
          true,
          event.peer_jid ? [bareJid(event.peer_jid)] : null,
        )
        break
    }
  }

  setForcedPlaintext(target: ConversationTarget, forced: boolean): void {
    const jid = bareJid(target.kind === 'direct' ? target.peer : target.room)
    if (forced) this.forcedPlaintext.add(jid)
    else this.forcedPlaintext.delete(jid)
    this.notifySecurityChanged(jid)
    if (this.accountJid) {
      void this.bridge
        .dispatch({
          type: 'setForcedPlaintext',
          account_jid: this.accountJid,
          conversation_jid: jid,
          forced,
        })
        .catch(() => {})
    }
  }

  isForcedPlaintext(target: ConversationTarget): boolean {
    const jid = bareJid(target.kind === 'direct' ? target.peer : target.room)
    return this.forcedPlaintext.has(jid)
  }

  /** True if Rust Core marked this MUC room as requiring OpenPGP encryption. */
  isRoomOpenPgpRequired(roomJid: string): boolean {
    return this.roomOpenPgpRequired.has(bareJid(roomJid))
  }

  /**
   * One-time desktop migration importing legacy `localStorage` OpenPGP trust records &
   * integrity seal (`fluux-e2ee-store:<jid>:*`) into Rust `yakyu-core` SQLite.
   * Marks the account migrated ONLY after Rust Core acknowledges import success.
   */
  async migrateLegacyDesktopTrustState(): Promise<boolean> {
    if (this.bridge.kind !== 'tauri' || !this.accountJid) return false
    if (typeof localStorage === 'undefined') return false

    const jid = this.accountJid
    const markerKey = `${LEGACY_TRUST_MIGRATION_PREFIX}${jid}`
    try {
      if (localStorage.getItem(markerKey) === '1') return false
    } catch {
      return false
    }

    const backend = new LocalStorageStorageBackend(jid)
    const trustRecordsJson = await readLegacyLocalStorageTrustEntry(
      backend,
      jid,
      'e2ee/openpgp\0trust-records',
      ['trust-records'],
      'json-or-armor',
    )
    const trustSealJson = await readLegacyLocalStorageTrustEntry(
      backend,
      jid,
      'e2ee/openpgp\0trust-seal',
      ['trust-state-seal', 'trust-seal'],
      'json-or-armor',
    )
    const trustSealWrittenRaw = await readLegacyLocalStorageTrustEntry(
      backend,
      jid,
      'e2ee/openpgp\0trust-seal-written',
      ['trust-state-seal-written', 'trust-seal-written'],
      'flag',
    )
    const trustSealWritten =
      trustSealWrittenRaw !== undefined
        ? trustSealWrittenRaw.trim() === '1' || trustSealWrittenRaw.trim().toLowerCase() === 'true'
        : undefined

    if (
      trustRecordsJson === undefined &&
      trustSealJson === undefined &&
      trustSealWritten === undefined
    ) {
      return false
    }

    await this.bridge.dispatch({
      type: 'importLegacyTrustState',
      account_jid: jid,
      ...(trustRecordsJson !== undefined ? { trust_records_json: trustRecordsJson } : {}),
      ...(trustSealJson !== undefined ? { trust_seal_json: trustSealJson } : {}),
      ...(trustSealWritten !== undefined ? { trust_seal_written: trustSealWritten } : {}),
    })

    try {
      localStorage.setItem(markerKey, '1')
    } catch {
      // ignore storage write failures
    }
    await this.refreshOpenPgpStatus().catch(() => {})
    return true
  }

  async getOwnFingerprint(protocolId = OPENPGP_DESCRIPTOR.id): Promise<string | null> {
    if (protocolId !== OPENPGP_DESCRIPTOR.id) return null
    return this.status.primaryKey?.fingerprint ?? null
  }

  invalidateCapability(peer: BareJID): void {
    const clean = bareJid(peer)
    this.peerKeys.delete(clean)
    this.cachedDecisions.delete(clean)
    this.notifySecurityChanged(clean)
  }

  refreshPeerKeys(peer: BareJID, options?: { force?: boolean }): boolean {
    if (!this.accountJid || !this.pluginEnabled) return false
    const clean = bareJid(peer)
    if (!clean) return false
    const now = Date.now()
    const last = this.peerRefreshTimestamps.get(clean) ?? 0
    if (!options?.force && now - last < 60_000) {
      return false
    }
    if (this.peerRefreshInFlight.has(clean)) {
      return true
    }
    this.peerRefreshTimestamps.set(clean, now)
    const pending = this.openpgpPlugin
      .discoverPeerKeys(clean)
      .catch(() => [] as PeerKeySummary[])
      .finally(() => {
        if (this.peerRefreshInFlight.get(clean) === pending) {
          this.peerRefreshInFlight.delete(clean)
        }
      })
    this.peerRefreshInFlight.set(clean, pending)
    return true
  }

  async listPeerIdentities(peer: BareJID): Promise<PeerIdentityGroup[]> {
    const clean = bareJid(peer)
    let keys = this.peerKeys.get(clean)
    if (!keys && this.accountJid) {
      try {
        keys = await this.openpgpPlugin.discoverPeerKeys(clean)
      } catch {
        keys = []
      }
    }
    const identities = (keys ?? []).map(mapPeerKeySummaryToIdentity)
    return [
      {
        protocolId: OPENPGP_DESCRIPTOR.id,
        displayName: OPENPGP_DESCRIPTOR.displayName,
        inUse: identities.some(i => i.usedForEncryption),
        identities,
      },
    ]
  }

  async setIdentityTrust(
    protocolId: string,
    peer: BareJID,
    identityId: string,
    decision: IdentityTrustDecision,
  ): Promise<void> {
    if (protocolId !== OPENPGP_DESCRIPTOR.id) return
    await this.openpgpPlugin.setKeyTrust(peer, identityId, decision)
  }

  async getConversationSecurity(target: ConversationTarget): Promise<ConversationSecurity> {
    if (!this.pluginEnabled || (this.accountJid && !isOpenpgpEnabled(this.accountJid))) {
      return { kind: 'unsupported' }
    }
    if (target.kind === 'direct') {
      const peer = bareJid(target.peer)
      if (this.forcedPlaintext.has(peer)) {
        return { kind: 'plaintextForced' }
      }
      if (!this.status.isLocked && !this.status.hasKey) {
        return { kind: 'unsupported' }
      }

      let keys = this.peerKeys.get(peer)
      const needsDiscovery =
        !keys ||
        (keys.length > 0 && !keys.some(k => k.isActive) && !this.confirmedInactivePeers.has(peer))
      if (needsDiscovery && this.accountJid) {
        try {
          keys = await this.openpgpPlugin.discoverPeerKeys(peer)
          if (keys.some(k => k.isActive)) {
            this.confirmedInactivePeers.delete(peer)
          } else {
            this.confirmedInactivePeers.add(peer)
          }
        } catch {
          if (this.status.isLocked) {
            // Cannot prove peer is plaintext-only while our key is locked: fail closed.
            return {
              kind: 'locked',
              protocolId: OPENPGP_DESCRIPTOR.id,
              displayName: OPENPGP_DESCRIPTOR.displayName,
            }
          }
          // Transient discovery error must fail closed (unusable) instead of silently downgrading to plaintext.
          return {
            kind: 'unusable',
            protocolId: OPENPGP_DESCRIPTOR.id,
            displayName: OPENPGP_DESCRIPTOR.displayName,
            problems: [
              {
                id: peer,
                code: 'key-discovery-failed',
                detail: 'Failed to query peer OpenPGP keys',
                peer,
              },
            ],
          }
        }
      }
      if (!keys || keys.length === 0 || !keys.some(k => k.isActive)) {
        const isPqcPinned = (this.status.pqcPinnedPeers ?? []).some(p => bareJid(p) === peer)
        if (isPqcPinned) {
          return {
            kind: 'unusable',
            protocolId: OPENPGP_DESCRIPTOR.id,
            displayName: OPENPGP_DESCRIPTOR.displayName,
            problems: [
              {
                id: peer,
                code: 'pqc-downgrade',
                detail: 'Post-quantum pinned peer has no active OpenPGP key',
                peer,
              },
            ],
          }
        }
        return { kind: 'unsupported' }
      }
      if (this.status.isLocked) {
        return {
          kind: 'locked',
          protocolId: OPENPGP_DESCRIPTOR.id,
          displayName: OPENPGP_DESCRIPTOR.displayName,
        }
      }

      const active = keys.filter(k => k.isActive)
      const used = active.filter(k => k.standing.used)
      const waiting = active.filter(
        k => !k.standing.used && (k.standing.notUsedReason === 'awaiting-decision' || k.standing.notUsedReason === 'trust-pending'),
      )
      const pending = waiting.filter(k => k.standing.notUsedReason === 'trust-pending')
      const distrusted = active.filter(k => !k.standing.used && k.standing.notUsedReason === 'distrusted')
      const isPqcPinned = (this.status.pqcPinnedPeers ?? []).some(p => bareJid(p) === peer)

      if (used.length > 0) {
        if (isPqcPinned && !used.some(k => k.isPostQuantum)) {
          return {
            kind: 'unusable',
            protocolId: OPENPGP_DESCRIPTOR.id,
            displayName: OPENPGP_DESCRIPTOR.displayName,
            problems: [
              {
                id: peer,
                code: 'pqc-downgrade',
                detail: 'Post-quantum pinned peer only has non-post-quantum OpenPGP key(s)',
                peer,
              },
            ],
          }
        }
        const verifiedCount = used.filter(k => k.standing.trust === 'verified').length
        const allVerified = verifiedCount === used.length
        const allVerifiedOrIntroduced = used.every(
          k => k.standing.trust === 'verified' || k.standing.trust === 'introduced',
        )
        const allTrusted = used.every(
          k =>
            k.standing.trust === 'verified' ||
            k.standing.trust === 'introduced' ||
            k.standing.trust === 'tofu',
        )
        const trust: TrustState = allVerified
          ? 'verified'
          : allVerifiedOrIntroduced
            ? 'introduced'
            : allTrusted
              ? 'tofu'
              : 'untrusted'
        return {
          kind: 'encrypted',
          protocolId: OPENPGP_DESCRIPTOR.id,
          displayName: OPENPGP_DESCRIPTOR.displayName,
          trust,
          fingerprint: used.length === 1 ? used[0].fingerprint.toUpperCase() : undefined,
          used: used.length,
          verified: verifiedCount,
          waiting: waiting.length,
          pending: pending.length,
          ...(verifiedCount > 0 && verifiedCount < used.length ? { partlyVerified: true as const } : {}),
        }
      }

      if (waiting.length > 0) {
        return {
          kind: 'needsDecision',
          protocolId: OPENPGP_DESCRIPTOR.id,
          displayName: OPENPGP_DESCRIPTOR.displayName,
          waiting: waiting.length,
          pending: pending.length,
        }
      }

      if (distrusted.length > 0) {
        return {
          kind: 'unusable',
          protocolId: OPENPGP_DESCRIPTOR.id,
          displayName: OPENPGP_DESCRIPTOR.displayName,
          problems: distrusted.map(k => ({
            id: k.fingerprint.toUpperCase(),
            code: 'distrusted',
            detail: 'Peer key was explicitly distrusted',
          })),
        }
      }

      return { kind: 'unsupported' }
    }

    // MUC room security evaluation
    const room = bareJid(target.room)
    if (this.forcedPlaintext.has(room) || target.required === false) {
      return { kind: 'plaintextForced' }
    }
    if (target.eligible === false) {
      return {
        kind: 'unusable',
        protocolId: OPENPGP_DESCRIPTOR.id,
        displayName: OPENPGP_DESCRIPTOR.displayName,
        problems: [
          {
            id: room,
            code: 'room-ineligible',
            detail: target.ineligibilityReason ?? 'Room is not eligible for OpenPGP encryption',
          },
        ],
      }
    }
    if (this.status.isLocked) {
      return {
        kind: 'locked',
        protocolId: OPENPGP_DESCRIPTOR.id,
        displayName: OPENPGP_DESCRIPTOR.displayName,
      }
    }
    if (!this.status.hasKey) {
      return { kind: 'unsupported' }
    }

    const peers = [...new Set(target.participants.map(bareJid).filter(p => p && p !== this.accountJid))]
    const pqcPinnedSet = new Set((this.status.pqcPinnedPeers ?? []).map(bareJid))
    const problems: Array<{ id: string; code: string; detail: string; peer?: string }> = []
    const discoveryFailedPeers = new Set<string>()

    if (this.accountJid && peers.length > 0) {
      const toDiscover = peers.filter(p => {
        const cached = this.peerKeys.get(p)
        return (
          !cached ||
          (cached.length > 0 && !cached.some(k => k.isActive) && !this.confirmedInactivePeers.has(p))
        )
      })
      if (toDiscover.length > 0) {
        await Promise.all(
          toDiscover.map(async p => {
            try {
              const fetched = await this.openpgpPlugin.discoverPeerKeys(p)
              if (fetched.some(k => k.isActive)) {
                this.confirmedInactivePeers.delete(p)
              } else {
                this.confirmedInactivePeers.add(p)
              }
            } catch {
              discoveryFailedPeers.add(p)
              problems.push({
                id: p,
                code: 'key-discovery-failed',
                detail: 'Failed to query room participant OpenPGP keys',
                peer: p,
              })
            }
          }),
        )
      }
    }

    const missingKeyPeers: string[] = []
    const decisionPeers: string[] = []
    let memberCount = 0
    let verifiedMembers = 0
    let introducedMembers = 0
    let totalUsed = 0
    let totalVerified = 0
    let totalWaiting = 0
    let totalPending = 0

    for (const p of peers) {
      if (discoveryFailedPeers.has(p)) continue
      const keys = this.peerKeys.get(p) ?? []
      const active = keys.filter(k => k.isActive)
      const used = active.filter(k => k.standing.used)
      const waiting = active.filter(
        k => !k.standing.used && (k.standing.notUsedReason === 'awaiting-decision' || k.standing.notUsedReason === 'trust-pending'),
      )
      const distrusted = active.filter(
        k => !k.standing.used && k.standing.notUsedReason === 'distrusted',
      )
      const isPqcPinned = pqcPinnedSet.has(p)
      if (used.length > 0) {
        if (isPqcPinned && !used.some(k => k.isPostQuantum)) {
          problems.push({
            id: p,
            code: 'pqc-downgrade',
            detail: 'Post-quantum pinned room participant only has non-post-quantum OpenPGP key(s)',
            peer: p,
          })
        }
        memberCount += 1
        totalUsed += used.length
        const vCount = used.filter(k => k.standing.trust === 'verified').length
        totalVerified += vCount
        if (vCount === used.length) {
          verifiedMembers += 1
        } else if (
          used.every(k => k.standing.trust === 'verified' || k.standing.trust === 'introduced')
        ) {
          introducedMembers += 1
        }
        totalWaiting += waiting.length
        totalPending += waiting.filter(k => k.standing.notUsedReason === 'trust-pending').length
      } else if (waiting.length > 0) {
        decisionPeers.push(p)
        totalWaiting += waiting.length
        totalPending += waiting.filter(k => k.standing.notUsedReason === 'trust-pending').length
      } else if (distrusted.length > 0) {
        for (const k of distrusted) {
          problems.push({
            id: k.fingerprint.toUpperCase(),
            code: 'distrusted',
            detail: 'Room participant key was explicitly distrusted',
            peer: p,
          })
        }
      } else {
        if (isPqcPinned) {
          problems.push({
            id: p,
            code: 'pqc-downgrade',
            detail: 'Post-quantum pinned room participant has no active OpenPGP key',
            peer: p,
          })
        }
        missingKeyPeers.push(p)
      }
    }

    if (problems.length > 0) {
      return {
        kind: 'unusable',
        protocolId: OPENPGP_DESCRIPTOR.id,
        displayName: OPENPGP_DESCRIPTOR.displayName,
        problems,
      }
    }

    if (decisionPeers.length > 0) {
      return {
        kind: 'needsDecision',
        protocolId: OPENPGP_DESCRIPTOR.id,
        displayName: OPENPGP_DESCRIPTOR.displayName,
        waiting: totalWaiting,
        pending: totalPending,
        peers: decisionPeers,
      }
    }

    return {
      kind: 'encrypted',
      protocolId: OPENPGP_DESCRIPTOR.id,
      displayName: OPENPGP_DESCRIPTOR.displayName,
      trust:
        memberCount > 0 && verifiedMembers === memberCount
          ? 'verified'
          : memberCount > 0 && verifiedMembers + introducedMembers === memberCount
            ? 'introduced'
            : 'tofu',
      used: totalUsed,
      verified: totalVerified,
      waiting: totalWaiting,
      pending: totalPending,
      memberCount,
      verifiedMembers,
      ...(missingKeyPeers.length > 0 ? { missingKeyPeers } : {}),
    }
  }

  private applyOpenPgpStatus(
    next: OpenPgpAccountStatus,
    emit: boolean,
    peers: readonly string[] | null = null,
    suppressKeyUnlockedEmit = false,
  ): void {
    const wasLocked = this.status.isLocked === true
    this.status = { ...next, ownKeyConflict: next.ownKeyConflict ?? null }
    if (next.hasKey && !next.isLocked) {
      this.keyStorageError = null
      this.backupRestoreUncertain = false
      this.lastProbeError = null
    } else if (next.vaultError) {
      this.keyStorageError = next.vaultError
    }

    // Preserve referential identity for `useSyncExternalStore` when unchanged.
    const nextVerdict = next.trustVerdict ?? { status: 'uninitialized' }
    if (
      this.cachedVerdict.status !== nextVerdict.status ||
      JSON.stringify(this.cachedVerdict.details ?? []) !== JSON.stringify(nextVerdict.details ?? [])
    ) {
      this.cachedVerdict = Object.freeze({
        status: nextVerdict.status,
        ...(nextVerdict.details ? { details: [...nextVerdict.details] } : {}),
      })
    }

    const nextConflict = normalizeConflict(next.ownKeyConflict)
    if (JSON.stringify(this.cachedConflict) !== JSON.stringify(nextConflict)) {
      this.cachedConflict = nextConflict ? Object.freeze(nextConflict) : null
    }

    if (emit) {
      this.notifyTrustView(peers)
      this.notifySecurityChanged(peers && peers.length === 1 ? peers[0] : null)
      if (this.bridgeSecurityContextListeners.size > 0) {
        const verdictTrust: SecurityContextUpdate['securityContext']['trust'] =
          this.cachedVerdict.status === 'compromised'
            ? 'rejected'
            : this.cachedVerdict.status === 'sealed'
              ? 'verified'
              : 'tofu'
        const targetPeers = peers && peers.length > 0 ? peers : (this.accountJid ? [this.accountJid] : [])
        for (const targetPeer of targetPeers) {
          this.notifySecurityContextUpdated({
            peer: targetPeer,
            messageId: '',
            securityContext: {
              protocolId: OPENPGP_DESCRIPTOR.id,
              trust: verdictTrust,
              ...(next.primaryKey?.fingerprint ? { fingerprint: next.primaryKey.fingerprint.toUpperCase() } : {}),
            },
          })
        }
      }
      if (!suppressKeyUnlockedEmit && wasLocked && !next.isLocked && next.hasKey) {
        this.bridgeKeyUnlockedCallback?.()
        this.onEmitKeyUnlocked?.()
      }
    }
  }

  private setPeerKeysInternal(peer: string, keys: readonly PeerKeySummary[], emit: boolean): void {
    const clean = bareJid(peer)
    this.peerKeys.set(clean, [...keys])

    const decisionRecord: Record<string, KeyDecision> = {}
    for (const k of keys) {
      const fp = k.fingerprint.toUpperCase()
      if (k.standing.trust === 'verified') {
        decisionRecord[fp] = 'verified'
      } else if (k.standing.trust === 'introduced' || k.standing.trust === 'tofu') {
        decisionRecord[fp] = 'tofu'
      } else if (k.standing.notUsedReason === 'distrusted' || k.standing.trust === 'untrusted') {
        decisionRecord[fp] = 'untrusted'
      } else if (k.standing.notUsedReason === 'awaiting-decision' || k.standing.notUsedReason === 'trust-pending') {
        decisionRecord[fp] = 'held'
      }
    }
    const prev = this.cachedDecisions.get(clean)
    if (JSON.stringify(prev ?? {}) !== JSON.stringify(decisionRecord)) {
      this.cachedDecisions.set(clean, Object.freeze(decisionRecord))
    }

    if (emit) {
      this.notifyTrustView([clean])
      this.notifySecurityChanged(clean)
      if (this.bridgeSecurityContextListeners.size > 0) {
        const activeUsed = keys.filter(k => k.isActive && k.standing.used)
        const trust: SecurityContextUpdate['securityContext']['trust'] =
          activeUsed.length > 0
            ? activeUsed.every(k => k.standing.trust === 'verified')
              ? 'verified'
              : activeUsed.every(k => k.standing.trust === 'verified' || k.standing.trust === 'introduced')
                ? 'introduced'
                : activeUsed.every(
                      k =>
                        k.standing.trust === 'verified' ||
                        k.standing.trust === 'introduced' ||
                        k.standing.trust === 'tofu',
                    )
                  ? 'tofu'
                  : 'untrusted'
            : keys.some(k => k.standing.notUsedReason === 'distrusted')
              ? 'rejected'
              : 'untrusted'
        const fp = activeUsed.length === 1 ? activeUsed[0].fingerprint.toUpperCase() : undefined
        this.notifySecurityContextUpdated({
          peer: clean,
          messageId: '',
          securityContext: {
            protocolId: OPENPGP_DESCRIPTOR.id,
            trust,
            ...(fp ? { fingerprint: fp } : {}),
          },
        })
      }
    }
  }

  private notifyTrustView(peers: readonly string[] | null): void {
    for (const listener of [...this.trustViewListeners]) {
      try {
        listener(peers)
      } catch {
        // Isolate subscriber errors.
      }
    }
  }

  private notifySecurityChanged(peer: BareJID | null): void {
    for (const listener of [...this.bridgeConversationSecurityListeners]) {
      try {
        listener(peer)
      } catch {
        // Isolate subscriber errors.
      }
    }
  }

  private notifySecurityContextUpdated(update: SecurityContextUpdate): void {
    for (const listener of [...this.bridgeSecurityContextListeners]) {
      try {
        listener(update)
      } catch {
        // Isolate subscriber errors.
      }
    }
  }

  private async refreshOpenPgpStatus(suppressKeyUnlockedEmit = false): Promise<OpenPgpAccountStatus> {
    const status = await this.bridge.dispatch<OpenPgpAccountStatus>({
      type: 'getOpenPgpStatus',
      account_jid: this.accountJid,
    })
    if (status && typeof status === 'object' && 'hasKey' in status) {
      this.applyOpenPgpStatus(status, true, null, suppressKeyUnlockedEmit)
    }
    return this.status
  }

  private createPluginView(): CoreBridgeOpenPgpPlugin {
    const self = this

    const restoreBackupInternal = async (
      passphrase: string,
      source: BackupSource,
      publish: boolean,
    ): Promise<IdentityInfo> => {
      let res: { fingerprint?: string; primaryKey?: PublicKeyInfo } | undefined
      self.suppressingEventKeyUnlocked += 1
      try {
        res = await self.bridge.dispatch<{ fingerprint?: string; primaryKey?: PublicKeyInfo }>({
          type: 'restoreBackup',
          account_jid: self.accountJid,
          passphrase,
          source,
        })
        self.backupRestoreUncertain = false
        self.lastProbeError = null
        await self.refreshOpenPgpStatus(true).catch(() => {})
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        if (/timeout|restore-outcome-uncertain|uncertain/i.test(msg)) {
          self.backupRestoreUncertain = true
        }
        throw err
      } finally {
        self.suppressingEventKeyUnlocked -= 1
      }
      const trimmedPassphrase = passphrase.trim()
      if (self.bridge.kind === 'wasm-worker' && self.accountJid && trimmedPassphrase) {
        webPassphraseSession(self.accountJid).set(trimmedPassphrase)
      }
      const fp = res?.fingerprint ?? res?.primaryKey?.fingerprint ?? self.status.primaryKey?.fingerprint ?? ''
      if (source.kind === 'pep' && fp) {
        self.lastBackupProbe = {
          probed: true,
          hasSecretKeyBackup: true,
          backedUpFingerprint: fp.toUpperCase(),
        }
        writePersistedBackedUpFingerprint(self.accountJid, fp)
      }
      if (publish && fp) {
        await plugin.publishPublicKey().catch(() => {})
      }
      self.bridgeKeyUnlockedCallback?.()
      self.onEmitKeyUnlocked?.()
      return { fingerprint: fp }
    }

    const importRawTskFileInternal = async (
      armored: string,
      passphrase: string,
      publish: boolean,
    ): Promise<IdentityInfo> => {
      let effectivePassphrase = passphrase
      if (self.bridge.kind === 'wasm-worker') {
        effectivePassphrase =
          passphrase.trim() ||
          (self.accountJid ? webPassphraseSession(self.accountJid).get()?.passphrase?.trim() ?? '' : '')
        if (!effectivePassphrase) {
          throw new E2EEPluginError(
            'transient',
            'key-locked',
            'Set or enter an encryption passphrase before importing a secret key',
          )
        }
      }
      let info: PublicKeyInfo
      self.suppressingEventKeyUnlocked += 1
      try {
        info = await plugin.importSecretKey(armored, effectivePassphrase, false)
      } finally {
        self.suppressingEventKeyUnlocked -= 1
      }
      if (self.bridge.kind === 'wasm-worker' && self.accountJid && effectivePassphrase) {
        webPassphraseSession(self.accountJid).set(effectivePassphrase)
      }
      const fp = info?.fingerprint ?? self.status.primaryKey?.fingerprint ?? ''
      if (publish && fp) {
        await plugin.publishPublicKey().catch(() => {})
        await plugin.syncVerifications(false).catch(() => {})
      }
      self.bridgeKeyUnlockedCallback?.()
      self.onEmitKeyUnlocked?.()
      return { fingerprint: fp }
    }

    const plugin: CoreBridgeOpenPgpPlugin = {
      descriptor: OPENPGP_DESCRIPTOR,

      getTrustState(): TrustStateVerdict {
        return self.cachedVerdict
      },

      getOwnKeyConflict(): OwnKeyConflict | null {
        return self.cachedConflict
      },

      getKeyDecisions(peer: BareJID): Readonly<Record<string, KeyDecision>> {
        return self.cachedDecisions.get(bareJid(peer)) ?? NO_DECISIONS
      },

      subscribeTrustView(listener: (peers: readonly string[] | null) => void): () => void {
        self.trustViewListeners.add(listener)
        return () => {
          self.trustViewListeners.delete(listener)
        }
      },

      getOwnKeyInfo() {
        const pk = self.status.primaryKey
        if (!pk) return null
        return {
          fingerprint: pk.fingerprint,
          version: pk.version,
          primaryAlgorithm: pk.primaryAlgorithm,
          encryptionAlgorithms: pk.encryptionAlgorithms,
          isPostQuantum: pk.isPostQuantum,
          createdAt: pk.createdAt,
          keychainBacked: pk.keychainBacked,
        }
      },

      getOwnFingerprint(): string | null {
        return self.status.primaryKey?.fingerprint ?? null
      },

      async getLocalFingerprint(): Promise<string | null> {
        if (self.status.primaryKey?.fingerprint) {
          return self.status.primaryKey.fingerprint
        }
        if (self.status.lockedFingerprint) {
          return self.status.lockedFingerprint
        }
        const status = await self.refreshOpenPgpStatus().catch(() => self.status)
        return status.primaryKey?.fingerprint ?? status.lockedFingerprint ?? null
      },

      isKeychainBacked(): boolean | null {
        if (self.status.primaryKey) return self.status.primaryKey.keychainBacked
        return self.status.keychainBacked ?? null
      },

      isKeyRecoveryNeeded(): boolean {
        return Boolean(self.status.recoveryNeeded)
      },

      isBackupRestoreUncertain(): boolean {
        if (self.backupRestoreUncertain) return true
        return Boolean(
          self.lastProbeError !== null &&
            (self.status.recoveryNeeded || self.status.isLocked),
        )
      },

      async hasNoLocalKey(): Promise<boolean> {
        if (self.status.hasKey || self.status.isLocked) return false
        const status = await self.refreshOpenPgpStatus().catch(() => self.status)
        if (status.hasKey || status.isLocked) return false
        if (self.bridge.kind === 'wasm-worker') {
          const legacy = await plugin.checkLegacyWebKeySlot().catch(() => ({ found: false, dbName: '' }))
          if (legacy.found) return false
        }
        return true
      },

      async generateOrUpgradeKey(
        profile: KeyProfile = 'v6-pqc',
        publish = true,
        passphrase?: string,
      ): Promise<PublicKeyInfo> {
        const resolvedPassphrase =
          passphrase ??
          (self.bridge.kind === 'wasm-worker' && self.accountJid
            ? webPassphraseSession(self.accountJid).get()?.passphrase
            : undefined)
        if (self.bridge.kind === 'wasm-worker' && !resolvedPassphrase) {
          throw new E2EEPluginError(
            'transient',
            'key-locked',
            'Set or unlock your encryption passphrase before generating an OpenPGP key',
          )
        }
        const info = await self.bridge.dispatch<PublicKeyInfo>({
          type: 'generateOrUpgradeKey',
          account_jid: self.accountJid,
          profile,
          publish,
          ...(resolvedPassphrase ? { passphrase: resolvedPassphrase } : {}),
        })
        await self.refreshOpenPgpStatus(self.suppressingEventKeyUnlocked > 0).catch(() => {})
        return info
      },

      async upgradeToPostQuantum(): Promise<{ fingerprint: string }> {
        const info = await plugin.generateOrUpgradeKey('v6-pqc', true)
        return { fingerprint: info.fingerprint }
      },

      async rotateEncryptionSubkey(publish = true): Promise<PublicKeyInfo> {
        const info = await self.bridge.dispatch<PublicKeyInfo>({
          type: 'rotateEncryptionSubkey',
          account_jid: self.accountJid,
          publish,
        })
        await self.refreshOpenPgpStatus().catch(() => {})
        return info
      },

      async rotateEncryptionKey(
        passphraseOrPublish?: string | boolean,
        publish = true,
      ): Promise<PublicKeyInfo> {
        const backupPassphrase =
          typeof passphraseOrPublish === 'string' && passphraseOrPublish.trim().length > 0
            ? passphraseOrPublish
            : undefined
        const shouldPublish = typeof passphraseOrPublish === 'boolean' ? passphraseOrPublish : publish
        const info = await plugin.rotateEncryptionSubkey(shouldPublish)
        if (backupPassphrase) {
          await plugin.createBackup(backupPassphrase, { useAead: true, destination: 'pep' })
        }
        return info
      },

      async rotatePrimaryKey(passphraseOrProfile?: string, publish = true): Promise<PublicKeyInfo> {
        const profile = isKeyProfile(passphraseOrProfile) ? passphraseOrProfile : undefined
        const backupPassphrase =
          !profile && typeof passphraseOrProfile === 'string' && passphraseOrProfile.trim().length > 0
            ? passphraseOrProfile
            : undefined
        const info = await self.bridge.dispatch<PublicKeyInfo>({
          type: 'rotatePrimaryKey',
          account_jid: self.accountJid,
          ...(profile ? { profile } : {}),
          publish,
        })
        await self.refreshOpenPgpStatus().catch(() => {})
        if (backupPassphrase) {
          await plugin.createBackup(backupPassphrase, { useAead: true, destination: 'pep' })
        }
        return info
      },

      async retireAndGenerateIdentity(passphrase?: string): Promise<IdentityInfo> {
        const resolvedPass =
          passphrase?.trim() ||
          (self.accountJid ? webPassphraseSession(self.accountJid).get()?.passphrase?.trim() ?? '' : '')
        if (self.bridge.kind === 'wasm-worker' && !resolvedPass) {
          throw new E2EEPluginError(
            'transient',
            'key-locked',
            'Set or unlock your encryption passphrase before generating an OpenPGP key',
          )
        }
        let info: PublicKeyInfo
        const wasLocked = Boolean(self.status.isLocked)
        self.suppressingEventKeyUnlocked += 1
        try {
          await plugin.retractPublicKeys().catch(() => {})
          if (wasLocked || self.status.isLocked) {
            self.lockingFromAdapter = true
            try {
              await self.bridge.dispatch({
                type: 'deleteOpenPgpIdentity',
                account_jid: self.accountJid,
              })
            } finally {
              self.lockingFromAdapter = false
            }
          }
          info = await plugin.generateOrUpgradeKey('v6-pqc', true, resolvedPass || undefined)
        } finally {
          self.suppressingEventKeyUnlocked -= 1
        }
        if (self.bridge.kind === 'wasm-worker' && self.accountJid && resolvedPass) {
          webPassphraseSession(self.accountJid).set(resolvedPass)
        }
        self.bridgeKeyUnlockedCallback?.()
        self.onEmitKeyUnlocked?.()
        return { fingerprint: info.fingerprint }
      },

      async publishPublicKey(): Promise<OpenPgpAccountStatus> {
        const status = await self.bridge.dispatch<OpenPgpAccountStatus>({
          type: 'publishPublicKey',
          account_jid: self.accountJid,
        })
        if (status && typeof status === 'object' && 'hasKey' in status) {
          self.applyOpenPgpStatus(status, true)
        }
        return self.status
      },

      async retractPublicKeys(): Promise<void> {
        const ownFp = (
          self.status.primaryKey?.fingerprint ??
          self.status.lockedFingerprint ??
          ''
        ).trim().toUpperCase()
        if (ownFp) {
          await self.bridge.dispatch({
            type: 'retractServerPublishedKey',
            account_jid: self.accountJid,
            fingerprint: ownFp,
          })
        }
        await self.refreshOpenPgpStatus(self.suppressingEventKeyUnlocked > 0).catch(() => {})
      },

      async retractSecretKeyBackup(): Promise<void> {
        const iqId = `retract-ox-backup-${Date.now()}`
        const retractXml =
          `<iq type="set" id="${iqId}">` +
          `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
          `<retract node="urn:xmpp:openpgp:0:secret-key" notify="true">` +
          `<item id="current"/>` +
          `</retract></pubsub></iq>`
        try {
          await self.bridge.dispatch({
            type: 'sendRawIq',
            account_jid: self.accountJid,
            iq_xml: retractXml,
          })
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err)
          if (!msg.includes('item-not-found')) {
            // Fallback for servers that reject item retract and require owner node delete.
            const deleteXml =
              `<iq type="set" id="${iqId}-del">` +
              `<pubsub xmlns="http://jabber.org/protocol/pubsub#owner">` +
              `<delete node="urn:xmpp:openpgp:0:secret-key"/>` +
              `</pubsub></iq>`
            try {
              await self.bridge.dispatch({
                type: 'sendRawIq',
                account_jid: self.accountJid,
                iq_xml: deleteXml,
              })
            } catch (delErr) {
              const delMsg = delErr instanceof Error ? delErr.message : String(delErr)
              if (!delMsg.includes('item-not-found')) throw err
            }
          }
        }
        self.lastBackupProbe = {
          probed: true,
          hasSecretKeyBackup: false,
          backedUpFingerprint: null,
        }
        writePersistedBackedUpFingerprint(self.accountJid, null)
      },

      async deleteIdentity(): Promise<void> {
        self.suppressingEventKeyUnlocked += 1
        self.lockingFromAdapter = true
        try {
          await self.bridge.dispatch({
            type: 'deleteOpenPgpIdentity',
            account_jid: self.accountJid,
          })
          if (self.accountJid) {
            webPassphraseSession(self.accountJid).clear()
          }
          self.applyOpenPgpStatus(defaultOpenPgpStatus(), true, null, true)
        } finally {
          self.lockingFromAdapter = false
          self.suppressingEventKeyUnlocked -= 1
        }
      },

      async deletePrimaryKeyPromotingSecondary(
        promoteFingerprint?: string,
      ): Promise<{ deletedFingerprint: string; promotedFingerprint: string }> {
        const deletedFingerprint = self.status.primaryKey?.fingerprint ?? ''
        const secondaries = await plugin.listSecondaryKeys()
        const targetFp = promoteFingerprint ?? secondaries[0]?.fingerprint
        if (!targetFp) {
          throw new Error('No secondary key available to promote')
        }
        const promoted = await plugin.promoteSecondaryKey(targetFp, true)
        if (
          deletedFingerprint &&
          deletedFingerprint.toUpperCase() !== targetFp.toUpperCase()
        ) {
          await plugin.removeSecondaryKey(deletedFingerprint)
          await plugin.retractServerPublishedKey(deletedFingerprint).catch(() => {})
        }
        return {
          deletedFingerprint,
          promotedFingerprint: promoted?.fingerprint || targetFp,
        }
      },

      async runOwnKeyChange<T>(flow: () => Promise<T>): Promise<T> {
        return flow()
      },

      async exportPublicKey(): Promise<string> {
        const res = await self.bridge.dispatch<{ publicArmored?: string }>({
          type: 'exportPublicKey',
          account_jid: self.accountJid,
        })
        return res?.publicArmored ?? self.status.primaryKey?.publicArmored ?? ''
      },

      async exportSecretKey(passphrase: string, fingerprint?: string): Promise<string> {
        const res = await self.bridge.dispatch<{ secretArmored?: string }>({
          type: 'exportSecretKey',
          account_jid: self.accountJid,
          fingerprint: fingerprint ?? null,
          passphrase,
        })
        return res?.secretArmored ?? ''
      },

      async exportKeyToFile(passphrase: string): Promise<boolean> {
        const backup = await plugin
          .createBackup(passphrase, { useAead: true, destination: 'armored' })
          .catch(() => ({ published: false, armored: undefined }))
        const armored = backup.armored || (await plugin.exportSecretKey(passphrase))
        if (!armored) {
          throw new Error('No OpenPGP secret key available to export')
        }
        const filename = `openpgp-backup-${sanitizeFilenameSegment(self.accountJid || 'key')}.asc`
        return saveTextFile(armored, filename)
      },

      async exportSingleKeyToFile(fingerprint: string, passphrase: string): Promise<boolean> {
        const armored = await plugin.exportSecretKey(passphrase, fingerprint)
        if (!armored) {
          throw new Error(`No OpenPGP secret key found for fingerprint ${fingerprint}`)
        }
        const shortFp = fingerprint.slice(-8).toUpperCase()
        const filename = `openpgp-key-${sanitizeFilenameSegment(self.accountJid || 'key')}-${shortFp}.asc`
        return saveTextFile(armored, filename)
      },

      async pickKeyFile(): Promise<string | null> {
        return pickArmoredKeyFile()
      },

      async pickBackupFile(): Promise<string | null> {
        return pickArmoredKeyFile()
      },

      async importSecretKey(
        armored: string,
        passphrase: string,
        asSecondary = false,
      ): Promise<PublicKeyInfo> {
        let effectivePassphrase = passphrase
        if (!asSecondary && self.bridge.kind === 'wasm-worker') {
          effectivePassphrase =
            passphrase.trim() ||
            (self.accountJid ? webPassphraseSession(self.accountJid).get()?.passphrase?.trim() ?? '' : '')
          if (!effectivePassphrase) {
            throw new E2EEPluginError(
              'transient',
              'key-locked',
              'Set or enter an encryption passphrase before importing a secret key',
            )
          }
        }
        const info = await self.bridge.dispatch<PublicKeyInfo>({
          type: 'importSecretKey',
          account_jid: self.accountJid,
          armored,
          passphrase: effectivePassphrase,
          as_secondary: asSecondary,
        })
        await self.refreshOpenPgpStatus(self.suppressingEventKeyUnlocked > 0).catch(() => {})
        return info
      },

      async listSecondaryKeys(): Promise<SecondaryKeyInfo[]> {
        const list = await self.bridge.dispatch<SecondaryKeyInfo[]>({
          type: 'listSecondaryKeys',
          account_jid: self.accountJid,
        })
        return Array.isArray(list) ? list : []
      },

      getCachedDecryptOnlyKeys(): PluginSecondaryKeyInfo[] {
        return (self.status.secondaryKeys ?? []).map(k => ({
          fingerprint: k.fingerprint,
          createdAt: k.createdAt,
          version: k.version,
          primaryAlgorithm: k.primaryAlgorithm,
          encryptionAlgorithms: k.encryptionAlgorithms,
          isPostQuantum: k.isPostQuantum,
        }))
      },

      async listDecryptOnlyKeys(): Promise<PluginSecondaryKeyInfo[]> {
        const list = await plugin.listSecondaryKeys()
        return list.map(k => ({
          fingerprint: k.fingerprint,
          createdAt: k.createdAt,
          version: k.version,
          primaryAlgorithm: k.primaryAlgorithm,
          encryptionAlgorithms: k.encryptionAlgorithms,
          isPostQuantum: k.isPostQuantum,
        }))
      },

      async importDecryptOnlyKey(
        armored: string,
        passphrase: string,
      ): Promise<PluginSecondaryKeyInfo[]> {
        const before = await plugin.listDecryptOnlyKeys().catch(() => [] as PluginSecondaryKeyInfo[])
        const beforeSet = new Set(before.map(k => k.fingerprint.toUpperCase()))
        await plugin.importSecretKey(armored, passphrase, true)
        const after = await plugin.listDecryptOnlyKeys()
        return after.filter(k => !beforeSet.has(k.fingerprint.toUpperCase()))
      },

      async removeSecondaryKey(fingerprint: string): Promise<void> {
        await self.bridge.dispatch({
          type: 'removeSecondaryKey',
          account_jid: self.accountJid,
          fingerprint,
        })
        await self.refreshOpenPgpStatus(self.suppressingEventKeyUnlocked > 0).catch(() => {})
      },

      async removeDecryptOnlyKey(fingerprint: string): Promise<void> {
        await plugin.removeSecondaryKey(fingerprint)
      },

      async promoteSecondaryKey(fingerprint: string, publish = true): Promise<PublicKeyInfo> {
        const info = await self.bridge.dispatch<PublicKeyInfo>({
          type: 'promoteSecondaryKey',
          account_jid: self.accountJid,
          fingerprint,
          publish,
        })
        await self.refreshOpenPgpStatus().catch(() => {})
        return info
      },

      async promoteDecryptOnlyKeyToPrimary(fingerprint: string): Promise<{ fingerprint: string }> {
        const info = await plugin.promoteSecondaryKey(fingerprint, true)
        return { fingerprint: info.fingerprint }
      },

      async listServerPublishedKeys(): Promise<ServerPublishedKeyInfo[]> {
        const entries = await self.bridge.dispatch<ServerPublishedKeyEntry[]>({
          type: 'listServerPublishedKeys',
          account_jid: self.accountJid,
        })
        const primaryFp = self.status.primaryKey?.fingerprint ?? null
        return (Array.isArray(entries) ? entries : []).map(e =>
          mapServerPublishedEntry(e, primaryFp),
        )
      },

      async retractServerPublishedKey(fingerprint: string): Promise<void> {
        await self.bridge.dispatch({
          type: 'retractServerPublishedKey',
          account_jid: self.accountJid,
          fingerprint,
        })
        await self.refreshOpenPgpStatus(self.suppressingEventKeyUnlocked > 0).catch(() => {})
      },

      async discoverPeerKeys(peerJid: string): Promise<PeerKeySummary[]> {
        const clean = bareJid(peerJid)
        const keys = await self.bridge.dispatch<PeerKeySummary[]>({
          type: 'discoverPeerKeys',
          account_jid: self.accountJid,
          peer_jid: clean,
        })
        const list = Array.isArray(keys) ? keys : []
        self.setPeerKeysInternal(clean, list, true)
        return list
      },

      async createBackup(
        passphrase: string,
        options?: { useAead?: boolean; destination?: BackupDestination },
      ): Promise<{ published: boolean; armored?: string; node?: string }> {
        const res = await self.bridge.dispatch<{
          published?: boolean
          armored?: string
          node?: string
        }>({
          type: 'createBackup',
          account_jid: self.accountJid,
          passphrase,
          use_aead: options?.useAead ?? true,
          destination: options?.destination ?? 'pep',
        })
        const published = Boolean(res?.published)
        if (published) {
          const backedFp = self.status.primaryKey?.fingerprint?.toUpperCase() ?? null
          self.lastBackupProbe = {
            probed: true,
            hasSecretKeyBackup: true,
            backedUpFingerprint: backedFp,
          }
          writePersistedBackedUpFingerprint(self.accountJid, backedFp)
        }
        return {
          published,
          ...(res?.armored ? { armored: res.armored } : {}),
          ...(res?.node ? { node: res.node } : {}),
        }
      },

      async backupSecretKey(
        passphrase: string,
        options?: { useAead?: boolean; destination?: BackupDestination },
      ) {
        return plugin.createBackup(passphrase, options)
      },

      async restoreBackup(
        passphrase: string,
        source: BackupSource = { kind: 'pep' },
      ): Promise<IdentityInfo> {
        return restoreBackupInternal(passphrase, source, true)
      },

      async restoreSecretKey(
        passphrase: string,
        recovery?: BackupRecoveryMode,
      ): Promise<RestoreResult> {
        if (recovery) {
          if (bareJid(recovery.accountJid) !== self.accountJid) {
            throw new E2EEPluginError(
              'permanent',
              'recovery-account-changed',
              'Active account changed during recovery',
            )
          }
          const verified = await self.bridge.dispatch<
            VerifyBackupCodeResult & { candidates?: PublicKeyInfo[] }
          >({
            type: 'verifyBackupCode',
            account_jid: self.accountJid,
            passphrase,
          })
          const rawCandidates = Array.isArray(verified?.candidates) ? verified.candidates : []
          const candidates: KeyBundle[] =
            rawCandidates.length > 0
              ? rawCandidates.map(c => ({
                  fingerprint: c.fingerprint.toUpperCase(),
                  publicArmored: c.publicArmored ?? '',
                  keychainBacked: self.bridge.kind === 'tauri',
                  createdAt: c.createdAt,
                  componentFingerprints: c.componentFingerprints,
                  version: c.version,
                  primaryAlgorithm: c.primaryAlgorithm,
                  encryptionAlgorithms: c.encryptionAlgorithms,
                  isPostQuantum: c.isPostQuantum,
                }))
              : (verified?.fingerprints ?? []).map(fp => ({
                  fingerprint: fp.toUpperCase(),
                  publicArmored: '',
                  keychainBacked: self.bridge.kind === 'tauri',
                }))
          if (candidates.length === 0) {
            throw new E2EEPluginError(
              'permanent',
              'recovery-preview-invalid',
              'Server backup contained no recoverable keys',
            )
          }
          return {
            needsPicker: true,
            recommendedFingerprint: candidates[0].fingerprint,
            candidates,
            backupContext: {
              message: PEP_BACKUP_SENTINEL,
              passphrase,
              typedPassphrase: passphrase,
            },
          }
        }
        return plugin.restoreBackup(passphrase, { kind: 'pep' })
      },

      async importKeyFromFile(
        armored: string,
        passphrase: string,
        recovery?: BackupRecoveryMode,
      ): Promise<RestoreResult> {
        if (recovery) {
          if (bareJid(recovery.accountJid) !== self.accountJid) {
            throw new E2EEPluginError(
              'permanent',
              'recovery-account-changed',
              'Active account changed during recovery',
            )
          }
          const verified = await self.bridge.dispatch<
            VerifyBackupCodeResult & { candidates?: PublicKeyInfo[] }
          >({
            type: 'verifyBackupCode',
            account_jid: self.accountJid,
            passphrase,
            armored,
          })
          const rawCandidates = Array.isArray(verified?.candidates) ? verified.candidates : []
          const candidates: KeyBundle[] =
            rawCandidates.length > 0
              ? rawCandidates.map(c => ({
                  fingerprint: c.fingerprint.toUpperCase(),
                  publicArmored: c.publicArmored ?? '',
                  keychainBacked: self.bridge.kind === 'tauri',
                  createdAt: c.createdAt,
                  componentFingerprints: c.componentFingerprints,
                  version: c.version,
                  primaryAlgorithm: c.primaryAlgorithm,
                  encryptionAlgorithms: c.encryptionAlgorithms,
                  isPostQuantum: c.isPostQuantum,
                }))
              : (verified?.fingerprints ?? []).map(fp => ({
                  fingerprint: fp.toUpperCase(),
                  publicArmored: '',
                  keychainBacked: self.bridge.kind === 'tauri',
                }))
          if (candidates.length === 0) {
            throw new E2EEPluginError(
              'permanent',
              'recovery-preview-invalid',
              'Key file contained no recoverable keys',
            )
          }
          return {
            needsPicker: true,
            recommendedFingerprint: candidates[0].fingerprint,
            candidates,
            backupContext: {
              message: armored,
              passphrase,
              typedPassphrase: passphrase,
            },
          }
        }
        if (
          armored.includes('-----BEGIN PGP PRIVATE KEY BLOCK-----') &&
          !armored.includes('-----BEGIN PGP MESSAGE-----')
        ) {
          return importRawTskFileInternal(armored, passphrase, true)
        }
        return restoreBackupInternal(passphrase, { kind: 'armored', armored }, true)
      },

      async installSelectedKey(
        backupMessage: string,
        passphrase: string,
        fingerprint: string,
        options?: KeyInstallOptions,
      ): Promise<IdentityInfo> {
        if (options?.accountJid && bareJid(options.accountJid) !== self.accountJid) {
          throw new E2EEPluginError(
            'permanent',
            'recovery-account-changed',
            'Active account changed during recovery',
          )
        }
        let installed: IdentityInfo
        if (backupMessage === PEP_BACKUP_SENTINEL) {
          installed = await restoreBackupInternal(passphrase, { kind: 'pep' }, false)
        } else if (
          backupMessage.includes('-----BEGIN PGP PRIVATE KEY BLOCK-----') &&
          !backupMessage.includes('-----BEGIN PGP MESSAGE-----')
        ) {
          installed = await importRawTskFileInternal(backupMessage, passphrase, false)
        } else {
          installed = await restoreBackupInternal(
            passphrase,
            { kind: 'armored', armored: backupMessage },
            false,
          )
        }
        const desiredFp = fingerprint.trim().toUpperCase()
        let finalFp = (installed.fingerprint || '').trim().toUpperCase()
        if (desiredFp && finalFp && finalFp !== desiredFp) {
          const promoted = await plugin.promoteSecondaryKey(desiredFp, true)
          finalFp = (promoted?.fingerprint || desiredFp).toUpperCase()
        } else if (finalFp || desiredFp) {
          await plugin.publishPublicKey().catch(() => {})
        }
        if (backupMessage === PEP_BACKUP_SENTINEL && (finalFp || desiredFp)) {
          const confirmedFp = (finalFp || desiredFp).toUpperCase()
          self.lastBackupProbe = {
            probed: true,
            hasSecretKeyBackup: true,
            backedUpFingerprint: confirmedFp,
          }
          writePersistedBackedUpFingerprint(self.accountJid, confirmedFp)
        }
        const trimmedPassphrase = (options?.typedPassphrase ?? passphrase).trim()
        if (self.bridge.kind === 'wasm-worker' && self.accountJid && trimmedPassphrase) {
          webPassphraseSession(self.accountJid).set(trimmedPassphrase)
        }
        return { fingerprint: finalFp || desiredFp }
      },

      async checkBackupWithCode(
        passphrase: string,
      ): Promise<{ outcome: 'confirmed' | 'other-key'; status: BackupStatus }> {
        const ownBefore = (
          self.status.primaryKey?.fingerprint ??
          self.status.lockedFingerprint ??
          null
        )?.toUpperCase() ?? null
        const verified = await self.bridge.dispatch<VerifyBackupCodeResult>({
          type: 'verifyBackupCode',
          account_jid: self.accountJid,
          passphrase,
        })
        const normalizedFps = (Array.isArray(verified?.fingerprints) ? verified.fingerprints : [])
          .map(fp => fp.toUpperCase())
          .filter(Boolean)
        const primaryFp =
          verified?.primaryFingerprint?.toUpperCase() || normalizedFps[0] || null
        if (primaryFp && !normalizedFps.includes(primaryFp)) {
          normalizedFps.unshift(primaryFp)
        }
        const matchesOwn = ownBefore !== null && normalizedFps.includes(ownBefore)
        if (ownBefore && !matchesOwn) {
          self.lastBackupProbe = {
            probed: true,
            hasSecretKeyBackup: true,
            backedUpFingerprint: primaryFp,
          }
          writePersistedBackedUpFingerprint(self.accountJid, primaryFp)
          return { outcome: 'other-key', status: 'unconfirmed' }
        }
        const confirmedFp = ownBefore ?? primaryFp
        self.lastBackupProbe = {
          probed: true,
          hasSecretKeyBackup: true,
          backedUpFingerprint: confirmedFp,
        }
        writePersistedBackedUpFingerprint(self.accountJid, confirmedFp)
        return { outcome: 'confirmed', status: 'confirmed' }
      },

      async probeRemoteIdentity(): Promise<ProbeRemoteIdentityResult> {
        let res: ProbeRemoteIdentityResult
        try {
          res = await self.bridge.dispatch<ProbeRemoteIdentityResult>({
            type: 'probeRemoteIdentity',
            account_jid: self.accountJid,
          })
          self.lastProbeError = null
          self.backupRestoreUncertain = false
        } catch (err) {
          self.lastProbeError = err
          if (self.status.recoveryNeeded || self.status.isLocked) {
            self.backupRestoreUncertain = true
          }
          throw err
        }
        self.lastBackupProbe = {
          probed: true,
          hasSecretKeyBackup: Boolean(res?.hasSecretKeyBackup),
          backedUpFingerprint: res?.hasSecretKeyBackup
            ? (self.lastBackupProbe.backedUpFingerprint ?? readPersistedBackedUpFingerprint(self.accountJid))
            : null,
        }
        if (!res?.hasSecretKeyBackup) {
          writePersistedBackedUpFingerprint(self.accountJid, null)
        }
        if (res && 'ownKeyConflict' in res) {
          self.applyOpenPgpStatus(
            { ...self.status, ownKeyConflict: res.ownKeyConflict ?? null },
            true,
          )
        }
        return res ?? { publicKeys: [], hasSecretKeyBackup: false, ownKeyConflict: null }
      },

      async probeSecretKeyBackup(): Promise<BackupProbeResult> {
        try {
          const res = await plugin.probeRemoteIdentity()
          return res.hasSecretKeyBackup ? 'present' : 'absent'
        } catch {
          return 'unknown'
        }
      },

      async inspectSecretKeyBackup(): Promise<BackupStatus> {
        const probe = await plugin.probeSecretKeyBackup()
        if (probe === 'absent' || probe === 'unknown') return probe
        const own = self.status.primaryKey?.fingerprint ?? null
        if (!own) return 'unconfirmed'
        if (self.lastBackupProbe.backedUpFingerprint?.toUpperCase() === own.toUpperCase()) {
          return 'confirmed'
        }
        return 'unconfirmed'
      },

      getBackedUpFingerprint(): string | null {
        return self.lastBackupProbe.backedUpFingerprint
      },

      backupHoldsOtherKey(): boolean {
        const own = self.status.primaryKey?.fingerprint ?? null
        return Boolean(
          self.lastBackupProbe.backedUpFingerprint &&
            own &&
            self.lastBackupProbe.backedUpFingerprint.toUpperCase() !== own.toUpperCase(),
        )
      },

      async setKeyTrust(
        peerJid: string,
        fingerprint: string,
        trust: TrustAction | IdentityTrustDecision,
      ): Promise<void> {
        const clean = bareJid(peerJid)
        const res = await self.bridge.dispatch<{
          verdict?: TrustStateVerdict
          keys?: PeerKeySummary[]
        }>({
          type: 'setKeyTrust',
          account_jid: self.accountJid,
          peer_jid: clean,
          fingerprint,
          trust: toTrustAction(trust),
        })
        if (res?.keys) {
          self.setPeerKeysInternal(clean, res.keys, true)
        }
        if (res?.verdict) {
          self.applyOpenPgpStatus({ ...self.status, trustVerdict: res.verdict }, true, [clean])
        }
      },

      async resealTrustState(): Promise<TrustStateVerdict> {
        const verdict = await self.bridge.dispatch<TrustStateVerdict>({
          type: 'resealTrustState',
          account_jid: self.accountJid,
        })
        if (verdict && typeof verdict === 'object' && 'status' in verdict) {
          self.applyOpenPgpStatus({ ...self.status, trustVerdict: verdict }, true)
        }
        return self.cachedVerdict
      },

      async syncVerifications(push = false): Promise<unknown> {
        const res = await self.bridge.dispatch({
          type: 'syncVerifications',
          account_jid: self.accountJid,
          push,
        })
        await self.refreshOpenPgpStatus().catch(() => {})
        if (self.peerKeys.size > 0) {
          const peers = [...self.peerKeys.keys()]
          await Promise.allSettled(peers.map(peer => plugin.discoverPeerKeys(peer)))
        }
        return res
      },

      isLocked(): boolean {
        return Boolean(self.status.isLocked)
      },

      async resolveOwnKeyConflict(
        strategy: 'overwriteServer' | 'importFromServer',
        passphrase?: string,
      ): Promise<OpenPgpAccountStatus> {
        if (strategy === 'importFromServer') {
          let status: OpenPgpAccountStatus | undefined
          self.suppressingEventKeyUnlocked += 1
          try {
            status = await self.bridge.dispatch<OpenPgpAccountStatus>({
              type: 'resolveOwnKeyConflict',
              account_jid: self.accountJid,
              strategy,
              ...(passphrase ? { passphrase } : {}),
            })
            if (status && typeof status === 'object' && 'hasKey' in status) {
              self.applyOpenPgpStatus(status, true, null, true)
            } else {
              await self.refreshOpenPgpStatus(true).catch(() => {})
            }
          } finally {
            self.suppressingEventKeyUnlocked -= 1
          }
          if (self.bridge.kind === 'wasm-worker' && self.accountJid && passphrase) {
            webPassphraseSession(self.accountJid).set(passphrase)
          }
          if (self.status.hasKey && !self.status.isLocked) {
            self.bridgeKeyUnlockedCallback?.()
            self.onEmitKeyUnlocked?.()
          }
          return self.status
        }

        const status = await self.bridge.dispatch<OpenPgpAccountStatus>({
          type: 'resolveOwnKeyConflict',
          account_jid: self.accountJid,
          strategy,
          ...(passphrase ? { passphrase } : {}),
        })
        if (status && typeof status === 'object' && 'hasKey' in status) {
          self.applyOpenPgpStatus(status, true)
        } else {
          await self.refreshOpenPgpStatus().catch(() => {})
        }
        return self.status
      },

      async resolveOwnKeyConflict_overwriteServer(): Promise<void> {
        await plugin.resolveOwnKeyConflict('overwriteServer')
      },

      async resolveOwnKeyConflict_importFromServer(passphrase: string): Promise<OpenPgpAccountStatus> {
        return plugin.resolveOwnKeyConflict('importFromServer', passphrase)
      },

      async unlockOpenPgp(passphrase: string, expiresAt?: number | null): Promise<OpenPgpAccountStatus> {
        let status: OpenPgpAccountStatus | undefined
        self.suppressingEventKeyUnlocked += 1
        try {
          status = await self.bridge.dispatch<OpenPgpAccountStatus>({
            type: 'unlockOpenPgp',
            account_jid: self.accountJid,
            passphrase,
          })
          if (status && typeof status === 'object' && 'hasKey' in status) {
            self.applyOpenPgpStatus(status, true, null, true)
          }
        } finally {
          self.suppressingEventKeyUnlocked -= 1
        }
        if (self.accountJid) {
          webPassphraseSession(self.accountJid).set(passphrase, expiresAt)
        }
        self.bridgeKeyUnlockedCallback?.()
        self.onEmitKeyUnlocked?.()
        return self.status
      },

      async unlock(
        passphrase: string,
        expiresAt?: number | null,
        localOnly?: boolean,
      ): Promise<{ recovered: boolean }> {
        let hasLocalKey = self.status.hasKey || Boolean(self.status.isLocked)
        if (!hasLocalKey) {
          self.suppressingEventKeyUnlocked += 1
          try {
            const refreshed = await self.refreshOpenPgpStatus(true).catch(() => self.status)
            hasLocalKey = refreshed.hasKey || Boolean(refreshed.isLocked)
          } finally {
            self.suppressingEventKeyUnlocked -= 1
          }
        }
        if (hasLocalKey) {
          await plugin.unlockOpenPgp(passphrase, expiresAt)
          return { recovered: false }
        }

        if (self.bridge.kind === 'wasm-worker') {
          const legacy = await plugin.checkLegacyWebKeySlot()
          if (legacy.found) {
            let migrated = false
            self.suppressingEventKeyUnlocked += 1
            try {
              migrated = await plugin.migrateLegacyWebKeySlot(passphrase)
            } finally {
              self.suppressingEventKeyUnlocked -= 1
            }
            if (migrated) {
              if (self.accountJid) {
                webPassphraseSession(self.accountJid).set(passphrase, expiresAt)
              }
              self.bridgeKeyUnlockedCallback?.()
              self.onEmitKeyUnlocked?.()
              return { recovered: true }
            }
          }
        }

        if (localOnly) {
          throw new Error('No local OpenPGP key available for silent unlock')
        }

        const probe = await plugin.probeRemoteIdentity()
        if (probe.hasSecretKeyBackup) {
          self.suppressingEventKeyUnlocked += 1
          try {
            await self.bridge.dispatch<{ fingerprint?: string; primaryKey?: PublicKeyInfo }>({
              type: 'restoreBackup',
              account_jid: self.accountJid,
              passphrase,
              source: { kind: 'pep' },
            })
            await self.refreshOpenPgpStatus(true).catch(() => {})
          } finally {
            self.suppressingEventKeyUnlocked -= 1
          }
          const trimmedPassphrase = passphrase.trim()
          if (self.accountJid && trimmedPassphrase) {
            webPassphraseSession(self.accountJid).set(trimmedPassphrase, expiresAt)
          }
          self.bridgeKeyUnlockedCallback?.()
          self.onEmitKeyUnlocked?.()
          return { recovered: true }
        }

        if (Array.isArray(probe.publicKeys) && probe.publicKeys.length > 0) {
          throw new NoRecoveryAvailableError(false)
        }

        self.suppressingEventKeyUnlocked += 1
        try {
          await self.bridge.dispatch<PublicKeyInfo>({
            type: 'generateOrUpgradeKey',
            account_jid: self.accountJid,
            profile: 'v6-pqc',
            publish: true,
            passphrase,
          })
          await self.refreshOpenPgpStatus(true).catch(() => {})
        } finally {
          self.suppressingEventKeyUnlocked -= 1
        }
        if (self.accountJid) {
          webPassphraseSession(self.accountJid).set(passphrase, expiresAt)
        }
        self.bridgeKeyUnlockedCallback?.()
        self.onEmitKeyUnlocked?.()
        return { recovered: false }
      },

      async unlockWithPasskey(passphrase: string, guard?: PasskeyUnlockGuard): Promise<void> {
        if (guard?.signal?.aborted) {
          throw new DOMException('Passkey unlock aborted', 'AbortError')
        }
        if (guard?.fingerprint) {
          const localFp = await plugin.getLocalFingerprint()
          if (guard?.signal?.aborted) {
            throw new DOMException('Passkey unlock aborted', 'AbortError')
          }
          if (!localFp || localFp.toUpperCase() !== guard.fingerprint.toUpperCase()) {
            throw new E2EEPluginError(
              'permanent',
              'fingerprint-mismatch',
              'Passkey does not match the local OpenPGP key',
            )
          }
        }

        const expiresAt = Date.now() + WEB_UNLOCK_DURATION_MS
        self.suppressingEventKeyUnlocked += 1
        try {
          let hasLocalKey = self.status.hasKey || Boolean(self.status.isLocked)
          if (!hasLocalKey) {
            const refreshed = await self.refreshOpenPgpStatus(true).catch(() => self.status)
            hasLocalKey = refreshed.hasKey || Boolean(refreshed.isLocked)
          }
          if (hasLocalKey) {
            const status = await self.bridge.dispatch<OpenPgpAccountStatus>({
              type: 'unlockOpenPgp',
              account_jid: self.accountJid,
              passphrase,
            })
            if (status && typeof status === 'object' && 'hasKey' in status) {
              self.applyOpenPgpStatus(status, true, null, true)
            }
          } else {
            let migrated = false
            if (self.bridge.kind === 'wasm-worker') {
              const legacy = await plugin.checkLegacyWebKeySlot()
              if (legacy.found) {
                migrated = await plugin.migrateLegacyWebKeySlot(passphrase)
              }
            }
            if (!migrated) {
              throw new Error('No local OpenPGP key available for silent unlock')
            }
          }

          let stillCurrent = true
          if (guard?.isCurrent) {
            try {
              stillCurrent = await guard.isCurrent()
            } catch {
              stillCurrent = false
            }
          }
          if (guard?.signal?.aborted || !stillCurrent) {
            self.lockingFromAdapter = true
            try {
              const locked = await self.bridge
                .dispatch<OpenPgpAccountStatus>({
                  type: 'lockOpenPgp',
                  account_jid: self.accountJid,
                })
                .catch(() => null)
              if (locked && typeof locked === 'object' && 'hasKey' in locked) {
                self.applyOpenPgpStatus(locked, true, null, true)
              }
            } finally {
              self.lockingFromAdapter = false
            }
            throw new DOMException('Passkey unlock cancelled', 'AbortError')
          }
        } finally {
          self.suppressingEventKeyUnlocked -= 1
        }

        if (self.accountJid) {
          webPassphraseSession(self.accountJid).set(passphrase, expiresAt)
        }
        self.bridgeKeyUnlockedCallback?.()
        self.onEmitKeyUnlocked?.()
      },

      async lockOpenPgp(): Promise<OpenPgpAccountStatus> {
        self.lockingFromAdapter = true
        try {
          const status = await self.bridge.dispatch<OpenPgpAccountStatus>({
            type: 'lockOpenPgp',
            account_jid: self.accountJid,
          })
          if (self.accountJid) {
            webPassphraseSession(self.accountJid).clear()
          }
          if (status && typeof status === 'object' && 'hasKey' in status) {
            self.applyOpenPgpStatus(status, true, null, true)
          }
          return self.status
        } finally {
          self.lockingFromAdapter = false
        }
      },

      async lock(): Promise<void> {
        await plugin.lockOpenPgp()
      },

      isKeyStorageUnavailable(): boolean {
        if (self.status.hasKey && !self.status.isLocked) return false
        if (self.status.keyStorageUnavailable === true) return true
        const vaultErr = (self.status.vaultError ?? self.keyStorageError ?? '').trim()
        return vaultErr.length > 0
      },

      async keychainRetryState(): Promise<KeychainRetryState> {
        if (!self.accountJid || !plugin.isKeyRecoveryNeeded() || plugin.isBackupRestoreUncertain()) {
          return 'none'
        }
        if (self.bridge.kind !== 'tauri') {
          return 'none'
        }
        let availability: KeychainRetryAvailability | null = null
        if (isTauriDesktopEnv()) {
          try {
            const { invoke } = await import('@tauri-apps/api/core')
            const res = await invoke<KeychainRetryAvailability>('openpgp_keychain_retry_available', {
              accountJid: self.accountJid,
            })
            if (
              res === 'held' ||
              res === 'not-held' ||
              res === 'pending' ||
              res === 'unlocked'
            ) {
              availability = res
            }
          } catch {
            availability = plugin.isKeyStorageUnavailable() ? 'held' : 'not-held'
          }
        } else {
          availability = plugin.isKeyStorageUnavailable() ? 'held' : 'not-held'
        }
        if (availability === 'unlocked') return 'ready'
        if (availability === 'pending') return 'unconfirmed'
        if (availability !== 'held') return 'none'
        const backup = await plugin.probeSecretKeyBackup()
        return backup === 'absent' ? 'offered' : backup === 'present' ? 'none' : 'unconfirmed'
      },

      async retryKeychainAccess(): Promise<IdentityInfo> {
        if (!plugin.isKeyRecoveryNeeded()) {
          throw new E2EEPluginError(
            'permanent',
            'keychain-retry-unavailable',
            'OpenPGP key is not locked',
          )
        }
        if (plugin.isBackupRestoreUncertain()) {
          throw new E2EEPluginError('permanent', 'restore-outcome-uncertain', '')
        }
        if (self.bridge.kind !== 'tauri') {
          throw new E2EEPluginError(
            'permanent',
            'keychain-retry-unavailable',
            'Keychain retry is only available on native desktop',
          )
        }
        let fingerprint = ''
        if (isTauriDesktopEnv()) {
          try {
            const { invoke } = await import('@tauri-apps/api/core')
            const bundle = await invoke<{ fingerprint?: string }>('openpgp_retry_keychain_access', {
              accountJid: self.accountJid,
            })
            fingerprint = bundle?.fingerprint ?? ''
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err)
            if (/refus|denied|canceled|cancelled/i.test(msg)) {
              self.keyStorageError = msg
              throw new E2EEPluginError('permanent', 'keychain-refused', msg)
            }
            if (/not found|unknown command/i.test(msg)) {
              // Fall back to refreshing OpenPGP status through Rust Core.
            } else {
              throw new E2EEPluginError('transient', 'key-storage-unavailable', msg)
            }
          }
        }
        const status = await self.refreshOpenPgpStatus(true)
        const resolvedFp = fingerprint || status.primaryKey?.fingerprint || ''
        if (!resolvedFp || !status.hasKey || status.isLocked) {
          throw new E2EEPluginError(
            'permanent',
            'keychain-refused',
            'Failed to unlock OpenPGP key from keychain',
          )
        }
        self.keyStorageError = null
        await plugin.publishPublicKey().catch(() => {})
        self.bridgeKeyUnlockedCallback?.()
        self.onEmitKeyUnlocked?.()
        return { fingerprint: resolvedFp }
      },

      notificationVerifierSnapshot(
        accountJid: string,
      ): Record<string, { fingerprint: string; publicArmored: string }[]> | null {
        if (
          !self.accountJid ||
          bareJid(accountJid) !== self.accountJid ||
          !self.status.hasKey ||
          !self.status.primaryKey ||
          self.status.isLocked ||
          self.cachedVerdict.status !== 'sealed'
        ) {
          return null
        }
        const peers: Record<string, { fingerprint: string; publicArmored: string }[]> = {}
        for (const [peer, keys] of self.peerKeys.entries()) {
          const used = keys
            .filter(k => k.isActive && k.standing.used)
            .map(k => ({
              fingerprint: k.fingerprint.toUpperCase(),
              publicArmored: k.publicArmored ?? '',
            }))
          if (used.length > 0 && used.length <= 4) {
            peers[peer] = used
          }
        }
        return peers
      },

      async checkLegacyWebKeySlot(): Promise<{
        found: boolean
        dbName: string
        storeName?: string
        key?: string
      }> {
        const dbCandidates = legacyIndexedDbCandidates(self.accountJid)
        const primaryDb = dbCandidates[0].dbName
        if (self.bridge.kind !== 'wasm-worker' || !(self.bridge instanceof WasmWorkerCoreBridge)) {
          return { found: false, dbName: primaryDb }
        }
        for (const { dbName, ambiguous } of dbCandidates) {
          for (const candidate of LEGACY_KEY_STORE_CANDIDATES) {
            for (const key of candidate.keys) {
              try {
                const bytes = await self.bridge.readLegacyKeySlot(dbName, candidate.storeName, key)
                if (bytes && bytes.byteLength > 0) {
                  if (ambiguous) {
                    const owned = await verifyAmbiguousLegacyKeyOwnership(bytes, self.accountJid, self.bridge)
                    if (!owned) continue
                  }
                  return { found: true, dbName, storeName: candidate.storeName, key }
                }
              } catch {
                // Probe next legacy store/key candidate cleanly.
              }
            }
          }
        }
        return { found: false, dbName: primaryDb }
      },

      async migrateLegacyWebKeySlot(passphrase: string): Promise<boolean> {
        if (self.bridge.kind !== 'wasm-worker' || !(self.bridge instanceof WasmWorkerCoreBridge)) {
          return false
        }
        const probe = await plugin.checkLegacyWebKeySlot()
        if (!probe.found || !probe.storeName || !probe.key) {
          return false
        }
        const rawBytes = await self.bridge.readLegacyKeySlot(
          probe.dbName,
          probe.storeName,
          probe.key,
        )
        if (!rawBytes || rawBytes.byteLength === 0) {
          return false
        }
        const ambiguous = isAmbiguousLegacyDbName(probe.dbName, self.accountJid)
        if (ambiguous) {
          const owned = await verifyAmbiguousLegacyKeyOwnership(rawBytes, self.accountJid, self.bridge)
          if (!owned) return false
        }
        const armored = extractLegacyArmoredKey(rawBytes)
        if (!armored) {
          return false
        }

        await plugin.importSecretKey(armored, passphrase, false)

        // Also migrate archived decrypt-only secondary keys so older encrypted history remains readable.
        const secondaryBytes = await readFirstLegacySlot(
          self.bridge,
          probe.dbName,
          probe.storeName,
          LEGACY_DECRYPT_ONLY_KEYS,
        )
        if (secondaryBytes) {
          const secondaryArmoredList = extractLegacySecondaryArmoredKeys(secondaryBytes)
          for (const secArmored of secondaryArmoredList) {
            if (ambiguous) {
              const owned = await verifyAmbiguousLegacyKeyOwnership(
                new TextEncoder().encode(secArmored),
                self.accountJid,
                self.bridge,
              )
              if (!owned) continue
            }
            await plugin.importSecretKey(secArmored, passphrase, true).catch(() => {})
          }
        }

        // For non-ambiguous legacy DBs, also migrate trust records, seal, and seal-written flag
        // so Web/PWA upgrades never lose distrust blocks, verified contacts, or PQC pins.
        if (!ambiguous) {
          const [trustRecordsBytes, trustSealBytes, trustSealWrittenBytes] = await Promise.all([
            readFirstLegacySlot(self.bridge, probe.dbName, probe.storeName, LEGACY_TRUST_RECORDS_KEYS),
            readFirstLegacySlot(self.bridge, probe.dbName, probe.storeName, LEGACY_TRUST_SEAL_KEYS),
            readFirstLegacySlot(self.bridge, probe.dbName, probe.storeName, LEGACY_TRUST_SEAL_WRITTEN_KEYS),
          ])
          const decoder = new TextDecoder('utf-8', { fatal: false })
          const trustRecordsJson = trustRecordsBytes ? decoder.decode(trustRecordsBytes) : undefined
          const trustSealJson = trustSealBytes ? decoder.decode(trustSealBytes) : undefined
          const trustSealWrittenRaw = trustSealWrittenBytes ? decoder.decode(trustSealWrittenBytes) : undefined
          const trustSealWritten =
            trustSealWrittenRaw !== undefined
              ? trustSealWrittenRaw.trim() === '1' || trustSealWrittenRaw.trim().toLowerCase() === 'true'
              : undefined

          if (
            trustRecordsJson !== undefined ||
            trustSealJson !== undefined ||
            trustSealWritten !== undefined
          ) {
            await self.bridge
              .dispatch({
                type: 'importLegacyTrustState',
                account_jid: self.accountJid,
                ...(trustRecordsJson !== undefined ? { trust_records_json: trustRecordsJson } : {}),
                ...(trustSealJson !== undefined ? { trust_seal_json: trustSealJson } : {}),
                ...(trustSealWritten !== undefined ? { trust_seal_written: trustSealWritten } : {}),
              })
              .catch(() => {})
            await self.refreshOpenPgpStatus(self.suppressingEventKeyUnlocked > 0).catch(() => {})
          }
        }

        return true
      },
    }

    return plugin
  }
}
