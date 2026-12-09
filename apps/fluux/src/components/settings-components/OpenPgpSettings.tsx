// @scope.file app.components.settings_components.open_pgp_settings
// @hash sha256:b950d0fb1b5f3c7f
// @ref default app.accounts.security_account sha256:46e61f9177009838
// @ref default app.components.settings_components.open_pgp_backup_status sha256:72d109f8ac50488d
// @ref default app.hooks.use_web_key_locked sha256:ac8c4c7a1df0cfbb
// @ref default app.openpgp.passkeys sha256:4c662008c8874073
// @ref default app.openpgp.registration sha256:328d7e3c5e3c9d40
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default openpgp.delete_own_key sha256:4bfab258895da6c0
// @ref default openpgp.passphrase_format_header sha256:e9c1efd06945392c
// @ref default openpgp.secret_key_probe sha256:5d48cebbad7e83f0
// @ref default openpgp.unlock_lease sha256:b5f56ed110305946
// @ref default openpgp.web_passphrase_cache sha256:95500b0e4384707c
// @ref default sdk.core.e2ee.errors sha256:a61985abf09cb7c7
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.xmppclient sha256:8d39640eb7d3e6ab
// @ref default sdk.e2ee.manager sha256:15de94aa550e19ae
// @ref default sdk.hooks.use_connection sha256:f9afb00ac154c943
// @ref default sdk.provider.xmppprovider sha256:f2a95463cbf09024
// @ref default fluux.core_bridge.adapter.client sha256:85ebab1e0c85343d
// Orchestrate the full Settings > Encryption > OpenPGP control panel: PEP support probing, toggle-on silent-fork prevention and identity recovery dialogs, web session unlock, server backup inspection/upload/code-check/restore, file import/export, subkey rotation, and confirmed key deletion. Treats failed or unconfirmed backup probes conservatively as possibly present so replacement and rotation warnings are never skipped.
import { useEffect, useRef, useState, useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import { Lock, AlertTriangle, CloudUpload, CloudDownload, RefreshCw, FileUp, ShieldCheck } from 'lucide-react'
import { InfoTooltip } from '@/components/ui/InfoTooltip'
import { Toggle } from '@/components/ui/Toggle'
import { SettingsSection } from '@/components/ui/SettingsSection'
import { WebOpenPgpUnlockSettings } from './WebOpenPgpUnlockSettings'
import { OpenPgpPqcControls, type OpenPgpPqcPlugin } from './OpenPgpPqcControls'
import { useConnection, useXMPPContext, getBareJid, isE2EEPluginError } from '@fluux/sdk'
import { useEncryptionSettingsStore } from '@/stores/encryptionSettingsStore'
import { getSecurityAccount } from '@/accounts/securityAccount'
import { registerE2EEPlugins, unregisterE2EEPlugins } from '@/e2ee/registerPlugins'
import { isCoreBridgeClientAdapter } from '@/core-bridge/adapter/CoreBridgeClientAdapter'
import {
  deleteOwnKey,
  type OwnKeyDeletionPlugin,
  parseArmorPassphraseFormat,
  isKeyLocked,
  webPassphraseSession,
  clearCachedPassphrase,
} from '@fluux/openpgp-plugin'
import { useWebKeyLocked } from '@/hooks/useWebKeyLocked'
import { useToastStore } from '@/stores/toastStore'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { DeleteOpenpgpKeyDialog } from '@/components/DeleteOpenpgpKeyDialog'
import { BackupPassphraseDialog } from '@/components/BackupPassphraseDialog'
import { readBackupStatus, readBackupHoldsOtherKey, type BackupStatusReads } from './openPgpBackupStatus'
import { RestorePassphraseDialog } from '@/components/RestorePassphraseDialog'
import { BackupRecoveryDialog } from '@/components/BackupRecoveryDialog'
import type { E2EEManager } from '@fluux/sdk'
import { IdentityChoiceDialog } from '@/components/IdentityChoiceDialog'
import { OwnKeyConflictBanner } from '@/components/OwnKeyConflictBanner'
import { TrustStateCompromisedBanner } from '@/components/TrustStateCompromisedBanner'
import { useWebUnlockDialogStore } from '@/stores/webUnlockDialogStore'
import { KeyPickerDialog } from '@/components/KeyPickerDialog'
import { KeychainRetryOffer } from '@/components/KeychainRetryPanel'
import type { KeyBundle, BackupProbeResult, BackupStatus, BackupContext, KeyInstallOptions } from '@fluux/openpgp-plugin'
import {
  probeRemoteIdentityState,
  pepReaderFor,
  identityChoiceFromProbe,
  SecretKeyBackupProbeError,
} from '@fluux/openpgp-plugin'
import { platform } from '@/platform'
import { removeWebPasskey } from '@/e2ee/webPasskey'

type PluginStatus =
  | 'recovery-needed'
  | 'disabled'
  | 'locked'
  | 'generating'
  | 'ready'
  | 'waiting-online'
  | 'generation-failed'
  | 'registration-failed'

/**
 * If the Rust-side key generation doesn't produce a fingerprint within this
 * window the plugin almost certainly failed (IPC error, panic, unwired
 * command) — surface a clear error instead of a forever-spinning placeholder.
 * 60s is generous; even the slow RustCrypto backend completes in <10s on
 * target hardware.
 */
const GENERATION_TIMEOUT_MS = 60_000

/**
 * Copy for the pre-publish confirmation. Publishing always overwrites the
 * server blob AND always mints a fresh passphrase. Every variant names the
 * consequence without claiming facts the probe/record did not establish.
 *   own         — the backup is the confirmed file for this key; its saved code stops working.
 *   foreign     — the backup is known to hold another key (record or check); its saved code stops working.
 *   unknown     — presence could not be checked; warn about possible replacement.
 *   unconfirmed — presence is known (changed, out of date or no record), but its identity is not.
 */
const BACKUP_CONFIRM_KEYS = {
  own: {
    title: 'settings.encryption.backupReplaceOwnTitle',
    message: 'settings.encryption.backupReplaceOwnMessage',
    action: 'settings.encryption.backupReplaceOwnAction',
  },
  foreign: {
    title: 'settings.encryption.backupConflictTitle',
    message: 'settings.encryption.backupConflictMessage',
    action: 'settings.encryption.backupConflictAction',
  },
  unknown: {
    title: 'settings.encryption.backupReplaceUnknownTitle',
    message: 'settings.encryption.backupReplaceUnknownMessage',
    action: 'settings.encryption.backupReplaceUnknownAction',
  },
  unconfirmed: {
    title: 'settings.encryption.backupReplaceUnknownTitle',
    message: 'settings.encryption.backupReplaceUnconfirmedMessage',
    action: 'settings.encryption.backupReplaceUnknownAction',
  },
} as const

type BackupConfirmVariant = keyof typeof BACKUP_CONFIRM_KEYS

/**
 * Server-probe state for the secret-key backup node.
 *
 * `unknown` is deliberately distinct from `absent`: coercing a failed probe
 * to "no backup" would skip the replace confirmation and let a transient
 * network failure overwrite a real backup. Consumers treat `unknown` as "a
 * backup might exist".
 */
type BackupProbeState = 'checking' | BackupProbeResult

/**
 * Settings → Encryption panel.
 *
 * Surfaces the OpenPGP toggle and — when enabled — the account's
 * fingerprint. Purposely minimal: import, export, verification, and
 * rotation are later slices.
 */
export function OpenPgpSettings() {
  const { t } = useTranslation()
  const { status, jid } = useConnection()
  const { client } = useXMPPContext()
  const openpgpEnabled = useEncryptionSettingsStore((s) => s.openpgpEnabled)
  const setOpenpgpPreference = useEncryptionSettingsStore((s) => s.setOpenpgpEnabled)
  const pluginRegisteredAt = useEncryptionSettingsStore((s) => s.pluginRegisteredAt)
  const registrationError = useEncryptionSettingsStore((s) => s.registrationError)
  const addToast = useToastStore((s) => s.addToast)
  const accountJid = jid ? getBareJid(jid) : null
  const settingsAccount = getSecurityAccount() === undefined ? undefined : accountJid
  const setOpenpgpEnabled = useCallback((enabled: boolean) => {
    if (settingsAccount !== undefined && !settingsAccount) return
    setOpenpgpPreference(enabled, settingsAccount)
  }, [setOpenpgpPreference, settingsAccount])
  const isForegroundAccount = useCallback(() =>
    settingsAccount === undefined || getSecurityAccount() === settingsAccount, [settingsAccount])
  const isWebKeyLocked = useWebKeyLocked(accountJid)

  const [recoveryManager, setRecoveryManager] = useState<E2EEManager | null>(null)
  // FLM-304: the standalone keychain retry is asking macOS; the restore entry
  // waits until it reports which key is in use.
  const [keychainRetryBusy, setKeychainRetryBusy] = useState(false)
  const [fingerprint, setFingerprint] = useState<string | null>(null)
  // Native engine only: false when the key's passphrase fell back to a cleartext
  // file on disk (no OS secret service), i.e. the key is not protected at
  // rest. Refreshed whenever the active fingerprint changes.
  const [keychainBacked, setKeychainBacked] = useState<boolean | null>(null)
  const [isCopied, setIsCopied] = useState(false)
  const [isToggling, setIsToggling] = useState(false)
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false)
  const [deleteDialogArchivedKeys, setDeleteDialogArchivedKeys] = useState<
    Array<{ fingerprint: string; isPostQuantum?: boolean; primaryAlgorithm?: string }>
  >([])
  const [isDeleting, setIsDeleting] = useState(false)
  const [recoveryNeeded, setRecoveryNeeded] = useState(false)
  const [generationFailed, setGenerationFailed] = useState(false)
  const [showBackupDialog, setShowBackupDialog] = useState(false)
  const [showRestoreDialog, setShowRestoreDialog] = useState(false)
  const [showRotateConfirm, setShowRotateConfirm] = useState(false)
  const [showRotatePassphraseDialog, setShowRotatePassphraseDialog] = useState(false)
  const [isRotating, setIsRotating] = useState(false)
  // Surfaced when the user clicks "Back up to server" while ANY backup
  // already lives on PEP. Publishing overwrites it and mints a fresh
  // passphrase, so the old code stops working either way; the variant
  // decides which consequence we spell out. null = no confirmation open.
  const [backupConfirmVariant, setBackupConfirmVariant] =
    useState<BackupConfirmVariant | null>(null)
  // `checking` until the first read settles. The plugin compares the downloaded backup
  // with the file this device confirmed (FLM-411): confirmed, changed, out of date or
  // unconfirmed when a backup exists; absent or unknown (could not check) otherwise.
  const [backupStatus, setBackupStatus] = useState<'checking' | BackupStatus>('checking')
  // The backup opened with its code but holds another key: shown as the existing mismatch.
  // The file just read holds another primary key: a code check opened it, or the record of that
  // file names one. Read from the plugin together with each status, so it never outlives the file.
  const [backupHoldsOtherKey, setBackupHoldsOtherKey] = useState(false)
  const backupProbe: BackupProbeState = backupStatus === 'checking' || backupStatus === 'absent' || backupStatus === 'unknown'
    ? backupStatus
    : 'present'
  const inSync = backupStatus === 'confirmed'
  // Anything but a confirmed file leaves the backup's identity unknown: it may be another device's
  // or an older one. Status, replacement and rotation share this certainty rule.
  // A backup known to hold another key keeps the older policy: foreign warning, never overwritten by a rotation.
  const backupUnconfirmed = backupProbe === 'present' && !inSync && !backupHoldsOtherKey
  const backupState = backupUnconfirmed ? 'unknown' : backupProbe
  // Set whenever the toggle (or auto-init) detected an existing server-
  // side OpenPGP identity but this device has no local key. The user must
  // resolve via the IdentityChoiceDialog — silent generation is refused
  // both here AND inside WebOpenPGPPlugin.ensureKeyMaterial (defence in
  // depth).
  const [pendingIdentityChoice, setPendingIdentityChoice] = useState<{
    accountJid: string
    serverBackup: BackupProbeResult
    publishedFingerprints: string[]
    reason?: 'no-local-key' | 'local-key-unrecoverable'
  } | null>(null)

  const [showExportFileDialog, setShowExportFileDialog] = useState(false)
  const [showImportFileDialog, setShowImportFileDialog] = useState(false)
  const [pendingImportFileArmored, setPendingImportFileArmored] = useState<string | null>(null)
  const [keyVaultRefreshNonce, setKeyVaultRefreshNonce] = useState(0)
  // Probe the server for an existing backup once the local plugin is
  // ready. We don't spam this — fire once per transition into `ready`
  // (or after the user has just published/restored, which we do by
  // bumping a local "needs-refresh" nonce).
  const [backupProbeNonce, setBackupProbeNonce] = useState(0)
  const syncKeyVaultAfterChange = useCallback((nextFingerprint?: string | null) => {
    if (nextFingerprint) setFingerprint(nextFingerprint)
    setKeyVaultRefreshNonce((n) => n + 1)
    setBackupProbeNonce((n) => n + 1)
  }, [])
  const openWebUnlockDialog = useWebUnlockDialogStore((s) => s.openWebUnlockDialog)
  const [pendingKeyPicker, setPendingKeyPicker] = useState<{
    candidates: KeyBundle[]
    backupMessage: string
    passphrase: string
    typedPassphrase?: string
  } | null>(null)

  const online = status === 'online'
  // A typed registration failure means no plugin got registered at all —
  // it outranks the web "locked" state, whose unlock flow needs a
  // registered plugin to act on.
  const webLocked =
    platform().keyNeedsSessionPassphrase && openpgpEnabled && isWebKeyLocked && !registrationError
  const pluginStatus: PluginStatus = !openpgpEnabled
    ? 'disabled'
    : !online
      ? 'waiting-online'
      : recoveryNeeded
        ? 'recovery-needed'
        : registrationError
          ? 'registration-failed'
          : webLocked
            ? 'locked'
            : fingerprint
              ? 'ready'
              : generationFailed
                ? 'generation-failed'
                : 'generating'

  // Proactive PEP probe (XEP-0163): OpenPGP (XEP-0373) publishes keys to
  // PEP nodes on the account bare JID, so a server without PEP can never
  // support it. Probe as soon as we're online and warn BEFORE the user
  // flips the toggle — otherwise the failure only surfaces after key
  // generation has already run (issue #414). `null` means "unknown"
  // (offline, probe pending, or probe failed) and fails open.
  const [pepSupported, setPepSupported] = useState<boolean | null>(null)
  useEffect(() => {
    if (!online) {
      setPepSupported(null)
      return
    }
    let cancelled = false
    client.server
      .checkPepSupport()
      .then((supported) => {
        if (!cancelled) setPepSupported(supported)
      })
      .catch(() => {
        // Transient probe failure (timeout, reconnect race) — don't block
        // the toggle on an unknown; the plugin re-probes on registration.
        if (!cancelled) setPepSupported(null)
      })
    return () => {
      cancelled = true
    }
  }, [online, client])

  // Block ENABLING on a server known to lack PEP, but never block turning
  // the feature off — the preference may have been set while offline or
  // before a server config change.
  const toggleDisabled = isToggling || (!openpgpEnabled && pepSupported === false)

  // Track fingerprint — poll briefly after enable so the "Generating…"
  // state resolves without needing a manual reload. The plugin exposes
  // its fingerprint synchronously via a direct method on the instance.
  useEffect(() => {
    if (!openpgpEnabled || !online) {
      setFingerprint(null)
      setGenerationFailed(false)
      setRecoveryNeeded(false)
      return
    }
    // Registration already failed with a typed error — the status line
    // explains it; polling for a fingerprint would just spin for 60s.
    if (registrationError) return

    let cancelled = false
    setFingerprint(null)
    setRecoveryNeeded(false)
    const startedAt = Date.now()

    const poll = () => {
      if (cancelled) return
      // Manager becomes available on the first `online` event. If we're
      // polling early (edge case — UI rendered before handler ran), wait
      // one more tick rather than racing to a false-negative.
      const plugin = client.e2ee?.getPlugin('openpgp') as
        | { getOwnFingerprint?: () => string | null; isKeyRecoveryNeeded?: () => boolean }
        | null
      const fp = plugin?.getOwnFingerprint?.() ?? null
      if (fp) {
        setFingerprint(fp)
        setGenerationFailed(false)
        return
      }
      if (plugin?.isKeyRecoveryNeeded?.()) {
        setRecoveryNeeded(true)
        setGenerationFailed(false)
        return
      }
      if (Date.now() - startedAt >= GENERATION_TIMEOUT_MS) {
        // Plugin hasn't produced a fingerprint within the generous window.
        // Almost always means registration failed (see console for the
        // [Fluux] E2EE plugin registration failed error). Stop spinning
        // and surface the failure.
        setGenerationFailed(true)
        return
      }
      setTimeout(poll, 250)
    }
    poll()

    return () => {
      cancelled = true
    }
  }, [openpgpEnabled, online, client, registrationError, jid, pluginRegisteredAt])

  // Other platforms keep their existing Settings recovery prompt. macOS
  // uses the explicit entry below instead. A local key can exist but fail to
  // unlock; the connect-time dialog may have been dismissed, and
  // the toggle gates on `hasNoLocalKey()` which is false for a present-but-
  // broken key — so without this the panel would report a misleading state
  // and the user would be stuck. Auto-open ONCE per mount (the ref guard
  // prevents re-opening on dismiss, so the user isn't trapped); re-entering
  // Settings or toggling re-offers it.
  const recoveryPromptedRef = useRef(false)
  useEffect(() => {
    if (recoveryPromptedRef.current) return
    if (!online || !openpgpEnabled || pendingIdentityChoice || registrationError) {
      return
    }
    const plugin = client.e2ee?.getPlugin('openpgp') as
      | {
          isKeyRecoveryNeeded?: () => boolean
          isKeyStorageUnavailable?: () => boolean
        }
      | null
      | undefined
    // Storage refusal has one startup offer and an explicit Settings entry.
    // Desync/corruption must retain main's import/replace decision on macOS too.
    if (plugin?.isKeyStorageUnavailable?.() && platform().shell === 'desktop' && platform().os === 'macos') return
    if (plugin?.isKeyRecoveryNeeded?.() !== true) return
    const bareJid = jid ? getBareJid(jid) : null
    if (!bareJid) return
    let cancelled = false
    void (async () => {
      let next: {
        accountJid: string
        serverBackup: BackupProbeResult
        publishedFingerprints: string[]
        reason: 'local-key-unrecoverable'
      }
      try {
        const state = await probeRemoteIdentityState(pepReaderFor(client), bareJid)
        next = {
          accountJid: bareJid,
          ...identityChoiceFromProbe(state),
          reason: 'local-key-unrecoverable',
        }
      } catch {
        // Probe failed: open the dialog anyway so the user isn't stranded,
        // but record the outcome as `'unknown'`. Reporting "no backup" here
        // would grey out restore and leave replace-identity as the obvious
        // move, over what may be nothing worse than a dropped connection.
        next = {
          accountJid: bareJid,
          ...identityChoiceFromProbe(null),
          reason: 'local-key-unrecoverable',
        }
      }
      if (!cancelled) {
        // Latch only a delivered prompt. StrictMode replay or a changed session
        // cancels this probe and must not consume the account's only offer.
        recoveryPromptedRef.current = true
        setPendingIdentityChoice(next)
      }
    })()
    return () => {
      cancelled = true
    }
  }, [online, openpgpEnabled, pendingIdentityChoice, registrationError, client, jid, pluginRegisteredAt])

  // Track whether the active key is keychain-backed (native engine only). Keyed on
  // `fingerprint` so it refreshes after every path that establishes a key
  // (connect-time load, restore, import, generate). Web never warns: its
  // `keychainBacked: false` means IndexedDB + session passphrase, not
  // cleartext on disk.
  useEffect(() => {
    if (!platform().nativeOpenpgp || !fingerprint) {
      setKeychainBacked(null)
      return
    }
    const plugin = client.e2ee?.getPlugin('openpgp') as
      | { isKeychainBacked?: () => boolean | null }
      | null
    setKeychainBacked(plugin?.isKeychainBacked?.() ?? null)
  }, [fingerprint, client])

  // The retried keychain read unlocked the existing key: same follow-up as a restore.
  const handleKeychainUnlocked = useCallback((unlockedFingerprint: string) => {
    if (!isForegroundAccount()) return
    setFingerprint(unlockedFingerprint)
    setRecoveryNeeded(false)
    setGenerationFailed(false)
    useEncryptionSettingsStore.getState().notifyPluginRegistered()
    addToast('success', t('settings.encryption.keychainRetry.success'))
  }, [addToast, t, isForegroundAccount])

  // The retry inside the identity choice unlocked the key. Only the choice
  // that asked closes; a newer one opened meanwhile stays.
  const handleIdentityChoiceKeychainUnlocked = useCallback((
    choice: NonNullable<typeof pendingIdentityChoice>,
    unlockedFingerprint: string,
  ) => {
    setPendingIdentityChoice(current => current === choice ? null : current)
    handleKeychainUnlocked(unlockedFingerprint)
  }, [handleKeychainUnlocked])

  const handleToggle = useCallback(async () => {
    const manager = client.e2ee
    const next = !openpgpEnabled
    setIsToggling(true)
    try {
      if (!next) {
        // Turning OFF — unchanged behaviour (CoreBridge adapters also unregister offline).
        setOpenpgpEnabled(false)
        if (online || isCoreBridgeClientAdapter(client)) await unregisterE2EEPlugins(client)
        setFingerprint(null)
        return
      }

      // Turning ON. We want to avoid the "fork first, restore second"
      // pattern: if the server already has a backup and this device
      // has no local key, generating a fresh key here would publish a
      // competing public key and burn the user's existing identity.
      // Probe first; only register the plugin (which auto-generates)
      // after we know no restore is needed or the user has chosen.
      setOpenpgpEnabled(true)
      if (!online) {
        // Offline toggle: defer. Registration will fire on the next
        // `online` event via App.tsx; we can't probe without a
        // connection anyway.
        return
      }
      const bareJid = jid ? getBareJid(jid) : null
      if (!platform().nativeOpenpgp) {
        // Web: same defence-in-depth as desktop — never silently generate
        // when the server already advertises an OpenPGP identity for this
        // account. The crypto-layer guard in WebOpenPGPPlugin would refuse
        // anyway, but probing here lets us surface the resolution dialog
        // directly instead of letting the unlock dialog fail with an
        // obscure error.
        //
        // Register first so we can use the plugin's `hasNoLocalKey` to
        // tell apart fresh-browser (needs choice) from returning-browser
        // (needs unlock). `init` swallows both `key-locked` and
        // `needs-identity-decision` so registration succeeds in either
        // state.
        await registerE2EEPlugins(client)
        if (client.e2ee !== manager || !isForegroundAccount()) return
        if (!bareJid) {
          if (isKeyLocked()) openWebUnlockDialog()
          return
        }
        const plugin = client.e2ee?.getPlugin('openpgp') as
          | { hasNoLocalKey?: () => Promise<boolean> }
          | null
          | undefined
        const hasNoLocal = plugin?.hasNoLocalKey
          ? await plugin.hasNoLocalKey()
          : false
        if (hasNoLocal) {
          const state = await probeRemoteIdentityState(pepReaderFor(client), bareJid)
          if (client.e2ee !== manager || !isForegroundAccount()) return
          if (state.hasServerIdentity) {
            setPendingIdentityChoice({
              accountJid: bareJid,
              ...identityChoiceFromProbe(state),
            })
            return
          }
        }
        if (client.e2ee === manager && isForegroundAccount() && isKeyLocked(bareJid)) {
          openWebUnlockDialog()
        }
        return
      }
      if (!bareJid) {
        // Unknown JID on desktop: just register.
        await registerE2EEPlugins(client)
        return
      }

      // Desktop: register first. Since the silent-fork guard now also
      // lives in SequoiaPgpPlugin.ensureKeyMaterial, registration is
      // safe even when the server has an existing identity — init
      // swallows `needs-identity-decision` and the plugin stays
      // registered without generating. After register, three states
      // are possible:
      //
      //   - hasNoLocal=false → key was loaded from the OS keychain
      //     (returning device) or generated fresh (clean account).
      //     Nothing more to do; the toggle is on and the plugin is
      //     ready.
      //
      //   - hasNoLocal=true → the guard fired. The server has an
      //     OpenPGP identity for this account but the device has no
      //     matching private key. Probe to enumerate the published
      //     fingerprints + backup state for the dialog, then route
      //     the user through IdentityChoiceDialog.
      //
      // The probe runs only in the second case; the common path
      // (returning device) pays no extra IQ.
      await registerE2EEPlugins(client)
      if (client.e2ee !== manager) return
      const plugin = client.e2ee?.getPlugin('openpgp') as
        | {
            hasNoLocalKey?: () => Promise<boolean>
            isKeyRecoveryNeeded?: () => boolean
            isKeyStorageUnavailable?: () => boolean
          }
        | null
        | undefined
      // A present-but-unreadable local key (keychain/key desync) needs the
      // same recovery dialog as a missing key — but `hasNoLocalKey()` is
      // false for it (the .tsk.asc exists), so consult the recovery flag too.
      // Without this, a user who dismissed the connect-time dialog and came to
      // Settings to "fix encryption" would see the toggle report all-good
      // while encryption silently never starts.
      const recoveryNeeded = plugin?.isKeyRecoveryNeeded?.() === true
      if (plugin?.isKeyStorageUnavailable?.() && platform().shell === 'desktop' && platform().os === 'macos' && manager) {
        setRecoveryNeeded(true)
        setRecoveryManager(manager)
        return
      }
      const hasNoLocal =
        !recoveryNeeded && plugin?.hasNoLocalKey
          ? await plugin.hasNoLocalKey()
          : false
      if (client.e2ee !== manager) return
      if (!recoveryNeeded && !hasNoLocal) return
      const state = await probeRemoteIdentityState(pepReaderFor(client), bareJid)
      if (client.e2ee !== manager) return
      // For a missing key we only prompt when the server has an identity to
      // reconcile against; an unrecoverable local key always needs a decision
      // (import/replace remain available even with no server backup).
      if (!recoveryNeeded && !state.hasServerIdentity) return
      setPendingIdentityChoice({
        accountJid: bareJid,
        ...identityChoiceFromProbe(state),
        reason: recoveryNeeded ? 'local-key-unrecoverable' : 'no-local-key',
      })
    } catch (err) {
      if (client.e2ee !== manager) return
      // A probe failure is structurally different from a generic toggle
      // failure: nothing was registered, nothing was generated, nothing
      // was published. The user just needs to retry once their network /
      // server is reachable. Surfacing the right toast (instead of the
      // generic "couldn't change encryption setting") tells them it's
      // safe to try again — and keeps any existing server backup intact.
      if (err instanceof SecretKeyBackupProbeError) {
        addToast('error', t('settings.encryption.probeFailed'))
      } else {
        addToast('error', t('settings.encryption.toggleFailed'))
      }
      console.error('[Fluux] E2EE toggle failed:', err)
      setOpenpgpEnabled(!next)
    } finally {
      setIsToggling(false)
    }
  }, [openpgpEnabled, online, client, jid, setOpenpgpEnabled, addToast, t, openWebUnlockDialog, isForegroundAccount])

  // --- Identity choice dialog handlers (silent-fork prevention) ---
  // Each handler resolves the `pendingIdentityChoice` state with one of
  // the three explicit recovery paths. All three end by clearing the
  // pending state and routing through the rest of the toggle flow so the
  // user lands on the same "ready" state regardless of which path was
  // taken.

  const handleIdentityChoiceRestore = useCallback(
    async (passphrase: string) => {
      const plugin = client.e2ee?.getPlugin('openpgp') as
        | {
            restoreSecretKey?: (pp: string) => Promise<
              | { fingerprint: string }
              | {
                  needsPicker: true
                  candidates: KeyBundle[]
                  backupContext: BackupContext
                }
            >
          }
        | null
        | undefined
      if (!plugin?.restoreSecretKey) {
        throw new Error(t('settings.encryption.backupPluginUnavailable'))
      }
      const result = await plugin.restoreSecretKey(passphrase)
      if ('needsPicker' in result) {
        // Multi-key backup: hand off to the existing picker. The choice
        // dialog closes so the picker isn't stacked on top of it.
        setPendingKeyPicker({
          candidates: result.candidates,
          backupMessage: result.backupContext.message,
          passphrase: result.backupContext.passphrase,
          typedPassphrase: result.backupContext.typedPassphrase,
        })
        setPendingIdentityChoice(null)
        return
      }
      syncKeyVaultAfterChange(result.fingerprint)
      setPendingIdentityChoice(null)
      addToast('success', t('settings.encryption.restoreSuccess'))
    },
    [client, syncKeyVaultAfterChange, t, addToast],
  )

  const handleIdentityChoiceImportFile = useCallback(async () => {
    // Mirror the existing file-import flow (handleImportFileRequest defined
    // below). Inlined here to avoid a forward-reference (the choice
    // handlers live near the toggle/probe code; the file flow lives in
    // the danger-zone block further down).
    const plugin = client.e2ee?.getPlugin('openpgp') as
      | { pickKeyFile?: () => Promise<string | null> }
      | null
      | undefined
    if (!plugin?.pickKeyFile) return
    const content = await plugin.pickKeyFile()
    if (!content) return
    setPendingImportFileArmored(content)
    // Close the choice dialog first so the passphrase dialog isn't
    // stacked. The passphrase dialog's onConfirm handler
    // (handleImportFileConfirm) will run the import.
    setPendingIdentityChoice(null)
    setShowImportFileDialog(true)
  }, [client])

  const handleIdentityChoiceReplace = useCallback(async (passphrase?: string) => {
    const plugin = client.e2ee?.getPlugin('openpgp') as
      | { retireAndGenerateIdentity?: (passphrase?: string) => Promise<{ fingerprint: string }> }
      | null
      | undefined
    if (!plugin?.retireAndGenerateIdentity) {
      throw new Error(t('settings.encryption.backupPluginUnavailable'))
    }
    const result = await plugin.retireAndGenerateIdentity(passphrase)
    syncKeyVaultAfterChange(result.fingerprint)
    setPendingIdentityChoice(null)
    addToast('success', t('settings.encryption.restoreSuccess'))
  }, [client, syncKeyVaultAfterChange, t, addToast])

  const handleIdentityChoiceCancel = useCallback(() => {
    // User opted out — turn the toggle back off rather than leaving
    // them in a half-registered state where the plugin sits idle.
    setPendingIdentityChoice(null)
    setOpenpgpEnabled(false)
    void unregisterE2EEPlugins(client)
  }, [client, setOpenpgpEnabled])

  const handleCopyFingerprint = useCallback(async () => {
    if (!fingerprint) return
    try {
      await navigator.clipboard.writeText(fingerprint)
      setIsCopied(true)
      setTimeout(() => setIsCopied(false), 2000)
    } catch {
      addToast('error', t('settings.encryption.copyFailed'))
    }
  }, [fingerprint, addToast, t])

  useEffect(() => {
    if (pluginStatus !== 'ready') {
      setBackupStatus('checking')
      setBackupHoldsOtherKey(false)
      return
    }
    let cancelled = false
    void (async () => {
      const plugin = client.e2ee?.getPlugin('openpgp') as BackupStatusReads | null | undefined
      // Never rejects: a failed read lands on `unknown`, never `absent`, and never leaves the
      // status stuck on `checking`, which hides every button (retry included).
      const result = await readBackupStatus(plugin)
      if (!cancelled) {
        setBackupStatus(result)
        setBackupHoldsOtherKey(readBackupHoldsOtherKey(plugin, result))
      }
    })()
    return () => {
      cancelled = true
    }
  // The own key is part of the reading: a restore or import that changes it re-reads the status.
  }, [pluginStatus, client, backupProbeNonce, fingerprint])

  const handleBackupConfirm = useCallback(
    async (passphrase: string) => {
      const plugin = client.e2ee?.getPlugin('openpgp') as
        | { backupSecretKey?: (pp: string) => Promise<void> }
        | null
        | undefined
      if (!plugin?.backupSecretKey) {
        throw new Error(t('settings.encryption.backupPluginUnavailable'))
      }
      await plugin.backupSecretKey(passphrase)
      setShowBackupDialog(false)
      // Re-probe now that we've published — status line should flip to
      // "backed up on server" without needing a page reload.
      setBackupProbeNonce((n) => n + 1)
      addToast('success', t('settings.encryption.backupSuccess'))
    },
    [client, addToast, t],
  )

  /**
   * Entry point for the "Back up to server" button. Publishing replaces
   * whatever is on the server and always generates a NEW passphrase
   * (BackupPassphraseDialog draws a fresh one on every open), so any
   * existing backup gets a confirmation first — the user is about to
   * invalidate a code they may have written down or configured in another
   * client. Which copy we show depends on whose backup it is: `own` when
   * the backup is the file this device confirmed for the current key,
   * `foreign` only when the backup is known to hold another key (the device's record names
   * another primary, or a check found one in it); unconfirmed identity
   * uses factual known-presence copy. With no backup there is nothing to lose; go
   * straight to the passphrase dialog.
   */
  const handleBackupRequest = useCallback(() => {
    if (backupState === 'absent') {
      // Server confirmed there is nothing to lose.
      setShowBackupDialog(true)
      return
    }
    if (backupState === 'unknown') {
      // Neither an inconclusive probe nor an unconfirmed identity tells us
      // whose backup this is. Use the warning that makes no ownership claim.
      setBackupConfirmVariant(backupUnconfirmed ? 'unconfirmed' : 'unknown')
      return
    }
    setBackupConfirmVariant(inSync ? 'own' : 'foreign')
  }, [backupState, backupUnconfirmed, inSync])

  const [showCheckCodeDialog, setShowCheckCodeDialog] = useState(false)
  // Opens the server backup with its code in memory only (FLM-411): nothing is installed,
  // published or changed, and a wrong code leaves the status as it was.
  const handleCheckCodeConfirm = useCallback(
    async (passphrase: string) => {
      const plugin = client.e2ee?.getPlugin('openpgp') as
        | (BackupStatusReads & { checkBackupWithCode?: (pp: string) => Promise<{ outcome: 'confirmed' | 'other-key'; status: BackupStatus }> })
        | null
        | undefined
      if (!plugin?.checkBackupWithCode) {
        throw new Error(t('settings.encryption.backupPluginUnavailable'))
      }
      const result = await plugin.checkBackupWithCode(passphrase)
      setShowCheckCodeDialog(false)
      // The status and the file's ownership come back together; no further download. A file the
      // check found to hold another key keeps its status and gains the mismatch.
      if (result.outcome === 'confirmed') {
        setBackupStatus(result.status)
        setBackupHoldsOtherKey(readBackupHoldsOtherKey(plugin, result.status))
      } else {
        setBackupHoldsOtherKey(true)
      }
      if (result.status === 'confirmed') addToast('success', t('settings.encryption.backupCheckSuccess'))
    },
    [client, addToast, t],
  )

  const handleRestoreConfirm = useCallback(
    async (passphrase: string) => {
      const plugin = client.e2ee?.getPlugin('openpgp') as
        | {
            restoreSecretKey?: (pp: string) => Promise<
              { fingerprint: string } | { needsPicker: true; candidates: KeyBundle[]; backupContext: BackupContext }
            >
          }
        | null
        | undefined
      if (!plugin?.restoreSecretKey) {
        throw new Error(t('settings.encryption.backupPluginUnavailable'))
      }
      const result = await plugin.restoreSecretKey(passphrase)
      if ('needsPicker' in result) {
        setPendingKeyPicker({
          candidates: result.candidates,
          backupMessage: result.backupContext.message,
          passphrase: result.backupContext.passphrase,
          typedPassphrase: result.backupContext.typedPassphrase,
        })
        setShowRestoreDialog(false)
        return
      }
      // Always bump both key-vault and backup-probe nonces so archived
      // secondary keys refresh even when the restored primary fingerprint
      // matches the already-displayed primary key.
      syncKeyVaultAfterChange(result.fingerprint)
      setShowRestoreDialog(false)
      addToast('success', t('settings.encryption.restoreSuccess'))
    },
    [client, syncKeyVaultAfterChange, addToast, t],
  )

  const handleKeyPickerConfirm = useCallback(
    async (selectedFingerprint: string) => {
      if (!pendingKeyPicker) return
      const plugin = client.e2ee?.getPlugin('openpgp') as
        | {
            installSelectedKey?: (msg: string, pp: string, fp: string, options?: KeyInstallOptions) => Promise<{ fingerprint: string }>
          }
        | null
        | undefined
      if (!plugin?.installSelectedKey) {
        throw new Error(t('settings.encryption.backupPluginUnavailable'))
      }
      const info = await plugin.installSelectedKey(
        pendingKeyPicker.backupMessage,
        pendingKeyPicker.passphrase,
        selectedFingerprint,
        { typedPassphrase: pendingKeyPicker.typedPassphrase },
      )
      syncKeyVaultAfterChange(info.fingerprint)
      setPendingKeyPicker(null)
      setPendingImportFileArmored(null)
      addToast('success', t('settings.encryption.restoreSuccess'))
    },
    [pendingKeyPicker, client, syncKeyVaultAfterChange, addToast, t],
  )

  /**
   * Rotate the encryption subkey. The primary key (and therefore the
   * fingerprint peers verified) is unchanged — trust survives without a
   * re-verification ceremony. Past messages remain decryptable on this
   * device because the retired [E] is kept in the local cert.
   *
   * When a server backup is in sync with this device's current
   * fingerprint, or its identity is unconfirmed, re-wrap it with a fresh
   * passphrase as part of the same operation: leaving the server copy
   * stale would let the user click "Restore" and recover a key that
   * doesn't include the new subkey.
   *
   * Throws on failure. The two callers handle errors differently: the
   * passphrase-dialog path lets the dialog catch and surface the error
   * inline; the no-backup path catches and toasts.
   *
   * A failed backup re-publish gets its own message. By the time it fails
   * the rotation has already committed, so "couldn't rotate, try again"
   * would be wrong on both counts, and the user is standing there with a
   * passphrase they were just told to write down.
   */
  const doRotate = useCallback(
    async (passphrase: string | undefined) => {
      const plugin = client.e2ee?.getPlugin('openpgp') as
        | {
            rotatePrimaryKey?: (pp?: string) => Promise<{ fingerprint: string }>
            rotateEncryptionKey?: (pp?: string) => Promise<{ fingerprint: string }>
          }
        | null
        | undefined
      const rotateFn = plugin?.rotatePrimaryKey
        ? (pp?: string) => plugin.rotatePrimaryKey!(pp)
        : plugin?.rotateEncryptionKey
          ? (pp?: string) => plugin.rotateEncryptionKey!(pp)
          : null
      if (!rotateFn) {
        throw new Error(t('settings.encryption.rotatePluginUnavailable'))
      }
      let rotated: { fingerprint: string } | undefined
      try {
        rotated = await rotateFn(passphrase)
      } catch (err) {
        if (isE2EEPluginError(err) && err.code === 'backup-publish-failed') {
          console.error('[Fluux] E2EE rotate: backup re-publish failed:', err)
          throw new Error(t('settings.encryption.rotateBackupFailed'), { cause: err })
        }
        throw err
      } finally {
        // Re-probe so the backup status reflects the freshly-published
        // ciphertext (or the fact that we now diverge from the server).
        // Also on the failure path: the rotation itself committed, so
        // whatever the status line claimed before is stale either way.
        setBackupProbeNonce((n) => n + 1)
        setKeyVaultRefreshNonce((n) => n + 1)
      }
      if (rotated?.fingerprint) {
        setFingerprint(rotated.fingerprint)
      }
      addToast('success', t('settings.encryption.rotateSuccess'))
      // When rotation did not already go through the backup passphrase dialog,
      // prompt the user to save a new recovery code and back up the new key
      // (plus the archived previous key) right away.
      if (passphrase === undefined && plugin?.rotatePrimaryKey) {
        if (backupHoldsOtherKey) {
          setBackupConfirmVariant('foreign')
        } else {
          setShowBackupDialog(true)
        }
      }
    },
    [client, addToast, t, backupHoldsOtherKey],
  )

  const handleRotateRequest = useCallback(() => {
    setShowRotateConfirm(true)
  }, [])

  const handleRotateConfirm = useCallback(() => {
    setShowRotateConfirm(false)
    // Unknown identity also re-publishes: the user accepted replacing a
    // possibly other-device backup rather than leaving a real one stale.
    if (backupState === 'unknown' || inSync) {
      // Generate a new backup passphrase and re-publish atomically.
      // The dialog drives its own loading + error UI from now on.
      setShowRotatePassphraseDialog(true)
    } else {
      // No backup or out-of-sync: rotate directly. Spinner on the
      // button + toast on success/failure.
      setIsRotating(true)
      doRotate(undefined)
        .catch((err) => {
          console.error('[Fluux] E2EE rotate failed:', err)
          addToast('error', t('settings.encryption.rotateFailed'))
        })
        .finally(() => setIsRotating(false))
    }
  }, [backupState, inSync, doRotate, addToast, t])

  const handleRotatePassphraseConfirm = useCallback(
    async (passphrase: string) => {
      // Let the dialog handle the loading + error state — it already
      // does for the regular backup flow.
      await doRotate(passphrase)
      setShowRotatePassphraseDialog(false)
    },
    [doRotate],
  )

  const handleDeleteKeyRequest = useCallback(async () => {
    const plugin = client.e2ee?.getPlugin('openpgp') as
      | {
          listDecryptOnlyKeys?: () => Promise<
            Array<{ fingerprint: string; isPostQuantum?: boolean; primaryAlgorithm?: string }>
          >
        }
      | null
      | undefined
    const archived = plugin?.listDecryptOnlyKeys
      ? await plugin.listDecryptOnlyKeys().catch(() => [])
      : []
    setDeleteDialogArchivedKeys(archived)
    setShowDeleteConfirm(true)
  }, [client])

  const handleDeleteKey = useCallback(
    async ({
      deleteBackup,
      promoteFingerprint,
    }: {
      deleteBackup: boolean
      promoteFingerprint?: string
    }) => {
      setIsDeleting(true)
      try {
        const plugin = client.e2ee?.getPlugin('openpgp') as
          | (OwnKeyDeletionPlugin & {
              deletePrimaryKeyPromotingSecondary?: (
                promoteFp?: string,
              ) => Promise<{ deletedFingerprint: string; promotedFingerprint: string }>
            })
          | null
          | undefined

        // Live safety check: if ANY archived decrypt-only key exists, NEVER run
        // full account wipe (`deleteOwnKey`). Delete ONLY the active primary key
        // and promote the chosen archived key instead!
        const liveArchived = plugin?.listDecryptOnlyKeys
          ? await plugin.listDecryptOnlyKeys().catch(() => [])
          : []
        if (liveArchived.length > 0) {
          if (!plugin?.deletePrimaryKeyPromotingSecondary) {
            throw new Error(t('settings.encryption.deleteKeyFailed'))
          }
          const targetFp = promoteFingerprint ?? liveArchived[0].fingerprint
          const result = await plugin.deletePrimaryKeyPromotingSecondary(targetFp)
          syncKeyVaultAfterChange(result.promotedFingerprint)
          setDeleteDialogArchivedKeys([])
          setShowDeleteConfirm(false)
          addToast('success', t('settings.encryption.deleteKeyPromotedSuccess'))
          setShowBackupDialog(true)
          return
        }

        // Last key on this device: withdraw ONLY this key from the server, then
        // erase local material and unregister the plugin.
        await deleteOwnKey(plugin ?? {}, {
          deleteBackup,
          unregister: () => unregisterE2EEPlugins(client),
        })
        if (platform().keyNeedsSessionPassphrase && accountJid) {
          const [clearRemembered] = await Promise.all([
            clearCachedPassphrase(accountJid),
            removeWebPasskey(accountJid).catch(() => {
              addToast('error', t('settings.encryption.passkey.storageFailed'))
            }),
          ])
          if (!clearRemembered) addToast('error', t('settings.encryption.forgetUnlockFailed'))
        }
        setOpenpgpEnabled(false)
        setFingerprint(null)
        setDeleteDialogArchivedKeys([])
        setShowDeleteConfirm(false)
        addToast('success', t('settings.encryption.deleteKeySuccess'))
      } catch (err) {
        console.error('[Fluux] E2EE delete key failed:', err)
        addToast('error', t('settings.encryption.deleteKeyFailed'))
        throw err
      } finally {
        setIsDeleting(false)
      }
    },
    [accountJid, client, setOpenpgpEnabled, addToast, t],
  )

  const handleExportFileConfirm = useCallback(
    async (passphrase: string) => {
      const plugin = client.e2ee?.getPlugin('openpgp') as
        | { exportKeyToFile?: (pp: string) => Promise<boolean> }
        | null
        | undefined
      if (!plugin?.exportKeyToFile) {
        throw new Error(t('settings.encryption.backupPluginUnavailable'))
      }
      const saved = await plugin.exportKeyToFile(passphrase)
      setShowExportFileDialog(false)
      if (saved) {
        addToast('success', t('settings.encryption.exportFileSuccess'))
      }
    },
    [client, addToast, t],
  )

  const handleImportFileRequest = useCallback(async () => {
    const plugin = client.e2ee?.getPlugin('openpgp') as
      | { pickKeyFile?: () => Promise<string | null> }
      | null
      | undefined
    if (!plugin?.pickKeyFile) return
    try {
      const content = await plugin.pickKeyFile()
      if (!content) return
      setPendingImportFileArmored(content)
      setShowImportFileDialog(true)
    } catch (err) {
      console.error('[Fluux] E2EE file pick failed:', err)
      addToast('error', t('settings.encryption.importFileFailed'))
    }
  }, [client, addToast, t])

  const handleImportFileConfirm = useCallback(
    async (passphrase: string) => {
      if (!pendingImportFileArmored) return
      const plugin = client.e2ee?.getPlugin('openpgp') as
        | {
            importKeyFromFile?: (armored: string, pp: string) => Promise<
              { fingerprint: string } | { needsPicker: true; candidates: KeyBundle[]; backupContext: BackupContext }
            >
            importDecryptOnlyKey?: (
              armoredOrBackup: string,
              pp: string,
            ) => Promise<Array<{ fingerprint: string }>>
          }
        | null
        | undefined

      // Safety rule: if this device ALREADY has an active primary key, file
      // import defaults to adding the key(s) into the decrypt-only archive
      // instead of replacing the active primary key. When no primary key exists
      // yet, importing from file establishes the active primary key.
      if (fingerprint && plugin?.importDecryptOnlyKey) {
        try {
          const added = await plugin.importDecryptOnlyKey(pendingImportFileArmored, passphrase)
          setShowImportFileDialog(false)
          setPendingImportFileArmored(null)
          setKeyVaultRefreshNonce((n) => n + 1)
          if (added.length > 0) {
            addToast(
              'success',
              t('settings.encryption.decryptOnlyKeys.importSuccess', { count: added.length }),
            )
          } else {
            addToast('info', t('settings.encryption.decryptOnlyKeys.alreadyImported'))
          }
          return
        } catch (err) {
          const code = (err as { code?: string } | null)?.code
          if (code === 'unsupported-key-algorithm') {
            addToast('error', t('settings.encryption.unsupportedKeyAlgorithm'))
            setShowImportFileDialog(false)
            setPendingImportFileArmored(null)
            return
          }
          throw err
        }
      }

      if (!plugin?.importKeyFromFile) {
        throw new Error(t('settings.encryption.backupPluginUnavailable'))
      }
      try {
        const result = await plugin.importKeyFromFile(pendingImportFileArmored, passphrase)
        if ('needsPicker' in result) {
          setPendingKeyPicker({
            candidates: result.candidates,
            backupMessage: result.backupContext.message,
            passphrase: result.backupContext.passphrase,
            typedPassphrase: result.backupContext.typedPassphrase,
          })
          setShowImportFileDialog(false)
          return
        }
        setFingerprint(result.fingerprint)
        setShowImportFileDialog(false)
        setPendingImportFileArmored(null)
        setBackupProbeNonce((n) => n + 1)
        setKeyVaultRefreshNonce((n) => n + 1)
        addToast('success', t('settings.encryption.importFileSuccess'))
      } catch (err) {
        const code = (err as { code?: string } | null)?.code
        if (code === 'unsupported-key-algorithm') {
          addToast('error', t('settings.encryption.unsupportedKeyAlgorithm'))
          setShowImportFileDialog(false)
          setPendingImportFileArmored(null)
          return
        }
        throw err
      }
    },
    [pendingImportFileArmored, fingerprint, client, addToast, t],
  )

  return (
    <section className="w-full">
      <SettingsSection>
      <div className="space-y-6">
        {/* Toggle block */}
        <div className="space-y-3">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-2 min-w-0">
              <Lock className="size-4 text-fluux-muted flex-shrink-0" />
              <label className="min-w-0 text-sm font-medium text-fluux-text">
                {t('settings.encryption.openpgpLabel')}
              </label>
              <InfoTooltip
                label={t('settings.encryption.openpgpLabel')}
                content={t('settings.encryption.openpgpDescription')}
              />
            </div>
            <Toggle
              checked={openpgpEnabled}
              onChange={handleToggle}
              disabled={toggleDisabled}
              loading={isToggling}
              aria-label={t('settings.encryption.openpgpLabel')}
            />
          </div>
        </div>

        {/* PEP-unsupported banner — the server can't host the published key,
            so OpenPGP (XEP-0373) can never work on this account. Shown from
            the proactive probe, before the user even tries the toggle. */}
        {pepSupported === false && (
          <div className="flex gap-2 p-3 rounded-lg bg-fluux-yellow/10 border border-fluux-yellow/20 text-xs leading-snug">
            <AlertTriangle className="size-4 text-fluux-yellow flex-shrink-0 mt-0.5" />
            <p className="flex-1 text-fluux-text">
              {t('settings.encryption.pepUnsupportedBanner')}
            </p>
          </div>
        )}

        {/* Own-key conflict banner — shown above status when init detects a
            mismatch between the local key and what the server advertises */}
        {openpgpEnabled && (
          <OwnKeyConflictBanner
            onResolved={() => {
              const nextFp = (
                client.e2ee?.getPlugin('openpgp') as { getOwnFingerprint?: () => string | null } | null | undefined
              )?.getOwnFingerprint?.()
              syncKeyVaultAfterChange(nextFp ?? undefined)
            }}
          />
        )}
        {openpgpEnabled && <TrustStateCompromisedBanner />}

        {/* Web locked banner — shown when key exists but no session passphrase */}
        {webLocked && (
          <div className="flex items-center justify-between gap-3 p-3 fluux-card">
            <p className="text-xs text-fluux-text leading-snug flex-1">
              {t('settings.encryption.lockedBannerBody')}
            </p>
            <button
              type="button"
              onClick={() => openWebUnlockDialog()}
              className="flex-shrink-0 px-3 py-1.5 text-sm text-fluux-text-on-accent bg-fluux-brand hover:opacity-90 rounded-lg transition-colors"
            >
              {t('settings.encryption.unlockAction')}
            </button>
          </div>
        )}

        {platform().keyNeedsSessionPassphrase && accountJid && (
          <WebOpenPgpUnlockSettings
            accountJid={accountJid}
            enabled={openpgpEnabled}
            fingerprint={registrationError ? null : fingerprint}
            canEnroll={(expectedFingerprint) => {
              const currentJid = client.getJid()
              if (!isForegroundAccount() || !currentJid || getBareJid(currentJid) !== accountJid) return false
              const plugin = client.e2ee?.getPlugin('openpgp') as { getOwnFingerprint?: () => string | null } | undefined
              return plugin?.getOwnFingerprint?.() === expectedFingerprint
            }}
            onLockAndForget={() => {
              webPassphraseSession(accountJid).clear()
              void clearCachedPassphrase(accountJid).then((cleared) => {
                if (!cleared) addToast('error', t('settings.encryption.forgetUnlockFailed'))
              })
            }}
          />
        )}

        {openpgpEnabled && (
          <div className="space-y-3">
            <label className="type-section-title text-fluux-text">
              {t('settings.encryption.statusLabel')}
            </label>
            <div
              className={`p-3 space-y-2 ${
                pluginStatus === 'generation-failed' || pluginStatus === 'registration-failed'
                  ? 'rounded-lg border-2 border-fluux-red/40 bg-fluux-red/5'
                  : 'fluux-card'
              }`}
            >
              <div
                className={`text-xs ${
                  pluginStatus === 'generation-failed' || pluginStatus === 'registration-failed'
                    ? 'text-fluux-error'
                    : 'text-fluux-muted'
                }`}
              >
                {pluginStatus === 'waiting-online' &&
                  t('settings.encryption.statusWaitingOnline')}
                {pluginStatus === 'recovery-needed' && t('settings.encryption.statusRecoveryNeeded')}
                {pluginStatus === 'locked' &&
                  t('settings.encryption.statusLocked')}
                {pluginStatus === 'generating' &&
                  t('settings.encryption.statusGenerating')}
                {pluginStatus === 'ready' && t('settings.encryption.statusReady')}
                {pluginStatus === 'generation-failed' &&
                  t('settings.encryption.statusGenerationFailed')}
                {pluginStatus === 'registration-failed' &&
                  (registrationError?.code === 'pep-unsupported'
                    ? t('settings.encryption.statusPepUnsupported')
                    : t('settings.encryption.statusRegistrationFailed', {
                        code: registrationError?.code,
                      }))}
              </div>
            </div>
          </div>
        )}

        {/* Not-protected-at-rest warning — desktop with no OS keychain, so the
            key's passphrase sits in a cleartext file. Security state, not
            dismissible. */}
        {keychainBacked === false && (
          <div
            role="alert"
            className="flex gap-2 p-3 rounded-lg bg-fluux-red/10 text-xs text-fluux-error leading-snug"
          >
            <AlertTriangle className="size-4 flex-shrink-0 mt-0.5" />
            <p className="flex-1">{t('settings.encryption.notProtectedAtRest')}</p>
          </div>
        )}

        {platform().shell === 'desktop' && platform().os === 'macos' && pluginStatus === 'recovery-needed' && (
          <button type="button" className="px-3 py-2 text-sm rounded-lg bg-fluux-hover text-fluux-text hover:bg-fluux-active disabled:opacity-60"
            disabled={!online || !client.e2ee?.getPlugin('openpgp') || keychainRetryBusy}
            onClick={() => setRecoveryManager(client.e2ee ?? null)}>
            {t('settings.encryption.recoveryTitle')}
          </button>
        )}

        {/* FLM-304: last-resort retry of a refused keychain read, folded under
            the restore entry and offered only when no backup can recover it.
            While the identity choice is open, the retry sits inside it. */}
        {pluginStatus === 'recovery-needed' && !pendingIdentityChoice && (
          <KeychainRetryOffer plugin={client.e2ee?.getPlugin('openpgp')} onUnlocked={handleKeychainUnlocked}
            onBusyChange={setKeychainRetryBusy} />
        )}

        {/* Backup to server — only when a key actually exists to back up. */}
        {pluginStatus === 'ready' && (
          <div className="space-y-2">
            <div className="flex items-center gap-1.5">
              <label className="type-section-title text-fluux-text">
                {t('settings.encryption.backupLabel')}
              </label>
              <InfoTooltip
                label={t('settings.encryption.backupLabel')}
                content={t('settings.encryption.backupDescription')}
              />
            </div>
            {(() => {
              // Visible states:
              //   checking  → pre-probe transient
              //   inSync    → server has a backup AND it is the exact file this
              //               device confirmed for its current key (identity record).
              //   mismatch  → the backup is known to hold another key.
              //   changed / out of date / unconfirmed → a backup exists but this
              //               device cannot vouch for it; check it with its code.
              //   unknown   → the read failed; treated as "a backup might exist"
              //               since the dangerous assumption is absence.
              // These readings choose the status line; certainty also selects
              // replacement/rotation warnings and backup acknowledgement.
              // Backup remains available after probing, even when in sync:
              // the record confirms identity, not compatible encoding (#1021).
              // Retry is only for an unknown presence probe, not unconfirmed
              // identity. Restore keeps its separate presence gate below.
              const checking = backupState === 'checking'
              return (
                <>
                  <p className="text-xs leading-snug">
                    {checking && (
                      <span className="text-fluux-muted">
                        {t('settings.encryption.backupStatusChecking')}
                      </span>
                    )}
                    {!checking && inSync && (
                      <span className="text-fluux-green">
                        {t('settings.encryption.backupStatusInSync')}
                      </span>
                    )}
                    {!checking && !inSync && backupState === 'absent' && (
                      <span className="text-fluux-muted">
                        {t('settings.encryption.backupStatusNone')}
                      </span>
                    )}
                    {!checking && backupProbe === 'present' && !inSync && (
                      <span className={backupHoldsOtherKey || backupStatus !== 'unconfirmed' ? 'text-fluux-yellow' : 'text-fluux-muted'}>
                        {t(backupHoldsOtherKey ? 'settings.encryption.backupStatusMismatch'
                          : backupStatus === 'changed' ? 'settings.encryption.backupStatusChanged'
                          : backupStatus === 'out-of-date' ? 'settings.encryption.backupStatusOutOfDate'
                          : 'settings.encryption.backupStatusUnconfirmed')}
                      </span>
                    )}
                    {!checking && backupState === 'unknown' && backupProbe === 'unknown' && (
                      <span className="text-fluux-yellow">
                        {t('settings.encryption.backupStatusUnknown')}
                      </span>
                    )}
                  </p>
                  {!checking && (
                    <div className="flex flex-wrap gap-2">
                      {/* Only a failed presence probe can be retried here; confirming identity needs its code. */}
                      {backupProbe === 'unknown' && (
                        <button
                          type="button"
                          onClick={() => setBackupProbeNonce((n) => n + 1)}
                          className="flex items-center gap-1.5 px-3 py-1.5 text-sm bg-fluux-hover hover:bg-fluux-active text-fluux-text rounded transition-colors"
                        >
                          <RefreshCw className="size-3.5" />
                          {t('settings.encryption.backupStatusRetry')}
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={handleBackupRequest}
                        className={`flex items-center gap-1.5 px-3 py-1.5 text-sm rounded transition-colors ${
                          backupState === 'absent'
                            ? 'bg-fluux-brand hover:bg-fluux-brand-hover text-fluux-text-on-accent'
                            : 'bg-fluux-hover hover:bg-fluux-active text-fluux-text'
                        }`}
                      >
                        <CloudUpload className="size-3.5" />
                        {t('settings.encryption.backupAction')}
                      </button>
                      {(backupStatus === 'unconfirmed' || backupStatus === 'changed' || backupStatus === 'out-of-date') && (
                        <button
                          type="button"
                          onClick={() => setShowCheckCodeDialog(true)}
                          className="flex items-center gap-1.5 px-3 py-1.5 text-sm bg-fluux-hover hover:bg-fluux-active text-fluux-text rounded transition-colors"
                        >
                          <ShieldCheck className="size-3.5" />
                          {t('settings.encryption.backupCheckAction')}
                        </button>
                      )}
                      {(backupState === 'present' || backupState === 'unknown') && (
                        <button
                          type="button"
                          onClick={() => setShowRestoreDialog(true)}
                          className="flex items-center gap-1.5 px-3 py-1.5 text-sm bg-fluux-hover hover:bg-fluux-active text-fluux-text rounded transition-colors"
                        >
                          <CloudDownload className="size-3.5" />
                          {t('settings.encryption.restoreAction')}
                        </button>
                      )}
                    </div>
                  )}

                </>
              )
            })()}
          </div>
        )}

        {/* Import primary key from file: ONLY shown when no active primary key exists yet. */}
        {openpgpEnabled && !fingerprint && pluginStatus !== 'waiting-online' && pluginStatus !== 'generating' && (
          <div className="pt-1">
            <button
              type="button"
              onClick={() => { void handleImportFileRequest() }}
              className="flex items-center gap-1.5 px-3 py-1.5 text-sm bg-fluux-hover hover:bg-fluux-active text-fluux-text rounded transition-colors"
            >
              <FileUp className="size-3.5" />
              {t('settings.encryption.importFileAction')}
            </button>
          </div>
        )}

        {pluginStatus === 'ready' && fingerprint && (
          <OpenPgpPqcControls
            plugin={client.e2ee?.getPlugin('openpgp') as OpenPgpPqcPlugin | null | undefined}
            fingerprint={fingerprint}
            refreshNonce={keyVaultRefreshNonce + pluginRegisteredAt}
            onCopyFingerprint={() => { void handleCopyFingerprint() }}
            isFingerprintCopied={isCopied}
            onExportPrimary={() => setShowExportFileDialog(true)}
            onRotatePrimary={handleRotateRequest}
            isRotating={isRotating}
            supportsRotation={platform().supportsKeyRotation}
            onDeletePrimary={() => { void handleDeleteKeyRequest() }}
            isDeletingPrimary={isDeleting}
            onUpgraded={(newFingerprint) => {
              syncKeyVaultAfterChange(newFingerprint)
              setShowBackupDialog(true)
            }}
          />
        )}
      </div>
      </SettingsSection>

      {showDeleteConfirm && fingerprint && (
        <DeleteOpenpgpKeyDialog
          fingerprint={fingerprint}
          archivedKeys={deleteDialogArchivedKeys}
          backupExists={backupState === 'present' || backupState === 'unknown'}
          onConfirm={handleDeleteKey}
          onCancel={() => {
            if (!isDeleting) setShowDeleteConfirm(false)
          }}
        />
      )}

      {backupConfirmVariant && (
        <ConfirmDialog
          title={t(BACKUP_CONFIRM_KEYS[backupConfirmVariant].title)}
          message={t(BACKUP_CONFIRM_KEYS[backupConfirmVariant].message)}
          confirmLabel={t(BACKUP_CONFIRM_KEYS[backupConfirmVariant].action)}
          variant="danger"
          onConfirm={() => {
            setBackupConfirmVariant(null)
            setShowBackupDialog(true)
          }}
          onCancel={() => setBackupConfirmVariant(null)}
        />
      )}

      {showBackupDialog && (
        <BackupPassphraseDialog
          onConfirm={handleBackupConfirm}
          onCancel={() => setShowBackupDialog(false)}
        />
      )}

      {showRestoreDialog && (
        <RestorePassphraseDialog
          onConfirm={handleRestoreConfirm}
          onCancel={() => setShowRestoreDialog(false)}
        />
      )}

      {showCheckCodeDialog && (
        <RestorePassphraseDialog
          hideReplaceWarning
          title={t('settings.encryption.backupCheckDialogTitle')}
          body={t('settings.encryption.backupCheckDialogBody')}
          confirmLabel={t('settings.encryption.backupCheckConfirm')}
          onConfirm={handleCheckCodeConfirm}
          onCancel={() => setShowCheckCodeDialog(false)}
        />
      )}

      {showRotateConfirm && (
        <ConfirmDialog
          title={t('settings.encryption.rotateConfirmTitle')}
          message={
            // Must stay in step with the routing predicate in
            // handleRotateConfirm (the `unknown` branch there decides
            // whether we actually re-publish). Under `unknown` this
            // deliberately overstates — "will be re-encrypted" when we only
            // know a backup might exist — because that is the safe
            // direction: the alternative is a passphrase-invalidating
            // re-publish the copy never warned about.
            backupState === 'unknown' || inSync
              ? t('settings.encryption.rotateConfirmMessageWithBackup')
              : t('settings.encryption.rotateConfirmMessage')
          }
          confirmLabel={t('settings.encryption.rotateConfirmAction')}
          variant="warning"
          onConfirm={handleRotateConfirm}
          onCancel={() => setShowRotateConfirm(false)}
        />
      )}

      {showRotatePassphraseDialog && (
        <BackupPassphraseDialog
          onConfirm={handleRotatePassphraseConfirm}
          onCancel={() => {
            if (!isRotating) setShowRotatePassphraseDialog(false)
          }}
        />
      )}

      {recoveryManager && <BackupRecoveryDialog client={client} manager={recoveryManager}
        onClose={() => setRecoveryManager(null)} onRestored={restoredFingerprint => {
          syncKeyVaultAfterChange(restoredFingerprint)
          setRecoveryNeeded(false)
          setGenerationFailed(false)
          setRecoveryManager(null)
          useEncryptionSettingsStore.getState().notifyPluginRegistered()
          addToast('success', t('settings.encryption.restoreSuccess'))
        }} />}
      {pendingIdentityChoice && (
        <IdentityChoiceDialog
          reason={pendingIdentityChoice.reason}
          serverBackup={pendingIdentityChoice.serverBackup}
          publishedFingerprints={pendingIdentityChoice.publishedFingerprints}
          onRestoreFromServer={handleIdentityChoiceRestore}
          onImportFromFile={handleIdentityChoiceImportFile}
          onReplaceIdentity={handleIdentityChoiceReplace}
          needsNewPassphrase={Boolean(
            platform().keyNeedsSessionPassphrase &&
              isKeyLocked(client.e2ee?.getAccountJid()),
          )}
          onCancel={handleIdentityChoiceCancel}
          advanced={pendingIdentityChoice.reason === 'local-key-unrecoverable' ? ({ onBusyChange }) => (
            <KeychainRetryOffer
              plugin={client.e2ee?.getPlugin('openpgp')}
              hintAction={t('settings.encryption.identityChoice.importFromFileTitle')}
              onBusyChange={onBusyChange}
              onUnlocked={(unlockedFingerprint) => handleIdentityChoiceKeychainUnlocked(pendingIdentityChoice, unlockedFingerprint)}
            />
          ) : undefined}
        />
      )}

      {showExportFileDialog && (
        <BackupPassphraseDialog
          title={t('settings.encryption.exportFileDialogTitle')}
          body={t('settings.encryption.exportFileDialogBody')}
          confirmLabel={t('settings.encryption.exportFileAction')}
          onConfirm={handleExportFileConfirm}
          onCancel={() => setShowExportFileDialog(false)}
        />
      )}

      {showImportFileDialog && pendingImportFileArmored && (() => {
        const importAsDecryptOnly = Boolean(
          fingerprint &&
            (client.e2ee?.getPlugin('openpgp') as { importDecryptOnlyKey?: unknown } | null)
              ?.importDecryptOnlyKey,
        )
        return (
          <RestorePassphraseDialog
            hideReplaceWarning={importAsDecryptOnly}
            title={t('settings.encryption.importFileDialogTitle')}
            body={
              importAsDecryptOnly
                ? t('settings.encryption.decryptOnlyKeys.importDialogBody')
                : t('settings.encryption.importFileDialogBody')
            }
            confirmLabel={t('settings.encryption.importFileAction')}
            // Foreign keys (GnuPG / OpenKeychain) carry an arbitrary passphrase:
            // free-text entry with a reveal toggle, no autofill, trimming. A Fluux
            // backup file (Passphrase-Format: xep0373) gets the masked dashed input.
            mode="import"
            isBackupCode={parseArmorPassphraseFormat(pendingImportFileArmored) === 'xep0373'}
            onConfirm={handleImportFileConfirm}
            onCancel={() => {
              setShowImportFileDialog(false)
              setPendingImportFileArmored(null)
            }}
          />
        )
      })()}

      {pendingKeyPicker && (
        <KeyPickerDialog
          candidates={pendingKeyPicker.candidates}
          onConfirm={handleKeyPickerConfirm}
          onCancel={() => setPendingKeyPicker(null)}
        />
      )}
    </section>
  )
}
