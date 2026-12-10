// @scope.file app.components.unlock_encryption_dialog
// @hash sha256:b88eece2d40eb990
// @ref default app.openpgp.passkeys sha256:4c662008c8874073
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default openpgp.save_cached_lease sha256:aed3a8166e9048e4
// @ref default openpgp.unlock_lease sha256:b5f56ed110305946
// @ref default openpgp.web_passphrase_cache sha256:95500b0e4384707c
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.xmppclient sha256:8d39640eb7d3e6ab
// @ref default sdk.e2ee.manager sha256:15de94aa550e19ae
// Web OpenPGP passphrase and passkey unlock modal that probes local key and server backup presence to auto-select unlock, restore, or setup mode while handling key-picker disambiguation, no-recovery fallback, and session unlock policies. Defaults safely to restore whenever backup absence is not server-confirmed so uncertain probes never fork the user's OpenPGP identity.
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { KeyRound, Loader2 } from 'lucide-react'
import type { XMPPClient } from '@fluux/sdk/core'
import { getBareJid } from '@fluux/sdk'
import { KeyPickerDialog } from './KeyPickerDialog'
import { KeyPickerRequiredError, NoRecoveryAvailableError } from '@fluux/openpgp-plugin'
import type { KeyBundle, BackupProbeResult, BackupContext, KeyInstallOptions } from '@fluux/openpgp-plugin'
import { platform } from '@/platform'
import { ModalOverlay } from './ModalOverlay'
import { WebUnlockPolicyFields } from './WebUnlockPolicyFields'
import { getWebPasskey, isWebPasskeyRevisionCurrent, supportsWebPasskey, unlockWebPasskeyWithRevision, WebPasskeyError } from '@/e2ee/webPasskey'
import {
  clearCachedPassphrase,
  saveCachedUnlock,
  WEB_UNLOCK_DURATION_MS,
  webPassphraseSession,
  type WebUnlockPolicy,
} from '@fluux/openpgp-plugin'

interface UnlockEncryptionDialogProps {
  client: XMPPClient
  onClose: (unlocked: boolean) => void
}

/**
 * Passphrase dialog for the web OpenPGP plugin.
 *
 * Auto-detects the right mode:
 * - "unlock"  — local key exists, prompt for passphrase to decrypt it
 * - "restore" — no local key but a server backup exists, offer recovery
 * - "setup"   — no local key and no backup, first-time key generation
 *
 * The plugin's `unlock(passphrase)` handles all three flows and returns
 * `{ recovered: boolean }`. It may throw `KeyPickerRequiredError` (multiple
 * backup keys found) or `NoRecoveryAvailableError` (nothing to recover from).
 *
 * Cancelling leaves the private key locked and does not change the send policy.
 */
export function UnlockEncryptionDialog({ client, onClose: closeDialog }: UnlockEncryptionDialogProps) {
  const { t } = useTranslation()
  const inputRef = useRef<HTMLInputElement | null>(null)
  const mounted = useRef(false)
  useLayoutEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])
  const onClose = useCallback((unlocked: boolean) => {
    if (mounted.current) closeDialog(unlocked)
  }, [closeDialog])

  const [passphrase, setPassphrase] = useState('')
  const [confirmPassphrase, setConfirmPassphrase] = useState('')
  const [unlockPolicy, setUnlockPolicy] = useState<WebUnlockPolicy>('day')
  const fullJid = client.getJid?.()
  const accountJid = fullJid ? getBareJid(fullJid) : null
  type DialogMode = 'unlock' | 'restore' | 'setup'
  const [mode, setMode] = useState<DialogMode | null>(null)
  const canRemember = platform().keyNeedsSessionPassphrase && !!accountJid && (mode === 'unlock' || mode === 'setup' || mode === 'restore')
  const [recovered, setRecovered] = useState(false)
  const [noRecovery, setNoRecovery] = useState<{ hadLocalKey: boolean } | null>(null)
  const [picker, setPicker] = useState<{
    candidates: KeyBundle[]
    backupContext: BackupContext
  } | null>(null)
  const [isWorking, setIsWorking] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [passkeyFingerprint, setPasskeyFingerprint] = useState<string | null>(null)
  const passkeyOperation = useRef<AbortController | null>(null)

  useEffect(() => {
    setPasskeyFingerprint(null)
    if (mode !== 'unlock' || !accountJid || !platform().keyNeedsSessionPassphrase || !supportsWebPasskey()) return
    const controller = new AbortController()
    const plugin = client.e2ee?.getPlugin('openpgp') as {
      getLocalFingerprint?: () => Promise<string | null>
    } | null | undefined
    void (async () => {
      if (!plugin?.getLocalFingerprint || !await getWebPasskey(accountJid, controller.signal)) return
      const fingerprint = await plugin?.getLocalFingerprint?.()
      if (fingerprint && await getWebPasskey(accountJid, controller.signal, fingerprint) && !controller.signal.aborted) {
        setPasskeyFingerprint(fingerprint)
      }
    })().catch(() => {})
    return () => {
      controller.abort()
      passkeyOperation.current?.abort()
    }
  }, [client, accountJid, mode])

  const handlePasskeyUnlock = useCallback(async () => {
    if (!accountJid || !passkeyFingerprint || isWorking || passkeyOperation.current) return
    const manager = client.e2ee
    const plugin = manager?.getPlugin('openpgp') as {
      unlockWithPasskey?: (passphrase: string, guard: {
        fingerprint: string
        signal: AbortSignal
        isCurrent: () => Promise<boolean>
      }) => Promise<void>
    } | null | undefined
    if (!plugin?.unlockWithPasskey) return
    const current = new AbortController()
    passkeyOperation.current = current
    setIsWorking(true)
    setError(null)
    const stillCurrent = () => {
      const jid = client.getJid?.()
      return !current.signal.aborted && client.e2ee === manager && !!jid && getBareJid(jid) === accountJid
    }
    try {
      const { passphrase, revision } = await unlockWebPasskeyWithRevision({ accountJid, fingerprint: passkeyFingerprint, signal: current.signal })
      if (!stillCurrent()) return
      await plugin.unlockWithPasskey(passphrase, {
        fingerprint: passkeyFingerprint,
        signal: current.signal,
        isCurrent: async () => stillCurrent() && await isWebPasskeyRevisionCurrent(accountJid, revision, current.signal),
      })
      if (stillCurrent()) onClose(true)
    } catch (failure) {
      if (stillCurrent()) setError(t(failure instanceof WebPasskeyError && failure.code === 'unsupported'
        ? 'settings.encryption.passkey.unsupported'
        : 'settings.encryption.passkey.failed'))
    } finally {
      passkeyOperation.current = null
      if (!current.signal.aborted) setIsWorking(false)
    }
  }, [accountJid, client, isWorking, onClose, passkeyFingerprint, t])

  useEffect(() => {
    const plugin = client.e2ee?.getPlugin('openpgp') as
      | {
          hasNoLocalKey?: () => Promise<boolean>
          probeSecretKeyBackup?: () => Promise<BackupProbeResult>
        }
      | null
      | undefined
    if (!plugin?.hasNoLocalKey) {
      setMode('unlock')
      return
    }
    let cancelled = false
    void (async () => {
      try {
        const noLocal = await plugin.hasNoLocalKey!()
        if (!noLocal) {
          if (!cancelled) setMode('unlock')
          return
        }
        // Only a server-confirmed `absent` justifies offering to create a new
        // key. `unknown` means we could not rule out a backup, and guessing
        // wrong toward setup risks forking the identity; guessing wrong toward
        // restore only produces an error this dialog already handles.
        // A plugin exposing `hasNoLocalKey` but not `probeSecretKeyBackup`
        // hasn't told us anything about the server — that is not a
        // confirmed absence, so fall back to `unknown` (routes to
        // `restore`), not `absent` (routes to `setup`).
        const probe = plugin.probeSecretKeyBackup
          ? await plugin.probeSecretKeyBackup()
          : 'unknown'
        if (!cancelled) setMode(probe === 'absent' ? 'setup' : 'restore')
      } catch {
        if (!cancelled) setMode('unlock')
      }
    })()
    return () => {
      cancelled = true
    }
  }, [client])

  useEffect(() => {
    inputRef.current?.focus()
  }, [mode])

  const persistUnlockPolicy = useCallback(
    async (
      manager: XMPPClient['e2ee'],
      expiresAt: number | null,
    ): Promise<boolean> => {
      const stillCurrent = () => {
        const currentJid = client.getJid?.()
        return client.e2ee === manager && (!accountJid || (!!currentJid && getBareJid(currentJid) === accountJid))
      }
      if (!stillCurrent()) return false
      if (!canRemember || !accountJid) return true
      const session = webPassphraseSession(accountJid)
      let lease = session.get()
      if (!lease) return false
      if (lease.expiresAt !== expiresAt) {
        lease = session.set(lease.passphrase, expiresAt)
        if (!lease) return false
      }
      const stillUnlocked = () => stillCurrent() && session.get() === lease
      const stored = unlockPolicy === 'session'
        ? await clearCachedPassphrase(accountJid)
        : await saveCachedUnlock(accountJid, { passphrase: lease.passphrase, expiresAt }, stillUnlocked)
      if (!stillUnlocked()) return false
      if (!stored) {
        session.clear()
        throw new Error(t('settings.encryption.unlockStorageFailed'))
      }
      session.updatePolicy(lease, expiresAt, unlockPolicy !== 'session')
      return true
    },
    [accountJid, canRemember, client, t, unlockPolicy],
  )

  const handleConfirm = useCallback(async () => {
    if (isWorking || passkeyOperation.current || !passphrase.trim()) return
    const submittedPassphrase = mode === 'restore' ? passphrase.trim() : passphrase
    if (mode !== 'restore' && submittedPassphrase.length < 8) {
      setError(t('settings.encryption.unlockPassphraseTooShort'))
      return
    }
    if (mode === 'setup' && submittedPassphrase !== confirmPassphrase) {
      setError(t('settings.encryption.unlockPassphraseMismatch'))
      return
    }

    setIsWorking(true)
    setError(null)
    let closing = false
    try {
      const manager = client.e2ee
      const plugin = manager?.getPlugin('openpgp') as
        | { unlock?: (pp: string, expiresAt?: number | null) => Promise<{ recovered: boolean }> }
        | null
        | undefined
      if (!plugin?.unlock) {
        throw new Error(t('settings.encryption.backupPluginUnavailable'))
      }
      const expiresAt = canRemember && unlockPolicy === 'trusted' ? null : Date.now() + WEB_UNLOCK_DURATION_MS
      const result = await plugin.unlock(submittedPassphrase, expiresAt)
      if (!(await persistUnlockPolicy(manager, expiresAt))) return
      if (result?.recovered) {
        closing = true
        setRecovered(true)
        setTimeout(() => onClose(true), 1500)
        return
      }
      closing = true
      onClose(true)
    } catch (err) {
      if (err instanceof KeyPickerRequiredError) {
        setPicker({ candidates: err.candidates, backupContext: err.backupContext })
        return
      }
      if (err instanceof NoRecoveryAvailableError) {
        setNoRecovery({ hadLocalKey: err.hadLocalKey })
        return
      }
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      if (!closing) setIsWorking(false)
    }
  }, [isWorking, passphrase, confirmPassphrase, mode, client, onClose, t, unlockPolicy, canRemember, persistUnlockPolicy])

  const handleImportKeyFile = useCallback(async () => {
    const plugin = client.e2ee?.getPlugin('openpgp') as
      | {
          pickKeyFile?: () => Promise<string | null>
          importKeyFromFile?: (armored: string, pp: string) => Promise<
            | { fingerprint: string }
            | { needsPicker: true; candidates: KeyBundle[]; backupContext: BackupContext }
          >
        }
      | null
      | undefined
    if (!plugin?.pickKeyFile || !plugin.importKeyFromFile) return
    const content = await plugin.pickKeyFile()
    if (!content) return
    try {
      const result = await plugin.importKeyFromFile(content, passphrase)
      if ('needsPicker' in result) {
        setPicker({ candidates: result.candidates, backupContext: result.backupContext })
        setNoRecovery(null)
        return
      }
      onClose(true)
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    }
  }, [client, passphrase, onClose])

  const title =
    mode === 'setup'
      ? t('settings.encryption.unlockDialogSetupTitle')
      : mode === 'restore'
        ? t('settings.encryption.unlockDialogRestoreTitle')
        : t('settings.encryption.unlockDialogTitle')

  const body =
    mode === 'setup'
      ? t('settings.encryption.unlockDialogSetupBody')
      : mode === 'restore'
        ? t('settings.encryption.unlockDialogRestoreBody')
        : t('settings.encryption.unlockDialogBody')

  const confirmLabel =
    mode === 'setup'
      ? t('settings.encryption.unlockSetupAction')
      : mode === 'restore'
        ? t('settings.encryption.restoreAction')
        : t('settings.encryption.unlockAction')

  const loading = mode === null

  return (
    <ModalOverlay
      onClose={() => onClose(false)}
      width="max-w-md"
      panelClassName="max-h-[calc(100vh-2rem)] flex flex-col overflow-hidden"
      dismissable={!isWorking}
      focusRef={inputRef}
      panelProps={{
        role: 'dialog',
        'aria-modal': true,
        'aria-labelledby': 'unlock-encryption-dialog-title',
        'aria-describedby': 'unlock-encryption-dialog-body',
        'aria-busy': loading || isWorking || undefined,
      }}
    >
        <form
          onSubmit={(e) => { e.preventDefault(); void handleConfirm() }}
          className="contents"
        >
        {/* Hidden username distinguishes this entry from the XMPP login in password managers. */}
        <input type="text" name="username" autoComplete="section-openpgp username" value={accountJid ? `OpenPGP: ${accountJid}` : 'OpenPGP'} readOnly aria-hidden="true" className="hidden" />
        <div className="px-5 pt-5 pb-3">
          <h3 id="unlock-encryption-dialog-title" className="text-lg font-semibold text-fluux-text mb-1">
            {loading ? ' ' : title}
          </h3>
          <p id="unlock-encryption-dialog-body" className="text-sm text-fluux-muted">{loading ? ' ' : body}</p>
        </div>

        <div className="flex-1 overflow-y-auto min-h-0 px-5">
          {passkeyFingerprint && (
            <button
              type="button"
              onClick={() => { void handlePasskeyUnlock() }}
              disabled={isWorking}
              className="focus-ring mb-3 flex min-h-10 w-full items-center justify-center gap-2 rounded-lg border border-fluux-border bg-fluux-bg px-3 py-2 text-sm text-fluux-text hover:bg-fluux-hover disabled:opacity-50"
            >
              {passkeyOperation.current
                ? <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                : <KeyRound className="size-4" aria-hidden="true" />}
              {t('settings.encryption.passkey.unlock')}
            </button>
          )}
          <label htmlFor="openpgp-unlock-passphrase" className="block text-sm text-fluux-text mb-1">
            {t('settings.encryption.restorePassphraseLabel')}
          </label>
          <input
            ref={inputRef}
            id="openpgp-unlock-passphrase"
            type="password"
            name="passphrase"
            autoComplete={mode === 'setup' ? 'section-openpgp new-password' : 'section-openpgp current-password'}
            value={passphrase}
            disabled={isWorking || loading}
            onChange={(e) => {
              setPassphrase(e.target.value)
              if (error) setError(null)
            }}
            placeholder={t('settings.encryption.restorePassphrasePlaceholder')}
            className="w-full px-3 py-2 mb-3 rounded-lg bg-fluux-bg border border-fluux-hover text-fluux-text disabled:opacity-50"
          />

          {mode === 'setup' && (
            <>
              <label htmlFor="unlock-passphrase-confirm" className="block text-sm text-fluux-text mb-1">
                {t('settings.encryption.confirmPassphraseLabel')}
              </label>
              <input
                id="unlock-passphrase-confirm"
                type="password"
                name="confirm-passphrase"
                autoComplete="section-openpgp new-password"
                value={confirmPassphrase}
                disabled={isWorking}
                onChange={(e) => {
                  setConfirmPassphrase(e.target.value)
                  if (error) setError(null)
                }}
                placeholder={t('settings.encryption.restorePassphrasePlaceholder')}
                className="w-full px-3 py-2 mb-3 rounded-lg bg-fluux-bg border border-fluux-hover text-fluux-text disabled:opacity-50"
              />
            </>
          )}

          {canRemember && (
            <div className="mb-3">
              <WebUnlockPolicyFields value={unlockPolicy} onChange={setUnlockPolicy} disabled={isWorking} />
            </div>
          )}

          {recovered && (
            <p className="text-xs text-fluux-green mb-3">
              {t('settings.encryption.unlockRecoveredNote')}
            </p>
          )}
          {noRecovery && (
            <div className="mb-3 space-y-2">
              <p className="text-xs text-fluux-text">
                {noRecovery.hadLocalKey
                  ? t('settings.encryption.unlockNoRecoveryBody')
                  : t('settings.encryption.unlockNoKeyNoBackupBody')}
              </p>
              <button
                type="button"
                onClick={() => { void handleImportKeyFile() }}
                className="px-3 py-1.5 text-sm bg-fluux-hover hover:bg-fluux-active text-fluux-text rounded transition-colors"
              >
                {t('settings.encryption.importFileAction')}
              </button>
            </div>
          )}

          {error && (
            <p role="alert" className="text-xs text-fluux-error mb-3 break-words">{error}</p>
          )}
        </div>

        <div className="px-5 pb-5 pt-3 flex gap-2 justify-end">
          <button
            type="button"
            onClick={() => onClose(false)}
            disabled={isWorking}
            className="px-4 py-2 text-sm text-fluux-text bg-fluux-hover hover:bg-fluux-active rounded-lg transition-colors disabled:opacity-50"
          >
            {t('common.cancel')}
          </button>
          <button
            type="submit"
            disabled={!passphrase.trim() || isWorking || loading}
            className="flex items-center gap-1.5 px-4 py-2 text-sm text-fluux-text-on-accent bg-fluux-brand hover:opacity-90 rounded-lg transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {isWorking && <Loader2 className="size-3.5 animate-spin" />}
            {loading ? '    ' : confirmLabel}
          </button>
        </div>
        </form>

      {picker && (
        <KeyPickerDialog
          candidates={picker.candidates}
          onConfirm={async (selectedFingerprint) => {
            const manager = client.e2ee
            const plugin = manager?.getPlugin('openpgp') as
              | { installSelectedKey?: (msg: string, pp: string, fp: string, options?: KeyInstallOptions) => Promise<{ fingerprint: string }> }
              | null
              | undefined
            if (!plugin?.installSelectedKey) return
            const expiresAt = canRemember && unlockPolicy === 'trusted' ? null : Date.now() + WEB_UNLOCK_DURATION_MS
            await plugin.installSelectedKey(
              picker.backupContext.message,
              picker.backupContext.passphrase,
              selectedFingerprint,
              { typedPassphrase: picker.backupContext.typedPassphrase },
            )
            if (!(await persistUnlockPolicy(manager, expiresAt))) return
            setPicker(null)
            onClose(true)
          }}
          onCancel={() => setPicker(null)}
        />
      )}
    </ModalOverlay>
  )
}
