// @scope.file app.openpgp.unlock_settings
// @hash sha256:3ca58e52502cb95d
// @implements spec.openpgp_unlock sha256:184d69f9b5ca3872
// @ref openpgp.unlock_lease sha256:b5f56ed110305946 : Read and update only the selected account's live lease.
// @ref openpgp.save_cached_lease sha256:aed3a8166e9048e4 : Bind the saved choice to the account and current lease.
// @ref app.openpgp.passkeys sha256:4c662008c8874073 : Manage browser passkey enrollment for this account.
// @ref default app.utils.date_format sha256:1542069d6453934c
// @ref default openpgp.web_passphrase_cache sha256:95500b0e4384707c
// Change a live account's browser authorization without locking the key.
import { useEffect, useId, useLayoutEffect, useRef, useState, useSyncExternalStore } from 'react'
import { useTranslation } from 'react-i18next'
import { Fingerprint, KeyRound, Loader2, Trash2 } from 'lucide-react'
import { clearCachedPassphrase, saveCachedUnlock, WEB_UNLOCK_DURATION_MS, webPassphraseSession, type WebUnlockPolicy } from '@fluux/openpgp-plugin'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { ModalOverlay } from '@/components/ModalOverlay'
import { InfoTooltip } from '@/components/ui/InfoTooltip'
import { WebUnlockPolicyFields } from '@/components/WebUnlockPolicyFields'
import { useSettingsStore } from '@/stores/settingsStore'
import { getEffectiveTimeFormat } from '@/utils/dateFormat'
import {
  enrollWebPasskey,
  getWebPasskey,
  removeWebPasskey,
  supportsWebPasskey,
  WebPasskeyError,
} from '@/e2ee/webPasskey'

interface WebOpenPgpUnlockSettingsProps {
  accountJid: string
  enabled: boolean
  fingerprint: string | null
  canEnroll: (fingerprint: string) => boolean
  onLockAndForget: () => void
}

export function WebOpenPgpUnlockSettings(props: WebOpenPgpUnlockSettingsProps) {
  return <WebOpenPgpUnlockAccountSettings key={props.accountJid} {...props} />
}

function WebOpenPgpUnlockAccountSettings({
  accountJid,
  enabled,
  fingerprint,
  canEnroll,
  onLockAndForget,
}: WebOpenPgpUnlockSettingsProps) {
  const { t, i18n } = useTranslation()
  const timeFormat = useSettingsStore((s) => s.timeFormat)
  const session = webPassphraseSession(accountJid)
  const expiresAt = useSyncExternalStore(
    session.subscribe,
    () => session.get()?.expiresAt,
    () => undefined,
  )
  const supported = supportsWebPasskey()
  const [enrolled, setEnrolled] = useState<boolean | null>(null)
  const [refresh, setRefresh] = useState(0)
  const [dialog, setDialog] = useState<'policy' | 'enroll' | 'remove' | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [passphrase, setPassphrase] = useState('')
  const operation = useRef<{ controller: AbortController; action: 'enroll' | 'remove' } | null>(null)
  const titleId = useId()
  const descriptionId = useId()
  const inputId = useId()
  const currentPolicy = useSyncExternalStore(
    session.subscribe,
    (): WebUnlockPolicy | undefined => {
      const lease = session.get()
      return lease ? lease.expiresAt === null ? 'trusted' : lease.remembered ? 'day' : 'session' : undefined
    },
    () => undefined,
  )
  const [policy, setPolicy] = useState<WebUnlockPolicy>('day')
  const needsPassphrase = policy === 'trusted' || (policy === 'day' && currentPolicy === 'session')

  useEffect(() => {
    let read: AbortController | null = null
    const load = () => {
      read?.abort()
      const current = new AbortController()
      read = current
      void getWebPasskey(accountJid, current.signal).then((registered) => {
        if (!current.signal.aborted) setEnrolled(registered)
      }).catch(() => {
        if (!current.signal.aborted && supported) setError(t('settings.encryption.passkey.storageFailed'))
      })
    }
    load()
    window.addEventListener('focus', load)
    return () => {
      read?.abort()
      window.removeEventListener('focus', load)
    }
  }, [accountJid, refresh, supported, t])

  useLayoutEffect(() => () => operation.current?.controller.abort(), [])

  useLayoutEffect(() => () => {
    const pending = operation.current
    if (pending?.action === 'enroll') pending.controller.abort()
  }, [enabled, fingerprint])

  useEffect(() => {
    if (dialog !== 'enroll' && dialog !== 'policy') return
    if (enabled && expiresAt !== undefined && fingerprint) return
    operation.current?.controller.abort()
    setDialog(null)
    setPassphrase('')
    setBusy(false)
  }, [dialog, enabled, expiresAt, fingerprint])

  const dismiss = () => {
    setDialog(null)
    setPassphrase('')
    setError('')
  }

  const changePolicy = async () => {
    const lease = session.get()
    if (busy || !lease || !fingerprint || !canEnroll(fingerprint) || policy === currentPolicy) return
    if (needsPassphrase && passphrase !== lease.passphrase) {
      setError(t('settings.encryption.unlockPolicyWrongPassphrase'))
      return
    }
    setBusy(true)
    setError('')
    setPassphrase('')
    const isCurrent = () => session.get() === lease
    const deadline = policy === 'trusted' ? null : lease.expiresAt ?? Date.now() + WEB_UNLOCK_DURATION_MS
    try {
      const saved = policy === 'session'
        ? await clearCachedPassphrase(accountJid)
        : await saveCachedUnlock(accountJid, { passphrase: lease.passphrase, expiresAt: deadline }, isCurrent)
      if (!isCurrent()) return
      if (saved && session.updatePolicy(lease, deadline, policy !== 'session')) dismiss()
      else setError(t('settings.encryption.unlockStorageFailed'))
    } finally {
      setBusy(false)
    }
  }

  const runPasskeyAction = async (action: 'enroll' | 'remove') => {
    if (operation.current && !operation.current.controller.signal.aborted) return
    const lease = session.get()
    if (action === 'enroll') {
      if (!enabled || !lease || !fingerprint || !canEnroll(fingerprint)) return
      if (passphrase !== lease.passphrase) {
        setError(t('settings.encryption.passkey.wrongPassphrase'))
        return
      }
    }
    const current = new AbortController()
    operation.current = { controller: current, action }
    setBusy(true)
    setError('')
    try {
      if (action === 'enroll' && fingerprint && lease) {
        setPassphrase('')
        const abortIfChanged = session.subscribe(() => {
          if (session.get() !== lease) current.abort()
        })
        try {
          await enrollWebPasskey({ accountJid, fingerprint, passphrase: lease.passphrase, signal: current.signal })
        } finally {
          abortIfChanged()
        }
      } else {
        await removeWebPasskey(accountJid)
      }
      if (current.signal.aborted) return
      setEnrolled(action === 'enroll')
      dismiss()
    } catch (failure) {
      if (current.signal.aborted) return
      const message = failure instanceof WebPasskeyError && failure.code === 'unsupported'
        ? 'unsupported'
        : 'failed'
      setError(t(`settings.encryption.passkey.${message}`))
    } finally {
      if (operation.current?.controller === current) {
        operation.current = null
        if (!current.signal.aborted || action === 'enroll') {
          setRefresh((value) => value + 1)
          setBusy(false)
        }
      }
    }
  }

  if (!enabled && !enrolled) return null

  return (
    <section className="space-y-3" aria-labelledby={titleId}>
      <h3 id={titleId} className="type-section-title text-fluux-text">
        {t('settings.encryption.lockAndUnlock')}
      </h3>
      <div className="fluux-card px-3">
        {enabled && <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 py-3">
          <div className="min-w-0 flex-1 basis-36">
            <p className="text-sm font-medium text-fluux-text">{t('settings.encryption.autoLockLabel')}</p>
            <div className="mt-1 flex items-center gap-1.5 text-sm text-fluux-muted">
              <span>
                {currentPolicy ? t(`settings.encryption.unlockPolicyOptions.${currentPolicy}`) : t('settings.encryption.statusLocked')}
              </span>
              {currentPolicy === 'trusted' && (
                <InfoTooltip
                  label={t('settings.encryption.unlockPolicyOptions.trusted')}
                  content={t('settings.encryption.trustedBrowserHint')}
                />
              )}
            </div>
            {typeof expiresAt === 'number' && <p className="mt-1 text-xs text-fluux-muted">
              {t('settings.encryption.autoLockAt', {
                time: new Intl.DateTimeFormat(i18n.language, {
                  dateStyle: 'short',
                  timeStyle: 'short',
                  hour12: getEffectiveTimeFormat(timeFormat) === '12h',
                }).format(expiresAt),
              })}
            </p>}
          </div>
          {currentPolicy && fingerprint && <button type="button"
            className="focus-ring rounded-lg bg-fluux-hover px-3 py-2 text-sm text-fluux-text hover:bg-fluux-active"
            onClick={() => { setError(''); setPolicy(currentPolicy); setDialog('policy') }}>
            {t('settings.encryption.changeAutoLock')}
          </button>}
        </div>}
        <div className={`flex flex-wrap items-center justify-between gap-x-4 gap-y-2 py-3 ${enabled ? 'border-t border-fluux-border' : ''}`}>
          <div className="min-w-0 flex-1 basis-36">
            <div className="flex items-center gap-2 text-sm font-medium text-fluux-text">
              <KeyRound className="size-4 shrink-0 text-fluux-muted" aria-hidden="true" />
              <span>{t('settings.encryption.passkey.title')}</span>
              {supported && (
                <InfoTooltip
                  label={t('settings.encryption.passkey.title')}
                  content={t('settings.encryption.passkey.description')}
                />
              )}
            </div>
            {!supported && (
              <p className="mt-1 text-xs text-fluux-muted">
                {t('settings.encryption.passkey.unsupported')}
              </p>
            )}
            {supported && enrolled === false && (expiresAt === undefined || !fingerprint) && (
              <p className="mt-1 text-xs text-fluux-muted">{t('settings.encryption.passkey.unlockFirst')}</p>
            )}
          </div>
          {supported && enrolled === false && (
            <button type="button" className="focus-ring rounded-lg bg-fluux-hover px-3 py-2 text-sm text-fluux-text hover:bg-fluux-active disabled:opacity-50"
              disabled={expiresAt === undefined || !fingerprint}
              onClick={() => { setError(''); setDialog('enroll') }}>
              {t('settings.encryption.passkey.add')}
            </button>
          )}
        </div>
      </div>
      {enrolled && (
        <div className="fluux-card flex flex-wrap items-center justify-between gap-2 p-3">
          <div className="flex items-center gap-2 text-sm text-fluux-text">
            <Fingerprint className="size-4 shrink-0 text-fluux-muted" aria-hidden="true" />
            {t('settings.encryption.passkey.active')}
          </div>
          <button type="button" className="focus-ring inline-flex items-center gap-1.5 rounded-lg px-2 py-1.5 text-sm text-fluux-error hover:bg-fluux-hover"
            onClick={() => { setError(''); setDialog('remove') }}>
            <Trash2 className="size-4 shrink-0" aria-hidden="true" />
            {t('settings.encryption.passkey.remove')}
          </button>
        </div>
      )}
      {!dialog && error && <p role="alert" className="text-xs text-fluux-error">{error}</p>}
      {enabled && expiresAt !== undefined && (
        <button type="button" className="focus-ring rounded-lg bg-fluux-hover px-3 py-2 text-sm text-fluux-text hover:bg-fluux-active"
          onClick={onLockAndForget}>
          {t('settings.encryption.lockAndForgetUnlock')}
        </button>
      )}
      {dialog === 'policy' && (
        <ModalOverlay onClose={dismiss} dismissable={!busy} panelClassName="p-4"
          panelProps={{ role: 'dialog', 'aria-modal': true, 'aria-labelledby': `${titleId}-policy`, 'aria-busy': busy }}>
          {({ close }) => (
            <form onSubmit={(event) => { event.preventDefault(); void changePolicy() }} className="space-y-3">
              <h3 id={`${titleId}-policy`} className="text-lg font-semibold text-fluux-text">{t('settings.encryption.changeAutoLock')}</h3>
              <WebUnlockPolicyFields value={policy} onChange={(nextPolicy) => { setPolicy(nextPolicy); setPassphrase(''); setError('') }} disabled={busy} />
              {needsPassphrase && policy !== currentPolicy && (
                <div className="space-y-1">
                  <label htmlFor={inputId} className="block text-sm text-fluux-text">{t('settings.encryption.restorePassphraseLabel')}</label>
                  <input id={inputId} type="password" autoComplete="section-openpgp current-password" value={passphrase} disabled={busy}
                    onChange={(event) => { setPassphrase(event.target.value); setError('') }}
                    className="focus-ring w-full rounded-lg border border-fluux-border bg-fluux-bg px-3 py-2 text-fluux-text" />
                </div>
              )}
              {error && <p role="alert" className="text-xs text-fluux-error">{error}</p>}
              <div className="flex flex-wrap justify-end gap-2">
                <button type="button" onClick={close} disabled={busy}
                  className="focus-ring rounded-lg bg-fluux-hover px-4 py-2 text-sm text-fluux-text hover:bg-fluux-active disabled:opacity-50">
                  {t('common.cancel')}
                </button>
                <button type="submit" disabled={busy || policy === currentPolicy || (needsPassphrase && !passphrase)}
                  className="focus-ring flex items-center gap-2 rounded-lg bg-fluux-brand px-4 py-2 text-sm text-fluux-text-on-accent hover:opacity-90 disabled:opacity-50">
                  {busy && <Loader2 className="size-4 animate-spin" aria-hidden="true" />}
                  {t('common.save')}
                </button>
              </div>
            </form>
          )}
        </ModalOverlay>
      )}
      {dialog === 'enroll' && (
        <ModalOverlay onClose={dismiss} dismissable={!busy} panelClassName="p-4"
          panelProps={{ role: 'dialog', 'aria-modal': true, 'aria-labelledby': `${titleId}-enroll`, 'aria-describedby': descriptionId, 'aria-busy': busy }}>
          {({ close }) => (
            <form onSubmit={(event) => { event.preventDefault(); void runPasskeyAction('enroll') }} className="space-y-3">
              <h3 id={`${titleId}-enroll`} className="text-lg font-semibold text-fluux-text">{t('settings.encryption.passkey.add')}</h3>
              <p id={descriptionId} className="text-sm text-fluux-muted">{t('settings.encryption.passkey.enrollBody')}</p>
              <label htmlFor={inputId} className="block text-sm text-fluux-text">{t('settings.encryption.restorePassphraseLabel')}</label>
              <input id={inputId} type="password" autoComplete="current-password" value={passphrase} disabled={busy}
                onChange={(event) => { setPassphrase(event.target.value); setError('') }}
                className="focus-ring w-full rounded-lg border border-fluux-border bg-fluux-bg px-3 py-2 text-fluux-text" />
              {error && <p role="alert" className="text-xs text-fluux-error">{error}</p>}
              <div className="flex flex-wrap justify-end gap-2">
                <button type="button" onClick={close} disabled={busy}
                  className="focus-ring rounded-lg bg-fluux-hover px-4 py-2 text-sm text-fluux-text hover:bg-fluux-active disabled:opacity-50">
                  {t('common.cancel')}
                </button>
                <button type="submit" disabled={busy || !passphrase}
                  className="focus-ring flex items-center gap-2 rounded-lg bg-fluux-brand px-4 py-2 text-sm text-fluux-text-on-accent hover:opacity-90 disabled:opacity-50">
                  {busy && <Loader2 className="size-4 animate-spin" aria-hidden="true" />}
                  {t('settings.encryption.passkey.add')}
                </button>
              </div>
            </form>
          )}
        </ModalOverlay>
      )}
      {dialog === 'remove' && (
        <ConfirmDialog
          panelProps={{ role: 'alertdialog', 'aria-modal': true, 'aria-label': t('settings.encryption.passkey.removeTitle'), 'aria-describedby': descriptionId }}
          descriptionId={descriptionId}
          title={t('settings.encryption.passkey.removeTitle')}
          message={error || t('settings.encryption.passkey.removeBody')}
          confirmLabel={t('settings.encryption.passkey.remove')}
          busy={busy}
          onCancel={dismiss}
          onConfirm={() => { void runPasskeyAction('remove') }}
        />
      )}
    </section>
  )
}
