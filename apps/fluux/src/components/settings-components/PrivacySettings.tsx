// @scope.file app.components.settings_components.privacy_settings
// @hash sha256:10149bcbf9b03438
// @ref default app.accounts.account_directory_storage sha256:5bf784a566313be8
// @ref default app.accounts.chat_state_preference sha256:d586af8c125a7649
// @ref default app.privacy.chat_state_preference sha256:788e3bff3d951f96
// @ref default app.utils.archiving_override sha256:768769e339ba1e75
// @ref default sdk.core.xmppclient sha256:18694a358663fb4d
// @ref default sdk.hooks.use_connection sha256:596fddc760600bc9
// @ref default sdk.provider.xmppprovider sha256:e179b82ec71b6f9a
// Configure per-account typing-indicator privacy, server-side MAM archiving defaults (`getArchivingPreferences`/`chooseArchiving`), and global media auto-download policy. Keys account-scoped subcontrols by JID and tracks active async scopes so responses from prior accounts or unmounted sessions cannot overwrite current state.
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useConnection, useXMPPContext, RequestTimeoutError, type ArchivingDefault, type ArchivingPreferences } from '@fluux/sdk'
import { chooseArchiving } from '@/utils/archivingOverride'
import { useSettingsStore, type MediaAutoDownload } from '@/stores/settingsStore'
import { InfoTooltip } from '@/components/ui/InfoTooltip'
import { SettingsSection } from '@/components/ui/SettingsSection'
import { Toggle } from '@/components/ui/Toggle'
import { sendsChatStates, setSendsChatStates } from '@/accounts/chatStatePreference'
import { accountJid } from '@/accounts/accountDirectoryStorage'

const mediaOptions: { value: MediaAutoDownload; labelKey: string; descriptionKey: string }[] = [
  { value: 'always', labelKey: 'settings.mediaAutoDownloadAlways', descriptionKey: 'settings.mediaAutoDownloadAlwaysDescription' },
  { value: 'private-only', labelKey: 'settings.mediaAutoDownloadPrivateOnly', descriptionKey: 'settings.mediaAutoDownloadPrivateOnlyDescription' },
  { value: 'never', labelKey: 'settings.mediaAutoDownloadNever', descriptionKey: 'settings.mediaAutoDownloadNeverDescription' },
]

const archiveOptions: { value: ArchivingDefault; labelKey: string }[] = [
  { value: 'always', labelKey: 'settings.archiveAlways' },
  { value: 'roster', labelKey: 'settings.archiveRoster' },
  { value: 'never', labelKey: 'settings.archiveNever' },
]

type ArchiveError = 'unsupported' | 'denied' | 'timeout' | 'invalid' | 'error'

function archiveError(error: unknown): ArchiveError {
  const detail = error as { condition?: string; code?: string; name?: string } | null
  if (['feature-not-implemented', 'service-unavailable'].includes(detail?.condition ?? '')) return 'unsupported'
  if (['forbidden', 'not-allowed', 'not-authorized'].includes(detail?.condition ?? '')) return 'denied'
  if (error instanceof RequestTimeoutError || detail?.name === 'RequestTimeoutError' || detail?.name === 'TimeoutError') return 'timeout'
  return detail?.code === 'invalid' ? 'invalid' : 'error'
}

/** A different full JID mounts a different owner, so old account results cannot paint here. */
function ServerArchiveSetting() {
  const { jid } = useConnection()
  return <ServerArchiveControl key={jid ?? ''} />
}

function ServerArchiveControl() {
  const { t } = useTranslation()
  const { client } = useXMPPContext()
  const { isConnected, status } = useConnection()
  const supported = client.supportsMAM()
  const [confirmed, setConfirmed] = useState<{ client: typeof client; prefs: ArchivingPreferences } | null>(null)
  const prefs = confirmed?.client === client ? confirmed.prefs : null
  const [error, setError] = useState<ArchiveError | null>(null)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [revision, setRevision] = useState(0)
  const operation = useRef({ active: false, busy: false })

  useEffect(() => {
    const scope = { active: true, busy: false }
    operation.current = scope
    setSaving(false)
    setError(null)
    setLoading(isConnected && supported)
    if (isConnected && supported) {
      scope.busy = true
      client.getArchivingPreferences()
        .then(current => { if (scope.active) setConfirmed({ client, prefs: current }) })
        .catch(cause => { if (scope.active) setError(archiveError(cause)) })
        .finally(() => {
          scope.busy = false
          if (scope.active) setLoading(false)
        })
    }
    return () => { scope.active = false }
  }, [client, isConnected, status, supported, revision])

  const save = async (value: ArchivingDefault) => {
    const scope = operation.current
    if (!scope.active || scope.busy || !isConnected || !supported || error) return
    scope.busy = true
    setSaving(true)
    setError(null)
    try {
      const current = await chooseArchiving(client, value, () => scope.active)
      if (scope.active) setConfirmed({ client, prefs: current })
    } catch (cause) {
      if (scope.active) setError(archiveError(cause))
    } finally {
      scope.busy = false
      if (scope.active) setSaving(false)
    }
  }

  const state = !isConnected ? 'offline' : !supported ? 'unsupported'
    : saving ? 'saving' : loading ? 'loading' : null
  const disabled = !!state || !!error
  return (
    <div className="fluux-card p-4 space-y-3 mb-4" aria-busy={loading || saving}>
      <div className="flex items-center gap-1.5">
        <h3 id="server-archive-label" className="type-section-title text-fluux-text">{t('settings.archiveConversations')}</h3>
        <InfoTooltip
          label={t('settings.archiveConversations')}
          maxWidth="320px"
          content={
            <div className="space-y-1.5 text-xs leading-snug">
              <p>{t('settings.archiveConversationsDescription')}</p>
              <p>{t('settings.archiveConfirmed')}</p>
              <p className="text-fluux-muted">{t('settings.archiveConcurrency')}</p>
            </div>
          }
        />
      </div>
      {prefs && (
        <>
          <div role="group" aria-labelledby="server-archive-label"
            className="grid grid-cols-3 gap-1 rounded-lg border border-fluux-border bg-fluux-bg p-1">
            {archiveOptions.map(option => (
              <button key={option.value} type="button" aria-pressed={prefs.default === option.value}
                disabled={disabled}
                onClick={() => { if (prefs.default !== option.value) void save(option.value) }}
                className={`min-w-0 break-words rounded-md px-2 py-2 text-center text-sm font-medium leading-tight transition-colors
                  disabled:opacity-60
                  ${prefs.default === option.value
                    ? 'bg-fluux-active text-fluux-text ring-1 ring-fluux-brand'
                    : 'text-fluux-muted hover:bg-fluux-hover hover:text-fluux-text'}`}>
                {t(option.labelKey)}
              </button>
            ))}
          </div>
          {(prefs.always.length > 0 || prefs.never.length > 0) && (
            <p className="text-xs text-fluux-muted">{t('settings.archiveExceptions', { always: prefs.always.length, never: prefs.never.length })}</p>
          )}
        </>
      )}
      <div role="status" aria-live="polite" className="text-xs text-fluux-muted">
        {state ? t(`settings.archiveStatus.${state}`) : null}
      </div>
      {error && isConnected && supported && (
        <p role="alert" className="text-xs text-fluux-error">{t(`settings.archiveStatus.${error}`)}</p>
      )}
      {isConnected && supported && (
        <button type="button" disabled={loading || saving}
          onClick={() => { if (!operation.current.busy) setRevision(r => r + 1) }}
          className="text-sm text-fluux-brand hover:underline disabled:opacity-50">
          {t('settings.archiveRefresh')}
        </button>
      )}
    </div>
  )
}

function TypingPrivacySetting({ jid }: { jid: string }) {
  const { t } = useTranslation()
  const [checked, setChecked] = useState(() => sendsChatStates(jid))
  const [failed, setFailed] = useState(false)

  const change = (enabled: boolean) => {
    try {
      setSendsChatStates(jid, enabled)
      setChecked(enabled)
      setFailed(false)
    } catch {
      setFailed(true)
    }
  }

  return (
    <div className="fluux-card p-4 mb-4">
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-center gap-1.5 min-w-0">
          <label htmlFor="send-typing-indicators" className="type-section-title text-fluux-text">
            {t('settings.sendTypingIndicators')}
          </label>
          <InfoTooltip
            label={t('settings.sendTypingIndicators')}
            content={t('settings.sendTypingIndicatorsDescription')}
          />
        </div>
        <Toggle id="send-typing-indicators" aria-describedby="send-typing-description" checked={checked} onChange={change} />
      </div>
      <span id="send-typing-description" className="sr-only">
        {t('settings.sendTypingIndicatorsDescription')}
      </span>
      {failed && <p role="alert" className="mt-2 text-xs text-fluux-error">{t('settings.sendTypingIndicatorsError')}</p>}
    </div>
  )
}

export function PrivacySettings() {
  const { t } = useTranslation()
  const { jid } = useConnection()
  const account = jid ? accountJid(jid) : null
  const mediaAutoDownload = useSettingsStore((s) => s.mediaAutoDownload)
  const setMediaAutoDownload = useSettingsStore((s) => s.setMediaAutoDownload)

  return (
    <section className="w-full">
      <SettingsSection>
        {account && <TypingPrivacySetting key={account} jid={account} />}
        <ServerArchiveSetting />
        <div className="fluux-card p-4 space-y-3">
          <div className="flex items-center gap-1.5">
            <label id="media-auto-download-label" className="type-section-title text-fluux-text">{t('settings.mediaAutoDownload')}</label>
            <InfoTooltip
              label={t('settings.mediaAutoDownload')}
              maxWidth="320px"
              content={
                <div className="space-y-1.5 text-xs leading-snug">
                  {mediaOptions.map((option) => (
                    <p key={option.value}>
                      <span className="font-medium text-fluux-text">{t(option.labelKey)}: </span>
                      {t(option.descriptionKey)}
                    </p>
                  ))}
                  <p className="border-t border-fluux-border pt-1.5 text-fluux-muted">
                    {t('settings.mediaAutoDownloadStrangerNote')}
                  </p>
                </div>
              }
            />
          </div>
          <div role="group" aria-labelledby="media-auto-download-label"
            className="grid grid-cols-3 gap-1 rounded-lg border border-fluux-border bg-fluux-bg p-1">
            {mediaOptions.map((option) => {
              const isSelected = mediaAutoDownload === option.value
              return (
                <button
                  key={option.value}
                  type="button"
                  aria-pressed={isSelected}
                  onClick={() => setMediaAutoDownload(option.value)}
                  className={`min-w-0 rounded-md px-2 py-2 text-center text-sm font-medium leading-tight transition-colors
                    ${isSelected
                      ? 'bg-fluux-active text-fluux-text ring-1 ring-fluux-brand'
                      : 'text-fluux-muted hover:bg-fluux-hover hover:text-fluux-text'
                    }`}
                >
                  {t(option.labelKey)}
                </button>
              )
            })}
          </div>
        </div>
      </SettingsSection>
    </section>
  )
}
