// @scope.file app.components.minimum_connection_level
// @hash sha256:c17626b050976042
// @ref default app.components.tls_level_help sha256:a0211e4c04e238ae
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.modules.connection sha256:1a4cdaa456ba190a
// @ref default sdk.hooks.use_connection sha256:f9afb00ac154c943
// @ref default sdk.provider.xmppprovider sha256:f2a95463cbf09024
// Render the per-account minimum TLS connection level selector (with explicit TLS 1.2+/1.3/hybrid labels and inline TlsLevelHelp guide) on the sign-in screen and Profile → Account.

import { useId, useState, useSyncExternalStore } from 'react'
import { useTranslation } from 'react-i18next'
import { useConnection, useXMPPContext, validateBareJid } from '@fluux/sdk'
import { Select } from '@/components/ui/Select'
import { connectionMinimumForDisplay, saveConnectionMinimum, subscribeConnectionMinimum } from '@/utils/connectionMinimum'
import { TlsLevelHelp } from './TlsLevelHelp'

function useSavedMinimum(jid: string): number {
  return useSyncExternalStore(subscribeConnectionMinimum, () => connectionMinimumForDisplay(jid))
}

const minimumOptions = [
  [0, 'connectionMinimum.none'],
  [1, 'connectionMinimum.level1Option'],
  [2, 'connectionMinimum.level2Option'],
  [3, 'connectionMinimum.level3Option'],
] as const

export function MinimumLevelSelect({ value, onChange, disabled = false }: {
  value: number
  onChange: (value: number) => void
  disabled?: boolean
}) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <div className="space-y-2">
      <label htmlFor={id} className="block text-sm font-medium text-fluux-text">{t('connectionMinimum.label')}</label>
      <Select
        id={id}
        value={value}
        onChange={event => onChange(Number(event.target.value))}
        disabled={disabled}
        className="text-sm disabled:opacity-50 disabled:cursor-not-allowed"
      >
        {value === -1 && <option value={-1} disabled className="bg-fluux-bg text-fluux-text">{t('connectionMinimum.invalid')}</option>}
        {minimumOptions.map(([level, labelKey]) => (
          <option key={level} value={level} className="bg-fluux-bg text-fluux-text">
            {t(labelKey)}
          </option>
        ))}
      </Select>
      <p className="text-xs text-fluux-muted">{t('connectionMinimum.description')}</p>
      <TlsLevelHelp minimum />
    </div>
  )
}

export function LoginMinimumConnectionLevel({ jid, disabled }: { jid: string; disabled: boolean }) {
  const value = useSavedMinimum(jid)
  const [error, setError] = useState('')
  return <div>
    <MinimumLevelSelect value={value} disabled={disabled || !validateBareJid(jid.trim()).valid}
      onChange={value => {
        try { saveConnectionMinimum(jid, value); setError('') }
        catch (failure) { setError(String(failure)) }
      }} />
    {error && <p role="alert" className="text-sm text-fluux-error">{error}</p>}
  </div>
}

export function AccountMinimumConnectionLevel() {
  const { t } = useTranslation()
  const { jid, isConnected, isConnecting } = useConnection()
  const { client } = useXMPPContext()
  const [draft, setDraft] = useState<{ jid: string; value: number } | null>(null)
  const [error, setError] = useState('')
  const saved = useSavedMinimum(jid ?? '')
  const value = draft?.jid === jid ? draft.value : saved
  return <div className="px-4 py-3 space-y-3">
    <MinimumLevelSelect value={value} disabled={!jid || isConnecting}
      onChange={value => { if (jid) setDraft({ jid, value }) }} />
    <button type="button" disabled={!jid || isConnecting || value < 0 || value === saved}
      className="rounded-lg bg-fluux-brand hover:bg-fluux-brand-hover px-3.5 py-2 text-sm font-medium text-fluux-text-on-accent transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
      onClick={() => {
        if (!jid || isConnecting) return
        try {
          saveConnectionMinimum(jid, value)
          setError('')
          setDraft(null)
          client.connection.reconnectForPolicyChange()
        } catch (failure) { setError(String(failure)) }
      }}>{t(isConnected ? 'connectionMinimum.saveReconnect' : 'common.save')}</button>
    {error && <p role="alert" className="text-sm text-fluux-error">{error}</p>}
  </div>
}
