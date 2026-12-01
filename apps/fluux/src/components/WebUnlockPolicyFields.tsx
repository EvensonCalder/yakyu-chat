import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import type { WebUnlockPolicy } from '@fluux/openpgp-plugin'

interface WebUnlockPolicyFieldsProps {
  value: WebUnlockPolicy
  onChange: (policy: WebUnlockPolicy) => void
  disabled: boolean
}

export function WebUnlockPolicyFields({ value, onChange, disabled }: WebUnlockPolicyFieldsProps) {
  const { t } = useTranslation()
  const name = useId()

  return (
    <fieldset disabled={disabled} className="space-y-1.5 disabled:opacity-70">
      <legend className="mb-1 text-sm font-medium text-fluux-text">{t('settings.encryption.unlockPolicy')}</legend>
      {(['day', 'session', 'trusted'] as const).map((policy) => (
        <label key={policy} className={`flex min-h-10 cursor-pointer items-center gap-2.5 rounded-lg border px-3 py-2 text-sm text-fluux-text transition-colors ${
          value === policy ? 'border-fluux-brand bg-fluux-brand/10' : 'border-fluux-border bg-fluux-bg hover:border-fluux-active'
        }`}>
          <input type="radio" name={name} checked={value === policy} onChange={() => onChange(policy)} className="accent-fluux-brand" />
          {t(`settings.encryption.unlockPolicyOptions.${policy}`)}
        </label>
      ))}
      <p className="text-xs text-fluux-muted" role="status">
        {t(value === 'trusted' ? 'settings.encryption.trustedBrowserHint'
          : value === 'session' ? 'settings.encryption.sessionUnlockHint' : 'settings.encryption.autoLockHint')}
      </p>
    </fieldset>
  )
}
