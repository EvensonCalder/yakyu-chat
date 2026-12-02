// @scope.file app.components.web_unlock_policy_fields
// @hash sha256:eb35e8aee1c67418
// Accessible radio-group fieldset for selecting the web OpenPGP key caching policy (day, session, trusted), pairing each option with an InfoTooltip and an aria-describedby screen-reader hint.
import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import type { WebUnlockPolicy } from '@fluux/openpgp-plugin'
import { InfoTooltip } from './ui/InfoTooltip'

const POLICY_HINTS: Record<WebUnlockPolicy, string> = {
  day: 'settings.encryption.autoLockHint',
  session: 'settings.encryption.sessionUnlockHint',
  trusted: 'settings.encryption.trustedBrowserHint',
}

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
      {(['day', 'session', 'trusted'] as const).map((policy) => {
        const optionId = `${name}-${policy}`
        const hintId = `${optionId}-hint`
        const optionLabel = t(`settings.encryption.unlockPolicyOptions.${policy}`)
        const hint = t(POLICY_HINTS[policy])
        return (
          <div
            key={policy}
            className={`flex min-h-10 items-center justify-between gap-2 rounded-lg border px-3 py-2 text-sm text-fluux-text transition-colors ${
              value === policy ? 'border-fluux-brand bg-fluux-brand/10' : 'border-fluux-border bg-fluux-bg hover:border-fluux-active'
            }`}
          >
            <label htmlFor={optionId} className="flex flex-1 min-w-0 cursor-pointer items-center gap-2.5">
              <input
                id={optionId}
                type="radio"
                name={name}
                checked={value === policy}
                aria-describedby={hintId}
                onChange={() => onChange(policy)}
                className="accent-fluux-brand"
              />
              <span>{optionLabel}</span>
            </label>
            <InfoTooltip label={optionLabel} content={hint} />
            <span id={hintId} className="sr-only">{hint}</span>
          </div>
        )
      })}
    </fieldset>
  )
}
