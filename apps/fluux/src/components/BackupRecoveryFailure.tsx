// @scope.file app.components.backup_recovery_failure
// @hash sha256:dd35b79872b8e037
// Render localized backup recovery error alerts while isolating raw native or protocol diagnostic details inside an expandable disclosure.

import { useTranslation } from 'react-i18next'
import type { backupRecoveryError } from './backupRecoveryError'

/** Localized action guidance stays separate from preserved native diagnostics. */
export function BackupRecoveryFailure({ failure, blocked = false }: {
  failure: ReturnType<typeof backupRecoveryError> | null
  blocked?: boolean
}) {
  const { t } = useTranslation()
  if (!failure && !blocked) return null
  return <>
    <p role="alert" className="text-xs text-fluux-error mb-3 break-words">
      {blocked ? t('settings.encryption.recoveryRestartRequired') : failure?.message}
    </p>
    {failure?.detail && <details className="text-xs text-fluux-muted mb-3 break-words">
      <summary>{t('settings.encryption.recoveryErrorDetails')}</summary>
      <p>{failure.detail}</p>
    </details>}
  </>
}
