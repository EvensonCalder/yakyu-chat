// @scope.file app.utils.badge_diagnostics_export
// @hash sha256:9354fc24a626deae
// @ref default app.utils.badge_diagnostics sha256:3918d38834e57499
// @ref default app.utils.download sha256:d88b71355bcb55ad
// Packages the sanitized badge diagnostic journal with app version/commit metadata into a downloadable JSON file, isolated from XMPP console logs so private payloads are never included.
import { exportBadgeDiagnostics } from './badgeDiagnostics'
import { downloadFile } from './download'

/** A separate export: never includes the XMPP console's potentially private payloads. */
export async function saveBadgeDiagnostics(errorMessage: string): Promise<void> {
  const content = JSON.stringify({ ...JSON.parse(exportBadgeDiagnostics()), appVersion: __APP_VERSION__, appCommit: __GIT_COMMIT__ })
  const blob = new Blob([content], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  try {
    await downloadFile(url, 'fluux-badge-diagnostics.json', { errorMessage })
  } finally {
    URL.revokeObjectURL(url)
  }
}
