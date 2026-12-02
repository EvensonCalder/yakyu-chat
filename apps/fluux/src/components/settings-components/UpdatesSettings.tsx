// @scope.file app.components.settings_components.updates_settings
// @hash sha256:eb9727016aa83f26
// @ref default app.updates.desktop sha256:7cd6f2cb4dfb96ca
// Display the current desktop app version and drive the in-app updater lifecycle (`useDesktopUpdate`): checking, downloading with progress bar, installing or opening an external release page, relaunching, and reporting errors.
import { useTranslation } from 'react-i18next'
import { Download, ExternalLink, RefreshCw, CheckCircle, Loader2 } from 'lucide-react'
import { useDesktopUpdate } from '@/providers/DesktopUpdateProvider'
import { SettingsSection } from '@/components/ui/SettingsSection'

export function UpdatesSettings() {
  const { t } = useTranslation()
  const update = useDesktopUpdate()

  return (
    <section className="w-full">
      <SettingsSection>
        <div className="space-y-3">
        <div className="flex flex-col items-start gap-4 sm:flex-row sm:items-center sm:justify-between p-4 fluux-card">
          <div className="flex min-w-0 items-center gap-3">
            {update.downloaded ? (
              <CheckCircle className="size-5 text-fluux-green" />
            ) : update.available ? (
              <Download className="size-5 text-fluux-brand" />
            ) : update.checking ? (
              <Loader2 className="size-5 text-fluux-muted animate-spin" />
            ) : update.checked && !update.error ? (
              <CheckCircle className="size-5 text-fluux-green" />
            ) : (
              <RefreshCw className="size-5 text-fluux-muted" />
            )}
            <div>
              <p className="text-sm font-medium text-fluux-text">
                {t('about.version', { version: __APP_VERSION__ })}
              </p>
              <p className="text-xs text-fluux-muted">
                {update.downloaded && t('update.readyToInstall')}
                {update.available && !update.downloading && !update.downloaded && t('update.newVersionAvailable')}
                {update.downloading && t('update.downloading')}
                {update.checking && t('update.checking')}
                {update.checked && !update.available && !update.error && t('update.upToDate')}
              </p>
            </div>
          </div>

          <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">
            {update.available && (
              <span className="px-2 py-0.5 text-xs font-medium bg-fluux-brand/20 text-fluux-brand-on-tint rounded-full">
                {update.version}
              </span>
            )}
            {update.downloaded ? (
              <button
                type="button"
                onClick={update.relaunchApp}
                className="flex max-w-full items-center gap-1.5 px-3 py-1.5 text-sm text-fluux-text-on-accent
                           bg-fluux-brand hover:bg-fluux-brand/90 rounded-md transition-colors"
              >
                <RefreshCw className="size-4 shrink-0" />
                {t('update.restart')}
              </button>
            ) : update.available && !update.downloading ? (
              <button
                type="button"
                onClick={update.releaseUrl ? update.openReleasePage : update.downloadAndInstall}
                className="flex max-w-full items-center gap-1.5 px-3 py-1.5 text-sm text-fluux-text-on-accent
                           bg-fluux-brand hover:bg-fluux-brand/90 rounded-md transition-colors"
              >
                {update.releaseUrl ? <ExternalLink className="size-4 shrink-0" /> : <Download className="size-4 shrink-0" />}
                {t(update.releaseUrl ? 'about.viewOnGithub' : 'update.install')}
              </button>
            ) : update.downloading ? (
              <span className="text-sm text-fluux-muted">
                {Math.round(update.progress)}%
              </span>
            ) : !update.checking ? (
              <button
                type="button"
                onClick={update.checkForUpdate}
                className="flex max-w-full items-center gap-1.5 px-3 py-1.5 text-sm text-fluux-brand-on-tint hover:text-fluux-text
                           bg-fluux-brand/10 hover:bg-fluux-brand/20 rounded-md transition-colors"
              >
                <RefreshCw className="size-4 shrink-0" />
                {t('update.checkForUpdates')}
              </button>
            ) : null}
          </div>
        </div>

        {/* Download progress bar */}
        {update.downloading && (
          <div className="h-1.5 bg-fluux-bg rounded-full overflow-hidden">
            <div
              className="h-full bg-fluux-brand transition-all duration-300"
              style={{ width: `${update.progress}%` }}
            />
          </div>
        )}

        {/* Error message */}
        {update.error && (
          <p className="text-xs text-fluux-error">{t(update.error)}</p>
        )}
        </div>
      </SettingsSection>
    </section>
  )
}
