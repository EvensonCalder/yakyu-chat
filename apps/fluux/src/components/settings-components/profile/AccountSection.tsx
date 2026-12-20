// @scope.file app.components.settings_components.profile.account_section
// @hash sha256:80811b102a73d6d8
// @ref default app.hooks.use_route_sync sha256:4f209e7c1ce67656
// @ref default app.hooks.use_web_push sha256:b65a2698b20e9074
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default sdk.hooks.use_connection sha256:f9afb00ac154c943
// @ref default app.components.settings_components.profile.trusted_certificate_row sha256:27058df8533a57ae
// Show connection diagnostics (transport method, SASL auth mechanism), native trusted certificate pin, web push status link, and server-gated password-change trigger in the own-profile settings view. Self-nulls when none of those account items are applicable.
import { AccountMinimumConnectionLevel } from '@/components/MinimumConnectionLevel'
import { useTranslation } from 'react-i18next'
import { ChevronRight, Key } from 'lucide-react'
import { useConnection } from '@fluux/sdk'
import { platform } from '@/platform'
import { useRouteSync } from '@/hooks/useRouteSync'
import { webPushUnavailableLabel } from '@/hooks/useWebPush'
import { SettingsSection } from '@/components/ui/SettingsSection'
import { SettingsGroup } from '@/components/ui/SettingsGroup'
import { SettingsRow } from '@/components/ui/SettingsRow'
import { ConnectionSecurityRow } from './ConnectionSecurityRow'
import { TrustedCertificateRow } from './TrustedCertificateRow'

interface AccountSectionProps {
  onChangePassword: () => void
}

export function AccountSection({ onChangePassword }: AccountSectionProps) {
  const { t } = useTranslation()
  const { navigateToSettings } = useRouteSync()
  const { isConnected, authMechanism, webPushStatus, supportsPasswordChange, serverInfo } =
    useConnection()

  const showWebPush = platform().usesWebPush && isConnected
  const passwordEnabled = supportsPasswordChange && isConnected
  const passwordExplanation = !isConnected
    ? t('profile.offlineNotice')
    : t('profile.passwordChangeNotSupported')

  return (
    <section className="px-4 md:px-6">
      <SettingsSection title={t('profile.account')}>
        <SettingsGroup>
          <ConnectionSecurityRow />
          {platform().shell === 'desktop' && <AccountMinimumConnectionLevel />}
          {platform().nativeXmppProxy && <TrustedCertificateRow />}
          {authMechanism && (
            <SettingsRow
              label={t('profile.authentication')}
              description={authMechanism}
              className="[&_p]:font-mono [&_p]:break-all"
            />
          )}

          {showWebPush && (
            <SettingsRow
              label={t('settings.notifications')}
              onClick={() => navigateToSettings('notifications')}
              description={t(webPushStatus === 'unavailable' ? webPushUnavailableLabel(serverInfo) : `profile.webPush_${webPushStatus}`)}
            >
              <div className="flex items-center gap-2">
                <span
                  className={`size-2 rounded-full flex-shrink-0 ${
                    webPushStatus === 'registered'
                      ? 'bg-fluux-green'
                      : webPushStatus === 'available'
                        ? 'bg-fluux-yellow'
                        : 'bg-fluux-muted'
                  }`}
                  aria-hidden
                />
                <ChevronRight className="size-4 text-fluux-muted rtl-mirror" aria-hidden />
              </div>
            </SettingsRow>
          )}

          <SettingsRow
            label={t('profile.changePassword')}
            description={passwordEnabled ? undefined : passwordExplanation}
            onClick={onChangePassword}
            disabled={!passwordEnabled}
          >
            <Key className="size-4 text-fluux-muted flex-shrink-0" aria-hidden />
          </SettingsRow>
        </SettingsGroup>
      </SettingsSection>
    </section>
  )
}
