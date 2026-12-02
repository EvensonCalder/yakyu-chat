// @scope.file app.components.settings_components.encryption_settings
// @hash sha256:e170be3b706ca614
// @ref default app.components.settings_components.open_pgp_overview_state sha256:75b628edcd9f93fe
// @ref default app.components.settings_components.use_own_omemo_device_count sha256:cf47074a2da46e3f
// @ref default app.hooks.use_route_sync sha256:4f209e7c1ce67656
// Route Settings > Encryption between the overview screen and protocol-specific subpages (`OpenPgpSettings`, `OmemoSettings`). On the overview, synthesizes live OpenPGP status and other-app OMEMO device counts into summary navigation rows.
import { useTranslation } from 'react-i18next'
import { ChevronRight } from 'lucide-react'
import { InfoTooltip } from '@/components/ui/InfoTooltip'
import { SettingsSection } from '@/components/ui/SettingsSection'
import { useRouteSync } from '@/hooks/useRouteSync'
import { OpenPgpSettings } from './OpenPgpSettings'
import { OmemoSettings } from './OmemoSettings'
import { useOwnOmemoDeviceCount } from './useOwnOmemoDeviceCount'
import { type EncryptionSubPage } from './encryptionPages'
import { useOpenPgpOverviewState, type OpenPgpOverviewState } from './openPgpOverviewState'

const OPENPGP_STATE_KEYS: Record<OpenPgpOverviewState, string> = {
  off: 'stateOff',
  waiting: 'stateWaiting',
  locked: 'stateLocked',
  'needs-attention': 'stateNeedsAttention',
  on: 'stateOn',
  'on-backed-up': 'stateOnBackedUp',
  'on-no-backup': 'stateOnNoBackup',
  'on-backup-unconfirmed': 'stateOnBackupUnconfirmed',
  'on-backup-changed': 'stateOnBackupChanged',
  'on-backup-out-of-date': 'stateOnBackupOutOfDate',
}

interface EncryptionSettingsProps {
  /** The screen to show; null is the overview. */
  subPage?: EncryptionSubPage | null
}

/** Settings > Encryption: the overview, or one method's screen. */
export function EncryptionSettings({ subPage = null }: EncryptionSettingsProps) {
  if (subPage === 'openpgp') return <OpenPgpSettings />
  if (subPage === 'omemo') return <OmemoSettings />
  return <EncryptionOverview />
}

function EncryptionOverview() {
  const { t } = useTranslation()
  const { navigateToSettings } = useRouteSync()
  const openpgpStateKey = OPENPGP_STATE_KEYS[useOpenPgpOverviewState()]
  const deviceCount = useOwnOmemoDeviceCount()

  const openpgpState = t(`settings.encryption.overview.${openpgpStateKey}`)
  const omemoState = deviceCount
    ? t('settings.encryption.overview.omemoNotUsedDevices', { devices: deviceCount })
    : t('settings.encryption.overview.omemoNotUsed')

  const open = (page: EncryptionSubPage) => navigateToSettings('encryption', { subPage: page })
  const rows: { page: EncryptionSubPage; name: string; state: string; description: string }[] = [
    {
      page: 'openpgp',
      name: t('settings.encryption.openpgpName'),
      state: openpgpState,
      description: t('settings.encryption.openpgpDescription'),
    },
    {
      page: 'omemo',
      name: t('settings.encryption.omemoName'),
      state: omemoState,
      description: t('settings.encryption.overview.omemoDescription'),
    },
  ]

  return (
    <section className="w-full">
      <SettingsSection
        title={t('settings.categories.encryption')}
        titleExtra={
          <InfoTooltip
            label={t('settings.encryption.limitationsTitle')}
            maxWidth="320px"
            content={
              <div className="space-y-1.5 text-xs leading-snug">
                <p>{t('settings.encryption.overview.intro')}</p>
                <p className="border-t border-fluux-border pt-1.5 text-fluux-muted">
                  <span className="font-medium text-fluux-text">{t('settings.encryption.limitationsTitle')}: </span>
                  {t('settings.encryption.limitationBackend')}
                </p>
              </div>
            }
          />
        }
      >
        <ul className="space-y-2">
          {rows.map((row) => (
            <li key={row.page}>
              <button
                type="button"
                onClick={() => open(row.page)}
                className="w-full flex items-center gap-3 p-3 fluux-card fluux-card-row-hover text-start transition-colors"
              >
                <span className="min-w-0 flex-1">
                  <span className="block text-sm font-medium text-fluux-text">{row.name}</span>
                  <span className="block text-xs text-fluux-brand">{row.state}</span>
                  <span className="block mt-0.5 text-xs text-fluux-muted">{row.description}</span>
                </span>
                <ChevronRight className="size-4 flex-shrink-0 text-fluux-muted rtl-mirror" />
              </button>
            </li>
          ))}
        </ul>
      </SettingsSection>
    </section>
  )
}
