// @scope.file app.components.settings_components.advanced_settings
// @hash sha256:1edf5045ac9d1e00
// @ref default app.hooks.use_is_mobile_web sha256:dad0b8d9b0b8fa50
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.stores.advanced_mode_store sha256:b7efd5b234f8ea40
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:02e5f8f6ede323b6
// Toggle global advanced mode via `useAdvancedModeStore`, expose the XMPP Console toggle on desktop/wide layouts when Advanced mode is on, and provide a collapsible disclosure explaining where developer/server tools appear in the UI.
import { useSDKStores } from '@fluux/sdk'
import { useConsoleStore } from '@fluux/sdk/react'
import { Terminal } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useIsMobileWeb } from '@/hooks/useIsMobileWeb'
import { platform } from '@/platform'
import { useAdvancedModeStore } from '@/stores/advancedModeStore'
import { SettingsGroup } from '@/components/ui/SettingsGroup'
import { SettingsRow } from '@/components/ui/SettingsRow'
import { SettingsDisclosure } from '@/components/ui/SettingsDisclosure'
import { Toggle } from '@/components/ui/Toggle'

export function AdvancedSettings() {
  const { t } = useTranslation()
  const isMobile = useIsMobileWeb()
  const { console: consoleStore } = useSDKStores()
  const consoleOpen = useConsoleStore((s) => s.isOpen)
  const advancedMode = useAdvancedModeStore((s) => s.advancedMode)
  const setAdvancedMode = useAdvancedModeStore((s) => s.setAdvancedMode)
  const showMinimumLocation = platform().shell === 'desktop'

  return (
    <section className="w-full space-y-4">
      <SettingsGroup>
        <SettingsRow
          label={t('login.advancedMode')}
          description={t('settings.advanced.enableDescription')}
          htmlFor="advanced-mode"
        >
          <Toggle id="advanced-mode" checked={advancedMode} onChange={setAdvancedMode} />
        </SettingsRow>
        {!isMobile && advancedMode && (
          <SettingsRow
            label={t(consoleOpen ? 'menu.hideConsole' : 'menu.showConsole')}
            onClick={() => consoleStore.getState().toggle()}
          >
            <Terminal className="size-4 text-fluux-muted" aria-hidden="true" />
          </SettingsRow>
        )}
      </SettingsGroup>
      <SettingsDisclosure title={t('settings.advanced.toolLocations')}>
        {!isMobile && (
          <div>
            <h4 className="text-sm font-medium text-fluux-text">{t('console.title')}</h4>
            <p className="mt-1 text-xs text-fluux-muted">{t('settings.advanced.consoleSettingsLocation')}</p>
          </div>
        )}
        <div>
          <h4 className="text-sm font-medium text-fluux-text">{t('login.serverLabel')}</h4>
          <p className="mt-1 text-xs text-fluux-muted">{t('settings.advanced.serverLocation')}</p>
        </div>
        {showMinimumLocation && (
          <div>
            <h4 className="text-sm font-medium text-fluux-text">{t('connectionMinimum.label')}</h4>
            <p className="mt-1 text-xs text-fluux-muted">{t('settings.advanced.minimumLocation')}</p>
          </div>
        )}
      </SettingsDisclosure>
    </section>
  )
}
