// @scope.file app.components.profile_shared.device_list_item
// @hash sha256:1622e52105ee69d7
// @ref default app.utils.presence sha256:56887234f0eae275
// @ref default sdk.core.clients sha256:14dd4cf7f0b726b4
// Render a single connected XMPP resource row shared by contact and own-profile device lists, mapping client type to an icon and showing presence color and status. Optionally hides technical priority and raw resource identifiers when simplified own-device presentation is requested.
import { useTranslation } from 'react-i18next'
import { Globe, Monitor, Smartphone } from 'lucide-react'
import { type ResourcePresence, getClientType } from '@fluux/sdk'
import { getShowColor, getTranslatedShowText } from '@/utils/presence'

interface DeviceListItemProps {
  resource: string
  presence: ResourcePresence
  forceOffline?: boolean
  showTechnicalDetails?: boolean
}

export function DeviceListItem({ resource, presence, forceOffline = false, showTechnicalDetails = true }: DeviceListItemProps) {
  const { t } = useTranslation()
  const clientType = getClientType(presence.client)
  const DeviceIcon = clientType === 'mobile' ? Smartphone : clientType === 'web' ? Globe : Monitor

  return (
    <li className="flex items-center gap-2 px-3 py-2 bg-fluux-bg rounded-lg">
      <span
        className={`size-2 rounded-full flex-shrink-0 ${getShowColor(presence.show, forceOffline)}`}
        aria-hidden
      />
      <DeviceIcon className="size-4 text-fluux-muted flex-shrink-0" aria-hidden />
      <div className="flex-1 min-w-0">
        <div className="text-sm text-fluux-text truncate">
          {presence.client || resource || t('contacts.unknown')}
        </div>
        <div className="text-xs text-fluux-muted truncate">
          {getTranslatedShowText(presence.show, t, forceOffline)}
          {showTechnicalDetails && <span className="text-fluux-muted/60"> · {t('profile.priority')}: {presence.priority}</span>}
          {showTechnicalDetails && presence.client && resource && (
            <span className="text-fluux-muted/60"> · {resource}</span>
          )}
        </div>
      </div>
    </li>
  )
}
