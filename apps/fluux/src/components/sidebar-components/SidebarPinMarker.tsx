// @scope.file app.components.sidebar_components.sidebar_pin_marker
// @hash sha256:0054edb0c1275797
// Render the muted pin indicator icon with an accessible label inside pinned sidebar conversation and room rows.

import { Pin } from 'lucide-react'
import { useTranslation } from 'react-i18next'

export function SidebarPinMarker({ grouped = false }: { grouped?: boolean }) {
  const { t } = useTranslation()
  return (
    <span className={`${grouped ? '' : 'ms-auto '}shrink-0 text-fluux-muted`} role="img" aria-label={t('pins.pinned')}>
      <Pin className="size-3" aria-hidden="true" />
    </span>
  )
}
