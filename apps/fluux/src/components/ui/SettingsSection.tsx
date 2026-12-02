// @scope.file app.components.ui.settings_section
// @hash sha256:1c4b417f42838fe0
// Render a titled settings section layout with optional inline titleExtra affordance, muted description, and consistent top spacing above its grouped body.
import type { ReactNode } from 'react'

interface SettingsSectionProps {
  title?: string
  description?: string
  /** Optional inline affordance (e.g. `<InfoTooltip>`) rendered beside the section title. */
  titleExtra?: ReactNode
  children: ReactNode
  className?: string
}

export function SettingsSection({ title, description, titleExtra, children, className = '' }: SettingsSectionProps) {
  return (
    <section className={className}>
      {title && (
        titleExtra ? (
          <div className="flex items-center gap-1.5 mb-1">
            <h3 className="type-section-title text-fluux-text">{title}</h3>
            {titleExtra}
          </div>
        ) : (
          <h3 className="type-section-title text-fluux-text mb-1">{title}</h3>
        )
      )}
      {description && <p className="text-xs text-fluux-muted mb-3">{description}</p>}
      <div className={title && !description ? 'mt-3' : ''}>{children}</div>
    </section>
  )
}
