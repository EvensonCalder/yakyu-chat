// @scope.file app.components.admin_breadcrumb
// @hash sha256:03fd1e9ec33d772a
// Render the hierarchical admin breadcrumb bar where ancestor segments navigate back and the terminal segment marks aria-current="page".

import { ChevronRight } from 'lucide-react'
import { useTranslation } from 'react-i18next'

interface Crumb {
  label: string
  onClick?: () => void
}

interface AdminBreadcrumbProps {
  crumbs: Crumb[]
}

export function AdminBreadcrumb({ crumbs }: AdminBreadcrumbProps) {
  const { t } = useTranslation()
  return (
    <nav className="flex items-center gap-1 min-w-0" aria-label={t('admin.breadcrumb')}>
      {crumbs.map((crumb, index) => {
        const isLast = index === crumbs.length - 1
        return (
          <span key={index} className="flex items-center gap-1 min-w-0">
            {index > 0 && (
              <ChevronRight className="size-3.5 text-fluux-muted shrink-0" />
            )}
            {!isLast && crumb.onClick ? (
              <button
                type="button"
                onClick={crumb.onClick}
                className={`text-sm text-fluux-muted hover:text-fluux-text transition-colors ${
                  index === 0 ? 'truncate md:shrink-0' : 'truncate max-w-[120px]'
                }`}
              >
                {crumb.label}
              </button>
            ) : (
              <span
                className={`truncate ${isLast ? 'type-view-title text-fluux-text' : 'text-sm text-fluux-muted'}`}
                aria-current={isLast ? 'page' : undefined}
              >
                {crumb.label}
              </span>
            )}
          </span>
        )
      })}
    </nav>
  )
}
