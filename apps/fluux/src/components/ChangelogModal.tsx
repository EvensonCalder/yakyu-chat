// @scope.file app.components.changelog_modal
// @hash sha256:098e6288bd06a32d
// @ref default app.components.changelog_content sha256:2034b7ced47fe78e
// @ref default app.components.modal_shell sha256:9d981297cc74d054
// @ref default app.components.region_error_boundary sha256:a783068465ae5cc2
// Render the read-only release notes modal hosting the lazy-loaded ChangelogContent inside ModalShell and RegionErrorBoundary so focus stays trapped while the chunk loads.

import { lazy, Suspense } from 'react'
import { useTranslation } from 'react-i18next'
import { Sparkles } from 'lucide-react'
import { ModalShell } from './ModalShell'
import { RegionErrorBoundary } from './RegionErrorBoundary'

const ChangelogContent = lazy(() => import('./ChangelogContent').then(m => ({ default: m.ChangelogContent })))

interface ChangelogModalProps {
  onClose: () => void
}

export function ChangelogModal({ onClose }: ChangelogModalProps) {
  const { t } = useTranslation()
  const label = t('changelog.title')
  const title = (
    <span className="flex items-center gap-2">
      <Sparkles className="size-5 text-fluux-brand" />
      {label}
    </span>
  )

  // Keep the focus trap mounted while the chunk settles behind another dialog.
  return (
    <ModalShell
      title={title}
      dialogLabel={label}
      onClose={onClose}
      width="max-w-lg"
      panelClassName="max-h-[80vh] flex flex-col"
      initialFocus="panel"
    >
      <RegionErrorBoundary region="changelog">
        <Suspense fallback={null}>
          <ChangelogContent />
        </Suspense>
      </RegionErrorBoundary>
    </ModalShell>
  )
}
