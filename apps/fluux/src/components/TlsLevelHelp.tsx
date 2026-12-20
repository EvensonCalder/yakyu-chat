// @scope.file app.components.tls_level_help
// @hash sha256:a0211e4c04e238ae
// @ref default app.components.modal_shell sha256:9d981297cc74d054
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// Render a native-only help button that opens a ModalShell dialog explaining TLS connection security levels (0-3), minimum-level enforcement rules, and how trusted server keys count toward verified server identity without shifting the underlying form layout.

import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CircleHelp } from 'lucide-react'
import { platform } from '@/platform'
import { ModalShell } from './ModalShell'

function TlsLevelGlossary({ mobile }: { mobile: boolean }) {
  const { t } = useTranslation()
  return (
    <>
      <p>{t('tlsHelp.scope')}</p>
      <p>{t(mobile ? 'tlsHelp.requirementsMobile' : 'tlsHelp.requirements')}</p>
      <dl className="space-y-2.5">
        {[1, 2, 3].map(level => (
          <div key={level}>
            <dt className="font-medium text-fluux-text">{t('tlsHelp.level', { level })}</dt>
            <dd className="text-fluux-muted">{t(`tlsHelp.level${level}`)}</dd>
          </div>
        ))}
      </dl>
      <p>{t('profile.tls.hybridNote')}</p>
    </>
  )
}

export function TlsLevelHelp({ minimum = false }: { minimum?: boolean }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const { shell } = platform()
  if (shell === 'web') return null

  const title = t(minimum ? 'tlsHelp.minimumTitle' : 'tlsHelp.liveTitle')

  return (
    <>
      <button
        type="button"
        onClick={event => {
          event.currentTarget.focus({ preventScroll: true })
          setOpen(true)
        }}
        className="focus-ring inline-flex items-center gap-1.5 rounded py-1 text-xs font-medium text-fluux-muted hover:text-fluux-brand transition-colors"
      >
        <CircleHelp className="size-3.5 shrink-0" aria-hidden="true" />
        <span>{title}</span>
      </button>
      {open && (
        <ModalShell
          title={title}
          dialogLabel={title}
          onClose={() => setOpen(false)}
          width="max-w-lg"
          panelClassName="max-h-[calc(100dvh-2rem)] flex flex-col overflow-hidden"
          initialFocus="panel"
        >
          <div
            role="region"
            aria-label={title}
            tabIndex={0}
            className="min-h-0 overflow-y-auto px-4 py-4 space-y-3 text-xs text-fluux-muted leading-relaxed break-words"
          >
            {minimum && (
              <>
                <p>{t('tlsHelp.rule')}</p>
                <dl className="space-y-2.5">
                  {[0, 1, 2, 3].map(level => (
                    <div key={level}>
                      <dt className="font-medium text-fluux-text">
                        {level === 0
                          ? t('connectionMinimum.none')
                          : level === 3
                            ? t('connectionMinimum.only')
                            : t('connectionMinimum.atLeast', { level })}
                      </dt>
                      <dd className="text-fluux-muted">{t(level === 0 ? 'tlsHelp.none' : `tlsHelp.accept${level}`)}</dd>
                    </div>
                  ))}
                </dl>
                <p>{t('tlsHelp.availability')}</p>
              </>
            )}
            <TlsLevelGlossary mobile={shell === 'mobile'} />
            {!minimum && <p>{t('tlsHelp.level0')}</p>}
          </div>
        </ModalShell>
      )}
    </>
  )
}
