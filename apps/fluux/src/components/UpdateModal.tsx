// @scope.file app.components.update_modal
// @hash sha256:88c0164cf2bd7db1
// Desktop updater modal displaying available release version, safe Markdown-rendered release notes in a larger dialog, download progress bar, error states, and download, relaunch, or GitHub release-page actions. Disables modal dismissal while an update download is actively running.
import { Fragment, useId, useRef, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { X, Download, ExternalLink, RefreshCw, CheckCircle, AlertCircle } from 'lucide-react'
import { Tooltip } from './Tooltip'
import { ModalOverlay } from './ModalOverlay'
import type { UpdateState } from '@/hooks'

interface UpdateModalProps {
  state: UpdateState
  onDownload: () => void
  onOpenRelease: () => void
  onRelaunch: () => void
  onDismiss: () => void
}

const INLINE_TOKEN_RE = /!\[([^\]]*)\]\([^)]*\)|\[([^\]]+)\]\(([^)]+)\)|\*\*([^*]+)\*\*|`([^`]+)`|\*([^*]+)\*|<\/?[a-zA-Z][^>]*>/g

function renderInlineMarkdown(text: string): ReactNode[] {
  const nodes: ReactNode[] = []
  let lastIndex = 0
  let key = 0
  for (const match of text.matchAll(INLINE_TOKEN_RE)) {
    const start = match.index ?? 0
    if (start > lastIndex) {
      nodes.push(<Fragment key={key++}>{text.slice(lastIndex, start)}</Fragment>)
    }
    const [full, imgAlt, linkText, linkHref, bold, code, italic] = match
    if (imgAlt !== undefined) {
      if (imgAlt) nodes.push(<Fragment key={key++}>{imgAlt}</Fragment>)
    } else if (linkText !== undefined && linkHref !== undefined) {
      const href = linkHref.trim()
      if (/^https?:\/\//i.test(href)) {
        nodes.push(
          <a
            key={key++}
            href={href}
            target="_blank"
            rel="noopener noreferrer"
            className="text-fluux-link underline"
          >
            {renderInlineMarkdown(linkText)}
          </a>,
        )
      } else {
        nodes.push(<Fragment key={key++}>{renderInlineMarkdown(linkText)}</Fragment>)
      }
    } else if (bold !== undefined) {
      nodes.push(<strong key={key++}>{renderInlineMarkdown(bold)}</strong>)
    } else if (code !== undefined) {
      nodes.push(
        <code key={key++} className="rounded bg-fluux-hover px-1 py-0.5 font-mono text-xs">
          {code}
        </code>,
      )
    } else if (italic !== undefined) {
      nodes.push(<em key={key++}>{renderInlineMarkdown(italic)}</em>)
    } else if (full.startsWith('<')) {
      // Strip raw HTML tags safely instead of rendering embedded elements.
    }
    lastIndex = start + full.length
  }
  if (lastIndex < text.length) {
    nodes.push(<Fragment key={key++}>{text.slice(lastIndex)}</Fragment>)
  }
  return nodes
}

function ReleaseNotesMarkdown({ content }: { content: string }) {
  const lines = content.replace(/\r\n?/g, '\n').split('\n')
  const blocks: ReactNode[] = []
  let index = 0
  let key = 0

  while (index < lines.length) {
    const line = lines[index]
    const trimmed = line.trim()
    if (!trimmed) {
      index += 1
      continue
    }

    if (trimmed.startsWith('```')) {
      const codeLines: string[] = []
      index += 1
      while (index < lines.length && !lines[index].trim().startsWith('```')) {
        codeLines.push(lines[index])
        index += 1
      }
      if (index < lines.length) index += 1
      blocks.push(
        <pre key={key++} className="overflow-x-auto whitespace-pre-wrap rounded bg-fluux-sidebar p-2.5 font-mono text-xs text-fluux-text">
          <code>{codeLines.join('\n')}</code>
        </pre>,
      )
      continue
    }

    const heading = /^(#{1,6})\s+(.+?)\s*#*$/.exec(trimmed)
    if (heading) {
      const level = heading[1].length
      const children = renderInlineMarkdown(heading[2])
      if (level === 1) blocks.push(<h1 key={key++} className="text-base font-semibold text-fluux-text">{children}</h1>)
      else if (level === 2) blocks.push(<h2 key={key++} className="text-sm font-semibold text-fluux-text">{children}</h2>)
      else if (level === 3) blocks.push(<h3 key={key++} className="text-sm font-semibold text-fluux-text">{children}</h3>)
      else if (level === 4) blocks.push(<h4 key={key++} className="text-sm font-semibold text-fluux-text">{children}</h4>)
      else if (level === 5) blocks.push(<h5 key={key++} className="text-xs font-semibold text-fluux-text">{children}</h5>)
      else blocks.push(<h6 key={key++} className="text-xs font-semibold text-fluux-text">{children}</h6>)
      index += 1
      continue
    }

    if (/^[-*+]\s+/.test(trimmed)) {
      const items: ReactNode[] = []
      while (index < lines.length && /^[-*+]\s+/.test(lines[index].trim())) {
        items.push(<li key={items.length}>{renderInlineMarkdown(lines[index].trim().replace(/^[-*+]\s+/, ''))}</li>)
        index += 1
      }
      blocks.push(<ul key={key++} className="list-disc pl-5 space-y-1">{items}</ul>)
      continue
    }

    if (/^\d+\.\s+/.test(trimmed)) {
      const items: ReactNode[] = []
      while (index < lines.length && /^\d+\.\s+/.test(lines[index].trim())) {
        items.push(<li key={items.length}>{renderInlineMarkdown(lines[index].trim().replace(/^\d+\.\s+/, ''))}</li>)
        index += 1
      }
      blocks.push(<ol key={key++} className="list-decimal pl-5 space-y-1">{items}</ol>)
      continue
    }

    if (trimmed.startsWith('>')) {
      const quoteLines: string[] = []
      while (index < lines.length && lines[index].trim().startsWith('>')) {
        quoteLines.push(lines[index].trim().replace(/^>\s?/, ''))
        index += 1
      }
      blocks.push(
        <blockquote key={key++} className="border-s-2 border-fluux-border ps-3 text-fluux-muted">
          {renderInlineMarkdown(quoteLines.join(' '))}
        </blockquote>,
      )
      continue
    }

    const paragraphLines: string[] = []
    while (
      index < lines.length &&
      lines[index].trim() !== '' &&
      !/^(#{1,6}\s+|[-*+]\s+|\d+\.\s+|```|>)/.test(lines[index].trim())
    ) {
      paragraphLines.push(lines[index].trim())
      index += 1
    }
    blocks.push(<p key={key++}>{renderInlineMarkdown(paragraphLines.join(' '))}</p>)
  }

  return <>{blocks}</>
}

export function UpdateModal({ state, onDownload, onOpenRelease, onRelaunch, onDismiss }: UpdateModalProps) {
  const { t } = useTranslation()
  const headingRef = useRef<HTMLHeadingElement>(null)
  const headingId = useId()
  const notes = !state.downloading && !state.downloaded ? state.releaseNotes : null
  // Only strip the release template's title when the header shows the same version.
  const releaseNotes = notes?.replace(
    /^## What's New in v(\S+)[ \t]*(?:\r?\n|$)/,
    (title, version) => (version === state.version ? '' : title),
  )

  return (
    <ModalOverlay
      focusRef={headingRef}
      panelProps={{ role: 'dialog', 'aria-modal': true, 'aria-labelledby': headingId }}
      onClose={onDismiss}
      width={releaseNotes ? 'max-w-3xl' : 'max-w-sm'}
      panelClassName="flex max-h-[calc(100%-2rem)] flex-col overflow-hidden"
      dismissable={!state.downloading}
    >
      {({ close }) => (
        <>
        {/* Header */}
        <div className="flex items-center justify-between px-4 py-3 border-b border-fluux-hover flex-shrink-0">
          <div className="flex flex-wrap items-baseline gap-x-3">
            <h2 ref={headingRef} id={headingId} tabIndex={-1} className="text-lg font-semibold text-fluux-text no-focus-ring">
              {t('update.title')}
            </h2>
            {releaseNotes && state.version && (
              <span className="text-sm text-fluux-muted">
                {t('update.version', { version: state.version })}
              </span>
            )}
          </div>
          {!state.downloading && (
            <Tooltip content={t('common.close')}>
              <button
                type="button"
                onClick={close}
                aria-label={t('common.close')}
                className="p-1 text-fluux-muted hover:text-fluux-text rounded hover:bg-fluux-hover"
              >
                <X className="size-4" />
              </button>
            </Tooltip>
          )}
        </div>

        {/* Content */}
        <div className="flex flex-col overflow-y-auto p-6">
          {!releaseNotes && (
            <div className="text-center mb-4">
              <div className="size-12 mx-auto mb-3 rounded-full bg-fluux-brand/10 flex items-center justify-center">
                {state.downloaded ? (
                  <CheckCircle className="size-6 text-fluux-green" />
                ) : state.error ? (
                  <AlertCircle className="size-6 text-fluux-error" />
                ) : (
                  <Download className="size-6 text-fluux-brand" />
                )}
              </div>
              <h3 className="text-lg font-semibold text-fluux-text mb-1">
                {state.downloaded
                  ? t('update.readyToInstall')
                  : state.error && !state.available
                    ? t('common.error')
                    : t('update.newVersionAvailable')}
              </h3>
              {state.version && (
                <p className="text-fluux-muted text-sm">
                  {t('update.version', { version: state.version })}
                </p>
              )}
            </div>
          )}

          {/* Release notes */}
          {releaseNotes && (
            <div className="mb-4 min-h-20 max-h-[72dvh] overflow-y-auto rounded-lg border border-[color:var(--fluux-surface-divider)] bg-fluux-bg p-4 text-sm text-fluux-text [overflow-wrap:anywhere] space-y-2.5 leading-relaxed">
              <ReleaseNotesMarkdown content={releaseNotes} />
            </div>
          )}

          {/* Progress bar */}
          {state.downloading && (
            <div className="mb-4">
              <div className="flex items-center justify-between mb-1">
                <span className="text-sm text-fluux-muted">{t('update.downloading')}</span>
                <span className="text-sm text-fluux-muted">{Math.round(state.progress)}%</span>
              </div>
              <div className="h-2 bg-fluux-bg rounded-full overflow-hidden">
                <div
                  className="h-full bg-fluux-brand transition-all duration-300"
                  style={{ width: `${state.progress}%` }}
                />
              </div>
            </div>
          )}

          {/* Error message */}
          {state.error && (
            <div className="mb-4 p-3 rounded-lg bg-fluux-red/10 border border-fluux-red/20">
              <p className="text-sm text-fluux-error">{t(state.error)}</p>
            </div>
          )}

          {/* Actions */}
          <div className="flex gap-3">
            {state.downloaded ? (
              <button
                type="button"
                onClick={onRelaunch}
                className="flex-1 flex items-center justify-center gap-2 px-4 py-2 bg-fluux-brand text-fluux-text-on-accent rounded-lg hover:bg-fluux-brand-hover transition-colors"
              >
                <RefreshCw className="size-4" />
                {t('update.restartNow')}
              </button>
            ) : state.downloading ? (
              <button
                type="button"
                disabled
                className="flex-1 flex items-center justify-center gap-2 px-4 py-2 bg-fluux-muted/20 text-fluux-muted rounded-lg cursor-not-allowed"
              >
                <Download className="size-4 animate-bounce" />
                {t('update.downloading')}
              </button>
            ) : (
              <>
                <button
                  type="button"
                  onClick={close}
                  className="flex-1 px-4 py-2 text-fluux-muted hover:text-fluux-text border border-fluux-border rounded-lg hover:bg-fluux-hover transition-colors"
                >
                  {t('update.later')}
                </button>
                <button
                  type="button"
                  onClick={state.releaseUrl ? onOpenRelease : onDownload}
                  className="flex-1 flex items-center justify-center gap-2 px-4 py-2 bg-fluux-brand text-fluux-text-on-accent rounded-lg hover:bg-fluux-brand-hover transition-colors"
                >
                  {state.releaseUrl ? <ExternalLink className="size-4" /> : <Download className="size-4" />}
                  {t(state.releaseUrl ? 'about.viewOnGithub' : 'update.updateNow')}
                </button>
              </>
            )}
          </div>
        </div>
        </>
      )}
    </ModalOverlay>
  )
}
