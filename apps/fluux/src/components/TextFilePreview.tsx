// @scope.file app.components.text_file_preview
// @hash sha256:b79194738f6b36e8
// @ref default app.hooks.use_deferred_media sha256:0260da26e67b8f02
// @ref default app.utils.download sha256:d88b71355bcb55ad
// @ref default app.utils.thumbnail sha256:e4836881f7251722
// Inline preview card for text-compatible attachments rendering a truncated monospace snippet and download footer gated by useDeferredMedia autoload policy for remote senders. Encrypted attachments always trigger client-side decryption via downloadAttachment rather than linking directly to the ciphertext URL.
import { useTranslation } from 'react-i18next'
import { FileText, Download, Loader2 } from 'lucide-react'
import { useTextPreview, formatBytes } from '@/hooks'
import { downloadAttachment } from '@/utils/download'
import { canPreviewAsText, getFileTypeLabel } from '@/utils/thumbnail'
import { DeferredMediaPlaceholder } from './DeferredMediaPlaceholder'
import { useDeferredMedia } from '@/hooks/useDeferredMedia'
import type { FileAttachment } from '@fluux/sdk'

interface TextFilePreviewProps {
  attachment: FileAttachment
  /** When true (the local user's own message), bypass media-autoload deferral. */
  isOwnMessage?: boolean
}

/**
 * Renders an inline text file preview with the file content displayed
 * in a code block, plus a download card below.
 */
export function TextFilePreview({ attachment, isOwnMessage }: TextFilePreviewProps) {
  const { t } = useTranslation()
  const canPreview = canPreviewAsText(attachment.mediaType, attachment.name)
  const { shouldLoad, approve } = useDeferredMedia(attachment.url, isOwnMessage)
  const { content, isLoading, error, isTruncated } = useTextPreview(attachment.url, canPreview && shouldLoad, attachment.encryption)

  // Don't render anything if this isn't a text file
  if (!canPreview) return null

  if (!shouldLoad) {
    return (
      <DeferredMediaPlaceholder
        variant="card"
        icon={FileText}
        label={t('chat.loadFilePreview')}
        name={attachment.name}
        sizeLabel={attachment.size ? formatBytes(attachment.size) : undefined}
        onLoad={approve}
      />
    )
  }

  return (
    <div className="mt-2 max-w-md">
      {/* Text content preview */}
      <div className="rounded-t-lg bg-fluux-bg/60 border border-fluux-border border-b-0 overflow-hidden">
        {isLoading ? (
          <div className="flex items-center justify-center p-4 text-fluux-muted">
            <Loader2 className="size-4 animate-spin me-2" />
            <span className="text-sm">{t('chat.loadingPreview')}</span>
          </div>
        ) : error ? (
          <div className="p-3 text-sm text-fluux-muted italic">
            {t('chat.previewUnavailable')}
          </div>
        ) : content ? (
          <div className="relative">
            <pre className="p-3 text-xs font-mono text-fluux-text overflow-x-auto max-h-48 whitespace-pre-wrap break-words">
              {content}
            </pre>
            {isTruncated && (
              <div
                className="absolute bottom-0 inset-x-0 h-8 pointer-events-none"
                style={{
                  background: 'linear-gradient(to top, var(--message-row-highlight, var(--fluux-bg)) 60%, transparent)',
                }}
              />
            )}
          </div>
        ) : null}
      </div>

      {/* File info card / download link. Encrypted: a button that decrypts
          before saving, never a link to the ciphertext URL. */}
      {(() => {
        const info = (
          <>
        <div className="size-8 rounded-lg bg-fluux-muted/20 flex items-center justify-center flex-shrink-0">
          <FileText className="size-4 text-fluux-muted" />
        </div>
        <div className="flex-1 min-w-0">
          <p className="text-sm font-medium text-fluux-text truncate">
            {attachment.name || t('chat.file')}
          </p>
          <p className="text-xs text-fluux-muted">
            {getFileTypeLabel(attachment.mediaType, t)}
            {attachment.size && ` • ${formatBytes(attachment.size)}`}
            {isTruncated && ` • ${t('chat.truncated')}`}
          </p>
        </div>
        <Download className="size-4 text-fluux-muted opacity-0 group-hover/file:opacity-100 transition-opacity flex-shrink-0" />
          </>
        )
        const safeHref = /^https?:\/\//i.test(attachment.url.trim()) ? attachment.url.trim() : null
        return attachment.encryption ? (
          <button
            type="button"
            onClick={() => void downloadAttachment(attachment)}
            className="w-full text-start flex items-center gap-3 p-3 rounded-b-lg bg-fluux-hover/60 hover:bg-fluux-bg/60 border border-fluux-border transition-colors group/file"
          >
            {info}
          </button>
        ) : safeHref ? (
          <a
            href={safeHref}
            target="_blank"
            rel="noopener noreferrer"
            className="flex items-center gap-3 p-3 rounded-b-lg bg-fluux-hover/60 hover:bg-fluux-bg/60 border border-fluux-border transition-colors group/file"
          >
            {info}
          </a>
        ) : (
          <div className="flex items-center gap-3 p-3 rounded-b-lg bg-fluux-hover/60 border border-fluux-border group/file">
            {info}
          </div>
        )
      })()}
    </div>
  )
}
