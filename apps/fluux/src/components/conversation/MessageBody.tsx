// @scope.file app.components.conversation.message_body
// @hash sha256:a1474c5df8bf6032
// @ref default app.utils.message_styles sha256:838bbef76bacc96c
// @ref default app.utils.sender_color sha256:e92ba6e7aee04035
// @ref default app.components.emoji.emoji_glyph sha256:d6df51dffabf2f91
// @ref default app.components.conversation.large_emoji sha256:0c1ce785e682a4a4
// Memoized message body renderer handling retracted/moderated placeholders, /me action formatting, styled text, edited indicators, and search highlighting that keeps emoji sequences whole.
import { memo, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { renderStyledMessage } from '@/utils/messageStyles'
import { auroraSenderColor } from '@/utils/senderColor'
import type { MentionReference } from '@fluux/sdk'
import type { WrapIdentity } from '@/stores/wrappedCodeBlocksStore'
import { emojiTextMatches, renderEmojiContent, renderEmojiText } from '../emoji/EmojiGlyph'
import { LARGE_EMOJI_SCALE } from './largeEmoji'

// Check if message is a /me action message
function isActionMessage(body: string | undefined): boolean {
  return body?.startsWith('/me ') ?? false
}

// Extract the action part from a /me message (everything after "/me ")
function getActionText(body: string): string {
  return body.slice(4) // Remove "/me "
}

export interface MessageBodyProps {
  /** Message body text (already processed by SDK - OOB URLs stripped) */
  body: string
  /** Whether message was edited */
  isEdited?: boolean
  /** Original body before editing (for tooltip) */
  originalBody?: string
  /** Whether message has been retracted/deleted */
  isRetracted?: boolean
  /** Whether message was moderated (retracted by a moderator) */
  isModerated?: boolean
  /** Nick of the moderator who retracted the message */
  moderatedBy?: string
  /** Reason provided for the moderation */
  moderationReason?: string
  largeEmoji?: boolean
  /** Whether to disable text styling (code blocks, links, etc.) */
  noStyling?: boolean
  /** Sender display name (for /me actions) */
  senderName: string
  /** Sender color (for /me actions) */
  senderColor: string
  /** Mention references for highlighting (room messages) */
  mentions?: MentionReference[]
  /** User's nickname in the room (for IRC-style mention detection fallback) */
  nickname?: string
  /** Known room nicknames, including remembered authors, for IRC-style prefix mentions */
  knownNicks?: ReadonlySet<string>
  /** Stable color resolver used when mentionColors is absent */
  resolveMentionColor?: (nick: string) => string | undefined
  /**
   * Immutable room color snapshot. Replace on color or lookup-order changes so
   * memoized rows update; case-insensitive lookup depends on entry order.
   */
  mentionColors?: ReadonlyMap<string, string>
  /** Whether the app is in dark mode (for mention color generation) */
  isDarkMode?: boolean
  /** Search terms to highlight in the message body (from search query) */
  highlightTerms?: string[]
  /** Whether this message is the current find-on-page match */
  isCurrentMatch?: boolean
  /** Stable message identity, so code blocks can remember their "Wrap lines" state */
  wrapIdentity?: WrapIdentity
}

/**
 * Renders the message body text with support for:
 * - Regular messages with styling (code, links, mentions)
 * - /me action messages (italic with inline sender name)
 * - Edited indicator with original body tooltip
 * - Retracted message placeholder
 */
export const MessageBody = memo(function MessageBody({
  body,
  isEdited,
  originalBody,
  isRetracted,
  isModerated,
  moderatedBy,
  moderationReason,
  largeEmoji,
  noStyling,
  senderName,
  senderColor,
  mentions,
  nickname,
  knownNicks,
  resolveMentionColor,
  mentionColors,
  isDarkMode,
  highlightTerms,
  isCurrentMatch,
  wrapIdentity,
}: MessageBodyProps) {
  const { t } = useTranslation()
  const mentionColor = mentionColors
    ? (nick: string) => {
        const exact = mentionColors.get(nick)
        if (exact !== undefined) return exact
        const lower = nick.toLowerCase()
        for (const [candidate, color] of mentionColors) {
          if (candidate.toLowerCase() === lower) return color
        }
        return auroraSenderColor(nick, isDarkMode ?? true)
      }
    : resolveMentionColor

  // Retracted message
  if (isRetracted) {
    const label = isModerated && moderatedBy
      ? t('chat.messageModerated', { moderator: moderatedBy })
      : t('chat.messageDeleted')
    return (
      <div className="text-fluux-muted italic" title={moderationReason || undefined}>
        {label}
      </div>
    )
  }

  // If body is empty (e.g., was just attachment URL, now stripped by SDK), hide it
  if (!body) {
    return null
  }

  const wrap = (node: ReactNode) =>
    highlightTerms && highlightTerms.length > 0
      ? <SearchHighlight terms={highlightTerms} isCurrent={isCurrentMatch}>{node}</SearchHighlight>
      : renderEmojiContent(node)

  // /me action message
  if (isActionMessage(body)) {
    return (
      <div dir="auto" data-msg-text className="text-fluux-text/85 italic break-words whitespace-pre-wrap leading-[1.375]">
        <span className="text-fluux-muted me-1">*</span>
        <span className="font-medium" style={{ color: senderColor }}>
          {senderName}
        </span>
        {' '}
        {wrap(noStyling ? getActionText(body) : renderStyledMessage(getActionText(body), mentions, nickname, knownNicks, isDarkMode, mentionColor, wrapIdentity))}
        {isEdited && (
          <EditedIndicator
            originalBody={originalBody}
            className="not-italic"
          />
        )}
      </div>
    )
  }

  const content = wrap(noStyling ? body : renderStyledMessage(body, mentions, nickname, knownNicks, isDarkMode, mentionColor, wrapIdentity))
  return (
    <div dir="auto" data-msg-text className="text-fluux-text break-words whitespace-pre-wrap leading-[1.375]">
      {largeEmoji ? <span data-msg-large-emoji style={{ fontSize: `${LARGE_EMOJI_SCALE}em` }}>{content}</span> : content}
      {isEdited && <EditedIndicator originalBody={originalBody} />}
    </div>
  )
})

interface EditedIndicatorProps {
  originalBody?: string
  className?: string
}

function EditedIndicator({ originalBody, className = '' }: EditedIndicatorProps) {
  const { t } = useTranslation()

  return (
    <span
      className={`ms-1 text-xs text-fluux-muted cursor-help ${className}`}
      title={originalBody ? t('chat.originalMessage', { body: originalBody }) : t('chat.messageWasEdited')}
    >
      {t('chat.edited')}
    </span>
  )
}

// ============================================================================
// Search term highlighting
// ============================================================================

/**
 * Recursively walks React children and wraps text substrings matching any of
 * the given terms with a <mark> tag.  Leaves non-text nodes (elements)
 * untouched so styled segments, links, code blocks etc. are preserved.
 */
function SearchHighlight({ terms, children, isCurrent }: { terms: string[]; children: ReactNode; isCurrent?: boolean }) {
  // Build a single regex that matches any term (case-insensitive, Unicode-aware)
  // Each term is escaped and we use word-like boundaries via \b where possible
  const escaped = terms
    .filter(Boolean)
    .map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
  if (escaped.length === 0) return <>{renderEmojiContent(children)}</>

  const markClass = isCurrent ? 'search-match search-match-current' : 'search-match'
  const pattern = new RegExp(`(${escaped.join('|')})`, 'gi')
  return <>{renderEmojiContent(children, (text, artwork) => highlightText(text, pattern, markClass, artwork))}</>
}

function highlightText(text: string, pattern: RegExp, markClass: string, artwork: boolean): ReactNode {
  const parts: ReactNode[] = []
  pattern.lastIndex = 0
  const emoji = artwork ? emojiTextMatches(text) : []
  if (!pattern.test(text)) return renderEmojiText(text, emoji)
  pattern.lastIndex = 0
  const renderSlice = (from: number, to: number) => {
    const slice = text.slice(from, to)
    return artwork ? renderEmojiText(slice) : slice
  }
  let lastIndex = 0
  let emojiIndex = 0
  let match: RegExpExecArray | null
  while ((match = pattern.exec(text)) !== null) {
    let start = match.index
    let end = pattern.lastIndex
    for (; emojiIndex < emoji.length && emoji[emojiIndex].index < end; emojiIndex++) {
      const { index, segment } = emoji[emojiIndex]
      if (index + segment.length > start) {
        start = Math.min(start, index)
        end = Math.max(end, index + segment.length)
      }
    }
    if (start > lastIndex) parts.push(renderSlice(lastIndex, start))
    parts.push(
      <mark key={start} className={markClass}>
        {renderSlice(start, end)}
      </mark>
    )
    pattern.lastIndex = lastIndex = end
  }
  if (lastIndex < text.length) parts.push(renderSlice(lastIndex, text.length))
  return parts
}
