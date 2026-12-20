// @scope.file app.components.conversation.new_message_marker
// @hash sha256:56b3215506b146bc
// @ref default app.utils.format_unread_count sha256:9035c2d44f9f24da
// Renders the unread divider separating read and unread messages, with optional localized unread count formatting via shared formatUnreadCount. Supports a muted provisional state while a synced XEP-0490 read pointer is still unresolved against local history.

import type { Ref } from 'react'
import { useTranslation } from 'react-i18next'
import { formatUnreadCount } from '@/utils/formatUnreadCount'

/**
 * Displays an accent horizontal line with "New Messages" label.
 * Used to indicate where unread messages begin in the conversation.
 *
 * `provisional`: the position was derived from the local read pointer while a
 * synced XEP-0490 read position is still unresolved, so it renders muted until
 * that position can be ordered.
 *
 * `count`: how many messages sit under the divider. The divider is a real numeric surface, not just
 * a positional line. When provided it labels the count (e.g. "2 new messages"), through the same
 * shared `formatUnreadCount` every other unread surface uses. Undefined keeps the generic
 * "New messages" label.
 */
export function NewMessageMarker({ provisional = false, count, labelRef }: {
  provisional?: boolean
  count?: number
  labelRef?: Ref<HTMLSpanElement>
}) {
  const { t } = useTranslation()
  const color = provisional ? 'var(--fluux-text-muted)' : 'var(--fluux-text-self)'
  const label =
    count === undefined
      ? t('chat.newMessages')
      : t('chat.newMessagesCount', { count, displayCount: formatUnreadCount(count) })

  return (
    <div
      className="flex items-center gap-4 h-12"
      data-new-message-marker
      {...(provisional ? { 'data-provisional': 'true' } : {})}
    >
      <div className="flex-1 h-px" style={{ backgroundColor: color }} />
      <span ref={labelRef} className="text-xs font-semibold" style={{ color }}>
        {label}
      </span>
      <div className="flex-1 h-px" style={{ backgroundColor: color }} />
    </div>
  )
}
