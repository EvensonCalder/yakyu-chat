// @scope.file app.components.conversation.message_multi_select_context
// @hash sha256:a2bc12cea85ada7a
// @ref default app.components.conversation.forward_message_context sha256:085af31a6aca7704
// @ref default app.hooks.use_close_on_escape sha256:6d7893b1fc56e2ee
// @ref default app.utils.date_format sha256:1542069d6453934c
// @ref default app.utils.forward_message sha256:3994a709bdfa4668
// @ref default app.utils.copy_message_body sha256:989c9103a617269f
// @ref default app.utils.message_preview_text sha256:02f0ae01f817cd11
// @ref default app.utils.room_message_link sha256:c5623a252000fcc2
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.utils.room_message_link sha256:8bc1d1320e95c75d
// Conversation-scoped multi-select state and pure helpers for batch message copy, forward-target building, and chronological Shift-click range selection. Resets automatically on conversation switches and Escape.

import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { format } from 'date-fns'
import type { TFunction } from 'i18next'
import { getBareJid, type Message, type RoomMessage } from '@fluux/sdk'
import { useCloseOnEscape } from '@/hooks/useCloseOnEscape'
import { formatDateHeader } from '@/utils/dateFormat'
import { roomMessageLinkFor } from '@/utils/roomMessageLink'
import {
  forwardSourceIds,
  forwardableText,
  forwardedCopyFallbackRange,
  forwardFallbackRange,
  withoutForwardFallback,
} from '@/utils/forwardMessage'
import { deriveCopyBody } from '@/utils/copyMessageBody'
import { isUndecryptedMessage } from '@/utils/messagePreviewText'
import type { ForwardTarget } from './forwardMessageContext'

export interface SelectableMessageEntry {
  rowId: string
  message: Message | RoomMessage
  senderName: string
  timestamp: Date
  copyBody: string
  canDelete: boolean
  deleteMessage: () => Promise<void>
  forwardTarget?: ForwardTarget
}

export interface MessageMultiSelectContextValue {
  isActive: boolean
  selectedIds: ReadonlySet<string>
  enter: (rowId: string) => void
  toggle: (rowId: string, shiftKey?: boolean) => void
  exit: () => void
}

const MessageMultiSelectContext = createContext<MessageMultiSelectContextValue | null>(null)

function forwardedFileName(attachment: NonNullable<Message['attachment']>): string {
  const name = attachment.name?.trim()
  if (name) return name
  try {
    const segment = new URL(attachment.url).pathname.split('/').pop()
    if (segment) return decodeURIComponent(segment)
  } catch { /* fall through */ }
  return attachment.url
}

/** Build the same ForwardTarget payload used by single-message forwarding so batch forwarding keeps identical E2EE, link, quote, and attachment semantics. */
export function buildForwardTargetForMessage(
  message: Message | RoomMessage,
  senderName: string,
  supportsMAM = false,
): ForwardTarget | undefined {
  const isUndecrypted = isUndecryptedMessage(message)
  const readable = !message.isRetracted && !isUndecrypted && !message.unsupportedEncryption
  const messageLink = roomMessageLinkFor(message, supportsMAM)
  const copyShown = !!message.forwarded && readable
  const hideCopyQuote = copyShown && !!forwardedCopyFallbackRange(message)
  const hideForwardFallback = !!forwardFallbackRange(message.references)
  const shownBody = hideCopyQuote
    ? withoutForwardFallback(message, undefined, true).body
    : hideForwardFallback
      ? withoutForwardFallback(message, undefined, false).body
      : message.body
  const forwardAttachment = readable && !message.deliveryError ? message.attachment : undefined
  const fileName = forwardAttachment ? forwardedFileName(forwardAttachment) : ''
  const sourceText = readable ? (copyShown ? forwardableText(shownBody, message.forwarded) : message.body) : ''
  const forwardText = sourceText.trim() ? sourceText : fileName
  const quotable = !!forwardText.trim()
  const directForward = message.type === 'chat' && quotable && !message.deliveryError
  if (!messageLink && !directForward) return undefined

  return {
    ...(messageLink && { link: messageLink }),
    ...(forwardAttachment && { attachment: forwardAttachment }),
    ...(quotable && {
      quote: {
        author: message.isOutgoing
          ? senderName
          : message.type === 'groupchat'
            ? (message.from.split('/').slice(1).join('/') || getBareJid(message.from))
            : getBareJid(message.from),
        text: forwardText,
        ...(message.type === 'groupchat' && { from: message.from }),
        ...(directForward && { from: getBareJid(message.from) }),
        type: message.type,
        timestamp: message.timestamp.getTime(),
        ...forwardSourceIds(message, message.type === 'groupchat' ? getBareJid(message.from) : undefined),
        ...(message.securityContext && { fromEncrypted: true }),
      },
    }),
  }
}

/** Format selected messages chronologically as `[time] Sender: body` (including date when entries span multiple days). */
export function formatMessagesForMultiCopy(
  entries: readonly Pick<SelectableMessageEntry, 'senderName' | 'timestamp' | 'copyBody'>[],
  formatTime: (date: Date) => string,
  t: TFunction,
  language: string,
): string {
  if (entries.length === 0) return ''
  const days = new Set(entries.map((entry) => format(entry.timestamp, 'yyyy-MM-dd')))
  const includeDate = days.size > 1
  return entries
    .map((entry) => {
      const time = formatTime(entry.timestamp)
      const stamp = includeDate
        ? `${formatDateHeader(format(entry.timestamp, 'yyyy-MM-dd'), t, language)} ${time}`
        : time
      return `[${stamp}] ${entry.senderName}: ${entry.copyBody}`
    })
    .join('\n')
}

/** Compute the copy text for a message row, falling back to attachment name if the body is empty. */
export function multiSelectCopyBody(message: Message | RoomMessage, t: TFunction): string {
  const body = deriveCopyBody(message, t)
  if (body) return body
  if (message.attachment) return forwardedFileName(message.attachment)
  return ''
}

export function MessageMultiSelectProvider({
  conversationId,
  orderedRowIds,
  children,
}: {
  conversationId: string
  orderedRowIds: readonly string[]
  children: ReactNode
}) {
  const [state, setState] = useState<{ conversationId: string; active: boolean; selected: ReadonlySet<string> }>({
    conversationId,
    active: false,
    selected: new Set(),
  })
  const anchorRef = useRef<string | null>(null)
  const orderedRef = useRef(orderedRowIds)
  useLayoutEffect(() => {
    orderedRef.current = orderedRowIds
  }, [orderedRowIds])

  // Reset automatically whenever the conversation changes.
  const isActive = state.active && state.conversationId === conversationId
  const selectedIds = useMemo(
    () => (isActive ? state.selected : new Set<string>()),
    [isActive, state.selected],
  )

  useEffect(() => {
    anchorRef.current = null
    setState({ conversationId, active: false, selected: new Set() })
  }, [conversationId])

  const exit = useCallback(() => {
    anchorRef.current = null
    setState({ conversationId, active: false, selected: new Set() })
  }, [conversationId])

  useCloseOnEscape(exit, isActive)

  const enter = useCallback((rowId: string) => {
    anchorRef.current = rowId
    setState({ conversationId, active: true, selected: new Set([rowId]) })
  }, [conversationId])

  const toggle = useCallback((rowId: string, shiftKey = false) => {
    setState((prev) => {
      const base = prev.conversationId === conversationId && prev.active ? new Set(prev.selected) : new Set<string>()
      const ordered = orderedRef.current
      if (shiftKey && anchorRef.current && anchorRef.current !== rowId) {
        const start = ordered.indexOf(anchorRef.current)
        const end = ordered.indexOf(rowId)
        if (start !== -1 && end !== -1) {
          const lo = Math.min(start, end)
          const hi = Math.max(start, end)
          const shouldSelect = !base.has(rowId)
          for (let i = lo; i <= hi; i++) {
            if (shouldSelect) base.add(ordered[i])
            else base.delete(ordered[i])
          }
          anchorRef.current = rowId
          return { conversationId, active: true, selected: base }
        }
      }
      if (base.has(rowId)) base.delete(rowId)
      else base.add(rowId)
      anchorRef.current = rowId
      return { conversationId, active: true, selected: base }
    })
  }, [conversationId])

  const value = useMemo<MessageMultiSelectContextValue>(
    () => ({ isActive, selectedIds, enter, toggle, exit }),
    [isActive, selectedIds, enter, toggle, exit],
  )

  return (
    <MessageMultiSelectContext.Provider value={value}>
      {children}
    </MessageMultiSelectContext.Provider>
  )
}

export function useMessageMultiSelect(): MessageMultiSelectContextValue | null {
  return useContext(MessageMultiSelectContext)
}
