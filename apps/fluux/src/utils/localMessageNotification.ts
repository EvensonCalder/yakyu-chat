// @scope.file app.utils.local_message_notification
// @hash sha256:efa91e52ae677d9a
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.utils.format_unread_count sha256:9035c2d44f9f24da
// @ref default app.utils.message_preview_text sha256:02f0ae01f817cd11
// @ref default app.utils.sw_messages sha256:99d87274fa8b19f9
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.utils.notification_message sha256:ba609246f9096aa1
// Builds localized chat and room notification titles/bodies (including web coalesced summaries), OS-specific room-first alert titles, and structured native communication metadata without parsing rendered titles.
import { getLocalPart, isNotificationMessageReady } from '@fluux/sdk'
import type { Conversation, Message, Room, RoomMessage } from '@fluux/sdk'
import { formatLocalizedPreview } from './messagePreviewText'
import { formatUnreadCount } from './formatUnreadCount'
import { newMessagesText } from './swMessages'
import type { CommunicationMetadata } from './nativeNotification'
import { communicationAvailable } from '@/platform'

export type LocalMessageNotification =
  | { kind: 'chat'; entity: Conversation; message: Message }
  | { kind: 'room'; entity: Room; message: RoomMessage }

type Translate = Parameters<typeof formatLocalizedPreview>[1]

/** Local message text policy: docs/NOTIFICATION_CONTENT.md and its shared native/TS fixtures. */
export function buildLocalMessageNotification(target: LocalMessageNotification, t: Translate, language: string, web: boolean, count = target.entity.unreadCount) {
  if (!isNotificationMessageReady(target.message)) return undefined
  const preview = formatLocalizedPreview(target.message, t)
  if (!preview.trim()) return undefined
  const coalesced = count > 1
  const isSummary = web && coalesced
  const baseTitle = target.kind === 'chat'
    ? target.entity.name || getLocalPart(target.message.from)
    : target.entity.name
  const title = target.kind === 'chat'
    ? !web && coalesced ? `${baseTitle} (${formatUnreadCount(count)})` : baseTitle
    : isSummary ? baseTitle : `${target.message.nick} @ ${baseTitle}`
  return {
    title,
    body: isSummary ? newMessagesText(language, count) : preview,
    isSummary,
    navType: target.kind === 'chat' ? 'conversation' as const : 'room' as const,
    navTarget: target.kind === 'chat' ? target.entity.id : target.entity.jid,
    messageId: target.message.id,
    count,
  }
}

/** FLM-431: room-first titles only at the selected ordinary system-alert boundaries.
 * The notification plugin has no iOS subtitle field. In-app banners stay unchanged;
 * successful macOS communication enrichment still uses the system's presentation.
 */
export function systemMessageNotificationTitle(
  target: LocalMessageNotification, fallback: string, os: string,
): string {
  if (target.kind !== 'room' || (os !== 'ios' && os !== 'macos')) return fallback
  return target.message.nick ? `${target.entity.name} — ${target.message.nick}` : target.entity.name
}

/** Issue #1386: structured native metadata, never parsed from the composed title. */
export function communicationMetadata(target: LocalMessageNotification): CommunicationMetadata | undefined {
  if (!communicationAvailable()) return undefined
  if (target.kind === 'chat') return {
    senderId: target.entity.id,
    senderName: target.entity.name || getLocalPart(target.message.from),
  }
  // Occupancy is the same last-known set used by iOS. Unknown sender/self means native fallback.
  return {
    senderId: target.message.occupantId || target.entity.occupants.get(target.message.nick)?.occupantId || target.message.nick,
    senderName: target.message.nick,
    senderNick: target.message.nick,
    participantIds: Object.fromEntries([...target.entity.occupants.values()].map(occupant => [occupant.nick, occupant.occupantId || occupant.nick])),
    roomName: target.entity.name,
    ownNick: target.entity.nickname,
    participants: [...target.entity.occupants.values()].map(occupant => occupant.nick),
  }
}
