// @scope.file app.components.room_info_modal
// @hash sha256:91660ec6744c0ad9
// @ref default app.accounts.room_open_pgp_preference sha256:28a0b8477dcf0507
// @ref default app.utils.message_styles sha256:838bbef76bacc96c
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// Member-accessible room details dialog displaying avatar, JID, per-room OpenPGP encryption setting, and linkified topic. Clamps long topics to six lines with sticky overflow detection (measured only while collapsed) so expanding does not hide the Show less toggle.
import { useState, useRef, useLayoutEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronDown, ChevronUp } from 'lucide-react'
import type { Room } from '@fluux/sdk'
import { useSDKStores } from '@fluux/sdk'
import { useRoomRequiresOpenPgp } from '@/accounts/roomOpenPgpPreference'
import { ModalShell } from './ModalShell'
import { RoomAvatar } from './RoomAvatar'
import { RoomOpenPgpSetting } from './RoomOpenPgpSetting'
import { renderTextWithLinks } from '@/utils/messageStyles'

interface RoomInfoModalProps {
  room: Room
  onClose: () => void
}

/**
 * Room details for any member: avatar, name (modal title), JID, OpenPGP setting, and
 * the full topic/description (`room.subject`). Long topics collapse to six lines
 * behind a Show more / Show less toggle. Kept independent of the message-list
 * collapse machinery (which needs a messageId + width context) so it stays
 * self-contained and testable.
 */
export function RoomInfoModal({ room, onClose }: RoomInfoModalProps) {
  const { captureAccountScope } = useSDKStores()
  const requiresOpenPgp = useRoomRequiresOpenPgp(captureAccountScope().jid, room.jid)
  return (
    <ModalShell
      title={room.name}
      dialogLabel={room.name || room.jid}
      onClose={onClose}
      width="max-w-md"
      panelClassName="max-h-[80vh] flex flex-col"
      // Land focus on the panel; Tab reaches the room encryption switch and topic links.
      initialFocus="panel"
    >
      {/* Reserve the custom scrollbar even when content fits; WebKit can otherwise narrow the scrollport on expansion. */}
      <div data-testid="room-info-scroll-body" className="p-4 flex flex-col gap-4 flex-1 min-h-0 overflow-y-scroll overscroll-auto">
        {/* Identity — centered hero (the name is the modal title above) */}
        <div className="flex flex-col items-center gap-2 text-center">
          <RoomAvatar identifier={room.jid} name={room.name} avatarUrl={room.avatar} size="xl" />
          <p className="text-sm text-fluux-muted break-all select-text max-w-full">{room.jid}</p>
        </div>

        {(requiresOpenPgp || room.joined) && <RoomOpenPgpSetting key={room.jid} roomJid={room.jid} />}

        {/* Topic — only when set */}
        {room.subject?.trim() && <RoomTopic subject={room.subject} />}
      </div>
    </ModalShell>
  )
}

function RoomTopic({ subject }: { subject: string }) {
  const { t } = useTranslation()
  const topicRef = useRef<HTMLDivElement>(null)
  const [expanded, setExpanded] = useState(false)
  const [overflowing, setOverflowing] = useState(false)

  // Measure only while collapsed; when expanded the clamp is off so scrollHeight
  // would equal clientHeight. Keeping `overflowing` sticky preserves the toggle.
  useLayoutEffect(() => {
    const el = topicRef.current
    if (!el || expanded) return
    setOverflowing(el.scrollHeight > el.clientHeight + 1)
  }, [subject, expanded])

  return (
    <div className="flex flex-col gap-1">
      <span className="text-xs font-semibold uppercase tracking-wide text-fluux-muted">
        {t('rooms.topic')}
      </span>
      <div
        ref={topicRef}
        className={`text-sm text-fluux-text whitespace-pre-wrap break-words ${expanded ? '' : 'line-clamp-6'}`}
      >
        {renderTextWithLinks(subject)}
      </div>
      {overflowing && (
        <button
          type="button"
          onClick={() => setExpanded(v => !v)}
          className="flex items-center gap-1 mt-1 text-sm text-fluux-muted hover:text-fluux-text transition-colors select-none self-start"
        >
          {expanded ? (
            <><ChevronUp className="size-4" />{t('chat.showLess')}</>
          ) : (
            <><ChevronDown className="size-4" />{t('chat.showMore')}</>
          )}
        </button>
      )}
    </div>
  )
}
