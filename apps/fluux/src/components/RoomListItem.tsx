// @scope.file app.components.room_list_item
// @hash sha256:498d7324f9cd3f5f
// Selectable list row for a server-admin MUC directory entry (AdminRoom), showing a room icon, name with JID fallback, and optional occupant count.
import { Hash, Users } from 'lucide-react'
import type { AdminRoom } from '@fluux/sdk'

interface RoomListItemProps {
  room: AdminRoom
  onSelect: (room: AdminRoom) => void
}

export function RoomListItem({
  room,
  onSelect,
}: RoomListItemProps) {
  return (
    <button
      type="button"
      onClick={() => onSelect(room)}
      className="w-full flex items-center gap-3 px-3 py-2 rounded-lg hover:bg-fluux-hover
                 transition-colors text-start"
    >
      {/* Room icon */}
      <div className="flex-shrink-0 size-8 rounded-xl bg-fluux-bg flex items-center justify-center">
        <Hash className="size-4 text-fluux-muted" />
      </div>

      {/* Room info */}
      <div className="flex-1 min-w-0">
        <p className="text-sm text-fluux-text truncate">
          {room.name || room.jid}
        </p>
        {room.name && (
          <p className="text-xs text-fluux-muted truncate">{room.jid}</p>
        )}
      </div>

      {/* Occupant count */}
      {room.occupants !== undefined && (
        <div className="flex items-center gap-1 text-xs text-fluux-muted">
          <Users className="size-3.5" />
          <span>{room.occupants}</span>
        </div>
      )}
    </button>
  )
}
