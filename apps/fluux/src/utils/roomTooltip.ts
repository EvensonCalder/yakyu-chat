// @scope.file app.utils.room_tooltip
// @hash sha256:3f7a29d82d09947b
// @ref default sdk.core.jid sha256:c00739073e04c890
// Format localized tooltip text for a sidebar room row reflecting joining state, unjoined double-click hint, or deduplicated occupant count paired with the user's room nickname.

import { getUniqueOccupantCount, type Room } from '@fluux/sdk'

type TranslateFn = (key: string, options?: Record<string, unknown>) => string

export type RoomTooltipRoom = Pick<Room, 'joined' | 'isJoining' | 'occupants' | 'nickname'>

export function roomTooltip(room: RoomTooltipRoom, t: TranslateFn): string {
  if (room.isJoining) return t('rooms.joining')
  if (!room.joined) return t('rooms.doubleClickToJoin')

  const userCount = getUniqueOccupantCount(room.occupants.values())
  const userText = `${userCount} ${userCount === 1 ? t('rooms.user') : t('rooms.users')}`
  return room.nickname ? `${userText} • ${room.nickname}` : userText
}
