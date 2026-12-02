// @scope.file app.utils.room_typing
// @hash sha256:9c772cef331e56e4
// @ref default sdk.stores.ignore_store sha256:8f4c4896b2649d74
// Filter a room's live typing nicknames for sidebar display by excluding ignored users (matching RoomView) and the user's own nickname while preserving arrival order.

import { isMessageFromIgnoredUser, type Room } from '@fluux/sdk'
import type { IgnoredUser } from '@fluux/sdk/stores'

/**
 * Nicknames to display as "typing" on a room's sidebar row, with the user's own
 * nick and any ignored users removed. Order-preserving. Returns [] when none apply.
 *
 * Mirrors the ignore filter RoomView applies to its live typing indicator so the
 * sidebar and the open room agree on who counts as typing, and additionally
 * excludes the user's own nick (RoomView's live filter does not) — you never
 * surface your own composing on your own row.
 */
export function visibleRoomTypingNicks(room: Room, ignoredForRoom: IgnoredUser[]): string[] {
  if (!room.typingUsers || room.typingUsers.size === 0) return []
  const own = room.nickname
  const cache = room.nickToJidCache
  return Array.from(room.typingUsers).filter(
    (nick) => nick !== own && !isMessageFromIgnoredUser(ignoredForRoom, { nick }, cache),
  )
}
