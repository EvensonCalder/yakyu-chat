// @scope.file app.utils.room_counts
// @hash sha256:54edbe678ea12bda
// @ref default sdk.core.jid sha256:c00739073e04c890
// Compute and format MUC online and total member counts using bare-JID and nickname deduplication consistent with OccupantPanel, ensuring the sidebar, room header, and occupant list always report identical totals.

import { getBareJid, getUniqueOccupantCount, type Room } from '@fluux/sdk'

export interface RoomMemberCounts {
  /** Unique online occupants currently present in the room. */
  online: number
  /**
   * Total known members (online occupants + offline affiliated members).
   * Undefined when no affiliated member roster has been fetched for the room.
   */
  total?: number
}

/**
 * Compute online and (when known) total member counts for a room using the
 * same bare-JID / nickname deduplication as OccupantPanel so the sidebar,
 * room header member button, and occupant panel always agree.
 */
export function getRoomMemberCounts(
  room: Pick<Room, 'occupants' | 'affiliatedMembers'>,
): RoomMemberCounts {
  const online = getUniqueOccupantCount(room.occupants.values())
  const affiliated = room.affiliatedMembers
  if (!affiliated || affiliated.length === 0) {
    return { online }
  }

  const onlineJids = new Set<string>()
  const onlineNicks = new Set<string>()
  for (const occ of room.occupants.values()) {
    if (occ.jid) onlineJids.add(getBareJid(occ.jid).toLowerCase())
    if (occ.nick) onlineNicks.add(occ.nick.toLowerCase())
  }

  const seenOffline = new Set<string>()
  let offlineCount = 0
  for (const member of affiliated) {
    const bareJid = getBareJid(member.jid).toLowerCase()
    if (onlineJids.has(bareJid)) continue
    if (member.nick && onlineNicks.has(member.nick.toLowerCase())) continue
    if (seenOffline.has(bareJid)) continue
    seenOffline.add(bareJid)
    offlineCount++
  }

  return { online, total: online + offlineCount }
}

/** Format room member counts as `online/total` when total is known, else `online`. */
export function formatRoomMemberCount(counts: RoomMemberCounts): string {
  return counts.total !== undefined ? `${counts.online}/${counts.total}` : `${counts.online}`
}
