// @scope.file app.components.room_bulk_moderation
// @hash sha256:ba8f34c8f18533df
// @ref default app.components.conversation.room_sender_resolution sha256:7b42b41c0fe6afb5
// Pure eligibility predicates (canBulkModerate, bulkModerationCandidates) for XEP-0425 bulk MUC moderation gating on joined non-IRC-gateway rooms with moderator role and server support. Deduplicates by and strictly requires server-assigned stanzaId (never client IDs, per XEP-0425 §3.1) while excluding outgoing, private, retracted, system, and non-moderatable messages.
import type { ContactIdentity, Room, RoomMessage } from '@fluux/sdk'
import { resolveRoomSender } from './conversation/roomSenderResolution'

const EMPTY_CONTACTS: ReadonlyMap<string, ContactIdentity> = new Map()

export function canBulkModerate(room: Room): boolean {
  return room.joined && !room.isIrcGateway && room.supportsModeration !== false
    && room.occupants.get(room.nickname)?.role === 'moderator'
}

export function bulkModerationCandidates(room: Room, messages: readonly RoomMessage[]): RoomMessage[] {
  if (!canBulkModerate(room)) return []
  const seen = new Set<string>()
  const self = room.occupants.get(room.nickname)
  return messages.filter(message => {
    // A moderation request must name the room's server-assigned stanza ID,
    // never a client ID that another occupant can reuse (XEP-0425 §3.1).
    if (message.roomJid !== room.jid || !message.stanzaId || message.isOutgoing
      || message.isPrivate || message.isRetracted || message.systemEvent
      || seen.has(message.stanzaId)) return false
    if (!resolveRoomSender(message, room, EMPTY_CONTACTS, self).canModerate) return false
    seen.add(message.stanzaId)
    return true
  })
}
