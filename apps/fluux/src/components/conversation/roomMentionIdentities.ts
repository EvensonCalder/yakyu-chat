// @scope.file app.components.conversation.room_mention_identities
// @hash sha256:bae153444e30acd4
// Module-level room mention identity cache keyed by account + room JID, isolated so logout and local-data wipe paths can clear cached room nick identities without importing the full RoomView component tree.
import type { RoomNickIdentity } from './roomSenderResolution'

export const roomMentionIdentities = new Map<string, Map<string, RoomNickIdentity>>()

export function clearRoomMentionIdentities(): void {
  roomMentionIdentities.clear()
}
