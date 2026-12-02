// @scope.file app.utils.room_message_link
// @hash sha256:c5623a252000fcc2
// @ref default sdk.messages.room_authority sha256:24f2bb357b1444bb
// @ref default sdk.utils.room_message_link sha256:8bc1d1320e95c75d
// Gate and build shareable MUC message links only for public, confirmed, non-retracted groupchat messages in MAM-capable rooms with a valid moderation stanza ID, swallowing invalid cached identities so rendering never fails.

import { buildRoomMessageLink, getRoomModerationId, type BaseMessage, type RoomMessage } from '@fluux/sdk'

/** Only public, confirmed room messages in an archived room can be linked. */
export function roomMessageLinkFor(message: BaseMessage, supportsMAM: boolean): string | undefined {
  if (message.type !== 'groupchat' || !supportsMAM || message.isRetracted || message.deliveryError) return undefined
  const roomMessage = message as RoomMessage
  if (roomMessage.isPrivate) return undefined
  const stanzaId = getRoomModerationId(roomMessage)
  if (!stanzaId) return undefined
  // Invalid cached identity must hide the action, never break message rendering.
  try { return buildRoomMessageLink(roomMessage.roomJid, stanzaId) }
  catch { return undefined }
}
