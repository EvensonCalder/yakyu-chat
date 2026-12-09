// @scope.file sdk.utils.notification_message
// @hash sha256:ba609246f9096aa1
// @ref default sdk.messages.identity sha256:73f8b6573882476f
// @ref default sdk.stores.shared.last_message_utils sha256:6d2c081e359e7247
// @ref default sdk.stores.shared.read_state sha256:9604ab41e6ffa992
// @ref default sdk.utils.message_cache sha256:ed33eca78c922179
// @ref default sdk.utils.moderation sha256:6c7dbeba89c352aa
// @ref default sdk.utils.storage_scope sha256:c427c4508b0b188c
// Evaluates whether an observed message is safe and unread for notification display and resolves its latest copy across resident stores, previews, and IndexedDB cache under storage-scope guards without triggering history replay.

import type { Message, RoomMessage } from '../core/types'
import { chatStore } from '../stores/chatStore'
import { roomStore } from '../stores/roomStore'
import { isPreviewableMessage } from '../stores/shared/lastMessageUtils'
import { exactPosition, isAfterBoundary } from '../stores/shared/readState'
import type { ReadPointer } from '../core/types/readState'
import { isSpamModerated } from './moderation'
import { archiveIdentityConflict, findChatMessageIndex, roomScope, sameLogicalMessage, selectRoomMergeTargets } from './messageIdentity'
import { getMessage, getMessageByReference, isMessageCacheAvailable } from './messageCache'
import { captureStorageScope } from './storageScope'

type NotificationStores = { chatStore: Pick<typeof chatStore, 'getState'>; roomStore: Pick<typeof roomStore, 'getState'> }
type NotificationResolution = NotificationStores & { scope: ReturnType<typeof captureStorageScope> }
const defaultStores = { chatStore, roomStore }

export function isNotificationMessageReady(message: Parameters<typeof isPreviewableMessage>[0] & Pick<Message, 'encryptedPayload' | 'securityContext'>): boolean {
  return !message.encryptedPayload && !message.securityContext?.failureReason &&
    message.securityContext?.trust !== 'rejected' && !isSpamModerated(message) && isPreviewableMessage(message)
}

/** Whether an observed arrival remains after the read boundary, including imprecise legacy floors. */
export function isNotificationMessageUnread(message: Message | RoomMessage, pointer: ReadPointer | undefined): boolean {
  return !pointer || isAfterBoundary(exactPosition(message, message.type === 'groupchat' ? 'room' : 'chat'), pointer.order)
}

export function findNotificationMessage<T extends Message | RoomMessage>(reference: T, candidates: readonly T[]): T | undefined {
  if (reference.type === 'groupchat') {
    const scope = roomScope(reference.roomJid)
    // A preview can duplicate a resident row; duplicate candidates are not distinct deliveries.
    const copies = new Map<string, T>()
    for (const candidate of candidates) {
      if (!sameLogicalMessage(scope, reference, candidate) || archiveIdentityConflict(reference, candidate)) continue
      const room = candidate as RoomMessage
      const key = JSON.stringify([room.id, room.from, room.stanzaId, room.originId, room.occupantId, room.receivedAt?.getTime(), room.timestamp.getTime()])
      if (!copies.has(key)) copies.set(key, candidate)
    }
    return selectRoomMergeTargets(scope, reference, [...copies.values()])[0]
  }
  return candidates[findChatMessageIndex(candidates, reference)]
}

/** Current in-memory copy, including previews for conversations outside the resident window. */
export function residentNotificationMessage<T extends Message | RoomMessage>(reference: T, stores: NotificationStores = defaultStores): T | undefined {
  if (reference.type === 'groupchat') {
    const state = stores.roomStore.getState()
    const preview = state.rooms.get(reference.roomJid)?.lastMessage
    return findNotificationMessage(reference, [
      ...(state.messages.get(reference.roomJid) ?? []), ...(preview ? [preview] : []),
    ] as T[])
  }
  const state = stores.chatStore.getState()
  const preview = state.conversations.get(reference.conversationId)?.lastMessage
  return findNotificationMessage(reference, [
    ...(state.messages.get(reference.conversationId) ?? []), ...(preview ? [preview] : []),
  ] as T[])
}

/** Resolve the latest copy of an observed arrival without loading or replaying its history window. */
export function resolveNotificationMessage(reference: Message, options?: NotificationResolution): Promise<Message | undefined>
export function resolveNotificationMessage(reference: RoomMessage, options?: NotificationResolution): Promise<RoomMessage | undefined>
export function resolveNotificationMessage(reference: Message | RoomMessage, options?: NotificationResolution): Promise<Message | RoomMessage | undefined>
export async function resolveNotificationMessage(reference: Message | RoomMessage, options?: NotificationResolution): Promise<Message | RoomMessage | undefined> {
  const scope = options?.scope ?? captureStorageScope()
  if (!scope.isCurrent()) return undefined
  const stores = options ?? defaultStores
  const resident = residentNotificationMessage(reference, stores)
  if (resident) return resident
  let cached: Message | RoomMessage | null = null
  if (isMessageCacheAvailable()) {
    cached = reference.type === 'groupchat'
      ? reference.stanzaId
        ? await getMessageByReference('room', reference.roomJid, reference.stanzaId, reference.from, undefined, scope.jid)
        : await getMessage('room', reference.roomJid, reference.id, reference.from, reference.occupantId, scope.jid)
      : await getMessage('chat', reference.conversationId, reference.id, reference, scope.jid)
  }
  if (!scope.isCurrent()) return undefined
  const current = residentNotificationMessage(reference, stores)
  if (current) return current
  if (cached) return findNotificationMessage(reference, [cached])
  const arrived = reference.type === 'groupchat'
    ? stores.roomStore.getState().lastArrivedMessage.get(reference.roomJid)
    : stores.chatStore.getState().lastArrivedMessage.get(reference.conversationId)
  return arrived ? findNotificationMessage(reference, [arrived]) : undefined
}
