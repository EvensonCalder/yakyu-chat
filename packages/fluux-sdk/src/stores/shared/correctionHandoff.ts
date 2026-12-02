// @scope.file sdk.stores.shared.correction_handoff
// @hash sha256:4b32fdc8530f58ab
// @ref default sdk.core.types.message_internal sha256:22cd81f092272c6e
// @ref default sdk.messages.identity sha256:73f8b6573882476f
// @ref default sdk.messages.room_authority sha256:24f2bb357b1444bb
// @ref default sdk.utils.moderation sha256:6c7dbeba89c352aa
// @ref default sdk.utils.storage_scope sha256:c427c4508b0b188c
// Reconciles XEP-0308 message corrections and retractions across resident rows, cached history slices, and detached room quote previews while validating author identity and archive conflicts. Preserves resident row references and identity keys when hydration produces no effective content change.

import type { RoomMessage } from '../../core/types/room'
import type { SDKEvents } from '../../core/types/sdk-events'
import { roomStanzaIdsMergeable } from '../../utils/roomStanzaId'
import { resolveCorrectionUpdates, type StoredMessage, type StoredRoomMessage } from '../../core/types/message-internal'
import { archiveIdentityConflict, chatArchiveConflict, CHAT_SCOPE, chatMessageAuthor, identityKeys, roomMessageAuthor, roomScope, sameLogicalMessage } from '../../utils/messageIdentity'
import { reconcileHistoryMessages } from '../../utils/messageCache'
import { getStorageScopeJid } from '../../utils/storageScope'
import { moderationMetadata } from '../../utils/moderation'

export type Row = StoredMessage | StoredRoomMessage

export function matchesCorrectionTarget(held: Row, incoming: Row): boolean {
  if (held.type !== incoming.type || (held.type === 'chat' ? chatArchiveConflict : archiveIdentityConflict)(held, incoming)) return false
  const actor = { actorJid: incoming.from, actorOccupantId: incoming.type === 'groupchat' ? incoming.occupantId : undefined }
  if (held.type === 'chat' && incoming.type === 'chat') {
    return held.conversationId === incoming.conversationId && chatMessageAuthor(held, actor) && sameLogicalMessage(CHAT_SCOPE, held, incoming)
  }
  return held.type === 'groupchat' && incoming.type === 'groupchat' && held.roomJid === incoming.roomJid &&
    roomStanzaIdsMergeable(held, incoming) && roomMessageAuthor(held, actor) && sameLogicalMessage(roomScope(held.roomJid), held, incoming)
}

export function reconcileCorrectionHandoff<T extends Row>(held: T | undefined, incoming: T, scope: string | null): T | undefined {
  if (!held || !matchesCorrectionTarget(held, incoming)) return undefined
  const updates = resolveCorrectionUpdates(held, {
    body: incoming.body,
    references: incoming.references,
    forwarded: incoming.forwarded,
    isEdited: incoming.isEdited,
    originalBody: incoming.originalBody,
    attachment: incoming.attachment,
    encryptedPayload: incoming.encryptedPayload,
    contentAvailability: incoming.contentAvailability,
    unsupportedEncryption: incoming.unsupportedEncryption,
    securityContext: incoming.securityContext,
    correctionTimestamp: incoming.correctionTimestamp,
    correctionTimestampSource: incoming.correctionTimestampSource,
    correctionRevision: incoming.correctionRevision,
    correctionAlternatives: incoming.correctionAlternatives,
    correctionStanzaIds: incoming.correctionStanzaIds,
    correctionHandoff: incoming.correctionHandoff,
    contentRecovery: incoming.contentRecovery,
    liveCorrection: incoming.liveCorrection,
  }, scope)
  const result = {
    ...held,
    ...updates,
    ...(incoming.isRetracted && {
      isRetracted: true,
      retractedAt: held.retractedAt ?? incoming.retractedAt,
      ...moderationMetadata(incoming),
    }),
  }
  return result.isRetracted ? {
    ...result, body: '', references: undefined, forwarded: undefined, originalBody: undefined, attachment: undefined,
    linkPreview: undefined, poll: undefined, pollClosed: undefined,
    encryptedPayload: undefined, contentAvailability: undefined, unsupportedEncryption: undefined, correctionAlternatives: undefined,
  } : result
}

/** Reconcile duplicate cache rows without replacing resident reactions or message identity. */
export function reconcileCachedCorrections<T extends Row>(resident: T[], cached: readonly T[], scope: string | null): T[] {
  let messages = resident
  let byIdentity: Map<string, number[]> | undefined
  for (const incoming of cached) {
    if (!incoming.isEdited && !incoming.isRetracted && !incoming.correctionStanzaIds?.length) continue
    if (!byIdentity) {
      byIdentity = new Map()
      // Handoffs preserve resident identity; this index stays valid as content changes.
      for (const [index, row] of resident.entries()) {
        for (const key of identityKeys(row.type === 'chat' ? CHAT_SCOPE : roomScope(row.roomJid), row)) {
          const bucket = byIdentity.get(key)
          if (bucket) bucket.push(index)
          else byIdentity.set(key, [index])
        }
      }
    }
    const candidates = new Set<number>()
    for (const key of identityKeys(incoming.type === 'chat' ? CHAT_SCOPE : roomScope(incoming.roomJid), incoming)) {
      for (const index of byIdentity.get(key) ?? []) candidates.add(index)
    }
    for (const index of [...candidates].sort((a, b) => a - b)) {
      const held = messages[index]
      const updated = reconcileCorrectionHandoff(held, incoming, scope)
      if (!updated) continue
      const next = updated
      // Metadata unions can allocate equivalent arrays; unchanged hydration keeps row references.
      const unchanged = (Object.keys(next) as (keyof T)[]).every(key =>
        key === 'correctionRevision' || key === 'correctionStanzaIds' || key === 'correctionAlternatives'
          ? JSON.stringify(next[key]) === JSON.stringify(held[key])
          : next[key] === held[key]
      )
      if (unchanged) continue
      if (messages === resident) messages = [...resident]
      messages[index] = next
    }
  }
  return messages
}

export async function refreshCachedCorrections<T extends Row>(
  cached: T[], isCurrent: () => boolean, scope: string | null = getStorageScopeJid(),
): Promise<T[]> {
  if (!cached.length || !isCurrent()) return []
  const refreshed = cached[0].type === 'chat'
    ? await reconcileHistoryMessages('chat', cached as StoredMessage[], () => [], scope)
    : await reconcileHistoryMessages('room', cached as StoredRoomMessage[], () => [], scope)
  return isCurrent() ? reconcileCachedCorrections(cached, refreshed as T[], scope) : []
}

/** Project onto a detached quote only after the reader resolves the canonical target. */
export function applyRoomMessagePreviewUpdate(
  message: RoomMessage,
  event: SDKEvents['room:message-updated'] | SDKEvents['room:retraction-pending'],
  account: string,
  canonicalTarget: RoomMessage,
): RoomMessage {
  if (message.isRetracted || event.roomJid !== message.roomJid) return message
  if (!matchesCorrectionTarget(message, canonicalTarget)) return message
  const actor = 'updates' in event ? event.correctionActor
    : { actorJid: event.actorJid, actorOccupantId: event.actorOccupantId }
  if (actor && !roomMessageAuthor(message, actor)) return message
  const updates = 'updates' in event ? event.updates : { isRetracted: true }
  return reconcileCorrectionHandoff(message, { ...message, ...updates }, account) ?? message
}
