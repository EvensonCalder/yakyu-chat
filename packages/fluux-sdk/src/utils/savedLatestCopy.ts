// @scope.file sdk.utils.saved_latest_copy
// @hash sha256:2fbf4d7cffde4e3d
// @ref default sdk.utils.retracted_identities sha256:795fc87b95ad4571
// @ref default sdk.utils.saved_message_builder sha256:7f077b587e708f24
// @ref default sdk.utils.saved_message_keys sha256:455679804e12917e
// @ref default sdk.utils.storage_scope sha256:c427c4508b0b188c
// Resolves the latest durable cache copy of saved message entries using shared saved-message identity checks and identifies saved entries whose original has been retracted in cache even after retraction-ledger rotation.

import * as messageCache from './messageCache'
import { buildSavedMessage } from './savedMessageBuilder'
import { sameSavedMessage } from './savedMessageKeys'
import { ensureRetractionLedger } from './retractedIdentities'
import { getStorageScopeJid } from './storageScope'
import type { Message } from '../core/types/chat'
import type { RoomMessage } from '../core/types/room'
import type { SavedMessage } from '../core/types/saved'

/**
 * The latest copy of a saved message this device holds in its durable cache, so
 * an edit or deletion received while the conversation was closed shows in the
 * Saved list. Only a copy that is the same message by the shared identity rules
 * counts; `undefined` when the cache holds none.
 */
export async function findLatestCopy(entry: SavedMessage, ownJid: string, scopeJid = getStorageScopeJid()): Promise<Message | RoomMessage | undefined> {
  const candidates: Array<Message | RoomMessage | null> = []
  try {
    if (entry.type === 'groupchat') {
      if (entry.stanzaId) candidates.push(await messageCache.getMessageByStanzaId('room', entry.conversationJid, entry.stanzaId, scopeJid))
      for (const reference of [entry.originId, entry.messageId]) {
        if (reference) candidates.push(await messageCache.getMessageByReference('room', entry.conversationJid, reference, entry.from, [], scopeJid))
      }
    } else {
      if (entry.stanzaId) candidates.push(await messageCache.getMessageByStanzaId('chat', entry.conversationJid, entry.stanzaId, scopeJid))
      for (const reference of [entry.originId, entry.messageId]) {
        if (reference) candidates.push(await messageCache.getMessageByReference('chat', entry.conversationJid, reference, scopeJid))
      }
    }
  } catch {
    return undefined
  }
  return candidates.find((message): message is Message | RoomMessage =>
    !!message && sameSavedMessage(buildSavedMessage(message, ownJid, 0), entry))
}

/**
 * The ids of saved entries whose original the durable cache already knows is
 * deleted (a retracted cached copy of the same message), even when the retraction
 * ledger (loaded asynchronously, and rotated) no longer holds that record. Reconcile
 * a fetched, notified or restored entry with these, so it loses its text.
 */
export async function cachedDeletions(entries: SavedMessage[], ownJid: string, scopeJid = getStorageScopeJid()): Promise<Set<string>> {
  await ensureRetractionLedger(scopeJid)
  const deleted = new Set<string>()
  for (const entry of entries) {
    if (entry.deleted) continue
    const copy = await findLatestCopy(entry, ownJid, scopeJid)
    if (copy?.isRetracted) deleted.add(entry.id)
  }
  return deleted
}
