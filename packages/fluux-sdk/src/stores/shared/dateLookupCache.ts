// @scope.file sdk.stores.shared.date_lookup_cache
// @hash sha256:bb18d2846ff4edb0
// @ref default sdk.stores.shared.mam_gap sha256:cc78958bdf71e01d
// @ref default sdk.utils.search_index sha256:23f1b0fe31bdcf55
// @ref default sdk.utils.storage_scope sha256:c427c4508b0b188c
// Persists a detached date-lookup archive page to IndexedDB and the search index without attaching it to the open timeline, splitting or forming surrounding history gaps from adjacent cached neighbors. Rejects noLocalStore rows and aborts if the account scope or entity becomes stale mid-flight.

import type { GapInterval, Message, RoomMessage } from '../../core/types'
import { isNoLocalStore } from '../../core/types/message-internal'
import * as cache from '../../utils/messageCache'
import { indexMessages } from '../../utils/searchIndex'
import { captureStorageScope } from '../../utils/storageScope'
import { splitGapsAroundDatePage, type GapList } from './mamGap'

/** Store a detached date page without attaching it to the currently open timeline. */
export async function saveDateLookupPage(
  kind: 'chat' | 'room',
  id: string,
  messages: (Message | RoomMessage)[],
  reachesLive: boolean,
  isCurrent: () => boolean,
  updateGaps: (transition: (held: GapList) => GapList) => void,
  writeRows: () => Promise<boolean>,
  scope = captureStorageScope(),
): Promise<boolean> {
  const stillCurrent = () => scope.isCurrent() && isCurrent()
  const first = messages[0]
  const last = messages.at(-1)
  if (!first || !last) return true
  // A no-store row cannot be made a durable landing target.
  if (messages.some(isNoLocalStore) || !stillCurrent()) return false
  const [older, newer, identities] = await Promise.all([
    cache.readMessages(kind, id, { before: first.timestamp, limit: 1 }, scope.jid),
    cache.readMessages(kind, id, { after: last.timestamp, limit: 1 }, scope.jid),
    // Match the same identity tiers as a cache upsert, including a sender's
    // optimistic copy that has not received its archive ID yet.
    cache.resolveMessagesForIndex(first === last ? [first] : [first, last], scope.jid).catch(() => null),
  ])
  if (older.status !== 'ok' || newer.status !== 'ok' || !identities || !stillCurrent()) return false
  const heldFirst = identities[0]?.cached
  const heldLast = identities.at(-1)?.cached
  const lower = older.value.at(-1)
  const upper = newer.value[0]
  const gaps: GapInterval[] = []
  if (lower && !heldFirst) gaps.push({ start: +lower.timestamp, end: +first.timestamp, startId: lower.stanzaId, endId: first.stanzaId })
  if (!heldLast && !reachesLive) gaps.push({ start: +last.timestamp, end: upper && +upper.timestamp, startId: last.stanzaId, endId: upper?.stanzaId })
  // Record a seam before exposing its rows in the cache. A failed write can
  // leave a conservative gap, never a false claim of adjacent history.
  if (gaps.length > 0) updateGaps(held => [...held, ...gaps])
  if (!stillCurrent() || !await writeRows() || !stillCurrent()) return false
  // Only a durable page can fill part of a previously recorded gap.
  updateGaps(held => splitGapsAroundDatePage(held, first, last))
  void indexMessages(messages, {}, scope.jid).catch(error => console.warn('[searchIndex] Date lookup indexing failed:', error))
  return true
}
