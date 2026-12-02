// @scope.file sdk.hooks.shared.create_continue_catch_up
// @hash sha256:6b58497b81015fba
// @ref default sdk.hooks.shared.capture_history_target sha256:bb3bfca194039bc5
// @ref default sdk.messages.timeline sha256:0cc0a8ec66974e6d
// @ref default sdk.stores.shared.mam_gap sha256:cc78958bdf71e01d
// @ref default sdk.utils.mam_catch_up_utils sha256:05d253b60a413a98
// Create the shared forward-catch-up (load missing messages) callback for 1:1 chats and MUC rooms using selectCatchUpQuery cursor policy. Paginates oldest-first to completion under the manual page cap while guarding against account switches, generation changes, and parked scroll windows.

/**
 * Shared utility for creating continueCatchUp callbacks.
 *
 * This factory generates the "Load missing messages" callback used by both
 * useChatActive and useRoomActive (the forward twin of
 * {@link ./createFetchOlderHistory!createFetchOlderHistory}), reducing code
 * duplication while allowing for store-specific customization.
 *
 * The callback fills the gap whose `start` it is given, or the newest recorded
 * gap when called without one. Cursor policy is {@link selectCatchUpQuery} —
 * the single shared FIRST-query policy for chat + room catch-up:
 * - gap with a seam startId → id-exact `after:` resume (immune to
 *   same-millisecond timestamp collisions; a purged anchor degrades via the
 *   item-not-found handling inside queryArchive/queryRoomArchive);
 * - gap with only a timestamp → `start: gapTs` (exact — the boundary message
 *   re-fetches and dedupes);
 * - no gap recorded → the newest cached message: id-exact `after:` when it
 *   carries an archive id, timestamp `start:` otherwise;
 * - a requested gap that is not recorded (already filled) → no query;
 * - no local edge at all → nothing to continue from (the initial catch-up
 *   path owns fetch-latest), so no query runs.
 *
 * Every query paginates oldest-first to completion under the manual cap
 * (MAM_ROOM_FORWARD_MAX_PAGES_MANUAL) — a deliberate user action should fill
 * the hole fully instead of silently stopping mid-gap.
 */

import { catchUpSeed } from '../../stores/shared/messageTimeline'
import type { ConnectionStatus, HistoryQueryState } from '../../core/types'
import type { ReadStateGeneration } from '../../core/types/readStateGeneration'
import type { StorageScope } from '../../utils/storageScope'
import { captureHistoryTarget } from './captureHistoryTarget'
import { findNewestGap, type GapList } from '../../stores/shared/mamGap'
import {
  selectCatchUpQuery,
  MAM_CACHE_LOAD_LIMIT,
  MAM_CATCHUP_FORWARD_MAX,
  MAM_ROOM_FORWARD_MAX_PAGES_MANUAL,
} from '../../utils/mamCatchUpUtils'

/**
 * Dependencies required to create the continueCatchUp callback.
 */
export interface ContinueCatchUpDeps {
  getConnectionStatus: () => ConnectionStatus
  captureScope: StorageScope['capture']
  getTargetGeneration: (id: string) => ReadStateGeneration

  /**
   * Get the active conversation/room ID from the store.
   */
  getActiveId: () => string | null

  /**
   * Get the MAM query state for the target.
   */
  getMAMState: (id: string) => HistoryQueryState

  /**
   * Set the MAM loading state for the target.
   */
  setMAMLoading: (id: string, isLoading: boolean) => void

  /**
   * Return the latest cached messages using the store's loadMessagesFromCache policy.
   * The returned slice can differ from the resident window; see {@link catchUpSeed}.
   */
  loadFromCache: (id: string, limit: number) => Promise<Array<{ timestamp?: Date; stanzaId?: string }>>

  /**
   * Read the target's resident messages after the cache load — the cursor
   * candidates for {@link selectCatchUpQuery} unless the window is parked
   * off the live edge (see {@link catchUpSeed}).
   */
  getMessages: (id: string) => Array<{ timestamp?: Date; stanzaId?: string }>

  /** Whether the target's resident window is at the live edge. */
  isAtLiveEdge: (id: string) => boolean

  /** Read the recorded (persisted) gaps for the target, oldest first. */
  getGaps: (id: string) => GapList

  /**
   * Run the forward MAM query. Receives the full query options (cursor +
   * max + manual pagination cap); the adapter only adds the addressing field
   * (`with:` / `roomJid:`).
   */
  queryMAM: (
    id: string,
    options: { after?: string; start?: string; max: number; maxAutoPages: number; walkOriginTs?: number },
  ) => Promise<void>
}

/**
 * Creates a continueCatchUp callback with the given dependencies.
 *
 * The returned function implements the guard → load → cursor → query pattern:
 * 1. Bail when there is no active target or the connection is not online
 * 2. Bail when a MAM query is already loading
 * 3. Set the loading state
 * 4. Load the latest cached slice, then pick the forward cursor from the recorded
 *    gap or the {@link catchUpSeed} messages (see module doc)
 * 5. Always clear the loading state in a finally block
 *
 * @param deps - Store-specific dependencies
 * @returns The continueCatchUp callback function
 */
export function createContinueCatchUp(deps: ContinueCatchUpDeps): (gapStart?: number) => Promise<void> {
  const { getConnectionStatus, captureScope, getTargetGeneration, getActiveId, getMAMState, setMAMLoading, loadFromCache, getMessages, isAtLiveEdge, getGaps, queryMAM } = deps

  return async (gapStart?: number): Promise<void> => {
    const id = getActiveId()
    if (!id) return

    // Guard: don't attempt a MAM query when the socket is not online.
    if (getConnectionStatus() !== 'online') return

    if (getMAMState(id).isLoading) return

    const ownsTarget = captureHistoryTarget(id, captureScope, getTargetGeneration)
    setMAMLoading(id, true)

    try {
      const latestCached = await loadFromCache(id, MAM_CACHE_LOAD_LIMIT)
      if (!ownsTarget() || getConnectionStatus() !== 'online' || getActiveId() !== id) return
      const gaps = getGaps(id)
      const gap = gapStart === undefined ? findNewestGap(gaps) : gaps.find((g) => g.start === gapStart)
      if (gapStart !== undefined && !gap) return
      const q = selectCatchUpQuery(catchUpSeed(getMessages(id), isAtLiveEdge(id), latestCached), {
        resumeGap: gap,
      })
      // `before` (no local edge to resume from) is not a continue action —
      // the initial catch-up path owns fetch-latest — so only forward cursors
      // trigger a query here.
      if (q.after || q.start) {
        await queryMAM(id, {
          ...(q.after ? { after: q.after } : { start: q.start }),
          walkOriginTs: q.walkOriginTs,
          max: MAM_CATCHUP_FORWARD_MAX,
          maxAutoPages: MAM_ROOM_FORWARD_MAX_PAGES_MANUAL,
        })
      }
    } catch {
      // Swallow — the gap marker stays so the user can retry.
    } finally {
      // Always clear the loading flag, even when no cursor was found and no
      // query ran (otherwise the "load missing messages" button spins forever).
      // On the success path the query's own finally already emitted
      // isLoading:false; this idempotent backstop covers the no-query and error
      // paths.
      if (ownsTarget()) setMAMLoading(id, false)
    }
  }
}
