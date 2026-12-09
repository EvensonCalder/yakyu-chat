// @scope.file sdk.history.cache_loaders
// @hash sha256:fc75ca3a81852310
// @implements spec.message_identity sha256:34ceb15f66c9e804
// @ref default sdk.messages.history_arrays sha256:f2a20ee799f51aeb
// @ref default sdk.messages.timeline sha256:0cc0a8ec66974e6d
// @ref default sdk.messages.identity sha256:73f8b6573882476f
// @ref default sdk.stores.shared.around_tail sha256:df27666d8218b58b
// @ref default sdk.stores.shared.correction_handoff sha256:4b32fdc8530f58ab
// @ref default sdk.stores.shared.message_update_handoff sha256:1bee4a72d4f537d7
// @ref default sdk.stores.shared.resident_window sha256:5b36158ee3ae8efd
// @ref default sdk.utils.message_cache sha256:ed33eca78c922179
// @ref default sdk.utils.measure sha256:d5dd6d9f8d79bcb2
// Page and recenter the currently owned conversation window using archive row order.

import * as messageCache from '../../utils/messageCache'
import { refreshCachedCorrections, type Row } from './correctionHandoff'
import { findMessageRowIndex, type MessageRowRef } from '../../utils/messageIdentity'
import { withMessageCacheOperation } from './messageUpdateHandoff'
import { readAroundBounded, withoutRowsPastSlice } from './aroundTail'
import { getResidentWindowSize } from './residentWindow'
import { archivePagePosition, compareArchivePagePositions } from './messageArrayUtils'
import * as timeline from './messageTimeline'
import { measuredAsync } from '../../utils/measure'

type Kind = 'chat' | 'room'

/**
 * How one store plugs into the shared cache loaders: where its resident window lives and how
 * it writes one. Everything the loaders decide (ordering of reads, supersession checks, what
 * counts as reaching the live edge) lives in {@link createCacheLoaders}; everything that
 * differs between a conversation and a room (the shape of the state, how the live-edge claim
 * is recorded, the room's occupant flush) is a member here.
 */
export interface CacheLoaderAdapter<M extends Row, S> {
  kind: Kind
  getScopeJid?: () => string | null
  /** Capture the current account and entity so a later check can tell the read was superseded. */
  captureRead(entityId: string): () => boolean
  /** The cache cannot be read at all, so every load resolves to nothing. */
  cacheUnavailable?: () => boolean
  /** The entity is unknown to the store, so a load has nothing to merge into. */
  unknown?: (state: S, entityId: string) => boolean
  residentOf(state: S, entityId: string): M[]
  timelineConfig(): timeline.TimelineConfig<M>
  /** Reconcile a slice read around an anchor against the resident window. */
  reconcileAround(resident: M[], cached: M[]): M[]
  /** Reconcile a slice paged in before or after the resident window. */
  reconcilePage(resident: M[], cached: M[]): M[]
  /** Merge a latest slice; the commit of the merged rows. Null when nothing changed. */
  mergeLatest(state: S, entityId: string, cached: M[]): Partial<S> | null
  mergeAround(state: S, entityId: string, slice: M[], anchor: MessageRowRef, contextBefore: number, tailTruncated: boolean): Partial<S> | null
  /** Commit merged rows; `edge` false parks the window, true reaches the live edge, undefined leaves it. */
  commit(state: S, entityId: string, merged: M[], edge?: boolean): Partial<S> | null
  /** Record that the window reached the live edge on top of an optional merge (`update`). */
  reachLiveEdge(state: S, entityId: string, update: Partial<S> | null): Partial<S> | null
  /** The window was moved away from the live edge, so a latest slice must not be spliced onto it. */
  parked(state: S, entityId: string): boolean
  /** Runs once cached rows are about to become resident (the room flushes pending occupants). */
  beforePublish?: (entityId: string) => void
  /** A newer batch made only of hidden rows moves the read on instead of ending it. */
  isHidden?: (message: M) => boolean
  /** Log text for a failed read, by operation. */
  failure(operation: 'latest' | 'around' | 'older' | 'newer', error: unknown): void
}

export interface CacheLoaders<M> {
  loadMessagesFromCache(entityId: string, options?: { limit?: number; before?: Date; after?: Date; peek?: boolean; oldest?: boolean }): Promise<M[]>
  loadMessagesAroundFromCache(entityId: string, anchorRow: MessageRowRef, options?: { before?: number; after?: number }, signal?: AbortSignal): Promise<M[]>
  loadOlderMessagesFromCache(entityId: string, limit?: number): Promise<M[]>
  loadNewerMessagesFromCache(entityId: string, limit?: number): Promise<M[]>
  /** Returns false only when the current request needs an archive fallback. */
  recenterToLatest(entityId: string): Promise<boolean>
}

/** The five cache loaders both timeline stores expose, implemented once. */
export function createCacheLoaders<M extends Row, S extends { messages: Map<string, M[]> }>(
  adapter: CacheLoaderAdapter<M, S>,
  set: (update: (state: S) => Partial<S> | S) => void,
  get: () => S,
): CacheLoaders<M> {
  const { kind } = adapter
  const unavailable = () => adapter.cacheUnavailable?.() ?? false
  const unknown = (entityId: string) => adapter.unknown?.(get(), entityId) ?? false
  const captureRead = (entityId: string) => {
    const accountScope = adapter.getScopeJid?.()
    const scope = accountScope === undefined ? kind : { kind, accountScope }
    const cacheArgs: [] | [string | null] = accountScope === undefined ? [] : [accountScope]
    const isCacheReadCurrent = adapter.captureRead(entityId)
    const isCurrent = () => accountScope !== null && isCacheReadCurrent()
    const refresh = (messages: M[], canPublish = isCurrent) => refreshCachedCorrections(messages, canPublish, accountScope)
    return { scope, cacheArgs, isCurrent, refresh }
  }

  async function loadMessagesFromCache(
    entityId: string,
    options: { limit?: number; before?: Date; after?: Date; peek?: boolean; oldest?: boolean } = {},
  ): Promise<M[]> {
    const { scope, cacheArgs, isCurrent, refresh } = captureRead(entityId)
    return withMessageCacheOperation(scope, entityId, async () => {
      if (!isCurrent()) return []
      if (unavailable()) {
        if (!options.peek && !options.oldest && !options.before) {
          set((state) => {
            if (adapter.unknown?.(state, entityId) || adapter.parked(state, entityId)) return state
            return adapter.reachLiveEdge(state, entityId, null) ?? state
          })
        }
        return []
      }
      try {
        // Wall clock from the read's start: the wait a reader sees when a room opens.
        const cached = await measuredAsync(`cacheLoad:${kind}`, () => messageCache.getMessages(kind, entityId, {
          limit: options.limit ?? 100,
          before: options.before,
          after: options.after,
          // Without `before` the latest rows are wanted, so an old slice never shows and then
          // jumps to recent ones. `oldest` opts out: ascending oldest-N, the true cache bottom.
          latest: !options.before && !options.oldest,
        }, ...cacheArgs).then(messages => refresh(messages as M[])))
        if (!isCurrent()) return []
        // `peek` is a pure read, used to compute a catch-up cursor for a non-active entity
        // without pulling its history into RAM; `oldest` is always one too, since the cache
        // bottom must never become the resident window and tear the UI off the live edge.
        if (!options.peek && !options.oldest) {
          // A `before`-anchored load does not establish the live edge.
          const recenter = !options.before
          if (cached.length > 0) {
            adapter.beforePublish?.(entityId)
            set((state) => {
              // A parked window keeps its place; the latest slice waits in the cache for
              // jump-to-latest (see recenterToLatest).
              if (recenter && adapter.parked(state, entityId)) return state
              const update = adapter.mergeLatest(state, entityId, cached)
              if (!recenter) return update ?? state
              return adapter.reachLiveEdge(state, entityId, update) ?? state
            })
          } else if (recenter) {
            set((state) => {
              if (adapter.unknown?.(state, entityId) || adapter.parked(state, entityId)) return state
              return adapter.reachLiveEdge(state, entityId, null) ?? state
            })
          }
        }
        return cached
      } catch (error) {
        adapter.failure('latest', error)
        return []
      }
    })
  }

  async function loadMessagesAroundFromCache(
    entityId: string,
    anchorRow: MessageRowRef,
    options: { before?: number; after?: number } = {},
    signal?: AbortSignal,
  ): Promise<M[]> {
    const { scope, cacheArgs, isCurrent, refresh } = captureRead(entityId)
    const canPublish = () => !signal?.aborted && isCurrent()
    return withMessageCacheOperation(scope, entityId, async () => {
      if (!canPublish() || unavailable()) return []
      try {
        const bound = getResidentWindowSize()
        const contextBefore = options.before ?? messageCache.AROUND_CONTEXT_BEFORE
        const { slice, tailTruncated } = await measuredAsync(`cacheLoad:${kind}`, () => readAroundBounded(options, bound, anchorRow,
          (after) => messageCache.getMessagesAround(kind, entityId, anchorRow, { ...options, ...(after === undefined ? {} : { after }) }, ...cacheArgs)
            .then(messages => refresh(messages as M[], canPublish)),
          (candidate) => {
            const resident = withoutRowsPastSlice(adapter.residentOf(get(), entityId), candidate, true)
            return timeline.aroundSlice(
              adapter.reconcileAround(resident, candidate), candidate,
              (messages) => findMessageRowIndex(messages as never, anchorRow), contextBefore, adapter.timelineConfig(),
            ).newestEvicted
          }))
        if (!canPublish()) return []
        if (slice.length > 0) {
          adapter.beforePublish?.(entityId)
          set((state) => !canPublish() ? state : adapter.mergeAround(state, entityId, slice, anchorRow, contextBefore, tailTruncated) ?? state)
        }
        return slice
      } catch (error) {
        adapter.failure('around', error)
        return []
      }
    })
  }

  async function loadOlderMessagesFromCache(entityId: string, limit = 50): Promise<M[]> {
    const { scope, cacheArgs, isCurrent, refresh } = captureRead(entityId)
    return withMessageCacheOperation(scope, entityId, async () => {
      if (!isCurrent() || unavailable()) return []
      try {
        const resident = adapter.residentOf(get(), entityId)
        if (unknown(entityId) || resident.length === 0) return []
        const older = await messageCache.getMessages(kind, entityId, {
          limit,
          before: archivePagePosition(resident[0], kind),
        }, ...cacheArgs).then(messages => refresh(messages as M[]))
        if (!isCurrent()) return []
        if (older.length > 0) {
          adapter.beforePublish?.(entityId)
          set((state) => {
            if (!isCurrent()) return state
            // Dedupe against resident rows, sort and keep-oldest trim so scroll-back past the
            // bound works. When keep-oldest evicts the newest resident row the window has slid
            // off the live edge, which gates live appends.
            const { merged, newestEvicted } = timeline.loadOlderSlice(
              adapter.reconcilePage(adapter.residentOf(state, entityId), older), older, adapter.timelineConfig(),
            )
            return adapter.commit(state, entityId, merged, newestEvicted ? false : undefined) ?? state
          })
        }
        return older
      } catch (error) {
        adapter.failure('older', error)
        return []
      }
    })
  }

  async function loadNewerMessagesFromCache(entityId: string, limit = 50): Promise<M[]> {
    const { scope, cacheArgs, isCurrent, refresh } = captureRead(entityId)
    return withMessageCacheOperation(scope, entityId, async () => {
      if (!isCurrent() || unavailable()) return []
      try {
        const last = adapter.residentOf(get(), entityId).at(-1)
        if (!last || unknown(entityId)) return []
        let after = archivePagePosition(last, kind)
        while (isCurrent()) {
          const read = await messageCache.readMessages(kind, entityId, { after, limit }, ...cacheArgs)
          // An unreadable cache says nothing about newer rows: the window stays parked
          // rather than claiming the tail.
          if (read.status === 'unavailable' || !isCurrent()) return []
          const newer = await refresh(read.value as M[])
          if (!isCurrent()) return []

          // Fewer rows than asked means nothing newer remains in the cache, so the window has
          // reached the tail whether the batch was empty or partial.
          const reachedTail = newer.length < limit

          if (newer.length > 0) {
            adapter.beforePublish?.(entityId)
            // Dedupe, sort and keep-newest trim to slide the window back toward the live edge.
            set((state) => {
              if (!isCurrent()) return state
              const { merged } = timeline.loadNewerSlice(
                adapter.reconcilePage(adapter.residentOf(state, entityId), newer), newer, adapter.timelineConfig(),
              )
              return adapter.commit(state, entityId, merged, reachedTail ? true : undefined) ?? state
            })
          } else if (reachedTail) {
            set((state) => adapter.reachLiveEdge(state, entityId, null) ?? state)
          }

          const { isHidden } = adapter
          if (reachedTail || !isHidden || newer.some(message => !isHidden(message))) return newer
          const lastRead = read.value.at(-1)
          if (!lastRead) return newer
          const next = archivePagePosition(lastRead, kind)
          if (compareArchivePagePositions(next, after) <= 0) return newer
          after = next
        }
        return []
      } catch (error) {
        adapter.failure('newer', error)
        return []
      }
    })
  }

  async function recenterToLatest(entityId: string): Promise<boolean> {
    const { scope, cacheArgs, isCurrent, refresh } = captureRead(entityId)
    return withMessageCacheOperation(scope, entityId, async () => {
      if (!isCurrent()) return true
      // A full latest slice keeps the merge contiguous when keep-newest drops the parked rows.
      const read = await messageCache.readMessages(kind, entityId, { limit: getResidentWindowSize(), latest: true }, ...cacheArgs)
      const latest = read.status === 'ok' ? await refresh(read.value as M[]) : []
      if (!isCurrent()) return true
      if (latest.length > 0) adapter.beforePublish?.(entityId)
      // An unreadable cache still un-parks the current window so the caller can fetch the archive tail.
      set((state) => {
        if (!isCurrent()) return state
        const update = latest.length > 0 ? adapter.mergeLatest(state, entityId, latest) : null
        return adapter.reachLiveEdge(state, entityId, update) ?? state
      })
      return !isCurrent() || read.status === 'ok'
    })
  }

  return {
    loadMessagesFromCache, loadMessagesAroundFromCache, loadOlderMessagesFromCache,
    loadNewerMessagesFromCache, recenterToLatest,
  }
}
