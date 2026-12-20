// @scope.file app.components.conversation.message_list
// @hash sha256:252e0f492538621e
// @ref default app.components.conversation.active_message_list_controller sha256:02fe6850f2c00f9a
// @ref default app.components.conversation.date_pill_focus sha256:1cef77f8ea978033
// @ref default app.components.conversation.fab_animation_class sha256:f1470e37373761b2
// @ref default app.components.conversation.fab_visibility sha256:abeb7fcb9a5df35a
// @ref default app.components.conversation.gap_marker_positions sha256:f07a390169835d76
// @ref default app.components.conversation.get_top_visible_date sha256:74d6399f0c34c921
// @ref default app.components.conversation.message_grouping sha256:218b1529e7fe66ac
// @ref default app.components.conversation.message_height_cache sha256:df49f7d9e543c5fe
// @ref default app.components.conversation.message_list_items sha256:0f1f8b1439f98df9
// @ref default app.components.conversation.message_row_identity sha256:22f9515f8f8a7e1c
// @ref default app.components.conversation.message_rows_deriver sha256:a80c251b4cae5304
// @ref default app.components.conversation.row_growth_signature sha256:cb63fbe681ca4ef6
// @ref default app.components.conversation.row_height_estimator sha256:3a471b6f8c967dfe
// @ref default app.components.conversation.settled_row_snapshot sha256:c5422b11288418c4
// @ref default app.components.conversation.tanstack_message_virtualizer sha256:0622a0563f083417
// @ref default app.components.conversation.use_arrival_jump sha256:138d06d328269677
// @ref default app.components.conversation.use_message_interaction_hold sha256:f9da5b56e6fedfb6
// @ref default app.components.conversation.use_message_list_scroll sha256:340b8a61bb11db00
// @ref default app.components.conversation.use_row_metrics sha256:2c02870ae0f8311a
// @ref default app.components.conversation.use_static_context_landing sha256:91449006149f3d84
// @ref default app.components.conversation.virtual_row_growth sha256:1be22b56ed29f5c1
// @ref default app.hooks.use_focused_visible_rows sha256:d6c8b6dc650e7ee8
// @ref default app.hooks.use_message_copy sha256:7922a1a433960128
// @ref default app.hooks.use_render_cost_probe sha256:c24c0f9b05b03763
// @ref default app.hooks.use_viewport_observer sha256:92a78316ff601d48
// @ref default app.utils.anomaly_metric sha256:c70f81bd27694c89
// @ref default app.utils.feature_flags sha256:ad75f2235760eece
// @ref default app.utils.format_unread_count sha256:9035c2d44f9f24da
// @ref default app.utils.render_loop_detector sha256:dc25e0331103611e
// @ref default app.utils.scroll_debug sha256:8d9edf1254ebc00f
// @ref default app.utils.scrollbar_reveal sha256:dd8f37c74cc3c6f2
// @ref default app.utils.viewport_metrics sha256:edacf2d74216dbbb
// @ref default sdk.messages.identity sha256:73f8b6573882476f
// Core scrollable conversation list owning row deduplication, date grouping, @tanstack/react-virtual windowing (disabled in staticMode previews), persistent height-cache seeding/write-back, scroll-positioning delegation, range selection, floating date/unread overlays, and active-controller registration.
import { latestJumpVisible } from './fabVisibility'
/**
 * MessageList - Renders a scrollable list of messages with date separators.
 *
 * Features:
 * - Date separators between message groups
 * - New message markers for unread messages
 * - Scroll position preservation across conversation switches
 * - Lazy loading of older messages via scroll-to-top
 * - Typing indicator at bottom
 *
 * Scroll behavior is handled by useMessageListScroll under
 * docs/2026-07-23-scroll-positioning-contract.md.
 */
import { memo, use, type RefObject, useState, useMemo, useRef, useEffect, useLayoutEffect, useCallback, useImperativeHandle, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { BaseMessage } from '@fluux/sdk'
import { useMessageCopyFormatter, useMessageRangeSelection } from '@/hooks'
import { useMessageCopy } from '@/hooks/useMessageCopy'
import { markUserScrollIntent } from '@/utils/scrollbarReveal'
import { measureElementViewport } from '@/utils/viewportMetrics'
import { useStaticContextLanding } from './useStaticContextLanding'
import type { MessageListHandle, MessageListProps } from './messageListBoundary'
import { useViewportObserver } from '@/hooks/useViewportObserver'
import { useFocusedVisibleRows } from '@/hooks/useFocusedVisibleRows'
import { useRenderCostProbe } from '@/hooks/useRenderCostProbe'
import { countAnomalyMetric } from '@/utils/anomalyMetric'
import { detectRenderLoop, notifyUserInput } from '@/utils/renderLoopDetector'
import { RegionErrorBoundary } from '../RegionErrorBoundary'
import { DateSeparator } from './DateSeparator'
import { NewMessageMarker } from './NewMessageMarker'
import { HistoryUnavailableMarker } from './HistoryUnavailableMarker'
import { HistoryStartMarker } from './HistoryStartMarker'
import { HistoryGapMarker } from './HistoryGapMarker'
import { gapMarkerPositions } from './gapMarkerPositions'
import { TypingIndicator } from './TypingIndicator'
import { useMessageListScroll } from './useMessageListScroll'
import { MessageInteractionContext, useMessageInteractionHold } from './useMessageInteractionHold'
import { LiveEdgeGrowthContext, type RunKeepingLiveEdge } from './liveEdgeGrowthContext'
import { AT_BOTTOM_THRESHOLD } from '@/utils/scrollStateManager'
import { formatUnreadCount } from '@/utils/formatUnreadCount'
import { MessageWidthProvider } from './messageWidthContext'
import { RowLayoutContext } from './rowLayoutContext'
import { isFeatureEnabled } from '@/utils/featureFlags'
import { useSettingsStore } from '@/stores/settingsStore'
import type { RenderItem } from './messageListItems'
import { MessageRowsDeriver } from './messageRowsDeriver'
import { fabAnimationClass } from './fabAnimationClass'
import { FloatingDateHeader } from './FloatingDateHeader'
import { refreshDatePillsCoveredByFind } from './datePillFocus'
import { JumpToLastReadPill } from './JumpToLastReadPill'
import { getTopVisibleDate } from './getTopVisibleDate'
import { useTanstackMessageVirtualizer } from './tanstackMessageVirtualizer'
import { VirtualizerSpacer } from './VirtualizerSpacer'
import {
  setActiveMessageListController,
  getActiveMessageListController,
} from './activeMessageListController'
import { MessageTargetProvider } from './messageTargetContext'
import { useRowMetrics } from './useRowMetrics'
import { estimateRowHeight, type RowEstimatorContext } from './rowHeightEstimator'
import { computeRowGrowthSignature } from './rowGrowthSignature'
import { isEstimateDebugEnabled, estimateDebugLog } from '@/utils/scrollDebug'
import {
  getCachedHeights,
  recordMeasuredHeight,
  heightCacheKey,
  noteConversationWidthBucket,
  getConversationWidthBucket,
  getCachedHeight,
  persistHeightSnapshot,
  hydrateHeightCache,
} from './messageHeightCache'
import { collectSettledRowHeights } from './settledRowSnapshot'
import { VirtualRowSizeHistory } from './virtualRowGrowth'
import { Loader2, ChevronUp, ChevronDown, MessageCircle } from 'lucide-react'
import { Tooltip } from '../Tooltip'
import { MessageSelectionBar } from './MessageSelectionBar'
import { findResidentRowIndex, lastVisibleRowId, messageRowId, messageRowKey, messageRowReceipt } from './messageRowIdentity'
import { useArrivalJump } from './useArrivalJump'
import { useArrivalOverlap } from './useArrivalOverlap'
import { ForwardMessageProvider } from './forwardMessageContext'

// Selection is row-identified; an id-less row falls back to its client id.
const EMPTY_TYPING_USERS: string[] = []
const getMessageId = (message: BaseMessage) => messageRowId(message) ?? message.id

// ============================================================================
// TYPES
// ============================================================================

export type { MessageListProps } from './messageListBoundary'

/**
 * Tag a conversation's cached heights with the real content width they were measured at, in
 * 20px buckets that absorb subpixel jitter. Nothing is noted until a sample has read a real
 * width from useRowMetrics, so neither the mount-time fallback nor the own-bubble
 * lower bound can wipe the cache. Returns true when a changed tag wiped the heights.
 */
function noteRealWidthBucket(conversationId: string, realWidthPx: number | undefined): boolean {
  if (realWidthPx === undefined) return false
  return noteConversationWidthBucket(conversationId, Math.round(realWidthPx / 20) * 20)
}

// ============================================================================
// COMPONENT
// ============================================================================

interface MessageRowContentProps<T extends BaseMessage> {
  message: T
  index: number
  groupMessages: T[]
  /**
   * The row after this one in its group. `groupMessages` is extended in place when a message
   * arrives, so its identity cannot tell the previous last row that it no longer ends the group.
   */
  nextInGroup: T | undefined
  showNewMarker: boolean
  renderMessage: MessageListProps<T>['renderMessage']
  onMediaLoad: () => void
}

/**
 * One message's content inside its error boundary. The virtualizer asks React for several renders
 * per arrival (row measure, scroll write, read-back) while the props that produce the rows stay the
 * same; memoizing here lets those renders skip every row instead of re-creating each boundary.
 * `renderMessage` is a fresh closure only when the parent re-renders, which is when rows can change.
 */
const MessageRowContent = memo(function MessageRowContent<T extends BaseMessage>({
  message, index, groupMessages, showNewMarker, renderMessage, onMediaLoad,
}: MessageRowContentProps<T>) {
  // React Compiler would cache the call below on the group array, which an arrival extends in place.
  'use no memo'
  return (
    <RegionErrorBoundary region="message" variant="message" resetKey={message}>
      {renderMessage(message, index, groupMessages, showNewMarker, onMediaLoad)}
    </RegionErrorBoundary>
  )
}) as <T extends BaseMessage>(props: MessageRowContentProps<T>) => ReactNode

interface VirtualRowProps<T extends BaseMessage> {
  item: RenderItem<T>
  index: number
  start: number
  measureElement: (element: Element | null) => void
  renderItem: (item: RenderItem<T>) => ReactNode
}

// The virtualizer returns fresh window entries on each read. Compare the item's
// identity and actual placement instead, keeping the measurement ref on the same DOM node.
const VirtualRow = memo(function VirtualRow<T extends BaseMessage>({
  item, index, start, measureElement, renderItem,
}: VirtualRowProps<T>) {
  return (
    <div
      data-index={index}
      ref={measureElement}
      // Scroll anchoring and jumps rely on offsetTop, so position with top rather than a transform.
      style={{ position: 'absolute', top: start, left: 0, width: '100%' }}
    >
      {renderItem(item)}
    </div>
  )
}) as <T extends BaseMessage>(props: VirtualRowProps<T>) => ReactNode

export function MessageList<T extends BaseMessage>({
  conversationId,
  timeline,
  readMarkers,
  target,
  handleRef,
  renderMessage,
  formatMessageForCopy,
  typing,
  lastSentMessageId,
  loading: loadingState,
  emptyState,
  extraContent,
  staticRows,
}: MessageListProps<T>) {
  const {
    messages,
    ingressVersion: messageIngressVersion,
    interiorPlacementVersion = 0,
  } = timeline
  const {
    onLoadOlder: onScrollToTop,
    isLoadingOlder,
    isComplete: isHistoryComplete,
    unavailable: historyUnavailable,
    onLoadAround,
  } = timeline.history ?? {}
  const {
    atLiveEdge: windowAtLiveEdge,
    onLoadNewer,
    isLoadingNewer,
    onJumpToLatest,
    onJumpToDate,
  } = timeline.window ?? {}
  const { intervals: gaps, onCatchUp: onCatchUpHistory, isCatchingUp } = timeline.gaps ?? {}
  const {
    firstNewRow: firstNewMessageRow,
    firstNewIsProvisional: firstNewMessageIsProvisional = false,
    firstNewCount: firstNewMessageCount,
    readPointerRow,
    unreadCount,
    onSeen: onMessageSeen,
    onFocusedVisibleRows,
    onClear: clearFirstNewMessageId,
    onLiveEdgeMeasured,
  } = readMarkers ?? {}
  const { id: targetMessageId, onConsumed: onTargetMessageConsumed } = target ?? {}
  const staticMode = !!staticRows
  const getStaticMessageId = staticRows?.getId
  // The loading placeholder replaces the list only while the first load runs.
  const isLoading = !!loadingState
  // Detect render loops before they freeze the UI
  detectRenderLoop('MessageList', messageIngressVersion)
  useArrivalOverlap(conversationId)

  // The numerator of the render rates, counted in the render body rather than an
  // effect. An effect with no dependency array would survive dead-code elimination
  // as an empty callback invoked after every render of the hottest component in the
  // app; this statement disappears entirely when the gate is false.
  //
  // React double-invokes render under StrictMode, so `npm run dev` counts twice. The
  // packaged Dev build does not: StrictMode only double-invokes when React itself is
  // in development mode, and `tauri build` runs the production build. The bundle
  // these rates are compared across is therefore counted once per render.
  if (__FLUUX_ANOMALY__ && !staticMode) countAnomalyMetric('render.MessageList')

  // A density change re-measures every visible row once; arm the interaction
  // grace window so the virtualizer's re-window burst is not flagged as a loop.
  const densityMode = useSettingsStore((s) => s.densityMode)
  useEffect(() => {
    notifyUserInput()
  }, [densityMode])

  // Attribute slow message-list renders (room-entry stall triage on WebKitGTK):
  // splits the cost into React commit vs browser layout/paint in fluux.log.
  useRenderCostProbe('MessageList', () => `rows=${messages.length}, conversation=${conversationId}`)

  const { t, i18n } = useTranslation()
  const copyLocale = i18n?.resolvedLanguage || 'en'

  // Prevent visible opacity 1 -> 0 -> 1 flicker when `lastSentMessageId` arrives asynchronously
  // after `CoreEvent::MessageSent` has already mounted and painted the message row.
  const paintedMessageIdsRef = useRef<Set<string>>(new Set())
  const animatingSentIdRef = useRef<string | null>(null)
  const prevSentAnimConvIdRef = useRef(conversationId)
  if (prevSentAnimConvIdRef.current !== conversationId) {
    prevSentAnimConvIdRef.current = conversationId
    paintedMessageIdsRef.current.clear()
    animatingSentIdRef.current = null
  }
  if (animatingSentIdRef.current !== null && animatingSentIdRef.current !== lastSentMessageId) {
    animatingSentIdRef.current = null
  }
  const shouldAnimateSentMessage = useCallback((msgId: string): boolean => {
    if (!msgId || msgId !== lastSentMessageId) return false
    if (animatingSentIdRef.current === msgId) return true
    if (paintedMessageIdsRef.current.has(msgId)) return false
    animatingSentIdRef.current = msgId
    return true
  }, [lastSentMessageId])
  useLayoutEffect(() => {
    const painted = paintedMessageIdsRef.current
    for (const m of messages) {
      if (m.id) painted.add(m.id)
    }
    if (painted.size > messages.length + 500) {
      painted.clear()
      for (const m of messages) {
        if (m.id) painted.add(m.id)
      }
    }
  }, [messages, conversationId])

  // --------------------------------------------------------------------------
  // MESSAGE PROCESSING
  // --------------------------------------------------------------------------

  // Deduplicate messages by stable row identity (safety net for any race conditions in store),
  // group them by date and key the rows. A message arriving at the end of the list extends these
  // instead of recomputing them, so an arrival costs the same however many messages are held.
  // Only real ids participate in deduplication: `id` is typed string but demo echoes / persisted
  // state can miss it, and two distinct id-less messages are not duplicates.
  const [rowsDeriver] = useState(() => new MessageRowsDeriver<T>())
  // Its identity decides whether the deriver may extend its rows, so it changes only with its inputs.
  const dedupeKey = useCallback(
    (msg: T) => staticMode && getStaticMessageId ? getStaticMessageId(msg) : messageRowKey(msg) ?? msg.id,
    [staticMode, getStaticMessageId],
  )
  const baseRows = useMemo(() => rowsDeriver.derive(messages, dedupeKey), [rowsDeriver, messages, dedupeKey])
  const { deduplicated: deduplicatedMessages, groups: groupedMessages, rowKeys } = baseRows

  // Compute derived values for scroll hook
  const firstMessageId = deduplicatedMessages[0]
    ? messageRowId(deduplicatedMessages[0])
    : undefined
  const lastResidentMessage = deduplicatedMessages[deduplicatedMessages.length - 1]
  const lastMessageRowKey = lastResidentMessage ? rowKeys.get(lastResidentMessage) : undefined
  const lastMessage = messages[messages.length - 1]
  const lastMessageId = lastMessage ? messageRowId(lastMessage) : undefined
  // The SDK names the divider's ROW, so this resolves the RESIDENT row it means —
  // occupant included — rather than the first row sharing the client id. Encoding
  // the ref directly would be exact but brittle: a marker minted before an
  // occupant-id arrived would produce a handle no rendered row carries, and the
  // divider would silently vanish. `findMessageRowIndex` treats an absent
  // occupant-id as no evidence, so the two still meet. Off-slice, the ref's own
  // handle is the best name available and the off-window divider path uses it.
  const firstNewRowId = useMemo(() => {
    if (!firstNewMessageRow) return undefined
    const index = rowsDeriver.findRowIndex(firstNewMessageRow)
    return messageRowId(index === -1 ? firstNewMessageRow : deduplicatedMessages[index])
  }, [rowsDeriver, deduplicatedMessages, firstNewMessageRow])
  // Same currency on both sides: `lastMessageId` is a row handle, so the pointer has
  // to be one too or the live-edge comparison in `entryArbitration` never matches for
  // a room whose messages carry an XEP-0421 occupant-id.
  const readPointerId = useMemo(() => {
    if (!readPointerRow) return undefined
    const index = rowsDeriver.findRowIndex(readPointerRow)
    return messageRowId(index === -1 ? readPointerRow : deduplicatedMessages[index])
  }, [rowsDeriver, deduplicatedMessages, readPointerRow])
  // Signature of every in-place row-height change across the window — a reaction, a link-preview or
  // attachment fastening, a correction, a retraction. Drives an instant bottom re-pin while the
  // reader is sticked to the bottom, so the growth is absorbed above (previous messages scroll up)
  // instead of shoving the newest message below the fold (see the row-growth effect in
  // useMessageListScroll).
  const rowGrowthSignature = useMemo(
    () => computeRowGrowthSignature(deduplicatedMessages),
    [deduplicatedMessages],
  )

  // --------------------------------------------------------------------------
  // SCROLL BEHAVIOR (delegated to hook)
  // --------------------------------------------------------------------------

  // Local ref for multi-message selection (scroll hook has its own internal ref)
  const scrollContainerRef = useRef<HTMLDivElement>(null)

  // --------------------------------------------------------------------------
  // VIRTUALIZATION (behind the enableMessageVirtualization flag, default ON)
  // --------------------------------------------------------------------------

  const showLoading = isLoading
  const showEmpty = !showLoading && messages.length === 0
  const hasContent = !showLoading && !showEmpty
  const showHeader = hasContent && (!!isHistoryComplete || !!onScrollToTop)
  const showFooter = hasContent

  // Disabled in staticMode (search/activity previews manage their own scroll).
  // NOTE: the non-virtualized path this forces is a hard dependency of the search
  // result preview (SearchContextView) and StrangerRequestPreviewView, which mount
  // one MessageList per result and rely on every message rendering directly (no
  // virtualizer cache to leak between results). Removing this guard breaks them —
  // MessageList.staticMode.test.tsx pins the invariant.
  const virtualized = isFeatureEnabled('enableMessageVirtualization') && !staticMode

  // Built unconditionally (hooks rule); empty when not virtualized, so the
  // virtualizer below is inert and the flag-OFF render path is unchanged.
  const { items: virtualItems, indexById } = useMemo(
    () =>
      virtualized && hasContent
        ? rowsDeriver.items(baseRows, { firstNewRowId, showHeader, showFooter })
        : { items: [] as RenderItem<T>[], indexById: new Map<string, number>() },
    [virtualized, hasContent, rowsDeriver, baseRows, firstNewRowId, showHeader, showFooter],
  )
  // The first calibration corrects an unread-divider landing written from fallback estimates, so
  // its spacer commits before the divider is re-asserted. Later ones are batched: a synchronous
  // re-render re-windows the list, and the rows it mounts queue the next sample. The adapter
  // still commits a later one at once when keeping the reader in place moved the scroll offset.
  //
  // A new real content width retags the height cache at once (virtualized path only). The adapter
  // samples after a measurement batch, so those rows were already measured at the new width; a
  // changed tag wipes them with the stale heights, and their settled heights are recorded again.
  // Font scale changes invalidate row-height assumptions.
  const scalePct = useSettingsStore((s) => s.fontSize)
  const metricsCallbacksRef = useRef({ refresh: (_first: boolean) => {}, reassert: () => {} })
  const { metricsRef: rowMetricsRef, sampledScrollerWidthRef, sample: sampleRowMetrics } = useRowMetrics(scrollContainerRef, first => {
    metricsCallbacksRef.current.refresh(first)
    if (first) metricsCallbacksRef.current.reassert()
  }, realWidthPx => {
    if (!virtualized) return
    const cid = conversationId
    const scale = scalePct
    const items = virtualItems
    const scroller = scrollContainerRef.current
    if (!noteRealWidthBucket(cid, realWidthPx) || !scroller) return
    for (const [key, height] of collectSettledRowHeights(scroller, items, scale)) {
      recordMeasuredHeight(cid, key, height)
    }
  })

  // --------------------------------------------------------------------------
  // PERSISTENT HEIGHT CACHE (virtualized path only)
  // --------------------------------------------------------------------------

  // Per-index estimate: drives the virtualizer's initial size guess so prepend-restore lands
  // accurately instead of snapping. Only used when virtualized (passed unconditionally since the
  // adapter is always constructed; the non-virtualized path ignores it). Guard the index: @tanstack
  // only probes valid indices in steady state, but a stale window during a count change could probe
  // out of range, and estimateRowHeight reads item.kind immediately (the signature is not nullable).
  // Cached-first: rows that appear AFTER mount (messages streaming in from MAM on a reload)
  // are not covered by the mount-time initialMeasurements seed, so estimateSize consults the
  // height cache (hydrated from the persisted snapshot) before predicting from text. A cache
  // hit is the row's real settled height — no reflow, no bottom-pin re-assert when it mounts.
  // The library re-derives every row's size whenever the item list changes, so an arrival would
  // re-predict each unmeasured row's text height. An item is immutable and the metrics context is
  // replaced on every calibration, so a prediction stays valid for that pair.
  const estimates = useRef(new WeakMap<object, { ctx: RowEstimatorContext; px: number }>())
  const estimateSize = useCallback(
    (index: number) => {
      const item = virtualItems[index]
      if (item === undefined) {
        return rowMetricsRef.current.chrome.continuation // safe fallback for any out-of-range probe
      }
      const cached = getCachedHeight(conversationId, item.key, scalePct)
      if (cached !== undefined) return cached
      const ctx = rowMetricsRef.current
      const known = estimates.current.get(item)
      if (known && known.ctx === ctx) return known.px
      const px = estimateRowHeight(item, ctx)
      estimates.current.set(item, { ctx, px })
      return px
    },
    [virtualItems, rowMetricsRef, conversationId, scalePct],
  )

  // Build the initialMeasurements seed from the persistent cache. Only when virtualized —
  // flag-OFF path is unchanged. Entries are keyed id@scale; width validity is a per-conversation
  // tag (a changed real width wipes the map), so everything present is valid to seed.
  // Build once when virtualization first becomes active in this mount.
  // MessageList remounts on conversation changes; an inactive flag may turn on later.
  const measurementSeedRef = useRef<{ conversationId: string; value?: ReadonlyMap<string, number> } | null>(null)
  if (virtualized && measurementSeedRef.current?.conversationId !== conversationId) {
    // One-shot per page load: fill the module cache from the persisted snapshot so the
    // FIRST mount after a reload seeds real heights (the in-memory cache alone dies with
    // the page, which made every conversation re-open on estimates → the reload blink).
    hydrateHeightCache()
    const stored = getCachedHeights(conversationId)
    const result = new Map<string, number>()
    if (stored.size > 0) {
      const suffix = `@${scalePct}`
      // For each stored key at the current scale, extract the item key (strip `@scale`) and
      // include it if it is a key in virtualItems.
      const virtualKeys = new Set(virtualItems.map((item) => item.key))
      for (const [k, size] of stored) {
        if (k.endsWith(suffix)) {
          const messageId = k.slice(0, k.length - suffix.length)
          if (virtualKeys.has(messageId)) {
            result.set(messageId, size)
          }
        }
      }
    }
    estimateDebugLog('seed', {
      conversationId,
      bucket: getConversationWidthBucket(conversationId),
      scale: scalePct,
      seeded: result.size,
      candidates: stored.size,
      rows: virtualItems.length,
    })
    measurementSeedRef.current = { conversationId, value: result.size ? result : undefined }
  }
  const initialMeasurements = virtualized ? measurementSeedRef.current?.value : undefined

  // Write-back: record each row's measured height to the persistent cache. A repeated measurement
  // for the same row also carries the authoritative delta from @tanstack's ResizeObserver. Positive
  // deltas are forwarded to the positioning controller so a late reaction/media measurement can
  // re-pin after an earlier signature-triggered loop has already settled. The bounded history is
  // reset when conversation or scale changes, so the first measurement in a new layout is always a
  // baseline and measurements retained by a long session cannot grow without limit. All live
  // parameters are captured via refs so the callback stays stable.
  const measuredRowSizesRef = useRef(new VirtualRowSizeHistory())
  const handleVirtualRowMeasuredGrowthRef = useRef<(
    conversationId: string,
    heightDelta: number,
  ) => void>(() => {})
  const onMeasuredParamsRef = useRef({ conversationId, scalePct, rowMetricsRef, indexById, virtualItems })
  useLayoutEffect(() => {
    onMeasuredParamsRef.current = { conversationId, scalePct, rowMetricsRef, indexById, virtualItems }
  })
  const onMeasured = useMemo(
    () =>
      virtualized
        ? (key: string, size: number) => {
            // Row ref callbacks run before layout effects. Capture this render
            // so newly mounted rows use the current window, not the last commit.
            const cid = conversationId
            const scale = scalePct
            const metricsRef = rowMetricsRef
            const idMap = indexById
            const items = virtualItems
            const idx = idMap.get(key)
            const item = idx != null ? items[idx] : undefined
            const measuredGrowth = measuredRowSizesRef.current.observe(cid, scale, key, size)
            if (measuredGrowth !== null) {
              handleVirtualRowMeasuredGrowthRef.current(cid, measuredGrowth)
            }
            // isFirstNew rows include the "new messages" divider, which comes and goes with
            // read-state between opens — caching their height re-blinks the next open.
            if (!(item?.kind === 'message' && item.isFirstNew)) {
              recordMeasuredHeight(cid, heightCacheKey(key, scale), size)
            }
            // The width-validity tag is not noted here: the adapter samples AFTER a measurement
            // batch, so the real width of this row's layout is not read yet. The sampler's
            // real-width callback (useRowMetrics, above) retags instead.
            // Estimate-accuracy trace (estimate-debug only): predicted vs first-measured per row.
            // Gated up front so the predict (which may call pretext) is skipped when debug is off.
            if (isEstimateDebugEnabled()) {
              const predicted = item ? estimateRowHeight(item, metricsRef.current) : undefined
              estimateDebugLog('row', key, {
                kind: item?.kind,
                predicted,
                measured: size,
                delta: predicted != null ? Math.round(size - predicted) : undefined,
              })
              // The re-entry blink signal: a row whose SEEDED height disagrees with what it
              // measures on mount reflows after the first paint and re-asserts the bottom pin.
              const seeded = initialMeasurements?.get(key)
              if (seeded !== undefined && seeded !== size) {
                estimateDebugLog('seed-mismatch', key, { seeded, measured: size })
              }
            }
          }
        : undefined,
    [virtualized, initialMeasurements, conversationId, scalePct, rowMetricsRef, indexById, virtualItems],
  )

  const virtualizer = useTanstackMessageVirtualizer({ items: virtualItems, indexById, scrollRef: scrollContainerRef, estimateSize, sampleEstimateMetrics: sampleRowMetrics, initialMeasurements, onMeasured })
  const activeVirtualizer = virtualized ? virtualizer : undefined

  // Settled-height snapshot on unmount (conversation switch). @tanstack measures each row via a
  // ResizeObserver and onMeasured writes that height to the persistent cache. On WebKit the SETTLED
  // measurement is delivered late — often after the row has been windowed out or the list unmounted —
  // so the cache keeps the row's TRANSIENT (pre-settle) height. On the next entry the seed is that
  // transient value, the visible rows reflow to their real height right after the first paint, and the
  // bottom-pin re-asserts: a one-time content jump (visible on WebKit, smooth on Chromium). Reading
  // each mounted row's live offsetHeight here — when it is fully settled in the DOM — overrides the
  // transient with the settled value, so the NEXT seed matches the render and there is no reflow.
  //
  // useLayoutEffect (not useEffect) so the cleanup runs during the unmount commit while the rows are
  // still attached (a passive cleanup runs after the DOM is removed → offsetHeight would read 0). Reads
  // only, once per switch (~window+overscan rows). Keyed via data-index → virtualItems[i].key, so it
  // covers every mounted row kind (messages, date separators, footer), matching the seed's key space.
  //
  // The same snapshot also runs on pagehide: a reload never runs unmount cleanups, so without it
  // the ACTIVE conversation — the one visibly blinking after the reload — would never persist.
  // persistHeightSnapshot mirrors the settled window to localStorage for the next session's seed.
  useLayoutEffect(() => {
    if (!virtualized) return
    const scroller = scrollContainerRef.current
    const snapshotSettledRows = () => {
      if (!scroller) return
      const { conversationId: cid, scalePct: scale, virtualItems: items } = onMeasuredParamsRef.current
      // Back can collapse the pane before the rows unmount. Compare the list width from the
      // cache's last valid sample: the text row used for that sample need not still be mounted.
      const width = scroller.clientWidth
      if (!width || width !== sampledScrollerWidthRef.current) return
      const settled = collectSettledRowHeights(scroller, items, scale)
      for (const [key, height] of settled) {
        recordMeasuredHeight(cid, key, height)
      }
      // Persist under the conversation's validity tag; without one (sample never landed —
      // pathological), skip persisting rather than stamping heights with a made-up width.
      const bucket = getConversationWidthBucket(cid)
      if (bucket !== undefined) {
        persistHeightSnapshot(cid, settled, bucket)
      }
    }
    window.addEventListener('pagehide', snapshotSettledRows)
    return () => {
      window.removeEventListener('pagehide', snapshotSettledRows)
      snapshotSettledRows()
    }
  }, [virtualized, sampledScrollerWidthRef])

  // Ref-backed so FloatingDateHeader subscribes once. Reads the live virtualizer
  // window + scrollTop each call; returns null to suppress (separator at top / no
  // date above). MessageList itself does not re-render on scroll.
  const getTopVisibleDateRef = useRef<() => string | null>(() => null)
  useLayoutEffect(() => {
    getTopVisibleDateRef.current = () => {
      const v = activeVirtualizer
      const scroller = scrollContainerRef.current
      if (!v || !scroller) return null
      return getTopVisibleDate(v.getVirtualItems(), virtualItems, scroller.scrollTop)
    }
  }, [activeVirtualizer, virtualItems])
  const getTopDate = useCallback(() => getTopVisibleDateRef.current(), [])
  const unreadDividerLabelRef = useRef<HTMLSpanElement>(null)
  const refreshUnreadOverlapRef = useRef<(() => void) | null>(null)

  // Expose virtualizer offset lookup for Playwright test assertions (invariant-1).
  // Allows tests to check anchor position without requiring the row to be in the DOM window.
  //
  // Gated on __FLUUX_ANOMALY__, NOT import.meta.env.DEV: `tauri build` runs the
  // production vite build, so DEV is false in the packaged "Fluux Messenger Dev"
  // bundle and this probe never installed there. See src/anomaly/gate.ts.
  useEffect(() => {
    if (!__FLUUX_ANOMALY__ || !activeVirtualizer || typeof window === 'undefined') return

    const devWindow = window as unknown as Record<string, unknown>
    const getVirtOffset = (id: string) => activeVirtualizer.getOffsetForMessageId(id)
    devWindow.__fluuxGetVirtOffset = getVirtOffset
    return () => {
      if (devWindow.__fluuxGetVirtOffset === getVirtOffset) {
        delete devWindow.__fluuxGetVirtOffset
      }
    }
  }, [activeVirtualizer])

  // Each gap marker sits on the first message past that gap's start.
  const gapMarkers = useMemo(
    () => gapMarkerPositions(groupedMessages, onCatchUpHistory ? gaps : undefined),
    [groupedMessages, gaps, onCatchUpHistory],
  )

  const typingBandRef = useRef<HTMLDivElement>(null)
  const cancelInteractionRef = useRef<() => void>(() => {})
  const {
    beginInteractionHold,
    releaseInteractionHold,
    setInteractionMenuOpen,
    interactionMenuOpen,
    setScrollContainerRef: setScrollContainerRefFromHook,
    contentWrapperRef,
    commitVirtualizerLayout,
    handleScroll,
    handleWheel,
    handleLoadEarlier,
    handleMediaLoad,
    handleRowLayoutChange,
    handleVirtualRowMeasuredGrowth,
    scrollToBottom,
    holdLiveEdgePin,
    requestMessageTarget,
    showScrollToBottom,
    markerAboveViewport,
    scrollToMarker,
    lastUserInputAt,
    observeKeyboardNavigation,
    isAtBottom,
    assumeAwayFromBottomForKeyboard,
    reassertUnreadMarker,
  } = useMessageListScroll({
    conversationId,
    messageCount: deduplicatedMessages.length,
    interiorPlacementVersion,
    firstMessageId,
    residentRowIndex: (rowId) => findResidentRowIndex(deduplicatedMessages, rowId),
    firstNewMessageId: firstNewRowId,
    readPointerId,
    clearFirstNewMessageId,
    targetMessageId,
    onTargetMessageConsumed,
    onLiveEdgeMeasured,
    onScrollToTop,
    onLoadAround,
    isLoadingOlder,
    onLoadNewer,
    isLoadingNewer,
    windowAtLiveEdge,
    isHistoryComplete,
    rowGrowthSignature,
    // The typing indicator occupies a permanent constant-height reserved band (`h-5`)
    // below the scrollport, so toggling it never changes scrollport height or scrollTop.
    // Omit `typingBandRef` so interaction-hold anchor preservation never mistakes the
    // constant-height band (>0px) for an active typing-driven viewport shrink.
    hasTypingIndicator: false,
    typingBandRef: undefined,
    lastMessageIsOutgoing: lastMessage?.isOutgoing ?? false,
    lastMessageId,
    lastMessageRowKey,
    staticMode,
    virtualizer: activeVirtualizer,
    onInteractionEnd: () => cancelInteractionRef.current(),
  })
  const interaction = useMessageInteractionHold({
    scrollRef: scrollContainerRef,
    conversationId,
    enabled: !staticMode,
    begin: beginInteractionHold,
    release: releaseInteractionHold,
    menuChanged: setInteractionMenuOpen,
  })
  useLayoutEffect(() => { cancelInteractionRef.current = interaction.cancel }, [interaction.cancel])
  // A reader at the live edge who makes a row taller (Wrap lines) stays at the edge. The action
  // hold would otherwise keep the clicked control in place and leave the reader above the grown row.
  const runKeepingLiveEdge = useCallback<RunKeepingLiveEdge>((grow) => {
    const el = scrollContainerRef.current
    const atLiveEdge = !staticMode && !!el && el.scrollHeight - el.scrollTop - el.clientHeight <= AT_BOTTOM_THRESHOLD
    const pin = atLiveEdge ? holdLiveEdgePin() : null
    grow()
    // Two frames: React commits the change, then the virtualizer measures the grown row. The pin
    // gives way if the reader or the list took control in between.
    if (pin) requestAnimationFrame(() => requestAnimationFrame(pin))
  }, [staticMode, holdLiveEdgePin])
  useLayoutEffect(() => {
    handleVirtualRowMeasuredGrowthRef.current = handleVirtualRowMeasuredGrowth
    metricsCallbacksRef.current = { refresh: first => virtualizer.refreshEstimates?.(first), reassert: reassertUnreadMarker }
  }, [handleVirtualRowMeasuredGrowth, virtualizer, reassertUnreadMarker])

  // Combined ref setter for scroll container
  const setScrollContainerRef = useCallback((element: HTMLDivElement | null) => {
    (scrollContainerRef as React.MutableRefObject<HTMLDivElement | null>).current = element
    setScrollContainerRefFromHook(element)
  }, [setScrollContainerRefFromHook])

  // The command handle: one stable object per mounted list that answers from live refs however
  // often the callbacks change identity. The owning view holds it through `handleRef`, and the live
  // list registers this same object for code with no enclosing list (PollBanner above the list,
  // find-on-page at the layout level) and ChatLayout's Escape handler.
  const handleLatestRef = useRef({
    requestMessageTarget, scrollToBottom, observeKeyboardNavigation, isAtBottom,
    assumeAwayFromBottomForKeyboard, conversationId,
  })
  useLayoutEffect(() => {
    handleLatestRef.current = {
      requestMessageTarget, scrollToBottom, observeKeyboardNavigation, isAtBottom,
      assumeAwayFromBottomForKeyboard, conversationId,
    }
  })
  const handle = useMemo((): MessageListHandle => ({
    requestMessageTarget: id => handleLatestRef.current.requestMessageTarget(id),
    scrollToBottom: () => handleLatestRef.current.scrollToBottom(),
    noteKeyboardNavigation: (phase = 'start') => {
      const latest = handleLatestRef.current
      if (phase === 'scrolled') {
        latest.observeKeyboardNavigation(latest.conversationId)
        return
      }
      markUserScrollIntent(scrollContainerRef.current)
      latest.assumeAwayFromBottomForKeyboard()
    },
    isAtBottom: () => handleLatestRef.current.isAtBottom(),
    lastVisibleRowId: () => lastVisibleRowId(scrollContainerRef.current),
    contains: node => !!node && !!scrollContainerRef.current?.contains(node),
    measureViewport: () => measureElementViewport(scrollContainerRef.current),
  }), [scrollContainerRef])
  useImperativeHandle(handleRef, () => handle, [handle])

  // Previews are excluded on purpose: several static lists can be mounted at once, and this registry
  // holds only one, so letting them register would make routing depend on which list rendered most
  // recently. Callers rendered INSIDE a list route by containment instead (see messageTargetContext).
  // Identity-checked cleanup ensures a fast conversation switch cannot clear the new registration.
  useEffect(() => {
    if (staticMode) return
    setActiveMessageListController(handle)
    return () => {
      if (getActiveMessageListController() === handle) setActiveMessageListController(null)
    }
  }, [handle, staticMode])

  useArrivalJump({
    conversationId,
    messages: deduplicatedMessages,
    firstNewRowId,
    readPointerRow,
    isCatchingUp: isCatchingUp ?? false,
    lastUserInputAt,
    scrollToMarker,
    requestMessageTarget,
    enabled: !staticMode,
  })

  // Expose the full load-earlier trigger (saves anchor + calls onScrollToTop) so
  // tests can fire it without scrolling to 0, which would change findAnchorElement's
  // anchor to firstMessageId instead of the actual top-visible message at that scrollTop.
  //
  // Gated on __FLUUX_ANOMALY__ — see the note on the offset probe above.
  useEffect(() => {
    if (!__FLUUX_ANOMALY__ || typeof window === 'undefined') return

    const devWindow = window as unknown as Record<string, unknown>
    devWindow.__fluuxTriggerLoadOlder = handleLoadEarlier
    // Also expose the media-load handler so tests can fire a media batch (image decode) without a
    // real <img> onLoad, which is timing- and approval-gated and not reproducible headless.
    devWindow.__fluuxTriggerMediaLoad = handleMediaLoad
    return () => {
      if (devWindow.__fluuxTriggerLoadOlder === handleLoadEarlier) {
        delete devWindow.__fluuxTriggerLoadOlder
      }
      if (devWindow.__fluuxTriggerMediaLoad === handleMediaLoad) {
        delete devWindow.__fluuxTriggerMediaLoad
      }
    }
  }, [handleLoadEarlier, handleMediaLoad])

  // --------------------------------------------------------------------------
  // VIEWPORT OBSERVER (tracks the bottom-most visible row for the read pointer)
  // --------------------------------------------------------------------------

  const onVisibleRows = useFocusedVisibleRows(scrollContainerRef, messages, onFocusedVisibleRows, !staticMode && !isLoading, conversationId)

  useViewportObserver({
    scrollContainerRef,
    conversationId,
    onMessageSeen,
    onVisibleRows: !staticMode && onFocusedVisibleRows ? onVisibleRows : undefined,
    enabled: !isLoading && messages.length > 0,
  })

  // --------------------------------------------------------------------------
  // COPY FORMATTING (ensures date is always included)
  // --------------------------------------------------------------------------

  // Store-backed copy is virtualized-only: when off-screen rows are unmounted, a
  // spanning selection is reconstructed from `deduplicatedMessages` via the caller's
  // faithful formatter. The non-virtualized list collects the same metadata from the DOM.
  useMessageCopyFormatter({
    containerRef: scrollContainerRef,
    locale: copyLocale,
    enabled: !staticMode,
    messages: virtualized ? deduplicatedMessages : undefined,
    formatForCopy: virtualized ? formatMessageForCopy : undefined,
  })

  // Multi-message copy with sender headers. Live lists only: previews keep the browser's copy.
  useMessageCopy(scrollContainerRef, !staticMode)

  // A static preview lands its target row itself, outside the positioning controller.
  useStaticContextLanding(scrollContainerRef, staticRows?.landOn)

  // Virtualization-friendly bulk copy: Cmd/Ctrl+A selects the whole loaded conversation,
  // Shift-click defines a range; copy reconstructs from the in-memory array via the caller's
  // formatter. Decoupled from DOM text selection (which can't span unmounted rows).
  const { copySelectedIds, selectionCount, copySelected, clearSelection } =
    useMessageRangeSelection({
      containerRef: scrollContainerRef,
      messages: deduplicatedMessages,
      formatForCopy: formatMessageForCopy,
      getMessageId,
      conversationId,
      locale: copyLocale,
      enabled: !staticMode,
    })

  const rowClass = useCallback((id: string) =>
    copySelectedIds.has(id) ? 'message-row copy-selected' : 'message-row', [copySelectedIds])

  // --------------------------------------------------------------------------
  // RENDER: Message list (always render scroll container to preserve position)
  // --------------------------------------------------------------------------

  // No mutable tracking needed — firstNewRowId uniquely identifies one row

  // Detect Mac for keyboard shortcut display
  const isMac = typeof navigator !== 'undefined' && navigator.platform.toUpperCase().indexOf('MAC') >= 0

  // Sliding window: when the window is slid up (not at the live edge) the FAB becomes "jump to
  // latest" — recenter the resident window to the newest slice, then scroll to the bottom. Shown
  // whenever the window is slid up (newer content exists off-screen), not only past the FAB threshold.
  const windowSlidUp = windowAtLiveEdge === false
  const fabVisible = latestJumpVisible(showScrollToBottom, windowSlidUp, interactionMenuOpen)
  // The FAB badge is the ONE canonical count (never a resident-array or
  // below-viewport recount) — scrolling is navigation, not read state. Visibility (fabVisible,
  // above) is purely viewport-driven and independent of this; a fully-read conversation the reader
  // has scrolled up in shows a visible FAB with NO badge.
  const canonicalUnreadCount = unreadCount ?? 0
  // The divider's and pill's PRESENCE is governed solely by firstNewRowId; the count only supplies
  // their LABEL, and it is the rows under the divider rather than the FAB's unread remainder: the
  // divider stays put while reading lowers the canonical count. Gating existence on the count
  // would hide a divider the store already positioned while an async recount settles. `undefined`
  // falls back to the marker's generic "New messages" label instead of "0 new messages".
  const dividerSourceCount = firstNewMessageCount ?? canonicalUnreadCount
  const dividerCount = dividerSourceCount > 0 ? dividerSourceCount : undefined

  // The history button gets a fresh handler each render. Keep it and other
  // non-message content out of the renderer shared by all visible messages.
  const renderMessageItem = useCallback((item: RenderItem<T>): ReactNode => {
    if (item.kind !== 'message') return null
    const msg = item.message
    const rowId = messageRowId(msg) ?? msg.id
    return (
      <div
        className={rowClass(rowId)}
        data-message-id={msg.id}
        data-message-row-id={rowId}
        data-message-row-key={rowKeys.get(msg)}
        data-message-from={msg.from}
        data-message-received-at={messageRowReceipt(msg)}
        data-message-row-alias={msg.localRowRef && messageRowId(msg.localRowRef)}
        data-stanza-id={msg.stanzaId}
        data-origin-id={msg.originId}
        // Bulk-copy selection lives on the outer row and frames quote/reply cards.
        data-msg-selected={copySelectedIds.has(rowId) ? '' : undefined}
        style={shouldAnimateSentMessage(msg.id) ? { animation: 'message-send var(--fluux-duration-slow) var(--fluux-ease-standard)' } : undefined}
      >
        {gapMarkers.has(msg) && onCatchUpHistory && (
          <HistoryGapMarker onLoadMore={() => onCatchUpHistory(gapMarkers.get(msg)!)} isLoading={isCatchingUp ?? false} />
        )}
        {item.isFirstNew && (
          <NewMessageMarker count={dividerCount} provisional={firstNewMessageIsProvisional} labelRef={unreadDividerLabelRef} />
        )}
        <MessageRowContent message={msg} index={item.indexInGroup} groupMessages={item.groupMessages} nextInGroup={item.groupMessages[item.indexInGroup + 1]} showNewMarker={item.isFirstNew} renderMessage={renderMessage} onMediaLoad={handleMediaLoad} />
      </div>
    )
  }, [
    rowClass, copySelectedIds, rowKeys, shouldAnimateSentMessage, gapMarkers, onCatchUpHistory,
    isCatchingUp, dividerCount, firstNewMessageIsProvisional, renderMessage, handleMediaLoad,
  ])

  const renderOtherItem = (item: RenderItem<T>): ReactNode => {
    switch (item.kind) {
      case 'header':
        return isHistoryComplete ? (
          <div data-row-kind="header">
            {historyUnavailable && <HistoryUnavailableMarker />}
            <HistoryStartMarker />
          </div>
        ) : onScrollToTop ? (
          <div data-row-kind="header" className="flex flex-col items-center py-3">
            {historyUnavailable && <HistoryUnavailableMarker />}
            <div className="flex justify-center">
            <button
              type="button"
              onClick={handleLoadEarlier}
              disabled={isLoadingOlder}
              className={`flex items-center gap-1 px-3 py-1.5 text-xs rounded-full transition-colors ${
                isLoadingOlder
                  ? 'text-fluux-muted cursor-wait'
                  : 'text-fluux-muted hover:text-fluux-text hover:bg-fluux-hover'
              }`}
            >
              {isLoadingOlder ? <Loader2 className="size-4 animate-spin" /> : <ChevronUp className="size-4" />}
              {t('chat.loadEarlierMessages')}
              </button>
            </div>
          </div>
        ) : null
      case 'date':
        return (
          <div data-row-kind="date" data-date-separator={item.date}>
            <DateSeparator date={item.date} onSelect={onJumpToDate} />
          </div>
        )
      case 'footer':
        // Typing indicator is NOT rendered here — it lives in a slim band BELOW the scrollport (see the
        // typing band after the scroller). Breathing room only; it stays a fixed pb-1.5 (6px) whether or not
        // anyone is typing, giving >= 4px clearance for `message-send` translateY on WebKit while keeping
        // the footer row's measured height constant so it can never re-pin the list.
        return (
          <div data-row-kind="footer">
            {extraContent}
            <div className="pb-1.5" />
          </div>
        )
    }
  }

  // Track whether the FAB has ever been shown in this mount so the exit animation (whose first
  // keyframe is fully-visible) never runs on a fresh open-at-bottom, which would flash the FAB.
  // MessageList is remounted per conversation via `key`, so this state resets on every open.
  const [hasFabBeenVisible, setHasFabBeenVisible] = useState(false)
  if (fabVisible && !hasFabBeenVisible) setHasFabBeenVisible(true)
  const handleJumpToBottom = () => {
    releaseInteractionHold(false)
    if (windowSlidUp && onJumpToLatest) {
      // Recenter the resident window to the newest slice, then scroll to the bottom. If the
      // recenter rejects, still scroll to the current resident bottom rather than doing nothing.
      Promise.resolve(onJumpToLatest())
        .then(() => scrollToBottom())
        .catch(() => scrollToBottom())
    } else {
      scrollToBottom()
    }
  }

  // Committed row offsets can move the unread label or an inline date pill without scrolling.
  useLayoutEffect(() => {
    if (virtualized) {
      refreshUnreadOverlapRef.current?.()
      refreshDatePillsCoveredByFind(scrollContainerRef.current)
    }
  })

  return (
    <ForwardMessageProvider conversationId={conversationId}>
    <LiveEdgeGrowthContext.Provider value={runKeepingLiveEdge}>
    <RowLayoutContext.Provider value={virtualized || staticMode ? undefined : handleRowLayoutChange}>
    <MessageInteractionContext.Provider value={interaction.context}>
    <MessageTargetProvider value={requestMessageTarget}>
    <MessageWidthProvider containerRef={scrollContainerRef}>
    <div className="relative flex-1 flex flex-col min-h-0">
      {/* Scrollable message container - always mounted to preserve scroll position */}
      <div
        ref={setScrollContainerRef}
        onScroll={handleScroll}
        onWheel={handleWheel}
        className="flex-1 overflow-y-auto overflow-x-hidden px-4 pt-4 pb-0 overscroll-contain"
        style={{ overflowAnchor: 'auto' }}
        data-message-list
        data-message-interaction={interaction.heldMessageId ?? undefined}
      >
        {hasContent && <div aria-hidden="true" data-scroll-fade="top" className="message-scroll-fade-top" />}

        {/* Loading state */}
        {showLoading && loadingState}

        {/* Empty state */}
        {showEmpty && (
          emptyState || (
            <div className="flex-1 flex flex-col items-center justify-center text-fluux-muted h-full gap-3">
              <div className="size-16 rounded-full bg-fluux-brand/10 border border-fluux-brand/25 flex items-center justify-center">
                <MessageCircle className="size-7 text-fluux-brand" />
              </div>
              <p className="text-sm">{t('chat.noMessages')}</p>
            </div>
          )
        )}

        {/* Only the flat list needs a content ResizeObserver. Attaching it to the spacer
            forces a scrollHeight read on mount even though the virtualizer owns resizing. */}
        {hasContent && (virtualized ? (
        /* Virtualized: the wrapper is the spacer; only the visible window mounts. */
        <VirtualizerSpacer
          height={virtualizer.getTotalSize()}
          commitLayout={commitVirtualizerLayout}
        >
          {virtualizer.getVirtualItems().map((v) => (
            <VirtualRow
              key={virtualItems[v.index].key}
              item={virtualItems[v.index]}
              index={v.index}
              start={v.start}
              measureElement={virtualizer.measureElement}
              renderItem={virtualItems[v.index].kind === 'message' ? renderMessageItem : renderOtherItem}
            />
          ))}
        </VirtualizerSpacer>
        ) : (
        <div ref={contentWrapperRef}>
          {/* History start marker - shown when all server history has been loaded */}
          {isHistoryComplete && <HistoryStartMarker />}

          {/* Load earlier messages button - shown when more history available */}
          {!isHistoryComplete && onScrollToTop && (
            <div className="flex justify-center py-3">
              <button
                type="button"
                onClick={handleLoadEarlier}
                disabled={isLoadingOlder}
                className={`flex items-center gap-1 px-3 py-1.5 text-xs rounded-full transition-colors ${
                  isLoadingOlder
                    ? 'text-fluux-muted cursor-wait'
                    : 'text-fluux-muted hover:text-fluux-text hover:bg-fluux-hover'
                }`}
              >
                {isLoadingOlder ? (
                  <Loader2 className="size-4 animate-spin" />
                ) : (
                  <ChevronUp className="size-4" />
                )}
                {t('chat.loadEarlierMessages')}
              </button>
            </div>
          )}

          {/* Messages grouped by date */}
          {groupedMessages.map((group, groupIndex) => (
            <div key={`${group.date}-${groupIndex}`}>
              <div data-date-separator={group.date}>
                <DateSeparator date={group.date} onSelect={onJumpToDate} />
              </div>
              {group.messages.map((msg, idx) => {
                const rowId = staticMode && getStaticMessageId ? getStaticMessageId(msg) : messageRowId(msg) ?? msg.id
                const showNewMarker = firstNewRowId === rowId

                const gapStart = gapMarkers.get(msg)

                // `key={undefined}` counts as a MISSING key for React (it warns
                // and falls back to positional reconciliation), so an id-less
                // message needs another stable identifier.
                const rowKey = staticMode && getStaticMessageId ? rowId : rowKeys.get(msg) || msg.stanzaId || msg.originId || `${group.date}-pos-${idx}`

                return (
                  <div
                    key={rowKey}
                    className={rowClass(rowId)}
                    data-message-id={msg.id}
                    data-message-row-id={rowId}
                    data-message-row-key={rowKeys.get(msg)}
                    data-message-from={msg.from}
                    data-message-received-at={messageRowReceipt(msg)}
                    data-message-row-alias={msg.localRowRef && messageRowId(msg.localRowRef)}
                    data-stanza-id={msg.stanzaId}
                    data-origin-id={msg.originId}
                    data-msg-selected={copySelectedIds.has(rowId) ? '' : undefined}
                    style={shouldAnimateSentMessage(msg.id) ? { animation: 'message-send var(--fluux-duration-slow) var(--fluux-ease-standard)' } : undefined}
                  >
                    {gapStart !== undefined && onCatchUpHistory && (
                      <HistoryGapMarker onLoadMore={() => onCatchUpHistory(gapStart)} isLoading={isCatchingUp ?? false} />
                    )}
                    {showNewMarker && (
                      <NewMessageMarker count={dividerCount} provisional={firstNewMessageIsProvisional} />
                    )}
                    <MessageRowContent message={msg} index={idx} groupMessages={group.messages} nextInGroup={group.messages[idx + 1]} showNewMarker={showNewMarker} renderMessage={renderMessage} onMediaLoad={handleMediaLoad} />
                  </div>
                )
              })}
            </div>
          ))}

          {/* Extra content after messages */}
          {extraContent}

          {/* Bottom breathing room. The typing indicator lives in its own band below the scrollport
              (see after the scroller), so this stays constant — see the footer render case above. */}
          <div className="pb-1.5" />
        </div>
        ))}
      </div>

      {/* At the top-center slot the date yields to the inline unread label or the jump pill. */}
      {virtualized && hasContent && (
        <FloatingDateHeader
          scrollerRef={scrollContainerRef}
          getTopDate={getTopDate}
          unreadDividerLabelRef={firstNewRowId ? unreadDividerLabelRef : undefined}
          refreshUnreadOverlapRef={refreshUnreadOverlapRef}
          suppressed={!!firstNewRowId && markerAboveViewport}
          onSelect={onJumpToDate}
        />
      )}

      {/* Jump-to-last-read pill — shown while the "New messages" divider sits above the viewport.
          Presence stays governed by firstNewRowId (matching the divider); the pill's own
          count>0 ternary already degrades to "You were away" when the count isn't (yet) known
          (Read-state PR B, Task 12 — same rationale as dividerCount above). */}
      <JumpToLastReadPill
        visible={!!firstNewRowId && markerAboveViewport}
        count={dividerCount ?? 0}
        onJump={scrollToMarker}
      />

      {/* Typing indicator — a permanent slim constant-height (`h-5`) band BELOW the scrollport.
          Reserving a fixed 20px single-line slot guarantees 0px scrollport resize and 0px message
          jump whenever participants start or stop typing, while keeping the gap above the composer
          compact. Gated off in staticMode so static preview cards do not get a dead footer bar. */}
      {!staticMode && <TypingBand typing={typing} typingBandRef={typingBandRef} />}

      {/* Scroll to bottom FAB with spring animation */}
      <div
        data-fab-container="scroll-to-bottom"
        hidden={interactionMenuOpen}
        className={`absolute bottom-4 end-4 z-40 ${fabAnimationClass(fabVisible, hasFabBeenVisible)}`}
        inert={!fabVisible}
      >
        <Tooltip content={t('chat.scrollToBottom') + ` (${isMac ? '⌘↓' : 'Ctrl+↓'})`} position="left">
          <button
            type="button"
            onClick={handleJumpToBottom}
            data-fab="scroll-to-bottom"
            className="size-10 rounded-full bg-fluux-float border border-fluux-border shadow-lg flex items-center justify-center text-fluux-muted hover:text-fluux-text hover:bg-fluux-float-hover transition-colors duration-150 active:scale-95"
            aria-label={t('chat.scrollToBottom')}
            tabIndex={fabVisible ? 0 : -1}
          >
            {canonicalUnreadCount > 0 && (
              <span className="absolute -top-1.5 -end-1.5 min-w-5 h-5 px-1 rounded-full bg-fluux-badge text-fluux-badge-text text-xs font-semibold flex items-center justify-center">
                {formatUnreadCount(canonicalUnreadCount)}
              </span>
            )}
            <ChevronDown className="size-5" />
          </button>
        </Tooltip>
      </div>
      <MessageSelectionBar count={selectionCount} onCopy={copySelected} onClear={clearSelection} />
    </div>
    </MessageWidthProvider>
    </MessageTargetProvider>
    </MessageInteractionContext.Provider>
    </RowLayoutContext.Provider>
    </LiveEdgeGrowthContext.Provider>
    </ForwardMessageProvider>
  )
}

function TypingBand({ typing, typingBandRef }: {
  typing: MessageListProps<BaseMessage>['typing']
  typingBandRef: RefObject<HTMLDivElement | null>
}) {
  const source = typing?.users ?? EMPTY_TYPING_USERS
  const users = Array.isArray(source) ? source : use(source)

  return (
    <div ref={typingBandRef} data-typing-band className="shrink-0 h-5 px-4 flex items-center overflow-hidden pointer-events-none">
      {users.length > 0 && (
        <div
          data-typing-pill
          className="inline-flex items-center max-w-[calc(100%-4rem)] rounded-full bg-fluux-float/80 border border-fluux-border/50 px-2 transition-opacity duration-150"
        >
          <TypingIndicator
            typingUsers={users}
            formatUser={typing?.format}
            variant="compact"
            maxLines={1}
            className="text-[11px] leading-4 gap-1"
          />
        </div>
      )}
    </div>
  )
}
