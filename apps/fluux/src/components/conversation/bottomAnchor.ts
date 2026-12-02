// @scope.file app.scroll.bottom_anchor
// @hash sha256:c1a94b0374cfeb44
// @implements spec.message_scroll sha256:dd28ca68219dcb9c
// @ref default app.components.conversation.message_row_identity sha256:92b97ff24ddfe858
// Capture content-stable bottom-visible row anchors and viewport geometry in a single bounding-rect pass so scroll and wheel handlers never double-scan all rendered message rows.
import type { ScrollAnchor } from '@/utils/scrollStateManager'
import { findMessageRowElement, messageRowElements, readMessageRowId } from './messageRowIdentity'
import type { ViewportGeometry } from './viewportSession'

const clamp01 = (n: number) => (n < 0 ? 0 : n > 1 ? 1 : n)

export interface BottomAnchorHit {
  anchor: ScrollAnchor
  element: HTMLElement
  rect: DOMRect
  scrollerTop: number
}

export function findBottomAnchorWithElement(
  scroller: HTMLElement,
  viewportH = scroller.clientHeight,
): BottomAnchorHit | null {
  const rows = messageRowElements(scroller)
  const rowCount = rows.length
  if (rowCount === 0) return null

  // Measure with getBoundingClientRect (relative to the scroller), NOT offsetTop. Under
  // virtualization each `.message-row` sits inside its own `position:absolute` `[data-index]`
  // wrapper, which is the row's offsetParent — so `offsetTop` is ~0 for EVERY row.
  const sTop = scroller.getBoundingClientRect().top
  let best: HTMLElement | null = null
  let bestRect: DOMRect | null = null
  let bestTop = -Infinity
  for (const node of rows) {
    const el = node as HTMLElement
    const rect = el.getBoundingClientRect()
    if (rect.height <= 0 && el.offsetHeight <= 0) continue
    const relTop = rect.top - sTop
    if (relTop < viewportH && relTop > bestTop) {
      best = el
      bestRect = rect
      bestTop = relTop
    }
  }
  if (best === null) {
    best = rows[rowCount - 1] as HTMLElement
    bestRect = best.getBoundingClientRect()
  }
  const messageId = readMessageRowId(best)
  if (!messageId || !bestRect) return null
  const rowHeight = bestRect.height || 1
  const topRel = bestRect.top - sTop
  const point = viewportH - topRel
  const bottomGapPx = point - rowHeight
  return {
    anchor: { messageId, fraction: clamp01(point / rowHeight), ...(bottomGapPx > 0 ? { bottomGapPx } : {}) },
    element: best,
    rect: bestRect,
    scrollerTop: sTop,
  }
}

export function readViewportGeometry(
  scroller: HTMLElement,
  preferredRowId?: string,
  precomputedBottom?: BottomAnchorHit | null,
): ViewportGeometry {
  const geometry: ViewportGeometry = {
    top: scroller.scrollTop,
    height: scroller.scrollHeight,
    client: scroller.clientHeight,
  }
  const bottomHit = precomputedBottom !== undefined ? precomputedBottom : findBottomAnchorWithElement(scroller, geometry.client)
  const visibleId = bottomHit?.anchor.messageId
  const scrollerRectTop = bottomHit ? bottomHit.scrollerTop : scroller.getBoundingClientRect().top
  const scrollerTop = scrollerRectTop + scroller.clientTop
  const visibleRect = bottomHit?.rect
  geometry.visibleAnchor = visibleId && visibleRect && visibleRect.bottom > scrollerTop &&
    visibleRect.top < scrollerTop + geometry.client
    ? { rowId: visibleId, top: visibleRect.top - scrollerTop + geometry.top } : null
  const preferred = preferredRowId && preferredRowId !== visibleId
    ? findMessageRowElement(scroller, preferredRowId)
    : preferredRowId && preferredRowId === visibleId
      ? bottomHit?.element ?? null
      : null
  const rowId = preferred ? preferredRowId : visibleId
  if (rowId) {
    if (preferred && preferred !== bottomHit?.element) {
      geometry.anchor = {
        rowId,
        top: preferred.getBoundingClientRect().top - scrollerTop + geometry.top,
      }
    } else if (visibleRect) {
      geometry.anchor = {
        rowId,
        top: visibleRect.top - scrollerTop + geometry.top,
      }
    }
  }
  return geometry
}

export function findBottomAnchor(scroller: HTMLElement, viewportH = scroller.clientHeight): ScrollAnchor | null {
  return findBottomAnchorWithElement(scroller, viewportH)?.anchor ?? null
}
