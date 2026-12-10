// @scope.file app.components.conversation.date_pill_focus
// @hash sha256:1cef77f8ea978033
// Tracks visibility, find-bar overlap occlusion, and accessible focus fallback for inline and floating date pills. Observes resize, DOM mutations, and capturing scroll events to mark find-covered pills inert/aria-hidden and shift focus to conversation actions when a focused pill becomes occluded.
const findCoverageUpdates = new WeakMap<HTMLElement, () => void>()
const findCoverageCleanups = new WeakMap<HTMLElement, () => void>()
let activeFindObservers = 0

function isRectCoveredByFind(rect: DOMRect, cover: DOMRect, list?: DOMRect): boolean {
  const left = Math.max(0, rect.left, list?.left ?? 0)
  const right = Math.min(window.innerWidth, rect.right, list?.right ?? window.innerWidth)
  const top = Math.max(0, rect.top, list?.top ?? 0)
  const bottom = Math.min(window.innerHeight, rect.bottom, list?.bottom ?? window.innerHeight)
  return right > left && bottom > top && cover.left <= left && cover.right >= right && cover.top <= top && cover.bottom >= bottom
}

/** A date opener must still be visible, including inside the clipped timeline. */
export function isDatePillVisible(opener: HTMLElement | null): opener is HTMLElement {
  if (!opener?.isConnected || opener.closest('[inert], [aria-hidden="true"]')) return false
  const style = getComputedStyle(opener)
  if (style.display === 'none' || style.visibility === 'hidden') return false
  const rect = opener.getBoundingClientRect()
  const list = opener.closest('[data-message-list]')?.getBoundingClientRect()
  const top = Math.max(0, list?.top ?? 0)
  const bottom = Math.min(window.innerHeight, list?.bottom ?? window.innerHeight)
  // Cancellation can restore focus before the coverage observer sees a layout change.
  return rect.width > 0 && rect.height > 0 && rect.bottom > top && rect.top < bottom &&
    rect.right > 0 && rect.left < window.innerWidth && !isDatePillCoveredByFind(opener)
}

/** The existing conversation menu remains reachable when a date pill disappears. */
export function focusConversationActions(from: HTMLElement | null) {
  const root = from?.closest('[data-conversation-thread]')
  if (root?.closest('[inert], [aria-hidden="true"]')) return
  root?.querySelector<HTMLElement>('[data-header-overflow-trigger]')?.focus({ preventScroll: true })
}

export function refreshDatePillsCoveredByFind(from: HTMLElement | null) {
  if (activeFindObservers === 0 || !from) return
  const root = from.closest<HTMLElement>('[data-conversation-thread]')
  if (root) findCoverageUpdates.get(root)?.()
}

export function isDatePillCoveredByFind(pill: HTMLElement, find = pill.closest('[data-conversation-thread]')?.querySelector<HTMLElement>('[data-find-on-page-bar]')) {
  if (!find || !pill.matches('[data-date-pill]')) return false
  const rect = pill.getBoundingClientRect()
  const cover = find.getBoundingClientRect()
  const list = pill.closest('[data-message-list]')?.getBoundingClientRect()
  return isRectCoveredByFind(rect, cover, list)
}

export function observeDatePillsCoveredByFind(root: HTMLElement) {
  const find = root.querySelector<HTMLElement>('[data-find-on-page-bar]')
  if (!find) return
  // Dispose any prior observer attached to this root so activeFindObservers cannot leak.
  findCoverageCleanups.get(root)?.()
  const pills = new Set<HTMLElement>()
  let rafId: number | null = null
  const setCovered = (pill: HTMLElement, covered: boolean) => {
    pill.toggleAttribute('data-find-covered', covered)
    // The floating wrapper's inert state belongs to the live-edge and unread controls.
    pill.toggleAttribute('inert', covered)
    if (covered) pill.setAttribute('aria-hidden', 'true')
    else pill.removeAttribute('aria-hidden')
  }
  const update = () => {
    if (rafId !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafId)
      rafId = null
    }
    const current = new Set(root.querySelectorAll<HTMLElement>('[data-date-pill]'))
    for (const pill of pills) {
      if (!current.has(pill)) { resize.unobserve(pill); pills.delete(pill) }
    }
    // Hoist shared DOM reads outside the pill loop and batch all reads before writes.
    const coverRect = find.getBoundingClientRect()
    const listEl = root.querySelector<HTMLElement>('[data-message-list]')
    const listRect = listEl?.getBoundingClientRect()
    const changes: Array<{ pill: HTMLElement; covered: boolean }> = []
    for (const pill of current) {
      if (!pills.has(pill)) { pills.add(pill); resize.observe(pill) }
      const rect = pill.getBoundingClientRect()
      const covered = isRectCoveredByFind(rect, coverRect, listEl?.contains(pill) ? listRect : undefined)
      if (covered !== pill.hasAttribute('data-find-covered')) {
        changes.push({ pill, covered })
      }
    }
    if (changes.length === 0) return
    const active = document.activeElement
    let moveFocus = false
    for (const { pill, covered } of changes) {
      if (covered && active === pill) moveFocus = true
      setCovered(pill, covered)
    }
    if (moveFocus) focusConversationActions(root)
  }
  const scheduleUpdate = () => {
    if (typeof requestAnimationFrame !== 'function') {
      update()
      return
    }
    if (rafId !== null) return
    rafId = requestAnimationFrame(() => {
      rafId = null
      update()
    })
  }
  const resize = new ResizeObserver(scheduleUpdate)
  const mutations = new MutationObserver(scheduleUpdate)
  const cleanup = () => {
    if (rafId !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafId)
      rafId = null
    }
    if (findCoverageUpdates.get(root) === update) {
      findCoverageUpdates.delete(root)
      findCoverageCleanups.delete(root)
      activeFindObservers = Math.max(0, activeFindObservers - 1)
    }
    resize.disconnect()
    mutations.disconnect()
    root.removeEventListener('scroll', scheduleUpdate, true)
    for (const pill of pills) setCovered(pill, false)
  }
  findCoverageUpdates.set(root, update)
  findCoverageCleanups.set(root, cleanup)
  activeFindObservers += 1
  resize.observe(root)
  resize.observe(find)
  mutations.observe(root, { childList: true, subtree: true })
  root.addEventListener('scroll', scheduleUpdate, true)
  update()
  return cleanup
}
