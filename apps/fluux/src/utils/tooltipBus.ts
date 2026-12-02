// @scope.file app.utils.tooltip_bus
// @hash sha256:604dfaced236b0bb
// Decouple portaled high-z-index tooltips from modals and popover menus via a DOM CustomEvent dismissal bus and ref-counted hover suspension so lingering tooltips never float above keyboard-opened dialogs or dropdowns.

/**
 * Tiny global bus to dismiss every visible (or pending) tooltip at once.
 *
 * Tooltips portal to `document.body` at a very high z-index (see Tooltip.tsx),
 * so a tooltip left hovering over the UI floats ABOVE modals like the Cmd-K
 * command palette. Keyboard-opened modals never fire the pointerdown/blur that
 * would otherwise dismiss a tooltip, so we dismiss them explicitly the moment a
 * modal opens (see modalStore.ts).
 *
 * A DOM CustomEvent keeps the contract decoupled: the modal store dispatches,
 * each Tooltip instance listens — neither imports the other.
 */
const DISMISS_TOOLTIPS_EVENT = 'fluux:dismiss-tooltips'

let hoverSuspendCount = 0

/** Ask every mounted Tooltip to hide itself (and cancel any pending show). */
export function dismissAllTooltips(): void {
  if (typeof window === 'undefined') return
  window.dispatchEvent(new Event(DISMISS_TOOLTIPS_EVENT))
}

/**
 * Temporarily suppress hover tooltips while an overlay menu/popover is open
 * so portaled tooltips (z-index 9999) cannot render on top of dropdown items.
 * Ref-counted; immediately dismisses any visible or pending tooltip.
 * Returns an idempotent cleanup function.
 */
export function suspendHoverTooltips(): () => void {
  hoverSuspendCount += 1
  dismissAllTooltips()
  let released = false
  return () => {
    if (released) return
    released = true
    hoverSuspendCount = Math.max(0, hoverSuspendCount - 1)
  }
}

/** Whether hover tooltips are currently suppressed by an open menu/popover. */
export function areHoverTooltipsSuspended(): boolean {
  return hoverSuspendCount > 0
}

/** Subscribe to the dismiss signal. Returns an unsubscribe function. */
export function onDismissAllTooltips(handler: () => void): () => void {
  if (typeof window === 'undefined') return () => {}
  window.addEventListener(DISMISS_TOOLTIPS_EVENT, handler)
  return () => window.removeEventListener(DISMISS_TOOLTIPS_EVENT, handler)
}
