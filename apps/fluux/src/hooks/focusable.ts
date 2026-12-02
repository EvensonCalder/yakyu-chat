// @scope.file app.hooks.focusable
// @hash sha256:a98910d6fe14df01
// Defines the shared Tab-order focusable CSS selector and DOM-order element collector for light-DOM containers.
// Explicitly filters out matched controls carrying tabindex="-1" since element selectors like button and a[href] still match them.
// Tab-order focusable elements, excluding programmatically-removed ones.
export const FOCUSABLE_SELECTOR =
  'input:not([disabled]), textarea:not([disabled]), select:not([disabled]), ' +
  'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])'

/** Focusable descendants of `container`, in DOM (tab) order. */
export function getFocusableElements(container: HTMLElement): HTMLElement[] {
  // The selector's `button`/`a[href]` clauses still match elements with tabindex="-1",
  // so this filter is required to exclude them from the focusable set.
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => el.getAttribute('tabindex') !== '-1'
  )
}
