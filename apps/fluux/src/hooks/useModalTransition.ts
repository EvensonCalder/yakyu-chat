// @scope.file app.hooks.use_modal_transition
// @hash sha256:8fa5f234b666d549
// Coordinates CSS enter/exit animation classes and timed onClose invocation (MODAL_EXIT_MS) for modals, skipping exit delays when data-motion="reduced" or OS reduced-motion preference is active.
// Guards requestClose with a ref so repeated close triggers fire onClose at most once and clears any pending exit timer on unmount.
import { useCallback, useEffect, useRef, useState } from 'react'

/** Exit animation duration. Matches --fluux-duration-fast in index.css. */
export const MODAL_EXIT_MS = 150

/** Whether motion should be suppressed: explicit data-motion wins, else the OS query. */
function isReducedMotion(): boolean {
  const attr = document.documentElement.getAttribute('data-motion')
  if (attr === 'reduced') return true
  if (attr === 'full') return false
  return (
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  )
}

interface ModalTransitionOptions {
  /** Override the enter animation class (e.g. the command palette's drop). */
  panelInClass?: string
}

/**
 * Drives a modal's enter and exit animation. The panel and scrim get enter
 * classes on mount; `requestClose` swaps to the exit classes, then calls the
 * caller's `onClose` after the exit animation (so the parent unmounts on
 * schedule). When motion is reduced the exit is skipped and onClose fires at
 * once. A double close fires onClose only once.
 */
export function useModalTransition(options?: ModalTransitionOptions) {
  const [isClosing, setIsClosing] = useState(false)
  const closingRef = useRef(false)
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => () => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current)
      timerRef.current = null
    }
  }, [])

  const requestClose = useCallback((onClose: () => void) => {
    if (closingRef.current) return
    closingRef.current = true
    if (isReducedMotion()) {
      onClose()
      return
    }
    setIsClosing(true)
    timerRef.current = setTimeout(() => {
      timerRef.current = null
      onClose()
    }, MODAL_EXIT_MS)
  }, [])

  const panelClass = isClosing ? 'modal-panel-out' : (options?.panelInClass ?? 'modal-panel-in')
  const scrimClass = isClosing ? 'scrim-out' : 'scrim-in'

  return { panelClass, scrimClass, isClosing, requestClose }
}
