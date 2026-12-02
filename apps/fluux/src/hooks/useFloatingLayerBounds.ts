// @scope.file app.hooks.use_floating_layer_bounds
// @hash sha256:18ed7c9cde8f72f5
// @ref default app.hooks.floating_viewport sha256:1b1fac004beede65
// Keeps a floating DOM layer within the usable viewport below any reserved desktop titlebar by limiting its height and applying a vertical translate adjustment on mount, resize, and layout changes.
// Uses a re-entrancy guard to prevent ResizeObserver feedback loops and restores original inline styles on cleanup.
import { useLayoutEffect, type RefObject } from 'react'
import { getFloatingViewport, limitFloatingHeight } from './floatingViewport'

export function useFloatingLayerBounds(ref: RefObject<HTMLElement | null>, active = true, padding = 8) {
  useLayoutEffect(() => {
    const element = ref.current
    if (!active || !element) return
    const translate = element.style.translate
    let restoreHeight = () => {}
    let placing = false
    let applied = false
    const place = () => {
      if (placing) return
      const viewport = getFloatingViewport()
      if (!viewport.top) {
        if (!applied) return
        placing = true
        try {
          restoreHeight()
          restoreHeight = () => {}
          element.style.translate = translate
          applied = false
        } finally {
          placing = false
        }
        return
      }
      placing = true
      try {
        restoreHeight()
        element.style.translate = translate
        restoreHeight = limitFloatingHeight(element, viewport, padding)
        const box = element.getBoundingClientRect()
        const y = Math.max(viewport.top + padding, Math.min(box.top, viewport.height - box.height - padding))
        const delta = Math.round(y - box.top)
        element.style.translate = delta === 0 ? translate : `0 ${delta}px`
        applied = true
      } finally {
        placing = false
      }
    }
    place()
    const observer = new ResizeObserver(place)
    observer.observe(element)
    if (element.parentElement) observer.observe(element.parentElement)
    window.addEventListener('resize', place)
    return () => {
      observer.disconnect()
      window.removeEventListener('resize', place)
      restoreHeight()
      element.style.translate = translate
    }
  }, [ref, active, padding])
}
