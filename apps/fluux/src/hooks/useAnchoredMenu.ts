// @scope.file app.hooks.use_anchored_menu
// @hash sha256:5e871ed86c6eab03
// @ref default app.hooks.floating_viewport sha256:1b1fac004beede65
// Measures a toggle trigger and rendered dropdown menu to position the menu within the usable floating viewport, flipping vertically when space is tight and optionally matching trigger width.
// Re-measures synchronously on commit and via ResizeObserver so submenu size changes never paint at stale coordinates.
import { useLayoutEffect, useRef, useState } from 'react'
import { MENU_VIEWPORT_PADDING, type MenuPoint } from './useMenuViewportClamp'
import { getFloatingViewport, limitFloatingHeight, type FloatingViewport } from './floatingViewport'

/** Vertical side the menu opens toward, relative to its trigger. */
export type MenuDirection = 'down' | 'up'

/** Horizontal edge alignment relative to the trigger. */
export type MenuAlign = 'start' | 'end'

/** Gap (px) between the trigger and the menu. */
const MENU_TRIGGER_GAP = 8

interface TriggerRect {
  left: number
  right?: number
  width?: number
  top: number
  bottom: number
}

interface Size {
  width: number
  height: number
}

/**
 * Position a `menu`-sized box next to `trigger`, clamped inside `viewport`.
 *
 * Horizontally the menu is left-aligned (`start`) or right-aligned (`end`) to
 * the trigger and shifted to stay inside the viewport. Vertically it opens
 * toward `direction`, flips to the other side when there isn't room, and pins
 * inside the viewport as a last resort. Pure function — unit testable.
 */
export function anchorMenuToTrigger(
  trigger: TriggerRect,
  menu: Size,
  viewport: FloatingViewport,
  direction: MenuDirection = 'down',
  gap: number = MENU_TRIGGER_GAP,
  padding: number = MENU_VIEWPORT_PADDING,
  align: MenuAlign = 'start',
): MenuPoint {
  // Horizontal: align to start or end edge of trigger, clamp within the viewport.
  let x = align === 'end' && trigger.right !== undefined
    ? trigger.right - menu.width
    : trigger.left
  if (x + menu.width > viewport.width - padding) {
    x = viewport.width - menu.width - padding
  }
  x = Math.max(padding, x)

  // Vertical: open toward `direction`, flip when the preferred side lacks room.
  const below = trigger.bottom + gap
  const above = trigger.top - gap - menu.height
  const fitsBelow = below + menu.height <= viewport.height - padding
  const minY = (viewport.top ?? 0) + padding
  const fitsAbove = above >= minY
  const pinned = Math.max(minY, viewport.height - menu.height - padding)

  let y: number
  if (direction === 'up') {
    y = fitsAbove ? above : fitsBelow ? below : pinned
  } else {
    y = fitsBelow ? below : fitsAbove ? above : pinned
  }

  return { x, y: viewport.top ? Math.max(minY, y) : y }
}

export interface UseAnchoredMenuOptions {
  /** Side the menu opens toward (defaults to `'down'`). */
  direction?: MenuDirection
  /** Horizontal edge alignment relative to the trigger (defaults to `'start'`). */
  align?: MenuAlign
  /** Match the menu's width to its trigger element so it never overhangs its container. */
  matchWidth?: boolean
}

/**
 * Positions a toggle-button dropdown next to its trigger and keeps it inside
 * the viewport.
 *
 * A fixed-width menu anchored to a header/sidebar button near a screen edge
 * would otherwise grow off-screen on narrow (mobile) layouts. This measures the
 * trigger and the rendered menu, then places the menu via {@link
 * anchorMenuToTrigger} so it never overflows: it can open `'down'` or `'up'`
 * (flipping when there's no room) and shifts left to stay on screen.
 *
 * Usage: attach `triggerRef` to the trigger button, `menuRef` to the menu, and
 * render the menu with `fixed` positioning and `position` as inline `left`/`top`.
 * Measuring the trigger directly (rather than a click event) keeps the menu
 * placed correctly even when it is opened programmatically.
 */
export function useAnchoredMenu<T extends HTMLElement = HTMLButtonElement>(
  isOpen: boolean,
  { direction = 'down', align = 'start', matchWidth = false }: UseAnchoredMenuOptions = {},
) {
  const triggerRef = useRef<T>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const [position, setPosition] = useState<MenuPoint>({ x: 0, y: 0 })
  const [width, setWidth] = useState<number | undefined>(undefined)
  const placeRef = useRef<(() => void) | null>(null)
  const optionsRef = useRef({ direction, align, matchWidth })
  optionsRef.current = { direction, align, matchWidth }

  useLayoutEffect(() => {
    if (!isOpen || !triggerRef.current || !menuRef.current) return

    const menuElement = menuRef.current
    const triggerElement = triggerRef.current
    let restoreHeight = () => {}
    const place = () => {
      const { direction: dir, align: alignment, matchWidth: match } = optionsRef.current
      restoreHeight()
      const viewport = getFloatingViewport()
      restoreHeight = limitFloatingHeight(menuElement, viewport)
      const trigger = triggerElement.getBoundingClientRect()
      const menu = menuElement.getBoundingClientRect()
      const effectiveWidth = match && trigger.width > 0 ? Math.round(trigger.width) : undefined
      setWidth((prev) => (prev === effectiveWidth ? prev : effectiveWidth))
      const menuSize = effectiveWidth ? { width: effectiveWidth, height: menu.height } : menu
      const next = anchorMenuToTrigger(trigger, menuSize, viewport, dir, undefined, undefined, alignment)
      setPosition((prev) => (prev.x === next.x && prev.y === next.y ? prev : next))
    }
    placeRef.current = place
    place()
    const observer = new ResizeObserver(place)
    observer.observe(menuElement)
    observer.observe(triggerElement)
    window.addEventListener('resize', place)
    return () => {
      placeRef.current = null
      observer.disconnect()
      window.removeEventListener('resize', place)
      restoreHeight()
    }
  }, [isOpen])

  // A render can change the menu's size, as when a submenu replaces its parent
  // list. Measure in that commit: the resize observer reports only after the
  // browser has painted the new size at the old position.
  useLayoutEffect(() => {
    placeRef.current?.()
  })

  return { triggerRef, menuRef, position, width }
}
