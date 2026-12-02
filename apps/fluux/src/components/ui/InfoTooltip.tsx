// @scope.file app.components.ui.info_tooltip
// @hash sha256:a15a803bf0d3017e
// @ref default app.hooks.use_is_mobile_web sha256:dad0b8d9b0b8fa50
// Wrap Tooltip in an accessible ? disclosure button that adapts between desktop hover/focus and mobile/explicit click triggers while blocking native label activation so inline help icons never toggle adjacent controls.
import { useEffect, useRef, type ReactNode } from 'react'
import { HelpCircle } from 'lucide-react'
import { Tooltip, type TooltipPosition } from '../Tooltip'
import { useIsMobileWeb } from '@/hooks/useIsMobileWeb'

export interface InfoTooltipProps {
  /** Tooltip body shown on hover/focus (desktop) or tap/click (mobile). */
  content: ReactNode
  /** Accessible label for the `?` trigger button. */
  label: string
  position?: TooltipPosition
  maxWidth?: string
  id?: string
  className?: string
  /**
   * `'auto'` (default) uses hover/focus on desktop and click on mobile.
   * `'click'` always opens on click/Enter/Space — use inside open menus/popovers
   * where global hover tooltips are suspended.
   */
  trigger?: 'auto' | 'click'
}

/**
 * Compact accessible `?` disclosure trigger wrapping `Tooltip`.
 *
 * Desktop uses hover + keyboard focus with a short 200ms delay; touch/mobile
 * uses tap/click with `showOnMobile`. Click events prevent native `<label>`
 * activation and stop React propagation so placing an `InfoTooltip` beside a
 * label or inside a settings row never accidentally toggles an associated
 * switch or checkbox.
 */
export function InfoTooltip({
  content,
  label,
  position = 'top',
  maxWidth = '300px',
  id,
  className = '',
  trigger = 'auto',
}: InfoTooltipProps) {
  const isMobile = useIsMobileWeb()
  const useClick = trigger === 'click' || isMobile
  const wrapperRef = useRef<HTMLSpanElement>(null)
  const parsedMaxWidth = Number.parseInt(maxWidth, 10) || 300
  const triggerClasses = `text-fluux-muted hover:text-fluux-text transition-colors inline-flex items-center justify-center rounded-full focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-fluux-brand ${className}`.trim()

  // Prevent native `<label>` default activation before the event reaches
  // React's root delegate, while still letting React's own click handler fire
  // for mobile/click-mode tooltips.
  useEffect(() => {
    const el = wrapperRef.current
    if (!el) return
    const preventLabelActivation = (e: MouseEvent) => {
      e.preventDefault()
    }
    el.addEventListener('click', preventLabelActivation)
    return () => el.removeEventListener('click', preventLabelActivation)
  }, [useClick])

  const stopClickPropagation = (e: React.MouseEvent) => {
    e.preventDefault()
    e.stopPropagation()
  }

  if (useClick) {
    return (
      <span
        ref={wrapperRef}
        id={id}
        className="inline-flex items-center"
        onClick={stopClickPropagation}
      >
        <Tooltip
          content={content}
          position={position}
          delay={200}
          maxWidth={parsedMaxWidth}
          triggerMode="click"
          triggerLabel={label}
          showOnMobile
          allowWhenSuspended
          openOnHover={!isMobile}
          className={triggerClasses}
        >
          <HelpCircle className="size-3.5" aria-hidden="true" />
        </Tooltip>
      </span>
    )
  }

  return (
    <span
      ref={wrapperRef}
      className="inline-flex items-center"
      onClick={stopClickPropagation}
    >
      <Tooltip
        content={content}
        position={position}
        delay={200}
        maxWidth={parsedMaxWidth}
        triggerMode="hover"
        showOnMobile
        allowWhenSuspended
      >
        <button
          type="button"
          id={id}
          aria-label={label}
          onClick={stopClickPropagation}
          className={triggerClasses}
        >
          <HelpCircle className="size-3.5" aria-hidden="true" />
        </button>
      </Tooltip>
    </span>
  )
}
