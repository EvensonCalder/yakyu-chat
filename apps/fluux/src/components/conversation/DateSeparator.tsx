// @scope.file app.components.conversation.date_separator
// @hash sha256:809b2957b1051953
// @ref default app.hooks.use_day_change sha256:939fd353ac9b6e80
// @ref default app.utils.date_format sha256:1542069d6453934c
// Exports shared date pill styling/buttons (DatePill, DATE_PILL_CLASSES, DATE_PILL_BUTTON_CLASSES) and the centered inline DateSeparator between day groups. Subscribes to local day rollovers so relative labels update past midnight and stops Enter/Space propagation from triggering list selection or type-to-focus.
import type { Ref } from 'react'
import { CalendarDays } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { formatDateHeader } from '@/utils/dateFormat'
import { useDayChange } from '@/hooks/useDayChange'

/**
 * The day label's pill, shared with the floating date pill so the floating one reads as this
 * separator lifted off the list. It sits on the chat surface, where the muted label keeps the
 * contrast the theme guarantees for it.
 */
export const DATE_PILL_CLASSES =
  'inline-flex items-center px-3 py-1 rounded-full border border-fluux-border bg-fluux-chat text-xs font-semibold text-fluux-muted whitespace-nowrap'

/** The interaction target surrounds a compact pill and grows to 44px on touch. */
export const DATE_PILL_BUTTON_CLASSES = 'group inline-flex items-center justify-center rounded-full cursor-pointer tap-target focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-fluux-brand'

/** A date pill: a button opening jump to date at its day when `onSelect` is given, plain text otherwise. */
export function DatePill({ date, label, className = '', onSelect, tabIndex, capsuleRef }: {
  date: string
  label: string
  className?: string
  onSelect?: (date: string) => void
  tabIndex?: number
  capsuleRef?: Ref<HTMLSpanElement>
}) {
  const { t } = useTranslation()
  if (!onSelect) return <span ref={capsuleRef} className={`${DATE_PILL_CLASSES} ${className}`}>{label}</span>
  return (
    <button
      type="button"
      data-date-pill
      onClick={(event) => { event.currentTarget.focus({ preventScroll: true }); onSelect(date) }}
      onKeyDown={(event) => {
        // Enter must not select a message, and Space must not trigger type-to-focus.
        if (event.key === 'Enter' || event.key === ' ') event.stopPropagation()
      }}
      tabIndex={tabIndex}
      aria-haspopup="dialog"
      aria-label={t('chat.jumpToDate.fromPill', { date: label })}
      className={DATE_PILL_BUTTON_CLASSES}
    >
      <span ref={capsuleRef} className={`${DATE_PILL_CLASSES} gap-1.5 transition-colors group-hover:text-fluux-text group-hover:border-fluux-muted group-active:bg-fluux-hover ${className}`}>
        <CalendarDays aria-hidden="true" className="size-3 shrink-0" />
        {label}
      </span>
    </button>
  )
}

export interface DateSeparatorProps {
  /** Date string in yyyy-MM-dd format */
  date: string
  /** Opens jump to date at this day. */
  onSelect?: (date: string) => void
}

/**
 * Displays a centered date pill between days in conversation views. Centering matches the
 * floating date pill shown while scrolled into history, so both share one horizontal anchor.
 */
export function DateSeparator({ date, onSelect }: DateSeparatorProps) {
  const { t, i18n } = useTranslation()
  const currentLang = i18n.language

  // Re-render when the local day rolls over, so the relative label below does not
  // stay frozen on "Today" / "Yesterday" after midnight.
  useDayChange()

  return (
    // Symmetric py-1.5 keeps the date pill centered vertically with tighter,
    // balanced breathing room between adjacent message groups.
    // On touch, index.css uses 2px above and below the 44px target.
    <div className="date-separator flex justify-center py-1.5">
      <DatePill date={date} label={formatDateHeader(date, t, currentLang)} onSelect={onSelect} />
    </div>
  )
}
