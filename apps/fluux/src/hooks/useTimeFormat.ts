// @scope.file app.hooks.use_time_format
// @hash sha256:a82bfb3a0578502d
// @ref default app.utils.date_format sha256:1542069d6453934c
// Provides a memoized formatTime callback and resolved effectiveTimeFormat (12h/24h) driven by the active i18n language and user setting, maintaining referential stability for memoized message rows.

/**
 * Hook for time formatting with user preference support.
 *
 * Provides a formatTime function that respects the user's time format setting
 * (12-hour, 24-hour, or system default) and the current language.
 */
import { useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import { useSettingsStore } from '@/stores/settingsStore'
import { formatTime as formatTimeUtil, getEffectiveTimeFormat } from '@/utils/dateFormat'

/**
 * Hook that returns a time formatting function using current settings.
 *
 * @returns formatTime function that takes a Date and returns a formatted time string
 *
 * @example
 * const { formatTime } = useTimeFormat()
 * const timeString = formatTime(new Date()) // "2:30 PM" or "14:30"
 */
export function useTimeFormat() {
  const { i18n } = useTranslation()
  const timeFormat = useSettingsStore((s) => s.timeFormat)

  // Stable identity (only changes with language / format preference) so it can be
  // passed to memoized message rows without breaking their `memo` bailout — without
  // relying on the React Compiler to memoize the closure.
  const formatTime = useCallback(
    (date: Date): string => formatTimeUtil(date, i18n.language, timeFormat),
    [i18n.language, timeFormat],
  )

  // Resolve 'auto' to actual '12h' or '24h' for layout calculations
  const effectiveTimeFormat = getEffectiveTimeFormat(timeFormat)

  return { formatTime, timeFormat, effectiveTimeFormat }
}
