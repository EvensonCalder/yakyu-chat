// @scope.file ui.reduced_motion
// @hash sha256:9bd89b3cd55d5c8a
// @implements spec.media_attachments sha256:9f279dacaf3b5697
// Resolve reduced motion for React subscribers and imperative animations using in-app `motionPreference`
// (`system` | `full` | `reduced`) against live OS `(prefers-reduced-motion: reduce)` changes.

import { useEffect, useState } from 'react'
import { useSettingsStore, type MotionPreference } from '@/stores/settingsStore'

const REDUCED_MOTION_QUERY = '(prefers-reduced-motion: reduce)'

function getSystemReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false
  }
  return window.matchMedia(REDUCED_MOTION_QUERY)?.matches ?? false
}

function resolveReducedMotion(preference: MotionPreference, systemReduced: boolean): boolean {
  return preference === 'system' ? systemReduced : preference === 'reduced'
}

export function getReducedMotion(): boolean {
  const { motionPreference } = useSettingsStore.getState()
  return resolveReducedMotion(motionPreference, motionPreference === 'system' && getSystemReducedMotion())
}

/**
 * Resolves whether reduced motion is currently active, combining the user's
 * in-app motion setting (`settingsStore.motionPreference`) with the OS
 * `prefers-reduced-motion: reduce` media query when set to `'system'`.
 *
 * Matches `useTheme`'s precedence:
 * - `'reduced'` -> always `true`
 * - `'full'`    -> always `false` (explicitly overrides OS preference)
 * - `'system'`  -> tracks live OS media query changes
 */
export function useReducedMotion(): boolean {
  const motionPreference = useSettingsStore((s) => s.motionPreference)
  const [systemReduced, setSystemReduced] = useState<boolean>(getSystemReducedMotion)

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return
    const media = window.matchMedia(REDUCED_MOTION_QUERY)
    if (!media) return
    setSystemReduced(Boolean(media.matches))
    if (typeof media.addEventListener !== 'function') return
    const handleMediaChange = (event: MediaQueryListEvent) => {
      setSystemReduced(event.matches)
    }
    media.addEventListener('change', handleMediaChange)
    return () => media.removeEventListener('change', handleMediaChange)
  }, [])

  return resolveReducedMotion(motionPreference, systemReduced)
}
