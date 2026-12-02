// @scope.file app.constants.ui
// @hash sha256:fe9dd78d5cfe6c8d
// Shared UI constants for suggestion-group caps, draft-save debounce delay, and Tailwind presence-indicator class mappings.
// Distinguishes app-offline indicator styling from contact-level offline presence.

/**
 * UI Constants
 *
 * Shared UI-related constants used across components.
 */

import type { PresenceStatus } from '@fluux/sdk'

/** Maximum rows per searchable suggestion group; filter before applying this limit. */
export const MAX_SUGGESTIONS = 50

export const DRAFT_SAVE_DELAY_MS = 300

/**
 * Shared colour and shape classes for presence indicators.
 */
export const PRESENCE_COLORS: Record<PresenceStatus, string> = {
  online: 'bg-fluux-green',
  away: 'bg-fluux-presence-away presence-away',
  dnd: 'presence-dnd',
  offline: 'bg-fluux-gray',
}

/**
 * Presence indicator color used when the app itself is offline.
 * Distinct from contact-level offline gray.
 */
export const APP_OFFLINE_PRESENCE_COLOR = 'bg-slate-500'
