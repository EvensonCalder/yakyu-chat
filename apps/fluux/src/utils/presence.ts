// @scope.file app.utils.presence
// @hash sha256:1118c128667d40b4
// Map XMPP PresenceShow states and forced-offline overrides to UI indicator color classes and localized presence labels for app views.

/**
 * Presence Display Utilities
 *
 * App-specific utilities for displaying XMPP presence states in the UI.
 * Generic presence utilities are in @fluux/sdk (getPresenceFromShow, etc.)
 */

import type { Contact, PresenceShow, PresenceStatus } from '@fluux/sdk'
import { APP_OFFLINE_PRESENCE_COLOR, PRESENCE_COLORS } from '../constants/ui'

/**
 * Resolve the observable 1:1 presence status for a contact avatar/header.
 * Per RFC 6121, 1:1 presence is only delivered when the contact is in our roster
 * with `to` or `both` subscription (or when a peer has sent directed presence).
 * Non-roster peers and `none`/`from` contacts return `undefined` so the UI omits
 * a misleading gray "offline" dot.
 */
export function getObservableContactPresence(
  contact: Pick<Contact, 'presence' | 'subscription'> | null | undefined,
  forceOffline = false,
): PresenceStatus | undefined {
  if (!contact) return undefined
  const canSeePresence =
    contact.subscription === 'to' ||
    contact.subscription === 'both' ||
    contact.presence !== 'offline'
  if (!canSeePresence) return undefined
  return forceOffline ? 'offline' : contact.presence
}

/**
 * Map PresenceShow to shared presence indicator classes.
 */
export function getShowColor(show: PresenceShow | null | undefined, forceOffline = false): string {
  if (forceOffline) return APP_OFFLINE_PRESENCE_COLOR
  if (show === null || show === undefined || show === 'chat') return PRESENCE_COLORS.online
  if (show === 'away' || show === 'xa') return PRESENCE_COLORS.away
  if (show === 'dnd') return PRESENCE_COLORS.dnd
  return 'bg-fluux-muted'
}

// Use simplified type for translation function to avoid complex i18next type issues
type TranslateFn = (key: string) => string

/**
 * Map PresenceShow to translated readable text.
 * Uses i18next translation function for localized strings.
 */
export function getTranslatedShowText(show: PresenceShow | null | undefined, t: TranslateFn, forceOffline = false): string {
  if (forceOffline) return t('presence.offline')
  if (show === null || show === undefined || show === 'chat') return t('presence.online')
  if (show === 'away' || show === 'xa') return t('presence.away')
  if (show === 'dnd') return t('presence.dnd')
  return t('contacts.unknown')
}
