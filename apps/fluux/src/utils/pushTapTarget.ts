// @scope.file app.utils.push_tap_target
// @hash sha256:31a323aef85527a9
// @ref default sdk.core.jid sha256:c00739073e04c890
// Parse and validate APNs remote notification payloads into bare-JID conversation or room navigation targets and distinguish malformed recipients from absent legacy fields.

import { getBareJid, validateBareJid } from '@fluux/sdk'

/** Where a tapped push notification leads, in the terms of `routeNotificationTarget`. */
export interface PushTapTarget {
  navType: 'conversation' | 'room'
  navTarget: string
}

function pushJid(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const jid = getBareJid(value)
  return jid === jid.trim() && validateBareJid(jid).valid ? jid : null
}

// @scope app.accounts.apns_recipient
// @hash sha256:e901dabe6134db1d
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// Distinguish a malformed APNs `to` recipient (`null`) from a genuinely absent legacy field (`undefined`).
export function pushTapRecipient(payload: Record<string, unknown> | null | undefined): string | null | undefined {
  return payload && Object.prototype.hasOwnProperty.call(payload, 'to') ? pushJid(payload.to) : undefined
}

/**
 * Reads the conversation a remote notification is about from its APNs
 * payload. The push app server puts the sender's JID in `from`; a room
 * message carries the room JID, possibly with the occupant's nickname.
 */
export function pushTapTarget(
  payload: Record<string, unknown> | null | undefined,
  isRoom: (jid: string) => boolean,
): PushTapTarget | null {
  const jid = pushJid(payload?.from)
  if (!jid) return null
  return { navType: isRoom(jid) ? 'room' : 'conversation', navTarget: jid }
}
