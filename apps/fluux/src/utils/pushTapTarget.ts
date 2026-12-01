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
// @hash sha256:0d5ad9039eb449af
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// Distinguish a malformed recipient from a genuinely absent legacy field.
/** APNs `to`: an absent legacy recipient is distinct from an invalid one. */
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
