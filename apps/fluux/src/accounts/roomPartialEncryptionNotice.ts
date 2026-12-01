import { getBareJid } from '@fluux/sdk'

const STORAGE_PREFIX = 'fluux_room_partial_openpgp_notice_v1:'

function storageKey(accountJid: string, roomJid: string): string {
  return `${STORAGE_PREFIX}${getBareJid(accountJid)}:${getBareJid(roomJid)}`
}

function peersSignature(peers: readonly string[]): string {
  return [...new Set(peers.map((p) => getBareJid(p)).filter(Boolean))].sort().join(',')
}

/**
 * Whether the user has already acknowledged the partial-encryption notice for
 * this account, room, and exact set of members missing OpenPGP public keys.
 * Returns `false` if a new member without a key has joined since dismissal.
 */
export function isRoomPartialNoticeDismissed(
  accountJid: string,
  roomJid: string,
  missingKeyPeers: readonly string[],
): boolean {
  if (!accountJid || !roomJid || missingKeyPeers.length === 0) return true
  try {
    const stored = localStorage.getItem(storageKey(accountJid, roomJid))
    if (!stored) return false
    const acked = new Set(stored.split(',').filter(Boolean))
    return missingKeyPeers.every((peer) => acked.has(getBareJid(peer)))
  } catch {
    return false
  }
}

/** Record that the user acknowledged the current missing-key member list for this room. */
export function dismissRoomPartialNotice(
  accountJid: string,
  roomJid: string,
  missingKeyPeers: readonly string[],
): void {
  if (!accountJid || !roomJid || missingKeyPeers.length === 0) return
  try {
    localStorage.setItem(storageKey(accountJid, roomJid), peersSignature(missingKeyPeers))
  } catch {
    // Ignore inaccessible storage; notice remains dismissible for this render via React state.
  }
}
