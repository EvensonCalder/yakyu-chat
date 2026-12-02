// @scope.file app.accounts.room_open_pgp_preference
// @hash sha256:28a0b8477dcf0507
// @ref default app.accounts.account_directory_storage sha256:5bf784a566313be8
// @ref default app.encryption.room_preference sha256:46469b66efc54c12
// @ref default sdk.core.jid sha256:c00739073e04c890
// Per-account, per-room localStorage store and React subscription hook for mandatory MUC OpenPGP encryption requirements.
// Fails closed (requires OpenPGP) when storage cannot be read and synchronizes changes across tabs and in-window subscribers.

import { useSyncExternalStore } from 'react'
import { getBareJid } from '@fluux/sdk'
import { accountJid } from './accountDirectoryStorage'

const prefix = 'fluux:room-openpgp:'
const changed = 'fluux:room-openpgp-changed'
const accountPrefix = (jid: string) => `${prefix}${encodeURIComponent(accountJid(jid))}:`
const key = (jid: string, room: string) => accountPrefix(jid) + encodeURIComponent(getBareJid(room))

// @scope app.encryption.room_preference
// @hash sha256:46469b66efc54c12
// @implements spec.stanza_encryption sha256:675e698ae3feca9f
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// Keep room encryption requirements local to the sending account, including background runtimes. Fail closed (require OpenPGP) when storage is inaccessible.
export function roomRequiresOpenPgp(jid: string, room: string): boolean {
  try {
    return localStorage.getItem(key(jid, room)) === 'required'
  } catch {
    return true
  }
}

export class RoomOpenPgpStorageError extends Error {
  override readonly name = 'RoomOpenPgpStorageError'

  constructor(cause?: unknown) {
    super('Could not persist room OpenPGP preference', { cause })
  }
}

export function setRoomRequiresOpenPgp(jid: string, room: string, enabled: boolean): void {
  try {
    if (enabled) localStorage.setItem(key(jid, room), 'required')
    else localStorage.removeItem(key(jid, room))
  } catch (cause) {
    throw new RoomOpenPgpStorageError(cause)
  }
  window.dispatchEvent(new Event(changed))
}

// @scope app.encryption.erase_room_preferences
// @hash sha256:f77c9eef4125f08e
// @implements spec.stanza_encryption sha256:675e698ae3feca9f
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// Remove the requested account's room OpenPGP requirements during erasure, or all accounts' entries during a full wipe, tolerating inaccessible storage.
export async function clearRoomOpenPgpPreferences(jid?: string): Promise<void> {
  const targetPrefix = jid ? accountPrefix(jid) : prefix
  try {
    const keysToRemove: string[] = []
    for (let i = 0; i < localStorage.length; i++) {
      const item = localStorage.key(i)
      if (item?.startsWith(targetPrefix)) keysToRemove.push(item)
    }
    for (const item of keysToRemove) localStorage.removeItem(item)
  } catch {
    return
  }
  window.dispatchEvent(new Event(changed))
}

function subscribe(listener: () => void): () => void {
  window.addEventListener(changed, listener)
  window.addEventListener('storage', listener)
  return () => {
    window.removeEventListener(changed, listener)
    window.removeEventListener('storage', listener)
  }
}

export function useRoomRequiresOpenPgp(jid: string | null | undefined, room: string): boolean {
  return useSyncExternalStore(subscribe, () => !!jid && roomRequiresOpenPgp(jid, room), () => false)
}
