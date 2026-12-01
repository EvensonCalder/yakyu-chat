import { useSyncExternalStore } from 'react'
import { getBareJid } from '@fluux/sdk'
import { accountJid } from './accountDirectoryStorage'

const prefix = 'fluux:room-openpgp:'
const changed = 'fluux:room-openpgp-changed'
const accountPrefix = (jid: string) => `${prefix}${encodeURIComponent(accountJid(jid))}:`
const key = (jid: string, room: string) => accountPrefix(jid) + encodeURIComponent(getBareJid(room))

// @scope app.encryption.room_preference
// @hash sha256:46469b66efc54c12
// @implements spec.stanza_encryption sha256:91990ba9c89725d2
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// Keep room encryption requirements local to the sending account, including background runtimes. Fail closed (require OpenPGP) when storage is inaccessible.
export function roomRequiresOpenPgp(jid: string, room: string): boolean {
  try {
    return localStorage.getItem(key(jid, room)) === 'required'
  } catch {
    return true
  }
}

export function setRoomRequiresOpenPgp(jid: string, room: string, enabled: boolean): void {
  if (enabled) localStorage.setItem(key(jid, room), 'required')
  else localStorage.removeItem(key(jid, room))
  window.dispatchEvent(new Event(changed))
}

// @scope app.encryption.erase_room_preferences
// @hash sha256:88bd5f16051d2598
// @implements spec.stanza_encryption sha256:91990ba9c89725d2
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// Remove the requested account's room OpenPGP requirements during erasure, or all accounts' entries during a full wipe.
export async function clearRoomOpenPgpPreferences(jid?: string): Promise<void> {
  for (const item of Object.keys(localStorage)) {
    if (item.startsWith(jid ? accountPrefix(jid) : prefix)) localStorage.removeItem(item)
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
