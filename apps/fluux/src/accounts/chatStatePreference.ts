// @scope.file app.accounts.chat_state_preference
// @hash sha256:d586af8c125a7649
// @ref default app.accounts.account_directory_storage sha256:5bf784a566313be8
// Per-account localStorage preference governing outbound XEP-0085 chat-state notifications across foreground and background runtimes.
// Fails private (disabled) when storage is inaccessible and exposes per-account or full-wipe erasure helpers.

import { accountJid } from './accountDirectoryStorage'

const prefix = 'fluux:send-chat-states:'
const key = (jid: string) => prefix + accountJid(jid).normalize('NFC').toLowerCase()

// @scope app.privacy.chat_state_preference
// @hash sha256:788e3bff3d951f96
// @implements spec.activity_privacy sha256:b705b58a5f8c6954
// Read the sending account's local preference, including from background runtimes. Treat inaccessible storage as private.
export function sendsChatStates(jid: string): boolean {
  try {
    return localStorage.getItem(key(jid)) !== 'off'
  } catch {
    return false
  }
}

export class ChatStateStorageError extends Error {
  override readonly name = 'ChatStateStorageError'

  constructor(cause?: unknown) {
    super('Could not persist chat-state preference', { cause })
  }
}

export function setSendsChatStates(jid: string, enabled: boolean): void {
  try {
    if (enabled) localStorage.removeItem(key(jid))
    else localStorage.setItem(key(jid), 'off')
  } catch (cause) {
    throw new ChatStateStorageError(cause)
  }
}

// @scope app.privacy.erase_chat_state_preferences
// @hash sha256:c5373b8c41df6178
// @implements spec.activity_privacy sha256:b705b58a5f8c6954
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// Remove the requested account preference during erasure, or all preferences during a full wipe, tolerating inaccessible storage.
export async function clearChatStatePreferences(jid?: string): Promise<void> {
  try {
    if (jid) {
      localStorage.removeItem(key(jid))
      return
    }
    const keysToRemove: string[] = []
    for (let i = 0; i < localStorage.length; i++) {
      const item = localStorage.key(i)
      if (item?.startsWith(prefix)) keysToRemove.push(item)
    }
    for (const item of keysToRemove) localStorage.removeItem(item)
  } catch {
    // localStorage unavailable — do not abort account erasure.
  }
}
