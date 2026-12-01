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

export function setSendsChatStates(jid: string, enabled: boolean): void {
  if (enabled) localStorage.removeItem(key(jid))
  else localStorage.setItem(key(jid), 'off')
}

// @scope app.privacy.erase_chat_state_preferences
// @hash sha256:a29ecd8d872e8d3f
// @implements spec.activity_privacy sha256:b705b58a5f8c6954
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// Remove the requested account preference during erasure, or all preferences during a full wipe.
export async function clearChatStatePreferences(jid?: string): Promise<void> {
  if (jid) {
    localStorage.removeItem(key(jid))
    return
  }
  for (const item of Object.keys(localStorage)) {
    if (item.startsWith(prefix)) localStorage.removeItem(item)
  }
}
