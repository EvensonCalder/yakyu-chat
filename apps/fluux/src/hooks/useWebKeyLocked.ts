import { useSyncExternalStore } from 'react'
import { getBareJid } from '@fluux/sdk'
import { useConnectionStore } from '@fluux/sdk/react'
import { webPassphraseSession } from '@fluux/openpgp-plugin'
import { platform } from '@/platform'

/**
 * Reactive view of the web E2EE session-passphrase lock state.
 *
 * Returns `true` while the OpenPGP private key is locked (no session
 * passphrase set this session) so consumers can surface unlock affordances
 * (header lock icon, clickable encrypted-message placeholder, etc.).
 *
 * Always returns `false` on Tauri: the desktop build uses the
 * `SequoiaPgpPlugin` which manages key material in the Rust process and
 * doesn't go through the web passphrase store.
 */
export function useWebKeyLocked(accountJid?: string | null): boolean {
  const connectedJid = useConnectionStore((state) => state.jid ? getBareJid(state.jid) : null)
  const session = webPassphraseSession(accountJid === undefined ? connectedJid : accountJid)
  const locked = useSyncExternalStore(
    session.subscribe,
    () => session.get() === null,
    // SSR fallback: assume locked so we never render an interactive
    // "unlocked" state during hydration without confirmation.
    () => true,
  )
  if (!platform().keyNeedsSessionPassphrase) return false
  return locked
}
