// @scope.file app.hooks.use_web_key_locked
// @hash sha256:ac8c4c7a1df0cfbb
// @ref default app.platform.index sha256:449319cfdb324843
// @ref default openpgp.unlock_lease sha256:b5f56ed110305946
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Subscribes via useSyncExternalStore to the per-account web OpenPGP session passphrase lock state, defaulting to locked during SSR hydration and always returning false on platforms whose native key plugin does not use a web passphrase session.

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
