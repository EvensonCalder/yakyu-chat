import { useCallback } from 'react'
import { useSDKStores } from '../provider/SDKStoresContext'
import { useAdminStore } from '../react/storeHooks'
import { USER_COMMANDS } from './adminCommands'

// @scope sdk.accounts.admin_permissions
// @hash sha256:32f441794f1aaf49
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Read administrative authority from the selected account and its allowed server domains.
/**
 * Focused subscription for admin permission checks.
 *
 * Returns the three values needed to gate admin UI in normal product code:
 * `isAdmin`, `hasUserCommands`, and `canManageUser(jid)`. Subscribes only to
 * the admin store fields these depend on — not to the full admin state that
 * `useAdmin()` exposes (sessions, command queues, user/room lists, vhosts,
 * pagination, etc.).
 *
 * Use this in list items (e.g. `ContactItem`) where each row would otherwise
 * subscribe to the whole admin store via `useAdmin()`.
 *
 * @category Hooks
 */
export function useAdminPermissions() {
  const { admin: adminStore } = useSDKStores()
  const isAdmin = useAdminStore((s) => s.isAdmin)
  // Boolean reduction — Zustand only re-renders when the value flips, even
  // though the selector re-runs on every commands change.
  const hasUserCommands = useAdminStore((s) =>
    s.commands.some((cmd) => USER_COMMANDS.has(cmd.node))
  )
  const canManageUser = useCallback((userJid: string): boolean => {
    const store = adminStore.getState()
    if (!store.isAdmin) return false
    const domain = userJid.split('@')[1]?.split('/')[0]
    if (!domain) return false
    const adminVhosts = store.vhosts
    return adminVhosts.length === 0 || adminVhosts.includes(domain)
  }, [adminStore])

  return { isAdmin, hasUserCommands, canManageUser }
}
