// @scope.file app.hooks.use_e2_eeplugin_registration
// @hash sha256:748ac9b474928794
// @ref default app.accounts.account_runtime_context sha256:3ce2ba3bf59c3347
// @ref default app.openpgp.registration sha256:676c4ca8bb18666f
// @ref default app.stores.encryption_settings_store sha256:5116cba3961c7570
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.xmppclient sha256:f5cd2fa1802b334c
// @ref default sdk.e2ee.manager sha256:15de94aa550e19ae
// Subscribes to the SDK's e2ee:manager-ready and connection:authenticated signals to register E2EE plugins (OpenPGP) in React effect order after account-scoped settings have rehydrated.
// Serializes concurrent registration attempts and guards post-registration hooks against account switches or disposal.
import { useCallback, useEffect, useSyncExternalStore } from 'react'
import { getBareJid, type E2EEManager } from '@fluux/sdk'
import type { XMPPClient } from '@fluux/sdk/core'
import { useAccountRuntime } from '@/accounts/AccountRuntimeContext'
import { registerE2EEPlugins } from '@/e2ee/registerPlugins'
import { isOpenpgpEnabled } from '@/stores/encryptionSettingsStore'

/** Register plugins when their account-bound host is ready, including a late mount. */
export function useE2EEPluginRegistration(
  client: XMPPClient,
  onRegistered: (manager: E2EEManager) => Promise<void>,
): void {
  const hasRuntimeRegistry = useAccountRuntime() !== null
  const subscribe = useCallback(
    (onChange: () => void) => client.subscribe('e2ee:manager-ready', onChange),
    [client],
  )
  const getManager = useCallback(() => client.e2ee, [client])
  const manager = useSyncExternalStore(subscribe, getManager, () => null)

  // Run in React's effect order so account-scoped settings rehydrate before
  // the plugin reads them; the SDK signal can arrive before that render.
  useEffect(() => {
    if (!manager || client.e2ee !== manager) return
    let disposed = false
    let running = false
    let retryEligible = false
    let accountCurrent = true
    const account = hasRuntimeRegistry ? manager.getAccountJid() : undefined
    const isCurrent = () => !disposed && accountCurrent
      && client.e2ee === manager && isOpenpgpEnabled(account)
    const register = async () => {
      running = true
      try {
        do {
          retryEligible = false
          await registerE2EEPlugins(client)
        } while (retryEligible && isCurrent() && !manager.getPlugin('openpgp'))
        if (isCurrent() && manager.getPlugin('openpgp')) await onRegistered(manager)
      } catch (error: unknown) {
        console.error('[Fluux] OpenPGP post-registration initialization failed:', error)
      } finally {
        running = false
      }
    }
    const unsubscribe = client.subscribe('connection:authenticated', ({ jid }) => {
      accountCurrent = manager.getAccountJid() === getBareJid(jid)
      if (!isCurrent() || manager.getPlugin('openpgp')) return
      if (running) retryEligible = true
      else void register()
    })
    void register()
    return () => {
      disposed = true
      unsubscribe()
    }
  }, [client, hasRuntimeRegistry, manager, onRegistered])
}
