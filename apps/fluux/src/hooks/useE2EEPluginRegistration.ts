// @scope.file app.hooks.use_e2_eeplugin_registration
// @hash sha256:bfe315df0c1a011d
// @ref default app.accounts.account_runtime_context sha256:3ce2ba3bf59c3347
// @ref default app.openpgp.registration sha256:328d7e3c5e3c9d40
// @ref default app.stores.encryption_settings_store sha256:5116cba3961c7570
// @ref default fluux.core_bridge.adapter.client sha256:626e4c75f60988be
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.xmppclient sha256:18694a358663fb4d
// @ref default sdk.e2ee.manager sha256:15de94aa550e19ae
// Subscribes to the SDK's e2ee:manager-ready and connection:authenticated signals to register E2EE plugins (OpenPGP) in React effect order after account-scoped settings have rehydrated.
// Serializes concurrent registration attempts and guards post-registration hooks against account switches or disposal.
import { useCallback, useEffect, useSyncExternalStore } from 'react'
import { getBareJid, type E2EEManager } from '@fluux/sdk'
import type { XMPPClient } from '@fluux/sdk/core'
import { useAccountRuntime } from '@/accounts/AccountRuntimeContext'
import { registerE2EEPlugins } from '@/e2ee/registerPlugins'
import { isOpenpgpEnabled } from '@/stores/encryptionSettingsStore'
import { isCoreBridgeClientAdapter } from '@/core-bridge/adapter/CoreBridgeClientAdapter'

/** Register plugins when their account-bound host is ready, including a late mount. */
export function useE2EEPluginRegistration(
  client: XMPPClient,
  onRegistered: (manager: E2EEManager) => Promise<void>,
): void {
  const hasRuntimeRegistry = useAccountRuntime() !== null
  const subscribe = useCallback(
    (onChange: () => void) => {
      const unsubReady = client.subscribe('e2ee:manager-ready', onChange)
      const unsubAuth = client.subscribe('connection:authenticated', onChange)
      const unsubStatus = client.subscribe('connection:status', onChange)
      return () => {
        unsubReady()
        unsubAuth()
        unsubStatus()
      }
    },
    [client],
  )
  const getManager = useCallback(() => client.e2ee, [client])
  const getManagerAccountJid = useCallback(() => client.e2ee?.getAccountJid?.() || '', [client])
  const getBridgeReady = useCallback(
    () => !isCoreBridgeClientAdapter(client) || client.isConnected(),
    [client],
  )
  const manager = useSyncExternalStore(subscribe, getManager, () => null)
  const managerAccountJid = useSyncExternalStore(subscribe, getManagerAccountJid, () => '')
  const bridgeReady = useSyncExternalStore(subscribe, getBridgeReady, () => false)

  // Run in React's effect order so account-scoped settings rehydrate before
  // the plugin reads them; the SDK signal can arrive before that render.
  useEffect(() => {
    if (!manager || client.e2ee !== manager || !managerAccountJid || !bridgeReady) return
    let disposed = false
    let running = false
    let retryEligible = false
    let accountCurrent = true
    let invokedForJid: string | null = null
    const account = hasRuntimeRegistry ? managerAccountJid : undefined
    const isCurrent = () => !disposed && accountCurrent
      && client.e2ee === manager
      && (manager.getAccountJid?.() || '') === managerAccountJid
      && isOpenpgpEnabled(account)
    const register = async () => {
      running = true
      try {
        do {
          retryEligible = false
          await registerE2EEPlugins(client)
        } while (retryEligible && isCurrent() && !manager.getPlugin('openpgp'))
        if (isCurrent() && manager.getPlugin('openpgp') && invokedForJid !== managerAccountJid) {
          invokedForJid = managerAccountJid
          await onRegistered(manager)
        }
      } catch (error: unknown) {
        console.error('[Fluux] OpenPGP post-registration initialization failed:', error)
      } finally {
        running = false
      }
    }
    const unsubscribe = client.subscribe('connection:authenticated', ({ jid }) => {
      const authedBare = getBareJid(jid)
      accountCurrent = (manager.getAccountJid?.() || '') === authedBare
      if (!isCurrent()) return
      if (manager.getPlugin('openpgp') && invokedForJid === authedBare) return
      if (running) retryEligible = true
      else void register()
    })
    void register()
    return () => {
      disposed = true
      unsubscribe()
    }
  }, [client, hasRuntimeRegistry, manager, managerAccountJid, bridgeReady, onRegistered])
}
