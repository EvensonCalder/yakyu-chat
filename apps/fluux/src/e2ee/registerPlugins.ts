// @scope.file app.openpgp.registration
// @hash sha256:25b553f0492f3c44
// @implements spec.e2ee_lifecycle sha256:dda656acc6a4395b
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @ref sdk.e2ee.manager sha256:676025e801aae217 : Reserve and publish the plugin on the owning manager.
// @ref app.openpgp.cached_unlock sha256:29e6933a9bce34e4 : Restore only the lease owned by this manager's account.
// @ref openpgp.unlock_lease sha256:71b812c58d1281bd : Test the lock state of this account's lease.
// Publish the plugin and its local key state to the owning account.

/**
 * Wire the E2EE plugin stack onto a live {@link XMPPClient}.
 *
 * Platform selection:
 * - **Tauri (desktop)** → {@link SequoiaPgpPlugin}: Rust crypto via IPC,
 *   OS keychain for key protection, transparent unlock.
 * - **Web (browser)** → {@link WebOpenPGPPlugin}: openpgp.js crypto,
 *   IndexedDB for encrypted key storage, session passphrase required.
 *
 * Called when the account's E2EE manager is ready so plugins see a valid JID.
 */

import { E2EEPluginError } from '@fluux/sdk'
import type { XMPPClient } from '@fluux/sdk/core'
import { platform } from '@/platform'
import { isOpenpgpEnabled, useEncryptionSettingsStore } from '../stores/encryptionSettingsStore'
import { getAccountPlaintextOverrides, useConversationPlaintextOverrideStore } from '../stores/conversationPlaintextOverrideStore'
import { getSecurityAccount } from '@/accounts/securityAccount'
import { classifyBoundaryError, isKeyLocked, OPENPGP_DESCRIPTOR, SequoiaPgpPlugin } from '@fluux/openpgp-plugin'
import { createAppDesktopHost } from './appDesktopHost'
import { setOpenPGPTrustView, type OpenPGPTrustView } from './openpgpTrustView'
import { tryCachedUnlock, type LookupUnlockPlugin } from './silentRestore'

/**
 * Plugin ids {@link registerE2EEPlugins} can register, declared to the SDK up
 * front so a message in any other protocol is tagged unsupported on arrival.
 * OpenPGP is listed even while the user has it disabled: its messages then stay
 * pending and decrypt once it is enabled.
 */
export const E2EE_PLUGIN_IDS: readonly string[] = [OPENPGP_DESCRIPTOR.id]

const pendingRegistrations = new WeakMap<
  NonNullable<XMPPClient['e2ee']>,
  { cancellation: AbortController; promise: Promise<void> }
>()

export function registerE2EEPlugins(client: XMPPClient): Promise<void> {
  const manager = client.e2ee
  const account = getSecurityAccount() === undefined ? undefined : manager?.getAccountJid()
  if (!isOpenpgpEnabled(account)) return Promise.resolve()
  if (!manager) {
    console.warn('[Fluux] Cannot register OpenPGP: E2EE manager is not ready')
    return Promise.resolve()
  }
  const pending = pendingRegistrations.get(manager)
  if (pending) {
    if (!pending.cancellation.signal.aborted) return pending.promise
    return pending.promise.then(() => {
      if (client.e2ee === manager) return registerE2EEPlugins(client)
    })
  }
  if (manager.getPlugin('openpgp')) {
    manager.getDiagnosticLogger().info('OpenPGP registration: state=ready phase=already-registered elapsedMs=0')
    return Promise.resolve()
  }

  const cancellation = new AbortController()
  const promise = registerPluginsOnManager(client, manager, cancellation.signal, account).finally(() => {
    pendingRegistrations.delete(manager)
  })
  pendingRegistrations.set(manager, { cancellation, promise })
  return promise
}

async function registerPluginsOnManager(
  client: XMPPClient,
  manager: NonNullable<XMPPClient['e2ee']>,
  signal: AbortSignal,
  account: string | undefined,
): Promise<void> {
  const isCurrent = () => !signal.aborted && client.e2ee === manager && isOpenpgpEnabled(account)
  const isForeground = () => account === undefined || getSecurityAccount() === account
  const logger = manager.getDiagnosticLogger()
  const startedAt = performance.now()
  const engine = platform().nativeOpenpgp ? 'native' : 'web'
  let phase = `load-${engine}`
  const progress = (state: 'started' | 'ready') => logger.info(
    `OpenPGP registration: state=${state} phase=${phase} elapsedMs=${Math.max(0, Math.round(performance.now() - startedAt))}`,
  )
  progress('started')
  try {
    if (platform().nativeOpenpgp) {
      // Desktop and iOS: Rust crypto via Tauri IPC. Key is managed by the OS
      // keychain; no user passphrase needed for day-to-day use.
      const { invoke } = await import('@tauri-apps/api/core')
      if (!isCurrent()) return
      // The plugin keeps its trust decisions in its own storage; give it one
      // that survives a restart. The key itself stays in the keychain.
      const { LocalStorageStorageBackend } = await import('./LocalStorageStorageBackend')
      if (!isCurrent()) return
      client.setE2EEStorageBackend(new LocalStorageStorageBackend(manager.getAccountJid()), OPENPGP_DESCRIPTOR.id)
      const plugin = new SequoiaPgpPlugin({ invoke, ...createAppDesktopHost() })
      phase = 'initialize-native'
      progress('started')
      await manager.register(plugin, isCurrent)
    } else {
      // Web: openpgp.js crypto. Private key is stored encrypted in IndexedDB;
      // the user must enter a passphrase each session to unlock it.
      const { IndexedDBStorageBackend } = await import('./IndexedDBStorageBackend')
      if (!isCurrent()) return
      const backend = new IndexedDBStorageBackend(manager.getAccountJid())
      phase = 'open-web-storage'
      progress('started')
      await backend.open()
      if (!isCurrent()) return
      client.setE2EEStorageBackend(backend)
      phase = 'load-web-plugin'
      progress('started')
      const { WebOpenPGPPlugin } = await import('@fluux/openpgp-plugin/web')
      if (!isCurrent()) return
      phase = 'initialize-web'
      progress('started')
      await manager.register(new WebOpenPGPPlugin(manager.getAccountJid()), isCurrent)
    }

    if (!isCurrent()) return

    // The app reads trust decisions, the verdict and the own-key conflict from the plugin.
    const registered = manager.getPlugin(OPENPGP_DESCRIPTOR.id) as unknown as OpenPGPTrustView | undefined
    if (registered && isForeground()) setOpenPGPTrustView(registered, manager)

    // Signal React that the plugin is ready so probe effects re-run reliably.
    if (isForeground()) useEncryptionSettingsStore.getState().notifyPluginRegistered()

    // Re-apply per-conversation plaintext overrides from the persistent store.
    // The E2EEManager is rebuilt on each login so in-memory state is lost.
    const plaintextJids = account === undefined
      ? useConversationPlaintextOverrideStore.getState().plaintextJids
      : getAccountPlaintextOverrides(account)
    for (const jid of Object.keys(plaintextJids)) {
      manager.setForcedPlaintext({ kind: 'direct', peer: jid }, true)
    }
    if (account && engine === 'web' && isKeyLocked(account)) {
      const lookupRegisteredPlugin: LookupUnlockPlugin = () => isCurrent()
        ? manager.getPlugin('openpgp') as ReturnType<LookupUnlockPlugin>
        : null
      await tryCachedUnlock(account, lookupRegisteredPlugin)
    }
    phase = 'complete'
    progress('ready')
  } catch (err) {
    if (!isCurrent()) return
    const { kind, code } = err instanceof E2EEPluginError ? err : classifyBoundaryError(err)
    logger.error(
      `OpenPGP registration: state=failed phase=${phase} elapsedMs=${Math.max(0, Math.round(performance.now() - startedAt))} kind=${kind} code=${code}`,
    )
    // Surface the typed cause so the settings UI can explain the failure
    // immediately (e.g. `pep-unsupported` on servers without XEP-0163)
    // instead of spinning until the key-generation poll times out.
    if (isForeground()) useEncryptionSettingsStore.getState().notifyPluginRegistrationFailed({ kind, code })
  }
}

export async function unregisterE2EEPlugins(client: XMPPClient): Promise<void> {
  const manager = client.e2ee
  if (!manager) return
  const pending = pendingRegistrations.get(manager)
  pending?.cancellation.abort()
  if (!pending && !manager.getPlugin('openpgp')) return
  if (getSecurityAccount() === undefined || getSecurityAccount() === manager.getAccountJid()) setOpenPGPTrustView(null)
  try {
    await manager.unregister('openpgp')
  } catch (err) {
    console.error('[Fluux] E2EE plugin unregistration failed:', err)
  }
}
