// @scope.file app.app
// @hash sha256:46b5a4e8ce9a4328
// @ref default app.accounts.account_runtime_context sha256:3ce2ba3bf59c3347
// @ref default app.e2ee.silent_restore sha256:ba7e12f373e194ee
// @ref default app.effects.system_notification_effect sha256:cdb5e55591d270fd
// @ref default app.hooks.use_account_scope_rehydration sha256:4ccd31ed167efe48
// @ref default app.hooks.use_e2_eeplugin_registration sha256:bfe315df0c1a011d
// @ref default app.hooks.use_external_link_handler sha256:3f3c21760b2a70a0
// @ref default app.hooks.use_finish_sends_in_background sha256:834e126372113add
// @ref default app.hooks.use_forget_wrap_on_account_change sha256:b1934505525c16a7
// @ref default app.hooks.use_fullscreen sha256:f6c9e3788aead560
// @ref default app.hooks.use_ignore_sync sha256:a540ac1c943a1979
// @ref default app.hooks.use_mcp_bridge sha256:acce84c68ad96817
// @ref default app.hooks.use_native_context_menu_suppression sha256:32acf24b8cf057b5
// @ref default app.hooks.use_native_push sha256:834b6bf1069a0edf
// @ref default app.hooks.use_platform_state sha256:65c5611bef3aecad
// @ref default app.hooks.use_session_persistence sha256:255662a8e07aa5ab
// @ref default app.hooks.use_tab_coordination sha256:4a6bf47f63b42ffb
// @ref default app.hooks.use_tauri_close_handler sha256:242849134a1b8fd6
// @ref default app.hooks.use_tauri_focus_restore sha256:c4913ad4fec23955
// @ref default app.hooks.use_window_behavior_sync sha256:318eaeaf93e9f53e
// @ref default app.hooks.use_wrap_identity_aliases sha256:7237c637b454c883
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.platform.window_chrome sha256:567debf3b7bdb41e
// @ref default app.startup.reconnect_intent sha256:d547a1307eaefe1d
// @ref default app.stores.encryption_settings_store sha256:5116cba3961c7570
// @ref default app.utils.avatar_recovery sha256:5bfdb2a2af2804fd
// @ref default app.utils.clear_local_data sha256:c38581824bc3fec1
// @ref default app.utils.memory_probe sha256:66748419c6f2b169
// @ref default app.utils.render_loop_detector sha256:dc25e0331103611e
// @ref default app.utils.session_storage sha256:151a493be1bd7444
// @ref default app.utils.startup_recovery sha256:be915127bb597260
// @ref default openpgp.passphrase_format_header sha256:e9c1efd06945392c
// @ref default openpgp.secret_key_probe sha256:5d48cebbad7e83f0
// @ref default openpgp.unlock_lease sha256:b5f56ed110305946
// @ref default sdk.avatar.refresh sha256:911ef890aed68170
// @ref default sdk.core.modules.profile sha256:df7b5006c222ee0b
// @ref default sdk.core.xmppclient sha256:18694a358663fb4d
// @ref default sdk.e2ee.manager sha256:15de94aa550e19ae
// @ref default sdk.hooks.use_connection_status sha256:d877f0a516c3073c
// @ref default sdk.provider.xmppprovider sha256:e179b82ec71b6f9a
// Root application shell orchestrating XMPP session routing, desktop/web lifecycle hooks, tab coordination, and OpenPGP unlock, recovery, and identity-choice modals.
// Renders the frameless window drag TitleBar only on pre-chat screens (login, reconnect, tab-blocked) since ChatLayout owns the desktop AppBar.

import { useState, useEffect, useCallback, useRef } from 'react'
import { Routes, Route, Navigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useForgetWrapOnAccountChange } from '@/hooks/useForgetWrapOnAccountChange'
import { useWrapIdentityAliases } from '@/hooks/useWrapIdentityAliases'
import { useConnectionStatus, useXMPPContext } from '@fluux/sdk'
import type { E2EEManager } from '@fluux/sdk'
import { useE2EEPluginRegistration } from './hooks/useE2EEPluginRegistration'
import { isKeyLocked, parseArmorPassphraseFormat } from '@fluux/openpgp-plugin'
import { attemptCachedUnlockOrPrompt } from '@/e2ee/silentRestore'
import { probeRemoteIdentityState, identityChoiceFromProbe, pepReaderFor, type BackupProbeResult, type RestoreResult } from '@fluux/openpgp-plugin'
import type { OpenPGPPluginBase } from '@fluux/openpgp-plugin'
import { isOpenpgpEnabled, useEncryptionSettingsStore } from './stores/encryptionSettingsStore'
import { useToastStore } from './stores/toastStore'
import { UnlockEncryptionDialog } from './components/UnlockEncryptionDialog'
import { BackupRecoveryDialog } from './components/BackupRecoveryDialog'
import { KeyPickerDialog } from './components/KeyPickerDialog'
import { IdentityChoiceDialog } from './components/IdentityChoiceDialog'
import { KeychainRetryOffer } from './components/KeychainRetryPanel'
import { RestorePassphraseDialog } from './components/RestorePassphraseDialog'
import { useWebUnlockDialogStore } from './stores/webUnlockDialogStore'
import { detectRenderLoop } from '@/utils/renderLoopDetector'
import { LoginScreen } from './components/LoginScreen'
import { ChatLayout } from './components/ChatLayout'
import { TabBlockedScreen } from './components/TabBlockedScreen'
import { useSessionPersistence } from './hooks/useSessionPersistence'
import { getSession } from '@/utils/sessionStorage'
import { useTabCoordination } from './hooks/useTabCoordination'
import { useFullscreen } from './hooks/useFullscreen'
import { useTauriCloseHandler } from './hooks/useTauriCloseHandler'
import { useTauriFocusRestore } from './hooks/useTauriFocusRestore'
import { SETTINGS_ROUTE_PATH } from './hooks/useRouteSync'
import { useIgnoreSync } from './hooks/useIgnoreSync'
import { useExternalLinkHandler } from './hooks/useExternalLinkHandler'
import { usePlatformState } from './hooks/usePlatformState'
import { useFinishSendsInBackground } from './hooks/useFinishSendsInBackground'
import { useMcpBridge } from './hooks/useMcpBridge'
import { useAccountScopeRehydration } from './hooks/useAccountScopeRehydration'
import { useNativeContextMenuSuppression } from './hooks/useNativeContextMenuSuppression'
import { useWindowBehaviorSync } from './hooks/useWindowBehaviorSync'
import { endPushSession } from './hooks/useNativePush'
import { clearLocalData } from './utils/clearLocalData'
import { startMemoryProbe } from './utils/memoryProbe'
import { registerAvatarBlobRecovery, scanBrokenAvatarBlobs } from './utils/avatarRecovery'
import { startSystemNotificationEffect } from '@/effects/systemNotificationEffect'
import { markConnectActive } from './utils/reconnectIntent'
import { platform } from './platform'
import { useCustomWindowChrome } from './platform/windowChrome'
import { installStartupCleanup } from './utils/startupRecovery'
import { useAccountRuntime } from './accounts/AccountRuntimeContext'

// Fixed title bar height for macOS traffic lights (only used in Tauri on macOS)
const TITLEBAR_HEIGHT = 28

/**
 * Window drag strip for the screens that have no AppBar (sign-in, reconnect,
 * tab-blocked).
 */
function TitleBar() {
  const isFullscreen = useFullscreen()
  const customChrome = useCustomWindowChrome()
  const dragWindowRef = useRef<{ startDragging: () => Promise<void>; toggleMaximize: () => Promise<void> } | null>(null)
  const lastDownRef = useRef<{ time: number; x: number; y: number } | null>(null)
  const skipNextDblClickRef = useRef(false)
  const isDesktopShell = platform().shell === 'desktop'

  useEffect(() => {
    if (!isDesktopShell) return
    let cancelled = false
    void import('@tauri-apps/api/window').then(({ getCurrentWindow }) => {
      if (!cancelled) dragWindowRef.current = getCurrentWindow()
    })
    return () => {
      cancelled = true
    }
  }, [isDesktopShell])

  const handleMouseDown = (e: React.MouseEvent) => {
    if (e.button !== 0 || !isDesktopShell) return
    const now = performance.now()
    const prev = lastDownRef.current
    const isSyntheticDouble =
      prev !== null &&
      now - prev.time <= 450 &&
      Math.hypot(e.screenX - prev.x, e.screenY - prev.y) <= 6
    if (e.detail === 2 || isSyntheticDouble) {
      lastDownRef.current = null
      skipNextDblClickRef.current = true
      e.preventDefault()
      void dragWindowRef.current?.toggleMaximize()
      return
    }
    lastDownRef.current = { time: now, x: e.screenX, y: e.screenY }
    skipNextDblClickRef.current = false
    void dragWindowRef.current?.startDragging()
  }

  const handleDoubleClick = () => {
    if (!isDesktopShell) return
    if (skipNextDblClickRef.current) {
      skipNextDblClickRef.current = false
      return
    }
    void dragWindowRef.current?.toggleMaximize()
  }

  // Frameless window (Windows): the strip is the only caption these screens
  // have. WindowControls draws the buttons over its inline end.
  if (customChrome) {
    return (
      <div
        data-tauri-drag-region
        onMouseDown={handleMouseDown}
        onDoubleClick={handleDoubleClick}
        className="fixed top-0 inset-x-0 bg-transparent"
        style={{ height: 'var(--fluux-window-titlebar-height)', zIndex: 9999 }}
      />
    )
  }

  // Reserves room for the macOS traffic lights; Linux keeps a native title
  // bar, so there is nothing to draw.
  if (!platform().overlaysNativeWindowControls || isFullscreen) return null

  return (
    <div
      onMouseDown={handleMouseDown}
      onDoubleClick={handleDoubleClick}
      className="fixed top-0 inset-x-0 bg-transparent"
      style={{ height: TITLEBAR_HEIGHT, zIndex: 9999 }}
    />
  )
}

function App() {
  // Detect render loops before they freeze the UI
  detectRenderLoop('App')

  const { status, jid: accountJid } = useConnectionStatus()
  useForgetWrapOnAccountChange(status, accountJid)
  useWrapIdentityAliases()
  const { client } = useXMPPContext()
  const accountView = useAccountRuntime()
  const registry = accountView?.registry
  const runtime = accountView?.runtime
  const isCurrentManager = useCallback((manager: E2EEManager) =>
    client.e2ee === manager && (!registry || registry.getSnapshot().active === runtime), [client, registry, runtime])
  useEffect(() => installStartupCleanup(registry?.disconnectAll ?? (() => client.disconnect())), [client, registry])
  useMcpBridge(client)
  const { t } = useTranslation()
  const addToast = useToastStore((s) => s.addToast)
  const tabCoordination = useTabCoordination(() => {
    // When another tab takes over, disconnect this client
    void client.disconnect()
  }, !registry)
  useTauriCloseHandler(registry?.disconnectAll)
  useTauriFocusRestore()
  useIgnoreSync()
  useExternalLinkHandler()
  useNativeContextMenuSuppression()
  useWindowBehaviorSync()
  // Must stay mounted even during the full-screen auto-reconnect spinner:
  // native keepalive / wake listeners are what unstick reconnect after long sleep.
  const { displayActive } = usePlatformState()
  useFinishSendsInBackground(client)
  useAccountScopeRehydration()

  // Route system notifications: transient → toast, persistent → status line.
  useEffect(() => startSystemNotificationEffect(client.sdkStores.events), [client])

  // Opt-in memory/blob-pool probe (no-op unless localStorage['fluux:mem-probe']='1').
  // Diagnostic for the SM-resume avatar blob-URL leak class — see utils/memoryProbe.ts.
  useEffect(() => startMemoryProbe(), [])

  // Avatars whose blob: URL was reclaimed keep the same URL string, so nothing
  // else tells them to reload. Broken images ask for a refresh, and coming back
  // to the foreground or going online re-checks them and resumes stalled lookups.
  useEffect(() => {
    const unregister = registerAvatarBlobRecovery(() => client.profile?.refreshAllAvatarBlobUrls?.())
    const onVisible = () => {
      if (document.visibilityState !== 'visible') return
      scanBrokenAvatarBlobs()
      client.profile?.resumeAvatarRetries?.()
    }
    const onOnline = () => client.profile?.resumeAvatarRetries?.()
    document.addEventListener('visibilitychange', onVisible)
    window.addEventListener('online', onOnline)
    return () => {
      document.removeEventListener('visibilitychange', onVisible)
      window.removeEventListener('online', onOnline)
      unregister()
    }
  }, [client])

  // Listen for --clear-storage CLI flag (Tauri only)
  // This clears all local data on startup when the flag is passed
  useEffect(() => {
    if (!platform().hasCommandLineFlags) return

    let disposed = false
    let unlisten: (() => void) | null = null

    const onClearStorageRequested = () => {
      void (async () => {
        console.log('[CLI] Clearing local storage due to --clear-storage flag')
        if (registry) {
          await registry.clearLocalStorage()
        } else {
          await endPushSession(client.push)
          try {
            await client.disconnect()
          } catch {
            // Ignore disconnect errors during forced cleanup
          }
          await clearLocalData({ allAccounts: true })
        }
        window.location.reload()
      })()
    }

    const setupListener = async () => {
      try {
        const { listen } = await import('@tauri-apps/api/event')
        const stop = await listen('clear-storage-requested', onClearStorageRequested)

        // Component unmounted before async listener setup completed.
        if (disposed) {
          stop()
        } else {
          unlisten = stop
        }
      } catch (err) {
        console.error('[CLI] Failed to register clear-storage listener:', err)
      }
    }

    void setupListener()

    return () => {
      disposed = true
      unlisten?.()
      unlisten = null
    }
  }, [client, registry])

  const showWebUnlockDialog = useWebUnlockDialogStore((s) => s.isOpen)
  const openWebUnlockDialog = useWebUnlockDialogStore((s) => s.openWebUnlockDialog)
  const closeWebUnlockDialog = useWebUnlockDialogStore((s) => s.closeWebUnlockDialog)
  // Set when auto-init detects a server-side OpenPGP identity for this
  // account but no local key. Forces the user through IdentityChoiceDialog
  // instead of the standard unlock dialog (which would otherwise reach
  // ensureKeyMaterial, hit the crypto guard, and surface an opaque error).
  // Keeping this state lifted here matches the existing pattern for
  // showWebUnlockDialog: App is the single owner of the connect-time
  // E2EE bootstrap flow.
  const [pendingIdentityChoice, setPendingIdentityChoice] = useState<{
    manager: E2EEManager
    accountJid: string
    serverBackup: BackupProbeResult
    publishedFingerprints: string[]
    // Why the dialog opened — drives the intro copy. `no-local-key` is the
    // fresh-device/new-browser case; `local-key-unrecoverable` is a present
    // but unreadable key (keychain/key desync, corruption, missing
    // passphrase) that the storage atomicity fix now surfaces for recovery.
    reason?: 'no-local-key' | 'local-key-unrecoverable'
  } | null>(null)
  // Holds the armored file content while the user types the file
  // passphrase. Decoupled from `pendingIdentityChoice` so the choice
  // dialog can dismiss as soon as the file is picked.
  const [pendingImportFile, setPendingImportFile] = useState<{ content: string; manager: E2EEManager } | null>(null)

  // Startup reconnect (tab session, remembered FAST token or keychain password).
  // `startupPending` is true from the first render while one is coming or in
  // flight, so the login form is never painted ahead of it; it ends with the
  // connection online or the startup's real outcome (see useSessionPersistence).
  const legacyStartup = useSessionPersistence(tabCoordination.claimConnection, !registry)
  const startupPending = accountView?.runtime.startupPending ?? legacyStartup.startupPending

  useEffect(() => {
    if (!registry && status === 'online') {
      // Re-arm auto-reconnect: reaching 'online' means the user is connected on
      // purpose (manual login, keychain auto-connect, or a reload reconnect), so
      // future reloads should reconnect. This is the single chokepoint that
      // clears a prior logout's intent — it can only run on a transition INTO
      // 'online', never during logout (disconnect() flips status first).
      markConnectActive()
      // Mark that we've been online this session. LoginScreen reads this flag
      // to detect post-disconnect transitions and trigger a webview reload
      // (workaround for WRY losing native event delivery on macOS).
      // Uses '__wry_' prefix so clearLocalData() won't remove it (it only
      // clears 'fluux:' prefixed keys).
      sessionStorage.setItem('__wry_was_online', '1')
    }
  }, [registry, status])

  const [recoveryManager, setRecoveryManager] = useState<E2EEManager | null>(null)
  const recoveryOffers = useRef(new WeakSet<object>())
  const [startupPicker, setStartupPicker] = useState<{
    manager: E2EEManager
    result: Extract<RestoreResult, { needsPicker: true }>
  } | null>(null)

  const handleE2EERegistered = useCallback(async (manager: E2EEManager) => {
    if (!isCurrentManager(manager) || !isOpenpgpEnabled()) return
    // Only a macOS desktop secret-store refusal uses guided backup recovery.
    // Recognized desync/corruption, missing keys and other platforms retain
    // the existing IdentityChoiceDialog:
    //
    //   - `local-key-unrecoverable`: a local key exists but couldn't
    //     be unlocked (keychain/key desync, corruption, missing
    //     passphrase). The plugin stays registered and flags this so
    //     we don't dead-end on an opaque registration failure.
    //   - `no-local-key`: no local key while the server already
    //     advertises an identity (fresh device / cleared browser).
    //     Silent generation would fork the identity, so we route to a
    //     deliberate choice instead.
    const accountJid = manager.getAccountJid()
    const plugin = manager.getPlugin('openpgp') as
      | {
          hasNoLocalKey?: () => Promise<boolean>
          isKeyRecoveryNeeded?: () => boolean
          isKeyStorageUnavailable?: () => boolean
        }
      | null
      | undefined
    if (accountJid && plugin) {
      try {
        const recoveryNeeded = plugin.isKeyRecoveryNeeded?.() === true
        if (plugin.isKeyStorageUnavailable?.() && platform().shell === 'desktop' && platform().os === 'macos') {
          if (!isCurrentManager(manager)) return
          if (!recoveryOffers.current.has(plugin)) {
            recoveryOffers.current.add(plugin)
            setRecoveryManager(manager)
          }
          return
        }
        const hasNoLocal =
          !recoveryNeeded && plugin.hasNoLocalKey
            ? await plugin.hasNoLocalKey()
            : false
        if (!isCurrentManager(manager)) return
        // An unrecoverable local key always needs a decision (even with
        // no server backup, the user still needs import/replace). A
        // missing local key only needs one when the server holds an
        // identity to reconcile against.
        if (recoveryNeeded || hasNoLocal) {
          const state = await probeRemoteIdentityState(pepReaderFor(client), accountJid)
          if (!isCurrentManager(manager)) return
          if (recoveryNeeded || state.hasServerIdentity) {
            setPendingIdentityChoice({
              manager,
              accountJid,
              ...identityChoiceFromProbe(state),
              reason: recoveryNeeded
                ? 'local-key-unrecoverable'
                : 'no-local-key',
            })
            return
          }
        }
      } catch {
        // Probe failure (transient network, server down): fall through.
        // For an unrecoverable key we still open the dialog so the user
        // isn't stranded. The probe result stays `'unknown'` rather than
        // collapsing to "no backup": all three recovery paths remain
        // offered, and restore re-queries the server itself.
        if (!isCurrentManager(manager)) return
        if (plugin.isKeyRecoveryNeeded?.() === true) {
          setPendingIdentityChoice({
            manager,
            accountJid,
            ...identityChoiceFromProbe(null),
            reason: 'local-key-unrecoverable',
          })
          return
        }
      }
    }
    // Web-only: a stored-but-locked key needs the session passphrase.
    // Try the opt-in 24h cache first so the user skips re-entry; fall back
    // to the interactive dialog on miss or any failure (e.g. rotated key).
    if (!isCurrentManager(manager)) return
    if (
      platform().keyNeedsSessionPassphrase &&
      (isKeyLocked(accountJid) || manager.selfSealState?.() === 'locked')
    ) {
      if (registry) {
        openWebUnlockDialog()
        return
      }
      await attemptCachedUnlockOrPrompt({
        accountJid,
        getUnlockPlugin: () =>
          (isCurrentManager(manager) ? manager.getPlugin('openpgp') : null) as
            | { unlock?: (pp: string, expiresAt?: number | null, localOnly?: boolean) => Promise<{ recovered: boolean }> }
            | null
            | undefined,
        openDialog: () => {
          if (isCurrentManager(manager)) openWebUnlockDialog()
        },
      })
    }
  }, [client, isCurrentManager, openWebUnlockDialog, registry])

  useE2EEPluginRegistration(client, handleE2EERegistered)

  // --- Identity-choice handlers (web first-login safety net) ---
  // Each resolves `pendingIdentityChoice` with one explicit recovery
  // path. Failures stay inside the dialog (the dialog's try/catch
  // surfaces the error to the user); success closes the dialog and
  // emits a toast. Toast strings reuse settings.encryption.restoreSuccess
  // — the user-visible outcome is identical regardless of which path
  // ran (the account is now usable for E2EE).

  const handleIdentityRestoreFromServer = useCallback(
    async (passphrase: string) => {
      const manager = pendingIdentityChoice?.manager
      if (!manager || !isCurrentManager(manager)) throw new Error(t('settings.encryption.recoveryAccountChanged'))
      const plugin = manager.getPlugin('openpgp') as
        | {
            restoreSecretKey?: (pp: string) => Promise<RestoreResult>
          }
        | null
        | undefined
      if (!plugin?.restoreSecretKey) {
        throw new Error(t('settings.encryption.backupPluginUnavailable'))
      }
      const result = await plugin.restoreSecretKey(passphrase)
      if (!isCurrentManager(manager)) return
      if ('needsPicker' in result) {
        setStartupPicker({ manager, result })
        setPendingIdentityChoice(null)
        return
      }
      setPendingIdentityChoice(null)
      useEncryptionSettingsStore.getState().notifyPluginRegistered()
      // The plugin signals key-unlocked itself now (it re-runs deferred
      // decrypts via the SDK), so no notifyE2EEKeyUnlocked() call is needed.
      addToast('success', t('settings.encryption.restoreSuccess'))
    },
    [isCurrentManager, pendingIdentityChoice, t, addToast],
  )

  const handleIdentityImportFromFile = useCallback(async () => {
    const manager = pendingIdentityChoice?.manager
    if (!manager || !isCurrentManager(manager)) throw new Error(t('settings.encryption.recoveryAccountChanged'))
    const plugin = manager.getPlugin('openpgp') as
      | { pickKeyFile?: () => Promise<string | null> }
      | null
      | undefined
    if (!plugin?.pickKeyFile) return
    const content = await plugin.pickKeyFile()
    if (!content || !isCurrentManager(manager)) return
    // Close the choice dialog and hand off to the passphrase dialog.
    setPendingIdentityChoice(null)
    setPendingImportFile({ content, manager })
  }, [isCurrentManager, pendingIdentityChoice, t])

  const handleImportFilePassphrase = useCallback(
    async (passphrase: string) => {
      if (!pendingImportFile || !isCurrentManager(pendingImportFile.manager)) return
      const plugin = pendingImportFile.manager.getPlugin('openpgp') as
        | {
            importKeyFromFile?: (armored: string, pp: string) => Promise<RestoreResult>
          }
        | null
        | undefined
      if (!plugin?.importKeyFromFile) {
        throw new Error(t('settings.encryption.backupPluginUnavailable'))
      }
      const result = await plugin.importKeyFromFile(pendingImportFile.content, passphrase)
      if (!isCurrentManager(pendingImportFile.manager)) return
      if ('needsPicker' in result) {
        setStartupPicker({ manager: pendingImportFile.manager, result })
        setPendingImportFile(null)
        return
      }
      setPendingImportFile(null)
      useEncryptionSettingsStore.getState().notifyPluginRegistered()
      addToast('success', t('settings.encryption.restoreSuccess'))
    },
    [isCurrentManager, pendingImportFile, t, addToast],
  )

  const handleIdentityReplaceIdentity = useCallback(async (passphrase?: string) => {
    const manager = pendingIdentityChoice?.manager
    if (!manager || !isCurrentManager(manager)) throw new Error(t('settings.encryption.recoveryAccountChanged'))
    const plugin = manager.getPlugin('openpgp') as
      | { retireAndGenerateIdentity?: (passphrase?: string) => Promise<unknown> }
      | null
      | undefined
    if (!plugin?.retireAndGenerateIdentity) {
      throw new Error(t('settings.encryption.backupPluginUnavailable'))
    }
    await plugin.retireAndGenerateIdentity(passphrase)
    if (!isCurrentManager(manager)) return
    setPendingIdentityChoice(null)
    addToast('success', t('settings.encryption.restoreSuccess'))
  }, [isCurrentManager, pendingIdentityChoice, t, addToast])

  // FLM-304: the macOS keychain retry inside the choice unlocked the existing key.
  // Only the choice that asked closes; a newer one opened meanwhile stays.
  const handleIdentityKeychainUnlocked = useCallback((choice: NonNullable<typeof pendingIdentityChoice>) => {
    if (!isCurrentManager(choice.manager)) return
    setPendingIdentityChoice(current => current === choice ? null : current)
    addToast('success', t('settings.encryption.keychainRetry.success'))
  }, [isCurrentManager, t, addToast])

  // Check if we have a stored session (for reconnect scenarios)
  const hasSession = accountView ? !!accountView.runtime.account : getSession() !== null

  // Startup reconnect, before the attempt has started: a brief full-screen
  // spinner. Once the attempt is in flight (status leaves 'disconnected') the
  // client has switched to the account and hydrated its local cache, so
  // ChatLayout shows the cached conversations with the inline reconnect
  // indicator instead. The startup owner (useSessionPersistence) ends
  // `startupPending` on online or on the startup's real outcome, so a wake
  // from sleep later never comes back here.
  if (startupPending && status === 'disconnected' && displayActive) {
    return (
      <>
        <TitleBar />
        <div className="flex h-screen items-center justify-center bg-fluux-bg">
          <div className="text-center">
            <div className="animate-spin rounded-full size-8 border-b-2 border-fluux-brand mx-auto mb-4" />
            <p className="text-fluux-muted">{t('status.reconnecting')}</p>
          </div>
        </div>
      </>
    )
  }

  // Show tab coordination screen when blocked or taken over (web only)
  if (platform().needsTabCoordination && (tabCoordination.blocked || tabCoordination.takenOver)) {
    return (
      <>
        <TitleBar />
        <TabBlockedScreen
          takenOver={tabCoordination.takenOver}
          onTakeOver={tabCoordination.takeOver}
        />
      </>
    )
  }

  // Route to LoginScreen for settled, non-recoverable connection states.
  //
  // 'disconnected' (user logout / cancel-reconnect) and 'error' (terminal
  // auth/conflict/initial-failure) are stable end states, so we always leave
  // ChatLayout for them. A *transient* drop uses 'reconnecting'/'verifying' and
  // keeps a stored session; those intentionally stay on ChatLayout so the
  // inline reconnect indicator shows and the user keeps their place. The
  // remaining `!hasSession` case covers a fresh login still in 'connecting'.
  //
  // Never while the startup reconnect is pending: its 'connecting' has no
  // session yet, and its 'error' may still be followed by the one permitted
  // keychain fallback. The startup owner clears `startupPending` exactly when
  // an error is final, a reconnect was cancelled or the user logged out, and
  // the status-keyed gate below then routes to the login form as before.
  //
  // Keying the terminal cases on `status` (which App subscribes to) is what
  // makes this reactive. A sessionStorage write from clearSession() does NOT
  // re-render App, so a gate that depended only on `!hasSession` could strand a
  // logged-out user on a stale ChatLayout whenever the post-disconnect store
  // reset left status/jid/error unchanged (it already does after disconnect()).
  // The status transition emitted by disconnect() is the reliable re-render trigger.
  if (!startupPending && (status === 'disconnected' || status === 'error' || (status !== 'online' && !hasSession))) {
    return (
      <>
        <TitleBar />
        <LoginScreen claimConnection={tabCoordination.claimConnection} />
      </>
    )
  }

  // Show main chat interface when online, reconnecting, or while the startup
  // reconnect is in flight (cached conversations, inline indicator).
  // Routes are defined but ChatLayout still handles view logic internally
  return (
    <>
      {/* No overlay TitleBar here: the desktop AppBar (rendered inside ChatLayout)
          hosts the macOS traffic lights, is the title bar of the frameless
          Windows window, and is the window drag region. The thin overlay
          TitleBar is kept only on the login / reconnect screens, which have no
          AppBar. */}
      <Routes>
        {/* Phase 1: All routes render ChatLayout, which handles view internally */}
        {/* Phase 2 will move view selection logic to route components */}
        <Route path="/messages/:jid?" element={<ChatLayout />} />
        <Route path="/rooms/:jid?" element={<ChatLayout />} />
        <Route path="/contacts/:jid?" element={<ChatLayout />} />
        <Route path="/archive/:jid?" element={<ChatLayout />} />
        <Route path="/events" element={<ChatLayout />} />
        <Route path="/search" element={<ChatLayout />} />
        <Route path="/saved" element={<ChatLayout />} />
        <Route path="/admin/*" element={<ChatLayout />} />
        <Route path={SETTINGS_ROUTE_PATH} element={<ChatLayout />} />
        {/* Default redirect to messages */}
        <Route path="/" element={<Navigate to="/messages" replace />} />
        {/* Catch-all for unknown routes */}
        <Route path="*" element={<Navigate to="/messages" replace />} />
      </Routes>
      {showWebUnlockDialog && (
        <UnlockEncryptionDialog
          key={accountJid}
          client={client}
          onClose={() => {
            if (!registry || registry.getSnapshot().active === runtime) closeWebUnlockDialog()
          }}
        />
      )}
      {recoveryManager && <BackupRecoveryDialog client={client} manager={recoveryManager}
        onClose={() => setRecoveryManager(null)} onRestored={() => {
          setRecoveryManager(null)
          useEncryptionSettingsStore.getState().notifyPluginRegistered()
          addToast('success', t('settings.encryption.restoreSuccess'))
        }} />}
      {startupPicker && client.e2ee === startupPicker.manager && <KeyPickerDialog
        candidates={startupPicker.result.candidates} onCancel={() => setStartupPicker(null)}
        onConfirm={async fingerprint => {
          const { manager, result } = startupPicker
          if (client.e2ee !== manager) return
          const plugin = manager.getPlugin('openpgp') as OpenPGPPluginBase
          await plugin.installSelectedKey(result.backupContext.message, result.backupContext.passphrase, fingerprint,
            { typedPassphrase: result.backupContext.typedPassphrase })
          if (client.e2ee !== manager) return
          setStartupPicker(null)
          useEncryptionSettingsStore.getState().notifyPluginRegistered()
          addToast('success', t('settings.encryption.restoreSuccess'))
        }} />}
      {pendingIdentityChoice && client.e2ee === pendingIdentityChoice.manager && (
        <IdentityChoiceDialog
          reason={pendingIdentityChoice.reason}
          serverBackup={pendingIdentityChoice.serverBackup}
          publishedFingerprints={pendingIdentityChoice.publishedFingerprints}
          onRestoreFromServer={handleIdentityRestoreFromServer}
          onImportFromFile={handleIdentityImportFromFile}
          onReplaceIdentity={handleIdentityReplaceIdentity}
          needsNewPassphrase={Boolean(
            platform().keyNeedsSessionPassphrase &&
              isKeyLocked(pendingIdentityChoice.manager.getAccountJid()),
          )}
          onCancel={() => setPendingIdentityChoice(null)}
          advanced={pendingIdentityChoice.reason === 'local-key-unrecoverable' ? ({ onBusyChange }) => (
            <KeychainRetryOffer
              plugin={pendingIdentityChoice.manager.getPlugin('openpgp')}
              hintAction={t('settings.encryption.identityChoice.importFromFileTitle')}
              onBusyChange={onBusyChange}
              onUnlocked={() => handleIdentityKeychainUnlocked(pendingIdentityChoice)}
            />
          ) : undefined}
        />
      )}
      {pendingImportFile && client.e2ee === pendingImportFile.manager && (
        <RestorePassphraseDialog
          title={t('settings.encryption.importFileDialogTitle')}
          body={t('settings.encryption.importFileDialogBody')}
          confirmLabel={t('settings.encryption.importFileAction')}
          // Foreign keys (GnuPG / OpenKeychain) carry an arbitrary passphrase:
          // free-text entry with a reveal toggle, no autofill, trimming. A Fluux
          // backup file (Passphrase-Format: xep0373) gets the masked dashed input.
          mode="import"
          isBackupCode={parseArmorPassphraseFormat(pendingImportFile.content) === 'xep0373'}
          onConfirm={handleImportFilePassphrase}
          onCancel={() => setPendingImportFile(null)}
        />
      )}
    </>
  )
}

export default App
