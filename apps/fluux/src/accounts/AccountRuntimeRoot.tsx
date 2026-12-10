// @scope.file app.accounts.foreground
// @hash sha256:9e9023c1325f0a33
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @ref app.accounts.registry sha256:831725c41894777d : Bind React and navigation to the selected runtime.
// @ref app.openpgp.registration sha256:63c9f3c7bb785cb2 : Register plugins for background and foreground clients.
// @ref sdk.e2ee.manager sha256:15de94aa550e19ae : Read the selected account's trust view.
// @ref default app.accounts.account_hash_history sha256:d0a68bce5f599f7e
// @ref default app.accounts.security_account sha256:46e61f9177009838
// @ref default app.e2ee.openpgp_trust_view sha256:a9135c2f7ef2ce69
// @ref default app.hooks.use_appearance_sync sha256:5f48232d0ef1f039
// @ref default app.hooks.use_desktop_notifications sha256:c1446194acc5e6b1
// @ref default app.hooks.use_events_desktop_notifications sha256:d9af606ef722f0a5
// @ref default app.hooks.use_native_push sha256:834b6bf1069a0edf
// @ref default app.hooks.use_web_push sha256:e1826164566a8479
// @ref default app.stores.conversation_plaintext_override_store sha256:1af8ee749a4962b5
// @ref default app.stores.contact_security_request_store sha256:a9e01ee8915e1a2c
// @ref default app.stores.easter_egg_mention_store sha256:8c29736f534eb51b
// @ref default app.stores.encryption_settings_store sha256:5116cba3961c7570
// @ref default app.stores.message_request_preview_store sha256:76e190a37db65542
// @ref default app.stores.reaction_mention_store sha256:c3ba4efb0e538981
// @ref default app.stores.room_ui_store sha256:915eb30ab3839d60
// @ref default app.stores.saved_scope_store sha256:dd7f18675b8c5399
// @ref default app.utils.deep_link_router sha256:e0988055073b9c68
// @ref default sdk.core.xmppclient sha256:8d39640eb7d3e6ab
// @ref default sdk.hooks.use_connection_status sha256:19dba8850c91c38a
// @ref default fluux.core_bridge.index sha256:1439f9524931c2cd
// @ref default fluux.core_bridge.adapter.client sha256:915221238dcd0611
// Change the foreground presentation without replacing background clients.

import { useEffect, useLayoutEffect, useState, useSyncExternalStore, type ReactNode } from 'react'
import { HashRouter, MemoryRouter, useLocation, useNavigate } from 'react-router'
import { useConnectionStatus, XMPPAccountProvider } from '@fluux/sdk'
import { useTranslation } from 'react-i18next'
import { useLoginPrefillStore } from '@/stores/loginPrefillStore'
import { useDesktopNotifications } from '@/hooks/useDesktopNotifications'
import { useEventsDesktopNotifications } from '@/hooks/useEventsDesktopNotifications'
import { useAppearanceSync } from '@/hooks/useAppearanceSync'
import { useNativePush } from '@/hooks/useNativePush'
import { useWebPush } from '@/hooks/useWebPush'
import { MODAL_ESCAPE_PRIORITY, useModalStore } from '@/stores/modalStore'
import { useToastStore } from '@/stores/toastStore'
import { useWebUnlockDialogStore } from '@/stores/webUnlockDialogStore'
import { useConversationFileDropStore } from '@/stores/conversationFileDropStore'
import { useExpandedMessagesStore } from '@/stores/expandedMessagesStore'
import { useWrappedCodeBlocksStore } from '@/stores/wrappedCodeBlocksStore'
import { useMessageRequestPreviewStore } from '@/stores/messageRequestPreviewStore'
import { useContactSecurityRequestStore } from '@/stores/contactSecurityRequestStore'
import { useRoomUiStore } from '@/stores/roomUiStore'
import { useReactionMentionStore } from '@/stores/reactionMentionStore'
import { useEasterEggMentionStore } from '@/stores/easterEggMentionStore'
import { useSavedScopeStore, useSavedSelectionStore } from '@/stores/savedScopeStore'
import { clearQueuedDeepLinks, ensureDeepLinkRouter } from '@/utils/deepLinkRouter'
import { setOpenPGPTrustView, type OpenPGPTrustView } from '@/e2ee/openpgpTrustView'
import { registerE2EEPlugins } from '@/e2ee/registerPlugins'
import { isCoreBridgeClientAdapter, isTauriRuntime } from '@/core-bridge'
import { rehydratePlaintextOverrides } from '@/stores/conversationPlaintextOverrideStore'
import { rehydrateEncryptionSettings } from '@/stores/encryptionSettingsStore'
import { ROUTER_USE_TRANSITIONS } from '@/config/routerTransitions'
import { AccountRuntimeContext } from './AccountRuntimeContext'
import { installAccountHashHistory, useAccountHashRoute } from './accountHashHistory'
import { getSecurityAccount, setSecurityAccount } from './securityAccount'
import type { AccountRuntime, AccountRuntimeRegistry } from './AccountRuntimeRegistry'

function AccountNavigation({ registry, runtime }: { registry: AccountRuntimeRegistry; runtime: AccountRuntime }) {
  const { status } = useConnectionStatus()
  const navigate = useNavigate()
  const location = useLocation()
  const pathHere = `${location.pathname}${location.search}${location.hash}`
  const request = runtime.navigation
  useAccountHashRoute(registry, runtime)
  useEffect(() => {
    if (status !== 'online' || !request) return
    const path = registry.takeNavigation(runtime)
    if (path) void navigate(path, { replace: path === pathHere })
  }, [status, request, navigate, registry, runtime, pathHere])
  return null
}

function BackgroundNotifications({ skipDesktopNotifications }: { skipDesktopNotifications: boolean }) {
  useDesktopNotifications(true, skipDesktopNotifications)
  useNativePush(true)
  useWebPush()
  return null
}

function AccountNotifications({ background, skipDesktopNotifications }: { background: boolean; skipDesktopNotifications: boolean }) {
  useEventsDesktopNotifications()
  return background ? <BackgroundNotifications skipDesktopNotifications={skipDesktopNotifications} /> : null
}

function AccountAppearanceSync() {
  useAppearanceSync()
  return null
}

export function AccountRuntimeRoot({ registry, children }: { registry: AccountRuntimeRegistry; children: ReactNode }) {
  const { t, i18n } = useTranslation()
  const { active, accounts, canReturn } = useSyncExternalStore(registry.subscribe, registry.getSnapshot)
  const [routedRegistry, setRoutedRegistry] = useState<AccountRuntimeRegistry>()
  useLayoutEffect(() => {
    const stop = installAccountHashHistory(registry)
    setRoutedRegistry(registry)
    return stop
  }, [registry])
  useLayoutEffect(() => {
    const bindScope = ({ account, client }: AccountRuntime) => {
      const jid = account?.jid ?? null
      if (getSecurityAccount() === jid) return
      setSecurityAccount(jid)
      rehydratePlaintextOverrides()
      const manager = client.e2ee
      const plugin = manager?.getPlugin('openpgp') as OpenPGPTrustView | undefined
      rehydrateEncryptionSettings({ pluginRegistered: Boolean(plugin) })
      useExpandedMessagesStore.getState().clear()
      useWrappedCodeBlocksStore.getState().clear()
      useMessageRequestPreviewStore.getState().setPreviewJid(null)
      useContactSecurityRequestStore.getState().clearContactSecurityRequest()
      useRoomUiStore.getState().closeConfig()
      useRoomUiStore.getState().closeInvite()
      useReactionMentionStore.getState().clearAll()
      useEasterEggMentionStore.getState().clearAll()
      useSavedScopeStore.getState().setScope(null)
      useSavedSelectionStore.getState().select(null)
      setOpenPGPTrustView(plugin ?? null, manager ?? undefined)
      const modals = useModalStore.getState()
      MODAL_ESCAPE_PRIORITY.forEach(modals.close)
      useWebUnlockDialogStore.getState().closeWebUnlockDialog()
      const fileDrop = useConversationFileDropStore.getState()
      if (fileDrop.pending) fileDrop.take(fileDrop.pending)
    }
    bindScope(registry.getSnapshot().active)
    const stop = registry.subscribeForeground(bindScope)
    return () => {
      stop()
      setSecurityAccount(undefined)
      setOpenPGPTrustView(null)
    }
  }, [registry])

  useEffect(() => {
    let cancelled = false
    const onPrefill = () => {
      if (cancelled || !useLoginPrefillStore.getState().prefill) return
      clearQueuedDeepLinks()
      registry.add()
    }
    const unsubscribe = useLoginPrefillStore.subscribe(onPrefill)
    void ensureDeepLinkRouter().then(() => {
      if (cancelled) return
      onPrefill()
      registry.start(i18n.language)
    })
    return () => {
      cancelled = true
      unsubscribe()
    }
  }, [i18n, registry])

  useEffect(() => {
    window.addEventListener('beforeunload', registry.persistSessions)
    window.addEventListener('pagehide', registry.persistSessions)
    return () => {
      window.removeEventListener('beforeunload', registry.persistSessions)
      window.removeEventListener('pagehide', registry.persistSessions)
    }
  }, [registry])

  useEffect(() => {
    registry.onCredentialSaveFailure = () => useToastStore.getState().addToast('error', t('login.keychainSaveFailed'), 0)
    return () => { registry.onCredentialSaveFailure = undefined }
  }, [registry, t])

  useEffect(() => {
    const current = [active, ...accounts.filter((runtime) => runtime !== active)]
    const stops = current.map(({ client }) => {
      const register = () => { if (client.e2ee) void registerE2EEPlugins(client) }
      const stop = client.subscribe('e2ee:manager-ready', register)
      register()
      return stop
    })
    return () => stops.forEach((stop) => stop())
  }, [active, accounts])

  if (routedRegistry !== registry) return null
  return (
    <AccountRuntimeContext.Provider value={{ registry, runtime: active, accounts, canReturn }}>
      {accounts[0] && (
        <XMPPAccountProvider key={accounts[0].id} client={accounts[0].client}>
          <AccountAppearanceSync />
        </XMPPAccountProvider>
      )}
      <MemoryRouter>
        {accounts.map((runtime) => (
          <XMPPAccountProvider key={runtime.id} client={runtime.client}>
            <AccountNotifications
              background={runtime !== active}
              skipDesktopNotifications={isTauriRuntime() && isCoreBridgeClientAdapter(runtime.client)}
            />
          </XMPPAccountProvider>
        ))}
      </MemoryRouter>
      <XMPPAccountProvider key={active.id} client={active.client}>
        <HashRouter useTransitions={ROUTER_USE_TRANSITIONS}>
          {children}
          <AccountNavigation registry={registry} runtime={active} />
        </HashRouter>
      </XMPPAccountProvider>
    </AccountRuntimeContext.Provider>
  )
}
