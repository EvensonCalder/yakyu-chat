// @scope.file app.hooks.use_account_scope_rehydration
// @hash sha256:4ccd31ed167efe48
// @ref default app.accounts.account_runtime_context sha256:3ce2ba3bf59c3347
// @ref default app.stores.conversation_plaintext_override_store sha256:1af8ee749a4962b5
// @ref default app.stores.encryption_settings_store sha256:5116cba3961c7570
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.hooks.use_connection_status sha256:d877f0a516c3073c
// Rehydrates app-layer account-scoped encryption and plaintext-override stores from localStorage whenever the active bare JID changes outside a multi-account runtime registry.
// Must run before E2EE plugin registration so persisted preferences load first.
import { useEffect, useRef } from 'react'
import { useConnectionStatus, getBareJid } from '@fluux/sdk'
import { useAccountRuntime } from '@/accounts/AccountRuntimeContext'
import { rehydratePlaintextOverrides } from '../stores/conversationPlaintextOverrideStore'
import { rehydrateEncryptionSettings } from '../stores/encryptionSettingsStore'

/**
 * Rehydrate app-layer persisted stores when the account JID changes.
 *
 * SDK stores (chatStore, roomStore, ignoreStore) are
 * rehydrated inside XMPPClient.connect(). This hook handles the app-layer
 * stores that persist E2EE settings to localStorage with account-scoped
 * keys — they need to reload from the correct scoped key after
 * setStorageScopeJid() runs. Trust decisions are not among them: the
 * OpenPGP plugin keeps those in its own per-account storage.
 *
 * Must be called in App.tsx BEFORE the registerE2EEPlugins effect so the
 * stores are populated before the plugin registers.
 */
export function useAccountScopeRehydration(): void {
  const hasRuntimeRegistry = useAccountRuntime() !== null
  const { jid } = useConnectionStatus()
  const bareJid = jid ? getBareJid(jid) : null
  const prevJidRef = useRef<string | null>(null)

  useEffect(() => {
    if (hasRuntimeRegistry || !bareJid || bareJid === prevJidRef.current) return
    prevJidRef.current = bareJid

    rehydratePlaintextOverrides()
    rehydrateEncryptionSettings()
  }, [bareJid, hasRuntimeRegistry])
}
