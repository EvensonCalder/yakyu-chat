// @scope.file app.accounts.registry
// @hash sha256:831725c41894777d
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @ref app.accounts.erasure sha256:2ab04a98406d5bf6 : Erase explicit account data after retiring its client.
// @ref app.startup.reconnect_intent sha256:13d5b75542612959 : Record explicit sign-out before asynchronous cleanup.
// @ref app.webpush.logout sha256:3ad92ca5ef4b90af : Revoke only the account's server-side Web Push registration.
// @ref app.accounts.tab_claims sha256:91c16a434674daaf : Coordinate one browser owner per JID, not one account per tab.
// @ref app.accounts.native_proxy sha256:b6cd169e2ff6318d : Give every client its own native transport owner.
// @ref sdk.accounts.connect sha256:a5dfd261a9ed04b0 : Authenticate, hydrate and retain resources only for this client's JID.
// @ref sdk.accounts.destroy sha256:3090b15081001eff : Dispose only the departing client's resources.
// @ref app.privacy.chat_state_preference sha256:788e3bff3d951f96 : Apply chat activity preferences to each sending account, including in the background.
// @ref.ignore sdk.connection.sm_session : getState here reads a Zustand store, not the SM session.
// @ref default app.accounts.account_directory_storage sha256:5bf784a566313be8
// @ref default app.config.well_known_servers sha256:7c2079cbea325b45
// @ref default app.hooks.use_native_push sha256:834b6bf1069a0edf
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.utils.app_shutdown sha256:bc5764086fe99c50
// @ref default app.utils.clear_local_data sha256:bbf8e8e49309b6a9
// @ref default app.utils.keychain sha256:32bb8e83485a4a1c
// @ref default app.utils.perform_logout sha256:1c6c30fe2fb7241c
// @ref default app.utils.session_storage sha256:151a493be1bd7444
// @ref default app.utils.sign_in_accepted sha256:40a878958699434f
// @ref default app.utils.xmpp_resource sha256:69b3967414f3df39
// @ref default sdk.core.fast_token_storage sha256:7ec5d990f613e97c
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.xmppclient sha256:8d39640eb7d3e6ab
// @ref default fluux.core_bridge.runtime_singleton sha256:43b6aaa0a661c65e
// @ref default fluux.core_bridge.adapter.client sha256:6e83dceef5b87453
// @ref default fluux.core_bridge.adapter.project_to_sdk_stores sha256:6eead037e790b11c
// Bind connection lifetimes to accounts rather than the foreground view.

import {
  ConnectionCancelledError, deleteFastToken, getDomain, hasFastToken, sessionStorageAdapter,
  validateBareJid, type ConnectOptions,
} from '@fluux/sdk'
import { XMPPClient } from '@fluux/sdk/core'
import { getConnectionServerOptions } from '@/config/wellKnownServers'
import { E2EE_PLUGIN_IDS } from '@/e2ee/registerPlugins'
import { endPushSession } from '@/hooks/useNativePush'
import { endWebPushSession } from '@/hooks/useWebPush'
import { platform } from '@/platform'
import { streamManagementMaxSeconds } from '@/platform/capabilities'
import { isShuttingDown } from '@/utils/appShutdown'
import { clearAccountLocalData, clearLocalData } from '@/utils/clearLocalData'
import { readConnectionMinimum } from '@/utils/connectionMinimum'
import { deleteCredentials, getCredentials, hasSavedCredentials, markAccountCredentialsSaved, saveCredentials } from '@/utils/keychain'
import { performLogout } from '@/utils/performLogout'
import {
  clearStartupReconnectCancellation,
  getReconnectIntent,
  isStartupReconnectAllowed,
  markConnectActive,
  markLoggedOut,
  RECONNECT_INTENT_KEY,
} from '@/utils/reconnectIntent'
import { getSession, saveAccountSession, setActiveSessionJid } from '@/utils/sessionStorage'
import { onSignInAccepted } from '@/utils/signInAccepted'
import { createTauriProxyAdapter } from '@/utils/tauriProxyAdapter'
import { getResource } from '@/utils/xmppResource'
import {
  classifyCoreConnectionError,
  CoreBridgeClientAdapter,
  getCoreBridge,
  initCoreBridge,
  isCoreBridgeClientAdapter,
  isRustCoreEnabled,
} from '@/core-bridge'
import { accountJid, readAccountDirectory, writeAccountDirectory, type SavedAccount } from './accountDirectoryStorage'
import { AccountTabClaims } from './AccountTabClaims'
import { sendsChatStates } from './chatStatePreference'
import { roomRequiresOpenPgp } from './roomOpenPgpPreference'

export interface AccountRuntime {
  readonly id: number
  readonly client: XMPPClient
  jid?: string
  account?: SavedAccount
  startupPending: boolean
  loggingOut: boolean
  navigation?: { path: string }
  tabBlocked?: boolean
}

type ClientFactory = (account: { jid?: string }, shouldAutoReconnect: () => boolean) => XMPPClient

// @scope app.encryption.account_room_policy
// @hash sha256:7f94168ed225f137
// @implements spec.stanza_encryption sha256:675e698ae3feca9f
// @ref default app.encryption.room_preference sha256:46469b66efc54c12
// @ref default app.privacy.chat_state_preference sha256:788e3bff3d951f96
// @ref default app.accounts.native_proxy sha256:b6cd169e2ff6318d
// @ref default app.platform.capabilities sha256:be039ee13749e108
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default fluux.core_bridge.adapter.client sha256:6e83dceef5b87453
// @ref default fluux.core_bridge.runtime_singleton sha256:43b6aaa0a661c65e
// @ref default sdk.core.xmppclient sha256:8d39640eb7d3e6ab
// Wire each account's XMPPClient with its own native proxy owner, chat-state preference, room OpenPGP policy, and E2EE/SM configuration.
function createClient(account: { jid?: string }, shouldAutoReconnect: () => boolean): XMPPClient {
  const getMinimumConnectionLevel = platform().shell === 'desktop' ? readConnectionMinimum : undefined
  if (isRustCoreEnabled()) {
    return new CoreBridgeClientAdapter({
      bridge: getCoreBridge(),
      accountJid: account.jid,
      shouldAutoReconnect,
      shouldSendChatStates: sendsChatStates,
      getMinimumConnectionLevel,
    }).asXmppClient()
  }
  return new XMPPClient({
    account,
    debug: import.meta.env.DEV,
    storageAdapter: sessionStorageAdapter,
    proxyAdapter: platform().nativeXmppProxy && localStorage.getItem('fluux:disable-tcp-proxy') !== 'true'
      ? createTauriProxyAdapter()
      : undefined,
    getMinimumConnectionLevel,
    streamManagementMaxSeconds: streamManagementMaxSeconds(platform()),
    e2eePlugins: E2EE_PLUGIN_IDS,
    shouldAutoReconnect,
    shouldSendChatStates: sendsChatStates,
    requiresRoomOpenPgp: roomRequiresOpenPgp,
  })
}

function loadDirectory() {
  const saved = readAccountDirectory()
  if (saved) return saved
  const empty = { activeJid: null, accounts: [] }
  const session = getSession()
  const lastJid = localStorage.getItem('xmpp-last-jid')?.trim()
  const jid = session?.jid || lastJid
  if (!jid || !validateBareJid(jid).valid || getReconnectIntent() === 'logged-out') return empty
  const bare = accountJid(jid)
  const sameLegacyAccount = !!lastJid && accountJid(lastJid) === bare
  const remember = sameLegacyAccount && localStorage.getItem('xmpp-remember-me') === 'true'
  if (remember && hasSavedCredentials()) markAccountCredentialsSaved(bare)
  if (session) saveAccountSession({ ...session, jid: bare })
  return {
    activeJid: bare,
    accounts: [{
      jid: bare,
      server: session?.server || (sameLegacyAccount ? localStorage.getItem('xmpp-last-server') : null) || getDomain(bare),
      remember,
      resource: session?.resource,
    }],
  }
}

function canRestore(account: SavedAccount): boolean {
  const { jid, remember } = account
  return isStartupReconnectAllowed(jid) && (
    getSession(jid) !== null || (remember && (hasFastToken(jid) || hasSavedCredentials(jid)))
  )
}

interface RuntimeSnapshot {
  active: AccountRuntime
  accounts: readonly AccountRuntime[]
  canReturn: boolean
}

export class AccountRuntimeRegistry {
  private readonly accounts = new Map<string, AccountRuntime>()
  private readonly listeners = new Set<() => void>()
  private readonly foregroundListeners = new Set<(runtime: AccountRuntime) => void>()
  private readonly pendingRestores = new Set<AccountRuntime>()
  private readonly retired = new WeakSet<AccountRuntime>()
  private readonly attempts = new Set<AccountRuntime>()
  private readonly signingOut = new Set<string>()
  private readonly pendingLogouts = new Set<Promise<void>>()
  private readonly tabClaims = platform().needsTabCoordination && typeof BroadcastChannel !== 'undefined'
    ? new AccountTabClaims(new BroadcastChannel('fluux-tab-coordination'))
    : undefined
  private active: AccountRuntime
  private draft?: AccountRuntime
  private returnTo?: AccountRuntime
  private snapshot: RuntimeSnapshot
  private nextId = 0
  private started = false
  private storageWipe?: Promise<void>
  private wipingStorage = false

  constructor(private readonly makeClient: ClientFactory = createClient) {
    const directory = loadDirectory()
    for (const account of directory.accounts) {
      if (getReconnectIntent(account.jid) === 'logged-out') continue
      const runtime = this.create(account)
      this.accounts.set(account.jid, runtime)
      if (runtime.startupPending) this.pendingRestores.add(runtime)
    }
    this.active = (directory.activeJid && this.accounts.get(directory.activeJid)) ||
      this.accounts.values().next().value || (this.draft = this.create())
    // Hold `<LoginScreen />` until Rust Core's resident `UiSnapshot` has been checked
    // so 30s-idle WebView recreation with `remember: false` never flashes the login form.
    if (isRustCoreEnabled() && !this.active.startupPending) {
      this.active.startupPending = true
    }
    this.snapshot = this.readSnapshot()
    this.persistForeground()
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  getSnapshot = (): RuntimeSnapshot => this.snapshot

  subscribeForeground(listener: (runtime: AccountRuntime) => void): () => void {
    this.foregroundListeners.add(listener)
    return () => this.foregroundListeners.delete(listener)
  }

  private readSnapshot(): RuntimeSnapshot {
    return { active: this.active, accounts: [...this.accounts.values()], canReturn: !!this.returnTo }
  }

  private publish(): void {
    this.snapshot = this.readSnapshot()
    for (const listener of this.listeners) listener()
  }

  private persistForeground(): void {
    const foreground = this.active.account ?? this.returnTo?.account
    writeAccountDirectory({ activeJid: foreground?.jid ?? null, accounts: [...this.accounts.values()].flatMap(
      (runtime) => runtime.account ? [runtime.account] : [],
    ) })
    setActiveSessionJid(this.active.account?.jid)
    for (const listener of this.foregroundListeners) listener(this.active)
  }

  private create(account?: SavedAccount): AccountRuntime {
    const runtime: AccountRuntime = {
      id: ++this.nextId, account, jid: account?.jid,
      client: this.makeClient({ jid: account?.jid }, () =>
        !runtime.loggingOut && !this.retired.has(runtime) && !this.wipingStorage && !isShuttingDown() &&
        getReconnectIntent(runtime.jid ?? null) === 'active'),
      startupPending: !!account && canRestore(account),
      loggingOut: false,
    }
    runtime.client.sdkStores.connection.getState().setWindowVisible(false)
    return runtime
  }

  private activate(runtime: AccountRuntime): void {
    this.active.client.sdkStores.connection.getState().setWindowVisible(false)
    this.active = runtime
    this.persistForeground()
    this.publish()
  }

  select = (jid: string): boolean => {
    const runtime = this.accounts.get(accountJid(jid))
    if (!runtime || runtime.loggingOut) return false
    if (runtime === this.active) return true
    this.returnTo = undefined
    this.activate(runtime)
    return true
  }

  navigate = (jid: string, path: string): boolean => {
    const runtime = this.accounts.get(accountJid(jid))
    if (!runtime || runtime.loggingOut || !path.startsWith('/') || /^\/[/\\]/.test(path)) return false
    runtime.navigation = { path }
    if (runtime === this.active) this.publish()
    else this.select(jid)
    return true
  }

  takeNavigation(runtime: AccountRuntime): string | undefined {
    if (runtime !== this.active || runtime.loggingOut) return
    const path = runtime.navigation?.path
    runtime.navigation = undefined
    return path
  }

  add = (): void => {
    if (this.wipingStorage || this.active === this.draft) return
    this.returnTo = this.active.account && !this.active.loggingOut ? this.active : this.returnTo
    this.draft ??= this.create()
    this.activate(this.draft)
  }

  cancelAdd = (): void => {
    if (this.active !== this.draft || !this.returnTo) return
    const destination = this.returnTo
    this.returnTo = undefined
    const abandoned = this.draft
    this.draft = undefined
    this.activate(destination)
    void this.retire(abandoned)
  }

  private async retire(runtime: AccountRuntime): Promise<void> {
    this.retired.add(runtime)
    if (runtime.jid) this.tabClaims?.release(runtime.jid)
    try {
      await runtime.client.disconnect()
    } catch (error) {
      console.warn('[Accounts] Could not close discarded sign-in:', error)
    } finally {
      runtime.client.destroy()
    }
  }

  start(lang: string): void {
    if (this.started) return
    this.started = true
    if (isRustCoreEnabled()) {
      const pending = [...this.pendingRestores]
      this.pendingRestores.clear()
      void this.hydrateResidentCoreAccounts(pending, lang)
      return
    }
    for (const runtime of this.pendingRestores) void this.restore(runtime, lang)
    this.pendingRestores.clear()
  }

  /**
   * When `yakyu-core-wasm` is unavailable and `initCoreBridge()` falls back to the
   * legacy JS engine, recreate any non-connected `CoreBridgeClientAdapter` runtimes
   * on the legacy `XMPPClient` path so sign-in and restore are never stranded on a
   * broken WASM bridge.
   */
  private recreateNonConnectedBridgeClientsOnLegacy(): Map<AccountRuntime, AccountRuntime> {
    const replaced = new Map<AccountRuntime, AccountRuntime>()
    const swap = (oldRuntime: AccountRuntime): AccountRuntime => {
      const existing = replaced.get(oldRuntime)
      if (existing) return existing
      if (!isCoreBridgeClientAdapter(oldRuntime.client) || oldRuntime.client.isConnected()) {
        return oldRuntime
      }
      const fresh = this.create(oldRuntime.account)
      fresh.startupPending = oldRuntime.startupPending
      fresh.navigation = oldRuntime.navigation
      replaced.set(oldRuntime, fresh)
      this.retired.add(oldRuntime)
      try {
        oldRuntime.client.destroy()
      } catch {
        // ignore teardown errors
      }
      return fresh
    }

    for (const [jid, runtime] of [...this.accounts.entries()]) {
      const next = swap(runtime)
      if (next !== runtime) this.accounts.set(jid, next)
    }
    if (this.draft) {
      this.draft = swap(this.draft)
    }
    if (this.returnTo) {
      this.returnTo = swap(this.returnTo)
    }
    this.active = swap(this.active)

    if (replaced.size > 0) {
      this.persistForeground()
      this.publish()
    }
    return replaced
  }

  /**
   * Initialize the shared `CoreBridge` and immediately hydrate any resident Rust-core accounts
   * (such as after Tauri 30s-idle WebView recreation, including `remember: false` sessions)
   * without re-authenticating them, recreate legacy clients if WASM fell back, and then
   * restore any remaining saved accounts that are not yet connected in the core.
   */
  private async hydrateResidentCoreAccounts(pending: AccountRuntime[], lang: string): Promise<void> {
    const hydratedJids = new Set<string>()
    let effectivePending = pending
    let changed = false

    // Start fetching keychain credentials in parallel with CoreBridge initialization so
    // cold startup never stalls serially on bridge boot -> keychain IPC -> local store open.
    const prefetchedCredentials = new Map<
      string,
      Promise<Awaited<ReturnType<typeof getCredentials>>>
    >()
    for (const runtime of pending) {
      const account = runtime.account
      if (!account) continue
      const { jid, remember } = account
      if (!getSession(jid)?.password && remember && hasSavedCredentials(jid)) {
        prefetchedCredentials.set(jid, getCredentials(jid).catch(() => null))
      }
    }

    try {
      const snapshot = await initCoreBridge()
      if (!snapshot && !isRustCoreEnabled()) {
        const replaced = this.recreateNonConnectedBridgeClientsOnLegacy()
        if (replaced.size > 0) {
          effectivePending = pending.map(r => replaced.get(r) ?? r)
        }
      } else if (snapshot && !this.wipingStorage && !isShuttingDown()) {
        for (const accSnap of snapshot.accounts) {
          const bare = accountJid(accSnap.accountJid)
          let runtime = this.accounts.get(bare)
          if (!runtime && accSnap.status.state !== 'disconnected') {
            const saved: SavedAccount = {
              jid: bare,
              server: getDomain(bare),
              remember: false,
              resource: accSnap.boundJid?.split('/')[1],
            }
            runtime = this.create(saved)
            this.accounts.set(bare, runtime)
            if (this.active === this.draft) {
              const previousDraft = this.draft
              this.draft = undefined
              this.active = runtime
              if (previousDraft) {
                this.retired.add(previousDraft)
                try {
                  previousDraft.client.destroy()
                } catch {
                  // ignore
                }
              }
            }
            changed = true
          }
          if (runtime && isCoreBridgeClientAdapter(runtime.client)) {
            runtime.client.hydrateFromSnapshot(accSnap)
            if (
              accSnap.status.state === 'connected' ||
              accSnap.status.state === 'connecting' ||
              accSnap.status.state === 'reconnecting'
            ) {
              hydratedJids.add(bare)
              if (runtime.startupPending) {
                runtime.startupPending = false
                changed = true
              }
            }
          }
        }
      }
    } catch (error) {
      console.warn('[Accounts] CoreBridge snapshot hydration failed:', error)
    }

    // Clear startupPending on any runtime not awaiting a saved-credential restore
    // (such as cold boot with no resident accounts or `remember: false` not live in core).
    const toRestore = effectivePending.filter((runtime) => {
      const jid = runtime.account?.jid
      return !(jid && hydratedJids.has(accountJid(jid)))
    })
    const restoringSet = new Set(toRestore)
    for (const runtime of this.runtimes()) {
      if (runtime.startupPending && !restoringSet.has(runtime)) {
        runtime.startupPending = false
        changed = true
      }
    }

    if (changed) {
      this.persistForeground()
      this.publish()
    }

    for (const runtime of toRestore) {
      const jid = runtime.account?.jid
      void this.restore(runtime, lang, jid ? prefetchedCredentials.get(jid) : undefined)
    }
  }

  private async restore(
    runtime: AccountRuntime,
    lang: string,
    prefetchedCredentials?: Promise<Awaited<ReturnType<typeof getCredentials>>>,
  ): Promise<void> {
    const account = runtime.account!
    const { jid, remember } = account
    let stopStatus: (() => void) | undefined
    let stopLocalHydrated: (() => void) | undefined
    const finish = () => {
      stopStatus?.()
      stopLocalHydrated?.()
      if (!runtime.startupPending) return
      runtime.startupPending = false
      this.publish()
    }
    try {
      const session = getSession(jid)
      const credentials = !session?.password && remember && hasSavedCredentials(jid)
        ? await (prefetchedCredentials ?? getCredentials(jid))
        : null
      if (runtime.loggingOut || this.retired.has(runtime) || isShuttingDown() || !isStartupReconnectAllowed(jid)) return
      const password = session?.password || credentials?.password
      if (!password && (!remember || !hasFastToken(jid))) return
      const options = {
        jid, password, lang,
        ...getConnectionServerOptions(jid, session?.server || account.server),
        resource: session?.resource || account.resource || getResource(),
        rememberSession: remember,
        autoRetryOnTransientFailure: true,
        disableSmKeepalive: platform().hasNativeConnectionKeepalive,
      }
      stopStatus = runtime.client.sdkStores.connection.subscribe((state) => state.status, (status) => {
        if (status === 'online' || status === 'disconnected' || status === 'error') finish()
      })
      if (isCoreBridgeClientAdapter(runtime.client)) {
        // Clear startupPending immediately once local SQLite/IndexedDB snapshot is hydrated
        // inside `connect()` so Frame 1 renders cached chats, rooms, roster, and avatars
        // BEFORE TCP/TLS/WebSocket finishes connecting.
        stopLocalHydrated = runtime.client.onLocalSnapshotHydrated(() => {
          finish()
        })
      }
      await this.connect(runtime, options, false)
    } catch (error) {
      console.warn('[Accounts] Startup sign-in failed:', error)
    } finally {
      const { status } = runtime.client.sdkStores.connection.getState()
      if (!['connecting', 'reconnecting', 'verifying'].includes(status)) finish()
    }
  }

  async signIn(runtime: AccountRuntime, options: ConnectOptions): Promise<void> {
    if (this.wipingStorage || runtime !== this.active || runtime.loggingOut || this.attempts.has(runtime) || isShuttingDown()) return
    if (!validateBareJid(options.jid).valid) return
    const jid = accountJid(options.jid)
    if (this.signingOut.has(jid)) return
    const existing = this.accounts.get(jid)
    if (existing && existing !== runtime) {
      this.select(jid)
      return
    }
    if (runtime.jid && runtime.jid !== jid) {
      const replacement = this.draft = this.create()
      this.activate(replacement)
      if (!runtime.account) void this.retire(runtime)
      runtime = replacement
    }
    runtime.jid = jid
    clearStartupReconnectCancellation()
    await this.connect(runtime, { ...options, jid }, true)
  }

  private async connect(runtime: AccountRuntime, options: ConnectOptions, manual: boolean): Promise<void> {
    const { client } = runtime
    const store = client.sdkStores.connection
    if (this.wipingStorage || this.attempts.has(runtime) || !['disconnected', 'error'].includes(store.getState().status)) return
    this.attempts.add(runtime)
    const { jid, server, resource, rememberSession } = options
    if (this.tabClaims) {
      const claimed = await this.tabClaims.claim(jid, () => {
        runtime.tabBlocked = true
        void client.disconnect().catch(() => {})
        this.publish()
      })
      if (this.wipingStorage || this.retired.has(runtime) || runtime.loggingOut || isShuttingDown()) {
        if (claimed) this.tabClaims.release(jid)
        this.attempts.delete(runtime)
        return
      }
      runtime.tabBlocked = !claimed
      this.publish()
      if (!claimed) {
        this.attempts.delete(runtime)
        return
      }
    }
    const account = { jid, server, resource, remember: rememberSession === true }
    const stopSaving = onSignInAccepted(client, jid, ({ authentication }) => {
      if (this.wipingStorage || runtime.loggingOut || this.retired.has(runtime) || isShuttingDown()) return
      markConnectActive(jid)
      const passwordVerified = authentication?.method === 'password'
      const password = !manual || passwordVerified ? options.password ?? '' : ''
      saveAccountSession({ jid, server, password, resource })
      runtime.account = account
      this.accounts.set(jid, runtime)
      if (this.draft === runtime) {
        this.draft = undefined
        this.returnTo = undefined
      }
      this.persistForeground()
      this.publish()
      if (manual && account.remember && passwordVerified && platform().nativeKeychain) {
        void saveCredentials(jid, password, server, true).catch((error) => {
          console.warn('[Accounts] Could not save the account password:', error)
          this.onCredentialSaveFailure?.()
        })
      }
    })
    try {
      if (manual && !rememberSession) {
        deleteFastToken(jid)
        if (platform().nativeKeychain) void deleteCredentials({ jid })
      }
      // For Rust Core auto-restore, hold `status` at `'disconnected'` until `addAccount` +
      // local SQLite/IndexedDB snapshot hydration finishes so App.tsx never flashes an empty
      // `<ChatLayout />` ahead of cached chats, rooms, roster, and avatars.
      const deferConnectingStatus = !manual && isCoreBridgeClientAdapter(client)
      if (!deferConnectingStatus) {
        store.getState().setStatus('connecting')
      }
      store.getState().setError(null)
      await (
        client.connect as (
          opts: ConnectOptions & { deferConnectingStatus?: boolean },
        ) => Promise<void>
      )(deferConnectingStatus ? { ...options, deferConnectingStatus: true } : options)
    } catch (error) {
      stopSaving()
      if (!(error instanceof ConnectionCancelledError) && !this.retired.has(runtime) && !runtime.loggingOut) {
        store.getState().setError(
          error instanceof Error ? error.message : String(error),
          classifyCoreConnectionError(error),
        )
        store.getState().setStatus('error')
      }
    } finally {
      this.attempts.delete(runtime)
      if (['error', 'disconnected'].includes(store.getState().status)) this.tabClaims?.release(jid)
    }
  }

  onCredentialSaveFailure?: () => void

  requestTakeover(runtime: AccountRuntime, lang: string): void {
    if (runtime !== this.active || !runtime.jid || !this.tabClaims) return
    this.tabClaims.requestTakeover(runtime.jid)
    runtime.tabBlocked = false
    this.publish()
    if (runtime.account && canRestore(runtime.account)) void this.restore(runtime, lang)
  }

  logout(runtime: AccountRuntime, cleanLocalData = false): Promise<void> {
    if (this.wipingStorage) return this.storageWipe ?? Promise.resolve()
    const pending = this.logoutAccount(runtime, cleanLocalData)
    this.pendingLogouts.add(pending)
    return pending.finally(() => this.pendingLogouts.delete(pending))
  }

  private async logoutAccount(runtime: AccountRuntime, cleanLocalData: boolean): Promise<void> {
    const jid = runtime.account?.jid
    if (!jid || runtime.loggingOut) return
    runtime.loggingOut = true
    this.signingOut.add(jid)
    markLoggedOut(jid)
    const legacyJid = localStorage.getItem('xmpp-last-jid')
    if (legacyJid && accountJid(legacyJid) === jid) markLoggedOut()
    this.accounts.delete(jid)
    if (this.returnTo === runtime) this.returnTo = undefined
    let disconnected: Promise<void> | undefined
    const cleanup = performLogout({
      disconnect: (options) =>
        (disconnected = (
          runtime.client.disconnect as (opts?: {
            invalidateFastToken?: boolean
            purgeData?: boolean
          }) => Promise<void>
        )({
          ...options,
          ...(cleanLocalData ? { purgeData: true } : {}),
        })),
      jid,
      push: runtime.client.push,
      stopWebPush: () => endWebPushSession(runtime.client),
      shouldCleanLocalData: false,
      accountScoped: true,
    })
    if (this.active === runtime) {
      this.activate(this.accounts.values().next().value ?? (this.draft ??= this.create()))
    } else {
      this.persistForeground()
      this.publish()
    }
    try {
      try {
        await cleanup
      } finally {
        await (disconnected ?? runtime.client.disconnect()).catch(() => {})
        this.retired.add(runtime)
        runtime.client.destroy()
      }
      if (cleanLocalData) await clearAccountLocalData(jid)
    } catch (error) {
      console.warn('[Accounts] Could not complete logout cleanup:', error)
    } finally {
      this.tabClaims?.release(jid)
      this.signingOut.delete(jid)
    }
  }

  private runtimes(): AccountRuntime[] {
    return [...this.accounts.values(), ...(this.draft ? [this.draft] : [])]
  }

  backgroundClients = (foreground: XMPPClient): XMPPClient[] =>
    this.runtimes().map(({ client }) => client).filter((client) => client !== foreground)

  persistSessions = (): void => {
    for (const { client } of this.runtimes()) {
      client.persistSmState()
      void client.flushStateSnapshot()
    }
  }

  disconnectAll = async (): Promise<void> => {
    await Promise.allSettled(this.runtimes().map(({ client }) => client.disconnect()))
  }

  clearLocalStorage = (): Promise<void> => {
    this.wipingStorage = true
    return this.storageWipe ??= this.eraseLocalStorage()
  }

  private async eraseLocalStorage(): Promise<void> {
    const runtimes = this.runtimes()
    const accountJids = new Set<string>()
    const intentPrefix = `${RECONNECT_INTENT_KEY}:`
    for (let index = 0; index < localStorage.length; index++) {
      const key = localStorage.key(index)
      if (!key?.startsWith(intentPrefix)) continue
      const jid = key.slice(intentPrefix.length)
      if (validateBareJid(jid).valid) accountJids.add(jid)
    }
    for (const runtime of runtimes) {
      if (runtime.jid) accountJids.add(runtime.jid)
      this.retired.add(runtime)
    }
    markLoggedOut()
    for (const jid of accountJids) markLoggedOut(jid)
    writeAccountDirectory({ activeJid: null, accounts: [] })
    await Promise.allSettled(runtimes.map(async ({ jid, client }) => {
      try {
        if (jid) await Promise.all([endPushSession(client.push, jid), endWebPushSession(client)])
      } finally {
        try {
          await (
            client.disconnect as (options?: {
              invalidateFastToken?: boolean
              purgeData?: boolean
            }) => Promise<void>
          )({ invalidateFastToken: true, purgeData: true })
        } finally {
          client.destroy()
        }
      }
    }))
    try {
      await Promise.allSettled(this.pendingLogouts)
      for (const jid of accountJids) {
        deleteFastToken(jid)
        await Promise.allSettled([clearAccountLocalData(jid), deleteCredentials({ jid, force: true })])
      }
      await clearLocalData({ allAccounts: true })
    } finally {
      for (const jid of accountJids) this.tabClaims?.release(jid)
    }
  }
}
