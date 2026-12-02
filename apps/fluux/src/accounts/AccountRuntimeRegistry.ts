// @scope.file app.accounts.registry
// @hash sha256:8d7489e7becd7f74
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @ref app.accounts.erasure sha256:5534da31ebbeb1f6 : Erase explicit account data after retiring its client.
// @ref app.startup.reconnect_intent sha256:d547a1307eaefe1d : Record explicit sign-out before asynchronous cleanup.
// @ref app.webpush.logout sha256:3ad92ca5ef4b90af : Revoke only the account's server-side Web Push registration.
// @ref app.accounts.tab_claims sha256:91c16a434674daaf : Coordinate one browser owner per JID, not one account per tab.
// @ref app.accounts.native_proxy sha256:344a2c3b9fa42ac3 : Give every client its own native transport owner.
// @ref sdk.accounts.connect sha256:161b253ba93daf62 : Authenticate, hydrate and retain resources only for this client's JID.
// @ref sdk.accounts.destroy sha256:3090b15081001eff : Dispose only the departing client's resources.
// @ref app.privacy.chat_state_preference sha256:788e3bff3d951f96 : Apply chat activity preferences to each sending account, including in the background.
// @ref.ignore sdk.connection.sm_session : getState here reads a Zustand store, not the SM session.
// @ref default app.accounts.account_directory_storage sha256:5bf784a566313be8
// @ref default app.config.well_known_servers sha256:7c2079cbea325b45
// @ref default app.hooks.use_native_push sha256:834b6bf1069a0edf
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.utils.app_shutdown sha256:bc5764086fe99c50
// @ref default app.utils.clear_local_data sha256:04cfd9f32f9f68a0
// @ref default app.utils.keychain sha256:32bb8e83485a4a1c
// @ref default app.utils.perform_logout sha256:81b3eb3282df0b5b
// @ref default app.utils.session_storage sha256:151a493be1bd7444
// @ref default app.utils.sign_in_accepted sha256:40a878958699434f
// @ref default app.utils.xmpp_resource sha256:69b3967414f3df39
// @ref default sdk.core.fast_token_storage sha256:7ec5d990f613e97c
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.xmppclient sha256:18694a358663fb4d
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
import { deleteCredentials, getCredentials, hasSavedCredentials, markAccountCredentialsSaved, saveCredentials } from '@/utils/keychain'
import { performLogout } from '@/utils/performLogout'
import { getReconnectIntent, markConnectActive, markLoggedOut, RECONNECT_INTENT_KEY } from '@/utils/reconnectIntent'
import { getSession, saveAccountSession, setActiveSessionJid } from '@/utils/sessionStorage'
import { onSignInAccepted } from '@/utils/signInAccepted'
import { createTauriProxyAdapter } from '@/utils/tauriProxyAdapter'
import { getResource } from '@/utils/xmppResource'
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
// @hash sha256:86a58ee4fbf9fdba
// @implements spec.stanza_encryption sha256:675e698ae3feca9f
// @ref default app.encryption.room_preference sha256:46469b66efc54c12
// @ref default app.privacy.chat_state_preference sha256:788e3bff3d951f96
// @ref default app.accounts.native_proxy sha256:344a2c3b9fa42ac3
// @ref default app.platform.capabilities sha256:32fac08bd04675c3
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default sdk.core.xmppclient sha256:18694a358663fb4d
// Wire each account's XMPPClient with its own native proxy owner, chat-state preference, room OpenPGP policy, and E2EE/SM configuration.
function createClient(account: { jid?: string }, shouldAutoReconnect: () => boolean): XMPPClient {
  return new XMPPClient({
    account,
    debug: import.meta.env.DEV,
    storageAdapter: sessionStorageAdapter,
    proxyAdapter: platform().nativeXmppProxy && localStorage.getItem('fluux:disable-tcp-proxy') !== 'true'
      ? createTauriProxyAdapter()
      : undefined,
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
  return getReconnectIntent(jid) === 'active' && (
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
    for (const runtime of this.pendingRestores) void this.restore(runtime, lang)
    this.pendingRestores.clear()
  }

  private async restore(runtime: AccountRuntime, lang: string): Promise<void> {
    const account = runtime.account!
    const { jid, remember } = account
    let stopStatus: (() => void) | undefined
    const finish = () => {
      stopStatus?.()
      if (!runtime.startupPending) return
      runtime.startupPending = false
      this.publish()
    }
    try {
      const session = getSession(jid)
      const credentials = !session?.password && remember && hasSavedCredentials(jid)
        ? await getCredentials(jid)
        : null
      if (runtime.loggingOut || this.retired.has(runtime) || isShuttingDown() || getReconnectIntent(jid) === 'logged-out') return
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
      store.getState().setStatus('connecting')
      store.getState().setError(null)
      await client.connect(options)
    } catch (error) {
      stopSaving()
      if (!(error instanceof ConnectionCancelledError) && !this.retired.has(runtime) && !runtime.loggingOut) {
        store.getState().setError(error instanceof Error ? error.message : String(error))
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
      disconnect: (options) => (disconnected = runtime.client.disconnect(options)), jid, push: runtime.client.push,
      stopWebPush: () => endWebPushSession(runtime.client), shouldCleanLocalData: false, accountScoped: true,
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
        try { await client.disconnect({ invalidateFastToken: true }) } finally { client.destroy() }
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
