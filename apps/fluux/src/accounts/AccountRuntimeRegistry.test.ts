import 'fake-indexeddb/auto'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { getMessage } from '@fluux/sdk/cache'
import { XMPPClient } from '@fluux/sdk/core'
import { setPlatformForTesting } from '@/platform'
import { credentialSaveSettled, hasSavedCredentials } from '@/utils/keychain'
import { getReconnectIntent, markLoggedOut, markReconnectCancelled } from '@/utils/reconnectIntent'
import { getSession, saveSession } from '@/utils/sessionStorage'
import { ACCOUNT_DIRECTORY_KEY, readAccountDirectory, writeAccountDirectory } from './accountDirectoryStorage'
import { AccountRuntimeRegistry } from './AccountRuntimeRegistry'

const ALICE = 'alice@example.test'
const BOB = 'bob@example.test'
const PEER = 'peer@example.test'
const SERVER = 'wss://example.test/xmpp'
const chatStorageKey = (jid: string) => `xmpp-chat-storage:${jid}`
const { invoke } = vi.hoisted(() => ({ invoke: vi.fn() }))
vi.mock('@tauri-apps/api/core', () => ({ invoke }))
vi.unmock('@fluux/sdk')

function setup() {
  const clients: XMPPClient[] = []
  const reconnectChecks: (() => boolean)[] = []
  const registry = new AccountRuntimeRegistry((account, shouldAutoReconnect) => {
    const client = new XMPPClient({ account, shouldAutoReconnect })
    const state = client.sdkStores.connection.getState()
    vi.spyOn(client, 'connect').mockImplementation(async (options) => {
      state.setJid(options.jid)
      client.emitSDK('connection:authenticated', {
        jid: options.jid, authentication: { method: 'password', mechanism: 'SCRAM-SHA-256' },
      })
      state.setStatus('online')
    })
    vi.spyOn(client, 'disconnect').mockImplementation(async () => state.setStatus('disconnected'))
    vi.spyOn(client, 'destroy').mockImplementation(() => {})
    clients.push(client)
    reconnectChecks.push(shouldAutoReconnect)
    return client
  })
  const signIn = (jid: string, password = 'stored-only-in-session-or-keychain', rememberSession = true) =>
    registry.signIn(registry.getSnapshot().active, { jid, password, server: SERVER, resource: 'desktop-test', rememberSession })
  return { registry, clients, reconnectChecks, signIn }
}

async function seedAccountData(jid: string): Promise<void> {
  const client = new XMPPClient({ account: { jid } })
  client.sdkStores.chat.getState().addConversation({ id: PEER, type: 'chat', name: 'Peer', unreadCount: 0 })
  client.sdkStores.chat.getState().addMessage({
    id: 'shared-id', type: 'chat', body: jid, from: PEER, conversationId: PEER,
    originId: undefined, stanzaId: undefined,
    isOutgoing: false, timestamp: new Date(),
  })
  await expect.poll(() => cachedMessage(jid)).toMatchObject({ body: jid })
  client.destroy()
  localStorage.setItem(chatStorageKey(jid), 'draft and read state')
  sessionStorage.setItem(`fluux:profile:${jid}`, 'profile')
}

const cachedMessage = (jid: string) => getMessage('chat', PEER, 'shared-id', undefined, jid)

let restorePlatform: () => void

beforeEach(() => {
  localStorage.clear()
  sessionStorage.clear()
  restorePlatform = setPlatformForTesting({ shell: 'desktop', os: 'linux' })
  invoke.mockReset()
  invoke.mockResolvedValue(undefined)
})

afterEach(() => restorePlatform())

describe('account runtime ownership', () => {
  it('changes view and restores the original account without reconnecting or disconnecting either client', async () => {
    const { registry, clients, signIn } = setup()
    await signIn(ALICE)
    registry.add()
    await signIn(BOB)
    expect(registry.select(ALICE)).toBe(true)
    expect(registry.getSnapshot().active.client).toBe(clients[0])
    expect(getSession()?.jid).toBe(ALICE)
    expect(registry.navigate(BOB, '/saved')).toBe(true)
    expect(registry.getSnapshot().active.client).toBe(clients[1])
    expect(registry.takeNavigation(registry.getSnapshot().active)).toBe('/saved')
    expect(getSession()?.jid).toBe(BOB)
    expect(registry.navigate(ALICE, '//other.example')).toBe(false)
    expect(registry.navigate('absent@example.test', '/messages')).toBe(false)
    for (const client of clients) {
      expect(client.connect).toHaveBeenCalledTimes(1)
      expect(client.disconnect).not.toHaveBeenCalled()
      expect(client.destroy).not.toHaveBeenCalled()
    }
    await credentialSaveSettled()
    expect(localStorage.getItem(ACCOUNT_DIRECTORY_KEY)).not.toContain('stored-only-in-session-or-keychain')
  })

  it('does not open a second connection for an account already owned by the registry', async () => {
    const { registry, clients, signIn } = setup()
    await signIn(ALICE)
    registry.add()
    await signIn(ALICE, 'unverified')
    expect(registry.getSnapshot().active.client).toBe(clients[0])
    expect(clients[0].connect).toHaveBeenCalledTimes(1)
    expect(clients[1].connect).not.toHaveBeenCalled()
    expect(getSession(ALICE)?.password).not.toBe('unverified')
    await credentialSaveSettled()
  })

  it('logs out only one client and preserves the other session and reconnect intent', async () => {
    const { registry, clients, reconnectChecks, signIn } = setup()
    await signIn(ALICE)
    registry.add()
    await signIn(BOB)
    await credentialSaveSettled()
    const logout = registry.logout(registry.getSnapshot().active)
    expect(getReconnectIntent(BOB)).toBe('logged-out')
    expect(getReconnectIntent(ALICE)).toBe('active')
    expect(getSession(BOB)).toBeNull()
    expect(reconnectChecks.map((check) => check())).toEqual([true, false])
    expect(registry.getSnapshot().active.client).toBe(clients[0])
    await logout
    await vi.waitFor(() => expect(clients[1].destroy).toHaveBeenCalledOnce())
    expect(clients[1].disconnect).toHaveBeenCalledExactlyOnceWith({ invalidateFastToken: true })
    expect(clients[0].disconnect).not.toHaveBeenCalled()
    expect(invoke).toHaveBeenCalledWith('delete_credentials', { jid: BOB })
    expect(hasSavedCredentials(ALICE)).toBe(true)
    expect(getSession(ALICE)?.jid).toBe(ALICE)
    expect(readAccountDirectory()?.accounts.map(({ jid }) => jid)).toEqual([ALICE])
  })

  it('erases only the departing account after its final persistence writes', async () => {
    const { registry, clients, signIn } = setup()
    await signIn(ALICE)
    registry.add()
    await signIn(BOB)
    await Promise.all([seedAccountData(ALICE), seedAccountData(BOB)])
    let completeDisconnect: (() => void) | undefined
    vi.mocked(clients[1].disconnect).mockImplementation(() => new Promise((resolve) => { completeDisconnect = resolve }))
    vi.mocked(clients[1].destroy).mockImplementation(() => {
      localStorage.setItem(chatStorageKey(BOB), 'last flushed draft')
    })

    const logout = registry.logout(registry.getSnapshot().active, true)
    expect(registry.getSnapshot().active.client).toBe(clients[0])
    await vi.waitFor(() => expect(completeDisconnect).toBeDefined())
    expect(clients[1].destroy).not.toHaveBeenCalled()
    await expect(cachedMessage(BOB)).resolves.toMatchObject({ body: BOB })
    completeDisconnect!()
    await logout

    expect(clients[0].disconnect).not.toHaveBeenCalled()
    expect(clients[1].destroy).toHaveBeenCalledOnce()
    expect(localStorage.getItem(chatStorageKey(BOB))).toBeNull()
    expect(sessionStorage.getItem(`fluux:profile:${BOB}`)).toBeNull()
    await expect(cachedMessage(BOB)).resolves.toBeNull()
    expect(localStorage.getItem(chatStorageKey(ALICE))).toBe('draft and read state')
    expect(sessionStorage.getItem(`fluux:profile:${ALICE}`)).toBe('profile')
    await expect(cachedMessage(ALICE)).resolves.toMatchObject({ body: ALICE })
  })

  it('clears active and previously logged-out account data on an explicit full wipe', async () => {
    const { registry, clients, signIn } = setup()
    await signIn(ALICE)
    markLoggedOut(BOB)
    await Promise.all([seedAccountData(ALICE), seedAccountData(BOB)])
    localStorage.setItem('fluux-unrelated-preference', 'keep')

    const wipe = registry.clearLocalStorage()
    expect(registry.clearLocalStorage()).toBe(wipe)
    await wipe
    expect(clients[0].destroy).toHaveBeenCalledOnce()
    expect(readAccountDirectory()?.accounts).toEqual([])
    expect(localStorage.getItem('fluux-unrelated-preference')).toBe('keep')
    for (const jid of [ALICE, BOB]) {
      expect(localStorage.getItem(chatStorageKey(jid))).toBeNull()
      expect(sessionStorage.getItem(`fluux:profile:${jid}`)).toBeNull()
      expect(getReconnectIntent(jid)).toBe('logged-out')
      await expect(cachedMessage(jid)).resolves.toBeNull()
    }
  })

  it('restores scoped credentials and resource once per account, even with two start calls', async () => {
    writeAccountDirectory({ activeJid: BOB, accounts: [
      { jid: ALICE, server: SERVER, remember: true, resource: 'alice-resource' },
      { jid: BOB, server: SERVER, remember: true, resource: 'bob-resource' },
    ] })
    localStorage.setItem(`xmpp-has-saved-credentials:${ALICE}`, 'true')
    localStorage.setItem(`xmpp-has-saved-credentials:${BOB}`, 'true')
    invoke.mockImplementation(async (_command: string, { jid }: { jid: string }) => ({ jid, server: SERVER, password: `password-for-${jid}` }))
    const { registry, clients } = setup()
    registry.start('en')
    registry.start('en')
    await vi.waitFor(() => expect(clients[1].connect).toHaveBeenCalledOnce())
    expect(clients[0].connect).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ jid: ALICE, password: `password-for-${ALICE}`, resource: 'alice-resource' }))
    expect(clients[1].connect).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ jid: BOB, password: `password-for-${BOB}`, resource: 'bob-resource' }))
    expect(getSession()?.jid).toBe(BOB)
  })

  it('migrates the legacy session without reviving an explicitly logged out account', () => {
    saveSession(ALICE, 'alice-password', SERVER)
    const { registry } = setup()
    expect(registry.getSnapshot().active.account?.jid).toBe(ALICE)
    expect(getSession(ALICE)?.password).toBe('alice-password')
    markLoggedOut(ALICE)
    const { registry: reopened } = setup()
    expect(reopened.getSnapshot().accounts).toEqual([])
  })

  it('keeps Desktop user on login after markReconnectCancelled until explicit signIn', async () => {
    writeAccountDirectory({
      activeJid: ALICE,
      accounts: [{ jid: ALICE, server: SERVER, remember: true, resource: 'desktop-res' }],
    })
    saveSession(ALICE, 'alice-password', SERVER)
    markReconnectCancelled()

    const { registry, clients, signIn } = setup()
    expect(registry.getSnapshot().active.startupPending).toBe(false)
    registry.start('en')
    await new Promise(resolve => setTimeout(resolve, 20))
    expect(clients[0].connect).not.toHaveBeenCalled()

    // Explicit sign-in clears cancellation and succeeds.
    await signIn(ALICE, 'alice-password', true)
    expect(clients[0].connect).toHaveBeenCalledOnce()
  })
})
