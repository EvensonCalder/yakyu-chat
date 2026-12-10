import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { useLocation, useNavigate } from 'react-router'
import { useXMPPContext, buildScopedStorageKey } from '@fluux/sdk'
import { XMPPClient } from '@fluux/sdk/core'
import { setPlatformForTesting } from '@/platform'
import { useDesktopNotifications } from '@/hooks/useDesktopNotifications'
import { roomNotificationFixture } from '@/hooks/notification.testHelpers'
import { useArrivalJumpStore } from '@/stores/arrivalJumpStore'
import { useEncryptionSettingsStore } from '@/stores/encryptionSettingsStore'
import { useMessageRequestPreviewStore } from '@/stores/messageRequestPreviewStore'
import { useContactSecurityRequestStore } from '@/stores/contactSecurityRequestStore'
import { useRoomUiStore } from '@/stores/roomUiStore'
import { useReactionMentionStore } from '@/stores/reactionMentionStore'
import { useEasterEggMentionStore } from '@/stores/easterEggMentionStore'
import { useSavedScopeStore, useSavedSelectionStore } from '@/stores/savedScopeStore'
import { getOpenPGPTrustView, setOpenPGPTrustView, type OpenPGPTrustView } from '@/e2ee/openpgpTrustView'
import { getSecurityAccount } from './securityAccount'
import { AccountRuntimeRoot } from './AccountRuntimeRoot'
import { AccountRuntimeRegistry } from './AccountRuntimeRegistry'
import { writeAccountDirectory } from './accountDirectoryStorage'

vi.unmock('@fluux/sdk/react')

const ALICE = 'alice@example.test'
const BOB = 'bob@example.test'
const SERVER = 'wss://example.test/xmpp'

const { addPluginListener, invoke } = vi.hoisted(() => ({
  addPluginListener: vi.fn<(plugin: string, event: string, callback: () => void) => Promise<{ unregister: () => void }>>()
    .mockResolvedValue({ unregister: vi.fn() }),
  invoke: vi.fn<(command: string) => Promise<unknown>>().mockResolvedValue(null),
}))
vi.mock('@tauri-apps/api/core', () => ({ addPluginListener, invoke }))
vi.mock('@/hooks/useAppearanceSync', () => ({ useAppearanceSync: () => {} }))
vi.mock('@/hooks/useNotificationPermission', () => ({
  useNotificationPermission: () => {},
  getNotificationPermissionGranted: () => true,
}))
vi.mock('@/utils/deepLinkRouter', async (importOriginal) => ({
  ...await importOriginal<typeof import('@/utils/deepLinkRouter')>(),
  ensureDeepLinkRouter: async () => {},
}))

function readLocation() {
  return screen.getByTestId('route').textContent
}

function Probe() {
  const { client } = useXMPPContext()
  const { pathname } = useLocation()
  const navigate = useNavigate()
  const jid = client.sdkStores.connection.getState().jid
  return (
    <>
      <span data-testid="route">{jid}:{pathname}</span>
      <button onClick={() => void navigate('/rooms/alice-only@example.test')}>Alice room</button>
      <button onClick={() => void navigate('/saved')}>Saved</button>
    </>
  )
}

function NativeNotificationRouting() {
  useDesktopNotifications()
  return null
}

function mountRegistry(nativeRouting = false) {
  const clients: XMPPClient[] = []
  const registry = new AccountRuntimeRegistry((account) => {
    const client = new XMPPClient({ account })
    client.sdkStores.connection.getState().setJid(account.jid ?? null)
    client.sdkStores.connection.getState().setStatus('online')
    vi.spyOn(client, 'disconnect').mockResolvedValue(undefined)
    clients.push(client)
    return client
  })
  render(<AccountRuntimeRoot registry={registry}>
    <Probe />
    {nativeRouting && <NativeNotificationRouting />}
  </AccountRuntimeRoot>)
  return { registry, clients }
}

let restorePlatform: () => void
beforeEach(() => {
  vi.clearAllMocks()
  invoke.mockResolvedValue(null)
  restorePlatform = setPlatformForTesting({ shell: 'web' })
  sessionStorage.clear()
  localStorage.clear()
  window.history.replaceState(null, '', '#/messages/alice-initial@example.test')
  writeAccountDirectory({ activeJid: ALICE, accounts: [
    { jid: ALICE, remember: false, server: SERVER },
    { jid: BOB, remember: false, server: SERVER },
  ] })
})
afterEach(() => {
  restorePlatform()
  vi.unstubAllGlobals()
  useArrivalJumpStore.setState({ jump: null })
})

describe('the foreground account hash route', () => {
  it('preserves the launch hash, isolates routes on switch, and supports account-aware notification navigation', async () => {
    const { registry, clients } = mountRegistry()
    expect(readLocation()).toBe(`${ALICE}:/messages/alice-initial@example.test`)
    fireEvent.click(screen.getByText('Alice room'))
    expect(window.location.hash).toBe('#/rooms/alice-only@example.test')
    const aliceRoute = window.location.href
    const aliceState = window.history.state

    act(() => { expect(registry.select(BOB)).toBe(true) })
    expect(readLocation()).toBe(`${BOB}:/messages`)
    expect(window.location.hash).toBe('#/messages')
    fireEvent.click(screen.getByText('Saved'))
    expect(window.location.hash).toBe('#/saved')

    act(() => { expect(registry.navigate(ALICE, '/contacts/notify@example.test')).toBe(true) })
    expect(readLocation()).toBe(`${ALICE}:/contacts/notify@example.test`)
    expect(window.location.hash).toBe('#/contacts/notify@example.test')
    act(() => { registry.select(BOB) })
    expect(readLocation()).toBe(`${BOB}:/saved`)

    act(() => {
      window.history.replaceState(aliceState, '', aliceRoute)
      window.dispatchEvent(new PopStateEvent('popstate', { state: aliceState }))
    })
    expect(readLocation()).toBe(`${ALICE}:/rooms/alice-only@example.test`)
    for (const client of clients) expect(client.disconnect).not.toHaveBeenCalled()
  })

  it('does not reuse a stale hash that belongs to a different account on startup', () => {
    window.history.replaceState({ fluuxAccount: BOB }, '', '#/contacts/bob-only@example.test')
    sessionStorage.setItem(`xmpp-account-route:${ALICE}`, '#/saved')
    mountRegistry()
    expect(window.location.hash).toBe('#/saved')
    expect(readLocation()).toBe(`${ALICE}:/saved`)
  })
})

describe('notification account ownership', () => {
  it('alerts for the same requester in both runtimes and opens the background account from a web fallback click', async () => {
    const delivered: { tag?: string; onclick?: () => void; close: () => void }[] = []
    vi.stubGlobal('Notification', class {
      tag?: string
      onclick?: () => void
      close = vi.fn()

      constructor(_: string, { tag }: NotificationOptions) {
        this.tag = tag
        delivered.push(this)
      }
    })
    const { registry, clients } = mountRegistry()
    act(() => {
      for (const client of clients) client.sdkStores.events.getState().addSubscriptionRequest('same@example.test')
    })
    await waitFor(() => expect(delivered.map(({ tag }) => tag)).toEqual([
      'contact-request-same@example.test:account:alice%40example.test',
      'contact-request-same@example.test:account:bob%40example.test',
    ]))

    act(() => delivered[1].onclick?.())
    expect(readLocation()).toBe(`${BOB}:/contacts`)
    act(() => { registry.select(ALICE) })
    expect(delivered).toHaveLength(2)
  })

  it('rejects ambiguous APNs taps and classifies a room in the explicit recipient’s runtime', async () => {
    restorePlatform()
    restorePlatform = setPlatformForTesting({ shell: 'mobile', os: 'ios' })
    const { clients } = mountRegistry(true)
    const roomJid = 'team@conference.example.test'
    const [room] = roomNotificationFixture({ jid: roomJid, name: 'Team' }, {})
    clients[1].sdkStores.room.getState().addRoom(room)
    const route = `${ALICE}:/messages/alice-initial@example.test`
    await waitFor(() => expect(invoke).toHaveBeenCalledWith('plugin:push|take_pending_tap'))
    const tap = addPluginListener.mock.calls.find(([, event]) => event === 'tap')![2]

    for (const recipient of [{}, { to: 'invalid' }, { to: 'unknown@example.test' }]) {
      invoke.mockResolvedValueOnce({ payload: { from: `${roomJid}/nick`, ...recipient } })
      await act(async () => tap())
      expect(readLocation()).toBe(route)
      expect(useArrivalJumpStore.getState().jump).toBeNull()
    }

    invoke.mockResolvedValueOnce({ payload: { from: `${roomJid}/nick`, to: `${BOB}/phone` } })
    await act(async () => tap())
    expect(readLocation()).toBe(`${BOB}:/rooms/${encodeURIComponent(roomJid)}`)
    expect(useArrivalJumpStore.getState().jump).toMatchObject({ accountId: BOB, conversationId: roomJid })
  })
})

describe('multi-account OpenPGP foreground reconciliation', () => {
  function makeTrustView(): OpenPGPTrustView {
    return {
      getTrustState: () => ({ status: 'sealed' }),
      getOwnKeyConflict: () => null,
      getKeyDecisions: () => ({}),
      subscribeTrustView: () => () => {},
    }
  }

  function attachFakeE2EE(client: XMPPClient, accountJid: string, plugin: OpenPGPTrustView | null) {
    const manager = {
      getPlugin: (id: string) => (id === 'openpgp' ? plugin : null),
      register: vi.fn().mockResolvedValue(undefined),
      onConversationSecurityChanged: () => () => {},
      getDiagnosticLogger: () => ({ info: vi.fn(), debug: vi.fn(), warn: vi.fn(), error: vi.fn() }),
      getAccountJid: () => accountJid,
      setForcedPlaintext: vi.fn(),
    }
    ;(client as unknown as { e2ee: unknown }).e2ee = manager
    return manager
  }

  beforeEach(() => {
    setOpenPGPTrustView(null)
    useEncryptionSettingsStore.setState({
      openpgpEnabled: false,
      pluginRegisteredAt: 0,
      pluginRegisteredAtByAccount: {},
      registrationError: null,
      registrationErrorByAccount: {},
    })
  })

  it('reconciles pluginRegisteredAt, registrationError, and trust view when switching to a background account', () => {
    localStorage.setItem(buildScopedStorageKey('fluux-e2ee-openpgp-enabled', ALICE), '0')
    localStorage.setItem(buildScopedStorageKey('fluux-e2ee-openpgp-enabled', BOB), '1')
    const { registry, clients } = mountRegistry()
    const bobTrustView = makeTrustView()
    attachFakeE2EE(clients[1], BOB, bobTrustView)

    // Background Bob already has OpenPGP registered; Alice is foreground with OpenPGP off.
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBe(0)
    expect(getOpenPGPTrustView()).toBeNull()

    act(() => { expect(registry.select(BOB)).toBe(true) })
    expect(getSecurityAccount()).toBe(BOB)
    expect(useEncryptionSettingsStore.getState().openpgpEnabled).toBe(true)
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBeGreaterThan(0)
    expect(useEncryptionSettingsStore.getState().registrationError).toBeNull()
    expect(getOpenPGPTrustView()).toBe(bobTrustView)

    // Switch back to Alice, then record a background failure for Bob without a plugin.
    act(() => { expect(registry.select(ALICE)).toBe(true) })
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBe(0)
    attachFakeE2EE(clients[1], BOB, null)
    useEncryptionSettingsStore
      .getState()
      .notifyPluginRegistrationFailed({ kind: 'permanent', code: 'pep-unsupported' }, BOB)
    expect(useEncryptionSettingsStore.getState().registrationError).toBeNull()

    act(() => { expect(registry.select(BOB)).toBe(true) })
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBe(0)
    expect(useEncryptionSettingsStore.getState().registrationError).toEqual({
      kind: 'permanent',
      code: 'pep-unsupported',
    })
  })

  it('binds trust view and registration state when first-login e2ee:manager-ready precedes bindScope', async () => {
    localStorage.clear()
    localStorage.setItem(buildScopedStorageKey('fluux-e2ee-openpgp-enabled', ALICE), '1')
    const clients: XMPPClient[] = []
    const aliceTrustView = makeTrustView()
    let emitAuthenticated!: () => void
    const registry = new AccountRuntimeRegistry((account) => {
      const client = new XMPPClient({ account })
      vi.spyOn(client, 'disconnect').mockResolvedValue(undefined)
      vi.spyOn(client, 'connect').mockImplementation(async () => {
        // Simulate e2ee:manager-ready completing BEFORE connection:authenticated triggers bindScope.
        attachFakeE2EE(client, ALICE, aliceTrustView)
        ;(client as unknown as { emitSDK: (event: string, payload: unknown) => void })
          .emitSDK('e2ee:manager-ready', { accountJid: ALICE })
        await new Promise<void>((resolve) => { emitAuthenticated = resolve })
        ;(client as unknown as { emitSDK: (event: string, payload: unknown) => void })
          .emitSDK('connection:authenticated', { jid: ALICE, authentication: { method: 'password' } })
      })
      clients.push(client)
      return client
    })

    render(<AccountRuntimeRoot registry={registry}><Probe /></AccountRuntimeRoot>)
    expect(getSecurityAccount()).toBeNull()

    const signIn = registry.signIn(registry.getSnapshot().active, {
      jid: ALICE,
      password: 'secret',
      server: SERVER,
    })
    await waitFor(() => expect(emitAuthenticated).toBeDefined())
    expect(getSecurityAccount()).toBeNull()
    expect(getOpenPGPTrustView()).toBeNull()

    await act(async () => {
      emitAuthenticated()
      await signIn
    })

    expect(getSecurityAccount()).toBe(ALICE)
    expect(getOpenPGPTrustView()).toBe(aliceTrustView)
    expect(useEncryptionSettingsStore.getState().openpgpEnabled).toBe(true)
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBeGreaterThan(0)
    expect(useEncryptionSettingsStore.getState().registrationError).toBeNull()
  })

  it('resets ephemeral UI stores when switching foreground accounts', () => {
    const { registry } = mountRegistry()
    useMessageRequestPreviewStore.getState().setPreviewJid('stranger@example.test')
    useContactSecurityRequestStore.getState().requestContactSecurity('peer@example.test')
    useRoomUiStore.getState().openConfig()
    useRoomUiStore.getState().openInvite()
    useReactionMentionStore.getState().addMention({
      id: 'm1',
      conversationId: 'peer@example.test',
      messageId: 'msg-1',
      reactorName: 'Peer',
      emoji: '👍',
      preview: 'Hi',
    })
    useEasterEggMentionStore.getState().add({
      id: 'e1',
      conversationId: 'peer@example.test',
      animation: 'confetti',
      senderName: 'Peer',
    })
    useSavedScopeStore.getState().setScope('peer@example.test')
    useSavedSelectionStore.getState().select('saved-1')

    act(() => { expect(registry.select(BOB)).toBe(true) })

    expect(useMessageRequestPreviewStore.getState().previewJid).toBeNull()
    expect(useContactSecurityRequestStore.getState().jid).toBeNull()
    expect(useRoomUiStore.getState().configModalOpen).toBe(false)
    expect(useRoomUiStore.getState().inviteModalOpen).toBe(false)
    expect(useReactionMentionStore.getState().mentions.size).toBe(0)
    expect(useEasterEggMentionStore.getState().mentions.size).toBe(0)
    expect(useSavedScopeStore.getState().conversationJid).toBeNull()
    expect(useSavedSelectionStore.getState().selectedId).toBeNull()
  })
})
