import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { useLocation, useNavigate } from 'react-router'
import { useXMPPContext } from '@fluux/sdk'
import { XMPPClient } from '@fluux/sdk/core'
import { setPlatformForTesting } from '@/platform'
import { useDesktopNotifications } from '@/hooks/useDesktopNotifications'
import { roomNotificationFixture } from '@/hooks/notification.testHelpers'
import { useArrivalJumpStore } from '@/stores/arrivalJumpStore'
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
