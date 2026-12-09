// @scope.file fluux.core_bridge.tests.real_app_parity_e2e
// @hash sha256:pending
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.tests.real_wasm_harness sha256:pending
// @ref default fluux.core_bridge.adapter.client sha256:2fc3cc517967cb30
// @ref default fluux.core_bridge.adapter.e2ee sha256:3fa5d14d705c2b25
// @ref default app.app sha256:46b5a4e8ce9a4328
// @ref default app.accounts.registry sha256:72d779929f480381
// @ref default app.accounts.account_runtime_context sha256:3ce2ba3bf59c3347
// @ref default app.components.settings_components.notifications_settings sha256:ef7cc0427b3136b2
// Real end-to-end parity regression suite exercising real `<App />`, real `<NotificationsSettings />`, real `AccountRuntimeRegistry`, real `CoreBridgeClientAdapter`, real compiled `yakyu-core-wasm`, real `fake-indexeddb`, and real browser `localStorage`/`sessionStorage` across all `0.19.0-yakyu.28` P0 regressions.

import 'fake-indexeddb/auto'
import { IDBFactory } from 'fake-indexeddb'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'

// Unmock global test-setup.ts SDK/render-loop mocks so every scenario exercises
// the 100% REAL @fluux/sdk stores, hooks, XMPPAccountProvider, and render-loop detector.
vi.unmock('@fluux/sdk')
vi.unmock('@fluux/sdk/stores')
vi.unmock('@fluux/sdk/react')
vi.unmock('@/utils/renderLoopDetector')

// Stub Tauri IPC modules so web-shell tests in jsdom never trigger unhandled native invoke errors.
vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(() => Promise.resolve(0)),
  transformCallback: vi.fn((cb: (raw: unknown) => void) => cb),
}))
vi.mock('@tauri-apps/api/event', () => ({
  listen: vi.fn(() => Promise.resolve(() => {})),
}))

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, opts?: Record<string, unknown>) =>
      opts?.count !== undefined ? `${key}(${opts.count})` : key,
    i18n: { language: 'en', resolvedLanguage: 'en' },
  }),
}))

const webPushSupportFlag = vi.hoisted(() => ({ value: true }))
vi.mock('@/hooks/useWebPush', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/hooks/useWebPush')>()
  return {
    ...actual,
    get isWebPushSupported() {
      return webPushSupportFlag.value
    },
  }
})

import {
  XMPPAccountProvider,
  fetchFastToken,
  hasFastToken,
  saveFastToken,
  type ConnectionStatus,
} from '@fluux/sdk'
import { clearAllMessages } from '@fluux/sdk/cache'
import { applyEventToSdkStores } from '../adapter/projectToSdkStores'
import App from '@/App'
import { AccountRuntimeContext } from '@/accounts/AccountRuntimeContext'
import { AccountRuntimeRegistry } from '@/accounts/AccountRuntimeRegistry'
import { setSecurityAccount } from '@/accounts/securityAccount'
import { NotificationsSettings } from '@/components/settings-components/NotificationsSettings'
import { setOpenPGPTrustView } from '@/e2ee/openpgpTrustView'
import { setPlatformForTesting } from '@/platform'
import { CoreBridgeClientAdapter } from '../adapter/CoreBridgeClientAdapter'
import {
  DirectWasmCoreBridge,
  MockXmppWebSocketServer,
} from './helpers/RealWasmHarness'

const DOMAIN = 'example.com'
const ALICE_JID = `alice@${DOMAIN}`
const ALICE_BOUND = `${ALICE_JID}/web`
const BOB_JID = `bob@${DOMAIN}`
const ROOM_JID = `heishui@conference.${DOMAIN}`
const WS_URL = `wss://${DOMAIN}/xmpp-websocket`

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
}

interface StoredPepItem {
  id: string
  payloadXml: string
}

/**
 * Create a lightweight in-memory PEP handler for `MockXmppWebSocketServer.onIq`
 * that faithfully persists and serves published PEP items (`urn:xmpp:openpgp:0:*`,
 * `urn:xmpp:fluux:verifications:1`, `urn:xmpp:fluux:appearance:0`, etc.) across
 * fresh WASM instances while letting bookmarks/disco/roster fall through.
 */
function createInMemoryPepHandler(defaultOwnerBareJid: string) {
  const store = new Map<string, StoredPepItem>()
  const parser = new DOMParser()
  const serializer = new XMLSerializer()

  const keyFor = (owner: string, node: string) => `${owner.toLowerCase()}::${node}`

  const seed = (owner: string, node: string, id: string, payloadXml: string) => {
    store.set(keyFor(owner, node), { id, payloadXml })
  }

  const get = (owner: string, node: string): StoredPepItem | undefined =>
    store.get(keyFor(owner, node))

  const handleIq = (iqXml: string, id: string, reply: (xml: string) => void): boolean => {
    if (!iqXml.includes('http://jabber.org/protocol/pubsub')) return false
    if (iqXml.includes('urn:xmpp:bookmarks:1')) return false

    const doc = parser.parseFromString(iqXml, 'application/xml')
    const iqEl = doc.documentElement
    const type = iqEl.getAttribute('type') ?? 'get'
    const to = (iqEl.getAttribute('to') ?? '').trim()
    const owner = (to || defaultOwnerBareJid).toLowerCase()

    const pubsub = Array.from(iqEl.children).find(el => el.localName === 'pubsub')
    if (!pubsub) return false

    if (type === 'set') {
      const publish = Array.from(pubsub.children).find(el => el.localName === 'publish')
      if (!publish) return false
      const node = publish.getAttribute('node') ?? ''
      if (!node) return false
      const itemEl = Array.from(publish.children).find(el => el.localName === 'item')
      const itemId = itemEl?.getAttribute('id') ?? 'current'
      const payloadEl = itemEl ? Array.from(itemEl.children)[0] : undefined
      if (payloadEl) {
        const payloadXml = serializer.serializeToString(payloadEl)
        store.set(keyFor(owner, node), { id: itemId, payloadXml })
      }
      reply(
        `<iq type="result" id="${escapeXml(id)}">` +
          `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
          `<publish node="${escapeXml(node)}"><item id="${escapeXml(itemId)}"/></publish>` +
          `</pubsub></iq>`,
      )
      return true
    }

    if (type === 'get') {
      const itemsEl = Array.from(pubsub.children).find(el => el.localName === 'items')
      if (!itemsEl) return false
      const node = itemsEl.getAttribute('node') ?? ''
      if (!node) return false
      const entry = store.get(keyFor(owner, node))
      if (!entry) {
        reply(
          `<iq type="error"${to ? ` from="${escapeXml(to)}"` : ''} id="${escapeXml(id)}">` +
            `<error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>` +
            `</iq>`,
        )
        return true
      }
      reply(
        `<iq type="result"${to ? ` from="${escapeXml(to)}"` : ''} id="${escapeXml(id)}">` +
          `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
          `<items node="${escapeXml(node)}">` +
          `<item id="${escapeXml(entry.id)}">${entry.payloadXml}</item>` +
          `</items></pubsub></iq>`,
      )
      return true
    }

    return false
  }

  return { store, seed, get, handleIq }
}

describe('Real <App /> + Real yakyu-core-wasm P0 Parity E2E Regression Suite', () => {
  const originalResizeObserver = globalThis.ResizeObserver
  const originalMatchMedia = window.matchMedia
  const originalGetBoundingClientRect = HTMLElement.prototype.getBoundingClientRect
  const originalClientWidthDesc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'clientWidth')
  const originalClientHeightDesc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'clientHeight')
  const originalOffsetWidthDesc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetWidth')
  const originalOffsetHeightDesc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetHeight')
  let activeCleanup: Array<() => void> = []

  beforeEach(() => {
    activeCleanup = []
    webPushSupportFlag.value = true
    localStorage.clear()
    sessionStorage.clear()
    ;(globalThis as { indexedDB: IDBFactory }).indexedDB = new IDBFactory()
    setSecurityAccount(undefined)
    setOpenPGPTrustView(null)

    const restorePlatform = setPlatformForTesting({ shell: 'web', os: 'linux' })
    activeCleanup.push(restorePlatform)

    const isVirtualRow = (el: HTMLElement): boolean =>
      Boolean(el.hasAttribute?.('data-message-id') || el.hasAttribute?.('data-index'))

    Object.defineProperty(HTMLElement.prototype, 'clientWidth', {
      configurable: true,
      get() {
        return 1024
      },
    })
    Object.defineProperty(HTMLElement.prototype, 'clientHeight', {
      configurable: true,
      get(this: HTMLElement) {
        return isVirtualRow(this) ? 64 : 768
      },
    })
    Object.defineProperty(HTMLElement.prototype, 'offsetWidth', {
      configurable: true,
      get() {
        return 1024
      },
    })
    Object.defineProperty(HTMLElement.prototype, 'offsetHeight', {
      configurable: true,
      get(this: HTMLElement) {
        return isVirtualRow(this) ? 64 : 768
      },
    })
    HTMLElement.prototype.getBoundingClientRect = function (this: HTMLElement) {
      const height = isVirtualRow(this) ? 64 : 768
      return {
        width: 1024,
        height,
        top: 0,
        left: 0,
        bottom: height,
        right: 1024,
        x: 0,
        y: 0,
        toJSON: () => ({}),
      } as DOMRect
    }

    globalThis.ResizeObserver = class {
      private readonly cb: ResizeObserverCallback
      constructor(cb: ResizeObserverCallback) {
        this.cb = cb
      }
      observe(target: Element) {
        const el = target as HTMLElement
        const height = isVirtualRow(el) ? 64 : 768
        const entry = {
          target,
          contentRect: {
            width: 1024,
            height,
            top: 0,
            left: 0,
            bottom: height,
            right: 1024,
            x: 0,
            y: 0,
            toJSON: () => ({}),
          },
          borderBoxSize: [{ inlineSize: 1024, blockSize: height }],
          contentBoxSize: [{ inlineSize: 1024, blockSize: height }],
          devicePixelContentBoxSize: [{ inlineSize: 1024, blockSize: height }],
        } as unknown as ResizeObserverEntry
        queueMicrotask(() => {
          this.cb([entry], this as unknown as ResizeObserver)
        })
      }
      unobserve() {}
      disconnect() {}
    } as unknown as typeof ResizeObserver

    if (typeof Element !== 'undefined' && !Element.prototype.scrollIntoView) {
      Element.prototype.scrollIntoView = () => {}
    }
    window.matchMedia = ((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    })) as unknown as typeof window.matchMedia
  })

  afterEach(() => {
    for (const fn of activeCleanup.reverse()) {
      try {
        fn()
      } catch {
        // Isolate teardown errors.
      }
    }
    activeCleanup = []
    vi.unstubAllGlobals()
    setSecurityAccount(undefined)
    setOpenPGPTrustView(null)
    globalThis.ResizeObserver = originalResizeObserver
    window.matchMedia = originalMatchMedia
    HTMLElement.prototype.getBoundingClientRect = originalGetBoundingClientRect
    if (originalClientWidthDesc) {
      Object.defineProperty(HTMLElement.prototype, 'clientWidth', originalClientWidthDesc)
    }
    if (originalClientHeightDesc) {
      Object.defineProperty(HTMLElement.prototype, 'clientHeight', originalClientHeightDesc)
    }
    if (originalOffsetWidthDesc) {
      Object.defineProperty(HTMLElement.prototype, 'offsetWidth', originalOffsetWidthDesc)
    }
    if (originalOffsetHeightDesc) {
      Object.defineProperty(HTMLElement.prototype, 'offsetHeight', originalOffsetHeightDesc)
    }
  })

  // ---------------------------------------------------------------------------
  // Scenario 1: Real <App /> + real yakyu-core-wasm transient WebSocket drop
  // ---------------------------------------------------------------------------
  it(
    'Scenario 1: real <App /> + real yakyu-core-wasm transient WebSocket drop & SM resume NEVER flashes <LoginScreen />',
    async () => {
      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        allowSmResume: true,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
      })
      server.install()
      activeCleanup.push(() => server.uninstall())

      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())

      let createdAdapter: CoreBridgeClientAdapter | null = null
      const registry = new AccountRuntimeRegistry((_account, shouldAutoReconnect) => {
        createdAdapter = new CoreBridgeClientAdapter({
          bridge,
          accountJid: ALICE_JID,
          shouldAutoReconnect,
        })
        return createdAdapter.asXmppClient()
      })
      activeCleanup.push(() => createdAdapter?.destroy())

      const initialRuntime = registry.getSnapshot().active
      initialRuntime.startupPending = false

      await registry.signIn(initialRuntime, {
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
        rememberSession: false,
      })

      expect(createdAdapter).not.toBeNull()
      const adapter = createdAdapter!
      expect(adapter.sdkStores.connection.getState().status).toBe('online')

      const snap = registry.getSnapshot()
      expect(snap.active.account?.jid).toBe(ALICE_JID)

      const { container, unmount } = render(
        <AccountRuntimeContext.Provider
          value={{
            registry,
            runtime: snap.active,
            accounts: snap.accounts,
            canReturn: snap.canReturn,
          }}
        >
          <XMPPAccountProvider client={snap.active.client}>
            <MemoryRouter initialEntries={['/messages']}>
              <App />
            </MemoryRouter>
          </XMPPAccountProvider>
        </AccountRuntimeContext.Provider>,
      )
      activeCleanup.push(unmount)

      // Confirm real <ChatLayout /> is rendered and <LoginScreen /> is absent.
      await waitFor(() => {
        expect(container.querySelector('input[type="password"]')).toBeNull()
        expect(screen.queryByText('login.title')).toBeNull()
        expect(screen.queryByText('login.connect')).toBeNull()
      })

      // Track every connectionStore status transition and DOM mutation during the outage.
      const observedStatuses: ConnectionStatus[] = []
      let loginScreenEverMounted = false
      const checkForLoginScreen = () => {
        if (
          container.querySelector('input[type="password"]') !== null ||
          container.textContent?.includes('login.title') ||
          container.textContent?.includes('login.passwordLabel')
        ) {
          loginScreenEverMounted = true
        }
      }

      const unsubStatus = adapter.sdkStores.connection.subscribe(
        state => state.status,
        nextStatus => {
          observedStatuses.push(nextStatus)
          checkForLoginScreen()
        },
      )
      activeCleanup.push(unsubStatus)

      const observer = new MutationObserver(() => {
        checkForLoginScreen()
      })
      observer.observe(container, { childList: true, subtree: true, characterData: true })
      activeCleanup.push(() => observer.disconnect())

      const connectionsBeforeDrop = server.connectionCount

      // Trigger a REAL WebSocket drop inside compiled yakyu-core-wasm!
      act(() => {
        server.dropSocket(1006, 'network flap')
      })

      // Wait until real yakyu-core-wasm transitions to 'reconnecting'.
      await waitFor(
        () => {
          expect(observedStatuses).toContain('reconnecting')
        },
        { timeout: 5_000 },
      )
      checkForLoginScreen()
      expect(loginScreenEverMounted).toBe(false)

      // Wait until real yakyu-core-wasm automatic backoff reconnects & resumes back to 'online'.
      await waitFor(
        () => {
          expect(adapter.sdkStores.connection.getState().status).toBe('online')
          expect(server.connectionCount).toBeGreaterThan(connectionsBeforeDrop)
        },
        { timeout: 10_000 },
      )

      checkForLoginScreen()

      // Assertions: ONLY 'reconnecting' -> 'online' (never 'disconnected' or 'error'),
      // and <LoginScreen /> NEVER flashed into the DOM at any tick!
      expect(observedStatuses).not.toContain('disconnected')
      expect(observedStatuses).not.toContain('error')
      expect(observedStatuses[0]).toBe('reconnecting')
      expect(observedStatuses[observedStatuses.length - 1]).toBe('online')
      expect(server.smResumeCount).toBeGreaterThanOrEqual(1)
      expect(loginScreenEverMounted).toBe(false)
      expect(screen.queryByText('login.title')).toBeNull()
    },
    30_000,
  )

  // ---------------------------------------------------------------------------
  // Scenario 2: Real Web/PWA XEP-0484 FAST token lifecycle
  // ---------------------------------------------------------------------------
  it(
    'Scenario 2: real XEP-0484 FAST token handles 0.19.0-yakyu.27 legacy upgrade, cold-start reload, and not-authorized cleanup',
    async () => {
      const futureExpiry = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString()

      // --- 2a: Legacy 0.19.0-yakyu.27 upgrade (seeded localStorage, empty sessionStorage, NO password) ---
      localStorage.setItem(
        `fluux:fast-token:${ALICE_JID}`,
        JSON.stringify({
          mechanism: 'HT-SHA-256-NONE',
          token: 'legacy-token-v27',
          expiry: futureExpiry,
        }),
      )
      localStorage.setItem('fluux:user-agent-id', 'legacy-device-ua-001')
      sessionStorage.clear()

      const server2a = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        sasl2Fast: {
          enabled: true,
          expectedToken: 'legacy-token-v27',
          expectedUserAgentId: 'legacy-device-ua-001',
          issueToken: 'rotated-token-v28',
          issueExpiry: futureExpiry,
          rejectInvalidToken: true,
        },
      })
      server2a.install()
      activeCleanup.push(() => server2a.uninstall())

      const bridge2a = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge2a.dispose())
      const adapter2a = new CoreBridgeClientAdapter({ bridge: bridge2a })
      activeCleanup.push(() => adapter2a.destroy())

      await adapter2a.connect({
        jid: ALICE_JID,
        server: WS_URL,
        rememberSession: true,
      })

      expect(server2a.lastSasl2Auth).not.toBeNull()
      expect(server2a.lastSasl2Auth?.mechanism).toBe('HT-SHA-256-NONE')
      expect(server2a.lastSasl2Auth?.userAgentId).toBe('legacy-device-ua-001')
      expect(server2a.lastSasl2Auth?.usedFast).toBe(true)
      expect(adapter2a.sdkStores.connection.getState().status).toBe('online')

      // Rotated token issued by server must be mirrored back into localStorage.
      await waitFor(() => {
        expect(fetchFastToken(ALICE_JID)?.token).toBe('rotated-token-v28')
      })

      adapter2a.destroy()
      bridge2a.dispose()
      server2a.uninstall()

      // --- 2b: Tab-close cold-start reload (password login -> token issued -> fresh WASM -> passwordless FAST login) ---
      localStorage.clear()
      sessionStorage.clear()

      const server2b = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        sasl2Fast: {
          enabled: true,
          issueToken: 'issued-token-r1',
          issueExpiry: futureExpiry,
          rejectInvalidToken: true,
        },
      })
      server2b.install()
      activeCleanup.push(() => server2b.uninstall())

      const bridge2bFirst = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge2bFirst.dispose())
      const adapter2bFirst = new CoreBridgeClientAdapter({ bridge: bridge2bFirst })
      activeCleanup.push(() => adapter2bFirst.destroy())

      await adapter2bFirst.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
        rememberSession: true,
      })

      expect(server2b.lastSasl2Auth?.mechanism).toBe('PLAIN')
      expect(server2b.lastSasl2Auth?.requestedToken).toBe(true)
      await waitFor(() => {
        expect(fetchFastToken(ALICE_JID)?.token).toBe('issued-token-r1')
      })
      const persistedUaId = localStorage.getItem('fluux:user-agent-id')
      expect(persistedUaId).toBeTruthy()

      // Simulate tab close: wipe sessionStorage & dispose first WASM engine completely.
      sessionStorage.clear()
      adapter2bFirst.destroy()
      bridge2bFirst.dispose()

      // Configure server to strictly validate the previously issued token + UA id and rotate to r2.
      server2b.sasl2Fast = {
        enabled: true,
        expectedToken: 'issued-token-r1',
        expectedUserAgentId: persistedUaId!,
        issueToken: 'issued-token-r2',
        issueExpiry: futureExpiry,
        rejectInvalidToken: true,
      }

      const bridge2bReload = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge2bReload.dispose())
      const adapter2bReload = new CoreBridgeClientAdapter({ bridge: bridge2bReload })
      activeCleanup.push(() => adapter2bReload.destroy())

      await adapter2bReload.connect({
        jid: ALICE_JID,
        server: WS_URL,
        rememberSession: true,
      })

      expect(server2b.lastSasl2Auth?.mechanism).toBe('HT-SHA-256-NONE')
      expect(server2b.lastSasl2Auth?.userAgentId).toBe(persistedUaId)
      expect(adapter2bReload.sdkStores.connection.getState().status).toBe('online')
      await waitFor(() => {
        expect(fetchFastToken(ALICE_JID)?.token).toBe('issued-token-r2')
      })

      adapter2bReload.destroy()
      bridge2bReload.dispose()
      server2b.uninstall()

      // --- 2c: Expired/revoked FAST token `not-authorized` automatic cleanup ---
      localStorage.clear()
      sessionStorage.clear()
      saveFastToken(ALICE_JID, {
        mechanism: 'HT-SHA-256-NONE',
        token: 'revoked-tok',
        expiry: futureExpiry,
      })
      localStorage.setItem('fluux:user-agent-id', 'revoked-ua-001')
      expect(hasFastToken(ALICE_JID)).toBe(true)

      const server2c = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        sasl2Fast: {
          enabled: true,
          expectedToken: 'server-knows-different-token',
          rejectInvalidToken: true,
        },
      })
      server2c.install()
      activeCleanup.push(() => server2c.uninstall())

      const bridge2c = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge2c.dispose())
      const adapter2c = new CoreBridgeClientAdapter({ bridge: bridge2c })
      activeCleanup.push(() => adapter2c.destroy())

      await expect(
        adapter2c.connect({
          jid: ALICE_JID,
          server: WS_URL,
          rememberSession: true,
        }),
      ).rejects.toThrow(/not-authorized|auth/i)

      expect(server2c.lastSasl2Auth?.mechanism).toBe('HT-SHA-256-NONE')
      expect(hasFastToken(ALICE_JID)).toBe(false)
      expect(localStorage.getItem(`fluux:fast-token:${ALICE_JID}`)).toBeNull()
    },
    30_000,
  )

  // ---------------------------------------------------------------------------
  // Scenario 3: Real PWA Web Push (p1:push:webpush + p1:push) + <NotificationsSettings />
  // ---------------------------------------------------------------------------
  it(
    'Scenario 3: real p1:push:webpush discovery, registration, disable, and <NotificationsSettings /> UI rendering',
    async () => {
      vi.stubGlobal('Notification', { permission: 'granted' })

      // --- 3a: Server advertising p1:push:webpush + urn:xmpp:push:0 ---
      const pushIqs: string[] = []
      const serverWithPush = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        domainFeatures: ['p1:push:webpush', 'urn:xmpp:push:0'],
        onIq: (iqXml, id, reply) => {
          if (iqXml.includes('p1:push:webpush') && iqXml.includes('<services')) {
            pushIqs.push(iqXml)
            reply(
              `<iq type="result" id="${escapeXml(id)}">` +
                `<services xmlns="p1:push:webpush">` +
                `<service vapid="BTestVapidPublicKey1234567890" appid="yakyu-web" type="webpush"/>` +
                `</services></iq>`,
            )
            return true
          }
          if (iqXml.includes('p1:push') && (iqXml.includes('<push') || iqXml.includes('<disable'))) {
            pushIqs.push(iqXml)
            reply(`<iq type="result" id="${escapeXml(id)}"/>`)
            return true
          }
          return false
        },
      })
      serverWithPush.install()
      activeCleanup.push(() => serverWithPush.uninstall())

      const bridgeA = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridgeA.dispose())
      const adapterA = new CoreBridgeClientAdapter({ bridge: bridgeA })
      activeCleanup.push(() => adapterA.destroy())

      adapterA.sdkStores.connection.getState().setWebPushEnabled(true)

      await adapterA.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
      })

      // Wait for automatic deferred disco#info + p1:push:webpush service query.
      await waitFor(
        () => {
          const state = adapterA.sdkStores.connection.getState()
          expect(state.serverInfo?.features).toContain('p1:push:webpush')
          expect(state.webPushStatus).toBe('available')
          expect(state.webPushServices.length).toBe(1)
          expect(state.webPushServices[0].vapidKey).toBe('BTestVapidPublicKey1234567890')
          expect(state.webPushServices[0].appId).toBe('yakyu-web')
        },
        { timeout: 10_000 },
      )

      const viewA = render(
        <XMPPAccountProvider client={adapterA.asXmppClient()}>
          <NotificationsSettings />
        </XMPPAccountProvider>,
      )
      activeCleanup.push(viewA.unmount)

      expect(await screen.findByText('settings.webPush_available')).toBeVisible()
      expect(screen.queryByText('settings.webPush_unconfirmed')).toBeNull()
      expect(screen.getByRole('button', { name: 'settings.webPushEnable' })).toBeVisible()

      // Register real Web Push subscription over the WASM WebSocket wire.
      await act(async () => {
        await adapterA.push.registerSubscription(
          'https://push.example.com/sub/abc',
          'p256dh-test-key',
          'auth-test-secret',
          'yakyu-web',
        )
      })

      expect(
        pushIqs.some(
          xml =>
            xml.includes('p1:push') &&
            xml.includes('<push') &&
            xml.includes('https://push.example.com/sub/abc#p256dh-test-key#auth-test-secret') &&
            /<appid\b[^>]*>yakyu-web<\/appid>/.test(xml),
        ),
      ).toBe(true)
      expect(adapterA.sdkStores.connection.getState().webPushStatus).toBe('registered')
      expect(await screen.findByText('settings.webPush_registered')).toBeVisible()
      expect(screen.getByRole('button', { name: 'settings.webPushDisable' })).toBeVisible()

      // Disable Web Push subscription over the WASM WebSocket wire.
      await act(async () => {
        await adapterA.push.disableSubscription(
          'yakyu-web',
          'webpush',
          'https://push.example.com/sub/abc#p256dh-test-key#auth-test-secret',
        )
      })

      expect(
        pushIqs.some(
          xml =>
            xml.includes('p1:push') &&
            xml.includes('<disable') &&
            /<appid\b[^>]*>yakyu-web<\/appid>/.test(xml) &&
            /<type\b[^>]*>webpush<\/type>/.test(xml),
        ),
      ).toBe(true)
      expect(adapterA.sdkStores.connection.getState().webPushStatus).toBe('disabled')
      expect(await screen.findByText('settings.webPush_disabled')).toBeVisible()

      viewA.unmount()
      adapterA.destroy()
      bridgeA.dispose()
      serverWithPush.uninstall()

      // --- 3b: Server WITHOUT p1:push:webpush must show webPush_notAdvertised (never unconfirmed) ---
      const serverWithoutPush = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        domainFeatures: ['urn:xmpp:push:0'],
      })
      serverWithoutPush.install()
      activeCleanup.push(() => serverWithoutPush.uninstall())

      const bridgeB = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridgeB.dispose())
      const adapterB = new CoreBridgeClientAdapter({ bridge: bridgeB })
      activeCleanup.push(() => adapterB.destroy())

      adapterB.sdkStores.connection.getState().setWebPushEnabled(true)

      await adapterB.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
      })

      await waitFor(
        () => {
          const state = adapterB.sdkStores.connection.getState()
          expect(state.serverInfo).not.toBeNull()
          expect(state.serverInfo?.features.length).toBeGreaterThan(0)
          expect(state.serverInfo?.features).not.toContain('p1:push:webpush')
          expect(state.webPushStatus).toBe('unavailable')
        },
        { timeout: 10_000 },
      )

      const viewB = render(
        <XMPPAccountProvider client={adapterB.asXmppClient()}>
          <NotificationsSettings />
        </XMPPAccountProvider>,
      )
      activeCleanup.push(viewB.unmount)

      expect(await screen.findByText('settings.webPush_notAdvertised')).toBeVisible()
      expect(screen.queryByText('settings.webPush_unconfirmed')).toBeNull()
    },
    30_000,
  )

  // ---------------------------------------------------------------------------
  // Scenario 4: Real Recovery Key restore -> NO reverify + persisted backup confirmation
  // ---------------------------------------------------------------------------
  it(
    'Scenario 4: real recovery key restore auto-restores PEP verified peer trust (no reverify) and persists confirmed backup status across reload',
    async () => {
      const RECOVERY_CODE = 'correct-horse-battery-staple-2026'

      // 1. Generate Bob's real OpenPGP keypair in an isolated real WASM instance.
      const bobBridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bobBridge.dispose())
      await bobBridge.init()
      await bobBridge.dispatch({
        type: 'addAccount',
        config: {
          jid: BOB_JID,
          password: 'bob-secret',
          wsUrl: WS_URL,
          transportMode: 'webSocket',
          autoConnect: false,
        },
      })
      const bobKey = await bobBridge.dispatch<{ fingerprint: string; publicArmored: string }>({
        type: 'generateOrUpgradeKey',
        account_jid: BOB_JID,
        profile: 'v4-cv25519',
        publish: false,
      })
      const bobPublicBase64 = Buffer.from(bobKey.publicArmored, 'utf8').toString('base64')

      // Shared mock server with an in-memory PEP store that survives Alice's device wipe.
      const pep = createInMemoryPepHandler(ALICE_JID)
      pep.seed(
        BOB_JID,
        'urn:xmpp:openpgp:0:public-keys',
        'current',
        `<public-keys-list xmlns="urn:xmpp:openpgp:0">` +
          `<pubkey-metadata v4-fingerprint="${bobKey.fingerprint}" date="2026-01-01T00:00:00Z"/>` +
          `</public-keys-list>`,
      )
      pep.seed(
        BOB_JID,
        `urn:xmpp:openpgp:0:public-keys:${bobKey.fingerprint}`,
        '2026-01-01T00:00:00Z',
        `<pubkey xmlns="urn:xmpp:openpgp:0"><data>${bobPublicBase64}</data></pubkey>`,
      )

      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
        onIq: (iqXml, id, reply) => pep.handleIq(iqXml, id, reply),
      })
      server.install()
      activeCleanup.push(() => server.uninstall())

      // 2. Device 1: Alice generates her key, backs it up to PEP, and verifies Bob's key.
      const bridge1 = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge1.dispose())
      const adapter1 = new CoreBridgeClientAdapter({ bridge: bridge1 })
      activeCleanup.push(() => adapter1.destroy())

      await adapter1.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
      })

      const alicePlugin1 = adapter1.e2ee.openpgpPlugin
      const aliceKey = await alicePlugin1.generateOrUpgradeKey('v4-cv25519', true, RECOVERY_CODE)
      expect(aliceKey.fingerprint).toBeTruthy()

      const backupRes = await alicePlugin1.createBackup(RECOVERY_CODE, {
        useAead: true,
        destination: 'pep',
      })
      expect(backupRes.published).toBe(true)

      const bobKeysOnDevice1 = await alicePlugin1.discoverPeerKeys(BOB_JID)
      expect(bobKeysOnDevice1.length).toBeGreaterThan(0)
      await alicePlugin1.setKeyTrust(BOB_JID, bobKey.fingerprint, 'verified')

      // Confirm both real encrypted PEP artifacts were published to the server.
      expect(pep.get(ALICE_JID, 'urn:xmpp:openpgp:0:secret-key')).toBeDefined()
      expect(pep.get(ALICE_JID, 'urn:xmpp:fluux:verifications:1')).toBeDefined()

      // 3. Wipe Device 1 completely (WASM RAM + localStorage + sessionStorage), keeping only server PEP.
      adapter1.destroy()
      bridge1.dispose()
      localStorage.clear()
      sessionStorage.clear()

      // 4. Device 2 (fresh device): connect Alice and restore secret key using recovery code.
      const bridge2 = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge2.dispose())
      const adapter2 = new CoreBridgeClientAdapter({ bridge: bridge2 })
      activeCleanup.push(() => adapter2.destroy())

      await adapter2.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
      })

      const alicePlugin2 = adapter2.e2ee.openpgpPlugin
      const restored = await alicePlugin2.restoreSecretKey(RECOVERY_CODE)
      expect('needsPicker' in restored).toBe(false)
      if (!('needsPicker' in restored)) {
        expect(restored.fingerprint.toUpperCase()).toBe(aliceKey.fingerprint.toUpperCase())
      }

      // Bob's key trust must AUTOMATICALLY be 'verified' from pulled PEP verifications (zero reverify!).
      const bobKeysOnDevice2 = await alicePlugin2.discoverPeerKeys(BOB_JID)
      const bobSummary = bobKeysOnDevice2.find(
        k => k.fingerprint.toUpperCase() === bobKey.fingerprint.toUpperCase(),
      )
      expect(bobSummary?.standing.trust).toBe('verified')

      const peerGroups = await adapter2.e2ee.listPeerIdentities(BOB_JID)
      const bobIdentity = peerGroups[0]?.identities.find(
        i => i.fingerprint.toUpperCase() === bobKey.fingerprint.toUpperCase(),
      )
      expect(bobIdentity?.trust).toBe('verified')

      // Backup status must be 'confirmed' immediately after restore.
      expect(await alicePlugin2.inspectSecretKeyBackup()).toBe('confirmed')
      expect(localStorage.getItem(`fluux:openpgp:backed-up-fp:${ALICE_JID}`)).toBe(
        aliceKey.fingerprint.toUpperCase(),
      )

      // 5. Simulate page reload: fresh CoreBridgeClientAdapter/CoreBridgeE2EEAdapter with localStorage preserved.
      adapter2.destroy()
      const adapter3 = new CoreBridgeClientAdapter({ bridge: bridge2, accountJid: ALICE_JID })
      activeCleanup.push(() => adapter3.destroy())

      const snap3 = await bridge2.getSnapshot(ALICE_JID)
      const accSnap3 = snap3.accounts.find(a => a.accountJid.toLowerCase() === ALICE_JID)
      expect(accSnap3).toBeDefined()
      adapter3.hydrateFromSnapshot(accSnap3!)

      // Persisted backed-up fingerprint survives reload -> STILL 'confirmed' (never reverts to 'unconfirmed').
      expect(await adapter3.e2ee.openpgpPlugin.inspectSecretKeyBackup()).toBe('confirmed')
    },
    30_000,
  )

  // ---------------------------------------------------------------------------
  // Scenario 5: Real Appearance PEP sync & MUC Hats / Voice Request
  // ---------------------------------------------------------------------------
  it(
    'Scenario 5: real Appearance PEP round-trip and XEP-0317 MUC Hats / XEP-0045 Voice Request wire stanzas',
    async () => {
      const pep = createInMemoryPepHandler(ALICE_JID)
      const storedHats: Array<{ uri: string; title: string; hue?: number }> = []
      const storedAssignments: Array<{ jid: string; uri: string }> = []
      const receivedMessages: string[] = []
      const parser = new DOMParser()

      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        mucRooms: {
          [ROOM_JID]: {
            name: 'Heishui',
            occupants: [
              { nick: 'alice', jid: ALICE_BOUND, affiliation: 'owner', role: 'moderator' },
              { nick: 'bob', jid: `${BOB_JID}/mobile`, affiliation: 'member', role: 'visitor' },
            ],
          },
        },
        onIq: (iqXml, id, reply) => {
          if (pep.handleIq(iqXml, id, reply)) return true

          // XEP-0317 Hats ad-hoc commands (create / list / assign / list-assigned)
          if (iqXml.includes('http://jabber.org/protocol/commands') && iqXml.includes('urn:xmpp:hats:commands:')) {
            const doc = parser.parseFromString(iqXml, 'application/xml')
            const cmdEl = Array.from(doc.documentElement.children).find(el => el.localName === 'command')
            const node = cmdEl?.getAttribute('node') ?? ''
            const formEl = cmdEl ? Array.from(cmdEl.children).find(el => el.localName === 'x') : undefined
            const readField = (varName: string): string | undefined => {
              if (!formEl) return undefined
              const field = Array.from(formEl.children).find(
                el => el.localName === 'field' && el.getAttribute('var') === varName,
              )
              return field?.getElementsByTagName('value')[0]?.textContent?.trim()
            }

            if (node === 'urn:xmpp:hats:commands:create') {
              const title = readField('hats#title') ?? ''
              const uri = readField('hats#uri') ?? ''
              const hueRaw = readField('hats#hue')
              const hue = hueRaw !== undefined && hueRaw !== '' ? Number(hueRaw) : undefined
              storedHats.push({ uri, title, ...(hue !== undefined ? { hue } : {}) })
              reply(
                `<iq type="result" from="${escapeXml(ROOM_JID)}" id="${escapeXml(id)}">` +
                  `<command xmlns="http://jabber.org/protocol/commands" node="${escapeXml(node)}" status="completed"/>` +
                  `</iq>`,
              )
              return true
            }

            if (node === 'urn:xmpp:hats:commands:list') {
              const itemsXml = storedHats
                .map(
                  h =>
                    `<item>` +
                    `<field var="hats#uri"><value>${escapeXml(h.uri)}</value></field>` +
                    `<field var="hats#title"><value>${escapeXml(h.title)}</value></field>` +
                    `${h.hue !== undefined ? `<field var="hats#hue"><value>${h.hue}</value></field>` : ''}` +
                    `</item>`,
                )
                .join('')
              reply(
                `<iq type="result" from="${escapeXml(ROOM_JID)}" id="${escapeXml(id)}">` +
                  `<command xmlns="http://jabber.org/protocol/commands" node="${escapeXml(node)}" status="completed">` +
                  `<x xmlns="jabber:x:data" type="result">${itemsXml}</x>` +
                  `</command></iq>`,
              )
              return true
            }

            if (node === 'urn:xmpp:hats:commands:assign') {
              const jid = readField('hats#jid') ?? ''
              const uri = readField('hats#uri') ?? ''
              storedAssignments.push({ jid, uri })
              reply(
                `<iq type="result" from="${escapeXml(ROOM_JID)}" id="${escapeXml(id)}">` +
                  `<command xmlns="http://jabber.org/protocol/commands" node="${escapeXml(node)}" status="completed"/>` +
                  `</iq>`,
              )
              return true
            }

            if (node === 'urn:xmpp:hats:commands:list-assigned') {
              const itemsXml = storedAssignments
                .map(a => {
                  const hat = storedHats.find(h => h.uri === a.uri)
                  return (
                    `<item>` +
                    `<field var="hats#jid"><value>${escapeXml(a.jid)}</value></field>` +
                    `<field var="hats#uri"><value>${escapeXml(a.uri)}</value></field>` +
                    `<field var="hats#title"><value>${escapeXml(hat?.title ?? '')}</value></field>` +
                    `${hat?.hue !== undefined ? `<field var="hats#hue"><value>${hat.hue}</value></field>` : ''}` +
                    `</item>`
                  )
                })
                .join('')
              reply(
                `<iq type="result" from="${escapeXml(ROOM_JID)}" id="${escapeXml(id)}">` +
                  `<command xmlns="http://jabber.org/protocol/commands" node="${escapeXml(node)}" status="completed">` +
                  `<x xmlns="jabber:x:data" type="result">${itemsXml}</x>` +
                  `</command></iq>`,
              )
              return true
            }
          }

          return false
        },
        onMessage: msgXml => {
          receivedMessages.push(msgXml)
        },
      })
      server.install()
      activeCleanup.push(() => server.uninstall())

      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())
      const adapter = new CoreBridgeClientAdapter({ bridge })
      activeCleanup.push(() => adapter.destroy())

      await adapter.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
      })

      // 1. Real Appearance PEP publish + fetch round-trip (urn:xmpp:fluux:appearance:0).
      const desiredAppearance = {
        mode: 'dark',
        themeId: 'ocean',
        fontSize: 15,
        accentPreset: 'blue',
      }
      await adapter.profile.setAppearance(desiredAppearance)
      expect(pep.get(ALICE_JID, 'urn:xmpp:fluux:appearance:0')).toBeDefined()

      const fetchedAppearance = await adapter.profile.fetchAppearance()
      expect(fetchedAppearance).toEqual(desiredAppearance)

      // 2. Real XEP-0317 MUC Hats create / list / assign / listAssignments round-trip.
      const hatUri = 'https://yakyu.chat/hats/maintainer'
      await adapter.rooms.createHat(ROOM_JID, 'Maintainer', hatUri, 210)
      const hats = await adapter.rooms.listHats(ROOM_JID)
      expect(hats).toEqual([{ uri: hatUri, title: 'Maintainer', hue: 210 }])

      await adapter.rooms.assignHat(ROOM_JID, BOB_JID, hatUri)
      const assignments = await adapter.rooms.listHatAssignments(ROOM_JID)
      expect(assignments).toEqual([
        { jid: BOB_JID, uri: hatUri, title: 'Maintainer', hue: 210 },
      ])

      // 3. Real XEP-0045 Voice Request + Approve Voice Request stanzas on the wire.
      await adapter.rooms.requestVoice(ROOM_JID)
      await waitFor(() => {
        expect(
          receivedMessages.some(
            xml =>
              new RegExp(`\\bto=["']${ROOM_JID.replace(/\./g, '\\.')}["']`).test(xml) &&
              xml.includes('http://jabber.org/protocol/muc#request') &&
              xml.includes('muc#role') &&
              xml.includes('participant'),
          ),
        ).toBe(true)
      })

      await adapter.rooms.approveVoiceRequest({
        id: 'voice-req-42',
        roomJid: ROOM_JID,
        jid: `${BOB_JID}/mobile`,
        nick: 'bob',
      })
      await waitFor(() => {
        expect(
          receivedMessages.some(
            xml =>
              new RegExp(`\\bto=["']${ROOM_JID.replace(/\./g, '\\.')}["']`).test(xml) &&
              /\bid=["']voice-req-42["']/.test(xml) &&
              xml.includes('muc#request_allow') &&
              xml.includes('true'),
          ),
        ).toBe(true)
      })
    },
    30_000,
  )

  // ---------------------------------------------------------------------------
  // Scenario 6: Profile org/country & PEP nick, incoming XEP-0045 voice request,
  // roomReadMarkers eligibility/PEP/peer markers, and FAST token invalidation
  // ---------------------------------------------------------------------------
  it(
    'Scenario 6: real vCard org/country, PEP contact nick, incoming MUC voice request, roomReadMarkers PEP/readers, and FAST token invalidation',
    async () => {
      const PUBLIC_ROOM_JID = `open@conference.${DOMAIN}`
      const CAROL_JID = `carol@${DOMAIN}`
      const pep = createInMemoryPepHandler(ALICE_JID)
      const publishedVcardIqs: string[] = []

      // Seed Bob's XEP-0172 PEP nickname (http://jabber.org/protocol/nick).
      pep.seed(
        BOB_JID,
        'http://jabber.org/protocol/nick',
        'current',
        '<nick xmlns="http://jabber.org/protocol/nick">Bobby Tables</nick>',
      )

      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        mucRooms: {
          [ROOM_JID]: {
            name: 'Heishui',
            occupants: [
              {
                nick: 'alice',
                jid: ALICE_BOUND,
                affiliation: 'owner',
                role: 'moderator',
                occupantId: 'occ-alice',
              },
              {
                nick: 'bob',
                jid: `${BOB_JID}/mobile`,
                affiliation: 'member',
                role: 'visitor',
                occupantId: 'occ-bob',
              },
            ],
          },
          [PUBLIC_ROOM_JID]: {
            name: 'Open Lobby',
            occupants: [
              {
                nick: 'alice',
                affiliation: 'none',
                role: 'participant',
              },
            ],
          },
        },
        onIq: (iqXml, id, reply) => {
          if (iqXml.includes('vcard-temp')) {
            if (/\btype=["']set["']/.test(iqXml)) {
              publishedVcardIqs.push(iqXml)
              reply(`<iq type="result" id="${escapeXml(id)}"/>`)
              return true
            }
            if (iqXml.includes(CAROL_JID)) {
              reply(
                `<iq type="result" from="${escapeXml(CAROL_JID)}" id="${escapeXml(id)}">` +
                  `<vCard xmlns="vcard-temp"><FN>Carol Danvers</FN></vCard>` +
                  `</iq>`,
              )
              return true
            }
          }

          if (iqXml.includes('http://jabber.org/protocol/disco#info')) {
            if (new RegExp(`\\bto=["']${ROOM_JID.replace(/\./g, '\\.')}["']`).test(iqXml)) {
              reply(
                `<iq type="result" from="${escapeXml(ROOM_JID)}" id="${escapeXml(id)}">` +
                  `<query xmlns="http://jabber.org/protocol/disco#info">` +
                  `<identity category="conference" type="text" name="Heishui"/>` +
                  `<feature var="http://jabber.org/protocol/muc"/>` +
                  `<feature var="muc_membersonly"/>` +
                  `<feature var="muc_hidden"/>` +
                  `<feature var="muc_nonanonymous"/>` +
                  `<feature var="urn:xmpp:mam:2"/>` +
                  `<feature var="urn:xmpp:occupant-id:0"/>` +
                  `<feature var="urn:xmpp:sid:0"/>` +
                  `</query></iq>`,
              )
              return true
            }
            if (new RegExp(`\\bto=["']${PUBLIC_ROOM_JID.replace(/\./g, '\\.')}["']`).test(iqXml)) {
              reply(
                `<iq type="result" from="${escapeXml(PUBLIC_ROOM_JID)}" id="${escapeXml(id)}">` +
                  `<query xmlns="http://jabber.org/protocol/disco#info">` +
                  `<identity category="conference" type="text" name="Open Lobby"/>` +
                  `<feature var="http://jabber.org/protocol/muc"/>` +
                  `<feature var="muc_public"/>` +
                  `<feature var="muc_open"/>` +
                  `<feature var="muc_semianonymous"/>` +
                  `</query></iq>`,
              )
              return true
            }
          }

          return pep.handleIq(iqXml, id, reply)
        },
      })
      server.install()
      activeCleanup.push(() => server.uninstall())

      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())
      const adapter = new CoreBridgeClientAdapter({ bridge })
      activeCleanup.push(() => adapter.destroy())

      await adapter.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
      })

      // 1. profile.publishOwnProfileDetails({ fullName, org, country, email }) + profile.fetchContactNickname
      await adapter.profile.publishOwnProfileDetails({
        fullName: 'Alice Example',
        org: 'Yakyu Labs',
        country: 'Japan',
        email: 'alice@example.com',
      })
      expect(publishedVcardIqs.length).toBeGreaterThanOrEqual(1)
      const latestVcard = publishedVcardIqs[publishedVcardIqs.length - 1]
      expect(latestVcard).toContain('Alice Example')
      expect(latestVcard).toContain('Yakyu Labs')
      expect(latestVcard).toContain('Japan')
      expect(latestVcard).toContain('alice@example.com')

      const bobNick = await adapter.profile.fetchContactNickname(BOB_JID)
      expect(bobNick).toBe('Bobby Tables')
      const carolNick = await adapter.profile.fetchContactNickname(CAROL_JID)
      expect(carolNick).toBe('Carol Danvers')

      // 2. Join both rooms and inject incoming XEP-0045 voice request -> eventsStore.voiceRequests with zero bogus room message
      await adapter.rooms.joinRoom(ROOM_JID, 'alice')
      await adapter.rooms.joinResult(ROOM_JID)
      await adapter.rooms.joinRoom(PUBLIC_ROOM_JID, 'alice')
      await adapter.rooms.joinResult(PUBLIC_ROOM_JID)

      const roomMsgsBeforeVoice = (adapter.sdkStores.room.getState().messages.get(ROOM_JID) ?? []).length
      server.injectStanza(
        `<message from="${escapeXml(ROOM_JID)}" to="${escapeXml(ALICE_BOUND)}" id="voice-req-99">` +
          `<x xmlns="jabber:x:data" type="form">` +
          `<title>Voice Request</title>` +
          `<field var="FORM_TYPE" type="hidden"><value>http://jabber.org/protocol/muc#request</value></field>` +
          `<field var="muc#role" type="text-single"><value>participant</value></field>` +
          `<field var="muc#jid" type="jid-single"><value>${escapeXml(`${BOB_JID}/mobile`)}</value></field>` +
          `<field var="muc#roomnick" type="text-single"><value>bob</value></field>` +
          `<field var="muc#request_allow" type="boolean"><value>false</value></field>` +
          `</x></message>`,
      )

      await waitFor(
        () => {
          expect(adapter.sdkStores.events.getState().voiceRequests).toContainEqual(
            expect.objectContaining({
              id: 'voice-req-99',
              roomJid: ROOM_JID,
              nick: 'bob',
              jid: `${BOB_JID}/mobile`,
            }),
          )
        },
        { timeout: 5_000 },
      )
      expect((adapter.sdkStores.room.getState().messages.get(ROOM_JID) ?? []).length).toBe(
        roomMsgsBeforeVoice,
      )

      // 3. roomReadMarkers eligibility + PEP consent toggle (setEnabled true/false) + incoming peer <displayed> read marker
      expect(await adapter.roomReadMarkers.ensureEligible(ROOM_JID)).toBe(true)
      expect(adapter.roomReadMarkers.mayQualify(ROOM_JID)).toBe(true)
      expect(adapter.roomReadMarkers.eligible(ROOM_JID)).toBe(true)

      expect(await adapter.roomReadMarkers.ensureEligible(PUBLIC_ROOM_JID)).toBe(false)
      expect(adapter.roomReadMarkers.mayQualify(PUBLIC_ROOM_JID)).toBe(false)
      expect(adapter.roomReadMarkers.eligible(PUBLIC_ROOM_JID)).toBe(false)

      const digest = await globalThis.crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(JSON.stringify([ROOM_JID, 'read-position'])),
      )
      const prefNode =
        'urn:fluux:room-preferences:0:' +
        Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')

      expect(await adapter.roomReadMarkers.setEnabled(true)).toBe(true)
      expect(adapter.roomReadMarkers.isEnabledFor(ROOM_JID)).toBe(true)
      expect(adapter.roomReadMarkers.isEnabledFor(PUBLIC_ROOM_JID)).toBe(false)
      expect(pep.get(ALICE_JID, prefNode)?.payloadXml).toContain('value="on"')

      // Inject a room message and Bob's <displayed> read marker for it.
      server.injectStanza(
        `<message type="groupchat" from="${escapeXml(`${ROOM_JID}/alice`)}" to="${escapeXml(ALICE_BOUND)}" id="msg-room-read-1">` +
          `<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ-alice"/>` +
          `<stanza-id xmlns="urn:xmpp:sid:0" id="stanza-room-read-1" by="${escapeXml(ROOM_JID)}"/>` +
          `<body>Hello eligible room</body>` +
          `</message>`,
      )
      await waitFor(
        () => {
          const msgs = adapter.sdkStores.room.getState().messages.get(ROOM_JID) ?? []
          expect(msgs.some(m => m.stanzaId === 'stanza-room-read-1' || m.id === 'msg-room-read-1')).toBe(
            true,
          )
        },
        { timeout: 5_000 },
      )

      server.injectStanza(
        `<message type="groupchat" from="${escapeXml(`${ROOM_JID}/bob`)}" to="${escapeXml(ALICE_BOUND)}" id="disp-bob-1">` +
          `<displayed xmlns="urn:xmpp:chat-markers:0" id="stanza-room-read-1"/>` +
          `<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ-bob"/>` +
          `</message>`,
      )
      await waitFor(
        () => {
          const readers = adapter.roomReadMarkers.readers(ROOM_JID, {
            id: 'msg-room-read-1',
            stanzaId: 'stanza-room-read-1',
          })
          expect(readers).toContainEqual(
            expect.objectContaining({
              occupantId: 'occ-bob',
              nick: 'bob',
            }),
          )
        },
        { timeout: 5_000 },
      )

      expect(await adapter.roomReadMarkers.setEnabled(false)).toBe(true)
      expect(adapter.roomReadMarkers.isEnabledFor(ROOM_JID)).toBe(false)
      expect(pep.get(ALICE_JID, prefNode)?.payloadXml).toContain('value="off"')

      // 4. disconnect({ invalidateFastToken: true }) deletes local FAST token and dispatches invalidate_fast_token: true
      saveFastToken(ALICE_JID, {
        mechanism: 'HT-SHA-256-NONE',
        token: 'logout-token-123',
      })
      expect(hasFastToken(ALICE_JID)).toBe(true)

      const dispatchSpy = vi.spyOn(bridge, 'dispatch')
      await adapter.disconnect({ invalidateFastToken: true })
      expect(hasFastToken(ALICE_JID)).toBe(false)
      expect(dispatchSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'removeAccount',
          account_jid: ALICE_JID,
          invalidate_fast_token: true,
        }),
      )
    },
    30_000,
  )

  // ---------------------------------------------------------------------------
  // Scenario 7: Real-WASM regression suite for MAM <before/>, parked live-edge
  // reset, Core-backed hydration on empty JS IDB, PWA foreground wake probe on
  // silent half-open WebSocket, and no-op conversationUpdated deduplication
  // ---------------------------------------------------------------------------
  it(
    'Scenario 7: MAM <before/> default, parked live-edge switch-away reset, Core hydration on empty IDB, PWA half-open WebSocket wake recovery, and single-render messageReceived + conversationUpdated',
    async () => {
      const mamIqs: string[] = []
      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
        mucRooms: {
          [ROOM_JID]: {
            name: 'Heishui',
            occupants: [
              {
                nick: 'alice',
                jid: ALICE_BOUND,
                affiliation: 'owner',
                role: 'moderator',
                occupantId: 'occ-alice',
              },
              {
                nick: 'bob',
                jid: `${BOB_JID}/mobile`,
                affiliation: 'member',
                role: 'participant',
                occupantId: 'occ-bob',
              },
            ],
          },
        },
        onIq: (iqXml, id, reply) => {
          if (iqXml.includes('urn:xmpp:mam:2')) {
            mamIqs.push(iqXml)
            reply(
              `<iq type="result" id="${escapeXml(id)}">` +
                `<fin xmlns="urn:xmpp:mam:2" complete="true">` +
                `<set xmlns="http://jabber.org/protocol/rsm"/>` +
                `</fin></iq>`,
            )
            return true
          }
          return false
        },
      })
      server.install()
      activeCleanup.push(() => server.uninstall())

      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())
      const adapter = new CoreBridgeClientAdapter({ bridge })
      activeCleanup.push(() => adapter.destroy())

      await adapter.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
      })

      // 1. queryMAM({ with: bob }) omitting `before` MUST send `<before/>` (newest page, NEVER oldest).
      await adapter.messages.queryMAM({ with: BOB_JID })
      const fetchMamCmd = [...bridge.dispatchedCommands].reverse().find(c => c.type === 'fetchMam')
      expect(fetchMamCmd).toMatchObject({
        type: 'fetchMam',
        with: BOB_JID,
        before: '',
      })
      expect(mamIqs.length).toBeGreaterThanOrEqual(1)
      const latestMamIq = mamIqs[mamIqs.length - 1]
      expect(latestMamIq).toMatch(/<before(?:\s*\/>|><\/before>)/)

      // 2. Parked (windowAtLiveEdge: false) chat & room reset live edge on switch-away,
      //    so returning + receiving a live message renders immediately (never dropped/gated).
      server.injectStanza(
        `<message type="chat" from="${escapeXml(`${BOB_JID}/mobile`)}" to="${escapeXml(ALICE_BOUND)}" id="bob-msg-1">` +
          `<stanza-id xmlns="urn:xmpp:sid:0" id="stanza-bob-1" by="${escapeXml(ALICE_JID)}"/>` +
          `<body>Initial Bob message</body>` +
          `</message>`,
      )
      await waitFor(
        () => {
          expect(
            (adapter.sdkStores.chat.getState().messages.get(BOB_JID) ?? []).some(
              m => m.body === 'Initial Bob message',
            ),
          ).toBe(true)
        },
        { timeout: 5_000 },
      )

      adapter.sdkStores.chat.getState().setActiveConversation(BOB_JID)
      // Simulate scroll-back parking the conversation off live edge
      adapter.sdkStores.chat.setState(state => ({
        windowAtLiveEdge: new Map(state.windowAtLiveEdge).set(BOB_JID, false),
      }))
      expect(adapter.sdkStores.chat.getState().windowAtLiveEdge.get(BOB_JID)).toBe(false)

      // Switching away must reset windowAtLiveEdge for the deactivated conversation
      adapter.sdkStores.chat.getState().setActiveConversation(null)
      expect(adapter.sdkStores.chat.getState().windowAtLiveEdge.get(BOB_JID)).not.toBe(false)

      // Return to Bob and receive a new live message: must land in resident messages immediately!
      adapter.sdkStores.chat.getState().setActiveConversation(BOB_JID)
      server.injectStanza(
        `<message type="chat" from="${escapeXml(`${BOB_JID}/mobile`)}" to="${escapeXml(ALICE_BOUND)}" id="bob-msg-2">` +
          `<stanza-id xmlns="urn:xmpp:sid:0" id="stanza-bob-2" by="${escapeXml(ALICE_JID)}"/>` +
          `<body>Live after unpark</body>` +
          `</message>`,
      )
      await waitFor(
        () => {
          const msgs = adapter.sdkStores.chat.getState().messages.get(BOB_JID) ?? []
          expect(msgs.some(m => m.body === 'Live after unpark')).toBe(true)
        },
        { timeout: 5_000 },
      )

      // Same live-edge reset verification for MUC rooms
      await adapter.rooms.joinRoom(ROOM_JID, 'alice')
      await adapter.rooms.joinResult(ROOM_JID)
      adapter.sdkStores.room.getState().setActiveRoom(ROOM_JID)
      adapter.sdkStores.room.setState(state => ({
        windowAtLiveEdge: new Map(state.windowAtLiveEdge).set(ROOM_JID, false),
      }))
      expect(adapter.sdkStores.room.getState().windowAtLiveEdge.get(ROOM_JID)).toBe(false)

      adapter.sdkStores.room.getState().setActiveRoom(null)
      expect(adapter.sdkStores.room.getState().windowAtLiveEdge.get(ROOM_JID)).not.toBe(false)

      adapter.sdkStores.room.getState().setActiveRoom(ROOM_JID)
      server.injectStanza(
        `<message type="groupchat" from="${escapeXml(`${ROOM_JID}/bob`)}" to="${escapeXml(ALICE_BOUND)}" id="room-unpark-1">` +
          `<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ-bob"/>` +
          `<stanza-id xmlns="urn:xmpp:sid:0" id="stanza-room-unpark-1" by="${escapeXml(ROOM_JID)}"/>` +
          `<body>Room live after unpark</body>` +
          `</message>`,
      )
      await waitFor(
        () => {
          const roomMsgs = adapter.sdkStores.room.getState().messages.get(ROOM_JID) ?? []
          expect(roomMsgs.some(m => m.body === 'Room live after unpark')).toBe(true)
        },
        { timeout: 5_000 },
      )

      // 3. Switching away and back hydrates messages directly from Rust Core even if JS IndexedDB is empty!
      adapter.sdkStores.chat.getState().setActiveConversation(null)
      expect(adapter.sdkStores.chat.getState().messages.get(BOB_JID) ?? []).toHaveLength(0)
      await clearAllMessages(ALICE_JID)

      adapter.sdkStores.chat.getState().setActiveConversation(BOB_JID)
      await waitFor(
        () => {
          const hydrated = adapter.sdkStores.chat.getState().messages.get(BOB_JID) ?? []
          expect(hydrated.some(m => m.body === 'Initial Bob message')).toBe(true)
          expect(hydrated.some(m => m.body === 'Live after unpark')).toBe(true)
        },
        { timeout: 5_000 },
      )

      // 4. PWA foreground wake while `connected === true` dispatches `verifyConnection` (`force_ping: true`),
      //    detects a silent half-open WebSocket cleanly, and recovers!
      expect(adapter.isConnected()).toBe(true)
      const connCountBefore = server.connectionCount
      server.blackholeActiveSocket()

      await adapter.notifySystemState('visible')
      expect(bridge.dispatchedCommands).toContainEqual({
        type: 'verifyConnection',
        account_jid: ALICE_JID,
        force_ping: true,
      })

      await waitFor(
        () => {
          expect(server.connectionCount).toBeGreaterThan(connCountBefore)
          expect(adapter.isConnected()).toBe(true)
        },
        { timeout: 15_000 },
      )

      // Confirm live traffic flows normally over the recovered connection
      server.injectStanza(
        `<message type="chat" from="${escapeXml(`${BOB_JID}/mobile`)}" to="${escapeXml(ALICE_BOUND)}" id="bob-after-wake">` +
          `<stanza-id xmlns="urn:xmpp:sid:0" id="stanza-bob-after-wake" by="${escapeXml(ALICE_JID)}"/>` +
          `<body>Arrived after half-open recovery</body>` +
          `</message>`,
      )
      await waitFor(
        () => {
          const msgs = adapter.sdkStores.chat.getState().messages.get(BOB_JID) ?? []
          expect(msgs.some(m => m.body === 'Arrived after half-open recovery')).toBe(true)
        },
        { timeout: 5_000 },
      )

      // 5. Consecutive `messageReceived` + identical `conversationUpdated` triggers ONLY 1 chatStore mutation!
      const CAROL_JID = `carol@${DOMAIN}`
      adapter.sdkStores.chat.getState().addConversation({
        id: CAROL_JID,
        name: 'Carol',
        type: 'chat',
        unreadCount: 0,
      })
      let chatMutations = 0
      const unsubChat = adapter.sdkStores.chat.subscribe(() => {
        chatMutations += 1
      })
      try {
        const tsMs = Date.now()
        applyEventToSdkStores(
          {
            type: 'messageReceived',
            account_jid: ALICE_JID,
            message: {
              id: 'carol-single-render-1',
              account_jid: ALICE_JID,
              conversation_jid: CAROL_JID,
              stanza_id: 'stanza-carol-1',
              origin_id: null,
              sender_jid: CAROL_JID,
              sender_nick: null,
              occupant_id: null,
              outgoing: false,
              body: 'No double render please',
              timestamp_ms: tsMs,
              edited_at_ms: null,
              retracted: false,
              reply_to_id: null,
              reply_to_sender: null,
              attachments: [],
              reactions: [],
              security: null,
              delivery_state: 'sent',
              raw_xml: null,
            },
          },
          adapter.sdkStores,
          ALICE_JID,
        )
        applyEventToSdkStores(
          {
            type: 'conversationUpdated',
            account_jid: ALICE_JID,
            conversation: {
              account_jid: ALICE_JID,
              jid: CAROL_JID,
              kind: 'chat',
              name: 'Carol',
              avatar_hash: null,
              last_message_id: 'carol-single-render-1',
              last_message_preview: 'No double render please',
              last_message_at: tsMs,
              unread_count: 1,
              mention_count: 0,
              pinned: false,
              muted: false,
              archived: false,
              room_require_openpgp: false,
              draft_text: null,
              isPqcPinned: false,
              peerHasPqc: false,
              occupantCount: 0,
            },
          },
          adapter.sdkStores,
          ALICE_JID,
        )
        expect(chatMutations).toBe(1)
      } finally {
        unsubChat()
      }
    },
    30_000,
  )
})
