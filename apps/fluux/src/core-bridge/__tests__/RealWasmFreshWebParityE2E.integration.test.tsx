// @scope.file fluux.core_bridge.tests.real_wasm_fresh_web_parity_e2e
// @hash sha256:pending
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.tests.real_wasm_harness sha256:pending
// @ref default fluux.core_bridge.adapter.client sha256:85ebab1e0c85343d
// @ref default fluux.core_bridge.adapter.e2ee sha256:651c372e9ee9b3d4
// @ref default app.app sha256:46b5a4e8ce9a4328
// @ref default app.accounts.foreground sha256:6e12caa50c7cca67
// @ref default app.components.contact_profile.tabs.security_tab sha256:584fcd021987444e
// End-to-end real compiled `yakyu-core-wasm` + real React (`<App />`, `<AccountRuntimeRoot />`, `<RoomView />`, `<SecurityTab />`) fresh-Web parity regression suite against strict Prosody-grade `MockXmppWebSocketServer`.

import 'fake-indexeddb/auto'
import { IDBFactory } from 'fake-indexeddb'
import { StrictMode } from 'react'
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
  addPluginListener: vi.fn(() => Promise.resolve({ unregister: vi.fn() })),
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

vi.mock('@/utils/deepLinkRouter', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/utils/deepLinkRouter')>()),
  ensureDeepLinkRouter: async () => {},
}))

import { XMPPAccountProvider } from '@fluux/sdk'
import { webPassphraseSession } from '@fluux/openpgp-plugin'
import App from '@/App'
import { AccountRuntimeContext } from '@/accounts/AccountRuntimeContext'
import { AccountRuntimeRegistry } from '@/accounts/AccountRuntimeRegistry'
import { AccountRuntimeRoot } from '@/accounts/AccountRuntimeRoot'
import { setSecurityAccount } from '@/accounts/securityAccount'
import { RoomView } from '@/components/RoomView'
import { RegionErrorBoundary } from '@/components/RegionErrorBoundary'
import { SecurityTab } from '@/components/contact-profile/tabs/SecurityTab'
import { setOpenPGPTrustView } from '@/e2ee/openpgpTrustView'
import { useConversationEncryptionState } from '@/hooks/useConversationEncryptionState'
import { setPlatformForTesting } from '@/platform'
import { useEncryptionSettingsStore } from '@/stores/encryptionSettingsStore'
import { CoreBridgeClientAdapter } from '../adapter/CoreBridgeClientAdapter'
import {
  DirectWasmCoreBridge,
  MockXmppWebSocketServer,
} from './helpers/RealWasmHarness'

const DOMAIN = 'example.com'
const ALICE_JID = `alice@${DOMAIN}`
const ALICE_BOUND = `${ALICE_JID}/web`
const BOB_JID = `bob@${DOMAIN}`
const BOB_BOUND = `${BOB_JID}/desk`
const CHEEMS_JID = `cheemsadoge@${DOMAIN}`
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

function cleanupRegistryTabClaims(registry: AccountRuntimeRegistry, jid: string): void {
  const tc = (registry as unknown as {
    tabClaims?: { release?: (j: string) => void; channel?: { close?: () => void } }
  }).tabClaims
  tc?.release?.(jid)
  tc?.channel?.close?.()
}

function SecurityTabHarness({ peerJid }: { peerJid: string }) {
  const state = useConversationEncryptionState(peerJid, 'chat')
  return (
    <SecurityTab
      state={state}
      onDecide={() => {}}
      onDisableEncryption={() => {}}
      onEnableEncryption={() => {}}
    />
  )
}

describe('Real compiled yakyu-core-wasm Fresh-Web Parity E2E Regression Suite', () => {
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
    localStorage.clear()
    sessionStorage.clear()
    webPassphraseSession(ALICE_JID).clear()
    webPassphraseSession(BOB_JID).clear()
    ;(globalThis as { indexedDB: IDBFactory }).indexedDB = new IDBFactory()
    setSecurityAccount(undefined)
    setOpenPGPTrustView(null)
    window.history.replaceState(null, '', '#/messages')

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
    vi.restoreAllMocks()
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
  // Scenario 1: Fresh Web empty-cache login -> open cheemsadoge -> auto-MAM
  // ---------------------------------------------------------------------------
  it(
    'Scenario 1: fresh Web empty-cache login -> open cheemsadoge outside initial 50-msg catchup auto-fetches per-conversation MAM and renders the archived message',
    async () => {
      // Seed 50 recent messages with Bob in the account-wide MAM archive so the initial
      // account-wide 50-message catch-up fills entirely with Bob and contains ZERO messages for Cheemsadoge.
      const bobRecent50 = Array.from({ length: 50 }, (_, idx) => {
        const ts = new Date(Date.UTC(2026, 2, 1, 10, 0, idx)).toISOString()
        return (
          `<message type="chat" from="${BOB_JID}/phone" to="${ALICE_JID}" id="bob-catchup-${idx + 1}">` +
          `<stanza-id xmlns="urn:xmpp:sid:0" id="sid-bob-catchup-${idx + 1}" by="${ALICE_JID}"/>` +
          `<delay xmlns="urn:xmpp:delay" stamp="${ts}"/>` +
          `<body>Bob recent message #${idx + 1}</body>` +
          `</message>`
        )
      })

      const cheemsArchivedMessage =
        `<message type="chat" from="${CHEEMS_JID}/phone" to="${ALICE_JID}" id="cheems-archive-1">` +
        `<stanza-id xmlns="urn:xmpp:sid:0" id="sid-cheems-1" by="${ALICE_JID}"/>` +
        `<delay xmlns="urn:xmpp:delay" stamp="2026-01-10T08:00:00Z"/>` +
        `<body>Much wow, archived message from Cheemsadoge!</body>` +
        `</message>`

      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        strictMode: true,
        roster: [
          { jid: BOB_JID, name: 'Bob', subscription: 'both' },
          { jid: CHEEMS_JID, name: 'Cheemsadoge', subscription: 'both' },
        ],
        accountMamArchive: bobRecent50,
        mamArchivesByWith: new Map([[CHEEMS_JID, [cheemsArchivedMessage]]]),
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
          discoverWebSocket: async () => WS_URL,
        })
        return createdAdapter.asXmppClient()
      })
      activeCleanup.push(() => cleanupRegistryTabClaims(registry, ALICE_JID))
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

      // Wait for disco#info so server MAM support is confirmed on fresh Web login.
      await waitFor(
        () => {
          expect(adapter.sdkStores.connection.getState().status).toBe('online')
          expect(adapter.sdkStores.connection.getState().serverInfo?.features).toContain(
            'urn:xmpp:mam:2',
          )
        },
        { timeout: 10_000 },
      )

      // Confirm Cheemsadoge has ZERO locally cached messages before opening the chat.
      expect(adapter.sdkStores.chat.getState().messages.get(CHEEMS_JID) ?? []).toHaveLength(0)

      const snap = registry.getSnapshot()
      const { unmount } = render(
        <AccountRuntimeContext.Provider
          value={{
            registry,
            runtime: snap.active,
            accounts: snap.accounts,
            canReturn: snap.canReturn,
          }}
        >
          <XMPPAccountProvider client={snap.active.client}>
            <MemoryRouter initialEntries={[`/messages/${encodeURIComponent(CHEEMS_JID)}`]}>
              <App />
            </MemoryRouter>
          </XMPPAccountProvider>
        </AccountRuntimeContext.Provider>,
      )
      activeCleanup.push(unmount)

      // Ensure Cheemsadoge is active in chatStore (as opening from Contacts / ChatList does).
      act(() => {
        if (!adapter.sdkStores.chat.getState().hasConversation(CHEEMS_JID)) {
          adapter.sdkStores.chat.getState().addConversation({
            id: CHEEMS_JID,
            name: 'Cheemsadoge',
            type: 'chat',
            unreadCount: 0,
          })
        }
        adapter.sdkStores.chat.getState().setActiveConversation(CHEEMS_JID)
      })

      // Expect automatic per-conversation MAM query with `with="cheemsadoge@example.com"`
      // AND the archived message rendered in the DOM (NOT stuck on `chat.noMessages`)!
      await waitFor(
        () => {
          const perConvMamSent = server.sentStanzas.some(
            xml =>
              xml.includes('urn:xmpp:mam:2') &&
              xml.includes('<value>cheemsadoge@example.com</value>'),
          )
          expect(perConvMamSent).toBe(true)
          const bubbles = Array.from(document.querySelectorAll('[data-msg-text="true"]'))
          expect(
            bubbles.some(el => el.textContent?.includes('Much wow, archived message from Cheemsadoge!')),
          ).toBe(true)
        },
        { timeout: 10_000 },
      )

      expect(screen.queryByText('chat.noMessages')).toBeNull()
      expect(server.protocolViolations).toEqual([])
    },
    30_000,
  )

  // ---------------------------------------------------------------------------
  // Scenario 2: Fresh Web login -> >7-day-old MUC join history <delay/> OX msg
  // arrives while key locked -> enter recovery code -> decrypts cleanly
  // ---------------------------------------------------------------------------
  it(
    'Scenario 2: >7-day-old MUC join history <delay/> OX message arriving while key locked decrypts cleanly after recovery unlock with zero signcrypt <time/> error',
    async () => {
      const RECOVERY_CODE = 'ten-day-old-muc-ox-recovery-2026'
      const realNowMs = Date.now()
      const tenDaysAgoMs = realNowMs - 10 * 24 * 60 * 60 * 1000
      const tenDaysAgoIso = new Date(tenDaysAgoMs).toISOString()

      // --- Phase A (10 days ago): Generate real keys for Alice & Bob, back up Alice's key to PEP,
      //     and have Bob send a genuine OpenPGP signcrypt MUC message stamped 10 days ago. ---
      const dateNowSpy = vi.spyOn(Date, 'now').mockReturnValue(tenDaysAgoMs)

      let aliceKeyFp = ''
      let alicePublicBase64 = ''
      let aliceSecretBackupPayload = ''
      let aliceSecretBackupId = 'current'
      let bobKeyFp = ''
      let bobPublicBase64 = ''
      let capturedOxElementXml = ''

      try {
        // A1. Create Alice's real OpenPGP key & XEP-0373 §5 PEP backup 10 days ago.
        const aliceSetupServer = new MockXmppWebSocketServer({
          domain: DOMAIN,
          boundJid: ALICE_BOUND,
          enablePepStore: true,
        })
        aliceSetupServer.install()
        activeCleanup.push(() => aliceSetupServer.uninstall())

        const aliceSetupBridge = new DirectWasmCoreBridge()
        activeCleanup.push(() => aliceSetupBridge.dispose())
        const aliceSetupAdapter = new CoreBridgeClientAdapter({
          bridge: aliceSetupBridge,
          accountJid: ALICE_JID,
          discoverWebSocket: async () => WS_URL,
        })
        activeCleanup.push(() => aliceSetupAdapter.destroy())

        await aliceSetupAdapter.connect({
          jid: ALICE_JID,
          password: 'alice-secret',
          server: WS_URL,
          resource: 'web',
        })
        const aliceKey = await aliceSetupAdapter.e2ee.openpgpPlugin.generateOrUpgradeKey(
          'v4-cv25519',
          true,
          RECOVERY_CODE,
        )
        aliceKeyFp = aliceKey.fingerprint
        alicePublicBase64 = Buffer.from(aliceKey.publicArmored, 'utf8').toString('base64')

        const backupRes = await aliceSetupAdapter.e2ee.openpgpPlugin.createBackup(RECOVERY_CODE, {
          useAead: true,
          destination: 'pep',
        })
        expect(backupRes.published).toBe(true)

        const storedBackup = aliceSetupServer.getPepItem('urn:xmpp:openpgp:0:secret-key', ALICE_JID)
        expect(storedBackup).toBeDefined()
        aliceSecretBackupId = storedBackup!.id
        aliceSecretBackupPayload = storedBackup!.payloadXml

        aliceSetupAdapter.destroy()
        aliceSetupBridge.dispose()
        aliceSetupServer.uninstall()

        // A2. Create Bob's real OpenPGP key & encrypt a real MUC OX stanza to ROOM_JID 10 days ago.
        const bobSetupServer = new MockXmppWebSocketServer({
          domain: DOMAIN,
          boundJid: BOB_BOUND,
          enablePepStore: true,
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
                  jid: BOB_BOUND,
                  affiliation: 'member',
                  role: 'participant',
                  occupantId: 'occ-bob',
                },
              ],
            },
          },
          onIq: (iqXml, id, reply) => {
            if (
              iqXml.includes('http://jabber.org/protocol/disco#info') &&
              new RegExp(`\\bto=["']${ROOM_JID.replace(/\./g, '\\.')}["']`).test(iqXml)
            ) {
              reply(
                `<iq type="result" from="${escapeXml(ROOM_JID)}" id="${escapeXml(id)}">` +
                  `<query xmlns="http://jabber.org/protocol/disco#info">` +
                  `<identity category="conference" type="text" name="Heishui"/>` +
                  `<feature var="http://jabber.org/protocol/muc"/>` +
                  `<feature var="muc_membersonly"/>` +
                  `<feature var="muc_nonanonymous"/>` +
                  `<feature var="urn:xmpp:mam:2"/>` +
                  `<feature var="urn:xmpp:occupant-id:0"/>` +
                  `</query></iq>`,
              )
              return true
            }
            if (iqXml.includes('http://jabber.org/protocol/muc#admin')) {
              if (iqXml.includes('affiliation="owner"') || iqXml.includes("affiliation='owner'")) {
                reply(
                  `<iq type="result" from="${escapeXml(ROOM_JID)}" id="${escapeXml(id)}">` +
                    `<query xmlns="http://jabber.org/protocol/muc#admin">` +
                    `<item affiliation="owner" jid="${escapeXml(ALICE_JID)}"/>` +
                    `</query></iq>`,
                )
                return true
              }
              if (iqXml.includes('affiliation="member"') || iqXml.includes("affiliation='member'")) {
                reply(
                  `<iq type="result" from="${escapeXml(ROOM_JID)}" id="${escapeXml(id)}">` +
                    `<query xmlns="http://jabber.org/protocol/muc#admin">` +
                    `<item affiliation="member" jid="${escapeXml(BOB_JID)}"/>` +
                    `</query></iq>`,
                )
                return true
              }
              reply(
                `<iq type="result" from="${escapeXml(ROOM_JID)}" id="${escapeXml(id)}">` +
                  `<query xmlns="http://jabber.org/protocol/muc#admin"/></iq>`,
              )
              return true
            }
            return false
          },
        })
        bobSetupServer.setPepItem(
          'urn:xmpp:openpgp:0:public-keys',
          'current',
          `<public-keys-list xmlns="urn:xmpp:openpgp:0">` +
            `<pubkey-metadata v4-fingerprint="${aliceKeyFp}" date="${tenDaysAgoIso}"/>` +
            `</public-keys-list>`,
          ALICE_JID,
        )
        bobSetupServer.setPepItem(
          `urn:xmpp:openpgp:0:public-keys:${aliceKeyFp}`,
          tenDaysAgoIso,
          `<pubkey xmlns="urn:xmpp:openpgp:0"><data>${alicePublicBase64}</data></pubkey>`,
          ALICE_JID,
        )
        bobSetupServer.install()
        activeCleanup.push(() => bobSetupServer.uninstall())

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
        await bobBridge.dispatch({ type: 'connect', account_jid: BOB_JID })
        const bobKey = await bobBridge.dispatch<{ fingerprint: string; publicArmored: string }>({
          type: 'generateOrUpgradeKey',
          account_jid: BOB_JID,
          profile: 'v4-cv25519',
          publish: true,
        })
        bobKeyFp = bobKey.fingerprint
        bobPublicBase64 = Buffer.from(bobKey.publicArmored, 'utf8').toString('base64')

        await bobBridge.dispatch({
          type: 'joinMuc',
          account_jid: BOB_JID,
          room_jid: ROOM_JID,
          nick: 'bob',
        })
        await bobBridge.dispatch({
          type: 'discoverPeerKeys',
          account_jid: BOB_JID,
          peer_jid: ALICE_JID,
        })
        await bobBridge.dispatch({
          type: 'sendMessage',
          account_jid: BOB_JID,
          to: ROOM_JID,
          body: 'Ten-day-old encrypted MUC history!',
          is_groupchat: true,
          encrypt: true,
        })

        const oxMsgStanza = [...bobSetupServer.sentStanzas]
          .reverse()
          .find(xml => xml.includes('<message') && xml.includes('urn:xmpp:openpgp:0'))
        expect(oxMsgStanza).toBeDefined()
        const oxMatch = oxMsgStanza!.match(/<openpgp\b[^>]*>[\s\S]*?<\/openpgp>/)
        expect(oxMatch).not.toBeNull()
        capturedOxElementXml = oxMatch![0]

        bobBridge.dispose()
        bobSetupServer.uninstall()
      } finally {
        dateNowSpy.mockRestore()
      }

      // Wipe all client storage so Phase B is a 100% fresh Web login at present day!
      localStorage.clear()
      sessionStorage.clear()
      webPassphraseSession(ALICE_JID).clear()
      ;(globalThis as { indexedDB: IDBFactory }).indexedDB = new IDBFactory()

      // --- Phase B (Present day): Fresh Web login -> MUC join history delivers the 10-day-old
      //     `<delay/>` OX message while Alice's key is locked -> Alice enters recovery code ->
      //     decrypts cleanly with ZERO `signcrypt <time/> is ... off` error! ---
      const tenDayOldMucHistoryStanza =
        `<message type="groupchat" from="${escapeXml(`${ROOM_JID}/bob`)}" to="${escapeXml(ALICE_BOUND)}" id="muc-hist-ox-1">` +
        `<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ-bob"/>` +
        `<stanza-id xmlns="urn:xmpp:sid:0" id="sid-muc-hist-ox-1" by="${escapeXml(ROOM_JID)}"/>` +
        `<delay xmlns="urn:xmpp:delay" from="${escapeXml(ROOM_JID)}" stamp="${escapeXml(tenDaysAgoIso)}"/>` +
        `${capturedOxElementXml}` +
        `</message>`

      const freshServer = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        strictMode: true,
        enablePepStore: true,
        bookmarks: [{ jid: ROOM_JID, name: 'Heishui', nick: 'alice', autojoin: false }],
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
                jid: BOB_BOUND,
                affiliation: 'member',
                role: 'participant',
                occupantId: 'occ-bob',
              },
            ],
            joinHistory: [tenDayOldMucHistoryStanza],
          },
        },
      })
      // Seed Alice's PEP secret-key backup + public keys and Bob's public keys on the fresh server.
      freshServer.setPepItem(
        'urn:xmpp:openpgp:0:secret-key',
        aliceSecretBackupId,
        aliceSecretBackupPayload,
        ALICE_JID,
      )
      freshServer.setPepItem(
        'urn:xmpp:openpgp:0:public-keys',
        'current',
        `<public-keys-list xmlns="urn:xmpp:openpgp:0">` +
          `<pubkey-metadata v4-fingerprint="${aliceKeyFp}" date="${tenDaysAgoIso}"/>` +
          `</public-keys-list>`,
        ALICE_JID,
      )
      freshServer.setPepItem(
        `urn:xmpp:openpgp:0:public-keys:${aliceKeyFp}`,
        tenDaysAgoIso,
        `<pubkey xmlns="urn:xmpp:openpgp:0"><data>${alicePublicBase64}</data></pubkey>`,
        ALICE_JID,
      )
      freshServer.setPepItem(
        'urn:xmpp:openpgp:0:public-keys',
        'current',
        `<public-keys-list xmlns="urn:xmpp:openpgp:0">` +
          `<pubkey-metadata v4-fingerprint="${bobKeyFp}" date="${tenDaysAgoIso}"/>` +
          `</public-keys-list>`,
        BOB_JID,
      )
      freshServer.setPepItem(
        `urn:xmpp:openpgp:0:public-keys:${bobKeyFp}`,
        tenDaysAgoIso,
        `<pubkey xmlns="urn:xmpp:openpgp:0"><data>${bobPublicBase64}</data></pubkey>`,
        BOB_JID,
      )
      freshServer.install()
      activeCleanup.push(() => freshServer.uninstall())

      const freshBridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => freshBridge.dispose())
      const freshAdapter = new CoreBridgeClientAdapter({
        bridge: freshBridge,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => freshAdapter.destroy())

      useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, ALICE_JID)
      await freshAdapter.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
        resource: 'web',
      })

      // Join ROOM_JID while Alice has NOT unlocked / restored her OpenPGP key yet!
      await freshAdapter.rooms.joinRoom(ROOM_JID, 'alice')
      freshAdapter.sdkStores.room.getState().setActiveRoom(ROOM_JID)

      // Wait until the locked 10-day-old MUC join history message lands in roomStore.
      await waitFor(
        () => {
          const msgs = freshAdapter.sdkStores.room.getState().messages.get(ROOM_JID) ?? []
          expect(msgs.some(m => m.id === 'muc-hist-ox-1' || m.stanzaId === 'sid-muc-hist-ox-1')).toBe(
            true,
          )
        },
        { timeout: 10_000 },
      )

      // Mount real <RoomView /> before unlocking to verify live UI update upon recovery unlock.
      const { unmount } = render(
        <MemoryRouter>
          <XMPPAccountProvider client={freshAdapter.asXmppClient()}>
            <RegionErrorBoundary region="room" resetKey={ROOM_JID}>
              <RoomView showOccupants={false} />
            </RegionErrorBoundary>
          </XMPPAccountProvider>
        </MemoryRouter>,
      )
      activeCleanup.push(unmount)

      // Enter recovery code to unlock/restore Alice's OpenPGP secret key from PEP.
      await act(async () => {
        await freshAdapter.e2ee.openpgpPlugin.unlock(RECOVERY_CODE)
      })

      // Assert clean decryption with ZERO `signcrypt <time/> is ... off` error!
      await waitFor(
        () => {
          const msgs = freshAdapter.sdkStores.room.getState().messages.get(ROOM_JID) ?? []
          const target = msgs.find(
            m => m.id === 'muc-hist-ox-1' || m.stanzaId === 'sid-muc-hist-ox-1',
          )
          expect(target).toBeDefined()
          expect(target?.body).toBe('Ten-day-old encrypted MUC history!')
          const notesJoined = (target?.securityContext?.notes ?? []).join(' ')
          expect(notesJoined).not.toMatch(/signcrypt.*<time\/>.*off/i)
          expect(screen.getByText('Ten-day-old encrypted MUC history!')).toBeInTheDocument()
        },
        { timeout: 15_000 },
      )

      expect(freshServer.protocolViolations).toEqual([])
    },
    45_000,
  )

  // ---------------------------------------------------------------------------
  // Scenario 3: Strict XEP-0060 §6.5.8.2 server holds urn:xmpp:fluux:verifications:1
  // -> unlock/restore recovery code -> zero XEP-0060 violations & verified in <SecurityTab />
  // ---------------------------------------------------------------------------
  it(
    'Scenario 3: strict XEP-0060 §6.5.8.2 server serves urn:xmpp:fluux:verifications:1 on recovery restore with zero protocol violations and renders verified in <SecurityTab />',
    async () => {
      const RECOVERY_CODE = 'strict-xep0060-verification-sync-2026'

      // 1. Generate Bob's real OpenPGP key in an isolated real WASM instance.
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

      // 2. Strict Prosody-grade server with built-in PEP store (enforcing XEP-0060 §6.5.8.2!).
      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        strictMode: true,
        enablePepStore: true,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
      })
      server.setPepItem(
        'urn:xmpp:openpgp:0:public-keys',
        'current',
        `<public-keys-list xmlns="urn:xmpp:openpgp:0">` +
          `<pubkey-metadata v4-fingerprint="${bobKey.fingerprint}" date="2026-01-01T00:00:00Z"/>` +
          `</public-keys-list>`,
        BOB_JID,
      )
      server.setPepItem(
        `urn:xmpp:openpgp:0:public-keys:${bobKey.fingerprint}`,
        '2026-01-01T00:00:00Z',
        `<pubkey xmlns="urn:xmpp:openpgp:0"><data>${bobPublicBase64}</data></pubkey>`,
        BOB_JID,
      )
      server.install()
      activeCleanup.push(() => server.uninstall())

      // 3. Device 1: Alice generates her key, backs it up to PEP, and verifies Bob -> publishes `urn:xmpp:fluux:verifications:1`.
      const bridge1 = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge1.dispose())
      const adapter1 = new CoreBridgeClientAdapter({
        bridge: bridge1,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => adapter1.destroy())

      await adapter1.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
        resource: 'web',
      })

      await adapter1.e2ee.openpgpPlugin.generateOrUpgradeKey('v4-cv25519', true, RECOVERY_CODE)
      const backup = await adapter1.e2ee.openpgpPlugin.createBackup(RECOVERY_CODE, {
        useAead: true,
        destination: 'pep',
      })
      expect(backup.published).toBe(true)

      await adapter1.e2ee.openpgpPlugin.discoverPeerKeys(BOB_JID)
      await adapter1.e2ee.openpgpPlugin.setKeyTrust(BOB_JID, bobKey.fingerprint, 'verified')

      // Confirm PEP verifications & secret key backup are stored on the strict server.
      expect(server.getPepItem('urn:xmpp:openpgp:0:secret-key', ALICE_JID)).toBeDefined()
      expect(server.getPepItem('urn:xmpp:fluux:verifications:1', ALICE_JID)).toBeDefined()

      // Wipe Device 1 completely.
      adapter1.destroy()
      bridge1.dispose()
      localStorage.clear()
      sessionStorage.clear()
      webPassphraseSession(ALICE_JID).clear()
      ;(globalThis as { indexedDB: IDBFactory }).indexedDB = new IDBFactory()
      server.clearProtocolViolations()

      // 4. Device 2 (fresh Web login): connect Alice and restore recovery code against strict XEP-0060 §6.5.8.2 server!
      const bridge2 = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge2.dispose())
      const adapter2 = new CoreBridgeClientAdapter({
        bridge: bridge2,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => adapter2.destroy())

      setSecurityAccount(ALICE_JID)
      useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, ALICE_JID)
      setOpenPGPTrustView(adapter2.e2ee.openpgpPlugin, adapter2.e2ee)

      await adapter2.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
        resource: 'web',
      })

      const restored = await adapter2.e2ee.openpgpPlugin.restoreSecretKey(RECOVERY_CODE)
      expect('needsPicker' in restored).toBe(false)

      // Strict XEP-0060 §6.5.8.2 check: ZERO protocol violations on the wire!
      expect(server.protocolViolations).toEqual([])

      // Verify Bob's trust state was pulled cleanly from `urn:xmpp:fluux:verifications:1`.
      const bobKeys = await adapter2.e2ee.openpgpPlugin.discoverPeerKeys(BOB_JID)
      const bobSummary = bobKeys.find(
        k => k.fingerprint.toUpperCase() === bobKey.fingerprint.toUpperCase(),
      )
      expect(bobSummary?.standing.trust).toBe('verified')

      const sec = await adapter2.e2ee.getConversationSecurity({ kind: 'direct', peer: BOB_JID })
      expect(sec).toMatchObject({ kind: 'encrypted', trust: 'verified' })

      // Render real <SecurityTab /> and assert Bob is displayed as verified!
      const { unmount } = render(
        <XMPPAccountProvider client={adapter2.asXmppClient()}>
          <SecurityTabHarness peerJid={BOB_JID} />
        </XMPPAccountProvider>,
      )
      activeCleanup.push(unmount)

      expect(await screen.findByText('contacts.encryption.verified')).toBeVisible()
      expect(server.protocolViolations).toEqual([])
    },
    30_000,
  )

  // ---------------------------------------------------------------------------
  // Scenario 4: React <StrictMode> double-mount safety on AccountRuntimeRoot + CoreBridgeClientAdapter
  // ---------------------------------------------------------------------------
  it(
    'Scenario 4: React <StrictMode> double-mount on AccountRuntimeRoot + CoreBridgeClientAdapter does not duplicate bridge subscriptions or break presenceActor sync',
    async () => {
      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        strictMode: true,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
      })
      server.install()
      activeCleanup.push(() => server.uninstall())

      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())

      let activeBridgeSubscribers = 0
      const origSubscribe = bridge.subscribe.bind(bridge)
      vi.spyOn(bridge, 'subscribe').mockImplementation(listener => {
        activeBridgeSubscribers += 1
        const unsub = origSubscribe(listener)
        return () => {
          activeBridgeSubscribers -= 1
          unsub()
        }
      })

      let createdAdapter: CoreBridgeClientAdapter | null = null
      const registry = new AccountRuntimeRegistry((_account, shouldAutoReconnect) => {
        createdAdapter = new CoreBridgeClientAdapter({
          bridge,
          accountJid: ALICE_JID,
          shouldAutoReconnect,
          discoverWebSocket: async () => WS_URL,
        })
        return createdAdapter.asXmppClient()
      })
      activeCleanup.push(() => cleanupRegistryTabClaims(registry, ALICE_JID))
      activeCleanup.push(() => createdAdapter?.destroy())

      const initialRuntime = registry.getSnapshot().active
      initialRuntime.startupPending = false

      const { unmount } = render(
        <StrictMode>
          <AccountRuntimeRoot registry={registry}>
            <App />
          </AccountRuntimeRoot>
        </StrictMode>,
      )
      activeCleanup.push(unmount)

      await act(async () => {
        await registry.signIn(initialRuntime, {
          jid: ALICE_JID,
          password: 'alice-secret',
          server: WS_URL,
          rememberSession: false,
        })
      })

      expect(createdAdapter).not.toBeNull()
      const adapter = createdAdapter!

      await waitFor(() => {
        expect(adapter.sdkStores.connection.getState().status).toBe('online')
      })

      // StrictMode double-mount MUST NOT leak duplicate bridge subscriptions.
      expect(activeBridgeSubscribers).toBe(1)

      // Inject ONE live 1:1 message from Bob and verify it is projected exactly ONCE.
      const chatMessageEvents: string[] = []
      const unsubChatMsg = adapter.subscribe('chat:message', ev => {
        chatMessageEvents.push(ev.message.id)
      })
      activeCleanup.push(unsubChatMsg)

      act(() => {
        server.injectStanza(
          `<message type="chat" from="${BOB_BOUND}" to="${ALICE_BOUND}" id="strictmode-msg-1">` +
            `<stanza-id xmlns="urn:xmpp:sid:0" id="sid-strictmode-1" by="${ALICE_JID}"/>` +
            `<body>Hello under StrictMode</body>` +
            `</message>`,
        )
      })

      await waitFor(() => {
        const msgs = adapter.sdkStores.chat.getState().messages.get(BOB_JID) ?? []
        expect(msgs.filter(m => m.body === 'Hello under StrictMode')).toHaveLength(1)
      })
      expect(adapter.sdkStores.chat.getState().conversations.get(BOB_JID)?.unreadCount).toBe(1)

      // Verify `presenceActor` sync survived StrictMode double-mount and dispatches ONCE (not 0x or 2x).
      const cmdCountBefore = bridge.dispatchedCommands.length
      const wireCountBefore = server.sentStanzas.length

      act(() => {
        adapter.presenceActor.send({
          type: 'SET_PRESENCE',
          show: 'dnd',
          status: 'StrictMode focus',
        })
      })

      await waitFor(() => {
        const dndCommands = bridge.dispatchedCommands
          .slice(cmdCountBefore)
          .filter(
            c => c.type === 'setPresence' && c.show === 'dnd' && c.status === 'StrictMode focus',
          )
        expect(dndCommands).toHaveLength(1)
        const dndWire = server.sentStanzas
          .slice(wireCountBefore)
          .filter(
            xml =>
              xml.includes('<presence') &&
              xml.includes('<show>dnd</show>') &&
              xml.includes('StrictMode focus'),
          )
        expect(dndWire).toHaveLength(1)
      })

      expect(server.protocolViolations).toEqual([])
    },
    30_000,
  )
})
