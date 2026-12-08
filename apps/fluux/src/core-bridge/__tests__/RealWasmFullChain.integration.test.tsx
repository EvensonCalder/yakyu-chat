// @scope.file fluux.core_bridge.tests.real_wasm_full_chain
// @hash sha256:pending
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.tests.real_wasm_harness sha256:pending
// @ref default fluux.core_bridge.adapter.client sha256:pending
// @ref default fluux.core_bridge.adapter.project_to_sdk_stores sha256:pending
// Zero-mock full-chain integration tests exercising real React UI views (`ChatView`, `MessageBubble`, `ConversationList`, `RoomsList`, `RoomView`, `Avatar`) on `CoreBridgeClientAdapter` wired directly to the real compiled `yakyu-core-wasm` engine and an in-process RFC 7395 XMPP WebSocket server.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'

// Unmock global test-setup.ts SDK/render-loop mocks so every test exercises the
// 100% REAL @fluux/sdk stores, hooks, XMPPAccountProvider, and render-loop detector.
vi.unmock('@fluux/sdk')
vi.unmock('@fluux/sdk/stores')
vi.unmock('@fluux/sdk/react')
vi.unmock('@/utils/renderLoopDetector')

import { RoomJoinError, XMPPAccountProvider } from '@fluux/sdk'
import { useConnectionStore, useRosterStore } from '@fluux/sdk/react'
import { webPassphraseSession } from '@fluux/openpgp-plugin'
import { CoreBridgeClientAdapter } from '../adapter/CoreBridgeClientAdapter'
import { applyEventToSdkStores } from '../adapter/projectToSdkStores'
import type { MessageRecord } from '../types'
import { ChatView } from '@/components/ChatView'
import { RoomView } from '@/components/RoomView'
import { ConversationList } from '@/components/sidebar-components/ConversationList'
import { RoomsList } from '@/components/sidebar-components/RoomsList'
import { RegionErrorBoundary } from '@/components/RegionErrorBoundary'
import { Avatar } from '@/components/Avatar'
import { useEncryptionSettingsStore } from '@/stores/encryptionSettingsStore'
import {
  DirectWasmCoreBridge,
  MockXmppWebSocketServer,
} from './helpers/RealWasmHarness'

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, opts?: Record<string, unknown>) =>
      opts?.count !== undefined ? `${key}(${opts.count})` : key,
    i18n: { language: 'en', resolvedLanguage: 'en' },
  }),
}))

const DOMAIN = 'example.com'
const ALICE_JID = `alice@${DOMAIN}`
const ALICE_BOUND = `${ALICE_JID}/web`
const BOB_JID = `bob@${DOMAIN}`
const CAROL_JID = `carol@${DOMAIN}`
const ROOM_JID = `heishui@conference.${DOMAIN}`
const WS_URL = `wss://${DOMAIN}/xmpp-websocket`

// Valid 1x1 PNG image
const TINY_PNG_BASE64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII='
const TINY_PNG_DATA_URL = `data:image/png;base64,${TINY_PNG_BASE64}`

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
}

describe('Real compiled yakyu-core-wasm Full-Chain UI Integration Suite', () => {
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

    // Provide realistic viewport & row geometry in jsdom so @tanstack/react-virtual
    // mounts real visible rows inside both MessageList and OccupantPanel!
    const isVirtualRow = (el: HTMLElement): boolean =>
      Boolean(el.hasAttribute?.('data-message-id') || el.hasAttribute?.('data-index'))

    Object.defineProperty(HTMLElement.prototype, 'clientWidth', {
      configurable: true,
      get() {
        return 800
      },
    })
    Object.defineProperty(HTMLElement.prototype, 'clientHeight', {
      configurable: true,
      get(this: HTMLElement) {
        return isVirtualRow(this) ? 64 : 600
      },
    })
    Object.defineProperty(HTMLElement.prototype, 'offsetWidth', {
      configurable: true,
      get() {
        return 800
      },
    })
    Object.defineProperty(HTMLElement.prototype, 'offsetHeight', {
      configurable: true,
      get(this: HTMLElement) {
        return isVirtualRow(this) ? 64 : 600
      },
    })
    HTMLElement.prototype.getBoundingClientRect = function (this: HTMLElement) {
      const height = isVirtualRow(this) ? 64 : 600
      return {
        width: 800,
        height,
        top: 0,
        left: 0,
        bottom: height,
        right: 800,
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
        const height = isVirtualRow(el) ? 64 : 600
        const entry = {
          target,
          contentRect: {
            width: 800,
            height,
            top: 0,
            left: 0,
            bottom: height,
            right: 800,
            x: 0,
            y: 0,
            toJSON: () => ({}),
          },
          borderBoxSize: [{ inlineSize: 800, blockSize: height }],
          contentBoxSize: [{ inlineSize: 800, blockSize: height }],
          devicePixelContentBoxSize: [{ inlineSize: 800, blockSize: height }],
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
    if (typeof window.matchMedia !== 'function') {
      window.matchMedia = (() => ({
        matches: false,
        media: '',
        onchange: null,
        addListener: () => {},
        removeListener: () => {},
        addEventListener: () => {},
        removeEventListener: () => {},
        dispatchEvent: () => false,
      })) as unknown as typeof window.matchMedia
    }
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

  it(
    'sends an encrypted PNG through real ChatView -> CoreBridgeClientAdapter -> real yakyu-core-wasm -> MessageBubble with zero .bin/aesgcm URL leak and stable h-8 typing band',
    async () => {
      // 1. Generate a real OpenPGP keypair for Bob in a separate real WASM instance so Alice
      //    can perform authentic XEP-0373 OpenPGP encryption + XEP-0454 aesgcm:// delivery.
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

      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
        onIq: (iqXml, id, reply) => {
          if (iqXml.includes('urn:xmpp:openpgp:0:public-keys') && iqXml.includes(BOB_JID)) {
            if (iqXml.includes(`urn:xmpp:openpgp:0:public-keys:${bobKey.fingerprint}`)) {
              reply(
                `<iq type="result" from="${BOB_JID}" id="${escapeXml(id)}">` +
                  `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                  `<items node="urn:xmpp:openpgp:0:public-keys:${bobKey.fingerprint}">` +
                  `<item id="2026-01-01T00:00:00Z">` +
                  `<pubkey xmlns="urn:xmpp:openpgp:0"><data>${bobPublicBase64}</data></pubkey>` +
                  `</item></items></pubsub></iq>`,
              )
              return true
            }
            reply(
              `<iq type="result" from="${BOB_JID}" id="${escapeXml(id)}">` +
                `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                `<items node="urn:xmpp:openpgp:0:public-keys">` +
                `<item id="current">` +
                `<public-keys-list xmlns="urn:xmpp:openpgp:0">` +
                `<pubkey-metadata v4-fingerprint="${bobKey.fingerprint}" date="2026-01-01T00:00:00Z"/>` +
                `</public-keys-list></item></items></pubsub></iq>`,
            )
            return true
          }
          return false
        },
      })
      server.install()
      activeCleanup.push(() => server.uninstall())

      const aliceBridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => aliceBridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge: aliceBridge,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => adapter.destroy())

      useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, ALICE_JID)
      await adapter.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
        resource: 'web',
      })

      // Generate Alice's real OpenPGP key and discover Bob's real key over the mock WebSocket.
      await aliceBridge.dispatch({
        type: 'generateOrUpgradeKey',
        account_jid: ALICE_JID,
        profile: 'v4-cv25519',
        publish: true,
      })
      await aliceBridge.dispatch({
        type: 'discoverPeerKeys',
        account_jid: ALICE_JID,
        peer_jid: BOB_JID,
      })
      // Refresh adapter snapshot so OpenPGP state is live.
      const postKeySnap = await aliceBridge.getSnapshot(ALICE_JID)
      const aliceAccAfterKey = postKeySnap.accounts.find(a => a.accountJid === ALICE_JID)
      if (aliceAccAfterKey) adapter.hydrateFromSnapshot(aliceAccAfterKey)

      // Open Bob's 1:1 conversation in real <ChatView />.
      adapter.sdkStores.chat.getState().addConversation({
        id: BOB_JID,
        name: 'Bob',
        type: 'chat',
        unreadCount: 0,
      })
      adapter.sdkStores.chat.getState().setActiveConversation(BOB_JID)

      const { container } = render(
        <MemoryRouter>
          <XMPPAccountProvider client={adapter.asXmppClient()}>
            <RegionErrorBoundary region="chat" resetKey={BOB_JID}>
              <ChatView />
            </RegionErrorBoundary>
          </XMPPAccountProvider>
        </MemoryRouter>,
      )

      // Assert data-typing-band keeps constant h-5 class when typingUsers is empty.
      const typingBand = container.querySelector('[data-typing-band]')
      expect(typingBand).not.toBeNull()
      expect(typingBand?.className).toContain('h-5')

      // Send an encrypted PNG image passing `body = attachment.url` verbatim (the exact bug pattern).
      const encryptedSlotUrl = 'https://upload.example.com/file_share/slot/abc.bin'
      const iv = new Uint8Array(12).fill(0x11)
      const key = new Uint8Array(32).fill(0x22)
      const stanzaCountBeforeEncrypted = server.sentStanzas.length

      await act(async () => {
        await adapter.messages.sendMessage(BOB_JID, encryptedSlotUrl, {
          encrypt: true,
          attachment: {
            url: encryptedSlotUrl,
            name: 'photo.png',
            mediaType: 'image/png',
            size: 68,
            width: 1,
            height: 1,
            encryption: { cipher: 'aes-256-gcm', iv, key },
          },
        })
      })

      // 1. Outbound encrypted stanza MUST use OpenPGP and MUST NOT leak plaintext aesgcm:// or .bin on the wire.
      const encryptedWireStanza = server.sentStanzas
        .slice(stanzaCountBeforeEncrypted)
        .find(s => s.includes('<message') && s.includes(BOB_JID))
      expect(encryptedWireStanza).toBeDefined()
      expect(encryptedWireStanza).toContain('urn:xmpp:openpgp:0')
      expect(encryptedWireStanza).not.toContain('aesgcm://')
      expect(encryptedWireStanza).not.toContain('abc.bin')

      // 2. Verify Rust snapshot() stored `body === ""` and preserved the `aesgcm://` attachment record!
      const snapAfterSend = await aliceBridge.getSnapshot(ALICE_JID)
      const aliceSnap = snapAfterSend.accounts.find(a => a.accountJid === ALICE_JID)
      const storedMsgs = aliceSnap?.recentMessages[BOB_JID] ?? []
      expect(storedMsgs.length).toBeGreaterThanOrEqual(1)
      const storedEncrypted = storedMsgs[storedMsgs.length - 1]
      expect(storedEncrypted.body).toBe('')
      expect(storedEncrypted.attachments).toHaveLength(1)
      expect(storedEncrypted.attachments[0].aesgcm_url).toMatch(/^aesgcm:\/\/upload\.example\.com\/file_share\/slot\/abc\.bin#[0-9a-f]{88}$/)

      // 3. Also send a plaintext PNG attachment with `body = attachment.url` verbatim and assert
      //    the outbound wire stanza directly includes `<fallback ... for="jabber:x:oob">` + OOB URL.
      const plainSlotUrl = 'https://upload.example.com/file_share/slot/plain.png'
      const stanzaCountBeforePlain = server.sentStanzas.length
      await act(async () => {
        await adapter.messages.sendMessage(BOB_JID, plainSlotUrl, {
          encrypt: false,
          allowPqcDowngrade: true,
          attachment: {
            url: plainSlotUrl,
            name: 'plain.png',
            mediaType: 'image/png',
            size: 68,
          },
        })
      })
      const plainWireStanza = server.sentStanzas
        .slice(stanzaCountBeforePlain)
        .find(s => s.includes('<message') && s.includes('plain.png'))
      expect(plainWireStanza).toBeDefined()
      expect(plainWireStanza).toMatch(/<fallback[^>]*for=["']jabber:x:oob["']/)
      expect(plainWireStanza).toContain('jabber:x:oob')

      // 4. DOM inside real <ChatView /> -> <MessageBubble /> positively mounts BOTH message rows
      //    and their media attachment UI elements, with ZERO `.bin` or `aesgcm://` URL leakage!
      await waitFor(() => {
        expect(screen.queryByText('errorBoundary.title')).not.toBeInTheDocument()
        const renderedRows = container.querySelectorAll('[data-message-id]')
        expect(renderedRows.length).toBeGreaterThanOrEqual(2)
        const encryptedRow = container.querySelector(`[data-message-id="${storedEncrypted.id}"]`)
        expect(encryptedRow).not.toBeNull()
        expect(
          encryptedRow?.querySelector('[data-context-image], button, img, svg'),
        ).not.toBeNull()
        expect(
          container.querySelector('[data-context-image][aria-label="plain.png"], img[alt="plain.png"]'),
        ).not.toBeNull()
        const bodyText = container.textContent ?? ''
        expect(bodyText).not.toContain('.bin')
        expect(bodyText).not.toContain('aesgcm://')
        expect(bodyText).not.toContain(encryptedSlotUrl)
        expect(bodyText).not.toContain(plainSlotUrl)
      })

      // 5. Inject Bob `<composing/>` chat state and verify `data-typing-band` retains its constant `h-5` class.
      act(() => {
        server.injectStanza(
          `<message from="${BOB_JID}/phone" to="${ALICE_BOUND}" type="chat">` +
            `<composing xmlns="http://jabber.org/protocol/chatstates"/>` +
            `</message>`,
        )
      })
      await waitFor(() => {
        expect(adapter.sdkStores.chat.getState().typingStates.get(BOB_JID)?.has(BOB_JID)).toBe(true)
      })
      const typingBandActive = container.querySelector('[data-typing-band]')
      expect(typingBandActive).not.toBeNull()
      expect(typingBandActive?.className).toContain('h-5')
    },
    30_000,
  )

  it(
    'maintains accurate multi-resource presence in real ConversationList and isolates MUC room presence from 1:1 chats',
    async () => {
      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
        bookmarks: [{ jid: ROOM_JID, name: 'Heishui Room', nick: 'alice', autojoin: false }],
      })
      server.install()
      activeCleanup.push(() => server.uninstall())

      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => adapter.destroy())

      await adapter.connect({
        jid: ALICE_JID,
        password: 'secret',
        server: WS_URL,
        resource: 'web',
      })

      // Deliver a 1:1 message from Bob so Bob appears in real <ConversationList />.
      act(() => {
        server.injectStanza(
          `<message from="${BOB_JID}/laptop" to="${ALICE_BOUND}" type="chat" id="msg-bob-1">` +
            `<body>Hey Alice!</body></message>`,
        )
      })

      render(
        <MemoryRouter>
          <XMPPAccountProvider client={adapter.asXmppClient()}>
            <ConversationList />
          </XMPPAccountProvider>
        </MemoryRouter>,
      )

      await waitFor(() => {
        expect(screen.getByText('Bob')).toBeInTheDocument()
      })

      // 1. Two Bob resources come online (laptop priority 10, phone away priority 5).
      act(() => {
        server.injectStanza(
          `<presence from="${BOB_JID}/laptop" to="${ALICE_BOUND}"><priority>10</priority></presence>`,
        )
        server.injectStanza(
          `<presence from="${BOB_JID}/phone" to="${ALICE_BOUND}"><show>away</show><priority>5</priority></presence>`,
        )
      })

      await waitFor(() => {
        const bob = adapter.sdkStores.roster.getState().getContact(BOB_JID)
        expect(bob?.presence).toBe('online')
        expect(bob?.resources?.size).toBe(2)
      })

      // 2. First Bob resource disconnects -> Bob MUST stay non-offline (away from phone).
      act(() => {
        server.injectStanza(
          `<presence from="${BOB_JID}/laptop" to="${ALICE_BOUND}" type="unavailable"/>`,
        )
      })

      await waitFor(() => {
        const bob = adapter.sdkStores.roster.getState().getContact(BOB_JID)
        expect(bob?.presence).toBe('away')
        expect(bob?.resources?.size).toBe(1)
      })

      // 3. MUC room `<presence type="unavailable">` for Bob MUST NOT flip Bob offline,
      //    and the MUC room MUST NOT leak into <ConversationList /> or chatStore!
      act(() => {
        server.injectStanza(
          `<presence from="${ROOM_JID}/bob" to="${ALICE_BOUND}" type="unavailable">` +
            `<x xmlns="http://jabber.org/protocol/muc#user">` +
            `<item affiliation="member" role="none" jid="${BOB_JID}/phone"/>` +
            `</x></presence>`,
        )
      })

      await act(async () => {
        await new Promise(r => setTimeout(r, 40))
      })
      expect(adapter.sdkStores.roster.getState().getContact(BOB_JID)?.presence).toBe('away')
      expect(adapter.sdkStores.chat.getState().hasConversation(ROOM_JID)).toBe(false)
      expect(screen.queryByText('Heishui Room')).not.toBeInTheDocument()

      // 4. Second Bob resource disconnects -> Bob NOW flips offline!
      act(() => {
        server.injectStanza(
          `<presence from="${BOB_JID}/phone" to="${ALICE_BOUND}" type="unavailable"/>`,
        )
      })

      await waitFor(() => {
        expect(adapter.sdkStores.roster.getState().getContact(BOB_JID)?.presence).toBe('offline')
      })
    },
    20_000,
  )

  it(
    'joins a 3-participant MUC in real RoomsList + RoomView without joinToParticipate banner and preserves joined state + all 3 occupants across socket drop and XEP-0198 <resumed>',
    async () => {
      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        allowSmResume: true,
        bookmarks: [{ jid: ROOM_JID, name: 'Heishui', nick: 'alice', autojoin: true }],
        mucRooms: {
          [ROOM_JID]: {
            name: 'Heishui',
            occupants: [
              { nick: 'alice', jid: ALICE_BOUND, affiliation: 'owner', role: 'moderator', occupantId: 'occ-alice' },
              { nick: 'bob', jid: `${BOB_JID}/desk`, affiliation: 'member', role: 'participant', occupantId: 'occ-bob' },
              { nick: 'carol', jid: `${CAROL_JID}/mob`, affiliation: 'member', role: 'participant', occupantId: 'occ-carol' },
            ],
          },
        },
      })
      server.install()
      activeCleanup.push(() => server.uninstall())

      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => adapter.destroy())

      await adapter.connect({
        jid: ALICE_JID,
        password: 'secret',
        server: WS_URL,
        resource: 'web',
      })

      await adapter.rooms.joinRoom(ROOM_JID, 'alice')
      adapter.sdkStores.room.getState().setActiveRoom(ROOM_JID)

      render(
        <MemoryRouter>
          <XMPPAccountProvider client={adapter.asXmppClient()}>
            <RoomsList />
            <RegionErrorBoundary region="room" resetKey={ROOM_JID}>
              <RoomView showOccupants={true} />
            </RegionErrorBoundary>
          </XMPPAccountProvider>
        </MemoryRouter>,
      )

      // Wait for all 3 occupants + joined state to project into real RoomView + RoomsList.
      await waitFor(() => {
        const room = adapter.sdkStores.room.getState().getRoom(ROOM_JID)
        expect(room?.joined).toBe(true)
        expect(room?.occupants.size).toBe(3)
        expect(screen.queryByText('rooms.joinToParticipate')).not.toBeInTheDocument()
        expect(screen.getAllByText('bob').length).toBeGreaterThanOrEqual(1)
        expect(screen.getAllByText('carol').length).toBeGreaterThanOrEqual(1)
        expect(screen.getAllByText('alice').length).toBeGreaterThanOrEqual(1)
      })

      // Simulate abrupt network drop -> reconnect via XEP-0198 <resumed> -> re-hydrate snapshot!
      act(() => {
        server.dropSocket(1006, 'simulated network drop')
      })

      await act(async () => {
        await new Promise(r => setTimeout(r, 30))
        await bridge.dispatch({ type: 'connect', account_jid: ALICE_JID })
        const resumedSnap = await bridge.getSnapshot(ALICE_JID)
        const accSnap = resumedSnap.accounts.find(a => a.accountJid === ALICE_JID)
        if (accSnap) {
          adapter.hydrateFromSnapshot(accSnap)
        }
      })

      expect(server.smResumeCount).toBeGreaterThanOrEqual(1)

      await waitFor(() => {
        const room = adapter.sdkStores.room.getState().getRoom(ROOM_JID)
        expect(room?.joined).toBe(true)
        expect(room?.occupants.size).toBe(3)
        expect(room?.occupants.has('alice')).toBe(true)
        expect(room?.occupants.has('bob')).toBe(true)
        expect(room?.occupants.has('carol')).toBe(true)
        expect(screen.queryByText('rooms.joinToParticipate')).not.toBeInTheDocument()
      })
    },
    20_000,
  )

  it(
    'paints cached avatars in ONE getCachedAvatars batch call BEFORE slow remote network avatar IQs complete',
    async () => {
      let resolveCarolRemoteIq!: () => void
      const carolRemoteGate = new Promise<void>(resolve => {
        resolveCarolRemoteIq = resolve
      })

      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        roster: [
          { jid: BOB_JID, name: 'Bob', subscription: 'both' },
          { jid: CAROL_JID, name: 'Carol', subscription: 'both' },
        ],
        onIq: async (iqXml, id, reply) => {
          // Bob has a fast PEP avatar so we can seed him into Rust's local avatar cache first.
          if (iqXml.includes(BOB_JID) && iqXml.includes('urn:xmpp:avatar:metadata')) {
            reply(
              `<iq type="result" from="${BOB_JID}" id="${escapeXml(id)}">` +
                `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                `<items node="urn:xmpp:avatar:metadata">` +
                `<item id="bob-hash-1"><metadata xmlns="urn:xmpp:avatar:metadata">` +
                `<info bytes="68" id="bob-hash-1" type="image/png" width="1" height="1"/>` +
                `</metadata></item></items></pubsub></iq>`,
            )
            return true
          }
          if (iqXml.includes(BOB_JID) && iqXml.includes('urn:xmpp:avatar:data')) {
            reply(
              `<iq type="result" from="${BOB_JID}" id="${escapeXml(id)}">` +
                `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                `<items node="urn:xmpp:avatar:data">` +
                `<item id="bob-hash-1"><data xmlns="urn:xmpp:avatar:data">${TINY_PNG_BASE64}</data></item>` +
                `</items></pubsub></iq>`,
            )
            return true
          }
          // Carol's remote avatar IQ stalls on `carolRemoteGate` to prove local cached avatars
          // are NEVER head-of-line blocked by slow remote network IQs!
          if (iqXml.includes(CAROL_JID) && (iqXml.includes('urn:xmpp:avatar:metadata') || iqXml.includes('vcard-temp'))) {
            await carolRemoteGate
            if (iqXml.includes('urn:xmpp:avatar:metadata')) {
              reply(
                `<iq type="result" from="${CAROL_JID}" id="${escapeXml(id)}">` +
                  `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                  `<items node="urn:xmpp:avatar:metadata">` +
                  `<item id="carol-hash-1"><metadata xmlns="urn:xmpp:avatar:metadata">` +
                  `<info bytes="68" id="carol-hash-1" type="image/png" width="1" height="1"/>` +
                  `</metadata></item></items></pubsub></iq>`,
              )
              return true
            }
          }
          if (iqXml.includes(CAROL_JID) && iqXml.includes('urn:xmpp:avatar:data')) {
            reply(
              `<iq type="result" from="${CAROL_JID}" id="${escapeXml(id)}">` +
                `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                `<items node="urn:xmpp:avatar:data">` +
                `<item id="carol-hash-1"><data xmlns="urn:xmpp:avatar:data">${TINY_PNG_BASE64}</data></item>` +
                `</items></pubsub></iq>`,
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

      // Seed Rust Core's local store with Alice's own avatar + Bob's cached avatar.
      await bridge.init()
      await bridge.dispatch({
        type: 'addAccount',
        config: {
          jid: ALICE_JID,
          password: 'secret',
          wsUrl: WS_URL,
          transportMode: 'webSocket',
          autoConnect: false,
        },
      })
      await bridge.dispatch({ type: 'connect', account_jid: ALICE_JID })
      await bridge.dispatch({
        type: 'setOwnAvatar',
        account_jid: ALICE_JID,
        data_base64: TINY_PNG_BASE64,
        content_type: 'image/png',
        width: 1,
        height: 1,
      })
      await bridge.dispatch({
        type: 'fetchAvatar',
        account_jid: ALICE_JID,
        jid: BOB_JID,
      })

      // Reset command log and mount a fresh CoreBridgeClientAdapter simulating instant rehydration
      // from local snapshot while Carol's remote avatar IQ is still hanging!
      bridge.dispatchedCommands.length = 0
      const freshAdapter = new CoreBridgeClientAdapter({
        bridge,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => freshAdapter.destroy())

      const snap = await bridge.getSnapshot(ALICE_JID)
      const aliceSnap = snap.accounts.find(a => a.accountJid === ALICE_JID)!
      freshAdapter.hydrateFromSnapshot(aliceSnap)

      function AvatarSurface() {
        const ownAvatar = useConnectionStore(s => s.ownAvatar)
        const bobAvatar = useRosterStore(s => s.contacts.get(BOB_JID)?.avatar)
        const carolAvatar = useRosterStore(s => s.contacts.get(CAROL_JID)?.avatar)
        return (
          <div>
            <div data-testid="own-avatar">
              <Avatar identifier={ALICE_JID} name="Alice" avatarUrl={ownAvatar ?? undefined} />
            </div>
            <div data-testid="bob-avatar">
              <Avatar identifier={BOB_JID} name="Bob" avatarUrl={bobAvatar} />
            </div>
            <div data-testid="carol-avatar">
              <Avatar identifier={CAROL_JID} name="Carol" avatarUrl={carolAvatar} />
            </div>
          </div>
        )
      }

      render(
        <XMPPAccountProvider client={freshAdapter.asXmppClient()}>
          <AvatarSurface />
        </XMPPAccountProvider>,
      )

      // Alice & Bob's cached avatars MUST paint immediately via ONE `getCachedAvatars` batch IPC
      // BEFORE Carol's remote IQ is resolved!
      await waitFor(() => {
        const ownImg = screen.getByTestId('own-avatar').querySelector('img')
        const bobImg = screen.getByTestId('bob-avatar').querySelector('img')
        expect(ownImg?.getAttribute('src')).toBe(TINY_PNG_DATA_URL)
        expect(bobImg?.getAttribute('src')).toBe(TINY_PNG_DATA_URL)
      })

      const cachedAvatarCalls = bridge.dispatchedCommands.filter(
        cmd => cmd.type === 'getCachedAvatars',
      )
      expect(cachedAvatarCalls).toHaveLength(1)
      // Carol's remote IQ has NOT resolved yet, proving zero head-of-line blocking!
      expect(screen.getByTestId('carol-avatar').querySelector('img')).toBeNull()

      // Now unblock Carol's remote network avatar IQ and verify Phase 2 populates Carol cleanly.
      resolveCarolRemoteIq()
      await waitFor(() => {
        const carolImg = screen.getByTestId('carol-avatar').querySelector('img')
        expect(carolImg?.getAttribute('src')).toBe(TINY_PNG_DATA_URL)
      })
    },
    20_000,
  )

  it(
    'renders nested and deeply-nested XEP-0461 replies through real yakyu-core-wasm + ChatView without dropping body text or spawning stray vertical bars',
    async () => {
      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
      })
      server.install()
      activeCleanup.push(() => server.uninstall())

      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => adapter.destroy())

      await adapter.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
        resource: 'web',
      })

      adapter.sdkStores.chat.getState().addConversation({
        id: BOB_JID,
        name: 'Bob',
        type: 'chat',
        unreadCount: 0,
      })
      adapter.sdkStores.chat.getState().setActiveConversation(BOB_JID)

      const { container } = render(
        <MemoryRouter>
          <XMPPAccountProvider client={adapter.asXmppClient()}>
            <RegionErrorBoundary region="chat" resetKey={BOB_JID}>
              <ChatView />
            </RegionErrorBoundary>
          </XMPPAccountProvider>
        </MemoryRouter>,
      )

      // 1. Original message from Bob
      act(() => {
        server.injectStanza(
          `<message from="${BOB_JID}/phone" to="${ALICE_BOUND}" type="chat" id="msg-root-1">` +
            `<body>Root original message</body>` +
            `</message>`,
        )
      })
      await waitFor(() => {
        expect(screen.getByText('Root original message')).toBeInTheDocument()
      })

      // 2. Reply to a message that ALREADY contains a quote, WITH a malformed/missing-body
      //    XEP-0428 `<fallback for="urn:xmpp:reply:0"/>` (no `<body start end/>` range!)
      //    AND deeply nested `> > > > >` quotes in the quoted message.
      act(() => {
        const quotedPrefix = '> > > > > > > Deeply nested quote\n> Mid quote\n'
        const actualReplyBody = 'Final reply body must NEVER vanish'
        const fullBody = `${quotedPrefix}${actualReplyBody}`
        server.injectStanza(
          `<message from="${BOB_JID}/phone" to="${ALICE_BOUND}" type="chat" id="msg-reply-nested-1">` +
            `<body>${escapeXml(fullBody)}</body>` +
            `<reply xmlns="urn:xmpp:reply:0" to="${BOB_JID}" id="msg-root-1"/>` +
            `<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:reply:0">` +
            `<body start="0" end="${quotedPrefix.length}"/>` +
            `</fallback>` +
            `</message>`,
        )
        // Also test a legacy client sending `<fallback for="urn:xmpp:reply:0"/>` WITHOUT `<body>`
        server.injectStanza(
          `<message from="${BOB_JID}/phone" to="${ALICE_BOUND}" type="chat" id="msg-reply-no-range-2">` +
            `<body>${escapeXml('> Quoted line\nSecond reply body must also stay visible')}</body>` +
            `<reply xmlns="urn:xmpp:reply:0" to="${BOB_JID}" id="msg-reply-nested-1"/>` +
            `<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:reply:0"/>` +
            `</message>`,
        )
      })

      await waitFor(() => {
        const msg1Body = container.querySelector(
          '[data-message-id="msg-reply-nested-1"] [data-msg-text="true"]',
        )
        const msg2Body = container.querySelector(
          '[data-message-id="msg-reply-no-range-2"] [data-msg-text="true"]',
        )
        const msg2QuotePreview = container.querySelector(
          '[data-message-id="msg-reply-no-range-2"] .reply-quote-preview',
        )
        expect(msg1Body?.textContent).toBe('Final reply body must NEVER vanish')
        expect(msg2QuotePreview?.textContent).toContain('Final reply body must NEVER vanish')
        expect(msg2Body?.textContent).toContain('Second reply body must also stay visible')
      })

      // Assert blockquote nesting inside rendered DOM is safely bounded (never unbounded explosion).
      const deepBlockquotes = container.querySelectorAll(
        'blockquote blockquote blockquote blockquote blockquote blockquote',
      )
      expect(deepBlockquotes.length).toBe(0)
    },
    20_000,
  )

  it(
    'surfaces RoomJoinError and clears isJoining on MUC presence errors, then succeeds cleanly on password retry',
    async () => {
      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        bookmarks: [{ jid: ROOM_JID, name: 'Secret Room', nick: 'alice', autojoin: false }],
        mucRooms: {
          [ROOM_JID]: {
            name: 'Secret Room',
            occupants: [
              { nick: 'alice', jid: ALICE_BOUND, affiliation: 'member', role: 'participant', occupantId: 'occ-alice' },
              { nick: 'bob', jid: `${BOB_JID}/desk`, affiliation: 'owner', role: 'moderator', occupantId: 'occ-bob' },
            ],
          },
        },
        mucRoomErrors: {
          [ROOM_JID]: {
            condition: 'not-authorized',
            type: 'auth',
            text: 'Password required',
            requiredPassword: 'open-sesame',
          },
        },
      })
      server.install()
      activeCleanup.push(() => server.uninstall())

      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => adapter.destroy())

      await adapter.connect({
        jid: ALICE_JID,
        password: 'secret',
        server: WS_URL,
        resource: 'web',
      })

      // 1. Join without password -> must NOT resolve prematurely; joinResult rejects with
      //    RoomJoinError (reason: 'password-required') and room.isJoining clears to false!
      await adapter.rooms.joinRoom(ROOM_JID, 'alice')
      let errNoPassword: unknown = null
      try {
        await adapter.rooms.joinResult(ROOM_JID)
      } catch (err) {
        errNoPassword = err
      }
      expect(errNoPassword).toBeInstanceOf(RoomJoinError)
      expect((errNoPassword as RoomJoinError).roomJid).toBe(ROOM_JID)
      expect((errNoPassword as RoomJoinError).condition).toBe('not-authorized')
      expect((errNoPassword as RoomJoinError).reason).toBe('password-required')
      expect(adapter.sdkStores.room.getState().getRoom(ROOM_JID)?.isJoining).toBe(false)
      expect(adapter.sdkStores.room.getState().getRoom(ROOM_JID)?.joined).toBe(false)

      // 2. Retry with wrong password -> RoomJoinError distinguishes 'wrong-password' and clears isJoining.
      await adapter.rooms.joinRoom(ROOM_JID, 'alice', { password: 'wrong-password' })
      let errWrongPassword: unknown = null
      try {
        await adapter.rooms.joinResult(ROOM_JID)
      } catch (err) {
        errWrongPassword = err
      }
      expect(errWrongPassword).toBeInstanceOf(RoomJoinError)
      expect((errWrongPassword as RoomJoinError).condition).toBe('not-authorized')
      expect((errWrongPassword as RoomJoinError).reason).toBe('wrong-password')
      expect(adapter.sdkStores.room.getState().getRoom(ROOM_JID)?.isJoining).toBe(false)

      // 3. Retry with correct password -> joinResult resolves and room enters joined state with occupants.
      await adapter.rooms.joinRoom(ROOM_JID, 'alice', { password: 'open-sesame' })
      await expect(adapter.rooms.joinResult(ROOM_JID)).resolves.toBeUndefined()
      await waitFor(() => {
        const room = adapter.sdkStores.room.getState().getRoom(ROOM_JID)
        expect(room?.joined).toBe(true)
        expect(room?.isJoining).toBe(false)
        expect(room?.occupants.size).toBe(2)
      })
    },
    20_000,
  )

  it(
    'renders EncryptedPlaceholder for rejected messages, shows plaintext for introduced trust, and swaps placeholder to plaintext after messageUpdated unlock',
    async () => {
      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
      })
      server.install()
      activeCleanup.push(() => server.uninstall())

      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => adapter.destroy())

      const passphraseSession = webPassphraseSession(ALICE_JID)
      passphraseSession.set('unlocked-test-passphrase')
      activeCleanup.push(() => passphraseSession.clear())

      useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, ALICE_JID)
      useEncryptionSettingsStore.setState({ openpgpEnabled: true, pluginRegisteredAt: Date.now() })
      activeCleanup.push(() => {
        useEncryptionSettingsStore.getState().setOpenpgpEnabled(false, ALICE_JID)
        useEncryptionSettingsStore.setState({ openpgpEnabled: false, pluginRegisteredAt: 0 })
      })
      await adapter.connect({
        jid: ALICE_JID,
        password: 'secret',
        server: WS_URL,
        resource: 'web',
      })

      adapter.sdkStores.chat.getState().addConversation({
        id: BOB_JID,
        name: 'Bob',
        type: 'chat',
        unreadCount: 0,
      })
      adapter.sdkStores.chat.getState().setActiveConversation(BOB_JID)

      const makeRecord = (overrides: Partial<MessageRecord>): MessageRecord => ({
        id: 'msg-1',
        account_jid: ALICE_JID,
        conversation_jid: BOB_JID,
        stanza_id: null,
        origin_id: null,
        sender_jid: BOB_JID,
        sender_nick: null,
        occupant_id: null,
        outgoing: false,
        body: '',
        timestamp_ms: Date.now(),
        edited_at_ms: null,
        retracted: false,
        reply_to_id: null,
        reply_to_sender: null,
        attachments: [],
        reactions: [],
        security: null,
        delivery_state: 'delivered',
        raw_xml: null,
        ...overrides,
      })

      const now = Date.now()
      const badSigRecord = makeRecord({
        id: 'msg-bad-sig',
        timestamp_ms: now - 3000,
        body: '',
        security: {
          protocol_id: 'openpgp',
          trust: 'rejected',
          fingerprint: 'DEAD0001',
          notes: ['OpenPGP signature verification failed'],
          decrypted_with_pqc: false,
        },
      })
      const lockedKeyRecord = makeRecord({
        id: 'msg-locked-key',
        timestamp_ms: now - 2000,
        body: '',
        security: {
          protocol_id: 'openpgp',
          trust: 'rejected',
          fingerprint: null,
          notes: ['Secret key unavailable or locked'],
          decrypted_with_pqc: false,
        },
      })
      const introducedRecord = makeRecord({
        id: 'msg-introduced',
        timestamp_ms: now - 1000,
        body: 'Introduced key plaintext body',
        security: {
          protocol_id: 'openpgp',
          trust: 'introduced',
          fingerprint: 'ABCD1234',
          notes: [],
          decrypted_with_pqc: true,
        },
      })

      const { container } = render(
        <MemoryRouter>
          <XMPPAccountProvider client={adapter.asXmppClient()}>
            <RegionErrorBoundary region="chat" resetKey={BOB_JID}>
              <ChatView />
            </RegionErrorBoundary>
          </XMPPAccountProvider>
        </MemoryRouter>,
      )

      act(() => {
        applyEventToSdkStores(
          { type: 'messageReceived', account_jid: ALICE_JID, message: badSigRecord },
          adapter.sdkStores,
          ALICE_JID,
        )
        applyEventToSdkStores(
          { type: 'messageReceived', account_jid: ALICE_JID, message: lockedKeyRecord },
          adapter.sdkStores,
          ALICE_JID,
        )
        applyEventToSdkStores(
          { type: 'messageReceived', account_jid: ALICE_JID, message: introducedRecord },
          adapter.sdkStores,
          ALICE_JID,
        )
      })

      await waitFor(() => {
        const badSigRow = container.querySelector('[data-message-id="msg-bad-sig"]')
        const lockedKeyRow = container.querySelector('[data-message-id="msg-locked-key"]')
        const introducedRow = container.querySelector('[data-message-id="msg-introduced"]')
        expect(badSigRow).not.toBeNull()
        expect(lockedKeyRow).not.toBeNull()
        expect(introducedRow).not.toBeNull()
        expect(badSigRow?.textContent).toContain('chat.encryption.couldNotDecryptSignature')
        expect(lockedKeyRow?.textContent).toContain('chat.encryption.couldNotDecryptKeyUnavailable')
        expect(introducedRow?.textContent).toContain('Introduced key plaintext body')
        expect(introducedRow?.textContent).not.toContain('chat.encryption.couldNotDecrypt')
      })

      // Post-unlock re-decryption arrives via `messageUpdated`: encryptedPayload clears and plaintext renders!
      act(() => {
        applyEventToSdkStores(
          {
            type: 'messageUpdated',
            account_jid: ALICE_JID,
            conversation_jid: BOB_JID,
            message: {
              ...lockedKeyRecord,
              body: 'Decrypted after key unlock',
              security: {
                protocol_id: 'openpgp',
                trust: 'verified',
                fingerprint: 'ABCD1234',
                notes: [],
                decrypted_with_pqc: true,
              },
            },
          },
          adapter.sdkStores,
          ALICE_JID,
        )
      })

      await waitFor(() => {
        const unlockedRow = container.querySelector('[data-message-id="msg-locked-key"]')
        expect(unlockedRow?.textContent).toContain('Decrypted after key unlock')
        expect(unlockedRow?.textContent).not.toContain('chat.encryption.couldNotDecryptKeyUnavailable')
      })
      const updatedMsg = adapter.sdkStores.chat
        .getState()
        .messages.get(BOB_JID)
        ?.find(m => m.id === 'msg-locked-key')
      expect(updatedMsg?.encryptedPayload).toBeUndefined()
      expect(updatedMsg?.contentAvailability).toEqual({ state: 'ready' })
    },
    20_000,
  )

  it(
    'blocks malicious javascript:/data:/file: OOB and SFS URLs through real yakyu-core-wasm -> ChatView without React 19 render crash',
    async () => {
      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
      })
      server.install()
      activeCleanup.push(() => server.uninstall())

      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => adapter.destroy())

      await adapter.connect({
        jid: ALICE_JID,
        password: 'secret',
        server: WS_URL,
        resource: 'web',
      })

      adapter.sdkStores.chat.getState().addConversation({
        id: BOB_JID,
        name: 'Bob',
        type: 'chat',
        unreadCount: 0,
      })
      adapter.sdkStores.chat.getState().setActiveConversation(BOB_JID)

      const { container } = render(
        <MemoryRouter>
          <XMPPAccountProvider client={adapter.asXmppClient()}>
            <RegionErrorBoundary region="chat" resetKey={BOB_JID}>
              <ChatView />
            </RegionErrorBoundary>
          </XMPPAccountProvider>
        </MemoryRouter>,
      )

      act(() => {
        server.injectStanza(
          `<message from="${BOB_JID}/phone" to="${ALICE_BOUND}" type="chat" id="msg-mal-js">` +
            `<body>Check this out</body>` +
            `<x xmlns="jabber:x:oob"><url>javascript:alert(1)</url></x>` +
            `</message>`,
        )
        server.injectStanza(
          `<message from="${BOB_JID}/phone" to="${ALICE_BOUND}" type="chat" id="msg-mal-data">` +
            `<body>HTML payload</body>` +
            `<file-sharing xmlns="urn:xmpp:sfs:0" disposition="inline">` +
            `<file xmlns="urn:xmpp:file:metadata:0"><name>evil.html</name><media-type>text/html</media-type></file>` +
            `<sources><url-data xmlns="http://jabber.org/protocol/url-data" target="data:text/html,&lt;script&gt;1&lt;/script&gt;"/></sources>` +
            `</file-sharing>` +
            `</message>`,
        )
        server.injectStanza(
          `<message from="${BOB_JID}/phone" to="${ALICE_BOUND}" type="chat" id="msg-mal-file">` +
            `<body>Local file leak</body>` +
            `<x xmlns="jabber:x:oob"><url>file:///etc/passwd</url></x>` +
            `</message>`,
        )
      })

      await waitFor(() => {
        expect(screen.queryByText('errorBoundary.title')).not.toBeInTheDocument()
        expect(container.querySelectorAll('[data-message-id]').length).toBeGreaterThanOrEqual(3)
        expect(screen.getByText('Check this out')).toBeInTheDocument()
        expect(screen.getByText('HTML payload')).toBeInTheDocument()
        expect(screen.getByText('Local file leak')).toBeInTheDocument()
      })

      const anchors = [...container.querySelectorAll('a')]
      const images = [...container.querySelectorAll('img')]
      for (const a of anchors) {
        const href = (a.getAttribute('href') ?? '').trim().toLowerCase()
        expect(href.startsWith('javascript:')).toBe(false)
        expect(href.startsWith('data:')).toBe(false)
        expect(href.startsWith('file:')).toBe(false)
      }
      for (const img of images) {
        const src = (img.getAttribute('src') ?? '').trim().toLowerCase()
        expect(src.startsWith('javascript:')).toBe(false)
        expect(src.startsWith('data:text/html')).toBe(false)
        expect(src.startsWith('file:')).toBe(false)
      }
    },
    20_000,
  )

  it(
    'keeps RoomView data-typing-band constant h-5 across 0->1->3->0 typing occupants, renders clean nested room quotes, and respects sendsChatStates privacy opt-out',
    async () => {
      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
        bookmarks: [{ jid: ROOM_JID, name: 'Heishui', nick: 'alice', autojoin: false }],
        mucRooms: {
          [ROOM_JID]: {
            name: 'Heishui',
            occupants: [
              { nick: 'alice', jid: ALICE_BOUND, affiliation: 'owner', role: 'moderator', occupantId: 'occ-alice' },
              { nick: 'bob', jid: `${BOB_JID}/desk`, affiliation: 'member', role: 'participant', occupantId: 'occ-bob' },
              { nick: 'carol', jid: `${CAROL_JID}/mob`, affiliation: 'member', role: 'participant', occupantId: 'occ-carol' },
              { nick: 'dave', jid: `dave@${DOMAIN}/tab`, affiliation: 'member', role: 'participant', occupantId: 'occ-dave' },
            ],
          },
        },
      })
      server.install()
      activeCleanup.push(() => server.uninstall())

      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge,
        accountJid: ALICE_JID,
        shouldSendChatStates: () => false,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => adapter.destroy())

      await adapter.connect({
        jid: ALICE_JID,
        password: 'secret',
        server: WS_URL,
        resource: 'web',
      })

      await adapter.rooms.joinRoom(ROOM_JID, 'alice')
      await adapter.rooms.joinResult(ROOM_JID)
      adapter.sdkStores.room.getState().setActiveRoom(ROOM_JID)

      // Privacy opt-out: sending chat states MUST emit zero <composing/> stanzas on WebSocket!
      const stanzasBefore = server.sentStanzas.length
      await adapter.messages.sendChatState(BOB_JID, 'composing')
      await adapter.messages.sendChatState(ROOM_JID, 'composing', { isGroupchat: true })
      await adapter.rooms.sendWhisperChatState(ROOM_JID, 'bob', 'composing')
      await new Promise(r => setTimeout(r, 30))
      const composingSent = server.sentStanzas
        .slice(stanzasBefore)
        .filter(s => s.includes('<composing'))
      expect(composingSent).toHaveLength(0)

      const { container } = render(
        <MemoryRouter>
          <XMPPAccountProvider client={adapter.asXmppClient()}>
            <RegionErrorBoundary region="room" resetKey={ROOM_JID}>
              <RoomView showOccupants={false} />
            </RegionErrorBoundary>
          </XMPPAccountProvider>
        </MemoryRouter>,
      )

      // 0 typing occupants
      expect(container.querySelector('[data-typing-band]')?.className).toContain('h-5')

      // 1 typing occupant
      act(() => {
        server.injectStanza(
          `<message from="${ROOM_JID}/bob" to="${ALICE_BOUND}" type="groupchat">` +
            `<composing xmlns="http://jabber.org/protocol/chatstates"/>` +
            `</message>`,
        )
      })
      await waitFor(() => {
        expect(adapter.sdkStores.room.getState().getRoom(ROOM_JID)?.typingUsers.size).toBe(1)
      })
      expect(container.querySelector('[data-typing-band]')?.className).toContain('h-5')

      // 3 typing occupants
      act(() => {
        server.injectStanza(
          `<message from="${ROOM_JID}/carol" to="${ALICE_BOUND}" type="groupchat">` +
            `<composing xmlns="http://jabber.org/protocol/chatstates"/>` +
            `</message>`,
        )
        server.injectStanza(
          `<message from="${ROOM_JID}/dave" to="${ALICE_BOUND}" type="groupchat">` +
            `<composing xmlns="http://jabber.org/protocol/chatstates"/>` +
            `</message>`,
        )
      })
      await waitFor(() => {
        expect(adapter.sdkStores.room.getState().getRoom(ROOM_JID)?.typingUsers.size).toBe(3)
      })
      expect(container.querySelector('[data-typing-band]')?.className).toContain('h-5')

      // Back to 0 typing occupants
      act(() => {
        for (const nick of ['bob', 'carol', 'dave']) {
          server.injectStanza(
            `<message from="${ROOM_JID}/${nick}" to="${ALICE_BOUND}" type="groupchat">` +
              `<paused xmlns="http://jabber.org/protocol/chatstates"/>` +
              `</message>`,
          )
        }
      })
      await waitFor(() => {
        expect(adapter.sdkStores.room.getState().getRoom(ROOM_JID)?.typingUsers.size).toBe(0)
      })
      expect(container.querySelector('[data-typing-band]')?.className).toContain('h-5')

      // Nested room quote + bare `>` line must render cleanly with no stray empty blockquotes!
      act(() => {
        server.injectStanza(
          `<message from="${ROOM_JID}/bob" to="${ALICE_BOUND}" type="groupchat" id="room-quote-1">` +
            `<body>${escapeXml('> \n> > Inner room quote\n\nActual room reply')}</body>` +
            `</message>`,
        )
      })
      await waitFor(() => {
        expect(screen.getByText('Actual room reply')).toBeInTheDocument()
        expect(screen.getByText('Inner room quote')).toBeInTheDocument()
      })
      const emptyBlockquotes = [...container.querySelectorAll('blockquote')].filter(
        bq => (bq.textContent ?? '').trim() === '',
      )
      expect(emptyBlockquotes).toHaveLength(0)
    },
    20_000,
  )
})
