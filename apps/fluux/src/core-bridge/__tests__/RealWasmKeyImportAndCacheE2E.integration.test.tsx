// @scope.file fluux.core_bridge.tests.real_wasm_key_import_cache_e2e
// @hash sha256:pending
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.tests.real_wasm_harness sha256:pending
// @ref default fluux.core_bridge.adapter.client sha256:pending
// @ref default fluux.core_bridge.adapter.project_to_sdk_stores sha256:pending
// Release-gate E2E tests exercising real compiled `yakyu-core-wasm` + real `fake-indexeddb` `messageCache` + real `CoreBridgeClientAdapter` + real `<ChatView />` across Settings navigation, primary & decrypt-only secondary key imports, legacy stale IndexedDB healing on cold boot, non-resident MUC `messageUpdated`/`messageDeleted`, and MAM scroll-back completion.

import 'fake-indexeddb/auto'
import { IDBFactory } from 'fake-indexeddb'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, render, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'

vi.unmock('@fluux/sdk')
vi.unmock('@fluux/sdk/stores')
vi.unmock('@fluux/sdk/react')
vi.unmock('@/utils/renderLoopDetector')

import { XMPPAccountProvider } from '@fluux/sdk'
import {
  clearAllMessages,
  getMessages,
  saveMessagesForScope,
} from '@fluux/sdk/cache'
import { webPassphraseSession } from '@fluux/openpgp-plugin'
import { CoreBridgeClientAdapter } from '../adapter/CoreBridgeClientAdapter'
import {
  applyEventToSdkStores,
  projectSnapshotToSdkStores,
} from '../adapter/projectToSdkStores'
import type { AccountSnapshot, MessageRecord } from '../types'
import { ChatView } from '@/components/ChatView'
import { RegionErrorBoundary } from '@/components/RegionErrorBoundary'
import { setSecurityAccount } from '@/accounts/securityAccount'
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
const ALICE_BOUND = `${ALICE_JID}/desktop`
const BOB_JID = `bob@${DOMAIN}`
const BOB_BOUND = `${BOB_JID}/mobile`
const ROOM_JID = `team@conference.${DOMAIN}`
const WS_URL = `wss://${DOMAIN}/xmpp-websocket`

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
}

/**
 * Use real compiled `yakyu-core-wasm` instances to produce:
 * - Alice's real OpenPGP keypair `K1` (exported as an armored secret key with `passphrase`)
 * - Bob's real OpenPGP keypair (public armored + base64 for PEP discovery)
 * - A real wire `<message ...><openpgp xmlns="urn:xmpp:openpgp:0">...</openpgp></message>`
 *   sent by Bob to Alice and encrypted to Alice's `K1`!
 */
async function produceRealEncryptedWireStanza(
  plaintextBody: string,
  passphrase: string,
  cleanup: Array<() => void>,
): Promise<{
  aliceK1SecretArmored: string
  aliceK1Fingerprint: string
  bobPublicBase64: string
  bobFingerprint: string
  wireMessageXml: string
  messageId: string
}> {
  // 1. Generate Alice's K1 in an isolated WASM instance and export its passphrase-protected TSK.
  const aliceKeyGen = new DirectWasmCoreBridge()
  cleanup.push(() => aliceKeyGen.dispose())
  await aliceKeyGen.init()
  await aliceKeyGen.dispatch({
    type: 'addAccount',
    config: {
      jid: ALICE_JID,
      password: 'alice-secret',
      wsUrl: WS_URL,
      transportMode: 'webSocket',
      autoConnect: false,
    },
  })
  const aliceK1 = await aliceKeyGen.dispatch<{ fingerprint: string; publicArmored: string }>({
    type: 'generateOrUpgradeKey',
    account_jid: ALICE_JID,
    profile: 'v4-cv25519',
    passphrase,
    publish: false,
  })
  const exported = await aliceKeyGen.dispatch<{ secretArmored: string }>({
    type: 'exportSecretKey',
    account_jid: ALICE_JID,
    passphrase,
  })
  const aliceK1PublicBase64 = Buffer.from(aliceK1.publicArmored, 'utf8').toString('base64')

  // 2. Connect Bob on a mock XMPP server serving Alice's K1 PEP pubkey, send real OX message.
  const bobServer = new MockXmppWebSocketServer({
    domain: DOMAIN,
    boundJid: BOB_BOUND,
    roster: [{ jid: ALICE_JID, name: 'Alice', subscription: 'both' }],
    onIq: (iqXml, id, reply) => {
      if (iqXml.includes('urn:xmpp:openpgp:0:public-keys') && iqXml.includes(ALICE_JID)) {
        if (iqXml.includes(`urn:xmpp:openpgp:0:public-keys:${aliceK1.fingerprint}`)) {
          reply(
            `<iq type="result" from="${ALICE_JID}" id="${escapeXml(id)}">` +
              `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
              `<items node="urn:xmpp:openpgp:0:public-keys:${aliceK1.fingerprint}">` +
              `<item id="2026-01-01T00:00:00Z">` +
              `<pubkey xmlns="urn:xmpp:openpgp:0"><data>${aliceK1PublicBase64}</data></pubkey>` +
              `</item></items></pubsub></iq>`,
          )
          return true
        }
        reply(
          `<iq type="result" from="${ALICE_JID}" id="${escapeXml(id)}">` +
            `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
            `<items node="urn:xmpp:openpgp:0:public-keys">` +
            `<item id="current">` +
            `<public-keys-list xmlns="urn:xmpp:openpgp:0">` +
            `<pubkey-metadata v4-fingerprint="${aliceK1.fingerprint}" date="2026-01-01T00:00:00Z"/>` +
            `</public-keys-list></item></items></pubsub></iq>`,
        )
        return true
      }
      return false
    },
  })
  bobServer.install()
  try {
    const bobBridge = new DirectWasmCoreBridge()
    cleanup.push(() => bobBridge.dispose())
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
      publish: false,
    })
    await bobBridge.dispatch({
      type: 'discoverPeerKeys',
      account_jid: BOB_JID,
      peer_jid: ALICE_JID,
    })
    const beforeCount = bobServer.sentStanzas.length
    const sent = await bobBridge.dispatch<{ id: string }>({
      type: 'sendMessage',
      account_jid: BOB_JID,
      to: ALICE_JID,
      body: plaintextBody,
      is_groupchat: false,
      encrypt: true,
    })
    const oxStanza = bobServer.sentStanzas
      .slice(beforeCount)
      .find(s => s.includes('<openpgp') && s.includes('urn:xmpp:openpgp:0'))
    if (!oxStanza) {
      throw new Error('Expected Bob WASM instance to send a real XEP-0373 <openpgp> stanza')
    }
    // Rewrite outer `from` to Bob's full JID just as the XMPP server stamps on delivery to Alice.
    const wireMessageXml = oxStanza.replace(
      /<message\b/,
      `<message from="${BOB_BOUND}"`,
    )
    return {
      aliceK1SecretArmored: exported.secretArmored,
      aliceK1Fingerprint: aliceK1.fingerprint,
      bobPublicBase64: Buffer.from(bobKey.publicArmored, 'utf8').toString('base64'),
      bobFingerprint: bobKey.fingerprint,
      wireMessageXml,
      messageId: sent.id,
    }
  } finally {
    bobServer.uninstall()
  }
}

describe('Real WASM + fake-indexeddb Key Import, Cache Convergence & MAM E2E Suite', () => {
  const originalResizeObserver = globalThis.ResizeObserver
  const originalMatchMedia = window.matchMedia
  const originalGetBoundingClientRect = HTMLElement.prototype.getBoundingClientRect
  const originalClientWidthDesc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'clientWidth')
  const originalClientHeightDesc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'clientHeight')
  const originalOffsetWidthDesc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetWidth')
  const originalOffsetHeightDesc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetHeight')
  let activeCleanup: Array<() => void> = []

  beforeEach(async () => {
    activeCleanup = []
    localStorage.clear()
    setSecurityAccount(ALICE_JID)
    webPassphraseSession(ALICE_JID).clear()
    // Reset fake-indexeddb cleanly between tests so no cached rows leak across scenarios.
    globalThis.indexedDB = new IDBFactory()
    await clearAllMessages(ALICE_JID).catch(() => {})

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
        this.cb(
          [
            {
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
              } as DOMRectReadOnly,
              borderBoxSize: [],
              contentBoxSize: [],
              devicePixelContentBoxSize: [],
            },
          ],
          this as unknown as ResizeObserver,
        )
      }
      unobserve() {}
      disconnect() {}
    }

    window.matchMedia = vi.fn().mockImplementation((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    }))
  })

  afterEach(() => {
    for (const fn of activeCleanup.reverse()) {
      try {
        fn()
      } catch {
        // best-effort cleanup
      }
    }
    activeCleanup = []
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(false, ALICE_JID)
    setSecurityAccount(undefined)
    webPassphraseSession(ALICE_JID).clear()
    globalThis.ResizeObserver = originalResizeObserver
    window.matchMedia = originalMatchMedia
    HTMLElement.prototype.getBoundingClientRect = originalGetBoundingClientRect
    if (originalClientWidthDesc) Object.defineProperty(HTMLElement.prototype, 'clientWidth', originalClientWidthDesc)
    if (originalClientHeightDesc) Object.defineProperty(HTMLElement.prototype, 'clientHeight', originalClientHeightDesc)
    if (originalOffsetWidthDesc) Object.defineProperty(HTMLElement.prototype, 'offsetWidth', originalOffsetWidthDesc)
    if (originalOffsetHeightDesc) Object.defineProperty(HTMLElement.prototype, 'offsetHeight', originalOffsetHeightDesc)
  })

  it(
    'REAL WASM + fake-indexeddb + ChatView: importing primary key while navigated away to Settings auto-decrypts stored OX message and persists across activateConversation()',
    async () => {
      const secretText = 'Top secret message sent before Alice imported K1!'
      const passphrase = 'alice-real-import-pass'
      const fixture = await produceRealEncryptedWireStanza(secretText, passphrase, activeCleanup)

      const aliceServer = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
        onIq: (iqXml, id, reply) => {
          if (iqXml.includes('urn:xmpp:openpgp:0:public-keys') && iqXml.includes(BOB_JID)) {
            if (iqXml.includes(`urn:xmpp:openpgp:0:public-keys:${fixture.bobFingerprint}`)) {
              reply(
                `<iq type="result" from="${BOB_JID}" id="${escapeXml(id)}">` +
                  `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                  `<items node="urn:xmpp:openpgp:0:public-keys:${fixture.bobFingerprint}">` +
                  `<item id="2026-01-01T00:00:00Z">` +
                  `<pubkey xmlns="urn:xmpp:openpgp:0"><data>${fixture.bobPublicBase64}</data></pubkey>` +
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
                `<pubkey-metadata v4-fingerprint="${fixture.bobFingerprint}" date="2026-01-01T00:00:00Z"/>` +
                `</public-keys-list></item></items></pubsub></iq>`,
            )
            return true
          }
          return false
        },
      })
      aliceServer.install()
      activeCleanup.push(() => aliceServer.uninstall())

      const aliceBridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => aliceBridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge: aliceBridge,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => adapter.destroy())

      useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, ALICE_JID)
      useEncryptionSettingsStore.getState().notifyPluginRegistered(ALICE_JID)
      webPassphraseSession(ALICE_JID).set('active-session-pass')
      await adapter.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
        resource: 'desktop',
      })
      // Discover Bob's public key so signature verifies once K1 is imported.
      await aliceBridge.dispatch({
        type: 'discoverPeerKeys',
        account_jid: ALICE_JID,
        peer_jid: BOB_JID,
      })

      // Step 1: Bob's real OX message arrives BEFORE Alice has any local key.
      aliceServer.injectStanza(fixture.wireMessageXml)

      await waitFor(async () => {
        const cached = await getMessages('chat', BOB_JID, undefined, ALICE_JID)
        expect(cached.some(m => m.id === fixture.messageId)).toBe(true)
      })
      const cachedBefore = await getMessages('chat', BOB_JID, undefined, ALICE_JID)
      const lockedCached = cachedBefore.find(m => m.id === fixture.messageId)
      expect(lockedCached?.contentAvailability).toEqual({ state: 'failed', reason: 'key-unavailable' })
      expect(lockedCached?.encryptedPayload).toBeTruthy()

      // Step 2: Alice opens Bob's conversation in real <ChatView /> and sees the placeholder.
      await act(async () => {
        await adapter.sdkStores.chat.getState().activateConversation(BOB_JID)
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

      await waitFor(() => {
        const row = container.querySelector(`[data-message-id="${fixture.messageId}"]`)
        expect(row).not.toBeNull()
        expect(row?.textContent).toContain('chat.encryption.couldNotDecryptKeyUnavailable')
      })

      // Step 3: Alice navigates away to Settings -> OpenPGP, deactivating Bob's conversation
      // and evicting its resident messages array (the exact real-world regression path!).
      act(() => {
        adapter.sdkStores.chat.getState().setActiveConversation(null)
      })
      expect(adapter.sdkStores.chat.getState().messages.get(BOB_JID) ?? []).toEqual([])

      // Step 4: Alice imports her real OpenPGP secret key via CoreBridge (NO manual event injection!).
      await act(async () => {
        await adapter.e2ee.openpgpPlugin.importKeyFromFile(fixture.aliceK1SecretArmored, passphrase)
      })

      // Step 5: While STILL on Settings (Bob deactivated), both sidebar preview AND IndexedDB
      // messageCache must already be updated to the decrypted plaintext!
      await waitFor(async () => {
        const preview = adapter.sdkStores.chat.getState().conversationMeta.get(BOB_JID)?.lastMessage
        expect(preview?.body).toBe(secretText)
        expect(preview?.contentAvailability).toEqual({ state: 'ready' })
        expect(preview?.encryptedPayload).toBeUndefined()

        const cachedAfter = await getMessages('chat', BOB_JID, undefined, ALICE_JID)
        const decRow = cachedAfter.find(m => m.id === fixture.messageId)
        expect(decRow?.body).toBe(secretText)
        expect(decRow?.contentAvailability).toEqual({ state: 'ready' })
        expect(decRow?.encryptedPayload).toBeUndefined()
      })

      // Step 6: Alice returns from Settings to Bob's conversation (hydrating from fake-indexeddb!)
      // and real <ChatView /> renders the decrypted plaintext with ZERO key-unavailable placeholder!
      await act(async () => {
        await adapter.sdkStores.chat.getState().activateConversation(BOB_JID)
      })
      await waitFor(() => {
        const row = container.querySelector(`[data-message-id="${fixture.messageId}"]`)
        expect(row).not.toBeNull()
        expect(row?.textContent).toContain(secretText)
        expect(row?.textContent).not.toContain('chat.encryption.couldNotDecryptKeyUnavailable')
      })
    },
    30_000,
  )

  it(
    'REAL WASM + fake-indexeddb + ChatView: importing old key K1 as decrypt-only secondary key (when primary K2 already exists) auto-decrypts stored OX message across Settings navigation',
    async () => {
      const secretText = 'Archived secret encrypted to old key K1!'
      const passphrase = 'alice-secondary-pass'
      const fixture = await produceRealEncryptedWireStanza(secretText, passphrase, activeCleanup)

      const aliceServer = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
        onIq: (iqXml, id, reply) => {
          if (iqXml.includes('urn:xmpp:openpgp:0:public-keys') && iqXml.includes(BOB_JID)) {
            if (iqXml.includes(`urn:xmpp:openpgp:0:public-keys:${fixture.bobFingerprint}`)) {
              reply(
                `<iq type="result" from="${BOB_JID}" id="${escapeXml(id)}">` +
                  `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                  `<items node="urn:xmpp:openpgp:0:public-keys:${fixture.bobFingerprint}">` +
                  `<item id="2026-01-01T00:00:00Z">` +
                  `<pubkey xmlns="urn:xmpp:openpgp:0"><data>${fixture.bobPublicBase64}</data></pubkey>` +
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
                `<pubkey-metadata v4-fingerprint="${fixture.bobFingerprint}" date="2026-01-01T00:00:00Z"/>` +
                `</public-keys-list></item></items></pubsub></iq>`,
            )
            return true
          }
          return false
        },
      })
      aliceServer.install()
      activeCleanup.push(() => aliceServer.uninstall())

      const aliceBridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => aliceBridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge: aliceBridge,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => adapter.destroy())

      useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, ALICE_JID)
      useEncryptionSettingsStore.getState().notifyPluginRegistered(ALICE_JID)
      webPassphraseSession(ALICE_JID).set('active-session-pass')
      await adapter.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
        resource: 'desktop',
      })
      // Device ALREADY has a different primary key K2 (matches OpenPgpSettings decrypt-only path!).
      await aliceBridge.dispatch({
        type: 'generateOrUpgradeKey',
        account_jid: ALICE_JID,
        profile: 'v4-cv25519',
        passphrase: 'device-k2-pass',
        publish: false,
      })
      await aliceBridge.dispatch({
        type: 'discoverPeerKeys',
        account_jid: ALICE_JID,
        peer_jid: BOB_JID,
      })

      aliceServer.injectStanza(fixture.wireMessageXml)
      await waitFor(async () => {
        const cached = await getMessages('chat', BOB_JID, undefined, ALICE_JID)
        expect(cached.some(m => m.id === fixture.messageId)).toBe(true)
      })

      // Open chat -> see key-unavailable -> leave to Settings -> import K1 as decrypt-only -> return!
      await act(async () => {
        await adapter.sdkStores.chat.getState().activateConversation(BOB_JID)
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
      await waitFor(() => {
        expect(container.querySelector(`[data-message-id="${fixture.messageId}"]`)?.textContent)
          .toContain('chat.encryption.couldNotDecryptKeyUnavailable')
      })

      act(() => {
        adapter.sdkStores.chat.getState().setActiveConversation(null)
      })
      await act(async () => {
        const added = await adapter.e2ee.openpgpPlugin.importDecryptOnlyKey(
          fixture.aliceK1SecretArmored,
          passphrase,
        )
        expect(added.some(k => k.fingerprint.toUpperCase() === fixture.aliceK1Fingerprint.toUpperCase())).toBe(true)
      })

      await waitFor(async () => {
        const cachedAfter = await getMessages('chat', BOB_JID, undefined, ALICE_JID)
        const decRow = cachedAfter.find(m => m.id === fixture.messageId)
        expect(decRow?.body).toBe(secretText)
        expect(decRow?.encryptedPayload).toBeUndefined()
      })

      await act(async () => {
        await adapter.sdkStores.chat.getState().activateConversation(BOB_JID)
      })
      await waitFor(() => {
        const row = container.querySelector(`[data-message-id="${fixture.messageId}"]`)
        expect(row?.textContent).toContain(secretText)
        expect(row?.textContent).not.toContain('chat.encryption.couldNotDecryptKeyUnavailable')
      })
    },
    30_000,
  )

  it(
    'Forward-compatibility: heals pre-existing legacy stale key-unavailable IndexedDB rows for BOTH 1:1 chat and MUC room on snapshot rehydration and survives deactivate/activate',
    async () => {
      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge,
        accountJid: ALICE_JID,
      })
      activeCleanup.push(() => adapter.destroy())

      // Seed fake-indexeddb with STALE key-unavailable rows left behind by an older version!
      await saveMessagesForScope(
        'chat',
        ALICE_JID,
        [
          {
            type: 'chat',
            id: 'legacy-dm-1',
            stanzaId: 'sid-legacy-dm-1',
            originId: undefined,
            conversationId: BOB_JID,
            from: BOB_JID,
            body: '[Encrypted OpenPGP message could not be decrypted]',
            timestamp: new Date(1_700_000_000_000),
            isOutgoing: false,
            encryptedPayload: '<openpgp xmlns="urn:xmpp:openpgp:0">stale</openpgp>',
            contentAvailability: { state: 'failed', reason: 'key-unavailable' },
            securityContext: {
              protocolId: 'openpgp',
              trust: 'rejected',
              failureReason: 'key-unavailable',
            },
          },
        ],
      )
      await saveMessagesForScope(
        'room',
        ALICE_JID,
        [
          {
            type: 'groupchat',
            id: 'legacy-rm-1',
            stanzaId: 'sid-legacy-rm-1',
            originId: undefined,
            occupantId: undefined,
            roomJid: ROOM_JID,
            from: `${ROOM_JID}/bob`,
            nick: 'bob',
            body: '[Encrypted OpenPGP message could not be decrypted]',
            timestamp: new Date(1_700_000_000_000),
            isOutgoing: false,
            encryptedPayload: '<openpgp xmlns="urn:xmpp:openpgp:0">stale-room</openpgp>',
            contentAvailability: { state: 'failed', reason: 'key-unavailable' },
            securityContext: {
              protocolId: 'openpgp',
              trust: 'rejected',
              failureReason: 'key-unavailable',
            },
          },
        ],
      )

      const dmDecrypted: MessageRecord = {
        id: 'legacy-dm-1',
        account_jid: ALICE_JID,
        conversation_jid: BOB_JID,
        stanza_id: 'sid-legacy-dm-1',
        origin_id: null,
        sender_jid: BOB_JID,
        sender_nick: null,
        occupant_id: null,
        outgoing: false,
        body: 'Healed DM from Rust SQLite',
        timestamp_ms: 1_700_000_000_000,
        edited_at_ms: null,
        retracted: false,
        reply_to_id: null,
        reply_to_sender: null,
        attachments: [],
        reactions: [],
        security: {
          protocol_id: 'openpgp',
          trust: 'verified',
          fingerprint: 'ABCD1234',
          notes: [],
          decrypted_with_pqc: true,
        },
        delivery_state: 'delivered',
        raw_xml: null,
      }
      const rmDecrypted: MessageRecord = {
        ...dmDecrypted,
        id: 'legacy-rm-1',
        conversation_jid: ROOM_JID,
        stanza_id: 'sid-legacy-rm-1',
        sender_jid: `${ROOM_JID}/bob`,
        sender_nick: 'bob',
        body: 'Healed Room from Rust SQLite',
      }

      const snapshot: AccountSnapshot = {
        accountJid: ALICE_JID,
        boundJid: ALICE_BOUND,
        status: { state: 'connected' },
        conversations: [
          {
            account_jid: ALICE_JID,
            jid: BOB_JID,
            kind: 'chat',
            name: 'Bob',
            avatar_hash: null,
            last_message_id: 'legacy-dm-1',
            last_message_preview: 'Healed DM from Rust SQLite',
            last_message_at: 1_700_000_000_000,
            unread_count: 0,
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
          {
            account_jid: ALICE_JID,
            jid: ROOM_JID,
            kind: 'groupchat',
            name: 'Team',
            avatar_hash: null,
            last_message_id: 'legacy-rm-1',
            last_message_preview: 'Healed Room from Rust SQLite',
            last_message_at: 1_700_000_000_000,
            unread_count: 0,
            mention_count: 0,
            pinned: false,
            muted: false,
            archived: false,
            room_require_openpgp: false,
            draft_text: null,
            isPqcPinned: false,
            peerHasPqc: false,
            occupantCount: 2,
          },
        ],
        recentMessages: {
          [BOB_JID]: [dmDecrypted],
          [ROOM_JID]: [rmDecrypted],
        },
        roster: [],
        bookmarks: [],
        blockedJids: [],
        joinedMucs: { [ROOM_JID]: 'alice' },
        peerKeys: {},
        openpgp: {
          hasKey: true,
          secondaryKeys: [],
          trustVerdict: { status: 'sealed' },
          publishedOnServer: true,
          pqcPinnedPeers: [],
        },
        unreadTotal: 0,
      }

      // Hydrate snapshot from Rust SQLite -> must heal stale IndexedDB rows!
      projectSnapshotToSdkStores(snapshot, adapter.sdkStores)

      await waitFor(async () => {
        const dmCache = await getMessages('chat', BOB_JID, undefined, ALICE_JID)
        expect(dmCache.find(m => m.id === 'legacy-dm-1')?.body).toBe('Healed DM from Rust SQLite')
        expect(dmCache.find(m => m.id === 'legacy-dm-1')?.encryptedPayload).toBeUndefined()

        const rmCache = await getMessages('room', ROOM_JID, undefined, ALICE_JID)
        expect(rmCache.find(m => m.id === 'legacy-rm-1')?.body).toBe('Healed Room from Rust SQLite')
        expect(rmCache.find(m => m.id === 'legacy-rm-1')?.encryptedPayload).toBeUndefined()
      })

      // Switch away (evict resident memory) and re-activate from IndexedDB -> NEVER resurrects stale placeholder!
      adapter.sdkStores.chat.getState().setActiveConversation(BOB_JID)
      adapter.sdkStores.chat.getState().setActiveConversation(null)
      await adapter.sdkStores.chat.getState().activateConversation(BOB_JID)
      const dmLoaded = adapter.sdkStores.chat.getState().messages.get(BOB_JID)?.find(m => m.id === 'legacy-dm-1')
      expect(dmLoaded?.body).toBe('Healed DM from Rust SQLite')
      expect(dmLoaded?.encryptedPayload).toBeUndefined()

      adapter.sdkStores.room.getState().setActiveRoom(ROOM_JID)
      adapter.sdkStores.room.getState().setActiveRoom(null)
      await adapter.sdkStores.room.getState().activateRoom(ROOM_JID)
      const rmLoaded = adapter.sdkStores.room.getState().messages.get(ROOM_JID)?.find(m => m.id === 'legacy-rm-1')
      expect(rmLoaded?.body).toBe('Healed Room from Rust SQLite')
      expect(rmLoaded?.encryptedPayload).toBeUndefined()
    },
    20_000,
  )

  it(
    'Non-resident MUC room messageUpdated + messageDeleted (deferred encrypted reaction placeholder) persist to real fake-indexeddb and survive activateRoom()',
    async () => {
      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge,
        accountJid: ALICE_JID,
      })
      activeCleanup.push(() => adapter.destroy())

      adapter.sdkStores.room.getState().addRoom({
        jid: ROOM_JID,
        name: 'Team',
        nickname: 'alice',
        occupants: new Map(),
        joined: true,
        isBookmarked: true,
        unreadCount: 0,
        mentionsCount: 0,
        typingUsers: new Set(),
      })

      const lockedSec = {
        protocol_id: 'openpgp',
        trust: 'rejected' as const,
        fingerprint: null,
        notes: ['no local OpenPGP secret keys available for decryption'],
        decrypted_with_pqc: false,
      }
      const unlockedSec = {
        protocol_id: 'openpgp',
        trust: 'verified' as const,
        fingerprint: 'ABCD1234',
        notes: [],
        decrypted_with_pqc: true,
      }

      const msg1: MessageRecord = {
        id: 'rm-msg-1',
        account_jid: ALICE_JID,
        conversation_jid: ROOM_JID,
        stanza_id: 'rsid-1',
        origin_id: null,
        sender_jid: `${ROOM_JID}/bob`,
        sender_nick: 'bob',
        occupant_id: null,
        outgoing: false,
        body: '[Encrypted OpenPGP message could not be decrypted]',
        timestamp_ms: 1_700_000_001_000,
        edited_at_ms: null,
        retracted: false,
        reply_to_id: null,
        reply_to_sender: null,
        attachments: [],
        reactions: [],
        security: lockedSec,
        delivery_state: 'delivered',
        raw_xml: null,
      }
      const reactionPlaceholder: MessageRecord = {
        ...msg1,
        id: 'rm-react-placeholder',
        stanza_id: 'rsid-2',
        timestamp_ms: 1_700_000_002_000,
      }

      applyEventToSdkStores({ type: 'messageReceived', account_jid: ALICE_JID, message: msg1 }, adapter.sdkStores, ALICE_JID)
      applyEventToSdkStores({ type: 'messageReceived', account_jid: ALICE_JID, message: reactionPlaceholder }, adapter.sdkStores, ALICE_JID)

      await waitFor(async () => {
        const cached = await getMessages('room', ROOM_JID, undefined, ALICE_JID)
        expect(cached.length).toBe(2)
      })

      // Leave room to Settings (evicts resident room messages)
      adapter.sdkStores.room.getState().setActiveRoom(ROOM_JID)
      adapter.sdkStores.room.getState().setActiveRoom(null)

      // Rust Core redecrypt upgrades msg1 and deletes the reaction placeholder while room is non-resident
      applyEventToSdkStores(
        {
          type: 'messageUpdated',
          account_jid: ALICE_JID,
          conversation_jid: ROOM_JID,
          message: { ...msg1, body: 'Decrypted room body', security: unlockedSec },
        },
        adapter.sdkStores,
        ALICE_JID,
      )
      applyEventToSdkStores(
        {
          type: 'messageDeleted',
          account_jid: ALICE_JID,
          conversation_jid: ROOM_JID,
          message_id: 'rm-react-placeholder',
        },
        adapter.sdkStores,
        ALICE_JID,
      )

      await waitFor(async () => {
        const cached = await getMessages('room', ROOM_JID, undefined, ALICE_JID)
        expect(cached.map(m => m.id)).toEqual(['rm-msg-1'])
        expect(cached[0]?.body).toBe('Decrypted room body')
        expect(cached[0]?.encryptedPayload).toBeUndefined()
      })

      // Return to room -> hydrates from fake-indexeddb cleanly with zero ghost placeholder!
      await adapter.sdkStores.room.getState().activateRoom(ROOM_JID)
      const resident = adapter.sdkStores.room.getState().messages.get(ROOM_JID) ?? []
      expect(resident.map(m => m.id)).toEqual(['rm-msg-1'])
      expect(resident[0]?.body).toBe('Decrypted room body')
      expect(resident[0]?.contentAvailability).toEqual({ state: 'ready' })
    },
    20_000,
  )

  it(
    'End-to-end MAM scroll-back marks isHistoryComplete=true and persists older messages across deactivate/activate in real fake-indexeddb',
    async () => {
      const server = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
        onIq: (iqXml, id, reply) => {
          if (iqXml.includes('urn:xmpp:mam:2')) {
            // Return an empty complete page so Rust Core reports complete=true cleanly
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
        resource: 'desktop',
      })

      server.injectStanza(
        `<message from="${BOB_BOUND}" to="${ALICE_BOUND}" type="chat" id="mam-m1">` +
          `<body>Only message in history</body>` +
          `<stanza-id xmlns="urn:xmpp:sid:0" id="sid-mam-1" by="${ALICE_JID}"/>` +
          `</message>`,
      )
      await waitFor(async () => {
        const cached = await getMessages('chat', BOB_JID, undefined, ALICE_JID)
        expect(cached.some(m => m.id === 'mam-m1')).toBe(true)
      })

      await adapter.sdkStores.chat.getState().activateConversation(BOB_JID)
      expect(adapter.sdkStores.chat.getState().getMAMQueryState(BOB_JID).isHistoryComplete).toBe(false)

      await adapter.messages.queryMAM({ with: BOB_JID, before: 'sid-mam-1' })
      expect(adapter.sdkStores.chat.getState().getMAMQueryState(BOB_JID).isHistoryComplete).toBe(true)
    },
    20_000,
  )

  it(
    'REAL WASM + fake-indexeddb + ChatView: importing a XEP-0373 backup file (BEGIN PGP MESSAGE) with a legacy pre-0.17.2 NFKD passphrase as decrypt-only secondary key across Settings auto-decrypts stored OX message',
    async () => {
      const secretText = 'Legacy NFKD backup secret decrypted across Settings!'
      // Pre-0.17.2 normalized form stored in the encrypted backup envelope:
      const legacyNormalizedPass = 'my legacy pass'
      // What the user actually types (mixed case + extra spaces + full-width space U+3000):
      const userTypedPass = 'My   Legacy\u3000Pass'

      // 1. Generate Alice K1, create a real XEP-0373 armored backup (`BEGIN PGP MESSAGE`) encrypted
      //    under the pre-0.17.2 NFKD-normalized passphrase, and have Bob encrypt a real OX message to K1.
      const aliceKeyGen = new DirectWasmCoreBridge()
      activeCleanup.push(() => aliceKeyGen.dispose())
      await aliceKeyGen.init()
      await aliceKeyGen.dispatch({
        type: 'addAccount',
        config: {
          jid: ALICE_JID,
          password: 'alice-secret',
          wsUrl: WS_URL,
          transportMode: 'webSocket',
          autoConnect: false,
        },
      })
      const aliceK1 = await aliceKeyGen.dispatch<{ fingerprint: string; publicArmored: string }>({
        type: 'generateOrUpgradeKey',
        account_jid: ALICE_JID,
        profile: 'v4-cv25519',
        passphrase: legacyNormalizedPass,
        publish: false,
      })
      const backupRes = await aliceKeyGen.dispatch<{ armored?: string }>({
        type: 'createBackup',
        account_jid: ALICE_JID,
        passphrase: legacyNormalizedPass,
        destination: 'armored',
      })
      expect(backupRes.armored).toContain('BEGIN PGP MESSAGE')
      const aliceK1PublicBase64 = Buffer.from(aliceK1.publicArmored, 'utf8').toString('base64')

      const bobServer = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: BOB_BOUND,
        roster: [{ jid: ALICE_JID, name: 'Alice', subscription: 'both' }],
        onIq: (iqXml, id, reply) => {
          if (iqXml.includes('urn:xmpp:openpgp:0:public-keys') && iqXml.includes(ALICE_JID)) {
            if (iqXml.includes(`urn:xmpp:openpgp:0:public-keys:${aliceK1.fingerprint}`)) {
              reply(
                `<iq type="result" from="${ALICE_JID}" id="${escapeXml(id)}">` +
                  `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                  `<items node="urn:xmpp:openpgp:0:public-keys:${aliceK1.fingerprint}">` +
                  `<item id="2026-01-01T00:00:00Z">` +
                  `<pubkey xmlns="urn:xmpp:openpgp:0"><data>${aliceK1PublicBase64}</data></pubkey>` +
                  `</item></items></pubsub></iq>`,
              )
              return true
            }
            reply(
              `<iq type="result" from="${ALICE_JID}" id="${escapeXml(id)}">` +
                `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                `<items node="urn:xmpp:openpgp:0:public-keys">` +
                `<item id="current">` +
                `<public-keys-list xmlns="urn:xmpp:openpgp:0">` +
                `<pubkey-metadata v4-fingerprint="${aliceK1.fingerprint}" date="2026-01-01T00:00:00Z"/>` +
                `</public-keys-list></item></items></pubsub></iq>`,
            )
            return true
          }
          return false
        },
      })
      bobServer.install()
      let wireMessageXml = ''
      let messageId = ''
      let bobFingerprint = ''
      let bobPublicBase64 = ''
      try {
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
          publish: false,
        })
        bobFingerprint = bobKey.fingerprint
        bobPublicBase64 = Buffer.from(bobKey.publicArmored, 'utf8').toString('base64')
        await bobBridge.dispatch({
          type: 'discoverPeerKeys',
          account_jid: BOB_JID,
          peer_jid: ALICE_JID,
        })
        const beforeCount = bobServer.sentStanzas.length
        const sent = await bobBridge.dispatch<{ id: string }>({
          type: 'sendMessage',
          account_jid: BOB_JID,
          to: ALICE_JID,
          body: secretText,
          is_groupchat: false,
          encrypt: true,
        })
        messageId = sent.id
        const oxStanza = bobServer.sentStanzas
          .slice(beforeCount)
          .find(s => s.includes('<openpgp') && s.includes('urn:xmpp:openpgp:0'))
        expect(oxStanza).toBeTruthy()
        wireMessageXml = oxStanza!.replace(/<message\b/, `<message from="${BOB_BOUND}"`)
      } finally {
        bobServer.uninstall()
      }

      // 2. Alice connects with a different primary key K2 on device, receives Bob's OX message,
      //    navigates to Settings, imports the BEGIN PGP MESSAGE backup using the raw user-typed
      //    legacy NFKD passphrase via importDecryptOnlyKey, and returns to Bob's ChatView.
      const aliceServer = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
        onIq: (iqXml, id, reply) => {
          if (iqXml.includes('urn:xmpp:openpgp:0:public-keys') && iqXml.includes(BOB_JID)) {
            if (iqXml.includes(`urn:xmpp:openpgp:0:public-keys:${bobFingerprint}`)) {
              reply(
                `<iq type="result" from="${BOB_JID}" id="${escapeXml(id)}">` +
                  `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                  `<items node="urn:xmpp:openpgp:0:public-keys:${bobFingerprint}">` +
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
                `<pubkey-metadata v4-fingerprint="${bobFingerprint}" date="2026-01-01T00:00:00Z"/>` +
                `</public-keys-list></item></items></pubsub></iq>`,
            )
            return true
          }
          return false
        },
      })
      aliceServer.install()
      activeCleanup.push(() => aliceServer.uninstall())

      const aliceBridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => aliceBridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge: aliceBridge,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => adapter.destroy())

      useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, ALICE_JID)
      useEncryptionSettingsStore.getState().notifyPluginRegistered(ALICE_JID)
      webPassphraseSession(ALICE_JID).set('device-k2-pass')
      await adapter.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
        resource: 'desktop',
      })
      await aliceBridge.dispatch({
        type: 'generateOrUpgradeKey',
        account_jid: ALICE_JID,
        profile: 'v4-cv25519',
        passphrase: 'device-k2-pass',
        publish: false,
      })
      await aliceBridge.dispatch({
        type: 'discoverPeerKeys',
        account_jid: ALICE_JID,
        peer_jid: BOB_JID,
      })

      aliceServer.injectStanza(wireMessageXml)
      await waitFor(async () => {
        const cached = await getMessages('chat', BOB_JID, undefined, ALICE_JID)
        expect(cached.some(m => m.id === messageId)).toBe(true)
      })

      await act(async () => {
        await adapter.sdkStores.chat.getState().activateConversation(BOB_JID)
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
      await waitFor(() => {
        expect(container.querySelector(`[data-message-id="${messageId}"]`)?.textContent)
          .toContain('chat.encryption.couldNotDecryptKeyUnavailable')
      })

      // Navigate to Settings -> import XEP-0373 backup with un-normalized legacy NFKD passphrase!
      act(() => {
        adapter.sdkStores.chat.getState().setActiveConversation(null)
      })
      await act(async () => {
        const added = await adapter.e2ee.openpgpPlugin.importDecryptOnlyKey(
          backupRes.armored!,
          userTypedPass,
        )
        expect(added.some(k => k.fingerprint.toUpperCase() === aliceK1.fingerprint.toUpperCase())).toBe(true)
      })

      await waitFor(async () => {
        const cachedAfter = await getMessages('chat', BOB_JID, undefined, ALICE_JID)
        const decRow = cachedAfter.find(m => m.id === messageId)
        expect(decRow?.body).toBe(secretText)
        expect(decRow?.encryptedPayload).toBeUndefined()
      })

      await act(async () => {
        await adapter.sdkStores.chat.getState().activateConversation(BOB_JID)
      })
      await waitFor(() => {
        const row = container.querySelector(`[data-message-id="${messageId}"]`)
        expect(row?.textContent).toContain(secretText)
        expect(row?.textContent).not.toContain('chat.encryption.couldNotDecryptKeyUnavailable')
      })
    },
    30_000,
  )

  it(
    'REAL WASM + fake-indexeddb + ChatView: deferred encrypted edit + reaction arriving before key import converge on Settings key import and delete placeholder rows from IndexedDB',
    async () => {
      const originalText = 'Initial encrypted draft'
      const editedText = 'Edited encrypted final message'
      const passphrase = 'deferred-converge-pass'

      // 1. Generate Alice K1 & send encrypted message + encrypted edit + encrypted reaction from Bob.
      const aliceKeyGen = new DirectWasmCoreBridge()
      activeCleanup.push(() => aliceKeyGen.dispose())
      await aliceKeyGen.init()
      await aliceKeyGen.dispatch({
        type: 'addAccount',
        config: {
          jid: ALICE_JID,
          password: 'alice-secret',
          wsUrl: WS_URL,
          transportMode: 'webSocket',
          autoConnect: false,
        },
      })
      const aliceK1 = await aliceKeyGen.dispatch<{ fingerprint: string; publicArmored: string }>({
        type: 'generateOrUpgradeKey',
        account_jid: ALICE_JID,
        profile: 'v4-cv25519',
        passphrase,
        publish: false,
      })
      const exported = await aliceKeyGen.dispatch<{ secretArmored: string }>({
        type: 'exportSecretKey',
        account_jid: ALICE_JID,
        passphrase,
      })
      const aliceK1PublicBase64 = Buffer.from(aliceK1.publicArmored, 'utf8').toString('base64')

      const bobServer = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: BOB_BOUND,
        roster: [{ jid: ALICE_JID, name: 'Alice', subscription: 'both' }],
        onIq: (iqXml, id, reply) => {
          if (iqXml.includes('urn:xmpp:openpgp:0:public-keys') && iqXml.includes(ALICE_JID)) {
            if (iqXml.includes(`urn:xmpp:openpgp:0:public-keys:${aliceK1.fingerprint}`)) {
              reply(
                `<iq type="result" from="${ALICE_JID}" id="${escapeXml(id)}">` +
                  `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                  `<items node="urn:xmpp:openpgp:0:public-keys:${aliceK1.fingerprint}">` +
                  `<item id="2026-01-01T00:00:00Z">` +
                  `<pubkey xmlns="urn:xmpp:openpgp:0"><data>${aliceK1PublicBase64}</data></pubkey>` +
                  `</item></items></pubsub></iq>`,
              )
              return true
            }
            reply(
              `<iq type="result" from="${ALICE_JID}" id="${escapeXml(id)}">` +
                `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                `<items node="urn:xmpp:openpgp:0:public-keys">` +
                `<item id="current">` +
                `<public-keys-list xmlns="urn:xmpp:openpgp:0">` +
                `<pubkey-metadata v4-fingerprint="${aliceK1.fingerprint}" date="2026-01-01T00:00:00Z"/>` +
                `</public-keys-list></item></items></pubsub></iq>`,
            )
            return true
          }
          return false
        },
      })
      bobServer.install()
      const wireStanzas: string[] = []
      let baseMessageId = ''
      let bobFingerprint = ''
      let bobPublicBase64 = ''
      try {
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
          publish: false,
        })
        bobFingerprint = bobKey.fingerprint
        bobPublicBase64 = Buffer.from(bobKey.publicArmored, 'utf8').toString('base64')
        await bobBridge.dispatch({
          type: 'discoverPeerKeys',
          account_jid: BOB_JID,
          peer_jid: ALICE_JID,
        })

        const b0 = bobServer.sentStanzas.length
        const sent = await bobBridge.dispatch<{ id: string }>({
          type: 'sendMessage',
          account_jid: BOB_JID,
          to: ALICE_JID,
          body: originalText,
          is_groupchat: false,
          encrypt: true,
        })
        baseMessageId = sent.id
        const msgOx = bobServer.sentStanzas.slice(b0).find(s => s.includes('<openpgp'))
        expect(msgOx).toBeTruthy()
        wireStanzas.push(msgOx!.replace(/<message\b/, `<message from="${BOB_BOUND}"`))

        const b1 = bobServer.sentStanzas.length
        await bobBridge.dispatch({
          type: 'editMessage',
          account_jid: BOB_JID,
          to: ALICE_JID,
          target_id: baseMessageId,
          new_body: editedText,
          is_groupchat: false,
          encrypt: true,
        })
        const editOx = bobServer.sentStanzas.slice(b1).find(s => s.includes('<openpgp'))
        expect(editOx).toBeTruthy()
        wireStanzas.push(editOx!.replace(/<message\b/, `<message from="${BOB_BOUND}"`))

        const b2 = bobServer.sentStanzas.length
        await bobBridge.dispatch({
          type: 'sendReaction',
          account_jid: BOB_JID,
          to: ALICE_JID,
          target_id: baseMessageId,
          emojis: ['🔥'],
          is_groupchat: false,
          encrypt: true,
        })
        const reactOx = bobServer.sentStanzas.slice(b2).find(s => s.includes('<openpgp'))
        expect(reactOx).toBeTruthy()
        wireStanzas.push(reactOx!.replace(/<message\b/, `<message from="${BOB_BOUND}"`))
      } finally {
        bobServer.uninstall()
      }

      // 2. Alice receives all 3 encrypted stanzas BEFORE importing K1 -> all 3 become key-unavailable rows!
      const aliceServer = new MockXmppWebSocketServer({
        domain: DOMAIN,
        boundJid: ALICE_BOUND,
        roster: [{ jid: BOB_JID, name: 'Bob', subscription: 'both' }],
        onIq: (iqXml, id, reply) => {
          if (iqXml.includes('urn:xmpp:openpgp:0:public-keys') && iqXml.includes(BOB_JID)) {
            if (iqXml.includes(`urn:xmpp:openpgp:0:public-keys:${bobFingerprint}`)) {
              reply(
                `<iq type="result" from="${BOB_JID}" id="${escapeXml(id)}">` +
                  `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                  `<items node="urn:xmpp:openpgp:0:public-keys:${bobFingerprint}">` +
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
                `<pubkey-metadata v4-fingerprint="${bobFingerprint}" date="2026-01-01T00:00:00Z"/>` +
                `</public-keys-list></item></items></pubsub></iq>`,
            )
            return true
          }
          return false
        },
      })
      aliceServer.install()
      activeCleanup.push(() => aliceServer.uninstall())

      const aliceBridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => aliceBridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge: aliceBridge,
        accountJid: ALICE_JID,
        discoverWebSocket: async () => WS_URL,
      })
      activeCleanup.push(() => adapter.destroy())

      useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, ALICE_JID)
      useEncryptionSettingsStore.getState().notifyPluginRegistered(ALICE_JID)
      webPassphraseSession(ALICE_JID).set('active-session-pass')
      await adapter.connect({
        jid: ALICE_JID,
        password: 'alice-secret',
        server: WS_URL,
        resource: 'desktop',
      })
      await aliceBridge.dispatch({
        type: 'discoverPeerKeys',
        account_jid: ALICE_JID,
        peer_jid: BOB_JID,
      })

      for (const xml of wireStanzas) {
        aliceServer.injectStanza(xml)
      }
      await waitFor(async () => {
        const cached = await getMessages('chat', BOB_JID, undefined, ALICE_JID)
        expect(cached.length).toBe(3)
        expect(cached.every(m => m.contentAvailability?.state === 'failed')).toBe(true)
      })

      // Open Bob's chat -> leave to Settings -> import K1 -> return to Bob's chat!
      await act(async () => {
        await adapter.sdkStores.chat.getState().activateConversation(BOB_JID)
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
      await waitFor(() => {
        const distinctIds = new Set(
          Array.from(container.querySelectorAll('[data-message-id]')).map(el =>
            el.getAttribute('data-message-id'),
          ),
        )
        expect(distinctIds.size).toBe(3)
      })

      act(() => {
        adapter.sdkStores.chat.getState().setActiveConversation(null)
      })
      await act(async () => {
        await adapter.e2ee.openpgpPlugin.importKeyFromFile(exported.secretArmored, passphrase)
      })

      // IndexedDB must collapse from 3 placeholder rows down to 1 single edited+reacted row!
      await waitFor(async () => {
        const cachedAfter = await getMessages('chat', BOB_JID, undefined, ALICE_JID)
        expect(cachedAfter.length).toBe(1)
        expect(cachedAfter[0]?.id).toBe(baseMessageId)
        expect(cachedAfter[0]?.body).toBe(editedText)
        expect(cachedAfter[0]?.encryptedPayload).toBeUndefined()
        expect(cachedAfter[0]?.reactions?.['🔥']).toContain(BOB_JID)
      })

      // Return to ChatView -> renders 1 single message with edited body + fire reaction, ZERO placeholders!
      await act(async () => {
        await adapter.sdkStores.chat.getState().activateConversation(BOB_JID)
      })
      await waitFor(() => {
        const distinctIds = new Set(
          Array.from(container.querySelectorAll('[data-message-id]')).map(el =>
            el.getAttribute('data-message-id'),
          ),
        )
        expect(distinctIds.size).toBe(1)
        const row = container.querySelector(`[data-message-id="${baseMessageId}"]`)
        expect(row?.textContent).toContain(editedText)
        expect(row?.textContent).toContain('🔥')
        expect(row?.textContent).not.toContain('chat.encryption.couldNotDecryptKeyUnavailable')
      })
    },
    30_000,
  )

  it(
    'Deep-history forward-compatibility (>50 msgs outside snapshot.recentMessages): scrolling up into legacy stale IndexedDB rows automatically heals from Rust SQLite and persists to IndexedDB',
    async () => {
      const baseTs = 1_700_000_000_000
      const healedOldRecords: MessageRecord[] = [
        {
          id: 'old-legacy-1',
          account_jid: ALICE_JID,
          conversation_jid: BOB_JID,
          stanza_id: 'sid-old-1',
          origin_id: null,
          sender_jid: BOB_JID,
          sender_nick: null,
          occupant_id: null,
          outgoing: false,
          body: 'Healed deep history message #1 from SQLite',
          timestamp_ms: baseTs + 1000,
          edited_at_ms: null,
          retracted: false,
          reply_to_id: null,
          reply_to_sender: null,
          attachments: [],
          reactions: [],
          security: {
            protocol_id: 'openpgp',
            trust: 'verified',
            fingerprint: 'ABCD1234',
            notes: [],
            decrypted_with_pqc: true,
          },
          delivery_state: 'delivered',
          raw_xml: null,
        },
        {
          id: 'old-legacy-2',
          account_jid: ALICE_JID,
          conversation_jid: BOB_JID,
          stanza_id: 'sid-old-2',
          origin_id: null,
          sender_jid: BOB_JID,
          sender_nick: null,
          occupant_id: null,
          outgoing: false,
          body: 'Healed pre-0.19 JS client row without contentAvailability',
          timestamp_ms: baseTs + 2000,
          edited_at_ms: null,
          retracted: false,
          reply_to_id: null,
          reply_to_sender: null,
          attachments: [],
          reactions: [],
          security: {
            protocol_id: 'openpgp',
            trust: 'verified',
            fingerprint: 'ABCD1234',
            notes: [],
            decrypted_with_pqc: false,
          },
          delivery_state: 'delivered',
          raw_xml: null,
        },
      ]

      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())
      const origDispatch = bridge.dispatch.bind(bridge)
      vi.spyOn(bridge, 'dispatch').mockImplementation(async cmd => {
        if (cmd.type === 'loadMessages' && cmd.conversation_jid === BOB_JID) {
          return healedOldRecords as never
        }
        return origDispatch(cmd)
      })

      const adapter = new CoreBridgeClientAdapter({
        bridge,
        accountJid: ALICE_JID,
      })
      activeCleanup.push(() => adapter.destroy())

      // Seed fake-indexeddb with 2 OLD stale rows (outside latest 50!) + 55 newer decrypted rows.
      const seedRows = [
        {
          type: 'chat' as const,
          id: 'old-legacy-1',
          stanzaId: 'sid-old-1',
          originId: undefined,
          conversationId: BOB_JID,
          from: BOB_JID,
          body: '[Encrypted OpenPGP message could not be decrypted]',
          timestamp: new Date(baseTs + 1000),
          isOutgoing: false,
          encryptedPayload: '<openpgp xmlns="urn:xmpp:openpgp:0">stale-old-1</openpgp>',
          contentAvailability: { state: 'failed' as const, reason: 'key-unavailable' as const },
        },
        // Simulate pre-0.19 JS client row (encryptedPayload present, contentAvailability undefined!)
        {
          type: 'chat' as const,
          id: 'old-legacy-2',
          stanzaId: 'sid-old-2',
          originId: undefined,
          conversationId: BOB_JID,
          from: BOB_JID,
          body: '[Encrypted message]',
          timestamp: new Date(baseTs + 2000),
          isOutgoing: false,
          encryptedPayload: '<openpgp xmlns="urn:xmpp:openpgp:0">stale-old-2</openpgp>',
        },
        ...Array.from({ length: 120 }, (_, i) => ({
          type: 'chat' as const,
          id: `recent-msg-${i}`,
          stanzaId: `sid-recent-${i}`,
          originId: undefined,
          conversationId: BOB_JID,
          from: BOB_JID,
          body: `Recent message ${i}`,
          timestamp: new Date(baseTs + 10_000 + i * 1000),
          isOutgoing: false,
        })),
      ]
      await saveMessagesForScope('chat', ALICE_JID, seedRows)

      adapter.sdkStores.chat.getState().addConversation({
        id: BOB_JID,
        name: 'Bob',
        type: 'chat',
        unreadCount: 0,
      })

      // Open Bob's chat (loads initial window from IndexedDB -> does not yet include old-legacy-1/2)
      await adapter.sdkStores.chat.getState().activateConversation(BOB_JID)
      expect(adapter.sdkStores.chat.getState().messages.get(BOB_JID)?.some(m => m.id === 'old-legacy-1')).toBe(false)

      // User scrolls up -> loadOlderMessagesFromCache loads the older page containing old-legacy-1 & old-legacy-2!
      await adapter.sdkStores.chat.getState().loadOlderMessagesFromCache(BOB_JID, 100)

      // CoreBridgeClientAdapter automatically detects the stale encrypted rows, queries Rust SQLite,
      // and heals BOTH resident memory AND fake-indexeddb!
      await waitFor(async () => {
        const resident = adapter.sdkStores.chat.getState().messages.get(BOB_JID) ?? []
        const r1 = resident.find(m => m.id === 'old-legacy-1')
        const r2 = resident.find(m => m.id === 'old-legacy-2')
        expect(r1?.body).toBe('Healed deep history message #1 from SQLite')
        expect(r1?.encryptedPayload).toBeUndefined()
        expect(r2?.body).toBe('Healed pre-0.19 JS client row without contentAvailability')
        expect(r2?.encryptedPayload).toBeUndefined()

        const cached = await getMessages('chat', BOB_JID, { limit: 200 }, ALICE_JID)
        expect(cached.find(m => m.id === 'old-legacy-1')?.body).toBe('Healed deep history message #1 from SQLite')
        expect(cached.find(m => m.id === 'old-legacy-1')?.encryptedPayload).toBeUndefined()
        expect(cached.find(m => m.id === 'old-legacy-2')?.body).toBe('Healed pre-0.19 JS client row without contentAvailability')
        expect(cached.find(m => m.id === 'old-legacy-2')?.encryptedPayload).toBeUndefined()
      })
    },
    20_000,
  )

  it(
    'Cross-version ID mismatch forward-compatibility: legacy JS IndexedDB row (id=client-uuid, stanzaId=sid-99) merges into ONE decrypted row when Rust SQLite snapshot uses id=sid-99 + origin_id=client-uuid',
    async () => {
      const bridge = new DirectWasmCoreBridge()
      activeCleanup.push(() => bridge.dispose())
      const adapter = new CoreBridgeClientAdapter({
        bridge,
        accountJid: ALICE_JID,
      })
      activeCleanup.push(() => adapter.destroy())

      await saveMessagesForScope('chat', ALICE_JID, [
        {
          type: 'chat',
          id: 'client-uuid-99',
          stanzaId: 'sid-legacy-99',
          originId: 'client-uuid-99',
          conversationId: BOB_JID,
          from: BOB_JID,
          body: '[Encrypted OpenPGP message could not be decrypted]',
          timestamp: new Date(1_700_000_099_000),
          isOutgoing: false,
          encryptedPayload: '<openpgp xmlns="urn:xmpp:openpgp:0">stale-uuid-99</openpgp>',
          contentAvailability: { state: 'failed', reason: 'key-unavailable' },
        },
      ])

      const rustRecord: MessageRecord = {
        id: 'sid-legacy-99',
        account_jid: ALICE_JID,
        conversation_jid: BOB_JID,
        stanza_id: 'sid-legacy-99',
        origin_id: 'client-uuid-99',
        sender_jid: BOB_JID,
        sender_nick: null,
        occupant_id: null,
        outgoing: false,
        body: 'Merged cross-version plaintext',
        timestamp_ms: 1_700_000_099_000,
        edited_at_ms: null,
        retracted: false,
        reply_to_id: null,
        reply_to_sender: null,
        attachments: [],
        reactions: [],
        security: {
          protocol_id: 'openpgp',
          trust: 'verified',
          fingerprint: 'ABCD1234',
          notes: [],
          decrypted_with_pqc: true,
        },
        delivery_state: 'delivered',
        raw_xml: null,
      }

      projectSnapshotToSdkStores(
        {
          accountJid: ALICE_JID,
          boundJid: ALICE_BOUND,
          status: { state: 'connected' },
          conversations: [
            {
              account_jid: ALICE_JID,
              jid: BOB_JID,
              kind: 'chat',
              name: 'Bob',
              avatar_hash: null,
              last_message_id: 'sid-legacy-99',
              last_message_preview: 'Merged cross-version plaintext',
              last_message_at: 1_700_000_099_000,
              unread_count: 0,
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
          ],
          recentMessages: { [BOB_JID]: [rustRecord] },
          roster: [],
          bookmarks: [],
          blockedJids: [],
          joinedMucs: {},
          peerKeys: {},
          openpgp: {
            hasKey: true,
            secondaryKeys: [],
            trustVerdict: { status: 'sealed' },
            publishedOnServer: true,
            pqcPinnedPeers: [],
          },
          unreadTotal: 0,
        },
        adapter.sdkStores,
      )

      await waitFor(async () => {
        const cached = await getMessages('chat', BOB_JID, undefined, ALICE_JID)
        expect(cached.length).toBe(1)
        expect(cached[0]?.body).toBe('Merged cross-version plaintext')
        expect(cached[0]?.encryptedPayload).toBeUndefined()
      })
    },
    20_000,
  )
})
