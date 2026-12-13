// @scope.file fluux.core_bridge.tests.parity_gap_suite
// @hash sha256:pending
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.adapter.client sha256:85ebab1e0c85343d
// @ref default fluux.core_bridge.adapter.e2ee sha256:651c372e9ee9b3d4
// @ref default fluux.core_bridge.adapter.admin_xml sha256:25a4b4e3df586807
// Comprehensive unit/adapter parity gap suite against `CoreBridgeClientAdapter`, `CoreBridgeE2EEAdapter`, and `adminXml.ts` covering every confirmed frontend adapter and E2EE adapter regression vs `@fluux/sdk` and `@fluux/openpgp-plugin`.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.unmock('@fluux/sdk')
vi.unmock('@fluux/sdk/stores')

import {
  buildSavedMessage,
  currentViewportGeneration,
  reportViewport,
  type Message as SdkMessage,
  type RoomMessage as SdkRoomMessage,
} from '@fluux/sdk'
import {
  KeyPickerRequiredError,
  webPassphraseSession,
  writeBackupIdentity,
} from '@fluux/openpgp-plugin'
import { useEncryptionSettingsStore } from '@/stores/encryptionSettingsStore'
import {
  CoreBridgeClientAdapter,
  CoreBridgeE2EEAdapter,
  CoreBridgeError,
  resetCoreBridgeSingleton,
  type AccountSnapshot,
  type ConversationSummary,
  type CoreBridge,
  type CoreCommand,
  type CoreEvent,
  type MessageRecord,
  type OpenPgpAccountStatus,
  type PeerKeySummary,
  type UiSnapshot,
} from '../index'
import {
  buildDataFormSubmitXml,
  parseAdminLastLoginTimestamp,
  parseDataFormElement,
  parseXmlElement,
} from '../adapter/adminXml'
import { applyEventToSdkStores, mapRoomMessageRecordWithOwnNick } from '../adapter/projectToSdkStores'

const ALICE = 'alice@example.com'
const BOB = 'bob@example.com'
const CAROL = 'carol@example.com'
const CHEEMS = 'cheemsadoge@example.com'
const ROOM = 'dev@conference.example.com'
const QUICK_ROOM = 'quick@conference.example.com'

class MockCoreBridge implements CoreBridge {
  readonly kind: 'tauri' | 'wasm-worker'
  readonly dispatched: CoreCommand[] = []
  snapshot: UiSnapshot = { generatedAtMs: 1000, accounts: [], unreadTotal: 0 }
  private readonly listeners = new Set<(event: CoreEvent) => void>()
  private readonly handlers = new Map<string, (cmd: CoreCommand) => unknown>()

  constructor(kind: 'tauri' | 'wasm-worker' = 'tauri') {
    this.kind = kind
  }

  onCommand(type: CoreCommand['type'], handler: (cmd: CoreCommand) => unknown): void {
    this.handlers.set(type, handler)
  }

  async init(): Promise<void> {}

  async dispatch<T = unknown>(command: CoreCommand): Promise<T> {
    this.dispatched.push(command)
    const handler = this.handlers.get(command.type)
    if (handler) {
      return (await handler(command)) as T
    }
    return {} as T
  }

  async getSnapshot(_accountJid?: string): Promise<UiSnapshot> {
    return this.snapshot
  }

  subscribe(listener: (event: CoreEvent) => void): () => void {
    this.listeners.add(listener)
    return () => {
      this.listeners.delete(listener)
    }
  }

  emit(event: CoreEvent): void {
    for (const listener of [...this.listeners]) {
      listener(event)
    }
  }

  dispose(): void {
    this.listeners.clear()
  }
}

function makeConversation(
  accountJid: string,
  jid: string,
  overrides: Partial<ConversationSummary> = {},
): ConversationSummary {
  return {
    account_jid: accountJid,
    jid,
    kind: 'chat',
    name: jid.split('@')[0],
    avatar_hash: null,
    last_message_id: null,
    last_message_preview: null,
    last_message_at: null,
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
    ...overrides,
  }
}

function makeMessage(
  accountJid: string,
  conversationJid: string,
  id: string,
  overrides: Partial<MessageRecord> = {},
): MessageRecord {
  return {
    id,
    account_jid: accountJid,
    conversation_jid: conversationJid,
    stanza_id: `stanza-${id}`,
    origin_id: `origin-${id}`,
    sender_jid: conversationJid,
    sender_nick: null,
    occupant_id: null,
    outgoing: false,
    body: `Message ${id}`,
    timestamp_ms: 1_700_000_000_000,
    edited_at_ms: null,
    retracted: false,
    reply_to_id: null,
    reply_to_sender: null,
    attachments: [],
    reactions: [],
    security: null,
    delivery_state: 'sent',
    raw_xml: null,
    ...overrides,
  }
}

function makePeerKey(
  peerJid: string,
  fingerprint: string,
  overrides: Partial<PeerKeySummary> = {},
): PeerKeySummary {
  return {
    peerJid,
    fingerprint,
    isActive: true,
    isPostQuantum: true,
    version: 6,
    primaryAlgorithm: 'ML-DSA-65+Ed25519',
    encryptionAlgorithms: ['ML-KEM-768+X25519'],
    standing: {
      trust: 'tofu',
      used: true,
      allowedDecisions: ['verified', 'untrusted'],
    },
    ...overrides,
  }
}

function makeOpenPgpStatus(overrides: Partial<OpenPgpAccountStatus> = {}): OpenPgpAccountStatus {
  const fp = 'A'.repeat(64)
  return {
    hasKey: true,
    primaryKey: {
      fingerprint: fp,
      publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST\n-----END PGP PUBLIC KEY BLOCK-----',
      keychainBacked: true,
      createdAt: '2026-01-01T00:00:00Z',
      componentFingerprints: [fp, 'E'.repeat(64)],
      version: 6,
      primaryAlgorithm: 'ML-DSA-65+Ed25519',
      encryptionAlgorithms: ['ML-KEM-768+X25519'],
      isPostQuantum: true,
      hasEncryptionSubkey: true,
    },
    secondaryKeys: [],
    trustVerdict: { status: 'sealed' },
    publishedOnServer: true,
    pqcPinnedPeers: [],
    isLocked: false,
    ownKeyConflict: null,
    keychainBacked: true,
    ...overrides,
  }
}

function makeAccountSnapshot(
  accountJid: string,
  overrides: Partial<AccountSnapshot> = {},
): AccountSnapshot {
  return {
    accountJid,
    boundJid: `${accountJid}/web`,
    status: { state: 'connected' },
    conversations: [],
    recentMessages: {},
    roster: [],
    bookmarks: [],
    blockedJids: [],
    openpgp: makeOpenPgpStatus(),
    peerKeys: {},
    unreadTotal: 0,
    ownNickname: 'Alice',
    serverFeatures: ['urn:xmpp:mam:2', 'http://jabber.org/protocol/pubsub'],
    uploadServiceJid: 'upload.example.com',
    uploadMaxFileSize: 52_428_800,
    mucServiceJid: 'conference.example.com',
    occupantsByRoom: {},
    pendingSubscriptions: [],
    pendingInvitations: [],
    ignoredUsers: [],
    ...overrides,
  }
}

async function flushAsync(turns = 5): Promise<void> {
  for (let i = 0; i < turns; i += 1) {
    await new Promise(resolve => setTimeout(resolve, 0))
  }
}

function makeEligibleRoom(adapter: CoreBridgeClientAdapter, roomJid = ROOM): void {
  const roomState = adapter.sdkStores.room.getState()
  roomState.addRoom({
    jid: roomJid,
    name: 'Dev Room',
    nickname: 'alice',
    joined: true,
    supportsMAM: true,
    isPrivate: true,
    isMembersOnly: true,
    isNonAnonymous: true,
    isIrcGateway: false,
    occupants: new Map([
      [
        'alice',
        {
          nick: 'alice',
          jid: `${ALICE}/web`,
          affiliation: 'owner',
          role: 'moderator',
          occupantId: 'occ-alice',
        },
      ],
      [
        'bob',
        {
          nick: 'bob',
          jid: `${BOB}/desk`,
          affiliation: 'member',
          role: 'participant',
          occupantId: 'occ-bob',
        },
      ],
    ]),
    unreadCount: 0,
    mentionsCount: 0,
    typingUsers: new Set(),
    isBookmarked: true,
  })
}

const cleanupFns: Array<() => void> = []

beforeEach(() => {
  cleanupFns.length = 0
  try {
    localStorage.clear()
    sessionStorage.clear()
  } catch {
    // ignore
  }
  useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, ALICE)
})

afterEach(() => {
  for (const fn of cleanupFns.reverse()) {
    try {
      fn()
    } catch {
      // ignore
    }
  }
  cleanupFns.length = 0
  resetCoreBridgeSingleton()
  webPassphraseSession(ALICE).clear()
  vi.restoreAllMocks()
})

// =============================================================================
// 1. Auto-MAM on empty cache / conversation switch / room activation
// =============================================================================
describe('1. Auto-MAM on empty cache, conversation switch, and room activation', () => {
  it('automatically dispatches fetchMam when switching activeConversationId to a 1:1 contact with empty local cache', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const cheemsRecord = makeMessage(ALICE, CHEEMS, 'cheems-1', {
      body: 'Archived message for Cheemsadoge',
      timestamp_ms: 1_700_000_100_000,
    })
    bridge.onCommand('loadMessages', () => [])
    bridge.onCommand('fetchMam', () => ({
      messages: [cheemsRecord],
      complete: true,
      rsm: { first: 'stanza-cheems-1', last: 'stanza-cheems-1', count: 1 },
    }))

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        roster: [{ jid: CHEEMS, name: 'Cheemsadoge', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null }],
        conversations: [makeConversation(ALICE, CHEEMS, { name: 'Cheemsadoge' })],
      }),
    )
    bridge.dispatched.length = 0

    adapter.sdkStores.chat.getState().setActiveConversation(CHEEMS)

    await vi.waitFor(() => {
      expect(
        bridge.dispatched.some(
          cmd => cmd.type === 'fetchMam' && cmd.with === CHEEMS && !cmd.archive_jid,
        ),
      ).toBe(true)
    })

    await vi.waitFor(() => {
      const msgs = adapter.sdkStores.chat.getState().messages.get(CHEEMS) ?? []
      expect(msgs.some(m => m.body === 'Archived message for Cheemsadoge')).toBe(true)
    })
  })

  it('automatically dispatches room fetchMam when switching activeRoomJid to a joined non-quickchat room with empty local cache', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const roomRecord = makeMessage(ALICE, ROOM, 'rm-1', {
      sender_jid: `${ROOM}/bob`,
      sender_nick: 'bob',
      occupant_id: 'occ-bob',
      body: 'Archived room message',
      timestamp_ms: 1_700_000_200_000,
    })
    bridge.onCommand('loadMessages', () => [])
    bridge.onCommand('fetchMam', () => ({
      messages: [roomRecord],
      complete: true,
      rsm: { first: 'stanza-rm-1', last: 'stanza-rm-1', count: 1 },
    }))

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
    makeEligibleRoom(adapter, ROOM)
    bridge.dispatched.length = 0

    adapter.sdkStores.room.getState().setActiveRoom(ROOM)

    await vi.waitFor(() => {
      expect(
        bridge.dispatched.some(
          cmd => cmd.type === 'fetchMam' && cmd.archive_jid === ROOM,
        ),
      ).toBe(true)
    })

    await vi.waitFor(() => {
      const msgs = adapter.sdkStores.room.getState().messages.get(ROOM) ?? []
      expect(msgs.some(m => m.body === 'Archived room message')).toBe(true)
    })
  })

  it('skips room MAM for Quick Chat rooms even when joined and supportsMAM is true', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('loadMessages', () => [])
    bridge.onCommand('fetchMam', () => ({ messages: [], complete: true }))

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
    adapter.sdkStores.room.getState().addRoom({
      jid: QUICK_ROOM,
      name: 'Quick Chat',
      nickname: 'alice',
      joined: true,
      supportsMAM: true,
      isQuickChat: true,
      occupants: new Map(),
      unreadCount: 0,
      mentionsCount: 0,
      typingUsers: new Set(),
      isBookmarked: false,
    })
    bridge.dispatched.length = 0

    adapter.sdkStores.room.getState().setActiveRoom(QUICK_ROOM)
    await flushAsync()

    expect(
      bridge.dispatched.some(cmd => cmd.type === 'fetchMam' && cmd.archive_jid === QUICK_ROOM),
    ).toBe(false)
  })

  it('skips redundant MAM for an already-caught-up resident chat and room after SM resumption', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const bobMsg = makeMessage(ALICE, BOB, 'bob-res-1', { body: 'Already cached' })
    const roomMsg = makeMessage(ALICE, ROOM, 'room-res-1', {
      sender_jid: `${ROOM}/bob`,
      sender_nick: 'bob',
      occupant_id: 'occ-bob',
      body: 'Already cached in room',
    })
    bridge.onCommand('loadMessages', cmd => {
      if (cmd.type === 'loadMessages' && cmd.conversation_jid === BOB) return [bobMsg]
      if (cmd.type === 'loadMessages' && cmd.conversation_jid === ROOM) return [roomMsg]
      return []
    })
    bridge.onCommand('fetchMam', () => ({ messages: [], complete: true }))

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, BOB, { name: 'Bob' })],
        recentMessages: { [BOB]: [bobMsg] },
      }),
    )
    makeEligibleRoom(adapter, ROOM)
    adapter.sdkStores.chat.getState().mergeMAMMessages(
      BOB,
      [
        {
          type: 'chat',
          id: 'bob-res-1',
          originId: 'bob-res-1',
          stanzaId: 'stanza-bob-res-1',
          conversationId: BOB,
          from: BOB,
          body: 'Already cached',
          timestamp: new Date(1_700_000_000_000),
          isOutgoing: false,
        },
      ],
      { first: 'stanza-bob-res-1', last: 'stanza-bob-res-1' },
      true,
      'forward',
    )
    adapter.sdkStores.room.getState().mergeRoomMAMMessages(
      ROOM,
      [
        {
          type: 'groupchat',
          id: 'room-res-1',
          originId: 'room-res-1',
          occupantId: 'occ-bob',
          stanzaId: 'stanza-room-res-1',
          roomJid: ROOM,
          from: `${ROOM}/bob`,
          nick: 'bob',
          body: 'Already cached in room',
          timestamp: new Date(1_700_000_000_000),
          isOutgoing: false,
        },
      ],
      { first: 'stanza-room-res-1', last: 'stanza-room-res-1' },
      true,
      'forward',
    )
    expect(adapter.sdkStores.chat.getState().getMAMQueryState(BOB).isCaughtUpToLive).toBe(true)
    expect(adapter.sdkStores.room.getState().getRoomMAMQueryState(ROOM).isCaughtUpToLive).toBe(true)

    bridge.dispatched.length = 0
    adapter.sdkStores.chat.getState().setActiveConversation(BOB)
    adapter.sdkStores.room.getState().setActiveRoom(ROOM)
    await flushAsync()

    expect(bridge.dispatched.filter(cmd => cmd.type === 'fetchMam')).toHaveLength(0)
  })

  it('triggers MAM for active empty conversation and active empty room when supportsMAM flips false -> true', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('loadMessages', () => [])
    bridge.onCommand('fetchMam', () => ({ messages: [], complete: true }))

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    // Start connected WITHOUT `urn:xmpp:mam:2` advertised on server or room.
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        serverFeatures: ['http://jabber.org/protocol/pubsub'],
        conversations: [makeConversation(ALICE, CHEEMS, { name: 'Cheemsadoge' })],
      }),
    )
    adapter.sdkStores.room.getState().addRoom({
      jid: ROOM,
      name: 'Dev Room',
      nickname: 'alice',
      joined: true,
      supportsMAM: false,
      occupants: new Map(),
      unreadCount: 0,
      mentionsCount: 0,
      typingUsers: new Set(),
      isBookmarked: true,
    })

    adapter.sdkStores.chat.getState().setActiveConversation(CHEEMS)
    adapter.sdkStores.room.getState().setActiveRoom(ROOM)
    await flushAsync()
    expect(bridge.dispatched.filter(cmd => cmd.type === 'fetchMam')).toHaveLength(0)

    // Late disco#info reveals server MAM support for 1:1 chat.
    adapter.sdkStores.connection.getState().setServerInfo({
      domain: 'example.com',
      identities: [],
      features: ['urn:xmpp:mam:2', 'http://jabber.org/protocol/pubsub'],
    })

    await vi.waitFor(() => {
      expect(
        bridge.dispatched.some(cmd => cmd.type === 'fetchMam' && cmd.with === CHEEMS),
      ).toBe(true)
    })

    // Late room disco#info flips room `supportsMAM` false -> true.
    adapter.sdkStores.room.getState().updateRoom(ROOM, { supportsMAM: true })

    await vi.waitFor(() => {
      expect(
        bridge.dispatched.some(cmd => cmd.type === 'fetchMam' && cmd.archive_jid === ROOM),
      ).toBe(true)
    })
  })
})

// =============================================================================
// 2. queryMAM / queryRoomMAM loading/error, signal-only walking, item-not-found, readRoomMessagePreview
// =============================================================================
describe('2. queryMAM / queryRoomMAM loading/error, signal-only page walking, item-not-found fallback, and readRoomMessagePreview', () => {
  it('toggles mamLoading during queryMAM / queryRoomMAM and sets mamError on failure', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    let resolveChat!: (val: unknown) => void
    let rejectRoom!: (err: unknown) => void

    bridge.onCommand('fetchMam', cmd => {
      if (cmd.type === 'fetchMam' && cmd.archive_jid === ROOM) {
        return new Promise((_res, rej) => {
          rejectRoom = rej
        })
      }
      return new Promise(res => {
        resolveChat = res
      })
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
    makeEligibleRoom(adapter, ROOM)

    const chatPromise = adapter.messages.queryMAM({ with: BOB })
    expect(adapter.sdkStores.chat.getState().getMAMQueryState(BOB).isLoading).toBe(true)

    resolveChat({ messages: [], complete: true })
    await chatPromise
    expect(adapter.sdkStores.chat.getState().getMAMQueryState(BOB).isLoading).toBe(false)
    expect(adapter.sdkStores.chat.getState().getMAMQueryState(BOB).error).toBeNull()

    // Error path on chat MAM
    bridge.onCommand('fetchMam', cmd => {
      if (cmd.type === 'fetchMam' && cmd.with === BOB) {
        return Promise.reject(new CoreBridgeError('iq_error', 'MAM server unavailable'))
      }
      return new Promise((_res, rej) => {
        rejectRoom = rej
      })
    })

    await expect(adapter.messages.queryMAM({ with: BOB })).rejects.toThrow(/MAM server unavailable/i)
    expect(adapter.sdkStores.chat.getState().getMAMQueryState(BOB).isLoading).toBe(false)
    expect(adapter.sdkStores.chat.getState().getMAMQueryState(BOB).error).toContain(
      'MAM server unavailable',
    )

    // Loading & error path on room MAM
    const roomPromise = adapter.messages.queryRoomMAM({ roomJid: ROOM })
    expect(adapter.sdkStores.room.getState().getRoomMAMQueryState(ROOM).isLoading).toBe(true)
    rejectRoom(new CoreBridgeError('iq_error', 'Room archive timeout'))
    await expect(roomPromise).rejects.toThrow(/Room archive timeout/i)
    expect(adapter.sdkStores.room.getState().getRoomMAMQueryState(ROOM).isLoading).toBe(false)
    expect(adapter.sdkStores.room.getState().getRoomMAMQueryState(ROOM).error).toContain(
      'Room archive timeout',
    )
  })

  it('continues walking backward when a queryMAM page has only non-displayable signals (0 rows, complete: false)', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const olderMsg = makeMessage(ALICE, BOB, 'older-real-1', {
      stanza_id: 'sid-older-1',
      body: 'Older message behind reaction-only page',
      timestamp_ms: 1_700_000_050_000,
    })

    let pageCalls = 0
    bridge.onCommand('fetchMam', () => {
      pageCalls += 1
      if (pageCalls === 1) {
        // Page 1: only reactions/retractions -> 0 displayable rows, archive not complete yet.
        return {
          messages: [],
          complete: false,
          rsm: { first: 'cursor-signal-page-first', last: 'cursor-signal-page-last', count: 10 },
        }
      }
      return {
        messages: [olderMsg],
        complete: true,
        rsm: { first: 'sid-older-1', last: 'sid-older-1', count: 1 },
      }
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))

    const res = await adapter.messages.queryMAM({
      with: BOB,
      before: 'cursor-newest',
      max: 50,
    })

    const fetchCalls = bridge.dispatched.filter(
      (c): c is Extract<CoreCommand, { type: 'fetchMam' }> => c.type === 'fetchMam',
    )
    expect(fetchCalls.length).toBeGreaterThanOrEqual(2)
    expect(fetchCalls[1].before).toBe('cursor-signal-page-first')
    expect(res.messages.some(m => m.body === 'Older message behind reaction-only page')).toBe(true)
  })

  it('degrades purged anchor item-not-found to fetch-latest and emits history-anchor-purged / history-coverage-purged for chat and room', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const latestChat = makeMessage(ALICE, BOB, 'latest-chat-1', { body: 'Latest chat after purge' })
    const latestRoom = makeMessage(ALICE, ROOM, 'latest-room-1', {
      sender_jid: `${ROOM}/bob`,
      sender_nick: 'bob',
      occupant_id: 'occ-bob',
      body: 'Latest room after purge',
    })

    bridge.onCommand('fetchMam', cmd => {
      if (cmd.type !== 'fetchMam') return {}
      if (cmd.before === 'purged-before-chat' || cmd.after === 'purged-after-chat') {
        return Promise.reject(
          Object.assign(new CoreBridgeError('stanza_error', 'item-not-found'), {
            condition: 'item-not-found',
          }),
        )
      }
      if (cmd.before === 'purged-before-room' || cmd.after === 'purged-after-room') {
        return Promise.reject(
          Object.assign(new CoreBridgeError('stanza_error', 'item-not-found'), {
            condition: 'item-not-found',
          }),
        )
      }
      if (cmd.archive_jid === ROOM) {
        return { messages: [latestRoom], complete: true, rsm: { first: 'stanza-latest-room-1', last: 'stanza-latest-room-1' } }
      }
      return { messages: [latestChat], complete: true, rsm: { first: 'stanza-latest-chat-1', last: 'stanza-latest-chat-1' } }
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
    makeEligibleRoom(adapter, ROOM)

    const chatAnchorPurgedSpy = vi.fn()
    const chatCoveragePurgedSpy = vi.fn()
    const roomAnchorPurgedSpy = vi.fn()
    const roomCoveragePurgedSpy = vi.fn()
    adapter.subscribe('chat:history-anchor-purged', chatAnchorPurgedSpy)
    adapter.subscribe('chat:history-coverage-purged', chatCoveragePurgedSpy)
    adapter.subscribe('room:history-anchor-purged', roomAnchorPurgedSpy)
    adapter.subscribe('room:history-coverage-purged', roomCoveragePurgedSpy)

    // Purged `before` anchor in 1:1 chat must degrade to fetch-latest (`before: ''`) instead of throwing.
    const chatRes = await adapter.messages.queryMAM({ with: BOB, before: 'purged-before-chat' })
    expect(chatRes.messages.some(m => m.body === 'Latest chat after purge')).toBe(true)
    expect(
      chatAnchorPurgedSpy.mock.calls.length + chatCoveragePurgedSpy.mock.calls.length,
    ).toBeGreaterThanOrEqual(1)

    // Purged `before` anchor in MUC room must degrade to fetch-latest (`before: ''`) instead of throwing.
    const roomRes = await adapter.messages.queryRoomMAM({
      roomJid: ROOM,
      before: 'purged-before-room',
    })
    expect(roomRes.messages.some(m => m.body === 'Latest room after purge')).toBe(true)
    expect(
      roomAnchorPurgedSpy.mock.calls.length + roomCoveragePurgedSpy.mock.calls.length,
    ).toBeGreaterThanOrEqual(1)
  })

  it('readRoomMessagePreview resolves a message older than 50 without mutating roomStore.messages', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const newestPage: MessageRecord[] = Array.from({ length: 50 }, (_, idx) =>
      makeMessage(ALICE, ROOM, `recent-${idx + 1}`, {
        stanza_id: `sid-recent-${idx + 1}`,
        sender_jid: `${ROOM}/bob`,
        sender_nick: 'bob',
        occupant_id: 'occ-bob',
        body: `Recent message #${idx + 1}`,
        timestamp_ms: 1_700_001_000_000 + idx * 1000,
      }),
    )
    const oldTarget = makeMessage(ALICE, ROOM, 'old-target-75', {
      stanza_id: 'sid-old-75',
      sender_jid: `${ROOM}/bob`,
      sender_nick: 'bob',
      occupant_id: 'occ-bob',
      body: 'Quoted message older than 50',
      timestamp_ms: 1_700_000_000_000,
    })

    bridge.onCommand('loadMessages', () => [])
    bridge.onCommand('fetchMam', cmd => {
      if (cmd.type !== 'fetchMam') return {}
      // Targeted lookup by before/after/id OR second backward page returns the older message.
      if (cmd.before === 'sid-recent-1' || cmd.after === 'sid-old-75') {
        return {
          messages: [oldTarget],
          complete: true,
          rsm: { first: 'sid-old-75', last: 'sid-old-75', count: 1 },
        }
      }
      return {
        messages: newestPage,
        complete: false,
        rsm: { first: 'sid-recent-1', last: 'sid-recent-50', count: 51 },
      }
    })
    // Also support direct targeted MAM IQ lookup via `sendRawIq` if implemented that way.
    bridge.onCommand('sendRawIq', cmd => {
      if (cmd.type === 'sendRawIq' && cmd.iq_xml.includes('sid-old-75')) {
        return (
          `<iq type="result" from="${ROOM}" id="preview-iq-1">` +
          `<fin xmlns="urn:xmpp:mam:2" complete="true">` +
          `<set xmlns="http://jabber.org/protocol/rsm"><first>sid-old-75</first><last>sid-old-75</last></set>` +
          `</fin></iq>`
        )
      }
      return `<iq type="result" id="iq-default"/>`
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
    makeEligibleRoom(adapter, ROOM)

    const beforeMessagesSnapshot = [...(adapter.sdkStores.room.getState().messages.get(ROOM) ?? [])]
    expect(beforeMessagesSnapshot).toHaveLength(0)

    const preview = await adapter.messages.readRoomMessagePreview(ROOM, 'sid-old-75')

    expect(preview.kind).toBe('found')
    if (preview.kind === 'found') {
      expect(preview.message.stanzaId).toBe('sid-old-75')
      expect(preview.message.body).toBe('Quoted message older than 50')
    }
    // Crucially, previewing a quoted message MUST NOT pollute/mutate `roomStore.messages`!
    expect(adapter.sdkStores.room.getState().messages.get(ROOM) ?? []).toEqual(beforeMessagesSnapshot)
  })
})

// =============================================================================
// 3. False live reaction notifications & encrypted sendEasterEgg leak
// =============================================================================
describe('3. Historical/delayed reactions isLive: false and encrypted sendEasterEgg privacy', () => {
  it('emits chat:reactions and room:reactions with isLive: false for MAM / delayed / deferred-decrypted reactions', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const initialChatMsg = makeMessage(ALICE, BOB, 'chat-react-1', {
      body: 'Hi Bob',
      outgoing: true,
      timestamp_ms: Date.now() - 72 * 60 * 60 * 1000,
    })
    const initialRoomMsg = makeMessage(ALICE, ROOM, 'room-react-1', {
      sender_jid: `${ROOM}/alice`,
      sender_nick: 'alice',
      occupant_id: 'occ-alice',
      outgoing: true,
      body: 'Hi room',
      timestamp_ms: Date.now() - 72 * 60 * 60 * 1000,
    })

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, BOB, { name: 'Bob' })],
        recentMessages: { [BOB]: [initialChatMsg] },
      }),
    )
    makeEligibleRoom(adapter, ROOM)
    adapter.sdkStores.room.getState().addMessage(ROOM, {
      type: 'groupchat',
      id: 'room-react-1',
      originId: 'room-react-1',
      occupantId: 'occ-alice',
      stanzaId: 'stanza-room-react-1',
      roomJid: ROOM,
      from: `${ROOM}/alice`,
      nick: 'alice',
      body: 'Hi room',
      timestamp: new Date(initialRoomMsg.timestamp_ms),
      isOutgoing: true,
    })

    const chatReactions: Array<{ isLive: boolean; emojis: string[] }> = []
    const roomReactions: Array<{ isLive: boolean; emojis: string[] }> = []
    adapter.subscribe('chat:reactions', ev => chatReactions.push({ isLive: ev.isLive, emojis: ev.emojis }))
    adapter.subscribe('room:reactions', ev => roomReactions.push({ isLive: ev.isLive, emojis: ev.emojis }))

    // Historical / MAM / delayed 1:1 reaction (from 2 days ago, marked from_archive)
    bridge.emit({
      type: 'messageUpdated',
      account_jid: ALICE,
      conversation_jid: BOB,
      from_archive: true,
      message: {
        ...initialChatMsg,
        reactions: [{ sender: BOB, emoji: '❤️', timestamp: Date.now() - 48 * 60 * 60 * 1000 }],
      },
    } as CoreEvent)

    // Historical / MAM / delayed MUC reaction (from 2 days ago, marked from_archive)
    bridge.emit({
      type: 'messageUpdated',
      account_jid: ALICE,
      conversation_jid: ROOM,
      from_archive: true,
      message: {
        ...initialRoomMsg,
        reactions: [{ sender: 'bob', emoji: '🔥', timestamp: Date.now() - 48 * 60 * 60 * 1000 }],
      },
    } as CoreEvent)

    expect(chatReactions).toHaveLength(1)
    expect(chatReactions[0].isLive).toBe(false)
    expect(roomReactions).toHaveLength(1)
    expect(roomReactions[0].isLive).toBe(false)
  })

  it('sendEasterEgg to an OpenPGP-encrypted peer MUST NOT send cleartext <easter-egg/> via sendRawXml', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        peerKeys: {
          [BOB]: [
            makePeerKey(BOB, 'B'.repeat(64), {
              standing: { trust: 'verified', used: true, allowedDecisions: ['tofu', 'untrusted'] },
            }),
          ],
        },
      }),
    )
    bridge.dispatched.length = 0

    await adapter.messages.sendEasterEgg(BOB, 'confetti', false).catch(() => {})

    const cleartextEggStanzas = bridge.dispatched.filter(
      cmd => cmd.type === 'sendRawXml' && cmd.xml.includes('<easter-egg'),
    )
    expect(cleartextEggStanzas).toHaveLength(0)
  })
})

// =============================================================================
// 4. Room Read Markers & Consent Controller
// =============================================================================
describe('4. Room Read Markers monotonicity, durable Off suppression, and private XEP-0490 MDS sync', () => {
  it('never regresses peer read badge backward when an older <displayed/> arrives', () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
    makeEligibleRoom(adapter, ROOM)

    const msg1: SdkRoomMessage = {
      type: 'groupchat',
      id: 'rm-1',
      originId: 'rm-1',
      occupantId: 'occ-alice',
      stanzaId: 'sid-1',
      roomJid: ROOM,
      from: `${ROOM}/alice`,
      nick: 'alice',
      body: 'First',
      timestamp: new Date('2026-03-01T10:00:00Z'),
      isOutgoing: true,
    }
    const msg2: SdkRoomMessage = {
      type: 'groupchat',
      id: 'rm-2',
      originId: 'rm-2',
      occupantId: 'occ-alice',
      stanzaId: 'sid-2',
      roomJid: ROOM,
      from: `${ROOM}/alice`,
      nick: 'alice',
      body: 'Second',
      timestamp: new Date('2026-03-01T10:05:00Z'),
      isOutgoing: true,
    }
    adapter.sdkStores.room.getState().addMessage(ROOM, msg1)
    adapter.sdkStores.room.getState().addMessage(ROOM, msg2)

    // Bob reads msg2 first.
    bridge.emit({
      type: 'rawStanza',
      account_jid: ALICE,
      direction: 'in',
      timestamp_ms: Date.now(),
      xml:
        `<message type="groupchat" from="${ROOM}/bob" to="${ALICE}/web" id="d-2">` +
        `<displayed xmlns="urn:xmpp:chat-markers:0" id="sid-2"/>` +
        `<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ-bob"/>` +
        `</message>`,
    })
    expect(adapter.roomReadMarkers.readers(ROOM, msg2).map(r => r.occupantId)).toContain('occ-bob')

    // Stale/older marker for msg1 arrives out of order -> MUST NOT regress Bob back to msg1!
    bridge.emit({
      type: 'rawStanza',
      account_jid: ALICE,
      direction: 'in',
      timestamp_ms: Date.now() + 1000,
      xml:
        `<message type="groupchat" from="${ROOM}/bob" to="${ALICE}/web" id="d-1">` +
        `<displayed xmlns="urn:xmpp:chat-markers:0" id="sid-1"/>` +
        `<occupant-id xmlns="urn:xmpp:occupant-id:0" id="occ-bob"/>` +
        `</message>`,
    })

    expect(adapter.roomReadMarkers.readers(ROOM, msg2).map(r => r.occupantId)).toContain('occ-bob')
    expect(adapter.roomReadMarkers.readers(ROOM, msg1).map(r => r.occupantId)).not.toContain('occ-bob')
  })

  it('scrolling up / viewed() on an older message never re-sends a stale <displayed/>', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('sendRawIq', () => `<iq type="result" id="pref-ok"/>`)

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
    makeEligibleRoom(adapter, ROOM)
    expect(await adapter.roomReadMarkers.setRoomEnabled(ROOM, true)).toBe(true)

    const olderMsg: SdkRoomMessage = {
      type: 'groupchat',
      id: 'rm-old',
      originId: 'rm-old',
      occupantId: 'occ-bob',
      stanzaId: 'sid-old',
      roomJid: ROOM,
      from: `${ROOM}/bob`,
      nick: 'bob',
      body: 'Older message',
      timestamp: new Date('2026-03-01T10:00:00Z'),
      isOutgoing: false,
    }
    const newerMsg: SdkRoomMessage = {
      type: 'groupchat',
      id: 'rm-new',
      originId: 'rm-new',
      occupantId: 'occ-bob',
      stanzaId: 'sid-new',
      roomJid: ROOM,
      from: `${ROOM}/bob`,
      nick: 'bob',
      body: 'Newer message',
      timestamp: new Date('2026-03-01T10:10:00Z'),
      isOutgoing: false,
    }
    adapter.sdkStores.room.getState().addMessage(ROOM, olderMsg)
    adapter.sdkStores.room.getState().addMessage(ROOM, newerMsg)

    bridge.dispatched.length = 0
    await adapter.roomReadMarkers.viewed(ROOM, newerMsg)
    expect(
      bridge.dispatched.some(
        cmd => cmd.type === 'sendRoomReadMarker' && cmd.room_jid === ROOM && cmd.stanza_id === 'sid-new',
      ),
    ).toBe(true)

    // User scrolls up to older message -> MUST NOT re-send stale <displayed id="sid-old"/>!
    bridge.dispatched.length = 0
    await adapter.roomReadMarkers.viewed(ROOM, olderMsg)
    expect(
      bridge.dispatched.some(
        cmd => cmd.type === 'sendRoomReadMarker' && cmd.room_jid === ROOM && cmd.stanza_id === 'sid-old',
      ),
    ).toBe(false)
  })

  it('keeps a failed remote Off save durably suppressed across refreshConsent and reload until server confirms Off', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    let failOffPublish = false
    let serverPrefValue: 'on' | 'off' = 'on'

    bridge.onCommand('sendRawIq', cmd => {
      if (cmd.type !== 'sendRawIq') return `<iq type="result"/>`
      if (cmd.iq_xml.includes('type="set"')) {
        if (failOffPublish && cmd.iq_xml.includes('value="off"')) {
          return Promise.reject(new CoreBridgeError('iq_error', 'service-unavailable'))
        }
        serverPrefValue = cmd.iq_xml.includes('value="off"') ? 'off' : 'on'
        return `<iq type="result" id="pub-ok"/>`
      }
      // GET preference returns whatever the server currently holds
      return (
        `<iq type="result" id="get-ok">` +
        `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
        `<items node="urn:fluux:room-preferences:0:mock">` +
        `<item id='["${ROOM}","read-position"]'>` +
        `<preference xmlns="urn:fluux:room-preferences:0" setting="read-position" value="${serverPrefValue}"/>` +
        `</item></items></pubsub></iq>`
      )
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
    makeEligibleRoom(adapter, ROOM)

    expect(await adapter.roomReadMarkers.setRoomEnabled(ROOM, true)).toBe(true)
    expect(adapter.roomReadMarkers.isEnabledFor(ROOM)).toBe(true)

    // Remote Off save fails while server still holds "on".
    failOffPublish = true
    expect(await adapter.roomReadMarkers.setRoomEnabled(ROOM, false)).toBe(false)
    expect(adapter.roomReadMarkers.isEnabledFor(ROOM)).toBe(false)

    // Refreshing consent from server (which still reports "on") MUST NOT resurrect On!
    await adapter.roomReadMarkers.refreshConsent(ROOM)
    expect(adapter.roomReadMarkers.isEnabledFor(ROOM)).toBe(false)

    // Reloading persisted state MUST ALSO keep Off suppressed!
    await adapter.roomReadMarkers.reload()
    await adapter.roomReadMarkers.refreshConsent(ROOM)
    expect(adapter.roomReadMarkers.isEnabledFor(ROOM)).toBe(false)
  })

  it('performs private XEP-0490 MDS sync for a MUC room even when public roomReadMarkers.isEnabledFor(roomJid) is false', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('sendRawIq', () => `<iq type="result" id="mds-ok"/>`)

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
    makeEligibleRoom(adapter, ROOM)

    expect(adapter.roomReadMarkers.isEnabledFor(ROOM)).toBe(false)

    const incomingMsg: SdkRoomMessage = {
      type: 'groupchat',
      id: 'rm-mds-99',
      originId: 'rm-mds-99',
      occupantId: 'occ-bob',
      stanzaId: 'stanza-room-99',
      roomJid: ROOM,
      from: `${ROOM}/bob`,
      nick: 'bob',
      body: 'Unread room message',
      timestamp: new Date('2026-03-01T12:00:00Z'),
      isOutgoing: false,
    }
    adapter.sdkStores.room.getState().addMessage(ROOM, incomingMsg, { incrementUnread: true })
    bridge.dispatched.length = 0

    // Mark room read while public room read markers are OFF.
    adapter.sdkStores.room.getState().markAsRead(ROOM)
    await flushAsync()

    const mdsDispatched = bridge.dispatched.filter(
      cmd =>
        (cmd.type === 'sendRawIq' &&
          cmd.iq_xml.includes('urn:xmpp:mds:displayed:0') &&
          cmd.iq_xml.includes('stanza-room-99')) ||
        (cmd.type === 'markDisplayed' &&
          cmd.conversation_jid === ROOM &&
          cmd.stanza_id === 'stanza-room-99'),
    )
    expect(mdsDispatched.length).toBeGreaterThanOrEqual(1)
  })
})

// =============================================================================
// 5. Saved Messages error rollback & retracted-original republish
// =============================================================================
describe('5. Saved Messages error rollback and retracted-original republish', () => {
  it('rolls back optimistic saved entry on definitive server refusal for saveMessage and restores entry on refusal for removeSavedMessage', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))

    // 5a. Definitive refusal on saveMessage
    bridge.onCommand('saveMessage', () =>
      Promise.reject(
        Object.assign(new CoreBridgeError('stanza_error', 'forbidden'), {
          condition: 'forbidden',
        }),
      ),
    )

    const chatMsg: SdkMessage = {
      type: 'chat',
      id: 'save-fail-1',
      originId: 'save-fail-1',
      stanzaId: 'sid-save-fail-1',
      conversationId: BOB,
      from: BOB,
      body: 'Save me',
      timestamp: new Date('2026-03-01T10:00:00Z'),
      isOutgoing: false,
    }
    const entry = buildSavedMessage(chatMsg, ALICE)
    adapter.sdkStores.saved.getState().save(entry)

    await vi.waitFor(() => {
      const state = adapter.sdkStores.saved.getState()
      expect(state.entries[entry.id]).toBeUndefined()
      expect(state.pending[entry.id]).toBeUndefined()
      expect(state.refusals).toBeGreaterThanOrEqual(1)
    })

    // 5b. Definitive refusal on removeSavedMessage restores the optimistic removal
    bridge.onCommand('saveMessage', cmd => {
      if (cmd.type !== 'saveMessage') return {}
      return {
        itemId: entry2.id,
        stamp: new Date().toISOString(),
        from: BOB,
        body: 'Save me',
        messageId: cmd.message_id ?? 'save-ok-2',
        encrypted: false,
        sealed: true,
      }
    })
    bridge.onCommand('removeSavedMessage', () =>
      Promise.reject(
        Object.assign(new CoreBridgeError('stanza_error', 'forbidden'), {
          condition: 'forbidden',
        }),
      ),
    )

    const entry2 = buildSavedMessage({ ...chatMsg, id: 'save-ok-2', stanzaId: 'sid-save-ok-2' }, ALICE)
    adapter.sdkStores.saved.getState().save(entry2)
    await vi.waitFor(() => {
      expect(adapter.sdkStores.saved.getState().pending[entry2.id]).toBeUndefined()
      expect(adapter.sdkStores.saved.getState().entries[entry2.id]).toBeDefined()
    })

    adapter.sdkStores.saved.getState().remove(entry2.id)
    await vi.waitFor(() => {
      const state = adapter.sdkStores.saved.getState()
      expect(state.entries[entry2.id]).toBeDefined()
      expect(state.pending[entry2.id]).toBeUndefined()
    })
  })

  it('republishes a saved entry with body stripped when the original message is retracted', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const savedCalls: Array<Extract<CoreCommand, { type: 'saveMessage' }>> = []
    bridge.onCommand('saveMessage', cmd => {
      if (cmd.type === 'saveMessage') {
        savedCalls.push(cmd)
        return {
          itemId: 'saved-item-retract-1',
          stamp: new Date().toISOString(),
          from: BOB,
          body: cmd.body,
          messageId: cmd.message_id,
          stanzaId: cmd.stanza_id ?? undefined,
          encrypted: false,
          sealed: true,
        }
      }
      return {}
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const origRecord = makeMessage(ALICE, BOB, 'retract-orig-1', {
      stanza_id: 'sid-retract-orig-1',
      body: 'Secret message to retract',
    })
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, BOB, { name: 'Bob' })],
        recentMessages: { [BOB]: [origRecord] },
      }),
    )

    const origSdkMsg: SdkMessage = {
      type: 'chat',
      id: origRecord.id,
      stanzaId: origRecord.stanza_id ?? undefined,
      originId: origRecord.origin_id ?? undefined,
      conversationId: BOB,
      from: BOB,
      body: origRecord.body,
      timestamp: new Date(origRecord.timestamp_ms),
      isOutgoing: false,
    }
    const savedEntry = buildSavedMessage(origSdkMsg, ALICE)
    adapter.sdkStores.saved.getState().save(savedEntry)
    await vi.waitFor(() => {
      expect(savedCalls.length).toBe(1)
    })
    savedCalls.length = 0

    // Original message is retracted via incoming CoreEvent.
    bridge.emit({
      type: 'messageUpdated',
      account_jid: ALICE,
      conversation_jid: BOB,
      message: {
        ...origRecord,
        retracted: true,
        body: '',
      },
    })

    await vi.waitFor(() => {
      const entries = Object.values(adapter.sdkStores.saved.getState().entries)
      expect(entries.some(e => e.deleted === true && e.text === '')).toBe(true)
      expect(savedCalls.some(c => c.body === '')).toBe(true)
    })
  })
})

// =============================================================================
// 6. Server MAM Fulltext Search (XEP-0431)
// =============================================================================
describe('6. Server MAM Fulltext Search (XEP-0431)', () => {
  it('dispatches server MAM fulltext queries for searchMessages and searchRoomMessages when urn:xmpp:mam:2#extended is supported', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('searchMessages', () => [])
    bridge.onCommand('fetchMam', () => ({ messages: [], complete: true }))
    bridge.onCommand('sendRawIq', () => `<iq type="result" id="ft-1"><fin xmlns="urn:xmpp:mam:2" complete="true"/></iq>`)

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        serverFeatures: [
          'urn:xmpp:mam:2',
          'urn:xmpp:mam:2#extended',
          'urn:xmpp:fulltext:0',
          'http://jabber.org/protocol/pubsub',
        ],
      }),
    )
    adapter.sdkStores.connection.getState().setMAMFulltextSearch(true)
    makeEligibleRoom(adapter, ROOM)
    bridge.dispatched.length = 0

    await adapter.messages.searchMessages({ query: 'quarterly', with: BOB })

    const chatServerFulltext = bridge.dispatched.filter(
      cmd =>
        (cmd.type === 'sendRawIq' &&
          cmd.iq_xml.includes('urn:xmpp:mam:2') &&
          cmd.iq_xml.includes('fulltext') &&
          cmd.iq_xml.includes('quarterly')) ||
        (cmd.type === 'fetchMam' &&
          'fulltext' in (cmd as Record<string, unknown>) &&
          (cmd as Record<string, unknown>).fulltext === 'quarterly'),
    )
    expect(chatServerFulltext.length).toBeGreaterThanOrEqual(1)

    bridge.dispatched.length = 0
    await adapter.messages.searchRoomMessages({ roomJid: ROOM, query: 'deploy' })

    const roomServerFulltext = bridge.dispatched.filter(
      cmd =>
        (cmd.type === 'sendRawIq' &&
          cmd.iq_xml.includes('urn:xmpp:mam:2') &&
          cmd.iq_xml.includes('fulltext') &&
          cmd.iq_xml.includes('deploy')) ||
        (cmd.type === 'fetchMam' &&
          cmd.archive_jid === ROOM &&
          'fulltext' in (cmd as Record<string, unknown>) &&
          (cmd as Record<string, unknown>).fulltext === 'deploy'),
    )
    expect(roomServerFulltext.length).toBeGreaterThanOrEqual(1)
  })
})

// =============================================================================
// 7. CoreBridgeE2EEAdapter confirmed bug suite
// =============================================================================
describe('7. CoreBridgeE2EEAdapter parity gaps', () => {
  it('notificationVerifierSnapshot never exports empty publicArmored strings for active peer keys', () => {
    const bridge = new MockCoreBridge('tauri')
    const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => e2ee.destroy())

    e2ee.applyAccountSnapshot(
      makeAccountSnapshot(ALICE, {
        peerKeys: {
          [BOB]: [
            // Exact Rust Core PeerKeySummary wire shape where publicArmored is absent
            makePeerKey(BOB, 'B'.repeat(64), {
              publicArmored: undefined,
              standing: { trust: 'verified', used: true, allowedDecisions: ['tofu', 'untrusted'] },
            }),
          ],
          [CAROL]: [
            makePeerKey(CAROL, 'C'.repeat(64), {
              publicArmored:
                '-----BEGIN PGP PUBLIC KEY BLOCK-----\nCAROLKEY\n-----END PGP PUBLIC KEY BLOCK-----',
              standing: { trust: 'verified', used: true, allowedDecisions: ['tofu', 'untrusted'] },
            }),
          ],
        },
      }),
    )

    const snapshot = e2ee.openpgpPlugin.notificationVerifierSnapshot(ALICE)
    expect(snapshot).not.toBeNull()
    expect(snapshot?.[CAROL]?.[0]?.publicArmored).toContain('-----BEGIN PGP PUBLIC KEY BLOCK-----')
    // Must NEVER export a peer verifier entry with an empty `publicArmored: ""`!
    for (const entries of Object.values(snapshot ?? {})) {
      for (const entry of entries) {
        expect(entry.publicArmored.trim().length).toBeGreaterThan(0)
      }
    }
  })

  it('retryKeychainAccess dispatches unlockOpenPgp to Rust Core so isLocked becomes false and deduplicates concurrent clicks', async () => {
    const bridge = new MockCoreBridge('tauri')
    const unlockedStatus = makeOpenPgpStatus({ hasKey: true, isLocked: false, recoveryNeeded: false })
    let currentStatus: OpenPgpAccountStatus = {
      hasKey: false,
      isLocked: true,
      recoveryNeeded: true,
      keyStorageUnavailable: true,
      vaultError: 'Keychain locked',
      secondaryKeys: [],
      trustVerdict: { status: 'awaiting-key' },
      publishedOnServer: true,
      pqcPinnedPeers: [],
      ownKeyConflict: null,
      keychainBacked: true,
    }

    let resolveUnlock!: () => void
    const unlockGate = new Promise<void>(resolve => {
      resolveUnlock = resolve
    })

    bridge.onCommand('unlockOpenPgp', async () => {
      await unlockGate
      currentStatus = unlockedStatus
      return currentStatus
    })
    bridge.onCommand('getOpenPgpStatus', () => currentStatus)
    bridge.onCommand('publishPublicKey', () => currentStatus)

    const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => e2ee.destroy())
    e2ee.applyAccountSnapshot(makeAccountSnapshot(ALICE, { openpgp: currentStatus }))
    expect(e2ee.openpgpPlugin.isLocked()).toBe(true)

    const p1 = e2ee.openpgpPlugin.retryKeychainAccess()
    const p2 = e2ee.openpgpPlugin.retryKeychainAccess()
    resolveUnlock()
    const [r1, r2] = await Promise.all([p1, p2])

    const unlockCalls = bridge.dispatched.filter(cmd => cmd.type === 'unlockOpenPgp')
    expect(unlockCalls).toHaveLength(1)
    expect(e2ee.openpgpPlugin.isLocked()).toBe(false)
    expect(r1.fingerprint).toBe(unlockedStatus.primaryKey!.fingerprint)
    expect(r2.fingerprint).toBe(unlockedStatus.primaryKey!.fingerprint)
  })

  it('inspectSecretKeyBackup detects replaced server backup ("changed") and post-rotation unbacked subkey ("out-of-date")', async () => {
    const bridge = new MockCoreBridge('tauri')
    const primaryFp = 'A'.repeat(64)
    const oldSubFp = '1'.repeat(64)
    const rotatedSubFp = '2'.repeat(64)
    const originalBlobHash = 'a'.repeat(64)
    const replacedBlobHash = 'b'.repeat(64)

    // Seed local confirmed backup identity record (FLM-411) for original key + original blob hash.
    writeBackupIdentity(ALICE, {
      version: 1,
      packetsSha256: originalBlobHash,
      fingerprints: [primaryFp, oldSubFp].sort(),
      confirmedBy: 'publish',
      confirmedAt: '2026-02-01T00:00:00Z',
    })
    localStorage.setItem(`fluux:openpgp:backed-up-fp:${ALICE}`, primaryFp)

    // Case A: Another device replaced the server PEP backup with a different blob/code -> 'changed'
    bridge.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [],
      hasSecretKeyBackup: true,
      backupSha256: replacedBlobHash,
      packetsSha256: replacedBlobHash,
      ownKeyConflict: null,
    }))

    const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => e2ee.destroy())
    e2ee.applyAccountSnapshot(
      makeAccountSnapshot(ALICE, {
        openpgp: makeOpenPgpStatus({
          primaryKey: {
            ...makeOpenPgpStatus().primaryKey!,
            fingerprint: primaryFp,
            componentFingerprints: [primaryFp, oldSubFp],
          },
        }),
      }),
    )

    expect(await e2ee.openpgpPlugin.inspectSecretKeyBackup()).toBe('changed')

    // Case B: Server still holds the original blob hash, but local encryption subkey was rotated
    // and backup re-upload failed -> 'out-of-date' (NOT 'confirmed'!).
    bridge.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [],
      hasSecretKeyBackup: true,
      backupSha256: originalBlobHash,
      packetsSha256: originalBlobHash,
      ownKeyConflict: null,
    }))
    e2ee.applyAccountSnapshot(
      makeAccountSnapshot(ALICE, {
        openpgp: makeOpenPgpStatus({
          primaryKey: {
            ...makeOpenPgpStatus().primaryKey!,
            fingerprint: primaryFp,
            componentFingerprints: [primaryFp, rotatedSubFp],
          },
        }),
      }),
    )

    expect(await e2ee.openpgpPlugin.inspectSecretKeyBackup()).toBe('out-of-date')
  })

  it('unlock() with stale local key falls back to server backup auto-recovery and raises KeyPickerRequiredError on multi-key backup', async () => {
    const lockedStatus: OpenPgpAccountStatus = {
      hasKey: false,
      isLocked: true,
      lockedFingerprint: '9'.repeat(64),
      secondaryKeys: [],
      trustVerdict: { status: 'awaiting-key' },
      publishedOnServer: true,
      pqcPinnedPeers: [],
      ownKeyConflict: null,
      keychainBacked: false,
    }
    const unlockedStatus = makeOpenPgpStatus({ hasKey: true, isLocked: false })

    // 7d-1: Single-key server backup auto-recovery fallback
    const bridge1 = new MockCoreBridge('wasm-worker')
    bridge1.onCommand('unlockOpenPgp', () =>
      Promise.reject(new CoreBridgeError('openpgp_error', 'Wrong passphrase for local secret key')),
    )
    bridge1.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [{ fingerprint: unlockedStatus.primaryKey!.fingerprint }],
      hasSecretKeyBackup: true,
      ownKeyConflict: null,
    }))
    bridge1.onCommand('verifyBackupCode', () => ({
      primaryFingerprint: unlockedStatus.primaryKey!.fingerprint,
      fingerprints: [unlockedStatus.primaryKey!.fingerprint],
      candidates: [unlockedStatus.primaryKey!],
    }))
    bridge1.onCommand('restoreBackup', () => ({
      fingerprint: unlockedStatus.primaryKey!.fingerprint,
      primaryKey: unlockedStatus.primaryKey!,
    }))
    bridge1.onCommand('getOpenPgpStatus', () => unlockedStatus)

    const e2ee1 = new CoreBridgeE2EEAdapter({ bridge: bridge1, accountJid: ALICE })
    cleanupFns.push(() => e2ee1.destroy())
    e2ee1.applyAccountSnapshot(makeAccountSnapshot(ALICE, { openpgp: lockedStatus }))

    const result = await e2ee1.openpgpPlugin.unlock('server-recovery-code-2026')
    expect(result).toEqual({ recovered: true })

    // 7d-2: Multi-key server backup raises KeyPickerRequiredError
    const fp1 = 'A'.repeat(64)
    const fp2 = 'B'.repeat(64)
    const bridge2 = new MockCoreBridge('wasm-worker')
    bridge2.onCommand('unlockOpenPgp', () =>
      Promise.reject(new CoreBridgeError('openpgp_error', 'Wrong passphrase for local secret key')),
    )
    bridge2.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [{ fingerprint: fp1 }, { fingerprint: fp2 }],
      hasSecretKeyBackup: true,
      ownKeyConflict: null,
    }))
    bridge2.onCommand('verifyBackupCode', () => ({
      primaryFingerprint: fp1,
      fingerprints: [fp1, fp2],
      candidates: [
        { ...unlockedStatus.primaryKey!, fingerprint: fp1 },
        { ...unlockedStatus.primaryKey!, fingerprint: fp2 },
      ],
    }))
    bridge2.onCommand('getOpenPgpStatus', () => lockedStatus)

    const e2ee2 = new CoreBridgeE2EEAdapter({ bridge: bridge2, accountJid: ALICE })
    cleanupFns.push(() => e2ee2.destroy())
    e2ee2.applyAccountSnapshot(makeAccountSnapshot(ALICE, { openpgp: lockedStatus }))

    await expect(
      e2ee2.openpgpPlugin.unlock('multi-key-recovery-code'),
    ).rejects.toBeInstanceOf(KeyPickerRequiredError)
  })

  it('exportKeyToFile emits Passphrase-Format: xep0373 armor header and sanitizes unsafe filenames (.., .hidden, /)', async () => {
    const rawArmoredMessage =
      '-----BEGIN PGP MESSAGE-----\n\nYWJjZGVm\n=1234\n-----END PGP MESSAGE-----'

    const capturedDownloads: Array<{ filename: string; content: string }> = []
    const origCreateObjectURL = URL.createObjectURL
    const origRevokeObjectURL = URL.revokeObjectURL
    const origCreateElement = document.createElement.bind(document)

    let latestBlobText = ''
    URL.createObjectURL = vi.fn((blob: Blob | MediaSource) => {
      if (blob instanceof Blob) {
        // Capture synchronous text via FileReader-less blob parts fallback or async text later
        void blob.text().then(t => {
          latestBlobText = t
        })
      }
      return 'blob:mock-export'
    })
    URL.revokeObjectURL = vi.fn()

    // Capture raw Blob constructor text synchronously so there are zero microtask races.
    const OriginalBlob = globalThis.Blob
    let lastBlobParts: BlobPart[] = []
    vi.stubGlobal(
      'Blob',
      class CapturingBlob extends OriginalBlob {
        constructor(parts?: BlobPart[], options?: BlobPropertyBag) {
          super(parts, options)
          lastBlobParts = parts ?? []
        }
      },
    )
    cleanupFns.push(() => {
      URL.createObjectURL = origCreateObjectURL
      URL.revokeObjectURL = origRevokeObjectURL
      vi.unstubAllGlobals()
    })

    vi.spyOn(document, 'createElement').mockImplementation(((tagName: string) => {
      const el = origCreateElement(tagName)
      if (tagName.toLowerCase() === 'a') {
        vi.spyOn(el as HTMLAnchorElement, 'click').mockImplementation(() => {
          capturedDownloads.push({
            filename: (el as HTMLAnchorElement).download,
            content: lastBlobParts.map(p => String(p)).join(''),
          })
        })
      }
      return el
    }) as typeof document.createElement)

    for (const unsafeJid of ['..', '.hidden', 'alice/../evil@example.com', 'dir\\..\\secret']) {
      const bridge = new MockCoreBridge('wasm-worker')
      bridge.onCommand('createBackup', () => ({ published: false, armored: rawArmoredMessage }))
      const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: unsafeJid })
      cleanupFns.push(() => e2ee.destroy())

      const ok = await e2ee.openpgpPlugin.exportKeyToFile('correct-horse-battery')
      expect(ok).toBe(true)
    }

    expect(capturedDownloads).toHaveLength(4)
    for (const { filename, content } of capturedDownloads) {
      expect(content).toMatch(/^Passphrase-Format:\s*xep0373$/m)
      expect(filename).not.toContain('..')
      expect(filename).not.toContain('/')
      expect(filename).not.toContain('\\')
      expect(filename.startsWith('.')).toBe(false)
      expect(filename).not.toMatch(/openpgp-backup-\./)
    }
    void latestBlobText
  })

  it('getConversationSecurity covers the full 1:1 and MUC security matrix', async () => {
    const bridge = new MockCoreBridge('tauri')
    bridge.onCommand('discoverPeerKeys', () => [])
    const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => e2ee.destroy())

    // 1:1 partlyVerified (1 verified + 1 tofu used)
    e2ee.applyAccountSnapshot(
      makeAccountSnapshot(ALICE, {
        peerKeys: {
          [BOB]: [
            makePeerKey(BOB, '1'.repeat(64), {
              standing: { trust: 'verified', used: true, allowedDecisions: ['tofu', 'untrusted'] },
            }),
            makePeerKey(BOB, '2'.repeat(64), {
              standing: { trust: 'tofu', used: true, allowedDecisions: ['verified', 'untrusted'] },
            }),
          ],
        },
      }),
    )
    expect(await e2ee.getConversationSecurity({ kind: 'direct', peer: BOB })).toMatchObject({
      kind: 'encrypted',
      trust: 'tofu',
      used: 2,
      verified: 1,
      partlyVerified: true,
    })

    // 1:1 new contact (brand-new unverified TOFU key -> isNew: true)
    e2ee.applyAccountSnapshot(
      makeAccountSnapshot(ALICE, {
        peerKeys: {
          [CAROL]: [
            makePeerKey(CAROL, '3'.repeat(64), {
              createdAt: new Date().toISOString(),
              standing: { trust: 'tofu', used: true, allowedDecisions: ['verified', 'untrusted'] },
            }),
          ],
        },
      }),
    )
    expect(await e2ee.getConversationSecurity({ kind: 'direct', peer: CAROL })).toMatchObject({
      kind: 'encrypted',
      trust: 'tofu',
      isNew: true,
    })

    // 1:1 needsDecision
    e2ee.applyAccountSnapshot(
      makeAccountSnapshot(ALICE, {
        peerKeys: {
          [BOB]: [
            makePeerKey(BOB, '4'.repeat(64), {
              standing: {
                trust: 'unknown',
                used: false,
                notUsedReason: 'awaiting-decision',
                allowedDecisions: ['verified', 'tofu', 'untrusted'],
              },
            }),
          ],
        },
      }),
    )
    expect(await e2ee.getConversationSecurity({ kind: 'direct', peer: BOB })).toMatchObject({
      kind: 'needsDecision',
      waiting: 1,
      pending: 0,
    })

    // 1:1 locked
    e2ee.applyAccountSnapshot(
      makeAccountSnapshot(ALICE, {
        openpgp: makeOpenPgpStatus({ hasKey: false, isLocked: true }),
        peerKeys: {
          [BOB]: [makePeerKey(BOB, '5'.repeat(64))],
        },
      }),
    )
    expect(await e2ee.getConversationSecurity({ kind: 'direct', peer: BOB })).toMatchObject({
      kind: 'locked',
      protocolId: 'openpgp',
    })

    // 1:1 unusable (distrusted)
    e2ee.applyAccountSnapshot(
      makeAccountSnapshot(ALICE, {
        peerKeys: {
          [BOB]: [
            makePeerKey(BOB, '6'.repeat(64), {
              standing: {
                trust: 'untrusted',
                used: false,
                notUsedReason: 'distrusted',
                allowedDecisions: ['verified', 'tofu'],
              },
            }),
          ],
        },
      }),
    )
    expect(await e2ee.getConversationSecurity({ kind: 'direct', peer: BOB })).toMatchObject({
      kind: 'unusable',
      problems: [expect.objectContaining({ code: 'distrusted' })],
    })

    // MUC missingKeyPeers
    e2ee.applyAccountSnapshot(
      makeAccountSnapshot(ALICE, {
        peerKeys: {
          [BOB]: [
            makePeerKey(BOB, '7'.repeat(64), {
              standing: { trust: 'verified', used: true, allowedDecisions: ['tofu', 'untrusted'] },
            }),
          ],
          [CAROL]: [],
        },
      }),
    )
    expect(
      await e2ee.getConversationSecurity({
        kind: 'muc',
        room: ROOM,
        participants: [BOB, CAROL],
        required: true,
        eligible: true,
      }),
    ).toMatchObject({
      kind: 'encrypted',
      trust: 'verified',
      memberCount: 1,
      verifiedMembers: 1,
      missingKeyPeers: [CAROL],
    })

    // MUC needsDecision
    e2ee.applyAccountSnapshot(
      makeAccountSnapshot(ALICE, {
        peerKeys: {
          [BOB]: [
            makePeerKey(BOB, '8'.repeat(64), {
              standing: {
                trust: 'unknown',
                used: false,
                notUsedReason: 'awaiting-decision',
                allowedDecisions: ['verified', 'tofu', 'untrusted'],
              },
            }),
          ],
        },
      }),
    )
    expect(
      await e2ee.getConversationSecurity({
        kind: 'muc',
        room: ROOM,
        participants: [BOB],
        required: true,
        eligible: true,
      }),
    ).toMatchObject({
      kind: 'needsDecision',
      peers: [BOB],
      waiting: 1,
    })

    // MUC room-ineligible
    expect(
      await e2ee.getConversationSecurity({
        kind: 'muc',
        room: ROOM,
        participants: [BOB],
        required: true,
        eligible: false,
        ineligibilityReason: 'Room must be members-only and non-anonymous',
      }),
    ).toMatchObject({
      kind: 'unusable',
      problems: [expect.objectContaining({ code: 'room-ineligible' })],
    })

    // MUC unusable (distrusted participant)
    e2ee.applyAccountSnapshot(
      makeAccountSnapshot(ALICE, {
        peerKeys: {
          [BOB]: [
            makePeerKey(BOB, '9'.repeat(64), {
              standing: {
                trust: 'untrusted',
                used: false,
                notUsedReason: 'distrusted',
                allowedDecisions: ['verified', 'tofu'],
              },
            }),
          ],
        },
      }),
    )
    expect(
      await e2ee.getConversationSecurity({
        kind: 'muc',
        room: ROOM,
        participants: [BOB],
        required: true,
        eligible: true,
      }),
    ).toMatchObject({
      kind: 'unusable',
      problems: [expect.objectContaining({ code: 'distrusted', peer: BOB })],
    })
  })
})

// =============================================================================
// 8. adminXml.ts direct unit tests
// =============================================================================
describe('8. adminXml.ts direct unit tests', () => {
  it('parseAdminLastLoginTimestamp handles ISO, ejabberd space-UTC, whitespace, localized online phrases, and garbage', () => {
    expect(parseAdminLastLoginTimestamp('2026-03-15T10:20:30Z')).toBe(
      Date.UTC(2026, 2, 15, 10, 20, 30),
    )
    expect(parseAdminLastLoginTimestamp('2026-03-15 10:20:30')).toBe(
      Date.UTC(2026, 2, 15, 10, 20, 30),
    )
    expect(parseAdminLastLoginTimestamp('   2026-03-15 10:20:30   ')).toBe(
      Date.UTC(2026, 2, 15, 10, 20, 30),
    )
    expect(parseAdminLastLoginTimestamp('Online')).toBeNull()
    expect(parseAdminLastLoginTimestamp('Currently online')).toBeNull()
    expect(parseAdminLastLoginTimestamp('在线')).toBeNull()
    expect(parseAdminLastLoginTimestamp('never')).toBeNull()
    expect(parseAdminLastLoginTimestamp('not-a-timestamp')).toBeNull()
    expect(parseAdminLastLoginTimestamp('')).toBeNull()
    expect(parseAdminLastLoginTimestamp('   \t\n  ')).toBeNull()
  })

  it('buildDataFormSubmitXml and parseDataFormElement handle array values, FORM_TYPE dedup, XML escaping, and empty values', () => {
    expect(buildDataFormSubmitXml(undefined)).toBe('<x xmlns="jabber:x:data" type="submit"/>')

    const submittedXml = buildDataFormSubmitXml({
      FORM_TYPE: 'http://jabber.org/protocol/admin',
      accountjids: ['alice@example.com', 'bob@example.com'],
      'note<script>&"': 'Tom & Jerry <3 "quotes"',
      enabled: true,
      disabled: false,
      emptyNote: '',
      skippedNull: null,
      skippedUndefined: undefined,
    })

    // Ensure XML escaping on both attribute names and text values, and no duplicate FORM_TYPE.
    expect(submittedXml).toContain('var="note&lt;script&gt;&amp;&quot;"')
    expect(submittedXml).toContain('<value>Tom &amp; Jerry &lt;3 "quotes"</value>')
    expect(submittedXml.match(/var="FORM_TYPE"/g)).toHaveLength(1)
    expect(submittedXml).not.toContain('skippedNull')
    expect(submittedXml).not.toContain('skippedUndefined')

    const parsedSubmit = parseXmlElement(submittedXml)
    expect(parsedSubmit).not.toBeNull()
    const submitForm = parseDataFormElement(parsedSubmit!)
    expect(submitForm.type).toBe('submit')
    expect(submitForm.fields.find(f => f.var === 'FORM_TYPE')?.value).toBe(
      'http://jabber.org/protocol/admin',
    )
    expect(submitForm.fields.find(f => f.var === 'accountjids')?.value).toEqual([
      'alice@example.com',
      'bob@example.com',
    ])
    expect(submitForm.fields.find(f => f.var === 'note<script>&"')?.value).toBe(
      'Tom & Jerry <3 "quotes"',
    )
    expect(submitForm.fields.find(f => f.var === 'enabled')?.value).toBe('1')
    expect(submitForm.fields.find(f => f.var === 'disabled')?.value).toBe('0')
    expect(submitForm.fields.find(f => f.var === 'emptyNote')?.value).toBe('')

    // Parse a full server-returned form with title, instructions, options, required, and list-multi.
    const serverFormEl = parseXmlElement(
      `<x xmlns="jabber:x:data" type="form">` +
        `<title>Add User</title>` +
        `<instructions>Fill in the fields below.</instructions>` +
        `<field var="FORM_TYPE" type="hidden"><value>http://jabber.org/protocol/admin</value></field>` +
        `<field var="roles" type="list-multi" label="Roles">` +
        `<required/>` +
        `<desc>Select one or more roles</desc>` +
        `<option label="Admin"><value>admin</value></option>` +
        `<option label="Member"><value>member</value></option>` +
        `<value>admin</value>` +
        `</field>` +
        `<field var="empty_field" type="text-single"/>` +
        `</x>`,
    )
    expect(serverFormEl).not.toBeNull()
    const parsedForm = parseDataFormElement(serverFormEl!)
    expect(parsedForm.title).toBe('Add User')
    expect(parsedForm.instructions).toEqual(['Fill in the fields below.'])
    const rolesField = parsedForm.fields.find(f => f.var === 'roles')
    expect(rolesField?.required).toBe(true)
    expect(rolesField?.desc).toBe('Select one or more roles')
    expect(rolesField?.value).toEqual(['admin'])
    expect(rolesField?.options).toEqual([
      { label: 'Admin', value: 'admin' },
      { label: 'Member', value: 'member' },
    ])
    const emptyField = parsedForm.fields.find(f => f.var === 'empty_field')
    expect(emptyField?.value).toBeUndefined()
  })
})

// =============================================================================
// 11. Frontend CoreBridge & Store Projection Performance Optimizations
// =============================================================================
describe('11. CoreBridge IPC deduplication, throttling, MDS coalescing, and projection batching', () => {
  it('deduplicates overlapping avatar hydration calls via avatarNetworkInFlight', async () => {
    const bridge = new MockCoreBridge('tauri')
    let releaseBatch!: (value: unknown) => void
    let fetchBatchCalls = 0
    bridge.onCommand('getCachedAvatars', () => ({ avatars: {}, cachedMisses: [] }))
    bridge.onCommand('fetchAvatarsBatch', () => {
      fetchBatchCalls += 1
      return new Promise(resolve => {
        releaseBatch = resolve
      })
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const snap = makeAccountSnapshot(ALICE, {
      status: { state: 'connected' },
      roster: [
        { jid: BOB, name: 'Bob', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null },
        { jid: CAROL, name: 'Carol', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null },
      ],
    })
    adapter.hydrateFromSnapshot(snap)
    // Overlapping triggers while the first fetchAvatarsBatch is still in flight
    bridge.emit({
      type: 'rosterUpdated',
      account_jid: ALICE,
      roster: snap.roster,
    })
    bridge.emit({
      type: 'bookmarksUpdated',
      account_jid: ALICE,
      bookmarks: [],
    })

    await vi.waitFor(() => {
      expect(fetchBatchCalls).toBe(1)
    })
    // Allow microtasks/timers from overlapping hydration calls to settle
    await new Promise(r => setTimeout(r, 20))
    expect(fetchBatchCalls).toBe(1)

    releaseBatch({
      avatars: {
        [BOB]: { dataUrl: 'data:image/png;base64,AAAA', hash: 'h-bob' },
        [CAROL]: { dataUrl: 'data:image/png;base64,BBBB', hash: 'h-carol' },
      },
      cachedMisses: [],
    })
    await vi.waitFor(() => {
      expect(adapter.sdkStores.roster.getState().getContact(BOB)?.avatar).toBe('data:image/png;base64,AAAA')
    })
    expect(fetchBatchCalls).toBe(1)
  })

  it('throttles refreshContactAvatar within minIntervalMs and bypasses throttle on force: true', async () => {
    const bridge = new MockCoreBridge('tauri')
    let fetchAvatarCalls = 0
    bridge.onCommand('fetchAvatar', () => {
      fetchAvatarCalls += 1
      return { dataUrl: `data:image/png;base64,AAA${fetchAvatarCalls}`, hash: `h-${fetchAvatarCalls}` }
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        status: { state: 'connected' },
        roster: [
          { jid: BOB, name: 'Bob', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null },
        ],
      }),
    )

    const first = await adapter.profile.refreshContactAvatar(BOB)
    expect(first).toBe('data:image/png;base64,AAA1')
    expect(fetchAvatarCalls).toBe(1)

    // Immediate second call within default 300s interval must short-circuit without IPC
    const second = await adapter.profile.refreshContactAvatar(BOB)
    expect(second).toBe('data:image/png;base64,AAA1')
    expect(fetchAvatarCalls).toBe(1)

    // Explicit force: true bypasses the throttle
    const forced = await adapter.profile.refreshContactAvatar(BOB, { force: true })
    expect(forced).toBe('data:image/png;base64,AAA2')
    expect(fetchAvatarCalls).toBe(2)
  })

  it('coalesces rapid live messageReceived private MDS publications into one PEP IQ and flushes on leaveRoom', async () => {
    vi.useFakeTimers()
    try {
      const bridge = new MockCoreBridge('wasm-worker')
      bridge.onCommand('sendRawIq', () => `<iq type="result" id="mds-ok"/>`)

      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())
      adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE, { status: { state: 'connected' } }))
      makeEligibleRoom(adapter, ROOM)
      adapter.sdkStores.room.getState().setActiveRoom(ROOM)
      adapter.sdkStores.connection.getState().setWindowVisible(true)
      const viewportKey = { kind: 'room' as const, entityId: ROOM, accountScope: ALICE }
      reportViewport(viewportKey, currentViewportGeneration(viewportKey), 'at-edge')
      bridge.dispatched.length = 0

      // Burst of 5 incoming live messages in an active open room with public read markers OFF
      for (let i = 1; i <= 5; i += 1) {
        bridge.emit({
          type: 'messageReceived',
          account_jid: ALICE,
          from_archive: false,
          message: makeMessage(ALICE, ROOM, `burst-${i}`, {
            stanza_id: `sid-burst-${i}`,
            sender_jid: `${ROOM}/bob`,
            sender_nick: 'bob',
            occupant_id: 'occ-bob',
            body: `Burst ${i}`,
            timestamp_ms: 1_700_000_000_000 + i * 1000,
          }),
        })
      }

      const mdsIqs = () =>
        bridge.dispatched.filter(
          cmd => cmd.type === 'sendRawIq' && cmd.iq_xml.includes('urn:xmpp:mds:displayed:0'),
        )

      // Before debounce elapses, zero PEP IQs have fired
      expect(mdsIqs()).toHaveLength(0)

      // After 350ms trailing debounce, exactly ONE PEP IQ fires with the newest stanza_id
      await vi.advanceTimersByTimeAsync(360)
      expect(mdsIqs()).toHaveLength(1)
      const firstIq = mdsIqs()[0]
      expect(firstIq.type === 'sendRawIq' && firstIq.iq_xml).toContain('sid-burst-5')

      // Another message arrives and leaveRoom flushes the pending timer immediately without waiting 350ms
      bridge.emit({
        type: 'messageReceived',
        account_jid: ALICE,
        from_archive: false,
        message: makeMessage(ALICE, ROOM, 'burst-6', {
          stanza_id: 'sid-burst-6',
          sender_jid: `${ROOM}/bob`,
          sender_nick: 'bob',
          occupant_id: 'occ-bob',
          body: 'Burst 6',
          timestamp_ms: 1_700_000_006_000,
        }),
      })
      expect(mdsIqs()).toHaveLength(1)

      await adapter.rooms.leaveRoom(ROOM)
      expect(mdsIqs()).toHaveLength(2)
      const flushedIq = mdsIqs()[1]
      expect(flushedIq.type === 'sendRawIq' && flushedIq.iq_xml).toContain('sid-burst-6')
    } finally {
      vi.useRealTimers()
    }
  })

  it('skips DOMParser for ordinary groupchat messages carrying muc#user while parsing polls and whispers', () => {
    const parseSpy = vi.spyOn(DOMParser.prototype, 'parseFromString')
    try {
      const ordinaryGroupchat = makeMessage(ALICE, ROOM, 'gc-1', {
        sender_jid: `${ROOM}/bob`,
        sender_nick: 'bob',
        body: 'Hello everyone',
        raw_xml:
          `<message type="groupchat" from="${ROOM}/bob" to="${ALICE}">` +
          `<body>Hello everyone</body>` +
          `<x xmlns="http://jabber.org/protocol/muc#user"><item affiliation="member" role="participant"/></x>` +
          `</message>`,
      })
      const mappedOrdinary = mapRoomMessageRecordWithOwnNick(ordinaryGroupchat, 'alice')
      expect(Boolean(mappedOrdinary.isPrivate)).toBe(false)
      expect(mappedOrdinary.poll).toBeUndefined()
      expect(parseSpy).not.toHaveBeenCalled()

      // Whispers (type="chat") still invoke DOMParser
      const whisper = makeMessage(ALICE, ROOM, 'whisper-1', {
        sender_jid: `${ROOM}/bob`,
        sender_nick: 'bob',
        body: 'Psst',
        raw_xml:
          `<message type="chat" from="${ROOM}/bob" to="${ROOM}/alice">` +
          `<body>Psst</body>` +
          `<x xmlns="http://jabber.org/protocol/muc#user"/>` +
          `</message>`,
      })
      const mappedWhisper = mapRoomMessageRecordWithOwnNick(whisper, 'alice')
      expect(mappedWhisper.isPrivate).toBe(true)
      expect(parseSpy).toHaveBeenCalledTimes(1)

      // Polls (urn:fluux:poll:0) still invoke DOMParser
      const pollMsg = makeMessage(ALICE, ROOM, 'poll-1', {
        sender_jid: `${ROOM}/bob`,
        sender_nick: 'bob',
        body: 'Lunch?',
        raw_xml:
          `<message type="groupchat" from="${ROOM}/bob" to="${ALICE}">` +
          `<body>Lunch?</body>` +
          `<poll xmlns="urn:fluux:poll:0"><title>Lunch?</title><option emoji="🍕">Pizza</option></poll>` +
          `</message>`,
      })
      const mappedPoll = mapRoomMessageRecordWithOwnNick(pollMsg, 'alice')
      expect(mappedPoll.poll?.title).toBe('Lunch?')
      expect(parseSpy).toHaveBeenCalledTimes(2)
    } finally {
      parseSpy.mockRestore()
    }
  })

  it('batches bookmarksUpdated additions, updates, and removals into a single roomStore update', () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    // Seed one existing bookmarked room that will be removed and one that will be updated
    applyEventToSdkStores(
      {
        type: 'bookmarksUpdated',
        account_jid: ALICE,
        bookmarks: [
          { room_jid: 'old@conference.example.com', name: 'Old', nick: 'alice', autojoin: true, password: null, notify_level: null },
          { room_jid: 'keep@conference.example.com', name: 'Keep v1', nick: 'alice', autojoin: true, password: null, notify_level: null },
        ],
      },
      adapter.sdkStores,
      ALICE,
    )

    let roomStoreNotifications = 0
    const unsub = adapter.sdkStores.room.subscribe(() => {
      roomStoreNotifications += 1
    })
    try {
      applyEventToSdkStores(
        {
          type: 'bookmarksUpdated',
          account_jid: ALICE,
          bookmarks: [
            { room_jid: 'keep@conference.example.com', name: 'Keep v2', nick: 'alice', autojoin: true, password: null, notify_level: 'all' },
            { room_jid: 'new1@conference.example.com', name: 'New 1', nick: 'alice', autojoin: true, password: null, notify_level: null },
            { room_jid: 'new2@conference.example.com', name: 'New 2', nick: 'alice', autojoin: false, password: null, notify_level: 'none' },
          ],
        },
        adapter.sdkStores,
        ALICE,
      )
    } finally {
      unsub()
    }

    expect(roomStoreNotifications).toBe(1)
    const rooms = adapter.sdkStores.room.getState().rooms
    expect(rooms.has('old@conference.example.com')).toBe(false)
    expect(rooms.get('keep@conference.example.com')?.name).toBe('Keep v2')
    expect(rooms.get('keep@conference.example.com')?.notifyAllPersistent).toBe(true)
    expect(rooms.get('new1@conference.example.com')?.name).toBe('New 1')
    expect(rooms.get('new2@conference.example.com')?.notifyOffPersistent).toBe(true)
    expect(adapter.sdkStores.room.getState().bookmarksLoaded).toBe(true)
  })

  it('discovers XEP-0313 §3 urn:xmpp:mam:2 on Prosody bare JID when domain disco omits it and auto-fetches active empty 1:1 chat', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const rawIqTargets: string[] = []
    const mamCalls: Array<Record<string, unknown>> = []

    bridge.onCommand('sendRawIq', cmd => {
      const xml = String((cmd as { iq_xml?: string }).iq_xml ?? '')
      const toMatch = xml.match(/to="([^"]+)"/)
      const to = toMatch?.[1] ?? ''
      rawIqTargets.push(to)
      if (to === 'example.com') {
        // Prosody domain disco#info: NO urn:xmpp:mam:2
        return {
          xml:
            '<iq type="result" from="example.com">' +
            '<query xmlns="http://jabber.org/protocol/disco#info">' +
            '<identity category="server" type="im" name="Prosody"/>' +
            '<feature var="urn:xmpp:carbons:2"/>' +
            '<feature var="urn:xmpp:blocking"/>' +
            '</query></iq>',
        }
      }
      if (to === ALICE) {
        // Prosody bare-JID disco#info: advertises urn:xmpp:mam:2 + urn:xmpp:fulltext:0
        return {
          xml:
            `<iq type="result" from="${ALICE}">` +
            '<query xmlns="http://jabber.org/protocol/disco#info">' +
            '<feature var="urn:xmpp:mam:2"/>' +
            '<feature var="urn:xmpp:mam:2#extended"/>' +
            '<feature var="urn:xmpp:fulltext:0"/>' +
            '</query></iq>',
        }
      }
      return { xml: '<iq type="result"/>' }
    })
    bridge.onCommand('loadMessages', () => {
      if (mamCalls.length > 0) {
        return [makeMessage(ALICE, BOB, 'prosody-mam-1', { body: 'Recovered from Prosody MAM' })]
      }
      return []
    })
    bridge.onCommand('fetchMam', cmd => {
      mamCalls.push(cmd as unknown as Record<string, unknown>)
      return {
        complete: true,
        receivedCount: 1,
        rsm: { first: 'prosody-mam-1', last: 'prosody-mam-1', count: 1 },
      }
    })
    bridge.onCommand('listSavedMessages', () => [])
    bridge.onCommand('fetchVcard', () => ({}))
    bridge.onCommand('addAccount', () => ({ ok: true }))
    bridge.onCommand('connect', () => ({ ok: true }))
    bridge.onCommand('getSnapshot', () => ({
      generatedAtMs: Date.now(),
      unreadTotal: 0,
      accounts: [
        makeAccountSnapshot(ALICE, {
          status: { state: 'connected' },
          // Simulate stale domain-only features initially (without urn:xmpp:mam:2)
          serverFeatures: ['urn:xmpp:carbons:2', 'urn:xmpp:blocking'],
          conversations: [
            {
              account_jid: ALICE,
              jid: BOB,
              kind: 'chat',
              name: 'Bob',
              avatar_hash: null,
              last_message_id: null,
              last_message_preview: null,
              last_message_at: null,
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
          recentMessages: {},
        }),
      ],
    }))

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    // User already opened BOB before bare-JID disco completed
    const flushMicrotasks = () => Promise.resolve().then(() => Promise.resolve())
    adapter.sdkStores.chat.getState().setActiveConversation(BOB)
    await adapter.connect({ jid: ALICE, password: 'secret', server: 'wss://example.com/xmpp-websocket' })
    await flushMicrotasks()
    await new Promise(resolve => setTimeout(resolve, 20))
    await flushMicrotasks()

    expect(rawIqTargets).toContain(ALICE)
    expect(adapter.supportsMAM()).toBe(true)
    expect(adapter.sdkStores.connection.getState().serverInfo?.features).toContain('urn:xmpp:mam:2')
    expect(adapter.sdkStores.connection.getState().mamFulltextSearch).toBe(true)
    expect(mamCalls.some(c => c.with === BOB)).toBe(true)
    expect(adapter.sdkStores.chat.getState().messages.get(BOB)?.[0]?.body).toBe(
      'Recovered from Prosody MAM',
    )
  })

  it('serverCapabilitiesUpdated event enables supportsMAM() and triggers active empty chat MAM fetch', async () => {
    const bridge = new MockCoreBridge('tauri')
    const mamCalls: Array<Record<string, unknown>> = []
    bridge.onCommand('loadMessages', () =>
      mamCalls.length > 0 ? [makeMessage(ALICE, BOB, 'caps-ev-1', { body: 'Loaded after caps event' })] : [],
    )
    bridge.onCommand('fetchMam', cmd => {
      mamCalls.push(cmd as unknown as Record<string, unknown>)
      return { complete: true, receivedCount: 1, rsm: { first: 'caps-ev-1', last: 'caps-ev-1' } }
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        status: { state: 'connected' },
        serverFeatures: ['urn:xmpp:carbons:2'],
        recentMessages: {},
      }),
    )
    expect(adapter.supportsMAM()).toBe(false)

    const flushMicrotasks = () => Promise.resolve().then(() => Promise.resolve())
    adapter.sdkStores.chat.getState().setActiveConversation(BOB)
    await flushMicrotasks()
    expect(mamCalls).toHaveLength(0)

    bridge.emit({
      type: 'serverCapabilitiesUpdated',
      account_jid: ALICE,
      server_features: ['urn:xmpp:carbons:2', 'urn:xmpp:mam:2', 'urn:xmpp:fulltext:0'],
    })
    await flushMicrotasks()
    await flushMicrotasks()

    expect(adapter.supportsMAM()).toBe(true)
    expect(mamCalls).toHaveLength(1)
    expect(mamCalls[0].with).toBe(BOB)
  })

  it('queryMAM walks backward past signal-only MAM pages using receivedCount=0 from Rust Core', async () => {
    const bridge = new MockCoreBridge('tauri')
    const beforeArgs: Array<string | null | undefined> = []
    let page = 0
    bridge.onCommand('fetchMam', cmd => {
      beforeArgs.push((cmd as { before?: string | null }).before)
      page += 1
      if (page === 1) {
        return { complete: false, receivedCount: 0, rsm: { first: 'sig-page-first', last: 'sig-page-last' } }
      }
      return { complete: true, receivedCount: 1, rsm: { first: 'real-1', last: 'real-1' } }
    })
    bridge.onCommand('loadMessages', () => [
      makeMessage(ALICE, BOB, 'real-1', { body: 'Message behind signal-only page' }),
    ])

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        status: { state: 'connected' },
        serverFeatures: ['urn:xmpp:mam:2'],
      }),
    )

    const res = await adapter.messages.queryMAM({ with: BOB, max: 50 })
    expect(beforeArgs).toEqual(['', 'sig-page-first'])
    expect(res.messages).toHaveLength(1)
    expect(res.messages[0].body).toBe('Message behind signal-only page')
  })

  it('unlock() auto-selects server-advertised key from multi-key backup without raising KeyPickerRequiredError', async () => {
    const fp1 = 'A'.repeat(64)
    const fp2 = 'B'.repeat(64)
    const baseKey = makeOpenPgpStatus({ hasKey: true, isLocked: false }).primaryKey!

    // Case A: server advertises fp1 (index 0, primary) -> auto-restores with no picker and no promote
    const bridgeA = new MockCoreBridge('wasm-worker')
    const promotedA: string[] = []
    bridgeA.onCommand('getOpenPgpStatus', () =>
      makeOpenPgpStatus({ hasKey: false, isLocked: false, primaryKey: undefined }),
    )
    bridgeA.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [{ fingerprint: fp1 }],
      hasSecretKeyBackup: true,
      ownKeyConflict: null,
    }))
    bridgeA.onCommand('verifyBackupCode', () => ({
      primaryFingerprint: fp1,
      fingerprints: [fp1, fp2],
      candidates: [
        { ...baseKey, fingerprint: fp1 },
        { ...baseKey, fingerprint: fp2 },
      ],
    }))
    bridgeA.onCommand('listServerPublishedKeys', () => [{ fingerprint: fp1, isPostQuantum: true }])
    bridgeA.onCommand('restoreBackup', () => ({
      fingerprint: fp1,
      primaryKey: { ...baseKey, fingerprint: fp1 },
    }))
    bridgeA.onCommand('promoteSecondaryKey', cmd => {
      promotedA.push(String((cmd as { fingerprint?: string }).fingerprint ?? ''))
      return { fingerprint: fp1 }
    })

    const e2eeA = new CoreBridgeE2EEAdapter({ bridge: bridgeA, accountJid: ALICE })
    cleanupFns.push(() => e2eeA.destroy())
    e2eeA.applyAccountSnapshot(
      makeAccountSnapshot(ALICE, {
        openpgp: makeOpenPgpStatus({ hasKey: false, isLocked: false, primaryKey: undefined }),
      }),
    )

    const resA = await e2eeA.openpgpPlugin.unlock('backup-passphrase')
    expect(resA).toEqual({ recovered: true })
    expect(promotedA).toEqual([])

    // Case B: server advertises fp2 (index 1) -> auto-restores AND promotes fp2 to primary with no picker
    const bridgeB = new MockCoreBridge('wasm-worker')
    const promotedB: string[] = []
    bridgeB.onCommand('getOpenPgpStatus', () =>
      makeOpenPgpStatus({ hasKey: false, isLocked: false, primaryKey: undefined }),
    )
    bridgeB.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [{ fingerprint: fp2 }],
      hasSecretKeyBackup: true,
      ownKeyConflict: null,
    }))
    bridgeB.onCommand('verifyBackupCode', () => ({
      primaryFingerprint: fp1,
      fingerprints: [fp1, fp2],
      candidates: [
        { ...baseKey, fingerprint: fp1 },
        { ...baseKey, fingerprint: fp2 },
      ],
    }))
    bridgeB.onCommand('listServerPublishedKeys', () => [{ fingerprint: fp2, isPostQuantum: true }])
    bridgeB.onCommand('restoreBackup', () => ({
      fingerprint: fp1,
      primaryKey: { ...baseKey, fingerprint: fp1 },
    }))
    bridgeB.onCommand('promoteSecondaryKey', cmd => {
      promotedB.push(String((cmd as { fingerprint?: string }).fingerprint ?? ''))
      return { fingerprint: fp2 }
    })

    const e2eeB = new CoreBridgeE2EEAdapter({ bridge: bridgeB, accountJid: ALICE })
    cleanupFns.push(() => e2eeB.destroy())
    e2eeB.applyAccountSnapshot(
      makeAccountSnapshot(ALICE, {
        openpgp: makeOpenPgpStatus({ hasKey: false, isLocked: false, primaryKey: undefined }),
      }),
    )

    const resB = await e2eeB.openpgpPlugin.unlock('backup-passphrase')
    expect(resB).toEqual({ recovered: true })
    expect(promotedB).toEqual([fp2])
  })

  it('maps OMEMO / OMEMO 2 / unsupported EME records and previews to unsupportedEncryption without decryption-failure fallback', () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const adapter = new CoreBridgeClientAdapter({ bridge })
    cleanupFns.push(() => adapter.destroy())

    const omemoRec: MessageRecord = {
      id: 'omemo-1',
      account_jid: ALICE,
      conversation_jid: BOB,
      stanza_id: 's-omemo-1',
      origin_id: 'omemo-1',
      sender_jid: `${BOB}/phone`,
      sender_nick: null,
      occupant_id: null,
      outgoing: false,
      body: '[Encrypted with unsupported protocol (OMEMO)]',
      timestamp_ms: Date.now(),
      edited_at_ms: null,
      retracted: false,
      reply_to_id: null,
      reply_to_sender: null,
      attachments: [],
      reactions: [],
      security: {
        protocol_id: 'omemo',
        trust: 'rejected',
        fingerprint: null,
        notes: ['Unsupported encryption namespace: eu.siacs.conversations.axolotl'],
        decrypted_with_pqc: false,
      },
      delivery_state: 'delivered',
      raw_xml: null,
    }

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [
          {
            account_jid: ALICE,
            jid: BOB,
            kind: 'chat',
            name: 'Bob',
            avatar_hash: null,
            last_message_id: 'omemo-1',
            last_message_preview: '[Encrypted with unsupported protocol (OMEMO)]',
            last_message_at: omemoRec.timestamp_ms,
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
        ],
        recentMessages: { [BOB]: [omemoRec] },
      }),
    )

    const mapped = adapter.sdkStores.chat.getState().messages.get(BOB)?.[0]
    expect(mapped?.unsupportedEncryption).toEqual({
      namespace: 'eu.siacs.conversations.axolotl',
      name: 'OMEMO',
    })
    expect(mapped?.securityContext).toBeUndefined()
    expect(mapped?.contentAvailability).toBeUndefined()
    expect(mapped?.encryptedPayload).toBeUndefined()
    expect(mapped?.body).toBe('')
  })

  it('propagates isQuickChat on MUC invitations, suppresses stale quickchat-* 1:1 chats, and creates opaque non-members-only Quick Chats', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const adapter = new CoreBridgeClientAdapter({ bridge })
    cleanupFns.push(() => adapter.destroy())

    bridge.onCommand('createRoom', () => ({ created: true }))
    bridge.onCommand('inviteToRoom', () => ({ ok: true }))
    bridge.onCommand('saveBookmark', () => ({}))

    const staleQuickChat = 'quickchat-bob-legacy123@muc.example.com'
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        mucServiceJid: 'muc.example.com',
        conversations: [
          {
            account_jid: ALICE,
            jid: staleQuickChat,
            kind: 'chat',
            name: null,
            avatar_hash: null,
            last_message_id: 'inv-1',
            last_message_preview: 'invited you to the room',
            last_message_at: Date.now(),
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
        ],
        pendingInvitations: [
          {
            roomJid: staleQuickChat,
            from: BOB,
            reason: 'Join quick chat: Test',
            isQuickChat: true,
          },
        ],
      }),
    )

    // Stale polluted 1:1 quickchat-* conversation must NOT appear in chatStore.
    expect(adapter.sdkStores.chat.getState().hasConversation(staleQuickChat)).toBe(false)
    // Pending Quick Chat invitation MUST have isQuickChat: true in eventsStore.
    const inv = adapter.sdkStores.events.getState().mucInvitations.find(i => i.roomJid === staleQuickChat)
    expect(inv?.isQuickChat).toBe(true)

    // createQuickChat generates opaque room JID (no creator username) with members_only: false, is_public: false, allow_invites: true
    const createdQc = await adapter.rooms.createQuickChat('Alice', undefined, [BOB])
    expect(createdQc).toMatch(/^quickchat-[a-z0-9]+@muc\.example\.com$/)
    expect(createdQc).not.toContain('alice')
    const createCmd = bridge.dispatched.find(c => c.type === 'createRoom')
    expect(createCmd).toMatchObject({
      type: 'createRoom',
      room_jid: createdQc,
      members_only: false,
      persistent: false,
      is_public: false,
      allow_invites: true,
    })
    const inviteCmd = bridge.dispatched.find(c => c.type === 'inviteToRoom')
    expect(inviteCmd).toMatchObject({
      type: 'inviteToRoom',
      room_jid: createdQc,
      invitee_jid: BOB,
      is_quick_chat: true,
    })
  })

  it('auto-bookmarks normal rooms with autojoin: true on createRoom and on explicit joinRoom -> mucJoined (but never Quick Chats)', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const adapter = new CoreBridgeClientAdapter({ bridge })
    cleanupFns.push(() => adapter.destroy())

    bridge.onCommand('createRoom', () => ({ created: true }))
    bridge.onCommand('joinMuc', () => ({ roomJid: 'normal@muc.example.com', nick: 'alice' }))
    bridge.onCommand('saveBookmark', () => ({}))

    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE, { status: { state: 'connected' } }))

    // 1. createRoom auto-bookmarks with autojoin: true
    await adapter.rooms.createRoom('created@muc.example.com', 'alice', {
      name: 'Created Room',
      persistent: true,
    })
    const createdBm = bridge.dispatched.find(
      c => c.type === 'saveBookmark' && c.bookmark.room_jid === 'created@muc.example.com',
    )
    expect(createdBm).toMatchObject({
      type: 'saveBookmark',
      bookmark: { room_jid: 'created@muc.example.com', nick: 'alice', autojoin: true },
    })

    // 2. Explicit joinRoom -> mucJoined on unbookmarked normal room auto-bookmarks with autojoin: true
    await adapter.rooms.joinRoom('normal@muc.example.com', 'alice', { password: 'pw1' })
    bridge.emit({
      type: 'mucJoined',
      account_jid: ALICE,
      room_jid: 'normal@muc.example.com',
      nick: 'alice',
    })
    await Promise.resolve()
    const joinedBm = bridge.dispatched.find(
      c => c.type === 'saveBookmark' && c.bookmark.room_jid === 'normal@muc.example.com',
    )
    expect(joinedBm).toMatchObject({
      type: 'saveBookmark',
      bookmark: { room_jid: 'normal@muc.example.com', nick: 'alice', autojoin: true, password: 'pw1' },
    })

    // 3. Explicit joinRoom -> mucJoined on Quick Chat MUST NOT save a bookmark
    await adapter.rooms.joinRoom('quickchat-abc123@muc.example.com', 'alice', { isQuickChat: true })
    bridge.emit({
      type: 'mucJoined',
      account_jid: ALICE,
      room_jid: 'quickchat-abc123@muc.example.com',
      nick: 'alice',
    })
    await Promise.resolve()
    expect(
      bridge.dispatched.some(
        c => c.type === 'saveBookmark' && c.bookmark.room_jid === 'quickchat-abc123@muc.example.com',
      ),
    ).toBe(false)
  })
})
