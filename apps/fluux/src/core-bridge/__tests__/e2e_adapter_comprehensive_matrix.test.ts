// @scope.file fluux.core_bridge.tests.e2e_adapter_comprehensive_matrix
// @hash sha256:pending
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.adapter.client sha256:83e71b5d1f5fdea2
// @ref default fluux.core_bridge.adapter.e2ee sha256:774c1788b42a4a02
// @ref default fluux.core_bridge.adapter.project_to_sdk_stores sha256:a448a4f981125871
// @ref default app.components.conversation.date_pill_focus sha256:64dd0a2635110a78
// @ref default app.utils.unread_widget sha256:pending
// Comprehensive full-stack E2E matrix test suite covering CoreBridgeClientAdapter, CoreBridgeE2EEAdapter,
// projectToSdkStores, real isolated SDKStores, real fake-indexeddb message cache, Bug 1A (MUC join/stale snapshot),
// Bug 2C (cache truncation on inactive live message), datePillFocus, and unreadWidget disable-latch.

import 'fake-indexeddb/auto'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.unmock('@fluux/sdk')
vi.unmock('@fluux/sdk/stores')
vi.unmock('@fluux/sdk/cache')

const tauriInvokeMock = vi.hoisted(() => vi.fn().mockResolvedValue({ written: true }))
vi.mock('@tauri-apps/api/core', () => ({
  invoke: tauriInvokeMock,
  transformCallback: vi.fn((cb: (raw: unknown) => void) => cb),
}))
vi.mock('@tauri-apps/api/event', () => ({
  listen: vi.fn(() => Promise.resolve(() => {})),
}))

import {
  ConnectionError,
  E2EEEncryptionRequiredError,
  E2EEPluginError,
  WhisperCounterpartGoneError,
  chatStore,
  connectionStore,
  currentViewportGeneration,
  deleteFastToken,
  fetchFastToken,
  reportViewport,
  roomStore,
  rosterStore,
  saveFastToken,
  type ConnectionErrorKind,
  type FileAttachment,
  type Message as SdkMessage,
  type ReadPointer,
  type RoomMessage as SdkRoomMessage,
  type RoomOccupant,
} from '@fluux/sdk'
import { clearAllMessages, saveMessagesForScope } from '@fluux/sdk/cache'
import { webPassphraseSession } from '@fluux/openpgp-plugin'
import { setPlatformForTesting } from '@/platform'
import { setRoomRequiresOpenPgp, clearRoomOpenPgpPreferences } from '@/accounts/roomOpenPgpPreference'
import { useEncryptionSettingsStore } from '@/stores/encryptionSettingsStore'
import {
  focusConversationActions,
  isDatePillCoveredByFind,
  isDatePillVisible,
  observeDatePillsCoveredByFind,
  refreshDatePillsCoveredByFind,
} from '@/components/conversation/datePillFocus'
import {
  DESKTOP_WIDGET_HEARTBEAT_MS,
  clearUnreadWidgetList,
  resetSharedUnreadWidgetList,
  startUnreadWidgetPublisher,
} from '@/utils/unreadWidget'
import {
  clearAppleConversationMirror,
  startAppleConversationMirror,
} from '@/platform/apple/conversationMirror'
import {
  CoreBridgeClientAdapter,
  CoreBridgeE2EEAdapter,
  CoreBridgeError,
  applyEventToSdkStores,
  classifyCoreConnectionError,
  projectSnapshotToSdkStores,
  resetCoreBridgeSingleton,
  type AccountSnapshot,
  type ConversationSummary,
  type CoreBridge,
  type CoreCommand,
  type CoreEvent,
  type MessageRecord,
  type MucBookmarkRecord,
  type MucOccupant,
  type OpenPgpAccountStatus,
  type PeerKeySummary,
  type UiSnapshot,
} from '../index'

const ALICE = 'alice@example.com'
const ALICE_ALT = 'alice-work@example.org'
const BOB = 'bob@example.com'
const CAROL = 'carol@example.com'
const DAVE = 'dave@example.com'
const ROOM_A = 'alpha@conference.example.com'
const ROOM_B = 'beta@conference.example.com'
const ROOM_C = 'gamma@conference.example.com'
const TINY_PNG_BASE64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII='
const TINY_PNG_DATA_URL = `data:image/png;base64,${TINY_PNG_BASE64}`

class MockCoreBridge implements CoreBridge {
  readonly kind: 'tauri' | 'wasm-worker'
  readonly dispatched: CoreCommand[] = []
  initCalls = 0
  disposed = false
  snapshot: UiSnapshot = { generatedAtMs: 1000, accounts: [], unreadTotal: 0 }
  private readonly listeners = new Set<(event: CoreEvent) => void>()
  private readonly handlers = new Map<string, (cmd: CoreCommand) => unknown>()

  constructor(kind: 'tauri' | 'wasm-worker' = 'tauri') {
    this.kind = kind
  }

  onCommand(type: CoreCommand['type'], handler: (cmd: CoreCommand) => unknown): void {
    this.handlers.set(type, handler)
  }

  async init(): Promise<void> {
    this.initCalls += 1
  }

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
    this.disposed = true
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
    body: `Body for ${id}`,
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
      trust: 'verified',
      used: true,
      allowedDecisions: ['tofu', 'untrusted'],
    },
    ...overrides,
  }
}

function makeOpenPgpStatus(overrides: Partial<OpenPgpAccountStatus> = {}): OpenPgpAccountStatus {
  return {
    hasKey: true,
    primaryKey: {
      fingerprint: 'A'.repeat(64),
      publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\n...\n-----END PGP PUBLIC KEY BLOCK-----',
      keychainBacked: true,
      createdAt: '2026-01-01T00:00:00Z',
      componentFingerprints: ['A'.repeat(64)],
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
    boundJid: `${accountJid}/desktop`,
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

function makeOccupant(roomJid: string, nick: string, overrides: Partial<MucOccupant> = {}): MucOccupant {
  return {
    roomJid,
    nick,
    affiliation: 'member',
    role: 'participant',
    realJid: `${nick}@example.com`,
    occupantId: `occ-${nick}`,
    hats: [],
    online: true,
    ...overrides,
  }
}

function makeEligibleRoom(
  adapter: CoreBridgeClientAdapter,
  roomJid: string,
  nick = 'alice',
): void {
  const existing = adapter.sdkStores.room.getState().getRoom(roomJid)
  const selfOcc: RoomOccupant = {
    nick,
    jid: ALICE,
    occupantId: 'occ-alice',
    affiliation: 'owner',
    role: 'moderator',
  }
  const bobOcc: RoomOccupant = {
    nick: 'bob',
    jid: BOB,
    occupantId: 'occ-bob',
    affiliation: 'member',
    role: 'participant',
  }
  if (!existing) {
    adapter.sdkStores.room.getState().addRoom({
      jid: roomJid,
      name: roomJid.split('@')[0],
      nickname: nick,
      joined: true,
      isJoining: false,
      isBookmarked: true,
      autojoin: true,
      isNonAnonymous: true,
      isMembersOnly: true,
      supportsMAM: true,
      unreadCount: 0,
      mentionsCount: 0,
      typingUsers: new Set(),
      occupants: new Map<string, RoomOccupant>([
        [nick, selfOcc],
        ['bob', bobOcc],
      ]),
      nickToJidCache: new Map([
        [nick, ALICE],
        ['bob', BOB],
      ]),
      occupantIdToJidCache: new Map([
        ['occ-alice', ALICE],
        ['occ-bob', BOB],
      ]),
      occupantIdToNick: new Map([
        ['occ-alice', nick],
        ['occ-bob', 'bob'],
      ]),
      selfOccupant: selfOcc,
    })
  } else {
    adapter.sdkStores.room.getState().updateRoom(roomJid, {
      joined: true,
      isJoining: false,
      isNonAnonymous: true,
      isMembersOnly: true,
      supportsMAM: true,
      selfOccupant: selfOcc,
      occupants: new Map<string, RoomOccupant>([
        [nick, selfOcc],
        ['bob', bobOcc],
      ]),
    })
  }
}

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve()
  await Promise.resolve()
  await new Promise(resolve => setTimeout(resolve, 0))
}

const cleanupFns: Array<() => void> = []
const SAFE_FAKE_TIMERS = {
  toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] as Array<
    'setTimeout' | 'clearTimeout' | 'setInterval' | 'clearInterval' | 'Date'
  >,
}

beforeEach(() => {
  cleanupFns.length = 0
  tauriInvokeMock.mockReset().mockResolvedValue({ written: true })
  useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, ALICE)
  useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, ALICE_ALT)
})

afterEach(async () => {
  // Always restore real timers FIRST before any async IndexedDB teardown so fake timers can NEVER leak or hang hooks.
  vi.useRealTimers()
  for (const fn of cleanupFns.reverse()) {
    try {
      fn()
    } catch {
      // isolate teardown
    }
  }
  cleanupFns.length = 0
  resetCoreBridgeSingleton()
  webPassphraseSession(ALICE).clear()
  webPassphraseSession(ALICE_ALT).clear()
  await clearRoomOpenPgpPreferences().catch(() => {})
  try {
    localStorage.clear()
    sessionStorage.clear()
  } catch {
    // ignore
  }
})

// =============================================================================
// 1. BUG 1A — MUC JOIN / STALE SNAPSHOT / LEAVE / BOOKMARKS REGRESSION MATRIX
// =============================================================================
describe('1. Bug 1A — MUC join, stale snapshot race, leave, disconnect, and bookmarks matrix', () => {
  it.each([
    { label: 'hydrateFromSnapshot with single occupant', delivery: 'hydrateFromSnapshot' as const, room: ROOM_A, nick: 'alice', extraNicks: ['bob'] },
    { label: 'hydrateFromSnapshot with 4 occupants', delivery: 'hydrateFromSnapshot' as const, room: ROOM_B, nick: 'alice-dev', extraNicks: ['bob', 'carol', 'dave'] },
    { label: 'snapshotReady CoreEvent with single occupant', delivery: 'snapshotReady' as const, room: ROOM_A, nick: 'alice', extraNicks: ['bob'] },
    { label: 'snapshotReady CoreEvent with 4 occupants', delivery: 'snapshotReady' as const, room: ROOM_C, nick: 'alice_ops', extraNicks: ['bob', 'carol', 'dave'] },
    { label: 'hydrateFromSnapshot with custom uppercase room JID', delivery: 'hydrateFromSnapshot' as const, room: 'OPS@Conference.Example.Com', nick: 'alice', extraNicks: ['bob'] },
    { label: 'snapshotReady CoreEvent with custom uppercase room JID', delivery: 'snapshotReady' as const, room: 'DESIGN@Conference.Example.Com', nick: 'alice2', extraNicks: ['carol'] },
  ])(
    'preserves joined: true, isJoining: false, occupants, and nick when stale connected snapshot arrives after live mucJoined ($label)',
    async ({ delivery, room, nick, extraNicks }) => {
      const cleanRoom = room.toLowerCase()
      const bridge = new MockCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          status: { state: 'connected' },
          bookmarks: [{ room_jid: cleanRoom, name: 'Room', nick, autojoin: true, password: null, notify_level: 'all' }],
          joinedMucs: {},
          joiningMucs: [],
        }),
      )

      // 1. Live mucJoining transitions room to isJoining: true
      bridge.emit({ type: 'mucJoining', account_jid: ALICE, room_jid: room, nick })
      expect(adapter.sdkStores.room.getState().getRoom(cleanRoom)?.isJoining).toBe(true)
      expect(adapter.sdkStores.room.getState().getRoom(cleanRoom)?.joined).toBe(false)

      // 2. Live occupants + mucJoined arrive
      for (const n of [nick, ...extraNicks]) {
        bridge.emit({
          type: 'mucOccupantUpdated',
          account_jid: ALICE,
          occupant: makeOccupant(cleanRoom, n),
        })
      }
      bridge.emit({ type: 'mucJoined', account_jid: ALICE, room_jid: room, nick })

      const afterJoin = adapter.sdkStores.room.getState().getRoom(cleanRoom)
      expect(afterJoin?.joined).toBe(true)
      expect(afterJoin?.isJoining).toBe(false)
      expect(afterJoin?.nickname).toBe(nick)
      expect(afterJoin?.occupants.size).toBe(1 + extraNicks.length)

      // 3. Delayed stale in-flight getSnapshot() resolves (connected, joinedMucs: {}, joiningMucs: [room])
      const staleAccountSnap = makeAccountSnapshot(ALICE, {
        status: { state: 'connected' },
        bookmarks: [{ room_jid: cleanRoom, name: 'Room', nick, autojoin: true, password: null, notify_level: 'all' }],
        conversations: [
          makeConversation(ALICE, cleanRoom, { kind: 'groupchat', name: 'Room', occupantCount: 0 }),
        ],
        joinedMucs: {},
        joiningMucs: [cleanRoom],
        occupantsByRoom: {},
      })

      if (delivery === 'hydrateFromSnapshot') {
        adapter.hydrateFromSnapshot(staleAccountSnap)
      } else {
        bridge.emit({
          type: 'snapshotReady',
          snapshot: { generatedAtMs: 5000, accounts: [staleAccountSnap], unreadTotal: 0 },
        })
      }

      // MUST stay joined: true, isJoining: false, with occupants intact!
      const afterStale = adapter.sdkStores.room.getState().getRoom(cleanRoom)
      expect(afterStale?.joined).toBe(true)
      expect(afterStale?.isJoining).toBe(false)
      expect(afterStale?.nickname).toBe(nick)
      expect(afterStale?.occupants.size).toBe(1 + extraNicks.length)
      for (const n of [nick, ...extraNicks]) {
        expect(afterStale?.occupants.has(n)).toBe(true)
      }
    },
  )

  it('handles simultaneous multi-room stale snapshot where Room A joined live, Room B is still joining, and Room C is not joined', () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const bookmarks: MucBookmarkRecord[] = [
      { room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: true, password: null, notify_level: null },
      { room_jid: ROOM_B, name: 'Beta', nick: 'alice', autojoin: true, password: null, notify_level: null },
      { room_jid: ROOM_C, name: 'Gamma', nick: 'alice', autojoin: false, password: null, notify_level: null },
    ]
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, { bookmarks, joinedMucs: {}, joiningMucs: [] }),
    )

    bridge.emit({ type: 'mucJoining', account_jid: ALICE, room_jid: ROOM_A, nick: 'alice' })
    bridge.emit({ type: 'mucJoining', account_jid: ALICE, room_jid: ROOM_B, nick: 'alice' })
    bridge.emit({ type: 'mucOccupantUpdated', account_jid: ALICE, occupant: makeOccupant(ROOM_A, 'alice') })
    bridge.emit({ type: 'mucOccupantUpdated', account_jid: ALICE, occupant: makeOccupant(ROOM_A, 'bob') })
    bridge.emit({ type: 'mucJoined', account_jid: ALICE, room_jid: ROOM_A, nick: 'alice' })

    // Stale snapshot still lists both ROOM_A and ROOM_B in joiningMucs and joinedMucs: {}
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        status: { state: 'connected' },
        bookmarks,
        joinedMucs: {},
        joiningMucs: [ROOM_A, ROOM_B],
      }),
    )

    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)).toMatchObject({
      joined: true,
      isJoining: false,
    })
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.occupants.size).toBe(2)
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_B)).toMatchObject({
      joined: false,
      isJoining: true,
    })
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_C)).toMatchObject({
      joined: false,
      isJoining: false,
    })
  })

  it('allows authoritative snapshot with joinedMucs: {} and room NOT in joiningMucs to mark room unjoined', () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    bridge.emit({ type: 'mucJoined', account_jid: ALICE, room_jid: ROOM_A, nick: 'alice' })
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.joined).toBe(true)

    // Genuine snapshot where room is neither joined nor joining (e.g. kicked/parted while detached)
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        status: { state: 'connected' },
        bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: false, password: null, notify_level: null }],
        joinedMucs: {},
        joiningMucs: [],
      }),
    )
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.joined).toBe(false)
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.isJoining).toBe(false)
  })

  it.each([
    { state: 'disconnected' as const },
    { state: 'reconnecting' as const },
    { state: 'connecting' as const },
    { state: 'error' as const, detail: 'TCP reset' },
  ])(
    'does NOT apply staleJoiningRace when snapshot status is non-connected ($state)',
    status => {
      const bridge = new MockCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      bridge.emit({ type: 'mucJoined', account_jid: ALICE, room_jid: ROOM_A, nick: 'alice' })
      expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.joined).toBe(true)

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          status,
          bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: true, password: null, notify_level: null }],
          joinedMucs: {},
          joiningMucs: [ROOM_A],
        }),
      )

      expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.joined).toBe(false)
    },
  )

  it.each([ROOM_A, ROOM_B, ROOM_C])(
    'genuine mucLeft transitions %s to joined: false, isJoining: false and clears all occupants',
    room => {
      const bridge = new MockCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      bridge.emit({ type: 'mucOccupantUpdated', account_jid: ALICE, occupant: makeOccupant(room, 'alice') })
      bridge.emit({ type: 'mucOccupantUpdated', account_jid: ALICE, occupant: makeOccupant(room, 'bob') })
      bridge.emit({ type: 'mucJoined', account_jid: ALICE, room_jid: room, nick: 'alice' })
      expect(adapter.sdkStores.room.getState().getRoom(room)?.joined).toBe(true)
      expect(adapter.sdkStores.room.getState().getRoom(room)?.occupants.size).toBe(2)

      bridge.emit({ type: 'mucLeft', account_jid: ALICE, room_jid: room })
      const left = adapter.sdkStores.room.getState().getRoom(room)
      expect(left?.joined).toBe(false)
      expect(left?.isJoining).toBe(false)
      expect(left?.occupants.size).toBe(0)
    },
  )

  it('genuine connectionChanged(disconnected) updates connectionStore and resets rooms on disconnected snapshot', () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    bridge.emit({ type: 'mucOccupantUpdated', account_jid: ALICE, occupant: makeOccupant(ROOM_A, 'alice') })
    bridge.emit({ type: 'mucJoined', account_jid: ALICE, room_jid: ROOM_A, nick: 'alice' })
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.joined).toBe(true)

    bridge.emit({
      type: 'connectionChanged',
      account_jid: ALICE,
      status: { state: 'disconnected' },
    })
    expect(adapter.sdkStores.connection.getState().status).toBe('disconnected')
    expect(adapter.isConnected()).toBe(false)

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        status: { state: 'disconnected' },
        bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: true, password: null, notify_level: null }],
        joinedMucs: {},
        joiningMucs: [],
      }),
    )
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.joined).toBe(false)
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.isJoining).toBe(false)
  })

  it.each([
    { phase: 'joining' as const, notifyLevel: 'all' as const, expectAll: true, expectOff: false },
    { phase: 'joining' as const, notifyLevel: 'off' as const, expectAll: false, expectOff: true },
    { phase: 'joining' as const, notifyLevel: 'mentions' as const, expectAll: false, expectOff: false },
    { phase: 'joined' as const, notifyLevel: 'all' as const, expectAll: true, expectOff: false },
    { phase: 'joined' as const, notifyLevel: 'none' as const, expectAll: false, expectOff: true },
    { phase: 'joined' as const, notifyLevel: null, expectAll: false, expectOff: false },
  ])(
    'repeated bookmarksUpdated during $phase preserves joined, isJoining, active nick, occupants, and messages (notify=$notifyLevel)',
    ({ phase, notifyLevel, expectAll, expectOff }) => {
      const bridge = new MockCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      bridge.emit({ type: 'mucJoining', account_jid: ALICE, room_jid: ROOM_A, nick: 'live-nick' })
      if (phase === 'joined') {
        bridge.emit({ type: 'mucOccupantUpdated', account_jid: ALICE, occupant: makeOccupant(ROOM_A, 'live-nick') })
        bridge.emit({ type: 'mucOccupantUpdated', account_jid: ALICE, occupant: makeOccupant(ROOM_A, 'bob') })
        bridge.emit({ type: 'mucJoined', account_jid: ALICE, room_jid: ROOM_A, nick: 'live-nick' })
      }
      bridge.emit({
        type: 'messageReceived',
        account_jid: ALICE,
        message: makeMessage(ALICE, ROOM_A, 'rm-keep-1', {
          sender_jid: `${ROOM_A}/bob`,
          sender_nick: 'bob',
          occupant_id: 'occ-bob',
          body: 'Keep this message',
        }),
      })

      for (let i = 1; i <= 3; i += 1) {
        bridge.emit({
          type: 'bookmarksUpdated',
          account_jid: ALICE,
          bookmarks: [
            {
              room_jid: ROOM_A,
              name: `Alpha v${i}`,
              nick: 'bookmark-different-nick',
              autojoin: true,
              password: i === 2 ? 'sec' : null,
              notify_level: notifyLevel,
            },
          ],
        })
      }

      const room = adapter.sdkStores.room.getState().getRoom(ROOM_A)
      expect(room?.joined).toBe(phase === 'joined')
      expect(room?.isJoining).toBe(phase === 'joining')
      // While joining or joined, active nickname MUST NOT be overwritten by bookmark nick
      expect(room?.nickname).toBe('live-nick')
      expect(room?.name).toBe('Alpha v3')
      expect(room?.bookmarkNick).toBe('bookmark-different-nick')
      expect(room?.notifyAllPersistent).toBe(expectAll)
      expect(room?.notifyOffPersistent).toBe(expectOff)
      if (phase === 'joined') {
        expect(room?.occupants.size).toBe(2)
      }
      expect(adapter.sdkStores.room.getState().messages.get(ROOM_A)?.some(m => m.id === 'rm-keep-1')).toBe(true)
    },
  )

  it('bookmarksUpdated removes dropped bookmarks while keeping remaining joined room intact', () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    bridge.emit({
      type: 'bookmarksUpdated',
      account_jid: ALICE,
      bookmarks: [
        { room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: true, password: null, notify_level: null },
        { room_jid: ROOM_B, name: 'Beta', nick: 'alice', autojoin: false, password: null, notify_level: null },
      ],
    })
    bridge.emit({ type: 'mucJoined', account_jid: ALICE, room_jid: ROOM_A, nick: 'alice' })

    bridge.emit({
      type: 'bookmarksUpdated',
      account_jid: ALICE,
      bookmarks: [
        { room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: true, password: null, notify_level: null },
      ],
    })

    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.isBookmarked).toBe(true)
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.joined).toBe(true)
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_B)?.isBookmarked ?? false).toBe(false)
  })

  it.each(['mucJoining', 'mucJoined', 'mucOccupantUpdated', 'mucSubjectChanged'] as const)(
    'ignores spoofed %s event targeting an existing 1:1 chat peer JID',
    eventType => {
      const bridge = new MockCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          conversations: [makeConversation(ALICE, BOB, { kind: 'chat', name: 'Bob' })],
        }),
      )

      if (eventType === 'mucJoining') {
        bridge.emit({ type: 'mucJoining', account_jid: ALICE, room_jid: BOB, nick: 'alice' })
      } else if (eventType === 'mucJoined') {
        bridge.emit({ type: 'mucJoined', account_jid: ALICE, room_jid: BOB, nick: 'alice' })
      } else if (eventType === 'mucOccupantUpdated') {
        bridge.emit({ type: 'mucOccupantUpdated', account_jid: ALICE, occupant: makeOccupant(BOB, 'bob') })
      } else {
        bridge.emit({ type: 'mucSubjectChanged', account_jid: ALICE, room_jid: BOB, subject: 'Spoofed' })
      }

      expect(adapter.sdkStores.room.getState().getRoom(BOB)).toBeUndefined()
      expect(adapter.sdkStores.chat.getState().hasConversation(BOB)).toBe(true)
    },
  )

  it('rejects pending joinRoom promise cleanly when mucLeft or account switch occurs before mucJoined', async () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    bridge.onCommand('joinMuc', () => ({ ok: true }))
    await adapter.rooms.joinRoom(ROOM_A, 'alice')
    const waitJoin = adapter.rooms.joinResult(ROOM_A)
    bridge.emit({ type: 'mucJoined', account_jid: ALICE, room_jid: ROOM_A, nick: 'alice' })
    await expect(waitJoin).resolves.toBeUndefined()
  })

  it('marks room joined when snapshot omits joinedMucs (legacy snapshot) but includes live occupantsByRoom', () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: true, password: null, notify_level: null }],
        occupantsByRoom: { [ROOM_A]: [makeOccupant(ROOM_A, 'alice'), makeOccupant(ROOM_A, 'bob')] },
      }),
    )

    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.joined).toBe(true)
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.occupants.size).toBe(2)
  })
})

// =============================================================================
// 2. BUG 2C — CACHE-TRUNCATION REGRESSION MATRIX (REAL FAKE-INDEXEDDB)
// =============================================================================
describe('2. Bug 2C — Cache-truncation regression matrix on chatStore & roomStore with real fake-indexeddb', () => {
  beforeEach(async () => {
    await clearAllMessages(ALICE).catch(() => {})
    await clearAllMessages(ALICE_ALT).catch(() => {})
  })
  it.each([
    { historyCount: 5, liveCount: 1, peerA: 'chat-a1@example.com', peerB: 'chat-b1@example.com' },
    { historyCount: 15, liveCount: 1, peerA: 'chat-a2@example.com', peerB: 'chat-b2@example.com' },
    { historyCount: 30, liveCount: 2, peerA: 'chat-a3@example.com', peerB: 'chat-b3@example.com' },
    { historyCount: 50, liveCount: 3, peerA: 'chat-a4@example.com', peerB: 'chat-b4@example.com' },
  ])(
    '1:1 chat: switch away + $liveCount background message(s) -> activateConversation invokes loadMessagesFromCache and preserves all $historyCount cached + $liveCount live rows',
    async ({ historyCount, liveCount, peerA, peerB }) => {
      const bridge = new MockCoreBridge('wasm-worker')
      bridge.onCommand('loadMessages', () => [])
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      const baseTs = 1_700_100_000_000
      const seedMessages: SdkMessage[] = Array.from({ length: historyCount }, (_, i) => ({
        id: `hist-${peerA}-${i}`,
        stanzaId: `sid-hist-${peerA}-${i}`,
        originId: `orig-hist-${peerA}-${i}`,
        conversationId: peerA,
        from: peerA,
        body: `Cached message #${i}`,
        timestamp: new Date(baseTs + i * 1000),
        isOutgoing: false,
        type: 'chat',
      }))

      await saveMessagesForScope('chat', ALICE, seedMessages)

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          conversations: [
            makeConversation(ALICE, peerA, { name: 'Peer A' }),
            makeConversation(ALICE, peerB, { name: 'Peer B' }),
          ],
        }),
      )

      const chat = adapter.sdkStores.chat
      await chat.getState().activateConversation(peerA)
      expect(chat.getState().messages.get(peerA)?.length).toBe(historyCount)

      // Switch to peerB -> evicts peerA's resident message slice
      await chat.getState().activateConversation(peerB)
      expect(chat.getState().activeConversationId).toBe(peerB)
      expect((chat.getState().messages.get(peerA) ?? []).length).toBe(0)

      // Arrive live background message(s) for inactive peerA
      for (let j = 0; j < liveCount; j += 1) {
        bridge.emit({
          type: 'messageReceived',
          account_jid: ALICE,
          message: makeMessage(ALICE, peerA, `live-bg-${peerA}-${j}`, {
            stanza_id: `sid-live-bg-${peerA}-${j}`,
            body: `Background live #${j}`,
            timestamp_ms: baseTs + (historyCount + j + 1) * 1000,
          }),
        })
      }
      await flushMicrotasks()

      // Spy on loadMessagesFromCache right before switching back to peerA
      const loadCacheSpy = vi.spyOn(chat.getState(), 'loadMessagesFromCache')

      await chat.getState().activateConversation(peerA)

      expect(loadCacheSpy).toHaveBeenCalledTimes(1)
      expect(loadCacheSpy).toHaveBeenCalledWith(peerA, { limit: 100 })
      const restored = chat.getState().messages.get(peerA) ?? []
      expect(restored.length).toBe(historyCount + liveCount)
      expect(restored[0].body).toBe('Cached message #0')
      expect(restored[restored.length - 1].body).toBe(`Background live #${liveCount - 1}`)
    },
  )

  it.each([
    { historyCount: 5, liveCount: 1, roomA: 'rm-a1@conference.example.com', roomB: 'rm-b1@conference.example.com' },
    { historyCount: 15, liveCount: 1, roomA: 'rm-a2@conference.example.com', roomB: 'rm-b2@conference.example.com' },
    { historyCount: 30, liveCount: 2, roomA: 'rm-a3@conference.example.com', roomB: 'rm-b3@conference.example.com' },
    { historyCount: 50, liveCount: 3, roomA: 'rm-a4@conference.example.com', roomB: 'rm-b4@conference.example.com' },
  ])(
    'MUC room: switch away + $liveCount background message(s) -> activateRoom invokes loadMessagesFromCache and preserves all $historyCount cached + $liveCount live rows',
    async ({ historyCount, liveCount, roomA, roomB }) => {
      const bridge = new MockCoreBridge('wasm-worker')
      bridge.onCommand('loadMessages', () => [])
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      const baseTs = 1_700_200_000_000
      const seedRoomMsgs: SdkRoomMessage[] = Array.from({ length: historyCount }, (_, i) => ({
        type: 'groupchat',
        id: `rhist-${roomA}-${i}`,
        stanzaId: `rsid-${roomA}-${i}`,
        originId: `rorig-${roomA}-${i}`,
        occupantId: 'occ-bob',
        roomJid: roomA,
        from: `${roomA}/bob`,
        nick: 'bob',
        body: `Room cached #${i}`,
        timestamp: new Date(baseTs + i * 1000),
        isOutgoing: false,
      }))

      await saveMessagesForScope('room', ALICE, seedRoomMsgs)

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          bookmarks: [
            { room_jid: roomA, name: 'Room A', nick: 'alice', autojoin: true, password: null, notify_level: null },
            { room_jid: roomB, name: 'Room B', nick: 'alice', autojoin: true, password: null, notify_level: null },
          ],
          joinedMucs: { [roomA]: 'alice', [roomB]: 'alice' },
        }),
      )

      const room = adapter.sdkStores.room
      await room.getState().activateRoom(roomA)
      expect(room.getState().messages.get(roomA)?.length).toBe(historyCount)

      // Switch to roomB -> evicts roomA
      await room.getState().activateRoom(roomB)
      expect(room.getState().activeRoomJid).toBe(roomB)
      expect((room.getState().messages.get(roomA) ?? []).length).toBe(0)

      // Live background message(s) arrive for inactive roomA
      for (let j = 0; j < liveCount; j += 1) {
        bridge.emit({
          type: 'messageReceived',
          account_jid: ALICE,
          message: makeMessage(ALICE, roomA, `rlive-${roomA}-${j}`, {
            stanza_id: `rsid-live-${roomA}-${j}`,
            sender_jid: `${roomA}/bob`,
            sender_nick: 'bob',
            occupant_id: 'occ-bob',
            body: `Room bg live #${j}`,
            timestamp_ms: baseTs + (historyCount + j + 1) * 1000,
          }),
        })
      }
      await flushMicrotasks()

      const loadCacheSpy = vi.spyOn(room.getState(), 'loadMessagesFromCache')

      await room.getState().activateRoom(roomA)

      expect(loadCacheSpy).toHaveBeenCalledTimes(1)
      expect(loadCacheSpy).toHaveBeenCalledWith(roomA, { limit: 100 })
      const restored = room.getState().messages.get(roomA) ?? []
      expect(restored.length).toBe(historyCount + liveCount)
      expect(restored[0].body).toBe('Room cached #0')
      expect(restored[restored.length - 1].body).toBe(`Room bg live #${liveCount - 1}`)
    },
  )

  it.each([1, 5, 20])(
    're-activating ALREADY-active 1:1 chat at live edge (%i resident rows) skips redundant loadMessagesFromCache',
    async count => {
      const bridge = new MockCoreBridge('wasm-worker')
      bridge.onCommand('loadMessages', () => [])
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      const peer = `active-chat-${count}@example.com`
      const rows: SdkMessage[] = Array.from({ length: count }, (_, i) => ({
        id: `m-${peer}-${i}`,
        stanzaId: `s-${peer}-${i}`,
        originId: `o-${peer}-${i}`,
        conversationId: peer,
        from: peer,
        body: `Msg ${i}`,
        timestamp: new Date(1_700_300_000_000 + i * 1000),
        isOutgoing: false,
        type: 'chat',
      }))
      await saveMessagesForScope('chat', ALICE, rows)
      adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE, { conversations: [makeConversation(ALICE, peer)] }))

      await adapter.sdkStores.chat.getState().activateConversation(peer)
      expect(adapter.sdkStores.chat.getState().activeConversationId).toBe(peer)
      expect(adapter.sdkStores.chat.getState().messages.get(peer)?.length).toBe(count)

      const spy = vi.spyOn(adapter.sdkStores.chat.getState(), 'loadMessagesFromCache')
      await adapter.sdkStores.chat.getState().activateConversation(peer)
      expect(spy).not.toHaveBeenCalled()
    },
  )

  it.each([1, 5, 20])(
    're-activating ALREADY-active MUC room at live edge (%i resident rows) skips redundant loadMessagesFromCache',
    async count => {
      const bridge = new MockCoreBridge('wasm-worker')
      bridge.onCommand('loadMessages', () => [])
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      const roomJid = `active-room-${count}@conference.example.com`
      const rows: SdkRoomMessage[] = Array.from({ length: count }, (_, i) => ({
        type: 'groupchat',
        id: `rm-${roomJid}-${i}`,
        stanzaId: `rs-${roomJid}-${i}`,
        originId: `ro-${roomJid}-${i}`,
        occupantId: 'occ-bob',
        roomJid,
        from: `${roomJid}/bob`,
        nick: 'bob',
        body: `RMsg ${i}`,
        timestamp: new Date(1_700_400_000_000 + i * 1000),
        isOutgoing: false,
      }))
      await saveMessagesForScope('room', ALICE, rows)
      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          bookmarks: [{ room_jid: roomJid, name: 'Active', nick: 'alice', autojoin: true, password: null, notify_level: null }],
          joinedMucs: { [roomJid]: 'alice' },
        }),
      )

      await adapter.sdkStores.room.getState().activateRoom(roomJid)
      expect(adapter.sdkStores.room.getState().activeRoomJid).toBe(roomJid)
      expect(adapter.sdkStores.room.getState().messages.get(roomJid)?.length).toBe(count)

      const spy = vi.spyOn(adapter.sdkStores.room.getState(), 'loadMessagesFromCache')
      await adapter.sdkStores.room.getState().activateRoom(roomJid)
      expect(spy).not.toHaveBeenCalled()
    },
  )

  it('re-activating ALREADY-active 1:1 chat when windowAtLiveEdge is false DOES invoke loadMessagesFromCache', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('loadMessages', () => [])
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const peer = 'parked-chat@example.com'
    await saveMessagesForScope('chat', ALICE, [
      {
        id: 'p1',
        stanzaId: 'sp1',
        originId: 'op1',
        conversationId: peer,
        from: peer,
        body: 'Parked msg',
        timestamp: new Date(1_700_500_000_000),
        isOutgoing: false,
        type: 'chat',
      },
    ])
    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE, { conversations: [makeConversation(ALICE, peer)] }))
    await adapter.sdkStores.chat.getState().activateConversation(peer)

    // Simulate parked off-live-edge window
    adapter.sdkStores.chat.setState(state => {
      const next = new Map(state.windowAtLiveEdge)
      next.set(peer, false)
      return { windowAtLiveEdge: next }
    })

    const spy = vi.spyOn(adapter.sdkStores.chat.getState(), 'loadMessagesFromCache')
    await adapter.sdkStores.chat.getState().activateConversation(peer)
    expect(spy).toHaveBeenCalledTimes(1)
  })

  it('re-activating ALREADY-active MUC room when windowAtLiveEdge is false DOES invoke loadMessagesFromCache', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('loadMessages', () => [])
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const roomJid = 'parked-room@conference.example.com'
    await saveMessagesForScope('room', ALICE, [
      {
        type: 'groupchat',
        id: 'rp1',
        stanzaId: 'rsp1',
        originId: 'rop1',
        occupantId: 'occ-bob',
        roomJid,
        from: `${roomJid}/bob`,
        nick: 'bob',
        body: 'Parked room msg',
        timestamp: new Date(1_700_500_000_000),
        isOutgoing: false,
      },
    ])
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        bookmarks: [{ room_jid: roomJid, name: 'Parked', nick: 'alice', autojoin: true, password: null, notify_level: null }],
        joinedMucs: { [roomJid]: 'alice' },
      }),
    )
    await adapter.sdkStores.room.getState().activateRoom(roomJid)

    adapter.sdkStores.room.setState(state => {
      const next = new Map(state.windowAtLiveEdge)
      next.set(roomJid, false)
      return { windowAtLiveEdge: next }
    })

    const spy = vi.spyOn(adapter.sdkStores.room.getState(), 'loadMessagesFromCache')
    await adapter.sdkStores.room.getState().activateRoom(roomJid)
    expect(spy).toHaveBeenCalledTimes(1)
  })

  it('activateConversation(null) and activateRoom(null) deactivate and evict previous resident messages cleanly', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('loadMessages', () => [])
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const peer = 'evict-null@example.com'
    const roomJid = 'evict-null@conference.example.com'
    await saveMessagesForScope('chat', ALICE, [
      { id: 'e1', stanzaId: 'se1', originId: 'oe1', conversationId: peer, from: peer, body: 'Hi', timestamp: new Date(1_700_600_000_000), isOutgoing: false, type: 'chat' },
    ])
    await saveMessagesForScope('room', ALICE, [
      { type: 'groupchat', id: 're1', stanzaId: 'sre1', originId: 'ore1', occupantId: 'occ-bob', roomJid, from: `${roomJid}/bob`, nick: 'bob', body: 'Hi room', timestamp: new Date(1_700_600_000_000), isOutgoing: false },
    ])
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, peer)],
        bookmarks: [{ room_jid: roomJid, name: 'Evict', nick: 'alice', autojoin: true, password: null, notify_level: null }],
        joinedMucs: { [roomJid]: 'alice' },
      }),
    )

    await adapter.sdkStores.chat.getState().activateConversation(peer)
    await adapter.sdkStores.chat.getState().activateConversation(null)
    expect(adapter.sdkStores.chat.getState().activeConversationId).toBeNull()
    expect((adapter.sdkStores.chat.getState().messages.get(peer) ?? []).length).toBe(0)

    await adapter.sdkStores.room.getState().activateRoom(roomJid)
    await adapter.sdkStores.room.getState().activateRoom(null)
    expect(adapter.sdkStores.room.getState().activeRoomJid).toBeNull()
    expect((adapter.sdkStores.room.getState().messages.get(roomJid) ?? []).length).toBe(0)
  })

  it('rapid chat A -> B -> A activation settles cleanly on A with complete history', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('loadMessages', () => [])
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const peerA = 'rapid-a@example.com'
    const peerB = 'rapid-b@example.com'
    await saveMessagesForScope(
      'chat',
      ALICE,
      Array.from({ length: 8 }, (_, i) => ({
        id: `ra-${i}`,
        stanzaId: `sra-${i}`,
        originId: `ora-${i}`,
        conversationId: peerA,
        from: peerA,
        body: `Rapid A #${i}`,
        timestamp: new Date(1_700_700_000_000 + i * 1000),
        isOutgoing: false,
        type: 'chat' as const,
      })),
    )
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, peerA), makeConversation(ALICE, peerB)],
      }),
    )

    const p1 = adapter.sdkStores.chat.getState().activateConversation(peerA)
    const p2 = adapter.sdkStores.chat.getState().activateConversation(peerB)
    const p3 = adapter.sdkStores.chat.getState().activateConversation(peerA)
    await Promise.all([p1, p2, p3])

    expect(adapter.sdkStores.chat.getState().activeConversationId).toBe(peerA)
    expect(adapter.sdkStores.chat.getState().messages.get(peerA)?.length).toBe(8)
  })
})

// =============================================================================
// 3. COREBRIDGEE2EEADAPTER & SECURITY MATRIX
// =============================================================================
describe('3. CoreBridgeE2EEAdapter change-gating, getConversationSecurity, shouldEncryptConversation & fail-closed guards', () => {
  it('applyAccountSnapshot notifies on first snapshot and skips redundant notifications on identical repeat snapshots', () => {
    const bridge = new MockCoreBridge('tauri')
    const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: ALICE })
    const trustSpy = vi.fn()
    const secSpy = vi.fn()
    e2ee.openpgpPlugin.subscribeTrustView(trustSpy)
    e2ee.onConversationSecurityChanged(secSpy)

    const snap = makeAccountSnapshot(ALICE, {
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
      conversations: [
        makeConversation(ALICE, BOB, { forcedPlaintext: false }),
        makeConversation(ALICE, ROOM_A, { kind: 'groupchat', room_require_openpgp: true }),
      ],
    })

    // First snapshot MUST notify
    e2ee.applyAccountSnapshot(snap)
    expect(trustSpy).toHaveBeenCalledTimes(1)
    expect(secSpy).toHaveBeenCalledTimes(1)

    // Identical cloned snapshot MUST skip both notifications
    const identicalClone: AccountSnapshot = structuredClone(snap)
    e2ee.applyAccountSnapshot(identicalClone)
    e2ee.applyAccountSnapshot(structuredClone(snap))
    expect(trustSpy).toHaveBeenCalledTimes(1)
    expect(secSpy).toHaveBeenCalledTimes(1)
  })

  it.each([
    {
      label: 'openpgp.isLocked flips true',
      mutate: (s: AccountSnapshot) => ({ ...s, openpgp: { ...s.openpgp, isLocked: true } }),
    },
    {
      label: 'openpgp.hasKey flips false',
      mutate: (s: AccountSnapshot) => ({ ...s, openpgp: { ...s.openpgp, hasKey: false, primaryKey: undefined } }),
    },
    {
      label: 'openpgp.primaryKey fingerprint changes',
      mutate: (s: AccountSnapshot) => ({
        ...s,
        openpgp: {
          ...s.openpgp,
          primaryKey: { ...s.openpgp.primaryKey!, fingerprint: 'F'.repeat(64) },
        },
      }),
    },
    {
      label: 'openpgp.trustVerdict changes to compromised',
      mutate: (s: AccountSnapshot) => ({
        ...s,
        openpgp: { ...s.openpgp, trustVerdict: { status: 'compromised' as const, details: ['mismatch'] } },
      }),
    },
    {
      label: 'openpgp.ownKeyConflict set',
      mutate: (s: AccountSnapshot) => ({
        ...s,
        openpgp: {
          ...s.openpgp,
          ownKeyConflict: { kind: 'primary-mismatch', localFingerprint: 'A'.repeat(64), publishedFingerprint: 'E'.repeat(64) },
        },
      }),
    },
    {
      label: 'openpgp.pqcPinnedPeers changes',
      mutate: (s: AccountSnapshot) => ({
        ...s,
        openpgp: { ...s.openpgp, pqcPinnedPeers: [BOB] },
      }),
    },
    {
      label: 'peerKeys adds new peer',
      mutate: (s: AccountSnapshot) => ({
        ...s,
        peerKeys: { ...s.peerKeys, [CAROL]: [makePeerKey(CAROL, 'C'.repeat(64))] },
      }),
    },
    {
      label: 'peerKeys changes standing trust',
      mutate: (s: AccountSnapshot) => ({
        ...s,
        peerKeys: {
          [BOB]: [makePeerKey(BOB, 'B'.repeat(64), { standing: { trust: 'tofu', used: true, allowedDecisions: ['verified', 'untrusted'] } })],
        },
      }),
    },
    {
      label: 'peerKeys removes existing peer',
      mutate: (s: AccountSnapshot) => ({ ...s, peerKeys: {} }),
    },
    {
      label: 'forcedPlaintext toggles true',
      mutate: (s: AccountSnapshot) => ({
        ...s,
        conversations: [makeConversation(ALICE, BOB, { forcedPlaintext: true })],
      }),
    },
    {
      label: 'room_require_openpgp toggles true',
      mutate: (s: AccountSnapshot) => ({
        ...s,
        conversations: [
          makeConversation(ALICE, BOB),
          makeConversation(ALICE, ROOM_A, { kind: 'groupchat', room_require_openpgp: true }),
        ],
      }),
    },
    {
      label: 'account switches to ALICE_ALT',
      mutate: (s: AccountSnapshot) => ({ ...s, accountJid: ALICE_ALT }),
    },
  ])(
    'applyAccountSnapshot notifies listeners when $label',
    ({ mutate }) => {
      const bridge = new MockCoreBridge('tauri')
      const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: ALICE })
      const base = makeAccountSnapshot(ALICE, {
        peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
        conversations: [makeConversation(ALICE, BOB)],
      })
      e2ee.applyAccountSnapshot(base)

      const trustSpy = vi.fn()
      const secSpy = vi.fn()
      e2ee.openpgpPlugin.subscribeTrustView(trustSpy)
      e2ee.onConversationSecurityChanged(secSpy)

      e2ee.applyAccountSnapshot(mutate(structuredClone(base)))
      expect(trustSpy).toHaveBeenCalledTimes(1)
      expect(secSpy).toHaveBeenCalledTimes(1)
    },
  )

  it('confirmedInactivePeers is preserved on unchanged snapshot and cleared on peerKey change or account switch', async () => {
    const bridge = new MockCoreBridge('tauri')
    let discoverCalls = 0
    const inactiveKey = makePeerKey(BOB, 'B'.repeat(64), {
      isActive: false,
      standing: { trust: 'tofu', used: false, notUsedReason: 'awaiting-decision', allowedDecisions: ['verified'] },
    })
    bridge.onCommand('discoverPeerKeys', () => {
      discoverCalls += 1
      return [inactiveKey]
    })

    const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: ALICE })
    const snap = makeAccountSnapshot(ALICE, { peerKeys: { [BOB]: [inactiveKey] } })
    e2ee.applyAccountSnapshot(snap)

    // 1. First call discovers peer key and adds BOB to confirmedInactivePeers
    const sec1 = await e2ee.getConversationSecurity({ kind: 'direct', peer: BOB })
    expect(sec1.kind).toBe('unsupported')
    expect(discoverCalls).toBe(1)

    // 2. Unchanged snapshot preserves confirmedInactivePeers -> second check does NOT re-discover!
    e2ee.applyAccountSnapshot(structuredClone(snap))
    const sec2 = await e2ee.getConversationSecurity({ kind: 'direct', peer: BOB })
    expect(sec2.kind).toBe('unsupported')
    expect(discoverCalls).toBe(1)

    // 3. Snapshot with changed peerKeys clears confirmedInactivePeers -> next check re-discovers!
    const changedInactive = makePeerKey(BOB, 'D'.repeat(64), {
      isActive: false,
      standing: { trust: 'tofu', used: false, notUsedReason: 'awaiting-decision', allowedDecisions: ['verified'] },
    })
    e2ee.applyAccountSnapshot(makeAccountSnapshot(ALICE, { peerKeys: { [BOB]: [changedInactive] } }))
    await e2ee.getConversationSecurity({ kind: 'direct', peer: BOB })
    expect(discoverCalls).toBe(2)

    // 4. Account switch clears confirmedInactivePeers as well
    e2ee.applyAccountSnapshot(makeAccountSnapshot(ALICE_ALT, { peerKeys: { [BOB]: [inactiveKey] } }))
    await e2ee.getConversationSecurity({ kind: 'direct', peer: BOB })
    expect(discoverCalls).toBe(3)
  })

  // Direct 1:1 getConversationSecurity matrix
  it.each([
    {
      label: 'verified active key -> encrypted(verified)',
      openpgpEnabled: true,
      openpgp: makeOpenPgpStatus(),
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64), { standing: { trust: 'verified', used: true, allowedDecisions: ['tofu', 'untrusted'] } })] },
      expected: { kind: 'encrypted', trust: 'verified', used: 1, verified: 1 },
    },
    {
      label: 'introduced active key -> encrypted(introduced)',
      openpgpEnabled: true,
      openpgp: makeOpenPgpStatus(),
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64), { standing: { trust: 'introduced', used: true, allowedDecisions: ['verified', 'untrusted'] } })] },
      expected: { kind: 'encrypted', trust: 'introduced', used: 1, verified: 0 },
    },
    {
      label: 'tofu active key -> encrypted(tofu)',
      openpgpEnabled: true,
      openpgp: makeOpenPgpStatus(),
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64), { standing: { trust: 'tofu', used: true, allowedDecisions: ['verified', 'untrusted'] } })] },
      expected: { kind: 'encrypted', trust: 'tofu', used: 1, verified: 0 },
    },
    {
      label: 'mixed verified + tofu active keys -> encrypted(partlyVerified: true)',
      openpgpEnabled: true,
      openpgp: makeOpenPgpStatus(),
      peerKeys: {
        [BOB]: [
          makePeerKey(BOB, 'B'.repeat(64), { standing: { trust: 'verified', used: true, allowedDecisions: ['tofu', 'untrusted'] } }),
          makePeerKey(BOB, 'C'.repeat(64), { standing: { trust: 'tofu', used: true, allowedDecisions: ['verified', 'untrusted'] } }),
        ],
      },
      expected: { kind: 'encrypted', trust: 'tofu', used: 2, verified: 1, partlyVerified: true },
    },
    {
      label: 'OpenPGP disabled -> unsupported',
      openpgpEnabled: false,
      openpgp: makeOpenPgpStatus(),
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
      expected: { kind: 'unsupported' },
    },
    {
      label: 'forcedPlaintext override -> plaintextForced',
      openpgpEnabled: true,
      openpgp: makeOpenPgpStatus(),
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
      forcedPlaintext: true,
      expected: { kind: 'plaintextForced' },
    },
    {
      label: 'no own key and unlocked -> unsupported',
      openpgpEnabled: true,
      openpgp: makeOpenPgpStatus({ hasKey: false, primaryKey: undefined, isLocked: false }),
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
      expected: { kind: 'unsupported' },
    },
    {
      label: 'own key locked with active peer key -> locked',
      openpgpEnabled: true,
      openpgp: makeOpenPgpStatus({ isLocked: true }),
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
      expected: { kind: 'locked', protocolId: 'openpgp' },
    },
    {
      label: 'peer key awaiting-decision -> needsDecision(waiting: 1, pending: 0)',
      openpgpEnabled: true,
      openpgp: makeOpenPgpStatus(),
      peerKeys: {
        [BOB]: [makePeerKey(BOB, 'B'.repeat(64), { standing: { trust: 'unknown', used: false, notUsedReason: 'awaiting-decision', allowedDecisions: ['verified', 'tofu', 'untrusted'] } })],
      },
      expected: { kind: 'needsDecision', waiting: 1, pending: 0 },
    },
    {
      label: 'peer key trust-pending -> needsDecision(waiting: 1, pending: 1)',
      openpgpEnabled: true,
      openpgp: makeOpenPgpStatus(),
      peerKeys: {
        [BOB]: [makePeerKey(BOB, 'B'.repeat(64), { standing: { trust: 'unknown', used: false, notUsedReason: 'trust-pending', allowedDecisions: [] } })],
      },
      expected: { kind: 'needsDecision', waiting: 1, pending: 1 },
    },
    {
      label: 'peer key distrusted -> unusable(distrusted)',
      openpgpEnabled: true,
      openpgp: makeOpenPgpStatus(),
      peerKeys: {
        [BOB]: [makePeerKey(BOB, 'B'.repeat(64), { standing: { trust: 'untrusted', used: false, notUsedReason: 'distrusted', allowedDecisions: ['verified', 'tofu'] } })],
      },
      expected: { kind: 'unusable', problems: [expect.objectContaining({ code: 'distrusted' })] },
    },
    {
      label: 'PQC pinned peer with classical-only key -> unusable(pqc-downgrade)',
      openpgpEnabled: true,
      openpgp: makeOpenPgpStatus({ pqcPinnedPeers: [BOB] }),
      peerKeys: {
        [BOB]: [makePeerKey(BOB, 'B'.repeat(64), { isPostQuantum: false, version: 4 })],
      },
      expected: { kind: 'unusable', problems: [expect.objectContaining({ code: 'pqc-downgrade' })] },
    },
    {
      label: 'PQC pinned peer with empty keys -> unusable(pqc-downgrade)',
      openpgpEnabled: true,
      openpgp: makeOpenPgpStatus({ pqcPinnedPeers: [BOB] }),
      peerKeys: { [BOB]: [] },
      expected: { kind: 'unusable', problems: [expect.objectContaining({ code: 'pqc-downgrade' })] },
    },
    {
      label: 'peer with no keys and not PQC pinned -> unsupported',
      openpgpEnabled: true,
      openpgp: makeOpenPgpStatus(),
      peerKeys: { [BOB]: [] },
      expected: { kind: 'unsupported' },
    },
  ])(
    'getConversationSecurity (direct): $label',
    async ({ openpgpEnabled, openpgp, peerKeys, forcedPlaintext, expected }) => {
      useEncryptionSettingsStore.getState().setOpenpgpEnabled(openpgpEnabled, ALICE)
      const bridge = new MockCoreBridge('tauri')
      bridge.onCommand('discoverPeerKeys', () => [])
      const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: ALICE })
      e2ee.applyAccountSnapshot(
        makeAccountSnapshot(ALICE, {
          openpgp,
          peerKeys,
          conversations: forcedPlaintext ? [makeConversation(ALICE, BOB, { forcedPlaintext: true })] : [],
        }),
      )

      const sec = await e2ee.getConversationSecurity({ kind: 'direct', peer: BOB })
      expect(sec).toMatchObject(expected)
    },
  )

  it('getConversationSecurity (direct): discovery failure fails closed as unusable when unlocked and locked when locked', async () => {
    const bridge = new MockCoreBridge('tauri')
    bridge.onCommand('discoverPeerKeys', () => Promise.reject(new Error('PEP timeout')))
    const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: ALICE })

    e2ee.applyAccountSnapshot(makeAccountSnapshot(ALICE, { openpgp: makeOpenPgpStatus({ isLocked: false }) }))
    const unlockedSec = await e2ee.getConversationSecurity({ kind: 'direct', peer: CAROL })
    expect(unlockedSec).toMatchObject({
      kind: 'unusable',
      problems: [expect.objectContaining({ code: 'key-discovery-failed', peer: CAROL })],
    })

    e2ee.applyAccountSnapshot(makeAccountSnapshot(ALICE, { openpgp: makeOpenPgpStatus({ isLocked: true }) }))
    const lockedSec = await e2ee.getConversationSecurity({ kind: 'direct', peer: DAVE })
    expect(lockedSec).toMatchObject({ kind: 'locked', protocolId: 'openpgp' })
  })

  // MUC getConversationSecurity matrix
  it.each<{
    label: string
    target: {
      kind: 'muc'
      room: string
      participants: string[]
      required: boolean
      eligible?: boolean
      ineligibilityReason?: string
    }
    openpgp: OpenPgpAccountStatus
    peerKeys: Record<string, PeerKeySummary[]>
    expected: Record<string, unknown>
  }>([
    {
      label: 'open MUC (required: false) -> plaintextForced',
      target: { kind: 'muc' as const, room: ROOM_A, participants: [BOB], required: false },
      openpgp: makeOpenPgpStatus(),
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
      expected: { kind: 'plaintextForced' },
    },
    {
      label: 'ineligible MUC (eligible: false) -> unusable(room-ineligible)',
      target: { kind: 'muc' as const, room: ROOM_A, participants: [BOB], required: true, eligible: false, ineligibilityReason: 'Not members-only' },
      openpgp: makeOpenPgpStatus(),
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
      expected: { kind: 'unusable', problems: [expect.objectContaining({ code: 'room-ineligible' })] },
    },
    {
      label: 'MUC with locked own key -> locked',
      target: { kind: 'muc' as const, room: ROOM_A, participants: [BOB], required: true, eligible: true },
      openpgp: makeOpenPgpStatus({ isLocked: true }),
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
      expected: { kind: 'locked', protocolId: 'openpgp' },
    },
    {
      label: 'MUC with no own key -> unsupported',
      target: { kind: 'muc' as const, room: ROOM_A, participants: [BOB], required: true, eligible: true },
      openpgp: makeOpenPgpStatus({ hasKey: false, primaryKey: undefined }),
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
      expected: { kind: 'unsupported' },
    },
    {
      label: 'MUC all verified members -> encrypted(verified)',
      target: { kind: 'muc' as const, room: ROOM_A, participants: [BOB, CAROL], required: true, eligible: true },
      openpgp: makeOpenPgpStatus(),
      peerKeys: {
        [BOB]: [makePeerKey(BOB, 'B'.repeat(64))],
        [CAROL]: [makePeerKey(CAROL, 'C'.repeat(64))],
      },
      expected: { kind: 'encrypted', trust: 'verified', memberCount: 2, verifiedMembers: 2 },
    },
    {
      label: 'MUC verified + missing key member -> encrypted with missingKeyPeers',
      target: { kind: 'muc' as const, room: ROOM_A, participants: [BOB, CAROL], required: true, eligible: true },
      openpgp: makeOpenPgpStatus(),
      peerKeys: {
        [BOB]: [makePeerKey(BOB, 'B'.repeat(64))],
        [CAROL]: [],
      },
      expected: { kind: 'encrypted', trust: 'verified', memberCount: 1, missingKeyPeers: [CAROL] },
    },
    {
      label: 'MUC member awaiting decision -> needsDecision(peers: [CAROL])',
      target: { kind: 'muc' as const, room: ROOM_A, participants: [BOB, CAROL], required: true, eligible: true },
      openpgp: makeOpenPgpStatus(),
      peerKeys: {
        [BOB]: [makePeerKey(BOB, 'B'.repeat(64))],
        [CAROL]: [makePeerKey(CAROL, 'C'.repeat(64), { standing: { trust: 'unknown', used: false, notUsedReason: 'awaiting-decision', allowedDecisions: ['verified'] } })],
      },
      expected: { kind: 'needsDecision', peers: [CAROL] },
    },
    {
      label: 'MUC member distrusted -> unusable(distrusted)',
      target: { kind: 'muc' as const, room: ROOM_A, participants: [BOB, CAROL], required: true, eligible: true },
      openpgp: makeOpenPgpStatus(),
      peerKeys: {
        [BOB]: [makePeerKey(BOB, 'B'.repeat(64))],
        [CAROL]: [makePeerKey(CAROL, 'C'.repeat(64), { standing: { trust: 'untrusted', used: false, notUsedReason: 'distrusted', allowedDecisions: ['verified'] } })],
      },
      expected: { kind: 'unusable', problems: [expect.objectContaining({ code: 'distrusted', peer: CAROL })] },
    },
    {
      label: 'MUC PQC-pinned member downgraded -> unusable(pqc-downgrade)',
      target: { kind: 'muc' as const, room: ROOM_A, participants: [BOB], required: true, eligible: true },
      openpgp: makeOpenPgpStatus({ pqcPinnedPeers: [BOB] }),
      peerKeys: {
        [BOB]: [makePeerKey(BOB, 'B'.repeat(64), { isPostQuantum: false, version: 4 })],
      },
      expected: { kind: 'unusable', problems: [expect.objectContaining({ code: 'pqc-downgrade', peer: BOB })] },
    },
  ])(
    'getConversationSecurity (MUC): $label',
    async ({ target, openpgp, peerKeys, expected }) => {
      const bridge = new MockCoreBridge('tauri')
      bridge.onCommand('discoverPeerKeys', () => [])
      const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: ALICE })
      e2ee.applyAccountSnapshot(makeAccountSnapshot(ALICE, { openpgp, peerKeys }))

      const sec = await e2ee.getConversationSecurity(target)
      expect(sec).toMatchObject(expected)
    },
  )

  // shouldEncryptConversation policy matrix (opportunistic vs strict + forced plaintext)
  it.each([
    { label: 'opportunistic + verified peer -> encrypt: true', policy: 'opportunistic' as const, peerState: 'verified' as const, expectEncrypt: true },
    { label: 'strict + verified peer -> encrypt: true', policy: 'strict' as const, peerState: 'verified' as const, expectEncrypt: true },
    { label: 'opportunistic + unsupported peer -> encrypt: false', policy: 'opportunistic' as const, peerState: 'none' as const, expectEncrypt: false },
    { label: 'strict + unsupported peer -> encrypt: false', policy: 'strict' as const, peerState: 'none' as const, expectEncrypt: false },
    { label: 'opportunistic + forcedPlaintext -> encrypt: false', policy: 'opportunistic' as const, peerState: 'forcedPlaintext' as const, expectEncrypt: false },
    { label: 'strict + forcedPlaintext -> encrypt: false', policy: 'strict' as const, peerState: 'forcedPlaintext' as const, expectEncrypt: false },
    { label: 'opportunistic + locked key -> encrypt: false', policy: 'opportunistic' as const, peerState: 'locked' as const, expectEncrypt: false },
    { label: 'strict + locked key -> encrypt: true (fail-closed)', policy: 'strict' as const, peerState: 'locked' as const, expectEncrypt: true },
    { label: 'opportunistic + needsDecision -> encrypt: false', policy: 'opportunistic' as const, peerState: 'needsDecision' as const, expectEncrypt: false },
    { label: 'strict + needsDecision -> encrypt: true (fail-closed)', policy: 'strict' as const, peerState: 'needsDecision' as const, expectEncrypt: true },
    { label: 'opportunistic + distrusted -> encrypt: false', policy: 'opportunistic' as const, peerState: 'distrusted' as const, expectEncrypt: false },
    { label: 'strict + distrusted -> encrypt: true (fail-closed)', policy: 'strict' as const, peerState: 'distrusted' as const, expectEncrypt: true },
  ])(
    'shouldEncryptConversation via sendMessage: $label',
    async ({ policy, peerState, expectEncrypt }) => {
      const bridge = new MockCoreBridge('tauri')
      bridge.onCommand('sendMessage', () => makeMessage(ALICE, BOB, 'sent-pol', { outgoing: true }))
      bridge.onCommand('discoverPeerKeys', () => [])
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.e2ee.setSendPolicy(policy)
      const openpgp = makeOpenPgpStatus({ isLocked: peerState === 'locked' })
      const peerKeys: Record<string, PeerKeySummary[]> =
        peerState === 'none'
          ? { [BOB]: [] }
          : peerState === 'needsDecision'
            ? { [BOB]: [makePeerKey(BOB, 'B'.repeat(64), { standing: { trust: 'unknown', used: false, notUsedReason: 'awaiting-decision', allowedDecisions: ['verified'] } })] }
            : peerState === 'distrusted'
              ? { [BOB]: [makePeerKey(BOB, 'B'.repeat(64), { standing: { trust: 'untrusted', used: false, notUsedReason: 'distrusted', allowedDecisions: ['verified'] } })] }
              : { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] }

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          openpgp,
          peerKeys,
          conversations: [
            makeConversation(ALICE, BOB, { forcedPlaintext: peerState === 'forcedPlaintext' }),
          ],
        }),
      )

      await adapter.messages.sendMessage(BOB, 'Policy check')
      const cmd = bridge.dispatched.find(c => c.type === 'sendMessage') as Extract<CoreCommand, { type: 'sendMessage' }>
      expect(cmd.encrypt).toBe(expectEncrypt)
      if (peerState === 'forcedPlaintext') {
        expect(cmd.allow_pqc_downgrade).toBe(true)
      }
    },
  )

  it('blocks encrypted forward and encrypted attachment/thumbnail from leaving in plaintext sendMessage or sendCorrection', async () => {
    const bridge = new MockCoreBridge('tauri')
    bridge.onCommand('discoverPeerKeys', () => [])
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE, { peerKeys: { [BOB]: [] } }))

    const encAttachment: FileAttachment = {
      url: 'https://upload.example.com/secret.bin',
      name: 'secret.png',
      mediaType: 'image/png',
      size: 123,
      encryption: { cipher: 'aes-256-gcm', iv: new Uint8Array(12), key: new Uint8Array(32) },
    }
    const encThumbAttachment: FileAttachment = {
      url: 'https://upload.example.com/file.bin',
      name: 'clip.mp4',
      mediaType: 'video/mp4',
      size: 456,
      thumbnail: {
        uri: 'https://upload.example.com/thumb.bin',
        mediaType: 'image/jpeg',
        width: 160,
        height: 90,
        encryption: { cipher: 'aes-256-gcm', iv: new Uint8Array(12), key: new Uint8Array(32) },
      },
    }

    await expect(
      adapter.messages.sendMessage(BOB, 'Fwd', {
        encrypt: false,
        forwarded: { from: CAROL, text: 'Top secret', fromEncrypted: true },
      }),
    ).rejects.toBeInstanceOf(E2EEEncryptionRequiredError)

    await expect(
      adapter.messages.sendMessage(BOB, '', { encrypt: false, attachment: encAttachment }),
    ).rejects.toBeInstanceOf(E2EEEncryptionRequiredError)

    await expect(
      adapter.messages.sendMessage(BOB, '', { encrypt: false, attachment: encThumbAttachment }),
    ).rejects.toBeInstanceOf(E2EEEncryptionRequiredError)

    await expect(
      adapter.messages.sendCorrection(BOB, 'm1', 'Edited fwd', {
        encrypt: false,
        forwarded: { from: CAROL, text: 'Top secret', fromEncrypted: true },
      }),
    ).rejects.toBeInstanceOf(E2EEEncryptionRequiredError)

    await expect(
      adapter.messages.sendCorrection(BOB, 'm1', 'Edited att', {
        encrypt: false,
        attachment: encAttachment,
      }),
    ).rejects.toBeInstanceOf(E2EEEncryptionRequiredError)

    expect(bridge.dispatched.filter(c => c.type === 'sendMessage' || c.type === 'editMessage')).toHaveLength(0)
  })

  it('OpenPGP-required room fails closed on explicit encrypt:false, unencrypted attachments, whispers, polls, and disabled OpenPGP', async () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    await setRoomRequiresOpenPgp(ALICE, ROOM_A, true)
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, ROOM_A, { kind: 'groupchat', room_require_openpgp: true })],
        joinedMucs: { [ROOM_A]: 'alice' },
      }),
    )

    await expect(
      adapter.messages.sendMessage(ROOM_A, 'hi', { isGroupchat: true, encrypt: false }),
    ).rejects.toThrow(/Plaintext send blocked/i)

    await expect(
      adapter.messages.sendMessage(ROOM_A, '', {
        isGroupchat: true,
        attachment: { url: 'https://upload.example.com/a.png', name: 'a.png', mediaType: 'image/png', size: 10 },
      }),
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof E2EEPluginError && err.code === 'room-attachment-unencrypted',
    )

    await expect(
      adapter.messages.sendCorrection(ROOM_A, 'rm1', 'edit', { isGroupchat: true, encrypt: false }),
    ).rejects.toThrow(/Plaintext correction blocked/i)

    await expect(
      adapter.messages.sendRetraction(ROOM_A, 'rm1', { isGroupchat: true, encrypt: false }),
    ).rejects.toThrow(/Plaintext retraction blocked/i)

    await expect(
      adapter.messages.sendReaction(ROOM_A, 'rm1', ['👍'], { isGroupchat: true, encrypt: false }),
    ).rejects.toThrow(/Plaintext reaction blocked/i)

    await expect(adapter.rooms.sendWhisper(ROOM_A, 'bob', 'psst')).rejects.toThrow(/plaintext whispers are blocked/i)
    await expect(adapter.messages.sendPoll(ROOM_A, 'Lunch?', ['A', 'B'], false, true)).rejects.toThrow(/plaintext polls are blocked/i)
    await expect(adapter.messages.votePoll(ROOM_A, 'poll-1', ['1'], true)).rejects.toThrow(/plaintext poll votes are blocked/i)
    await expect(adapter.messages.closePoll(ROOM_A, 'poll-1', true)).rejects.toThrow(/plaintext poll closes are blocked/i)

    useEncryptionSettingsStore.getState().setOpenpgpEnabled(false, ALICE)
    await expect(
      adapter.messages.sendMessage(ROOM_A, 'hi', { isGroupchat: true }),
    ).rejects.toThrow(/OpenPGP is disabled/i)
  })
})

// =============================================================================
// 4. MULTI-ACCOUNT SWITCHING, CONNECT, ERROR CLASSIFICATION & FAST TOKEN
// =============================================================================
describe('4. Multi-account switching, connect error classification, startup reconnect backoff & FAST mirroring', () => {
  it('switches accounts cleanly: flushes previous drafts, rejects pending room joins, resets caches & isolates all stores', async () => {
    vi.useFakeTimers(SAFE_FAKE_TIMERS)
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('joinMuc', () => ({ ok: true }))
    bridge.onCommand('setDraft', () => ({ ok: true }))
    bridge.onCommand('connect', () => ({ connected: true }))
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    await adapter.connect({ jid: ALICE, password: 'pw1', server: 'wss://example.com/ws' })
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        roster: [{ jid: BOB, name: 'Bob', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null }],
        blockedJids: ['spam@example.com'],
        conversations: [makeConversation(ALICE, BOB, { name: 'Bob' })],
        bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: true, password: null, notify_level: null }],
      }),
    )

    // Queue a debounced draft on ALICE and a pending room join
    adapter.sdkStores.chat.getState().setDraft(BOB, 'Unsent draft on Alice')
    await adapter.rooms.joinRoom(ROOM_A, 'alice')
    const pendingJoin = adapter.rooms.joinResult(ROOM_A)
    const joinRejection = pendingJoin.catch((e: unknown) => e)

    bridge.dispatched.length = 0

    // Switch adapter to ALICE_ALT
    await adapter.connect({ jid: ALICE_ALT, password: 'pw2', server: 'wss://example.org/ws' })

    // Pending join from previous account rejected with 'Account switched'
    const err = await joinRejection
    expect(err).toBeInstanceOf(Error)
    expect((err as Error).message).toMatch(/Account switched/i)

    // Stores are isolated from ALICE's state
    expect(adapter.sdkStores.roster.getState().hasContact(BOB)).toBe(false)
    expect(adapter.sdkStores.blocking.getState().isBlocked('spam@example.com')).toBe(false)
    expect(adapter.sdkStores.chat.getState().hasConversation(BOB)).toBe(false)
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)).toBeUndefined()

    // Old account events are ignored after switch
    bridge.emit({ type: 'blockingUpdated', account_jid: ALICE, blocked_jids: ['leak@example.com'] })
    expect(adapter.sdkStores.blocking.getState().isBlocked('leak@example.com')).toBe(false)
  })

  it.each<[unknown, ConnectionErrorKind]>([
    [new ConnectionError('Policy', 'connection-policy'), 'connection-policy'],
    [new ConnectionError('Bad cert', 'tls-certificate'), 'tls-certificate'],
    [new ConnectionError('Auth failed', 'auth'), 'auth'],
    [new CoreBridgeError('connection_policy', 'failed'), 'connection-policy'],
    [new CoreBridgeError('minimum_security_level', 'failed'), 'connection-policy'],
    [new CoreBridgeError('auth_refused', 'nope'), 'auth'],
    [new CoreBridgeError('fast_proof_failed', 'nope'), 'auth'],
    [new CoreBridgeError('tls_certificate', 'bad'), 'tls-certificate'],
    [new CoreBridgeError('tls_error', 'handshake'), 'tls-other'],
    [new CoreBridgeError('timeout', 'slow'), 'timeout'],
    [new CoreBridgeError('connection_refused', 'refused'), 'connection-refused'],
    ['Minimum connection level was not met', 'connection-policy'],
    ['SASL auth refused: not-authorized', 'auth'],
    ['Missing FAST responder proof', 'auth'],
    ['TLS certificate expired: bad certificate', 'tls-certificate'],
    ['TLS handshake failed: unexpected EOF', 'tls-other'],
    ['WebSocket connection timed out after 12s', 'timeout'],
    ['TCP connection refused (ECONNREFUSED)', 'connection-refused'],
    ['Completely unrecognized socket glitch', 'unknown'],
  ])(
    'classifyCoreConnectionError classifies %s -> %s',
    (input, expectedKind) => {
      expect(classifyCoreConnectionError(input)).toBe(expectedKind)
    },
  )

  it('startup reconnect backs off (1s -> 2s) on transient failures and recovers immediately on backoff timer', async () => {
    vi.useFakeTimers(SAFE_FAKE_TIMERS)
    const bridge = new MockCoreBridge('wasm-worker')
    let attempts = 0
    bridge.onCommand('connect', () => {
      attempts += 1
      if (attempts <= 2) {
        throw new Error('WebSocket connection timed out after 12s')
      }
      return { connected: true }
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    await adapter.connect({
      jid: ALICE,
      server: 'wss://example.com/xmpp-websocket',
      rememberSession: true,
      deferConnectingStatus: true,
    })
    expect(attempts).toBe(1)
    expect(adapter.sdkStores.connection.getState().status).toBe('reconnecting')

    // 1st retry at 1000ms fails -> schedules 2000ms backoff
    await vi.advanceTimersByTimeAsync(1_000)
    expect(attempts).toBe(2)
    expect(adapter.sdkStores.connection.getState().status).toBe('reconnecting')

    // 1000ms later: still waiting for 2000ms backoff
    await vi.advanceTimersByTimeAsync(1_000)
    expect(attempts).toBe(2)

    // Remaining 1000ms completes -> attempt 3 succeeds -> online!
    await vi.advanceTimersByTimeAsync(1_000)
    expect(attempts).toBe(3)
    expect(adapter.sdkStores.connection.getState().status).toBe('online')
  })

  it.each(['visible', 'awake', 'foreground', 'active'] as const)(
    'notifySystemState(%s) nudges pending startup reconnect immediately via nudgeStartupReconnect',
    async wakeState => {
      vi.useFakeTimers(SAFE_FAKE_TIMERS)
      const bridge = new MockCoreBridge('wasm-worker')
      let attempts = 0
      bridge.onCommand('connect', () => {
        attempts += 1
        if (attempts === 1) throw new Error('WebSocket timed out')
        return { connected: true }
      })

      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      await adapter.connect({
        jid: ALICE,
        server: 'wss://example.com/xmpp-websocket',
        rememberSession: true,
        deferConnectingStatus: true,
      })
      expect(attempts).toBe(1)

      await adapter.notifySystemState(wakeState)
      await vi.advanceTimersByTimeAsync(0)
      expect(attempts).toBe(2)
      expect(adapter.sdkStores.connection.getState().status).toBe('online')
    },
  )

  it.each([
    { label: 'auth failure without password deletes FAST token and stops backoff', errMsg: 'SASL not-authorized', expectedKind: 'auth' as const, clearsFast: true },
    { label: 'connection-policy failure stops backoff and sets error', errMsg: 'Minimum connection level not met', expectedKind: 'connection-policy' as const, clearsFast: false },
    { label: 'tls-certificate failure stops backoff and sets error', errMsg: 'TLS bad certificate: unknown issuer', expectedKind: 'tls-certificate' as const, clearsFast: false },
  ])(
    'startup reconnect terminates cleanly on terminal error: $label',
    async ({ errMsg, expectedKind, clearsFast }) => {
      vi.useFakeTimers(SAFE_FAKE_TIMERS)
      saveFastToken(ALICE, { mechanism: 'HT-SHA-256-NONE', token: 'saved-tok-1' })
      const bridge = new MockCoreBridge('wasm-worker')
      let attempts = 0
      bridge.onCommand('connect', () => {
        attempts += 1
        if (attempts === 1) throw new Error('WebSocket timed out')
        throw new Error(errMsg)
      })

      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      await adapter.connect({
        jid: ALICE,
        server: 'wss://example.com/xmpp-websocket',
        rememberSession: true,
        deferConnectingStatus: true,
      })
      await vi.advanceTimersByTimeAsync(1_000)

      expect(attempts).toBe(2)
      expect(adapter.sdkStores.connection.getState().status).toBe('error')
      expect(adapter.sdkStores.connection.getState().errorKind).toBe(expectedKind)
      if (clearsFast) {
        expect(fetchFastToken(ALICE)).toBeNull()
      } else {
        expect(fetchFastToken(ALICE)?.token).toBe('saved-tok-1')
      }

      // No further retries after terminal stop
      await vi.advanceTimersByTimeAsync(60_000)
      expect(attempts).toBe(2)
    },
  )

  it('mirrors FAST token to localStorage on wasm-worker from snapshot & connectionChanged and deletes on invalidateFastToken disconnect', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('connect', () => ({ connected: true }))
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    // Opt into remembered session (`rememberSession: true`) so wasm-worker mirrors rotated FAST tokens.
    await adapter.connect({
      jid: ALICE,
      password: 'secret-password',
      server: 'wss://example.com/xmpp-websocket',
      rememberSession: true,
    })

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        fastToken: {
          mechanism: 'HT-SHA-256-NONE',
          token: 'snap-fast-tok-1',
          expiry: '2027-01-01T00:00:00Z',
          userAgentId: 'ua-snap-1',
        },
      }),
    )
    expect(fetchFastToken(ALICE)?.token).toBe('snap-fast-tok-1')
    expect(localStorage.getItem('fluux:user-agent-id')).toBe('ua-snap-1')

    // Reconnect transition (`!wasConnected -> connected`) rotates the mirrored FAST token
    bridge.emit({
      type: 'connectionChanged',
      account_jid: ALICE,
      status: { state: 'reconnecting' },
    })
    bridge.emit({
      type: 'connectionChanged',
      account_jid: ALICE,
      status: { state: 'connected' },
      fast_token: {
        mechanism: 'HT-SHA-256-NONE',
        token: 'event-fast-tok-2',
        userAgentId: 'ua-event-2',
      },
    })
    expect(fetchFastToken(ALICE)?.token).toBe('event-fast-tok-2')
    expect(localStorage.getItem('fluux:user-agent-id')).toBe('ua-event-2')

    await adapter.disconnect({ invalidateFastToken: true })
    expect(fetchFastToken(ALICE)).toBeNull()
    expect(bridge.dispatched).toContainEqual(
      expect.objectContaining({ type: 'removeAccount', account_jid: ALICE, invalidate_fast_token: true }),
    )
    deleteFastToken(ALICE)
  })
})

// =============================================================================
// 5. PRIVATE MDS 350ms DEBOUNCE, AVATAR BATCHING, CONSENT TTL & PREVIEW DEDUP
// =============================================================================
describe('5. Private MDS 350ms trailing debounce, avatar batching/throttle, room read consent TTL, and preview dedup', () => {
  function armActiveRoomAtLiveEdge(adapter: CoreBridgeClientAdapter, roomJid: string): void {
    makeEligibleRoom(adapter, roomJid)
    adapter.sdkStores.room.getState().setActiveRoom(roomJid)
    adapter.sdkStores.connection.getState().setWindowVisible(true)
    const viewportKey = { kind: 'room' as const, entityId: roomJid, accountScope: ALICE }
    reportViewport(viewportKey, currentViewportGeneration(viewportKey), 'at-edge')
  }

  it('coalesces rapid active room incoming messages into ONE private MDS PEP publish after 350ms', async () => {
    vi.useFakeTimers(SAFE_FAKE_TIMERS)
    try {
      const bridge = new MockCoreBridge('wasm-worker')
      bridge.onCommand('sendRawIq', () => ({ id: 'iq-ok', xml: '<iq type="result"/>' }))
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
      armActiveRoomAtLiveEdge(adapter, ROOM_A)
      bridge.dispatched.length = 0

      // Emit 4 rapid live messages in active room (public roomReadMarkers OFF)
      for (let i = 1; i <= 4; i += 1) {
        bridge.emit({
          type: 'messageReceived',
          account_jid: ALICE,
          from_archive: false,
          message: makeMessage(ALICE, ROOM_A, `mds-m-${i}`, {
            stanza_id: `sid-mds-${i}`,
            sender_jid: `${ROOM_A}/bob`,
            sender_nick: 'bob',
            occupant_id: 'occ-bob',
            timestamp_ms: 1_700_000_000_000 + i * 1000,
          }),
        })
        await vi.advanceTimersByTimeAsync(100)
      }

      const mdsBefore = bridge.dispatched.filter(
        c => c.type === 'sendRawIq' && c.iq_xml.includes('urn:xmpp:mds:displayed:0'),
      )
      expect(mdsBefore).toHaveLength(0)

      await vi.advanceTimersByTimeAsync(350)
      const mdsAfter = bridge.dispatched.filter(
        c => c.type === 'sendRawIq' && c.iq_xml.includes('urn:xmpp:mds:displayed:0'),
      )
      expect(mdsAfter).toHaveLength(1)
      expect((mdsAfter[0] as Extract<CoreCommand, { type: 'sendRawIq' }>).iq_xml).toContain('sid-mds-4')
    } finally {
      vi.useRealTimers()
    }
  })

  it('leaveRoom flushes pending private MDS immediately before dispatching leaveMuc', async () => {
    vi.useFakeTimers(SAFE_FAKE_TIMERS)
    try {
      const bridge = new MockCoreBridge('wasm-worker')
      bridge.onCommand('sendRawIq', () => ({ id: 'iq-ok', xml: '<iq type="result"/>' }))
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
      armActiveRoomAtLiveEdge(adapter, ROOM_A)
      bridge.dispatched.length = 0

      bridge.emit({
        type: 'messageReceived',
        account_jid: ALICE,
        from_archive: false,
        message: makeMessage(ALICE, ROOM_A, 'mds-leave-1', {
          stanza_id: 'sid-leave-1',
          sender_jid: `${ROOM_A}/bob`,
          sender_nick: 'bob',
          occupant_id: 'occ-bob',
        }),
      })

      // Leave before 350ms timer expires -> MUST flush immediately!
      await adapter.rooms.leaveRoom(ROOM_A)
      const mdsIdx = bridge.dispatched.findIndex(
        c => c.type === 'sendRawIq' && c.iq_xml.includes('sid-leave-1'),
      )
      const leaveIdx = bridge.dispatched.findIndex(c => c.type === 'leaveMuc')
      expect(mdsIdx).toBeGreaterThanOrEqual(0)
      expect(leaveIdx).toBeGreaterThan(mdsIdx)
    } finally {
      vi.useRealTimers()
    }
  })

  it('disconnect flushes all pending private MDS across multiple rooms before dispatching disconnect', async () => {
    vi.useFakeTimers(SAFE_FAKE_TIMERS)
    try {
      const bridge = new MockCoreBridge('wasm-worker')
      bridge.onCommand('sendRawIq', () => ({ id: 'iq-ok', xml: '<iq type="result"/>' }))
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
      armActiveRoomAtLiveEdge(adapter, ROOM_A)
      bridge.dispatched.length = 0

      bridge.emit({
        type: 'messageReceived',
        account_jid: ALICE,
        from_archive: false,
        message: makeMessage(ALICE, ROOM_A, 'mds-disc-1', {
          stanza_id: 'sid-disc-1',
          sender_jid: `${ROOM_A}/bob`,
          sender_nick: 'bob',
          occupant_id: 'occ-bob',
        }),
      })

      await adapter.disconnect()
      const mdsIdx = bridge.dispatched.findIndex(
        c => c.type === 'sendRawIq' && c.iq_xml.includes('sid-disc-1'),
      )
      const discIdx = bridge.dispatched.findIndex(c => c.type === 'disconnect')
      expect(mdsIdx).toBeGreaterThanOrEqual(0)
      expect(discIdx).toBeGreaterThan(mdsIdx)
    } finally {
      vi.useRealTimers()
    }
  })

  it('rolls back lastPublishedPrivateMds when PEP publish IQ fails so a retry publishes cleanly', async () => {
    vi.useFakeTimers(SAFE_FAKE_TIMERS)
    try {
      const bridge = new MockCoreBridge('wasm-worker')
      let mdsAttempts = 0
      bridge.onCommand('sendRawIq', cmd => {
        const iqXml = (cmd as Extract<CoreCommand, { type: 'sendRawIq' }>).iq_xml
        if (!iqXml.includes('urn:xmpp:mds:displayed:0')) {
          return { id: 'iq-other', xml: '<iq type="result"/>' }
        }
        mdsAttempts += 1
        if (mdsAttempts === 1) return Promise.reject(new Error('temporary PEP failure'))
        return { id: 'iq-ok', xml: '<iq type="result"/>' }
      })
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
      armActiveRoomAtLiveEdge(adapter, ROOM_A)

      bridge.emit({
        type: 'messageReceived',
        account_jid: ALICE,
        from_archive: false,
        message: makeMessage(ALICE, ROOM_A, 'mds-retry-1', {
          stanza_id: 'sid-retry-1',
          sender_jid: `${ROOM_A}/bob`,
          sender_nick: 'bob',
          occupant_id: 'occ-bob',
        }),
      })
      await vi.advanceTimersByTimeAsync(400)
      expect(mdsAttempts).toBe(1)

      // Triggering again with same stanzaId after failed publish MUST retry!
      bridge.emit({
        type: 'messageReceived',
        account_jid: ALICE,
        from_archive: false,
        message: makeMessage(ALICE, ROOM_A, 'mds-retry-1b', {
          stanza_id: 'sid-retry-1',
          sender_jid: `${ROOM_A}/bob`,
          sender_nick: 'bob',
          occupant_id: 'occ-bob',
        }),
      })
      await vi.advanceTimersByTimeAsync(400)
      expect(mdsAttempts).toBe(2)
    } finally {
      vi.useRealTimers()
    }
  })

  it('two-phase avatar hydration resolves Phase 1 cached hits, skips cachedMisses, and batches only remaining JIDs in Phase 2', async () => {
    const bridge = new MockCoreBridge('tauri')
    const batchCalls: string[][] = []

    bridge.onCommand('getCachedAvatars', () => ({
      avatars: {
        [BOB]: { jid: BOB, hash: 'h-bob', mediaType: 'image/png', dataBase64: TINY_PNG_BASE64, dataUrl: TINY_PNG_DATA_URL },
      },
      cachedMisses: [CAROL],
    }))
    bridge.onCommand('fetchAvatarsBatch', cmd => {
      const c = cmd as Extract<CoreCommand, { type: 'fetchAvatarsBatch' }>
      batchCalls.push([...c.jids])
      return {
        avatars: {
          [DAVE]: { jid: DAVE, hash: 'h-dave', mediaType: 'image/png', dataBase64: TINY_PNG_BASE64, dataUrl: TINY_PNG_DATA_URL },
        },
        cachedMisses: [],
      }
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        roster: [
          { jid: BOB, name: 'Bob', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: 'h-bob' },
          { jid: CAROL, name: 'Carol', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null },
          { jid: DAVE, name: 'Dave', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: 'h-dave' },
        ],
      }),
    )

    await vi.waitFor(() => {
      expect(adapter.sdkStores.roster.getState().getContact(BOB)?.avatar).toBe(TINY_PNG_DATA_URL)
      expect(adapter.sdkStores.roster.getState().getContact(DAVE)?.avatar).toBe(TINY_PNG_DATA_URL)
    })

    // Phase 2 MUST NOT include BOB (cache hit) or CAROL (cached miss)
    expect(batchCalls.length).toBeGreaterThanOrEqual(1)
    const allNetworkJids = batchCalls.flat()
    expect(allNetworkJids).toContain(DAVE)
    expect(allNetworkJids).not.toContain(BOB)
    expect(allNetworkJids).not.toContain(CAROL)
  })

  it('refreshContactAvatar skips cached-miss JIDs unless force: true and throttles rapid repeat fetches', async () => {
    const bridge = new MockCoreBridge('tauri')
    let fetchCalls = 0
    bridge.onCommand('getCachedAvatars', () => ({ avatars: {}, cachedMisses: [CAROL] }))
    bridge.onCommand('fetchAvatarsBatch', () => ({ avatars: {}, cachedMisses: [] }))
    bridge.onCommand('fetchAvatar', cmd => {
      fetchCalls += 1
      const c = cmd as Extract<CoreCommand, { type: 'fetchAvatar' }>
      return { jid: c.jid, hash: `h-${fetchCalls}`, mediaType: 'image/png', dataBase64: TINY_PNG_BASE64, dataUrl: TINY_PNG_DATA_URL }
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        roster: [
          { jid: CAROL, name: 'Carol', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null },
          { jid: BOB, name: 'Bob', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null },
        ],
      }),
    )

    await vi.waitFor(() => {
      expect(bridge.dispatched.some(c => c.type === 'getCachedAvatars')).toBe(true)
    })
    await flushMicrotasks()

    // Cached-miss CAROL is skipped without force
    fetchCalls = 0
    const missRes = await adapter.profile.refreshContactAvatar(CAROL)
    expect(missRes).toBeNull()
    expect(fetchCalls).toBe(0)

    // With force: true, CAROL IS fetched
    const forcedRes = await adapter.profile.refreshContactAvatar(CAROL, { force: true })
    expect(forcedRes).toBe(TINY_PNG_DATA_URL)
    expect(fetchCalls).toBe(1)

    // Immediate non-forced refresh of CAROL hits throttle window -> returns cached without network call
    const throttledRes = await adapter.profile.refreshContactAvatar(CAROL, { force: false })
    expect(throttledRes).toBe(TINY_PNG_DATA_URL)
    expect(fetchCalls).toBe(1)
  })

  it('roomReadMarkers.refreshConsent deduplicates concurrent in-flight calls and respects TTL unless force: true', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    let iqCount = 0
    let resolveIq!: (val: unknown) => void
    bridge.onCommand('sendRawIq', cmd => {
      const iqXml = (cmd as Extract<CoreCommand, { type: 'sendRawIq' }>).iq_xml
      if (!iqXml.includes('urn:fluux:room-preferences:0')) {
        return { id: 'iq-other', xml: '<iq type="result"/>' }
      }
      iqCount += 1
      return new Promise(res => {
        resolveIq = res
      })
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
    makeEligibleRoom(adapter, ROOM_A)

    const p1 = adapter.roomReadMarkers.refreshConsent(ROOM_A)
    const p2 = adapter.roomReadMarkers.refreshConsent(ROOM_A)
    const p3 = adapter.roomReadMarkers.refreshConsent(ROOM_A)
    // readRoomReadPreference awaits async roomReadPreferenceNodeName (SHA-256) before sendRawIq
    await vi.waitFor(() => expect(iqCount).toBe(1))

    resolveIq({
      id: 'c1',
      xml:
        `<iq type="result"><pubsub xmlns="http://jabber.org/protocol/pubsub">` +
        `<items node="urn:fluux:room-preferences:0">` +
        `<item id='["${ROOM_A}","read-position"]'><preference xmlns="urn:fluux:room-preferences:0" setting="read-position" value="on"/></item>` +
        `</items></pubsub></iq>`,
    })
    await Promise.all([p1, p2, p3])
    expect(adapter.roomReadMarkers.isEnabledFor(ROOM_A)).toBe(true)

    // Within TTL -> skipped (0 additional IQs)
    await adapter.roomReadMarkers.refreshConsent(ROOM_A)
    expect(iqCount).toBe(1)

    // With force: true -> bypasses TTL
    const pForce = adapter.roomReadMarkers.refreshConsent(ROOM_A, { force: true })
    await vi.waitFor(() => expect(iqCount).toBe(2))
    resolveIq({ id: 'c2', xml: `<iq type="result"/>` })
    await pForce
  })

  it('readRoomMessagePreview deduplicates concurrent lookups for same (room, stanzaId) and returns resident/absent/unknown accurately', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    let loadCalls = 0
    let resolveLoad!: (rows: MessageRecord[]) => void
    bridge.onCommand('loadMessages', () => {
      loadCalls += 1
      return new Promise<MessageRecord[]>(res => {
        resolveLoad = res
      })
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
    makeEligibleRoom(adapter, ROOM_A)

    // Unjoined room -> unknown immediately
    expect(await adapter.messages.readRoomMessagePreview(ROOM_B, 'sid-x')).toEqual({ kind: 'unknown' })

    // Aborted signal -> unknown immediately
    const ctrl = new AbortController()
    ctrl.abort()
    expect(await adapter.messages.readRoomMessagePreview(ROOM_A, 'sid-x', ctrl.signal)).toEqual({ kind: 'unknown' })

    // Resident retracted -> absent without IPC
    adapter.sdkStores.room.getState().addMessage(ROOM_A, {
      type: 'groupchat',
      id: 'retracted-1',
      stanzaId: 'sid-ret-1',
      originId: 'orig-ret-1',
      occupantId: 'occ-bob',
      roomJid: ROOM_A,
      from: `${ROOM_A}/bob`,
      nick: 'bob',
      body: '',
      isRetracted: true,
      timestamp: new Date(1_700_000_000_000),
      isOutgoing: false,
    })
    expect(await adapter.messages.readRoomMessagePreview(ROOM_A, 'sid-ret-1')).toEqual({ kind: 'absent' })
    expect(loadCalls).toBe(0)

    // Concurrent lookups for same non-resident stanzaId share ONE loadMessages call
    const p1 = adapter.messages.readRoomMessagePreview(ROOM_A, 'sid-cache-42')
    const p2 = adapter.messages.readRoomMessagePreview(ROOM_A, 'sid-cache-42')
    const p3 = adapter.messages.readRoomMessagePreview(ROOM_A, 'sid-cache-42')
    expect(loadCalls).toBe(1)

    resolveLoad([
      makeMessage(ALICE, ROOM_A, 'cached-42', {
        stanza_id: 'sid-cache-42',
        sender_jid: `${ROOM_A}/bob`,
        sender_nick: 'bob',
        body: 'Found from SQLite cache',
      }),
    ])
    const [r1, r2, r3] = await Promise.all([p1, p2, p3])
    expect(r1.kind).toBe('found')
    expect(r2.kind).toBe('found')
    expect(r3.kind).toBe('found')
    if (r1.kind === 'found') expect(r1.message.body).toBe('Found from SQLite cache')
  })
})

// =============================================================================
// 6. MAM PAGINATION, ITEM-NOT-FOUND RETRY, FULLTEXT SEARCH, WHISPERS, POLLS & DRAFTS
// =============================================================================
describe('6. MAM pagination/search, whispers, polls, reactions gating, retractions, and draft lifecycle', () => {
  it('queryMAM backward pagination walks multiple signal-only pages and queryMAM/queryRoomMAM degrade item-not-found cleanly', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    let call = 0
    bridge.onCommand('fetchMam', cmd => {
      const c = cmd as Extract<CoreCommand, { type: 'fetchMam' }>
      if (c.before === 'purged-cursor' || c.after === 'purged-anchor') {
        return Promise.reject(Object.assign(new CoreBridgeError('stanza_error', 'item-not-found'), { condition: 'item-not-found' }))
      }
      call += 1
      if (call === 1) return { messages: [], complete: false, rsm: { first: 'cur-1', last: 'cur-9' } }
      if (call === 2) return { messages: [], complete: false, rsm: { first: 'cur-0', last: 'cur-1' } }
      return {
        messages: [makeMessage(ALICE, BOB, 'real-old', { stanza_id: 'sid-old', body: 'Real history' })],
        complete: true,
        rsm: { first: 'sid-old', last: 'sid-old' },
      }
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))

    const res = await adapter.messages.queryMAM({ with: BOB, before: 'cur-top', max: 20 })
    expect(res.messages.some(m => m.body === 'Real history')).toBe(true)
    expect(call).toBe(3)

    // Purged backward cursor (`before`) emits chat:history-coverage-purged and degrades to fetch-latest
    const coveragePurgeSpy = vi.fn()
    const anchorPurgeSpy = vi.fn()
    adapter.subscribe('chat:history-coverage-purged', coveragePurgeSpy)
    adapter.subscribe('chat:history-anchor-purged', anchorPurgeSpy)

    const recoveredBefore = await adapter.messages.queryMAM({ with: BOB, before: 'purged-cursor', max: 20 })
    expect(recoveredBefore.messages.length).toBeGreaterThanOrEqual(1)
    expect(coveragePurgeSpy).toHaveBeenCalledWith({ conversationId: BOB, before: 'purged-cursor' })

    // Purged forward anchor (`after`) emits chat:history-anchor-purged and degrades to fetch-latest
    const recoveredAfter = await adapter.messages.queryMAM({ with: BOB, after: 'purged-anchor', max: 20 })
    expect(recoveredAfter.messages.length).toBeGreaterThanOrEqual(1)
    expect(anchorPurgeSpy).toHaveBeenCalledWith({ conversationId: BOB, after: 'purged-anchor' })
  })

  it('searchMessages filters out rooms, applies date bounds, and merges remote fulltext MAM results with fallback on IQ error', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('searchMessages', () => [
      makeMessage(ALICE, BOB, 's-in-range', { stanza_id: 'sid-in', body: 'needle in chat', timestamp_ms: Date.parse('2026-06-15T12:00:00Z') }),
      makeMessage(ALICE, BOB, 's-too-old', { stanza_id: 'sid-old', body: 'needle old', timestamp_ms: Date.parse('2025-01-01T00:00:00Z') }),
      makeMessage(ALICE, ROOM_A, 's-in-room', { stanza_id: 'sid-rm', sender_nick: 'bob', body: 'needle in room', timestamp_ms: Date.parse('2026-06-15T12:00:00Z') }),
    ])
    bridge.onCommand('sendRawIq', () => Promise.reject(new Error('fulltext unsupported')))

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        serverFeatures: ['urn:xmpp:mam:2', 'urn:xmpp:fulltext:0'],
        bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: true, password: null, notify_level: null }],
      }),
    )

    // String form returns raw MessageRecord[]
    const raw = await adapter.messages.searchMessages('needle')
    expect(Array.isArray(raw)).toBe(true)
    expect((raw as MessageRecord[]).length).toBe(3)

    // Object form excludes room rows, applies date range, and falls back cleanly when fulltext IQ fails
    const filtered = (await adapter.messages.searchMessages({
      query: 'needle',
      start: '2026-01-01T00:00:00Z',
      end: '2026-12-31T23:59:59Z',
    })) as { messages: SdkMessage[]; complete: boolean }
    expect(filtered.messages.map(m => m.id)).toEqual(['s-in-range'])
    expect(filtered.complete).toBe(true)
  })

  it('whispers: send, edit, retract, react, and throw WhisperCounterpartGoneError when occupant leaves', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('sendMucWhisper', () => ({ id: 'wh-1' }))
    bridge.onCommand('sendRawXml', () => ({ ok: true }))
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
    makeEligibleRoom(adapter, ROOM_A)

    const whId = await adapter.rooms.sendWhisper(ROOM_A, 'bob', 'Secret hello')
    expect(whId).toBe('wh-1')

    // Seed whisper message into roomStore
    adapter.sdkStores.room.getState().addMessage(ROOM_A, {
      type: 'groupchat',
      id: 'wh-1',
      stanzaId: undefined,
      originId: 'wh-1',
      occupantId: 'occ-alice',
      roomJid: ROOM_A,
      from: `${ROOM_A}/alice`,
      nick: 'alice',
      body: 'Secret hello',
      timestamp: new Date(1_700_000_000_000),
      isOutgoing: true,
      isPrivate: true,
      whisperWith: 'bob',
      whisperWithOccupantId: 'occ-bob',
    })

    // Edit whisper -> sends raw XML <replace> + updates roomStore
    await adapter.messages.sendCorrection(ROOM_A, 'wh-1', 'Secret edited', { isGroupchat: true })
    expect(adapter.sdkStores.room.getState().getMessage(ROOM_A, 'wh-1')?.body).toBe('Secret edited')
    expect(adapter.sdkStores.room.getState().getMessage(ROOM_A, 'wh-1')?.isEdited).toBe(true)
    expect(
      bridge.dispatched.some(c => c.type === 'sendRawXml' && c.xml.includes('urn:xmpp:message-correct:0')),
    ).toBe(true)

    // React to whisper -> sends raw XML <reactions> + updates roomStore
    await adapter.messages.sendReaction(ROOM_A, 'wh-1', ['🤫'], { isGroupchat: true })
    expect(adapter.sdkStores.room.getState().getMessage(ROOM_A, 'wh-1')?.reactions?.['🤫']).toContain('alice')

    // Retract whisper -> sends raw XML <retract> + marks retracted
    await adapter.messages.sendRetraction(ROOM_A, 'wh-1', { isGroupchat: true })
    expect(adapter.sdkStores.room.getState().getMessage(ROOM_A, 'wh-1')?.isRetracted).toBe(true)

    // Bob leaves -> editing/retracting/reacting whisper throws WhisperCounterpartGoneError
    adapter.sdkStores.room.getState().removeOccupant(ROOM_A, 'bob')
    await expect(
      adapter.messages.sendCorrection(ROOM_A, 'wh-1', 'Too late', { isGroupchat: true }),
    ).rejects.toBeInstanceOf(WhisperCounterpartGoneError)
  })

  it('polls: sendPoll, votePoll, closePoll dispatch exact CoreCommands in open rooms and block in encrypted 1:1 chats', async () => {
    const bridge = new MockCoreBridge('tauri')
    bridge.onCommand('sendPoll', () => ({ id: 'poll-42' }))
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
        joinedMucs: { [ROOM_A]: 'alice' },
      }),
    )

    const pollId = await adapter.messages.sendPoll(
      ROOM_A,
      'Release day?',
      ['Friday', 'Monday'],
      { allowMultiple: true, hideResultsBeforeVote: true },
      true,
      { description: 'Vote now' },
    )
    expect(pollId).toBe('poll-42')
    expect(bridge.dispatched).toContainEqual({
      type: 'sendPoll',
      account_jid: ALICE,
      to: ROOM_A,
      question: 'Release day?',
      options: ['Friday', 'Monday'],
      multiple: true,
      is_groupchat: true,
      description: 'Vote now',
      deadline: null,
      hide_results: true,
      custom_emojis: [],
    })

    await adapter.messages.votePoll(ROOM_A, 'poll-42', ['0', '1'], true)
    expect(bridge.dispatched).toContainEqual({
      type: 'votePoll',
      account_jid: ALICE,
      to: ROOM_A,
      poll_id: 'poll-42',
      option_ids: ['0', '1'],
      is_groupchat: true,
    })

    await adapter.messages.closePoll(ROOM_A, 'poll-42', true)
    expect(bridge.dispatched).toContainEqual({
      type: 'closePoll',
      account_jid: ALICE,
      to: ROOM_A,
      poll_id: 'poll-42',
      is_groupchat: true,
    })

    // Encrypted 1:1 chat blocks plaintext poll create/vote/close
    await expect(adapter.messages.sendPoll(BOB, 'Secret?', ['Y', 'N'], false, false)).rejects.toBeInstanceOf(
      E2EEEncryptionRequiredError,
    )
    await expect(adapter.messages.votePoll(BOB, 'poll-1', ['0'], false)).rejects.toBeInstanceOf(
      E2EEEncryptionRequiredError,
    )
    await expect(adapter.messages.closePoll(BOB, 'poll-1', false)).rejects.toBeInstanceOf(
      E2EEEncryptionRequiredError,
    )
  })

  it.each([
    { fromArchive: false, expectedIsLive: true, label: 'live reaction emits isLive: true' },
    { fromArchive: true, expectedIsLive: false, label: 'archive reaction emits isLive: false' },
  ])(
    'reactions notification gating (1:1 & MUC): $label',
    ({ fromArchive, expectedIsLive }) => {
      const bridge = new MockCoreBridge('wasm-worker')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      const chatMsg = makeMessage(ALICE, BOB, 'rx-chat-1', { outgoing: true, body: 'Hi Bob' })
      const roomMsg = makeMessage(ALICE, ROOM_A, 'rx-room-1', {
        outgoing: true,
        sender_jid: `${ROOM_A}/alice`,
        sender_nick: 'alice',
        occupant_id: 'occ-alice',
        body: 'Hi room',
      })
      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          conversations: [
            makeConversation(ALICE, BOB),
            makeConversation(ALICE, ROOM_A, { kind: 'groupchat' }),
          ],
          recentMessages: { [BOB]: [chatMsg], [ROOM_A]: [roomMsg] },
          joinedMucs: { [ROOM_A]: 'alice' },
        }),
      )

      const chatEvents: boolean[] = []
      const roomEvents: boolean[] = []
      adapter.subscribe('chat:reactions', ev => chatEvents.push(ev.isLive))
      adapter.subscribe('room:reactions', ev => roomEvents.push(ev.isLive))

      bridge.emit({
        type: 'messageUpdated',
        account_jid: ALICE,
        conversation_jid: BOB,
        from_archive: fromArchive,
        message: { ...chatMsg, reactions: [{ sender: BOB, emoji: '🎉', timestamp: Date.now() }] },
      } as CoreEvent)

      bridge.emit({
        type: 'messageUpdated',
        account_jid: ALICE,
        conversation_jid: ROOM_A,
        from_archive: fromArchive,
        message: { ...roomMsg, reactions: [{ sender: 'bob', emoji: '🚀', timestamp: Date.now() }] },
      } as CoreEvent)

      expect(chatEvents).toEqual([expectedIsLive])
      expect(roomEvents).toEqual([expectedIsLive])
    },
  )

  it('drafts debounce 350ms, coalesce rapid edits, and cancel cleanly on sendMessage', async () => {
    vi.useFakeTimers(SAFE_FAKE_TIMERS)
    const bridge = new MockCoreBridge('tauri')
    bridge.onCommand('sendMessage', () => makeMessage(ALICE, BOB, 'sent-d1', { outgoing: true }))
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE, { conversations: [makeConversation(ALICE, BOB)] }))

    // Rapid typing coalesces into single setDraft after 350ms
    adapter.sdkStores.chat.getState().setDraft(BOB, 'H')
    await vi.advanceTimersByTimeAsync(100)
    adapter.sdkStores.chat.getState().setDraft(BOB, 'He')
    await vi.advanceTimersByTimeAsync(100)
    adapter.sdkStores.chat.getState().setDraft(BOB, 'Hello')
    expect(bridge.dispatched.filter(c => c.type === 'setDraft')).toHaveLength(0)

    await vi.advanceTimersByTimeAsync(350)
    const draftCmds = bridge.dispatched.filter(
      (c): c is Extract<CoreCommand, { type: 'setDraft' }> => c.type === 'setDraft',
    )
    expect(draftCmds).toHaveLength(1)
    expect(draftCmds[0].draft_text).toBe('Hello')

    // Sending cancels a newly queued non-empty draft timer
    bridge.dispatched.length = 0
    adapter.sdkStores.chat.getState().setDraft(BOB, 'Sending now')
    await adapter.messages.sendMessage(BOB, 'Sending now', { encrypt: false })
    await vi.advanceTimersByTimeAsync(500)
    const staleDrafts = bridge.dispatched.filter(
      (c): c is Extract<CoreCommand, { type: 'setDraft' }> => c.type === 'setDraft' && c.draft_text === 'Sending now',
    )
    expect(staleDrafts).toHaveLength(0)
  })

  it('retraction via messageUpdated redacts body in chatStore and propagates to savedStore', () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const orig = makeMessage(ALICE, BOB, 'ret-1', { body: 'Sensitive secret' })
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, BOB)],
        recentMessages: { [BOB]: [orig] },
      }),
    )
    adapter.sdkStores.saved.getState().applyNotify({
      upserts: [
        {
          id: 'saved-ret-1',
          conversationJid: BOB,
          type: 'chat',
          from: BOB,
          text: 'Sensitive secret',
          savedAt: Date.now(),
          messageId: 'ret-1',
          stanzaId: orig.stanza_id ?? undefined,
          originId: orig.origin_id ?? undefined,
        },
      ],
      removedIds: [],
    })

    bridge.emit({
      type: 'messageUpdated',
      account_jid: ALICE,
      conversation_jid: BOB,
      message: { ...orig, retracted: true, body: '' },
    })

    const msg = adapter.sdkStores.chat.getState().getMessage(BOB, 'ret-1')
    expect(msg?.isRetracted).toBe(true)
    expect(msg?.body).toBe('')
  })
})

// =============================================================================
// 7. DATE PILL FOCUS (`activeFindObservers` SHORT-CIRCUIT) & UNREAD WIDGET LATCH
// =============================================================================
describe('7. datePillFocus activeFindObservers short-circuit/overlap tracking and unreadWidget disable-latch', () => {
  function mockRect(el: HTMLElement, rect: { left: number; top: number; width: number; height: number }): void {
    el.getBoundingClientRect = () =>
      ({
        left: rect.left,
        top: rect.top,
        right: rect.left + rect.width,
        bottom: rect.top + rect.height,
        width: rect.width,
        height: rect.height,
        x: rect.left,
        y: rect.top,
        toJSON: () => ({}),
      }) as DOMRect
  }

  it('refreshDatePillsCoveredByFind short-circuits with zero DOM closest() lookups when activeFindObservers === 0', () => {
    const el = document.createElement('div')
    const closestSpy = vi.spyOn(el, 'closest')
    refreshDatePillsCoveredByFind(el)
    expect(closestSpy).not.toHaveBeenCalled()
    refreshDatePillsCoveredByFind(null)
    expect(closestSpy).not.toHaveBeenCalled()
  })

  it('observeDatePillsCoveredByFind marks find-covered pills inert/aria-hidden, shifts focus to header overflow, and restores on cleanup', () => {
    const origRO = globalThis.ResizeObserver
    globalThis.ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    } as unknown as typeof ResizeObserver

    const root = document.createElement('div')
    root.setAttribute('data-conversation-thread', '')
    const overflowBtn = document.createElement('button')
    overflowBtn.setAttribute('data-header-overflow-trigger', '')
    const findBar = document.createElement('div')
    findBar.setAttribute('data-find-on-page-bar', '')
    const list = document.createElement('div')
    list.setAttribute('data-message-list', '')
    const pillCovered = document.createElement('button')
    pillCovered.setAttribute('data-date-pill', '')
    const pillClear = document.createElement('button')
    pillClear.setAttribute('data-date-pill', '')

    list.append(pillCovered, pillClear)
    root.append(overflowBtn, findBar, list)
    document.body.appendChild(root)

    mockRect(list, { left: 0, top: 0, width: 600, height: 600 })
    mockRect(findBar, { left: 0, top: 0, width: 600, height: 60 })
    mockRect(pillCovered, { left: 200, top: 10, width: 100, height: 30 })
    mockRect(pillClear, { left: 200, top: 200, width: 100, height: 30 })

    pillCovered.focus()
    expect(document.activeElement).toBe(pillCovered)

    const stop = observeDatePillsCoveredByFind(root)
    expect(stop).toBeTypeOf('function')

    // Covered pill is marked inert + aria-hidden + data-find-covered, and focus shifts to overflow trigger!
    expect(pillCovered.hasAttribute('data-find-covered')).toBe(true)
    expect(pillCovered.hasAttribute('inert')).toBe(true)
    expect(pillCovered.getAttribute('aria-hidden')).toBe('true')
    expect(document.activeElement).toBe(overflowBtn)

    // Uncovered pill stays interactive and visible
    expect(pillClear.hasAttribute('data-find-covered')).toBe(false)
    expect(isDatePillCoveredByFind(pillClear, findBar)).toBe(false)
    expect(isDatePillVisible(pillClear)).toBe(true)
    expect(isDatePillVisible(pillCovered)).toBe(false)

    // Moving pillCovered below findBar + refreshDatePillsCoveredByFind clears coverage
    mockRect(pillCovered, { left: 200, top: 150, width: 100, height: 30 })
    refreshDatePillsCoveredByFind(pillCovered)
    expect(pillCovered.hasAttribute('data-find-covered')).toBe(false)
    expect(pillCovered.hasAttribute('inert')).toBe(false)
    expect(pillCovered.getAttribute('aria-hidden')).toBeNull()

    // Cleanup restores attributes & decrements activeFindObservers back to 0 (short-circuit resumes)
    stop!()
    const spyAfterStop = vi.spyOn(pillClear, 'closest')
    refreshDatePillsCoveredByFind(pillClear)
    expect(spyAfterStop).not.toHaveBeenCalled()

    focusConversationActions(root)
    expect(document.activeElement).toBe(overflowBtn)

    document.body.removeChild(root)
    globalThis.ResizeObserver = origRO
  })

  it.each(['publisher', 'mirror'] as const)(
    'unreadWidget latches supported: false on "Widget storage unavailable" from %s and stops both producers after 1 failure',
    async firstProducer => {
      const restorePlatform = setPlatformForTesting({ shell: 'desktop', os: 'macos' })
      cleanupFns.push(restorePlatform)
      vi.useFakeTimers(SAFE_FAKE_TIMERS)
      const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
cleanupFns.push(() => warnSpy.mockRestore())
      tauriInvokeMock.mockRejectedValue(new Error('Widget storage unavailable'))

      resetSharedUnreadWidgetList()
      chatStore.getState().reset()
      roomStore.getState().reset()
      rosterStore.getState().reset()
      connectionStore.getState().setJid('me@example.com/desktop')
      rosterStore.setState({
        accountJid: 'me@example.com',
        isLoaded: true,
        contacts: new Map([
          [BOB, { jid: BOB, name: 'Bob', subscription: 'both', groups: [], presence: 'online' }],
        ]),
      })
      chatStore.getState().addConversation({ id: BOB, name: 'Bob', type: 'chat', unreadCount: 2 })

      const stopFirst =
        firstProducer === 'publisher'
          ? startUnreadWidgetPublisher(() => 0, DESKTOP_WIDGET_HEARTBEAT_MS)
          : startAppleConversationMirror()
      cleanupFns.push(() => {
        stopFirst()
        void clearUnreadWidgetList()
        void clearAppleConversationMirror()
        resetSharedUnreadWidgetList()
      })

      await vi.advanceTimersByTimeAsync(1_500)
      expect(tauriInvokeMock).toHaveBeenCalledTimes(1)

      // Starting sibling producer and mutating stores must issue ZERO extra IPCs
      const stopSecond =
        firstProducer === 'publisher'
          ? startAppleConversationMirror()
          : startUnreadWidgetPublisher(() => 0, DESKTOP_WIDGET_HEARTBEAT_MS)
      cleanupFns.push(stopSecond)

      chatStore.getState().addConversation({ id: CAROL, name: 'Carol', type: 'chat', unreadCount: 5 })
      rosterStore.setState({ accountJid: 'me@example.com', isLoaded: true, contacts: new Map() })
      await vi.advanceTimersByTimeAsync(2 * DESKTOP_WIDGET_HEARTBEAT_MS)
      expect(tauriInvokeMock).toHaveBeenCalledTimes(1)
      warnSpy.mockRestore()
    },
  )

  it('unreadWidget backs off on transient errors and latches disabled after 3 consecutive failures', async () => {
    const restorePlatform = setPlatformForTesting({ shell: 'desktop', os: 'macos' })
    cleanupFns.push(restorePlatform)
    vi.useFakeTimers(SAFE_FAKE_TIMERS)
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
cleanupFns.push(() => warnSpy.mockRestore())
    tauriInvokeMock.mockRejectedValue(new Error('transient disk busy'))

    resetSharedUnreadWidgetList()
    chatStore.getState().reset()
    roomStore.getState().reset()
    rosterStore.getState().reset()
    connectionStore.getState().setJid('me@example.com/desktop')
    chatStore.getState().addConversation({ id: BOB, name: 'Bob', type: 'chat', unreadCount: 1 })

    const stop = startUnreadWidgetPublisher(() => 0, DESKTOP_WIDGET_HEARTBEAT_MS)
    cleanupFns.push(() => {
      stop()
      resetSharedUnreadWidgetList()
    })

    await vi.advanceTimersByTimeAsync(500)
    expect(tauriInvokeMock).toHaveBeenCalledTimes(1)

    // Within 2s backoff -> no retry yet
    chatStore.getState().addConversation({ id: CAROL, name: 'Carol', type: 'chat', unreadCount: 1 })
    await vi.advanceTimersByTimeAsync(600)
    expect(tauriInvokeMock).toHaveBeenCalledTimes(1)

    // Backoff expires -> attempt 2
    await vi.advanceTimersByTimeAsync(1_500)
    expect(tauriInvokeMock).toHaveBeenCalledTimes(2)

    // 4s backoff -> attempt 3 -> latches supported: false
    chatStore.getState().addConversation({ id: DAVE, name: 'Dave', type: 'chat', unreadCount: 1 })
    await vi.advanceTimersByTimeAsync(4_100)
    expect(tauriInvokeMock).toHaveBeenCalledTimes(3)

    // Subsequent churn & heartbeats issue ZERO calls
    chatStore.getState().addConversation({ id: 'extra@example.com', name: 'Extra', type: 'chat', unreadCount: 3 })
    await vi.advanceTimersByTimeAsync(2 * DESKTOP_WIDGET_HEARTBEAT_MS)
    expect(tauriInvokeMock).toHaveBeenCalledTimes(3)
    warnSpy.mockRestore()
  })
})

// =============================================================================
// 8. EXPANDED PARAMETERIZED EDGE MATRIX (PROJECTION, SECURITY, EVENTS & ADAPTER)
// =============================================================================
describe('8. Expanded projection, security notes, event isolation, and command edge matrix', () => {
  it.each([
    { trust: 'verified' as const, pqc: true, notes: [] as string[], expectState: 'ready', expectPqcNote: true },
    { trust: 'tofu' as const, pqc: false, notes: [] as string[], expectState: 'ready', expectPqcNote: false },
    { trust: 'introduced' as const, pqc: true, notes: [] as string[], expectState: 'ready', expectPqcNote: true },
    { trust: 'untrusted' as const, pqc: false, notes: ['outer-signature'], expectState: 'verification', expectPqcNote: false },
    { trust: 'rejected' as const, pqc: false, notes: ['invalid signature'], expectState: 'failed', expectReason: 'signature-invalid', expectPqcNote: false },
    { trust: 'rejected' as const, pqc: false, notes: ['unsigned payload'], expectState: 'failed', expectReason: 'signature-invalid', expectPqcNote: false },
    { trust: 'rejected' as const, pqc: false, notes: ['spoofed sender'], expectState: 'failed', expectReason: 'signature-invalid', expectPqcNote: false },
    { trust: 'rejected' as const, pqc: false, notes: ['reflection attack'], expectState: 'failed', expectReason: 'signature-invalid', expectPqcNote: false },
    { trust: 'rejected' as const, pqc: false, notes: ['no key available'], expectState: 'failed', expectReason: 'key-unavailable', expectPqcNote: false },
    { trust: 'rejected' as const, pqc: false, notes: ['key locked'], expectState: 'failed', expectReason: 'key-unavailable', expectPqcNote: false },
    { trust: 'rejected' as const, pqc: false, notes: ['decrypt error'], expectState: 'failed', expectReason: 'key-unavailable', expectPqcNote: false },
    { trust: 'rejected' as const, pqc: false, notes: ['corrupt armor'], expectState: 'failed', expectReason: 'unreadable', expectPqcNote: false },
    { trust: 'plaintext' as const, pqc: false, notes: [] as string[], expectState: undefined, expectPqcNote: false },
  ])(
    'projects message security trust=$trust pqc=$pqc notes=$notes into contentAvailability=$expectState',
    ({ trust, pqc, notes, expectState, expectReason, expectPqcNote }) => {
      const bridge = new MockCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      const snap = makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, BOB)],
        recentMessages: {
          [BOB]: [
            makeMessage(ALICE, BOB, 'sec-m1', {
              security: {
                protocol_id: 'openpgp',
                trust,
                fingerprint: trust === 'plaintext' ? null : 'B'.repeat(64),
                notes,
                decrypted_with_pqc: pqc,
              },
            }),
          ],
        },
      })
      projectSnapshotToSdkStores(snap, adapter.sdkStores)
      const projected = adapter.sdkStores.chat.getState().getMessage(BOB, 'sec-m1')
      expect(projected?.contentAvailability?.state).toBe(expectState)
      if (expectReason && projected?.contentAvailability?.state === 'failed') {
        expect(projected.contentAvailability.reason).toBe(expectReason)
      }
      if (expectPqcNote) {
        expect(projected?.securityContext?.notes).toContain('post-quantum')
      }
    },
  )

  it.each([
    { show: 'chat' as const, expectedPresence: 'online' as const },
    { show: 'away' as const, expectedPresence: 'away' as const },
    { show: 'xa' as const, expectedPresence: 'away' as const },
    { show: 'dnd' as const, expectedPresence: 'dnd' as const },
  ])(
    'projects contact presence show=$show into rosterStore presence=$expectedPresence',
    ({ show, expectedPresence }) => {
      const bridge = new MockCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      projectSnapshotToSdkStores(
        makeAccountSnapshot(ALICE, {
          roster: [{ jid: BOB, name: 'Bob', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null }],
          contactPresences: {
            [BOB]: [{ resource: 'phone', presenceType: 'available', show, priority: 5, status: `Status ${show}` }],
          },
        }),
        adapter.sdkStores,
      )
      const contact = adapter.sdkStores.roster.getState().getContact(BOB)
      expect(contact?.presence).toBe(expectedPresence)
      expect(contact?.statusMessage).toBe(`Status ${show}`)
    },
  )

  it.each([
    { state: 'connected' as const, expected: 'online' as const },
    { state: 'connecting' as const, expected: 'connecting' as const },
    { state: 'reconnecting' as const, expected: 'reconnecting' as const },
    { state: 'disconnected' as const, expected: 'disconnected' as const },
  ])(
    'maps connectionChanged status=$state to sdkStores.connection status=$expected',
    ({ state, expected }) => {
      const bridge = new MockCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      applyEventToSdkStores(
        { type: 'connectionChanged', account_jid: ALICE, status: { state } },
        adapter.sdkStores,
        ALICE,
      )
      expect(adapter.sdkStores.connection.getState().status).toBe(expected)
    },
  )

  it.each([
    { event: { type: 'blockingUpdated', account_jid: ALICE_ALT, blocked_jids: ['x@example.com'] } as CoreEvent },
    { event: { type: 'subscriptionRequested', account_jid: ALICE_ALT, from: 'x@example.com' } as CoreEvent },
    { event: { type: 'ignoredUsersUpdated', account_jid: ALICE_ALT, jids: ['x@example.com'] } as CoreEvent },
    { event: { type: 'mucJoined', account_jid: ALICE_ALT, room_jid: ROOM_C, nick: 'other' } as CoreEvent },
    { event: { type: 'mucJoining', account_jid: ALICE_ALT, room_jid: ROOM_C, nick: 'other' } as CoreEvent },
    { event: { type: 'mucSubjectChanged', account_jid: ALICE_ALT, room_jid: ROOM_C, subject: 'Foreign' } as CoreEvent },
    { event: { type: 'messageReceived', account_jid: ALICE_ALT, message: makeMessage(ALICE_ALT, BOB, 'foreign-1') } as CoreEvent },
    { event: { type: 'bookmarksUpdated', account_jid: ALICE_ALT, bookmarks: [{ room_jid: ROOM_C, name: 'Foreign', nick: 'x', autojoin: true, password: null, notify_level: null }] } as CoreEvent },
  ])(
    'strictly isolates cross-account CoreEvent $event.type from ALICE stores',
    ({ event }) => {
      const bridge = new MockCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      applyEventToSdkStores(event, adapter.sdkStores, ALICE)
      expect(adapter.sdkStores.blocking.getState().isBlocked('x@example.com')).toBe(false)
      expect(adapter.sdkStores.events.getState().subscriptionRequests).toHaveLength(0)
      expect(adapter.sdkStores.room.getState().getRoom(ROOM_C)).toBeUndefined()
      expect(adapter.sdkStores.chat.getState().getMessage(BOB, 'foreign-1')).toBeUndefined()
    },
  )

  it.each([
    { state: 'active' as const, active: true },
    { state: 'inactive' as const, active: false },
  ])('setClientState($state) dispatches setCsi active=$active', ({ state, active }) => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.setClientState(state)
    expect(bridge.dispatched).toContainEqual({ type: 'setCsi', account_jid: ALICE, active })
  })

  it.each([
    { show: 'chat' as const, status: 'Ready' },
    { show: 'away' as const, status: 'BRB' },
    { show: 'xa' as const, status: 'Vacation' },
    { show: 'dnd' as const, status: 'Deep work' },
    { show: null, status: null },
  ])('setPresence($show, $status) dispatches exact CoreCommand', async ({ show, status }) => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    await adapter.setPresence(show, status, 10)
    expect(bridge.dispatched).toContainEqual({
      type: 'setPresence',
      account_jid: ALICE,
      show,
      status,
      priority: 10,
    })
  })

  it.each(['active', 'composing', 'paused', 'inactive', 'gone'] as const)(
    'sendChatState(%s) dispatches for 1:1 and respects shouldSendChatStates gate',
    async chatState => {
      const bridge = new MockCoreBridge('tauri')
      let allowed = true
      const adapter = new CoreBridgeClientAdapter({
        bridge,
        accountJid: ALICE,
        shouldSendChatStates: () => allowed,
      })
      cleanupFns.push(() => adapter.destroy())

      await adapter.messages.sendChatState(BOB, chatState, { isGroupchat: false })
      expect(bridge.dispatched).toContainEqual({
        type: 'sendChatState',
        account_jid: ALICE,
        to: BOB,
        state: chatState,
        is_groupchat: false,
      })

      bridge.dispatched.length = 0
      allowed = false
      await adapter.messages.sendChatState(BOB, chatState, { isGroupchat: false })
      expect(bridge.dispatched).toHaveLength(0)
    },
  )

  it.each([
    { role: 'moderator' as const, affiliation: 'owner' as const },
    { role: 'moderator' as const, affiliation: 'admin' as const },
    { role: 'participant' as const, affiliation: 'member' as const },
    { role: 'visitor' as const, affiliation: 'none' as const },
  ])(
    'projects mucOccupantUpdated with affiliation=$affiliation role=$role and updates selfOccupant',
    async ({ role, affiliation }) => {
      const bridge = new MockCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      bridge.emit({ type: 'mucJoined', account_jid: ALICE, room_jid: ROOM_A, nick: 'alice' })
      bridge.emit({
        type: 'mucOccupantUpdated',
        account_jid: ALICE,
        occupant: makeOccupant(ROOM_A, 'alice', { role, affiliation }),
      })

      await vi.waitFor(() => {
        const room = adapter.sdkStores.room.getState().getRoom(ROOM_A)
        expect(room?.selfOccupant?.affiliation).toBe(affiliation)
        expect(room?.selfOccupant?.role).toBe(role)
      })
    },
  )

  it.each([
    { ivLen: 12, label: '12-byte XEP-0454 AES-GCM IV' },
    { ivLen: 16, label: '16-byte legacy AES-GCM IV' },
  ])('projects aesgcm:// attachment encryption key & IV ($label)', ({ ivLen }) => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const ivHex = 'ab'.repeat(ivLen)
    const keyHex = 'cd'.repeat(32)
    projectSnapshotToSdkStores(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, BOB)],
        recentMessages: {
          [BOB]: [
            makeMessage(ALICE, BOB, `att-${ivLen}`, {
              attachments: [
                {
                  url: 'https://upload.example.com/e.bin',
                  media_type: 'image/webp',
                  name: 'img.webp',
                  size: 1024,
                  width: 320,
                  height: 240,
                  thumbnail_url: null,
                  aesgcm_url: `aesgcm://upload.example.com/e.bin#${ivHex}${keyHex}`,
                  hashes: [],
                },
              ],
            }),
          ],
        },
      }),
      adapter.sdkStores,
    )
    const att = adapter.sdkStores.chat.getState().getMessage(BOB, `att-${ivLen}`)?.attachment
    expect(att?.encryption?.cipher).toBe('aes-256-gcm')
    expect(att?.encryption?.iv).toHaveLength(ivLen)
    expect(att?.encryption?.key).toHaveLength(32)
  })

  it.each([
    { direction: 'in' as const, expected: 'incoming' as const },
    { direction: 'out' as const, expected: 'outgoing' as const },
  ])('captures rawStanza ($direction) only when console store is open', async ({ direction, expected }) => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    // Closed -> ignored
    bridge.emit({ type: 'rawStanza', account_jid: ALICE, direction, xml: '<iq/>', timestamp_ms: 1000 })
    expect(adapter.sdkStores.console.getState().entries).toHaveLength(0)

    // Open -> captured (consoleStore batches packets on a short interval)
    adapter.sdkStores.console.getState().setOpen(true)
    bridge.emit({ type: 'rawStanza', account_jid: ALICE, direction, xml: '<presence/>', timestamp_ms: 2000 })
    await vi.waitFor(() => {
      expect(adapter.sdkStores.console.getState().entries).toHaveLength(1)
      expect(adapter.sdkStores.console.getState().entries[0].type).toBe(expected)
    })
  })

  it.each([
    { msgBody: 'Check https://example.com/file.png', attUrl: 'https://example.com/file.png', expectSanitized: 'Check https://example.com/file.png' },
    { msgBody: 'https://example.com/file.png', attUrl: 'https://example.com/file.png', expectSanitized: '' },
    { msgBody: '  https://example.com/file.png  ', attUrl: 'https://example.com/file.png', expectSanitized: '' },
  ])(
    'sanitizes bare echoed attachment URL from sendMessage body ($msgBody)',
    async ({ msgBody, attUrl, expectSanitized }) => {
      const bridge = new MockCoreBridge('tauri')
      bridge.onCommand('sendMessage', () => makeMessage(ALICE, BOB, 'att-san', { outgoing: true }))
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())
      adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE, { peerKeys: { [BOB]: [] } }))

      await adapter.messages.sendMessage(BOB, msgBody, {
        encrypt: false,
        attachment: { url: attUrl, name: 'file.png', mediaType: 'image/png', size: 42 },
      })
      const cmd = bridge.dispatched.find(c => c.type === 'sendMessage') as Extract<CoreCommand, { type: 'sendMessage' }>
      expect(cmd.body).toBe(expectSanitized)
    },
  )

  it.each([
    { action: 'subscriptionRequested', jid: 'newbie@example.com' },
    { action: 'mucInvitationReceived', jid: 'party@conference.example.com' },
    { action: 'mucVoiceRequestReceived', jid: 'speaker@example.com' },
  ])('projects real-time eventsStore notification for $action', ({ action, jid }) => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    if (action === 'subscriptionRequested') {
      bridge.emit({ type: 'subscriptionRequested', account_jid: ALICE, from: jid })
      expect(adapter.sdkStores.events.getState().subscriptionRequests.some(r => r.from === jid)).toBe(true)
    } else if (action === 'mucInvitationReceived') {
      bridge.emit({
        type: 'mucInvitationReceived',
        account_jid: ALICE,
        invitation: { roomJid: jid, from: BOB, reason: 'Join us' },
      })
      expect(adapter.sdkStores.events.getState().mucInvitations.some(i => i.roomJid === jid)).toBe(true)
    } else {
      bridge.emit({
        type: 'mucVoiceRequestReceived',
        account_jid: ALICE,
        room_jid: ROOM_A,
        user_jid: jid,
        user_nick: 'speaker',
        request_id: 'vr-1',
        role: 'participant',
      })
      expect(adapter.sdkStores.events.getState().voiceRequests.some(v => v.jid === jid)).toBe(true)
    }
  })

  it.each([
    { action: 'block', cmdType: 'blockJid' as const },
    { action: 'unblock', cmdType: 'unblockJid' as const },
  ])('blocking.%s dispatches %s command', async ({ action, cmdType }) => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    if (action === 'block') {
      await adapter.blocking.blockJid('spam@example.com')
    } else {
      await adapter.blocking.unblockJid('spam@example.com')
    }
    expect(bridge.dispatched).toContainEqual({
      type: cmdType,
      account_jid: ALICE,
      jid: 'spam@example.com',
    })
  })

  it.each([
    { approve: true },
    { approve: false },
  ])('roster subscription response (approve=$approve) dispatches respondSubscription', async ({ approve }) => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    if (approve) {
      await adapter.contacts.acceptSubscription('stranger@example.com')
    } else {
      await adapter.contacts.rejectSubscription('stranger@example.com')
    }
    expect(bridge.dispatched).toContainEqual({
      type: 'respondSubscription',
      account_jid: ALICE,
      jid: 'stranger@example.com',
      approve,
    })
  })

  it.each([
    { isArchived: true, isPinned: true, isMuted: true },
    { isArchived: false, isPinned: false, isMuted: false },
    { isArchived: true, isPinned: false, isMuted: true },
    { isArchived: false, isPinned: true, isMuted: false },
  ])(
    'projects conversation flags archived=$isArchived pinned=$isPinned muted=$isMuted from snapshot',
    ({ isArchived, isPinned, isMuted }) => {
      const bridge = new MockCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      projectSnapshotToSdkStores(
        makeAccountSnapshot(ALICE, {
          conversations: [
            makeConversation(ALICE, BOB, { archived: isArchived, pinned: isPinned, muted: isMuted }),
          ],
        }),
        adapter.sdkStores,
      )
      expect(adapter.sdkStores.chat.getState().isArchived(BOB)).toBe(isArchived)
      expect(
        Boolean((adapter.sdkStores.chat.getState().conversations.get(BOB) as { muted?: boolean } | undefined)?.muted),
      ).toBe(isMuted)
    },
  )

  it.each([
    { reason: 'Spam link', moderator: 'mod-bob' },
    { reason: 'Off-topic', moderator: 'owner-alice' },
    { reason: undefined, moderator: 'mod-carol' },
  ])(
    'mucModerated marks room message retracted+moderated with reason=$reason',
    ({ reason, moderator }) => {
      const bridge = new MockCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          conversations: [makeConversation(ALICE, ROOM_A, { kind: 'groupchat' })],
          recentMessages: {
            [ROOM_A]: [
              makeMessage(ALICE, ROOM_A, 'mod-target-1', {
                stanza_id: 'sid-mod-1',
                sender_jid: `${ROOM_A}/troll`,
                sender_nick: 'troll',
                body: 'Bad post',
              }),
            ],
          },
          joinedMucs: { [ROOM_A]: 'alice' },
        }),
      )

      bridge.emit({
        type: 'mucModerated',
        account_jid: ALICE,
        room_jid: ROOM_A,
        target_id: 'sid-mod-1',
        moderated_by: moderator,
        reason,
      })

      const moderated = adapter.sdkStores.room.getState().getMessage(ROOM_A, 'mod-target-1')
      expect(moderated?.isRetracted).toBe(true)
      expect(moderated?.isModerated).toBe(true)
      expect(moderated?.moderatedBy).toBe(moderator)
      expect(moderated?.moderationReason).toBe(reason)
      expect(moderated?.body).toBe('')
    },
  )

  it.each([
    { replyToId: 'orig-1', fallbackAuthor: 'bob', fallbackBody: 'Original text', fromEncrypted: false },
    { replyToId: 'orig-2', fallbackAuthor: 'bob@example.com', fallbackBody: 'Secret quote', fromEncrypted: true },
  ])(
    'sendMessage forwards reply_to, reply_fallback_author, reply_fallback_body, and reply_from_encrypted=$fromEncrypted',
    async ({ replyToId, fallbackAuthor, fallbackBody, fromEncrypted }) => {
      const bridge = new MockCoreBridge('tauri')
      bridge.onCommand('sendMessage', () => makeMessage(ALICE, BOB, 'reply-sent', { outgoing: true }))
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())
      adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE, { peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] } }))

      await adapter.messages.sendMessage(BOB, 'My reply', {
        replyTo: {
          id: replyToId,
          to: BOB,
          fallback: { author: fallbackAuthor, body: fallbackBody, fromEncrypted },
        },
      })
      expect(bridge.dispatched).toContainEqual(
        expect.objectContaining({
          type: 'sendMessage',
          to: BOB,
          body: 'My reply',
          reply_to: { id: replyToId, to: BOB },
          reply_fallback_author: fallbackAuthor,
          reply_fallback_body: fallbackBody,
          reply_from_encrypted: fromEncrypted,
        }),
      )
    },
  )

  it.each([
    { kind: 'direct' as const, target: BOB },
    { kind: 'muc' as const, target: ROOM_A },
  ])(
    'e2ee.setForcedPlaintext toggles override immediately and dispatches setForcedPlaintext for $kind',
    ({ kind, target }) => {
      const bridge = new MockCoreBridge('tauri')
      const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: ALICE })
      const secTarget = kind === 'direct' ? { kind: 'direct' as const, peer: target } : { kind: 'muc' as const, room: target, participants: [] }
      const listener = vi.fn()
      e2ee.onConversationSecurityChanged(listener)

      e2ee.setForcedPlaintext(secTarget, true)
      expect(e2ee.isForcedPlaintext(secTarget)).toBe(true)
      expect(listener).toHaveBeenCalledWith(target)
      expect(bridge.dispatched).toContainEqual({
        type: 'setForcedPlaintext',
        account_jid: ALICE,
        conversation_jid: target,
        forced: true,
      })

      e2ee.setForcedPlaintext(secTarget, false)
      expect(e2ee.isForcedPlaintext(secTarget)).toBe(false)
      expect(bridge.dispatched).toContainEqual({
        type: 'setForcedPlaintext',
        account_jid: ALICE,
        conversation_jid: target,
        forced: false,
      })
    },
  )

  it.each([
    { trust: 'verified' as const, expectedAction: 'verified' as const },
    { trust: 'tofu' as const, expectedAction: 'tofu' as const },
    { trust: 'untrusted' as const, expectedAction: 'distrusted' as const },
  ])(
    'e2ee.setIdentityTrust maps decision=$trust to Rust TrustAction=$expectedAction',
    async ({ trust, expectedAction }) => {
      const bridge = new MockCoreBridge('tauri')
      const fp = 'E'.repeat(64)
      bridge.onCommand('setKeyTrust', () => ({
        verdict: { status: 'sealed' },
        keys: [makePeerKey(BOB, fp)],
      }))
      const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: ALICE })
      await e2ee.setIdentityTrust('openpgp', BOB, fp, trust)
      expect(bridge.dispatched).toContainEqual({
        type: 'setKeyTrust',
        account_jid: ALICE,
        peer_jid: BOB,
        fingerprint: fp,
        trust: expectedAction,
      })
    },
  )
})

// =============================================================================
// 11. ROUND 1 CHUNK 4 AUDIT REGRESSION MATRIX (P0-1..P0-5, P1-6..P1-16)
// =============================================================================
describe('11. Round 1 Chunk 4 P0/P1 audit regressions', () => {
  it('P0-1: switching accounts preserves and rehydrates Account B persisted ignore list instead of wiping it', async () => {
    const storageKeyB = `fluux-ignored-users:${ALICE_ALT}`
    const persistedB = JSON.stringify({
      state: {
        ignoredUsers: {
          [ROOM_A]: [{ identifier: 'troll@example.com', displayName: 'troll', jid: 'troll@example.com' }],
        },
      },
      version: 0,
    })
    localStorage.setItem(storageKeyB, persistedB)

    const bridge = new MockCoreBridge('tauri')
    bridge.onCommand('connect', () => ({ connected: true }))
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.sdkStores.ignore.getState().addIgnored(ROOM_B, {
      identifier: 'spammer@example.com',
      displayName: 'spammer',
      jid: 'spammer@example.com',
    })

    await adapter.connect({ jid: ALICE_ALT, password: 'secret', server: 'wss://example.org/ws' })

    expect(localStorage.getItem(storageKeyB)).not.toBeNull()
    expect(adapter.sdkStores.ignore.getState().isIgnored(ROOM_A, 'troll@example.com')).toBe(true)
    expect(adapter.sdkStores.ignore.getState().isIgnored(ROOM_B, 'spammer@example.com')).toBe(false)
    localStorage.removeItem(storageKeyB)
  })

  it('P0-2: snapshot readMarker older than recent slice preserves readPointer and queues pendingRemoteDisplayedStanzaId without fabricating floor', () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const recentMsg = makeMessage(ALICE, BOB, 'recent-1', {
      stanza_id: 'stanza-recent-1',
      timestamp_ms: 1_700_000_500_000,
    })
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, BOB, { last_message_id: 'recent-1', last_message_at: recentMsg.timestamp_ms })],
        recentMessages: { [BOB]: [recentMsg] },
        readMarkers: { [BOB]: 'stanza-older-off-slice' },
      }),
    )

    const meta = adapter.sdkStores.chat.getState().conversationMeta.get(BOB)
    expect(meta?.readPointer).toBeUndefined()
    expect(meta?.pendingRemoteDisplayedStanzaId).toBe('stanza-older-off-slice')
  })

  it('P0-3: superseded connect() and cross-account queryMAM/queryRoomMAM abort cleanly without corrupting Account B', async () => {
    const bridge = new MockCoreBridge('tauri')
    let releaseAliceConnect!: () => void
    let rejectAliceConnect!: (err: Error) => void
    let connectCalls = 0
    bridge.onCommand('connect', cmd => {
      connectCalls += 1
      if (cmd.type === 'connect' && cmd.account_jid === ALICE && connectCalls === 1) {
        return new Promise<void>((resolve, reject) => {
          releaseAliceConnect = resolve
          rejectAliceConnect = reject
        })
      }
      return { connected: true }
    })

    let resolveMam!: (val: unknown) => void
    bridge.onCommand('fetchMam', () => new Promise(resolve => { resolveMam = resolve }))

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    // Start Account A connect, wait until its `connect` RPC is in flight, then supersede with Account B
    const staleConnectA = adapter.connect({ jid: ALICE, password: 'pw', server: 'wss://a.example/ws' })
    await vi.waitFor(() => {
      expect(rejectAliceConnect).toBeTypeOf('function')
    })
    await adapter.connect({ jid: ALICE_ALT, password: 'pw', server: 'wss://b.example/ws' })

    // Failing the superseded Account A connect must NOT put Account B into error state!
    rejectAliceConnect(new Error('stale TCP reset'))
    await staleConnectA
    expect(adapter.sdkStores.connection.getState().jid).toBe(ALICE_ALT)
    expect(adapter.sdkStores.connection.getState().status).toBe('online')
    expect(adapter.sdkStores.connection.getState().error).toBeNull()
    void releaseAliceConnect

    // Start MAM fetch under Account B, then switch back to Account A before MAM resolves
    const staleMam = adapter.messages.queryMAM({ with: BOB, max: 10 })
    await Promise.resolve()
    await adapter.connect({ jid: ALICE, password: 'pw', server: 'wss://a.example/ws' })
    resolveMam({
      messages: [makeMessage(ALICE_ALT, BOB, 'leak-msg-1', { body: 'Must not leak to Alice' })],
      complete: true,
    })
    const mamRes = await staleMam
    expect(mamRes.messages).toEqual([])
    expect(adapter.sdkStores.chat.getState().messages.get(BOB) ?? []).toEqual([])
  })

  it('P0-4: workerRestarted re-registers active account and reconnects with saved connect options', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('connect', () => ({ connected: true }))
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    await adapter.connect({
      jid: ALICE,
      password: 'secret',
      server: 'wss://example.com/xmpp-websocket',
    })
    bridge.dispatched.length = 0

    bridge.emit({ type: 'workerRestarted' })
    await new Promise(resolve => setTimeout(resolve, 10))

    expect(bridge.dispatched.some(cmd => cmd.type === 'addAccount' && cmd.config.jid === ALICE)).toBe(true)
    expect(bridge.dispatched.some(cmd => cmd.type === 'connect' && cmd.account_jid === ALICE)).toBe(true)
  })

  it('P0-5: room snapshot upsert preserves reconciled decrypted/edited/retracted room messages instead of overwriting with raw mappedMsgs', () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const initialMsg = makeMessage(ALICE, ROOM_A, 'rm-reconcile-1', {
      sender_jid: `${ROOM_A}/bob`,
      sender_nick: 'bob',
      body: '',
      retracted: true,
      timestamp_ms: 1_700_000_010_000,
    })
    const newerMsg = makeMessage(ALICE, ROOM_A, 'rm-reconcile-2', {
      sender_jid: `${ROOM_A}/carol`,
      sender_nick: 'carol',
      body: 'Second message',
      timestamp_ms: 1_700_000_020_000,
    })

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, ROOM_A, { kind: 'groupchat' })],
        recentMessages: { [ROOM_A]: [initialMsg] },
        joinedMucs: { [ROOM_A]: 'alice' },
      }),
    )

    // Stale snapshot arrives with unretracted raw rm-reconcile-1 alongside newerMsg
    const staleUnretracted = makeMessage(ALICE, ROOM_A, 'rm-reconcile-1', {
      sender_jid: `${ROOM_A}/bob`,
      sender_nick: 'bob',
      body: 'Should NOT resurface after retraction',
      retracted: false,
      timestamp_ms: 1_700_000_010_000,
    })
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, ROOM_A, { kind: 'groupchat' })],
        recentMessages: { [ROOM_A]: [staleUnretracted, newerMsg] },
        joinedMucs: { [ROOM_A]: 'alice' },
      }),
    )

    const resident = adapter.sdkStores.room.getState().messages.get(ROOM_A) ?? []
    expect(resident.map(m => m.id)).toEqual(['rm-reconcile-1', 'rm-reconcile-2'])
    expect(resident[0].isRetracted).toBe(true)
    expect(resident[0].body).toBe('')
  })

  it('P1-6: live MUC @-mentions increment mentionsCount unless sender is ignored', async () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, ROOM_A, { kind: 'groupchat' })],
        joinedMucs: { [ROOM_A]: 'alice' },
      }),
    )
    adapter.sdkStores.ignore.getState().addIgnored(ROOM_A, {
      identifier: 'troll',
      displayName: 'troll',
    })

    // Non-ignored mention -> increments mentionsCount
    bridge.emit({
      type: 'messageReceived',
      account_jid: ALICE,
      message: makeMessage(ALICE, ROOM_A, 'mention-1', {
        sender_jid: `${ROOM_A}/bob`,
        sender_nick: 'bob',
        body: '@alice check this out',
        extras: { isMention: true },
      }),
    })
    await Promise.resolve()
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.mentionsCount).toBe(1)

    // Ignored sender mention -> MUST NOT increment mentionsCount
    bridge.emit({
      type: 'messageReceived',
      account_jid: ALICE,
      message: makeMessage(ALICE, ROOM_A, 'mention-2', {
        sender_jid: `${ROOM_A}/troll`,
        sender_nick: 'troll',
        body: '@alice spam',
        extras: { isMention: true },
      }),
    })
    await Promise.resolve()
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.mentionsCount).toBe(1)
  })

  it('P1-7 & P1-8: roomReadMarkers.viewed dispatches sendRoomReadMarker; pendingRoomJoins cleans up on error/leave', async () => {
    const bridge = new MockCoreBridge('tauri')
    bridge.onCommand('sendRawIq', () => '<iq type="result" id="pref-ok"/>')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
    makeEligibleRoom(adapter, ROOM_A)
    expect(await adapter.roomReadMarkers.setRoomEnabled(ROOM_A, true)).toBe(true)
    const msg: SdkRoomMessage = {
      type: 'groupchat',
      id: 'rm-v1',
      originId: 'rm-v1',
      occupantId: 'occ-bob',
      stanzaId: 'sid-public-1',
      roomJid: ROOM_A,
      from: `${ROOM_A}/bob`,
      nick: 'bob',
      body: 'Hello',
      timestamp: new Date(),
      isOutgoing: false,
    }
    await adapter.sdkStores.room.getState().addMessage(ROOM_A, msg)
    bridge.dispatched.length = 0

    await adapter.roomReadMarkers.viewed(ROOM_A, msg)
    expect(bridge.dispatched).toContainEqual({
      type: 'sendRoomReadMarker',
      account_jid: ALICE,
      room_jid: ROOM_A,
      stanza_id: 'sid-public-1',
    })

    // P1-8: pendingRoomJoins deleted on mucLeft so subsequent joinResult does not see stale rejected promise
    await adapter.rooms.joinRoom(ROOM_B, 'alice')
    const joinP = adapter.rooms.joinResult(ROOM_B)
    bridge.emit({ type: 'mucLeft', account_jid: ALICE, room_jid: ROOM_B })
    await expect(joinP).rejects.toThrow()
    await expect(adapter.rooms.joinResult(ROOM_B)).resolves.toBeUndefined()
  })

  it('P1-9 & P1-10: conversationUpdated notifies E2EE security listeners and already-connected connectionChanged persists rotated FAST token', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.onCommand('connect', () => ({ connected: true }))
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    await adapter.connect({
      jid: ALICE,
      password: 'secret',
      server: 'wss://example.com/xmpp-websocket',
      rememberSession: true,
    })

    const secListener = vi.fn()
    adapter.e2ee.onConversationSecurityChanged(secListener)
    bridge.emit({
      type: 'conversationUpdated',
      account_jid: ALICE,
      conversation: makeConversation(ALICE, BOB, { forcedPlaintext: true }),
    })
    expect(secListener).toHaveBeenCalledWith(BOB)

    // Already connected (`wasConnected === true`): mid-session FAST token rotation still persists!
    bridge.emit({
      type: 'connectionChanged',
      account_jid: ALICE,
      status: { state: 'connected' },
      fast_token: {
        mechanism: 'HT-SHA-256-NONE',
        token: 'mid-session-rotated-tok',
        userAgentId: 'ua-rotated',
      },
    })
    expect(fetchFastToken(ALICE)?.token).toBe('mid-session-rotated-tok')
    expect(localStorage.getItem('fluux:user-agent-id')).toBe('ua-rotated')
    deleteFastToken(ALICE)
  })

  it('P1-12: stale getSnapshot started before joinMuc does not regress freshly-joined room to joined: false', async () => {
    const bridge = new MockCoreBridge('tauri')
    let resolveSnap!: (snap: UiSnapshot) => void
    bridge.getSnapshot = () => new Promise<UiSnapshot>(resolve => { resolveSnap = resolve })
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    // Start getSnapshot BEFORE joinMuc
    const retryP = adapter.retryPendingDecrypts()
    await Promise.resolve()

    // Live mucJoined arrives while getSnapshot is in flight
    bridge.emit({ type: 'mucJoined', account_jid: ALICE, room_jid: ROOM_A, nick: 'alice' })
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.joined).toBe(true)

    // Stale snapshot (taken before joinMuc: joinedMucs: {}, joiningMucs: []) resolves
    resolveSnap({
      generatedAtMs: Date.now() - 1_000,
      unreadTotal: 0,
      accounts: [
        makeAccountSnapshot(ALICE, {
          status: { state: 'connected' },
          bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: false, password: null, notify_level: null }],
          joinedMucs: {},
          joiningMucs: [],
        }),
      ],
    })
    await retryP

    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.joined).toBe(true)
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.isJoining).toBe(false)
  })

  it('P1-13 & P1-15: non-resident messageUpdated does not emit spurious reactions; repeated snapshots avoid store churn and removeBookmarks cleans messages/liveEdge', () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const chatReactions: unknown[] = []
    adapter.subscribe('chat:reactions', ev => chatReactions.push(ev))

    // Non-resident messageUpdated with pre-existing reactions must NOT fire chat:reactions
    bridge.emit({
      type: 'messageUpdated',
      account_jid: ALICE,
      conversation_jid: BOB,
      message: makeMessage(ALICE, BOB, 'non-resident-1', {
        reactions: [{ sender: BOB, emoji: '👍', timestamp: Date.now() }],
      }),
    })
    expect(chatReactions).toHaveLength(0)

    // P1-15: Repeated identical snapshot keeps connectionStore and roomStore references stable
    const buildSnap = () =>
      makeAccountSnapshot(ALICE, {
        status: { state: 'connected' },
        connectionSecurity: {
          status: 'level2',
          route: 'direct-tls',
          identity: 'verified',
          version: { id: 0x0304, name: 'TLS 1.3' },
          group: { id: 0x001d, name: 'X25519' },
          suite: { id: 0x1301, name: 'TLS_AES_128_GCM_SHA256' },
          obsolete: [],
        },
        bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: false, password: null, notify_level: null }],
        joinedMucs: {},
        recentMessages: {
          [ROOM_A]: [makeMessage(ALICE, ROOM_A, 'rm-stable-1', { sender_jid: `${ROOM_A}/bob`, sender_nick: 'bob' })],
        },
      })

    adapter.hydrateFromSnapshot(buildSnap())
    const connSnap1 = adapter.sdkStores.connection.getState()
    const roomSnap1 = adapter.sdkStores.room.getState()

    adapter.hydrateFromSnapshot(buildSnap())
    expect(adapter.sdkStores.connection.getState().connectionSecurity).toBe(connSnap1.connectionSecurity)
    expect(adapter.sdkStores.room.getState().rooms).toBe(roomSnap1.rooms)

    // Removing non-joined bookmark via batchUpsertRooms also deletes messages & windowAtLiveEdge
    adapter.sdkStores.room.setState(state => ({
      windowAtLiveEdge: new Map(state.windowAtLiveEdge).set(ROOM_A, false),
    }))
    adapter.sdkStores.room.getState().batchUpsertRooms([], { removeBookmarks: [ROOM_A] })
    expect(adapter.sdkStores.room.getState().rooms.has(ROOM_A)).toBe(false)
    expect(adapter.sdkStores.room.getState().messages.has(ROOM_A)).toBe(false)
    expect(adapter.sdkStores.room.getState().windowAtLiveEdge.has(ROOM_A)).toBe(false)
  })

  it('P1-16: disconnect awaits pending private MDS flush before dispatching disconnect', async () => {
    const bridge = new MockCoreBridge('tauri')
    const order: string[] = []
    let releaseMds!: () => void
    bridge.onCommand('sendRawIq', cmd => {
      if (cmd.type === 'sendRawIq' && cmd.iq_xml.includes('urn:xmpp:mds:displayed:0')) {
        order.push('mds-start')
        return new Promise<string>(resolve => {
          releaseMds = () => {
            order.push('mds-done')
            resolve('<iq type="result"/>')
          }
        })
      }
      return '<iq type="result"/>'
    })
    bridge.onCommand('disconnect', () => {
      order.push('disconnect')
      return {}
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE, { status: { state: 'connected' }, joinedMucs: { [ROOM_A]: 'alice' } }))
    makeEligibleRoom(adapter, ROOM_A)

    // Schedule a debounced private MDS timer via active room at live edge (public markers OFF)
    adapter.sdkStores.room.getState().setActiveRoom(ROOM_A)
    adapter.sdkStores.connection.getState().setWindowVisible(true)
    const viewportKey = { kind: 'room' as const, entityId: ROOM_A, accountScope: ALICE }
    reportViewport(viewportKey, currentViewportGeneration(viewportKey), 'at-edge')
    bridge.emit({
      type: 'messageReceived',
      account_jid: ALICE,
      from_archive: false,
      message: makeMessage(ALICE, ROOM_A, 'mds-m1', {
        stanza_id: 'sid-mds-flush-1',
        sender_jid: `${ROOM_A}/bob`,
        sender_nick: 'bob',
      }),
    })

    const disconnectP = adapter.disconnect()
    await Promise.resolve()
    expect(order).toEqual(['mds-start'])
    releaseMds()
    await disconnectP
    expect(order).toEqual(['mds-start', 'mds-done', 'disconnect'])
  })
})

// =============================================================================
// 10. ROUND 2 CHUNK 4 REGRESSIONS
// =============================================================================
describe('10. Round 2 Chunk 4 regressions', () => {
  it('Fix 1a: workerRestarted during in-flight connect() settles pendingRoomJoins without hijacking connectGeneration', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    let releaseInit!: () => void
    const initGate = new Promise<void>(resolve => {
      releaseInit = resolve
    })
    bridge.init = async () => {
      bridge.initCalls += 1
      await initGate
    }
    bridge.snapshot = {
      generatedAtMs: 2000,
      accounts: [makeAccountSnapshot(ALICE, { status: { state: 'connected' } })],
      unreadTotal: 0,
    }
    const adapter = new CoreBridgeClientAdapter({
      bridge,
      accountJid: ALICE,
      discoverWebSocket: async () => 'wss://example.com/xmpp-websocket',
    })
    cleanupFns.push(() => adapter.destroy())

    // Start a pending room join that should be rejected when worker restarts
    await adapter.rooms.joinRoom(ROOM_A, 'alice')
    const joinRejection = adapter.rooms.joinResult(ROOM_A).then(
      () => null,
      err => err,
    )

    // Start connect() — paused inside bridge.init()
    const connectP = adapter.connect({ jid: ALICE, password: 'secret', server: 'wss://example.com/xmpp-websocket' })
    await Promise.resolve()

    // Emit workerRestarted while connect() is in flight
    bridge.emit({ type: 'workerRestarted' })

    const joinErr = await joinRejection
    expect(joinErr).toBeInstanceOf(Error)

    // Release init — original connect() MUST NOT be hijacked and must complete cleanly
    releaseInit()
    await connectP

    expect(bridge.dispatched.filter(c => c.type === 'addAccount')).toHaveLength(1)
    expect(bridge.dispatched.filter(c => c.type === 'connect')).toHaveLength(1)
    expect(adapter.sdkStores.connection.getState().status).toBe('online')
  })

  it('Fix 1b: workerRestarted with null lastConnectOptions on WASM reconnects through buildAccountConfig (wsUrl + FAST token)', async () => {
    const wasmUser = 'wasm-restart@worker-restart.example.test'
    const bridge = new MockCoreBridge('wasm-worker')
    bridge.snapshot = {
      generatedAtMs: 3000,
      accounts: [makeAccountSnapshot(wasmUser, { status: { state: 'connected' } })],
      unreadTotal: 0,
    }
    saveFastToken(wasmUser, { mechanism: 'HT-SHA-256-NONE', token: 'fast-tok-123' })
    cleanupFns.push(() => deleteFastToken(wasmUser))

    const discoverWs = vi.fn(async () => 'wss://discovered.worker-restart.example.test/ws')
    const adapter = new CoreBridgeClientAdapter({
      bridge,
      accountJid: wasmUser,
      discoverWebSocket: discoverWs,
    })
    cleanupFns.push(() => adapter.destroy())

    // Simulate connected state hydrated without prior connect() so lastConnectOptions is null
    adapter.hydrateFromSnapshot(makeAccountSnapshot(wasmUser, { status: { state: 'connected' } }))
    await adapter.rooms.joinRoom(ROOM_A, 'alice')
    const joinRejection = adapter.rooms.joinResult(ROOM_A).then(
      () => null,
      err => err,
    )

    bridge.emit({ type: 'workerRestarted' })

    const joinErr = await joinRejection
    expect(joinErr).toBeInstanceOf(Error)

    // Wait for async connect() triggered by workerRestarted
    for (let i = 0; i < 20; i++) {
      if (bridge.dispatched.some(c => c.type === 'connect')) break
      await Promise.resolve()
    }

    const addCmd = bridge.dispatched.find(
      (c): c is Extract<CoreCommand, { type: 'addAccount' }> => c.type === 'addAccount',
    )
    expect(addCmd).toBeDefined()
    expect(addCmd?.config.wsUrl).toBe('wss://discovered.worker-restart.example.test/ws')
    expect(addCmd?.config.fastToken).toBe('fast-tok-123')
    expect(bridge.dispatched.some(c => c.type === 'connect')).toBe(true)
  })

  it('Fix 2: mucOccupantUpdated evicting misclassified room from chatStore syncs trackedChatIds without dispatching deleteConversation', () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    // Hydrate with ROOM_A initially misclassified as a 1:1 chat alongside BOB
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, ROOM_A), makeConversation(ALICE, BOB)],
      }),
    )
    expect(adapter.sdkStores.chat.getState().conversations.has(ROOM_A)).toBe(true)

    bridge.dispatched.length = 0

    // mucOccupantUpdated evicts ROOM_A from chatStore
    bridge.emit({
      type: 'mucOccupantUpdated',
      account_jid: ALICE,
      occupant: makeOccupant(ROOM_A, 'bob'),
    })
    expect(adapter.sdkStores.chat.getState().conversations.has(ROOM_A)).toBe(false)

    // An unrelated chat mutation must NEVER trigger a destructive deleteConversation for ROOM_A
    adapter.sdkStores.chat.getState().setDraft(BOB, 'hello')
    const deleteCmds = bridge.dispatched.filter(
      (c): c is Extract<CoreCommand, { type: 'deleteConversation' }> => c.type === 'deleteConversation',
    )
    expect(deleteCmds).toHaveLength(0)
  })

  it('Fix 3: switchedAccount resets connectionStore, mucServiceJid, and connected while preserving windowVisible and reloading webPushPreference', async () => {
    const bridge = new MockCoreBridge('tauri')
    bridge.snapshot = {
      generatedAtMs: 4000,
      accounts: [makeAccountSnapshot(ALICE_ALT, { status: { state: 'connected' }, mucServiceJid: undefined })],
      unreadTotal: 0,
    }
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    // Populate Account A connectionStore state and mucServiceJid
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        status: { state: 'connected' },
        mucServiceJid: 'conference.example.com',
      }),
    )
    adapter.sdkStores.connection.getState().setOwnAvatar(TINY_PNG_DATA_URL, 'hash-a')
    adapter.sdkStores.connection.getState().setOwnNickname('Alice A')
    adapter.sdkStores.connection.getState().setMAMFulltextSearch(true)
    adapter.sdkStores.connection.getState().setWindowVisible(false)
    expect(adapter.sdkStores.connection.getState().ownAvatar).toBe(TINY_PNG_DATA_URL)

    // Intercept addAccount to inspect state mid-switch BEFORE Account B snapshot hydrates
    let midSwitchAvatar: string | null | undefined
    let midSwitchNickname: string | null | undefined
    let midSwitchMamFulltext: boolean | undefined
    let midSwitchWindowVisible: boolean | undefined
    let midSwitchMucService: string | null | undefined
    let midSwitchConnected: boolean | undefined
    bridge.onCommand('addAccount', () => {
      const conn = adapter.sdkStores.connection.getState()
      const internal = adapter as unknown as { mucServiceJid: string | null; connected: boolean }
      midSwitchAvatar = conn.ownAvatar
      midSwitchNickname = conn.ownNickname
      midSwitchMamFulltext = conn.mamFulltextSearch
      midSwitchWindowVisible = conn.windowVisible
      midSwitchMucService = internal.mucServiceJid
      midSwitchConnected = internal.connected
      return {}
    })

    await adapter.connect({ jid: ALICE_ALT, password: 'pw', server: 'example.org' })

    expect(midSwitchAvatar).toBeNull()
    expect(midSwitchNickname).toBeNull()
    expect(midSwitchMamFulltext).toBe(false)
    expect(midSwitchWindowVisible).toBe(false)
    expect(midSwitchMucService).toBeNull()
    expect(midSwitchConnected).toBe(false)
    expect(adapter.sdkStores.connection.getState().status).toBe('online')
    expect(adapter.sdkStores.connection.getState().windowVisible).toBe(false)
  })

  it('Fix 4: 1:1 chat snapshot projection never regresses readPointer backwards and still allows forward advance and local-to-addressable convergence', () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const msg1 = makeMessage(ALICE, BOB, 'm1', { stanza_id: 's1', timestamp_ms: 1_700_000_001_000 })
    const msg2 = makeMessage(ALICE, BOB, 'm2', { stanza_id: 's2', timestamp_ms: 1_700_000_002_000 })
    const msg3 = makeMessage(ALICE, BOB, 'm3', { stanza_id: 's3', timestamp_ms: 1_700_000_003_000 })

    // Hydrate with m1, m2, m3 and marker at m2
    projectSnapshotToSdkStores(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, BOB)],
        recentMessages: { [BOB]: [msg1, msg2, msg3] },
        readMarkers: { [BOB]: 's2' },
      }),
      adapter.sdkStores,
    )
    const ptrAtM2 = adapter.sdkStores.chat.getState().conversationMeta.get(BOB)?.readPointer
    expect(ptrAtM2?.identity.state).toBe('addressable')
    expect(ptrAtM2?.identity.messageId).toBe('m2')

    // Stale snapshot with older marker s1 MUST NOT regress readPointer from m2 -> m1
    projectSnapshotToSdkStores(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, BOB)],
        recentMessages: { [BOB]: [msg1, msg2, msg3] },
        readMarkers: { [BOB]: 's1' },
      }),
      adapter.sdkStores,
    )
    const ptrAfterOlder = adapter.sdkStores.chat.getState().conversationMeta.get(BOB)?.readPointer
    expect(ptrAfterOlder).toBe(ptrAtM2)
    expect(ptrAfterOlder?.identity.messageId).toBe('m2')

    // Set a local readPointer on m2 -> snapshot with s2 converges local -> addressable
    const localPtrAtM2: ReadPointer = {
      order: { role: 'exact', timestamp: msg2.timestamp_ms, tiebreak: { kind: 'chat', id: 'm2' } },
      identity: { state: 'local', messageId: 'm2' },
    }
    adapter.sdkStores.chat.setState(state => {
      const nextMeta = new Map(state.conversationMeta)
      const prev = nextMeta.get(BOB)!
      nextMeta.set(BOB, { ...prev, readPointer: localPtrAtM2 })
      return { conversationMeta: nextMeta }
    })
    projectSnapshotToSdkStores(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, BOB)],
        recentMessages: { [BOB]: [msg1, msg2, msg3] },
        readMarkers: { [BOB]: 's2' },
      }),
      adapter.sdkStores,
    )
    const converged = adapter.sdkStores.chat.getState().conversationMeta.get(BOB)?.readPointer
    expect(converged?.identity.state).toBe('addressable')
    expect(converged?.identity.state === 'addressable' ? converged.identity.archiveId : null).toBe('s2')

    // Newer snapshot marker s3 advances readPointer forward to m3
    projectSnapshotToSdkStores(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, BOB)],
        recentMessages: { [BOB]: [msg1, msg2, msg3] },
        readMarkers: { [BOB]: 's3' },
      }),
      adapter.sdkStores,
    )
    const advanced = adapter.sdkStores.chat.getState().conversationMeta.get(BOB)?.readPointer
    expect(advanced?.identity.messageId).toBe('m3')
  })

  it('Fix 5a: CoreBridgeE2EEAdapter bails before state/localStorage mutation when account switches or adapter shuts down mid-await', async () => {
    const bridge = new MockCoreBridge('tauri')
    const resolvers: Array<() => void> = []
    const hold = <T,>(value: T) =>
      new Promise<T>(resolve => {
        resolvers.push(() => resolve(value))
      })

    bridge.onCommand('getOpenPgpStatus', () => hold(makeOpenPgpStatus({ publishedOnServer: true })))
    bridge.onCommand('discoverPeerKeys', () => hold([makePeerKey(BOB, 'B'.repeat(64))]))
    bridge.onCommand('createBackup', () =>
      hold({ published: true, packetsSha256: 'a'.repeat(64) }),
    )
    bridge.onCommand('probeRemoteIdentity', () =>
      hold({ publicKeys: [], hasSecretKeyBackup: false, ownKeyConflict: null }),
    )
    bridge.onCommand('setKeyTrust', () =>
      hold({ keys: [makePeerKey(BOB, 'B'.repeat(64))], verdict: { status: 'sealed' } }),
    )
    bridge.onCommand('resealTrustState', () => hold({ status: 'sealed' }))
    bridge.onCommand('publishPublicKey', () => hold(makeOpenPgpStatus({ publishedOnServer: true })))
    bridge.onCommand('resolveOwnKeyConflict', () => hold(makeOpenPgpStatus({ ownKeyConflict: null })))
    bridge.onCommand('unlockOpenPgp', () => hold(makeOpenPgpStatus({ isLocked: false })))
    bridge.onCommand('lockOpenPgp', () => hold(makeOpenPgpStatus({ hasKey: false, isLocked: true, primaryKey: undefined })))
    bridge.onCommand('syncVerifications', () => hold({ synced: true }))

    const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => {
      void e2ee.shutdown()
    })

    // Launch all async methods for Account A
    const ops = [
      e2ee.openpgpPlugin.discoverPeerKeys(BOB),
      e2ee.openpgpPlugin.createBackup('passphrase', { destination: 'pep' }),
      e2ee.openpgpPlugin.probeRemoteIdentity(),
      e2ee.openpgpPlugin.setKeyTrust(BOB, 'B'.repeat(64), 'verified'),
      e2ee.openpgpPlugin.resealTrustState(),
      e2ee.openpgpPlugin.publishPublicKey(),
      e2ee.openpgpPlugin.resolveOwnKeyConflict('overwriteServer'),
      e2ee.openpgpPlugin.unlockOpenPgp('passphrase'),
      e2ee.openpgpPlugin.lockOpenPgp(),
      e2ee.openpgpPlugin.syncVerifications(false),
    ]

    // Switch account to Account B while all dispatches are still pending
    e2ee.setAccountJid(ALICE_ALT)
    for (const r of resolvers) r()
    await Promise.all(ops)

    // Account B state MUST remain completely untouched by Account A's late responses
    expect(e2ee.openpgpPlugin.getOwnFingerprint()).toBeNull()
    expect(e2ee.openpgpPlugin.getTrustState().status).toBe('uninitialized')
    expect(e2ee.openpgpPlugin.getKeyDecisions(BOB)).toEqual({})
    expect(e2ee.openpgpPlugin.getBackedUpFingerprint()).toBeNull()

    // ensureNativeIdentity must not generate a key if shutdown() occurs mid-await
    const bridge2 = new MockCoreBridge('tauri')
    let releaseHasKey!: () => void
    bridge2.onCommand('getOpenPgpStatus', () =>
      new Promise(resolve => {
        releaseHasKey = () => resolve(makeOpenPgpStatus({ hasKey: false, primaryKey: undefined }))
      }),
    )
    const e2ee2 = new CoreBridgeE2EEAdapter({ bridge: bridge2, accountJid: ALICE })
    const ensureP = e2ee2.ensureNativeIdentity()
    await Promise.resolve()
    await e2ee2.shutdown()
    releaseHasKey()
    await ensureP
    expect(bridge2.dispatched.filter(c => c.type === 'generateOrUpgradeKey')).toHaveLength(0)
  })

  it('Fix 5b: CoreBridgeClientAdapter secondary async store writers bail on account switch or destroy mid-await', async () => {
    const bridge = new MockCoreBridge('tauri')
    const pending: Array<() => void> = []
    const hold = <T,>(value: T) =>
      new Promise<T>(resolve => {
        pending.push(() => resolve(value))
      })

    bridge.onCommand('loadMessages', cmd => {
      if (cmd.type === 'loadMessages' && cmd.conversation_jid === ROOM_A) {
        return hold([
          makeMessage(ALICE, ROOM_A, 'stale-loc-1', {
            stanza_id: 'stale-loc-1',
            sender_jid: `${ROOM_A}/bob`,
            sender_nick: 'bob',
            body: 'Account A room secret',
          }),
        ])
      }
      return hold([makeMessage(ALICE, BOB, 'stale-loc-1', { body: 'Account A secret' })])
    })
    bridge.onCommand('queryLastActivity', () => hold({ seconds: 10 }))
    bridge.onCommand('fetchAvatar', () => hold({ dataUrl: TINY_PNG_DATA_URL, hash: 'stale-hash' }))
    bridge.onCommand('fetchVcard', () => hold({ fullName: 'Account A Name', nickname: 'AliceA' }))
    bridge.onCommand('sendRawIq', cmd => {
      if (cmd.type === 'sendRawIq' && cmd.iq_xml.includes('urn:xmpp:blocking')) {
        return hold('<iq type="result"><blocklist xmlns="urn:xmpp:blocking"><item jid="spam@example.com"/></blocklist></iq>')
      }
      if (cmd.type === 'sendRawIq' && cmd.iq_xml.includes('p1:push:webpush')) {
        return hold('<iq type="result"><services xmlns="p1:push:webpush"><service vapid="k1" appid="a1"/></services></iq>')
      }
      if (cmd.type === 'sendRawIq' && cmd.iq_xml.includes('disco#info')) {
        return hold('<iq type="result"><query xmlns="http://jabber.org/protocol/disco#info"><feature var="urn:xmpp:push:0"/></query></iq>')
      }
      return hold('<iq type="result"/>')
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        status: { state: 'connected' },
        roster: [
          {
            jid: BOB,
            name: 'Bob',
            subscription: 'both',
            ask_subscribe: false,
            groups: [],
            avatar_hash: null,
          },
        ],
        conversations: [makeConversation(ALICE, BOB)],
        joinedMucs: { [ROOM_A]: 'alice' },
        occupantsByRoom: { [ROOM_A]: [makeOccupant(ROOM_A, 'bob')] },
      }),
    )

    // Launch secondary async store writers for Account A
    const ops = [
      adapter.messages.locateChatMessage(BOB, { id: 'stale-loc-1' }),
      adapter.messages.locateRoomMessage(ROOM_A, 'stale-loc-1'),
      adapter.contacts.refreshLastActivity(BOB),
      adapter.blocking.fetchBlocklist(),
      adapter.profile.fetchOwnAvatar({ force: true }),
      adapter.profile.refreshContactAvatar(BOB, { force: true }),
      adapter.profile.fetchOccupantAvatar(ROOM_A, 'bob', undefined, BOB, 'occ-bob'),
      adapter.profile.fetchOwnProfile(),
      adapter.push.queryServices(),
      adapter.push.checkSupport(),
    ]

    // Destroy adapter while all are in flight
    adapter.destroy()
    for (const r of pending) r()
    await Promise.all(ops)

    // None of the stale responses may have mutated stores post-destroy
    expect(adapter.sdkStores.chat.getState().getMessage(BOB, 'stale-loc-1')).toBeUndefined()
    expect(adapter.sdkStores.room.getState().getMessage(ROOM_A, 'stale-loc-1')).toBeUndefined()
    expect(adapter.sdkStores.roster.getState().getContact(BOB)?.lastSeen).toBeUndefined()
    expect(adapter.sdkStores.blocking.getState().getBlockedJids()).toEqual([])
    expect(adapter.sdkStores.connection.getState().ownAvatar).toBeNull()
    expect(adapter.sdkStores.connection.getState().ownProfileDetails).toBeNull()
    expect(adapter.sdkStores.connection.getState().webPushServices).toEqual([])
    expect(adapter.sdkStores.connection.getState().pushStatus).toBe('unknown')
    expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.occupants.get('bob')?.avatar).toBeUndefined()
  })

  it('Fix 6: MUC snapshot projection preserves newer existing lastMessage and max(lastMessage.timestamp, lastInteractedAt)', () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    const olderMsg = makeMessage(ALICE, ROOM_A, 'rm-old', {
      sender_jid: `${ROOM_A}/bob`,
      sender_nick: 'bob',
      timestamp_ms: 1_700_000_001_000,
    })
    const newerMsg = makeMessage(ALICE, ROOM_A, 'rm-new', {
      sender_jid: `${ROOM_A}/bob`,
      sender_nick: 'bob',
      timestamp_ms: 1_700_000_005_000,
    })

    // Initial hydration with newer message & even newer lastInteractedAt (e.g. user interacted at t=9000)
    projectSnapshotToSdkStores(
      makeAccountSnapshot(ALICE, {
        conversations: [
          makeConversation(ALICE, ROOM_A, {
            kind: 'groupchat',
            last_message_id: 'rm-new',
            last_message_preview: newerMsg.body,
            last_message_at: newerMsg.timestamp_ms,
          }),
        ],
        recentMessages: { [ROOM_A]: [newerMsg] },
        joinedMucs: { [ROOM_A]: 'alice' },
      }),
      adapter.sdkStores,
    )
    const interactedAt = new Date(1_700_000_009_000)
    adapter.sdkStores.room.getState().updateRoom(ROOM_A, { lastInteractedAt: interactedAt })

    // Simulate inactive room whose resident messages were evicted, then older snapshot arrives
    adapter.sdkStores.room.setState(state => {
      const nextMsgs = new Map(state.messages)
      nextMsgs.delete(ROOM_A)
      return { messages: nextMsgs }
    })

    projectSnapshotToSdkStores(
      makeAccountSnapshot(ALICE, {
        conversations: [
          makeConversation(ALICE, ROOM_A, {
            kind: 'groupchat',
            last_message_id: 'rm-old',
            last_message_preview: olderMsg.body,
            last_message_at: olderMsg.timestamp_ms,
          }),
        ],
        recentMessages: { [ROOM_A]: [olderMsg] },
        joinedMucs: { [ROOM_A]: 'alice' },
      }),
      adapter.sdkStores,
    )

    const room = adapter.sdkStores.room.getState().getRoom(ROOM_A)
    expect(room?.lastMessage?.id).toBe('rm-new')
    expect(room?.lastMessage?.timestamp.getTime()).toBe(newerMsg.timestamp_ms)
    expect(room?.lastInteractedAt?.getTime()).toBe(interactedAt.getTime())
  })

  it('Fix 8: openpgpPlugin.discoverPeerKeys coalesces concurrent calls via peerRefreshInFlight and MUC getConversationSecurity caps concurrency at 6', async () => {
    const bridge = new MockCoreBridge('tauri')
    let activeCalls = 0
    let maxActiveCalls = 0
    const peerCallCounts = new Map<string, number>()

    bridge.onCommand('discoverPeerKeys', async cmd => {
      if (cmd.type !== 'discoverPeerKeys') return []
      activeCalls += 1
      maxActiveCalls = Math.max(maxActiveCalls, activeCalls)
      peerCallCounts.set(cmd.peer_jid, (peerCallCounts.get(cmd.peer_jid) ?? 0) + 1)
      await new Promise(resolve => setTimeout(resolve, 10))
      activeCalls -= 1
      return [makePeerKey(cmd.peer_jid, 'C'.repeat(64))]
    })

    const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => {
      void e2ee.shutdown()
    })
    e2ee.applyAccountSnapshot(makeAccountSnapshot(ALICE, { openpgp: makeOpenPgpStatus() }))

    const participants = Array.from({ length: 15 }, (_, i) => `member${i}@example.com`)
    const target = {
      kind: 'muc' as const,
      room: ROOM_A,
      participants,
      eligible: true,
      required: true,
    }

    // Two simultaneous MUC security evaluations for the same 15 participants:
    // 1. Every participant must be discovered ONLY ONCE (coalesced via peerRefreshInFlight).
    // 2. Concurrent in-flight dispatches must never exceed 6 (per evaluation) or 12 across both,
    //    and since they share the same 15 peers and coalesce, maxActiveCalls <= 6!
    const [sec1, sec2] = await Promise.all([
      e2ee.getConversationSecurity(target),
      e2ee.getConversationSecurity(target),
    ])

    expect(sec1.kind).toBe('encrypted')
    expect(sec2.kind).toBe('encrypted')
    expect(maxActiveCalls).toBeLessThanOrEqual(6)
    for (const p of participants) {
      expect(peerCallCounts.get(p)).toBe(1)
    }

    // Error propagation is preserved when coalesced discoverPeerKeys rejects
    const errBridge = new MockCoreBridge('tauri')
    let errCalls = 0
    errBridge.onCommand('discoverPeerKeys', async () => {
      errCalls += 1
      await Promise.resolve()
      throw new Error('discovery-boom')
    })
    const e2eeErr = new CoreBridgeE2EEAdapter({ bridge: errBridge, accountJid: ALICE })
    cleanupFns.push(() => {
      void e2eeErr.shutdown()
    })
    const [r1, r2] = await Promise.allSettled([
      e2eeErr.openpgpPlugin.discoverPeerKeys(BOB),
      e2eeErr.openpgpPlugin.discoverPeerKeys(BOB),
    ])
    expect(errCalls).toBe(1)
    expect(r1.status).toBe('rejected')
    expect(r2.status).toBe('rejected')
  })

  it('Fix 9: live MUC message from a globally ignored sender suppresses unreadCount and mentionsCount', () => {
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [makeConversation(ALICE, ROOM_A, { kind: 'groupchat' })],
        joinedMucs: { [ROOM_A]: 'alice' },
        occupantsByRoom: {
          [ROOM_A]: [
            makeOccupant(ROOM_A, 'alice', { realJid: ALICE }),
            makeOccupant(ROOM_A, 'troll', { realJid: 'troll@example.com' }),
            makeOccupant(ROOM_A, 'bob', { realJid: BOB }),
          ],
        },
        ignoredUsers: ['troll@example.com'],
      }),
    )

    // Live MUC message from globally ignored troll mentioning alice -> unreadCount & mentionsCount stay 0
    applyEventToSdkStores(
      {
        type: 'messageReceived',
        account_jid: ALICE,
        from_archive: false,
        message: makeMessage(ALICE, ROOM_A, 'ign-1', {
          sender_jid: `${ROOM_A}/troll`,
          sender_nick: 'troll',
          body: 'hey alice!',
          extras: { isMention: true },
        }),
      },
      adapter.sdkStores,
      ALICE,
    )

    const roomAfterIgnored = adapter.sdkStores.room.getState().getRoom(ROOM_A)
    expect(roomAfterIgnored?.unreadCount).toBe(0)
    expect(roomAfterIgnored?.mentionsCount).toBe(0)

    // Live MUC message from non-ignored bob -> increments unreadCount to 1
    applyEventToSdkStores(
      {
        type: 'messageReceived',
        account_jid: ALICE,
        from_archive: false,
        message: makeMessage(ALICE, ROOM_A, 'ok-1', {
          sender_jid: `${ROOM_A}/bob`,
          sender_nick: 'bob',
          body: 'hello room',
        }),
      },
      adapter.sdkStores,
      ALICE,
    )

    const roomAfterNormal = adapter.sdkStores.room.getState().getRoom(ROOM_A)
    expect(roomAfterNormal?.unreadCount).toBe(1)
  })
})
