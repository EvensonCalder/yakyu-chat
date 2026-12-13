// @scope.file fluux.core_bridge.adapter_tests
// @hash sha256:pending
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.index sha256:a0562d11c5cd697b
// @ref default fluux.core_bridge.adapter.project_to_sdk_stores sha256:8e60a236ff013705
// @ref default fluux.core_bridge.adapter.client sha256:915221238dcd0611
// @ref default fluux.core_bridge.adapter.e2ee sha256:5d34721a5ae998cb
// @ref default fluux.core_bridge.runtime_singleton sha256:104cd16f4e6786fd
// Vitest unit test suite validating the 2-layer strangler-fig `CoreBridge` adapter: `projectSnapshotToSdkStores`, `applyEventToSdkStores`, `CoreBridgeClientAdapter`, `CoreBridgeE2EEAdapter` (including PQC, backup/restore, own-key conflict, and Web legacy IndexedDB key-slot migration), `hydrate.ts` new events, and `runtimeSingleton` selection.

import { afterEach, describe, expect, it, vi } from 'vitest'

vi.unmock('@fluux/sdk')
vi.unmock('@fluux/sdk/stores')
import {
  ConnectionError,
  E2EEEncryptionRequiredError,
  E2EEPluginError,
  RoomJoinError,
  buildSavedMessage,
  currentViewportGeneration,
  fetchFastToken,
  reportViewport,
  saveFastToken,
  type ConnectionSecurity,
} from '@fluux/sdk'
import {
  NoRecoveryAvailableError,
  OUTER_SIGNATURE_NOTE as OPENPGP_UI_OUTER_SIGNATURE_NOTE,
  pepReaderFor,
  probeRemoteIdentityState,
  webPassphraseSession,
} from '@fluux/openpgp-plugin'
import { LocalStorageStorageBackend } from '@/e2ee/LocalStorageStorageBackend'
import { registerE2EEPlugins } from '@/e2ee/registerPlugins'
import { clearAccountLocalData, clearLocalData } from '@/utils/clearLocalData'
import { saveConnectionMinimum } from '@/utils/connectionMinimum'
import { setPlatformForTesting } from '@/platform'
import { setRoomRequiresOpenPgp, clearRoomOpenPgpPreferences } from '@/accounts/roomOpenPgpPreference'
import { AccountRuntimeRegistry } from '@/accounts/AccountRuntimeRegistry'
import { useEncryptionSettingsStore } from '@/stores/encryptionSettingsStore'
import { createWorkerMessageHandler, type YakyuCoreWasmHandle } from '../worker'
import {
  CORE_ENGINE_STORAGE_KEY,
  CoreBridgeClientAdapter,
  CoreBridgeE2EEAdapter,
  CoreBridgeError,
  OUTER_SIGNATURE_NOTE,
  WasmWorkerCoreBridge,
  applyCoreEvent,
  applyEventToSdkStores,
  buildAccountConfig,
  classifyCoreConnectionError,
  createEmptyCoreViewState,
  hydrateSnapshot,
  initCoreBridge,
  isCoreBridgeClientAdapter,
  isRustCoreEnabled,
  mapAttachmentRecord,
  mapSavedMessageItem,
  parseServerAddress,
  parseTzoMinutes,
  projectSnapshotToSdkStores,
  resetCoreBridgeSingleton,
  setCoreBridgeSingleton,
  setRustCoreEnabledForTesting,
  type AccountSnapshot,
  type ConversationSummary,
  type CoreBridge,
  type CoreCommand,
  type CoreEvent,
  type MessageRecord,
  type PeerKeySummary,
  type UiSnapshot,
  type WorkerLike,
  type WorkerMessageToMain,
  type WorkerRpcRequest,
} from '../index'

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

class MockWorker implements WorkerLike {
  readonly posted: WorkerRpcRequest[] = []
  private readonly listeners = new Map<string, Set<(event: unknown) => void>>()

  postMessage(message: unknown): void {
    this.posted.push(message as WorkerRpcRequest)
  }

  terminate(): void {}

  addEventListener(type: string, listener: (event: unknown) => void): void {
    const set = this.listeners.get(type) ?? new Set()
    set.add(listener)
    this.listeners.set(type, set)
  }

  removeEventListener(type: string, listener: (event: unknown) => void): void {
    this.listeners.get(type)?.delete(listener)
  }

  emitMessage(data: WorkerMessageToMain): void {
    for (const listener of this.listeners.get('message') ?? []) {
      listener({ data })
    }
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
    body: 'Hello from Rust core',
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

function makeAccountSnapshot(
  accountJid: string,
  overrides: Partial<AccountSnapshot> = {},
): AccountSnapshot {
  return {
    accountJid,
    boundJid: `${accountJid}/yakyu-desktop`,
    status: { state: 'connected' },
    conversations: [],
    recentMessages: {},
    roster: [],
    bookmarks: [],
    blockedJids: [],
    openpgp: {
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
      pqcPinnedPeers: ['bob@example.com'],
      isLocked: false,
      ownKeyConflict: null,
      keychainBacked: true,
    },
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

afterEach(async () => {
  resetCoreBridgeSingleton()
  webPassphraseSession('alice@example.com').clear()
  webPassphraseSession('alice+tag@example.com').clear()
  await clearRoomOpenPgpPreferences().catch(() => {})
  try {
    localStorage.clear()
  } catch {
    // ignore
  }
})

describe('CoreBridge hydrate.ts extended snapshot fields and 6 new CoreEvents', () => {
  it('hydrates enriched AccountSnapshot fields and applies all 6 new CoreEvents', () => {
    const alice = 'alice@example.com'
    const room = 'dev@conference.example.com'
    const snap: UiSnapshot = {
      generatedAtMs: 5_000,
      unreadTotal: 1,
      accounts: [
        makeAccountSnapshot(alice, {
          occupantsByRoom: {
            [room]: [
              {
                roomJid: room,
                nick: 'bob',
                affiliation: 'member',
                role: 'participant',
                realJid: 'bob@example.com',
                occupantId: 'occ-bob',
                hats: [{ uri: 'urn:hat:core', title: 'Core', hue: '180' }],
                online: true,
              },
            ],
          },
          pendingSubscriptions: ['dave@example.com'],
          pendingInvitations: [{ roomJid: 'ops@conference.example.com', from: 'carol@example.com', reason: 'Join ops' }],
          ignoredUsers: ['troll@example.com'],
        }),
      ],
    }

    let state = hydrateSnapshot(snap)
    expect(state.accounts[alice].ownNickname).toBe('Alice')
    expect(state.accounts[alice].uploadServiceJid).toBe('upload.example.com')
    expect(state.accounts[alice].mucServiceJid).toBe('conference.example.com')
    expect(state.accounts[alice].occupantsByRoom[room].bob.realJid).toBe('bob@example.com')
    expect(state.accounts[alice].pendingSubscriptions).toEqual(['dave@example.com'])
    expect(state.accounts[alice].pendingInvitations).toHaveLength(1)
    expect(state.accounts[alice].ignoredUsers).toEqual(['troll@example.com'])

    // 1. subscriptionRequested (dedupes existing, appends new)
    state = applyCoreEvent(state, { type: 'subscriptionRequested', account_jid: alice, from: 'dave@example.com' })
    state = applyCoreEvent(state, { type: 'subscriptionRequested', account_jid: alice, from: 'erin@example.com' })
    expect(state.accounts[alice].pendingSubscriptions).toEqual(['dave@example.com', 'erin@example.com'])

    // 2. mucInvitationReceived
    state = applyCoreEvent(state, {
      type: 'mucInvitationReceived',
      account_jid: alice,
      invitation: { roomJid: 'design@conference.example.com', from: 'bob@example.com', reason: 'UI review' },
    })
    expect(state.accounts[alice].pendingInvitations.map(i => i.roomJid)).toEqual([
      'ops@conference.example.com',
      'design@conference.example.com',
    ])

    // 3. mucSubjectChanged
    state = applyCoreEvent(state, {
      type: 'mucSubjectChanged',
      account_jid: alice,
      room_jid: room,
      subject: 'Release v2.0',
      from: 'bob',
    })
    expect(state.accounts[alice].conversationsByJid[room].subject).toBe('Release v2.0')

    // 4. mucLeft
    state = applyCoreEvent(state, { type: 'mucLeft', account_jid: alice, room_jid: room })
    expect(state.accounts[alice].occupantsByRoom[room]).toBeUndefined()
    expect(state.accounts[alice].conversationsByJid[room].occupantCount).toBe(0)

    // 5. ignoredUsersUpdated
    state = applyCoreEvent(state, {
      type: 'ignoredUsersUpdated',
      account_jid: alice,
      jids: ['troll@example.com', 'spam@example.com'],
    })
    expect(state.accounts[alice].ignoredUsers).toEqual(['troll@example.com', 'spam@example.com'])

    // 6. rawStanza
    state = applyCoreEvent(state, {
      type: 'rawStanza',
      account_jid: alice,
      direction: 'in',
      xml: '<message from="bob@example.com"><body>hi</body></message>',
      timestamp_ms: 9_000,
    })
    expect(state.accounts[alice].rawStanzas).toHaveLength(1)
    expect(state.accounts[alice].rawStanzas[0].direction).toBe('in')

    // Smoke test starting from empty state
    const empty = createEmptyCoreViewState()
    const afterSub = applyCoreEvent(empty, { type: 'subscriptionRequested', account_jid: alice, from: 'new@example.com' })
    expect(afterSub.accounts[alice].pendingSubscriptions).toEqual(['new@example.com'])
  })
})

describe('projectSnapshotToSdkStores and applyEventToSdkStores', () => {
  it('projects 1:1 chats, MUC rooms, bookmarks, roster, occupants, PQC/outer-signature security, edits, retractions, reactions, subscriptions, invitations, and ignores', () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const room = 'team@conference.example.com'
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
    const stores = adapter.sdkStores

    const aesgcmIvHex = '11'.repeat(12)
    const aesgcmKeyHex = '22'.repeat(32)

    const snapshot = makeAccountSnapshot(alice, {
      roster: [
        { jid: bob, name: 'Bob', subscription: 'both', ask_subscribe: false, groups: ['Friends'], avatar_hash: 'h1' },
      ],
      blockedJids: ['spammer@example.com'],
      bookmarks: [
        { room_jid: room, name: 'Team Chat', nick: 'alice', autojoin: true, password: null, notify_level: 'all' },
      ],
      conversations: [
        makeConversation(alice, bob, {
          name: 'Bob',
          unread_count: 2,
          last_message_id: 'm2',
          last_message_preview: 'Outer sig warning',
          last_message_at: 2_000,
          draft_text: 'Draft reply',
          isPqcPinned: true,
          peerHasPqc: true,
        }),
        makeConversation(alice, room, {
          kind: 'groupchat',
          name: 'Team Chat',
          subject: 'Sprint 42',
          unread_count: 1,
          mention_count: 1,
          occupantCount: 2,
          notifyLevel: 'all',
        }),
      ],
      recentMessages: {
        [bob]: [
          makeMessage(alice, bob, 'm1', {
            body: 'Quantum safe!',
            timestamp_ms: 1_000,
            security: {
              protocol_id: 'openpgp',
              trust: 'verified',
              fingerprint: 'B'.repeat(64),
              notes: [],
              decrypted_with_pqc: true,
            },
            attachments: [
              {
                url: 'https://upload.example.com/file.bin',
                media_type: 'image/png',
                name: 'photo.png',
                size: 4096,
                width: 800,
                height: 600,
                thumbnail_url: null,
                aesgcm_url: `aesgcm://upload.example.com/file.bin#${aesgcmIvHex}${aesgcmKeyHex}`,
                hashes: [],
              },
            ],
            reactions: [{ sender: bob, emoji: '🔥', timestamp: 1_500 }],
          }),
          makeMessage(alice, bob, 'm2', {
            body: 'Outer sig warning',
            timestamp_ms: 2_000,
            security: {
              protocol_id: 'openpgp',
              trust: 'untrusted',
              fingerprint: null,
              notes: [OUTER_SIGNATURE_NOTE],
              decrypted_with_pqc: false,
            },
          }),
        ],
        [room]: [
          makeMessage(alice, room, 'rm1', {
            sender_jid: `${room}/bob`,
            sender_nick: 'bob',
            occupant_id: 'occ-bob',
            body: 'Welcome @alice',
            timestamp_ms: 3_000,
          }),
        ],
      },
      occupantsByRoom: {
        [room]: [
          {
            roomJid: room,
            nick: 'bob',
            affiliation: 'admin',
            role: 'moderator',
            realJid: bob,
            occupantId: 'occ-bob',
            hats: [{ uri: 'urn:hat:mod', title: 'Mod', hue: '120' }],
            online: true,
          },
        ],
      },
      pendingSubscriptions: ['stranger@example.com'],
      pendingInvitations: [{ roomJid: 'social@conference.example.com', from: bob, reason: 'Coffee?' }],
      ignoredUsers: ['noisy@example.com'],
    })

    projectSnapshotToSdkStores(snapshot, stores)

    // Connection & capabilities
    expect(stores.connection.getState().status).toBe('online')
    expect(stores.connection.getState().jid).toBe(`${alice}/yakyu-desktop`)
    expect(stores.connection.getState().ownNickname).toBe('Alice')
    expect(stores.connection.getState().httpUploadService?.jid).toBe('upload.example.com')
    expect(stores.connection.getState().httpUploadService?.maxFileSize).toBe(52_428_800)

    // Roster & blocking
    expect(stores.roster.getState().getContact(bob)?.name).toBe('Bob')
    expect(stores.blocking.getState().isBlocked('spammer@example.com')).toBe(true)

    // 1:1 chat + PQC & outer-signature security + attachment AES-GCM + reactions + draft
    const bobConv = stores.chat.getState().conversations.get(bob)
    expect(bobConv?.unreadCount).toBe(2)
    expect(stores.chat.getState().getDraft(bob)).toBe('Draft reply')
    const bobMsgs = stores.chat.getState().messages.get(bob) ?? []
    expect(bobMsgs).toHaveLength(2)
    expect(bobMsgs[0].securityContext?.trust).toBe('verified')
    expect(bobMsgs[0].securityContext?.notes).toContain('post-quantum')
    expect(bobMsgs[0].reactions).toEqual({ '🔥': [bob] })
    expect(bobMsgs[0].attachment?.encryption?.cipher).toBe('aes-256-gcm')
    expect(bobMsgs[0].attachment?.encryption?.iv).toHaveLength(12)
    expect(bobMsgs[0].attachment?.encryption?.key).toHaveLength(32)
    expect(bobMsgs[1].securityContext?.trust).toBe('untrusted')
    expect(bobMsgs[1].securityContext?.notes).toContain(OPENPGP_UI_OUTER_SIGNATURE_NOTE)

    // MUC room + occupants + bookmark + messages
    const teamRoom = stores.room.getState().getRoom(room)
    expect(teamRoom?.name).toBe('Team Chat')
    expect(teamRoom?.subject).toBe('Sprint 42')
    expect(teamRoom?.isBookmarked).toBe(true)
    expect(teamRoom?.joined).toBe(true)
    expect(teamRoom?.occupants.get('bob')?.affiliation).toBe('admin')
    expect(teamRoom?.occupants.get('bob')?.hats?.[0]).toEqual({ uri: 'urn:hat:mod', title: 'Mod', hue: 120 })
    expect(stores.room.getState().messages.get(room)).toHaveLength(1)

    // Pending subscriptions, invitations, ignored users
    expect(stores.events.getState().subscriptionRequests.map(r => r.from)).toEqual(['stranger@example.com'])
    expect(stores.events.getState().mucInvitations.map(i => i.roomJid)).toEqual(['social@conference.example.com'])
    expect(stores.ignore.getState().getIgnoredForRoom(room).map(u => u.identifier)).toEqual(['noisy@example.com'])

    // Incremental event for DIFFERENT account must be ignored!
    applyEventToSdkStores(
      {
        type: 'blockingUpdated',
        account_jid: 'other@example.com',
        blocked_jids: ['should-not-leak@example.com'],
      },
      stores,
      alice,
    )
    expect(stores.blocking.getState().isBlocked('should-not-leak@example.com')).toBe(false)

    // Incremental edit & retraction & moderation & subject change & leave
    applyEventToSdkStores(
      {
        type: 'messageUpdated',
        account_jid: alice,
        conversation_jid: bob,
        message: makeMessage(alice, bob, 'm1', {
          body: 'Quantum safe (edited)!',
          edited_at_ms: 4_000,
          timestamp_ms: 1_000,
        }),
      },
      stores,
      alice,
    )
    expect(stores.chat.getState().getMessage(bob, 'm1')?.body).toBe('Quantum safe (edited)!')
    expect(stores.chat.getState().getMessage(bob, 'm1')?.isEdited).toBe(true)

    applyEventToSdkStores(
      {
        type: 'mucModerated',
        account_jid: alice,
        room_jid: room,
        target_id: 'rm1',
        moderated_by: 'bob',
        reason: 'Off-topic',
      },
      stores,
      alice,
    )
    const modMsg = stores.room.getState().getMessage(room, 'rm1')
    expect(modMsg?.isRetracted).toBe(true)
    expect(modMsg?.isModerated).toBe(true)
    expect(modMsg?.moderationReason).toBe('Off-topic')

    applyEventToSdkStores(
      { type: 'mucSubjectChanged', account_jid: alice, room_jid: room, subject: 'Sprint 43' },
      stores,
      alice,
    )
    expect(stores.room.getState().getRoom(room)?.subject).toBe('Sprint 43')

    applyEventToSdkStores({ type: 'mucLeft', account_jid: alice, room_jid: room }, stores, alice)
    expect(stores.room.getState().getRoom(room)?.joined).toBe(false)
    expect(stores.room.getState().getRoom(room)?.occupants.size).toBe(0)
  })
})

describe('CoreBridgeClientAdapter command dispatch and snapshot rehydration', () => {
  it('dispatches exact CoreCommand JSON for connect, sendMessage, joinMuc, requestUploadSlot, trust verify, reseal, CSI, presence, and disconnect', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const room = 'dev@conference.example.com'
    const peerFp = 'B'.repeat(64)

    const bridge = new MockCoreBridge('tauri')
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, alice)
    bridge.snapshot = {
      generatedAtMs: 10_000,
      unreadTotal: 0,
      accounts: [
        makeAccountSnapshot(alice, {
          peerKeys: {
            [bob]: [
              {
                peerJid: bob,
                fingerprint: peerFp,
                isActive: true,
                isPostQuantum: true,
                version: 6,
                primaryAlgorithm: 'ML-DSA-65+Ed25519',
                encryptionAlgorithms: ['ML-KEM-768+X25519'],
                standing: { trust: 'verified', used: true, allowedDecisions: ['tofu', 'untrusted'] },
              },
            ],
          },
        }),
      ],
    }
    bridge.onCommand('sendMessage', () => makeMessage(alice, bob, 'sent-msg-1', { outgoing: true }))
    bridge.onCommand('requestUploadSlot', () => ({
      putUrl: 'https://upload.example.com/put/1',
      getUrl: 'https://upload.example.com/get/1',
      headers: { Authorization: 'Bearer tok' },
      uploadServiceJid: 'upload.example.com',
      appliedRetentionSeconds: 86400,
    }))
    bridge.onCommand('setKeyTrust', () => ({
      verdict: { status: 'sealed' },
      keys: [
        {
          peerJid: bob,
          fingerprint: peerFp,
          isActive: true,
          isPostQuantum: true,
          version: 6,
          primaryAlgorithm: 'ML-DSA-65+Ed25519',
          encryptionAlgorithms: ['ML-KEM-768+X25519'],
          standing: { trust: 'verified', used: true, allowedDecisions: ['tofu', 'untrusted'] },
        } satisfies PeerKeySummary,
      ],
    }))
    bridge.onCommand('resealTrustState', () => ({ status: 'sealed' }))

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
    expect(isCoreBridgeClientAdapter(adapter)).toBe(true)
    expect('export' in adapter).toBe(false)
    expect('exportHistory' in adapter).toBe(false)

    const authSpy = vi.fn()
    adapter.subscribe('connection:authenticated', authSpy)

    // 1. Connect
    await adapter.connect({
      jid: alice,
      password: 'secret-password',
      server: 'example.com',
      resource: 'desktop',
    })
    expect(bridge.initCalls).toBe(1)
    expect(bridge.dispatched[0]).toEqual({
      type: 'addAccount',
      config: {
        jid: alice,
        password: 'secret-password',
        resource: 'desktop',
        transportMode: 'auto',
        autoConnect: false,
      },
    })
    expect(bridge.dispatched[1]).toEqual({ type: 'connect', account_jid: alice })
    expect(authSpy).toHaveBeenCalledTimes(1)

    // 2. Send encrypted 1:1 message (returns string message ID)
    const sentId = await adapter.messages.sendMessage(bob, 'Hello encrypted!')
    expect(sentId).toBe('sent-msg-1')
    expect(bridge.dispatched).toContainEqual({
      type: 'sendMessage',
      account_jid: alice,
      to: bob,
      body: 'Hello encrypted!',
      is_groupchat: false,
      encrypt: true,
      reply_to: null,
      reply_fallback_author: null,
      reply_fallback_body: null,
      reply_from_encrypted: false,
      attachments: [],
      thread: null,
      allow_pqc_downgrade: false,
      forwarded: null,
      references: [],
      mention_all: false,
      existing_id: null,
    })

    // 3. Join MUC
    await adapter.rooms.joinRoom(room, 'alice', { password: 'pw', maxHistory: 25 })
    expect(bridge.dispatched).toContainEqual({
      type: 'joinMuc',
      account_jid: alice,
      room_jid: room,
      nick: 'alice',
      password: 'pw',
      max_stanzas: 25,
    })

    // 4. Request upload slot
    const slot = await adapter.server.requestUploadSlot('clip.mp4', 12345, 'video/mp4')
    expect(slot).toEqual({
      putUrl: 'https://upload.example.com/put/1',
      getUrl: 'https://upload.example.com/get/1',
      headers: { Authorization: 'Bearer tok' },
      appliedRetentionSeconds: 86400,
    })
    expect(bridge.dispatched).toContainEqual({
      type: 'requestUploadSlot',
      account_jid: alice,
      filename: 'clip.mp4',
      size: 12345,
      content_type: 'video/mp4',
      upload_service_jid: 'upload.example.com',
      suggested_retention_seconds: null,
    })

    // 5. Trust verify + reseal
    await adapter.e2ee.setIdentityTrust('openpgp', bob, peerFp, 'verified')
    expect(bridge.dispatched).toContainEqual({
      type: 'setKeyTrust',
      account_jid: alice,
      peer_jid: bob,
      fingerprint: peerFp,
      trust: 'verified',
    })
    expect(adapter.e2ee.openpgpPlugin.getKeyDecisions(bob)[peerFp]).toBe('verified')

    const verdict = await adapter.e2ee.openpgpPlugin.resealTrustState()
    expect(verdict.status).toBe('sealed')
    expect(bridge.dispatched).toContainEqual({ type: 'resealTrustState', account_jid: alice })

    // 6. CSI & presence
    adapter.setClientState('inactive')
    expect(bridge.dispatched).toContainEqual({ type: 'setCsi', account_jid: alice, active: false })
    await adapter.setPresence('dnd', 'In focus mode')
    expect(bridge.dispatched).toContainEqual({
      type: 'setPresence',
      account_jid: alice,
      show: 'dnd',
      status: 'In focus mode',
      priority: null,
    })

    // 7. Disconnect
    await adapter.disconnect()
    expect(bridge.dispatched).toContainEqual({ type: 'disconnect', account_jid: alice })
    expect(adapter.isConnected()).toBe(false)

    adapter.destroy()
  })

  it('hydrates resident Tauri WebView state immediately via hydrateFromSnapshot without re-authenticating', () => {
    const alice = 'alice@example.com'
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

    const snap = makeAccountSnapshot(alice, {
      unreadTotal: 3,
      conversations: [
        makeConversation(alice, 'bob@example.com', { unread_count: 3, last_message_preview: 'Ping' }),
      ],
    })

    adapter.hydrateFromSnapshot(snap)
    expect(adapter.isConnected()).toBe(true)
    expect(adapter.sdkStores.connection.getState().status).toBe('online')
    expect(adapter.sdkStores.chat.getState().conversations.get('bob@example.com')?.unreadCount).toBe(3)
    expect(bridge.dispatched).toHaveLength(0)

    adapter.destroy()
  })
})

describe('CoreBridgeE2EEAdapter lifecycle, PQC, backup/restore, conflict resolution, and Web legacy migration', () => {
  it('dispatches key generation, PQC upgrade, backup/restore, server keys, and conflict resolution cleanly', async () => {
    const alice = 'alice@example.com'
    const primaryFp = 'C'.repeat(64)
    const bridge = new MockCoreBridge('tauri')

    bridge.onCommand('generateOrUpgradeKey', () => ({
      fingerprint: primaryFp,
      publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----',
      keychainBacked: true,
      createdAt: '2026-02-01T00:00:00Z',
      componentFingerprints: [primaryFp],
      version: 6,
      primaryAlgorithm: 'ML-DSA-65+Ed25519',
      encryptionAlgorithms: ['ML-KEM-768+X25519'],
      isPostQuantum: true,
      hasEncryptionSubkey: true,
    }))
    bridge.onCommand('getOpenPgpStatus', () => ({
      hasKey: true,
      primaryKey: {
        fingerprint: primaryFp,
        publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----',
        keychainBacked: true,
        createdAt: '2026-02-01T00:00:00Z',
        componentFingerprints: [primaryFp],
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
    }))
    bridge.onCommand('createBackup', () => ({ published: true, node: 'urn:xmpp:openpgp:0:secret-key' }))
    bridge.onCommand('restoreBackup', () => ({ fingerprint: primaryFp }))
    bridge.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [{ fingerprint: primaryFp, isPostQuantum: true }],
      hasSecretKeyBackup: true,
      ownKeyConflict: {
        kind: 'primary-mismatch',
        localFingerprint: 'D'.repeat(64),
        publishedFingerprint: primaryFp,
        publishedDate: '2026-02-01T00:00:00Z',
      },
    }))
    bridge.onCommand('resolveOwnKeyConflict', () => ({
      hasKey: true,
      primaryKey: {
        fingerprint: primaryFp,
        publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----',
        keychainBacked: true,
        createdAt: '2026-02-01T00:00:00Z',
        componentFingerprints: [primaryFp],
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
      ownKeyConflict: null,
    }))

    const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice })
    const plugin = e2ee.getPlugin('openpgp')!

    // Stable snapshot references for useSyncExternalStore before changes
    expect(plugin.getTrustState()).toBe(plugin.getTrustState())
    expect(plugin.getKeyDecisions('bob@example.com')).toBe(plugin.getKeyDecisions('bob@example.com'))

    // Upgrade to PQC
    const upgraded = await plugin.upgradeToPostQuantum()
    expect(upgraded.fingerprint).toBe(primaryFp)
    expect(bridge.dispatched[0]).toEqual({
      type: 'generateOrUpgradeKey',
      account_jid: alice,
      profile: 'v6-pqc',
      publish: true,
    })
    expect(plugin.getOwnKeyInfo()?.isPostQuantum).toBe(true)

    // Backup & restore
    const backupRes = await plugin.createBackup('correct horse battery staple', { useAead: true, destination: 'pep' })
    expect(backupRes.published).toBe(true)
    const restored = await plugin.restoreBackup('correct horse battery staple', { kind: 'pep' })
    expect(restored.fingerprint).toBe(primaryFp)

    // Probe remote identity surfaces own-key conflict
    const probe = await plugin.probeRemoteIdentity()
    expect(probe.hasSecretKeyBackup).toBe(true)
    expect(plugin.getOwnKeyConflict()?.kind).toBe('primary-mismatch')

    // Overwrite server conflict resolution clears conflict
    await plugin.resolveOwnKeyConflict_overwriteServer()
    expect(bridge.dispatched).toContainEqual({
      type: 'resolveOwnKeyConflict',
      account_jid: alice,
      strategy: 'overwriteServer',
    })
    expect(plugin.getOwnKeyConflict()).toBeNull()
  })

  it('probes and migrates legacy Web/PWA fluux-e2ee IndexedDB key slots via WasmWorkerCoreBridge.readLegacyKeySlot', async () => {
    const alice = 'alice@example.com'
    const worker = new MockWorker()
    const wasmBridge = new WasmWorkerCoreBridge({ workerFactory: () => worker, requestTimeoutMs: 5_000 })

    // Initialize bridge
    const initP = wasmBridge.init()
    worker.emitMessage({
      kind: 'response',
      id: worker.posted[0].id,
      ok: true,
      result: { version: '0.1.0', capabilities: ['openpgp-pqc', 'indexeddb'] },
    })
    await initP

    const e2ee = new CoreBridgeE2EEAdapter({ bridge: wasmBridge, accountJid: alice })
    const plugin = e2ee.getPlugin('openpgp')!

    const legacyArmored = '-----BEGIN PGP PRIVATE KEY BLOCK-----\nMIGRATED\n-----END PGP PRIVATE KEY BLOCK-----'
    const legacyBytes = new TextEncoder().encode(JSON.stringify({ privateKeyArmored: legacyArmored }))

    // Start migration — answer worker RPC requests as they arrive
    const migrateP = plugin.migrateLegacyWebKeySlot('my-passphrase')

    // 1. checkLegacyWebKeySlot -> readLegacyKeySlot (first key must use NUL separator)
    await vi.waitFor(() => expect(worker.posted.length).toBeGreaterThanOrEqual(2))
    const probeReq = worker.posted[1]
    expect(probeReq.op).toBe('readLegacyKeySlot')
    if (probeReq.op === 'readLegacyKeySlot') {
      expect(probeReq.dbName).toBe(`fluux-e2ee-${alice}`)
      expect(probeReq.storeName).toBe('kv')
      expect(probeReq.key).toBe('e2ee/openpgp\0private-key')
    }
    worker.emitMessage({ kind: 'response', id: probeReq.id, ok: true, result: legacyBytes })

    // 2. readLegacyKeySlot for actual payload
    await vi.waitFor(() => expect(worker.posted.length).toBeGreaterThanOrEqual(3))
    const readReq = worker.posted[2]
    expect(readReq.op).toBe('readLegacyKeySlot')
    worker.emitMessage({ kind: 'response', id: readReq.id, ok: true, result: legacyBytes })

    // 3. dispatch importSecretKey
    await vi.waitFor(() => expect(worker.posted.length).toBeGreaterThanOrEqual(4))
    const importReq = worker.posted[3]
    expect(importReq.op).toBe('dispatch')
    if (importReq.op === 'dispatch') {
      expect(importReq.command).toEqual({
        type: 'importSecretKey',
        account_jid: alice,
        armored: legacyArmored,
        passphrase: 'my-passphrase',
        as_secondary: false,
      })
    }
    // 4. Answer `getOpenPgpStatus` and subsequent secondary-key / trust-record legacy probes (`null`).
    const origPost = worker.postMessage.bind(worker)
    worker.postMessage = (message: unknown) => {
      origPost(message)
      const req = message as WorkerRpcRequest
      queueMicrotask(() => {
        if (req.op === 'readLegacyKeySlot') {
          worker.emitMessage({ kind: 'response', id: req.id, ok: true, result: null })
        } else if (req.op === 'dispatch') {
          worker.emitMessage({
            kind: 'response',
            id: req.id,
            ok: true,
            result: makeAccountSnapshot(alice).openpgp,
          })
        }
      })
    }
    worker.emitMessage({
      kind: 'response',
      id: importReq.id,
      ok: true,
      result: { fingerprint: 'E'.repeat(64) },
    })

    const migrated = await migrateP
    expect(migrated).toBe(true)
    wasmBridge.dispose()
  })

  it('rejects foreign UID keys in ambiguous _-colliding legacy IndexedDB slots while migrating verified own keys', async () => {
    const openpgp = await import('openpgp')
    // Generate real keys carrying exact `xmpp:` UIDs for colliding accounts `a_b@example.com` vs `a+b@example.com`.
    const acctA = await openpgp.generateKey({
      type: 'ecc',
      curve: 'curve25519Legacy',
      userIDs: [{ name: 'xmpp:a_b@example.com' }],
      format: 'armored',
    })
    const acctB = await openpgp.generateKey({
      type: 'ecc',
      curve: 'curve25519Legacy',
      userIDs: [{ name: 'xmpp:a+b@example.com' }],
      format: 'armored',
    })

    const accountB = 'a+b@example.com'
    let storedBytes: Uint8Array = new TextEncoder().encode(acctA.privateKey)
    const worker = new MockWorker()
    const origPost = worker.postMessage.bind(worker)
    worker.postMessage = (message: unknown) => {
      origPost(message)
      const req = message as WorkerRpcRequest
      queueMicrotask(() => {
        if (req.op === 'init') {
          worker.emitMessage({
            kind: 'response',
            id: req.id,
            ok: true,
            result: { version: '0.1.0', capabilities: ['openpgp-pqc', 'indexeddb'] },
          })
        } else if (req.op === 'readLegacyKeySlot') {
          const hit =
            req.dbName === 'fluux-e2ee-a_b@example.com' &&
            req.storeName === 'kv' &&
            req.key === 'e2ee/openpgp\0private-key'
          worker.emitMessage({
            kind: 'response',
            id: req.id,
            ok: true,
            result: hit ? storedBytes : null,
          })
        } else if (req.op === 'verifyExclusiveTskUid') {
          worker.emitMessage({
            kind: 'response',
            id: req.id,
            ok: false,
            code: 'unsupported_op',
            message: 'unsupported in mock worker',
          })
        } else if (req.op === 'dispatch') {
          worker.emitMessage({
            kind: 'response',
            id: req.id,
            ok: true,
            result:
              req.command.type === 'importSecretKey'
                ? { fingerprint: 'F'.repeat(64) }
                : {
                    ...makeAccountSnapshot(accountB).openpgp,
                    hasKey: false,
                    primaryKey: undefined,
                    isLocked: false,
                  },
          })
        }
      })
    }

    const wasmBridge = new WasmWorkerCoreBridge({ workerFactory: () => worker, requestTimeoutMs: 5_000 })
    await wasmBridge.init()

    const e2ee = new CoreBridgeE2EEAdapter({ bridge: wasmBridge, accountJid: accountB })
    const plugin = e2ee.getPlugin('openpgp')!

    // 1. Foreign `xmpp:a_b@example.com` key in colliding DB MUST be ignored for `a+b@example.com`
    const foreignProbe = await plugin.checkLegacyWebKeySlot()
    expect(foreignProbe.found).toBe(false)
    expect(await plugin.hasNoLocalKey()).toBe(true)
    expect(await plugin.migrateLegacyWebKeySlot('pw')).toBe(false)

    // 2. Genuine `xmpp:a+b@example.com` key in the same colliding DB MUST be detected & migrated
    storedBytes = new TextEncoder().encode(acctB.privateKey)
    const ownProbe = await plugin.checkLegacyWebKeySlot()
    expect(ownProbe.found).toBe(true)
    expect(ownProbe.dbName).toBe('fluux-e2ee-a_b@example.com')
    expect(await plugin.hasNoLocalKey()).toBe(false)
    expect(await plugin.migrateLegacyWebKeySlot('test-passphrase')).toBe(true)

    wasmBridge.dispose()
  })
})

describe('runtimeSingleton engine selection and snapshot hydration', () => {
  it('defaults off in Vitest, honors localStorage overrides, and hydrates injected bridge snapshot', async () => {
    expect(isRustCoreEnabled()).toBe(false)

    localStorage.setItem(CORE_ENGINE_STORAGE_KEY, 'rust')
    expect(isRustCoreEnabled()).toBe(true)

    localStorage.setItem(CORE_ENGINE_STORAGE_KEY, 'legacy')
    expect(isRustCoreEnabled()).toBe(false)

    setRustCoreEnabledForTesting(true)
    const mockBridge = new MockCoreBridge('tauri')
    mockBridge.snapshot = {
      generatedAtMs: 777,
      unreadTotal: 4,
      accounts: [makeAccountSnapshot('alice@example.com', { unreadTotal: 4 })],
    }
    setCoreBridgeSingleton(mockBridge)

    const snap = await initCoreBridge()
    expect(mockBridge.initCalls).toBe(1)
    expect(snap?.unreadTotal).toBe(4)
  })
})

describe('CoreBridge P0/P1/P2 parity regressions', () => {
  it('resolves XEP-0156 WebSocket discovery on Web/PWA and parses all custom server URL formats', async () => {
    const discoverOk = vi.fn(async () => 'wss://ws.jabber.fr:5281/xmpp-websocket')
    const discoveredCfg = await buildAccountConfig(
      { jid: 'alice@jabber.fr', password: 'pw', server: 'jabber.fr' },
      'wasm-worker',
      discoverOk,
    )
    expect(discoverOk).toHaveBeenCalledWith('jabber.fr', 5000)
    expect(discoveredCfg.wsUrl).toBe('wss://ws.jabber.fr:5281/xmpp-websocket')
    expect(discoveredCfg.transportMode).toBe('webSocket')

    const discoverEmpty = vi.fn(async () => null)
    const fallbackCfg = await buildAccountConfig(
      { jid: 'alice@example.org', password: 'pw', server: 'example.org', fallbackWebSocketUrl: 'wss://alt.example.org/xmpp' },
      'wasm-worker',
      discoverEmpty,
    )
    expect(fallbackCfg.wsUrl).toBe('wss://alt.example.org/xmpp')

    const defaultWsCfg = await buildAccountConfig(
      { jid: 'alice@selfhosted.net', password: 'pw', server: 'selfhosted.net' },
      'wasm-worker',
      discoverEmpty,
    )
    expect(defaultWsCfg.wsUrl).toBe('wss://selfhosted.net/xmpp-websocket')

    const explicitWsCfg = await buildAccountConfig(
      { jid: 'alice@example.org', password: 'pw', server: 'wss://direct.example.org/ws' },
      'wasm-worker',
      discoverOk,
    )
    expect(explicitWsCfg.wsUrl).toBe('wss://direct.example.org/ws')

    // Desktop custom server formats (P1-1)
    expect(parseServerAddress('tls://xmpp.custom.org:5223')).toEqual({
      kind: 'directTls',
      host: 'xmpp.custom.org',
      port: 5223,
    })
    expect(parseServerAddress('xmpp://xmpp.custom.org:5222')).toEqual({
      kind: 'startTls',
      host: 'xmpp.custom.org',
      port: 5222,
    })
    const tlsCfg = await buildAccountConfig(
      { jid: 'alice@example.com', password: 'pw', server: 'tls://xmpp.custom.org:5223' },
      'tauri',
    )
    expect(tlsCfg).toMatchObject({
      hostOverride: 'xmpp.custom.org',
      portOverride: 5223,
      transportMode: 'directTls',
    })

    const xmppCfg = await buildAccountConfig(
      { jid: 'alice@example.com', password: 'pw', server: 'xmpp://xmpp.custom.org:5222' },
      'tauri',
    )
    expect(xmppCfg).toMatchObject({
      hostOverride: 'xmpp.custom.org',
      portOverride: 5222,
      transportMode: 'startTls',
    })

    const hostPortCfg = await buildAccountConfig(
      { jid: 'alice@example.com', password: 'pw', server: 'chat.custom.org:5299' },
      'tauri',
    )
    expect(hostPortCfg).toMatchObject({
      hostOverride: 'chat.custom.org',
      portOverride: 5299,
      transportMode: 'auto',
    })

    const bareHostCfg = await buildAccountConfig(
      { jid: 'alice@example.com', password: 'pw', server: 'alt.example.com' },
      'tauri',
    )
    expect(bareHostCfg).toMatchObject({
      hostOverride: 'alt.example.com',
      transportMode: 'auto',
    })
  })

  it('gates OpenPGP encryption on plaintext contacts, isOpenpgpEnabled, forced plaintext, and roomRequiresOpenPgp', async () => {
    const alice = 'alice@example.com'
    const plaintextPeer = 'plain@example.com'
    const pgpPeer = 'pgp@example.com'
    const plainRoom = 'general@conference.example.com'
    const pgpRoom = 'secret@conference.example.com'

    const bridge = new MockCoreBridge('tauri')
    bridge.onCommand('discoverPeerKeys', () => [])
    bridge.onCommand('sendMessage', cmd => makeMessage(alice, (cmd as { to: string }).to, 'm-sent', { outgoing: true }))

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        conversations: [
          makeConversation(alice, plainRoom, { kind: 'groupchat' }),
          makeConversation(alice, pgpRoom, { kind: 'groupchat' }),
        ],
        peerKeys: {
          [pgpPeer]: [
            {
              peerJid: pgpPeer,
              fingerprint: 'B'.repeat(64),
              isActive: true,
              isPostQuantum: true,
              version: 6,
              primaryAlgorithm: 'ML-DSA-65+Ed25519',
              encryptionAlgorithms: ['ML-KEM-768+X25519'],
              standing: { trust: 'verified', used: true, allowedDecisions: ['untrusted'] },
            },
          ],
        },
      }),
    )

    // 1. OpenPGP disabled globally -> plaintext even for PGP peer
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(false, alice)
    await adapter.messages.sendMessage(pgpPeer, 'disabled')
    expect(bridge.dispatched.at(-1)).toMatchObject({ type: 'sendMessage', to: pgpPeer, encrypt: false })

    // 2. OpenPGP enabled -> plaintext contact stays plaintext; PGP peer encrypts
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, alice)
    await adapter.messages.sendMessage(plaintextPeer, 'hello plain')
    expect(bridge.dispatched.at(-1)).toMatchObject({ type: 'sendMessage', to: plaintextPeer, encrypt: false })

    await adapter.messages.sendMessage(pgpPeer, 'hello pgp')
    expect(bridge.dispatched.at(-1)).toMatchObject({ type: 'sendMessage', to: pgpPeer, encrypt: true })

    // 3. Forced plaintext override -> plaintext
    adapter.e2ee.setForcedPlaintext({ kind: 'direct', peer: pgpPeer }, true)
    await adapter.messages.sendMessage(pgpPeer, 'forced plain')
    expect(bridge.dispatched.at(-1)).toMatchObject({ type: 'sendMessage', to: pgpPeer, encrypt: false })

    // 4. Non-OpenPGP MUC room -> plaintext; room with roomRequiresOpenPgp -> encrypted
    await adapter.messages.sendMessage(plainRoom, 'room plain')
    expect(bridge.dispatched.at(-1)).toMatchObject({ type: 'sendMessage', to: plainRoom, is_groupchat: true, encrypt: false })

    setRoomRequiresOpenPgp(alice, pgpRoom, true)
    await adapter.messages.sendMessage(pgpRoom, 'room pgp')
    expect(bridge.dispatched.at(-1)).toMatchObject({ type: 'sendMessage', to: pgpRoom, is_groupchat: true, encrypt: true })

    // 5. Locked OpenPGP key MUST fail-closed (encrypt: true) for OpenPGP peers/rooms & failed
    // discovery, while still allowing plaintext-only contacts (encrypt: false)!
    adapter.e2ee.setForcedPlaintext({ kind: 'direct', peer: pgpPeer }, false)
    bridge.emit({
      type: 'openPgpStatusChanged',
      account_jid: alice,
      status: {
        hasKey: false,
        isLocked: true,
        lockedFingerprint: 'A'.repeat(64),
        secondaryKeys: [],
        trustVerdict: { status: 'sealed' },
        publishedOnServer: true,
        pqcPinnedPeers: [],
      },
    })
    await adapter.messages.sendMessage(plaintextPeer, 'locked plaintext peer still sends plain')
    expect(bridge.dispatched.at(-1)).toMatchObject({ type: 'sendMessage', to: plaintextPeer, encrypt: false })

    await adapter.messages.sendMessage(pgpPeer, 'locked 1:1 must not downgrade')
    expect(bridge.dispatched.at(-1)).toMatchObject({ type: 'sendMessage', to: pgpPeer, encrypt: true })

    bridge.onCommand('discoverPeerKeys', () => {
      throw new Error('network error probing peer keys')
    })
    await adapter.messages.sendMessage('unknown-peer@example.com', 'locked discovery failure must fail closed')
    expect(bridge.dispatched.at(-1)).toMatchObject({
      type: 'sendMessage',
      to: 'unknown-peer@example.com',
      encrypt: true,
    })

    await adapter.messages.sendMessage(pgpRoom, 'locked muc must not downgrade')
    expect(bridge.dispatched.at(-1)).toMatchObject({ type: 'sendMessage', to: pgpRoom, is_groupchat: true, encrypt: true })

    adapter.destroy()
  })

  it('syncs sdkStores chat/room read, archive, draft, and delete mutations back to Rust Core without re-entrancy loops', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const room = 'team@conference.example.com'

    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

    // Projecting from Core must NOT echo any commands back to Rust Core
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        conversations: [
          makeConversation(alice, bob, { unread_count: 3, draft_text: 'initial' }),
          makeConversation(alice, room, { kind: 'groupchat', unread_count: 2 }),
        ],
        recentMessages: {
          [bob]: [makeMessage(alice, bob, 'm1', { stanza_id: 'stanza-m1' })],
          [room]: [makeMessage(alice, room, 'rm1', { stanza_id: 'stanza-rm1', sender_nick: 'bob' })],
        },
      }),
    )
    expect(bridge.dispatched).toHaveLength(0)

    // Mark 1:1 chat read -> dispatches markConversationRead + markDisplayed
    adapter.sdkStores.chat.getState().markAsRead(bob)
    expect(bridge.dispatched).toContainEqual({
      type: 'markConversationRead',
      account_jid: alice,
      conversation_jid: bob,
    })
    expect(bridge.dispatched).toContainEqual({
      type: 'markDisplayed',
      account_jid: alice,
      conversation_jid: bob,
      stanza_id: 'stanza-m1',
      is_groupchat: false,
    })

    // Archive & unarchive
    adapter.sdkStores.chat.getState().archiveConversation(bob)
    expect(bridge.dispatched).toContainEqual({
      type: 'updateConversationPrefs',
      account_jid: alice,
      conversation_jid: bob,
      is_groupchat: false,
      pinned: null,
      muted: null,
      archived: true,
      notify_level: null,
    })
    adapter.sdkStores.chat.getState().unarchiveConversation(bob)
    expect(bridge.dispatched).toContainEqual({
      type: 'updateConversationPrefs',
      account_jid: alice,
      conversation_jid: bob,
      is_groupchat: false,
      pinned: null,
      muted: null,
      archived: false,
      notify_level: null,
    })

    // Draft change & clear (debounced to avoid IPC spam while typing)
    adapter.sdkStores.chat.getState().setDraft(bob, 'hello draft')
    await new Promise(resolve => setTimeout(resolve, 400))
    expect(bridge.dispatched).toContainEqual({
      type: 'setDraft',
      account_jid: alice,
      conversation_jid: bob,
      is_groupchat: false,
      draft_text: 'hello draft',
    })

    // Delete conversation
    adapter.sdkStores.chat.getState().deleteConversation(bob)
    expect(bridge.dispatched).toContainEqual({
      type: 'deleteConversation',
      account_jid: alice,
      conversation_jid: bob,
    })

    // Room read + draft
    adapter.sdkStores.room.getState().markAsRead(room)
    expect(bridge.dispatched).toContainEqual({
      type: 'markConversationRead',
      account_jid: alice,
      conversation_jid: room,
    })
    adapter.sdkStores.room.getState().setDraft(room, 'room draft')
    await new Promise(resolve => setTimeout(resolve, 400))
    expect(bridge.dispatched).toContainEqual({
      type: 'setDraft',
      account_jid: alice,
      conversation_jid: room,
      is_groupchat: true,
      draft_text: 'room draft',
    })

    adapter.destroy()
  })

  it('handles P0-6 runtime contracts: getLocalTimeOffset minutes, refreshLastActivity, queryRoomMAM, refreshHistory, poll, ignore, blocking, pepReaderFor, connectionActor, and createQuickChat', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const room = 'dev@conference.example.com'

    const bridge = new MockCoreBridge('tauri')
    bridge.onCommand('queryEntityTime', () => ({ tzo: '+08:00', utc: '2026-01-01T00:00:00Z' }))
    bridge.onCommand('queryLastActivity', () => ({ seconds: 120, status: 'Away' }))
    bridge.onCommand('sendPoll', () => ({ id: 'poll-42' }))
    bridge.onCommand('getIgnoredUsers', () => ['troll@example.com'])
    bridge.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [{ fingerprint: 'F'.repeat(64), version: 6, date: '2026-01-01T00:00:00Z' }],
      hasSecretKeyBackup: true,
      ownKeyConflict: null,
    }))

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        roster: [{ jid: bob, name: 'Bob', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null }],
        conversations: [makeConversation(alice, room, { kind: 'groupchat' })],
      }),
    )

    // 1. getLocalTimeOffset returns minutes number
    expect(parseTzoMinutes('+08:00')).toBe(480)
    expect(parseTzoMinutes('-05:30')).toBe(-330)
    expect(parseTzoMinutes('Z')).toBe(0)
    expect(parseTzoMinutes('invalid')).toBeNull()
    expect(await adapter.contacts.getLocalTimeOffset(bob)).toBe(480)

    // 2. refreshLastActivity updates roster lastSeen
    await adapter.contacts.refreshLastActivity(bob)
    expect(adapter.sdkStores.roster.getState().getContact(bob)?.lastSeen).toBeInstanceOf(Date)

    // 3. queryRoomMAM object form & positional form
    await adapter.messages.queryRoomMAM({ roomJid: room, before: 'cursor-1', max: 30 })
    const lastRoomMam = [...bridge.dispatched].reverse().find(c => c.type === 'fetchMam')
    expect(lastRoomMam).toMatchObject({
      type: 'fetchMam',
      archive_jid: room,
      before: 'cursor-1',
      max: 30,
    })

    // 4. refreshHistory object opts extracts numeric max
    await adapter.messages.refreshHistory(bob, { max: 25, stitchReadPointer: true })
    const lastDirectMam = [...bridge.dispatched].reverse().find(c => c.type === 'fetchMam')
    expect(lastDirectMam).toMatchObject({
      type: 'fetchMam',
      with: bob,
      max: 25,
    })

    // 5. poll.sendPoll extracts allowMultiple & poll.vote dispatches votePoll
    const pollId = await adapter.poll.sendPoll(room, 'Lunch?', ['Pizza', 'Sushi'], { allowMultiple: true })
    expect(pollId).toBe('poll-42')
    expect(bridge.dispatched.at(-1)).toMatchObject({
      type: 'sendPoll',
      multiple: true,
    })
    await adapter.poll.vote(room, pollId, '1️⃣', [])
    expect(bridge.dispatched.at(-1)).toMatchObject({
      type: 'votePoll',
      poll_id: 'poll-42',
      option_ids: ['1️⃣'],
    })

    // 6. ignore.removeIgnoredUsers with omitted 2nd argument does not crash
    await expect(adapter.ignore.removeIgnoredUsers(room)).resolves.toBeUndefined()

    // 7. blocking.blockJid / unblockJid accept string[]
    await adapter.blocking.blockJid(['spam1@example.com', 'spam2@example.com'])
    await adapter.blocking.unblockJid(['spam1@example.com'])
    expect(bridge.dispatched).toContainEqual({ type: 'blockJid', account_jid: alice, jid: 'spam2@example.com' })
    expect(bridge.dispatched).toContainEqual({ type: 'unblockJid', account_jid: alice, jid: 'spam1@example.com' })

    // 8. pepReaderFor symbol works with probeRemoteIdentityState
    const remoteState = await probeRemoteIdentityState(pepReaderFor(adapter.asXmppClient()), alice)
    expect(remoteState.hasServerIdentity).toBe(true)
    expect(remoteState.publishedFingerprints).toEqual(['F'.repeat(64)])
    expect(remoteState.backupMessage).not.toBeNull()

    // 9. connectionActor snapshot works cleanly for XmppConsole
    const actorSnap = adapter.connectionActor.getSnapshot()
    expect(actorSnap.value).toBe('connected')
    expect(actorSnap.context.smResumeViable).toBe(true)

    // 10. rooms.createQuickChat returns generated room JID (without creator username) and invites peers
    const quickRoom = await adapter.rooms.createQuickChat('Alice', 'Deploy Sync', [bob])
    expect(quickRoom).toMatch(/^quickchat-[a-z0-9]+@conference\.example\.com$/)
    expect(quickRoom).not.toContain('alice')
    expect(bridge.dispatched).toContainEqual(
      expect.objectContaining({ type: 'createRoom', room_jid: quickRoom, persistent: false }),
    )
    expect(bridge.dispatched).toContainEqual(
      expect.objectContaining({ type: 'inviteToRoom', room_jid: quickRoom, invitee_jid: bob }),
    )

    adapter.destroy()
  })

  it('sets webPassphraseSession lease on unlock (P0-7) and probes v2 + sanitized legacy IndexedDB databases with NUL key', async () => {
    const jid = 'alice+tag@example.com'
    const worker = new MockWorker()
    const wasmBridge = new WasmWorkerCoreBridge({ workerFactory: () => worker, requestTimeoutMs: 5_000 })

    const initP = wasmBridge.init()
    worker.emitMessage({
      kind: 'response',
      id: worker.posted[0].id,
      ok: true,
      result: { version: '0.1.0', capabilities: ['openpgp-pqc', 'indexeddb'] },
    })
    await initP

    const e2ee = new CoreBridgeE2EEAdapter({ bridge: wasmBridge, accountJid: jid })
    const plugin = e2ee.getPlugin('openpgp')!

    // Probe checks fluux-e2ee:v2:<jid> first for JIDs with sanitized characters, using NUL separator key
    const probeP = plugin.checkLegacyWebKeySlot()
    await vi.waitFor(() => expect(worker.posted.length).toBeGreaterThanOrEqual(2))
    const req1 = worker.posted[1]
    expect(req1.op).toBe('readLegacyKeySlot')
    if (req1.op === 'readLegacyKeySlot') {
      expect(req1.dbName).toBe(`fluux-e2ee:v2:${jid}`)
      expect(req1.storeName).toBe('kv')
      expect(req1.key).toBe('e2ee/openpgp\0private-key')
    }
    worker.emitMessage({ kind: 'response', id: req1.id, ok: true, result: new Uint8Array([1, 2, 3]) })
    const found = await probeP
    expect(found).toEqual({
      found: true,
      dbName: `fluux-e2ee:v2:${jid}`,
      storeName: 'kv',
      key: 'e2ee/openpgp\0private-key',
    })

    // Unlock sets webPassphraseSession lease so UnlockEncryptionDialog closes
    const mockBridge = new MockCoreBridge('wasm-worker')
    mockBridge.onCommand('unlockOpenPgp', () => makeAccountSnapshot(jid).openpgp)
    const e2ee2 = new CoreBridgeE2EEAdapter({ bridge: mockBridge, accountJid: jid })
    const expiresAt = Date.now() + 3_600_000
    await e2ee2.openpgpPlugin.unlock('correct-horse-battery', expiresAt)
    const lease = webPassphraseSession(jid).get()
    expect(lease?.passphrase).toBe('correct-horse-battery')
    expect(lease?.expiresAt).toBe(expiresAt)

    wasmBridge.dispose()
  })

  it('migrates legacy desktop localStorage OpenPGP trust records & seal once on connect (P0-8)', async () => {
    const alice = 'alice@example.com'
    const backend = new LocalStorageStorageBackend(alice)
    const enc = new TextEncoder()
    await backend.put('e2ee/openpgp\0trust-records', enc.encode('{"v":1,"peers":{}}'))
    await backend.put('e2ee/openpgp\0trust-seal', enc.encode('-----BEGIN PGP MESSAGE-----\nSEAL\n-----END PGP MESSAGE-----'))
    await backend.put('e2ee/openpgp\0trust-seal-written', enc.encode('1'))

    // First attempt fails -> must NOT set migration marker
    const failingBridge = new MockCoreBridge('tauri')
    failingBridge.onCommand('importLegacyTrustState', () => {
      throw new Error('temporary sqlite busy')
    })
    const adapter1 = new CoreBridgeClientAdapter({ bridge: failingBridge, accountJid: alice })
    await adapter1.connect({ jid: alice, password: 'pw', server: 'example.com' })
    expect(localStorage.getItem(`yakyu-core-trust-migrated:${alice}`)).toBeNull()
    adapter1.destroy()

    // Second attempt succeeds -> dispatches exact payload & sets migration marker
    const okBridge = new MockCoreBridge('tauri')
    const adapter2 = new CoreBridgeClientAdapter({ bridge: okBridge, accountJid: alice })
    await adapter2.connect({ jid: alice, password: 'pw', server: 'example.com' })
    expect(okBridge.dispatched).toContainEqual({
      type: 'importLegacyTrustState',
      account_jid: alice,
      trust_records_json: '{"v":1,"peers":{}}',
      trust_seal_json: '-----BEGIN PGP MESSAGE-----\nSEAL\n-----END PGP MESSAGE-----',
      trust_seal_written: true,
    })
    expect(localStorage.getItem(`yakyu-core-trust-migrated:${alice}`)).toBe('1')

    // Third connect -> already migrated, does NOT re-dispatch importLegacyTrustState
    const thirdBridge = new MockCoreBridge('tauri')
    const adapter3 = new CoreBridgeClientAdapter({ bridge: thirdBridge, accountJid: alice })
    await adapter3.connect({ jid: alice, password: 'pw', server: 'example.com' })
    expect(thirdBridge.dispatched.filter(c => c.type === 'importLegacyTrustState')).toHaveLength(0)

    adapter2.destroy()
    adapter3.destroy()
  })

  it('purges Rust Core account stores on clearAccountLocalData, clearLocalData(allAccounts), and logout disconnect', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const bridge = new MockCoreBridge('tauri')
    bridge.snapshot = {
      generatedAtMs: 2_000,
      unreadTotal: 0,
      accounts: [makeAccountSnapshot(alice), makeAccountSnapshot(bob)],
    }
    setCoreBridgeSingleton(bridge)

    // Logout keeping data removes account from resident Rust runtime without purging
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
    await adapter.disconnect({ invalidateFastToken: true })
    expect(bridge.dispatched).toContainEqual({
      type: 'removeAccount',
      account_jid: alice,
      purge_data: false,
      preserve_openpgp_keys: true,
      invalidate_fast_token: true,
    })

    // Account-scoped clearAccountLocalData initializes bridge and purges SQLite/IndexedDB
    bridge.dispatched.length = 0
    bridge.initCalls = 0
    await clearAccountLocalData(alice)
    expect(bridge.initCalls).toBeGreaterThanOrEqual(1)
    expect(bridge.dispatched).toContainEqual({
      type: 'removeAccount',
      account_jid: alice,
      purge_data: true,
      preserve_openpgp_keys: true,
    })

    // Full clearLocalData({ allAccounts: true }) purges every account in Rust Core snapshot
    bridge.dispatched.length = 0
    await clearLocalData({ allAccounts: true })
    expect(bridge.dispatched).toContainEqual({
      type: 'removeAccount',
      account_jid: alice,
      purge_data: true,
      preserve_openpgp_keys: true,
    })
    expect(bridge.dispatched).toContainEqual({
      type: 'removeAccount',
      account_jid: bob,
      purge_data: true,
      preserve_openpgp_keys: true,
    })

    adapter.destroy()
  })

  it('fixes Round-2 P0/P1 contracts: accountScope binding, CSI windowVisible isolation, resendMessage, sendLinkPreview unwrap, locate/preview/context, search, encrypted thumbnails, multi-room ignores, saved messages sync, and push registrar', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const roomA = 'alpha@conference.example.com'
    const roomB = 'beta@conference.example.com'

    const bridge = new MockCoreBridge('tauri')
    bridge.snapshot = {
      generatedAtMs: 20_000,
      unreadTotal: 0,
      accounts: [
        makeAccountSnapshot(alice, {
          conversations: [
            makeConversation(alice, bob),
            makeConversation(alice, roomA, { kind: 'groupchat', occupantCount: 2 }),
            makeConversation(alice, roomB, { kind: 'groupchat' }),
          ],
          recentMessages: {
            [bob]: [makeMessage(alice, bob, 'chat-1', { stanza_id: 's-chat-1', body: 'Hello search world' })],
            [roomA]: [makeMessage(alice, roomA, 'room-1', { stanza_id: 's-room-1', sender_nick: 'bob', body: 'Room note' })],
          },
        }),
      ],
    }
    bridge.onCommand('sendMessage', () => makeMessage(alice, bob, 'resent-1', { outgoing: true }))
    bridge.onCommand('searchMessages', cmd => {
      const c = cmd as { conversation_jid?: string | null }
      if (c.conversation_jid === roomA) {
        return [makeMessage(alice, roomA, 'room-1', { stanza_id: 's-room-1', sender_nick: 'bob', body: 'Room note' })]
      }
      return [makeMessage(alice, bob, 'chat-1', { stanza_id: 's-chat-1', body: 'Hello search world' })]
    })
    bridge.onCommand('listSavedMessages', () => [
      {
        itemId: 'saved-1',
        stamp: '2026-01-01T12:00:00Z',
        from: bob,
        to: alice,
        body: 'Remember this!',
        messageId: 'chat-1',
        encrypted: false,
        sealed: false,
      },
    ])
    bridge.onCommand('getIgnoredUsers', () => ['troll@example.com'])

    // P0-1: Draft adapter starts with null accountScope, then binds on connect()
    const adapter = new CoreBridgeClientAdapter({ bridge })
    expect(adapter.sdkStores.captureAccountScope().jid).toBeNull()
    await adapter.connect({ jid: alice, password: 'pw', server: 'example.com' })
    expect(adapter.getAccountScope().getJid()).toBe(alice)
    expect(adapter.sdkStores.captureAccountScope().jid).toBe(alice)

    // P0-2: setClientState must NOT clobber windowVisible
    adapter.sdkStores.connection.getState().setWindowVisible(false)
    adapter.setClientState('active')
    expect(adapter.sdkStores.connection.getState().windowVisible).toBe(false)
    adapter.sdkStores.connection.getState().setWindowVisible(true)
    adapter.setClientState('inactive')
    expect(adapter.sdkStores.connection.getState().windowVisible).toBe(true)

    // P0-3 & P1-1 & R40: resendMessage rejects encrypted attachment when E2EE is inactive,
    // and encodes encrypted thumbnail aesgcm:// when E2EE is active.
    const iv = new Uint8Array(12).fill(0x11)
    const key = new Uint8Array(32).fill(0x22)
    const thumbIv = new Uint8Array(12).fill(0x33)
    const thumbKey = new Uint8Array(32).fill(0x44)
    const encryptedAttachment = {
      url: 'https://upload.example.com/file.bin',
      mediaType: 'image/png',
      encryption: { cipher: 'aes-256-gcm' as const, iv, key },
      thumbnail: {
        uri: 'https://upload.example.com/thumb.jpg',
        mediaType: 'image/jpeg',
        width: 100,
        height: 100,
        encryption: { cipher: 'aes-256-gcm' as const, iv: thumbIv, key: thumbKey },
      },
    }
    // Without active E2EE, resendMessage MUST fail closed with E2EEEncryptionRequiredError.
    await expect(
      adapter.messages.resendMessage(bob, 'Retry body', 'old-id', encryptedAttachment, undefined, undefined, false),
    ).rejects.toBeInstanceOf(E2EEEncryptionRequiredError)

    // Enable OpenPGP + active peer key for Bob so resendMessage encrypts.
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, alice)
    bridge.emit({
      type: 'openPgpStatusChanged',
      account_jid: alice,
      status: {
        hasKey: true,
        isLocked: false,
        recoveryNeeded: false,
        keychainBacked: true,
        publishedOnServer: true,
        pqcPinnedPeers: [],
        primaryKey: {
          fingerprint: 'A'.repeat(64),
          publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST\n-----END PGP PUBLIC KEY BLOCK-----',
          version: 6,
          isPostQuantum: true,
          keychainBacked: true,
          primaryAlgorithm: 'MlDsa87Ed448',
          encryptionAlgorithms: ['MlKem1024X448'],
          componentFingerprints: ['A'.repeat(64)],
          hasEncryptionSubkey: true,
          createdAt: '2026-01-01T00:00:00Z',
        },
        secondaryKeys: [],
        trustVerdict: { status: 'sealed' },
        ownKeyConflict: null,
      },
    })
    bridge.emit({
      type: 'peerKeysUpdated',
      account_jid: alice,
      peer_jid: bob,
      keys: [
        {
          peerJid: bob,
          fingerprint: 'B'.repeat(64),
          version: 6,
          isPostQuantum: true,
          isActive: true,
          primaryAlgorithm: 'MlDsa87Ed448',
          encryptionAlgorithms: ['MlKem1024X448'],
          createdAt: '2026-01-01T00:00:00Z',
          standing: {
            used: true,
            trust: 'verified',
            allowedDecisions: ['untrusted'],
          },
        },
      ],
    })

    const resentId = await adapter.messages.resendMessage(
      bob,
      'Retry body',
      'old-id',
      encryptedAttachment,
      undefined,
      undefined,
      true,
    )
    expect(resentId).toBe('resent-1')
    const sendCmd = [...bridge.dispatched].reverse().find(c => c.type === 'sendMessage') as
      | { encrypt?: boolean; attachments?: Array<{ thumbnail_url: string | null; aesgcm_url: string | null }> }
      | undefined
    expect(sendCmd?.encrypt).toBe(true)
    expect(sendCmd?.attachments?.[0]?.thumbnail_url).toBe(
      `aesgcm://upload.example.com/thumb.jpg#${'33'.repeat(12)}${'44'.repeat(32)}`,
    )
    // Turn OpenPGP back off for subsequent plaintext assertions in this test.
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(false, alice)
    // Round-trip back via mapAttachmentRecord
    const restoredAtt = mapAttachmentRecord({
      url: 'https://upload.example.com/file.bin',
      media_type: 'image/png',
      name: null,
      size: null,
      width: 100,
      height: 100,
      thumbnail_url: sendCmd!.attachments![0].thumbnail_url,
      aesgcm_url: sendCmd!.attachments![0].aesgcm_url,
      hashes: [],
    })
    expect(restoredAtt?.thumbnail?.uri).toBe('https://upload.example.com/thumb.jpg')
    expect(restoredAtt?.thumbnail?.encryption?.iv).toEqual(thumbIv)
    expect(restoredAtt?.thumbnail?.encryption?.key).toEqual(thumbKey)

    // P0-4: sendLinkPreview unwraps targetId object
    await adapter.messages.sendLinkPreview(
      bob,
      { id: 'local-1', originId: 'orig-99', stanzaId: 'stanza-99' },
      { url: 'https://example.com', title: 'Example' },
    )
    expect(bridge.dispatched.at(-1)).toMatchObject({
      type: 'sendLinkPreview',
      target_id: 'orig-99',
    })

    // P0-5: fetchContextAround, locateChatMessage, locateRoomMessage, readRoomMessagePreview, resolveRoomMessagePreviewTarget
    const ctx = await adapter.messages.fetchContextAround(bob, '2026-01-01T00:00:00Z', 20)
    expect(ctx).toHaveProperty('messages')
    expect(ctx).toHaveProperty('complete')

    const foundChat = await adapter.messages.locateChatMessage(bob, { stanzaId: 's-chat-1' })
    expect(foundChat.kind).toBe('found')
    const absentChat = await adapter.messages.locateChatMessage(bob, { stanzaId: 'does-not-exist' })
    expect(['absent', 'unknown']).toContain(absentChat.kind)

    const foundRoom = await adapter.messages.locateRoomMessage(roomA, 's-room-1')
    expect(foundRoom.kind).toBe('found')
    const preview = await adapter.messages.readRoomMessagePreview(roomA, 's-room-1')
    expect(preview.kind).toBe('found')
    if (foundRoom.kind === 'found') {
      const target = await adapter.messages.resolveRoomMessagePreviewTarget(foundRoom.message, 's-room-1')
      expect(target.kind).toBe('found')
    }

    // P0-6: searchMessages (object form), searchRoomMessages, searchConversationHistory
    const chatSearch = await adapter.messages.searchMessages({ query: 'search', with: bob, max: 20 })
    expect(!Array.isArray(chatSearch) && chatSearch.messages).toHaveLength(1)
    const roomSearch = await adapter.messages.searchRoomMessages({ query: 'Room', roomJid: roomA, max: 20 })
    expect(roomSearch.messages).toHaveLength(1)
    const convSearch = await adapter.messages.searchConversationHistory({ query: 'search', with: bob })
    expect(convSearch.messages).toHaveLength(1)

    // P1-3: Multi-room ignore list union (clearing roomA preserves roomB)
    await adapter.ignore.setIgnoredUsers(roomA, [{ identifier: 'troll-a@example.com', jid: 'troll-a@example.com' }])
    await adapter.ignore.setIgnoredUsers(roomB, [{ identifier: 'troll-b@example.com', jid: 'troll-b@example.com' }])
    expect(bridge.dispatched.at(-1)).toMatchObject({
      type: 'setIgnoredUsers',
      jids: expect.arrayContaining(['troll-a@example.com', 'troll-b@example.com']),
    })
    await adapter.ignore.removeIgnoredUsers(roomA)
    expect(bridge.dispatched.at(-1)).toEqual({
      type: 'setIgnoredUsers',
      account_jid: alice,
      jids: ['troll-b@example.com'],
    })

    // P1-5: Saved messages hydrated from Core + reverse sync on save/remove
    await vi.waitFor(() => {
      expect(adapter.sdkStores.saved.getState().entries['saved-1']?.text).toBe('Remember this!')
    })
    adapter.sdkStores.saved.getState().save({
      id: 'saved-2',
      conversationJid: bob,
      type: 'chat',
      from: bob,
      text: 'Bookmark me',
      savedAt: Date.now(),
      messageId: 'chat-2',
    })
    await vi.waitFor(() => {
      expect(bridge.dispatched).toContainEqual(
        expect.objectContaining({
          type: 'saveMessage',
          account_jid: alice,
          conversation_jid: bob,
          body: 'Bookmark me',
        }),
      )
    })
    adapter.sdkStores.saved.getState().remove('saved-1')
    await vi.waitFor(() => {
      expect(bridge.dispatched).toContainEqual({
        type: 'removeSavedMessage',
        account_jid: alice,
        item_id: 'saved-1',
      })
    })

    // P1-9: PushRegistrar enable/disable/registerDevice (real IQ round-trip)
    bridge.onCommand('sendRawIq', (cmd) => {
      const xml = String((cmd as { iq_xml?: string }).iq_xml ?? '')
      if (xml.includes('register-push-apns')) {
        return (
          '<iq type="result" from="push.example.com" id="reg1">' +
          '<command xmlns="http://jabber.org/protocol/commands" node="register-push-apns" status="completed">' +
          '<x xmlns="jabber:x:data" type="result">' +
          '<field var="jid"><value>push.example.com</value></field>' +
          '<field var="node"><value>node-123</value></field>' +
          '<field var="secret"><value>sec-456</value></field>' +
          '</x></command></iq>'
        )
      }
      return '<iq type="result" id="ok"/>'
    })
    const reg = await adapter.push.registerDevice({
      appServer: 'push.example.com',
      command: 'register-push-apns',
      deviceId: 'dev-1',
      token: 'tok-1',
    })
    expect(reg).toEqual({ jid: 'push.example.com', node: 'node-123', secret: 'sec-456' })
    await expect(adapter.push.enable(reg)).resolves.toBeUndefined()
    await expect(adapter.push.disable(reg)).resolves.toBeUndefined()

    // Ensure mapSavedMessageItem helper is exported cleanly
    const mappedSaved = mapSavedMessageItem(
      { itemId: 's9', stamp: '2026-01-01T00:00:00Z', from: roomA + '/bob', body: 'hi', encrypted: false, sealed: false },
      alice,
      adapter.sdkStores,
    )
    expect(mappedSaved.type).toBe('groupchat')

    adapter.destroy()
  })

  it('covers Round-3 convergence fixes (P0-1, P0-2, P1-3, P1-5, P1-6, P2-7, P2-8)', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const roomA = 'dev@muc.example.com'
    const bridge = new MockCoreBridge()
    bridge.snapshot = {
      generatedAtMs: 1,
      unreadTotal: 0,
      accounts: [
        makeAccountSnapshot(alice, {
          conversations: [
            makeConversation(alice, bob),
            makeConversation(alice, roomA, { kind: 'groupchat', occupantCount: 2 }),
          ],
          openpgp: {
            hasKey: false,
            primaryKey: undefined,
            secondaryKeys: [],
            trustVerdict: { status: 'uninitialized' },
            publishedOnServer: false,
            pqcPinnedPeers: [],
            isLocked: false,
            ownKeyConflict: null,
            keychainBacked: false,
          },
        }),
      ],
    }

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

    // P0-1: shellClient live setupBindings() listeners are detached immediately on construction
    const shellInternal = (
      adapter as unknown as {
        shellClient: {
          cleanupFunctions?: unknown[]
          stopRoomReadReconnect?: unknown
        }
      }
    ).shellClient
    expect(shellInternal.cleanupFunctions).toEqual([])
    expect(shellInternal.stopRoomReadReconnect).toBeUndefined()
    expect(adapter.getAccountScope().getJid()).toBe(alice)

    adapter.hydrateFromSnapshot(bridge.snapshot.accounts[0])

    // P0-2: unlock() localOnly throws without key, restoreBackup & first-time setup emit e2ee:key-unlocked ONCE
    // AND set webPassphraseSession BEFORE emitting e2ee:key-unlocked!
    let unlockedEvents = 0
    const seenPassphrasesOnUnlock: Array<string | undefined> = []
    adapter.subscribe('e2ee:key-unlocked', () => {
      unlockedEvents += 1
      seenPassphrasesOnUnlock.push(webPassphraseSession(alice).get()?.passphrase)
    })

    // localOnly: true must reject when no local key exists
    await expect(
      adapter.e2ee.openpgpPlugin.unlock('secret-pass', null, true),
    ).rejects.toThrow(/No local OpenPGP key/i)
    expect(unlockedEvents).toBe(0)

    // Interactive unlock with remote backup present -> restoreBackup + single key-unlocked event
    const r3UnlockedStatus = {
      hasKey: true,
      primaryKey: undefined,
      secondaryKeys: [],
      trustVerdict: { status: 'sealed' as const },
      publishedOnServer: true,
      pqcPinnedPeers: [],
      isLocked: false,
      ownKeyConflict: null,
      keychainBacked: false,
    }
    let r3Status: typeof r3UnlockedStatus | typeof bridge.snapshot.accounts[0]['openpgp'] =
      bridge.snapshot.accounts[0].openpgp
    bridge.onCommand('getOpenPgpStatus', () => r3Status)
    bridge.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [],
      hasSecretKeyBackup: true,
      ownKeyConflict: null,
    }))
    bridge.onCommand('restoreBackup', () => {
      r3Status = r3UnlockedStatus
      return { fingerprint: 'FP-RESTORED' }
    })
    const restored = await adapter.e2ee.openpgpPlugin.unlock('secret-pass', Date.now() + 60_000, false)
    expect(restored).toEqual({ recovered: true })
    expect(unlockedEvents).toBe(1)
    expect(seenPassphrasesOnUnlock).toEqual(['secret-pass'])

    // Reset to !hasKey && !isLocked and test first-time setup (no remote backup -> generateOrUpgradeKey + single emit)
    const noKeyStatusR3 = {
      hasKey: false,
      primaryKey: undefined,
      secondaryKeys: [],
      trustVerdict: { status: 'uninitialized' as const },
      publishedOnServer: false,
      pqcPinnedPeers: [],
      isLocked: false,
      ownKeyConflict: null,
      keychainBacked: false,
    }
    bridge.onCommand('getOpenPgpStatus', () => noKeyStatusR3)
    bridge.emit({
      type: 'openPgpStatusChanged',
      account_jid: alice,
      status: noKeyStatusR3,
    })
    bridge.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [],
      hasSecretKeyBackup: false,
      ownKeyConflict: null,
    }))
    bridge.onCommand('generateOrUpgradeKey', () => ({
      fingerprint: 'FP-NEW',
      createdAt: '2026-01-01T00:00:00Z',
      componentFingerprints: ['FP-NEW'],
      keychainBacked: false,
      version: 6,
      primaryAlgorithm: 'Ed25519',
      encryptionAlgorithms: ['ML-KEM-768'],
      isPostQuantum: true,
      hasEncryptionSubkey: true,
      publicArmored: '',
    }))
    const generated = await adapter.e2ee.openpgpPlugin.unlock('new-pass', null, false)
    expect(generated).toEqual({ recovered: false })
    expect(unlockedEvents).toBe(2)
    expect(seenPassphrasesOnUnlock).toEqual(['secret-pass', 'new-pass'])

    // P1-3: Incoming message on active focused conversation at live edge immediately clears Rust Core unread_count
    adapter.sdkStores.connection.getState().setWindowVisible(true)
    adapter.sdkStores.chat.getState().setActiveConversation(bob)
    const viewportKey = { kind: 'chat' as const, entityId: bob, accountScope: alice }
    reportViewport(viewportKey, currentViewportGeneration(viewportKey), 'at-edge')
    bridge.dispatched.length = 0
    bridge.emit({
      type: 'messageReceived',
      account_jid: alice,
      message: makeMessage(alice, bob, 'live-1', {
        stanza_id: 'stanza-live-1',
        outgoing: false,
        body: 'Hey while you are looking!',
      }),
    })
    expect(bridge.dispatched).toContainEqual({
      type: 'markConversationRead',
      account_jid: alice,
      conversation_jid: bob,
    })
    expect(bridge.dispatched).toContainEqual({
      type: 'markDisplayed',
      account_jid: alice,
      conversation_jid: bob,
      stanza_id: 'stanza-live-1',
      is_groupchat: false,
    })

    // P1-5: savedStore.reid syncs Rust Core's returned itemId
    const savedOnServer: Array<Record<string, unknown>> = []
    bridge.onCommand('listSavedMessages', () => savedOnServer)
    bridge.onCommand('saveMessage', () => {
      const item = {
        itemId: 'rust-canonical-id-99',
        stamp: '2026-01-01T12:00:00Z',
        from: bob,
        to: alice,
        body: 'Saved via Core',
        messageId: 'live-1',
        encrypted: false,
        sealed: false,
      }
      savedOnServer.push(item)
      return item
    })
    adapter.sdkStores.saved.getState().save({
      id: 'client-temp-id-1',
      conversationJid: bob,
      type: 'chat',
      from: bob,
      text: 'Saved via Core',
      savedAt: Date.now(),
      messageId: 'live-1',
    })
    await vi.waitFor(() => {
      const savedState = adapter.sdkStores.saved.getState()
      expect(savedState.entries['rust-canonical-id-99']?.text).toBe('Saved via Core')
      expect(savedState.entries['client-temp-id-1']).toBeUndefined()
      expect(savedState.pending['rust-canonical-id-99']).toBeUndefined()
      expect(savedState.remote['rust-canonical-id-99']).toBe(true)
    })

    // P1-6: Retracted messages -> absent; resolveRoomMessagePreviewTarget non-match -> absent;
    // fetchContextAround never claims complete: true from SQLite slice
    adapter.sdkStores.chat.getState().addMessage(
      {
        type: 'chat',
        id: 'retracted-1',
        stanzaId: 's-retracted-1',
        originId: 'orig-retracted-1',
        conversationId: bob,
        from: bob,
        body: '',
        timestamp: new Date(2000),
        isOutgoing: false,
        isRetracted: true,
      },
      { isLiveArrival: false },
    )
    const retractedRes = await adapter.messages.locateChatMessage(bob, { stanzaId: 's-retracted-1' })
    expect(retractedRes).toEqual({ kind: 'absent' })

    const mismatchTarget = await adapter.messages.resolveRoomMessagePreviewTarget(
      {
        type: 'groupchat',
        id: 'room-msg-1',
        stanzaId: 'stanza-room-1',
        originId: 'orig-room-1',
        occupantId: undefined,
        roomJid: roomA,
        nick: 'bob',
        from: `${roomA}/bob`,
        body: 'hi',
        timestamp: new Date(2000),
        isOutgoing: false,
        isPrivate: false,
      },
      'unrelated-stanza-id',
    )
    expect(mismatchTarget).toEqual({ kind: 'absent' })

    // Local SQLite slice must not claim complete: true when MAM is empty
    bridge.onCommand('loadMessages', () => [
      makeMessage(alice, bob, 'sql-1', { timestamp_ms: 1000, body: 'cached' }),
    ])
    bridge.onCommand('fetchMam', () => ({ messages: [], complete: true }))
    const ctxAround = await adapter.messages.fetchContextAround(bob, new Date(1000).toISOString(), 20)
    expect(ctxAround.messages).toHaveLength(1)
    expect(ctxAround.complete).toBe(false)

    // P2-8: global searchMessages filters out MUC room rows
    bridge.onCommand('searchMessages', () => [
      makeMessage(alice, bob, 'dm-hit', { body: 'match in dm' }),
      makeMessage(alice, roomA, 'muc-hit', { sender_nick: 'bob', body: 'match in room' }),
    ])
    const globalSearch = await adapter.messages.searchMessages({ query: 'match' })
    expect(!Array.isArray(globalSearch) && globalSearch.messages.map(m => m.id)).toEqual(['dm-hit'])

    // P2-7: non-aesgcm thumbnail URL is preserved untouched
    const plainThumb = mapAttachmentRecord({
      url: 'https://upload.example.com/a.png',
      media_type: 'image/png',
      name: null,
      size: null,
      width: 10,
      height: 10,
      thumbnail_url: 'https://upload.example.com/thumb.jpg#1234',
      aesgcm_url: null,
      hashes: [],
    })
    expect(plainThumb?.thumbnail?.uri).toBe('https://upload.example.com/thumb.jpg#1234')
    expect(plainThumb?.thumbnail?.encryption).toBeUndefined()

    adapter.destroy()
  })

  it('fixes Round-4 P0/P1/P2 OpenPGP unlock, locked local key, event-during-dispatch dedupe, passphrase forwarding, and recovery guardrails', async () => {
    const alice = 'alice-r4@example.com'
    const bridge = new MockCoreBridge('wasm-worker')
    const lockedStatus = {
      hasKey: false,
      primaryKey: undefined,
      lockedFingerprint: 'LOCKEDFP1234567890ABCDEF',
      secondaryKeys: [],
      trustVerdict: { status: 'uninitialized' as const },
      publishedOnServer: true,
      pqcPinnedPeers: [],
      isLocked: true,
      ownKeyConflict: null,
      keychainBacked: false,
    }
    const unlockedStatus = {
      hasKey: true,
      primaryKey: {
        fingerprint: 'LOCKEDFP1234567890ABCDEF',
        publicArmored: '',
        keychainBacked: false,
        createdAt: '2026-01-01T00:00:00Z',
        componentFingerprints: ['LOCKEDFP1234567890ABCDEF'],
        version: 6,
        primaryAlgorithm: 'Ed25519',
        encryptionAlgorithms: ['ML-KEM-768'],
        isPostQuantum: true,
        hasEncryptionSubkey: true,
      },
      secondaryKeys: [],
      trustVerdict: { status: 'sealed' as const },
      publishedOnServer: true,
      pqcPinnedPeers: [],
      isLocked: false,
      ownKeyConflict: null,
      keychainBacked: false,
    }

    bridge.snapshot = {
      generatedAtMs: 1,
      unreadTotal: 0,
      accounts: [makeAccountSnapshot(alice, { openpgp: lockedStatus })],
    }

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
    adapter.hydrateFromSnapshot(bridge.snapshot.accounts[0])

    // P0-1 & P2-3: locked local key (`hasKey: false, isLocked: true`)
    expect(adapter.e2ee.openpgpPlugin.isKeyRecoveryNeeded()).toBe(false)
    await expect(adapter.e2ee.openpgpPlugin.hasNoLocalKey()).resolves.toBe(false)
    await expect(adapter.e2ee.openpgpPlugin.getLocalFingerprint()).resolves.toBe(
      'LOCKEDFP1234567890ABCDEF',
    )

    let unlockedCount = 0
    const passphrasesAtEmit: Array<string | undefined> = []
    adapter.subscribe('e2ee:key-unlocked', () => {
      unlockedCount += 1
      passphrasesAtEmit.push(webPassphraseSession(alice).get()?.passphrase)
    })

    // P0-2: Real Rust Core emits OpenPgpStatusChanged synchronously DURING dispatch!
    bridge.onCommand('unlockOpenPgp', () => {
      bridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: unlockedStatus })
      return unlockedStatus
    })

    // P0-1: localOnly: true on locked local key must call unlockOpenPgp (NOT throw 'No local OpenPGP key')
    webPassphraseSession(alice).clear()
    await expect(adapter.e2ee.openpgpPlugin.unlock('pass-silent', null, true)).resolves.toEqual({
      recovered: false,
    })
    expect(unlockedCount).toBe(1)
    expect(passphrasesAtEmit).toEqual(['pass-silent'])
    expect(bridge.dispatched.filter(c => c.type === 'unlockOpenPgp')).toHaveLength(1)
    expect(bridge.dispatched.filter(c => c.type === 'generateOrUpgradeKey')).toHaveLength(0)

    // P0-1: localOnly: false on locked local key must also call unlockOpenPgp (NOT generateOrUpgradeKey)
    bridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: lockedStatus })
    webPassphraseSession(alice).clear()
    await expect(adapter.e2ee.openpgpPlugin.unlock('pass-interactive', null, false)).resolves.toEqual({
      recovered: false,
    })
    expect(unlockedCount).toBe(2)
    expect(passphrasesAtEmit).toEqual(['pass-silent', 'pass-interactive'])
    expect(bridge.dispatched.filter(c => c.type === 'unlockOpenPgp')).toHaveLength(2)
    expect(bridge.dispatched.filter(c => c.type === 'generateOrUpgradeKey')).toHaveLength(0)

    // P0-2 on restoreBackup (emits OpenPgpStatusChanged synchronously during dispatch)
    const noLocalKeyStatus = { ...lockedStatus, hasKey: false, isLocked: false, lockedFingerprint: undefined }
    let currentBackendStatus: typeof unlockedStatus | typeof noLocalKeyStatus = noLocalKeyStatus
    bridge.onCommand('getOpenPgpStatus', () => currentBackendStatus)
    bridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: noLocalKeyStatus })
    bridge.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [{ fingerprint: 'SERVER-FP', version: 6 }],
      hasSecretKeyBackup: true,
      ownKeyConflict: null,
    }))
    bridge.onCommand('restoreBackup', () => {
      currentBackendStatus = unlockedStatus
      bridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: unlockedStatus })
      return { fingerprint: 'SERVER-FP' }
    })
    webPassphraseSession(alice).clear()
    await expect(adapter.e2ee.openpgpPlugin.unlock('pass-restore', null, false)).resolves.toEqual({
      recovered: true,
    })
    expect(unlockedCount).toBe(3)
    expect(passphrasesAtEmit).toEqual(['pass-silent', 'pass-interactive', 'pass-restore'])

    // P1-1: Server has published public keys WITHOUT PEP backup -> throws NoRecoveryAvailableError, never forks identity!
    currentBackendStatus = noLocalKeyStatus
    bridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: noLocalKeyStatus })
    bridge.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [{ fingerprint: 'EXISTING-SERVER-FP', version: 6 }],
      hasSecretKeyBackup: false,
      ownKeyConflict: null,
    }))
    await expect(adapter.e2ee.openpgpPlugin.unlock('pass-nofork', null, false)).rejects.toBeInstanceOf(
      NoRecoveryAvailableError,
    )
    expect(bridge.dispatched.filter(c => c.type === 'generateOrUpgradeKey')).toHaveLength(0)

    // P0-3 & P0-2: First-time setup (no local key, no backup, no server keys) passes passphrase to generateOrUpgradeKey
    // and emits e2ee:key-unlocked strictly once AFTER webPassphraseSession.set()!
    bridge.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [],
      hasSecretKeyBackup: false,
      ownKeyConflict: null,
    }))
    bridge.onCommand('generateOrUpgradeKey', () => {
      currentBackendStatus = unlockedStatus
      bridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: unlockedStatus })
      return unlockedStatus.primaryKey
    })
    webPassphraseSession(alice).clear()
    await expect(adapter.e2ee.openpgpPlugin.unlock('first-setup-pass', null, false)).resolves.toEqual({
      recovered: false,
    })
    const genCmd = bridge.dispatched.find(c => c.type === 'generateOrUpgradeKey') as
      | { type: 'generateOrUpgradeKey'; passphrase?: string }
      | undefined
    expect(genCmd?.passphrase).toBe('first-setup-pass')
    expect(unlockedCount).toBe(4)
    expect(passphrasesAtEmit).toEqual([
      'pass-silent',
      'pass-interactive',
      'pass-restore',
      'first-setup-pass',
    ])

    adapter.destroy()

    // P1-1: Wrong passphrase on existing legacy Web key slot propagates error and never calls generateOrUpgradeKey
    const worker = new MockWorker()
    const wasmBridge = new WasmWorkerCoreBridge({
      workerFactory: () => worker,
      requestTimeoutMs: 5_000,
    })
    const initP = wasmBridge.init()
    const initReq = worker.posted[0]
    worker.emitMessage({
      kind: 'response',
      id: initReq.id,
      ok: true,
      result: { bridgeVersion: '1', coreVersion: '0.1', transport: 'wasm' },
    })
    await initP

    const e2eeLegacy = new CoreBridgeE2EEAdapter({ bridge: wasmBridge, accountJid: alice })
    const legacyArmored = '-----BEGIN PGP PRIVATE KEY BLOCK-----\nfake\n-----END PGP PRIVATE KEY BLOCK-----'
    const legacyBytes = new TextEncoder().encode(legacyArmored)

    const unlockLegacyP = e2eeLegacy.openpgpPlugin.unlock('wrong-pass', null, false)
    // 1. P0-1: unlock() refreshes getOpenPgpStatus when !hasLocalKey
    await vi.waitFor(() => expect(worker.posted.length).toBeGreaterThanOrEqual(2))
    expect(worker.posted[1]).toMatchObject({
      op: 'dispatch',
      command: { type: 'getOpenPgpStatus', account_jid: alice },
    })
    worker.emitMessage({ kind: 'response', id: worker.posted[1].id, ok: true, result: noLocalKeyStatus })
    // 2. checkLegacyWebKeySlot -> found
    await vi.waitFor(() => expect(worker.posted.length).toBeGreaterThanOrEqual(3))
    worker.emitMessage({ kind: 'response', id: worker.posted[2].id, ok: true, result: legacyBytes })
    // 3. migrateLegacyWebKeySlot -> checkLegacyWebKeySlot
    await vi.waitFor(() => expect(worker.posted.length).toBeGreaterThanOrEqual(4))
    worker.emitMessage({ kind: 'response', id: worker.posted[3].id, ok: true, result: legacyBytes })
    // 4. migrateLegacyWebKeySlot -> readLegacyKeySlot payload
    await vi.waitFor(() => expect(worker.posted.length).toBeGreaterThanOrEqual(5))
    worker.emitMessage({ kind: 'response', id: worker.posted[4].id, ok: true, result: legacyBytes })
    // 5. importSecretKey rejects with wrong passphrase
    await vi.waitFor(() => expect(worker.posted.length).toBeGreaterThanOrEqual(6))
    expect(worker.posted[5]).toMatchObject({
      op: 'dispatch',
      command: expect.objectContaining({ type: 'importSecretKey', passphrase: 'wrong-pass' }),
    })
    worker.emitMessage({
      kind: 'response',
      id: worker.posted[5].id,
      ok: false,
      code: 'wrong_passphrase',
      message: 'Incorrect passphrase',
    })

    await expect(unlockLegacyP).rejects.toThrow(/Incorrect passphrase/i)
    expect(
      worker.posted.some(
        req => req.op === 'dispatch' && (req.command as { type?: string }).type === 'generateOrUpgradeKey',
      ),
    ).toBe(false)
    wasmBridge.dispose()
  })

  it('fixes Round-5 CoreBridgeE2EEAdapter security & lifecycle issues (P0-1, P0-2, P1-1..P1-5)', async () => {
    const alice = 'alice-r5@example.com'
    const bridge = new MockCoreBridge('wasm-worker')
    const emptyStatus = {
      hasKey: false,
      primaryKey: undefined,
      secondaryKeys: [],
      trustVerdict: { status: 'uninitialized' as const },
      publishedOnServer: false,
      pqcPinnedPeers: [],
      isLocked: false,
      ownKeyConflict: null,
      keychainBacked: false,
    }
    const lockedStatus = {
      ...emptyStatus,
      isLocked: true,
      lockedFingerprint: 'A1B2C3D4E5F60000',
    }
    const unlockedStatus = {
      hasKey: true,
      primaryKey: {
        fingerprint: 'A1B2C3D4E5F60000',
        publicArmored: '',
        keychainBacked: false,
        createdAt: '2026-01-01T00:00:00Z',
        componentFingerprints: ['A1B2C3D4E5F60000'],
        version: 6,
        primaryAlgorithm: 'Ed25519',
        encryptionAlgorithms: ['ML-KEM-768'],
        isPostQuantum: true,
        hasEncryptionSubkey: true,
      },
      secondaryKeys: [],
      trustVerdict: { status: 'sealed' as const },
      publishedOnServer: true,
      pqcPinnedPeers: [],
      isLocked: false,
      ownKeyConflict: null,
      keychainBacked: false,
    }

    let unlockedCount = 0
    const seenPassphrases: Array<string | undefined> = []
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
    adapter.subscribe('e2ee:key-unlocked', () => {
      unlockedCount += 1
      seenPassphrases.push(webPassphraseSession(alice).get()?.passphrase)
    })

    // P0-1: unlock() refreshes stale self.status before deciding !hasLocalKey
    // Local status is stale `{ hasKey: false, isLocked: false }`, but Rust Core actually has a locked key!
    bridge.onCommand('getOpenPgpStatus', () => lockedStatus)
    bridge.onCommand('unlockOpenPgp', () => {
      bridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: unlockedStatus })
      return unlockedStatus
    })
    webPassphraseSession(alice).clear()
    await expect(adapter.e2ee.openpgpPlugin.unlock('stale-refresh-pass', null, true)).resolves.toEqual({
      recovered: false,
    })
    expect(bridge.dispatched.some(c => c.type === 'getOpenPgpStatus')).toBe(true)
    expect(bridge.dispatched.some(c => c.type === 'unlockOpenPgp')).toBe(true)
    expect(unlockedCount).toBe(1)
    expect(seenPassphrases).toEqual(['stale-refresh-pass'])

    // P0-2: On wasm-worker, generateOrUpgradeKey & retireAndGenerateIdentity FAIL CLOSED without passphrase
    webPassphraseSession(alice).clear()
    bridge.dispatched.length = 0
    await expect(adapter.e2ee.openpgpPlugin.generateOrUpgradeKey('v6-pqc', true)).rejects.toMatchObject({
      name: 'E2EEPluginError',
      kind: 'transient',
      code: 'key-locked',
    })
    await expect(adapter.e2ee.openpgpPlugin.retireAndGenerateIdentity()).rejects.toBeInstanceOf(
      E2EEPluginError,
    )
    // Must NOT retract prior server keys when passphrase validation fails!
    expect(bridge.dispatched.some(c => c.type === 'retractServerPublishedKey')).toBe(false)
    expect(bridge.dispatched.some(c => c.type === 'generateOrUpgradeKey')).toBe(false)

    // P0-2: With session passphrase set, retireAndGenerateIdentity retracts prior keys BEFORE generating new key
    webPassphraseSession(alice).set('retire-pass')
    bridge.onCommand('listServerPublishedKeys', () => [
      { fingerprint: 'OLD-SERVER-FP', version: 4 },
    ])
    bridge.onCommand('retractServerPublishedKey', () => ({}))
    bridge.onCommand('generateOrUpgradeKey', () => ({
      ...unlockedStatus.primaryKey,
      fingerprint: 'NEW-RETIRED-FP',
    }))
    bridge.onCommand('getOpenPgpStatus', () => unlockedStatus)
    const retired = await adapter.e2ee.openpgpPlugin.retireAndGenerateIdentity()
    expect(retired).toEqual({ fingerprint: 'NEW-RETIRED-FP' })
    const cmdOrder = bridge.dispatched.map(c => c.type)
    expect(cmdOrder.indexOf('retractServerPublishedKey')).toBeGreaterThanOrEqual(0)
    expect(cmdOrder.indexOf('generateOrUpgradeKey')).toBeGreaterThan(
      cmdOrder.indexOf('retractServerPublishedKey'),
    )
    const genAfterRetire = bridge.dispatched.find(c => c.type === 'generateOrUpgradeKey') as {
      passphrase?: string
    }
    expect(genAfterRetire.passphrase).toBe('retire-pass')

    // P1-2: importKeyFromFile with PGP PRIVATE KEY BLOCK routes to importSecretKey (NOT restoreBackup)
    bridge.dispatched.length = 0
    webPassphraseSession(alice).clear()
    bridge.onCommand('importSecretKey', () => {
      bridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: unlockedStatus })
      return unlockedStatus.primaryKey
    })
    const imported = await adapter.e2ee.openpgpPlugin.importKeyFromFile(
      '-----BEGIN PGP PRIVATE KEY BLOCK-----\nbody\n-----END PGP PRIVATE KEY BLOCK-----',
      'file-secret-pass',
    )
    expect('needsPicker' in imported).toBe(false)
    if (!('needsPicker' in imported)) {
      expect(imported.fingerprint).toBe('A1B2C3D4E5F60000')
    }
    expect(bridge.dispatched.some(c => c.type === 'importSecretKey')).toBe(true)
    expect(bridge.dispatched.some(c => c.type === 'restoreBackup')).toBe(false)
    expect(unlockedCount).toBe(3)
    expect(seenPassphrases).toEqual(['stale-refresh-pass', 'retire-pass', 'file-secret-pass'])

    // P1-4 & P0-3: deleteIdentity dispatches deleteOpenPgpIdentity and does NOT emit e2ee:key-unlocked
    bridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: lockedStatus })
    bridge.onCommand('deleteOpenPgpIdentity', () => ({}))
    await adapter.e2ee.openpgpPlugin.deleteIdentity()
    expect(bridge.dispatched).toContainEqual({
      type: 'deleteOpenPgpIdentity',
      account_jid: alice,
    })
    expect(unlockedCount).toBe(3)
    // Even an unsolicited openPgpStatusChanged transition isLocked: true -> { hasKey: false, isLocked: false } must NOT emit
    bridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: lockedStatus })
    bridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: emptyStatus })
    expect(unlockedCount).toBe(3)

    // P1-3: unlockWithPasskey enforces signal, fingerprint, localOnly, and post-unlock isCurrent
    bridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: lockedStatus })
    bridge.onCommand('getOpenPgpStatus', () => lockedStatus)
    const abortedCtrl = new AbortController()
    abortedCtrl.abort()
    await expect(
      adapter.e2ee.openpgpPlugin.unlockWithPasskey('pk-pass', {
        signal: abortedCtrl.signal,
        fingerprint: 'A1B2C3D4E5F60000',
      }),
    ).rejects.toThrow(/aborted/i)

    const liveCtrl = new AbortController()
    await expect(
      adapter.e2ee.openpgpPlugin.unlockWithPasskey('pk-pass', {
        signal: liveCtrl.signal,
        fingerprint: 'WRONG-FP',
      }),
    ).rejects.toMatchObject({ code: 'fingerprint-mismatch' })

    // Post-unlock isCurrent() === false locks immediately and throws AbortError
    bridge.dispatched.length = 0
    await expect(
      adapter.e2ee.openpgpPlugin.unlockWithPasskey('pk-pass', {
        signal: liveCtrl.signal,
        fingerprint: 'a1b2c3d4e5f60000',
        isCurrent: async () => false,
      }),
    ).rejects.toThrow(/cancelled/i)
    expect(bridge.dispatched.some(c => c.type === 'lockOpenPgp')).toBe(true)
    expect(webPassphraseSession(alice).get()).toBeNull()

    // P1-5: resolveOwnKeyConflict('importFromServer', passphrase) sets webPassphraseSession BEFORE emitting e2ee:key-unlocked ONCE
    bridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: lockedStatus })
    webPassphraseSession(alice).clear()
    const countBeforeConflict = unlockedCount
    bridge.onCommand('resolveOwnKeyConflict', () => {
      bridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: unlockedStatus })
      return unlockedStatus
    })
    await adapter.e2ee.openpgpPlugin.resolveOwnKeyConflict('importFromServer', 'conflict-server-pass')
    expect(unlockedCount).toBe(countBeforeConflict + 1)
    expect(seenPassphrases.at(-1)).toBe('conflict-server-pass')

    adapter.destroy()

    // P1-1: hasNoLocalKey() returns false when a legacy Web IndexedDB key slot exists
    const worker = new MockWorker()
    const wasmBridge = new WasmWorkerCoreBridge({
      workerFactory: () => worker,
      requestTimeoutMs: 5_000,
    })
    const initP = wasmBridge.init()
    worker.emitMessage({
      kind: 'response',
      id: worker.posted[0].id,
      ok: true,
      result: { bridgeVersion: '1', coreVersion: '0.1', transport: 'wasm' },
    })
    await initP
    const legacyE2ee = new CoreBridgeE2EEAdapter({ bridge: wasmBridge, accountJid: alice })
    const noKeyP = legacyE2ee.openpgpPlugin.hasNoLocalKey()
    await vi.waitFor(() => expect(worker.posted.length).toBeGreaterThanOrEqual(2))
    worker.emitMessage({ kind: 'response', id: worker.posted[1].id, ok: true, result: emptyStatus })
    await vi.waitFor(() => expect(worker.posted.length).toBeGreaterThanOrEqual(3))
    worker.emitMessage({
      kind: 'response',
      id: worker.posted[2].id,
      ok: true,
      result: new TextEncoder().encode('-----BEGIN PGP PRIVATE KEY BLOCK-----\nx\n-----END PGP PRIVATE KEY BLOCK-----'),
    })
    await expect(noKeyP).resolves.toBe(false)
    wasmBridge.dispose()
  })

  it('fixes Round-6 end-to-end Desktop & Web E2EE lifecycle flows (P0-1..P0-4, P1-1..P1-3)', async () => {
    const emptyStatus = {
      hasKey: false,
      primaryKey: undefined,
      secondaryKeys: [],
      trustVerdict: { status: 'uninitialized' as const },
      publishedOnServer: false,
      pqcPinnedPeers: [],
      isLocked: false,
      ownKeyConflict: null,
      keychainBacked: false,
    }
    const unlockedStatus = {
      hasKey: true,
      primaryKey: {
        fingerprint: 'NATIVEFP11223344',
        publicArmored: '',
        keychainBacked: true,
        createdAt: '2026-01-01T00:00:00Z',
        componentFingerprints: ['NATIVEFP11223344'],
        version: 6,
        primaryAlgorithm: 'Ed25519',
        encryptionAlgorithms: ['ML-KEM-768'],
        isPostQuantum: true,
        hasEncryptionSubkey: true,
      },
      secondaryKeys: [],
      trustVerdict: { status: 'sealed' as const },
      publishedOnServer: true,
      pqcPinnedPeers: [],
      isLocked: false,
      ownKeyConflict: null,
      keychainBacked: true,
    }

    // P0-1a: Tauri desktop clean account (0 published keys, no backup) auto-generates v6-pqc key via ensureNativeIdentity()
    const desktopJid = 'clean-desktop@example.com'
    const tauriBridge = new MockCoreBridge('tauri')
    let desktopStatus: typeof emptyStatus | typeof unlockedStatus = emptyStatus
    tauriBridge.onCommand('getOpenPgpStatus', () => desktopStatus)
    tauriBridge.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [],
      hasSecretKeyBackup: false,
      ownKeyConflict: null,
    }))
    tauriBridge.onCommand('generateOrUpgradeKey', () => {
      desktopStatus = unlockedStatus
      return unlockedStatus.primaryKey
    })
    let desktopUnlockedCount = 0
    const desktopAdapter = new CoreBridgeClientAdapter({ bridge: tauriBridge, accountJid: desktopJid })
    desktopAdapter.subscribe('e2ee:key-unlocked', () => {
      desktopUnlockedCount += 1
    })
    await Promise.all([
      desktopAdapter.e2ee.ensureNativeIdentity(),
      desktopAdapter.e2ee.ensureNativeIdentity(),
    ])
    expect(tauriBridge.dispatched.filter(c => c.type === 'generateOrUpgradeKey')).toHaveLength(1)
    expect(desktopUnlockedCount).toBe(1)
    desktopAdapter.destroy()

    // P0-1b: Tauri desktop account with existing server keys does NOT auto-generate (leaves choice to IdentityChoiceDialog)
    const existingServerBridge = new MockCoreBridge('tauri')
    existingServerBridge.onCommand('getOpenPgpStatus', () => emptyStatus)
    existingServerBridge.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [{ fingerprint: 'REMOTE-FP-99', version: 6 }],
      hasSecretKeyBackup: false,
      ownKeyConflict: null,
    }))
    const existingServerAdapter = new CoreBridgeClientAdapter({
      bridge: existingServerBridge,
      accountJid: 'has-remote@example.com',
    })
    await existingServerAdapter.e2ee.ensureNativeIdentity()
    expect(existingServerBridge.dispatched.filter(c => c.type === 'generateOrUpgradeKey')).toHaveLength(0)
    existingServerAdapter.destroy()

    // P0-2: Web/PWA webPassphraseSession.clear() and 24h expiry dispatch lockOpenPgp to Rust WASM Core
    const webJid = 'web-autolock@example.com'
    const webBridge = new MockCoreBridge('wasm-worker')
    const webUnlocked = {
      ...unlockedStatus,
      primaryKey: { ...unlockedStatus.primaryKey, fingerprint: 'WEBFP11223344', keychainBacked: false },
      keychainBacked: false,
    }
    const webLocked = {
      ...emptyStatus,
      isLocked: true,
      lockedFingerprint: 'WEBFP11223344',
    }
    webBridge.onCommand('lockOpenPgp', () => webLocked)
    webPassphraseSession(webJid).clear()
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, webJid)
    const webAdapter = new CoreBridgeClientAdapter({ bridge: webBridge, accountJid: webJid })
    webBridge.emit({ type: 'openPgpStatusChanged', account_jid: webJid, status: webUnlocked })
    webPassphraseSession(webJid).set('session-pass-1', Date.now() + 60_000)
    webBridge.dispatched.length = 0

    // Manual "Lock and forget unlock" clears the lease -> must immediately dispatch lockOpenPgp
    webPassphraseSession(webJid).clear()
    await vi.waitFor(() => {
      expect(webBridge.dispatched).toContainEqual({
        type: 'lockOpenPgp',
        account_jid: webJid,
      })
      expect(webAdapter.e2ee.selfSealState()).toBe('locked')
    })

    // 24h expiry timer triggers expire() -> clears lease -> dispatches lockOpenPgp
    vi.useFakeTimers()
    try {
      webBridge.emit({ type: 'openPgpStatusChanged', account_jid: webJid, status: webUnlocked })
      webBridge.dispatched.length = 0
      webPassphraseSession(webJid).set('session-pass-2', Date.now() + 5_000)
      vi.advanceTimersByTime(5_001)
      await Promise.resolve()
      await Promise.resolve()
      expect(webBridge.dispatched).toContainEqual({
        type: 'lockOpenPgp',
        account_jid: webJid,
      })
      expect(webAdapter.e2ee.selfSealState()).toBe('locked')
    } finally {
      vi.useRealTimers()
    }

    // P0-4: checkBackupWithCode dispatches strictly read-only verifyBackupCode (NEVER restoreBackup),
    // leaving active key, webPassphraseSession, and e2ee:key-unlocked completely untouched!
    webBridge.emit({ type: 'openPgpStatusChanged', account_jid: webJid, status: webUnlocked })
    webPassphraseSession(webJid).set('active-session-pass')
    let webUnlockedEvents = 0
    webAdapter.subscribe('e2ee:key-unlocked', () => {
      webUnlockedEvents += 1
    })
    webBridge.dispatched.length = 0
    webBridge.onCommand('verifyBackupCode', () => ({
      primaryFingerprint: 'WEBFP11223344',
      fingerprints: ['WEBFP11223344'],
    }))
    const confirmed = await webAdapter.e2ee.openpgpPlugin.checkBackupWithCode('backup-code-ok')
    expect(confirmed).toEqual({ outcome: 'confirmed', status: 'confirmed' })
    expect(webBridge.dispatched).toContainEqual({
      type: 'verifyBackupCode',
      account_jid: webJid,
      passphrase: 'backup-code-ok',
    })
    expect(webBridge.dispatched.some(c => c.type === 'restoreBackup')).toBe(false)
    expect(webPassphraseSession(webJid).get()?.passphrase).toBe('active-session-pass')
    expect(webUnlockedEvents).toBe(0)

    webBridge.onCommand('verifyBackupCode', () => ({
      primaryFingerprint: 'OTHERFP9999',
      fingerprints: ['OTHERFP9999'],
    }))
    const otherKey = await webAdapter.e2ee.openpgpPlugin.checkBackupWithCode('backup-code-other')
    expect(otherKey).toEqual({ outcome: 'other-key', status: 'unconfirmed' })
    expect(webAdapter.e2ee.openpgpPlugin.getOwnFingerprint()).toBe('WEBFP11223344')
    expect(webPassphraseSession(webJid).get()?.passphrase).toBe('active-session-pass')
    expect(webUnlockedEvents).toBe(0)

    // P1-1: retireAndGenerateIdentity(passphrase) accepts explicit passphrase on wasm-worker,
    // updates webPassphraseSession, and emits e2ee:key-unlocked strictly once!
    webPassphraseSession(webJid).clear()
    await vi.waitFor(() => expect(webAdapter.e2ee.selfSealState()).toBe('locked'))
    webBridge.dispatched.length = 0
    webBridge.onCommand('listServerPublishedKeys', () => [{ fingerprint: 'WEBFP11223344', version: 6 }])
    webBridge.onCommand('retractServerPublishedKey', () => ({}))
    webBridge.onCommand('generateOrUpgradeKey', () => {
      webBridge.emit({ type: 'openPgpStatusChanged', account_jid: webJid, status: webUnlocked })
      return { ...webUnlocked.primaryKey, fingerprint: 'BRANDNEWFP777' }
    })
    webBridge.onCommand('getOpenPgpStatus', () => webUnlocked)
    const countBeforeRetire = webUnlockedEvents
    const replaced = await webAdapter.e2ee.openpgpPlugin.retireAndGenerateIdentity('brand-new-pass-88')
    expect(replaced).toEqual({ fingerprint: 'BRANDNEWFP777' })
    expect(webPassphraseSession(webJid).get()?.passphrase).toBe('brand-new-pass-88')
    expect(webUnlockedEvents).toBe(countBeforeRetire + 1)

    // P1-2: unlockWithPasskey with revoked isCurrent() emits ZERO e2ee:key-unlocked and writes ZERO webPassphraseSession!
    webPassphraseSession(webJid).clear()
    await vi.waitFor(() => expect(webAdapter.e2ee.selfSealState()).toBe('locked'))
    webBridge.dispatched.length = 0
    webBridge.onCommand('getOpenPgpStatus', () => webLocked)
    webBridge.onCommand('unlockOpenPgp', () => {
      webBridge.emit({ type: 'openPgpStatusChanged', account_jid: webJid, status: webUnlocked })
      return webUnlocked
    })
    const countBeforePasskey = webUnlockedEvents
    const seenPassphraseWrites: Array<string | null> = []
    const unsubLeaseWatch = webPassphraseSession(webJid).subscribe(() => {
      seenPassphraseWrites.push(webPassphraseSession(webJid).get()?.passphrase ?? null)
    })
    await expect(
      webAdapter.e2ee.openpgpPlugin.unlockWithPasskey('passkey-secret', {
        signal: new AbortController().signal,
        fingerprint: 'WEBFP11223344',
        isCurrent: async () => false,
      }),
    ).rejects.toThrow(/cancelled/i)
    unsubLeaseWatch()
    expect(webUnlockedEvents).toBe(countBeforePasskey)
    expect(seenPassphraseWrites).toEqual([])
    expect(webPassphraseSession(webJid).get()).toBeNull()
    expect(webBridge.dispatched.some(c => c.type === 'lockOpenPgp')).toBe(true)

    // P1-3: importKeyFromFile / importSecretKey with unencrypted PGP PRIVATE KEY BLOCK and empty passphrase
    // fails closed on wasm-worker!
    webBridge.dispatched.length = 0
    const rawKeyBlock = '-----BEGIN PGP PRIVATE KEY BLOCK-----\nplaintext-key\n-----END PGP PRIVATE KEY BLOCK-----'
    await expect(
      webAdapter.e2ee.openpgpPlugin.importKeyFromFile(rawKeyBlock, ''),
    ).rejects.toMatchObject({ code: 'key-locked' })
    await expect(
      webAdapter.e2ee.openpgpPlugin.importSecretKey(rawKeyBlock, '   ', false),
    ).rejects.toMatchObject({ code: 'key-locked' })
    expect(webBridge.dispatched.some(c => c.type === 'importSecretKey')).toBe(false)

    webAdapter.destroy()
  })

  it('fixes Round-7 convergence issues (P0-1 offline/reconnect guard, P1-1 backup confirmation, P1-2 throwing isCurrent rollback, locked retire)', async () => {
    const alice = 'alice-r7@example.com'
    const emptyStatus = {
      hasKey: false,
      primaryKey: undefined,
      secondaryKeys: [],
      trustVerdict: { status: 'uninitialized' as const },
      publishedOnServer: false,
      pqcPinnedPeers: [],
      isLocked: false,
      ownKeyConflict: null,
      keychainBacked: false,
    }
    const unlockedStatus = {
      hasKey: true,
      primaryKey: {
        fingerprint: 'aabbccdd11223344',
        publicArmored: '',
        keychainBacked: false,
        createdAt: '2026-01-01T00:00:00Z',
        componentFingerprints: ['aabbccdd11223344'],
        version: 6,
        primaryAlgorithm: 'Ed25519',
        encryptionAlgorithms: ['ML-KEM-768'],
        isPostQuantum: true,
        hasEncryptionSubkey: true,
      },
      secondaryKeys: [],
      trustVerdict: { status: 'sealed' as const },
      publishedOnServer: true,
      pqcPinnedPeers: [],
      isLocked: false,
      ownKeyConflict: null,
      keychainBacked: false,
    }
    const lockedStatus = {
      ...emptyStatus,
      isLocked: true,
      lockedFingerprint: 'AABBCCDD11223344',
    }

    // P0-1a: registerE2EEPlugins on offline CoreBridgeClientAdapter is a safe no-op
    const tauriBridge = new MockCoreBridge('tauri')
    tauriBridge.onCommand('getOpenPgpStatus', () => emptyStatus)
    tauriBridge.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [],
      hasSecretKeyBackup: false,
      ownKeyConflict: null,
    }))
    const offlineAdapter = new CoreBridgeClientAdapter({ bridge: tauriBridge, accountJid: alice })
    expect(offlineAdapter.isConnected()).toBe(false)
    await registerE2EEPlugins(offlineAdapter.asXmppClient())
    expect(tauriBridge.dispatched.filter(c => c.type === 'probeRemoteIdentity')).toHaveLength(0)
    expect(tauriBridge.dispatched.filter(c => c.type === 'generateOrUpgradeKey')).toHaveLength(0)

    // P0-1b: reconnecting -> connected re-emits e2ee:manager-ready
    let readyEmissions = 0
    offlineAdapter.subscribe('e2ee:manager-ready', () => {
      readyEmissions += 1
    })
    tauriBridge.emit({
      type: 'connectionChanged',
      account_jid: alice,
      status: { state: 'connected' },
    })
    expect(readyEmissions).toBe(1)
    tauriBridge.emit({
      type: 'connectionChanged',
      account_jid: alice,
      status: { state: 'reconnecting' },
    })
    tauriBridge.emit({
      type: 'connectionChanged',
      account_jid: alice,
      status: { state: 'connected' },
    })
    expect(readyEmissions).toBe(2)
    offlineAdapter.destroy()

    // P1-1: probeRemoteIdentity() never fabricates backedUpFingerprint; inspectSecretKeyBackup returns 'unconfirmed'
    // until createBackup / PEP restoreBackup / checkBackupWithCode confirms it (case-insensitively!)
    const webBridge = new MockCoreBridge('wasm-worker')
    const webAdapter = new CoreBridgeClientAdapter({ bridge: webBridge, accountJid: alice })
    webBridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: unlockedStatus })
    webBridge.onCommand('probeRemoteIdentity', () => ({
      publicKeys: [{ fingerprint: 'AABBCCDD11223344', version: 6 }],
      hasSecretKeyBackup: true,
      ownKeyConflict: null,
    }))
    await expect(webAdapter.e2ee.openpgpPlugin.inspectSecretKeyBackup()).resolves.toBe('unconfirmed')
    expect(webAdapter.e2ee.openpgpPlugin.getBackedUpFingerprint()).toBeNull()

    // Once checkBackupWithCode confirms (even with uppercase vs lowercase fingerprint), inspectSecretKeyBackup -> 'confirmed'
    webBridge.onCommand('verifyBackupCode', () => ({
      primaryFingerprint: 'AABBCCDD11223344',
      fingerprints: ['AABBCCDD11223344'],
    }))
    await expect(webAdapter.e2ee.openpgpPlugin.checkBackupWithCode('code-123')).resolves.toEqual({
      outcome: 'confirmed',
      status: 'confirmed',
    })
    await expect(webAdapter.e2ee.openpgpPlugin.inspectSecretKeyBackup()).resolves.toBe('confirmed')
    expect(webAdapter.e2ee.openpgpPlugin.backupHoldsOtherKey()).toBe(false)

    // P1-2: unlockWithPasskey rolls back via lockOpenPgp with 0 key-unlocked emits & null session when guard.isCurrent() THROWS
    webPassphraseSession(alice).clear()
    webBridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: lockedStatus })
    webBridge.onCommand('getOpenPgpStatus', () => lockedStatus)
    webBridge.onCommand('unlockOpenPgp', () => {
      webBridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: unlockedStatus })
      return unlockedStatus
    })
    webBridge.onCommand('lockOpenPgp', () => lockedStatus)
    let unlockEvents = 0
    webAdapter.subscribe('e2ee:key-unlocked', () => {
      unlockEvents += 1
    })
    webBridge.dispatched.length = 0
    await expect(
      webAdapter.e2ee.openpgpPlugin.unlockWithPasskey('pk-secret', {
        signal: new AbortController().signal,
        fingerprint: 'aabbccdd11223344',
        isCurrent: async () => {
          throw new Error('canceled')
        },
      }),
    ).rejects.toThrow(/cancelled/i)
    expect(webBridge.dispatched.some(c => c.type === 'lockOpenPgp')).toBe(true)
    expect(webPassphraseSession(alice).get()).toBeNull()
    expect(unlockEvents).toBe(0)

    // Bonus parity: retireAndGenerateIdentity while isLocked: true dispatches deleteOpenPgpIdentity BEFORE generateOrUpgradeKey
    let r7BackendStatus: typeof lockedStatus | typeof unlockedStatus = lockedStatus
    webBridge.emit({ type: 'openPgpStatusChanged', account_jid: alice, status: lockedStatus })
    webBridge.dispatched.length = 0
    webBridge.onCommand('getOpenPgpStatus', () => r7BackendStatus)
    webBridge.onCommand('listServerPublishedKeys', () => [])
    webBridge.onCommand('deleteOpenPgpIdentity', () => ({}))
    webBridge.onCommand('generateOrUpgradeKey', () => {
      r7BackendStatus = unlockedStatus
      return {
        ...unlockedStatus.primaryKey,
        fingerprint: 'FRESHFP55667788',
      }
    })
    const retired = await webAdapter.e2ee.openpgpPlugin.retireAndGenerateIdentity('brand-new-pass-99')
    expect(retired).toEqual({ fingerprint: 'FRESHFP55667788' })
    const types = webBridge.dispatched.map(c => c.type)
    expect(types.indexOf('deleteOpenPgpIdentity')).toBeGreaterThanOrEqual(0)
    expect(types.indexOf('generateOrUpgradeKey')).toBeGreaterThan(
      types.indexOf('deleteOpenPgpIdentity'),
    )
    expect(unlockEvents).toBe(1)

    webAdapter.destroy()
  })

  it('publishes primary key to PEP on restoreSecretKey, importKeyFromFile, and installSelectedKey without publishing K1 prematurely', async () => {
    const alice = 'alice@example.com'
    const fp1 = '1'.repeat(64)
    const fp2 = '2'.repeat(64)
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

    bridge.onCommand('verifyBackupCode', () => ({
      primaryFingerprint: fp1,
      fingerprints: [fp1, fp2],
      candidates: [
        { fingerprint: fp1, publicArmored: 'PUB1', isPostQuantum: true, version: 6 },
        { fingerprint: fp2, publicArmored: 'PUB2', isPostQuantum: false, version: 4 },
      ],
    }))
    bridge.onCommand('restoreBackup', () => ({ fingerprint: fp1 }))
    bridge.onCommand('importSecretKey', () => ({ fingerprint: fp1 }))
    bridge.onCommand('promoteSecondaryKey', () => ({ fingerprint: fp2 }))
    bridge.onCommand('publishPublicKey', () => ({ published: true }))
    bridge.onCommand('getOpenPgpStatus', () => makeAccountSnapshot(alice).openpgp)

    // 1. Recovery preview -> installSelectedKey choosing recommended K1 publishes K1 to PEP
    const preview = await adapter.e2ee.openpgpPlugin.restoreSecretKey('backup-code', {
      accountJid: alice,
    })
    expect('needsPicker' in preview).toBe(true)
    if ('needsPicker' in preview) {
      expect(preview.candidates.map(c => c.fingerprint)).toEqual([fp1, fp2])
      bridge.dispatched.length = 0
      const installed1 = await adapter.e2ee.openpgpPlugin.installSelectedKey(
        preview.backupContext.message,
        preview.backupContext.passphrase,
        fp1,
        { accountJid: alice },
      )
      expect(installed1.fingerprint).toBe(fp1)
      expect(bridge.dispatched.map(c => c.type)).toContain('publishPublicKey')
      expect(bridge.dispatched.map(c => c.type)).not.toContain('promoteSecondaryKey')

      // 2. installSelectedKey choosing secondary K2 MUST NOT publish K1 before promoteSecondaryKey(K2, true)
      bridge.dispatched.length = 0
      const installed2 = await adapter.e2ee.openpgpPlugin.installSelectedKey(
        preview.backupContext.message,
        preview.backupContext.passphrase,
        fp2,
        { accountJid: alice },
      )
      expect(installed2.fingerprint).toBe(fp2)
      expect(bridge.dispatched.map(c => c.type)).not.toContain('publishPublicKey')
      expect(bridge.dispatched).toContainEqual({
        type: 'promoteSecondaryKey',
        account_jid: alice,
        fingerprint: fp2,
        publish: true,
      })
    }

    // 3. Standalone restoreSecretKey & importKeyFromFile publish best-effort and still succeed if publishPublicKey fails
    bridge.onCommand('publishPublicKey', () => {
      throw new Error('transient PEP error')
    })
    bridge.dispatched.length = 0
    const directRestore = await adapter.e2ee.openpgpPlugin.restoreSecretKey('backup-code')
    expect('needsPicker' in directRestore).toBe(false)
    if (!('needsPicker' in directRestore)) {
      expect(directRestore.fingerprint).toBe(fp1)
    }
    expect(bridge.dispatched.map(c => c.type)).toContain('publishPublicKey')

    bridge.dispatched.length = 0
    const directImport = await adapter.e2ee.openpgpPlugin.importKeyFromFile(
      '-----BEGIN PGP PRIVATE KEY BLOCK-----\nbody\n-----END PGP PRIVATE KEY BLOCK-----',
      'file-pass',
    )
    expect('needsPicker' in directImport).toBe(false)
    if (!('needsPicker' in directImport)) {
      expect(directImport.fingerprint).toBe(fp1)
    }
    expect(bridge.dispatched.map(c => c.type)).toContain('publishPublicKey')

    adapter.destroy()
  })

  it('propagates live messageUpdated deliveryError to chat & room stores and trims cached restore passphrases (R23 P1-2, P1-3)', async () => {
    const alice = 'alice-r23@example.com'
    const bob = 'bob-r23@example.com'
    const room = 'room-r23@conference.example.com'
    const bridge = new MockCoreBridge('wasm-worker')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

    const baseMsg = makeMessage(alice, bob, 'err-msg-1', {
      sender_jid: alice,
      outgoing: true,
      body: 'will bounce',
      delivery_state: 'sent',
    })
    const baseRoomMsg = makeMessage(alice, room, 'err-room-1', {
      sender_jid: `${room}/alice`,
      sender_nick: 'alice',
      outgoing: true,
      body: 'room bounce',
      delivery_state: 'sent',
    })
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        conversations: [
          makeConversation(alice, room, { kind: 'groupchat', name: 'R23 Room' }),
        ],
      }),
    )

    // Seed sent messages
    bridge.emit({ type: 'messageReceived', account_jid: alice, message: baseMsg })
    bridge.emit({ type: 'messageReceived', account_jid: alice, message: baseRoomMsg })

    // Live <message type="error"> -> messageUpdated with delivery_state='failed'
    bridge.emit({
      type: 'messageUpdated',
      account_jid: alice,
      conversation_jid: bob,
      message: { ...baseMsg, delivery_state: 'failed' },
    })
    bridge.emit({
      type: 'messageUpdated',
      account_jid: alice,
      conversation_jid: room,
      message: { ...baseRoomMsg, delivery_state: 'failed' },
    })

    const chatMsg = adapter.sdkStores.chat.getState().getMessage(bob, 'err-msg-1')
    const roomMsg = adapter.sdkStores.room
      .getState()
      .messages.get(room)
      ?.find(m => m.id === 'err-room-1')
    expect(chatMsg?.deliveryError?.text).toBe('Message delivery failed')
    expect(roomMsg?.deliveryError?.text).toBe('Message delivery failed')

    // P1-3: restoreBackup caches trimmed passphrase in webPassphraseSession
    bridge.onCommand('restoreBackup', () => ({ fingerprint: 'AABBCCDD11223344AABBCCDD11223344AABBCCDD' }))
    bridge.onCommand('publishPublicKey', () => ({ published: true }))
    bridge.onCommand('getOpenPgpStatus', () => makeAccountSnapshot(alice).openpgp)
    await adapter.e2ee.openpgpPlugin.restoreBackup('  PASTE-CODE-1234 \n')
    const cached = webPassphraseSession(alice).get()
    expect(cached?.passphrase).toBe('PASTE-CODE-1234')
    webPassphraseSession(alice).clear()

    // R24 P1-1: isKeyRecoveryNeeded() tracks status.recoveryNeeded cleanly
    bridge.emit({
      type: 'openPgpStatusChanged',
      account_jid: alice,
      status: {
        ...makeAccountSnapshot(alice).openpgp,
        hasKey: false,
        primaryKey: undefined,
        isLocked: true,
        publishedOnServer: false,
        recoveryNeeded: true,
      },
    })
    expect(adapter.e2ee.openpgpPlugin.isKeyRecoveryNeeded()).toBe(true)

    bridge.emit({
      type: 'openPgpStatusChanged',
      account_jid: alice,
      status: {
        ...makeAccountSnapshot(alice).openpgp,
        hasKey: false,
        primaryKey: undefined,
        isLocked: true,
        publishedOnServer: false,
        recoveryNeeded: false,
      },
    })
    expect(adapter.e2ee.openpgpPlugin.isKeyRecoveryNeeded()).toBe(false)

    adapter.destroy()
  })

  it('fails closed on discoverPeerKeys error & PQC-pinned stripped keys and keeps MUC notifyLevel flags non-sticky (R25 P0-1, P1-3)', async () => {
    const alice = 'alice-r25@example.com'
    const pinnedPeer = 'bob-pqc@example.com'
    const errorPeer = 'charlie-err@example.com'
    const room = 'room-r25@conference.example.com'
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

    // Enable OpenPGP for alice and mark bob-pqc as PQC-pinned
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, alice)
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        openpgp: {
          ...makeAccountSnapshot(alice).openpgp,
          hasKey: true,
          isLocked: false,
          pqcPinnedPeers: [pinnedPeer],
        },
        conversations: [
          makeConversation(alice, room, { kind: 'groupchat', name: 'Notify Room', notifyLevel: 'all' }),
        ],
      }),
    )

    // P0-1a: PQC-pinned peer with stripped/empty PEP keys -> unusable, sendMessage MUST fail closed (encrypt=true)
    bridge.onCommand('discoverPeerKeys', cmd => {
      if (cmd.type === 'discoverPeerKeys' && cmd.peer_jid === errorPeer) {
        throw new Error('IQ timeout')
      }
      return []
    })
    bridge.onCommand('sendMessage', () => ({ id: 'sent-1' }))

    const pinnedSec = await adapter.e2ee.getConversationSecurity({ kind: 'direct', peer: pinnedPeer })
    expect(pinnedSec.kind).toBe('unusable')

    const errSec = await adapter.e2ee.getConversationSecurity({ kind: 'direct', peer: errorPeer })
    expect(errSec.kind).toBe('unusable')

    bridge.dispatched.length = 0
    await adapter.messages.sendMessage(pinnedPeer, 'secret to pinned')
    const pinnedSend = bridge.dispatched.find(c => c.type === 'sendMessage')
    expect(pinnedSend && pinnedSend.type === 'sendMessage' ? pinnedSend.encrypt : undefined).toBe(true)

    bridge.dispatched.length = 0
    await adapter.messages.sendMessage(errorPeer, 'secret during timeout')
    const errSend = bridge.dispatched.find(c => c.type === 'sendMessage')
    expect(errSend && errSend.type === 'sendMessage' ? errSend.encrypt : undefined).toBe(true)

    // P1-3: MUC notifyLevel transitions must clear previous persistent flags
    expect(adapter.sdkStores.room.getState().getRoom(room)?.notifyAllPersistent).toBe(true)
    expect(adapter.sdkStores.room.getState().getRoom(room)?.notifyOffPersistent).toBe(false)

    bridge.emit({
      type: 'conversationUpdated',
      account_jid: alice,
      conversation: makeConversation(alice, room, { kind: 'groupchat', notifyLevel: 'mentions' }),
    })
    expect(adapter.sdkStores.room.getState().getRoom(room)?.notifyAllPersistent).toBe(false)
    expect(adapter.sdkStores.room.getState().getRoom(room)?.notifyOffPersistent).toBe(false)

    bridge.emit({
      type: 'conversationUpdated',
      account_jid: alice,
      conversation: makeConversation(alice, room, { kind: 'groupchat', notifyLevel: 'off' }),
    })
    expect(adapter.sdkStores.room.getState().getRoom(room)?.notifyAllPersistent).toBe(false)
    expect(adapter.sdkStores.room.getState().getRoom(room)?.notifyOffPersistent).toBe(true)

    bridge.emit({
      type: 'conversationUpdated',
      account_jid: alice,
      conversation: makeConversation(alice, room, { kind: 'groupchat', notifyLevel: 'all' }),
    })
    expect(adapter.sdkStores.room.getState().getRoom(room)?.notifyAllPersistent).toBe(true)
    expect(adapter.sdkStores.room.getState().getRoom(room)?.notifyOffPersistent).toBe(false)

    // R26/R27 P1-1: bookmarksUpdated authoritatively reconciles notifyLevel (null clears to default, 'off' -> none)
    // AND rooms.setBookmark preserves saved password & notify_level when omitted by autojoin toggle!
    bridge.emit({
      type: 'bookmarksUpdated',
      account_jid: alice,
      bookmarks: [
        {
          room_jid: room,
          name: 'Notify Room',
          nick: 'alice',
          autojoin: true,
          password: 'room-secret-password',
          notify_level: 'all',
        },
      ],
    })
    expect(adapter.sdkStores.room.getState().getRoom(room)?.notifyAllPersistent).toBe(true)
    expect(adapter.sdkStores.room.getState().getRoom(room)?.password).toBe('room-secret-password')

    bridge.onCommand('saveBookmark', () => ({}))
    bridge.dispatched.length = 0
    await adapter.rooms.setBookmark(room, { autojoin: false })
    const savedBm = bridge.dispatched.find(c => c.type === 'saveBookmark')
    expect(savedBm && savedBm.type === 'saveBookmark' ? savedBm.bookmark.password : undefined).toBe(
      'room-secret-password',
    )
    expect(savedBm && savedBm.type === 'saveBookmark' ? savedBm.bookmark.notify_level : undefined).toBe('all')

    bridge.emit({
      type: 'bookmarksUpdated',
      account_jid: alice,
      bookmarks: [
        {
          room_jid: room,
          name: 'Notify Room',
          nick: 'alice',
          autojoin: false,
          password: 'room-secret-password',
          notify_level: null,
        },
      ],
    })
    expect(adapter.sdkStores.room.getState().getRoom(room)?.notifyAllPersistent).toBe(false)
    expect(adapter.sdkStores.room.getState().getRoom(room)?.notifyOffPersistent).toBe(false)

    // R27 P0-1 defense-in-depth: cached all-inactive peer keys trigger re-discovery and fail closed on error
    const stalePeer = 'dave-stale@example.com'
    bridge.emit({
      type: 'peerKeysUpdated',
      account_jid: alice,
      peer_jid: stalePeer,
      keys: [
        {
          peerJid: stalePeer,
          fingerprint: 'D'.repeat(40),
          isActive: false,
          isPostQuantum: false,
          version: 4,
          primaryAlgorithm: 'Ed25519',
          encryptionAlgorithms: ['Curve25519'],
          standing: { trust: 'tofu', used: true, allowedDecisions: ['verified', 'untrusted'] },
        },
      ],
    })
    bridge.onCommand('discoverPeerKeys', cmd => {
      if (cmd.type === 'discoverPeerKeys' && cmd.peer_jid === stalePeer) {
        throw new Error('transient fetch error')
      }
      return []
    })
    const staleSec = await adapter.e2ee.getConversationSecurity({ kind: 'direct', peer: stalePeer })
    expect(staleSec.kind).toBe('unusable')

    // R28 P0-1: sendReaction & sendRetraction pass encrypt: true for PQC-pinned / encrypted peers
    bridge.onCommand('sendReaction', () => ({ ok: true }))
    bridge.onCommand('retractMessage', () => ({ retracted: true }))
    bridge.dispatched.length = 0
    await adapter.messages.sendReaction(pinnedPeer, 'm-enc-1', ['👍'])
    const sentRx = bridge.dispatched.find(c => c.type === 'sendReaction')
    expect(sentRx && sentRx.type === 'sendReaction' ? sentRx.encrypt : undefined).toBe(true)

    bridge.dispatched.length = 0
    await adapter.messages.sendRetraction(pinnedPeer, 'm-enc-1')
    const sentRet = bridge.dispatched.find(c => c.type === 'retractMessage')
    expect(sentRet && sentRet.type === 'retractMessage' ? sentRet.encrypt : undefined).toBe(true)

    // R29 P1-1 & P1-2: MUC whispers map isPrivate/whisperWith & Polls map poll/pollClosed + forward full SendPoll fields
    bridge.emit({
      type: 'messageReceived',
      account_jid: alice,
      message: makeMessage(alice, room, 'whisper-in-1', {
        sender_jid: `${room}/bob`,
        sender_nick: 'bob',
        occupant_id: 'occ-bob',
        outgoing: false,
        body: 'private note',
        raw_xml: `<message xmlns="jabber:client" type="chat" from="${room}/bob" to="${alice}/res" id="whisper-in-1"><x xmlns="http://jabber.org/protocol/muc#user"/><body>private note</body></message>`,
      }),
    })
    const mappedWhisper = adapter.sdkStores.room
      .getState()
      .messages.get(room)
      ?.find(m => m.id === 'whisper-in-1')
    expect(mappedWhisper?.isPrivate).toBe(true)
    expect(mappedWhisper?.whisperWith).toBe('bob')
    expect(mappedWhisper?.whisperWithOccupantId).toBe('occ-bob')
    expect(mappedWhisper?.nick).toBe('bob')

    bridge.emit({
      type: 'messageReceived',
      account_jid: alice,
      message: makeMessage(alice, room, 'poll-msg-1', {
        sender_jid: `${room}/alice`,
        sender_nick: 'alice',
        outgoing: true,
        body: '📊 Lunch?',
        raw_xml: `<message xmlns="jabber:client" type="groupchat" id="poll-msg-1" from="${room}/alice"><poll xmlns="urn:fluux:poll:0" allow-multiple="true" hide-results="true" deadline="2026-12-31T12:00:00Z"><title>Lunch?</title><description>Pick</description><option emoji="🍜">Ramen</option><option emoji="🍣">Sushi</option></poll></message>`,
      }),
    })
    const mappedPoll = adapter.sdkStores.room
      .getState()
      .messages.get(room)
      ?.find(m => m.id === 'poll-msg-1')
    expect(mappedPoll?.poll?.title).toBe('Lunch?')
    expect(mappedPoll?.poll?.description).toBe('Pick')
    expect(mappedPoll?.poll?.settings).toEqual({ allowMultiple: true, hideResultsBeforeVote: true })
    expect(mappedPoll?.poll?.deadline).toBe('2026-12-31T12:00:00Z')
    expect(mappedPoll?.poll?.options).toEqual([
      { emoji: '🍜', label: 'Ramen' },
      { emoji: '🍣', label: 'Sushi' },
    ])

    bridge.emit({
      type: 'messageReceived',
      account_jid: alice,
      message: makeMessage(alice, room, 'poll-closed-1', {
        sender_jid: `${room}/alice`,
        sender_nick: 'alice',
        outgoing: true,
        body: '',
        raw_xml: `<message xmlns="jabber:client" type="groupchat" id="poll-closed-1" from="${room}/alice"><poll-closed xmlns="urn:fluux:poll:0" message-id="poll-msg-1"><title>Lunch?</title><tally emoji="🍜" label="Ramen" count="2" voters="alice,bob"/></poll-closed></message>`,
      }),
    })
    const mappedClosed = adapter.sdkStores.room
      .getState()
      .messages.get(room)
      ?.find(m => m.id === 'poll-closed-1')
    expect(mappedClosed?.pollClosed).toEqual({
      title: 'Lunch?',
      pollMessageId: 'poll-msg-1',
      results: [{ emoji: '🍜', label: 'Ramen', count: 2, voters: ['alice', 'bob'] }],
    })

    bridge.onCommand('sendPoll', () => ({ id: 'poll-sent-1' }))
    bridge.dispatched.length = 0
    await adapter.poll.sendPoll(
      room,
      'Dinner?',
      ['Pizza', 'Tacos'],
      { allowMultiple: true, hideResultsBeforeVote: true },
      'Friday night',
      '2026-12-31T20:00:00Z',
      ['🍕', '🌮'],
    )
    const pollCmd = bridge.dispatched.find(c => c.type === 'sendPoll')
    expect(pollCmd).toMatchObject({
      type: 'sendPoll',
      question: 'Dinner?',
      multiple: true,
      hide_results: true,
      description: 'Friday night',
      deadline: '2026-12-31T20:00:00Z',
      custom_emojis: ['🍕', '🌮'],
    })

    // R30 P1-3: Carbon-wrapped outgoing whisper & whisper without <x xmlns='muc#user'/> still map isPrivate=true + ownNick
    bridge.emit({
      type: 'messageReceived',
      account_jid: alice,
      message: makeMessage(alice, room, 'carbon-w-1', {
        sender_jid: `${room}/bob`,
        sender_nick: 'bob',
        outgoing: true,
        body: 'sent from phone',
        raw_xml: `<message xmlns="jabber:client" from="${alice}" to="${alice}/desktop"><sent xmlns="urn:xmpp:carbons:2"><forwarded xmlns="urn:xmpp:forward:0"><message xmlns="jabber:client" type="chat" to="${room}/bob"><x xmlns="http://jabber.org/protocol/muc#user"/><body>sent from phone</body></message></forwarded></sent></message>`,
      }),
    })
    const mappedCarbonW = adapter.sdkStores.room
      .getState()
      .messages.get(room)
      ?.find(m => m.id === 'carbon-w-1')
    expect(mappedCarbonW?.isPrivate).toBe(true)
    expect(mappedCarbonW?.whisperWith).toBe('bob')
    expect(mappedCarbonW?.nick).toBe('alice')

    bridge.emit({
      type: 'messageReceived',
      account_jid: alice,
      message: makeMessage(alice, room, 'bare-pm-1', {
        sender_jid: `${room}/carol`,
        sender_nick: 'carol',
        outgoing: false,
        body: 'third party pm without muc#user',
        raw_xml: `<message xmlns="jabber:client" type="chat" from="${room}/carol" to="${alice}/res"><body>third party pm without muc#user</body></message>`,
      }),
    })
    const mappedBarePm = adapter.sdkStores.room
      .getState()
      .messages.get(room)
      ?.find(m => m.id === 'bare-pm-1')
    expect(mappedBarePm?.isPrivate).toBe(true)
    expect(mappedBarePm?.whisperWith).toBe('carol')

    // R30 P1-2: messageUpdated updates occupantId & from on room messages
    bridge.emit({
      type: 'messageUpdated',
      account_jid: alice,
      conversation_jid: room,
      message: makeMessage(alice, room, 'poll-msg-1', {
        sender_jid: `${room}/alice`,
        sender_nick: 'alice',
        occupant_id: 'occ-alice-99',
        stanza_id: 'srv-poll-1',
        outgoing: true,
        body: '📊 Lunch?',
      }),
    })
    const updatedPoll = adapter.sdkStores.room
      .getState()
      .messages.get(room)
      ?.find(m => m.id === 'poll-msg-1')
    expect(updatedPoll?.occupantId).toBe('occ-alice-99')
    expect(updatedPoll?.from).toBe(`${room}/alice`)

    // R26 P1-3: messageDeleted removes placeholder & conversationUpdated updates/clears lastMessage
    const bob = 'bob-del@example.com'
    bridge.emit({
      type: 'messageReceived',
      account_jid: alice,
      message: makeMessage(alice, bob, 'ph-1', { body: 'original' }),
    })
    bridge.emit({
      type: 'messageReceived',
      account_jid: alice,
      message: makeMessage(alice, bob, 'ph-2', { body: '[Encrypted OpenPGP message could not be decrypted]' }),
    })
    bridge.emit({
      type: 'messageDeleted',
      account_jid: alice,
      conversation_jid: bob,
      message_id: 'ph-2',
    })
    expect(adapter.sdkStores.chat.getState().getMessage(bob, 'ph-2')).toBeUndefined()
    bridge.emit({
      type: 'conversationUpdated',
      account_jid: alice,
      conversation: makeConversation(alice, bob, {
        last_message_id: 'ph-1',
        last_message_at: 2_000,
        last_message_preview: '[Message retracted]',
      }),
    })
    expect(adapter.sdkStores.chat.getState().conversations.get(bob)?.lastMessage?.id).toBe('ph-1')

    bridge.emit({
      type: 'conversationUpdated',
      account_jid: alice,
      conversation: makeConversation(alice, bob, {
        last_message_id: null,
        last_message_at: null,
        last_message_preview: null,
      }),
    })
    expect(adapter.sdkStores.chat.getState().conversations.get(bob)?.lastMessage).toBeUndefined()

    // R33 P1-3: Unauthenticated outer `<poll>` / `<poll-closed>` siblings on encrypted OX room
    // stanzas MUST NOT be parsed from `raw_xml` under a Verified E2EE badge!
    bridge.emit({
      type: 'messageReceived',
      account_jid: alice,
      message: makeMessage(alice, room, 'ox-outer-poll-spoof', {
        sender_jid: `${room}/bob`,
        sender_nick: 'bob',
        outgoing: false,
        body: 'Encrypted hello',
        security: {
          protocol_id: 'openpgp',
          trust: 'verified',
          fingerprint: 'ABCDEF0123456789ABCDEF0123456789ABCDEF01',
          notes: [],
          decrypted_with_pqc: true,
        },
        raw_xml: `<message xmlns="jabber:client" type="groupchat" id="ox-outer-poll-spoof" from="${room}/bob"><openpgp xmlns="urn:xmpp:openpgp:0">AAAA</openpgp><poll xmlns="urn:fluux:poll:0"><title>Forged Poll</title><option emoji="👍">Yes</option></poll><poll-closed xmlns="urn:fluux:poll:0" message-id="poll-msg-1"><title>Forged Close</title></poll-closed></message>`,
      }),
    })
    const spoofedOxRoomMsg = adapter.sdkStores.room
      .getState()
      .messages.get(room)
      ?.find(m => m.id === 'ox-outer-poll-spoof')
    expect(spoofedOxRoomMsg?.poll).toBeUndefined()
    expect(spoofedOxRoomMsg?.pollClosed).toBeUndefined()
    expect(spoofedOxRoomMsg?.securityContext?.trust).toBe('verified')

    // R34 P1-2: `messageUpdated` projects `replyTo` updates (scrubbing forged replies AND surfacing deferred-decrypted replies)
    bridge.emit({
      type: 'messageReceived',
      account_jid: alice,
      message: makeMessage(alice, bob, 'reply-upd-1', {
        body: 'forged body',
        reply_to_id: 'target-1',
        reply_to_sender: bob,
      }),
    })
    expect(adapter.sdkStores.chat.getState().getMessage(bob, 'reply-upd-1')?.replyTo?.id).toBe('target-1')
    bridge.emit({
      type: 'messageUpdated',
      account_jid: alice,
      conversation_jid: bob,
      message: makeMessage(alice, bob, 'reply-upd-1', {
        body: '[Encrypted OpenPGP message could not be decrypted]',
        reply_to_id: null,
        reply_to_sender: null,
      }),
    })
    expect(adapter.sdkStores.chat.getState().getMessage(bob, 'reply-upd-1')?.replyTo).toBeUndefined()

    bridge.emit({
      type: 'messageReceived',
      account_jid: alice,
      message: makeMessage(alice, room, 'room-reply-upd-1', {
        sender_jid: `${room}/bob`,
        sender_nick: 'bob',
        body: '[Encrypted OpenPGP message could not be decrypted]',
        reply_to_id: null,
        reply_to_sender: null,
      }),
    })
    bridge.emit({
      type: 'messageUpdated',
      account_jid: alice,
      conversation_jid: room,
      message: makeMessage(alice, room, 'room-reply-upd-1', {
        sender_jid: `${room}/bob`,
        sender_nick: 'bob',
        body: 'decrypted reply',
        reply_to_id: 'room-orig-1',
        reply_to_sender: `${room}/alice`,
      }),
    })
    expect(
      adapter.sdkStores.room
        .getState()
        .messages.get(room)
        ?.find(m => m.id === 'room-reply-upd-1')?.replyTo?.id,
    ).toBe('room-orig-1')

    // R35 P1-2: PQC-pinned peer downgraded to classical key MUST report `kind: 'unusable'`
    // with `code: 'pqc-downgrade'` in BOTH direct chats AND MUC rooms!
    const pqcPeer = 'pqc-downgraded@example.com'
    bridge.emit({
      type: 'openPgpStatusChanged',
      account_jid: alice,
      status: {
        hasKey: true,
        isLocked: false,
        recoveryNeeded: false,
        keychainBacked: true,
        publishedOnServer: true,
        pqcPinnedPeers: [pqcPeer],
        primaryKey: {
          fingerprint: 'A'.repeat(64),
          publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST\n-----END PGP PUBLIC KEY BLOCK-----',
          version: 6,
          isPostQuantum: true,
          keychainBacked: true,
          primaryAlgorithm: 'MlDsa87Ed448',
          encryptionAlgorithms: ['MlKem1024X448'],
          componentFingerprints: ['A'.repeat(64)],
          hasEncryptionSubkey: true,
          createdAt: '2026-01-01T00:00:00Z',
        },
        secondaryKeys: [],
        trustVerdict: { status: 'sealed' },
        ownKeyConflict: null,
      },
    })
    bridge.emit({
      type: 'peerKeysUpdated',
      account_jid: alice,
      peer_jid: pqcPeer,
      keys: [
        {
          peerJid: pqcPeer,
          fingerprint: 'B'.repeat(40),
          version: 4,
          isPostQuantum: false,
          isActive: true,
          primaryAlgorithm: 'Ed25519',
          encryptionAlgorithms: ['Cv25519'],
          createdAt: '2025-01-01T00:00:00Z',
          standing: { used: true, trust: 'verified', allowedDecisions: ['untrusted'] },
        },
      ],
    })
    const directSec = await adapter.e2ee.getConversationSecurity({ kind: 'direct', peer: pqcPeer })
    expect(directSec.kind).toBe('unusable')
    if (directSec.kind === 'unusable') {
      expect(directSec.problems[0]?.code).toBe('pqc-downgrade')
    }
    const mucSec = await adapter.e2ee.getConversationSecurity({
      kind: 'muc',
      room,
      participants: [alice, pqcPeer],
      required: true,
      eligible: true,
    })
    expect(mucSec.kind).toBe('unusable')
    if (mucSec.kind === 'unusable') {
      expect(mucSec.problems[0]?.code).toBe('pqc-downgrade')
    }

    // R36 P1-2: `queryRoomOpenPgpRecipients` enforces joined + members-only + non-anonymous,
    // propagates `<forbidden/>`, checks occupant coverage, and merges `affiliatedMembers`!
    const openRoom = 'open-room@conference.example.com'
    await expect(adapter.rooms.queryRoomOpenPgpRecipients(openRoom)).rejects.toThrow(/Join the room/)

    bridge.emit({
      type: 'mucJoined',
      account_jid: alice,
      room_jid: openRoom,
      nick: 'alice',
    })
    bridge.onCommand('getRoomInfo', cmd => {
      const target = (cmd as { room_jid: string }).room_jid
      if (target === openRoom) {
        return {
          jid: openRoom,
          name: 'Open',
          features: ['muc_open', 'muc_nonanonymous'],
          identities: [{ category: 'conference', type: 'text' }],
        }
      }
      return {
        jid: target,
        name: 'Private',
        features: ['muc_membersonly', 'muc_nonanonymous'],
        identities: [{ category: 'conference', type: 'text' }],
      }
    })
    await expect(adapter.rooms.queryRoomOpenPgpRecipients(openRoom)).rejects.toThrow(/members-only/)

    const secureRoom = 'secure-team@conference.example.com'
    bridge.emit({
      type: 'mucJoined',
      account_jid: alice,
      room_jid: secureRoom,
      nick: 'alice',
    })
    bridge.onCommand('queryMucAffiliations', () => {
      throw new Error('forbidden')
    })
    await expect(adapter.rooms.queryRoomOpenPgpRecipients(secureRoom)).rejects.toThrow(/forbidden/)

    bridge.onCommand('queryMucAffiliations', cmd => {
      const aff = (cmd as { affiliation: string }).affiliation
      if (aff === 'owner') return [{ jid: alice, affiliation: 'owner' }]
      if (aff === 'member') return [{ jid: 'carol@example.com', affiliation: 'member' }]
      return []
    })
    const recipients = await adapter.rooms.queryRoomOpenPgpRecipients(secureRoom)
    expect(recipients).toEqual([alice, 'carol@example.com'])
    expect(
      adapter.sdkStores.room
        .getState()
        .getRoom(secureRoom)
        ?.affiliatedMembers?.map(m => m.jid),
    ).toEqual(expect.arrayContaining([alice, 'carol@example.com']))

    // R37 P0-1: OpenPGP-required room MUST block plaintext polls, votes, closes, link previews,
    // explicit `encrypt: false`, AND fail closed when OpenPGP is disabled (never downgrading to plaintext)!
    setRoomRequiresOpenPgp(alice, secureRoom, true)
    await expect(
      adapter.messages.sendMessage(secureRoom, 'forced plain', { isGroupchat: true, encrypt: false }),
    ).rejects.toThrow(/OpenPGP is required/)
    await expect(
      adapter.rooms.sendWhisper(secureRoom, 'bob', 'leaked whisper'),
    ).rejects.toThrow(/OpenPGP is required/)
    await expect(
      adapter.rooms.sendWhisper(openRoom, 'bob', '', {
        attachment: {
          url: 'https://upload.example.com/blob.bin',
          encryption: {
            cipher: 'aes-256-gcm',
            key: new Uint8Array(32),
            iv: new Uint8Array(12),
          },
        },
      }),
    ).rejects.toThrow(/encrypted attachment/)
    await expect(
      adapter.messages.sendPoll(secureRoom, 'Secret?', ['Yes', 'No'], false, true),
    ).rejects.toThrow(/OpenPGP is required/)
    await expect(
      adapter.messages.votePoll(secureRoom, 'poll-1', ['👍'], true),
    ).rejects.toThrow(/OpenPGP is required/)
    await expect(
      adapter.messages.closePoll(secureRoom, 'poll-1', true),
    ).rejects.toThrow(/OpenPGP is required/)
    await expect(
      adapter.messages.sendLinkPreview(secureRoom, 'm1', { url: 'https://example.com', title: 'Leak' }, true),
    ).rejects.toThrow(/OpenPGP is required/)

    useEncryptionSettingsStore.getState().setOpenpgpEnabled(false, alice)
    await expect(
      adapter.messages.sendMessage(secureRoom, 'disabled pgp must fail closed', { isGroupchat: true }),
    ).rejects.toThrow(/OpenPGP is disabled/)
    await expect(
      adapter.messages.sendCorrection(secureRoom, 'm1', 'disabled pgp edit', { isGroupchat: true }),
    ).rejects.toThrow(/OpenPGP is disabled/)
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, alice)
    clearRoomOpenPgpPreferences(alice)

    // R38 P1-1: MUC `getConversationSecurity` discovers uncached participant keys, blocks on
    // distrusted participants, and returns `needsDecision` even when another member is trusted!
    const uncachedPqcPeer = 'uncached-pqc@example.com'
    const heldPeer = 'held-member@example.com'
    const distrustedPeer = 'distrusted-member@example.com'
    const failDiscPeer = 'fail-disc@example.com'

    bridge.emit({
      type: 'openPgpStatusChanged',
      account_jid: alice,
      status: {
        hasKey: true,
        isLocked: false,
        recoveryNeeded: false,
        keychainBacked: true,
        publishedOnServer: true,
        pqcPinnedPeers: [uncachedPqcPeer],
        primaryKey: {
          fingerprint: 'A'.repeat(64),
          publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST\n-----END PGP PUBLIC KEY BLOCK-----',
          version: 6,
          isPostQuantum: true,
          keychainBacked: true,
          primaryAlgorithm: 'MlDsa87Ed448',
          encryptionAlgorithms: ['MlKem1024X448'],
          componentFingerprints: ['A'.repeat(64)],
          hasEncryptionSubkey: true,
          createdAt: '2026-01-01T00:00:00Z',
        },
        secondaryKeys: [],
        trustVerdict: { status: 'sealed' },
        ownKeyConflict: null,
      },
    })
    bridge.onCommand('discoverPeerKeys', cmd => {
      const target = (cmd as { peer_jid: string }).peer_jid
      if (target === uncachedPqcPeer) {
        return [
          {
            peerJid: uncachedPqcPeer,
            fingerprint: 'D'.repeat(64),
            version: 6,
            isPostQuantum: true,
            isActive: true,
            primaryAlgorithm: 'MlDsa87Ed448',
            encryptionAlgorithms: ['MlKem1024X448'],
            createdAt: '2026-01-01T00:00:00Z',
            standing: { used: true, trust: 'verified', allowedDecisions: ['untrusted'] },
          },
        ]
      }
      if (target === failDiscPeer) {
        throw new Error('pep timeout')
      }
      return []
    })
    bridge.emit({
      type: 'peerKeysUpdated',
      account_jid: alice,
      peer_jid: heldPeer,
      keys: [
        {
          peerJid: heldPeer,
          fingerprint: 'E'.repeat(64),
          version: 6,
          isPostQuantum: true,
          isActive: true,
          primaryAlgorithm: 'MlDsa87Ed448',
          encryptionAlgorithms: ['MlKem1024X448'],
          createdAt: '2026-01-01T00:00:00Z',
          standing: {
            used: false,
            trust: 'untrusted',
            notUsedReason: 'awaiting-decision',
            allowedDecisions: ['verified', 'untrusted'],
          },
        },
      ],
    })
    bridge.emit({
      type: 'peerKeysUpdated',
      account_jid: alice,
      peer_jid: distrustedPeer,
      keys: [
        {
          peerJid: distrustedPeer,
          fingerprint: 'F'.repeat(64),
          version: 6,
          isPostQuantum: true,
          isActive: true,
          primaryAlgorithm: 'MlDsa87Ed448',
          encryptionAlgorithms: ['MlKem1024X448'],
          createdAt: '2026-01-01T00:00:00Z',
          standing: {
            used: false,
            trust: 'untrusted',
            notUsedReason: 'distrusted',
            allowedDecisions: ['verified'],
          },
        },
      ],
    })

    // 1. Uncached PQC-pinned peer in MUC MUST be discovered via PEP -> encrypted (not false pqc-downgrade!)
    const discoveredMucSec = await adapter.e2ee.getConversationSecurity({
      kind: 'muc',
      room: secureRoom,
      participants: [alice, uncachedPqcPeer],
      required: true,
      eligible: true,
    })
    expect(discoveredMucSec.kind).toBe('encrypted')
    if (discoveredMucSec.kind === 'encrypted') {
      expect(discoveredMucSec.memberCount).toBe(1)
      expect(discoveredMucSec.verifiedMembers).toBe(1)
    }

    // 2. Mixed trusted + held peer -> MUST return `needsDecision` (even with memberCount > 0!)
    const mixedDecisionSec = await adapter.e2ee.getConversationSecurity({
      kind: 'muc',
      room: secureRoom,
      participants: [alice, uncachedPqcPeer, heldPeer],
      required: true,
      eligible: true,
    })
    expect(mixedDecisionSec.kind).toBe('needsDecision')
    if (mixedDecisionSec.kind === 'needsDecision') {
      expect(mixedDecisionSec.peers).toEqual([heldPeer])
    }

    // 3. Mixed trusted + distrusted peer -> MUST return `unusable` with `code: 'distrusted'`
    const mixedDistrustSec = await adapter.e2ee.getConversationSecurity({
      kind: 'muc',
      room: secureRoom,
      participants: [alice, uncachedPqcPeer, distrustedPeer],
      required: true,
      eligible: true,
    })
    expect(mixedDistrustSec.kind).toBe('unusable')
    if (mixedDistrustSec.kind === 'unusable') {
      expect(mixedDistrustSec.problems.some(p => p.code === 'distrusted' && p.peer === distrustedPeer)).toBe(true)
    }

    // 4. Discovery error for a room participant -> MUST fail closed (`key-discovery-failed`)
    const failDiscSec = await adapter.e2ee.getConversationSecurity({
      kind: 'muc',
      room: secureRoom,
      participants: [alice, failDiscPeer],
      required: true,
      eligible: true,
    })
    expect(failDiscSec.kind).toBe('unusable')
    if (failDiscSec.kind === 'unusable') {
      expect(failDiscSec.problems.some(p => p.code === 'key-discovery-failed' && p.peer === failDiscPeer)).toBe(true)
    }

    adapter.destroy()
  })

  it('R40 P1-1 & P1-2: fails closed with E2EEEncryptionRequiredError for unencrypted forwarded.fromEncrypted, encrypted attachments/thumbnails, and wasEncrypted retries', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const openRoom = 'open@conference.example.com'

    const bridge = new MockCoreBridge('tauri')
    bridge.snapshot = {
      generatedAtMs: 70_000,
      unreadTotal: 0,
      accounts: [
        makeAccountSnapshot(alice, {
          conversations: [
            makeConversation(alice, bob),
            makeConversation(alice, openRoom, { kind: 'groupchat', occupantCount: 2 }),
          ],
        }),
      ],
    }
    bridge.onCommand('sendMessage', () => makeMessage(alice, bob, 'sent-1', { outgoing: true }))

    const adapter = new CoreBridgeClientAdapter({ bridge })
    await adapter.connect({ jid: alice, password: 'pw', server: 'example.com' })
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(false, alice)

    const forwardedFromEncrypted = {
      text: 'Top secret plaintext',
      author: 'carol@example.com',
      from: 'carol@example.com',
      timestamp: 1_767_225_600_000,
      fromEncrypted: true,
    }

    // 1. sendMessage with forwarded.fromEncrypted to unencrypted target MUST throw E2EEEncryptionRequiredError.
    await expect(
      adapter.messages.sendMessage(bob, 'Top secret plaintext', {
        forwarded: forwardedFromEncrypted,
      }),
    ).rejects.toBeInstanceOf(E2EEEncryptionRequiredError)

    // 2. resendMessage with forwarded.fromEncrypted (6th arg) MUST throw E2EEEncryptionRequiredError.
    await expect(
      adapter.messages.resendMessage(
        bob,
        'Top secret plaintext',
        'orig-1',
        undefined,
        undefined,
        forwardedFromEncrypted,
        false,
      ),
    ).rejects.toBeInstanceOf(E2EEEncryptionRequiredError)

    // 3. resendMessage with wasEncrypted=true when E2EE is now off MUST throw E2EEEncryptionRequiredError.
    await expect(
      adapter.messages.resendMessage(bob, 'Was encrypted text', 'orig-2', undefined, undefined, undefined, true),
    ).rejects.toBeInstanceOf(E2EEEncryptionRequiredError)

    // 4. sendMessage with encrypted attachment OR encrypted thumbnail to unencrypted target MUST throw E2EEEncryptionRequiredError.
    await expect(
      adapter.messages.sendMessage(bob, '', {
        encrypt: false,
        attachment: {
          url: 'https://upload.example.com/plain.png',
          thumbnail: {
            uri: 'https://upload.example.com/thumb.jpg',
            mediaType: 'image/jpeg',
            width: 100,
            height: 100,
            encryption: {
              cipher: 'aes-256-gcm',
              key: new Uint8Array(32).fill(1),
              iv: new Uint8Array(12).fill(2),
            },
          },
        },
      }),
    ).rejects.toBeInstanceOf(E2EEEncryptionRequiredError)

    // 5. rooms.sendWhisper with encrypted thumbnail MUST fail closed.
    await expect(
      adapter.rooms.sendWhisper(openRoom, 'bob', '', {
        attachment: {
          url: 'https://upload.example.com/plain.png',
          thumbnail: {
            uri: 'aesgcm://upload.example.com/thumb.jpg#1111',
            mediaType: 'image/jpeg',
            width: 100,
            height: 100,
          },
        },
      }),
    ).rejects.toThrow(/encrypted attachment/)

    // Confirm zero `sendMessage` or `sendMucWhisper` commands were dispatched!
    expect(
      bridge.dispatched.filter(c => c.type === 'sendMessage' || c.type === 'sendMucWhisper'),
    ).toHaveLength(0)

    adapter.destroy()
  })

  it('R41 P1-1 & P1-2: encrypts or blocks link previews for encrypted chats/messages and blocks unencrypted attachments/thumbnails in OpenPGP rooms', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const secureRoom = 'secure-r41@conference.example.com'

    const bridge = new MockCoreBridge('tauri')
    bridge.snapshot = {
      generatedAtMs: 71_000,
      unreadTotal: 0,
      accounts: [
        makeAccountSnapshot(alice, {
          conversations: [
            makeConversation(alice, bob),
            makeConversation(alice, secureRoom, { kind: 'groupchat', occupantCount: 2 }),
          ],
          recentMessages: {
            [bob]: [
              makeMessage(alice, bob, 'enc-m1', {
                origin_id: 'orig-enc-m1',
                body: 'https://secret.corp/doc',
                security: {
                  protocol_id: 'openpgp',
                  trust: 'verified',
                  fingerprint: 'A'.repeat(64),
                  notes: [],
                  decrypted_with_pqc: true,
                },
              }),
            ],
          },
        }),
      ],
    }

    const adapter = new CoreBridgeClientAdapter({ bridge })
    await adapter.connect({ jid: alice, password: 'pw', server: 'example.com' })

    // 1. Target message in store is encrypted while OpenPGP is disabled -> sendLinkPreview MUST fail closed!
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(false, alice)
    await expect(
      adapter.messages.sendLinkPreview(bob, 'orig-enc-m1', {
        url: 'https://secret.corp/doc',
        title: 'Secret',
      }),
    ).rejects.toBeInstanceOf(E2EEEncryptionRequiredError)
    expect(bridge.dispatched.filter(c => c.type === 'sendLinkPreview')).toHaveLength(0)

    // 2. When OpenPGP is enabled and Bob has an active key -> sendLinkPreview dispatches with `encrypt: true`!
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, alice)
    bridge.emit({
      type: 'openPgpStatusChanged',
      account_jid: alice,
      status: {
        hasKey: true,
        isLocked: false,
        recoveryNeeded: false,
        keychainBacked: true,
        publishedOnServer: true,
        pqcPinnedPeers: [],
        primaryKey: {
          fingerprint: 'A'.repeat(64),
          publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST\n-----END PGP PUBLIC KEY BLOCK-----',
          version: 6,
          isPostQuantum: true,
          keychainBacked: true,
          primaryAlgorithm: 'MlDsa87Ed448',
          encryptionAlgorithms: ['MlKem1024X448'],
          componentFingerprints: ['A'.repeat(64)],
          hasEncryptionSubkey: true,
          createdAt: '2026-01-01T00:00:00Z',
        },
        secondaryKeys: [],
        trustVerdict: { status: 'sealed' },
        ownKeyConflict: null,
      },
    })
    bridge.emit({
      type: 'peerKeysUpdated',
      account_jid: alice,
      peer_jid: bob,
      keys: [
        {
          peerJid: bob,
          fingerprint: 'B'.repeat(64),
          version: 6,
          isPostQuantum: true,
          isActive: true,
          primaryAlgorithm: 'MlDsa87Ed448',
          encryptionAlgorithms: ['MlKem1024X448'],
          createdAt: '2026-01-01T00:00:00Z',
          standing: { used: true, trust: 'verified', allowedDecisions: ['untrusted'] },
        },
      ],
    })
    await adapter.messages.sendLinkPreview(bob, 'orig-enc-m1', {
      url: 'https://secret.corp/doc',
      title: 'Secret',
    })
    expect(bridge.dispatched.at(-1)).toMatchObject({
      type: 'sendLinkPreview',
      to: bob,
      target_id: 'orig-enc-m1',
      encrypt: true,
    })

    // 3. R41 P1-2: OpenPGP-required room rejects unencrypted attachment and unencrypted thumbnail with `room-attachment-unencrypted`!
    setRoomRequiresOpenPgp(alice, secureRoom, true)
    await expect(
      adapter.messages.sendMessage(secureRoom, 'plain file', {
        isGroupchat: true,
        attachment: {
          url: 'https://upload.example.com/plain.png',
          mediaType: 'image/png',
        },
      }),
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof E2EEPluginError && err.code === 'room-attachment-unencrypted',
    )

    await expect(
      adapter.messages.sendMessage(secureRoom, 'plain thumb', {
        isGroupchat: true,
        attachment: {
          url: 'https://upload.example.com/enc.bin',
          mediaType: 'image/png',
          encryption: {
            cipher: 'aes-256-gcm',
            key: new Uint8Array(32).fill(1),
            iv: new Uint8Array(12).fill(2),
          },
          thumbnail: {
            uri: 'https://upload.example.com/plain-thumb.jpg',
            mediaType: 'image/jpeg',
            width: 100,
            height: 100,
          },
        },
      }),
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof E2EEPluginError && err.code === 'room-attachment-unencrypted',
    )

    clearRoomOpenPgpPreferences(alice)
    adapter.destroy()
  })

  it('R43 P0-1 & P1-1: prevents 1:1 chat hijacking into room and populates contentAvailability so buildSavedMessage preserves decrypted incoming text', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'

    const bridge = new MockCoreBridge('tauri')
    bridge.snapshot = {
      generatedAtMs: 72_000,
      unreadTotal: 0,
      accounts: [
        makeAccountSnapshot(alice, {
          conversations: [makeConversation(alice, bob)],
          recentMessages: {
            [bob]: [
              makeMessage(alice, bob, 'incoming-enc-1', {
                outgoing: false,
                sender_jid: bob,
                body: 'Confidential incoming decrypted text',
                security: {
                  protocol_id: 'openpgp',
                  trust: 'verified',
                  fingerprint: 'B'.repeat(64),
                  notes: [],
                  decrypted_with_pqc: true,
                },
              }),
              makeMessage(alice, bob, 'incoming-rej-1', {
                outgoing: false,
                sender_jid: bob,
                body: '[Encrypted OpenPGP message could not be decrypted]',
                security: {
                  protocol_id: 'openpgp',
                  trust: 'rejected',
                  fingerprint: null,
                  notes: ['signature verification failed'],
                  decrypted_with_pqc: false,
                },
              }),
            ],
          },
        }),
      ],
    }
    bridge.onCommand('sendMessage', () => makeMessage(alice, bob, 'sent-r43', { outgoing: true }))

    const adapter = new CoreBridgeClientAdapter({ bridge })
    await adapter.connect({ jid: alice, password: 'pw', server: 'example.com' })

    // P1-1: Mapped incoming verified OX message MUST have contentAvailability.state === 'ready'
    // so SDK `buildSavedMessage` preserves its decrypted text instead of wiping to ""!
    const chatMsgs = adapter.sdkStores.chat.getState().messages.get(bob) ?? []
    const incomingEnc = chatMsgs.find(m => m.id === 'incoming-enc-1')
    expect(incomingEnc?.contentAvailability).toEqual({ state: 'ready' })
    const saved = buildSavedMessage(incomingEnc!, alice)
    expect(saved.text).toBe('Confidential incoming decrypted text')

    // Rejected OX message MUST have contentAvailability.state === 'failed'
    const incomingRej = chatMsgs.find(m => m.id === 'incoming-rej-1')
    expect(incomingRej?.contentAvailability).toEqual({ state: 'failed', reason: 'signature-invalid' })

    // P0-1: Unsolicited mucJoined / mucOccupantUpdated for existing 1:1 peer `bob` MUST NOT add `bob` to rooms,
    // and sendMessage(bob, ...) MUST stay a 1:1 encrypted chat!
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, alice)
    bridge.emit({
      type: 'openPgpStatusChanged',
      account_jid: alice,
      status: {
        hasKey: true,
        isLocked: false,
        recoveryNeeded: false,
        keychainBacked: true,
        publishedOnServer: true,
        pqcPinnedPeers: [bob],
        primaryKey: {
          fingerprint: 'A'.repeat(64),
          publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST\n-----END PGP PUBLIC KEY BLOCK-----',
          version: 6,
          isPostQuantum: true,
          keychainBacked: true,
          primaryAlgorithm: 'MlDsa87Ed448',
          encryptionAlgorithms: ['MlKem1024X448'],
          componentFingerprints: ['A'.repeat(64)],
          hasEncryptionSubkey: true,
          createdAt: '2026-01-01T00:00:00Z',
        },
        secondaryKeys: [],
        trustVerdict: { status: 'sealed' },
        ownKeyConflict: null,
      },
    })
    bridge.emit({
      type: 'peerKeysUpdated',
      account_jid: alice,
      peer_jid: bob,
      keys: [
        {
          peerJid: bob,
          fingerprint: 'B'.repeat(64),
          version: 6,
          isPostQuantum: true,
          isActive: true,
          primaryAlgorithm: 'MlDsa87Ed448',
          encryptionAlgorithms: ['MlKem1024X448'],
          createdAt: '2026-01-01T00:00:00Z',
          standing: { used: true, trust: 'verified', allowedDecisions: ['untrusted'] },
        },
      ],
    })
    bridge.emit({ type: 'mucJoined', account_jid: alice, room_jid: bob, nick: 'alice' })
    bridge.emit({
      type: 'mucOccupantUpdated',
      account_jid: alice,
      occupant: {
        roomJid: bob,
        nick: 'bob',
        affiliation: 'member',
        role: 'participant',
        realJid: bob,
        occupantId: undefined,
        hats: [],
        online: true,
      },
    })
    expect(adapter.sdkStores.room.getState().rooms.has(bob)).toBe(false)

    await adapter.messages.sendMessage(bob, 'Must remain encrypted 1:1')
    expect(bridge.dispatched.at(-1)).toMatchObject({
      type: 'sendMessage',
      to: bob,
      is_groupchat: false,
      encrypt: true,
    })

    // R44 P0-1: Brand-new 1:1 peer NOT yet in sdkStores.chat sending a message with spoofed
    // `<x xmlns='http://jabber.org/protocol/muc#user'/>` in `raw_xml` MUST land in `sdkStores.chat`
    // (NEVER hijacked into `sdkStores.room`!), and replies MUST stay encrypted 1:1!
    const carol = 'carol@example.com'
    bridge.emit({
      type: 'peerKeysUpdated',
      account_jid: alice,
      peer_jid: carol,
      keys: [
        {
          peerJid: carol,
          fingerprint: 'C'.repeat(64),
          version: 6,
          isPostQuantum: true,
          isActive: true,
          primaryAlgorithm: 'MlDsa87Ed448',
          encryptionAlgorithms: ['MlKem1024X448'],
          createdAt: '2026-01-01T00:00:00Z',
          standing: { used: true, trust: 'verified', allowedDecisions: ['untrusted'] },
        },
      ],
    })
    bridge.emit({
      type: 'messageReceived',
      account_jid: alice,
      message: makeMessage(alice, carol, 'carol-spoof-1', {
        outgoing: false,
        sender_jid: carol,
        sender_nick: null,
        occupant_id: null,
        body: 'First DM with spoofed muc#user',
        raw_xml:
          "<message xmlns='jabber:client' type='chat' from='carol@example.com/res'><x xmlns='http://jabber.org/protocol/muc#user'/><body>First DM with spoofed muc#user</body></message>",
      }),
    })
    bridge.emit({
      type: 'conversationUpdated',
      account_jid: alice,
      conversation: makeConversation(alice, carol, { kind: 'chat', unread_count: 1 }),
    })
    expect(adapter.sdkStores.room.getState().rooms.has(carol)).toBe(false)
    expect(adapter.sdkStores.chat.getState().hasConversation(carol)).toBe(true)
    await adapter.messages.sendMessage(carol, 'Reply to Carol must stay encrypted 1:1')
    expect(bridge.dispatched.at(-1)).toMatchObject({
      type: 'sendMessage',
      to: carol,
      is_groupchat: false,
      encrypt: true,
    })

    // R45 P1-1: Saved messages MUST seal plaintext entries when OpenPGP is ready,
    // defer (never upload cleartext!) when vault is locked or own-key-conflicted,
    // and flush sealed once unlocked!
    bridge.onCommand('saveMessage', () => ({ itemId: 'opaque-uuid-1', saved: true }))
    bridge.onCommand('listSavedMessages', () => [])
    // 1. Lock the vault -> selfSealState() === 'locked', savedStore.sealState === 'locked'
    bridge.emit({
      type: 'openPgpStatusChanged',
      account_jid: alice,
      status: {
        hasKey: true,
        isLocked: true,
        recoveryNeeded: false,
        keychainBacked: true,
        publishedOnServer: true,
        pqcPinnedPeers: [bob],
        primaryKey: {
          fingerprint: 'A'.repeat(64),
          publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST\n-----END PGP PUBLIC KEY BLOCK-----',
          version: 6,
          isPostQuantum: true,
          keychainBacked: true,
          primaryAlgorithm: 'MlDsa87Ed448',
          encryptionAlgorithms: ['MlKem1024X448'],
          componentFingerprints: ['A'.repeat(64)],
          hasEncryptionSubkey: true,
          createdAt: '2026-01-01T00:00:00Z',
        },
        secondaryKeys: [],
        trustVerdict: { status: 'sealed' },
        ownKeyConflict: null,
      },
    })
    expect(adapter.e2ee.selfSealState()).toBe('locked')
    expect(adapter.sdkStores.saved.getState().sealState).toBe('locked')

    const beforeSaveCount = bridge.dispatched.filter(c => c.type === 'saveMessage').length
    // Save a plaintext message while locked -> MUST NOT upload cleartext!
    adapter.sdkStores.saved.getState().save({
      id: 'plain-save-1',
      conversationJid: carol,
      type: 'chat',
      from: carol,
      text: 'Plaintext message saved while locked',
      savedAt: 1_767_225_600_000,
      sentAt: 1_767_225_600_000,
      messageId: 'm-plain-1',
    })
    await Promise.resolve()
    expect(bridge.dispatched.filter(c => c.type === 'saveMessage')).toHaveLength(beforeSaveCount)

    // 2. Unlock the vault -> selfSealState() === 'ready', deferred save flushes with encrypt: true!
    bridge.emit({
      type: 'openPgpStatusChanged',
      account_jid: alice,
      status: {
        hasKey: true,
        isLocked: false,
        recoveryNeeded: false,
        keychainBacked: true,
        publishedOnServer: true,
        pqcPinnedPeers: [bob],
        primaryKey: {
          fingerprint: 'A'.repeat(64),
          publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST\n-----END PGP PUBLIC KEY BLOCK-----',
          version: 6,
          isPostQuantum: true,
          keychainBacked: true,
          primaryAlgorithm: 'MlDsa87Ed448',
          encryptionAlgorithms: ['MlKem1024X448'],
          componentFingerprints: ['A'.repeat(64)],
          hasEncryptionSubkey: true,
          createdAt: '2026-01-01T00:00:00Z',
        },
        secondaryKeys: [],
        trustVerdict: { status: 'sealed' },
        ownKeyConflict: null,
      },
    })
    await Promise.resolve()
    expect(adapter.e2ee.selfSealState()).toBe('ready')
    expect(adapter.sdkStores.saved.getState().sealState).toBe('ready')
    const saveCmd = [...bridge.dispatched].reverse().find(c => c.type === 'saveMessage') as
      | { encrypt?: boolean; body?: string }
      | undefined
    expect(saveCmd).toMatchObject({
      body: 'Plaintext message saved while locked',
      encrypt: true,
    })

    // R46 P0-1: Rust omits `ownKeyConflict` (`undefined`) via `skip_serializing_if = "Option::is_none"`.
    // `selfSealState()` MUST return `'ready'` when unlocked, `'unavailable'` when OpenPGP is disabled,
    // and NEVER falsely treat `ownKeyConflict === undefined` as `'locked'`!
    bridge.emit({
      type: 'openPgpStatusChanged',
      account_jid: alice,
      status: {
        hasKey: true,
        isLocked: false,
        recoveryNeeded: false,
        keychainBacked: true,
        publishedOnServer: true,
        pqcPinnedPeers: [bob],
        primaryKey: {
          fingerprint: 'A'.repeat(64),
          publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST\n-----END PGP PUBLIC KEY BLOCK-----',
          version: 6,
          isPostQuantum: true,
          keychainBacked: true,
          primaryAlgorithm: 'MlDsa87Ed448',
          encryptionAlgorithms: ['MlKem1024X448'],
          componentFingerprints: ['A'.repeat(64)],
          hasEncryptionSubkey: true,
          createdAt: '2026-01-01T00:00:00Z',
        },
        secondaryKeys: [],
        trustVerdict: { status: 'sealed' },
        // Intentionally omit `ownKeyConflict` (mirrors Rust serde skip_serializing_if)
      },
    })
    expect(adapter.e2ee.selfSealState()).toBe('ready')
    expect(adapter.sdkStores.saved.getState().sealState).toBe('ready')

    // Disabling OpenPGP transitions selfSealState() to 'unavailable' even if key exists
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(false, alice)
    expect(adapter.e2ee.selfSealState()).toBe('unavailable')
    expect(adapter.sdkStores.saved.getState().sealState).toBe('unavailable')

    // R46 P1-1: Offline save MUST NOT dispatch while disconnected, and MUST flush on reconnect!
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, alice)
    bridge.emit({
      type: 'connectionChanged',
      account_jid: alice,
      status: { state: 'disconnected' },
    })
    const savesBeforeOffline = bridge.dispatched.filter(c => c.type === 'saveMessage').length
    adapter.sdkStores.saved.getState().save({
      id: 'offline-save-1',
      conversationJid: carol,
      type: 'chat',
      from: carol,
      text: 'Saved while offline',
      savedAt: 1_767_225_700_000,
      sentAt: 1_767_225_700_000,
      messageId: 'm-offline-1',
    })
    await Promise.resolve()
    expect(bridge.dispatched.filter(c => c.type === 'saveMessage')).toHaveLength(savesBeforeOffline)

    // Reconnect -> pending offline save flushes sealed AND listSavedMessages hydrates!
    bridge.emit({
      type: 'connectionChanged',
      account_jid: alice,
      status: { state: 'connected' },
    })
    await Promise.resolve()
    expect(bridge.dispatched.filter(c => c.type === 'saveMessage').length).toBeGreaterThan(
      savesBeforeOffline,
    )
    expect(bridge.dispatched.some(c => c.type === 'listSavedMessages')).toBe(true)

    adapter.destroy()
  })

  it('preserves MUC capabilities, paginated history, roomMeta.lastMessage, and clears stale presence/prefs/drafts on snapshot rehydration', () => {
    const bridge = new MockCoreBridge()
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const carol = 'carol@example.com'
    const roomJid = 'dev@conference.example.com'
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

    // 1. Seed initial online presence for Bob + Carol, pinned/muted/draft state, and older paginated history
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        status: { state: 'connected' },
        roster: [
          { jid: bob, name: 'Bob', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null },
          { jid: carol, name: 'Carol', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null },
        ],
        contactPresences: {
          [bob]: [{ resource: 'desk', presenceType: 'available', show: 'chat', priority: 10 }],
          [carol]: [{ resource: 'mob', presenceType: 'available', show: 'away', priority: 5 }],
        },
        conversations: [
          makeConversation(alice, bob, {
            kind: 'chat',
            pinned: true,
            muted: true,
            draft_text: 'old chat draft',
          }),
          makeConversation(alice, roomJid, {
            kind: 'groupchat',
            name: 'Dev Room',
            muted: true,
            draft_text: 'old room draft',
            last_message_id: 'room-msg-2',
            last_message_preview: 'Latest room msg',
            last_message_at: 2000,
          }),
        ],
        bookmarks: [
          { room_jid: roomJid, name: 'Dev Room', nick: 'alice', autojoin: true, password: null, notify_level: null },
        ],
        joinedMucs: { [roomJid]: 'alice' },
        recentMessages: {
          [bob]: [
            makeMessage(alice, bob, 'chat-old-1', { timestamp_ms: 1000, body: 'Older chat page 1' }),
            makeMessage(alice, bob, 'chat-new-2', { timestamp_ms: 2000, body: 'Newer chat msg 2' }),
          ],
          [roomJid]: [
            makeMessage(alice, roomJid, 'room-old-1', {
              sender_jid: `${roomJid}/bob`,
              sender_nick: 'bob',
              timestamp_ms: 1000,
              body: 'Older room page 1',
            }),
            makeMessage(alice, roomJid, 'room-new-2', {
              sender_jid: `${roomJid}/bob`,
              sender_nick: 'bob',
              timestamp_ms: 2000,
              body: 'Newer room msg 2',
            }),
          ],
        },
      }),
    )

    // Set discovered MUC capabilities on roomStore that snapshots do not carry
    adapter.sdkStores.room.getState().updateRoom(roomJid, {
      supportsMAM: true,
      supportsReactions: true,
      supportsHats: true,
      supportsModeration: true,
      isMembersOnly: true,
      isNonAnonymous: true,
      isIrcGateway: true,
      isPrivate: true,
    })

    expect(adapter.sdkStores.roster.getState().getContact(bob)?.presence).toBe('online')
    expect(adapter.sdkStores.roster.getState().getContact(carol)?.presence).toBe('away')
    expect(adapter.sdkStores.chat.getState().drafts.get(bob)).toBe('old chat draft')
    expect(adapter.sdkStores.room.getState().drafts.get(roomJid)).toBe('old room draft')

    // 2. Rehydrate with Carol absent from `contactPresences`, Bob unpinned/unmuted/draft cleared,
    //    room draft cleared, and ONLY the newest message in `recentMessages`!
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        status: { state: 'connected' },
        roster: [
          { jid: bob, name: 'Bob', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null },
          { jid: carol, name: 'Carol', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null },
        ],
        contactPresences: {
          [bob]: [{ resource: 'desk', presenceType: 'available', priority: 10 }],
        },
        conversations: [
          makeConversation(alice, bob, {
            kind: 'chat',
            pinned: false,
            muted: false,
            draft_text: null,
          }),
          makeConversation(alice, roomJid, {
            kind: 'groupchat',
            name: 'Dev Room',
            muted: false,
            draft_text: null,
            last_message_id: 'room-new-2',
            last_message_preview: 'Latest room msg',
            last_message_at: 2000,
          }),
        ],
        bookmarks: [
          { room_jid: roomJid, name: 'Dev Room', nick: 'alice', autojoin: true, password: null, notify_level: null },
        ],
        joinedMucs: { [roomJid]: 'alice' },
        recentMessages: {
          [bob]: [makeMessage(alice, bob, 'chat-new-2', { timestamp_ms: 2000, body: 'Newer chat msg 2' })],
          [roomJid]: [],
        },
      }),
    )

    // Carol went offline -> stale presence & resources MUST be cleared!
    expect(adapter.sdkStores.roster.getState().getContact(carol)?.presence).toBe('offline')
    expect(adapter.sdkStores.roster.getState().getContact(carol)?.resources?.size ?? 0).toBe(0)
    expect(adapter.sdkStores.roster.getState().getContact(bob)?.presence).toBe('online')

    // Paginated older history MUST NOT be truncated for either 1:1 chats or rooms!
    expect(adapter.sdkStores.chat.getState().messages.get(bob)?.map(m => m.id)).toEqual([
      'chat-old-1',
      'chat-new-2',
    ])
    expect(adapter.sdkStores.room.getState().messages.get(roomJid)?.map(m => m.id)).toEqual([
      'room-old-1',
      'room-new-2',
    ])

    // MUC capability flags + roomMeta.lastMessage MUST survive snapshot rehydration!
    const hydratedRoom = adapter.sdkStores.room.getState().getRoom(roomJid)
    expect(hydratedRoom?.supportsMAM).toBe(true)
    expect(hydratedRoom?.supportsReactions).toBe(true)
    expect(hydratedRoom?.supportsHats).toBe(true)
    expect(hydratedRoom?.supportsModeration).toBe(true)
    expect(hydratedRoom?.isMembersOnly).toBe(true)
    expect(hydratedRoom?.isNonAnonymous).toBe(true)
    expect(hydratedRoom?.isIrcGateway).toBe(true)
    expect(hydratedRoom?.isPrivate).toBe(true)
    expect(adapter.sdkStores.room.getState().roomMeta.get(roomJid)?.lastMessage).toBeDefined()

    // Explicit false prefs and null drafts MUST propagate!
    const bobConv = adapter.sdkStores.chat.getState().conversations.get(bob) as
      | { pinned?: boolean; muted?: boolean }
      | undefined
    expect(bobConv?.pinned).toBe(false)
    expect(bobConv?.muted).toBe(false)
    expect(adapter.sdkStores.chat.getState().drafts.has(bob)).toBe(false)
    expect(adapter.sdkStores.room.getState().drafts.has(roomJid)).toBe(false)

    // aesgcm:// in `url` when `aesgcm_url` is null MUST still decode encryption keys!
    const aesUrl = `aesgcm://upload.example.com/a.bin#${'11'.repeat(12)}${'22'.repeat(32)}`
    const decoded = mapAttachmentRecord({
      url: aesUrl,
      aesgcm_url: null,
      media_type: 'image/png',
      name: 'pic.png',
      size: 123,
      width: 10,
      height: 10,
      thumbnail_url: null,
      hashes: [],
    })
    expect(decoded?.url).toBe('https://upload.example.com/a.bin')
    expect(decoded?.encryption?.cipher).toBe('aes-256-gcm')
    expect(decoded?.encryption?.iv).toHaveLength(12)
    expect(decoded?.encryption?.key).toHaveLength(32)

    // Disconnecting resets room membership & occupants cleanly
    bridge.emit({
      type: 'connectionChanged',
      account_jid: alice,
      status: { state: 'disconnected' },
    })
    const roomAfterDisconnect = adapter.sdkStores.room.getState().getRoom(roomJid)
    expect(roomAfterDisconnect?.joined).toBe(false)
    expect(roomAfterDisconnect?.isJoining).toBe(false)
    expect(roomAfterDisconnect?.occupants.size).toBe(0)

    adapter.destroy()
  })

  it('defers connecting status until local SQLite/IDB snapshot hydrates on cold boot auto-restore', async () => {
    const bridge = new MockCoreBridge('wasm-worker')
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'

    let resolveSnapshot!: (snap: UiSnapshot) => void
    let resolveConnect!: () => void
    let snapshotCalls = 0
    bridge.getSnapshot = async () => {
      snapshotCalls += 1
      if (snapshotCalls === 1) {
        return new Promise<UiSnapshot>(resolve => {
          resolveSnapshot = resolve
        })
      }
      return {
        generatedAtMs: 2000,
        unreadTotal: 1,
        accounts: [
          makeAccountSnapshot(alice, {
            status: { state: 'connected' },
            conversations: [makeConversation(alice, bob, { kind: 'chat', unread_count: 1 })],
          }),
        ],
      }
    }
    bridge.onCommand('connect', () => new Promise<void>(resolve => {
      resolveConnect = resolve
    }))

    const adapter = new CoreBridgeClientAdapter({
      bridge,
      accountJid: alice,
      discoverWebSocket: async () => 'wss://example.com/xmpp-websocket',
    })
    let localHydratedNotified = false
    adapter.onLocalSnapshotHydrated(() => {
      localHydratedNotified = true
    })

    const connectPromise = adapter.connect({
      jid: alice,
      password: 'secret',
      server: 'wss://example.com/xmpp-websocket',
      deferConnectingStatus: true,
    })

    // Wait for getSnapshot to be entered
    await vi.waitFor(() => {
      expect(resolveSnapshot).toBeTypeOf('function')
    })

    // Before local snapshot arrives, status MUST remain 'disconnected' (keeps startup spinner, no empty-shell flash!)
    expect(adapter.sdkStores.connection.getState().status).toBe('disconnected')
    expect(localHydratedNotified).toBe(false)

    // Resolve local SQLite/IDB snapshot BEFORE network connect completes!
    resolveSnapshot({
      generatedAtMs: 1000,
      unreadTotal: 1,
      accounts: [
        makeAccountSnapshot(alice, {
          status: { state: 'disconnected' },
          conversations: [makeConversation(alice, bob, { kind: 'chat', unread_count: 1 })],
        }),
      ],
    })

    await vi.waitFor(() => {
      expect(localHydratedNotified).toBe(true)
    })

    // Status transitions to 'connecting' atomically WITH Bob's cached conversation already present!
    expect(adapter.sdkStores.connection.getState().status).toBe('connecting')
    expect(adapter.sdkStores.chat.getState().hasConversation(bob)).toBe(true)

    resolveConnect()
    await connectPromise
    expect(adapter.sdkStores.connection.getState().status).toBe('online')

    adapter.destroy()
  })

  it('rejects SVG/HTML avatar MIME payloads, re-fetches on hash change, skips marking dropped non-roster peers, and retries failed batch chunks on reconnect without individual fallback spam', async () => {
    const bridge = new MockCoreBridge()
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const carol = 'carol@example.com'
    const stranger = 'stranger@example.com'
    const pngV1 = 'data:image/png;base64,AAAA'
    const pngV2 = 'data:image/png;base64,BBBB'

    let bobHash = 'hash-v1'
    let failCarolBatch = true
    bridge.onCommand('getCachedAvatars', (cmd) => {
      const jids = (cmd as { jids: string[] }).jids
      const avatars: Record<string, unknown> = {}
      for (const jid of jids) {
        if (jid === bob) {
          avatars[jid] = { dataUrl: pngV1, hash: 'hash-v1' }
        } else if (jid === stranger) {
          avatars[jid] = { dataUrl: pngV1, hash: 'stranger-h1' }
        }
      }
      return { avatars, cachedMisses: [] }
    })
    bridge.onCommand('fetchAvatarsBatch', (cmd) => {
      const jids = (cmd as { jids: string[] }).jids
      if (jids.includes(carol) && failCarolBatch) {
        throw new Error('network_disconnected')
      }
      const avatars: Record<string, unknown> = {}
      for (const jid of jids) {
        if (jid === bob) {
          avatars[jid] = { dataUrl: bobHash === 'hash-v2' ? pngV2 : pngV1, hash: bobHash }
        } else if (jid === carol) {
          avatars[jid] = { dataUrl: 'data:image/png;base64,CCCC', hash: 'carol-h1' }
        } else if (jid === alice) {
          // Malicious SVG payload MUST be rejected!
          avatars[jid] = { dataUrl: 'data:image/svg+xml;base64,PHN2Zy8+', hash: 'svg-bad' }
        }
      }
      return { avatars, cachedMisses: [] }
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

    // 1. Direct fetchAvatar with SVG or HTML MUST be rejected by strict raster MIME allowlist
    bridge.onCommand('fetchAvatar', (cmd) => {
      const target = (cmd as { jid: string }).jid
      if (target === alice) return { mediaType: 'image/svg+xml', dataBase64: 'PHN2Zy8+' }
      if (target === bob) return { dataUrl: 'data:text/html;base64,PGgxPkJhZDwvaDE+' }
      return null
    })
    expect(await adapter.profile.fetchOwnAvatar()).toBeNull()
    expect(adapter.sdkStores.connection.getState().ownAvatar).toBeNull()
    expect(await adapter.profile.refreshContactAvatar(bob)).toBeNull()

    // 2. Hydrate connected snapshot with Bob (roster), Carol (roster), and Stranger (1:1 chat ONLY, not in roster!)
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        status: { state: 'connected' },
        roster: [
          { jid: bob, name: 'Bob', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: 'hash-v1' },
          { jid: carol, name: 'Carol', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null },
        ],
        conversations: [makeConversation(alice, stranger, { kind: 'chat' })],
      }),
    )

    await vi.waitFor(() => {
      expect(adapter.sdkStores.roster.getState().getContact(bob)?.avatar).toBe(pngV1)
    })
    // Wait a tick for Phase 2 batch failure on Carol
    await new Promise(r => setTimeout(r, 20))

    // Malicious SVG for Alice MUST NOT have been applied!
    expect(adapter.sdkStores.connection.getState().ownAvatar).toBeNull()
    // Transient batch error MUST NOT fall back to individual fetchAvatar calls!
    const individualCarolFetches = bridge.dispatched.filter(
      c => c.type === 'fetchAvatar' && (c as { jid?: string }).jid === carol,
    )
    expect(individualCarolFetches).toHaveLength(0)

    // 3. Disconnect & reconnect after transient error heals -> Carol retries via batched fetchAvatarsBatch!
    failCarolBatch = false
    bridge.emit({ type: 'connectionChanged', account_jid: alice, status: { state: 'disconnected' } })
    bridge.emit({ type: 'connectionChanged', account_jid: alice, status: { state: 'connected' } })
    await vi.waitFor(() => {
      expect(adapter.sdkStores.roster.getState().getContact(carol)?.avatar).toBe('data:image/png;base64,CCCC')
    })

    // 4. Bob advertises a new avatar hash (`hash-v2`) mid-session -> MUST invalidate & re-fetch!
    bobHash = 'hash-v2'
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        status: { state: 'connected' },
        roster: [
          { jid: bob, name: 'Bob', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: 'hash-v2' },
          { jid: carol, name: 'Carol', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: 'carol-h1' },
          // Stranger is now added to roster -> because previous dropped non-roster apply did NOT mark hydrated,
          // stranger's cached avatar MUST now hydrate cleanly!
          { jid: stranger, name: 'Stranger', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: 'stranger-h1' },
        ],
      }),
    )

    await vi.waitFor(() => {
      expect(adapter.sdkStores.roster.getState().getContact(bob)?.avatar).toBe(pngV2)
      expect(adapter.sdkStores.roster.getState().getContact(stranger)?.avatar).toBe(pngV1)
    })

    adapter.destroy()
  })

  it('isolates E2EE state across account switches and clears revoked peer keys on same-account snapshot rehydration', async () => {
    const bridge = new MockCoreBridge()
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const charlie = 'charlie@example.com'
    const roomA = 'secret@conference.example.com'
    const peerKeyBob: PeerKeySummary = {
      peerJid: bob,
      fingerprint: 'B'.repeat(64),
      isActive: true,
      isPostQuantum: true,
      version: 6,
      primaryAlgorithm: 'MlDsa87Ed448',
      encryptionAlgorithms: ['MlKem1024X448'],
      standing: { trust: 'verified', used: true, allowedDecisions: ['untrusted'] },
      createdAt: '2026-01-01T00:00:00Z',
    }

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        status: { state: 'connected' },
        openpgp: {
          hasKey: true,
          isLocked: false,
          publishedOnServer: true,
          pqcPinnedPeers: [bob],
          secondaryKeys: [],
          trustVerdict: { status: 'sealed' },
          primaryKey: {
            fingerprint: 'A'.repeat(64),
            publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST\n-----END PGP PUBLIC KEY BLOCK-----',
            keychainBacked: true,
            createdAt: '2026-01-01T00:00:00Z',
            componentFingerprints: ['A'.repeat(64)],
            version: 6,
            primaryAlgorithm: 'MlDsa87Ed448',
            encryptionAlgorithms: ['MlKem1024X448'],
            isPostQuantum: true,
            hasEncryptionSubkey: true,
          },
        },
        peerKeys: { [bob]: [peerKeyBob] },
        conversations: [
          makeConversation(alice, bob, { kind: 'chat', forcedPlaintext: true }),
          makeConversation(alice, roomA, { kind: 'groupchat', room_require_openpgp: true }),
        ],
      }),
    )

    expect(adapter.e2ee.openpgpPlugin.getKeyDecisions(bob)['B'.repeat(64)]).toBe('verified')
    expect(adapter.e2ee.openpgpPlugin.getOwnFingerprint()).toBe('A'.repeat(64))
    expect(adapter.e2ee.isRoomOpenPgpRequired(roomA)).toBe(true)

    // 1. Same-account snapshot rehydration where Bob's key was revoked/removed MUST clear Bob!
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        status: { state: 'connected' },
        openpgp: {
          hasKey: true,
          isLocked: false,
          publishedOnServer: true,
          pqcPinnedPeers: [],
          secondaryKeys: [],
          trustVerdict: { status: 'sealed' },
          primaryKey: {
            fingerprint: 'A'.repeat(64),
            publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST\n-----END PGP PUBLIC KEY BLOCK-----',
            keychainBacked: true,
            createdAt: '2026-01-01T00:00:00Z',
            componentFingerprints: ['A'.repeat(64)],
            version: 6,
            primaryAlgorithm: 'MlDsa87Ed448',
            encryptionAlgorithms: ['MlKem1024X448'],
            isPostQuantum: true,
            hasEncryptionSubkey: true,
          },
        },
        peerKeys: {},
        conversations: [makeConversation(alice, bob, { kind: 'chat', forcedPlaintext: false })],
      }),
    )
    expect(adapter.e2ee.openpgpPlugin.getKeyDecisions(bob)).toEqual({})
    expect(adapter.e2ee.isRoomOpenPgpRequired(roomA)).toBe(false)

    // Re-seed Alice with Bob's key & room requirement, then switch the SAME adapter to Account B!
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        status: { state: 'connected' },
        peerKeys: { [bob]: [peerKeyBob] },
        conversations: [
          makeConversation(alice, bob, { kind: 'chat', forcedPlaintext: true }),
          makeConversation(alice, roomA, { kind: 'groupchat', room_require_openpgp: true }),
        ],
      }),
    )
    expect(adapter.e2ee.openpgpPlugin.getKeyDecisions(bob)['B'.repeat(64)]).toBe('verified')

    // 2. Switching to Account B via `setAccountJid` / `connect` MUST wipe all Account A E2EE caches!
    adapter.e2ee.setAccountJid(charlie)
    expect(adapter.e2ee.openpgpPlugin.getKeyDecisions(bob)).toEqual({})
    expect(adapter.e2ee.openpgpPlugin.getOwnFingerprint()).toBeNull()
    expect(adapter.e2ee.openpgpPlugin.getTrustState()).toEqual({ status: 'uninitialized' })
    expect(adapter.e2ee.isRoomOpenPgpRequired(roomA)).toBe(false)

    // 3. Re-seed Charlie, then switch via `hydrateFromSnapshot(alice)` -> Charlie's caches MUST not leak!
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(charlie, {
        status: { state: 'connected' },
        peerKeys: { [bob]: [peerKeyBob] },
        conversations: [makeConversation(charlie, roomA, { kind: 'groupchat', room_require_openpgp: true })],
      }),
    )
    expect(adapter.e2ee.openpgpPlugin.getKeyDecisions(bob)['B'.repeat(64)]).toBe('verified')

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        status: { state: 'connected' },
        peerKeys: {},
        conversations: [],
      }),
    )
    expect(adapter.e2ee.openpgpPlugin.getKeyDecisions(bob)).toEqual({})
    expect(adapter.e2ee.isRoomOpenPgpRequired(roomA)).toBe(false)

    // 4. Tauri desktop restoreBackup MUST NOT leak backup passphrase into webPassphraseSession!
    const tauriPassSession = webPassphraseSession(alice)
    tauriPassSession.clear()
    bridge.onCommand('restoreBackup', () => ({ fingerprint: 'A'.repeat(64) }))
    await adapter.e2ee.openpgpPlugin.restoreBackup('desktop-secret-pass', { kind: 'pep' })
    expect(tauriPassSession.get()).toBeNull()

    adapter.destroy()
  })

  it('enforces sendsChatStates privacy opt-out, strict avatar upload validation, 1:1 E2EE poll fail-closed, and concurrent joinRoom error chaining', async () => {
    const bridge = new MockCoreBridge()
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const room = 'secret@conference.example.com'
    let allowChatStates = false
    const adapter = new CoreBridgeClientAdapter({
      bridge,
      accountJid: alice,
      shouldSendChatStates: () => allowChatStates,
    })

    // 1. Privacy opt-out: suppresses BOTH 1:1/MUC sendChatState AND whisper sendWhisperChatState!
    await adapter.messages.sendChatState(bob, 'composing')
    await adapter.rooms.sendWhisperChatState(room, 'bob', 'composing')
    expect(bridge.dispatched.filter(c => c.type === 'sendChatState' || c.type === 'sendWhisperChatState')).toHaveLength(0)

    allowChatStates = true
    await adapter.messages.sendChatState(bob, 'composing')
    await adapter.rooms.sendWhisperChatState(room, 'bob', 'composing')
    expect(bridge.dispatched.filter(c => c.type === 'sendChatState')).toHaveLength(1)
    expect(bridge.dispatched.filter(c => c.type === 'sendWhisperChatState')).toHaveLength(1)

    // 2. publishOwnAvatar & setRoomAvatar MUST reject SVG, HTML, and XML-metacharacter base64!
    await expect(
      adapter.profile.publishOwnAvatar('data:image/svg+xml;base64,PHN2Zy8+', 'image/svg+xml'),
    ).rejects.toThrow(/Unsupported avatar MIME/)
    await expect(
      adapter.profile.publishOwnAvatar('data:text/html;base64,PGgxPkJhZDwvaDE+', 'text/html'),
    ).rejects.toThrow(/Unsupported avatar MIME/)
    await expect(
      adapter.profile.setRoomAvatar(room, 'AAAA</BINVAL><evil/>', 'image/png'),
    ).rejects.toThrow(/Invalid base64 avatar payload/)
    await expect(
      adapter.profile.setRoomAvatar(room, 'data:image/svg+xml;base64,PHN2Zy8+', 'image/svg+xml'),
    ).rejects.toThrow(/Unsupported avatar MIME/)

    // Valid raster PNG succeeds and emits XML-safe <BINVAL>
    bridge.onCommand('sendRawIq', () => '<iq type="result"/>')
    await adapter.profile.setRoomAvatar(room, 'data:image/png;base64,AAAA', 'image/png')
    const avatarIq = [...bridge.dispatched].reverse().find(c => c.type === 'sendRawIq') as
      | { iq_xml?: string }
      | undefined
    expect(avatarIq?.iq_xml).toContain('<TYPE>image/png</TYPE><BINVAL>AAAA</BINVAL>')

    // 3. 1:1 sendPoll / votePoll / closePoll MUST fail closed with E2EEEncryptionRequiredError
    //    when OpenPGP encryption is required for the peer!
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, alice)
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        status: { state: 'connected' },
        openpgp: {
          hasKey: true,
          isLocked: false,
          publishedOnServer: true,
          pqcPinnedPeers: [bob],
          secondaryKeys: [],
          trustVerdict: { status: 'sealed' },
          primaryKey: {
            fingerprint: 'A'.repeat(64),
            publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST\n-----END PGP PUBLIC KEY BLOCK-----',
            keychainBacked: true,
            createdAt: '2026-01-01T00:00:00Z',
            componentFingerprints: ['A'.repeat(64)],
            version: 6,
            primaryAlgorithm: 'MlDsa87Ed448',
            encryptionAlgorithms: ['MlKem1024X448'],
            isPostQuantum: true,
            hasEncryptionSubkey: true,
          },
        },
        peerKeys: {
          [bob]: [
            {
              peerJid: bob,
              fingerprint: 'B'.repeat(64),
              isActive: true,
              isPostQuantum: true,
              version: 6,
              primaryAlgorithm: 'MlDsa87Ed448',
              encryptionAlgorithms: ['MlKem1024X448'],
              standing: { trust: 'verified', used: true, allowedDecisions: ['untrusted'] },
              createdAt: '2026-01-01T00:00:00Z',
            },
          ],
        },
      }),
    )
    await expect(
      adapter.messages.sendPoll(bob, 'Lunch?', ['A', 'B'], false, false),
    ).rejects.toBeInstanceOf(E2EEEncryptionRequiredError)
    await expect(
      adapter.messages.votePoll(bob, 'poll-1', ['👍'], false),
    ).rejects.toBeInstanceOf(E2EEEncryptionRequiredError)
    await expect(
      adapter.messages.closePoll(bob, 'poll-1', false),
    ).rejects.toBeInstanceOf(E2EEEncryptionRequiredError)
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(false, alice)

    // 4. Concurrent joinRoom() on failing room MUST chain Caller 1's joinResult() to RoomJoinError
    //    (NEVER prematurely resolving Caller 1)!
    await adapter.rooms.joinRoom(room, 'alice')
    const p1 = adapter.rooms.joinResult(room)
    await adapter.rooms.joinRoom(room, 'alice2', { password: 'wrong' })
    const p2 = adapter.rooms.joinResult(room)

    bridge.emit({
      type: 'error',
      account_jid: alice,
      code: 'muc_presence_not-authorized',
      message: `MUC error in ${room}: password required`,
    })
    await expect(p1).rejects.toBeInstanceOf(RoomJoinError)
    await expect(p2).rejects.toMatchObject({ condition: 'not-authorized', reason: 'wrong-password' })
    expect(adapter.sdkStores.room.getState().getRoom(room)?.isJoining).toBe(false)

    // 5. Nick-conflict retry error message clears isJoining and rejects with condition 'conflict'!
    await adapter.rooms.joinRoom(room, 'alice')
    const pConflict = adapter.rooms.joinResult(room)
    bridge.emit({
      type: 'error',
      account_jid: alice,
      code: 'muc_presence_conflict',
      message: `MUC nick-conflict retry failed to send for ${room}: stream closed`,
    })
    await expect(pConflict).rejects.toMatchObject({
      name: 'RoomJoinError',
      roomJid: room,
      condition: 'conflict',
    })
    expect(adapter.sdkStores.room.getState().getRoom(room)?.isJoining).toBe(false)

    // 6. refreshContactAvatar returns null (NOT raw hash string) when dataUrl is absent!
    bridge.onCommand('fetchAvatar', () => ({ hash: 'orphan-hash-only', dataUrl: null }))
    expect(await adapter.profile.refreshContactAvatar(bob)).toBeNull()

    adapter.destroy()
  })

  it('migrates legacy Web/PWA decrypt-only secondary keys and trust records/seal via WasmWorkerCoreBridge', async () => {
    const alice = 'alice@example.com'
    const primaryArmored =
      '-----BEGIN PGP PRIVATE KEY BLOCK-----\nPRIMARY_KEY_DATA\n-----END PGP PRIVATE KEY BLOCK-----'
    const secondaryArmored =
      '-----BEGIN PGP PRIVATE KEY BLOCK-----\nSECONDARY_KEY_DATA\n-----END PGP PRIVATE KEY BLOCK-----'
    const legacySlots: Record<string, Uint8Array> = {
      'e2ee/openpgp\0private-key': new TextEncoder().encode(primaryArmored),
      'e2ee/openpgp\0decrypt-only-keys': new TextEncoder().encode(JSON.stringify([secondaryArmored])),
      'e2ee/openpgp\0trust-records': new TextEncoder().encode(JSON.stringify({ peers: { 'bob@example.com': 'distrusted' } })),
      'e2ee/openpgp\0trust-seal': new TextEncoder().encode('-----BEGIN PGP SIGNATURE-----\nSEAL\n-----END PGP SIGNATURE-----'),
      'e2ee/openpgp\0trust-seal-written': new TextEncoder().encode('1'),
    }

    const mockWorker = new MockWorker()
    const dispatchedCommands: CoreCommand[] = []
    const origPost = mockWorker.postMessage.bind(mockWorker)
    mockWorker.postMessage = (msg: unknown) => {
      origPost(msg)
      const req = msg as WorkerRpcRequest
      queueMicrotask(() => {
        if (req.op === 'init') {
          mockWorker.emitMessage({ kind: 'response', id: req.id, ok: true, result: { version: '1.0', capabilities: [] } })
        } else if (req.op === 'readLegacyKeySlot') {
          const hit =
            req.storeName === 'kv' && !req.dbName.startsWith('fluux-e2ee:v2:')
              ? (legacySlots[req.key] ?? null)
              : null
          mockWorker.emitMessage({ kind: 'response', id: req.id, ok: true, result: hit })
        } else if (req.op === 'verifyExclusiveTskUid') {
          mockWorker.emitMessage({
            kind: 'response',
            id: req.id,
            ok: false,
            code: 'unsupported_op',
            message: 'unsupported in mock worker',
          })
        } else if (req.op === 'dispatch') {
          dispatchedCommands.push(req.command)
          if (req.command.type === 'getOpenPgpStatus') {
            mockWorker.emitMessage({
              kind: 'response',
              id: req.id,
              ok: true,
              result: makeAccountSnapshot(alice).openpgp,
            })
          } else {
            mockWorker.emitMessage({ kind: 'response', id: req.id, ok: true, result: { fingerprint: 'F'.repeat(64) } })
          }
        }
      })
    }

    const wasmBridge = new WasmWorkerCoreBridge({ workerFactory: () => mockWorker })
    await wasmBridge.init()
    const e2ee = new CoreBridgeE2EEAdapter({ bridge: wasmBridge, accountJid: alice })

    const migrated = await e2ee.openpgpPlugin.migrateLegacyWebKeySlot('my-passphrase')
    expect(migrated).toBe(true)

    const imports = dispatchedCommands.filter(c => c.type === 'importSecretKey') as Array<{
      type: 'importSecretKey'
      armored: string
      as_secondary?: boolean
    }>
    expect(imports).toHaveLength(2)
    expect(imports[0]).toMatchObject({ armored: primaryArmored, as_secondary: false })
    expect(imports[1]).toMatchObject({ armored: secondaryArmored, as_secondary: true })

    const trustImport = dispatchedCommands.find(c => c.type === 'importLegacyTrustState')
    expect(trustImport).toMatchObject({
      type: 'importLegacyTrustState',
      account_jid: alice,
      trust_records_json: JSON.stringify({ peers: { 'bob@example.com': 'distrusted' } }),
      trust_seal_written: true,
    })

    // Ambiguous `_`-colliding legacy DB (`a_b@example.com`) delegates ownership check to WASM Sequoia `verifyExclusiveTskUid`!
    const verifyCalls: Array<{ armored: string; expectedUid: string }> = []
    const origVerify = wasmBridge.verifyExclusiveTskUid.bind(wasmBridge)
    wasmBridge.verifyExclusiveTskUid = async (armored, expectedUid) => {
      verifyCalls.push({ armored, expectedUid })
      return expectedUid === 'xmpp:a_b@example.com'
    }
    const ambiguousE2ee = new CoreBridgeE2EEAdapter({ bridge: wasmBridge, accountJid: 'a_b@example.com' })
    const probeRes = await ambiguousE2ee.openpgpPlugin.checkLegacyWebKeySlot()
    expect(probeRes.found).toBe(true)
    expect(verifyCalls.some(c => c.expectedUid === 'xmpp:a_b@example.com')).toBe(true)
    wasmBridge.verifyExclusiveTskUid = origVerify

    wasmBridge.dispose()
  })

  it('hydrates resident 30s-idle Rust Core accounts via AccountRuntimeRegistry without re-authenticating', async () => {
    localStorage.clear()
    const alice = 'alice@example.com'
    const roomJid = 'heishui@conference.example.com'
    const bridge = new MockCoreBridge('tauri')
    bridge.snapshot = {
      generatedAtMs: Date.now(),
      unreadTotal: 4,
      accounts: [
        makeAccountSnapshot(alice, {
          boundJid: `${alice}/desktop`,
          status: { state: 'connected' },
          joinedMucs: { [roomJid]: 'alice' },
          bookmarks: [
            { room_jid: roomJid, name: 'Heishui', nick: 'alice', autojoin: true, password: null, notify_level: null },
          ],
          conversations: [
            makeConversation(alice, roomJid, {
              kind: 'groupchat',
              name: 'Heishui',
              unread_count: 4,
              draft_text: 'unsent room draft',
            }),
          ],
          occupantsByRoom: {
            [roomJid]: [
              { roomJid, nick: 'alice', affiliation: 'owner', role: 'moderator', hats: [], online: true },
              { roomJid, nick: 'bob', affiliation: 'member', role: 'participant', hats: [], online: true },
              { roomJid, nick: 'carol', affiliation: 'member', role: 'participant', hats: [], online: true },
            ],
          },
        }),
      ],
    }

    setRustCoreEnabledForTesting(true)
    setCoreBridgeSingleton(bridge)
    try {
      const registry = new AccountRuntimeRegistry()
      registry.start('en')

      await vi.waitFor(() => {
        const snap = registry.getSnapshot()
        expect(snap.active.account?.jid).toBe(alice)
        expect(snap.active.startupPending).toBe(false)
      })

      const activeClient = registry.getSnapshot().active.client
      const room = activeClient.sdkStores.room.getState().getRoom(roomJid)
      expect(room?.joined).toBe(true)
      expect(room?.occupants.size).toBe(3)
      expect(room?.unreadCount).toBe(4)
      expect(activeClient.sdkStores.room.getState().drafts.get(roomJid)).toBe('unsent room draft')
      // Resident connected account MUST NOT trigger a redundant `connect` / re-auth command!
      expect(bridge.dispatched.filter(c => c.type === 'connect')).toHaveLength(0)

      registry.getSnapshot().active.client.destroy()
    } finally {
      resetCoreBridgeSingleton()
      setRustCoreEnabledForTesting(null)
    }
  })

  it('awaits in-flight async WASM promises during worker dispose before calling free() and rejects new requests while disposing', async () => {
    const posted: WorkerMessageToMain[] = []
    let resolveInFlightDispatch!: (val: string) => void
    let shutdownCalls = 0
    let freeCalls = 0

    const fakeHandle: YakyuCoreWasmHandle = {
      set_event_callback: () => {},
      clear_event_callback: () => {},
      add_account: async () => '{}',
      connect_account: async () => '{}',
      dispatch: () =>
        new Promise<string>(resolve => {
          resolveInFlightDispatch = resolve
        }),
      snapshot: async () => '{"generatedAtMs":0,"accounts":[],"unreadTotal":0}',
      read_legacy_key_slot: async () => null,
      shutdown: () => {
        shutdownCalls += 1
      },
      free: () => {
        freeCalls += 1
      },
    }

    const handler = createWorkerMessageHandler(
      msg => posted.push(msg),
      async () => ({
        YakyuCoreWasm: class {
          static version() {
            return JSON.stringify({ version: '1.0.0', capabilities: [] })
          }
          constructor() {
            return fakeHandle
          }
        } as unknown as { new (): YakyuCoreWasmHandle; version(): string },
      }),
    )

    await handler({ kind: 'request', id: 'init-1', op: 'init' })

    // Start an in-flight async dispatch that has NOT resolved yet
    const inflightPromise = handler({
      kind: 'request',
      id: 'disp-1',
      op: 'dispatch',
      command: { type: 'refreshRoster', account_jid: 'alice@example.com' },
    })

    // Trigger dispose while dispatch is still in flight
    const disposePromise = handler({ kind: 'request', id: 'dispose-1', op: 'dispose' })
    await Promise.resolve()

    // shutdown() called immediately, free() MUST NOT be called while dispatch is still in flight!
    expect(shutdownCalls).toBe(1)
    expect(freeCalls).toBe(0)

    // New request arriving while disposing MUST be rejected with code: 'disposed'
    await handler({ kind: 'request', id: 'late-1', op: 'snapshot' })
    expect(posted.find(m => m.kind === 'response' && m.id === 'late-1')).toMatchObject({
      kind: 'response',
      id: 'late-1',
      ok: false,
      code: 'disposed',
    })

    // Resolve the in-flight dispatch -> dispose drains cleanly and THEN calls free()!
    resolveInFlightDispatch('{}')
    await Promise.all([inflightPromise, disposePromise])
    expect(freeCalls).toBe(1)
    expect(posted.find(m => m.kind === 'response' && m.id === 'dispose-1')).toMatchObject({
      kind: 'response',
      id: 'dispose-1',
      ok: true,
    })
  })

  it('normalizes mixed-case bare JID in presenceUpdated while preserving case-sensitive resourcepart', () => {
    const adapter = new CoreBridgeClientAdapter({
      bridge: new MockCoreBridge('tauri'),
      accountJid: 'alice@example.com',
    })
    const stores = adapter.sdkStores
    projectSnapshotToSdkStores(
      {
        ...makeAccountSnapshot('alice@example.com'),
        roster: [
          {
            jid: 'bob@example.com',
            name: 'Bob',
            subscription: 'both',
            groups: [],
            ask_subscribe: false,
            avatar_hash: null,
          },
        ],
      },
      stores,
    )

    applyEventToSdkStores(
      {
        type: 'presenceUpdated',
        account_jid: 'alice@example.com',
        from: 'Bob@Example.COM/DeskTop',
        presence_type: 'available',
        show: 'away',
        status: 'Coffee break',
        priority: 5,
      },
      stores,
      'alice@example.com',
    )

    const bob = stores.roster.getState().getContact('bob@example.com')
    expect(bob?.presence).toBe('away')
    expect(bob?.statusMessage).toBe('Coffee break')
    expect(bob?.resources?.has('DeskTop')).toBe(true)

    applyEventToSdkStores(
      {
        type: 'presenceUpdated',
        account_jid: 'alice@example.com',
        from: 'BOB@EXAMPLE.COM/DeskTop',
        presence_type: 'unavailable',
      },
      stores,
      'alice@example.com',
    )
    expect(stores.roster.getState().getContact('bob@example.com')?.presence).toBe('offline')
  })

  it('merges MAM history into chatStore and roomStore and marks isHistoryComplete when complete=true', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const room = 'team@conference.example.com'
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

    projectSnapshotToSdkStores(
      {
        ...makeAccountSnapshot(alice),
        conversations: [
          makeConversation(alice, bob, { kind: 'chat' }),
          makeConversation(alice, room, { kind: 'groupchat' }),
        ],
        joinedMucs: { [room]: 'alice' },
        recentMessages: {
          [bob]: [makeMessage(alice, bob, 'm-new', { stanza_id: 'sid-new', timestamp_ms: 2_000 })],
          [room]: [
            makeMessage(alice, room, 'rm-new', {
              stanza_id: 'rsid-new',
              sender_jid: `${room}/bob`,
              sender_nick: 'bob',
              timestamp_ms: 2_000,
            }),
          ],
        },
      },
      adapter.sdkStores,
    )

    bridge.onCommand('fetchMam', () => ({ complete: true, first: 'sid-old', last: 'sid-old' }))
    bridge.onCommand('loadMessages', cmd => {
      if (cmd.type === 'loadMessages' && cmd.conversation_jid === bob) {
        return [makeMessage(alice, bob, 'm-old', { stanza_id: 'sid-old', body: 'Older DM', timestamp_ms: 1_000 })]
      }
      return [
        makeMessage(alice, room, 'rm-old', {
          stanza_id: 'rsid-old',
          sender_jid: `${room}/bob`,
          sender_nick: 'bob',
          body: 'Older Room',
          timestamp_ms: 1_000,
        }),
      ]
    })

    adapter.sdkStores.chat.getState().setActiveConversation(bob)
    adapter.sdkStores.room.getState().setActiveRoom(room)

    await adapter.messages.queryMAM({ with: bob, before: 'sid-new' })
    expect(adapter.sdkStores.chat.getState().getMAMQueryState(bob).isHistoryComplete).toBe(true)
    expect(adapter.sdkStores.chat.getState().messages.get(bob)?.some(m => m.id === 'm-old')).toBe(true)

    await adapter.messages.queryRoomMAM({ roomJid: room, before: 'rsid-new' })
    expect(adapter.sdkStores.room.getState().getRoomMAMQueryState(room).isHistoryComplete).toBe(true)
    expect(adapter.sdkStores.room.getState().messages.get(room)?.some(m => m.id === 'rm-old')).toBe(true)
  })

  it('updates non-resident chat and room previews when messageUpdated arrives after key import while deactivated', () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const room = 'team@conference.example.com'
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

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

    const dmLocked = makeMessage(alice, bob, 'dm-locked-1', {
      stanza_id: 'sid-dm-1',
      body: '[Encrypted OpenPGP message could not be decrypted]',
      security: lockedSec,
      timestamp_ms: 1_000,
    })
    const roomLocked = makeMessage(alice, room, 'rm-locked-1', {
      stanza_id: 'sid-rm-1',
      sender_jid: `${room}/bob`,
      sender_nick: 'bob',
      body: '[Encrypted OpenPGP message could not be decrypted]',
      security: lockedSec,
      timestamp_ms: 1_000,
    })

    projectSnapshotToSdkStores(
      {
        ...makeAccountSnapshot(alice),
        conversations: [
          makeConversation(alice, bob, { kind: 'chat', last_message_id: 'dm-locked-1' }),
          makeConversation(alice, room, { kind: 'groupchat', last_message_id: 'rm-locked-1' }),
        ],
        joinedMucs: { [room]: 'alice' },
        recentMessages: {
          [bob]: [dmLocked],
          [room]: [roomLocked],
        },
      },
      adapter.sdkStores,
    )

    // Simulate user navigating to Settings -> OpenPGP to import a key, which deactivates
    // the active conversation/room and evicts resident message slices.
    adapter.sdkStores.chat.getState().setActiveConversation(bob)
    adapter.sdkStores.chat.getState().setActiveConversation(null)
    adapter.sdkStores.room.getState().setActiveRoom(room)
    adapter.sdkStores.room.getState().setActiveRoom(null)
    expect(adapter.sdkStores.chat.getState().messages.get(bob) ?? []).toEqual([])
    expect(adapter.sdkStores.room.getState().messages.get(room) ?? []).toEqual([])

    // Core emits MessageUpdated after key import re-decryption while both are non-resident
    applyEventToSdkStores(
      {
        type: 'messageUpdated',
        account_jid: alice,
        conversation_jid: bob,
        message: { ...dmLocked, body: 'Decrypted DM after import', security: unlockedSec },
      },
      adapter.sdkStores,
      alice,
    )
    applyEventToSdkStores(
      {
        type: 'messageUpdated',
        account_jid: alice,
        conversation_jid: room,
        message: { ...roomLocked, body: 'Decrypted Room after import', security: unlockedSec },
      },
      adapter.sdkStores,
      alice,
    )

    const dmPreview = adapter.sdkStores.chat.getState().conversationMeta.get(bob)?.lastMessage
    expect(dmPreview?.body).toBe('Decrypted DM after import')
    expect(dmPreview?.contentAvailability).toEqual({ state: 'ready' })
    expect(dmPreview?.encryptedPayload).toBeUndefined()

    const rmPreview = adapter.sdkStores.room.getState().roomMeta.get(room)?.lastMessage
    expect(rmPreview?.body).toBe('Decrypted Room after import')
    expect(rmPreview?.contentAvailability).toEqual({ state: 'ready' })
    expect(rmPreview?.encryptedPayload).toBeUndefined()
  })

  it('fixes MAM default <before/>, backward before_id pagination, after maxAutoPages, isGroupchatMessage priority, rawStanzaCapture gating, fast_token without 3rd snapshot, occupant batching, and no-op conversationUpdated', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const room = 'dev@conference.example.com'
    const bridge = new MockCoreBridge('wasm-worker')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

    // 1. queryMAM / queryRoomMAM without cursor sends `before: ''` (<before/> = newest 50)
    bridge.onCommand('fetchMam', () => ({ complete: true, first: 'f1', last: 'l1' }))
    bridge.onCommand('loadMessages', () => [])
    await adapter.messages.queryMAM({ with: bob })
    expect(bridge.dispatched.find(c => c.type === 'fetchMam')).toMatchObject({
      type: 'fetchMam',
      with: bob,
      before: '',
      after: null,
    })

    bridge.dispatched.length = 0
    await adapter.messages.queryRoomMAM({ roomJid: room })
    expect(bridge.dispatched.find(c => c.type === 'fetchMam')).toMatchObject({
      type: 'fetchMam',
      archive_jid: room,
      before: '',
      after: null,
    })

    // 2. queryMAM backward pagination passes `before_id` to `loadMessages` so same-ms messages are never skipped
    const sameMs = 1_700_000_005_000
    projectSnapshotToSdkStores(
      {
        ...makeAccountSnapshot(alice),
        conversations: [makeConversation(alice, bob, { kind: 'chat' })],
        recentMessages: {
          [bob]: [makeMessage(alice, bob, 'anchor-id', { stanza_id: 'sid-anchor', timestamp_ms: sameMs })],
        },
      },
      adapter.sdkStores,
    )
    bridge.dispatched.length = 0
    await adapter.messages.queryMAM({ with: bob, before: 'sid-anchor' })
    expect(bridge.dispatched.find(c => c.type === 'loadMessages')).toMatchObject({
      type: 'loadMessages',
      conversation_jid: bob,
      before_timestamp_ms: sameMs,
      before_id: 'anchor-id',
    })

    // 3. queryMAM forward `after` honors `maxAutoPages` and filters rows strictly after anchor
    let pageCalls = 0
    bridge.onCommand('fetchMam', () => {
      pageCalls += 1
      return pageCalls === 1
        ? { complete: false, first: 'sid-p1', last: 'sid-p1-end' }
        : { complete: true, first: 'sid-p2', last: 'sid-p2-end' }
    })
    bridge.onCommand('loadMessages', () => [
      makeMessage(alice, bob, 'anchor-id', { stanza_id: 'sid-anchor', timestamp_ms: sameMs }),
      makeMessage(alice, bob, 'after-1', { stanza_id: 'sid-p1', body: 'After 1', timestamp_ms: sameMs + 100 }),
      makeMessage(alice, bob, 'after-2', { stanza_id: 'sid-p2', body: 'After 2', timestamp_ms: sameMs + 200 }),
    ])
    const forwardRes = await adapter.messages.queryMAM({
      with: bob,
      after: 'sid-anchor',
      maxAutoPages: 3,
    })
    expect(pageCalls).toBe(2)
    expect(forwardRes.messages.map(m => m.id)).toEqual(['after-1', 'after-2'])

    // 4. isGroupchatMessage checks occupant_id / sender_nick BEFORE chat.hasConversation
    const dualJid = 'migrated@conference.example.com'
    adapter.sdkStores.chat.getState().addConversation({
      id: dualJid,
      name: 'Migrated',
      type: 'chat',
      unreadCount: 0,
    })
    applyEventToSdkStores(
      {
        type: 'messageReceived',
        account_jid: alice,
        message: makeMessage(alice, dualJid, 'gc-1', {
          sender_jid: `${dualJid}/bob`,
          sender_nick: 'bob',
          occupant_id: 'occ-bob',
          body: 'Actually groupchat',
        }),
      },
      adapter.sdkStores,
      alice,
    )
    expect(adapter.sdkStores.room.getState().messages.get(dualJid)?.some(m => m.id === 'gc-1')).toBe(true)

    // 5. setRawStanzaCapture is OFF by default and toggles with console.setOpen and onStanza
    bridge.dispatched.length = 0
    adapter.sdkStores.console.getState().setOpen(true)
    expect(bridge.dispatched).toContainEqual({
      type: 'setRawStanzaCapture',
      account_jid: alice,
      enabled: true,
    })
    bridge.dispatched.length = 0
    adapter.sdkStores.console.getState().setOpen(false)
    expect(bridge.dispatched).toContainEqual({
      type: 'setRawStanzaCapture',
      account_jid: alice,
      enabled: false,
    })
    bridge.dispatched.length = 0
    const offStanza = adapter.onStanza(() => {})
    expect(bridge.dispatched).toContainEqual({
      type: 'setRawStanzaCapture',
      account_jid: alice,
      enabled: true,
    })
    bridge.dispatched.length = 0
    offStanza()
    expect(bridge.dispatched).toContainEqual({
      type: 'setRawStanzaCapture',
      account_jid: alice,
      enabled: false,
    })

    // 6. connectionChanged with `fast_token` persists FAST token WITHOUT calling redundant getSnapshot()
    saveFastToken(alice, { mechanism: 'HT-SHA-256-NONE', token: 'old-tok' })
    const getSnapshotSpy = vi.spyOn(bridge, 'getSnapshot')
    bridge.emit({
      type: 'connectionChanged',
      account_jid: alice,
      status: { state: 'connected' },
      bound_jid: `${alice}/web`,
      fast_token: {
        mechanism: 'HT-SHA-256-NONE',
        token: 'rotated-tok-99',
        userAgentId: 'ua-rotated-99',
      },
    })
    expect(getSnapshotSpy).not.toHaveBeenCalled()
    expect(fetchFastToken(alice)?.token).toBe('rotated-tok-99')
    expect(localStorage.getItem('fluux:user-agent-id')).toBe('ua-rotated-99')

    // 7. window 'online' listener dispatches verifyConnection({ force_ping: true })
    bridge.dispatched.length = 0
    window.dispatchEvent(new Event('online'))
    expect(bridge.dispatched).toContainEqual({
      type: 'verifyConnection',
      account_jid: alice,
      force_ping: true,
    })

    // 8. Batched mucOccupantUpdated flushes multiple occupants in a single store write
    let roomUpdates = 0
    const unsubRoom = adapter.sdkStores.room.subscribe(() => {
      roomUpdates += 1
    })
    bridge.emit({
      type: 'mucOccupantUpdated',
      account_jid: alice,
      occupant: { roomJid: room, nick: 'u1', hats: [], online: true },
    })
    bridge.emit({
      type: 'mucOccupantUpdated',
      account_jid: alice,
      occupant: { roomJid: room, nick: 'u2', hats: [], online: true },
    })
    bridge.emit({
      type: 'mucOccupantUpdated',
      account_jid: alice,
      occupant: { roomJid: room, nick: 'u3', hats: [], online: true },
    })
    await vi.waitFor(() => {
      expect(adapter.sdkStores.room.getState().getRoom(room)?.occupants.size).toBe(3)
    })
    // Room creation (if new) + 1 batched occupant add (NOT 3 separate addOccupant writes)
    expect(roomUpdates).toBeLessThanOrEqual(2)
    unsubRoom()

    adapter.destroy()
  })

  it('pipelines admin.fetchServerStats in ONE sendRawIqs batch, skips service subdomains, and publishes primary stats immediately before Batch 2', async () => {
    const alice = 'admin@example.com'
    const bridge = new MockCoreBridge()
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

    bridge.emit({
      type: 'connectionChanged',
      account_jid: alice,
      status: { state: 'connected' },
      bound_jid: `${alice}/desktop`,
    })

    const sendRawIqsBatches: Array<{ iq_xmls: string[]; timeout_ms?: number }> = []
    let releaseBatch2!: () => void
    const batch2Gate = new Promise<void>(resolve => {
      releaseBatch2 = resolve
    })

    bridge.onCommand('sendRawIqs', async cmd => {
      const c = cmd as { iq_xmls: string[]; timeout_ms?: number }
      sendRawIqsBatches.push({ iq_xmls: [...c.iq_xmls], timeout_ms: c.timeout_ms })
      if (sendRawIqsBatches.length === 1) {
        return {
          results: c.iq_xmls.map(xml => {
            if (xml.includes('get-registered-users-num')) {
              return {
                id: 'r1',
                ok: true,
                xml: `<iq type="result" from="example.com"><command xmlns="http://jabber.org/protocol/commands" node="http://jabber.org/protocol/admin#get-registered-users-num" status="completed"><x xmlns="jabber:x:data" type="result"><field var="registeredusersnum"><value>42</value></field></x></command></iq>`,
              }
            }
            if (xml.includes('get-online-users-num')) {
              return {
                id: 'r2',
                ok: true,
                xml: `<iq type="result" from="example.com"><command xmlns="http://jabber.org/protocol/commands" node="http://jabber.org/protocol/admin#get-online-users-num" status="completed"><x xmlns="jabber:x:data" type="result"><field var="onlineusersnum"><value>7</value></field></x></command></iq>`,
              }
            }
            if (xml.includes('get-online-users-list')) {
              return {
                id: 'r3',
                ok: true,
                xml: `<iq type="result" from="example.com"><command xmlns="http://jabber.org/protocol/commands" node="http://jabber.org/protocol/admin#get-online-users-list" status="completed"><x xmlns="jabber:x:data" type="result"><field var="onlineuserjids" type="jid-multi"><value>a@example.com/1</value><value>b@example.com/2</value></field></x></command></iq>`,
              }
            }
            if (xml.includes('jabber:iq:last')) {
              return {
                id: 'r4',
                ok: true,
                xml: `<iq type="result" from="example.com"><query xmlns="jabber:iq:last" seconds="86400"/></iq>`,
              }
            }
            if (xml.includes('jabber:iq:version')) {
              return {
                id: 'r5',
                ok: true,
                xml: `<iq type="result" from="example.com"><query xmlns="jabber:iq:version"><name>Prosody</name><version>0.12.4</version></query></iq>`,
              }
            }
            if (xml.includes('disco#items')) {
              return {
                id: 'r6',
                ok: true,
                xml: `<iq type="result" from="example.com"><query xmlns="http://jabber.org/protocol/disco#items"><item jid="conference.example.com"/><item jid="push.example.com"/><item jid="webpush.example.com"/><item jid="share.example.com"/><item jid="alt.example.org"/></query></iq>`,
              }
            }
            return { id: 'err', ok: false, error: 'feature-not-implemented' }
          }),
        }
      }
      // Batch 2 (alt.example.org vhost probe) pauses until we verify primary stats are ALREADY rendered!
      await batch2Gate
      return {
        results: c.iq_xmls.map(() => ({
          id: 'v2',
          ok: true,
          xml: `<iq type="result" from="alt.example.org"><query xmlns="http://jabber.org/protocol/disco#items" node="http://jabber.org/protocol/commands"><item jid="alt.example.org" node="http://jabber.org/protocol/admin#get-registered-users-num"/></query></iq>`,
        })),
      }
    })

    const statsPromise = adapter.admin.fetchServerStats()

    // Primary stats MUST already be populated in adminStore while Batch 2 is still in flight!
    await vi.waitFor(() => {
      const s = adapter.sdkStores.admin.getState().serverStats
      expect(s?.registeredUsers).toBe(42)
      expect(s?.onlineSessions).toBe(7)
      expect(s?.onlineUsers).toBe(2)
      expect(s?.uptimeSeconds).toBe(86400)
      expect(s?.version).toBe('Prosody 0.12.4')
      expect(s?.vhostCount).toBe(1)
    })

    // Batch 2 must ONLY probe `alt.example.org`, skipping `conference.`, `push.`, `webpush.`, `share.`!
    expect(sendRawIqsBatches).toHaveLength(2)
    expect(sendRawIqsBatches[0].timeout_ms).toBeLessThanOrEqual(5_000)
    expect(sendRawIqsBatches[1].iq_xmls).toHaveLength(1)
    expect(sendRawIqsBatches[1].iq_xmls[0]).toContain('to="alt.example.org"')

    releaseBatch2()
    const finalStats = await statsPromise
    expect(finalStats.vhostCount).toBe(2)
    expect(adapter.sdkStores.admin.getState().serverStats?.vhostCount).toBe(2)
    expect(adapter.sdkStores.admin.getState().vhosts).toEqual(['example.com', 'alt.example.org'])

    adapter.destroy()
  })

  it('protects local draft while setDraft RPC is in flight against stale ConversationUpdated echoes', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const bridge = new MockCoreBridge()
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
    await adapter.connect({ server: 'wss://example.com/ws', jid: alice, password: 'secret' })
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        status: { state: 'connected' },
        conversations: [makeConversation(alice, bob, { draft_text: 'old draft' })],
      }),
    )

    let releaseSetDraft!: () => void
    const setDraftGate = new Promise<void>(resolve => {
      releaseSetDraft = resolve
    })
    bridge.onCommand('setDraft', async () => {
      await setDraftGate
      return { ok: true }
    })
    bridge.onCommand('sendMessage', async () =>
      makeMessage(alice, bob, 'sent-1', { outgoing: true, body: 'hi', timestamp_ms: 5000 }),
    )

    // User clears the draft locally and sends the message: `sendMessage` cancels the pending
    // debounce timer (`draftTimers.delete(bob)`) and dispatches an in-flight `setDraft(bob, null)`.
    adapter.sdkStores.chat.getState().clearDraft(bob)
    await adapter.messages.sendMessage(bob, 'hi', { encrypt: false })

    // While setDraft(null) is still in flight (with draftTimers already cleared!), Rust emits
    // ConversationUpdated carrying the stale draft.
    bridge.emit({
      type: 'conversationUpdated',
      account_jid: alice,
      conversation: makeConversation(alice, bob, { draft_text: 'old draft' }),
    })

    // The local cleared draft MUST NOT flicker back to 'old draft'!
    expect(adapter.sdkStores.chat.getState().drafts.has(bob)).toBe(false)

    releaseSetDraft()
    await new Promise(resolve => setTimeout(resolve, 10))

    // After setDraft settles, legitimate external draft updates still apply normally.
    bridge.emit({
      type: 'conversationUpdated',
      account_jid: alice,
      conversation: makeConversation(alice, bob, { draft_text: 'synced from mobile' }),
    })
    expect(adapter.sdkStores.chat.getState().drafts.get(bob)).toBe('synced from mobile')

    adapter.destroy()
  })

  it('preserves message array reference when post-activation hydration and snapshot refresh return unchanged messages', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const bridge = new MockCoreBridge()
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
    const msg1 = makeMessage(alice, bob, 'stable-1', { timestamp_ms: 1000, body: 'Hello' })
    const msg2 = makeMessage(alice, bob, 'stable-2', { timestamp_ms: 2000, body: 'World' })

    bridge.onCommand('loadMessages', async () => [msg1, msg2])

    await adapter.connect({ server: 'wss://example.com/ws', jid: alice, password: 'secret' })
    const snap = makeAccountSnapshot(alice, {
      status: { state: 'connected' },
      conversations: [makeConversation(alice, bob, { last_message_id: 'stable-2', last_message_at: 2000 })],
      recentMessages: { [bob]: [msg1, msg2] },
    })
    adapter.hydrateFromSnapshot(snap)

    const initialRef = adapter.sdkStores.chat.getState().messages.get(bob)
    expect(initialRef).toHaveLength(2)

    // 1. Re-projecting an identical snapshot MUST keep the exact same array reference.
    adapter.hydrateFromSnapshot(snap)
    expect(adapter.sdkStores.chat.getState().messages.get(bob)).toBe(initialRef)

    // 2. Activating the conversation triggers `hydrateActiveConversationFromCore` (`loadMessages`),
    //    which returns identical rows — MUST keep the exact same array reference (zero post-switch flash).
    adapter.sdkStores.chat.getState().setActiveConversation(bob)
    await new Promise(resolve => setTimeout(resolve, 25))
    expect(adapter.sdkStores.chat.getState().messages.get(bob)).toBe(initialRef)

    // 3. When a genuine field change arrives (e.g. edited body), it MUST update to a new array!
    const editedMsg2 = makeMessage(alice, bob, 'stable-2', {
      timestamp_ms: 2000,
      body: 'World (edited)',
      edited_at_ms: 3000,
    })
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(alice, {
        status: { state: 'connected' },
        conversations: [makeConversation(alice, bob, { last_message_id: 'stable-2', last_message_at: 2000 })],
        recentMessages: { [bob]: [msg1, editedMsg2] },
      }),
    )
    const updatedRef = adapter.sdkStores.chat.getState().messages.get(bob)
    expect(updatedRef).not.toBe(initialRef)
    expect(updatedRef?.[1]?.body).toBe('World (edited)')

    adapter.destroy()
  })

  it('projects connectionSecurity and connectionMethod from snapshots, connectionChanged events, hydrate, and disconnect', async () => {
    const alice = 'alice@example.com'
    const bridge = new MockCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

    const level3DirectTls: ConnectionSecurity = {
      status: 'level3',
      route: 'direct-tls',
      identity: 'verified',
      version: { id: 0x0304, name: 'TLS 1.3' },
      group: { id: 0x11ec, name: 'X25519MLKEM768' },
      suite: { id: 0x1302, name: 'TLS_AES_256_GCM_SHA384' },
      obsolete: [],
    }
    const websocketSecurity: ConnectionSecurity = {
      status: 'unknown',
      route: 'websocket',
      identity: 'browser',
      version: null,
      group: null,
      suite: null,
      obsolete: [],
    }
    const startTlsLevel2: ConnectionSecurity = {
      status: 'level2',
      route: 'starttls',
      identity: 'verified',
      version: { id: 0x0304, name: 'TLS 1.3' },
      group: { id: 0x001d, name: 'X25519' },
      suite: { id: 0x1301, name: 'TLS_AES_128_GCM_SHA256' },
      obsolete: [],
    }

    // 1. AccountSnapshot.connectionSecurity projects into sdkStores.connection + connectionMethod ('proxy' for direct-tls)
    const snap = makeAccountSnapshot(alice, {
      status: { state: 'connected' },
      connectionSecurity: level3DirectTls,
    })
    projectSnapshotToSdkStores(snap, adapter.sdkStores)
    expect(adapter.sdkStores.connection.getState().connectionSecurity).toEqual(level3DirectTls)
    expect(adapter.sdkStores.connection.getState().connectionMethod).toBe('proxy')

    // hydrate.ts preserves connectionSecurity on snapshot & incremental connectionChanged
    let hydrated = hydrateSnapshot({ generatedAtMs: 1000, accounts: [snap], unreadTotal: 0 })
    expect(hydrated.accounts[alice]?.connectionSecurity).toEqual(level3DirectTls)

    // 2. CoreEvent::ConnectionChanged with websocket route projects connectionSecurity + connectionMethod 'websocket'
    const wsEvent: CoreEvent = {
      type: 'connectionChanged',
      account_jid: alice,
      status: { state: 'connected' },
      connection_security: websocketSecurity,
    }
    applyEventToSdkStores(wsEvent, adapter.sdkStores, alice)
    expect(adapter.sdkStores.connection.getState().connectionSecurity).toEqual(websocketSecurity)
    expect(adapter.sdkStores.connection.getState().connectionMethod).toBe('websocket')
    hydrated = applyCoreEvent(hydrated, wsEvent)
    expect(hydrated.accounts[alice]?.connectionSecurity).toEqual(websocketSecurity)

    // 3. CoreEvent::ConnectionChanged with starttls route maps connectionMethod -> 'proxy'
    applyEventToSdkStores(
      {
        type: 'connectionChanged',
        account_jid: alice,
        status: { state: 'connected' },
        connection_security: startTlsLevel2,
      },
      adapter.sdkStores,
      alice,
    )
    expect(adapter.sdkStores.connection.getState().connectionSecurity).toEqual(startTlsLevel2)
    expect(adapter.sdkStores.connection.getState().connectionMethod).toBe('proxy')

    // 4. Disconnected event without connection_security resets to { status: 'disconnected' } so stale TLS info never lingers
    const disconnectEvent: CoreEvent = {
      type: 'connectionChanged',
      account_jid: alice,
      status: { state: 'disconnected' },
    }
    applyEventToSdkStores(disconnectEvent, adapter.sdkStores, alice)
    expect(adapter.sdkStores.connection.getState().connectionSecurity).toEqual({
      status: 'disconnected',
    })
    hydrated = applyCoreEvent(hydrated, disconnectEvent)
    expect(hydrated.accounts[alice]?.connectionSecurity).toEqual({ status: 'disconnected' })

    // 5. Error event classifies ConnectionErrorKind and clears stale TLS info
    applyEventToSdkStores(
      {
        type: 'connectionChanged',
        account_jid: alice,
        status: { state: 'connected' },
        connection_security: level3DirectTls,
      },
      adapter.sdkStores,
      alice,
    )
    applyEventToSdkStores(
      {
        type: 'connectionChanged',
        account_jid: alice,
        status: {
          state: 'error',
          detail: 'Minimum connection level was not met (tls-error minimum-level)',
        },
      },
      adapter.sdkStores,
      alice,
    )
    expect(adapter.sdkStores.connection.getState().errorKind).toBe('connection-policy')
    expect(adapter.sdkStores.connection.getState().connectionSecurity).toEqual({
      status: 'disconnected',
    })

    // 6. disconnect() resets connectionSecurity to { status: 'disconnected' }
    applyEventToSdkStores(
      {
        type: 'connectionChanged',
        account_jid: alice,
        status: { state: 'connected' },
        connection_security: level3DirectTls,
      },
      adapter.sdkStores,
      alice,
    )
    await adapter.disconnect()
    expect(adapter.sdkStores.connection.getState().connectionSecurity).toEqual({
      status: 'disconnected',
    })

    // 7. Classifier covers upstream categories for Rust error strings
    expect(classifyCoreConnectionError('Minimum security level 2 not met')).toBe('connection-policy')
    expect(classifyCoreConnectionError('SASL auth refused: not-authorized')).toBe('auth')
    expect(classifyCoreConnectionError('Missing FAST responder proof')).toBe('auth')
    expect(classifyCoreConnectionError('TLS certificate expired: bad certificate')).toBe('tls-certificate')
    expect(classifyCoreConnectionError('TLS handshake failed: unexpected EOF')).toBe('tls-other')
    expect(classifyCoreConnectionError('TCP connection timed out')).toBe('timeout')
    expect(classifyCoreConnectionError('TCP connection refused')).toBe('connection-refused')

    adapter.destroy()
  })

  it('forwards Desktop minSecurityLevel in addAccount and rejects corrupted minimum values before connecting', async () => {
    const alice = 'alice@example.com'
    const restorePlatform = setPlatformForTesting({ shell: 'desktop', os: 'macos' })
    try {
      localStorage.clear()
      saveConnectionMinimum(alice, 2)

      const bridge = new MockCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

      await adapter.connect({
        jid: alice,
        password: 'secret-password',
        server: 'example.com',
        resource: 'desktop',
      })

      const addCmd = bridge.dispatched.find(c => c.type === 'addAccount')
      expect(addCmd).toMatchObject({
        type: 'addAccount',
        config: {
          jid: alice,
          minSecurityLevel: 2,
        },
      })
      expect(bridge.dispatched.some(c => c.type === 'connect')).toBe(true)

      // Raising minimum level and calling reconnectForPolicyChange() disconnects & re-dispatches addAccount with minSecurityLevel: 3
      saveConnectionMinimum(alice, 3)
      bridge.dispatched.length = 0
      adapter.connection.reconnectForPolicyChange()
      await vi.waitFor(() => {
        expect(bridge.dispatched).toContainEqual(
          expect.objectContaining({
            type: 'addAccount',
            config: expect.objectContaining({ jid: alice, minSecurityLevel: 3 }),
          }),
        )
      })
      expect(bridge.dispatched[0]).toEqual({ type: 'disconnect', account_jid: alice })
      expect(bridge.dispatched.some(c => c.type === 'connect')).toBe(true)

      // Corrupted localStorage minimum must throw ConnectionError('connection-policy')
      // and surface errorKind === 'connection-policy' BEFORE dispatching addAccount or connect!
      localStorage.setItem(`fluux:tls-minimum:${encodeURIComponent(alice)}`, 'invalid-level')
      const bridgeCorrupt = new MockCoreBridge('tauri')
      const adapterCorrupt = new CoreBridgeClientAdapter({ bridge: bridgeCorrupt, accountJid: alice })

      await expect(
        adapterCorrupt.connect({
          jid: alice,
          password: 'secret-password',
          server: 'example.com',
        }),
      ).rejects.toSatisfy(
        (err: unknown) => err instanceof ConnectionError && err.kind === 'connection-policy',
      )

      expect(bridgeCorrupt.initCalls).toBe(0)
      expect(bridgeCorrupt.dispatched).toHaveLength(0)
      expect(adapterCorrupt.sdkStores.connection.getState().status).toBe('error')
      expect(adapterCorrupt.sdkStores.connection.getState().errorKind).toBe('connection-policy')
      expect(adapterCorrupt.sdkStores.connection.getState().connectionSecurity).toEqual({
        status: 'disconnected',
      })

      // Connect failure from Rust classifies errorKind cleanly on connectionStore
      localStorage.clear()
      const bridgeFail = new MockCoreBridge('tauri')
      bridgeFail.onCommand('connect', () => {
        throw new Error('Minimum connection level was not met (tls-error minimum-level)')
      })
      const adapterFail = new CoreBridgeClientAdapter({ bridge: bridgeFail, accountJid: alice })
      await expect(
        adapterFail.connect({
          jid: alice,
          password: 'secret-password',
          server: 'example.com',
        }),
      ).rejects.toThrow(/Minimum connection level/)
      expect(adapterFail.sdkStores.connection.getState().errorKind).toBe('connection-policy')
      expect(adapterFail.sdkStores.connection.getState().status).toBe('error')
      expect(adapterFail.sdkStores.connection.getState().connectionSecurity).toEqual({
        status: 'disconnected',
      })

      adapter.destroy()
      adapterCorrupt.destroy()
      adapterFail.destroy()
    } finally {
      localStorage.clear()
      restorePlatform()
    }
  })

  it('keeps remembered-session auto-restore in reconnecting on transient 12s WebSocket timeout and recovers on online wake (never kicks to login)', async () => {
    const alice = 'alice@example.com'
    const bridge = new MockCoreBridge('wasm-worker')
    let connectAttempts = 0
    bridge.onCommand('connect', () => {
      connectAttempts += 1
      if (connectAttempts === 1) {
        throw new Error('XMPP error: operation timed out: WebSocket connection timed out after 12s')
      }
      return { connected: true, accountJid: alice }
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })

    // Saved-session auto-restore (`deferConnectingStatus: true`) MUST NOT reject or set `error`
    // on a transient WebSocket timeout — it stays in `reconnecting` and retries in background!
    await adapter.connect({
      jid: alice,
      server: 'wss://example.com/xmpp-websocket',
      rememberSession: true,
      deferConnectingStatus: true,
    })

    expect(connectAttempts).toBe(1)
    expect(adapter.sdkStores.connection.getState().status).toBe('reconnecting')
    expect(adapter.sdkStores.connection.getState().error).toBeNull()

    // Regaining connectivity (`online` event) triggers an immediate retry and transitions to `online`.
    window.dispatchEvent(new Event('online'))
    await vi.waitFor(() => {
      expect(connectAttempts).toBe(2)
      expect(adapter.sdkStores.connection.getState().status).toBe('online')
    })

    // Contrast: manual login (no `deferConnectingStatus`) MUST still surface the timeout error on LoginScreen.
    const bridgeManual = new MockCoreBridge('wasm-worker')
    bridgeManual.onCommand('connect', () => {
      throw new Error('XMPP error: operation timed out: WebSocket connection timed out after 12s')
    })
    const adapterManual = new CoreBridgeClientAdapter({ bridge: bridgeManual, accountJid: alice })
    await expect(
      adapterManual.connect({
        jid: alice,
        password: 'pw',
        server: 'wss://example.com/xmpp-websocket',
      }),
    ).rejects.toThrow(/timed out after 12s/i)
    expect(adapterManual.sdkStores.connection.getState().status).toBe('error')

    adapter.destroy()
    adapterManual.destroy()
  })

  it('narrows workerRestarted suppression to bridge.init() and recovers from mid-connect or finishConnectedSession crashes', async () => {
    const alice = 'alice@example.com'
    const room = 'general@conference.example.com'

    // 1. workerRestarted during bridge.init() inside connect() rejects pending room joins
    //    and suppresses re-entry so connect() completes once on the newly spawned worker.
    const bridgeInit = new MockCoreBridge('wasm-worker')
    let resolveInit: (() => void) | null = null
    bridgeInit.init = async () => {
      bridgeInit.initCalls += 1
      await new Promise<void>(resolve => {
        resolveInit = resolve
      })
    }
    const adapterInit = new CoreBridgeClientAdapter({ bridge: bridgeInit, accountJid: alice })
    await adapterInit.rooms.joinRoom(room, 'alice')
    const pendingJoin = adapterInit.rooms.joinResult(room)

    const connectDuringInit = adapterInit.connect({
      jid: alice,
      password: 'pw',
      server: 'wss://example.com/xmpp-websocket',
    })
    await vi.waitFor(() => {
      expect(resolveInit).not.toBeNull()
    })

    bridgeInit.emit({ type: 'workerRestarted' })
    await expect(pendingJoin).rejects.toThrow(/Worker restarted/)
    expect(bridgeInit.initCalls).toBe(1)
    expect(bridgeInit.dispatched.filter(c => c.type === 'addAccount')).toHaveLength(0)

    resolveInit!()
    await connectDuringInit
    expect(bridgeInit.dispatched.filter(c => c.type === 'addAccount')).toHaveLength(1)
    expect(bridgeInit.dispatched.filter(c => c.type === 'connect')).toHaveLength(1)
    expect(adapterInit.sdkStores.connection.getState().status).toBe('online')
    adapterInit.destroy()

    // 2. workerRestarted AFTER bridge.init() (while dispatch('connect') is in flight)
    //    MUST NOT be suppressed — it re-runs connect(), bumps connectGeneration, and re-sends addAccount + connect.
    const bridgeMidConnect = new MockCoreBridge('wasm-worker')
    let resolveFirstConnect: (() => void) | null = null
    let connectCallCount = 0
    bridgeMidConnect.onCommand('connect', () => {
      connectCallCount += 1
      if (connectCallCount === 1) {
        return new Promise<void>(resolve => {
          resolveFirstConnect = resolve
        })
      }
      return { connected: true }
    })
    const adapterMid = new CoreBridgeClientAdapter({ bridge: bridgeMidConnect, accountJid: alice })
    const firstConnectPromise = adapterMid.connect({
      jid: alice,
      password: 'pw',
      server: 'wss://example.com/xmpp-websocket',
    })
    await vi.waitFor(() => {
      expect(resolveFirstConnect).not.toBeNull()
    })

    bridgeMidConnect.emit({ type: 'workerRestarted' })
    await vi.waitFor(() => {
      expect(bridgeMidConnect.dispatched.filter(c => c.type === 'addAccount')).toHaveLength(2)
      expect(bridgeMidConnect.dispatched.filter(c => c.type === 'connect')).toHaveLength(2)
      expect(adapterMid.sdkStores.connection.getState().status).toBe('online')
    })
    resolveFirstConnect!()
    await firstConnectPromise
    expect(adapterMid.sdkStores.connection.getState().status).toBe('online')
    adapterMid.destroy()

    // 3. worker_crashed during finishConnectedSession's getSnapshot MUST return early
    //    WITHOUT marking status 'online'; subsequent workerRestarted recovers cleanly.
    const bridgeCrashSnap = new MockCoreBridge('wasm-worker')
    let snapCall = 0
    bridgeCrashSnap.getSnapshot = async () => {
      snapCall += 1
      if (snapCall === 2) {
        // Call 1 = pre-connect local snapshot, Call 2 = finishConnectedSession snapshot
        throw new CoreBridgeError('worker_crashed', 'WASM Core Worker crashed')
      }
      return { generatedAtMs: 1000, accounts: [], unreadTotal: 0 }
    }
    const adapterCrashSnap = new CoreBridgeClientAdapter({ bridge: bridgeCrashSnap, accountJid: alice })
    await adapterCrashSnap.connect({
      jid: alice,
      password: 'pw',
      server: 'wss://example.com/xmpp-websocket',
    })
    expect(adapterCrashSnap.sdkStores.connection.getState().status).not.toBe('online')
    expect(adapterCrashSnap.isConnected()).toBe(false)

    bridgeCrashSnap.emit({ type: 'workerRestarted' })
    await vi.waitFor(() => {
      expect(adapterCrashSnap.sdkStores.connection.getState().status).toBe('online')
      expect(adapterCrashSnap.isConnected()).toBe(true)
    })
    adapterCrashSnap.destroy()
  })

  it('guards all 10 OpenPGP lifecycle methods against post-await account switches (and re-locks stale unlockWithPasskey)', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const fpAlice = 'A'.repeat(64)
    const fpBob = 'B'.repeat(64)
    const fpOther = 'C'.repeat(64)
    const rawTsk =
      '-----BEGIN PGP PRIVATE KEY BLOCK-----\nFAKE_KEY_DATA\n-----END PGP PRIVATE KEY BLOCK-----'

    const makePrimaryKey = (fp: string) => ({
      fingerprint: fp,
      publicArmored: `-----BEGIN PGP PUBLIC KEY BLOCK-----\n${fp}\n-----END PGP PUBLIC KEY BLOCK-----`,
      keychainBacked: false,
      createdAt: '2026-01-01T00:00:00Z',
      componentFingerprints: [fp],
      version: 6,
      primaryAlgorithm: 'Ed25519',
      encryptionAlgorithms: ['Cv25519'],
      isPostQuantum: false,
      hasEncryptionSubkey: true,
    })

    const makeDeferred = <T,>() => {
      let resolve!: (value: T) => void
      let reject!: (reason?: unknown) => void
      const promise = new Promise<T>((res, rej) => {
        resolve = res
        reject = rej
      })
      return { promise, resolve, reject }
    }

    try {
      localStorage.clear()
      webPassphraseSession(alice).clear()
      webPassphraseSession(bob).clear()

      // 1. restoreBackupInternal (via restoreBackup)
      {
        const bridge = new MockCoreBridge('wasm-worker')
        const deferred = makeDeferred<{ fingerprint: string }>()
        bridge.onCommand('restoreBackup', () => deferred.promise)
        const onUnlocked = vi.fn()
        const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice, onEmitKeyUnlocked: onUnlocked })

        const op = e2ee.openpgpPlugin.restoreBackup('alice-pass', { kind: 'pep' })
        e2ee.setAccountJid(bob)
        deferred.resolve({ fingerprint: fpAlice })
        await op

        expect(webPassphraseSession(alice).get()).toBeNull()
        expect(webPassphraseSession(bob).get()).toBeNull()
        expect(localStorage.getItem(`fluux:openpgp:backed-up-fp:${bob}`)).toBeNull()
        expect(onUnlocked).not.toHaveBeenCalled()
        void e2ee.shutdown()
      }

      // 2. importRawTskFileInternal (via importKeyFromFile)
      {
        const bridge = new MockCoreBridge('wasm-worker')
        const deferred = makeDeferred<ReturnType<typeof makePrimaryKey>>()
        bridge.onCommand('importSecretKey', () => deferred.promise)
        const onUnlocked = vi.fn()
        const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice, onEmitKeyUnlocked: onUnlocked })

        const op = e2ee.openpgpPlugin.importKeyFromFile(rawTsk, 'alice-pass')
        e2ee.setAccountJid(bob)
        deferred.resolve(makePrimaryKey(fpAlice))
        await op

        expect(webPassphraseSession(alice).get()).toBeNull()
        expect(webPassphraseSession(bob).get()).toBeNull()
        expect(bridge.dispatched.some(c => c.type === 'publishPublicKey')).toBe(false)
        expect(onUnlocked).not.toHaveBeenCalled()
        void e2ee.shutdown()
      }

      // 3. retireAndGenerateIdentity
      {
        const bridge = new MockCoreBridge('wasm-worker')
        const deferred = makeDeferred<ReturnType<typeof makePrimaryKey>>()
        bridge.onCommand('generateOrUpgradeKey', () => deferred.promise)
        const onUnlocked = vi.fn()
        const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice, onEmitKeyUnlocked: onUnlocked })

        const op = e2ee.openpgpPlugin.retireAndGenerateIdentity('alice-pass')
        await vi.waitFor(() => {
          expect(bridge.dispatched.some(c => c.type === 'generateOrUpgradeKey')).toBe(true)
        })
        e2ee.setAccountJid(bob)
        deferred.resolve(makePrimaryKey(fpAlice))
        await op

        expect(webPassphraseSession(alice).get()).toBeNull()
        expect(webPassphraseSession(bob).get()).toBeNull()
        expect(onUnlocked).not.toHaveBeenCalled()
        void e2ee.shutdown()
      }

      // 4. retractSecretKeyBackup
      {
        const bridge = new MockCoreBridge('wasm-worker')
        const deferred = makeDeferred<string>()
        bridge.onCommand('sendRawIq', () => deferred.promise)
        const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice })

        localStorage.setItem(`fluux:openpgp:backed-up-fp:${bob}`, fpBob)
        const op = e2ee.openpgpPlugin.retractSecretKeyBackup()
        e2ee.setAccountJid(bob)
        deferred.resolve('<iq type="result"/>')
        await op

        expect(localStorage.getItem(`fluux:openpgp:backed-up-fp:${bob}`)).toBe(fpBob)
        localStorage.removeItem(`fluux:openpgp:backed-up-fp:${bob}`)
        void e2ee.shutdown()
      }

      // 5. deleteIdentity
      {
        const bridge = new MockCoreBridge('wasm-worker')
        const deferred = makeDeferred<void>()
        bridge.onCommand('deleteOpenPgpIdentity', () => deferred.promise)
        const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice })

        const op = e2ee.openpgpPlugin.deleteIdentity()
        e2ee.setAccountJid(bob)
        webPassphraseSession(bob).set('bob-pass')
        e2ee.applyAccountSnapshot(
          makeAccountSnapshot(bob, {
            openpgp: {
              hasKey: true,
              isLocked: false,
              publishedOnServer: true,
              pqcPinnedPeers: [],
              secondaryKeys: [],
              trustVerdict: { status: 'sealed' },
              primaryKey: makePrimaryKey(fpBob),
            },
          }),
        )
        deferred.resolve(undefined)
        await op

        expect(webPassphraseSession(bob).get()?.passphrase).toBe('bob-pass')
        expect(e2ee.openpgpPlugin.getOwnFingerprint()).toBe(fpBob)
        webPassphraseSession(bob).clear()
        void e2ee.shutdown()
      }

      // 6. installSelectedKey
      {
        const bridge = new MockCoreBridge('wasm-worker')
        const deferred = makeDeferred<{ fingerprint: string }>()
        bridge.onCommand('restoreBackup', () => deferred.promise)
        const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice })

        const op = e2ee.openpgpPlugin.installSelectedKey(
          '__yakyu_core_pep_backup__',
          'alice-pass',
          fpAlice,
        )
        e2ee.setAccountJid(bob)
        deferred.resolve({ fingerprint: fpAlice })
        await op

        expect(webPassphraseSession(alice).get()).toBeNull()
        expect(webPassphraseSession(bob).get()).toBeNull()
        expect(localStorage.getItem(`fluux:openpgp:backed-up-fp:${bob}`)).toBeNull()
        expect(bridge.dispatched.some(c => c.type === 'publishPublicKey')).toBe(false)
        void e2ee.shutdown()
      }

      // 7. checkBackupWithCode
      {
        const bridge = new MockCoreBridge('wasm-worker')
        const deferred = makeDeferred<{
          fingerprints: string[]
          primaryFingerprint: string
          packetsSha256: string
        }>()
        bridge.onCommand('verifyBackupCode', () => deferred.promise)
        const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice })
        localStorage.setItem(`fluux:openpgp:backed-up-fp:${bob}`, fpBob)

        const op = e2ee.openpgpPlugin.checkBackupWithCode('alice-pass')
        e2ee.setAccountJid(bob)
        deferred.resolve({
          fingerprints: [fpOther],
          primaryFingerprint: fpOther,
          packetsSha256: '1'.repeat(64),
        })
        await op

        expect(localStorage.getItem(`fluux:openpgp:backed-up-fp:${bob}`)).toBe(fpBob)
        localStorage.removeItem(`fluux:openpgp:backed-up-fp:${bob}`)
        void e2ee.shutdown()
      }

      // 8. unlock
      {
        const bridge = new MockCoreBridge('wasm-worker')
        const deferred = makeDeferred<ReturnType<typeof makePrimaryKey>>()
        bridge.onCommand('getOpenPgpStatus', () => ({
          hasKey: false,
          isLocked: false,
          publishedOnServer: false,
          pqcPinnedPeers: [],
          secondaryKeys: [],
          trustVerdict: { status: 'uninitialized' },
        }))
        bridge.onCommand('probeRemoteIdentity', () => ({
          publicKeys: [],
          hasSecretKeyBackup: false,
          ownKeyConflict: null,
        }))
        bridge.onCommand('generateOrUpgradeKey', () => deferred.promise)
        const onUnlocked = vi.fn()
        const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice, onEmitKeyUnlocked: onUnlocked })

        const op = e2ee.openpgpPlugin.unlock('alice-pass')
        await vi.waitFor(() => {
          expect(bridge.dispatched.some(c => c.type === 'generateOrUpgradeKey')).toBe(true)
        })
        e2ee.setAccountJid(bob)
        deferred.resolve(makePrimaryKey(fpAlice))
        const result = await op

        expect(result).toEqual({ recovered: false })
        expect(webPassphraseSession(alice).get()).toBeNull()
        expect(webPassphraseSession(bob).get()).toBeNull()
        expect(onUnlocked).not.toHaveBeenCalled()
        void e2ee.shutdown()
      }

      // 9. unlockWithPasskey — MUST re-lock targetAccount when stale, leave Bob untouched, and reject with AbortError
      {
        const bridge = new MockCoreBridge('wasm-worker')
        const deferred = makeDeferred<AccountSnapshot['openpgp']>()
        bridge.onCommand('unlockOpenPgp', () => deferred.promise)
        const onUnlocked = vi.fn()
        const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice, onEmitKeyUnlocked: onUnlocked })
        e2ee.applyAccountSnapshot(
          makeAccountSnapshot(alice, {
            openpgp: {
              hasKey: false,
              isLocked: true,
              lockedFingerprint: fpAlice,
              publishedOnServer: true,
              pqcPinnedPeers: [],
              secondaryKeys: [],
              trustVerdict: { status: 'uninitialized' },
            },
          }),
        )

        const op = e2ee.openpgpPlugin.unlockWithPasskey('alice-pass')
        e2ee.setAccountJid(bob)
        e2ee.applyAccountSnapshot(
          makeAccountSnapshot(bob, {
            openpgp: {
              hasKey: true,
              isLocked: false,
              publishedOnServer: true,
              pqcPinnedPeers: [],
              secondaryKeys: [],
              trustVerdict: { status: 'sealed' },
              primaryKey: makePrimaryKey(fpBob),
            },
          }),
        )
        deferred.resolve({
          hasKey: true,
          isLocked: false,
          publishedOnServer: true,
          pqcPinnedPeers: [],
          secondaryKeys: [],
          trustVerdict: { status: 'sealed' },
          primaryKey: makePrimaryKey(fpAlice),
        })

        await expect(op).rejects.toMatchObject({ name: 'AbortError' })
        expect(bridge.dispatched).toContainEqual({ type: 'lockOpenPgp', account_jid: alice })
        expect(e2ee.openpgpPlugin.getOwnFingerprint()).toBe(fpBob)
        expect(webPassphraseSession(alice).get()).toBeNull()
        expect(webPassphraseSession(bob).get()).toBeNull()
        expect(onUnlocked).not.toHaveBeenCalled()
        void e2ee.shutdown()
      }

      // 10. retryKeychainAccess (both refusal error guard and success guard)
      {
        const bridge = new MockCoreBridge('tauri')
        const deferredErr = makeDeferred<AccountSnapshot['openpgp']>()
        bridge.onCommand('unlockOpenPgp', () => deferredErr.promise)
        const onUnlocked = vi.fn()
        const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice, onEmitKeyUnlocked: onUnlocked })
        e2ee.applyAccountSnapshot(
          makeAccountSnapshot(alice, {
            openpgp: {
              hasKey: false,
              isLocked: true,
              recoveryNeeded: true,
              lockedFingerprint: fpAlice,
              publishedOnServer: true,
              pqcPinnedPeers: [],
              secondaryKeys: [],
              trustVerdict: { status: 'uninitialized' },
            },
          }),
        )

        const opErr = e2ee.openpgpPlugin.retryKeychainAccess()
        e2ee.setAccountJid(bob)
        deferredErr.reject(new Error('Keychain access refused by user'))
        await expect(opErr).rejects.toBeInstanceOf(E2EEPluginError)
        expect(e2ee.openpgpPlugin.isKeyStorageUnavailable()).toBe(false)
        expect(onUnlocked).not.toHaveBeenCalled()

        // Success path after account switch must not overwrite Bob's status or fire onUnlocked
        const deferredOk = makeDeferred<AccountSnapshot['openpgp']>()
        bridge.onCommand('unlockOpenPgp', () => deferredOk.promise)
        e2ee.setAccountJid(alice)
        e2ee.applyAccountSnapshot(
          makeAccountSnapshot(alice, {
            openpgp: {
              hasKey: false,
              isLocked: true,
              recoveryNeeded: true,
              lockedFingerprint: fpAlice,
              publishedOnServer: true,
              pqcPinnedPeers: [],
              secondaryKeys: [],
              trustVerdict: { status: 'uninitialized' },
            },
          }),
        )
        const opOk = e2ee.openpgpPlugin.retryKeychainAccess()
        e2ee.setAccountJid(bob)
        deferredOk.resolve({
          hasKey: true,
          isLocked: false,
          publishedOnServer: true,
          pqcPinnedPeers: [],
          secondaryKeys: [],
          trustVerdict: { status: 'sealed' },
          primaryKey: makePrimaryKey(fpAlice),
        })
        await opOk
        expect(e2ee.openpgpPlugin.getOwnFingerprint()).toBeNull()
        expect(bridge.dispatched.some(c => c.type === 'publishPublicKey')).toBe(false)
        expect(onUnlocked).not.toHaveBeenCalled()
        void e2ee.shutdown()
      }
    } finally {
      localStorage.clear()
      webPassphraseSession(alice).clear()
      webPassphraseSession(bob).clear()
    }
  })

  it('guards secondary async adapter methods (drafts, cache avatars, discoverMucService, private MDS, two-phase avatar hydration) across account switch', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const sharedPeer = 'peer@example.com'
    const sharedRoom = 'shared@conference.example.com'

    const makeDeferred = <T,>() => {
      let resolve!: (value: T) => void
      let reject!: (reason?: unknown) => void
      const promise = new Promise<T>((res, rej) => {
        resolve = res
        reject = rej
      })
      return { promise, resolve, reject }
    }

    // 1. messages.setDraft & flushPendingDrafts MUST NOT decrement Account B's inFlightDraftCounts
    {
      const bridge = new MockCoreBridge('wasm-worker')
      const aliceDirectDraft = makeDeferred<void>()
      const aliceFlushedDraft = makeDeferred<void>()
      const bobDraft = makeDeferred<void>()
      let aliceSetDraftCalls = 0
      bridge.onCommand('setDraft', (cmd) => {
        if (cmd.type === 'setDraft' && cmd.account_jid === alice) {
          aliceSetDraftCalls += 1
          return aliceSetDraftCalls === 1 ? aliceDirectDraft.promise : aliceFlushedDraft.promise
        }
        return bobDraft.promise
      })
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
      await adapter.connect({ jid: alice, password: 'pw', server: 'wss://example.com/ws' })

      const directPromise = adapter.messages.setDraft(sharedPeer, 'alice-direct')
      // Schedule a debounced draft on Alice so switching to Bob exercises flushPendingDrafts()
      adapter.sdkStores.chat.getState().setDraft(sharedPeer, 'alice-debounced')

      await adapter.connect({ jid: bob, password: 'pw', server: 'wss://example.com/ws' })
      // Seed Bob's local draft via snapshot projection (so no draftTimer exists — ONLY inFlightDraftCounts protects it)
      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(bob, {
          status: { state: 'connected' },
          conversations: [makeConversation(bob, sharedPeer, { draft_text: 'bob-local-draft' })],
        }),
      )
      const bobDraftPromise = adapter.messages.setDraft(sharedPeer, 'bob-local-draft')

      // Resolve BOTH of Alice's stale setDraft calls while Bob's draft is still in flight
      aliceDirectDraft.resolve(undefined)
      aliceFlushedDraft.resolve(undefined)
      await directPromise
      await Promise.resolve()

      // Hydrating a Bob snapshot with draft_text: null MUST NOT clobber Bob's local draft,
      // proving Bob's inFlightDraftCounts was NOT prematurely decremented by Alice!
      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(bob, {
          status: { state: 'connected' },
          conversations: [makeConversation(bob, sharedPeer, { draft_text: null })],
        }),
      )
      expect(adapter.sdkStores.chat.getState().getDraft(sharedPeer)).toBe('bob-local-draft')

      bobDraft.resolve(undefined)
      await bobDraftPromise
      adapter.destroy()
    }

    // 2. profile.restoreOwnAvatarFromCache / restoreContactAvatarFromCache / restoreRoomAvatarFromCache
    {
      const bridge = new MockCoreBridge('wasm-worker')
      const ownDef = makeDeferred<{ dataUrl: string; hash: string }>()
      const contactDef = makeDeferred<{ dataUrl: string; hash: string }>()
      const roomDef = makeDeferred<{ dataUrl: string; hash: string }>()
      bridge.onCommand('fetchAvatar', (cmd) => {
        if (cmd.type === 'fetchAvatar' && cmd.jid === alice) return ownDef.promise
        if (cmd.type === 'fetchAvatar' && cmd.jid === sharedPeer) return contactDef.promise
        return roomDef.promise
      })
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
      await adapter.connect({ jid: alice, password: 'pw', server: 'wss://example.com/ws' })

      const ownP = adapter.profile.restoreOwnAvatarFromCache()
      const contactP = adapter.profile.restoreContactAvatarFromCache(sharedPeer)
      const roomP = adapter.profile.restoreRoomAvatarFromCache(sharedRoom)

      await adapter.connect({ jid: bob, password: 'pw', server: 'wss://example.com/ws' })
      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(bob, {
          status: { state: 'connected' },
          roster: [{ jid: sharedPeer, name: 'Peer', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null }],
          bookmarks: [{ room_jid: sharedRoom, name: 'Shared', nick: 'bob', autojoin: true, password: null, notify_level: null }],
          conversations: [makeConversation(bob, sharedRoom, { kind: 'groupchat' })],
        }),
      )

      ownDef.resolve({ dataUrl: 'data:image/png;base64,QUFB', hash: 'alice-own-hash' })
      contactDef.resolve({ dataUrl: 'data:image/png;base64,QkJC', hash: 'alice-contact-hash' })
      roomDef.resolve({ dataUrl: 'data:image/png;base64,Q0ND', hash: 'alice-room-hash' })

      expect(await ownP).toBe(false)
      expect(await contactP).toBe(false)
      expect(await roomP).toBe(false)
      expect(adapter.sdkStores.connection.getState().ownAvatar).toBeNull()
      expect(adapter.sdkStores.roster.getState().getContact(sharedPeer)?.avatar).toBeUndefined()
      expect(adapter.sdkStores.room.getState().getRoom(sharedRoom)?.avatar).toBeUndefined()
      adapter.destroy()
    }

    // 3. admin.discoverMucService MUST NOT write Account A's MUC service into Account B's adminStore
    {
      const bridge = new MockCoreBridge('wasm-worker')
      const discoInfoDef = makeDeferred<string>()
      bridge.onCommand('sendRawIq', (cmd) => {
        if (cmd.type === 'sendRawIq' && cmd.iq_xml.includes('disco#items')) {
          return '<iq type="result"><query xmlns="http://jabber.org/protocol/disco#items"><item jid="conference.alice.example"/></query></iq>'
        }
        return discoInfoDef.promise
      })
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
      await adapter.connect({ jid: alice, password: 'pw', server: 'wss://example.com/ws' })

      const discoPromise = adapter.admin.discoverMucService()
      await vi.waitFor(() => {
        expect(
          bridge.dispatched.some(c => c.type === 'sendRawIq' && c.iq_xml.includes('disco#info')),
        ).toBe(true)
      })
      await adapter.connect({ jid: bob, password: 'pw', server: 'wss://other.example/ws' })

      discoInfoDef.resolve(
        '<iq type="result"><query xmlns="http://jabber.org/protocol/disco#info"><identity category="conference" type="text"/></query></iq>',
      )
      expect(await discoPromise).toBeNull()
      expect(adapter.sdkStores.admin.getState().getMucServiceJid()).toBeNull()
      adapter.destroy()
    }

    // 4. publishPrivateMdsDisplayed catch rollback MUST NOT erase Account B's lastPublishedPrivateMds
    {
      const bridge = new MockCoreBridge('wasm-worker')
      const aliceMdsDef = makeDeferred<string>()
      bridge.onCommand('sendRawIq', (cmd) => {
        if (cmd.type === 'sendRawIq' && cmd.iq_xml.includes('urn:xmpp:mds:displayed:0')) {
          if (cmd.account_jid === alice) return aliceMdsDef.promise
          return '<iq type="result"/>'
        }
        return '<iq type="result"/>'
      })
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
      await adapter.connect({ jid: alice, password: 'pw', server: 'wss://example.com/ws' })
      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(alice, {
          status: { state: 'connected' },
          bookmarks: [{ room_jid: sharedRoom, name: 'Shared', nick: 'alice', autojoin: true, password: null, notify_level: null }],
          conversations: [
            makeConversation(alice, sharedRoom, {
              kind: 'groupchat',
              unread_count: 1,
              last_message_id: 'shared-stanza-1',
            }),
          ],
          recentMessages: {
            [sharedRoom]: [
              makeMessage(alice, sharedRoom, 'm1', {
                stanza_id: 'shared-stanza-1',
                sender_jid: `${sharedRoom}/nick`,
                sender_nick: 'nick',
              }),
            ],
          },
        }),
      )
      adapter.sdkStores.room.getState().markAsRead(sharedRoom)
      await vi.waitFor(() => {
        expect(
          bridge.dispatched.some(
            c => c.type === 'sendRawIq' && c.account_jid === alice && c.iq_xml.includes('shared-stanza-1'),
          ),
        ).toBe(true)
      })

      // Switch to Bob and publish the SAME stanzaId for the same room
      await adapter.connect({ jid: bob, password: 'pw', server: 'wss://example.com/ws' })
      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(bob, {
          status: { state: 'connected' },
          bookmarks: [{ room_jid: sharedRoom, name: 'Shared', nick: 'bob', autojoin: true, password: null, notify_level: null }],
          conversations: [
            makeConversation(bob, sharedRoom, {
              kind: 'groupchat',
              unread_count: 1,
              last_message_id: 'shared-stanza-1',
            }),
          ],
          recentMessages: {
            [sharedRoom]: [
              makeMessage(bob, sharedRoom, 'm1', {
                stanza_id: 'shared-stanza-1',
                sender_jid: `${sharedRoom}/nick`,
                sender_nick: 'nick',
              }),
            ],
          },
        }),
      )
      adapter.sdkStores.room.getState().markAsRead(sharedRoom)
      await vi.waitFor(() => {
        expect(
          bridge.dispatched.filter(
            c => c.type === 'sendRawIq' && c.account_jid === bob && c.iq_xml.includes('shared-stanza-1'),
          ),
        ).toHaveLength(1)
      })

      // Reject Alice's stale MDS IQ; Bob's dedup cache MUST remain intact!
      aliceMdsDef.reject(new Error('network timeout'))
      await new Promise(resolve => setTimeout(resolve, 10))

      // Re-mark Bob unread -> read with the same stanzaId; if Bob's cache stayed intact, no 2nd IQ is sent
      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(bob, {
          status: { state: 'connected' },
          bookmarks: [{ room_jid: sharedRoom, name: 'Shared', nick: 'bob', autojoin: true, password: null, notify_level: null }],
          conversations: [
            makeConversation(bob, sharedRoom, {
              kind: 'groupchat',
              unread_count: 1,
              last_message_id: 'shared-stanza-1',
            }),
          ],
          recentMessages: {
            [sharedRoom]: [
              makeMessage(bob, sharedRoom, 'm1', {
                stanza_id: 'shared-stanza-1',
                sender_jid: `${sharedRoom}/nick`,
                sender_nick: 'nick',
              }),
            ],
          },
        }),
      )
      adapter.sdkStores.room.getState().markAsRead(sharedRoom)
      await new Promise(resolve => setTimeout(resolve, 10))
      expect(
        bridge.dispatched.filter(
          c => c.type === 'sendRawIq' && c.account_jid === bob && c.iq_xml.includes('shared-stanza-1'),
        ),
      ).toHaveLength(1)
      adapter.destroy()
    }

    // 5. runTwoPhaseAvatarHydration catch/finally MUST NOT pollute Account B's retry targets or clear Bob's in-flight set
    {
      const bridge = new MockCoreBridge('wasm-worker')
      const aliceBatch = makeDeferred<unknown>()
      const bobBatch = makeDeferred<unknown>()
      bridge.onCommand('getCachedAvatars', () => ({ entries: {}, cachedMisses: [] }))
      bridge.onCommand('fetchAvatarsBatch', (cmd) => {
        if (cmd.type === 'fetchAvatarsBatch' && cmd.account_jid === alice) {
          return aliceBatch.promise
        }
        return bobBatch.promise
      })
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: alice })
      await adapter.connect({ jid: alice, password: 'pw', server: 'wss://example.com/ws' })
      const runHydration = (acct: string, jids: string[]) =>
        (adapter as unknown as {
          runTwoPhaseAvatarHydration: (a: string, c: string[]) => Promise<void>
        }).runTwoPhaseAvatarHydration(acct, jids)

      const aliceHydrationP = runHydration(alice, [sharedPeer])
      await vi.waitFor(() => {
        expect(
          bridge.dispatched.some(c => c.type === 'fetchAvatarsBatch' && c.account_jid === alice),
        ).toBe(true)
      })

      await adapter.connect({ jid: bob, password: 'pw', server: 'wss://example.com/ws' })
      const bobHydrationP = runHydration(bob, [sharedPeer])
      const sharedPeerBatchesForBob = () =>
        bridge.dispatched.filter(
          c =>
            c.type === 'fetchAvatarsBatch' &&
            c.account_jid === bob &&
            c.jids.includes(sharedPeer),
        )
      await vi.waitFor(() => {
        expect(sharedPeerBatchesForBob()).toHaveLength(1)
      })

      // Reject Alice's stale fetchAvatarsBatch -> must neither add to Bob's avatarRetryTargets
      // nor remove sharedPeer from Bob's avatarNetworkInFlight!
      aliceBatch.reject(new Error('transport closed'))
      await aliceHydrationP

      // Calling resumeAvatarRetries() on Bob MUST be a no-op (no polluted retry targets)
      adapter.profile.resumeAvatarRetries()
      // Starting another hydration for Bob while Bob's batch is still in flight MUST be deduped
      // (proving Bob's avatarNetworkInFlight still contains sharedPeer)
      await runHydration(bob, [sharedPeer])
      expect(sharedPeerBatchesForBob()).toHaveLength(1)

      bobBatch.resolve({ entries: {}, cachedMisses: [] })
      await bobHydrationP
      adapter.destroy()
    }
  })

  it('guards migrateLegacyWebKeySlot and multi-step OpenPGP key mutations against mid-flight account switch', async () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    const fpAlice = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
    const fpOld = 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC'
    const makeDeferred = <T>() => {
      let resolve!: (val: T) => void
      let reject!: (err: unknown) => void
      const promise = new Promise<T>((res, rej) => {
        resolve = res
        reject = rej
      })
      return { promise, resolve, reject }
    }
    const makePrimaryKey = (fingerprint: string) => ({
      fingerprint,
      publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----',
      createdAt: '2026-01-01T00:00:00Z',
      version: 6,
      primaryAlgorithm: 'Ed25519',
      encryptionAlgorithms: ['ML-KEM-768+X25519'],
      isPostQuantum: true,
      keychainBacked: false,
      componentFingerprints: [fingerprint],
      hasEncryptionSubkey: true,
    })

    // 1. migrateLegacyWebKeySlot aborts cleanly if account switches while reading legacy IndexedDB
    {
      const bridge = Object.create(WasmWorkerCoreBridge.prototype) as WasmWorkerCoreBridge & {
        dispatched: CoreCommand[]
      }
      const dispatched: CoreCommand[] = []
      const readSlotDeferred = makeDeferred<Uint8Array | null>()
      Object.assign(bridge, {
        kind: 'wasm-worker',
        dispatched,
        init: vi.fn().mockResolvedValue(undefined),
        dispatch: vi.fn(async (cmd: CoreCommand) => {
          dispatched.push(cmd)
          return {}
        }),
        getSnapshot: vi.fn().mockResolvedValue({ generatedAtMs: 0, accounts: [], unreadTotal: 0 }),
        subscribe: vi.fn(() => () => {}),
        dispose: vi.fn().mockResolvedValue(undefined),
        readLegacyKeySlot: vi.fn(() => readSlotDeferred.promise),
        verifyExclusiveTskUid: vi.fn().mockResolvedValue(true),
      })

      const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice })
      const migrateP = e2ee.openpgpPlugin.migrateLegacyWebKeySlot('alice-pass')
      e2ee.setAccountJid(bob)
      readSlotDeferred.resolve(
        new TextEncoder().encode('-----BEGIN PGP PRIVATE KEY BLOCK-----\nfake\n-----END PGP PRIVATE KEY BLOCK-----'),
      )
      const migrated = await migrateP
      expect(migrated).toBe(false)
      expect(dispatched.some(c => c.type === 'importSecretKey')).toBe(false)
      expect(dispatched.some(c => c.type === 'importLegacyTrustState')).toBe(false)
      void e2ee.shutdown()
    }

    // 2. rotateEncryptionKey, rotatePrimaryKey, deletePrimaryKeyPromotingSecondary, importDecryptOnlyKey
    //    do not issue follow-up commands on Bob after an account switch mid-flight
    {
      const bridge = new MockCoreBridge('wasm-worker')
      const rotSubDeferred = makeDeferred<ReturnType<typeof makePrimaryKey>>()
      bridge.onCommand('rotateEncryptionSubkey', () => rotSubDeferred.promise)
      const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice })
      const p1 = e2ee.openpgpPlugin.rotateEncryptionKey('alice-backup-pass', true)
      e2ee.setAccountJid(bob)
      rotSubDeferred.resolve(makePrimaryKey(fpAlice))
      await p1
      expect(bridge.dispatched.some(c => c.type === 'createBackup')).toBe(false)
      void e2ee.shutdown()
    }

    {
      const bridge = new MockCoreBridge('wasm-worker')
      const rotPrimDeferred = makeDeferred<ReturnType<typeof makePrimaryKey>>()
      bridge.onCommand('rotatePrimaryKey', () => rotPrimDeferred.promise)
      const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice })
      const p2 = e2ee.openpgpPlugin.rotatePrimaryKey('alice-backup-pass', true)
      e2ee.setAccountJid(bob)
      rotPrimDeferred.resolve(makePrimaryKey(fpAlice))
      await p2
      expect(bridge.dispatched.some(c => c.type === 'createBackup')).toBe(false)
      void e2ee.shutdown()
    }

    {
      const bridge = new MockCoreBridge('wasm-worker')
      const listSecDeferred = makeDeferred<Array<{ fingerprint: string }>>()
      bridge.onCommand('listSecondaryKeys', () => listSecDeferred.promise)
      const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice })
      e2ee.applyAccountSnapshot(
        makeAccountSnapshot(alice, {
          openpgp: {
            hasKey: true,
            isLocked: false,
            publishedOnServer: true,
            pqcPinnedPeers: [],
            secondaryKeys: [],
            trustVerdict: { status: 'sealed' },
            primaryKey: makePrimaryKey(fpOld),
          },
        }),
      )
      const p3 = e2ee.openpgpPlugin.deletePrimaryKeyPromotingSecondary()
      e2ee.setAccountJid(bob)
      listSecDeferred.resolve([{ fingerprint: fpAlice }])
      await p3
      expect(bridge.dispatched.some(c => c.type === 'promoteSecondaryKey')).toBe(false)
      expect(bridge.dispatched.some(c => c.type === 'removeSecondaryKey')).toBe(false)
      expect(bridge.dispatched.some(c => c.type === 'retractServerPublishedKey')).toBe(false)
      void e2ee.shutdown()
    }

    {
      const bridge = new MockCoreBridge('wasm-worker')
      const listSecDeferred = makeDeferred<Array<{ fingerprint: string }>>()
      bridge.onCommand('listSecondaryKeys', () => listSecDeferred.promise)
      const e2ee = new CoreBridgeE2EEAdapter({ bridge, accountJid: alice })
      const p4 = e2ee.openpgpPlugin.importDecryptOnlyKey(
        '-----BEGIN PGP PRIVATE KEY BLOCK-----\nfake\n-----END PGP PRIVATE KEY BLOCK-----',
        'alice-pass',
      )
      e2ee.setAccountJid(bob)
      listSecDeferred.resolve([])
      const imported = await p4
      expect(imported).toEqual([])
      expect(bridge.dispatched.some(c => c.type === 'importSecretKey')).toBe(false)
      void e2ee.shutdown()
    }
  })
})
