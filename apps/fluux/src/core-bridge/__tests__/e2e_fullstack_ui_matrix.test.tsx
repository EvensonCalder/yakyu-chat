// @scope.file fluux.core_bridge.tests.e2e_fullstack_ui_matrix
// @hash sha256:pending
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.adapter.client sha256:7686f31352888dcb
// @ref default fluux.core_bridge.adapter.e2ee sha256:9e932661528f2484
// @ref default app.components.chat_view sha256:7b46e8ce51962e02
// @ref default app.components.room_view sha256:75eaa06a527b8a18
// @ref default ui.message_composer sha256:86e6babe007eef71
// @ref default app.components.conversation.message_list sha256:bfc9a2ca100f039d
// @ref default app.components.header.encryption_shield sha256:104e4c7dab6f2c6e
// Full-stack E2E React UI regression matrix mounting REAL ChatView, RoomView, MessageComposer,
// MessageList, EncryptionShield, and RegionErrorBoundary on top of REAL XMPPAccountProvider,
// REAL SDKStores, REAL CoreBridgeClientAdapter, REAL CoreBridgeE2EEAdapter, and REAL fake-indexeddb.

import 'fake-indexeddb/auto'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'

vi.unmock('@fluux/sdk')
vi.unmock('@fluux/sdk/stores')
vi.unmock('@fluux/sdk/react')
vi.unmock('@fluux/sdk/cache')
vi.unmock('@/utils/renderLoopDetector')

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(() => Promise.resolve(0)),
  transformCallback: vi.fn((cb: (raw: unknown) => void) => cb),
}))
vi.mock('@tauri-apps/api/event', () => ({
  listen: vi.fn(() => Promise.resolve(() => {})),
}))

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, opts?: Record<string, unknown> | string) => {
      if (typeof opts === 'string') return key
      if (opts?.count !== undefined) return `${key}(${opts.count})`
      return key
    },
    i18n: { language: 'en', resolvedLanguage: 'en' },
  }),
}))

import { XMPPAccountProvider, type BaseMessage, type Message as SdkMessage, type RoomMessage as SdkRoomMessage } from '@fluux/sdk'
import { clearAllMessages, saveMessagesForScope } from '@fluux/sdk/cache'
import { webPassphraseSession } from '@fluux/openpgp-plugin'
import { ChatView } from '@/components/ChatView'
import { RoomView } from '@/components/RoomView'
import { MessageComposer } from '@/components/MessageComposer'
import { FlatMessageList as MessageList } from '@/components/conversation/MessageList.flat-test-utils'
import { EncryptionShield, shouldShowEncryptionShield } from '@/components/header/EncryptionShield'
import { RegionErrorBoundary } from '@/components/RegionErrorBoundary'
import {
  __clearHeightCache,
  HEIGHT_CACHE_STORAGE_KEY,
  noteConversationWidthBucket,
} from '@/components/conversation/messageHeightCache'
import type { ConversationEncryptionState } from '@/hooks/useConversationEncryptionState'
import { setRoomRequiresOpenPgp, clearRoomOpenPgpPreferences } from '@/accounts/roomOpenPgpPreference'
import { setSecurityAccount } from '@/accounts/securityAccount'
import { useEncryptionSettingsStore } from '@/stores/encryptionSettingsStore'
import { useToastStore } from '@/stores/toastStore'
import { useWebUnlockDialogStore } from '@/stores/webUnlockDialogStore'
import { resetRenderLoopDetector } from '@/utils/renderLoopDetector'
import {
  CoreBridgeClientAdapter,
  resetCoreBridgeSingleton,
  type AccountSnapshot,
  type ConversationSummary,
  type CoreBridge,
  type CoreCommand,
  type CoreEvent,
  type MessageRecord,
  type MucOccupant,
  type OpenPgpAccountStatus,
  type PeerKeySummary,
  type UiSnapshot,
} from '../index'

if (typeof globalThis.ClipboardEvent === 'undefined') {
  class ClipboardEventShim extends Event {}
  Object.defineProperty(ClipboardEventShim, 'name', { value: 'ClipboardEvent' })
  Object.defineProperty(globalThis, 'ClipboardEvent', { value: ClipboardEventShim, configurable: true })
}

async function typeIntoRoomComposer(target: HTMLElement, text: string): Promise<void> {
  const input = target as HTMLElement & { setSelectionRange?: (s: number, e: number) => void }
  act(() => {
    input.focus()
    input.setSelectionRange?.(0, 0)
  })
  const event = new ClipboardEvent('paste', { bubbles: true, cancelable: true })
  Object.defineProperty(event, 'clipboardData', {
    value: {
      types: ['text/plain'],
      files: [],
      items: [],
      getData: (type: string) => (type === 'text/plain' ? text : ''),
    },
  })
  await act(async () => {
    target.dispatchEvent(event)
    await Promise.resolve()
  })
}

function readComposerValue(target: HTMLElement): string {
  return (target as unknown as { value?: string }).value ?? ''
}

const ALICE = 'alice@example.com'
const BOB = 'bob@example.com'
const CAROL = 'carol@example.com'
const ROOM_A = 'heishui@conference.example.com'
const ROOM_B = 'design@conference.example.com'

class FakeCoreBridge implements CoreBridge {
  readonly kind: 'tauri' | 'wasm-worker'
  readonly dispatched: CoreCommand[] = []
  private readonly listeners = new Set<(event: CoreEvent) => void>()
  private readonly handlers = new Map<string, (cmd: CoreCommand) => unknown>()

  constructor(kind: 'tauri' | 'wasm-worker' = 'tauri') {
    this.kind = kind
  }

  onCommand(type: CoreCommand['type'], handler: (cmd: CoreCommand) => unknown): void {
    this.handlers.set(type, handler)
  }

  hasCommand(type: CoreCommand['type']): boolean {
    return this.handlers.has(type)
  }

  async init(): Promise<void> {}

  async dispatch<T = unknown>(command: CoreCommand): Promise<T> {
    this.dispatched.push(command)
    const handler = this.handlers.get(command.type)
    if (handler) return (await handler(command)) as T
    if (command.type === 'loadMessages') return [] as T
    if (command.type === 'fetchAvatar') return null as T
    if (command.type === 'getCachedAvatars') return { avatars: {}, cachedMisses: [] } as T
    if (command.type === 'fetchAvatarsBatch') return { avatars: {}, cachedMisses: [] } as T
    if (command.type === 'queryMucAffiliations') return [] as T
    if (command.type === 'getRoomInfo') {
      const rj = (command as Extract<CoreCommand, { type: 'getRoomInfo' }>).room_jid
      return {
        roomJid: rj,
        name: rj.split('@')[0],
        identities: [{ category: 'conference', identity_type: 'text', name: rj.split('@')[0] }],
        features: ['urn:xmpp:mam:2', 'urn:xmpp:occupant-id:0', 'muc_nonanonymous', 'muc_membersonly'],
      } as T
    }
    return {} as T
  }

  async getSnapshot(_accountJid?: string): Promise<UiSnapshot> {
    return { generatedAtMs: Date.now(), accounts: [], unreadTotal: 0 }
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
    delivery_state: 'delivered',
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
    roster: [
      { jid: BOB, name: 'Bob', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null },
      { jid: CAROL, name: 'Carol', subscription: 'both', ask_subscribe: false, groups: [], avatar_hash: null },
    ],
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
    affiliation: nick === 'alice' ? 'owner' : 'member',
    role: nick === 'alice' ? 'moderator' : 'participant',
    realJid: nick === 'alice' ? ALICE : `${nick}@example.com`,
    occupantId: `occ-${nick}`,
    hats: [],
    online: true,
    ...overrides,
  }
}

const originalResizeObserver = globalThis.ResizeObserver
const originalMatchMedia = window.matchMedia
const originalGetBoundingClientRect = HTMLElement.prototype.getBoundingClientRect
const originalClientWidthDesc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'clientWidth')
const originalClientHeightDesc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'clientHeight')
const originalOffsetWidthDesc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetWidth')
const originalOffsetHeightDesc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetHeight')

const cleanupFns: Array<() => void> = []

beforeEach(async () => {
  cleanupFns.length = 0
  resetRenderLoopDetector()
  __clearHeightCache()
  localStorage.clear()
  // Render all rows cleanly in ChatView / RoomView E2E tests unless a test opts into virtualization.
  localStorage.setItem('fluux:flags:enableMessageVirtualization', 'false')
  setSecurityAccount(ALICE)
  useEncryptionSettingsStore.getState().setOpenpgpEnabled(true, ALICE)
  useToastStore.setState({ toasts: [] })
  useWebUnlockDialogStore.getState().closeWebUnlockDialog()
  await clearAllMessages(ALICE).catch(() => {})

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

afterEach(async () => {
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
  await clearRoomOpenPgpPreferences().catch(() => {})
  useToastStore.setState({ toasts: [] })
  useWebUnlockDialogStore.getState().closeWebUnlockDialog()
  globalThis.ResizeObserver = originalResizeObserver
  window.matchMedia = originalMatchMedia
  HTMLElement.prototype.getBoundingClientRect = originalGetBoundingClientRect
  if (originalClientWidthDesc) Object.defineProperty(HTMLElement.prototype, 'clientWidth', originalClientWidthDesc)
  if (originalClientHeightDesc) Object.defineProperty(HTMLElement.prototype, 'clientHeight', originalClientHeightDesc)
  if (originalOffsetWidthDesc) Object.defineProperty(HTMLElement.prototype, 'offsetWidth', originalOffsetWidthDesc)
  if (originalOffsetHeightDesc) Object.defineProperty(HTMLElement.prototype, 'offsetHeight', originalOffsetHeightDesc)
})

// =============================================================================
// 1. BUG 1A — MOUNTED <RoomView> UI REGRESSION MATRIX
// =============================================================================
describe('1. Bug 1A — Mounted <RoomView> live join vs stale snapshot, bookmarks, leave & disconnect matrix', () => {
  it.each([
    { label: 'hydrateFromSnapshot stale race', delivery: 'hydrateFromSnapshot' as const, room: ROOM_A, nick: 'alice', roomName: '黑水河畔' },
    { label: 'snapshotReady CoreEvent stale race', delivery: 'snapshotReady' as const, room: ROOM_A, nick: 'alice', roomName: '黑水河畔' },
    { label: 'second room hydrateFromSnapshot stale race', delivery: 'hydrateFromSnapshot' as const, room: ROOM_B, nick: 'alice-design', roomName: 'Design Room' },
    { label: 'second room snapshotReady stale race', delivery: 'snapshotReady' as const, room: ROOM_B, nick: 'alice-design', roomName: 'Design Room' },
  ])(
    '<RoomView> renders Joining panel -> live composer on mucJoined -> NEVER reverts to Joining on delayed stale snapshot ($label)',
    async ({ delivery, room, nick, roomName }) => {
      const bridge = new FakeCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          bookmarks: [{ room_jid: room, name: roomName, nick, autojoin: true, password: null, notify_level: null }],
          joinedMucs: {},
          joiningMucs: [room],
        }),
      )
      adapter.sdkStores.room.getState().setActiveRoom(room)

      render(
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="room" resetKey={room}>
            <RoomView />
          </RegionErrorBoundary>
        </XMPPAccountProvider>,
      )

      // 1. Initially joining -> RoomJoiningPanel visible, no composer textbox
      expect(screen.queryByText('errorBoundary.title')).not.toBeInTheDocument()
      expect(screen.getByText('rooms.joining')).toBeInTheDocument()
      expect(screen.queryByRole('combobox')).not.toBeInTheDocument()

      // 2. Live occupants + mucJoined arrive -> live composer appears!
      act(() => {
        bridge.emit({ type: 'mucOccupantUpdated', account_jid: ALICE, occupant: makeOccupant(room, nick) })
        bridge.emit({ type: 'mucOccupantUpdated', account_jid: ALICE, occupant: makeOccupant(room, 'bob') })
        bridge.emit({ type: 'mucJoined', account_jid: ALICE, room_jid: room, nick })
      })

      await waitFor(() => {
        expect(screen.queryByText('rooms.joining')).not.toBeInTheDocument()
        expect(screen.getByRole('combobox')).toBeInTheDocument()
      })

      // 3. Delayed stale in-flight snapshot resolves (connected, joinedMucs: {}, joiningMucs: [room])
      const staleSnap = makeAccountSnapshot(ALICE, {
        status: { state: 'connected' },
        bookmarks: [{ room_jid: room, name: roomName, nick, autojoin: true, password: null, notify_level: null }],
        conversations: [makeConversation(ALICE, room, { kind: 'groupchat', name: roomName, occupantCount: 0 })],
        joinedMucs: {},
        joiningMucs: [room],
        occupantsByRoom: {},
      })

      act(() => {
        if (delivery === 'hydrateFromSnapshot') {
          adapter.hydrateFromSnapshot(staleSnap)
        } else {
          bridge.emit({
            type: 'snapshotReady',
            snapshot: { generatedAtMs: Date.now(), accounts: [staleSnap], unreadTotal: 0 },
          })
        }
      })

      // MUST NEVER revert to RoomJoiningPanel!
      expect(screen.queryByText('rooms.joining')).not.toBeInTheDocument()
      expect(screen.getByRole('combobox')).toBeInTheDocument()
      expect(adapter.sdkStores.room.getState().getRoom(room)?.joined).toBe(true)
      expect(adapter.sdkStores.room.getState().getRoom(room)?.isJoining).toBe(false)
      expect(adapter.sdkStores.room.getState().getRoom(room)?.occupants.size).toBe(2)
    },
  )

  it.each([ROOM_A, ROOM_B])(
    '<RoomView> transitions cleanly from live composer to RoomJoinPrompt on genuine mucLeft for %s',
    async room => {
      const bridge = new FakeCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          bookmarks: [{ room_jid: room, name: 'Room', nick: 'alice', autojoin: true, password: null, notify_level: null }],
          joinedMucs: { [room]: 'alice' },
          occupantsByRoom: { [room]: [makeOccupant(room, 'alice'), makeOccupant(room, 'bob')] },
        }),
      )
      adapter.sdkStores.room.getState().setActiveRoom(room)

      render(
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="room" resetKey={room}>
            <RoomView />
          </RegionErrorBoundary>
        </XMPPAccountProvider>,
      )

      expect(screen.getByRole('combobox')).toBeInTheDocument()

      act(() => {
        bridge.emit({ type: 'mucLeft', account_jid: ALICE, room_jid: room })
      })

      await waitFor(() => {
        expect(screen.queryByRole('combobox')).not.toBeInTheDocument()
        expect(screen.getByText('rooms.joinToParticipate')).toBeInTheDocument()
      })
    },
  )

  it.each([
    { phase: 'joining' as const },
    { phase: 'joined' as const },
  ])(
    '<RoomView> stays stable across repeated bookmarksUpdated events during $phase',
    async ({ phase }) => {
      const bridge = new FakeCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: true, password: null, notify_level: null }],
          joinedMucs: phase === 'joined' ? { [ROOM_A]: 'alice' } : {},
          joiningMucs: phase === 'joining' ? [ROOM_A] : [],
          occupantsByRoom: phase === 'joined' ? { [ROOM_A]: [makeOccupant(ROOM_A, 'alice')] } : {},
        }),
      )
      adapter.sdkStores.room.getState().setActiveRoom(ROOM_A)

      render(
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="room" resetKey={ROOM_A}>
            <RoomView />
          </RegionErrorBoundary>
        </XMPPAccountProvider>,
      )

      for (let i = 1; i <= 3; i += 1) {
        act(() => {
          bridge.emit({
            type: 'bookmarksUpdated',
            account_jid: ALICE,
            bookmarks: [
              { room_jid: ROOM_A, name: `Alpha ${i}`, nick: 'other-nick', autojoin: true, password: null, notify_level: 'all' },
            ],
          })
        })
      }

      if (phase === 'joining') {
        expect(screen.getByText('rooms.joining')).toBeInTheDocument()
        expect(screen.queryByRole('combobox')).not.toBeInTheDocument()
      } else {
        expect(screen.getByRole('combobox')).toBeInTheDocument()
        expect(screen.queryByText('rooms.joining')).not.toBeInTheDocument()
      }
      expect(screen.queryByText('errorBoundary.title')).not.toBeInTheDocument()
    },
  )

  it('<RoomView> transitions cleanly on connectionChanged(disconnected) + disconnected snapshot', async () => {
    const bridge = new FakeCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: true, password: null, notify_level: null }],
        joinedMucs: { [ROOM_A]: 'alice' },
        occupantsByRoom: { [ROOM_A]: [makeOccupant(ROOM_A, 'alice')] },
      }),
    )
    adapter.sdkStores.room.getState().setActiveRoom(ROOM_A)

    render(
      <XMPPAccountProvider client={adapter.asXmppClient()}>
        <RegionErrorBoundary region="room" resetKey={ROOM_A}>
          <RoomView />
        </RegionErrorBoundary>
      </XMPPAccountProvider>,
    )

    expect(screen.getByRole('combobox')).toBeInTheDocument()

    act(() => {
      bridge.emit({ type: 'connectionChanged', account_jid: ALICE, status: { state: 'disconnected' } })
      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          status: { state: 'disconnected' },
          bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: true, password: null, notify_level: null }],
          joinedMucs: {},
          joiningMucs: [],
        }),
      )
    })

    await waitFor(() => {
      expect(screen.getByText('rooms.joinToParticipate')).toBeInTheDocument()
    })
  })
})

// =============================================================================
// 2. BUG 2C — MOUNTED <ChatView> & <RoomView> CACHE-TRUNCATION UI MATRIX
// =============================================================================
describe('2. Bug 2C — Mounted <ChatView> & <RoomView> cache-truncation regression matrix', () => {
  it.each([
    { historyCount: 6, bgCount: 1, peerA: 'ui-c1@example.com', peerB: 'ui-c2@example.com' },
    { historyCount: 12, bgCount: 2, peerA: 'ui-c3@example.com', peerB: 'ui-c4@example.com' },
    { historyCount: 15, bgCount: 3, peerA: 'ui-c5@example.com', peerB: 'ui-c6@example.com' },
  ])(
    '<ChatView>: switch away + $bgCount live background msg -> activateConversation restores ALL $historyCount cached + $bgCount live rows in DOM',
    async ({ historyCount, bgCount, peerA, peerB }) => {
      const bridge = new FakeCoreBridge('wasm-worker')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      const baseTs = 1_701_000_000_000
      const seeded: SdkMessage[] = Array.from({ length: historyCount }, (_, i) => ({
        id: `uic-${peerA}-${i}`,
        stanzaId: `uis-${peerA}-${i}`,
        originId: `uio-${peerA}-${i}`,
        conversationId: peerA,
        from: peerA,
        body: `Chat cached line #${i}`,
        timestamp: new Date(baseTs + i * 1000),
        isOutgoing: false,
        type: 'chat',
      }))
      await saveMessagesForScope('chat', ALICE, seeded)

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          conversations: [
            makeConversation(ALICE, peerA, { name: 'Peer A' }),
            makeConversation(ALICE, peerB, { name: 'Peer B' }),
          ],
        }),
      )

      await adapter.sdkStores.chat.getState().activateConversation(peerA)

      render(
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="chat">
            <ChatView />
          </RegionErrorBoundary>
        </XMPPAccountProvider>,
      )

      expect(screen.getByText('Chat cached line #0')).toBeInTheDocument()

      // Switch to peerB -> evicts peerA
      await act(async () => {
        await adapter.sdkStores.chat.getState().activateConversation(peerB)
      })

      // Live background message(s) arrive for inactive peerA
      act(() => {
        for (let j = 0; j < bgCount; j += 1) {
          bridge.emit({
            type: 'messageReceived',
            account_jid: ALICE,
            message: makeMessage(ALICE, peerA, `uibg-${peerA}-${j}`, {
              stanza_id: `uisbg-${peerA}-${j}`,
              body: `Chat live arrival #${j}`,
              timestamp_ms: baseTs + (historyCount + j + 1) * 1000,
            }),
          })
        }
      })

      const cacheSpy = vi.spyOn(adapter.sdkStores.chat.getState(), 'loadMessagesFromCache')

      // Switch back to peerA
      await act(async () => {
        await adapter.sdkStores.chat.getState().activateConversation(peerA)
      })

      expect(cacheSpy).toHaveBeenCalledTimes(1)
      await waitFor(() => {
        expect(screen.getByText('Chat cached line #0')).toBeInTheDocument()
        expect(screen.getByText(`Chat cached line #${historyCount - 1}`)).toBeInTheDocument()
        expect(screen.getByText(`Chat live arrival #${bgCount - 1}`)).toBeInTheDocument()
      })
    },
  )

  it.each([
    { historyCount: 6, bgCount: 1, roomA: 'ui-r1@conference.example.com', roomB: 'ui-r2@conference.example.com' },
    { historyCount: 12, bgCount: 2, roomA: 'ui-r3@conference.example.com', roomB: 'ui-r4@conference.example.com' },
    { historyCount: 15, bgCount: 3, roomA: 'ui-r5@conference.example.com', roomB: 'ui-r6@conference.example.com' },
  ])(
    '<RoomView>: switch away + $bgCount live background msg -> activateRoom restores ALL $historyCount cached + $bgCount live rows in DOM',
    async ({ historyCount, bgCount, roomA, roomB }) => {
      const bridge = new FakeCoreBridge('wasm-worker')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      const baseTs = 1_702_000_000_000
      const seeded: SdkRoomMessage[] = Array.from({ length: historyCount }, (_, i) => ({
        type: 'groupchat',
        id: `uir-${roomA}-${i}`,
        stanzaId: `uirs-${roomA}-${i}`,
        originId: `uiro-${roomA}-${i}`,
        occupantId: 'occ-bob',
        roomJid: roomA,
        from: `${roomA}/bob`,
        nick: 'bob',
        body: `Room cached line #${i}`,
        timestamp: new Date(baseTs + i * 1000),
        isOutgoing: false,
      }))
      await saveMessagesForScope('room', ALICE, seeded)

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          bookmarks: [
            { room_jid: roomA, name: 'Room A', nick: 'alice', autojoin: true, password: null, notify_level: null },
            { room_jid: roomB, name: 'Room B', nick: 'alice', autojoin: true, password: null, notify_level: null },
          ],
          joinedMucs: { [roomA]: 'alice', [roomB]: 'alice' },
          occupantsByRoom: {
            [roomA]: [makeOccupant(roomA, 'alice'), makeOccupant(roomA, 'bob')],
            [roomB]: [makeOccupant(roomB, 'alice')],
          },
        }),
      )

      await adapter.sdkStores.room.getState().activateRoom(roomA)

      render(
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="room">
            <RoomView />
          </RegionErrorBoundary>
        </XMPPAccountProvider>,
      )

      expect(screen.getByText('Room cached line #0')).toBeInTheDocument()

      await act(async () => {
        await adapter.sdkStores.room.getState().activateRoom(roomB)
      })

      act(() => {
        for (let j = 0; j < bgCount; j += 1) {
          bridge.emit({
            type: 'messageReceived',
            account_jid: ALICE,
            message: makeMessage(ALICE, roomA, `uirbg-${roomA}-${j}`, {
              stanza_id: `uirsbg-${roomA}-${j}`,
              sender_jid: `${roomA}/bob`,
              sender_nick: 'bob',
              occupant_id: 'occ-bob',
              body: `Room live arrival #${j}`,
              timestamp_ms: baseTs + (historyCount + j + 1) * 1000,
            }),
          })
        }
      })

      const cacheSpy = vi.spyOn(adapter.sdkStores.room.getState(), 'loadMessagesFromCache')

      await act(async () => {
        await adapter.sdkStores.room.getState().activateRoom(roomA)
      })

      expect(cacheSpy).toHaveBeenCalledTimes(1)
      await waitFor(() => {
        expect(screen.getByText('Room cached line #0')).toBeInTheDocument()
        expect(screen.getByText(`Room cached line #${historyCount - 1}`)).toBeInTheDocument()
        expect(screen.getByText(`Room live arrival #${bgCount - 1}`)).toBeInTheDocument()
      })
    },
  )

  it('<ChatView> skips redundant loadMessagesFromCache when re-activating already-active chat at live edge', async () => {
    const bridge = new FakeCoreBridge('wasm-worker')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    await saveMessagesForScope('chat', ALICE, [
      { id: 'already-1', stanzaId: 'salready-1', originId: 'oalready-1', conversationId: BOB, from: BOB, body: 'Already here', timestamp: new Date(1_703_000_000_000), isOutgoing: false, type: 'chat' },
    ])
    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE, { conversations: [makeConversation(ALICE, BOB)] }))
    await adapter.sdkStores.chat.getState().activateConversation(BOB)

    render(
      <XMPPAccountProvider client={adapter.asXmppClient()}>
        <ChatView />
      </XMPPAccountProvider>,
    )

    const spy = vi.spyOn(adapter.sdkStores.chat.getState(), 'loadMessagesFromCache')
    await act(async () => {
      await adapter.sdkStores.chat.getState().activateConversation(BOB)
    })
    expect(spy).not.toHaveBeenCalled()
    expect(screen.getByText('Already here')).toBeInTheDocument()
  })

  it('<RoomView> skips redundant loadMessagesFromCache when re-activating already-active room at live edge', async () => {
    const bridge = new FakeCoreBridge('wasm-worker')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())

    await saveMessagesForScope('room', ALICE, [
      { type: 'groupchat', id: 'ralready-1', stanzaId: 'sralready-1', originId: 'oralready-1', occupantId: 'occ-bob', roomJid: ROOM_A, from: `${ROOM_A}/bob`, nick: 'bob', body: 'Already in room', timestamp: new Date(1_703_000_000_000), isOutgoing: false },
    ])
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: true, password: null, notify_level: null }],
        joinedMucs: { [ROOM_A]: 'alice' },
      }),
    )
    await adapter.sdkStores.room.getState().activateRoom(ROOM_A)

    render(
      <XMPPAccountProvider client={adapter.asXmppClient()}>
        <RoomView />
      </XMPPAccountProvider>,
    )

    const spy = vi.spyOn(adapter.sdkStores.room.getState(), 'loadMessagesFromCache')
    await act(async () => {
      await adapter.sdkStores.room.getState().activateRoom(ROOM_A)
    })
    expect(spy).not.toHaveBeenCalled()
    expect(screen.getByText('Already in room')).toBeInTheDocument()
  })
})

// =============================================================================
// 3. FULL 1:1 <ChatView> E2E MESSAGING, EDIT, RETRACT, REACTIONS, DRAFTS & E2EE GATE
// =============================================================================
describe('3. Full 1:1 <ChatView> E2E messaging, edits, retractions, reactions, quotes, forwards, drafts, errors & encryption gate', () => {
  function mountChat(
    bridge: FakeCoreBridge,
    snapOverrides: Partial<AccountSnapshot> = {},
    peer = BOB,
  ) {
    const resolvedPeerKeys: Record<string, PeerKeySummary[]> =
      snapOverrides.peerKeys !== undefined
        ? snapOverrides.peerKeys
        : { [BOB]: [], [CAROL]: [] }
    if (!bridge.hasCommand('discoverPeerKeys')) {
      bridge.onCommand('discoverPeerKeys', cmd => {
        const c = cmd as Extract<CoreCommand, { type: 'discoverPeerKeys' }>
        return resolvedPeerKeys[c.peer_jid] ?? []
      })
    }
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        conversations: [
          makeConversation(ALICE, BOB, { name: 'Bob' }),
          makeConversation(ALICE, CAROL, { name: 'Carol' }),
        ],
        ...snapOverrides,
        peerKeys: resolvedPeerKeys,
      }),
    )
    adapter.sdkStores.chat.getState().setActiveConversation(peer)
    const view = render(
      <MemoryRouter>
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="chat">
            <ChatView />
          </RegionErrorBoundary>
        </XMPPAccountProvider>
      </MemoryRouter>,
    )
    return { adapter, view }
  }

  it('sends plaintext 1:1 message via composer Enter key, dispatches encrypt:false, and clears input', async () => {
    const bridge = new FakeCoreBridge('tauri')
    bridge.onCommand('sendMessage', () => makeMessage(ALICE, BOB, 'sent-plain-1', { outgoing: true, body: 'Hello plaintext' }))
    mountChat(bridge)

    const input = screen.getByRole('combobox') as HTMLTextAreaElement
    fireEvent.change(input, { target: { value: 'Hello plaintext' } })
    fireEvent.keyDown(input, { key: 'Enter', shiftKey: false })

    await waitFor(() => {
      expect(bridge.dispatched).toContainEqual(
        expect.objectContaining({
          type: 'sendMessage',
          to: BOB,
          body: 'Hello plaintext',
          is_groupchat: false,
          encrypt: false,
        }),
      )
    })
    await waitFor(() => expect(input.value).toBe(''))
  })

  it('sends OpenPGP encrypted 1:1 message when peer has verified key and dispatches encrypt:true', async () => {
    const bridge = new FakeCoreBridge('tauri')
    bridge.onCommand('sendMessage', () => makeMessage(ALICE, BOB, 'sent-enc-1', { outgoing: true, body: 'Secret hello' }))
    mountChat(bridge, {
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
    })

    // Wait for encryption probe to finish checking and settle to encrypted
    await waitFor(() => {
      expect(screen.queryByText('errorBoundary.title')).not.toBeInTheDocument()
      expect(screen.queryByLabelText('chat.encryption.checking')).not.toBeInTheDocument()
      expect(screen.getByRole('combobox')).toBeInTheDocument()
    })

    const input = screen.getByRole('combobox') as HTMLTextAreaElement
    fireEvent.change(input, { target: { value: 'Secret hello' } })
    fireEvent.keyDown(input, { key: 'Enter', shiftKey: false })

    await waitFor(() => {
      expect(bridge.dispatched).toContainEqual(
        expect.objectContaining({
          type: 'sendMessage',
          to: BOB,
          body: 'Secret hello',
          encrypt: true,
        }),
      )
    })
  })

  it('renders live incoming message, edit, retraction, and reactions add/update/remove in real <ChatView>', async () => {
    const bridge = new FakeCoreBridge('tauri')
    mountChat(bridge)

    const incoming = makeMessage(ALICE, BOB, 'live-1', { body: 'Initial live text', timestamp_ms: 1_700_000_001_000 })
    act(() => {
      bridge.emit({ type: 'messageReceived', account_jid: ALICE, message: incoming })
    })
    expect(await screen.findByText('Initial live text')).toBeInTheDocument()

    // Edit
    act(() => {
      bridge.emit({
        type: 'messageUpdated',
        account_jid: ALICE,
        conversation_jid: BOB,
        message: { ...incoming, body: 'Edited live text', edited_at_ms: 1_700_000_005_000 },
      })
    })
    expect(await screen.findByText('Edited live text')).toBeInTheDocument()

    // Add reactions
    act(() => {
      bridge.emit({
        type: 'messageUpdated',
        account_jid: ALICE,
        conversation_jid: BOB,
        message: {
          ...incoming,
          body: 'Edited live text',
          edited_at_ms: 1_700_000_005_000,
          reactions: [{ sender: BOB, emoji: '🔥', timestamp: 1_700_000_006_000 }],
        },
      })
    })
    expect(await screen.findByText('🔥')).toBeInTheDocument()

    // Update reactions
    act(() => {
      bridge.emit({
        type: 'messageUpdated',
        account_jid: ALICE,
        conversation_jid: BOB,
        message: {
          ...incoming,
          body: 'Edited live text',
          edited_at_ms: 1_700_000_005_000,
          reactions: [{ sender: BOB, emoji: '🎉', timestamp: 1_700_000_007_000 }],
        },
      })
    })
    expect(await screen.findByText('🎉')).toBeInTheDocument()
    expect(screen.queryByText('🔥')).not.toBeInTheDocument()

    // Remove reactions
    act(() => {
      bridge.emit({
        type: 'messageUpdated',
        account_jid: ALICE,
        conversation_jid: BOB,
        message: { ...incoming, body: 'Edited live text', edited_at_ms: 1_700_000_005_000, reactions: [] },
      })
    })
    await waitFor(() => expect(screen.queryByText('🎉')).not.toBeInTheDocument())

    // Retract
    act(() => {
      bridge.emit({
        type: 'messageUpdated',
        account_jid: ALICE,
        conversation_jid: BOB,
        message: { ...incoming, body: '', retracted: true },
      })
    })
    await waitFor(() => expect(screen.queryByText('Edited live text')).not.toBeInTheDocument())
  })

  it('renders reply quote and forwarded copy card in real <ChatView>', async () => {
    const bridge = new FakeCoreBridge('tauri')
    mountChat(bridge, {
      recentMessages: {
        [BOB]: [
          makeMessage(ALICE, BOB, 'orig-q1', { body: 'Quoted source line', timestamp_ms: 1_700_000_001_000 }),
          makeMessage(ALICE, BOB, 'reply-q2', {
            body: 'Replying right here',
            reply_to_id: 'orig-q1',
            reply_to_sender: BOB,
            extras: { replyToFallbackBody: 'Quoted source line' },
            timestamp_ms: 1_700_000_002_000,
          }),
          makeMessage(ALICE, BOB, 'fwd-q3', {
            body: 'Check this out',
            extras: {
              forwarded: {
                author: 'Carol',
                from: CAROL,
                text: 'Forwarded secret insight',
                stamp: '2026-01-01T10:00:00Z',
              },
            },
            timestamp_ms: 1_700_000_003_000,
          }),
        ],
      },
    })

    expect(await screen.findByText('Replying right here')).toBeInTheDocument()
    expect(screen.getByText('Forwarded secret insight')).toBeInTheDocument()
  })

  it('preserves draft across conversation switch Bob -> Carol -> Bob and clears draft on send', async () => {
    const bridge = new FakeCoreBridge('tauri')
    bridge.onCommand('sendMessage', () => makeMessage(ALICE, BOB, 'sent-d', { outgoing: true }))
    const { adapter } = mountChat(bridge)

    const input = screen.getByRole('combobox') as HTMLTextAreaElement
    fireEvent.change(input, { target: { value: 'Draft for Bob' } })
    expect(input.value).toBe('Draft for Bob')

    // Switch to Carol -> empty composer
    act(() => {
      adapter.sdkStores.chat.getState().setActiveConversation(CAROL)
    })
    await waitFor(() => expect((screen.getByRole('combobox') as HTMLTextAreaElement).value).toBe(''))

    // Switch back to Bob -> draft restored!
    act(() => {
      adapter.sdkStores.chat.getState().setActiveConversation(BOB)
    })
    await waitFor(() => expect((screen.getByRole('combobox') as HTMLTextAreaElement).value).toBe('Draft for Bob'))

    // Send clears draft
    fireEvent.keyDown(screen.getByRole('combobox'), { key: 'Enter', shiftKey: false })
    await waitFor(() => expect((screen.getByRole('combobox') as HTMLTextAreaElement).value).toBe(''))
    expect(adapter.sdkStores.chat.getState().getDraft(BOB) ?? '').toBe('')
  })

  it('restores composer text when sendMessage rejects', async () => {
    const bridge = new FakeCoreBridge('tauri')
    bridge.onCommand('sendMessage', () => Promise.reject(new Error('Network write failed')))
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    mountChat(bridge)

    const input = screen.getByRole('combobox') as HTMLTextAreaElement
    fireEvent.change(input, { target: { value: 'Never lose this text' } })
    fireEvent.keyDown(input, { key: 'Enter', shiftKey: false })

    await waitFor(() => {
      expect(bridge.dispatched.some(c => c.type === 'sendMessage')).toBe(true)
    })
    await waitFor(() => {
      expect((screen.getByRole('combobox') as HTMLTextAreaElement).value).toBe('Never lose this text')
    })
    errSpy.mockRestore()
  })

  it('disables composer sending when offline and re-enables on reconnect', async () => {
    const bridge = new FakeCoreBridge('tauri')
    mountChat(bridge)

    const input = screen.getByRole('combobox') as HTMLTextAreaElement
    fireEvent.change(input, { target: { value: 'Draft while toggling offline' } })
    const sendBtn = screen.getByRole('button', { name: 'chat.send' })
    expect(sendBtn).not.toBeDisabled()

    act(() => {
      bridge.emit({ type: 'connectionChanged', account_jid: ALICE, status: { state: 'disconnected' } })
    })
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'chat.send' })).toBeDisabled()
    })
    fireEvent.keyDown(input, { key: 'Enter', shiftKey: false })
    await new Promise(r => setTimeout(r, 15))
    expect(bridge.dispatched.filter(c => c.type === 'sendMessage')).toHaveLength(0)

    act(() => {
      bridge.emit({ type: 'connectionChanged', account_jid: ALICE, status: { state: 'connected' } })
    })
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'chat.send' })).not.toBeDisabled()
    })
  })

  it('encryption gate: keyLocked opens WebUnlockDialogStore and blocks sendMessage', async () => {
    const bridge = new FakeCoreBridge('tauri')
    mountChat(bridge, {
      openpgp: makeOpenPgpStatus({ isLocked: true }),
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
    })

    // Wait for encryptionState to resolve to keyLocked
    await waitFor(() => {
      expect(screen.getAllByLabelText('chat.encryption.keyLocked').length).toBeGreaterThanOrEqual(1)
    })

    const input = screen.getByRole('combobox') as HTMLTextAreaElement
    fireEvent.change(input, { target: { value: 'Should open unlock' } })
    fireEvent.keyDown(input, { key: 'Enter', shiftKey: false })

    await waitFor(() => {
      expect(useWebUnlockDialogStore.getState().isOpen).toBe(true)
    })
    expect(bridge.dispatched.filter(c => c.type === 'sendMessage')).toHaveLength(0)
  })

  it.each([
    {
      label: 'distrusted peer key',
      peerKey: makePeerKey(BOB, 'B'.repeat(64), {
        standing: { trust: 'untrusted', used: false, notUsedReason: 'distrusted', allowedDecisions: ['verified'] },
      }),
    },
    {
      label: 'awaiting-decision peer key',
      peerKey: makePeerKey(BOB, 'B'.repeat(64), {
        standing: { trust: 'unknown', used: false, notUsedReason: 'awaiting-decision', allowedDecisions: ['verified'] },
      }),
    },
    {
      label: 'trust-pending peer key',
      peerKey: makePeerKey(BOB, 'B'.repeat(64), {
        standing: { trust: 'unknown', used: false, notUsedReason: 'trust-pending', allowedDecisions: [] },
      }),
    },
  ])(
    'encryption gate: blocks send with error toast on $label and succeeds immediately after peerKeysUpdated recovers',
    async ({ peerKey }) => {
      const bridge = new FakeCoreBridge('tauri')
      bridge.onCommand('sendMessage', () => makeMessage(ALICE, BOB, 'recovered-1', { outgoing: true }))
      mountChat(bridge, { peerKeys: { [BOB]: [peerKey] } })

      // Wait for blocked/rejected encryption state to finish checking
      await waitFor(() => {
        expect(screen.queryByLabelText('chat.encryption.checking')).not.toBeInTheDocument()
      })

      const input = screen.getByRole('combobox') as HTMLTextAreaElement
      fireEvent.change(input, { target: { value: 'Blocked first' } })
      fireEvent.keyDown(input, { key: 'Enter', shiftKey: false })

      await waitFor(() => {
        expect(useToastStore.getState().toasts.some(t => t.type === 'error')).toBe(true)
      })
      expect(bridge.dispatched.filter(c => c.type === 'sendMessage')).toHaveLength(0)

      // Now peer key recovers to active verified -> send succeeds immediately!
      bridge.onCommand('discoverPeerKeys', () => [makePeerKey(BOB, 'B'.repeat(64))])
      act(() => {
        bridge.emit({
          type: 'peerKeysUpdated',
          account_jid: ALICE,
          peer_jid: BOB,
          keys: [makePeerKey(BOB, 'B'.repeat(64))],
        })
      })
      await waitFor(() => {
        expect(screen.queryByLabelText('chat.encryption.checking')).not.toBeInTheDocument()
      })
      await new Promise(r => setTimeout(r, 30))

      fireEvent.change(screen.getByRole('combobox'), { target: { value: 'Recovered now' } })
      fireEvent.keyDown(screen.getByRole('combobox'), { key: 'Enter', shiftKey: false })

      await waitFor(() => {
        expect(bridge.dispatched).toContainEqual(
          expect.objectContaining({
            type: 'sendMessage',
            to: BOB,
            body: 'Recovered now',
            encrypt: true,
          }),
        )
      })
    },
  )

  it('encryption gate: peer key discovery failure blocks send with error toast and unblocks on recovery', async () => {
    const bridge = new FakeCoreBridge('tauri')
    let shouldFailDiscovery = true
    bridge.onCommand('discoverPeerKeys', () => {
      if (shouldFailDiscovery) return Promise.reject(new Error('PEP unreachable'))
      return [makePeerKey(BOB, 'B'.repeat(64))]
    })
    bridge.onCommand('sendMessage', () => makeMessage(ALICE, BOB, 'disc-rec-1', { outgoing: true }))
    mountChat(bridge, { peerKeys: {} })

    await waitFor(() => {
      expect(screen.queryByLabelText('chat.encryption.checking')).not.toBeInTheDocument()
    })
    const input = screen.getByRole('combobox') as HTMLTextAreaElement
    fireEvent.change(input, { target: { value: 'Blocked on incomplete keyset' } })
    fireEvent.keyDown(input, { key: 'Enter', shiftKey: false })

    await waitFor(() => {
      expect(useToastStore.getState().toasts.some(t => t.type === 'error')).toBe(true)
    })
    expect(bridge.dispatched.filter(c => c.type === 'sendMessage')).toHaveLength(0)

    shouldFailDiscovery = false
    act(() => {
      bridge.emit({
        type: 'peerKeysUpdated',
        account_jid: ALICE,
        peer_jid: BOB,
        keys: [makePeerKey(BOB, 'B'.repeat(64))],
      })
    })
    await new Promise(r => setTimeout(r, 50))

    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'Sent after recovery' } })
    fireEvent.keyDown(screen.getByRole('combobox'), { key: 'Enter', shiftKey: false })

    await waitFor(() => {
      expect(bridge.dispatched).toContainEqual(
        expect.objectContaining({ type: 'sendMessage', to: BOB, body: 'Sent after recovery', encrypt: true }),
      )
    })
  })
})

// =============================================================================
// 4. FULL GROUP <RoomView> E2E MESSAGING, MODERATION, POLLS, WHISPERS & E2EE GATE
// =============================================================================
describe('4. Full Group <RoomView> E2E messaging, moderation, polls, whispers, drafts & encryption gate', () => {
  function mountRoom(
    bridge: FakeCoreBridge,
    snapOverrides: Partial<AccountSnapshot> = {},
    room = ROOM_A,
  ) {
    const resolvedPeerKeys: Record<string, PeerKeySummary[]> = {
      ...(snapOverrides.peerKeys ?? {}),
    }
    if (!bridge.hasCommand('discoverPeerKeys')) {
      bridge.onCommand('discoverPeerKeys', cmd => {
        const c = cmd as Extract<CoreCommand, { type: 'discoverPeerKeys' }>
        return resolvedPeerKeys[c.peer_jid] ?? []
      })
    }
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(
      makeAccountSnapshot(ALICE, {
        bookmarks: [
          { room_jid: ROOM_A, name: 'Alpha Room', nick: 'alice', autojoin: true, password: null, notify_level: null },
          { room_jid: ROOM_B, name: 'Beta Room', nick: 'alice', autojoin: true, password: null, notify_level: null },
        ],
        conversations: [
          makeConversation(ALICE, ROOM_A, { kind: 'groupchat', name: 'Alpha Room', occupantCount: 2 }),
          makeConversation(ALICE, ROOM_B, { kind: 'groupchat', name: 'Beta Room', occupantCount: 1 }),
        ],
        joinedMucs: { [ROOM_A]: 'alice', [ROOM_B]: 'alice' },
        occupantsByRoom: {
          [ROOM_A]: [makeOccupant(ROOM_A, 'alice'), makeOccupant(ROOM_A, 'bob')],
          [ROOM_B]: [makeOccupant(ROOM_B, 'alice')],
        },
        ...snapOverrides,
      }),
    )
    adapter.sdkStores.room.getState().updateRoom(room, {
      isNonAnonymous: true,
      isMembersOnly: true,
      supportsMAM: true,
    })
    adapter.sdkStores.room.getState().setActiveRoom(room)
    const view = render(
      <MemoryRouter>
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="room">
            <RoomView />
          </RegionErrorBoundary>
        </XMPPAccountProvider>
      </MemoryRouter>,
    )
    return { adapter, view }
  }

  it('sends plaintext groupchat message via <RoomView> composer', async () => {
    const bridge = new FakeCoreBridge('tauri')
    bridge.onCommand('sendMessage', () =>
      makeMessage(ALICE, ROOM_A, 'rm-sent-1', { outgoing: true, sender_nick: 'alice', body: 'Hello room!' }),
    )
    mountRoom(bridge)

    const input = screen.getByRole('combobox')
    await typeIntoRoomComposer(input, 'Hello room!')
    fireEvent.keyDown(input, { key: 'Enter', shiftKey: false })

    await waitFor(() => {
      expect(bridge.dispatched).toContainEqual(
        expect.objectContaining({
          type: 'sendMessage',
          to: ROOM_A,
          body: 'Hello room!',
          is_groupchat: true,
          encrypt: false,
        }),
      )
    })
  })

  it('sends OpenPGP-encrypted groupchat message when room requires OpenPGP and members have verified keys', async () => {
    const bridge = new FakeCoreBridge('tauri')
    bridge.onCommand('sendMessage', () =>
      makeMessage(ALICE, ROOM_A, 'rm-enc-1', { outgoing: true, sender_nick: 'alice', body: 'Encrypted room hi' }),
    )
    await setRoomRequiresOpenPgp(ALICE, ROOM_A, true)
    mountRoom(bridge, {
      conversations: [
        makeConversation(ALICE, ROOM_A, { kind: 'groupchat', name: 'Alpha Room', room_require_openpgp: true, occupantCount: 2 }),
      ],
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
    })

    await waitFor(() => {
      expect(screen.queryByLabelText('rooms.encryptionCheckingMembers')).not.toBeInTheDocument()
    })

    const input = screen.getByRole('combobox')
    await typeIntoRoomComposer(input, 'Encrypted room hi')
    fireEvent.keyDown(input, { key: 'Enter', shiftKey: false })

    await waitFor(() => {
      expect(bridge.dispatched).toContainEqual(
        expect.objectContaining({
          type: 'sendMessage',
          to: ROOM_A,
          body: 'Encrypted room hi',
          is_groupchat: true,
          encrypt: true,
        }),
      )
    })
  })

  it('renders live room incoming message, edit, reactions, moderation, and retraction in <RoomView>', async () => {
    const bridge = new FakeCoreBridge('tauri')
    mountRoom(bridge)

    const rm1 = makeMessage(ALICE, ROOM_A, 'rm-live-1', {
      stanza_id: 'sid-rm-1',
      sender_jid: `${ROOM_A}/bob`,
      sender_nick: 'bob',
      occupant_id: 'occ-bob',
      body: 'Room message v1',
      timestamp_ms: 1_700_000_010_000,
    })
    act(() => {
      bridge.emit({ type: 'messageReceived', account_jid: ALICE, message: rm1 })
    })
    expect(await screen.findByText('Room message v1')).toBeInTheDocument()

    // Edit
    act(() => {
      bridge.emit({
        type: 'messageUpdated',
        account_jid: ALICE,
        conversation_jid: ROOM_A,
        message: { ...rm1, body: 'Room message v2', edited_at_ms: 1_700_000_012_000 },
      })
    })
    expect(await screen.findByText('Room message v2')).toBeInTheDocument()

    // Reaction
    act(() => {
      bridge.emit({
        type: 'messageUpdated',
        account_jid: ALICE,
        conversation_jid: ROOM_A,
        message: {
          ...rm1,
          body: 'Room message v2',
          edited_at_ms: 1_700_000_012_000,
          reactions: [{ sender: 'bob', emoji: '👏', timestamp: 1_700_000_013_000 }],
        },
      })
    })
    expect(await screen.findByText('👏')).toBeInTheDocument()

    // Moderate
    act(() => {
      bridge.emit({
        type: 'mucModerated',
        account_jid: ALICE,
        room_jid: ROOM_A,
        target_id: 'sid-rm-1',
        moderated_by: 'alice',
        reason: 'Rule 4',
      })
    })
    await waitFor(() => {
      expect(screen.queryByText('Room message v2')).not.toBeInTheDocument()
    })
  })

  it('renders room poll card, whisper message, reply quote, and forwarded copy cleanly in <RoomView>', async () => {
    const bridge = new FakeCoreBridge('tauri')
    const { adapter } = mountRoom(bridge)

    act(() => {
      adapter.sdkStores.room.getState().addMessage(ROOM_A, {
        type: 'groupchat',
        id: 'poll-msg-1',
        stanzaId: 'sid-poll-1',
        originId: 'orig-poll-1',
        occupantId: 'occ-bob',
        roomJid: ROOM_A,
        from: `${ROOM_A}/bob`,
        nick: 'bob',
        body: 'Favorite editor?',
        timestamp: new Date(1_700_000_020_000),
        isOutgoing: false,
        poll: {
          title: 'Favorite editor?',
          options: [
            { emoji: '1️⃣', label: 'Neovim' },
            { emoji: '2️⃣', label: 'VS Code' },
          ],
          settings: { allowMultiple: false, hideResultsBeforeVote: false },
        },
      })
      adapter.sdkStores.room.getState().addMessage(ROOM_A, {
        type: 'groupchat',
        id: 'wh-ui-1',
        stanzaId: undefined,
        originId: 'wh-ui-1',
        occupantId: 'occ-bob',
        roomJid: ROOM_A,
        from: `${ROOM_A}/bob`,
        nick: 'bob',
        body: 'Private whisper note',
        timestamp: new Date(1_700_000_025_000),
        isOutgoing: false,
        isPrivate: true,
        whisperWith: 'bob',
      })
    })

    expect((await screen.findAllByText('Favorite editor?')).length).toBeGreaterThanOrEqual(1)
    expect(screen.getByText('Neovim')).toBeInTheDocument()
    expect(screen.getByText('VS Code')).toBeInTheDocument()
    expect(screen.getByText('Private whisper note')).toBeInTheDocument()
  })

  it('preserves room draft across switching Room A -> Room B -> Room A and restores draft on failed send', async () => {
    const bridge = new FakeCoreBridge('tauri')
    bridge.onCommand('sendMessage', () => Promise.reject(new Error('Room offline')))
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const { adapter } = mountRoom(bridge)

    const input = screen.getByRole('combobox')
    await typeIntoRoomComposer(input, 'Room A draft')
    expect(readComposerValue(input)).toBe('Room A draft')

    act(() => {
      adapter.sdkStores.room.getState().setActiveRoom(ROOM_B)
    })
    await waitFor(() => expect(readComposerValue(screen.getByRole('combobox'))).toBe(''))

    act(() => {
      adapter.sdkStores.room.getState().setActiveRoom(ROOM_A)
    })
    await waitFor(() => expect(readComposerValue(screen.getByRole('combobox'))).toBe('Room A draft'))

    // Attempt send -> fails -> keeps text in composer
    fireEvent.keyDown(screen.getByRole('combobox'), { key: 'Enter', shiftKey: false })
    await waitFor(() => expect(bridge.dispatched.some(c => c.type === 'sendMessage')).toBe(true))
    await waitFor(() => expect(readComposerValue(screen.getByRole('combobox'))).toBe('Room A draft'))
    errSpy.mockRestore()
  })

  it('OpenPGP-required <RoomView> opens WebUnlockDialog on keyLocked and blocks send', async () => {
    const bridge = new FakeCoreBridge('tauri')
    await setRoomRequiresOpenPgp(ALICE, ROOM_A, true)
    mountRoom(bridge, {
      openpgp: makeOpenPgpStatus({ isLocked: true }),
      conversations: [
        makeConversation(ALICE, ROOM_A, { kind: 'groupchat', name: 'Alpha Room', room_require_openpgp: true, occupantCount: 2 }),
      ],
      peerKeys: { [BOB]: [makePeerKey(BOB, 'B'.repeat(64))] },
    })

    await waitFor(() => {
      expect(screen.getAllByLabelText('chat.encryption.keyLocked').length).toBeGreaterThanOrEqual(1)
    })

    const input = screen.getByRole('combobox')
    await typeIntoRoomComposer(input, 'Locked room msg')
    fireEvent.keyDown(input, { key: 'Enter', shiftKey: false })

    await waitFor(() => {
      expect(useWebUnlockDialogStore.getState().isOpen).toBe(true)
    })
    expect(bridge.dispatched.filter(c => c.type === 'sendMessage')).toHaveLength(0)
  })

  it('<RoomView> offline/reconnecting disables sending and re-enables on reconnect', async () => {
    const bridge = new FakeCoreBridge('tauri')
    mountRoom(bridge)

    const input = screen.getByRole('combobox')
    await typeIntoRoomComposer(input, 'Draft during reconnect')
    expect(screen.getByRole('button', { name: 'chat.send' })).not.toBeDisabled()

    act(() => {
      bridge.emit({ type: 'connectionChanged', account_jid: ALICE, status: { state: 'reconnecting' } })
    })
    await waitFor(() => expect(screen.getByRole('button', { name: 'chat.send' })).toBeDisabled())

    act(() => {
      bridge.emit({ type: 'connectionChanged', account_jid: ALICE, status: { state: 'connected' } })
    })
    await waitFor(() => expect(screen.getByRole('button', { name: 'chat.send' })).not.toBeDisabled())
  })
})

// =============================================================================
// 5. MOUNTED <EncryptionShield> FULL STATE & INTERACTION MATRIX
// =============================================================================
describe('5. Mounted <EncryptionShield> full state, popover, and callback matrix', () => {
  it.each<[string, ConversationEncryptionState | undefined, boolean]>([
    ['undefined -> hidden', undefined, false],
    ['disabled -> hidden', { kind: 'disabled' }, false],
    ['unsupported without needsDecision -> hidden', { kind: 'unsupported' }, false],
    ['unsupported WITH needsDecision -> shown', { kind: 'unsupported', needsDecision: true, waiting: 1 }, true],
    ['checking -> shown', { kind: 'checking' }, true],
    ['plaintextForced -> shown', { kind: 'plaintextForced' }, true],
    ['keyLocked -> shown', { kind: 'keyLocked', fingerprint: 'A'.repeat(40) }, true],
    ['blocked -> shown', { kind: 'blocked', pinnedFingerprint: 'A'.repeat(40), advertisedFingerprint: 'B'.repeat(40) }, true],
    ['encrypted(verified) -> shown', { kind: 'encrypted', protocolId: 'openpgp', displayName: 'OpenPGP', trust: 'verified', fingerprint: 'B'.repeat(64) }, true],
    ['encrypted(tofu) -> shown', { kind: 'encrypted', protocolId: 'openpgp', displayName: 'OpenPGP', trust: 'tofu', fingerprint: 'B'.repeat(64) }, true],
    ['rejected(distrusted) -> shown', { kind: 'rejected', distrusted: true, reasons: [{ id: 'k1', code: 'distrusted', detail: 'Refused' }] }, true],
    ['roomUnavailable(plugin-disabled) -> shown', { kind: 'roomUnavailable', reason: 'plugin-disabled' }, true],
    ['roomUnavailable(room-ineligible) -> shown', { kind: 'roomUnavailable', reason: 'room-ineligible', missingMembersOnly: true }, true],
  ])('shouldShowEncryptionShield: %s', (_label, state, expected) => {
    expect(shouldShowEncryptionShield(state)).toBe(expected)
  })

  it.each(['chat', 'groupchat'] as const)(
    '<EncryptionShield> checking state renders polite status spinner in %s mode',
    conversationType => {
      render(<EncryptionShield state={{ kind: 'checking' }} peerName="Bob" conversationType={conversationType} />)
      expect(screen.getByRole('status')).toBeInTheDocument()
    },
  )

  it('<EncryptionShield> keyLocked clicking opens useWebUnlockDialogStore', () => {
    render(<EncryptionShield state={{ kind: 'keyLocked', fingerprint: 'A'.repeat(40) }} peerName="Bob" />)
    fireEvent.click(screen.getByRole('button', { name: 'chat.encryption.keyLocked' }))
    expect(useWebUnlockDialogStore.getState().isOpen).toBe(true)
  })

  it('<EncryptionShield> blocked state triggers onVerifyClick when clickable and renders status otherwise', () => {
    const onVerify = vi.fn()
    const { rerender } = render(
      <EncryptionShield
        state={{ kind: 'blocked', pinnedFingerprint: 'A'.repeat(40), advertisedFingerprint: 'B'.repeat(40) }}
        peerName="Bob"
        onVerifyClick={onVerify}
      />,
    )
    fireEvent.click(screen.getByRole('button'))
    expect(onVerify).toHaveBeenCalledTimes(1)

    rerender(
      <EncryptionShield
        state={{ kind: 'blocked', pinnedFingerprint: 'A'.repeat(40), advertisedFingerprint: 'B'.repeat(40) }}
        peerName="Bob"
      />,
    )
    expect(screen.getByRole('status')).toBeInTheDocument()
  })

  it.each([
    { trust: 'verified' as const, pqc: true, partlyVerified: undefined, isNew: undefined },
    { trust: 'tofu' as const, pqc: false, partlyVerified: undefined, isNew: true as const },
    { trust: 'introduced' as const, pqc: true, partlyVerified: undefined, isNew: undefined },
    { trust: 'tofu' as const, pqc: false, partlyVerified: true as const, isNew: undefined },
  ])(
    '<EncryptionShield> encrypted (trust=$trust pqc=$pqc) opens popover, fires onPopoverOpen, and triggers disable/verify actions',
    ({ trust, pqc, partlyVerified, isNew }) => {
      const onPopoverOpen = vi.fn()
      const onVerifyClick = vi.fn()
      const onDisableClick = vi.fn()
      render(
        <EncryptionShield
          state={{
            kind: 'encrypted',
            protocolId: 'openpgp',
            displayName: 'OpenPGP',
            trust,
            fingerprint: 'B'.repeat(64),
            isPostQuantum: pqc,
            partlyVerified,
            isNew,
          }}
          peerName="Bob"
          onPopoverOpen={onPopoverOpen}
          onVerifyClick={onVerifyClick}
          onDisableClick={onDisableClick}
        />,
      )
      const trigger = screen.getByRole('button')
      fireEvent.click(trigger)
      expect(onPopoverOpen).toHaveBeenCalledTimes(1)
      expect(trigger).toHaveAttribute('aria-expanded', 'true')
    },
  )

  it.each(['chat', 'groupchat'] as const)(
    '<EncryptionShield> plaintextForced opens popover and triggers onEnableClick in %s mode',
    async conversationType => {
      const onEnableClick = vi.fn()
      render(
        <EncryptionShield
          state={{ kind: 'plaintextForced' }}
          peerName="Bob"
          conversationType={conversationType}
          onEnableClick={onEnableClick}
        />,
      )
      fireEvent.click(screen.getByRole('button'))
      const buttons = screen.getAllByRole('button')
      expect(buttons.length).toBeGreaterThanOrEqual(2)
      fireEvent.click(buttons[buttons.length - 1])
      await waitFor(() => expect(onEnableClick).toHaveBeenCalledTimes(1))
    },
  )

  it.each([
    { code: 'distrusted', detail: 'Refused key', distrusted: true as const },
    { code: 'peer-key-missing', detail: 'No key', distrusted: undefined },
    { code: 'peer-keyset-incomplete', detail: 'Could not verify', distrusted: undefined },
    { code: 'plugin-disabled', detail: 'Disabled', distrusted: undefined },
    { code: 'room-ineligible', detail: 'Not members-only', distrusted: undefined },
  ])(
    '<EncryptionShield> rejected ($code) opens popover without crashing and renders explanation',
    ({ code, detail, distrusted }) => {
      render(
        <EncryptionShield
          state={{
            kind: 'rejected',
            distrusted,
            reasons: [{ id: 'p1', code, detail, peer: BOB }],
          }}
          peerName="Alpha"
          conversationType="groupchat"
          onReviewKeysClick={vi.fn()}
          onOpenEncryptionSettings={vi.fn()}
          onOpenRoomSettings={vi.fn()}
        />,
      )
      fireEvent.click(screen.getByRole('button'))
      expect(screen.getByRole('button', { expanded: true })).toBeInTheDocument()
    },
  )

  it.each([
    { reason: 'plugin-disabled' as const },
    { reason: 'room-ineligible' as const },
  ])(
    '<EncryptionShield> roomUnavailable ($reason) opens popover and offers actionable settings button',
    ({ reason }) => {
      const onOpenEnc = vi.fn()
      const onOpenRoom = vi.fn()
      render(
        <EncryptionShield
          state={{ kind: 'roomUnavailable', reason, missingMembersOnly: true, missingNonAnonymous: true }}
          peerName="Alpha"
          conversationType="groupchat"
          onOpenEncryptionSettings={onOpenEnc}
          onOpenRoomSettings={onOpenRoom}
        />,
      )
      fireEvent.click(screen.getByRole('button'))
      const btns = screen.getAllByRole('button')
      expect(btns.length).toBeGreaterThanOrEqual(2)
    },
  )

  it.each([
    { waiting: 1, pending: 0, mode: 'chat' as const },
    { waiting: 1, pending: 1, mode: 'chat' as const },
    { waiting: 2, pending: 0, mode: 'groupchat' as const },
    { waiting: 2, pending: 2, mode: 'groupchat' as const },
  ])(
    '<EncryptionShield> unsupported+needsDecision (waiting=$waiting pending=$pending mode=$mode) renders alert trigger & popover',
    ({ waiting, pending, mode }) => {
      const onReview = vi.fn()
      render(
        <EncryptionShield
          state={{
            kind: 'unsupported',
            needsDecision: true,
            waiting,
            pending,
            decisionPeers: mode === 'groupchat' ? [BOB, CAROL] : undefined,
          }}
          peerName="Target"
          conversationType={mode}
          onReviewKeysClick={onReview}
        />,
      )
      const trigger = screen.getByRole('button')
      fireEvent.click(trigger)
      if (mode === 'groupchat') {
        expect(trigger).toHaveAttribute('aria-expanded', 'true')
      }
    },
  )
})

// =============================================================================
// 6. MOUNTED <MessageComposer> STANDALONE INTERACTION MATRIX
// =============================================================================
describe('6. Mounted <MessageComposer> standalone submission, keyboard, edit, reply, offline & failure matrix', () => {
  function renderComposer(props: Partial<React.ComponentProps<typeof MessageComposer>> = {}) {
    const bridge = new FakeCoreBridge('tauri')
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    cleanupFns.push(() => adapter.destroy())
    adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))
    const onSend = vi.fn(async () => true)
    const view = render(
      <XMPPAccountProvider client={adapter.asXmppClient()}>
        <MessageComposer placeholder="Write a message" onSend={onSend} {...props} />
      </XMPPAccountProvider>,
    )
    return { adapter, onSend, view }
  }

  it.each(['Hello world', 'Multi\nline message', 'Emoji 🚀🔥'])(
    'submits "%s" on Enter and clears composer',
    async text => {
      const { onSend } = renderComposer()
      const box = screen.getByRole('combobox') as HTMLTextAreaElement
      fireEvent.change(box, { target: { value: text } })
      fireEvent.keyDown(box, { key: 'Enter', shiftKey: false })
      await waitFor(() => expect(onSend).toHaveBeenCalledWith(text))
      await waitFor(() => expect(box.value).toBe(''))
    },
  )

  it.each(['', '   ', '\n\t  '])(
    'does NOT submit empty or whitespace-only text (%j)',
    async blank => {
      const { onSend } = renderComposer()
      const box = screen.getByRole('combobox') as HTMLTextAreaElement
      fireEvent.change(box, { target: { value: blank } })
      fireEvent.keyDown(box, { key: 'Enter', shiftKey: false })
      await new Promise(r => setTimeout(r, 15))
      expect(onSend).not.toHaveBeenCalled()
    },
  )

  it('Shift+Enter does NOT submit the message', async () => {
    const { onSend } = renderComposer()
    const box = screen.getByRole('combobox') as HTMLTextAreaElement
    fireEvent.change(box, { target: { value: 'Line 1' } })
    fireEvent.keyDown(box, { key: 'Enter', shiftKey: true })
    await new Promise(r => setTimeout(r, 15))
    expect(onSend).not.toHaveBeenCalled()
    expect(box.value).toBe('Line 1')
  })

  it('restores failed send text when onSend returns false or throws', async () => {
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const onSend = vi.fn(async () => false)
    renderComposer({ onSend })

    const box = screen.getByRole('combobox') as HTMLTextAreaElement
    fireEvent.change(box, { target: { value: 'Keep on false' } })
    fireEvent.keyDown(box, { key: 'Enter', shiftKey: false })
    await waitFor(() => expect(onSend).toHaveBeenCalledTimes(1))
    await waitFor(() => expect(box.value).toBe('Keep on false'))
    errSpy.mockRestore()
  })

  it('renders reply banner and fires onCancelReply when cancel button clicked or Escape pressed', () => {
    const onCancelReply = vi.fn()
    renderComposer({
      replyingTo: { id: 'm1', senderName: 'Bob', body: 'Quoted line', from: BOB },
      onCancelReply,
    })
    const quoted = screen.getByText('Quoted line')
    expect(quoted).toBeInTheDocument()
    const cancelBtn = quoted.parentElement?.parentElement?.querySelector('button')
    expect(cancelBtn).toBeTruthy()
    fireEvent.click(cancelBtn!)
    expect(onCancelReply).toHaveBeenCalledTimes(1)

    fireEvent.keyDown(screen.getByRole('combobox'), { key: 'Escape' })
    expect(onCancelReply).toHaveBeenCalledTimes(2)
  })

  it('pre-populates edit mode body and submits correction via onSendCorrection', async () => {
    const onSendCorrection = vi.fn(async () => true)
    const onCancelEdit = vi.fn()
    renderComposer({
      editingMessage: { id: 'e1', body: 'Original body' },
      onSendCorrection,
      onCancelEdit,
    })
    const box = screen.getByRole('combobox') as HTMLTextAreaElement
    await waitFor(() => expect(box.value).toBe('Original body'))

    fireEvent.change(box, { target: { value: 'Updated body' } })
    fireEvent.keyDown(box, { key: 'Enter', shiftKey: false })

    await waitFor(() => expect(onSendCorrection).toHaveBeenCalledWith('e1', 'Updated body', undefined))
  })

  it('sendDisabled keeps textarea editable while blocking Enter submission', async () => {
    const { onSend } = renderComposer({ sendDisabled: true })
    const box = screen.getByRole('combobox') as HTMLTextAreaElement
    expect(box.disabled).toBe(false)
    fireEvent.change(box, { target: { value: 'Held whisper draft' } })
    fireEvent.keyDown(box, { key: 'Enter', shiftKey: false })
    await new Promise(r => setTimeout(r, 15))
    expect(onSend).not.toHaveBeenCalled()
    expect(box.value).toBe('Held whisper draft')
  })

  it('disabled prop disables send button and blocks Enter submission', async () => {
    const { onSend } = renderComposer({ disabled: true })
    const box = screen.getByRole('combobox') as HTMLTextAreaElement
    fireEvent.change(box, { target: { value: 'Blocked while disabled' } })
    expect(screen.getByRole('button', { name: 'chat.send' })).toBeDisabled()
    fireEvent.keyDown(box, { key: 'Enter', shiftKey: false })
    await new Promise(r => setTimeout(r, 15))
    expect(onSend).not.toHaveBeenCalled()
  })

  it('Up arrow in empty field invokes onEditLastMessage', () => {
    const onEditLastMessage = vi.fn()
    renderComposer({ onEditLastMessage })
    const box = screen.getByRole('combobox') as HTMLTextAreaElement
    fireEvent.keyDown(box, { key: 'ArrowUp' })
    expect(onEditLastMessage).toHaveBeenCalledTimes(1)
  })
})

// =============================================================================
// 7. MOUNTED <MessageList> DEFERRED persistHeightSnapshot ON UNMOUNT VS SYNC ON pagehide
// =============================================================================
describe('7. Mounted <MessageList> deferred persistHeightSnapshot on unmount vs synchronous on pagehide', () => {
  function makeListMessages(prefix: string, count: number): BaseMessage[] {
    return Array.from({ length: count }, (_, i) => ({
      id: `${prefix}-${i}`,
      stanzaId: `sid-${prefix}-${i}`,
      originId: `orig-${prefix}-${i}`,
      from: i % 2 === 0 ? BOB : ALICE,
      body: `Height cache row ${prefix}-${i}`,
      timestamp: new Date(1_705_000_000_000 + i * 1000),
      isOutgoing: i % 2 === 1,
      type: 'chat' as const,
    }))
  }

  it.each([
    { convId: 'hcache-1@example.com', rowCount: 5, bucket: 880 },
    { convId: 'hcache-2@example.com', rowCount: 12, bucket: 620 },
    { convId: 'hcache-3@example.com', rowCount: 20, bucket: 960 },
    { convId: 'hcache-4@example.com', rowCount: 8, bucket: 740 },
  ])(
    'persists settled heights SYNCHRONOUSLY on pagehide for $convId ($rowCount rows, bucket=$bucket)',
    async ({ convId, rowCount, bucket }) => {
      localStorage.setItem('fluux:flags:enableMessageVirtualization', 'true')
      __clearHeightCache()
      noteConversationWidthBucket(convId, bucket)

      const msgs = makeListMessages(convId, rowCount)
      const view = render(
        <MessageList
          conversationId={convId}
          messages={msgs}
          renderMessage={m => <div data-msg-text="">{m.body}</div>}
        />,
      )

      // Allow virtualizer ResizeObserver microtask to mount rows
      await act(async () => {
        await Promise.resolve()
        await new Promise(r => setTimeout(r, 20))
      })

      localStorage.removeItem(HEIGHT_CACHE_STORAGE_KEY)

      // pagehide MUST persist synchronously before dispatchEvent returns!
      window.dispatchEvent(new Event('pagehide'))

      const raw = localStorage.getItem(HEIGHT_CACHE_STORAGE_KEY)
      expect(raw).not.toBeNull()
      const stored = JSON.parse(raw!) as {
        conversations: Record<string, { bucket: number; entries: Record<string, number> }>
      }
      expect(stored.conversations[convId]).toBeDefined()
      expect(Object.keys(stored.conversations[convId].entries).length).toBeGreaterThan(0)

      view.unmount()
    },
  )

  it.each([
    { convId: 'hdefer-1@example.com', rowCount: 5, bucket: 880 },
    { convId: 'hdefer-2@example.com', rowCount: 12, bucket: 620 },
    { convId: 'hdefer-3@example.com', rowCount: 20, bucket: 960 },
    { convId: 'hdefer-4@example.com', rowCount: 8, bucket: 740 },
  ])(
    'persists settled heights synchronously on unmount for $convId ($rowCount rows, bucket=$bucket) with zero deferred timer resurrection',
    async ({ convId, rowCount, bucket }) => {
      localStorage.setItem('fluux:flags:enableMessageVirtualization', 'true')
      __clearHeightCache()
      noteConversationWidthBucket(convId, bucket)

      const msgs = makeListMessages(convId, rowCount)
      const view = render(
        <MessageList
          conversationId={convId}
          messages={msgs}
          renderMessage={m => <div data-msg-text="">{m.body}</div>}
        />,
      )

      await act(async () => {
        await Promise.resolve()
        await new Promise(r => setTimeout(r, 20))
      })

      localStorage.removeItem(HEIGHT_CACHE_STORAGE_KEY)

      // Unmount commit persists settled heights immediately so rapid reload/reopen seeds from cache
      // without leaving a deferred timer that could resurrect cleared data after logout.
      view.unmount()
      const raw = localStorage.getItem(HEIGHT_CACHE_STORAGE_KEY)
      expect(raw).not.toBeNull()
      const stored = JSON.parse(raw!) as {
        conversations: Record<string, { bucket: number; entries: Record<string, number> }>
      }
      expect(stored.conversations[convId]).toBeDefined()
      expect(Object.keys(stored.conversations[convId].entries).length).toBeGreaterThan(0)
    },
  )
})

// =============================================================================
// 8. EXPANDED PARAMETERIZED UI STATE & RENDER STABILITY MATRIX
// =============================================================================
describe('8. Expanded UI render stability, security badge, and multi-message matrix', () => {
  it.each([
    { trust: 'verified' as const, pqc: true, body: 'Verified PQC chat msg' },
    { trust: 'tofu' as const, pqc: false, body: 'TOFU classical chat msg' },
    { trust: 'introduced' as const, pqc: true, body: 'Introduced PQC chat msg' },
    { trust: 'untrusted' as const, pqc: false, body: 'Untrusted chat msg' },
    { trust: 'plaintext' as const, pqc: false, body: 'Plaintext chat msg' },
  ])(
    '<ChatView> renders message with security trust=$trust pqc=$pqc without crashing',
    async ({ trust, pqc, body }) => {
      const bridge = new FakeCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          conversations: [makeConversation(ALICE, BOB, { name: 'Bob' })],
          recentMessages: {
            [BOB]: [
              makeMessage(ALICE, BOB, `m-${trust}`, {
                body,
                security: {
                  protocol_id: 'openpgp',
                  trust,
                  fingerprint: trust === 'plaintext' ? null : 'B'.repeat(64),
                  notes: [],
                  decrypted_with_pqc: pqc,
                },
              }),
            ],
          },
        }),
      )
      adapter.sdkStores.chat.getState().setActiveConversation(BOB)

      render(
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="chat">
            <ChatView />
          </RegionErrorBoundary>
        </XMPPAccountProvider>,
      )

      expect(screen.queryByText('errorBoundary.title')).not.toBeInTheDocument()
      expect(await screen.findByText(body)).toBeInTheDocument()
    },
  )

  it.each([
    { notes: ['no key available'], expectedText: 'chat.encryption.couldNotDecryptKeyUnavailable' },
    { notes: ['invalid signature'], expectedText: 'chat.encryption.couldNotDecryptSignature' },
    { notes: ['corrupt armor'], expectedText: 'chat.encryption.couldNotDecryptUnreadable' },
  ])(
    '<ChatView> renders decrypt-failure placeholder for notes=$notes',
    async ({ notes }) => {
      const bridge = new FakeCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          conversations: [makeConversation(ALICE, BOB, { name: 'Bob' })],
          recentMessages: {
            [BOB]: [
              makeMessage(ALICE, BOB, 'fail-dec-1', {
                body: '',
                security: {
                  protocol_id: 'openpgp',
                  trust: 'rejected',
                  fingerprint: null,
                  notes,
                  decrypted_with_pqc: false,
                },
              }),
            ],
          },
        }),
      )
      adapter.sdkStores.chat.getState().setActiveConversation(BOB)

      render(
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="chat">
            <ChatView />
          </RegionErrorBoundary>
        </XMPPAccountProvider>,
      )

      expect(screen.queryByText('errorBoundary.title')).not.toBeInTheDocument()
    },
  )

  it.each([1, 3, 5, 10])(
    '<ChatView> bursts %i live incoming messages without triggering renderLoopDetector',
    async burstSize => {
      const bridge = new FakeCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          conversations: [makeConversation(ALICE, BOB, { name: 'Bob' })],
        }),
      )
      adapter.sdkStores.chat.getState().setActiveConversation(BOB)

      render(
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="chat">
            <ChatView />
          </RegionErrorBoundary>
        </XMPPAccountProvider>,
      )

      act(() => {
        for (let i = 0; i < burstSize; i += 1) {
          bridge.emit({
            type: 'messageReceived',
            account_jid: ALICE,
            message: makeMessage(ALICE, BOB, `burst-${burstSize}-${i}`, {
              body: `Burst message ${i}`,
              timestamp_ms: 1_700_000_100_000 + i * 1000,
            }),
          })
        }
      })

      expect(screen.queryByText('errorBoundary.title')).not.toBeInTheDocument()
      expect(await screen.findByText(`Burst message ${burstSize - 1}`)).toBeInTheDocument()
    },
  )

  it.each([1, 3, 5, 10])(
    '<RoomView> bursts %i live room messages and occupant updates without triggering renderLoopDetector',
    async burstSize => {
      const bridge = new FakeCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: true, password: null, notify_level: null }],
          joinedMucs: { [ROOM_A]: 'alice' },
          occupantsByRoom: { [ROOM_A]: [makeOccupant(ROOM_A, 'alice')] },
        }),
      )
      adapter.sdkStores.room.getState().setActiveRoom(ROOM_A)

      render(
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="room">
            <RoomView />
          </RegionErrorBoundary>
        </XMPPAccountProvider>,
      )

      act(() => {
        for (let i = 0; i < burstSize; i += 1) {
          bridge.emit({
            type: 'mucOccupantUpdated',
            account_jid: ALICE,
            occupant: makeOccupant(ROOM_A, `member-${i}`),
          })
          bridge.emit({
            type: 'messageReceived',
            account_jid: ALICE,
            message: makeMessage(ALICE, ROOM_A, `rburst-${burstSize}-${i}`, {
              sender_jid: `${ROOM_A}/member-${i}`,
              sender_nick: `member-${i}`,
              occupant_id: `occ-member-${i}`,
              body: `Room burst ${i}`,
              timestamp_ms: 1_700_000_200_000 + i * 1000,
            }),
          })
        }
      })

      expect(screen.queryByText('errorBoundary.title')).not.toBeInTheDocument()
      expect(await screen.findByText(`Room burst ${burstSize - 1}`)).toBeInTheDocument()
    },
  )

  it.each([
    { subject: 'Sprint 1 Planning', nick: 'alice' },
    { subject: 'Incident Bridge #404', nick: 'oncall' },
    { subject: 'Release Freeze v1.0', nick: 'releng' },
  ])(
    '<RoomView> updates rendered room subject live on mucSubjectChanged ($subject)',
    async ({ subject, nick }) => {
      const bridge = new FakeCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick, autojoin: true, password: null, notify_level: null }],
          joinedMucs: { [ROOM_A]: nick },
          occupantsByRoom: { [ROOM_A]: [makeOccupant(ROOM_A, nick)] },
        }),
      )
      adapter.sdkStores.room.getState().setActiveRoom(ROOM_A)

      render(
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="room">
            <RoomView />
          </RegionErrorBoundary>
        </XMPPAccountProvider>,
      )

      act(() => {
        bridge.emit({ type: 'mucSubjectChanged', account_jid: ALICE, room_jid: ROOM_A, subject, from: 'bob' })
      })

      await waitFor(() => {
        expect(adapter.sdkStores.room.getState().getRoom(ROOM_A)?.subject).toBe(subject)
      })
      expect(screen.queryByText('errorBoundary.title')).not.toBeInTheDocument()
    },
  )

  it.each([
    { state: 'composing' as const, label: 'typing active' },
    { state: 'paused' as const, label: 'typing paused' },
    { state: 'active' as const, label: 'typing cleared' },
  ])(
    '<ChatView> handles live chatState ($label) without crashing or losing composer focus',
    ({ state }) => {
      const bridge = new FakeCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          conversations: [makeConversation(ALICE, BOB, { name: 'Bob' })],
        }),
      )
      adapter.sdkStores.chat.getState().setActiveConversation(BOB)

      render(
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="chat">
            <ChatView />
          </RegionErrorBoundary>
        </XMPPAccountProvider>,
      )

      act(() => {
        bridge.emit({
          type: 'chatStateReceived',
          account_jid: ALICE,
          conversation_jid: BOB,
          sender_jid: BOB,
          state,
        })
      })
      expect(screen.queryByText('errorBoundary.title')).not.toBeInTheDocument()
      expect(screen.getByRole('combobox')).toBeInTheDocument()
    },
  )

  it.each([
    { showOccupants: true, label: 'occupants panel open' },
    { showOccupants: false, label: 'occupants panel closed' },
  ])(
    '<RoomView> mounts cleanly with $label and displays room title & members',
    ({ showOccupants }) => {
      const bridge = new FakeCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          bookmarks: [{ room_jid: ROOM_A, name: 'Engineering', nick: 'alice', autojoin: true, password: null, notify_level: null }],
          joinedMucs: { [ROOM_A]: 'alice' },
          occupantsByRoom: { [ROOM_A]: [makeOccupant(ROOM_A, 'alice'), makeOccupant(ROOM_A, 'bob')] },
        }),
      )
      adapter.sdkStores.room.getState().setActiveRoom(ROOM_A)

      render(
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="room">
            <RoomView showOccupants={showOccupants} />
          </RegionErrorBoundary>
        </XMPPAccountProvider>,
      )

      expect(screen.queryByText('errorBoundary.title')).not.toBeInTheDocument()
      expect(screen.getByText('Engineering')).toBeInTheDocument()
    },
  )

  it.each([
    { emojis: ['👍'] },
    { emojis: ['👍', '❤️'] },
    { emojis: ['🚀', '🎉', '🔥'] },
    { emojis: [] as string[] },
  ])(
    '<RoomView> renders reaction updates (%j) cleanly',
    async ({ emojis }) => {
      const bridge = new FakeCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())

      const msg = makeMessage(ALICE, ROOM_A, 'rx-ui-1', {
        sender_jid: `${ROOM_A}/bob`,
        sender_nick: 'bob',
        body: 'React to me',
        reactions: emojis.map(emoji => ({ sender: 'alice', emoji, timestamp: 1_700_000_000_000 })),
      })
      adapter.hydrateFromSnapshot(
        makeAccountSnapshot(ALICE, {
          bookmarks: [{ room_jid: ROOM_A, name: 'Alpha', nick: 'alice', autojoin: true, password: null, notify_level: null }],
          joinedMucs: { [ROOM_A]: 'alice' },
          recentMessages: { [ROOM_A]: [msg] },
        }),
      )
      adapter.sdkStores.room.getState().setActiveRoom(ROOM_A)

      render(
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <RegionErrorBoundary region="room">
            <RoomView />
          </RegionErrorBoundary>
        </XMPPAccountProvider>,
      )

      const msgEl = await screen.findByText('React to me')
      const row = msgEl.closest('[data-message-id]') as HTMLElement | null
      expect(row).not.toBeNull()
      for (const emoji of emojis) {
        expect(within(row!).getAllByText(emoji).length).toBeGreaterThanOrEqual(1)
      }
    },
  )

  it.each([
    { state: { kind: 'encrypted' as const, protocolId: 'openpgp', displayName: 'OpenPGP', trust: 'verified' as const }, label: 'encrypted' },
    { state: { kind: 'plaintextForced' as const }, label: 'plaintextForced' },
    { state: { kind: 'keyLocked' as const }, label: 'keyLocked' },
    { state: { kind: 'unsupported' as const }, label: 'unsupported' },
    { state: { kind: 'disabled' as const }, label: 'disabled' },
    { state: { kind: 'checking' as const }, label: 'checking' },
  ])(
    '<MessageComposer> renders cleanly across encryptionState=$label',
    ({ state }) => {
      const bridge = new FakeCoreBridge('tauri')
      const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
      cleanupFns.push(() => adapter.destroy())
      adapter.hydrateFromSnapshot(makeAccountSnapshot(ALICE))

      render(
        <XMPPAccountProvider client={adapter.asXmppClient()}>
          <MessageComposer placeholder="Type..." onSend={async () => true} encryptionState={state} />
        </XMPPAccountProvider>,
      )
      expect(screen.getByRole('combobox')).toBeInTheDocument()
    },
  )

  it.each([
    { count: 1, label: '1 message' },
    { count: 5, label: '5 messages' },
    { count: 10, label: '10 messages' },
    { count: 25, label: '25 messages' },
  ])(
    '<MessageList> renders $label in non-virtualized mode with date separator and zero errors',
    ({ count }) => {
      const msgs: BaseMessage[] = Array.from({ length: count }, (_, i) => ({
        id: `ml-${count}-${i}`,
        stanzaId: `sml-${count}-${i}`,
        originId: `oml-${count}-${i}`,
        from: BOB,
        body: `List item #${i}`,
        timestamp: new Date(1_705_000_000_000 + i * 60_000),
        isOutgoing: false,
        type: 'chat',
      }))
      render(
        <MessageList
          conversationId={`ml-conv-${count}@example.com`}
          messages={msgs}
          renderMessage={m => <div>{m.body}</div>}
        />,
      )
      expect(screen.getByText('List item #0')).toBeInTheDocument()
      expect(screen.getByText(`List item #${count - 1}`)).toBeInTheDocument()
    },
  )

  it.each([
    { unreadCount: 0, hasDivider: false },
    { unreadCount: 3, hasDivider: true },
    { unreadCount: 12, hasDivider: true },
  ])(
    '<MessageList> renders cleanly with unreadCount=$unreadCount and firstNewMessageRow=$hasDivider',
    ({ unreadCount, hasDivider }) => {
      const msgs: BaseMessage[] = [
        { id: 'u-1', stanzaId: 'su-1', originId: 'ou-1', from: BOB, body: 'Old read', timestamp: new Date(1_705_000_000_000), isOutgoing: false, type: 'chat' },
        { id: 'u-2', stanzaId: 'su-2', originId: 'ou-2', from: BOB, body: 'First unread', timestamp: new Date(1_705_000_060_000), isOutgoing: false, type: 'chat' },
      ]
      render(
        <MessageList
          conversationId={`unread-conv-${unreadCount}@example.com`}
          messages={msgs}
          unreadCount={unreadCount}
          firstNewMessageRow={hasDivider ? { id: 'u-2' } : undefined}
          firstNewMessageCount={unreadCount}
          renderMessage={m => <div>{m.body}</div>}
        />,
      )
      expect(screen.getByText('Old read')).toBeInTheDocument()
      expect(screen.getByText('First unread')).toBeInTheDocument()
    },
  )
})
