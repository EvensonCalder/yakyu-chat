import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'

// Unmock global test-setup.ts SDK/render-loop mocks so this suite runs against
// the 100% REAL @fluux/sdk stores, hooks, XMPPAccountProvider, and render-loop detector.
vi.unmock('@fluux/sdk')
vi.unmock('@fluux/sdk/stores')
vi.unmock('@fluux/sdk/react')
vi.unmock('@/utils/renderLoopDetector')

import { XMPPAccountProvider } from '@fluux/sdk'
import { useConnectionStore, useRosterStore, useRoomStore } from '@fluux/sdk/react'
import { CoreBridgeClientAdapter } from '../adapter/CoreBridgeClientAdapter'
import type { AccountSnapshot, CoreBridge, CoreCommand, CoreEvent, UiSnapshot } from '../types'
import { RegionErrorBoundary } from '@/components/RegionErrorBoundary'
import { RoomView } from '@/components/RoomView'
import { RoomReadSharing, RoomReadBadge } from '@/components/RoomReadMarkers'
import { Avatar } from '@/components/Avatar'
import { AdminView } from '@/components/AdminView'
import { AdminDashboard } from '@/components/AdminDashboard'
import { OpenPgpPqcControls } from '@/components/settings-components/OpenPgpPqcControls'

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, opts?: Record<string, unknown>) =>
      opts?.count !== undefined ? `${key}(${opts.count})` : key,
    i18n: { language: 'en', resolvedLanguage: 'en' },
  }),
}))

class FakeCoreBridge implements CoreBridge {
  readonly kind = 'tauri' as const
  private listeners = new Set<(event: CoreEvent) => void>()
  readonly commands: CoreCommand[] = []
  private handler: (cmd: CoreCommand) => Promise<unknown> | unknown

  constructor(handler: (cmd: CoreCommand) => Promise<unknown> | unknown) {
    this.handler = handler
  }

  async init(): Promise<void> {}

  async dispatch<T = unknown>(command: CoreCommand): Promise<T> {
    this.commands.push(command)
    return (await this.handler(command)) as T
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

const ACCOUNT_JID = 'alice@example.com'
const ROOM_JID = 'heishui@conference.example.com'
const BOB_JID = 'bob@example.com'
// 1x1 valid PNG base64
const TINY_PNG_BASE64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII='
const TINY_PNG_DATA_URL = `data:image/png;base64,${TINY_PNG_BASE64}`

function makeSnapshot(overrides: Partial<AccountSnapshot> = {}): AccountSnapshot {
  return {
    accountJid: ACCOUNT_JID,
    boundJid: `${ACCOUNT_JID}/desktop`,
    status: { state: 'connected' },
    mucServiceJid: 'conference.example.com',
    roster: [
      {
        jid: BOB_JID,
        name: 'Bob',
        subscription: 'both',
        ask_subscribe: false,
        groups: [],
        avatar_hash: null,
      },
    ],
    bookmarks: [
      {
        room_jid: ROOM_JID,
        name: '黑水河畔',
        nick: 'alice',
        autojoin: true,
        password: null,
        notify_level: null,
      },
    ],
    conversations: [
      {
        account_jid: ACCOUNT_JID,
        jid: ROOM_JID,
        kind: 'groupchat',
        name: '黑水河畔',
        avatar_hash: null,
        unread_count: 0,
        mention_count: 0,
        last_message_id: 'msg-1',
        last_message_preview: 'hello room',
        last_message_at: 1700000000000,
        archived: false,
        pinned: false,
        muted: false,
        room_require_openpgp: false,
        draft_text: null,
        isPqcPinned: false,
        peerHasPqc: false,
        occupantCount: 2,
      },
    ],
    recentMessages: {
      [ROOM_JID]: [
        {
          id: 'msg-1',
          account_jid: ACCOUNT_JID,
          stanza_id: 'stanza-1',
          origin_id: 'orig-1',
          conversation_jid: ROOM_JID,
          sender_jid: `${ROOM_JID}/bob`,
          sender_nick: 'bob',
          occupant_id: 'occ-bob',
          body: 'Hello real RoomView!',
          timestamp_ms: 1700000000000,
          outgoing: false,
          edited_at_ms: null,
          retracted: false,
          reply_to_id: null,
          reply_to_sender: null,
          reactions: [],
          attachments: [],
          security: null,
          delivery_state: 'delivered',
          raw_xml: null,
        },
      ],
    },
    occupantsByRoom: {
      [ROOM_JID]: [
        { roomJid: ROOM_JID, nick: 'alice', affiliation: 'owner', role: 'moderator', realJid: ACCOUNT_JID, occupantId: 'occ-alice', hats: [], online: true },
        { roomJid: ROOM_JID, nick: 'bob', affiliation: 'member', role: 'participant', realJid: BOB_JID, occupantId: 'occ-bob', hats: [], online: true },
      ],
    },
    blockedJids: [],
    peerKeys: {},
    unreadTotal: 0,
    openpgp: {
      hasKey: true,
      isLocked: false,
      primaryKey: {
        fingerprint: 'A'.repeat(64),
        publicArmored: '',
        keychainBacked: true,
        createdAt: '2025-01-01T00:00:00Z',
        componentFingerprints: [],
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
    },
    ...overrides,
  }
}

describe('Real React UI mounted on CoreBridgeClientAdapter (Zero-Mock Regression Suite)', () => {
  const originalResizeObserver = globalThis.ResizeObserver

  beforeEach(() => {
    if (typeof globalThis.ResizeObserver === 'undefined') {
      globalThis.ResizeObserver = class {
        observe() {}
        unobserve() {}
        disconnect() {}
      } as unknown as typeof ResizeObserver
    }
    if (typeof Element !== 'undefined' && !Element.prototype.scrollIntoView) {
      Element.prototype.scrollIntoView = () => {}
    }
  })

  afterEach(() => {
    globalThis.ResizeObserver = originalResizeObserver
  })

  it('mounts real RoomView inside RegionErrorBoundary without crashing or render-looping and keeps MUC historical unread at 0', async () => {
    let affiliationQueryCount = 0
    const bridge = new FakeCoreBridge(async (cmd) => {
      switch (cmd.type) {
        case 'getRoomInfo':
          return {
            jid: ROOM_JID,
            name: '黑水河畔',
            features: ['urn:xmpp:mam:2', 'urn:xmpp:occupant-id:0', 'muc_nonanonymous'],
            identities: [{ category: 'conference', identity_type: 'text', name: '黑水河畔' }],
          }
        case 'queryMucAffiliations':
          affiliationQueryCount += 1
          return []
        case 'fetchAvatar':
          return null
        case 'loadMessages':
          return []
        default:
          return null
      }
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ACCOUNT_JID })
    adapter.hydrateFromSnapshot(makeSnapshot())
    adapter.sdkStores.room.getState().setActiveRoom(ROOM_JID)

    // Emit historical MUC join delay message (`from_archive: true`) mentioning Alice
    bridge.emit({
      type: 'messageReceived',
      account_jid: ACCOUNT_JID,
      from_archive: true,
      message: {
        id: 'hist-1',
        account_jid: ACCOUNT_JID,
        stanza_id: 'hist-stanza-1',
        origin_id: null,
        conversation_jid: ROOM_JID,
        sender_jid: `${ROOM_JID}/bob`,
        sender_nick: 'bob',
        occupant_id: 'occ-bob',
        body: 'alice: old message from MUC join history',
        timestamp_ms: 1699999999000,
        outgoing: false,
        edited_at_ms: null,
        retracted: false,
        reply_to_id: null,
        reply_to_sender: null,
        reactions: [],
        attachments: [],
        security: null,
        delivery_state: 'delivered',
        raw_xml: null,
      },
    })

    render(
      <XMPPAccountProvider client={adapter.asXmppClient()}>
        <RegionErrorBoundary region="room" resetKey={ROOM_JID}>
          <RoomView />
        </RegionErrorBoundary>
      </XMPPAccountProvider>,
    )

    // MUST NOT hit RegionErrorBoundary ("errorBoundary.title" / "出了点问题")
    expect(screen.queryByText('errorBoundary.title')).not.toBeInTheDocument()
    expect(screen.queryByText('出了点问题')).not.toBeInTheDocument()
    expect(screen.getByText('黑水河畔')).toBeInTheDocument()

    // Historical <delay/> message MUST NOT inflate unread or mention count
    const room = adapter.sdkStores.room.getState().rooms.get(ROOM_JID)
    expect(room?.unreadCount ?? 0).toBe(0)
    expect(room?.mentionsCount ?? 0).toBe(0)
    expect(room?.selfOccupant?.nick).toBe('alice')

    // RoomReadSharing & RoomReadBadge also mount cleanly on adapter.roomReadMarkers
    render(
      <>
        <RoomReadSharing markers={adapter.roomReadMarkers} roomJid={ROOM_JID} />
        <RoomReadBadge
          markers={adapter.roomReadMarkers}
          roomJid={ROOM_JID}
          row={{ id: 'msg-1', stanzaId: 'stanza-1' }}
        />
      </>,
    )
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'false')

    // queryRoomMembers with empty result MUST populate affiliatedMembers=[] (preventing infinite refetch)
    await act(async () => {
      await adapter.rooms.queryRoomMembers(ROOM_JID)
    })
    expect(adapter.sdkStores.room.getState().rooms.get(ROOM_JID)?.affiliatedMembers).toEqual([])
    const settledCount = affiliationQueryCount
    await act(async () => {
      await new Promise(resolve => setTimeout(resolve, 50))
    })
    expect(affiliationQueryCount).toBe(settledCount)
    expect(settledCount).toBeLessThanOrEqual(12)

    adapter.destroy()
  })

  it('hydrates own, contact, and room avatars into real Avatar <img> elements and strips data URL prefix on publishOwnAvatar', async () => {
    let capturedSetOwnAvatarBase64: string | null = null
    const bridge = new FakeCoreBridge(async (cmd) => {
      if (cmd.type === 'fetchAvatar') {
        return {
          jid: cmd.jid,
          id: `hash-${cmd.jid}`,
          hash: `hash-${cmd.jid}`,
          mediaType: 'image/png',
          dataBase64: TINY_PNG_BASE64,
          dataUrl: TINY_PNG_DATA_URL,
        }
      }
      if (cmd.type === 'setOwnAvatar') {
        capturedSetOwnAvatarBase64 = cmd.data_base64
        return { hash: 'new-hash' }
      }
      return null
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ACCOUNT_JID })
    adapter.hydrateFromSnapshot(makeSnapshot())

    function AvatarHarness() {
      const ownAvatar = useConnectionStore(s => s.ownAvatar)
      const bobAvatar = useRosterStore(s => s.contacts.get(BOB_JID)?.avatar)
      const roomAvatar = useRoomStore(s => s.rooms.get(ROOM_JID)?.avatar)
      return (
        <div>
          <div data-testid="own-avatar">
            <Avatar identifier={ACCOUNT_JID} name="Alice" avatarUrl={ownAvatar ?? undefined} />
          </div>
          <div data-testid="bob-avatar">
            <Avatar identifier={BOB_JID} name="Bob" avatarUrl={bobAvatar} />
          </div>
          <div data-testid="room-avatar">
            <Avatar identifier={ROOM_JID} name="Room" avatarUrl={roomAvatar} />
          </div>
        </div>
      )
    }

    render(
      <XMPPAccountProvider client={adapter.asXmppClient()}>
        <AvatarHarness />
      </XMPPAccountProvider>,
    )

    await waitFor(() => {
      const imgs = document.querySelectorAll('img')
      expect(imgs.length).toBe(3)
      for (const img of imgs) {
        expect(img.getAttribute('src')).toBe(TINY_PNG_DATA_URL)
      }
    })

    // publishOwnAvatar MUST strip data:image/png;base64, prefix before sending to Rust Core
    await adapter.profile.publishOwnAvatar(TINY_PNG_DATA_URL, 'image/png', 1, 1)
    expect(capturedSetOwnAvatarBase64).toBe(TINY_PNG_BASE64)

    adapter.destroy()
  })

  it('discovers XEP-0050/XEP-0133 admin commands, returns exact SDK shapes, and mounts real AdminView', async () => {
    const bridge = new FakeCoreBridge(async (cmd) => {
      if (cmd.type === 'sendRawIq') {
        const xml = cmd.iq_xml
        if (xml.includes('http://jabber.org/protocol/commands') && xml.includes('disco#items')) {
          return {
            id: 'iq-1',
            xml:
              `<iq type="result" from="example.com">` +
              `<query xmlns="http://jabber.org/protocol/disco#items" node="http://jabber.org/protocol/commands">` +
              `<item jid="example.com" node="http://jabber.org/protocol/admin#add-user" name="Add User"/>` +
              `<item jid="example.com" node="http://jabber.org/protocol/admin#get-registered-users-list" name="List Users"/>` +
              `<item jid="example.com" node="http://jabber.org/protocol/admin#get-online-users-list" name="Online Users"/>` +
              `<item jid="example.com" node="http://jabber.org/protocol/admin#get-online-users-num" name="Online Num"/>` +
              `</query></iq>`,
          }
        }
        if (xml.includes('get-registered-users-list')) {
          return {
            id: 'iq-2',
            xml:
              `<iq type="result" from="example.com">` +
              `<command xmlns="http://jabber.org/protocol/commands" node="http://jabber.org/protocol/admin#get-registered-users-list" status="completed">` +
              `<x xmlns="jabber:x:data" type="result">` +
              `<field var="registereduserjids"><value>alice@example.com</value><value>bob@example.com</value></field>` +
              `</x></command></iq>`,
          }
        }
        if (xml.includes('get-online-users-list')) {
          return {
            id: 'iq-3',
            xml:
              `<iq type="result" from="example.com">` +
              `<command xmlns="http://jabber.org/protocol/commands" node="http://jabber.org/protocol/admin#get-online-users-list" status="completed">` +
              `<x xmlns="jabber:x:data" type="result">` +
              `<field var="onlineuserjids"><value>alice@example.com/desktop</value></field>` +
              `</x></command></iq>`,
          }
        }
        if (xml.includes('conference.example.com') && xml.includes('disco#items')) {
          return {
            id: 'iq-4',
            xml:
              `<iq type="result" from="conference.example.com">` +
              `<query xmlns="http://jabber.org/protocol/disco#items">` +
              `<item jid="${ROOM_JID}" name="黑水河畔"/>` +
              `</query></iq>`,
          }
        }
        if (xml.includes('jabber:iq:version')) {
          return { id: 'iq-5', xml: `<iq type="result" from="example.com"><query xmlns="jabber:iq:version"><name>Prosody</name><version>13.0</version></query></iq>` }
        }
        if (xml.includes('jabber:iq:last')) {
          return { id: 'iq-6', xml: `<iq type="result" from="example.com"><query xmlns="jabber:iq:last" seconds="3600"/></iq>` }
        }
        return { id: 'iq-0', xml: `<iq type="result"/>` }
      }
      return null
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ACCOUNT_JID })
    adapter.hydrateFromSnapshot(makeSnapshot())

    const discovered = await adapter.admin.discoverAdminCommands()
    expect(adapter.sdkStores.admin.getState().isAdmin).toBe(true)
    expect(discovered.some(c => c.node === 'http://jabber.org/protocol/admin#add-user')).toBe(true)

    // Verify exact SDK return shapes (previously stubbed with wrong shapes!)
    const roomRes = await adapter.admin.fetchRoomList()
    expect(roomRes.rooms).toEqual([{ jid: ROOM_JID, name: '黑水河畔' }])
    expect(roomRes.pagination).toEqual({})

    const userRes = await adapter.admin.fetchAllUsers()
    expect(userRes.truncated).toBe(false)
    expect(userRes.users.map(u => u.jid)).toEqual(['alice@example.com', 'bob@example.com'])

    const onlineSet = await adapter.admin.fetchOnlineUserJids()
    expect(onlineSet).toBeInstanceOf(Set)
    expect(onlineSet.has('alice@example.com')).toBe(true)

    render(
      <XMPPAccountProvider client={adapter.asXmppClient()}>
        <RegionErrorBoundary region="admin">
          <AdminDashboard activeCategory="users" onCategoryChange={vi.fn()} />
          <AdminView activeCategory="users" />
        </RegionErrorBoundary>
      </XMPPAccountProvider>,
    )

    expect(screen.queryByText('errorBoundary.title')).not.toBeInTheDocument()
    await waitFor(() => {
      expect(screen.getAllByText('admin.categories.users').length).toBeGreaterThanOrEqual(1)
      expect(screen.getByText('alice@example.com')).toBeInTheDocument()
      expect(screen.getByText('bob@example.com')).toBeInTheDocument()
    })

    adapter.destroy()
  })

  it('renders archived secondary OpenPGP keys immediately even while server published key check hangs forever', async () => {
    const archivedFp = 'B'.repeat(40)
    const neverResolvingServerCheck = new Promise<never>(() => {})
    const bridge = new FakeCoreBridge(async (cmd) => {
      if (cmd.type === 'listSecondaryKeys') {
        return [
          {
            fingerprint: archivedFp,
            createdAt: '2025-01-01T00:00:00Z',
            version: 4,
            primaryAlgorithm: 'Ed25519',
            encryptionAlgorithms: ['Cv25519'],
            isPostQuantum: false,
          },
        ]
      }
      if (cmd.type === 'listServerPublishedKeys') {
        return neverResolvingServerCheck
      }
      return null
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ACCOUNT_JID })
    adapter.hydrateFromSnapshot(makeSnapshot())

    render(
      <OpenPgpPqcControls
        plugin={adapter.e2ee.openpgpPlugin}
        fingerprint={'A'.repeat(64)}
        onUpgraded={vi.fn()}
      />,
    )

    // Archived secondary key MUST appear immediately without waiting for `listServerPublishedKeys`
    await waitFor(() => {
      expect(screen.getByText(/BBBB/)).toBeInTheDocument()
    })

    adapter.destroy()
  })

  it('reads Rust MamFin rsm cursors and loads persisted messages in queryMAM and queryRoomMAM', async () => {
    const bridge = new FakeCoreBridge(async (cmd) => {
      if (cmd.type === 'fetchMam') {
        return {
          complete: false,
          rsm: { first: 'rsm-first-1', last: 'rsm-last-9', count: 1 },
        }
      }
      if (cmd.type === 'loadMessages') {
        return [
          {
            id: 'mam-msg-1',
            account_jid: ACCOUNT_JID,
            stanza_id: 'rsm-first-1',
            origin_id: null,
            conversation_jid: cmd.conversation_jid,
            sender_jid: cmd.conversation_jid === ROOM_JID ? `${ROOM_JID}/bob` : BOB_JID,
            sender_nick: cmd.conversation_jid === ROOM_JID ? 'bob' : null,
            occupant_id: null,
            body: 'Archived message from Rust SQLite',
            timestamp_ms: 1700000100000,
            outgoing: false,
            edited_at_ms: null,
            retracted: false,
            reply_to_id: null,
            reply_to_sender: null,
            reactions: [],
            attachments: [],
            security: null,
            delivery_state: 'delivered',
            raw_xml: null,
          },
        ]
      }
      return null
    })

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ACCOUNT_JID })
    adapter.hydrateFromSnapshot(makeSnapshot())

    const direct = await adapter.messages.queryMAM({ with: BOB_JID, max: 20 })
    expect(direct.complete).toBe(false)
    expect(direct.page).toEqual({ first: 'rsm-first-1', last: 'rsm-last-9' })
    expect(direct.messages).toHaveLength(1)
    expect(direct.messages[0].body).toBe('Archived message from Rust SQLite')

    const room = await adapter.messages.queryRoomMAM(ROOM_JID, { max: 20 })
    expect(room.complete).toBe(false)
    expect(room.page).toEqual({ first: 'rsm-first-1', last: 'rsm-last-9' })
    expect(room.messages).toHaveLength(1)
    expect(room.messages[0].body).toBe('Archived message from Rust SQLite')

    adapter.destroy()
  })
})
