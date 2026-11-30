import 'fake-indexeddb/auto'
import { IDBFactory } from 'fake-indexeddb'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Message, RoomMessage } from '../../core/types'
import * as cache from '../../utils/messageCache'
import { setStorageScopeJid } from '../../utils/storageScope'
import { chatStore } from '../chatStore'
import { roomStore } from '../roomStore'
import { createRoom } from '../roomStore.testHelpers'
import { exactPosition } from './readState'
import { getResidentWindowSize, setResidentWindowSize } from './residentWindow'

const CHAT = 'peer@example.test'
const ROOM = 'room@conference.example.test'
const ACCOUNT = 'me@example.test'
const timestamp = new Date('2026-04-02T12:00:00.123Z')
const defaultWindowSize = getResidentWindowSize()

function chatRow(id: string, stanzaId: string): Message {
  return { type: 'chat', id, stanzaId, originId: undefined, conversationId: CHAT,
    from: CHAT, body: id, timestamp, isOutgoing: false }
}

function roomRow(stanzaId: string, overrides: Partial<RoomMessage> = {}): RoomMessage {
  return { type: 'groupchat', id: 'reused', stanzaId, originId: undefined,
    roomJid: ROOM, from: `${ROOM}/peer`, nick: 'peer', occupantId: 'peer',
    body: stanzaId, timestamp, isOutgoing: false, ...overrides }
}

const chatRows = [chatRow('a', 'archive-z'), chatRow('b', 'archive-m'), chatRow('c', 'archive-a')]
const roomRows = [roomRow('archive-y'), roomRow('archive-z'), roomRow('archive-a', { occupantId: 'second-peer' })]

const surfaces = [
  {
    kind: 'chat',
    open: () => chatStore.getState().addConversation({ id: CHAT, type: 'chat', name: 'Peer', unreadCount: 0 }),
    save: () => cache.saveMessages('chat', [...chatRows].reverse()),
    seed: (index: number) => chatStore.setState({ messages: new Map([[CHAT, [chatRows[index]]]]) }),
    park: () => chatStore.setState({ windowAtLiveEdge: new Map([[CHAT, false]]) }),
    window: () => chatStore.getState().messages.get(CHAT),
    parked: () => chatStore.getState().windowAtLiveEdge.get(CHAT) === false,
    older: () => chatStore.getState().loadOlderMessagesFromCache(CHAT, 1),
    newer: () => chatStore.getState().loadNewerMessagesFromCache(CHAT, 1),
    recenter: () => chatStore.getState().recenterToLatest(CHAT),
    expected: chatRows.map(row => row.stanzaId),
  },
  {
    kind: 'room',
    open: () => roomStore.getState().addRoom(createRoom(ROOM)),
    save: () => cache.saveMessages('room', [...roomRows].reverse()),
    seed: (index: number) => roomStore.setState({ messages: new Map([[ROOM, [roomRows[index]]]]) }),
    park: () => roomStore.setState({ windowAtLiveEdge: new Map([[ROOM, false]]) }),
    window: () => roomStore.getState().messages.get(ROOM),
    parked: () => roomStore.getState().windowAtLiveEdge.get(ROOM) === false,
    older: () => roomStore.getState().loadOlderMessagesFromCache(ROOM, 1),
    newer: () => roomStore.getState().loadNewerMessagesFromCache(ROOM, 1),
    recenter: () => roomStore.getState().recenterToLatest(ROOM),
    expected: roomRows.map(row => row.stanzaId),
  },
]

function switchAccount(account: string | null): void {
  setStorageScopeJid(account)
  chatStore.getState().switchAccount(account)
  roomStore.getState().switchAccount(account)
}

function latch() {
  let release!: () => void
  const promise = new Promise<void>(resolve => { release = resolve })
  return { promise, release }
}

beforeEach(() => {
  cache._resetDBForTesting()
  globalThis.indexedDB = new IDBFactory()
  chatStore.getState().reset()
  roomStore.getState().reset()
  switchAccount(ACCOUNT)
  setResidentWindowSize(1)
})

afterEach(() => {
  vi.restoreAllMocks()
  switchAccount(null)
  cache._resetDBForTesting()
  setResidentWindowSize(defaultWindowSize)
})

describe.each(surfaces)('$kind local history', surface => {
  it('pages backward across tied rows in archive order', async () => {
    surface.open()
    expect(await surface.save()).toBe(true)
    surface.seed(2)

    for (const stanzaId of surface.expected.slice(0, 2).reverse()) {
      expect((await surface.older()).map(row => row.stanzaId)).toEqual([stanzaId])
      expect(surface.window()?.map(row => row.stanzaId)).toEqual([stanzaId])
    }
    expect(await surface.older()).toEqual([])
    expect(surface.parked()).toBe(true)
  })

  it('pages forward across tied rows before claiming the live edge', async () => {
    surface.open()
    expect(await surface.save()).toBe(true)
    surface.seed(0)
    surface.park()

    for (const stanzaId of surface.expected.slice(1)) {
      expect((await surface.newer()).map(row => row.stanzaId)).toEqual([stanzaId])
      expect(surface.window()?.map(row => row.stanzaId)).toEqual([stanzaId])
      expect(surface.parked()).toBe(true)
    }
    expect(await surface.newer()).toEqual([])
    expect(surface.parked()).toBe(false)
  })

  it('recenters to the last row in archive order when the tail is tied', async () => {
    surface.open()
    expect(await surface.save()).toBe(true)
    surface.seed(0)
    surface.park()

    expect(await surface.recenter()).toBe(true)
    expect(surface.window()?.map(row => row.stanzaId)).toEqual(surface.expected.slice(-1))
    expect(surface.parked()).toBe(false)
  })

  it.each(['ok', 'unavailable'] as const)('ignores a stale %s recenter after an account switch', async status => {
    surface.open()
    expect(await surface.save()).toBe(true)
    const read = cache.readMessages
    const started = latch()
    const proceed = latch()
    async function block<T>(readPromise: Promise<cache.CacheRead<T>>): Promise<cache.CacheRead<T>> {
      const result = await readPromise
      started.release()
      await proceed.promise
      return status === 'ok' ? result : { status }
    }
    vi.spyOn(cache, 'readMessages').mockImplementationOnce((...[kind, entityId, options]) =>
      kind === 'chat' ? block(read('chat', entityId, options)) : block(read('room', entityId, options)))

    const recentering = surface.recenter()
    await started.promise
    switchAccount('other@example.test')
    surface.open()
    surface.seed(0)
    surface.park()
    const replacement = surface.window()
    proceed.release()

    expect(await recentering).toBe(true)
    expect(surface.window()).toBe(replacement)
    expect(surface.parked()).toBe(true)
  })
})

it('continues past hidden room pages at the same millisecond', async () => {
  roomStore.getState().addRoom(createRoom(ROOM))
  setResidentWindowSize(2)
  const anchor = roomRow('anchor', { id: 'a' })
  const hidden = { body: '', isRetracted: true, isModerated: true, moderationReason: 'spam' }
  const visible = roomRow('visible', { id: 'd' })
  expect(await cache.saveMessages('room', [
    visible, roomRow('spam-c', { id: 'c', ...hidden }), roomRow('spam-b', { id: 'b', ...hidden }),
  ])).toBe(true)
  roomStore.setState({ messages: new Map([[ROOM, [anchor]]]), windowAtLiveEdge: new Map([[ROOM, false]]) })

  expect((await roomStore.getState().loadNewerMessagesFromCache(ROOM, 1)).map(row => row.stanzaId)).toEqual(['visible'])
  expect(roomStore.getState().messages.get(ROOM)?.some(row => row.stanzaId === 'visible')).toBe(true)
})

it('pages through chat rows that share timestamp and client ID by their archive identity', async () => {
  const scope = surfaces[0]
  scope.open()
  const earlier = chatRow('reused', 'archive-a')
  const anchor = chatRow('reused', 'archive-b')
  const later = chatRow('reused', 'archive-c')
  expect(await cache.saveMessages('chat', [later, earlier, anchor])).toBe(true)
  expect((await cache.getMessages('chat', CHAT)).map(row => row.stanzaId))
    .toEqual([earlier.stanzaId, anchor.stanzaId, later.stanzaId])
  expect((await cache.getMessagesAround('chat', CHAT, anchor, { before: 1, after: 1 })).map(row => row.stanzaId))
    .toEqual([earlier.stanzaId, anchor.stanzaId, later.stanzaId])

  chatStore.setState({ messages: new Map([[CHAT, [anchor]]]) })
  expect((await scope.older()).map(row => row.stanzaId)).toEqual([earlier.stanzaId])
  expect(scope.window()?.map(row => row.stanzaId)).toEqual([earlier.stanzaId])

  chatStore.setState({ messages: new Map([[CHAT, [anchor]]]) })
  scope.park()
  expect((await scope.newer()).map(row => row.stanzaId)).toEqual([later.stanzaId])
  expect(scope.window()?.map(row => row.stanzaId)).toEqual([later.stanzaId])
})

it('uses archive identity when a late live chat row ties the resident timestamp and ID', () => {
  const scope = surfaces[0]
  scope.open()
  const earlier = chatRow('reused', 'archive-a')
  const later = chatRow('reused', 'archive-b')
  chatStore.getState().addMessage(later)
  chatStore.getState().addMessage(earlier)

  expect(scope.window()?.map(row => row.stanzaId)).toEqual([later.stanzaId])
})

it('picks the nearest chat neighbors around an anchor in a tied millisecond', async () => {
  expect(await cache.saveMessages('chat', [...chatRows].reverse())).toBe(true)
  const [older, anchor, newer] = chatRows

  expect((await cache.getMessagesAround('chat', CHAT, { id: anchor.id }, { before: 1, after: 0 }))
    .map(row => row.id)).toEqual([older.id, anchor.id])
  expect((await cache.getMessagesAround('chat', CHAT, { id: anchor.id }, { before: 0, after: 1 }))
    .map(row => row.id)).toEqual([anchor.id, newer.id])
  expect(await cache.getMessages('chat', CHAT, { before: timestamp })).toEqual([])
  expect(await cache.getMessages('chat', CHAT, { after: timestamp })).toEqual([])
})

it('streams across a densely tied timestamp without losing adjacent rows in either direction', async () => {
  const tied = Array.from({ length: 30 }, (_, index) => {
    const id = `tied-${index.toString().padStart(2, '0')}`
    return chatRow(id, `archive-${id}`)
  })
  const earlier = { ...chatRow('earlier', 'archive-earlier'), timestamp: new Date(timestamp.getTime() - 1) }
  const later = { ...chatRow('later', 'archive-later'), timestamp: new Date(timestamp.getTime() + 1) }
  expect(await cache.saveMessages('chat', [later, ...[...tied].reverse(), earlier])).toBe(true)
  const expected = [earlier, ...tied, later].map(row => row.id)
  for (const latest of [false, true]) {
    const page = await cache.getMessages('chat', CHAT, { latest, limit: 32 })
    expect(page.map(row => row.id)).toEqual(expected)
  }
  const boundary = exactPosition(tied[15], 'chat')
  const before = await cache.getMessages('chat', CHAT, { before: boundary, limit: 20 })
  const after = await cache.getMessages('chat', CHAT, { after: boundary, limit: 20 })
  expect(before.map(row => row.id)).toEqual(expected.slice(0, 16))
  expect(after.map(row => row.id)).toEqual(expected.slice(17))
})
