import 'fake-indexeddb/auto'
import { IDBFactory } from 'fake-indexeddb'
import { deleteDB, openDB } from 'idb'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Message } from '../core/types/chat'
import type { RoomMessage } from '../core/types/room'
import * as cache from './messageCache'
import { _clearRetractedIdentitiesForTesting } from './retractedIdentities'
import { setStorageScopeJid } from './storageScope'

const ALICE = 'alice@example.test'
const BOB = 'bob@example.test'
const PEER = 'peer@example.test'
const ALICE_DB = `fluux-message-cache:${ALICE}`
const BOB_DB = `fluux-message-cache:${BOB}`

function message(id: string, body: string): Message {
  return {
    type: 'chat', conversationId: PEER, id, stanzaId: `archive-${id}`, originId: undefined,
    from: PEER, isOutgoing: false, body, timestamp: new Date('2026-11-01T12:00:00Z'),
  }
}

function observeCloses(): string[] {
  const closed: string[] = []
  const close = IDBDatabase.prototype.close
  vi.spyOn(IDBDatabase.prototype, 'close').mockImplementation(function (this: IDBDatabase) {
    closed.push(this.name)
    close.call(this)
  })
  return closed
}

describe('message-cache connections', () => {
  beforeEach(() => {
    globalThis.indexedDB = new IDBFactory()
    cache._resetDBForTesting()
    _clearRetractedIdentitiesForTesting()
    setStorageScopeJid(null)
  })

  afterEach(() => {
    cache._resetDBForTesting()
    setStorageScopeJid(null)
    vi.restoreAllMocks()
  })

  it('commits overlapping writes in the retained accounts without reopening either database', async () => {
    const opened = vi.spyOn(indexedDB, 'open')
    const closed = observeCloses()
    cache.retainMessageCacheScope(ALICE)
    cache.retainMessageCacheScope(BOB)
    expect(opened).not.toHaveBeenCalled()

    await expect(Promise.all([
      cache.saveMessagesForScope('chat', ALICE, [message('seed', 'alice seed')]),
      cache.saveMessagesForScope('chat', BOB, [message('seed', 'bob seed')]),
    ])).resolves.toEqual([true, true])

    const writeScopes = new Set<string>()
    let overlapped = false
    const transaction = IDBDatabase.prototype.transaction
    vi.spyOn(IDBDatabase.prototype, 'transaction').mockImplementation(function (this: IDBDatabase, ...args) {
      const tx = transaction.apply(this, args)
      if (tx.mode === 'readwrite' && [ALICE_DB, BOB_DB].includes(this.name)) {
        writeScopes.add(this.name)
        overlapped ||= writeScopes.size === 2
        tx.addEventListener('complete', () => writeScopes.delete(this.name))
      }
      return tx
    })

    await expect(Promise.all([
      cache.saveMessagesForScope('chat', ALICE, [message('shared', 'alice body')]),
      cache.saveMessagesForScope('chat', BOB, [message('shared', 'bob body')]),
    ])).resolves.toEqual([true, true])
    expect(overlapped).toBe(true)

    setStorageScopeJid(ALICE)
    expect((await cache.getMessage('chat', PEER, 'shared'))?.body).toBe('alice body')
    setStorageScopeJid(BOB)
    expect((await cache.getMessage('chat', PEER, 'shared'))?.body).toBe('bob body')
    expect(opened.mock.calls.map(([name]) => name).filter(name => [ALICE_DB, BOB_DB].includes(name)).sort())
      .toEqual([ALICE_DB, BOB_DB])
    expect(closed).not.toContain(ALICE_DB)
    expect(closed).not.toContain(BOB_DB)
  })

  it('releases and retries an upgraded scope without closing the other account during its write', async () => {
    cache.retainMessageCacheScope(ALICE)
    cache.retainMessageCacheScope(BOB)
    await cache.saveMessagesForScope('chat', ALICE, [message('seed', 'alice seed')])
    await cache.saveMessagesForScope('chat', BOB, [message('seed', 'bob seed')])

    const inspector = await openDB(BOB_DB)
    const version = inspector.version
    inspector.close()
    const opened = vi.spyOn(indexedDB, 'open')
    const closed = observeCloses()
    const [newer, committed] = await Promise.all([
      openDB(BOB_DB, version + 1),
      cache.saveMessagesForScope('chat', ALICE, [message('during-upgrade', 'alice write')]),
    ])
    newer.close()
    expect(newer.version).toBe(version + 1)
    expect(committed).toBe(true)
    expect(closed).toContain(BOB_DB)
    await expect(cache.saveMessagesForScope('chat', BOB, [message('too-new', 'bob write')])).resolves.toBe(false)

    await deleteDB(BOB_DB)
    await expect(cache.saveMessagesForScope('chat', BOB, [message('retry', 'bob write')])).resolves.toBe(true)
    await expect(cache.saveMessages('chat', [message('default', 'unscoped write')])).resolves.toBe(true)
    setStorageScopeJid(BOB)
    expect((await cache.getMessage('chat', PEER, 'retry'))?.body).toBe('bob write')
    setStorageScopeJid(ALICE)
    expect((await cache.getMessage('chat', PEER, 'during-upgrade'))?.body).toBe('alice write')
    expect(opened.mock.calls.filter(([name]) => name === ALICE_DB)).toHaveLength(0)
    expect(closed.filter(name => [ALICE_DB, BOB_DB].includes(name))).toEqual([BOB_DB, BOB_DB])
  })

  it('keeps only the last unretained connection and leaves a promoted connection open', async () => {
    const closed = observeCloses()
    setStorageScopeJid(ALICE)
    await cache.saveMessages('chat', [message('alice', 'retained')])
    const release = cache.retainMessageCacheScope(ALICE)
    setStorageScopeJid(BOB)
    await cache.saveMessages('chat', [message('bob', 'default')])
    setStorageScopeJid('carol@example.test')
    await cache.saveMessages('chat', [message('carol', 'new default')])

    expect(closed).not.toContain(ALICE_DB)
    expect(closed).toContain(BOB_DB)
    await release()
    expect(closed).toContain(ALICE_DB)
    expect(closed).not.toContain('fluux-message-cache:carol@example.test')
  })

  it('closes only on the last release and reopens with the same data', async () => {
    const closed = observeCloses()
    const releaseFirst = cache.retainMessageCacheScope(ALICE)
    const releaseLast = cache.retainMessageCacheScope(ALICE)
    cache.retainMessageCacheScope(BOB)
    await expect(cache.saveMessagesForScope('chat', ALICE, [message('alice', 'durable')])).resolves.toBe(true)
    await expect(cache.saveMessagesForScope('chat', BOB, [message('bob', 'other scope')])).resolves.toBe(true)

    await releaseFirst()
    await releaseFirst()
    expect(closed).not.toContain(ALICE_DB)
    await releaseLast()
    await releaseLast()
    expect(closed.filter(name => [ALICE_DB, BOB_DB].includes(name))).toEqual([ALICE_DB])

    setStorageScopeJid(ALICE)
    expect((await cache.getMessage('chat', PEER, 'alice'))?.body).toBe('durable')
  })

  it('closes a released pending open without evicting its same-scope replacement', async () => {
    const opened = vi.spyOn(indexedDB, 'open')
    const closed = observeCloses()
    const release = cache.retainMessageCacheScope(ALICE)
    const pending = cache.saveMessagesForScope('chat', ALICE, [message('pending', 'first handle')])
    const closing = release()
    cache.retainMessageCacheScope(ALICE)
    const replacement = cache.saveMessagesForScope('chat', ALICE, [message('replacement', 'new handle')])

    await expect(Promise.all([pending, replacement])).resolves.toEqual([true, true])
    await closing
    setStorageScopeJid(ALICE)
    expect((await cache.getMessages('chat', PEER)).map(row => row.id).sort()).toEqual(['pending', 'replacement'])
    expect(opened.mock.calls.filter(([name]) => name === ALICE_DB)).toHaveLength(2)
    expect(closed.filter(name => name === ALICE_DB)).toEqual([ALICE_DB])
  })

  it('scopes pending decrypts, references and recovery mutations independently of the default account', async () => {
    const encryptedAlice = { ...message('shared', 'alice'), encryptedPayload: 'alice-ciphertext' }
    const encryptedBob = { ...message('shared', 'bob'), encryptedPayload: 'bob-ciphertext' }
    cache.retainMessageCacheScope(ALICE)
    cache.retainMessageCacheScope(BOB)
    setStorageScopeJid(ALICE)
    await cache.saveMessageWithResult('chat', encryptedAlice)
    await cache.saveMessageWithResultForScope('chat', BOB, encryptedBob)

    expect((await cache.getMessagesWithEncryptedPayload(BOB)).map(row => row.encryptedPayload)).toEqual(['bob-ciphertext'])
    expect((await cache.getMessageByReference('chat', PEER, 'shared', BOB))?.body).toBe('bob')
    expect((await cache.getMessageByStanzaId('chat', PEER, 'archive-shared', BOB))?.body).toBe('bob')
    await cache.updateMessage('chat', PEER, 'shared', { body: 'bob-decrypted', encryptedPayload: undefined }, PEER, BOB)
    expect(await cache.getMessagesWithEncryptedPayload(BOB)).toEqual([])
    expect((await cache.getMessage('chat', PEER, 'shared', undefined, BOB))?.body).toBe('bob-decrypted')
    await cache.deleteMessage('chat', PEER, 'shared', PEER, BOB)
    await cache.saveMessageWithResultForScope('chat', BOB, encryptedBob)
    await expect(cache.deleteMessageForRecovery(PEER, encryptedBob, BOB)).resolves.toBe(true)
    expect(await cache.getMessage('chat', PEER, 'shared', undefined, BOB)).toBeNull()
    expect((await cache.getMessagesWithEncryptedPayload()).map(row => row.encryptedPayload)).toEqual(['alice-ciphertext'])
  })

  it('keeps chat and room backfill on their explicit scope across default-account switches', async () => {
    cache.retainMessageCacheScope(BOB)
    const room = 'team@rooms.example.test'
    const roomMessage: RoomMessage = {
      type: 'groupchat', id: 'room', stanzaId: 'room-archive', originId: undefined, occupantId: undefined,
      roomJid: room, from: `${room}/user`, nick: 'user', body: 'bob room', isOutgoing: false, timestamp: new Date(),
    }
    await cache.saveMessagesForScope('chat', BOB, [message('first', 'bob first'), message('second', 'bob second')])
    await cache.saveMessageWithResultForScope('room', BOB, roomMessage)
    await cache.saveMessagesForScope('chat', null, [message('unscoped', 'unscoped body')])
    setStorageScopeJid(ALICE)
    await cache.saveMessages('chat', [message('default', 'alice body')])
    const [chats, rooms]: [string[], string[]] = [[], []]
    await Promise.all([
      cache.iterateAllMessages('chat', 1, async ([row]) => {
        chats.push(row.body)
        setStorageScopeJid(ALICE)
        await cache.getTotalMessageCount('chat')
      }, BOB),
      cache.iterateAllMessages('room', 1, async ([row]) => { rooms.push(row.body) }, BOB),
    ])
    expect(chats.sort()).toEqual(['bob first', 'bob second'])
    expect(rooms).toEqual(['bob room'])
    expect(await cache.getTotalMessageCount('chat', BOB)).toBe(2)
    expect((await cache.getMessages('chat', PEER, undefined, null)).map(row => row.body)).toEqual(['unscoped body'])
    expect((await cache.getMessageByReference('room', room, 'room-archive', undefined, [], BOB))?.body).toBe('bob room')
    await cache.deleteMessage('room', room, 'room', undefined, undefined, BOB)
    expect(await cache.getMessageByStanzaId('room', room, 'room-archive', BOB)).toBeNull()
  })
})
