import 'fake-indexeddb/auto'
import { IDBFactory } from 'fake-indexeddb'
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Message } from '../core/types/chat'
import { seedVersion5SearchHistory } from './fixtures/searchHistory'
import * as cache from './messageCache'
import { _clearRetractedIdentitiesForTesting } from './retractedIdentities'
import * as index from './searchIndex'
import { setStorageScopeJid } from './storageScope'

const channel = vi.hoisted(() => {
  const channel = { onmessage: null as ((event: { data: unknown }) => void) | null, postMessage: vi.fn() }
  vi.stubGlobal('BroadcastChannel', class {
    constructor() { return channel }
  })
  return channel
})

const ALICE = 'alice@example.test'
const BOB = 'bob@example.test'
const PEER = 'peer@example.test'
const ALICE_DB = `fluux-search-index:${ALICE}`
const BOB_DB = `fluux-search-index:${BOB}`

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

describe('search-index account connections', () => {
  beforeEach(() => {
    globalThis.indexedDB = new IDBFactory()
    cache._resetDBForTesting()
    _clearRetractedIdentitiesForTesting()
    setStorageScopeJid(null)
    channel.postMessage.mockClear()
  })

  afterEach(async () => {
    await index.closeSearchIndex()
    index._resetDBForTesting()
    cache._resetDBForTesting()
    setStorageScopeJid(null)
    vi.restoreAllMocks()
  })

  afterAll(() => { vi.unstubAllGlobals() })

  it('reads one retained account while another writes without crossing document or connection boundaries', async () => {
    const opened = vi.spyOn(indexedDB, 'open')
    const closed = observeCloses()
    index.retainSearchIndexScope(ALICE)
    index.retainSearchIndexScope(BOB)
    cache.retainMessageCacheScope(ALICE)
    cache.retainMessageCacheScope(BOB)
    expect(opened).not.toHaveBeenCalled()
    setStorageScopeJid(BOB)

    await Promise.all([
      index.indexMessage(message('shared', 'shared alice body'), ALICE),
      index.indexMessage(message('shared', 'shared bob body'), BOB),
    ])

    const transaction = IDBDatabase.prototype.transaction
    let bobWriting = false
    let overlapped = false
    let startRead!: () => void
    const aliceRead = new Promise<void>(resolve => { startRead = resolve })
      .then(() => index.search('shared', undefined, ALICE))
    vi.spyOn(IDBDatabase.prototype, 'transaction').mockImplementation(function (this: IDBDatabase, ...args) {
      const tx = transaction.apply(this, args)
      if (this.name === BOB_DB && tx.mode === 'readwrite') {
        bobWriting = true
        tx.addEventListener('complete', () => { bobWriting = false })
        startRead()
      } else if (this.name === ALICE_DB && tx.mode === 'readonly' && bobWriting) {
        overlapped = true
      }
      return tx
    })

    const [aliceResults] = await Promise.all([
      aliceRead,
      index.indexMessage(message('new', 'newly searchable in bob'), BOB),
    ])
    expect(overlapped).toBe(true)
    expect(aliceResults.map(doc => doc.body)).toEqual(['shared alice body'])
    expect((await index.search('shared')).map(doc => doc.body)).toEqual(['shared bob body'])
    expect(await index.search('newly', undefined, ALICE)).toEqual([])
    expect((await index.search('newly')).map(doc => doc.messageId)).toEqual(['new'])
    expect(opened.mock.calls.map(([name]) => name).filter(name => name.startsWith('fluux-search-index')).sort())
      .toEqual([ALICE_DB, BOB_DB])
    expect(closed).not.toContain(ALICE_DB)
    expect(closed).not.toContain(BOB_DB)
  })

  it('keeps one transient handle and can promote it to retained', async () => {
    const closed = observeCloses()
    await index.initSearchIndex(ALICE)
    const release = index.retainSearchIndexScope(ALICE)
    await index.initSearchIndex(BOB)
    await index.initSearchIndex('carol@example.test')
    expect(closed).toEqual([BOB_DB])
    await release()
    expect(closed).toEqual([BOB_DB, ALICE_DB])
    await index.closeSearchIndex()
    expect(closed).toEqual([BOB_DB, ALICE_DB, 'fluux-search-index:carol@example.test'])
  })

  it('closes a scope on its last release and reopens its durable documents', async () => {
    const closed = observeCloses()
    const releaseFirst = index.retainSearchIndexScope(ALICE)
    const releaseLast = index.retainSearchIndexScope(ALICE)
    index.retainSearchIndexScope(BOB)
    await index.indexMessage(message('alice', 'durable alice body'), ALICE)
    await index.initSearchIndex(BOB)

    await releaseFirst()
    await releaseFirst()
    expect(closed).not.toContain(ALICE_DB)
    await releaseLast()
    await releaseLast()
    expect(closed.filter(name => name.startsWith('fluux-search-index'))).toEqual([ALICE_DB])

    expect((await index.search('durable', undefined, ALICE)).map(doc => doc.messageId)).toEqual(['alice'])
    await index.closeSearchIndex(ALICE)
    expect(closed.filter(name => name.startsWith('fluux-search-index'))).toEqual([ALICE_DB, ALICE_DB])
    await index.closeSearchIndex()
    expect(closed.filter(name => name.startsWith('fluux-search-index'))).toEqual([ALICE_DB, ALICE_DB, BOB_DB])
  })

  it('closes a released pending open without evicting its same-scope replacement', async () => {
    const opened = vi.spyOn(indexedDB, 'open')
    const closed = observeCloses()
    const release = index.retainSearchIndexScope(ALICE)
    const first = index.initSearchIndex(ALICE)
    const closing = release()
    expect(release()).toBe(closing)
    index.retainSearchIndexScope(ALICE)
    const replacement = index.initSearchIndex(ALICE)

    await Promise.all([first, closing, replacement])
    await index.initSearchIndex(ALICE)
    expect(opened.mock.calls.map(([name]) => name)).toEqual([ALICE_DB, ALICE_DB])
    expect(closed).toEqual([ALICE_DB])
  })

  it('routes filter repairs and incoming broadcasts by account', async () => {
    const photo = message('photo', 'https://upload.example.test/photo.png')
    await seedVersion5SearchHistory(BOB, [photo])
    setStorageScopeJid(BOB)
    await index.migrateSearchFilters()
    expect(await index.getFilterIndexState(BOB)).toEqual({ status: 'incomplete' })
    setStorageScopeJid(ALICE)
    channel.postMessage.mockClear()

    const alice = vi.fn()
    const bob = vi.fn()
    const active = vi.fn()
    const unsubscribe = [
      index.subscribeFilterIndex(alice, ALICE), index.subscribeFilterIndex(bob, BOB), index.subscribeFilterIndex(active),
    ]
    try {
      await index.indexMessage(photo, BOB)
      expect(await index.getFilterIndexState(BOB)).toEqual({ status: 'usable' })
      expect(bob).toHaveBeenCalledTimes(1)
      expect(alice).not.toHaveBeenCalled()
      expect(active).not.toHaveBeenCalled()
      expect(channel.postMessage.mock.calls).toEqual([[BOB]])

      channel.onmessage?.({ data: BOB })
      expect(bob).toHaveBeenCalledTimes(2)
      expect(active).not.toHaveBeenCalled()
      channel.onmessage?.({ data: ALICE })
      expect(alice).toHaveBeenCalledTimes(1)
      expect(active).toHaveBeenCalledTimes(1)
      expect(channel.postMessage).toHaveBeenCalledTimes(1)
    } finally {
      for (const stop of unsubscribe) stop()
    }
  })
})
