import 'fake-indexeddb/auto'
import { IDBFactory } from 'fake-indexeddb'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Message } from '../core/types'
import * as messageCache from '../utils/messageCache'
import * as searchIndex from '../utils/searchIndex'
import { createStorageScope, setStorageScopeJid } from '../utils/storageScope'
import { createChatStore } from './chatStore'
import { createConnectionStore } from './connectionStore'
import { createSavedStore } from './savedStore'
import { _resetForTesting } from './shared/throttledStorage'
import { TYPING_TIMEOUT_MS } from './typingTimeout'

const FIRST = 'first@example.test'
const SECOND = 'second@example.test'
const DEFAULT = 'legacy@example.test'
const PEER = 'peer@example.test'
const STORAGE_KEY = 'xmpp-chat-storage'

function createScopedChat(jid: string | null) {
  const storage = createStorageScope()
  storage.setJid(jid)
  const connection = createConnectionStore()
  connection.getState().setJid(jid)
  const chat = createChatStore({ connection, saved: createSavedStore(storage.getJid), storage })
  chat.store.getState().addConversation({ id: PEER, type: 'chat', name: 'Peer', unreadCount: 0 })
  return { ...chat, connection, storage }
}

function message(body: string): Message {
  return {
    id: 'shared-message', stanzaId: 'shared-archive', originId: undefined, conversationId: PEER,
    from: PEER, type: 'chat', body, isOutgoing: false, timestamp: new Date(),
  }
}

describe('account-scoped chat stores', () => {
  beforeEach(() => {
    globalThis.indexedDB = new IDBFactory()
    localStorage.clear()
    setStorageScopeJid(DEFAULT)
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
    _resetForTesting()
    messageCache._resetDBForTesting()
    searchIndex._resetDBForTesting()
    setStorageScopeJid(null)
  })

  it('loads and reconciles colliding cache rows only in the owning account', async () => {
    const first = createScopedChat(FIRST)
    const second = createScopedChat(SECOND)
    const releaseFirst = messageCache.retainMessageCacheScope(FIRST)
    const releaseSecond = messageCache.retainMessageCacheScope(SECOND)
    const releaseFirstSearch = searchIndex.retainSearchIndexScope(FIRST)
    const releaseSecondSearch = searchIndex.retainSearchIndexScope(SECOND)
    try {
      const firstMessage = message('first account body')
      const secondMessage = message('second account body')
      first.store.getState().addMessage(firstMessage)
      second.store.getState().addMessage(secondMessage)
      await expect.poll(() => messageCache.getMessage('chat', PEER, firstMessage.id, undefined, FIRST))
        .toMatchObject({ body: firstMessage.body })
      await expect.poll(() => messageCache.getMessage('chat', PEER, secondMessage.id, undefined, SECOND))
        .toMatchObject({ body: secondMessage.body })

      await expect(first.store.getState().loadMessagesFromCache(PEER)).resolves.toMatchObject([{ body: firstMessage.body }])
      await expect(second.store.getState().loadMessagesFromCache(PEER)).resolves.toMatchObject([{ body: secondMessage.body }])
      await expect.poll(() => searchIndex.search('first', {}, FIRST)).toHaveLength(1)
      await expect.poll(() => searchIndex.search('second', {}, SECOND)).toHaveLength(1)
      await expect(searchIndex.search('first', {}, SECOND)).resolves.toEqual([])

      await messageCache.saveMessagesForScope('chat', FIRST, [{ ...firstMessage, isRetracted: true }])
      const [firstPage, secondPage] = await Promise.all([
        first.store.getState().reconcileHistoryMessages([firstMessage]),
        second.store.getState().reconcileHistoryMessages([secondMessage]),
      ])
      expect(firstPage[0]).toMatchObject({ isRetracted: true, body: '' })
      expect(secondPage[0]).toMatchObject({ body: secondMessage.body })
      expect(secondPage[0].isRetracted).toBeFalsy()

      const stalePage = first.store.getState().reconcileHistoryMessages([firstMessage])
      first.storage.invalidate()
      await expect(stalePage).rejects.toMatchObject({ name: 'AbortError' })
    } finally {
      first.runtime.dispose()
      second.runtime.dispose()
      await Promise.all([releaseFirst(), releaseSecond(), releaseFirstSearch(), releaseSecondSearch()])
    }
  })

  it('owns ingress, typing timers, and read tracking independently', () => {
    vi.useFakeTimers()
    const first = createScopedChat(FIRST)
    const second = createScopedChat(SECOND)
    try {
      first.store.getState().recordMessageIngress(PEER)
      expect(first.store.getState().getMessageIngressVersion(PEER)).toBeGreaterThan(0)
      expect(second.store.getState().getMessageIngressVersion(PEER)).toBe(0)
      second.store.getState().recordMessageIngress(PEER)
      first.store.getState().setTyping(PEER, PEER, true)
      second.store.getState().setTyping(PEER, PEER, true)
      first.store.getState().switchAccount(FIRST)
      expect(first.store.getState().getMessageIngressVersion(PEER)).toBe(0)
      expect(second.store.getState().getMessageIngressVersion(PEER)).toBeGreaterThan(0)
      expect(second.store.getState().typingStates.get(PEER)?.has(PEER)).toBe(true)
      vi.advanceTimersByTime(TYPING_TIMEOUT_MS)
      expect(second.store.getState().typingStates.has(PEER)).toBe(false)

      const row = message('transient message')
      second.store.getState().addMessage({ ...row, noLocalStore: true } as Message)
      expect(first.runtime.readTracker.scopeKey(PEER).accountScope).toBe(FIRST)
      expect(second.runtime.readTracker.scopeKey(PEER).accountScope).toBe(SECOND)
      second.connection.getState().setWindowVisible(false)
      second.store.getState().advanceReadPointer(PEER, { id: row.id })
      expect(second.store.getState().conversationMeta.get(PEER)?.readPointer).toBeUndefined()
      second.connection.getState().setWindowVisible(true)
      second.store.getState().advanceReadPointer(PEER, { id: row.id })
      expect(second.store.getState().conversationMeta.get(PEER)?.readPointer?.identity.messageId).toBe(row.id)
    } finally {
      first.runtime.dispose()
      second.runtime.dispose()
    }
  })

  it('does not touch default persistence when the account has no JID', async () => {
    const open = vi.spyOn(indexedDB, 'open')
    const defaultKey = `${STORAGE_KEY}:${DEFAULT}`
    localStorage.setItem(defaultKey, 'default account data')
    localStorage.setItem(STORAGE_KEY, 'unscoped data')
    const chat = createScopedChat(null)
    try {
      const row = message('memory only')
      chat.store.getState().addMessage(row)
      await expect(chat.store.getState().loadMessagesFromCache(PEER)).resolves.toEqual([])
      await expect(chat.store.getState().reconcileHistoryMessages([row])).resolves.toEqual([row])
      chat.store.getState().switchAccount(DEFAULT)
      expect(chat.store.getState().getMessage(PEER, row.id)).toEqual(row)
      chat.store.getState().reset()
      expect(open).not.toHaveBeenCalled()
      expect(localStorage.getItem(defaultKey)).toBe('default account data')
      expect(localStorage.getItem(STORAGE_KEY)).toBe('unscoped data')
    } finally {
      chat.runtime.dispose()
    }
  })
})
