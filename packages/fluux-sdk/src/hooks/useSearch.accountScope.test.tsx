import 'fake-indexeddb/auto'
import { act, renderHook } from '@testing-library/react'
import { IDBFactory } from 'fake-indexeddb'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Message } from '../core/types/chat'
import { SDKStoresContext } from '../provider/SDKStoresContext'
import { useSearchStore } from '../react/storeHooks'
import { createChatStore } from '../stores/chatStore'
import { createConnectionStore } from '../stores/connectionStore'
import { createSearchStore, searchStore, setSearchClient, type AccountSearchStore, type SearchStoreOptions } from '../stores/searchStore'
import { defaultStores } from '../stores/sdkStores'
import * as cache from '../utils/messageCache'
import { _clearRetractedIdentitiesForTesting } from '../utils/retractedIdentities'
import * as index from '../utils/searchIndex'
import { filterToken } from '../utils/searchFilters'
import { createStorageScope, setStorageScopeJid } from '../utils/storageScope'
import { useSearch } from './useSearch'

const ALICE = 'alice@example.test'
const BOB = 'bob@example.test'
const PEER = 'peer@example.test'

function message(id: string, body: string, timestamp = 2000): Message {
  return {
    type: 'chat', id, stanzaId: `archive-${id}`, originId: undefined, conversationId: PEER,
    from: PEER, body, timestamp: new Date(timestamp), isOutgoing: false,
  }
}

function accountClient() {
  return { messages: {
    searchMessages: vi.fn<SearchStoreOptions['client']['messages']['searchMessages']>(),
    searchRoomMessages: vi.fn<SearchStoreOptions['client']['messages']['searchRoomMessages']>(),
    searchConversationHistory: vi.fn<SearchStoreOptions['client']['messages']['searchConversationHistory']>(),
  } }
}

const ownedStores: AccountSearchStore[] = []
function account(jid: string | null, name: string, mamFulltextSearch = true) {
  const scope = createStorageScope()
  scope.setJid(jid)
  const client = accountClient()
  const connection = createConnectionStore()
  connection.setState({ mamFulltextSearch })
  const { store: chat } = createChatStore({ connection, saved: defaultStores.saved, storage: scope })
  chat.setState({ conversationEntities: new Map([[PEER, { id: PEER, name, type: 'chat' }]]) })
  const stores = {
    ...defaultStores,
    chat,
    connection,
  }
  const search = createSearchStore({ captureScope: scope.capture, client, stores })
  ownedStores.push(search)
  return { scope, client, search, stores: { ...stores, search } }
}

describe('account search hooks and stores', () => {
  beforeEach(() => {
    globalThis.indexedDB = new IDBFactory()
    cache._resetDBForTesting()
    index._resetDBForTesting()
    _clearRetractedIdentitiesForTesting()
    setStorageScopeJid(null)
    searchStore.getState().clearSearch()
    setSearchClient(null)
  })

  afterEach(async () => {
    for (const store of ownedStores.splice(0)) store.dispose()
    await index.closeSearchIndex()
    index._resetDBForTesting()
    cache._resetDBForTesting()
    searchStore.getState().clearSearch()
    setStorageScopeJid(null)
    vi.restoreAllMocks()
  })

  it('selects contextual state and actions, including when the provider changes account', () => {
    const alice = account(ALICE, 'Alice contact')
    const bob = account(BOB, 'Bob contact')
    let stores = alice.stores
    const wrapper = ({ children }: { children: ReactNode }) =>
      <SDKStoresContext.Provider value={stores}>{children}</SDKStoresContext.Provider>
    const active = renderHook(() => ({ panel: useSearch(), query: useSearchStore(state => state.query) }), { wrapper })
    const standalone = renderHook(() => useSearch())

    act(() => active.result.current.panel.search('in:Alice'))
    expect(active.result.current.query).toBe('in:Alice')
    expect(active.result.current.panel.inPrefixSuggestions).toEqual([{ id: PEER, name: 'Alice contact', isRoom: false }])
    expect(standalone.result.current.query).toBe('')

    stores = bob.stores
    active.rerender()
    expect(active.result.current.query).toBe('')
    act(() => active.result.current.panel.search('in:Bob'))
    expect(active.result.current.panel.inPrefixSuggestions).toEqual([{ id: PEER, name: 'Bob contact', isRoom: false }])
    expect(alice.search.getState().query).toBe('in:Alice')
    act(() => standalone.result.current.search('in:legacy'))
    expect(searchStore.getState().query).toBe('in:legacy')
    expect(bob.search.getState().query).toBe('in:Bob')
  })

  it('debounces each local query separately and reads index results and preview context from its own account', async () => {
    const alice = account(ALICE, 'Alice contact')
    const bob = account(BOB, 'Bob contact')
    for (const jid of [ALICE, BOB]) {
      cache.retainMessageCacheScope(jid)
      index.retainSearchIndexScope(jid)
      await cache.saveMessagesForScope('chat', jid, [message('before', `${jid} context`, 1000)])
      await index.indexMessage(message('shared', `shared ${jid}`), jid)
    }

    setStorageScopeJid('unrelated@example.test')
    alice.search.getState().search('shared')
    bob.search.getState().search('shared from:"Bob contact"')

    await vi.waitFor(() => {
      for (const [owned, jid, name] of [[alice, ALICE, 'Alice contact'], [bob, BOB, 'Bob contact']] as const) {
        const state = owned.search.getState()
        expect(state.results).toEqual([expect.objectContaining({ body: `shared ${jid}`, conversationName: name })])
        expect(state.resultContext.get(state.results[0].indexId)?.before[0].body).toBe(`${jid} context`)
      }
    })
  })

  it('keeps archive clients and pagination cursors separate and ignores a late page after disposal', async () => {
    const alice = account(ALICE, 'Alice contact')
    const bob = account(BOB, 'Bob contact')
    const indexing = vi.spyOn(index, 'indexMessages').mockResolvedValue(undefined)
    alice.client.messages.searchMessages.mockResolvedValueOnce({
      messages: [message('alice', 'alice archive')], complete: false, page: { first: 'alice-cursor' },
    })
    bob.client.messages.searchMessages.mockResolvedValueOnce({
      messages: [message('bob', 'bob archive')], complete: false, page: { first: 'bob-cursor' },
    })
    let resolveAlicePage!: (value: Awaited<ReturnType<typeof alice.client.messages.searchMessages>>) => void
    alice.client.messages.searchMessages.mockImplementationOnce(() => new Promise(resolve => { resolveAlicePage = resolve }))
    bob.client.messages.searchMessages.mockResolvedValueOnce({
      messages: [message('bob-next', 'bob archive next')], complete: true, page: {},
    })
    setStorageScopeJid('unrelated@example.test')
    alice.search.setState({ query: 'alice' })
    bob.search.setState({ query: 'bob' })
    alice.search.getState().searchMAM()
    bob.search.getState().searchMAM()
    await vi.waitFor(() => {
      expect(alice.search.getState().mamResults.map(result => result.messageId)).toEqual(['alice'])
      expect(bob.search.getState().mamResults.map(result => result.messageId)).toEqual(['bob'])
    })
    expect(indexing).toHaveBeenCalledWith([expect.objectContaining({ id: 'alice' })], {}, ALICE)
    expect(indexing).toHaveBeenCalledWith([expect.objectContaining({ id: 'bob' })], {}, BOB)

    alice.search.getState().loadMoreMAMResults()
    bob.search.getState().loadMoreMAMResults()
    expect(alice.client.messages.searchMessages).toHaveBeenLastCalledWith(expect.objectContaining({ before: 'alice-cursor' }))
    expect(bob.client.messages.searchMessages).toHaveBeenLastCalledWith(expect.objectContaining({ before: 'bob-cursor' }))
    alice.search.dispose()
    resolveAlicePage({ messages: [message('retired', 'alice archive late')], complete: true, page: {} })
    await vi.waitFor(() => expect(bob.search.getState().mamResults.map(result => result.messageId)).toEqual(['bob', 'bob-next']))
    expect(alice.search.getState().mamResults).toEqual([])
    expect(indexing.mock.calls.flatMap(([messages]) => messages.map(message => message.id))).not.toContain('retired')
  })

  it('does not use the active global account while pending and subscribes after the scope is bound', async () => {
    const readiness = vi.spyOn(index, 'getFilterIndexState').mockResolvedValue({ status: 'preparing' })
    const search = vi.spyOn(index, 'search').mockResolvedValue([])
    const repair = vi.spyOn(index, 'migrateSearchFilters').mockResolvedValue(undefined)
    const subscribe = vi.spyOn(index, 'subscribeFilterIndex')
    setStorageScopeJid(BOB)
    const pending = account(null, 'Pending contact')
    pending.search.getState().search('pending')
    pending.search.getState().searchMAM()
    pending.search.getState().retryFilters()
    expect(pending.search.getState().query).toBe('')
    expect(subscribe).not.toHaveBeenCalled()
    expect(search).not.toHaveBeenCalled()
    expect(repair).not.toHaveBeenCalled()
    expect(pending.client.messages.searchMessages).not.toHaveBeenCalled()

    pending.scope.setJid(ALICE)
    pending.search.refreshScope()
    pending.search.refreshScope()
    expect(subscribe).toHaveBeenCalledExactlyOnceWith(expect.any(Function), ALICE)
    pending.search.getState().setPickedFilters(['has:image'])
    await vi.waitFor(() => expect(pending.search.getState().filtersBuilding).toBe(true))
    expect(readiness).toHaveBeenLastCalledWith(ALICE)
    readiness.mockResolvedValue({ status: 'usable' })
    subscribe.mock.calls[0][0]()
    await vi.waitFor(() => expect(pending.search.getState().filtersBuilding).toBe(false))
    expect(search).toHaveBeenLastCalledWith('', expect.objectContaining({ filterGroups: [[filterToken.has('image')]] }), ALICE)
    pending.search.getState().retryFilters()
    expect(repair).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ jid: ALICE }))

    pending.scope.setJid(null)
    pending.search.refreshScope()
    expect(pending.search.getState().pickedFilters).toEqual([])
    pending.search.getState().retryFilters()
    expect(repair).toHaveBeenCalledTimes(1)
  })
})
