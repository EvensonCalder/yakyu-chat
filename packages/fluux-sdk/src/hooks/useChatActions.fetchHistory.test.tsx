/**
 * @vitest-environment happy-dom
 *
 * fetchHistory(conversationId?) accepts an explicit target that may not be the
 * active conversation. The active entity must never run the backward
 * pointer-stitch (Phase B would keep-oldest-evict its resident live edge), but
 * a non-active target should stitch so its unread region becomes contiguous —
 * matching the background catch-up path. See MAM.ts catchUpConversationHistory.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import type { ReactNode } from 'react'
import { useChatActions } from './useChatActions'
import { chatStore, connectionStore } from '../stores'
import { createConnectionStore } from '../stores/connectionStore'
import { defaultStores } from '../stores/sdkStores'
import { XMPPProvider } from '../provider'
import { SDKStoresContext } from '../provider/SDKStoresContext'
import { createMockXMPPClientForHooks } from '../core/test-utils'
import { createStorageScope } from '../utils/storageScope'

const mockClient = createMockXMPPClientForHooks()

vi.mock('../provider', async () => {
  const actual = await vi.importActual('../provider')
  return { ...actual, useXMPPContext: () => ({ client: mockClient }) }
})

function wrapper({ children }: { children: ReactNode }) {
  return <XMPPProvider>{children}</XMPPProvider>
}

describe('fetchHistory stitchReadPointer active/non-active rule', () => {
  const ACTIVE = 'alice@example.com'
  const OTHER = 'bob@example.com'

  beforeEach(() => {
    vi.mocked(mockClient.messages.refreshHistory).mockReset().mockResolvedValue(undefined)
    chatStore.setState({
      conversations: new Map(),
      conversationEntities: new Map(),
      conversationMeta: new Map(),
      messages: new Map(),
      mamQueryStates: new Map(),
      conversationGaps: new Map(),
      activeConversationId: null,
    })
    chatStore.getState().addConversation({ id: ACTIVE, name: 'Alice', type: 'chat', unreadCount: 0 })
    chatStore.getState().addConversation({ id: OTHER, name: 'Bob', type: 'chat', unreadCount: 0 })
    chatStore.getState().setActiveConversation(ACTIVE)
    // Seed a cached message so fetchHistory skips loadMessagesFromCache (avoids
    // needing a messageCache mock) and proceeds straight to the catch-up call.
    chatStore.setState((state) => {
      const messages = new Map(state.messages)
      const seed = { id: 'seed-1', timestamp: new Date().toISOString() }
      messages.set(ACTIVE, [seed] as never)
      messages.set(OTHER, [seed] as never)
      return { messages }
    })
    connectionStore.getState().setStatus('online')
  })

  it('does not stitch the read pointer when the target is the active conversation', async () => {
    const { result } = renderHook(() => useChatActions(), { wrapper })

    await act(async () => {
      await result.current.fetchHistory(ACTIVE)
    })

    expect(mockClient.messages.refreshHistory).toHaveBeenCalledWith(
      ACTIVE,
      expect.objectContaining({ stitchReadPointer: false })
    )
  })

  it('does not stitch the read pointer when defaulting to the active conversation', async () => {
    const { result } = renderHook(() => useChatActions(), { wrapper })

    await act(async () => {
      await result.current.fetchHistory()
    })

    expect(mockClient.messages.refreshHistory).toHaveBeenCalledWith(
      ACTIVE,
      expect.objectContaining({ stitchReadPointer: false })
    )
  })

  it('gates history fetching on the connection for this provider', async () => {
    const connection = createConnectionStore()
    const stores = { ...defaultStores, connection }
    const { result } = renderHook(() => useChatActions(), {
      wrapper: ({ children }) => <SDKStoresContext.Provider value={stores}>{children}</SDKStoresContext.Provider>,
    })

    await act(async () => result.current.fetchHistory(ACTIVE))
    expect(mockClient.messages.refreshHistory).not.toHaveBeenCalled()

    connection.getState().setStatus('online')
    await act(async () => result.current.fetchHistory(ACTIVE))
    expect(mockClient.messages.refreshHistory).toHaveBeenCalledOnce()
  })

  it('does not start MAM or clear replacement loading after the cache read loses its account', async () => {
    const scope = createStorageScope()
    scope.setJid('first@example.com')
    const originalLoad = chatStore.getState().loadMessagesFromCache
    let resolveCache!: (messages: []) => void
    chatStore.setState({
      messages: new Map(),
      loadMessagesFromCache: () => new Promise(resolve => { resolveCache = resolve }),
    })
    const stores = { ...defaultStores, captureAccountScope: scope.capture }
    const { result } = renderHook(() => useChatActions(), {
      wrapper: ({ children }) => <SDKStoresContext.Provider value={stores}>{children}</SDKStoresContext.Provider>,
    })

    try {
      await act(async () => {
        const history = result.current.fetchHistory(ACTIVE)
        scope.setJid('replacement@example.com')
        resolveCache([])
        await history
      })
      expect(mockClient.messages.refreshHistory).not.toHaveBeenCalled()
      expect(chatStore.getState().getMAMQueryState(ACTIVE).isLoading).toBe(true)
    } finally {
      chatStore.setState({ loadMessagesFromCache: originalLoad })
    }
  })

  it('stitches the read pointer when the target is a non-active conversation', async () => {
    const { result } = renderHook(() => useChatActions(), { wrapper })

    await act(async () => {
      await result.current.fetchHistory(OTHER)
    })

    expect(mockClient.messages.refreshHistory).toHaveBeenCalledWith(
      OTHER,
      expect.objectContaining({ stitchReadPointer: true })
    )
  })
})
