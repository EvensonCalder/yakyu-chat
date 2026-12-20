import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.unmock('@fluux/sdk')
vi.unmock('@fluux/sdk/stores')

import {
  CoreBridgeClientAdapter,
  type CoreBridge,
  type CoreCommand,
  type CoreEvent,
  type UiSnapshot,
} from '../index'

class MockCoreBridge implements CoreBridge {
  readonly kind = 'tauri' as const
  readonly dispatched: CoreCommand[] = []
  private readonly listeners = new Set<(event: CoreEvent) => void>()
  private readonly handlers = new Map<string, (cmd: CoreCommand) => unknown>()
  snapshot: UiSnapshot = { generatedAtMs: 1000, accounts: [], unreadTotal: 0 }

  onCommand(type: CoreCommand['type'], handler: (cmd: CoreCommand) => unknown): void {
    this.handlers.set(type, handler)
  }

  emit(event: CoreEvent): void {
    for (const listener of this.listeners) listener(event)
  }

  async init(): Promise<void> {}
  async getSnapshot(): Promise<UiSnapshot> {
    return this.snapshot
  }
  async dispatch<T = unknown>(cmd: CoreCommand): Promise<T> {
    this.dispatched.push(cmd)
    const handler = this.handlers.get(cmd.type)
    if (handler) return (await handler(cmd)) as T
    return {} as T
  }
  subscribe(listener: (event: CoreEvent) => void): () => void {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }
  async dispose(): Promise<void> {}
}

const ALICE = 'alice@example.com'

describe('CoreBridgeClientAdapter pinned conversations PEP sync', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    localStorage.clear()
  })

  afterEach(() => {
    vi.useRealTimers()
    localStorage.clear()
  })

  function makeConnectedAdapter(bridge: MockCoreBridge): CoreBridgeClientAdapter {
    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    bridge.emit({
      type: 'connectionChanged',
      account_jid: ALICE,
      status: { state: 'connected' },
    })
    return adapter
  }

  it('fetches pinned conversations on connect, merges offline edits, and publishes via Rust Core', async () => {
    const bridge = new MockCoreBridge()
    bridge.onCommand('fetchPinnedConversations', () => ({
      status: 'ok',
      found: true,
      items: [{ jid: 'team@conference.example.com', type: 'room' }],
    }))
    bridge.onCommand('publishPinnedConversations', () => ({ published: true }))

    const adapter = new CoreBridgeClientAdapter({ bridge, accountJid: ALICE })
    // Local edit made before connecting
    adapter.sdkStores.pinned.getState().pin('bob@example.com', 'chat')
    expect(bridge.dispatched.some(c => c.type === 'publishPinnedConversations')).toBe(false)

    // Connect triggers initial fetch -> reconciles -> publishes merged list
    bridge.emit({
      type: 'connectionChanged',
      account_jid: ALICE,
      status: { state: 'connected' },
    })
    await vi.advanceTimersByTimeAsync(20)

    expect(adapter.sdkStores.pinned.getState().pins).toEqual([
      { jid: 'team@conference.example.com', kind: 'room' },
      { jid: 'bob@example.com', kind: 'chat' },
    ])
    const pub = bridge.dispatched.find(c => c.type === 'publishPinnedConversations')
    expect(pub).toEqual({
      type: 'publishPinnedConversations',
      account_jid: ALICE,
      items: [
        { jid: 'team@conference.example.com', type: 'room' },
        { jid: 'bob@example.com', type: 'chat' },
      ],
    })
    expect(adapter.sdkStores.pinned.getState().dirty).toBe(false)
    adapter.destroy()
  })

  it('applies incoming pinnedConversationsUpdated push without echoing back and emits pinned:synced', async () => {
    const bridge = new MockCoreBridge()
    bridge.onCommand('fetchPinnedConversations', () => ({ status: 'absent', found: false, items: [] }))
    bridge.onCommand('publishPinnedConversations', () => ({ published: true }))

    const adapter = makeConnectedAdapter(bridge)
    const syncedEvents: unknown[] = []
    adapter.subscribe('pinned:synced', (payload) => syncedEvents.push(payload))
    await vi.advanceTimersByTimeAsync(20)

    bridge.emit({
      type: 'pinnedConversationsUpdated',
      account_jid: ALICE,
      items: [
        { jid: 'Carol@Example.Com/phone', type: 'chat' },
        { jid: 'ops@conference.example.com', type: 'room' },
      ],
    })
    await vi.advanceTimersByTimeAsync(2_000)

    expect(adapter.sdkStores.pinned.getState().pins).toEqual([
      { jid: 'carol@example.com', kind: 'chat' },
      { jid: 'ops@conference.example.com', kind: 'room' },
    ])
    expect(syncedEvents).toEqual([
      {
        pins: [
          { jid: 'carol@example.com', kind: 'chat' },
          { jid: 'ops@conference.example.com', kind: 'room' },
        ],
      },
    ])
    expect(bridge.dispatched.some(c => c.type === 'publishPinnedConversations')).toBe(false)
    adapter.destroy()
  })

  it('stops publishing when server refuses the PEP node and unpins destroyed rooms', async () => {
    const bridge = new MockCoreBridge()
    bridge.onCommand('fetchPinnedConversations', () => ({ status: 'absent', found: false, items: [] }))
    bridge.onCommand('publishPinnedConversations', () => ({
      published: false,
      refused: true,
      condition: 'forbidden',
    }))
    bridge.onCommand('destroyRoom', () => ({}))
    bridge.onCommand('removeBookmark', () => ({}))

    const adapter = makeConnectedAdapter(bridge)
    await vi.advanceTimersByTimeAsync(20)

    adapter.sdkStores.pinned.getState().pin('dev@conference.example.com', 'room')
    await vi.advanceTimersByTimeAsync(2_000)
    expect(adapter.sdkStores.pinned.getState().refused).toBe(true)
    expect(adapter.sdkStores.pinned.getState().pins).toEqual([
      { jid: 'dev@conference.example.com', kind: 'room' },
    ])

    await adapter.rooms.destroyRoom('dev@conference.example.com')
    expect(adapter.sdkStores.pinned.getState().pins).toEqual([])
    adapter.destroy()
  })
})
