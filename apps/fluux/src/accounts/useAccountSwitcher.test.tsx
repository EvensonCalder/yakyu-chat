import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import type { ReactNode } from 'react'
import type { PresenceStatus } from '@fluux/sdk'
import { AccountRuntimeContext, type AccountViewContext } from './AccountRuntimeContext'
import type { AccountRuntime, AccountRuntimeRegistry } from './AccountRuntimeRegistry'
import { useAccountSwitcher } from './useAccountSwitcher'

interface FakeStoreState {
  connection: {
    status: string
    ownNickname: string | null
    ownAvatar: string | null
  }
  chat: {
    conversationMeta: Map<string, { unreadCount: number }>
  }
  room: {
    roomMeta: Map<string, unknown>
    roomEntities: Map<string, unknown>
    totalUnreadCount: () => number
  }
  presence: {
    value: string | { connected: string }
    context: { lastUserPreference: PresenceStatus }
  }
}

function createMockRuntime(jid: string, initial?: Partial<FakeStoreState>) {
  let roomUnread = 0
  const state: FakeStoreState = {
    connection: { status: 'online', ownNickname: 'Alice', ownAvatar: null },
    chat: { conversationMeta: new Map([['bob@example.com', { unreadCount: 2 }]]) },
    room: {
      roomMeta: new Map(),
      roomEntities: new Map(),
      totalUnreadCount: () => roomUnread,
    },
    presence: {
      value: { connected: 'online' },
      context: { lastUserPreference: 'online' },
    },
    ...initial,
  }

  const listeners = new Set<() => void>()
  const subscribe = (_selectorOrListener: unknown, listener?: () => void) => {
    const fn = typeof listener === 'function' ? listener : (_selectorOrListener as () => void)
    listeners.add(fn)
    return () => { listeners.delete(fn) }
  }

  const presenceListeners = new Set<() => void>()

  const runtime = {
    id: 1,
    jid,
    account: { jid, server: 'example.com' },
    startupPending: false,
    loggingOut: false,
    client: {
      sdkStores: {
        chat: {
          getState: () => state.chat,
          subscribe,
        },
        room: {
          getState: () => state.room,
          subscribe,
        },
        connection: {
          getState: () => state.connection,
          subscribe,
        },
      },
      presenceActor: {
        getSnapshot: () => state.presence,
        subscribe: (fn: () => void) => {
          presenceListeners.add(fn)
          return { unsubscribe: () => { presenceListeners.delete(fn) } }
        },
      },
    },
  } as unknown as AccountRuntime

  return {
    runtime,
    state,
    setRoomUnread: (count: number) => { roomUnread = count },
    emitStoreChange: () => {
      for (const fn of listeners) fn()
    },
    emitPresenceChange: () => {
      for (const fn of presenceListeners) fn()
    },
  }
}

describe('useAccountSwitcher', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('preserves accounts array reference identity and avoids re-renders when throttled emissions produce identical rows', () => {
    const mock = createMockRuntime('alice@example.com')
    const registry = {
      select: vi.fn(),
      add: vi.fn(),
    } as unknown as AccountRuntimeRegistry
    const view: AccountViewContext = {
      registry,
      runtime: mock.runtime,
      accounts: [mock.runtime],
      canReturn: false,
    }

    let renderCount = 0
    const wrapper = ({ children }: { children: ReactNode }) => (
      <AccountRuntimeContext.Provider value={view}>{children}</AccountRuntimeContext.Provider>
    )

    const { result } = renderHook(() => {
      renderCount += 1
      return useAccountSwitcher()
    }, { wrapper })

    const initialAccounts = result.current?.accounts
    expect(initialAccounts).toEqual([{
      jid: 'alice@example.com',
      name: 'Alice',
      avatarUrl: undefined,
      presence: 'online',
      unreadCount: 2,
    }])
    const rendersAfterMount = renderCount

    // Trigger store and presence emissions that do not change any switcher field.
    act(() => {
      mock.emitStoreChange()
      mock.emitPresenceChange()
      vi.advanceTimersByTime(250)
    })

    expect(result.current?.accounts).toBe(initialAccounts)
    expect(renderCount).toBe(rendersAfterMount)

    // Now mutate unread count — must emit a new array reference with updated value.
    act(() => {
      mock.setRoomUnread(3)
      mock.emitStoreChange()
      vi.advanceTimersByTime(250)
    })

    expect(result.current?.accounts).not.toBe(initialAccounts)
    expect(result.current?.accounts).toEqual([{
      jid: 'alice@example.com',
      name: 'Alice',
      avatarUrl: undefined,
      presence: 'online',
      unreadCount: 5,
    }])
  })
})
