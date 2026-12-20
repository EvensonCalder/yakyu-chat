import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { pinnedStore } from '@fluux/sdk'

vi.unmock('@fluux/sdk')
vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (k: string) => k }) }))
vi.mock('@fluux/sdk/react', async () => {
  const { useStore } = await import('zustand')
  const sdk = await vi.importActual<typeof import('@fluux/sdk')>('@fluux/sdk')
  return {
    usePinnedStore: (sel: (s: ReturnType<typeof sdk.pinnedStore.getState>) => unknown) =>
      useStore(sdk.pinnedStore, sel),
  }
})

import { toggleConversationPin, usePinAction } from './usePinnedConversations'

describe('usePinAction', () => {
  beforeEach(() => {
    pinnedStore.setState({ pins: [] })
  })

  it('pins a chat by its bare address and unpins it from the same action', () => {
    const { result } = renderHook(() => usePinAction('emma@fluux.chat/phone', 'chat'))
    expect(result.current?.label).toBe('pins.pinChat')
    act(() => result.current!.toggle())
    expect(pinnedStore.getState().pins.map(p => [p.jid, p.kind])).toEqual([['emma@fluux.chat', 'chat']])
    expect(result.current?.label).toBe('pins.unpinChat')
    act(() => result.current!.toggle())
    expect(pinnedStore.getState().pins).toEqual([])
  })

  it('pins a room and leaves a different kind slot disabled for the same bare JID', () => {
    const room = 'design@conference.fluux.chat'
    const { result } = renderHook(() => usePinAction(room, 'room'))
    expect(result.current?.label).toBe('pins.pinRoom')
    act(() => result.current!.toggle())
    expect(result.current?.label).toBe('pins.unpinRoom')
    const { result: chat } = renderHook(() => usePinAction(room, 'chat'))
    expect(chat.current).toBeNull()
    expect(pinnedStore.getState().pins).toEqual([{ jid: room, kind: 'room' }])
  })

  it('keeps XMPP service chats pinnable from both the menu and the shared shortcut action', () => {
    const service = 'conference.fluux.chat'
    const { result } = renderHook(() => usePinAction(service, 'chat'))
    expect(result.current?.label).toBe('pins.pinChat')
    act(() => result.current!.toggle())
    expect(pinnedStore.getState().pins).toEqual([{ jid: service, kind: 'chat' }])
    act(() => toggleConversationPin(service, 'chat'))
    expect(pinnedStore.getState().pins).toEqual([])
  })

  it('offers no action without a valid conversation address', () => {
    expect(renderHook(() => usePinAction('', 'chat')).result.current).toBeNull()
  })
})
