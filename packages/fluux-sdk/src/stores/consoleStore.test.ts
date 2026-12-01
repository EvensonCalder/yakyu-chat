import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { consoleStore, createConsoleStore } from './consoleStore'

describe('createConsoleStore', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('batches packets and events on separate schedules', () => {
    const first = createConsoleStore()
    const second = createConsoleStore()

    expect(first.getState().entries).not.toBe(second.getState().entries)
    first.getState().addPacket('incoming', '<message/>')
    vi.advanceTimersByTime(50)
    second.getState().addPacket('outgoing', '<presence/>')
    first.getState().addEvent('Connected', 'connection')
    expect(first.getState().entries).toEqual([])
    expect(second.getState().entries).toEqual([])

    vi.advanceTimersByTime(50)
    expect(first.getState().entries).toMatchObject([
      { type: 'incoming', content: '<message/>' },
      { type: 'event', content: 'Connected', eventCategory: 'connection' },
    ])
    expect(second.getState().entries).toEqual([])

    vi.advanceTimersByTime(50)
    expect(second.getState().entries).toMatchObject([
      { type: 'outgoing', content: '<presence/>' },
    ])
  })

  it.each(['clearEntries', 'reset'] as const)('%s cancels only its own pending flush', (action) => {
    const first = createConsoleStore()
    const second = createConsoleStore()

    first.getState().setOpen(true)
    first.getState().setHeight(480)
    first.getState().addEvent('Already flushed')
    vi.advanceTimersByTime(100)
    first.getState().addEvent('Discard this event')
    second.getState().addEvent('Keep this event')
    expect(vi.getTimerCount()).toBe(2)

    first.getState()[action]()
    expect(vi.getTimerCount()).toBe(1)
    expect(first.getState().entries).toEqual([])
    expect(first.getState().isOpen).toBe(action === 'clearEntries')
    expect(first.getState().height).toBe(action === 'clearEntries' ? 480 : 300)
    expect(second.getState().isOpen).toBe(false)
    expect(second.getState().height).toBe(300)

    vi.advanceTimersByTime(100)
    expect(first.getState().entries).toEqual([])
    expect(second.getState().entries).toMatchObject([{ content: 'Keep this event' }])

    first.getState().addEvent('New batch')
    vi.advanceTimersByTime(100)
    expect(first.getState().entries).toMatchObject([{ content: 'New batch' }])
  })
})

describe('consoleStore — e2ee event category', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    consoleStore.getState().clearEntries()
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it("accepts and stores the 'e2ee' event category", () => {
    consoleStore.getState().addEvent('[E2EE] decrypt failed for example.com', 'e2ee')
    // Entries are batched and flushed after BATCH_INTERVAL_MS (100ms).
    vi.advanceTimersByTime(100)
    const entries = consoleStore.getState().entries
    const last = entries[entries.length - 1]
    expect(last.type).toBe('event')
    expect(last.eventCategory).toBe('e2ee')
    expect(last.content).toBe('[E2EE] decrypt failed for example.com')
  })
})
